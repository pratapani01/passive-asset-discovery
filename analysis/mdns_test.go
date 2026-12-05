package analysis

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func mdnsPacket(t *testing.T, srcMAC, srcIP string, answers ...layers.DNSResourceRecord) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: mustMAC(t, srcMAC), DstMAC: mustMAC(t, "01:00:5e:00:00:fb"), EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 255, Protocol: layers.IPProtocolUDP,
		SrcIP: net.ParseIP(srcIP).To4(), DstIP: net.IPv4(224, 0, 0, 251).To4()}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	dns := &layers.DNS{QR: true, AA: true, ANCount: uint16(len(answers)), Answers: answers}
	return buildPacket(t, timeZero, eth, ip, udp, dns)
}

func aRecord(host, ip string, ttl uint32) layers.DNSResourceRecord {
	return layers.DNSResourceRecord{Name: []byte(host + ".local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: ttl, IP: net.ParseIP(ip).To4()}
}

func srvRecord(instance, service, target string, port uint16, ttl uint32) layers.DNSResourceRecord {
	return layers.DNSResourceRecord{
		Name: []byte(instance + "." + service + ".local"), Type: layers.DNSTypeSRV, Class: layers.DNSClassIN, TTL: ttl,
		SRV: layers.DNSSRV{Port: port, Name: []byte(target + ".local")},
	}
}

func hasEvidence(a Asset, want string) bool {
	for _, e := range a.Evidence {
		if e == want {
			return true
		}
	}
	return false
}

// A device announcing its own service and address owns both.
func TestMDNSOwnService(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	tracker := NewTracker()
	tracker.Add(mdnsPacket(t, mac, "192.168.1.40",
		srvRecord("Office", "_ipp._tcp", "printer1", 631, 120),
		aRecord("printer1", "192.168.1.40", 120)))
	a, _ := assetFor(t, tracker, mac)
	if a.Hostname != "printer1" || a.DeviceType != "printer" || !hasEvidence(a, "mdns _ipp._tcp") {
		t.Fatalf("own service not linked: %+v", a)
	}
}

// Guide section 4: a proxy announcing a printer that has a different address
// must not become that printer. The service waits for address evidence.
func TestMDNSProxyDoesNotOwnForeignService(t *testing.T) {
	const proxy = "02:aa:bb:cc:dd:01"
	const printer = "02:11:22:33:44:77"
	tracker := NewTracker()
	tracker.Add(mdnsPacket(t, proxy, "192.168.1.2",
		srvRecord("Office", "_ipp._tcp", "printer1", 631, 120),
		aRecord("printer1", "192.168.1.40", 120)))

	a, _ := assetFor(t, tracker, proxy)
	if a.Hostname != "" || a.DeviceType == "printer" || hasEvidence(a, "mdns _ipp._tcp") {
		t.Fatalf("proxy inherited the printer: %+v", a)
	}

	// Later the printer itself is seen with that address: now it is linked.
	tracker.Add(tcpPacket(t, timeZero, printer, proxy, "192.168.1.40", "192.168.1.2", 631, 40000, "x"))
	tracker.Add(mdnsPacket(t, proxy, "192.168.1.2", aRecord("printer1", "192.168.1.40", 120)))
	p, _ := assetFor(t, tracker, printer)
	if p.DeviceType != "printer" || p.Hostname != "printer1" {
		t.Fatalf("printer not linked after address evidence: %+v", p)
	}
	if a, _ := assetFor(t, tracker, proxy); a.DeviceType == "printer" || a.Hostname != "" {
		t.Fatalf("proxy changed after the link: %+v", a)
	}
}

// TTL 0 is a goodbye, not an announcement.
func TestMDNSGoodbyeIgnored(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	tracker := NewTracker()
	tracker.Add(mdnsPacket(t, mac, "192.168.1.40",
		srvRecord("Office", "_ipp._tcp", "printer1", 631, 0),
		aRecord("printer1", "192.168.1.40", 0)))
	if a, _ := assetFor(t, tracker, mac); a.Hostname != "" || hasEvidence(a, "mdns _ipp._tcp") {
		t.Fatalf("goodbye was used: %+v", a)
	}
}

func TestMDNSMalformedPayload(t *testing.T) {
	eth := &layers.Ethernet{SrcMAC: mustMAC(t, "02:11:22:33:44:55"), DstMAC: mustMAC(t, "01:00:5e:00:00:fb"), EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 255, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 168, 1, 9).To4(), DstIP: net.IPv4(224, 0, 0, 251).To4()}
	udp := &layers.UDP{SrcPort: 5353, DstPort: 5353}
	_ = udp.SetNetworkLayerForChecksum(ip)
	p := buildPacket(t, timeZero, eth, ip, udp, gopacket.Payload([]byte{0x00, 0x00, 0x84, 0x00, 0xff, 0xff, 0xff, 0xff, 1, 2, 3}))
	if _, ok := MDNSFactsFrom(p); ok {
		t.Fatal("malformed response produced facts")
	}
	NewTracker().Add(p)
}
