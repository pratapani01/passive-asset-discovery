package analysis

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func dhcpRequest(t *testing.T, ts time.Time, clientMAC, requestedIP, hostname string) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: mustMAC(t, clientMAC), DstMAC: mustMAC(t, "ff:ff:ff:ff:ff:ff"), EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.IPv4zero.To4(), DstIP: net.IPv4bcast.To4()}
	udp := &layers.UDP{SrcPort: 68, DstPort: 67}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	opts := layers.DHCPOptions{
		layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeRequest)}),
		layers.NewDHCPOption(layers.DHCPOptRequestIP, net.ParseIP(requestedIP).To4()),
	}
	if hostname != "" {
		opts = append(opts, layers.NewDHCPOption(layers.DHCPOptHostname, []byte(hostname)))
	}
	dhcp := &layers.DHCPv4{Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		Xid: 1, ClientHWAddr: mustMAC(t, clientMAC), Options: opts}
	return buildPacket(t, ts, eth, ip, udp, dhcp)
}

func v2Device(t *testing.T, tracker *Tracker, mac string) DeviceV2 {
	t.Helper()
	for _, d := range tracker.SnapshotV2().Devices {
		if d.MAC == mac {
			return d
		}
	}
	t.Fatalf("no /v2 record for %s", mac)
	return DeviceV2{}
}

func hasBasis(d DeviceV2, source, role string) bool {
	for _, b := range d.TypeBasis {
		if b.Source == source && b.Role == role {
			return true
		}
	}
	return false
}

const (
	cam    = "02:aa:00:00:00:01"
	dlink  = "04:ba:d6:00:00:01" // D-Link OUI: a vendor that sells routers, switches and cameras
	hikvis = "04:03:12:00:00:01" // Hikvision OUI: cameras
)

// Case "a device changes IP": same interface and VLAN, 192.168.1.20 to .35.
func TestIPChangeKeepsOneRecordWithHistory(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	const router = "04:70:56:00:00:01"
	tracker := NewTracker()
	tracker.Add(tcpPacket(t, timeZero, mac, router, "192.168.1.20", "192.168.1.1", 40000, 443, "x"))
	tracker.Add(dhcpAck(t, timeZero.Add(time.Minute), router, "192.168.1.1", mac, "192.168.1.35"))
	tracker.Add(tcpPacket(t, timeZero.Add(2*time.Minute), mac, router, "192.168.1.35", "192.168.1.1", 40000, 443, "x"))

	devs := tracker.SnapshotV2().Devices
	n := 0
	for _, d := range devs {
		if d.MAC == mac {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d records for one device that moved, want 1", n)
	}
	d := v2Device(t, tracker, mac)
	v4 := d.Addresses.IPv4
	if v4 == nil || v4.Current != "192.168.1.35" || len(v4.History) != 1 || v4.History[0] != "192.168.1.20" {
		t.Fatalf("addresses = %+v, want current .35 and history [.20]", v4)
	}
}

// A DHCP request alone leaves the requested address tentative.
func TestDHCPRequestAloneIsTentative(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	const router = "04:70:56:00:00:01"
	tracker := NewTracker()
	tracker.Add(tcpPacket(t, timeZero, mac, router, "192.168.1.20", "192.168.1.1", 40000, 443, "x"))
	tracker.Add(dhcpRequest(t, timeZero.Add(time.Minute), mac, "192.168.1.35", "phone-1"))

	v4 := v2Device(t, tracker, mac).Addresses.IPv4
	if v4 == nil || v4.Current != "192.168.1.20" || v4.Tentative != "192.168.1.35" || len(v4.History) != 0 {
		t.Fatalf("addresses = %+v, want current .20, tentative .35, no history", v4)
	}

	// Once the device uses it, it is current and no longer tentative.
	tracker.Add(tcpPacket(t, timeZero.Add(2*time.Minute), mac, router, "192.168.1.35", "192.168.1.1", 40000, 443, "x"))
	v4 = v2Device(t, tracker, mac).Addresses.IPv4
	if v4.Current != "192.168.1.35" || v4.Tentative != "" || len(v4.History) != 1 {
		t.Fatalf("after use: %+v", v4)
	}
}

// Case "the clues disagree": the vendor suggests a router, but the device
// offers IPP and answers HTTP with a CUPS banner.
func TestPrinterBeatsVendorWhenProtocolCluesAgree(t *testing.T) {
	tracker := NewTracker()
	tracker.Add(mdnsPacket(t, dlink, "192.168.1.40",
		srvRecord("Office", "_ipp._tcp", "printer1", 631, 120),
		aRecord("printer1", "192.168.1.40", 120)))
	tracker.Add(tcpPacket(t, timeZero, dlink, "02:11:22:33:44:55", "192.168.1.40", "192.168.1.50", 80, 40000,
		"HTTP/1.1 200 OK\r\nServer: CUPS/2.4\r\n\r\n"))

	d := v2Device(t, tracker, dlink)
	if d.DeviceType != "printer" || d.Confidence != "high" {
		t.Fatalf("v2 type = %s/%s, want printer/high: %+v", d.DeviceType, d.Confidence, d.TypeBasis)
	}
	if !hasBasis(d, "mdns", "supporting") || !hasBasis(d, "http", "supporting") {
		t.Errorf("supporting evidence missing: %+v", d.TypeBasis)
	}
	if hasBasis(d, "vendor", "supporting") {
		t.Errorf("the vendor name was used as support: %+v", d.TypeBasis)
	}
	if d.TypeNote == "" {
		t.Error("no note saying the vendor was not used")
	}
}

// With only the vendor name, a vendor that sells many kinds of device gives
// "unknown"; /assets.json keeps its older guess.
func TestVendorAloneDoesNotDecideType(t *testing.T) {
	tracker := NewTracker()
	tracker.Add(tcpPacket(t, timeZero, dlink, "02:11:22:33:44:55", "192.168.1.2", "192.168.1.50", 1, 2, "x"))
	d := v2Device(t, tracker, dlink)
	if d.DeviceType != "unknown" || d.Confidence != "low" || d.TypeNote == "" {
		t.Fatalf("v2 = %s/%s note %q, want unknown/low with a note", d.DeviceType, d.Confidence, d.TypeNote)
	}
	if _, typ, _ := assetByMAC(t, tracker, dlink); typ != "router" {
		t.Errorf("/assets.json type = %q, want the older value router", typ)
	}
}

// Even a vendor that makes one kind of device does not decide the type: the
// MAC prefix is a hint, shown in type_basis, and the type stays unknown.
func TestSingleClassVendorAloneIsOnlyAHint(t *testing.T) {
	tracker := NewTracker()
	tracker.Add(tcpPacket(t, timeZero, hikvis, "02:11:22:33:44:55", "192.168.1.60", "192.168.1.50", 1, 2, "x"))
	d := v2Device(t, tracker, hikvis)
	if d.DeviceType != "unknown" || d.Confidence != "low" {
		t.Fatalf("v2 = %s/%s, want unknown/low", d.DeviceType, d.Confidence)
	}
	if !hasBasis(d, "vendor", "hint") || d.TypeNote == "" {
		t.Errorf("the vendor hint and a note must be shown: %+v note %q", d.TypeBasis, d.TypeNote)
	}
}

// Protocol evidence that disagrees with the vendor hint wins, the hint is
// listed as conflicting, and it does not change the confidence.
func TestProtocolEvidenceBeatsDisagreeingVendorHint(t *testing.T) {
	tracker := NewTracker()
	tracker.Add(mdnsPacket(t, hikvis, "192.168.1.60",
		srvRecord("Office", "_ipp._tcp", "printer1", 631, 120), aRecord("printer1", "192.168.1.60", 120)))
	tracker.Add(tcpPacket(t, timeZero, hikvis, "02:11:22:33:44:55", "192.168.1.60", "192.168.1.50", 80, 40000,
		"HTTP/1.1 200 OK\r\nServer: CUPS/2.4\r\n\r\n"))
	d := v2Device(t, tracker, hikvis)
	if d.DeviceType != "printer" || d.Confidence != "high" {
		t.Fatalf("v2 = %s/%s, want printer/high: %+v", d.DeviceType, d.Confidence, d.TypeBasis)
	}
	if !hasBasis(d, "vendor", "conflicting") {
		t.Errorf("the disagreeing vendor hint must be listed: %+v", d.TypeBasis)
	}
	if !strings.Contains(d.TypeNote, "disagrees") {
		t.Errorf("note = %q", d.TypeNote)
	}
}

// A vendor hint that agrees with the protocol evidence is corroboration only:
// one protocol source stays medium.
func TestAgreeingVendorHintDoesNotRaiseConfidence(t *testing.T) {
	tracker := NewTracker()
	tracker.Add(tcpPacket(t, timeZero, hikvis, "02:11:22:33:44:55", "192.168.1.60", "192.168.1.50", 80, 40000,
		"HTTP/1.1 200 OK\r\nServer: App-webs/\r\n\r\n"))
	d := v2Device(t, tracker, hikvis)
	if d.DeviceType != "ip_camera" || d.Confidence != "medium" || !hasBasis(d, "vendor", "corroborating") {
		t.Fatalf("v2 = %s/%s %+v", d.DeviceType, d.Confidence, d.TypeBasis)
	}
}

// Protocol clues that disagree are all listed, and confidence stays low.
func TestDisagreeingProtocolCluesAreShown(t *testing.T) {
	tracker := NewTracker()
	tracker.Add(mdnsPacket(t, cam, "192.168.1.60",
		srvRecord("Office", "_ipp._tcp", "box", 631, 120), aRecord("box", "192.168.1.60", 120)))
	tracker.Add(tcpPacket(t, timeZero, cam, "02:11:22:33:44:55", "192.168.1.60", "192.168.1.50", 80, 40000,
		"HTTP/1.1 200 OK\r\nServer: App-webs/\r\n\r\n"))
	d := v2Device(t, tracker, cam)
	if d.Confidence != "low" || d.TypeNote == "" {
		t.Fatalf("confidence = %s note %q, want low with a note", d.Confidence, d.TypeNote)
	}
	if !hasBasis(d, "mdns", "supporting") && !hasBasis(d, "http", "supporting") || (!hasBasis(d, "mdns", "conflicting") && !hasBasis(d, "http", "conflicting")) {
		t.Errorf("both sides must be listed: %+v", d.TypeBasis)
	}
}

func TestTabletFromName(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	tracker := NewTracker()
	tracker.Add(dhcpRequest(t, timeZero, mac, "192.168.1.70", "Annus-iPad"))
	d := v2Device(t, tracker, mac)
	if d.DeviceType != "tablet" || d.Confidence != "low" || !hasBasis(d, "hostname", "supporting") {
		t.Fatalf("v2 = %s/%s %+v, want tablet/low from the host name", d.DeviceType, d.Confidence, d.TypeBasis)
	}
	if _, typ, _ := assetByMAC(t, tracker, mac); typ != "phone" {
		t.Errorf("/assets.json type = %q, want the older value phone", typ)
	}
}

func TestSwitchAndAccessPointFromLLDP(t *testing.T) {
	cases := []struct {
		name               string
		supported, enabled uint16
		want               string
	}{
		{"switch: bridge enabled", 0x0014, 0x0004, "switch"},
		{"access point: wlan ap enabled", 0x000c, 0x000c, "access_point"},
		{"router enabled", 0x0014, 0x0010, "router"},
		{"router and bridge together: not decided", 0x0014, 0x0014, "unknown"},
	}
	for i, c := range cases {
		mac := "00:d6:fe:37:00:0" + string(rune('1'+i))
		tracker := NewTracker()
		tracker.Add(lldpFrameCaps(t, mac, c.supported, c.enabled, false))
		d := v2Device(t, tracker, mac)
		if d.DeviceType != c.want {
			t.Errorf("%s: type = %s, want %s (%+v)", c.name, d.DeviceType, c.want, d.TypeBasis)
		}
		if c.want != "unknown" && (d.Confidence != "medium" || !hasBasis(d, "lldp", "supporting")) {
			t.Errorf("%s: confidence = %s basis %+v, want medium from lldp", c.name, d.Confidence, d.TypeBasis)
		}
		// /assets.json never returns the new categories.
		for _, a := range tracker.Snapshot() {
			if a.MAC == mac && (a.DeviceType == "switch" || a.DeviceType == "access_point" || a.DeviceType == "tablet") {
				t.Errorf("%s: /assets.json returned the v2 category %q", c.name, a.DeviceType)
			}
		}
	}
}

// Only the gateway evidence: router with medium confidence.
func TestGatewayAloneIsMediumRouter(t *testing.T) {
	const router = "04:70:56:00:00:01"
	tracker := NewTracker()
	tracker.Add(tcpPacket(t, timeZero, router, "02:11:22:33:44:55", "8.8.8.8", "192.168.1.50", 443, 40000, "x"))
	d := v2Device(t, tracker, router)
	if d.DeviceType != "router" || d.Confidence != "medium" || !hasBasis(d, "gateway", "supporting") {
		t.Fatalf("v2 = %s/%s %+v", d.DeviceType, d.Confidence, d.TypeBasis)
	}
}

// /assets.json keeps one record per MAC. The scope seen most recently wins; if
// two scopes were last seen at the same instant the smaller id wins, so the
// result never depends on map order.
func TestAssetsJSONPicksMostRecentScopeAndBreaksTiesByID(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	pick := func(ts1, ts2 time.Time) string {
		tr := NewTracker()
		which := 0
		tr.SetCapture(func(gopacket.Packet) string { which++; return map[int]string{1: "ifA", 2: "ifB"}[which] }, true)
		tr.Add(tcpPacket(t, ts1, mac, "02:aa:aa:aa:aa:aa", "10.0.0.5", "10.0.0.9", 1, 2, "x"))
		tr.Add(tcpPacket(t, ts2, mac, "02:aa:aa:aa:aa:aa", "10.0.1.5", "10.0.1.9", 1, 2, "x"))
		ip, _, _ := assetByMAC(t, tr, mac)
		return ip
	}
	if got := pick(timeZero, timeZero.Add(time.Second)); got != "10.0.1.5" {
		t.Errorf("later scope: ip = %s, want 10.0.1.5", got)
	}
	if got := pick(timeZero.Add(time.Second), timeZero); got != "10.0.0.5" {
		t.Errorf("earlier scope seen later: ip = %s, want 10.0.0.5", got)
	}
	for i := 0; i < 20; i++ { // equal times: always ifA (smaller id)
		if got := pick(timeZero, timeZero); got != "10.0.0.5" {
			t.Fatalf("tie: ip = %s, want 10.0.0.5 (ifA) every time", got)
		}
	}
}
