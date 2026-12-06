package analysis

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"passive-asset-discovery/capture"
)

// Regression cases from the implementation guide (WP1).
//
// A case that shows a bug which is not fixed yet is skipped in a normal run so
// that `go test ./...` stays green. To reproduce all known bugs with one
// command (they are expected to FAIL until the work package named in the
// skip message is done):
//
//	RUN_KNOWN_BUGS=1 go test ./analysis ./cmd -run Regression
//
// The expected values describe the correct behaviour. Do not change them to
// make a test pass; fix the code instead.

func knownBug(t *testing.T, workPackage string) {
	t.Helper()
	if os.Getenv("RUN_KNOWN_BUGS") == "" {
		t.Skipf("known bug, to be fixed in %s; run with RUN_KNOWN_BUGS=1 to reproduce", workPackage)
	}
}

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	hw, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return hw
}

func buildPacket(t *testing.T, ts time.Time, ls ...gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		t.Fatal(err)
	}
	p := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	p.Metadata().Timestamp = ts
	p.Metadata().CaptureLength = len(buf.Bytes())
	p.Metadata().Length = len(buf.Bytes())
	return p
}

func tcpPacket(t *testing.T, ts time.Time, srcMAC, dstMAC, srcIP, dstIP string, srcPort, dstPort uint16, payload string) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: mustMAC(t, srcMAC), DstMAC: mustMAC(t, dstMAC), EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.ParseIP(srcIP).To4(), DstIP: net.ParseIP(dstIP).To4(),
	}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort), ACK: true, PSH: true, Window: 1000}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	return buildPacket(t, ts, eth, ip, tcp, gopacket.Payload(payload))
}

func dhcpAck(t *testing.T, ts time.Time, serverMAC, serverIP, clientMAC, assignedIP string) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: mustMAC(t, serverMAC), DstMAC: mustMAC(t, clientMAC), EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.ParseIP(serverIP).To4(), DstIP: net.ParseIP(assignedIP).To4(),
	}
	udp := &layers.UDP{SrcPort: 67, DstPort: 68}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	dhcp := &layers.DHCPv4{
		Operation:    layers.DHCPOpReply,
		HardwareType: layers.LinkTypeEthernet,
		HardwareLen:  6,
		Xid:          0x1234abcd,
		YourClientIP: net.ParseIP(assignedIP).To4(),
		ClientHWAddr: mustMAC(t, clientMAC),
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeAck)}),
			layers.NewDHCPOption(layers.DHCPOptSubnetMask, []byte{255, 255, 255, 0}),
		},
	}
	return buildPacket(t, ts, eth, ip, udp, dhcp)
}

func assetByMAC(t *testing.T, tracker *Tracker, mac string) (ip, deviceType string, found bool) {
	t.Helper()
	for _, a := range tracker.Snapshot() {
		if a.MAC == mac {
			return a.IP, a.DeviceType, true
		}
	}
	return "", "", false
}

// Case: a device moves to a new address. The earlier address is kept and the
// later one is lost (guide section 5, WP4).
func TestRegressionStaleIP(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	tracker := NewTracker()
	tracker.Add(tcpPacket(t, timeZero, mac, "04:70:56:f8:63:87", "10.184.18.170", "10.184.18.1", 40000, 443, "x"))
	tracker.Add(tcpPacket(t, timeZero.Add(time.Minute), mac, "04:70:56:f8:63:87", "10.184.18.185", "10.184.18.1", 40000, 443, "x"))

	ip, _, found := assetByMAC(t, tracker, mac)
	if !found {
		t.Fatalf("device %s was not found", mac)
	}
	if ip != "10.184.18.185" {
		t.Errorf("current IP = %q, want the later address 10.184.18.185", ip)
	}
}

// Case: a public web server answers through the local router. The banner
// belongs to the remote server, not to the router (guide section 4, WP4).
func TestRegressionRoutedBannerDoesNotChangeGateway(t *testing.T) {
	const gateway = "02:aa:bb:cc:dd:01"
	tracker := NewTracker()
	tracker.Add(tcpPacket(t, timeZero, gateway, "02:11:22:33:44:55", "93.184.216.34", "192.168.1.50", 80, 40000,
		"HTTP/1.1 200 OK\r\nServer: App-webs/\r\n\r\n"))

	_, deviceType, found := assetByMAC(t, tracker, gateway)
	if !found {
		t.Fatalf("gateway %s was not found", gateway)
	}
	if deviceType != "router" {
		t.Errorf("gateway type = %q, want router (the camera banner belongs to the remote server)", deviceType)
	}
}

// Case: the capture starts after the client's DHCP request, so only the
// server's ACK is seen. The client must still be learned (guide section 6, WP5).
func TestRegressionDHCPAckOnly(t *testing.T) {
	const (
		server = "02:aa:bb:cc:dd:01"
		client = "02:11:22:33:44:99"
	)
	tracker := NewTracker()
	tracker.Add(dhcpAck(t, timeZero, server, "192.168.1.1", client, "192.168.1.50"))

	ip, _, found := assetByMAC(t, tracker, client)
	if !found {
		t.Fatalf("client %s was not learned from the DHCP ACK", client)
	}
	if ip != "192.168.1.50" {
		t.Errorf("client IP = %q, want the leased address 192.168.1.50", ip)
	}
}

func writeCapture(t *testing.T, path string, count int) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < count; i++ {
		p := tcpPacket(t, timeZero.Add(time.Duration(i)*time.Second), "02:11:22:33:44:55", "04:70:56:f8:63:87",
			"192.168.1.50", "192.168.1.1", 40000, 443, "payload payload payload")
		if err := w.WritePacket(p.Metadata().CaptureInfo, p.Data()); err != nil {
			t.Fatal(err)
		}
	}
}

// Case: a capture file cut off in the middle of a packet. The reader must
// report the problem instead of looking like a complete file.
func TestRegressionTruncatedFileIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "truncated.pcap")
	writeCapture(t, path, 3)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, info.Size()-10); err != nil {
		t.Fatal(err)
	}

	src, err := capture.NewPCAPSource(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	tracker := NewTracker()
	if err := tracker.Consume(src); err == nil {
		t.Error("Consume returned nil for a truncated file, want an error")
	}
	if got := len(tracker.Snapshot()); got != 1 {
		t.Errorf("devices before the cut = %d, want 1", got)
	}
}

type failingSource struct {
	packets []gopacket.Packet
	err     error
}

func (s *failingSource) Next() (gopacket.Packet, error) {
	if len(s.packets) == 0 {
		return nil, s.err
	}
	p := s.packets[0]
	s.packets = s.packets[1:]
	return p, nil
}

func (s *failingSource) Close() error { return nil }

// Case: the live source stops with an error after delivering packets. The
// tracker keeps what it learned and the error reaches the caller. The visible
// Stopped/Failed state for the viewer is part of WP3 and WP7.
func TestRegressionStoppedCaptureKeepsDevicesAndReportsError(t *testing.T) {
	stopErr := errors.New("interface went down")
	src := &failingSource{
		packets: []gopacket.Packet{
			tcpPacket(t, timeZero, "02:11:22:33:44:55", "04:70:56:f8:63:87", "192.168.1.50", "192.168.1.1", 40000, 443, "x"),
		},
		err: stopErr,
	}

	tracker := NewTracker()
	if err := tracker.Consume(src); !errors.Is(err, stopErr) {
		t.Errorf("Consume error = %v, want %v", err, stopErr)
	}
	if got := len(tracker.Snapshot()); got != 1 {
		t.Errorf("devices after the stop = %d, want 1", got)
	}
}

// WP4: the address a device used earlier stays visible as history, and a
// banner from a device on the local network is still used.
func TestIPHistoryAndLocalBanner(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	const router = "04:70:56:f8:63:87"
	tracker := NewTracker()
	tracker.Add(tcpPacket(t, timeZero, mac, router, "10.184.18.170", "10.184.18.1", 40000, 443, "x"))
	tracker.Add(tcpPacket(t, timeZero.Add(time.Minute), mac, router, "10.184.18.185", "10.184.18.1", 40000, 443, "x"))
	tracker.Add(tcpPacket(t, timeZero.Add(2*time.Minute), mac, router, "10.184.18.185", "10.184.18.1", 40001, 443, "x"))

	var got Asset
	for _, a := range tracker.Snapshot() {
		if a.MAC == mac {
			got = a
		}
	}
	if got.IP != "10.184.18.185" || len(got.PreviousIPs) != 1 || got.PreviousIPs[0] != "10.184.18.170" {
		t.Errorf("ip = %q, previous = %v, want 10.184.18.185 and [10.184.18.170]", got.IP, got.PreviousIPs)
	}

	cam := "02:99:99:99:99:99"
	tracker.Add(tcpPacket(t, timeZero, cam, mac, "192.168.1.60", "192.168.1.50", 80, 40000,
		"HTTP/1.1 200 OK\r\nServer: App-webs/\r\n\r\n"))
	if _, typ, _ := assetByMAC(t, tracker, cam); typ != "ip_camera" {
		t.Errorf("local banner type = %q, want ip_camera", typ)
	}
}

// WP5: the router option of a DHCP ACK gives the gateway address even if the
// gateway itself was never seen sending a private address.
func TestGatewayFromDHCPRouterOption(t *testing.T) {
	tracker := NewTracker()
	ack := dhcpAck(t, timeZero, "02:aa:bb:cc:dd:01", "192.168.1.1", "02:11:22:33:44:99", "192.168.1.50")
	tracker.Add(ack)
	if n := tracker.Network(); n.Gateway != "" {
		t.Errorf("gateway = %q before any router option, want empty", n.Gateway)
	}
	// The same ACK with a router option.
	d := ack.Layer(layers.LayerTypeDHCPv4).(*layers.DHCPv4)
	d.Options = append(d.Options, layers.NewDHCPOption(layers.DHCPOptRouter, []byte{192, 168, 1, 1}))
	if router, ok := DHCPRouter(ack); !ok || router != "192.168.1.1" {
		t.Fatalf("DHCPRouter = %q, %v", router, ok)
	}
	tracker.net().gatewayIP = "192.168.1.1"
	n := tracker.Network()
	if n.Gateway != "192.168.1.1" || n.Subnet != "192.168.1.0/24" {
		t.Errorf("network = %+v, want gateway 192.168.1.1 and subnet 192.168.1.0/24", n)
	}
}
