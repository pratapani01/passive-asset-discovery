package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"passive-asset-discovery/analysis"
	"passive-asset-discovery/capture"
)

type vlanFrame struct {
	vlan   uint16 // 0 = no tag
	srcMAC string
	srcIP  string
	offset time.Duration
}

func tcpFrame(t *testing.T, f vlanFrame) []byte {
	t.Helper()
	srcMAC, _ := net.ParseMAC(f.srcMAC)
	dstMAC, _ := net.ParseMAC("04:70:56:00:00:01")
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}
	stack := []gopacket.SerializableLayer{eth}
	if f.vlan != 0 {
		eth.EthernetType = layers.EthernetTypeDot1Q
		stack = append(stack, &layers.Dot1Q{VLANIdentifier: f.vlan, Type: layers.EthernetTypeIPv4})
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.ParseIP(f.srcIP).To4(), DstIP: net.ParseIP("192.168.0.1").To4()}
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 443, SYN: true, Window: 1000}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	stack = append(stack, ip, tcp)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, stack...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writePCAP(t *testing.T, frames []vlanFrame) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "two-vlans.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1700000000, 0)
	for _, fr := range frames {
		data := tcpFrame(t, fr)
		ci := gopacket.CaptureInfo{Timestamp: base.Add(fr.offset), CaptureLength: len(data), Length: len(data)}
		if err := w.WritePacket(ci, data); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	if out := os.Getenv("SAMPLE_PCAP_OUT"); out != "" { // keep the input for manual runs
		b, _ := os.ReadFile(path)
		_ = os.WriteFile(out, b, 0o644)
	}
	return path
}

func get(t *testing.T, mux http.Handler, path string) []byte {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	if rec.Code != 200 {
		t.Fatalf("GET %s = %d", path, rec.Code)
	}
	return rec.Body.Bytes()
}

// Sir's case "same MAC on two VLANs": one MAC on VLAN 10 and VLAN 20, a
// different IP on each. /v2/assets.json must show two records; /assets.json
// must stay readable by an existing client.
func TestSameMACOnTwoVLANs(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	frames := []vlanFrame{
		{10, mac, "192.168.10.20", 0},
		{20, mac, "192.168.20.30", time.Second},
		{10, mac, "192.168.10.20", 2 * time.Second},
	}
	path := writePCAP(t, frames)

	src, err := capture.NewPCAPSource(path)
	if err != nil {
		t.Fatal(err)
	}
	tracker := analysis.NewTracker()
	tracker.SetCapture(func(p gopacket.Packet) string {
		return fmt.Sprintf("file:if%d", p.Metadata().InterfaceIndex)
	}, true)
	if err := tracker.Consume(src); err != nil {
		t.Fatal(err)
	}
	src.Close()
	mux := newMux(tracker, nil)

	t.Log("INPUT (3 frames, Ethernet + 802.1Q + IPv4 + TCP):")
	for i, f := range frames {
		t.Logf("  frame %d  t+%v  vlan %d  src %s  ip %s", i+1, f.offset, f.vlan, f.srcMAC, f.srcIP)
	}

	// ---- /v2/assets.json
	v2Body := get(t, mux, "/v2/assets.json")
	t.Logf("GET /v2/assets.json:\n%s", v2Body)
	var v2 analysis.AssetsV2
	if err := json.Unmarshal(v2Body, &v2); err != nil {
		t.Fatal(err)
	}
	if v2.Version != 2 || len(v2.Devices) != 2 {
		t.Fatalf("version %d with %d records, want version 2 with 2 records", v2.Version, len(v2.Devices))
	}
	byVLAN := map[uint16]analysis.DeviceV2{}
	for _, d := range v2.Devices {
		if d.MAC != mac || d.Scope.VLAN.State != analysis.VLANTagged {
			t.Fatalf("unexpected record %+v", d)
		}
		byVLAN[d.Scope.VLAN.ID] = d
	}
	if d := byVLAN[10]; d.Addresses.IPv4 == nil || d.Addresses.IPv4.Current != "192.168.10.20" || len(d.Addresses.IPv4.History) != 0 {
		t.Errorf("VLAN 10 record = %+v", d.Addresses)
	}
	if d := byVLAN[20]; d.Addresses.IPv4 == nil || d.Addresses.IPv4.Current != "192.168.20.30" || len(d.Addresses.IPv4.History) != 0 {
		t.Errorf("VLAN 20 record = %+v", d.Addresses)
	}
	if byVLAN[10].ID == byVLAN[20].ID {
		t.Errorf("both records have the id %q", byVLAN[10].ID)
	}
	if len(v2.Networks) != 2 {
		t.Errorf("%d networks, want one per VLAN", len(v2.Networks))
	}

	// ---- /assets.json (version 1): original fields, original shape
	v1Body := get(t, mux, "/assets.json")
	t.Logf("GET /assets.json:\n%s", v1Body)
	var generic []map[string]any
	if err := json.Unmarshal(v1Body, &generic); err != nil {
		t.Fatal(err)
	}
	if len(generic) != 1 {
		t.Fatalf("/assets.json has %d records for one MAC, want 1 (one record per MAC)", len(generic))
	}
	for _, field := range []string{"ip", "mac", "vendor", "device_type", "confidence", "evidence", "first_seen", "last_seen"} {
		if _, ok := generic[0][field]; !ok {
			t.Errorf("/assets.json lost the field %q", field)
		}
	}
	// Evidence stays a list of strings, as before.
	for _, e := range generic[0]["evidence"].([]any) {
		if _, ok := e.(string); !ok {
			t.Errorf("evidence entry %v is not a string", e)
		}
	}
	// The record shown is the one seen last (frame 3, VLAN 10).
	if generic[0]["ip"] != "192.168.10.20" {
		t.Errorf("/assets.json ip = %v, want 192.168.10.20 (most recently seen scope)", generic[0]["ip"])
	}
}

// Untagged frames are a different scope from tagged ones, and a capture that
// cannot see tags reports "unknown", never "untagged".
func TestVLANUntaggedAndUnknownAreDistinct(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	path := writePCAP(t, []vlanFrame{
		{0, mac, "192.168.1.20", 0},
		{30, mac, "192.168.30.20", time.Second},
	})
	run := func(visible bool) analysis.AssetsV2 {
		src, err := capture.NewPCAPSource(path)
		if err != nil {
			t.Fatal(err)
		}
		defer src.Close()
		tracker := analysis.NewTracker()
		tracker.SetCapture(func(gopacket.Packet) string { return "x" }, visible)
		if err := tracker.Consume(src); err != nil {
			t.Fatal(err)
		}
		return tracker.SnapshotV2()
	}

	seen := run(true)
	if len(seen.Devices) != 2 {
		t.Fatalf("tags visible: %d records, want 2", len(seen.Devices))
	}
	states := map[string]bool{}
	for _, d := range seen.Devices {
		states[d.Scope.VLAN.State] = true
	}
	if !states[analysis.VLANUntagged] || !states[analysis.VLANTagged] {
		t.Errorf("states = %v, want untagged and tagged", states)
	}

	hidden := run(false)
	if len(hidden.Devices) != 1 || hidden.Devices[0].Scope.VLAN.State != analysis.VLANUnknown {
		t.Errorf("tags not visible: %+v, want one record with vlan unknown", hidden.Devices)
	}
}
