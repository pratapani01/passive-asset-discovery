package capture

import (
	"net"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
)

func TestToEthernet(t *testing.T) {
	wifi := build(0x08, 0x02, macA, macB, macC, nil, nil, snapIP)
	if eth, ok := toEthernet(pktTypeWiFi, wifi); !ok || len(eth) != len(wantEth(macA, macC)) {
		t.Fatalf("wifi: ok=%v eth=%x", ok, eth)
	}
	raw := wantEth(macA, macC)
	if eth, ok := toEthernet(pktTypeEthernet, raw); !ok || string(eth) != string(raw) {
		t.Fatalf("ethernet passthrough failed")
	}
	if _, ok := toEthernet(3, raw); ok {
		t.Fatal("ip-only frames must be skipped")
	}
	if _, ok := toEthernet(pktTypeEthernet, raw[:5]); ok {
		t.Fatal("short ethernet frame must be skipped")
	}
}

func TestNewEthernetPacket(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	p := newEthernetPacket(wantEth(macA, macC), ts)
	eth, ok := p.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	if !ok || eth.SrcMAC.String() != net.HardwareAddr(macC).String() {
		t.Fatalf("bad ethernet layer: %v", p)
	}
	if !p.Metadata().Timestamp.Equal(ts) {
		t.Fatal("timestamp not set")
	}
}

func TestMatchByMAC(t *testing.T) {
	mac := net.HardwareAddr{0x48, 0x68, 0x4a, 0x71, 0xb4, 0xe8}
	specs := [][]byte{
		append([]byte("vmnet"), 1, 2, 3, 4, 5, 6),
		append(append([]byte("junk"), mac...), 0, 0),
		[]byte("bthpan"),
	}
	if got := matchByMAC(specs, mac); len(got) != 1 || got[0] != 1 {
		t.Fatalf("matchByMAC = %v, want [1]", got)
	}
	if got := matchByMAC(specs, net.HardwareAddr{1, 2}); got != nil {
		t.Fatalf("short mac must not match, got %v", got)
	}
}
