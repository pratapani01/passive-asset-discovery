package analysis

import (
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// FuzzTrackerAdd feeds arbitrary bytes as an Ethernet frame. The tracker must
// never panic and must keep a usable snapshot. Run with:
//
//	go test ./analysis -run xxx -fuzz FuzzTrackerAdd -fuzztime 30s
func FuzzTrackerAdd(f *testing.F) {
	seeds := [][]byte{
		{},
		{0x01, 0x80, 0xc2, 0, 0, 0x0e, 0, 0xd6, 0xfe, 0x37, 0x51, 0x8f, 0x88, 0xcc, 0x0a, 0xff, 1, 2},
		{0x33, 0x33, 0, 0, 0, 1, 2, 0x11, 0x22, 0x33, 0x44, 0x55, 0x86, 0xdd, 0x60},
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00, 0x45, 0, 0, 20},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			p := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
			p.Metadata().Timestamp = time.Unix(1700000000, 0)
			tr := NewTracker()
			tr.Add(p)
			tr.Add(p)
			tr.Snapshot()
			tr.Network()
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("hang on input %x", data)
		}
	})
}
