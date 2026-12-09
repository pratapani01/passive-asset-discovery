package capture

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// A pcapng file that mixes Ethernet with another link type must fail when it
// reaches a packet it cannot read, not silently skip the unreadable part.
func TestPCAPNGMixedLinkTypesFail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mixed.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	wifi, err := w.AddInterface(pcapgo.NgInterface{Name: "wlan0", LinkType: layers.LinkTypeIEEE80211Radio, SnapLength: 65535})
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	ts := time.Unix(1700000000, 0)
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: 60, Length: 60, InterfaceIndex: 0}, frame); err != nil {
		t.Fatal(err)
	}
	if err := w.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: 60, Length: 60, InterfaceIndex: wifi}, frame); err != nil {
		t.Fatal(err)
	}
	w.Flush()
	f.Close()

	src, err := NewPCAPSource(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.Next(); err != nil {
		t.Fatalf("first (Ethernet) packet: %v", err)
	}
	if _, err := src.Next(); !errors.Is(err, ErrUnsupportedLinkType) {
		t.Fatalf("second packet err = %v, want ErrUnsupportedLinkType", err)
	}
}

func TestPCAPUnsupportedLinkTypeAtOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wifi.pcap")
	f, _ := os.Create(path)
	if err := pcapgo.NewWriter(f).WriteFileHeader(65535, layers.LinkTypeIEEE80211Radio); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := NewPCAPSource(path); !errors.Is(err, ErrUnsupportedLinkType) {
		t.Fatalf("err = %v, want ErrUnsupportedLinkType", err)
	}
}

// A valid file with no packets is an empty capture, not an error.
func TestPCAPEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.pcap")
	f, _ := os.Create(path)
	if err := pcapgo.NewWriter(f).WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	f.Close()
	src, err := NewPCAPSource(path)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.Next(); err == nil {
		t.Fatal("expected EOF on an empty capture")
	}
}
