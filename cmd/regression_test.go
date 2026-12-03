package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Command-level regression case (guide WP1). The analysis cases live in
// analysis/regression_test.go. Reproduce all known bugs with:
//
//	RUN_KNOWN_BUGS=1 go test ./analysis ./cmd -run Regression
func TestRegressionTruncatedFileExitCode(t *testing.T) {
	if os.Getenv("RUN_KNOWN_BUGS") == "" {
		t.Skip("known bug, to be fixed in WP8; run with RUN_KNOWN_BUGS=1 to reproduce")
	}

	path := filepath.Join(t.TempDir(), "truncated.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	copy(frame, []byte{0x04, 0x70, 0x56, 0xf8, 0x63, 0x87, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00})
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(frame), Length: len(frame)}
	for i := 0; i < 3; i++ {
		if err := w.WritePacket(ci, frame); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, info.Size()-10); err != nil {
		t.Fatal(err)
	}

	if err := exec.Command("go", "run", ".", "-no-web", path).Run(); err == nil {
		t.Error("exit status 0 for a truncated file, want a failing exit code or an explicit partial-results mode")
	}
}
