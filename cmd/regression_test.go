package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Command-level regression case (guide WP1, fixed in WP8). The analysis cases
// live in analysis/regression_test.go.
func TestRegressionTruncatedFileExitCode(t *testing.T) {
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

func truncatedFile(t *testing.T) string {
	t.Helper()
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
	info, _ := os.Stat(path)
	if err := os.Truncate(path, info.Size()-10); err != nil {
		t.Fatal(err)
	}
	return path
}

// With -allow-partial the same file gives the devices read so far, and says
// it is partial on stderr.
func TestAllowPartialKeepsDevicesAndWarns(t *testing.T) {
	cmd := exec.Command("go", "run", ".", "-no-web", "-allow-partial", truncatedFile(t))
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("exit with -allow-partial: %v\n%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "04:70:56:f8:63:87") && !strings.Contains(stdout.String(), "02:11:22:33:44:55") {
		t.Errorf("no devices in the partial output: %s", stdout.String())
	}
	if !strings.Contains(stderr.String(), "partial") {
		t.Errorf("partial result not reported: %q", stderr.String())
	}
}

// A file with another link type must fail, not look like an empty network.
func TestUnsupportedLinkTypeFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wifi.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := pcapgo.NewWriter(f).WriteFileHeader(65535, layers.LinkTypeIEEE80211Radio); err != nil {
		t.Fatal(err)
	}
	f.Close()
	out, err := exec.Command("go", "run", ".", "-no-web", path).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "unsupported link type") {
		t.Errorf("err = %v, output = %q, want a failure naming the unsupported link type", err, out)
	}
}
