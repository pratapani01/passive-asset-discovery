package capture

import (
	"bytes"
	"testing"
)

var (
	macA   = []byte{0x02, 0, 0, 0, 0, 0xAA} // station
	macB   = []byte{0x02, 0, 0, 0, 0, 0xBB} // access point
	macC   = []byte{0x02, 0, 0, 0, 0, 0xCC} // other host
	snapIP = []byte{0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x00}
	ipBody = []byte{0x45, 0, 0, 20}
)

func build(fc0, fc1 byte, a1, a2, a3, a4, qos []byte, llc []byte) []byte {
	f := []byte{fc0, fc1, 0, 0}
	f = append(f, a1...)
	f = append(f, a2...)
	f = append(f, a3...)
	f = append(f, 0, 0)
	f = append(f, a4...)
	f = append(f, qos...)
	f = append(f, llc...)
	return append(f, ipBody...)
}

func wantEth(da, sa []byte) []byte {
	out := append(append([]byte{}, da...), sa...)
	out = append(out, 0x08, 0x00)
	return append(out, ipBody...)
}

func TestDot11FromDS(t *testing.T) {
	// AP -> station: addr1 = DA, addr2 = BSSID, addr3 = SA
	f := build(0x08, 0x02, macA, macB, macC, nil, nil, snapIP)
	got, err := Dot11ToEthernet(f)
	if err != nil || !bytes.Equal(got, wantEth(macA, macC)) {
		t.Fatalf("got %x err %v", got, err)
	}
}

func TestDot11ToDSQoS(t *testing.T) {
	// station -> AP, QoS data: addr1 = BSSID, addr2 = SA, addr3 = DA
	f := build(0x88, 0x01, macB, macA, macC, nil, []byte{0, 0}, snapIP)
	got, err := Dot11ToEthernet(f)
	if err != nil || !bytes.Equal(got, wantEth(macC, macA)) {
		t.Fatalf("got %x err %v", got, err)
	}
}

func TestDot11FourAddress(t *testing.T) {
	f := build(0x08, 0x03, macB, macB, macC, macA, nil, snapIP)
	got, err := Dot11ToEthernet(f)
	if err != nil || !bytes.Equal(got, wantEth(macC, macA)) {
		t.Fatalf("got %x err %v", got, err)
	}
}

func TestDot11HTControl(t *testing.T) {
	f := build(0x88, 0x81, macB, macA, macC, nil, []byte{0, 0, 1, 2, 3, 4}, snapIP)
	got, err := Dot11ToEthernet(f)
	if err != nil || !bytes.Equal(got, wantEth(macC, macA)) {
		t.Fatalf("got %x err %v", got, err)
	}
}

func TestDot11Skipped(t *testing.T) {
	cases := map[string][]byte{
		"management": build(0x80, 0x00, macA, macB, macC, nil, nil, snapIP),
		"null data":  build(0x48, 0x01, macB, macA, macC, nil, nil, snapIP),
		"protected":  build(0x08, 0x42, macA, macB, macC, nil, nil, snapIP),
		"amsdu":      build(0x88, 0x01, macB, macA, macC, nil, []byte{0x80, 0}, snapIP),
		"not snap":   build(0x08, 0x02, macA, macB, macC, nil, nil, make([]byte, 8)),
		"too short":  {0x08, 0x02, 0, 0},
	}
	for name, f := range cases {
		if _, err := Dot11ToEthernet(f); err != ErrNotDataFrame {
			t.Errorf("%s: err = %v, want ErrNotDataFrame", name, err)
		}
	}
}

// FuzzDot11ToEthernet: any bytes must give an error or a valid Ethernet frame,
// never a panic. Run with:
//
//	go test ./capture -run xxx -fuzz FuzzDot11ToEthernet -fuzztime 30s
func FuzzDot11ToEthernet(f *testing.F) {
	f.Add(build(0x88, 0x01, macB, macA, macC, nil, []byte{0, 0}, snapIP))
	f.Add([]byte{0x08, 0x03})
	f.Fuzz(func(t *testing.T, data []byte) {
		if eth, err := Dot11ToEthernet(data); err == nil && len(eth) < 14 {
			t.Fatalf("converted frame is %d bytes", len(eth))
		}
	})
}
