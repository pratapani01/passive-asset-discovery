package capture

import (
	"bytes"
	"errors"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// PermissionError means the operating system refused the capture because the
// program lacks the needed rights (for example, not run as Administrator).
type PermissionError struct{ Err error }

func (e *PermissionError) Error() string { return e.Err.Error() }
func (e *PermissionError) Unwrap() error { return e.Err }

// IsPermission reports whether err is, or wraps, a PermissionError.
func IsPermission(err error) bool {
	var pe *PermissionError
	return errors.As(err, &pe)
}

// Packet types reported by the Windows Packet Monitor.
const (
	pktTypeEthernet = 1
	pktTypeWiFi     = 2
)

// toEthernet turns a captured frame into an Ethernet frame. ok is false for
// frames that carry nothing the analysis can use.
func toEthernet(packetType uint16, raw []byte) (frame []byte, ok bool) {
	switch packetType {
	case pktTypeEthernet:
		if len(raw) < 14 {
			return nil, false
		}
		return append([]byte(nil), raw...), true
	case pktTypeWiFi:
		eth, err := Dot11ToEthernet(raw)
		return eth, err == nil
	}
	return nil, false
}

func newEthernetPacket(frame []byte, ts time.Time) gopacket.Packet {
	p := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.NoCopy)
	m := p.Metadata()
	m.Timestamp = ts
	m.CaptureLength = len(frame)
	m.Length = len(frame)
	return p
}

// matchByMAC returns the indexes of the specs that contain mac. Each spec is
// the raw bytes of one data source description.
func matchByMAC(specs [][]byte, mac net.HardwareAddr) []int {
	if len(mac) != 6 {
		return nil
	}
	var hits []int
	for i, s := range specs {
		if bytes.Contains(s, mac) {
			hits = append(hits, i)
		}
	}
	return hits
}

// countingSource reports every packet of a wrapped source to a StatusTracker,
// including the ones the decoder could not read.
type countingSource struct {
	PacketSource
	st *StatusTracker
}

// NewCountingSource wraps src so its packets are counted in st.
func NewCountingSource(src PacketSource, st *StatusTracker) PacketSource {
	return countingSource{PacketSource: src, st: st}
}

func (c countingSource) Next() (gopacket.Packet, error) {
	p, err := c.PacketSource.Next()
	if err == nil {
		c.st.Packet()
		if p.ErrorLayer() != nil {
			c.st.Undecodable()
		}
	}
	return p, err
}

func (c countingSource) Diagnostics() string {
	if d, ok := c.PacketSource.(interface{ Diagnostics() string }); ok {
		return d.Diagnostics()
	}
	return ""
}

// LiveShowsVLANTags says whether the live capture on this platform delivers
// frames with their 802.1Q tag. The Windows Wi-Fi capture does not, so the
// VLAN of a live frame there is unknown, not untagged. The tshark path
// (Linux and macOS) is legacy and unverified, so it is treated the same way.
const LiveShowsVLANTags = false
