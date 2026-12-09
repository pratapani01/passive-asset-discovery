package capture

import (
	"encoding/binary"
	"errors"
)

// ErrNotDataFrame is returned for 802.11 frames that carry no IP/ARP payload
// (management, control, null data, A-MSDU, unsupported LLC).
var ErrNotDataFrame = errors.New("not a convertible 802.11 data frame")

const (
	dot11TypeData   = 2
	dot11FlagToDS   = 0x01
	dot11FlagFromDS = 0x02
	dot11FlagProt   = 0x40
	dot11FlagOrder  = 0x80
)

// Dot11ToEthernet converts a decrypted 802.11 data frame (as delivered by the
// Windows Packet Monitor) into an Ethernet II frame so the rest of the
// pipeline stays unchanged. Frames that cannot carry a device identity or an
// IP/ARP payload return ErrNotDataFrame.
func Dot11ToEthernet(frame []byte) ([]byte, error) {
	if len(frame) < 24 {
		return nil, ErrNotDataFrame
	}
	fc0, fc1 := frame[0], frame[1]
	ftype := (fc0 >> 2) & 0x03
	subtype := fc0 >> 4
	if ftype != dot11TypeData {
		return nil, ErrNotDataFrame
	}
	// Null / CF-poll style frames (subtype bit 2 set) have no payload.
	if subtype&0x04 != 0 {
		return nil, ErrNotDataFrame
	}
	// Still encrypted: payload is not LLC, nothing useful to read.
	if fc1&dot11FlagProt != 0 {
		return nil, ErrNotDataFrame
	}

	toDS := fc1&dot11FlagToDS != 0
	fromDS := fc1&dot11FlagFromDS != 0
	addr1, addr2, addr3 := frame[4:10], frame[10:16], frame[16:22]

	var da, sa []byte
	hdr := 24
	switch {
	case !toDS && !fromDS:
		da, sa = addr1, addr2
	case !toDS && fromDS:
		da, sa = addr1, addr3
	case toDS && !fromDS:
		da, sa = addr3, addr2
	default:
		if len(frame) < 30 {
			return nil, ErrNotDataFrame
		}
		da, sa = addr3, frame[24:30]
		hdr += 6
	}
	if subtype&0x08 != 0 { // QoS data
		if len(frame) < hdr+2 {
			return nil, ErrNotDataFrame
		}
		// A-MSDU subframes are not a single LLC packet (QoS bit 7).
		if frame[hdr]&0x80 != 0 {
			return nil, ErrNotDataFrame
		}
		hdr += 2
		if fc1&dot11FlagOrder != 0 {
			hdr += 4 // HT control
		}
	}

	if len(frame) < hdr+8 {
		return nil, ErrNotDataFrame
	}
	llc := frame[hdr : hdr+8]
	if llc[0] != 0xAA || llc[1] != 0xAA || llc[2] != 0x03 {
		return nil, ErrNotDataFrame
	}
	payload := frame[hdr+8:]

	out := make([]byte, 14+len(payload))
	copy(out[0:6], da)
	copy(out[6:12], sa)
	binary.BigEndian.PutUint16(out[12:14], binary.BigEndian.Uint16(llc[6:8]))
	copy(out[14:], payload)
	return out, nil
}
