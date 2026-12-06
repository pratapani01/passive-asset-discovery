package analysis

import (
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// VLAN says what is known about the VLAN of a frame. The three states differ:
// "tagged" (ID is set), "untagged" (the capture shows frames without a tag) and
// "unknown" (the capture cannot tell, for example a Wi-Fi adapter that removes
// tags before the frame is delivered).
type VLAN struct {
	State string `json:"state"`
	ID    uint16 `json:"id,omitempty"`
}

const (
	VLANTagged   = "tagged"
	VLANUntagged = "untagged"
	VLANUnknown  = "unknown"
)

func (v VLAN) String() string {
	switch v.State {
	case VLANTagged:
		return fmt.Sprintf("vlan:%d", v.ID)
	case VLANUntagged:
		return "untagged"
	}
	return "vlan:unknown"
}

// scopeKey is where an address was observed: a capture interface and a VLAN.
// The same MAC address in two scopes is two records.
type scopeKey struct {
	Iface string
	VLAN  VLAN
}

type devKey struct {
	scopeKey
	MAC string
}

func (k devKey) id() string {
	return k.Iface + "/" + k.VLAN.String() + "/" + k.MAC
}

// defaultScope is used before any packet is read and for sources that do not
// name their interface.
var defaultScope = scopeKey{Iface: "if0", VLAN: VLAN{State: VLANUntagged}}

// SetCapture tells the tracker how to name the capture interface of a packet
// and whether the capture can see VLAN tags at all. Without it every packet is
// on interface "if<index>" and VLAN tags are read from the frames.
func (t *Tracker) SetCapture(interfaceID func(gopacket.Packet) string, vlanVisible bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ifaceFn = interfaceID
	t.vlanVisible = vlanVisible
}

func (t *Tracker) scopeOf(p gopacket.Packet) scopeKey {
	iface := fmt.Sprintf("if%d", p.Metadata().InterfaceIndex)
	if t.ifaceFn != nil {
		iface = t.ifaceFn(p)
	}
	sk := scopeKey{Iface: iface}
	switch {
	case !t.vlanVisible:
		sk.VLAN = VLAN{State: VLANUnknown}
	default:
		// The outermost tag identifies the VLAN. VLAN 0 is only a priority tag.
		if tag, ok := p.Layer(layers.LayerTypeDot1Q).(*layers.Dot1Q); ok && tag.VLANIdentifier != 0 {
			sk.VLAN = VLAN{State: VLANTagged, ID: tag.VLANIdentifier}
		} else {
			sk.VLAN = VLAN{State: VLANUntagged}
		}
	}
	return sk
}
