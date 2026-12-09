package analysis

import (
	"encoding/binary"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func tlv(kind int, value []byte) []byte {
	h := make([]byte, 2)
	binary.BigEndian.PutUint16(h, uint16(kind<<9|len(value)))
	return append(h, value...)
}

// Synthetic LLDP frame in the shape a switch sends: the chassis ID is a
// different MAC from the port MAC that sends the frame.
func lldpFrame(t *testing.T, srcMAC string, malformed bool) gopacket.Packet {
	return lldpFrameCaps(t, srcMAC, 0x0014, 0x0004, malformed)
}

// lldpFrameCaps announces the given system capabilities (LLDP bits: 0x04
// bridge, 0x08 WLAN access point, 0x10 router) and the enabled subset.
func lldpFrameCaps(t *testing.T, srcMAC string, supported, enabled uint16, malformed bool) gopacket.Packet {
	t.Helper()
	frame := append([]byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}, mustMAC(t, srcMAC)...)
	frame = append(frame, 0x88, 0xcc)

	chassis := append([]byte{4}, mustMAC(t, "00:d6:fe:37:00:00")...)
	body := tlv(1, chassis)
	body = append(body, tlv(2, append([]byte{5}, []byte("Gi1/0/24")...))...)
	body = append(body, tlv(3, []byte{0, 120})...)
	body = append(body, tlv(4, []byte("uplink to core"))...)
	body = append(body, tlv(5, []byte("SW-LAB-01"))...)
	body = append(body, tlv(6, []byte("lab switch"))...)
	body = append(body, tlv(7, []byte{byte(supported >> 8), byte(supported), byte(enabled >> 8), byte(enabled)})...)
	mgmt := []byte{5, 1, 10, 184, 10, 20, 2, 0, 0, 0, 1, 0}
	body = append(body, tlv(8, mgmt)...)
	if malformed {
		body = append(body, 0x0a, 0xff, 1, 2) // TLV claiming 255 bytes
	} else {
		body = append(body, 0, 0)
	}
	return gopacket.NewPacket(append(frame, body...), layers.LayerTypeEthernet, gopacket.Default)
}

// Guide A06: management IP, hostname and supported versus enabled
// capabilities are exposed, and the port MAC is not the chassis identity.
func TestLLDPInfrastructure(t *testing.T) {
	const port = "00:d6:fe:37:51:8f"
	tracker := NewTracker()
	tracker.Add(tcpPacket(t, timeZero, "02:11:22:33:44:55", "04:70:56:00:00:01", "192.168.1.5", "192.168.1.1", 1, 2, "x"))
	tracker.Add(lldpFrame(t, port, false))

	a, found := assetFor(t, tracker, port)
	if !found || a.Infrastructure == nil {
		t.Fatalf("no infrastructure details for %s: %+v", port, a)
	}
	inf := a.Infrastructure
	if inf.Protocol != "lldp" || inf.Frame != 2 {
		t.Errorf("protocol = %q frame = %d, want lldp and frame 2", inf.Protocol, inf.Frame)
	}
	if len(inf.ManagementIPs) != 1 || inf.ManagementIPs[0] != "10.184.10.20" {
		t.Errorf("management ips = %v", inf.ManagementIPs)
	}
	if inf.SystemName != "SW-LAB-01" || a.Hostname != "SW-LAB-01" {
		t.Errorf("system name = %q hostname = %q", inf.SystemName, a.Hostname)
	}
	if inf.ChassisID != "00:d6:fe:37:00:00" || inf.PortID != "Gi1/0/24" || inf.ChassisID == a.MAC {
		t.Errorf("chassis = %q port = %q, want chassis kept apart from port MAC %s", inf.ChassisID, inf.PortID, a.MAC)
	}
	if len(inf.Supported) != 2 || len(inf.Enabled) != 1 || inf.Enabled[0] != "bridge" {
		t.Errorf("supported = %v enabled = %v", inf.Supported, inf.Enabled)
	}
	if a.IP != "" {
		t.Errorf("the management address was given to the port MAC as its IP: %q", a.IP)
	}
}

func TestLLDPMalformedFrameDoesNotPanic(t *testing.T) {
	tracker := NewTracker()
	tracker.Add(lldpFrame(t, "00:d6:fe:37:51:8f", true))
	// Whatever was decoded, the tracker must stay usable.
	tracker.Snapshot()
}

// Synthetic CDP frame: Ethernet length, LLC, SNAP (Cisco, 0x2000), CDP.
func cdpFrame(t *testing.T, srcMAC string) gopacket.Packet {
	t.Helper()
	cdpTLV := func(kind int, v []byte) []byte {
		h := make([]byte, 4)
		binary.BigEndian.PutUint16(h, uint16(kind))
		binary.BigEndian.PutUint16(h[2:], uint16(len(v)+4))
		return append(h, v...)
	}
	body := []byte{2, 180, 0, 0} // version, ttl, checksum (not verified)
	body = append(body, cdpTLV(1, []byte("SW-LAB-01"))...)
	// one address: protocol type NLPID (1), length 1, 0xCC (IP), address length 4
	addr := []byte{0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 10, 184, 10, 20}
	body = append(body, cdpTLV(2, addr)...)
	body = append(body, cdpTLV(3, []byte("GigabitEthernet1/0/24"))...)
	body = append(body, cdpTLV(4, []byte{0, 0, 0, 0x28})...) // switch + igmp
	body = append(body, cdpTLV(6, []byte("cisco C9300-48UXM"))...)

	llc := []byte{0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00}
	payload := append(llc, body...)
	frame := append([]byte{0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc}, mustMAC(t, srcMAC)...)
	frame = append(frame, byte(len(payload)>>8), byte(len(payload)))
	return gopacket.NewPacket(append(frame, payload...), layers.LayerTypeEthernet, gopacket.Default)
}

func TestCDPInfrastructure(t *testing.T) {
	const port = "00:d6:fe:37:51:8f"
	tracker := NewTracker()
	tracker.Add(cdpFrame(t, port))
	a, found := assetFor(t, tracker, port)
	if !found || a.Infrastructure == nil {
		t.Fatalf("no CDP details: %+v", a)
	}
	inf := a.Infrastructure
	if inf.Protocol != "cdp" || inf.Model != "cisco C9300-48UXM" || inf.SystemName != "SW-LAB-01" {
		t.Errorf("unexpected CDP details: %+v", inf)
	}
	if len(inf.ManagementIPs) != 1 || inf.ManagementIPs[0] != "10.184.10.20" {
		t.Errorf("management ips = %v", inf.ManagementIPs)
	}
	hasSwitch := false
	for _, c := range inf.Supported {
		if c == "router" {
			t.Errorf("capabilities %v claim router, the frame announced switch", inf.Supported)
		}
		if c == "switch" {
			hasSwitch = true
		}
	}
	if !hasSwitch {
		t.Errorf("capabilities = %v, want switch", inf.Supported)
	}
}
