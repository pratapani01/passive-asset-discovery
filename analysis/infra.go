package analysis

import (
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func ipOf(b []byte) (string, bool) {
	switch len(b) {
	case 4, 16:
		ip := net.IP(b)
		if !ip.IsUnspecified() {
			return ip.String(), true
		}
	}
	return "", false
}

// lldpID renders a chassis or port identifier. macType and netType are the
// subtype numbers that mean "MAC address" and "network address".
func lldpID(subtype byte, id []byte, macType, netType byte) string {
	switch {
	case subtype == macType && len(id) == 6:
		return net.HardwareAddr(id).String()
	case subtype == netType && len(id) > 1:
		if s, ok := ipOf(id[1:]); ok {
			return s
		}
		return ""
	}
	return cleanText(id, 80)
}

func lldpCaps(c layers.LLDPCapabilities) []string {
	var out []string
	add := func(on bool, name string) {
		if on {
			out = append(out, name)
		}
	}
	add(c.Other, "other")
	add(c.Repeater, "repeater")
	add(c.Bridge, "bridge")
	add(c.WLANAP, "wlan_ap")
	add(c.Router, "router")
	add(c.Phone, "phone")
	add(c.DocSis, "docsis")
	add(c.StationOnly, "station")
	return out
}

func cdpCaps(c layers.CDPCapabilities) []string {
	var out []string
	add := func(on bool, name string) {
		if on {
			out = append(out, name)
		}
	}
	add(c.L3Router, "router")
	add(c.TBBridge, "transparent_bridge")
	add(c.SPBridge, "source_route_bridge")
	add(c.L2Switch, "switch")
	add(c.IsHost, "host")
	add(c.IGMPFilter, "igmp_filter")
	add(c.L1Repeater, "repeater")
	add(c.IsPhone, "phone")
	add(c.RemotelyManaged, "remotely_managed")
	return out
}

// InfrastructureClue reads an LLDP or CDP announcement. The details describe
// the announcing chassis; they are kept apart from the MAC that sent the
// frame (a switch port) and do not by themselves decide the device type.
func InfrastructureClue(packet gopacket.Packet) (Infrastructure, bool) {
	if l, ok := packet.Layer(layers.LayerTypeLinkLayerDiscovery).(*layers.LinkLayerDiscovery); ok {
		inf := Infrastructure{
			Protocol:  "lldp",
			ChassisID: lldpID(byte(l.ChassisID.Subtype), l.ChassisID.ID, 4, 5),
			PortID:    lldpID(byte(l.PortID.Subtype), l.PortID.ID, 3, 4),
		}
		if info, ok := packet.Layer(layers.LayerTypeLinkLayerDiscoveryInfo).(*layers.LinkLayerDiscoveryInfo); ok {
			inf.PortDescription = cleanText([]byte(info.PortDescription), 80)
			inf.SystemName = cleanText([]byte(info.SysName), 64)
			inf.Description = cleanText([]byte(info.SysDescription), 200)
			inf.Supported = lldpCaps(info.SysCapabilities.SystemCap)
			inf.Enabled = lldpCaps(info.SysCapabilities.EnabledCap)
			if s, ok := ipOf(info.MgmtAddress.Address); ok &&
				(info.MgmtAddress.Subtype == layers.IANAAddressFamilyIPV4 || info.MgmtAddress.Subtype == layers.IANAAddressFamilyIPV6) {
				inf.ManagementIPs = append(inf.ManagementIPs, s)
			}
		}
		return inf, true
	}

	if info, ok := packet.Layer(layers.LayerTypeCiscoDiscoveryInfo).(*layers.CiscoDiscoveryInfo); ok {
		inf := Infrastructure{
			Protocol:      "cdp",
			SystemName:    cleanText([]byte(info.DeviceID), 64),
			PortID:        cleanText([]byte(info.PortID), 80),
			Model:         cleanText([]byte(info.Platform), 80),
			Description:   cleanText([]byte(info.Version), 200),
			Supported:     cdpCaps(info.Capabilities),
			ManagementIPs: nil,
		}
		if info.SysName != "" {
			inf.SystemName = cleanText([]byte(info.SysName), 64)
		}
		seen := map[string]bool{}
		for _, list := range [][]net.IP{info.MgmtAddresses, info.Addresses} {
			for _, ip := range list {
				if s, ok := ipOf(ip); ok && !seen[s] {
					seen[s] = true
					inf.ManagementIPs = append(inf.ManagementIPs, s)
				}
			}
		}
		return inf, true
	}
	return Infrastructure{}, false
}
