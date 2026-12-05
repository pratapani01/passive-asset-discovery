package analysis

import (
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// IPv6Binding says that a MAC address uses an IPv6 address, and what proved it.
type IPv6Binding struct {
	MAC      string
	IP       string
	Evidence string
}

func optionMAC(opts layers.ICMPv6Options, kind layers.ICMPv6Opt) (net.HardwareAddr, bool) {
	for _, o := range opts {
		if o.Type == kind && len(o.Data) == 6 {
			mac := net.HardwareAddr(o.Data)
			if validSenderMAC(mac) {
				return mac, true
			}
		}
	}
	return nil, false
}

func usableIPv6(ip net.IP) bool {
	return len(ip) == net.IPv6len && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback()
}

// IPv6Clues returns the IPv6 addresses a packet proves for a MAC address.
//
//   - A link-local source (fe80::/10) is never routed, so the frame's sender
//     owns it.
//   - A global or unique-local source is not attributed to the frame's sender,
//     because a router forwards other hosts' packets. It is only used when
//     neighbor discovery names the MAC that owns it.
//   - An unspecified source (::), such as a duplicate-address probe, proves
//     nothing and is ignored.
func IPv6Clues(packet gopacket.Packet) []IPv6Binding {
	var out []IPv6Binding

	eth, hasEth := packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip6, hasIP := packet.Layer(layers.LayerTypeIPv6).(*layers.IPv6)

	if hasEth && hasIP && validSenderMAC(eth.SrcMAC) && usableIPv6(ip6.SrcIP) && ip6.SrcIP.IsLinkLocalUnicast() {
		out = append(out, IPv6Binding{eth.SrcMAC.String(), ip6.SrcIP.String(), "ipv6 link-local source"})
	}

	if hasIP && usableIPv6(ip6.SrcIP) {
		if ns, ok := packet.Layer(layers.LayerTypeICMPv6NeighborSolicitation).(*layers.ICMPv6NeighborSolicitation); ok {
			if mac, ok := optionMAC(ns.Options, layers.ICMPv6OptSourceAddress); ok {
				out = append(out, IPv6Binding{mac.String(), ip6.SrcIP.String(), "ipv6 address (neighbor solicitation)"})
			}
		}
		if ra, ok := packet.Layer(layers.LayerTypeICMPv6RouterAdvertisement).(*layers.ICMPv6RouterAdvertisement); ok {
			if mac, ok := optionMAC(ra.Options, layers.ICMPv6OptSourceAddress); ok && ip6.SrcIP.IsLinkLocalUnicast() {
				out = append(out, IPv6Binding{mac.String(), ip6.SrcIP.String(), "ipv6 address (router advertisement)"})
			}
		}
	}

	if na, ok := packet.Layer(layers.LayerTypeICMPv6NeighborAdvertisement).(*layers.ICMPv6NeighborAdvertisement); ok && usableIPv6(na.TargetAddress) {
		if mac, ok := optionMAC(na.Options, layers.ICMPv6OptTargetAddress); ok {
			out = append(out, IPv6Binding{mac.String(), na.TargetAddress.String(), "ipv6 address (neighbor advertisement)"})
		}
	}
	return out
}
