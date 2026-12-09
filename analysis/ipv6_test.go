package analysis

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func ipv6Packet(t *testing.T, srcMAC, srcIP, dstIP string, icmp gopacket.SerializableLayer, typ uint8) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: mustMAC(t, srcMAC), DstMAC: mustMAC(t, "33:33:00:00:00:01"), EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolICMPv6, SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP)}
	hdr := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(typ, 0)}
	if err := hdr.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	return buildPacket(t, timeZero, eth, ip, hdr, icmp)
}

func neighborSolicitation(t *testing.T, srcMAC, srcIP, target string, withOption bool) gopacket.Packet {
	ns := &layers.ICMPv6NeighborSolicitation{TargetAddress: net.ParseIP(target)}
	if withOption {
		ns.Options = layers.ICMPv6Options{{Type: layers.ICMPv6OptSourceAddress, Data: mustMAC(t, srcMAC)}}
	}
	return ipv6Packet(t, srcMAC, srcIP, "ff02::1:ff00:1", ns, layers.ICMPv6TypeNeighborSolicitation)
}

func assetFor(t *testing.T, tracker *Tracker, mac string) (Asset, bool) {
	t.Helper()
	for _, a := range tracker.Snapshot() {
		if a.MAC == mac {
			return a, true
		}
	}
	return Asset{}, false
}

// Guide A05: a valid IPv6 address is kept, an unspecified-address probe does
// not create a binding.
func TestIPv6LinkLocalAndDuplicateProbe(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	tracker := NewTracker()
	tracker.Add(neighborSolicitation(t, mac, "::", "fe80::1", false)) // DAD probe
	if a, _ := assetFor(t, tracker, mac); len(a.IPv6) != 0 {
		t.Fatalf("unspecified-source probe created a binding: %v", a.IPv6)
	}

	tracker.Add(neighborSolicitation(t, mac, "fe80::211:22ff:fe33:4455", "fe80::1", false))
	a, found := assetFor(t, tracker, mac)
	if !found || len(a.IPv6) != 1 || a.IPv6[0] != "fe80::211:22ff:fe33:4455" {
		t.Fatalf("ipv6 = %v, want the link-local address", a.IPv6)
	}
}

// A router forwarding a packet from a global address must not own it.
func TestIPv6GlobalSourceNotOwnedByRouter(t *testing.T) {
	const router = "02:aa:bb:cc:dd:01"
	tracker := NewTracker()
	tracker.Add(neighborSolicitation(t, router, "2001:db8::99", "2001:db8::1", false))
	if a, _ := assetFor(t, tracker, router); len(a.IPv6) != 0 {
		t.Fatalf("router was given a global address it only forwarded: %v", a.IPv6)
	}
}

// Neighbor discovery names the owner of a global address explicitly.
func TestIPv6GlobalFromNeighborDiscovery(t *testing.T) {
	const mac = "02:11:22:33:44:55"
	tracker := NewTracker()
	tracker.Add(neighborSolicitation(t, mac, "2001:db8::55", "2001:db8::1", true))
	a, _ := assetFor(t, tracker, mac)
	if len(a.IPv6) != 1 || a.IPv6[0] != "2001:db8::55" {
		t.Fatalf("ipv6 = %v, want 2001:db8::55", a.IPv6)
	}
}

func TestIPv6MalformedOption(t *testing.T) {
	ns := &layers.ICMPv6NeighborSolicitation{
		TargetAddress: net.ParseIP("2001:db8::1"),
		Options:       layers.ICMPv6Options{{Type: layers.ICMPv6OptSourceAddress, Data: []byte{1, 2, 3}}},
	}
	p := ipv6Packet(t, "02:11:22:33:44:55", "2001:db8::55", "ff02::1", ns, layers.ICMPv6TypeNeighborSolicitation)
	if got := IPv6Clues(p); len(got) != 0 {
		t.Fatalf("short option produced %v", got)
	}
}
