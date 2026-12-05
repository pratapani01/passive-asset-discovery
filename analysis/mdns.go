package analysis

import (
	"net"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"passive-asset-discovery/fingerprints"
)

// MDNSService is one advertised service instance and the host that serves it.
type MDNSService struct {
	Instance string // "Office Printer._ipp._tcp.local"
	Type     string // "_ipp._tcp"
	Target   string // host name from the SRV record, without ".local"
	Port     uint16
	Guess    string // device type suggested by the service type, may be empty
}

// MDNSFacts are the records of one mDNS response, not yet tied to a MAC.
type MDNSFacts struct {
	Addresses map[string][]string // host name (lower case, no .local) -> addresses
	Services  []MDNSService
}

func mdnsHost(name string) (string, bool) {
	host, ok := strings.CutSuffix(strings.ToLower(name), ".local")
	if !ok || host == "" || strings.HasPrefix(host, "_") || strings.Contains(host, ".") {
		return "", false
	}
	return host, true
}

func serviceType(instance string) string {
	lower := strings.ToLower(strings.TrimSuffix(instance, "."))
	if i := strings.Index(lower, "._"); i >= 0 {
		lower = lower[i+1:]
	} else if !strings.HasPrefix(lower, "_") {
		return ""
	}
	return strings.TrimSuffix(lower, ".local")
}

// MDNSFactsFrom reads the address (A, AAAA) and service (SRV) records of an
// mDNS response. Records with a TTL of 0 are goodbyes and are ignored, and a
// response that cannot be decoded gives nothing.
func MDNSFactsFrom(packet gopacket.Packet) (MDNSFacts, bool) {
	dns, ok := parseMDNSResponse(packet)
	if !ok {
		return MDNSFacts{}, false
	}
	facts := MDNSFacts{Addresses: map[string][]string{}}
	for _, rr := range mdnsRecords(dns) {
		if rr.TTL == 0 {
			continue
		}
		switch rr.Type {
		case layers.DNSTypeA, layers.DNSTypeAAAA:
			host, ok := mdnsHost(string(rr.Name))
			if !ok || rr.IP == nil || rr.IP.IsUnspecified() {
				continue
			}
			facts.Addresses[host] = append(facts.Addresses[host], rr.IP.String())
		case layers.DNSTypeSRV:
			target, ok := mdnsHost(string(rr.SRV.Name))
			if !ok {
				continue
			}
			svc := MDNSService{
				Instance: cleanText(rr.Name, 120),
				Type:     serviceType(string(rr.Name)),
				Target:   target,
				Port:     rr.SRV.Port,
			}
			if svc.Type != "" {
				svc.Guess, _, _ = fingerprints.MatchMDNSService([]string{svc.Type})
			}
			facts.Services = append(facts.Services, svc)
		}
	}
	if len(facts.Addresses) == 0 && len(facts.Services) == 0 {
		return MDNSFacts{}, false
	}
	return facts, true
}

const (
	maxMDNSHosts   = 512
	maxMDNSPending = 512
)

type mdnsState struct {
	hostIPs   map[string][]string      // host -> addresses announced for it
	hostOwner map[string]string        // host -> MAC, once an address links it
	pending   map[string][]MDNSService // services whose host is not linked yet
}

func (t *Tracker) mdns() *mdnsState {
	if t.mdnsData == nil {
		t.mdnsData = &mdnsState{
			hostIPs:   map[string][]string{},
			hostOwner: map[string]string{},
			pending:   map[string][]MDNSService{},
		}
	}
	return t.mdnsData
}

// ownerOfAddress returns the MAC that is known to use ip: the sender if the
// packet itself came from that address, otherwise any device already seen
// with it. A service announced for another host (an mDNS proxy) is therefore
// never given to the proxy.
func (t *Tracker) ownerOfAddress(ip, sender string, senderIPs []string) string {
	for _, s := range senderIPs {
		if s == ip {
			return sender
		}
	}
	for mac, d := range t.devices {
		if d.ip == ip {
			return mac
		}
		for _, v6 := range d.ipv6 {
			if v6 == ip {
				return mac
			}
		}
	}
	return ""
}

func packetSourceIPs(packet gopacket.Packet) []string {
	var out []string
	if ip, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok {
		out = append(out, ip.SrcIP.String())
	}
	if ip, ok := packet.Layer(layers.LayerTypeIPv6).(*layers.IPv6); ok {
		out = append(out, net.IP(ip.SrcIP).String())
	}
	return out
}

func (t *Tracker) attachService(svc MDNSService, d *device) {
	label := "mdns " + svc.Type
	if svc.Type == "" {
		label = "mdns service"
	}
	d.addEvidence(label)
	d.mdnsGuess = keepKnown(d.mdnsGuess, svc.Guess)
}

// applyMDNS links host names and services to devices. The caller holds t.mu.
func (t *Tracker) applyMDNS(packet gopacket.Packet, sender string, facts MDNSFacts) {
	st := t.mdns()
	senderIPs := packetSourceIPs(packet)

	for host, ips := range facts.Addresses {
		if _, known := st.hostIPs[host]; !known && len(st.hostIPs) >= maxMDNSHosts {
			continue
		}
		st.hostIPs[host] = mergeStrings(st.hostIPs[host], ips, 8)
	}
	for _, svc := range facts.Services {
		if _, queued := st.pending[svc.Target]; !queued && len(st.pending) >= maxMDNSPending {
			continue
		}
		if len(st.pending[svc.Target]) < 16 {
			st.pending[svc.Target] = append(st.pending[svc.Target], svc)
		}
	}

	// Link every host that now has an address with a known owner.
	for host, ips := range st.hostIPs {
		if _, linked := st.hostOwner[host]; linked {
			continue
		}
		for _, ip := range ips {
			if mac := t.ownerOfAddress(ip, sender, senderIPs); mac != "" {
				st.hostOwner[host] = mac
				break
			}
		}
	}

	for host, mac := range st.hostOwner {
		d := t.devices[mac]
		if d == nil {
			continue
		}
		if _, announced := facts.Addresses[host]; announced && d.hostname == "" {
			if name := cleanText([]byte(host), 64); name != "" {
				d.hostname = name
				d.addEvidence("mdns hostname")
			}
		}
		for _, svc := range st.pending[host] {
			t.attachService(svc, d)
		}
		delete(st.pending, host)
	}
}

func mergeStrings(have, add []string, limit int) []string {
	for _, a := range add {
		dup := false
		for _, h := range have {
			if h == a {
				dup = true
				break
			}
		}
		if !dup && len(have) < limit {
			have = append(have, a)
		}
	}
	return have
}
