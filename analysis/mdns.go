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
	hostOwner map[string]devKey        // host -> device, once an address links it
	pending   map[string][]MDNSService // services whose host is not linked yet
}

// mdns returns the mDNS state of the current scope: the same host name on two
// VLANs is two hosts.
func (t *Tracker) mdns() *mdnsState {
	st := t.mdnsData[t.cur]
	if st == nil {
		st = &mdnsState{
			hostIPs:   map[string][]string{},
			hostOwner: map[string]devKey{},
			pending:   map[string][]MDNSService{},
		}
		t.mdnsData[t.cur] = st
	}
	return st
}

// ownerOfAddress returns the device that is known to use ip in the current
// scope: the sender if the packet itself came from that address, otherwise any
// device already seen with it. A service announced for another host (an mDNS
// proxy) is therefore never given to the proxy.
func (t *Tracker) ownerOfAddress(ip string, sender devKey, senderIPs []string) (devKey, bool) {
	for _, s := range senderIPs {
		if s == ip {
			return sender, true
		}
	}
	for k, d := range t.devices {
		if k.scopeKey != t.cur {
			continue
		}
		if d.ip == ip {
			return k, true
		}
		for _, v6 := range d.ipv6 {
			if v6 == ip {
				return k, true
			}
		}
	}
	return devKey{}, false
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
	if known(svc.Guess) {
		d.mdnsGuess, d.mdnsClaim = svc.Guess, label
	}
}

// applyMDNS links host names and services to devices. The caller holds t.mu.
func (t *Tracker) applyMDNS(packet gopacket.Packet, sender string, facts MDNSFacts) {
	st := t.mdns()
	senderIPs := packetSourceIPs(packet)
	senderKey := devKey{t.cur, sender}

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
			if k, ok := t.ownerOfAddress(ip, senderKey, senderIPs); ok {
				st.hostOwner[host] = k
				break
			}
		}
	}

	for host, k := range st.hostOwner {
		d := t.devices[k]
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
