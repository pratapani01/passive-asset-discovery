package analysis

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/google/gopacket"

	"passive-asset-discovery/fingerprints"
)

type evidenceItem struct {
	claim string
	frame int // packet number in the input, 0 if not tied to one packet
}

type device struct {
	key         devKey
	frame       int    // packet being processed, so evidence can point to it
	ip          string // current address, confirmed by the device's own traffic
	tentativeIP string // requested (for example in a DHCP request) but not confirmed
	infra       *Infrastructure
	ipv6        []string // IPv6 addresses proven for this MAC
	oldIPs      []string // addresses this MAC used before ip, oldest first
	firstSeen   time.Time
	lastSeen    time.Time
	hostname    string
	evidence    []evidenceItem
	ports       map[int]bool
	mdnsGuess   string
	httpGuess   string
	ssdpGuess   string
	mdnsClaim   string // evidence text of the clue behind each guess
	httpClaim   string
	ssdpClaim   string
}

// Per-device and per-tracker limits keep memory bounded on a long run or on a
// link that shows an endless stream of new (for example random) MAC addresses.
const (
	maxEvidence       = 32
	maxPorts          = 64
	DefaultMaxDevices = 20000
)

func (d *device) addEvidence(ev string) {
	for _, e := range d.evidence {
		if e.claim == ev {
			return
		}
	}
	if len(d.evidence) < maxEvidence {
		d.evidence = append(d.evidence, evidenceItem{claim: ev, frame: d.frame})
	}
}

// setTentative records an address the device asked for but has not been seen
// using. It never replaces the current address.
func (d *device) setTentative(ip string) {
	if ip != d.ip {
		d.tentativeIP = ip
	}
}

const maxOldIPs = 8

// setIP records the address the device is using now. Packets arrive in time
// order, so the latest one wins; the address it replaces goes to the history.
func (d *device) setIP(ip string) {
	if ip == d.tentativeIP {
		d.tentativeIP = ""
	}
	if ip == d.ip {
		return
	}
	if d.ip != "" {
		d.oldIPs = append(d.oldIPs, d.ip)
		if len(d.oldIPs) > maxOldIPs {
			d.oldIPs = d.oldIPs[len(d.oldIPs)-maxOldIPs:]
		}
	}
	d.ip = ip
}

const maxIPv6 = 8

func (d *device) addIPv6(ip string) {
	for _, have := range d.ipv6 {
		if have == ip {
			return
		}
	}
	if len(d.ipv6) < maxIPv6 {
		d.ipv6 = append(d.ipv6, ip)
	}
}

// previousIPs lists earlier addresses, without the current one or repeats.
func (d *device) previousIPs() []string {
	var out []string
	for _, ip := range d.oldIPs {
		if ip == d.ip {
			continue
		}
		dup := false
		for _, o := range out {
			if o == ip {
				dup = true
			}
		}
		if !dup {
			out = append(out, ip)
		}
	}
	return out
}

// PacketReader is the input contract of the analysis. capture.PacketSource
// satisfies it, so a file, a live interface or a test source can be used.
type PacketReader interface {
	Next() (gopacket.Packet, error)
}

// netState is what is known about one network: a capture interface and VLAN.
type netState struct {
	gatewayMAC string
	gatewayIP  string // from the DHCP router option
	mask       net.IPMask
}

type Tracker struct {
	mu          sync.Mutex
	devices     map[devKey]*device
	nets        map[scopeKey]*netState
	mdnsData    map[scopeKey]*mdnsState
	http        httpReassembler
	ifaceFn     func(gopacket.Packet) string
	vlanVisible bool
	cur         scopeKey // scope of the packet being processed
	curFrame    int
	maxDevices  int    // 0 means DefaultMaxDevices
	evicted     uint64 // devices dropped to stay inside the limit
	latest      time.Time
	frames      int // packets handed to Add, so a clue can point to its frame
}

func NewTracker() *Tracker {
	return &Tracker{
		devices:     make(map[devKey]*device),
		nets:        make(map[scopeKey]*netState),
		mdnsData:    make(map[scopeKey]*mdnsState),
		vlanVisible: true,
		cur:         defaultScope,
	}
}

// net returns the state of the current scope.
func (t *Tracker) net() *netState {
	n := t.nets[t.cur]
	if n == nil {
		n = &netState{}
		t.nets[t.cur] = n
	}
	return n
}

// evict drops the least recently seen tenth of the devices. It is done in one
// batch, so a flood of new addresses costs one sort per tenth, not one scan
// per packet. Gateways and anything seen in the current packet stay.
func (t *Tracker) evict() {
	type item struct {
		key  devKey
		seen time.Time
	}
	items := make([]item, 0, len(t.devices))
	for k, d := range t.devices {
		if n := t.nets[k.scopeKey]; n != nil && n.gatewayMAC == k.MAC {
			continue
		}
		if !d.lastSeen.Before(t.latest) {
			continue
		}
		items = append(items, item{k, d.lastSeen})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].seen.Before(items[j].seen) })
	n := len(t.devices)/10 + 1
	if n > len(items) {
		n = len(items)
	}
	for _, it := range items[:n] {
		delete(t.devices, it.key)
		t.evicted++
	}
}

// entry finds or creates the record of a MAC address in the current scope.
func (t *Tracker) entry(mac string, ts time.Time) *device {
	key := devKey{t.cur, mac}
	d, ok := t.devices[key]
	if !ok {
		limit := t.maxDevices
		if limit <= 0 {
			limit = DefaultMaxDevices
		}
		if len(t.devices) >= limit {
			t.evict()
		}
		d = &device{key: key, firstSeen: ts, lastSeen: ts, ports: make(map[int]bool)}
		t.devices[key] = d
	}
	d.frame = t.curFrame
	return d
}

func keepKnown(current, guess string) string {
	if guess == "" || guess == "unknown" {
		return current
	}
	return guess
}

func combine(current, confidence, guess string) (string, string) {
	if guess == "" || guess == "unknown" {
		return current, confidence
	}
	if current == "unknown" {
		return guess, "medium"
	}
	if guess == current {
		return current, "high"
	}
	return current, confidence
}

// Consume reads packets until the source ends. It returns nil at a clean end
// of input and the source's error otherwise.
func (t *Tracker) Consume(src PacketReader) error {
	for {
		packet, err := src.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		t.Add(packet)
	}
}

func (t *Tracker) Add(packet gopacket.Packet) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.frames++
	frame := t.frames
	t.curFrame = frame
	t.cur = t.scopeOf(packet)

	info, ok := ExtractDevice(packet)
	if !ok {
		return
	}
	ts := packet.Metadata().Timestamp
	if ts.After(t.latest) {
		t.latest = ts
	}

	if mac, ok := PublicSourceMAC(packet); ok {
		t.net().gatewayMAC = mac
	}
	if mask, ok := DHCPSubnetMask(packet); ok {
		t.net().mask = mask
	}

	if router, ok := DHCPRouter(packet); ok {
		t.net().gatewayIP = router
	}
	if mac, ip, ok := DHCPLease(packet); ok {
		c := t.entry(mac, ts)
		c.lastSeen = ts
		c.setIP(ip)
	}

	d := t.entry(info.MAC, ts)
	d.lastSeen = ts

	if inf, ok := InfrastructureClue(packet); ok {
		inf.Frame = frame
		d.infra = &inf
		d.addEvidence(inf.Protocol + " advertisement")
		if d.hostname == "" && inf.SystemName != "" {
			d.hostname = inf.SystemName
			d.addEvidence(inf.Protocol + " system name")
		}
	}

	for _, b := range IPv6Clues(packet) {
		o := t.entry(b.MAC, ts)
		if b.MAC != info.MAC {
			o.lastSeen = ts
		}
		o.addIPv6(b.IP)
		o.addEvidence(b.Evidence)
	}

	if info.IP != "" {
		d.setIP(info.IP)
		if port, ok := OpenPortClue(packet); ok {
			if len(d.ports) < maxPorts {
				d.ports[port] = true
			}
		}
	}

	if mac, ip, ok := ARPClue(packet); ok {
		t.entry(mac, ts).setIP(ip)
	}
	if ip, ok := DHCPRequestedIP(packet); ok {
		// Asked for, not granted: kept apart until the device uses it.
		d.setTentative(ip)
		d.addEvidence("dhcp requested address (tentative)")
	}

	if name, ev, ok := DHCPHostname(packet); ok {
		d.hostname = name
		d.addEvidence(ev)
	}
	if facts, ok := MDNSFactsFrom(packet); ok {
		t.applyMDNS(packet, info.MAC, facts)
	}
	// A banner from a public address was sent by a remote server and only
	// relayed by this MAC (the router), so it says nothing about this device.
	if banner, ev, ok := t.http.feed(packet, ts, t.cur.Iface+"/"+t.cur.VLAN.String()); ok && info.IP != "" {
		d.addEvidence(ev)
		if g := fingerprints.GuessTypeFromBanner(banner); known(g) {
			d.httpGuess, d.httpClaim = g, ev
		}
	}
	if guess, ev, ok := SSDPClue(packet); ok {
		d.addEvidence(ev)
		if known(guess) {
			d.ssdpGuess, d.ssdpClaim = guess, ev
		}
	}
}

// record is one device in both output forms, built from the same data so the
// two endpoints cannot disagree.
type record struct {
	key devKey
	v1  Asset
	v2  DeviceV2
	end time.Time
}

// build turns every tracked device into its output records. The caller holds
// t.mu.
func (t *Tracker) build() []record {
	out := make([]record, 0, len(t.devices))

	for key, d := range t.devices {
		mac := key.MAC
		vendor := fingerprints.LookupVendor(mac)

		evidence := make([]EvidenceV2, 0, len(d.evidence)+4)
		for _, e := range d.evidence {
			evidence = append(evidence, EvidenceV2{Claim: e.claim, Frame: e.frame})
		}
		derived := func(claim string) {
			evidence = append(evidence, EvidenceV2{Claim: claim, Derived: true})
		}

		deviceType, confidence := "unknown", "low"
		if vendor != "" {
			derived("mac oui")
			if guess := fingerprints.GuessTypeFromVendor(vendor); guess != "unknown" {
				deviceType = guess
			}
		}

		hostnameGuess := ""
		if d.hostname != "" {
			hostnameGuess = fingerprints.GuessTypeFromHostname(d.hostname)
		}
		for _, guess := range []string{d.mdnsGuess, d.httpGuess, d.ssdpGuess, hostnameGuess} {
			deviceType, confidence = combine(deviceType, confidence, guess)
		}

		ports := make([]int, 0, len(d.ports))
		for p := range d.ports {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		for _, p := range ports {
			derived(fmt.Sprintf("open port %d/tcp", p))
		}

		if IsPrivateMAC(mac) {
			derived("private (random) mac")
		}

		isGateway := false
		if n := t.nets[key.scopeKey]; n != nil && n.gatewayMAC != "" && mac == n.gatewayMAC {
			isGateway = true
			derived("default gateway")
			deviceType, confidence = combine(deviceType, confidence, "router")
		}
		// /v2 decides the category from attributed protocol evidence; the
		// vendor name alone never does. /assets.json keeps the older logic.
		v2Type, v2Confidence, basis, note := classify(d, vendor, isGateway)

		// /assets.json keeps its old shape: a requested address still shows as
		// the address when nothing better is known.
		ip := d.ip
		if ip == "" {
			ip = d.tentativeIP
		}
		text := make([]string, len(evidence))
		for i, e := range evidence {
			text[i] = e.Claim
		}
		first := d.firstSeen.UTC().Format(time.RFC3339)
		last := d.lastSeen.UTC().Format(time.RFC3339)

		out = append(out, record{
			key: key,
			end: d.lastSeen,
			v1: Asset{
				IP:             ip,
				IPv6:           append([]string(nil), d.ipv6...),
				Infrastructure: d.infra,
				PreviousIPs:    d.previousIPs(),
				MAC:            mac,
				Vendor:         vendor,
				DeviceType:     deviceType,
				Confidence:     confidence,
				Hostname:       d.hostname,
				Evidence:       text,
				FirstSeen:      first,
				LastSeen:       last,
			},
			v2: DeviceV2{
				ID:    key.id(),
				Scope: ScopeV2{Interface: key.Iface, VLAN: key.VLAN},
				MAC:   mac,
				Addresses: AddressesV2{
					IPv4: ipv4Of(d),
					IPv6: append([]string(nil), d.ipv6...),
				},
				Vendor:         vendor,
				Hostname:       d.hostname,
				DeviceType:     v2Type,
				Confidence:     v2Confidence,
				TypeBasis:      basis,
				TypeNote:       note,
				Evidence:       evidence,
				Infrastructure: d.infra,
				FirstSeen:      first,
				LastSeen:       last,
			},
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key.id() < out[j].key.id() })
	return out
}

// Snapshot is the content of /assets.json. It has one record per MAC address,
// as before: when a MAC address was seen in several scopes (interface or VLAN),
// the most recently seen one is shown. /v2/assets.json has all of them.
// Snapshot is the /assets.json list: one record per MAC address. When a MAC
// was seen in several scopes (capture interface + VLAN) the record of the scope
// observed most recently is kept; /v2/assets.json (SnapshotV2) shows them all.
func (t *Tracker) Snapshot() []Asset {
	t.mu.Lock()
	defer t.mu.Unlock()

	newest := map[string]record{}
	for _, r := range t.build() {
		// The scope seen most recently wins (latest packet time). If two scopes
		// were last seen at the same instant, the one with the smaller id wins,
		// so the answer does not depend on map order.
		if have, ok := newest[r.v1.MAC]; !ok || r.end.After(have.end) ||
			(r.end.Equal(have.end) && r.v2.ID < have.v2.ID) {
			newest[r.v1.MAC] = r
		}
	}
	assets := make([]Asset, 0, len(newest))
	for _, r := range newest {
		assets = append(assets, r.v1)
	}
	sort.Slice(assets, func(i, j int) bool { return assets[i].MAC < assets[j].MAC })
	return assets
}

type NetworkInfo struct {
	Subnet       string `json:"subnet"`
	SubnetSource string `json:"subnet_source"`
	Gateway      string `json:"gateway"`
	GatewayMAC   string `json:"gateway_mac"`
	DeviceCount  int    `json:"device_count"`
	Evicted      uint64 `json:"evicted_devices,omitempty"` // dropped to stay inside the device limit
}

// networkOf describes one scope.
func (t *Tracker) networkOf(sk scopeKey) NetworkInfo {
	n := t.nets[sk]
	if n == nil {
		n = &netState{}
	}
	info := NetworkInfo{GatewayMAC: n.gatewayMAC}
	for k := range t.devices {
		if k.scopeKey == sk {
			info.DeviceCount++
		}
	}

	gwIP := n.gatewayIP
	if gw, ok := t.devices[devKey{sk, n.gatewayMAC}]; ok && gw.ip != "" {
		gwIP = gw.ip
	}
	if info.GatewayMAC == "" && gwIP != "" {
		for k, d := range t.devices {
			if k.scopeKey == sk && d.ip == gwIP {
				info.GatewayMAC = k.MAC
			}
		}
	}
	if gwIP == "" {
		return info
	}
	info.Gateway = gwIP

	ip := net.ParseIP(gwIP).To4()
	if ip == nil {
		return info
	}

	mask, source := n.mask, "dhcp"
	if mask == nil {
		mask, source = net.CIDRMask(24, 32), "assumed /24"
	}
	ones, _ := mask.Size()
	info.Subnet = fmt.Sprintf("%s/%d", ip.Mask(mask), ones)
	info.SubnetSource = source
	return info
}

// Network is the content of /network.json: the subnet and gateway of the
// scope with the most devices, and the total device count. /v2/assets.json
// lists every scope.
func (t *Tracker) Network() NetworkInfo {
	t.mu.Lock()
	defer t.mu.Unlock()

	counts := map[scopeKey]int{}
	for k := range t.devices {
		counts[k.scopeKey]++
	}
	var best scopeKey
	bestCount := -1
	for sk, n := range counts {
		if n > bestCount || (n == bestCount && scopeLess(sk, best)) {
			best, bestCount = sk, n
		}
	}

	info := NetworkInfo{}
	if bestCount >= 0 {
		info = t.networkOf(best)
	}
	info.DeviceCount = len(t.devices)
	info.Evicted = t.evicted
	return info
}

func scopeLess(a, b scopeKey) bool {
	return a.Iface+"/"+a.VLAN.String() < b.Iface+"/"+b.VLAN.String()
}

// SnapshotV2 is the content of /v2/assets.json.
func (t *Tracker) SnapshotV2() AssetsV2 {
	t.mu.Lock()
	defer t.mu.Unlock()

	recs := t.build()
	doc := AssetsV2{Version: 2, Devices: make([]DeviceV2, 0, len(recs)), Evicted: t.evicted}
	seen := map[scopeKey]bool{}
	for _, r := range recs {
		doc.Devices = append(doc.Devices, r.v2)
		if !seen[r.key.scopeKey] {
			seen[r.key.scopeKey] = true
			doc.Networks = append(doc.Networks, NetworkV2{
				Scope:       ScopeV2{Interface: r.key.Iface, VLAN: r.key.VLAN},
				NetworkInfo: t.networkOf(r.key.scopeKey),
			})
		}
	}
	return doc
}
