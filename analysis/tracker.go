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

type device struct {
	ip        string
	infra     *Infrastructure
	ipv6      []string // IPv6 addresses proven for this MAC
	oldIPs    []string // addresses this MAC used before ip, oldest first
	firstSeen time.Time
	lastSeen  time.Time
	hostname  string
	evidence  []string
	ports     map[int]bool
	mdnsGuess string
	httpGuess string
	ssdpGuess string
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
		if e == ev {
			return
		}
	}
	if len(d.evidence) < maxEvidence {
		d.evidence = append(d.evidence, ev)
	}
}

const maxOldIPs = 8

// setIP records the address the device is using now. Packets arrive in time
// order, so the latest one wins; the address it replaces goes to the history.
func (d *device) setIP(ip string) {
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

type Tracker struct {
	mu         sync.Mutex
	devices    map[string]*device
	gatewayMAC string
	mdnsData   *mdnsState
	http       httpReassembler
	maxDevices int    // 0 means DefaultMaxDevices
	evicted    uint64 // devices dropped to stay inside the limit
	latest     time.Time
	frames     int    // packets handed to Add, so a clue can point to its frame
	gatewayIP  string // from the DHCP router option
	subnetMask net.IPMask
}

func NewTracker() *Tracker {
	return &Tracker{devices: make(map[string]*device)}
}

// evict drops the least recently seen tenth of the devices. It is done in one
// batch, so a flood of new addresses costs one sort per tenth, not one scan
// per packet. The gateway and anything seen in the current packet stay.
func (t *Tracker) evict() {
	type item struct {
		mac  string
		seen time.Time
	}
	items := make([]item, 0, len(t.devices))
	for mac, d := range t.devices {
		if mac == t.gatewayMAC || !d.lastSeen.Before(t.latest) {
			continue
		}
		items = append(items, item{mac, d.lastSeen})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].seen.Before(items[j].seen) })
	n := len(t.devices)/10 + 1
	if n > len(items) {
		n = len(items)
	}
	for _, it := range items[:n] {
		delete(t.devices, it.mac)
		t.evicted++
	}
}

func (t *Tracker) entry(mac string, ts time.Time) *device {
	d, ok := t.devices[mac]
	if !ok {
		limit := t.maxDevices
		if limit <= 0 {
			limit = DefaultMaxDevices
		}
		if len(t.devices) >= limit {
			t.evict()
		}
		d = &device{firstSeen: ts, lastSeen: ts, ports: make(map[int]bool)}
		t.devices[mac] = d
	}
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
	t.frames++
	frame := t.frames
	t.mu.Unlock()

	info, ok := ExtractDevice(packet)
	if !ok {
		return
	}
	ts := packet.Metadata().Timestamp

	t.mu.Lock()
	defer t.mu.Unlock()
	if ts.After(t.latest) {
		t.latest = ts
	}

	if mac, ok := PublicSourceMAC(packet); ok {
		t.gatewayMAC = mac
	}
	if mask, ok := DHCPSubnetMask(packet); ok {
		t.subnetMask = mask
	}

	if router, ok := DHCPRouter(packet); ok {
		t.gatewayIP = router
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
		d.setIP(ip)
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
	if banner, ev, ok := t.http.feed(packet, ts); ok && info.IP != "" {
		d.addEvidence(ev)
		d.httpGuess = keepKnown(d.httpGuess, fingerprints.GuessTypeFromBanner(banner))
	}
	if guess, ev, ok := SSDPClue(packet); ok {
		d.addEvidence(ev)
		d.ssdpGuess = keepKnown(d.ssdpGuess, guess)
	}
}

func (t *Tracker) Snapshot() []Asset {
	t.mu.Lock()
	defer t.mu.Unlock()

	assets := make([]Asset, 0, len(t.devices))

	for mac, d := range t.devices {
		vendor := fingerprints.LookupVendor(mac)
		evidence := append([]string{}, d.evidence...)

		deviceType, confidence := "unknown", "low"
		if vendor != "" {
			evidence = append(evidence, "mac oui")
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
			evidence = append(evidence, fmt.Sprintf("open port %d/tcp", p))
		}

		if IsPrivateMAC(mac) {
			evidence = append(evidence, "private (random) mac")
		}

		if t.gatewayMAC != "" && mac == t.gatewayMAC {
			evidence = append(evidence, "default gateway")
			deviceType, confidence = combine(deviceType, confidence, "router")
		}

		assets = append(assets, Asset{
			IP:             d.ip,
			IPv6:           append([]string(nil), d.ipv6...),
			Infrastructure: d.infra,
			PreviousIPs:    d.previousIPs(),
			MAC:            mac,
			Vendor:         vendor,
			DeviceType:     deviceType,
			Confidence:     confidence,
			Hostname:       d.hostname,
			Evidence:       evidence,
			FirstSeen:      d.firstSeen.UTC().Format(time.RFC3339),
			LastSeen:       d.lastSeen.UTC().Format(time.RFC3339),
		})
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

func (t *Tracker) Network() NetworkInfo {
	t.mu.Lock()
	defer t.mu.Unlock()

	info := NetworkInfo{GatewayMAC: t.gatewayMAC, DeviceCount: len(t.devices), Evicted: t.evicted}

	gwIP := t.gatewayIP
	if gw, ok := t.devices[t.gatewayMAC]; ok && gw.ip != "" {
		gwIP = gw.ip
	}
	if info.GatewayMAC == "" && gwIP != "" {
		for mac, d := range t.devices {
			if d.ip == gwIP {
				info.GatewayMAC = mac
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

	mask, source := t.subnetMask, "dhcp"
	if mask == nil {
		mask, source = net.CIDRMask(24, 32), "assumed /24"
	}
	ones, _ := mask.Size()
	info.Subnet = fmt.Sprintf("%s/%d", ip.Mask(mask), ones)
	info.SubnetSource = source
	return info
}
