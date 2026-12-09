package analysis

import (
	"sort"
	"strings"

	"passive-asset-discovery/fingerprints"
)

// Device categories of /v2/assets.json. The values of /assets.json are
// unchanged (it never returns tablet, switch or access_point).
//
//	router         forwards traffic between networks; seen relaying other hosts'
//	               traffic to public addresses, advertising a gateway, or
//	               announcing the router capability.
//	switch         forwards frames between ports within a network; announces the
//	               bridge capability with LLDP or CDP and nothing more specific.
//	access_point   joins wireless clients to the wired network; announces the
//	               WLAN access point capability as enabled with LLDP.
//	tablet         a portable touch-screen computer, named as one (iPad, tablet).
//	phone          a mobile phone, named as one.
//	printer        prints; offers IPP or similar, or answers as a printer.
//	ip_camera      a network camera or recorder.
//	computer, tv_or_speaker, iot_device as before.
//	unknown        no evidence attributed to this device identifies its class.
//
// A vendor name never decides the category, and never raises the confidence.
// For the short list of vendors that make essentially one kind of device
// (fingerprints.VendorClass) the vendor is shown in type_basis as a "hint"
// (or "corroborating" / "conflicting" next to protocol evidence), but a MAC
// prefix alone leaves the category unknown.

// TypeBasis is one piece of evidence behind a category.
type TypeBasis struct {
	Source   string `json:"source"` // lldp, cdp, mdns, http, ssdp, gateway, hostname, vendor
	Claim    string `json:"claim"`
	Suggests string `json:"suggests,omitempty"`
	Role     string `json:"role"` // supporting, conflicting, corroborating or hint
}

type clue struct {
	source   string
	claim    string
	suggests string
}

// Higher ranks win when clues of equal number disagree.
var sourceRank = map[string]int{"lldp": 5, "cdp": 5, "mdns": 4, "http": 3, "ssdp": 3, "gateway": 3, "hostname": 2, "vendor": 1}

// infraType reads the capabilities a switch or access point announced.
// LLDP says which capabilities are enabled; CDP only says which exist.
func infraType(inf *Infrastructure) (string, string) {
	if inf == nil {
		return "", ""
	}
	caps := inf.Enabled
	if len(caps) == 0 {
		caps = inf.Supported
	}
	has := func(c string) bool {
		for _, have := range caps {
			if have == c {
				return true
			}
		}
		return false
	}
	claim := strings.ToUpper(inf.Protocol) + " capabilities: " + strings.Join(caps, ", ")
	switch {
	case has("router") && (has("bridge") || has("switch")):
		return "", claim + " (router and switch together: not decided)"
	case has("router"):
		return "router", claim
	case has("wlan_ap"):
		return "access_point", claim
	case has("bridge") || has("switch"):
		return "switch", claim
	}
	return "", claim
}

func tabletName(hostname string) bool {
	h := strings.ToLower(hostname)
	for _, w := range []string{"ipad", "tablet", "galaxy tab", "galaxy-tab", "galaxytab"} {
		if strings.Contains(h, w) {
			return true
		}
	}
	return false
}

func known(t string) bool { return t != "" && t != "unknown" }

// classify decides the /v2 category from the evidence attributed to one
// device. Each source counts once. Two sources that agree give high
// confidence, one protocol source gives medium, and a name or a
// vendor alone leaves the category unknown. Disagreement is shown, never hidden.
func classify(d *device, vendor string, gateway bool) (typ, confidence string, basis []TypeBasis, note string) {
	var clues []clue
	if t, claim := infraType(d.infra); claim != "" {
		clues = append(clues, clue{strings.ToLower(d.infra.Protocol), claim, t})
	}
	if known(d.mdnsGuess) {
		clues = append(clues, clue{"mdns", d.mdnsClaim, d.mdnsGuess})
	}
	if known(d.httpGuess) {
		clues = append(clues, clue{"http", d.httpClaim, d.httpGuess})
	}
	if known(d.ssdpGuess) {
		clues = append(clues, clue{"ssdp", d.ssdpClaim, d.ssdpGuess})
	}
	if gateway {
		clues = append(clues, clue{"gateway", "default gateway", "router"})
	}
	if d.hostname != "" {
		guess := fingerprints.GuessTypeFromHostname(d.hostname)
		if tabletName(d.hostname) {
			guess = "tablet"
		}
		if known(guess) {
			clues = append(clues, clue{"hostname", "hostname " + d.hostname, guess})
		}
	}

	// Group the clues that suggest a category by that category.
	groups := map[string][]clue{}
	for _, c := range clues {
		if known(c.suggests) {
			groups[c.suggests] = append(groups[c.suggests], c)
		}
	}

	vendorType := fingerprints.VendorClass(vendor)

	if len(groups) == 0 {
		switch {
		case known(vendorType):
			basis = append(basis, TypeBasis{"vendor", vendor, vendorType, "hint"})
			note = "only a vendor hint (" + vendor + " mostly makes devices of one kind); a MAC prefix alone does not decide the type"
		case vendor != "":
			note = "no protocol evidence for this device; the vendor name (" + vendor + ") does not identify a device class and is not used"
		default:
			note = "no evidence attributed to this device identifies its class"
		}
		for _, c := range clues { // clues that exist but suggest nothing (for example mDNS _http._tcp)
			basis = append(basis, TypeBasis{c.source, c.claim, "", "supporting"})
		}
		return "unknown", "low", basis, note
	}

	types := make([]string, 0, len(groups))
	for ty := range groups {
		types = append(types, ty)
	}
	best := func(ty string) (n, rank int) {
		for _, c := range groups[ty] {
			if r := sourceRank[c.source]; r > rank {
				rank = r
			}
		}
		return len(groups[ty]), rank
	}
	sort.Slice(types, func(i, j int) bool {
		ni, ri := best(types[i])
		nj, rj := best(types[j])
		if ni != nj {
			return ni > nj
		}
		if ri != rj {
			return ri > rj
		}
		return types[i] < types[j]
	})
	typ = types[0]
	n, rank := best(typ)

	for _, ty := range types {
		role := "supporting"
		if ty != typ {
			role = "conflicting"
		}
		for _, c := range groups[ty] {
			basis = append(basis, TypeBasis{c.source, c.claim, ty, role})
		}
	}
	switch {
	case vendorType == typ:
		basis = append(basis, TypeBasis{"vendor", vendor, vendorType, "corroborating"})
	case known(vendorType):
		basis = append(basis, TypeBasis{"vendor", vendor, vendorType, "conflicting"})
	}

	switch {
	case len(types) > 1:
		confidence = "low"
		if n2, _ := best(types[1]); n > n2 {
			confidence = "medium"
		}
		note = "evidence disagrees"
	case n >= 2:
		confidence = "high"
	case rank >= 3:
		confidence = "medium"
	default:
		confidence = "low"
	}
	switch {
	case vendor != "" && !known(vendorType):
		if note != "" {
			note += "; "
		}
		note += "vendor " + vendor + " does not identify a device class and is not used"
	case known(vendorType) && vendorType != typ:
		if note != "" {
			note += "; "
		}
		note += "vendor hint (" + vendorType + ") disagrees with the protocol evidence and is not used"
	}
	return typ, confidence, basis, note
}
