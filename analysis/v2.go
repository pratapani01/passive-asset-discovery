package analysis

// The /v2/assets.json document. /assets.json (version 1) keeps its original
// fields and category values for existing consumers; everything that needs a
// richer shape goes here.

type AssetsV2 struct {
	Version  int         `json:"version"`
	Devices  []DeviceV2  `json:"devices"`
	Networks []NetworkV2 `json:"networks"`
	Evicted  uint64      `json:"evicted_devices,omitempty"`
}

// DeviceV2 is one MAC address as observed in one scope. The same MAC seen on
// two VLANs, or on two capture interfaces, is two records.
type DeviceV2 struct {
	ID             string          `json:"id"` // interface/vlan/mac, stable for a given capture
	Scope          ScopeV2         `json:"scope"`
	MAC            string          `json:"mac"`
	Addresses      AddressesV2     `json:"addresses"`
	Vendor         string          `json:"vendor"`
	Hostname       string          `json:"hostname,omitempty"`
	DeviceType     string          `json:"device_type"`
	Confidence     string          `json:"confidence"`
	TypeBasis      []TypeBasis     `json:"type_basis,omitempty"` // the evidence behind device_type
	TypeNote       string          `json:"type_note,omitempty"`
	Evidence       []EvidenceV2    `json:"evidence"`
	Infrastructure *Infrastructure `json:"infrastructure,omitempty"`
	FirstSeen      string          `json:"first_seen"`
	LastSeen       string          `json:"last_seen"`
}

type ScopeV2 struct {
	Interface string `json:"interface"`
	VLAN      VLAN   `json:"vlan"`
}

type AddressesV2 struct {
	IPv4 *IPv4V2  `json:"ipv4,omitempty"`
	IPv6 []string `json:"ipv6,omitempty"`
}

// IPv4V2 separates what the device is using (Current), what it asked for but
// has not been seen using (Tentative) and where it was before (History,
// oldest first).
type IPv4V2 struct {
	Current   string   `json:"current,omitempty"`
	Tentative string   `json:"tentative,omitempty"`
	History   []string `json:"history,omitempty"`
}

// EvidenceV2 is one claim and where it came from. Frame is the packet number
// in the input (counted from 1); Derived claims come from the MAC address or
// from the other evidence, not from one packet.
type EvidenceV2 struct {
	Claim   string `json:"claim"`
	Frame   int    `json:"frame,omitempty"`
	Derived bool   `json:"derived,omitempty"`
}

type NetworkV2 struct {
	Scope ScopeV2 `json:"scope"`
	NetworkInfo
}

func ipv4Of(d *device) *IPv4V2 {
	if d.ip == "" && d.tentativeIP == "" {
		return nil
	}
	return &IPv4V2{Current: d.ip, Tentative: d.tentativeIP, History: d.previousIPs()}
}
