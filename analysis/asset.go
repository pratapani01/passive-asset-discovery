package analysis

type Asset struct {
	IP          string   `json:"ip"`
	IPv6        []string `json:"ipv6,omitempty"`
	PreviousIPs []string `json:"previous_ips,omitempty"`
	MAC         string   `json:"mac"`
	Vendor      string   `json:"vendor"`
	DeviceType  string   `json:"device_type"`
	Confidence  string   `json:"confidence"`
	Hostname    string   `json:"hostname,omitempty"`
	Evidence    []string `json:"evidence"`
	FirstSeen   string   `json:"first_seen"`
	LastSeen    string   `json:"last_seen"`
}
