package analysis

type Asset struct {
	IP             string          `json:"ip"`
	IPv6           []string        `json:"ipv6,omitempty"`
	PreviousIPs    []string        `json:"previous_ips,omitempty"`
	MAC            string          `json:"mac"`
	Vendor         string          `json:"vendor"`
	DeviceType     string          `json:"device_type"`
	Confidence     string          `json:"confidence"`
	Hostname       string          `json:"hostname,omitempty"`
	Evidence       []string        `json:"evidence"`
	Infrastructure *Infrastructure `json:"infrastructure,omitempty"`
	FirstSeen      string          `json:"first_seen"`
	LastSeen       string          `json:"last_seen"`
}

// Infrastructure is what a switch or access point announced about itself with
// LLDP or CDP. ChassisID and PortID are kept apart: the MAC that sent the
// frame is one port of the chassis.
type Infrastructure struct {
	Protocol        string   `json:"protocol"`
	Frame           int      `json:"frame"` // packet number in the input, counted from 1
	ChassisID       string   `json:"chassis_id,omitempty"`
	PortID          string   `json:"port_id,omitempty"`
	PortDescription string   `json:"port_description,omitempty"`
	SystemName      string   `json:"system_name,omitempty"`
	Model           string   `json:"model,omitempty"`
	Description     string   `json:"system_description,omitempty"`
	ManagementIPs   []string `json:"management_ips,omitempty"`
	Supported       []string `json:"capabilities_supported,omitempty"`
	Enabled         []string `json:"capabilities_enabled,omitempty"`
}
