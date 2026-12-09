package analysis

import (
	"encoding/json"
	"testing"
)

// TestTraceOnePrinter follows one device from packet to final JSON. Run with
//
//	go test ./analysis -run TestTraceOnePrinter -v
//
// to print the state after every packet. It also asserts the end result, so the
// walkthrough in the docs cannot drift from the code.
func TestTraceOnePrinter(t *testing.T) {
	const mac = dlink // D-Link OUI: the vendor alone suggests a router
	tracker := NewTracker()
	step := func(name string) {
		d := v2Device(t, tracker, mac)
		b, _ := json.Marshal(struct {
			IPv4 *IPv4V2 `json:"ipv4"`
			Type string  `json:"type"`
			Conf string  `json:"confidence"`
			Ev   int     `json:"evidence_items"`
		}{d.Addresses.IPv4, d.DeviceType, d.Confidence, len(d.Evidence)})
		t.Logf("after %-34s %s", name, b)
	}

	tracker.Add(dhcpRequest(t, timeZero, mac, "192.168.1.40", "OFFICE-PRN"))
	step("frame 1 DHCP request")
	tracker.Add(mdnsPacket(t, mac, "192.168.1.40",
		srvRecord("Office", "_ipp._tcp", "printer1", 631, 120),
		aRecord("printer1", "192.168.1.40", 120)))
	step("frame 2 mDNS SRV+A (own address)")
	tracker.Add(tcpPacket(t, timeZero, mac, "02:11:22:33:44:55", "192.168.1.40", "192.168.1.50", 80, 40000,
		"HTTP/1.1 200 OK\r\nServer: CUPS/2.4\r\n\r\n"))
	step("frame 3 HTTP response CUPS")

	d := v2Device(t, tracker, mac)
	out, _ := json.MarshalIndent(d, "", "  ")
	t.Logf("final /v2 record:\n%s", out)

	if d.Addresses.IPv4 == nil || d.Addresses.IPv4.Current != "192.168.1.40" || d.Addresses.IPv4.Tentative != "" {
		t.Errorf("address: %+v", d.Addresses.IPv4)
	}
	if d.DeviceType != "printer" || d.Confidence != "high" {
		t.Errorf("type %s/%s", d.DeviceType, d.Confidence)
	}
}
