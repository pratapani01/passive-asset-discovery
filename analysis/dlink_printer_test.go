package analysis

import (
	"encoding/json"
	"testing"
)

// Regression case agreed with Sir: a D-Link device that offers IPP over mDNS and
// answers HTTP with a CUPS banner is a printer. The two endpoints answer this
// differently on purpose:
//
//	/assets.json     keeps the legacy rules, where the vendor name wins: router/low.
//	/v2/assets.json  uses the evidence: printer, high, vendor not used.
//
// If the legacy answer ever changes, this test fails and the change has to be a
// decision, not an accident.
func TestDLinkPrinterWhatEachEndpointReturns(t *testing.T) {
	tracker := NewTracker()
	tracker.Add(mdnsPacket(t, dlink, "192.168.1.40",
		srvRecord("Office", "_ipp._tcp", "printer1", 631, 120),
		aRecord("printer1", "192.168.1.40", 120)))
	tracker.Add(tcpPacket(t, timeZero, dlink, "02:11:22:33:44:55", "192.168.1.40", "192.168.1.50", 80, 40000,
		"HTTP/1.1 200 OK\r\nServer: CUPS/2.4\r\n\r\n"))

	var v1 Asset
	for _, a := range tracker.Snapshot() {
		if a.MAC == dlink {
			v1 = a
		}
	}
	v2 := v2Device(t, tracker, dlink)
	b1, _ := json.MarshalIndent(v1, "", "  ")
	b2, _ := json.MarshalIndent(v2, "", "  ")
	t.Logf("/assets.json:\n%s\n/v2/assets.json:\n%s", b1, b2)

	if v1.DeviceType != "router" || v1.Confidence != "low" {
		t.Errorf("/assets.json = %s/%s, want the legacy router/low", v1.DeviceType, v1.Confidence)
	}
	if v2.DeviceType != "printer" || v2.Confidence != "high" {
		t.Errorf("/v2/assets.json = %s/%s, want printer/high", v2.DeviceType, v2.Confidence)
	}
	if !hasBasis(v2, "mdns", "supporting") || !hasBasis(v2, "http", "supporting") || hasBasis(v2, "vendor", "supporting") {
		t.Errorf("type_basis = %+v", v2.TypeBasis)
	}
}
