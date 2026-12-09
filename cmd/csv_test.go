package main

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"passive-asset-discovery/analysis"
)

func TestCSVOneRowPerScopedDevice(t *testing.T) {
	a := analysis.AssetsV2{Devices: []analysis.DeviceV2{
		{MAC: "aa:aa:aa:00:00:01", Scope: analysis.ScopeV2{Interface: "if0", VLAN: analysis.VLAN{State: "tagged", ID: 10}},
			Addresses:  analysis.AddressesV2{IPv4: &analysis.IPv4V2{Current: "10.0.10.35", History: []string{"10.0.10.20"}}},
			DeviceType: "printer", Confidence: "high",
			Evidence: []analysis.EvidenceV2{{Claim: "mdns _ipp._tcp", Frame: 2}, {Claim: "mac oui", Derived: true}}},
		{MAC: "aa:aa:aa:00:00:01", Scope: analysis.ScopeV2{Interface: "if0", VLAN: analysis.VLAN{State: "tagged", ID: 20}}},
	}}
	var b bytes.Buffer
	if err := writeCSV(&b, a); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want header + 2", len(rows))
	}
	if rows[1][3] != "10.0.10.35" || rows[1][5] != "10.0.10.20" || !strings.Contains(rows[1][11], "mdns _ipp._tcp [#2]") {
		t.Errorf("row 1 = %v", rows[1])
	}
	if rows[1][1] == rows[2][1] {
		t.Errorf("the two VLANs must be different rows: %v %v", rows[1][1], rows[2][1])
	}
}

func TestCSVDoesNotRunFormulas(t *testing.T) {
	for _, in := range []string{`=HYPERLINK("http://x","y")`, "+1+1", "-2", "@SUM(A1)", "\tcmd"} {
		if got := safeCell(in); got[0] != '\'' {
			t.Errorf("%q not neutralised: %q", in, got)
		}
	}
	if safeCell("printer-1") != "printer-1" || safeCell("") != "" {
		t.Error("normal text must stay unchanged")
	}
}
