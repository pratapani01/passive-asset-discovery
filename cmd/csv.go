package main

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"

	"passive-asset-discovery/analysis"
)

var csvHeader = []string{
	"interface", "vlan", "mac", "ipv4_current", "ipv4_tentative", "ipv4_history",
	"ipv6", "vendor", "hostname", "device_type", "confidence", "evidence",
	"type_note", "first_seen", "last_seen",
}

// safeCell stops a spreadsheet from running text as a formula. Host names and
// banners come from the network, so anyone on it could send "=HYPERLINK(...)".
// Cells that start with = + - @ or a tab or carriage return get a leading
// apostrophe, which spreadsheets show as plain text.
func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// writeCSV writes one row per device from the /v2/assets.json data.
func writeCSV(w io.Writer, a analysis.AssetsV2) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, d := range a.Devices {
		var v4cur, v4tent string
		var v4hist []string
		if d.Addresses.IPv4 != nil {
			v4cur, v4tent, v4hist = d.Addresses.IPv4.Current, d.Addresses.IPv4.Tentative, d.Addresses.IPv4.History
		}
		ev := make([]string, 0, len(d.Evidence))
		for _, e := range d.Evidence {
			s := e.Claim
			if e.Frame > 0 {
				s += fmt.Sprintf(" [#%d]", e.Frame)
			}
			ev = append(ev, s)
		}
		row := []string{
			d.Scope.Interface, d.Scope.VLAN.String(), d.MAC, v4cur, v4tent,
			strings.Join(v4hist, " "), strings.Join(d.Addresses.IPv6, " "),
			d.Vendor, d.Hostname, d.DeviceType, d.Confidence,
			strings.Join(ev, "; "), d.TypeNote, d.FirstSeen, d.LastSeen,
		}
		for i := range row {
			row[i] = safeCell(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
