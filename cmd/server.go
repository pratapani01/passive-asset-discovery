package main

import (
	"net/http"

	"passive-asset-discovery/analysis"
	"passive-asset-discovery/capture"
	"passive-asset-discovery/web"
)

// newMux builds the HTTP interface. status is nil for a recorded file read
// without a live source.
//
//	/assets.json     version 1: one record per MAC address, original fields
//	/v2/assets.json  version 2: one record per interface, VLAN and MAC address,
//	                 with address history and structured evidence
//	/v2/assets.csv   the version 2 devices as a spreadsheet file
//	/network.json    subnet and gateway of the largest network
//	/status.json     capture state and counters
func newMux(tracker *analysis.Tracker, status *capture.StatusTracker) *http.ServeMux {
	files := http.FileServer(http.FS(web.Files))
	mux := http.NewServeMux()
	mux.HandleFunc("/assets.json", func(w http.ResponseWriter, r *http.Request) {
		writeResponse(w, tracker.Snapshot())
	})
	mux.HandleFunc("/v2/assets.json", func(w http.ResponseWriter, r *http.Request) {
		writeResponse(w, tracker.SnapshotV2())
	})
	mux.HandleFunc("/v2/assets.csv", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="devices.csv"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte("\xEF\xBB\xBF")) // byte order mark, so Excel reads UTF-8
		if err := writeCSV(w, tracker.SnapshotV2()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("/status.json", func(w http.ResponseWriter, r *http.Request) {
		if status == nil {
			writeResponse(w, capture.Status{State: capture.StateStopped, Source: "file"})
			return
		}
		writeResponse(w, status.Snapshot())
	})
	mux.HandleFunc("/network.json", func(w http.ResponseWriter, r *http.Request) {
		writeResponse(w, tracker.Network())
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/viewer.html", http.StatusFound)
			return
		}
		files.ServeHTTP(w, r)
	})
	return mux
}
