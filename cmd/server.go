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
