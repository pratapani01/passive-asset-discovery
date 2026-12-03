package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"passive-asset-discovery/analysis"
	"passive-asset-discovery/capture"
	"passive-asset-discovery/web"
)

func encodeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeResponse(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := encodeJSON(w, v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "error:", msg)
	os.Exit(1)
}

func usage() {
	fmt.Fprint(os.Stderr, `Usage:
  passive-scan [flags] <capture.pcap | capture.pcapng>
  passive-scan [flags] live [interface]

Flags:
`)
	flag.PrintDefaults()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "address the web viewer listens on")
	tshark := flag.String("tshark", "", "path to tshark (live mode only, found automatically if empty)")
	noWeb := flag.Bool("no-web", false, "capture file mode: print the JSON and exit without starting the viewer")
	flag.Usage = usage
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}

	tracker := analysis.NewTracker()
	stop := func() {}

	if args[0] == "live" {
		iface := capture.DefaultInterface()
		if len(args) > 1 {
			iface = args[1]
		}
		if iface == "" {
			fatal("no default interface on this system, pass one (for example: passive-scan live wlan0). List them with: tshark -D")
		}

		tsharkBin, err := capture.FindTshark(*tshark)
		if err != nil {
			fatal(err.Error())
		}
		src, err := capture.NewLiveSource(tsharkBin, iface)
		if err != nil {
			fatal(err.Error())
		}

		stop = func() { src.Close() }

		go func() {
			err := tracker.Consume(src)
			msg := "capture stopped"
			if err != nil {
				msg += ": " + err.Error()
			}
			if diag := src.Diagnostics(); diag != "" {
				msg += " (" + diag + ")"
			}
			fmt.Fprintln(os.Stderr, msg)
		}()

		fmt.Fprintf(os.Stderr, "Listening on %s (passive, nothing is sent)\n", iface)
	} else {
		src, err := capture.NewPCAPSource(args[0])
		if err != nil {
			fatal(err.Error())
		}
		err = tracker.Consume(src)
		src.Close()
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning: capture ended early:", err)
		}

		if err := encodeJSON(os.Stdout, tracker.Snapshot()); err != nil {
			fatal(err.Error())
		}
		if *noWeb {
			return
		}
	}

	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-interrupt
		stop()
		os.Exit(0)
	}()

	files := http.FileServer(http.FS(web.Files))
	mux := http.NewServeMux()
	mux.HandleFunc("/assets.json", func(w http.ResponseWriter, r *http.Request) {
		writeResponse(w, tracker.Snapshot())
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

	shown := *addr
	if strings.HasPrefix(shown, ":") {
		shown = "localhost" + shown
	}
	fmt.Fprintf(os.Stderr, "Viewer: http://%s/viewer.html (Ctrl+C to stop)\n", shown)

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		stop()
		fatal(err.Error())
	}
}
