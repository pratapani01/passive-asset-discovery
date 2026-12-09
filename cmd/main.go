package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/google/gopacket"

	"passive-asset-discovery/analysis"
	"passive-asset-discovery/capture"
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
	tshark := flag.String("tshark", "", "path to tshark (live mode on Linux and macOS only, found automatically if empty)")
	allowPartial := flag.Bool("allow-partial", false, "capture file mode: keep going with the devices read so far when the file ends early (default is to fail)")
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

	var status *capture.StatusTracker
	var ln net.Listener

	if args[0] == "live" {
		iface := capture.DefaultInterface()
		if len(args) > 1 {
			iface = args[1]
		}
		if iface == "" {
			fatal("no default interface on this system, pass one (for example: passive-scan live wlan0)")
		}

		// Take the viewer port first: if it is busy, say so before capturing.
		var err error
		if ln, err = net.Listen("tcp", *addr); err != nil {
			fatal(err.Error())
		}

		status = capture.NewStatusTracker(iface)
		// A live capture is one interface. Whether VLAN tags are visible
		// depends on the platform: the Windows Wi-Fi capture delivers frames
		// without them, so the VLAN is reported as unknown.
		tracker.SetCapture(func(gopacket.Packet) string { return "live:" + iface }, capture.LiveShowsVLANTags)
		// The capture is restarted if it ends by itself (adapter reset, the
		// computer slept). The viewer starts even if the capture cannot, so
		// /status.json can say why (for example: permission required).
		sup := &capture.Supervisor{
			Status: status,
			Open: func() (capture.PacketSource, error) {
				opened, err := capture.OpenLive(iface, *tshark, status)
				if err != nil {
					fmt.Fprintln(os.Stderr, "capture failed:", err)
					return nil, err
				}
				fmt.Fprintf(os.Stderr, "Listening on %s (passive, nothing is sent)\n", iface)
				return opened, nil
			},
			Consume: func(src capture.PacketSource) error {
				err := tracker.Consume(src)
				msg := "capture ended"
				if err != nil {
					msg += ": " + err.Error()
				}
				if d, ok := src.(interface{ Diagnostics() string }); ok && d.Diagnostics() != "" {
					msg += " (" + d.Diagnostics() + ")"
				}
				fmt.Fprintln(os.Stderr, msg)
				return err
			},
		}
		stop = func() {
			sup.Stop()
			status.SetState(capture.StateStopped)
		}
		go sup.Run()
	} else {
		pcap, err := capture.NewPCAPSource(args[0])
		if err != nil {
			fatal(err.Error())
		}
		status = capture.NewFileStatus(args[0])
		// A recorded file shows the frames as they were captured, tags included.
		// pcapng files name their interfaces by index within the file.
		tracker.SetCapture(func(p gopacket.Packet) string {
			return fmt.Sprintf("file:if%d", p.Metadata().InterfaceIndex)
		}, true)
		src := capture.NewCountingSource(pcap, status)
		err = tracker.Consume(src)
		src.Close()
		if err != nil {
			if !*allowPartial {
				fatal(fmt.Sprintf("capture file ended early or could not be read: %v (use -allow-partial to keep the devices read so far)", err))
			}
			status.Partial(err)
			fmt.Fprintln(os.Stderr, "warning: partial result, capture ended early:", err)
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

	mux := newMux(tracker, status)

	shown := *addr
	if strings.HasPrefix(shown, ":") {
		shown = "localhost" + shown
	}
	fmt.Fprintf(os.Stderr, "Viewer: http://%s/viewer.html (Ctrl+C to stop)\n", shown)

	if ln == nil {
		var err error
		if ln, err = net.Listen("tcp", *addr); err != nil {
			fatal(err.Error())
		}
	}
	srv := &http.Server{Handler: protect(mux, *addr), ReadHeaderTimeout: 5 * time.Second}
	if err := srv.Serve(ln); err != nil {
		stop()
		fatal(err.Error())
	}
}
