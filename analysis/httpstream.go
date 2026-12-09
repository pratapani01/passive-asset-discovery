package analysis

import (
	"bytes"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Limits for HTTP header reassembly. They keep memory bounded on a busy link.
const (
	maxHTTPStreams    = 256
	maxHTTPHeadBytes  = 2048
	httpStreamExpires = 30 * time.Second
)

type httpStream struct {
	buf  []byte
	next uint32 // sequence number of the next byte we expect
	last time.Time
}

// httpReassembler collects the start of an HTTP response that was split over
// several TCP segments, so a Server header cut in two is still read. It
// follows one direction of one connection, in order only: a gap, a stream that
// goes quiet for httpStreamExpires, or a full table drops the stream instead
// of guessing. Repeated segments (retransmissions) add nothing.
type httpReassembler struct {
	streams map[string]*httpStream
}

func flowKey(packet gopacket.Packet) (string, bool) {
	nl, tl := packet.NetworkLayer(), packet.TransportLayer()
	if nl == nil || tl == nil {
		return "", false
	}
	return nl.NetworkFlow().String() + "|" + tl.TransportFlow().String(), true
}

func (r *httpReassembler) dropOldest() {
	var oldestKey string
	var oldest time.Time
	for k, s := range r.streams {
		if oldestKey == "" || s.last.Before(oldest) {
			oldestKey, oldest = k, s.last
		}
	}
	delete(r.streams, oldestKey)
}

// feed returns the banner once the response headers are complete.
func (r *httpReassembler) feed(packet gopacket.Packet, now time.Time, scope string) (string, string, bool) {
	tcp, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok || len(tcp.Payload) == 0 {
		return "", "", false
	}
	key, ok := flowKey(packet)
	if !ok {
		return "", "", false
	}
	key = scope + "|" + key // the same addresses on two VLANs are two flows
	if r.streams == nil {
		r.streams = make(map[string]*httpStream)
	}

	st := r.streams[key]
	if st != nil && now.Sub(st.last) > httpStreamExpires {
		delete(r.streams, key)
		st = nil
	}

	switch {
	case st == nil:
		if !bytes.HasPrefix(tcp.Payload, []byte("HTTP/")) {
			return "", "", false // not the start of an HTTP response (or TLS)
		}
		if len(r.streams) >= maxHTTPStreams {
			r.dropOldest()
		}
		st = &httpStream{}
		r.streams[key] = st
		st.buf = append(st.buf, tcp.Payload...)
	case tcp.Seq == st.next:
		st.buf = append(st.buf, tcp.Payload...)
	case int32(tcp.Seq-st.next) < 0:
		return "", "", false // retransmission of bytes we already have
	default:
		delete(r.streams, key) // a segment is missing: do not guess
		return "", "", false
	}
	st.next = tcp.Seq + uint32(len(tcp.Payload))
	st.last = now

	if bytes.Contains(st.buf, []byte("\r\n\r\n")) || len(st.buf) >= maxHTTPHeadBytes {
		head := st.buf
		delete(r.streams, key)
		return bannerFromHead(head)
	}
	return "", "", false
}
