package analysis

import (
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func tcpSegment(t *testing.T, ts time.Time, srcMAC, srcIP string, srcPort uint16, seq uint32, payload string) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: mustMAC(t, srcMAC), DstMAC: mustMAC(t, "02:11:22:33:44:55"), EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP,
		SrcIP: net.ParseIP(srcIP).To4(), DstIP: net.ParseIP("192.168.1.50").To4()}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: 40000, Seq: seq, ACK: true, PSH: true, Window: 1000}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	p := buildPacket(t, ts, eth, ip, tcp, gopacket.Payload(payload))
	return p
}

const camMAC = "02:99:99:99:99:99"

// Guide A12: a Server header split over two segments is still read.
func TestHTTPHeaderSplitAcrossSegments(t *testing.T) {
	tracker := NewTracker()
	part1 := "HTTP/1.1 200 OK\r\nServ"
	part2 := "er: App-webs/\r\n\r\n"
	tracker.Add(tcpSegment(t, timeZero, camMAC, "192.168.1.60", 80, 1000, part1))
	if _, typ, _ := assetByMAC(t, tracker, camMAC); typ == "ip_camera" {
		t.Fatal("type decided before the header was complete")
	}
	tracker.Add(tcpSegment(t, timeZero.Add(time.Second), camMAC, "192.168.1.60", 80, 1000+uint32(len(part1)), part2))
	if _, typ, _ := assetByMAC(t, tracker, camMAC); typ != "ip_camera" {
		t.Fatalf("type = %q, want ip_camera from the reassembled header", typ)
	}
}

// Repeated segments must not raise confidence or add evidence twice.
func TestHTTPRepetitionDoesNotInflate(t *testing.T) {
	tracker := NewTracker()
	msg := "HTTP/1.1 200 OK\r\nServer: App-webs/\r\n\r\n"
	for i := 0; i < 5; i++ {
		tracker.Add(tcpSegment(t, timeZero.Add(time.Duration(i)*time.Second), camMAC, "192.168.1.60", 80, 1000, msg))
	}
	a, _ := assetFor(t, tracker, camMAC)
	if a.Confidence == "high" {
		t.Errorf("confidence = %q after repeats of one banner", a.Confidence)
	}
	n := 0
	for _, e := range a.Evidence {
		if e == "http banner: App-webs/" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("banner evidence recorded %d times, want 1", n)
	}
}

// A missing segment drops the stream; nothing is guessed.
func TestHTTPGapDropsStream(t *testing.T) {
	tracker := NewTracker()
	tracker.Add(tcpSegment(t, timeZero, camMAC, "192.168.1.60", 80, 1000, "HTTP/1.1 200 OK\r\nServ"))
	tracker.Add(tcpSegment(t, timeZero, camMAC, "192.168.1.60", 80, 5000, "er: App-webs/\r\n\r\n"))
	if _, typ, _ := assetByMAC(t, tracker, camMAC); typ == "ip_camera" {
		t.Fatal("a header with a gap was used")
	}
	if len(tracker.http.streams) != 0 {
		t.Fatalf("%d streams kept after a gap", len(tracker.http.streams))
	}
}

// Memory stays bounded when many connections never finish their headers.
func TestHTTPStreamTableIsBounded(t *testing.T) {
	tracker := NewTracker()
	for i := 0; i < 3*maxHTTPStreams; i++ {
		tracker.Add(tcpSegment(t, timeZero.Add(time.Duration(i)*time.Millisecond), camMAC, "192.168.1.60", uint16(1000+i), 1, "HTTP/1.1 200 OK\r\nServ"))
	}
	if n := len(tracker.http.streams); n > maxHTTPStreams {
		t.Fatalf("%d streams, limit is %d", n, maxHTTPStreams)
	}
}

func TestHTTPStreamExpires(t *testing.T) {
	tracker := NewTracker()
	part1 := "HTTP/1.1 200 OK\r\nServ"
	tracker.Add(tcpSegment(t, timeZero, camMAC, "192.168.1.60", 80, 1000, part1))
	late := timeZero.Add(httpStreamExpires + time.Second)
	tracker.Add(tcpSegment(t, late, camMAC, "192.168.1.60", 80, 1000+uint32(len(part1)), "er: App-webs/\r\n\r\n"))
	if _, typ, _ := assetByMAC(t, tracker, camMAC); typ == "ip_camera" {
		t.Fatal("an expired stream was completed")
	}
}

// HTTPS is encrypted: no stream is started and nothing is claimed.
func TestHTTPSIsNotRead(t *testing.T) {
	tracker := NewTracker()
	tracker.Add(tcpSegment(t, timeZero, camMAC, "192.168.1.60", 443, 1, "\x16\x03\x03\x00\x30Server: App-webs/\r\n\r\n"))
	if len(tracker.http.streams) != 0 {
		t.Fatal("a stream was started for non-HTTP data")
	}
}
