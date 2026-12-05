package analysis

import (
	"bytes"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"passive-asset-discovery/fingerprints"
)

const (
	mdnsPort = 5353
	ssdpPort = 1900
)

func udpPayload(packet gopacket.Packet, port layers.UDPPort) ([]byte, bool) {
	udp, ok := packet.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if !ok || (udp.SrcPort != port && udp.DstPort != port) {
		return nil, false
	}
	return udp.Payload, true
}

func parseMDNSResponse(packet gopacket.Packet) (*layers.DNS, bool) {
	payload, ok := udpPayload(packet, mdnsPort)
	if !ok {
		return nil, false
	}

	var dns layers.DNS
	if err := dns.DecodeFromBytes(payload, gopacket.NilDecodeFeedback); err != nil || !dns.QR {
		return nil, false
	}
	return &dns, true
}

func mdnsRecords(dns *layers.DNS) []layers.DNSResourceRecord {
	records := make([]layers.DNSResourceRecord, 0, len(dns.Answers)+len(dns.Additionals))
	records = append(records, dns.Answers...)
	return append(records, dns.Additionals...)
}

// bannerFromHead reads the Server header from the start of an HTTP response.
func bannerFromHead(head []byte) (string, string, bool) {
	if len(head) > 2048 {
		head = head[:2048]
	}
	if end := bytes.Index(head, []byte("\r\n\r\n")); end >= 0 {
		head = head[:end]
	}
	if server, found := headerValues(head)["server"]; found {
		if banner := cleanText([]byte(server), 80); banner != "" {
			return banner, "http banner: " + banner, true
		}
	}
	return "", "", false
}

// HTTPBannerClue reads the Server header of a response that fits in one
// packet. The tracker uses httpReassembler for headers split over packets.
func HTTPBannerClue(packet gopacket.Packet) (string, string, bool) {
	tcp, ok := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok || !bytes.HasPrefix(tcp.Payload, []byte("HTTP/")) {
		return "", "", false
	}
	return bannerFromHead(tcp.Payload)
}

func SSDPClue(packet gopacket.Packet) (string, string, bool) {
	payload, ok := udpPayload(packet, ssdpPort)
	if !ok {
		return "", "", false
	}
	if !bytes.HasPrefix(payload, []byte("NOTIFY ")) && !bytes.HasPrefix(payload, []byte("HTTP/1.1 200")) {
		return "", "", false
	}
	if len(payload) > 2048 {
		payload = payload[:2048]
	}

	headers := headerValues(payload)
	text := strings.Join([]string{headers["nt"], headers["st"], headers["usn"], headers["server"]}, " ")

	if deviceType, token, found := fingerprints.MatchSSDP(text); found {
		return deviceType, "ssdp " + token, true
	}
	if server := cleanText([]byte(headers["server"]), 80); server != "" {
		return fingerprints.GuessTypeFromBanner(server), "ssdp server: " + server, true
	}
	return "", "", false
}

func headerValues(head []byte) map[string]string {
	values := make(map[string]string)

	for _, line := range bytes.Split(head, []byte("\r\n")) {
		name, value, found := bytes.Cut(line, []byte(":"))
		if !found {
			continue
		}

		key := strings.ToLower(strings.TrimSpace(string(name)))
		if _, seen := values[key]; !seen {
			values[key] = strings.TrimSpace(string(value))
		}
	}
	return values
}
