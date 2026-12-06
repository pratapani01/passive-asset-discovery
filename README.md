# Passive Asset Discovery

Identifies the devices on a network by listening to its traffic. The tool never
sends a packet, never scans and never connects to a device. It reads either a
recorded capture file (`.pcap` / `.pcapng`) or live traffic from a network
interface, and builds an inventory of what it saw.

For every device it reports the IP address, the MAC address, the vendor, a guess
of the device type (router, phone, printer, camera, ...), how confident that
guess is, and the evidence behind it. Results are shown as JSON and in a small
web page that refreshes by itself.

## What it can do today

- Read recorded captures in pcap and pcapng format.
- Listen live on a network interface. On Windows this is built in (Windows
  Packet Monitor, no Wireshark or Npcap needed). Linux and macOS still use
  Wireshark's `tshark`. The tool itself stays pure Go and builds without CGO.
- List every device seen, with first-seen and last-seen times. A device that
  joins while the tool is running appears within a few seconds.
- Look up the vendor from the MAC address using the full IEEE OUI list, which is
  embedded in the binary (about 35,000 entries).
- Recognise phones that use a random (private) MAC address, which have no vendor.
- Read IPv6 link-local addresses and neighbour discovery (a global address is
  only given to the MAC that neighbour discovery names), LLDP and CDP switch
  announcements (management IP, host name, model, port, chassis and capabilities,
  shown under `infrastructure`), DHCP ACK replies (client and router), mDNS
  services tied to the host that owns the address, and HTTP `Server` headers
  split over several TCP segments (bounded: 256 streams, 2 KiB each, 30 s).
- Guess the device type from independent clues: vendor name, DHCP hostname,
  mDNS hostname and service announcements, HTTP `Server` banners, SSDP/UPnP
  announcements.
- Rate each guess `low`, `medium` or `high` and list the evidence used.
- Find the default gateway (the MAC that forwards traffic from public IP
  addresses) and the subnet.
- Report TCP ports as open when a device is seen answering a connection
  (SYN-ACK). This is inferred from traffic only; nothing is probed.
- Show everything in a web viewer, and print the same data as JSON.
- Produce the same output every time for the same input (devices are sorted).

## Requirements

- To build: Go 1.21 or newer, and internet access the first time to download
  the `gopacket` module.
- To read a capture file: nothing else.
- To capture live on Windows: nothing to install, but the terminal must be run
  as Administrator (Windows 10/11 with `Pktmonapi.dll`; the tested
  configuration for this milestone is Windows 11 build 26300 (10.0.26300) with
  an Intel AX200 Wi-Fi adapter, run from an Administrator terminal; no support
  range for other Windows versions is published yet).
  If the permission is missing the viewer starts anyway and shows
  "Permission required".
- Live capture on Linux and macOS: **out of scope for this milestone.** The
  `tshark` path that still exists is legacy and unverified; do not rely on it.
  Reading recorded `.pcap` and `.pcapng` files is supported on every platform.
- On a normal switched or Wi-Fi network one computer sees only its own traffic
  plus broadcast and multicast traffic (ARP, DHCP, mDNS, SSDP). A device that
  stays quiet may not show up until it announces itself. Seeing everything
  needs a mirror (SPAN) port, the router, or a Wi-Fi adapter in monitor mode.
- Open ports appear only when the connection handshake passed the capture point.
- Phones with random MACs have no vendor. Their type depends on hostname clues.
- Device types are heuristics based on keyword rules. Check the `evidence` and
  `confidence` before relying on a result.
- IPv4 only. IPv6 addresses and neighbour discovery are not read.
- The subnet is assumed to be a /24 unless a DHCP reply with the mask was seen.
- The default gateway is the sender of traffic from public IP addresses, so it is
  only known once such traffic has been seen.
- The inventory lives in memory and is lost when the tool stops.
- The viewer has no login. Keep the default local address unless the network is
  trusted.
- Native live capture has been tried on Windows 11 (build 26300) with Wi-Fi
  only. Frames are read after Windows has decrypted them; frames that are still
  encrypted, management frames and A-MSDU frames are counted as skipped.
- Memory is bounded: at most 20000 devices (the least recently seen tenth is dropped when the limit is reached, the gateway is kept, and the viewer shows how many were dropped), 32 evidence entries and 64 open ports per device, 256 HTTP streams, 512 mDNS hosts.
- Only Ethernet capture files are read. A file with another link type, or a pcapng file that mixes link types, is rejected with an error instead of looking like an empty network.
- Linux and macOS live capture still go through `tshark` and are not tested.

## Possible next steps

- Read IPv6 and neighbour discovery traffic.
- Use the DHCP parameter request list (option 55) as a fingerprint.
- Use TLS server names and more mDNS records to improve type guesses.
- Save the inventory to disk and keep a history per device.
- Raise an alert when a new device joins.
- Export to CSV.
- Add labelled sample captures per device type to check accuracy.
- Run on the router or a mirror port for full visibility.
