# One device, traced from packet to JSON

Reproduce with:

    go test ./analysis -run TestTraceOnePrinter -v

The test builds three packets in code (no real capture) for one MAC whose
vendor, D-Link, sells routers, switches and cameras, so the vendor name alone
says nothing about the device type.

## Step 1: packet to scope and device key

Every packet gets a scope: capture interface + VLAN state (`tagged`, `untagged`
or `unknown`). The device key is scope + MAC, so the same MAC on another VLAN
is another record. Here: `if0 / untagged / 04:ba:d6:00:00:01`. The frame number
(1, 2, 3, ...) is kept for every piece of evidence.

## Step 2: facts per packet

| Frame | Packet | What the tracker records |
| --- | --- | --- |
| 1 | DHCP request, requested address 192.168.1.40, hostname OFFICE-PRN | The address is only **tentative** (asked for, not granted). Hostname set. Type still `unknown` / `low`. |
| 2 | mDNS from 192.168.1.40: SRV `Office._ipp._tcp` -> `printer1.local`, A `printer1.local` = 192.168.1.40 | Address ownership: the sender's own source IP equals the A record, so this MAC owns `printer1.local` and the pending service is linked once. The address becomes **current** (the device used it). Evidence `mdns _ipp._tcp` -> printer. Type `printer` / `medium`. |
| 3 | HTTP response from 192.168.1.40:80, `Server: CUPS/2.4` | The source address is private (not a remote server relayed by the router), so the banner belongs to this device. Evidence `http banner: CUPS/2.4` -> printer. Two independent protocol sources agree: `printer` / `high`. |

If the A record had pointed to another IP (an mDNS proxy), the service would
stay unlinked until some device is seen using that address
(`TestMDNSProxyDoesNotOwnForeignService`).

## Step 3: classification

Sources are ranked LLDP/CDP > mDNS > HTTP/SSDP/gateway > hostname > vendor.
Two agreeing sources give `high`. The vendor is not used because D-Link does
not identify a device class; `type_note` says so.

## Step 4: final `/v2/assets.json` record (actual test output)

```json
{
  "id": "if0/untagged/04:ba:d6:00:00:01",
  "scope": { "interface": "if0", "vlan": { "state": "untagged" } },
  "mac": "04:ba:d6:00:00:01",
  "addresses": { "ipv4": { "current": "192.168.1.40" } },
  "vendor": "D-Link Corporation",
  "hostname": "OFFICE-PRN",
  "device_type": "printer",
  "confidence": "high",
  "type_basis": [
    { "source": "mdns", "claim": "mdns _ipp._tcp", "suggests": "printer", "role": "supporting" },
    { "source": "http", "claim": "http banner: CUPS/2.4", "suggests": "printer", "role": "supporting" }
  ],
  "type_note": "vendor D-Link Corporation does not identify a device class and is not used",
  "evidence": [
    { "claim": "dhcp requested address (tentative)", "frame": 1 },
    { "claim": "dhcp hostname", "frame": 1 },
    { "claim": "mdns _ipp._tcp", "frame": 2 },
    { "claim": "http banner: CUPS/2.4", "frame": 3 },
    { "claim": "mac oui", "derived": true }
  ]
}
```

State after each packet (from the test log):

    frame 1: tentative 192.168.1.40, unknown/low
    frame 2: current   192.168.1.40, printer/medium
    frame 3: current   192.168.1.40, printer/high

## Step 5: what `/assets.json` shows for the same device

One record per MAC with the older fields only (`ip`, `mac`, `vendor`,
`device_type`, `confidence`, `hostname`, `evidence`, times). The older logic
still lets the vendor guess apply there, which is a known difference to
confirm with Sir.
