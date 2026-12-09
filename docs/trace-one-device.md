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

Sources are ranked LLDP/CDP > mDNS > HTTP/SSDP/gateway > hostname. Two agreeing
sources give `high`. The vendor is never a source: D-Link does not identify a
device class, so it is not used, and `type_note` says so. (For vendors that make
essentially one kind of device the vendor is only a hint; see the README.)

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

## Step 5: the same device in `/assets.json`

One record per MAC, legacy fields and legacy rules (the vendor name can win):

```json
{
  "ip": "192.168.1.40",
  "mac": "04:ba:d6:00:00:01",
  "vendor": "D-Link Corporation",
  "device_type": "router",
  "confidence": "low",
  "hostname": "printer1",
  "evidence": ["mdns hostname", "mdns _ipp._tcp", "http banner: CUPS/2.4", "mac oui"]
}
```

Same device, two answers: `/assets.json` says `router`/`low` (the vendor
guess), `/v2/assets.json` says `printer`/`high` with the evidence. This is the
regression case `TestDLinkPrinterWhatEachEndpointReturns`. Consumers that need
evidence-based classification should use `/v2/assets.json`.

## Same MAC on two VLANs, both endpoints

Test `TestSameMACOnTwoVLANs` (`go test ./cmd -run TestSameMACOnTwoVLANs -v`).
Input: three frames from MAC `02:11:22:33:44:55`: VLAN 10 / 192.168.10.20 at
t+0 s, VLAN 20 / 192.168.20.30 at t+1 s, VLAN 10 / 192.168.10.20 at t+2 s.

`/v2/assets.json` shows each scope separately (shortened):

```json
{ "version": 2, "devices": [
  { "id": "file:if0/vlan:10/02:11:22:33:44:55",
    "scope": { "interface": "file:if0", "vlan": { "state": "tagged", "id": 10 } },
    "mac": "02:11:22:33:44:55",
    "addresses": { "ipv4": { "current": "192.168.10.20" } },
    "first_seen": "2023-11-14T22:13:20Z", "last_seen": "2023-11-14T22:13:22Z" },
  { "id": "file:if0/vlan:20/02:11:22:33:44:55",
    "scope": { "interface": "file:if0", "vlan": { "state": "tagged", "id": 20 } },
    "mac": "02:11:22:33:44:55",
    "addresses": { "ipv4": { "current": "192.168.20.30" } },
    "first_seen": "2023-11-14T22:13:21Z", "last_seen": "2023-11-14T22:13:21Z" }
] }
```

`/assets.json` keeps one record for the MAC: the scope observed most recently
(VLAN 10, last packet at t+2 s):

```json
[ { "ip": "192.168.10.20", "mac": "02:11:22:33:44:55", "vendor": "",
    "device_type": "unknown", "confidence": "low",
    "evidence": ["private (random) mac"],
    "first_seen": "2023-11-14T22:13:20Z", "last_seen": "2023-11-14T22:13:22Z" } ]
```

Selection rule: latest packet time wins; on an exact tie the smaller scope id
wins (`TestAssetsJSONPicksMostRecentScopeAndBreaksTiesByID`).
