
# Attack map

**Summary**: Cross-reference table from threat class → which sloth view (or wiki concept page) is the right entry point.

**Sources**: `docs/views/README.md`, `docs/views/alerts.md`, all per-view docs.

**Last updated**: 2026-11-08 (ADS-B emergency declarations, flag only); 2026-11-03 (GNSS receiver attacks); 2026-10-15.

---

## Network-layer attacks

| Threat | Start here |
|--------|------------|
| DGA / DNS tunnelling | [dns.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/dns.md), [[alerts]] (`NXDOMAIN_BURST`) |
| TLS downgrade / weak crypto | [tls.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/tls.md), [[ja3-fingerprinting]] |
| Implant / C2 fingerprint | [[ja3-fingerprinting]], [[beacon-detection]] |
| ARP spoofing / MITM | [arp.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/arp.md) |
| Rogue DHCP | [dhcp.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/dhcp.md) |
| Port scan | [[alerts]] (`PORT_SCAN`) |
| Credential stuffing on HTTP | [http.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/http.md) |
| Threat-intel domain / IP hit | [[threat-intel]], [[alerts]] |
| Responder / LLMNR poisoning | [nbns.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/nbns.md) |
| UPnP-IGD abuse / CallStranger | [ssdp.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/ssdp.md) |
| NTP amplification | [ntp.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/ntp.md) |
| ICMP tunnel / RA flood | [icmp.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/icmp.md) |

## WiFi / 802.11 attacks

| Threat | Start here |
|--------|------------|
| Evil-twin / rogue AP | [beacons.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/beacons.md), [deauth.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/deauth.md), [[wifi-sigint]] |
| WPA capture / PMKID harvest | [eapol.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/eapol.md), [[wifi-sigint]] |
| Deauth-driven handshake harvest | [deauth.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/deauth.md) + [eapol.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/eapol.md) |
| Hidden-SSID disclosure | [beacons.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/beacons.md) (revealed `*` rows) |
| Probe-request PNL leakage | [probe.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/probe.md), [pnl.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/pnl.md) |
| MAC-randomisation deanonymisation | [[mac-randomisation]], [seqnum.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/seqnum.md), [pnl.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/pnl.md) |
| KARMA / mana — auto-respond to every probe | [pnl.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/pnl.md), [assoc.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/assoc.md) |
| Beacon flood (mdk3/4) | [beacons.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/beacons.md) |

## GNSS receiver attacks (`--gps`)

| Threat | Start here |
|--------|------------|
| GPS jamming / interference | [gnss.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/gnss.md), [[gnss]], [[alerts]] (`GNSS_JAMMING`) |
| GPS spoofing | [gnss.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/gnss.md), [[alerts]] (`GNSS_SPOOF_SUSPECT`) |
| Receiver clock moved (host time steered by GNSS) | [[gnss]] (the clock offset), [[alerts]] (`GNSS_TIME_JUMP`) |
| Position moved implausibly | [[location]], [[alerts]] (`GNSS_POSITION_JUMP`) |
| Aircraft declaring an emergency (7500 / 7600 / 7700 or ADS-B status; flag only, may be forged) | [[adsb]], [[alerts]] (`ADSB_EMERGENCY`) |

## Triage tips

- **Bold IP across multiple [[dashboard]] panels** → start with
  [connections.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/connections.md) and pivot to
  [packets.md](https://github.com/SpaceTrucker2196/sloth/blob/main/docs/views/packets.md).
- **Sustained CRIT alert** → the alert footer shows RIR + hosting-org
  enrichment; the alert key already names the IP / domain.
- **WiFi anomaly** → run the four [[wifi-sigint]] views side-by-side;
  they're designed to compose.

## Related pages

- [[alerts]] — the <!-- count:rules -->106<!-- /count --> alert kinds (<!-- count:rules-wifi -->101<!-- /count --> raised by `sloth-wifi`, <!-- count:rules-rf -->7<!-- /count --> by `sloth-rf`) and what each one keys on.
- [[threat-intel]] — the IOC list and its match semantics.
- [[ja3-fingerprinting]] — TLS-client identification primitive.
- [[beacon-detection]] — C2 periodicity detector.
- [[mac-randomisation]] — the seqnum deanonymisation primitive.
- [[wifi-sigint]] — the four 802.11 SIGINT views.
