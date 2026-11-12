## What the rule checks

The capture side, `karma_observe_frame()` (`src/karma_detect.c`), is fed every Probe Request and every Probe Response by `src/capture/probe.c`. A directed Probe Request (non-empty SSID, unicast SA) is remembered in a 128-entry ring. A Probe Response is recorded on its BSSID's forge row only when its DA is a station whose directed probe for exactly that SSID arrived within `KARMA_FORGE_PAIR_S` (5 s, monotonic clock), and the SSID is not the BSSID's current name per `beacon_find_ssid()`. The capture path reveals a hidden AP's name from its probe response before this check, so a hidden AP answering for its own name is filtered.

`rule_karma_probe_forge()` (`src/alerts/rules_twin.c:2257`) walks the snapshot (`s->karma_forge`) and calls `karma_forged_ssids()`: the row's SSIDs that are neither the BSSID's current name nor anywhere in its beacon `ssid_history[]`. With no beacon row for the BSSID, or a history at `MAX_AP_SSID_HISTORY` (8), the answer is 0. At `karma.forge_ssids` (2) or more the rule fires, WARN. It is CRIT only when `karma_forge_captured()` finds a captured station: one the row sent a forged answer naming SSID X, whose association request to this BSSID asked for X (`assoc_req_t.requested_ssid`) no earlier than its first such answer and at most `karma.forge_assoc_s` (60 s) after its newest, and that the BSSID granted (an `assoc_t` row: association response status 0 or a key installed, seen no earlier than the first answer). The per-(SSID, station) first and newest answer times are on the row (`ans_first`/`ans_last`). Two stations answered, or the BSSID also beaconing `karma.ssid_thresh` (3) or more SSIDs, are reported (`to K stations`, `+beacon fan-out`) and stay WARN. Key `karmaforge:<bssid>`. Evidence: the newest answering Probe Response per forged name.

## The mechanism

Dai Zovi and Macaulay built KARMA as "a special access point that responded to any Probe Request, allowing us to serve any SSID requested by a client within range" [1]. airbase-ng ships the same behaviour as `-P`, which "causes the fake access point to respond to all probes regardless of the ESSIDs specified" [2]. Neither has to beacon the names it answers to; the stock airbase-ng beacon carries "default" [2]. `KARMA_AP` judges the beacon history alone, so that radio never becomes one of its candidates (`KARMA_AP.md` says so); this kind reads the answers.

## Evidence that proves it

The finding is the set of answers: a Probe Response from one BSSID naming SSID A to a station that had just asked for A, and another naming B, where neither A nor B was ever beaconed by that BSSID and neither is its name. The cited frames are those responses. The counts (names forged, stations answered, beacon fan-out) are on the stream as the BSSID's `karma_suspect` record (JSONL 1.3.0, the `[y]` row) and on slothweb's WiFi view in the "lures and key harvesting" card; slothweb shows this alert's detail since 2026-11-12, when the rule's `fan_note` (a word its audit refuses) became `fan`. CRIT adds the victim: a station that took a forged name and was let in, named as ` +captured <sta>`. Forging to many stations, or beside a beacon fan-out, is more bait, not a capture.

What refutes it: the BSSID beaconing those names later (the `-C` mode of airbase-ng, [2]) moves it to `KARMA_AP`'s fan-out instead, and the names stop counting as forged here; a hidden AP's own name never counts.

## Benign causes

- None known from the protocol: one BSS has one SSID, and the paper describes ordinary APs answering "Probe Requests containing their SSID" [1].
- Unverified: an 802.11ax Multiple BSSID transmitter that wrote a nontransmitted profile's SSID into its own response's SSID element would read as forging. sloth does not decode those profiles and this has not been checked against the clause.

## Assessment

The rule fills a stated gap rather than adding a parallel signal: `KARMA_AP`'s assessment records that the probe-response-only KARMA radio is out of its sight. Severity follows the owner's 2026-11-12 decision: WARN is bait offered, CRIT a victim captured. That also leaves the unverified MBSSID case above at WARN, since a station joining a real MBSSID profile asks for that profile's own name, which a correct transmitter beacons. The issue's latency signal (S3) is not built because no primary source for its threshold was found.

## Bibliography

1. D. A. Dai Zovi and S. A. Macaulay, "Attacking Automatic Wireless Network Selection", 2005 - https://www.theta44.org/karma/aawns.pdf (accessed 2026-11-11); `research/papers/daizovi-macaulay-2005-karma.md`.
2. aircrack-ng documentation, airbase-ng - https://www.aircrack-ng.org/doku.php?id=airbase-ng (accessed 2026-11-11); `research/tools/airbase-ng.md`.
3. MITRE ATT&CK T1557 Adversary-in-the-Middle - `research/mitre/T1557.md` (repo).

## Verification notes

Written 2026-11-11 with the rule, against `src/alerts/rules_twin.c:2164`, `src/karma_detect.{c,h}` and `src/capture/probe.c`. Revised 2026-11-12 for the severity decision, against `:2257`; the capture tests are `test_forge_captured_station_is_crit` and `test_forge_no_capture_without_each_part`. Quotations in [1] were read from the PDF's extracted text and in [2] from the page on the date given. The tests are `tests/test_karma.c :: test_forge_*`: hand-built frames per IEEE 802.11-2020 §9.3.3.3, §9.3.3.10, §9.3.3.11 and §9.4.2.2, run through the capture path's observer order.
