
## What the rule checks

`iso_observe_frame()` (`src/iso_port_steal.c`, capture thread) tracks,
per non-AP station MAC, only the single most recent ToDS/!FromDS data
frame it sent — its BSSID, capture timestamp, channel, RSSI and
sequence number. When a new such frame names a **different** BSSID
from the one on file, two tests decide whether this is an overlap: the
two BSSIDs must be **related** (`bssid_related()`: differ in at most
`ISO_BSSID_RELATED_MAX_DIFF_BYTES` = 2 of their 6 octets — the same
bound `twin_pair_is_sibling()` uses for EVIL_TWIN's dual-band sibling
read, reused here without that check's band-difference requirement,
since a same-band MBSSID set should also count and a dual-band
requirement would miss it), and the two frames' capture timestamps
must be within `ISO_OVERLAP_MS` = 2000 ms of each other. Both true:
`overlap_count` increments, the pair (BSSIDs, channels, sequence
numbers, the two frames' evidence-ring IDs) is recorded, and the
station's single "last" slot is then overwritten with the new frame —
so a station bouncing A, B, A, B inside the window re-fires on every
transition, not just the first.

`rule_iso_port_steal()` (`src/alerts/rules_wifi_mgmt.c`) reads the
snapshot each tick, skips a row with no overlap or whose newest one
aged past `ISO_PORT_STEAL_REPORT_SECS` (900 s), and fires `WARN` keyed
`isoportsteal:<sta>`, escalated to `CRIT` only if either BSSID in the
triggering pair is `--my-bssid` designated, and demoted one step
(WARN→LOW, CRIT→WARN) when the station is one of the sensor's own
interface addresses.

## The mechanism

ToDS, the BSSID and the transmitter address are Frame Control / MAC
Address fields (IEEE 802.11-2020 §9.2.4.1, §9.3.2.1), never encrypted
on any protected BSS — only the frame body is. An AP's forwarding
decision for a client's traffic keys on the transmitter address it
reads off the (plaintext) header, with nothing in the standard
requiring it to verify that address some other way before acting on a
claim. AirSnitch section V-B and MacStealer (CVE-2022-47522,
independently disclosed, same primitive) both exploit exactly that: a
second transmitter claiming a client's address re-points the AP's
per-client forwarding state. One honest, half-duplex radio cannot
produce two such claims on related BSSIDs inside a 2 s window — it can
only be transmitting to one AP at a time — so the overlap, by itself,
is something an honest station's physics rules out; the question this
rule cannot answer is which of the two transmitters was the real
station.

## Evidence that proves it

What sloth records: `alert`/`alert.*` JSONL under the
`isoportsteal:<sta>` key, with the two BSSIDs, channels, the time gap
and the two frames' evidence-ring IDs the detail/citation carry. A
per-alert pcap export is not available for this type (no `match_ip` —
the finding is purely 802.11, "L2 only", the same as `PM_FORGE` and
`DEAUTH_FLOOD`), so the evidence-ring citations are the only route
back to the two raw frames.

What points to a real attack: the two BSSIDs genuinely are one
operator's AP (confirm independently — e.g. the operator's own
inventory, not just the address-distance heuristic); the station
address is a real client the operator recognises, not a device that
could itself be running two radios.

What refutes it: the station turns out to run two radios (a laptop
with two NICs, a phone with a feature that opens two Wi-Fi
connections) — not something this rule or AirSnitch's own model can
tell apart from an attack, and a benign explanation neither this page
nor the detector has ruled out; the two BSSIDs, on closer inspection,
belong to two different operators' APs that merely share similar
low-order BSSID octets by coincidence (the EVIL_TWIN sibling heuristic
this reuses is a probabilistic read, not a certain one).

## Benign causes

- **A multi-radio client.** AirSnitch's own model, and this detector's,
  assume one half-duplex station per address. A host running two
  wireless radios under one stable MAC (uncommon, but not impossible)
  would produce exactly this shape with no attack present. Not
  excluded by anything in this slice.
- **Two unrelated APs with coincidentally close BSSIDs.** The
  address-distance "related" test is a heuristic, not a lookup against
  a known AP inventory; a false positive here is possible in principle
  and unmeasured in practice.
- **Vendor-level BSSID reuse across sibling radios that are NOT one
  physical box** (e.g. a controller-based deployment that allocates
  BSSIDs from one small pool across many physical APs) would also
  pass `bssid_related()` without being one AP or one ESS. Not checked
  against any real controller deployment.

## Assessment

WARN by default is the right ceiling for an uncorroborated overlap, on
the same reasoning PM_FORGE's assessment gives for its own
uncorroborated contradiction: sloth has no key and no location fix, so
it can report the shape but not accuse a side. The CRIT path on
ownership alone deserves the same scrutiny PM_FORGE's assessment gave
that rule's identical escalation — it has not been checked against a
live sensor's own traffic, and the honest caveat is that this entire
page is a design-time read: **no field deployment exists yet for
ISO_PORT_STEAL**, so every number above that would normally come from
a reference host (false-positive rate, fire count, which stations
actually trip it) is absent rather than estimated. The recommended
next step before trusting a CRIT from this rule operationally is
exactly what PM_FORGE's own history suggests: run it against real
traffic, read `overlap_count` and the stations it fires on, and only
then decide whether the relatedness gate alone is tight enough or needs
a recency/rate floor layered on top the way PM_FORGE eventually got
one (#173).

## Bibliography

1. research/papers/airsnitch-ndss2026.md — this filing's own research
   note (2026-12-23): AirSnitch, NDSS 2026 (Vanhoef et al., UC
   Riverside and KU Leuven), sections V-B, IV-B.1, IV-B.2.
2. research/cve/2022-47522.md — CVE-2022-47522, "Framing Frames"
   (Vanhoef & Bhupathiraju, USENIX Security 2023), which also backs
   MacStealer's independent disclosure of the same port-stealing
   primitive and already backs `PM_FORGE`/`QUEUE_EVICT`.
3. Issue #277 filing (2026-12-14) and its daily-triage comment
   (2026-12-15) identifying the port-steal-alone slice as the smallest
   independently shippable piece.
4. `docs/wiki/alert-assessments/PM_FORGE.md` — the prior assessment
   this page's severity and false-positive reasoning is built against,
   for the sibling CVE and the sibling "no key, no location fix"
   wording discipline.
