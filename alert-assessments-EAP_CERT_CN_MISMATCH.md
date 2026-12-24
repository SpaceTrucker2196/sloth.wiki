
## What the rule checks

`rule_eap_cert_cn_mismatch()` (`src/alerts/rules_eap_cert.c`) walks
every live `(station, bssid)` EAP session `eap_track_sessions_snapshot()`
returns (the bounded table `src/eap_track.c` feeds from the capture
path — see [[eap-tls-reassembly]]), and skips any session with no
decoded certificate (`have_cert == 0`). For the rest, it looks up the
BSSID's SSID from `s->beacon_aps` (a BSSID that has never beaconed has
no SSID to check a baseline against, and is skipped — not treated as a
mismatch), reads that SSID's `eap_baseline` row
(`db_eap_baseline_read()`, [[eap-baseline]]), and — only if a baseline
exists — calls `eap_cert_check()` ([[eap-cert-verdict]]) to compare the
session's leaf certificate against it. `cn_mismatch` set means neither
the session's Subject CN nor any SAN dNSName entry matched anything in
the baseline, and the presenting BSSID is not on the baseline's
allow-list. On a mismatch, the rule checks whether the BSSID already
carries an `EVIL_TWIN` taint (`evil_twin_bssid_is_tainted()`) or a
`KARMA_AP` candidate row (`s->karma_aps[]`); either corroborates, and
confidence is 95 instead of 80. Fires `ALERT_TYPE_EAP_CERT_CN_MISMATCH`,
CRIT either way, keyed `eapcertcn:<bssid>`.

## The mechanism

WPA-Enterprise (802.1X) authentication runs an EAP conversation through
the access point to a RADIUS server. In PEAP, EAP-TLS and EAP-TTLS,
that server proves its identity with a TLS certificate sent in the
clear during the handshake — before any encryption key exists, so a
monitor-mode radio sees exactly what the client sees. `eap_tls_reassemble.c`
and `eap_session.c` (#273 weeks 1-3) reassemble that certificate across
however many EAP-TLS fragments it was split over and decode the leaf's
Subject CN, Issuer CN and SAN dNSName entries ([[x509-leaf-decode]]).
An operator who has recorded what their own RADIUS server actually
presents (the `eap_baseline` row) can therefore be told, passively,
when a different certificate shows up presenting itself as the same
SSID's authenticator — the signature of a rogue AP running `eaphammer`
or `hostapd-wpe` with its own self-signed or lookalike certificate on
the legitimate SSID name. CVE-2023-52424 (SSID Confusion) names the
same root cause from the 802.11 side: SSID is not cryptographically
bound into either the 4-way handshake or the 802.1X exchange, so
nothing about the protocol itself stops two different certificates
from answering under one SSID.

## Evidence that proves it

What sloth records: the `alert`/`alert.*` JSONL under the
`eapcertcn:<bssid>` key, with the detail naming the station, BSSID,
SSID and whether an `EVIL_TWIN`/`KARMA_AP` corroborated it. No per-alert
pcap export is wired for this type (no `match_ip` — the finding is
802.11 EAP, not an IP flow). The certificate fields themselves
(`subject_cn`, `issuer_cn`, SHA-256) are held in `eap_track.c`'s live
table but **not yet written to JSONL or `sloth.db`** — the cert-sighting
record remains unbuilt (#273), so today's only durable record is the
alert's own detail text, not the raw cert.

What points to a real attack: the baseline itself was learned
correctly (from a verified, legitimate connection, not guessed or
copied from documentation); the mismatching certificate's Issuer CN or
Subject CN matches a known default-shipped string (`hostapd-wpe`'s
bundled CA, `eaphammer`'s self-signed defaults) — a comparison
`EAP_CERT_DEFAULT` would make but this rule does not, since that table
is unbuilt (no cited source yet, per #73's citation discipline); the
BSSID also carries `EVIL_TWIN` or `KARMA_AP` (the confidence-95 path).

What refutes it: the operator rotated or re-issued the legitimate
certificate and never updated the baseline — indistinguishable from an
attack by this rule alone, because the baseline has no "pending
rotation" state and no second reference to cross-check against; the
SSID is served by more than one legitimate RADIUS deployment with
different certificates (load balancing, multi-site), and the baseline
was only ever learned from one of them.

## Benign causes

- **An un-rotated baseline after a legitimate certificate renewal.**
  The single largest unexcluded false-positive shape — see
  `false_positive_risk` above. `--preflight --learn-eap`, which would
  make re-learning a baseline as easy as the original learn, is not
  built.
- **More than one legitimate certificate for one SSID.** `eap_baseline_t`
  holds one `subject_cn`/`issuer_cn` pair per SSID (plus a SAN list and
  a cert-SHA list for rotation — the cert-SHA list is written and read
  but not yet consulted by `eap_cert_check()`'s `cn_mismatch` path,
  which compares names only). A deployment with genuinely different
  certificates behind the same SSID is not modeled.
- **A hand-written or test-written baseline that was never actually
  verified against a real connection.** Nothing in this chain
  distinguishes "the operator carefully learned this from a confirmed
  session" from "someone typed a plausible-looking name into `sqlite3`."
  The baseline is primary data and sloth trusts it as given, the same
  way it trusts `--my-ssid`/`--my-bssid`.

## Assessment

CRIT by default, in both the corroborated and uncorroborated case, is
the right ceiling on the same reasoning `PEAP_NO_SERVER_CERT`'s
assessment gives its own finding: this rule reports something that is
dangerous to ignore even when it later turns out to be an operator's
own un-rotated baseline, because the *operator* is the one who can
tell the difference quickly (check whether they actually changed the
RADIUS cert), while a reader without that context cannot tell a stale
baseline from a live attack from the alert text alone. The honest
caveat is the same one `ISO_PORT_STEAL`'s assessment gives for a brand
new detector: **no field deployment exists yet**, so every number that
would normally come from a reference host — how often this fires, on
what fraction of firings the baseline turns out to be the stale half —
is absent rather than estimated. The recommended next step before
trusting a CRIT from this rule operationally is building
`--preflight --learn-eap` first, so a baseline is cheap enough to keep
current that a stale one becomes the unusual case rather than the
expected one.

## Bibliography

1. [CVE-2023-52160](https://nvd.nist.gov/vuln/detail/CVE-2023-52160) —
   `wpa_supplicant` PEAP Phase 2 bypass; the client-side half of the
   same conversation this rule reads the server side of.
2. [CVE-2023-52424](https://bugzilla.redhat.com/show_bug.cgi?id=2282013)
   — SSID Confusion: SSID is not bound into the handshake, the 802.11
   side of the same gap a `(SSID, certificate)` baseline closes.
3. `research/cve/2023-52160.md` — this filing's extension of the
   existing CVE-2023-52160 research note, naming `EAP_CERT_CN_MISMATCH`
   explicitly.
4. RFC 5216 §3.1 (EAP-TLS fragmentation), RFC 5281 §3.3.3 (EAP-TTLS,
   same Flags octet) — the wire format `eap_tls_reassemble.c` decodes.
5. `docs/wiki/alert-assessments/PEAP_NO_SERVER_CERT.md` — the sibling
   rule this one's severity reasoning and "no field deployment yet"
   caveat are built against; the two rules together are the client-side
   and AP-side (now: AP-side-with-a-cert) halves of the same question.
6. Issue #273 ("Detection design" table and "Smallest real version"
   recommendation — this rule is exactly that smallest version).
