# E / F milestone: location evidence, incidents, capture coverage and privacy

Target: TP-Link M7350; no attached device or independently labeled live
captures. All new integration evidence is host/synthetic. Do not deploy on
a production hotspot.

## E1: LPP independent detectors and observation semantics

Both `lpp_location_request` (Low) and `lpp_location_tracking` (adds Medium
for an indicated periodic reporting request) are independent and default
off, including when read from pre-extension config files. The decoder uses
the pinned donor's reference UPER prefix and r9 presence bits; no position
value, raw LPP bytes or payload fingerprint is included in the structured
incident evidence. Routine capability/assistance and malformed or unusual
direction messages are informational. A response without decoded result
presence, error/decline or abort is not a successful report. Method-specific
or estimate presence alone is not proof a location was delivered, because
the optional body/additions are not validated in full. The structured
`successful_reports` field is explicitly null (unknown), not zero; requests,
periodic requests, response messages, estimate indications, method
indications and declines have independent counters. Full validated decoder
and independently labeled successful/failed device reports remain open.

One recording-local LPP incident uses initiator and transaction number;
an end/abort/error followed by a new transaction creates a new generation.
At most 512 keys (2 initiators × 256 numbers), 32 recent sequence/payload
fingerprints per key, and 600 seconds of inactivity. Fingerprints are
in-memory only; identical sequence/direction/payload is a retransmission
candidate, not independently counted. Unsequenced observations are counted
as observed messages, not provably distinct transactions. An exact repeated
terminal sequenced message keeps its existing incident; immediate identical
number/sequence reuse after completion is ambiguous. Timestamp regression
and detected malformed capture boundaries invalidate the correlation state.
Rotation uses a fresh harness. No inference of SS7 or malicious tracking.

## E2: RRLP

The pinned donor reference vectors test request/response components,
assistance, acknowledgement, error, non-RRLP and truncation. The decoder
is gated on GSM dedicated-channel information elements and the supported
unsegmented APPLICATION INFORMATION transport. Other channels/RATs never
raise an RRLP event. The UI/report coverage says 2G unavailable until
decodable GSM evidence is observed; a requested DIAG log code does not
verify delivery. Direction, session attribution and full response contents
are not verified on M7350, so wording says request/response component
observed rather than asserting that the monitored device transmitted a fix.
Physical 2G validation remains open.

## E3 / E4: Orbic patches 0018–0024

| Patch | Existing imported functionality / review |
| --- | --- |
| 0018 | ML1 serving/neighbour log decoder and Harness callback, QMDL only; reference vectors tested. |
| 0019 | SIB1 ECGI–TAC consistency with bounded, redacted cell table; ML1-to-cell attribution remains intentionally deferred. |
| 0020 | Recording-level identity-exposure observations remain distinct from logical warning incidents. |
| 0021 | ServingCellTiming with zero timing records accepted in parser. |
| 0022 | NAS Attach Reject cause reference regression; same cause can arise benignly. |
| 0023 | Bare SIB8 advertisement demoted, avoids interpreting routine advertisement as downgrade. |
| 0024 | Full and signalling-only DIAG profiles; signalling excludes ML1/MAC/IP, not sensitive RRC/NAS. |

Full remains the existing default to preserve capture compatibility;
signalling-only is preferable for minimising collection when ML1 isn't
needed. Settings and `GET /api/analyzer-coverage` flag ML1 unavailability
under signalling-only and show RRLP/null-paging limits. Report headers
record selected live-profile requirements, QMDL re-analysis does not
assume an old capture's profile, and the replay checker marks PCAP as
missing ML1. M7350 ML1 measurements, full mask acceptance and radio mode
support remain unverified. No invented measurement or inferred cell join.

## E5 / F1 / F2: Shared harness, structured report v3

QMDL production Harness tests cover LPP with both toggles, escalation,
response after dedup, number reuse, malformed and routine messages;
RRLP positive and benign transport and Orbic NAS-reject positive/benign.
Synthetic LTE Type 0 and normalized null-paging tests from the earlier
milestones remain in the same library suite. Not every donor case has
been moved from direct analyzer fixture tests to the QMDL/PCAP harness;
no independent labeled capture is claimed.

Report v3 adds optional `incident` to each event row; the original
analyzer events are preserved including informational responses. The
row includes a recording-local packet reference, incident ID, maximum
severity, new/escalated alert severity and rationale. Same-packet
observations group into one incident; LPP uses the above transaction
correlation and escalation. No time-only cross-protocol joins are
allowed because the capture lacks reliable shared session IDs. CLI
and web UI expose logical warning-incident counts separately from
individual observations. Older v1/v2 reports remain readable; old
reports cannot retroactively supply missing evidence. Last **emitted
observation** per analyzer is shown; last valid non-triggering input
per analyzer and calibrated confidence remain open. Static coverage
is not device-verified availability. Retaining informational events
can increase analysis-file size; monitor resource usage on hardware.

## F3: default-local controls

- New/missing config values: notifications off, raw WebDAV uploads off,
  raw QMDL/PCAP/ZIP downloads off, automatic update checks off. Legacy
  explicitly configured settings for update checks are preserved; pre-existing
  notification/upload destinations require fresh opt-in. Optional raw
  upload is a separate explicit, sensitive-data export, never a redacted
  notification.
- Raw HTTP export normally requires explicit `allow_raw_downloads = true`
  and a loopback API bind. A separate, off-by-default TP-Link-only
  `allow_lan_raw_downloads` opt-in permits direct default-hotspot LAN clients
  (192.168.0.2–254 connected to 192.168.0.1 with the literal HTTP Host).
  It is not enabled by toggling a detector. Changing the LAN setting to on
  in the API requires that same direct LAN connection. Optional API auth
  remains enforced when configured. Without it, every connected hotspot
  client can download sensitive captures. No forwarding headers are
  trusted; do not proxy this endpoint or expose it to WAN.
  Raw export links are hidden when not allowed. No general network
  administration authentication added; other management/report/log/GPS
  endpoints and LAN/WAN binding still require security review before
  deployment. Existing config/API secrets must not be treated as secured
  by the raw-download gate.
- The notification worker allowlists fixed severity/status messages; no
  analyzer message, SMS body, IMSI, coordinates, payload fingerprint or
  secret can enter its message body through arbitrary queued text.
  Webhooks include event time; intentional authentication headers still
  go to their configured destinations. The selected endpoint and traffic
  metadata may reveal that an alert was sent. Test notification uses
  a fixed string and also requires opt-in. Existing no-redirect and
  per-destination authentication handling retained.
- New recording files request 0600 Unix modes, recording directory
  requests 0700. FAT/unsupported filesystems may not enforce these; check
  physical device/storage permissions. Raw and local reports can contain
  sensitive signalling, including SMS and cell details. Not encryption.
- Default rotation 64 MiB compressed QMDL (after full container), 256 MiB
  soft completed-QMDL cap, 7-day unflagged-completed retention. All values
  configurable; 0 disables each. Existing explicit values preserved.
  Older configs missing these keys acquire limit defaults, which can prune
  previously unflagged completed recordings when the daemon runs.
  Back up recordings before applying. Flagged/current/unreadable analysis
  protected, so soft limits may be exceeded; QMDL cap does not account for
  all sidecars. Existing low-space stop/warning still applies. Unique
  names prevent fast rotation or clock adjustment clobbering a previous
  recording. Automatic rotation starts a new harness. No real device
  disk-full, SD-card, reset/soak or retention cadence verified.
