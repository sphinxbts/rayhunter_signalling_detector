# Null paging — SnoopSnitch-style CS session classifier (D1–D4)

**Evidence level: synthetic / live unavailable on this capture profile.**
Target: TP-Link M7350, hardware/firmware and modem capture support unverified.
The detector is passive. A finding is not proof of SS7 activity, malicious
tracking, or a false base station. It pertains only to the monitored modem.

## D1: Donor rule and field mapping

The pinned SnoopSnitch source (see [porting.md](porting.md)), `session_info`
schema (`SnoopSnitch/app/src/main/assets/si.sql`) defines domain 0 as
circuit-switched and domain 1 as packet-switched. Its event rule in
`event_analysis.sql` selects mobile-terminated CS sessions with an abort and
no call, SMS or location-update service. Nullable donor flags cannot be
treated as false merely because evidence is missing. The Rust classifier
adds attribution, capture continuity and explicit finalization requirements.

| Donor field | Normalized input | GSM CS: potential mapping and current limit | UMTS CS: potential mapping and current limit |
| --- | --- | --- | --- |
| `domain = 0` | `Transport::GsmCs` / `UmtsCs` | DIAG `0x512f` GSM RR signalling, channel mapped to GSMTAP Um; dedicated-channel IE is raw bytes, not a verified CS domain/session. | DIAG `0x412f` WCDMA signalling includes channel/bearer and `0x713a` NAS includes direction; neither is converted by the current GSMTAP path. CS/PS attribution unresolved. |
| `mobile_term` | `Incoming`, `ThisModem`, fresh local session token | Need a positively attributed mobile-terminated dedicated session, not a CCCH page or identity match guessed from raw bytes. Current Um header lacks validated direction and bearer correlation. | Need confirmed CS paging response / connection correlation and modem attribution. WCDMA bearer field alone does not prove this. |
| `t_abort` | `ExplicitAbort` on same token | Need positively decoded transaction-abort evidence; ordinary RR channel release or radio failure cannot establish this. Donor native derivation not available in reviewed SQL/schema. Mapping unresolved. | Need positively decoded CS transaction abort; ordinary RRC release is not an abort. Mapping unresolved. |
| `t_call` | `Service::Call`, complete call coverage | CS call-control signalling must be visible and attributable throughout; no validated decoder/session mapping. | CS call-control NAS and reliable domain/bearer association needed; unavailable. |
| `t_sms` | `Service::Sms` or `TypeZeroSms`, complete SMS coverage | Need attributable CS CP/RP SMS signalling, including Type 0; legacy adapter unavailable. | Need attributable CS CP/RP SMS signalling; legacy adapter unavailable. |
| `t_locupd` | `Service::LocationUpdate`, complete location-update coverage | Need MM location-update request/service visibility in the same transaction; not mapped by current raw GSM IE. | Need CS MM location-update visibility and attribution; unavailable. |

Other transports are **not** legacy null paging:

| Transport | Existing evidence | Decision |
| --- | --- | --- |
| GSM/UMTS packet-switched | GSM GPRS MAC (`0x5226`) exists as raw LogBody but is not mapped; no verified packet session adapter | Reject (donor domain 1 excluded). |
| LTE NAS/RRC | RRC PCCH page and dedicated RRC messages, plain NAS directions, decoded inbound LTE NAS SMS metadata | Separate IMSI-paging / silent-SMS detectors. LTE RRC release, service requests, unanswered paging, tracking-area update and LTE SMS are not a substitute for legacy CS transaction semantics. No LTE analogue is implemented or enabled. |
| IMS/VoLTE SMS/voice | No validated decoded adapter | Reject. |
| Unknown RAT/domain or incomplete inputs | No positive mapping | Reject. |

No parser modification in this milestone attempts to assign subscriber
identities or correlate different radio technologies. The current GSMTAP
GSM path does not establish reliable uplink direction; do not interpret its
default header bit as positive direction evidence. The proposed full
session mapping is a future adapter contract, not a claim that the M7350
provides these fields. See [coverage.md](coverage.md).

## D2–D3: State machine and adapter contract

- Open only on `Incoming` of a legacy CS transport, attributed to this modem,
  with positive capture-profile coverage for call, SMS, location update, and
  continuity. A page alone never opens a session.
- Track each ephemeral session token independently. Once a service is seen,
  including Type 0 SMS, eligibility cannot be restored by repeated pages or
  starts. No raw subscriber identifiers, SMS content or cell/location are
  part of the normalized input or finding.
- `ExplicitAbort` records evidence, but does not emit. Only a separate
  `Finalize` after the complete transaction is known can emit a single
  `null_paging` finding with **Low** severity and message
  **Aborted incoming session consistent with null paging**. Finalization
  reasserts own-modem attribution and complete coverage over the interval.
  A late service observed after abort but before finalization suppresses it.
- Adapter must emit new session IDs in strictly increasing order, using
  ephemeral local tokens, never subscriber or network IDs. Events may
  interleave for active sessions. Assign once and preserve the token across
  retransmissions; do not reuse tokens across handover, reset or rotation.
  It must emit a start before associated service observations and flush
  all relevant buffered/reordered observations before finalization.
  Coverage cannot be guessed from missing messages. An early finalization
  or misattribution by a future adapter would violate the contract.
- A timeout, unexplained release, lost attribution, clock regression, gap,
  reset, handover, or recording rotation discards inconclusive state.
  End-of-recording drops remaining sessions and closes the tracker.
  Unexplained clock regressions close the tracker for the recording; this
  deliberately sacrifices recall rather than risking stale attribution.
- 128 active entries maximum, a fixed 120-second maximum session age
  (a resource bound, not a network detection threshold), no eviction that
  can create a positive alert, and a high-water token guard against replay
  of expired/closed/capacity-rejected session starts. Expiry is checked on
  each record or explicit `Tick`. If coverage is missing or the adapter
  cannot link a service to its correct session, it must invalidate affected
  sessions, or signal a gap for all sessions.

The production QMDL/PCAP harness has no normalized live adapter and no
configuration switch enables this feature. Settings show **Unavailable on
this capture profile**. The fixture input is intentionally separated from
ordinary capture reports, alerts, notifications and device deployment.

## D4: Tests and replay

Rust unit tests cover positive finalization and deduplication, late SMS
(including Type 0 after abort and before finalize), normal call, location
update, another subscriber's page, unknown attribution, repeated pages,
overlapping sessions, incomplete service-specific coverage, non-CS
transports, truncated recording, gaps, handover, reset, rotation,
unexplained release, timeout, age expiry, clock regression and capacity.
The Type 0 suppression case uses synthetic normalized service evidence;
there is no validated legacy CS SMS adapter yet, and the LTE SMS decoder
must not be mapped into an unrelated CS session.

From repository root:

```sh
cargo test --locked -p rayhunter --lib null_paging
cargo test --locked -p rayhunter-check
cargo run --locked -p rayhunter-check -- --null-paging-fixture \
  --path check/fixtures/null-paging-synthetic.json
```

To write output, add `--json new-report.json` (a new file only).
The example contains a single qualifying synthetic session, plus benign
or incomplete cases. It yields exactly one low-severity synthetic event.
Fixture inputs are bounded to 4 MiB, require schema version 1 and an
explicit `"evidence_level": "synthetic"`, and reject unknown fields and
malformed/truncated JSON. Their outputs include `live_available: false`.
No genuine capture is represented by this fixture.

### Live validation remains blocked

Before a live adapter or setting is enabled, obtain authorized, sanitized
own-modem captures with confirmed model/firmware, direction, CS-domain and
session-attribution evidence, positive abort semantics, reliable coverage
of call/SMS/MM location-update signalling, and capture boundaries. Validate
with independently labeled positive and benign sessions, expired or
truncated sessions, and device-level service coverage. A quiet capture
cannot show that a detector works. These tasks remain open in B3, B4 and G3.
