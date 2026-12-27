# Unified Rayhunter for TP-Link — GPT Sol development checklist

**Goal** — Build one maintainable Rayhunter fork for the TP-Link M7350, combining EFF’s device support, Orbic-Rayhunter’s false base station detectors, Rayhunter LPP’s positioning alerts, and SnoopSnitch’s silent SMS and null-paging analysis.

**First target** — M7350 hardware v8.0, subject to confirmation. Track firmware, LTE bands, SIM compatibility and storage separately for every revision. The sensor observes its own modem and SIM. Phones connected over Wi-Fi have separate cellular sessions.

**Instructions for GPT Sol** — Start with A and B. Produce a passing baseline and a capture-coverage table before making detection claims. Then implement C–F in reviewable changes, each with tests. Keep this checklist current. For each completed item record the commit, test command, result and evidence location. If hardware is unavailable, continue with offline fixtures and mark device checks pending. Keep work in the authorized development branch. Publishing, flashing hardware and changing live network settings require separate authorization.

## Source map

| Source | What to use |
|---|---|
| [EFF Rayhunter](https://github.com/EFForg/rayhunter) · [M7350 guide](https://efforg.github.io/rayhunter/tplink-m7350.html) | Pin a supported release as the base. Keep TP-Link installation, device drivers, capture, recording and replay. |
| [sphinxbts/Orbic-Rayhunter patch series](https://github.com/sphinxbts/Orbic-Rayhunter/blob/main/patches/series) | Select portable Rust detectors, tests, capture controls and retention improvements. Leave Orbic boot, display and recovery scripts out. |
| [sphinxbts/rayhunter_LPP](https://github.com/sphinxbts/rayhunter_LPP) · [M7350 v8 findings](https://github.com/sphinxbts/rayhunter_LPP/blob/main/doc/eval/tplink-m7350-findings.md) | Port positioning analyzers and useful TP-Link fixes. The documented test used simulated alerts because the modem never attached to a network. |
| [sphinxbts/snoopsnitch event rules](https://github.com/sphinxbts/snoopsnitch/blob/master/SnoopSnitch/app/src/main/assets/event_analysis.sql) · [event types](https://github.com/sphinxbts/snoopsnitch/blob/master/SnoopSnitch/app/src/main/java/de/srlabs/snoopsnitch/analysis/Event.java) | Translate observable event semantics into Rust. The Android database fields need explicit modem equivalents. Do not bundle the Android app or its binary libraries. |

## A · P0 — Establish a reproducible TP-Link baseline

- [x] **A1** Pin the EFF tag and all three donor commit SHAs in `docs/porting.md`. Record source licenses, notices, patch dependencies and differences from the base. Resolve compatibility before importing code. Check for features already present upstream.
- [ ] **A2** Run upstream tests, build the web UI and cross-build the stripped ARMv7 daemon using the pinned release’s instructions. Record exact commands, toolchain versions, binary size and checksums. Save a known-good rollback build.
  - [x] Compile the current M7350 development-profile ARMv7 daemon and static Linux x64 TP-Link-only installer; verify archive and embedded payload. See [build and installation](m7350-install-build.md).
- [ ] **A3** Confirm model and firmware before device work. Preserve the TP-Link battery, display, storage and startup paths. Test a cold reboot, config migration, display restoration, low storage, missing SD card and recording restart. A failed recording must visibly show “Paused” or “Unavailable”.
- [ ] **A4** Review the installer for the persistent unauthenticated root Telnet service reported on v8. Preserve a tested recovery path and independent daemon startup. Verify after reboot that no unauthenticated management shell remains, administration is access-controlled and the management UI is unavailable over cellular WAN.

**Pass when** the baseline builds from a clean checkout. Require A3–A4 evidence before field deployment. Offline development can proceed independently.

## B · P0 — Establish what the modem can actually observe

- [x] **B1** Trace QMDL → DIAG → GSMTAP → [information elements](https://github.com/EFForg/rayhunter/blob/main/lib/src/analysis/information_element.rs) → [analyzer registry](https://github.com/EFForg/rayhunter/blob/main/lib/src/analysis/analyzer.rs) → reports. Identify discarded direction, timestamps, session identifiers and capture gaps. Preserve only required metadata.
- [x] **B2** Create `docs/coverage.md` with one row per firmware, radio technology and transport. Record the input, decoder, positive fixture, negative fixture, device evidence and missing fields. Use **untested**, **fixture only**, **device verified** or **unavailable**. A quiet recording alone establishes no coverage.
- [ ] **B3** Check the following evidence on authorized, sanitized captures. Add missing decoders only for observable data. Treat legacy circuit-switched SMS, LTE NAS SMS and IMS SMS as separate transports. Leave IMS unavailable unless the modem exposes sufficient decoded metadata.
- [ ] **B4** Build an offline replay harness using the production analyzer path. Include synthetic vectors and independently labeled, sanitized captures. Assert event ID, direction, severity, evidence references and expected count. Label simulated data in every output.

| Feature | Minimum evidence before enabling live alerts |
|---|---|
| LPP / RRLP | Decodable positioning message and direction on the relevant radio technology |
| Type 0 SMS | Incoming SMS-DELIVER with a readable protocol identifier |
| Null paging | Session attributable to this modem, positive abort evidence, and coverage sufficient to exclude call, SMS and location update |
| IMSI paging | A decoded paging record containing a permanent identity. Keep this separate from null paging. |

**First deliverable** — Submit the coverage table, a passing replay test and a list of missing inputs. Never treat a missing field as false. Expose incomplete coverage even when no warnings are recorded.

## C · P1 — Implement SnoopSnitch-style silent SMS detection

- [x] **C1** Add `silent_sms` in the shared Rust analysis library. Extract direction, SMS type, TP-PID, TP-DCS, optional port and message length where available. Keep SMS bodies, phone numbers and full subscriber identifiers out of events and notifications.
- [x] **C2** Classify a valid inbound SMS-DELIVER with TP-PID `0x40` as **Type 0 SMS observed**. Apply the inbound check to every rule. Distinguish Type 0 from Class 0 flash SMS. Verify against [3GPP TS 23.040 §9.2.3.9](https://www.etsi.org/deliver/etsi_ts/123000_123099/123040/16.00.00_60/ts_123040v160000p.pdf).
- [ ] **C3** Compare against the donor SQL. Test its DCS 192–207 range, destination-port 5499 exception and short port-2948 messages separately. Preserve a Type 0 observation even if a notification is suppressed. Give message-waiting, WAP Push and binary/OTA events separate labels. Document intentional differences, including the SQL AND/OR precedence issue.
- [x] **C4** Deduplicate retransmissions within a bounded transaction window. Keep independent deliveries distinct. Handle malformed, truncated, missing-port and unknown-direction inputs without a crash or a confirmed alert.

**Pass when** a valid inbound Type 0 fixture yields one event, a duplicate yields no extra event, and a separate delivery yields a second event. Ordinary SMS, outgoing SMS, flash SMS, voicemail indicators alone and malformed data produce zero Type 0 alerts. A Type 0 message alone does not establish intent.

## D · P1 — Implement SnoopSnitch-style null paging

- [x] **D1** Map SnoopSnitch’s `domain = 0`, `mobile_term`, `t_abort`, `t_call`, `t_sms` and `t_locupd` to observed fields per transport. Document any unresolved mapping. Require reliable attribution to this modem. Keep any proposed LTE-specific analogue separately named and disabled until validated.
- [x] **D2** Add `null_paging` as a bounded session tracker. Open a candidate on an attributable mobile-terminated session. Track service evidence until finalization. Emit **Aborted incoming session consistent with null paging** only when an explicit abort is observed and call, SMS and location update can all be excluded.
- [x] **D3** Treat a page alone, timeout, missing log segment or unexplained release as inconclusive. Expire stale entries and handle handovers, retransmissions, modem resets and recording rotation without carrying stale state into unrelated sessions.
- [x] **D4** Test an aborted session, late-arriving SMS, normal call, location update, another subscriber’s page, repeated page, overlapping sessions, truncated recording and timeout. Include an incoming Type 0 SMS that must suppress the null-paging candidate for that session.

**Implementation status:** D1–D4 are complete for the documented mapping, normalized tracker and synthetic replay path. Live M7350 validation is still open under B3, B4 and G3; no live null-paging alerts are available. See [field mapping, replay commands and limitations](null-paging.md).

**Pass when** only the complete qualifying session produces one low-confidence event. If the modem cannot supply the required session evidence, keep offline tests and show “Unavailable on this capture profile”. Never substitute a count of unanswered pages.

## E · P1 — Integrate location and false base station detectors

- [ ] **E1** Port [LPP](https://github.com/sphinxbts/rayhunter_LPP/blob/main/lib/src/analysis/lpp.rs) with independent `lpp_location_request` and `lpp_location_tracking` toggles. Distinguish a request, periodic reporting requested, report observed and error/decline. Count successful reports separately from requests. Group by initiator and transaction ID. Preserve response evidence after deduplication. Test transaction reuse, malformed prefixes, capabilities and assistance data.
- [x] **E2** Port [RRLP](https://github.com/sphinxbts/rayhunter_LPP/blob/main/lib/src/analysis/rrlp.rs) behind a 2G coverage check. Replay the donor reference vectors. Verify that unsupported radio modes show unavailable.
- [x] **E3** Port Orbic test helpers and required parser changes first. Review patches 0006–0017 for NAS rejection, authentication failure, NAS/RRC null integrity, permanent identity exposure, inter-RAT downgrade and IMSI paging. Reconcile overlapping EFF detectors and configuration keys.
- [ ] **E4** Review patches 0018–0024 for measurements, cell identity consistency, false-positive fixes and DIAG profiles. Verify measurements exist on TP-Link. Add capture-profile warnings when a selected profile disables evidence required by an analyzer.
- [ ] **E5** Run each donor’s positive and benign cases through the same replay harness. Confirm one logical incident per transaction even when two analyzers describe it. Preserve individual observations for review.

**E milestone status:** E1 substantially implemented but successful fixes remain unknown because the prefix decoder cannot verify a completed position value. E2 software port/2G input gate implemented; device coverage pending. E4 ML1 delivery is unverified. E5 representative shared replay passed; complete donor-vector replay and cross-protocol attribution still pending. [Detailed evidence and limitations](location-incidents-privacy.md).

## F · P1 — Make results understandable and private

- [ ] **F1** Register every analyzer in configuration, API, web UI and replay. Expose enabled state, coverage, last valid input, severity, rationale, timestamps and redacted evidence references. Migrate old configurations without silently enabling experimental alerts.
- [ ] **F2** Group related events by session and time. Keep evidence and interpretation separate. Never label a single event or a cluster as confirmed SS7 activity, malicious tracking or an IMSI catcher. Show why confidence changed.
- [x] **F3** Port recording rotation, disk limits and low-space alerts. Restrict raw QMDL/PCAP access and set a retention limit. Default to local processing. Make optional redacted notifications opt-in and test that no SMS body, subscriber identity, credentials or precise location leaves the device.

**F milestone status:** F3 software controls and host tests complete; physical/storage and network-security validation remain open. Report v3, coverage API, local packet/incident references, preserved observations, LPP transaction correlation, notification opt-in/redaction, raw-export restrictions, rotation and retention controls implemented. Last valid non-triggering input and broader evidence attribution/privacy/hardware validation remain open. [Configuration decisions and caveats](location-incidents-privacy.md).

## G · P0 release checks — Verify the combined build

- [ ] **G1** Add CI checks for formatting, Rust tests, web UI build, ARMv7 cross-build and deterministic replay. Include malformed input, bounded memory, capture gaps and config migration.
- [ ] **G2** Compare the baseline and combined build on the same M7350 revision and capture profile. Run a proposed 24-hour soak. Record peak RAM, CPU, storage growth, dropped messages, restarts and alert latency. Investigate regressions and repeat failed checks.
- [ ] **G3** Verify network attachment, recording, display, reboot, authenticated administration, rollback and uninstall on authorized hardware. Verify each advertised live detector against labeled device evidence. Report positives, misses, false alerts and sample counts by transport. Do not infer accuracy from synthetic fixtures.
- [ ] **G4** Deliver the tested branch, build instructions, checksums, source attribution, coverage matrix, redacted test report, known limitations and rollback guide. List every unverified feature explicitly. Keep unavailable features disabled and visible in the UI.

**Completion rule** — Report software completion and hardware validation separately. The full detection objective remains open until both silent SMS and null paging have independent device-level evidence on the target configuration. If a required signal is absent, identify the missing field and affected transport in the handoff.

**Per-milestone report** — Include completed task IDs, changed files, commit SHA, commands and results, evidence level, unresolved risks and next unblocked task.


## Follow-on Orbic roadmap

See [selective Orbic roadmap and live LTE cell UI](ORBIC-ROADMAP.md). T-OR-115 and T-OR-116 are explicitly deferred. This follow-on checklist is the source of truth for the next milestone.

## Selective Orbic phase 2 (M7350 v8)

- [x] Software no-SD installer preflight and internal-storage guard, existing
  config retention, local UI/TCP23 post-reboot verification.
- [x] T-OR-137 targeted profiles: Measurements and Forensic.
- [x] T-OR-128 full named LTE reject catalogue with configurable severity.
- [x] T-OR-109 bounded auth retry/recovery suppression.
- [x] T-OR-108/171 limited identity-reattach and readable OTA header correlation;
  no encrypted pairing or confirmed security state.
- [x] Connected-mode RRC measurement reports and confirmed neighbour mapping.
- [x] T-OR-136 cell-wide paging rate baseline, off by default; no target identity.
- [ ] Physical M7350 no-SD and active SIM validation including connected RRC
  report coverage, protected NAS log format, post-reboot root Telnet closure,
  disk limits, recovery and soak. See [ORBIC-ROADMAP.md](ORBIC-ROADMAP.md).
