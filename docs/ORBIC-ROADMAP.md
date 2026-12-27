# Selective Orbic roadmap for TP-Link M7350

Source: doublegate/Orbic-Rayhunter main at
`857aded2222739e41705f179cb576a04274f52f0`, and
sphinxbts/rayhunter_LPP at `9d2535c3f8499ef527f64916b2c985a1985baea7`.
The donor code is GPL-3.0; preserve source attribution, tests, existing
Rayhunter detector settings, and local-first privacy. Software implementation
does not establish TP-Link device compatibility.

## Explicitly deferred

- T-OR-115 (dedicated-priority/sunset-RAT policy): not part of this roadmap.
- T-OR-116 (own-subscriber IMSI paging): not part of this roadmap. Existing
  broadcast IMSI-paging observation remains unchanged; no own-IMSI collection.
- Orbic stock firmware, display, EDL, recovery and supervisor patches are not
  portable and are not included.

## Live cell and neighbour UI

- [x] Adapt Rayhunter_LPP's radio-cell overview: `GET /api/cell-info`,
  serving PCI, full EARFCN, LTE band, RSRP/RSRQ/RSSI, matched SIB1 PLMN/ECI/TAC,
  neighbours by (EARFCN, PCI), and bounded serving-cell history.
- [x] One existing DIAG stream; measurement timestamp pass feeds the tracker.
  Neighbour batches are per carrier, replace previous batches (including empty
  batches), cap sixteen carriers and 32 cells per carrier, and expire after 30s.
  Serving changes clear old neighbour evidence; stop/rotation clears state.
- [x] Show waiting/paused/stale/profile-disabled states and last-seen times.
  No subscriber identifiers, raw payloads, GPS fixes, or transmission.
- [ ] Validate on M7350 v8 active SIM, idle and connected modes. Idle-mode
  0xb17f/0xb180 reports may stop in RRC_CONNECTED; an absent report is not proof
  of no neighbours. SIB1 must match a fresh serving PCI and full EARFCN;
  PCI is never a unique cell or tower identity.

## P0 — deployment, security and false positives

- [x] T-OR-081: optional Basic Auth middleware on all HTTP/UI routes, with
  cross-origin mutation check and credential redaction. Configure locally
  via `[api_auth]`, username/password; auth remains off for old configurations
  until configured. HTTP is not encrypted. Restrict access to trusted local LAN.
- [x] T-OR-222/225: merge partial config updates, including nested switches;
  serialize writes; protect authentication, WebDAV and raw-upload opt-in,
  device, storage path and bind configuration. Suppress WebDAV credentials and
  destination from GET. Redacted endpoint secrets retain original endpoint
  binding. Invalid bind address falls back to loopback.
- [x] T-OR-232/233 (adapted): pair decrypted IMEI/IMEISV response with nearby
  uplink RRC NAS copy; distinguish plain, readable integrity-only/null cipher,
  and compatible cipher-header/length. Missing copy is Low/inconclusive,
  not the donor's High fallback. Finish hook preserves pending evidence.
  Length-only matching is not proof of encryption. Reverse ordering and
  broader context invalidation still require labelled device captures.
- [x] T-OR-197 parser bounds portion (patch 0048), no claim that dependency
  advisories are fixed.
- [ ] T-OR-197 dependency refresh (patch 0049): verify availability of newer
  dependencies, audit both RustCrypto development and production TLS builds,
  including installer. Do not publish a security claim based on an untested lock.
- [x] Clarify no-SD installer option and error, retain original installation path.
- [ ] M7350 v8 no-SD installation/reboot/flash bounds, root Telnet closure and
  recovery evidence: hardware access required. Never silently bypass cleanup.

## P1 — signalling and RF

- [ ] T-OR-108/109, 128/171: NAS security context, wider reject catalogue,
  stateful re-attach/authentication correlation and benign retry suppression.
- [x] T-OR-130: extended decoded ML1 measurements and local live display;
  connected-mode delivery and real TP-Link calibration pending.
- [x] T-OR-132 partial: bounded post-search new-cell observation; ECGI/TAC
  consistency retained; ECGI/PCI and stationary churn remain unimplemented.
- [x] T-OR-133: propagation fingerprint (donor 0066; informational).
- [x] T-OR-134 partial: compare SIB2 content under unchanged SIB1 value tag,
  including deterministic UPER fingerprint fix (0067, 0077). Temporal pairing
  is inferential; cannot prove the transmitter is the same.
- [x] T-OR-135 partial: RACH attempt timing advance with recent serving
  measurement, corroborative only (0069). Not continuous distance or proof
  of tower location.
- [x] T-OR-136 partial: pre-security UEInformationRequest (0064); existing LPP
  detectors preserved. Abnormal paging frequency remains open.
- [ ] T-OR-137 targeted capture profiles, coverage and safe live rollout;
  current full/signalling profiles remain.

## P2 — detection fusion and validation

- [x] T-OR-126: report v4 adds indexed additional events while keeping primary
  events and report v3 LPP incident data. Updated replay and web UI.
- [x] T-OR-138 partial: bounded LTE identity-exposing-message ratio (0070).
  No learned per-network baseline or 2G/3G catalogue; retry segmentation and
  SIM validation remain open.
- [x] T-OR-139 partial: sliding-window score (0071), restricted to independent
  evidence families to reduce correlated duplicate warnings. No confirmed
  attack conclusions; no LPP/SMS/null-paging weighting. Remains uncalibrated.
- [ ] T-OR-140: broader legacy 2G/3G decoders and SnoopSnitch heuristics;
  retain RRLP and LTE Type 0, no unsupported claims.
- [ ] Live null-paging attribution and labelled capture calibration.
- [ ] Full active-SIM soak, replay of benign/positive device captures, RAM/flash
  and battery measurement, reboot and recovery. Experimental detectors remain
  disabled by default.

## Sources and test gates

Donor patches 0033 (auth), 0048 (parser bounds), 0059 (ML1), 0063/0064/0066/
0067/0069 (cell and RF), 0070/0071 (ratio and fusion), 0077 (SIB2), 0078
(config merge), 0085/0086 (identity disclosure and finish) supply the
portable implementation patterns. Adaptations intentionally preserve the
existing report, coverage, retention and redaction model. All features
must pass host tests, frontend build/check, and ARMv7 build before packaging.
No device was accessed in this development step.

### Local API protection (T-OR-081)

In a trusted local configuration channel, set a unique password in
`[api_auth]` with `username` and `password`. Restart the Rayhunter daemon
and verify unauthorized API/UI requests receive 401 and authorized requests
work. Do not enable a persistent root shell to perform this step. The old
config defaults remain backward-compatible (auth disabled); do not expose
the UI beyond the trusted LAN. The browser Basic Auth prompt does not provide
TLS or WAN protection.
