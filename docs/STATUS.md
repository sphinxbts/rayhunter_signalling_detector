# Implementation status

- A1: Source pins and license texts checked.
- A2: Host library baseline (54 tests) and combined follow-up (180 tests) passed. Web checks/build passed. Initial ARMv7 development-profile build succeeded and was stripped (9,165,640 bytes). Final E/F revision ARMv7 development cross-build and Linux x64 TP-Link-only installer package verified. Full production firmware profile and rollback remain pending. See [M7350 build/installation guide](m7350-install-build.md). See test-results.md.
- A3/A4: Physical device tests pending. Source review found that unconditional removal of the legacy root trigger breaks the fresh v4+ setup. The original CLI path now requires explicit interactive setup consent and confirmation of manual root-trigger deletion before normal reboot on non-v3 devices. This is not automatic deletion or a verified security fix. Existing rules, post-reboot closure, startup and recovery remain unverified. Do not field-deploy.
- B1/B2: Capture path reviewed and initial static coverage matrix added.
- B3/B4: No labeled live device captures; synthetic unit/IE replay tests added.
- C: Experimental LTE NAS Type 0 SMS parser and analyzer. Type 0, message waiting and port-addressed/WAP labels distinguished. Legacy/IMS SMS and definitive OTA classification remain pending. Informational events may not be persisted by the inherited report filter.
- D1–D4: Donor field mapping, bounded normalized session tracking, explicit abort and finalization, lifecycle invalidation, synthetic replay and regression tests implemented. Settings explicitly indicate live unavailable. No TP-Link adapter or device capture verifies the required CS attribution, abort and complete service coverage. See [null-paging.md](null-paging.md).
- E: Independent LPP checks, scoped LPP incident ledger and response indications; successful fixes unknown, RRLP 2G input gate and donor reference replay, ML1 coverage warnings. Representative shared Harness replay; full donor/live evidence pending. E2 software complete. See [location-incidents-privacy.md](location-incidents-privacy.md).
- F: F3 software controls and host tests complete; hardware and general management security remain open. Report v3 with original events, incident and packet reference, coverage API/UI, last emitted observations, and LPP/same-packet correlation. Opt-in redacted notifications, loopback-only opt-in raw downloads, opt-in raw WebDAV, rotation and soft limits; last valid non-triggering input, complete management authentication and physical retention/privacy validation remain pending. Default web bind remains 0.0.0.0.
- G: Host and web tests; initial ARMv7 development cross-build passed. Latest development-profile ARMv7 daemon and static Linux x64 installer built and package tested. Full production build, soak, recovery and live validation remain pending.


## Follow-on Orbic roadmap

See [ORBIC-ROADMAP.md](ORBIC-ROADMAP.md) for the live LTE cell panel, security, detector changes, and hardware limitations. T-OR-115 and T-OR-116 are deferred; new experimental analyzers remain off by default.

## M7350 internal-storage and selective Orbic phase 2

- M7350 v8 no-SD installer software path and conservative internal-storage policy
  implemented; physical upgrade and Telnet closure remain unverified.
- T-OR-137 Measurements/Forensic capture profiles added. Measurements provides
  signalling, idle ML1, RACH responses and protected EMM with no IP or MAC DL/UL.
- T-OR-128 cause catalogue/overrides, T-OR-109 retry state and benign resync
  suppression, T-OR-108/171 limited NAS phase/reattach/OTA header correlation.
- Connected-mode RRC reports with confirmed MeasId carrier mapping; no native
  connected ML1 decoding. Experimental cell-wide paging rate (off by default).
- See [selective roadmap](ORBIC-ROADMAP.md) for exact limitations and
  remaining active-SIM/hardware tests.
