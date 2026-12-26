# Implementation status

- A1: Source pins and license texts checked.
- A2: Host library baseline (54 tests) and combined follow-up (180 tests) passed. Web checks/build passed. Initial ARMv7 development-profile build succeeded and was stripped (9,165,640 bytes). Final revision cross-build, full firmware profile and rollback remain pending. See test-results.md.
- A3/A4: Physical device tests pending. Removed new persistent root Telnet rule; existing legacy rules, installation-session cleanup and recovery not verified. Do not deploy.
- B1/B2: Capture path reviewed and initial static coverage matrix added.
- B3/B4: No labeled live device captures; synthetic unit/IE replay tests added.
- C: Experimental LTE NAS Type 0 SMS parser and analyzer. Type 0, message waiting and port-addressed/WAP labels distinguished. Legacy/IMS SMS and definitive OTA classification remain pending. Informational events may not be persisted by the inherited report filter.
- D1–D4: Donor field mapping, bounded normalized session tracking, explicit abort and finalization, lifecycle invalidation, synthetic replay and regression tests implemented. Settings explicitly indicate live unavailable. No TP-Link adapter or device capture verifies the required CS attribution, abort and complete service coverage. See [null-paging.md](null-paging.md).
- E: Independent LPP checks, scoped LPP incident ledger and response indications; successful fixes unknown, RRLP 2G input gate and donor reference replay, ML1 coverage warnings. Representative shared Harness replay; full donor/live evidence pending. E2 software complete. See [location-incidents-privacy.md](location-incidents-privacy.md).
- F: F3 software controls and host tests complete; hardware and general management security remain open. Report v3 with original events, incident and packet reference, coverage API/UI, last emitted observations, and LPP/same-packet correlation. Opt-in redacted notifications, loopback-only opt-in raw downloads, opt-in raw WebDAV, rotation and soft limits; last valid non-triggering input, complete management authentication and physical retention/privacy validation remain pending. Default web bind remains 0.0.0.0.
- G: Host and web tests; initial ARMv7 development cross-build passed. Latest GitHub CI was in progress when checked. Full release, soak, recovery and live validation remain pending.
