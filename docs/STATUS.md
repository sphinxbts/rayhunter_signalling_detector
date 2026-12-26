# Implementation status

- A1: Source pins and license texts checked.
- A2: Host baseline and combined tests attempted; see test-results.md for actual results.
- A3/A4: Physical device tests pending. Removed new persistent root Telnet rule; existing legacy rules, installation-session cleanup and recovery not verified. Do not deploy.
- B1/B2: Capture path reviewed and initial static coverage matrix added.
- B3/B4: No labeled live device captures; synthetic unit/IE replay tests added.
- C: Experimental LTE NAS Type 0 SMS parser and analyzer. Legacy/IMS SMS, port-specific and binary/OTA labels remain pending.
- D: Normalized session classification core only; live adapter intentionally unavailable.
- E: Orbic patches and LPP/RRLP donor source imported. Full report evidence/correlation and live testing remain pending.
- F: Analyzer config and UI controls added. Notification privacy and end-to-end evidence correlation require review.
- G: Host and web tests; ARMv7, soak, recovery and live validation remain pending.
