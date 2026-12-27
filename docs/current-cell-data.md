# Additional live serving-cell information — M7350 v8

This is a source inventory, not evidence that every log is delivered by the
physical modem. The current cell panel exposes PCI, EARFCN, LTE band,
RSRP/RSRQ/RSSI, first advertised PLMN, ECI, TAC, freshness, neighbours and a
bounded serving-cell history. It uses idle ML1 measurements and connected-mode
RRC measurement reports.

## Recommended next GUI additions

| Field | Existing input | Correct interpretation |
| --- | --- | --- |
| Access-stratum cipher and integrity (EEA/EIA) | LTE RRC SecurityModeCommand; handover/reconfiguration security config | Selected/requested, not proof of active encryption; show completion if positively observed, timestamp and cell key |
| NAS cipher and integrity (EEA/EIA) | Decoded plain NAS EMM Security Mode Command | Separate modem NAS security context; direct cell attribution unavailable in NAS log; show last observed selection and age, not a purported cell-wide algorithm |
| Advertised PLMN list, access status, band indicator, minimum receive-level and intra-frequency reselection | LTE SIB1 | Broadcast configuration rather than verified operator identity; preserve two/three-digit MNC |
| Downlink bandwidth and PHICH configuration | LTE MIB on BCCH-BCH | Actual advertised values only when matching MIB received |
| Uplink frequency/bandwidth, access barring, paging/PRACH and reselection settings | LTE SIB2/SIB3 and other system information | Only decoded matching-cell values; absent fields remain unknown |
| Downlink frequency in MHz and FDD/TDD | EARFCN, validated LTE band/frequency table | Derived, not measured bandwidth |
| Cell ID / TAC hex display; conventional eNB/sector decomposition | SIB1 | ECI and TAC are broadcast; a conventional macro eNB/sector split is not universally valid and does not locate a tower |
| Idle average RSRP and serving-layer priority | Existing ML1 serving-cell log structure | Expose after adding getters and validating actual log versions/scaling |
| Random-access attempt count and timing advance | Existing MAC RACH attempt decoder | Modem/session observation; no PCI in the normalized RACH record, so do not imply exact cell attribution or tower distance |
| Last RRC setup/release, reconfiguration, handover/redirect observations | Existing RRC IE parser | Positive observed events rather than assumed connection state |

The message parsers and existing security detectors are in
`lib/src/analysis/information_element.rs`, `null_cipher.rs`,
`rrc_null_integrity.rs`, `nas_null_cipher.rs` and `null_integrity.rs`. The
live API's tracker is `daemon/src/cell_info.rs`; ML1 input fields are in
`lib/src/diag/diaglog/ml1.rs` and `lib/src/analysis/measurement.rs`.
LTE broadcast field definitions are in 3GPP TS 36.331; EPS security algorithms
are in TS 33.401.

## Additional modem validation and decoding required

SINR, CQI, rank indicator/MIMO layers, modulation/MCS, BLER, connected-mode
PHY statistics and carrier aggregation status are not currently exposed by
the live measurement structs. Do not estimate these from RSRP or RSRQ.
Actual supported DIAG log codes and versions must first be verified on the
target modem and decoded with bounds and fixture tests. No session encryption
keys, subscriber identifiers, or precise tower location should be added to
the live GUI. Unknown or stale observations must be labelled, not filled in
from the previous cell or inferred from the absence of warnings.

The internal-flash Measurements profile requests LTE signalling and
measurement logs without raw user IP traffic. This is a requested mask, not a
guarantee of hardware delivery. Confirm observations with an exported
recording; do not enable Forensic just to populate the dashboard.
