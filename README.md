# Rayhunter Signalling Detector

![Conceptual illustration of a portable IMSI catcher in a rugged equipment case and a TP-Link M7350-style hotspot monitoring its own cellular signalling; conventional cell towers in the background.](assets/branding/banner-imsi-catcher-1500x500.webp)

[![Development release](https://img.shields.io/github/v/release/sphinxbts/rayhunter_signalling_detector?include_prereleases&label=development%20release&color=3fb950)](https://github.com/sphinxbts/rayhunter_signalling_detector/releases)
[![M7350 Intel macOS package](https://github.com/sphinxbts/rayhunter_signalling_detector/actions/workflows/m7350-macos-intel.yml/badge.svg?branch=main)](https://github.com/sphinxbts/rayhunter_signalling_detector/actions/workflows/m7350-macos-intel.yml)
[![Device: TP-Link M7350 v8](https://img.shields.io/badge/device-TP--Link%20M7350%20v8-475569)](#running-on-the-tp-link-m7350)
[![Upstream: Rayhunter v0.13.0](https://img.shields.io/badge/upstream-Rayhunter%20v0.13.0-0ea5e9)](https://github.com/EFForg/rayhunter/tree/v0.13.0)
[![Rust 1.98.0](https://img.shields.io/badge/Rust-1.98.0-f97316?logo=rust)](rust-toolchain.toml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)
[![Detection: passive analysis](https://img.shields.io/badge/detection-passive%20analysis-22c55e)](#changes-from-eff-rayhunter-v0130)

[General CI results](https://github.com/sphinxbts/rayhunter_signalling_detector/actions/workflows/main.yml) (separate from the M7350 package build; outstanding checks remain).

This is an experimental version of [EFF's Rayhunter](https://github.com/EFForg/rayhunter), based on [v0.13.0](https://github.com/EFForg/rayhunter/tree/v0.13.0). The main target is the TP-Link M7350 v8 LTE hotspot, including units with no microSD card.

Rayhunter records signalling from the hotspot's own cellular modem and looks for indications of IMSI catchers (false base stations). This version brings additional detectors from Orbic-Rayhunter and related projects to the TP-Link, adds live cell information to the dashboard, and makes recordings manageable on a device with very little internal storage.

The hotspot cannot inspect the cellular signalling of a phone connected to it over Wi-Fi. An alert is a reason to look at a recording more closely; it does not establish that an IMSI catcher is present.

**[Public research and development roadmap](ROADMAP.md):** planned laboratory validation with Ettus USRP-based RAN equipment, controlled silent-SMS tests and simulated SS7/MAP location-query events, plus release and regression milestones.

## Which signalling threats can Rayhunter flag?

[![Eight examples of signalling checks. Enabled by default are suspicious identity requests, 2G downgrade indicators, null cipher requests and malformed cell broadcasts. Experimental checks for positioning requests, silent SMS, unusual paging and selected network rejections are off by default.](assets/branding/signalling-threats.webp)](assets/branding/signalling-threats.webp)

These examples use the [default analyzer settings](lib/src/analysis/analyzer.rs). What you see depends on which messages the M7350 records and which checks you enable. For example, a positioning request can show that the network asked for a location. Whether it received a position fix remains unknown.

## What Rayhunter actually captures

[![Capture scope diagram: the M7350's own modem provides diagnostic logs for LTE signalling, cell measurements, observed security negotiations and profile-dependent user IP traffic. Rayhunter records, decodes and displays that evidence; other phones' cellular signalling and SS7 core traffic are outside its scope.](assets/branding/capture-scope.svg)](assets/branding/capture-scope.svg)

The diagram shows requested and decodable records, not guaranteed availability on every M7350 firmware. See [capture coverage](docs/coverage.md) and [live serving-cell data](docs/current-cell-data.md) for the current decoder and hardware-validation limits.

## Changes from EFF Rayhunter v0.13.0

### Additional signalling detectors

The original Rayhunter detectors are still available. This branch adds or extends checks for:

- NAS Attach, Tracking Area Update and Service Reject messages, with configurable severity by reject cause. Authentication failure handling accounts for ordinary sequence-number resynchronization.
- IMSI paging and identity disclosure, pre-security UE information requests, RAT downgrade indications, and null integrity (EIA0) requests in NAS and RRC.
- Cell identity and broadcast consistency, changes in radio measurements, propagation fingerprints and timing advance from random-access observations.
- Unusual identity-exposure ratios and cell-wide LTE paging rates. There is also an experimental combined false-base-station score based on different types of evidence.

The new experimental detectors are disabled by default. A device can disclose its identity during a legitimate first attach, for example. The scoring and paging thresholds still need calibration against recordings from real TP-Link modems.

### Positioning and silent SMS

The LPP analyzer distinguishes LTE positioning requests, requests for periodic reports, and observed response and decline messages. It groups related observations into incidents. The RRLP analyzer looks for positioning components on supported GSM dedicated channels. Neither analyzer establishes that a position fix was successfully obtained or delivered.

The silent SMS analyzer handles LTE Type 0 SMS from decoded NAS messages. It also distinguishes message-waiting indications and port-addressed messages, where the available metadata permits. The legacy circuit-switched and IMS SMS paths still lack a validated decoder.

A SnoopSnitch-style null-paging classifier is included for offline replay of synthetic circuit-switched sessions. It checks for an aborted incoming session without a call, SMS or location update, subject to complete evidence. There is currently no live M7350 adapter for that classifier. The separate LTE paging-rate detector does not establish null paging.

See [capture coverage](docs/coverage.md), [location incidents](docs/location-incidents-privacy.md) and [null paging](docs/null-paging.md) for what the parsers can actually observe.

### Serving cell and radio security

The web interface has a live LTE cell view with:

- Serving-cell PCI, EARFCN and band; RSRP, RSRQ and RSSI when available.
- PLMN, E-UTRAN cell identity and tracking area code from matching SIB1 broadcasts.
- Neighbouring cells, last-seen times and a short history of serving-cell changes.
- A security section showing the last observed ciphering and integrity algorithm selections (EEA/EIA), separately for RRC and NAS. EEA0 and EIA0 requests are highlighted. Where a response is observed, the panel indicates completion, failure or rejection.

The radio measurements come from idle-mode ML1 diagnostic logs or connected-mode RRC measurement reports. Connected-mode reports only arrive when the network configures them. The PCI and frequency do not uniquely identify a tower.

The security panel shows observed negotiations, not verified active encryption. NAS observations belong to the modem's security context and are not tied to a particular cell. If Rayhunter starts after security negotiation, the fields may remain unknown until another Security Mode Command is recorded. Old observations expire.

[More about cell measurements and security](docs/current-cell-data.md).

### Recording and analysis

The Measurements and Forensic profiles are new to this branch:

| Profile | Records requested |
| --- | --- |
| Signalling only | Signalling without the ML1, MAC and raw user IP logs. |
| Measurements | Signalling, idle LTE measurements, RACH responses and protected EMM logs; no raw user IP or MAC DL/UL logs. |
| Full | The original broad Rayhunter capture profile. |
| Forensic | Full with extra diagnostic records; includes user IP traffic. |

A profile controls which logs are requested; support for those logs depends on the modem and firmware.

The report format is now v4. It keeps individual observations, adds recording-local packet references and incident information, and can represent additional events from the same input. The web interface and replay checker distinguish incident counts from individual observations and indicate detector coverage. Earlier report versions remain readable.

Other changes include configurable recording rotation and retention, free-space checks, safer partial config updates, parser bounds checks and optional HTTP Basic authentication.

## Comparison with EFF Rayhunter and SnoopSnitch

The 2026 [Devilray paper](https://arxiv.org/abs/2605.19232) by Oh et al., presented at [ACSAC 2026](https://kaist.ac.kr/newsen/html/news/?GotoPage=1&mng_no=69070&mode=V&skey=department&sval=School+of+Electrical+Engineering), is useful here because it asks a different question from "does this detector recognise an IMSI catcher?" It examines how detection holds up across different ways a false base station can operate. The researchers constructed a model covering 2,592 feasible configurations and evaluated seven detection systems with selected scenarios. All seven had coverage gaps. In particular, their Rayhunter experiments showed that relying on a narrow set of signalling indicators can leave identity-disclosure events unrecognised.

The table below compares the **actual source capabilities** of the three projects, using Devilray's emphasis on multiple kinds of evidence rather than a single detection signature. It is not a reproduction of the paper's results. The paper tested Rayhunter on an Orbic hotspot, not this M7350 fork, and excluded SnoopSnitch from its evaluation. Its results cannot be used to calculate detection rates for either of those projects. The fork's added checks broaden the available evidence, but detection gains and false-positive rates still need controlled replay and hardware testing.

| Evidence or capability | [EFF Rayhunter v0.13.0](https://github.com/EFForg/rayhunter/tree/v0.13.0) | Rayhunter Signalling Detector (this fork) | [SRLabs SnoopSnitch (2022 source)](https://github.com/srlabs/snoopsnitch) |
| :---: | --- | --- | --- |
| <img src="assets/branding/capabilities/observation.webp" width="56" height="56" alt=""><br>**Observation point** | Own modem of supported devices; originally developed for the Orbic RC400L. | Own modem of the TP-Link M7350 v8 LTE hotspot; local web dashboard. | Own modem of a compatible rooted Qualcomm Android phone, with the required diagnostic interface. |
| <img src="assets/branding/capabilities/identity.webp" width="56" height="56" alt=""><br>**Identity and paging** | Suspicious NAS identity-request sequences. | Inherited checks plus IMSI paging, identity disclosure, identity-exposure ratios and pre-security UE information requests. | Legacy session-based identity and paging indicators; not equivalent to the fork's LTE paging analyzers. |
| <img src="assets/branding/capabilities/network-reject.webp" width="56" height="56" alt=""><br>**Network-control anomalies** | Identity-request state tracking, including expected attach outcomes; missing-NAS diagnostic. | Additional NAS Attach, TAU and Service Reject checks, authentication-failure handling and experimental LTE paging-rate analysis. | Session-based location-update and rejection analysis, principally for legacy cellular protocols. |
| <img src="assets/branding/capabilities/downgrade.webp" width="56" height="56" alt=""><br>**Downgrade** | LTE broadcast priority and RRC release/redirection checks for 2G downgrade. | Inherited checks plus additional RAT downgrade indications. | Radio-technology-aware session analysis; not the same LTE redirection rules as Rayhunter. |
| <img src="assets/branding/capabilities/ciphering.webp" width="56" height="56" alt=""><br>**Ciphering and integrity** | RRC and NAS null-cipher warnings. | Null-cipher checks plus NAS/RRC null-integrity checks; dashboard shows last observed EEA/EIA selections and available negotiation outcomes. | Legacy ciphering-strength, unencrypted-session and ciphering-change indicators. No equivalent LTE security-negotiation dashboard established. |
| <img src="assets/branding/capabilities/cell-radio.webp" width="56" height="56" alt=""><br>**Cell and radio evidence** | Incomplete or malformed SIB1 scheduling check. | Serving/neighbour cell details; broadcast consistency, measurement changes, propagation fingerprints and timing-advance indicators. | Cell and location-area consistency, including contextual comparison with observed neighbouring cells. |
| <img src="assets/branding/capabilities/positioning.webp" width="56" height="56" alt=""><br>**Positioning requests** | No dedicated LPP or RRLP analyzer in the tagged source. | LPP observations and incident grouping; conditional GSM RRLP parsing. Neither proves successful positioning. | Tracking-related event detection; equivalent LTE LPP incident analysis not established. |
| <img src="assets/branding/capabilities/silent-sms.webp" width="56" height="56" alt=""><br>**Silent SMS and null paging** | No dedicated silent-SMS or null-paging analyzer in the tagged source. | Decodable LTE Type 0 SMS and related metadata; null paging is offline fixture-only, not a live detector. No validated legacy/IMS SMS adapter. | Dedicated silent SMS, binary SMS and null-paging event classifications for supported inputs. |
| <img src="assets/branding/capabilities/correlation.webp" width="56" height="56" alt=""><br>**Correlation and investigation** | Heuristic warnings, local QMDL recordings and PCAP analysis. | Extended report format with packet references, incident and observation counts, experimental combined score, measurement profiles and opt-in raw export. | Session/cell-based scoring, app events and optional submission of diagnostic data. |
| <img src="assets/branding/capabilities/devilray.webp" width="56" height="56" alt=""><br>**Devilray evidence** | The paper experimentally evaluated Rayhunter, but its tested implementation is not established as this exact tag. It found blind spots. | **Not evaluated by Devilray.** Added analyzers are experimental, disabled by default; real-device coverage and false-positive rates are not established. | **Not evaluated by Devilray.** Excluded from the study; no comparative detection rate is available. |

Source references: [Devilray, sections 5–6 and Appendix A](https://arxiv.org/abs/2605.19232); [upstream v0.13.0 analyzer modules](https://github.com/EFForg/rayhunter/tree/v0.13.0/lib/src/analysis) (the tagged source is the baseline, not an assumed version of the paper's test device); [this fork's analyzer modules](lib/src/analysis), [capture coverage](docs/coverage.md) and [implementation status](docs/STATUS.md); [SnoopSnitch detection rules](https://github.com/srlabs/snoopsnitch/tree/master/analysis), [event classifications](https://github.com/srlabs/snoopsnitch/blob/master/SnoopSnitch/app/src/main/java/de/srlabs/snoopsnitch/analysis/Event.java) and [Android requirements](https://f-droid.org/packages/de.srlabs.snoopsnitch/).

## Running on the TP-Link M7350

The package contains the Rayhunter ARMv7 daemon (including its web interface) and a host-side TP-Link installer. It is not a replacement router firmware image.

For an Intel Mac, download the ZIP and its SHA-256 checksum from the [M7350 development release](https://github.com/sphinxbts/rayhunter_signalling_detector/releases/tag/v0.13.0-m7350-devel.1). Verify the ZIP against the checksum before extracting it. Newer development builds may be available from the [M7350 Intel macOS package workflow](https://github.com/sphinxbts/rayhunter_signalling_detector/actions/workflows/m7350-macos-intel.yml). On your own isolated hotspot, follow the [installation and recovery guide](docs/m7350-install-build.md). For a v8 without an SD card the command is:

```sh
chmod +x installer
./installer tplink --skip-sdcard
```

With a suitable SD card, use `./installer tplink` instead. Existing configuration is preserved on upgrade unless you specify `--reset-config`. Back up recordings and keep a known-good recovery package first.

The no-SD installer uses `/cache/rayhunter-data`, checks free space and stops the old daemon before replacement. The internal-storage guard sets a 4 MiB recording rotation size, a 24 MiB soft cap for completed QMDL files and two-day retention for unflagged completed recordings. It requires 24 MiB free to start recording and 16 MiB to continue. Full and Forensic are restricted to Measurements. Stricter existing limits are retained.

The inherited TP-Link setup temporarily opens unauthenticated root access. On affected devices, a legacy port-trigger rule can survive the install or a failed attempt. Follow the cleanup steps in the installation guide, remove the temporary root trigger and verify that TCP port 23 is closed after reboot before reconnecting other clients. The installer cannot guarantee this cleanup on all firmware versions.

Open the dashboard at [http://192.168.0.1:8080](http://192.168.0.1:8080) on the default local connection.

### Exporting recordings

QMDL, PCAP and ZIP downloads are disabled by default. There is a separate **Allow raw PCAP, QMDL and ZIP downloads on isolated TP-Link LAN** option under Config > Storage Management. Enable it when you need to download a capture directly from the default TP-Link subnet, then disable it again.

Without optional API authentication, any client on that isolated hotspot can download captures while the option is enabled. Raw captures can contain sensitive signalling. New configurations leave external notifications, raw WebDAV uploads and automatic update checks off. HTTP Basic authentication is optional and does not encrypt HTTP traffic.

## Building and testing

The [build guide](docs/m7350-install-build.md) covers the Linux x86-64 installer and the ARMv7 development firmware profile. The Intel Mac package is built by GitHub Actions on a native Intel macOS runner. Both packages use the same RustCrypto development firmware profile by default.

For local development, use the repository's pinned Rust toolchain and Node.js/npm.

```sh
npm ci
npm run build -w daemon/web
cargo test --locked -p rayhunter -p rayhunter-check -p rayhunter-daemon
```

The [test notes](docs/test-results.md) record previous host tests, fixture replays and cross-builds. The [package build](https://github.com/sphinxbts/rayhunter_signalling_detector/actions/runs/52127407120) containing the security panel succeeded. The separate [general CI run](https://github.com/sphinxbts/rayhunter_signalling_detector/actions/runs/52127407228) did not pass: a new RRC security test fixture failed to compile and there were frontend lint/check failures. A successful package build alone says little about detection accuracy.

Installation has been reported working on the test hotspot, but active-SIM capture coverage, real-world false-positive rates, flash endurance, recovery and root-access cleanup still need systematic hardware testing. This is a research build and should not be relied on as the sole means of detecting cellular surveillance. No SS7 core-network visibility is claimed.

## Sources and license

The upstream project is maintained by [EFF](https://github.com/EFForg/rayhunter). Its [Rayhunter Book](https://efforg.github.io/rayhunter/) remains the starting point for general usage and supported devices.

The additional work draws on [Orbic-Rayhunter](https://github.com/sphinxbts/Orbic-Rayhunter) (with later portable patches from [doublegate/Orbic-Rayhunter](https://github.com/doublegate/Orbic-Rayhunter)), [Rayhunter LPP](https://github.com/sphinxbts/rayhunter_LPP), and detection rules from [SnoopSnitch](https://github.com/sphinxbts/snoopsnitch). The portable Orbic changes are incorporated without the Orbic-specific boot, display and recovery changes. The SnoopSnitch rules were adapted to Rayhunter's available signalling inputs; the Android application is not bundled.

Source revisions and attribution are recorded in [porting.md](docs/porting.md) and the [selective Orbic roadmap](docs/ORBIC-ROADMAP.md). See the [implementation status](docs/STATUS.md) for pending work.

Licensed under the [GNU General Public License, version 3](LICENSE).
