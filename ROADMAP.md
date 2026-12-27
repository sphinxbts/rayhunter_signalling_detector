# Public research and development roadmap

Last updated: 27 December 2026

This roadmap describes the next steps for Rayhunter Signalling Detector on the TP-Link M7350 v8. The goal is to establish which cellular-surveillance indicators the hotspot can actually observe, how reliably the software classifies them, and where the modem's diagnostic interface leaves gaps.

This is a research plan, not a claim that the tests below have been performed. Milestones will be updated when results and supporting evidence are available. No delivery dates or detection rates are promised.

## Current baseline

| Area | Status |
| --- | --- |
| M7350 v8 installation and no-SD storage | Development package built; installation reported working. Systematic physical-device, recovery and endurance tests remain open. |
| LTE signalling detectors | Implemented, including additional experimental analyzers. New experimental detectors are off by default. Labeled real-device validation remains open. |
| Serving-cell and security dashboard | Implemented. Availability and accuracy depend on the modem's diagnostic records; real-device validation remains open. |
| LTE Type 0 (silent) SMS | Parser and analyzer implemented and exercised with synthetic fixtures. Live labeled SMS testing remains open. |
| LPP / RRLP positioning evidence | Experimental code and fixture or donor-vector tests; live coverage remains unverified. RRLP depends on supported 2G inputs. |
| Legacy null paging | Synthetic classifier and replay only. No validated live M7350 adapter. |
| SS7/MAP location requests | No direct SS7 core-network visibility. Indirect modem-side evidence, if any, has not been validated. |
| Regression and release readiness | Development builds exist. Remaining general CI, hardware recovery, privacy and soak checks must be addressed. |

See [implementation status](docs/STATUS.md), [capture coverage](docs/coverage.md), [test evidence](docs/test-results.md) and the [selective Orbic roadmap](docs/ORBIC-ROADMAP.md) for engineering details.

## Milestones

### M1 — Establish a reproducible M7350 baseline

**Status: in progress; hardware-validation work planned.**

- [ ] Record the exact M7350 hardware revision, modem and firmware versions, Rayhunter commit, analyzer settings and capture profile.
- [ ] Verify ordinary attach, data service, reconnects, cell changes and idle/connected measurements; confirm which diagnostic records are actually delivered.
- [ ] Check the serving-cell and security dashboard against independent laboratory observations, including stale, unavailable and incomplete state.
- [ ] Complete general CI checks, verify recording rotation/export, recovery, post-install root-access cleanup and longer-running internal-storage tests.
- [ ] Document a repeatable baseline and clearly separate software tests from physical-device observations.

### M2 — Controlled lab testing against modified RAN equipment (Ettus USRP)

**Status: planned.**

Use an [Ettus Research USRP](https://www.ettus.com/about/) software-defined radio platform as part of an isolated, authorized laboratory radio access network (RAN). A controlled testbed makes it possible to compare ordinary network operation with approved, labeled anomalous signalling conditions and to evaluate detectors without exposing other subscribers.

The research approach is informed by the [Devilray paper](https://arxiv.org/abs/2605.19232): cover different evidence families and verify blind spots rather than validating only one familiar signature. We are not claiming to reproduce its commercial-device experiments or results.

- [ ] Establish a reference RAN baseline and independently labeled test observations.
- [ ] Evaluate identity-related signalling, paging, network-control rejection and failure indicators, radio-technology changes, security negotiation observations, and cell/radio consistency.
- [ ] Check whether the detector receives the necessary diagnostic inputs before judging a detection result.
- [ ] Compare this fork with pinned EFF Rayhunter v0.13.0 on matching evidence where possible. If a compatible test handset is available, document SnoopSnitch separately, accounting for its different modem and observation point.
- [ ] Include ordinary network variation and benign control cases to measure false warnings.
- [ ] Publish an evidence-family coverage matrix, with unsupported or unobservable inputs marked explicitly.

The laboratory is limited to owned equipment, test SIMs and authorized test devices, using RF isolation or an appropriately controlled conducted setup. No public-network impersonation, third-party subscriber targeting or live-network interference is in scope. Public reports will describe results and limitations, not operational procedures for defeating detectors.

### M3 — Silent SMS and related message classification

**Status: planned live lab validation; synthetic LTE fixtures already exist.**

- [ ] Use authorized test-message delivery to the monitored test SIM in a closed laboratory network; verify whether the M7350 exposes the required LTE NAS SMS metadata.
- [ ] Evaluate Type 0 SMS classification against independently labeled delivery events. Include ordinary SMS, flash SMS, message-waiting indications and other supported benign controls.
- [ ] Review duplicate/retransmitted observations, incomplete captures, recording rollover and incident counts.
- [ ] Report observed delivery, decoded metadata and detector classification as separate facts. Missing or unsupported records must not be reported as a successful negative test.
- [ ] Investigate legacy circuit-switched and IMS SMS coverage only after establishing suitable, validated diagnostic inputs. Do not equate LTE Type 0 support with universal silent-SMS detection.

Reference: [3GPP TS 23.040 — Short Message Service](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=747).

### M4 — Positioning requests and SS7 location pings

**Status: planned; direct SS7 detection is outside current modem capture scope.**

Evaluate location-related evidence in two distinct parts. SS7/MAP requests and responses belong to the network core; LPP/RRLP messages, paging and other observable radio events belong to the monitored device's access-network perspective. They are not interchangeable.

- [ ] Validate LPP request, response, decline and periodic-report observations using labeled test-device events. Verify RRLP only if supported legacy radio inputs are available.
- [ ] Use simulated SS7/MAP location-query events ("location pings") in an isolated core-network emulator or pre-labeled synthetic traces, with independent core-side ground truth. No connection to a public SS7 network is required or planned.
- [ ] Compare time-aligned, independently recorded core events with the test modem's available diagnostic and detector reports. Identify whether any access-network observations are visible, ambiguous or absent.
- [ ] Include routine positioning and cellular activity as controls. An observed LPP request, silent SMS, page or aborted session must not by itself be labeled proof of an SS7 query or a successful location fix.
- [ ] Record cases with no device-side evidence as unobservable. If independent external core evidence is ever imported for research, keep it explicitly separate from native modem observations and avoid storing subscriber identifiers.
- [ ] For null paging, first validate legacy circuit-switched session attribution, capture completeness and abort evidence. Until then, retain its offline-fixture-only status.

References: [3GPP TS 29.002 — Mobile Application Part (MAP)](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=1585), [3GPP TS 36.355 — LTE Positioning Protocol](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=2441), [location incident semantics](docs/location-incidents-privacy.md) and [null-paging limits](docs/null-paging.md).

### M5 — Publish results, fix verified gaps and prepare a validated release

**Status: planned; depends on M1–M4 evidence.**

- [ ] Publish a versioned test-results report stating device, firmware, software commit, profile, test conditions, independent reference labels and sample sizes.
- [ ] Track supported observations, missed and matched events, false positives on benign traffic, detection latency where measurable, and recording reliability. Report unobservable and invalid tests separately.
- [ ] Distinguish tests based on synthetic fixtures, offline recorded traces and live laboratory captures. Do not infer detection effectiveness from the number of enabled rules.
- [ ] Publish reproducible, redacted fixtures and regression cases where safe; never publish raw captures containing third-party subscriber identifiers, message contents, location data or other sensitive material.
- [ ] Fix confirmed parser, correlation and UI gaps; re-run the baseline and repeat relevant lab tests.
- [ ] Review release criteria before enabling any experimental detector by default. Publish remaining limitations even after a successful development build.

## Public progress and contributions

Use [GitHub Issues](https://github.com/sphinxbts/rayhunter_signalling_detector/issues) to report reproducible findings, documented capture limitations or proposals for additional defensive test cases. Label the evidence type and the exact code revision. Please do not attach unredacted modem recordings to public issues.

The project remains a passive monitor of its own modem. It does not scan other phones' cellular sessions or expose SS7 network traffic, and a warning is not evidence that a specific device or person is conducting surveillance.
