# Initial capture coverage — M7350 v8 target (revision and firmware unconfirmed)

This is a source review and fixture plan, not a report of live observed coverage.

| Input | Decoder | Positive / negative evidence | Status | Missing device evidence |
| --- | --- | --- | --- | --- |
| LTE plain NAS 0xb0ec/ed, LPP generic NAS transport | LPP prefix/detail | donor reference tests; capability/assistance | untested on device | real LPP request and answer |
| LTE plain NAS 0xb0ec, DL NAS Transport | SMS CP/RP/TPDU metadata | synthetic inbound, duplicates, ordinary/flash/MWI, truncated, uplink; UDH ports and QMDL harness | synthetic only | labeled real SMS deliveries |
| GSM RR 0x512f dedicated channels | RRLP application information | donor test vectors | synthetic only | GSM traffic, direction and channel verification |
| Legacy GSM/UMTS circuit-switched SMS | no validated CP/RP adapter | none | unavailable | reliable direction and session metadata |
| IMS SMS | no adapter | none | unavailable | decoded IMS SMS transport |
| Null paging (legacy CS) | normalized session tracker and synthetic JSON replay | explicit abort + separate finalization, service exclusions, gap/rotation/reset, timeout, overlap | fixture only / live unavailable | attributable start and positive abort, complete bidirectional CS service visibility; see [field mapping](null-paging.md) |
| LTE paging | IMSI paging from Orbic | donor RRC vectors | untested on device | permanent identity paging |
| LTE ML1 measurements | Orbic measurement and cell consistency | donor tests | untested on device | calibrated TP-Link data |

QMDL LogBody -> GSMTAP -> InformationElement -> Harness -> report. The NAS
direction is retained in GSMTAP; PCAP replay now reads the uplink bit and
checks header length. The original pipeline drops much legacy signaling;
this port adds the GSM RR mapping for RRLP only. Null paging never substitutes
page counts for positive abort evidence. A quiet recording establishes no
coverage. The Type 0 decoder is deliberately strict; compressed/reserved DCS,
unsupported transports and malformed containers are ignored. Retransmission
deduplication is a bounded heuristic and can merge identical deliveries. WAP and other port-addressed SMS are classified as informational; port alone is insufficient to prove OTA. The inherited warning-only report filter may omit standalone informational observations.

No SS7 core-network transactions are visible through these paths. The
monitored modem is the hotspot's own modem. External phone cellular sessions
are not monitored by connecting to hotspot Wi-Fi.

See [E/F milestone coverage, capture-profile warnings and incident semantics](location-incidents-privacy.md). ML1-to-cell correlation has not been implemented; full profile merely requests the ML1 records. RRLP is gated on decodable 2G dedicated channels and cannot verify direction or success. LPP successful report count remains unknown.
