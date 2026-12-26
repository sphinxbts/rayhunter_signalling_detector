# Source pins / attribution

- EFForg/rayhunter v0.13.0: cd462a1700b3b442e3df579d305e07e42fac6bf5
- sphinxbts/Orbic-Rayhunter: d1cc8a0a9ba2ed9a6a2ffef1ea7d14c5be8247e9 (same pinned EFF base)
- sphinxbts/rayhunter_LPP: 9d2535c3f8499ef527f64916b2c985a1985baea7
- sphinxbts/snoopsnitch: d52ecd9afef6349ab72f430106fb7eebde9b5788

All four repositories include GPL v3 license text (SnoopSnitch COPYING).
Preserve the original notices. New SMS and paging code implements the observable
semantics of SnoopSnitch's event_analysis.sql in Rust. No Android binaries are imported.

Ported Orbic series 0001–0026, 0028–0029 and 0032 in order; excluded Orbic local
boot supervision (0027) and hardware display work (0030–0031). Preserve the
TP-Link hardware backends. LPP/RRLP files from the pinned donor, with RRLP adapted
to the new GSM signaling IE and the relevant GSM RR DIAG mapping ported. New
experimental features are off by default. No hardware tests have been performed.

Upstream release workflow removed for this private experimental repository. The
public upstream file history can be reconstructed from the pinned base and contributor
patch history. Never install this experimental build before validating rollback,
startup, root access and modem capture on the actual hardware revision.
