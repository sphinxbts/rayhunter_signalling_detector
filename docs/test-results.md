# Test evidence (2026-12-26)

Target: EFF v0.13.0 plus portable Orbic patch series and experimental detectors.
Rust toolchain 1.98.0, host x86_64 Linux; no physical hotspot connected.

| Test | Result |
|---|---|
| Baseline `cargo test --locked -p rayhunter --lib`, pinned EFF tag | 54 passed, 0 failed |
| Follow-up combined library tests | 180 passed, 0 failed (includes QMDL harness and UDH metadata fixtures) |
| Combined first integration `cargo test --locked -p rayhunter --lib`, local 2990231 | 177 passed, 0 failed |
| `npm ci --ignore-scripts --no-audit --no-fund` | dependencies installed |
| `npm run check -w web` | zero errors and zero warnings |
| `npm run test -w web` | 5 passed, 0 failed |
| `npm run build -w web` | successful, compressed web UI generated |

All SMS, RRLP/LPP and null-paging fixtures are synthetic or donor reference
vectors. A passing fixture test is not proof of M7350 capture coverage. No
live deployment, real-packet recall, false-positive rate, recovery or soak claim.

## Initial combined ARMv7 cross-build

- Source on GitHub: f9159b97cce8702fc88ea2e5538d8a460cc4fe6f (tree 250335e98c5f2b14574eb8c6dc4d2bba81bfd235).
- `rustup target add armv7-unknown-linux-musleabihf` and `cargo build-daemon-firmware-devel --locked`: succeeded.
- Rust toolchain's `rust-objcopy --strip-all`: succeeded. ELF32 ARM EABI5, little endian, hard-float ABI, statically linked.
- Stripped daemon size: 9,165,640 bytes.
- SHA-256 of the stripped development build: `e628a558fb5d18a7621c73495ba02e778ccd06246ef92ab8be02c0ac154b31fd`.
- The normal firmware profile with its post-quantum TLS backend, later follow-up revision's cross-build, hardware startup and baseline rollback build are not verified. This binary is build evidence only and is not published for flashing.

## D1–D4: null-paging session classifier (synthetic, 2026-12-26)

| Check | Result |
|---|---|
| `cargo fmt --all --check` | Passed |
| `cargo test --locked --offline -p rayhunter --lib` | 189 passed, 0 failed (11 null-paging unit tests) |
| `cargo test --locked -p rayhunter-check` | 10 passed, 0 failed (2 synthetic replay tests); locked dependencies downloaded, no lockfile change |
| `npm run check -w daemon/web` | 0 errors, 0 warnings |
| `npm run test -w daemon/web` | 5 passed, 0 failed |
| `npm run build -w daemon/web` | Successful |

The synthetic replay test reports one Low-severity finding and rejects
malformed/truncated JSON, unsupported evidence labels, missing coverage
flags and unsupported schema versions. Type 0 exclusion is exercised at
the normalized-service boundary, not from a validated CS SMS recording.
No live adapter, production device build or hardware detection validation
was performed for this milestone. See [null-paging.md](null-paging.md) for
the field mapping and replay contract.

Actual CLI invocation:
`cargo run --locked --offline -p rayhunter-check -- --null-paging-fixture --path check/fixtures/null-paging-synthetic.json`
returned exactly one event from 29 observations, with
`evidence_level: synthetic`, `live_available: false`, `severity: Low`,
and the expected event ID/message. A truncated fixture CLI invocation
returned exit code 2 with no report.

## E/F location, incident and privacy milestone (2026-12-26)

| Check | Result |
|---|---|
| `cargo test --locked --offline -p rayhunter --lib` | 194 passed, 0 failed |
| `cargo test --locked --offline -p rayhunter-check` | 10 passed, 0 failed |
| `TMPDIR=<writable-dir> cargo test --locked --offline -p rayhunter-daemon` | 73 library tests, 74 binary tests, 1 API smoke test passed; 0 failed (library and binary suites share many test functions) |
| `npm run check -w daemon/web` | 0 errors, 0 warnings |
| `npm run test -w daemon/web` | 6 passed, 0 failed |
| `npm run build -w daemon/web` | Successful |

The first daemon test run compiled but had 21 fixture-creation failures
because /tmp was unavailable in this environment; rerunning with TMPDIR
set to the writable workspace resolved all of them. Tests exercise shared
QMDL Harness replay, incident correlation and severity escalation, sequence
dedup and initiator namespace, RRLP reference frames, benign NAS reject,
coverage warnings, old config migration, raw QMDL/PCAP/ZIP API denials,
notification allowlist, retention protection, and unique recording names.
No final ARMv7 build, physical rotation/disk/SD tests, network privacy
audit or real M7350 detector accuracy was performed. Successful LPP fixes
remain unknown until full payload validation. See
[location-incidents-privacy.md](location-incidents-privacy.md).


## M7350 install package (development firmware profile)

Date: 2026-12-26. Source detector content: E/F commit
`d1e059796f1adf9656eae9434dcb4099055b5b47`; this follow-up adds
TP-Link installer packaging and interactive cleanup confirmation.
Rust 1.98.0 (88d9e12ae 2026-08-18), Cargo.lock retained.
The prior web build is included in the newly cross-built daemon.

- `cargo build-daemon-firmware-devel --locked`: passed.
- `FILE_RAYHUNTER_DAEMON=<stripped ARM binary> cargo build --locked -p installer --bin installer --target x86_64-unknown-linux-musl --profile firmware-devel --features tplink-only`: passed.
- Both executables stripped with the pinned Rust toolchain's rust-objcopy.
- ARM file: ELF32 ARM EABI5 hard-float, static, stripped; 9,221,624 bytes.
  SHA-256 `5fe4ca9f16ebe631924bf97c49ec5bcbbb094d176b1cc8c905ed4a998443f455`.
- Installer: ELF64 x86-64 static PIE, stripped.
  SHA-256 `86af785216a41ad6aa1c3c97a82615bb4c8bcad9c2c181b591e5e2efd511f367`.
- Installer version/help: passed. An unrelated-device command and a noninteractive
  TP-Link command were rejected before network activity. The full ARM payload
  matched byte-for-byte inside the final stripped installer.
- ZIP integrity and internal SHA-256 verification: passed.
  ZIP SHA-256 `6e156fa96c78c43e35a63027c533a5222a2b21d4ea1e9561d7d344b33b598ba4`.
- The standard post-quantum TLS firmware profile needs an external ARM musl
  cross compiler and remains unbuilt locally. No physical router accessed.
  Stock setup, port-trigger removal, post-reboot Telnet closure, WAN restriction,
  recording, recovery and rollback remain unverified.

## Selective Orbic follow-on and live LTE cells

Host test command (Rust 1.98.0, writable TMPDIR):
`cargo test -p rayhunter -p rayhunter-check -p rayhunter-daemon --locked --offline`.
Passed: 251 library, 1 supplementary library integration, 10 checker,
98 daemon library and 99 daemon binary (overlapping modules), 2 HTTP smoke
tests. This includes decoder bounds, live-cell freshness, keyed neighbour
replacement, bounded storage, Basic Auth, config merge, additional events and
new detector fixture tests. Web: `npm run check -w daemon/web` (0 errors,
0 warnings), `npm run test -w daemon/web` (8 tests), `npm run build -w daemon/web`
passed. The first combined test run used /tmp, which is unavailable in the
execution sandbox; the successful run used an isolated writable TMPDIR. See
[selective Orbic roadmap](ORBIC-ROADMAP.md). These are host and synthetic
tests; active-SIM M7350 v8 validation, missing-SD storage calibration,
Telnet closure, and a hardware soak are not established.


ARMv7 development firmware cross-build (2026-12-27):
`cargo build-daemon-firmware-devel --locked --offline` passed (5m 11s).
Target `armv7-unknown-linux-musleabihf`: static ELF32, EABI5 hard-float,
unstripped, 17,394,856 bytes; SHA-256
`d5fc0c38adde85f98a758aeb346e6a504e767edf07b9118d0fb355fa13ccfa29`.
This is a compilation gate, not verification of production TLS, a newly
packaged Intel Mac installer, or actual M7350 deployment.

## Phase 2 — no-SD M7350, targeted profiles, NAS state and connected RRC

Date: 2026-12-27. Host software validation with Rust 1.98.0 and a writable
TMPDIR, no live modem. `cargo test -p rayhunter -p rayhunter-check -p
rayhunter-daemon --locked --offline`: library 253 tests, supplemental integration
1, checker 10, daemon library 102, daemon binary 103 (overlap), HTTP smoke 2.
`cargo test -p installer --features tplink-only --lib --locked --offline`:
5 passed, including no-SD free-space parser/guard and startup-script tests.
This exercises installer logic on Linux; no native Mac binary or device test.
`npm run check -w daemon/web`: 0 errors/warnings; `npm run test -w daemon/web`:
8 passed; frontend build passed. Additional regressions cover typed/opaque
forensic log parsing, both orders of readable OTA reject correlation,
ciphertext and truncated rejection, the donor benign #8 record, permanent-ID
attach association, authentication retry/resync/recovery, PCCH baseline/reset,
connected RRC reports and confirmed mapping, internal-storage guard and
fail-closed policy. See [ORBIC-ROADMAP.md](ORBIC-ROADMAP.md).
The new no-SD capacity policy and detector accuracy are not established on any
physical router. Native connected ML1 and encrypted NAS matching are not
implemented; the RRC and readable header paths are prototypes until capture validation.

Final ARMv7 development build: `cargo build-daemon-firmware-devel --locked --offline`
passed in 46.74s. Static ELF32 ARM EABI5 hard-float, unstripped 17,496,884 bytes,
SHA-256 `69edc9d47ebff5ffd33a61d93f9bfe4be522612f741f6feca5e4ba6971721c4b`.
This is not an Intel Mac installer package or physical device verification.
