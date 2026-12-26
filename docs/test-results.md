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
