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
