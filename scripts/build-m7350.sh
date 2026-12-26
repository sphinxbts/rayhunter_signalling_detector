#!/usr/bin/env bash
# Build a TP-Link-only original-style release ZIP, without touching a router.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
profile="${M7350_PROFILE:-firmware-devel}"
host="${M7350_HOST:-x86_64-unknown-linux-musl}"
case "$profile" in
  firmware|firmware-devel) ;;
  *) echo "Invalid M7350_PROFILE: $profile" >&2; exit 2 ;;
esac
case "$host" in
  x86_64-unknown-linux-musl|x86_64-unknown-linux-gnu) ;;
  *) echo "Unsupported host target: $host" >&2; exit 2 ;;
esac
target="${CARGO_TARGET_DIR:-$root/target}"
mkdir -p "$target"
target="$(cd "$target" && pwd)"
export CARGO_TARGET_DIR="$target"
version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' daemon/Cargo.toml | head -1)"
out="${M7350_OUT:-$root/target/m7350-package}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
name="rayhunter-signalling-detector-v${version}-m7350-${host}-${profile}"
stage="$(mktemp -d "$out/.stage.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
bundle="$stage/$name"
mkdir -p "$bundle/rayhunter-daemon"
npm ci --no-audit --no-fund
npm run build -w daemon/web
case "$profile" in
  firmware) cargo build-daemon-firmware --locked ;;
  firmware-devel) cargo build-daemon-firmware-devel --locked ;;
esac
sysroot="$(rustc --print sysroot)"
rusthost="$(rustc -vV | sed -n 's/^host: //p')"
objcopy="$sysroot/lib/rustlib/$rusthost/bin/rust-objcopy"
LD_LIBRARY_PATH="$sysroot/lib:${LD_LIBRARY_PATH:-}" "$objcopy" --strip-all \
  "$target/armv7-unknown-linux-musleabihf/$profile/rayhunter-daemon" \
  "$bundle/rayhunter-daemon/rayhunter-daemon"
chmod 755 "$bundle/rayhunter-daemon/rayhunter-daemon"
FILE_RAYHUNTER_DAEMON="$bundle/rayhunter-daemon/rayhunter-daemon" \
  cargo build --locked -p installer --bin installer --features tplink-only \
  --target "$host" --profile firmware-devel
LD_LIBRARY_PATH="$sysroot/lib:${LD_LIBRARY_PATH:-}" "$objcopy" --strip-all \
  "$target/$host/firmware-devel/installer" "$bundle/installer"
chmod 755 "$bundle/installer"
cp -r dist/scripts "$bundle/"
cp LICENSE "$bundle/"
cp docs/m7350-install-build.md "$bundle/README.md"
# Verify the actual staged ARM payload is embedded byte-for-byte.
python3 - "$bundle" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
payload = (root / "rayhunter-daemon/rayhunter-daemon").read_bytes()
assert payload in (root / "installer").read_bytes(), "installer payload mismatch"
PY
(
  cd "$bundle"
  ./installer --version
  ./installer tplink --help >/dev/null
  sha256sum installer rayhunter-daemon/rayhunter-daemon > SHA256SUMS
)
(
  cd "$stage"
  zip -qr "$out/$name.zip" "$name"
)
unzip -tq "$out/$name.zip"
(cd "$out"; sha256sum "$name.zip" > "$name.zip.sha256")
printf '%s\n' "$out/$name.zip"
