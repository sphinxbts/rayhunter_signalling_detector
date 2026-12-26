#!/usr/bin/env bash
# Compile an Intel Mac installer using a previously built ARMv7 M7350 daemon.
# Invoke from a macOS Intel terminal with Xcode Command Line Tools and Rust.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != x86_64 ]]; then
  echo "This script must run on Intel macOS." >&2; exit 2
fi
if [[ $# -lt 1 || $# -gt 2 || ! -f "$1" ]]; then
  echo "Usage: $0 /absolute/path/to/rayhunter-daemon [output-directory]" >&2; exit 2
fi
payload="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
file "$payload" | grep -Eq 'ELF 32-bit.*ARM.*statically linked'
out="${2:-$root/target/m7350-package}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
target="${CARGO_TARGET_DIR:-$root/target}"
mkdir -p "$target"
export CARGO_TARGET_DIR="$(cd "$target" && pwd)"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
export LIBUSB_STATIC=1
version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' daemon/Cargo.toml | head -1)"
name="rayhunter-signalling-detector-v${version}-m7350-macos-intel-devel"
stage="$(mktemp -d "$out/.stage.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
bundle="$stage/$name"
mkdir -p "$bundle/rayhunter-daemon"
install -m755 "$payload" "$bundle/rayhunter-daemon/rayhunter-daemon"
rustup target add x86_64-apple-darwin
# Force the libusb crate to use its bundled source instead of Homebrew dylibs.
env 'LIBUSB_1.0_NO_PKG_CONFIG=1' FILE_RAYHUNTER_DAEMON="$bundle/rayhunter-daemon/rayhunter-daemon" \
  cargo build --locked -p installer --bin installer --features tplink-only \
  --target x86_64-apple-darwin --profile firmware-devel
install -m755 "$CARGO_TARGET_DIR/x86_64-apple-darwin/firmware-devel/installer" "$bundle/installer"
strip -S "$bundle/installer"
codesign --force --sign - "$bundle/installer"
file "$bundle/installer" | grep -Eq 'Mach-O 64-bit executable x86_64'
codesign --verify --strict "$bundle/installer"
# Fail if the binary would need a Homebrew library on the user's Mac.
otool -L "$bundle/installer"
if otool -L "$bundle/installer" | tail -n +2 | awk '{print $1}' | grep -Ev '^(/usr/lib/|/System/Library/)'; then
  echo "Non-system dynamic library detected." >&2; exit 1
fi
cp -r dist/scripts "$bundle/"
cp LICENSE "$bundle/"
cp docs/m7350-install-build.md "$bundle/README.md"
python3 - "$bundle" <<'PY'
import pathlib, sys
base = pathlib.Path(sys.argv[1])
assert (base/'rayhunter-daemon/rayhunter-daemon').read_bytes() in (base/'installer').read_bytes(), 'ARM payload mismatch'
PY
(
  cd "$bundle"
  ./installer --version
  ./installer tplink --help
  if ./installer orbic </dev/null; then exit 1; fi
  if ./installer tplink </dev/null; then exit 1; fi
  shasum -a 256 installer rayhunter-daemon/rayhunter-daemon > SHA256SUMS
  shasum -a 256 -c SHA256SUMS
)
(
  cd "$stage"
  zip -qr "$out/$name.zip" "$name"
)
unzip -tq "$out/$name.zip"
(cd "$out"; shasum -a 256 "$name.zip" > "$name.zip.sha256")
printf '%s\n' "$out/$name.zip"
