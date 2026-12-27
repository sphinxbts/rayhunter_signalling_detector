# M7350 installation package (experimental)

This is a TP-Link-only CLI package from the combined Rayhunter fork (EFF
v0.13.0 base). It contains the ARMv7 hard-float musl executable with the
embedded web UI and the host installer, rather than a router firmware image.
Do not upload the daemon to the TP-Link firmware-upgrade page.

## Install using the original CLI route

1. Check the router's exact hardware revision and firmware. M7350 v10 is not
   supported by the inherited installer. The target for this fork is v8; this
   package has not been exercised on physical hardware.
2. Back up recordings, configuration and a known-good recovery package. Use
   only your own router on an isolated local connection with other clients
   disconnected; do not expose installer access over WAN.
3. Insert a FAT32 SD card, connect the installation computer to the hotspot
   via USB tethering or Wi-Fi, and extract the platform-matching ZIP.
4. Open a terminal inside the extracted directory and run
   `chmod +x installer` followed by `./installer tplink`. Do not use
   `--reset-config` unless intentionally replacing existing settings.
   For the M7350 v8 with no microSD card, use the explicit original option:
   `./installer tplink --skip-sdcard`. The installer chooses
   `/cache/rayhunter-data` for the data directory. This is limited internal
   flash, not a card; verify free space and set conservative recording/rotation
   caps before long recordings. Do not reset an existing working configuration
   just to change installers. If an earlier attempt opened Telnet, clean up
   the root trigger and verify TCP/23 is closed before reconnecting clients.
5. If prompted for the stock browser-assisted setup, follow the installer's
   local instructions. On v4+ the original setup creates a legacy root
   port trigger; the installer requires explicit consent.
6. Before reboot, use the normal TP-Link admin interface's Port Triggers page
   to delete every **rayhunter-root** rule and retain **rayhunter-daemon**.
   Confirm the changes were saved before typing the requested confirmation.
   If the install fails, the terminal is closed, or a confirmation cannot
   be completed, cleanup remains your responsibility. Reboot manually if the
   setup shell was closed. Do not reconnect other clients until checked.
7. After reboot, confirm that the regular admin page and Rayhunter
   (http://192.168.0.1:8080 by default) are reachable locally, that TCP/23 is
   closed, and that management is not reachable from cellular WAN. Verify
   recording and independent daemon startup, including another reboot.

The inherited paths are `/data/rayhunter/rayhunter-daemon`,
`/data/rayhunter/config.toml`, and `/etc/init.d/rayhunter_daemon`.
The installer preserves the default storage-path discovery and existing
configuration. The recovery utilities also can enable temporary root access;
repeat the cleanup and verification whenever using them.

## Security status

The donor [v8 evaluation](https://github.com/sphinxbts/rayhunter_LPP/blob/main/doc/eval/tplink-m7350-findings.md)
reports persistent unauthenticated root Telnet through a vendor port trigger.
Removing the rule creation unconditionally breaks a fresh v4+ install.
This package restores the upstream browser-assisted setup under explicit
interactive consent, requires user-confirmed deletion before its normal
reboot on non-v3 devices, and bounds the browser setup wait. It does not
claim to delete the encrypted vendor configuration automatically. The
port-trigger deletion, recovery, daemon restart, TCP/23 closure and WAN
exposure need hardware verification. Failure or interruption can leave
root access open. The Rayhunter management UI supports optional HTTP Basic authentication; enable it in the local configuration file, and verify the access boundary on-device. Basic Auth over plain HTTP is not encryption. Do not treat this as a field-ready release.

## Build

Use the pinned Rust toolchain and Node/npm. The local package uses the
`firmware-devel` profile (RustCrypto instead of the upstream standard
post-quantum TLS profile). The actual device binary remains statically linked.
Upstream's production profile requires an ARM musl cross-C compiler.
The package builder does not create or embed placeholder payloads for
other hardware; its CLI rejects other device commands.

On Linux x86-64:

```sh
rustup target add armv7-unknown-linux-musleabihf x86_64-unknown-linux-musl
rustup component add llvm-tools
scripts/build-m7350.sh
```

The source build script defaults to the development firmware profile and a
static Linux x64 host installer. Set `M7350_PROFILE=firmware` to request the
production profile in an environment that has the documented cross-compiler.
Set `M7350_HOST=x86_64-unknown-linux-gnu` to use a glibc host build.
Both are host-side installers containing the same ARM target executable.
This is a build instruction, not evidence of hardware compatibility.

Hardware-dependent tests (A3/A4, G2/G3) and the known-good rollback build
remain open.
