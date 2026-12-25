# Packaging BesideDesk (M5)

PLAN §8 M5: installable packages for Windows, Linux and macOS, made by scripts that can be re-run.
We have no signing certificates yet. Every script builds unsigned packages (macOS: ad-hoc sealed, so a
downloaded copy opens via System Settings > Open Anyway instead of "damaged") and has one marked
place where signing plugs in (an environment variable; unset means unsigned).

| Platform | Script (run from any folder) | Output (under `target/packaging/`) | Checked on the build PC |
|:--|:--|:--|:--|
| Linux `.deb` | `packaging/linux/build.sh deb` | `besidedesk_<ver>_<arch>.deb` | yes: built, `dpkg-deb --info/--contents`, `dpkg -x` into a temp root |
| Linux `.rpm` | `packaging/linux/build.sh rpm` | `rpm/RPMS/<arch>/besidedesk-<ver>-1.<arch>.rpm` | no: `rpmbuild` is not installed |
| Windows `.msi` | `packaging\windows\build-msi.ps1` | `BesideDesk-<ver>-x64.msi` | no: needs Windows |
| macOS `.app` | `packaging/macos/build-app.sh` | `BesideDesk.app` | no: needs a Mac |

All scripts take the version from `[workspace.package] version` in `Cargo.toml`.

## Before the first public release (gates)

- **Video codec: VP9 by default (PLAN §12 #15).** The default packages contain only VP9
  (libvpx 1.17.0, compiled from source by `crates/rc-vpx-sys`; BSD-3-Clause plus Google's
  royalty-free patent grant, both in the notices). They contain no H.264 code.
- **`--h264` / `-H264` builds are for private use only. Do not publish them.** The switch adds
  H.264 (OpenH264 compiled from source, and on Windows the Media Foundation hardware encoder) as
  the preferred codec, with VP9 still there for peers without it. Background:
  - OpenH264's code is BSD-2-Clause, but Cisco's H.264 patent license (via MPEG LA / Via LA)
    covers only the binaries **Cisco** builds and hosts. A binary we compile ourselves gets no
    patent cover from Cisco. H.264 is patent-pooled; distributing an H.264 encoder or decoder
    needs a pool license or Cisco's binary.
  - Ways to bring H.264 back into public builds later: download Cisco's prebuilt `openh264`
    library at install or first run (the only way the Cisco cover applies), or use the OS codec
    (Media Foundation on Windows, VideoToolbox on macOS, VA-API on Linux), where the OS vendor
    holds the license.
  - Both ends negotiate the codec (PLAN §4.2 ClientHello.codecs): an `h264` build talking to a
    default build uses VP9.
- **Third-party notices must be in every distributed package** (see Licenses below). The
  `--no-notices` / `-NoNotices` test switch writes a "NOT FOR DISTRIBUTION" file in their place.
- Code signing: Authenticode (Windows), Developer ID + notarization (macOS). Linux packages are
  normally signed by the repository that serves them (apt/dnf repo key), not one by one.
- External security review (PLAN §8 M5).

## Icons

`packaging/icons/` is generated from the same mark as the title-bar icon
(`rc_ui::app_icon_rgba`, the accent tile with the white monitor) and committed. After changing the
mark, regenerate and commit:

    cargo run -p rc-ui --example app_icons -- packaging/icons

It writes `besidedesk-{16,24,32,48,64,128,256,512}.png` (Linux hicolor theme),
`besidedesk.ico` (Windows; PNG entries 16–256, Windows Vista and later) and `besidedesk.icns`
(macOS; PNG entries 16–1024 including @2x, macOS 10.7 and later). It needs no `iconutil` or
ImageMagick, and it checks its own output (PNG round trip, ICO directory, ICNS entry walk).

## Licenses

- BesideDesk: AGPL-3.0-only (`LICENSE`). Every package carries the full text (`.deb`:
  `/usr/share/doc/besidedesk/copyright`; `.rpm`: `/usr/share/doc/besidedesk/LICENSE`; MSI:
  `LICENSE.txt` beside the exe; macOS: `Contents/Resources/LICENSE.txt`).
- AGPL-3.0 §13 asks anyone who runs a **modified** version for users over a network to offer those
  users the source. For our own releases: publish the source of each released version (tag) and
  link it from the release notes.
- Third-party crates: `packaging/licenses/notices.sh <out.html>` runs
  [`cargo-about`](https://github.com/EmbarkStudios/cargo-about) with `packaging/licenses/about.toml`
  (the accepted licenses = the `allow` list in `deny.toml`; keep them in step) and the template
  `about.hbs`. Install it once with `cargo install cargo-about --locked`. The Linux and macOS
  scripts call `notices.sh`; the Windows script runs the same `cargo about generate` command.
  It was not run on the build PC (cargo-about is not installed there).
- Pretendard font (embedded in the binary): SIL OFL 1.1, `crates/rc-ui/assets/fonts/Pretendard-LICENSE.txt`,
  shipped next to the notices.
- libvpx (BSD-3-Clause + PATENTS, the WebM additional IP rights grant): vendored in
  `crates/rc-vpx-sys/libvpx` (regenerate with its `vendor.sh`). cargo-about skips our own crates,
  so `about.hbs` carries the libvpx LICENSE and PATENTS text itself; update it with the version.
- OpenH264 (BSD-2-Clause) appears in the cargo-about output through `openh264-sys2`, only in
  `--h264` builds (the scripts pass the feature to cargo-about too). Its patent question is the
  gate above, not a copyright notice.

## Linux

    packaging/linux/build.sh deb [--no-wayland] [--h264] [--test-feed] [--no-notices]
    packaging/linux/build.sh rpm [--no-wayland] [--h264] [--test-feed] [--no-notices]

`--h264`: private-use build with H.264 (see the gates above).

Needs `cargo`, `strip`, `dpkg-deb` and `dpkg-shlibdeps` (package `dpkg-dev`) for `.deb`,
`rpmbuild` for `.rpm`, and `cargo-about` unless `--no-notices`. No `fakeroot`: `dpkg-deb
--root-owner-group` makes the files root-owned.

What the package installs:

| Path | What |
|:--|:--|
| `/usr/bin/besidedesk` | the binary, stripped |
| `/usr/share/applications/besidedesk.desktop` | menu entry: `besidedesk gui`, `StartupWMClass=besidedesk` (eframe's app id, so Wayland docks match the window) |
| `/usr/share/icons/hicolor/<N>x<N>/apps/besidedesk.png` | icons, 16–512 |
| `/usr/share/doc/besidedesk/` | `copyright` (deb) or `LICENSE` (rpm), `THIRD-PARTY-NOTICES.html`, `Pretendard-LICENSE.txt` |

Dependencies:

- Linked libraries (glibc, libgcc, libstdc++, libpipewire; not libpipewire with `--no-wayland`) are found by
  `dpkg-shlibdeps` / rpm's automatic requires.
- Libraries the binary opens at run time (`dlopen`: winit, wgpu, xkbcommon) are listed by hand in
  `build.sh`: EGL, X11, X11-xcb, xcb, Xcursor, Xi, xkbcommon, xkbcommon-x11, wayland-client,
  wayland-egl. The rpm lists them by soname (`libEGL.so.1()(64bit)` …), so it works on Fedora and
  openSUSE alike. Re-check with `strings target/release/besidedesk | grep -oE 'lib[A-Za-z0-9_+-]+\.so(\.[0-9]+)*' | sort -u`
  after a GUI-stack upgrade.
- Recommends: `libvulkan1` (wgpu prefers Vulkan; EGL/GL is the fallback). Unless `--no-wayland`:
  `xdg-desktop-portal`, `pipewire` (screen capture on Wayland).
- Suggests: `tailscale`.
- The default build has the Wayland host too (portal + PipeWire; Ubuntu and Fedora start Wayland
  sessions by default). It needs `libpipewire-0.3-dev libspa-0.2-dev libclang-dev` (Fedora:
  `pipewire-devel clang-devel`) to build; `build.sh` stops early without them. `--no-wayland`
  builds the X11 host only (the viewer runs on X11 and Wayland either way).
- `--test-feed`: test packages only; `BESIDEDESK_UPDATE_URL` then replaces the update feed.

Nothing runs at install or removal (no maintainer scripts): autostart is per user
(`~/.config/autostart/besidedesk.desktop`, made by the app) and settings live in each user's
`~/.config/besidedesk` and `~/.local/share/besidedesk`. Removing the package leaves those, and an
autostart entry left behind then points to a missing `/usr/bin/besidedesk` (harmless; the app's
"Start at login" switch or `besidedesk autostart off` removes it while still installed).

Check a package without installing it:

    dpkg-deb --info target/packaging/besidedesk_*_amd64.deb
    dpkg-deb --contents target/packaging/besidedesk_*_amd64.deb
    dpkg -x target/packaging/besidedesk_*_amd64.deb /tmp/bd-root && /tmp/bd-root/usr/bin/besidedesk
    lintian target/packaging/besidedesk_*_amd64.deb   # if installed

Not done (add when a repository exists): AppStream metainfo (needs a stable component id and
screenshots), apt/dnf repository signing, a source package.

## Windows (MSI)

    powershell -ExecutionPolicy Bypass -File packaging\windows\build-msi.ps1 [-NoNotices] [-H264]

`-H264`: private-use build with H.264 (OpenH264 + the Media Foundation hardware encoder, see the
gates above); it also wants NASM on `PATH` for OpenH264's fast code (docs/build.md). The script
looks for the exe in `target\release`, so do not set `CARGO_TARGET_DIR` for it.

Needs: Rust with the MSVC toolchain, the .NET SDK 6 or later
(for the WiX tool), `cargo-about` (unless `-NoNotices`), and for signing the Windows SDK's
`signtool.exe`. The script installs WiX **v4.0.6** as a dotnet tool under `target\packaging\wix-tool`
(nothing machine-wide) and adds the `WixToolset.Util.wixext` extension there. WiX v4 is MS-RL.
Before moving to a newer WiX major version, read its EULA (later versions added an "Open Source
Maintenance Fee" agreement) and check the `.wxs` still builds.

Install layout (`packaging/windows/besidedesk.wxs`):

- **Per machine**, `C:\Program Files\BesideDesk\besidedesk.exe` (+ `LICENSE.txt`,
  `THIRD-PARTY-NOTICES.html`, `Pretendard-LICENSE.txt`, `VirtualDisplayDriver-LICENSE.txt`, and
  the virtual display driver package in `vdd\`: `MttVDD.inf`, `mttvdd.cat`, `MttVDD.dll`,
  `vdd_settings.xml`). Why per machine: PLAN §12 #12 keeps
  executables that run as SYSTEM in a folder users cannot write, and `besidedesk service install`
  copies the exe to `C:\Program Files\BesideDesk\besidedesk-service.exe`, the same folder. A
  per-user install (`%LOCALAPPDATA%\Programs`) would let any program running as that user replace
  the exe that an administrator later copies into the service.
- Start menu shortcut "BesideDesk" → `besidedesk.exe gui` (advertised, so it needs no registry key
  path; launching it lets Windows Installer repair missing files).
- "Apps & features" entry with the app icon; uninstall from there or `msiexec /x`.
- `MajorUpgrade`: installing a newer MSI replaces the older one; installing an older one over a
  newer one stops with an error. The `UpgradeCode` GUID in the `.wxs` must never change.
- No UI pages (no license click-through; AGPL needs none): msiexec shows its progress dialog and
  the UAC prompt.
- Autostart is not the installer's job: the app's "Start at login" writes a per-user
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value pointing to the installed exe.
  A per-machine uninstall cannot reach each user's registry or profile: that `Run` value (turn
  "Start at login" off first, or it fails harmlessly at the next login) and
  `%APPDATA%\BesideDesk` (settings, keys, audit log) stay.

### The virtual display driver (B9-AUTO)

The installer installs everything BesideDesk needs (owner decision 2026-11-17, PLAN §12 #14),
including the virtual display for PCs without a monitor (docs/headless.md):

- **Build**: `build-msi.ps1` step 3 downloads
  `VDD.Control.25.7.23.zip` from the VirtualDrivers/Virtual-Display-Driver release (cached in
  `target\packaging`), refuses it unless its SHA-256 is
  `a701f2272e9fcf382849b24f913c6dd07597b3b1116525f2e90182f019609154` (the winget manifest's), takes
  only `SignedDrivers\x86\VDD\{MttVDD.inf, mttvdd.cat, MttVDD.dll, vdd_settings.xml}` (the folder
  is named x86; the INF is `NTamd64`), and refuses unless `Get-AuthenticodeSignature mttvdd.cat` is
  `Valid` with signer `CN=SignPath Foundation, O=SignPath Foundation, L=Lewes, S=Delaware, C=US`.
  New driver release = change `$VddVersion` and `$VddSha256` together (and re-check the signer).
- **Install, upgrade and repair** run `besidedesk display-driver install` (SYSTEM, deferred, after
  `InstallFiles`). It reads the catalog's signer certificate, checks its subject again, adds exactly
  that certificate to `LocalMachine\TrustedPublisher` if it is not there yet (a non-interactive
  install cannot answer "Would you like to install this device software?" and fails with
  `0xE0000242`), creates one `Root\MttVDD` device and installs the driver devcon-style, then
  removes the certificate again (if it added it), also on failure. An existing device only gets
  the driver updated. `vdd_settings.xml` goes to `C:\VirtualDisplayDriver\` only if missing: a missing folder is
  created with its own DACL (SYSTEM/Administrators full, Users/LOCAL SERVICE read); an existing one
  that is a link or junction, or not owned by SYSTEM/Administrators, is left alone (logged), and
  the file is created CREATE_NEW (standard users can create folders in `C:\`).
  **Not fail closed**: `Return="ignore"`, BesideDesk works without it; the reason is in the MSI log
  (`msiexec /i … /l*v log.txt`) and the service's `service.log`.
- **Uninstall** (not an upgrade) runs `besidedesk display-driver uninstall` before the files go:
  it removes the `Root\MttVDD` devices and the driver-store packages whose original name is
  `mttvdd.inf` by `MikeTheTech`. `C:\VirtualDisplayDriver\` stays.
- The device is on only while no real monitor is connected (the service decides, see below).

### The sign-in-screen service and the installer

B9-AUTO: a fresh install runs `besidedesk service install --no-setup` (SYSTEM, deferred, after the
driver; **fail closed** like refresh). The service is registered and started (it switches the
virtual display on and off), but it opens **no port and no firewall rule** until an administrator
runs `besidedesk service setup` (administrator terminal, or Settings → Security → Set up again…):
that asks which remembered devices may reach the sign-in screen, sets the service's password, and
only then adds the firewall rule and lets the service listen (PLAN §12 #12). The installer's part:

- **Uninstall** runs `besidedesk service uninstall` first, if the service is registered
  (`HKLM\SYSTEM\CurrentControlSet\Services\BesideDesk` exists). That stops and deletes the service,
  turns its unattended access off, restores `SoftwareSASGeneration`, removes the firewall rule and
  `besidedesk-service.exe`. It runs as SYSTEM, deferred, before the MSI removes its files, through
  WiX's `WixQuietExec64` and `cmd /c "… <NUL"` so it can never wait for the "press Enter" prompt.
  **Fail closed**: if it fails, the uninstall rolls back and nothing is removed. Then remove the
  service by hand (`besidedesk service uninstall` in an administrator terminal) and uninstall again.
  The service's profile (audit log, `…\systemprofile\AppData\Roaming\BesideDesk\service`) stays,
  as `service uninstall` intends.
- **Install, upgrade and repair** run `besidedesk service refresh` (as SYSTEM, deferred, after
  `InstallFiles`) when the service is registered. The service's exe is a copy made at
  `service install` time; refresh stops the service, replaces `besidedesk-service.exe` with the
  newly installed `besidedesk.exe` (copied to a temporary name, then renamed over it) and starts
  it again (a stopped service stays stopped). It asks nothing: the service's devices, settings and
  password stay. **Fail closed**:
  if it fails, the install rolls back. The same command works by hand in an administrator terminal.
- **Only the installed copy** runs `service install|setup|uninstall|refresh` (F-WIN): the exe must
  be in the shell's Program Files folder + `BesideDesk` (compared as resolved paths), which only
  administrators can write. A portable copy (e.g. in Downloads) refuses, and its Settings row shows
  no buttons, only why: anyone who can write that folder could swap the exe before the UAC prompt
  is answered (and it would become the SYSTEM service) or plant DLLs or tools beside it. The MSI's
  folder Id `InstallDir` is a private property, so `msiexec … INSTALLDIR=…` cannot move it.
  System tools (`netsh`) run by their full System32 path; Program Files, the Windows folder and
  `C:\Users` come from `SHGetKnownFolderPath`, never from environment variables.
- **Set up from Settings** passes the clicking user's `%APPDATA%` (`--user-appdata`): the
  administrator who answers UAC may be another account, whose own profile would otherwise be read
  (and an empty list would have removed every service device). The elevated side accepts only
  `C:\Users\<name>\AppData\Roaming`, refuses links and junctions on the way to what it reads, and
  shows the folder, the devices it copies, the service devices it will forget and the settings it
  copies (name, language, relay, ID server, Tailscale only) before its y/N question.

### Signing (Authenticode)

Set `BESIDEDESK_SIGN_THUMBPRINT` to the SHA-1 thumbprint of a code-signing certificate in the
`CurrentUser\My` or `LocalMachine\My` store (EV / hardware-token certificates appear there too).
The script then signs `besidedesk.exe` **before** packaging it (the service install copies that
signed file), then the MSI, each with SHA-256 and an RFC 3161 timestamp
(`BESIDEDESK_TIMESTAMP_URL`, default `http://timestamp.digicert.com`), and verifies both with
`signtool verify /pa`. Unset: both stay unsigned and the script says so. For a cloud signing
service (e.g. Azure Trusted Signing, SignPath), replace the `signtool sign` line in `Sign-File`
with that service's call; the order (exe first, then MSI) stays.

## macOS (.app)

    packaging/macos/build-app.sh [--universal] [--h264] [--no-notices]

`--h264`: private-use build with H.264 (see the gates above).

The app is host and viewer on macOS: ScreenCaptureKit captures the screen, CGEvent injects input.
To be shared, macOS must allow BesideDesk under System Settings > Privacy & Security > Screen
Recording (macOS 15+: "Screen & System Audio Recording") and > Accessibility. Home and
`besidedesk host` say which one is missing; macOS shows its own prompt once, when a viewer first
connects. Screen Recording takes effect only after BesideDesk is reopened. Started from a terminal
(`besidedesk host`), macOS asks for the terminal app instead of BesideDesk.

Bundle `BesideDesk.app`:

- `Contents/MacOS/besidedesk` (the binary, also `CFBundleExecutable`; `--universal` = arm64 +
  x86_64 via `lipo`, needs both Rust targets). Finder starts it with no arguments, which opens
  the GUI.
- `Info.plist` (`packaging/macos/Info.plist`): bundle id from `BESIDEDESK_BUNDLE_ID`, default
  `io.github.grotyx.besidedesk`. It must never change after the first release: macOS keys the
  Screen Recording and Accessibility permissions to it. Minimum macOS 12.3: ScreenCaptureKit (the
host's capture) starts there; macOS 11 would open the viewer but fail to share. `NSLocalNetworkUsageDescription`
  + `NSBonjourServices` (`_rc._udp`) for macOS 15's local network privacy (LAN connections and
  discovery). Screen Recording and Accessibility have no Info.plist purpose-string key; macOS
  shows its own prompt.
- `Contents/Resources/besidedesk.icns` (from `packaging/icons`, no `iconutil` needed), licenses.

### Signing and notarization

1. Sign: `BESIDEDESK_CODESIGN_ID="Developer ID Application: NAME (TEAMID)" packaging/macos/build-app.sh`
   signs the binary, then the bundle, with the hardened runtime and a secure timestamp, and runs
   `codesign --verify --strict`. No entitlements are needed today (no JIT, no sandbox).
2. Package for notarization:
   `ditto -c -k --keepParent target/packaging/BesideDesk.app target/packaging/BesideDesk.zip`
   (or build a `.dmg` with `hdiutil create -volname BesideDesk -srcfolder target/packaging/BesideDesk.app -ov -format UDZO BesideDesk.dmg`
   and sign the dmg with `codesign -s "$BESIDEDESK_CODESIGN_ID" --timestamp BesideDesk.dmg`).
3. Notarize (store the credentials once with
   `xcrun notarytool store-credentials besidedesk --apple-id … --team-id … --password <app-specific password>`):
   `xcrun notarytool submit target/packaging/BesideDesk.zip --keychain-profile besidedesk --wait`
4. Staple: `xcrun stapler staple target/packaging/BesideDesk.app` (or the dmg), then re-zip the
   stapled app for distribution. Check: `spctl -a -vvv -t exec target/packaging/BesideDesk.app`.

## Publishing an update

B12-UPDATE (PLAN §12 #17). The app reads `<feed>/stable/latest.signed` (a raw 64-byte Ed25519
signature, then the exact JSON bytes it signs: one object, so a client never sees a new signature
beside an old body). Apps from 0.1.12 read only that; `latest.json` plus `latest.json.sig` stay
for apps before 0.1.12 (falling back to them would let a mirror replay an old manifest). The public feed is the R2 bucket `besidedesk-updates`. The app checks
the signature against the key it pins (`apps/rc/src/update.rs` `PUBLIC_KEY`) before parsing,
refuses a manifest past its signed `expires` (Unix seconds) or without one, takes only a higher `x.y.z` than its own, and only files over https from the
feed's host, at most 300 MB, whose size and SHA-256 match.

```json
{"version":"0.1.2","published":"2026-11-18","issued":1795000000,"expires":1797592000,"notes":"…",
 "files":{"windows-x86_64":{"url":"https://…/0.1.2/BesideDesk-0.1.2-x64.msi","sha256":"…","size":123},
          "linux-x86_64-deb":{…},"linux-x86_64-rpm":{…},"macos-aarch64":{…},"macos-x86_64":{…}}}
```

The manifest expires `BESIDEDESK_UPDATE_DAYS` (default 30) days after it is signed: run the
script again before then, with the same version if there is no new one, or every app's check
fails ("expired") until the next publish. Nothing else breaks; installed copies keep working.

Two feeds. A build made with `BESIDEDESK_PRIVATE_FEED` set (an https URL ending in `/stable/`,
e.g. a directory served inside a tailnet with `tailscale serve --bg --set-path /besidedesk <dir>`)
reads only that feed: use it for your own computers, with or without the `h264` feature, and
publish with `publish-update.sh --dir <dir>` (`BESIDEDESK_UPDATE_BASE` = the URL serving `<dir>`).
Leave it unset for packages you give to others: they read the public R2 feed above, and a private
build would carry your feed's address. `h264` builds are patent-pooled (PLAN §12 #15): without a
private feed they do not update, their `besidedesk --version` ends in `(h264)`, and
`publish-update.sh` refuses such a binary without `--dir`. For public publication and its dry run,
the script also checks the update channel marker in each packaged executable. Rebuild public
packages with the current packaging sources and leave `BESIDEDESK_PRIVATE_FEED` unset. Run the check
with `dpkg-deb` and `tar` for .deb, `msiextract` for MSI, `rpm2cpio` and `cpio` for RPM, and
either `hdiutil` on macOS or a recent `7zz` with APFS and HFS+ support for DMG. `besidedesk update channel` prints the executable's marker.

To release `x.y.z`:

1. Set `version` in the root `Cargo.toml` and build the packages (MSI, .deb, .rpm, .dmg) as above.
2. `cargo build --release -p rc` on the release PC; the script uses that binary to verify.
3. `packaging/publish-update.sh x.y.z --msi … --deb … --rpm … --dmg … [--dmg-x64 …] --notes "…" --dry-run`
   (`--dmg` = Apple silicon, `--dmg-x64` = Intel, `--dmg-universal` = one file for both). This writes
   `target/packaging/update-x.y.z/latest.json`, signs it with `~/.config/besidedesk-release/update-key.pem`
   (or `$BESIDEDESK_UPDATE_KEY`) via `openssl pkeyutl -sign -rawin`, and runs
   `besidedesk update verify … --feed <base>/stable/` on the result. Check the printed manifest
   and upload commands.
4. Run the same command without `--dry-run`. It uploads with `npx wrangler@4 r2 object put … --remote`
   (needs `wrangler login` or `CLOUDFLARE_API_TOKEN`): first the files under `x.y.z/`, then
   `stable/latest.signed`, then `stable/latest.json` and `stable/latest.json.sig` (for older apps).
   The feed files go up with `Cache-Control: no-cache`. An older app that reads between the last
   two uploads sees a mismatched signature, ignores it and checks again in the next round.
5. `besidedesk update check` on any machine shows the new version.

In Settings → General, **Check now** refreshes the signed feed. **Update now** requests an
installation on Windows MSI and Linux .deb, or opens the download link on macOS, RPM and
portable builds. Automatic updates are on by default on MSI and .deb. Turning them off
still allows checks and manual updates. Both update paths defer installation while a remote
session or viewer window is open. For a manual update, close viewer windows or wait for the
session to end, then press **Update now** again.

- Windows: the BesideDesk service (SYSTEM) downloads into its own profile folder
  (`…\systemprofile\AppData\Roaming\BesideDesk\service\data\updates`, SYSTEM and administrators
  only). The automatic update preference is machine-wide and stored in the protected install
  folder. Settings uses UAC to change it and to send a manual request over the existing
  administrator pipe. The `Global\BesideDeskBusy` event signals activity. The service notes the
  sessions where `besidedesk.exe` runs, closes those processes, and starts
  `msiexec /i … /qn /norestart /l*v …`. The upgraded service opens `besidedesk gui --autostart`
  again in those sessions (`relaunch.txt`, then deleted).
- Linux .deb: `besidedesk-update.timer` (2 min after boot, then every 6 h ± 15 min) starts
  `besidedesk-update.service`. Settings uses systemd's standard polkit authorization to
  mask or unmask the timer and to start `besidedesk-update-now.service` for a manual update.
  The timer mask is machine-wide and is preserved across package upgrades. Postinst enables an
  unmasked timer, prerm disables it on remove, and purge deletes the cache and
  `/var/lib/besidedesk`. Both services download into `/var/cache/besidedesk` (0700 root) and
  run `apt-get install`. Hosts and viewers signal activity with a shared lock on
  `/var/lib/besidedesk/busy`. Running windows keep the old binary and restart when their
  sessions and viewer windows close.

Test feed: `BESIDEDESK_UPDATE_URL=https://<host>/<path>/` replaces the feed, only in debug builds
and test packages (`build.sh --test-feed`, `build-msi.ps1 -TestFeed`, feature `test-feed`); a
release ignores it. It must be https, and the manifest must still carry the pinned key's
signature. `BESIDEDESK_UPDATE_BASE` and `BESIDEDESK_UPDATE_BUCKET` change where the script points.

The signing key is only on the release PC. If it is lost or leaks, ship a release with a new
`PUBLIC_KEY` through the old key (or by hand) before the old one is revoked.

## Manual tests

Linux (Ubuntu/Debian test PC, not the build PC's live desktop):

1. `packaging/linux/build.sh deb` (or `--no-notices` without cargo-about).
2. `sudo apt install ./target/packaging/besidedesk_<ver>_amd64.deb` pulls the dependencies.
3. The app menu shows "BesideDesk" with the blue monitor icon; it opens the main window; the dock
   or taskbar shows the same icon (X11 and Wayland session).
4. `besidedesk view <host>` from a terminal works as before.
5. `sudo apt remove besidedesk`: the menu entry and `/usr/bin/besidedesk` are gone.
6. Updates (B12-UPDATE): `systemctl list-timers besidedesk-update.timer` shows the timer (installed from a `--test-feed` package). Build a
   higher version, publish it to a test bucket (`BESIDEDESK_UPDATE_BASE`, signed with the release key),
   and run `sudo systemctl edit besidedesk-update.service` with
   `Environment=BESIDEDESK_UPDATE_URL=<test feed>`. Then `sudo systemctl start besidedesk-update.service`.
   `journalctl -u besidedesk-update` says `installing x.y.z`. An open window with no session restarts
   into the new version within seconds, minimized if it was minimized. For **Update now**, set
   the same feed override on `besidedesk-update-now.service`. With a viewer window or remote
   session open, Settings shows the busy message. After a timer-driven upgrade, verify that
   `systemctl list-timers besidedesk-update.timer` shows a next elapse.

Windows (test PC, administrator account):

1. `build-msi.ps1 -NoNotices` (or with cargo-about); install the MSI by double-click: UAC prompt,
   progress, done. `C:\Program Files\BesideDesk\besidedesk.exe` exists; the Start menu shows
   "BesideDesk" with the icon and opens the main window (no console window stays open).
2. Settings → Security → Install… the service, confirm devices, set its password;
   `besidedesk service status` shows it running.
3. Build again with a higher `version` in `Cargo.toml`, install that MSI over the old one: one
   "BesideDesk" entry in Apps & features; `besidedesk-service.exe`'s date changed (refresh ran),
   the service runs again with the same device id, devices and password
   (`besidedesk service status`).
3b. Updates (B12-UPDATE), with the service installed from a `-TestFeed` MSI: publish a higher version to a test bucket and
   set the machine environment variable `BESIDEDESK_UPDATE_URL=<test feed>`, then restart the
   service. Open the window (and, in a second user session, another one). Within a minute the
   windows close, the MSI installs (`…\service\data\updates\*.log`), and both windows come back
   minimized with the "updated to x.y.z" toast. With a session or a viewer window open,
   `service.log` says `x.y.z waits …` and nothing closes.
3a. Copy `besidedesk.exe` to Downloads and run `besidedesk gui` from there: Settings → Security
   shows the service row without buttons and says only the installed copy can set it up;
   `besidedesk service setup` from that copy in an administrator terminal refuses.
4. Uninstall from Apps & features: the service is gone (`sc query BesideDesk` → not found), the
   `BesideDesk-service` firewall rule is gone, `SoftwareSASGeneration` is back to its old value
   (or absent), `C:\Program Files\BesideDesk` is gone, the service's profile folder remains.
5. Uninstall again without the service ever installed: no error.
6. With a test certificate (`New-SelfSignedCertificate -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My`),
   `$env:BESIDEDESK_SIGN_THUMBPRINT=<thumbprint>`: the build signs both files (`verify /pa` will
   fail for a self-signed certificate unless it is trusted; that proves the step runs).

macOS (Mac with Xcode command-line tools):

1. `packaging/macos/build-app.sh --no-notices`; `open target/packaging/BesideDesk.app` opens the
   main window; the Dock shows the icon.
1a. Host: Home warns that Screen Recording / Accessibility are not allowed. Connect from another
   computer: macOS asks once for each; allow both in System Settings, reopen the app, connect
   again: the viewer sees the screen and controls the pointer and keyboard (Korean text from the
   viewer's IME arrives as typed). The warning is gone.
2. With a Developer ID certificate: the signing, notarization and `spctl` steps above.
