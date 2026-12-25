# BesideDesk

BesideDesk is a secure remote desktop app for Windows, macOS, and Linux, built around Tailscale with support for LAN and direct internet connections.

[Website](https://besidedesk.hwanis.com) · [Download](https://github.com/grotyx/beside-desk-remote/releases) · [User manual](docs/manual.en.md) · [한국어](README.ko.md)

<img src="docs/img/approval.webp" alt="Screen sharing request with the verified Tailscale account and device" width="480">

## Features

- **Remote control** with multiple monitors, Korean text input, and keyboard shortcut forwarding. Published builds use VP9.
- **Clipboard and files** with bidirectional text, images, files, and folders. Grant access separately for each direction.
- **Computer sound** with its own permission, mute and volume controls in the viewer, and a stop button on the host.
- **Unattended access** for trusted devices. On Windows, the optional sign-in screen service can also reach the lock screen, sign-in screen, and UAC prompts.
- **Flexible connections** over Tailscale, LAN, or direct internet, with optional self-hosted relay and ID servers.
- **Signed updates** with automatic installation for Windows MSI and Linux `.deb` packages.

## Install

- **Windows**. Open the x64 `.msi` and start BesideDesk from the Start menu.
- **Linux**. Install the release `.deb` on Debian or Ubuntu, or use an `.rpm` on Fedora or openSUSE. See [packaging](docs/packaging.md) if you need to build an RPM.
- **macOS**. Installers are not published yet. macOS 12.3 or later can run an app you build from source. See [build instructions](docs/build.md) and [packaging](docs/packaging.md).

Find available packages on the [GitHub releases page](https://github.com/grotyx/beside-desk-remote/releases).

## Quick start

1. Open BesideDesk on both computers. On the computer you want to share, select **Home → Resume incoming**.
2. On the viewing computer, use the **Tailscale** tab and pick the host from **My Tailscale devices** if both use Tailscale. For LAN or a direct connection, use **IP / LAN** and enter the host's address or **Connection code**.
3. Select **Connect**. When prompted, enter the host's eight-digit **One-time password** and select **Verify password**.
4. On the host, review the permissions and select **Allow screen sharing**.

For command-line use, run `besidedesk --help` or see the [command-line guide](docs/manual.en.md#12-command-line).

## Security model

BesideDesk encrypts sessions end to end, including through a relay. By default, incoming access is off and connections use no BesideDesk server. After you enable incoming access, new devices normally need a one-time password and host approval. The host chooses permissions, sees a sharing banner during sessions, and can pause control or disconnect. A tamper-evident audit log records connection and permission events without storing screens, passwords, or typed text.

Tailscale is recommended for connections between networks because it avoids router port forwarding. BesideDesk checks Tailscale identities through the local Tailscale client. Device and account rules can allow access without a one-time password or approval. Enable these options only for devices you trust.

## Documentation

| Document | Covers |
|:--|:--|
| [User manual](docs/manual.en.md) and [Korean manual](docs/manual.ko.md) | Setup, connections, permissions, and troubleshooting |
| [Build guide](docs/build.md) | Codecs, NASM, and build options |
| [Packaging guide](docs/packaging.md) | Installer builds and update publishing |
| [Headless guide](docs/headless.md) | Sharing from a computer without a monitor |
| [Directory protocol](docs/plan/M2-directory.md) | ID server specification |
| [Changelog](CHANGELOG.md) | Release notes |

## Build from source

Use the pinned Rust toolchain in `rust-toolchain.toml`. Install the dependencies in the [build guide](docs/build.md), then run the build command.

```sh
cargo build --release -p rc
```

Launch the resulting `besidedesk` executable from `target/release`. See [packaging](docs/packaging.md) to build installers. Run `cargo test` to test the workspace.

## Project structure

| Path | Purpose |
|:--|:--|
| `apps/rc`, `apps/rc-directory` | Desktop app, CLI, updater, Windows service, and ID server |
| `crates/rc-ui`, `crates/rc-host`, `crates/rc-viewer` | Interface and host and viewer sessions |
| `crates/rc-transport`, `crates/rc-proto`, `crates/rc-auth`, `crates/rc-tailnet` | Connections, protocol, authentication, and Tailscale integration |
| `crates/rc-capture`, `crates/rc-input`, `crates/rc-codec`, `crates/rc-codec-mf`, `crates/rc-vpx-sys` | Screen capture, input, and video |
| `crates/rc-transfer`, `crates/rc-store`, `crates/rc-platform` | File and clipboard transfer, local storage, and OS helpers |
| `packaging` | Platform installer scripts |

## Contributing and issues

Pull requests are welcome. For a bug report, include the app version, OS, connection method, and steps to reproduce. Remove personal information from any logs or screenshots. Use the repository’s **Issues** tab for bugs and feature requests.

Send security reports privately to [contact@hwanis.com](mailto:contact@hwanis.com).

## License

BesideDesk is licensed under the [GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only).

Tailscale is a registered trademark of Tailscale Inc. BesideDesk is an independent project and is not affiliated with or endorsed by Tailscale Inc.

If BesideDesk helps you, please star the repository on GitHub.
