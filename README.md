# Bold

An open-source, private, fast desktop browser built in Rust (`egui` + `WebView2` on Windows, with native cross-platform builds using the built-in `bold-engine` Rust renderer on macOS and Linux).

Website: https://ijl-7.github.io/bold/

## Download

Download the latest release for your platform from [GitHub Releases](https://github.com/ijl-7/bold/releases/latest):

| Platform | Package | Notes |
| --- | --- | --- |
| Windows (x64) | `BoldSetup.exe` / `bold-windows-x86_64.zip` | Per-user installer, bundles `WebView2Loader.dll`, WebView2 engine, signed updates |
| macOS (Apple Silicon) | `bold-macos-arm64.tar.gz` | Native `aarch64-apple-darwin` `Bold.app` bundle (`bold-engine` Rust renderer) |
| macOS (Intel) | `bold-macos-x86_64.tar.gz` | Native `x86_64-apple-darwin` `Bold.app` bundle (`bold-engine` Rust renderer) |
| Linux (x64) | `bold-linux-x86_64.tar.gz` | Native `x86_64-unknown-linux-gnu` binary + `bold.desktop` + `install.sh` (`bold-engine`) |

## Features

- **Bold Shield**: Built-in ad and tracker blocking powered by `adblock-rust` with 6 bundled filter lists (Bold Baseline, EasyList, EasyPrivacy, uBlock Filters, uBlock Quick Fixes, uBlock Unbreak), cosmetic hiding, tracking-parameter stripping, `Sec-GPC: 1`, and an in-page YouTube ad & optional SponsorBlock guard.
- **Randomized Fingerprint Protection**: Per-document randomized noise for Canvas, WebGL, and Audio (stable within one document, unlinkable across page loads), consistent User-Agent / Client Hints, font shadowing against system font enumeration, cross-origin `hardwareConcurrency` alternation, hardware API blocking (`usb`/`bluetooth`/`serial`/`hid`), and WebRTC IP policy.
- **Anti-Phishing Protection**: Live OpenPhish threat feed plus zero-day URL heuristics (brand impersonation, embedded `@` credentials, Punycode homographs, raw IPv4/IPv6 login pages, and high-abuse TLDs).
- **Post-Download Antivirus Scanner & MOTW**: Automatically scans completed downloads on Windows via Microsoft Defender Antivirus (`MpCmdRun.exe`) with Windows AMSI fallback, and tags downloads with Windows Mark-of-the-Web (`Zone.Identifier`).
- **Encrypted Local Password Vault**: Saves and autofills credentials per site on explicit user confirmation — encrypted locally with Windows DPAPI on Windows, or XChaCha20-Poly1305 with an OS keychain key (`keyring`) on macOS & Linux. Fails closed if the OS keychain is unavailable (never stored in plaintext).
- **Chrome Extensions**: Native WebView2 extension support on Windows — install directly from a Chrome Web Store link, 32-character extension ID, `.crx` / `.zip` file, or unpacked folder from `bold://settings`.
- **Customizable Adaptive Interface**: 10 color themes, 3 shape styles (Rounded, Pill, Sharp), live Customize drawer (movable Top/Bottom toolbar, Top/Bottom/Left/Right vertical tabs, drag-and-drop New Tab search bar, flexible image layouts), optional Liquid Glass chrome, and event-driven fluid animations.
- **Bilingual Arabic (RTL) & English (LTR)**: Full RTL support with Geist, Geist Mono, Tajawal, and Lucide icons.
- **Private Mode (`bold-browser --private`)**: Uses an in-memory SQLite store for Bold's own history/bookmarks/settings. On Windows, WebView2 creates an ephemeral temporary profile directory (`%TEMP%\BoldPrivate-*`) that is cleaned up on exit, and any orphaned directories from prior crashes are deleted automatically on startup (not strictly zero-disk while the WebView2 process is running).
- **Verified Auto-Updates**: Checks GitHub Releases automatically, displays the new version and changelog, and requires explicit user consent before downloading. Downloads are restricted to GitHub HTTPS hosts and verified against an Ed25519-signed `SHA256SUMS.txt` manifest, streaming SHA-256 digest, and Windows Authenticode (`WinVerifyTrust`) — failing closed and deleting the file on any verification error.

## Building from Source

Requires Rust 1.85+.

### Windows

```powershell
$env:RUSTFLAGS = "--cfg reqwest_unstable"
cargo test -p bold-net -p bold-ui -p bold-shield --lib
cargo build --release -p bold-app
# Optional: build Windows installer (requires Inno Setup 6)
powershell -ExecutionPolicy Bypass -File scripts\build-installer.ps1 -UpdateRepo "ijl-7/bold"
```

### macOS

```bash
RUSTFLAGS="--cfg reqwest_unstable" cargo test -p bold-net -p bold-ui -p bold-shield --lib
RUSTFLAGS="--cfg reqwest_unstable" cargo build --release -p bold-app
```

### Linux (Ubuntu / Debian)

```bash
sudo apt-get install -y libxkbcommon-dev libwayland-dev libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libgl1-mesa-dev pkg-config
RUSTFLAGS="--cfg reqwest_unstable" cargo test -p bold-net -p bold-ui -p bold-shield --lib
RUSTFLAGS="--cfg reqwest_unstable" cargo build --release -p bold-app
```

## Security & Documentation

- [SECURITY.md](SECURITY.md) — Vulnerability reporting and security architecture
- [docs/RELEASING.md](docs/RELEASING.md) — Release signing keys, Authenticode, and verification workflow
- [docs/THIRD_PARTY.md](docs/THIRD_PARTY.md) — Bundled third-party components and checksums

## Community

Join the Bold Discord server: https://discord.gg/9zvVPuSETP

## License

Open source under MPL-2.0. See [LICENSE](LICENSE).
