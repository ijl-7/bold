# Contributing to Bold

Thank you for helping make **Bold** faster, safer, and more private!

## Ways to Contribute

- **Report bugs** using our [Bug Report template](https://github.com/ijl-7/bold/issues/new?template=bug_report.yml).
- **Suggest features** using our [Feature Request template](https://github.com/ijl-7/bold/issues/new?template=feature_request.yml).
- **Fix issues or add features** via Pull Requests.
- **Improve translations** (Arabic RTL & English LTR) and filter/stealth rules.
- **Join the community** on [Discord](https://discord.gg/9zvVPuSETP).

## Local Development Setup

### Prerequisites
- [Rust 1.85+](https://rustup.rs/)
- **Windows:** WebView2 Runtime (pre-installed on Windows 10/11) and optional [Inno Setup 6](https://jrsoftware.org/isinfo.php) for building `BoldSetup.exe`.
- **Linux (Debian/Ubuntu):**
  ```bash
  sudo apt-get update && sudo apt-get install -y \
    libxkbcommon-dev libwayland-dev libgtk-3-dev \
    libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libgl1-mesa-dev pkg-config
  ```
- **macOS:** Xcode Command Line Tools (`xcode-select --install`).

### Running Tests & Building

```bash
# Run unit tests
RUSTFLAGS="--cfg reqwest_unstable" cargo test -p bold-net -p bold-shield -p bold-ui --lib

# Check the entire workspace
RUSTFLAGS="--cfg reqwest_unstable" cargo check --workspace --all-targets

# Run Bold locally
RUSTFLAGS="--cfg reqwest_unstable" cargo run -p bold-app
```

On Windows PowerShell:
```powershell
$env:RUSTFLAGS = "--cfg reqwest_unstable"
cargo test -p bold-net -p bold-shield -p bold-ui --lib
cargo run -p bold-app
```

## Pull Request Guidelines

1. Keep PRs focused and well-scoped (one feature or bug fix per PR).
2. Add or update unit tests when changing behavior in `bold-shield`, `bold-ui`, `bold-net`, or `bold-storage`.
3. Never commit secrets, personal paths, API keys, or unsigned third-party binaries.
4. Ensure `cargo test` passes locally before opening the PR.
5. Respect our [Code of Conduct](CODE_OF_CONDUCT.md).

## License

By contributing to Bold, you agree that your contributions will be licensed under the [Mozilla Public License 2.0 (MPL-2.0)](LICENSE).
