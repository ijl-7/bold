# Security Policy

## Core Security Properties

1. **Memory Safety**: Implemented in Rust with zero Chromium/C++ browser core.
2. **TLS Stack**: Exclusively `rustls` (no OpenSSL). HTTPS-Only mode upgrades `http://` navigations automatically.
3. **DNS Privacy**: JSON DNS-over-HTTPS (Cloudflare, Quad9, Google, or custom HTTPS endpoint) rejects non-HTTPS resolver URLs.
4. **Zero Telemetry**: Bold contains no analytics, crash-reporting phone-home, or background tracking endpoints.
5. **Private Mode Guarantee**: `--private` uses `Store::open_private()` (in-memory SQLite with `temp_store = MEMORY`) and writes no profile, history, or session bytes to disk.
6. **Sandboxed JavaScript**: `boa_engine` runs without filesystem, socket, or process globals.
7. **Download Integrity**: Every completed download records its streaming SHA-256 digest in storage and surfaces it in the Downloads view.
8. **Bounded Parsing**: `bold-engine` enforces a hard DOM node limit (`60_000`) and caps paint items (`25_000`) and response sizes (`8 MiB` default) to prevent resource exhaustion.

## Reporting a Vulnerability

Please report security issues privately with a minimal reproduction case, affected crate, and Bold version. Do not open public issues for unpatched security vulnerabilities.
