# Security Policy

## Reporting a Vulnerability

- **Preferred channel**: Open a private vulnerability report via GitHub Security Advisories at `https://github.com/ijl-7/bold/security/advisories/new`.
- **Direct security contact**: `TODO: maintainer to add dedicated security contact email or PGP key here.`

Please do **not** file public GitHub issues for unpatched security vulnerabilities. Include reproduction steps, affected OS/version, and impact so we can triage and patch promptly.

## Supported Versions

Only the latest published release on `main` receives security updates.

## Security Architecture & Known Boundaries

### 1. Auto-Updater Verification
- Release assets are downloaded only over `https://` from an exact GitHub host allowlist (`github.com`, `api.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`).
- Every update download verifies:
  1. The Ed25519 signature (`SHA256SUMS.txt.sig`) over `SHA256SUMS.txt` using the public key embedded at build time (`BOLD_UPDATE_PUBLIC_KEY`).
  2. The streaming SHA-256 digest of the downloaded asset against the signed manifest.
  3. On Windows, the Authenticode signature via `WinVerifyTrust`.
- **Fail closed**: If the embedded public key is missing, the manifest/signature is missing, or any verification check fails, Bold immediately deletes the downloaded file and refuses to execute it.

### 2. Local Password Vault
- **Windows**: Credentials are encrypted with Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`, `dpapi:<hex>` format), bound to the current Windows user account.
- **macOS & Linux**: Credentials are encrypted with XChaCha20-Poly1305 (`v2:<nonce_hex>:<ciphertext_hex>`) using a 256-bit random master key stored in the OS keychain (`keyring`). If the OS keychain is unavailable or locked, Bold refuses to save credentials (there is no plaintext fallback).

### 3. Private Mode (`--private`)
- Bold's own SQLite database (history, bookmarks, downloads, preferences) runs strictly in memory (`Store::open_private()`).
- **Important disk caveat on Windows**: WebView2 requires a user-data folder on disk even in InPrivate mode. Bold creates an ephemeral per-process directory at `%TEMP%\BoldPrivate-<pid>-<timestamp>` and deletes it on shutdown. On every startup, Bold also sweeps and deletes any orphaned `%TEMP%\BoldPrivate-*` directories left behind by prior crashed sessions. Private mode is therefore **ephemeral and cleaned up**, not strictly zero-disk while a WebView2 session is active.

### 4. Web Content & Download Protections
- WebView2 host objects are disabled (`SetAreHostObjectsAllowed(false)`).
- Dangerous OS protocol handlers (`file://`, `ms-msdt:`, `search-ms:`, `shell:`, `ms-appinstaller:`, `vbscript:`, etc.) are blocked from web navigations.
- Site permission requests on non-HTTPS origins (except `localhost`) and silent fingerprinting permissions (Clipboard Read, Sensors, Local Fonts, File Read/Write, Auto-Download, Window Management) are automatically denied.
- Completed downloads on Windows are tagged with Mark-of-the-Web (`Zone.Identifier`, `ZoneId=3`) and scanned with Microsoft Defender Antivirus / AMSI.
