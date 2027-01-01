# Bold Privacy Policy

**Bold** is an open-source, privacy-first web browser built in Rust.

## Data Collection

**Bold does not collect, sell, or transmit personal data, browsing history, telemetry, or analytics.**

- **Zero Telemetry:** Bold contains no analytics SDKs, crash-reporting servers, usage tracking, or advertising identifiers.
- **Local Storage Only:** Bookmarks, history, settings, and saved passwords are stored strictly on your device. Passwords are encrypted locally using Windows DPAPI (Windows) or XChaCha20-Poly1305 with your OS keychain (macOS and Linux).
- **Private Mode:** Uses an in-memory SQLite store for Bold's own data. On Windows, WebView2 uses an ephemeral temporary profile folder that is deleted on exit and cleaned up on startup.

## Network Requests Made by Bold

Aside from websites you explicitly visit, Bold makes only the following optional or security-related network requests:

1. **Auto-Update Checks:** Periodically queries `https://api.github.com/repos/ijl-7/bold/releases/latest` to check for new signed releases. Updates are never downloaded or installed without your explicit consent.
2. **Filter List & Anti-Phishing Updates:** Downloads public ad/tracker filter lists (EasyList, EasyPrivacy, uBlock Origin lists) and the OpenPhish threat feed to protect your browsing locally.
3. **Encrypted DNS (DoH):** Resolves domain names via Cloudflare (`cloudflare-dns.com`) or Google (`dns.google`) DNS-over-HTTPS to protect DNS queries from network eavesdropping.
4. **Optional SponsorBlock (YouTube):** When enabled in Settings, queries the public SponsorBlock API using only the YouTube video ID to skip sponsored segments. This can be disabled at any time in `bold://settings`.

## Third-Party Websites

Websites you visit and Chrome extensions you choose to install are governed by their own privacy policies.

## Contact

Questions or privacy concerns can be raised via [GitHub Issues](https://github.com/ijl-7/bold/issues) or on the [Bold Discord Community](https://discord.gg/9zvVPuSETP).
