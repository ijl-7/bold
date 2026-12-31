# Releasing Bold

Bold's auto-updater enforces **fail-closed cryptographic verification** on every release:
1. Ed25519 signature over `SHA256SUMS.txt` (`SHA256SUMS.txt.sig`) verified against `BOLD_UPDATE_PUBLIC_KEY` embedded at build time.
2. Streaming SHA-256 hash of the downloaded asset matched against `SHA256SUMS.txt`.
3. Windows Authenticode verification via `WinVerifyTrust`.

## Required GitHub Actions Secrets & Variables

Configure these in **Settings → Secrets and variables → Actions** before cutting a signed production release:

| Name | Type | Purpose |
| --- | --- | --- |
| `BOLD_UPDATE_SIGNING_KEY` | Repository Secret | 64-char hex Ed25519 private signing seed (32 bytes). **Never commit this key to git.** |
| `BOLD_UPDATE_PUBLIC_KEY` | Repository Variable (or Secret) | Matching 64-char hex Ed25519 public key (32 bytes) embedded into release binaries via `option_env!("BOLD_UPDATE_PUBLIC_KEY")`. |
| `BOLD_WINDOWS_CERT_PFX` | Repository Secret (`TODO`) | Base64-encoded Windows Authenticode `.pfx` code-signing certificate for signing `bold-browser.exe` and `BoldSetup.exe`. |
| `BOLD_WINDOWS_CERT_PASSWORD` | Repository Secret (`TODO`) | Password for `BOLD_WINDOWS_CERT_PFX`. |

## Generating an Ed25519 Signing Keypair

Run locally on an offline/trusted machine (never commit the private key):

```bash
python3 - <<'EOF'
import secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

seed = secrets.token_bytes(32)
priv = Ed25519PrivateKey.from_private_bytes(seed)
pub = priv.public_key().public_bytes(
    serialization.Encoding.Raw,
    serialization.PublicFormat.Raw,
)
print("BOLD_UPDATE_SIGNING_KEY (SECRET):", seed.hex())
print("BOLD_UPDATE_PUBLIC_KEY  (PUBLIC):", pub.hex())
EOF
```

## Release Pipeline Steps (`.github/workflows/release.yml`)

1. Tag and push `vX.Y.Z`.
2. CI builds all 4 targets (`Windows x64`, `macOS ARM64`, `macOS x64`, `Linux x64`) with `BOLD_UPDATE_PUBLIC_KEY` embedded.
3. On Windows, if `BOLD_WINDOWS_CERT_PFX` is configured, CI signs `bold-browser.exe` and `BoldSetup.exe` with `signtool.exe` (RFC 3161 timestamped).
4. A final `sign-release` job collects all release artifacts, generates `SHA256SUMS.txt`, signs it with `BOLD_UPDATE_SIGNING_KEY` to produce `SHA256SUMS.txt.sig` (128-char hex Ed25519 signature), and uploads both files to the GitHub Release.

## Remaining Maintainer TODOs

- [ ] Generate the production Ed25519 keypair and add `BOLD_UPDATE_SIGNING_KEY` (secret) and `BOLD_UPDATE_PUBLIC_KEY` (variable) in GitHub repository settings.
- [ ] Provision a Windows Authenticode code-signing certificate and add `BOLD_WINDOWS_CERT_PFX` + `BOLD_WINDOWS_CERT_PASSWORD` in GitHub repository settings.
- [ ] Replace the `TODO` security contact in [SECURITY.md](../SECURITY.md) with a monitored security email or PGP key.
