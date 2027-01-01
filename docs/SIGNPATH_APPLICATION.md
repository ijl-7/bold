# Free Open-Source Windows Code Signing (SignPath Foundation)

To eliminate the Windows SmartScreen *"Windows protected your PC"* warning for users downloading `BoldSetup.exe`, Bold is eligible for **100% free Authenticode code signing** through the [SignPath Foundation](https://signpath.org/) Open Source program.

## Code Signing Policy

- **Program:** Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
- **Team Roles:**
  - **Committers & Reviewers:** Repository maintainers of `ijl-7/bold`
  - **Approvers:** Repository owner (`ijl-7`)
- **Build & Artifact Integrity:** Every signed binary (`bold-browser.exe`, `BoldSetup.exe`) is built exclusively from tagged commits on `https://github.com/ijl-7/bold` inside GitHub Actions (`release.yml`), never on developer workstations.
- **Privacy:** Bold collects zero telemetry and does not transmit user browsing data, credentials, or analytics.

## How to Apply (Takes ~2 Minutes)

1. Visit https://signpath.org/ and click **Apply for Free Code Signing**.
2. Fill in the application form:
   - **Project Name:** `Bold`
   - **Repository URL:** `https://github.com/ijl-7/bold`
   - **License:** `MPL-2.0`
   - **Code Signing Policy URL:** `https://github.com/ijl-7/bold/blob/main/docs/SIGNPATH_APPLICATION.md#code-signing-policy`
   - **Description:** `Open-source, private, fast desktop web browser built in Rust with built-in ad/tracker blocking (Bold Shield), randomized fingerprint protection, encrypted DNS (DoH/ECH), and verified updates.`
3. Once approved, SignPath will give you an `Organization ID`, `Project Slug`, `Signing Policy Slug`, and `SIGNPATH_API_TOKEN`.
4. Add `SIGNPATH_API_TOKEN` to **GitHub -> Settings -> Secrets and variables -> Actions -> Repository secrets**, and update `release.yml` to invoke `signpath/github-action-submit-signing-request@v1` (or alternatively add `BOLD_WINDOWS_CERT_PFX` + `BOLD_WINDOWS_CERT_PASSWORD` for Azure Trusted Signing / DigiCert / Sectigo — already wired into `release.yml`).
