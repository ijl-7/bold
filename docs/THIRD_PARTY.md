# Third-Party Components

## Microsoft WebView2 Loader (`assets/redist/WebView2Loader.dll`)

- **Component**: `WebView2Loader.dll` (x64)
- **Vendor**: Microsoft Corporation
- **Source**: Official NuGet package `Microsoft.Web.WebView2` (`build/native/x64/WebView2Loader.dll`)
- **Version**: `1.0.3800.47`
- **SHA-256**: `86545B66CDB0603BC26B626FB9AD610CB6E71F28D468F5EA66DF23B03DDA96D5`
- **License**: Microsoft WebView2 SDK License Terms

> **TODO (CI Supply-Chain Improvement)**: Prefer fetching `Microsoft.Web.WebView2` directly from NuGet during CI release builds and verifying its SHA-256 against the pinned hash above rather than storing the binary DLL in git.

## Bundled Fonts (`assets/fonts/`)

- **Geist / Geist Mono**: SIL Open Font License 1.1 (Vercel)
- **Tajawal**: SIL Open Font License 1.1 (Boutros International)
- **Lucide Icons (`lucide.ttf`)**: ISC License (Lucide Contributors)

## Bundled Filter Lists (`crates/bold-shield/lists/`)

- EasyList, EasyPrivacy, uBlock Filters, uBlock Quick Fixes, uBlock Unbreak — used by `adblock-rust` under their respective open-source filter list licenses (GPLv3 / CC BY-SA 3.0).
