# Publishing Bold to Windows Package Manager (`winget`)

Once `v0.3.2` finishes building on GitHub Releases, you can submit Bold to `microsoft/winget-pkgs` in one command so anyone on Windows can install it via:

```powershell
winget install ijl-7.Bold
```

## Quick Submit (Recommended)

Install Microsoft's official `wingetcreate` tool and submit directly from the release URL:

```powershell
winget install Microsoft.WingetCreate
wingetcreate new https://github.com/ijl-7/bold/releases/download/v0.3.2/BoldSetup.exe
```

`wingetcreate` automatically computes the SHA-256 hash, validates the manifests, and opens the pull request to `microsoft/winget-pkgs`. The manifests in this directory (`ijl-7.Bold*.yaml`) can also be used as a reference or submitted manually.
