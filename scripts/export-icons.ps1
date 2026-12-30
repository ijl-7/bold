# Regenerate PNG icon exports and bold-logo.ico from Bold's shared low-poly wolf rasterizer.
# Runs the `gen_icons` example in `bold-ui`; no external imaging tools are required.

$ErrorActionPreference = "Stop"
cargo run -p bold-ui --example gen_icons
if ($LASTEXITCODE -ne 0) {
    throw "Icon export failed with exit code $LASTEXITCODE"
}
Write-Host "Icons written to assets/icons/ (bold-logo-*.png and bold-logo.ico)."
