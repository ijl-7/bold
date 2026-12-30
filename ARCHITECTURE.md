# Architecture

Bold is structured as a modular Cargo workspace with strict separation between networking, privacy filtering, page rendering, storage, and native UI.

```text
bold-app  (CLI flags, Tokio runtime, window icon, eframe bootstrap)
   └── bold-ui  (eframe native UI, tabs, omnibox, shields popover, devtools, pages)
         ├── bold-net      (HTTPS-only HTTP/1.1/2/3 via rustls + JSON DoH)
         ├── bold-shield   (adblock-rust + tracking strip + cookie partition + hardening)
         ├── bold-engine   (html5ever DOM + cssparser cascade + display list + boa JS)
         └── bold-storage  (SQLite WAL profile DB + in-memory private mode)
bold-bench (Criterion benchmarks for shield throughput and startup cost)
```

## Crate Responsibilities

- **`bold-net`**: Owns all outbound TCP/QUIC connections using `rustls`. Never links OpenSSL and contains no telemetry endpoints. Supports streaming downloads (`DownloadStream`) and DoH CNAME lookups for cloaking detection.
- **`bold-shield`**: Pure, deterministic privacy policy engine with zero disk or network I/O. Evaluates every navigation and subresource request, computes cosmetic hiding selectors, manages partitioned cookies, enforces referrer policy, and generates per-origin fingerprint-hardening JavaScript.
- **`bold-engine`**: Non-Chromium HTML/CSS/layout/JS pipeline:
  - `dom`: Flat arena DOM with strict node limits (`DEFAULT_MAX_NODES = 60_000`).
  - `css`: `cssparser`-backed tokenizer, selector matcher, cascade, media queries, and UA stylesheet.
  - `layout`: Display-list emitter producing positioned boxes, wrapped text runs, images, rules, and link hit-testing.
  - `js`: Isolated `boa_engine` sandbox with captured `console` output and zero filesystem/network access.
  - `document`: Coordinates parsing, `<style>` extraction, external CSS, cosmetic hiding, layout, and DevTools outline/style inspection.
- **`bold-storage`**: Single SQLite file (`bold.db`) in WAL mode for persistent profiles, or an identical in-memory SQLite instance for Private windows (`Store::open_private`). Includes Netscape HTML bookmark import/export and transactional session restore.
- **`bold-ui`**: Native `eframe`/`egui` GPU chrome using bundled Geist and Geist Mono fonts and a shared vector polygon wolf logo (`wolf.rs`). Heavy work runs asynchronously in `worker.rs` over `tokio` and reports back via non-blocking channels.
- **`bold-app`**: Thin binary entry point (`bold-browser`) handling CLI options (`--private`, `--new-window`, URL arguments) and native window icon rasterization.

## Current Engine Scope

Bold's pure-Rust engine renders semantic HTML, CSS box/typography/flex layouts, clickable links, inline/external stylesheets, cosmetic hiding, and sandboxed inline JavaScript expressions. Complex modern SPAs requiring full WebIDL/Canvas2D/WebGPU DOM compatibility are outside the initial v0.1.0 engine scope and represent future milestones for `bold-engine`.
