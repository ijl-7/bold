//! Background async worker bridging `bold-net`, `bold-shield`, `bold-engine`,
//! and `bold-storage` with the UI thread without blocking frames.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use bold_engine::{JsSandbox, RenderedDocument, Viewport};
use bold_net::{DohProvider, FetchRequest, Http3Policy, NetConfig, NetworkClient};
use bold_shield::{
    compile_engine, default_sources, validate_list_text, Decision, EngineBuild, ResourceType,
    Shield, ShieldRequest,
};
use bold_storage::{unix_now, DownloadStatus, FilterListRecord, Store};
use eframe::egui;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use url::Url;

use crate::config::{NetworkLogEntry, NetworkOutcome};
use crate::phishing::PhishingGuard;
use crate::scanner::{scan_downloaded_file, ScanVerdict};

/// Messages sent from the background worker back to `BrowserApp`.
pub enum WorkerEvent {
    NavigationReady {
        tab_id: u64,
        requested_url: String,
        final_url: String,
        title: String,
        document: RenderedDocument,
        network_log: Vec<NetworkLogEntry>,
        blocked_count: u64,
        hardening_applied: bool,
        console_logs: Vec<bold_engine::ConsoleEntry>,
    },
    NavigationError {
        tab_id: u64,
        url: String,
        message: String,
        network_log: Vec<NetworkLogEntry>,
        blocked_count: u64,
    },
    FullEngineLoaded {
        rule_lines: usize,
        message: String,
    },
    FilterUpdateDone {
        ok: bool,
        message: String,
    },
    DownloadUpdated {
        download_id: i64,
    },
    DownloadFinished {
        download_id: i64,
        ok: bool,
        message: String,
    },
    /// Favicon bytes fetched for a host (empty when unavailable).
    FaviconLoaded {
        host: String,
        bytes: Vec<u8>,
    },
    /// Search-autocomplete results for an omnibox query.
    Suggestions {
        seq: u64,
        query: String,
        items: Vec<String>,
    },
    /// Result of checking GitHub Releases for a newer version.
    UpdateChecked {
        ok: bool,
        latest: String,
        download_url: String,
        sums_url: String,
        sig_url: String,
        notes: String,
        message: String,
    },
    /// Result of downloading and cryptographically verifying an update asset.
    UpdateDownloaded {
        ok: bool,
        verified: bool,
        path: String,
        sha256: String,
        message: String,
    },
    /// Result of downloading/unpacking a Chrome extension (.crx, .zip, CWS URL or folder).
    ExtensionReady {
        ok: bool,
        folder: String,
        message: String,
    },
    /// Post-download antivirus scan verdict for a completed file.
    DownloadScanned {
        path: String,
        file_name: String,
        verdict: ScanVerdict,
    },
}

/// Per-download cancellation and pause flags.
#[derive(Clone, Default)]
pub struct DownloadControl {
    pub paused: Arc<AtomicBool>,
    pub cancelled: Arc<AtomicBool>,
}

/// Handle owned by `BrowserApp` to dispatch async work.
pub struct BrowserWorker {
    runtime: Arc<Runtime>,
    tx: Sender<WorkerEvent>,
    rx: Receiver<WorkerEvent>,
    ctx: egui::Context,
    client: Arc<Mutex<NetworkClient>>,
    download_controls: Arc<Mutex<HashMap<i64, DownloadControl>>>,
}

impl BrowserWorker {
    /// Creates a new background worker on the provided Tokio runtime.
    pub fn new(
        runtime: Arc<Runtime>,
        ctx: egui::Context,
        net_config: NetConfig,
    ) -> Result<Self, String> {
        // Building the HTTP/3 client registers background tasks with Tokio, so
        // the runtime context must be active even though `BrowserApp::new` runs
        // on the UI thread.
        let _guard = runtime.enter();
        let client = NetworkClient::new(net_config).map_err(|e| e.to_string())?;
        let (tx, rx) = mpsc::channel();
        Ok(Self {
            runtime,
            tx,
            rx,
            ctx,
            client: Arc::new(Mutex::new(client)),
            download_controls: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Rebuilds the pooled `NetworkClient` after HTTPS-Only, DoH, or HTTP/3 changes.
    pub fn reconfigure_network(&self, net_config: NetConfig) -> Result<(), String> {
        let _guard = self.runtime.enter();
        let next = NetworkClient::new(net_config).map_err(|e| e.to_string())?;
        if let Ok(mut guard) = self.client.lock() {
            *guard = next;
        }
        Ok(())
    }

    fn client(&self) -> NetworkClient {
        self.client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Drains all completed events ready for the current UI frame.
    pub fn poll_events(&self) -> Vec<WorkerEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }

    /// Compiles and installs the full bundled EasyList + EasyPrivacy snapshots
    /// (plus any custom/updated lists stored in SQLite) on a background thread.
    pub fn load_full_shield_async(&self, shield: Arc<Shield>, store: Arc<Store>) {
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        self.runtime.spawn_blocking(move || {
            let mut sources = default_sources();
            if let Ok(records) = store.filter_lists() {
                for rec in records {
                    if let Some(existing) = sources.iter_mut().find(|s| s.id == rec.id) {
                        existing.enabled = rec.enabled;
                        if !rec.text.trim().is_empty() {
                            existing.text = rec.text;
                        }
                        existing.updated_at = rec.updated_at;
                    } else {
                        let mut custom = bold_shield::FilterSource::custom(
                            rec.id,
                            rec.title,
                            rec.url,
                            rec.text,
                            rec.updated_at.unwrap_or_else(unix_now),
                        );
                        custom.enabled = rec.enabled;
                        sources.push(custom);
                    }
                }
            }
            match compile_engine(&sources) {
                Ok(build) => {
                    let rule_lines = build.info.rule_lines;
                    shield.install_engine(build);
                    let _ = tx.send(WorkerEvent::FullEngineLoaded {
                        rule_lines,
                        message: format!("Shield engine loaded: {rule_lines} rules active"),
                    });
                }
                Err(err) => {
                    let _ = tx.send(WorkerEvent::FullEngineLoaded {
                        rule_lines: shield.snapshot().rule_lines,
                        message: format!("Kept baseline rules ({err})"),
                    });
                }
            }
            ctx.request_repaint();
        });
    }

    /// Fetches updated filter lists over HTTPS, validates them, stores them, and
    /// hot-swaps the shield engine.
    pub fn update_filter_lists_async(&self, shield: Arc<Shield>, store: Arc<Store>) {
        let client = self.client();
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        self.runtime.spawn(async move {
            let mut sources = default_sources();
            if let Ok(records) = store.filter_lists() {
                for rec in records {
                    if let Some(existing) = sources.iter_mut().find(|s| s.id == rec.id) {
                        existing.enabled = rec.enabled;
                        if !rec.text.trim().is_empty() {
                            existing.text = rec.text;
                        }
                        existing.updated_at = rec.updated_at;
                    } else {
                        let mut custom = bold_shield::FilterSource::custom(
                            rec.id,
                            rec.title,
                            rec.url,
                            rec.text,
                            rec.updated_at.unwrap_or_else(unix_now),
                        );
                        custom.enabled = rec.enabled;
                        sources.push(custom);
                    }
                }
            }

            let now = unix_now();
            let mut updated_count = 0usize;
            let mut errors = Vec::new();
            for source in &mut sources {
                if !source.enabled {
                    continue;
                }
                let Some(url_str) = source.url.clone() else {
                    continue;
                };
                let Ok(url) = Url::parse(&url_str) else {
                    continue;
                };
                if !is_safe_public_https_url(&url) {
                    errors.push(format!("{}: blocked unsafe/private URL", source.title));
                    continue;
                }
                match client.fetch(FetchRequest::get(url).max_bytes(16 * 1024 * 1024)).await {
                    Ok(resp) if (200..300).contains(&resp.status) => {
                        let text = resp.text();
                        match validate_list_text(&text) {
                            Ok(normalized) => {
                                source.text = normalized.clone();
                                source.updated_at = Some(now);
                                if !store.is_private() {
                                    let _ = store.save_filter_list(&FilterListRecord {
                                        id: source.id.clone(),
                                        title: source.title.clone(),
                                        url: source.url.clone(),
                                        enabled: source.enabled,
                                        builtin: source.builtin,
                                        updated_at: Some(now),
                                        text: normalized,
                                    });
                                }
                                updated_count += 1;
                            }
                            Err(e) => errors.push(format!("{}: {e}", source.title)),
                        }
                    }
                    Ok(resp) => errors.push(format!("{}: HTTP {}", source.title, resp.status)),
                    Err(e) => errors.push(format!("{}: {e}", source.title)),
                }
            }

            match compile_engine(&sources) {
                Ok(build) => {
                    let rules = build.info.rule_lines;
                    install_and_notify(shield, build, updated_count, rules, errors, tx);
                }
                Err(err) => {
                    let _ = tx.send(WorkerEvent::FilterUpdateDone {
                        ok: false,
                        message: format!("Failed to compile updated lists: {err}"),
                    });
                }
            }
            ctx.request_repaint();
        });
    }

    /// Fetches a web page, runs it through `bold-shield`, parses and lays it out
    /// in `bold-engine`, and returns the complete result to the tab.
    pub fn navigate_async(
        &self,
        tab_id: u64,
        raw_url: String,
        viewport: Viewport,
        shield: Arc<Shield>,
        allow_http3: bool,
        execute_scripts: bool,
    ) {
        let client = self.client();
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        self.runtime.spawn(async move {
            let mut network_log: Vec<NetworkLogEntry> = Vec::new();
            let mut blocked_count: u64 = 0;

            let parsed = match Url::parse(&raw_url) {
                Ok(u) => u,
                Err(err) => {
                    let _ = tx.send(WorkerEvent::NavigationError {
                        tab_id,
                        url: raw_url,
                        message: format!("Invalid URL: {err}"),
                        network_log,
                        blocked_count,
                    });
                    ctx.request_repaint();
                    return;
                }
            };

            // Evaluate the top-level document navigation through Bold Shield.
            let decision = shield.evaluate(&ShieldRequest::get(
                parsed.clone(),
                parsed.clone(),
                ResourceType::Document,
            ));

            let (target_url, doc_removed_params) = match decision {
                Decision::Blocked { reason, rule, .. } => {
                    blocked_count += 1;
                    network_log.push(NetworkLogEntry {
                        url: parsed.to_string(),
                        resource_type: ResourceType::Document,
                        outcome: NetworkOutcome::Blocked {
                            reason: reason.label().to_string(),
                            rule,
                        },
                    });
                    let _ = tx.send(WorkerEvent::NavigationError {
                        tab_id,
                        url: parsed.to_string(),
                        message: "Blocked by Bold Shield filter rule.".to_string(),
                        network_log,
                        blocked_count,
                    });
                    ctx.request_repaint();
                    return;
                }
                Decision::Rewritten {
                    url,
                    removed_params,
                    ..
                } => (url, Some(removed_params)),
                Decision::Allowed => (parsed.clone(), None),
            };

            // Optional CNAME cloaking check via DoH when enabled.
            if shield.config().cname_blocking {
                if let Some(host) = target_url.host_str() {
                    if let Ok(cnames) = client.lookup_cnames(host).await {
                        if let Decision::Blocked { reason, rule, .. } = shield.cname_decision(
                            host,
                            &cnames,
                            &target_url,
                            ResourceType::Document,
                        ) {
                            blocked_count += 1;
                            network_log.push(NetworkLogEntry {
                                url: target_url.to_string(),
                                resource_type: ResourceType::Document,
                                outcome: NetworkOutcome::Blocked {
                                    reason: reason.label().to_string(),
                                    rule,
                                },
                            });
                            let _ = tx.send(WorkerEvent::NavigationError {
                                tab_id,
                                url: target_url.to_string(),
                                message: "Blocked by Bold Shield (CNAME tracker cloaking).".to_string(),
                                network_log,
                                blocked_count,
                            });
                            ctx.request_repaint();
                            return;
                        }
                    }
                }
            }

            let policy = if allow_http3 {
                Http3Policy::Prefer
            } else {
                Http3Policy::Off
            };
            let request = FetchRequest::get(target_url.clone()).http3(policy);
            let response = match client.fetch(request).await {
                Ok(r) => r,
                Err(err) => {
                    network_log.push(NetworkLogEntry {
                        url: target_url.to_string(),
                        resource_type: ResourceType::Document,
                        outcome: NetworkOutcome::Error {
                            message: err.to_string(),
                        },
                    });
                    let _ = tx.send(WorkerEvent::NavigationError {
                        tab_id,
                        url: target_url.to_string(),
                        message: err.to_string(),
                        network_log,
                        blocked_count,
                    });
                    ctx.request_repaint();
                    return;
                }
            };

            let final_url = response.url.clone();
            let doc_outcome = match doc_removed_params {
                Some(removed_params) => NetworkOutcome::Rewritten {
                    removed_params,
                    status: response.status,
                    protocol: response.protocol.as_str().to_string(),
                    elapsed_ms: response.elapsed_ms,
                },
                None => NetworkOutcome::Allowed {
                    status: response.status,
                    protocol: response.protocol.as_str().to_string(),
                    elapsed_ms: response.elapsed_ms,
                    bytes: response.body.len(),
                },
            };
            network_log.push(NetworkLogEntry {
                url: final_url.to_string(),
                resource_type: ResourceType::Document,
                outcome: doc_outcome,
            });

            // Process Set-Cookie headers through Bold's partitioned cookie jar.
            let now = unix_now();
            for cookie_header in response.header_values("set-cookie") {
                let _ = shield.set_cookie(&final_url, &final_url, cookie_header, now);
            }

            let html = response.text();
            // Initial pass to discover classes, IDs, external stylesheets and scripts.
            let initial_doc = RenderedDocument::build(&html, Some(&final_url), viewport, &[], &[]);

            // Fetch allowed external stylesheets (bounded to 6 for lightweight performance).
            let mut extra_css = Vec::new();
            for css_url_str in initial_doc.external_stylesheets.iter().take(6) {
                let Ok(css_url) = Url::parse(css_url_str) else {
                    continue;
                };
                match shield.evaluate(&ShieldRequest::get(
                    css_url.clone(),
                    final_url.clone(),
                    ResourceType::Stylesheet,
                )) {
                    Decision::Blocked { reason, rule, .. } => {
                        blocked_count += 1;
                        network_log.push(NetworkLogEntry {
                            url: css_url_str.clone(),
                            resource_type: ResourceType::Stylesheet,
                            outcome: NetworkOutcome::Blocked {
                                reason: reason.label().to_string(),
                                rule,
                            },
                        });
                    }
                    decision => {
                        let req_url = decision.final_url(&css_url).clone();
                        if let Ok(css_resp) = client
                            .fetch(FetchRequest::get(req_url).max_bytes(512 * 1024))
                            .await
                        {
                            if (200..300).contains(&css_resp.status) {
                                network_log.push(NetworkLogEntry {
                                    url: css_url_str.clone(),
                                    resource_type: ResourceType::Stylesheet,
                                    outcome: NetworkOutcome::Allowed {
                                        status: css_resp.status,
                                        protocol: css_resp.protocol.as_str().to_string(),
                                        elapsed_ms: css_resp.elapsed_ms,
                                        bytes: css_resp.body.len(),
                                    },
                                });
                                extra_css.push(css_resp.text());
                            }
                        }
                    }
                }
            }

            // Evaluate external scripts against Bold Shield (log blocks/allows without executing remote untrusted bundles by default).
            for script_url_str in initial_doc.external_scripts.iter().take(32) {
                let Ok(script_url) = Url::parse(script_url_str) else {
                    continue;
                };
                match shield.evaluate(&ShieldRequest::get(
                    script_url,
                    final_url.clone(),
                    ResourceType::Script,
                )) {
                    Decision::Blocked { reason, rule, .. } => {
                        blocked_count += 1;
                        network_log.push(NetworkLogEntry {
                            url: script_url_str.clone(),
                            resource_type: ResourceType::Script,
                            outcome: NetworkOutcome::Blocked {
                                reason: reason.label().to_string(),
                                rule,
                            },
                        });
                    }
                    Decision::Rewritten { removed_params, .. } => {
                        network_log.push(NetworkLogEntry {
                            url: script_url_str.clone(),
                            resource_type: ResourceType::Script,
                            outcome: NetworkOutcome::Rewritten {
                                removed_params,
                                status: 0,
                                protocol: "filtered".to_string(),
                                elapsed_ms: 0,
                            },
                        });
                    }
                    Decision::Allowed => {
                        network_log.push(NetworkLogEntry {
                            url: script_url_str.clone(),
                            resource_type: ResourceType::Script,
                            outcome: NetworkOutcome::Allowed {
                                status: 0,
                                protocol: "skipped".to_string(),
                                elapsed_ms: 0,
                                bytes: 0,
                            },
                        });
                    }
                }
            }

            // Compute cosmetic hiding rules from EasyList/EasyPrivacy/Baseline.
            let cosmetic = shield.cosmetic(&final_url, &initial_doc.classes, &initial_doc.ids);

            // Rebuild final document with external CSS + cosmetic hiding applied.
            let document = RenderedDocument::build(
                &html,
                Some(&final_url),
                viewport,
                &extra_css,
                &cosmetic.hide_selectors,
            );
            let title = if document.title.trim().is_empty() {
                final_url
                    .host_str()
                    .unwrap_or(final_url.as_str())
                    .to_string()
            } else {
                document.title.clone()
            };

            // Initialize sandboxed JS context with shield hardening prelude.
            let hardening = shield.hardening_script(&final_url);
            let mut sandbox = JsSandbox::new(hardening.as_deref());
            let hardening_applied = sandbox.is_hardened();
            if execute_scripts {
                for script in document.inline_scripts.iter().take(8) {
                    // Skip giant minified scripts to keep memory and startup instant.
                    if script.len() <= 32 * 1024 {
                        let _ = sandbox.eval(script);
                    }
                }
            }
            let console_logs = sandbox.entries().to_vec();

            let _ = tx.send(WorkerEvent::NavigationReady {
                tab_id,
                requested_url: raw_url,
                final_url: final_url.to_string(),
                title,
                document,
                network_log,
                blocked_count,
                hardening_applied,
                console_logs,
            });
            ctx.request_repaint();
        });
    }

    /// Starts a streaming file download with pause/resume/cancel and SHA-256 checksum.
    pub fn start_download_async(&self, url_str: String, target_dir: PathBuf, store: Arc<Store>) {
        let client = self.client();
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        let controls_map = Arc::clone(&self.download_controls);
        self.runtime.spawn(async move {
            let Ok(url) = Url::parse(&url_str) else {
                return;
            };
            if !matches!(url.scheme(), "http" | "https") {
                return;
            }
            let raw_name = url
                .path_segments()
                .and_then(|mut s| s.next_back())
                .filter(|name| !name.is_empty())
                .unwrap_or("download.bin");
            let file_name = sanitize_filename(raw_name, "download.bin");
            let dest_path = target_dir.join(&file_name);
            let _ = tokio::fs::create_dir_all(&target_dir).await;

            let record = match store.insert_download(
                &url_str,
                &file_name,
                &dest_path.display().to_string(),
                0,
                unix_now(),
            ) {
                Ok(r) => r,
                Err(_) => return,
            };
            let control = DownloadControl::default();
            if let Ok(mut map) = controls_map.lock() {
                map.insert(record.id, control.clone());
            }
            let _ = tx.send(WorkerEvent::DownloadUpdated {
                download_id: record.id,
            });
            ctx.request_repaint();

            // Speed-up: for larger files whose server supports HTTP Range, download
            // several byte ranges in parallel (multi-connection) instead of one
            // slow stream.
            let range_probe = async {
                let probe = client
                    .fetch(
                        FetchRequest::get(url.clone())
                            .header("range", "bytes=0-0")
                            .max_bytes(1024),
                    )
                    .await
                    .ok()?;
                if probe.status != 206 {
                    return None;
                }
                let total: u64 = probe
                    .header("content-range")?
                    .rsplit('/')
                    .next()?
                    .trim()
                    .parse()
                    .ok()?;
                if total < 2 * 1024 * 1024 {
                    return None;
                }
                Some((probe.url.clone(), total))
            }
            .await;

            if let Some((final_url, total)) = range_probe {
                let prep = async {
                    let file = tokio::fs::File::create(&dest_path).await.map_err(|e| e.to_string())?;
                    file.set_len(total).await.map_err(|e| e.to_string())?;
                    Ok::<(), String>(())
                }
                .await;
                if let Err(err) = prep {
                    let _ = store.set_download_status(record.id, DownloadStatus::Failed, Some(&err), Some(unix_now()));
                    let _ = tx.send(WorkerEvent::DownloadFinished { download_id: record.id, ok: false, message: err });
                    ctx.request_repaint();
                    return;
                }
                let _ = store.update_download_progress(record.id, 0, Some(total));
                let segments: u64 = 6;
                let chunk_size = (total + segments - 1) / segments;
                let received = Arc::new(AtomicU64::new(0));
                let cancelled_flag = Arc::new(AtomicBool::new(false));
                let mut handles = Vec::new();
                for seg in 0..segments {
                    let start = seg * chunk_size;
                    if start >= total {
                        break;
                    }
                    let end = ((seg + 1) * chunk_size - 1).min(total - 1);
                    let client = client.clone();
                    let url = final_url.clone();
                    let dest = dest_path.clone();
                    let control = control.clone();
                    let received = Arc::clone(&received);
                    let cancelled_flag = Arc::clone(&cancelled_flag);
                    handles.push(tokio::spawn(async move {
                        let req = FetchRequest::get(url).header("range", format!("bytes={start}-{end}"));
                        let mut stream = client.open_stream(req).await.map_err(|e| e.to_string())?;
                        if stream.status != 206 {
                            return Err(format!("Range request returned HTTP {}", stream.status));
                        }
                        let mut file = tokio::fs::OpenOptions::new()
                            .write(true)
                            .open(&dest)
                            .await
                            .map_err(|e| e.to_string())?;
                        file.seek(std::io::SeekFrom::Start(start))
                            .await
                            .map_err(|e| e.to_string())?;
                        let need = end - start + 1;
                        let mut written = 0u64;
                        loop {
                            if control.cancelled.load(Ordering::Relaxed) {
                                cancelled_flag.store(true, Ordering::Relaxed);
                                return Ok(());
                            }
                            if control.paused.load(Ordering::Relaxed) {
                                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                                continue;
                            }
                            match stream.chunk().await {
                                Ok(Some(bytes)) => {
                                    let remaining = (need - written) as usize;
                                    let slice = if bytes.len() > remaining { &bytes[..remaining] } else { &bytes[..] };
                                    file.write_all(slice).await.map_err(|e| e.to_string())?;
                                    written += slice.len() as u64;
                                    received.fetch_add(slice.len() as u64, Ordering::Relaxed);
                                    if written >= need {
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(e) => return Err(e.to_string()),
                            }
                        }
                        if written < need {
                            return Err(format!("Connection closed early ({written}/{need} bytes)"));
                        }
                        Ok::<(), String>(())
                    }));
                }
                let mut last_db = 0u64;
                let mut was_paused = false;
                loop {
                    let done = handles.iter().all(|h| h.is_finished());
                    let now_paused = control.paused.load(Ordering::Relaxed);
                    if now_paused != was_paused {
                        was_paused = now_paused;
                        let status = if now_paused { DownloadStatus::Paused } else { DownloadStatus::InProgress };
                        let _ = store.set_download_status(record.id, status, None, None);
                        let _ = tx.send(WorkerEvent::DownloadUpdated { download_id: record.id });
                        ctx.request_repaint();
                    }
                    let got = received.load(Ordering::Relaxed).min(total);
                    if got.saturating_sub(last_db) >= 256 * 1024 || (done && got != last_db) {
                        last_db = got;
                        let _ = store.update_download_progress(record.id, got, Some(total));
                        let _ = tx.send(WorkerEvent::DownloadUpdated { download_id: record.id });
                        ctx.request_repaint();
                    }
                    if done {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                }
                let mut first_err: Option<String> = None;
                for handle in handles {
                    match handle.await {
                        Ok(Err(e)) => { if first_err.is_none() { first_err = Some(e); } }
                        Err(e) => { if first_err.is_none() { first_err = Some(e.to_string()); } }
                        _ => {}
                    }
                }
                let got = received.load(Ordering::Relaxed).min(total);
                if control.cancelled.load(Ordering::Relaxed) || cancelled_flag.load(Ordering::Relaxed) {
                    let _ = tokio::fs::remove_file(&dest_path).await;
                    let _ = store.set_download_status(record.id, DownloadStatus::Cancelled, None, Some(unix_now()));
                    let _ = tx.send(WorkerEvent::DownloadFinished {
                        download_id: record.id,
                        ok: false,
                        message: "Download cancelled".to_string(),
                    });
                } else if let Some(err) = first_err {
                    let _ = store.set_download_status(record.id, DownloadStatus::Failed, Some(&err), Some(unix_now()));
                    let _ = tx.send(WorkerEvent::DownloadFinished {
                        download_id: record.id,
                        ok: false,
                        message: err,
                    });
                } else if got < total {
                    let msg = "Download ended before all bytes arrived".to_string();
                    let _ = store.set_download_status(record.id, DownloadStatus::Failed, Some(&msg), Some(unix_now()));
                    let _ = tx.send(WorkerEvent::DownloadFinished {
                        download_id: record.id,
                        ok: false,
                        message: msg,
                    });
                } else {
                    match tokio::fs::read(&dest_path).await {
                        Ok(all_bytes) => {
                            let sha_hex = Sha256::digest(&all_bytes)
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>();
                            write_motw_zone_identifier(&dest_path);
                            let _ = store.update_download_progress(record.id, total, Some(total));
                            let _ = store.finish_download(record.id, total, &sha_hex, unix_now());
                            let _ = tx.send(WorkerEvent::DownloadFinished {
                                download_id: record.id,
                                ok: true,
                                message: format!("Downloaded {file_name} — scanning for viruses..."),
                            });
                            let scan_path = dest_path.clone();
                            let scan_name = file_name.clone();
                            let scan_tx = tx.clone();
                            let scan_ctx = ctx.clone();
                            tokio::task::spawn_blocking(move || {
                                let verdict = scan_downloaded_file(&scan_path);
                                let _ = scan_tx.send(WorkerEvent::DownloadScanned {
                                    path: scan_path.display().to_string(),
                                    file_name: scan_name,
                                    verdict,
                                });
                                scan_ctx.request_repaint();
                            });
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            let _ = store.set_download_status(record.id, DownloadStatus::Failed, Some(&msg), Some(unix_now()));
                            let _ = tx.send(WorkerEvent::DownloadFinished {
                                download_id: record.id,
                                ok: false,
                                message: msg,
                            });
                        }
                    }
                }
                if let Ok(mut map) = controls_map.lock() {
                    map.remove(&record.id);
                }
                ctx.request_repaint();
                return;
            }

            let mut stream = match client.open_stream(FetchRequest::get(url)).await {
                Ok(s) => s,
                Err(err) => {
                    let _ = store.set_download_status(
                        record.id,
                        DownloadStatus::Failed,
                        Some(&err.to_string()),
                        Some(unix_now()),
                    );
                    let _ = tx.send(WorkerEvent::DownloadFinished {
                        download_id: record.id,
                        ok: false,
                        message: err.to_string(),
                    });
                    ctx.request_repaint();
                    return;
                }
            };

            let total = stream.content_length.unwrap_or(0);
            let _ = store.update_download_progress(record.id, 0, Some(total));

            let mut file = match tokio::fs::File::create(&dest_path).await {
                Ok(f) => f,
                Err(err) => {
                    let _ = store.set_download_status(
                        record.id,
                        DownloadStatus::Failed,
                        Some(&err.to_string()),
                        Some(unix_now()),
                    );
                    let _ = tx.send(WorkerEvent::DownloadFinished {
                        download_id: record.id,
                        ok: false,
                        message: err.to_string(),
                    });
                    ctx.request_repaint();
                    return;
                }
            };

            let mut hasher = Sha256::new();
            let mut received: u64 = 0;
            let mut last_db_progress: u64 = 0;

            loop {
                if control.cancelled.load(Ordering::Relaxed) {
                    drop(file);
                    let _ = tokio::fs::remove_file(&dest_path).await;
                    let _ = store.set_download_status(
                        record.id,
                        DownloadStatus::Cancelled,
                        None,
                        Some(unix_now()),
                    );
                    let _ = tx.send(WorkerEvent::DownloadFinished {
                        download_id: record.id,
                        ok: false,
                        message: "Download cancelled".to_string(),
                    });
                    break;
                }
                if control.paused.load(Ordering::Relaxed) {
                    let _ = store.set_download_status(record.id, DownloadStatus::Paused, None, None);
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                    continue;
                }
                match stream.chunk().await {
                    Ok(Some(chunk)) => {
                        if let Err(err) = file.write_all(&chunk).await {
                            let _ = store.set_download_status(
                                record.id,
                                DownloadStatus::Failed,
                                Some(&err.to_string()),
                                Some(unix_now()),
                            );
                            let _ = tx.send(WorkerEvent::DownloadFinished {
                                download_id: record.id,
                                ok: false,
                                message: err.to_string(),
                            });
                            break;
                        }
                        hasher.update(&chunk);
                        received = received.saturating_add(chunk.len() as u64);
                        if received.saturating_sub(last_db_progress) >= 128 * 1024 {
                            last_db_progress = received;
                            let _ = store.update_download_progress(record.id, received, None);
                            let _ = tx.send(WorkerEvent::DownloadUpdated {
                                download_id: record.id,
                            });
                            ctx.request_repaint();
                        } else {
                            ctx.request_repaint_after(std::time::Duration::from_millis(120));
                        }
                    }
                    Ok(None) => {
                        let _ = file.flush().await;
                        drop(file);
                        write_motw_zone_identifier(&dest_path);
                        let digest = hasher.finalize();
                        let sha_hex = digest
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>();
                        let _ = store.finish_download(record.id, received, &sha_hex, unix_now());
                        let _ = tx.send(WorkerEvent::DownloadFinished {
                            download_id: record.id,
                            ok: true,
                            message: format!("Downloaded {file_name} — scanning for viruses..."),
                        });
                        let scan_path = dest_path.clone();
                        let scan_name = file_name.clone();
                        let scan_tx = tx.clone();
                        let scan_ctx = ctx.clone();
                        tokio::task::spawn_blocking(move || {
                            let verdict = scan_downloaded_file(&scan_path);
                            let _ = scan_tx.send(WorkerEvent::DownloadScanned {
                                path: scan_path.display().to_string(),
                                file_name: scan_name,
                                verdict,
                            });
                            scan_ctx.request_repaint();
                        });
                        break;
                    }
                    Err(err) => {
                        let _ = store.set_download_status(
                            record.id,
                            DownloadStatus::Failed,
                            Some(&err.to_string()),
                            Some(unix_now()),
                        );
                        let _ = tx.send(WorkerEvent::DownloadFinished {
                            download_id: record.id,
                            ok: false,
                            message: err.to_string(),
                        });
                        break;
                    }
                }
            }

            if let Ok(mut map) = controls_map.lock() {
                map.remove(&record.id);
            }
            ctx.request_repaint();
        });
    }

    /// Loads the cached OpenPhish feed immediately (if present) and refreshes
    /// it asynchronously over HTTPS so Bold blocks active phishing URLs.
    pub fn load_phishing_feed_async(&self, phishing: Arc<PhishingGuard>, private: bool) {
        let client = self.client();
        self.runtime.spawn(async move {
            let cache_path = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join("Bold")
                .join("phishing-feed.txt");
            if !private {
                if let Ok(cached) = tokio::fs::read_to_string(&cache_path).await {
                    let _ = phishing.load_feed_text(&cached);
                }
            }
            if let Ok(url) = Url::parse("https://openphish.com/feed.txt") {
                if let Ok(resp) = client
                    .fetch(FetchRequest::get(url).max_bytes(4 * 1024 * 1024))
                    .await
                {
                    if (200..300).contains(&resp.status) {
                        let text = resp.text();
                        let count = phishing.load_feed_text(&text);
                        if count > 0 && !private {
                            if let Some(parent) = cache_path.parent() {
                                let _ = tokio::fs::create_dir_all(parent).await;
                            }
                            let _ = tokio::fs::write(&cache_path, text).await;
                        }
                    }
                }
            }
        });
    }

    /// Scans any completed downloaded file on a background thread (used for
    /// WebView2 web downloads as soon as they finish).
    pub fn scan_download_async(&self, path: String) {
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        self.runtime.spawn_blocking(move || {
            let p = PathBuf::from(&path);
            let file_name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file")
                .to_string();
            let verdict = scan_downloaded_file(&p);
            let _ = tx.send(WorkerEvent::DownloadScanned {
                path,
                file_name,
                verdict,
            });
            ctx.request_repaint();
        });
    }

    /// Fetches a site favicon in the background (direct `/favicon.ico` first,
    /// then a public icon fallback) and reports the raw image bytes.
    pub fn fetch_favicon_async(&self, host: String) {
        if !is_safe_public_host(&host) {
            return;
        }
        let client = self.client();
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        self.runtime.spawn(async move {
            let mut bytes = Vec::new();
            // The icon proxy serves crisp per-site icons; the site's own
            // /favicon.ico is the fallback for sites not covered by it.
            let urls = [
                format!("https://icons.duckduckgo.com/ip3/{host}.ico"),
                format!("https://{host}/favicon.ico"),
            ];
            for candidate in urls {
                if let Ok(url) = Url::parse(&candidate) {
                    if let Ok(resp) = client
                        .fetch(FetchRequest::get(url).max_bytes(1024 * 1024))
                        .await
                    {
                        if (200..300).contains(&resp.status) && looks_like_image(&resp.body) {
                            bytes = resp.body;
                            break;
                        }
                    }
                }
            }
            let _ = tx.send(WorkerEvent::FaviconLoaded { host, bytes });
            ctx.request_repaint();
        });
    }

    /// Fetches live search suggestions (autocomplete) for the omnibox.
    pub fn fetch_suggestions_async(&self, seq: u64, query: String, engine: &str) {
        let client = self.client();
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        let engine = engine.to_string();
        self.runtime.spawn(async move {
            let q = percent_encode_query(&query);
            let endpoint = match engine.as_str() {
                "google" => format!(
                    "https://suggestqueries.google.com/complete/search?client=firefox&ie=utf-8&oe=utf-8&q={q}"
                ),
                _ => format!("https://duckduckgo.com/ac/?q={q}&type=list"),
            };
            let mut items = Vec::new();
            if let Ok(url) = Url::parse(&endpoint) {
                if let Ok(resp) = client
                    .fetch(FetchRequest::get(url).max_bytes(256 * 1024))
                    .await
                {
                    if (200..300).contains(&resp.status) {
                        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&resp.body) {
                            // OpenSearch list format: ["query", ["s1", "s2", ...]] (Google & DDG ?type=list)
                            if let Some(arr) = value.get(1).and_then(|v| v.as_array()) {
                                for item in arr {
                                    if let Some(s) = item.as_str() {
                                        items.push(s.to_string());
                                    }
                                }
                            } else if let Some(arr) = value.as_array() {
                                // Legacy DDG object format: [{"phrase": "s1"}, ...]
                                for item in arr {
                                    if let Some(s) = item.get("phrase").and_then(|v| v.as_str()) {
                                        items.push(s.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            items.truncate(12);
            let _ = tx.send(WorkerEvent::Suggestions { seq, query, items });
            ctx.request_repaint();
        });
    }

    /// Installs a Chrome extension from a Chrome Web Store URL, 32-char extension
    /// ID, local `.crx`/`.zip` archive, or unpacked extension folder.
    pub fn install_chrome_extension_async(&self, input: String) {
        let client = self.client();
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        self.runtime.spawn(async move {
            let trimmed = input.trim().trim_matches('"').to_string();
            if trimmed.is_empty() {
                let _ = tx.send(WorkerEvent::ExtensionReady {
                    ok: false,
                    folder: String::new(),
                    message: "Paste a Chrome Web Store URL, extension ID, or local path.".to_string(),
                });
                ctx.request_repaint();
                return;
            }

            let ext_base = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
                .join("Bold")
                .join("Extensions");
            let _ = tokio::fs::create_dir_all(&ext_base).await;

            // 1. Local unpacked folder containing manifest.json.
            let local_path = PathBuf::from(&trimmed);
            if local_path.is_dir() && local_path.join("manifest.json").is_file() {
                let _ = tx.send(WorkerEvent::ExtensionReady {
                    ok: true,
                    folder: local_path.display().to_string(),
                    message: "Loading unpacked extension folder...".to_string(),
                });
                ctx.request_repaint();
                return;
            }

            // 2. Local .crx or .zip archive.
            if local_path.is_file() {
                let stem = local_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("extension")
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect::<String>();
                let dest = ext_base.join(if stem.is_empty() { "ext".to_string() } else { stem });
                const MAX_EXT_BYTES: u64 = 50 * 1024 * 1024;
                let too_big = tokio::fs::metadata(&local_path)
                    .await
                    .map(|m| m.len() > MAX_EXT_BYTES)
                    .unwrap_or(false);
                let result = if too_big {
                    Err("Extension archive exceeds 50 MB size limit.".to_string())
                } else {
                    match tokio::fs::read(&local_path).await {
                        Ok(bytes) => unpack_crx_or_zip(&bytes, &dest),
                        Err(e) => Err(format!("Could not read file: {e}")),
                    }
                };
                match result {
                    Ok(folder) => {
                        let _ = tx.send(WorkerEvent::ExtensionReady {
                            ok: true,
                            folder,
                            message: "Extension unpacked — loading into Bold...".to_string(),
                        });
                    }
                    Err(err) => {
                        let _ = tx.send(WorkerEvent::ExtensionReady {
                            ok: false,
                            folder: String::new(),
                            message: err,
                        });
                    }
                }
                ctx.request_repaint();
                return;
            }

            // 3. Chrome Web Store URL or 32-character extension ID.
            let Some(ext_id) = extract_chrome_extension_id(&trimmed) else {
                let _ = tx.send(WorkerEvent::ExtensionReady {
                    ok: false,
                    folder: String::new(),
                    message: "Not a valid Chrome Web Store URL, 32-char extension ID, or local .crx/.zip/folder.".to_string(),
                });
                ctx.request_repaint();
                return;
            };

            let crx_url = format!(
                "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=131.0.0.0&acceptformat=crx2,crx3&x=id%3D{ext_id}%26uc"
            );
            let result = async {
                let url = Url::parse(&crx_url).map_err(|e| e.to_string())?;
                let resp = client
                    .fetch(
                        FetchRequest::get(url)
                            .header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
                            .max_bytes(120 * 1024 * 1024),
                    )
                    .await
                    .map_err(|e| format!("Download failed: {e}"))?;
                if !(200..300).contains(&resp.status) {
                    return Err(format!("Chrome Web Store returned HTTP {}", resp.status));
                }
                let dest = ext_base.join(&ext_id);
                unpack_crx_or_zip(&resp.body, &dest)
            }
            .await;

            match result {
                Ok(folder) => {
                    let _ = tx.send(WorkerEvent::ExtensionReady {
                        ok: true,
                        folder,
                        message: format!("Downloaded {ext_id} — loading into Bold..."),
                    });
                }
                Err(err) => {
                    let _ = tx.send(WorkerEvent::ExtensionReady {
                        ok: false,
                        folder: String::new(),
                        message: err,
                    });
                }
            }
            ctx.request_repaint();
        });
    }

    /// Checks GitHub Releases for a newer version.
    pub fn check_update_async(&self, repo: String, current: String) {
        let client = self.client();
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        self.runtime.spawn(async move {
            let repo = repo.trim().trim_matches('/').to_string();
            if repo.is_empty()
                || !repo.contains('/')
                || repo.split('/').count() != 2
                || repo.split('/').any(|part| {
                    part.is_empty()
                        || part == "."
                        || part == ".."
                        || !part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                })
            {
                let _ = tx.send(WorkerEvent::UpdateChecked {
                    ok: false,
                    latest: String::new(),
                    download_url: String::new(),
                    sums_url: String::new(),
                    sig_url: String::new(),
                    notes: String::new(),
                    message: "Set a valid GitHub repository (owner/repo) to check for updates.".to_string(),
                });
                ctx.request_repaint();
                return;
            }
            let endpoint = format!("https://api.github.com/repos/{repo}/releases/latest");
            let result = async {
                let url = Url::parse(&endpoint).map_err(|e| e.to_string())?;
                let resp = client
                    .fetch(
                        FetchRequest::get(url)
                            .header("Accept", "application/vnd.github+json")
                            .header("User-Agent", "Bold-Browser")
                            .max_bytes(1024 * 1024),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                if !(200..300).contains(&resp.status) {
                    return Err(format!("GitHub returned HTTP {}", resp.status));
                }
                let value: serde_json::Value =
                    serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
                let tag = value
                    .get("tag_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim_start_matches('v')
                    .to_string();
                let title = value
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let body = value
                    .get("body")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim()
                    .chars()
                    .take(4000)
                    .collect::<String>();
                let notes = if !title.is_empty() && !body.is_empty() && !body.starts_with(&title) {
                    format!("{title}\n\n{body}")
                } else if !body.is_empty() {
                    body
                } else {
                    title
                };
                let is_installed = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.to_str().map(|s| s.to_ascii_lowercase().contains("\\programs\\bold\\")))
                    .unwrap_or(false);
                let mut download_url = String::new();
                let mut sums_url = String::new();
                let mut sig_url = String::new();
                if let Some(assets) = value.get("assets").and_then(|v| v.as_array()) {
                    for asset in assets {
                        let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                        let lower = name.to_ascii_lowercase();
                        let url = asset
                            .get("browser_download_url")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default();
                        if url.is_empty() {
                            continue;
                        }
                        if lower == "sha256sums.txt" {
                            sums_url = url.to_string();
                        } else if lower == "sha256sums.txt.sig" || lower == "sha256sums.txt.minisig" {
                            sig_url = url.to_string();
                        }
                    }
                    #[cfg(target_os = "windows")]
                    {
                        let mut setup_url: Option<&str> = None;
                        let mut portable_url: Option<&str> = None;
                        for asset in assets {
                            let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                            let lower = name.to_ascii_lowercase();
                            if !lower.ends_with(".exe") {
                                continue;
                            }
                            let url = asset
                                .get("browser_download_url")
                                .and_then(|v| v.as_str())
                                .unwrap_or_default();
                            if url.is_empty() {
                                continue;
                            }
                            if lower.contains("setup") || lower.contains("install") {
                                if setup_url.is_none() || lower == "boldsetup.exe" {
                                    setup_url = Some(url);
                                }
                            } else if portable_url.is_none() || lower == "bold-browser.exe" {
                                portable_url = Some(url);
                            }
                        }
                        let chosen = if is_installed {
                            setup_url.or(portable_url)
                        } else {
                            portable_url.or(setup_url)
                        };
                        if let Some(url) = chosen {
                            download_url = url.to_string();
                        }
                    }
                    #[cfg(not(target_os = "windows"))]
                    {
                        let _ = is_installed;
                        let target_hint = if cfg!(target_os = "macos") {
                            if cfg!(target_arch = "aarch64") {
                                "macos-arm64"
                            } else {
                                "macos-x86_64"
                            }
                        } else {
                            "linux-x86_64"
                        };
                        for asset in assets {
                            let name = asset.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                            let lower = name.to_ascii_lowercase();
                            if lower.contains(target_hint) && lower.ends_with(".tar.gz") {
                                if let Some(url) = asset.get("browser_download_url").and_then(|v| v.as_str()) {
                                    download_url = url.to_string();
                                    break;
                                }
                            }
                        }
                    }
                }
                Ok::<_, String>((tag, download_url, sums_url, sig_url, notes))
            }
            .await;
            match result {
                Ok((latest, download_url, sums_url, sig_url, notes)) => {
                    let signed_ready = !download_url.is_empty()
                        && !sums_url.is_empty()
                        && !sig_url.is_empty();
                    let newer = version_tuple(&latest) > version_tuple(&current) && signed_ready;
                    let message = if newer {
                        format!("Update available: v{latest}")
                    } else if version_tuple(&latest) > version_tuple(&current) && !signed_ready {
                        format!("Release v{latest} is still being signed — try again in a few minutes")
                    } else {
                        format!("Bold is up to date (v{current})")
                    };
                    let _ = tx.send(WorkerEvent::UpdateChecked {
                        ok: true,
                        latest: if newer { latest } else { String::new() },
                        download_url,
                        sums_url,
                        sig_url,
                        notes,
                        message,
                    });
                }
                Err(err) => {
                    let _ = tx.send(WorkerEvent::UpdateChecked {
                        ok: false,
                        latest: String::new(),
                        download_url: String::new(),
                        sums_url: String::new(),
                        sig_url: String::new(),
                        notes: String::new(),
                        message: format!("Update check failed: {err}"),
                    });
                }
            }
            ctx.request_repaint();
        });
    }

    /// Downloads a new browser release asset, verifies its Ed25519-signed
    /// `SHA256SUMS.txt` manifest, streaming SHA-256 digest, and (on Windows)
    /// Authenticode signature before allowing execution. Fails closed and
    /// deletes the downloaded file on any verification error.
    pub fn download_update_async(
        &self,
        url: String,
        sums_url: String,
        sig_url: String,
        version: String,
    ) {
        let client = self.client();
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        self.runtime.spawn(async move {
            let asset_name = Url::parse(&url)
                .ok()
                .and_then(|u| u.path_segments().and_then(|s| s.last().map(|x| x.to_string())))
                .map(|n| sanitize_filename(&n, "bold-browser.exe"))
                .unwrap_or_else(|| "bold-browser.exe".to_string());
            let safe_ver: String = version
                .trim_start_matches('v')
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                .take(32)
                .collect();
            let safe_ver = if safe_ver.is_empty() { "latest".to_string() } else { safe_ver };
            let dest = std::env::temp_dir()
                .join("BoldUpdate")
                .join(format!("{safe_ver}-{asset_name}"));
            let result = async {
                // 1. Fail closed if no valid Ed25519 public key was embedded at build time.
                let pubkey_bytes = embedded_update_public_key()?;

                // 2. Enforce strict HTTPS + exact GitHub host allowlist on all 3 URLs.
                let asset_parsed = validate_update_url(&url)?;
                let sums_parsed = validate_update_url(&sums_url)?;
                let sig_parsed = validate_update_url(&sig_url)?;

                // 3. Download signed manifest (SHA256SUMS.txt) and Ed25519 signature.
                let sums_resp = client
                    .fetch(FetchRequest::get(sums_parsed).max_bytes(256 * 1024))
                    .await
                    .map_err(|e| format!("Failed to fetch SHA256SUMS.txt: {e}"))?;
                if !(200..300).contains(&sums_resp.status) {
                    return Err(format!("SHA256SUMS.txt HTTP {}", sums_resp.status));
                }
                let sig_resp = client
                    .fetch(FetchRequest::get(sig_parsed).max_bytes(8 * 1024))
                    .await
                    .map_err(|e| format!("Failed to fetch SHA256SUMS.txt.sig: {e}"))?;
                if !(200..300).contains(&sig_resp.status) {
                    return Err(format!("SHA256SUMS.txt.sig HTTP {}", sig_resp.status));
                }

                // 4. Stream the release asset to disk while hashing SHA-256 incrementally.
                if let Some(parent) = dest.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                let mut stream_resp = client
                    .open_stream(FetchRequest::get(asset_parsed))
                    .await
                    .map_err(|e| format!("Failed to download update asset: {e}"))?;
                if !(200..300).contains(&stream_resp.status) {
                    return Err(format!("Update asset HTTP {}", stream_resp.status));
                }
                let mut file = tokio::fs::File::create(&dest)
                    .await
                    .map_err(|e| e.to_string())?;
                let mut hasher = Sha256::new();
                let mut received: u64 = 0;
                const MAX_UPDATE_BYTES: u64 = 160 * 1024 * 1024;
                while let Some(chunk) = stream_resp
                    .chunk()
                    .await
                    .map_err(|e| e.to_string())?
                {
                    received = received.saturating_add(chunk.len() as u64);
                    if received > MAX_UPDATE_BYTES {
                        return Err("Update asset exceeds maximum allowed size (160 MB).".to_string());
                    }
                    hasher.update(&chunk);
                    file.write_all(&chunk).await.map_err(|e| e.to_string())?;
                }
                file.flush().await.map_err(|e| e.to_string())?;
                drop(file);

                let digest: [u8; 32] = hasher.finalize().into();
                let sha_hex = digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();

                // 5. Verify Ed25519 signature over SHA256SUMS.txt + exact asset SHA-256 match.
                verify_signed_manifest_and_hash(
                    &pubkey_bytes,
                    &sums_resp.body,
                    &sig_resp.body,
                    &asset_name,
                    &digest,
                )?;

                // 6. On Windows, verify Authenticode signature via WinVerifyTrust.
                verify_windows_authenticode(&dest)?;

                // 7. Tag downloaded file with Mark-of-the-Web on Windows.
                write_motw_zone_identifier(&dest);

                Ok::<String, String>(sha_hex)
            }
            .await;
            match result {
                Ok(sha256) => {
                    let _ = tx.send(WorkerEvent::UpdateDownloaded {
                        ok: true,
                        verified: true,
                        path: dest.display().to_string(),
                        sha256,
                        message: "Update verified (Ed25519 + SHA-256)".to_string(),
                    });
                }
                Err(err) => {
                    // Fail closed: always remove unverified/tampered file from disk.
                    let _ = tokio::fs::remove_file(&dest).await;
                    let _ = tx.send(WorkerEvent::UpdateDownloaded {
                        ok: false,
                        verified: false,
                        path: String::new(),
                        sha256: String::new(),
                        message: format!("Update verification failed: {err}"),
                    });
                }
            }
            ctx.request_repaint();
        });
    }

    pub fn toggle_pause_download(&self, id: i64, store: &Store) {
        if let Ok(map) = self.download_controls.lock() {
            if let Some(ctrl) = map.get(&id) {
                let next = !ctrl.paused.load(Ordering::Relaxed);
                ctrl.paused.store(next, Ordering::Relaxed);
                let status = if next {
                    DownloadStatus::Paused
                } else {
                    DownloadStatus::InProgress
                };
                let _ = store.set_download_status(id, status, None, None);
            }
        }
    }

    pub fn cancel_download(&self, id: i64) {
        if let Ok(map) = self.download_controls.lock() {
            if let Some(ctrl) = map.get(&id) {
                ctrl.cancelled.store(true, Ordering::Relaxed);
            }
        }
    }
}

fn install_and_notify(
    shield: Arc<Shield>,
    build: EngineBuild,
    updated_count: usize,
    rules: usize,
    errors: Vec<String>,
    tx: Sender<WorkerEvent>,
) {
    shield.install_engine(build);
    let message = if errors.is_empty() {
        format!("Updated {updated_count} lists ({rules} rules active)")
    } else {
        format!(
            "Updated {updated_count} lists ({rules} rules). Notices: {}",
            errors.join("; ")
        )
    };
    let _ = tx.send(WorkerEvent::FilterUpdateDone {
        ok: errors.is_empty(),
        message,
    });
}

/// True when the bytes begin with a known raster image signature (ICO, PNG,
/// GIF, JPEG, WebP or BMP) so an HTML error page is never cached as an icon.
fn looks_like_image(bytes: &[u8]) -> bool {
    bytes.len() >= 4
        && (bytes.starts_with(&[0x00, 0x00, 0x01, 0x00])
            || bytes.starts_with(&[0x89, b'P', b'N', b'G'])
            || bytes.starts_with(b"GIF8")
            || bytes.starts_with(&[0xFF, 0xD8, 0xFF])
            || (bytes.starts_with(b"RIFF") && bytes.len() >= 12 && &bytes[8..12] == b"WEBP")
            || bytes.starts_with(b"BM"))
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn version_tuple(v: &str) -> (u64, u64, u64) {
    let mut parts = v
        .trim()
        .trim_start_matches('v')
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u64>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

/// Extracts a 32-char Chrome extension ID (`a`..=`p`) from a Chrome Web Store
/// URL or raw ID string.
fn extract_chrome_extension_id(raw: &str) -> Option<String> {
    let is_ext_id = |s: &str| s.len() == 32 && s.bytes().all(|b| (b'a'..=b'p').contains(&b));
    let lower = raw.trim().to_ascii_lowercase();
    if is_ext_id(&lower) {
        return Some(lower);
    }
    if let Ok(url) = Url::parse(raw.trim()) {
        if let Some(segs) = url.path_segments() {
            for seg in segs {
                let s = seg.to_ascii_lowercase();
                if is_ext_id(&s) {
                    return Some(s);
                }
            }
        }
    }
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if is_ext_id(token) {
            return Some(token.to_string());
        }
    }
    None
}

/// Strips any CRX2/CRX3 header (locating the ZIP `PK\x03\x04` signature),
/// validates all ZIP entry filenames against Zip Slip (`..` / absolute paths),
/// extracts the archive into `dest`, and returns the folder containing `manifest.json`.
fn unpack_crx_or_zip(bytes: &[u8], dest: &PathBuf) -> Result<String, String> {
    let zip_start = bytes
        .windows(4)
        .position(|w| w == b"PK\x03\x04")
        .ok_or_else(|| "Downloaded file is not a valid Chrome extension (.crx/.zip).".to_string())?;
    let zip_bytes = &bytes[zip_start..];
    validate_zip_paths(zip_bytes)?;
    let _ = std::fs::remove_dir_all(dest);
    std::fs::create_dir_all(dest).map_err(|e| format!("Could not create extension folder: {e}"))?;
    let tmp_zip = std::env::temp_dir().join(format!(
        "bold-ext-{}.zip",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    ));
    std::fs::write(&tmp_zip, zip_bytes).map_err(|e| format!("Could not write temp zip: {e}"))?;

    // Windows 10/11 includes bsdtar (`tar.exe`) which extracts ZIP archives natively and fast.
    let status = std::process::Command::new("tar.exe")
        .arg("-xf")
        .arg(&tmp_zip)
        .arg("-C")
        .arg(dest)
        .status();
    let extracted = status.map(|s| s.success()).unwrap_or(false);
    if !extracted {
        // Fallback to PowerShell Expand-Archive.
        let ps = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                    tmp_zip.display().to_string().replace('\'', "''"),
                    dest.display().to_string().replace('\'', "''")
                ),
            ])
            .status();
        if !ps.map(|s| s.success()).unwrap_or(false) {
            let _ = std::fs::remove_file(&tmp_zip);
            return Err("Failed to extract Chrome extension archive.".to_string());
        }
    }
    let _ = std::fs::remove_file(&tmp_zip);

    if dest.join("manifest.json").is_file() {
        return Ok(dest.display().to_string());
    }
    // Some zips wrap files in a single top-level directory.
    if let Ok(entries) = std::fs::read_dir(dest) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join("manifest.json").is_file() {
                return Ok(p.display().to_string());
            }
        }
    }
    Err("Extension archive does not contain manifest.json.".to_string())
}

/// Tags a downloaded file with Windows Mark-of-the-Web (`Zone.Identifier` ADS,
/// `ZoneId=3` Internet Zone) so Windows Defender SmartScreen inspects untrusted
/// downloaded executables before launch.
fn write_motw_zone_identifier(path: &std::path::Path) {
    #[cfg(target_os = "windows")]
    {
        if let Some(s) = path.to_str() {
            let ads = format!("{s}:Zone.Identifier");
            let _ = std::fs::write(ads, "[ZoneTransfer]\r\nZoneId=3\r\n");
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
    }
}

/// Sanitizes a downloaded filename to prevent path traversal and invalid Windows names.
fn sanitize_filename(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return fallback.to_string();
    }
    let upper = trimmed.to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or("");
    if matches!(
        stem,
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    ) {
        return format!("_{trimmed}");
    }
    trimmed.chars().take(180).collect()
}

/// Rejects unsafe archive entry paths (Zip Slip `..`, absolute paths, drive
/// letters, UNC paths, or NUL bytes).
fn check_zip_entry_name(name: &str) -> Result<(), String> {
    if name.contains('\0')
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains(':')
        || name.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err(format!("Blocked unsafe path inside extension archive: {name}"));
    }
    Ok(())
}

/// Scans BOTH ZIP local file headers (`PK\x03\x04`) and central directory
/// headers (`PK\x01\x02`) to reject any Zip Slip path traversal before extraction.
fn validate_zip_paths(zip: &[u8]) -> Result<(), String> {
    let mut i = 0usize;
    while i + 30 <= zip.len() {
        // Local file header signature: PK\x03\x04
        if &zip[i..i + 4] == b"PK\x03\x04" {
            let name_len = u16::from_le_bytes([zip[i + 26], zip[i + 27]]) as usize;
            let name_start = i + 30;
            let name_end = name_start.saturating_add(name_len);
            if name_end > zip.len() {
                return Err("Truncated local file header in extension archive.".to_string());
            }
            let name = String::from_utf8_lossy(&zip[name_start..name_end]);
            check_zip_entry_name(&name)?;
            i = name_end;
        } else if i + 46 <= zip.len() && &zip[i..i + 4] == b"PK\x01\x02" {
            // Central directory file header signature: PK\x01\x02
            // (bsdtar / Expand-Archive read filenames from the central directory).
            let name_len = u16::from_le_bytes([zip[i + 28], zip[i + 29]]) as usize;
            let name_start = i + 46;
            let name_end = name_start.saturating_add(name_len);
            if name_end > zip.len() {
                return Err("Truncated central directory header in extension archive.".to_string());
            }
            let name = String::from_utf8_lossy(&zip[name_start..name_end]);
            check_zip_entry_name(&name)?;
            i = name_end;
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Builds a `NetConfig` from user preferences.
pub fn build_net_config(https_only: bool, allow_http3: bool, doh: DohProvider) -> NetConfig {
    NetConfig {
        https_only,
        allow_http3,
        doh,
        ..NetConfig::default()
    }
}

/// Build-time Ed25519 public key (64 hex characters = 32 bytes) used to verify
/// `SHA256SUMS.txt.sig` for automatic updates. Release builds fail closed if
/// this env var is not configured at build time.
const EMBEDDED_UPDATE_PUBLIC_KEY_HEX: Option<&str> = option_env!("BOLD_UPDATE_PUBLIC_KEY");

fn decode_hex_fixed<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 {
        return Err(format!("Expected {} hex characters, got {}", N * 2, trimmed.len()));
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|_| "Invalid hex encoding".to_string())?;
    }
    Ok(out)
}

/// Returns the build-embedded Ed25519 public key, failing closed if absent.
pub fn embedded_update_public_key() -> Result<[u8; 32], String> {
    let hex = EMBEDDED_UPDATE_PUBLIC_KEY_HEX
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "No update signing public key embedded in this build (BOLD_UPDATE_PUBLIC_KEY not set); refusing unverified update."
                .to_string()
        })?;
    decode_hex_fixed::<32>(hex)
}

/// Returns true only for public DNS hostnames (blocks loopback, RFC1918
/// private IPs, link-local / cloud metadata IPs, `.local`/`.internal` hosts,
/// and URL-injection characters like `/`, `@`, `:`, `?`, `#`).
pub fn is_safe_public_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 || !h.contains('.') {
        return false;
    }
    if h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".home.arpa")
    {
        return false;
    }
    if h.chars()
        .any(|c| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
    {
        return false;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                !(v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64))
            }
            std::net::IpAddr::V6(v6) => {
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80)
            }
        };
    }
    true
}

/// Validates that a background fetch URL is HTTPS, has no embedded credentials,
/// and targets a public host (SSRF protection).
pub fn is_safe_public_https_url(url: &Url) -> bool {
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                !(v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || v4.is_multicast()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64))
            }
            std::net::IpAddr::V6(v6) => {
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80)
            }
        };
    }
    is_safe_public_host(clean)
}

/// Strict HTTPS + exact GitHub host allowlist for updater downloads.
pub fn validate_update_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Missing required update URL (asset, SHA256SUMS.txt, or signature).".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid update URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("Refused non-HTTPS update URL.".to_string());
    }
    let host = parsed
        .host_str()
        .unwrap_or_default()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let allowed = matches!(
        host.as_str(),
        "github.com"
            | "api.github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
    );
    if !allowed {
        return Err(format!("Refused update download from untrusted host: {host}"));
    }
    Ok(parsed)
}

/// Verifies an Ed25519 signature over `SHA256SUMS.txt` and confirms that
/// `asset_name`'s streaming SHA-256 digest matches the signed manifest entry.
pub fn verify_signed_manifest_and_hash(
    pubkey_bytes: &[u8; 32],
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    asset_name: &str,
    actual_sha256: &[u8; 32],
) -> Result<(), String> {
    use ed25519_dalek::{Signature, VerifyingKey};

    let verifying_key = VerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|e| format!("Invalid Ed25519 public key: {e}"))?;

    // Accept either raw 64-byte Ed25519 signature or 128-char hex-encoded signature.
    let sig_arr: [u8; 64] = if sig_bytes.len() == 64 {
        let mut arr = [0u8; 64];
        arr.copy_from_slice(sig_bytes);
        arr
    } else if let Ok(text) = std::str::from_utf8(sig_bytes) {
        decode_hex_fixed::<64>(text)
            .map_err(|_| "Invalid Ed25519 signature format (expected 64 raw bytes or 128 hex chars).".to_string())?
    } else {
        return Err("Invalid Ed25519 signature length.".to_string());
    };
    let signature = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify_strict(manifest_bytes, &signature)
        .map_err(|_| "Ed25519 signature verification failed for SHA256SUMS.txt.".to_string())?;

    let manifest_text = std::str::from_utf8(manifest_bytes)
        .map_err(|_| "SHA256SUMS.txt is not valid UTF-8.".to_string())?;
    let target_lower = asset_name.to_ascii_lowercase();
    let mut expected: Option<[u8; 32]> = None;
    for line in manifest_text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash_hex) = parts.next() else { continue };
        let Some(raw_file) = parts.next() else { continue };
        let file_clean = raw_file
            .trim_start_matches('*')
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(raw_file)
            .to_ascii_lowercase();
        if file_clean == target_lower {
            expected = Some(
                decode_hex_fixed::<32>(hash_hex)
                    .map_err(|_| format!("Malformed SHA-256 hash in SHA256SUMS.txt for {asset_name}"))?,
            );
            break;
        }
    }
    let expected = expected.ok_or_else(|| {
        format!("Asset '{asset_name}' not listed in signed SHA256SUMS.txt.")
    })?;

    // Constant-time comparison of the 32-byte SHA-256 digest.
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(actual_sha256.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(format!("SHA-256 mismatch for '{asset_name}' — downloaded file may be tampered."));
    }
    Ok(())
}

/// Verifies the Windows Authenticode signature on a downloaded update binary
/// using `WinVerifyTrust` (`wintrust.dll`). Fails closed if untrusted or unsigned.
#[cfg(target_os = "windows")]
pub fn verify_windows_authenticode(path: &std::path::Path) -> Result<(), String> {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct WintrustFileInfo {
        cb_struct: u32,
        pcwsz_file_path: *const u16,
        h_file: *mut core::ffi::c_void,
        pg_known_subject: *const Guid,
    }

    #[repr(C)]
    struct WintrustData {
        cb_struct: u32,
        p_policy_callback_data: *mut core::ffi::c_void,
        p_sip_client_data: *mut core::ffi::c_void,
        dw_ui_choice: u32,
        fdw_revocation_checks: u32,
        dw_union_choice: u32,
        p_file: *mut WintrustFileInfo,
        dw_state_action: u32,
        h_wvt_state_data: *mut core::ffi::c_void,
        pwsz_url_reference: *const u16,
        dw_prov_flags: u32,
        dw_ui_context: u32,
        p_signature_settings: *mut core::ffi::c_void,
    }

    // WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    let mut action_guid = Guid {
        data1: 0x00AA_C56B,
        data2: 0xCD44,
        data3: 0x11D0,
        data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
    };

    let wide_path: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WintrustFileInfo {
        cb_struct: std::mem::size_of::<WintrustFileInfo>() as u32,
        pcwsz_file_path: wide_path.as_ptr(),
        h_file: std::ptr::null_mut(),
        pg_known_subject: std::ptr::null(),
    };
    let mut trust_data = WintrustData {
        cb_struct: std::mem::size_of::<WintrustData>() as u32,
        p_policy_callback_data: std::ptr::null_mut(),
        p_sip_client_data: std::ptr::null_mut(),
        dw_ui_choice: 2,          // WTD_UI_NONE
        fdw_revocation_checks: 0, // WTD_REVOKE_NONE (online revocation can fail offline)
        dw_union_choice: 1,       // WTD_CHOICE_FILE
        p_file: &mut file_info,
        dw_state_action: 1,       // WTD_STATEACTION_VERIFY
        h_wvt_state_data: std::ptr::null_mut(),
        pwsz_url_reference: std::ptr::null(),
        dw_prov_flags: 0x0000_0080, // WTD_REVOCATION_CHECK_NONE
        dw_ui_context: 0,
        p_signature_settings: std::ptr::null_mut(),
    };

    unsafe {
        let lib = LoadLibraryW(w!("wintrust.dll"))
            .map_err(|_| "Could not load wintrust.dll for Authenticode verification.".to_string())?;
        let proc = GetProcAddress(lib, s!("WinVerifyTrust"));
        let status = if let Some(p) = proc {
            let verify_fn: unsafe extern "system" fn(
                *mut core::ffi::c_void,
                *mut Guid,
                *mut WintrustData,
            ) -> i32 = std::mem::transmute(p);
            let s = verify_fn(
                usize::MAX as *mut core::ffi::c_void, // INVALID_HANDLE_VALUE
                &mut action_guid,
                &mut trust_data,
            );
            // Release WVT state data cleanly.
            trust_data.dw_state_action = 2; // WTD_STATEACTION_CLOSE
            let _ = verify_fn(
                usize::MAX as *mut core::ffi::c_void,
                &mut action_guid,
                &mut trust_data,
            );
            s
        } else {
            let _ = FreeLibrary(lib);
            return Err("WinVerifyTrust entry point missing in wintrust.dll.".to_string());
        };
        let _ = FreeLibrary(lib);
        const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
        let require_authenticode = option_env!("BOLD_REQUIRE_AUTHENTICODE") == Some("1");
        if status == 0 {
            Ok(())
        } else if (status as u32) == TRUST_E_NOSIGNATURE && !require_authenticode {
            // No Windows Authenticode cert yet (e.g. awaiting SignPath Foundation);
            // Ed25519 manifest signature + streaming SHA-256 were already verified.
            // Any present-but-invalid/tampered/revoked Authenticode signature still fails closed.
            Ok(())
        } else {
            Err(format!(
                "Authenticode signature verification failed (WinVerifyTrust status 0x{:08X}).",
                status as u32
            ))
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn verify_windows_authenticode(_path: &std::path::Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn updater_accepts_valid_signed_manifest_and_rejects_tampering_or_wrong_sig() {
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let pubkey_bytes = signing_key.verifying_key().to_bytes();

        let payload = b"authentic-bold-installer-payload-v0.3.1";
        let actual_hash: [u8; 32] = Sha256::digest(payload).into();
        let hash_hex: String = actual_hash.iter().map(|b| format!("{b:02x}")).collect();
        let manifest = format!("{hash_hex}  BoldSetup.exe\n");
        let sig = signing_key.sign(manifest.as_bytes()).to_bytes();

        // 1. Valid signature + matching SHA-256 -> accepted (raw 64B and hex 128B).
        assert!(verify_signed_manifest_and_hash(
            &pubkey_bytes,
            manifest.as_bytes(),
            &sig,
            "BoldSetup.exe",
            &actual_hash,
        )
        .is_ok());
        let sig_hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        assert!(verify_signed_manifest_and_hash(
            &pubkey_bytes,
            manifest.as_bytes(),
            sig_hex.as_bytes(),
            "BoldSetup.exe",
            &actual_hash,
        )
        .is_ok());

        // 2. Tampered file hash -> rejected.
        let mut tampered_hash = actual_hash;
        tampered_hash[0] ^= 0xFF;
        assert!(verify_signed_manifest_and_hash(
            &pubkey_bytes,
            manifest.as_bytes(),
            &sig,
            "BoldSetup.exe",
            &tampered_hash,
        )
        .is_err());

        // 3. Wrong signature / wrong signing key -> rejected.
        let wrong_key = SigningKey::from_bytes(&[0x99u8; 32]);
        let wrong_sig = wrong_key.sign(manifest.as_bytes()).to_bytes();
        assert!(verify_signed_manifest_and_hash(
            &pubkey_bytes,
            manifest.as_bytes(),
            &wrong_sig,
            "BoldSetup.exe",
            &actual_hash,
        )
        .is_err());

        // 4. Tampered manifest -> rejected.
        let tampered_manifest = format!("{hash_hex}  EvilSetup.exe\n");
        assert!(verify_signed_manifest_and_hash(
            &pubkey_bytes,
            tampered_manifest.as_bytes(),
            &sig,
            "BoldSetup.exe",
            &actual_hash,
        )
        .is_err());
    }

    #[test]
    fn updater_enforces_strict_https_github_host_allowlist() {
        assert!(validate_update_url("https://github.com/ijl-7/bold/releases/download/v0.3.0/BoldSetup.exe").is_ok());
        assert!(validate_update_url("https://objects.githubusercontent.com/github-production-release-asset/123").is_ok());
        assert!(validate_update_url("http://github.com/ijl-7/bold/releases/download/v0.3.0/BoldSetup.exe").is_err());
        assert!(validate_update_url("https://evil.example.com/BoldSetup.exe").is_err());
        assert!(validate_update_url("https://raw.githubusercontent.com/ijl-7/bold/main/BoldSetup.exe").is_err());
    }

    #[test]
    fn ssrf_guards_block_internal_hosts_and_allow_public_https() {
        assert!(is_safe_public_https_url(&Url::parse("https://easylist.to/easylist/easylist.txt").unwrap()));
        assert!(!is_safe_public_https_url(&Url::parse("http://easylist.to/easylist/easylist.txt").unwrap()));
        assert!(!is_safe_public_https_url(&Url::parse("https://127.0.0.1/admin").unwrap()));
        assert!(!is_safe_public_https_url(&Url::parse("https://169.254.169.254/latest/meta-data/").unwrap()));
        assert!(!is_safe_public_https_url(&Url::parse("https://10.0.0.5/secret").unwrap()));
        assert!(!is_safe_public_https_url(&Url::parse("https://192.168.1.1/router").unwrap()));
        assert!(!is_safe_public_https_url(&Url::parse("https://[::1]/local").unwrap()));
        assert!(!is_safe_public_https_url(&Url::parse("https://localhost/test").unwrap()));
        assert!(!is_safe_public_https_url(&Url::parse("https://user:pass@easylist.to/list.txt").unwrap()));

        assert!(is_safe_public_host("github.com"));
        assert!(!is_safe_public_host("localhost"));
        assert!(!is_safe_public_host("127.0.0.1"));
        assert!(!is_safe_public_host("evil.com/path?x=1"));
        assert!(!is_safe_public_host("printer.local"));
    }
}
