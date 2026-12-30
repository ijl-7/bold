//! The shield: one object that applies every privacy control to a request.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use adblock::request::Request as AdblockRequest;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::cname::{inspect_cnames, CnameMatch};
use crate::cookies::{registrable_domain, Cookie, CookieJar, CookiePolicy, CookieVerdict};
use crate::error::ShieldError;
use crate::hardening::{hardening_script, HardeningOptions};
use crate::lists::{baseline_source, compile_engine, EngineBuild, EngineInfo, FilterSource, ListMeta};
use crate::referrer::{referrer_for, ReferrerPolicy};
use crate::tracking::strip_tracking_params;

/// Download speed assumed when converting blocked bytes into a time estimate.
/// The figure is deliberately modest (512 KiB/s, roughly a slow 4G connection)
/// so the dashboard does not overstate savings.
pub const ASSUMED_DOWNLOAD_BYTES_PER_SECOND: u64 = 512 * 1024;

/// Privacy controls. Everything is on by default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShieldConfig {
    /// Master switch. When off, every request is allowed untouched.
    pub enabled: bool,
    /// Apply filter lists and cosmetic hiding.
    pub block_ads: bool,
    /// Strip `utm_*`, `fbclid`, `gclid` and similar parameters.
    pub strip_tracking_params: bool,
    /// Drop cookies set by other sites.
    pub block_third_party_cookies: bool,
    /// Key other sites' cookies by the top-level site.
    pub partition_storage: bool,
    /// Perturb Canvas, WebGL, Audio, Navigator and font probing.
    pub fingerprint_hardening: bool,
    /// Remove `RTCPeerConnection` so WebRTC cannot reveal local addresses.
    pub block_webrtc: bool,
    /// Block requests whose DNS chain points at a known tracker.
    pub cname_blocking: bool,
    /// How much address information is shared with the next request.
    pub referrer: ReferrerPolicy,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_ads: true,
            strip_tracking_params: true,
            block_third_party_cookies: true,
            partition_storage: true,
            fingerprint_hardening: true,
            block_webrtc: true,
            cname_blocking: true,
            referrer: ReferrerPolicy::Strict,
        }
    }
}

/// What kind of resource a request is for. The type is passed to the filter
/// engine so `$script`, `$image` and similar options match correctly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceType {
    Document,
    Script,
    Stylesheet,
    Image,
    Font,
    Media,
    XmlHttpRequest,
    Subdocument,
    WebSocket,
    Other,
}

impl ResourceType {
    pub const ALL: [ResourceType; 10] = [
        Self::Document,
        Self::Script,
        Self::Stylesheet,
        Self::Image,
        Self::Font,
        Self::Media,
        Self::XmlHttpRequest,
        Self::Subdocument,
        Self::WebSocket,
        Self::Other,
    ];

    /// The request type string expected by adblock-rust.
    pub fn adblock_type(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Script => "script",
            Self::Stylesheet => "stylesheet",
            Self::Image => "image",
            Self::Font => "font",
            Self::Media => "media",
            Self::XmlHttpRequest => "xmlhttprequest",
            Self::Subdocument => "sub_frame",
            Self::WebSocket => "websocket",
            Self::Other => "other",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Document => "Document",
            Self::Script => "Script",
            Self::Stylesheet => "Stylesheet",
            Self::Image => "Image",
            Self::Font => "Font",
            Self::Media => "Media",
            Self::XmlHttpRequest => "XHR",
            Self::Subdocument => "Frame",
            Self::WebSocket => "WebSocket",
            Self::Other => "Other",
        }
    }

    /// Conservative average size used to estimate bytes saved when a request is
    /// blocked before any response arrives.
    pub fn estimated_bytes(self) -> u64 {
        const KIB: u64 = 1024;
        match self {
            Self::Document => 64 * KIB,
            Self::Script => 48 * KIB,
            Self::Stylesheet => 12 * KIB,
            Self::Image => 24 * KIB,
            Self::Font => 24 * KIB,
            Self::Media => 512 * KIB,
            Self::XmlHttpRequest => 8 * KIB,
            Self::Subdocument => 96 * KIB,
            Self::WebSocket => 4 * KIB,
            Self::Other => 16 * KIB,
        }
    }

    /// Maps a Content-Type or resource hint to a resource type.
    pub fn from_mime(mime: &str, destination: &str) -> Self {
        match destination {
            "document" => return Self::Document,
            "script" => return Self::Script,
            "style" => return Self::Stylesheet,
            "iframe" | "frame" => return Self::Subdocument,
            "font" => return Self::Font,
            "audio" | "video" => return Self::Media,
            _ => {}
        }
        let mime = mime.to_ascii_lowercase();
        if mime.starts_with("text/css") {
            Self::Stylesheet
        } else if mime.contains("javascript") || mime.contains("ecmascript") {
            Self::Script
        } else if mime.starts_with("image/") {
            Self::Image
        } else if mime.starts_with("font/") || mime.contains("font-") {
            Self::Font
        } else if mime.starts_with("audio/") || mime.starts_with("video/") {
            Self::Media
        } else if mime.contains("json") || mime.starts_with("text/plain") {
            Self::XmlHttpRequest
        } else {
            Self::Other
        }
    }
}

/// A request waiting for a shield decision.
#[derive(Clone, Debug)]
pub struct ShieldRequest {
    pub url: Url,
    pub source_url: Url,
    pub resource_type: ResourceType,
    pub method: String,
}

impl ShieldRequest {
    pub fn get(url: Url, source_url: Url, resource_type: ResourceType) -> Self {
        Self {
            url,
            source_url,
            resource_type,
            method: "GET".to_string(),
        }
    }

    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.method = method.into();
        self
    }
}

/// Why a request was blocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockReason {
    /// A rule from a filter list matched.
    FilterList,
    /// The request host resolved through a CNAME to a known tracker.
    CnameCloaking,
}

impl BlockReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::FilterList => "Filter list",
            Self::CnameCloaking => "CNAME tracker",
        }
    }
}

/// The outcome of evaluating a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Send the request as-is.
    Allowed,
    /// Send the request to a different URL after removing tracking data.
    Rewritten {
        url: Url,
        removed_params: Vec<String>,
        rule: Option<String>,
    },
    /// Do not send the request.
    Blocked {
        reason: BlockReason,
        /// The matching filter rule, when the engine was built with debug
        /// info and a rule matched.
        rule: Option<String>,
        /// The host or CNAME that triggered the block.
        matched_on: Option<String>,
    },
}

impl Decision {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }

    pub fn is_rewritten(&self) -> bool {
        matches!(self, Self::Rewritten { .. })
    }

    /// The URL that should actually be requested.
    pub fn final_url<'a>(&'a self, original: &'a Url) -> &'a Url {
        match self {
            Self::Rewritten { url, .. } => url,
            _ => original,
        }
    }
}

/// Cosmetic filtering result for a parsed page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CosmeticResult {
    /// Selectors whose matching elements should be hidden.
    pub hide_selectors: Vec<String>,
    /// Scriptlet code supplied by filter lists (may be empty).
    pub injected_script: String,
    /// True when generic hiding is excepted on this page.
    pub generichide: bool,
}

impl CosmeticResult {
    pub fn is_empty(&self) -> bool {
        self.hide_selectors.is_empty() && self.injected_script.is_empty()
    }
}

/// Counters shown in the dashboard and DevTools.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldSnapshot {
    pub blocked: u64,
    pub allowed: u64,
    pub rewritten: u64,
    /// Estimated bytes never downloaded because requests were blocked.
    pub estimated_bytes_saved: u64,
    /// Estimated time saved, derived from `estimated_bytes_saved` at
    /// [`ASSUMED_DOWNLOAD_BYTES_PER_SECOND`].
    pub estimated_ms_saved: u64,
    /// Third-party cookies refused since the shield was created.
    pub cookies_blocked: u64,
    /// Rule lines in the active engine.
    pub rule_lines: usize,
}

#[derive(Debug, Default)]
struct Counters {
    blocked: AtomicU64,
    allowed: AtomicU64,
    rewritten: AtomicU64,
    blocked_bytes: AtomicU64,
    blocked_time_ms: AtomicU64,
}

impl Counters {
    fn record_blocked(&self, bytes: u64) {
        self.blocked.fetch_add(1, Ordering::Relaxed);
        self.blocked_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.blocked_time_ms
            .fetch_add(bytes.saturating_mul(1000) / ASSUMED_DOWNLOAD_BYTES_PER_SECOND, Ordering::Relaxed);
    }

    fn record_allowed(&self) {
        self.allowed.fetch_add(1, Ordering::Relaxed);
    }

    fn record_rewritten(&self) {
        self.rewritten.fetch_add(1, Ordering::Relaxed);
        self.allowed.fetch_add(1, Ordering::Relaxed);
    }

    fn reset(&self) {
        self.blocked.store(0, Ordering::Relaxed);
        self.allowed.store(0, Ordering::Relaxed);
        self.rewritten.store(0, Ordering::Relaxed);
        self.blocked_bytes.store(0, Ordering::Relaxed);
        self.blocked_time_ms.store(0, Ordering::Relaxed);
    }
}

fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Normalises a host, domain or URL into the registrable domain used as the
/// key for per-site overrides.
fn override_key(site: &str) -> String {
    let trimmed = site.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(url) = Url::parse(trimmed) {
        if let Some(host) = url.host_str() {
            return registrable_domain(host);
        }
    }
    let authority = trimmed.split(['/', '?', '#']).next().unwrap_or(trimmed);
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = if host.starts_with('[') {
        host
    } else {
        host.split(':').next().unwrap_or(host)
    };
    registrable_domain(host)
}

/// Applies every privacy control. Cheap to share behind an `Arc`; all methods
/// take `&self` and are safe to call from multiple threads.
pub struct Shield {
    config: RwLock<ShieldConfig>,
    engine: RwLock<Arc<EngineBuild>>,
    site_overrides: RwLock<HashMap<String, bool>>,
    counters: Counters,
    cookies: Mutex<CookieJar>,
}

impl Shield {
    /// Builds a shield with the compact baseline ruleset. This is fast enough
    /// to run before the first window is shown; install the full engine later
    /// with [`Shield::install_engine`].
    pub fn new(config: ShieldConfig) -> Result<Self, ShieldError> {
        Self::with_sources(config, &[baseline_source()])
    }

    /// Builds a shield from an explicit list of sources, for example the
    /// bundled full lists plus cached updates and custom lists.
    pub fn with_sources(config: ShieldConfig, sources: &[FilterSource]) -> Result<Self, ShieldError> {
        let build = compile_engine(sources)?;
        Ok(Self {
            config: RwLock::new(config),
            engine: RwLock::new(Arc::new(build)),
            site_overrides: RwLock::new(HashMap::new()),
            counters: Counters::default(),
            cookies: Mutex::new(CookieJar::new()),
        })
    }

    /// Swaps in a newly compiled engine (after an update or a background load).
    pub fn install_engine(&self, build: EngineBuild) {
        *write(&self.engine) = Arc::new(build);
    }

    pub fn engine_info(&self) -> EngineInfo {
        read(&self.engine).info.clone()
    }

    pub fn lists(&self) -> Vec<ListMeta> {
        read(&self.engine).info.lists.clone()
    }

    pub fn config(&self) -> ShieldConfig {
        read(&self.config).clone()
    }

    pub fn set_config(&self, config: ShieldConfig) {
        *write(&self.config) = config;
    }

    /// Changes part of the configuration in place.
    pub fn update_config(&self, change: impl FnOnce(&mut ShieldConfig)) {
        change(&mut write(&self.config));
    }

    /// Overrides the shield for one site. The key may be a host, a domain or a
    /// URL; subdomains share the override.
    pub fn set_site_enabled(&self, site: &str, enabled: bool) {
        let key = override_key(site);
        if key.is_empty() {
            return;
        }
        write(&self.site_overrides).insert(key, enabled);
    }

    /// The override for a site, if one is set.
    pub fn site_override(&self, site: &str) -> Option<bool> {
        read(&self.site_overrides).get(&override_key(site)).copied()
    }

    pub fn clear_site_override(&self, site: &str) {
        write(&self.site_overrides).remove(&override_key(site));
    }

    pub fn clear_site_overrides(&self) {
        write(&self.site_overrides).clear();
    }

    /// True when the shield is active for this host: the master switch is on
    /// and there is no per-site override turning it off.
    pub fn site_enabled(&self, site: &str) -> bool {
        if !read(&self.config).enabled {
            return false;
        }
        let key = override_key(site);
        read(&self.site_overrides).get(&key).copied().unwrap_or(true)
    }

    /// Decides what to do with a request and updates the counters.
    ///
    /// Per-site overrides follow the page being viewed: the target host for a
    /// document navigation, and the source page's host for subresources.
    pub fn evaluate(&self, request: &ShieldRequest) -> Decision {
        let host = request.url.host_str().unwrap_or_default();
        let page_host = if request.resource_type == ResourceType::Document {
            host
        } else {
            request.source_url.host_str().unwrap_or(host)
        };
        if !self.site_enabled(page_host) {
            self.counters.record_allowed();
            return Decision::Allowed;
        }
        let config = self.config();
        let engine = Arc::clone(&read(&self.engine));

        if config.block_ads {
            let method = if request.method.is_empty() { "GET" } else { request.method.as_str() };
            if let Ok(adblock_request) = AdblockRequest::new(
                request.url.as_str(),
                request.source_url.as_str(),
                request.resource_type.adblock_type(),
                method,
            ) {
                let result = engine.engine.check_network_request(&adblock_request);
                if result.should_block() {
                    let rule = result.filter.and_then(|info| info.raw_line);
                    self.counters.record_blocked(request.resource_type.estimated_bytes());
                    return Decision::Blocked {
                        reason: BlockReason::FilterList,
                        rule,
                        matched_on: Some(host.to_string()),
                    };
                }
                if let Some(rewritten) = result.rewritten_url {
                    if let Ok(url) = Url::parse(&rewritten) {
                        if url != request.url {
                            let rule = result
                                .filter
                                .and_then(|info| info.raw_line)
                                .or_else(|| result.exception.and_then(|info| info.raw_line));
                            let removed_params = removed_query_keys(&request.url, &url);
                            self.counters.record_rewritten();
                            return Decision::Rewritten {
                                url,
                                removed_params,
                                rule,
                            };
                        }
                    }
                }
            }
        }

        if config.strip_tracking_params {
            let cleaned = strip_tracking_params(&request.url);
            if cleaned.changed() {
                self.counters.record_rewritten();
                return Decision::Rewritten {
                    url: cleaned.url,
                    removed_params: cleaned.removed,
                    rule: None,
                };
            }
        }

        self.counters.record_allowed();
        Decision::Allowed
    }

    /// Checks a request host's DNS chain for CNAME cloaking against the
    /// top-level site. Records a block when a tracker is found and the shield
    /// is active for the top-level site.
    pub fn cname_decision(
        &self,
        request_host: &str,
        cnames: &[String],
        top_level_url: &Url,
        resource_type: ResourceType,
    ) -> Decision {
        let top_host = top_level_url.host_str().unwrap_or_default();
        if !self.site_enabled(top_host) || !self.config().cname_blocking {
            return Decision::Allowed;
        }
        let Some(found) = inspect_cnames(request_host, cnames) else {
            return Decision::Allowed;
        };
        self.counters.record_blocked(resource_type.estimated_bytes());
        Decision::Blocked {
            reason: BlockReason::CnameCloaking,
            rule: Some(format!(
                "{} resolves to {} ({})",
                found.host, found.cname, found.tracker
            )),
            matched_on: Some(found.cname),
        }
    }

    /// Convenience wrapper returning the CNAME match without making a decision.
    pub fn cname_match(&self, host: &str, cnames: &[String]) -> Option<CnameMatch> {
        inspect_cnames(host, cnames)
    }

    /// True when the other-site cookie controls are active for this site.
    fn cookie_policy(&self, host: &str) -> CookiePolicy {
        let enabled = self.site_enabled(host);
        let config = read(&self.config);
        CookiePolicy {
            block_third_party: enabled && config.block_third_party_cookies,
            partition_third_party: enabled && config.partition_storage,
        }
    }

    /// Processes a `Set-Cookie` header under the current cookie policy. The
    /// policy is taken from the top-level site, so an exception for one site
    /// disables third-party blocking on that site only.
    pub fn set_cookie(&self, request_url: &Url, top_level_url: &Url, header: &str, now: u64) -> CookieVerdict {
        let top_host = top_level_url.host_str().unwrap_or_default();
        let policy = self.cookie_policy(top_host);
        lock(&self.cookies).set_cookie(request_url, top_level_url, header, now, policy)
    }

    /// Cookies to attach to an outgoing request.
    pub fn cookies_for(
        &self,
        request_url: &Url,
        top_level_url: &Url,
        is_top_level_navigation: bool,
        now: u64,
    ) -> Vec<Cookie> {
        let top_host = top_level_url.host_str().unwrap_or_default();
        let policy = self.cookie_policy(top_host);
        lock(&self.cookies).cookies_for(request_url, top_level_url, is_top_level_navigation, now, policy)
    }

    pub fn cookie_count(&self) -> usize {
        lock(&self.cookies).len()
    }

    pub fn cookies_blocked(&self) -> u64 {
        lock(&self.cookies).rejected_third_party()
    }

    pub fn cookies(&self) -> Vec<Cookie> {
        lock(&self.cookies).snapshot()
    }

    pub fn restore_cookies(&self, cookies: impl IntoIterator<Item = Cookie>) {
        lock(&self.cookies).restore(cookies);
    }

    pub fn remove_expired_cookies(&self, now: u64) -> usize {
        lock(&self.cookies).remove_expired(now)
    }

    pub fn clear_cookies(&self) {
        lock(&self.cookies).clear();
    }

    /// Removes the cookies stored for one site (for "clear data for this
    /// site" and when site settings change).
    pub fn clear_cookies_for_site(&self, site: &str) -> usize {
        lock(&self.cookies).clear_site(site)
    }

    /// The fingerprint hardening script for the top-level page, or `None` when
    /// hardening is off or the site is excepted. Inject it before any page
    /// script runs.
    pub fn hardening_script(&self, top_level_url: &Url) -> Option<String> {
        self.hardening_script_with_salt(top_level_url, 0)
    }

    /// Builds the fingerprint-hardening script for a page.
    ///
    /// Bold uses **one shared hardening profile** for every user and every
    /// site, but the runtime noise seed is drawn fresh for each document from
    /// `crypto.getRandomValues` (mixed with a fixed base seed): reads are
    /// stable inside one document, while canvas / WebGL / audio hashes differ
    /// across page loads and sites so they cannot be linked into a persistent
    /// device fingerprint. `hardwareConcurrency`, User-Agent and Client Hints
    /// are normalised at the engine level so they stay consistent across
    /// pages, Workers and HTTP headers. The `salt` argument is kept for API
    /// compatibility and is intentionally ignored.
    pub fn hardening_script_with_salt(&self, top_level_url: &Url, _salt: u32) -> Option<String> {
        let host = top_level_url.host_str()?;
        if !self.site_enabled(host) {
            return None;
        }
        self.hardening_script_global()
    }

    /// Builds the hardening script without consulting per-site exceptions.
    /// Used for the persistent document-start protection script installed on
    /// every tab so the very first navigation is protected too.
    pub fn hardening_script_global(&self) -> Option<String> {
        let config = read(&self.config);
        let options = HardeningOptions {
            canvas: config.fingerprint_hardening,
            webgl: config.fingerprint_hardening,
            audio: config.fingerprint_hardening,
            navigator: config.fingerprint_hardening,
            fonts: config.fingerprint_hardening,
            // WebRTC IP leaks are blocked by the engine network policy; the
            // script never deletes RTCPeerConnection (that is a tamper signal).
            webrtc: false,
        };
        // Fixed base seed shared by every Bold installation (0xB01D0001);
        // mixed with a fresh random value per document inside the script.
        const BOLD_UNIFORM_FINGERPRINT_SEED: u32 = 0xB01D_0001;
        hardening_script(BOLD_UNIFORM_FINGERPRINT_SEED, options)
    }

    /// The `Referer` header value for a request from `document_url` to
    /// `target_url` under the configured referrer policy.
    pub fn referrer_for_request(&self, document_url: &Url, target_url: &Url) -> Option<String> {
        referrer_for(read(&self.config).referrer, document_url, target_url)
    }

    /// Cosmetic filters that apply to a page: specific hiding rules for the
    /// page's address plus generic rules for the classes and ids it contains.
    pub fn cosmetic(&self, page_url: &Url, classes: &[String], ids: &[String]) -> CosmeticResult {
        let host = page_url.host_str().unwrap_or_default();
        if !self.site_enabled(host) || !self.config().block_ads {
            return CosmeticResult::default();
        }
        let engine = Arc::clone(&read(&self.engine));
        let resources = engine.engine.url_cosmetic_resources(page_url.as_str());
        let mut hide_selectors: Vec<String> = resources.hide_selectors.iter().cloned().collect();
        if !resources.generichide {
            let generic = engine
                .engine
                .hidden_class_id_selectors(classes, ids, &resources.exceptions);
            hide_selectors.extend(generic);
        }
        hide_selectors.sort();
        hide_selectors.dedup();
        CosmeticResult {
            hide_selectors,
            injected_script: resources.injected_script,
            generichide: resources.generichide,
        }
    }

    /// Current counters plus cookie blocks.
    pub fn snapshot(&self) -> ShieldSnapshot {
        let info = read(&self.engine).info.clone();
        ShieldSnapshot {
            blocked: self.counters.blocked.load(Ordering::Relaxed),
            allowed: self.counters.allowed.load(Ordering::Relaxed),
            rewritten: self.counters.rewritten.load(Ordering::Relaxed),
            estimated_bytes_saved: self.counters.blocked_bytes.load(Ordering::Relaxed),
            estimated_ms_saved: self.counters.blocked_time_ms.load(Ordering::Relaxed),
            cookies_blocked: self.cookies_blocked(),
            rule_lines: info.rule_lines,
        }
    }

    /// Resets the request counters. Filter lists and cookies are untouched.
    pub fn reset_stats(&self) {
        self.counters.reset();
    }
}

fn removed_query_keys(before: &Url, after: &Url) -> Vec<String> {
    let after_keys: Vec<String> = after
        .query_pairs()
        .map(|(key, _)| key.to_ascii_lowercase())
        .collect();
    let mut removed = Vec::new();
    for (key, _) in before.query_pairs() {
        let lower = key.to_ascii_lowercase();
        if !after_keys.contains(&lower) && !removed.contains(&lower) {
            removed.push(lower);
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::{baseline_source, FilterSource};

    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    fn shield() -> Shield {
        Shield::new(ShieldConfig::default()).unwrap()
    }

    fn get(target: &str, source: &str, kind: ResourceType) -> ShieldRequest {
        ShieldRequest::get(url(target), url(source), kind)
    }

    #[test]
    fn shield_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Shield>();
        assert_send_sync::<EngineBuild>();
    }

    #[test]
    fn baseline_blocks_well_known_ad_hosts() {
        let shield = shield();
        let cases = [
            ("https://www.google-analytics.com/analytics.js", ResourceType::Script),
            ("https://ad.doubleclick.net/ddm/activity/src=1", ResourceType::Image),
            ("https://connect.facebook.net/en_US/fbevents.js", ResourceType::Script),
            ("https://cdn.taboola.com/libtrc/loader.js", ResourceType::Script),
            ("https://static.criteo.net/js/ld/ld.js", ResourceType::Script),
            ("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", ResourceType::Script),
        ];
        for (target, kind) in cases {
            let decision = shield.evaluate(&get(target, "https://news.example/article", kind));
            assert!(decision.is_blocked(), "{target} should be blocked, got {decision:?}");
            match decision {
                Decision::Blocked { reason, rule, .. } => {
                    assert_eq!(reason, BlockReason::FilterList);
                    assert!(rule.is_some(), "debug info should name the rule for {target}");
                }
                _ => unreachable!(),
            }
        }
        let snapshot = shield.snapshot();
        assert_eq!(snapshot.blocked, 6);
        assert!(snapshot.estimated_bytes_saved > 0);
        assert!(snapshot.estimated_ms_saved > 0);
    }

    #[test]
    fn baseline_allows_ordinary_content() {
        let shield = shield();
        let cases = [
            ("https://example.com/", ResourceType::Document),
            ("https://cdn.example.com/app.js", ResourceType::Script),
            ("https://upload.wikimedia.org/wikipedia/commons/a/a9/Example.jpg", ResourceType::Image),
            ("https://api.github.com/repos/rust-lang/rust", ResourceType::XmlHttpRequest),
        ];
        for (target, kind) in cases {
            let decision = shield.evaluate(&get(target, "https://news.example/", kind));
            assert_eq!(decision, Decision::Allowed, "{target} should be allowed");
        }
        assert_eq!(shield.snapshot().blocked, 0);
        assert_eq!(shield.snapshot().allowed, 4);
    }

    #[test]
    fn request_type_options_are_respected() {
        // `||doubleclick.net^$subdocument` blocks frames but the plain host rule
        // already blocks everything; use a type-limited exception instead.
        let sources = vec![FilterSource::custom(
            "types",
            "Type test",
            None,
            "||cdn.example^$script\n||images.example^$image\n",
            1,
        )];
        let shield = Shield::with_sources(ShieldConfig::default(), &sources).unwrap();
        assert!(shield.evaluate(&get("https://cdn.example/a.js", "https://site.example/", ResourceType::Script)).is_blocked());
        assert_eq!(shield.evaluate(&get("https://cdn.example/a.png", "https://site.example/", ResourceType::Image)), Decision::Allowed);
        assert!(shield.evaluate(&get("https://images.example/a.png", "https://site.example/", ResourceType::Image)).is_blocked());
        assert_eq!(shield.evaluate(&get("https://images.example/a.js", "https://site.example/", ResourceType::Script)), Decision::Allowed);
    }

    #[test]
    fn tracking_parameters_are_stripped_and_counted() {
        let shield = shield();
        let request = get(
            "https://shop.example/item?id=42&utm_source=newsletter&utm_medium=email&fbclid=abc",
            "https://news.example/",
            ResourceType::Document,
        );
        let decision = shield.evaluate(&request);
        match &decision {
            Decision::Rewritten { url, removed_params, .. } => {
                assert_eq!(url.as_str(), "https://shop.example/item?id=42");
                assert_eq!(removed_params, &["utm_source", "utm_medium", "fbclid"]);
            }
            other => panic!("expected rewrite, got {other:?}"),
        }
        assert_eq!(decision.final_url(&request.url).as_str(), "https://shop.example/item?id=42");
        let snapshot = shield.snapshot();
        assert_eq!(snapshot.rewritten, 1);
        assert_eq!(snapshot.blocked, 0);
        assert_eq!(snapshot.allowed, 1);
        // A clean URL second time round is simply allowed.
        assert_eq!(shield.evaluate(&get("https://shop.example/item?id=42", "https://news.example/", ResourceType::Document)), Decision::Allowed);
    }

    #[test]
    fn blocked_requests_are_not_rewritten() {
        let shield = shield();
        let decision = shield.evaluate(&get(
            "https://www.google-analytics.com/collect?utm_source=x",
            "https://news.example/",
            ResourceType::Image,
        ));
        assert!(decision.is_blocked());
    }

    #[test]
    fn master_switch_turns_everything_off() {
        let shield = shield();
        shield.update_config(|config| config.enabled = false);
        let decision = shield.evaluate(&get("https://www.google-analytics.com/analytics.js", "https://news.example/", ResourceType::Script));
        assert_eq!(decision, Decision::Allowed);
        assert_eq!(shield.snapshot().blocked, 0);
        let site = url("https://news.example/");
        assert!(shield.hardening_script(&site).is_none());
        // Cookies are unblocked and unpartitioned when the shield is off.
        let tracker = url("https://tracker.ads/pixel");
        assert_eq!(shield.set_cookie(&tracker, &site, "id=1; Path=/", 1), CookieVerdict::Stored { partitioned: false });
        assert!(shield.cosmetic(&site, &["adsbygoogle".to_string()], &[]).is_empty());
    }

    #[test]
    fn per_site_override_excepts_one_site_and_its_subdomains() {
        let shield = shield();
        shield.set_site_enabled("https://news.example/top", false);
        assert!(!shield.site_enabled("news.example"));
        assert!(!shield.site_enabled("www.news.example"));
        assert!(shield.site_enabled("other.example"));
        let decision = shield.evaluate(&get("https://www.google-analytics.com/analytics.js", "https://www.news.example/story", ResourceType::Script));
        assert_eq!(decision, Decision::Allowed);
        assert!(shield.evaluate(&get("https://www.google-analytics.com/analytics.js", "https://other.example/", ResourceType::Script)).is_blocked());
        assert!(shield.hardening_script(&url("https://news.example/")).is_none());
        assert!(shield.hardening_script(&url("https://other.example/")).is_some());

        shield.clear_site_override("news.example");
        assert!(shield.site_enabled("news.example"));
        shield.set_site_enabled("news.example", true);
        shield.set_site_enabled("news.example", false);
        shield.clear_site_overrides();
        assert!(shield.site_enabled("news.example"));
    }

    #[test]
    fn individual_controls_can_be_disabled() {
        let first = shield();
        first.update_config(|config| {
            config.block_ads = false;
            config.strip_tracking_params = false;
        });
        assert_eq!(first.evaluate(&get("https://www.google-analytics.com/analytics.js?utm_source=a", "https://news.example/", ResourceType::Script)), Decision::Allowed);
        assert_eq!(first.snapshot().blocked, 0);

        let second = shield();
        second.update_config(|config| config.strip_tracking_params = false);
        assert_eq!(second.evaluate(&get("https://shop.example/?utm_source=news", "https://news.example/", ResourceType::Document)), Decision::Allowed);

        let third = shield();
        third.update_config(|config| config.block_ads = false);
        assert!(third.evaluate(&get("https://shop.example/?utm_source=news", "https://news.example/", ResourceType::Document)).is_rewritten());
    }

    #[test]
    fn custom_and_installed_engines_take_effect() {
        let shield = shield();
        let target = "https://telemetry.vendor.example/collect";
        assert_eq!(shield.evaluate(&get(target, "https://site.example/", ResourceType::XmlHttpRequest)), Decision::Allowed);

        let sources = vec![FilterSource::custom("vendor", "Vendor list", None, "||vendor.example^\n##.promo-box\n||other.example^\n", 1)];
        let build = compile_engine(&sources).unwrap();
        shield.install_engine(build);
        assert!(shield.evaluate(&get(target, "https://site.example/", ResourceType::XmlHttpRequest)).is_blocked());
        let info = shield.engine_info();
        assert_eq!(info.lists.len(), 1);
        assert_eq!(info.lists[0].id, "vendor");
        assert_eq!(shield.snapshot().rule_lines, 3);
    }

    #[test]
    fn cosmetic_rules_match_page_classes_and_sites() {
        let shield = shield();
        let generic = shield.cosmetic(&url("https://news.example/"), &["adsbygoogle".to_string(), "headline".to_string()], &[]);
        assert!(generic.hide_selectors.iter().any(|selector| selector.contains("adsbygoogle")), "{:?}", generic.hide_selectors);
        assert!(!generic.hide_selectors.iter().any(|selector| selector.contains("headline")));

        let youtube = shield.cosmetic(&url("https://www.youtube.com/watch?v=1"), &[], &[]);
        assert!(youtube.hide_selectors.iter().any(|selector| selector.contains("video-ads")), "{:?}", youtube.hide_selectors);
        let other = shield.cosmetic(&url("https://news.example/"), &[], &[]);
        assert!(!other.hide_selectors.iter().any(|selector| selector.contains("video-ads")));
    }

    #[test]
    fn cosmetic_is_excepted_when_ads_are_off() {
        let shield = shield();
        shield.update_config(|config| config.block_ads = false);
        assert!(shield.cosmetic(&url("https://www.youtube.com/"), &["adsbygoogle".to_string()], &[]).is_empty());
    }

    #[test]
    fn cname_cloaking_is_blocked_for_the_top_level_site() {
        let shield = shield();
        let top = url("https://news.example/");
        let chain = vec![
            "edge.metrics.news.example".to_string(),
            "news-example.doubleclick.net".to_string(),
        ];
        let decision = shield.cname_decision("metrics.news.example", &chain, &top, ResourceType::Script);
        match decision {
            Decision::Blocked { reason, rule, matched_on } => {
                assert_eq!(reason, BlockReason::CnameCloaking);
                assert!(rule.unwrap().contains("doubleclick.net"));
                assert_eq!(matched_on.as_deref(), Some("news-example.doubleclick.net"));
            }
            other => panic!("expected block, got {other:?}"),
        }
        assert_eq!(shield.snapshot().blocked, 1);
        // Harmless chains are left alone and not counted again.
        let harmless = vec!["cdn.provider.example".to_string()];
        assert_eq!(shield.cname_decision("static.news.example", &harmless, &top, ResourceType::Script), Decision::Allowed);
        assert_eq!(shield.snapshot().blocked, 1);
    }

    #[test]
    fn cname_blocking_respects_controls() {
        let shield = shield();
        let top = url("https://news.example/");
        let chain = vec!["alias.doubleclick.net".to_string()];
        shield.update_config(|config| config.cname_blocking = false);
        assert_eq!(shield.cname_decision("metrics.news.example", &chain, &top, ResourceType::Script), Decision::Allowed);
        shield.update_config(|config| config.cname_blocking = true);
        shield.set_site_enabled("news.example", false);
        assert_eq!(shield.cname_decision("metrics.news.example", &chain, &top, ResourceType::Script), Decision::Allowed);
        assert_eq!(shield.snapshot().blocked, 0);
    }

    #[test]
    fn hardening_script_reflects_controls() {
        let shield = shield();
        let page = url("https://news.example/article");
        let script = shield.hardening_script(&page).unwrap();
        assert!(script.contains("CanvasRenderingContext2D"));
        assert!(script.contains("getRandomValues"));
        assert!(!script.contains("RTCPeerConnection"));

        shield.update_config(|config| {
            config.block_webrtc = false;
            config.fingerprint_hardening = false;
        });
        assert!(shield.hardening_script(&page).is_none());

        // WebRTC is protected at the engine level; disabling fingerprint
        // hardening disables the injected script.
        shield.update_config(|config| config.block_webrtc = true);
        assert!(shield.hardening_script(&page).is_none());
    }

    #[test]
    fn fingerprint_profile_is_uniform_across_every_site_and_navigation() {
        let shield = shield();
        let a = shield.hardening_script(&url("https://news.example/article")).unwrap();
        let b = shield.hardening_script(&url("https://shop.example/cart")).unwrap();
        assert_eq!(a, b, "every site must receive the same shared fingerprint profile");
        let salted = shield
            .hardening_script_with_salt(&url("https://shop.example/cart"), 0xDEAD_BEEF)
            .unwrap();
        assert_eq!(a, salted, "page-load salt must not change the profile");
    }

    #[test]
    fn referrer_follows_the_configured_policy() {
        let shield = shield();
        let doc = url("https://news.example/story?page=2#comments");
        let cross = url("https://cdn.example/app.js");
        let same = url("https://news.example/style.css");
        assert_eq!(shield.referrer_for_request(&doc, &cross), None);
        assert_eq!(shield.referrer_for_request(&doc, &same).as_deref(), Some("https://news.example/story?page=2"));

        shield.update_config(|config| config.referrer = ReferrerPolicy::OriginOnly);
        assert_eq!(shield.referrer_for_request(&doc, &cross).as_deref(), Some("https://news.example"));

        shield.update_config(|config| config.referrer = ReferrerPolicy::Off);
        assert_eq!(shield.referrer_for_request(&doc, &cross).as_deref(), Some("https://news.example/story?page=2"));
    }

    #[test]
    fn cookie_controls_run_through_the_shield() {
        let shield = shield();
        let top = url("https://news.example/");
        let tracker = url("https://tracker.ads/pixel");
        assert_eq!(shield.set_cookie(&tracker, &top, "id=1; Path=/", 10), CookieVerdict::RejectedThirdParty);
        assert_eq!(shield.cookies_blocked(), 1);
        assert_eq!(shield.cookie_count(), 0);

        assert_eq!(
            shield.set_cookie(&tracker, &top, "id=2; Path=/; Secure; SameSite=None; Partitioned", 10),
            CookieVerdict::Stored { partitioned: true }
        );
        assert_eq!(shield.cookie_count(), 1);
        assert_eq!(shield.cookies_for(&tracker, &top, false, 10).len(), 1);
        assert!(shield.cookies_for(&tracker, &url("https://other.example/"), false, 10).is_empty());

        let first_party = url("https://news.example/");
        shield.set_cookie(&first_party, &top, "theme=dark; Path=/", 10);
        assert_eq!(shield.cookies_for(&first_party, &top, true, 10).len(), 1);
        assert_eq!(shield.clear_cookies_for_site("news.example"), 1);
        shield.clear_cookies();
        assert_eq!(shield.cookie_count(), 0);
        assert_eq!(shield.snapshot().cookies_blocked, 1);
    }

    #[test]
    fn cookie_partitioning_can_be_turned_off_independently() {
        let shield = shield();
        shield.update_config(|config| {
            config.block_third_party_cookies = false;
            config.partition_storage = false;
        });
        let top = url("https://news.example/");
        let widget = url("https://widget.thirdparty/embed");
        assert_eq!(
            shield.set_cookie(&widget, &top, "uid=1; Path=/; Secure; SameSite=None", 10),
            CookieVerdict::Stored { partitioned: false }
        );
        assert_eq!(shield.cookies_for(&widget, &url("https://other.example/"), false, 10).len(), 1);
    }

    #[test]
    fn cookies_from_excepted_sites_are_handled_normally() {
        let shield = shield();
        shield.set_site_enabled("news.example", false);
        let top = url("https://news.example/");
        let tracker = url("https://tracker.ads/pixel");
        assert_eq!(
            shield.set_cookie(&tracker, &top, "id=1; Path=/; Secure; SameSite=None", 10),
            CookieVerdict::Stored { partitioned: false }
        );
        assert_eq!(shield.cookies_for(&tracker, &top, false, 10).len(), 1);
    }

    #[test]
    fn snapshot_counters_accumulate_and_reset() {
        let shield = shield();
        shield.evaluate(&get("https://example.com/", "https://news.example/", ResourceType::Document));
        shield.evaluate(&get("https://www.google-analytics.com/a.js", "https://news.example/", ResourceType::Script));
        shield.evaluate(&get("https://shop.example/?utm_source=a", "https://news.example/", ResourceType::Document));
        let snapshot = shield.snapshot();
        assert_eq!(snapshot.allowed, 2);
        assert_eq!(snapshot.blocked, 1);
        assert_eq!(snapshot.rewritten, 1);
        assert_eq!(snapshot.estimated_bytes_saved, ResourceType::Script.estimated_bytes());
        assert_eq!(
            snapshot.estimated_ms_saved,
            ResourceType::Script.estimated_bytes() * 1000 / ASSUMED_DOWNLOAD_BYTES_PER_SECOND
        );
        assert!(snapshot.rule_lines > 0);
        shield.reset_stats();
        let snapshot = shield.snapshot();
        assert_eq!((snapshot.allowed, snapshot.blocked, snapshot.rewritten), (0, 0, 0));
        assert_eq!((snapshot.estimated_bytes_saved, snapshot.estimated_ms_saved), (0, 0));
        assert!(snapshot.rule_lines > 0);
    }

    #[test]
    fn resource_type_helpers_cover_every_variant() {
        for kind in ResourceType::ALL {
            assert!(!kind.adblock_type().is_empty());
            assert!(!kind.label().is_empty());
            assert!(kind.estimated_bytes() > 0);
        }
        assert_eq!(ResourceType::from_mime("text/css", ""), ResourceType::Stylesheet);
        assert_eq!(ResourceType::from_mime("application/javascript", ""), ResourceType::Script);
        assert_eq!(ResourceType::from_mime("image/webp", "image"), ResourceType::Image);
        assert_eq!(ResourceType::from_mime("font/woff2", ""), ResourceType::Font);
        assert_eq!(ResourceType::from_mime("video/mp4", ""), ResourceType::Media);
        assert_eq!(ResourceType::from_mime("application/json", ""), ResourceType::XmlHttpRequest);
        assert_eq!(ResourceType::from_mime("text/html", "document"), ResourceType::Document);
        assert_eq!(ResourceType::from_mime("text/html", "iframe"), ResourceType::Subdocument);
        assert_eq!(ResourceType::from_mime("application/octet-stream", ""), ResourceType::Other);
        assert_eq!(ResourceType::from_mime("", "font"), ResourceType::Font);
        assert_eq!(ResourceType::from_mime("", "style"), ResourceType::Stylesheet);
    }

    #[test]
    fn baseline_source_is_always_available() {
        let source: FilterSource = baseline_source();
        assert!(source.enabled);
        let shield = Shield::with_sources(ShieldConfig::default(), &[source]).unwrap();
        assert_eq!(shield.lists().len(), 1);
    }

    #[test]
    fn unknown_sites_do_not_switch_anything_off() {
        let shield = shield();
        assert!(shield.site_enabled(""));
        assert!(shield.site_enabled("localhost"));
        assert_eq!(shield.site_override("https://unknown.example/"), None);
        shield.set_site_enabled("", false);
        assert!(shield.site_enabled("example.com"));
    }
}
