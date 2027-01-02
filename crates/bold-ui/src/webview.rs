//! Native page engine host for Bold (WebView2 on Windows, built-in Rust
//! engine fallback on macOS and Linux).

#[cfg(target_os = "windows")]
pub type PlatformWindow = windows::Win32::Foundation::HWND;

#[cfg(target_os = "windows")]
pub type PlatformRect = windows::Win32::Foundation::RECT;

#[cfg(not(target_os = "windows"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlatformWindow(pub usize);

#[cfg(not(target_os = "windows"))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlatformRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[derive(Clone, Debug)]
pub enum MenuEntry {
    Action(String),
    Disabled(String),
    Separator,
}

/// A keyboard shortcut intercepted inside a focused web page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebShortcut {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    pub vk: u32,
}

impl WebShortcut {
    pub const VK_TAB: u32 = 0x09;
    pub const VK_F5: u32 = 0x74;
    pub const VK_F12: u32 = 0x7B;
    pub const KEY_B: u32 = 0x42;
    pub const KEY_D: u32 = 0x44;
    pub const KEY_H: u32 = 0x48;
    pub const KEY_J: u32 = 0x4A;
    pub const KEY_K: u32 = 0x4B;
    pub const KEY_L: u32 = 0x4C;
    pub const KEY_R: u32 = 0x52;
    pub const KEY_T: u32 = 0x54;
    pub const KEY_W: u32 = 0x57;

    pub fn action(self) -> Option<ShellShortcut> {
        use ShellShortcut::*;
        let ctrl = self.ctrl;
        let shift = self.shift;
        let alt = self.alt;
        let vk = self.vk;
        match (ctrl, shift, alt, vk) {
            (true, false, false, Self::KEY_T) => Some(NewTab),
            (true, true, false, Self::KEY_T) => Some(ReopenTab),
            (true, false, false, Self::KEY_W) => Some(CloseTab),
            (true, false, false, Self::KEY_L) => Some(FocusOmnibox),
            (true, false, false, Self::VK_F5) | (true, false, false, Self::KEY_R) => Some(Reload),
            (true, false, false, Self::KEY_K) => Some(ToggleTabSearch),
            (true, false, false, Self::KEY_D) => Some(BookmarkCurrent),
            (true, false, false, Self::KEY_H) => Some(History),
            (true, false, false, Self::KEY_J) => Some(Downloads),
            (true, true, false, Self::KEY_B) => Some(ToggleBookmarksBar),
            (false, false, false, Self::VK_F12) => Some(ToggleDevTools),
            (true, false, true, Self::VK_TAB) => Some(NextTab),
            (true, true, false, Self::VK_TAB) => Some(PrevTab),
            (false, false, true, 0x25) => Some(Back),
            (false, false, true, 0x27) => Some(Forward),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellShortcut {
    NewTab, ReopenTab, CloseTab, FocusOmnibox, Reload, Back, Forward,
    BookmarkCurrent, History, Downloads, Settings, ToggleBookmarksBar,
    ToggleDevTools, ToggleTabSearch, NextTab, PrevTab,
}

/// Summary of an installed Chrome/WebView2 browser extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionInfo {
    pub id: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum WebEvent {
    Title { tab_id: u64, title: String },
    Source { tab_id: u64, url: String },
    NavigationStarting { tab_id: u64, url: String },
    NavigationCompleted { tab_id: u64, url: String, success: bool, error: String },
    HistoryChanged { tab_id: u64, can_back: bool, can_forward: bool },
    NewWindow { tab_id: u64, url: String },
    Shortcut { tab_id: u64, shortcut: ShellShortcut },
    ProcessFailed { tab_id: u64 },
    ShieldBlocked { tab_id: u64, url: String, resource: &'static str },
    /// HTML5 fullscreen (e.g. a YouTube video) entered or exited.
    Fullscreen { tab_id: u64, active: bool },
    /// Updated list of installed Chrome extensions in this WebView2 profile.
    ExtensionsList(Vec<ExtensionInfo>),
    /// Status message from an extension install/toggle/remove operation.
    ExtensionStatus(String),
    /// User submitted a login form (username/email + password) on a site.
    CredentialsSubmitted { tab_id: u64, host: String, username: String, password: String },
    /// A login form / password field is visible on the page and ready for autofill.
    LoginFieldDetected { tab_id: u64, host: String },
    /// A WebView2 file download started or progressed (replaces default Edge popup).
    DownloadProgress {
        tab_id: u64,
        id: u64,
        file_name: String,
        path: String,
        received: u64,
        total: u64,
        done: bool,
        failed: bool,
    },
    /// A WebView2 file download completed and is ready for virus scanning.
    DownloadCompleted { tab_id: u64, id: u64, path: String },
    /// A navigation was blocked by Bold's anti-phishing protection.
    PhishingBlocked { tab_id: u64, url: String, reason: String },
    /// Right-click context menu requested on a web page (replaces legacy Edge menu).
    ContextMenu {
        tab_id: u64,
        link_url: Option<String>,
        selection: Option<String>,
        media_url: Option<String>,
        is_editable: bool,
        page_url: String,
    },
}

#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::sync::{Arc, Mutex};

    use bold_shield::{anti_adblock_defuser_script, surrogate_for_blocked, ResourceType, Shield, ShieldRequest};
    use crate::phishing::{PhishingGuard, PhishingVerdict};
    use url::Url;
    use webview2_com::Microsoft::Web::WebView2::Win32::*;
    use webview2_com::*;
    use windows::core::{w, BOOL, HSTRING, PCWSTR, PWSTR, Interface};
    use windows::Win32::Foundation::{HWND, LPARAM, POINT, RECT, E_POINTER};
    use windows::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED, IStream};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, SetFocus, VK_CONTROL, VK_MENU, VK_SHIFT};
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DestroyMenu, EnumThreadWindows, GetCursorPos, GetWindowTextLengthW,
        IsWindowVisible, PostMessageW, SetForegroundWindow, TrackPopupMenu, MF_GRAYED, MF_SEPARATOR,
        MF_STRING, TPM_LEFTALIGN, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TPM_TOPALIGN, WM_NULL,
    };
    use webview2_com::Error as Webview2Error;

struct TabView {
    controller: ICoreWebView2Controller,
    webview: ICoreWebView2,
    visible: bool,
    bounds: RECT,
    last_url: Arc<Mutex<String>>,
    /// Ids of the persistent document-start fingerprint hardening scripts.
    hardening_ids: Arc<Mutex<Vec<String>>>,
}

/// Per-tab cosmetic filtering state. Classes and ids accumulate for the current
/// page URL; a new URL (SPA navigation) resets them.
#[derive(Default)]
struct CosmeticState {
    url: String,
    classes: HashSet<String>,
    ids: HashSet<String>,
    last_selectors: Vec<String>,
}

/// Channel sender that also wakes the egui event loop. WebView2 callbacks run
/// asynchronously (often while the UI is idle, e.g. when a video enters HTML5
/// fullscreen), so without an explicit repaint request the event would sit in
/// the queue until the user happened to move the mouse over the chrome.
#[derive(Clone)]
struct EventTx {
    tx: Sender<WebEvent>,
    wake: Arc<Mutex<Option<eframe::egui::Context>>>,
}

impl EventTx {
    fn send(&self, event: WebEvent) -> std::result::Result<(), mpsc::SendError<WebEvent>> {
        let result = self.tx.send(event);
        if let Ok(guard) = self.wake.lock() {
            if let Some(ctx) = guard.as_ref() {
                ctx.request_repaint();
            }
        }
        result
    }
}

pub struct WebEngine {
    environment: ICoreWebView2Environment,
    parent: HWND,
    in_private: bool,
    temp_dir: Option<PathBuf>,
    views: HashMap<u64, TabView>,
    /// Hidden WebView2 controllers detached from closed temporary download tabs
    /// so their active downloads finish cleanly before the controller is closed.
    bg_download_views: HashMap<u64, TabView>,
    /// Active WebView2 download operations keyed by download id so clicking X
    /// cancels the real download instead of only hiding the card.
    active_downloads: Arc<Mutex<HashMap<u64, ICoreWebView2DownloadOperation>>>,
    /// Monotonic download id shared across all tabs so concurrent downloads
    /// from different tabs never collide.
    next_dl_id: Arc<std::sync::atomic::AtomicU64>,
    tx: Sender<WebEvent>,
    rx: Receiver<WebEvent>,
    wake: Arc<Mutex<Option<eframe::egui::Context>>>,
    bounds: RECT,
    shield: Arc<Shield>,
    phishing: Arc<PhishingGuard>,
}

fn error_result<T>(
    error_code: windows::core::Result<()>,
    value: Option<T>,
) -> std::result::Result<T, Webview2Error> {
    match (error_code, value) {
        (Ok(()), Some(v)) => Ok(v),
        (Err(e), _) => Err(Webview2Error::WindowsError(e)),
        (_, None) => Err(Webview2Error::WindowsError(windows::core::Error::from(E_POINTER))),
    }
}

pub fn find_app_window() -> Option<HWND> {
    struct Search { pid: u32, found: HWND }
    unsafe extern "system" fn callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let search = &mut *(lparam.0 as *mut Search);
        let mut pid = 0u32;
        windows::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == search.pid && IsWindowVisible(hwnd).as_bool() && GetWindowTextLengthW(hwnd) > 0 {
            search.found = hwnd;
            return BOOL(0);
        }
        BOOL(1)
    }
    let mut search = Search { pid: std::process::id(), found: HWND::default() };
    unsafe {
        let _ = EnumThreadWindows(GetCurrentThreadId(), Some(callback), LPARAM(&mut search as *mut Search as isize));
    }
    if search.found.0.is_null() { None } else { Some(search.found) }
}

/// Deletes orphaned `%TEMP%\BoldPrivate-*` directories left behind by prior
/// crashed Private sessions. Active private sessions from other running Bold
/// processes hold open file locks and are skipped harmlessly.
fn cleanup_orphaned_private_profiles() {
    let my_prefix = format!("BoldPrivate-{}-", std::process::id());
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("BoldPrivate-") && !name_str.starts_with(&my_prefix) {
            let path = entry.path();
            if path.is_dir() {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
}

fn user_data_dir(private: bool) -> PathBuf {
    if private {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("BoldPrivate-{}-{stamp}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    } else {
        let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).or_else(|| { std::env::var_os("USERPROFILE").map(|h| PathBuf::from(h).join("AppData").join("Local")) }).unwrap_or_else(std::env::temp_dir);
        let dir = base.join("Bold").join("WebView2");
        let _ = std::fs::create_dir_all(&dir);
        dir
    }
}

/// Browser identity presented to pages. Derived from the actual installed
/// WebView2 runtime version so the User-Agent string, `navigator.userAgentData`,
/// Client Hints request headers and JS feature set all describe the same
/// Chromium build (claiming an older Chrome version next to a newer engine is
/// itself a strong fingerprint).
struct ChromeProfile {
    user_agent: String,
    override_json: String,
}

fn chrome_profile() -> ChromeProfile {
    let full = runtime_version().unwrap_or_else(|| "131.0.0.0".to_string());
    let major = full
        .split('.')
        .next()
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or("131")
        .to_string();
    let bold_ver = env!("CARGO_PKG_VERSION");
    let user_agent = format!(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36 Bold/{bold_ver}"
    );
    let brands = serde_json::json!([
        {"brand": "Bold", "version": "1"},
        {"brand": "Chromium", "version": major},
        {"brand": "Not_A Brand", "version": "24"}
    ]);
    let full_list = serde_json::json!([
        {"brand": "Bold", "version": bold_ver},
        {"brand": "Chromium", "version": full},
        {"brand": "Not_A Brand", "version": "24.0.0.0"}
    ]);
    let params = serde_json::json!({
        "userAgent": user_agent,
        "acceptLanguage": "en-US,en",
        "platform": "Win32",
        "userAgentMetadata": {
            "brands": brands,
            "fullVersionList": full_list,
            "fullVersion": full,
            "platform": "Windows",
            "platformVersion": "19.0.0",
            "architecture": "x86",
            "model": "",
            "mobile": false,
            "bitness": "64",
            "wow64": false,
            "formFactors": ["Desktop"]
        }
    });
    ChromeProfile { user_agent, override_json: params.to_string() }
}

/// Configures Chromium/WebView2 Encrypted DNS (DNS-over-HTTPS) in `Local State`
/// using Cloudflare + Google DoH so DNS queries are encrypted and resilient
/// against ISP DNS poisoning/NXDOMAIN blocks while keeping localhost intact.
fn ensure_encrypted_dns(folder: &std::path::Path) {
    let eb_dir = folder.join("EBWebView");
    let _ = std::fs::create_dir_all(&eb_dir);
    let local_state = eb_dir.join("Local State");
    let mut root: serde_json::Value = std::fs::read_to_string(&local_state)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .filter(|v: &serde_json::Value| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));
    if let Some(obj) = root.as_object_mut() {
        obj.insert(
            "async_dns".to_string(),
            serde_json::json!({ "enabled": true }),
        );
        obj.insert(
            "dns_over_https".to_string(),
            serde_json::json!({
                "mode": "secure",
                "templates": "https://cloudflare-dns.com/dns-query https://dns.google/dns-query"
            }),
        );
        if let Ok(serialized) = serde_json::to_string(&root) {
            let _ = std::fs::write(&local_state, serialized);
        }
    }
}

fn create_environment(folder: &PathBuf) -> std::result::Result<ICoreWebView2Environment, Webview2Error> {
    ensure_encrypted_dns(folder);
    let (tx, rx) = mpsc::channel::<std::result::Result<ICoreWebView2Environment, Webview2Error>>();
    let folder_str = folder.to_str().ok_or_else(|| Webview2Error::WindowsError(windows::core::Error::from(E_POINTER)))?;
    let folder_h = CoTaskMemPWSTR::from(folder_str);
    // WebRTC privacy + Encrypted DNS (DoH) + Encrypted Client Hello (ECH) +
    // Bold identity from the very first HTTP byte.
    let profile = chrome_profile();
    let mut args = format!(
        "--force-webrtc-ip-handling-policy=default_public_interface_only --enable-features=DnsOverHttps,EncryptedClientHello,UseDnsHttpsSvcb,UseDnsHttpsSvcbAlpn,QuickIntensiveWakeUpThrottlingAfterLoading,HighEfficiencyModeAvailable --renderer-process-limit=6 --disable-background-networking --disable-component-update --disable-domain-reliability --js-flags=--max-old-space-size=512 --user-agent=\"{}\"",
        profile.user_agent
    );
    if let Ok(extra) = std::env::var("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS") {
        if !extra.trim().is_empty() {
            args.push(' ');
            args.push_str(extra.trim());
        }
    }
    let wait = CreateCoreWebView2EnvironmentCompletedHandler::wait_for_async_operation(
        Box::new(move |handler| unsafe {
            let options = CoreWebView2EnvironmentOptions::default();
            options.set_additional_browser_arguments(args);
            options.set_are_browser_extensions_enabled(true);
            let options: ICoreWebView2EnvironmentOptions = options.into();
            CreateCoreWebView2EnvironmentWithOptions(PCWSTR::null(), *folder_h.as_ref().as_pcwstr(), &options, &handler).map_err(Webview2Error::WindowsError)
        }),
        Box::new(move |error_code, environment| { let _ = tx.send(error_result(error_code, environment)); Ok(()) }),
    );
    if let Err(e) = wait { return Err(e); }
    rx.try_recv().map_err(|_| Webview2Error::WindowsError(windows::core::Error::from(E_POINTER)))?
}

/// Persistent document-start bridge for Bold's local password manager:
/// detects login form submissions (both classic forms and SPA buttons/Enter)
/// and notifies the host when a password input is present so Bold can offer
/// to fill saved credentials (only after the user explicitly accepts).
const PASSWORD_MANAGER_JS: &str = r#"(function () {
  if (window.top !== window) return;
  if (window.__boldPasswordBridge) return;
  window.__boldPasswordBridge = true;
  var notifiedHost = '';
  var lastSent = '';
  function isVisible(el) {
    if (!el || el.disabled) return false;
    var r = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
    return !r || (r.width > 0 && r.height > 0);
  }
  function findPair(root) {
    var scope = root && root.querySelectorAll ? root : document;
    var pwds = scope.querySelectorAll('input[type="password"]');
    var pwd = null;
    for (var i = 0; i < pwds.length; i++) {
      if (isVisible(pwds[i]) || pwds[i].value) { pwd = pwds[i]; if (pwds[i].value) break; }
    }
    if (!pwd) return null;
    var form = pwd.form || scope;
    var inputs = form.querySelectorAll('input');
    var user = null;
    for (var j = 0; j < inputs.length; j++) {
      var inp = inputs[j];
      if (inp === pwd) break;
      var t = (inp.type || 'text').toLowerCase();
      if ((t === 'email' || t === 'text' || t === 'tel' || t === 'username') && isVisible(inp)) {
        user = inp;
      }
    }
    return { user: user, pwd: pwd };
  }
  function post(obj) {
    try {
      if (window.chrome && window.chrome.webview) {
        window.chrome.webview.postMessage(JSON.stringify(obj));
      }
    } catch (e) {}
  }
  function captureSubmit(root) {
    try {
      var pair = findPair(root);
      if (!pair || !pair.pwd || !pair.pwd.value) return;
      var u = pair.user ? String(pair.user.value || '').trim() : '';
      var p = String(pair.pwd.value || '');
      if (!u || !p) return;
      var host = String(location.hostname || '').toLowerCase();
      if (!host) return;
      var key = host + '\0' + u + '\0' + p;
      if (key === lastSent) return;
      lastSent = key;
      post({ type: 'bold-cred-submit', host: host, username: u, password: p });
    } catch (e) {}
  }
  function checkField() {
    try {
      var host = String(location.hostname || '').toLowerCase();
      if (!host || host === notifiedHost) return;
      var pair = findPair(document);
      if (pair && pair.pwd) {
        notifiedHost = host;
        post({ type: 'bold-cred-field', host: host });
      }
    } catch (e) {}
  }
  document.addEventListener('submit', function (e) { captureSubmit(e.target); }, true);
  document.addEventListener('click', function (e) {
    var t = e.target;
    if (t && t.closest) {
      var btn = t.closest('button, input[type="submit"], [role="button"]');
      if (btn) captureSubmit(btn.form || document);
    }
  }, true);
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Enter') captureSubmit(document);
  }, true);
  document.addEventListener('focusin', function (e) {
    var t = e.target;
    if (t && t.tagName === 'INPUT') checkField();
  }, true);
  function watch() {
    checkField();
    try {
      var obs = new MutationObserver(function () { checkField(); });
      if (document.documentElement) obs.observe(document.documentElement, { childList: true, subtree: true });
    } catch (e) {}
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', watch, { once: true });
  } else {
    watch();
  }
})();"#;

/// Runs at document creation in the top-level frame. It reports the page's
/// class names and ids back to Rust so the shield can compute generic cosmetic
/// hiding rules, and keeps reporting as the DOM changes (SPAs, infinite feeds).
/// Incremental: only classes/ids not reported before are sent, except on SPA
/// URL changes and periodic full refreshes (so newly loaded filter lists take
/// effect without a reload).
const COSMETIC_COLLECTOR_JS: &str = r#"(function () {
  if (window.top !== window) return;
  if (window.__boldCosmeticCollector) return;
  window.__boldCosmeticCollector = true;
  var timer = null;
  var last = 0;
  var lastUrl = '';
  var reportedC = {}, reportedI = {};
  function collect(force) {
    try {
      if (!window.chrome || !window.chrome.webview) return;
      var href = String(location.href);
      var full = !!force || href !== lastUrl;
      if (full) { lastUrl = href; reportedC = {}; reportedI = {}; }
      var classes = [];
      var ids = [];
      var nodes = document.querySelectorAll('[class],[id]');
      var limit = Math.min(nodes.length, 5000);
      for (var i = 0; i < limit; i++) {
        var el = nodes[i];
        if (el.id && !reportedI[el.id] && ids.length < 800) { reportedI[el.id] = 1; ids.push(String(el.id)); }
        var cl = el.classList;
        if (cl) {
          for (var j = 0; j < cl.length; j++) {
            var c = cl[j];
            if (c && !reportedC[c] && classes.length < 1500) { reportedC[c] = 1; classes.push(String(c)); }
          }
        }
      }
      last = Date.now();
      if (!full && classes.length === 0 && ids.length === 0) return;
      window.chrome.webview.postMessage(JSON.stringify({ type: 'bold-cosmetic', url: href, classes: classes, ids: ids }));
    } catch (e) {}
  }
  function schedule() {
    if (timer) clearTimeout(timer);
    var wait = Math.max(50, 350 - (Date.now() - last));
    timer = setTimeout(function () { collect(false); }, wait);
  }
  function fullRefresh() {
    try { if (window.chrome && window.chrome.webview) window.chrome.webview.postMessage(JSON.stringify({ type: 'bold-cosmetic-refresh', url: String(location.href) })); } catch (e) {}
  }
  function start() {
    collect(true);
    try {
      var target = document.documentElement || document.body;
      if (target && window.MutationObserver) {
        var obs = new MutationObserver(function (mutations) {
          for (var i = 0; i < mutations.length; i++) {
            var added = mutations[i].addedNodes;
            if (added && added.length) { schedule(); return; }
          }
        });
        obs.observe(target, { childList: true, subtree: true });
      }
    } catch (e) {}
    // Pick up the full EasyList/EasyPrivacy engine once its background
    // compile finishes, and keep watching for late-rendered ad slots.
    setTimeout(fullRefresh, 2500);
    setTimeout(fullRefresh, 6000);
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start, { once: true });
  } else {
    start();
  }
})();"#;

/// Template for injecting or refreshing the cosmetic hiding stylesheet.
const COSMETIC_CSS_TEMPLATE: &str = r#"(function () {
  try {
    var id = 'bold-shield-cosmetic';
    var style = document.getElementById(id);
    if (!style) {
      style = document.createElement('style');
      style.id = id;
      (document.head || document.documentElement).appendChild(style);
    }
    var sheet = style.sheet;
    if (!sheet) return;
    while (sheet.cssRules.length) sheet.deleteRule(0);
    var sels = __SELECTORS__;
    for (var i = 0; i < sels.length; i++) {
      try { sheet.insertRule(sels[i] + ' { display: none !important; }', sheet.cssRules.length); } catch (e) {}
    }
  } catch (e) {}
})();"#;

/// Extra in-page guard for YouTube: prunes ad metadata from every path the
/// player learns about ads through (inline `ytInitialPlayerResponse` /
/// `ytInitialData`, `/youtubei/` fetch and XHR responses, and JSON.parse), and
/// hides the anti-adblock enforcement dialog. This mirrors what uBlock Origin's
/// YouTube scriptlets do, without needing Chrome extension support (which
/// WebView2 does not have).
const YOUTUBE_AD_GUARD_JS: &str = r#"(function () {
  try {
    var host = location.hostname || '';
    if (!/(^|\.)youtube\.com$/.test(host) && !/(^|\.)youtube-nocookie\.com$/.test(host)) return;
    if (window.__boldYtAdGuard) return;
    window.__boldYtAdGuard = true;

    // Keys that carry ad payloads in player responses / browse responses.
    var AD_KEYS = {
      adPlacements: 1, playerAds: 1, adSlots: 1, adBreakHeartbeatParams: 1,
      adSlotRenderer: 1, adSlotMetadata: 1, displayAdRenderer: 1,
      promotedSparklesTextSearchRenderer: 1, promotedSparklesVideoRenderer: 1,
      promotedSparklesWebRenderer: 1, promotedVideoRenderer: 1,
      compactPromotedVideoRenderer: 1, compactPromotedVideoRenderer: 1,
      primetimePromoRenderer: 1, statementBannerRenderer: 1,
      mealbarPromoRenderer: 1, bandaidRenderer: 1, adDurationRemaining: 1
    };
    // Renderer keys whose whole array entry is an ad.
    var AD_NODE_KEYS = [
      'adSlotRenderer', 'displayAdRenderer', 'promotedSparklesTextSearchRenderer',
      'promotedSparklesVideoRenderer', 'promotedSparklesWebRenderer',
      'promotedVideoRenderer', 'compactPromotedVideoRenderer',
      'primetimePromoRenderer', 'statementBannerRenderer', 'mealbarPromoRenderer'
    ];
    var TEXT_MARKERS = [
      '"adPlacements"', '"playerAds"', '"adSlots"', '"adSlotRenderer"',
      '"adSlotMetadata"', '"displayAdRenderer"', '"promotedSparkles',
      '"promotedVideoRenderer"', '"compactPromotedVideoRenderer"',
      '"primetimePromoRenderer"', '"statementBannerRenderer"',
      '"mealbarPromoRenderer"', '"adBreakHeartbeatParams"', '"isAd":true'
    ];

    function isAdNode(item) {
      try {
        for (var i = 0; i < AD_NODE_KEYS.length; i++) {
          if (Object.prototype.hasOwnProperty.call(item, AD_NODE_KEYS[i])) return true;
        }
        var cmd = item.command;
        if (cmd && cmd.reelWatchEndpoint && cmd.reelWatchEndpoint.adClientParams && cmd.reelWatchEndpoint.adClientParams.isAd === true) return true;
      } catch (e) {}
      return false;
    }

    function prune(root) {
      if (!root || typeof root !== 'object') return root;
      var stack = [root];
      var steps = 0;
      while (stack.length && steps++ < 200000) {
        var node = stack.pop();
        if (!node || typeof node !== 'object') continue;
        if (Array.isArray(node)) {
          for (var i = node.length - 1; i >= 0; i--) {
            var item = node[i];
            if (item && typeof item === 'object') {
              if (isAdNode(item)) {
                try { node.splice(i, 1); } catch (e) {}
                continue;
              }
              stack.push(item);
            }
          }
        } else {
          for (var k in node) {
            if (!Object.prototype.hasOwnProperty.call(node, k)) continue;
            if (AD_KEYS[k] === 1) {
              try { delete node[k]; } catch (e) {}
              continue;
            }
            var v = node[k];
            if (v && typeof v === 'object') stack.push(v);
          }
        }
      }
      return root;
    }

    function hasMarker(text) {
      for (var i = 0; i < TEXT_MARKERS.length; i++) {
        if (text.indexOf(TEXT_MARKERS[i]) !== -1) return true;
      }
      return false;
    }

    function pruneText(text) {
      if (typeof text !== 'string' || text.length < 16) return null;
      if (!hasMarker(text)) return null;
      try {
        var data = JSON.parse(text);
        prune(data);
        return JSON.stringify(data);
      } catch (e) { return null; }
    }

    // 1. Intercept the inline globals YouTube's first HTML response defines:
    //    `window.ytInitialPlayerResponse` / `window.ytInitialData`.
    function guardGlobal(name) {
      try {
        var desc = Object.getOwnPropertyDescriptor(window, name);
        if (desc && desc.configurable === false) return;
        var stored = window[name];
        var commit = function (v) {
          if (v && typeof v === 'object') { try { prune(v); } catch (e) {} }
          return v;
        };
        if (stored !== undefined) {
          stored = commit(stored);
          Object.defineProperty(window, name, { value: stored, writable: true, configurable: true, enumerable: true });
        }
        Object.defineProperty(window, name, {
          configurable: true,
          enumerable: true,
          get: function () { return stored; },
          set: function (v) { stored = commit(v); }
        });
      } catch (e) {}
    }
    guardGlobal('ytInitialPlayerResponse');
    guardGlobal('ytInitialData');

    // 2. Patch JSON.parse for the initial/embedded data blobs scripts parse.
    try {
      var origParse = JSON.parse;
      JSON.parse = function (text, reviver) {
        var result = origParse.apply(this, arguments);
        try {
          if (typeof text === 'string' && text.length > 15 && hasMarker(text)) prune(result);
        } catch (e) {}
        return result;
      };
    } catch (e) {}

    function makeResponse(text, resp) {
      try {
        var r = new Response(text, { status: resp.status, statusText: resp.statusText, headers: resp.headers });
        try { Object.defineProperty(r, 'url', { value: resp.url }); } catch (e2) {}
        try { Object.defineProperty(r, 'redirected', { value: resp.redirected }); } catch (e3) {}
        return r;
      } catch (e) { return resp; }
    }

    function isApiUrl(url) {
      return typeof url === 'string' && (url.indexOf('/youtubei/') !== -1 || url.indexOf('/get_watch') !== -1 || url.indexOf('/reel_watch_sequence') !== -1 || url.indexOf('/resolve_url') !== -1);
    }

    // 3. Wrap fetch so /youtubei/ responses reach the page without ad payloads.
    try {
      var origFetch = window.fetch;
      if (origFetch) {
        window.fetch = function (input, init) {
          var url = '';
          try { url = typeof input === 'string' ? input : (input && input.url) || String(input || ''); } catch (e) {}
          var p = origFetch.apply(this, arguments);
          if (!isApiUrl(url)) return p;
          return p.then(function (resp) {
            try {
              if (!resp || resp.status === 204 || resp.status === 304) return resp;
              return resp.clone().text().then(function (txt) {
                var pruned = pruneText(txt);
                return pruned === null ? resp : makeResponse(pruned, resp);
              }).catch(function () { return resp; });
            } catch (e) { return resp; }
          });
        };
      }
    } catch (e) {}

    // 4. Patch XMLHttpRequest so /youtubei/ XHR responses are pruned too.
    try {
      var XP = XMLHttpRequest.prototype;
      var dText = Object.getOwnPropertyDescriptor(XP, 'responseText');
      var dResp = Object.getOwnPropertyDescriptor(XP, 'response');
      var dOpen = XP.open;
      XP.open = function (method, url) {
        try { this.__boldYtUrl = String(url || ''); } catch (e) {}
        return dOpen.apply(this, arguments);
      };
      var wantsPrune = function (xhr) {
        try { return xhr.readyState === 4 && isApiUrl(xhr.__boldYtUrl); } catch (e) { return false; }
      };
      if (dText && dText.get) {
        Object.defineProperty(XP, 'responseText', {
          configurable: true,
          get: function () {
            var t = dText.get.call(this);
            if (typeof t === 'string' && wantsPrune(this)) {
              var pr = pruneText(t);
              if (pr !== null) return pr;
            }
            return t;
          }
        });
      }
      if (dResp && dResp.get) {
        Object.defineProperty(XP, 'response', {
          configurable: true,
          get: function () {
            var r = dResp.get.call(this);
            try {
              if (!wantsPrune(this)) return r;
              var rt = this.responseType;
              if (rt === 'json') {
                if (r && typeof r === 'object') prune(r);
                return r;
              }
              if (rt === '' || rt === 'text') {
                if (typeof r === 'string') {
                  var pr = pruneText(r);
                  if (pr !== null) return pr;
                }
              }
            } catch (e) {}
            return r;
          }
        });
      }
    } catch (e) {}

    // 5. Hide YouTube's anti-adblock enforcement dialog if it ever renders.
    try {
      var css = 'ytd-enforcement-message-view-model,tp-yt-paper-dialog:has(ytd-enforcement-message-view-model),ytd-popup-container:has(ytd-enforcement-message-view-model),ytd-mealbar-promo-renderer{display:none !important;}';
      var addStyle = function () {
        try {
          if (document.getElementById('bold-yt-guard-style')) return;
          var root = document.head || document.documentElement;
          if (!root) return;
          var st = document.createElement('style');
          st.id = 'bold-yt-guard-style';
          st.textContent = css;
          root.appendChild(st);
        } catch (e) {}
      };
      addStyle();
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', addStyle, { once: true });
      }
    } catch (e) {}

    // 6. Built-in YouTube SponsorBlock auto-skip:
    //    Uses the privacy-preserving 4-char SHA-256 prefix API so SponsorBlock
    //    never learns which video you watch. Skips paid in-video sponsor reads
    //    from their start to ~2.2 seconds BEFORE they end so you never miss the
    //    creator returning to the main topic.
    try {
      var sbVideoId = '';
      var sbSegments = [];
      var sbSkipped = Object.create(null);
      var sbToastTimer = null;

      var showSkipToast = function (msg, isAr) {
        try {
          var hostEl = document.querySelector('.html5-video-player') || document.body;
          if (!hostEl) return;
          var old = document.getElementById('bold-sb-toast');
          if (old) old.remove();
          var el = document.createElement('div');
          el.id = 'bold-sb-toast';
          el.dir = isAr ? 'rtl' : 'ltr';
          el.textContent = msg;
          el.style.cssText = 'position:absolute;bottom:68px;' + (isAr ? 'right:18px;' : 'left:18px;') + 'z-index:999999;background:rgba(20,20,24,0.92);color:#F4EFE8;border:1px solid #E0632C;border-radius:10px;padding:8px 14px;font:600 13px/1.3 system-ui,sans-serif;pointer-events:none;box-shadow:0 6px 20px rgba(0,0,0,0.45);transition:opacity 0.25s;';
          hostEl.appendChild(el);
          if (sbToastTimer) clearTimeout(sbToastTimer);
          sbToastTimer = setTimeout(function () {
            try { el.style.opacity = '0'; setTimeout(function () { try { el.remove(); } catch (e) {} }, 260); } catch (e) {}
          }, 3000);
        } catch (e) {}
      };

      var currentVideoId = function () {
        try {
          var u = new URL(location.href);
          if (u.pathname === '/watch') return u.searchParams.get('v') || '';
          var m = u.pathname.match(/^\/shorts\/([A-Za-z0-9_-]{11})/);
          if (m) return m[1];
        } catch (e) {}
        return '';
      };

      var sha256Hex4 = function (str) {
        if (!window.crypto || !window.crypto.subtle) return Promise.resolve('');
        var bytes = new TextEncoder().encode(str);
        return window.crypto.subtle.digest('SHA-256', bytes).then(function (buf) {
          var arr = new Uint8Array(buf);
          var hex = '';
          for (var i = 0; i < 2; i++) hex += arr[i].toString(16).padStart(2, '0');
          return hex;
        }).catch(function () { return ''; });
      };

      var isSponsorSkipEnabled = function () {
        return (typeof window.__boldSponsorSkip === 'boolean') ? window.__boldSponsorSkip : __BOLD_SPONSOR_SKIP__;
      };

      var loadSponsorSegments = function (vid) {
        if (!isSponsorSkipEnabled()) return;
        if (!vid || vid === sbVideoId) return;
        sbVideoId = vid;
        sbSegments = [];
        sbSkipped = Object.create(null);
        sha256Hex4(vid).then(function (prefix) {
          if (!prefix || sbVideoId !== vid) return;
          var api = 'https://sponsor.ajay.app/api/skipSegments/' + prefix + '?categories=%5B%22sponsor%22%2C%22selfpromo%22%5D';
          origFetch(api, { method: 'GET', mode: 'cors', credentials: 'omit' }).then(function (resp) {
            if (!resp || !resp.ok) return null;
            return resp.json();
          }).then(function (list) {
            if (!Array.isArray(list) || sbVideoId !== vid) return;
            for (var i = 0; i < list.length; i++) {
              if (list[i] && list[i].videoID === vid && Array.isArray(list[i].segments)) {
                sbSegments = list[i].segments.filter(function (s) {
                  return s && Array.isArray(s.segment) && s.segment.length === 2 && (s.segment[1] - s.segment[0]) >= 4.0;
                });
                break;
              }
            }
          }).catch(function () {});
        });
      };

      var checkSponsorSkip = function () {
        if (document.hidden || !isSponsorSkipEnabled()) return;
        var vid = currentVideoId();
        if (vid && vid !== sbVideoId) loadSponsorSegments(vid);
        if (!sbSegments.length) return;
        var video = document.querySelector('video.html5-main-video') || document.querySelector('video');
        if (!video || video.paused || !isFinite(video.currentTime)) return;
        var t = video.currentTime;
        for (var i = 0; i < sbSegments.length; i++) {
          var seg = sbSegments[i];
          var start = seg.segment[0];
          var end = seg.segment[1];
          var target = Math.max(start, end - 2.2);
          var key = seg.UUID || (start + '-' + end);
          if (sbSkipped[key] && t < start - 0.5) {
            sbSkipped[key] = false;
          }
          if (!sbSkipped[key] && t >= start && t < target - 0.5) {
            sbSkipped[key] = true;
            video.currentTime = target;
            var lang = window.__boldLang || '__BOLD_LANG__';
            var isAr = lang === 'ar';
            showSkipToast(isAr ? 'Bold · تم تخطي الإعلان المدفوع' : 'Bold · Skipped sponsored segment', isAr);
            break;
          }
        }
      };

      window.addEventListener('yt-navigate-finish', function () {
        var vid = currentVideoId();
        if (vid) loadSponsorSegments(vid);
      });
      setInterval(checkSponsorSkip, 400);
    } catch (e) {}
  } catch (e) {}
})();"#;

fn cosmetic_css_script(selectors: &[String]) -> String {
    let list = serde_json::to_string(selectors).unwrap_or_else(|_| "[]".to_string());
    COSMETIC_CSS_TEMPLATE.replace("__SELECTORS__", &list)
}

/// Builds the per-navigation script injected before any page script runs:
/// EasyPrivacy scriptlets, URL-specific cosmetic CSS and the YouTube guard.
/// Fingerprint hardening is registered separately as a persistent script at
/// tab creation so it also covers the very first document of the tab.
fn document_start_script(shield: &Shield, url: &Url) -> Option<String> {
    let mut script = String::new();
    let host = url.host_str().unwrap_or_default();
    if shield.site_enabled(host) && shield.config().block_ads {
        script.push_str(anti_adblock_defuser_script());
        script.push('\n');
    }
    let cosmetic = shield.cosmetic(url, &[], &[]);
    if !cosmetic.hide_selectors.is_empty() {
        script.push_str(&cosmetic_css_script(&cosmetic.hide_selectors));
        script.push('\n');
    }
    if !cosmetic.injected_script.is_empty() {
        script.push_str(&cosmetic.injected_script);
        script.push('\n');
    }
    if url.host_str().map(|host| host == "youtube.com" || host.ends_with(".youtube.com") || host == "youtube-nocookie.com" || host.ends_with(".youtube-nocookie.com")).unwrap_or(false) {
        let lang_code = if crate::pages::is_rtl() { "ar" } else { "en" };
        let sb_flag = if crate::pages::sponsor_skip_enabled() { "true" } else { "false" };
        script.push_str(
            &YOUTUBE_AD_GUARD_JS
                .replace("__BOLD_LANG__", lang_code)
                .replace("__BOLD_SPONSOR_SKIP__", sb_flag),
        );
        script.push('\n');
    }
    if script.trim().is_empty() { None } else { Some(script) }
}

/// Registers a script to run before any page script in every document and
/// records its id so it can be removed later.
fn add_document_script(webview: &ICoreWebView2, script: &str, ids: &Arc<Mutex<Vec<String>>>) {
    if script.trim().is_empty() {
        return;
    }
    let ids = Arc::clone(ids);
    let wide = CoTaskMemPWSTR::from(script);
    unsafe {
        let handler = AddScriptToExecuteOnDocumentCreatedCompletedHandler::create(Box::new(
            move |_error, id| {
                if !id.is_empty() {
                    match ids.lock() {
                        Ok(mut list) => list.push(id),
                        Err(poisoned) => poisoned.into_inner().push(id),
                    }
                }
                Ok(())
            },
        ));
        let _ = webview.AddScriptToExecuteOnDocumentCreated(*wide.as_ref().as_pcwstr(), &handler);
    }
}

fn remove_document_scripts(webview: &ICoreWebView2, ids: &Arc<Mutex<Vec<String>>>) {
    let previous: Vec<String> = match ids.lock() {
        Ok(mut list) => list.drain(..).collect(),
        Err(poisoned) => poisoned.into_inner().drain(..).collect(),
    };
    for id in previous {
        let wide: Vec<u16> = id.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let _ = webview.RemoveScriptToExecuteOnDocumentCreated(PCWSTR(wide.as_ptr()));
        }
    }
}

/// Registers the per-navigation document-start script for an upcoming
/// top-level navigation and removes the script registered for the previous
/// page. Called from the `NavigationStarting` handler, before the new document
/// is created. The persistent hardening script is left untouched.
fn register_page_script(
    webview: &ICoreWebView2,
    shield: &Shield,
    url: &Url,
    script_ids: &Arc<Mutex<Vec<String>>>,
    doc_start_url: &Arc<Mutex<String>>,
) {
    remove_document_scripts(webview, script_ids);
    let doc_value = if matches!(url.scheme(), "http" | "https") { url.to_string() } else { String::new() };
    match doc_start_url.lock() {
        Ok(mut last) => *last = doc_value,
        Err(poisoned) => *poisoned.into_inner() = doc_value,
    }
    if !matches!(url.scheme(), "http" | "https") {
        return;
    }
    let host = url.host_str().unwrap_or_default();
    let active = shield.site_enabled(host) && shield.config().block_ads;
    let mut script = document_start_script(shield, url).unwrap_or_default();
    if active {
        if !script.is_empty() {
            script.push('\n');
        }
        script.push_str(COSMETIC_COLLECTOR_JS);
    }
    if script.trim().is_empty() {
        return;
    }
    add_document_script(webview, &script, script_ids);
}

/// Creates an in-memory COM `IStream` from `bytes` via `shlwapi!SHCreateMemStream`
/// without requiring extra `windows` raw-dylib import libs on GNU toolchains.
fn bytes_to_istream(bytes: &[u8]) -> Option<IStream> {
    use std::ffi::c_void;
    use std::sync::OnceLock;
    type FnPtr = unsafe extern "system" fn(*const u8, u32) -> *mut c_void;
    static PROC: OnceLock<Option<FnPtr>> = OnceLock::new();
    let func = (*PROC.get_or_init(|| unsafe {
        let hmod = LoadLibraryW(w!("shlwapi.dll")).ok()?;
        let sym = GetProcAddress(hmod, windows::core::s!("SHCreateMemStream"))?;
        Some(std::mem::transmute::<_, FnPtr>(sym))
    }))?;
    let len = u32::try_from(bytes.len()).ok()?;
    unsafe {
        let raw = func(bytes.as_ptr(), len);
        if raw.is_null() {
            None
        } else {
            Some(IStream::from_raw(raw))
        }
    }
}

fn resource_type_for(context: COREWEBVIEW2_WEB_RESOURCE_CONTEXT) -> ResourceType {
    match context {
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT => ResourceType::Document,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET => ResourceType::Stylesheet,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE => ResourceType::Image,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA => ResourceType::Media,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT => ResourceType::Font,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT => ResourceType::Script,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH => ResourceType::XmlHttpRequest,
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET => ResourceType::WebSocket,
        _ => ResourceType::Other,
    }
}

fn web_error_label(status: COREWEBVIEW2_WEB_ERROR_STATUS) -> String {
    match status {
        COREWEBVIEW2_WEB_ERROR_STATUS_UNKNOWN => "Unknown error",
        COREWEBVIEW2_WEB_ERROR_STATUS_CERTIFICATE_COMMON_NAME_IS_INCORRECT => "Certificate common name is incorrect",
        COREWEBVIEW2_WEB_ERROR_STATUS_CERTIFICATE_EXPIRED => "Certificate has expired",
        COREWEBVIEW2_WEB_ERROR_STATUS_CLIENT_CERTIFICATE_CONTAINS_ERRORS => "Client certificate contains errors",
        COREWEBVIEW2_WEB_ERROR_STATUS_CERTIFICATE_REVOKED => "Certificate was revoked",
        COREWEBVIEW2_WEB_ERROR_STATUS_CERTIFICATE_IS_INVALID => "Certificate is invalid",
        COREWEBVIEW2_WEB_ERROR_STATUS_SERVER_UNREACHABLE => "Server is unreachable",
        COREWEBVIEW2_WEB_ERROR_STATUS_TIMEOUT => "Connection timed out",
        COREWEBVIEW2_WEB_ERROR_STATUS_ERROR_HTTP_INVALID_SERVER_RESPONSE => "Invalid server response",
        COREWEBVIEW2_WEB_ERROR_STATUS_CONNECTION_ABORTED => "Connection was aborted",
        COREWEBVIEW2_WEB_ERROR_STATUS_CONNECTION_RESET => "Connection was reset",
        COREWEBVIEW2_WEB_ERROR_STATUS_DISCONNECTED => "You are offline",
        COREWEBVIEW2_WEB_ERROR_STATUS_CANNOT_CONNECT => "Cannot connect to the site",
        COREWEBVIEW2_WEB_ERROR_STATUS_HOST_NAME_NOT_RESOLVED => "Server address could not be found",
        COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED => "Operation was cancelled",
        COREWEBVIEW2_WEB_ERROR_STATUS_REDIRECT_FAILED => "Redirect failed",
        COREWEBVIEW2_WEB_ERROR_STATUS_UNEXPECTED_ERROR => "Unexpected error",
        other => return format!("Navigation failed ({other:?})"),
    }.to_string()
}

fn shortcut_for(vk: u32, ctrl: bool, shift: bool, alt: bool) -> Option<WebShortcut> {
    let probe = WebShortcut { ctrl, shift, alt, vk };
    probe.action().map(|_| probe)
}

pub fn show_popup_menu(parent: HWND, entries: &[MenuEntry]) -> Option<usize> {
    if entries.is_empty() || parent.0.is_null() { return None; }
    unsafe {
        let menu = CreatePopupMenu().ok()?;
        let mut ids: Vec<(usize, usize)> = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            match entry {
                MenuEntry::Separator => { let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null()); }
                MenuEntry::Action(text) => { let id = index + 1; let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect(); let _ = AppendMenuW(menu, MF_STRING, id, PCWSTR(wide.as_ptr())); ids.push((id, index)); }
                MenuEntry::Disabled(text) => { let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect(); let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, PCWSTR(wide.as_ptr())); }
            }
        }
        let mut pt = POINT::default();
        if GetCursorPos(&mut pt).is_err() { let _ = DestroyMenu(menu); return None; }
        let _ = SetForegroundWindow(parent);
        let cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON | TPM_TOPALIGN | TPM_LEFTALIGN, pt.x, pt.y, Some(0), parent, None).0 as usize;
        let _ = PostMessageW(Some(parent), WM_NULL, windows::Win32::Foundation::WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);
        if cmd == 0 { None } else { ids.iter().find(|(id, _)| *id == cmd).map(|(_, index)| *index) }
    }
}

fn set_background(controller: &ICoreWebView2Controller, dark: bool) {
    if let Ok(controller2) = controller.cast::<ICoreWebView2Controller2>() {
        let color = if dark { COREWEBVIEW2_COLOR { A: 255, R: 17, G: 17, B: 20 } } else { COREWEBVIEW2_COLOR { A: 255, R: 250, G: 250, B: 250 } };
        unsafe { let _ = controller2.SetDefaultBackgroundColor(color); }
    }
}

impl WebEngine {
    pub fn new(parent: Option<HWND>, private: bool, shield: Arc<Shield>, phishing: Arc<PhishingGuard>, _dark: bool) -> std::result::Result<Self, String> {
        unsafe { let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED); }
        cleanup_orphaned_private_profiles();
        let parent = parent.filter(|h| !h.0.is_null()).or_else(find_app_window).ok_or_else(|| "Bold window handle is not available".to_string())?;
        let folder = user_data_dir(private);
        let environment = create_environment(&folder).map_err(|e| format!("{e:?}"))?;
        let (tx, rx) = mpsc::channel();
        let engine = Self { environment, parent, in_private: private, temp_dir: if private { Some(folder) } else { None }, views: HashMap::new(), bg_download_views: HashMap::new(), active_downloads: Arc::new(Mutex::new(HashMap::new())), next_dl_id: Arc::new(std::sync::atomic::AtomicU64::new(1)), tx, rx, wake: Arc::new(Mutex::new(None)), bounds: RECT { left: 0, top: 96, right: 1280, bottom: 800 }, shield, phishing };
        Ok(engine)
    }

    /// Lets WebView2 callbacks request a repaint as soon as an event arrives.
    pub fn set_wake_context(&self, ctx: eframe::egui::Context) {
        if let Ok(mut guard) = self.wake.lock() {
            *guard = Some(ctx);
        }
    }

    pub fn parent(&self) -> HWND { self.parent }
    pub fn poll(&self) -> Vec<WebEvent> { self.rx.try_iter().collect() }
    pub fn in_private(&self) -> bool { self.in_private }
    pub fn sync(&mut self, active_tab: Option<u64>, bounds: RECT, _dark: bool) {
        self.bounds = bounds;
        for (id, view) in self.views.iter_mut() {
            let show = Some(*id) == active_tab;
            unsafe {
                if show {
                    if view.bounds != bounds {
                        let _ = view.controller.SetBounds(bounds);
                        view.bounds = bounds;
                    }
                    if !view.visible {
                        let _ = view.controller.SetIsVisible(true);
                        view.visible = true;
                        // Restore normal memory target when tab becomes active.
                        if let Ok(wv19) = view.webview.cast::<ICoreWebView2_19>() {
                            let _ = wv19.SetMemoryUsageTargetLevel(
                                COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
                            );
                        }
                    }
                } else if view.visible {
                    let _ = view.controller.SetIsVisible(false);
                    view.visible = false;
                    // Ask Chromium to release unused memory on hidden background tabs
                    // without breaking background audio playback.
                    if let Ok(wv19) = view.webview.cast::<ICoreWebView2_19>() {
                        let _ = wv19.SetMemoryUsageTargetLevel(
                            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
                        );
                    }
                }
            }
        }
    }
    fn create_tab_view(&mut self, tab_id: u64, dark: bool) -> std::result::Result<TabView, Webview2Error> {
        let (tx, rx) = mpsc::channel::<std::result::Result<ICoreWebView2Controller, Webview2Error>>();
        let env = self.environment.clone(); let env10 = self.environment.cast::<ICoreWebView2Environment10>().ok();
        let private = self.in_private; let parent = self.parent;
        let wait = CreateCoreWebView2ControllerCompletedHandler::wait_for_async_operation(
            Box::new(move |handler| unsafe {
                if private { if let Some(env10) = &env10 { let options = env10.CreateCoreWebView2ControllerOptions()?; options.SetIsInPrivateModeEnabled(true)?; return env10.CreateCoreWebView2ControllerWithOptions(parent, &options, &handler).map_err(Webview2Error::WindowsError); } }
                env.CreateCoreWebView2Controller(parent, &handler).map_err(Webview2Error::WindowsError)
            }),
            Box::new(move |error_code, controller| { let _ = tx.send(error_result(error_code, controller)); Ok(()) }),
        );
        if let Err(e) = wait { return Err(e); }
        let controller = rx.try_recv().map_err(|_| Webview2Error::WindowsError(windows::core::Error::from(E_POINTER)))??;
        let webview = unsafe { controller.CoreWebView2() }.map_err(Webview2Error::WindowsError)?;
        let bounds = self.bounds;
        unsafe { let _ = controller.SetBounds(bounds); let _ = controller.SetIsVisible(false); }
        set_background(&controller, dark);
        let last_url = Arc::new(Mutex::new(String::new()));
        let hardening_ids = self.register_handlers(tab_id, &controller, &webview, Arc::clone(&last_url))?;
        Ok(TabView { controller, webview, visible: false, bounds, last_url, hardening_ids })
    }
    /// Re-registers the persistent fingerprint-hardening script on every open
    /// tab (called when the fingerprint setting is toggled).
    pub fn refresh_hardening(&mut self) {
        let script = self.shield.hardening_script_global();
        for view in self.views.values() {
            remove_document_scripts(&view.webview, &view.hardening_ids);
            if let Some(script) = script.as_deref() {
                add_document_script(&view.webview, script, &view.hardening_ids);
            }
        }
    }

    /// Returns `ICoreWebView2Profile7` for managing Chrome browser extensions,
    /// creating a hidden bootstrap WebView2 controller if no web tab exists yet.
    fn ensure_profile7(&mut self) -> std::result::Result<ICoreWebView2Profile7, String> {
        const EXT_BOOTSTRAP_TAB: u64 = u64::MAX - 1;
        if self.views.is_empty() {
            let view = self
                .create_tab_view(EXT_BOOTSTRAP_TAB, true)
                .map_err(|e| format!("Could not initialize WebView2 profile: {e:?}"))?;
            self.views.insert(EXT_BOOTSTRAP_TAB, view);
        }
        let view = self
            .views
            .values()
            .next()
            .ok_or_else(|| "No WebView2 instance available".to_string())?;
        let wv13: ICoreWebView2_13 = view
            .webview
            .cast()
            .map_err(|e| format!("WebView2 runtime does not support Profile API: {e:?}"))?;
        let profile = unsafe { wv13.Profile() }
            .map_err(|e| format!("Failed to access WebView2 profile: {e:?}"))?;
        profile
            .cast::<ICoreWebView2Profile7>()
            .map_err(|e| format!("WebView2 runtime does not support Browser Extensions API: {e:?}"))
    }

    /// Loads an unpacked Chrome extension folder into the active WebView2 profile.
    pub fn add_extension_folder(&mut self, folder: &str) {
        let tx = EventTx { tx: self.tx.clone(), wake: Arc::clone(&self.wake) };
        let profile = match self.ensure_profile7() {
            Ok(p) => p,
            Err(err) => {
                let _ = tx.send(WebEvent::ExtensionStatus(err));
                return;
            }
        };
        let wide = CoTaskMemPWSTR::from(folder);
        let profile_for_refresh = profile.clone();
        unsafe {
            let handler = ProfileAddBrowserExtensionCompletedHandler::create(Box::new(
                move |err, ext| {
                    match (err, ext) {
                        (Ok(()), Some(ext)) => {
                            let mut p = PWSTR::null();
                            let name = if ext.Name(&mut p).is_ok() {
                                take_pwstr(p)
                            } else {
                                "Extension".to_string()
                            };
                            let _ = tx.send(WebEvent::ExtensionStatus(format!(
                                "Extension installed: {name}"
                            )));
                            fetch_extensions_async(&profile_for_refresh, tx.clone());
                        }
                        (Err(e), _) => {
                            let _ = tx.send(WebEvent::ExtensionStatus(format!(
                                "Failed to load extension: {e:?}"
                            )));
                        }
                        _ => {
                            let _ = tx.send(WebEvent::ExtensionStatus(
                                "Extension could not be loaded (check manifest.json).".to_string(),
                            ));
                        }
                    }
                    Ok(())
                },
            ));
            if let Err(e) = profile.AddBrowserExtension(*wide.as_ref().as_pcwstr(), &handler) {
                let _ = self.tx.send(WebEvent::ExtensionStatus(format!(
                    "AddBrowserExtension failed: {e:?}"
                )));
            }
        }
    }

    /// Queries the list of installed Chrome extensions in the current profile.
    pub fn refresh_extensions(&mut self) {
        let tx = EventTx { tx: self.tx.clone(), wake: Arc::clone(&self.wake) };
        match self.ensure_profile7() {
            Ok(profile) => fetch_extensions_async(&profile, tx),
            Err(err) => {
                let _ = tx.send(WebEvent::ExtensionStatus(err));
            }
        }
    }

    /// Enables or disables an installed Chrome extension by ID.
    pub fn set_extension_enabled(&mut self, ext_id: &str, enabled: bool) {
        let tx = EventTx { tx: self.tx.clone(), wake: Arc::clone(&self.wake) };
        let profile = match self.ensure_profile7() {
            Ok(p) => p,
            Err(err) => {
                let _ = tx.send(WebEvent::ExtensionStatus(err));
                return;
            }
        };
        let target_id = ext_id.to_string();
        let profile_refresh = profile.clone();
        unsafe {
            let handler = ProfileGetBrowserExtensionsCompletedHandler::create(Box::new(
                move |_err, list| {
                    if let Some(list) = list {
                        let mut count = 0u32;
                        let _ = list.Count(&mut count);
                        for i in 0..count {
                            if let Ok(ext) = list.GetValueAtIndex(i) {
                                let mut p = PWSTR::null();
                                if ext.Id(&mut p).is_ok() && take_pwstr(p) == target_id {
                                    let tx2 = tx.clone();
                                    let pr2 = profile_refresh.clone();
                                    let h = BrowserExtensionEnableCompletedHandler::create(Box::new(
                                        move |_e| {
                                            fetch_extensions_async(&pr2, tx2.clone());
                                            Ok(())
                                        },
                                    ));
                                    let _ = ext.Enable(enabled, &h);
                                    break;
                                }
                            }
                        }
                    }
                    Ok(())
                },
            ));
            let _ = profile.GetBrowserExtensions(&handler);
        }
    }

    /// Removes an installed Chrome extension by ID.
    pub fn remove_extension(&mut self, ext_id: &str) {
        let tx = EventTx { tx: self.tx.clone(), wake: Arc::clone(&self.wake) };
        let profile = match self.ensure_profile7() {
            Ok(p) => p,
            Err(err) => {
                let _ = tx.send(WebEvent::ExtensionStatus(err));
                return;
            }
        };
        let target_id = ext_id.to_string();
        let profile_refresh = profile.clone();
        unsafe {
            let handler = ProfileGetBrowserExtensionsCompletedHandler::create(Box::new(
                move |_err, list| {
                    if let Some(list) = list {
                        let mut count = 0u32;
                        let _ = list.Count(&mut count);
                        for i in 0..count {
                            if let Ok(ext) = list.GetValueAtIndex(i) {
                                let mut p = PWSTR::null();
                                if ext.Id(&mut p).is_ok() && take_pwstr(p) == target_id {
                                    let tx2 = tx.clone();
                                    let pr2 = profile_refresh.clone();
                                    let h = BrowserExtensionRemoveCompletedHandler::create(Box::new(
                                        move |_e| {
                                            let _ = tx2.send(WebEvent::ExtensionStatus(
                                                "Extension removed".to_string(),
                                            ));
                                            fetch_extensions_async(&pr2, tx2.clone());
                                            Ok(())
                                        },
                                    ));
                                    let _ = ext.Remove(&h);
                                    break;
                                }
                            }
                        }
                    }
                    Ok(())
                },
            ));
            let _ = profile.GetBrowserExtensions(&handler);
        }
    }
    fn register_handlers(&self, tab_id: u64, controller: &ICoreWebView2Controller, webview: &ICoreWebView2, last_url: Arc<Mutex<String>>) -> std::result::Result<Arc<Mutex<Vec<String>>>, Webview2Error> {
        let tx = EventTx { tx: self.tx.clone(), wake: Arc::clone(&self.wake) };
        let hardening_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        unsafe {
            let settings = webview.Settings().map_err(Webview2Error::WindowsError)?;
            // Disable WebView2's built-in Microsoft Edge DevTools window so F12
            // and Inspect always open Bold's own native DevTools panel.
            let _ = settings.SetAreDevToolsEnabled(false);
            let _ = settings.SetAreHostObjectsAllowed(false);
            let _ = settings.SetAreDefaultContextMenusEnabled(true);
            let _ = settings.SetIsStatusBarEnabled(true); let _ = settings.SetIsZoomControlEnabled(true);
            let _ = settings.SetAreDefaultScriptDialogsEnabled(true);
            let _ = settings.SetIsBuiltInErrorPageEnabled(true);
            if let Ok(s3) = settings.cast::<ICoreWebView2Settings3>() { let _ = s3.SetAreBrowserAcceleratorKeysEnabled(true); }
            if let Ok(s4) = settings.cast::<ICoreWebView2Settings4>() { let _ = s4.SetIsPasswordAutosaveEnabled(false); let _ = s4.SetIsGeneralAutofillEnabled(false); }
            // Present one coherent Chrome identity built from the actual
            // WebView2 runtime version: settings User-Agent for navigation and
            // a DevTools Emulation override so navigator.userAgent,
            // navigator.userAgentData and the Client Hints request headers all
            // agree with each other and with the engine's real feature set.
            let profile = chrome_profile();
            if let Ok(s2) = settings.cast::<ICoreWebView2Settings2>() {
                let ua: Vec<u16> = profile.user_agent.encode_utf16().chain(std::iter::once(0)).collect();
                let _ = s2.SetUserAgent(PCWSTR(ua.as_ptr()));
            }
            {
                let params = CoTaskMemPWSTR::from(profile.override_json.as_str());
                let _ = webview.CallDevToolsProtocolMethod(
                    w!("Emulation.setUserAgentOverride"),
                    *params.as_ref().as_pcwstr(),
                    &CallDevToolsProtocolMethodCompletedHandler::create(Box::new(|_, _| Ok(()))),
                );
            }
            // Persistent fingerprint hardening: registered once per tab before
            // any navigation so even the very first document is covered.
            if let Some(script) = self.shield.hardening_script_global() {
                add_document_script(webview, &script, &hardening_ids);
            }
            // Persistent password manager bridge (only runs in non-private tabs).
            if !self.in_private {
                let dummy_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
                add_document_script(webview, PASSWORD_MANAGER_JS, &dummy_ids);
            }
            let mut token = 0i64;
            { let tx = tx.clone(); let _ = webview.add_DocumentTitleChanged(&DocumentTitleChangedEventHandler::create(Box::new(move |sender, _| { if let Some(wv) = sender { let mut p = PWSTR::null(); if wv.DocumentTitle(&mut p).is_ok() { let title = take_pwstr(p); let _ = tx.send(WebEvent::Title { tab_id, title }); } } Ok(()) })), &mut token); }
            { let tx = tx.clone(); let last_url = Arc::clone(&last_url); let _ = webview.add_SourceChanged(&SourceChangedEventHandler::create(Box::new(move |sender, _| { if let Some(wv) = sender { let mut p = PWSTR::null(); if wv.Source(&mut p).is_ok() { let url = take_pwstr(p); if let Ok(mut cur) = last_url.lock() { *cur = url.clone(); } let _ = tx.send(WebEvent::Source { tab_id, url }); } } Ok(()) })), &mut token); }
            let script_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let doc_start_url: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
            {
                let tx = tx.clone();
                let last_url = Arc::clone(&last_url);
                let shield = Arc::clone(&self.shield);
                let phishing = Arc::clone(&self.phishing);
                let wv = webview.clone();
                let script_ids = Arc::clone(&script_ids);
                let doc_start_url = Arc::clone(&doc_start_url);
                let _ = webview.add_NavigationStarting(&NavigationStartingEventHandler::create(Box::new(move |_sender, args| {
                    if let Some(args) = args {
                        let mut p = PWSTR::null();
                        if args.Uri(&mut p).is_ok() {
                            let url = take_pwstr(p);
                            if let Ok(parsed) = Url::parse(&url) {
                                // SECURITY: Block dangerous OS/protocol handlers (file://, javascript:,
                                // data:, ms-msdt:, search-ms:, shell:, ms-appinstaller:, edge://, etc.)
                                // on top-level navigations.
                                let scheme = parsed.scheme();
                                let allowed_scheme = matches!(
                                    scheme,
                                    "http" | "https" | "about" | "blob" | "bold" | "mailto" | "chrome-extension"
                                );
                                if !allowed_scheme {
                                    let _ = args.SetCancel(true);
                                    return Ok(());
                                }
                                if let PhishingVerdict::Blocked { reason } = phishing.check_url(&parsed) {
                                    let _ = args.SetCancel(true);
                                    let _ = tx.send(WebEvent::PhishingBlocked { tab_id, url, reason });
                                    return Ok(());
                                }
                                // PRIVACY: Strip tracking query parameters (utm_*, fbclid, gclid, etc.)
                                // on top-level http/https navigations before the server ever sees them.
                                if matches!(scheme, "http" | "https") && shield.config().enabled && shield.config().strip_tracking_params {
                                    let cleaned = bold_shield::strip_tracking_params(&parsed);
                                    if !cleaned.removed.is_empty() {
                                        let clean_str = cleaned.url.to_string();
                                        if clean_str != url {
                                            let _ = args.SetCancel(true);
                                            let wide = CoTaskMemPWSTR::from(clean_str.as_str());
                                            let _ = wv.Navigate(*wide.as_ref().as_pcwstr());
                                            return Ok(());
                                        }
                                    }
                                }
                                if let Ok(mut cur) = last_url.lock() { *cur = url.clone(); }
                                register_page_script(&wv, &shield, &parsed, &script_ids, &doc_start_url);
                            } else if let Ok(mut cur) = last_url.lock() {
                                *cur = url.clone();
                            }
                            let _ = tx.send(WebEvent::NavigationStarting { tab_id, url });
                        }
                    }
                    Ok(())
                })), &mut token);
            }
            {
                // PRIVACY & SECURITY: Intercept site permission requests.
                // 1) Deny ALL permissions on insecure non-HTTPS origins (except localhost).
                // 2) Auto-deny silent fingerprinting/exfiltration permissions (Clipboard Read,
                //    Sensors, Local Fonts, File Read/Write, Auto-Downloads, Window Management).
                let _ = webview.add_PermissionRequested(&PermissionRequestedEventHandler::create(Box::new(move |_sender, args| {
                    let Some(args) = args else { return Ok(()); };
                    let mut uri_p = PWSTR::null();
                    let origin = if args.Uri(&mut uri_p).is_ok() {
                        take_pwstr(uri_p)
                    } else {
                        String::new()
                    };
                    let secure_origin = Url::parse(&origin)
                        .ok()
                        .map(|u| {
                            u.scheme() == "https"
                                || (u.scheme() == "http"
                                    && matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "::1")))
                        })
                        .unwrap_or(false);
                    if !secure_origin {
                        let _ = args.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY);
                        return Ok(());
                    }
                    let mut kind = COREWEBVIEW2_PERMISSION_KIND_UNKNOWN_PERMISSION;
                    if args.PermissionKind(&mut kind).is_ok() {
                        let deny = matches!(
                            kind,
                            COREWEBVIEW2_PERMISSION_KIND_CLIPBOARD_READ
                                | COREWEBVIEW2_PERMISSION_KIND_OTHER_SENSORS
                                | COREWEBVIEW2_PERMISSION_KIND_LOCAL_FONTS
                                | COREWEBVIEW2_PERMISSION_KIND_FILE_READ_WRITE
                                | COREWEBVIEW2_PERMISSION_KIND_MULTIPLE_AUTOMATIC_DOWNLOADS
                                | COREWEBVIEW2_PERMISSION_KIND_WINDOW_MANAGEMENT
                        );
                        if deny {
                            let _ = args.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY);
                        }
                    }
                    Ok(())
                })), &mut token);
            }
            {
                // Cosmetic filtering: the document-start collector reports the
                // page's class names and ids. We accumulate them per URL,
                // compute the matching hiding rules (URL-specific plus generic)
                // and inject/refresh a stylesheet in the live page. Scriptlets
                // for SPA navigations to a new URL are injected when the URL
                // changes (fresh documents already got them at document start).
                let shield = Arc::clone(&self.shield);
                let wv = webview.clone();
                let doc_start_url = Arc::clone(&doc_start_url);
                let tx_msg = tx.clone();
                let cosmetic_state: Arc<Mutex<CosmeticState>> = Arc::new(Mutex::new(CosmeticState::default()));
                let last_cred_ipc: Arc<Mutex<std::time::Instant>> =
                    Arc::new(Mutex::new(std::time::Instant::now() - std::time::Duration::from_secs(5)));
                let last_cosmetic_ipc: Arc<Mutex<std::time::Instant>> =
                    Arc::new(Mutex::new(std::time::Instant::now() - std::time::Duration::from_secs(5)));
                let _ = webview.add_WebMessageReceived(&WebMessageReceivedEventHandler::create(Box::new(move |sender, args| {
                    let Some(args) = args else { return Ok(()); };
                    let mut p = PWSTR::null();
                    if args.TryGetWebMessageAsString(&mut p).is_err() { return Ok(()); }
                    let text = take_pwstr(p);
                    // SECURITY: Cap IPC payload size (256 KiB) before JSON parsing to prevent DoS.
                    const MAX_IPC_BYTES: usize = 256 * 1024;
                    if text.len() > MAX_IPC_BYTES {
                        return Ok(());
                    }
                    if text.contains("bold-cred-") {
                        // Rate-limit credential IPC messages to max 1 per 500 ms per tab.
                        if let Ok(mut last) = last_cred_ipc.lock() {
                            if last.elapsed() < std::time::Duration::from_millis(500) {
                                return Ok(());
                            }
                            *last = std::time::Instant::now();
                        }
                        // SECURITY: Never trust `host` from the untrusted web message.
                        // Always read the host-verified top-level URL directly from WebView2.
                        let source_url = sender
                            .and_then(|wv_ref| {
                                let mut sp = PWSTR::null();
                                wv_ref.Source(&mut sp).ok().map(|_| take_pwstr(sp))
                            })
                            .and_then(|s| Url::parse(&s).ok());
                        let Some(src) = source_url else { return Ok(()); };
                        let host = src.host_str().unwrap_or_default().to_ascii_lowercase();
                        let is_local = host == "localhost" || host == "127.0.0.1";
                        let is_secure_origin = src.scheme() == "https" || (src.scheme() == "http" && is_local);
                        if !is_secure_origin || host.is_empty() {
                            return Ok(());
                        }
                        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                            let kind = value.get("type").and_then(|v| v.as_str()).unwrap_or_default();
                            if kind == "bold-cred-submit" {
                                let username = value.get("username").and_then(|v| v.as_str()).unwrap_or_default().to_string();
                                let password = value.get("password").and_then(|v| v.as_str()).unwrap_or_default().to_string();
                                if !username.is_empty() && !password.is_empty() && username.len() <= 512 && password.len() <= 1024 {
                                    let _ = tx_msg.send(WebEvent::CredentialsSubmitted { tab_id, host, username, password });
                                }
                            } else if kind == "bold-cred-field" {
                                let _ = tx_msg.send(WebEvent::LoginFieldDetected { tab_id, host });
                            }
                        }
                        return Ok(());
                    }
                    if !text.contains("bold-cosmetic") { return Ok(()); }
                    // Rate-limit cosmetic IPC bursts to max 1 per 150 ms per tab.
                    if let Ok(mut last) = last_cosmetic_ipc.lock() {
                        if last.elapsed() < std::time::Duration::from_millis(150) {
                            return Ok(());
                        }
                        *last = std::time::Instant::now();
                    }
                    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else { return Ok(()); };
                    let kind = value.get("type").and_then(|v| v.as_str()).unwrap_or_default();
                    if kind != "bold-cosmetic" && kind != "bold-cosmetic-refresh" { return Ok(()); }
                    // SECURITY: Read the host-verified top-level URL from WebView2 rather than
                    // trusting `value["url"]` from page JS.
                    let Some(url) = sender
                        .and_then(|wv_ref| {
                            let mut sp = PWSTR::null();
                            wv_ref.Source(&mut sp).ok().map(|_| take_pwstr(sp))
                        })
                        .and_then(|u| Url::parse(&u).ok())
                    else {
                        return Ok(());
                    };
                    if !matches!(url.scheme(), "http" | "https") { return Ok(()); }
                    let strings = |key: &str, max_items: usize| -> Vec<String> {
                        value
                            .get(key)
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str())
                                    .filter(|s| !s.is_empty() && s.len() <= 128)
                                    .take(max_items)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default()
                    };
                    let classes = strings("classes", 1500);
                    let ids = strings("ids", 800);
                    let mut state = match cosmetic_state.lock() { Ok(g) => g, Err(poisoned) => poisoned.into_inner() };
                    let mut spa_scriptlet = false;
                    if state.url != url.as_str() {
                        let had_url = !state.url.is_empty();
                        state.url = url.as_str().to_string();
                        state.classes.clear();
                        state.ids.clear();
                        state.last_selectors.clear();
                        let doc_url = doc_start_url.lock().map(|u| u.clone()).unwrap_or_default();
                        spa_scriptlet = had_url && doc_url != url.as_str();
                    }
                    // Cap accumulated per-tab class/id sets to prevent unbounded RAM growth.
                    for c in classes {
                        if state.classes.len() >= 4096 { break; }
                        state.classes.insert(c);
                    }
                    for id in ids {
                        if state.ids.len() >= 2048 { break; }
                        state.ids.insert(id);
                    }
                    let class_list: Vec<String> = state.classes.iter().cloned().collect();
                    let id_list: Vec<String> = state.ids.iter().cloned().collect();
                    let cosmetic = shield.cosmetic(&url, &class_list, &id_list);
                    let inject_scriptlet = spa_scriptlet && !cosmetic.injected_script.is_empty();
                    if state.last_selectors == cosmetic.hide_selectors && !inject_scriptlet {
                        return Ok(());
                    }
                    state.last_selectors = cosmetic.hide_selectors.clone();
                    drop(state);
                    if inject_scriptlet {
                        let wide = CoTaskMemPWSTR::from(cosmetic.injected_script.as_str());
                        let _ = wv.ExecuteScript(*wide.as_ref().as_pcwstr(), &ExecuteScriptCompletedHandler::create(Box::new(|_, _| Ok(()))));
                    }
                    let script = cosmetic_css_script(&cosmetic.hide_selectors);
                    let wide = CoTaskMemPWSTR::from(script.as_str());
                    let _ = wv.ExecuteScript(*wide.as_ref().as_pcwstr(), &ExecuteScriptCompletedHandler::create(Box::new(|_, _| Ok(()))));
                    Ok(())
                })), &mut token);
            }
            {
                let tx = tx.clone();
                let last_url = Arc::clone(&last_url);
                let _ = webview.add_NavigationCompleted(&NavigationCompletedEventHandler::create(Box::new(move |sender, args| {
                    if let Some(args) = args {
                        let mut ok = BOOL(0);
                        let _ = args.IsSuccess(&mut ok);
                        let success = ok.as_bool();
                        let mut error = String::new();
                        if !success {
                            let mut err_status = COREWEBVIEW2_WEB_ERROR_STATUS_UNKNOWN;
                            if args.WebErrorStatus(&mut err_status).is_ok() {
                                error = web_error_label(err_status);
                            }
                        }
                        let url = sender
                            .and_then(|wv| {
                                let mut p = PWSTR::null();
                                wv.Source(&mut p).ok().map(|_| take_pwstr(p))
                            })
                            .or_else(|| last_url.lock().ok().map(|u| u.clone()))
                            .unwrap_or_default();
                        let _ = tx.send(WebEvent::NavigationCompleted { tab_id, url, success, error });
                    }
                    Ok(())
                })), &mut token);
            }
            { let tx = tx.clone(); let _ = webview.add_HistoryChanged(&HistoryChangedEventHandler::create(Box::new(move |sender, _| { if let Some(wv) = sender { let mut back = BOOL(0); let mut fwd = BOOL(0); let _ = wv.CanGoBack(&mut back); let _ = wv.CanGoForward(&mut fwd); let _ = tx.send(WebEvent::HistoryChanged { tab_id, can_back: back.as_bool(), can_forward: fwd.as_bool() }); } Ok(()) })), &mut token); }
            {
                // HTML5 fullscreen (video players, games): tell the host so it
                // can stretch the WebView2 surface over the whole window.
                let tx = tx.clone();
                let _ = webview.add_ContainsFullScreenElementChanged(&ContainsFullScreenElementChangedEventHandler::create(Box::new(move |sender, _| {
                    if let Some(wv) = sender {
                        let mut has = BOOL(0);
                        let _ = wv.ContainsFullScreenElement(&mut has);
                        let _ = tx.send(WebEvent::Fullscreen { tab_id, active: has.as_bool() });
                    }
                    Ok(())
                })), &mut token);
            }
            {
                // Hook WebView2 downloads: suppress WebView2's default Edge popup
                // (`SetHandled(true)`) so Bold's own sleek download tray displays
                // live progress and automatically runs the virus scanner on finish.
                if let Ok(wv4) = webview.cast::<ICoreWebView2_4>() {
                    let tx_dl = tx.clone();
                    let next_dl_id = Arc::clone(&self.next_dl_id);
                    let active_dls = Arc::clone(&self.active_downloads);
                    let _ = wv4.add_DownloadStarting(
                        &DownloadStartingEventHandler::create(Box::new(move |_sender, args| {
                            let Some(args) = args else { return Ok(()); };
                            // Hide WebView2's built-in Edge download UI; Bold draws its own.
                            let _ = args.SetHandled(true);
                            let Ok(op) = args.DownloadOperation() else { return Ok(()); };
                            let dl_id = next_dl_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if let Ok(mut map) = active_dls.lock() {
                                map.insert(dl_id, op.clone());
                            }
                            let mut p = PWSTR::null();
                            let initial_path = if args.ResultFilePath(&mut p).is_ok() {
                                take_pwstr(p)
                            } else {
                                String::new()
                            };
                            let file_name = std::path::Path::new(&initial_path)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("download")
                                .to_string();
                            let mut total_i64 = 0i64;
                            let _ = op.TotalBytesToReceive(&mut total_i64);
                            let total = total_i64.max(0) as u64;
                            let _ = tx_dl.send(WebEvent::DownloadProgress {
                                tab_id,
                                id: dl_id,
                                file_name: file_name.clone(),
                                path: initial_path.clone(),
                                received: 0,
                                total,
                                done: false,
                                failed: false,
                            });

                            let tx_bytes = tx_dl.clone();
                            let fname_b = file_name.clone();
                            let path_b = initial_path.clone();
                            let mut bytes_token = 0i64;
                            let _ = op.add_BytesReceivedChanged(
                                &BytesReceivedChangedEventHandler::create(Box::new(move |dl_sender, _| {
                                    if let Some(dl) = dl_sender {
                                        let mut recv_i64 = 0i64;
                                        let mut tot_i64 = 0i64;
                                        let _ = dl.BytesReceived(&mut recv_i64);
                                        let _ = dl.TotalBytesToReceive(&mut tot_i64);
                                        let _ = tx_bytes.send(WebEvent::DownloadProgress {
                                            tab_id,
                                            id: dl_id,
                                            file_name: fname_b.clone(),
                                            path: path_b.clone(),
                                            received: recv_i64.max(0) as u64,
                                            total: tot_i64.max(0) as u64,
                                            done: false,
                                            failed: false,
                                        });
                                    }
                                    Ok(())
                                })),
                                &mut bytes_token,
                            );

                            let tx_state = tx_dl.clone();
                            let active_dls_state = Arc::clone(&active_dls);
                            let fname_s = file_name;
                            let mut state_token = 0i64;
                            let _ = op.add_StateChanged(
                                &StateChangedEventHandler::create(Box::new(move |dl_sender, _| {
                                    if let Some(dl) = dl_sender {
                                        let mut st = COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS;
                                        if dl.State(&mut st).is_ok() {
                                            if st != COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS {
                                                if let Ok(mut map) = active_dls_state.lock() {
                                                    map.remove(&dl_id);
                                                }
                                            }
                                            let mut p = PWSTR::null();
                                            let path = if dl.ResultFilePath(&mut p).is_ok() {
                                                take_pwstr(p)
                                            } else {
                                                String::new()
                                            };
                                            let mut recv_i64 = 0i64;
                                            let mut tot_i64 = 0i64;
                                            let _ = dl.BytesReceived(&mut recv_i64);
                                            let _ = dl.TotalBytesToReceive(&mut tot_i64);
                                            if st == COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED {
                                                let _ = tx_state.send(WebEvent::DownloadProgress {
                                                    tab_id,
                                                    id: dl_id,
                                                    file_name: fname_s.clone(),
                                                    path: path.clone(),
                                                    received: recv_i64.max(0) as u64,
                                                    total: tot_i64.max(0) as u64,
                                                    done: true,
                                                    failed: false,
                                                });
                                                if !path.is_empty() {
                                                    let _ = tx_state.send(WebEvent::DownloadCompleted { tab_id, id: dl_id, path });
                                                }
                                            } else if st == COREWEBVIEW2_DOWNLOAD_STATE_INTERRUPTED {
                                                let _ = tx_state.send(WebEvent::DownloadProgress {
                                                    tab_id,
                                                    id: dl_id,
                                                    file_name: fname_s.clone(),
                                                    path,
                                                    received: recv_i64.max(0) as u64,
                                                    total: tot_i64.max(0) as u64,
                                                    done: true,
                                                    failed: true,
                                                });
                                            }
                                        }
                                    }
                                    Ok(())
                                })),
                                &mut state_token,
                            );
                            Ok(())
                        })),
                        &mut token,
                    );
                }
            }
            {
                // Replace legacy Edge right-click context menu with Bold's modern themed menu.
                if let Ok(wv11) = webview.cast::<ICoreWebView2_11>() {
                    let tx_cm = tx.clone();
                    let last_url_cm = Arc::clone(&last_url);
                    let _ = wv11.add_ContextMenuRequested(
                        &ContextMenuRequestedEventHandler::create(Box::new(move |_sender, args| {
                            let Some(args) = args else { return Ok(()); };
                            let _ = args.SetHandled(true);
                            let mut link_url = None;
                            let mut selection = None;
                            let mut media_url = None;
                            let mut is_editable = false;
                            if let Ok(target) = args.ContextMenuTarget() {
                                let mut has_link = BOOL(0);
                                if target.HasLinkUri(&mut has_link).is_ok() && has_link.as_bool() {
                                    let mut p = PWSTR::null();
                                    if target.LinkUri(&mut p).is_ok() {
                                        let s = take_pwstr(p);
                                        if !s.is_empty() { link_url = Some(s); }
                                    }
                                }
                                let mut has_sel = BOOL(0);
                                if target.HasSelection(&mut has_sel).is_ok() && has_sel.as_bool() {
                                    let mut p = PWSTR::null();
                                    if target.SelectionText(&mut p).is_ok() {
                                        let s = take_pwstr(p);
                                        if !s.trim().is_empty() { selection = Some(s); }
                                    }
                                }
                                let mut has_src = BOOL(0);
                                if target.HasSourceUri(&mut has_src).is_ok() && has_src.as_bool() {
                                    let mut p = PWSTR::null();
                                    if target.SourceUri(&mut p).is_ok() {
                                        let s = take_pwstr(p);
                                        if !s.is_empty() { media_url = Some(s); }
                                    }
                                }
                                let mut editable = BOOL(0);
                                if target.IsEditable(&mut editable).is_ok() {
                                    is_editable = editable.as_bool();
                                }
                            }
                            let page_url = last_url_cm.lock().map(|u| u.clone()).unwrap_or_default();
                            let _ = tx_cm.send(WebEvent::ContextMenu {
                                tab_id,
                                link_url,
                                selection,
                                media_url,
                                is_editable,
                                page_url,
                            });
                            Ok(())
                        })),
                        &mut token,
                    );
                }
            }
            {
                let tx = tx.clone();
                let shield = Arc::clone(&self.shield);
                let phishing = Arc::clone(&self.phishing);
                let last_url = Arc::clone(&last_url);
                let _ = webview.add_NewWindowRequested(&NewWindowRequestedEventHandler::create(Box::new(move |_sender, args| {
                    if let Some(args) = args {
                        let mut p = PWSTR::null();
                        let mut url = String::new();
                        if args.Uri(&mut p).is_ok() { url = take_pwstr(p); }
                        let mut user_initiated = BOOL(1);
                        let _ = args.IsUserInitiated(&mut user_initiated);
                        let _ = args.SetHandled(true);
                        // Block unsolicited background pop-unders not triggered by a user click.
                        if !user_initiated.as_bool() {
                            return Ok(());
                        }
                        if let Ok(parsed) = Url::parse(&url) {
                            if matches!(parsed.scheme(), "http" | "https") {
                                if let PhishingVerdict::Blocked { reason } = phishing.check_url(&parsed) {
                                    let _ = tx.send(WebEvent::PhishingBlocked { tab_id, url, reason });
                                    return Ok(());
                                }
                                // Block ad/pop-under redirects triggered on download clicks.
                                let source = last_url
                                    .lock()
                                    .ok()
                                    .and_then(|u| Url::parse(&u).ok())
                                    .unwrap_or_else(|| parsed.clone());
                                if shield
                                    .evaluate(&ShieldRequest::get(
                                        parsed.clone(),
                                        source,
                                        ResourceType::Document,
                                    ))
                                    .is_blocked()
                                {
                                    return Ok(());
                                }
                                // Let WebView2 handle the new tab normally (preserves
                                // cookies, auth, and download redirects). If it immediately
                                // starts a download, `app.rs` returns to the opener tab.
                                let _ = tx.send(WebEvent::NewWindow { tab_id, url });
                            }
                        }
                    }
                    Ok(())
                })), &mut token);
            }
            { let tx = tx.clone(); let _ = webview.add_ProcessFailed(&ProcessFailedEventHandler::create(Box::new(move |_sender, _args| { let _ = tx.send(WebEvent::ProcessFailed { tab_id }); Ok(()) })), &mut token); }
            { let tx = tx.clone(); let _ = controller.add_AcceleratorKeyPressed(&AcceleratorKeyPressedEventHandler::create(Box::new(move |_sender, args| { if let Some(args) = args { let mut kind = COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN; let is_down = args.KeyEventKind(&mut kind).is_ok() && matches!(kind, COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN | COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN); if is_down { let mut vk = 0u32; if args.VirtualKey(&mut vk).is_ok() { let ctrl = GetKeyState(VK_CONTROL.0 as i32) < 0; let shift = GetKeyState(VK_SHIFT.0 as i32) < 0; let alt = GetKeyState(VK_MENU.0 as i32) < 0; if let Some(probe) = shortcut_for(vk, ctrl, shift, alt) { if let Some(shortcut) = probe.action() { let _ = args.SetHandled(true); let _ = tx.send(WebEvent::Shortcut { tab_id, shortcut }); } } } } } Ok(()) })), &mut token); }
            let _ = webview.AddWebResourceRequestedFilter(w!("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL).map_err(Webview2Error::WindowsError);
            let tx = tx.clone(); let shield = Arc::clone(&self.shield); let env = self.environment.clone(); let last_url = Arc::clone(&last_url);
            let _ = webview.add_WebResourceRequested(&WebResourceRequestedEventHandler::create(Box::new(move |_sender, args| {
                let Some(args) = args else { return Ok(()) };
                let Ok(request) = args.Request() else { return Ok(()); };
                let mut p = PWSTR::null();
                if request.Uri(&mut p).is_err() { return Ok(()); }
                let uri = take_pwstr(p);
                let Ok(url) = Url::parse(&uri) else { return Ok(()); };
                if !matches!(url.scheme(), "http" | "https") { return Ok(()); };
                let mut context = COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL;
                let _ = args.ResourceContext(&mut context);
                let rtype = resource_type_for(context);
                let source = last_url.lock().ok().and_then(|u| Url::parse(&u).ok()).unwrap_or_else(|| url.clone());
                let decision = shield.evaluate(&ShieldRequest::get(url.clone(), source.clone(), rtype));
                if decision.is_blocked() {
                    let surrogate = surrogate_for_blocked(&url, rtype);
                    let stream: Option<IStream> = if surrogate.body.is_empty() {
                        None
                    } else {
                        bytes_to_istream(surrogate.body)
                    };
                    let headers_str = format!(
                        "Content-Type: {}\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-store",
                        surrogate.content_type
                    );
                    let reason_w = CoTaskMemPWSTR::from(surrogate.reason);
                    let headers_w = CoTaskMemPWSTR::from(headers_str.as_str());
                    if let Ok(response) = env.CreateWebResourceResponse(
                        stream.as_ref(),
                        surrogate.status as i32,
                        *reason_w.as_ref().as_pcwstr(),
                        *headers_w.as_ref().as_pcwstr(),
                    ) {
                        let _ = args.SetResponse(&response);
                    }
                    let _ = tx.send(WebEvent::ShieldBlocked { tab_id, url: uri, resource: rtype.label() });
                    return Ok(());
                }
                // PRIVACY: Inject Global Privacy Control (Sec-GPC: 1) & DNT: 1,
                // strip Chrome/Edge experiment tracking header (X-Client-Data),
                // and enforce Bold Shield's Referrer Policy on cross-origin requests.
                if shield.config().enabled {
                    if let Ok(headers) = request.Headers() {
                        let _ = headers.SetHeader(w!("Sec-GPC"), w!("1"));
                        let _ = headers.SetHeader(w!("DNT"), w!("1"));
                        let _ = headers.RemoveHeader(w!("X-Client-Data"));
                        let cross_origin = source.origin() != url.origin();
                        if cross_origin {
                            match shield.config().referrer {
                                bold_shield::ReferrerPolicy::Off | bold_shield::ReferrerPolicy::Strict => {
                                    let _ = headers.RemoveHeader(w!("Referer"));
                                }
                                bold_shield::ReferrerPolicy::OriginOnly => {
                                    let orig = format!("{}/", source.origin().ascii_serialization());
                                    let wide = CoTaskMemPWSTR::from(orig.as_str());
                                    let _ = headers.SetHeader(w!("Referer"), *wide.as_ref().as_pcwstr());
                                }
                            }
                        }
                    }
                }
                Ok(())
            })), &mut token);
        }
        Ok(hardening_ids)
    }
    pub fn navigate(&mut self, tab_id: u64, url: &str, dark: bool) -> std::result::Result<(), String> {
        if !self.views.contains_key(&tab_id) { let view = self.create_tab_view(tab_id, dark).map_err(|e| format!("{e:?}"))?; self.views.insert(tab_id, view); }
        let view = self.views.get_mut(&tab_id).expect("view inserted");
        if let Ok(mut cur) = view.last_url.lock() { *cur = url.to_string(); }
        let wide = CoTaskMemPWSTR::from(url); let result = unsafe { view.webview.Navigate(*wide.as_ref().as_pcwstr()) }; result.map_err(|e| format!("WebView2 navigate failed: {e:?}"))?; self.focus(tab_id); Ok(())
    }
    pub fn focus(&self, tab_id: u64) { if let Some(view) = self.views.get(&tab_id) { unsafe { let _ = view.controller.MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC); } } }
    pub fn release_focus(&self) { unsafe { let _ = SetFocus(Some(self.parent)); } }
    /// Asks a page to leave HTML5 fullscreen (used when its tab is hidden).
    pub fn exit_fullscreen(&self, tab_id: u64) {
        if let Some(view) = self.views.get(&tab_id) {
            unsafe {
                let _ = view.webview.ExecuteScript(
                    w!("document.fullscreenElement && document.exitFullscreen && document.exitFullscreen()"),
                    &ExecuteScriptCompletedHandler::create(Box::new(|_, _| Ok(()))),
                );
            }
        }
    }
    pub fn go_back(&self, tab_id: u64) -> bool { if let Some(view) = self.views.get(&tab_id) { return unsafe { view.webview.GoBack() }.is_ok(); } false }
    pub fn go_forward(&self, tab_id: u64) -> bool { if let Some(view) = self.views.get(&tab_id) { return unsafe { view.webview.GoForward() }.is_ok(); } false }
    pub fn reload(&self, tab_id: u64) -> bool { if let Some(view) = self.views.get(&tab_id) { return unsafe { view.webview.Reload() }.is_ok(); } false }
    pub fn stop(&self, tab_id: u64) -> bool { if let Some(view) = self.views.get(&tab_id) { return unsafe { view.webview.Stop() }.is_ok(); } false }
    pub fn open_devtools(&self, tab_id: u64) -> bool { if let Some(view) = self.views.get(&tab_id) { return unsafe { view.webview.OpenDevToolsWindow() }.is_ok(); } false }
    pub fn set_zoom(&self, tab_id: u64, factor: f64) { if let Some(view) = self.views.get(&tab_id) { unsafe { let _ = view.controller.SetZoomFactor(factor.clamp(0.25, 5.0)); } } }
    pub fn zoom(&self, tab_id: u64) -> Option<f64> { self.views.get(&tab_id).and_then(|v| { let mut factor = 0.0; unsafe { if v.controller.ZoomFactor(&mut factor).is_ok() { return Some(factor); } } None }) }
    pub fn execute_script(&self, tab_id: u64, script: &str) { if let Some(view) = self.views.get(&tab_id) { let wide = CoTaskMemPWSTR::from(script); unsafe { let _ = view.webview.ExecuteScript(*wide.as_ref().as_pcwstr(), &ExecuteScriptCompletedHandler::create(Box::new(|_, _| Ok(())))); } } }
    /// Fills a saved username/email and password into the active tab's login form.
    pub fn fill_credentials(&self, tab_id: u64, username: &str, password: &str) {
        let u_json = serde_json::to_string(username).unwrap_or_else(|_| "\"\"".to_string());
        let p_json = serde_json::to_string(password).unwrap_or_else(|_| "\"\"".to_string());
        let js = format!(
            r#"(function(){{
              var u = {u_json}, p = {p_json};
              var setVal = function(el, val) {{
                if (!el) return;
                var desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
                if (desc && desc.set) desc.set.call(el, val); else el.value = val;
                el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                el.dispatchEvent(new Event('change', {{ bubbles: true }}));
              }};
              var pwds = document.querySelectorAll('input[type="password"]');
              var pwd = null;
              for (var i = 0; i < pwds.length; i++) {{
                var r = pwds[i].getBoundingClientRect();
                if (r.width > 0 && r.height > 0) {{ pwd = pwds[i]; break; }}
              }}
              if (!pwd && pwds.length) pwd = pwds[0];
              if (!pwd) return;
              var scope = pwd.form || document;
              var inputs = scope.querySelectorAll('input');
              var user = null;
              for (var j = 0; j < inputs.length; j++) {{
                var inp = inputs[j];
                if (inp === pwd) break;
                var t = (inp.type || 'text').toLowerCase();
                var r = inp.getBoundingClientRect();
                if ((t === 'email' || t === 'text' || t === 'tel' || t === 'username') && r.width > 0 && r.height > 0) {{
                  user = inp;
                }}
              }}
              if (user) setVal(user, u);
              setVal(pwd, p);
              pwd.focus();
            }})();"#
        );
        self.execute_script(tab_id, &js);
    }
    pub fn close_tab(&mut self, tab_id: u64) { if let Some(view) = self.views.remove(&tab_id) { unsafe { let _ = view.controller.Close(); } } }
    /// Hides a temporary download tab's WebView2 controller and moves it into
    /// `bg_download_views` so its UI tab can close immediately without aborting
    /// the in-progress download.
    pub fn detach_tab_for_download(&mut self, tab_id: u64) {
        if let Some(mut view) = self.views.remove(&tab_id) {
            unsafe {
                let _ = view.controller.SetIsVisible(false);
            }
            view.visible = false;
            self.bg_download_views.insert(tab_id, view);
        }
    }
    /// Cancels an active WebView2 download operation immediately.
    pub fn cancel_download(&self, dl_id: u64) {
        if let Ok(mut map) = self.active_downloads.lock() {
            if let Some(op) = map.remove(&dl_id) {
                unsafe {
                    let _ = op.Cancel();
                }
            }
        }
    }
    /// Closes a detached background download controller once its download finishes.
    pub fn finish_detached_download(&mut self, tab_id: u64) {
        if let Some(view) = self.bg_download_views.remove(&tab_id) {
            unsafe {
                let _ = view.controller.Close();
            }
        }
    }
    pub fn set_muted(&self, tab_id: u64, muted: bool) { if let Some(view) = self.views.get(&tab_id) { if let Ok(wv8) = view.webview.cast::<ICoreWebView2_8>() { unsafe { let _ = wv8.SetIsMuted(muted); } } } }
    /// Updates the in-page Bold UI language (`ar` / `en`) on every open tab
    /// so YouTube SponsorBlock toasts match the user's chosen language immediately.
    pub fn set_language(&self, rtl: bool) {
        let js = if rtl {
            "window.__boldLang = 'ar';"
        } else {
            "window.__boldLang = 'en';"
        };
        let wide = CoTaskMemPWSTR::from(js);
        for view in self.views.values() {
            unsafe {
                let _ = view.webview.ExecuteScript(
                    *wide.as_ref().as_pcwstr(),
                    &ExecuteScriptCompletedHandler::create(Box::new(|_, _| Ok(()))),
                );
            }
        }
    }
    /// Enables or disables YouTube SponsorBlock auto-skip live on all open tabs.
    pub fn set_sponsor_skip(&self, enabled: bool) {
        let js = if enabled {
            "window.__boldSponsorSkip = true;"
        } else {
            "window.__boldSponsorSkip = false;"
        };
        let wide = CoTaskMemPWSTR::from(js);
        for view in self.views.values() {
            unsafe {
                let _ = view.webview.ExecuteScript(
                    *wide.as_ref().as_pcwstr(),
                    &ExecuteScriptCompletedHandler::create(Box::new(|_, _| Ok(()))),
                );
            }
        }
    }
    pub fn shutdown(&mut self) { for (_, view) in self.views.drain() { unsafe { let _ = view.controller.Close(); } } for (_, view) in self.bg_download_views.drain() { unsafe { let _ = view.controller.Close(); } } if let Some(dir) = self.temp_dir.take() { for _ in 0..5 { if std::fs::remove_dir_all(&dir).is_ok() { break; } std::thread::sleep(std::time::Duration::from_millis(60)); } } }
}

impl Drop for WebEngine { fn drop(&mut self) { self.shutdown(); } }

fn fetch_extensions_async(profile: &ICoreWebView2Profile7, tx: EventTx) {
    unsafe {
        let handler = ProfileGetBrowserExtensionsCompletedHandler::create(Box::new(
            move |_err, list| {
                let mut out = Vec::new();
                if let Some(list) = list {
                    let mut count = 0u32;
                    let _ = list.Count(&mut count);
                    for i in 0..count {
                        if let Ok(ext) = list.GetValueAtIndex(i) {
                            let mut id_p = PWSTR::null();
                            let mut name_p = PWSTR::null();
                            let mut en = BOOL(0);
                            let id = if ext.Id(&mut id_p).is_ok() { take_pwstr(id_p) } else { String::new() };
                            let name = if ext.Name(&mut name_p).is_ok() { take_pwstr(name_p) } else { String::new() };
                            let _ = ext.IsEnabled(&mut en);
                            if !id.is_empty() {
                                out.push(ExtensionInfo { id, name, enabled: en.as_bool() });
                            }
                        }
                    }
                }
                let _ = tx.send(WebEvent::ExtensionsList(out));
                Ok(())
            },
        ));
        let _ = profile.GetBrowserExtensions(&handler);
    }
}

pub fn runtime_version() -> Option<String> {
    unsafe { let mut p = PWSTR::null(); if GetAvailableCoreWebView2BrowserVersionString(PCWSTR::null(), &mut p).is_ok() { let version = take_pwstr(p); if !version.is_empty() { return Some(version); } } } None
}

#[allow(dead_code)]
fn _hstring_marker() -> HSTRING { HSTRING::new() }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use super::*;
    use std::sync::Arc;
    use bold_shield::Shield;
    use crate::phishing::PhishingGuard;

    pub struct WebEngine {
        parent: PlatformWindow,
        in_private: bool,
    }

    impl WebEngine {
        pub fn new(
            _parent: Option<PlatformWindow>,
            _private: bool,
            _shield: Arc<Shield>,
            _phishing: Arc<PhishingGuard>,
            _dark: bool,
        ) -> std::result::Result<Self, String> {
            Err("Using Bold built-in Rust page engine on this platform".to_string())
        }

        pub fn set_wake_context(&self, _ctx: eframe::egui::Context) {}
        pub fn parent(&self) -> PlatformWindow { self.parent }
        pub fn poll(&self) -> Vec<WebEvent> { Vec::new() }
        pub fn in_private(&self) -> bool { self.in_private }
        pub fn sync(&mut self, _active_tab: Option<u64>, _bounds: PlatformRect, _dark: bool) {}
        pub fn refresh_hardening(&mut self) {}
        pub fn add_extension_folder(&mut self, _folder: &str) {}
        pub fn refresh_extensions(&mut self) {}
        pub fn set_extension_enabled(&mut self, _ext_id: &str, _enabled: bool) {}
        pub fn remove_extension(&mut self, _ext_id: &str) {}
        pub fn navigate(&mut self, _tab_id: u64, _url: &str, _dark: bool) -> std::result::Result<(), String> {
            Err("WebView2 unavailable on this platform".to_string())
        }
        pub fn focus(&self, _tab_id: u64) {}
        pub fn release_focus(&self) {}
        pub fn exit_fullscreen(&self, _tab_id: u64) {}
        pub fn go_back(&self, _tab_id: u64) -> bool { false }
        pub fn go_forward(&self, _tab_id: u64) -> bool { false }
        pub fn reload(&self, _tab_id: u64) -> bool { false }
        pub fn stop(&self, _tab_id: u64) -> bool { false }
        pub fn open_devtools(&self, _tab_id: u64) -> bool { false }
        pub fn set_zoom(&self, _tab_id: u64, _factor: f64) {}
        pub fn zoom(&self, _tab_id: u64) -> Option<f64> { None }
        pub fn execute_script(&self, _tab_id: u64, _script: &str) {}
        pub fn fill_credentials(&self, _tab_id: u64, _username: &str, _password: &str) {}
        pub fn close_tab(&mut self, _tab_id: u64) {}
        pub fn detach_tab_for_download(&mut self, _tab_id: u64) {}
        pub fn cancel_download(&self, _dl_id: u64) {}
        pub fn finish_detached_download(&mut self, _tab_id: u64) {}
        pub fn set_muted(&self, _tab_id: u64, _muted: bool) {}
        pub fn set_language(&self, _rtl: bool) {}
        pub fn set_sponsor_skip(&self, _enabled: bool) {}
        pub fn shutdown(&mut self) {}
    }

    pub fn find_app_window() -> Option<PlatformWindow> { None }
    pub fn show_popup_menu(_parent: PlatformWindow, _entries: &[MenuEntry]) -> Option<usize> { None }
    pub fn runtime_version() -> Option<String> { None }
}

pub use imp::*;
