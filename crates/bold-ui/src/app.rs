//! Main `BrowserApp` implementing `eframe::App` for Bold browser.
//!
//! Bold's chrome, internal pages, themes and panels are drawn by egui, while
//! web pages are hosted in native WebView2 controllers per tab (with the
//! in-process `bold-engine` kept as an automatic fallback).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bold_engine::Viewport;
use bold_net::DohProvider;
use bold_shield::{Shield, ShieldConfig};
use bold_storage::{
    bookmarks_to_html, parse_bookmarks_html, unix_now, SessionTab, SessionWindow, Store,
    DEFAULT_FOLDER,
};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, Key, Layout, Margin, Modifiers, Rect, RichText, Sense,
    Stroke, StrokeKind, ViewportCommand,
};
#[cfg(target_os = "windows")]
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use tokio::runtime::Runtime;
use url::Url;

use crate::config::{
    default_title_for, internal_page_for, resolve_omnibox_input, BgFit, BgPosition,
    BrowserPreferences, ClosedTab, Language, LaunchOptions, NtpAlignment, NtpLogoPosition,
    NtpSearchPosition, PageContent, SearchEngine, TabState, TabsPosition, ToolbarDensity,
    ToolbarPosition, BOOKMARKS_URL, DISCORD_INVITE_URL, DOWNLOADS_URL, HISTORY_URL, NEW_TAB_URL,
    SETTINGS_URL,
};
use crate::devtools::{render_devtools, DevToolsState};
use crate::icons;
use crate::pages::{
    build_clear_request, render_bookmarks, render_downloads, render_history, render_new_tab,
    render_settings, url_host, InternalPagesState, PageAction,
};
use crate::passwords::{PasswordVault, SavedCredential};
use crate::phishing::{PhishingGuard, PhishingVerdict};
use crate::scanner::ScanVerdict;
use crate::theme::{apply_theme, install_fonts, mix, ShapeStyle, Theme};
use crate::ui::render_web_viewport;
use crate::popup_menu::show_themed_popup_menu;
use crate::webview::{
    runtime_version, MenuEntry, PlatformRect, PlatformWindow, ShellShortcut, WebEngine, WebEvent,
};
use crate::wolf::paint_wolf;
use crate::worker::{build_net_config, BrowserWorker, WorkerEvent};

/// Complete native GPU browser application state.
pub struct BrowserApp {
    is_private: bool,
    prefs: BrowserPreferences,
    store: Arc<Store>,
    shield: Arc<Shield>,
    worker: BrowserWorker,
    engine: Option<WebEngine>,
    engine_version: Option<String>,
    hwnd: PlatformWindow,
    tabs: Vec<TabState>,
    active_tab: usize,
    next_tab_id: u64,
    closed_tabs: Vec<ClosedTab>,
    omnibox: String,
    focus_omnibox: bool,
    omnibox_focused: bool,
    shields_open: bool,
    tab_search_open: bool,
    tab_search_query: String,
    focus_tab_search: bool,
    devtools: DevToolsState,
    pages_state: InternalPagesState,
    status_banner: String,
    download_dir: PathBuf,
    last_viewport_size: [f32; 2],
    page_rect: Rect,
    page_ppp: f32,
    focused_web_tab: Option<u64>,
    /// True while the pointer is down or was just released on the egui
    /// surface, so the end-of-frame web view sync does not yank OS keyboard
    /// focus back into the page before egui finishes assigning focus.
    suppress_web_focus: bool,
    window_title: String,
    pending_close: bool,
    /// Site favicons keyed by lower-case host name (e.g. `www.youtube.com`).
    favicons: HashMap<String, egui::TextureHandle>,
    favicon_pending: HashSet<String>,
    favicon_failed: HashSet<String>,
    last_favicon_scan: Option<Instant>,
    /// Live omnibox autocomplete suggestions and keyboard selection.
    suggestions: Vec<String>,
    suggest_seq: u64,
    suggest_selected: Option<usize>,
    omni_suggest_open: bool,
    ntp_suggest_seq: u64,
    /// Auto-update state (GitHub Releases).
    update_checking: bool,
    update_message: String,
    update_latest: String,
    update_url: String,
    update_sums_url: String,
    update_sig_url: String,
    update_notes: String,
    update_downloading: bool,
    update_install_ready: bool,
    update_prompt_visible: bool,
    update_prompt_dismissed: String,
    last_update_check: Option<Instant>,
    /// True while an HTML5 element (e.g. a video) is in fullscreen.
    web_fullscreen: bool,
    /// Tab that currently owns HTML5 fullscreen, so switching tabs exits it.
    fullscreen_tab: Option<u64>,
    /// Local DPAPI-encrypted password vault and active save/fill prompts.
    password_vault: PasswordVault,
    pending_save_cred: Option<SavedCredential>,
    pending_fill_cred: Option<(u64, SavedCredential)>,
    dismissed_fill_hosts: HashSet<String>,
    /// Active malware warning for a downloaded file: (path, file_name, threat, engine).
    virus_alert: Option<(String, String, String, String)>,
    /// Anti-phishing protection engine and active warning banner: (tab_id, url, reason).
    phishing: Arc<PhishingGuard>,
    phishing_alert: Option<(u64, String, String)>,
    /// First-run bilingual disclaimer & welcome modal (shown once to new users).
    show_onboarding: bool,
    /// Active & recent downloads shown in Bold's sleek bottom download tray.
    tray_downloads: Vec<TrayDownload>,
    /// Tracks tabs opened via `NewWindowRequested`: `child_tab_id -> (opener_tab_id, opened_at)`
    /// so if the popup tab immediately triggers a download, Bold returns the
    /// user right back to the original site and closes the empty tab once done.
    popup_openers: HashMap<u64, (u64, Instant)>,
    /// Temporary download-only tabs to auto-close once their download finishes.
    download_temp_tabs: HashSet<u64>,
    /// Download IDs cancelled by the user so late progress events never re-add them.
    cancelled_tray_downloads: HashSet<u64>,
    /// Polite, dismissible prompt asking to set Bold as the default browser
    /// (only shown when Bold is not yet the default and user didn't choose "Don't ask again").
    show_default_browser_prompt: bool,
    /// Cached bookmarks so UI frames never hammer SQLite 60-120x/sec.
    cached_bookmarks: Vec<bold_storage::Bookmark>,
    bookmarks_dirty: bool,
}

/// One item displayed in Bold's sleek bottom download tray.
#[derive(Clone, Debug)]
struct TrayDownload {
    id: u64,
    tab_id: u64,
    file_name: String,
    path: String,
    received: u64,
    total: u64,
    done: bool,
    failed: bool,
    /// None = scanning/not scanned yet, Some(Ok(engine)) = clean, Some(Err(threat)) = virus!
    scan_status: Option<Result<String, String>>,
}

impl BrowserApp {
    /// Initializes Bold with persistent SQLite storage (or zero-disk RAM storage
    /// when `launch.private` is true), baseline Shield rules, the WebView2 page
    /// engine, and background loading of the full EasyList + EasyPrivacy snapshots.
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        runtime: Arc<Runtime>,
        launch: LaunchOptions,
    ) -> Self {
        install_fonts(&cc.egui_ctx);

        let store = if launch.private {
            Arc::new(Store::open_private().expect("in-memory private store"))
        } else {
            Arc::new(
                Store::open_default()
                    .or_else(|_| Store::open_private())
                    .expect("storage initialization"),
            )
        };

        let prefs = load_preferences(&store);
        let onboarding_done = store
            .settings()
            .ok()
            .and_then(|m| m.get("onboarding_accepted_v3").cloned())
            .map(|v| v == "1")
            .unwrap_or(false);
        let show_onboarding = !onboarding_done && !launch.private && launch.initial_urls.is_empty();
        let default_dismissed = store
            .settings()
            .ok()
            .and_then(|m| m.get("default_browser_dismissed_v1").cloned())
            .map(|v| v == "1")
            .unwrap_or(false);
        let show_default_browser_prompt =
            !launch.private && !default_dismissed && !crate::default_browser::is_default_browser();
        let password_vault = if launch.private {
            PasswordVault::default()
        } else {
            PasswordVault::load(&store)
        };
        crate::theme::set_glass(prefs.liquid_glass);
        crate::pages::set_rtl(prefs.language.rtl());
        crate::pages::set_sponsor_skip(prefs.youtube_sponsor_skip);
        apply_theme(&cc.egui_ctx, prefs.theme, prefs.shape);

        let shield = Arc::new(Shield::new(ShieldConfig::default()).expect("baseline shield rules"));
        // "Full Fingerprint Protection" in Settings drives the shield hardening
        // (Canvas/WebGL/Audio/Navigator/fonts + WebRTC leak prevention).
        let mut shield_cfg = shield.config();
        shield_cfg.fingerprint_hardening = prefs.fingerprint_protection;
        shield_cfg.block_webrtc = prefs.fingerprint_protection;
        shield.set_config(shield_cfg);

        let net_cfg = build_net_config(
            prefs.https_only,
            prefs.allow_http3,
            prefs.doh_provider.clone(),
        );
        let worker = BrowserWorker::new(runtime, cc.egui_ctx.clone(), net_cfg)
            .expect("network client initialization");

        // Load full bundled EasyList + EasyPrivacy + saved custom lists off the UI thread.
        worker.load_full_shield_async(Arc::clone(&shield), Arc::clone(&store));

        // Anti-phishing guard (heuristics + OpenPhish feed loaded off the UI thread).
        let phishing = Arc::new(PhishingGuard::new());
        worker.load_phishing_feed_async(Arc::clone(&phishing), launch.private);

        let download_dir = default_download_dir();

        #[cfg(target_os = "windows")]
        let hwnd = cc
            .window_handle()
            .ok()
            .and_then(|handle| match handle.as_raw() {
                RawWindowHandle::Win32(win32) => {
                    Some(windows::Win32::Foundation::HWND(win32.hwnd.get() as *mut core::ffi::c_void))
                }
                _ => None,
            })
            .unwrap_or_default();
        #[cfg(not(target_os = "windows"))]
        let hwnd = PlatformWindow::default();

        // WebView2 is the page engine. If it cannot start (runtime missing),
        // Bold transparently falls back to the bundled bold-engine renderer.
        let engine_version = runtime_version();
        let mut status_banner = String::new();
        let engine = match WebEngine::new(
            Some(hwnd),
            launch.private,
            Arc::clone(&shield),
            Arc::clone(&phishing),
            prefs.theme.is_dark(),
        ) {
            Ok(engine) => {
                engine.set_wake_context(cc.egui_ctx.clone());
                Some(engine)
            }
            Err(err) => {
                status_banner = format!("WebView2 unavailable ({err}) — using built-in fallback engine.");
                None
            }
        };

        if launch.private {
            status_banner = "Private session active — nothing is written to disk.".to_string();
        }

        let window_title = if launch.private {
            "Bold — Private".to_string()
        } else {
            "Bold".to_string()
        };

        let mut app = Self {
            is_private: launch.private,
            prefs,
            store,
            shield,
            worker,
            engine,
            engine_version,
            hwnd,
            tabs: Vec::new(),
            active_tab: 0,
            next_tab_id: 1,
            closed_tabs: Vec::new(),
            omnibox: String::new(),
            focus_omnibox: false,
            omnibox_focused: false,
            shields_open: false,
            tab_search_open: false,
            tab_search_query: String::new(),
            focus_tab_search: false,
            devtools: DevToolsState::default(),
            pages_state: InternalPagesState::new(),
            status_banner,
            download_dir,
            last_viewport_size: [1280.0, 720.0],
            page_rect: Rect::from_min_size(egui::pos2(0.0, 120.0), egui::vec2(1280.0, 720.0)),
            page_ppp: 1.0,
            focused_web_tab: None,
            suppress_web_focus: false,
            window_title,
            pending_close: false,
            favicons: HashMap::new(),
            favicon_pending: HashSet::new(),
            favicon_failed: HashSet::new(),
            last_favicon_scan: None,
            suggestions: Vec::new(),
            suggest_seq: 0,
            suggest_selected: None,
            omni_suggest_open: false,
            ntp_suggest_seq: 0,
            update_checking: false,
            update_message: String::new(),
            update_latest: String::new(),
            update_url: String::new(),
            update_sums_url: String::new(),
            update_sig_url: String::new(),
            update_notes: String::new(),
            update_downloading: false,
            update_install_ready: false,
            update_prompt_visible: false,
            update_prompt_dismissed: String::new(),
            last_update_check: None,
            web_fullscreen: false,
            fullscreen_tab: None,
            password_vault,
            pending_save_cred: None,
            pending_fill_cred: None,
            dismissed_fill_hosts: HashSet::new(),
            virus_alert: None,
            phishing,
            phishing_alert: None,
            show_onboarding,
            tray_downloads: Vec::new(),
            popup_openers: HashMap::new(),
            download_temp_tabs: HashSet::new(),
            cancelled_tray_downloads: HashSet::new(),
            show_default_browser_prompt,
            cached_bookmarks: Vec::new(),
            bookmarks_dirty: true,
        };

        // Restore session or open initial URLs.
        if !launch.initial_urls.is_empty() {
            for raw in launch.initial_urls {
                let target = resolve_omnibox_input(&raw, &app.prefs.search_engine, app.prefs.https_only);
                app.open_tab(target, true);
            }
        } else if !launch.private && !launch.new_window && app.prefs.restore_session {
            if let Ok(windows) = app.store.load_session() {
                if let Some(win) = windows.first() {
                    if !win.tabs.is_empty() {
                        for st in &win.tabs {
                            let id = app.alloc_tab_id();
                            let mut tab = TabState::new(id, st.url.clone());
                            tab.title = if st.title.trim().is_empty() {
                                default_title_for(&st.url)
                            } else {
                                st.title.clone()
                            };
                            tab.pinned = st.pinned;
                            tab.muted = st.muted;
                            app.tabs.push(tab);
                        }
                        app.active_tab = (win.active_tab.max(0) as usize)
                            .min(app.tabs.len().saturating_sub(1));
                        app.sync_omnibox_from_active();
                        let url = app.tabs[app.active_tab].url.clone();
                        // Only the visible tab loads immediately; other web tabs
                        // keep their URL and start loading when first activated.
                        if !url.starts_with("bold://") {
                            app.navigate_tab(app.active_tab, url, false);
                        }
                    }
                }
            }
        }

        if app.tabs.is_empty() {
            app.open_tab(NEW_TAB_URL.to_string(), true);
        }

        app
    }

    fn refresh_bookmarks_cache(&mut self) {
        if self.bookmarks_dirty {
            self.cached_bookmarks = self.store.bookmarks().unwrap_or_default();
            self.bookmarks_dirty = false;
        }
    }

    fn alloc_tab_id(&mut self) -> u64 {
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        id
    }

    fn tab_index(&self, tab_id: u64) -> Option<usize> {
        self.tabs.iter().position(|t| t.id == tab_id)
    }

    fn tab_by_id_mut(&mut self, tab_id: u64) -> Option<&mut TabState> {
        self.tabs.iter_mut().find(|t| t.id == tab_id)
    }

    /// Opens a tab. Internal `bold://` URLs render instantly; web URLs start
    /// navigating when the tab is activated.
    fn open_tab(&mut self, url: String, activate: bool) {
        let id = self.alloc_tab_id();
        let tab = TabState::new(id, url.clone());
        self.tabs.push(tab);
        if activate {
            self.active_tab = self.tabs.len() - 1;
            self.omnibox = if url == NEW_TAB_URL {
                String::new()
            } else {
                url.clone()
            };
            self.omnibox_focused = false;
            if url.starts_with("bold://") {
                self.focused_web_tab = None;
                if let Some(engine) = &self.engine {
                    engine.release_focus();
                }
                if url == NEW_TAB_URL {
                    self.focus_omnibox = true;
                }
            } else {
                self.navigate_tab(self.active_tab, url, true);
            }
        }
        self.update_window_title_headless();
        self.persist_session();
    }

    /// Closes a tab by index, keeping the active selection on the neighbouring
    /// tab. Closing the final tab closes Bold, matching mainstream browsers.
    fn close_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        let removed = self.tabs.remove(index);
        if let Some(engine) = self.engine.as_mut() {
            engine.close_tab(removed.id);
        }
        if self.focused_web_tab == Some(removed.id) {
            self.focused_web_tab = None;
        }
        // Allow "reopen closed tab" for anything except blank new tabs / internal pages.
        if !removed.is_internal() && removed.url != NEW_TAB_URL && !removed.url.is_empty() {
            self.closed_tabs.push(ClosedTab {
                url: removed.url.clone(),
                title: removed.title.clone(),
                pinned: removed.pinned,
            });
            if self.closed_tabs.len() > 25 {
                self.closed_tabs.remove(0);
            }
        }

        if self.tabs.is_empty() {
            // Keep the UI valid for this frame; the viewport closes immediately.
            let id = self.alloc_tab_id();
            self.tabs.push(TabState::new(id, NEW_TAB_URL.to_string()));
            self.active_tab = 0;
            self.omnibox.clear();
            self.pending_close = true;
            self.persist_session();
            return;
        }

        if index < self.active_tab {
            self.active_tab -= 1;
        } else if index == self.active_tab {
            self.active_tab = self.active_tab.min(self.tabs.len() - 1);
            self.sync_omnibox_from_active();
            self.omnibox_focused = false;
            self.devtools.open = false;
        }
        // index > active_tab: active tab is untouched.
        self.ensure_active_tab_loaded();
        self.update_window_title_headless();
        self.persist_session();
    }

    /// If the active tab is a web tab that has not loaded yet (for example a
    /// restored background tab), start its navigation now.
    fn ensure_active_tab_loaded(&mut self) {
        let idx = self.active_tab;
        let Some(tab) = self.tabs.get(idx) else {
            return;
        };
        let needs_load = !tab.is_internal()
            && matches!(tab.content, PageContent::NewTab | PageContent::Loading(_))
            && tab.url.starts_with("http");
        if needs_load {
            let url = tab.url.clone();
            self.navigate_tab(idx, url, false);
        }
    }

    fn reopen_closed_tab(&mut self) {
        if let Some(last) = self.closed_tabs.pop() {
            self.open_tab(last.url, true);
            if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                tab.pinned = last.pinned;
            }
        }
    }

    fn sync_omnibox_from_active(&mut self) {
        if let Some(tab) = self.tabs.get(self.active_tab) {
            self.omnibox = if tab.url == NEW_TAB_URL {
                String::new()
            } else {
                tab.url.clone()
            };
        }
    }

    fn select_tab(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        self.active_tab = index;
        self.omnibox_focused = false;
        self.devtools.open = false;
        self.sync_omnibox_from_active();
        self.ensure_active_tab_loaded();
        self.update_window_title_headless();
        // The end-of-frame web view sync focuses a newly selected web tab.
        if !matches!(self.tabs[index].content, PageContent::WebExternal) {
            self.focused_web_tab = None;
            if let Some(engine) = &self.engine {
                engine.release_focus();
            }
        }
        self.persist_session();
    }

    fn cycle_tab(&mut self, delta: isize) {
        if self.tabs.is_empty() {
            return;
        }
        let len = self.tabs.len() as isize;
        let next = ((self.active_tab as isize + delta) % len + len) % len;
        self.select_tab(next as usize);
    }

    fn navigate_active(&mut self, target_url: String, push_history: bool) {
        let idx = self.active_tab;
        self.navigate_tab(idx, target_url, push_history);
    }

    fn navigate_tab(&mut self, idx: usize, target_url: String, push_history: bool) {
        if idx >= self.tabs.len() {
            return;
        }
        let target = target_url.trim().to_string();
        if target.is_empty() {
            return;
        }

        if let Some(page) = internal_page_for(&target) {
            let tab_id = self.tabs[idx].id;
            let was_external = matches!(self.tabs[idx].content, PageContent::WebExternal);
            if was_external {
                if let Some(engine) = self.engine.as_mut() {
                    engine.close_tab(tab_id);
                }
                if self.fullscreen_tab == Some(tab_id) {
                    self.web_fullscreen = false;
                    self.fullscreen_tab = None;
                }
            }
            let tab = &mut self.tabs[idx];
            tab.url = target.clone();
            tab.title = default_title_for(&target);
            tab.loading = false;
            tab.content = page;
            tab.scroll_y = 0.0;
            tab.can_back = false;
            tab.can_forward = false;
            tab.blocked_on_page = 0;
            if idx == self.active_tab {
                self.omnibox = if target == NEW_TAB_URL {
                    String::new()
                } else {
                    target.clone()
                };
                self.omnibox_focused = false;
                self.omni_suggest_open = false;
                self.suggestions.clear();
                self.suggest_selected = None;
                self.focused_web_tab = None;
                if let Some(engine) = &self.engine {
                    engine.release_focus();
                }
            }
            self.update_window_title_headless();
            self.persist_session();
            return;
        }

        let tab_id = self.tabs[idx].id;
        if let Ok(parsed) = Url::parse(&target) {
            if let PhishingVerdict::Blocked { reason } = self.phishing.check_url(&parsed) {
                self.phishing_alert = Some((tab_id, target.clone(), reason));
                self.status_banner = if self.prefs.language.rtl() {
                    format!("تم حجب صفحة تصيّد احتيالي: {target}")
                } else {
                    format!("Blocked phishing page: {target}")
                };
                return;
            }
        }
        {
            let tab = &mut self.tabs[idx];
            if push_history {
                let prev = tab.url.clone();
                if prev != target {
                    tab.back_stack.push(prev);
                    tab.forward_stack.clear();
                }
            }
            tab.url = target.clone();
            if tab.title.trim().is_empty() || default_title_for(&target) == tab.title || push_history {
                tab.title = default_title_for(&target);
            }
            tab.loading = true;
            tab.network_log.clear();
            tab.blocked_on_page = 0;
            tab.scroll_y = 0.0;
            tab.selected_dom_node = None;
            tab.status_line.clear();
            tab.can_back = !tab.back_stack.is_empty();
            tab.can_forward = !tab.forward_stack.is_empty();
        }
        if idx == self.active_tab {
            self.omnibox = target.clone();
            self.omnibox_focused = false;
            self.devtools.open = false;
        }

        let dark = self.prefs.theme.is_dark();
        let mut used_engine = false;
        if let Some(engine) = self.engine.as_mut() {
            match engine.navigate(tab_id, &target, dark) {
                Ok(()) => {
                    used_engine = true;
                    self.tabs[idx].content = PageContent::WebExternal;
                    if idx == self.active_tab {
                        self.focused_web_tab = Some(tab_id);
                    }
                }
                Err(err) => {
                    self.status_banner = format!("WebView2 error: {err}");
                }
            }
        }
        if !used_engine {
            // In-process fallback renderer (bold-engine).
            let tab = &mut self.tabs[idx];
            tab.content = PageContent::Loading(target.clone());
            let viewport = Viewport {
                width: self.last_viewport_size[0].max(320.0) - 48.0,
                height: self.last_viewport_size[1].max(240.0),
                prefers_dark: dark,
            };
            self.worker.navigate_async(
                tab_id,
                target,
                viewport,
                Arc::clone(&self.shield),
                self.prefs.allow_http3,
                self.prefs.execute_scripts,
            );
        }
        self.update_window_title_headless();
        self.persist_session();
    }

    fn go_back(&mut self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        if matches!(tab.content, PageContent::WebExternal) {
            let id = tab.id;
            if let Some(engine) = &self.engine {
                let _ = engine.go_back(id);
            }
            return;
        }
        if let Some(prev) = self.tabs[self.active_tab].back_stack.pop() {
            let current = self.tabs[self.active_tab].url.clone();
            self.tabs[self.active_tab].forward_stack.push(current);
            let idx = self.active_tab;
            self.navigate_tab(idx, prev, false);
        }
    }

    fn go_forward(&mut self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        if matches!(tab.content, PageContent::WebExternal) {
            let id = tab.id;
            if let Some(engine) = &self.engine {
                let _ = engine.go_forward(id);
            }
            return;
        }
        if let Some(next) = self.tabs[self.active_tab].forward_stack.pop() {
            let current = self.tabs[self.active_tab].url.clone();
            self.tabs[self.active_tab].back_stack.push(current);
            let idx = self.active_tab;
            self.navigate_tab(idx, next, false);
        }
    }

    fn reload_active(&mut self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let id = tab.id;
        if matches!(tab.content, PageContent::WebExternal) {
            let loading = tab.loading;
            if let Some(engine) = &self.engine {
                if loading {
                    let _ = engine.stop(id);
                    self.tabs[self.active_tab].loading = false;
                } else {
                    let _ = engine.reload(id);
                    self.tabs[self.active_tab].loading = true;
                }
            }
            return;
        }
        let url = tab.url.clone();
        let idx = self.active_tab;
        self.navigate_tab(idx, url, false);
    }

    fn toggle_devtools(&mut self, ctx: &egui::Context) {
        // Always open Bold's own native DevTools panel instead of WebView2's
        // Microsoft Edge DevTools window.
        self.devtools.open = !self.devtools.open;
        let _ = ctx;
    }

    fn persist_preferences(&self) {
        if let Some(engine) = &self.engine {
            engine.set_language(self.prefs.language.rtl());
            engine.set_sponsor_skip(self.prefs.youtube_sponsor_skip);
        }
        if self.is_private {
            return;
        }
        let _ = self.store.set_setting("update_repo", self.prefs.update_repo.trim());
        let _ = self.store.set_setting("auto_update", if self.prefs.auto_update { "1" } else { "0" });
        let _ = self.store.set_setting("theme", self.prefs.theme.as_str());
        let _ = self.store.set_setting("shape", self.prefs.shape.as_str());
        let _ = self.store.set_setting("search_engine", &self.prefs.search_engine.id());
        let _ = self.store.set_setting("https_only", if self.prefs.https_only { "1" } else { "0" });
        let _ = self.store.set_setting("allow_http3", if self.prefs.allow_http3 { "1" } else { "0" });
        let _ = self.store.set_setting("show_bookmarks_bar", if self.prefs.show_bookmarks_bar { "1" } else { "0" });
        let _ = self.store.set_setting("execute_scripts", if self.prefs.execute_scripts { "1" } else { "0" });
        let _ = self.store.set_setting("restore_session", if self.prefs.restore_session { "1" } else { "0" });
        let _ = self.store.set_setting("language", self.prefs.language.as_str());
        let _ = self.store.set_setting("liquid_glass", if self.prefs.liquid_glass { "1" } else { "0" });
        let _ = self.store.set_setting("fingerprint_protection", if self.prefs.fingerprint_protection { "1" } else { "0" });
        let _ = self.store.set_setting("background_image", self.prefs.background_image.as_deref().unwrap_or(""));
        let _ = self.store.set_setting("toolbar_position", self.prefs.toolbar_position.as_str());
        let _ = self.store.set_setting("tabs_position", self.prefs.tabs_position.as_str());
        let _ = self.store.set_setting("toolbar_density", self.prefs.toolbar_density.as_str());
        let _ = self.store.set_setting("ntp_search_pos", self.prefs.ntp_search_pos.as_str());
        let _ = self.store.set_setting("ntp_align", self.prefs.ntp_align.as_str());
        let _ = self.store.set_setting("ntp_search_width", &format!("{:.0}", self.prefs.ntp_search_width));
        let _ = self.store.set_setting("ntp_logo_pos", self.prefs.ntp_logo_pos.as_str());
        let _ = self.store.set_setting("bg_fit", self.prefs.bg_fit.as_str());
        let _ = self.store.set_setting("bg_position", self.prefs.bg_position.as_str());
        let _ = self.store.set_setting("bg_dim", &format!("{:.2}", self.prefs.bg_dim));
        let _ = self.store.set_setting("ntp_show_theme_strip", if self.prefs.ntp_show_theme_strip { "1" } else { "0" });
        let _ = self.store.set_setting("ntp_show_shortcuts", if self.prefs.ntp_show_shortcuts { "1" } else { "0" });
        let _ = self.store.set_setting("ntp_show_stats", if self.prefs.ntp_show_stats { "1" } else { "0" });
        let _ = self.store.set_setting("ntp_show_hints", if self.prefs.ntp_show_hints { "1" } else { "0" });
        let _ = self.store.set_setting("ntp_shortcuts_above_search", if self.prefs.ntp_shortcuts_above_search { "1" } else { "0" });
        let _ = self.store.set_setting("ntp_search_free_pos", if self.prefs.ntp_search_free_pos { "1" } else { "0" });
        let _ = self.store.set_setting("ntp_search_x", &format!("{:.4}", self.prefs.ntp_search_x));
        let _ = self.store.set_setting("ntp_search_y", &format!("{:.4}", self.prefs.ntp_search_y));
        let _ = self.store.set_setting("youtube_sponsor_skip", if self.prefs.youtube_sponsor_skip { "1" } else { "0" });
        let doh_val = match &self.prefs.doh_provider {
            DohProvider::Off => "off".to_string(),
            DohProvider::Cloudflare => "cloudflare".to_string(),
            DohProvider::Quad9 => "quad9".to_string(),
            DohProvider::Google => "google".to_string(),
            DohProvider::Custom(url) => format!("custom:{url}"),
        };
        let _ = self.store.set_setting("doh_provider", &doh_val);
    }

    fn persist_session(&self) {
        if self.is_private {
            return;
        }
        let tabs: Vec<SessionTab> = self
            .tabs
            .iter()
            .enumerate()
            .map(|(pos, t)| SessionTab {
                id: t.id as i64,
                window_id: 0,
                position: pos as i64,
                url: t.url.clone(),
                title: t.title.clone(),
                pinned: t.pinned,
                muted: t.muted,
            })
            .collect();
        if tabs.is_empty() {
            return;
        }
        let window = SessionWindow::from_tabs(self.active_tab, tabs);
        let _ = self.store.save_session(&[window]);
    }

    fn update_window_title_headless(&mut self) {
        let base = if self.is_private { "Bold — Private" } else { "Bold" };
        let title = match self.tabs.get(self.active_tab) {
            Some(tab)
                if !matches!(tab.content, PageContent::NewTab)
                    && !tab.title.trim().is_empty()
                    && tab.url != NEW_TAB_URL =>
            {
                format!("{} — {base}", tab.title)
            }
            _ => base.to_string(),
        };
        self.window_title = title;
    }

    fn apply_window_title(&mut self, ctx: &egui::Context) {
        self.update_window_title_headless();
        ctx.send_viewport_cmd(ViewportCommand::Title(self.window_title.clone()));
    }

    fn handle_worker_events(&mut self, ctx: &egui::Context) {
        for event in self.worker.poll_events() {
            match event {
                WorkerEvent::NavigationReady {
                    tab_id,
                    final_url,
                    title,
                    document,
                    network_log,
                    blocked_count,
                    hardening_applied,
                    console_logs,
                    ..
                } => {
                    if let Some(pos) = self.tab_index(tab_id) {
                        let active = pos == self.active_tab;
                        {
                            let tab = &mut self.tabs[pos];
                            tab.url = final_url.clone();
                            tab.title = title.clone();
                            tab.loading = false;
                            tab.content = PageContent::Web(document);
                            tab.network_log = network_log;
                            tab.blocked_on_page = blocked_count;
                            tab.last_parsed_url = Url::parse(&final_url).ok();
                            tab.sandbox = bold_engine::JsSandbox::default();
                            for entry in &console_logs {
                                if matches!(entry.level, bold_engine::ConsoleLevel::Error) {
                                    tab.status_line = entry.message.clone();
                                }
                            }
                            tab.sandbox.seed_navigation_state(console_logs, hardening_applied);
                        }
                        if active && !self.omnibox_focused {
                            self.omnibox = final_url.clone();
                        }
                        let _ = self.store.record_visit(&final_url, &title, unix_now());
                        self.update_window_title_headless();
                        self.persist_session();
                    }
                }
                WorkerEvent::NavigationError {
                    tab_id,
                    url,
                    message,
                    network_log,
                    blocked_count,
                } => {
                    if let Some(pos) = self.tab_index(tab_id) {
                        let tab = &mut self.tabs[pos];
                        tab.loading = false;
                        tab.network_log = network_log;
                        tab.blocked_on_page = blocked_count;
                        tab.content = PageContent::Error { url, message };
                    }
                }
                WorkerEvent::FullEngineLoaded { message, .. } => {
                    self.status_banner = message;
                }
                WorkerEvent::FilterUpdateDone { message, .. } => {
                    self.status_banner = message;
                }
                WorkerEvent::DownloadUpdated { .. } => {}
                WorkerEvent::DownloadFinished { message, .. } => {
                    self.status_banner = message;
                }
                WorkerEvent::FaviconLoaded { host, bytes } => {
                    self.favicon_pending.remove(&host);
                    if bytes.is_empty() {
                        self.favicon_failed.insert(host);
                    } else if let Ok(img) = image::load_from_memory(&bytes) {
                        let mut rgba = img.to_rgba8();
                        if rgba.width() > 64 || rgba.height() > 64 {
                            rgba = image::imageops::resize(
                                &rgba,
                                64,
                                64,
                                image::imageops::FilterType::Triangle,
                            );
                        }
                        let (w, h) = (rgba.width() as usize, rgba.height() as usize);
                        if w > 0 && h > 0 {
                            let color = egui::ColorImage::from_rgba_unmultiplied([w, h], rgba.as_raw());
                            let tex = ctx.load_texture(
                                format!("bold_favicon_{host}"),
                                color,
                                egui::TextureOptions::LINEAR,
                            );
                            self.favicons.insert(host, tex);
                        }
                    } else {
                        self.favicon_failed.insert(host);
                    }
                }
                WorkerEvent::Suggestions { seq, query, items } => {
                    if seq == self.suggest_seq && self.omnibox.trim() == query.trim() {
                        self.suggestions = items;
                        self.suggest_selected = None;
                    } else if seq == self.ntp_suggest_seq
                        && self.pages_state.ntp_search.trim() == query.trim()
                    {
                        self.pages_state.ntp_suggestions = items;
                        self.pages_state.ntp_suggest_selected = None;
                    }
                }
                WorkerEvent::UpdateChecked {
                    ok,
                    latest,
                    download_url,
                    sums_url,
                    sig_url,
                    notes,
                    message,
                } => {
                    self.update_checking = false;
                    self.last_update_check = Some(Instant::now());
                    self.update_message = message;
                    if ok && !latest.is_empty() {
                        self.update_latest = latest.clone();
                        self.update_url = download_url;
                        self.update_sums_url = sums_url;
                        self.update_sig_url = sig_url;
                        self.update_notes = notes;
                        self.update_install_ready = false;
                        self.update_downloading = false;
                        if self.update_prompt_dismissed != latest {
                            self.update_prompt_visible = true;
                        }
                    } else if ok {
                        self.update_latest.clear();
                        self.update_url.clear();
                        self.update_sums_url.clear();
                        self.update_sig_url.clear();
                        self.update_notes.clear();
                        self.update_prompt_visible = false;
                    }
                }
                WorkerEvent::UpdateDownloaded {
                    ok,
                    verified,
                    path,
                    sha256,
                    message,
                } => {
                    self.update_downloading = false;
                    self.update_message = message;
                    if ok && verified && !path.is_empty() {
                        self.install_downloaded_update(ctx, &path, verified, &sha256);
                    } else if !ok {
                        self.status_banner = self.update_message.clone();
                    }
                }
                WorkerEvent::ExtensionReady {
                    ok,
                    folder,
                    message,
                } => {
                    self.pages_state.ext_status = message.clone();
                    self.status_banner = message;
                    if ok && !folder.is_empty() {
                        if let Some(engine) = &mut self.engine {
                            engine.add_extension_folder(&folder);
                        } else {
                            self.pages_state.ext_installing = false;
                            self.pages_state.ext_status =
                                "WebView2 engine is not available.".to_string();
                        }
                    } else {
                        self.pages_state.ext_installing = false;
                    }
                }
                WorkerEvent::DownloadScanned {
                    path,
                    file_name,
                    verdict,
                } => {
                    let ar = self.prefs.language.rtl();
                    match verdict {
                        ScanVerdict::Clean { engine } => {
                            for item in &mut self.tray_downloads {
                                if item.path == path || item.file_name == file_name {
                                    item.done = true;
                                    item.scan_status = Some(Ok(engine.clone()));
                                }
                            }
                            self.status_banner = if ar {
                                format!("تم فحص الملف ({file_name}): آمن وخالٍ من الفيروسات ({engine})")
                            } else {
                                format!("Scan complete ({file_name}): Safe — no viruses found ({engine})")
                            };
                        }
                        ScanVerdict::Infected { threat, engine } => {
                            for item in &mut self.tray_downloads {
                                if item.path == path || item.file_name == file_name {
                                    item.done = true;
                                    item.scan_status = Some(Err(threat.clone()));
                                }
                            }
                            self.virus_alert = Some((path, file_name.clone(), threat.clone(), engine.clone()));
                            self.status_banner = if ar {
                                format!("تحذير: تم اكتشاف فيروس في {file_name} ({threat})")
                            } else {
                                format!("WARNING: Virus detected in {file_name} ({threat})")
                            };
                        }
                        ScanVerdict::Unavailable(reason) => {
                            for item in &mut self.tray_downloads {
                                if item.path == path || item.file_name == file_name {
                                    item.done = true;
                                    item.scan_status = Some(Ok("Checked".to_string()));
                                }
                            }
                            self.status_banner = if ar {
                                format!("اكتمل تنزيل {file_name} (تعذر الفحص: {reason})")
                            } else {
                                format!("Downloaded {file_name} (scan unavailable: {reason})")
                            };
                        }
                    }
                }
            }
        }
    }

    /// Launches a cryptographically verified update after user consent and closes
    /// Bold so the new build can take over. Refuses execution if `verified` is false.
    fn install_downloaded_update(
        &mut self,
        ctx: &egui::Context,
        path: &str,
        verified: bool,
        sha256: &str,
    ) {
        if !verified {
            let _ = std::fs::remove_file(path);
            self.update_install_ready = false;
            self.update_message = "Refused unverified update package.".to_string();
            return;
        }
        self.update_install_ready = true;
        self.update_prompt_visible = false;
        let short_hash: String = sha256.chars().take(12).collect();
        self.update_message = format!(
            "Verified (Ed25519 + SHA-256 {short_hash}…) — installing now..."
        );
        #[cfg(target_os = "windows")]
        {
            let lower = path.to_ascii_lowercase();
            let is_installer = lower.contains("setup") || lower.contains("install");
            if is_installer {
                let spawned = std::process::Command::new(path)
                    .args([
                        "/VERYSILENT",
                        "/SUPPRESSMSGBOXES",
                        "/CLOSEAPPLICATIONS",
                        "/NORESTART",
                    ])
                    .spawn()
                    .is_ok();
                if spawned {
                    self.status_banner = "Installing update — Bold will restart.".to_string();
                    let ctx2 = ctx.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(900));
                        ctx2.send_viewport_cmd(ViewportCommand::Close);
                    });
                } else {
                    self.update_install_ready = false;
                    self.update_message = "Could not start the downloaded installer.".to_string();
                }
                return;
            }
            match std::env::current_exe() {
                Ok(current) => {
                    let exe = current.display().to_string();
                    let is_safe_path = |s: &str| {
                        !s.is_empty()
                            && !s.contains(['"', '&', '|', '<', '>', '%', '^', '!', '(', ')', ';', '\r', '\n'])
                    };
                    if !is_safe_path(path) || !is_safe_path(&exe) {
                        self.update_install_ready = false;
                        self.update_message = "Refused unsafe update path.".to_string();
                        return;
                    }
                    let script = format!(
                        "@echo off\r\ntimeout /t 1 /nobreak >nul\r\ncopy /Y \"{}\" \"{}\" >nul\r\nstart \"\" \"{}\"\r\n",
                        path, exe, exe
                    );
                    let bat = std::env::temp_dir().join("BoldUpdate").join("apply-update.bat");
                    if let Some(parent) = bat.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let ok = std::fs::write(&bat, script).is_ok()
                        && std::process::Command::new("cmd")
                            .arg("/C")
                            .arg(&bat)
                            .spawn()
                            .is_ok();
                    if ok {
                        self.status_banner = "Update downloaded — restarting Bold...".to_string();
                        let ctx2 = ctx.clone();
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(350));
                            ctx2.send_viewport_cmd(ViewportCommand::Close);
                        });
                    } else {
                        self.update_install_ready = false;
                        self.update_message = "Could not start the update helper.".to_string();
                    }
                }
                Err(err) => {
                    self.update_install_ready = false;
                    self.update_message = format!("Could not locate Bold executable: {err}");
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (ctx, path);
            self.update_install_ready = false;
            self.update_message = "Automatic update install is only available on Windows.".to_string();
        }
    }

    /// Kicks off a GitHub Releases update check if one is not already running.
    fn start_update_check(&mut self, _ctx: &egui::Context, manual: bool) {
        if self.update_checking || self.update_downloading || self.update_install_ready {
            return;
        }
        let repo = self.prefs.update_repo.trim().to_string();
        if repo.is_empty() || !repo.contains('/') {
            if manual {
                self.update_message =
                    "Add your GitHub repository (owner/repo) above, then check again.".to_string();
            }
            return;
        }
        self.update_checking = true;
        if manual {
            self.update_message = "Checking for updates...".to_string();
        }
        self.worker
            .check_update_async(repo, env!("CARGO_PKG_VERSION").to_string());
    }

    /// Requests favicons for shortcuts and open tabs that do not have one yet.
    fn request_missing_favicons(&mut self) {
        let mut hosts: Vec<String> = Vec::new();
        for (_, url) in crate::config::DEFAULT_SHORTCUTS {
            if let Some(h) = url_host(url) {
                hosts.push(h);
            }
        }
        for tab in &self.tabs {
            if let Some(h) = url_host(&tab.url) {
                hosts.push(h);
            }
        }
        if let Ok(bookmarks) = self.store.bookmarks() {
            for b in bookmarks {
                if let Some(h) = url_host(&b.url) {
                    hosts.push(h);
                }
            }
        }
        hosts.sort();
        hosts.dedup();
        for host in hosts {
            if self.favicons.contains_key(&host)
                || self.favicon_pending.contains(&host)
                || self.favicon_failed.contains(&host)
            {
                continue;
            }
            self.favicon_pending.insert(host.clone());
            self.worker.fetch_favicon_async(host);
        }
    }

    fn handle_web_events(&mut self, ctx: &egui::Context) {
        let Some(engine) = self.engine.as_ref() else {
            return;
        };
        let events = engine.poll();
        if events.is_empty() {
            return;
        }
        let mut dirty = false;
        let mut shortcuts: Vec<(u64, ShellShortcut)> = Vec::new();
        let mut new_windows: Vec<(u64, String)> = Vec::new();
        for event in events {
            match event {
                WebEvent::Title { tab_id, title } => {
                    if title.trim().is_empty() {
                        continue;
                    }
                    if let Some(tab) = self.tab_by_id_mut(tab_id) {
                        if tab.title != title {
                            tab.title = title;
                            dirty = true;
                        }
                    }
                }
                WebEvent::Source { tab_id, url } => {
                    if let Some(pos) = self.tab_index(tab_id) {
                        let mut changed = false;
                        {
                            let tab = &mut self.tabs[pos];
                            if !url.is_empty() && tab.url != url {
                                tab.url = url.clone();
                                changed = true;
                            }
                        }
                        if pos == self.active_tab && !self.omnibox_focused && !url.is_empty() {
                            if self.omnibox != url {
                                self.omnibox = url;
                            }
                        }
                        dirty |= changed;
                    }
                }
                WebEvent::NavigationStarting { tab_id, url } => {
                    if let Some((fill_tab, _)) = &self.pending_fill_cred {
                        if *fill_tab == tab_id {
                            self.pending_fill_cred = None;
                        }
                    }
                    if let Some(pos) = self.tab_index(tab_id) {
                        {
                            let tab = &mut self.tabs[pos];
                            tab.loading = true;
                            tab.blocked_on_page = 0;
                            tab.content = PageContent::WebExternal;
                            if !url.is_empty() {
                                tab.url = url.clone();
                                if tab.title.trim().is_empty() {
                                    tab.title = default_title_for(&url);
                                }
                            }
                        }
                        if pos == self.active_tab && !self.omnibox_focused && !url.is_empty() {
                            self.omnibox = url;
                        }
                        dirty = true;
                    }
                }
                WebEvent::NavigationCompleted {
                    tab_id,
                    url,
                    success,
                    error,
                } => {
                    if let Some(pos) = self.tab_index(tab_id) {
                        let title = {
                            let tab = &mut self.tabs[pos];
                            tab.loading = false;
                            if !url.is_empty() && url != "about:blank" {
                                tab.url = url.clone();
                            }
                            tab.title.clone()
                        };
                        if pos == self.active_tab && !self.omnibox_focused && !url.is_empty() {
                            self.omnibox = url.clone();
                        }
                        if success {
                            if self.status_banner.starts_with("Could not load page") {
                                self.status_banner.clear();
                            }
                            if !url.is_empty() {
                                let _ = self.store.record_visit(&url, &title, unix_now());
                            }
                        } else if !error.is_empty()
                            && error != "Connection was aborted"
                            && error != "Operation was cancelled"
                        {
                            self.status_banner = format!("Could not load page: {error}");
                        }
                        dirty = true;
                    }
                }
                WebEvent::HistoryChanged {
                    tab_id,
                    can_back,
                    can_forward,
                } => {
                    if let Some(tab) = self.tab_by_id_mut(tab_id) {
                        tab.can_back = can_back;
                        tab.can_forward = can_forward;
                    }
                }
                WebEvent::NewWindow { tab_id, url } => {
                    if !url.is_empty() && url != "about:blank" {
                        new_windows.push((tab_id, url));
                    }
                }
                WebEvent::Shortcut { tab_id, shortcut } => {
                    shortcuts.push((tab_id, shortcut));
                }
                WebEvent::ProcessFailed { tab_id } => {
                    if let Some(tab) = self.tab_by_id_mut(tab_id) {
                        tab.loading = false;
                    }
                    self.status_banner = "The page stopped responding — press reload to try again.".to_string();
                }
                WebEvent::ShieldBlocked { tab_id, .. } => {
                    if let Some(tab) = self.tab_by_id_mut(tab_id) {
                        tab.blocked_on_page += 1;
                    }
                }
                WebEvent::Fullscreen { tab_id, active } => {
                    if self.tab_index(tab_id) == Some(self.active_tab) {
                        self.web_fullscreen = active;
                        self.fullscreen_tab = if active { Some(tab_id) } else { None };
                        ctx.send_viewport_cmd(ViewportCommand::Fullscreen(active));
                        ctx.request_repaint();
                    }
                }
                WebEvent::ExtensionsList(list) => {
                    self.pages_state.extensions = list;
                    self.pages_state.ext_installing = false;
                }
                WebEvent::ExtensionStatus(msg) => {
                    self.pages_state.ext_status = msg.clone();
                    self.pages_state.ext_installing = false;
                    self.status_banner = msg;
                }
                WebEvent::CredentialsSubmitted {
                    tab_id: _,
                    host,
                    username,
                    password,
                } => {
                    if !self.is_private
                        && !self.password_vault.is_never(&host)
                        && !self.password_vault.has_exact(&host, &username, &password)
                    {
                        self.pending_fill_cred = None;
                        self.pending_save_cred = Some(SavedCredential {
                            host: crate::passwords::normalize_host(&host),
                            username,
                            password,
                        });
                    }
                }
                WebEvent::LoginFieldDetected { tab_id, host } => {
                    if !self.is_private && self.tab_index(tab_id) == Some(self.active_tab) {
                        let norm = crate::passwords::normalize_host(&host);
                        if !self.dismissed_fill_hosts.contains(&norm) && self.pending_save_cred.is_none() {
                            if let Some(saved) = self.password_vault.find_for_host(&norm).into_iter().next() {
                                self.pending_fill_cred = Some((tab_id, saved));
                            }
                        }
                    }
                }
                WebEvent::DownloadProgress {
                    tab_id,
                    id,
                    file_name,
                    path,
                    received,
                    total,
                    done,
                    failed,
                } => {
                    if self.cancelled_tray_downloads.contains(&id) {
                        if done && self.download_temp_tabs.remove(&tab_id) {
                            if let Some(engine) = self.engine.as_mut() {
                                engine.finish_detached_download(tab_id);
                            }
                        }
                        continue;
                    }
                    // If this tab was just opened as a popup/new-tab to start a
                    // download, immediately detach its hidden WebView2 so the
                    // download continues in the background, close the temporary
                    // tab from the tab bar, and return straight to the original site.
                    if let Some((opener_id, opened_at)) = self.popup_openers.remove(&tab_id) {
                        if opened_at.elapsed() < Duration::from_secs(20) && self.tabs.len() > 1 {
                            self.download_temp_tabs.insert(tab_id);
                            if let Some(engine) = self.engine.as_mut() {
                                engine.detach_tab_for_download(tab_id);
                            }
                            if let Some(idx) = self.tab_index(tab_id) {
                                self.tabs.remove(idx);
                                if self.focused_web_tab == Some(tab_id) {
                                    self.focused_web_tab = None;
                                }
                                if let Some(opener_idx) = self.tab_index(opener_id) {
                                    self.active_tab = opener_idx;
                                } else {
                                    self.active_tab = self.active_tab.min(self.tabs.len().saturating_sub(1));
                                }
                                self.sync_omnibox_from_active();
                                self.update_window_title_headless();
                                self.persist_session();
                            }
                        }
                    }
                    if let Some(existing) = self.tray_downloads.iter_mut().find(|d| d.id == id) {
                        if !file_name.is_empty() {
                            existing.file_name = file_name;
                        }
                        if !path.is_empty() {
                            existing.path = path;
                        }
                        existing.received = received;
                        if total > 0 {
                            existing.total = total;
                        }
                        existing.done = done;
                        existing.failed = failed;
                    } else {
                        self.tray_downloads.push(TrayDownload {
                            id,
                            tab_id,
                            file_name,
                            path,
                            received,
                            total,
                            done,
                            failed,
                            scan_status: None,
                        });
                        if self.tray_downloads.len() > 6 {
                            self.tray_downloads.remove(0);
                        }
                    }
                    if done && self.download_temp_tabs.remove(&tab_id) {
                        if let Some(engine) = self.engine.as_mut() {
                            engine.finish_detached_download(tab_id);
                        }
                    }
                }
                WebEvent::DownloadCompleted { tab_id, id: _, path } => {
                    if self.download_temp_tabs.remove(&tab_id) {
                        if let Some(engine) = self.engine.as_mut() {
                            engine.finish_detached_download(tab_id);
                        }
                    }
                    let ar = self.prefs.language.rtl();
                    let name = std::path::Path::new(&path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("file");
                    self.status_banner = if ar {
                        format!("جارٍ فحص الملف ({name}) للتأكد من خلوه من الفيروسات...")
                    } else {
                        format!("Scanning {name} for viruses...")
                    };
                    self.worker.scan_download_async(path);
                }
                WebEvent::PhishingBlocked {
                    tab_id,
                    url,
                    reason,
                } => {
                    if let Some(tab) = self.tab_by_id_mut(tab_id) {
                        tab.loading = false;
                    }
                    self.phishing_alert = Some((tab_id, url.clone(), reason));
                    self.status_banner = if self.prefs.language.rtl() {
                        format!("تم حجب صفحة تصيّد احتيالي: {url}")
                    } else {
                        format!("Blocked phishing page: {url}")
                    };
                }
                WebEvent::ContextMenu {
                    tab_id,
                    link_url,
                    selection,
                    media_url,
                    is_editable,
                    page_url,
                } => {
                    self.open_web_context_menu(
                        ctx,
                        tab_id,
                        link_url,
                        selection,
                        media_url,
                        is_editable,
                        page_url,
                    );
                }
            }
        }
        for (opener_id, url) in new_windows {
            self.open_tab(url, true);
            if let Some(new_tab) = self.tabs.get(self.active_tab) {
                self.popup_openers
                    .insert(new_tab.id, (opener_id, Instant::now()));
            }
        }
        for (tab_id, shortcut) in shortcuts {
            if self.tab_index(tab_id) == Some(self.active_tab) {
                self.run_shortcut(shortcut, ctx);
            }
        }
        if dirty {
            self.apply_window_title(ctx);
            self.persist_session();
        }
    }

    fn egui_shortcut_for(key: Key, ctrl: bool, shift: bool, alt: bool) -> Option<ShellShortcut> {
        use ShellShortcut::*;
        match (key, ctrl, shift, alt) {
            (Key::T, true, false, false) => Some(NewTab),
            (Key::T, true, true, false) => Some(ReopenTab),
            (Key::W, true, false, false) => Some(CloseTab),
            (Key::L, true, _, _) => Some(FocusOmnibox),
            (Key::R, true, _, _) => Some(Reload),
            (Key::F5, false, false, false) => Some(Reload),
            (Key::K, true, _, _) => Some(ToggleTabSearch),
            (Key::D, true, _, _) => Some(BookmarkCurrent),
            (Key::H, true, false, false) => Some(History),
            (Key::J, true, false, false) => Some(Downloads),
            (Key::B, true, true, _) => Some(ToggleBookmarksBar),
            (Key::Comma, true, _, _) => Some(Settings),
            (Key::F12, _, _, _) => Some(ToggleDevTools),
            (Key::I, true, true, _) => Some(ToggleDevTools),
            (Key::ArrowLeft, false, false, true) => Some(Back),
            (Key::ArrowRight, false, false, true) => Some(Forward),
            _ => None,
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let mut actions: Vec<ShellShortcut> = Vec::new();
        ctx.input(|i| {
            let ctrl = i.modifiers.ctrl || i.modifiers.command;
            let shift = i.modifiers.shift;
            let alt = i.modifiers.alt;
            for event in &i.events {
                if let egui::Event::Key {
                    key,
                    pressed: true,
                    repeat: false,
                    modifiers,
                    ..
                } = event
                {
                    let c = modifiers.ctrl || modifiers.command;
                    if let Some(action) =
                        Self::egui_shortcut_for(*key, c, modifiers.shift, modifiers.alt)
                    {
                        if !actions.contains(&action) {
                            actions.push(action);
                        }
                    }
                }
            }
            let _ = (ctrl, shift, alt);
        });
        if ctx.input_mut(|i| i.consume_key(Modifiers::CTRL, Key::Tab)) {
            actions.push(ShellShortcut::NextTab);
        }
        if ctx.input_mut(|i| {
            i.consume_key(Modifiers::CTRL | Modifiers::SHIFT, Key::Tab)
        }) {
            actions.push(ShellShortcut::PrevTab);
        }
        // Ctrl+Shift+Tab may already be consumed above or delivered as Ctrl+Tab
        // with shift held; normalise duplicates.
        actions.dedup();

        for action in actions {
            self.run_shortcut(action, ctx);
        }
    }

    fn run_shortcut(&mut self, shortcut: ShellShortcut, ctx: &egui::Context) {
        match shortcut {
            ShellShortcut::NewTab => self.open_tab(NEW_TAB_URL.to_string(), true),
            ShellShortcut::ReopenTab => self.reopen_closed_tab(),
            ShellShortcut::CloseTab => self.close_tab(self.active_tab),
            ShellShortcut::FocusOmnibox => {
                self.omnibox_focused = false;
                self.focus_omnibox = true;
                if let Some(engine) = &self.engine {
                    engine.release_focus();
                }
            }
            ShellShortcut::Reload => self.reload_active(),
            ShellShortcut::Back => self.go_back(),
            ShellShortcut::Forward => self.go_forward(),
            ShellShortcut::BookmarkCurrent => self.toggle_bookmark_current(),
            ShellShortcut::History => self.open_tab(HISTORY_URL.to_string(), true),
            ShellShortcut::Downloads => self.open_tab(DOWNLOADS_URL.to_string(), true),
            ShellShortcut::Settings => self.open_tab(SETTINGS_URL.to_string(), true),
            ShellShortcut::ToggleBookmarksBar => {
                self.prefs.show_bookmarks_bar = !self.prefs.show_bookmarks_bar;
                self.persist_preferences();
            }
            ShellShortcut::ToggleDevTools => self.toggle_devtools(ctx),
            ShellShortcut::ToggleTabSearch => {
                self.tab_search_open = !self.tab_search_open;
                self.tab_search_query.clear();
                self.focus_tab_search = self.tab_search_open;
                if self.tab_search_open {
                    if let Some(engine) = &self.engine {
                        engine.release_focus();
                    }
                }
            }
            ShellShortcut::NextTab => self.cycle_tab(1),
            ShellShortcut::PrevTab => self.cycle_tab(-1),
        }
    }

    fn toggle_bookmark_current(&mut self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let (title, url) = (tab.title.clone(), tab.url.clone());
        let ar = self.prefs.language.rtl();
        if url.starts_with("bold://") || url.is_empty() {
            // On internal pages (e.g. New Tab), clicking the star opens the Bookmarks Manager
            // so the user can add or manage bookmarks directly.
            self.open_tab(BOOKMARKS_URL.to_string(), true);
            return;
        }
        let norm = url.trim_end_matches('/');
        if let Ok(bms) = self.store.bookmarks() {
            if let Some(existing) = bms
                .iter()
                .find(|b| b.url == url || b.url.trim_end_matches('/') == norm)
            {
                let _ = self.store.remove_bookmark(existing.id);
                self.bookmarks_dirty = true;
                self.status_banner = if ar {
                    "تمت إزالة الإشارة المرجعية".to_string()
                } else {
                    "Bookmark removed".to_string()
                };
                return;
            }
        }
        match self.store.add_bookmark(&title, &url, DEFAULT_FOLDER) {
            Ok(_) => {
                self.bookmarks_dirty = true;
                if !self.prefs.show_bookmarks_bar {
                    self.prefs.show_bookmarks_bar = true;
                    self.persist_preferences();
                }
                self.status_banner = if ar {
                    format!("تم حفظ الإشارة المرجعية: {title}")
                } else {
                    format!("Bookmarked {title}")
                };
            }
            Err(err) => {
                self.status_banner = if ar {
                    format!("تعذر حفظ الإشارة المرجعية: {err}")
                } else {
                    format!("Bookmark failed: {err}")
                };
            }
        }
    }

    fn apply_page_actions(&mut self, ctx: &egui::Context, actions: Vec<PageAction>) {
        let ar = self.prefs.language.rtl();
        for action in actions {
            match action {
                PageAction::Navigate(url) => self.navigate_active(url, true),
                PageAction::Search(q) => {
                    let target = resolve_omnibox_input(&q, &self.prefs.search_engine, self.prefs.https_only);
                    self.navigate_active(target, true);
                }
                PageAction::AddBookmark { title, url, folder } => {
                    let raw = url.trim();
                    let full_url = if raw.starts_with("http://") || raw.starts_with("https://") {
                        raw.to_string()
                    } else {
                        format!("https://{raw}")
                    };
                    let final_title = if title.trim().is_empty() {
                        url::Url::parse(&full_url)
                            .ok()
                            .and_then(|u| u.host_str().map(|h| h.to_string()))
                            .unwrap_or_else(|| full_url.clone())
                    } else {
                        title.trim().to_string()
                    };
                    match self.store.add_bookmark(&final_title, &full_url, &folder) {
                        Ok(_) => {
                            self.bookmarks_dirty = true;
                            if !self.prefs.show_bookmarks_bar {
                                self.prefs.show_bookmarks_bar = true;
                                self.persist_preferences();
                            }
                            self.status_banner = if ar {
                                format!("تم حفظ الإشارة المرجعية: {final_title}")
                            } else {
                                "Bookmark saved".to_string()
                            };
                        }
                        Err(e) => {
                            self.status_banner = if ar {
                                format!("تعذر حفظ الإشارة المرجعية (تأكد من صحة الرابط): {e}")
                            } else {
                                format!("Could not save bookmark: {e}")
                            };
                        }
                    }
                }
                PageAction::DeleteBookmark(id) => {
                    if self.store.remove_bookmark(id).unwrap_or(false) {
                        self.bookmarks_dirty = true;
                        self.status_banner = if ar {
                            "تم حذف الإشارة المرجعية".to_string()
                        } else {
                            "Bookmark removed".to_string()
                        };
                    }
                }
                PageAction::ImportBookmarksHtml(html) => {
                    let parsed = parse_bookmarks_html(&html);
                    match self.store.import_bookmarks(&parsed) {
                        Ok(n) => {
                            self.bookmarks_dirty = true;
                            self.status_banner = format!("Imported {n} bookmarks");
                        }
                        Err(e) => self.status_banner = format!("Import failed: {e}"),
                    }
                }
                PageAction::ExportBookmarksHtml => {
                    if let Ok(items) = self.store.bookmarks() {
                        self.pages_state.bm_export_preview = bookmarks_to_html(&items);
                    }
                }
                PageAction::DeleteHistoryUrl(url) => {
                    let _ = self.store.delete_history_url(&url);
                }
                PageAction::ClearBrowsingData {
                    history,
                    downloads,
                    permissions,
                    cookies,
                    older_than_secs,
                } => {
                    let req = build_clear_request(history, downloads, permissions, older_than_secs, unix_now());
                    if let Ok(counts) = self.store.clear_browsing_data(&req) {
                        if cookies {
                            self.shield.clear_cookies();
                        }
                        self.status_banner = format!(
                            "Cleared {} history, {} downloads, {} permissions",
                            counts.history, counts.downloads, counts.permissions
                        );
                    }
                }
                PageAction::TogglePauseDownload(id) => {
                    self.worker.toggle_pause_download(id, &self.store);
                }
                PageAction::CancelDownload(id) => {
                    self.worker.cancel_download(id);
                }
                PageAction::RemoveDownload(id) => {
                    let _ = self.store.remove_download(id);
                }
                PageAction::StartDownload(url) => {
                    self.worker.start_download_async(
                        url,
                        self.download_dir.clone(),
                        Arc::clone(&self.store),
                    );
                }
                PageAction::UpdateFilterLists => {
                    self.status_banner = "Updating filter lists...".to_string();
                    self.worker.update_filter_lists_async(
                        Arc::clone(&self.shield),
                        Arc::clone(&self.store),
                    );
                }
                PageAction::ReconfigureNetwork => {
                    let cfg = build_net_config(
                        self.prefs.https_only,
                        self.prefs.allow_http3,
                        self.prefs.doh_provider.clone(),
                    );
                    if let Err(e) = self.worker.reconfigure_network(cfg) {
                        self.status_banner = format!("Network config error: {e}");
                    } else {
                        self.status_banner = "Network settings applied".to_string();
                    }
                    self.persist_preferences();
                }
                PageAction::SetTheme(theme) => {
                    self.prefs.theme = theme;
                    apply_theme(ctx, theme, self.prefs.shape);
                    self.persist_preferences();
                }
                PageAction::SetShape(shape) => {
                    self.prefs.shape = shape;
                    apply_theme(ctx, self.prefs.theme, shape);
                    self.persist_preferences();
                }
                PageAction::SetPermission { host, kind, state } => {
                    let _ = self.store.set_permission(&host, kind, state, unix_now());
                }
                PageAction::ClearSiteOverride(host) => {
                    self.shield.clear_site_override(&host);
                }
                PageAction::ClearAllCookies => {
                    self.shield.clear_cookies();
                    self.status_banner = "All cookies cleared".to_string();
                }
                PageAction::OpenBackgroundImagePicker => {
                    if let Some(path) = pick_image_file() {
                        self.prefs.background_image = Some(path.clone());
                        self.pages_state.background_path_input = path;
                        self.pages_state.background_loaded_path = None;
                        self.pages_state.background_texture = None;
                        self.persist_preferences();
                        self.status_banner = "New Tab background updated".to_string();
                    }
                }
                PageAction::Reload => {
                    self.pages_state.background_loaded_path = None;
                    self.pages_state.background_texture = None;
                    if let Some(engine) = &mut self.engine {
                        engine.refresh_hardening();
                    }
                    self.persist_preferences();
                    self.status_banner = "Settings saved".to_string();
                }
                PageAction::OpenInNewTab(url) => {
                    self.open_tab(url, true);
                }
                PageAction::CheckForUpdates => {
                    self.start_update_check(ctx, true);
                }
                PageAction::DownloadUpdate => {
                    if !self.update_url.is_empty() && !self.update_downloading {
                        self.update_downloading = true;
                        self.update_message = "Downloading update...".to_string();
                        self.worker.download_update_async(
                            self.update_url.clone(),
                            self.update_sums_url.clone(),
                            self.update_sig_url.clone(),
                            self.update_latest.clone(),
                        );
                    } else if self.update_url.is_empty() {
                        self.update_downloading = false;
                        self.update_message =
                            "No downloadable update yet — run a check first.".to_string();
                    }
                }
                PageAction::SavePreferences => {
                    self.persist_preferences();
                }
                PageAction::RequestNtpSuggestions(q) => {
                    self.ntp_suggest_seq = self.ntp_suggest_seq.wrapping_add(1).max(1);
                    if q.chars().count() >= 2 && !q.starts_with("bold://") && !q.contains("://") {
                        let engine_key = if matches!(self.prefs.search_engine, SearchEngine::DuckDuckGo) {
                            "ddg"
                        } else {
                            "google"
                        };
                        self.worker.fetch_suggestions_async(self.ntp_suggest_seq, q, engine_key);
                    } else {
                        self.pages_state.ntp_suggestions.clear();
                    }
                }
                PageAction::InstallChromeExtension(raw) => {
                    self.pages_state.ext_installing = true;
                    self.worker.install_chrome_extension_async(raw);
                }
                PageAction::PickChromeExtensionFile => {
                    if let Some(path) = pick_extension_file() {
                        self.pages_state.ext_input = path.clone();
                        self.pages_state.ext_installing = true;
                        self.pages_state.ext_status = "Unpacking extension...".to_string();
                        self.worker.install_chrome_extension_async(path);
                    }
                }
                PageAction::RefreshExtensions => {
                    if let Some(engine) = &mut self.engine {
                        engine.refresh_extensions();
                    }
                }
                PageAction::SetExtensionEnabled { id, enabled } => {
                    if let Some(engine) = &mut self.engine {
                        engine.set_extension_enabled(&id, enabled);
                    }
                }
                PageAction::RemoveExtension(id) => {
                    if let Some(engine) = &mut self.engine {
                        engine.remove_extension(&id);
                    }
                }
                PageAction::DeleteSavedCredential { host, username } => {
                    self.password_vault.remove(&host, &username, &self.store);
                    self.status_banner = "Saved password removed".to_string();
                }
                PageAction::RemoveNeverSaveHost(host) => {
                    self.password_vault.remove_never(&host, &self.store);
                    self.status_banner = "Site re-enabled for password saving".to_string();
                }
                PageAction::SetAsDefaultBrowser => {
                    self.show_default_browser_prompt = false;
                    let ok = crate::default_browser::set_as_default_browser();
                    let ar = self.prefs.language.rtl();
                    self.status_banner = if ok {
                        if ar {
                            "تم فتح إعدادات ويندوز — اضغط (تعيين كافتراضي) لتعيين Bold".to_string()
                        } else {
                            "Opened Windows Default Apps — click 'Set default' for Bold".to_string()
                        }
                    } else if ar {
                        "تعذر فتح إعدادات التطبيقات الافتراضية في ويندوز".to_string()
                    } else {
                        "Could not open Windows Default Apps settings".to_string()
                    };
                }
            }
        }
    }

    /// Returns the active tab cleanly to the Bold home / start page (`bold://newtab`)
    /// without spawning an extra tab or leaving the previous web page running.
    fn go_home(&mut self) {
        self.shields_open = false;
        self.tab_search_open = false;
        self.omni_suggest_open = false;
        if self.tabs.is_empty() {
            self.open_tab(NEW_TAB_URL.to_string(), true);
            return;
        }
        let idx = self.active_tab;
        self.tabs[idx].back_stack.clear();
        self.tabs[idx].forward_stack.clear();
        self.navigate_tab(idx, NEW_TAB_URL.to_string(), false);
        self.focus_omnibox = true;
    }

    /// Builds the unified omnibox autocomplete list (primary action, matching
    /// bookmarks, matching history, and live remote suggestions) so keyboard
    /// navigation and mouse clicks always agree on indices and targets.
    fn build_omnibox_suggestions(&self, q: &str) -> Vec<(u8, String, String, String, String)> {
        // Tuple: (kind: 0=primary, 1=bookmark, 2=history, 3=search; title, subtitle, fill_text, target_url)
        let mut items: Vec<(u8, String, String, String, String)> = Vec::new();
        let q = q.trim();
        if q.is_empty() {
            return items;
        }
        let resolved = resolve_omnibox_input(q, &self.prefs.search_engine, self.prefs.https_only);
        let is_search = resolved.contains("?q=")
            || resolved.contains("?query=")
            || resolved.contains("/search");
        let primary_title = if is_search {
            format!("Search for “{}”", q.chars().take(60).collect::<String>())
        } else {
            format!("Open {}", q.chars().take(70).collect::<String>())
        };
        items.push((0, primary_title, "Enter".to_string(), q.to_string(), resolved));

        let q_lower = q.to_lowercase();
        let mut seen_urls: HashSet<String> = HashSet::new();

        // Matching bookmarks (up to 4).
        if let Ok(bms) = self.store.bookmarks() {
            for bm in bms {
                if items.len() >= 5 {
                    break;
                }
                if bm.title.to_lowercase().contains(&q_lower)
                    || bm.url.to_lowercase().contains(&q_lower)
                {
                    if seen_urls.insert(bm.url.clone()) {
                        let title = if bm.title.trim().is_empty() {
                            bm.url.clone()
                        } else {
                            bm.title
                        };
                        items.push((1, title, bm.url.clone(), bm.url.clone(), bm.url));
                    }
                }
            }
        }

        // Matching history (up to 5).
        if let Ok(hist) = self.store.search_history(q, 8) {
            let mut added = 0usize;
            for entry in hist {
                if added >= 5 {
                    break;
                }
                if seen_urls.insert(entry.url.clone()) {
                    let title = if entry.title.trim().is_empty() {
                        entry.url.clone()
                    } else {
                        entry.title
                    };
                    items.push((2, title, entry.url.clone(), entry.url.clone(), entry.url));
                    added += 1;
                }
            }
        }

        // Live remote search suggestions (up to 10).
        for s in self
            .suggestions
            .iter()
            .filter(|s| !s.eq_ignore_ascii_case(q))
            .take(10)
        {
            let target = resolve_omnibox_input(s, &self.prefs.search_engine, self.prefs.https_only);
            items.push((3, s.clone(), "Tab".to_string(), s.clone(), target));
        }
        items
    }

    // -----------------------------------------------------------------------
    // Native popup menus
    // -----------------------------------------------------------------------

    /// Quick appearance popup from the toolbar: switch any of the ten themes
    /// or three shape styles without leaving the current page.
    #[allow(dead_code)]
    fn open_appearance_menu(&mut self, ctx: &egui::Context) {
        let current_theme = self.prefs.theme;
        let current_shape = self.prefs.shape;
        let mut entries = vec![MenuEntry::Disabled("Theme".to_string())];
        for t in Theme::ALL {
            entries.push(MenuEntry::Action(format!(
                "{} {}",
                if t == current_theme { "•" } else { "  " },
                t.label()
            )));
        }
        entries.push(MenuEntry::Separator);
        entries.push(MenuEntry::Disabled("Shape".to_string()));
        for s in ShapeStyle::ALL {
            entries.push(MenuEntry::Action(format!(
                "{} {}",
                if s == current_shape { "•" } else { "  " },
                s.label()
            )));
        }
        let Some(choice) = show_themed_popup_menu(
            self.hwnd,
            self.prefs.theme,
            self.prefs.language.rtl(),
            &entries,
        ) else {
            return;
        };
        // 0 = header, 1..=10 = themes, 11 = separator, 12 = header, 13..=15 = shapes.
        if (1..=Theme::ALL.len()).contains(&choice) {
            let theme = Theme::ALL[choice - 1];
            if theme != self.prefs.theme {
                self.prefs.theme = theme;
                apply_theme(ctx, theme, self.prefs.shape);
                self.persist_preferences();
            }
        } else if (13..13 + ShapeStyle::ALL.len()).contains(&choice) {
            let shape = ShapeStyle::ALL[choice - 13];
            if shape != self.prefs.shape {
                self.prefs.shape = shape;
                apply_theme(ctx, self.prefs.theme, shape);
                self.persist_preferences();
            }
        }
    }

    fn open_tab_menu(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        let ar = self.prefs.language.rtl();
        let (pinned, muted) = (self.tabs[index].pinned, self.tabs[index].muted);
        let entries = if ar {
            vec![
                MenuEntry::Action(if pinned { "إلغاء التثبيت".into() } else { "تثبيت التبويب".into() }),
                MenuEntry::Action(if muted { "إلغاء كتم الصوت".into() } else { "كتم الصوت".into() }),
                MenuEntry::Action("تكرار التبويب".into()),
                MenuEntry::Separator,
                MenuEntry::Action("تحريك لليسار".into()),
                MenuEntry::Action("تحريك لليمين".into()),
                MenuEntry::Separator,
                MenuEntry::Action("إغلاق التبويب\tCtrl+W".into()),
            ]
        } else {
            vec![
                MenuEntry::Action(if pinned { "Unpin tab".into() } else { "Pin tab".into() }),
                MenuEntry::Action(if muted { "Unmute tab".into() } else { "Mute tab".into() }),
                MenuEntry::Action("Duplicate tab".into()),
                MenuEntry::Separator,
                MenuEntry::Action("Move left".into()),
                MenuEntry::Action("Move right".into()),
                MenuEntry::Separator,
                MenuEntry::Action("Close tab\tCtrl+W".into()),
            ]
        };
        let Some(choice) = show_themed_popup_menu(self.hwnd, self.prefs.theme, ar, &entries) else {
            return;
        };
        match choice {
            0 => {
                self.tabs[index].pinned = !self.tabs[index].pinned;
                self.persist_session();
            }
            1 => {
                self.tabs[index].muted = !self.tabs[index].muted;
                let muted = self.tabs[index].muted;
                let id = self.tabs[index].id;
                if let Some(engine) = &self.engine {
                    engine.set_muted(id, muted);
                }
                self.persist_session();
            }
            2 => {
                let url = self.tabs[index].url.clone();
                self.open_tab(url, true);
            }
            4 => self.move_tab(index, -1),
            5 => self.move_tab(index, 1),
            7 => self.close_tab(index),
            _ => {}
        }
    }

    fn move_tab(&mut self, index: usize, delta: isize) {
        let target = index as isize + delta;
        if target < 0 || target as usize >= self.tabs.len() {
            return;
        }
        let target = target as usize;
        self.tabs.swap(index, target);
        if self.active_tab == index {
            self.active_tab = target;
        } else if self.active_tab == target {
            self.active_tab = index;
        }
        self.persist_session();
    }

    fn open_main_menu(&mut self, ctx: &egui::Context) {
        let ar = self.prefs.language.rtl();
        let header = match (&self.engine, &self.engine_version) {
            (Some(_), Some(v)) => format!("Bold {}  ·  WebView2 {v}", env!("CARGO_PKG_VERSION")),
            (Some(_), None) => format!("Bold {}  ·  WebView2", env!("CARGO_PKG_VERSION")),
            _ => format!("Bold {}  ·  built-in fallback engine", env!("CARGO_PKG_VERSION")),
        };
        let entries = if ar {
            vec![
                MenuEntry::Disabled(header),
                MenuEntry::Separator,
                MenuEntry::Action("تبويب جديد\tCtrl+T".into()),
                MenuEntry::Action("الإشارات المرجعية".into()),
                MenuEntry::Action("السجل\tCtrl+H".into()),
                MenuEntry::Action("التحميلات\tCtrl+J".into()),
                MenuEntry::Separator,
                MenuEntry::Action("الإعدادات\tCtrl+,".into()),
                MenuEntry::Action("أدوات المطور\tF12".into()),
                MenuEntry::Separator,
                MenuEntry::Action("إغلاق Bold".into()),
            ]
        } else {
            vec![
                MenuEntry::Disabled(header),
                MenuEntry::Separator,
                MenuEntry::Action("New tab\tCtrl+T".into()),
                MenuEntry::Action("Bookmarks".into()),
                MenuEntry::Action("History\tCtrl+H".into()),
                MenuEntry::Action("Downloads\tCtrl+J".into()),
                MenuEntry::Separator,
                MenuEntry::Action("Settings\tCtrl+,".into()),
                MenuEntry::Action("DevTools\tF12".into()),
                MenuEntry::Separator,
                MenuEntry::Action("Close Bold".into()),
            ]
        };
        match show_themed_popup_menu(self.hwnd, self.prefs.theme, ar, &entries) {
            Some(2) => self.open_tab(NEW_TAB_URL.to_string(), true),
            Some(3) => self.open_tab(BOOKMARKS_URL.to_string(), true),
            Some(4) => self.open_tab(HISTORY_URL.to_string(), true),
            Some(5) => self.open_tab(DOWNLOADS_URL.to_string(), true),
            Some(7) => self.open_tab(SETTINGS_URL.to_string(), true),
            Some(8) => self.toggle_devtools(ctx),
            Some(10) => self.pending_close = true,
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn open_web_context_menu(
        &mut self,
        ctx: &egui::Context,
        tab_id: u64,
        link_url: Option<String>,
        selection: Option<String>,
        media_url: Option<String>,
        is_editable: bool,
        page_url: String,
    ) {
        enum WebCtxAct {
            OpenLinkNewTab(String),
            CopyText(String),
            SearchSelection(String),
            OpenMediaNewTab(String),
            ExecJs(&'static str),
            Back,
            Forward,
            Reload,
            Bookmark,
            DevTools,
        }
        let ar = self.prefs.language.rtl();
        let mut items: Vec<(MenuEntry, Option<WebCtxAct>)> = Vec::new();
        let push_act = |items: &mut Vec<(MenuEntry, Option<WebCtxAct>)>, label: String, act: WebCtxAct| {
            items.push((MenuEntry::Action(label), Some(act)));
        };
        let push_sep = |items: &mut Vec<(MenuEntry, Option<WebCtxAct>)>| {
            if !items.is_empty() && !matches!(items.last(), Some((MenuEntry::Separator, _))) {
                items.push((MenuEntry::Separator, None));
            }
        };

        if let Some(link) = link_url {
            push_act(
                &mut items,
                if ar { "فتح الرابط في تبويب جديد".into() } else { "Open link in new tab".into() },
                WebCtxAct::OpenLinkNewTab(link.clone()),
            );
            push_act(
                &mut items,
                if ar { "نسخ عنوان الرابط".into() } else { "Copy link address".into() },
                WebCtxAct::CopyText(link),
            );
            push_sep(&mut items);
        }
        if let Some(media) = media_url {
            push_act(
                &mut items,
                if ar { "فتح الوسائط في تبويب جديد".into() } else { "Open media in new tab".into() },
                WebCtxAct::OpenMediaNewTab(media.clone()),
            );
            push_act(
                &mut items,
                if ar { "نسخ رابط الوسائط".into() } else { "Copy media link".into() },
                WebCtxAct::CopyText(media),
            );
            push_sep(&mut items);
        }
        if let Some(sel) = selection {
            let preview: String = sel.trim().chars().take(20).collect();
            push_act(
                &mut items,
                if ar { "نسخ\tCtrl+C".into() } else { "Copy\tCtrl+C".into() },
                WebCtxAct::CopyText(sel.clone()),
            );
            push_act(
                &mut items,
                if ar {
                    format!("البحث عن «{preview}»")
                } else {
                    format!("Search for \"{preview}\"")
                },
                WebCtxAct::SearchSelection(sel),
            );
            push_sep(&mut items);
        }
        if is_editable {
            push_act(
                &mut items,
                if ar { "قص\tCtrl+X".into() } else { "Cut\tCtrl+X".into() },
                WebCtxAct::ExecJs("document.execCommand('cut')"),
            );
            push_act(
                &mut items,
                if ar { "نسخ\tCtrl+C".into() } else { "Copy\tCtrl+C".into() },
                WebCtxAct::ExecJs("document.execCommand('copy')"),
            );
            push_act(
                &mut items,
                if ar { "لصق\tCtrl+V".into() } else { "Paste\tCtrl+V".into() },
                WebCtxAct::ExecJs("navigator.clipboard && navigator.clipboard.readText().then(function(t){document.execCommand('insertText',false,t);}).catch(function(){document.execCommand('paste');})"),
            );
            push_act(
                &mut items,
                if ar { "تحديد الكل\tCtrl+A".into() } else { "Select all\tCtrl+A".into() },
                WebCtxAct::ExecJs("document.execCommand('selectAll')"),
            );
            push_sep(&mut items);
        }

        push_act(
            &mut items,
            if ar { "رجوع\tAlt+Left".into() } else { "Back\tAlt+Left".into() },
            WebCtxAct::Back,
        );
        push_act(
            &mut items,
            if ar { "للأمام\tAlt+Right".into() } else { "Forward\tAlt+Right".into() },
            WebCtxAct::Forward,
        );
        push_act(
            &mut items,
            if ar { "إعادة تحميل\tCtrl+R".into() } else { "Reload\tCtrl+R".into() },
            WebCtxAct::Reload,
        );
        push_sep(&mut items);
        push_act(
            &mut items,
            if ar { "حفظ كإشارة مرجعية\tCtrl+D".into() } else { "Bookmark page\tCtrl+D".into() },
            WebCtxAct::Bookmark,
        );
        if !page_url.is_empty() {
            push_act(
                &mut items,
                if ar { "نسخ رابط الصفحة".into() } else { "Copy page URL".into() },
                WebCtxAct::CopyText(page_url),
            );
        }
        push_sep(&mut items);
        push_act(
            &mut items,
            if ar { "فحص العنصر (DevTools)\tF12".into() } else { "Inspect (DevTools)\tF12".into() },
            WebCtxAct::DevTools,
        );

        let entries: Vec<MenuEntry> = items.iter().map(|(e, _)| e.clone()).collect();
        let Some(choice) = show_themed_popup_menu(self.hwnd, self.prefs.theme, ar, &entries) else {
            return;
        };
        let Some((_, Some(action))) = items.into_iter().nth(choice) else {
            return;
        };
        match action {
            WebCtxAct::OpenLinkNewTab(u) | WebCtxAct::OpenMediaNewTab(u) => {
                self.open_tab(u, true);
            }
            WebCtxAct::CopyText(text) => {
                ctx.copy_text(text);
                self.status_banner = if ar {
                    "تم النسخ إلى الحافظة".to_string()
                } else {
                    "Copied to clipboard".to_string()
                };
            }
            WebCtxAct::SearchSelection(q) => {
                let target = resolve_omnibox_input(&q, &self.prefs.search_engine, self.prefs.https_only);
                self.open_tab(target, true);
            }
            WebCtxAct::ExecJs(js) => {
                if let Some(engine) = &self.engine {
                    engine.execute_script(tab_id, js);
                }
            }
            WebCtxAct::Back => self.go_back(),
            WebCtxAct::Forward => self.go_forward(),
            WebCtxAct::Reload => self.reload_active(),
            WebCtxAct::Bookmark => self.toggle_bookmark_current(),
            WebCtxAct::DevTools => self.toggle_devtools(ctx),
        }
    }

    // -----------------------------------------------------------------------
    // Chrome widgets
    // -----------------------------------------------------------------------

    fn icon_button(
        ui: &mut egui::Ui,
        glyph: &str,
        size: f32,
        color: Color32,
        theme: Theme,
        shape: ShapeStyle,
        tooltip: &str,
        enabled: bool,
        active: bool,
    ) -> bool {
        let sense = if enabled { Sense::click() } else { Sense::hover() };
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), sense);
        let hovered = enabled && resp.hovered();
        let pressed = enabled && resp.is_pointer_button_down_on();
        let hov = ui
            .ctx()
            .animate_bool_with_time(resp.id.with("icon_hover"), hovered, 0.16);
        let press_t = ui
            .ctx()
            .animate_bool_with_time(resp.id.with("icon_press"), pressed, 0.08);
        let lift = -1.5 * hov + 1.8 * press_t;
        let draw_rect = rect.translate(egui::vec2(0.0, lift));
        let painter = ui.painter();
        if active {
            painter.rect_filled(draw_rect, shape.corner(9), theme.accent_soft());
            painter.rect_stroke(
                draw_rect,
                shape.corner(9),
                Stroke::new(1.0_f32, theme.accent().gamma_multiply(0.55)),
                StrokeKind::Inside,
            );
        } else if hov > 0.01 {
            painter.rect_filled(
                draw_rect,
                shape.corner(9),
                mix(Color32::TRANSPARENT, theme.hover(), hov),
            );
        }
        let icon_col = if !enabled {
            color.gamma_multiply(0.6)
        } else if active {
            theme.accent()
        } else {
            mix(color, theme.ink(), hov * 0.85)
        };
        painter.text(
            draw_rect.center(),
            Align2::CENTER_CENTER,
            glyph,
            icons::font(size + 0.8 * hov - 0.6 * press_t),
            icon_col,
        );
        let resp = if enabled {
            resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        } else {
            resp
        };
        let resp = if tooltip.is_empty() {
            resp
        } else {
            resp.on_hover_text(tooltip)
        };
        enabled && resp.clicked()
    }

    fn pill_button(
        ui: &mut egui::Ui,
        glyph: &str,
        label: &str,
        theme: Theme,
        shape: ShapeStyle,
        active: bool,
        tooltip: &str,
    ) -> bool {
        let text_w = label.chars().count() as f32 * 7.0;
        let w = 30.0 + text_w + 14.0;
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 30.0), Sense::click());
        let hov = ui
            .ctx()
            .animate_bool_with_time(resp.id.with("pill_hover"), resp.hovered(), 0.16);
        let painter = ui.painter();
        let fill = if active {
            theme.accent_soft()
        } else {
            mix(theme.raised(), theme.hover(), hov)
        };
        let border = if active {
            theme.accent()
        } else {
            mix(theme.border(), theme.strong_border(), hov)
        };
        let radius = shape.corner(14);
        painter.rect_filled(rect, radius, fill);
        painter.rect_stroke(rect, radius, Stroke::new(1.0_f32, border), StrokeKind::Inside);
        painter.text(
            egui::pos2(rect.left() + 16.0, rect.center().y),
            Align2::CENTER_CENTER,
            glyph,
            icons::font(14.0),
            if active { theme.accent() } else { theme.secondary() },
        );
        painter.text(
            egui::pos2(rect.left() + 28.0, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(11.5),
            if active { theme.ink() } else { theme.secondary() },
        );
        resp.on_hover_text(tooltip).clicked()
    }

    fn render_tab_bar(&mut self, ui: &mut egui::Ui) {
        let theme = self.prefs.theme;
        let shape = self.prefs.shape;
        let mut switch_to: Option<usize> = None;
        let mut close_idx: Option<usize> = None;
        let mut menu_idx: Option<usize> = None;
        let mut new_tab = false;
        let mut toggle_search = false;
        let mut open_menu = false;
        let mut go_home = false;

        let bar_fill = if self.is_private { theme.private_bg() } else { theme.bg() };
        let tabs_len = self.tabs.len();
        let tabs_pos = self.prefs.tabs_position;
        let density = self.prefs.toolbar_density;

        if tabs_pos.is_vertical() {
            let side_w = ui.ctx().animate_value_with_time(
                egui::Id::unique("bold_vtab_width"),
                216.0,
                0.20,
            );
            let panel = match tabs_pos {
                TabsPosition::Right => egui::Panel::right("bold_tab_bar_side"),
                _ => egui::Panel::left("bold_tab_bar_side"),
            };
            panel
                .exact_size(side_w.max(120.0))
                .frame(
                    egui::Frame::NONE
                        .fill(bar_fill)
                        .stroke(Stroke::new(1.0_f32, theme.border()))
                        .inner_margin(Margin::symmetric(8, 10)),
                )
                .show(ui, |ui| {
                    // Top header row: Bold brand + Search + Menu
                    ui.horizontal(|ui| {
                        let (brand_rect, brand_resp) =
                            ui.allocate_exact_size(egui::vec2(72.0, 26.0), Sense::click());
                        let brand_hov = ui.ctx().animate_bool_with_time(
                            brand_resp.id.with("bold_home_hover"),
                            brand_resp.hovered(),
                            0.16,
                        );
                        let logo_rect = Rect::from_min_size(
                            brand_rect.min + egui::vec2(0.0, 1.0),
                            egui::vec2(24.0, 24.0),
                        );
                        paint_wolf(ui.painter(), logo_rect, true);
                        ui.painter().text(
                            egui::pos2(brand_rect.left() + 30.0, brand_rect.center().y),
                            Align2::LEFT_CENTER,
                            "Bold",
                            egui::FontId::proportional(14.0),
                            mix(theme.ink(), theme.accent(), brand_hov),
                        );
                        if brand_resp.on_hover_text("Back to start page").clicked() {
                            go_home = true;
                        }
                        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            if Self::icon_button(ui, icons::MENU, 14.5, theme.secondary(), theme, shape, "Bold menu", true, false) {
                                open_menu = true;
                            }
                            if Self::icon_button(
                                ui,
                                icons::SEARCH,
                                13.5,
                                if self.tab_search_open { theme.accent() } else { theme.secondary() },
                                theme,
                                shape,
                                "Switch tabs (Ctrl+K)",
                                true,
                                self.tab_search_open,
                            ) {
                                toggle_search = true;
                            }
                        });
                    });
                    ui.add_space(8.0);
                    // Vertical tab list
                    let row_h = match density {
                        ToolbarDensity::Compact => 28.0,
                        ToolbarDensity::Comfortable => 33.0,
                        ToolbarDensity::Spacious => 38.0,
                    };
                    let list_h = (ui.available_height() - 40.0).max(80.0);
                    egui::ScrollArea::vertical()
                        .id_salt("bold_tabs_vscroll")
                        .max_height(list_h)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            let full_w = ui.available_width();
                            for i in 0..tabs_len {
                                let active = i == self.active_tab;
                                let tab = &self.tabs[i];
                                let (rect, tab_resp) =
                                    ui.allocate_exact_size(egui::vec2(full_w, row_h), Sense::click());
                                let close_rect = Rect::from_center_size(
                                    egui::pos2(rect.right() - 14.0, rect.center().y),
                                    egui::vec2(20.0, 20.0),
                                );
                                let close_resp = if tab.pinned {
                                    None
                                } else {
                                    Some(ui.interact(
                                        close_rect,
                                        ui.scope_id().with(("bold_vtab_close", tab.id)),
                                        Sense::click(),
                                    ))
                                };
                                let close_hovered = close_resp.as_ref().map(|r| r.hovered()).unwrap_or(false);
                                let tab_hov = ui.ctx().animate_bool_with_time(
                                    tab_resp.id.with("vtab_hover"),
                                    tab_resp.hovered(),
                                    0.15,
                                );
                                let painter = ui.painter();
                                let radius = shape.corner(9);
                                let fill = if active {
                                    theme.raised()
                                } else {
                                    mix(bar_fill, theme.hover(), tab_hov)
                                };
                                painter.rect_filled(rect, radius, fill);
                                if active {
                                    painter.rect_stroke(
                                        rect,
                                        radius,
                                        Stroke::new(1.0_f32, theme.strong_border()),
                                        StrokeKind::Inside,
                                    );
                                    let bar_x = if matches!(tabs_pos, TabsPosition::Right) {
                                        rect.right() - 3.0
                                    } else {
                                        rect.left() + 1.0
                                    };
                                    painter.rect_filled(
                                        Rect::from_min_size(
                                            egui::pos2(bar_x, rect.top() + 6.0),
                                            egui::vec2(2.5, rect.height() - 12.0),
                                        ),
                                        CornerRadius::same(1),
                                        theme.accent(),
                                    );
                                }
                                let tab_favicon: Option<egui::TextureId> = if tab.pinned || tab.loading {
                                    None
                                } else {
                                    url_host(&tab.url)
                                        .and_then(|h| self.favicons.get(&h))
                                        .map(|tex| tex.id())
                                };
                                let mut left = rect.left() + 10.0;
                                if let Some(tex) = tab_favicon {
                                    let icon_r = Rect::from_center_size(
                                        egui::pos2(left + 7.0, rect.center().y),
                                        egui::vec2(14.0, 14.0),
                                    );
                                    painter.image(
                                        tex,
                                        icon_r,
                                        Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                                        Color32::WHITE,
                                    );
                                } else {
                                    let glyph = if tab.pinned {
                                        icons::PIN
                                    } else if tab.loading {
                                        icons::LOADER_CIRCLE
                                    } else if tab.url.starts_with("bold://") {
                                        icons::HOUSE
                                    } else {
                                        icons::GLOBE
                                    };
                                    painter.text(
                                        egui::pos2(left + 7.0, rect.center().y),
                                        Align2::CENTER_CENTER,
                                        glyph,
                                        icons::font(13.0),
                                        if active { theme.accent() } else { theme.muted() },
                                    );
                                }
                                left += 20.0;
                                let text_right = if tab.pinned { rect.right() - 6.0 } else { close_rect.left() - 4.0 };
                                let avail_chars = (((text_right - left) / 6.7).floor().max(2.0)) as usize;
                                let mut label: String = tab.title.chars().take(avail_chars).collect();
                                if tab.title.chars().count() > avail_chars && avail_chars > 1 {
                                    label.pop();
                                    label.push('…');
                                }
                                painter.text(
                                    egui::pos2(left, rect.center().y),
                                    Align2::LEFT_CENTER,
                                    label,
                                    egui::FontId::proportional(12.0),
                                    if active { theme.ink() } else { theme.secondary() },
                                );
                                if close_resp.is_some() {
                                    if close_hovered {
                                        painter.rect_filled(close_rect, shape.corner(7), theme.hover());
                                    }
                                    if active || tab_resp.hovered() || close_hovered {
                                        painter.text(
                                            close_rect.center(),
                                            Align2::CENTER_CENTER,
                                            icons::X,
                                            icons::font(12.0),
                                            if close_hovered { theme.ink() } else { theme.secondary() },
                                        );
                                    }
                                }
                                if close_resp.as_ref().map(|r| r.clicked()).unwrap_or(false) {
                                    close_idx = Some(i);
                                } else if tab_resp.clicked() {
                                    switch_to = Some(i);
                                } else if tab_resp.middle_clicked() {
                                    close_idx = Some(i);
                                } else if tab_resp.secondary_clicked() {
                                    menu_idx = Some(i);
                                }
                            }
                        });
                    ui.add_space(6.0);
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(if self.prefs.language.rtl() {
                                    crate::arabic::shape("+ تبويب جديد")
                                } else {
                                    "+ New Tab".to_string()
                                })
                                .size(12.0)
                                .color(theme.secondary()),
                            )
                            .fill(theme.card())
                            .stroke(Stroke::new(1.0_f32, theme.border()))
                            .corner_radius(shape.corner(9))
                            .min_size(egui::vec2(ui.available_width(), 30.0)),
                        )
                        .clicked()
                    {
                        new_tab = true;
                    }
                });
        } else {
            let h_panel = match tabs_pos {
                TabsPosition::Bottom => egui::Panel::bottom("bold_tab_bar"),
                _ => egui::Panel::top("bold_tab_bar"),
            };
            let tab_h = ui.ctx().animate_value_with_time(
                egui::Id::unique("bold_htab_height"),
                density.tab_bar_height(),
                0.18,
            );
            h_panel
            .exact_size(tab_h)
            .frame(
                egui::Frame::NONE
                    .fill(bar_fill)
                    .inner_margin(Margin::symmetric(10, 6)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Emblem + wordmark: clicking "Bold" returns to the start page.
                    let show_wordmark = ui.available_width() > 720.0;
                    let brand_w = if show_wordmark { 68.0 } else { 26.0 };
                    let (brand_rect, brand_resp) =
                        ui.allocate_exact_size(egui::vec2(brand_w, 26.0), Sense::click());
                    let brand_hov = ui.ctx().animate_bool_with_time(
                        brand_resp.id.with("bold_home_hover"),
                        brand_resp.hovered(),
                        0.16,
                    );
                    let logo_rect = Rect::from_min_size(
                        brand_rect.min + egui::vec2(0.0, 1.0),
                        egui::vec2(24.0, 24.0),
                    );
                    paint_wolf(ui.painter(), logo_rect, true);
                    if show_wordmark {
                        ui.painter().text(
                            egui::pos2(brand_rect.left() + 30.0, brand_rect.center().y),
                            Align2::LEFT_CENTER,
                            "Bold",
                            egui::FontId::proportional(14.0),
                            mix(theme.ink(), theme.accent(), brand_hov),
                        );
                    }
                    if brand_resp.on_hover_text("Back to start page").clicked() {
                        go_home = true;
                    }
                    ui.add_space(6.0);

                    let reserve = 34.0 + 74.0;
                    let scroll_w = (ui.available_width() - reserve).max(140.0);
                    egui::ScrollArea::horizontal()
                        .id_salt("bold_tabs_scroll")
                        .max_width(scroll_w)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                for i in 0..tabs_len {
                                    let active = i == self.active_tab;
                                    let tab = &self.tabs[i];
                                    let fresh = (i as i64 - self.active_tab as i64).abs() <= 1;
                                    let tab_w = if tab.pinned {
                                        40.0
                                    } else if active {
                                        190.0
                                    } else {
                                        164.0
                                    };
                                    let (rect, tab_resp) =
                                        ui.allocate_exact_size(egui::vec2(tab_w, 30.0), Sense::click());
                                    let close_rect = Rect::from_center_size(
                                        egui::pos2(rect.right() - 15.0, rect.center().y),
                                        egui::vec2(22.0, 22.0),
                                    );
                                    let close_resp = if tab.pinned {
                                        None
                                    } else {
                                        Some(ui.interact(
                                            close_rect,
                                            ui.scope_id().with(("bold_tab_close", tab.id)),
                                            Sense::click(),
                                        ))
                                    };
                                    let close_hovered = close_resp
                                        .as_ref()
                                        .map(|r| r.hovered())
                                        .unwrap_or(false);
                                    let (pinned, muted, loading, title) = (
                                        tab.pinned,
                                        tab.muted,
                                        tab.loading,
                                        tab.title.clone(),
                                    );
                                    // Site favicon for web tabs; glyph fallback for loading/pinned/internal.
                                    let tab_favicon: Option<egui::TextureId> = if pinned || loading {
                                        None
                                    } else {
                                        url_host(&tab.url)
                                            .and_then(|h| self.favicons.get(&h))
                                            .map(|tex| tex.id())
                                    };

                                    let tab_hov = ui.ctx().animate_bool_with_time(
                                        tab_resp.id.with("tab_hover"),
                                        tab_resp.hovered(),
                                        0.15,
                                    );
                                    let painter = ui.painter();
                                    let radius = shape.corner(10);
                                    let fill = if active {
                                        theme.raised()
                                    } else if fresh {
                                        mix(bar_fill, theme.card(), tab_hov)
                                    } else {
                                        mix(bar_fill, theme.hover(), tab_hov)
                                    };
                                    painter.rect_filled(rect, radius, fill);
                                    let active_anim = ui.ctx().animate_bool_with_time(
                                        tab_resp.id.with("tab_active_bar"),
                                        active,
                                        0.22,
                                    );
                                    if active_anim > 0.01 {
                                        painter.rect_stroke(
                                            rect,
                                            radius,
                                            Stroke::new(
                                                1.0_f32,
                                                mix(Color32::TRANSPARENT, theme.strong_border(), active_anim),
                                            ),
                                            StrokeKind::Inside,
                                        );
                                        // Smoothly expanding accent underline from center.
                                        let bar_w = (rect.width() - 24.0).max(8.0) * active_anim;
                                        let line = Rect::from_center_size(
                                            egui::pos2(rect.center().x, rect.bottom() - 1.5),
                                            egui::vec2(bar_w, 2.2),
                                        );
                                        painter.rect_filled(line, CornerRadius::same(1), theme.accent());
                                    }

                                    let mut left = rect.left() + 11.0;
                                    if let Some(tex) = tab_favicon {
                                        let icon = Rect::from_center_size(
                                            egui::pos2(left + 7.0, rect.center().y),
                                            egui::vec2(15.0, 15.0),
                                        );
                                        painter.image(
                                            tex,
                                            icon,
                                            Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                                            Color32::WHITE,
                                        );
                                    } else {
                                        let glyph = if pinned {
                                            icons::PIN
                                        } else if loading {
                                            icons::LOADER_CIRCLE
                                        } else if tab.url.starts_with("bold://") {
                                            icons::HOUSE
                                        } else {
                                            icons::GLOBE
                                        };
                                        painter.text(
                                            egui::pos2(left + 7.0, rect.center().y),
                                            Align2::CENTER_CENTER,
                                            glyph,
                                            icons::font(13.0),
                                            if active { theme.accent() } else { theme.muted() },
                                        );
                                    }
                                    left += 20.0;

                                    if muted {
                                        painter.text(
                                            egui::pos2(left + 6.0, rect.center().y),
                                            Align2::CENTER_CENTER,
                                            icons::VOLUME_X,
                                            icons::font(12.0),
                                            theme.muted(),
                                        );
                                        left += 16.0;
                                    }

                                    let text_right = if pinned {
                                        rect.right() - 6.0
                                    } else {
                                        close_rect.left() - 4.0
                                    };
                                    let avail_chars = (((text_right - left) / 6.7).floor().max(2.0)) as usize;
                                    let mut label: String = title.chars().take(avail_chars).collect();
                                    if title.chars().count() > avail_chars && avail_chars > 1 {
                                        label.pop();
                                        label.push('…');
                                    }
                                    painter.text(
                                        egui::pos2(left, rect.center().y),
                                        Align2::LEFT_CENTER,
                                        label,
                                        egui::FontId::proportional(12.0),
                                        if active { theme.ink() } else { theme.secondary() },
                                    );

                                    if close_resp.is_some() {
                                        if close_hovered {
                                            painter.rect_filled(
                                                close_rect,
                                                shape.corner(8),
                                                if active { theme.hover() } else { theme.raised() },
                                            );
                                        }
                                        let visible = active || tab_resp.hovered() || close_hovered;
                                        painter.text(
                                            close_rect.center(),
                                            Align2::CENTER_CENTER,
                                            icons::X,
                                            icons::font(12.5),
                                            if close_hovered { theme.ink() } else if visible { theme.secondary() } else { theme.muted() },
                                        );
                                    }

                                    if close_resp.as_ref().map(|r| r.clicked()).unwrap_or(false) {
                                        close_idx = Some(i);
                                    } else if tab_resp.clicked() {
                                        switch_to = Some(i);
                                    } else if tab_resp.middle_clicked() {
                                        close_idx = Some(i);
                                    } else if tab_resp.secondary_clicked() {
                                        menu_idx = Some(i);
                                    }
                                }
                            });
                        });

                    if Self::icon_button(
                        ui,
                        icons::PLUS,
                        15.0,
                        theme.secondary(),
                        theme,
                        shape,
                        "New tab (Ctrl+T)",
                        true,
                        false,
                    ) {
                        new_tab = true;
                    }

                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        if Self::icon_button(
                            ui,
                            icons::MENU,
                            15.0,
                            theme.secondary(),
                            theme,
                            shape,
                            "Bold menu",
                            true,
                            false,
                        ) {
                            open_menu = true;
                        }
                        if Self::icon_button(
                            ui,
                            icons::SEARCH,
                            14.0,
                            if self.tab_search_open { theme.accent() } else { theme.secondary() },
                            theme,
                            shape,
                            "Switch tabs (Ctrl+K)",
                            true,
                            self.tab_search_open,
                        ) {
                            toggle_search = true;
                        }
                        if self.is_private {
                            let chip = egui::Frame::NONE
                                .fill(theme.private_bg())
                                .stroke(Stroke::new(1.0_f32, theme.private_ink().gamma_multiply(0.35)))
                                .corner_radius(shape.corner(10))
                                .inner_margin(Margin::symmetric(8, 3))
                                .show(ui, |ui| {
                                    ui.label(icons::text(icons::EYE_OFF, 11.5, theme.private_ink()).font(icons::font(11.5)));
                                    ui.label(
                                        RichText::new("Private")
                                            .size(11.0)
                                            .strong()
                                            .color(theme.private_ink()),
                                    );
                                })
                                .response;
                            let _ = chip;
                        }
                    });
                });
            });
        }

        if let Some(i) = switch_to {
            self.select_tab(i);
        }
        if let Some(i) = close_idx {
            self.close_tab(i);
        }
        if let Some(i) = menu_idx {
            self.open_tab_menu(i);
        }
        if toggle_search {
            self.tab_search_open = !self.tab_search_open;
            self.tab_search_query.clear();
            self.focus_tab_search = self.tab_search_open;
            if self.tab_search_open {
                if let Some(engine) = &self.engine {
                    engine.release_focus();
                }
            }
        }
        if go_home {
            self.go_home();
        }
        if new_tab {
            self.open_tab(NEW_TAB_URL.to_string(), true);
        }
        if open_menu {
            self.open_main_menu(ui.ctx());
        }
    }

    fn render_toolbar(&mut self, ui: &mut egui::Ui) {
        let theme = self.prefs.theme;
        let shape = self.prefs.shape;
        self.refresh_bookmarks_cache();
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let current_url = tab.url.clone();
        let current_host = tab.host();
        let is_https = tab.is_https();
        let is_internal = tab.is_internal();
        let blocked_here = tab.blocked_on_page;
        let current_norm = current_url.trim_end_matches('/');
        let is_bookmarked = !is_internal
            && self
                .cached_bookmarks
                .iter()
                .any(|b| b.url == current_url || b.url.trim_end_matches('/') == current_norm);
        let can_back = tab.can_back || !tab.back_stack.is_empty();
        let can_fwd = tab.can_forward || !tab.forward_stack.is_empty();
        let loading = tab.loading;

        let mut nav_target: Option<String> = None;
        let mut go_back = false;
        let mut go_forward = false;
        let mut do_reload = false;
        let mut toggle_shield = false;
        let mut bookmark_clicked = false;


        let toolbar_panel = match self.prefs.toolbar_position {
            ToolbarPosition::Bottom => egui::Panel::bottom("bold_toolbar"),
            ToolbarPosition::Top => egui::Panel::top("bold_toolbar"),
        };
        let tb_pad_y = match self.prefs.toolbar_density {
            ToolbarDensity::Compact => 5,
            ToolbarDensity::Comfortable => 8,
            ToolbarDensity::Spacious => 11,
        };
        let tb_h = ui.ctx().animate_value_with_time(
            egui::Id::unique("bold_toolbar_height"),
            self.prefs.toolbar_density.toolbar_height(),
            0.18,
        );
        toolbar_panel
            .exact_size(tb_h)
            .frame(
                egui::Frame::NONE
                    .fill(theme.card())
                    .stroke(Stroke::new(1.0_f32, theme.border()))
                    .inner_margin(Margin::symmetric(10, tb_pad_y)),
            )
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    let back_color = if can_back { theme.ink() } else { theme.muted().gamma_multiply(0.5) };
                    if Self::icon_button(ui, icons::ARROW_LEFT, 16.0, back_color, theme, shape, "Back (Alt+Left)", can_back, false) {
                        go_back = true;
                    }
                    let fwd_color = if can_fwd { theme.ink() } else { theme.muted().gamma_multiply(0.5) };
                    if Self::icon_button(ui, icons::ARROW_RIGHT, 16.0, fwd_color, theme, shape, "Forward (Alt+Right)", can_fwd, false) {
                        go_forward = true;
                    }
                    let reload_glyph = if loading { icons::X } else { icons::ROTATE_CW };
                    if Self::icon_button(
                        ui,
                        reload_glyph,
                        15.0,
                        theme.secondary(),
                        theme,
                        shape,
                        if loading { "Stop loading" } else { "Reload (Ctrl+R)" },
                        true,
                        false,
                    ) {
                        do_reload = true;
                    }
                    ui.add_space(4.0);

                    // Omnibox.
                    let reserve_right = 132.0;
                    let omni_w = (ui.available_width() - reserve_right).max(200.0);
                    let focused = self.omnibox_focused;
                    let (sec_glyph, sec_color) = if is_internal {
                        (icons::HOUSE, theme.accent())
                    } else if is_https {
                        (icons::LOCK, theme.ok_color())
                    } else {
                        (icons::TRIANGLE_ALERT, theme.warn_color())
                    };
                    let mut submitted = false;
                    let mut star_clicked = false;
                    let omni_focus_t = ui.ctx().animate_bool_with_time(
                        egui::Id::unique("bold_omni_focus_anim"),
                        focused,
                        0.18,
                    );
                    egui::Frame::NONE
                        .fill(theme.bg())
                        .stroke(Stroke::new(
                            1.0_f32 + 0.7 * omni_focus_t,
                            mix(theme.border(), theme.accent(), omni_focus_t),
                        ))
                        .corner_radius(shape.corner(14))
                        .inner_margin(Margin::symmetric(10, 4))
                        .show(ui, |ui| {
                            ui.set_width((omni_w - 24.0).max(140.0));
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                ui.label(icons::text(sec_glyph, 14.5, sec_color));
                                let edit_w = (ui.available_width() - 52.0).max(80.0);
                                let omni_ar = crate::arabic::contains_arabic(&self.omnibox);
                                let omni_font = crate::arabic::input_font(&self.omnibox, 13.5);
                                let resp = ui.add(
                                    egui::TextEdit::singleline(&mut self.omnibox)
                                        .frame(egui::Frame::new())
                                        .desired_width(edit_w)
                                        .margin(Margin::symmetric(4, 5))
                                        .font(omni_font)
                                        .horizontal_align(if omni_ar {
                                            egui::Align::Max
                                        } else {
                                            egui::Align::Min
                                        })
                                        .hint_text(
                                            RichText::new("Search or enter address")
                                                .size(13.5)
                                                .color(theme.muted()),
                                        ),
                                );
                                if self.focus_omnibox {
                                    resp.request_focus();
                                    self.focus_omnibox = false;
                                }
                                // Live autocomplete: fetch suggestions while typing.
                                if resp.changed() {
                                    let q = self.omnibox.trim().to_string();
                                    self.suggest_selected = None;
                                    self.omni_suggest_open = !q.is_empty();
                                    self.suggest_seq = self.suggest_seq.wrapping_add(1).max(1);
                                    if q.chars().count() >= 2
                                        && !q.starts_with("bold://")
                                        && !q.contains("://")
                                    {
                                        let engine_key = if matches!(
                                            self.prefs.search_engine,
                                            SearchEngine::DuckDuckGo
                                        ) {
                                            "ddg"
                                        } else {
                                            "google"
                                        };
                                        self.worker.fetch_suggestions_async(
                                            self.suggest_seq,
                                            q,
                                            engine_key,
                                        );
                                    } else {
                                        self.suggestions.clear();
                                    }
                                }
                                self.omnibox_focused = resp.has_focus();
                                if resp.has_focus() {
                                    let q_now = self.omnibox.trim().to_string();
                                    if !q_now.is_empty() {
                                        self.omni_suggest_open = true;
                                    }
                                    let unified = self.build_omnibox_suggestions(&q_now);
                                    let count = unified.len();
                                    let (down, up, tab, esc) = ui.input(|i| {
                                        (
                                            i.key_pressed(Key::ArrowDown),
                                            i.key_pressed(Key::ArrowUp),
                                            i.key_pressed(Key::Tab),
                                            i.key_pressed(Key::Escape),
                                        )
                                    });
                                    if esc {
                                        self.omni_suggest_open = false;
                                        self.suggest_selected = None;
                                    }
                                    if count > 0 {
                                        if down {
                                            self.suggest_selected = Some(match self.suggest_selected {
                                                None => if count > 1 { 1 } else { 0 },
                                                Some(i) => (i + 1).min(count - 1),
                                            });
                                        }
                                        if up {
                                            self.suggest_selected = Some(match self.suggest_selected {
                                                None => count - 1,
                                                Some(0) => 0,
                                                Some(i) => i - 1,
                                            });
                                        }
                                    }
                                    if tab && count > 0 {
                                        let pick = self
                                            .suggest_selected
                                            .unwrap_or_else(|| if count > 1 { 1 } else { 0 })
                                            .min(count - 1);
                                        self.omnibox = unified[pick].3.clone();
                                        self.suggest_selected = None;
                                        resp.request_focus();
                                        ui.input_mut(|i| {
                                            i.consume_key(Modifiers::NONE, Key::Tab);
                                        });
                                    }
                                    if ui.input(|i| i.key_pressed(Key::Enter)) {
                                        if let Some(i) = self.suggest_selected {
                                            if let Some(item) = unified.get(i) {
                                                nav_target = Some(item.4.clone());
                                                self.omnibox = item.3.clone();
                                            }
                                        }
                                        submitted = true;
                                    }
                                }
                                if resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                                    submitted = true;
                                }
                                if Self::icon_button(
                                    ui,
                                    icons::STAR,
                                    14.5,
                                    if is_bookmarked { theme.accent() } else { theme.secondary() },
                                    theme,
                                    shape,
                                    "Bookmark this page (Ctrl+D)",
                                    true,
                                    is_bookmarked,
                                ) {
                                    star_clicked = true;
                                }
                            });
                        });

                    if submitted {
                        if nav_target.is_none() {
                            let text = self.omnibox.clone();
                            let resolved = resolve_omnibox_input(
                                &text,
                                &self.prefs.search_engine,
                                self.prefs.https_only,
                            );
                            nav_target = Some(resolved);
                        }
                        self.omnibox_focused = false;
                        self.omni_suggest_open = false;
                        self.suggestions.clear();
                        self.suggest_seq = self.suggest_seq.wrapping_add(1).max(1);
                        self.suggest_selected = None;
                    }
                    if star_clicked {
                        bookmark_clicked = true;
                    }

                    // Bold Shield button.
                    let shield_enabled = if current_host.is_empty() {
                        self.shield.config().enabled
                    } else {
                        self.shield.site_enabled(&current_host)
                    };
                    let label = if shield_enabled {
                        format!("{}", blocked_here)
                    } else {
                        "Off".to_string()
                    };
                    if Self::pill_button(
                        ui,
                        if shield_enabled { icons::SHIELD_CHECK } else { icons::SHIELD_OFF },
                        &label,
                        theme,
                        shape,
                        self.shields_open || shield_enabled,
                        if shield_enabled {
                            "Bold Shield — X items blocked on this page. Click to manage."
                        } else {
                            "Bold Shield is off for this site. Click to manage."
                        },
                    ) {
                        toggle_shield = true;
                    }
                });
            });

        if go_back {
            self.go_back();
        }
        if go_forward {
            self.go_forward();
        }
        if do_reload {
            self.reload_active();
        }
        if bookmark_clicked {
            self.toggle_bookmark_current();
        }
        if toggle_shield {
            self.shields_open = !self.shields_open;
        }
        if let Some(target) = nav_target {
            self.navigate_active(target, true);
        }
        let _ = blocked_here;
    }

    fn render_bookmarks_bar(&mut self, ui: &mut egui::Ui) {
        if !self.prefs.show_bookmarks_bar {
            return;
        }
        self.refresh_bookmarks_cache();
        if self.cached_bookmarks.is_empty() {
            return;
        }
        let bookmarks = &self.cached_bookmarks;
        let theme = self.prefs.theme;
        let shape = self.prefs.shape;
        let ar = self.prefs.language.rtl();
        let mut nav: Option<String> = None;
        let mut open_new_tab: Option<String> = None;
        let mut delete_id: Option<i64> = None;
        let bm_panel = match self.prefs.toolbar_position {
            ToolbarPosition::Bottom => egui::Panel::bottom("bold_bookmarks_bar"),
            ToolbarPosition::Top => egui::Panel::top("bold_bookmarks_bar"),
        };
        bm_panel
            .exact_size(32.0)
            .frame(
                egui::Frame::NONE
                    .fill(theme.bg())
                    .inner_margin(Margin::symmetric(12, 4)),
            )
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    for bm in bookmarks.iter().take(12) {
                        let raw_label = if bm.title.trim().is_empty() {
                            bm.url.clone()
                        } else {
                            let mut s: String = bm.title.chars().take(20).collect();
                            if bm.title.chars().count() > 20 {
                                s.push('…');
                            }
                            s
                        };
                        let label = crate::arabic::shape_line(&raw_label);
                        egui::Frame::NONE
                            .fill(theme.card().gamma_multiply(0.85))
                            .corner_radius(shape.corner(7))
                            .inner_margin(Margin::symmetric(7, 2))
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                let resp = ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(label)
                                                .size(11.5)
                                                .color(theme.secondary()),
                                        )
                                        .frame(false),
                                    )
                                    .on_hover_text(&bm.url);
                                if resp.clicked() {
                                    nav = Some(bm.url.clone());
                                }
                                if resp.middle_clicked() {
                                    open_new_tab = Some(bm.url.clone());
                                }
                                resp.context_menu(|ui| {
                                    let open_lbl = crate::arabic::shape_line(if ar {
                                        "فتح في تبويب جديد"
                                    } else {
                                        "Open in new tab"
                                    });
                                    let del_lbl = crate::arabic::shape_line(if ar {
                                        "حذف الإشارة المرجعية"
                                    } else {
                                        "Remove bookmark"
                                    });
                                    if ui.button(open_lbl).clicked() {
                                        open_new_tab = Some(bm.url.clone());
                                        ui.close();
                                    }
                                    if ui
                                        .button(RichText::new(del_lbl).color(theme.danger_color()))
                                        .clicked()
                                    {
                                        delete_id = Some(bm.id);
                                        ui.close();
                                    }
                                });
                                let del_tip = if ar {
                                    "حذف الإشارة المرجعية"
                                } else {
                                    "Remove bookmark"
                                };
                                if ui
                                    .add(
                                        egui::Button::new(icons::text(
                                            icons::X,
                                            10.5,
                                            theme.muted(),
                                        ))
                                        .frame(false),
                                    )
                                    .on_hover_text(del_tip)
                                    .clicked()
                                {
                                    delete_id = Some(bm.id);
                                }
                            });
                    }
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        let tip = if ar {
                            "إدارة وإضافة الإشارات المرجعية"
                        } else {
                            "Manage & add bookmarks"
                        };
                        if ui
                            .add(
                                egui::Button::new(icons::text(icons::PLUS, 12.0, theme.muted()))
                                    .frame(false),
                            )
                            .on_hover_text(tip)
                            .clicked()
                        {
                            nav = Some(BOOKMARKS_URL.to_string());
                        }
                    });
                });
            });
        if let Some(id) = delete_id {
            if self.store.remove_bookmark(id).unwrap_or(false) {
                self.bookmarks_dirty = true;
                self.status_banner = if ar {
                    "تم حذف الإشارة المرجعية".to_string()
                } else {
                    "Bookmark removed".to_string()
                };
            }
        }
        if let Some(url) = open_new_tab {
            self.open_tab(url, true);
        }
        if let Some(url) = nav {
            if url == BOOKMARKS_URL {
                self.open_tab(url, true);
            } else {
                self.navigate_active(url, true);
            }
        }
    }

    /// Update prompt panel shown whenever a newer GitHub Release is available:
    /// displays the new version number, full release notes (features & fixes),
    /// and asks the user whether they want to update now or later. Uses a real
    /// layout panel so the WebView2 surface never covers it.
    fn render_update_banner(&mut self, ui: &mut egui::Ui) {
        let show_prompt = self.update_prompt_visible
            && !self.update_latest.is_empty()
            && !self.update_downloading
            && !self.update_install_ready;
        let show_progress = self.update_downloading || self.update_install_ready;
        if !show_prompt && !show_progress {
            return;
        }
        let t = self.prefs.theme;
        let shape = self.prefs.shape;
        let ar = self.prefs.language.rtl();
        let current = env!("CARGO_PKG_VERSION");
        let latest = self.update_latest.clone();
        let notes = self.update_notes.clone();
        let mut update_now = false;
        let mut later = false;
        egui::Panel::top("bold_update_banner")
            .frame(
                egui::Frame::NONE
                    .fill(t.card())
                    .stroke(Stroke::new(1.5_f32, t.accent()))
                    .inner_margin(Margin::symmetric(16, 12)),
            )
            .show(ui, |ui| {
                let appear = ui.ctx().animate_bool_with_time(
                    egui::Id::unique("bold_update_banner_in"),
                    true,
                    0.24,
                );
                ui.set_opacity(appear);
                if self.update_install_ready {
                    ui.horizontal(|ui| {
                        ui.label(icons::text(icons::ROTATE_CW, 16.0, t.accent()));
                        ui.label(
                            RichText::new(if ar {
                                "تم تنزيل التحديث — جارٍ التثبيت وإعادة تشغيل Bold..."
                            } else {
                                "Update downloaded — installing and restarting Bold..."
                            })
                            .strong()
                            .size(13.0)
                            .color(t.ink()),
                        );
                    });
                } else if self.update_downloading {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(
                            RichText::new(if ar {
                                format!("جارٍ تنزيل التحديث Bold v{latest}...")
                            } else {
                                format!("Downloading Bold v{latest}...")
                            })
                            .strong()
                            .size(13.0)
                            .color(t.ink()),
                        );
                    });
                } else {
                    ui.vertical(|ui| {
                        // Header row: version badge + question + action buttons.
                        ui.horizontal(|ui| {
                            ui.label(icons::text(icons::SPARKLES, 16.0, t.accent()));
                            ui.label(
                                RichText::new(if ar {
                                    format!("تحديث جديد متوفر: Bold v{latest} (الإصدار الحالي v{current}) — هل تريد التحديث الآن؟")
                                } else {
                                    format!("New update available: Bold v{latest} (current v{current}) — Do you want to update?")
                                })
                                .strong()
                                .size(13.5)
                                .color(t.ink()),
                            );
                            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(if ar { "لاحقاً" } else { "Later" })
                                                .size(12.5)
                                                .color(t.secondary()),
                                        )
                                        .corner_radius(shape.corner(8)),
                                    )
                                    .clicked()
                                {
                                    later = true;
                                }
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(if ar { "تحديث الآن" } else { "Update now" })
                                                .size(12.5)
                                                .strong()
                                                .color(t.accent_ink()),
                                        )
                                        .fill(t.accent())
                                        .stroke(Stroke::NONE)
                                        .corner_radius(shape.corner(8)),
                                    )
                                    .clicked()
                                {
                                    update_now = true;
                                }
                            });
                        });

                        // Scrollable release notes: features & fixes.
                        if !notes.trim().is_empty() {
                            ui.add_space(8.0);
                            egui::Frame::NONE
                                .fill(t.bg())
                                .stroke(Stroke::new(1.0_f32, t.border()))
                                .corner_radius(shape.corner(10))
                                .inner_margin(Margin::symmetric(12, 8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(
                                        RichText::new(if ar {
                                            "المميزات والإصلاحات في هذا التحديث:"
                                        } else {
                                            "What's new & fixed in this release:"
                                        })
                                        .strong()
                                        .size(11.5)
                                        .color(t.accent()),
                                    );
                                    ui.add_space(4.0);
                                    egui::ScrollArea::vertical()
                                        .id_salt("bold_update_notes_scroll")
                                        .max_height(140.0)
                                        .auto_shrink([false, true])
                                        .show(ui, |ui| {
                                            for raw_line in notes.lines() {
                                                let line = raw_line.trim();
                                                if line.is_empty() {
                                                    ui.add_space(3.0);
                                                    continue;
                                                }
                                                if let Some(heading) = line.strip_prefix("### ")
                                                    .or_else(|| line.strip_prefix("## "))
                                                    .or_else(|| line.strip_prefix("# "))
                                                {
                                                    ui.label(
                                                        RichText::new(heading.trim())
                                                            .strong()
                                                            .size(12.5)
                                                            .color(t.ink()),
                                                    );
                                                } else if let Some(item) = line.strip_prefix("- ")
                                                    .or_else(|| line.strip_prefix("* "))
                                                {
                                                    ui.label(
                                                        RichText::new(format!("• {}", item.trim()))
                                                            .size(12.0)
                                                            .color(t.secondary()),
                                                    );
                                                } else {
                                                    ui.label(
                                                        RichText::new(line)
                                                            .size(12.0)
                                                            .color(t.secondary()),
                                                    );
                                                }
                                            }
                                        });
                                });
                        }
                    });
                }
            });
        if update_now {
            self.update_prompt_visible = false;
            if !self.update_url.is_empty() && !self.update_downloading {
                self.update_downloading = true;
                self.update_message = "Downloading update...".to_string();
                self.worker.download_update_async(
                    self.update_url.clone(),
                    self.update_sums_url.clone(),
                    self.update_sig_url.clone(),
                    self.update_latest.clone(),
                );
            } else {
                self.update_message = "No downloadable update asset was found in the release.".to_string();
            }
        }
        if later {
            self.update_prompt_visible = false;
            self.update_prompt_dismissed = self.update_latest.clone();
        }
    }

    /// First-run bilingual (Arabic + English) disclaimer, Quranic verse,
    /// authentic Hadith, prayer for the creator, Discord invite, and
    /// "فهمت / I Understand" confirmation screen shown once to new users.
    fn render_onboarding_screen(&mut self, ui: &mut egui::Ui) {
        use crate::arabic::{shape, shape_wrapped};
        let t = self.prefs.theme;
        let shape_style = self.prefs.shape;
        let mut accepted = false;
        let mut open_discord = false;

        let ar_label = |ui: &mut egui::Ui, text: &str, size: f32, color: Color32, strong: bool| {
            ui.with_layout(Layout::right_to_left(egui::Align::Min), |ui| {
                let rt = RichText::new(text).size(size).color(color);
                ui.label(if strong { rt.strong() } else { rt });
            });
        };

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(t.page()))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("bold_onboarding_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(32.0);
                        let avail = ui.available_width();
                        let col_w = avail.min(760.0);
                        let pad = ((avail - col_w) * 0.5).max(16.0);
                        let wrap_chars = ((col_w - 64.0) / 8.5).floor().clamp(34.0, 74.0) as usize;
                        ui.horizontal(|ui| {
                            ui.add_space(pad);
                            ui.vertical(|ui| {
                                ui.set_width(col_w);

                                // Emblem + Heading.
                                ui.vertical_centered(|ui| {
                                    let (tile_rect, _) =
                                        ui.allocate_exact_size(egui::vec2(64.0, 64.0), Sense::hover());
                                    let painter = ui.painter();
                                    painter.rect_filled(tile_rect, shape_style.corner(16), t.card());
                                    painter.rect_stroke(
                                        tile_rect,
                                        shape_style.corner(16),
                                        Stroke::new(1.0_f32, t.strong_border()),
                                        StrokeKind::Inside,
                                    );
                                    let wolf_rect = Rect::from_center_size(
                                        tile_rect.center(),
                                        egui::vec2(44.0, 44.0),
                                    );
                                    paint_wolf(painter, wolf_rect, true);
                                    ui.add_space(12.0);
                                    ui.label(
                                        RichText::new("Bold Browser")
                                            .size(26.0)
                                            .strong()
                                            .color(t.ink()),
                                    );
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "{}  ·  Important Notice & Disclaimer",
                                            shape("تنبيه مهم وإبراء ذمة")
                                        ))
                                        .size(13.5)
                                        .color(t.secondary()),
                                    );
                                });

                                ui.add_space(20.0);

                                // Card 1: Disclaimer (Arabic + English).
                                egui::Frame::NONE
                                    .fill(t.card())
                                    .stroke(Stroke::new(1.0_f32, t.strong_border()))
                                    .corner_radius(shape_style.corner(14))
                                    .inner_margin(Margin::same(20))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ar_label(ui, &shape("إبراء ذمة"), 15.5, t.accent(), true);
                                        ui.add_space(6.0);
                                        let disc_ar = shape_wrapped(
                                            "يبرئ صاحب ومطور متصفح Bold ذمته أمام الله من أي أغانٍ أو موسيقى تُستمع أو تُشغّل عبر المتصفح؛ فالمتصفح أداة محايدة وكل إنسان مسؤول أمام الله عما يستخدمه فيه.",
                                            wrap_chars,
                                        );
                                        for line in disc_ar.lines() {
                                            ar_label(ui, line, 14.0, t.ink(), false);
                                        }
                                        ui.add_space(12.0);
                                        ui.separator();
                                        ui.add_space(10.0);
                                        ui.label(
                                            RichText::new("Disclaimer")
                                                .strong()
                                                .size(14.0)
                                                .color(t.accent()),
                                        );
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(
                                                "The creator of Bold Browser disavows all responsibility before God for any music or songs listened to or played through this browser. This browser is a neutral tool, and every user is solely accountable for how they use it.",
                                            )
                                            .size(13.0)
                                            .color(t.secondary()),
                                        );
                                    });

                                ui.add_space(16.0);

                                // Card 2: Quranic Verse & Authentic Hadith.
                                egui::Frame::NONE
                                    .fill(t.card())
                                    .stroke(Stroke::new(1.0_f32, t.border()))
                                    .corner_radius(shape_style.corner(14))
                                    .inner_margin(Margin::same(20))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ar_label(ui, &shape("تذكرة ونصيحة"), 15.0, t.accent(), true);
                                        ui.add_space(8.0);
                                        let ayah_ar = shape_wrapped(
                                            "قال الله تعالى: ﴿ إن السمع والبصر والفؤاد كل أولئك كان عنه مسؤولا ﴾ [سورة الإسراء: 36]",
                                            wrap_chars,
                                        );
                                        for line in ayah_ar.lines() {
                                            ar_label(ui, line, 14.5, t.ink(), false);
                                        }
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(
                                                "\"Indeed, the hearing, the sight and the heart — about all those [one] will be questioned.\" — Surah Al-Isra (17:36)",
                                            )
                                            .size(12.5)
                                            .color(t.secondary()),
                                        );
                                        ui.add_space(12.0);
                                        ui.separator();
                                        ui.add_space(10.0);
                                        let hadith_ar = shape_wrapped(
                                            "قال رسول الله صلى الله عليه وسلم: «لا تزول قدما عبد يوم القيامة حتى يسأل عن عمره فيما أفناه، وعن علمه فيما فعل، وعن ماله من أين اكتسبه وفيما أنفقه، وعن جسمه فيما أبلاه» [رواه الترمذي، صحيح]",
                                            wrap_chars,
                                        );
                                        for line in hadith_ar.lines() {
                                            ar_label(ui, line, 13.5, t.ink(), false);
                                        }
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(
                                                "The Prophet (peace be upon him) said: \"The feet of a servant will not move on the Day of Resurrection until he is asked about his life and how he spent it, his knowledge and how he acted upon it, his wealth and how he earned and spent it, and his body and how he used it.\" — Jami' at-Tirmidhi (Sahih)",
                                            )
                                            .size(12.5)
                                            .color(t.secondary()),
                                        );
                                    });

                                ui.add_space(16.0);

                                // Card 3: Prayer for the creator + Discord community invite.
                                egui::Frame::NONE
                                    .fill(t.card())
                                    .stroke(Stroke::new(1.0_f32, t.border()))
                                    .corner_radius(shape_style.corner(14))
                                    .inner_margin(Margin::same(20))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        let dua_ar = shape_wrapped(
                                            "ادعوا لصاحب المتصفح بالتوفيق والنجاح والبركة في حياته، وأن يجعل الله هذا العمل في ميزان حسناته.",
                                            wrap_chars,
                                        );
                                        for line in dua_ar.lines() {
                                            ar_label(ui, line, 13.5, t.ink(), false);
                                        }
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(
                                                "Please keep the creator of this browser in your prayers for guidance, success, and blessings in his life.",
                                            )
                                            .size(12.5)
                                            .color(t.secondary()),
                                        );
                                        ui.add_space(12.0);
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                RichText::new(format!("{}  ·  Join us:", shape("انضموا إلينا")))
                                                    .strong()
                                                    .size(13.0)
                                                    .color(t.ink()),
                                            );
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        RichText::new(format!(
                                                            "Discord — {}",
                                                            shape("انضم إلى السيرفر")
                                                        ))
                                                        .size(12.5)
                                                        .color(t.ink()),
                                                    )
                                                    .fill(t.raised())
                                                    .stroke(Stroke::new(1.0_f32, t.strong_border()))
                                                    .corner_radius(shape_style.corner(8)),
                                                )
                                                .clicked()
                                            {
                                                open_discord = true;
                                            }
                                            ui.label(
                                                RichText::new(DISCORD_INVITE_URL)
                                                    .monospace()
                                                    .size(12.0)
                                                    .color(t.accent()),
                                            );
                                        });
                                    });

                                ui.add_space(24.0);

                                // Primary confirmation button: فهمت / I Understand.
                                ui.vertical_centered(|ui| {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(format!("{}  ·  I Understand", shape("فهمت")))
                                                    .size(15.0)
                                                    .strong()
                                                    .color(t.accent_ink()),
                                            )
                                            .fill(t.accent())
                                            .stroke(Stroke::NONE)
                                            .corner_radius(shape_style.corner(10))
                                            .min_size(egui::vec2(240.0, 44.0)),
                                        )
                                        .clicked()
                                    {
                                        accepted = true;
                                    }
                                });

                                ui.add_space(32.0);
                            });
                        });
                    });
            });

        if open_discord {
            self.show_onboarding = false;
            let _ = self.store.set_setting("onboarding_accepted_v3", "1");
            self.open_tab(DISCORD_INVITE_URL.to_string(), true);
        } else if accepted {
            self.show_onboarding = false;
            let _ = self.store.set_setting("onboarding_accepted_v3", "1");
            self.focus_omnibox = true;
        }
    }

    /// Quiet, non-intrusive top strip shown only when Bold is not yet the
    /// system default browser and the user has not clicked "Don't ask again".
    fn render_default_browser_banner(&mut self, ui: &mut egui::Ui) {
        if !self.show_default_browser_prompt {
            return;
        }
        let t = self.prefs.theme;
        let shape = self.prefs.shape;
        let ar = self.prefs.language.rtl();
        let mut action = 0u8; // 1 = set default, 2 = not now, 3 = never ask
        egui::Panel::top("bold_default_browser_banner")
            .frame(
                egui::Frame::NONE
                    .fill(t.card())
                    .stroke(Stroke::new(1.0_f32, t.border()))
                    .inner_margin(Margin::symmetric(14, 8)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(icons::text(icons::GLOBE, 15.0, t.accent()));
                    ui.label(
                        RichText::new(if ar {
                            crate::arabic::shape("هل ترغب بجعل Bold متصفحك الرئيسي الافتراضي؟")
                        } else {
                            "Would you like to make Bold your default browser?".to_string()
                        })
                        .size(12.5)
                        .color(t.ink()),
                    );
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if ar {
                                        crate::arabic::shape("لا تسألني مجدداً")
                                    } else {
                                        "Don't ask again".to_string()
                                    })
                                    .size(11.5)
                                    .color(t.muted()),
                                )
                                .frame(false),
                            )
                            .clicked()
                        {
                            action = 3;
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if ar {
                                        crate::arabic::shape("لاحقاً")
                                    } else {
                                        "Not now".to_string()
                                    })
                                    .size(11.5)
                                    .color(t.secondary()),
                                )
                                .corner_radius(shape.corner(8)),
                            )
                            .clicked()
                        {
                            action = 2;
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if ar {
                                        crate::arabic::shape("تعيين كمتصفح رئيسي")
                                    } else {
                                        "Set as default".to_string()
                                    })
                                    .size(12.0)
                                    .strong()
                                    .color(t.accent_ink()),
                                )
                                .fill(t.accent())
                                .stroke(Stroke::NONE)
                                .corner_radius(shape.corner(8)),
                            )
                            .clicked()
                        {
                            action = 1;
                        }
                    });
                });
            });

        match action {
            1 => {
                self.show_default_browser_prompt = false;
                let ok = crate::default_browser::set_as_default_browser();
                self.status_banner = if ok {
                    if ar {
                        "تم فتح إعدادات ويندوز — اضغط (تعيين كافتراضي) لتعيين Bold".to_string()
                    } else {
                        "Opened Windows Default Apps — click 'Set default' for Bold".to_string()
                    }
                } else if ar {
                    "تعذر فتح إعدادات التطبيقات الافتراضية".to_string()
                } else {
                    "Could not open Windows Default Apps".to_string()
                };
            }
            2 => {
                self.show_default_browser_prompt = false;
            }
            3 => {
                self.show_default_browser_prompt = false;
                let _ = self.store.set_setting("default_browser_dismissed_v1", "1");
            }
            _ => {}
        }
    }

    /// High-visibility red warning banner shown when Bold's anti-phishing
    /// guard blocks a deceptive/phishing page before it can load.
    fn render_phishing_alert_banner(&mut self, ui: &mut egui::Ui) {
        let Some((tab_id, url, reason)) = self.phishing_alert.clone() else {
            return;
        };
        let t = self.prefs.theme;
        let shape = self.prefs.shape;
        let ar = self.prefs.language.rtl();
        let danger = t.danger_color();
        let mut action = 0u8; // 1 = back to safety, 2 = proceed anyway
        egui::Panel::top("bold_phishing_alert_banner")
            .frame(
                egui::Frame::NONE
                    .fill(t.card())
                    .stroke(Stroke::new(2.0_f32, danger))
                    .inner_margin(Margin::symmetric(16, 12)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(icons::text(icons::SHIELD_ALERT, 18.0, danger));
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(if ar {
                                "تحذير أمني: تم حجب صفحة تصيّد احتيالي (Phishing)!"
                            } else {
                                "Security Warning: Deceptive / Phishing site blocked!"
                            })
                            .strong()
                            .size(13.5)
                            .color(danger),
                        );
                        ui.label(
                            RichText::new(format!("{} — {}", url.chars().take(90).collect::<String>(), reason))
                                .size(12.0)
                                .color(t.secondary()),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if ar { "المتابعة على مسؤوليتي" } else { "Proceed anyway" })
                                        .size(12.0)
                                        .color(t.muted()),
                                )
                                .corner_radius(shape.corner(8)),
                            )
                            .clicked()
                        {
                            action = 2;
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if ar { "العودة للأمان" } else { "Back to safety" })
                                        .size(12.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(danger)
                                .stroke(Stroke::NONE)
                                .corner_radius(shape.corner(8)),
                            )
                            .clicked()
                        {
                            action = 1;
                        }
                    });
                });
            });
        match action {
            1 => {
                self.phishing_alert = None;
                self.go_home();
            }
            2 => {
                if let Ok(parsed) = Url::parse(&url) {
                    if let Some(host) = parsed.host_str() {
                        self.phishing.allow_host_for_session(host);
                    }
                }
                self.phishing_alert = None;
                if let Some(idx) = self.tab_index(tab_id) {
                    self.navigate_tab(idx, url, true);
                } else {
                    self.navigate_active(url, true);
                }
            }
            _ => {}
        }
    }

    /// High-visibility red security banner shown immediately when a completed
    /// download fails the antivirus scan (Windows Defender / AMSI).
    fn render_virus_alert_banner(&mut self, ui: &mut egui::Ui) {
        let Some((path, file_name, threat, engine)) = self.virus_alert.clone() else {
            return;
        };
        let t = self.prefs.theme;
        let shape = self.prefs.shape;
        let ar = self.prefs.language.rtl();
        let danger = t.danger_color();
        let mut action = 0u8; // 1 = delete file, 2 = dismiss
        egui::Panel::top("bold_virus_alert_banner")
            .frame(
                egui::Frame::NONE
                    .fill(t.card())
                    .stroke(Stroke::new(2.0_f32, danger))
                    .inner_margin(Margin::symmetric(16, 12)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(icons::text(icons::SHIELD_ALERT, 18.0, danger));
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(if ar {
                                format!("تحذير أمني: تم اكتشاف فيروس في الملف ({file_name})!")
                            } else {
                                format!("Security Warning: Virus detected in {file_name}!")
                            })
                            .strong()
                            .size(13.5)
                            .color(danger),
                        );
                        ui.label(
                            RichText::new(if ar {
                                format!("التهديد: {threat} · محرك الفحص: {engine}")
                            } else {
                                format!("Threat: {threat} · Scanner: {engine}")
                            })
                            .size(12.0)
                            .color(t.secondary()),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if ar { "تجاهل" } else { "Dismiss" })
                                        .size(12.0)
                                        .color(t.secondary()),
                                )
                                .corner_radius(shape.corner(8)),
                            )
                            .clicked()
                        {
                            action = 2;
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if ar { "حذف الملف فوراً" } else { "Delete file now" })
                                        .size(12.5)
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(danger)
                                .stroke(Stroke::NONE)
                                .corner_radius(shape.corner(8)),
                            )
                            .clicked()
                        {
                            action = 1;
                        }
                    });
                });
            });
        match action {
            1 => {
                match std::fs::remove_file(&path) {
                    Ok(()) => {
                        self.status_banner = if ar {
                            format!("تم حذف الملف المصاب ({file_name}) بنجاح")
                        } else {
                            format!("Deleted infected file ({file_name})")
                        };
                    }
                    Err(e) => {
                        self.status_banner = if ar {
                            format!("تعذر حذف الملف ({file_name}): {e}")
                        } else {
                            format!("Could not delete {file_name}: {e}")
                        };
                    }
                }
                self.virus_alert = None;
            }
            2 => {
                self.virus_alert = None;
            }
            _ => {}
        }
    }

    /// Prompt asking the user whether to save submitted login credentials
    /// (Save / Not now / Never for this site), or whether to autofill saved
    /// credentials on a recognized login page (Yes / No).
    fn render_credential_banner(&mut self, ui: &mut egui::Ui) {
        let t = self.prefs.theme;
        let shape = self.prefs.shape;
        let ar = self.prefs.language.rtl();

        if let Some(cred) = self.pending_save_cred.clone() {
            let mut action = 0u8; // 1 = save, 2 = not now, 3 = never
            egui::Panel::top("bold_save_cred_banner")
                .frame(
                    egui::Frame::NONE
                        .fill(t.card())
                        .stroke(Stroke::new(1.0_f32, t.accent()))
                        .inner_margin(Margin::symmetric(14, 10)),
                )
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(icons::text(icons::KEY_ROUND, 16.0, t.accent()));
                        ui.label(
                            RichText::new(if ar {
                                format!("هل تريد حفظ بيانات الدخول لموقع {}؟ ({})", cred.host, cred.username)
                            } else {
                                format!("Save login for {}? ({})", cred.host, cred.username)
                            })
                            .strong()
                            .size(13.0)
                            .color(t.ink()),
                        );
                        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(if ar { "أبداً لهذا الموقع" } else { "Never" })
                                            .size(12.0)
                                            .color(t.muted()),
                                    )
                                    .corner_radius(shape.corner(8)),
                                )
                                .clicked()
                            {
                                action = 3;
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(if ar { "لا" } else { "Not now" })
                                            .size(12.0)
                                            .color(t.secondary()),
                                    )
                                    .corner_radius(shape.corner(8)),
                                )
                                .clicked()
                            {
                                action = 2;
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(if ar { "حفظ" } else { "Save" })
                                            .size(12.0)
                                            .strong()
                                            .color(t.accent_ink()),
                                    )
                                    .fill(t.accent())
                                    .stroke(Stroke::NONE)
                                    .corner_radius(shape.corner(8)),
                                )
                                .clicked()
                            {
                                action = 1;
                            }
                        });
                    });
                });
            match action {
                1 => {
                    self.password_vault
                        .upsert(&cred.host, &cred.username, &cred.password, &self.store);
                    self.pending_save_cred = None;
                    self.status_banner = if ar {
                        format!("تم حفظ بيانات الدخول لموقع {}", cred.host)
                    } else {
                        format!("Saved login for {}", cred.host)
                    };
                }
                2 => {
                    self.pending_save_cred = None;
                }
                3 => {
                    self.password_vault.add_never(&cred.host, &self.store);
                    self.pending_save_cred = None;
                    self.status_banner = if ar {
                        format!("لن يُطلب حفظ كلمة المرور لموقع {} مجدداً", cred.host)
                    } else {
                        format!("Bold will never save passwords for {}", cred.host)
                    };
                }
                _ => {}
            }
            return;
        }

        if let Some((tab_id, cred)) = self.pending_fill_cred.clone() {
            if self.tab_index(tab_id) != Some(self.active_tab) {
                self.pending_fill_cred = None;
                return;
            }
            let mut action = 0u8; // 1 = fill, 2 = decline
            egui::Panel::top("bold_fill_cred_banner")
                .frame(
                    egui::Frame::NONE
                        .fill(t.card())
                        .stroke(Stroke::new(1.0_f32, t.strong_border()))
                        .inner_margin(Margin::symmetric(14, 10)),
                )
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(icons::text(icons::KEY_ROUND, 16.0, t.accent()));
                        ui.label(
                            RichText::new(if ar {
                                format!("تبي تسجّل دخولك بالبيانات المحفوظة لموقع {}؟ ({})", cred.host, cred.username)
                            } else {
                                format!("Sign in with your saved login for {}? ({})", cred.host, cred.username)
                            })
                            .strong()
                            .size(13.0)
                            .color(t.ink()),
                        );
                        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(if ar { "لا" } else { "No" })
                                            .size(12.0)
                                            .color(t.secondary()),
                                    )
                                    .corner_radius(shape.corner(8)),
                                )
                                .clicked()
                            {
                                action = 2;
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(if ar { "نعم، تعبئة البيانات" } else { "Yes, fill login" })
                                            .size(12.0)
                                            .strong()
                                            .color(t.accent_ink()),
                                    )
                                    .fill(t.accent())
                                    .stroke(Stroke::NONE)
                                    .corner_radius(shape.corner(8)),
                                )
                                .clicked()
                            {
                                action = 1;
                            }
                        });
                    });
                });
            match action {
                1 => {
                    // Re-verify active tab's host still matches the saved credential's host before filling.
                    let current_host = self
                        .tabs
                        .get(self.active_tab)
                        .map(|tab| crate::passwords::normalize_host(&tab.host()))
                        .unwrap_or_default();
                    if current_host == cred.host {
                        if let Some(engine) = &self.engine {
                            engine.fill_credentials(tab_id, &cred.username, &cred.password);
                        }
                    }
                    self.dismissed_fill_hosts.insert(cred.host);
                    self.pending_fill_cred = None;
                }
                2 => {
                    self.dismissed_fill_hosts.insert(cred.host);
                    self.pending_fill_cred = None;
                }
                _ => {}
            }
        }
    }

    fn render_omnibox_suggestions(&mut self, ui: &mut egui::Ui) {
        if (!self.omnibox_focused && !self.omni_suggest_open) || self.omnibox.trim().is_empty() {
            return;
        }
        let theme = self.prefs.theme;
        let shape = self.prefs.shape;
        let q = self.omnibox.trim().to_string();
        let items = self.build_omnibox_suggestions(&q);
        if items.is_empty() {
            return;
        }
        let selected = self.suggest_selected;
        let mut picked: Option<String> = None;
        let suggest_panel = match self.prefs.toolbar_position {
            ToolbarPosition::Bottom => egui::Panel::bottom("bold_omni_suggest"),
            ToolbarPosition::Top => egui::Panel::top("bold_omni_suggest"),
        };
        let panel_resp = suggest_panel
            .frame(
                egui::Frame::NONE
                    .fill(theme.card())
                    .stroke(Stroke::new(1.0_f32, theme.border()))
                    .inner_margin(Margin::symmetric(14, 8)),
            )
            .show(ui, |ui| {
                let full = ui.available_width();
                let col_w = full.min(860.0);
                let pad = ((full - col_w) * 0.5).max(0.0);
                ui.horizontal(|ui| {
                    ui.add_space(pad);
                    egui::ScrollArea::vertical()
                        .id_salt("bold_omni_suggest_scroll")
                        .max_height(380.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.vertical(|ui| {
                                ui.set_width(col_w);
                                for (i, (kind, title, subtitle, _fill, target_url)) in items.iter().enumerate() {
                                    let (rect, resp) = ui.allocate_exact_size(egui::vec2(col_w, 34.0), Sense::click());
                                    let is_selected = selected == Some(i);
                                    let hov = ui.ctx().animate_bool_with_time(
                                        resp.id.with(("omni_row_hover", i)),
                                        resp.hovered(),
                                        0.12,
                                    );
                                    let fill_t = if is_selected { 1.0 } else { hov };
                                    if fill_t > 0.01 {
                                        ui.painter().rect_filled(
                                            rect,
                                            shape.corner(8),
                                            mix(Color32::TRANSPARENT, theme.hover(), fill_t),
                                        );
                                    }
                                    if is_selected {
                                        let bar = Rect::from_min_size(
                                            egui::pos2(rect.left() + 2.0, rect.top() + 7.0),
                                            egui::vec2(3.0, rect.height() - 14.0),
                                        );
                                        ui.painter().rect_filled(bar, shape.corner(2), theme.accent());
                                    }
                                    let painter = ui.painter();
                                    let (glyph, glyph_color) = match kind {
                                        0 => (
                                            if target_url.contains("?q=") || target_url.contains("?query=") || target_url.contains("/search") {
                                                icons::SEARCH
                                            } else {
                                                icons::GLOBE
                                            },
                                            theme.accent(),
                                        ),
                                        1 => (icons::BOOKMARK, theme.accent()),
                                        2 => (icons::HISTORY, if is_selected { theme.accent() } else { theme.muted() }),
                                        _ => (icons::SEARCH, if is_selected { theme.accent() } else { theme.muted() }),
                                    };
                                    painter.text(
                                        egui::pos2(rect.left() + 18.0, rect.center().y),
                                        Align2::CENTER_CENTER,
                                        glyph,
                                        icons::font(14.0),
                                        glyph_color,
                                    );
                                    let title_txt: String = title.chars().take(52).collect();
                                    painter.text(
                                        egui::pos2(rect.left() + 34.0, rect.center().y),
                                        Align2::LEFT_CENTER,
                                        title_txt,
                                        egui::FontId::proportional(13.0),
                                        theme.ink(),
                                    );
                                    let sub_txt: String = subtitle.chars().take(36).collect();
                                    painter.text(
                                        egui::pos2(rect.right() - 10.0, rect.center().y),
                                        Align2::RIGHT_CENTER,
                                        sub_txt,
                                        egui::FontId::proportional(11.5),
                                        theme.muted(),
                                    );
                                    if resp.clicked() {
                                        picked = Some(target_url.clone());
                                    }
                                }
                            });
                        });
                });
            })
            .response;
        let panel_hovered = panel_resp.hovered();
        if let Some(url) = picked {
            self.omnibox_focused = false;
            self.omni_suggest_open = false;
            self.suggestions.clear();
            self.suggest_seq = self.suggest_seq.wrapping_add(1).max(1);
            self.suggest_selected = None;
            self.navigate_active(url, true);
        } else if !self.omnibox_focused && !panel_hovered && ui.input(|i| i.pointer.any_released()) {
            self.omni_suggest_open = false;
            self.suggest_selected = None;
        }
    }

    fn render_shields_panel(&mut self, ui: &mut egui::Ui) {
        let raw_t = ui.ctx().animate_bool_with_time(
            egui::Id::unique("bold_shields_slide"),
            self.shields_open,
            0.22,
        );
        if raw_t <= 0.01 {
            return;
        }
        let slide_t = 1.0 - (1.0 - raw_t).powi(3);
        let theme = self.prefs.theme;
        let shape = self.prefs.shape;
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let host = tab.host();
        let display_host = if host.is_empty() {
            match &tab.url {
                u if u == NEW_TAB_URL => "New Tab".to_string(),
                u if u.starts_with("bold://") => default_title_for(u),
                u => u.clone(),
            }
        } else {
            host.clone()
        };
        let blocked_here = tab.blocked_on_page;
        let snap = self.shield.snapshot();
        let mut close = false;
        let mut pick_internal: Option<&'static str> = None;

        egui::Panel::right("bold_shields_panel")
            .exact_size((328.0 * slide_t).max(12.0))
            .frame(
                egui::Frame::NONE
                    .fill(theme.bg())
                    .stroke(Stroke::new(1.0_f32, theme.border()))
                    .inner_margin(Margin::same(16)),
            )
            .show(ui, |ui| {
                ui.set_opacity(slide_t.clamp(0.0, 1.0));
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), Sense::hover());
                    paint_wolf(ui.painter(), r, true);
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Bold Shield").strong().size(15.0).color(theme.ink()));
                        ui.label(
                            RichText::new(if host.is_empty() { "Browser protection" } else { "Site protection" })
                                .size(11.0)
                                .color(theme.muted()),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        if Self::icon_button(
                            ui,
                            icons::X,
                            13.0,
                            theme.secondary(),
                            theme,
                            shape,
                            "Close panel",
                            true,
                            false,
                        ) {
                            close = true;
                        }
                    });
                });
                ui.add_space(12.0);
                ui.label(
                    RichText::new(display_host.chars().take(34).collect::<String>())
                        .strong()
                        .size(17.0)
                        .color(theme.ink()),
                );
                ui.add_space(10.0);

                // Blocked-on-page card.
                egui::Frame::NONE
                    .fill(theme.card())
                    .stroke(Stroke::new(1.0_f32, theme.border()))
                    .corner_radius(shape.corner(14))
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(blocked_here.to_string())
                                    .size(30.0)
                                    .strong()
                                    .color(theme.accent()),
                            );
                            ui.vertical(|ui| {
                                ui.label(RichText::new("Blocked on this page").size(12.0).color(theme.ink()));
                                ui.label(
                                    RichText::new(format!("{} blocked in total", snap.blocked))
                                        .size(11.0)
                                        .color(theme.muted()),
                                );
                            });
                        });
                    });
                ui.add_space(12.0);

                if !host.is_empty() {
                    let mut site_on = self.shield.site_enabled(&host);
                    if ui.checkbox(&mut site_on, "Shields up for this site").changed() {
                        self.shield.set_site_enabled(&host, site_on);
                    }
                }

                ui.add_space(8.0);
                ui.label(RichText::new("Protection").strong().size(12.0).color(theme.ink()));
                ui.add_space(4.0);
                let mut cfg = self.shield.config();
                let mut changed = false;
                changed |= ui.checkbox(&mut cfg.block_ads, "Block trackers & ads").changed();
                changed |= ui.checkbox(&mut cfg.strip_tracking_params, "Strip tracking parameters").changed();
                changed |= ui.checkbox(&mut cfg.block_third_party_cookies, "Block third-party cookies").changed();
                changed |= ui.checkbox(&mut cfg.fingerprint_hardening, "Fingerprint protection").changed();
                changed |= ui.checkbox(&mut cfg.block_webrtc, "Block WebRTC IP leaks").changed();
                changed |= ui.checkbox(&mut cfg.cname_blocking, "CNAME tracker blocking").changed();
                if changed {
                    self.shield.set_config(cfg);
                    if let Some(engine) = &mut self.engine {
                        engine.refresh_hardening();
                    }
                }
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "{} filter rules active\n{} cookies blocked",
                        snap.rule_lines, snap.cookies_blocked
                    ))
                    .size(11.5)
                    .color(theme.secondary()),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new(RichText::new("Settings").size(12.0)).frame(false))
                        .clicked()
                    {
                        pick_internal = Some(SETTINGS_URL);
                    }
                    if ui
                        .add(egui::Button::new(RichText::new("Update lists").size(12.0)).frame(false))
                        .clicked()
                    {
                        self.status_banner = "Updating filter lists...".to_string();
                        self.worker.update_filter_lists_async(
                            Arc::clone(&self.shield),
                            Arc::clone(&self.store),
                        );
                    }
                });
            });

        if close {
            self.shields_open = false;
        }
        if let Some(url) = pick_internal {
            self.navigate_active(url.to_string(), true);
        }
    }

    fn render_tab_search_panel(&mut self, ui: &mut egui::Ui) {
        let raw_t = ui.ctx().animate_bool_with_time(
            egui::Id::unique("bold_tab_search_slide"),
            self.tab_search_open,
            0.22,
        );
        if raw_t <= 0.01 {
            return;
        }
        let slide_t = 1.0 - (1.0 - raw_t).powi(3);
        let theme = self.prefs.theme;
        let shape = self.prefs.shape;
        let mut pick: Option<usize> = None;
        let mut close = false;
        let q = self.tab_search_query.trim().to_lowercase();
        let active = self.active_tab;
        let rows: Vec<(usize, u64, String, String, bool)> = self
            .tabs
            .iter()
            .enumerate()
            .filter(|(_, t)| {
                q.is_empty()
                    || t.title.to_lowercase().contains(&q)
                    || t.url.to_lowercase().contains(&q)
            })
            .map(|(i, t)| (i, t.id, t.title.clone(), t.url.clone(), t.pinned))
            .collect();

        egui::Panel::left("bold_tab_search_panel")
            .exact_size((312.0 * slide_t).max(12.0))
            .frame(
                egui::Frame::NONE
                    .fill(theme.bg())
                    .stroke(Stroke::new(1.0_f32, theme.border()))
                    .inner_margin(Margin::same(14)),
            )
            .show(ui, |ui| {
                ui.set_opacity(slide_t.clamp(0.0, 1.0));
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Switch tabs").strong().size(15.0).color(theme.ink()));
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        if Self::icon_button(
                            ui,
                            icons::X,
                            13.0,
                            theme.secondary(),
                            theme,
                            shape,
                            "Close (Esc)",
                            true,
                            false,
                        ) {
                            close = true;
                        }
                    });
                });
                ui.add_space(8.0);
                let edit = egui::Frame::NONE
                    .fill(theme.card())
                    .stroke(Stroke::new(
                        1.0_f32,
                        if self.focus_tab_search { theme.accent() } else { theme.border() },
                    ))
                    .corner_radius(shape.corner(12))
                    .inner_margin(Margin::symmetric(10, 5))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(icons::text(icons::SEARCH, 13.5, theme.muted()));
                            let ts_ar = crate::arabic::contains_arabic(&self.tab_search_query);
                            let ts_font = crate::arabic::input_font(&self.tab_search_query, 13.0);
                            ui.add(
                                egui::TextEdit::singleline(&mut self.tab_search_query)
                                    .frame(egui::Frame::new())
                                    .desired_width(ui.available_width() - 4.0)
                                    .margin(Margin::symmetric(2, 4))
                                    .font(ts_font)
                                    .horizontal_align(if ts_ar {
                                        egui::Align::Max
                                    } else {
                                        egui::Align::Min
                                    })
                                    .hint_text(
                                        RichText::new("Type a tab title or URL")
                                            .size(12.5)
                                            .color(theme.muted()),
                                    ),
                            )
                        })
                        .inner
                    })
                    .inner;
                if self.focus_tab_search {
                    edit.request_focus();
                    self.focus_tab_search = false;
                }
                ui.add_space(10.0);
                egui::ScrollArea::vertical()
                    .id_salt("bold_tab_search_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if rows.is_empty() {
                            ui.add_space(10.0);
                            ui.label(RichText::new("No tabs match that search.").size(12.0).color(theme.muted()));
                        }
                        for (i, id, title, url, pinned) in rows {
                            let (rect, resp) = ui.allocate_exact_size(
                                egui::vec2(ui.available_width(), 46.0),
                                Sense::click(),
                            );
                            let selected = i == active;
                            let hovered = resp.hovered();
                            let painter = ui.painter();
                            if selected || hovered {
                                painter.rect_filled(
                                    rect,
                                    shape.corner(10),
                                    if selected { theme.accent_soft() } else { theme.ink_soft() },
                                );
                            }
                            let glyph = if pinned {
                                icons::PIN
                            } else if url.starts_with("bold://") {
                                icons::HOUSE
                            } else {
                                icons::GLOBE
                            };
                            painter.text(
                                egui::pos2(rect.left() + 18.0, rect.center().y),
                                Align2::CENTER_CENTER,
                                glyph,
                                icons::font(14.0),
                                if selected { theme.accent() } else { theme.muted() },
                            );
                            let title_txt: String = title.chars().take(30).collect();
                            painter.text(
                                egui::pos2(rect.left() + 34.0, rect.center().y - 8.0),
                                Align2::LEFT_CENTER,
                                if title_txt.trim().is_empty() { url.clone() } else { title_txt },
                                egui::FontId::proportional(12.5),
                                theme.ink(),
                            );
                            let url_txt: String = url.chars().take(42).collect();
                            painter.text(
                                egui::pos2(rect.left() + 34.0, rect.center().y + 9.0),
                                Align2::LEFT_CENTER,
                                url_txt,
                                egui::FontId::proportional(10.5),
                                theme.muted(),
                            );
                            let _ = id;
                            if resp.clicked() {
                                pick = Some(i);
                            }
                        }
                    });
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Ctrl+Tab / Ctrl+Shift+Tab cycles tabs · Esc closes")
                        .size(10.5)
                        .color(theme.muted()),
                );
            });

        if let Some(i) = pick {
            self.select_tab(i);
            self.tab_search_open = false;
        }
        if close {
            self.tab_search_open = false;
        }
    }

    /// Sleek, theme-matched bottom download tray replacing WebView2's default
    /// Edge popup: shows live progress, virus-scan status, and one-click
    /// "Show in folder" / "Open" actions without leaving the current page.
    fn render_downloads_tray(&mut self, ui: &mut egui::Ui) {
        let raw_t = ui.ctx().animate_bool_with_time(
            egui::Id::unique("bold_downloads_tray_slide"),
            !self.tray_downloads.is_empty(),
            0.22,
        );
        if raw_t <= 0.01 || self.tray_downloads.is_empty() {
            return;
        }
        let slide_t = 1.0 - (1.0 - raw_t).powi(3);
        let t = self.prefs.theme;
        let shape = self.prefs.shape;
        let ar = self.prefs.language.rtl();
        let mut remove_id: Option<u64> = None;
        let mut clear_all = false;
        let mut open_downloads_page = false;

        egui::Panel::bottom("bold_downloads_tray")
            .exact_size((68.0 * slide_t).max(16.0))
            .frame(
                egui::Frame::NONE
                    .fill(t.card())
                    .stroke(Stroke::new(1.0_f32, t.strong_border()))
                    .inner_margin(Margin::symmetric(12, 8)),
            )
            .show(ui, |ui| {
                ui.set_opacity(slide_t.clamp(0.0, 1.0));
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    for item in self.tray_downloads.iter().rev().take(4) {
                        egui::Frame::NONE
                            .fill(t.bg())
                            .stroke(Stroke::new(1.0_f32, t.border()))
                            .corner_radius(shape.corner(10))
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.set_width(248.0);
                                ui.horizontal(|ui| {
                                    let (glyph, gcol) = if item.failed {
                                        (icons::CIRCLE_X, t.danger_color())
                                    } else if let Some(Err(_)) = &item.scan_status {
                                        (icons::SHIELD_ALERT, t.danger_color())
                                    } else if let Some(Ok(_)) = &item.scan_status {
                                        (icons::CIRCLE_CHECK, t.ok_color())
                                    } else {
                                        (icons::FILE_DOWN, t.accent())
                                    };
                                    ui.label(icons::text(glyph, 16.0, gcol));
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        let short_name: String = item.file_name.chars().take(24).collect();
                                        ui.label(
                                            RichText::new(short_name)
                                                .strong()
                                                .size(12.0)
                                                .color(t.ink()),
                                        );
                                        if item.failed {
                                            ui.label(
                                                RichText::new(if ar {
                                                    crate::arabic::shape("فشل التنزيل")
                                                } else {
                                                    "Download failed".to_string()
                                                })
                                                .size(10.5)
                                                .color(t.danger_color()),
                                            );
                                        } else if !item.done {
                                            let frac = if item.total > 0 {
                                                (item.received as f32 / item.total as f32).clamp(0.0, 1.0)
                                            } else {
                                                0.0
                                            };
                                            let (bar_rect, _) = ui.allocate_exact_size(
                                                egui::vec2(140.0, 4.0),
                                                Sense::hover(),
                                            );
                                            ui.painter().rect_filled(
                                                bar_rect,
                                                CornerRadius::same(2),
                                                t.raised(),
                                            );
                                            if frac > 0.01 {
                                                let fill = Rect::from_min_size(
                                                    bar_rect.min,
                                                    egui::vec2(bar_rect.width() * frac, bar_rect.height()),
                                                );
                                                ui.painter().rect_filled(
                                                    fill,
                                                    CornerRadius::same(2),
                                                    t.accent(),
                                                );
                                            }
                                            let meta = if item.total > 0 {
                                                format!(
                                                    "{} / {}",
                                                    crate::config::format_bytes(item.received),
                                                    crate::config::format_bytes(item.total)
                                                )
                                            } else {
                                                crate::config::format_bytes(item.received)
                                            };
                                            ui.label(
                                                RichText::new(meta)
                                                    .monospace()
                                                    .size(10.0)
                                                    .color(t.muted()),
                                            );
                                        } else {
                                            let status_txt = match &item.scan_status {
                                                Some(Ok(_)) => {
                                                    if ar {
                                                        crate::arabic::shape("آمن · تم الفحص")
                                                    } else {
                                                        "Safe · Verified".to_string()
                                                    }
                                                }
                                                Some(Err(_)) => {
                                                    if ar {
                                                        crate::arabic::shape("تحذير فيروس!")
                                                    } else {
                                                        "Virus detected!".to_string()
                                                    }
                                                }
                                                None => {
                                                    if ar {
                                                        crate::arabic::shape("جارٍ فحص الفيروسات...")
                                                    } else {
                                                        "Scanning...".to_string()
                                                    }
                                                }
                                            };
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new(status_txt)
                                                        .size(10.5)
                                                        .color(match &item.scan_status {
                                                            Some(Ok(_)) => t.ok_color(),
                                                            Some(Err(_)) => t.danger_color(),
                                                            None => t.muted(),
                                                        }),
                                                );
                                                if !item.path.is_empty()
                                                    && !matches!(item.scan_status, Some(Err(_)))
                                                {
                                                    if ui
                                                        .add(
                                                            egui::Button::new(icons::text(
                                                                icons::FOLDER_OPEN,
                                                                12.0,
                                                                t.secondary(),
                                                            ))
                                                            .frame(false),
                                                        )
                                                        .on_hover_text("Show in folder")
                                                        .clicked()
                                                    {
                                                        reveal_in_explorer(&item.path);
                                                    }
                                                }
                                            });
                                        }
                                    });
                                    ui.with_layout(Layout::right_to_left(egui::Align::Min), |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(icons::text(
                                                    icons::X,
                                                    11.5,
                                                    t.muted(),
                                                ))
                                                .frame(false),
                                            )
                                            .clicked()
                                        {
                                            remove_id = Some(item.id);
                                        }
                                    });
                                });
                            });
                    }
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        if Self::icon_button(
                            ui,
                            icons::X,
                            13.0,
                            t.secondary(),
                            t,
                            shape,
                            "Close downloads bar",
                            true,
                            false,
                        ) {
                            clear_all = true;
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(if ar {
                                        crate::arabic::shape("عرض الكل")
                                    } else {
                                        "Show all".to_string()
                                    })
                                    .size(11.5)
                                    .color(t.secondary()),
                                )
                                .fill(t.raised())
                                .stroke(Stroke::new(1.0_f32, t.border()))
                                .corner_radius(shape.corner(8)),
                            )
                            .clicked()
                        {
                            open_downloads_page = true;
                        }
                    });
                });
            });

        if let Some(id) = remove_id {
            if let Some(item) = self.tray_downloads.iter().find(|d| d.id == id).cloned() {
                self.cancelled_tray_downloads.insert(id);
                if !item.done {
                    if let Some(engine) = self.engine.as_mut() {
                        engine.cancel_download(id);
                        if self.download_temp_tabs.remove(&item.tab_id) {
                            engine.finish_detached_download(item.tab_id);
                        }
                    }
                    self.status_banner = if ar {
                        format!("تم إلغاء تنزيل {}", item.file_name)
                    } else {
                        format!("Cancelled download {}", item.file_name)
                    };
                }
            }
            self.tray_downloads.retain(|d| d.id != id);
        }
        if clear_all {
            for item in &self.tray_downloads {
                if !item.done {
                    self.cancelled_tray_downloads.insert(item.id);
                    if let Some(engine) = self.engine.as_mut() {
                        engine.cancel_download(item.id);
                        if self.download_temp_tabs.remove(&item.tab_id) {
                            engine.finish_detached_download(item.tab_id);
                        }
                    }
                }
            }
            self.tray_downloads.clear();
        }
        if open_downloads_page {
            self.open_tab(DOWNLOADS_URL.to_string(), true);
        }
    }

    fn render_status_bar(&mut self, ui: &mut egui::Ui) {
        let theme = self.prefs.theme;
        let snap = self.shield.snapshot();
        let left = if !self.status_banner.is_empty() {
            self.status_banner.clone()
        } else {
            format!(
                "Shield: {} blocked  ·  {} rules active",
                snap.blocked, snap.rule_lines
            )
        };
        let right = match (&self.engine, &self.engine_version) {
            (Some(_), Some(v)) => format!("WebView2 {v}"),
            (Some(_), None) => "WebView2 engine".to_string(),
            _ => "Built-in fallback engine".to_string(),
        };
        egui::Panel::bottom("bold_status_bar")
            .exact_size(24.0)
            .frame(
                egui::Frame::NONE
                    .fill(theme.bg())
                    .stroke(Stroke::new(1.0_f32, theme.border()))
                    .inner_margin(Margin::symmetric(12, 3)),
            )
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    let left_shaped = crate::arabic::shape(&left.chars().take(120).collect::<String>());
                    ui.label(
                        RichText::new(left_shaped)
                            .size(11.0)
                            .color(theme.secondary()),
                    );
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(right).size(11.0).color(theme.muted()));
                    });
                });
            });
    }

    /// Aligns WebView2 controller bounds with the central page area and shows
    /// only the active web tab's controller.
    fn sync_web_views(&mut self) {
        let Some(engine) = self.engine.as_mut() else {
            return;
        };
        let ppp = self.page_ppp.max(0.5);
        let r = self.page_rect;
        let bounds = PlatformRect {
            left: (r.min.x * ppp).round() as i32,
            top: (r.min.y * ppp).round() as i32,
            right: (r.max.x * ppp).round() as i32,
            bottom: (r.max.y * ppp).round() as i32,
        };
        let active = if self.show_onboarding {
            None
        } else {
            self.tabs
                .get(self.active_tab)
                .filter(|t| matches!(t.content, PageContent::WebExternal))
                .map(|t| t.id)
        };
        engine.sync(active, bounds, self.prefs.theme.is_dark());
        if let Some(id) = active {
            // Do not pull OS keyboard focus into the page while an egui text
            // field (omnibox or tab search) is active, otherwise typing would
            // go to the website instead of the field.
            if !self.omnibox_focused
                && !self.omni_suggest_open
                && !self.tab_search_open
                && !self.suppress_web_focus
                && self.focused_web_tab != Some(id)
            {
                engine.focus(id);
                self.focused_web_tab = Some(id);
            }
        } else if self.focused_web_tab.is_some() {
            // Page area shows native content; keep egui focused for typing.
            self.focused_web_tab = None;
        }
    }
}

impl eframe::App for BrowserApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Keep the UI language direction (Arabic RTL) in sync with Settings.
        if crate::pages::rtl_active() != self.prefs.language.rtl() {
            crate::pages::set_rtl(self.prefs.language.rtl());
            self.persist_preferences();
            ctx.request_repaint();
        }

        // Keep the Liquid Glass switch in sync with the checkbox in Settings.
        if crate::theme::glass_enabled() != self.prefs.liquid_glass {
            crate::theme::set_glass(self.prefs.liquid_glass);
            crate::theme::apply_theme(&ctx, self.prefs.theme, self.prefs.shape);
            self.persist_preferences();
            ctx.request_repaint();
        }
        // Paint the ambient Liquid Glass backdrop only when an internal page is
        // visible (live web pages cover the viewport with WebView2 anyway).
        let is_web_page = self
            .tabs
            .get(self.active_tab)
            .map(|t| matches!(t.content, PageContent::WebExternal))
            .unwrap_or(false);
        if self.prefs.liquid_glass && crate::theme::glass_enabled() && !is_web_page {
            crate::theme::paint_glass_backdrop(ui, self.prefs.theme);
        }

        if self.pending_close {
            self.pending_close = false;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }

        self.handle_worker_events(&ctx);
        self.handle_web_events(&ctx);
        self.handle_shortcuts(&ctx);

        // Any mouse press on the egui chrome (toolbar, omnibox, tab strip,
        // panels) must claim OS keyboard focus back from the WebView2 child
        // window; otherwise clicking the omnibox over a website would leave
        // the caret in the page and typed text would never reach the field.
        self.suppress_web_focus = ctx.input(|i| i.pointer.any_down() || i.pointer.any_released());
        if ctx.input(|i| i.pointer.any_pressed()) {
            if let Some(engine) = &self.engine {
                engine.release_focus();
            }
            self.focused_web_tab = None;
        }

        // Leave HTML5 fullscreen when the tab that entered it is no longer the
        // active web page (tab switch, navigation to an internal page, close).
        if self.web_fullscreen {
            let active_id = self.tabs.get(self.active_tab).map(|t| t.id);
            let still_web = self
                .tabs
                .get(self.active_tab)
                .map(|t| matches!(t.content, PageContent::WebExternal))
                .unwrap_or(false);
            if !still_web || (self.fullscreen_tab.is_some() && self.fullscreen_tab != active_id) {
                if let Some(id) = self.fullscreen_tab {
                    if let Some(engine) = &self.engine {
                        engine.exit_fullscreen(id);
                    }
                }
                self.web_fullscreen = false;
                self.fullscreen_tab = None;
                ctx.send_viewport_cmd(ViewportCommand::Fullscreen(false));
            }
        }

        // Favicons: scan shortcuts, open tabs and bookmarks every couple of seconds.
        if self
            .last_favicon_scan
            .map(|t| t.elapsed() > Duration::from_secs(2))
            .unwrap_or(true)
        {
            self.request_missing_favicons();
            self.last_favicon_scan = Some(Instant::now());
        }

        // Automatic update checks on startup and every six hours.
        if self.prefs.auto_update
            && !self.prefs.update_repo.trim().is_empty()
            && !self.update_checking
            && !self.update_downloading
            && !self.update_install_ready
            && self.update_latest.is_empty()
            && self
                .last_update_check
                .map(|t| t.elapsed() > Duration::from_secs(6 * 3600))
                .unwrap_or(true)
        {
            self.start_update_check(&ctx, false);
        }

        // Esc closes floating panels (HTML5 fullscreen handles Esc itself).
        if !self.web_fullscreen && ctx.input(|i| i.key_pressed(Key::Escape)) {
            if self.tab_search_open {
                self.tab_search_open = false;
            } else if self.shields_open {
                self.shields_open = false;
            }
        }

        // First-run bilingual disclaimer & welcome screen for new users.
        if self.show_onboarding {
            self.render_onboarding_screen(ui);
            self.sync_web_views();
            return;
        }

        // While an HTML5 video/game is fullscreen the browser chrome is hidden
        // and the page surface fills the entire window.
        if !self.web_fullscreen {
            self.render_tab_bar(ui);
            self.render_toolbar(ui);
            self.render_bookmarks_bar(ui);
            self.render_default_browser_banner(ui);
            self.render_phishing_alert_banner(ui);
            self.render_virus_alert_banner(ui);
            self.render_update_banner(ui);
            self.render_credential_banner(ui);
            self.render_omnibox_suggestions(ui);
            self.render_shields_panel(ui);
            self.render_tab_search_panel(ui);
            self.render_downloads_tray(ui);
            self.render_status_bar(ui);

            // Custom DevTools drawer for internal pages and the fallback engine.
            if self.devtools.open {
                let web_external = self
                    .tabs
                    .get(self.active_tab)
                    .map(|t| matches!(t.content, PageContent::WebExternal))
                    .unwrap_or(false);
                if !web_external {
                    if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                        render_devtools(ui, self.prefs.theme, &mut self.devtools, tab, &self.shield);
                    }
                }
            }
        }

        let theme = self.prefs.theme;
        let shape = self.prefs.shape;
        let mut actions: Vec<PageAction> = Vec::new();
        self.refresh_bookmarks_cache();
        let active_is_bookmarks = self
            .tabs
            .get(self.active_tab)
            .map(|t| matches!(t.content, PageContent::Bookmarks))
            .unwrap_or(false);
        let active_is_history = self
            .tabs
            .get(self.active_tab)
            .map(|t| matches!(t.content, PageContent::History))
            .unwrap_or(false);
        let active_is_downloads = self
            .tabs
            .get(self.active_tab)
            .map(|t| matches!(t.content, PageContent::Downloads))
            .unwrap_or(false);
        let active_is_settings = self
            .tabs
            .get(self.active_tab)
            .map(|t| matches!(t.content, PageContent::Settings))
            .unwrap_or(false);

        let folders = if active_is_bookmarks {
            self.store.bookmark_folders().unwrap_or_default()
        } else {
            Vec::new()
        };
        let history = if active_is_history {
            self.store
                .search_history(&self.pages_state.history_query, 150)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let downloads = if active_is_downloads {
            self.store.downloads(100).unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut clicked_link = None;
        let mut page_rect = self.page_rect;
        let mut page_ppp = self.page_ppp;

        // Only mirror Settings scratch state when the Settings page is active.
        if active_is_settings {
            self.pages_state.update_message = self.update_message.clone();
            self.pages_state.update_latest = self.update_latest.clone();
            self.pages_state.update_notes = self.update_notes.clone();
            self.pages_state.checking_update = self.update_checking;
            self.pages_state.update_downloading = self.update_downloading;
            self.pages_state.update_install_ready = self.update_install_ready;
            self.pages_state.saved_credentials = self.password_vault.entries.clone();
            let mut never_list: Vec<String> = self.password_vault.never_hosts.iter().cloned().collect();
            never_list.sort();
            self.pages_state.never_save_hosts = never_list;
        }

        let bookmarks = &self.cached_bookmarks;

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(theme.page()))
            .show(ui, |ui| {
                let avail = ui.available_size();
                self.last_viewport_size = [avail.x, avail.y];
                page_rect = ui.max_rect();
                page_ppp = ui.ctx().pixels_per_point();
                if self.tabs.is_empty() {
                    return;
                }
                let tab = &mut self.tabs[self.active_tab];
                // Gentle fade-in whenever a tab/page becomes visible.
                let fade = ui.ctx().animate_bool_with_time(
                    egui::Id::unique(("bold_page_fade", tab.id)),
                    true,
                    0.22,
                );
                if !matches!(tab.content, PageContent::WebExternal) {
                    ui.set_opacity(fade);
                }
                match &tab.content {
                    PageContent::NewTab => render_new_tab(
                        ui,
                        theme,
                        shape,
                        self.is_private,
                        self.prefs.language,
                        &mut self.pages_state,
                        &mut self.prefs,
                        &self.shield,
                        &bookmarks,
                        &self.favicons,
                        &mut actions,
                    ),
                    PageContent::Bookmarks => render_bookmarks(
                        ui,
                        theme,
                        shape,
                        &mut self.pages_state,
                        &bookmarks,
                        &folders,
                        &mut actions,
                    ),
                    PageContent::History => render_history(
                        ui,
                        theme,
                        shape,
                        self.is_private,
                        &mut self.pages_state,
                        &history,
                        &mut actions,
                    ),
                    PageContent::Downloads => render_downloads(
                        ui,
                        theme,
                        shape,
                        &mut self.pages_state,
                        &downloads,
                        &mut actions,
                    ),
                    PageContent::Settings => render_settings(
                        ui,
                        theme,
                        shape,
                        self.is_private,
                        &mut self.prefs,
                        &mut self.pages_state,
                        &self.shield,
                        &self.store,
                        &self.status_banner,
                        &mut actions,
                    ),
                    PageContent::Loading(url) => {
                        ui.centered_and_justified(|ui| {
                            ui.vertical_centered(|ui| {
                                ui.spinner();
                                ui.add_space(8.0);
                                ui.label(RichText::new(format!("Loading {url}")).color(theme.secondary()));
                            });
                        });
                    }
                    PageContent::WebExternal => {
                        // The WebView2 child window paints the page on top of
                        // this area; keep the background calm behind it.
                    }
                    PageContent::Web(doc) => {
                        clicked_link = render_web_viewport(
                            ui,
                            theme,
                            &doc.display_list,
                            &mut tab.scroll_y,
                        );
                    }
                    PageContent::Error { url, message } => {
                        ui.add_space(64.0);
                        ui.vertical_centered(|ui| {
                            ui.label(icons::text(icons::TRIANGLE_ALERT, 34.0, theme.warn_color()));
                            ui.add_space(8.0);
                            ui.heading(RichText::new("Unable to load page").color(theme.ink()));
                            ui.add_space(6.0);
                            ui.label(RichText::new(url).monospace().color(theme.secondary()));
                            ui.add_space(6.0);
                            ui.label(RichText::new(message).color(theme.ink()));
                            ui.add_space(16.0);
                            if ui.button("Retry").clicked() {
                                actions.push(PageAction::Navigate(url.clone()));
                            }
                        });
                    }
                }
            });

        self.page_rect = page_rect;
        self.page_ppp = page_ppp;

        if let Some(href) = clicked_link {
            let resolved = resolve_omnibox_input(&href, &self.prefs.search_engine, self.prefs.https_only);
            self.navigate_active(resolved, true);
        }

        self.apply_page_actions(&ctx, actions);
        self.sync_web_views();

        if self.tabs.iter().any(|t| t.loading) {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.persist_preferences();
        self.persist_session();
        let _ = self.store.checkpoint();
        if let Some(engine) = self.engine.as_mut() {
            engine.shutdown();
        }
    }
}

/// Minimal layout-compatible `OPENFILENAMEW` so the native file dialog can be
/// called through `comdlg32.dll` without pulling extra import-library builds.
#[cfg(target_os = "windows")]
#[allow(non_snake_case)]
#[repr(C)]
struct OpenFileNameW {
    lStructSize: u32,
    hwndOwner: *mut core::ffi::c_void,
    hInstance: *mut core::ffi::c_void,
    lpstrFilter: *const u16,
    lpstrCustomFilter: *mut u16,
    nMaxCustFilter: u32,
    nFilterIndex: u32,
    lpstrFile: *mut u16,
    nMaxFile: u32,
    lpstrFileTitle: *mut u16,
    nMaxFileTitle: u32,
    lpstrInitialDir: *const u16,
    lpstrTitle: *const u16,
    Flags: u32,
    nFileOffset: u16,
    nFileExtension: u16,
    lpstrDefExt: *const u16,
    lCustData: isize,
    lpfnHook: *mut core::ffi::c_void,
    lpTemplateName: *const u16,
    pvReserved: *mut core::ffi::c_void,
    dwReserved: u32,
    FlagsEx: u32,
}

/// Opens the native Windows "Open File" dialog filtered to image files and
/// returns the chosen path, or `None` if the user cancels.
#[cfg(target_os = "windows")]
fn pick_image_file() -> Option<String> {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

    let mut file = vec![0u16; 2048];
    let filter: Vec<u16> = "Images\0*.png;*.jpg;*.jpeg;*.webp;*.bmp;*.gif\0All files\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Choose a New Tab background image\0".encode_utf16().collect();
    let mut ofn = OpenFileNameW {
        lStructSize: std::mem::size_of::<OpenFileNameW>() as u32,
        hwndOwner: std::ptr::null_mut(),
        hInstance: std::ptr::null_mut(),
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: std::ptr::null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file.len() as u32,
        lpstrFileTitle: std::ptr::null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: std::ptr::null(),
        lpstrTitle: title.as_ptr(),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: std::ptr::null(),
        lCustData: 0,
        lpfnHook: std::ptr::null_mut(),
        lpTemplateName: std::ptr::null(),
        pvReserved: std::ptr::null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };
    unsafe {
        let lib = LoadLibraryW(w!("comdlg32.dll")).ok()?;
        let ok = GetProcAddress(lib, s!("GetOpenFileNameW"))
            .map(|proc| {
                let func: unsafe extern "system" fn(*mut OpenFileNameW) -> i32 =
                    std::mem::transmute(proc);
                func(&mut ofn) != 0
            })
            .unwrap_or(false);
        let _ = FreeLibrary(lib);
        if !ok {
            return None;
        }
    }
    let len = file.iter().position(|&c| c == 0).unwrap_or(file.len());
    if len == 0 {
        None
    } else {
        Some(String::from_utf16_lossy(&file[..len]))
    }
}

#[cfg(target_os = "macos")]
fn pick_image_file() -> Option<String> {
    let out = std::process::Command::new("osascript")
        .args([
            "-e",
            "POSIX path of (choose file of type {\"public.image\"} with prompt \"Choose a background image\")",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() { None } else { Some(path) }
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
fn pick_image_file() -> Option<String> {
    if let Ok(out) = std::process::Command::new("zenity")
        .args([
            "--file-selection",
            "--title=Choose a background image",
            "--file-filter=Images | *.png *.jpg *.jpeg *.webp *.bmp *.gif",
        ])
        .output()
    {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                return Some(p);
            }
        }
    }
    if let Ok(out) = std::process::Command::new("kdialog")
        .args(["--getopenfilename", ".", "*.png *.jpg *.jpeg *.webp *.bmp *.gif"])
        .output()
    {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                return Some(p);
            }
        }
    }
    None
}

/// Opens the native Windows "Open File" dialog filtered to Chrome extension packages (`.crx`, `.zip`).
#[cfg(target_os = "windows")]
fn pick_extension_file() -> Option<String> {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;

    let mut file = vec![0u16; 2048];
    let filter: Vec<u16> = "Chrome Extensions\0*.crx;*.zip\0All files\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Choose a Chrome extension (.crx or .zip)\0".encode_utf16().collect();
    let mut ofn = OpenFileNameW {
        lStructSize: std::mem::size_of::<OpenFileNameW>() as u32,
        hwndOwner: std::ptr::null_mut(),
        hInstance: std::ptr::null_mut(),
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: std::ptr::null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file.len() as u32,
        lpstrFileTitle: std::ptr::null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: std::ptr::null(),
        lpstrTitle: title.as_ptr(),
        Flags: OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: std::ptr::null(),
        lCustData: 0,
        lpfnHook: std::ptr::null_mut(),
        lpTemplateName: std::ptr::null(),
        pvReserved: std::ptr::null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };
    unsafe {
        let lib = LoadLibraryW(w!("comdlg32.dll")).ok()?;
        let ok = GetProcAddress(lib, s!("GetOpenFileNameW"))
            .map(|proc| {
                let func: unsafe extern "system" fn(*mut OpenFileNameW) -> i32 =
                    std::mem::transmute(proc);
                func(&mut ofn) != 0
            })
            .unwrap_or(false);
        let _ = FreeLibrary(lib);
        if !ok {
            return None;
        }
    }
    let len = file.iter().position(|&c| c == 0).unwrap_or(file.len());
    if len == 0 {
        None
    } else {
        Some(String::from_utf16_lossy(&file[..len]))
    }
}

#[cfg(target_os = "macos")]
fn pick_extension_file() -> Option<String> {
    let out = std::process::Command::new("osascript")
        .args([
            "-e",
            "POSIX path of (choose file with prompt \"Choose a Chrome extension (.crx or .zip)\")",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if path.is_empty() { None } else { Some(path) }
}

#[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
fn pick_extension_file() -> Option<String> {
    if let Ok(out) = std::process::Command::new("zenity")
        .args([
            "--file-selection",
            "--title=Choose a Chrome extension (.crx or .zip)",
            "--file-filter=Extensions | *.crx *.zip",
        ])
        .output()
    {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                return Some(p);
            }
        }
    }
    None
}

fn load_preferences(store: &Store) -> BrowserPreferences {
    let mut prefs = BrowserPreferences::default();
    if let Ok(map) = store.settings() {
        if let Some(v) = map.get("theme") {
            prefs.theme = Theme::parse(v);
        }
        if let Some(v) = map.get("shape") {
            prefs.shape = ShapeStyle::parse(v);
        }
        if let Some(v) = map.get("search_engine") {
            prefs.search_engine = SearchEngine::parse(v);
        }
        if let Some(v) = map.get("https_only") {
            prefs.https_only = v != "0";
        }
        if let Some(v) = map.get("allow_http3") {
            prefs.allow_http3 = v != "0";
        }
        if let Some(v) = map.get("show_bookmarks_bar") {
            prefs.show_bookmarks_bar = v != "0";
        }
        if let Some(v) = map.get("execute_scripts") {
            prefs.execute_scripts = v != "0";
        }
        if let Some(v) = map.get("restore_session") {
            prefs.restore_session = v != "0";
        }
        if let Some(v) = map.get("language") {
            prefs.language = Language::parse(v);
        }
        if let Some(v) = map.get("liquid_glass") {
            prefs.liquid_glass = v != "0";
        }
        if let Some(v) = map.get("fingerprint_protection") {
            prefs.fingerprint_protection = v != "0";
        }
        if let Some(v) = map.get("background_image") {
            if v.is_empty() { prefs.background_image = None; } else { prefs.background_image = Some(v.clone()); }
        }
        if let Some(v) = map.get("toolbar_position") {
            prefs.toolbar_position = ToolbarPosition::parse(v);
        }
        if let Some(v) = map.get("tabs_position") {
            prefs.tabs_position = TabsPosition::parse(v);
        }
        if let Some(v) = map.get("toolbar_density") {
            prefs.toolbar_density = ToolbarDensity::parse(v);
        }
        if let Some(v) = map.get("ntp_search_pos") {
            prefs.ntp_search_pos = NtpSearchPosition::parse(v);
        }
        if let Some(v) = map.get("ntp_align") {
            prefs.ntp_align = NtpAlignment::parse(v);
        }
        if let Some(v) = map.get("ntp_search_width") {
            if let Ok(w) = v.parse::<f32>() {
                prefs.ntp_search_width = w.clamp(380.0, 760.0);
            }
        }
        if let Some(v) = map.get("ntp_logo_pos") {
            prefs.ntp_logo_pos = NtpLogoPosition::parse(v);
        }
        if let Some(v) = map.get("bg_fit") {
            prefs.bg_fit = BgFit::parse(v);
        }
        if let Some(v) = map.get("bg_position") {
            prefs.bg_position = BgPosition::parse(v);
        }
        if let Some(v) = map.get("bg_dim") {
            if let Ok(d) = v.parse::<f32>() {
                prefs.bg_dim = d.clamp(0.0, 0.85);
            }
        }
        if let Some(v) = map.get("ntp_show_theme_strip") {
            prefs.ntp_show_theme_strip = v != "0";
        }
        if let Some(v) = map.get("ntp_show_shortcuts") {
            prefs.ntp_show_shortcuts = v != "0";
        }
        if let Some(v) = map.get("ntp_show_stats") {
            prefs.ntp_show_stats = v != "0";
        }
        if let Some(v) = map.get("ntp_show_hints") {
            prefs.ntp_show_hints = v != "0";
        }
        if let Some(v) = map.get("ntp_shortcuts_above_search") {
            prefs.ntp_shortcuts_above_search = v == "1";
        }
        if let Some(v) = map.get("ntp_search_free_pos") {
            prefs.ntp_search_free_pos = v == "1";
        }
        if let Some(v) = map.get("ntp_search_x") {
            if let Ok(x) = v.parse::<f32>() {
                prefs.ntp_search_x = x.clamp(0.06, 0.94);
            }
        }
        if let Some(v) = map.get("ntp_search_y") {
            if let Ok(y) = v.parse::<f32>() {
                prefs.ntp_search_y = y.clamp(0.08, 0.90);
            }
        }
        if let Some(v) = map.get("youtube_sponsor_skip") {
            prefs.youtube_sponsor_skip = v != "0";
        }
        if let Some(v) = map.get("update_repo") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                prefs.update_repo = trimmed.to_string();
            }
        }
        if let Some(v) = map.get("auto_update") {
            prefs.auto_update = v != "0";
        }
        if let Some(v) = map.get("doh_provider") {
            prefs.doh_provider = if let Some(url) = v.strip_prefix("custom:") {
                DohProvider::Custom(url.to_string())
            } else {
                match v.as_str() {
                    "off" => DohProvider::Off,
                    "quad9" => DohProvider::Quad9,
                    "google" => DohProvider::Google,
                    _ => DohProvider::Cloudflare,
                }
            };
        }
    }
    prefs
}

fn default_download_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .map(|home| home.join("Downloads"))
        .unwrap_or_else(|| PathBuf::from("downloads"))
}

/// Reveals a downloaded local file in the native OS file manager.
/// Rejects UNC/network paths and non-existent paths to prevent SMB leaks or argument injection.
fn reveal_in_explorer(path: &str) {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return;
    }
    let p = std::path::Path::new(trimmed);
    if !p.exists() {
        return;
    }
    let safe_path = p
        .canonicalize()
        .ok()
        .and_then(|c| c.to_str().map(|s| s.strip_prefix(r"\\?\").unwrap_or(s).to_string()))
        .unwrap_or_else(|| trimmed.to_string());
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("explorer.exe")
            .arg(format!("/select,{safe_path}"))
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open")
            .args(["-R", &safe_path])
            .spawn();
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        let target = std::path::Path::new(&safe_path)
            .parent()
            .and_then(|parent| parent.to_str())
            .unwrap_or(&safe_path);
        let _ = std::process::Command::new("xdg-open")
            .arg(target)
            .spawn();
    }
}
