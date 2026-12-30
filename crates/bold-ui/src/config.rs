//! Shared configuration, tab state, and network-ledger models for `bold-ui`.

use bold_engine::{JsSandbox, RenderedDocument};
use bold_net::DohProvider;
use bold_shield::ResourceType;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::theme::{ShapeStyle, Theme};

/// Internal page routes rendered natively by Bold.
pub const NEW_TAB_URL: &str = "bold://newtab";
pub const BOOKMARKS_URL: &str = "bold://bookmarks";
pub const HISTORY_URL: &str = "bold://history";
pub const DOWNLOADS_URL: &str = "bold://downloads";
pub const SETTINGS_URL: &str = "bold://settings";

/// Popular site URLs used for New Tab shortcuts.
pub const GOOGLE_URL: &str = "https://www.google.com";
pub const DUCKDUCKGO_URL: &str = "https://duckduckgo.com";
pub const YOUTUBE_URL: &str = "https://www.youtube.com";
pub const GITHUB_URL: &str = "https://github.com";
pub const REDDIT_URL: &str = "https://www.reddit.com";
pub const AMAZON_URL: &str = "https://www.amazon.com";

/// Default site shortcuts shown on the New Tab page.
pub const DEFAULT_SHORTCUTS: &[(&str, &str)] = &[
    ("Google", "https://www.google.com"),
    ("DuckDuckGo", "https://duckduckgo.com"),
    ("YouTube", "https://www.youtube.com"),
    ("GitHub", "https://github.com"),
    ("Reddit", "https://www.reddit.com"),
    ("Amazon", "https://www.amazon.com"),
];

/// Supported default search engines selectable in Settings and the omnibox.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SearchEngine {
    #[default]
    Brave,
    DuckDuckGo,
    Startpage,
    Google,
    Custom(String),
}

impl SearchEngine {
    pub const BUILTIN: [SearchEngine; 4] = [
        SearchEngine::Brave,
        SearchEngine::DuckDuckGo,
        SearchEngine::Startpage,
        SearchEngine::Google,
    ];

    pub fn label(&self) -> &str {
        match self {
            Self::Brave => "Brave Search",
            Self::DuckDuckGo => "DuckDuckGo",
            Self::Startpage => "Startpage",
            Self::Google => "Google",
            Self::Custom(_) => "Custom",
        }
    }

    pub fn id(&self) -> String {
        match self {
            Self::Brave => "brave".to_string(),
            Self::DuckDuckGo => "ddg".to_string(),
            Self::Startpage => "startpage".to_string(),
            Self::Google => "google".to_string(),
            Self::Custom(template) => format!("custom:{template}"),
        }
    }

    pub fn parse(raw: &str) -> Self {
        if let Some(tpl) = raw.strip_prefix("custom:") {
            return Self::Custom(tpl.to_string());
        }
        match raw {
            "ddg" => Self::DuckDuckGo,
            "startpage" => Self::Startpage,
            "google" => Self::Google,
            _ => Self::Brave,
        }
    }

    pub fn search_url(&self, query: &str) -> String {
        let encoded = percent_encode(query.trim());
        match self {
            Self::Brave => format!("https://search.brave.com/search?q={encoded}"),
            Self::DuckDuckGo => format!("https://duckduckgo.com/?q={encoded}"),
            Self::Startpage => format!("https://www.startpage.com/do/search?query={encoded}"),
            Self::Google => format!("https://www.google.com/search?q={encoded}"),
            Self::Custom(tpl) => {
                if tpl.contains("%s") {
                    tpl.replace("%s", &encoded)
                } else {
                    format!("{tpl}{encoded}")
                }
            }
        }
    }
}

fn percent_encode(input: &str) -> String {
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

/// Resolves raw omnibox text into either a `bold://` internal route, a web URL,
/// or a search query using the active search engine.
pub fn resolve_omnibox_input(input: &str, engine: &SearchEngine, https_only: bool) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return NEW_TAB_URL.to_string();
    }
    if trimmed.starts_with("bold://") {
        return trimmed.to_ascii_lowercase();
    }
    let looks_like_url = !trimmed.contains(' ')
        && (trimmed.contains("://")
            || trimmed.starts_with("localhost")
            || (trimmed.contains('.')
                && !trimmed.starts_with('.')
                && !trimmed.ends_with('.')));
    if looks_like_url {
        match bold_net::normalize_url(trimmed, https_only) {
            Ok(url) => url.to_string(),
            Err(_) => engine.search_url(trimmed),
        }
    } else {
        engine.search_url(trimmed)
    }
}

/// UI language. Arabic is right-to-left; English is left-to-right.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Language {
    #[default]
    English,
    Arabic,
}

impl Language {
    /// All selectable languages, in display order.
    pub const ALL: [Language; 2] = [Language::English, Language::Arabic];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Arabic => "ar",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "ar" => Self::Arabic,
            _ => Self::English,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::English => "English",
            Self::Arabic => "العربية",
        }
    }

    /// True when text in this language flows right-to-left.
    pub fn rtl(&self) -> bool {
        matches!(self, Self::Arabic)
    }
}

/// Persistent browser preferences mirrored into `bold-storage` settings.
#[derive(Clone, Debug)]
pub struct BrowserPreferences {
    pub theme: Theme,
    pub shape: ShapeStyle,
    pub search_engine: SearchEngine,
    pub https_only: bool,
    pub allow_http3: bool,
    pub doh_provider: DohProvider,
    pub show_bookmarks_bar: bool,
    pub execute_scripts: bool,
    pub restore_session: bool,
    pub language: Language,
    pub liquid_glass: bool,
    pub fingerprint_protection: bool,
    pub background_image: Option<String>,
    /// GitHub repository (`owner/repo`) used as the release/update feed.
    pub update_repo: String,
    /// Check GitHub Releases automatically on startup and periodically.
    pub auto_update: bool,
}

/// Discord community invite shown in Settings → About.
pub const DISCORD_INVITE_URL: &str = "https://discord.gg/9zvVPuSETP";

impl Default for BrowserPreferences {
    fn default() -> Self {
        Self {
            theme: Theme::Obsidian,
            shape: ShapeStyle::Rounded,
            search_engine: SearchEngine::Brave,
            https_only: true,
            allow_http3: true,
            doh_provider: DohProvider::Cloudflare,
            show_bookmarks_bar: true,
            execute_scripts: true,
            restore_session: true,
            language: Language::default(),
            liquid_glass: true,
            fingerprint_protection: true,
            background_image: None,
            update_repo: option_env!("BOLD_UPDATE_REPO")
                .unwrap_or("ijl-7/bold")
                .to_string(),
            auto_update: true,
        }
    }
}

/// Launch options passed from `bold-app` CLI parsing into `BrowserApp`.
#[derive(Clone, Debug, Default)]
pub struct LaunchOptions {
    /// Start in zero-disk in-memory Private/Incognito mode.
    pub private: bool,
    /// Explicit initial URLs to open on startup.
    pub initial_urls: Vec<String>,
    /// Start with a clean window instead of restoring the last session.
    pub new_window: bool,
}

/// Outcome of one request shown inside DevTools Network Monitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkOutcome {
    Allowed { status: u16, protocol: String, elapsed_ms: u64, bytes: usize },
    Rewritten { removed_params: Vec<String>, status: u16, protocol: String, elapsed_ms: u64 },
    Blocked { reason: String, rule: Option<String> },
    Error { message: String },
}

/// Single row in the DevTools Network Monitor.
#[derive(Clone, Debug)]
pub struct NetworkLogEntry {
    pub url: String,
    pub resource_type: ResourceType,
    pub outcome: NetworkOutcome,
}

/// High-level content rendered inside a tab.
#[derive(Clone, Debug)]
pub enum PageContent {
    NewTab,
    Bookmarks,
    History,
    Downloads,
    Settings,
    Loading(String),
    /// A live web page hosted by an external engine surface (WebView2).
    WebExternal,
    /// Legacy in-process rendering (used only when WebView2 is unavailable).
    Web(RenderedDocument),
    Error { url: String, message: String },
}

/// Tab state owned by `BrowserApp`.
pub struct TabState {
    pub id: u64,
    pub title: String,
    pub url: String,
    pub loading: bool,
    pub pinned: bool,
    pub muted: bool,
    pub back_stack: Vec<String>,
    pub forward_stack: Vec<String>,
    /// Whether the live web engine can navigate backward / forward.
    pub can_back: bool,
    pub can_forward: bool,
    pub content: PageContent,
    pub network_log: Vec<NetworkLogEntry>,
    pub blocked_on_page: u64,
    pub scroll_y: f32,
    pub status_line: String,
    pub sandbox: JsSandbox,
    pub selected_dom_node: Option<usize>,
    pub last_parsed_url: Option<Url>,
}

impl TabState {
    pub fn new(id: u64, url: String) -> Self {
        let content = internal_page_for(&url).unwrap_or(PageContent::NewTab);
        let title = default_title_for(&url);
        Self {
            id,
            title,
            url,
            loading: false,
            pinned: false,
            muted: false,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
            can_back: false,
            can_forward: false,
            content,
            network_log: Vec::new(),
            blocked_on_page: 0,
            scroll_y: 0.0,
            status_line: String::new(),
            sandbox: JsSandbox::default(),
            selected_dom_node: None,
            last_parsed_url: None,
        }
    }

    pub fn host(&self) -> String {
        Url::parse(&self.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default()
    }

    pub fn is_https(&self) -> bool {
        self.url.starts_with("https://")
    }

    pub fn is_internal(&self) -> bool {
        self.url.starts_with("bold://")
    }
}

/// Maps internal `bold://` routes to native views.
pub fn internal_page_for(url: &str) -> Option<PageContent> {
    match url {
        NEW_TAB_URL => Some(PageContent::NewTab),
        BOOKMARKS_URL => Some(PageContent::Bookmarks),
        HISTORY_URL => Some(PageContent::History),
        DOWNLOADS_URL => Some(PageContent::Downloads),
        SETTINGS_URL => Some(PageContent::Settings),
        _ => None,
    }
}

pub fn default_title_for(url: &str) -> String {
    match url {
        NEW_TAB_URL => "New Tab".to_string(),
        BOOKMARKS_URL => "Bookmarks".to_string(),
        HISTORY_URL => "History".to_string(),
        DOWNLOADS_URL => "Downloads".to_string(),
        SETTINGS_URL => "Settings".to_string(),
        other => Url::parse(other)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_else(|| other.to_string()),
    }
}

/// Recently closed tab metadata for `Ctrl+Shift+T`.
#[derive(Clone, Debug)]
pub struct ClosedTab {
    pub url: String,
    pub title: String,
    pub pinned: bool,
}

/// Human-friendly byte formatter for stats and downloads.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Human-friendly duration formatter for estimated time saved.
pub fn format_duration_ms(ms: u64) -> String {
    if ms >= 60_000 {
        format!("{}m {}s", ms / 60_000, (ms % 60_000) / 1000)
    } else if ms >= 1000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_urls_internal_and_queries() {
        let e = SearchEngine::Brave;
        assert_eq!(resolve_omnibox_input("bold://settings", &e, true), SETTINGS_URL);
        assert_eq!(resolve_omnibox_input("example.com", &e, true), "https://example.com/");
        assert!(resolve_omnibox_input("rust browser", &e, true).starts_with("https://search.brave.com/search?q="));
    }

    #[test]
    fn formats_bytes_and_time() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2 KB");
        assert_eq!(format_duration_ms(2500), "2.5s");
    }

    #[test]
    fn language_round_trip_and_rtl() {
        assert_eq!(Language::parse("ar"), Language::Arabic);
        assert_eq!(Language::parse("en"), Language::English);
        assert_eq!(Language::Arabic.as_str(), "ar");
        assert_eq!(Language::English.as_str(), "en");
        assert!(Language::Arabic.rtl());
        assert!(!Language::English.rtl());
        assert_eq!(Language::ALL.len(), 2);
    }
}
