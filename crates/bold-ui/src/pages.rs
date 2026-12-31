//! Native internal browser views: New Tab, Bookmarks, History, Downloads and
//! Settings. Every surface follows the active theme palette and shape style.

use std::collections::HashMap;

use bold_net::DohProvider;
use bold_shield::{ReferrerPolicy, Shield};
use bold_storage::{
    Bookmark, ClearRequest, DownloadRecord, DownloadStatus, HistoryEntry, PermissionKind,
    PermissionState, Store, DEFAULT_FOLDER,
};
use eframe::egui::{
    self, Color32, CornerRadius, FontId, Margin, Rect, RichText, Sense, Stroke, StrokeKind,
};

use crate::config::{
    format_bytes, format_duration_ms, BrowserPreferences, SearchEngine, Language, BOOKMARKS_URL,
    DISCORD_INVITE_URL, DOWNLOADS_URL, HISTORY_URL, NEW_TAB_URL, SETTINGS_URL, GOOGLE_URL,
    DUCKDUCKGO_URL, YOUTUBE_URL, GITHUB_URL, REDDIT_URL, AMAZON_URL,
};
use crate::icons;
use crate::passwords::SavedCredential;
use crate::theme::{mix, ShapeStyle, Theme};
use crate::webview::ExtensionInfo;
use crate::wolf::paint_wolf;

/// Lower-case host name of an absolute web URL; also the favicon cache key.
/// Returns `None` for internal (`bold://`), about: and data: URLs.
pub fn url_host(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    if matches!(parsed.scheme(), "bold" | "about" | "data" | "javascript") {
        return None;
    }
    let host = parsed.host_str()?;
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Actions emitted by internal pages back to `BrowserApp`.
#[derive(Clone, Debug)]
pub enum PageAction {
    Navigate(String),
    Search(String),
    AddBookmark {
        title: String,
        url: String,
        folder: String,
    },
    DeleteBookmark(i64),
    ImportBookmarksHtml(String),
    ExportBookmarksHtml,
    DeleteHistoryUrl(String),
    ClearBrowsingData {
        history: bool,
        downloads: bool,
        permissions: bool,
        cookies: bool,
        older_than_secs: Option<u64>,
    },
    TogglePauseDownload(i64),
    Reload,
    CancelDownload(i64),
    RemoveDownload(i64),
    StartDownload(String),
    UpdateFilterLists,
    ReconfigureNetwork,
    SetTheme(Theme),
    SetShape(ShapeStyle),
    SetPermission {
        host: String,
        kind: PermissionKind,
        state: PermissionState,
    },
    ClearSiteOverride(String),
    ClearAllCookies,
    OpenBackgroundImagePicker,
    /// Open a URL in a new tab (About card links).
    OpenInNewTab(String),
    /// Ask the host to check GitHub Releases for a newer version.
    CheckForUpdates,
    /// Download and install the available update.
    DownloadUpdate,
    /// Persist preferences edited inline in Settings.
    SavePreferences,
    /// Request live autocomplete suggestions for the New Tab search box.
    RequestNtpSuggestions(String),
    /// Install a Chrome extension (Chrome Web Store URL, ID, .crx, .zip, or unpacked folder).
    InstallChromeExtension(String),
    /// Open native file picker for a `.crx` or `.zip` extension package.
    PickChromeExtensionFile,
    /// Refresh the list of installed Chrome extensions.
    RefreshExtensions,
    /// Enable or disable an installed Chrome extension by ID.
    SetExtensionEnabled { id: String, enabled: bool },
    /// Remove an installed Chrome extension by ID.
    RemoveExtension(String),
    /// Delete a saved login entry from Bold's password vault.
    DeleteSavedCredential { host: String, username: String },
    /// Remove a site from the "Never save passwords" list.
    RemoveNeverSaveHost(String),
    /// Open Windows Default Apps directly on Bold to set it as default browser.
    SetAsDefaultBrowser,
}

/// UI scratch state for internal management pages.
#[derive(Default)]
pub struct InternalPagesState {
    pub ntp_search: String,
    pub ntp_suggestions: Vec<String>,
    pub ntp_suggest_selected: Option<usize>,
    pub ntp_suggest_open: bool,
    pub settings_search: String,
    pub settings_suggest_open: bool,
    pub ext_input: String,
    pub ext_status: String,
    pub ext_installing: bool,
    pub extensions: Vec<ExtensionInfo>,
    pub ext_loaded_once: bool,
    pub saved_credentials: Vec<SavedCredential>,
    pub never_save_hosts: Vec<String>,
    pub bookmark_folder_filter: String,
    pub new_bm_title: String,
    pub new_bm_url: String,
    pub new_bm_folder: String,
    pub bm_import_text: String,
    pub bm_export_preview: String,
    pub history_query: String,
    pub clear_history: bool,
    pub clear_downloads: bool,
    pub clear_permissions: bool,
    pub clear_cookies: bool,
    pub clear_range_idx: usize,
    pub download_url_input: String,
    pub custom_doh_url: String,
    pub custom_search_tpl: String,
    pub perm_host_input: String,
    pub perm_kind_idx: usize,
    pub perm_state_idx: usize,
    /// Text field used by Settings to set a custom New Tab background image path.
    pub background_path_input: String,
    /// Path of the currently loaded background texture (cache key).
    pub background_loaded_path: Option<String>,
    /// Loaded background texture handle, shown on the New Tab page.
    pub background_texture: Option<egui::TextureHandle>,
    /// Update status mirrored from the host while Settings is open.
    pub update_message: String,
    pub update_latest: String,
    pub update_notes: String,
    pub checking_update: bool,
    pub update_downloading: bool,
    pub update_install_ready: bool,
}

/// Global RTL flag, kept in sync with the active UI language by `BrowserApp`.
static RTL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Activates or deactivates right-to-left layout for Arabic.
pub fn set_rtl(on: bool) {
    RTL.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Returns `true` when the active UI language is Arabic (RTL).
pub fn is_rtl() -> bool {
    RTL.load(std::sync::atomic::Ordering::Relaxed)
}

/// True when the UI is laid out right-to-left (Arabic).
pub fn rtl_active() -> bool {
    RTL.load(std::sync::atomic::Ordering::Relaxed)
}

/// Minimal English -> Arabic string table for the main interface labels.
/// Arabic strings are shaped and visually reordered for egui's LTR renderer.
fn tr(en: &'static str) -> String {
    if !rtl_active() {
        return en.to_string();
    }
    let ar = match en {
        "Settings" => "الإعدادات",
        "Appearance" => "المظهر",
        "Theme" => "الثيم",
        "Shape" => "الشكل",
        "Rounded" => "دائري",
        "Pill" => "كبسولة",
        "Sharp" => "حاد",
        "Custom" => "مخصص",
        "Search engine" => "محرك البحث",
        "Show bookmarks bar" => "إظهار شريط الإشارات المرجعية",
        "Language" => "اللغة",
        "No background image" => "لا توجد خلفية",
        "New Tab background" => "خلفية التبويب الجديد",
        "Bold artwork is applied automatically. Pick your own image or paste a path." => {
            "تُطبَّق خلفية Bold تلقائياً. اختر صورتك الخاصة أو الصق مسارها."
        }
        "Path to an image (PNG, JPG, WebP...)" => "مسار الصورة (PNG أو JPG أو WebP...)",
        "Change..." => "تغيير...",
        "Clear" => "مسح",
        "Reset" => "إعادة تعيين",
        "Apply" => "تطبيق",
        "Open Bookmarks" => "فتح الإشارات المرجعية",
        "Bookmarks" => "الإشارات المرجعية",
        "History" => "السجل",
        "Downloads" => "التنزيلات",
        "Shield on" => "الدرع مفعّل",
        "Shield off" => "الدرع متوقف",
        "Liquid Glass: Glassmorphism with subtle transparency and borders" => {
            "الزجاج السائل: شفافية وحدود ناعمة"
        }
        "Full Fingerprint Protection (disable canvas/webgl/audio fingerprinting)" => {
            "حماية كاملة من بصمة المتصفح (تعطيل Canvas / WebGL / الصوت)"
        }
        "Restore previous tabs on startup" => "استعادة التبويبات السابقة عند التشغيل",
        "Security & Networking" => "الأمان والشبكة",
        "Web pages run in the system WebView2 engine; downloads and the shield engine use Rust." => {
            "تُعرض صفحات الويب بمحرك WebView2 في النظام، وتُستخدم Rust للتنزيلات ومحرك الدرع."
        }
        "HTTPS-Only mode (auto-upgrade http:// addresses typed in Bold)" => {
            "وضع HTTPS فقط (ترقية عناوين http:// تلقائياً)"
        }
        "Enable HTTP/3 (QUIC) for Bold's download engine" => "تفعيل HTTP/3 (QUIC) لمحرك التنزيل في Bold",
        "DNS-over-HTTPS" => "DNS عبر HTTPS",
        "Custom DoH HTTPS endpoint" => "عنوان DoH مخصص (HTTPS)",
        "Use Custom" => "استخدام المخصص",
        "Bold Shield & Filter Lists" => "درع Bold وقوائم التصفية",
        "Bold Shield enabled globally" => "تفعيل درع Bold عالمياً",
        "Block ads & trackers (EasyList + EasyPrivacy)" => "حجب الإعلانات والمتعقبات (EasyList + EasyPrivacy)",
        "Strip tracking URL parameters (utm_*, fbclid, gclid)" => "إزالة معاملات التتبع من الروابط (utm_* وfbclid وgclid)",
        "Block third-party cookies" => "حجب ملفات تعريف الارتباط من الأطراف الثالثة",
        "Partition cross-site storage" => "عزل تخزين المواقع المتقاطعة",
        "Harden Canvas / WebGL / Audio / Navigator fingerprint" => "تحصين بصمة Canvas / WebGL / الصوت / Navigator",
        "Prevent WebRTC IP leaks" => "منع تسريب عنوان IP عبر WebRTC",
        "Block CNAME-cloaked trackers" => "حجب المتعقبات المخفية عبر CNAME",
        "Referrer policy" => "سياسة المُحيل",
        "Update Filter Lists" => "تحديث قوائم التصفية",
        "Clear All Cookies" => "مسح جميع ملفات تعريف الارتباط",
        "rules loaded" => "قاعدة محمّلة",
        "Shortcuts" => "الاختصارات",
        "Manage" => "إدارة",
        "Private browsing with Bold Shield" => "تصفح خاص وسريع مع درع Bold",
        "Private session — nothing is saved to this device" => {
            "جلسة خاصة — لا يُحفظ أي شيء على هذا الجهاز"
        }
        "Search or enter address" => "ابحث أو اكتب عنواناً",
        "Trackers & ads blocked" => "متعقبات وإعلانات محجوبة",
        "Bandwidth saved" => "نطاق ترددي موفر",
        "Time saved" => "وقت موفر",
        "Active filter rules" => "قواعد تصفية نشطة",
        "Themes, shapes, privacy and network — tuned to your taste." => {
            "الثيمات والأشكال والخصوصية والشبكة — كما تحب."
        }
        "Updates" => "التحديثات",
        "Check for updates" => "التحقق من التحديثات",
        "Check for updates automatically" => "التحقق من التحديثات تلقائياً",
        "Update source (GitHub owner/repo)" => "مصدر التحديثات (حساب/مستودع GitHub)",
        "Download & install update" => "تنزيل التحديث وتثبيته",
        "Downloading update..." => "جارٍ تنزيل التحديث...",
        "Update downloaded — installing now..." => "تم تنزيل التحديث — جارٍ التثبيت...",
        "Checking for updates..." => "جارٍ التحقق من التحديثات...",
        "Automatic updates keep Bold current from your GitHub Releases." => {
            "التحديثات التلقائية تُبقي Bold محدثاً من إصدارات GitHub."
        }
        "About Bold" => "حول Bold",
        "Join our Discord" => "انضم إلى Discord",
        "A private, fast browser built in Rust with the Bold Shield." => {
            "متصفح سريع وخاص مبني بلغة Rust مع درع Bold."
        }
        "Search settings..." => "ابحث في الإعدادات...",
        "Chrome Extensions" => "إضافات كروم",
        "Install Chrome extensions directly from a Chrome Web Store link, 32-char ID, .crx/.zip file, or unpacked folder." => {
            "ثبّت إضافات كروم مباشرة عبر رابط متجر كروم، أو معرّف الإضافة، أو ملف .crx/.zip، أو مجلد إضافة مفكوكة."
        }
        "Chrome Web Store URL, extension ID, or .crx / .zip / folder path" => {
            "رابط متجر كروم، أو معرّف الإضافة، أو مسار ملف .crx / .zip / مجلد"
        }
        "Install" => "تثبيت",
        "Browse .crx/.zip..." => "استعراض .crx/.zip...",
        "Chrome Web Store" => "متجر كروم",
        "Refresh" => "تحديث",
        "No Chrome extensions installed yet." => "لا توجد إضافات كروم مثبّتة بعد.",
        "Enabled" => "مفعّلة",
        "Remove" => "إزالة",
        "Saved Passwords" => "كلمات المرور المحفوظة",
        "Logins you chose to save are encrypted locally with Windows DPAPI. Bold always asks before saving or filling." => {
            "البيانات التي تختار حفظها مشفّرة محلياً عبر Windows DPAPI، وBold يسألك دائماً قبل الحفظ أو التعبئة."
        }
        "No saved passwords yet." => "لا توجد كلمات مرور محفوظة بعد.",
        "Never save for these sites" => "مواقع مستثناة (أبداً لا تحفظ)",
        "Allow again" => "السماح مجدداً",
        "Default browser" => "المتصفح الافتراضي",
        "Set Bold as default browser" => "تعيين Bold كمتصفح افتراضي",
        _ => return en.to_string(),
    };
    crate::arabic::shape(ar)
}

/// Horizontal row that flips to right-to-left when the UI language is Arabic.
/// egui mirrors `ui.horizontal` automatically when the parent layout is
/// right-aligned (`prefer_right_to_left`), which is the case inside the Arabic
/// column. Unlike `with_layout`, `ui.horizontal` keeps the row height tight so
/// it does not swallow the remaining page height.
fn row<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.horizontal(add).inner
}

impl InternalPagesState {
    pub fn new() -> Self {
        Self {
            new_bm_folder: DEFAULT_FOLDER.to_string(),
            clear_history: true,
            clear_cookies: true,
            ..Self::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Shared design primitives
// ---------------------------------------------------------------------------

fn centered_column<R>(
    ui: &mut egui::Ui,
    max_width: f32,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let avail = ui.available_width();
    let w = avail.min(max_width);
    let pad = ((avail - w) * 0.5).max(0.0);
    if rtl_active() {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
            ui.add_space(pad);
            ui.with_layout(egui::Layout::top_down(egui::Align::RIGHT), |ui| {
                ui.set_width(w);
                ui.set_max_width(w);
                add(ui)
            })
            .inner
        })
        .inner
    } else {
        ui.horizontal(|ui| {
            ui.add_space(pad);
            ui.vertical(|ui| {
                ui.set_width(w);
                ui.set_max_width(w);
                add(ui)
            })
            .inner
        })
        .inner
    }
}

/// Loads a user-selected background image from disk into an egui texture.
fn load_background_texture(ctx: &egui::Context, path: &str) -> Option<egui::TextureHandle> {
    let bytes = std::fs::read(path).ok()?;
    let img = image::load_from_memory(&bytes).ok()?;
    let rgba = img.to_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    if size[0] == 0 || size[1] == 0 {
        return None;
    }
    let color = egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
    Some(ctx.load_texture("bold_ntp_background", color, egui::TextureOptions::LINEAR))
}

fn soft_glow(painter: &egui::Painter, center: egui::Pos2, radius: f32, color: Color32) {
    const STEPS: usize = 48;
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(center, color);
    for i in 0..STEPS {
        let angle = i as f32 / STEPS as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(
            center + egui::vec2(angle.cos() * radius, angle.sin() * radius * 0.82),
            Color32::TRANSPARENT,
        );
    }
    for i in 0..STEPS {
        mesh.add_triangle(0, 1 + i as u32, 1 + ((i + 1) % STEPS) as u32);
    }
    painter.add(egui::Shape::mesh(mesh));
}

/// Paints Bold's built-in New Tab backdrop strictly from the active theme's
/// palette (unslop: zero unrelated multi-hue blobs — one tinted neutral surface
/// from the chosen theme, a quiet tonal vertical shift, subtle precision dot
/// grid, and one restrained accent light anchored behind the emblem).
fn paint_default_ntp_art(painter: &egui::Painter, rect: Rect, theme: Theme) {
    if rect.width() < 4.0 || rect.height() < 4.0 {
        return;
    }
    let p = theme.base_palette();
    let w = rect.width();
    let h = rect.height();
    let reach = w.max(h);

    // Subtle single-ramp vertical tonal shift from bg (top) to page (bottom).
    let mut base_mesh = egui::Mesh::default();
    base_mesh.colored_vertex(rect.left_top(), p.bg);
    base_mesh.colored_vertex(rect.right_top(), p.bg);
    base_mesh.colored_vertex(rect.right_bottom(), p.page);
    base_mesh.colored_vertex(rect.left_bottom(), p.page);
    base_mesh.add_triangle(0, 1, 2);
    base_mesh.add_triangle(0, 2, 3);
    painter.add(egui::Shape::mesh(base_mesh));

    // One restrained theme-accent light anchored softly behind the upper emblem.
    let accent_alpha = if p.dark { 28 } else { 24 };
    soft_glow(
        painter,
        egui::pos2(rect.center().x, rect.top() + h * 0.14),
        reach * 0.42,
        Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), accent_alpha),
    );

    // Quiet precision dot grid (28px step) tinted to the active theme's hairline.
    let dot_alpha = if p.dark { 18 } else { 22 };
    let dot_color = Color32::from_rgba_unmultiplied(p.ink.r(), p.ink.g(), p.ink.b(), dot_alpha);
    let step = 28.0_f32;
    let max_y = (rect.top() + h * 0.55).min(rect.bottom());
    let mut y = rect.top() + 14.0;
    while y < max_y {
        let mut x = rect.left() + 14.0;
        while x < rect.right() {
            painter.circle_filled(egui::pos2(x, y), 0.9, dot_color);
            x += step;
        }
        y += step;
    }
}

/// Paints the New Tab background: theme-adaptive architectural surface by
/// default, or the user's chosen image (cover-fitted with a readable scrim).
fn paint_new_tab_backdrop(ui: &egui::Ui, state: &mut InternalPagesState, prefs: &BrowserPreferences) {
    let rect = ui.max_rect();
    let key = prefs
        .background_image
        .clone()
        .unwrap_or_else(|| "<builtin>".to_string());
    if state.background_loaded_path.as_deref() != Some(key.as_str()) {
        let tex = prefs
            .background_image
            .as_deref()
            .and_then(|p| load_background_texture(ui.ctx(), p));
        state.background_loaded_path = Some(key);
        state.background_texture = tex;
    }
    let painter = ui.painter().clone();
    let dark = prefs.theme.is_dark();
    paint_default_ntp_art(&painter, rect, prefs.theme);
    if let Some(tex) = &state.background_texture {
        let ts = tex.resolution_vec2();
        if ts.x > 0.0 && ts.y > 0.0 && rect.width() > 0.0 && rect.height() > 0.0 {
            let rect_aspect = rect.width() / rect.height();
            let tex_aspect = ts.x / ts.y;
            let (min, max) = if tex_aspect > rect_aspect {
                let crop = rect_aspect / tex_aspect;
                (
                    egui::pos2((1.0 - crop) * 0.5, 0.0),
                    egui::pos2((1.0 + crop) * 0.5, 1.0),
                )
            } else {
                let crop = tex_aspect / rect_aspect;
                (
                    egui::pos2(0.0, (1.0 - crop) * 0.5),
                    egui::pos2(1.0, (1.0 + crop) * 0.5),
                )
            };
            painter.image(
                tex.id(),
                rect,
                Rect::from_min_max(min, max),
                Color32::WHITE,
            );
            let scrim = if dark {
                Color32::from_rgba_unmultiplied(4, 6, 12, 96)
            } else {
                Color32::from_rgba_unmultiplied(250, 249, 246, 130)
            };
            painter.rect_filled(rect, CornerRadius::ZERO, scrim);
        }
    }
}

fn icon(ui: &mut egui::Ui, glyph: &str, size: f32, color: Color32) -> egui::Response {
    ui.add(egui::Label::new(icons::text(glyph, size, color)).sense(Sense::hover()))
}

fn hairline_card(
    ui: &mut egui::Ui,
    theme: Theme,
    shape: ShapeStyle,
    base_radius: u8,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::NONE
        .fill(theme.card())
        .stroke(Stroke::new(1.0_f32, theme.border()))
        .corner_radius(shape.corner(base_radius))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui);
        });
}

fn card_frame(
    ui: &mut egui::Ui,
    theme: Theme,
    shape: ShapeStyle,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    hairline_card(ui, theme, shape, 14, add_contents);
}

fn card_title(ui: &mut egui::Ui, theme: Theme, glyph: &str, title: impl AsRef<str>) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), Sense::hover());
        ui.painter()
            .text(r.center(), egui::Align2::CENTER_CENTER, glyph, icons::font(15.0), theme.accent());
        ui.add_space(2.0);
        ui.label(RichText::new(title.as_ref()).strong().size(14.5).color(theme.ink()));
    });
    ui.add_space(10.0);
}

fn micro_label(ui: &mut egui::Ui, theme: Theme, text: impl AsRef<str>) {
    ui.label(
        RichText::new(text.as_ref())
            .size(12.0)
            .color(theme.secondary()),
    );
}

fn kbd(ui: &mut egui::Ui, theme: Theme, shape: ShapeStyle, text: &str) {
    egui::Frame::NONE
        .fill(theme.raised())
        .stroke(Stroke::new(1.0_f32, theme.border()))
        .corner_radius(shape.corner(6))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(FontId::monospace(10.5))
                    .color(theme.secondary()),
            );
        });
}

fn shortcut_glyph_for(url: &str) -> &'static str {
    match url {
        NEW_TAB_URL => icons::HOUSE,
        BOOKMARKS_URL => icons::BOOKMARK,
        HISTORY_URL => icons::HISTORY,
        DOWNLOADS_URL => icons::DOWNLOAD,
        SETTINGS_URL => icons::SETTINGS,
        GOOGLE_URL => icons::EXTERNAL_LINK,
        DUCKDUCKGO_URL => icons::EXTERNAL_LINK,
        YOUTUBE_URL => icons::EXTERNAL_LINK,
        GITHUB_URL => icons::EXTERNAL_LINK,
        REDDIT_URL => icons::EXTERNAL_LINK,
        AMAZON_URL => icons::EXTERNAL_LINK,
        _ => {
            if url.starts_with("https://") {
                icons::GLOBE
            } else {
                icons::FILE_TEXT
            }
        }
    }
}

// ---------------------------------------------------------------------------
// New Tab
// ---------------------------------------------------------------------------

/// Renders the New Tab surface: an emblem, a single search field, shortcuts,
/// live Shield counters and a quiet footer.
pub fn render_new_tab(
    ui: &mut egui::Ui,
    theme: Theme,
    shape: ShapeStyle,
    is_private: bool,
    language: crate::config::Language,
    state: &mut InternalPagesState,
    prefs: &mut BrowserPreferences,
    shield: &Shield,
    bookmarks: &[Bookmark],
    favicons: &HashMap<String, egui::TextureHandle>,
    actions: &mut Vec<PageAction>,
) {
    let snap = shield.snapshot();
    let t = theme;
    let _ = language;
    paint_new_tab_backdrop(ui, state, prefs);
    egui::ScrollArea::vertical()
        .id_salt("bold_new_tab_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(48.0);
            centered_column(ui, 760.0, |ui| {
                // Emblem tile (4px grid, theme-tinted border + accent rule).
                ui.vertical_centered(|ui| {
                    let (tile_rect, _) =
                        ui.allocate_exact_size(egui::vec2(72.0, 72.0), Sense::hover());
                    let painter = ui.painter();
                    painter.rect_filled(tile_rect, shape.corner(16), t.card());
                    painter.rect_stroke(
                        tile_rect,
                        shape.corner(16),
                        Stroke::new(1.0_f32, t.strong_border()),
                        StrokeKind::Inside,
                    );
                    let wolf_rect =
                        Rect::from_center_size(tile_rect.center(), egui::vec2(48.0, 48.0));
                    paint_wolf(painter, wolf_rect, true);

                    ui.add_space(16.0);
                    ui.label(
                        RichText::new(if is_private { "Bold Private" } else { "Bold" })
                            .size(32.0)
                            .strong()
                            .color(t.ink()),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(if is_private {
                            tr("Private session — nothing is saved to this device")
                        } else {
                            tr("Private browsing with Bold Shield")
                        })
                        .size(13.0)
                        .color(t.secondary()),
                    );
                });

                ui.add_space(24.0);

                // Search field with autocomplete suggestions.
                let field_w = ui.available_width().min(620.0);
                let pad = ((ui.available_width() - field_w) * 0.5).max(0.0);
                let mut ntp_has_focus = false;
                let mut ntp_submitted = false;
                let mut ntp_items: Vec<(String, String, bool)> = Vec::new(); // (label, query_or_url, is_bookmark)
                {
                    let q_trim = state.ntp_search.trim();
                    let q_lower = q_trim.to_lowercase();
                    if !q_trim.is_empty() {
                        for bm in bookmarks.iter() {
                            if ntp_items.len() >= 4 {
                                break;
                            }
                            if bm.title.to_lowercase().contains(&q_lower)
                                || bm.url.to_lowercase().contains(&q_lower)
                            {
                                let label = if bm.title.trim().is_empty() {
                                    bm.url.clone()
                                } else {
                                    format!("{} — {}", bm.title, bm.url)
                                };
                                ntp_items.push((label, bm.url.clone(), true));
                            }
                        }
                        for s in &state.ntp_suggestions {
                            if ntp_items.len() >= 12 {
                                break;
                            }
                            if !s.eq_ignore_ascii_case(q_trim) {
                                ntp_items.push((s.clone(), s.clone(), false));
                            }
                        }
                    }
                }
                ui.horizontal(|ui| {
                    ui.add_space(pad);
                    let resp = egui::Frame::NONE
                        .fill(t.card())
                        .stroke(Stroke::new(1.0_f32, t.strong_border()))
                        .corner_radius(shape.corner(16))
                        .inner_margin(Margin::symmetric(16, 9))
                        .show(ui, |ui| {
                            ui.set_width(field_w - 34.0);
                            row(ui, |ui| {
                                icon(ui, icons::SEARCH, 17.0, t.muted());
                                ui.add_space(4.0);
                                let edit_w = ui.available_width() - 44.0;
                                let edit = ui.add(
                                    egui::TextEdit::singleline(&mut state.ntp_search)
                                        .frame(egui::Frame::default())
                                        .desired_width(edit_w.max(120.0))
                                        .hint_text(
                                            RichText::new(tr("Search or enter address"))
                                                .size(14.5)
                                                .color(t.muted()),
                                        )
                                        .margin(Margin::symmetric(4, 6)),
                                );
                                ntp_has_focus = edit.has_focus();
                                if edit.changed() {
                                    state.ntp_suggest_selected = None;
                                    let q = state.ntp_search.trim().to_string();
                                    state.ntp_suggest_open = !q.is_empty();
                                    actions.push(PageAction::RequestNtpSuggestions(q));
                                }
                                if ntp_has_focus {
                                    if !state.ntp_search.trim().is_empty() {
                                        state.ntp_suggest_open = true;
                                    }
                                    let count = ntp_items.len();
                                    let (down, up, tab, esc, enter) = ui.input(|i| {
                                        (
                                            i.key_pressed(egui::Key::ArrowDown),
                                            i.key_pressed(egui::Key::ArrowUp),
                                            i.key_pressed(egui::Key::Tab),
                                            i.key_pressed(egui::Key::Escape),
                                            i.key_pressed(egui::Key::Enter),
                                        )
                                    });
                                    if esc {
                                        state.ntp_suggest_open = false;
                                        state.ntp_suggest_selected = None;
                                    }
                                    if count > 0 {
                                        if down {
                                            state.ntp_suggest_selected = Some(match state.ntp_suggest_selected {
                                                None => 0,
                                                Some(i) => (i + 1).min(count - 1),
                                            });
                                        }
                                        if up {
                                            state.ntp_suggest_selected = Some(match state.ntp_suggest_selected {
                                                None => count - 1,
                                                Some(0) => 0,
                                                Some(i) => i - 1,
                                            });
                                        }
                                        if tab {
                                            let pick = state.ntp_suggest_selected.unwrap_or(0).min(count - 1);
                                            state.ntp_search = ntp_items[pick].1.clone();
                                            state.ntp_suggest_selected = None;
                                            edit.request_focus();
                                            ui.input_mut(|i| {
                                                i.consume_key(egui::Modifiers::NONE, egui::Key::Tab);
                                            });
                                        }
                                    }
                                    if enter {
                                        if let Some(i) = state.ntp_suggest_selected {
                                            if let Some((_, val, _)) = ntp_items.get(i) {
                                                state.ntp_search = val.clone();
                                            }
                                        }
                                        ntp_submitted = true;
                                    }
                                }
                                if edit.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                {
                                    ntp_submitted = true;
                                }
                                let go_clicked = ui
                                    .add(
                                        egui::Button::new(icons::text(
                                            icons::ARROW_RIGHT,
                                            16.0,
                                            t.accent_ink(),
                                        ))
                                        .fill(t.accent())
                                        .stroke(Stroke::NONE)
                                        .corner_radius(shape.corner(10))
                                        .min_size(egui::vec2(34.0, 30.0)),
                                    )
                                    .on_hover_text("Go")
                                    .clicked();
                                if (ntp_submitted || go_clicked) && !state.ntp_search.trim().is_empty() {
                                    let q = std::mem::take(&mut state.ntp_search);
                                    state.ntp_suggestions.clear();
                                    state.ntp_suggest_open = false;
                                    state.ntp_suggest_selected = None;
                                    actions.push(PageAction::Search(q));
                                }
                            });
                        })
                        .response;
                    let _ = resp;
                });

                // New Tab autocomplete dropdown.
                if state.ntp_suggest_open && !ntp_items.is_empty() {
                    let mut picked: Option<String> = None;
                    let mut popup_hovered = false;
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.add_space(pad);
                        let frame_resp = egui::Frame::NONE
                            .fill(t.card())
                            .stroke(Stroke::new(1.0_f32, t.border()))
                            .corner_radius(shape.corner(14))
                            .inner_margin(Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                let row_w = (field_w - 22.0).max(200.0);
                                ui.vertical(|ui| {
                                    ui.set_width(row_w);
                                    for (i, (label, value, is_bm)) in ntp_items.iter().enumerate() {
                                        let (rect, resp) = ui.allocate_exact_size(
                                            egui::vec2(row_w, 32.0),
                                            Sense::click(),
                                        );
                                        let is_sel = state.ntp_suggest_selected == Some(i);
                                        if is_sel || resp.hovered() {
                                            ui.painter().rect_filled(
                                                rect,
                                                shape.corner(8),
                                                t.hover(),
                                            );
                                        }
                                        ui.painter().text(
                                            egui::pos2(rect.left() + 14.0, rect.center().y),
                                            egui::Align2::CENTER_CENTER,
                                            if *is_bm { icons::BOOKMARK } else { icons::SEARCH },
                                            icons::font(13.0),
                                            if is_sel { t.accent() } else { t.muted() },
                                        );
                                        let txt: String = label.chars().take(64).collect();
                                        ui.painter().text(
                                            egui::pos2(rect.left() + 32.0, rect.center().y),
                                            egui::Align2::LEFT_CENTER,
                                            txt,
                                            FontId::proportional(13.0),
                                            t.ink(),
                                        );
                                        if resp.clicked() {
                                            picked = Some(value.clone());
                                        }
                                    }
                                });
                            })
                            .response;
                        popup_hovered = frame_resp.hovered();
                    });
                    if let Some(q) = picked {
                        state.ntp_search.clear();
                        state.ntp_suggestions.clear();
                        state.ntp_suggest_open = false;
                        state.ntp_suggest_selected = None;
                        actions.push(PageAction::Search(q));
                    } else if !ntp_has_focus && !popup_hovered && ui.input(|i| i.pointer.any_released()) {
                        state.ntp_suggest_open = false;
                    }
                }

                ui.add_space(20.0);

                // Quick theme & shape strip: pick any colour theme right on the start screen.
                render_quick_appearance(ui, t, shape, actions);

                ui.add_space(28.0);

                // Shortcuts row.
                render_shortcut_section(ui, t, shape, bookmarks, favicons, actions);

                ui.add_space(24.0);

                // Shield ledger strip (unslop: numbers + quiet labels only, tabular mono,
                // accent reserved for the single primary metric).
                egui::Frame::NONE
                    .fill(t.card())
                    .stroke(Stroke::new(1.0_f32, t.border()))
                    .corner_radius(shape.corner(14))
                    .inner_margin(Margin::symmetric(8, 16))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let metrics: [(String, String, bool); 4] = [
                            (snap.blocked.to_string(), tr("Trackers & ads blocked"), true),
                            (format_bytes(snap.estimated_bytes_saved), tr("Bandwidth saved"), false),
                            (format_duration_ms(snap.estimated_ms_saved), tr("Time saved"), false),
                            (snap.rule_lines.to_string(), tr("Active filter rules"), false),
                        ];
                        ui.columns(4, |cols| {
                            for (i, col) in cols.iter_mut().enumerate() {
                                let (value, label, accent) = &metrics[i];
                                col.vertical_centered(|ui| {
                                    ui.label(
                                        RichText::new(value)
                                            .font(FontId::monospace(22.0))
                                            .color(if *accent { t.accent() } else { t.ink() }),
                                    );
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(label.as_str())
                                            .size(11.5)
                                            .color(t.muted()),
                                    );
                                });
                            }
                        });
                    });

                ui.add_space(24.0);

                // Keyboard hints.
                ui.vertical_centered(|ui| {
                    ui.horizontal(|ui| {
                        let hints = [
                            ("Ctrl T", "New tab"),
                            ("Ctrl L", "Address bar"),
                            ("Ctrl K", "Switch tabs"),
                            ("F12", "DevTools"),
                        ];
                        // Approximate width so the row sits centred.
                        let approx = 4.0 * 132.0 - 14.0;
                        let pad = ((ui.available_width() - approx) * 0.5).max(0.0);
                        ui.add_space(pad);
                        for (key, what) in hints {
                            kbd(ui, t, shape, key);
                            ui.add_space(2.0);
                            ui.label(RichText::new(what).size(11.5).color(t.secondary()));
                            ui.add_space(14.0);
                        }
                    });
                });

                ui.add_space(26.0);

                ui.vertical_centered(|ui| {
                    let mode = if shield.config().enabled {
                        tr("Shield on")
                    } else {
                        tr("Shield off")
                    };
                    ui.label(
                        RichText::new(format!(
                            "Bold {}  ·  Rust shell  ·  WebView2 page engine  ·  {mode}{}",
                            env!("CARGO_PKG_VERSION"),
                            if is_private { "  ·  Private" } else { "" }
                        ))
                        .size(11.0)
                        .color(t.muted()),
                    );
                });
            });
            ui.add_space(48.0);
        });
}

// ---------------------------------------------------------------------------
// Compact appearance switcher shown on the New Tab: ten two-tone theme
/// swatches and three shape buttons, so themes are one click away.
fn render_quick_appearance(
    ui: &mut egui::Ui,
    t: Theme,
    shape: ShapeStyle,
    actions: &mut Vec<PageAction>,
) {
    let sw = 20.0_f32;
    let dot_gap = 7.0_f32;
    let theme_count = Theme::ALL.len() as f32;
    let shape_w = 26.0_f32;
    let shape_gap = 5.0_f32;
    let total = theme_count * sw
        + (theme_count - 1.0) * dot_gap
        + 26.0
        + ShapeStyle::ALL.len() as f32 * (shape_w + shape_gap);
    ui.horizontal(|ui| {
        let pad = ((ui.available_width() - total) * 0.5).max(0.0);
        ui.add_space(pad);
        ui.spacing_mut().item_spacing = egui::vec2(0.0, 0.0);
        for variant in Theme::ALL {
            let p = variant.palette();
            let selected = variant == t;
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(sw, sw), Sense::click());
            let painter = ui.painter();
            let hovered = resp.hovered();
            let center = rect.center();
            if selected {
                painter.circle_stroke(
                    center,
                    sw * 0.5 + 2.5,
                    Stroke::new(1.5_f32, t.accent()),
                );
            } else if hovered {
                painter.circle_stroke(
                    center,
                    sw * 0.5 + 2.5,
                    Stroke::new(1.0_f32, t.strong_border()),
                );
            }
            painter.circle_filled(center, sw * 0.5, p.bg);
            painter.circle_stroke(
                center,
                sw * 0.5 - 0.5,
                Stroke::new(1.0_f32, p.strong_border),
            );
            // Two-tone signature: theme surface with an accent core.
            painter.circle_filled(center, sw * 0.27, p.accent);
            if resp
                .on_hover_text(format!("{} — {}", variant.label(), variant.hint()))
                .clicked()
                && !selected
            {
                actions.push(PageAction::SetTheme(variant));
            }
            ui.add_space(dot_gap);
        }
        ui.add_space(26.0 - dot_gap);
        // Thin vertical divider.
        let (divider, _) = ui.allocate_exact_size(egui::vec2(1.0, 20.0), Sense::hover());
        ui.painter().rect_filled(divider, CornerRadius::same(1), t.border());
        ui.add_space(12.0);
        for variant in ShapeStyle::ALL {
            let selected = variant == shape;
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(shape_w, shape_w), Sense::click());
            let hovered = resp.hovered();
            let painter = ui.painter();
            let fill = if selected {
                t.accent_soft()
            } else if hovered {
                t.hover()
            } else {
                t.raised()
            };
            let border = if selected {
                t.accent()
            } else if hovered {
                t.strong_border()
            } else {
                t.border()
            };
            let radius = match variant {
                ShapeStyle::Rounded => CornerRadius::same(8),
                ShapeStyle::Pill => CornerRadius::same(13),
                ShapeStyle::Sharp => CornerRadius::same(2),
            };
            painter.rect_filled(rect, radius, fill);
            painter.rect_stroke(rect, radius, Stroke::new(1.0_f32, border), StrokeKind::Inside);
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                variant.glyph(),
                icons::font(12.0),
                if selected { t.accent() } else { t.secondary() },
            );
            if resp
                .on_hover_text(format!("{} shape — {}", variant.label(), variant.hint()))
                .clicked()
                && !selected
            {
                actions.push(PageAction::SetShape(variant));
            }
            ui.add_space(shape_gap);
        }
    });
}

fn render_shortcut_section(
    ui: &mut egui::Ui,
    t: Theme,
    shape: ShapeStyle,
    bookmarks: &[Bookmark],
    favicons: &HashMap<String, egui::TextureHandle>,
    actions: &mut Vec<PageAction>,
) {
    row(ui, |ui| {
        ui.label(RichText::new(tr("Shortcuts")).strong().size(13.0).color(t.ink()));
        // The trailing "Manage" action sits at the far end of the row on both
        // directions: far right in LTR, far left in RTL.
        let trailing = if rtl_active() {
            egui::Layout::left_to_right(egui::Align::Center)
        } else {
            egui::Layout::right_to_left(egui::Align::Center)
        };
        ui.with_layout(trailing, |ui| {
            let manage = ui
                .add(
                    egui::Button::new(
                        RichText::new(tr("Manage")).size(11.5).color(t.secondary()),
                    )
                    .frame(false),
                )
                .on_hover_text(tr("Open Bookmarks"));
            if manage.clicked() {
                actions.push(PageAction::Navigate(BOOKMARKS_URL.to_string()));
            }
        });
    });
    ui.add_space(10.0);

    // Frequently visited sites first, then the user's own bookmarks, then
    // internal pages if there is room. "Manage" opens Bookmarks to edit them.
    let mut links: Vec<(String, String)> = Vec::new();
    let predefined = [
        ("Google", GOOGLE_URL),
        ("DuckDuckGo", DUCKDUCKGO_URL),
        ("YouTube", YOUTUBE_URL),
        ("GitHub", GITHUB_URL),
        ("Reddit", REDDIT_URL),
        ("Amazon", AMAZON_URL),
    ];
    for (title, url) in predefined {
        links.push((title.to_string(), url.to_string()));
    }
    for b in bookmarks.iter().filter(|b| !b.url.starts_with("bold://")) {
        if links.len() >= 12 {
            break;
        }
        if !links.iter().any(|(_, u)| u == &b.url) {
            links.push((b.title.clone(), b.url.clone()));
        }
    }
    let defaults = [
        (tr("Bookmarks"), BOOKMARKS_URL),
        (tr("History"), HISTORY_URL),
        (tr("Downloads"), DOWNLOADS_URL),
        (tr("Settings"), SETTINGS_URL),
    ];
    for (title, url) in defaults {
        if links.len() >= 12 {
            break;
        }
        if !links.iter().any(|(_, u)| u == url) {
            links.push((title.to_string(), url.to_string()));
        }
    }

    let avail = ui.available_width();
    let cols = if avail >= 640.0 { 6 } else { 3 };
    let gap = 10.0_f32;
    let cell_w = ((avail - gap * (cols as f32 - 1.0)) / cols as f32).floor().max(84.0);
    let rows = (links.len() + cols - 1) / cols;
    for row in 0..rows {
        ui.horizontal(|ui| {
            for c in 0..cols {
                let idx = row * cols + c;
                let Some((title, url)) = links.get(idx) else {
                    continue;
                };
                let (rect, resp) = ui.allocate_exact_size(
                    egui::vec2(cell_w, 86.0),
                    Sense::click(),
                );
                let hovered = resp.hovered();
                // Smooth hover transition: quiet surface + hairline shift (unslop: no jump).
                let hov = ui.ctx().animate_bool_with_time(
                    resp.id.with("shortcut_hover"),
                    hovered,
                    0.14,
                );
                let bg = mix(t.card(), t.raised(), hov);
                let border = mix(t.border(), t.strong_border(), hov);
                let painter = ui.painter();
                painter.rect_filled(rect, shape.corner(12), bg);
                painter.rect_stroke(
                    rect,
                    shape.corner(12),
                    Stroke::new(1.0_f32, border),
                    StrokeKind::Inside,
                );
                // Icon chip: nested radius (12 - 4 = 8), real site favicon or Lucide fallback.
                let chip = Rect::from_center_size(
                    egui::pos2(rect.center().x, rect.top() + 30.0),
                    egui::vec2(32.0, 32.0),
                );
                painter.rect_filled(chip, shape.corner(8), mix(t.raised(), t.hover(), hov));
                let favicon = url_host(url).and_then(|h| favicons.get(&h));
                if let Some(tex) = favicon {
                    let icon_rect = Rect::from_center_size(chip.center(), egui::vec2(20.0, 20.0));
                    painter.image(
                        tex.id(),
                        icon_rect,
                        Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        Color32::WHITE,
                    );
                } else {
                    painter.text(
                        chip.center(),
                        egui::Align2::CENTER_CENTER,
                        shortcut_glyph_for(url),
                        icons::font(16.0),
                        mix(t.secondary(), t.accent(), hov),
                    );
                }
                // Label.
                let max_chars = (cell_w / 8.2).floor().max(6.0) as usize;
                let mut label: String = title.chars().take(max_chars).collect();
                if label.trim().is_empty() {
                    label = url.clone();
                }
                painter.text(
                    egui::pos2(rect.center().x, rect.bottom() - 20.0),
                    egui::Align2::CENTER_CENTER,
                    label,
                    FontId::proportional(12.0),
                    mix(t.secondary(), t.ink(), hov),
                );
                if resp.on_hover_text(url).clicked() {
                    actions.push(PageAction::Navigate(url.clone()));
                }
                ui.add_space(gap);
            }
        });
        if row + 1 < rows {
            ui.add_space(gap);
        }
    }
}

// ---------------------------------------------------------------------------
// Bookmarks
// ---------------------------------------------------------------------------

/// Renders the Bookmarks Manager with folder filtering, CRUD, and Netscape HTML import/export.
pub fn render_bookmarks(
    ui: &mut egui::Ui,
    theme: Theme,
    shape: ShapeStyle,
    state: &mut InternalPagesState,
    bookmarks: &[Bookmark],
    folders: &[String],
    actions: &mut Vec<PageAction>,
) {
    let t = theme;
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.add_space(24.0);
        centered_column(ui, 900.0, |ui| {
            page_header(ui, t, icons::BOOKMARK, "Bookmarks", "Saved places, folders and Netscape HTML import/export.");
            ui.add_space(16.0);

            card_frame(ui, t, shape, |ui| {
                card_title(ui, t, icons::PLUS, "Add bookmark");
                ui.horizontal_wrapped(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut state.new_bm_title).hint_text("Title").desired_width(180.0));
                    ui.add(egui::TextEdit::singleline(&mut state.new_bm_url).hint_text("https://...").desired_width(260.0));
                    ui.add(egui::TextEdit::singleline(&mut state.new_bm_folder).hint_text("Folder").desired_width(140.0));
                    if ui.button("Save").clicked() && !state.new_bm_url.trim().is_empty() {
                        actions.push(PageAction::AddBookmark {
                            title: std::mem::take(&mut state.new_bm_title),
                            url: std::mem::take(&mut state.new_bm_url),
                            folder: if state.new_bm_folder.trim().is_empty() {
                                DEFAULT_FOLDER.to_string()
                            } else {
                                state.new_bm_folder.clone()
                            },
                        });
                    }
                });
            });

            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .selectable_label(state.bookmark_folder_filter.is_empty(), "All folders")
                    .clicked()
                {
                    state.bookmark_folder_filter.clear();
                }
                for folder in folders {
                    let selected = state.bookmark_folder_filter == *folder;
                    if ui.selectable_label(selected, folder).clicked() {
                        state.bookmark_folder_filter = folder.clone();
                    }
                }
            });
            ui.add_space(10.0);

            card_frame(ui, t, shape, |ui| {
                let visible: Vec<&Bookmark> = bookmarks
                    .iter()
                    .filter(|b| {
                        state.bookmark_folder_filter.is_empty()
                            || b.folder == state.bookmark_folder_filter
                    })
                    .collect();
                if visible.is_empty() {
                    ui.label(RichText::new(tr("No bookmarks saved yet.")).color(t.muted()));
                } else {
                    for bm in visible {
                        ui.horizontal(|ui| {
                            // Always render the Delete button first on the right so long
                            // titles/URLs can NEVER push it off-screen.
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .add(
                                        egui::Button::new(icons::text(
                                            icons::TRASH_2,
                                            14.5,
                                            t.danger_color(),
                                        ))
                                        .frame(false),
                                    )
                                    .on_hover_text("Delete / حذف")
                                    .clicked()
                                {
                                    actions.push(PageAction::DeleteBookmark(bm.id));
                                }
                                ui.label(RichText::new(&bm.folder).size(11.0).color(t.secondary()));
                                ui.with_layout(
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        icon(ui, icons::GLOBE, 14.0, t.muted());
                                        let short_title: String = if bm.title.chars().count() > 48 {
                                            format!("{}…", bm.title.chars().take(48).collect::<String>())
                                        } else {
                                            bm.title.clone()
                                        };
                                        let short_url: String = if bm.url.chars().count() > 52 {
                                            format!("{}…", bm.url.chars().take(52).collect::<String>())
                                        } else {
                                            bm.url.clone()
                                        };
                                        let shaped_title = crate::arabic::shape_line(&short_title);
                                        if ui
                                            .link(RichText::new(shaped_title).strong())
                                            .on_hover_text(&bm.title)
                                            .clicked()
                                        {
                                            actions.push(PageAction::Navigate(bm.url.clone()));
                                        }
                                        ui.label(
                                            RichText::new(short_url).size(11.5).color(t.muted()),
                                        )
                                        .on_hover_text(&bm.url);
                                    },
                                );
                            });
                        });
                        ui.separator();
                    }
                }
            });

            ui.add_space(12.0);
            card_frame(ui, t, shape, |ui| {
                card_title(ui, t, icons::FILE_UP, "Import / Export (Netscape HTML)");
                ui.add(
                    egui::TextEdit::multiline(&mut state.bm_import_text)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .hint_text("Paste Netscape bookmarks HTML here to import..."),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("Import HTML").clicked() && !state.bm_import_text.trim().is_empty() {
                        let html = std::mem::take(&mut state.bm_import_text);
                        actions.push(PageAction::ImportBookmarksHtml(html));
                    }
                    if ui.button("Export HTML").clicked() {
                        actions.push(PageAction::ExportBookmarksHtml);
                    }
                    if !state.bm_export_preview.is_empty() {
                        ui.add_space(6.0);
                        ui.label(RichText::new("Exported HTML (select & copy):").size(11.5).color(t.muted()));
                        ui.add(
                            egui::TextEdit::multiline(&mut state.bm_export_preview)
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(6)
                                .desired_width(f32::INFINITY),
                        );
                    }
                });
                ui.add_space(28.0);
            });
        });
    });
}

fn page_header(ui: &mut egui::Ui, t: Theme, glyph: &str, title: impl AsRef<str>, subtitle: impl AsRef<str>) {
    let title = title.as_ref();
    let subtitle = subtitle.as_ref();
    row(ui, |ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(40.0, 40.0), Sense::hover());
        ui.painter().rect_filled(r, CornerRadius::same(12), t.card());
        ui.painter().rect_stroke(
            r,
            CornerRadius::same(12),
            Stroke::new(1.0_f32, t.border()),
            StrokeKind::Inside,
        );
        ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, glyph, icons::font(19.0), t.accent());
        ui.add_space(6.0);
        if rtl_active() {
            ui.with_layout(egui::Layout::top_down(egui::Align::Max), |ui| {
                ui.label(RichText::new(title).size(23.0).strong().color(t.ink()));
                ui.label(RichText::new(subtitle).size(12.0).color(t.muted()));
            });
        } else {
            ui.vertical(|ui| {
                ui.label(RichText::new(title).size(23.0).strong().color(t.ink()));
                ui.label(RichText::new(subtitle).size(12.0).color(t.muted()));
            });
        }
    });
}

// ---------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------

/// Renders searchable browsing history and Clear Browsing Data controls.
pub fn render_history(
    ui: &mut egui::Ui,
    theme: Theme,
    shape: ShapeStyle,
    is_private: bool,
    state: &mut InternalPagesState,
    entries: &[HistoryEntry],
    actions: &mut Vec<PageAction>,
) {
    let t = theme;
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.add_space(24.0);
        centered_column(ui, 900.0, |ui| {
            page_header(ui, t, icons::HISTORY, "History", "Everything you have visited, searchable and easy to clear.");
            if is_private {
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Private mode: history lives in RAM only and vanishes when closed.")
                        .color(t.private_ink()),
                );
            }
            ui.add_space(16.0);

            ui.horizontal(|ui| {
                icon(ui, icons::SEARCH, 15.0, t.muted());
                ui.add(
                    egui::TextEdit::singleline(&mut state.history_query)
                        .desired_width(340.0)
                        .hint_text("Search history by title or URL..."),
                );
            });
            ui.add_space(12.0);

            card_frame(ui, t, shape, |ui| {
                card_title(ui, t, icons::TRASH_2, "Clear browsing data");
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut state.clear_history, "History");
                    ui.checkbox(&mut state.clear_downloads, "Downloads");
                    ui.checkbox(&mut state.clear_permissions, "Permissions");
                    ui.checkbox(&mut state.clear_cookies, "Cookies");
                    let ranges = ["All time", "Older than 1 hour", "Older than 24 hours", "Older than 7 days"];
                    egui::ComboBox::from_id_salt("clear_range")
                        .selected_text(ranges[state.clear_range_idx])
                        .show_ui(ui, |ui| {
                            for (i, label) in ranges.iter().enumerate() {
                                ui.selectable_value(&mut state.clear_range_idx, i, *label);
                            }
                        });
                    if ui.button("Clear data").clicked() {
                        let older_than_secs = match state.clear_range_idx {
                            1 => Some(3600),
                            2 => Some(86_400),
                            3 => Some(7 * 86_400),
                            _ => None,
                        };
                        actions.push(PageAction::ClearBrowsingData {
                            history: state.clear_history,
                            downloads: state.clear_downloads,
                            permissions: state.clear_permissions,
                            cookies: state.clear_cookies,
                            older_than_secs,
                        });
                    }
                });
            });

            ui.add_space(12.0);
            card_frame(ui, t, shape, |ui| {
                if entries.is_empty() {
                    ui.label(RichText::new("No matching history entries.").color(t.muted()));
                } else {
                    for entry in entries {
                        ui.horizontal(|ui| {
                            icon(ui, icons::CLOCK, 13.0, t.muted());
                            let label = if entry.title.trim().is_empty() {
                                &entry.url
                            } else {
                                &entry.title
                            };
                            if ui.link(label).clicked() {
                                actions.push(PageAction::Navigate(entry.url.clone()));
                            }
                            ui.label(RichText::new(&entry.host).size(11.5).color(t.muted()));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .add(egui::Button::new(icons::text(icons::X, 13.0, t.muted())).frame(false))
                                    .on_hover_text("Remove")
                                    .clicked()
                                {
                                    actions.push(PageAction::DeleteHistoryUrl(entry.url.clone()));
                                }
                                ui.label(
                                    RichText::new(format!("{} visits", entry.visits))
                                        .size(11.0)
                                        .color(t.secondary()),
                                );
                            });
                        });
                        ui.separator();
                    }
                }
            });
            ui.add_space(28.0);
        });
    });
}

// ---------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------

/// Renders the Downloads Manager with live progress bars and SHA-256 verification hashes.
pub fn render_downloads(
    ui: &mut egui::Ui,
    theme: Theme,
    shape: ShapeStyle,
    state: &mut InternalPagesState,
    downloads: &[DownloadRecord],
    actions: &mut Vec<PageAction>,
) {
    let t = theme;
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.add_space(24.0);
        centered_column(ui, 900.0, |ui| {
            page_header(ui, t, icons::DOWNLOAD, "Downloads", "Files fetched by Bold with pause, resume and SHA-256 verification.");
            ui.add_space(16.0);

            card_frame(ui, t, shape, |ui| {
                ui.horizontal(|ui| {
                    icon(ui, icons::PLUS, 15.0, t.muted());
                    ui.add(
                        egui::TextEdit::singleline(&mut state.download_url_input)
                            .desired_width(460.0)
                            .hint_text("https://example.com/file.zip"),
                    );
                    if ui.button("Download URL").clicked() && !state.download_url_input.trim().is_empty() {
                        let url = std::mem::take(&mut state.download_url_input);
                        actions.push(PageAction::StartDownload(url));
                    }
                });
            });
            ui.add_space(12.0);

            if downloads.is_empty() {
                card_frame(ui, t, shape, |ui| {
                    ui.label(RichText::new("No downloads yet.").color(t.muted()));
                });
            } else {
                for dl in downloads {
                    card_frame(ui, t, shape, |ui| {
                        ui.horizontal(|ui| {
                            icon(ui, icons::FILE_DOWN, 16.0, t.secondary());
                            ui.label(RichText::new(&dl.file_name).strong().size(13.5));
                            ui.label(RichText::new(dl.status.label()).size(11.5).color(match dl.status {
                                DownloadStatus::Completed => t.ok_color(),
                                DownloadStatus::Failed | DownloadStatus::Cancelled => t.danger_color(),
                                DownloadStatus::Paused => t.warn_color(),
                                DownloadStatus::InProgress => t.accent(),
                            }));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if dl.status.is_active() {
                                    if ui.button("Cancel").clicked() {
                                        actions.push(PageAction::CancelDownload(dl.id));
                                    }
                                    let label = if dl.status == DownloadStatus::Paused {
                                        "Resume"
                                    } else {
                                        "Pause"
                                    };
                                    if ui.button(label).clicked() {
                                        actions.push(PageAction::TogglePauseDownload(dl.id));
                                    }
                                } else {
                                    if ui.button(tr("Remove")).clicked() {
                                        actions.push(PageAction::RemoveDownload(dl.id));
                                    }
                                    if dl.status == DownloadStatus::Completed && !dl.path.is_empty() {
                                        if ui.button("Folder").clicked() {
                                            #[cfg(target_os = "windows")]
                                            let _ = std::process::Command::new("explorer.exe")
                                                .arg(format!("/select,{}", dl.path))
                                                .spawn();
                                        }
                                    }
                                }
                            });
                        });
                        if dl.total_bytes > 0 {
                            ui.add_space(4.0);
                            ui.add(egui::ProgressBar::new(dl.progress()).show_percentage());
                        }
                        ui.label(
                            RichText::new(format!(
                                "{} / {}  •  {}",
                                format_bytes(dl.received_bytes),
                                if dl.total_bytes > 0 {
                                    format_bytes(dl.total_bytes)
                                } else {
                                    "unknown size".to_string()
                                },
                                dl.path
                            ))
                            .size(11.5)
                            .color(t.muted()),
                        );
                        if let Some(sha) = &dl.sha256 {
                            ui.label(
                                RichText::new(format!("SHA-256: {sha}"))
                                    .monospace()
                                    .size(11.0)
                                    .color(t.ok_color()),
                            );
                        }
                        if let Some(err) = &dl.error {
                            ui.label(RichText::new(err).size(11.5).color(t.danger_color()));
                        }
                    });
                    ui.add_space(8.0);
                }
            }
            ui.add_space(28.0);
        });
    });
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/// Renders Settings: appearance (theme swatches + shape picker), network,
/// Shields, permissions, storage and shortcuts.
#[allow(clippy::too_many_arguments)]
pub fn render_settings(
    ui: &mut egui::Ui,
    theme: Theme,
    shape: ShapeStyle,
    _is_private: bool,
    prefs: &mut BrowserPreferences,
    state: &mut InternalPagesState,
    shield: &Shield,
    _store: &Store,
    status_banner: &str,
    actions: &mut Vec<PageAction>,
) {
    let t = theme;
    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.add_space(24.0);
        centered_column(ui, 900.0, |ui| {
            page_header(ui, t, icons::SETTINGS, tr("Settings"), tr("Themes, shapes, privacy and network — tuned to your taste."));
            if !status_banner.is_empty() {
                ui.add_space(6.0);
                ui.label(RichText::new(status_banner).size(12.0).color(t.accent()));
            }
            ui.add_space(12.0);

            // Settings quick-search with autocomplete suggestions.
            const SETTING_SUGGESTIONS: &[(&str, &str)] = &[
                ("Theme", "appearance"),
                ("Shape", "appearance"),
                ("Search engine", "appearance"),
                ("Language / العربية", "appearance"),
                ("New Tab background", "appearance"),
                ("Liquid Glass", "appearance"),
                ("Full Fingerprint Protection", "appearance"),
                ("HTTPS-Only", "network"),
                ("HTTP/3", "network"),
                ("DNS-over-HTTPS", "network"),
                ("Bold Shield", "shield"),
                ("Filter Lists", "shield"),
                ("WebRTC", "shield"),
                ("Cookies", "shield"),
                ("Chrome Extensions / إضافات كروم", "extensions"),
                ("Saved Passwords / كلمات المرور", "passwords"),
                ("Updates", "updates"),
                ("GitHub repository", "updates"),
                ("About Bold", "about"),
                ("Discord", "about"),
            ];
            let mut settings_search_focused = false;
            egui::Frame::NONE
                .fill(t.card())
                .stroke(Stroke::new(1.0_f32, t.border()))
                .corner_radius(shape.corner(12))
                .inner_margin(Margin::symmetric(12, 6))
                .show(ui, |ui| {
                    row(ui, |ui| {
                        icon(ui, icons::SEARCH, 15.0, t.muted());
                        let edit = ui.add(
                            egui::TextEdit::singleline(&mut state.settings_search)
                                .frame(egui::Frame::new())
                                .desired_width((ui.available_width() - 48.0).max(160.0))
                                .hint_text(
                                    RichText::new(tr("Search settings..."))
                                        .size(13.0)
                                        .color(t.muted()),
                                ),
                        );
                        settings_search_focused = edit.has_focus();
                        if edit.changed() || settings_search_focused {
                            state.settings_suggest_open = !state.settings_search.trim().is_empty();
                        }
                        if !state.settings_search.is_empty()
                            && ui
                                .add(egui::Button::new(icons::text(icons::X, 13.0, t.muted())).frame(false))
                                .clicked()
                        {
                            state.settings_search.clear();
                            state.settings_suggest_open = false;
                        }
                    });
                });
            let sq = state.settings_search.trim().to_lowercase();
            if state.settings_suggest_open && !sq.is_empty() {
                let matches: Vec<(&str, &str)> = SETTING_SUGGESTIONS
                    .iter()
                    .copied()
                    .filter(|(label, sec)| {
                        let l = label.to_lowercase();
                        (l.contains(&sq) || sec.contains(&sq)) && l != sq
                    })
                    .take(5)
                    .collect();
                if !matches.is_empty() {
                    ui.add_space(4.0);
                    let mut picked_setting: Option<String> = None;
                    let frame_resp = egui::Frame::NONE
                        .fill(t.card())
                        .stroke(Stroke::new(1.0_f32, t.border()))
                        .corner_radius(shape.corner(10))
                        .inner_margin(Margin::symmetric(8, 4))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            for (label, _) in matches {
                                let (rect, resp) = ui.allocate_exact_size(
                                    egui::vec2(ui.available_width(), 28.0),
                                    Sense::click(),
                                );
                                if resp.hovered() {
                                    ui.painter().rect_filled(rect, shape.corner(6), t.hover());
                                }
                                ui.painter().text(
                                    egui::pos2(rect.left() + 10.0, rect.center().y),
                                    egui::Align2::LEFT_CENTER,
                                    label,
                                    FontId::proportional(12.5),
                                    t.ink(),
                                );
                                if resp.clicked() {
                                    picked_setting = Some(label.to_string());
                                }
                            }
                        })
                        .response;
                    let popup_hov = frame_resp.hovered();
                    if let Some(p) = picked_setting {
                        state.settings_search = p;
                        state.settings_suggest_open = false;
                    } else if !settings_search_focused && !popup_hov && ui.input(|i| i.pointer.any_released()) {
                        state.settings_suggest_open = false;
                    }
                }
            }
            let section_matches = |keywords: &str| -> bool {
                sq.is_empty() || keywords.contains(&sq)
            };
            ui.add_space(12.0);

            // Appearance.
            if section_matches("appearance theme shape search engine bookmarks bar language arabic english background aurora liquid glass fingerprint restore session المظهر الثيم الشكل اللغة الخلفية الزجاج البصمة") {
            card_frame(ui, t, shape, |ui| {
                card_title(ui, t, icons::PALETTE, tr("Appearance"));
                micro_label(ui, t, tr("Theme"));
                ui.add_space(6.0);
                theme_swatch_grid(ui, t, shape, prefs, actions);
                ui.add_space(16.0);
                micro_label(ui, t, tr("Shape"));
                ui.add_space(6.0);
                shape_picker(ui, t, shape, prefs, actions);
                ui.add_space(16.0);
                let prev_engine = prefs.search_engine.clone();
                row(ui, |ui| {
                    micro_label(ui, t, tr("Search engine"));
                    egui::ComboBox::from_id_salt("search_engine_combo")
                        .selected_text(prefs.search_engine.label())
                        .show_ui(ui, |ui| {
                            for eng in SearchEngine::BUILTIN {
                                let label = eng.label().to_string();
                                ui.selectable_value(&mut prefs.search_engine, eng, label);
                            }
                        });
                });
                if prefs.search_engine != prev_engine {
                    actions.push(PageAction::SavePreferences);
                }
                ui.add_space(4.0);
                if ui.checkbox(&mut prefs.show_bookmarks_bar, tr("Show bookmarks bar")).changed() {
                    actions.push(PageAction::SavePreferences);
                }
                ui.add_space(10.0);
                row(ui, |ui| {
                    micro_label(ui, t, tr("Language"));
                    egui::ComboBox::from_id_salt("language_combo")
                        .selected_text(prefs.language.label())
                        .show_ui(ui, |ui| {
                            for lang in Language::ALL {
                                ui.selectable_value(&mut prefs.language, lang, lang.label());
                            }
                        });
                });
                ui.add_space(14.0);
                micro_label(ui, t, tr("New Tab background"));
                ui.label(
                    RichText::new(tr("Bold artwork is applied automatically. Pick your own image or paste a path."))
                        .size(11.5)
                        .color(t.muted()),
                );
                ui.add_space(6.0);
                if state.background_path_input.is_empty() {
                    if let Some(p) = &prefs.background_image {
                        state.background_path_input = p.clone();
                    }
                }
                row(ui, |ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.background_path_input)
                            .hint_text(tr("Path to an image (PNG, JPG, WebP...)"))
                            .desired_width(340.0),
                    );
                    if ui.button(tr("Apply")).clicked() {
                        let p = state.background_path_input.trim().to_string();
                        prefs.background_image = if p.is_empty() { None } else { Some(p) };
                        actions.push(PageAction::Reload);
                    }
                    if ui.button(tr("Change...")).clicked() {
                        actions.push(PageAction::OpenBackgroundImagePicker);
                    }
                    if ui.button(tr("Reset")).clicked() {
                        prefs.background_image = None;
                        state.background_path_input.clear();
                        actions.push(PageAction::Reload);
                    }
                });
                ui.add_space(12.0);
                ui.checkbox(&mut prefs.liquid_glass, tr("Liquid Glass: Glassmorphism with subtle transparency and borders"));
                let fp_changed = ui
                    .checkbox(
                        &mut prefs.fingerprint_protection,
                        tr("Full Fingerprint Protection (disable canvas/webgl/audio fingerprinting)"),
                    )
                    .changed();
                if fp_changed {
                    let mut cfg = shield.config();
                    cfg.fingerprint_hardening = prefs.fingerprint_protection;
                    cfg.block_webrtc = prefs.fingerprint_protection;
                    shield.set_config(cfg);
                    actions.push(PageAction::Reload);
                }
                if ui.checkbox(&mut prefs.restore_session, tr("Restore previous tabs on startup")).changed() {
                    actions.push(PageAction::SavePreferences);
                }
                ui.add_space(10.0);
                row(ui, |ui| {
                    micro_label(ui, t, tr("Default browser"));
                    if ui.button(tr("Set Bold as default browser")).clicked() {
                        actions.push(PageAction::SetAsDefaultBrowser);
                    }
                });
            });

            ui.add_space(12.0);
            }

            // Network & Security.
            if section_matches("security networking https-only http/3 quic dns-over-https doh cloudflare quad9 google الأمان الشبكة") {
            card_frame(ui, t, shape, |ui| {
                card_title(ui, t, icons::LOCK, tr("Security & Networking"));
                ui.label(
                    RichText::new(tr("Web pages run in the system WebView2 engine; downloads and the shield engine use Rust."))
                        .size(11.5)
                        .color(t.muted()),
                );
                ui.add_space(6.0);
                let mut net_changed = false;
                net_changed |= ui
                    .checkbox(&mut prefs.https_only, tr("HTTPS-Only mode (auto-upgrade http:// addresses typed in Bold)"))
                    .changed();
                net_changed |= ui
                    .checkbox(&mut prefs.allow_http3, tr("Enable HTTP/3 (QUIC) for Bold's download engine"))
                    .changed();
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    micro_label(ui, t, tr("DNS-over-HTTPS"));
                    let choices = [
                        DohProvider::Cloudflare,
                        DohProvider::Quad9,
                        DohProvider::Google,
                        DohProvider::Off,
                    ];
                    for p in choices {
                        let selected = prefs.doh_provider == p;
                        if ui.selectable_label(selected, p.label()).clicked() {
                            prefs.doh_provider = p;
                            net_changed = true;
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.custom_doh_url)
                            .hint_text(tr("Custom DoH HTTPS endpoint"))
                            .desired_width(300.0),
                    );
                    if ui.button(tr("Use Custom")).clicked() && state.custom_doh_url.starts_with("https://") {
                        prefs.doh_provider = DohProvider::Custom(state.custom_doh_url.clone());
                        net_changed = true;
                    }
                });
                if net_changed {
                    actions.push(PageAction::ReconfigureNetwork);
                }
            });

            ui.add_space(12.0);
            }

            // Shields & Filter lists.
            if section_matches("bold shield filter lists ads trackers easylist easyprivacy tracking cookies storage fingerprint webrtc cname referrer الدرع التصفية الإعلانات البصمة") {
            card_frame(ui, t, shape, |ui| {
                card_title(ui, t, icons::SHIELD_CHECK, tr("Bold Shield & Filter Lists"));
                let mut cfg = shield.config();
                let mut changed = false;
                changed |= ui.checkbox(&mut cfg.enabled, tr("Bold Shield enabled globally")).changed();
                changed |= ui
                    .checkbox(&mut cfg.block_ads, tr("Block ads & trackers (EasyList + EasyPrivacy)"))
                    .changed();
                changed |= ui
                    .checkbox(&mut cfg.strip_tracking_params, tr("Strip tracking URL parameters (utm_*, fbclid, gclid)"))
                    .changed();
                changed |= ui.checkbox(&mut cfg.block_third_party_cookies, tr("Block third-party cookies")).changed();
                changed |= ui.checkbox(&mut cfg.partition_storage, tr("Partition cross-site storage")).changed();
                changed |= ui
                    .checkbox(&mut cfg.fingerprint_hardening, tr("Harden Canvas / WebGL / Audio / Navigator fingerprint"))
                    .changed();
                changed |= ui.checkbox(&mut cfg.block_webrtc, tr("Prevent WebRTC IP leaks")).changed();
                if cfg.fingerprint_hardening != prefs.fingerprint_protection {
                    prefs.fingerprint_protection = cfg.fingerprint_hardening;
                    actions.push(PageAction::Reload);
                }
                changed |= ui.checkbox(&mut cfg.cname_blocking, tr("Block CNAME-cloaked trackers")).changed();
                ui.horizontal_wrapped(|ui| {
                    micro_label(ui, t, tr("Referrer policy"));
                    for policy in ReferrerPolicy::ALL {
                        if ui.selectable_label(cfg.referrer == policy, policy.label()).clicked() {
                            cfg.referrer = policy;
                            changed = true;
                        }
                    }
                });
                if changed {
                    shield.set_config(cfg);
                }
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(tr("Update Filter Lists")).clicked() {
                        actions.push(PageAction::UpdateFilterLists);
                    }
                    if ui.button(tr("Clear All Cookies")).clicked() {
                        actions.push(PageAction::ClearAllCookies);
                    }
                    ui.label(
                        RichText::new(format!("{} {}", shield.snapshot().rule_lines, tr("rules loaded")))
                            .monospace()
                            .size(11.5)
                            .color(t.muted()),
                    );
                });
            });

            ui.add_space(12.0);
            }

            // Chrome Extensions.
            if section_matches("chrome extensions crx zip store addon plugin إضافات كروم متجر") {
                if !state.ext_loaded_once {
                    state.ext_loaded_once = true;
                    actions.push(PageAction::RefreshExtensions);
                }
                card_frame(ui, t, shape, |ui| {
                    card_title(ui, t, icons::LAYERS, tr("Chrome Extensions"));
                    ui.label(
                        RichText::new(tr("Install Chrome extensions directly from a Chrome Web Store link, 32-char ID, .crx/.zip file, or unpacked folder."))
                            .size(11.5)
                            .color(t.muted()),
                    );
                    ui.add_space(8.0);
                    row(ui, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.ext_input)
                                .hint_text(tr("Chrome Web Store URL, extension ID, or .crx / .zip / folder path"))
                                .desired_width(360.0),
                        );
                        if ui
                            .add_enabled(!state.ext_installing, egui::Button::new(tr("Install")))
                            .clicked()
                            && !state.ext_input.trim().is_empty()
                        {
                            let raw = state.ext_input.trim().to_string();
                            state.ext_installing = true;
                            state.ext_status = "Installing extension...".to_string();
                            actions.push(PageAction::InstallChromeExtension(raw));
                        }
                        if ui.button(tr("Browse .crx/.zip...")).clicked() {
                            actions.push(PageAction::PickChromeExtensionFile);
                        }
                    });
                    ui.add_space(6.0);
                    row(ui, |ui| {
                        if ui.button(tr("Chrome Web Store")).clicked() {
                            actions.push(PageAction::OpenInNewTab(
                                "https://chromewebstore.google.com/".to_string(),
                            ));
                        }
                        if ui.button(tr("Refresh")).clicked() {
                            actions.push(PageAction::RefreshExtensions);
                        }
                        if state.ext_installing {
                            ui.spinner();
                        }
                        if !state.ext_status.is_empty() {
                            ui.label(
                                RichText::new(&state.ext_status)
                                    .size(12.0)
                                    .color(t.accent()),
                            );
                        }
                    });
                    ui.add_space(10.0);
                    if state.extensions.is_empty() {
                        ui.label(
                            RichText::new(tr("No Chrome extensions installed yet."))
                                .size(12.0)
                                .color(t.muted()),
                        );
                    } else {
                        for ext in state.extensions.clone() {
                            ui.separator();
                            row(ui, |ui| {
                                let mut en = ext.enabled;
                                if ui.checkbox(&mut en, "").changed() {
                                    actions.push(PageAction::SetExtensionEnabled {
                                        id: ext.id.clone(),
                                        enabled: en,
                                    });
                                }
                                ui.label(
                                    RichText::new(if ext.name.trim().is_empty() {
                                        &ext.id
                                    } else {
                                        &ext.name
                                    })
                                    .strong()
                                    .size(13.0)
                                    .color(t.ink()),
                                );
                                ui.label(
                                    RichText::new(&ext.id)
                                        .monospace()
                                        .size(10.5)
                                        .color(t.muted()),
                                );
                                let trailing = if rtl_active() {
                                    egui::Layout::left_to_right(egui::Align::Center)
                                } else {
                                    egui::Layout::right_to_left(egui::Align::Center)
                                };
                                ui.with_layout(trailing, |ui| {
                                    if ui.button(tr("Remove")).clicked() {
                                        actions.push(PageAction::RemoveExtension(ext.id.clone()));
                                    }
                                });
                            });
                        }
                    }
                });

                ui.add_space(12.0);
            }

            // Saved Passwords.
            if section_matches("passwords logins credentials autofill never save كلمات المرور تسجيل الدخول البيانات") {
                card_frame(ui, t, shape, |ui| {
                    card_title(ui, t, icons::KEY_ROUND, tr("Saved Passwords"));
                    ui.label(
                        RichText::new(tr("Logins you chose to save are encrypted locally with Windows DPAPI. Bold always asks before saving or filling."))
                            .size(11.5)
                            .color(t.muted()),
                    );
                    ui.add_space(8.0);
                    if state.saved_credentials.is_empty() {
                        ui.label(
                            RichText::new(tr("No saved passwords yet."))
                                .size(12.0)
                                .color(t.muted()),
                        );
                    } else {
                        for cred in state.saved_credentials.clone() {
                            ui.separator();
                            row(ui, |ui| {
                                ui.label(
                                    RichText::new(&cred.host)
                                        .strong()
                                        .size(13.0)
                                        .color(t.ink()),
                                );
                                ui.label(
                                    RichText::new(&cred.username)
                                        .size(12.0)
                                        .color(t.secondary()),
                                );
                                ui.label(
                                    RichText::new("••••••••")
                                        .monospace()
                                        .size(11.5)
                                        .color(t.muted()),
                                );
                                let trailing = if rtl_active() {
                                    egui::Layout::left_to_right(egui::Align::Center)
                                } else {
                                    egui::Layout::right_to_left(egui::Align::Center)
                                };
                                ui.with_layout(trailing, |ui| {
                                    if ui.button(tr("Remove")).clicked() {
                                        actions.push(PageAction::DeleteSavedCredential {
                                            host: cred.host.clone(),
                                            username: cred.username.clone(),
                                        });
                                    }
                                });
                            });
                        }
                    }
                    if !state.never_save_hosts.is_empty() {
                        ui.add_space(12.0);
                        micro_label(ui, t, tr("Never save for these sites"));
                        ui.add_space(4.0);
                        for host in state.never_save_hosts.clone() {
                            row(ui, |ui| {
                                ui.label(RichText::new(&host).size(12.0).color(t.secondary()));
                                let trailing = if rtl_active() {
                                    egui::Layout::left_to_right(egui::Align::Center)
                                } else {
                                    egui::Layout::right_to_left(egui::Align::Center)
                                };
                                ui.with_layout(trailing, |ui| {
                                    if ui.button(tr("Allow again")).clicked() {
                                        actions.push(PageAction::RemoveNeverSaveHost(host.clone()));
                                    }
                                });
                            });
                        }
                    }
                });

                ui.add_space(12.0);
            }

            // Updates: GitHub Releases feed + one-click download/install.
            if section_matches("updates github repository owner/repo auto-update check download install التحديثات") {
            card_frame(ui, t, shape, |ui| {
                card_title(ui, t, icons::ROTATE_CW, tr("Updates"));
                ui.label(
                    RichText::new(tr("Automatic updates keep Bold current from your GitHub Releases."))
                        .size(11.5)
                        .color(t.muted()),
                );
                ui.add_space(8.0);
                row(ui, |ui| {
                    micro_label(ui, t, tr("Update source (GitHub owner/repo)"));
                    let repo_edit = ui.add(
                        egui::TextEdit::singleline(&mut prefs.update_repo)
                            .hint_text("owner/repo")
                            .desired_width(260.0),
                    );
                    if repo_edit.changed() {
                        actions.push(PageAction::SavePreferences);
                    }
                });
                ui.add_space(4.0);
                if ui
                    .checkbox(&mut prefs.auto_update, tr("Check for updates automatically"))
                    .changed()
                {
                    actions.push(PageAction::SavePreferences);
                }
                ui.add_space(8.0);
                row(ui, |ui| {
                    let checking = state.checking_update;
                    if ui
                        .add_enabled(!checking, egui::Button::new(tr("Check for updates")))
                        .clicked()
                    {
                        state.checking_update = true;
                        state.update_message = tr("Checking for updates...").to_string();
                        actions.push(PageAction::CheckForUpdates);
                    }
                    if checking {
                        ui.spinner();
                    }
                    if !state.update_message.is_empty() {
                        ui.label(
                            RichText::new(&state.update_message)
                                .size(12.0)
                                .color(t.secondary()),
                        );
                    }
                });
                if !state.update_latest.is_empty() {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!("Bold v{}", state.update_latest))
                            .strong()
                            .size(13.0)
                            .color(t.accent()),
                    );
                    if !state.update_notes.trim().is_empty() {
                        ui.label(
                            RichText::new(state.update_notes.trim())
                                .size(11.5)
                                .color(t.muted()),
                        );
                    }
                    ui.add_space(6.0);
                    if state.update_install_ready {
                        ui.label(
                            RichText::new(tr("Update downloaded — installing now..."))
                                .strong()
                                .color(t.accent()),
                        );
                    } else if state.update_downloading {
                        row(ui, |ui| {
                            ui.spinner();
                            ui.label(RichText::new(tr("Downloading update...")).size(12.0).color(t.secondary()));
                        });
                    } else if ui.button(tr("Download & install update")).clicked() {
                        state.update_downloading = true;
                        state.update_message = tr("Downloading update...").to_string();
                        actions.push(PageAction::DownloadUpdate);
                    }
                }
            });

            ui.add_space(12.0);
            }

            // About: version, community Discord invite.
            if section_matches("about bold version discord community حول ديسكورد") {
            card_frame(ui, t, shape, |ui| {
                card_title(ui, t, icons::INFO, tr("About Bold"));
                row(ui, |ui| {
                    ui.label(
                        RichText::new(format!("Bold {}", env!("CARGO_PKG_VERSION")))
                            .strong()
                            .size(14.0)
                            .color(t.ink()),
                    );
                    ui.label(
                        RichText::new(tr("A private, fast browser built in Rust with the Bold Shield."))
                            .size(12.0)
                            .color(t.muted()),
                    );
                });
                ui.add_space(10.0);
                row(ui, |ui| {
                    if ui.button(tr("Join our Discord")).clicked() {
                        actions.push(PageAction::OpenInNewTab(DISCORD_INVITE_URL.to_string()));
                    }
                    ui.label(
                        RichText::new(DISCORD_INVITE_URL)
                            .monospace()
                            .size(12.0)
                            .color(t.accent()),
                    );
                });
            });

            ui.add_space(12.0);
            }
        });
    });
}

// Build a ClearRequest from browsing data state flags.
pub fn build_clear_request(history: bool, downloads: bool, permissions: bool, older_than_secs: Option<u64>, now: u64) -> ClearRequest {
    let since = match older_than_secs {
        Some(secs) if secs > 0 => Some(now - secs),
        _ => None,
    };
    ClearRequest { history, downloads, permissions, session: false, since }
}

/// Shape picker UI component.
fn shape_picker(
    ui: &mut egui::Ui,
    _t: Theme,
    shape: ShapeStyle,
    prefs: &mut BrowserPreferences,
    actions: &mut Vec<PageAction>,
) {
    let mut selected = prefs.shape;
    egui::ComboBox::from_id_salt("shape_style_combo")
        .selected_text(tr(shape.label()))
        .show_ui(ui, |ui| {
            for s in ShapeStyle::ALL {
                ui.selectable_value(&mut selected, s, tr(s.label()));
            }
        });
    if selected != prefs.shape {
        prefs.shape = selected;
        actions.push(PageAction::SetShape(selected));
    }
}


/// Theme swatch grid UI component.
fn theme_swatch_grid(
    ui: &mut egui::Ui,
    t: Theme,
    shape: ShapeStyle,
    prefs: &mut BrowserPreferences,
    actions: &mut Vec<PageAction>,
)
{
    let sw = 24.0_f32;
    let theme_count = Theme::ALL.len() as f32;
    let spacing = ui.spacing().item_spacing.x;
    let total = theme_count * sw + (theme_count - 1.0) * spacing;
    row(ui, |ui| {
        let pad = ((ui.available_width() - total) * 0.5).max(0.0);
        ui.add_space(pad);
        for variant in Theme::ALL {
            let selected = variant == prefs.theme;
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(sw, sw), Sense::click());
            let painter = ui.painter();
            painter.rect_filled(rect, shape.corner(6), variant.palette().bg);
            painter.rect_stroke(
                rect,
                shape.corner(6),
                Stroke::new(1.0_f32, variant.palette().border),
                StrokeKind::Inside,
            );
            if selected {
                painter.circle_stroke(rect.center(), sw * 0.5 + 3.0, Stroke::new(2.0, t.accent()));
            }
            if resp.clicked() && !selected {
                prefs.theme = variant;
                actions.push(PageAction::SetTheme(variant));
            }
        }
    });
}
