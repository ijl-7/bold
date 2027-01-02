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
    format_bytes, format_duration_ms, BgFit, BgPosition, BrowserPreferences, Language,
    NtpAlignment, NtpLogoPosition, NtpSearchPosition, SearchEngine, TabsPosition, ToolbarDensity,
    ToolbarPosition, AMAZON_URL, BOOKMARKS_URL, DISCORD_INVITE_URL, DOWNLOADS_URL, DUCKDUCKGO_URL,
    GITHUB_URL, GOOGLE_URL, HISTORY_URL, NEW_TAB_URL, REDDIT_URL, SETTINGS_URL, YOUTUBE_URL,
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
    pub ntp_customizer_open: bool,
    pub ntp_dragging_search: bool,
    pub ntp_drag_grab_offset: egui::Vec2,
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

/// Global YouTube SponsorBlock auto-skip flag, synced from Settings.
static SPONSOR_SKIP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

pub fn set_sponsor_skip(on: bool) {
    SPONSOR_SKIP.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn sponsor_skip_enabled() -> bool {
    SPONSOR_SKIP.load(std::sync::atomic::Ordering::Relaxed)
}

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
        "Skip YouTube creator sponsor segments automatically (SponsorBlock)" => {
            "تخطي إعلانات اليوتيوبرز الممولة تلقائياً (SponsorBlock)"
        }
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
        "Customize" => "تخصيص",
        "Customize Interface" => "تخصيص الواجهة",
        "Presets" => "قوالب جاهزة",
        "Classic" => "كلاسيكي",
        "Minimal" => "بسيط",
        "Vertical Pro" => "جانبي احترافي",
        "Bottom Dock" => "شريط سفلي",
        "Split Image" => "صورة جانبية",
        "Browser Layout" => "تخطيط المتصفح",
        "Address & search bar" => "مكان شريط البحث والعنوان",
        "Tabs position" => "مكان التبويبات",
        "Bar density" => "حجم الأشرطة",
        "Top" => "أعلى",
        "Bottom" => "أسفل",
        "Left" => "يسار",
        "Right" => "يمين",
        "Center" => "وسط",
        "Compact" => "مضغوط",
        "Comfortable" => "مريح",
        "Spacious" => "واسع",
        "New Tab Search" => "بحث الصفحة الرئيسية",
        "Search position" => "مكان خانة البحث",
        "Alignment" => "المحاذاة",
        "Search width" => "عرض خانة البحث",
        "Logo position" => "مكان الشعار",
        "Above search" => "فوق البحث",
        "Top left" => "أعلى اليسار",
        "Top right" => "أعلى اليمين",
        "Hidden" => "مخفي",
        "Image & Background" => "الصورة والخلفية",
        "Image style" => "شكل ومكان الصورة",
        "Image anchor" => "موضع الصورة",
        "Background dim" => "تعتيم الخلفية",
        "Full cover" => "ملء الشاشة",
        "Contain" => "احتواء كامل",
        "Left card" => "بطاقة يسار",
        "Right card" => "بطاقة يمين",
        "Top banner" => "بانر علوي",
        "Choose image..." => "اختيار صورة...",
        "Widgets & Order" => "العناصر والترتيب",
        "Quick theme bar" => "شريط الثيمات السريع",
        "Bold Shield stats" => "إحصائيات درع Bold",
        "Keyboard hints" => "تلميحات الاختصارات",
        "Shortcuts above search" => "الاختصارات فوق البحث",
        "Reset layout" => "إعادة تعيين التخطيط",
        "Move the search bar, tabs, logo, and background image to build your own layout." => {
            "حرّك شريط البحث والتبويبات والشعار ومكان الصورة وصمّم الواجهة بطريقتك."
        }
        "Pick a background image to see card/banner placement." => {
            "اختر صورة خلفية لعرضها كبطاقة جانبية أو بانر علوي."
        }
        "Drag to move search bar anywhere" => "اسحب لتحريك خانة البحث لأي مكان",
        "Free position active (dragged)" => "تم وضع البحث بالسحب الحر",
        "Reset search position" => "إعادة مكان البحث",
        "Tip: Grab the grip handle on the search bar to drag & drop it anywhere!" => {
            "تلميح: اسحب أيقونة النقاط بجانب خانة البحث لتحريكها ووضعها في أي مكان!"
        }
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
/// palette with a subtle pointer-reactive accent glow (zero idle repaints /
/// 0% CPU & GPU when idle).
fn paint_default_ntp_art(
    ctx: &egui::Context,
    painter: &egui::Painter,
    rect: Rect,
    theme: Theme,
) {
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

    // Gentle pointer-reactive parallax glow (only updates on real mouse motion,
    // so CPU & GPU drop to 0% when idle).
    let (px, py) = ctx
        .input(|i| i.pointer.hover_pos())
        .map(|pos| {
            let nx = ((pos.x - rect.center().x) / (w * 0.5).max(1.0)).clamp(-1.0, 1.0);
            let ny = ((pos.y - rect.center().y) / (h * 0.5).max(1.0)).clamp(-1.0, 1.0);
            (nx * w * 0.045, ny * h * 0.025)
        })
        .unwrap_or((0.0, 0.0));
    let accent_alpha = if p.dark { 28 } else { 24 };
    soft_glow(
        painter,
        egui::pos2(rect.center().x + px, rect.top() + h * 0.15 + py),
        reach * 0.43,
        Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), accent_alpha),
    );
    let sub_alpha = if p.dark { 15 } else { 13 };
    soft_glow(
        painter,
        egui::pos2(rect.center().x - px * 1.2, rect.bottom() - h * 0.14 - py),
        reach * 0.32,
        Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), sub_alpha),
    );
}

/// Computes UV crop for cover-fitting a texture inside `rect` anchored at `(fx, fy)`.
fn cover_uv(rect: Rect, tex_size: egui::Vec2, pos: BgPosition) -> Rect {
    let rect_aspect = rect.width() / rect.height().max(1.0);
    let tex_aspect = tex_size.x / tex_size.y.max(1.0);
    let (fx, fy) = pos.focal();
    if tex_aspect > rect_aspect {
        let crop = (rect_aspect / tex_aspect).clamp(0.05, 1.0);
        let u0 = (1.0 - crop) * fx;
        Rect::from_min_max(egui::pos2(u0, 0.0), egui::pos2(u0 + crop, 1.0))
    } else {
        let crop = (tex_aspect / rect_aspect).clamp(0.05, 1.0);
        let v0 = (1.0 - crop) * fy;
        Rect::from_min_max(egui::pos2(0.0, v0), egui::pos2(1.0, v0 + crop))
    }
}

/// Paints a framed image card (used for `CardLeft`, `CardRight`, and `TopBanner`).
fn paint_image_card(
    painter: &egui::Painter,
    rect: Rect,
    tex: &egui::TextureHandle,
    pos: BgPosition,
    shape: ShapeStyle,
    theme: Theme,
) {
    let ts = tex.resolution_vec2();
    if ts.x <= 0.0 || ts.y <= 0.0 || rect.width() <= 4.0 || rect.height() <= 4.0 {
        return;
    }
    let uv = cover_uv(rect, ts, pos);
    painter.image(tex.id(), rect, uv, Color32::WHITE);
    painter.rect_stroke(
        rect,
        shape.corner(14),
        Stroke::new(1.0_f32, theme.strong_border()),
        StrokeKind::Inside,
    );
}

/// Paints the New Tab background: theme-adaptive architectural surface by
/// default, or the user's chosen image with configurable fit, anchor, and dim.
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
    paint_default_ntp_art(ui.ctx(), &painter, rect, prefs.theme);
    let Some(tex) = &state.background_texture else {
        return;
    };
    let ts = tex.resolution_vec2();
    if ts.x <= 0.0 || ts.y <= 0.0 || rect.width() <= 4.0 || rect.height() <= 4.0 {
        return;
    }
    match prefs.bg_fit {
        BgFit::Cover => {
            let uv = cover_uv(rect, ts, prefs.bg_position);
            painter.image(tex.id(), rect, uv, Color32::WHITE);
            let alpha = (prefs.bg_dim.clamp(0.0, 0.85) * 255.0).round() as u8;
            let scrim = if dark {
                Color32::from_rgba_unmultiplied(4, 6, 12, alpha)
            } else {
                Color32::from_rgba_unmultiplied(250, 249, 246, alpha)
            };
            painter.rect_filled(rect, CornerRadius::ZERO, scrim);
        }
        BgFit::Contain => {
            let scale = (rect.width() / ts.x).min(rect.height() / ts.y);
            let draw_w = ts.x * scale;
            let draw_h = ts.y * scale;
            let (fx, fy) = prefs.bg_position.focal();
            let x = rect.left() + (rect.width() - draw_w) * fx;
            let y = rect.top() + (rect.height() - draw_h) * fy;
            let dst = Rect::from_min_size(egui::pos2(x, y), egui::vec2(draw_w, draw_h));
            painter.image(
                tex.id(),
                dst,
                Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                Color32::WHITE,
            );
            let alpha = (prefs.bg_dim.clamp(0.0, 0.85) * 180.0).round() as u8;
            if alpha > 0 {
                let scrim = if dark {
                    Color32::from_rgba_unmultiplied(4, 6, 12, alpha)
                } else {
                    Color32::from_rgba_unmultiplied(250, 249, 246, alpha)
                };
                painter.rect_filled(rect, CornerRadius::ZERO, scrim);
            }
        }
        BgFit::CardLeft | BgFit::CardRight | BgFit::TopBanner => {
            // Framed card modes are rendered inside the New Tab layout so they
            // sit cleanly beside or above the search & shortcuts without overlap.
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

/// Paints a framed image card (or an interactive themed placeholder if no
/// custom image has been picked yet) for `CardLeft`, `CardRight`, `TopBanner`.
fn render_image_slot_card(
    ui: &mut egui::Ui,
    size: egui::Vec2,
    tex: Option<&egui::TextureHandle>,
    pos: BgPosition,
    shape: ShapeStyle,
    t: Theme,
    actions: &mut Vec<PageAction>,
) {
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if let Some(tex) = tex {
        paint_image_card(ui.painter(), rect, tex, pos, shape, t);
        if resp.hovered() {
            ui.painter().rect_filled(
                rect,
                shape.corner(14),
                Color32::from_rgba_unmultiplied(0, 0, 0, 48),
            );
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                tr("Choose image..."),
                FontId::proportional(13.0),
                Color32::WHITE,
            );
        }
        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
            actions.push(PageAction::OpenBackgroundImagePicker);
        }
    } else {
        let hov = ui.ctx().animate_bool_with_time(
            resp.id.with("img_slot_hov"),
            resp.hovered(),
            0.16,
        );
        let painter = ui.painter();
        painter.rect_filled(rect, shape.corner(14), mix(t.card(), t.raised(), hov));
        soft_glow(
            painter,
            rect.center(),
            rect.width().min(rect.height()) * 0.62,
            Color32::from_rgba_unmultiplied(t.accent().r(), t.accent().g(), t.accent().b(), 36),
        );
        painter.rect_stroke(
            rect,
            shape.corner(14),
            Stroke::new(1.0_f32, mix(t.strong_border(), t.accent(), hov)),
            StrokeKind::Inside,
        );
        painter.text(
            rect.center() - egui::vec2(0.0, 14.0),
            egui::Align2::CENTER_CENTER,
            icons::IMAGE,
            icons::font(26.0),
            mix(t.muted(), t.accent(), hov),
        );
        painter.text(
            rect.center() + egui::vec2(0.0, 14.0),
            egui::Align2::CENTER_CENTER,
            tr("Choose image..."),
            FontId::proportional(12.5),
            mix(t.secondary(), t.ink(), hov),
        );
        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
            actions.push(PageAction::OpenBackgroundImagePicker);
        }
    }
}

/// Renders the New Tab surface: fully customizable emblem, freely draggable
/// search field, shortcuts, background image placement, Shield counters, and
/// an animated live side-drawer customizer.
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

    let canvas_rect = ui.max_rect();
    let full_avail = ui.available_size();
    let target_drawer_w =
        (full_avail.x * 0.36).clamp(272.0, 336.0).min((full_avail.x - 180.0).max(240.0));
    let raw_t = ui.ctx().animate_bool_with_time(
        egui::Id::unique("bold_ntp_drawer_anim"),
        state.ntp_customizer_open,
        0.24,
    );
    // Smooth cubic ease-out for drawer slide animation.
    let drawer_t = 1.0 - (1.0 - raw_t).powi(3);
    let drawer_w = if drawer_t > 0.01 {
        target_drawer_w * drawer_t
    } else {
        0.0
    };
    let main_w = (full_avail.x - drawer_w - if drawer_w > 0.0 { 4.0 } else { 0.0 }).max(240.0);
    let main_rect = Rect::from_min_size(canvas_rect.min, egui::vec2(main_w, full_avail.y));

    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        // Main customizable New Tab canvas.
        ui.allocate_ui_with_layout(
            egui::vec2(main_w, full_avail.y),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                // Top utility strip: fixed 44px height so right_to_left never eats page height.
                ui.allocate_ui_with_layout(
                    egui::vec2(main_w, 44.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.add_space(18.0);
                        if prefs.ntp_logo_pos == NtpLogoPosition::TopLeft {
                            render_compact_ntp_logo(ui, t, shape, is_private);
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.add_space(18.0);
                            let open_anim = ui.ctx().animate_bool_with_time(
                                egui::Id::unique("bold_cust_btn_open"),
                                state.ntp_customizer_open,
                                0.18,
                            );
                            let cust_fill = mix(t.card(), t.accent(), open_anim);
                            let cust_ink = mix(t.ink(), t.accent_ink(), open_anim);
                            let cust_border = mix(t.strong_border(), t.accent(), open_anim);
                            let btn_resp = egui::Frame::NONE
                                .fill(cust_fill)
                                .stroke(Stroke::new(1.0_f32, cust_border))
                                .corner_radius(shape.corner(12))
                                .inner_margin(Margin::symmetric(12, 6))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        ui.label(icons::text(
                                            icons::SLIDERS_HORIZONTAL,
                                            14.0,
                                            cust_ink,
                                        ));
                                        ui.label(
                                            RichText::new(tr("Customize"))
                                                .size(12.5)
                                                .strong()
                                                .color(cust_ink),
                                        );
                                    });
                                })
                                .response
                                .interact(Sense::click())
                                .on_hover_cursor(egui::CursorIcon::PointingHand);
                            if btn_resp.clicked() {
                                state.ntp_customizer_open = !state.ntp_customizer_open;
                            }
                            if prefs.ntp_logo_pos == NtpLogoPosition::TopRight {
                                ui.add_space(12.0);
                                render_compact_ntp_logo(ui, t, shape, is_private);
                            }
                        });
                    },
                );

                egui::ScrollArea::vertical()
                    .id_salt("bold_new_tab_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let bg_tex = state.background_texture.clone();
                        let split_card = matches!(prefs.bg_fit, BgFit::CardLeft | BgFit::CardRight)
                            && ui.available_width() >= 680.0;

                        // Optional Top Banner image mode (shows placeholder card if no image picked yet).
                        if prefs.bg_fit == BgFit::TopBanner {
                            ui.add_space(10.0);
                            aligned_column(ui, 860.0, prefs.ntp_align, |ui| {
                                let bw = ui.available_width();
                                render_image_slot_card(
                                    ui,
                                    egui::vec2(bw, 190.0),
                                    bg_tex.as_ref(),
                                    prefs.bg_position,
                                    shape,
                                    t,
                                    actions,
                                );
                            });
                        }

                        if split_card {
                            let card_on_left = prefs.bg_fit == BgFit::CardLeft;
                            ui.add_space(18.0);
                            let total_w = ui.available_width();
                            let side_w = (total_w * 0.34).clamp(210.0, 380.0);
                            let content_w = (total_w - side_w - 48.0).max(340.0);
                            let card_h = (full_avail.y - 110.0).clamp(300.0, 560.0);
                            ui.horizontal_top(|ui| {
                                ui.add_space(18.0);
                                if card_on_left {
                                    render_image_slot_card(
                                        ui,
                                        egui::vec2(side_w, card_h),
                                        bg_tex.as_ref(),
                                        prefs.bg_position,
                                        shape,
                                        t,
                                        actions,
                                    );
                                    ui.add_space(16.0);
                                }
                                ui.allocate_ui_with_layout(
                                    egui::vec2(content_w, card_h),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        render_ntp_main_blocks(
                                            ui,
                                            t,
                                            shape,
                                            is_private,
                                            state,
                                            prefs,
                                            shield,
                                            &snap,
                                            bookmarks,
                                            favicons,
                                            main_rect,
                                            actions,
                                        );
                                    },
                                );
                                if !card_on_left {
                                    ui.add_space(16.0);
                                    render_image_slot_card(
                                        ui,
                                        egui::vec2(side_w, card_h),
                                        bg_tex.as_ref(),
                                        prefs.bg_position,
                                        shape,
                                        t,
                                        actions,
                                    );
                                }
                            });
                        } else {
                            let target_top_pad = match prefs.ntp_search_pos {
                                NtpSearchPosition::Top => 10.0,
                                NtpSearchPosition::Center => 36.0,
                                NtpSearchPosition::Bottom => {
                                    if !prefs.ntp_show_shortcuts && !prefs.ntp_show_stats {
                                        (full_avail.y * 0.36).clamp(36.0, 260.0)
                                    } else {
                                        24.0
                                    }
                                }
                            };
                            let top_pad = ui.ctx().animate_value_with_time(
                                egui::Id::unique("bold_ntp_top_pad"),
                                target_top_pad,
                                0.22,
                            );
                            ui.add_space(top_pad);
                            aligned_column(ui, 760.0, prefs.ntp_align, |ui| {
                                render_ntp_main_blocks(
                                    ui,
                                    t,
                                    shape,
                                    is_private,
                                    state,
                                    prefs,
                                    shield,
                                    &snap,
                                    bookmarks,
                                    favicons,
                                    main_rect,
                                    actions,
                                );
                            });
                        }
                        ui.add_space(40.0);
                    });
            },
        );

        // Animated live slide-out Customizer Drawer on the right edge of New Tab.
        if drawer_w > 4.0 {
            ui.add_space(4.0);
            ui.allocate_ui_with_layout(
                egui::vec2(drawer_w, full_avail.y),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_opacity(drawer_t.clamp(0.0, 1.0));
                    egui::Frame::NONE
                        .fill(t.card())
                        .stroke(Stroke::new(1.0_f32, t.strong_border()))
                        .inner_margin(Margin::symmetric(14, 14))
                        .show(ui, |ui| {
                            let inner_w = (drawer_w - 28.0).max(120.0);
                            ui.set_width(inner_w);
                            ui.set_min_height((full_avail.y - 28.0).max(200.0));
                            ui.vertical(|ui| {
                                ui.set_width(inner_w);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(inner_w, 26.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        icon(ui, icons::SLIDERS_HORIZONTAL, 15.0, t.accent());
                                        ui.add_space(4.0);
                                        ui.label(
                                            RichText::new(tr("Customize Interface"))
                                                .strong()
                                                .size(14.5)
                                                .color(t.ink()),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                if ui
                                                    .add(
                                                        egui::Button::new(icons::text(
                                                            icons::X,
                                                            14.0,
                                                            t.secondary(),
                                                        ))
                                                        .frame(false),
                                                    )
                                                    .clicked()
                                                {
                                                    state.ntp_customizer_open = false;
                                                }
                                            },
                                        );
                                    },
                                );
                                ui.add_space(6.0);
                                ui.separator();
                                ui.add_space(6.0);
                                egui::ScrollArea::vertical()
                                    .id_salt("bold_ntp_customizer_scroll")
                                    .max_height((full_avail.y - 76.0).max(160.0))
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        ui.set_width((inner_w - 10.0).max(100.0));
                                        render_layout_customizer_controls(
                                            ui, t, shape, state, prefs, actions, true,
                                        );
                                    });
                            });
                        });
                },
            );
        }
    });

    // While actively dragging the search bar, draw a sleek floating drag preview
    // and magnetic center guide so the user sees exactly where it will land.
    if state.ntp_dragging_search {
        render_dragging_search_ghost(ui, t, shape, state, prefs, main_rect, actions);
    }
}

fn aligned_column<R>(
    ui: &mut egui::Ui,
    max_width: f32,
    align: NtpAlignment,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let avail = ui.available_width();
    let w = avail.min(max_width);
    let target_pad = match align {
        NtpAlignment::Left => 24.0_f32.min((avail - w).max(0.0)),
        NtpAlignment::Center => ((avail - w) * 0.5).max(0.0),
        NtpAlignment::Right => (avail - w - 24.0).max(0.0),
    };
    let pad = ui
        .ctx()
        .animate_value_with_time(egui::Id::unique("bold_ntp_align_pad"), target_pad, 0.22)
        .clamp(0.0, (avail - w).max(0.0));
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

fn render_compact_ntp_logo(
    ui: &mut egui::Ui,
    t: Theme,
    shape: ShapeStyle,
    is_private: bool,
) {
    egui::Frame::NONE
        .fill(t.card())
        .stroke(Stroke::new(1.0_f32, t.border()))
        .corner_radius(shape.corner(10))
        .inner_margin(Margin::symmetric(10, 5))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), Sense::hover());
                paint_wolf(ui.painter(), r, true);
                ui.add_space(4.0);
                ui.label(
                    RichText::new(if is_private { "Bold Private" } else { "Bold" })
                        .strong()
                        .size(14.0)
                        .color(t.ink()),
                );
            });
        });
}

#[allow(clippy::too_many_arguments)]
fn render_ntp_main_blocks(
    ui: &mut egui::Ui,
    t: Theme,
    shape: ShapeStyle,
    is_private: bool,
    state: &mut InternalPagesState,
    prefs: &mut BrowserPreferences,
    shield: &Shield,
    snap: &bold_shield::ShieldSnapshot,
    bookmarks: &[Bookmark],
    favicons: &HashMap<String, egui::TextureHandle>,
    main_rect: Rect,
    actions: &mut Vec<PageAction>,
) {
    let logo_pos = prefs.ntp_logo_pos;
    let align = prefs.ntp_align;
    let show_theme_strip = prefs.ntp_show_theme_strip;
    let show_shortcuts = prefs.ntp_show_shortcuts;
    let show_stats = prefs.ntp_show_stats;

    let render_logo = |ui: &mut egui::Ui| {
        if logo_pos != NtpLogoPosition::AboveSearch {
            return;
        }
        let align_ui = |ui: &mut egui::Ui, inner: &mut dyn FnMut(&mut egui::Ui)| match align {
            NtpAlignment::Left => ui.vertical(inner),
            NtpAlignment::Center => ui.vertical_centered(inner),
            NtpAlignment::Right => {
                ui.with_layout(egui::Layout::top_down(egui::Align::RIGHT), inner)
            }
        };
        align_ui(ui, &mut |ui| {
            let (tile_rect, tile_resp) =
                ui.allocate_exact_size(egui::vec2(72.0, 72.0), Sense::hover());
            let tile_hov = ui.ctx().animate_bool_with_time(
                tile_resp.id.with("emblem_hov"),
                tile_resp.hovered(),
                0.20,
            );
            let lift = -4.0 * tile_hov;
            let draw_rect = tile_rect.translate(egui::vec2(0.0, lift));
            let painter = ui.painter();
            if tile_hov > 0.01 {
                soft_glow(
                    painter,
                    draw_rect.center(),
                    54.0 + 10.0 * tile_hov,
                    Color32::from_rgba_unmultiplied(
                        t.accent().r(),
                        t.accent().g(),
                        t.accent().b(),
                        (48.0 * tile_hov) as u8,
                    ),
                );
            }
            painter.rect_filled(draw_rect, shape.corner(16), mix(t.card(), t.raised(), tile_hov * 0.6));
            painter.rect_stroke(
                draw_rect,
                shape.corner(16),
                Stroke::new(1.0 + 0.6 * tile_hov, mix(t.strong_border(), t.accent(), tile_hov)),
                StrokeKind::Inside,
            );
            let wolf_sz = 48.0 + 4.0 * tile_hov;
            let wolf_rect =
                Rect::from_center_size(draw_rect.center(), egui::vec2(wolf_sz, wolf_sz));
            paint_wolf(painter, wolf_rect, true);

            ui.add_space(14.0);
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
        ui.add_space(22.0);
    };

    let render_stats = |ui: &mut egui::Ui| {
        if !show_stats {
            return;
        }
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
        ui.add_space(22.0);
    };

    // Determine which of the 5 non-overlapping vertical slots holds the search bar:
    // 0 = Above Logo, 1 = Below Logo, 2 = Below Theme Bar, 3 = Below Shortcuts, 4 = Bottom.
    let target_slot = if prefs.ntp_search_free_pos {
        search_slot_from_y(prefs.ntp_search_y)
    } else if prefs.ntp_search_pos == NtpSearchPosition::Bottom {
        4
    } else if prefs.ntp_shortcuts_above_search {
        3
    } else {
        1
    };
    let dragging = state.ntp_dragging_search;

    let maybe_slot = |ui: &mut egui::Ui, slot: usize, state: &mut InternalPagesState, prefs: &mut BrowserPreferences, actions: &mut Vec<PageAction>| {
        if dragging {
            render_drop_slot_indicator(ui, t, shape, target_slot == slot);
        } else if target_slot == slot {
            render_ntp_search_box(ui, t, shape, state, prefs, bookmarks, main_rect, false, actions);
            ui.add_space(20.0);
        }
    };

    // Slot 0: Above Logo
    maybe_slot(ui, 0, state, prefs, actions);

    // Block 1: Logo
    render_logo(ui);

    // Slot 1: Below Logo (default)
    maybe_slot(ui, 1, state, prefs, actions);

    // Block 2: Quick Theme Bar
    if show_theme_strip {
        render_quick_appearance(ui, t, shape, actions);
        ui.add_space(24.0);
    }

    // Slot 2: Below Theme Bar
    maybe_slot(ui, 2, state, prefs, actions);

    // Block 3: Shortcuts
    if show_shortcuts {
        render_shortcut_section(ui, t, shape, bookmarks, favicons, actions);
        ui.add_space(22.0);
    }

    // Slot 3: Below Shortcuts
    maybe_slot(ui, 3, state, prefs, actions);

    // Block 4: Bold Shield Stats
    render_stats(ui);

    // Slot 4: Bottom (below Stats)
    maybe_slot(ui, 4, state, prefs, actions);

    if prefs.ntp_show_hints {
        ui.vertical_centered(|ui| {
            ui.horizontal(|ui| {
                let hints = [
                    ("Ctrl T", "New tab"),
                    ("Ctrl L", "Address bar"),
                    ("Ctrl K", "Switch tabs"),
                    ("F12", "DevTools"),
                ];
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
        ui.add_space(22.0);
    }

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
}

/// Converts normalized `ntp_search_y` (`0.0..=1.0`) into one of 5 clean,
/// non-overlapping vertical layout slots in the New Tab scroll flow:
/// 0 = Top (above logo), 1 = Below logo, 2 = Below theme strip,
/// 3 = Below shortcuts, 4 = Bottom (below stats).
fn search_slot_from_y(y: f32) -> usize {
    if y < 0.18 {
        0
    } else if y < 0.38 {
        1
    } else if y < 0.58 {
        2
    } else if y < 0.78 {
        3
    } else {
        4
    }
}

/// Renders a glowing drop-zone indicator bar while the user is dragging the
/// search bar, showing exactly where it will settle without overlapping anything.
fn render_drop_slot_indicator(
    ui: &mut egui::Ui,
    t: Theme,
    shape: ShapeStyle,
    active: bool,
) {
    let h = if active { 14.0 } else { 4.0 };
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), h), Sense::hover());
    if active {
        let bar = Rect::from_center_size(rect.center(), egui::vec2((rect.width() * 0.75).max(160.0), 4.0));
        ui.painter().rect_filled(bar, shape.corner(2), t.accent());
    }
}

/// Renders the smooth floating ghost & magnetic center guide ONLY while the
/// user is actively dragging the search bar; releasing drops it cleanly into
/// its non-overlapping slot inside the page scroll flow.
fn render_dragging_search_ghost(
    ui: &mut egui::Ui,
    t: Theme,
    shape: ShapeStyle,
    state: &mut InternalPagesState,
    prefs: &mut BrowserPreferences,
    main_rect: Rect,
    actions: &mut Vec<PageAction>,
) {
    let pointer_down = ui.input(|i| i.pointer.primary_down());
    if let Some(ptr) = ui.ctx().pointer_interact_pos() {
        let target = ptr + state.ntp_drag_grab_offset;
        let mut nx = ((target.x - main_rect.left()) / main_rect.width().max(1.0)).clamp(0.0, 1.0);
        let ny = ((target.y - main_rect.top()) / main_rect.height().max(1.0)).clamp(0.02, 0.98);
        if (nx - 0.5).abs() < 0.03 {
            nx = 0.5;
        }
        prefs.ntp_search_x = nx;
        prefs.ntp_search_y = ny;

        let fg = ui.ctx().layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::unique("bold_ntp_drag_guides"),
        ));
        if (nx - 0.5).abs() < 0.008 {
            let cx = main_rect.center().x;
            fg.line_segment(
                [egui::pos2(cx, main_rect.top() + 44.0), egui::pos2(cx, main_rect.bottom())],
                Stroke::new(
                    1.0,
                    Color32::from_rgba_unmultiplied(t.accent().r(), t.accent().g(), t.accent().b(), 140),
                ),
            );
        }

        let ghost_w = prefs
            .ntp_search_width
            .clamp(380.0, 760.0)
            .min((main_rect.width() - 48.0).max(240.0));
        let ghost_rect = Rect::from_center_size(
            egui::pos2(
                target.x.clamp(main_rect.left() + ghost_w * 0.5 + 12.0, main_rect.right() - ghost_w * 0.5 - 12.0),
                target.y.clamp(main_rect.top() + 56.0, main_rect.bottom() - 32.0),
            ),
            egui::vec2(ghost_w, 46.0),
        );
        fg.rect_filled(
            ghost_rect,
            shape.corner(16),
            Color32::from_rgba_unmultiplied(t.card().r(), t.card().g(), t.card().b(), 215),
        );
        fg.rect_stroke(
            ghost_rect,
            shape.corner(16),
            Stroke::new(2.0, t.accent()),
            StrokeKind::Inside,
        );
        fg.text(
            ghost_rect.center(),
            egui::Align2::CENTER_CENTER,
            tr("Search or enter address"),
            FontId::proportional(13.5),
            t.ink(),
        );
    }

    if !pointer_down {
        state.ntp_dragging_search = false;
        actions.push(PageAction::SavePreferences);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_ntp_search_box(
    ui: &mut egui::Ui,
    t: Theme,
    shape: ShapeStyle,
    state: &mut InternalPagesState,
    prefs: &mut BrowserPreferences,
    bookmarks: &[Bookmark],
    main_rect: Rect,
    _floating: bool,
    actions: &mut Vec<PageAction>,
) {
    let target_w = ui.available_width().min(prefs.ntp_search_width.clamp(380.0, 760.0));
    let field_w = ui
        .ctx()
        .animate_value_with_time(egui::Id::unique("bold_ntp_search_w_anim"), target_w, 0.18)
        .min(ui.available_width());
    let max_pad = (ui.available_width() - field_w).max(0.0);
    let target_pad = if prefs.ntp_search_free_pos {
        max_pad * prefs.ntp_search_x.clamp(0.0, 1.0)
    } else {
        match prefs.ntp_align {
            NtpAlignment::Left => 0.0,
            NtpAlignment::Center => max_pad * 0.5,
            NtpAlignment::Right => max_pad,
        }
    };
    let pad = if state.ntp_dragging_search {
        target_pad
    } else {
        ui.ctx()
            .animate_value_with_time(egui::Id::unique("bold_ntp_search_pad_anim"), target_pad, 0.20)
            .clamp(0.0, max_pad)
    };
    let mut ntp_has_focus = false;
    let mut ntp_submitted = false;
    let mut ntp_items: Vec<(String, String, bool)> = Vec::new();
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
    let border_col = if state.ntp_dragging_search {
        t.accent()
    } else {
        t.strong_border()
    };
    let border_w = if state.ntp_dragging_search { 2.0 } else { 1.0 };
    ui.horizontal(|ui| {
        ui.add_space(pad);
        let frame_out = egui::Frame::NONE
            .fill(t.card())
            .stroke(Stroke::new(border_w, border_col))
            .corner_radius(shape.corner(16))
            .inner_margin(Margin::symmetric(12, 9))
            .show(ui, |ui| {
                ui.set_width((field_w - 26.0).max(200.0));
                row(ui, |ui| {
                    // Draggable grip handle: grab & drag to place search bar anywhere!
                    let (grip_rect, grip_resp) =
                        ui.allocate_exact_size(egui::vec2(20.0, 28.0), Sense::drag());
                    let grip_hov = ui.ctx().animate_bool_with_time(
                        grip_resp.id.with("grip_hov"),
                        grip_resp.hovered() || state.ntp_dragging_search,
                        0.14,
                    );
                    ui.painter().text(
                        grip_rect.center(),
                        egui::Align2::CENTER_CENTER,
                        icons::GRIP_VERTICAL,
                        icons::font(15.0),
                        mix(t.muted(), t.accent(), grip_hov),
                    );
                    let grip_resp = grip_resp
                        .on_hover_cursor(if state.ntp_dragging_search {
                            egui::CursorIcon::Grabbing
                        } else {
                            egui::CursorIcon::Grab
                        })
                        .on_hover_text(tr("Drag to move search bar anywhere"));
                    if grip_resp.drag_started() {
                        state.ntp_dragging_search = true;
                        prefs.ntp_search_free_pos = true;
                        if let Some(ptr) = ui.ctx().pointer_interact_pos() {
                            let box_center = egui::pos2(
                                grip_rect.left() + field_w * 0.5 - 12.0,
                                grip_rect.center().y,
                            );
                            state.ntp_drag_grab_offset = box_center - ptr;
                            let cx = ((box_center.x - main_rect.left()) / main_rect.width().max(1.0))
                                .clamp(0.06, 0.94);
                            let cy = ((box_center.y - main_rect.top()) / main_rect.height().max(1.0))
                                .clamp(0.08, 0.90);
                            prefs.ntp_search_x = cx;
                            prefs.ntp_search_y = cy;
                        }
                    }
                    if grip_resp.dragged() {
                        if let Some(ptr) = ui.ctx().pointer_interact_pos() {
                            let target = ptr + state.ntp_drag_grab_offset;
                            let mut nx = ((target.x - main_rect.left()) / main_rect.width().max(1.0))
                                .clamp(0.06, 0.94);
                            let mut ny = ((target.y - main_rect.top()) / main_rect.height().max(1.0))
                                .clamp(0.08, 0.90);
                            // Gentle magnetic snap to horizontal & vertical center.
                            if (nx - 0.5).abs() < 0.016 {
                                nx = 0.5;
                            }
                            if (ny - 0.5).abs() < 0.016 {
                                ny = 0.5;
                            }
                            prefs.ntp_search_x = nx;
                            prefs.ntp_search_y = ny;
                        }
                    }
                    if grip_resp.drag_stopped() {
                        state.ntp_dragging_search = false;
                        actions.push(PageAction::SavePreferences);
                    }

                    icon(ui, icons::SEARCH, 17.0, t.muted());
                    ui.add_space(4.0);
                    let edit_w = (ui.available_width() - 62.0).max(120.0);
                    let ntp_ar = crate::arabic::contains_arabic(&state.ntp_search);
                    let ntp_font = crate::arabic::input_font(&state.ntp_search, 14.5);
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut state.ntp_search)
                            .frame(egui::Frame::default())
                            .desired_width(edit_w)
                            .font(ntp_font)
                            .horizontal_align(if ntp_ar {
                                egui::Align::Max
                            } else {
                                egui::Align::Min
                            })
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
                    if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        ntp_submitted = true;
                    }
                    ui.add_space(6.0);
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
            });
        let _ = frame_out;
    });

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
                            let (rect, resp) =
                                ui.allocate_exact_size(egui::vec2(row_w, 32.0), Sense::click());
                            let is_sel = state.ntp_suggest_selected == Some(i);
                            if is_sel || resp.hovered() {
                                ui.painter().rect_filled(rect, shape.corner(8), t.hover());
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
}

/// Animated pill toggle button used inside the live layout customizer.
fn seg_chip(
    ui: &mut egui::Ui,
    t: Theme,
    shape: ShapeStyle,
    selected: bool,
    label: String,
) -> bool {
    let id = ui.make_persistent_id(("bold_seg_chip", &label));
    let sel_t = ui.ctx().animate_bool_with_time(id, selected, 0.16);
    let fill = mix(t.raised(), t.accent(), sel_t);
    let ink = mix(t.secondary(), t.accent_ink(), sel_t);
    let border = mix(t.border(), t.accent(), sel_t);
    ui.add(
        egui::Button::new(RichText::new(label).size(11.5).color(ink))
            .fill(fill)
            .stroke(Stroke::new(1.0_f32, border))
            .corner_radius(shape.corner(8))
            .min_size(egui::vec2(0.0, 26.0)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
    .clicked()
}

/// Shared interface & New Tab customization controls rendered both inside the
/// New Tab live side drawer and in Settings → Customize Interface.
fn render_layout_customizer_controls(
    ui: &mut egui::Ui,
    t: Theme,
    shape: ShapeStyle,
    state: &mut InternalPagesState,
    prefs: &mut BrowserPreferences,
    actions: &mut Vec<PageAction>,
    compact: bool,
) {
    let mut changed = false;

    // 1. Quick Layout Presets.
    micro_label(ui, t, tr("Presets"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
        if seg_chip(ui, t, shape, false, tr("Classic")) {
            prefs.reset_layout();
            changed = true;
        }
        if seg_chip(ui, t, shape, false, tr("Minimal")) {
            prefs.ntp_search_free_pos = false;
            prefs.toolbar_position = ToolbarPosition::Top;
            prefs.tabs_position = TabsPosition::Top;
            prefs.toolbar_density = ToolbarDensity::Compact;
            prefs.ntp_search_pos = NtpSearchPosition::Center;
            prefs.ntp_align = NtpAlignment::Center;
            prefs.ntp_search_width = 540.0;
            prefs.ntp_logo_pos = NtpLogoPosition::AboveSearch;
            prefs.ntp_show_theme_strip = false;
            prefs.ntp_show_shortcuts = true;
            prefs.ntp_show_stats = false;
            prefs.ntp_show_hints = false;
            prefs.ntp_shortcuts_above_search = false;
            changed = true;
        }
        if seg_chip(ui, t, shape, false, tr("Vertical Pro")) {
            prefs.ntp_search_free_pos = false;
            prefs.tabs_position = TabsPosition::Left;
            prefs.toolbar_position = ToolbarPosition::Top;
            prefs.toolbar_density = ToolbarDensity::Compact;
            prefs.ntp_search_pos = NtpSearchPosition::Top;
            prefs.ntp_align = NtpAlignment::Left;
            prefs.ntp_logo_pos = NtpLogoPosition::TopLeft;
            prefs.ntp_show_shortcuts = true;
            prefs.ntp_show_stats = true;
            changed = true;
        }
        if seg_chip(ui, t, shape, false, tr("Bottom Dock")) {
            prefs.ntp_search_free_pos = false;
            prefs.toolbar_position = ToolbarPosition::Bottom;
            prefs.tabs_position = TabsPosition::Bottom;
            prefs.ntp_search_pos = NtpSearchPosition::Bottom;
            prefs.ntp_align = NtpAlignment::Center;
            prefs.ntp_logo_pos = NtpLogoPosition::AboveSearch;
            changed = true;
        }
        if seg_chip(ui, t, shape, false, tr("Split Image")) {
            prefs.ntp_search_free_pos = false;
            prefs.bg_fit = BgFit::CardRight;
            prefs.ntp_align = NtpAlignment::Left;
            prefs.ntp_search_pos = NtpSearchPosition::Center;
            prefs.ntp_logo_pos = NtpLogoPosition::AboveSearch;
            changed = true;
        }
    });

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(10.0);

    // 2. Browser Chrome Layout (toolbar + tabs + density).
    ui.label(RichText::new(tr("Browser Layout")).strong().size(12.5).color(t.ink()));
    ui.add_space(6.0);

    micro_label(ui, t, tr("Address & search bar"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        for pos in ToolbarPosition::ALL {
            let lbl = match pos {
                ToolbarPosition::Top => tr("Top"),
                ToolbarPosition::Bottom => tr("Bottom"),
            };
            if seg_chip(ui, t, shape, prefs.toolbar_position == pos, lbl) {
                prefs.toolbar_position = pos;
                changed = true;
            }
        }
    });

    ui.add_space(8.0);
    micro_label(ui, t, tr("Tabs position"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        for pos in TabsPosition::ALL {
            let lbl = match pos {
                TabsPosition::Top => tr("Top"),
                TabsPosition::Bottom => tr("Bottom"),
                TabsPosition::Left => tr("Left"),
                TabsPosition::Right => tr("Right"),
            };
            if seg_chip(ui, t, shape, prefs.tabs_position == pos, lbl) {
                prefs.tabs_position = pos;
                changed = true;
            }
        }
    });

    ui.add_space(8.0);
    micro_label(ui, t, tr("Bar density"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        for d in ToolbarDensity::ALL {
            let lbl = match d {
                ToolbarDensity::Compact => tr("Compact"),
                ToolbarDensity::Comfortable => tr("Comfortable"),
                ToolbarDensity::Spacious => tr("Spacious"),
            };
            if seg_chip(ui, t, shape, prefs.toolbar_density == d, lbl) {
                prefs.toolbar_density = d;
                changed = true;
            }
        }
    });

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(10.0);

    // 3. New Tab Search & Logo placement.
    ui.label(RichText::new(tr("New Tab Search")).strong().size(12.5).color(t.ink()));
    ui.add_space(4.0);
    ui.label(
        RichText::new(tr("Tip: Grab the grip handle on the search bar to drag & drop it anywhere!"))
            .size(11.0)
            .color(t.muted()),
    );
    if prefs.ntp_search_free_pos {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(tr("Free position active (dragged)"))
                    .size(11.0)
                    .color(t.accent()),
            );
            if ui.small_button(tr("Reset search position")).clicked() {
                prefs.ntp_search_free_pos = false;
                prefs.ntp_search_x = 0.50;
                prefs.ntp_search_y = 0.42;
                changed = true;
            }
        });
    }
    ui.add_space(6.0);

    micro_label(ui, t, tr("Search position"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        for pos in NtpSearchPosition::ALL {
            let lbl = match pos {
                NtpSearchPosition::Top => tr("Top"),
                NtpSearchPosition::Center => tr("Center"),
                NtpSearchPosition::Bottom => tr("Bottom"),
            };
            if seg_chip(
                ui,
                t,
                shape,
                !prefs.ntp_search_free_pos && prefs.ntp_search_pos == pos,
                lbl,
            ) {
                prefs.ntp_search_pos = pos;
                prefs.ntp_search_free_pos = false;
                changed = true;
            }
        }
    });

    ui.add_space(8.0);
    micro_label(ui, t, tr("Alignment"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        for a in NtpAlignment::ALL {
            let lbl = match a {
                NtpAlignment::Left => tr("Left"),
                NtpAlignment::Center => tr("Center"),
                NtpAlignment::Right => tr("Right"),
            };
            if seg_chip(ui, t, shape, prefs.ntp_align == a, lbl) {
                prefs.ntp_align = a;
                prefs.ntp_search_free_pos = false;
                changed = true;
            }
        }
    });

    ui.add_space(8.0);
    micro_label(ui, t, tr("Search width"));
    if ui
        .add(
            egui::Slider::new(&mut prefs.ntp_search_width, 380.0..=760.0)
                .suffix(" px")
                .step_by(10.0),
        )
        .changed()
    {
        changed = true;
    }

    ui.add_space(8.0);
    micro_label(ui, t, tr("Logo position"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        for pos in NtpLogoPosition::ALL {
            let lbl = match pos {
                NtpLogoPosition::AboveSearch => tr("Above search"),
                NtpLogoPosition::TopLeft => tr("Top left"),
                NtpLogoPosition::TopRight => tr("Top right"),
                NtpLogoPosition::Hidden => tr("Hidden"),
            };
            if seg_chip(ui, t, shape, prefs.ntp_logo_pos == pos, lbl) {
                prefs.ntp_logo_pos = pos;
                changed = true;
            }
        }
    });

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(10.0);

    // 4. Background Image & Placement.
    ui.label(RichText::new(tr("Image & Background")).strong().size(12.5).color(t.ink()));
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button(tr("Choose image...")).clicked() {
            actions.push(PageAction::OpenBackgroundImagePicker);
        }
        if prefs.background_image.is_some() && ui.button(tr("Reset")).clicked() {
            prefs.background_image = None;
            state.background_path_input.clear();
            actions.push(PageAction::Reload);
            changed = true;
        }
    });
    if prefs.background_image.is_none()
        && matches!(prefs.bg_fit, BgFit::CardLeft | BgFit::CardRight | BgFit::TopBanner)
    {
        ui.add_space(4.0);
        ui.label(
            RichText::new(tr("Pick a background image to see card/banner placement."))
                .size(11.0)
                .color(t.warn_color()),
        );
    }

    ui.add_space(8.0);
    micro_label(ui, t, tr("Image style"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        for fit in BgFit::ALL {
            let lbl = match fit {
                BgFit::Cover => tr("Full cover"),
                BgFit::Contain => tr("Contain"),
                BgFit::CardLeft => tr("Left card"),
                BgFit::CardRight => tr("Right card"),
                BgFit::TopBanner => tr("Top banner"),
            };
            if seg_chip(ui, t, shape, prefs.bg_fit == fit, lbl) {
                prefs.bg_fit = fit;
                changed = true;
            }
        }
    });

    ui.add_space(8.0);
    micro_label(ui, t, tr("Image anchor"));
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        for pos in BgPosition::ALL {
            let lbl = match pos {
                BgPosition::Center => tr("Center"),
                BgPosition::Top => tr("Top"),
                BgPosition::Bottom => tr("Bottom"),
                BgPosition::Left => tr("Left"),
                BgPosition::Right => tr("Right"),
            };
            if seg_chip(ui, t, shape, prefs.bg_position == pos, lbl) {
                prefs.bg_position = pos;
                changed = true;
            }
        }
    });

    ui.add_space(8.0);
    micro_label(ui, t, tr("Background dim"));
    if ui
        .add(
            egui::Slider::new(&mut prefs.bg_dim, 0.0..=0.85)
                .custom_formatter(|v, _| format!("{:.0}%", v * 100.0)),
        )
        .changed()
    {
        changed = true;
    }

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(10.0);

    // 5. Widgets & Order.
    ui.label(RichText::new(tr("Widgets & Order")).strong().size(12.5).color(t.ink()));
    ui.add_space(4.0);
    changed |= ui.checkbox(&mut prefs.ntp_show_theme_strip, tr("Quick theme bar")).changed();
    changed |= ui.checkbox(&mut prefs.ntp_show_shortcuts, tr("Shortcuts")).changed();
    changed |= ui.checkbox(&mut prefs.ntp_show_stats, tr("Bold Shield stats")).changed();
    changed |= ui.checkbox(&mut prefs.ntp_show_hints, tr("Keyboard hints")).changed();
    changed |= ui
        .checkbox(&mut prefs.ntp_shortcuts_above_search, tr("Shortcuts above search"))
        .changed();

    if compact {
        ui.add_space(10.0);
        ui.separator();
        ui.add_space(8.0);
        micro_label(ui, t, tr("Shape"));
        ui.add_space(4.0);
        shape_picker(ui, t, shape, prefs, actions);
    }

    ui.add_space(12.0);
    if ui
        .add(
            egui::Button::new(RichText::new(tr("Reset layout")).size(12.0).color(t.secondary()))
                .fill(t.raised())
                .stroke(Stroke::new(1.0_f32, t.border()))
                .corner_radius(shape.corner(9)),
        )
        .clicked()
    {
        prefs.reset_layout();
        changed = true;
    }

    if changed {
        actions.push(PageAction::SavePreferences);
    }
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
            let pop = ui.ctx().animate_bool_with_time(
                resp.id.with("theme_swatch_pop"),
                hovered || selected,
                0.16,
            );
            let lift = -2.0 * if hovered { pop } else { 0.0 };
            let center = rect.center() + egui::vec2(0.0, lift);
            let rad = sw * 0.5 * (1.0 + 0.14 * pop);
            if pop > 0.01 {
                let ring_col = if selected {
                    t.accent()
                } else {
                    mix(Color32::TRANSPARENT, t.strong_border(), pop)
                };
                painter.circle_stroke(
                    center,
                    rad + 2.4,
                    Stroke::new(if selected { 1.6 } else { 1.1 }, ring_col),
                );
            }
            painter.circle_filled(center, rad, p.bg);
            painter.circle_stroke(
                center,
                rad - 0.5,
                Stroke::new(1.0_f32, p.strong_border),
            );
            // Two-tone signature: theme surface with an accent core.
            painter.circle_filled(center, rad * 0.54, p.accent);
            if resp
                .on_hover_cursor(egui::CursorIcon::PointingHand)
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
            let anim = ui.ctx().animate_bool_with_time(
                resp.id.with("shape_btn_anim"),
                hovered || selected,
                0.16,
            );
            let draw_rect = rect.translate(egui::vec2(0.0, if hovered { -1.8 * anim } else { 0.0 }));
            let painter = ui.painter();
            let fill = if selected {
                t.accent_soft()
            } else {
                mix(t.raised(), t.hover(), anim)
            };
            let border = if selected {
                t.accent()
            } else {
                mix(t.border(), t.strong_border(), anim)
            };
            let radius = match variant {
                ShapeStyle::Rounded => CornerRadius::same(8),
                ShapeStyle::Pill => CornerRadius::same(13),
                ShapeStyle::Sharp => CornerRadius::same(2),
            };
            painter.rect_filled(draw_rect, radius, fill);
            painter.rect_stroke(draw_rect, radius, Stroke::new(1.0_f32, border), StrokeKind::Inside);
            painter.text(
                draw_rect.center(),
                egui::Align2::CENTER_CENTER,
                variant.glyph(),
                icons::font(12.0),
                if selected { t.accent() } else { mix(t.secondary(), t.ink(), anim) },
            );
            if resp
                .on_hover_cursor(egui::CursorIcon::PointingHand)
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
                // Fluid spring-lift + accent glow + icon pop on hover.
                let hov = ui.ctx().animate_bool_with_time(
                    resp.id.with("shortcut_hover"),
                    hovered,
                    0.18,
                );
                let lift = -4.0 * hov;
                let draw_rect = rect.translate(egui::vec2(0.0, lift));
                let bg = mix(t.card(), t.raised(), hov);
                let border = mix(t.border(), t.accent(), hov * 0.85);
                let painter = ui.painter();
                painter.rect_filled(draw_rect, shape.corner(12), bg);
                painter.rect_stroke(
                    draw_rect,
                    shape.corner(12),
                    Stroke::new(1.0 + 0.5 * hov, border),
                    StrokeKind::Inside,
                );
                if hov > 0.02 {
                    let bar_w = (draw_rect.width() - 28.0) * hov;
                    let bar = Rect::from_center_size(
                        egui::pos2(draw_rect.center().x, draw_rect.bottom() - 2.0),
                        egui::vec2(bar_w.max(2.0), 2.0),
                    );
                    painter.rect_filled(bar, CornerRadius::same(1), t.accent());
                }
                // Icon chip: scales gently on hover.
                let chip_sz = 32.0 + 3.5 * hov;
                let chip = Rect::from_center_size(
                    egui::pos2(draw_rect.center().x, draw_rect.top() + 30.0),
                    egui::vec2(chip_sz, chip_sz),
                );
                painter.rect_filled(chip, shape.corner(8), mix(t.raised(), t.hover(), hov));
                let favicon = url_host(url).and_then(|h| favicons.get(&h));
                if let Some(tex) = favicon {
                    let icon_sz = 20.0 + 2.5 * hov;
                    let icon_rect = Rect::from_center_size(chip.center(), egui::vec2(icon_sz, icon_sz));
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
                        icons::font(16.0 + 1.5 * hov),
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
                    egui::pos2(draw_rect.center().x, draw_rect.bottom() - 20.0),
                    egui::Align2::CENTER_CENTER,
                    label,
                    FontId::proportional(12.0),
                    mix(t.secondary(), t.ink(), hov),
                );
                if resp
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(url)
                    .clicked()
                {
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
                let hq_ar = crate::arabic::contains_arabic(&state.history_query);
                let hq_font = crate::arabic::input_font(&state.history_query, 13.5);
                ui.add(
                    egui::TextEdit::singleline(&mut state.history_query)
                        .font(hq_font)
                        .horizontal_align(if hq_ar {
                            egui::Align::Max
                        } else {
                            egui::Align::Min
                        })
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
                                            let trimmed = dl.path.trim();
                                            let p = std::path::Path::new(trimmed);
                                            if !trimmed.starts_with(r"\\")
                                                && !trimmed.starts_with("//")
                                                && p.exists()
                                            {
                                                let safe = p
                                                    .canonicalize()
                                                    .ok()
                                                    .and_then(|c| {
                                                        c.to_str().map(|s| {
                                                            s.strip_prefix(r"\\?\")
                                                                .unwrap_or(s)
                                                                .to_string()
                                                        })
                                                    })
                                                    .unwrap_or_else(|| trimmed.to_string());
                                                #[cfg(target_os = "windows")]
                                                let _ = std::process::Command::new("explorer.exe")
                                                    .arg(format!("/select,{safe}"))
                                                    .spawn();
                                            }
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
                        let ss_ar = crate::arabic::contains_arabic(&state.settings_search);
                        let ss_font = crate::arabic::input_font(&state.settings_search, 13.0);
                        let edit = ui.add(
                            egui::TextEdit::singleline(&mut state.settings_search)
                                .frame(egui::Frame::new())
                                .desired_width((ui.available_width() - 48.0).max(160.0))
                                .font(ss_font)
                                .horizontal_align(if ss_ar {
                                    egui::Align::Max
                                } else {
                                    egui::Align::Min
                                })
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

            // Customize Interface & New Tab Layout.
            if section_matches("customize layout toolbar tabs vertical bottom search position width logo image card banner dim widgets تخصيص الواجهة شريط البحث التبويبات الصورة الشعار") {
            card_frame(ui, t, shape, |ui| {
                card_title(ui, t, icons::SLIDERS_HORIZONTAL, tr("Customize Interface"));
                ui.label(
                    RichText::new(tr("Move the search bar, tabs, logo, and background image to build your own layout."))
                        .size(11.5)
                        .color(t.muted()),
                );
                ui.add_space(10.0);
                render_layout_customizer_controls(ui, t, shape, state, prefs, actions, false);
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
            if section_matches("bold shield filter lists ads trackers easylist easyprivacy tracking cookies storage fingerprint webrtc cname referrer youtube sponsor sponsorblock الدرع التصفية الإعلانات البصمة يوتيوب اليوتيوبرز") {
            card_frame(ui, t, shape, |ui| {
                card_title(ui, t, icons::SHIELD_CHECK, tr("Bold Shield & Filter Lists"));
                let mut cfg = shield.config();
                let mut changed = false;
                changed |= ui.checkbox(&mut cfg.enabled, tr("Bold Shield enabled globally")).changed();
                changed |= ui
                    .checkbox(&mut cfg.block_ads, tr("Block ads & trackers (EasyList + EasyPrivacy)"))
                    .changed();
                if ui
                    .checkbox(
                        &mut prefs.youtube_sponsor_skip,
                        tr("Skip YouTube creator sponsor segments automatically (SponsorBlock)"),
                    )
                    .changed()
                {
                    set_sponsor_skip(prefs.youtube_sponsor_skip);
                    actions.push(PageAction::SavePreferences);
                }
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
