//! Theme catalogue, shape system, bundled fonts (Geist, Tajawal Arabic,
//! Lucide icons) and egui visual styling for Bold.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Mesh, Painter, Pos2, Shadow,
    Shape, Stroke, Visuals,
};
use serde::{Deserialize, Serialize};

/// Global "Liquid Glass" switch. When enabled every palette lookup returns
/// translucent glass-like surfaces, and the host paints a soft ambient light
/// backdrop behind the chrome, tabs and cards.
static GLASS: AtomicBool = AtomicBool::new(false);

pub fn set_glass(on: bool) {
    GLASS.store(on, Ordering::Relaxed);
}

pub fn glass_enabled() -> bool {
    GLASS.load(Ordering::Relaxed)
}

fn with_alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// Smoothly blends two colours; used for animated hover/active/focus states.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let l = |x: u8, y: u8| -> u8 {
        (x as f32 + (y as f32 - x as f32) * t).round().clamp(0.0, 255.0) as u8
    };
    Color32::from_rgba_unmultiplied(
        l(a.r(), b.r()),
        l(a.g(), b.g()),
        l(a.b(), b.b()),
        l(a.a(), b.a()),
    )
}

/// Turns an opaque palette into the translucent Liquid Glass variant.
pub fn glassify(p: Palette) -> Palette {
    let (bg_a, page_a, card_a, raised_a, hover_a) = if p.dark {
        (176, 96, 170, 190, 218)
    } else {
        (182, 112, 210, 226, 240)
    };
    let (border, strong_border) = if p.dark {
        (
            Color32::from_rgba_unmultiplied(255, 255, 255, 28),
            Color32::from_rgba_unmultiplied(255, 255, 255, 70),
        )
    } else {
        (
            Color32::from_rgba_unmultiplied(36, 42, 54, 34),
            Color32::from_rgba_unmultiplied(36, 42, 54, 78),
        )
    };
    Palette {
        bg: with_alpha(p.bg, bg_a),
        page: with_alpha(p.page, page_a),
        card: with_alpha(p.card, card_a),
        raised: with_alpha(p.raised, raised_a),
        hover: with_alpha(p.hover, hover_a),
        border,
        strong_border,
        ..p
    }
}

fn radial_glow(painter: &Painter, center: Pos2, radius: f32, color: Color32) {
    const STEPS: usize = 56;
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, color);
    for i in 0..STEPS {
        let angle = i as f32 / STEPS as f32 * std::f32::consts::TAU;
        mesh.colored_vertex(
            center + egui::vec2(angle.cos() * radius, angle.sin() * radius),
            Color32::TRANSPARENT,
        );
    }
    for i in 0..STEPS {
        let next = (i + 1) % STEPS;
        mesh.add_triangle(0, 1 + i as u32, 1 + next as u32);
    }
    painter.add(Shape::mesh(mesh));
}

/// Paints the ambient backdrop behind every Liquid Glass surface: the base
/// theme background with three large, soft accent glows and a faint top sheen.
pub fn paint_glass_backdrop(ui: &egui::Ui, theme: Theme) {
    let base = theme.base_palette();
    let rect = ui.max_rect();
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::ZERO, base.bg);
    if rect.width() < 4.0 || rect.height() < 4.0 {
        return;
    }
    let w = rect.width();
    let h = rect.height();
    let reach = w.max(h);
    let accent = base.accent;
    let second = Color32::from_rgb(accent.b(), accent.r(), accent.g());
    let third = Color32::from_rgb(
        ((accent.r() as u16 + accent.g() as u16) / 2) as u8,
        accent.b(),
        accent.g(),
    );
    let (a1, a2, a3) = if base.dark { (66, 46, 34) } else { (84, 66, 52) };
    radial_glow(
        painter,
        egui::pos2(rect.right() - w * 0.10, rect.top() + h * 0.04),
        reach * 0.62,
        with_alpha(accent, a1),
    );
    radial_glow(
        painter,
        egui::pos2(rect.left() + w * 0.06, rect.bottom() - h * 0.02),
        reach * 0.58,
        with_alpha(second, a2),
    );
    radial_glow(
        painter,
        egui::pos2(rect.left() + w * 0.46, rect.top() + h * 0.56),
        reach * 0.44,
        with_alpha(third, a3),
    );
    // Soft top sheen, like light catching the edge of a glass sheet.
    let mut sheen = Mesh::default();
    let top = with_alpha(Color32::WHITE, if base.dark { 16 } else { 54 });
    sheen.colored_vertex(rect.left_top(), top);
    sheen.colored_vertex(rect.right_top(), top);
    sheen.colored_vertex(rect.right_bottom(), Color32::TRANSPARENT);
    sheen.colored_vertex(rect.left_bottom(), Color32::TRANSPARENT);
    sheen.add_triangle(0, 1, 2);
    sheen.add_triangle(0, 2, 3);
    painter.add(Shape::mesh(sheen));
}

const GEIST_REGULAR: &[u8] = include_bytes!("../../../assets/fonts/Geist-Regular.ttf");
const GEIST_MEDIUM: &[u8] = include_bytes!("../../../assets/fonts/Geist-Medium.ttf");
const GEIST_MONO_REGULAR: &[u8] = include_bytes!("../../../assets/fonts/GeistMono-Regular.ttf");
const TAJAWAL_REGULAR: &[u8] = include_bytes!("../../../assets/fonts/Tajawal-Regular.ttf");
const TAJAWAL_MEDIUM: &[u8] = include_bytes!("../../../assets/fonts/Tajawal-Medium.ttf");
const LUCIDE_TTF: &[u8] = include_bytes!("../../../assets/fonts/lucide.ttf");

/// A complete colour palette for one Bold theme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub dark: bool,
    pub bg: Color32,
    pub page: Color32,
    pub card: Color32,
    pub raised: Color32,
    pub hover: Color32,
    pub ink: Color32,
    pub secondary: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_ink: Color32,
    pub border: Color32,
    pub strong_border: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub danger: Color32,
    pub private_bg: Color32,
    pub private_ink: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

/// Available colour themes for Bold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Theme {
    /// Dark neutral surfaces with an ember accent (default).
    #[default]
    Obsidian,
    /// Warm charcoal with glowing amber.
    WolfEmber,
    /// Deep navy with champagne gold.
    MidnightGold,
    /// Dark wine with rose gold.
    Bordeaux,
    /// Near-black forest with jade.
    EmeraldNoir,
    /// Monochrome graphite with silver.
    Graphite,
    /// Deep plum with orchid.
    PlumVelvet,
    /// Clean daylight surfaces with terracotta ember.
    Ivory,
    /// Warm cream paper with burnt sienna.
    DesertSand,
    /// Cool pale blue with cobalt.
    Frost,
}

impl Theme {
    pub const ALL: [Theme; 10] = [
        Theme::Obsidian,
        Theme::WolfEmber,
        Theme::MidnightGold,
        Theme::Bordeaux,
        Theme::EmeraldNoir,
        Theme::Graphite,
        Theme::PlumVelvet,
        Theme::Ivory,
        Theme::DesertSand,
        Theme::Frost,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Theme::Obsidian => "Obsidian",
            Theme::WolfEmber => "Wolf Ember",
            Theme::MidnightGold => "Midnight Gold",
            Theme::Bordeaux => "Bordeaux",
            Theme::EmeraldNoir => "Emerald Noir",
            Theme::Graphite => "Graphite",
            Theme::PlumVelvet => "Plum Velvet",
            Theme::Ivory => "Ivory",
            Theme::DesertSand => "Desert Sand",
            Theme::Frost => "Frost",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            Theme::Obsidian => "Neutral carbon + ember",
            Theme::WolfEmber => "Warm charcoal + amber",
            Theme::MidnightGold => "Navy + champagne gold",
            Theme::Bordeaux => "Wine + rose gold",
            Theme::EmeraldNoir => "Forest black + jade",
            Theme::Graphite => "Monochrome + silver",
            Theme::PlumVelvet => "Plum + orchid",
            Theme::Ivory => "Daylight paper + terracotta",
            Theme::DesertSand => "Cream + burnt sienna",
            Theme::Frost => "Pale blue + cobalt",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Theme::Obsidian => "obsidian",
            Theme::WolfEmber => "wolf_ember",
            Theme::MidnightGold => "midnight_gold",
            Theme::Bordeaux => "bordeaux",
            Theme::EmeraldNoir => "emerald_noir",
            Theme::Graphite => "graphite",
            Theme::PlumVelvet => "plum_velvet",
            Theme::Ivory => "ivory",
            Theme::DesertSand => "desert_sand",
            Theme::Frost => "frost",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "wolf_ember" => Theme::WolfEmber,
            "midnight_gold" => Theme::MidnightGold,
            "bordeaux" => Theme::Bordeaux,
            "emerald_noir" => Theme::EmeraldNoir,
            "graphite" => Theme::Graphite,
            "plum_velvet" => Theme::PlumVelvet,
            "ivory" | "light" => Theme::Ivory,
            "desert_sand" => Theme::DesertSand,
            "frost" => Theme::Frost,
            _ => Theme::Obsidian,
        }
    }

    pub fn is_dark(self) -> bool {
        self.base_palette().dark
    }

    /// Palette with Liquid Glass translucency applied when the global glass
    /// switch is on, otherwise the plain opaque palette.
    pub fn palette(self) -> Palette {
        let base = self.base_palette();
        if glass_enabled() {
            glassify(base)
        } else {
            base
        }
    }

    /// Opaque base palette, independent of the Liquid Glass switch.
    pub fn base_palette(self) -> Palette {
        let p = |dark: bool, bg: (u8, u8, u8), page: (u8, u8, u8), card: (u8, u8, u8), raised: (u8, u8, u8), hover: (u8, u8, u8), ink: (u8, u8, u8), secondary: (u8, u8, u8), muted: (u8, u8, u8), accent: (u8, u8, u8), accent_ink: (u8, u8, u8), border: (u8, u8, u8), strong_border: (u8, u8, u8), ok: (u8, u8, u8), warn: (u8, u8, u8), danger: (u8, u8, u8), private_bg: (u8, u8, u8), private_ink: (u8, u8, u8)| Palette {
            dark,
            bg: rgb(bg.0, bg.1, bg.2),
            page: rgb(page.0, page.1, page.2),
            card: rgb(card.0, card.1, card.2),
            raised: rgb(raised.0, raised.1, raised.2),
            hover: rgb(hover.0, hover.1, hover.2),
            ink: rgb(ink.0, ink.1, ink.2),
            secondary: rgb(secondary.0, secondary.1, secondary.2),
            muted: rgb(muted.0, muted.1, muted.2),
            accent: rgb(accent.0, accent.1, accent.2),
            accent_ink: rgb(accent_ink.0, accent_ink.1, accent_ink.2),
            border: rgb(border.0, border.1, border.2),
            strong_border: rgb(strong_border.0, strong_border.1, strong_border.2),
            ok: rgb(ok.0, ok.1, ok.2),
            warn: rgb(warn.0, warn.1, warn.2),
            danger: rgb(danger.0, danger.1, danger.2),
            private_bg: rgb(private_bg.0, private_bg.1, private_bg.2),
            private_ink: rgb(private_ink.0, private_ink.1, private_ink.2),
        };

        match self {
            Theme::Obsidian => p(
                true, (13, 13, 15), (17, 17, 20), (22, 22, 26), (32, 32, 37), (43, 43, 49),
                (240, 240, 242), (168, 168, 175), (122, 122, 130), (234, 118, 42), (255, 255, 255),
                (40, 40, 46), (58, 58, 66), (86, 200, 132), (234, 172, 74), (236, 100, 92),
                (40, 32, 56), (206, 186, 246),
            ),
            Theme::WolfEmber => p(
                true, (18, 16, 14), (22, 19, 17), (28, 24, 21), (40, 34, 30), (53, 45, 39),
                (244, 239, 232), (182, 172, 162), (136, 126, 116), (242, 134, 52), (255, 255, 255),
                (56, 47, 40), (78, 65, 54), (96, 200, 140), (236, 176, 84), (238, 104, 92),
                (46, 34, 52), (226, 200, 240),
            ),
            Theme::MidnightGold => p(
                true, (8, 12, 22), (11, 16, 29), (15, 21, 37), (24, 33, 55), (34, 46, 74),
                (236, 240, 250), (164, 176, 200), (116, 128, 152), (214, 176, 98), (22, 16, 6),
                (34, 46, 72), (56, 72, 106), (98, 204, 154), (230, 182, 84), (238, 106, 98),
                (30, 26, 62), (204, 190, 250),
            ),
            Theme::Bordeaux => p(
                true, (18, 10, 13), (24, 13, 17), (31, 17, 22), (46, 25, 32), (62, 34, 42),
                (248, 238, 238), (198, 168, 172), (142, 114, 120), (234, 164, 140), (30, 12, 8),
                (64, 36, 44), (90, 52, 62), (112, 202, 152), (234, 172, 84), (242, 98, 96),
                (46, 26, 54), (234, 194, 242),
            ),
            Theme::EmeraldNoir => p(
                true, (8, 15, 13), (11, 20, 17), (14, 26, 22), (21, 38, 32), (29, 52, 44),
                (232, 244, 238), (156, 184, 171), (108, 136, 123), (112, 216, 170), (6, 24, 16),
                (30, 54, 46), (48, 80, 68), (112, 216, 170), (234, 182, 92), (238, 102, 94),
                (36, 28, 60), (206, 188, 248),
            ),
            Theme::Graphite => p(
                true, (16, 16, 17), (20, 20, 22), (25, 25, 28), (36, 36, 40), (50, 50, 56),
                (244, 244, 246), (172, 172, 178), (124, 124, 132), (228, 228, 234), (18, 18, 20),
                (46, 46, 52), (66, 66, 74), (150, 212, 172), (226, 192, 112), (238, 122, 114),
                (40, 34, 56), (216, 202, 246),
            ),
            Theme::PlumVelvet => p(
                true, (15, 10, 20), (19, 13, 26), (25, 17, 34), (37, 25, 50), (51, 35, 68),
                (242, 236, 248), (182, 168, 198), (134, 120, 150), (208, 152, 246), (24, 10, 36),
                (52, 38, 70), (76, 56, 100), (126, 214, 162), (238, 182, 98), (244, 106, 118),
                (50, 30, 68), (240, 204, 255),
            ),
            Theme::Ivory => p(
                false, (243, 242, 239), (252, 251, 249), (255, 255, 255), (236, 235, 231), (226, 224, 219),
                (26, 26, 29), (88, 88, 94), (126, 126, 133), (188, 76, 22), (255, 255, 255),
                (222, 220, 214), (204, 202, 196), (24, 132, 76), (170, 100, 14), (196, 48, 42),
                (236, 229, 248), (86, 42, 148),
            ),
            Theme::DesertSand => p(
                false, (242, 236, 226), (251, 247, 240), (255, 252, 247), (235, 226, 214), (224, 212, 196),
                (40, 31, 24), (104, 86, 72), (142, 124, 108), (182, 92, 44), (255, 250, 244),
                (222, 210, 194), (202, 188, 170), (36, 132, 84), (168, 98, 12), (186, 54, 44),
                (236, 226, 248), (92, 48, 150),
            ),
            Theme::Frost => p(
                false, (238, 242, 248), (250, 252, 255), (255, 255, 255), (228, 235, 245), (214, 224, 240),
                (18, 26, 40), (72, 86, 110), (120, 134, 156), (46, 98, 214), (255, 255, 255),
                (210, 220, 236), (190, 202, 222), (22, 130, 86), (170, 100, 14), (190, 48, 48),
                (232, 230, 250), (70, 48, 160),
            ),
        }
    }

    pub fn bg(self) -> Color32 { self.palette().bg }
    pub fn page(self) -> Color32 { self.palette().page }
    pub fn card(self) -> Color32 { self.palette().card }
    pub fn raised(self) -> Color32 { self.palette().raised }
    pub fn hover(self) -> Color32 { self.palette().hover }
    pub fn ink(self) -> Color32 { self.palette().ink }
    pub fn secondary(self) -> Color32 { self.palette().secondary }
    pub fn muted(self) -> Color32 { self.palette().muted }
    pub fn accent(self) -> Color32 { self.palette().accent }
    pub fn accent_ink(self) -> Color32 { self.palette().accent_ink }
    pub fn border(self) -> Color32 { self.palette().border }
    pub fn strong_border(self) -> Color32 { self.palette().strong_border }
    pub fn ok_color(self) -> Color32 { self.palette().ok }
    pub fn warn_color(self) -> Color32 { self.palette().warn }
    pub fn danger_color(self) -> Color32 { self.palette().danger }
    pub fn private_bg(self) -> Color32 { self.palette().private_bg }
    pub fn private_ink(self) -> Color32 { self.palette().private_ink }

    /// A subtle translucent accent wash for selected/highlighted surfaces.
    pub fn accent_soft(self) -> Color32 {
        let a = self.accent();
        if self.is_dark() {
            Color32::from_rgba_unmultiplied(a.r(), a.g(), a.b(), 36)
        } else {
            Color32::from_rgba_unmultiplied(a.r(), a.g(), a.b(), 28)
        }
    }

    /// A translucent ink wash used for hover backgrounds and subtle chips.
    pub fn ink_soft(self) -> Color32 {
        let p = self.palette();
        if p.dark {
            Color32::from_rgba_unmultiplied(255, 255, 255, 14)
        } else {
            Color32::from_rgba_unmultiplied(0, 0, 0, 12)
        }
    }
}

/// Geometric shape language applied to tabs, controls and cards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShapeStyle {
    /// Soft rounded rectangles (default).
    #[default]
    Rounded,
    /// Fully pill-shaped controls and capsules.
    Pill,
    /// Architectural near-square corners.
    Sharp,
}

impl ShapeStyle {
    pub const ALL: [ShapeStyle; 3] = [ShapeStyle::Rounded, ShapeStyle::Pill, ShapeStyle::Sharp];

    pub fn label(self) -> &'static str {
        match self {
            ShapeStyle::Rounded => "Rounded",
            ShapeStyle::Pill => "Pill",
            ShapeStyle::Sharp => "Sharp",
        }
    }

    pub fn hint(self) -> &'static str {
        match self {
            ShapeStyle::Rounded => "Soft 8–12 px corners",
            ShapeStyle::Pill => "Capsule buttons and tabs",
            ShapeStyle::Sharp => "Crisp square edges",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ShapeStyle::Rounded => "rounded",
            ShapeStyle::Pill => "pill",
            ShapeStyle::Sharp => "sharp",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "pill" => ShapeStyle::Pill,
            "sharp" => ShapeStyle::Sharp,
            _ => ShapeStyle::Rounded,
        }
    }

    /// Maps a base radius (designed for the Rounded style) to this shape.
    pub fn radius(self, base: u8) -> u8 {
        match self {
            ShapeStyle::Rounded => base,
            ShapeStyle::Pill => {
                if base >= 6 {
                    255
                } else {
                    base
                }
            }
            ShapeStyle::Sharp => (base / 4).max(1),
        }
    }

    pub fn corner(self, base: u8) -> CornerRadius {
        CornerRadius::same(self.radius(base))
    }

    /// Icon for the shape style.
    pub fn glyph(self) -> &'static str {
        match self {
            ShapeStyle::Rounded => crate::icons::CIRCLE,
            ShapeStyle::Pill => crate::icons::MINUS,
            ShapeStyle::Sharp => crate::icons::SQUARE,
        }
    }
}

/// Registers Bold's bundled Geist, Tajawal (Arabic), and Lucide icon fonts.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert("geist".to_owned(), Arc::new(FontData::from_static(GEIST_REGULAR)));
    fonts.font_data.insert("geist-medium".to_owned(), Arc::new(FontData::from_static(GEIST_MEDIUM)));
    fonts.font_data.insert("geist-mono".to_owned(), Arc::new(FontData::from_static(GEIST_MONO_REGULAR)));
    fonts.font_data.insert("arabic".to_owned(), Arc::new(FontData::from_static(TAJAWAL_REGULAR)));
    fonts.font_data.insert("arabic-medium".to_owned(), Arc::new(FontData::from_static(TAJAWAL_MEDIUM)));
    fonts.font_data.insert("lucide".to_owned(), Arc::new(FontData::from_static(LUCIDE_TTF)));

    if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
        family.insert(0, "geist".to_owned());
        family.insert(1, "geist-medium".to_owned());
        family.insert(2, "arabic".to_owned());
        family.insert(3, "arabic-medium".to_owned());
    }
    if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
        family.insert(0, "geist-mono".to_owned());
        family.insert(1, "arabic".to_owned());
    }
    fonts.families.insert(
        FontFamily::Name(crate::icons::ICON_FAMILY.into()),
        vec!["lucide".to_owned(), "geist".to_owned()],
    );
    // Dedicated Arabic-first family so `epaint`/`harfrust` keeps Arabic letters
    // AND spaces in one single RTL font run inside TextEdit inputs (preventing
    // word-order reversal while typing Arabic).
    fonts.families.insert(
        FontFamily::Name("arabic_input".into()),
        vec!["arabic".to_owned(), "arabic-medium".to_owned(), "geist".to_owned()],
    );
    ctx.set_fonts(fonts);
}

/// Applies a Bold theme + shape style to the egui context.
pub fn apply_theme(ctx: &egui::Context, theme: Theme, shape: ShapeStyle) {
    let p = theme.palette();
    let mut visuals = if p.dark { Visuals::dark() } else { Visuals::light() };

    visuals.override_text_color = Some(p.ink);
    visuals.panel_fill = p.bg;
    visuals.window_fill = p.card;
    visuals.extreme_bg_color = p.bg;
    visuals.text_edit_bg_color = Some(p.bg);
    visuals.faint_bg_color = p.card;
    visuals.window_stroke = Stroke::new(1.0_f32, p.border);
    visuals.window_corner_radius = shape.corner(14);
    visuals.menu_corner_radius = shape.corner(10);
    visuals.hyperlink_color = p.accent;
    visuals.warn_fg_color = p.warn;
    visuals.error_fg_color = p.danger;
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(p.accent.r(), p.accent.g(), p.accent.b(), 70);
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
    visuals.window_shadow = Shadow { offset: [0, 6], blur: 22, spread: 0, color: Color32::from_black_alpha(if p.dark { 140 } else { 50 }) };
    visuals.popup_shadow = Shadow { offset: [0, 5], blur: 18, spread: 0, color: Color32::from_black_alpha(if p.dark { 130 } else { 46 }) };
    visuals.interact_cursor = Some(egui::CursorIcon::PointingHand);

    let r = |base: u8| shape.corner(base);

    visuals.widgets.noninteractive.bg_fill = p.card;
    visuals.widgets.noninteractive.weak_bg_fill = p.card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.ink);
    visuals.widgets.noninteractive.corner_radius = r(10);

    visuals.widgets.inactive.bg_fill = p.raised;
    visuals.widgets.inactive.weak_bg_fill = p.raised;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.ink);
    visuals.widgets.inactive.corner_radius = r(9);

    visuals.widgets.hovered.bg_fill = p.hover;
    visuals.widgets.hovered.weak_bg_fill = p.hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.strong_border);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.ink);
    visuals.widgets.hovered.corner_radius = r(9);
    visuals.widgets.hovered.expansion = 0.0;

    visuals.widgets.active.bg_fill = p.accent;
    visuals.widgets.active.weak_bg_fill = p.accent;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.accent_ink);
    visuals.widgets.active.corner_radius = r(9);

    visuals.widgets.open.bg_fill = p.raised;
    visuals.widgets.open.weak_bg_fill = p.raised;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, p.strong_border);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, p.ink);
    visuals.widgets.open.corner_radius = r(9);

    // Pin egui's active theme to the chosen palette's polarity so light themes
    // stay light (and dark themes stay dark) regardless of the OS theme, and
    // so the style below is applied to the theme egui actually renders with.
    let egui_theme = if p.dark { egui::Theme::Dark } else { egui::Theme::Light };
    ctx.set_theme(egui_theme);

    let mut style = (*ctx.style_of(egui_theme)).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.scroll.bar_width = 8.0;
    // Smooth micro-animations for buttons, menus, hover and focus changes.
    style.animation_time = 0.18;
    ctx.set_style_of(egui_theme, style);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_roundtrip_and_polarity() {
        assert!(Theme::Obsidian.is_dark());
        assert!(!Theme::Ivory.is_dark());
        assert!(Theme::WolfEmber.is_dark());
        assert!(Theme::MidnightGold.is_dark());
        assert!(!Theme::Frost.is_dark());
        for t in Theme::ALL {
            assert_eq!(Theme::parse(t.as_str()), t, "theme {}", t.label());
            let _ = t.palette();
        }
        assert_eq!(Theme::parse("dark"), Theme::Obsidian);
        assert_eq!(Theme::parse("light"), Theme::Ivory);
        assert_eq!(Theme::parse("wolf_ember"), Theme::WolfEmber);
    }

    #[test]
    fn shape_roundtrip() {
        for s in ShapeStyle::ALL {
            assert_eq!(ShapeStyle::parse(s.as_str()), s);
        }
        assert_eq!(ShapeStyle::Rounded.radius(10), 10);
        assert_eq!(ShapeStyle::Pill.radius(10), 255);
        assert!(ShapeStyle::Sharp.radius(10) < 10);
    }
}
