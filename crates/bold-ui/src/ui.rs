//! Page viewport painter: renders a `bold-engine` display list inside egui.

use bold_engine::{Color, DisplayList, PaintItem};
use eframe::egui::{
    self, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Pos2, Rect, Sense, Stroke,
    StrokeKind, Vec2,
};

use crate::theme::Theme;

fn to_color32(color: Color) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r, color.g, color.b, color.a)
}

fn corner(radius: f32) -> CornerRadius {
    CornerRadius::same(radius.round().clamp(0.0, 255.0) as u8)
}

/// Paints the page [`DisplayList`] in a vertically scrollable viewport and
/// returns the hyperlink under the pointer when the user clicks a link.
pub fn render_web_viewport(
    ui: &mut egui::Ui,
    theme: Theme,
    display_list: &DisplayList,
    scroll_y: &mut f32,
) -> Option<String> {
    let mut clicked_link = None;
    let content_height = display_list.metrics.content_height.max(1.0);

    let mut area = egui::ScrollArea::vertical()
        .id_salt("bold_web_viewport")
        .auto_shrink([false, false]);
    if *scroll_y > 0.0 {
        area = area.vertical_scroll_offset(*scroll_y);
    }

    let output = area.show(ui, |ui| {
        let width = ui.available_width().max(320.0);
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(width, content_height), Sense::click());
        let origin = rect.min;

        let clip = rect.intersect(ui.clip_rect());
        let painter = ui.painter().with_clip_rect(clip);

        // Page background.
        let bg = if display_list.background.is_transparent() {
            theme.page()
        } else {
            to_color32(display_list.background)
        };
        painter.rect_filled(rect, CornerRadius::ZERO, bg);

        // Visible band in document coordinates for culling.
        let view_top = clip.top() - origin.y - 64.0;
        let view_bottom = clip.bottom() - origin.y + 64.0;

        for item in &display_list.items {
            match item {
                PaintItem::Box(b) => {
                    if b.y + b.height < view_top || b.y > view_bottom {
                        continue;
                    }
                    let r = Rect::from_min_size(
                        Pos2::new(origin.x + b.x, origin.y + b.y),
                        Vec2::new(b.width.max(0.0), b.height.max(0.0)),
                    );
                    let radius = corner(b.border_radius);
                    if !b.background.is_transparent() {
                        let mut fill = to_color32(b.background);
                        if b.opacity < 1.0 {
                            fill = fill.linear_multiply(b.opacity.clamp(0.0, 1.0));
                        }
                        painter.rect_filled(r, radius, fill);
                    }
                    if b.border_width > 0.0 && !b.border_color.is_transparent() {
                        painter.rect_stroke(
                            r,
                            radius,
                            Stroke::new(b.border_width.max(1.0), to_color32(b.border_color)),
                            StrokeKind::Inside,
                        );
                    }
                }
                PaintItem::Text(run) => {
                    let h = (run.font_size * 1.45).max(16.0);
                    if run.y + h < view_top || run.y > view_bottom {
                        continue;
                    }
                    let family = if run.monospace {
                        FontFamily::Monospace
                    } else {
                        FontFamily::Proportional
                    };
                    let font_id = FontId::new(run.font_size.max(6.0), family);
                    let color = to_color32(run.color);
                    let pos = Pos2::new(origin.x + run.x, origin.y + run.y);
                    let galley = painter.layout_no_wrap(run.text.clone(), font_id.clone(), color);
                    let text_size = galley.size();
                    let wrap_w = if run.max_width > 0.0 {
                        run.max_width
                    } else {
                        text_size.x
                    };
                    let hit_w = text_size.x.min(wrap_w.max(1.0));

                    if run.underline {
                        painter.line_segment(
                            [
                                Pos2::new(pos.x, pos.y + text_size.y + 1.0),
                                Pos2::new(pos.x + hit_w, pos.y + text_size.y + 1.0),
                            ],
                            Stroke::new(1.0_f32.max(run.font_size / 14.0), color),
                        );
                    }
                    if run.line_through {
                        painter.line_segment(
                            [
                                Pos2::new(pos.x, pos.y + text_size.y * 0.5),
                                Pos2::new(pos.x + hit_w, pos.y + text_size.y * 0.5),
                            ],
                            Stroke::new(1.0_f32.max(run.font_size / 14.0), color),
                        );
                    }
                    painter.galley(pos, galley, color);
                }
                PaintItem::Image(img) => {
                    if img.y + img.height < view_top || img.y > view_bottom {
                        continue;
                    }
                    let r = Rect::from_min_size(
                        Pos2::new(origin.x + img.x, origin.y + img.y),
                        Vec2::new(img.width.max(0.0), img.height.max(0.0)),
                    );
                    painter.rect_filled(r, corner(4.0), theme.raised());
                    painter.rect_stroke(
                        r,
                        corner(4.0),
                        Stroke::new(1.0_f32, theme.border()),
                        StrokeKind::Inside,
                    );
                    let label = if img.alt.trim().is_empty() {
                        "Image".to_string()
                    } else {
                        img.alt.clone()
                    };
                    if r.width() > 24.0 && r.height() > 16.0 {
                        let font = FontId::new(11.0, FontFamily::Proportional);
                        let galley = painter.layout(
                            label,
                            font,
                            theme.secondary(),
                            (r.width() - 12.0).max(8.0),
                        );
                        painter.galley(
                            r.center() - galley.size() * 0.5,
                            galley,
                            theme.secondary(),
                        );
                    }
                }
                PaintItem::Rule(rule) => {
                    if rule.y < view_top || rule.y > view_bottom {
                        continue;
                    }
                    painter.line_segment(
                        [
                            Pos2::new(origin.x + rule.x, origin.y + rule.y),
                            Pos2::new(origin.x + rule.x + rule.width, origin.y + rule.y),
                        ],
                        Stroke::new(1.0_f32, to_color32(rule.color)),
                    );
                }
            }
        }

        // Click hit-testing on hyperlinks in document coordinates.
        if response.clicked() {
            if let Some(pointer) = response.interact_pointer_pos() {
                let doc_x = pointer.x - origin.x;
                let doc_y = pointer.y - origin.y;
                if let Some(href) = display_list.hit_test_link(doc_x, doc_y) {
                    clicked_link = Some(href.to_string());
                }
            }
        }
        if response.hovered() {
            if let Some(pointer) = ui.ctx().pointer_hover_pos() {
                let doc_x = pointer.x - origin.x;
                let doc_y = pointer.y - origin.y;
                if display_list.hit_test_link(doc_x, doc_y).is_some() {
                    ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                }
            }
        }
    });

    *scroll_y = output.state.unclamped_offset().y;
    clicked_link
}
