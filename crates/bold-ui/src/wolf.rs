//! Geometric low-poly wolf emblem for Bold.
//!
//! Shared polygon geometry powers both vector painting in egui (crisp at any
//! DPI) and RGBA icon rasterization for the native window and taskbar icon.

use eframe::egui::{self, Color32, CornerRadius, Painter, Pos2, Rect, Shape};

/// A single triangle facet defined in a 512x512 coordinate space.
struct Facet {
    pts: [(f32, f32); 3],
    color: [u8; 3],
}

/// Faceted Brave-inspired low-poly wolf silhouette on a 512x512 canvas.
const WOLF_FACETS: &[Facet] = &[
    // Ears
    Facet { pts: [(132.0, 58.0), (206.0, 138.0), (118.0, 198.0)], color: [232, 117, 42] },
    Facet { pts: [(132.0, 58.0), (118.0, 198.0), (92.0, 146.0)], color: [186, 78, 22] },
    Facet { pts: [(380.0, 58.0), (306.0, 138.0), (394.0, 198.0)], color: [216, 102, 34] },
    Facet { pts: [(380.0, 58.0), (394.0, 198.0), (420.0, 146.0)], color: [164, 66, 18] },
    // Forehead & crown
    Facet { pts: [(206.0, 138.0), (256.0, 112.0), (306.0, 138.0)], color: [244, 140, 58] },
    Facet { pts: [(206.0, 138.0), (256.0, 212.0), (306.0, 138.0)], color: [224, 108, 36] },
    Facet { pts: [(132.0, 58.0), (206.0, 138.0), (256.0, 112.0)], color: [198, 86, 26] },
    Facet { pts: [(380.0, 58.0), (306.0, 138.0), (256.0, 112.0)], color: [180, 74, 22] },
    // Upper cheeks / brow
    Facet { pts: [(118.0, 198.0), (206.0, 138.0), (204.0, 246.0)], color: [62, 62, 70] },
    Facet { pts: [(394.0, 198.0), (306.0, 138.0), (308.0, 246.0)], color: [50, 50, 58] },
    Facet { pts: [(206.0, 138.0), (256.0, 212.0), (204.0, 246.0)], color: [232, 117, 42] },
    Facet { pts: [(306.0, 138.0), (256.0, 212.0), (308.0, 246.0)], color: [204, 92, 28] },
    // Outer mane
    Facet { pts: [(118.0, 198.0), (74.0, 264.0), (148.0, 294.0)], color: [40, 40, 46] },
    Facet { pts: [(394.0, 198.0), (438.0, 264.0), (364.0, 294.0)], color: [34, 34, 40] },
    Facet { pts: [(118.0, 198.0), (204.0, 246.0), (148.0, 294.0)], color: [76, 76, 86] },
    Facet { pts: [(394.0, 198.0), (308.0, 246.0), (364.0, 294.0)], color: [64, 64, 74] },
    // Eyes (fierce ember slits)
    Facet { pts: [(166.0, 216.0), (218.0, 234.0), (192.0, 248.0)], color: [255, 224, 178] },
    Facet { pts: [(346.0, 216.0), (294.0, 234.0), (320.0, 248.0)], color: [255, 206, 146] },
    // Bridge & snout sides
    Facet { pts: [(204.0, 246.0), (256.0, 212.0), (256.0, 326.0)], color: [238, 128, 48] },
    Facet { pts: [(308.0, 246.0), (256.0, 212.0), (256.0, 326.0)], color: [212, 98, 30] },
    Facet { pts: [(148.0, 294.0), (204.0, 246.0), (218.0, 360.0)], color: [52, 52, 60] },
    Facet { pts: [(364.0, 294.0), (308.0, 246.0), (294.0, 360.0)], color: [42, 42, 50] },
    Facet { pts: [(204.0, 246.0), (256.0, 326.0), (218.0, 360.0)], color: [220, 108, 36] },
    Facet { pts: [(308.0, 246.0), (256.0, 326.0), (294.0, 360.0)], color: [190, 82, 24] },
    // Jaw & chin
    Facet { pts: [(148.0, 294.0), (218.0, 360.0), (190.0, 396.0)], color: [38, 38, 44] },
    Facet { pts: [(364.0, 294.0), (294.0, 360.0), (322.0, 396.0)], color: [32, 32, 38] },
    Facet { pts: [(218.0, 360.0), (256.0, 326.0), (256.0, 404.0)], color: [232, 232, 236] },
    Facet { pts: [(294.0, 360.0), (256.0, 326.0), (256.0, 404.0)], color: [196, 196, 204] },
    Facet { pts: [(218.0, 360.0), (256.0, 404.0), (256.0, 456.0)], color: [46, 46, 54] },
    Facet { pts: [(294.0, 360.0), (256.0, 404.0), (256.0, 456.0)], color: [36, 36, 42] },
    // Nose tip
    Facet { pts: [(230.0, 376.0), (282.0, 376.0), (256.0, 408.0)], color: [18, 18, 22] },
];

/// Paints the low-poly wolf logo cleanly into `rect`.
pub fn paint_wolf(painter: &Painter, rect: Rect, with_badge: bool) {
    if with_badge {
        let radius = (rect.width().min(rect.height()) * 0.22).clamp(2.0, 28.0) as u8;
        painter.rect_filled(rect, CornerRadius::same(radius), Color32::from_rgb(16, 16, 18));
    }
    let size = rect.width().min(rect.height());
    let scale = size / 512.0;
    let ox = rect.center().x - 256.0 * scale;
    let oy = rect.center().y - 256.0 * scale;

    for facet in WOLF_FACETS {
        let points = facet
            .pts
            .into_iter()
            .map(|(px, py)| Pos2::new(ox + px * scale, oy + py * scale))
            .collect();
        let color = Color32::from_rgb(facet.color[0], facet.color[1], facet.color[2]);
        painter.add(Shape::convex_polygon(points, color, egui::Stroke::NONE));
    }
}

/// Software-rasterizes the Bold wolf icon into a straight RGBA buffer of `size x size`.
///
/// Used at startup to set the native window and taskbar icon without needing
/// external PNG or ICO decoding overhead.
pub fn rasterize_wolf_rgba(size: u32) -> Vec<u8> {
    let s = size.max(16) as usize;
    let mut pixels = vec![0u8; s * s * 4];
    let scale = 512.0 / s as f32;
    let corner = 112.0;

    for y in 0..s {
        for x in 0..s {
            let cx = (x as f32 + 0.5) * scale;
            let cy = (y as f32 + 0.5) * scale;
            if !inside_rounded_square(cx, cy, 512.0, corner) {
                continue;
            }
            let mut color = [16u8, 16, 18, 255];
            for facet in WOLF_FACETS {
                if point_in_triangle(cx, cy, facet.pts[0], facet.pts[1], facet.pts[2]) {
                    color = [facet.color[0], facet.color[1], facet.color[2], 255];
                }
            }
            let idx = (y * s + x) * 4;
            pixels[idx..idx + 4].copy_from_slice(&color);
        }
    }
    pixels
}

fn inside_rounded_square(x: f32, y: f32, size: f32, radius: f32) -> bool {
    let half = size * 0.5;
    let qx = (x - half).abs() - (half - radius);
    let qy = (y - half).abs() - (half - radius);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    ox * ox + oy * oy <= radius * radius
}

fn point_in_triangle(
    px: f32,
    py: f32,
    a: (f32, f32),
    b: (f32, f32),
    c: (f32, f32),
) -> bool {
    let sign = |p1: (f32, f32), p2: (f32, f32), p3: (f32, f32)| -> f32 {
        (p1.0 - p3.0) * (p2.1 - p3.1) - (p2.0 - p3.0) * (p1.1 - p3.1)
    };
    let d1 = sign((px, py), a, b);
    let d2 = sign((px, py), b, c);
    let d3 = sign((px, py), c, a);
    let has_neg = (d1 < 0.0) || (d2 < 0.0) || (d3 < 0.0);
    let has_pos = (d1 > 0.0) || (d2 > 0.0) || (d3 > 0.0);
    !(has_neg && has_pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rasterizes_non_empty_icon() {
        let rgba = rasterize_wolf_rgba(64);
        assert_eq!(rgba.len(), 64 * 64 * 4);
        let center_idx = (32 * 64 + 32) * 4;
        assert_eq!(rgba[center_idx + 3], 255);
        // Top-left corner outside rounded mask is transparent.
        assert_eq!(rgba[3], 0);
    }
}
