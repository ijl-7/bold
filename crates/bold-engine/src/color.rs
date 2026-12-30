//! RGBA colours and CSS colour parsing.

use serde::{Deserialize, Serialize};

/// Straight (non-premultiplied) RGBA colour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const TRANSPARENT: Self = Self { r: 0, g: 0, b: 0, a: 0 };
    pub const BLACK: Self = Self { r: 0, g: 0, b: 0, a: 255 };
    pub const WHITE: Self = Self { r: 255, g: 255, b: 255, a: 255 };
    pub const INK: Self = Self { r: 26, g: 26, b: 28, a: 255 };
    pub const LINK: Self = Self { r: 24, g: 84, b: 196, a: 255 };

    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    pub const fn with_alpha(self, a: u8) -> Self {
        Self { a, ..self }
    }

    pub fn is_transparent(self) -> bool {
        self.a == 0
    }

    pub fn to_array(self) -> [u8; 4] {
        [self.r, self.g, self.b, self.a]
    }

    /// Parses a CSS colour: `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, `rgb()`,
    /// `rgba()`, `hsl()`, `hsla()`, `transparent` and the common named colours.
    pub fn parse(input: &str) -> Option<Self> {
        let raw = input.trim();
        if raw.is_empty() {
            return None;
        }
        let lower = raw.to_ascii_lowercase();
        if lower == "transparent" {
            return Some(Self::TRANSPARENT);
        }
        if let Some(hex) = lower.strip_prefix('#') {
            return parse_hex(hex);
        }
        if let Some(open) = lower.find('(') {
            if !lower.ends_with(')') {
                return None;
            }
            let name = lower[..open].trim();
            let inner = &lower[open + 1..lower.len() - 1];
            let parts: Vec<&str> = inner
                .split(|c: char| c == ',' || c == '/' || c.is_whitespace())
                .filter(|part| !part.is_empty())
                .collect();
            return match name {
                "rgb" | "rgba" => parse_rgb(&parts),
                "hsl" | "hsla" => parse_hsl(&parts),
                _ => None,
            };
        }
        named_color(&lower)
    }
}

fn parse_hex(hex: &str) -> Option<Color> {
    let digits: Vec<u8> = hex
        .chars()
        .map(|ch| ch.to_digit(16).map(|value| value as u8))
        .collect::<Option<Vec<_>>>()?;
    let channel = |value: u8| value * 17;
    match digits.as_slice() {
        [r, g, b] => Some(Color::rgb(channel(*r), channel(*g), channel(*b))),
        [r, g, b, a] => Some(Color::rgba(channel(*r), channel(*g), channel(*b), channel(*a))),
        [r1, r2, g1, g2, b1, b2] => Some(Color::rgb(r1 * 16 + r2, g1 * 16 + g2, b1 * 16 + b2)),
        [r1, r2, g1, g2, b1, b2, a1, a2] => Some(Color::rgba(
            r1 * 16 + r2,
            g1 * 16 + g2,
            b1 * 16 + b2,
            a1 * 16 + a2,
        )),
        _ => None,
    }
}

fn parse_channel(part: &str) -> Option<u8> {
    if let Some(percent) = part.strip_suffix('%') {
        let value: f32 = percent.trim().parse().ok()?;
        Some(((value / 100.0).clamp(0.0, 1.0) * 255.0).round() as u8)
    } else {
        let value: f32 = part.trim().parse().ok()?;
        Some(value.clamp(0.0, 255.0).round() as u8)
    }
}

fn parse_alpha(part: &str) -> Option<u8> {
    if let Some(percent) = part.strip_suffix('%') {
        let value: f32 = percent.trim().parse().ok()?;
        Some(((value / 100.0).clamp(0.0, 1.0) * 255.0).round() as u8)
    } else {
        let value: f32 = part.trim().parse().ok()?;
        Some((value.clamp(0.0, 1.0) * 255.0).round() as u8)
    }
}

fn parse_rgb(parts: &[&str]) -> Option<Color> {
    if parts.len() != 3 && parts.len() != 4 {
        return None;
    }
    let r = parse_channel(parts[0])?;
    let g = parse_channel(parts[1])?;
    let b = parse_channel(parts[2])?;
    let a = match parts.get(3) {
        Some(alpha) => parse_alpha(alpha)?,
        None => 255,
    };
    Some(Color::rgba(r, g, b, a))
}

fn parse_hsl(parts: &[&str]) -> Option<Color> {
    if parts.len() != 3 && parts.len() != 4 {
        return None;
    }
    let hue = parts[0].trim().trim_end_matches("deg").parse::<f32>().ok()?;
    let saturation = parts[1].trim().trim_end_matches('%').parse::<f32>().ok()? / 100.0;
    let lightness = parts[2].trim().trim_end_matches('%').parse::<f32>().ok()? / 100.0;
    let alpha = match parts.get(3) {
        Some(value) => parse_alpha(value)?,
        None => 255,
    };
    let hue = ((hue % 360.0) + 360.0) % 360.0 / 360.0;
    let saturation = saturation.clamp(0.0, 1.0);
    let lightness = lightness.clamp(0.0, 1.0);
    let (r, g, b) = if saturation == 0.0 {
        (lightness, lightness, lightness)
    } else {
        let q = if lightness < 0.5 {
            lightness * (1.0 + saturation)
        } else {
            lightness + saturation - lightness * saturation
        };
        let p = 2.0 * lightness - q;
        let channel = |mut t: f32| {
            if t < 0.0 {
                t += 1.0;
            }
            if t > 1.0 {
                t -= 1.0;
            }
            if t < 1.0 / 6.0 {
                p + (q - p) * 6.0 * t
            } else if t < 0.5 {
                q
            } else if t < 2.0 / 3.0 {
                p + (q - p) * (2.0 / 3.0 - t) * 6.0
            } else {
                p
            }
        };
        (channel(hue + 1.0 / 3.0), channel(hue), channel(hue - 1.0 / 3.0))
    };
    Some(Color::rgba(
        (r * 255.0).round() as u8,
        (g * 255.0).round() as u8,
        (b * 255.0).round() as u8,
        alpha,
    ))
}

fn named_color(name: &str) -> Option<Color> {
    let rgb = match name {
        "black" => 0x000000,
        "white" => 0xffffff,
        "red" => 0xff0000,
        "green" => 0x008000,
        "blue" => 0x0000ff,
        "yellow" => 0xffff00,
        "orange" => 0xffa500,
        "purple" => 0x800080,
        "gray" | "grey" => 0x808080,
        "silver" => 0xc0c0c0,
        "maroon" => 0x800000,
        "olive" => 0x808000,
        "lime" => 0x00ff00,
        "aqua" | "cyan" => 0x00ffff,
        "teal" => 0x008080,
        "navy" => 0x000080,
        "fuchsia" | "magenta" => 0xff00ff,
        "darkgray" | "darkgrey" => 0xa9a9a9,
        "lightgray" | "lightgrey" => 0xd3d3d3,
        "dimgray" | "dimgrey" => 0x696969,
        "slategray" | "slategrey" => 0x708090,
        "darkslategray" | "darkslategrey" => 0x2f4f4f,
        "whitesmoke" => 0xf5f5f5,
        "gainsboro" => 0xdcdcdc,
        "beige" => 0xf5f5dc,
        "ivory" => 0xfffff0,
        "linen" => 0xfaf0e6,
        "wheat" => 0xf5deb3,
        "gold" => 0xffd700,
        "coral" => 0xff7f50,
        "crimson" => 0xdc143c,
        "tomato" => 0xff6347,
        "salmon" => 0xfa8072,
        "pink" => 0xffc0cb,
        "hotpink" => 0xff69b4,
        "brown" => 0xa52a2a,
        "chocolate" => 0xd2691e,
        "tan" => 0xd2b48c,
        "khaki" => 0xf0e68c,
        "indigo" => 0x4b0082,
        "violet" => 0xee82ee,
        "orchid" => 0xda70d6,
        "plum" => 0xdda0dd,
        "turquoise" => 0x40e0d0,
        "skyblue" => 0x87ceeb,
        "lightblue" => 0xadd8e6,
        "steelblue" => 0x4682b4,
        "royalblue" => 0x4169e1,
        "dodgerblue" => 0x1e90ff,
        "deepskyblue" => 0x00bfff,
        "midnightblue" => 0x191970,
        "darkblue" => 0x00008b,
        "mediumblue" => 0x0000cd,
        "cornflowerblue" => 0x6495ed,
        "slateblue" => 0x6a5acd,
        "darkgreen" => 0x006400,
        "forestgreen" => 0x228b22,
        "seagreen" => 0x2e8b57,
        "mediumseagreen" => 0x3cb371,
        "lightgreen" => 0x90ee90,
        "darkred" => 0x8b0000,
        "firebrick" => 0xb22222,
        "darkorange" => 0xff8c00,
        "orangered" => 0xff4500,
        "saddlebrown" => 0x8b4513,
        "sienna" => 0xa0522d,
        "peru" => 0xcd853f,
        "rebeccapurple" => 0x663399,
        "darkmagenta" => 0x8b008b,
        "darkviolet" => 0x9400d3,
        "blueviolet" => 0x8a2be2,
        "darkcyan" => 0x008b8b,
        "darkturquoise" => 0x00ced1,
        "cadetblue" => 0x5f9ea0,
        "lavender" => 0xe6e6fa,
        "mintcream" => 0xf5fffa,
        "honeydew" => 0xf0fff0,
        "aliceblue" => 0xf0f8ff,
        "ghostwhite" => 0xf8f8ff,
        "snow" => 0xfffafa,
        "azure" => 0xf0ffff,
        "lightcyan" => 0xe0ffff,
        "paleturquoise" => 0xafeeee,
        "mediumturquoise" => 0x48d1cc,
        _ => return None,
    };
    Some(Color::rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_forms_parse() {
        assert_eq!(Color::parse("#fff"), Some(Color::rgb(255, 255, 255)));
        assert_eq!(Color::parse("#E8752A"), Some(Color::rgb(232, 117, 42)));
        assert_eq!(Color::parse("#e8752a80"), Some(Color::rgba(232, 117, 42, 128)));
        assert_eq!(Color::parse("#0000"), Some(Color::TRANSPARENT));
        assert_eq!(Color::parse("#12345"), None);
        assert_eq!(Color::parse("#ggg"), None);
    }

    #[test]
    fn functional_forms_parse() {
        assert_eq!(Color::parse("rgb(10, 20, 30)"), Some(Color::rgb(10, 20, 30)));
        assert_eq!(Color::parse("rgba(10,20,30,0.5)"), Some(Color::rgba(10, 20, 30, 128)));
        assert_eq!(Color::parse("rgb(100% 0% 50% / 25%)"), Some(Color::rgba(255, 0, 128, 64)));
        assert_eq!(Color::parse("hsl(0, 100%, 50%)"), Some(Color::rgb(255, 0, 0)));
        assert_eq!(Color::parse("hsl(120 100% 25%)"), Some(Color::rgb(0, 128, 0)));
        assert_eq!(Color::parse("rgb(1, 2)"), None);
    }

    #[test]
    fn names_and_garbage() {
        assert_eq!(Color::parse("rebeccapurple"), Some(Color::rgb(102, 51, 153)));
        assert_eq!(Color::parse("  White "), Some(Color::WHITE));
        assert_eq!(Color::parse("transparent"), Some(Color::TRANSPARENT));
        assert_eq!(Color::parse("not-a-colour"), None);
        assert_eq!(Color::parse(""), None);
        assert_eq!(Color::parse("url(x)"), None);
    }

    #[test]
    fn alpha_helpers() {
        let color = Color::rgb(1, 2, 3).with_alpha(4);
        assert_eq!(color.to_array(), [1, 2, 3, 4]);
        assert!(color.is_transparent() == false);
        assert!(Color::TRANSPARENT.is_transparent());
    }
}
