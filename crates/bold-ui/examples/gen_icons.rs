//! Generates PNG icon exports and a multi-resolution Windows `.ico` from the
//! same geometric low-poly wolf rasterizer used for the native window icon.
//!
//! Run with: `cargo run -p bold-ui --example gen_icons`

use std::fs;
use std::path::PathBuf;

use image::RgbaImage;

fn main() {
    let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("assets")
        .join("icons");
    fs::create_dir_all(&out_dir).expect("create assets/icons");

    let sizes = [16u32, 24, 32, 48, 64, 128, 256, 512];
    let mut png_entries: Vec<(u32, Vec<u8>)> = Vec::new();

    for size in sizes {
        let rgba = bold_ui::rasterize_wolf_rgba(size);
        let image = RgbaImage::from_raw(size, size, rgba).expect("rgba buffer size");
        let path = out_dir.join(format!("bold-logo-{size}.png"));
        image.save(&path).expect("write png");
        png_entries.push((size, fs::read(&path).expect("read png")));
    }

    // PNG-compressed ICO container (supported by Windows Vista and later).
    let ico_entries: Vec<&(u32, Vec<u8>)> = png_entries.iter().filter(|(s, _)| *s <= 256).collect();
    let mut ico: Vec<u8> = Vec::new();
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type: icon
    ico.extend_from_slice(&(ico_entries.len() as u16).to_le_bytes());

    let mut offset = 6 + 16 * ico_entries.len() as u32;
    for (size, data) in &ico_entries {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        ico.push(dim); // width
        ico.push(dim); // height
        ico.push(0); // palette colours
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // colour planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        ico.extend_from_slice(&(data.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in &ico_entries {
        ico.extend_from_slice(data);
    }

    let ico_path = out_dir.join("bold-logo.ico");
    fs::write(&ico_path, ico).expect("write ico");
    println!("Wrote {} icon exports to {}", sizes.len(), out_dir.display());
}
