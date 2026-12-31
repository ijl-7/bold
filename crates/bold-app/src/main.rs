//! Bold browser executable entry point.
//!
//! Parses CLI arguments (`--private`, `--new-window`, initial URLs), creates
//! the multi-threaded Tokio runtime, rasterizes the geometric low-poly wolf
//! window icon, and launches the native `eframe` application.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;

use bold_ui::{rasterize_wolf_rgba, BrowserApp, LaunchOptions};
use eframe::egui;

fn parse_args() -> LaunchOptions {
    let mut opts = LaunchOptions::default();
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--private" | "--incognito" | "-p" => opts.private = true,
            "--new-window" | "-n" => opts.new_window = true,
            "--help" | "-h" => {
                println!("Bold v0.2.0");
                println!("Usage: bold-browser [--private] [--new-window] [URL...]");
                std::process::exit(0);
            }
            "--version" | "-V" => {
                println!("bold-browser 0.2.0");
                std::process::exit(0);
            }
            other if !other.starts_with('-') => opts.initial_urls.push(other.to_string()),
            other => eprintln!("Ignoring unknown flag: {other}"),
        }
    }
    opts
}

fn main() -> eframe::Result<()> {
    let launch = parse_args();
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("bold-worker")
            .build()
            .expect("tokio runtime"),
    );

    let icon_rgba = rasterize_wolf_rgba(64);
    let icon = egui::IconData {
        rgba: icon_rgba,
        width: 64,
        height: 64,
    };

    let title = if launch.private {
        "Bold — Private"
    } else {
        "Bold"
    };

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title)
            .with_inner_size([1320.0, 840.0])
            .with_min_inner_size([640.0, 480.0])
            .with_icon(Arc::new(icon)),
        ..Default::default()
    };

    let runtime_clone = Arc::clone(&runtime);
    eframe::run_native(
        "Bold",
        native_options,
        Box::new(move |cc| Ok(Box::new(BrowserApp::new(cc, runtime_clone, launch)))),
    )
}
