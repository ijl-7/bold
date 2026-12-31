//! Native GPU browser interface for Bold.

pub mod app;
pub mod arabic;
pub mod config;
pub mod default_browser;
pub mod devtools;
pub mod icons;
pub mod pages;
pub mod passwords;
pub mod phishing;
pub mod popup_menu;
pub mod scanner;
pub mod theme;
pub mod ui;
pub mod webview;
pub mod wolf;
pub mod worker;

pub use app::BrowserApp;
pub use config::LaunchOptions;
pub use wolf::rasterize_wolf_rgba;
