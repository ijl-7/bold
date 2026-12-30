//! Built-in Developer Tools drawer (`F12` / `Ctrl+Shift+I`).
//!
//! Provides Elements (DOM outline + Computed Styles), Network (live ledger with
//! Allowed / Rewritten / Blocked-by-Shield entries), Console (sandboxed JS REPL),
//! and Shield inspection tabs.

use bold_engine::ConsoleLevel;
use bold_shield::Shield;
use eframe::egui::{self, CornerRadius, RichText, Stroke};

use crate::config::{format_bytes, format_duration_ms, NetworkOutcome, PageContent, TabState};
use crate::theme::Theme;

/// Active tab inside the DevTools drawer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DevToolsTab {
    #[default]
    Elements,
    Network,
    Console,
    Shield,
}

impl DevToolsTab {
    pub const ALL: [DevToolsTab; 4] = [
        Self::Elements,
        Self::Network,
        Self::Console,
        Self::Shield,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Elements => "Elements",
            Self::Network => "Network",
            Self::Console => "Console",
            Self::Shield => "Shield",
        }
    }
}

/// Persistent UI state for the DevTools drawer.
#[derive(Default)]
pub struct DevToolsState {
    pub open: bool,
    pub tab: DevToolsTab,
    pub console_input: String,
    pub network_filter: String,
    pub only_blocked: bool,
}

/// Renders the DevTools drawer anchored to the bottom of the window.
pub fn render_devtools(
    ui: &mut egui::Ui,
    theme: Theme,
    dev: &mut DevToolsState,
    tab: &mut TabState,
    shield: &Shield,
) {
    if !dev.open {
        return;
    }

    egui::Panel::bottom("bold_devtools")
        .resizable(true)
        .default_size(250.0)
        .min_size(140.0)
        .max_size(520.0)
        .frame(
            egui::Frame::NONE
                .fill(theme.bg())
                .stroke(Stroke::new(1.0_f32, theme.border()))
                .inner_margin(egui::Margin::symmetric(10, 6)),
        )
        .show(ui, |ui| {
            // Drawer tab strip.
            ui.horizontal(|ui| {
                ui.label(RichText::new("DEVTOOLS").size(11.0).strong().color(theme.muted()));
                ui.separator();
                for kind in DevToolsTab::ALL {
                    let selected = dev.tab == kind;
                    let label = if kind == DevToolsTab::Network {
                        format!("Network ({})", tab.network_log.len())
                    } else {
                        kind.label().to_string()
                    };
                    if ui
                        .selectable_label(selected, RichText::new(label).size(12.0))
                        .clicked()
                    {
                        dev.tab = kind;
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(RichText::new("Close").size(11.0)).clicked() {
                        dev.open = false;
                    }
                });
            });
            ui.separator();

            match dev.tab {
                DevToolsTab::Elements => render_elements(ui, theme, tab),
                DevToolsTab::Network => render_network(ui, theme, dev, tab),
                DevToolsTab::Console => render_console(ui, theme, dev, tab),
                DevToolsTab::Shield => render_shield_tab(ui, theme, tab, shield),
            }
        });
}

fn render_elements(ui: &mut egui::Ui, theme: Theme, tab: &mut TabState) {
    let PageContent::Web(doc) = &tab.content else {
        ui.label(
            RichText::new("Navigate to a web page to inspect its DOM and computed styles.")
                .color(theme.muted()),
        );
        return;
    };

    ui.columns(2, |cols| {
        cols[0].label(
            RichText::new(format!("DOM Tree ({} nodes)", doc.node_count))
                .size(11.0)
                .color(theme.muted()),
        );
        egui::ScrollArea::vertical()
            .id_salt("devtools_dom_scroll")
            .auto_shrink([false, false])
            .show(&mut cols[0], |ui| {
                for row in doc.dom_outline(400) {
                    let indent = "  ".repeat(row.depth.min(16));
                    let selected = tab.selected_dom_node == Some(row.node_id);
                    let text = format!("{indent}{}", row.label);
                    if ui
                        .selectable_label(
                            selected,
                            RichText::new(text).monospace().size(11.5).color(if selected {
                                theme.accent()
                            } else {
                                theme.ink()
                            }),
                        )
                        .clicked()
                    {
                        tab.selected_dom_node = Some(row.node_id);
                    }
                }
            });

        cols[1].label(RichText::new("Computed Styles").size(11.0).color(theme.muted()));
        egui::ScrollArea::vertical()
            .id_salt("devtools_style_scroll")
            .auto_shrink([false, false])
            .show(&mut cols[1], |ui| {
                if let Some(node_id) = tab.selected_dom_node {
                    egui::Grid::new("computed_styles_grid")
                        .striped(true)
                        .num_columns(2)
                        .show(ui, |ui| {
                            for (k, v) in doc.computed_style_pairs(node_id) {
                                ui.label(RichText::new(k).monospace().size(11.5).color(theme.secondary()));
                                ui.label(RichText::new(v).monospace().size(11.5).color(theme.ink()));
                                ui.end_row();
                            }
                        });
                } else {
                    ui.label(
                        RichText::new("Select an element on the left to view computed properties.")
                            .size(12.0)
                            .color(theme.muted()),
                    );
                }
            });
    });
}

fn render_network(
    ui: &mut egui::Ui,
    theme: Theme,
    dev: &mut DevToolsState,
    tab: &mut TabState,
) {
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut dev.network_filter)
                .desired_width(220.0)
                .hint_text("Filter URL or rule..."),
        );
        ui.checkbox(&mut dev.only_blocked, "Blocked only");
        if ui.button("Clear").clicked() {
            tab.network_log.clear();
        }
    });
    ui.add_space(4.0);

    let filter = dev.network_filter.to_ascii_lowercase();
    egui::ScrollArea::vertical()
        .id_salt("devtools_net_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("devtools_net_grid")
                .striped(true)
                .num_columns(4)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Status").size(11.0).strong().color(theme.muted()));
                    ui.label(RichText::new("Type").size(11.0).strong().color(theme.muted()));
                    ui.label(RichText::new("URL").size(11.0).strong().color(theme.muted()));
                    ui.label(RichText::new("Detail").size(11.0).strong().color(theme.muted()));
                    ui.end_row();

                    for entry in &tab.network_log {
                        let is_blocked = matches!(entry.outcome, NetworkOutcome::Blocked { .. });
                        if dev.only_blocked && !is_blocked {
                            continue;
                        }
                        if !filter.is_empty() && !entry.url.to_ascii_lowercase().contains(&filter) {
                            continue;
                        }
                        let (status_text, status_color, detail) = match &entry.outcome {
                            NetworkOutcome::Allowed {
                                status,
                                protocol,
                                elapsed_ms,
                                bytes,
                            } => (
                                if *status == 0 {
                                    "ALLOW".to_string()
                                } else {
                                    status.to_string()
                                },
                                theme.ok_color(),
                                format!("{protocol}  {}ms  {}", elapsed_ms, format_bytes(*bytes as u64)),
                            ),
                            NetworkOutcome::Rewritten {
                                removed_params,
                                status,
                                protocol,
                                elapsed_ms,
                            } => (
                                if *status == 0 {
                                    "CLEAN".to_string()
                                } else {
                                    format!("{status}*")
                                },
                                theme.warn_color(),
                                format!(
                                    "stripped [{}]  {protocol} {elapsed_ms}ms",
                                    removed_params.join(", ")
                                ),
                            ),
                            NetworkOutcome::Blocked { reason, rule } => (
                                "BLOCK".to_string(),
                                theme.danger_color(),
                                format!(
                                    "{reason}{}",
                                    rule.as_deref()
                                        .map(|r| format!("  {r}"))
                                        .unwrap_or_default()
                                ),
                            ),
                            NetworkOutcome::Error { message } => {
                                ("ERR".to_string(), theme.danger_color(), message.clone())
                            }
                        };

                        ui.label(RichText::new(status_text).monospace().size(11.0).color(status_color));
                        ui.label(RichText::new(entry.resource_type.label()).size(11.0).color(theme.secondary()));
                        ui.label(
                            RichText::new(truncate(&entry.url, 68))
                                .monospace()
                                .size(11.0)
                                .color(theme.ink()),
                        )
                        .on_hover_text(&entry.url);
                        ui.label(
                            RichText::new(truncate(&detail, 54))
                                .monospace()
                                .size(11.0)
                                .color(theme.muted()),
                        )
                        .on_hover_text(&detail);
                        ui.end_row();
                    }
                });
        });
}

fn render_console(
    ui: &mut egui::Ui,
    theme: Theme,
    dev: &mut DevToolsState,
    tab: &mut TabState,
) {
    ui.horizontal(|ui| {
        if ui.button("Clear console").clicked() {
            tab.sandbox.clear_entries();
        }
        let hardened = if tab.sandbox.is_hardened() {
            "Fingerprint hardening active"
        } else {
            "Hardening inactive"
        };
        ui.label(RichText::new(hardened).size(11.0).color(theme.muted()));
    });
    ui.add_space(4.0);

    egui::ScrollArea::vertical()
        .id_salt("devtools_console_scroll")
        .max_height(140.0)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for entry in tab.sandbox.entries() {
                let color = match entry.level {
                    ConsoleLevel::Error => theme.danger_color(),
                    ConsoleLevel::Warn => theme.warn_color(),
                    ConsoleLevel::Result => theme.accent(),
                    ConsoleLevel::Info => theme.ok_color(),
                    ConsoleLevel::Log => theme.ink(),
                };
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("[{}]", entry.level.label()))
                            .monospace()
                            .size(11.0)
                            .color(color),
                    );
                    ui.label(RichText::new(&entry.message).monospace().size(11.5).color(color));
                });
            }
        });

    ui.separator();
    ui.horizontal(|ui| {
        ui.label(RichText::new(">").monospace().strong().color(theme.accent()));
        let response = ui.add(
            egui::TextEdit::singleline(&mut dev.console_input)
                .font(egui::TextStyle::Monospace)
                .desired_width(ui.available_width() - 60.0)
                .hint_text("Evaluate JS expression in sandbox..."),
        );
        let submit = ui.button("Run").clicked()
            || (response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
        if submit && !dev.console_input.trim().is_empty() {
            let code = std::mem::take(&mut dev.console_input);
            let _ = tab.sandbox.eval(&code);
            response.request_focus();
        }
    });
}

fn render_shield_tab(ui: &mut egui::Ui, theme: Theme, tab: &TabState, shield: &Shield) {
    let snap = shield.snapshot();
    let site_host = tab.host();
    let site_active = if site_host.is_empty() {
        shield.config().enabled
    } else {
        shield.site_enabled(&site_host)
    };
    egui::Frame::NONE
        .fill(theme.card())
        .stroke(Stroke::new(1.0_f32, theme.border()))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            egui::Grid::new("devtools_shield_grid")
                .num_columns(2)
                .spacing([24.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Site status");
                    ui.label(
                        RichText::new(if site_active { "Protected" } else { "Shields down" })
                            .color(if site_active {
                                theme.ok_color()
                            } else {
                                theme.warn_color()
                            }),
                    );
                    ui.end_row();
                    ui.label("Active filter rules");
                    ui.label(RichText::new(snap.rule_lines.to_string()).monospace());
                    ui.end_row();
                    ui.label("Blocked on this page");
                    ui.label(RichText::new(tab.blocked_on_page.to_string()).monospace());
                    ui.end_row();
                    ui.label("Session blocked / rewritten");
                    ui.label(RichText::new(format!("{} / {}", snap.blocked, snap.rewritten)).monospace());
                    ui.end_row();
                    ui.label("Cookies blocked");
                    ui.label(RichText::new(snap.cookies_blocked.to_string()).monospace());
                    ui.end_row();
                    ui.label("Est. bandwidth / time saved");
                    ui.label(
                        RichText::new(format!(
                            "{} / {}",
                            format_bytes(snap.estimated_bytes_saved),
                            format_duration_ms(snap.estimated_ms_saved)
                        ))
                        .monospace(),
                    );
                    ui.end_row();
                });
        });
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
