//! Sandboxed JavaScript runtime backed by `boa_engine`.
//!
//! No filesystem, network, or process globals are exposed. Scripts run inside
//! an isolated `boa_engine::Context` and produce captured console messages for
//! DevTools.

use boa_engine::{Context, Source};
use serde::{Deserialize, Serialize};

/// Severity of a console message emitted by page scripts or the DevTools REPL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsoleLevel {
    Log,
    Info,
    Warn,
    Error,
    Result,
}

impl ConsoleLevel {
    /// Short label rendered in the DevTools console.
    pub fn label(self) -> &'static str {
        match self {
            Self::Log => "LOG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERR",
            Self::Result => "OUT",
        }
    }
}

/// One line displayed in the DevTools JavaScript console.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleEntry {
    pub level: ConsoleLevel,
    pub message: String,
}

/// Minimal prelude defining a captured `console` object inside the sandbox.
const CONSOLE_PRELUDE: &str = r#"
globalThis.__bold_logs = [];
globalThis.console = {
    log: function() { globalThis.__bold_logs.push(["log", Array.prototype.slice.call(arguments).join(" ")]); },
    info: function() { globalThis.__bold_logs.push(["info", Array.prototype.slice.call(arguments).join(" ")]); },
    warn: function() { globalThis.__bold_logs.push(["warn", Array.prototype.slice.call(arguments).join(" ")]); },
    error: function() { globalThis.__bold_logs.push(["error", Array.prototype.slice.call(arguments).join(" ")]); }
};
"#;

/// Isolated per-tab JavaScript execution context.
pub struct JsSandbox {
    context: Context,
    entries: Vec<ConsoleEntry>,
    hardened: bool,
}

impl Default for JsSandbox {
    fn default() -> Self {
        Self::new(None)
    }
}

impl JsSandbox {
    /// Creates a new sandboxed JS context, optionally injecting Bold's
    /// fingerprint-hardening prelude before any page script runs.
    pub fn new(hardening_script: Option<&str>) -> Self {
        let mut context = Context::default();
        let mut entries = Vec::new();
        let _ = context.eval(Source::from_bytes(CONSOLE_PRELUDE));
        let mut hardened = false;
        if let Some(script) = hardening_script {
            match context.eval(Source::from_bytes(script)) {
                Ok(_) => hardened = true,
                Err(err) => entries.push(ConsoleEntry {
                    level: ConsoleLevel::Warn,
                    message: format!("shield hardening script notice: {err}"),
                }),
            }
        }
        Self {
            context,
            entries,
            hardened,
        }
    }

    /// True if the shield hardening script executed without error.
    pub fn is_hardened(&self) -> bool {
        self.hardened
    }

    /// Captured console log history for this sandbox.
    pub fn entries(&self) -> &[ConsoleEntry] {
        &self.entries
    }

    /// Clears captured console entries.
    pub fn clear_entries(&mut self) {
        self.entries.clear();
    }

    /// Loads captured console entries and hardening status from a background navigation.
    pub fn seed_navigation_state(&mut self, entries: Vec<ConsoleEntry>, hardened: bool) {
        self.entries = entries;
        self.hardened = hardened;
    }

    /// Evaluates a script and records its result or error in the console log.
    pub fn eval(&mut self, source: &str) -> Result<String, String> {
        let outcome = self.context.eval(Source::from_bytes(source));
        self.drain_logs();
        match outcome {
            Ok(value) => {
                let text = value
                    .to_string(&mut self.context)
                    .map(|s| s.to_std_string_escaped())
                    .unwrap_or_else(|_| "undefined".to_string());
                self.entries.push(ConsoleEntry {
                    level: ConsoleLevel::Result,
                    message: text.clone(),
                });
                Ok(text)
            }
            Err(err) => {
                let message = err.to_string();
                self.entries.push(ConsoleEntry {
                    level: ConsoleLevel::Error,
                    message: message.clone(),
                });
                Err(message)
            }
        }
    }

    fn drain_logs(&mut self) {
        let script = r#"
            (function() {
                var out = globalThis.__bold_logs || [];
                globalThis.__bold_logs = [];
                return JSON.stringify(out);
            })()
        "#;
        let Ok(value) = self.context.eval(Source::from_bytes(script)) else {
            return;
        };
        let Ok(json) = value.to_string(&mut self.context) else {
            return;
        };
        let raw = json.to_std_string_escaped();
        let Ok(rows) = serde_json::from_str::<Vec<(String, String)>>(&raw) else {
            return;
        };
        for (kind, message) in rows {
            let level = match kind.as_str() {
                "info" => ConsoleLevel::Info,
                "warn" => ConsoleLevel::Warn,
                "error" => ConsoleLevel::Error,
                _ => ConsoleLevel::Log,
            };
            self.entries.push(ConsoleEntry { level, message });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_arithmetic_and_console_log() {
        let mut sandbox = JsSandbox::new(None);
        let result = sandbox.eval("console.log('hi bold'); 20 + 22").unwrap();
        assert_eq!(result, "42");
        assert!(sandbox
            .entries()
            .iter()
            .any(|e| e.level == ConsoleLevel::Log && e.message == "hi bold"));
    }

    #[test]
    fn captures_syntax_and_runtime_errors() {
        let mut sandbox = JsSandbox::new(None);
        assert!(sandbox.eval("throw new Error('boom')").is_err());
        assert!(sandbox
            .entries()
            .iter()
            .any(|e| e.level == ConsoleLevel::Error && e.message.contains("boom")));
    }
}
