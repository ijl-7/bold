//! Filter lists: bundled sources, validation, downloads and engine compilation.

use adblock::lists::{FilterSet, ParseOptions};
use adblock::Engine;
use serde::{Deserialize, Serialize};

use crate::error::ShieldError;

/// Identifier of the compact ruleset compiled into the binary.
pub const BASELINE_ID: &str = "bold-baseline";
/// Identifier of the EasyList snapshot bundled with the binary.
pub const EASYLIST_ID: &str = "easylist";
/// Identifier of the EasyPrivacy snapshot bundled with the binary.
pub const EASYPRIVACY_ID: &str = "easyprivacy";
/// uBlock Origin's own filter list (cosmetic, scriptlet and YouTube anti-adblock rules).
pub const UBO_FILTERS_ID: &str = "ubo-filters";
/// uBlock Origin's quick-fixes list (urgent fixes, including YouTube).
pub const UBO_QUICK_FIXES_ID: &str = "ubo-quick-fixes";
/// uBlock Origin's unbreak list (exceptions so sites keep working).
pub const UBO_UNBREAK_ID: &str = "ubo-unbreak";

/// Canonical download locations used by the list updater.
pub const EASYLIST_URL: &str = "https://easylist.to/easylist/easylist.txt";
pub const EASYPRIVACY_URL: &str = "https://easylist.to/easylist/easyprivacy.txt";
pub const UBO_FILTERS_URL: &str = "https://ublockorigin.github.io/uAssets/filters/filters.txt";
pub const UBO_QUICK_FIXES_URL: &str = "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt";
pub const UBO_UNBREAK_URL: &str = "https://ublockorigin.github.io/uAssets/filters/unbreak.txt";

/// Maximum accepted size of a single list, in bytes.
pub const MAX_LIST_BYTES: usize = 16 * 1024 * 1024;

/// Default age after which a list is refreshed, in seconds (four days).
pub const DEFAULT_UPDATE_INTERVAL_SECS: u64 = 4 * 24 * 60 * 60;

const BASELINE_TEXT: &str = include_str!("../../../assets/filters/bold-baseline.txt");
const BUNDLED_EASYLIST: &str = include_str!("../../../assets/filters/easylist.txt");
const BUNDLED_EASYPRIVACY: &str = include_str!("../../../assets/filters/easyprivacy.txt");
const BUNDLED_UBO_FILTERS: &str = include_str!("../../../assets/filters/ubo-filters.txt");
const BUNDLED_UBO_QUICK_FIXES: &str = include_str!("../../../assets/filters/ubo-quick-fixes.txt");
const BUNDLED_UBO_UNBREAK: &str = include_str!("../../../assets/filters/ubo-unbreak.txt");

/// A filter list with its full text. Custom lists can be added with
/// [`FilterSource::custom`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterSource {
    pub id: String,
    pub title: String,
    pub url: Option<String>,
    pub text: String,
    pub enabled: bool,
    pub builtin: bool,
    pub updated_at: Option<u64>,
}

impl FilterSource {
    fn builtin(id: &str, title: &str, url: Option<&str>, text: &str) -> Self {
        Self {
            id: id.to_string(),
            title: title.to_string(),
            url: url.map(str::to_string),
            text: text.to_string(),
            enabled: true,
            builtin: true,
            updated_at: None,
        }
    }

    /// A user-supplied list. `id` should be unique within the profile.
    pub fn custom(id: impl Into<String>, title: impl Into<String>, url: Option<String>, text: impl Into<String>, now: u64) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            url,
            text: text.into(),
            enabled: true,
            builtin: false,
            updated_at: Some(now),
        }
    }

    /// Lightweight metadata without the list text.
    pub fn meta(&self) -> ListMeta {
        ListMeta {
            id: self.id.clone(),
            title: self.title.clone(),
            url: self.url.clone(),
            enabled: self.enabled,
            builtin: self.builtin,
            updated_at: self.updated_at,
            rule_lines: count_rule_lines(&self.text),
        }
    }
}

/// Filter list metadata shown in Settings and DevTools.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListMeta {
    pub id: String,
    pub title: String,
    pub url: Option<String>,
    pub enabled: bool,
    pub builtin: bool,
    pub updated_at: Option<u64>,
    pub rule_lines: usize,
}

/// Summary of the rules loaded into the active engine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInfo {
    pub lists: Vec<ListMeta>,
    pub rule_lines: usize,
}

/// A compiled engine together with a description of what went into it.
pub struct EngineBuild {
    pub engine: Engine,
    pub info: EngineInfo,
}

/// Number of lines that are rules rather than comments, headers or blank
/// lines.
pub fn count_rule_lines(text: &str) -> usize {
    text.lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('!') && !line.starts_with('[')
        })
        .count()
}

/// Checks that downloaded or pasted text looks like a filter list and returns
/// it with any byte order mark removed and line endings normalised to `\n`.
pub fn validate_list_text(text: &str) -> Result<String, ShieldError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.len() > MAX_LIST_BYTES {
        return Err(ShieldError::ListTooLarge {
            size: text.len(),
            limit: MAX_LIST_BYTES,
        });
    }
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    if normalized.trim().is_empty() {
        return Err(ShieldError::EmptyList);
    }
    let rule_like = normalized
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty()
                && !line.starts_with('!')
                && !line.starts_with('[')
                && (line.contains("||") || line.contains("##") || line.contains("@@") || line.contains('^') || line.starts_with('/'))
        })
        .count();
    if rule_like < 3 {
        return Err(ShieldError::NotAFilterList);
    }
    Ok(normalized)
}

/// Replaces the text of `source` with a freshly downloaded list.
pub fn apply_download(source: &mut FilterSource, downloaded: &str, now: u64) -> Result<ListMeta, ShieldError> {
    let text = validate_list_text(downloaded)?;
    source.text = text;
    source.updated_at = Some(now);
    Ok(source.meta())
}

/// True when a list has never been updated or is older than `interval_secs`.
pub fn is_update_due(meta: &ListMeta, now: u64, interval_secs: u64) -> bool {
    match meta.updated_at {
        None => true,
        Some(updated) => now.saturating_sub(updated) >= interval_secs,
    }
}

/// The compact ruleset that is always available offline.
pub fn baseline_source() -> FilterSource {
    FilterSource::builtin(BASELINE_ID, "Bold Baseline", None, BASELINE_TEXT)
}

/// Full snapshots of EasyList and EasyPrivacy taken at build time. They make
/// blocking complete offline; the updater replaces them with newer downloads.
pub fn bundled_full_sources() -> Vec<FilterSource> {
    vec![
        FilterSource::builtin(EASYLIST_ID, "EasyList", Some(EASYLIST_URL), BUNDLED_EASYLIST),
        FilterSource::builtin(EASYPRIVACY_ID, "EasyPrivacy", Some(EASYPRIVACY_URL), BUNDLED_EASYPRIVACY),
        FilterSource::builtin(UBO_FILTERS_ID, "uBlock filters", Some(UBO_FILTERS_URL), BUNDLED_UBO_FILTERS),
        FilterSource::builtin(UBO_QUICK_FIXES_ID, "uBlock filters — Quick fixes", Some(UBO_QUICK_FIXES_URL), BUNDLED_UBO_QUICK_FIXES),
        FilterSource::builtin(UBO_UNBREAK_ID, "uBlock filters — Unbreak", Some(UBO_UNBREAK_URL), BUNDLED_UBO_UNBREAK),
    ]
}

/// Everything that ships with the binary: the baseline first, then the full
/// bundled snapshots in the order they should be compiled.
pub fn default_sources() -> Vec<FilterSource> {
    let mut sources = vec![baseline_source()];
    sources.extend(bundled_full_sources());
    sources
}

/// Compiles the enabled sources into an adblock engine. Disabled and empty
/// lists are skipped. At least one rule must be loaded.
pub fn compile_engine(sources: &[FilterSource]) -> Result<EngineBuild, ShieldError> {
    let mut set = FilterSet::new(true);
    let mut lists = Vec::new();
    for source in sources.iter().filter(|source| source.enabled) {
        if source.text.len() > MAX_LIST_BYTES {
            return Err(ShieldError::ListTooLarge {
                size: source.text.len(),
                limit: MAX_LIST_BYTES,
            });
        }
        if source.text.trim().is_empty() {
            continue;
        }
        set.add_filter_list(source.text.clone(), ParseOptions::default());
        lists.push(source.meta());
    }
    let rule_lines = lists.iter().map(|meta| meta.rule_lines).sum();
    if rule_lines == 0 {
        return Err(ShieldError::EmptyList);
    }
    let engine = Engine::new_with_filter_set(set);
    Ok(EngineBuild {
        engine,
        info: EngineInfo { lists, rule_lines },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_lists_are_present_and_parse() {
        let sources = default_sources();
        assert_eq!(sources.len(), 6);
        assert!(sources.iter().all(|source| source.enabled && source.builtin));
        let baseline = &sources[0];
        assert_eq!(baseline.id, BASELINE_ID);
        assert!(count_rule_lines(&baseline.text) > 100, "baseline should carry real rules");
        let easylist = &sources[1];
        assert!(count_rule_lines(&easylist.text) > 10_000);
        let build = compile_engine(&sources[..1]).unwrap();
        assert_eq!(build.info.lists.len(), 1);
        assert!(build.info.rule_lines >= 100);
    }

    #[test]
    fn custom_source_metadata_is_kept() {
        let source = FilterSource::custom("custom-1", "Work list", Some("https://lists.example/work.txt".into()), "||ads.example^\n##.promo\n", 1_700_000_000);
        assert!(!source.builtin);
        let meta = source.meta();
        assert_eq!(meta.rule_lines, 2);
        assert_eq!(meta.updated_at, Some(1_700_000_000));
        assert_eq!(meta.url.as_deref(), Some("https://lists.example/work.txt"));
    }

    #[test]
    fn validation_rejects_html_error_pages() {
        let html = "<!doctype html><html><body><h1>404 Not Found</h1><p>The page does not exist.</p></body></html>";
        assert_eq!(validate_list_text(html), Err(ShieldError::NotAFilterList));
        assert_eq!(validate_list_text("   \n\n"), Err(ShieldError::EmptyList));
    }

    #[test]
    fn validation_normalises_bom_and_line_endings() {
        let text = "\u{feff}[Adblock Plus 2.0]\r\n||ads.example^\r\n##.ad-slot\r\n@@||good.example^$document\r\n";
        let normalized = validate_list_text(text).unwrap();
        assert!(normalized.starts_with("[Adblock Plus 2.0]\n||ads.example^\n"));
        assert!(!normalized.contains('\r'));
    }

    #[test]
    fn oversized_lists_are_rejected_without_allocating_a_parse() {
        let huge = "x".repeat(MAX_LIST_BYTES + 1);
        assert!(matches!(validate_list_text(&huge), Err(ShieldError::ListTooLarge { .. })));
    }

    #[test]
    fn apply_download_updates_text_and_timestamp() {
        let mut source = baseline_source();
        let fresh = "||tracker.example^\n##.sponsored\n||ads.example^\n||more-ads.example^\n";
        let meta = apply_download(&mut source, fresh, 1_800_000_000).unwrap();
        assert_eq!(meta.updated_at, Some(1_800_000_000));
        assert_eq!(meta.rule_lines, 4);
        assert!(source.text.contains("tracker.example"));
        assert!(apply_download(&mut source, "<html>error</html>", 1_800_000_001).is_err());
        // A failed download leaves the previous list in place.
        assert!(source.text.contains("tracker.example"));
    }

    #[test]
    fn update_schedule_uses_interval() {
        let meta = ListMeta {
            id: EASYLIST_ID.into(),
            title: "EasyList".into(),
            url: None,
            enabled: true,
            builtin: true,
            updated_at: Some(1_000),
            rule_lines: 10,
        };
        assert!(!is_update_due(&meta, 1_000 + DEFAULT_UPDATE_INTERVAL_SECS - 1, DEFAULT_UPDATE_INTERVAL_SECS));
        assert!(is_update_due(&meta, 1_000 + DEFAULT_UPDATE_INTERVAL_SECS, DEFAULT_UPDATE_INTERVAL_SECS));
        let never = ListMeta { updated_at: None, ..meta };
        assert!(is_update_due(&never, 5, DEFAULT_UPDATE_INTERVAL_SECS));
    }

    #[test]
    fn disabled_and_empty_sources_are_skipped() {
        let mut sources = vec![baseline_source()];
        let mut off = FilterSource::custom("off", "Disabled", None, "||off.example^\n##.off\n||off2.example^\n", 1);
        off.enabled = false;
        let empty = FilterSource::custom("empty", "Empty", None, "", 1);
        sources.push(off);
        sources.push(empty);
        let build = compile_engine(&sources).unwrap();
        assert_eq!(build.info.lists.len(), 1);
        assert_eq!(build.info.lists[0].id, BASELINE_ID);
    }

    #[test]
    fn compiling_no_rules_is_an_error() {
        assert!(matches!(compile_engine(&[]), Err(ShieldError::EmptyList)));
    }
}
