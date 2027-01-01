//! Bold's privacy shield.
//!
//! The shield sits between the browser and the network. It answers one
//! question for every request ("send it, rewrite it, or stop it") and owns the
//! surrounding controls: filter lists, tracking-parameter stripping,
//! third-party cookie blocking with partitioning, fingerprint hardening, WebRTC
//! leak prevention, CNAME tracker inspection and the referrer policy.
//!
//! Nothing in this crate writes to disk or talks to the network. Downloads of
//! filter lists are performed by the caller and passed in as text, which keeps
//! the shield deterministic and easy to test.

pub mod cname;
pub mod cookies;
pub mod error;
pub mod hardening;
pub mod lists;
pub mod referrer;
pub mod shield;
pub mod stealth;
pub mod tracking;

pub use cname::{inspect_cnames, is_tracker_cname, is_tracker_host, tracker_for_host, CnameMatch, TRACKER_HOSTS};
pub use cookies::{
    domain_matches, parse_cookie_date, path_matches, registrable_domain, same_site, site_key, Cookie,
    CookieJar, CookiePolicy, CookieVerdict, SameSite,
};
pub use error::ShieldError;
pub use hardening::{
    hardening_script, session_seed, HardeningOptions, STANDARD_FONT_FAMILIES,
};
pub use lists::{
    apply_download, baseline_source, bundled_full_sources, compile_engine, count_rule_lines,
    default_sources, is_update_due, validate_list_text, EngineBuild, EngineInfo, FilterSource, ListMeta,
    BASELINE_ID, DEFAULT_UPDATE_INTERVAL_SECS, EASYLIST_ID, EASYLIST_URL, EASYPRIVACY_ID,
    EASYPRIVACY_URL, MAX_LIST_BYTES,
};
pub use referrer::{referrer_for, ReferrerPolicy};
pub use shield::{
    BlockReason, CosmeticResult, Decision, ResourceType, Shield, ShieldConfig, ShieldRequest,
    ShieldSnapshot, ASSUMED_DOWNLOAD_BYTES_PER_SECOND,
};
pub use stealth::{
    anti_adblock_defuser_script, surrogate_for_blocked, StealthSurrogate, TRANSPARENT_GIF_1X1,
};
pub use tracking::{is_tracking_param, strip_tracking_params, CleanedUrl};
