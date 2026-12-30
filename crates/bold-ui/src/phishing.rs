//! Anti-phishing protection engine for Bold.
//!
//! Combines:
//! 1. Live community phishing feeds (OpenPhish) loaded asynchronously and cached locally.
//! 2. Zero-day URL & domain heuristics:
//!    - `@` authority spoofing (`https://paypal.com@evil.com`)
//!    - Punycode / IDN homograph attacks (`xn--...`)
//!    - Brand impersonation on unofficial domains (global + regional high-target brands)
//!    - Public raw-IP login / verification pages
//!    - High-abuse TLDs combined with credential-harvesting keywords
//! 3. Per-session user bypass allowlist ("Proceed anyway").

use std::collections::HashSet;
use std::sync::RwLock;

use url::Url;

/// Result of checking a URL against Bold's anti-phishing engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PhishingVerdict {
    Safe,
    Blocked { reason: String },
}

/// Thread-safe anti-phishing guard shared between `BrowserApp`, `WebEngine`, and `BrowserWorker`.
pub struct PhishingGuard {
    enabled: RwLock<bool>,
    feed_urls: RwLock<HashSet<String>>,
    feed_hosts: RwLock<HashSet<String>>,
    session_allowlist: RwLock<HashSet<String>>,
}

impl Default for PhishingGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl PhishingGuard {
    pub fn new() -> Self {
        Self {
            enabled: RwLock::new(true),
            feed_urls: RwLock::new(HashSet::new()),
            feed_hosts: RwLock::new(HashSet::new()),
            session_allowlist: RwLock::new(HashSet::new()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        *self.enabled.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_enabled(&self, on: bool) {
        *self.enabled.write().unwrap_or_else(|e| e.into_inner()) = on;
    }

    /// Allows a host for the remainder of the current session (when the user
    /// explicitly clicks "Proceed anyway").
    pub fn allow_host_for_session(&self, host: &str) {
        let h = normalize_phish_host(host);
        if !h.is_empty() {
            self.session_allowlist
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(h);
        }
    }

    /// Loads newline-separated phishing URLs (e.g. OpenPhish feed) into memory.
    pub fn load_feed_text(&self, text: &str) -> usize {
        let mut urls = HashSet::new();
        let mut hosts = HashSet::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Ok(parsed) = Url::parse(trimmed) {
                if matches!(parsed.scheme(), "http" | "https") {
                    let norm_url = normalize_url_key(&parsed);
                    urls.insert(norm_url);
                    if let Some(host) = parsed.host_str() {
                        let h = normalize_phish_host(host);
                        // Only add host-level block for non-shared-hosting domains so
                        // one bad page on github.io/docs.google.com doesn't block all of it.
                        if !h.is_empty() && !is_shared_hosting(&h) {
                            hosts.insert(h);
                        }
                    }
                }
            }
        }
        let count = urls.len();
        *self.feed_urls.write().unwrap_or_else(|e| e.into_inner()) = urls;
        *self.feed_hosts.write().unwrap_or_else(|e| e.into_inner()) = hosts;
        count
    }

    pub fn feed_count(&self) -> usize {
        self.feed_urls
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Evaluates a navigation URL for phishing threats.
    pub fn check_url(&self, url: &Url) -> PhishingVerdict {
        if !self.is_enabled() {
            return PhishingVerdict::Safe;
        }
        if !matches!(url.scheme(), "http" | "https") {
            return PhishingVerdict::Safe;
        }
        let Some(raw_host) = url.host_str() else {
            return PhishingVerdict::Safe;
        };
        let host = normalize_phish_host(raw_host);
        if host.is_empty() || host == "localhost" || host == "127.0.0.1" || host == "::1" {
            return PhishingVerdict::Safe;
        }
        if self
            .session_allowlist
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&host)
        {
            return PhishingVerdict::Safe;
        }

        // 1. Live phishing feed match (exact URL or dedicated phishing host).
        let norm_url = normalize_url_key(url);
        if self
            .feed_urls
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&norm_url)
            || self
                .feed_hosts
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&host)
        {
            return PhishingVerdict::Blocked {
                reason: "Confirmed phishing site (OpenPhish threat database)".to_string(),
            };
        }

        // 2. Embedded credentials / `@` authority trick: `https://paypal.com@evil.com`.
        if !url.username().is_empty() || url.password().is_some() {
            return PhishingVerdict::Blocked {
                reason: "Deceptive URL using embedded credentials (@) to disguise the real site"
                    .to_string(),
            };
        }

        // 3. Punycode / IDN homograph check (`xn--...`) on suspicious or lookalike labels.
        if host.split('.').any(|lbl| lbl.starts_with("xn--")) && has_phishing_keyword(url) {
            return PhishingVerdict::Blocked {
                reason: "Suspicious Punycode (IDN homograph) domain combined with login keywords"
                    .to_string(),
            };
        }

        // 4. Raw public IP address hosting a login / credential-harvesting path.
        if is_public_ip(&host) && has_phishing_keyword(url) {
            return PhishingVerdict::Blocked {
                reason: "Login or account verification hosted directly on a raw IP address"
                    .to_string(),
            };
        }

        // 5. Brand impersonation on unofficial domains.
        if let Some(brand) = detect_brand_impersonation(&host, url.path()) {
            return PhishingVerdict::Blocked {
                reason: format!("Possible brand impersonation ({brand}) on an unofficial domain"),
            };
        }

        // 6. High-abuse TLD + multiple phishing/credential keywords.
        if is_high_abuse_tld(&host) && count_phishing_keywords(url) >= 2 {
            return PhishingVerdict::Blocked {
                reason: "High-risk domain TLD with credential-harvesting keywords".to_string(),
            };
        }

        PhishingVerdict::Safe
    }
}

fn normalize_phish_host(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    let unwrapped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unwrapped.to_ascii_lowercase()
}

fn normalize_url_key(url: &Url) -> String {
    let mut s = format!(
        "{}://{}{}",
        url.scheme().to_ascii_lowercase(),
        normalize_phish_host(url.host_str().unwrap_or_default()),
        url.path().trim_end_matches('/')
    );
    if let Some(q) = url.query() {
        if !q.is_empty() {
            s.push('?');
            s.push_str(q);
        }
    }
    s
}

fn is_shared_hosting(host: &str) -> bool {
    const SHARED: &[&str] = &[
        "github.io",
        "gitlab.io",
        "pages.dev",
        "vercel.app",
        "netlify.app",
        "web.app",
        "firebaseapp.com",
        "blogspot.com",
        "wordpress.com",
        "sites.google.com",
        "docs.google.com",
        "forms.gle",
        "drive.google.com",
        "dropbox.com",
        "onedrive.live.com",
        "cloudflare-ipfs.com",
        "azurewebsites.net",
        "herokuapp.com",
        "workers.dev",
    ];
    SHARED
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

fn is_public_ip(host: &str) -> bool {
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            !v4.is_private() && !v4.is_loopback() && !v4.is_link_local()
        }
        std::net::IpAddr::V6(v6) => !v6.is_loopback(),
    }
}

fn is_high_abuse_tld(host: &str) -> bool {
    const TLDS: &[&str] = &[
        ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".click", ".zip", ".mov", ".work",
        ".buzz", ".rest", ".icu", ".cfd", ".sbs",
    ];
    TLDS.iter().any(|tld| host.ends_with(tld))
}

fn count_phishing_keywords(url: &Url) -> usize {
    const KEYWORDS: &[&str] = &[
        "login", "signin", "sign-in", "verify", "verification", "account", "secure", "security",
        "update", "confirm", "wallet", "password", "passwd", "banking", "suspend", "recover",
        "unlock", "auth", "billing", "kyc",
    ];
    let combined = format!(
        "{} {}",
        url.host_str().unwrap_or_default().to_ascii_lowercase(),
        url.path().to_ascii_lowercase()
    );
    KEYWORDS.iter().filter(|kw| combined.contains(**kw)).count()
}

fn has_phishing_keyword(url: &Url) -> bool {
    count_phishing_keywords(url) >= 1
}

/// Checks if a domain impersonates a high-value global or regional brand
/// while NOT belonging to any of that brand's official domains.
fn detect_brand_impersonation(host: &str, path: &str) -> Option<&'static str> {
    // (display_name, token_in_host, official_domains)
    const BRANDS: &[(&str, &str, &[&str])] = &[
        ("PayPal", "paypal", &["paypal.com", "paypalobjects.com"]),
        ("Apple", "appleid", &["apple.com", "icloud.com"]),
        ("iCloud", "icloud", &["icloud.com", "apple.com"]),
        ("Microsoft", "microsoftonline", &["microsoftonline.com", "microsoft.com", "live.com"]),
        ("Google", "google-account", &["google.com", "googleapis.com", "gstatic.com"]),
        ("Discord", "discord", &["discord.com", "discordapp.com", "discord.gg", "discord.media"]),
        ("Steam", "steamcommunity", &["steamcommunity.com", "steampowered.com"]),
        ("Roblox", "roblox", &["roblox.com", "rbxcdn.com"]),
        ("Binance", "binance", &["binance.com", "binance.us", "bnbchain.org"]),
        ("Netflix", "netflix", &["netflix.com", "nflxext.com"]),
        ("Amazon", "amazon", &["amazon.com", "amazon.sa", "amazon.co.uk", "amazon.de", "amazon.ae", "amazonaws.com"]),
        ("Absher", "absher", &["absher.sa", "moi.gov.sa"]),
        ("Nafath", "nafath", &["iam.gov.sa", "nafath.sa", "nic.gov.sa"]),
        ("Al Rajhi Bank", "alrajhi", &["alrajhibank.com.sa", "alrajhicapital.com"]),
        ("SNB AlAhli", "alahli", &["alahli.com", "alahlionline.com"]),
        ("STC", "stcpay", &["stcpay.com.sa", "stc.com.sa", "stcbank.com.sa"]),
    ];

    let path_lower = path.to_ascii_lowercase();
    let has_suspicious_context = is_high_abuse_tld(host)
        || host.contains('-')
        || host.matches('.').count() >= 2
        || path_lower.contains("login")
        || path_lower.contains("sign")
        || path_lower.contains("verify")
        || path_lower.contains("account")
        || path_lower.contains("gift")
        || path_lower.contains("nitro");

    if !has_suspicious_context {
        return None;
    }

    for (brand_name, token, official) in BRANDS {
        let is_official = official
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")));
        if is_official {
            continue;
        }
        if host.contains(token) {
            return Some(brand_name);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_phishing_and_allows_legitimate_sites() {
        let guard = PhishingGuard::new();
        guard.load_feed_text("https://evil-phish.example/login\n");

        // Feed match
        let bad1 = Url::parse("https://evil-phish.example/login").unwrap();
        assert!(matches!(guard.check_url(&bad1), PhishingVerdict::Blocked { .. }));

        // Embedded @ authority spoofing
        let bad2 = Url::parse("https://paypal.com@attacker.net/signin").unwrap();
        assert!(matches!(guard.check_url(&bad2), PhishingVerdict::Blocked { .. }));

        // Brand impersonation
        let bad3 = Url::parse("https://paypal-verify-account.xyz/login").unwrap();
        assert!(matches!(guard.check_url(&bad3), PhishingVerdict::Blocked { .. }));

        let bad4 = Url::parse("https://absher-gov-login.top/verify").unwrap();
        assert!(matches!(guard.check_url(&bad4), PhishingVerdict::Blocked { .. }));

        // Raw public IP login (IPv4 and IPv6)
        let bad5 = Url::parse("http://45.12.34.56/login/verify").unwrap();
        assert!(matches!(guard.check_url(&bad5), PhishingVerdict::Blocked { .. }));

        let bad6 = Url::parse("http://[2001:db8::1]/login/verify").unwrap();
        assert!(matches!(guard.check_url(&bad6), PhishingVerdict::Blocked { .. }));

        // Trailing-dot FQDN bypass must still be caught
        let bad7 = Url::parse("https://evil-phish.example./login").unwrap();
        assert!(matches!(guard.check_url(&bad7), PhishingVerdict::Blocked { .. }));
        let bad8 = Url::parse("https://paypal-verify-account.xyz./login").unwrap();
        assert!(matches!(guard.check_url(&bad8), PhishingVerdict::Blocked { .. }));

        // Legitimate official sites MUST be allowed
        for safe in [
            "https://www.paypal.com/signin",
            "https://www.google.com/search?q=bold",
            "https://discord.com/login",
            "https://www.absher.sa/portal/landing.html",
            "https://www.alrajhibank.com.sa/",
            "https://github.com/login",
            "http://localhost:3000/login",
        ] {
            let u = Url::parse(safe).unwrap();
            assert_eq!(guard.check_url(&u), PhishingVerdict::Safe, "{safe} must be safe");
        }

        // Session allowlist override works
        guard.allow_host_for_session("paypal-verify-account.xyz");
        assert_eq!(guard.check_url(&bad3), PhishingVerdict::Safe);
    }
}
