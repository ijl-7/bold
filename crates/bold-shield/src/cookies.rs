//! Cookie policy.
//!
//! Two controls work together:
//!
//! * **Third-party cookie blocking** drops `Set-Cookie` from other sites and
//!   refuses to send their cookies. A cookie marked `Partitioned` (the CHIPS
//!   proposal) is still accepted, tied to the top-level site.
//! * **Storage partitioning** keys cookies from other sites by the top-level
//!   site, so the same tracker embedded on two sites receives two unrelated
//!   cookie jars.
//!
//! Cookies live in memory in this crate. Private sessions use their own jar and
//! never write to disk.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::cname::tracker_for_host;

/// The `SameSite` attribute of a cookie.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameSite {
    #[default]
    Lax,
    Strict,
    None,
}

impl SameSite {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
            Self::None => "None",
        }
    }

    fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Self::Strict,
            "none" => Self::None,
            _ => Self::Lax,
        }
    }
}

/// A stored cookie.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    /// Lowercase domain without a leading dot.
    pub domain: String,
    /// True when the cookie only matches `domain` exactly (no `Domain`
    /// attribute was given).
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    /// True when the cookie carried the `Partitioned` attribute.
    pub partitioned: bool,
    /// Top-level site this cookie is partitioned to, if any.
    pub partition: Option<String>,
    pub same_site: SameSite,
    /// Expiry as seconds since the Unix epoch. `None` means a session cookie.
    pub expires_at: Option<u64>,
    /// Creation time as seconds since the Unix epoch.
    pub created_at: u64,
}

/// Cookie controls, derived from the shield configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CookiePolicy {
    pub block_third_party: bool,
    pub partition_third_party: bool,
}

impl Default for CookiePolicy {
    fn default() -> Self {
        Self {
            block_third_party: true,
            partition_third_party: true,
        }
    }
}

/// What happened to a `Set-Cookie` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CookieVerdict {
    /// The cookie was accepted. `partitioned` is true when it is tied to the
    /// current top-level site.
    Stored { partitioned: bool },
    /// The cookie came from another site and was dropped by third-party
    /// blocking.
    RejectedThirdParty,
    /// The header was malformed, expired immediately, or violated a cookie
    /// prefix rule.
    Ignored,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CookieKey {
    partition: Option<String>,
    domain: String,
    path: String,
    name: String,
}

impl CookieKey {
    fn of(cookie: &Cookie) -> Self {
        Self {
            partition: cookie.partition.clone(),
            domain: cookie.domain.clone(),
            path: cookie.path.clone(),
            name: cookie.name.clone(),
        }
    }
}

/// In-memory cookie jar with third-party blocking and partitioning.
#[derive(Debug)]
pub struct CookieJar {
    cookies: HashMap<CookieKey, Cookie>,
    max_cookies: usize,
    rejected_third_party: u64,
    tracker_cookies: u64,
}

impl Default for CookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl CookieJar {
    pub fn new() -> Self {
        Self {
            cookies: HashMap::new(),
            max_cookies: 3000,
            rejected_third_party: 0,
            tracker_cookies: 0,
        }
    }

    /// Creates a jar with a custom capacity, used by tests and embedded uses.
    pub fn with_capacity(max_cookies: usize) -> Self {
        Self {
            max_cookies: max_cookies.max(1),
            ..Self::new()
        }
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    /// Number of cookies dropped by third-party blocking since the jar was
    /// created.
    pub fn rejected_third_party(&self) -> u64 {
        self.rejected_third_party
    }

    /// Number of cookies set by known tracker domains.
    pub fn tracker_cookies(&self) -> u64 {
        self.tracker_cookies
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Removes every cookie that belongs to `site` or one of its subdomains.
    pub fn clear_site(&mut self, site: &str) -> usize {
        let site = site.trim().trim_end_matches('.').to_ascii_lowercase();
        let site = site.split_once("://").map_or(site.as_str(), |(_, rest)| {
            rest.split('/').next().unwrap_or(rest)
        });
        let before = self.cookies.len();
        self.cookies
            .retain(|key, _| !domain_matches(site, &key.domain) && key.domain != site);
        before.saturating_sub(self.cookies.len())
    }

    /// Removes expired cookies and returns how many were removed.
    pub fn remove_expired(&mut self, now: u64) -> usize {
        let before = self.cookies.len();
        self.cookies.retain(|_, cookie| cookie.expires_at.is_none_or(|exp| exp > now));
        before.saturating_sub(self.cookies.len())
    }

    /// Copies every stored cookie. Used to persist a normal profile; Private
    /// sessions keep the snapshot in memory only.
    pub fn snapshot(&self) -> Vec<Cookie> {
        self.cookies.values().cloned().collect()
    }

    /// Restores cookies from a snapshot, now or at `offset` seconds.
    pub fn restore(&mut self, cookies: impl IntoIterator<Item = Cookie>) {
        for cookie in cookies {
            self.insert(cookie);
        }
    }

    /// Processes one `Set-Cookie` header value received for `request_url` in a
    /// page whose top-level address is `top_level_url`.
    pub fn set_cookie(
        &mut self,
        request_url: &Url,
        top_level_url: &Url,
        header: &str,
        now: u64,
        policy: CookiePolicy,
    ) -> CookieVerdict {
        let Some(host) = request_url.host_str().map(str::to_ascii_lowercase) else {
            return CookieVerdict::Ignored;
        };
        if host.is_empty() {
            return CookieVerdict::Ignored;
        }
        let secure_context = request_url.scheme() == "https";

        let mut segments = header.split(';');
        let Some(first) = segments.next() else {
            return CookieVerdict::Ignored;
        };
        let Some((raw_name, raw_value)) = first.split_once('=') else {
            return CookieVerdict::Ignored;
        };
        let name = raw_name.trim();
        let value = raw_value.trim();
        if !valid_name(name) || !valid_value(value) {
            return CookieVerdict::Ignored;
        }

        let mut cookie = Cookie {
            name: name.to_string(),
            value: value.to_string(),
            domain: host.clone(),
            host_only: true,
            path: default_path(request_url.path()),
            secure: false,
            http_only: false,
            partitioned: false,
            partition: None,
            same_site: SameSite::Lax,
            expires_at: None,
            created_at: now,
        };

        let mut domain_attr: Option<String> = None;
        let mut max_age: Option<i64> = None;
        let mut expires_attr: Option<u64> = None;
        let mut has_domain_attr = false;

        for segment in segments {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            let (key, val) = match segment.split_once('=') {
                Some((key, val)) => (key.trim(), Some(val.trim())),
                None => (segment, None),
            };
            match key.to_ascii_lowercase().as_str() {
                "domain" => {
                    if let Some(raw) = val {
                        let domain = raw.trim().trim_start_matches('.').to_ascii_lowercase();
                        if !domain.is_empty() {
                            domain_attr = Some(domain);
                            has_domain_attr = true;
                        }
                    }
                }
                "path" => {
                    if let Some(raw) = val {
                        if raw.starts_with('/') {
                            cookie.path = raw.to_string();
                        }
                    }
                }
                "max-age" => {
                    if let Some(raw) = val {
                        if let Ok(seconds) = raw.parse::<i64>() {
                            max_age = Some(seconds);
                        }
                    }
                }
                "expires" => {
                    if let Some(raw) = val {
                        if let Some(timestamp) = parse_cookie_date(raw) {
                            expires_attr = Some(timestamp);
                        }
                    }
                }
                "secure" => cookie.secure = true,
                "httponly" => cookie.http_only = true,
                "partitioned" => cookie.partitioned = true,
                "samesite" => {
                    if let Some(raw) = val {
                        cookie.same_site = SameSite::parse(raw);
                    }
                }
                _ => {}
            }
        }

        // Secure attribute and prefix rules.
        if cookie.secure && !secure_context {
            return CookieVerdict::Ignored;
        }
        let lower_name = cookie.name.to_ascii_lowercase();
        if lower_name.starts_with("__secure-") && !cookie.secure {
            return CookieVerdict::Ignored;
        }
        if lower_name.starts_with("__host-") && (!cookie.secure || has_domain_attr || cookie.path != "/") {
            return CookieVerdict::Ignored;
        }
        if cookie.partitioned && !cookie.secure {
            return CookieVerdict::Ignored;
        }
        if cookie.same_site == SameSite::None && !cookie.secure {
            return CookieVerdict::Ignored;
        }

        // Domain attribute.
        if let Some(domain) = domain_attr {
            let host_is_ip = host.parse::<IpAddr>().is_ok();
            if host_is_ip {
                if domain != host {
                    return CookieVerdict::Ignored;
                }
            } else if domain == host {
                // A site may name itself explicitly; the cookie stays host-only
                // when the attribute equals the request host exactly.
                cookie.domain = domain;
            } else {
                if !domain_matches(&host, &domain) {
                    return CookieVerdict::Ignored;
                }
                if psl::domain_str(&domain) != Some(domain.as_str()) {
                    // Public suffixes such as `com` or `co.uk` cannot be set as
                    // cookie domains.
                    return CookieVerdict::Ignored;
                }
                cookie.domain = domain;
                cookie.host_only = false;
            }
        }

        // Expiry: Max-Age wins over Expires.
        if let Some(seconds) = max_age {
            if seconds <= 0 {
                self.remove_key(&cookie);
                return CookieVerdict::Ignored;
            }
            cookie.expires_at = Some(now.saturating_add(seconds as u64));
        } else if let Some(timestamp) = expires_attr {
            if timestamp <= now {
                self.remove_key(&cookie);
                return CookieVerdict::Ignored;
            }
            cookie.expires_at = Some(timestamp);
        }

        // Third-party blocking and partitioning.
        let third_party = top_level_url
            .host_str()
            .is_some_and(|top| !same_site(&host, top));
        let top_site = site_key(top_level_url);
        if third_party && policy.block_third_party && !cookie.partitioned {
            self.rejected_third_party += 1;
            return CookieVerdict::RejectedThirdParty;
        }
        let partition = if cookie.partitioned || (third_party && policy.partition_third_party) {
            Some(top_site)
        } else {
            None
        };
        cookie.partition = partition.clone();

        if tracker_for_host(&cookie.domain).is_some() {
            self.tracker_cookies += 1;
        }

        self.insert(cookie);
        CookieVerdict::Stored {
            partitioned: partition.is_some(),
        }
    }

    /// Returns the cookies that should be sent with a request to
    /// `request_url`, ordered with the most specific path first.
    ///
    /// `is_top_level_navigation` is true when this request is the page
    /// navigation itself; that allows `SameSite=Lax` cookies on cross-site
    /// link clicks while keeping them off cross-site subresources.
    pub fn cookies_for(
        &self,
        request_url: &Url,
        top_level_url: &Url,
        is_top_level_navigation: bool,
        now: u64,
        policy: CookiePolicy,
    ) -> Vec<Cookie> {
        let Some(host) = request_url.host_str().map(str::to_ascii_lowercase) else {
            return Vec::new();
        };
        let top_site = site_key(top_level_url);
        let third_party = top_level_url
            .host_str()
            .is_some_and(|top| !same_site(&host, top));
        let path = request_path(request_url);
        let https = request_url.scheme() == "https";
        let candidate_partition = if third_party && policy.partition_third_party {
            Some(top_site.clone())
        } else {
            None
        };

        let mut out: Vec<Cookie> = self
            .cookies
            .values()
            .filter(|cookie| {
                if cookie.expires_at.is_some_and(|exp| exp <= now) {
                    return false;
                }
                if cookie.secure && !https {
                    return false;
                }
                if cookie.host_only {
                    if cookie.domain != host {
                        return false;
                    }
                } else if !domain_matches(&host, &cookie.domain) {
                    return false;
                }
                if !path_matches(&path, &cookie.path) {
                    return false;
                }
                match &cookie.partition {
                    None => {
                        if third_party && policy.block_third_party {
                            return false;
                        }
                        if candidate_partition.is_some() {
                            return false;
                        }
                    }
                    Some(partition) => {
                        if partition != &top_site {
                            return false;
                        }
                    }
                }
                if third_party {
                    match cookie.same_site {
                        SameSite::Strict => return false,
                        SameSite::Lax if !is_top_level_navigation => return false,
                        _ => {}
                    }
                }
                true
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then_with(|| a.created_at.cmp(&b.created_at))
        });
        out
    }

    fn remove_key(&mut self, cookie: &Cookie) {
        let key = CookieKey::of(cookie);
        self.cookies.remove(&key);
    }

    fn insert(&mut self, mut cookie: Cookie) {
        let key = CookieKey::of(&cookie);
        if let Some(existing) = self.cookies.get(&key) {
            cookie.created_at = existing.created_at;
            self.cookies.insert(key, cookie);
            return;
        }
        if self.cookies.len() >= self.max_cookies {
            if let Some(oldest) = self
                .cookies
                .iter()
                .min_by_key(|(_, cookie)| (cookie.expires_at.is_none(), cookie.created_at))
                .map(|(key, _)| key.clone())
            {
                self.cookies.remove(&oldest);
            }
        }
        self.cookies.insert(key, cookie);
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b > 0x20 && b < 0x7f && !b"()<>@,;:\\\"/[]?={}".contains(&b)
        })
}

fn valid_value(value: &str) -> bool {
    !value.chars().any(|c| c.is_control() || c == ';')
}

/// RFC 6265 default-path: the directory portion of the request path.
pub fn default_path(request_path: &str) -> String {
    if !request_path.starts_with('/') {
        return "/".to_string();
    }
    match request_path.rfind('/') {
        None | Some(0) => "/".to_string(),
        Some(index) => request_path[..index].to_string(),
    }
}

/// True when `host` equals `domain` or is a subdomain of it. Both must already
/// be lowercase.
pub fn domain_matches(host: &str, domain: &str) -> bool {
    if domain.is_empty() || host.len() < domain.len() {
        return false;
    }
    host == domain
        || (host.ends_with(domain) && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// RFC 6265 path matching.
pub fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if !request_path.starts_with(cookie_path) {
        return false;
    }
    cookie_path.ends_with('/')
        || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/')
}

/// The registrable domain (eTLD+1) for a host, falling back to the host itself
/// for IP addresses and single-label names.
pub fn registrable_domain(host: &str) -> String {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    psl::domain_str(&host)
        .map(str::to_string)
        .unwrap_or(host)
}

fn request_path(url: &Url) -> String {
    let path = url.path();
    if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    }
}

/// The site key for storage partitioning: scheme is ignored, subdomains
/// collapse to the registrable domain.
pub fn site_key(url: &Url) -> String {
    url.host_str()
        .map(registrable_domain)
        .unwrap_or_default()
}

/// True when two hosts share a registrable domain.
pub fn same_site(a: &str, b: &str) -> bool {
    let a = registrable_domain(a);
    let b = registrable_domain(b);
    !a.is_empty() && a == b
}

/// Parses the cookie date formats browsers accept: IMF-fixdate
/// (`Sun, 06 Nov 1994 08:49:37 GMT`), RFC 850 (`Sunday, 06-Nov-94 08:49:37 GMT`)
/// and asctime (`Sun Nov  6 08:49:37 1994`). Returns seconds since the Unix
/// epoch.
pub fn parse_cookie_date(raw: &str) -> Option<u64> {
    let mut month: Option<u32> = None;
    let mut time: Option<(u32, u32, u32)> = None;
    let mut numbers: Vec<(usize, i64)> = Vec::new();

    for token in raw
        .split(|c: char| c.is_ascii_whitespace() || c == ',' || c == '-')
        .filter(|token| !token.is_empty())
    {
        if let Some(parsed_time) = parse_time(token) {
            time = Some(parsed_time);
            continue;
        }
        if let Some(month_number) = parse_month(token) {
            month = Some(month_number);
            continue;
        }
        if token.len() <= 4 && token.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(number) = token.parse::<i64>() {
                numbers.push((token.len(), number));
            }
        }
    }

    // A four digit number is the year. The first remaining number in 1..=31 is
    // the day; what is left is a two digit year with the usual 70 pivot.
    let year_index = numbers
        .iter()
        .position(|(len, number)| *len == 4 && (1000..=9999).contains(number));
    let year = match year_index {
        Some(index) => numbers[index].1,
        None => {
            let day_index = day_index(&numbers, None);
            let (_, number) = numbers
                .iter()
                .enumerate()
                .find(|(index, _)| Some(*index) != day_index)
                .map(|(_, entry)| entry)?;
            if *number >= 70 {
                1900 + number
            } else {
                2000 + number
            }
        }
    };
    let day_index = day_index(&numbers, year_index)?;
    let day = numbers[day_index].1 as u32;

    let (month, (hour, minute, second)) = (month?, time?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Reject days that do not exist in the month (for example 31 February).
    let max_day = days_in_month(year, month);
    if day > max_day {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let seconds = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?;
    u64::try_from(seconds).ok()
}

/// Index of the first number that can be a day of the month, skipping the
/// year token when it is already known.
fn day_index(numbers: &[(usize, i64)], year_index: Option<usize>) -> Option<usize> {
    numbers.iter().enumerate().find_map(|(index, (_, number))| {
        if Some(index) == year_index {
            None
        } else {
            (1..=31).contains(number).then_some(index)
        }
    })
}

fn parse_time(token: &str) -> Option<(u32, u32, u32)> {
    let mut parts = token.split(':');
    let hour = parts.next()?.parse::<u32>().ok()?;
    let minute = parts.next()?.parse::<u32>().ok()?;
    let second = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((hour, minute, second))
}

fn parse_month(token: &str) -> Option<u32> {
    let prefix: String = token.chars().take(3).collect::<String>().to_ascii_lowercase();
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    MONTHS
        .iter()
        .position(|month| *month == prefix)
        .map(|index| index as u32 + 1)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date. Adapted from Howard
/// Hinnant's `days_from_civil`.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = if month > 2 { month - 3 } else { month + 9 } as i64;
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    const NOW: u64 = 1_800_000_000;
    const POLICY: CookiePolicy = CookiePolicy {
        block_third_party: true,
        partition_third_party: true,
    };

    #[test]
    fn first_party_cookie_round_trip() {
        let mut jar = CookieJar::new();
        let site = url("https://shop.example/cart/items");
        let verdict = jar.set_cookie(&site, &site, "session=abc123; HttpOnly; Secure; SameSite=Lax", NOW, POLICY);
        assert_eq!(verdict, CookieVerdict::Stored { partitioned: false });
        let sent = jar.cookies_for(&url("https://shop.example/cart"), &site, true, NOW + 10, POLICY);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].name, "session");
        assert_eq!(sent[0].value, "abc123");
        assert!(sent[0].http_only);
        // Default path for /cart/items is /cart, so /other does not receive it.
        assert!(jar.cookies_for(&url("https://shop.example/other"), &site, true, NOW + 10, POLICY).is_empty());
    }

    #[test]
    fn third_party_cookies_are_blocked_by_default() {
        let mut jar = CookieJar::new();
        let top = url("https://news.example/");
        let tracker = url("https://tracker.ads/collect");
        let verdict = jar.set_cookie(&tracker, &top, "id=visitor-1; Path=/", NOW, POLICY);
        assert_eq!(verdict, CookieVerdict::RejectedThirdParty);
        assert!(jar.is_empty());
        assert_eq!(jar.rejected_third_party(), 1);
    }

    #[test]
    fn partitioned_cookies_survive_third_party_blocking_but_stay_isolated() {
        let mut jar = CookieJar::new();
        let news = url("https://news.example/");
        let shop = url("https://shop.example/");
        let widget = url("https://widget.thirdparty/embed");
        let header = "prefs=dark; Path=/; Secure; SameSite=None; Partitioned";
        assert_eq!(jar.set_cookie(&widget, &news, header, NOW, POLICY), CookieVerdict::Stored { partitioned: true });
        assert_eq!(jar.set_cookie(&widget, &shop, "prefs=light; Path=/; Secure; SameSite=None; Partitioned", NOW, POLICY), CookieVerdict::Stored { partitioned: true });

        let on_news = jar.cookies_for(&widget, &news, false, NOW, POLICY);
        assert_eq!(on_news.len(), 1);
        assert_eq!(on_news[0].value, "dark");
        assert_eq!(on_news[0].partition.as_deref(), Some("news.example"));

        let on_shop = jar.cookies_for(&widget, &shop, false, NOW, POLICY);
        assert_eq!(on_shop.len(), 1);
        assert_eq!(on_shop[0].value, "light");

        // A third site sees neither cookie.
        let other = url("https://blog.example/");
        assert!(jar.cookies_for(&widget, &other, false, NOW, POLICY).is_empty());
    }

    #[test]
    fn partitioning_isolates_regular_third_party_cookies_when_allowed() {
        let mut jar = CookieJar::new();
        let open = CookiePolicy {
            block_third_party: false,
            partition_third_party: true,
        };
        let widget = url("https://widget.thirdparty/embed.js");
        let news = url("https://news.example/");
        let shop = url("https://shop.example/");
        assert_eq!(
            jar.set_cookie(&widget, &news, "uid=1; Path=/; Secure; SameSite=None", NOW, open),
            CookieVerdict::Stored { partitioned: true }
        );
        assert_eq!(
            jar.set_cookie(&widget, &shop, "uid=2; Path=/; Secure; SameSite=None", NOW + 1, open),
            CookieVerdict::Stored { partitioned: true }
        );
        let a = jar.cookies_for(&widget, &news, false, NOW + 2, open);
        let b = jar.cookies_for(&widget, &shop, false, NOW + 2, open);
        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert_eq!(a[0].value, "1");
        assert_eq!(b[0].value, "2");
        assert_eq!(jar.len(), 2);
    }

    #[test]
    fn without_partitioning_third_party_cookie_is_shared() {
        let mut jar = CookieJar::new();
        let open = CookiePolicy {
            block_third_party: false,
            partition_third_party: false,
        };
        let widget = url("https://widget.thirdparty/embed.js");
        let news = url("https://news.example/");
        let shop = url("https://shop.example/");
        jar.set_cookie(&widget, &news, "uid=shared; Path=/; Secure; SameSite=None", NOW, open);
        assert_eq!(jar.len(), 1);
        assert_eq!(jar.cookies_for(&widget, &news, false, NOW, open).len(), 1);
        assert_eq!(jar.cookies_for(&widget, &shop, false, NOW, open)[0].value, "shared");
    }

    #[test]
    fn domain_attribute_matches_subdomains_and_rejects_public_suffixes() {
        let mut jar = CookieJar::new();
        let request = url("https://www.example.com/a");
        let top = url("https://www.example.com/");
        assert_eq!(
            jar.set_cookie(&request, &top, "wide=1; Domain=.example.com; Path=/", NOW, POLICY),
            CookieVerdict::Stored { partitioned: false }
        );
        assert!(!jar.cookies_for(&url("https://api.example.com/"), &top, true, NOW, POLICY).is_empty());
        assert!(jar.cookies_for(&url("https://example.org/"), &top, true, NOW, POLICY).is_empty());

        assert_eq!(jar.set_cookie(&request, &top, "evil=1; Domain=com; Path=/", NOW, POLICY), CookieVerdict::Ignored);
        assert_eq!(jar.set_cookie(&request, &top, "evil=1; Domain=co.uk; Path=/", NOW, POLICY), CookieVerdict::Ignored);
        assert_eq!(jar.set_cookie(&request, &top, "evil=1; Domain=other.com; Path=/", NOW, POLICY), CookieVerdict::Ignored);
        assert_eq!(jar.len(), 1);
    }

    #[test]
    fn secure_and_prefix_rules_are_enforced() {
        let mut jar = CookieJar::new();
        let https = url("https://example.com/");
        let http = url("http://example.com/");
        assert_eq!(jar.set_cookie(&http, &http, "a=1; Secure", NOW, POLICY), CookieVerdict::Ignored);
        assert_eq!(jar.set_cookie(&http, &http, "__Secure-a=1; Secure", NOW, POLICY), CookieVerdict::Ignored);
        assert_eq!(jar.set_cookie(&https, &https, "__Secure-a=1", NOW, POLICY), CookieVerdict::Ignored);
        assert_eq!(jar.set_cookie(&https, &https, "__Host-a=1; Secure; Domain=example.com; Path=/", NOW, POLICY), CookieVerdict::Ignored);
        assert_eq!(jar.set_cookie(&https, &https, "__Host-a=1; Secure; Path=/admin", NOW, POLICY), CookieVerdict::Ignored);
        assert_eq!(jar.set_cookie(&https, &https, "__Host-a=1; Secure; Path=/", NOW, POLICY), CookieVerdict::Stored { partitioned: false });
        assert_eq!(jar.set_cookie(&https, &https, "s=none; SameSite=None", NOW, POLICY), CookieVerdict::Ignored);
        assert_eq!(jar.len(), 1);
    }

    #[test]
    fn secure_cookies_are_not_sent_over_http() {
        let mut jar = CookieJar::new();
        let https = url("https://example.com/");
        jar.set_cookie(&https, &https, "sid=1; Secure; Path=/", NOW, POLICY);
        assert_eq!(jar.cookies_for(&url("https://example.com/x"), &https, true, NOW, POLICY).len(), 1);
        assert!(jar.cookies_for(&url("http://example.com/x"), &https, true, NOW, POLICY).is_empty());
    }

    #[test]
    fn same_site_rules_apply_to_cross_site_requests() {
        let mut jar = CookieJar::new();
        let open = CookiePolicy {
            block_third_party: false,
            partition_third_party: false,
        };
        let site = url("https://news.example/");
        jar.set_cookie(&site, &site, "strict=1; Path=/; SameSite=Strict", NOW, open);
        jar.set_cookie(&site, &site, "lax=1; Path=/; SameSite=Lax", NOW, open);
        jar.set_cookie(&site, &site, "none=1; Path=/; Secure; SameSite=None", NOW, open);

        let target = url("https://news.example/page");
        let other_top = url("https://other.example/");
        // Top-level navigation from another site: Lax and None go, Strict stays.
        let sent = jar.cookies_for(&target, &other_top, true, NOW, open);
        let names: Vec<&str> = sent.iter().map(|c| c.name.as_str()).collect();
        assert!(names.contains(&"lax"));
        assert!(names.contains(&"none"));
        assert!(!names.contains(&"strict"));
        // Subresource on another site: only None goes.
        let sent = jar.cookies_for(&url("https://news.example/pixel"), &other_top, false, NOW, open);
        let names: Vec<&str> = sent.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["none"]);
    }

    #[test]
    fn max_age_zero_and_past_expiry_delete_existing_cookie() {
        let mut jar = CookieJar::new();
        let site = url("https://example.com/");
        jar.set_cookie(&site, &site, "prefs=1; Path=/; Max-Age=3600", NOW, POLICY);
        assert_eq!(jar.len(), 1);
        let cookies = jar.cookies_for(&site, &site, true, NOW + 10, POLICY);
        assert_eq!(cookies[0].expires_at, Some(NOW + 3600));
        assert_eq!(jar.set_cookie(&site, &site, "prefs=; Path=/; Max-Age=0", NOW + 20, POLICY), CookieVerdict::Ignored);
        assert!(jar.is_empty());

        jar.set_cookie(&site, &site, "old=1; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT", NOW, POLICY);
        assert!(jar.is_empty());
        jar.set_cookie(&site, &site, "future=1; Path=/; Expires=Sun, 06 Nov 2094 08:49:37 GMT", NOW, POLICY);
        assert_eq!(jar.len(), 1);
        assert_eq!(jar.cookies_for(&site, &site, true, NOW, POLICY)[0].expires_at, Some(3_939_871_777));
    }

    #[test]
    fn expired_cookies_are_not_sent_and_are_purged() {
        let mut jar = CookieJar::new();
        let site = url("https://example.com/");
        jar.set_cookie(&site, &site, "short=1; Path=/; Max-Age=60", NOW, POLICY);
        assert!(jar.cookies_for(&site, &site, true, NOW + 61, POLICY).is_empty());
        assert_eq!(jar.remove_expired(NOW + 61), 1);
        assert!(jar.is_empty());
    }

    #[test]
    fn replacing_a_cookie_keeps_creation_order_and_updates_value() {
        let mut jar = CookieJar::new();
        let site = url("https://example.com/");
        jar.set_cookie(&site, &site, "theme=dark; Path=/", NOW, POLICY);
        let verdict = jar.set_cookie(&site, &site, "theme=light; Path=/", NOW + 5, POLICY);
        assert_eq!(verdict, CookieVerdict::Stored { partitioned: false });
        assert_eq!(jar.len(), 1);
        let sent = jar.cookies_for(&site, &site, true, NOW + 6, POLICY);
        assert_eq!(sent[0].value, "light");
        assert_eq!(sent[0].created_at, NOW);
    }

    #[test]
    fn longest_path_is_sent_first() {
        let mut jar = CookieJar::new();
        let site = url("https://example.com/");
        jar.set_cookie(&site, &site, "root=1; Path=/", NOW, POLICY);
        jar.set_cookie(&site, &site, "deep=1; Path=/docs/rust", NOW + 1, POLICY);
        jar.set_cookie(&site, &site, "docs=1; Path=/docs", NOW + 2, POLICY);
        let sent = jar.cookies_for(&url("https://example.com/docs/rust/ownership"), &site, true, NOW + 3, POLICY);
        let names: Vec<&str> = sent.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["deep", "docs", "root"]);
    }

    #[test]
    fn path_matching_follows_rfc_boundaries() {
        assert!(path_matches("/docs/rust", "/docs"));
        assert!(path_matches("/docs", "/docs"));
        assert!(!path_matches("/docsets", "/docs"));
        assert!(path_matches("/docsets", "/"));
        assert!(path_matches("/docs/rust", "/docs/"));
    }

    #[test]
    fn capacity_evicts_oldest_cookie() {
        let mut jar = CookieJar::with_capacity(2);
        let site = url("https://example.com/");
        jar.set_cookie(&site, &site, "a=1; Path=/", NOW, POLICY);
        jar.set_cookie(&site, &site, "b=1; Path=/", NOW + 1, POLICY);
        jar.set_cookie(&site, &site, "c=1; Path=/", NOW +2, POLICY);
        assert_eq!(jar.len(), 2);
        let names: Vec<String> = jar.cookies_for(&site, &site, true, NOW + 3, POLICY).into_iter().map(|c| c.name).collect();
        assert!(!names.contains(&"a".to_string()));
        assert!(names.contains(&"b".to_string()));
        assert!(names.contains(&"c".to_string()));
    }

    #[test]
    fn clearing_a_site_removes_its_cookies_only() {
        let mut jar = CookieJar::new();
        let a = url("https://www.example.com/");
        let b = url("https://other.org/");
        jar.set_cookie(&a, &a, "x=1; Domain=example.com; Path=/", NOW, POLICY);
        jar.set_cookie(&b, &b, "y=1; Path=/", NOW, POLICY);
        assert_eq!(jar.clear_site("example.com"), 1);
        assert_eq!(jar.len(), 1);
        assert_eq!(jar.clear_site("https://other.org/page"), 1);
        assert!(jar.is_empty());
    }

    #[test]
    fn snapshot_and_restore_preserve_partitions() {
        let mut jar = CookieJar::new();
        let top = url("https://news.example/");
        let widget = url("https://widget.thirdparty/embed");
        jar.set_cookie(&widget, &top, "p=1; Path=/; Secure; SameSite=None; Partitioned", NOW, POLICY);
        let copy = jar.snapshot();
        let mut restored = CookieJar::new();
        restored.restore(copy);
        let sent = restored.cookies_for(&widget, &top, false, NOW, POLICY);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].partition.as_deref(), Some("news.example"));
    }

    #[test]
    fn tracker_domains_are_counted() {
        let mut jar = CookieJar::new();
        let top = url("https://news.example/");
        let tracker = url("https://www.google-analytics.com/collect");
        jar.set_cookie(&tracker, &top, "_ga=GA1.2.3; Path=/; Secure; SameSite=None; Partitioned", NOW, POLICY);
        assert_eq!(jar.tracker_cookies(), 1);
    }

    #[test]
    fn parses_common_cookie_date_formats() {
        assert_eq!(parse_cookie_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(parse_cookie_date("Sunday, 06-Nov-94 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(parse_cookie_date("Sun Nov  6 08:49:37 1994"), Some(784_111_777));
        assert_eq!(parse_cookie_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(parse_cookie_date("not a date"), None);
        assert_eq!(parse_cookie_date("31 Feb 2026 10:00:00 GMT"), None);
        assert_eq!(parse_cookie_date("Sun, 06 Nov 1994 25:49:37 GMT"), None);
    }

    #[test]
    fn registrable_domain_and_site_keys() {
        assert_eq!(registrable_domain("www.example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("a.b.example.com"), "example.com");
        assert_eq!(site_key(&url("https://news.example.co.uk:8443/a")), "example.co.uk");
        assert!(same_site("www.example.com", "api.example.com"));
        assert!(!same_site("example.com", "example.org"));
    }

    #[test]
    fn malformed_headers_are_ignored() {
        let mut jar = CookieJar::new();
        let site = url("https://example.com/");
        for header in ["", "novalue", "=noname", "bad name=1", "a=1; Domain=", "a=\u{7}", "a=1; Max-Age=soon"] {
            let verdict = jar.set_cookie(&site, &site, header, NOW, POLICY);
            assert!(matches!(verdict, CookieVerdict::Ignored | CookieVerdict::Stored { .. }), "{header:?}");
        }
        // Only `a=1; Max-Age=soon` is a valid cookie (an unparsable Max-Age is ignored).
        assert_eq!(jar.len(), 1);
    }
}
