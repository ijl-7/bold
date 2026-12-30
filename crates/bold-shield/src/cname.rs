//! CNAME tracker inspection.
//!
//! Some trackers hand a site a branded subdomain (for example
//! `metrics.example.com`) that is a CNAME for `tracker.vendor.net`. Filter
//! lists see only the first-party name. Bold compares the resolved CNAME chain
//! against the tracker domains below and blocks the request before it is sent.

/// Known tracker domains, including CNAME targets used by analytics and
/// advertising vendors.
pub const TRACKER_HOSTS: &[&str] = &[
    // Advertising
    "2mdn.net",
    "33across.com",
    "adform.net",
    "adition.com",
    "adjust.com",
    "adnxs.com",
    "adroll.com",
    "adsafeprotected.com",
    "adsrvr.org",
    "ads-twitter.com",
    "amazon-adsystem.com",
    "an.facebook.com",
    "app-measurement.com",
    "app.link",
    "appsflyer.com",
    "ads.linkedin.com",
    "px.ads.linkedin.com",
    "analytics.tiktok.com",
    "ads.tiktok.com",
    "bat.bing.com",
    "bidswitch.net",
    "branch.io",
    "casalemedia.com",
    "clarity.ms",
    "connect.facebook.net",
    "criteo.com",
    "criteo.net",
    "ct.pinterest.com",
    "demdex.net",
    "doubleclick.net",
    "doubleverify.com",
    "everesttech.net",
    "exelator.com",
    "flashtalking.com",
    "googleadservices.com",
    "google-analytics.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "googletagservices.com",
    "gumgum.com",
    "hotjar.com",
    "indexww.com",
    "integralads.com",
    "kochava.com",
    "krxd.net",
    "lijit.com",
    "mathtag.com",
    "media.net",
    "moatads.com",
    "omtrdc.net",
    "openx.net",
    "outbrain.com",
    "pixel.facebook.com",
    "pubmatic.com",
    "quantserve.com",
    "rubiconproject.com",
    "scorecardresearch.com",
    "serving-sys.com",
    "sharethrough.com",
    "simpli.fi",
    "sizmek.com",
    "smartadserver.com",
    "snap.licdn.com",
    "sovrn.com",
    "spotx.tv",
    "spotxchange.com",
    "stickyadstv.com",
    "taboola.com",
    "teads.tv",
    "tr.snapchat.com",
    "tremorhub.com",
    "yieldlab.net",
    "yieldmo.com",
    "2o7.net",
    "fullstory.com",
    "tagcommander.com",
    "at-o.net",
    "eulerian.net",
    "matomo.cloud",
    "agkn.com",
    "bluekai.com",
    "nr-data.net",
    "chartbeat.com",
    "chartbeat.net",
];

/// Normalises a hostname for comparison: lowercase, no trailing dot.
fn normalize(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Returns the tracker domain that `host` belongs to, if any. Parent domains
/// match, so `stats.g.doubleclick.net` matches `doubleclick.net`.
pub fn tracker_for_host(host: &str) -> Option<&'static str> {
    let host = normalize(host);
    if host.is_empty() {
        return None;
    }
    TRACKER_HOSTS.iter().copied().find(|tracker| {
        host == *tracker
            || (host.len() > tracker.len()
                && host.ends_with(tracker)
                && host.as_bytes()[host.len() - tracker.len() - 1] == b'.')
    })
}

/// True when the host itself is a known tracker host.
pub fn is_tracker_host(host: &str) -> bool {
    tracker_for_host(host).is_some()
}

/// A request host whose DNS chain points at a known tracker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CnameMatch {
    /// The host requested by the page.
    pub host: String,
    /// The CNAME (or direct host) that matched.
    pub cname: String,
    /// The tracker domain from [`TRACKER_HOSTS`].
    pub tracker: &'static str,
}

/// Inspects the request host and its CNAME chain. The request host is checked
/// first, then every CNAME target in resolution order.
pub fn inspect_cnames(host: &str, cnames: &[String]) -> Option<CnameMatch> {
    let host = normalize(host);
    if let Some(tracker) = tracker_for_host(&host) {
        return Some(CnameMatch {
            host: host.clone(),
            cname: host,
            tracker,
        });
    }
    for cname in cnames {
        let target = normalize(cname);
        if let Some(tracker) = tracker_for_host(&target) {
            return Some(CnameMatch {
                host: host.clone(),
                cname: target,
                tracker,
            });
        }
    }
    None
}

/// True when a CNAME target looks like a tracker. Equivalent to
/// `tracker_for_host(cname).is_some()`.
pub fn is_tracker_cname(cname: &str) -> bool {
    tracker_for_host(cname).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_tracker_hosts_are_detected() {
        assert_eq!(tracker_for_host("doubleclick.net"), Some("doubleclick.net"));
        assert_eq!(tracker_for_host("stats.g.doubleclick.net"), Some("doubleclick.net"));
    }

    #[test]
    fn lookalike_suffixes_are_not_matched() {
        assert_eq!(tracker_for_host("notdoubleclick.net"), None);
        assert_eq!(tracker_for_host("doubleclick.net.example.com"), None);
        assert_eq!(tracker_for_host("example.com"), None);
    }

    #[test]
    fn cname_chain_is_followed() {
        let cnames = vec![
            "edge.metrics.example.com".to_string(),
            "example-com.doubleclick.net.".to_string(),
        ];
        let found = inspect_cnames("metrics.example.com", &cnames).unwrap();
        assert_eq!(found.host, "metrics.example.com");
        assert_eq!(found.cname, "example-com.doubleclick.net");
        assert_eq!(found.tracker, "doubleclick.net");
    }

    #[test]
    fn cname_to_a_harmless_cdn_is_allowed() {
        let cnames = vec!["cdn.provider.example".to_string()];
        assert!(inspect_cnames("static.example.com", &cnames).is_none());
        assert!(inspect_cnames("metrics.example.com", &[]).is_none());
    }

    #[test]
    fn direct_hit_is_reported_as_cname_match() {
        let found = inspect_cnames("www.google-analytics.com", &[]).unwrap();
        assert_eq!(found.tracker, "google-analytics.com");
        assert_eq!(found.cname, "www.google-analytics.com");
    }

    #[test]
    fn matching_is_case_insensitive() {
        assert!(is_tracker_cname("TRACKER.DoubleClick.NET."));
        assert!(is_tracker_host("Stats.G.GoogLe-AnaLytics.com"));
    }
}
