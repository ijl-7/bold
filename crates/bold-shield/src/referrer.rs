//! Referrer policy.
//!
//! Bold defaults to sending no referrer to other sites and a fragment-free URL
//! within the same site, which keeps paths and query strings from leaking to
//! third parties while leaving same-site navigation working.

use serde::{Deserialize, Serialize};
use url::Url;

/// How much of the current address is shared with the next request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReferrerPolicy {
    /// No referrer to other origins; full URL (minus fragment) within the same
    /// origin.
    #[default]
    Strict,
    /// Only the origin is sent to other origins.
    OriginOnly,
    /// The full URL (minus fragment) is sent everywhere.
    Off,
}

impl ReferrerPolicy {
    pub fn label(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::OriginOnly => "Origin only",
            Self::Off => "Send full address",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Strict => "Nothing is sent to other sites",
            Self::OriginOnly => "Other sites receive only this site's domain",
            Self::Off => "The full address, without the fragment, is sent",
        }
    }

    pub const ALL: [ReferrerPolicy; 3] = [Self::Strict, Self::OriginOnly, Self::Off];
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn without_fragment(url: &Url) -> String {
    let mut trimmed = url.clone();
    trimmed.set_fragment(None);
    trimmed.into()
}

/// Computes the `Referer` header value for a request from `document_url` to
/// `target_url`, or `None` when no referrer should be sent.
///
/// Fragments are never included, and credentials are stripped because only
/// scheme, host, port, path and query are serialized.
pub fn referrer_for(policy: ReferrerPolicy, document_url: &Url, target_url: &Url) -> Option<String> {
    match policy {
        ReferrerPolicy::Off => Some(without_fragment(document_url)),
        ReferrerPolicy::Strict => same_origin(document_url, target_url).then(|| without_fragment(document_url)),
        ReferrerPolicy::OriginOnly => {
            if same_origin(document_url, target_url) {
                Some(without_fragment(document_url))
            } else {
                Some(document_url.origin().ascii_serialization())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    #[test]
    fn strict_sends_nothing_cross_origin() {
        let doc = url("https://news.example/article?page=2#comments");
        let cross = url("https://ads.example/pixel.gif");
        assert_eq!(referrer_for(ReferrerPolicy::Strict, &doc, &cross), None);
    }

    #[test]
    fn strict_keeps_path_and_query_for_same_origin() {
        let doc = url("https://news.example/article?page=2#comments");
        let same = url("https://news.example:443/assets/app.js");
        assert_eq!(
            referrer_for(ReferrerPolicy::Strict, &doc, &same).as_deref(),
            Some("https://news.example/article?page=2")
        );
    }

    #[test]
    fn different_port_is_a_different_origin() {
        let doc = url("https://news.example/article");
        let other = url("https://news.example:8443/collect");
        assert_eq!(referrer_for(ReferrerPolicy::Strict, &doc, &other), None);
    }

    #[test]
    fn origin_only_sends_the_origin_cross_site() {
        let doc = url("https://news.example:8443/article?page=2#top");
        let cross = url("https://cdn.example/lib.js");
        assert_eq!(
            referrer_for(ReferrerPolicy::OriginOnly, &doc, &cross).as_deref(),
            Some("https://news.example:8443")
        );
    }

    #[test]
    fn off_sends_full_address_without_fragment() {
        let doc = url("https://news.example/article?page=2#comments");
        let cross = url("https://cdn.example/lib.js");
        assert_eq!(
            referrer_for(ReferrerPolicy::Off, &doc, &cross).as_deref(),
            Some("https://news.example/article?page=2")
        );
    }

    #[test]
    fn labels_are_present_for_every_policy() {
        for policy in ReferrerPolicy::ALL {
            assert!(!policy.label().is_empty());
            assert!(!policy.description().is_empty());
        }
        assert_eq!(ReferrerPolicy::default(), ReferrerPolicy::Strict);
    }
}
