//! Tracking-parameter stripping.
//!
//! Query parameters that exist only to identify a visitor or attribute a
//! campaign are removed before a request leaves the browser. Parameters that
//! pages rely on for routing or content (for example `v`, `id`, `page`, `q`)
//! are never touched.

use url::Url;

/// Exact parameter names (lowercase) that carry campaign or visitor identity.
const TRACKING_PARAMS: &[&str] = &[
    // Click identifiers used by advertising platforms.
    "fbclid",
    "gclid",
    "gclsrc",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "twclid",
    "ttclid",
    "li_fat_id",
    "igshid",
    "yclid",
    "ysclid",
    "mc_eid",
    "mc_cid",
    "mkt_tok",
    "_openstat",
    "vero_id",
    "vero_conv",
    "oly_anon_id",
    "oly_enc_id",
    "sccid",
    "wickedid",
    "irclickid",
    "irgwc",
    "cjevent",
    "cjid",
    "cjeaid",
    "awc",
    "zanpid",
    "epik",
    "srsltid",
    "gad_source",
    "gad_campaignid",
    "s_kwcid",
    "ef_id",
    "dm_i",
    "dm_event",
    "dm_iac",
    "dm_aud",
    "dm_campaign",
    "sb_referer_host",
    // Adobe and other analytics suites.
    "_ga",
    "_gl",
    "trk",
    "trkcampaign",
    "xtor",
    "xts",
    "xtref",
    // Marketing automation click tracking.
    "ml_subscriber",
    "ml_subscriber_hash",
    "icid",
    "opty_id",
    "ss_source",
    "ss_campaign_id",
    "ss_campaign_name",
    "ss_campaign_src",
    "ss_medium",
    "ss_content",
    "ss_term",
    "ss_network",
    "ss_adgroup",
    "ss_keyword",
    "ss_device",
    "ss_matchtype",
    "ss_placement",
    "ss_site",
    // HubSpot.
    "_hsenc",
    "_hsmi",
    "__hstc",
    "__hssc",
    "__hsfp",
    "hstc",
    "hubspotutk",
    // Search and shopping click attribution.
    "spm",
    "scm",
    "ns_mchannel",
    "ns_source",
    "ns_campaign",
    "ns_linkname",
    "ns_fee",
    "ns_mtype",
    "ns_creative",
    "cmp",
    "cmpid",
    // Explicitly listed when a prefix rule would be too broad.
    "sc_campaign",
    "sc_channel",
    "sc_content",
    "sc_medium",
    "sc_outcome",
    "sc_geo",
    "sc_country",
    "sc_language",
    "sc_publisher",
    "sc_site",
    "sc_placement",
    "sc_matchtype",
    "sc_adgroup",
    "sc_keyword",
    "sc_device",
    "sc_network",
    "sc_segment",
    "pk_campaign",
    "pk_kwd",
    "pk_source",
    "pk_medium",
    "pk_content",
    "pk_cid",
    "mtm_campaign",
    "mtm_source",
    "mtm_medium",
    "mtm_keyword",
    "mtm_content",
    "mtm_cid",
    "mtm_group",
    "mtm_placement",
    "at_medium",
    "at_campaign",
    "at_custom1",
    "at_custom2",
    "at_custom3",
    "at_custom4",
    "at_custom5",
    "at_creation",
    "at_network",
    "at_emailid",
    "at_email",
    "at_send_date",
    // Amazon and other affiliate tags.
    "linkcode",
    "psc",
    "ascsubtag",
    "creativeasin",
];

/// Parameter prefixes that are always tracking metadata. `utm_*` is the
/// Urchin Tracking Module set; `hsa_*` is Google Ads auto-tagging.
const TRACKING_PREFIXES: &[&str] = &["utm_", "hsa_"];

/// Returns true when a query parameter key is known to be tracking metadata.
/// Matching is case-insensitive.
pub fn is_tracking_param(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    TRACKING_PARAMS.contains(&lower.as_str())
        || TRACKING_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

/// A URL after tracking parameters have been removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanedUrl {
    pub url: Url,
    /// Names of the parameters that were removed, in the order they appeared.
    pub removed: Vec<String>,
}

impl CleanedUrl {
    /// True when at least one parameter was removed.
    pub fn changed(&self) -> bool {
        !self.removed.is_empty()
    }
}

/// Removes tracking parameters from a URL and keeps everything else intact:
/// the path, the order of the remaining parameters, duplicate keys that are not
/// tracking metadata, and the fragment.
pub fn strip_tracking_params(url: &Url) -> CleanedUrl {
    if url.query().is_none() {
        return CleanedUrl {
            url: url.clone(),
            removed: Vec::new(),
        };
    }

    let mut removed = Vec::new();
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter_map(|(key, value)| {
            if is_tracking_param(&key) {
                removed.push(key.to_ascii_lowercase());
                None
            } else {
                Some((key.into_owned(), value.into_owned()))
            }
        })
        .collect();

    if removed.is_empty() {
        return CleanedUrl {
            url: url.clone(),
            removed,
        };
    }

    let mut cleaned = url.clone();
    cleaned.set_fragment(None);
    if kept.is_empty() {
        cleaned.set_query(None);
    } else {
        let mut serializer = cleaned.query_pairs_mut();
        serializer.clear();
        for (key, value) in kept {
            serializer.append_pair(&key, &value);
        }
    }
    // Restore the original fragment; `set_fragment(None)` above only existed to
    // stop the pair serializer from touching it.
    cleaned.set_fragment(url.fragment());

    CleanedUrl {
        url: cleaned,
        removed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip(raw: &str) -> CleanedUrl {
        strip_tracking_params(&Url::parse(raw).unwrap())
    }

    #[test]
    fn removes_campaign_parameters_and_keeps_content_parameters() {
        let cleaned = strip("https://shop.example/item?id=42&utm_source=news&utm_medium=email&fbclid=abc#reviews");
        assert_eq!(cleaned.url.as_str(), "https://shop.example/item?id=42#reviews");
        assert_eq!(cleaned.removed, vec!["utm_source", "utm_medium", "fbclid"]);
        assert!(cleaned.changed());
    }

    #[test]
    fn drops_the_question_mark_when_nothing_is_left() {
        let cleaned = strip("https://example.com/page?utm_campaign=spring&gclid=xyz");
        assert_eq!(cleaned.url.as_str(), "https://example.com/page");
        assert_eq!(cleaned.removed.len(), 2);
    }

    #[test]
    fn matching_is_case_insensitive() {
        let cleaned = strip("https://example.com/?UTM_SOURCE=mail&FBCLID=1&HSA_CAM=7&Keep=Yes");
        assert_eq!(cleaned.url.as_str(), "https://example.com/?Keep=Yes");
        assert_eq!(cleaned.removed, vec!["utm_source", "fbclid", "hsa_cam"]);
    }

    #[test]
    fn leaves_clean_urls_byte_identical() {
        let raw = "https://example.com/search?q=rust%20lang&page=2&a=1&a=2";
        let cleaned = strip(raw);
        assert_eq!(cleaned.url.as_str(), raw);
        assert!(!cleaned.changed());
    }

    #[test]
    fn removes_every_copy_of_a_tracking_key() {
        let cleaned = strip("https://example.com/?gclid=one&utm_term=x&gclid=two&tag=rust");
        assert_eq!(cleaned.url.as_str(), "https://example.com/?tag=rust");
        assert_eq!(cleaned.removed, vec!["gclid", "utm_term", "gclid"]);
    }

    #[test]
    fn keeps_unrelated_duplicates_and_encoding() {
        let cleaned = strip("https://example.com/?filter=red&filter=blue&gclid=1&note=a%20b");
        assert_eq!(cleaned.url.as_str(), "https://example.com/?filter=red&filter=blue&note=a+b");
        assert_eq!(cleaned.removed, vec!["gclid"]);
    }

    #[test]
    fn urls_without_query_are_untouched() {
        let cleaned = strip("https://example.com/path#part");
        assert_eq!(cleaned.url.as_str(), "https://example.com/path#part");
        assert!(!cleaned.changed());
    }

    #[test]
    fn known_parameters_are_recognised() {
        for key in ["utm_content", "FBCLID", "gclid", "mc_eid", "msclkid", "twclid", "ttclid", "li_fat_id", "igshid", "hsa_kw", "mtm_campaign", "pk_source", "at_custom3", "srsltid", "gad_source", "_hsenc", "_gl"] {
            assert!(is_tracking_param(key), "{key} should be tracking");
        }
        for key in ["tag", "id", "v", "q", "page", "ref", "source", "lang", "redirect", "tag_id", "utm", "hsa", "att"] {
            assert!(!is_tracking_param(key), "{key} must be preserved");
        }
    }
}
