use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::NetError;

/// DNS-over-HTTPS providers offered in Settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DohProvider {
    /// Use the operating system resolver. No DoH traffic is sent.
    Off,
    /// Cloudflare's JSON DoH endpoint.
    #[default]
    Cloudflare,
    /// Quad9's JSON DoH endpoint.
    Quad9,
    /// Google Public DNS JSON endpoint.
    Google,
    /// A user-supplied HTTPS endpoint that speaks the JSON DoH protocol.
    Custom(String),
}

impl DohProvider {
    /// Human label used in Settings and status rows.
    pub fn label(&self) -> &str {
        match self {
            Self::Off => "System resolver",
            Self::Cloudflare => "Cloudflare",
            Self::Quad9 => "Quad9",
            Self::Google => "Google Public DNS",
            Self::Custom(url) => url.as_str(),
        }
    }

    /// HTTPS endpoint for this provider, or `None` when DoH is off.
    pub fn endpoint(&self) -> Option<&str> {
        match self {
            Self::Off => None,
            Self::Cloudflare => Some("https://cloudflare-dns.com/dns-query"),
            Self::Quad9 => Some("https://dns.quad9.net/dns-query"),
            Self::Google => Some("https://dns.google/resolve"),
            Self::Custom(url) => Some(url.as_str()),
        }
    }
}

/// Parsed records from a JSON DoH answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DohAnswerSet {
    pub addresses: Vec<IpAddr>,
    pub cnames: Vec<String>,
    pub ttl_seconds: u32,
}

/// Builds a JSON DoH query URL. Non-HTTPS endpoints are rejected so DNS queries
/// can never be sent in clear text.
pub fn build_doh_url(endpoint: &str, host: &str, record_type: &str) -> Result<Url, NetError> {
    let mut url = Url::parse(endpoint)
        .map_err(|err| NetError::InvalidDohEndpoint(format!("{endpoint}: {err}")))?;
    if url.scheme() != "https" {
        return Err(NetError::InvalidDohEndpoint(format!(
            "{endpoint} must use https"
        )));
    }
    if url.host_str().is_none() {
        return Err(NetError::InvalidDohEndpoint(format!(
            "{endpoint} has no host"
        )));
    }
    url.query_pairs_mut()
        .append_pair("name", host)
        .append_pair("type", record_type);
    Ok(url)
}

#[derive(Deserialize)]
struct DohEnvelope {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohRecord>,
}

#[derive(Deserialize)]
struct DohRecord {
    #[serde(rename = "type")]
    record_type: u16,
    #[serde(rename = "TTL", alias = "ttl", default)]
    ttl: u32,
    data: String,
}

/// Parses a JSON DoH response. `Status` other than zero is returned as an error
/// with the DNS response code so callers can distinguish NXDOMAIN from transport
/// failures.
pub fn parse_doh_answers(body: &[u8]) -> Result<DohAnswerSet, NetError> {
    let envelope: DohEnvelope = serde_json::from_slice(body)
        .map_err(|err| NetError::Doh(format!("malformed JSON answer: {err}")))?;
    if envelope.status != 0 {
        return Err(NetError::Doh(format!(
            "resolver returned DNS status {}",
            envelope.status
        )));
    }

    let mut out = DohAnswerSet {
        ttl_seconds: u32::MAX,
        ..DohAnswerSet::default()
    };
    for record in envelope.answer {
        match record.record_type {
            1 | 28 => {
                if let Ok(ip) = record.data.trim().parse::<IpAddr>() {
                    if !out.addresses.contains(&ip) {
                        out.addresses.push(ip);
                    }
                    out.ttl_seconds = out.ttl_seconds.min(record.ttl);
                }
            }
            5 => {
                let name = record.data.trim().trim_end_matches('.').to_ascii_lowercase();
                if !name.is_empty() && !out.cnames.contains(&name) {
                    out.cnames.push(name);
                }
                out.ttl_seconds = out.ttl_seconds.min(record.ttl);
            }
            _ => {}
        }
    }
    if out.ttl_seconds == u32::MAX {
        out.ttl_seconds = 60;
    }
    Ok(out)
}

#[derive(Clone)]
struct CacheEntry {
    answers: DohAnswerSet,
    expires_at: Instant,
}

/// Resolver that answers `reqwest` host lookups through JSON DNS-over-HTTPS
/// and caches answers for their TTL. Cloning shares the cache.
#[derive(Clone)]
pub struct DohResolver {
    endpoint: Arc<str>,
    bootstrap: reqwest::Client,
    user_agent: Arc<str>,
    cache: Arc<RwLock<HashMap<String, CacheEntry>>>,
}

impl DohResolver {
    pub fn new(endpoint: &str, bootstrap: reqwest::Client, user_agent: &str) -> Result<Self, NetError> {
        build_doh_url(endpoint, "example.com", "A")?;
        Ok(Self {
            endpoint: endpoint.trim_end_matches('?').into(),
            bootstrap,
            user_agent: user_agent.into(),
            cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Resolves A and AAAA records in parallel, returning CNAMEs seen in the
    /// answer chain as well as the cached IP addresses.
    pub async fn lookup(&self, host: &str) -> Result<DohAnswerSet, NetError> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(DohAnswerSet {
                addresses: vec![ip],
                cnames: Vec::new(),
                ttl_seconds: 3600,
            });
        }
        if let Some(hit) = self.cached(&host) {
            return Ok(hit);
        }

        let (v4, v6) = tokio::join!(
            self.query(&host, "A", &[1]),
            self.query(&host, "AAAA", &[28])
        );
        let mut merged = DohAnswerSet {
            ttl_seconds: u32::MAX,
            ..DohAnswerSet::default()
        };
        let mut first_error: Option<NetError> = None;
        for result in [v4, v6] {
            match result {
                Ok(answer) => {
                    for ip in answer.addresses {
                        if !merged.addresses.contains(&ip) {
                            merged.addresses.push(ip);
                        }
                    }
                    for cname in answer.cnames {
                        if !merged.cnames.contains(&cname) {
                            merged.cnames.push(cname);
                        }
                    }
                    merged.ttl_seconds = merged.ttl_seconds.min(answer.ttl_seconds);
                }
                Err(err) => {
                    if first_error.is_none() {
                        first_error = Some(err);
                    }
                }
            }
        }
        if merged.addresses.is_empty() {
            return Err(first_error.unwrap_or_else(|| NetError::Doh(format!("no addresses for {host}"))));
        }
        if merged.ttl_seconds == u32::MAX {
            merged.ttl_seconds = 60;
        }

        let ttl = merged.ttl_seconds.clamp(30, 3600);
        if let Ok(mut cache) = self.cache.write() {
            if cache.len() > 1024 {
                cache.retain(|_, entry| entry.expires_at > Instant::now());
            }
            cache.insert(
                host,
                CacheEntry {
                    answers: merged.clone(),
                    expires_at: Instant::now() + Duration::from_secs(u64::from(ttl)),
                },
            );
        }
        Ok(merged)
    }

    fn cached(&self, host: &str) -> Option<DohAnswerSet> {
        let cache = self.cache.read().ok()?;
        let entry = cache.get(host)?;
        (entry.expires_at > Instant::now()).then(|| entry.answers.clone())
    }

    async fn query(&self, host: &str, record_type: &str, accepted_types: &[u16]) -> Result<DohAnswerSet, NetError> {
        let mut url = build_doh_url(&self.endpoint, host, record_type)?;
        // Some resolvers behave differently on cache misses; a timestamp-free
        // query keeps requests cacheable at the HTTP layer.
        url.set_fragment(None);
        let response = self
            .bootstrap
            .get(url)
            .header(reqwest::header::ACCEPT, "application/dns-json")
            .header(reqwest::header::USER_AGENT, self.user_agent.as_ref())
            .send()
            .await
            .map_err(|err| NetError::Doh(format!("{host} {record_type}: {err}")))?;
        if !response.status().is_success() {
            return Err(NetError::Doh(format!(
                "{host} {record_type}: HTTP {}",
                response.status().as_u16()
            )));
        }
        let body = response
            .bytes()
            .await
            .map_err(|err| NetError::Doh(format!("{host} {record_type}: {err}")))?;
        let set = parse_doh_answers(&body)?;
        Ok(DohAnswerSet {
            addresses: set
                .addresses
                .into_iter()
                .filter(|ip| accepted_types.contains(&match ip {
                    IpAddr::V4(_) => 1,
                    IpAddr::V6(_) => 28,
                }))
                .collect(),
            cnames: set.cnames,
            ttl_seconds: set.ttl_seconds,
        })
    }
}

impl Resolve for DohResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let resolver = self.clone();
        Box::pin(async move {
            let answers = resolver
                .lookup(&host)
                .await
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error + Send + Sync>)?;
            let addrs: Vec<std::net::SocketAddr> = answers
                .addresses
                .into_iter()
                .map(|ip| std::net::SocketAddr::new(ip, 0))
                .collect();
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Convenience wrapper used by callers that keep a resolver handle for CNAME
/// inspection outside of reqwest's connection path.
#[derive(Clone)]
pub struct SharedDohResolver(pub Arc<DohResolver>);

impl SharedDohResolver {
    pub fn new(resolver: Arc<DohResolver>) -> Self {
        Self(resolver)
    }

    pub async fn cnames(&self, host: &str) -> Result<Vec<String>, NetError> {
        Ok(self.0.lookup(host).await?.cnames)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_https_query_with_encoded_name() {
        let url = build_doh_url("https://dns.google/resolve", "example.com", "AAAA").unwrap();
        assert_eq!(url.scheme(), "https");
        let pairs: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(pairs.get("name").map(String::as_str), Some("example.com"));
        assert_eq!(pairs.get("type").map(String::as_str), Some("AAAA"));
    }

    #[test]
    fn rejects_plain_http_endpoint() {
        let err = build_doh_url("http://dns.example/query", "example.com", "A").unwrap_err();
        assert!(matches!(err, NetError::InvalidDohEndpoint(_)));
    }

    #[test]
    fn parses_a_aaaa_and_cname_records() {
        let body = br#"{
            "Status": 0,
            "Answer": [
                {"name":"www.example.com.","type":5,"TTL":300,"data":"example.com."},
                {"name":"example.com.","type":1,"TTL":120,"data":"93.184.216.34"},
                {"name":"example.com.","type":28,"TTL":90,"data":"2606:2800:220:1:248:1893:25c8:1946"},
                {"name":"example.com.","type":1,"TTL":10,"data":"not-an-ip"}
            ]
        }"#;
        let parsed = parse_doh_answers(body).unwrap();
        assert_eq!(parsed.addresses.len(), 2);
        assert!(parsed.addresses.contains(&"93.184.216.34".parse().unwrap()));
        assert_eq!(parsed.cnames, vec!["example.com".to_string()]);
        assert_eq!(parsed.ttl_seconds, 90);
    }

    #[test]
    fn reports_dns_failure_status() {
        let err = parse_doh_answers(br#"{"Status":3,"Answer":[]}"#).unwrap_err();
        assert!(err.to_string().contains("status 3"));
    }

    #[test]
    fn provider_labels_are_stable() {
        assert_eq!(DohProvider::Off.endpoint(), None);
        assert_eq!(DohProvider::Cloudflare.endpoint(), Some("https://cloudflare-dns.com/dns-query"));
        assert_eq!(DohProvider::Quad9.label(), "Quad9");
        assert_eq!(DohProvider::Custom("https://dns.example/q".into()).endpoint(), Some("https://dns.example/q"));
    }
}
