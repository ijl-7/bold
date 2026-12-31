use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{Stream, StreamExt};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, USER_AGENT};
use reqwest::{Client, Method, Version};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::doh::{DohProvider, DohResolver, SharedDohResolver};
use crate::error::NetError;

/// Default product user agent. Bold does not impersonate Chromium.
pub const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (compatible; Bold/0.1; +https://github.com/bold-browser/bold)";

/// Transport version used for a completed request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Http11,
    Http2,
    Http3,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http11 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
            Self::Http3 => "HTTP/3",
        }
    }

    fn from_version(version: Version) -> Self {
        match version {
            Version::HTTP_2 => Self::Http2,
            Version::HTTP_3 => Self::Http3,
            _ => Self::Http11,
        }
    }
}

/// How a request should treat HTTP/3.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Http3Policy {
    /// Use HTTP/1.1 or HTTP/2 over TCP.
    #[default]
    Off,
    /// Try HTTP/3 first, then fall back to TCP on any transport failure.
    Prefer,
    /// Require HTTP/3; never fall back.
    Require,
}

/// Client configuration. HTTPS-only is on by default.
#[derive(Clone, Debug)]
pub struct NetConfig {
    pub https_only: bool,
    pub doh: DohProvider,
    pub allow_http3: bool,
    pub user_agent: String,
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub max_body_bytes: usize,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            https_only: true,
            doh: DohProvider::Cloudflare,
            allow_http3: true,
            user_agent: DEFAULT_USER_AGENT.to_string(),
            timeout: Duration::from_secs(20),
            connect_timeout: Duration::from_secs(8),
            max_body_bytes: 8 * 1024 * 1024,
        }
    }
}

/// A request to fetch a complete resource into memory.
#[derive(Clone, Debug)]
pub struct FetchRequest {
    pub url: Url,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub max_bytes: Option<usize>,
    pub http3: Http3Policy,
}

impl FetchRequest {
    pub fn get(url: Url) -> Self {
        Self {
            url,
            method: "GET".to_string(),
            headers: Vec::new(),
            body: None,
            max_bytes: None,
            http3: Http3Policy::Off,
        }
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = Some(max_bytes);
        self
    }

    pub fn http3(mut self, policy: Http3Policy) -> Self {
        self.http3 = policy;
        self
    }
}

/// A fully buffered response.
#[derive(Clone, Debug)]
pub struct FetchResponse {
    pub url: Url,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub protocol: Protocol,
    pub elapsed_ms: u64,
}

impl FetchResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// A streaming response used by the download manager. Chunks are pulled on
/// demand so pause and cancel controls can stop between reads without buffering
/// the file in memory.
pub struct DownloadStream {
    pub url: Url,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub content_length: Option<u64>,
    inner: Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>,
}

impl DownloadStream {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    /// Returns the next chunk, or `None` at end of body.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, NetError> {
        match self.inner.next().await {
            Some(Ok(chunk)) => Ok(Some(chunk)),
            Some(Err(err)) => Err(NetError::Http(err)),
            None => Ok(None),
        }
    }
}

/// Shared, pooled network client. Cloning is cheap and all clones share
/// connection pools, the DoH resolver and its cache.
#[derive(Clone)]
pub struct NetworkClient {
    inner: Arc<Inner>,
}

struct Inner {
    main: Client,
    http3: Option<Client>,
    config: NetConfig,
    doh: Option<SharedDohResolver>,
}

impl NetworkClient {
    /// Builds the client, validating the DoH endpoint and creating the pooled
    /// HTTP/1.1 + HTTP/2 client and, when enabled, the HTTP/3 (QUIC) client.
    pub fn new(config: NetConfig) -> Result<Self, NetError> {
        let bootstrap = Client::builder()
            .user_agent(&config.user_agent)
            .connect_timeout(config.connect_timeout)
            .read_timeout(Duration::from_secs(8))
            .https_only(true)
            .build()?;

        let resolver = match config.doh.endpoint() {
            Some(endpoint) => Some(Arc::new(DohResolver::new(
                endpoint,
                bootstrap,
                &config.user_agent,
            )?)),
            None => None,
        };

        let main = build_client(&config, resolver.clone(), false)?;
        let http3 = if config.allow_http3 {
            Some(build_client(&config, resolver.clone(), true)?)
        } else {
            None
        };

        Ok(Self {
            inner: Arc::new(Inner {
                main,
                http3,
                doh: resolver.map(SharedDohResolver::new),
                config,
            }),
        })
    }

    pub fn config(&self) -> &NetConfig {
        &self.inner.config
    }

    pub fn http3_enabled(&self) -> bool {
        self.inner.http3.is_some()
    }

    pub fn resolver(&self) -> Option<SharedDohResolver> {
        self.inner.doh.clone()
    }

    /// Fetches a resource and buffers the body under the configured limits.
    pub async fn fetch(&self, request: FetchRequest) -> Result<FetchResponse, NetError> {
        self.validate_scheme(&request.url)?;
        let timeout = self.inner.config.timeout;

        if request.http3 == Http3Policy::Require {
            let client = self
                .inner
                .http3
                .as_ref()
                .ok_or(NetError::Http3Unavailable)?;
            return tokio::time::timeout(timeout, self.send_buffered(client, &request, true))
                .await
                .map_err(|_| NetError::Timeout)?;
        }

        if request.http3 == Http3Policy::Prefer {
            if let Some(client) = self.inner.http3.as_ref() {
                if let Ok(response) = tokio::time::timeout(
                    timeout,
                    self.send_buffered(client, &request, true),
                )
                .await
                {
                    if let Ok(response) = response {
                        return Ok(response);
                    }
                }
            }
        }

        tokio::time::timeout(timeout, self.send_buffered(&self.inner.main, &request, false))
            .await
            .map_err(|_| NetError::Timeout)?
    }

    /// Opens a streaming GET response for the download manager.
    pub async fn open_stream(&self, request: FetchRequest) -> Result<DownloadStream, NetError> {
        self.validate_scheme(&request.url)?;
        let method = parse_method(&request.method)?;
        let headers = build_headers(&request)?;
        let response = tokio::time::timeout(
            self.inner.config.timeout,
            self.inner
                .main
                .request(method, request.url.clone())
                .headers(headers)
                .send(),
        )
        .await
        .map_err(|_| NetError::Timeout)??;

        let url = response.url().clone();
        let status = response.status().as_u16();
        let headers = collect_headers(response.headers());
        let content_length = response.content_length();
        Ok(DownloadStream {
            url,
            status,
            headers,
            content_length,
            inner: Box::pin(response.bytes_stream()),
        })
    }

    /// Resolves CNAMEs through DoH when a resolver is configured. Used by the
    /// shield for optional CNAME tracker inspection.
    pub async fn lookup_cnames(&self, host: &str) -> Result<Vec<String>, NetError> {
        match &self.inner.doh {
            Some(resolver) => resolver.cnames(host).await,
            None => Ok(Vec::new()),
        }
    }

    fn validate_scheme(&self, url: &Url) -> Result<(), NetError> {
        match url.scheme() {
            "https" => Ok(()),
            "http" if !self.inner.config.https_only => Ok(()),
            scheme => Err(NetError::InsecureScheme(scheme.to_string())),
        }
    }

    async fn send_buffered(
        &self,
        client: &Client,
        request: &FetchRequest,
        force_http3_label: bool,
    ) -> Result<FetchResponse, NetError> {
        let started = Instant::now();
        let method = parse_method(&request.method)?;
        let headers = build_headers(request)?;
        let mut builder = client.request(method, request.url.clone()).headers(headers);
        if let Some(body) = &request.body {
            builder = builder.body(body.clone());
        }
        let response = builder.send().await?;
        let protocol = if force_http3_label {
            Protocol::Http3
        } else {
            Protocol::from_version(response.version())
        };
        let status = response.status().as_u16();
        let url = response.url().clone();
        let headers = collect_headers(response.headers());
        let limit = request
            .max_bytes
            .unwrap_or(self.inner.config.max_body_bytes);
        if let Some(length) = response.content_length() {
            if length > limit as u64 {
                return Err(NetError::BodyTooLarge { limit });
            }
        }

        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if body.len().saturating_add(chunk.len()) > limit {
                return Err(NetError::BodyTooLarge { limit });
            }
            body.extend_from_slice(&chunk);
        }

        Ok(FetchResponse {
            url,
            status,
            headers,
            body,
            protocol,
            elapsed_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
        })
    }
}

fn build_client(
    config: &NetConfig,
    resolver: Option<Arc<DohResolver>>,
    http3: bool,
) -> Result<Client, NetError> {
    let mut builder = Client::builder()
        .user_agent(&config.user_agent)
        .connect_timeout(config.connect_timeout)
        .read_timeout(Duration::from_secs(30))
        .https_only(config.https_only)
        .referer(false)
        .redirect(reqwest::redirect::Policy::limited(10))
        .pool_max_idle_per_host(6)
        .tcp_nodelay(true)
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Some(Duration::from_secs(30)))
        .http2_keep_alive_while_idle(true);
    if let Some(resolver) = resolver {
        builder = builder.dns_resolver(resolver);
    }
    if http3 {
        builder = builder
            .http3_prior_knowledge()
            .http3_max_idle_timeout(Duration::from_secs(15))
            .tls_early_data(true);
    }
    Ok(builder.build()?)
}

fn parse_method(method: &str) -> Result<Method, NetError> {
    Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
        .map_err(|_| NetError::InvalidUrl(format!("invalid HTTP method {method}")))
}

fn build_headers(request: &FetchRequest) -> Result<HeaderMap, NetError> {
    let mut headers = HeaderMap::new();
    for (name, value) in &request.headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| NetError::InvalidUrl(format!("invalid header name {name}")))?;
        let value = HeaderValue::from_str(value)
            .map_err(|_| NetError::InvalidUrl(format!("invalid value for header {name}")))?;
        headers.append(name, value);
    }
    if !headers.contains_key(USER_AGENT) {
        if let Ok(value) = HeaderValue::from_str(DEFAULT_USER_AGENT) {
            headers.insert(USER_AGENT, value);
        }
    }
    if !headers.contains_key(ACCEPT) {
        headers.insert(
            ACCEPT,
            HeaderValue::from_static(
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ),
        );
    }
    Ok(headers)
}

fn collect_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_ascii_lowercase(),
                value.to_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// Detects a `scheme:` prefix in an address that has no `//` authority. A
/// scheme cannot contain a dot, so `example.com:8080` and `localhost:3000` are
/// still treated as hosts rather than schemes.
fn explicit_scheme(input: &str) -> Option<(&str, &str)> {
    let (prefix, rest) = input.split_once(':')?;
    if prefix.is_empty() || prefix.eq_ignore_ascii_case("localhost") || prefix.contains('.') {
        return None;
    }
    let mut chars = prefix.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        Some((prefix, rest))
    } else {
        None
    }
}

/// Returns `true` for loopback, `localhost`, `.local`, and private LAN hosts
/// that normally serve plain HTTP and must not be force-upgraded to HTTPS.
pub fn is_local_host(raw_host: &str) -> bool {
    let trimmed = raw_host.trim().trim_end_matches('.');
    let unwrapped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let host = unwrapped.to_ascii_lowercase();
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host == "0.0.0.0"
    {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
            }
            std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
        };
    }
    false
}

/// Extracts the bare host portion from a scheme-less input like `localhost:3000/app`
/// or `[::1]:8080`.
fn bare_host_of(input: &str) -> &str {
    let authority = input.split(['/', '?', '#']).next().unwrap_or(input);
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            return &authority[..=end];
        }
    }
    authority.split(':').next().unwrap_or(authority)
}

/// Builds the URL string to parse, normalising scheme-less input to `https://`
/// (or `http://` for local/LAN hosts) and expanding scheme-prefixed input such
/// as `http:example.com`.
fn candidate_for(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.contains("://") {
        return trimmed.to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("//") {
        let scheme = if is_local_host(bare_host_of(rest)) { "http" } else { "https" };
        return format!("{scheme}://{rest}");
    }
    if let Some((scheme, rest)) = explicit_scheme(trimmed) {
        let rest = rest.trim_start_matches('/');
        return format!("{}://{rest}", scheme.to_ascii_lowercase());
    }
    let scheme = if is_local_host(bare_host_of(trimmed)) { "http" } else { "https" };
    format!("{scheme}://{trimmed}")
}

/// Upgrades any public HTTP URL to HTTPS, adds `https://` to a bare public host,
/// preserves `http://` for `localhost` / loopback / private LAN addresses, and
/// rejects every non-web scheme.
pub fn upgrade_url(input: &str) -> Result<Url, NetError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(NetError::InvalidUrl("empty address".to_string()));
    }
    let candidate = candidate_for(trimmed);
    let mut url = Url::parse(&candidate).map_err(|err| NetError::InvalidUrl(err.to_string()))?;
    let local = url.host_str().map(is_local_host).unwrap_or(false);
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        "http" => {
            url.set_scheme("https")
                .map_err(|_| NetError::InvalidUrl("could not upgrade scheme".to_string()))?;
            if url.port() == Some(80) {
                let _ = url.set_port(None);
            }
        }
        other => return Err(NetError::UnsupportedScheme(other.to_string())),
    }
    if url.host_str().is_none() {
        return Err(NetError::MissingHost);
    }
    Ok(url)
}

/// Normalises an address for the current HTTPS-Only setting. With HTTPS-Only
/// enabled it delegates to [`upgrade_url`]; when disabled, explicit `http://`
/// URLs are preserved and bare hosts still default to HTTPS.
pub fn normalize_url(input: &str, https_only: bool) -> Result<Url, NetError> {
    if https_only {
        return upgrade_url(input);
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(NetError::InvalidUrl("empty address".to_string()));
    }
    let url = Url::parse(&candidate_for(trimmed))
        .map_err(|err| NetError::InvalidUrl(err.to_string()))?;
    match url.scheme() {
        "https" | "http" => {}
        other => return Err(NetError::UnsupportedScheme(other.to_string())),
    }
    if url.host_str().is_none() {
        return Err(NetError::MissingHost);
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrades_http_and_removes_default_port() {
        let url = upgrade_url("http://example.com:80/path?q=1#part").unwrap();
        assert_eq!(url.as_str(), "https://example.com/path?q=1#part");
    }

    #[test]
    fn keeps_http_for_localhost_and_lan_hosts() {
        assert_eq!(normalize_url("localhost:3000", true).unwrap().as_str(), "http://localhost:3000/");
        assert_eq!(normalize_url("http://localhost:8080/api", true).unwrap().as_str(), "http://localhost:8080/api");
        assert_eq!(normalize_url("127.0.0.1:5173", true).unwrap().as_str(), "http://127.0.0.1:5173/");
        assert_eq!(normalize_url("192.168.1.1", true).unwrap().as_str(), "http://192.168.1.1/");
        assert_eq!(normalize_url("[::1]:3000", true).unwrap().as_str(), "http://[::1]:3000/");
        assert_eq!(normalize_url("https://localhost:3000", true).unwrap().as_str(), "https://localhost:3000/");
    }

    #[test]
    fn adds_https_to_bare_host() {
        let url = upgrade_url("example.com/docs").unwrap();
        assert_eq!(url.as_str(), "https://example.com/docs");
    }

    #[test]
    fn upgrades_http_with_nonstandard_port() {
        let url = upgrade_url("http://example.com:8080/x").unwrap();
        assert_eq!(url.as_str(), "https://example.com:8080/x");
    }

    #[test]
    fn rejects_non_web_schemes() {
        for input in ["file:///etc/passwd", "ftp://example.com/a", "javascript:alert(1)", "data:text/html,hi"] {
            let err = upgrade_url(input).unwrap_err();
            assert!(matches!(err, NetError::UnsupportedScheme(_)), "{input} -> {err:?}");
        }
    }

    #[test]
    fn rejects_empty_input() {
        assert!(matches!(upgrade_url("   "), Err(NetError::InvalidUrl(_))));
    }

    #[test]
    fn normalize_keeps_http_only_when_https_only_is_off() {
        let strict = normalize_url("http://example.com/a", true).unwrap();
        assert_eq!(strict.scheme(), "https");
        let relaxed = normalize_url("http://example.com/a", false).unwrap();
        assert_eq!(relaxed.scheme(), "http");
        let bare = normalize_url("example.com", false).unwrap();
        assert_eq!(bare.scheme(), "https");
    }

    #[test]
    fn protocol_labels_and_version_mapping() {
        assert_eq!(Protocol::from_version(Version::HTTP_11).as_str(), "HTTP/1.1");
        assert_eq!(Protocol::from_version(Version::HTTP_2).as_str(), "HTTP/2");
        assert_eq!(Protocol::from_version(Version::HTTP_3).as_str(), "HTTP/3");
    }

    #[tokio::test]
    async fn builds_https_client_with_http3_and_doh() {
        let mut config = NetConfig::default();
        config.doh = DohProvider::Cloudflare;
        let client = NetworkClient::new(config).unwrap();
        assert!(client.http3_enabled());
        assert!(client.resolver().is_some());
        let direct = NetworkClient::new(NetConfig {
            doh: DohProvider::Off,
            allow_http3: false,
            ..NetConfig::default()
        })
        .unwrap();
        assert!(!direct.http3_enabled());
        assert!(direct.resolver().is_none());
    }

    #[tokio::test]
    async fn rejects_insecure_endpoint_before_sending() {
        let config = NetConfig {
            doh: DohProvider::Custom("http://dns.example/query".to_string()),
            ..NetConfig::default()
        };
        let err = NetworkClient::new(config).err().unwrap();
        assert!(matches!(err, NetError::InvalidDohEndpoint(_)));
    }

    #[tokio::test]
    async fn refuses_plain_http_when_https_only_is_enabled() {
        let client = NetworkClient::new(NetConfig::default()).unwrap();
        let url = Url::parse("http://example.com/").unwrap();
        let err = client.fetch(FetchRequest::get(url)).await.unwrap_err();
        assert!(matches!(err, NetError::InsecureScheme(_)));
    }

    #[tokio::test]
    #[ignore = "requires network access to example.com"]
    async fn fetches_a_page_over_tls() {
        let client = NetworkClient::new(NetConfig {
            doh: DohProvider::Off,
            ..NetConfig::default()
        })
        .unwrap();
        let url = Url::parse("https://example.com/").unwrap();
        let response = client.fetch(FetchRequest::get(url)).await.unwrap();
        assert_eq!(response.status, 200);
        assert!(response.body.len() > 100);
        assert!(matches!(response.protocol, Protocol::Http11 | Protocol::Http2));
    }
}
