use thiserror::Error;

/// Errors produced while resolving names, validating URLs or fetching resources.
#[derive(Debug, Error)]
pub enum NetError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("URL has no host")]
    MissingHost,
    #[error("unsupported URL scheme: {0}")]
    UnsupportedScheme(String),
    #[error("HTTPS is required, but the URL uses {0}")]
    InsecureScheme(String),
    #[error("DNS-over-HTTPS endpoint is invalid: {0}")]
    InvalidDohEndpoint(String),
    #[error("DNS-over-HTTPS lookup failed: {0}")]
    Doh(String),
    #[error("HTTP/3 was requested but this client was built without it")]
    Http3Unavailable,
    #[error("response exceeds the {limit} byte limit")]
    BodyTooLarge { limit: usize },
    #[error("request timed out")]
    Timeout,
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
}
