//! Networking for Bold.
//!
//! Every connection uses rustls; OpenSSL is never linked. The client speaks
//! HTTP/1.1 and HTTP/2 over TCP, and optionally HTTP/3 over QUIC with an
//! explicit prior-knowledge mode. DNS-over-HTTPS is enforced for every host
//! lookup when a provider is configured. There is no analytics or telemetry
//! code in this crate.

pub mod client;
pub mod doh;
pub mod error;

pub use client::{
    normalize_url, upgrade_url, DownloadStream, FetchRequest, FetchResponse, Http3Policy,
    NetConfig, NetworkClient, Protocol, DEFAULT_USER_AGENT,
};
pub use doh::{build_doh_url, parse_doh_answers, DohAnswerSet, DohProvider, DohResolver, SharedDohResolver};
pub use error::NetError;
