use thiserror::Error;

/// Errors produced while loading, validating or compiling filter lists.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ShieldError {
    #[error("filter list is empty")]
    EmptyList,
    #[error("filter list is too large ({size} bytes, limit is {limit} bytes)")]
    ListTooLarge { size: usize, limit: usize },
    #[error("the text does not look like a filter list")]
    NotAFilterList,
    #[error("interval must be between 15 minutes and 30 days")]
    InvalidUpdateInterval,
}
