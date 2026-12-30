use thiserror::Error;

/// Errors produced by the engine.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EngineError {
    #[error("document exceeds the limit of {limit} nodes")]
    NodeLimit { limit: usize },
}
