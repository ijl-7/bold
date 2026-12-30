use thiserror::Error;

/// Errors returned by the storage layer.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("could not create data directory {path}: {source}")]
    CreateDirectory {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("database schema version {found} is newer than this build understands ({supported})")]
    UnsupportedSchema { found: i64, supported: i64 },
    #[error("stored value for {what} is invalid: {value}")]
    InvalidValue { what: &'static str, value: String },
    #[error("bookmark URL must start with http:// or https://")]
    InvalidBookmarkUrl,
    #[error("a persistent database needs a file path")]
    MissingPath,
    #[error("database lock is poisoned")]
    Poisoned,
}
