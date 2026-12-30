//! Bold's local storage.
//!
//! A profile is a single SQLite database in the user's data directory. It
//! holds bookmarks, history, per-site permissions, downloads, the crash-safe
//! session, settings and filter-list updates.
//!
//! Private windows use [`Store::open_private`], which runs the same schema in
//! an in-memory database. There is no file path, no temporary file and no
//! write-ahead log on disk, so private activity cannot leave a trace even if
//! the process is killed.

pub mod bookmarks_html;
pub mod error;
pub mod models;
pub mod store;

pub use bookmarks_html::{bookmarks_to_html, parse_bookmarks_html, ImportedBookmark};
pub use error::StorageError;
pub use models::{
    Bookmark, ClearRequest, ClearedCounts, DownloadRecord, DownloadStatus, FilterListRecord,
    HistoryEntry, PermissionKind, PermissionRule, PermissionState, SessionTab, SessionWindow,
    StorageSummary, DEFAULT_FOLDER, OTHER_FOLDER,
};
pub use store::{
    default_database_path, unix_now, Store, StoreMode, DATABASE_FILE, SCHEMA_VERSION,
};
