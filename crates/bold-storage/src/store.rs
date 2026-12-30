//! SQLite-backed profile storage.
//!
//! A persistent store keeps one database file in the Bold data directory and
//! runs in WAL mode so a crash never leaves a half-written transaction: either
//! a commit is visible after reopening or it is not. A private store uses the
//! same schema in an in-memory database with no path and no file handles, so
//! it cannot write to disk even by accident.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use directories::ProjectDirs;
use rusqlite::{params, Connection, OptionalExtension, Row};
use url::Url;

use crate::bookmarks_html::ImportedBookmark;
use crate::error::StorageError;
use crate::models::{
    Bookmark, ClearRequest, ClearedCounts, DownloadRecord, DownloadStatus, FilterListRecord,
    HistoryEntry, PermissionKind, PermissionRule, PermissionState, SessionTab, SessionWindow,
    StorageSummary, DEFAULT_FOLDER,
};

/// Current schema version stored in `PRAGMA user_version`.
pub const SCHEMA_VERSION: i64 = 1;

/// File name of the profile database.
pub const DATABASE_FILE: &str = "bold.db";

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS bookmarks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    url TEXT NOT NULL,
    folder TEXT NOT NULL,
    position INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bookmarks_folder ON bookmarks(folder, position);

CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    host TEXT NOT NULL,
    visited_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_history_visited ON history(visited_at DESC);
CREATE INDEX IF NOT EXISTS idx_history_url ON history(url);

CREATE TABLE IF NOT EXISTS permissions (
    host TEXT NOT NULL,
    permission TEXT NOT NULL,
    state TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (host, permission)
);

CREATE TABLE IF NOT EXISTS downloads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    file_name TEXT NOT NULL,
    path TEXT NOT NULL,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    received_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    sha256 TEXT,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    error TEXT
);

CREATE TABLE IF NOT EXISTS session_windows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    active_tab INTEGER NOT NULL DEFAULT 0,
    position INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS session_tabs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    window_id INTEGER NOT NULL REFERENCES session_windows(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0,
    muted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_session_tabs_window ON session_tabs(window_id, position);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS filter_lists (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    url TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    builtin INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER,
    text TEXT NOT NULL
);
"#;

/// Whether a store is backed by a file or lives only in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreMode {
    Persistent,
    Private,
}

/// Seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Default database location for a normal profile.
///
/// On Windows this is `%APPDATA%\Bold\Bold\data\bold.db`, on macOS
/// `~/Library/Application Support/io.Bold.Bold/bold.db`, and on Linux
/// `~/.local/share/bold/bold.db` (as chosen by the `directories` crate).
pub fn default_database_path() -> PathBuf {
    match ProjectDirs::from("io", "Bold", "Bold") {
        Some(dirs) => dirs.data_dir().join(DATABASE_FILE),
        None => PathBuf::from(".bold-data").join(DATABASE_FILE),
    }
}

fn to_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn from_i64(value: i64) -> u64 {
    value.max(0) as u64
}

fn normalise_folder(folder: &str) -> String {
    let segments: Vec<String> = folder
        .split('/')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .map(str::to_string)
        .collect();
    if segments.is_empty() {
        DEFAULT_FOLDER.to_string()
    } else {
        segments.join("/")
    }
}

fn normalise_title(title: &str, url: &str) -> String {
    let title = title.trim();
    if title.is_empty() {
        url.to_string()
    } else {
        title.to_string()
    }
}

fn validate_web_url(url: &str) -> Result<String, StorageError> {
    let trimmed = url.trim();
    let parsed = Url::parse(trimmed).map_err(|_| StorageError::InvalidBookmarkUrl)?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(StorageError::InvalidBookmarkUrl);
    }
    Ok(trimmed.to_string())
}

fn host_of(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default()
}

fn normalise_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn escape_like(query: &str) -> String {
    let mut escaped = String::with_capacity(query.len() + 2);
    escaped.push('%');
    for ch in query.chars() {
        match ch {
            '\\' | '%' | '_' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            other => escaped.push(other),
        }
    }
    escaped.push('%');
    escaped
}

fn configure(conn: &Connection, in_memory: bool) -> Result<(), StorageError> {
    if in_memory {
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY;")?;
    } else {
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY;",
        )?;
    }
    Ok(())
}

fn migrate(conn: &Connection) -> Result<(), StorageError> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > SCHEMA_VERSION {
        return Err(StorageError::UnsupportedSchema {
            found: version,
            supported: SCHEMA_VERSION,
        });
    }
    if version < SCHEMA_VERSION {
        conn.execute_batch(&format!(
            "BEGIN;\n{SCHEMA}\nPRAGMA user_version = {SCHEMA_VERSION};\nCOMMIT;"
        ))?;
    }
    Ok(())
}

fn recover_downloads(conn: &Connection) -> Result<(), StorageError> {
    // A download that was in progress when the previous process exited can be
    // resumed from disk, so it comes back as paused rather than failed.
    conn.execute(
        "UPDATE downloads SET status = ?1 WHERE status = ?2",
        params![DownloadStatus::Paused.as_str(), DownloadStatus::InProgress.as_str()],
    )?;
    Ok(())
}

/// The profile database.
pub struct Store {
    conn: Mutex<Connection>,
    mode: StoreMode,
    path: Option<PathBuf>,
}

impl Store {
    /// Opens the database in the default per-user data directory.
    pub fn open_default() -> Result<Self, StorageError> {
        Self::open_at(&default_database_path())
    }

    /// Opens (or creates) a database file. Missing parent directories are
    /// created. The caller is responsible for passing a sensible path; Bold
    /// uses [`default_database_path`].
    pub fn open_at(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| StorageError::CreateDirectory {
                    path: parent.display().to_string(),
                    source,
                })?;
            }
        }
        let conn = Connection::open(path)?;
        configure(&conn, false)?;
        migrate(&conn)?;
        recover_downloads(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            mode: StoreMode::Persistent,
            path: Some(path.to_path_buf()),
        })
    }

    /// Opens a private store that lives entirely in memory. No file is opened,
    /// created or written, and everything disappears when the store is dropped.
    pub fn open_private() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        configure(&conn, true)?;
        migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            mode: StoreMode::Private,
            path: None,
        })
    }

    pub fn mode(&self) -> StoreMode {
        self.mode
    }

    /// File backing the store, or `None` for private stores.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn is_private(&self) -> bool {
        self.mode == StoreMode::Private
    }

    fn conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StorageError> {
        self.conn.lock().map_err(|_| StorageError::Poisoned)
    }

    /// Flushes the write-ahead log into the database file. Private stores have
    /// nothing to flush. Called on shutdown for a clean hand-off.
    pub fn checkpoint(&self) -> Result<(), StorageError> {
        if self.mode == StoreMode::Persistent {
            let conn = self.conn()?;
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        }
        Ok(())
    }

    // ---------------------------------------------------------------- bookmarks

    /// Adds a bookmark to `folder`, using the current time as creation date.
    pub fn add_bookmark(&self, title: &str, url: &str, folder: &str) -> Result<Bookmark, StorageError> {
        self.add_bookmark_at(title, url, folder, unix_now())
    }

    /// Adds a bookmark with an explicit creation time.
    pub fn add_bookmark_at(
        &self,
        title: &str,
        url: &str,
        folder: &str,
        created_at: u64,
    ) -> Result<Bookmark, StorageError> {
        let url = validate_web_url(url)?;
        let title = normalise_title(title, &url);
        let folder = normalise_folder(folder);
        let conn = self.conn()?;
        let position: i64 = conn.query_row(
            "SELECT COALESCE(MAX(position), -1) + 1 FROM bookmarks WHERE folder = ?1",
            params![folder],
            |row| row.get(0),
        )?;
        conn.execute(
            "INSERT INTO bookmarks (title, url, folder, position, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![title, url, folder, position, to_i64(created_at)],
        )?;
        Ok(Bookmark {
            id: conn.last_insert_rowid(),
            title,
            url,
            folder,
            position,
            created_at,
        })
    }

    /// Changes a bookmark's title, URL and folder. Moving to another folder
    /// appends the bookmark to the end of that folder.
    pub fn update_bookmark(&self, id: i64, title: &str, url: &str, folder: &str) -> Result<bool, StorageError> {
        let url = validate_web_url(url)?;
        let title = normalise_title(title, &url);
        let folder = normalise_folder(folder);
        let conn = self.conn()?;
        let existing: Option<String> = conn
            .query_row("SELECT folder FROM bookmarks WHERE id = ?1", params![id], |row| row.get(0))
            .optional()?;
        let Some(existing_folder) = existing else {
            return Ok(false);
        };
        let position: i64 = if existing_folder == folder {
            conn.query_row("SELECT position FROM bookmarks WHERE id = ?1", params![id], |row| row.get(0))?
        } else {
            conn.query_row(
                "SELECT COALESCE(MAX(position), -1) + 1 FROM bookmarks WHERE folder = ?1",
                params![folder],
                |row| row.get(0),
            )?
        };
        conn.execute(
            "UPDATE bookmarks SET title = ?1, url = ?2, folder = ?3, position = ?4 WHERE id = ?5",
            params![title, url, folder, position, id],
        )?;
        Ok(true)
    }

    pub fn remove_bookmark(&self, id: i64) -> Result<bool, StorageError> {
        let conn = self.conn()?;
        Ok(conn.execute("DELETE FROM bookmarks WHERE id = ?1", params![id])? > 0)
    }

    /// Every bookmark, grouped by folder in display order (the bookmarks bar
    /// first, then other folders alphabetically) and by position within each
    /// folder.
    pub fn bookmarks(&self) -> Result<Vec<Bookmark>, StorageError> {
        let conn = self.conn()?;
        let mut statement = conn.prepare(
            "SELECT id, title, url, folder, position, created_at FROM bookmarks
             ORDER BY CASE WHEN folder = ?1 THEN 0 WHEN folder LIKE ?1 || '/%' THEN 1 ELSE 2 END,
                      folder COLLATE NOCASE, position, id",
        )?;
        let rows = statement.query_map(params![DEFAULT_FOLDER], map_bookmark)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Distinct folder paths in display order.
    pub fn bookmark_folders(&self) -> Result<Vec<String>, StorageError> {
        let conn = self.conn()?;
        let mut statement = conn.prepare(
            "SELECT DISTINCT folder FROM bookmarks
             ORDER BY CASE WHEN folder = ?1 THEN 0 WHEN folder LIKE ?1 || '/%' THEN 1 ELSE 2 END,
                      folder COLLATE NOCASE",
        )?;
        let rows = statement.query_map(params![DEFAULT_FOLDER], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Imports parsed bookmarks, skipping links that already exist in the same
    /// folder and links that are not `http`/`https`. Returns how many were
    /// added. The whole import is one transaction.
    pub fn import_bookmarks(&self, imported: &[ImportedBookmark]) -> Result<usize, StorageError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        let now = unix_now();
        let mut added = 0usize;
        for item in imported {
            let Ok(url) = validate_web_url(&item.url) else {
                continue;
            };
            let folder = normalise_folder(&item.folder);
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM bookmarks WHERE folder = ?1 AND url = ?2)",
                params![folder, url],
                |row| row.get(0),
            )?;
            if exists {
                continue;
            }
            let title = normalise_title(&item.title, &url);
            let position: i64 = tx.query_row(
                "SELECT COALESCE(MAX(position), -1) + 1 FROM bookmarks WHERE folder = ?1",
                params![folder],
                |row| row.get(0),
            )?;
            let created_at = item.created_at.unwrap_or(now);
            tx.execute(
                "INSERT INTO bookmarks (title, url, folder, position, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![title, url, folder, position, to_i64(created_at)],
            )?;
            added += 1;
        }
        tx.commit()?;
        Ok(added)
    }

    // ------------------------------------------------------------------ history

    /// Records a page visit. Returns the visit id.
    pub fn record_visit(&self, url: &str, title: &str, visited_at: u64) -> Result<i64, StorageError> {
        let host = host_of(url);
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO history (url, title, host, visited_at) VALUES (?1, ?2, ?3, ?4)",
            params![url.trim(), title.trim(), host, to_i64(visited_at)],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Searches history by URL or title, newest first, one row per URL. An
    /// empty query returns the most recent entries.
    pub fn search_history(&self, query: &str, limit: usize) -> Result<Vec<HistoryEntry>, StorageError> {
        let conn = self.conn()?;
        let trimmed = query.trim();
        let pattern = escape_like(trimmed);
        let mut statement = conn.prepare(
            "SELECT h.url,
                    (SELECT h2.title FROM history h2 WHERE h2.url = h.url ORDER BY h2.visited_at DESC, h2.id DESC LIMIT 1),
                    (SELECT h2.host FROM history h2 WHERE h2.url = h.url ORDER BY h2.visited_at DESC, h2.id DESC LIMIT 1),
                    MAX(h.visited_at),
                    COUNT(*)
             FROM history h
             WHERE ?1 = '' OR h.url LIKE ?2 ESCAPE '\\' OR h.title LIKE ?2 ESCAPE '\\'
             GROUP BY h.url
             ORDER BY MAX(h.visited_at) DESC
             LIMIT ?3",
        )?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = statement.query_map(params![trimmed, pattern, limit], |row| {
            Ok(HistoryEntry {
                url: row.get(0)?,
                title: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                host: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                last_visited_at: from_i64(row.get::<_, i64>(3)?),
                visits: from_i64(row.get::<_, i64>(4)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// The most recent history entries.
    pub fn recent_history(&self, limit: usize) -> Result<Vec<HistoryEntry>, StorageError> {
        self.search_history("", limit)
    }

    /// Removes every visit to one URL.
    pub fn delete_history_url(&self, url: &str) -> Result<usize, StorageError> {
        let conn = self.conn()?;
        Ok(conn.execute("DELETE FROM history WHERE url = ?1", params![url.trim()])?)
    }

    /// Removes history. With `before`, only visits older than that timestamp
    /// are removed; without it the whole history is cleared.
    pub fn clear_history(&self, before: Option<u64>) -> Result<usize, StorageError> {
        let conn = self.conn()?;
        let removed = match before {
            Some(cutoff) => conn.execute("DELETE FROM history WHERE visited_at < ?1", params![to_i64(cutoff)])?,
            None => conn.execute("DELETE FROM history", [])?,
        };
        Ok(removed)
    }

    /// Number of stored visits.
    pub fn history_count(&self) -> Result<u64, StorageError> {
        let conn = self.conn()?;
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM history", [], |row| row.get(0))?;
        Ok(from_i64(count))
    }

    // -------------------------------------------------------------- permissions

    /// Stores a permission decision for a host. Setting [`PermissionState::Ask`]
    /// removes the stored rule so the site prompts again.
    pub fn set_permission(
        &self,
        host: &str,
        permission: PermissionKind,
        state: PermissionState,
        now: u64,
    ) -> Result<(), StorageError> {
        let host = normalise_host(host);
        if host.is_empty() {
            return Ok(());
        }
        let conn = self.conn()?;
        if state == PermissionState::Ask {
            conn.execute(
                "DELETE FROM permissions WHERE host = ?1 AND permission = ?2",
                params![host, permission.as_str()],
            )?;
            return Ok(());
        }
        conn.execute(
            "INSERT INTO permissions (host, permission, state, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(host, permission) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at",
            params![host, permission.as_str(), state.as_str(), to_i64(now)],
        )?;
        Ok(())
    }

    /// The stored decision for a host and permission; `Ask` when none is saved.
    pub fn permission(&self, host: &str, permission: PermissionKind) -> Result<PermissionState, StorageError> {
        let host = normalise_host(host);
        let conn = self.conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT state FROM permissions WHERE host = ?1 AND permission = ?2",
                params![host, permission.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(raw) => PermissionState::parse(&raw).ok_or(StorageError::InvalidValue {
                what: "permission state",
                value: raw,
            }),
            None => Ok(PermissionState::Ask),
        }
    }

    /// Every stored permission rule, ordered by host then permission.
    pub fn permissions(&self) -> Result<Vec<PermissionRule>, StorageError> {
        let conn = self.conn()?;
        let mut statement = conn.prepare(
            "SELECT host, permission, state, updated_at FROM permissions ORDER BY host, permission",
        )?;
        let rows = statement.query_map([], |row| {
            let permission: String = row.get(1)?;
            let state: String = row.get(2)?;
            Ok((
                row.get::<_, String>(0)?,
                permission,
                state,
                from_i64(row.get::<_, i64>(3)?),
            ))
        })?;
        let mut rules = Vec::new();
        for row in rows {
            let (host, permission, state, updated_at) = row?;
            let permission = PermissionKind::parse(&permission).ok_or(StorageError::InvalidValue {
                what: "permission kind",
                value: permission,
            })?;
            let state = PermissionState::parse(&state).ok_or(StorageError::InvalidValue {
                what: "permission state",
                value: state,
            })?;
            rules.push(PermissionRule {
                host,
                permission,
                state,
                updated_at,
            });
        }
        Ok(rules)
    }

    /// Removes one permission rule. Returns true when a rule was removed.
    pub fn clear_permission(&self, host: &str, permission: PermissionKind) -> Result<bool, StorageError> {
        let host = normalise_host(host);
        let conn = self.conn()?;
        Ok(conn.execute(
            "DELETE FROM permissions WHERE host = ?1 AND permission = ?2",
            params![host, permission.as_str()],
        )? > 0)
    }

    /// Removes every rule for a host. Returns how many were removed.
    pub fn clear_permissions_for(&self, host: &str) -> Result<usize, StorageError> {
        let host = normalise_host(host);
        let conn = self.conn()?;
        Ok(conn.execute("DELETE FROM permissions WHERE host = ?1", params![host])?)
    }

    // ---------------------------------------------------------------- downloads

    /// Creates a download record in the `in_progress` state.
    pub fn insert_download(
        &self,
        url: &str,
        file_name: &str,
        path: &str,
        total_bytes: u64,
        started_at: u64,
    ) -> Result<DownloadRecord, StorageError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO downloads (url, file_name, path, total_bytes, received_bytes, status, started_at)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)",
            params![
                url,
                file_name,
                path,
                to_i64(total_bytes),
                DownloadStatus::InProgress.as_str(),
                to_i64(started_at)
            ],
        )?;
        Ok(DownloadRecord {
            id: conn.last_insert_rowid(),
            url: url.to_string(),
            file_name: file_name.to_string(),
            path: path.to_string(),
            total_bytes,
            received_bytes: 0,
            status: DownloadStatus::InProgress,
            sha256: None,
            started_at,
            finished_at: None,
            error: None,
        })
    }

    /// Updates the number of bytes written so far, and optionally the total
    /// size when the server reported it late.
    pub fn update_download_progress(
        &self,
        id: i64,
        received_bytes: u64,
        total_bytes: Option<u64>,
    ) -> Result<bool, StorageError> {
        let conn = self.conn()?;
        let changed = match total_bytes {
            Some(total) => conn.execute(
                "UPDATE downloads SET received_bytes = ?1, total_bytes = ?2 WHERE id = ?3",
                params![to_i64(received_bytes), to_i64(total), id],
            )?,
            None => conn.execute(
                "UPDATE downloads SET received_bytes = ?1 WHERE id = ?2",
                params![to_i64(received_bytes), id],
            )?,
        };
        Ok(changed > 0)
    }

    /// Sets a non-terminal or terminal status. When `finished_at` is relevant
    /// (completed, failed, cancelled) pass the time in `at`.
    pub fn set_download_status(
        &self,
        id: i64,
        status: DownloadStatus,
        error: Option<&str>,
        at: Option<u64>,
    ) -> Result<bool, StorageError> {
        let conn = self.conn()?;
        let finished = at.map(to_i64);
        let changed = match finished {
            Some(finished) => conn.execute(
                "UPDATE downloads SET status = ?1, error = ?2, finished_at = ?3 WHERE id = ?4",
                params![status.as_str(), error, finished, id],
            )?,
            None => conn.execute(
                "UPDATE downloads SET status = ?1, error = ?2 WHERE id = ?3",
                params![status.as_str(), error, id],
            )?,
        };
        Ok(changed > 0)
    }

    /// Marks a download completed with its final size, checksum and finish
    /// time.
    pub fn finish_download(
        &self,
        id: i64,
        received_bytes: u64,
        sha256: &str,
        finished_at: u64,
    ) -> Result<bool, StorageError> {
        let conn = self.conn()?;
        let changed = conn.execute(
            "UPDATE downloads SET status = ?1, received_bytes = ?2, total_bytes = CASE WHEN total_bytes > 0 THEN total_bytes ELSE ?2 END,
                    sha256 = ?3, finished_at = ?4, error = NULL WHERE id = ?5",
            params![
                DownloadStatus::Completed.as_str(),
                to_i64(received_bytes),
                sha256,
                to_i64(finished_at),
                id
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn download(&self, id: i64) -> Result<Option<DownloadRecord>, StorageError> {
        let conn = self.conn()?;
        let record = conn
            .query_row(
                "SELECT id, url, file_name, path, total_bytes, received_bytes, status, sha256, started_at, finished_at, error
                 FROM downloads WHERE id = ?1",
                params![id],
                map_download,
            )
            .optional()?;
        match record {
            Some(Ok(record)) => Ok(Some(record)),
            Some(Err(err)) => Err(err),
            None => Ok(None),
        }
    }

    /// Downloads newest first, up to `limit` rows.
    pub fn downloads(&self, limit: usize) -> Result<Vec<DownloadRecord>, StorageError> {
        let conn = self.conn()?;
        let mut statement = conn.prepare(
            "SELECT id, url, file_name, path, total_bytes, received_bytes, status, sha256, started_at, finished_at, error
             FROM downloads ORDER BY started_at DESC, id DESC LIMIT ?1",
        )?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = statement.query_map(params![limit], map_download)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    pub fn remove_download(&self, id: i64) -> Result<bool, StorageError> {
        let conn = self.conn()?;
        Ok(conn.execute("DELETE FROM downloads WHERE id = ?1", params![id])? > 0)
    }

    pub fn clear_downloads(&self) -> Result<usize, StorageError> {
        let conn = self.conn()?;
        Ok(conn.execute("DELETE FROM downloads", [])?)
    }

    // ------------------------------------------------------------------ session

    /// Replaces the stored session with `windows` in a single transaction, so
    /// a crash mid-save leaves either the previous session or the new one.
    pub fn save_session(&self, windows: &[SessionWindow]) -> Result<(), StorageError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM session_tabs", [])?;
        tx.execute("DELETE FROM session_windows", [])?;
        for (window_index, window) in windows.iter().enumerate() {
            tx.execute(
                "INSERT INTO session_windows (active_tab, position) VALUES (?1, ?2)",
                params![window.active_tab, window_index as i64],
            )?;
            let window_id = tx.last_insert_rowid();
            for (tab_index, tab) in window.tabs.iter().enumerate() {
                tx.execute(
                    "INSERT INTO session_tabs (window_id, position, url, title, pinned, muted) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        window_id,
                        tab_index as i64,
                        tab.url,
                        tab.title,
                        i64::from(tab.pinned),
                        i64::from(tab.muted)
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Loads the saved session ordered by window and tab position.
    pub fn load_session(&self) -> Result<Vec<SessionWindow>, StorageError> {
        let conn = self.conn()?;
        let window_rows: Vec<(i64, i64, i64)> = {
            let mut statement =
                conn.prepare("SELECT id, position, active_tab FROM session_windows ORDER BY position, id")?;
            let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let mut windows = Vec::with_capacity(window_rows.len());
        let mut tab_statement = conn.prepare(
            "SELECT id, window_id, position, url, title, pinned, muted FROM session_tabs WHERE window_id = ?1 ORDER BY position, id",
        )?;
        for (id, position, active_tab) in window_rows {
            let tabs = tab_statement
                .query_map(params![id], |row| {
                    Ok(SessionTab {
                        id: row.get(0)?,
                        window_id: row.get(1)?,
                        position: row.get(2)?,
                        url: row.get(3)?,
                        title: row.get(4)?,
                        pinned: row.get::<_, i64>(5)? != 0,
                        muted: row.get::<_, i64>(6)? != 0,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            windows.push(SessionWindow {
                id,
                position,
                active_tab,
                tabs,
            });
        }
        Ok(windows)
    }

    /// Removes all saved windows and tabs. Returns the number of windows
    /// removed.
    pub fn clear_session(&self) -> Result<usize, StorageError> {
        let conn = self.conn()?;
        let windows: i64 = conn.query_row("SELECT COUNT(*) FROM session_windows", [], |row| row.get(0))?;
        conn.execute("DELETE FROM session_tabs", [])?;
        conn.execute("DELETE FROM session_windows", [])?;
        Ok(from_i64(windows) as usize)
    }

    // ----------------------------------------------------------------- settings

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StorageError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        let conn = self.conn()?;
        Ok(conn
            .query_row("SELECT value FROM settings WHERE key = ?1", params![key], |row| row.get(0))
            .optional()?)
    }

    pub fn remove_setting(&self, key: &str) -> Result<bool, StorageError> {
        let conn = self.conn()?;
        Ok(conn.execute("DELETE FROM settings WHERE key = ?1", params![key])? > 0)
    }

    pub fn settings(&self) -> Result<BTreeMap<String, String>, StorageError> {
        let conn = self.conn()?;
        let mut statement = conn.prepare("SELECT key, value FROM settings ORDER BY key")?;
        let rows = statement.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (key, value) = row?;
            out.insert(key, value);
        }
        Ok(out)
    }

    // ------------------------------------------------------------- filter lists

    /// Inserts or replaces a filter list.
    pub fn save_filter_list(&self, record: &FilterListRecord) -> Result<(), StorageError> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO filter_lists (id, title, url, enabled, builtin, updated_at, text)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                title = excluded.title, url = excluded.url, enabled = excluded.enabled,
                builtin = excluded.builtin, updated_at = excluded.updated_at, text = excluded.text",
            params![
                record.id,
                record.title,
                record.url,
                i64::from(record.enabled),
                i64::from(record.builtin),
                record.updated_at.map(to_i64),
                record.text
            ],
        )?;
        Ok(())
    }

    /// All stored lists: built-in lists first, then custom lists by id.
    pub fn filter_lists(&self) -> Result<Vec<FilterListRecord>, StorageError> {
        let conn = self.conn()?;
        let mut statement = conn.prepare(
            "SELECT id, title, url, enabled, builtin, updated_at, text FROM filter_lists ORDER BY builtin DESC, id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(FilterListRecord {
                id: row.get(0)?,
                title: row.get(1)?,
                url: row.get(2)?,
                enabled: row.get::<_, i64>(3)? != 0,
                builtin: row.get::<_, i64>(4)? != 0,
                updated_at: row.get::<_, Option<i64>>(5)?.map(from_i64),
                text: row.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn delete_filter_list(&self, id: &str) -> Result<bool, StorageError> {
        let conn = self.conn()?;
        Ok(conn.execute("DELETE FROM filter_lists WHERE id = ?1", params![id])? > 0)
    }

    pub fn set_filter_list_enabled(&self, id: &str, enabled: bool) -> Result<bool, StorageError> {
        let conn = self.conn()?;
        Ok(conn.execute(
            "UPDATE filter_lists SET enabled = ?1 WHERE id = ?2",
            params![i64::from(enabled), id],
        )? > 0)
    }

    // ------------------------------------------------------------ clearing data

    /// Deletes stored data according to `request`. With `since` set, only rows
    /// older than that timestamp are removed.
    pub fn clear_browsing_data(&self, request: &ClearRequest) -> Result<ClearedCounts, StorageError> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        let since = request.since.map(to_i64);
        let mut counts = ClearedCounts::default();
        if request.history {
            counts.history = match since {
                Some(cutoff) => tx.execute("DELETE FROM history WHERE visited_at < ?1", params![cutoff])?,
                None => tx.execute("DELETE FROM history", [])?,
            };
        }
        if request.downloads {
            counts.downloads = match since {
                Some(cutoff) => tx.execute("DELETE FROM downloads WHERE started_at < ?1", params![cutoff])?,
                None => tx.execute("DELETE FROM downloads", [])?,
            };
        }
        if request.permissions {
            counts.permissions = match since {
                Some(cutoff) => tx.execute("DELETE FROM permissions WHERE updated_at < ?1", params![cutoff])?,
                None => tx.execute("DELETE FROM permissions", [])?,
            };
        }
        if request.session {
            let windows: i64 = tx.query_row("SELECT COUNT(*) FROM session_windows", [], |row| row.get(0))?;
            if since.is_none() {
                counts.session_windows = from_i64(windows) as usize;
                tx.execute("DELETE FROM session_tabs", [])?;
                tx.execute("DELETE FROM session_windows", [])?;
            }
        }
        tx.commit()?;
        Ok(counts)
    }

    /// Row counts for the settings page.
    pub fn summary(&self) -> Result<StorageSummary, StorageError> {
        let conn = self.conn()?;
        let count = |table: &str| -> Result<u64, StorageError> {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            let value: i64 = conn.query_row(&sql, [], |row| row.get(0))?;
            Ok(from_i64(value))
        };
        Ok(StorageSummary {
            bookmarks: count("bookmarks")?,
            history_visits: count("history")?,
            permissions: count("permissions")?,
            downloads: count("downloads")?,
            session_tabs: count("session_tabs")?,
            filter_lists: count("filter_lists")?,
        })
    }
}

fn map_bookmark(row: &Row<'_>) -> rusqlite::Result<Bookmark> {
    Ok(Bookmark {
        id: row.get(0)?,
        title: row.get(1)?,
        url: row.get(2)?,
        folder: row.get(3)?,
        position: row.get(4)?,
        created_at: from_i64(row.get(5)?),
    })
}

fn map_download(row: &Row<'_>) -> rusqlite::Result<Result<DownloadRecord, StorageError>> {
    let status: String = row.get(6)?;
    let Some(status) = DownloadStatus::parse(&status) else {
        return Ok(Err(StorageError::InvalidValue {
            what: "download status",
            value: status,
        }));
    };
    Ok(Ok(DownloadRecord {
        id: row.get(0)?,
        url: row.get(1)?,
        file_name: row.get(2)?,
        path: row.get(3)?,
        total_bytes: from_i64(row.get(4)?),
        received_bytes: from_i64(row.get(5)?),
        status,
        sha256: row.get(7)?,
        started_at: from_i64(row.get(8)?),
        finished_at: row.get::<_, Option<i64>>(9)?.map(from_i64),
        error: row.get(10)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "bold-storage-test-{label}-{}-{unique}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn persistent(dir: &TempDir) -> Store {
        Store::open_at(&dir.path.join("profile").join("bold.db")).unwrap()
    }

    fn imported(title: &str, url: &str, folder: &str, created_at: Option<u64>) -> ImportedBookmark {
        ImportedBookmark {
            title: title.to_string(),
            url: url.to_string(),
            folder: folder.to_string(),
            created_at,
        }
    }

    #[test]
    fn bookmarks_crud_and_ordering() {
        let dir = TempDir::new("bookmarks");
        let store = persistent(&dir);
        assert_eq!(store.mode(), StoreMode::Persistent);
        assert!(store.path().is_some());

        let first = store.add_bookmark_at("Example", "https://example.com/", "", 100).unwrap();
        assert_eq!(first.folder, DEFAULT_FOLDER);
        assert_eq!(first.position, 0);
        let second = store.add_bookmark_at("Rust", "https://www.rust-lang.org/", DEFAULT_FOLDER, 101).unwrap();
        assert_eq!(second.position, 1);
        let work = store.add_bookmark_at("Work stuff", "https://work.example/", "Work", 102).unwrap();
        assert_eq!(work.folder, "Work");
        let alpha = store.add_bookmark_at("Alpha", "https://alpha.example/", "Alpha", 103).unwrap();
        assert_eq!(alpha.position, 0);

        let all = store.bookmarks().unwrap();
        let urls: Vec<&str> = all.iter().map(|bookmark| bookmark.url.as_str()).collect();
        assert_eq!(
            urls,
            vec![
                "https://example.com/",
                "https://www.rust-lang.org/",
                "https://alpha.example/",
                "https://work.example/",
            ]
        );
        assert_eq!(store.bookmark_folders().unwrap(), vec![DEFAULT_FOLDER, "Alpha", "Work"]);

        // Moving between folders appends to the target folder.
        assert!(store.update_bookmark(first.id, "Example renamed", "https://example.org/", "Work").unwrap());
        let work_items: Vec<Bookmark> = store.bookmarks().unwrap().into_iter().filter(|b| b.folder == "Work").collect();
        assert_eq!(work_items.len(), 2);
        assert_eq!(work_items[1].title, "Example renamed");
        assert_eq!(work_items[1].url, "https://example.org/");
        // Same-folder edit keeps the position.
        assert!(store.update_bookmark(second.id, "Rust language", "https://www.rust-lang.org/", DEFAULT_FOLDER).unwrap());
        let rust = store.bookmarks().unwrap().into_iter().find(|b| b.id == second.id).unwrap();
        assert_eq!(rust.position, 1);
        assert_eq!(rust.title, "Rust language");

        // Invalid URLs are rejected, unknown ids report false.
        assert!(matches!(store.add_bookmark("Bad", "javascript:alert(1)", ""), Err(StorageError::InvalidBookmarkUrl)));
        assert!(matches!(store.add_bookmark("Bad", "not a url", ""), Err(StorageError::InvalidBookmarkUrl)));
        assert!(!store.update_bookmark(9999, "X", "https://x.example/", "").unwrap());

        assert!(store.remove_bookmark(second.id).unwrap());
        assert!(!store.remove_bookmark(second.id).unwrap());
        assert_eq!(store.bookmarks().unwrap().len(), 3);
        assert_eq!(store.summary().unwrap().bookmarks, 3);
    }

    #[test]
    fn bookmark_titles_fall_back_to_the_url() {
        let store = Store::open_private().unwrap();
        let bookmark = store.add_bookmark_at("   ", "https://example.com/", "", 5).unwrap();
        assert_eq!(bookmark.title, "https://example.com/");
        let nested = store.add_bookmark_at("Deep", "https://deep.example/", " /Work/ Rust/ ", 6).unwrap();
        assert_eq!(nested.folder, "Work/Rust");
    }

    #[test]
    fn bookmark_import_skips_duplicates_and_non_web_urls() {
        let store = Store::open_private().unwrap();
        store.add_bookmark_at("Existing", "https://example.com/", DEFAULT_FOLDER, 1).unwrap();
        let batch = vec![
            imported("Example again", "https://example.com/", DEFAULT_FOLDER, Some(2)),
            imported("Example elsewhere", "https://example.com/", "Work", Some(3)),
            imported("Bookmarklet", "javascript:alert(1)", DEFAULT_FOLDER, None),
            imported("New", "https://new.example/", "Work/Reading", Some(4)),
            imported("", "https://untitled.example/", "", None),
        ];
        assert_eq!(store.import_bookmarks(&batch).unwrap(), 3);
        // Importing the same batch again adds nothing.
        assert_eq!(store.import_bookmarks(&batch).unwrap(), 0);
        let all = store.bookmarks().unwrap();
        assert_eq!(all.len(), 4);
        let work = all.iter().find(|b| b.url == "https://example.com/" && b.folder == "Work").unwrap();
        assert_eq!(work.created_at, 3);
        let reading = all.iter().find(|b| b.folder == "Work/Reading").unwrap();
        assert_eq!(reading.title, "New");
        let untitled = all.iter().find(|b| b.url == "https://untitled.example/").unwrap();
        assert_eq!(untitled.title, "https://untitled.example/");
        assert_eq!(untitled.folder, DEFAULT_FOLDER);
        assert!(untitled.created_at >= 1);
    }

    #[test]
    fn history_records_aggregates_and_searches() {
        let store = Store::open_private().unwrap();
        store.record_visit("https://www.rust-lang.org/learn", "Learn Rust", 100).unwrap();
        store.record_visit("https://news.example/a", "Daily News", 110).unwrap();
        store.record_visit("https://www.rust-lang.org/learn", "Learn Rust | Updated", 120).unwrap();
        store.record_visit("https://news.example/100%_real", "Percent page", 130).unwrap();
        assert_eq!(store.history_count().unwrap(), 4);

        let recent = store.recent_history(10).unwrap();
        assert_eq!(recent.len(), 3);
        assert_eq!(recent[0].url, "https://news.example/100%_real");
        let rust = recent.iter().find(|entry| entry.url.contains("rust-lang")).unwrap();
        assert_eq!(rust.visits, 2);
        assert_eq!(rust.last_visited_at, 120);
        assert_eq!(rust.title, "Learn Rust | Updated");
        assert_eq!(rust.host, "www.rust-lang.org");

        let found = store.search_history("rust", 10).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url, "https://www.rust-lang.org/learn");
        let found = store.search_history("DAILY", 10).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].host, "news.example");
        // LIKE wildcards in the query are treated literally.
        assert_eq!(store.search_history("%", 10).unwrap().len(), 1);
        assert_eq!(store.search_history("_", 10).unwrap().len(), 1);
        assert!(store.search_history("no-such-term", 10).unwrap().is_empty());
        // Limit is applied.
        assert_eq!(store.recent_history(1).unwrap().len(), 1);

        assert_eq!(store.delete_history_url("https://news.example/a").unwrap(), 1);
        assert_eq!(store.delete_history_url("https://news.example/a").unwrap(), 0);
        assert_eq!(store.history_count().unwrap(), 3);
        assert_eq!(store.clear_history(Some(125)).unwrap(), 2);
        assert_eq!(store.recent_history(10).unwrap().len(), 1);
        assert_eq!(store.clear_history(None).unwrap(), 1);
        assert!(store.recent_history(10).unwrap().is_empty());
    }

    #[test]
    fn permissions_default_to_ask_and_persist_decisions() {
        let dir = TempDir::new("permissions");
        let store = persistent(&dir);
        let host = "News.Example.";
        assert_eq!(store.permission(host, PermissionKind::Notifications).unwrap(), PermissionState::Ask);

        store.set_permission(host, PermissionKind::Notifications, PermissionState::Allow, 10).unwrap();
        store.set_permission("news.example", PermissionKind::Location, PermissionState::Block, 11).unwrap();
        store.set_permission("other.example", PermissionKind::Camera, PermissionState::Allow, 12).unwrap();
        assert_eq!(store.permission("news.example", PermissionKind::Notifications).unwrap(), PermissionState::Allow);
        assert_eq!(store.permission("news.example", PermissionKind::Location).unwrap(), PermissionState::Block);
        assert_eq!(store.permission("news.example", PermissionKind::Camera).unwrap(), PermissionState::Ask);

        let rules = store.permissions().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].host, "news.example");
        assert_eq!(rules[0].permission, PermissionKind::Location);
        assert_eq!(rules[0].updated_at, 11);

        // Updating replaces the decision and timestamp.
        store.set_permission("news.example", PermissionKind::Notifications, PermissionState::Block, 20).unwrap();
        assert_eq!(store.permission("news.example", PermissionKind::Notifications).unwrap(), PermissionState::Block);
        // Setting Ask removes the rule.
        store.set_permission("news.example", PermissionKind::Notifications, PermissionState::Ask, 21).unwrap();
        assert_eq!(store.permission("news.example", PermissionKind::Notifications).unwrap(), PermissionState::Ask);
        assert!(!store.clear_permission("news.example", PermissionKind::Notifications).unwrap());
        assert!(store.clear_permission("news.example", PermissionKind::Location).unwrap());
        assert_eq!(store.clear_permissions_for("news.example").unwrap(), 0);
        assert_eq!(store.permissions().unwrap().len(), 1);
        drop(store);

        let reopened = persistent(&dir);
        assert_eq!(reopened.permission("other.example", PermissionKind::Camera).unwrap(), PermissionState::Allow);
    }

    #[test]
    fn download_lifecycle_and_crash_recovery() {
        let dir = TempDir::new("downloads");
        let store = persistent(&dir);
        let first = store.insert_download("https://cdn.example/bold.zip", "bold.zip", "/tmp/bold.zip", 1000, 100).unwrap();
        assert_eq!(first.status, DownloadStatus::InProgress);
        let second = store.insert_download("https://cdn.example/rust.tar.xz", "rust.tar.xz", "/tmp/rust.tar.xz", 0, 200).unwrap();
        assert_eq!(second.total_bytes, 0);

        assert!(store.update_download_progress(first.id, 400, None).unwrap());
        let mid = store.download(first.id).unwrap().unwrap();
        assert_eq!(mid.received_bytes, 400);
        assert!((mid.progress() - 0.4).abs() < 1e-6);
        // Late total size can be supplied with a progress update.
        assert!(store.update_download_progress(second.id, 250, Some(2000)).unwrap());
        assert_eq!(store.download(second.id).unwrap().unwrap().total_bytes, 2000);

        assert!(store.finish_download(first.id, 1000, "abc123", 300).unwrap());
        let done = store.download(first.id).unwrap().unwrap();
        assert_eq!(done.status, DownloadStatus::Completed);
        assert_eq!(done.sha256.as_deref(), Some("abc123"));
        assert_eq!(done.finished_at, Some(300));
        assert_eq!(done.progress(), 1.0);

        // A failed second download records its error.
        assert!(store.set_download_status(second.id, DownloadStatus::Failed, Some("connection reset"), Some(310)).unwrap());
        let failed = store.download(second.id).unwrap().unwrap();
        assert_eq!(failed.status, DownloadStatus::Failed);
        assert_eq!(failed.error.as_deref(), Some("connection reset"));
        assert!(!failed.status.is_active());

        // Downloads are listed newest first.
        let all = store.downloads(10).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, second.id);
        assert_eq!(store.downloads(1).unwrap().len(), 1);

        // Simulate a crash: a download still marked in_progress is paused on
        // the next open so it can be resumed.
        let third = store.insert_download("https://cdn.example/big.iso", "big.iso", "/tmp/big.iso", 5000, 400).unwrap();
        let fourth = store.insert_download("https://cdn.example/small.bin", "small.bin", "/tmp/small.bin", 10, 401).unwrap();
        store.update_download_progress(third.id, 1024, None).unwrap();
        assert!(store.set_download_status(fourth.id, DownloadStatus::Paused, None, None).unwrap());
        drop(store);

        let reopened = persistent(&dir);
        let third = reopened.download(third.id).unwrap().unwrap();
        assert_eq!(third.status, DownloadStatus::Paused);
        assert_eq!(third.received_bytes, 1024);
        assert_eq!(reopened.download(fourth.id).unwrap().unwrap().status, DownloadStatus::Paused);
        assert_eq!(reopened.download(first.id).unwrap().unwrap().status, DownloadStatus::Completed);

        assert!(reopened.remove_download(first.id).unwrap());
        assert!(!reopened.remove_download(first.id).unwrap());
        assert_eq!(reopened.clear_downloads().unwrap(), 3);
        assert!(reopened.downloads(10).unwrap().is_empty());
        assert!(reopened.download(third.id).unwrap().is_none());
    }

    #[test]
    fn session_round_trip_and_replacement() {
        let dir = TempDir::new("session");
        let store = persistent(&dir);
        assert!(store.load_session().unwrap().is_empty());

        let tab = |url: &str, title: &str, pinned: bool, muted: bool| SessionTab {
            id: 0,
            window_id: 0,
            position: 0,
            url: url.to_string(),
            title: title.to_string(),
            pinned,
            muted,
        };
        let windows = vec![
            SessionWindow::from_tabs(
                1,
                vec![
                    tab("https://example.com/", "Example", true, false),
                    tab("https://www.rust-lang.org/", "Rust", false, true),
                ],
            ),
            SessionWindow::from_tabs(0, vec![tab("https://news.example/", "News", false, false)]),
        ];
        store.save_session(&windows).unwrap();
        let loaded = store.load_session().unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].position, 0);
        assert_eq!(loaded[0].active_tab, 1);
        assert_eq!(loaded[0].tabs.len(), 2);
        assert_eq!(loaded[0].tabs[0].url, "https://example.com/");
        assert!(loaded[0].tabs[0].pinned);
        assert!(!loaded[0].tabs[1].pinned);
        assert!(loaded[0].tabs[1].muted);
        assert_eq!(loaded[0].tabs[1].position, 1);
        assert_eq!(loaded[1].tabs[0].url, "https://news.example/");
        assert_eq!(store.summary().unwrap().session_tabs, 3);

        // Saving again replaces the previous session atomically.
        store
            .save_session(&[SessionWindow::from_tabs(0, vec![tab("https://alone.example/", "Alone", false, false)])])
            .unwrap();
        let loaded = store.load_session().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].tabs.len(), 1);
        assert_eq!(loaded[0].tabs[0].url, "https://alone.example/");
        drop(store);

        let reopened = persistent(&dir);
        assert_eq!(reopened.load_session().unwrap()[0].tabs[0].url, "https://alone.example/");
        assert_eq!(reopened.clear_session().unwrap(), 1);
        assert!(reopened.load_session().unwrap().is_empty());
    }

    #[test]
    fn settings_and_filter_lists_upsert() {
        let dir = TempDir::new("settings");
        let store = persistent(&dir);
        assert_eq!(store.setting("theme").unwrap(), None);
        store.set_setting("theme", "dark").unwrap();
        store.set_setting("theme", "wolf-ember").unwrap();
        store.set_setting("search_engine", "duckduckgo").unwrap();
        assert_eq!(store.setting("theme").unwrap().as_deref(), Some("wolf-ember"));
        let all = store.settings().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all.get("search_engine").map(String::as_str), Some("duckduckgo"));
        assert!(store.remove_setting("theme").unwrap());
        assert!(!store.remove_setting("theme").unwrap());

        let mut list = FilterListRecord {
            id: "custom-1".into(),
            title: "Work list".into(),
            url: Some("https://lists.example/work.txt".into()),
            enabled: true,
            builtin: false,
            updated_at: Some(100),
            text: "||ads.example^\n".into(),
        };
        store.save_filter_list(&list).unwrap();
        let builtin = FilterListRecord {
            id: "easylist".into(),
            title: "EasyList".into(),
            url: None,
            enabled: true,
            builtin: true,
            updated_at: None,
            text: "||doubleclick.net^\n".into(),
        };
        store.save_filter_list(&builtin).unwrap();
        list.text = "||ads.example^\n||more.example^\n".into();
        list.updated_at = Some(200);
        store.save_filter_list(&list).unwrap();

        let lists = store.filter_lists().unwrap();
        assert_eq!(lists.len(), 2);
        assert_eq!(lists[0].id, "easylist");
        assert!(lists[0].builtin);
        assert_eq!(lists[1].text, "||ads.example^\n||more.example^\n");
        assert_eq!(lists[1].updated_at, Some(200));
        assert!(store.set_filter_list_enabled("custom-1", false).unwrap());
        assert!(!store.filter_lists().unwrap()[1].enabled);
        assert!(store.delete_filter_list("custom-1").unwrap());
        assert!(!store.delete_filter_list("custom-1").unwrap());
        assert_eq!(store.summary().unwrap().filter_lists, 1);
    }

    #[test]
    fn clear_browsing_data_honours_flags_and_cutoff() {
        let store = Store::open_private().unwrap();
        store.add_bookmark_at("Keep", "https://keep.example/", "", 1).unwrap();
        store.record_visit("https://old.example/", "Old", 100).unwrap();
        store.record_visit("https://new.example/", "New", 300).unwrap();
        store.set_permission("old.example", PermissionKind::Camera, PermissionState::Block, 100).unwrap();
        store.set_permission("new.example", PermissionKind::Camera, PermissionState::Allow, 300).unwrap();
        let old_download = store.insert_download("https://old.example/file", "file", "/tmp/file", 10, 100).unwrap();
        let new_download = store.insert_download("https://new.example/file", "file2", "/tmp/file2", 10, 300).unwrap();
        store.save_session(&[SessionWindow::from_tabs(0, vec![])]).unwrap();
        store.set_setting("theme", "dark").unwrap();

        // Only the requested category is touched.
        let cleared = store.clear_browsing_data(&ClearRequest { downloads: true, ..ClearRequest::default() }).unwrap();
        assert_eq!(cleared.downloads, 2);
        assert_eq!(store.history_count().unwrap(), 2);
        assert!(store.download(old_download.id).unwrap().is_none());
        assert!(store.download(new_download.id).unwrap().is_none());

        // The cutoff removes only older rows.
        let cleared = store
            .clear_browsing_data(&ClearRequest {
                history: true,
                permissions: true,
                since: Some(200),
                ..ClearRequest::default()
            })
            .unwrap();
        assert_eq!(cleared.history, 1);
        assert_eq!(cleared.permissions, 1);
        assert_eq!(store.recent_history(10).unwrap().len(), 1);
        assert_eq!(store.recent_history(10).unwrap()[0].url, "https://new.example/");
        assert_eq!(store.permissions().unwrap().len(), 1);
        assert_eq!(store.permissions().unwrap()[0].host, "new.example");

        // Bookmarks, settings and the session are untouched by clear data.
        assert_eq!(store.bookmarks().unwrap().len(), 1);
        assert_eq!(store.setting("theme").unwrap().as_deref(), Some("dark"));
        assert_eq!(store.load_session().unwrap().len(), 1);

        // Session clearing is all-or-nothing.
        let cleared = store
            .clear_browsing_data(&ClearRequest { session: true, since: Some(1), ..ClearRequest::default() })
            .unwrap();
        assert_eq!(cleared.session_windows, 0);
        assert_eq!(store.load_session().unwrap().len(), 1);
        let cleared = store.clear_browsing_data(&ClearRequest { session: true, ..ClearRequest::default() }).unwrap();
        assert_eq!(cleared.session_windows, 1);
        assert!(store.load_session().unwrap().is_empty());

        // Everything else cleared without a cutoff.
        let cleared = store
            .clear_browsing_data(&ClearRequest { history: true, permissions: true, ..ClearRequest::default() })
            .unwrap();
        assert_eq!(cleared.history, 1);
        assert_eq!(cleared.permissions, 1);
        assert!(store.recent_history(10).unwrap().is_empty());
        assert!(store.permissions().unwrap().is_empty());
        let summary = store.summary().unwrap();
        assert_eq!(summary.history_visits, 0);
        assert_eq!(summary.permissions, 0);
        assert_eq!(summary.bookmarks, 1);
    }

    #[test]
    fn private_store_never_touches_disk_and_starts_empty() {
        let dir = TempDir::new("private");
        let private = Store::open_private().unwrap();
        assert_eq!(private.mode(), StoreMode::Private);
        assert!(private.is_private());
        assert!(private.path().is_none());
        private.add_bookmark_at("Secret", "https://secret.example/", "", 1).unwrap();
        private.record_visit("https://secret.example/", "Secret", 2).unwrap();
        private.set_permission("secret.example", PermissionKind::Location, PermissionState::Allow, 3).unwrap();
        private.insert_download("https://secret.example/f", "f", "f", 1, 4).unwrap();
        private.save_session(&[SessionWindow::from_tabs(0, vec![])]).unwrap();
        private.set_setting("theme", "dark").unwrap();
        private.checkpoint().unwrap();
        let summary = private.summary().unwrap();
        assert_eq!(summary.bookmarks, 1);
        assert_eq!(summary.history_visits, 1);
        assert_eq!(summary.downloads, 1);
        assert_eq!(summary.permissions, 1);
        assert_eq!(summary.session_tabs, 0);
        // The store used no path, so nothing could have been written to disk.
        assert!(private.path().is_none());
        assert_eq!(fs::read_dir(&dir.path).unwrap().count(), 0);
        drop(private);

        // A fresh private store is empty: nothing survived in memory or on disk.
        let fresh = Store::open_private().unwrap();
        assert_eq!(fresh.summary().unwrap(), StorageSummary::default());
        assert!(fresh.bookmarks().unwrap().is_empty());
        assert!(fresh.setting("theme").unwrap().is_none());
        // The default database path is not created by opening a private store.
        assert!(fresh.path().is_none());
    }

    #[test]
    fn persistent_store_creates_directories_and_survives_reopen() {
        let dir = TempDir::new("persist");
        let path = dir.path.join("nested").join("deeper").join("bold.db");
        let store = Store::open_at(&path).unwrap();
        store.add_bookmark_at("Persistent", "https://example.com/", "", 10).unwrap();
        store.set_setting("theme", "light").unwrap();
        assert_eq!(store.path(), Some(path.as_path()));
        store.checkpoint().unwrap();
        drop(store);
        assert!(path.exists());
        let reopened = Store::open_at(&path).unwrap();
        assert_eq!(reopened.bookmarks().unwrap().len(), 1);
        assert_eq!(reopened.bookmarks().unwrap()[0].title, "Persistent");
        assert_eq!(reopened.setting("theme").unwrap().as_deref(), Some("light"));
        assert_eq!(reopened.summary().unwrap().bookmarks, 1);
    }

    #[test]
    fn newer_schema_versions_are_rejected_without_modification() {
        let dir = TempDir::new("schema");
        let path = dir.path.join("bold.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        }
        let err = Store::open_at(&path).err().unwrap();
        assert!(matches!(err, StorageError::UnsupportedSchema { found: 99, supported: 1 }));
        // Opening again still reports the same version: it was not rewritten.
        let err = Store::open_at(&path).err().unwrap();
        assert!(matches!(err, StorageError::UnsupportedSchema { found: 99, .. }));
    }

    #[test]
    fn default_database_path_ends_with_the_database_file() {
        let path = default_database_path();
        assert_eq!(path.file_name().and_then(|name| name.to_str()), Some(DATABASE_FILE));
    }

    #[test]
    fn empty_inputs_are_handled() {
        let store = Store::open_private().unwrap();
        assert!(store.import_bookmarks(&[]).unwrap() == 0);
        assert!(store.bookmarks().unwrap().is_empty());
        assert!(store.bookmark_folders().unwrap().is_empty());
        assert!(store.permissions().unwrap().is_empty());
        assert!(store.downloads(10).unwrap().is_empty());
        assert!(store.filter_lists().unwrap().is_empty());
        assert!(store.settings().unwrap().is_empty());
        assert_eq!(store.summary().unwrap(), StorageSummary::default());
        store.set_permission("", PermissionKind::Camera, PermissionState::Allow, 1).unwrap();
        assert!(store.permissions().unwrap().is_empty());
        store.save_session(&[]).unwrap();
        assert!(store.load_session().unwrap().is_empty());
        let cleared = store.clear_browsing_data(&ClearRequest::default()).unwrap();
        assert_eq!(cleared, ClearedCounts::default());
    }

    #[test]
    fn model_labels_cover_every_variant() {
        for kind in PermissionKind::ALL {
            assert_eq!(PermissionKind::parse(kind.as_str()), Some(kind));
            assert!(!kind.label().is_empty());
            assert!(!kind.description().is_empty());
        }
        for state in PermissionState::ALL {
            assert_eq!(PermissionState::parse(state.as_str()), Some(state));
            assert!(!state.label().is_empty());
        }
        for status in [
            DownloadStatus::InProgress,
            DownloadStatus::Paused,
            DownloadStatus::Completed,
            DownloadStatus::Failed,
            DownloadStatus::Cancelled,
        ] {
            assert_eq!(DownloadStatus::parse(status.as_str()), Some(status));
            assert!(!status.label().is_empty());
        }
        assert_eq!(PermissionKind::parse("unknown"), None);
        assert_eq!(DownloadStatus::parse("unknown"), None);
        assert!(DownloadStatus::InProgress.is_active());
        assert!(DownloadStatus::Paused.is_active());
        assert!(!DownloadStatus::Completed.is_active());
        let record = DownloadRecord {
            id: 1,
            url: String::new(),
            file_name: String::new(),
            path: String::new(),
            total_bytes: 0,
            received_bytes: 5,
            status: DownloadStatus::InProgress,
            sha256: None,
            started_at: 0,
            finished_at: None,
            error: None,
        };
        assert_eq!(record.progress(), 0.0);
    }

    #[test]
    fn like_escaping_quotes_wildcards() {
        assert_eq!(escape_like("plain"), "%plain%");
        assert_eq!(escape_like("100%_a\\b"), "%100\\%\\_a\\\\b%");
        let store = Store::open_private().unwrap();
        store.record_visit("https://example.com/a_b", "underscore", 1).unwrap();
        store.record_visit("https://example.com/axb", "plain", 2).unwrap();
        let found = store.search_history("a_b", 10).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url, "https://example.com/a_b");
        // An escaped backslash in a title is matched literally too.
        store.record_visit("https://example.com/path", "C:\\Users\\bold", 3).unwrap();
        assert_eq!(store.search_history("\\Users", 10).unwrap().len(), 1);
    }
}
