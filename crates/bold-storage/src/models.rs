//! Data types stored by Bold.

use serde::{Deserialize, Serialize};

/// Default bookmark folder shown on the bookmarks bar.
pub const DEFAULT_FOLDER: &str = "Bookmarks bar";
/// Secondary bookmark folder.
pub const OTHER_FOLDER: &str = "Other bookmarks";

/// A saved link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: i64,
    pub title: String,
    pub url: String,
    /// Folder path. Nested folders use `/` as a separator.
    pub folder: String,
    pub position: i64,
    pub created_at: u64,
}

/// One row in the searchable history list, aggregated per URL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub url: String,
    pub title: String,
    pub host: String,
    /// Number of visits to this URL.
    pub visits: u64,
    /// Time of the most recent visit, in seconds since the Unix epoch.
    pub last_visited_at: u64,
}

/// A per-site permission a page can ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionKind {
    Notifications,
    Location,
    Camera,
    Microphone,
    Clipboard,
    Popups,
}

impl PermissionKind {
    pub const ALL: [PermissionKind; 6] = [
        Self::Notifications,
        Self::Location,
        Self::Camera,
        Self::Microphone,
        Self::Clipboard,
        Self::Popups,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Notifications => "notifications",
            Self::Location => "location",
            Self::Camera => "camera",
            Self::Microphone => "microphone",
            Self::Clipboard => "clipboard",
            Self::Popups => "popups",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Notifications => "Notifications",
            Self::Location => "Location",
            Self::Camera => "Camera",
            Self::Microphone => "Microphone",
            Self::Clipboard => "Clipboard",
            Self::Popups => "Pop-up windows",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Notifications => "Show system notifications from this site",
            Self::Location => "Read your approximate location",
            Self::Camera => "Use your camera",
            Self::Microphone => "Use your microphone",
            Self::Clipboard => "Read or write the clipboard",
            Self::Popups => "Open new windows without a click",
        }
    }
}

/// The answer to a permission request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionState {
    #[default]
    Ask,
    Allow,
    Block,
}

impl PermissionState {
    pub const ALL: [PermissionState; 3] = [Self::Ask, Self::Allow, Self::Block];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ask => "Ask every time",
            Self::Allow => "Allow",
            Self::Block => "Block",
        }
    }
}

/// A stored permission decision for a host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRule {
    pub host: String,
    pub permission: PermissionKind,
    pub state: PermissionState,
    pub updated_at: u64,
}

/// Lifecycle of a download.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadStatus {
    InProgress,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

impl DownloadStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "in_progress" => Some(Self::InProgress),
            "paused" => Some(Self::Paused),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::InProgress => "Downloading",
            Self::Paused => "Paused",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
        }
    }

    /// True while the download can still make progress.
    pub fn is_active(self) -> bool {
        matches!(self, Self::InProgress | Self::Paused)
    }
}

/// A download shown in the downloads panel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadRecord {
    pub id: i64,
    pub url: String,
    pub file_name: String,
    pub path: String,
    pub total_bytes: u64,
    pub received_bytes: u64,
    pub status: DownloadStatus,
    pub sha256: Option<String>,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub error: Option<String>,
}

impl DownloadRecord {
    /// Fraction complete between 0 and 1. Returns 0 when the size is unknown.
    pub fn progress(&self) -> f32 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        (self.received_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0) as f32
    }
}

/// A tab captured for session restore.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTab {
    pub id: i64,
    pub window_id: i64,
    pub position: i64,
    pub url: String,
    pub title: String,
    pub pinned: bool,
    pub muted: bool,
}

/// A window captured for session restore.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionWindow {
    pub id: i64,
    pub position: i64,
    /// Zero-based index of the active tab in `tabs`.
    pub active_tab: i64,
    pub tabs: Vec<SessionTab>,
}

impl SessionWindow {
    /// Builds a window from tab descriptions, ready for `save_session`.
    pub fn from_tabs(active_tab: usize, tabs: Vec<SessionTab>) -> Self {
        Self {
            id: 0,
            position: 0,
            active_tab: active_tab as i64,
            tabs,
        }
    }
}

/// A filter list stored in the profile (custom lists and downloaded updates).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterListRecord {
    pub id: String,
    pub title: String,
    pub url: Option<String>,
    pub enabled: bool,
    pub builtin: bool,
    pub updated_at: Option<u64>,
    pub text: String,
}

/// Which categories "Clear browsing data" should remove, and the optional
/// cutoff: when `since` is set, only items older than that timestamp are
/// removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClearRequest {
    pub history: bool,
    pub downloads: bool,
    pub permissions: bool,
    pub session: bool,
    pub since: Option<u64>,
}

/// Rows removed by `clear_browsing_data`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearedCounts {
    pub history: usize,
    pub downloads: usize,
    pub permissions: usize,
    pub session_windows: usize,
}

/// Row counts for the settings "Stored data" section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSummary {
    pub bookmarks: u64,
    pub history_visits: u64,
    pub permissions: u64,
    pub downloads: u64,
    pub session_tabs: u64,
    pub filter_lists: u64,
}
