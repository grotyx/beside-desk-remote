//! M4 clipboard (text, images) + file transfer engine shared by rc-host and rc-viewer (plan §3 rc-transfer).
//! The session code owns permissions and audit; this crate owns streams, names and files.

mod clip;
mod clip_files;
mod files;
mod fsx;
mod name;
#[cfg(feature = "os")]
mod os;

pub use clip::{Clip, ClipGuard, ClipSync, read_clip, send_clip};
pub use clip_files::{ClipBatchInfo, ValidatedClipIn, preview_clip_in};
pub use files::{Action, Files, Update};
pub use name::sanitize_file_name;
#[cfg(feature = "os")]
pub use os::OsClipboard;
pub use rc_core::ClipboardSkipReason;

use rc_core::Clipboard;
use std::path::PathBuf;
use std::sync::Arc;

pub fn clipboard_skip_text(reason: ClipboardSkipReason) -> &'static str {
    match reason {
        ClipboardSkipReason::UnsupportedType => {
            "The selection contains a link or an unsupported file type."
        }
        ClipboardSkipReason::InvalidName => "The selection contains a name that cannot be copied.",
        ClipboardSkipReason::Unreadable => "The selection is unavailable or cannot be read.",
        ClipboardSkipReason::DropInProgress => "A screen drop is in progress.",
        ClipboardSkipReason::InvalidRemoteList => {
            "The remote file list is invalid or exceeds clipboard limits."
        }
    }
}

/// Applies read access to a newly created, empty stage on its blocking worker.
pub type StageAccess = Box<dyn FnOnce(&std::path::Path) -> bool + Send>;

/// Per side. Default = clipboard off, incoming files refused.
#[derive(Clone, Default)]
pub struct TransferConfig {
    pub clipboard: Option<Arc<dyn Clipboard>>,
    /// Fixed receive folder (`Config.receive_dir`). None = incoming files are refused.
    pub receive_dir: Option<PathBuf>,
    /// Private staging base for clipboard file batches (`<paths.data>/clip/<random>/`). `None`
    /// disables clipboard file staging.
    pub clip_dir: Option<PathBuf>,
    /// Viewer: clipboard sending / receiving switched off from the first poll (a reconnect
    /// keeps the user's switches; the window can turn them on again).
    pub clip_send_off: bool,
    pub clip_recv_off: bool,
}

impl TransferConfig {
    /// True when both the OS clipboard backend and private staging base directory are configured
    /// and usable for clipboard file copy/paste.
    pub fn clip_files_supported(&self) -> bool {
        self.clipboard.as_ref().is_some_and(|c| c.supports_files())
            && self.clip_dir.as_deref().is_some_and(fsx::stage_base_usable)
    }
}
