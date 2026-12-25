//! M4 clipboard text + file transfer: OS clipboard port, transfer progress, audit direction.

use std::path::PathBuf;

/// Identity of the clipboard observed in the interactive session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DropClipboardStamp {
    pub connection: u64,
    pub logon: u64,
    pub sequence: u32,
}

/// A service can publish a verified drop to the interactive clipboard without reading it.
#[async_trait::async_trait]
pub trait DropClipboard: Send + Sync {
    async fn snapshot(&self) -> Option<DropClipboardStamp>;
    async fn publish(
        &self,
        expected: DropClipboardStamp,
        paths: Vec<PathBuf>,
    ) -> Option<DropClipboardStamp>;
    /// Called on the blocking staging worker before any children are materialized.
    fn grant_stage_read(&self, path: &std::path::Path, logon: u64) -> bool;
}

/// OS clipboard (text, images and file lists). Host: injected like capture/input; viewer: passed to rc-viewer.
pub trait Clipboard: Send + Sync + 'static {
    fn drop_only(&self) -> Option<&dyn DropClipboard> {
        None
    }

    /// Current text ("" = empty or not text); None = the clipboard could not be read.
    fn get_text(&self) -> Option<String>;
    /// false = could not set (unavailable).
    fn set_text(&self, text: &str) -> bool;
    /// Current image: Some(None) = no image on the clipboard; None = it could not be read.
    /// Default: a text-only clipboard.
    fn get_image(&self) -> Option<Option<ClipImage>> {
        Some(None)
    }
    /// OS change counter (Windows clipboard sequence number); the same value = unchanged since.
    /// None = not available: every poll reads the clipboard.
    fn change_count(&self) -> Option<u64> {
        None
    }
    /// false = could not set (unavailable or text-only).
    fn set_image(&self, _image: &ClipImage) -> bool {
        false
    }
    /// Current native file list: Some(None) = no files on the clipboard; None = it could not be read.
    fn get_files(&self) -> Option<Option<Vec<PathBuf>>> {
        Some(None)
    }
    /// false = could not set (unavailable or no file-list support).
    fn set_files(&self, _files: &[PathBuf]) -> bool {
        false
    }
    /// true = this clipboard backend can read and write native file lists in this environment.
    fn supports_files(&self) -> bool {
        false
    }
}

/// RGBA8, rows top to bottom; `rgba.len() == width * height * 4`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipImage {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DataDirection {
    HostToViewer,
    ViewerToHost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TransferState {
    /// Sender is hashing the file.
    Preparing,
    /// Offer sent, waiting for the receiver.
    Waiting,
    Active,
    Done,
    ReceivedNotSaved,
    Failed,
    Cancelled,
}

impl TransferState {
    pub fn is_final(self) -> bool {
        matches!(
            self,
            Self::Done | Self::ReceivedNotSaved | Self::Failed | Self::Cancelled
        )
    }
}

/// Drop location on the displayed remote screen, in the same normalized coordinates as pointer input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DropPoint {
    pub display: crate::DisplayId,
    pub x: u16,
    pub y: u16,
}

impl DropPoint {
    pub fn supported(
        negotiated: bool,
        permissions: crate::Permissions,
        clipboard_send: bool,
    ) -> bool {
        use crate::Permissions as P;
        negotiated
            && clipboard_send
            && permissions
                .contains(P::VIEW | P::INPUT | P::FILE_VIEWER_TO_HOST | P::CLIP_VIEWER_TO_HOST)
    }
}

/// One file transfer as both UIs show it. `name` is sanitized (and the saved name once Done).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferInfo {
    pub id: u32,
    pub direction: DataDirection,
    pub name: String,
    pub size: u64,
    pub done: u64,
    pub state: TransferState,
}

/// Visible transfers in arrival order. Progress and cancellation update a row by ID.
#[derive(Clone, Debug, Default)]
pub struct TransferList {
    rows: hashlink::LinkedHashMap<u32, TransferInfo>,
    finished: std::collections::VecDeque<u32>,
}

impl TransferList {
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &TransferInfo> + ExactSizeIterator {
        self.rows.values()
    }

    /// Running transfers first, then queued work, followed by the latest results.
    pub fn display_order(&self) -> impl Iterator<Item = &TransferInfo> {
        let rows = || self.rows.values().rev();
        rows()
            .filter(|t| t.state == TransferState::Active)
            .chain(rows().filter(|t| t.state == TransferState::Waiting))
            .chain(rows().filter(|t| t.state == TransferState::Preparing))
            .chain(rows().filter(|t| t.state.is_final()))
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn received_file(&self) -> bool {
        self.finished.iter().any(|id| {
            self.rows.get(id).is_some_and(|t| {
                t.direction == DataDirection::HostToViewer && t.state == TransferState::Done
            })
        })
    }

    /// Returns true when this is the first event for the ID.
    pub fn update(&mut self, info: TransferInfo, keep_finished: usize) -> bool {
        let id = info.id;
        let done = info.state.is_final();
        let new = if let Some(row) = self.rows.get_mut(&id) {
            if row.state.is_final() {
                self.finished.retain(|old| *old != id);
            }
            *row = info;
            false
        } else {
            self.rows.insert(id, info);
            true
        };
        if done {
            self.finished.push_back(id);
            if self.finished.len() > keep_finished
                && let Some(old) = self.finished.pop_front()
            {
                self.rows.remove(&old);
            }
        }
        new
    }
}

impl From<Vec<TransferInfo>> for TransferList {
    fn from(rows: Vec<TransferInfo>) -> Self {
        let mut list = Self::default();
        for row in rows {
            list.update(row, usize::MAX);
        }
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Permissions as P;

    #[test]
    fn queued_rows_cannot_hide_a_running_transfer() {
        let mut list = TransferList::default();
        for (id, state) in [
            TransferState::Active,
            TransferState::Done,
            TransferState::Preparing,
        ]
        .into_iter()
        .enumerate()
        {
            list.update(
                TransferInfo {
                    id: id as u32,
                    direction: DataDirection::ViewerToHost,
                    name: String::new(),
                    size: 0,
                    done: 0,
                    state,
                },
                32,
            );
        }
        assert_eq!(
            list.display_order().map(|t| t.id).collect::<Vec<_>>(),
            [0, 2, 1]
        );
    }

    #[test]
    fn screen_drop_falls_back_without_negotiation_or_any_required_permission() {
        let all = P::VIEW | P::INPUT | P::CLIP_VIEWER_TO_HOST | P::FILE_VIEWER_TO_HOST;
        assert!(DropPoint::supported(true, all, true));
        assert!(!DropPoint::supported(false, all, true));
        assert!(!DropPoint::supported(true, all, false));
        for required in [
            P::VIEW,
            P::INPUT,
            P::CLIP_VIEWER_TO_HOST,
            P::FILE_VIEWER_TO_HOST,
        ] {
            assert!(!DropPoint::supported(true, all - required, true));
        }
    }
}
