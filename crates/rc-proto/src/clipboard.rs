//! Large clipboard manifests use consecutive directory frames and a final manifest header.
use crate::{ClipboardDirs, ClipboardFiles, ProtoError, control::Body, limits};
use prost::Message;

pub fn clipboard_control_len(manifest: &ClipboardFiles) -> usize {
    let len = manifest.encoded_len();
    // The Control oneof's clipboard field (44) has a two-byte key.
    2 + prost::length_delimiter_len(len) + len
}

/// Split only when required. The caller checks legacy peer limits before offering a batch.
pub fn clipboard_frames(
    mut manifest: ClipboardFiles,
) -> Result<impl Iterator<Item = Body>, ProtoError> {
    if manifest.roots.len() > limits::CLIP_FILES_MAX_ROOTS
        || manifest
            .roots
            .iter()
            .any(|root| root.len() > limits::FILE_NAME_BYTES)
        || manifest
            .dirs
            .iter()
            .any(|dir| dir.len() > limits::CLIP_FILES_PATH_BYTES)
    {
        return Err(ProtoError::Invalid("clipboard manifest paths"));
    }
    let small = clipboard_control_len(&manifest) <= limits::CONTROL_MSG;
    let mut paths = if small {
        Vec::new()
    } else {
        std::mem::take(&mut manifest.dirs)
    }
    .into_iter()
    .peekable();
    let seq = manifest.seq;
    let mut header = Some(manifest);
    let mut offset = 0;
    Ok(std::iter::from_fn(move || {
        if small {
            return header.take().map(Body::ClipboardFiles);
        }
        if paths.peek().is_none() {
            return header.take().map(|manifest| {
                Body::ClipboardDirs(ClipboardDirs {
                    seq,
                    offset,
                    dirs: vec![],
                    manifest: Some(manifest),
                })
            });
        }
        let start = offset;
        let mut size = 0;
        let mut dirs = Vec::new();
        // Reserve space for both protobuf envelopes, sequence and offset.
        while let Some(path) = paths.next_if(|p| {
            let entry = 1 + prost::length_delimiter_len(p.len()) + p.len();
            size += entry;
            size <= limits::CONTROL_MSG - 64
        }) {
            dirs.push(path);
        }
        offset += dirs.len() as u32;
        Some(Body::ClipboardDirs(ClipboardDirs {
            seq,
            offset: start,
            dirs,
            manifest: None,
        }))
    }))
}

/// Accumulates directory names only. Validation and staging start after the final frame.
#[derive(Default)]
pub struct ClipboardDirReader {
    path_bytes: usize,
    discarded: Option<u64>,
    seq: u64,
    dirs: Vec<String>,
}

impl ClipboardDirReader {
    pub fn pending_seq(&self) -> Option<u64> {
        (!self.dirs.is_empty()).then_some(self.seq)
    }

    pub fn discard(&mut self) -> Vec<String> {
        if !self.dirs.is_empty() {
            self.discarded = Some(self.seq);
        }
        self.path_bytes = 0;
        std::mem::take(&mut self.dirs)
    }

    pub fn ignore(&mut self, seq: u64) -> Vec<String> {
        // An overlapping batch can be rejected while an admitted manifest is mid-frame.
        self.discarded = Some(seq);
        if self.pending_seq() == Some(seq) {
            self.discard()
        } else {
            Vec::new()
        }
    }

    pub fn push(&mut self, chunk: ClipboardDirs) -> Result<Option<ClipboardFiles>, ProtoError> {
        if self.discarded == Some(chunk.seq) {
            return Ok(None);
        }
        let bytes: usize = chunk.dirs.iter().map(String::len).sum();
        let invalid = ProtoError::Invalid("clipboard directory chunk");
        if chunk.seq == 0
            || bytes > limits::TRANSFER_PATH_BUDGET - self.path_bytes
            || chunk.offset as usize != self.dirs.len()
            || (!self.dirs.is_empty() && chunk.seq != self.seq)
            || self.dirs.len() + chunk.dirs.len() > limits::CLIP_FILES_MAX_ENTRIES
            || chunk
                .dirs
                .iter()
                .any(|p| p.is_empty() || p.len() > limits::CLIP_FILES_PATH_BYTES)
        {
            return Err(invalid);
        }
        if let Some(mut manifest) = chunk.manifest {
            if manifest.seq != chunk.seq
                || !manifest.dirs.is_empty()
                || self.dirs.is_empty()
                || !chunk.dirs.is_empty()
                || manifest.files as usize > limits::CLIP_FILES_MAX_ENTRIES - self.dirs.len()
            {
                return Err(invalid);
            }
            self.path_bytes = 0;
            manifest.dirs = std::mem::take(&mut self.dirs);
            return Ok(Some(manifest));
        }
        if chunk.dirs.is_empty() {
            return Err(invalid);
        }
        self.path_bytes += bytes;
        self.seq = chunk.seq;
        self.dirs.extend(chunk.dirs);
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Control;

    #[test]
    fn ignored_chunks_leave_the_admitted_directory_manifest_intact() {
        let mut reader = ClipboardDirReader::default();
        let chunk = |seq, offset| ClipboardDirs {
            seq,
            offset,
            dirs: vec!["dir".into()],
            ..Default::default()
        };
        reader.push(chunk(1, 0)).unwrap();
        reader.ignore(2);
        assert!(reader.push(chunk(2, 1)).unwrap().is_none());
        let manifest = reader
            .push(ClipboardDirs {
                seq: 1,
                offset: 1,
                manifest: Some(ClipboardFiles {
                    seq: 1,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap()
            .unwrap();
        assert_eq!(manifest.dirs, ["dir"]);
    }

    #[test]
    fn large_manifest_round_trips_in_bounded_frames() {
        let manifest = ClipboardFiles {
            drop_at: None,
            seq: 12,
            roots: vec!["root".into()],
            dirs: (0..limits::CLIP_FILES_MAX_ENTRIES)
                .map(|i| format!("root/directory{i}"))
                .collect(),
            ..Default::default()
        };
        let expected = Control {
            body: Some(Body::ClipboardFiles(manifest.clone())),
        };
        assert_eq!(clipboard_control_len(&manifest), expected.encoded_len());
        let frames = clipboard_frames(manifest.clone()).unwrap();
        let mut count = 0;
        let mut reader = ClipboardDirReader::default();
        let mut result = None;
        for frame in frames {
            count += 1;
            let control = Control { body: Some(frame) };
            assert!(control.encoded_len() <= limits::CONTROL_MSG);
            let Some(Body::ClipboardDirs(chunk)) = control.body else {
                panic!()
            };
            assert!(result.is_none());
            result = reader.push(chunk).unwrap();
        }
        assert!(count > 2);
        assert_eq!(result.unwrap(), manifest);
    }
}
