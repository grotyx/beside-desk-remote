//! Pure parts of the SendInput backend (virtual-desktop mapping, UIPI decision), built on every OS
//! so their tests run on Linux CI. Owner: M3-WIN.
#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use rc_core::DisplayInfo;
use std::collections::HashSet;

/// Pixel -> 0..=65535 over the virtual desktop (union of the layout), aimed at the pixel centre.
/// The layout is in physical pixels (the capturer is per-monitor DPI aware v2), so mixed scales
/// (100 % next to 150 %) need no per-display factor.
pub(crate) fn virtual_abs(layout: &[DisplayInfo], px: i32, py: i32) -> (i32, i32) {
    let x0 = layout.iter().map(|d| i64::from(d.x)).min().unwrap_or(0);
    let y0 = layout.iter().map(|d| i64::from(d.y)).min().unwrap_or(0);
    let x1 = layout
        .iter()
        .map(|d| i64::from(d.x) + i64::from(d.width))
        .max()
        .unwrap_or(1);
    let y1 = layout
        .iter()
        .map(|d| i64::from(d.y) + i64::from(d.height))
        .max()
        .unwrap_or(1);
    let n = |p: i32, lo: i64, hi: i64| {
        ((2 * (i64::from(p) - lo) + 1) * 65536 / (2 * (hi - lo).max(1))).clamp(0, 65535) as i32
    };
    (n(px, x0, x1), n(py, y0, y1))
}

/// UIPI drops input to windows of a higher integrity level (RID: 0x2000 medium, 0x3000 high).
/// `None` = the target's token could not be read, which happens for more privileged processes.
pub(crate) fn uipi_blocks(own: u32, target: Option<u32>) -> bool {
    target.is_none_or(|t| t > own)
}

/// A top-level window pinned with its process and GUI thread identity.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) struct DropWindow {
    pub root: usize,
    pub pid: u32,
    pub tid: u32,
}

impl DropWindow {
    pub fn permits(self, under_point: Option<Self>, foreground: usize, paste: bool) -> bool {
        under_point == Some(self) && (!paste || foreground == self.root)
    }
}

/// Foreground-window tracker: each blocked window is reported once.
#[derive(Default)]
pub(crate) struct Foreground {
    hwnd: usize,
    reported: HashSet<usize>,
}

impl Foreground {
    /// `blocked` runs only when the foreground window changed. true = report it now.
    pub(crate) fn changed_to(&mut self, hwnd: usize, blocked: impl FnOnce() -> bool) -> bool {
        if hwnd == std::mem::replace(&mut self.hwnd, hwnd) || hwnd == 0 {
            return false;
        }
        !self.reported.contains(&hwnd) && blocked() && self.reported.insert(hwnd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::to_pixel;

    fn d(id: u8, x: i32, y: i32, width: u32, height: u32, scale_milli: u32) -> DisplayInfo {
        DisplayInfo {
            id,
            width,
            height,
            x,
            y,
            scale_milli,
            primary: id == 0,
        }
    }

    /// Windows maps absolute `a` to virtual-desktop pixel floor(a * width / 65536) + origin.
    fn win_pixel(a: i32, origin: i64, len: i64) -> i64 {
        i64::from(a) * len / 65536 + origin
    }

    #[test]
    fn virtual_desktop_mapping() {
        let l = [
            d(0, 0, 0, 1920, 1080, 1000),
            d(1, -1280, 0, 1280, 1024, 1000),
        ];
        // virtual desktop is x -1280..1920 (3200 px), y 0..1080
        assert_eq!(virtual_abs(&l, -1280, 0), (10, 30));
        assert_eq!(virtual_abs(&l, 1919, 1079), (65525, 65505));
        for p in -1280..1920 {
            assert_eq!(
                win_pixel(virtual_abs(&l, p, 0).0, -1280, 3200),
                i64::from(p)
            );
        }
    }

    /// 4K at 150 % (primary) with a 1080p 100 % display to its right, slightly lower; physical px.
    #[test]
    fn mixed_dpi_150_percent() {
        let l = [
            d(0, 0, 0, 3840, 2160, 1500),
            d(1, 3840, 200, 1920, 1080, 1000),
        ];
        let (vw, vh) = (3840 + 1920, 2160);
        let hit = |id, nx, ny| {
            let (px, py) = to_pixel(&l, id, nx, ny).unwrap();
            let (ax, ay) = virtual_abs(&l, px, py);
            (win_pixel(ax, 0, vw), win_pixel(ay, 0, vh))
        };
        assert_eq!(hit(0, 0, 0), (0, 0));
        assert_eq!(
            hit(0, 32768, 32768),
            (1920, 1080),
            "centre of the 150 % display"
        );
        assert_eq!(hit(0, 65535, 65535), (3839, 2159));
        assert_eq!(hit(1, 0, 0), (3840, 200));
        assert_eq!(hit(1, 32768, 32768), (3840 + 960, 200 + 540));
        assert_eq!(hit(1, 65535, 65535), (5759, 1279));
        // every physical pixel of both displays is reachable through the whole chain
        for (id, x, w) in [(0u8, 0i64, 3840u64), (1, 3840, 1920)] {
            for p in 0..w {
                let n = ((p * 65535 + (w - 1) / 2) / (w - 1)) as u16;
                assert_eq!(hit(id, n, 0).0, x + p as i64, "display {id} px {p}");
            }
        }
    }

    #[test]
    fn uipi_decision() {
        const MEDIUM: u32 = 0x2000;
        const HIGH: u32 = 0x3000;
        const SYSTEM: u32 = 0x4000;
        assert!(!uipi_blocks(MEDIUM, Some(MEDIUM)));
        assert!(!uipi_blocks(MEDIUM, Some(0x1000)));
        assert!(uipi_blocks(MEDIUM, Some(HIGH)));
        assert!(uipi_blocks(MEDIUM, None));
        assert!(
            !uipi_blocks(HIGH, Some(HIGH)),
            "elevated host can drive elevated windows"
        );
        assert!(uipi_blocks(HIGH, Some(SYSTEM)));
    }

    #[test]
    fn reported_once_per_window() {
        let mut f = Foreground::default();
        let mut calls = 0;
        let mut blocked = |b| {
            calls += 1;
            b
        };
        assert!(f.changed_to(7, || blocked(true)));
        assert!(
            !f.changed_to(7, || blocked(true)),
            "same window: no re-check"
        );
        assert!(!f.changed_to(8, || blocked(false)));
        assert!(!f.changed_to(7, || blocked(true)), "already reported");
        assert!(!f.changed_to(0, || blocked(true)), "no foreground window");
        assert!(f.changed_to(9, || blocked(true)));
        assert_eq!(calls, 3);
    }
    #[test]
    fn desktop_and_folder_drops_pin_the_exact_root() {
        // Both Explorer and desktop surfaces can share the shell's process and GUI thread.
        for root in [11, 12, 13] {
            let pinned = DropWindow {
                root,
                pid: 100,
                tid: 200,
            };
            assert!(pinned.permits(Some(pinned), 999, false));
            assert!(pinned.permits(Some(pinned), root, true));
            assert!(!pinned.permits(Some(pinned), 999, true));
            assert!(!pinned.permits(
                Some(DropWindow {
                    root: 999,
                    ..pinned
                }),
                root,
                false
            ));
            assert!(!pinned.permits(Some(DropWindow { pid: 101, ..pinned }), root, true));
            assert!(!pinned.permits(None, root, false));
        }
    }
}
