//! Pure parts of the DXGI backend (re-create schedule, desktop names, rotation), built on every OS so
//! their tests run on Linux CI. Owner: M3-WIN.
#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::time::Duration;

/// Not recovered within this (outside a secure desktop) = the capture really failed.
pub(crate) const GIVE_UP: Duration = Duration::from_secs(10);
/// Desktop check cadence while a secure desktop owns input: resume within ~1/4 s of its end.
pub(crate) const SECURE_POLL: Duration = Duration::from_millis(250);

/// Delay before re-create attempt `failures + 1`: at once, then 50 ms doubling up to 500 ms.
pub(crate) fn retry_delay(failures: u32) -> Duration {
    if failures == 0 {
        return Duration::ZERO;
    }
    (Duration::from_millis(25) * (1 << failures.min(5))).min(Duration::from_millis(500))
}

/// The user's desktop is "Default". Winlogon (UAC prompt, Ctrl+Alt+Del, lock screen), the
/// screen saver, or an input desktop this process may not open (`None`) are not.
pub(crate) fn is_user_desktop(name: Option<&str>) -> bool {
    name.is_some_and(|n| n.eq_ignore_ascii_case("Default"))
}

/// B6-SECDESK: what a capture/input thread does about the input desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeskStep {
    /// The thread is on the input desktop: carry on.
    Stay,
    /// Move the thread onto the input desktop (then re-create DXGI objects).
    Switch,
    /// A secure desktop this process may not use: pause until the user's desktop is back.
    Pause,
}

/// `input` = input desktop name (None = this process may not open it), `current` = the calling
/// thread's desktop, `follow` = the SYSTEM agent may use the secure desktop for this session.
/// Without `follow` a thread only ever goes back to the user's desktop (fail closed).
pub(crate) fn desk_step(input: Option<&str>, current: Option<&str>, follow: bool) -> DeskStep {
    match (input, current) {
        (None, _) => DeskStep::Pause,
        (Some(i), _) if !follow && !is_user_desktop(Some(i)) => DeskStep::Pause,
        (Some(i), Some(c)) if !c.eq_ignore_ascii_case(i) => DeskStep::Switch,
        (Some(_), None) if follow => DeskStep::Switch,
        _ => DeskStep::Stay,
    }
}

/// Clockwise rotation from the duplicated (scan-out) texture to the desktop as the user sees it.
/// DXGI_MODE_ROTATION_ROTATE90 = `R90` (same mapping as Chromium's DXGI capturer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rot {
    R0,
    R90,
    R180,
    R270,
}

pub(crate) fn rotated((w, h): (u32, u32), r: Rot) -> (u32, u32) {
    match r {
        Rot::R0 | Rot::R180 => (w, h),
        Rot::R90 | Rot::R270 => (h, w),
    }
}

/// BGRA `src` (`w` x `h`, `pitch` bytes per row) rotated into `dst` (tight rows of the rotated size).
pub(crate) fn rotate_into(src: &[u8], pitch: usize, (w, h): (u32, u32), r: Rot, dst: &mut [u8]) {
    let (w, h) = (w as usize, h as usize);
    let row = w * 4;
    if r == Rot::R0 {
        for y in 0..h {
            dst[y * row..][..row].copy_from_slice(&src[y * pitch..][..row]);
        }
        return;
    }
    let dw = rotated((w as u32, h as u32), r).0 as usize;
    for y in 0..h {
        let line = &src[y * pitch..][..row];
        for x in 0..w {
            let (dx, dy) = match r {
                Rot::R0 => (x, y),
                Rot::R90 => (h - 1 - y, x),
                Rot::R180 => (w - 1 - x, h - 1 - y),
                Rot::R270 => (y, w - 1 - x),
            };
            dst[(dy * dw + dx) * 4..][..4].copy_from_slice(&line[x * 4..][..4]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_schedule() {
        let ms: Vec<u128> = (0..8).map(|f| retry_delay(f).as_millis()).collect();
        assert_eq!(ms, [0, 50, 100, 200, 400, 500, 500, 500]);
        assert_eq!(retry_delay(u32::MAX), Duration::from_millis(500));
        // the schedule reaches GIVE_UP after a bounded number of attempts
        let mut t = Duration::ZERO;
        let mut n = 0;
        while t < GIVE_UP {
            t += retry_delay(n);
            n += 1;
        }
        assert!(n < 30, "{n} attempts");
    }

    #[test]
    fn desktop_names() {
        assert!(is_user_desktop(Some("Default")));
        assert!(is_user_desktop(Some("default")));
        for secure in [Some("Winlogon"), Some("Screen-saver"), Some(""), None] {
            assert!(!is_user_desktop(secure), "{secure:?}");
        }
    }

    #[test]
    fn desktop_follow_state_machine() {
        use DeskStep::*;
        let (d, w) = (Some("Default"), Some("Winlogon"));
        // user-mode host (never follows): today's pause on any secure or unreadable desktop
        assert_eq!(desk_step(d, d, false), Stay);
        assert_eq!(desk_step(d, None, false), Stay);
        assert_eq!(desk_step(w, d, false), Pause);
        assert_eq!(desk_step(None, d, false), Pause);
        assert_eq!(desk_step(Some("Screen-saver"), d, false), Pause);
        // SYSTEM agent, session allowed: lock / UAC / sign-in screen and back
        assert_eq!(desk_step(w, d, true), Switch);
        assert_eq!(desk_step(w, w, true), Stay);
        assert_eq!(desk_step(Some("winlogon"), w, true), Stay);
        assert_eq!(desk_step(d, w, true), Switch);
        assert_eq!(desk_step(w, None, true), Switch);
        assert_eq!(
            desk_step(None, w, true),
            Pause,
            "unreadable input desktop never followed"
        );
        // allowance ends while the thread sits on Winlogon: back to Default only, never stay
        assert_eq!(desk_step(w, w, false), Pause);
        assert_eq!(desk_step(d, w, false), Switch);
    }

    /// 3x2 image whose pixel (x, y) is [x, y, 0, 0xff], rows padded to 16 bytes.
    fn src() -> Vec<u8> {
        let mut v = vec![0xee; 16 * 2];
        for y in 0..2 {
            for x in 0..3 {
                v[y * 16 + x * 4..][..4].copy_from_slice(&[x as u8, y as u8, 0, 0xff]);
            }
        }
        v
    }

    fn at(img: &[u8], w: usize, x: usize, y: usize) -> (u8, u8) {
        (img[(y * w + x) * 4], img[(y * w + x) * 4 + 1])
    }

    #[test]
    fn rotations() {
        let s = src();
        for (r, (dw, dh), corners) in [
            // dst top-left, top-right, bottom-left come from these src pixels
            (Rot::R0, (3, 2), [(0, 0), (2, 0), (0, 1)]),
            (Rot::R90, (2, 3), [(0, 1), (0, 0), (2, 1)]),
            (Rot::R180, (3, 2), [(2, 1), (0, 1), (2, 0)]),
            (Rot::R270, (2, 3), [(2, 0), (2, 1), (0, 0)]),
        ] {
            assert_eq!(rotated((3, 2), r), (dw, dh));
            let mut d = vec![0; (dw * dh * 4) as usize];
            rotate_into(&s, 16, (3, 2), r, &mut d);
            let (dw, dh) = (dw as usize, dh as usize);
            let got = [
                at(&d, dw, 0, 0),
                at(&d, dw, dw - 1, 0),
                at(&d, dw, 0, dh - 1),
            ];
            assert_eq!(got, corners, "{r:?}");
            assert!(d.chunks(4).all(|p| p[3] == 0xff), "{r:?}: padding copied");
        }
    }
}
