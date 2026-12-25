use super::geometry::{Scrollbar, VideoRect};
use eframe::egui;
use std::time::Duration;

const LINGER: f64 = 1.0;
const FADE: f64 = 0.18;

pub(super) fn presentation(
    last_active: Option<f64>,
    now: f64,
    ease: bool,
) -> (f32, Option<Duration>) {
    let Some(last_active) = last_active else {
        return (0.0, None);
    };
    let elapsed = (now - last_active).max(0.0);
    if elapsed < LINGER {
        return (1.0, Some(Duration::from_secs_f64(LINGER - elapsed)));
    }
    if ease && elapsed < LINGER + FADE {
        let alpha = 1.0 - (elapsed - LINGER) / FADE;
        return (alpha as f32, Some(Duration::from_millis(16)));
    }
    (0.0, None)
}

pub(super) fn grab(
    bars: [Option<Scrollbar>; 2],
    point: (f64, f64),
    opacity: f32,
) -> Option<(Scrollbar, f64)> {
    if opacity <= 0.0 {
        return None;
    }
    bars.into_iter()
        .flatten()
        .find_map(|bar| Some((bar, bar.grab(point)?)))
}

pub(super) fn paint(
    ctx: &egui::Context,
    bars: [Option<Scrollbar>; 2],
    scale: f32,
    opacity: f32,
    color: egui::Color32,
) {
    if opacity <= 0.0 {
        return;
    }
    let painter = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Middle,
        egui::Id::unique("viewer-scrollbars"),
    ));
    let to_points = |r: VideoRect| {
        egui::Rect::from_min_size(
            egui::pos2(r.x as f32 / scale, r.y as f32 / scale),
            egui::vec2(r.w as f32 / scale, r.h as f32 / scale),
        )
    };
    for bar in bars.into_iter().flatten() {
        painter.rect_filled(to_points(bar.thumb), 3.0, color.gamma_multiply(opacity));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::viewer::geometry::{Zoom, pan_limits, panned_rect, to_remote};

    #[test]
    fn hidden_thumbs_leave_the_remote_edges_clickable() {
        let win = (641, 479);
        let frame = (1920, 1080);
        let offset = pan_limits(win, frame);
        let bars = std::array::from_fn(|i| Scrollbar::new(i, win, offset[i], offset[i], 1.0));
        let visible = presentation(Some(0.0), 0.8, true).0;
        let fading = presentation(Some(0.0), 1.1, true).0;
        let hidden = presentation(Some(0.0), 1.2, true).0;
        assert!(fading > 0.0 && fading < visible);
        assert_eq!(presentation(Some(0.0), 1.0, false), (0.0, None));
        let thumb = bars[1].unwrap().thumb;
        let in_thumb = (thumb.x + thumb.w / 2.0, thumb.y + thumb.h / 2.0);
        assert!(grab(bars, in_thumb, visible).is_some());
        assert!(grab(bars, in_thumb, hidden).is_none());
        assert!(grab(bars, (in_thumb.0, 15.0), visible).is_none());
        let last_pixel = (f64::from(win.0 - 1), f64::from(win.1 - 1));
        assert!(grab(bars, last_pixel, hidden).is_none());
        let rect = panned_rect(win, frame, Zoom::Actual, offset);
        assert_eq!(
            to_remote(last_pixel, rect, win, frame),
            Some((65535, 65535))
        );
    }
}
