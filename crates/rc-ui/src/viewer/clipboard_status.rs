use super::ui::{Action, Chrome, Model, bytes};
use crate::design as t;
use eframe::egui::{self, Align2, Area, Id, Order, RichText};
use rc_core::{ClipboardFileFailure, ClipboardFileStatus, DataDirection, TransferState};
use std::time::Duration;

const RESULT_SECONDS: f64 = 5.0;

pub(super) fn show(
    chrome: &Chrome,
    ctx: &egui::Context,
    model: &Model,
    now: f64,
    actions: &mut Vec<Action>,
) {
    let mut visible = model
        .clip_transfers
        .iter()
        .flatten()
        .filter_map(|(status, at)| {
            if status.state.is_final() {
                let left = RESULT_SECONDS - (now - at);
                if left <= 0.0 {
                    return None;
                }
                ctx.request_repaint_after(Duration::from_secs_f64(left));
            }
            Some(status)
        })
        .peekable();
    if visible.peek().is_none() {
        return;
    }
    Area::new(Id::unique("viewer-clipboard-progress"))
        .order(Order::Foreground)
        .anchor(Align2::LEFT_BOTTOM, [12.0, -16.0])
        .show(ctx, |ui| {
            chrome.surface(t::R_CARD).show(ui, |ui| {
                chrome.style_buttons(ui);
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.set_width((ctx.content_rect().width() - 48.0).clamp(120.0, 280.0));
                for (index, status) in visible.enumerate() {
                    if index != 0 {
                        ui.add_space(12.0);
                    }
                    row(chrome, ui, status, actions);
                }
            });
        });
}

fn row(
    chrome: &Chrome,
    ui: &mut egui::Ui,
    status: &ClipboardFileStatus,
    actions: &mut Vec<Action>,
) {
    let s = chrome.s;
    let direction = match (status.direction, status.state.is_final()) {
        (DataDirection::ViewerToHost, false) => s.clipboard_sending,
        (DataDirection::HostToViewer, false) => s.clipboard_receiving,
        (DataDirection::ViewerToHost, true) => s.to_remote,
        (DataDirection::HostToViewer, true) => s.from_remote,
    };
    let title = format!(
        "{} · {} · {direction}",
        s.clipboard,
        (s.clipboard_items)(status.roots)
    );
    let title = RichText::new(title)
        .font(t::body_medium())
        .color(chrome.p.chrome_text);
    if status.state.is_final() {
        ui.label(title);
        ui.add_space(4.0);
        let result = match (status.state, status.failure, status.direction) {
            (_, Some(ClipboardFileFailure::ClipboardChanged), _) => s.clipboard_changed,
            (_, Some(ClipboardFileFailure::Publish), _) => s.clipboard_publish_failed,
            (TransferState::Failed, _, _) => s.clipboard_transfer_failed,
            (TransferState::Done, _, DataDirection::HostToViewer) => s.clipboard_ready,
            (TransferState::Done, _, DataDirection::ViewerToHost) => s.clipboard_sent,
            _ => (s.transfer_state)(status.state),
        };
        ui.label(
            RichText::new(result)
                .font(t::helper())
                .color(chrome.p.chrome_text_secondary),
        );
        return;
    }

    let pct = status
        .done
        .saturating_mul(100)
        .checked_div(status.bytes)
        .unwrap_or(100)
        .min(100);
    let remaining = (s.clipboard_remaining)(bytes(status.bytes.saturating_sub(status.done)));
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let cancel_w = t::widgets::text_width(ui, s.cancel, t::body_medium())
            + ui.spacing().button_padding.x * 2.0;
        ui.vertical(|ui| {
            ui.set_width(ui.available_width() - cancel_w - 8.0);
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.label(title);
            ui.label(
                RichText::new(format!("{pct}% · {remaining}"))
                    .font(t::helper())
                    .color(chrome.p.chrome_text_secondary),
            );
        });
        if chrome.transfer_cancel(ui) {
            actions.push(Action::CancelClipboardFiles {
                direction: status.direction,
                seq: status.seq,
            });
        }
    });
    ui.add_space(6.0);
    chrome.transfer_progress(ui, pct);
}
