//! L1 접속 기록: read-only view of the host audit log (`data/audit.jsonl`), newest first,
//! paged. The log holds no secrets (no OTP, screen, clipboard or typed text); source IPs are
//! in it but not shown here.

use std::collections::HashMap;

use eframe::egui::{self, Align2, Id, Rect, Ui, pos2, vec2};
use rc_core::{CloseReason, DeviceId, PathKind, Permissions};
use rc_store::book::Book;
use serde_json::Value;

use super::local_time;
use crate::design::widgets::{self as w, Icon, Kind, Kit};
use crate::design::{self as t};

pub const PAGE: usize = 20;
/// shortcut: only the newest records are read (the whole file is still verified); add an
/// offset reader if anyone needs older pages.
const MAX_RECORDS: usize = 5000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ev {
    SessionStart,
    SessionEnd,
    AuthOk,
    AuthFail,
    Allowed,
    Denied,
    Rate,
    Perm,
    Otp,
    Violation,
    PinAdded,
    DeviceNotSaved,
    PinRemoved,
    UnattendedOn,
    UnattendedOff,
    Access,
    DisplayAdd,
    DisplayRemove,
    SecureScreen,
    Desktop,
    CtrlAltDel,
    Other,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    pub ts_ms: u64,
    pub ev: Ev,
    pub peer: Option<String>,
    pub path: Option<PathKind>,
    pub perms: Option<Permissions>,
    pub reason: Option<CloseReason>,
    pub retry_ms: Option<u64>,
}

pub struct History {
    /// Newest first, or the verification error.
    pub items: Result<Vec<Item>, String>,
    pub page: usize,
}

impl History {
    pub fn load(paths: &rc_store::Paths) -> Self {
        let path = paths.data.join("audit.jsonl");
        let items = rc_store::AuditLog::read_recent(&path, MAX_RECORDS)
            .map(|recs| {
                let mut sessions = HashMap::new();
                let mut v: Vec<Item> = recs
                    .iter()
                    .map(|r| parse(r.ts_ms, &r.event, &mut sessions))
                    .collect();
                v.reverse();
                v
            })
            .map_err(|e| e.to_string());
        Self { items, page: 0 }
    }
}

fn field<T: serde::de::DeserializeOwned>(ev: &Value, k: &str) -> Option<T> {
    serde_json::from_value(ev.get(k)?.clone()).ok()
}

/// `sessions` maps a session id (as JSON text) to its peer fingerprint from SessionStart.
fn parse(ts_ms: u64, ev: &Value, sessions: &mut HashMap<String, String>) -> Item {
    let peer = field::<DeviceId>(ev, "peer").map(|d| d.fingerprint());
    let session = ev.get("session").map(Value::to_string);
    let ok = ev.get("ok").and_then(Value::as_bool);
    let flag = |k: &str| ev.get(k).and_then(Value::as_bool) == Some(true);
    let granted = ev.get("granted").map(|g| !g.is_null());
    let kind = match ev.get("type").and_then(Value::as_str) {
        Some("SessionStart") => Ev::SessionStart,
        Some("SessionEnd") => Ev::SessionEnd,
        Some("AuthAttempt") if ok == Some(true) => Ev::AuthOk,
        Some("AuthAttempt") => Ev::AuthFail,
        Some("Consent") if granted == Some(true) => Ev::Allowed,
        Some("Consent") => Ev::Denied,
        Some("RateLimited") => Ev::Rate,
        Some("PermissionChange") => Ev::Perm,
        Some("OtpRotated") => Ev::Otp,
        Some("ProtocolViolation") => Ev::Violation,
        Some("PinAdded") => Ev::PinAdded,
        Some("AdmissionWriteReverted") => Ev::DeviceNotSaved,
        Some("PinRemoved") => Ev::PinRemoved,
        Some("UnattendedChanged") if flag("enabled") => Ev::UnattendedOn,
        Some("UnattendedChanged") => Ev::UnattendedOff,
        Some("AccessChanged") | Some("TailnetRulesChanged") => Ev::Access,
        // B11-TAILACL: an app key bound to / forgotten for a tailnet device
        Some("TailnetKeyBound") | Some("TailnetKeyForgotten") => Ev::Access,
        // B11-TAILACL: let in by a Tailscale rule (no OTP)
        Some("TailnetAdmitted") => Ev::AuthOk,
        Some("VirtualDisplay") if flag("install") => Ev::DisplayAdd,
        Some("VirtualDisplay") => Ev::DisplayRemove,
        Some("DesktopSwitch") if flag("secure") => Ev::SecureScreen,
        Some("DesktopSwitch") => Ev::Desktop,
        Some("SecureAttention") => Ev::CtrlAltDel,
        _ => Ev::Other,
    };
    if let (Ev::SessionStart, Some(s), Some(p)) = (kind, &session, &peer) {
        sessions.insert(s.clone(), p.clone());
    }
    let peer = peer.or_else(|| session.and_then(|s| sessions.get(&s).cloned()));
    let perms = field(ev, "permissions").or_else(|| {
        // Consent: the granted set, else what was asked for
        field::<Option<Permissions>>(ev, "granted")
            .flatten()
            .or_else(|| field(ev, "requested"))
    });
    Item {
        ts_ms,
        ev: kind,
        peer,
        path: field(ev, "path"),
        perms,
        reason: field(ev, "reason"),
        retry_ms: ev.get("retry_after_ms").and_then(Value::as_u64),
    }
}

fn ev_text(k: &Kit, e: Ev) -> &'static str {
    let s = k.s;
    match e {
        Ev::SessionStart => s.ev_session_start,
        Ev::SessionEnd => s.ev_session_end,
        Ev::AuthOk => s.ev_auth_ok,
        Ev::AuthFail => s.ev_auth_fail,
        Ev::Allowed => s.ev_allowed,
        Ev::Denied => s.ev_denied,
        Ev::Rate => s.ev_rate,
        Ev::Perm => s.ev_perm,
        Ev::Otp => s.ev_otp,
        Ev::Violation => s.ev_violation,
        Ev::PinAdded => s.ev_pin_added,
        Ev::DeviceNotSaved => s.ev_device_not_saved,
        Ev::PinRemoved => s.ev_pin_removed,
        Ev::UnattendedOn => s.ev_unat_on,
        Ev::UnattendedOff => s.ev_unat_off,
        Ev::Access => s.ev_access,
        Ev::DisplayAdd => s.ev_vd_add,
        Ev::DisplayRemove => s.ev_vd_remove,
        Ev::SecureScreen => s.ev_secure_screen,
        Ev::Desktop => s.ev_desktop,
        Ev::CtrlAltDel => s.ev_ctrl_alt_del,
        Ev::Other => s.ev_other,
    }
}

/// View (and control), then each clipboard / file direction that was granted.
fn perms_text(k: &Kit, p: Permissions) -> String {
    let base = if p.contains(Permissions::INPUT) {
        k.s.banner_view_control
    } else {
        k.s.banner_view
    };
    let data = [
        (Permissions::CLIP_HOST_TO_VIEWER, k.s.perm_clip_send),
        (Permissions::CLIP_VIEWER_TO_HOST, k.s.perm_clip_recv),
        (Permissions::FILE_VIEWER_TO_HOST, k.s.perm_file_recv),
        (Permissions::FILE_HOST_TO_VIEWER, k.s.perm_file_send),
        (Permissions::AUDIO, k.s.sound.label),
    ];
    std::iter::once(base)
        .chain(
            data.into_iter()
                .filter(|(b, _)| p.contains(*b))
                .map(|d| d.1),
        )
        .collect::<Vec<_>>()
        .join(" · ")
}

/// (title, detail) for one row.
fn row_text(k: &Kit, it: &Item, book: Option<&Book>) -> (String, String) {
    let who = it
        .peer
        .as_deref()
        .map(|fp| match book.and_then(|b| b.label_for(None, Some(fp))) {
            Some(l) => (super::clean_label(l, 40), Some(fp)),
            None => (fp.to_owned(), None),
        });
    let mut title = ev_text(k, it.ev).to_owned();
    let mut detail = Vec::new();
    match (&who, it.ev) {
        (Some((name, fp)), _) => {
            title = format!("{title} · {name}");
            if let Some(fp) = fp {
                detail.push(format!("{} {fp}", k.s.fingerprint));
            }
        }
        (
            None,
            Ev::Otp
            | Ev::UnattendedOn
            | Ev::UnattendedOff
            | Ev::DisplayAdd
            | Ev::DisplayRemove
            | Ev::Other,
        ) => {}
        (None, _) => title = format!("{title} · {}", k.s.unknown_device),
    }
    if let Some(p) = it.path {
        detail.push(k.s.path(p).to_owned());
    }
    if let Some(p) = it.perms {
        detail.push(perms_text(k, p));
    }
    if let Some(r) = it.reason {
        detail.push((k.s.close_reason)(r).to_owned());
    }
    if let Some(ms) = it.retry_ms {
        detail.push((k.s.retry_after)(ms.div_ceil(1000)));
    }
    (title, detail.join(" · "))
}

pub fn show(ui: &mut Ui, k: &mut Kit, h: &mut History, book: Option<&Book>) {
    let full = ui.max_rect();
    let pad = t::page_gutter(full.width());
    let inset = t::card_inset(full.width());
    let x = full.min.x + pad;
    let right = full.max.x - pad;
    let p = k.p;
    let (n, pages) = match &h.items {
        Ok(v) => (v.len(), v.len().div_ceil(PAGE).max(1)),
        Err(_) => (0, 1),
    };
    h.page = h.page.min(pages - 1);
    let start = h.page * PAGE;
    let shown = n.saturating_sub(start).min(PAGE);
    let card_h = if shown == 0 {
        96.0
    } else {
        shown as f32 * t::HISTORY_ROW_H + 16.0
    };
    let pager = pages > 1;
    let note_top = 60.0;
    let note = w::wrapped(
        ui.painter(),
        k.s.history_note,
        t::helper(),
        p.text_secondary,
        right - x,
    );
    let card_top = note_top + note.size().y + t::GROUP_GAP;
    let total = card_top + card_h + if pager { 64.0 } else { 0.0 } + t::SP24;
    egui::ScrollArea::vertical()
        .id_salt("history_scroll")
        .show(ui, |ui| {
            let (area, _) = ui.allocate_exact_size(
                vec2(full.width(), total.max(full.height())),
                egui::Sense::hover(),
            );
            let y0 = area.min.y;
            let painter = ui.painter().clone();
            painter.text(
                pos2(x, y0 + t::PAGE_TITLE_TOP),
                Align2::LEFT_TOP,
                k.s.nav_history,
                t::title(),
                p.text_primary,
            );
            painter.galley(pos2(x, y0 + note_top), note, p.text_secondary);
            let card =
                Rect::from_min_max(pos2(x, y0 + card_top), pos2(right, y0 + card_top + card_h));
            w::card(&painter, card, k, t::R_CARD);
            let cx = card.min.x + inset;
            let cr = card.max.x - inset;
            let items = match &h.items {
                Err(e) => {
                    w::draw_icon(
                        &painter,
                        Icon::Warning,
                        Rect::from_min_size(pos2(cx, card.min.y + 26.0), vec2(16.0, 16.0)),
                        p.danger,
                        0.0,
                    );
                    painter.text(
                        pos2(cx + 26.0, card.min.y + 24.0),
                        Align2::LEFT_TOP,
                        k.s.history_corrupt,
                        t::body_semibold(),
                        p.danger,
                    );
                    let body = (k.s.history_corrupt_body)(e);
                    w::paragraph(
                        &painter,
                        pos2(cx + 26.0, card.min.y + 48.0),
                        &body,
                        t::helper(),
                        p.text_secondary,
                        cr - cx - 26.0,
                    );
                    label_node(
                        ui,
                        k,
                        card,
                        "corrupt",
                        &format!("{}. {body}", k.s.history_corrupt),
                    );
                    return;
                }
                Ok(v) => v,
            };
            if items.is_empty() {
                painter.text(
                    pos2(cx, card.min.y + 36.0),
                    Align2::LEFT_TOP,
                    k.s.history_empty,
                    t::body(),
                    p.text_secondary,
                );
                label_node(ui, k, card, "empty", k.s.history_empty);
                return;
            }
            let mut y = card.min.y + 8.0;
            for (i, it) in items[start..start + shown].iter().enumerate() {
                let (title, detail) = row_text(k, it, book);
                let when = local_time(it.ts_ms);
                let dot = match it.ev {
                    Ev::SessionStart | Ev::AuthOk | Ev::Allowed => p.success,
                    Ev::AuthFail | Ev::Rate | Ev::Violation => p.danger,
                    Ev::Denied => p.warning,
                    _ => p.text_tertiary,
                };
                let ty = if detail.is_empty() {
                    y + t::HISTORY_ROW_H / 2.0
                } else {
                    y + 20.0
                };
                painter.circle_filled(pos2(cx + t::STATUS_DOT_R, ty), t::STATUS_DOT_R, dot);
                let tw = w::text_width(ui, &when, t::stat());
                painter.text(
                    pos2(cr, ty),
                    Align2::RIGHT_CENTER,
                    &when,
                    t::stat(),
                    p.text_secondary,
                );
                let clip = painter.with_clip_rect(Rect::from_min_max(
                    pos2(cx, y),
                    pos2(cr - tw - 12.0, y + t::HISTORY_ROW_H),
                ));
                clip.text(
                    pos2(cx + 18.0, ty),
                    Align2::LEFT_CENTER,
                    &title,
                    t::body_medium(),
                    p.text_primary,
                );
                let clip = painter.with_clip_rect(Rect::from_min_max(
                    pos2(cx, y),
                    pos2(cr, y + t::HISTORY_ROW_H),
                ));
                clip.text(
                    pos2(cx + 18.0, y + 39.0),
                    Align2::LEFT_CENTER,
                    &detail,
                    t::helper(),
                    p.text_secondary,
                );
                let row = Rect::from_min_max(pos2(cx, y), pos2(cr, y + t::HISTORY_ROW_H));
                label_node(
                    ui,
                    k,
                    row,
                    &format!("r{i}"),
                    &format!("{title}, {detail}, {when}"),
                );
                if i + 1 < shown {
                    w::hline(&painter, cx + 18.0, cr, y + t::HISTORY_ROW_H, &p);
                }
                y += t::HISTORY_ROW_H;
            }
            if pager {
                let py = card.max.y + 16.0;
                let txt = (k.s.page_of)(h.page + 1, pages);
                let bw = 96.0;
                let mid = (x + right) / 2.0;
                let tw = w::text_width(ui, &txt, t::stat()).max(48.0);
                painter.text(
                    pos2(mid, py + 18.0),
                    Align2::CENTER_CENTER,
                    &txt,
                    t::stat(),
                    p.text_secondary,
                );
                let tr = Rect::from_center_size(pos2(mid, py + 18.0), vec2(tw, 18.0));
                label_node(ui, k, tr, "page", &txt);
                let pr = Rect::from_min_size(
                    pos2(mid - tw / 2.0 - 12.0 - bw, py),
                    vec2(bw, t::BUTTON_H),
                );
                let nr =
                    Rect::from_min_size(pos2(mid + tw / 2.0 + 12.0, py), vec2(bw, t::BUTTON_H));
                if w::button(
                    ui,
                    k,
                    Id::unique("hist_prev"),
                    pr,
                    k.s.prev,
                    Kind::Canvas,
                    h.page > 0,
                    None,
                )
                .clicked()
                {
                    h.page -= 1;
                }
                if w::button(
                    ui,
                    k,
                    Id::unique("hist_next"),
                    nr,
                    k.s.next,
                    Kind::Canvas,
                    h.page + 1 < pages,
                    None,
                )
                .clicked()
                {
                    h.page += 1;
                }
            }
        });
}

fn label_node(ui: &Ui, k: &Kit, rect: Rect, id: &str, text: &str) {
    let resp = ui.interact(rect, Id::unique(("hist_label", id)), egui::Sense::hover());
    w::a11y(&resp, k, || {
        egui::WidgetInfo::labeled(egui::Role::Label, true, text)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn session_end_gets_peer_from_start() {
        let mut m = HashMap::new();
        let peer = DeviceId([3; 32]);
        let sid = [1u8; 16];
        let start = json!({"type": "SessionStart", "session": sid, "peer": peer,
            "permissions": Permissions::VIEW, "path": "Relay"});
        let end = json!({"type": "SessionEnd", "session": sid, "reason": "Kicked"});
        let a = parse(1, &start, &mut m);
        let b = parse(2, &end, &mut m);
        assert_eq!(a.ev, Ev::SessionStart);
        assert_eq!(a.path, Some(PathKind::Relay));
        assert_eq!(a.perms, Some(Permissions::VIEW));
        assert_eq!(b.peer.as_deref(), Some(peer.fingerprint().as_str()));
        assert_eq!(b.reason, Some(CloseReason::Kicked));
        let deny = json!({"type": "Consent", "peer": peer, "requested": Permissions::VIEW, "granted": null});
        assert_eq!(parse(3, &deny, &mut m).ev, Ev::Denied);
    }

    #[test]
    fn local_changes_have_their_own_rows() {
        let mut m = HashMap::new();
        let peer = DeviceId([3; 32]);
        let sid = [1u8; 16];
        let cases = [
            (
                json!({"type": "PinAdded", "peer": peer, "label": "x"}),
                Ev::PinAdded,
            ),
            (
                json!({"type": "AdmissionWriteReverted", "peer": peer, "node_id": "n1"}),
                Ev::DeviceNotSaved,
            ),
            (json!({"type": "PinRemoved", "peer": peer}), Ev::PinRemoved),
            (
                json!({"type": "UnattendedChanged", "enabled": true}),
                Ev::UnattendedOn,
            ),
            (
                json!({"type": "UnattendedChanged", "enabled": false}),
                Ev::UnattendedOff,
            ),
            (
                json!({"type": "AccessChanged", "peer": peer, "permissions": Permissions::VIEW,
                "secure_desktop": false, "tailnet_login": null, "tailnet_no_password": false}),
                Ev::Access,
            ),
            (
                json!({"type": "TailnetRulesChanged", "rules": {}}),
                Ev::Access,
            ),
            (
                json!({"type": "TailnetKeyBound", "node_id": "n1", "key": peer}),
                Ev::Access,
            ),
            (
                json!({"type": "TailnetKeyForgotten", "node_id": "n1", "key": peer}),
                Ev::Access,
            ),
            (
                json!({"type": "TailnetAdmitted", "peer": peer, "node_id": "n1", "login": "a@b"}),
                Ev::AuthOk,
            ),
            (
                json!({"type": "VirtualDisplay", "install": true}),
                Ev::DisplayAdd,
            ),
            (
                json!({"type": "VirtualDisplay", "install": false}),
                Ev::DisplayRemove,
            ),
            (
                json!({"type": "DesktopSwitch", "session": sid, "secure": true}),
                Ev::SecureScreen,
            ),
            (
                json!({"type": "DesktopSwitch", "session": sid, "secure": false}),
                Ev::Desktop,
            ),
            (
                json!({"type": "SecureAttention", "session": sid}),
                Ev::CtrlAltDel,
            ),
        ];
        for (ev, want) in cases {
            assert_eq!(parse(1, &ev, &mut m).ev, want, "{ev}");
        }
        assert_eq!(crate::i18n::EN.ev_device_not_saved, "Device not saved");
        for lang in crate::i18n::Lang::ALL.into_iter().skip(1) {
            let label = crate::i18n::s(lang).ev_device_not_saved;
            assert!(!label.is_empty() && label != "Device not saved", "{lang:?}");
        }
    }

    #[test]
    fn grants_name_clipboard_and_files() {
        let mut motion = crate::motion::MotionDriver::new(crate::motion::MotionPref::Off);
        let k = Kit {
            p: crate::design::LIGHT,
            dark: false,
            s: &crate::i18n::EN,
            m: &mut motion,
            keyboard_focus: false,
            interactive: true,
        };
        let p =
            Permissions::VIEW | Permissions::CLIP_VIEWER_TO_HOST | Permissions::FILE_HOST_TO_VIEWER;
        assert_eq!(
            perms_text(&k, p),
            "Viewing · Receive their clipboard · Send files"
        );
        assert_eq!(
            perms_text(&k, Permissions::VIEW | Permissions::INPUT),
            "Viewing & control"
        );
    }
}
