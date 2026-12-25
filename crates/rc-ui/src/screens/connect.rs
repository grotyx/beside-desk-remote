//! C1 connect sheet: confirm the target, enter the OTP, then `launch_viewer`.
//! The viewer process (C2 progress, V1) takes over from there.
//! M4-UNAT: a host this viewer remembers (device ID known) also offers its unattended password.

use eframe::egui::{self, Align2, Id, Key, Rect, TextEdit, Ui, pos2, vec2};
use rc_core::{ConnectRequest, DeviceId, Permissions};
use zeroize::Zeroizing;

use super::{Modal, clean_label, modal};
use crate::design::widgets::{self as w, Kind, Kit};
use crate::design::{self as t};

pub struct ConnectSheet {
    pub modal: Modal,
    body: Body,
}

struct Body {
    target: String,
    otp: Zeroizing<String>,
    error: Option<String>,
    focus: bool,
    /// The address book / recents saw this target grant a session (or its key is remembered):
    /// the help says an empty OTP may work (Pinned).
    remembered: bool,
    /// The host's device ID this viewer remembers: unattended is offered only then.
    expect: Option<DeviceId>,
    /// The field holds the host's unattended password instead of the OTP.
    unattended: bool,
    sound: bool,
}

pub enum ConnectOut {
    Cancel,
    Submit,
}

impl ConnectSheet {
    pub fn new(target: String, remembered: bool, expect: Option<DeviceId>) -> Self {
        Self {
            modal: Modal::new("connect", 300.0),
            body: Body {
                target,
                otp: otp_buf(),
                error: None,
                focus: true,
                remembered,
                expect,
                unattended: false,
                sound: false,
            },
        }
    }

    /// Wipes the typed code and closes (motion only follows).
    pub fn close(&mut self) {
        self.modal.open = false;
        self.body.otp = otp_buf();
    }

    /// The request to hand to `launch_viewer`. OTP: only spaces and hyphens removed; empty = try
    /// without (B11-TAILACL: Pinned if the viewer remembers the host key, the host's Tailscale
    /// rule over the tailnet); a host that needs one sends the user back here.
    /// Unattended: the password exactly as typed, with the remembered device ID.
    pub fn request(&self, label: &str) -> ConnectRequest {
        let b = &self.body;
        ConnectRequest {
            target: b.target.clone(),
            otp: Zeroizing::new(if b.unattended {
                b.otp.to_string()
            } else {
                normalize_otp(&b.otp)
            }),
            want: Permissions::VIEW
                | Permissions::INPUT
                | if b.sound {
                    Permissions::AUDIO
                } else {
                    Permissions::empty()
                },
            label: label.to_owned(),
            unattended: b.unattended,
            expect: b.expect.filter(|_| b.unattended),
            tailnet_rule_only: false,
        }
    }

    pub fn set_error(&mut self, e: String) {
        self.body.error = Some(e);
    }
}

/// Room for `char_limit(PW_MAX_CHARS)` × 4-byte chars, so typing never reallocates and leaves
/// an unzeroized copy behind.
fn otp_buf() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(PW_MAX_CHARS * 4))
}

const OTP_MAX_CHARS: usize = 32;
/// The host accepts unattended passwords up to 128 bytes (rc-auth); longer ones fail there.
const PW_MAX_CHARS: usize = 128;

fn normalize_otp(s: &str) -> String {
    s.chars().filter(|c| *c != ' ' && *c != '-').collect()
}

/// Empty (try without) or 8 digits.
fn otp_ok(s: &str) -> bool {
    let n = normalize_otp(s);
    n.is_empty() || (n.len() == 8 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Returns (still visible, action).
pub fn show(ui: &mut Ui, k: &mut Kit, sheet: &mut ConnectSheet) -> (bool, Option<ConnectOut>) {
    let mut out = None;
    if sheet.modal.open && ui.input(|i| i.key_pressed(Key::Escape)) {
        out = Some(ConnectOut::Cancel);
    }
    let body = &mut sheet.body;
    let visible = modal(ui, k, &mut sheet.modal, 520.0, |ui, k, rect| {
        let (h, o) = draw(ui, k, body, rect);
        if out.is_none() {
            out = o;
        }
        h
    });
    (visible, out)
}

fn draw(ui: &mut Ui, k: &mut Kit, b: &mut Body, rect: Rect) -> (f32, Option<ConnectOut>) {
    let p = k.p;
    let painter = ui.painter().clone();
    let pad = t::DIALOG_INSET;
    let x = rect.min.x + pad;
    let right = rect.max.x - pad;
    let mut y = rect.min.y + pad;
    let mut out = None;

    let title = (k.s.connect_to)(&clean_label(&b.target, 40));
    let tr = painter.text(
        pos2(x, y),
        Align2::LEFT_TOP,
        &title,
        t::section(),
        p.text_primary,
    );
    let tresp = ui.interact(
        tr,
        Id::unique("connect_title"),
        egui::Sense::focusable_noninteractive(),
    );
    w::a11y(&tresp, k, || {
        egui::WidgetInfo::labeled(egui::Role::Heading, true, &title)
    });
    y += 24.0 + 20.0;

    if b.expect.is_some() {
        let row = Rect::from_min_size(pos2(x, y), vec2(right - x, 32.0));
        w::text_fit(
            &painter,
            pos2(x, row.center().y),
            Align2::LEFT_CENTER,
            k.s.use_unattended,
            t::body(),
            p.text_primary,
            right - x - 48.0,
        );
        let was = b.unattended;
        w::toggle(
            ui,
            k,
            Id::unique("connect_unattended"),
            row,
            &mut b.unattended,
            true,
            k.s.use_unattended,
        );
        if was != b.unattended {
            // never send a typed OTP as the password or the other way round
            b.otp = otp_buf();
            b.error = None;
            b.focus = true;
        }
        y += 32.0 + 14.0;
    }

    if !b.unattended {
        let row = Rect::from_min_size(pos2(x, y), vec2(right - x, 32.0));
        w::text_fit(
            &painter,
            pos2(x, row.center().y),
            Align2::LEFT_CENTER,
            k.s.sound.request,
            t::body(),
            p.text_primary,
            right - x - 48.0,
        );
        w::toggle(
            ui,
            k,
            Id::unique("connect_sound"),
            row,
            &mut b.sound,
            true,
            k.s.sound.request,
        );
        y += 42.0;
    }

    let field_label = if b.unattended {
        k.s.unat_password
    } else {
        k.s.otp
    };
    painter.text(
        pos2(x, y),
        Align2::LEFT_TOP,
        field_label,
        t::helper_medium(),
        p.text_secondary,
    );
    y += 22.0;
    let field = Rect::from_min_size(pos2(x, y), vec2(right - x, t::BUTTON_H_LARGE));
    let id = Id::unique("otp_field");
    w::field_surface(&painter, k, field, false, ui.memory(|m| m.has_focus(id)));
    let mut font = t::otp();
    font.size = 18.0;
    let te = TextEdit::singleline(&mut *b.otp)
        .id(id)
        .password(true)
        .frame(egui::Frame::NONE)
        .font(font)
        .text_color(p.text_primary)
        .char_limit(if b.unattended {
            PW_MAX_CHARS
        } else {
            OTP_MAX_CHARS
        })
        .interactive(k.interactive)
        .align(egui::Align2::LEFT_CENTER);
    let resp = ui.put(field.shrink2(vec2(14.0, 4.0)), te);
    // egui's undo history keeps plain copies of the text, even for password fields.
    if let Some(mut st) = egui::text_edit::TextEditState::load(ui.ctx(), id) {
        st.clear_undoer();
        st.store(ui.ctx(), id);
    }
    w::a11y(&resp, k, || {
        egui::WidgetInfo::labeled(egui::Role::PasswordInput, true, field_label)
    });
    if b.focus && k.interactive {
        resp.request_focus();
        b.focus = false;
    }
    // unattended: empty = the Tailscale login instead (§12 #11 B; the host decides)
    let ok = b.unattended || otp_ok(&b.otp);
    // Enter submits; during IME composition egui only commits the text.
    let submitted = resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
    y += t::BUTTON_H_LARGE + 10.0;
    let unat_help;
    let (msg, col) = match &b.error {
        Some(e) => (e.as_str(), p.danger),
        None if b.unattended => {
            unat_help = format!("{} {}", k.s.unat_connect_help, k.s.unat_tailnet_help);
            (unat_help.as_str(), p.text_secondary)
        }
        None if b.remembered => (k.s.otp_help_pinned, p.text_secondary),
        None => (k.s.otp_help, p.text_secondary),
    };
    let mh = w::paragraph(&painter, pos2(x, y), msg, t::helper(), col, right - x);
    // screen readers hear the help, and why the host sent the user back here
    let hr = Rect::from_min_size(pos2(x, y), vec2(right - x, mh));
    let help = ui.interact(hr, Id::unique("connect_help"), egui::Sense::hover());
    w::a11y(&help, k, || {
        egui::WidgetInfo::labeled(egui::Role::Label, true, msg)
    });
    y += mh + 24.0;

    let by = y;
    // nothing typed = try without (remembered device, Tailscale rule): it just connects
    let submit = if b.otp.is_empty() {
        k.s.connect
    } else {
        k.s.verify
    };
    // fixed width = the wider label, so the button does not jump on the first keystroke
    let vw = w::text_width(ui, k.s.verify, t::body_medium()).max(w::text_width(
        ui,
        k.s.connect,
        t::body_medium(),
    )) + 40.0;
    let vr = Rect::from_min_size(pos2(right - vw, by), vec2(vw, t::BUTTON_H_LARGE));
    let cw = w::text_width(ui, k.s.cancel, t::body_medium()).max(48.0) + 40.0;
    let cr = Rect::from_min_size(pos2(vr.min.x - 10.0 - cw, by), vec2(cw, t::BUTTON_H_LARGE));
    if w::button(
        ui,
        k,
        Id::unique("connect_cancel"),
        cr,
        k.s.cancel,
        Kind::Secondary,
        true,
        None,
    )
    .clicked()
    {
        out = Some(ConnectOut::Cancel);
    }
    let verify = w::button(
        ui,
        k,
        Id::unique("connect_verify"),
        vr,
        submit,
        Kind::Primary,
        ok,
        None,
    )
    .clicked();
    if ok && (verify || submitted) {
        out = Some(ConnectOut::Submit);
    }
    (by + t::BUTTON_H_LARGE + pad - rect.min.y, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otp_strips_only_spaces_and_hyphens() {
        assert_eq!(normalize_otp(" 0123-4567 "), "01234567");
        assert!(otp_ok("0123 4567"));
        assert!(!otp_ok("0123.4567"));
        assert!(!otp_ok("123 4567"));
        // B11-TAILACL: empty = try without (the host says if it needs one)
        assert!(otp_ok(" "));
        assert!(!otp_ok("123"));
    }

    #[test]
    fn unattended_request_keeps_the_password_and_names_the_host() {
        let id = DeviceId([7; 32]);
        let mut sheet = ConnectSheet::new("10.0.0.7:47810".into(), true, Some(id));
        sheet.body.otp.push_str(" my pass-word ");
        let r = sheet.request("me");
        assert!(
            !r.unattended && r.expect.is_none(),
            "OTP path is the default"
        );
        assert_eq!(r.otp.as_str(), "mypassword");
        sheet.body.unattended = true;
        let r = sheet.request("me");
        assert!(r.unattended);
        assert_eq!(r.expect, Some(id));
        assert_eq!(r.otp.as_str(), " my pass-word ", "sent exactly as typed");
    }
}
