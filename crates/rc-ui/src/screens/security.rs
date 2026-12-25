//! M4 settings Security section (S2): unattended access with its set-up form (S3) and trusted
//! devices with revoke (S4). Owner: M4-UNAT. Turning on / changing goes to the host loop
//! (`HostCommand::SetUnattended`), which registers the OPAQUE record, stores it in the OS
//! keystore and audits it; this screen only collects the password locally.
//! Gap: no local OS re-authentication (Windows Hello / polkit / Touch ID) before the change yet.

use eframe::egui::{self, Align2, Id, Rect, TextEdit, Ui, pos2, vec2};
use rc_core::{DeviceAccess, DeviceId, Permissions, TailnetRules};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::settings::{row, section};
use crate::design::widgets::{self as w, Kind, Kit};
use crate::design::{self as t};

/// Same rule as rc-auth (`MIN_PASSWORD_CHARS` / `MAX_PASSWORD_BYTES`); the host checks again.
const MIN_CHARS: usize = 8;
const MAX_BYTES: usize = 128;

pub struct Security {
    pub on: bool,
    /// The device key is in the OS keystore (decision #24: required to turn on).
    pub keystore: bool,
    pub pins: Result<Vec<rc_store::Pin>, String>,
    /// A session is active: turning on / changing is refused (set by the app every frame).
    pub sessions: bool,
    pending: Option<oneshot::Receiver<Result<(), String>>>,
    /// Last on/off result; Err is shown.
    result: Option<Result<(), String>>,
    form: Option<Form>,
    /// B6-PERMS: the host's answer to a `SetAccess`, and the last refusal.
    pub(super) access_pending: Option<oneshot::Receiver<Result<(), String>>>,
    access_error: Option<String>,
    /// Rows showing the per-permission switches ("Custom…" picked, not yet changed).
    custom: Vec<DeviceId>,
    /// "Tailscale login instead of password" waits for the warning to be confirmed.
    confirm_no_password: Option<DeviceId>,
    /// B7-SECFIX: the Windows service row (None = hidden; Some(None) = not installed). The app
    /// re-reads it while the page shows (the elevated window changes it).
    pub service: Option<Option<bool>>,
    /// The last "Install… / Set up again… / Uninstall…": Ok = the administrator window opened.
    pub service_launch: Option<Result<(), String>>,
    /// F-WIN: this exe may run the service commands (the installed copy); false hides them.
    pub service_manage: bool,
    /// B11-TAILACL: this host's Tailscale access rules (the file is the truth), the local
    /// Tailscale (set by the app every frame) and an "Allow without asking" awaiting its warning.
    pub(super) rules: Result<TailnetRules, String>,
    pub tailnet: rc_core::TailnetStatus,
    pub(super) confirm_allow: Option<(String, TailnetRules)>,
}

#[derive(Default)]
struct Form {
    pw: Zeroizing<String>,
    again: Zeroizing<String>,
    error: Option<String>,
}

pub enum SecurityOut {
    /// Some = turn on / change password, None = off.
    Set(Option<Zeroizing<String>>),
    Revoke(DeviceId),
    /// B6-PERMS: new access profile / Tailscale rules for a remembered device.
    SetAccess(DeviceId, DeviceAccess),
    /// B7-SECFIX: `besidedesk service <cmd>` in an administrator window.
    Service(&'static str),
    /// B11-TAILACL: new Tailscale access rules (account rule and device rules).
    SetTailnetRules(TailnetRules),
    /// B11-TAILACL: forget the app key bound to this tailnet node.
    ForgetTailnetKey(String),
}

/// The "Access" presets, in segmented order; "Custom…" follows them.
pub(super) fn presets() -> [Permissions; 3] {
    [
        Permissions::ALL_EXCEPT_SOUND,
        Permissions::VIEW | Permissions::INPUT,
        Permissions::VIEW,
    ]
}

/// Which preset `a` is (index), or 3 = custom. Secure desktop on is always custom.
pub fn preset_of(a: &DeviceAccess) -> usize {
    match presets().iter().position(|p| *p == a.permissions) {
        Some(i) if !a.secure_desktop => i,
        _ => 3,
    }
}

impl Security {
    pub fn load(p: &rc_store::Paths) -> Self {
        Self {
            on: rc_store::Unattended::is_on(p),
            keystore: rc_store::device_key_storage(p) == rc_store::KeyStorage::Keystore,
            pins: host_pins(p).list().map_err(|e| e.to_string()),
            sessions: false,
            pending: None,
            result: None,
            form: None,
            access_pending: None,
            access_error: None,
            custom: Vec::new(),
            confirm_no_password: None,
            service: None,
            service_launch: None,
            service_manage: true,
            rules: load_rules(p),
            tailnet: Default::default(),
            confirm_allow: None,
        }
    }

    /// The host's answer to a `SetAccess` sent by the app.
    pub fn wait_access(&mut self, rx: oneshot::Receiver<Result<(), String>>) {
        self.access_pending = Some(rx);
        self.access_error = None;
    }

    pub fn fail_access(&mut self, e: String) {
        self.access_error = Some(e);
    }

    /// Picks up the host's answer to `SetAccess`; the pin file is the truth afterwards.
    fn poll_access(&mut self, p: &rc_store::Paths) {
        let Some(rx) = &mut self.access_pending else {
            return;
        };
        let r = match rx.try_recv() {
            Ok(r) => r,
            Err(oneshot::error::TryRecvError::Empty) => return,
            Err(oneshot::error::TryRecvError::Closed) => Err("the host stopped".into()),
        };
        self.access_pending = None;
        self.access_error = r.err();
        self.reload_pins(p);
        self.rules = load_rules(p);
    }

    pub(crate) fn tailnet_exceptions(&self) -> bool {
        self.rules.as_ref().is_ok_and(allows_tailnet_without_otp)
    }

    pub fn reload_rules(&mut self, p: &rc_store::Paths) {
        self.rules = load_rules(p);
    }

    pub fn reload_pins(&mut self, p: &rc_store::Paths) {
        self.pins = host_pins(p).list().map_err(|e| e.to_string());
    }

    /// The host's answer to a `SetUnattended` sent by the app.
    pub fn wait(&mut self, rx: oneshot::Receiver<Result<(), String>>) {
        self.pending = Some(rx);
    }

    pub fn fail(&mut self, e: String) {
        self.result = Some(Err(e));
    }

    /// Picks up the host's answer; the marker file is the truth for on/off.
    pub fn poll(&mut self, p: &rc_store::Paths) {
        self.poll_access(p);
        let Some(rx) = &mut self.pending else { return };
        let r = match rx.try_recv() {
            Ok(r) => r,
            Err(oneshot::error::TryRecvError::Empty) => return,
            Err(oneshot::error::TryRecvError::Closed) => Err("the host stopped".into()),
        };
        self.pending = None;
        if r.is_ok() {
            self.form = None;
        }
        self.result = Some(r);
        self.on = rc_store::Unattended::is_on(p);
    }
}

/// Rules that replace the one-time password, with or without a local approval prompt.
pub(crate) fn allows_tailnet_without_otp(rules: &TailnetRules) -> bool {
    use rc_core::TailnetMode::{Allow, Ask};
    matches!(rules.account.mode, Ask | Allow)
        || rules
            .devices
            .iter()
            .any(|device| matches!(device.rule.mode, Ask | Allow))
}

pub(crate) fn load_rules(p: &rc_store::Paths) -> Result<TailnetRules, String> {
    rc_store::HostTailnetRules::new(p)
        .load()
        .map_err(|e| e.to_string())
}

pub fn host_pins(p: &rc_store::Paths) -> rc_store::HostPins {
    rc_store::HostPins::new(p, std::sync::Arc::new(rc_core::SystemClock))
}

/// Painted text as an accessibility label (screen readers, tests).
pub(super) fn label_node(
    ui: &Ui,
    k: &Kit,
    rect: Rect,
    text: &str,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
) {
    let resp = ui.interact(
        rect,
        Id::unique(("sec_label", text, id_salt)),
        egui::Sense::hover(),
    );
    w::a11y(&resp, k, || {
        egui::WidgetInfo::labeled(egui::Role::Label, true, text)
    });
}

pub(super) fn btn_w(ui: &Ui, label: &str) -> f32 {
    w::text_width(ui, label, t::body_medium()).max(48.0) + 32.0
}

/// The section, drawn at `y` inside the settings scroll area. -> (bottom y, action).
pub fn show(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut Security,
    x0: f32,
    right: f32,
    y: f32,
) -> (f32, Option<SecurityOut>) {
    let mut out = None;
    let inset = t::card_inset(ui.max_rect().width());
    let x = x0 + inset;
    let r = right - inset;
    if st.pending.is_some() || st.access_pending.is_some() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(100));
    }
    let y = section(ui, k, x0, right, y, k.s.ts_acl_title, |ui, k, y| {
        let (h, action) = super::ts_access::show(ui, k, st, x, r, y);
        out = action.or(out.take());
        y + h
    });
    let y = section(ui, k, x0, right, y, k.s.trusted, |ui, k, mut y| {
        // ---- trusted devices
        // B6-PERMS: why the access controls are off / why the last change was refused
        let note = match &st.access_error {
            Some(e) => Some((k.s.unat_failed)(e)),
            None if st.sessions => Some(k.s.acc_end_session.to_owned()),
            None => None,
        };
        if let Some(n) = note {
            let (h, _) = row(ui, k, x, r, y, &n, None, 0.0, 0.0);
            label_node(
                ui,
                k,
                Rect::from_min_max(pos2(x, y), pos2(r, y + h)),
                &n,
                "locked",
            );
            y += h;
        }
        let pins = match &st.pins {
            Ok(v) => v.clone(),
            Err(e) => {
                let (h, _) = row(ui, k, x, r, y, &(k.s.unat_failed)(e), None, 0.0, 0.0);
                return y + h;
            }
        };
        if pins.is_empty() {
            let (h, _) = row(ui, k, x, r, y, k.s.trusted_none, None, 0.0, 0.0);
            label_node(
                ui,
                k,
                Rect::from_min_max(pos2(x, y), pos2(r, y + h)),
                k.s.trusted_none,
                "no_pins",
            );
            y += h;
        } else {
            let (h, _) = row(ui, k, x, r, y, "", Some(k.s.trusted_help), 0.0, 0.0);
            y += h;
        }
        for pin in &pins {
            let rw = btn_w(ui, k.s.revoke);
            let label = crate::screens::clean_label(&pin.label, 48);
            let fp = pin.device_id.fingerprint();
            let (h, slot) = row(ui, k, x, r, y, &label, Some(&fp), rw, t::BUTTON_H);
            let text = format!("{label}, {fp}");
            label_node(
                ui,
                k,
                Rect::from_min_max(pos2(x, y), pos2(slot.min.x, y + h)),
                &text,
                ("pin", pin.device_id.0),
            );
            let id = Id::unique(("unat_revoke", pin.device_id.0));
            if w::button(ui, k, id, slot, k.s.revoke, Kind::Danger, true, None).clicked() {
                out = Some(SecurityOut::Revoke(pin.device_id));
            }
            y += h;
            let (h, o) = access(ui, k, st, pin, x, r, y);
            y += h;
            if o.is_some() {
                out = o;
            }
        }

        y
    });
    let mut y = section(ui, k, x0, right, y, k.s.unat, |ui, k, mut y| {
        // ---- unattended access
        let idle = st.pending.is_none();
        let help = match (&st.result, st.pending.is_some()) {
            (_, true) => k.s.unat_working.to_owned(),
            (Some(Err(e)), _) => (k.s.unat_failed)(e),
            _ if st.on => k.s.unat_on.to_owned(),
            _ if !st.keystore => k.s.unat_need_keystore.to_owned(),
            _ => k.s.unat_off.to_owned(),
        };
        let help = if st.sessions && idle {
            format!("{help}\n{}", k.s.unat_end_session)
        } else {
            help
        };
        let (main, main_ok) = if st.on {
            (k.s.unat_change, true)
        } else {
            (k.s.unat_setup, st.keystore)
        };
        let mw = btn_w(ui, main);
        let ow = if st.on {
            btn_w(ui, k.s.unat_turn_off) + 8.0
        } else {
            0.0
        };
        let (h, slot) = row(ui, k, x, r, y, "", Some(&help), mw + ow, t::BUTTON_H);
        let text = format!("{}: {help}", k.s.unat);
        label_node(
            ui,
            k,
            Rect::from_min_max(pos2(x, y), pos2(slot.min.x, y + h)),
            &text,
            "unattended",
        );
        let mr = Rect::from_min_size(pos2(slot.max.x - mw, slot.min.y), vec2(mw, t::BUTTON_H));
        let can = idle && main_ok && !st.sessions && st.form.is_none();
        if w::button(
            ui,
            k,
            Id::unique("unat_main"),
            mr,
            main,
            Kind::Secondary,
            can,
            None,
        )
        .clicked()
        {
            st.form = Some(Form::default());
            st.result = None;
        }
        if st.on {
            let or = Rect::from_min_size(slot.min, vec2(ow - 8.0, t::BUTTON_H));
            // turning off is always allowed, also during a session
            if w::button(
                ui,
                k,
                Id::unique("unat_off"),
                or,
                k.s.unat_turn_off,
                Kind::Danger,
                idle,
                None,
            )
            .clicked()
            {
                st.form = None;
                out = Some(SecurityOut::Set(None));
            }
        }
        y += h;
        if let Some(f) = &mut st.form {
            let (fh, submit, cancel) = form(ui, k, f, x, r, y, idle && !st.sessions);
            y += fh;
            if cancel {
                st.form = None;
            } else if submit {
                let n = f.pw.chars().count();
                f.error = if n < MIN_CHARS || f.pw.len() > MAX_BYTES {
                    Some((k.s.unat_too_short)(MIN_CHARS))
                } else if *f.pw != *f.again {
                    Some(k.s.unat_mismatch.to_owned())
                } else {
                    out = Some(SecurityOut::Set(Some(f.pw.clone())));
                    None
                };
            }
        }

        y
    });
    if let Some(state) = st.service {
        y = section(ui, k, x0, right, y, k.s.svc_section, |ui, k, y| {
            let (h, action) = service(ui, k, st, state, x, r, y);
            out = action.or(out.take());
            y + h
        });
    }
    (y, out)
}

/// B7-SECFIX: service state and its buttons; each opens an administrator window (UAC prompt)
/// where the setup asks its question and password. -> (height, action)
fn service(
    ui: &mut Ui,
    k: &mut Kit,
    st: &Security,
    state: Option<bool>,
    x: f32,
    r: f32,
    y: f32,
) -> (f32, Option<SecurityOut>) {
    let status = match state {
        None => k.s.svc_not_installed,
        Some(true) => k.s.svc_running,
        Some(false) => k.s.svc_stopped,
    };
    let mut help = format!("{status}. {}", k.s.svc_help);
    // shortcut: the UI cannot read the service's copy of the rules (UiPorts.service has only
    // the state), so this says when to set it up again instead of listing what still differs
    if state.is_some() {
        help = format!("{help}\n{}", k.s.svc_rules_copy);
    }
    match &st.service_launch {
        Some(Ok(())) => help = format!("{help}\n{}", k.s.svc_launched),
        Some(Err(e)) => help = format!("{help}\n{}", (k.s.unat_failed)(e)),
        None => {}
    }
    // F-WIN: only the installed copy runs them, and not while a remote session could click
    if !st.service_manage {
        help = format!("{help}\n{}", k.s.svc_not_installed_copy);
    } else if st.sessions {
        help = format!("{help}\n{}", k.s.svc_end_session);
    }
    let buttons: &[(&'static str, &'static str, Kind)] = match state {
        _ if !st.service_manage => &[],
        None => &[("install", k.s.svc_install, Kind::Secondary)],
        Some(_) => &[
            ("uninstall", k.s.svc_uninstall, Kind::Danger),
            ("setup", k.s.svc_setup, Kind::Secondary),
        ],
    };
    let widths: Vec<f32> = buttons.iter().map(|b| btn_w(ui, b.1)).collect();
    let total = widths.iter().sum::<f32>() + 8.0 * widths.len().saturating_sub(1) as f32;
    let (h, slot) = row(ui, k, x, r, y, "", Some(&help), total, t::BUTTON_H);
    label_node(
        ui,
        k,
        Rect::from_min_max(pos2(x, y), pos2(slot.min.x, y + h)),
        &format!("{}: {help}", k.s.svc_title),
        "service",
    );
    let mut out = None;
    let mut bx = slot.min.x;
    for ((cmd, label, kind), bw) in buttons.iter().zip(widths) {
        let br = Rect::from_min_size(pos2(bx, slot.min.y), vec2(bw, t::BUTTON_H));
        let id = Id::unique(("svc", *cmd));
        if w::button(ui, k, id, br, label, *kind, !st.sessions, None).clicked() {
            out = Some(SecurityOut::Service(cmd));
        }
        bx += bw + 8.0;
    }
    (h, out)
}

/// B6-PERMS: one remembered device's "Access" preset (or switches) and Tailscale rules. A change
/// goes to the host (`SetAccess`), which refuses it while a session runs. -> (height, change).
#[allow(clippy::too_many_arguments)]
fn access(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut Security,
    pin: &rc_store::Pin,
    x: f32,
    r: f32,
    y0: f32,
) -> (f32, Option<SecurityOut>) {
    let id = pin.device_id;
    let a = pin.access.clone().normalize();
    let can = !st.sessions && st.access_pending.is_none();
    let reason = match (st.sessions, can) {
        (true, _) => Some(k.s.acc_end_session),
        (false, false) => Some(k.s.unat_working),
        _ => None,
    };
    let set = |a: DeviceAccess| Some(SecurityOut::SetAccess(id, a));
    let mut out = None;
    let mut y = y0;
    let x = x + 16.0; // indented under the device row

    // ---- preset
    let opts = [
        k.s.sound.preset,
        k.s.acc_view_control,
        k.s.acc_view_only,
        k.s.acc_custom,
    ];
    let custom = st.custom.contains(&id) || preset_of(&a) == 3;
    let mut sel = if custom { 3 } else { preset_of(&a) };
    let width = r - x;
    let sw = if width < 440.0 {
        width
    } else {
        (width - 160.0).min(460.0)
    };
    let height = w::segmented_height(ui, sw, &opts, t::BUTTON_H);
    let (h, slot) = row(
        ui,
        k,
        x,
        r,
        y,
        k.s.acc_access,
        Some(k.s.acc_help),
        sw,
        height,
    );
    let options: Vec<_> = opts.iter().map(|o| (*o, reason)).collect();
    let seg = Id::unique(("acc_preset", id.0));
    if w::segmented(ui, k, seg, slot, k.s.acc_access, &options, &mut sel) {
        st.custom.retain(|d| *d != id);
        if sel == 3 {
            st.custom.push(id); // only shows the switches; nothing changes yet
        } else {
            out = set(DeviceAccess {
                permissions: presets()[sel],
                secure_desktop: false,
                ..a.clone()
            });
        }
    }
    y += h;

    // ---- custom switches
    if custom {
        let bits = [
            (Permissions::VIEW, k.s.perm_view),
            (Permissions::INPUT, k.s.perm_control),
            (Permissions::CLIP_HOST_TO_VIEWER, k.s.perm_clip_send),
            (Permissions::CLIP_VIEWER_TO_HOST, k.s.perm_clip_recv),
            (Permissions::FILE_VIEWER_TO_HOST, k.s.perm_file_recv),
            (Permissions::FILE_HOST_TO_VIEWER, k.s.perm_file_send),
        ];
        for (bit, label) in bits {
            let mut on = a.permissions.contains(bit);
            let (h, slot) = row(ui, k, x, r, y, label, None, 44.0, 24.0);
            let tid = Id::unique(("acc_bit", id.0, bit.bits()));
            if w::toggle(ui, k, tid, slot, &mut on, can, label).clicked() && can {
                let mut n = a.clone();
                n.permissions.set(bit, on);
                out = set(n);
            }
            y += h;
        }
        let mut on = a.secure_desktop;
        let sd_ok = can && a.permissions.contains(Permissions::INPUT);
        let (h, slot) = row(
            ui,
            k,
            x,
            r,
            y,
            k.s.acc_secure_desktop,
            Some(k.s.acc_secure_desktop_note),
            44.0,
            24.0,
        );
        let tid = Id::unique(("acc_secdesk", id.0));
        let label = k.s.acc_secure_desktop;
        if w::toggle(ui, k, tid, slot, &mut on, sd_ok, label).clicked() && sd_ok {
            out = set(DeviceAccess {
                secure_desktop: on,
                ..a.clone()
            });
        }
        y += h;
    }

    // Sound is separate from the access presets.
    let mut sound = a.sound_allowed;
    let enabled = can && a.permissions.contains(Permissions::VIEW);
    let label = if pin.previously_full && !sound {
        k.s.sound.enable_device
    } else {
        k.s.sound.label
    };
    let (h, slot) = row(ui, k, x, r, y, label, Some(k.s.sound.warning), 44.0, 24.0);
    if w::toggle(
        ui,
        k,
        Id::unique(("acc_sound", id.0)),
        slot,
        &mut sound,
        enabled,
        label,
    )
    .clicked()
        && enabled
    {
        out = set(DeviceAccess {
            sound_allowed: sound,
            ..a.clone()
        });
    }
    y += h;

    // ---- Tailscale rules (§12 #11): bind only to a login this host's whois saw
    let bound = a.tailnet_login.clone();
    let seen = pin.last_tailnet_login.clone();
    let help = match (&bound, &seen) {
        (Some(l), _) => (k.s.acc_ts_bound)(&crate::screens::clean_label(l, 64)),
        (None, Some(l)) => (k.s.acc_ts_seen)(&crate::screens::clean_label(l, 64)),
        (None, None) => k.s.acc_ts_never.to_owned(),
    };
    let mut on = bound.is_some();
    let a_ok = can && (on || seen.is_some());
    let (h, slot) = row(ui, k, x, r, y, k.s.acc_ts_require, Some(&help), 44.0, 24.0);
    label_node(
        ui,
        k,
        Rect::from_min_max(pos2(x, y), pos2(slot.min.x, y + h)),
        &format!("{}: {help}", k.s.acc_ts_require),
        ("pin_tailnet", id.0),
    );
    let tid = Id::unique(("acc_ts", id.0));
    if w::toggle(ui, k, tid, slot, &mut on, a_ok, k.s.acc_ts_require).clicked() && a_ok {
        out = set(DeviceAccess {
            tailnet_login: if on { seen.clone() } else { None },
            tailnet_no_password: false,
            ..a.clone()
        });
    }
    y += h;
    let mut on = a.tailnet_no_password;
    let b_ok = can && bound.is_some();
    let (h, slot) = row(
        ui,
        k,
        x,
        r,
        y,
        k.s.acc_ts_nopw,
        Some(k.s.acc_ts_nopw_help),
        44.0,
        24.0,
    );
    let tid = Id::unique(("acc_ts_nopw", id.0));
    if w::toggle(ui, k, tid, slot, &mut on, b_ok, k.s.acc_ts_nopw).clicked() && b_ok {
        if on {
            st.confirm_no_password = Some(id); // the warning first
        } else {
            out = set(DeviceAccess {
                tailnet_no_password: false,
                ..a.clone()
            });
        }
    }
    y += h;
    if st.confirm_no_password == Some(id) {
        let painter = ui.painter().clone();
        let warn = k.s.acc_ts_nopw_warn;
        let wh = w::paragraph(&painter, pos2(x, y), warn, t::helper(), k.p.danger, r - x);
        label_node(
            ui,
            k,
            Rect::from_min_size(pos2(x, y), vec2(r - x, wh)),
            warn,
            ("pin_tailnet_warning", id.0),
        );
        y += wh + 8.0;
        let ow = btn_w(ui, k.s.acc_ts_nopw_on);
        let cw = btn_w(ui, k.s.cancel);
        let or = Rect::from_min_size(pos2(r - ow, y), vec2(ow, t::BUTTON_H));
        let cr = Rect::from_min_size(pos2(or.min.x - 8.0 - cw, y), vec2(cw, t::BUTTON_H));
        let cid = Id::unique(("acc_ts_nopw_cancel", id.0));
        if w::button(ui, k, cid, cr, k.s.cancel, Kind::Secondary, true, None).clicked() {
            st.confirm_no_password = None;
        }
        let oid = Id::unique(("acc_ts_nopw_confirm", id.0));
        if w::button(ui, k, oid, or, k.s.acc_ts_nopw_on, Kind::Danger, b_ok, None).clicked() {
            st.confirm_no_password = None;
            out = set(DeviceAccess {
                tailnet_no_password: true,
                ..a.clone()
            });
        }
        y += t::BUTTON_H + 10.0;
    }
    (y - y0, out)
}

/// Set-up form: what it allows, password twice. -> (height, submit, cancel).
#[allow(clippy::too_many_arguments)]
fn form(
    ui: &mut Ui,
    k: &mut Kit,
    f: &mut Form,
    x: f32,
    r: f32,
    y0: f32,
    can: bool,
) -> (f32, bool, bool) {
    let p = k.p;
    let painter = ui.painter().clone();
    let mut y = y0 + 8.0;
    w::text_fit(
        &painter,
        pos2(x, y),
        Align2::LEFT_TOP,
        k.s.unat_wizard_title,
        t::body_medium(),
        p.text_primary,
        r - x,
    );
    y += 26.0;
    y += w::paragraph(
        &painter,
        pos2(x, y),
        k.s.unat_wizard_body,
        t::helper(),
        p.text_secondary,
        r - x,
    ) + 12.0;
    let mut submit = false;
    for (i, (label, buf)) in [
        (k.s.unat_password, &mut f.pw),
        (k.s.unat_confirm, &mut f.again),
    ]
    .into_iter()
    .enumerate()
    {
        painter.text(
            pos2(x, y),
            Align2::LEFT_TOP,
            label,
            t::helper_medium(),
            p.text_secondary,
        );
        y += 20.0;
        let field = Rect::from_min_size(pos2(x, y), vec2((r - x).min(360.0), t::BUTTON_H));
        let id = Id::unique(("unat_pw", i));
        let focused = ui.memory(|m| m.has_focus(id)) && can;
        w::field_surface(&painter, k, field, f.error.is_some(), focused);
        let te = TextEdit::singleline(&mut **buf)
            .id(id)
            .password(true)
            .frame(egui::Frame::NONE)
            .font(t::body())
            .text_color(p.text_primary)
            .char_limit(MAX_BYTES)
            .interactive(k.interactive)
            .align(Align2::LEFT_CENTER);
        let resp = ui.put(field.shrink2(vec2(14.0, 4.0)), te);
        // egui's undo history keeps plain copies of the text, even for password fields
        if let Some(mut s) = egui::text_edit::TextEditState::load(ui.ctx(), id) {
            s.clear_undoer();
            s.store(ui.ctx(), id);
        }
        w::a11y(&resp, k, || {
            egui::WidgetInfo::labeled(egui::Role::PasswordInput, true, label)
        });
        submit |= i == 1 && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        y += t::BUTTON_H + 10.0;
    }
    if let Some(e) = &f.error {
        let eh = w::paragraph(&painter, pos2(x, y), e, t::helper(), p.danger, r - x);
        label_node(
            ui,
            k,
            Rect::from_min_size(pos2(x, y), vec2(r - x, eh)),
            e,
            "password_error",
        );
        y += eh + 6.0;
    }
    let ew = btn_w(ui, k.s.unat_enable);
    let cw = btn_w(ui, k.s.cancel);
    let er = Rect::from_min_size(pos2(r - ew, y), vec2(ew, t::BUTTON_H));
    let cr = Rect::from_min_size(pos2(er.min.x - 8.0 - cw, y), vec2(cw, t::BUTTON_H));
    let cancel = w::button(
        ui,
        k,
        Id::unique("unat_cancel"),
        cr,
        k.s.cancel,
        Kind::Secondary,
        true,
        None,
    )
    .clicked();
    submit |= w::button(
        ui,
        k,
        Id::unique("unat_enable"),
        er,
        k.s.unat_enable,
        Kind::Primary,
        can,
        None,
    )
    .clicked();
    (y + t::BUTTON_H + 14.0 - y0, submit && can, cancel)
}
