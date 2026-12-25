//! B11-TAILACL (§12 #16) Settings → Security → "Tailscale access": which tailnet devices may
//! connect without a one-time password. One rule for the devices signed in to this computer's
//! own Tailscale account, and per-device rules (the host's own status lists the devices). The
//! host stores and audits a change (`HostCommand::SetTailnetRules`) and refuses it during a
//! session; turning "Allow without asking" on shows a warning first. A device an "Allow" rule
//! let in shows the app fingerprint bound to it, with "forget".

use eframe::egui::{Id, Rect, Ui, pos2, vec2};
use rc_core::{DeviceId, Permissions, TailnetDeviceRule, TailnetMode, TailnetRule, TailnetRules};

use super::security::{Security, SecurityOut, btn_w, label_node, presets};
use super::settings::row;
use crate::design::widgets::{self as w, Kind, Kit};
use crate::design::{self as t};

const ACCOUNT_MODES: [TailnetMode; 3] = [TailnetMode::Otp, TailnetMode::Ask, TailnetMode::Allow];
const DEVICE_MODES: [TailnetMode; 4] = [
    TailnetMode::Account,
    TailnetMode::Otp,
    TailnetMode::Ask,
    TailnetMode::Allow,
];
const ACCOUNT_KEY: &str = "account";

/// One row of the device list: a peer of this host's Tailscale status and/or a saved rule.
#[derive(Debug, PartialEq)]
pub struct Device {
    pub node_id: String,
    pub name: String,
    /// The login tailscaled names for the node now ("" if not listed now: the saved one).
    pub login: String,
    pub online: bool,
    pub rule: Option<TailnetDeviceRule>,
    /// The app key an "Allow" admission bound to this node.
    pub key: Option<DeviceId>,
}

/// Status peers (with a node ID) first, as tailscaled orders them, then saved rules and bound
/// keys for nodes it does not list now.
pub fn devices(st: &rc_core::TailnetStatus, rules: &TailnetRules) -> Vec<Device> {
    let saved = |id: &str| rules.devices.iter().find(|d| d.node_id == id).cloned();
    let mut v: Vec<Device> = st
        .peers
        .iter()
        .filter(|p| !p.id.is_empty())
        .map(|p| Device {
            node_id: p.id.clone(),
            name: p.name.clone(),
            login: p.login.clone(),
            online: p.online,
            rule: saved(&p.id),
            key: rules.key(&p.id),
        })
        .collect();
    for d in &rules.devices {
        if !v.iter().any(|x| x.node_id == d.node_id) {
            v.push(Device {
                node_id: d.node_id.clone(),
                name: d.name.clone(),
                login: String::new(),
                online: false,
                rule: Some(d.clone()),
                key: rules.key(&d.node_id),
            });
        }
    }
    for k in &rules.keys {
        if !v.iter().any(|x| x.node_id == k.node_id) {
            v.push(Device {
                node_id: k.node_id.clone(),
                name: k.name.clone(),
                login: String::new(),
                online: false,
                rule: None,
                key: Some(k.key),
            });
        }
    }
    v
}

/// The first two groups of the fingerprint ("A42F 91C8").
pub fn short_fingerprint(k: &DeviceId) -> String {
    k.fingerprint().chars().take(9).collect()
}

/// `rules` with the device rule for `dev` set to `rule`, bound to the login tailscaled names
/// for it now. "Use the account rule" removes the device rule.
pub fn with_device(rules: &TailnetRules, dev: &Device, rule: TailnetRule) -> TailnetRules {
    let mut n = rules.clone();
    n.devices.retain(|d| d.node_id != dev.node_id);
    if rule.mode != TailnetMode::Account {
        let login = match &dev.rule {
            _ if !dev.login.is_empty() => dev.login.clone(),
            Some(r) => r.login.clone(), // not listed now: keep what it was bound to
            None => String::new(),
        };
        n.devices.push(TailnetDeviceRule {
            node_id: dev.node_id.clone(),
            login,
            name: dev.name.clone(),
            rule,
        });
    }
    n
}

fn preset_index(p: Permissions) -> usize {
    presets().iter().position(|x| *x == p).unwrap_or(1)
}

/// -> (height, change)
pub fn show(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut Security,
    x: f32,
    r: f32,
    y0: f32,
) -> (f32, Option<SecurityOut>) {
    let mut y = y0;
    let mut out = None;
    let (h, _) = row(ui, k, x, r, y, "", Some(k.s.ts_acl_help), 0.0, 0.0);
    label_node(
        ui,
        k,
        Rect::from_min_max(pos2(x, y), pos2(r, y + h)),
        &format!("{}: {}", k.s.ts_acl_title, k.s.ts_acl_help),
        "tailnet_help",
    );
    y += h;
    let rules = match &st.rules {
        Ok(r) => r.clone(),
        Err(e) => {
            // the host applies no rule while the file is unreadable (fail closed)
            let msg = (k.s.unat_failed)(e);
            let (h, _) = row(ui, k, x, r, y, &msg, None, 0.0, 0.0);
            return (y + h - y0, None);
        }
    };
    let can = !st.sessions && st.access_pending.is_none();
    let reason = match (st.sessions, can) {
        (true, _) => Some(k.s.acc_end_session),
        (false, false) => Some(k.s.unat_working),
        _ => None,
    };
    let width = r - x;
    let sw = if width < 440.0 {
        width
    } else {
        (width * 0.58).min(400.0)
    };
    let mode_label = |m: TailnetMode| match m {
        TailnetMode::Account => k.s.ts_acl_use_account,
        TailnetMode::Otp => k.s.ts_acl_otp,
        TailnetMode::Ask => k.s.ts_acl_ask,
        TailnetMode::Allow => k.s.ts_acl_allow,
    };

    // ---- the account rule
    let login = &st.tailnet.self_login;
    let help = if login.is_empty() {
        k.s.ts_acl_account_unknown.to_owned()
    } else {
        (k.s.ts_acl_account_help)(&crate::screens::clean_label(login, 64))
    };
    let labels = ACCOUNT_MODES.map(mode_label);
    let height = w::segmented_height(ui, width, &labels, t::BUTTON_H);
    let (h, slot) = row(
        ui,
        k,
        x,
        r,
        y,
        k.s.ts_acl_account,
        Some(&help),
        width,
        height,
    );
    label_node(
        ui,
        k,
        Rect::from_min_max(pos2(x, y), pos2(r, slot.min.y)),
        &format!("{}: {help}", k.s.ts_acl_account),
        "tailnet_account",
    );
    let opts = labels.map(|label| (label, reason));
    let mut sel = ACCOUNT_MODES
        .iter()
        .position(|m| *m == rules.account.mode)
        .unwrap_or(0);
    let id = Id::unique("ts_acl_account");
    if w::segmented(ui, k, id, slot, k.s.ts_acl_account, &opts, &mut sel) && can {
        let mut n = rules.clone();
        n.account.mode = ACCOUNT_MODES[sel];
        n.account.sound_allowed = false;
        out = change(st, ACCOUNT_KEY, &rules.account, n);
    }
    y += h;
    if rules.account.mode == TailnetMode::Allow {
        let (h, o) = preset(ui, k, x + 16.0, r, y, sw, reason, "account", &rules.account);
        y += h;
        if let Some(p) = o.filter(|_| can) {
            let mut n = rules.clone();
            n.account.permissions = p;
            out = Some(SecurityOut::SetTailnetRules(n));
        }
        let (h, value) = sound_row(ui, k, x + 16.0, r, y, "account", &rules.account, can);
        y += h;
        if let Some(value) = value {
            let mut n = rules.clone();
            n.account.sound_allowed = value;
            out = Some(SecurityOut::SetTailnetRules(n));
        }
    }
    if st
        .confirm_allow
        .as_ref()
        .is_some_and(|c| c.0 == ACCOUNT_KEY)
    {
        let (h, o) = confirm(ui, k, st, x, r, y, k.s.ts_acl_warn_account, can);
        y += h;
        out = out.or(o);
    }

    // ---- devices
    let list = devices(&st.tailnet, &rules);
    if !list.is_empty() {
        let (h, _) = row(
            ui,
            k,
            x,
            r,
            y,
            k.s.ts_acl_devices,
            Some(k.s.ts_acl_devices_help),
            0.0,
            0.0,
        );
        y += h;
    }
    if list.is_empty() {
        let (h, _) = row(ui, k, x + 16.0, r, y, k.s.ts_acl_none, None, 0.0, 0.0);
        label_node(
            ui,
            k,
            Rect::from_min_max(pos2(x, y), pos2(r, y + h)),
            k.s.ts_acl_none,
            "tailnet_no_devices",
        );
        y += h;
    }
    let dx = x + 16.0;
    for dev in &list {
        let name = crate::screens::clean_label(&dev.name, 40);
        let shown_login = match &dev.rule {
            _ if !dev.login.is_empty() => dev.login.clone(),
            Some(r) => r.login.clone(),
            None => String::new(),
        };
        let state = if dev.online {
            k.s.ts_acl_online
        } else {
            k.s.ts_acl_offline
        };
        let login = crate::screens::clean_label(&shown_login, 64);
        let help = if login.is_empty() {
            state.to_owned()
        } else {
            format!("{login} · {state}")
        };
        let (h, slot) = row(ui, k, dx, r, y, &name, Some(&help), sw.min(240.0), 32.0);
        label_node(
            ui,
            k,
            Rect::from_min_max(pos2(dx, y), pos2(slot.min.x, y + h)),
            &format!("{name}, {help}"),
            ("tailnet_device", &dev.node_id),
        );
        let cur = dev
            .rule
            .as_ref()
            .map(|d| d.rule.clone())
            .unwrap_or(TailnetRule {
                mode: TailnetMode::Account,
                ..Default::default()
            });
        // a rule needs the login it binds to
        let dev_reason = reason.or(shown_login.is_empty().then_some(k.s.ts_acl_offline));
        let opts = DEVICE_MODES.map(mode_label);
        let id = Id::unique(("ts_acl_dev", &dev.node_id));
        if let Some(sel) = w::dropdown(
            ui,
            k,
            id,
            slot,
            &name,
            mode_label(cur.mode),
            &opts,
            dev_reason.is_none(),
        )
        .filter(|&idx| DEVICE_MODES[idx] != cur.mode)
        {
            let rule = TailnetRule {
                mode: DEVICE_MODES[sel],
                sound_allowed: false,
                ..cur.clone()
            };
            out = change(st, &dev.node_id, &cur, with_device(&rules, dev, rule));
        }
        y += h;
        if cur.mode == TailnetMode::Allow {
            let (h, o) = preset(ui, k, dx + 16.0, r, y, sw, dev_reason, &dev.node_id, &cur);
            y += h;
            if let Some(p) = o.filter(|_| dev_reason.is_none()) {
                let rule = TailnetRule {
                    permissions: p,
                    ..cur.clone()
                };
                out = Some(SecurityOut::SetTailnetRules(with_device(&rules, dev, rule)));
            }
            let (h, value) = sound_row(
                ui,
                k,
                dx + 16.0,
                r,
                y,
                &dev.node_id,
                &cur,
                dev_reason.is_none(),
            );
            y += h;
            if let Some(value) = value {
                let rule = TailnetRule {
                    sound_allowed: value,
                    ..cur.clone()
                };
                out = Some(SecurityOut::SetTailnetRules(with_device(&rules, dev, rule)));
            }
        }
        if st
            .confirm_allow
            .as_ref()
            .is_some_and(|c| c.0 == dev.node_id)
        {
            let (h, o) = confirm(ui, k, st, dx, r, y, k.s.ts_acl_warn_device, can);
            y += h;
            out = out.or(o);
        }
        if let Some(key) = &dev.key {
            let text = (k.s.ts_acl_key)(&short_fingerprint(key));
            let fw = btn_w(ui, k.s.ts_acl_forget_key);
            let kx = dx + 16.0;
            let (h, slot) = row(
                ui,
                k,
                kx,
                r,
                y,
                &text,
                Some(k.s.ts_acl_key_help),
                fw,
                t::BUTTON_H,
            );
            label_node(
                ui,
                k,
                Rect::from_min_max(pos2(kx, y), pos2(slot.min.x, y + h)),
                &format!("{name}: {text}. {}", k.s.ts_acl_key_help),
                ("tailnet_key", &dev.node_id),
            );
            let id = Id::unique(("ts_acl_forget", &dev.node_id));
            let label = k.s.ts_acl_forget_key;
            if w::button(ui, k, id, slot, label, Kind::Secondary, can, None).clicked() && can {
                out = Some(SecurityOut::ForgetTailnetKey(dev.node_id.clone()));
            }
            y += h;
        }
    }
    (y - y0, out)
}

#[allow(clippy::too_many_arguments)]
fn sound_row(
    ui: &mut Ui,
    k: &mut Kit,
    x: f32,
    r: f32,
    y: f32,
    key: &str,
    rule: &TailnetRule,
    enabled: bool,
) -> (f32, Option<bool>) {
    let label = k.s.sound.label;
    let warning = if key == "account" {
        format!("{} {}", k.s.sound.warning, k.s.sound.account_warning)
    } else {
        k.s.sound.warning.to_owned()
    };
    let enabled = enabled && rule.permissions.contains(Permissions::VIEW);
    let mut value = rule.sound_allowed;
    let (h, slot) = row(ui, k, x, r, y, label, Some(&warning), 44.0, 24.0);
    let clicked = w::toggle(
        ui,
        k,
        Id::unique(("tailnet_audio", key)),
        slot,
        &mut value,
        enabled,
        label,
    )
    .clicked();
    (h, (clicked && enabled).then_some(value))
}

/// A mode change: turning "Allow without asking" on waits for its warning, anything else goes.
fn change(
    st: &mut Security,
    key: &str,
    cur: &TailnetRule,
    new: TailnetRules,
) -> Option<SecurityOut> {
    let allow_now = if key == ACCOUNT_KEY {
        new.account.mode == TailnetMode::Allow
    } else {
        new.devices
            .iter()
            .any(|d| d.node_id == key && d.rule.mode == TailnetMode::Allow)
    };
    if allow_now && cur.mode != TailnetMode::Allow {
        st.confirm_allow = Some((key.to_owned(), new));
        None
    } else {
        st.confirm_allow = None;
        Some(SecurityOut::SetTailnetRules(new))
    }
}

/// The "Allow" preset (full / view and control / view only). -> (height, new permissions)
#[allow(clippy::too_many_arguments)]
fn preset(
    ui: &mut Ui,
    k: &mut Kit,
    x: f32,
    r: f32,
    y: f32,
    sw: f32,
    reason: Option<&str>,
    key: &str,
    cur: &TailnetRule,
) -> (f32, Option<Permissions>) {
    let labels = [k.s.sound.preset, k.s.acc_view_control, k.s.acc_view_only];
    let height = w::segmented_height(ui, sw.min(r - x), &labels, t::BUTTON_H);
    let (h, slot) = row(ui, k, x, r, y, k.s.acc_access, None, sw, height);
    let opts = labels.map(|label| (label, reason));
    let mut sel = preset_index(cur.permissions);
    let id = Id::unique(("ts_acl_preset", key));
    let changed = w::segmented(ui, k, id, slot, k.s.acc_access, &opts, &mut sel);
    (h, changed.then(|| presets()[sel]))
}

/// The warning before "Allow without asking", with Cancel / Allow. -> (height, change)
#[allow(clippy::too_many_arguments)]
fn confirm(
    ui: &mut Ui,
    k: &mut Kit,
    st: &mut Security,
    x: f32,
    r: f32,
    y0: f32,
    warn: &str,
    can: bool,
) -> (f32, Option<SecurityOut>) {
    let painter = ui.painter().clone();
    let mut y = y0;
    let wh = w::paragraph(&painter, pos2(x, y), warn, t::helper(), k.p.danger, r - x);
    label_node(
        ui,
        k,
        Rect::from_min_size(pos2(x, y), vec2(r - x, wh)),
        warn,
        "tailnet_confirm",
    );
    y += wh + 8.0;
    let ow = btn_w(ui, k.s.ts_acl_allow);
    let cw = btn_w(ui, k.s.cancel);
    let or = Rect::from_min_size(pos2(r - ow, y), vec2(ow, t::BUTTON_H));
    let cr = Rect::from_min_size(pos2(or.min.x - 8.0 - cw, y), vec2(cw, t::BUTTON_H));
    let mut out = None;
    let cid = Id::unique("ts_acl_cancel");
    if w::button(ui, k, cid, cr, k.s.cancel, Kind::Secondary, true, None).clicked() {
        st.confirm_allow = None;
    }
    let oid = Id::unique("ts_acl_confirm");
    if w::button(ui, k, oid, or, k.s.ts_acl_allow, Kind::Danger, can, None).clicked() && can {
        out = st
            .confirm_allow
            .take()
            .map(|(_, n)| SecurityOut::SetTailnetRules(n));
    }
    (y + t::BUTTON_H + 10.0 - y0, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::{TailnetPeer, TailnetState, TailnetStatus};

    fn peer(id: &str, login: &str) -> TailnetPeer {
        TailnetPeer {
            name: format!("pc-{id}"),
            dns_name: String::new(),
            ips: vec![],
            os: String::new(),
            online: true,
            id: id.into(),
            login: login.into(),
        }
    }

    #[test]
    fn device_list_and_rules_bind_the_login_seen_now() {
        let st = TailnetStatus {
            state: TailnetState::Running,
            peers: vec![peer("n1", "me@x"), peer("", "me@x")],
            self_login: "me@x".into(),
            ..Default::default()
        };
        let mut rules = TailnetRules::default();
        rules.devices.push(TailnetDeviceRule {
            node_id: "n9".into(),
            login: "friend@x".into(),
            name: "old".into(),
            rule: TailnetRule {
                sound_allowed: false,
                mode: TailnetMode::Ask,
                permissions: Permissions::VIEW,
            },
        });
        let list = devices(&st, &rules);
        let ids: Vec<_> = list.iter().map(|d| d.node_id.as_str()).collect();
        assert_eq!(
            ids,
            ["n1", "n9"],
            "no node ID = no row; saved rules stay listed"
        );
        assert!(!list[1].online && list[1].login.is_empty());
        let allow = TailnetRule {
            sound_allowed: false,
            mode: TailnetMode::Allow,
            permissions: Permissions::VIEW,
        };
        let n = with_device(&rules, &list[0], allow.clone());
        let d = n.devices.iter().find(|d| d.node_id == "n1").unwrap();
        assert_eq!((d.login.as_str(), &d.rule), ("me@x", &allow));
        // not listed now: keeps the login it was bound to
        let n = with_device(&rules, &list[1], allow);
        assert_eq!(n.devices[0].login, "friend@x");
        // back to "use the account rule": the device rule goes
        let n = with_device(
            &n,
            &list[1],
            TailnetRule {
                mode: TailnetMode::Account,
                ..Default::default()
            },
        );
        assert!(n.devices.is_empty());
    }

    /// A bound app key shows on its device's row; a node only a key names gets its own row.
    #[test]
    fn bound_keys_are_listed_per_device() {
        let st = TailnetStatus {
            state: TailnetState::Running,
            peers: vec![peer("n1", "me@x"), peer("n2", "me@x")],
            ..Default::default()
        };
        let mut rules = TailnetRules::default();
        rules.bind_key("n1", "pc-n1", DeviceId([1; 32]));
        rules.bind_key("n7", "gone-pc", DeviceId([7; 32]));
        let list = devices(&st, &rules);
        let keys: Vec<_> = list.iter().map(|d| (d.node_id.as_str(), d.key)).collect();
        assert_eq!(
            keys,
            [
                ("n1", Some(DeviceId([1; 32]))),
                ("n2", None),
                ("n7", Some(DeviceId([7; 32])))
            ]
        );
        assert_eq!(list[2].name, "gone-pc");
        let fp = short_fingerprint(&DeviceId([1; 32]));
        assert_eq!(fp.len(), 9);
        assert!(DeviceId([1; 32]).fingerprint().starts_with(&fp));
    }
}
