//! M4: what the local Tailscale reports, for the UI (rc-tailnet fills it). No secrets in here.
//! B11-TAILACL: the host's per-device Tailscale access rules (§12 #16).

use crate::{DeviceId, Permissions, TailnetIdentity};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TailnetState {
    /// No LocalAPI answered: Tailscale is not installed or `tailscaled` is not running.
    #[default]
    Unavailable,
    /// tailscaled runs but is not connected (logged out, stopped, needs login).
    NotConnected,
    Running,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TailnetStatus {
    pub state: TailnetState,
    /// This device's MagicDNS name without the trailing dot ("" if unknown).
    pub self_name: String,
    /// This device's tailnet addresses (100.64.0.0/10, fd7a:115c:a1e0::/48 only).
    pub self_ips: Vec<IpAddr>,
    /// Other devices, online first, then by name.
    pub peers: Vec<TailnetPeer>,
    /// B11-TAILACL: the Tailscale login this device is signed in with ("" if unknown).
    pub self_login: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailnetPeer {
    /// Host name as the peer's owner set it (sanitized, may still be any text).
    pub name: String,
    /// MagicDNS name without the trailing dot ("" if none).
    pub dns_name: String,
    pub ips: Vec<IpAddr>,
    pub online: bool,
    /// Peer-reported operating system, used for display and guidance only.
    pub os: String,
    /// B11-TAILACL: the node's stable ID (LocalAPI `ID`, "" if none): what device rules key on.
    pub id: String,
    /// B11-TAILACL: the login that owns the node ("" if unknown; tagged nodes: "tagged-devices").
    pub login: String,
}

/// 100.64.0.0/10 or fd7a:115c:a1e0::/48 (Tailscale's address ranges). The range alone is no
/// proof (100.64/10 is also carrier-grade NAT space): the host still asks its tailscaled.
pub fn is_tailnet_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && o[1] & 0xc0 == 64
        }
        IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// B11-TAILACL (§12 #16): what a Tailscale rule does for a connection it matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TailnetMode {
    /// Device rules only: the account rule decides.
    Account,
    /// The rule removes nothing: pins, unattended password or a one-time password as before.
    Otp,
    /// No one-time password; the host's user is still asked.
    Ask,
    /// No one-time password and no prompt: `permissions` are granted.
    Allow,
}

/// The rule for "devices signed in to my Tailscale account".
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TailnetRule {
    pub mode: TailnetMode,
    /// What `Allow` grants (a preset: full / view and control / view only). Never the secure
    /// desktop.
    #[serde(with = "crate::perm::stored_permissions")]
    pub permissions: Permissions,
    #[serde(default)]
    pub sound_allowed: bool,
}

impl Default for TailnetRule {
    fn default() -> Self {
        Self {
            mode: TailnetMode::Otp,
            sound_allowed: false,
            permissions: Permissions::VIEW | Permissions::INPUT,
        }
    }
}

/// One tailnet device, picked in the host's local UI from its own LocalAPI status.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TailnetDeviceRule {
    /// The node's stable ID: the key.
    pub node_id: String,
    /// The login the host's status named for this node; the rule matches only while the whois
    /// of a connection names the same one.
    pub login: String,
    /// Display only.
    pub name: String,
    #[serde(flatten)]
    pub rule: TailnetRule,
}

/// B11-TAILACL: per-profile rules (rc-store `tailnet_rules.json`), changed only in the host's
/// local UI.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TailnetRules {
    /// `Account` here means `Otp`.
    #[serde(default)]
    pub account: TailnetRule,
    #[serde(default)]
    pub devices: Vec<TailnetDeviceRule>,
    /// The viewer key each node's first "Allow" admission bound (one per node). Anything else
    /// behind that node's address (another account, a container or virtual machine) has another
    /// key: it is asked, never let in without asking. Written by the host only (admission,
    /// forget); a rules change from the UI keeps them.
    #[serde(default)]
    pub keys: Vec<TailnetKey>,
}

/// B11-TAILACL: the viewer key bound to a node for "Allow" rules.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TailnetKey {
    pub node_id: String,
    /// Display only (the whois name at binding).
    pub name: String,
    pub key: DeviceId,
}

/// B11-TAILACL: an "Allow" admission against the key bound to its node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyCheck {
    /// Nothing to do: an "Ask" rule, or the bound key.
    Keep,
    /// No key bound to this node yet: this admission binds the viewer's key.
    First,
    /// Another key is bound: asked instead; a grant binds this key in its place.
    Replace,
}

/// Which rule let a connection in (audit).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TailnetRuleKind {
    Device,
    Account,
}

/// A rule that removes the one-time password for one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TailnetGrant {
    pub kind: TailnetRuleKind,
    /// `Ask` or `Allow`.
    pub mode: TailnetMode,
    /// What `Allow` grants (normalized, VIEW included).
    pub permissions: Permissions,
}

/// The login tailscaled reports for tagged nodes: not a person's account.
const TAGGED: &str = "tagged-devices";

impl TailnetRules {
    pub fn normalize_sound(mut self) -> Self {
        for r in
            std::iter::once(&mut self.account).chain(self.devices.iter_mut().map(|d| &mut d.rule))
        {
            r.permissions.remove(Permissions::AUDIO);
            r.sound_allowed &=
                r.mode == TailnetMode::Allow && r.permissions.contains(Permissions::VIEW);
        }
        self
    }

    /// The rule for a connection whose host-side whois (at accept, observed address only) named
    /// `id`. None = no rule removes anything (fail closed: a device rule whose bound login is not
    /// the one whois names, a tagged node, another login, this host's own login unknown).
    pub fn decide(&self, id: &TailnetIdentity) -> Option<TailnetGrant> {
        let grant = |kind, r: &TailnetRule| match r.mode {
            TailnetMode::Ask | TailnetMode::Allow => Some(TailnetGrant {
                kind,
                mode: r.mode,
                permissions: {
                    let mut p = (r.permissions - Permissions::AUDIO) | Permissions::VIEW;
                    p.set(
                        Permissions::AUDIO,
                        r.mode == TailnetMode::Allow
                            && r.permissions.contains(Permissions::VIEW)
                            && r.sound_allowed,
                    );
                    p.normalize()
                },
            }),
            TailnetMode::Account | TailnetMode::Otp => None,
        };
        let device = self
            .devices
            .iter()
            .find(|d| !id.node_id.is_empty() && d.node_id == id.node_id);
        if let Some(d) = device {
            if d.login != id.login_name {
                return None; // the node changed hands: nothing, not even the account rule
            }
            if d.rule.mode != TailnetMode::Account {
                return grant(TailnetRuleKind::Device, &d.rule);
            }
        }
        let mine = id.tags.is_empty()
            && id.login_name != TAGGED
            && !id.login_name.is_empty()
            && id.host_login.as_deref() == Some(id.login_name.as_str());
        if mine {
            grant(TailnetRuleKind::Account, &self.account)
        } else {
            None
        }
    }

    /// The key bound to `node_id`.
    pub fn key(&self, node_id: &str) -> Option<DeviceId> {
        self.keys
            .iter()
            .find(|k| k.node_id == node_id)
            .map(|k| k.key)
    }

    /// `decide` for a viewer whose transport-authenticated key is `key`: an "Allow" rule lets in
    /// without asking only the key bound to the node (or binds the first one). Another key, or a
    /// node without an ID, is asked ("Ask").
    pub fn decide_key(
        &self,
        id: &TailnetIdentity,
        key: &DeviceId,
    ) -> Option<(TailnetGrant, KeyCheck)> {
        let mut g = self.decide(id)?;
        if g.mode != TailnetMode::Allow {
            return Some((g, KeyCheck::Keep));
        }
        let check = match self.key(&id.node_id) {
            _ if id.node_id.is_empty() => {
                g.mode = TailnetMode::Ask;
                g.permissions.remove(Permissions::AUDIO);
                KeyCheck::Keep // nothing to bind to
            }
            None => KeyCheck::First,
            Some(k) if k == *key => KeyCheck::Keep,
            Some(_) => {
                g.mode = TailnetMode::Ask;
                g.permissions.remove(Permissions::AUDIO);
                KeyCheck::Replace
            }
        };
        Some((g, check))
    }

    /// `node_id` bound to `key` (replacing any other key).
    pub fn bind_key(&mut self, node_id: &str, name: &str, key: DeviceId) {
        self.keys.retain(|k| k.node_id != node_id);
        self.keys.push(TailnetKey {
            node_id: node_id.into(),
            name: name.into(),
            key,
        });
    }
}

/// B11-TAILACL storage. Err from `rules` = unreadable: the host applies no rule (fail closed).
pub trait TailnetRuleStore: Send + Sync + 'static {
    fn rules(&self) -> Result<TailnetRules, String>;
    fn set_rules(&self, rules: &TailnetRules) -> Result<(), String>;
}

/// No rules (tests, the Windows service): every connection keeps its one-time password.
pub struct NoTailnetRules;

impl TailnetRuleStore for NoTailnetRules {
    fn rules(&self) -> Result<TailnetRules, String> {
        Ok(TailnetRules::default())
    }
    fn set_rules(&self, _rules: &TailnetRules) -> Result<(), String> {
        Err("Tailscale access rules are not available here".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "me@example.com";

    fn id(node: &str, login: &str) -> TailnetIdentity {
        TailnetIdentity {
            login_name: login.into(),
            node_name: "laptop".into(),
            tags: vec![],
            node_id: node.into(),
            host_login: Some(ME.into()),
        }
    }

    fn rule(mode: TailnetMode) -> TailnetRule {
        TailnetRule {
            sound_allowed: false,
            mode,
            permissions: Permissions::VIEW | Permissions::INPUT,
        }
    }

    fn dev(node: &str, login: &str, mode: TailnetMode) -> TailnetDeviceRule {
        TailnetDeviceRule {
            node_id: node.into(),
            login: login.into(),
            name: "laptop".into(),
            rule: rule(mode),
        }
    }

    #[test]
    fn account_rule_covers_only_this_hosts_own_login() {
        let r = TailnetRules {
            account: rule(TailnetMode::Allow),
            devices: vec![],
            ..Default::default()
        };
        let g = r.decide(&id("n1", ME)).unwrap();
        assert_eq!(
            (g.kind, g.mode),
            (TailnetRuleKind::Account, TailnetMode::Allow)
        );
        assert_eq!(r.decide(&id("n1", "eve@example.com")), None, "other login");
        let mut tagged = id("n1", ME);
        tagged.tags = vec!["tag:server".into()];
        assert_eq!(r.decide(&tagged), None, "tagged node");
        let mut unknown = id("n1", ME);
        unknown.host_login = None;
        assert_eq!(r.decide(&unknown), None, "host login unknown");
        let mut t = id("n1", TAGGED);
        t.host_login = Some(TAGGED.into());
        assert_eq!(r.decide(&t), None, "a tagged host covers no tagged devices");
        let mut empty = id("n1", "");
        empty.host_login = Some(String::new());
        assert_eq!(r.decide(&empty), None);
        assert_eq!(
            TailnetRules::default().decide(&id("n1", ME)),
            None,
            "default"
        );
        let ask = TailnetRules {
            account: rule(TailnetMode::Account), // = OTP for the account rule
            devices: vec![],
            ..Default::default()
        };
        assert_eq!(ask.decide(&id("n1", ME)), None);
    }

    #[test]
    fn device_rule_overrides_and_binds_its_login() {
        let r = TailnetRules {
            account: rule(TailnetMode::Allow),
            devices: vec![
                dev("n1", ME, TailnetMode::Otp),
                dev("n2", ME, TailnetMode::Account),
                dev("n3", "friend@example.com", TailnetMode::Ask),
                dev("n4", ME, TailnetMode::Ask),
            ],
            ..Default::default()
        };
        assert_eq!(r.decide(&id("n1", ME)), None, "this device: OTP");
        assert_eq!(
            r.decide(&id("n2", ME)).map(|g| g.kind),
            Some(TailnetRuleKind::Account)
        );
        let g = r.decide(&id("n3", "friend@example.com")).unwrap();
        assert_eq!(
            (g.kind, g.mode),
            (TailnetRuleKind::Device, TailnetMode::Ask)
        );
        assert_eq!(
            r.decide(&id("n3", ME)),
            None,
            "node now owned by another login"
        );
        let g = r.decide(&id("n4", ME)).unwrap();
        assert_eq!(
            g.mode,
            TailnetMode::Ask,
            "device rule beats the account rule"
        );
        let mut nameless = r.clone();
        nameless.devices.push(dev("", ME, TailnetMode::Otp));
        assert_eq!(
            nameless.decide(&id("", ME)).map(|g| g.kind),
            Some(TailnetRuleKind::Account),
            "an empty node ID never matches a device rule"
        );
    }

    #[test]
    fn allow_grants_at_least_view() {
        let r = TailnetRules {
            account: TailnetRule {
                sound_allowed: false,
                mode: TailnetMode::Allow,
                permissions: Permissions::INPUT | Permissions::AUDIO,
            },
            devices: vec![],
            ..Default::default()
        };
        let g = r.decide(&id("n1", ME)).unwrap();
        assert_eq!(g.permissions, Permissions::VIEW | Permissions::INPUT);
    }

    #[test]
    fn allow_lets_in_only_the_bound_key() {
        let r = TailnetRules {
            account: rule(TailnetMode::Allow),
            devices: vec![dev("n2", ME, TailnetMode::Ask)],
            ..Default::default()
        };
        let (a, b) = (DeviceId([1; 32]), DeviceId([2; 32]));
        let (g, c) = r.decide_key(&id("n1", ME), &a).unwrap();
        assert_eq!((g.mode, c), (TailnetMode::Allow, KeyCheck::First));
        let mut bound = r.clone();
        bound.bind_key("n1", "laptop", a);
        let (g, c) = bound.decide_key(&id("n1", ME), &a).unwrap();
        assert_eq!((g.mode, c), (TailnetMode::Allow, KeyCheck::Keep));
        let (g, c) = bound.decide_key(&id("n1", ME), &b).unwrap();
        assert_eq!((g.mode, c), (TailnetMode::Ask, KeyCheck::Replace));
        bound.bind_key("n1", "laptop", b);
        assert_eq!((bound.keys.len(), bound.key("n1")), (1, Some(b)));
        // an "Ask" rule needs no key; no node ID = nothing to bind to: asked
        let (g, c) = r.decide_key(&id("n2", ME), &a).unwrap();
        assert_eq!((g.mode, c), (TailnetMode::Ask, KeyCheck::Keep));
        let (g, c) = r.decide_key(&id("", ME), &a).unwrap();
        assert_eq!((g.mode, c), (TailnetMode::Ask, KeyCheck::Keep));
    }
}
