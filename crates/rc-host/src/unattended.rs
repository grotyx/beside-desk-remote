//! M4 unattended access: local on/off and trusted-device revoke (host loop commands). The
//! PinnedPassword handshake itself is in handshake.rs. Owner: M4-UNAT.

use crate::{Shared, lock};
use rc_core::{
    AuditEvent, DeviceAccess, DeviceId, HostCommand, TailnetIdentity, TailnetKey, TailnetMode,
    TailnetRuleStore, TailnetRules,
};
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

pub(crate) struct Revision(tokio::sync::watch::Sender<u64>);

impl Default for Revision {
    fn default() -> Self {
        Self(tokio::sync::watch::channel(0).0)
    }
}

impl Revision {
    pub fn get(&self) -> u64 {
        *self.0.borrow()
    }

    pub async fn settled(&self) -> u64 {
        *self
            .0
            .subscribe()
            .wait_for(|n| n % 2 == 0)
            .await
            .expect("revision sender")
    }

    // The host loop awaits each policy command before taking the next one.
    fn begin(&self) -> PolicyWrite<'_> {
        self.0.send_modify(|n| *n = n.wrapping_add(1));
        PolicyWrite {
            revision: self,
            changed: false,
        }
    }
}

struct PolicyWrite<'a> {
    revision: &'a Revision,
    changed: bool,
}

impl Drop for PolicyWrite<'_> {
    fn drop(&mut self) {
        self.revision.0.send_modify(|n| {
            *n = if self.changed {
                n.wrapping_add(1)
            } else {
                n.wrapping_sub(1)
            };
        });
    }
}

/// `HostCommand::SetAccess` (B6-PERMS): what a pinned device gets without asking. Refused while
/// any session runs, like `set`: a remote viewer with control could otherwise raise its own
/// profile through the local settings. Stored first, then audited; an unrecorded change is undone.
pub(crate) async fn set_access(
    sh: &Shared,
    peer: DeviceId,
    access: DeviceAccess,
) -> Result<(), String> {
    let mut policy = sh.access_gen.begin();
    if !sh.status.borrow().sessions.is_empty() {
        return Err("end the remote session first: device access is changed only locally".into());
    }
    let access = access.normalize();
    let not_pinned = || "this device is not remembered any more".to_string();
    let old = sh.pins.access(&peer).ok_or_else(not_pinned)?;
    if old == access {
        return Ok(());
    }
    let write = |a: DeviceAccess| {
        let pins = sh.pins.clone();
        async move {
            tokio::task::spawn_blocking(move || pins.set_access(&peer, a))
                .await
                .unwrap_or_else(|e| Err(e.to_string()))
        }
    };
    // An error can still leave a changed store. Recheck any pending admission.
    policy.changed = true;
    if !write(access.clone()).await? {
        return Err(not_pinned());
    }
    let ev = AuditEvent::AccessChanged {
        peer,
        permissions: access.granted_permissions(),
        secure_desktop: access.secure_desktop,
        tailnet_login: access.tailnet_login,
        tailnet_no_password: access.tailnet_no_password,
    };
    if let Err(e) = sh.audit(ev).await {
        let _ = write(old).await; // no unrecorded change
        return Err(e.to_string());
    }
    Ok(())
}

/// B11-TAILACL `HostCommand::SetTailnetRules`: as `set_access`, refused while any session runs
/// (a remote viewer with control could otherwise let itself in without asking). Stored, then
/// audited; an unrecorded change is undone (to the old rules, or none if they were unreadable).
pub(crate) async fn set_tailnet_rules(sh: &Shared, rules: TailnetRules) -> Result<(), String> {
    let mut policy = sh.rules_gen.begin();
    if !sh.status.borrow().sessions.is_empty() {
        return Err(
            "end the remote session first: Tailscale access is changed only locally".into(),
        );
    }
    let mut rules = normalize_rules(rules);
    policy.changed = true;
    let changed = rules_io(sh, move |s| {
        let old = s.rules().unwrap_or_default();
        // bound viewer keys are the host's own record: never set from the UI
        rules.keys = old.keys.clone();
        if old == rules {
            return Ok(None);
        }
        s.set_rules(&rules)?;
        Ok(Some((old, rules)))
    })
    .await;
    policy.changed = !matches!(&changed, Ok(None));
    let Some((old, rules)) = changed? else {
        return Ok(());
    };
    if let Err(e) = sh.audit(AuditEvent::TailnetRulesChanged { rules }).await {
        // no unrecorded change (keys bound meanwhile stay)
        let _ = rules_io(sh, move |s| {
            let mut now = s.rules()?;
            (now.account, now.devices) = (old.account, old.devices);
            s.set_rules(&now)
        })
        .await;
        return Err(e.to_string());
    }
    Ok(())
}

pub(crate) struct KeyUndo {
    written: TailnetKey,
    previous: Option<TailnetKey>,
}

impl KeyUndo {
    pub async fn run(self, sh: &Shared) -> Result<bool, String> {
        rules_io(sh, move |store| self.restore(store)).await
    }

    fn restore(self, store: &dyn TailnetRuleStore) -> Result<bool, String> {
        let mut rules = store.rules()?;
        let Some(index) = rules.keys.iter().position(|key| key == &self.written) else {
            return Ok(false);
        };
        rules.keys.remove(index);
        rules.keys.extend(self.previous);
        store.set_rules(&rules)?;
        Ok(true)
    }
}

/// Bind the viewer key on first use, or replace it after the owner's consent.
pub(crate) async fn bind_key(
    admission: &crate::session::Admission,
    id: &TailnetIdentity,
    replace: bool,
) -> Result<Option<KeyUndo>, String> {
    let sh = &admission.sh;
    let key = admission.conn.peer().device_id;
    let (node, name) = (id.node_id.clone(), id.node_name.clone());
    let lookup = node.clone();
    let previous = rules_io(sh, move |s| {
        Ok(s.rules()?
            .keys
            .into_iter()
            .find(|entry| entry.node_id == lookup))
    })
    .await?;
    if admission.stale() {
        return Err("policy changed".into());
    }
    match previous.as_ref().map(|entry| entry.key) {
        Some(k) if k == key => return Ok(None),
        Some(_) if !replace => return Err("node binding changed".into()),
        _ => {}
    }

    // Audit first so a second handshake cannot use an unrecorded binding.
    sh.audit(AuditEvent::TailnetKeyBound {
        node_id: node.clone(),
        node_name: name.clone(),
        key,
        previous: previous.as_ref().map(|entry| entry.key),
    })
    .await
    .map_err(|e| e.to_string())?;

    let written = TailnetKey {
        node_id: node.clone(),
        name,
        key,
    };
    let check = admission.clone();
    let result = rules_io(sh, move |s| {
        let mut rules = s.rules()?;
        if check.stale() {
            return Err("policy changed".into());
        }
        let current = rules
            .keys
            .iter()
            .find(|entry| entry.node_id == written.node_id);
        if current != previous.as_ref() {
            return if current.is_some_and(|entry| entry.key == key) {
                Ok((Ok(None), true))
            } else {
                Err("node binding changed".into())
            };
        }
        rules.bind_key(&written.node_id, &written.name, key);
        s.set_rules(&rules)?;
        let undo = KeyUndo { written, previous };
        if check.stale() {
            let reverted = crate::session::rollback_result(&check.sh, undo.restore(s), "key");
            return Ok((Err("policy changed".into()), reverted));
        }
        Ok((Ok(Some(undo)), false))
    })
    .await;
    match result {
        Ok((outcome, reverted)) => {
            if reverted {
                sh.audit_reverted(key, Some(node)).await;
            }
            outcome
        }
        Err(e) => {
            sh.audit_reverted(key, Some(node)).await;
            Err(e)
        }
    }
}

/// `HostCommand::ForgetTailnetKey`: the next "Allow" admission from the node binds a key again.
/// Refused while any session runs, like the rules themselves.
pub(crate) async fn forget_key(sh: &Shared, node_id: String) -> Result<(), String> {
    let mut policy = sh.rules_gen.begin();
    if !sh.status.borrow().sessions.is_empty() {
        return Err(
            "end the remote session first: Tailscale access is changed only locally".into(),
        );
    }
    let n = node_id.clone();
    policy.changed = true;
    let gone = rules_io(sh, move |s| {
        let mut r = s.rules()?;
        let Some(i) = r.keys.iter().position(|k| k.node_id == n) else {
            return Ok(None);
        };
        let gone = r.keys.remove(i);
        s.set_rules(&r)?;
        Ok(Some(gone))
    })
    .await;
    policy.changed = !matches!(&gone, Ok(None));
    let Some(gone) = gone? else {
        return Ok(());
    };
    let ev = AuditEvent::TailnetKeyForgotten {
        node_id,
        key: gone.key,
    };
    if let Err(e) = sh.audit(ev).await {
        let _ = rules_io(sh, move |s| {
            let mut r = s.rules()?;
            if r.key(&gone.node_id).is_none() {
                r.keys.push(gone);
                s.set_rules(&r)?;
            }
            Ok(())
        })
        .await;
        return Err(e.to_string());
    }
    Ok(())
}

// A single worker owns the read-modify-write sequence for the rules file.
type RulesJob = Box<dyn FnOnce(&dyn TailnetRuleStore) + Send>;
pub(crate) type RulesIo = tokio::sync::mpsc::Sender<RulesJob>;

pub(crate) fn rules_worker(store: std::sync::Arc<dyn TailnetRuleStore>) -> RulesIo {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<RulesJob>(rc_proto::limits::MAX_PREAUTH_CONNS);
    tokio::spawn(async move {
        while let Some(job) = rx.recv().await {
            let store = store.clone();
            let _ = tokio::task::spawn_blocking(move || job(&*store)).await;
        }
    });
    tx
}

async fn rules_io<T: Send + 'static>(
    sh: &Shared,
    f: impl FnOnce(&dyn TailnetRuleStore) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    sh.rules_io
        .send(Box::new(move |store| {
            if !tx.is_closed() {
                let _ = tx.send(f(store));
            }
        }))
        .await
        .map_err(|e| e.to_string())?;
    rx.await.map_err(|e| e.to_string())?
}

/// One rule per node (the first), device rules need a node ID and a login; "use the account
/// rule" is no account rule; permissions as the presets give them (VIEW included).
fn normalize_rules(r: TailnetRules) -> TailnetRules {
    let mut r = r.normalize_sound();
    let fix = |p: rc_core::Permissions| (p | rc_core::Permissions::VIEW).normalize();
    if r.account.mode == TailnetMode::Account {
        r.account.mode = TailnetMode::Otp;
    }
    r.account.permissions = fix(r.account.permissions);
    let mut seen = std::collections::HashSet::new();
    r.devices
        .retain(|d| !d.node_id.is_empty() && !d.login.is_empty() && seen.insert(d.node_id.clone()));
    for d in &mut r.devices {
        d.rule.permissions = fix(d.rule.permissions);
    }
    r
}

/// `HostCommand::SetUnattended`. Only the local UI holds the command channel; turning on or
/// changing the password is also refused while any session runs (a remote viewer with control
/// could otherwise drive the local settings).
pub(crate) async fn set(sh: &Shared, password: Option<Zeroizing<String>>) -> Result<(), String> {
    let mut policy = sh.unattended_gen.begin();
    let on = password.is_some();
    if on && !sh.status.borrow().sessions.is_empty() {
        return Err(
            "end the remote session first: unattended access is changed only locally".into(),
        );
    }
    let before = current(sh).await;
    policy.changed = true;
    let store = sh.unattended.clone();
    let r = tokio::task::spawn_blocking(move || {
        let record = match password {
            Some(pw) => Some(rc_auth::unattended_record(&pw).map_err(|_| {
                format!(
                    "the password needs {}–{} characters",
                    rc_auth::MIN_PASSWORD_CHARS,
                    rc_auth::MAX_PASSWORD_BYTES
                )
            })?),
            None => None,
        };
        store.set_record(record.as_deref().map(|r| &r[..]))
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    // a failed change may still have changed the store half way (off: the marker is gone but the
    // keystore entry stays; a new password stored but not read back): whatever it left counts
    end_unattended_sessions(sh).await;
    let enabled = match &r {
        Ok(()) => on,
        Err(_) => {
            let after = current(sh).await;
            if after == before {
                return r; // nothing changed
            }
            after.is_some()
        }
    };
    if let Err(e) = sh.audit(AuditEvent::UnattendedChanged { enabled }).await {
        if enabled {
            // no unrecorded way in: undo
            let store = sh.unattended.clone();
            let _ = tokio::task::spawn_blocking(move || store.set_record(None)).await;
        }
        return Err(e.to_string());
    }
    r
}

/// The record the handshake would use now (an unreadable keystore = off, as there).
async fn current(sh: &Shared) -> Option<Zeroizing<Vec<u8>>> {
    let store = sh.unattended.clone();
    tokio::task::spawn_blocking(move || store.record())
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
}

/// The record changed (off or a new password): sessions it let in end now with `Policy` (their
/// SessionEnd audit says so). Attended sessions stay.
async fn end_unattended_sessions(sh: &Shared) {
    let found: Vec<_> = lock(&sh.unattended_sessions)
        .iter()
        .map(|(id, peer)| (*id, *peer))
        .collect();
    for (id, peer) in found {
        let tx = lock(&sh.sessions).get(&id).cloned();
        if let Some(tx) = tx {
            tx.send(HostCommand::RevokeDevice(peer)).await;
        }
    }
}

/// `HostCommand::RevokeDevice`: the pin is already gone from the store (so no new Pinned /
/// PinnedPassword login); record it and end that device's sessions now.
pub(crate) async fn revoke(sh: &Shared, peer: DeviceId) {
    if let Some(pending) = lock(&sh.pending_grants)
        .remove(&peer)
        .and_then(|p| p.upgrade())
    {
        pending.store(true, Ordering::Release);
    }
    let ids: Vec<_> = sh
        .status
        .borrow()
        .sessions
        .iter()
        .filter(|s| s.peer == peer)
        .map(|s| s.id)
        .collect();
    for id in ids {
        let tx = lock(&sh.sessions).get(&id).cloned();
        if let Some(tx) = tx {
            tx.send(HostCommand::EndSession(id)).await;
        }
    }
    if let Err(e) = sh.audit(AuditEvent::PinRemoved { peer }).await {
        sh.status
            .send_modify(|s| s.last_error = Some(e.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn revision_settles_after_unchanged_and_unwound_writes() {
        let revision = Revision::default();
        let write = revision.begin();
        assert_eq!(revision.get(), 1);
        drop(write);
        assert_eq!(revision.settled().await, 0);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut write = revision.begin();
            write.changed = true;
            panic!("writer failed");
        }));
        assert_eq!(revision.settled().await, 2);
    }
}
