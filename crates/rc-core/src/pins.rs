//! M2 write side of the host pin store (plan §4.1 `ConsentDecision.remember`, §8 M2 TOFU pin).

use crate::{DeviceId, NoPins, PinLookup};
use std::sync::Arc;

pub type PinUndo = Box<dyn FnOnce() -> Result<bool, String> + Send>;

/// Host-side pin store. rc-host calls `remember` after a granted consent with `remember: true`
/// (new pin) and for every granted session of an already pinned device (refreshes last seen).
pub trait PinStore: PinLookup {
    /// Pin `peer` with its (sanitized, self-claimed) label, or refresh an existing pin. Err = not stored.
    fn remember(&self, peer: &DeviceId, label: &str) -> Result<(), String>;
    /// `remember` after a grant: a new pin gets exactly `granted` as its access (what it may then
    /// get unattended and pre-checked), never more; an existing pin keeps its access. The default
    /// (test stores) ignores `granted`.
    fn remember_granted(
        &self,
        peer: &DeviceId,
        label: &str,
        _granted: crate::Permissions,
    ) -> Result<(), String> {
        self.remember(peer, label)
    }
    /// Insert only if absent. The returned action reports whether it removed the unchanged insertion.
    fn insert_granted(
        self: Arc<Self>,
        _peer: &DeviceId,
        _label: &str,
        _granted: crate::Permissions,
        _login: Option<&str>,
    ) -> Result<Option<PinUndo>, String> {
        Err("pin insertion with rollback unsupported".into())
    }
    /// B6-PERMS: replace the access profile of a pinned device. Ok(false) = not pinned.
    fn set_access(&self, _peer: &DeviceId, _access: crate::DeviceAccess) -> Result<bool, String> {
        Err("pin store disabled".into())
    }
    /// §12 #11: the host's own whois named `login` for a granted session of `peer` over the
    /// tailnet. Updates an existing pin only (the "last seen" login the local UI may bind to).
    fn seen_tailnet(&self, _peer: &DeviceId, _login: &str) -> Result<(), String> {
        Ok(())
    }
    /// Last seen of an existing pin only (its label stays the one it was pinned with): never
    /// re-creates a pin revoked meanwhile.
    fn refresh(&self, _peer: &DeviceId, _label: &str) -> Result<(), String> {
        Ok(())
    }
}

impl PinStore for NoPins {
    fn remember(&self, _peer: &DeviceId, _label: &str) -> Result<(), String> {
        Err("pin store disabled".into())
    }
}
