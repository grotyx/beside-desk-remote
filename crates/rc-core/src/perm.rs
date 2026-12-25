bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize)]
    pub struct Permissions: u32 {
        const VIEW                = 1 << 0;
        const INPUT               = 1 << 1;
        const CLIP_HOST_TO_VIEWER = 1 << 2;
        const CLIP_VIEWER_TO_HOST = 1 << 3;
        const FILE_HOST_TO_VIEWER = 1 << 4;
        const FILE_VIEWER_TO_HOST = 1 << 5;
        const AUDIO               = 1 << 6;
    }
}

impl Permissions {
    pub const ALL_EXCEPT_SOUND: Self = Self::from_bits_retain(0x3f);

    /// VIEW is required for control and sound.
    pub fn normalize(self) -> Self {
        let mut p = Self::from_bits_truncate(self.bits());
        if !p.contains(Self::VIEW) {
            p.remove(Self::INPUT | Self::AUDIO);
        }
        p
    }
}

/// B6-PERMS (owner decision §12 #10): what the host gives one remembered (pinned) device without
/// asking: the whole unattended grant, mid-session requests of an unattended session, and the
/// pre-checked rows of the consent sheet. Changed only in the host's local UI.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceAccess {
    #[serde(with = "stored_permissions")]
    pub permissions: Permissions,
    #[serde(default)]
    pub sound_allowed: bool,
    /// B6-SECDESK: also see and control the secure desktop (sign-in screen, lock screen, UAC
    /// prompts) in unattended sessions of the Windows service. Never on without INPUT.
    #[serde(default)]
    pub secure_desktop: bool,
    /// "Require Tailscale" (§12 #11 A): unattended from this device only over the tailnet from this
    /// Tailscale login, as the host's own whois reports it (never a value the remote sent).
    #[serde(default)]
    pub tailnet_login: Option<String>,
    /// "Tailscale login instead of password" (§12 #11 B): with `tailnet_login` only.
    #[serde(default)]
    pub tailnet_no_password: bool,
}

impl Default for DeviceAccess {
    /// What every pin got before profiles existed: view and control, no Tailscale rule.
    fn default() -> Self {
        Self {
            permissions: Permissions::VIEW.union(Permissions::INPUT),
            sound_allowed: false,
            secure_desktop: false,
            tailnet_login: None,
            tailnet_no_password: false,
        }
    }
}

pub(crate) mod stored_permissions {
    use super::Permissions;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(p: &Permissions, serializer: S) -> Result<S::Ok, S::Error> {
        (*p - Permissions::AUDIO).normalize().serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Permissions, D::Error> {
        Ok((Permissions::deserialize(d)? - Permissions::AUDIO).normalize())
    }
}

impl DeviceAccess {
    pub fn granted_permissions(&self) -> Permissions {
        let mut p = self.permissions - Permissions::AUDIO;
        p.set(Permissions::AUDIO, self.sound_allowed);
        p.normalize()
    }

    /// Grantable bits only; secure desktop only with INPUT; no password skip without a login.
    pub fn normalize(self) -> Self {
        let permissions = (self.permissions - Permissions::AUDIO).normalize();
        Self {
            permissions,
            sound_allowed: self.sound_allowed && permissions.contains(Permissions::VIEW),
            secure_desktop: self.secure_desktop && permissions.contains(Permissions::INPUT),
            tailnet_no_password: self.tailnet_no_password && self.tailnet_login.is_some(),
            tailnet_login: self.tailnet_login,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Permissions as P;

    #[test]
    fn device_access_normalize() {
        let a = super::DeviceAccess {
            permissions: P::VIEW | P::AUDIO,
            sound_allowed: false,
            secure_desktop: true,
            tailnet_login: None,
            tailnet_no_password: true,
        };
        let want = super::DeviceAccess {
            permissions: P::VIEW,
            ..Default::default()
        };
        assert_eq!(
            a.normalize(),
            want,
            "no secure desktop without INPUT, no password skip without a login"
        );
        assert_eq!(
            super::DeviceAccess::default().permissions,
            P::VIEW | P::INPUT
        );
    }

    #[test]
    fn normalize() {
        assert_eq!((P::INPUT | P::AUDIO).normalize(), P::empty());
        assert_eq!(
            (P::VIEW | P::INPUT | P::AUDIO).normalize(),
            P::VIEW | P::INPUT | P::AUDIO
        );
        assert_eq!(P::from_bits_truncate(u32::MAX).normalize(), P::all());
    }
}
