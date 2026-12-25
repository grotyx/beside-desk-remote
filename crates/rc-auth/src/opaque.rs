//! M4 unattended password: OPAQUE (opaque-ke 4.0.1, Ristretto255, 3DH-SHA512, Argon2id KSF),
//! plan §4.3 PinnedPassword. KE1/KE2/KE3 travel as three `AuthStep`s. The login context is
//! T_pw = SHA-256( lp("rc-auth-v1/opaque") ‖ C ‖ E ), so a login only completes on this TLS
//! connection between these two device ids. The host keeps only the server record (no password).

use crate::{AuthError, Transcript, lp};
use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup, TripleDh,
};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

struct Cs;
impl CipherSuite for Cs {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2_10::Sha512>;
    type Ksf = Argon2<'static>;
}

/// Argon2id 64 MiB / t=3 / p=1 (plan §6). It runs on the viewer (client) at every login and on
/// the host at registration. Measured with `cargo test --release -p rc-auth -- --ignored
/// ksf_cost --nocapture` on the RTX PRO 6000 box (x86_64), 2026-11-16: 58–73 ms per run; a 5x
/// slower low-end ARM viewer stays under ~0.4 s, so the plan values stay.
/// Fixed, not tunable: registration and login must use the same parameters, and the viewer has no
/// way to learn other ones. A change needs a new `RECORD_VERSION` and re-registration.
const KSF_M_KIB: u32 = 64 * 1024;
const KSF_T: u32 = 3;
const KSF_P: u32 = 1;
/// Record = RECORD_VERSION ‖ lp(ServerSetup) ‖ lp(password file).
const RECORD_VERSION: u8 = 1;
/// One unattended password per host profile: a fixed OPAQUE credential identifier.
const CREDENTIAL_ID: &[u8] = b"rc-unattended";
pub const MIN_PASSWORD_CHARS: usize = 8;
pub const MAX_PASSWORD_BYTES: usize = 128;

fn ksf() -> Argon2<'static> {
    let p = Params::new(KSF_M_KIB, KSF_T, KSF_P, None).expect("valid Argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
}

/// The unattended password policy (also checked before anything changes, e.g. service setup).
pub fn password_ok(pw: &str) -> bool {
    pw.chars().count() >= MIN_PASSWORD_CHARS && pw.len() <= MAX_PASSWORD_BYTES
}

impl Transcript {
    /// T_pw (module doc). No exporter = fail closed.
    fn opaque_context(&self) -> Result<[u8; 32], AuthError> {
        let e = self.e.ok_or(AuthError::BadInput)?;
        let mut h = Sha256::new();
        lp(&mut h, b"rc-auth-v1/opaque");
        h.update(self.c);
        h.update(e);
        Ok(h.finalize().into())
    }
}

/// Host side, local only: registers `password` and returns the server record to keep in the OS
/// keystore. Runs the Argon2id KSF once (call it on a blocking thread). Err(BadInput) = the
/// password is shorter than `MIN_PASSWORD_CHARS` or longer than `MAX_PASSWORD_BYTES`.
pub fn unattended_record(password: &str) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    if !password_ok(password) {
        return Err(AuthError::BadInput);
    }
    let pw = password.as_bytes();
    let rng = &mut OsRng;
    let c = |_| AuthError::Crypto;
    let setup = ServerSetup::<Cs>::new(rng);
    let start = ClientRegistration::<Cs>::start(rng, pw).map_err(c)?;
    let req = RegistrationRequest::deserialize(&start.message.serialize()).map_err(c)?;
    let resp = ServerRegistration::<Cs>::start(&setup, req, CREDENTIAL_ID).map_err(c)?;
    let resp = RegistrationResponse::deserialize(&resp.message.serialize()).map_err(c)?;
    let k = ksf();
    let params = ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&k));
    let fin = start.state.finish(rng, pw, resp, params).map_err(c)?;
    let upload = RegistrationUpload::<Cs>::deserialize(&fin.message.serialize()).map_err(c)?;
    let file = ServerRegistration::<Cs>::finish(upload).serialize();
    let setup = Zeroizing::new(setup.serialize().to_vec());
    let mut rec = Zeroizing::new(Vec::with_capacity(1 + 8 + setup.len() + file.len()));
    rec.push(RECORD_VERSION);
    for part in [&setup[..], &file[..]] {
        rec.extend_from_slice(&(part.len() as u32).to_le_bytes());
        rec.extend_from_slice(part);
    }
    Ok(rec)
}

/// -> (ServerSetup, password file). Anything malformed = BadInput.
fn parse_record(rec: &[u8]) -> Result<(ServerSetup<Cs>, ServerRegistration<Cs>), AuthError> {
    let (&ver, mut rest) = rec.split_first().ok_or(AuthError::BadInput)?;
    if ver != RECORD_VERSION {
        return Err(AuthError::BadInput);
    }
    let mut take = || -> Result<&[u8], AuthError> {
        let (n, r) = rest.split_first_chunk::<4>().ok_or(AuthError::BadInput)?;
        let n = u32::from_le_bytes(*n) as usize;
        let (part, r) = r.split_at_checked(n).ok_or(AuthError::BadInput)?;
        rest = r;
        Ok(part)
    };
    let setup = ServerSetup::<Cs>::deserialize(take()?).map_err(|_| AuthError::BadInput)?;
    let file = ServerRegistration::<Cs>::deserialize(take()?).map_err(|_| AuthError::BadInput)?;
    if !rest.is_empty() {
        return Err(AuthError::BadInput);
    }
    Ok((setup, file))
}

/// Viewer (OPAQUE client). The password stays in zeroized memory until KE3 is made.
pub struct ViewerPassword {
    login: ClientLogin<Cs>,
    password: Zeroizing<Vec<u8>>,
    context: [u8; 32],
}

impl ViewerPassword {
    /// -> (state, KE1)
    pub fn start(password: &str, t: Transcript) -> Result<(Self, Vec<u8>), AuthError> {
        if !password_ok(password) {
            return Err(AuthError::BadInput);
        }
        let context = t.opaque_context()?;
        let password = Zeroizing::new(password.as_bytes().to_vec());
        let s = ClientLogin::<Cs>::start(&mut OsRng, &password).map_err(|_| AuthError::Crypto)?;
        let ke1 = s.message.serialize().to_vec();
        let v = ViewerPassword {
            login: s.state,
            password,
            context,
        };
        Ok((v, ke1))
    }

    /// KE2 -> KE3. Runs the KSF (~100+ ms: call it on a blocking thread). A wrong password, a
    /// host without the record or another connection's context all fail here: send nothing.
    pub fn on_ke2(self, ke2: &[u8]) -> Result<Vec<u8>, AuthError> {
        let resp = CredentialResponse::<Cs>::deserialize(ke2).map_err(|_| AuthError::BadMessage)?;
        let k = ksf();
        let params =
            ClientLoginFinishParameters::new(Some(&self.context), Identifiers::default(), Some(&k));
        let fin = self
            .login
            .finish(&mut OsRng, &self.password, resp, params)
            .map_err(|_| AuthError::ConfirmMismatch)?;
        Ok(fin.message.serialize().to_vec())
    }
}

/// Host (OPAQUE server). The viewer proves first: the host learns success only from KE3.
pub struct HostPassword {
    login: ServerLogin<Cs>,
    context: [u8; 32],
}

impl HostPassword {
    /// KE1 -> (state, KE2). `record` = what `unattended_record` made.
    pub fn respond(record: &[u8], t: Transcript, ke1: &[u8]) -> Result<(Self, Vec<u8>), AuthError> {
        let context = t.opaque_context()?;
        let (setup, file) = parse_record(record)?;
        let req = CredentialRequest::<Cs>::deserialize(ke1).map_err(|_| AuthError::BadMessage)?;
        let params = ServerLoginParameters {
            context: Some(&context),
            identifiers: Identifiers::default(),
        };
        let s = ServerLogin::start(&mut OsRng, &setup, Some(file), req, CREDENTIAL_ID, params)
            .map_err(|_| AuthError::BadMessage)?;
        let ke2 = s.message.serialize().to_vec();
        Ok((
            HostPassword {
                login: s.state,
                context,
            },
            ke2,
        ))
    }

    /// KE3 checks out = the viewer knew the password on this connection.
    pub fn on_ke3(self, ke3: &[u8]) -> Result<(), AuthError> {
        let fin =
            CredentialFinalization::<Cs>::deserialize(ke3).map_err(|_| AuthError::BadMessage)?;
        let params = ServerLoginParameters {
            context: Some(&self.context),
            identifiers: Identifiers::default(),
        };
        self.login
            .finish(fin, params)
            .map(|_| ())
            .map_err(|_| AuthError::ConfirmMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rc_core::DeviceId;
    use std::sync::OnceLock;

    const PW: &str = "correct horse battery";

    fn record() -> &'static [u8] {
        static R: OnceLock<Zeroizing<Vec<u8>>> = OnceLock::new();
        R.get_or_init(|| unattended_record(PW).unwrap())
    }

    fn t(e: u8) -> Transcript {
        Transcript::new(&DeviceId([1; 32]), &DeviceId([2; 32]), b"ch", b"sh").with_exporter([e; 32])
    }

    fn login(pw: &str, viewer_t: Transcript, host_t: Transcript) -> Result<(), AuthError> {
        let (v, ke1) = ViewerPassword::start(pw, viewer_t)?;
        let (h, ke2) = HostPassword::respond(record(), host_t, &ke1)?;
        let ke3 = v.on_ke2(&ke2)?;
        h.on_ke3(&ke3)
    }

    #[test]
    fn right_password_logs_in() {
        assert_eq!(record()[0], RECORD_VERSION);
        assert!(!record().windows(PW.len()).any(|w| w == PW.as_bytes()));
        login(PW, t(7), t(7)).unwrap();
    }

    #[test]
    fn wrong_password_fails_at_the_viewer() {
        assert!(matches!(
            login("correct horse battery!", t(7), t(7)),
            Err(AuthError::ConfirmMismatch)
        ));
    }

    #[test]
    fn other_connection_context_fails() {
        // a relay between two connections has two different exporters
        assert!(login(PW, t(7), t(8)).is_err());
    }

    #[test]
    fn bad_inputs_fail_closed() {
        assert!(matches!(
            unattended_record("short"),
            Err(AuthError::BadInput)
        ));
        let no_e = Transcript::new(&DeviceId([1; 32]), &DeviceId([2; 32]), b"", b"");
        assert!(ViewerPassword::start(PW, no_e).is_err());
        let (_, ke1) = ViewerPassword::start(PW, t(1)).unwrap();
        let mut bad = record().to_vec();
        bad[0] = 9;
        assert!(HostPassword::respond(&bad, t(1), &ke1).is_err());
        assert!(HostPassword::respond(&record()[..40], t(1), &ke1).is_err());
        assert!(HostPassword::respond(record(), t(1), &ke1[..10]).is_err());
        let (h, _) = HostPassword::respond(record(), t(1), &ke1).unwrap();
        assert!(h.on_ke3(&[0u8; 64]).is_err());
    }

    /// Plan §6 "measure then fix": `cargo test --release -p rc-auth -- --ignored ksf_cost --nocapture`
    #[test]
    #[ignore]
    fn ksf_cost() {
        let mut out = [0u8; 64];
        for _ in 0..3 {
            let t = std::time::Instant::now();
            ksf()
                .hash_password_into(b"pw", b"saltsaltsaltsalt", &mut out)
                .unwrap();
            println!("Argon2id 64 MiB/3/1: {:?}", t.elapsed());
        }
    }
}
