//! B9-AUTO: the bundled virtual display (VirtualDrivers/Virtual-Display-Driver 25.7.23, MIT,
//! IddCx/UMDF; PLAN §11.1). The MSI puts its signed package in `Program Files\BesideDesk\vdd`;
//! `besidedesk display-driver install|uninstall` (SYSTEM, from the MSI) installs or removes it the
//! way devcon does, and the service turns the device on only while no real monitor is there.
//! Cross-checked on the build machine; runs on Windows only.
#![allow(unsafe_code)] // SetupAPI, CryptoAPI, WinTrust, QueryDisplayConfig

use crate::policy::{self, VddState};
use crate::win::{last_error, wide};
use std::ffi::{OsString, c_void};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_Status, CM_PROB_DISABLED, CR_SUCCESS, DICD_GENERATE_ID, DICS_DISABLE,
    DICS_ENABLE, DICS_FLAG_CONFIGSPECIFIC, DICS_FLAG_GLOBAL, DICS_PROPCHANGE, DIF_PROPERTYCHANGE,
    DIF_REGISTERDEVICE, DIF_REMOVE, DIGCF_PRESENT, DN_HAS_PROBLEM, GUID_DEVCLASS_DISPLAY,
    GUID_DEVCLASS_MONITOR, HDEVINFO, INF_STYLE_WIN4, INFCONTEXT, INFINFO_INF_NAME_IS_ABSOLUTE,
    INSTALLFLAG_NONINTERACTIVE, MAX_CLASS_NAME_LEN, MAX_DEVICE_ID_LEN, SP_CLASSINSTALL_HEADER,
    SP_DEVINFO_DATA, SP_ORIGINAL_FILE_INFO_W, SP_PROPCHANGE_PARAMS, SPDRP_HARDWAREID,
    SUOI_FORCEDELETE, SetupCloseInfFile, SetupDiCallClassInstaller, SetupDiCreateDeviceInfoList,
    SetupDiCreateDeviceInfoW, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceRegistryPropertyW,
    SetupDiGetINFClassW, SetupDiSetClassInstallParamsW, SetupDiSetDeviceRegistryPropertyW,
    SetupFindFirstLineW, SetupGetInfInformationW, SetupGetStringFieldW, SetupOpenInfFileW,
    SetupQueryInfOriginalFileInformationW, SetupUninstallOEMInfW,
    UpdateDriverForPlugAndPlayDevicesW,
};
use windows_sys::Win32::Devices::Display::{
    DISPLAYCONFIG_MODE_INFO, DISPLAYCONFIG_PATH_INFO, GetDisplayConfigBufferSizes,
    QDC_ONLY_ACTIVE_PATHS, QueryDisplayConfig,
};
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_FIND_EXISTING, CERT_NAME_STR_REVERSE_FLAG,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE,
    CERT_SHA1_HASH_PROP_ID, CERT_STORE_ADD_NEW, CERT_STORE_PROV_SYSTEM_W,
    CERT_SYSTEM_STORE_LOCAL_MACHINE, CERT_X500_NAME_STR, CMSG_SIGNER_CERT_INFO_PARAM,
    CertAddCertificateContextToStore, CertCloseStore, CertDeleteCertificateFromStore,
    CertFindCertificateInStore, CertFreeCertificateContext, CertGetCertificateContextProperty,
    CertGetSubjectCertificateFromStore, CertNameToStrW, CertOpenStore, CryptMsgClose,
    CryptMsgGetParam, CryptQueryObject, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_IGNORE, WTD_UI_NONE, WinVerifyTrust,
};
use windows_sys::core::GUID;

/// The package files the MSI installs (from the release zip's `SignedDrivers\x86\VDD`, which
/// holds the x64 = NTamd64 driver).
pub const INF: &str = "MttVDD.inf";
pub const CAT: &str = "mttvdd.cat";
pub const SETTINGS: &str = "vdd_settings.xml";
/// Where the driver reads its settings (`C:\VirtualDisplayDriver`, the project's README).
const SETTINGS_DIR: &str = "VirtualDisplayDriver";
/// The catalog's signer, as build-msi.ps1 checked it (Get-AuthenticodeSignature).
pub const SIGNER: &str = "CN=SignPath Foundation, O=SignPath Foundation, L=Lewes, S=Delaware, C=US";
/// `[Version] Provider` and original INF name of the package in the driver store.
const PROVIDER: &str = "MikeTheTech";
const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

fn from_wide(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..n])
        .to_string_lossy()
        .into_owned()
}

fn check(ok: i32, what: &str) -> io::Result<()> {
    if ok == 0 {
        Err(last_error(what))
    } else {
        Ok(())
    }
}

// ---- certificates ----

struct Cert(*const CERT_CONTEXT);

impl Drop for Cert {
    fn drop(&mut self) {
        // SAFETY: a context this value owns, freed once.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

struct Store(HCERTSTORE);

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: a store this value opened, closed once.
        unsafe { CertCloseStore(self.0, 0) };
    }
}

struct Msg(*mut c_void);

impl Drop for Msg {
    fn drop(&mut self) {
        // SAFETY: a message handle from CryptQueryObject, closed once.
        unsafe { CryptMsgClose(self.0) };
    }
}

/// The catalog's Authenticode signature is valid (WinVerifyTrust: signature, chain to a trusted
/// root, code-signing use; no revocation check, the MSI may run offline). CryptQueryObject below
/// only parses it.
fn verify_catalog(cat: &Path) -> io::Result<()> {
    let path = wide(cat);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_IGNORE,
        ..Default::default()
    };
    data.Anonymous.pFile = &mut file;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: no window; the data and the file info it points to outlive the call; no state kept.
    let r = unsafe { WinVerifyTrust(null_mut(), &mut action, (&raw mut data).cast()) };
    if r != 0 {
        return Err(io::Error::other(format!(
            "catalog signature not valid (WinVerifyTrust {:#010x})",
            r as u32
        )));
    }
    Ok(())
}

/// The certificate that signed the catalog (PKCS #7 signer 0).
fn catalog_signer(cat: &Path) -> io::Result<Cert> {
    let path = wide(cat);
    let (mut store, mut msg) = (null_mut(), null_mut());
    // SAFETY: a NUL-terminated path; the out pointers receive a store and a message we close.
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut store,
            &mut msg,
            null_mut(),
        )
    };
    check(ok, "catalog")?;
    let (store, msg) = (Store(store), Msg(msg));
    let mut size = 0u32;
    check(
        // SAFETY: size query, then a buffer of that size (u64s: CERT_INFO needs pointer alignment).
        unsafe { CryptMsgGetParam(msg.0, CMSG_SIGNER_CERT_INFO_PARAM, 0, null_mut(), &mut size) },
        "catalog signer",
    )?;
    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    check(
        // SAFETY: the buffer has the size the query returned.
        unsafe {
            CryptMsgGetParam(
                msg.0,
                CMSG_SIGNER_CERT_INFO_PARAM,
                0,
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        },
        "catalog signer",
    )?;
    // SAFETY: the buffer holds the CERT_INFO (issuer + serial) the message returned.
    let c = unsafe { CertGetSubjectCertificateFromStore(store.0, ENCODING, buf.as_ptr().cast()) };
    if c.is_null() {
        return Err(last_error("catalog signer certificate"));
    }
    Ok(Cert(c))
}

fn subject(c: &Cert) -> String {
    let mut buf = [0u16; 512];
    // SAFETY: a live context; the buffer length is passed.
    unsafe {
        CertNameToStrW(
            ENCODING,
            &(*(*c.0).pCertInfo).Subject,
            CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    };
    from_wide(&buf)
}

/// SHA-1 thumbprint, as Windows prints it.
fn sha1_thumbprint(c: &Cert) -> io::Result<String> {
    let mut hash = [0u8; 20];
    let mut n = hash.len() as u32;
    check(
        // SAFETY: a live context and a buffer of the passed size.
        unsafe {
            CertGetCertificateContextProperty(
                c.0,
                CERT_SHA1_HASH_PROP_ID,
                hash.as_mut_ptr().cast(),
                &mut n,
            )
        },
        "catalog signer thumbprint",
    )?;
    Ok(policy::thumbprint(&hash[..(n as usize).min(hash.len())]))
}

fn trusted_publishers() -> io::Result<Store> {
    let name = wide("TrustedPublisher");
    // SAFETY: the system store provider with a NUL-terminated store name.
    let s = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
            name.as_ptr().cast(),
        )
    };
    if s.is_null() {
        return Err(last_error("LocalMachine\\TrustedPublisher"));
    }
    Ok(Store(s))
}

/// The catalog's signer in LocalMachine\TrustedPublisher for as long as this lives, only if it
/// was not there already (then nothing is added or removed). Windows installs a driver without
/// asking "Would you like to install this device software?" only from a trusted publisher, and
/// the MSI's custom action cannot show that question (0xE0000242). Removed on drop: after the
/// install, whether it worked or not, also on a panic.
/// Residual risk: for those seconds every driver signed with this same SignPath Foundation
/// certificate installs silently, also one someone else installs at that moment (it still needs
/// an administrator; SignPath Foundation signs many open-source projects).
struct Trusted(Option<Cert>);

impl Trusted {
    fn add(store: &Store, cert: &Cert) -> io::Result<Self> {
        // SAFETY: live store and context; a found copy is freed at once.
        let found = unsafe {
            CertFindCertificateInStore(
                store.0,
                ENCODING,
                0,
                CERT_FIND_EXISTING,
                cert.0.cast(),
                null(),
            )
        };
        if !found.is_null() {
            drop(Cert(found));
            return Ok(Self(None));
        }
        let mut added = null_mut();
        check(
            // SAFETY: live store and context; `added` receives the store's copy (freed by Cert).
            unsafe {
                CertAddCertificateContextToStore(store.0, cert.0, CERT_STORE_ADD_NEW, &mut added)
            },
            "add to TrustedPublisher",
        )?;
        Ok(Self(Some(Cert(added))))
    }
}

impl Drop for Trusted {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            // SAFETY: the store's own copy; CertDeleteCertificateFromStore frees it (also on failure).
            unsafe { CertDeleteCertificateFromStore(c.0) };
            std::mem::forget(c);
        }
    }
}

// ---- devices ----

struct DevSet(HDEVINFO);

impl Drop for DevSet {
    fn drop(&mut self) {
        // SAFETY: a set this value owns.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

fn dev_set(class: &GUID, flags: u32) -> io::Result<DevSet> {
    // SAFETY: a valid class GUID, no enumerator, no window.
    let h = unsafe { SetupDiGetClassDevsW(class, null(), null_mut(), flags) };
    if h == INVALID_HANDLE_VALUE as HDEVINFO {
        return Err(last_error("device list"));
    }
    Ok(DevSet(h))
}

fn devices(set: &DevSet) -> Vec<SP_DEVINFO_DATA> {
    let mut out = vec![];
    for i in 0.. {
        let mut d = SP_DEVINFO_DATA {
            cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: a live set and a sized SP_DEVINFO_DATA.
        if unsafe { SetupDiEnumDeviceInfo(set.0, i, &mut d) } == 0 {
            break; // ERROR_NO_MORE_ITEMS
        }
        out.push(d);
    }
    out
}

fn hardware_ids(set: &DevSet, d: &SP_DEVINFO_DATA) -> Vec<String> {
    let mut buf = [0u16; 1024];
    // SAFETY: a live set/device and a buffer of the passed byte size.
    let ok = unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            set.0,
            d,
            SPDRP_HARDWAREID,
            null_mut(),
            buf.as_mut_ptr().cast(),
            (buf.len() * 2) as u32,
            null_mut(),
        )
    };
    if ok == 0 {
        return vec![];
    }
    buf.split(|&c| c == 0)
        .take_while(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

fn instance_id(set: &DevSet, d: &SP_DEVINFO_DATA) -> String {
    let mut buf = [0u16; MAX_DEVICE_ID_LEN as usize + 1];
    // SAFETY: as above, length in characters.
    unsafe {
        SetupDiGetDeviceInstanceIdW(set.0, d, buf.as_mut_ptr(), buf.len() as u32, null_mut())
    };
    from_wide(&buf)
}

/// Display-class devices with the virtual display's hardware id, also ones not present (an
/// empty node a failed install left behind).
fn vdd_devices() -> io::Result<(DevSet, Vec<SP_DEVINFO_DATA>)> {
    let set = dev_set(&GUID_DEVCLASS_DISPLAY, 0)?;
    let all = devices(&set);
    let vdd = all
        .into_iter()
        .filter(|d| policy::is_vdd_device(hardware_ids(&set, d).iter().map(String::as_str)))
        .collect();
    Ok((set, vdd))
}

/// None = not in the device tree (not present, a phantom); Some(its state).
fn dev_state(d: &SP_DEVINFO_DATA) -> Option<VddState> {
    let (mut status, mut problem) = (0, 0);
    // SAFETY: out pointers to locals.
    let r = unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, d.DevInst, 0) };
    (r == CR_SUCCESS).then_some(match (status & DN_HAS_PROBLEM != 0, problem) {
        (false, _) => VddState::On,
        (true, CM_PROB_DISABLED) => VddState::Off,
        (true, p) => VddState::Failed(p),
    })
}

fn class_call(set: &DevSet, d: &SP_DEVINFO_DATA, f: u32, what: &str) -> io::Result<()> {
    // SAFETY: a live set and device.
    check(unsafe { SetupDiCallClassInstaller(f, set.0, d) }, what)
}

/// Enabled or disabled for every hardware profile (kept across restarts). Turning on a failed
/// device restarts it instead (devcon restart: it is enabled already).
fn set_enabled(set: &DevSet, d: &SP_DEVINFO_DATA, on: bool, failed: bool) -> io::Result<()> {
    let (change, scope) = match (on, failed) {
        (true, true) => (DICS_PROPCHANGE, DICS_FLAG_CONFIGSPECIFIC),
        (true, false) => (DICS_ENABLE, DICS_FLAG_GLOBAL),
        (false, _) => (DICS_DISABLE, DICS_FLAG_GLOBAL),
    };
    let p = SP_PROPCHANGE_PARAMS {
        ClassInstallHeader: SP_CLASSINSTALL_HEADER {
            cbSize: size_of::<SP_CLASSINSTALL_HEADER>() as u32,
            InstallFunction: DIF_PROPERTYCHANGE,
        },
        StateChange: change,
        Scope: scope,
        HwProfile: 0,
    };
    check(
        // SAFETY: the params start with their header and their full size is passed.
        unsafe {
            SetupDiSetClassInstallParamsW(
                set.0,
                d,
                &p.ClassInstallHeader,
                size_of::<SP_PROPCHANGE_PARAMS>() as u32,
            )
        },
        "device state",
    )?;
    class_call(
        set,
        d,
        DIF_PROPERTYCHANGE,
        match (on, failed) {
            (true, true) => "restart",
            (true, false) => "enable",
            (false, _) => "disable",
        },
    )
}

/// A real monitor is connected: a present Monitor-class device that is not the virtual
/// display's. SetupAPI, not QueryDisplayConfig: that one refuses session 0 (ERROR_ACCESS_DENIED,
/// checked on Windows 11 2026-11-17), where the service runs. Unplugged monitors leave their
/// device not present. A monitor that is there but shows nothing (laptop lid closed, "disconnect
/// this display") still counts here; the agent covers that from the console session
/// (`active_paths`, `switch_on`).
pub fn physical_monitor() -> io::Result<bool> {
    let set = dev_set(&GUID_DEVCLASS_MONITOR, DIGCF_PRESENT)?;
    Ok(devices(&set)
        .iter()
        .any(|d| !policy::is_vdd_monitor(&instance_id(&set, d))))
}

/// None = not installed; Some(state) of the first present device.
pub fn state() -> Option<VddState> {
    let (_set, devs) = vdd_devices().ok()?;
    devs.iter().find_map(dev_state)
}

/// B9-AUTO service check (at its start, when a session starts, every few seconds): on while no
/// real monitor is there, off when one is and no service session runs (`policy::vdd_target`;
/// `retry`: a failed device may be restarted). -> (turned on, the state it had), None = nothing
/// to do (or not installed).
pub fn step(session: bool, retry: bool) -> io::Result<Option<(bool, VddState)>> {
    let (set, devs) = vdd_devices()?;
    let present: Vec<_> = devs
        .iter()
        .filter_map(|d| Some((d, dev_state(d)?)))
        .collect();
    if present.is_empty() {
        return Ok(None);
    }
    let physical = physical_monitor()?;
    let mut changed = None;
    for (d, st) in present {
        if let Some(want) = policy::vdd_target(physical, st, session, retry) {
            set_enabled(&set, d, want, matches!(st, VddState::Failed(_)))?;
            changed = Some((want, st));
        }
    }
    Ok(changed)
}

/// Active display paths of this session (QueryDisplayConfig: the console session only, not the
/// service's session 0).
pub fn active_paths() -> io::Result<usize> {
    let (mut np, mut nm) = (0u32, 0u32);
    let err = |r: u32| io::Error::from_raw_os_error(r as i32);
    // SAFETY: out pointers to locals.
    let r = unsafe { GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &mut np, &mut nm) };
    if r != ERROR_SUCCESS {
        return Err(err(r));
    }
    if np == 0 {
        return Ok(0);
    }
    let mut paths = vec![DISPLAYCONFIG_PATH_INFO::default(); np as usize];
    let mut modes = vec![DISPLAYCONFIG_MODE_INFO::default(); nm as usize];
    // SAFETY: arrays of the sizes passed; no topology id for active paths.
    let r = unsafe {
        QueryDisplayConfig(
            QDC_ONLY_ACTIVE_PATHS,
            &mut np,
            paths.as_mut_ptr(),
            &mut nm,
            modes.as_mut_ptr(),
            null_mut(),
        )
    };
    if r != ERROR_SUCCESS {
        return Err(err(r));
    }
    Ok(np as usize)
}

/// B10 (agent, console session): turns the virtual display on for a session that would show
/// nothing. The service leaves it on while its session runs and turns it off after, when a
/// monitor is there. -> whether a device was switched on.
pub fn switch_on() -> io::Result<bool> {
    let (set, devs) = vdd_devices()?;
    let mut on = false;
    for d in &devs {
        if dev_state(d) == Some(VddState::Off) {
            set_enabled(&set, d, true, false)?;
            on = true;
        }
    }
    Ok(on)
}

/// Disables every enabled virtual display device. -> whether one was on.
fn switch_off() -> io::Result<bool> {
    let (set, devs) = vdd_devices()?;
    let mut was = false;
    for d in &devs {
        if dev_state(d) == Some(VddState::On) {
            set_enabled(&set, d, false, false)?;
            was = true;
        }
    }
    Ok(was)
}

// ---- install / uninstall ----

/// Installs or updates the driver from `dir` (the installed `vdd` folder) and makes sure exactly
/// one root device exists, devcon-style. A device it creates gets `step(false)`, so a PC with a
/// monitor ends with it disabled; an existing one keeps its state (a repair or upgrade during a
/// service session must not take the screen away; the service decides). -> what happened.
pub fn install(dir: &Path, windows_dir: &Path) -> Result<String, String> {
    let inf = dir.join(INF);
    let cat = dir.join(CAT);
    verify_catalog(&cat).map_err(|e| format!("{CAT}: {e}; refused"))?;
    let signer = catalog_signer(&cat).map_err(|e| e.to_string())?;
    let who = subject(&signer);
    let print = sha1_thumbprint(&signer).map_err(|e| e.to_string())?;
    if !policy::same_dn(&who, SIGNER) || print != policy::VDD_SIGNER_SHA1 {
        return Err(format!(
            "{CAT} is signed by {who:?} ({print}), not {SIGNER:?} ({}); refused",
            policy::VDD_SIGNER_SHA1
        ));
    }
    let before = state();
    let store = trusted_publishers().map_err(|e| e.to_string())?;
    let r = {
        let _trust = Trusted::add(&store, &signer).map_err(|e| e.to_string())?;
        install_device(&inf)
    }; // the certificate is gone again here (if we added it)
    let (what, created) = r.map_err(|e| e.to_string())?;
    let settings = copy_settings(dir, windows_dir);
    let checked = if created {
        step(false, true).err()
    } else if before == Some(VddState::Off) {
        // a driver update enables a disabled device (seen on Windows 11, 2026-11-17): keep it off
        switch_off().err()
    } else {
        None
    };
    let now = match (checked, state()) {
        (Some(e), _) => format!("on/off check failed: {e}"),
        (_, Some(VddState::On)) => "on".into(),
        (_, Some(VddState::Off)) => "off until no monitor is connected".into(),
        (_, Some(VddState::Failed(c))) => format!("failed (device problem code {c})"),
        (_, None) => "no device".into(),
    };
    Ok(format!("{what}; {now}{settings}"))
}

/// -> (what happened, a root device was created)
fn install_device(inf: &Path) -> io::Result<(&'static str, bool)> {
    let infw = wide(inf);
    let mut class = GUID::default();
    let mut name = [0u16; MAX_CLASS_NAME_LEN as usize];
    check(
        // SAFETY: a NUL-terminated path, out buffers with their length.
        unsafe {
            SetupDiGetINFClassW(
                infw.as_ptr(),
                &mut class,
                name.as_mut_ptr(),
                name.len() as u32,
                null_mut(),
            )
        },
        "driver class",
    )?;
    let (set, devs) = vdd_devices()?;
    // one present virtual monitor: phantoms (not present: a failed install's leftover) and a
    // second present node (a doubled install) go; with no present one a new one is created
    let (present, phantoms): (Vec<_>, Vec<_>) = devs.iter().partition(|d| dev_state(d).is_some());
    for d in phantoms.iter().chain(present.iter().skip(1)) {
        let _ = class_call(&set, d, DIF_REMOVE, "remove duplicate");
    }
    let created = if present.is_empty() {
        Some(create_root_device(&class, &name)?)
    } else {
        None
    };
    let hwid = wide(policy::VDD_HWID);
    let mut reboot = 0;
    // SAFETY: NUL-terminated strings; no window (non-interactive).
    let ok = unsafe {
        UpdateDriverForPlugAndPlayDevicesW(
            null_mut(),
            hwid.as_ptr(),
            infw.as_ptr(),
            INSTALLFLAG_NONINTERACTIVE,
            &mut reboot,
        )
    };
    if ok != 0 {
        return Ok(if created.is_some() {
            ("installed", true)
        } else {
            ("updated", false)
        });
    }
    let e = last_error("driver install");
    if created.is_none() && e.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
        return Ok(("already up to date", false)); // not newer than the installed driver
    }
    if let Some((set, d)) = &created {
        let _ = class_call(set, d, DIF_REMOVE, "remove empty device"); // no empty node left
    }
    Err(e)
}

/// `Root\MttVDD` as a new root-enumerated device (ROOT\DISPLAY\nnnn), no driver yet.
fn create_root_device(class: &GUID, name: &[u16]) -> io::Result<(DevSet, SP_DEVINFO_DATA)> {
    // SAFETY: a valid class GUID, no window.
    let h = unsafe { SetupDiCreateDeviceInfoList(class, null_mut()) };
    if h == INVALID_HANDLE_VALUE as HDEVINFO {
        return Err(last_error("device list"));
    }
    let set = DevSet(h);
    let mut d = SP_DEVINFO_DATA {
        cbSize: size_of::<SP_DEVINFO_DATA>() as u32,
        ..Default::default()
    };
    check(
        // SAFETY: NUL-terminated class name (from SetupDiGetINFClassW), sized SP_DEVINFO_DATA.
        unsafe {
            SetupDiCreateDeviceInfoW(
                set.0,
                name.as_ptr(),
                class,
                null(),
                null_mut(),
                DICD_GENERATE_ID,
                &mut d,
            )
        },
        "create device",
    )?;
    let ids: Vec<u16> = policy::VDD_HWID.encode_utf16().chain([0, 0]).collect(); // REG_MULTI_SZ
    check(
        // SAFETY: a byte buffer of the passed size.
        unsafe {
            SetupDiSetDeviceRegistryPropertyW(
                set.0,
                &mut d,
                SPDRP_HARDWAREID,
                ids.as_ptr().cast(),
                (ids.len() * 2) as u32,
            )
        },
        "hardware id",
    )?;
    class_call(&set, &d, DIF_REGISTERDEVICE, "register device")?;
    Ok((set, d))
}

/// Settings folder: SYSTEM and Administrators full, Users and LOCAL SERVICE (the UMDF host the
/// driver runs in) read; protected (nothing inherited from C:\, where users may create folders).
const SETTINGS_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)(A;OICI;FRFX;;;LS)";

/// `C:\VirtualDisplayDriver\vdd_settings.xml` only if missing: settings already there stay.
/// SYSTEM writes into a folder standard users can create in C:\, so (security review B9-AUTO):
/// a missing folder is created with `SETTINGS_SDDL`; an existing one is opened without following
/// links and without FILE_SHARE_DELETE (it cannot be renamed or swapped while we hold it) and
/// refused if it is a reparse point (junction, symlink) or owned by anyone but SYSTEM or
/// Administrators; the file is created CREATE_NEW (an existing name, link or hard link, fails
/// instead of being written through). Refused = no copy, the reason goes to the log; the driver
/// install itself goes on. Residual risk: the driver reads that path itself, so a folder a user
/// made first means user-controlled driver settings (monitor count, modes); we only skip and log.
/// Editing the settings in a folder we created needs an administrator.
fn copy_settings(dir: &Path, windows_dir: &Path) -> String {
    let root: PathBuf = windows_dir.components().take(2).collect(); // C:\
    let dst_dir = root.join(SETTINGS_DIR);
    let dst = dst_dir.join(SETTINGS);
    match write_settings(&dir.join(SETTINGS), &dst_dir, &dst) {
        Ok(true) => format!("; wrote {}", dst.display()),
        Ok(false) => String::new(), // already there
        Err(e) => format!("; settings not copied: {}: {e}", dst_dir.display()),
    }
}

fn write_settings(src: &Path, dst_dir: &Path, dst: &Path) -> io::Result<bool> {
    use std::io::Write;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    create_private_dir(dst_dir)?;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000; // FILE_FLAG_BACKUP_SEMANTICS: open a directory
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000; // FILE_FLAG_OPEN_REPARSE_POINT: the link itself
    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const SHARE_READ_WRITE: u32 = 0x1 | 0x2; // no FILE_SHARE_DELETE: no rename while held
    let held = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
        .open(dst_dir)?;
    const REPARSE_POINT: u32 = 0x400; // FILE_ATTRIBUTE_REPARSE_POINT
    const DIRECTORY: u32 = 0x10;
    let attrs = held.metadata()?.file_attributes();
    if attrs & REPARSE_POINT != 0 || attrs & DIRECTORY == 0 {
        return Err(io::Error::other("a link or not a folder; refused"));
    }
    if !owned_by_admins(&held)? {
        return Err(io::Error::other(
            "made by a user, not by an administrator; refused (the driver uses its settings as they are)",
        ));
    }
    let data = std::fs::read(src)?;
    let mut f = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true) // CREATE_NEW
        .custom_flags(OPEN_REPARSE_POINT)
        .open(dst)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(e),
    };
    f.write_all(&data)?;
    drop(held);
    Ok(true)
}

/// Creates `dir` with `SETTINGS_SDDL`; an existing one is left as it is (checked by the caller).
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    let sddl = wide(SETTINGS_SDDL);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    check(
        // SAFETY: a NUL-terminated string; `sd` receives a LocalAlloc'd descriptor, freed below.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        },
        "settings folder security",
    )?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let path = wide(dir);
    // SAFETY: a NUL-terminated path and attributes that outlive the call.
    let ok = unsafe { CreateDirectoryW(path.as_ptr(), &sa) };
    let e = io::Error::last_os_error();
    // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW above.
    unsafe { LocalFree(sd) };
    if ok == 0 && e.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
        return Err(e);
    }
    Ok(())
}

/// The owner of an open file or folder is LocalSystem or the Administrators group.
fn owned_by_admins(f: &std::fs::File) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        IsWellKnownSid, OWNER_SECURITY_INFORMATION, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    let (mut owner, mut sd) = (null_mut(), null_mut());
    // SAFETY: a live handle opened with READ_CONTROL; `sd` (which `owner` points into) is freed below.
    let r = unsafe {
        GetSecurityInfo(
            f.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    // SAFETY: `owner` points into `sd`, still allocated.
    let ok = unsafe {
        IsWellKnownSid(owner, WinLocalSystemSid) != 0
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
    };
    // SAFETY: allocated by GetSecurityInfo.
    unsafe { LocalFree(sd) };
    Ok(ok)
}

/// Removes every virtual display device and every driver-store package that came from
/// `MttVDD.inf` by MikeTheTech. `C:\VirtualDisplayDriver` (the user's settings) stays.
/// -> (devices, packages) removed
pub fn uninstall(windows_dir: &Path) -> Result<(usize, usize), String> {
    let (set, devs) = vdd_devices().map_err(|e| e.to_string())?;
    let mut n = 0;
    for d in &devs {
        class_call(&set, d, DIF_REMOVE, "remove device").map_err(|e| e.to_string())?;
        n += 1;
    }
    drop(set);
    let mut pkgs = 0;
    for name in packages(windows_dir) {
        let w = wide(&name);
        check(
            // SAFETY: a NUL-terminated file name in %windir%\INF. Forced: the devices are gone.
            unsafe { SetupUninstallOEMInfW(w.as_ptr(), SUOI_FORCEDELETE, null()) },
            &format!("delete driver package {name}"),
        )
        .map_err(|e| e.to_string())?;
        pkgs += 1;
    }
    Ok((n, pkgs))
}

/// `oem<N>.inf` names in %windir%\INF whose original name is MttVDD.inf by MikeTheTech.
pub fn packages(windows_dir: &Path) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(windows_dir.join("INF")) else {
        return vec![];
    };
    rd.flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let l = name.to_ascii_lowercase();
            (l.starts_with("oem") && l.ends_with(".inf")).then_some((name, e.path()))
        })
        .filter(|(_, p)| {
            original_name(p).is_some_and(|o| o.eq_ignore_ascii_case(INF))
                && provider(p).is_some_and(|v| v == PROVIDER)
        })
        .map(|(n, _)| n)
        .collect()
}

fn original_name(inf: &Path) -> Option<String> {
    let w = wide(inf);
    let mut need = 0;
    // SAFETY: size query, then a u64 buffer of that size (SP_INF_INFORMATION needs alignment).
    unsafe {
        SetupGetInfInformationW(
            w.as_ptr().cast(),
            INFINFO_INF_NAME_IS_ABSOLUTE,
            null_mut(),
            0,
            &mut need,
        )
    };
    if need == 0 {
        return None;
    }
    let mut buf = vec![0u64; (need as usize).div_ceil(8)];
    // SAFETY: the buffer has the size the query returned.
    let ok = unsafe {
        SetupGetInfInformationW(
            w.as_ptr().cast(),
            INFINFO_INF_NAME_IS_ABSOLUTE,
            buf.as_mut_ptr().cast(),
            need,
            null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let mut o = SP_ORIGINAL_FILE_INFO_W {
        cbSize: size_of::<SP_ORIGINAL_FILE_INFO_W>() as u32,
        ..Default::default()
    };
    // SAFETY: the SP_INF_INFORMATION filled above; no alternate platform.
    let ok =
        unsafe { SetupQueryInfOriginalFileInformationW(buf.as_ptr().cast(), 0, null(), &mut o) };
    (ok != 0).then(|| from_wide(&o.OriginalInfName))
}

/// `[Version] Provider`, with `%strings%` substituted.
fn provider(inf: &Path) -> Option<String> {
    let w = wide(inf);
    // SAFETY: a NUL-terminated path; closed below.
    let h = unsafe { SetupOpenInfFileW(w.as_ptr(), null(), INF_STYLE_WIN4, null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let (section, key) = (wide("Version"), wide("Provider"));
    let mut ctx = INFCONTEXT::default();
    let mut buf = [0u16; 256];
    // SAFETY: a live INF handle, NUL-terminated names, a buffer with its length.
    let ok = unsafe {
        SetupFindFirstLineW(h, section.as_ptr(), key.as_ptr(), &mut ctx) != 0
            && SetupGetStringFieldW(&ctx, 1, buf.as_mut_ptr(), buf.len() as u32, null_mut()) != 0
    };
    // SAFETY: opened above.
    unsafe { SetupCloseInfFile(h) };
    ok.then(|| from_wide(&buf))
}

#[cfg(test)]
mod tests {
    /// Read-only, on a Windows PC: `cargo test -p rc-platform -- --ignored --nocapture vdd_probe`.
    #[test]
    #[ignore]
    fn vdd_probe() {
        let win = crate::win::windows_dir().unwrap();
        println!("state={:?}", super::state());
        println!("physical_monitor={:?}", super::physical_monitor());
        println!("active_paths={:?}", super::active_paths());
        println!("packages={:?}", super::packages(&win));
        let cat = std::env::var_os("VDD_CAT").map(std::path::PathBuf::from);
        if let Some(cat) = cat {
            super::verify_catalog(&cat).unwrap();
            let c = super::catalog_signer(&cat).unwrap();
            let s = super::subject(&c);
            let t = super::sha1_thumbprint(&c).unwrap();
            println!("signer={s} sha1={t}");
            assert!(crate::policy::same_dn(&s, super::SIGNER));
            assert_eq!(t, crate::policy::VDD_SIGNER_SHA1);
        }
    }
}
