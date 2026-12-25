//! Media Foundation hardware H.264 encoder: an async MFT driven one frame at a time.
//!
//! The only `unsafe` code of this crate: Media Foundation / COM calls through the `windows` crate.
//! Unless a block says otherwise, its safety argument is the same: every interface is a live,
//! owned COM reference; out-pointers are valid locals; buffers handed to Media Foundation outlive
//! the call.
//!
//! Event loop: the MFT asks for input with METransformNeedInput and announces output with
//! METransformHaveOutput. `encode` waits for a NeedInput, feeds the frame, then handles events until
//! an output with a coded slice is in. Low-latency mode makes that one output per input; anything
//! slower than `WAIT` is an error, and the caller continues in software.
//!
//! Which encoder (B8-MF2): every hardware encoder of every GPU, tried in this order: those matching
//! `RC_ENCODER_ADAPTER` if set, the GPU driving the captured display, then the OS's
//! high-performance GPU order (a discrete GPU before the integrated one).
#![allow(unsafe_code)] // Media Foundation / COM FFI

use crate::nal::{ParamSets, has_slice, to_annexb};
use bytes::Bytes;
use rc_core::{
    Codec, DisplayId, EncodedPacket, EncoderConfig, Frame, MediaError, PixelFormat, VideoEncoder,
};
use std::mem::ManuallyDrop;
use std::sync::{Once, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE, DXGI_GPU_PREFERENCE_HIGH_PERFORMANCE,
    IDXGIAdapter1, IDXGIFactory1, IDXGIFactory6,
};
use windows::Win32::Media::MediaFoundation::{
    CODECAPI_AVEncCommonMeanBitRate, CODECAPI_AVEncCommonRateControlMode,
    CODECAPI_AVEncMPVDefaultBPictureCount, CODECAPI_AVEncMPVGOPSize,
    CODECAPI_AVEncVideoForceKeyFrame, CODECAPI_AVLowLatencyMode, ICodecAPI, IMFActivate,
    IMFMediaEventGenerator, IMFMediaType, IMFShutdown, IMFTransform, MEError,
    METransformHaveOutput, METransformNeedInput, MF_E_NO_EVENTS_AVAILABLE,
    MF_E_TRANSFORM_STREAM_CHANGE, MF_EVENT_FLAG_NO_WAIT, MF_EVENT_TYPE, MF_LOW_LATENCY,
    MF_MT_AVG_BITRATE, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE,
    MF_MT_MPEG_SEQUENCE_HEADER, MF_MT_MPEG2_PROFILE, MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SUBTYPE,
    MF_TRANSFORM_ASYNC, MF_TRANSFORM_ASYNC_UNLOCK, MF_VERSION, MFCreateAttributes,
    MFCreateMediaType, MFCreateMemoryBuffer, MFCreateSample, MFMediaType_Video, MFSTARTUP_LITE,
    MFStartup, MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_ADAPTER_LUID, MFT_ENUM_FLAG_ASYNCMFT,
    MFT_ENUM_FLAG_HARDWARE, MFT_ENUM_FLAG_SORTANDFILTER, MFT_FRIENDLY_NAME_Attribute,
    MFT_MESSAGE_COMMAND_FLUSH, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_OUTPUT_DATA_BUFFER,
    MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES,
    MFT_REGISTER_TYPE_INFO, MFTEnum2, MFVideoFormat_H264, MFVideoFormat_NV12,
    MFVideoInterlace_Progressive, eAVEncCommonRateControlMode_CBR, eAVEncH264VProfile,
    eAVEncH264VProfile_Base, eAVEncH264VProfile_Main,
};
use windows::Win32::System::Com::{
    COINIT_MULTITHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::{GUID, Interface};

/// Longest wait for the MFT to take a frame or hand back its picture before the session fails.
const WAIT: Duration = Duration::from_secs(1);
/// Event poll step. Rust's `sleep` uses a high-resolution timer on Windows 10 1803 and later.
const POLL: Duration = Duration::from_micros(250);

trait Ctx<T> {
    fn ctx(self, what: &str) -> Result<T, MediaError>;
}

impl<T> Ctx<T> for windows::core::Result<T> {
    fn ctx(self, what: &str) -> Result<T, MediaError> {
        self.map_err(|e| MediaError::Os(format!("Media Foundation {what}: {e}")))
    }
}

fn codec_err(e: &str) -> MediaError {
    MediaError::Codec(e.into())
}

struct ComApartment(bool);

impl ComApartment {
    fn join() -> Self {
        // SAFETY: no pointers. S_OK and S_FALSE each require CoUninitialize. If the
        // thread already belongs to an STA, it keeps its apartment and owns its reference.
        Self(unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok())
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: the successful initialization belongs to this same thread.
            unsafe { CoUninitialize() };
        }
    }
}

/// Join COM for this thread's lifetime and start Media Foundation once per process.
fn init() -> Result<(), MediaError> {
    // Encoder instances in the worker's stack are dropped before this TLS guard.
    thread_local!(static COM: ComApartment = ComApartment::join());
    COM.with(|_| {});
    static MF: OnceLock<Result<(), String>> = OnceLock::new();
    MF.get_or_init(|| {
        // SAFETY: no pointers; Media Foundation stays up for the process lifetime.
        unsafe { MFStartup(MF_VERSION, MFSTARTUP_LITE) }.map_err(|e| e.to_string())
    })
    .clone()
    .map_err(|e| MediaError::Unavailable(format!("MFStartup: {e}")))
}

/// Hardware H.264 encoder MFTs taking NV12 in merit order; only those of adapter `luid` if given.
fn enum_mfts(luid: Option<u64>) -> Result<Vec<IMFActivate>, MediaError> {
    let video = |sub| MFT_REGISTER_TYPE_INFO {
        guidMajorType: MFMediaType_Video,
        guidSubtype: sub,
    };
    let (input, output) = (video(MFVideoFormat_NV12), video(MFVideoFormat_H264));
    let flags = MFT_ENUM_FLAG_HARDWARE | MFT_ENUM_FLAG_ASYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER;
    let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
    let mut n = 0u32;
    let mut attrs = None;
    // SAFETY: valid in/out pointers; the LUID blob is the 8-byte LUID struct (LowPart, HighPart,
    // little-endian). On success `list` is a CoTaskMem array of `n` owned activators.
    unsafe {
        MFCreateAttributes(&mut attrs, 1).ctx("MFCreateAttributes")?;
        let attrs = attrs.ok_or_else(|| codec_err("MFCreateAttributes"))?;
        if let Some(l) = luid {
            attrs
                .SetBlob(&MFT_ENUM_ADAPTER_LUID, &l.to_le_bytes())
                .ctx("MFT_ENUM_ADAPTER_LUID")?;
        }
        MFTEnum2(
            MFT_CATEGORY_VIDEO_ENCODER,
            flags,
            Some(&raw const input),
            Some(&raw const output),
            &attrs,
            &mut list,
            &mut n,
        )
        .ctx("MFTEnum2")?;
    }
    if list.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: `list` holds `n` initialised entries; `take` moves each reference out, so freeing
    // the array afterwards releases nothing twice.
    let acts = unsafe { std::slice::from_raw_parts_mut(list, n as usize) }
        .iter_mut()
        .filter_map(Option::take)
        .collect();
    // SAFETY: allocated by MFTEnum2 with CoTaskMemAlloc, emptied above.
    unsafe { CoTaskMemFree(Some(list as *const _)) };
    Ok(acts)
}

/// Hardware GPUs as (LUID, description): the OS's high-performance order (discrete first) where
/// DXGI 1.6 has it, else enumeration order. LUID = `LowPart | HighPart << 32`, as rc-capture keys it.
fn adapters() -> Vec<(u64, String)> {
    let mut out = Vec::new();
    // SAFETY: see the module docs.
    unsafe {
        let Ok(f) = CreateDXGIFactory1::<IDXGIFactory1>() else {
            return out;
        };
        let f6 = f.cast::<IDXGIFactory6>().ok();
        for i in 0.. {
            let a: windows::core::Result<IDXGIAdapter1> = match &f6 {
                Some(f6) => f6.EnumAdapterByGpuPreference(i, DXGI_GPU_PREFERENCE_HIGH_PERFORMANCE),
                None => f.EnumAdapters1(i),
            };
            let Ok(a) = a else { break };
            let Ok(d) = a.GetDesc1() else { continue };
            if d.Flags & DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32 != 0 {
                continue; // Microsoft Basic Render Driver
            }
            let l = d.AdapterLuid;
            let name = d.Description.split(|&c| c == 0).next().unwrap_or_default();
            out.push((
                u64::from(l.LowPart) | (u64::from(l.HighPart as u32) << 32),
                String::from_utf16_lossy(name),
            ));
        }
    }
    out
}

struct Candidate {
    act: IMFActivate,
    luid: u64,     // 0 = adapter unknown
    label: String, // "<encoder> on <GPU>"
}

/// Every hardware encoder of every GPU, in `adapters` order (MF's own list if that finds none).
/// Lists them on stderr once per process.
fn candidates() -> Result<Vec<Candidate>, MediaError> {
    let mut out = Vec::new();
    for (luid, gpu) in adapters() {
        for act in enum_mfts(Some(luid)).unwrap_or_default() {
            let label = format!("{} on {gpu}", friendly_name(&act));
            out.push(Candidate { act, luid, label });
        }
    }
    if out.is_empty() {
        for act in enum_mfts(None)? {
            let label = friendly_name(&act);
            out.push(Candidate {
                act,
                luid: 0,
                label,
            });
        }
    }
    static LISTED: Once = Once::new();
    LISTED.call_once(|| {
        let all: Vec<&str> = out.iter().map(|c| c.label.as_str()).collect();
        eprintln!("besidedesk: hardware video encoders: [{}]", all.join("; "));
    });
    Ok(out)
}

fn friendly_name(a: &IMFActivate) -> String {
    let (mut buf, mut len) = ([0u16; 128], 0u32);
    // SAFETY: `buf` is the output buffer, `len` receives the length without the terminator.
    match unsafe { a.GetString(&MFT_FRIENDLY_NAME_Attribute, &mut buf, Some(&raw mut len)) } {
        Ok(()) => String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]),
        Err(_) => "hardware H.264 encoder".into(),
    }
}

/// Shuts down the MFT the activator created (frees the NVENC/QSV/AMF session) when dropped.
struct Activated(IMFActivate);

impl Drop for Activated {
    fn drop(&mut self) {
        // SAFETY: live activator; errors do not matter at teardown.
        let _ = unsafe { self.0.ShutdownObject() };
    }
}

/// One hardware MFT, streaming at a fixed frame size.
struct Session {
    mft: IMFTransform,
    events: IMFMediaEventGenerator,
    codec: ICodecAPI,
    ids: (u32, u32), // input, output stream
    provides_samples: bool,
    size: (u32, u32),
    fps: u32,
    need_input: u32,
    out: Vec<u8>, // Annex-B output not handed out yet
    ps: ParamSets,
    name: String,
    gop: Option<u32>, // GOP size the encoder took, None = its default
    _act: Activated,  // after `mft`: shut down last
}

// SAFETY: Media Foundation objects are free-threaded (hardware MFTs are async and callable from any
// MTA thread); `&mut self` serialises every call, and `MfEncoder` joins the calling thread to the
// MTA (`init`) before each use.
unsafe impl Send for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: live MFT; errors do not matter at teardown.
        unsafe {
            if let Ok(s) = self.mft.cast::<IMFShutdown>() {
                let _ = s.Shutdown();
            }
        }
    }
}

impl Session {
    /// Activates `act` and sets it up for `size` NV12 in, H.264 out (baseline, else main
    /// without B-frames), low latency, CBR at `bps`.
    fn open(
        act: IMFActivate,
        name: String,
        size: (u32, u32),
        fps: u32,
        bps: u32,
    ) -> Result<Self, MediaError> {
        let (w, h) = size;
        // SAFETY: see the module docs.
        unsafe {
            let mft: IMFTransform = act.ActivateObject().ctx("ActivateObject")?;
            rc_core::diagnostics::mf_transform_opened();
            let act = Activated(act);
            let attrs = mft.GetAttributes().ctx("GetAttributes")?;
            if attrs.GetUINT32(&MF_TRANSFORM_ASYNC).unwrap_or(0) == 0 {
                return Err(codec_err("not an async MFT"));
            }
            attrs
                .SetUINT32(&MF_TRANSFORM_ASYNC_UNLOCK, 1)
                .ctx("MF_TRANSFORM_ASYNC_UNLOCK")?;
            let _ = attrs.SetUINT32(&MF_LOW_LATENCY, 1);
            let (mut i, mut o) = ([0u32], [0u32]);
            let _ = mft.GetStreamIDs(&mut i, &mut o); // E_NOTIMPL: fixed ids 0 and 0
            let codec: ICodecAPI = mft.cast().ctx("ICodecAPI")?;
            // Before the media types (some encoders fix rate control there). Best effort, like
            // FFmpeg's h264_mf: the bitrate is on the output type too, and a vendor that buffers
            // frames despite low latency fails the `WAIT` check instead.
            let set = |k: &GUID, v: VARIANT| codec.SetValue(k, &v);
            let cbr = eAVEncCommonRateControlMode_CBR.0 as u32;
            let _ = set(&CODECAPI_AVEncCommonRateControlMode, VARIANT::from(cbr));
            let _ = set(&CODECAPI_AVEncCommonMeanBitRate, VARIANT::from(bps));
            let _ = set(&CODECAPI_AVLowLatencyMode, VARIANT::from(true));
            let _ = set(&CODECAPI_AVEncMPVDefaultBPictureCount, VARIANT::from(0u32));
            // Keyframes only on request: the longest GOP the encoder takes (0 = encoder's choice;
            // u32::MAX is NVENC's infinite GOP). Range [0, 2^32-1] per Microsoft's encoder docs.
            let range_max = || {
                let (mut lo, mut hi, mut step) = Default::default();
                codec
                    .GetParameterRange(&CODECAPI_AVEncMPVGOPSize, &mut lo, &mut hi, &mut step)
                    .ok()?;
                u32::try_from(&hi).ok()
            };
            let gop = std::iter::once(u32::MAX)
                .chain(range_max())
                .find(|&g| set(&CODECAPI_AVEncMPVGOPSize, VARIANT::from(g)).is_ok());

            let video = |sub: &GUID| -> windows::core::Result<IMFMediaType> {
                let t = MFCreateMediaType()?;
                t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
                t.SetGUID(&MF_MT_SUBTYPE, sub)?;
                t.SetUINT64(&MF_MT_FRAME_SIZE, (u64::from(w) << 32) | u64::from(h))?;
                t.SetUINT64(&MF_MT_FRAME_RATE, (u64::from(fps) << 32) | 1)?;
                t.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, (1 << 32) | 1)?;
                t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
                Ok(t)
            };
            // Encoders take the output type first.
            let out = video(&MFVideoFormat_H264).ctx("output type")?;
            out.SetUINT32(&MF_MT_AVG_BITRATE, bps).ctx("output type")?;
            let set_out = |p: eAVEncH264VProfile| {
                out.SetUINT32(&MF_MT_MPEG2_PROFILE, p.0 as u32)?;
                mft.SetOutputType(o[0], &out, 0)
            };
            set_out(eAVEncH264VProfile_Base)
                .or_else(|_| set_out(eAVEncH264VProfile_Main))
                .ctx("SetOutputType")?;
            let inp = video(&MFVideoFormat_NV12).ctx("input type")?;
            mft.SetInputType(i[0], &inp, 0).ctx("SetInputType")?;
            let info = mft.GetOutputStreamInfo(o[0]).ctx("GetOutputStreamInfo")?;
            let provides = (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0
                | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32;
            let events = mft.cast().ctx("IMFMediaEventGenerator")?;
            for (m, what) in [
                (MFT_MESSAGE_COMMAND_FLUSH, "flush"),
                (MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, "begin streaming"),
                (MFT_MESSAGE_NOTIFY_START_OF_STREAM, "start of stream"),
            ] {
                mft.ProcessMessage(m, 0).ctx(what)?;
            }
            let mut s = Self {
                mft,
                events,
                codec,
                ids: (i[0], o[0]),
                provides_samples: info.dwFlags & provides != 0,
                size,
                fps,
                need_input: 0,
                out: Vec::new(),
                ps: ParamSets::default(),
                name,
                gop,
                _act: act,
            };
            s.seed_param_sets();
            Ok(s)
        }
    }

    /// Caches SPS/PPS from the output type's sequence header, for encoders that send them once.
    fn seed_param_sets(&mut self) {
        // SAFETY: see the module docs; `b` is sized from GetBlobSize.
        unsafe {
            let Ok(t) = self.mft.GetOutputCurrentType(self.ids.1) else {
                return;
            };
            let Ok(n) = t.GetBlobSize(&MF_MT_MPEG_SEQUENCE_HEADER) else {
                return;
            };
            let mut b = vec![0u8; n as usize];
            if t.GetBlob(&MF_MT_MPEG_SEQUENCE_HEADER, &mut b, None).is_ok()
                && let Ok(b) = to_annexb(b)
            {
                let _ = self.ps.complete(b);
            }
        }
    }

    /// Feeds one I420 frame (as NV12) and returns its access unit and whether it is a keyframe.
    fn encode(&mut self, f: &Frame, ts: i64, key: bool) -> Result<(Vec<u8>, bool), MediaError> {
        let deadline = Instant::now() + WAIT;
        while self.need_input == 0 {
            self.pump(deadline)?;
        }
        let len = f.width * f.height * 3 / 2;
        // SAFETY: see the module docs; the locked pointer is valid for `len` bytes (the buffer's
        // size) until Unlock, and nothing else touches the new buffer meanwhile.
        unsafe {
            let buf = MFCreateMemoryBuffer(len).ctx("MFCreateMemoryBuffer")?;
            let mut p: *mut u8 = std::ptr::null_mut();
            buf.Lock(&mut p, None, None).ctx("Lock")?;
            let copied = crate::i420_to_nv12(f, std::slice::from_raw_parts_mut(p, len as usize));
            buf.Unlock().ctx("Unlock")?;
            copied?;
            buf.SetCurrentLength(len).ctx("SetCurrentLength")?;
            let s = MFCreateSample().ctx("MFCreateSample")?;
            s.AddBuffer(&buf).ctx("AddBuffer")?;
            s.SetSampleTime(ts).ctx("SetSampleTime")?;
            s.SetSampleDuration(10_000_000 / i64::from(self.fps))
                .ctx("SetSampleDuration")?;
            if key {
                self.codec
                    .SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &VARIANT::from(1u32))
                    .ctx("force keyframe")?;
            }
            self.mft
                .ProcessInput(self.ids.0, &s, 0)
                .ctx("ProcessInput")?;
        }
        self.need_input -= 1;
        while !has_slice(&self.out) {
            self.pump(deadline)?;
        }
        let au = std::mem::take(&mut self.out);
        self.ps.complete(au).map_err(codec_err)
    }

    /// Handles the next MFT event, waiting for it until `deadline`.
    fn pump(&mut self, deadline: Instant) -> Result<(), MediaError> {
        let ev = loop {
            // SAFETY: see the module docs.
            match unsafe { self.events.GetEvent(MF_EVENT_FLAG_NO_WAIT) } {
                Ok(ev) => break ev,
                Err(e) if e.code() != MF_E_NO_EVENTS_AVAILABLE => return Err(e).ctx("GetEvent"),
                Err(_) if Instant::now() >= deadline => {
                    return Err(MediaError::Codec(format!(
                        "{}: stalled > {WAIT:?}",
                        self.name
                    )));
                }
                Err(_) => std::thread::sleep(POLL),
            }
        };
        // SAFETY: see the module docs.
        let (status, ty) = unsafe { (ev.GetStatus(), ev.GetType()) };
        status.ctx("event status")?.ok().ctx("event")?;
        let ty = MF_EVENT_TYPE(ty.ctx("event type")? as i32);
        if ty == METransformNeedInput {
            self.need_input += 1;
        } else if ty == METransformHaveOutput {
            self.output()?;
        } else if ty == MEError {
            return Err(codec_err("MFT error event"));
        } // else drain complete, markers
        Ok(())
    }

    /// Collects one output sample (after METransformHaveOutput) into `self.out`.
    fn output(&mut self) -> Result<(), MediaError> {
        // SAFETY: see the module docs. Both ManuallyDrop fields are taken exactly once, so every
        // reference ProcessOutput leaves in them is released once.
        unsafe {
            let sample = if self.provides_samples {
                None
            } else {
                let s = MFCreateSample().ctx("MFCreateSample")?;
                let raw = self.size.0 * self.size.1 * 3 / 2; // never smaller than one H.264 picture here
                let b = MFCreateMemoryBuffer(raw).ctx("MFCreateMemoryBuffer")?;
                s.AddBuffer(&b).ctx("AddBuffer")?;
                Some(s)
            };
            let mut db = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: self.ids.1,
                pSample: ManuallyDrop::new(sample),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            }];
            let mut status = 0;
            let r = self.mft.ProcessOutput(0, &mut db, &mut status);
            let sample = ManuallyDrop::take(&mut db[0].pSample);
            drop(ManuallyDrop::take(&mut db[0].pEvents));
            match r {
                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => return self.renegotiate(),
                r => r.ctx("ProcessOutput")?,
            }
            let Some(sample) = sample else {
                return Ok(());
            };
            let buf = sample
                .ConvertToContiguousBuffer()
                .ctx("ConvertToContiguousBuffer")?;
            let (mut p, mut n): (*mut u8, u32) = (std::ptr::null_mut(), 0);
            buf.Lock(&mut p, None, Some(&raw mut n)).ctx("Lock")?;
            // SAFETY: Lock made `p` valid for the buffer's current length `n` until Unlock.
            let data = std::slice::from_raw_parts(p, n as usize).to_vec();
            buf.Unlock().ctx("Unlock")?;
            self.out.extend(to_annexb(data).map_err(codec_err)?);
        }
        Ok(())
    }

    /// MF_E_TRANSFORM_STREAM_CHANGE: take the encoder's first H.264 output type again.
    fn renegotiate(&mut self) -> Result<(), MediaError> {
        // SAFETY: see the module docs.
        unsafe {
            let mut k = 0;
            loop {
                let t = self
                    .mft
                    .GetOutputAvailableType(self.ids.1, k)
                    .ctx("GetOutputAvailableType")?;
                if t.GetGUID(&MF_MT_SUBTYPE)
                    .is_ok_and(|g| g == MFVideoFormat_H264)
                {
                    self.mft
                        .SetOutputType(self.ids.1, &t, 0)
                        .ctx("SetOutputType")?;
                    break;
                }
                k += 1;
            }
        }
        self.seed_param_sets();
        Ok(())
    }
}

/// [`VideoEncoder`] over the best hardware MFT that opens. I420 input, already within the cap.
pub struct MfEncoder {
    cfg: EncoderConfig,
    session: Option<Session>,
    seq: u64,
    reason: &'static str,
    ts: i64, // last sample time (100 ns units), strictly increasing
}

/// Opens the first hardware encoder, in [`crate::try_order`], that accepts `size` and `cfg`.
fn open(
    cfg: &EncoderConfig,
    size: (u32, u32),
    display: DisplayId,
    reason: &'static str,
) -> Result<Session, MediaError> {
    let cands = candidates()?;
    let capture = rc_core::capture_adapters()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&display)
        .copied();
    let filter = std::env::var("RC_ENCODER_ADAPTER").unwrap_or_default();
    let keys: Vec<(u64, &str)> = cands.iter().map(|c| (c.luid, c.label.as_str())).collect();
    let order = crate::try_order(&keys, capture, &filter);
    let mut cands: Vec<Option<Candidate>> = cands.into_iter().map(Some).collect();
    let mut errs = Vec::new();
    for c in order.into_iter().filter_map(|i| cands[i].take()) {
        match Session::open(c.act, c.label.clone(), size, cfg.fps, cfg.bitrate_bps) {
            Ok(s) => {
                let gop = s.gop.map_or("encoder default".into(), |g| g.to_string());
                rc_core::diagnostics::encoder_created(
                    "Media Foundation",
                    reason,
                    size,
                    &format!("gop={gop}"),
                );
                return Ok(s);
            }
            Err(e) => errs.push(format!("{}: {e}", c.label)),
        }
    }
    Err(MediaError::Unavailable(format!(
        "no hardware H.264 encoder opened: {}",
        errs.join("; ")
    )))
}

impl MfEncoder {
    pub fn new(cfg: EncoderConfig) -> Result<Self, MediaError> {
        if cfg.fps == 0 || cfg.bitrate_bps == 0 {
            return Err(codec_err("fps and bitrate must be > 0"));
        }
        init()?;
        if candidates()?.is_empty() {
            return Err(MediaError::Unavailable(
                "no hardware H.264 encoder (Media Foundation)".into(),
            ));
        }
        Ok(Self {
            cfg,
            session: None,
            seq: 0,
            ts: -1,
            reason: "initial",
        })
    }
}

impl VideoEncoder for MfEncoder {
    fn encode(
        &mut self,
        frame: &Frame,
        force_key: bool,
    ) -> Result<Option<EncodedPacket>, MediaError> {
        frame.validate()?;
        if frame.format != PixelFormat::I420 {
            return Err(MediaError::InvalidFrame("hardware encoder takes I420"));
        }
        init()?;
        let size = (frame.width, frame.height);
        if self.session.as_ref().is_some_and(|s| s.size != size) {
            self.session = None; // free the old hardware session first
            self.reason = "encoded size changed";
        }
        let new = self.session.is_none();
        let s = match &mut self.session {
            Some(s) => s,
            None => self
                .session
                .insert(open(&self.cfg, size, frame.display, self.reason)?),
        };
        let ts = i64::try_from(frame.capture_ts_us).map_or(i64::MAX / 2, |t| t.saturating_mul(10));
        self.ts = ts.max(self.ts.saturating_add(1));
        let key = force_key || new;
        let (data, keyframe) = match s.encode(frame, self.ts, key) {
            Ok(r) => r,
            Err(e) => {
                self.session = None;
                return Err(e);
            }
        };
        if key && !keyframe {
            self.session = None; // keyframe request ignored: a new session starts with an IDR
            self.reason = "keyframe request ignored";
        }
        self.seq += 1;
        Ok(Some(EncodedPacket {
            display: frame.display,
            codec: Codec::H264,
            seq: self.seq - 1,
            config_epoch: 0,
            capture_ts_us: frame.capture_ts_us,
            keyframe,
            width: u16::try_from(frame.width).map_err(|e| MediaError::Codec(e.to_string()))?,
            height: u16::try_from(frame.height).map_err(|e| MediaError::Codec(e.to_string()))?,
            data: Bytes::from(data),
        }))
    }

    /// Bitrate changes in place; an fps change (or a refused bitrate) reopens the MFT at the next
    /// frame, which then starts with an IDR.
    fn set_rate(&mut self, bitrate_bps: u32, fps: u32) -> Result<(), MediaError> {
        if fps == 0 || bitrate_bps == 0 {
            return Err(codec_err("fps and bitrate must be > 0"));
        }
        let same_fps = fps == self.cfg.fps;
        (self.cfg.bitrate_bps, self.cfg.fps) = (bitrate_bps, fps);
        if let Some(s) = &self.session {
            init()?;
            // SAFETY: see the module docs.
            let set = || unsafe {
                s.codec.SetValue(
                    &CODECAPI_AVEncCommonMeanBitRate,
                    &VARIANT::from(bitrate_bps),
                )
            };
            if !same_fps || set().is_err() {
                self.session = None;
                self.reason = if same_fps {
                    "bitrate change refused"
                } else {
                    "frame rate changed"
                };
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn com_guard_releases_the_worker_apartment() {
    use windows::Win32::System::Com::{APTTYPE, APTTYPEQUALIFIER, CoGetApartmentType};

    std::thread::spawn(|| {
        let apartment = || {
            let (mut kind, mut qualifier) = (APTTYPE::default(), APTTYPEQUALIFIER::default());
            // SAFETY: the out parameters are initialized locals.
            unsafe { CoGetApartmentType(&mut kind, &mut qualifier) }
        };
        let before = apartment().is_ok();
        let guard = ComApartment::join();
        assert!(guard.0);
        assert!(apartment().is_ok());
        drop(guard);
        assert_eq!(apartment().is_ok(), before);
    })
    .join()
    .unwrap();
}
