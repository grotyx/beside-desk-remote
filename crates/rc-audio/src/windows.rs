//! WASAPI shared-mode streams on the default multimedia render endpoint.
#![allow(unsafe_code)]

use std::{
    ffi::c_void,
    os::windows::io::{FromRawHandle, OwnedHandle},
    ptr::{self, NonNull},
    slice,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use ::windows::{
    Win32::{
        Foundation::{HANDLE, PROPERTYKEY},
        Media::Audio::*,
        Security::{
            GetTokenInformation, IsWellKnownSid, TOKEN_QUERY, TOKEN_USER, TokenUser,
            WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid,
        },
        System::{
            Com::{
                CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
                CoUninitialize,
            },
            RemoteDesktop::{
                ProcessIdToSessionId, WTS_SESSION_INFOW, WTS_SESSIONSTATE_UNLOCK, WTSActive,
                WTSConnected, WTSDisconnected, WTSEnumerateSessionsW, WTSFreeMemory,
                WTSGetActiveConsoleSessionId, WTSINFOEXW, WTSQuerySessionInformationW,
                WTSSessionInfoEx,
            },
            StationsAndDesktops::{
                CloseDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS, GetProcessWindowStation,
                GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop, UOI_NAME,
            },
            Threading::{
                GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, OpenProcessToken,
            },
        },
    },
    core::{GUID, PCWSTR, PWSTR, implement},
};

use crate::{
    AudioError, Capture, CaptureSink, FRAME_SAMPLES, OnEnd, Output, OutputSource, SAMPLE_RATE,
    codec::finite,
    worker::{Startup, Worker},
};

const POLL: Duration = Duration::from_millis(5);
const FORMAT_PCM: u16 = 1;
const FORMAT_FLOAT: u16 = 3;
const FORMAT_EXTENSIBLE: u16 = 0xfffe;
const MAX_CAPTURE_FRAMES: usize = 4096;

pub(crate) fn capture(
    mut sink: CaptureSink,
    on_end: OnEnd,
) -> Result<Box<dyn Capture>, AudioError> {
    Ok(Box::new(Worker::start(on_end, move |stop, startup| {
        record(&mut sink, stop, startup)
    })?))
}

pub(crate) fn output(
    mut source: OutputSource,
    on_end: OnEnd,
) -> Result<Box<dyn Output>, AudioError> {
    Ok(Box::new(Worker::start(on_end, move |stop, startup| {
        play(&mut source, stop, startup)
    })?))
}

fn record(
    sink: &mut CaptureSink,
    stop: &AtomicBool,
    startup: &mut Startup,
) -> Result<(), AudioError> {
    let _com = Com::new()?;
    let session = InteractiveSession::new()?;
    let endpoint = Endpoint::new()?;
    // SAFETY: This is an initialized COM thread and the client is live.
    let (format, native) = unsafe {
        let format = endpoint.client.GetMixFormat().map_err(device_error)?;
        let format = MixFormat(NonNull::new(format).ok_or(AudioError::Unsupported)?);
        let native = NativeFormat::read(&format)?;
        (format, native)
    };
    endpoint.initialize(
        format.0.as_ptr(),
        AUDCLNT_STREAMFLAGS_LOOPBACK | AUDCLNT_STREAMFLAGS_NOPERSIST,
    )?;
    // SAFETY: The initialized loopback audio client supports a capture service.
    let capture: IAudioCaptureClient =
        unsafe { endpoint.client.GetService() }.map_err(device_error)?;
    session.check()?;
    endpoint.start()?;
    startup.ready()?;

    let mut resampler = Resampler::new(native.rate);
    let mut pcm = vec![0.0; (MAX_CAPTURE_FRAMES * 6 + 1) * 2];
    while !stop.load(Ordering::Acquire) {
        session.check()?;
        endpoint.check()?;
        // Limit queue draining to the buffer captured at the current polling interval.
        for _ in 0..8 {
            if stop.load(Ordering::Acquire) {
                break;
            }
            // SAFETY: The capture client is used serially on its owning thread.
            let frames = unsafe { capture.GetNextPacketSize() }.map_err(device_error)?;
            if frames == 0 {
                break;
            }
            let mut count = 0;
            // SAFETY: A successful GetBuffer pins a packet with frames * block_align bytes.
            // The silent flag allows a null data pointer. The packet is always released here.
            unsafe {
                let (mut data, mut frames, mut flags) = (ptr::null_mut(), 0, 0);
                capture
                    .GetBuffer(&mut data, &mut frames, &mut flags, None, None)
                    .map_err(device_error)?;
                let silent = flags & AUDCLNT_BUFFERFLAGS_SILENT.0 as u32 != 0;
                let result = if (silent || !data.is_null()) && frames as usize <= MAX_CAPTURE_FRAMES
                {
                    if flags & AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY.0 as u32 != 0 {
                        resampler = Resampler::new(native.rate);
                    }
                    for index in 0..frames as usize {
                        let pair = if silent {
                            [0.0; 2]
                        } else {
                            let start = data.add(index * native.align);
                            native.stereo(slice::from_raw_parts(start, native.align))
                        };
                        resampler.push(pair, |pair| {
                            pcm[count..count + 2].copy_from_slice(&pair);
                            count += 2;
                        });
                    }
                    Ok(())
                } else {
                    Err(AudioError::NoDevice)
                };
                capture.ReleaseBuffer(frames).map_err(device_error)?;
                result?;
            }
            session.check()?;
            endpoint.check()?;
            if !stop.load(Ordering::Acquire) && count != 0 {
                for chunk in pcm[..count].chunks(FRAME_SAMPLES) {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    sink(chunk);
                }
            }
        }
        thread::park_timeout(POLL);
    }
    Ok(())
}

fn play(
    source: &mut OutputSource,
    stop: &AtomicBool,
    startup: &mut Startup,
) -> Result<(), AudioError> {
    let _com = Com::new()?;
    let endpoint = Endpoint::new()?;
    // Shared WASAPI converts the callback format to the physical output format.
    let format = WAVEFORMATEX {
        wFormatTag: FORMAT_FLOAT,
        nChannels: 2,
        nSamplesPerSec: SAMPLE_RATE,
        nAvgBytesPerSec: SAMPLE_RATE * 8,
        nBlockAlign: 8,
        wBitsPerSample: 32,
        cbSize: 0,
    };
    endpoint.initialize(
        &format,
        AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
            | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY
            | AUDCLNT_STREAMFLAGS_NOPERSIST,
    )?;
    // SAFETY: The initialized shared playback client supports the render service and buffer query.
    let (render, capacity): (IAudioRenderClient, u32) = unsafe {
        (
            endpoint.client.GetService().map_err(device_error)?,
            endpoint.client.GetBufferSize().map_err(device_error)?,
        )
    };
    endpoint.start()?;
    startup.ready()?;

    let mut pcm = [0.0; FRAME_SAMPLES];
    while !stop.load(Ordering::Acquire) {
        endpoint.check()?;
        // SAFETY: The client is started, and all padding queries occur on this thread.
        let padding = unsafe { endpoint.client.GetCurrentPadding() }.map_err(device_error)?;
        let frames = capacity
            .saturating_sub(padding)
            .min(960_u32.saturating_sub(padding));
        if frames != 0 {
            let pcm = &mut pcm[..frames as usize * 2];
            pcm.fill(0.0);
            source(pcm);
            pcm.iter_mut().for_each(|sample| *sample = finite(*sample));
            if stop.load(Ordering::Acquire) {
                break;
            }
            endpoint.check()?;
            // SAFETY: GetBuffer reserves frames * 8 writable bytes. Release commits this packet.
            unsafe {
                let data = render.GetBuffer(frames).map_err(device_error)?;
                if data.is_null() {
                    render
                        .ReleaseBuffer(frames, AUDCLNT_BUFFERFLAGS_SILENT.0 as u32)
                        .map_err(device_error)?;
                    return Err(AudioError::NoDevice);
                }
                ptr::copy_nonoverlapping(pcm.as_ptr().cast::<u8>(), data, size_of_val(pcm));
                render.ReleaseBuffer(frames, 0).map_err(device_error)?;
            }
        }
        thread::park_timeout(POLL);
    }
    Ok(())
}

fn device_error(error: ::windows::core::Error) -> AudioError {
    match error.code() {
        AUDCLNT_E_DEVICE_INVALIDATED | AUDCLNT_E_RESOURCES_INVALIDATED => AudioError::DeviceChanged,
        _ => AudioError::NoDevice,
    }
}

struct Com;
impl Com {
    fn new() -> Result<Self, AudioError> {
        // SAFETY: Each worker initializes COM before creating any interface on this thread.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).ok() }.map_err(device_error)?;
        Ok(Self)
    }
}
impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: This guard is dropped on its initialized thread after the interfaces.
        unsafe { CoUninitialize() };
    }
}

#[implement(IMMNotificationClient)]
struct Notifications(Arc<AtomicBool>);

impl IMMNotificationClient_Impl for Notifications_Impl {
    fn OnDeviceStateChanged(&self, _: &PCWSTR, _: DEVICE_STATE) -> ::windows::core::Result<()> {
        Ok(())
    }

    fn OnDeviceAdded(&self, _: &PCWSTR) -> ::windows::core::Result<()> {
        Ok(())
    }

    fn OnDeviceRemoved(&self, _: &PCWSTR) -> ::windows::core::Result<()> {
        Ok(())
    }

    fn OnDefaultDeviceChanged(
        &self,
        flow: EDataFlow,
        role: ERole,
        _: &PCWSTR,
    ) -> ::windows::core::Result<()> {
        if flow == eRender && role == eMultimedia {
            self.0.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn OnPropertyValueChanged(&self, _: &PCWSTR, _: &PROPERTYKEY) -> ::windows::core::Result<()> {
        Ok(())
    }
}

struct Watch {
    enumerator: IMMDeviceEnumerator,
    callback: IMMNotificationClient,
    changed: Arc<AtomicBool>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: The callback was registered on this live enumerator.
        let _ = unsafe {
            self.enumerator
                .UnregisterEndpointNotificationCallback(&self.callback)
        };
    }
}

struct Endpoint {
    client: IAudioClient,
    watch: Watch,
}

impl Endpoint {
    fn new() -> Result<Self, AudioError> {
        // SAFETY: COM is initialized on this worker and the system enumerator accepts this CLSID.
        unsafe {
            let enumerator: IMMDeviceEnumerator =
                CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL).map_err(device_error)?;
            let changed = Arc::new(AtomicBool::new(false));
            let callback = Notifications(changed.clone()).into();
            enumerator
                .RegisterEndpointNotificationCallback(&callback)
                .map_err(device_error)?;
            let watch = Watch {
                enumerator,
                callback,
                changed,
            };
            let device = watch
                .enumerator
                .GetDefaultAudioEndpoint(eRender, eMultimedia)
                .map_err(device_error)?;
            let client = device.Activate(CLSCTX_ALL, None).map_err(device_error)?;
            Ok(Self { client, watch })
        }
    }

    fn initialize(&self, format: *const WAVEFORMATEX, flags: u32) -> Result<(), AudioError> {
        // SAFETY: Callers hold the complete format memory for the duration of Initialize.
        unsafe {
            self.client
                .Initialize(AUDCLNT_SHAREMODE_SHARED, flags, 200_000, 0, format, None)
        }
        .map_err(device_error)
    }

    fn start(&self) -> Result<(), AudioError> {
        self.check()?;
        // SAFETY: The caller initialized the client before calling start.
        unsafe { self.client.Start() }.map_err(device_error)
    }

    fn check(&self) -> Result<(), AudioError> {
        if self.watch.changed.load(Ordering::Acquire) {
            return Err(AudioError::DeviceChanged);
        }
        Ok(())
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        // SAFETY: The owning thread has released any acquired buffer. Stop/Reset flush the queue.
        unsafe {
            let _ = self.client.Stop();
            let _ = self.client.Reset();
        }
    }
}

struct InteractiveSession(u32);

impl InteractiveSession {
    fn new() -> Result<Self, AudioError> {
        let mut session = 0;
        // SAFETY: ProcessIdToSessionId writes the session number into a valid out pointer.
        unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }
            .map_err(|_| AudioError::Unsupported)?;
        // SAFETY: The returned station and thread desktop handles are borrowed.
        let normal = unsafe {
            let station = GetProcessWindowStation().map_err(|_| AudioError::Unsupported)?;
            let desktop =
                GetThreadDesktop(GetCurrentThreadId()).map_err(|_| AudioError::Unsupported)?;
            named(HANDLE(station.0), "WinSta0") && named(HANDLE(desktop.0), "Default")
        };
        if session == 0 || !normal || !user_process() {
            return Err(AudioError::Unsupported);
        }
        let interactive = Self(session);
        interactive.check()?;
        Ok(interactive)
    }

    fn check(&self) -> Result<(), AudioError> {
        // SAFETY: WTS only writes through the supplied out pointers. Allocations are released
        // with WTSFreeMemory, and only successful, size-checked results are dereferenced.
        unsafe {
            if WTSGetActiveConsoleSessionId() != self.0 {
                return Err(AudioError::DesktopPaused);
            }
            let desktop = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS)
                .map_err(|_| AudioError::DesktopPaused)?;
            let normal = named(HANDLE(desktop.0), "Default");
            let _ = CloseDesktop(desktop);
            if !normal {
                return Err(AudioError::DesktopPaused);
            }

            let (mut sessions, mut count) = (ptr::null_mut::<WTS_SESSION_INFOW>(), 0);
            WTSEnumerateSessionsW(None, 0, 1, &mut sessions, &mut count)
                .map_err(|_| AudioError::DesktopPaused)?;
            let sole = if !sessions.is_null() && (1..=1024).contains(&count) {
                let entries = slice::from_raw_parts(sessions, count as usize);
                entries
                    .iter()
                    .any(|entry| entry.SessionId == self.0 && entry.State == WTSActive)
                    && !entries.iter().any(|entry| {
                        entry.SessionId != 0
                            && entry.SessionId != self.0
                            && [WTSActive, WTSConnected, WTSDisconnected].contains(&entry.State)
                    })
            } else {
                false
            };
            WTSFreeMemory(sessions.cast());
            if !sole {
                return Err(AudioError::DesktopPaused);
            }

            let (mut info, mut size) = (PWSTR::null(), 0);
            WTSQuerySessionInformationW(None, self.0, WTSSessionInfoEx, &mut info, &mut size)
                .map_err(|_| AudioError::DesktopPaused)?;
            let unlocked = if !info.is_null() && size as usize >= size_of::<WTSINFOEXW>() {
                let info = info.0.cast::<WTSINFOEXW>().read_unaligned();
                if info.Level == 1 {
                    let level = info.Data.WTSInfoExLevel1;
                    level.SessionId == self.0
                        && level.SessionState == WTSActive
                        && level.SessionFlags == WTS_SESSIONSTATE_UNLOCK as i32
                        && level.UserName[0] != 0
                } else {
                    false
                }
            } else {
                false
            };
            WTSFreeMemory(info.0.cast());
            if unlocked {
                Ok(())
            } else {
                Err(AudioError::DesktopPaused)
            }
        }
    }
}

fn user_process() -> bool {
    // A helper running under a service account must stay silent even if placed in WinSta0.
    let mut token = HANDLE::default();
    // SAFETY: The process handle is the documented pseudo-handle and token is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    // SAFETY: OpenProcessToken returned a handle owned by this function.
    let _token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let mut bytes = [0usize; 16];
    let mut size = 0;
    // SAFETY: The buffer is writable and aligned for TOKEN_USER. On success the SID
    // points into this buffer and is valid for the lifetime of the query result.
    unsafe {
        if GetTokenInformation(
            token,
            TokenUser,
            Some(bytes.as_mut_ptr().cast()),
            size_of_val(&bytes) as u32,
            &mut size,
        )
        .is_err()
            || (size as usize) < size_of::<TOKEN_USER>()
        {
            return false;
        }
        let sid = bytes.as_ptr().cast::<TOKEN_USER>().read().User.Sid;
        !sid.0.is_null()
            && ![WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid]
                .into_iter()
                .any(|service| IsWellKnownSid(sid, service).as_bool())
    }
}

fn named(handle: HANDLE, expected: &str) -> bool {
    let mut name = [0u16; 32];
    // SAFETY: The caller holds a live desktop or station handle; name is writable.
    if unsafe {
        GetUserObjectInformationW(
            handle,
            UOI_NAME,
            Some(name.as_mut_ptr().cast::<c_void>()),
            size_of_val(&name) as u32,
            None,
        )
    }
    .is_err()
    {
        return false;
    }
    let end = name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(name.len());
    name[..end].iter().copied().eq(expected.encode_utf16())
}

struct MixFormat(NonNull<WAVEFORMATEX>);

impl Drop for MixFormat {
    fn drop(&mut self) {
        // SAFETY: GetMixFormat allocated the format with the COM task allocator.
        unsafe { CoTaskMemFree(Some(self.0.as_ptr().cast())) };
    }
}

struct NativeFormat {
    rate: u32,
    align: usize,
    tag: u16,
    width: usize,
    weights: [[f32; 2]; 8],
}

impl NativeFormat {
    fn read(format: &MixFormat) -> Result<Self, AudioError> {
        // SAFETY: The format allocation from GetMixFormat contains at least WAVEFORMATEX.
        let base = unsafe { format.0.as_ptr().read_unaligned() };
        let (tag, mask) = match base.wFormatTag {
            FORMAT_EXTENSIBLE if base.cbSize >= 22 => {
                // SAFETY: WAVE_FORMAT_EXTENSIBLE with cbSize >= 22 includes the full extension.
                let extended = unsafe {
                    format
                        .0
                        .cast::<WAVEFORMATEXTENSIBLE>()
                        .as_ptr()
                        .read_unaligned()
                };
                let subformat = extended.SubFormat;
                const PCM: GUID = GUID::from_u128(0x00000001_0000_0010_8000_00aa00389b71);
                const FLOAT: GUID = GUID::from_u128(0x00000003_0000_0010_8000_00aa00389b71);
                let tag = match subformat {
                    PCM => FORMAT_PCM,
                    FLOAT => FORMAT_FLOAT,
                    _ => return Err(AudioError::Unsupported),
                };
                (tag, extended.dwChannelMask)
            }
            FORMAT_PCM | FORMAT_FLOAT => (base.wFormatTag, 0),
            _ => return Err(AudioError::Unsupported),
        };
        let width = match (tag, base.wBitsPerSample) {
            (FORMAT_PCM, 16 | 24 | 32) | (FORMAT_FLOAT, 32) => usize::from(base.wBitsPerSample / 8),
            _ => return Err(AudioError::Unsupported),
        };
        let channels = usize::from(base.nChannels);
        let rate = base.nSamplesPerSec;
        let align = usize::from(base.nBlockAlign);
        if !(8_000..=192_000).contains(&rate)
            || !(1..=8).contains(&channels)
            || align != width * channels
            || (channels > 2 && mask.count_ones() as usize != channels)
        {
            return Err(AudioError::Unsupported);
        }

        let mut weights = [[0.0; 2]; 8];
        match channels {
            1 => weights[0] = [1.0, 1.0],
            2 => weights[..2].copy_from_slice(&[[1.0, 0.0], [0.0, 1.0]]),
            _ => {
                for (channel, speaker) in (0..32).filter(|bit| mask & (1 << bit) != 0).enumerate() {
                    weights[channel] = match speaker {
                        0 => [1.0, 0.0],
                        1 => [0.0, 1.0],
                        2 | 8 | 11 | 13 | 16 => [0.5, 0.5],
                        4 | 6 | 9 | 12 | 15 => [0.707, 0.0],
                        5 | 7 | 10 | 14 | 17 => [0.0, 0.707],
                        _ => [0.0, 0.0],
                    };
                }
                for side in 0..2 {
                    let scale = weights.iter().map(|pair| pair[side]).sum::<f32>().max(1.0);
                    weights.iter_mut().for_each(|pair| pair[side] /= scale);
                }
            }
        }
        Ok(Self {
            rate,
            align,
            tag,
            width,
            weights,
        })
    }

    fn stereo(&self, frame: &[u8]) -> [f32; 2] {
        let mut stereo = [0.0; 2];
        for (channel, weights) in frame.chunks_exact(self.width).zip(self.weights) {
            let sample = match (self.tag, channel) {
                (FORMAT_FLOAT, &[a, b, c, d]) => finite(f32::from_le_bytes([a, b, c, d])),
                (_, &[a, b]) => f32::from(i16::from_le_bytes([a, b])) / 32_768.0,
                (_, &[a, b, c]) => i32::from_le_bytes([0, a, b, c]) as f32 / 2_147_483_648.0,
                (_, &[a, b, c, d]) => i32::from_le_bytes([a, b, c, d]) as f32 / 2_147_483_648.0,
                _ => 0.0,
            };
            stereo[0] += sample * weights[0];
            stereo[1] += sample * weights[1];
        }
        stereo
    }
}

struct Resampler {
    rate: u32,
    phase: u32,
    previous: Option<[f32; 2]>,
}

impl Resampler {
    fn new(rate: u32) -> Self {
        Self {
            rate,
            phase: rate,
            previous: None,
        }
    }

    fn push(&mut self, pair: [f32; 2], mut output: impl FnMut([f32; 2])) {
        if self.rate == SAMPLE_RATE {
            output(pair);
        } else if let Some(previous) = self.previous.replace(pair) {
            while self.phase <= SAMPLE_RATE {
                let fraction = self.phase as f32 / SAMPLE_RATE as f32;
                output([
                    previous[0] + (pair[0] - previous[0]) * fraction,
                    previous[1] + (pair[1] - previous[1]) * fraction,
                ]);
                self.phase += self.rate;
            }
            self.phase -= SAMPLE_RATE;
        } else {
            output(pair);
        }
    }
}
