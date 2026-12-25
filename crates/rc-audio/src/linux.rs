//! PulseAudio protocol, including pipewire-pulse. All pointers stay on the device worker.
#![allow(unsafe_code)]

use std::{
    cell::Cell,
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr::{self, NonNull},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use libloading::Library;

use crate::{
    AudioError, Capture, CaptureSink, FRAME_SAMPLES, OnEnd, Output, OutputSource, SAMPLE_RATE,
    codec::finite,
    worker::{Startup, Worker},
};

enum Mainloop {}
enum MainloopApi {}
enum Context {}
enum Stream {}
enum Operation {}

#[repr(C)]
struct SampleSpec {
    format: c_int,
    rate: u32,
    channels: u8,
}

#[repr(C)]
struct BufferAttr {
    maxlength: u32,
    tlength: u32,
    prebuf: u32,
    minreq: u32,
    fragsize: u32,
}

#[repr(C)]
struct ServerInfo {
    user: *const c_char,
    host: *const c_char,
    version: *const c_char,
    name: *const c_char,
    spec: SampleSpec,
    default_sink: *const c_char,
}

// Common prefix of pa_sink_info and pa_source_info through monitor_source/monitor_of_sink.
#[repr(C)]
struct EndpointInfo {
    name: *const c_char,
    index: u32,
    description: *const c_char,
    spec: SampleSpec,
    channel_count: u8,
    channel_map: [c_int; 32],
    owner: u32,
    volume_count: u8,
    volume: [u32; 32],
    mute: c_int,
    monitor_index: u32,
    monitor_name: *const c_char,
}

type ServerCallback = extern "C" fn(*mut Context, *const ServerInfo, *mut c_void);
type EndpointCallback = extern "C" fn(*mut Context, *const EndpointInfo, c_int, *mut c_void);
type SubscribeCallback = extern "C" fn(*mut Context, c_int, u32, *mut c_void);
type SuccessCallback = extern "C" fn(*mut Context, c_int, *mut c_void);

macro_rules! pulse {
    ($($name:ident($($arg:ty),*) $(-> $ret:ty)?;)*) => {
        struct Pulse {
            $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)*
            _library: Library,
        }
        impl Pulse {
            fn load() -> Result<Self, AudioError> {
                // SAFETY: Load the system PulseAudio client ABI.
                let library = unsafe { Library::new("libpulse.so.0") }
                    .map_err(|_| AudioError::Unsupported)?;
                Ok(Self {
                    $($name: {
                        // SAFETY: Each name and signature matches the libpulse 0 ABI.
                        unsafe { library.get(concat!(stringify!($name), "\0").as_bytes()) }
                            .map(|symbol| *symbol)
                            .map_err(|_| AudioError::Unsupported)?
                    },)*
                    _library: library,
                })
            }
        }
    };
}

pulse! {
    pa_mainloop_new() -> *mut Mainloop;
    pa_mainloop_free(*mut Mainloop);
    pa_mainloop_get_api(*mut Mainloop) -> *mut MainloopApi;
    pa_mainloop_iterate(*mut Mainloop, c_int, *mut c_int) -> c_int;
    pa_context_new(*mut MainloopApi, *const c_char) -> *mut Context;
    pa_context_connect(*mut Context, *const c_char, c_int, *const c_void) -> c_int;
    pa_context_get_state(*const Context) -> c_int;
    pa_context_disconnect(*mut Context);
    pa_context_unref(*mut Context);
    pa_context_get_server_info(*mut Context, ServerCallback, *mut c_void) -> *mut Operation;
    pa_context_get_sink_info_by_name(*mut Context, *const c_char, EndpointCallback, *mut c_void) -> *mut Operation;
    pa_context_get_source_info_by_name(*mut Context, *const c_char, EndpointCallback, *mut c_void) -> *mut Operation;
    pa_context_set_subscribe_callback(*mut Context, Option<SubscribeCallback>, *mut c_void);
    pa_context_subscribe(*mut Context, c_int, SuccessCallback, *mut c_void) -> *mut Operation;
    pa_operation_get_state(*const Operation) -> c_int;
    pa_operation_cancel(*mut Operation);
    pa_operation_unref(*mut Operation);
    pa_stream_new(*mut Context, *const c_char, *const SampleSpec, *const c_void) -> *mut Stream;
    pa_stream_connect_record(*mut Stream, *const c_char, *const BufferAttr, c_int) -> c_int;
    pa_stream_connect_playback(*mut Stream, *const c_char, *const BufferAttr, c_int, *const c_void, *mut Stream) -> c_int;
    pa_stream_disconnect(*mut Stream) -> c_int;
    pa_stream_unref(*mut Stream);
    pa_stream_get_state(*const Stream) -> c_int;
    pa_stream_get_device_index(*const Stream) -> u32;
    pa_stream_get_device_name(*const Stream) -> *const c_char;
    pa_stream_readable_size(*const Stream) -> usize;
    pa_stream_writable_size(*const Stream) -> usize;
    pa_stream_peek(*mut Stream, *mut *const u8, *mut usize) -> c_int;
    pa_stream_drop(*mut Stream) -> c_int;
    pa_stream_write(*mut Stream, *const f32, usize, Option<extern "C" fn(*mut c_void)>, i64, c_int) -> c_int;
}

const CONTEXT_READY: i32 = 4;
const STREAM_READY: i32 = 2;
const NOAUTOSPAWN: i32 = 1;
const DONT_MOVE: i32 = 0x0200;
const ADJUST_LATENCY: i32 = 0x2000;
const FRAME_BYTES: usize = 2 * size_of::<f32>();
const TIMEOUT: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(3);

enum Callbacks {
    Record(CaptureSink),
    Play(OutputSource),
}

pub(crate) fn capture(sink: CaptureSink, on_end: OnEnd) -> Result<Box<dyn Capture>, AudioError> {
    Ok(Box::new(start(Callbacks::Record(sink), on_end)?))
}

pub(crate) fn output(source: OutputSource, on_end: OnEnd) -> Result<Box<dyn Output>, AudioError> {
    Ok(Box::new(start(Callbacks::Play(source), on_end)?))
}

fn start(callbacks: Callbacks, on_end: OnEnd) -> Result<Worker, AudioError> {
    Worker::start(on_end, move |stop, startup| run(callbacks, stop, startup))
}

#[derive(PartialEq, Eq)]
struct Endpoint {
    name: CString,
    index: u32,
    monitor: Option<(CString, u32)>,
}

fn resolve_endpoint(
    default: Option<CString>,
    record: bool,
    lookup: impl Fn(&CStr, bool) -> Result<Endpoint, AudioError>,
) -> Result<Endpoint, AudioError> {
    let name = default.ok_or(AudioError::NoDevice)?;
    let sink = lookup(&name, false)?;
    if record {
        let (monitor, index) = sink.monitor.as_ref().ok_or(AudioError::NoDevice)?;
        let source = lookup(monitor, true)?;
        if source.index != *index
            || source.name != *monitor
            || source.monitor.as_ref() != Some(&(sink.name.clone(), sink.index))
        {
            return Err(AudioError::DeviceChanged);
        }
    }
    Ok(sink)
}

fn run(
    mut callbacks: Callbacks,
    stop: &AtomicBool,
    startup: &mut Startup,
) -> Result<(), AudioError> {
    let record = matches!(callbacks, Callbacks::Record(_));
    let changed = Cell::new(false);
    let mut session = Session::connect(stop)?;
    session.subscribe(&changed)?;
    let endpoint = session.endpoint(record)?;
    let target = if record {
        let (name, index) = endpoint.monitor.as_ref().ok_or(AudioError::NoDevice)?;
        (name.as_c_str(), *index)
    } else {
        (endpoint.name.as_c_str(), endpoint.index)
    };
    session.open(record, target.0)?;
    session.verify_target(target)?;
    if session.endpoint(record)? != endpoint {
        return Err(AudioError::DeviceChanged);
    }
    startup.ready()?;

    let mut pcm = [0.0; FRAME_SAMPLES * 4];
    while !stop.load(Ordering::Acquire) {
        session.iterate(AudioError::NoDevice)?;
        // SAFETY: The stream remains live for the whole worker loop.
        if unsafe { (session.api.pa_stream_get_state)(session.stream) } != STREAM_READY {
            return Err(AudioError::DeviceChanged);
        }
        if changed.replace(false) {
            if session.endpoint(record)? != endpoint {
                return Err(AudioError::DeviceChanged);
            }
            // Recheck events received while resolving the endpoint before touching PCM.
            if changed.get() {
                continue;
            }
        }
        session.verify_target(target)?;
        if stop.load(Ordering::Acquire) {
            break;
        }
        match &mut callbacks {
            Callbacks::Record(sink) => session.record(sink, &mut pcm)?,
            Callbacks::Play(source) => session.play(source, &mut pcm)?,
        }
        thread::park_timeout(POLL);
    }
    Ok(())
}

struct Session<'a> {
    api: Pulse,
    mainloop: NonNull<Mainloop>,
    context: *mut Context,
    stream: *mut Stream,
    stop: &'a AtomicBool,
}

impl<'a> Session<'a> {
    fn connect(stop: &'a AtomicBool) -> Result<Self, AudioError> {
        let api = Pulse::load()?;
        // SAFETY: Constructs a main loop owned by this worker.
        let mainloop =
            NonNull::new(unsafe { (api.pa_mainloop_new)() }).ok_or(AudioError::NoDevice)?;
        let mut session = Self {
            api,
            mainloop,
            context: ptr::null_mut(),
            stream: ptr::null_mut(),
            stop,
        };
        // SAFETY: The context borrows the live main loop; BesideDesk is a static C string.
        unsafe {
            let api = (session.api.pa_mainloop_get_api)(mainloop.as_ptr());
            session.context = (session.api.pa_context_new)(api, c"BesideDesk".as_ptr());
            if session.context.is_null()
                || (session.api.pa_context_connect)(
                    session.context,
                    ptr::null(),
                    NOAUTOSPAWN,
                    ptr::null(),
                ) < 0
            {
                return Err(AudioError::NoDevice);
            }
        }
        let deadline = Instant::now() + TIMEOUT;
        loop {
            session.iterate(AudioError::NoDevice)?;
            // SAFETY: The context is live.
            if unsafe { (session.api.pa_context_get_state)(session.context) } == CONTEXT_READY {
                return Ok(session);
            }
            session.wait(deadline, AudioError::NoDevice)?;
        }
    }

    fn subscribe(&self, changed: &Cell<bool>) -> Result<(), AudioError> {
        let mut success = false;
        // SAFETY: changed lives beside this Session until after it disconnects, and is accessed
        // only on this thread. The operation's success pointer lives through operation().
        let op = unsafe {
            (self.api.pa_context_set_subscribe_callback)(
                self.context,
                Some(on_subscription),
                ptr::from_ref(changed).cast_mut().cast(),
            );
            (self.api.pa_context_subscribe)(
                self.context,
                0x01 | 0x02 | 0x80,
                on_success,
                ptr::from_mut(&mut success).cast(),
            )
        };
        self.operation(op)?;
        if !success {
            return Err(AudioError::NoDevice);
        }
        Ok(())
    }

    fn endpoint(&self, record: bool) -> Result<Endpoint, AudioError> {
        let mut default: Option<CString> = None;
        // SAFETY: Callback state stays live until the operation completes or is cancelled.
        let operation = unsafe {
            (self.api.pa_context_get_server_info)(
                self.context,
                on_server,
                ptr::from_mut(&mut default).cast(),
            )
        };
        self.operation(operation)?;
        resolve_endpoint(default, record, |name, source| {
            self.endpoint_by_name(name, source)
        })
    }

    fn endpoint_by_name(&self, name: &CStr, source: bool) -> Result<Endpoint, AudioError> {
        let mut result: Option<Endpoint> = None;
        let get = if source {
            self.api.pa_context_get_source_info_by_name
        } else {
            self.api.pa_context_get_sink_info_by_name
        };
        // SAFETY: name is terminated and result remains live until completion or cancellation.
        let operation = unsafe {
            get(
                self.context,
                name.as_ptr(),
                on_endpoint,
                ptr::from_mut(&mut result).cast(),
            )
        };
        self.operation(operation)?;
        result
            .filter(|endpoint| endpoint.name.as_c_str() == name)
            .ok_or(AudioError::NoDevice)
    }

    fn operation(&self, operation: *mut Operation) -> Result<(), AudioError> {
        let operation = NonNull::new(operation).ok_or(AudioError::NoDevice)?;
        let deadline = Instant::now() + TIMEOUT;
        let result = loop {
            // SAFETY: We hold a reference to this operation.
            match unsafe { (self.api.pa_operation_get_state)(operation.as_ptr()) } {
                1 => break Ok(()),
                0 => {}
                _ => break Err(AudioError::NoDevice),
            }
            if let Err(error) = self
                .iterate(AudioError::NoDevice)
                .and_then(|()| self.wait(deadline, AudioError::NoDevice))
            {
                break Err(error);
            }
        };
        // SAFETY: Cancelling prevents any subsequent callback to the borrowed state.
        unsafe {
            if result.is_err() {
                (self.api.pa_operation_cancel)(operation.as_ptr());
            }
            (self.api.pa_operation_unref)(operation.as_ptr());
        }
        result
    }

    fn open(&mut self, record: bool, name: &CStr) -> Result<(), AudioError> {
        let spec = SampleSpec {
            format: if cfg!(target_endian = "little") { 5 } else { 6 }, // PA_SAMPLE_FLOAT32NE
            rate: SAMPLE_RATE,
            channels: 2,
        };
        let bytes_20ms = (960 * FRAME_BYTES) as u32;
        let (maxlength, tlength, prebuf) = if record {
            (bytes_20ms * 4, bytes_20ms, 0)
        } else {
            // With ADJUST_LATENCY, the 80 ms target and 40 ms prebuffer keep playback fed after underruns.
            (bytes_20ms * 10, bytes_20ms * 4, bytes_20ms * 2)
        };
        let attrs = BufferAttr {
            maxlength,
            tlength,
            prebuf,
            minreq: bytes_20ms / 4,
            fragsize: bytes_20ms / 2,
        };
        // SAFETY: The spec and attributes are copied by libpulse. name is a verified C string.
        let result = unsafe {
            self.stream = (self.api.pa_stream_new)(
                self.context,
                c"BesideDesk system sound".as_ptr(),
                &spec,
                ptr::null(),
            );
            if self.stream.is_null() {
                return Err(AudioError::NoDevice);
            }
            let flags = DONT_MOVE | ADJUST_LATENCY;
            if record {
                (self.api.pa_stream_connect_record)(self.stream, name.as_ptr(), &attrs, flags)
            } else {
                (self.api.pa_stream_connect_playback)(
                    self.stream,
                    name.as_ptr(),
                    &attrs,
                    flags,
                    ptr::null(),
                    ptr::null_mut(),
                )
            }
        };
        if result < 0 {
            return Err(AudioError::NoDevice);
        }
        let deadline = Instant::now() + TIMEOUT;
        loop {
            self.iterate(AudioError::NoDevice)?;
            // SAFETY: The stream is live.
            match unsafe { (self.api.pa_stream_get_state)(self.stream) } {
                STREAM_READY => return Ok(()),
                1 => self.wait(deadline, AudioError::NoDevice)?,
                _ => return Err(AudioError::NoDevice),
            }
        }
    }

    fn verify_target(&self, (name, index): (&CStr, u32)) -> Result<(), AudioError> {
        // SAFETY: We access a live stream and copy no pointers out of the main loop.
        unsafe {
            let actual = (self.api.pa_stream_get_device_name)(self.stream);
            if actual.is_null()
                || CStr::from_ptr(actual) != name
                || (self.api.pa_stream_get_device_index)(self.stream) != index
            {
                return Err(AudioError::DeviceChanged);
            }
        }
        Ok(())
    }

    fn record(&self, sink: &mut CaptureSink, pcm: &mut [f32]) -> Result<(), AudioError> {
        // SAFETY: Stream getters and peek/drop operate on the live recording stream.
        unsafe {
            let available = (self.api.pa_stream_readable_size)(self.stream);
            if available == usize::MAX {
                return Err(AudioError::NoDevice);
            }
            if available == 0 {
                return Ok(());
            }
            let (mut data, mut bytes) = (ptr::null(), 0);
            if (self.api.pa_stream_peek)(self.stream, &mut data, &mut bytes) < 0 {
                return Err(AudioError::NoDevice);
            }
            if bytes == 0 {
                return Ok(());
            }
            // Limit work and latency even if a server delivers an oversized fragment.
            let total = bytes / FRAME_BYTES * 2;
            let samples = total.min(pcm.len());
            if data.is_null() {
                pcm[..samples].fill(0.0);
            } else {
                for (index, sample) in pcm[..samples].iter_mut().enumerate() {
                    *sample = finite(
                        data.cast::<f32>()
                            .add(total - samples + index)
                            .read_unaligned(),
                    );
                }
            }
            if (self.api.pa_stream_drop)(self.stream) < 0 {
                return Err(AudioError::NoDevice);
            }
            if !bytes.is_multiple_of(FRAME_BYTES) {
                return Err(AudioError::NoDevice);
            }
            for chunk in pcm[..samples].chunks(FRAME_SAMPLES) {
                if self.stop.load(Ordering::Acquire) {
                    break;
                }
                sink(chunk);
            }
        }
        Ok(())
    }

    fn play(&self, source: &mut OutputSource, pcm: &mut [f32]) -> Result<(), AudioError> {
        // SAFETY: Called on the live playback stream; write copies PCM when the free callback is NULL.
        unsafe {
            let available = (self.api.pa_stream_writable_size)(self.stream);
            if available == usize::MAX {
                return Err(AudioError::NoDevice);
            }
            let samples = (available / FRAME_BYTES * 2).min(FRAME_SAMPLES);
            if samples != 0 {
                pcm[..samples].fill(0.0);
                source(&mut pcm[..samples]);
                pcm[..samples]
                    .iter_mut()
                    .for_each(|sample| *sample = finite(*sample));
                if !self.stop.load(Ordering::Acquire)
                    && (self.api.pa_stream_write)(
                        self.stream,
                        pcm.as_ptr(),
                        samples * size_of::<f32>(),
                        None,
                        0,
                        0,
                    ) < 0
                {
                    return Err(AudioError::NoDevice);
                }
            }
        }
        Ok(())
    }

    fn iterate(&self, error: AudioError) -> Result<(), AudioError> {
        // SAFETY: Main loop and context are live, owned by this thread.
        unsafe {
            if (self.api.pa_mainloop_iterate)(self.mainloop.as_ptr(), 0, ptr::null_mut()) < 0
                || (self.api.pa_context_get_state)(self.context) > CONTEXT_READY
            {
                return Err(error);
            }
        }
        Ok(())
    }

    fn wait(&self, deadline: Instant, error: AudioError) -> Result<(), AudioError> {
        if self.stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return Err(error);
        }
        thread::park_timeout(POLL);
        Ok(())
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        // SAFETY: These handles are owned by this worker. Disconnect before unloading libpulse.
        unsafe {
            if !self.stream.is_null() {
                (self.api.pa_stream_disconnect)(self.stream);
                (self.api.pa_stream_unref)(self.stream);
            }
            if !self.context.is_null() {
                (self.api.pa_context_set_subscribe_callback)(self.context, None, ptr::null_mut());
                (self.api.pa_context_disconnect)(self.context);
                (self.api.pa_context_unref)(self.context);
            }
            (self.api.pa_mainloop_free)(self.mainloop.as_ptr());
        }
    }
}

extern "C" fn on_server(_: *mut Context, info: *const ServerInfo, state: *mut c_void) {
    // SAFETY: Pulse supplies the documented prefix and the live pointer from endpoint().
    unsafe {
        if let Some(info) = info.as_ref()
            && !info.default_sink.is_null()
        {
            *state.cast::<Option<CString>>() = Some(CStr::from_ptr(info.default_sink).to_owned());
        }
    }
}

extern "C" fn on_endpoint(
    _: *mut Context,
    info: *const EndpointInfo,
    end: c_int,
    state: *mut c_void,
) {
    // SAFETY: On a data callback, Pulse supplies a live info prefix and our live state.
    unsafe {
        if end == 0
            && let Some(info) = info.as_ref()
            && !info.name.is_null()
            && info.index != u32::MAX
        {
            let monitor = if !info.monitor_name.is_null() && info.monitor_index != u32::MAX {
                Some((
                    CStr::from_ptr(info.monitor_name).to_owned(),
                    info.monitor_index,
                ))
            } else {
                None
            };
            *state.cast::<Option<Endpoint>>() = Some(Endpoint {
                name: CStr::from_ptr(info.name).to_owned(),
                index: info.index,
                monitor,
            });
        }
    }
}

extern "C" fn on_subscription(_: *mut Context, _: c_int, _: u32, state: *mut c_void) {
    // SAFETY: Subscription uses the live, worker-local bool.
    unsafe { (&*state.cast::<Cell<bool>>()).set(true) };
}

extern "C" fn on_success(_: *mut Context, success: c_int, state: *mut c_void) {
    // SAFETY: The operation owns a callback reference to the live, worker-local bool.
    unsafe { *state.cast::<bool>() = success != 0 };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_replaced_default_sink_and_monitor_are_retryable() {
        let absent = |_: &CStr, _: bool| Err(AudioError::NoDevice);
        assert!(matches!(
            resolve_endpoint(None, false, |_, _| panic!("no default sink to look up")),
            Err(AudioError::NoDevice)
        ));
        assert!(matches!(
            resolve_endpoint(Some(c"sink".to_owned()), false, absent),
            Err(AudioError::NoDevice)
        ));
        let sink = |monitor| Endpoint {
            name: c"sink".to_owned(),
            index: 1,
            monitor,
        };
        assert!(matches!(
            resolve_endpoint(Some(c"sink".to_owned()), true, |_, _| Ok(sink(None))),
            Err(AudioError::NoDevice)
        ));
        assert!(matches!(
            resolve_endpoint(Some(c"sink".to_owned()), true, |name, source| {
                if source {
                    return Ok(Endpoint {
                        name: name.to_owned(),
                        index: 2,
                        monitor: None,
                    });
                }
                Ok(sink(Some((c"monitor".to_owned(), 2))))
            }),
            Err(AudioError::DeviceChanged)
        ));
    }
}
