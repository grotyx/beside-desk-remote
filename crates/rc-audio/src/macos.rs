//! ScreenCaptureKit audio-only stream and Core Audio's default output unit.
#![allow(unsafe_code)]

use crate::{AudioError, Capture, CaptureSink, OnEnd, Output, OutputSource, SAMPLE_RATE};
use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchRetained};
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{AnyThread, DefinedClass, define_class, msg_send, sel};
use objc2_core_audio_types::{
    AudioBuffer, AudioBufferList, AudioStreamBasicDescription, AudioTimeStamp,
    kAudioFormatFlagIsNonInterleaved, kAudioFormatFlagsNativeFloatPacked, kAudioFormatLinearPCM,
};
use objc2_core_media::{CMAudioFormatDescriptionGetStreamBasicDescription, CMSampleBuffer, CMTime};
use objc2_foundation::{NSArray, NSError};
use objc2_screen_capture_kit::{
    SCContentFilter, SCShareableContent, SCStream, SCStreamConfiguration, SCStreamDelegate,
    SCStreamErrorCode, SCStreamErrorDomain, SCStreamOutput, SCStreamOutputType,
};
use std::ffi::c_void;
use std::mem::{size_of, size_of_val};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{NonNull, null_mut};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

const REPLY_WAIT: Duration = Duration::from_secs(5);
const USER_STOP_GRACE: Duration = Duration::from_millis(500);
const CHUNK: usize = 4096;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct CaptureBuffers {
    interleaved: [f32; CHUNK * 2],
    left: [f32; CHUNK],
    right: [f32; CHUNK],
}

#[repr(C)]
struct StereoBufferList {
    count: u32,
    buffers: [AudioBuffer; 2],
}

impl CaptureBuffers {
    fn copy(&mut self, sample: &CMSampleBuffer, sink: &mut CaptureSink) -> Result<(), AudioError> {
        // SAFETY: the sample lives throughout the callback. The format pointer
        // borrows its description. Core Media writes only into our sized buffers.
        let (frames, planar) = unsafe {
            let desc = sample
                .format_description()
                .ok_or(AudioError::InvalidFrame)?;
            let fmt = CMAudioFormatDescriptionGetStreamBasicDescription(&desc)
                .as_ref()
                .ok_or(AudioError::InvalidFrame)?;
            let planar = fmt.mFormatFlags & kAudioFormatFlagIsNonInterleaved != 0;
            if fmt.mFormatID != kAudioFormatLinearPCM
                || fmt.mFormatFlags & !kAudioFormatFlagIsNonInterleaved
                    != kAudioFormatFlagsNativeFloatPacked
                || fmt.mSampleRate != f64::from(SAMPLE_RATE)
                || fmt.mChannelsPerFrame != 2
                || fmt.mBitsPerChannel != 32
                || fmt.mBytesPerFrame != if planar { 4 } else { 8 }
            {
                return Err(AudioError::InvalidFrame);
            }
            (sample.num_samples(), planar)
        };
        let frames = usize::try_from(frames).map_err(|_| AudioError::InvalidFrame)?;
        if frames > SAMPLE_RATE as usize {
            return Err(AudioError::InvalidFrame);
        }
        for offset in (0..frames).step_by(CHUNK) {
            let count = (frames - offset).min(CHUNK);
            let buffer = |pcm: &mut [f32], channels| AudioBuffer {
                mNumberChannels: channels,
                mDataByteSize: size_of_val(pcm) as u32,
                mData: pcm.as_mut_ptr().cast(),
            };
            let mut list = if planar {
                StereoBufferList {
                    count: 2,
                    buffers: [
                        buffer(&mut self.left[..count], 1),
                        buffer(&mut self.right[..count], 1),
                    ],
                }
            } else {
                StereoBufferList {
                    count: 1,
                    buffers: [
                        buffer(&mut self.interleaved[..count * 2], 2),
                        buffer(&mut [], 0),
                    ],
                }
            };
            // SAFETY: the repr(C) list supplies the number of planes, their
            // exact writable lengths, and the alignment expected by Core Media.
            if unsafe {
                sample.copy_pcm_data_into_audio_buffer_list(
                    offset as i32,
                    count as i32,
                    NonNull::from(&mut list).cast(),
                )
            } != 0
            {
                return Err(AudioError::InvalidFrame);
            }
            if planar {
                for (out, (&l, &r)) in self.interleaved[..count * 2]
                    .as_chunks_mut::<2>()
                    .0
                    .iter_mut()
                    .zip(self.left.iter().zip(self.right.iter()))
                {
                    out.copy_from_slice(&[l, r]);
                }
            }
            sink(&self.interleaved[..count * 2]);
        }
        Ok(())
    }
}

struct CaptureState {
    callbacks: Arc<Mutex<CaptureCallbacks>>,
    buffers: Mutex<CaptureBuffers>,
}

#[derive(Default)]
struct CaptureCallbacks {
    sink: Option<CaptureSink>,
    end: Option<OnEnd>,
    denied: bool,
    native_stop: Option<mpsc::Sender<bool>>,
    started: bool,
}

impl CaptureCallbacks {
    fn record_result(&mut self, result: Result<(), AudioError>) {
        self.denied |= result == Err(AudioError::Denied);
    }

    fn fail(&mut self, error: AudioError) -> Option<OnEnd> {
        self.record_result(Err(error));
        self.sink = None;
        self.end.take()
    }
}

define_class!(
    // SAFETY: NSObject can be subclassed and the ivars synchronize callbacks.
    #[unsafe(super(NSObject))]
    #[name = "BesideDeskAudioStreamOutput"]
    #[ivars = CaptureState]
    struct AudioStreamOutput;

    unsafe impl NSObjectProtocol for AudioStreamOutput {}

    unsafe impl SCStreamOutput for AudioStreamOutput {
        #[unsafe(method(stream:didOutputSampleBuffer:ofType:))]
        fn sample(&self, _stream: &SCStream, sample: &CMSampleBuffer, ty: SCStreamOutputType) {
            if ty != SCStreamOutputType::Audio {
                return;
            }
            let state = self.ivars();
            let mut callbacks = lock(&state.callbacks);
            let Some(sink) = callbacks.sink.as_mut() else {
                return;
            };
            let result = catch_unwind(AssertUnwindSafe(|| lock(&state.buffers).copy(sample, sink)));
            if !matches!(result, Ok(Ok(()))) {
                let end = callbacks.fail(AudioError::InvalidFrame);
                drop(callbacks);
                if let Some(end) = end {
                    signal_end(end, AudioError::InvalidFrame);
                }
            }
        }
    }

    unsafe impl SCStreamDelegate for AudioStreamOutput {
        #[unsafe(method(stream:didStopWithError:))]
        fn ended(&self, _stream: &SCStream, error: &NSError) {
            let error = capture_error(error);
            let mut callbacks = lock(&self.ivars().callbacks);
            let end = callbacks.fail(error);
            if let Some(stopped) = &callbacks.native_stop {
                let _ = stopped.send(callbacks.started);
            }
            drop(callbacks);
            if let Some(end) = end {
                signal_end(end, error);
            }
        }
    }
);

fn capture_error(error: &NSError) -> AudioError {
    // SAFETY: This immutable ScreenCaptureKit constant is available on all supported versions.
    if &*error.domain() == unsafe { SCStreamErrorDomain }
        && matches!(
            SCStreamErrorCode(error.code()),
            SCStreamErrorCode::UserDeclined | SCStreamErrorCode::UserStopped
        )
    {
        AudioError::Denied
    } else {
        AudioError::NoDevice
    }
}

#[derive(Clone, Copy, PartialEq)]
enum StopState {
    Stopped,
    AlreadyStopped,
    Ended { after_start: bool },
}

fn stop_result(error: Option<&NSError>) -> Result<StopState, AudioError> {
    match error {
        // SAFETY: This immutable ScreenCaptureKit constant is available on supported versions.
        Some(error)
            if &*error.domain() == unsafe { SCStreamErrorDomain }
                && SCStreamErrorCode(error.code())
                    == SCStreamErrorCode::AttemptToStopStreamState =>
        {
            Ok(StopState::AlreadyStopped)
        }
        Some(error) => Err(capture_error(error)),
        None => Ok(StopState::Stopped),
    }
}

fn signal_end(end: OnEnd, error: AudioError) {
    let _ = catch_unwind(AssertUnwindSafe(|| end(error)));
}

struct RunningCapture {
    stream: Retained<SCStream>,
    delegate: Retained<AudioStreamOutput>,
    pending_start: Option<mpsc::Receiver<Result<(), AudioError>>>,
    native_stop: mpsc::Receiver<bool>,
    _queue: DispatchRetained<DispatchQueue>,
    stopping: bool,
}

// SAFETY: ownership moves between threads. ScreenCaptureKit's callbacks use
// their own queue and only access synchronized state.
unsafe impl Send for RunningCapture {}
impl Capture for RunningCapture {
    fn finish(mut self: Box<Self>) -> Result<(), AudioError> {
        self.stop()
    }
}

impl RunningCapture {
    fn stop(&mut self) -> Result<(), AudioError> {
        self.stopping = true;
        let callbacks = &self.delegate.ivars().callbacks;
        lock(callbacks).sink = None;
        finish_stop(
            callbacks,
            self.pending_start.take(),
            &self.native_stop,
            || self.request_stop(),
        )
    }

    fn request_stop(&self) -> mpsc::Receiver<Result<StopState, AudioError>> {
        let state = self.delegate.ivars().callbacks.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        let reply = RcBlock::new(move |error: *mut NSError| {
            // SAFETY: SCK passes nil or a live error for this callback.
            let result = stop_result(unsafe { error.as_ref() });
            lock(&state).record_result(result.map(|_| ()));
            let _ = tx.send(result);
        });
        // SAFETY: SCK copies the handler before returning. Keep the delegate alive through
        // completion so a concurrent user Stop is still recorded.
        unsafe { self.stream.stopCaptureWithCompletionHandler(Some(&reply)) };
        drop(reply);
        rx
    }
}

fn finish_start(
    started: mpsc::Receiver<Result<(), AudioError>>,
    wait: Duration,
    cleanup: impl FnOnce(Option<mpsc::Receiver<Result<(), AudioError>>>) -> Result<(), AudioError>,
) -> Result<(), AudioError> {
    let pending_start = match started.recv_timeout(wait) {
        Ok(result) => return result,
        Err(mpsc::RecvTimeoutError::Timeout) => Some(started),
        Err(mpsc::RecvTimeoutError::Disconnected) => None,
    };
    cleanup(pending_start)?;
    Err(AudioError::NoDevice)
}

fn wait_for_stop(
    stopped: &mpsc::Receiver<Result<StopState, AudioError>>,
    native_stop: &mpsc::Receiver<bool>,
    deadline: Option<Instant>,
    require_started: bool,
) -> Option<Result<StopState, AudioError>> {
    loop {
        // Check both channels while keeping completion replies responsive.
        let wait = deadline.map_or(Duration::from_millis(10), |end| {
            end.saturating_duration_since(Instant::now())
                .min(Duration::from_millis(10))
        });
        let reply = stopped.recv_timeout(wait);
        if let Ok(result) = reply {
            return Some(result);
        }
        if let Ok(after_start) = native_stop.try_recv()
            && (after_start || !require_started)
        {
            return Some(Ok(StopState::Ended { after_start }));
        }
        if reply == Err(mpsc::RecvTimeoutError::Disconnected) || wait.is_zero() {
            return None;
        }
    }
}

fn wait_for_end(
    native_stop: &mpsc::Receiver<bool>,
    deadline: Instant,
    require_started: bool,
) -> bool {
    while let Ok(after_start) =
        native_stop.recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        if after_start || !require_started {
            return true;
        }
    }
    false
}

// shortcut: a retained silent start keeps the role reserved until ScreenCaptureKit can confirm independently.
fn finish_stop(
    callbacks: &Mutex<CaptureCallbacks>,
    pending_start: Option<mpsc::Receiver<Result<(), AudioError>>>,
    native_stop: &mpsc::Receiver<bool>,
    mut request_stop: impl FnMut() -> mpsc::Receiver<Result<StopState, AudioError>>,
) -> Result<(), AudioError> {
    let stopped = request_stop();
    let start = pending_start.and_then(|start| start.recv().ok());
    if let Some(Err(error)) = start {
        lock(callbacks).end = None;
        return Err(error);
    }
    let late_start = start.is_some();
    let mut result = wait_for_stop(&stopped, native_stop, None, false);
    // A stop issued before start settled can report the state of an idle stream.
    let retry = match result {
        None => true,
        Some(Ok(StopState::Stopped | StopState::Ended { after_start: true })) => false,
        _ => late_start,
    };
    let deadline = Instant::now() + REPLY_WAIT;
    if retry {
        result = wait_for_stop(&request_stop(), native_stop, Some(deadline), late_start);
    }

    // shortcut: native capture may outlive this deadline, until ScreenCaptureKit can confirm independently.
    let result = match result {
        Some(Ok(StopState::AlreadyStopped)) => {
            // The system Stop can settle the stream before its delegate records denial.
            let grace = (Instant::now() + USER_STOP_GRACE).min(deadline);
            wait_for_end(native_stop, grace, late_start);
            Ok(())
        }
        Some(Ok(_)) => Ok(()),
        _ if !wait_for_end(native_stop, deadline, late_start) => Err(AudioError::NoDevice),
        _ => Ok(()),
    };
    let mut callbacks = lock(callbacks);
    callbacks.end = None;
    if callbacks.denied {
        Err(AudioError::Denied)
    } else {
        result
    }
}

impl Drop for RunningCapture {
    fn drop(&mut self) {
        if !self.stopping {
            let _ = self.stop();
        }
    }
}

fn capture_configuration() -> Retained<SCStreamConfiguration> {
    // SAFETY: Configuration and these video properties are available since SCK 12.3.
    unsafe {
        let cfg = SCStreamConfiguration::new();
        // The stream delivers only audio. Use the smallest even video dimensions.
        cfg.setWidth(2);
        cfg.setHeight(2);
        cfg.setMinimumFrameInterval(CMTime::new(1, 1));
        cfg
    }
}

pub fn capture(sink: CaptureSink, on_end: OnEnd) -> Result<Box<dyn Capture>, AudioError> {
    autoreleasepool(|_| {
        let cfg = capture_configuration();
        if !cfg.respondsToSelector(sel!(setCapturesAudio:))
            || !cfg.respondsToSelector(sel!(setSampleRate:))
            || !cfg.respondsToSelector(sel!(setChannelCount:))
            || !cfg.respondsToSelector(sel!(setExcludesCurrentProcessAudio:))
        {
            return Err(AudioError::Unsupported);
        }
        let (tx, rx) = mpsc::sync_channel(1);
        // Keep the ObjC objects on the reply queue. Transfer an independently
        // retained content filter with no shared application state.
        struct Transfer(Retained<SCContentFilter>);
        // SAFETY: the filter is immutable after construction.
        unsafe impl Send for Transfer {}
        let reply = RcBlock::new(
            move |content: *mut SCShareableContent, error: *mut NSError| {
                // SAFETY: SCK passes nil or a live error for this callback.
                if let Some(error) = unsafe { error.as_ref() } {
                    let _ = tx.send(Err(capture_error(error)));
                    return;
                }
                // SAFETY: SCK passes nil or a live object. Display filters only
                // use objects from that reply and retain what they need.
                let filter = unsafe { content.as_ref() }.and_then(|content| unsafe {
                    let display = content.displays().firstObject()?;
                    Some(Transfer(SCContentFilter::initWithDisplay_excludingWindows(
                        SCContentFilter::alloc(),
                        &display,
                        &NSArray::new(),
                    )))
                });
                let _ = tx.send(filter.ok_or(AudioError::NoDevice));
            },
        );
        // SAFETY: SCK copies completion handlers before returning.
        unsafe { SCShareableContent::getShareableContentWithCompletionHandler(&reply) };
        let filter = rx
            .recv_timeout(REPLY_WAIT)
            .map_err(|_| AudioError::NoDevice)??
            .0;

        let (stopped, native_stop) = mpsc::channel();
        let delegate = AudioStreamOutput::alloc().set_ivars(CaptureState {
            callbacks: Arc::new(Mutex::new(CaptureCallbacks {
                sink: Some(sink),
                end: Some(on_end),
                native_stop: Some(stopped),
                ..Default::default()
            })),
            buffers: Mutex::new(CaptureBuffers {
                interleaved: [0.0; CHUNK * 2],
                left: [0.0; CHUNK],
                right: [0.0; CHUNK],
            }),
        });
        // SAFETY: NSObject's initializer and checked SCK configuration methods.
        let delegate: Retained<AudioStreamOutput> = unsafe { msg_send![super(delegate), init] };
        let queue = DispatchQueue::new("io.github.grotyx.besidedesk.system-audio", None);
        // SAFETY: audio selectors were checked above and the objects are retained.
        let stream = unsafe {
            cfg.setCapturesAudio(true);
            cfg.setExcludesCurrentProcessAudio(true);
            cfg.setSampleRate(SAMPLE_RATE as isize);
            cfg.setChannelCount(2);
            if cfg.respondsToSelector(sel!(setCaptureMicrophone:)) {
                cfg.setCaptureMicrophone(false);
            }
            let stream = SCStream::initWithFilter_configuration_delegate(
                SCStream::alloc(),
                &filter,
                &cfg,
                Some(ProtocolObject::from_ref(&*delegate)),
            );
            stream
                .addStreamOutput_type_sampleHandlerQueue_error(
                    ProtocolObject::from_ref(&*delegate),
                    SCStreamOutputType::Audio,
                    Some(&queue),
                )
                .map_err(|error| capture_error(&error))?;
            stream
        };
        let mut handle = RunningCapture {
            stream,
            delegate,
            _queue: queue,
            pending_start: None,
            native_stop,
            stopping: false,
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let state = handle.delegate.ivars().callbacks.clone();
        let started = RcBlock::new(move |error: *mut NSError| {
            // SAFETY: SCK passes nil or a live error for this callback.
            let result =
                unsafe { error.as_ref() }.map_or(Ok(()), |error| Err(capture_error(error)));
            let mut callbacks = lock(&state);
            callbacks.started = result.is_ok();
            callbacks.record_result(result);
            let _ = tx.send(result);
        });
        // SAFETY: SCK copies the handler before returning.
        unsafe {
            handle
                .stream
                .startCaptureWithCompletionHandler(Some(&started))
        };
        drop(started);
        let result = finish_start(rx, REPLY_WAIT, |pending_start| {
            handle.pending_start = pending_start;
            handle.stop()
        });
        if let Err(error) = result {
            // An explicit failed start leaves no stream for Drop to stop.
            handle.stopping = true;
            return Err(error);
        }
        Ok(Box::new(handle) as Box<dyn Capture>)
    })
}

type Unit = *mut c_void;
type Render = unsafe extern "C" fn(
    *mut c_void,
    *mut u32,
    *const AudioTimeStamp,
    u32,
    u32,
    *mut AudioBufferList,
) -> i32;

#[repr(C)]
struct ComponentDescription {
    kind: u32,
    subtype: u32,
    manufacturer: u32,
    flags: u32,
    mask: u32,
}

#[repr(C)]
struct RenderCallback {
    render: Render,
    context: *mut c_void,
}

#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    fn AudioComponentFindNext(
        previous: *mut c_void,
        description: *const ComponentDescription,
    ) -> *mut c_void;
    fn AudioComponentInstanceNew(component: *mut c_void, unit: *mut Unit) -> i32;
    fn AudioComponentInstanceDispose(unit: Unit) -> i32;
    fn AudioUnitSetProperty(
        unit: Unit,
        property: u32,
        scope: u32,
        bus: u32,
        value: *const c_void,
        size: u32,
    ) -> i32;
    fn AudioUnitInitialize(unit: Unit) -> i32;
    fn AudioUnitUninitialize(unit: Unit) -> i32;
    fn AudioOutputUnitStart(unit: Unit) -> i32;
    fn AudioOutputUnitStop(unit: Unit) -> i32;
}

struct OutputState {
    callbacks: Mutex<Option<(OutputSource, OnEnd)>>,
}

struct RunningOutput {
    unit: Unit,
    // Kept alive until the unit has stopped and been disposed.
    state: Box<OutputState>,
}

// SAFETY: the owner alone controls the unit. Render calls only access the
// boxed state, which stays at a fixed address and is synchronized.
unsafe impl Send for RunningOutput {}
impl Output for RunningOutput {}

impl Drop for RunningOutput {
    fn drop(&mut self) {
        // SAFETY: the unit is still live and owns the render registration.
        // Stop and dispose before dropping its callback context.
        unsafe {
            AudioOutputUnitStop(self.unit);
            AudioUnitUninitialize(self.unit);
            AudioComponentInstanceDispose(self.unit);
        }
    }
}

unsafe extern "C" fn render(
    context: *mut c_void,
    _flags: *mut u32,
    _time: *const AudioTimeStamp,
    _bus: u32,
    frames: u32,
    buffers: *mut AudioBufferList,
) -> i32 {
    const PARAM_ERR: i32 = -50;
    // SAFETY: AudioUnit provides the buffer list and the registered context.
    let Some(buffers) = (unsafe { buffers.as_mut() }) else {
        return PARAM_ERR;
    };
    if buffers.mNumberBuffers != 1 {
        return PARAM_ERR;
    }
    let buffer = &mut buffers.mBuffers[0];
    let Some(samples) = (frames as usize).checked_mul(2) else {
        return PARAM_ERR;
    };
    if buffer.mNumberChannels != 2
        || size_of::<f32>().saturating_mul(samples) > buffer.mDataByteSize as usize
        || buffer.mData.is_null()
        || !buffer.mData.cast::<f32>().is_aligned()
    {
        return PARAM_ERR;
    }
    // SAFETY: one aligned, writable stereo buffer, validated above.
    let pcm = unsafe { std::slice::from_raw_parts_mut(buffer.mData.cast::<f32>(), samples) };
    // SAFETY: the registered context outlives all render calls.
    let state = unsafe { &*context.cast::<OutputState>() };
    pcm.fill(0.0);
    if let Ok(mut callbacks) = state.callbacks.try_lock()
        && let Some((source, _)) = callbacks.as_mut()
        && catch_unwind(AssertUnwindSafe(|| source(pcm))).is_err()
    {
        pcm.fill(0.0);
        let ended = callbacks.take();
        drop(callbacks);
        if let Some((_, end)) = ended {
            signal_end(end, AudioError::NoDevice);
        }
    }
    0
}

pub fn output(source: OutputSource, on_end: OnEnd) -> Result<Box<dyn Output>, AudioError> {
    // DefaultOutput tracks the user's selected output. Core Audio converts
    // our fixed PCM format to each device's hardware format and sample rate.
    let description = ComponentDescription {
        kind: u32::from_be_bytes(*b"auou"),
        subtype: u32::from_be_bytes(*b"def "),
        manufacturer: u32::from_be_bytes(*b"appl"),
        flags: 0,
        mask: 0,
    };
    let format = AudioStreamBasicDescription {
        mSampleRate: f64::from(SAMPLE_RATE),
        mFormatID: kAudioFormatLinearPCM,
        mFormatFlags: kAudioFormatFlagsNativeFloatPacked,
        mBytesPerPacket: 8,
        mFramesPerPacket: 1,
        mBytesPerFrame: 8,
        mChannelsPerFrame: 2,
        mBitsPerChannel: 32,
        mReserved: 0,
    };
    let mut unit = null_mut();
    // SAFETY: all inputs have the AudioToolbox ABI and live through each call.
    unsafe {
        let component = AudioComponentFindNext(null_mut(), &description);
        if component.is_null() || AudioComponentInstanceNew(component, &mut unit) != 0 {
            return Err(AudioError::NoDevice);
        }
        let mut handle = RunningOutput {
            unit,
            state: Box::new(OutputState {
                callbacks: Mutex::new(Some((source, on_end))),
            }),
        };
        let callback = RenderCallback {
            render,
            context: (&mut *handle.state as *mut OutputState).cast(),
        };
        const STREAM_FORMAT: u32 = 8;
        const RENDER_CALLBACK: u32 = 23;
        const INPUT_SCOPE: u32 = 1;
        let set = |property, value, size| {
            AudioUnitSetProperty(unit, property, INPUT_SCOPE, 0, value, size)
        };
        if set(
            STREAM_FORMAT,
            (&format as *const AudioStreamBasicDescription).cast(),
            size_of_val(&format) as u32,
        ) != 0
            || set(
                RENDER_CALLBACK,
                (&callback as *const RenderCallback).cast(),
                size_of_val(&callback) as u32,
            ) != 0
            || AudioUnitInitialize(unit) != 0
            || AudioOutputUnitStart(unit) != 0
        {
            return Err(AudioError::NoDevice);
        }
        Ok(Box::new(handle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_denial_survives_after_the_end_callback_is_taken() {
        let mut callbacks = CaptureCallbacks {
            sink: Some(Box::new(|_| {})),
            end: Some(Box::new(|_| {})),
            ..Default::default()
        };
        assert!(callbacks.fail(AudioError::NoDevice).is_some());
        assert!(callbacks.fail(AudioError::Denied).is_none());
        assert!(callbacks.fail(AudioError::NoDevice).is_none());
        assert!(callbacks.denied);
    }

    #[test]
    fn late_start_denial_returns_with_a_failed_stop_and_silent_delegate() {
        let (start, started) = mpsc::channel();
        let (stop, stopped) = mpsc::channel();
        let (_delegate, native_stop) = mpsc::channel();
        let (requested, request) = mpsc::channel();
        let (done, result) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let callbacks = Mutex::new(CaptureCallbacks::default());
            let mut stopped = Some(stopped);
            done.send(finish_stop(&callbacks, Some(started), &native_stop, || {
                requested.send(()).unwrap();
                stopped.take().unwrap()
            }))
            .unwrap();
        });
        request.recv_timeout(Duration::from_secs(1)).unwrap();
        stop.send(Err(AudioError::NoDevice)).unwrap();
        start.send(Err(AudioError::Denied)).unwrap();
        assert_eq!(
            result.recv_timeout(Duration::from_secs(1)),
            Ok(Err(AudioError::Denied))
        );
        worker.join().unwrap();
    }

    #[test]
    fn late_success_retries_every_unconfirmed_early_stop_reply() {
        for early_reply in [
            Some(Ok(StopState::Stopped)),
            Some(Ok(StopState::AlreadyStopped)),
            Some(Err(AudioError::NoDevice)),
            None,
        ] {
            for start_first in [false, true] {
                let (start, started) = mpsc::channel();
                let (_delegate, native_stop) = mpsc::channel();
                let (requested, request) = mpsc::channel();
                let (done, result) = mpsc::channel();
                let worker = std::thread::spawn(move || {
                    done.send(finish_stop(
                        &Mutex::default(),
                        Some(started),
                        &native_stop,
                        || {
                            let (reply, stopped) = mpsc::channel();
                            requested.send(reply).unwrap();
                            stopped
                        },
                    ))
                    .unwrap();
                });
                let stop = request.recv_timeout(Duration::from_secs(1)).unwrap();
                if start_first {
                    start.send(Ok(())).unwrap();
                }
                if let Some(reply) = early_reply {
                    stop.send(reply).unwrap();
                }
                drop(stop);
                if !start_first {
                    assert_eq!(
                        result.recv_timeout(Duration::from_millis(10)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    );
                    assert!(matches!(request.try_recv(), Err(mpsc::TryRecvError::Empty)));
                    start.send(Ok(())).unwrap();
                }
                if early_reply != Some(Ok(StopState::Stopped)) {
                    request
                        .recv_timeout(Duration::from_secs(1))
                        .unwrap()
                        .send(Ok(StopState::Stopped))
                        .unwrap();
                }
                assert_eq!(result.recv_timeout(Duration::from_secs(1)), Ok(Ok(())));
                worker.join().unwrap();
                assert!(matches!(
                    request.try_recv(),
                    Err(mpsc::TryRecvError::Disconnected)
                ));
            }
        }
    }

    #[test]
    fn discarded_stop_retries_even_if_the_start_handler_was_discarded() {
        for discard_stop in [false, true] {
            let callbacks = Mutex::new(CaptureCallbacks::default());
            let (start, started) = mpsc::channel();
            let (stop, stopped) = mpsc::channel();
            drop(start);
            if !discard_stop {
                stop.send(Ok(StopState::Stopped)).unwrap();
            }
            drop(stop);
            let mut stopped = Some(stopped);
            assert_eq!(
                finish_stop(&callbacks, Some(started), &mpsc::channel().1, || {
                    stopped.take().unwrap_or_else(|| mpsc::channel().1)
                }),
                if discard_stop {
                    Err(AudioError::NoDevice)
                } else {
                    Ok(())
                }
            );
            assert!(stopped.is_none());
        }
    }

    #[test]
    fn delegate_confirms_with_a_retained_or_discarded_stop_reply() {
        for delegate_first in [true, false] {
            let (delegate, native_stop) = mpsc::channel();
            let (stop, stopped) = mpsc::channel();
            let (requested, request) = mpsc::channel();
            let (done, result) = mpsc::channel();
            if delegate_first {
                delegate.send(true).unwrap();
                drop(stop);
            }
            let worker = std::thread::spawn(move || {
                let mut stopped = Some(stopped);
                done.send(finish_stop(&Mutex::default(), None, &native_stop, || {
                    requested.send(()).unwrap();
                    stopped.take().unwrap()
                }))
                .unwrap();
            });
            request.recv_timeout(Duration::from_secs(1)).unwrap();
            if !delegate_first {
                delegate.send(true).unwrap();
            }
            assert_eq!(result.recv_timeout(Duration::from_secs(1)), Ok(Ok(())));
            worker.join().unwrap();
        }
    }

    #[test]
    fn discarded_stop_retries_once_and_times_out_if_the_retry_is_silent() {
        let (_delegate, native_stop) = mpsc::channel();
        let (_silent, silent) = mpsc::channel();
        let mut replies = [mpsc::channel().1, silent].into_iter();
        let start = Instant::now();
        assert_eq!(
            finish_stop(&Mutex::default(), None, &native_stop, || {
                replies.next().unwrap()
            }),
            Err(AudioError::NoDevice)
        );
        assert!(replies.next().is_none());
        assert!(start.elapsed() >= REPLY_WAIT);
    }

    fn assert_bounded_retry_after_early_signal(early_reply: Option<Result<StopState, AudioError>>) {
        let (start, started) = mpsc::channel();
        let (delegate, native_stop) = mpsc::channel();
        let (requested, request) = mpsc::channel();
        let (done, result) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            done.send(finish_stop(
                &Mutex::default(),
                Some(started),
                &native_stop,
                || {
                    let (reply, stopped) = mpsc::channel();
                    requested.send(reply).unwrap();
                    stopped
                },
            ))
            .unwrap();
        });
        let stop = request.recv_timeout(Duration::from_secs(1)).unwrap();
        if let Some(reply) = early_reply {
            stop.send(reply).unwrap();
        } else {
            delegate.send(false).unwrap();
        }
        drop(stop);
        let start_sent = Instant::now();
        start.send(Ok(())).unwrap();

        let mut retry = Some(request.recv_timeout(Duration::from_secs(1)).unwrap());
        if early_reply.is_some() {
            drop(retry.take());
        }
        assert_eq!(
            result.recv_timeout(REPLY_WAIT + Duration::from_secs(1)),
            Ok(Err(AudioError::NoDevice))
        );
        assert!(start_sent.elapsed() >= REPLY_WAIT);
        worker.join().unwrap();
        assert!(matches!(
            request.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
    }

    #[test]
    fn early_delegate_then_late_start_times_out_with_a_silent_retry() {
        assert_bounded_retry_after_early_signal(None);
    }

    #[test]
    fn early_error_or_already_stopped_then_late_start_allows_only_one_retry() {
        for early_reply in [Err(AudioError::NoDevice), Ok(StopState::AlreadyStopped)] {
            assert_bounded_retry_after_early_signal(Some(early_reply));
        }
    }

    #[test]
    fn delegate_after_late_start_confirms_shutdown() {
        let (start, started) = mpsc::channel();
        let (delegate, native_stop) = mpsc::channel();
        let (stop, stopped) = mpsc::channel();
        let (done, result) = mpsc::channel();
        start.send(Ok(())).unwrap();
        delegate.send(true).unwrap();
        let worker = std::thread::spawn(move || {
            let mut stopped = Some(stopped);
            done.send(finish_stop(
                &Mutex::default(),
                Some(started),
                &native_stop,
                || stopped.take().unwrap(),
            ))
            .unwrap();
        });
        assert_eq!(result.recv_timeout(Duration::from_secs(1)), Ok(Ok(())));
        drop(stop);
        worker.join().unwrap();
    }

    #[test]
    fn failed_stop_times_out_with_a_silent_delegate() {
        let (stop, stopped) = mpsc::channel();
        let (_delegate, native_stop) = mpsc::channel();
        let (done, result) = mpsc::channel();
        stop.send(Err(AudioError::NoDevice)).unwrap();
        let start = Instant::now();
        let worker = std::thread::spawn(move || {
            let mut stopped = Some(stopped);
            done.send(finish_stop(&Mutex::default(), None, &native_stop, || {
                stopped.take().unwrap()
            }))
            .unwrap();
        });
        assert_eq!(
            result.recv_timeout(REPLY_WAIT + Duration::from_secs(1)),
            Ok(Err(AudioError::NoDevice))
        );
        assert!(start.elapsed() >= REPLY_WAIT);
        worker.join().unwrap();
    }

    #[test]
    fn denied_start_returns_the_original_error_without_cleanup() {
        let (start, started) = mpsc::channel();
        start.send(Err(AudioError::Denied)).unwrap();
        assert_eq!(
            finish_start(started, Duration::ZERO, |_| panic!("start was denied")),
            Err(AudioError::Denied)
        );
    }

    #[test]
    fn already_stopped_finishes_when_the_delegate_stays_silent() {
        // SAFETY: The framework owns this domain constant. No device is opened.
        let error = unsafe {
            NSError::errorWithDomain_code_userInfo(
                SCStreamErrorDomain,
                SCStreamErrorCode::AttemptToStopStreamState.0,
                None,
            )
        };
        let (stop, stopped) = mpsc::channel();
        let (_delegate, native_stop) = mpsc::channel();
        let (done, result) = mpsc::channel();
        stop.send(stop_result(Some(&error))).unwrap();
        let worker = std::thread::spawn(move || {
            let callbacks = Mutex::new(CaptureCallbacks::default());
            let mut stopped = Some(stopped);
            done.send(finish_stop(&callbacks, None, &native_stop, || {
                stopped.take().unwrap()
            }))
            .unwrap();
        });
        assert_eq!(result.recv_timeout(Duration::from_secs(1)), Ok(Ok(())));
        worker.join().unwrap();
    }

    #[test]
    fn user_stop_wins_in_both_already_stopped_callback_orders() {
        for delegate_first in [true, false] {
            let callbacks = Arc::new(Mutex::new(CaptureCallbacks::default()));
            let (delegate, native_stop) = mpsc::channel();
            let (stop, stopped) = mpsc::channel();
            let (done, result) = mpsc::channel();
            let user_stop = || {
                lock(&callbacks).fail(AudioError::Denied);
                delegate.send(true).unwrap();
            };
            let worker_callbacks = callbacks.clone();
            let worker = std::thread::spawn(move || {
                let mut stopped = Some(stopped);
                done.send(finish_stop(&worker_callbacks, None, &native_stop, || {
                    stopped.take().unwrap()
                }))
                .unwrap();
            });
            if delegate_first {
                user_stop();
            }
            let _ = stop.send(Ok(StopState::AlreadyStopped));
            if !delegate_first {
                assert_eq!(
                    result.recv_timeout(Duration::from_millis(10)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                );
                user_stop();
            }
            assert_eq!(
                result.recv_timeout(Duration::from_secs(1)),
                Ok(Err(AudioError::Denied))
            );
            worker.join().unwrap();
        }
    }

    #[test]
    fn confirmed_stop_finishes_without_waiting_for_the_delegate() {
        let (_delegate, native_stop) = mpsc::channel();
        let (stop, stopped) = mpsc::channel();
        let (done, result) = mpsc::channel();
        stop.send(Ok(StopState::Stopped)).unwrap();
        let worker = std::thread::spawn(move || {
            let mut stopped = Some(stopped);
            done.send(finish_stop(&Mutex::default(), None, &native_stop, || {
                stopped.take().unwrap()
            }))
            .unwrap();
        });
        assert_eq!(result.recv_timeout(Duration::from_millis(250)), Ok(Ok(())));
        worker.join().unwrap();
    }

    #[test]
    fn failed_stop_keeps_cleanup_pending_until_the_delegate_confirms() {
        let (stop, stopped) = mpsc::channel();
        let (delegate, native_stop) = mpsc::channel();
        let (done, result) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let callbacks = Mutex::new(CaptureCallbacks::default());
            let mut stopped = Some(stopped);
            done.send(finish_stop(&callbacks, None, &native_stop, || {
                stopped.take().unwrap()
            }))
            .unwrap();
        });
        stop.send(Err(AudioError::NoDevice)).unwrap();
        assert_eq!(
            result.recv_timeout(Duration::from_millis(10)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        delegate.send(true).unwrap();
        assert_eq!(result.recv().unwrap(), Ok(()));
        worker.join().unwrap();
    }

    #[test]
    fn screen_capture_kit_user_errors_are_denials() {
        for (code, expected) in [
            (SCStreamErrorCode::UserDeclined, AudioError::Denied),
            (SCStreamErrorCode::UserStopped, AudioError::Denied),
            (SCStreamErrorCode::SystemStoppedStream, AudioError::NoDevice),
        ] {
            // SAFETY: The framework owns this domain constant. No device is opened.
            let error = unsafe {
                NSError::errorWithDomain_code_userInfo(SCStreamErrorDomain, code.0, None)
            };
            assert_eq!(capture_error(&error), expected);
        }
    }

    #[test]
    fn audio_stream_has_minimal_video_configuration() {
        autoreleasepool(|_| {
            let cfg = capture_configuration();
            // SAFETY: The configuration is live and these getters have the same availability.
            unsafe {
                assert_eq!(cfg.width(), 2);
                assert_eq!(cfg.height(), 2);
                let interval = cfg.minimumFrameInterval();
                assert_eq!((interval.value, interval.timescale), (1, 1));
            }
        });
    }
}
