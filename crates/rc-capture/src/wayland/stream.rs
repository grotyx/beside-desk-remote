//! One PipeWire stream consumer on its own thread: BGRx/BGRA in shared memory (no DMA-BUF), the
//! latest frame kept for `next()`, and the cursor metadata (portal cursor mode Metadata).
#![allow(unsafe_code)] // raw buffer and meta access: the cursor meta is read within its size
use super::{cursor_state, pack, parse_cursor_meta};
use pipewire as pw;
use pw::spa::param::ParamType;
use pw::spa::param::format::{FormatProperties, MediaSubtype, MediaType};
use pw::spa::param::video::{VideoFormat, VideoInfoRaw};
use pw::spa::pod::{
    ChoiceValue, Object, Pod, Property, PropertyFlags, Value, object, property,
    serialize::PodSerializer,
};
use pw::spa::sys;
use pw::spa::utils::{
    Choice, ChoiceEnum, ChoiceFlags, Direction, Fraction, Id, Rectangle, SpaTypes,
};
use pw::stream::{StreamBox, StreamFlags, StreamState};
use pw::types::ObjectType;
use rc_core::{CursorState, MediaError};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Default)]
pub(crate) struct Latest {
    /// newest frame not yet taken: (width, height, tight BGRA rows)
    pub(crate) frame: Option<(u32, u32, bytes::Bytes)>,
    pub(crate) frame_serial: u64,
    /// newest pointer state not yet taken (display filled in by the capturer)
    pub(crate) cursor: Option<CursorState>,
    pub(crate) lost: Option<String>,
}

impl Latest {
    /// Each new capture run sees the cached frame once, including a static desktop.
    pub(super) fn frame_since(&self, seen: &mut Option<u64>) -> Option<(u32, u32, bytes::Bytes)> {
        if *seen == Some(self.frame_serial) {
            return None;
        }
        let frame = self.frame.clone()?;
        *seen = Some(self.frame_serial);
        Some(frame)
    }
}

#[derive(Default)]
pub(crate) struct Shared {
    m: Mutex<Latest>,
    cv: Condvar,
}

impl Shared {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Latest> {
        self.m.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn wait<'a>(
        &self,
        g: MutexGuard<'a, Latest>,
        t: Duration,
    ) -> MutexGuard<'a, Latest> {
        self.cv
            .wait_timeout(g, t)
            .unwrap_or_else(|e| e.into_inner())
            .0
    }

    pub(super) fn set(&self, f: impl FnOnce(&mut Latest)) {
        f(&mut self.lock());
        self.cv.notify_all();
    }
}

pub(crate) struct Stream {
    pub(crate) shared: Arc<Shared>,
    quit: pw::channel::Sender<()>,
    thread: Option<JoinHandle<()>>,
}

enum Remote {
    Portal(OwnedFd),
    Mutter {
        pid: u32,
        input_gate: Arc<AtomicBool>,
    },
}

impl Stream {
    pub(crate) fn start(fd: OwnedFd, node: u32, max_fps: u32) -> Result<Self, MediaError> {
        Self::spawn(Remote::Portal(fd), node, max_fps)
    }

    pub(super) fn start_virtual(
        node: u32,
        mutter_pid: u32,
        max_fps: u32,
        input_gate: Arc<AtomicBool>,
    ) -> Result<Self, MediaError> {
        Self::spawn(
            Remote::Mutter {
                pid: mutter_pid,
                input_gate,
            },
            node,
            max_fps,
        )
    }

    fn spawn(remote: Remote, node: u32, max_fps: u32) -> Result<Self, MediaError> {
        let shared = Arc::<Shared>::default();
        let (quit, quit_rx) = pw::channel::channel();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let s = shared.clone();
        let thread = std::thread::Builder::new()
            .name("rc-pipewire".into())
            .spawn(move || {
                let r = run(remote, node, max_fps, quit_rx, &s, &ready_tx);
                if let Err(e) = r {
                    let _ = ready_tx.send(Err(e.clone()));
                    s.set(|l| l.lost = Some(e));
                }
            })
            .map_err(|e| MediaError::Os(e.to_string()))?;
        let me = Self {
            shared,
            quit,
            thread: Some(thread),
        };
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(me),
            Ok(Err(e)) => Err(MediaError::Unavailable(format!("PipeWire: {e}"))),
            Err(_) => Err(MediaError::Os("PipeWire thread exited".into())),
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.quit.send(());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn format_param(max_fps: u32, exact: bool) -> Result<Vec<u8>, String> {
    let size = if exact {
        property!(FormatProperties::VideoSize, Rectangle, super::mutter::SIZE)
    } else {
        property!(
            FormatProperties::VideoSize,
            Choice,
            Range,
            Rectangle,
            Rectangle {
                width: 1920,
                height: 1080
            },
            Rectangle {
                width: 1,
                height: 1
            },
            Rectangle {
                width: 7680,
                height: 4320
            }
        )
    };
    let obj = object!(
        SpaTypes::ObjectParamFormat,
        ParamType::EnumFormat,
        property!(FormatProperties::MediaType, Id, MediaType::Video),
        property!(FormatProperties::MediaSubtype, Id, MediaSubtype::Raw),
        // no modifier property: compositors then send shared memory, never DMA-BUF
        property!(
            FormatProperties::VideoFormat,
            Choice,
            Enum,
            Id,
            VideoFormat::BGRx,
            VideoFormat::BGRx,
            VideoFormat::BGRA
        ),
        size,
        property!(
            FormatProperties::VideoFramerate,
            Choice,
            Range,
            Fraction,
            Fraction {
                num: max_fps.max(1),
                denom: 1
            },
            Fraction { num: 0, denom: 1 },
            Fraction {
                num: max_fps.max(1),
                denom: 1
            }
        ),
    );
    serialize(obj)
}

fn serialize(obj: Object) -> Result<Vec<u8>, String> {
    PodSerializer::serialize(std::io::Cursor::new(Vec::new()), &Value::Object(obj))
        .map(|(c, _)| c.into_inner())
        .map_err(|e| format!("pod: {e:?}"))
}

/// Asks for `SPA_META_Cursor` with room for a bitmap; compositors without it simply send none.
fn cursor_meta_param() -> Result<Vec<u8>, String> {
    // CURSOR_META_SIZE(w, h) from the SPA headers
    let size = |w: usize, h: usize| {
        (size_of::<sys::spa_meta_cursor>() + size_of::<sys::spa_meta_bitmap>() + w * h * 4) as i32
    };
    let prop = |key, value| Property {
        key,
        flags: PropertyFlags::empty(),
        value,
    };
    serialize(Object {
        type_: SpaTypes::ObjectParamMeta.as_raw(),
        id: ParamType::Meta.as_raw(),
        properties: vec![
            prop(
                sys::SPA_PARAM_META_type,
                Value::Id(Id(sys::SPA_META_Cursor)),
            ),
            // max above CURSOR_MAX: some compositors fix the size (e.g. 384x384); bigger shapes are dropped
            prop(
                sys::SPA_PARAM_META_size,
                Value::Choice(ChoiceValue::Int(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Range {
                        default: size(64, 64),
                        min: size(1, 1),
                        max: size(1024, 1024),
                    },
                ))),
            ),
        ],
    })
}

/// The `SPA_META_Cursor` region of `b`, `size` bytes as the buffer says. (`find_meta` hands out
/// the struct alone; libspa's `bitmap()` / `bitmap_data()` then follow its offsets unchecked.)
///
/// # Safety
/// `b` is a buffer dequeued from a live stream and not yet queued back.
unsafe fn cursor_meta(b: &sys::spa_buffer) -> Option<&[u8]> {
    if b.metas.is_null() {
        return None;
    }
    // SAFETY: n_metas entries at `metas`, each `size` bytes at `data` (spa/buffer/buffer.h)
    let metas = unsafe { std::slice::from_raw_parts(b.metas, b.n_metas as usize) };
    let m = metas
        .iter()
        .find(|m| m.type_ == sys::SPA_META_Cursor && !m.data.is_null())?;
    // SAFETY: the meta region is `size` bytes at `data` while the buffer is dequeued
    Some(unsafe { std::slice::from_raw_parts(m.data as *const u8, m.size as usize) })
}

/// Gives a raw dequeued buffer back to the stream when the `process` callback ends.
struct Requeue<'a>(&'a pw::stream::Stream, *mut pw::sys::pw_buffer);

impl Drop for Requeue<'_> {
    fn drop(&mut self) {
        // SAFETY: dequeued from this stream in this callback, queued back once
        unsafe { self.0.queue_raw_buffer(self.1) }
    }
}

/// Registry state from the same core that receives the pixels. Global IDs may
/// be recycled. Resolve the announced ID once, under its compositor's client
/// credentials, and address it by object.serial for the lifetime of the link.
#[derive(Default)]
struct Graph {
    compositor_clients: HashSet<u32>,
    source: Option<(u32, u64)>,      // client.id, object.serial
    links: HashMap<u32, (u32, u32)>, // link ID -> (input node, output node)
    unidentified_links: HashSet<u32>,
    sink: Option<u32>,
    invalid: bool,
}

impl Graph {
    fn source_serial(&self) -> Option<u64> {
        let (client, serial) = self.source?;
        (!self.invalid && self.compositor_clients.contains(&client)).then_some(serial)
    }

    fn linked(&self, target: u32) -> bool {
        let Some(sink) = self.sink else { return false };
        self.source_serial().is_some()
            && self.unidentified_links.is_empty()
            && self
                .links
                .values()
                .any(|&(input, output)| input == sink && output == target)
            && !self
                .links
                .values()
                .any(|&(input, output)| input == sink && output != target)
    }

    fn observe(
        &mut self,
        global: &pw::registry::GlobalObject<&pw::spa::utils::dict::DictRef>,
        node: u32,
        pid: u32,
    ) {
        let Some(props) = global.props else {
            if global.type_ == ObjectType::Link {
                self.unidentified_links.insert(global.id);
            }
            return;
        };
        let number = |key| props.get(key).and_then(|s| s.parse::<u32>().ok());
        match global.type_ {
            ObjectType::Client if number("pipewire.sec.pid") == Some(pid) => {
                self.compositor_clients.insert(global.id);
            }
            ObjectType::Node if global.id == node => {
                self.source = number("client.id")
                    .zip(props.get("object.serial").and_then(|s| s.parse().ok()));
            }
            ObjectType::Link => {
                if let Some(input) = number("link.input.node") {
                    // An unidentifiable peer cannot be authorized.
                    let output = number("link.output.node").unwrap_or(u32::MAX);
                    self.links.insert(global.id, (input, output));
                    if self.sink == Some(input) && output != node {
                        self.invalid = true;
                    }
                } else {
                    self.unidentified_links.insert(global.id);
                }
            }
            _ => {}
        }
    }

    fn removed(&mut self, id: u32, node: u32) {
        if id == node || self.source.is_some_and(|(client, _)| id == client) {
            self.invalid = true;
        }
        self.compositor_clients.remove(&id);
        self.links.remove(&id);
        self.unidentified_links.remove(&id);
    }
}

#[derive(Default)]
struct Update {
    frame: Option<(u32, u32, bytes::Bytes)>,
    cursor: Option<CursorState>,
}

impl Update {
    fn publish(self, shared: &Shared) {
        shared.set(|latest| {
            if let Some(frame) = self.frame {
                latest.frame = Some(frame);
                latest.frame_serial = latest.frame_serial.wrapping_add(1);
            }
            if let Some(cursor) = self.cursor {
                latest.cursor = Some(cursor);
            }
        });
    }
}

#[derive(Default)]
struct VerifiedFrames {
    checking: Option<(pw::spa::utils::result::AsyncSeq, Update)>,
    queued: Update,
}

impl VerifiedFrames {
    fn discard_if_unlinked(&mut self, graph: &Graph, node: u32) {
        if !graph.linked(node) {
            *self = Self::default();
        }
    }

    /// One round trip in flight. Replace queued pixels/cursor independently
    /// while a check is pending, including the last update of a static screen.
    fn start_check(&mut self, core: &pw::core::Core) -> Result<(), pw::Error> {
        if self.checking.is_none() && (self.queued.frame.is_some() || self.queued.cursor.is_some())
        {
            self.checking = Some((core.sync(0)?, std::mem::take(&mut self.queued)));
        }
        Ok(())
    }
}

/// # Safety
/// The buffer is dequeued and remains owned by the caller until this returns.
unsafe fn copy_pixels(
    buf: &sys::spa_buffer,
    info: &VideoInfoRaw,
) -> Option<(u32, u32, bytes::Bytes)> {
    if !matches!(info.format(), VideoFormat::BGRx | VideoFormat::BGRA)
        || buf.n_datas == 0
        || buf.datas.is_null()
    {
        return None;
    }
    // SAFETY: datas[0] exists; pw's `Data` is a transparent spa_data (as `datas_mut` casts it)
    let d = unsafe { &mut *(buf.datas as *mut pw::spa::buffer::Data) };
    let (offset, stride, len) = (d.chunk().offset(), d.chunk().stride(), d.chunk().size());
    if len == 0 {
        return None;
    } // cursor-only or empty update
    let bytes = d.data()?; // not mappable (DMA-BUF): never offered, so never expected
    let end = (offset as usize)
        .saturating_add(len as usize)
        .min(bytes.len());
    let size = info.size();
    let pixels = pack(
        &bytes[..end],
        offset as usize,
        stride,
        size.width,
        size.height,
    )
    .ok()?;
    Some((size.width, size.height, pixels.into()))
}
fn run(
    remote: Remote,
    node: u32,
    max_fps: u32,
    quit: pw::channel::Receiver<()>,
    shared: &Arc<Shared>,
    ready: &std::sync::mpsc::Sender<Result<(), String>>,
) -> Result<(), String> {
    let e = |e: pw::Error| e.to_string();
    pw::init();
    let main = pw::main_loop::MainLoopRc::new(None).map_err(e)?;
    let ctx = pw::context::ContextRc::new(&main, None).map_err(e)?;
    let (core, mutter_pid, input_gate) = match remote {
        Remote::Portal(fd) => (ctx.connect_fd_rc(fd, None), None, None),
        Remote::Mutter { pid, input_gate } => (ctx.connect_rc(None), Some(pid), Some(input_gate)),
    };
    let core = core.map_err(e)?;
    let mut props = pw::properties::properties! {
        *pw::keys::MEDIA_TYPE => "Video",
        *pw::keys::MEDIA_CATEGORY => "Capture",
        *pw::keys::MEDIA_ROLE => "Screen",
        *pw::keys::NODE_DONT_RECONNECT => "true",
    };
    let stopped = Rc::new(Cell::new(false));
    let stopping = stopped.clone();
    let weak = main.downgrade();
    let _quit = quit.attach(main.loop_(), move |()| {
        stopping.set(true);
        if let Some(m) = weak.upgrade() {
            m.quit();
        }
    });
    let graph = Rc::new(RefCell::new(Graph::default()));
    let frames = Rc::new(RefCell::new(VerifiedFrames::default()));
    let (on_add, on_remove) = (frames.clone(), frames.clone());
    let (add, remove) = (graph.clone(), graph.clone());
    let lost = {
        let shared = shared.clone();
        let gate = input_gate.clone();
        Rc::new(move |reason: String| {
            if let Some(gate) = &gate {
                gate.store(false, Ordering::Release);
            }
            shared.set(|l| l.lost = Some(reason));
        })
    };
    let graph_lost = lost.clone();
    let registry = core.get_registry_rc().map_err(e)?;
    let _registry_events = registry
        .add_listener_local()
        .global(move |global| {
            if let Some(pid) = mutter_pid {
                let mut graph = add.borrow_mut();
                graph.observe(global, node, pid);
                on_add.borrow_mut().discard_if_unlinked(&graph, node);
                if graph.invalid {
                    graph_lost("unexpected PipeWire source".into());
                }
            }
        })
        .global_remove({
            let lost = lost.clone();
            move |id| {
                let mut graph = remove.borrow_mut();
                graph.removed(id, node);
                on_remove.borrow_mut().discard_if_unlinked(&graph, node);
                if graph.invalid {
                    lost("screen sharing stopped".into());
                }
            }
        })
        .register();

    // Start watching cancellation before waiting for the server. The caller
    // waits for a first frame independently and can quit the worker immediately.
    if mutter_pid.is_some() {
        let _ = ready.send(Ok(()));
        let initial = core.sync(0).map_err(e)?;
        let done = Rc::new(Cell::new(false));
        let received = done.clone();
        let _roundtrip = core
            .add_listener_local()
            .done(move |id, seq| {
                if id == pw::core::PW_ID_CORE && seq == initial {
                    received.set(true);
                }
            })
            .register();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done.get() && !stopped.get() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("PipeWire registry timed out".into());
            }
            main.loop_().iterate(pw::loop_::Timeout::Finite(left));
        }
        if stopped.get() {
            return Ok(());
        }
        let serial = graph
            .borrow()
            .source_serial()
            .ok_or("Mutter PipeWire node missing or owner mismatch")?;
        props.insert("target.object", serial.to_string());
        props.insert("node.dont-fallback", "true");
        props.insert("node.dont-move", "true");
    }
    let stream = StreamBox::new(&core, "rc-capture", props).map_err(e)?;
    // Data and registry events arrive on different channels. Wait for a core
    // round trip after dequeue before publishing pixels or cursor metadata.
    let verify = graph.clone();
    let verify_frames = frames.clone();
    let verify_core = core.clone();
    let publish = shared.clone();
    let verify_error = lost.clone();
    let core_error = lost.clone();
    let _verified = core
        .add_listener_local()
        .error(move |id, _, _, reason| {
            if mutter_pid.is_some() && id == pw::core::PW_ID_CORE {
                core_error(format!("PipeWire core: {reason}"));
            }
        })
        .done(move |id, seq| {
            let mut frames = verify_frames.borrow_mut();
            if id == pw::core::PW_ID_CORE
                && frames
                    .checking
                    .as_ref()
                    .is_some_and(|(check, _)| *check == seq)
            {
                let (_, update) = frames.checking.take().expect("sequence matched");
                if verify.borrow().linked(node) {
                    update.publish(&publish);
                    if let Err(e) = frames.start_check(&verify_core) {
                        verify_error(e.to_string());
                    }
                } else {
                    frames.queued = Update::default();
                }
            }
        })
        .register();
    let meta = cursor_meta_param()?;
    let mut cursor = CursorState {
        display: 0,
        pos: None,
        shape: None,
    };
    let consumer = graph.clone();
    let sync_core = core.clone();
    let link_error = lost.clone();
    let publish = shared.clone();
    let _listener = stream
        .add_local_listener_with_user_data(VideoInfoRaw::default())
        .state_changed(move |stream, _, _, new| match new {
            StreamState::Paused | StreamState::Streaming if mutter_pid.is_some() => {
                consumer.borrow_mut().sink = Some(stream.node_id());
            }
            StreamState::Error(why) => link_error(why),
            StreamState::Unconnected => link_error("stream ended".into()),
            _ => {} // Paused (screen locked, monitor off) just sends no frames: Idle
        })
        .param_changed(move |stream, info, id, param| {
            if let Some(p) = param
                && id == ParamType::Format.as_raw()
            {
                if info.parse(p).is_err() {
                    *info = VideoInfoRaw::default();
                }
                // a failed meta request only means no cursor metadata
                if let Some(m) = Pod::from_bytes(&meta) {
                    let _ = stream.update_params(&mut [m]);
                }
            }
        })
        .process(move |stream, info| {
            // raw: the cursor meta must be read within its size (see `cursor_meta`)
            // SAFETY: queued back by `_back` before the callback returns
            let raw = unsafe { stream.dequeue_raw_buffer() };
            if raw.is_null() {
                return;
            }
            let _back = Requeue(stream, raw);
            if mutter_pid.is_some() && !graph.borrow().linked(node) {
                return;
            }
            let mut update = Update::default();
            // SAFETY: a dequeued pw_buffer points at its spa_buffer while we hold it
            let Some(buf) = (unsafe { (*raw).buffer.as_ref() }) else {
                return;
            };
            let size = info.size();
            // before the frame checks: cursor-only buffers carry no picture
            // SAFETY: `buf` is dequeued and not yet queued back
            if let Some(m) = unsafe { cursor_meta(buf) }.and_then(parse_cursor_meta) {
                if let Some(gate) = &input_gate
                    && m.id != 0
                    && size.width != 0
                    && size.height != 0
                    && (m.position.0 < 0
                        || m.position.1 < 0
                        || m.position.0 as u32 >= size.width
                        || m.position.1 as u32 >= size.height)
                {
                    gate.store(false, Ordering::Release);
                }
                let next = cursor_state(&cursor, &m, (size.width, size.height));
                if next != cursor {
                    cursor = next.clone();
                    update.cursor = Some(next);
                }
            }
            // SAFETY: Requeue returns the dequeued buffer only when this callback exits.
            update.frame = unsafe { copy_pixels(buf, info) };
            if update.frame.is_none() && update.cursor.is_none() {
                return;
            }
            if mutter_pid.is_some() {
                let mut frames = frames.borrow_mut();
                if update.frame.is_some() {
                    frames.queued.frame = update.frame;
                }
                if update.cursor.is_some() {
                    frames.queued.cursor = update.cursor;
                }
                if let Err(e) = frames.start_check(&sync_core) {
                    lost(e.to_string());
                }
            } else {
                update.publish(&publish);
            }
        })
        .register()
        .map_err(e)?;
    let param = format_param(max_fps, mutter_pid.is_some())?;
    let pod = Pod::from_bytes(&param).ok_or("format pod")?;
    stream
        .connect(
            Direction::Input,
            mutter_pid.is_none().then_some(node),
            StreamFlags::AUTOCONNECT | StreamFlags::MAP_BUFFERS,
            &mut [pod],
        )
        .map_err(e)?;
    if mutter_pid.is_none() {
        let _ = ready.send(Ok(()));
    }
    main.run();
    Ok(())
}

#[test]
fn spa_meta_struct_sizes() {
    assert_eq!(
        size_of::<sys::spa_meta_cursor>(),
        super::SPA_META_CURSOR_LEN
    );
    assert_eq!(
        size_of::<sys::spa_meta_bitmap>(),
        super::SPA_META_BITMAP_LEN
    );
}

#[test]
fn cursor_meta_param_is_a_pod() {
    let p = cursor_meta_param().unwrap();
    assert!(Pod::from_bytes(&p).is_some_and(|p| p.is_object()));
}

/// Manual: a private PipeWire daemon (no ALSA, no session manager) and a red BGRx source, no portal.
/// `RC_PW_SOCK=<runtime dir>/pipewire-0 RC_PW_NODE=<source node id> cargo test -p rc-capture
/// --features wayland -- --ignored --nocapture solid_red_frames`, then `pw-link` the source's
/// output port to this test's input port. Killing the source must end it with "sharing stopped".
#[cfg(test)]
mod manual {
    use std::time::{Duration, Instant};

    #[test]
    #[ignore]
    fn solid_red_frames() {
        let sock = std::env::var("RC_PW_SOCK").unwrap();
        let node = std::env::var("RC_PW_NODE").unwrap().parse().unwrap();
        let fd = std::os::unix::net::UnixStream::connect(sock).unwrap();
        let s = super::Stream::start(fd.into(), node, 30).unwrap();
        let (t, mut n) = (Instant::now(), 0);
        while t.elapsed() < Duration::from_secs(60) {
            let mut g = s.shared.lock();
            if let Some((w, h, px)) = g.frame.take() {
                assert_eq!(px.len(), (w * h * 4) as usize);
                assert!(px.chunks(4).all(|p| p[..3] == [0, 0, 255]), "BGR order");
                n += 1;
            }
            if let Some(why) = &g.lost {
                eprintln!("{n} frames, then: {why}");
                break;
            }
            drop(g);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(n > 0);
    }
}

#[test]
fn virtual_format_requires_exact_size() {
    let param = format_param(60, true).unwrap();
    let size = Pod::from_bytes(&param)
        .unwrap()
        .as_object()
        .unwrap()
        .find_prop(Id(FormatProperties::VideoSize.as_raw()))
        .unwrap()
        .value()
        .get_rectangle()
        .unwrap();
    assert_eq!(size, super::mutter::SIZE);
}

#[test]
fn requires_known_owner_and_only_the_announced_link() {
    let (target, other, sink) = (14, 15, 16);
    let mut graph = Graph {
        sink: Some(sink),
        ..Default::default()
    };
    graph.compositor_clients.insert(8);
    graph.links.insert(100, (sink, other));
    assert!(
        !graph.linked(target),
        "missing target, compatible alternative"
    );
    graph.source = Some((7, 2134));
    assert!(
        graph.source_serial().is_none(),
        "ID recycled under another owner"
    );
    graph.source = Some((8, 2134));
    graph.links.insert(101, (sink, target));
    assert!(!graph.linked(target), "simultaneous foreign input");
    graph.links.remove(&100);
    assert!(graph.linked(target));
    graph.removed(101, target);
    graph.links.insert(102, (sink, target));
    assert!(graph.linked(target), "same producer can relink");
    graph.unidentified_links.insert(103);
    assert!(
        !graph.linked(target),
        "ambiguous graph suspends publication"
    );
    graph.removed(103, target);
    assert!(graph.linked(target));
    graph.removed(target, target);
    assert!(!graph.linked(target), "removed producer cannot resume");
}

/// A buffer callback can run before the registry callback that identifies a new
/// producer. The core reply follows that registry update on the control channel.
#[test]
fn redirect_between_dequeue_and_core_reply_discards_unpublished_pixels() {
    let mut graph = Graph {
        sink: Some(16),
        source: Some((8, 2134)),
        compositor_clients: HashSet::from([8]),
        links: HashMap::from([(100, (16, 14))]),
        ..Default::default()
    };
    assert!(graph.linked(14), "graph visible at dequeue");
    let pixels = || Update {
        frame: Some((1, 1, bytes::Bytes::from_static(&[0; 4]))),
        cursor: None,
    };
    let mut staged = VerifiedFrames {
        checking: Some((pw::spa::utils::result::AsyncSeq::from_seq(1), pixels())),
        queued: pixels(),
    };
    graph.links.insert(101, (16, 15));
    staged.discard_if_unlinked(&graph, 14);
    graph.removed(101, 14);
    assert!(graph.linked(14), "original link restored before core reply");
    assert!(staged.checking.is_none() && staged.queued.frame.is_none());
}

/// Use a private PipeWire daemon and a 1920x1080 BGRx source. The fixture
/// supplies its trusted producer PID and registry ID. Verify that this source
/// produces frames, then leave it available while requesting a missing target.
#[test]
#[ignore = "private PipeWire with a compatible alternate source"]
fn private_alternate_source() {
    assert_eq!(std::env::var("RC_PRIVATE_ALT_TEST").as_deref(), Ok("1"));
    let node = std::env::var("RC_PW_ALT_NODE").unwrap().parse().unwrap();
    let pid = std::env::var("RC_PW_ALT_PID").unwrap().parse().unwrap();
    for (id, owner, permitted) in [
        (node, pid, true),
        (u32::MAX - 1, pid, false),
        (node, 0, false),
    ] {
        let stream =
            Stream::start_virtual(id, owner, 60, Arc::new(AtomicBool::new(false))).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        let mut latest = stream.shared.lock();
        while latest.frame.is_none() && latest.lost.is_none() {
            let left = until.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "no result from PipeWire");
            latest = stream.shared.wait(latest, left);
        }
        assert_eq!(latest.frame.is_some(), permitted, "{:?}", latest.lost);
        if !permitted {
            assert!(
                latest
                    .lost
                    .as_deref()
                    .unwrap()
                    .contains("missing or owner mismatch")
            );
            assert!(latest.cursor.is_none());
        }
    }
}

/// An additional compatible provider is available. PIPEWIRE_NODE makes the
/// private daemon's client select that provider despite the requested target.
#[test]
#[ignore = "private PipeWire with two compatible sources and a forced redirect"]
fn private_redirected_source() {
    assert_eq!(
        std::env::var("RC_PRIVATE_REDIRECT_TEST").as_deref(),
        Ok("1")
    );
    assert!(std::env::var("PIPEWIRE_NODE").is_ok());
    let target = std::env::var("RC_PW_ALT_NODE").unwrap().parse().unwrap();
    let pid = std::env::var("RC_PW_ALT_PID").unwrap().parse().unwrap();
    let gate = Arc::new(AtomicBool::new(true));
    let stream = Stream::start_virtual(target, pid, 60, gate.clone()).unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    let mut latest = stream.shared.lock();
    while latest.lost.is_none() {
        assert!(latest.frame.is_none() && latest.cursor.is_none());
        let left = until.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "redirected link was never detected");
        latest = stream.shared.wait(latest, left);
    }
    assert!(latest.frame.is_none() && latest.cursor.is_none());
    assert!(
        latest
            .lost
            .as_ref()
            .unwrap()
            .contains("unexpected PipeWire source")
    );
    assert!(!gate.load(Ordering::Acquire));
}

#[test]
fn static_frame_replays_once_per_capture_run() {
    let shared = Shared::default();
    Update {
        frame: Some((1, 1, bytes::Bytes::from_static(&[1, 2, 3, 255]))),
        cursor: None,
    }
    .publish(&shared);
    let latest = shared.lock();
    let mut first_run = None;
    let first = latest.frame_since(&mut first_run).unwrap();
    assert!(latest.frame_since(&mut first_run).is_none());
    let mut restarted_run = None;
    assert_eq!(latest.frame_since(&mut restarted_run).unwrap(), first);
    assert!(latest.frame_since(&mut restarted_run).is_none());
}
