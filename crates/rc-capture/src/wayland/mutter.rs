//! Each provisioned view has a private D-Bus connection and a worker that owns
//! both Mutter sessions and the PipeWire stream until teardown finishes.
use super::{
    capturer,
    stream::{Shared, Stream},
};
use async_channel::{Receiver, Sender, bounded};
use futures_lite::{StreamExt, future};
use pipewire::spa::utils::Rectangle;
use rc_core::{DisplayInfo, MediaError, ScreenCapturer};
use std::collections::HashMap;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;
use zbus::{
    Connection, Proxy,
    proxy::{Builder, CacheProperties},
    zvariant::{OwnedObjectPath, OwnedValue, Value},
};

const RD: &str = "org.gnome.Mutter.RemoteDesktop";
const SC: &str = "org.gnome.Mutter.ScreenCast";
const DC: &str = "org.gnome.Mutter.DisplayConfig";
const WAIT: Duration = Duration::from_secs(5);
pub(super) const SIZE: Rectangle = Rectangle {
    width: 1920,
    height: 1080,
};
type Props = HashMap<String, OwnedValue>;
type Spec = (String, String, String, String);
type Mode = (String, i32, i32, f64, f64, Vec<f64>, Props);
type Monitor = (Spec, Vec<Mode>, Props);
type Logical = (i32, i32, f64, u32, bool, Vec<Spec>, Props);
type State = (u32, Vec<Monitor>, Vec<Logical>, Props);

fn has_output(monitors: &[Monitor], logical: &[Logical]) -> bool {
    logical
        .iter()
        .flat_map(|l| &l.5)
        .any(|s| monitors.iter().any(|m| &m.0 == s))
}

// RecordVirtual creates a "MetaVendor"/"Virtual remote monitor" connector when
// its PipeWire stream negotiates a mode. Require exactly one active connector,
// including mirrored connectors, after the first frame from that stream.
fn sole_virtual_monitor(state: &State) -> Option<&Spec> {
    let [logical] = &*state.2 else { return None };
    let [spec] = &*logical.5 else { return None };
    (spec.1 == "MetaVendor"
        && spec.2 == "Virtual remote monitor"
        && state.1.iter().any(|m| &m.0 == spec))
    .then_some(spec)
}

fn unavailable(e: impl std::fmt::Display) -> MediaError {
    MediaError::Unavailable(format!("Mutter virtual monitor: {e}"))
}

fn no_display(e: impl std::fmt::Display) -> MediaError {
    MediaError::NoDisplay(format!("Mutter: {e}"))
}

static OWNER: Mutex<Weak<()>> = Mutex::new(Weak::new());

type Ended = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;
struct Pending {
    node: u32,
    mutter_pid: u32,
    mapping_id: Option<String>,
    ended: Ended,
}

// The worker sends only frame data and a proxy for ConnectToEIS to its caller.
// All blocking destruction, including the PipeWire join, stays on the worker.
struct Ready {
    frames: Arc<Shared>,
    display: DisplayInfo,
    master: Proxy<'static>,
    mapping_id: Option<String>,
}
type Reply = Result<Option<Ready>, MediaError>;

pub struct VirtualOutput {
    pub(super) frames: Arc<Shared>,
    pub(super) display: DisplayInfo,
    master: Proxy<'static>,
    mapping_id: Option<String>,
    input_gate: Arc<AtomicBool>,
    cancel: Sender<()>,
    done: Receiver<()>,
}

impl VirtualOutput {
    pub async fn for_authorized_view() -> Result<Option<Arc<Self>>, MediaError> {
        if !crate::wayland_session()
            || !std::env::var("XDG_CURRENT_DESKTOP")
                .unwrap_or_default()
                .split(':')
                .any(|d| d.eq_ignore_ascii_case("GNOME"))
        {
            return Ok(None);
        }
        let (cancel, cancelled) = bounded(1);
        let (reply, result) = bounded(1);
        let (finished, done) = bounded(1);
        let input_gate = Arc::new(AtomicBool::new(true));
        let gate = input_gate.clone();
        std::thread::Builder::new()
            .name("rc-mutter".into())
            .spawn(move || {
                let mut worker = Worker::default();
                let outcome = future::block_on(async {
                    // Dropping the caller's future closes the cancellation channel.
                    let outcome = future::or(
                        async {
                            let _ = cancelled.recv().await;
                            Ok(())
                        },
                        worker.run(&reply, &gate),
                    )
                    .await;
                    gate.store(false, Ordering::Release);
                    worker.teardown().await;
                    outcome
                });
                drop(worker);
                // A Ready view was already sent from run(). Otherwise this is the
                // normal desktop fallback or an error, reported after cleanup.
                let _ = reply.try_send(outcome.map(|()| None));
                drop(finished);
            })
            .map_err(unavailable)?;
        let Some(ready) = result.recv().await.map_err(unavailable)?? else {
            return Ok(None);
        };
        Ok(Some(Arc::new(Self {
            frames: ready.frames,
            display: ready.display,
            master: ready.master,
            mapping_id: ready.mapping_id,
            input_gate,
            cancel,
            done,
        })))
    }

    pub fn capturer(self: &Arc<Self>) -> Box<dyn ScreenCapturer> {
        capturer::virtual_capturer(self.clone())
    }

    /// Shared with the injector. A topology change, invalid cursor position,
    /// lost session or explicit stop can immediately suspend control.
    pub fn input_gate(&self) -> Arc<AtomicBool> {
        self.input_gate.clone()
    }

    pub fn eis(&self) -> Result<(std::os::fd::OwnedFd, String), MediaError> {
        let mapping = self
            .mapping_id
            .clone()
            .ok_or_else(|| unavailable("stream has no EIS mapping ID"))?;
        let fd: zbus::zvariant::OwnedFd =
            future::block_on(self.master.call("ConnectToEIS", &(Props::new(),)))
                .map_err(unavailable)?;
        Ok((fd.into(), mapping))
    }

    pub fn request_stop(&self) {
        self.input_gate.store(false, Ordering::Release);
        self.cancel.close();
    }

    pub async fn stop(&self) {
        self.request_stop();
        let _ = self.done.recv().await;
    }
}

impl Drop for VirtualOutput {
    fn drop(&mut self) {
        self.request_stop();
    }
}

#[derive(Default)]
struct Worker {
    reservation: Option<Arc<()>>,
    bus: Option<Connection>,
    master: Option<Proxy<'static>>,
    stream: Option<Stream>,
}

impl Worker {
    async fn run(
        &mut self,
        reply: &Sender<Reply>,
        gate: &Arc<AtomicBool>,
    ) -> Result<(), MediaError> {
        // The dedicated thread also drives all setup/teardown timeouts without
        // entering Tokio, even when workspace features enable zbus/tokio.
        let bus = zbus::connection::Builder::session()
            .map_err(unavailable)?
            .method_timeout(WAIT)
            .build()
            .await
            .map_err(unavailable)?;
        self.bus = Some(bus.clone());
        let config = Proxy::new(&bus, DC, "/org/gnome/Mutter/DisplayConfig", DC)
            .await
            .map_err(unavailable)?;
        let state: State = config
            .call("GetCurrentState", &())
            .await
            .map_err(|e| MediaError::DisplayInventory(e.to_string()))?;
        {
            let mut owner = OWNER.lock().unwrap_or_else(|e| e.into_inner());
            if owner.upgrade().is_some() {
                // The snapshot may include another session's virtual monitor.
                return Err(MediaError::Busy);
            }
            if has_output(&state.1, &state.2) {
                return Ok(());
            }
            let reservation = Arc::new(());
            *owner = Arc::downgrade(&reservation);
            self.reservation = Some(reservation);
        }
        let Pending {
            node,
            mutter_pid,
            mapping_id,
            mut ended,
        } = future::or(self.create(&bus), async {
            async_io::Timer::after(WAIT).await;
            Err(zbus::Error::Failure(
                "virtual session setup timed out".into(),
            ))
        })
        .await
        .map_err(no_display)?;
        let stream =
            Stream::start_virtual(node, mutter_pid, 60, gate.clone()).map_err(no_display)?;
        let frames = stream.shared.clone();
        self.stream = Some(stream);
        let display = future::or(first_frame(&frames), async {
            (&mut ended).await;
            Err(no_display("session closed before first frame"))
        })
        .await?;

        // Subscribe before taking the snapshot. Only the verified, solitary
        // connector may receive global seat events. A later reconfiguration
        // invalidates this grant even if an output is immediately unplugged.
        let mut changes = config
            .receive_signal("MonitorsChanged")
            .await
            .map_err(no_display)?;
        let state: zbus::Result<State> = config.call("GetCurrentState", &()).await;
        if state.as_ref().ok().and_then(sole_virtual_monitor).is_none() {
            gate.store(false, Ordering::Release);
        }

        let master = self
            .master
            .as_ref()
            .expect("linked session started")
            .clone();
        if reply
            .try_send(Ok(Some(Ready {
                frames: frames.clone(),
                display,
                master,
                mapping_id,
            })))
            .is_err()
        {
            return Ok(());
        }
        future::or(ended, async {
            changes.next().await;
            gate.store(false, Ordering::Release);
            future::pending::<()>().await;
        })
        .await;
        frames.set(|s| s.lost = Some("Mutter session closed".into()));
        Ok(())
    }

    async fn create(&mut self, bus: &Connection) -> zbus::Result<Pending> {
        let names = zbus::fdo::DBusProxy::new(bus).await?;
        let rd_owner = names.get_name_owner(RD.try_into()?).await?;
        let sc_owner = names.get_name_owner(SC.try_into()?).await?;
        let mutter_pid = names
            .get_connection_unix_process_id(sc_owner.clone().into())
            .await?;
        let rd = Proxy::new(bus, &rd_owner, "/org/gnome/Mutter/RemoteDesktop", RD).await?;
        let sc = Proxy::new(bus, sc_owner.clone(), "/org/gnome/Mutter/ScreenCast", SC).await?;
        let path: OwnedObjectPath = rd.call("CreateSession", &()).await?;
        let master = Builder::<Proxy<'static>>::new(bus)
            .destination(rd_owner)?
            .path(path)?
            .interface("org.gnome.Mutter.RemoteDesktop.Session")?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        self.master = Some(master.clone());
        let id: String = master.get_property("SessionId").await?;
        let options = HashMap::from([("remote-desktop-session-id", Value::from(id))]);
        let path: OwnedObjectPath = sc.call("CreateSession", &(options,)).await?;
        let cast = Proxy::new(
            bus,
            sc_owner.clone(),
            path,
            "org.gnome.Mutter.ScreenCast.Session",
        )
        .await?;
        let options = HashMap::from([("cursor-mode", Value::from(2u32))]);
        let path: OwnedObjectPath = cast.call("RecordVirtual", &(options,)).await?;
        let stream = Builder::<Proxy<'static>>::new(bus)
            .destination(sc_owner)?
            .path(path)?
            .interface("org.gnome.Mutter.ScreenCast.Stream")?
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        let mapping_id = stream
            .get_property::<Props>("Parameters")
            .await?
            .remove("mapping-id")
            .and_then(|v| String::try_from(v).ok());
        let mut added = stream.receive_signal("PipeWireStreamAdded").await?;
        let mut closed = master.receive_signal("Closed").await?;
        let mut cast_closed = cast.receive_signal("Closed").await?;
        let mut owner = master.receive_owner_changed().await?;
        let mut ended = Box::pin(async move {
            future::or(
                async {
                    closed.next().await;
                },
                future::or(
                    async {
                        cast_closed.next().await;
                    },
                    async {
                        owner.next().await;
                    },
                ),
            )
            .await;
        });
        master.call::<_, _, ()>("Start", &()).await?;
        let node = future::or(
            async {
                added
                    .next()
                    .await
                    .ok_or_else(|| zbus::Error::Failure("stream closed".into()))?
                    .body()
                    .deserialize::<u32>()
            },
            async {
                (&mut ended).await;
                Err(zbus::Error::Failure(
                    "session closed before node arrived".into(),
                ))
            },
        )
        .await?;
        Ok(Pending {
            node,
            mutter_pid,
            mapping_id,
            ended,
        })
    }

    async fn teardown(&mut self) {
        if let Some(stream) = &self.stream {
            stream
                .shared
                .set(|s| s.lost = Some("Mutter view ended".into()));
        }
        if let Some(master) = self.master.take() {
            // Mutter closes the linked sessions before replying to Stop.
            let _ = master.call::<_, _, ()>("Stop", &()).await;
        }
        if let Some(bus) = self.bus.take() {
            let _ = bus.close().await;
        }
        // May join the PipeWire thread; only the Mutter worker owns this handle.
        drop(self.stream.take());
    }
}

async fn first_frame(frames: &Shared) -> Result<DisplayInfo, MediaError> {
    future::or(
        async {
            loop {
                {
                    let latest = frames.lock();
                    if let Some(reason) = &latest.lost {
                        return Err(no_display(reason));
                    }
                    if let Some((width, height, _)) = &latest.frame {
                        return Ok(DisplayInfo {
                            id: u8::MAX,
                            x: 0,
                            y: 0,
                            width: *width,
                            height: *height,
                            primary: true,
                            scale_milli: 1000,
                        });
                    }
                }
                // The frame writer uses a synchronous PipeWire callback. Sampling
                // only during startup lets cancellation interrupt this wait directly.
                async_io::Timer::after(Duration::from_millis(10)).await;
            }
        },
        async {
            async_io::Timer::after(WAIT).await;
            Err(no_display("first frame timed out"))
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_requires_a_single_active_virtual_connector() {
        let spec = (
            "Meta-0".into(),
            "MetaVendor".into(),
            "Virtual remote monitor".into(),
            "1".into(),
        );
        let physical = (
            "HDMI-1".into(),
            "Vendor".into(),
            "Display".into(),
            "2".into(),
        );
        let logical = (0, 0, 1., 0, true, vec![spec.clone()], Props::new());
        let mut state: State = (
            1,
            vec![(spec.clone(), vec![], Props::new())],
            vec![logical.clone()],
            Props::new(),
        );
        assert_eq!(sole_virtual_monitor(&state), Some(&spec));
        state.2.push(logical);
        assert!(sole_virtual_monitor(&state).is_none());
        state.2.pop();
        state.1.push((physical.clone(), vec![], Props::new()));
        state.2[0].5.push(physical);
        assert!(
            sole_virtual_monitor(&state).is_none(),
            "mirrored physical monitor"
        );
        state.2[0].5.remove(0);
        assert!(
            sole_virtual_monitor(&state).is_none(),
            "physical monitor alone"
        );
    }

    #[test]
    fn only_active_backing_connectors_count() {
        let spec = (
            "Virtual-1".into(),
            "Meta".into(),
            "Virtual".into(),
            "1".into(),
        );
        let monitor = (spec.clone(), vec![], Props::new());
        let logical = (0, 0, 1., 0, true, vec![spec], Props::new());
        assert!(!has_output(&[], &[]));
        assert!(!has_output(std::slice::from_ref(&monitor), &[]));
        assert!(!has_output(&[], std::slice::from_ref(&logical)));
        assert!(has_output(&[monitor], &[logical]));
    }
}

/// Run only in an explicitly provisioned, private, headless GNOME session.
#[test]
#[ignore]
fn private_headless_session() {
    assert_eq!(std::env::var("RC_PRIVATE_MUTTER_TEST").as_deref(), Ok("1"));
    let output = future::block_on(VirtualOutput::for_authorized_view())
        .unwrap()
        .expect("empty desktop");
    assert_eq!((output.display.width, output.display.height), (1920, 1080));
    assert!(matches!(
        future::block_on(VirtualOutput::for_authorized_view()),
        Err(MediaError::Busy)
    ));
    output.eis().unwrap();
    assert!(output.input_gate().load(Ordering::Acquire));
    future::block_on(output.stop());
    drop(output);
    let second = future::block_on(VirtualOutput::for_authorized_view())
        .unwrap()
        .expect("first output removed");
    future::block_on(second.stop());
}

/// The second linked session represents an independent output being hotplugged.
/// Mutter sends real DisplayConfig changes for both creation and removal.
#[test]
#[ignore]
fn private_hotplug_suspends_virtual_input() {
    assert_eq!(std::env::var("RC_PRIVATE_MUTTER_TEST").as_deref(), Ok("1"));
    future::block_on(async {
        let first = VirtualOutput::for_authorized_view().await.unwrap().unwrap();
        let gate = first.input_gate();
        assert!(gate.load(Ordering::Acquire));
        let bus = Connection::session().await.unwrap();
        let mut peer = Worker {
            bus: Some(bus.clone()),
            ..Worker::default()
        };
        let pending = peer.create(&bus).await.unwrap();
        let stream = Stream::start_virtual(
            pending.node,
            pending.mutter_pid,
            60,
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        let frames = stream.shared.clone();
        peer.stream = Some(stream);
        first_frame(&frames).await.unwrap();
        let deadline = std::time::Instant::now() + WAIT;
        while gate.load(Ordering::Acquire) {
            assert!(
                std::time::Instant::now() < deadline,
                "hotplug failed to suspend input"
            );
            async_io::Timer::after(Duration::from_millis(10)).await;
        }
        peer.teardown().await;
        assert!(!gate.load(Ordering::Acquire));
        first.stop().await;
    });
}

/// The fixture starts Mutter with a persistent seed output.
#[test]
#[ignore]
fn private_existing_output() {
    assert_eq!(
        std::env::var("RC_PRIVATE_MUTTER_TEST").as_deref(),
        Ok("seeded")
    );
    future::block_on(async {
        let (first, second) = future::zip(
            VirtualOutput::for_authorized_view(),
            VirtualOutput::for_authorized_view(),
        )
        .await;
        assert!(first.unwrap().is_none());
        assert!(second.unwrap().is_none());
    });
}

/// With no PipeWire session manager nothing links the nodes, so no first frame arrives.
#[test]
#[ignore]
fn private_unlinked_output() {
    assert_eq!(
        std::env::var("RC_PRIVATE_MUTTER_TEST").as_deref(),
        Ok("unlinked")
    );
    future::block_on(async {
        future::or(
            async {
                let _ = VirtualOutput::for_authorized_view().await;
                panic!("setup completed before cancellation");
            },
            async {
                async_io::Timer::after(Duration::from_millis(400)).await;
            },
        )
        .await;
        // Cancellation wakes the frame wait. The reservation stays held until
        // the worker has acknowledged Stop and joined its PipeWire thread.
        let cleanup_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while OWNER.lock().unwrap().upgrade().is_some() {
            assert!(std::time::Instant::now() < cleanup_deadline);
            async_io::Timer::after(Duration::from_millis(10)).await;
        }
        assert!(matches!(
            VirtualOutput::for_authorized_view().await,
            Err(MediaError::NoDisplay(_))
        ));
        assert!(OWNER.lock().unwrap().upgrade().is_none());
    });
}
