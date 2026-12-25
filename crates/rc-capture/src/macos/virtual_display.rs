use super::{MacCapturer, lock, online_ids, screen_recording_allowed, shareable_display};
use crate::headless::{Action, Headless, Layout, Visibility};
use dispatch2::DispatchQueue;
use objc2::MainThreadMarker;
use objc2_core_graphics::{
    CGDisplayBounds, CGDisplayChangeSummaryFlags, CGDisplayCopyDisplayMode,
    CGDisplayMirrorsDisplay, CGDisplayMode, CGDisplayRegisterReconfigurationCallback, CGError,
};
use rc_core::{DisplayId, MediaError, ScreenCapturer};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Once};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

unsafe extern "C" {
    fn rc_create_virtual_display(id: *mut u32) -> *mut c_void;
    fn rc_release_virtual_display(display: *mut c_void);
    fn rc_mac_console_session() -> bool;
    fn rc_observe_mac_sleep(changed: extern "C" fn(bool)) -> bool;
}

// Main queue serializes creation/destruction. The flag also covers the window
// before CoreGraphics publishes the display and after a cancelled request.
static OWNED: AtomicBool = AtomicBool::new(false);
static OBSERVING_SLEEP: AtomicBool = AtomicBool::new(false);
static TOPOLOGY: AtomicU64 = AtomicU64::new(0);
static POWER: LazyLock<watch::Sender<(bool, u64)>> =
    LazyLock::new(|| watch::Sender::new((false, 0)));

extern "C" fn power_changed(sleeping: bool) {
    POWER.send_modify(|power| {
        power.0 = sleeping;
        if sleeping {
            power.1 = power.1.wrapping_add(1);
        }
    });
}

unsafe extern "C-unwind" fn reconfigured(
    _: u32,
    flags: CGDisplayChangeSummaryFlags,
    _: *mut c_void,
) {
    if !flags.is_empty() {
        TOPOLOGY.fetch_add(1, Ordering::AcqRel);
    }
}

fn track_topology() -> bool {
    static REGISTERED: LazyLock<bool> = LazyLock::new(|| {
        // SAFETY: the process-lifetime callback uses only atomic state and no user pointer.
        let result = unsafe {
            CGDisplayRegisterReconfigurationCallback(Some(reconfigured), std::ptr::null_mut())
        };
        result == CGError::Success
    });
    *REGISTERED
}

fn eligible() -> bool {
    // SAFETY: reads and releases a snapshot of this process's WindowServer session.
    !POWER.borrow().0 && unsafe { rc_mac_console_session() } && screen_recording_allowed()
}

struct Display {
    handle: usize,
    id: u32,
}

impl Drop for Display {
    fn drop(&mut self) {
        let handle = self.handle;
        let release = move || {
            // SAFETY: this handle is retained by the shim and released exactly once on main.
            unsafe { rc_release_virtual_display(handle as *mut c_void) };
            rc_core::temporary_display_active().store(false, Ordering::Release);
            OWNED.store(false, Ordering::Release);
        };
        if MainThreadMarker::new().is_some() {
            release();
        } else {
            DispatchQueue::main().exec_async(release);
        }
    }
}

#[derive(Default)]
pub(super) struct ViewLayout(Mutex<Layout>);

impl ViewLayout {
    pub(super) fn filter(&self, ids: &mut Vec<u32>) -> Option<u32> {
        lock(&self.0).visibility.filter(ids)
    }

    pub(super) fn visible_id(&self) -> Option<u32> {
        match lock(&self.0).visibility {
            Visibility::Visible(id) => Some(id),
            _ => None,
        }
    }

    fn input_safe(&self, fresh_grant: bool) -> bool {
        if POWER.borrow().0 {
            return false;
        }
        let mut layout = lock(&self.0);
        let generation = TOPOLOGY.load(Ordering::Acquire);
        online_ids().is_ok_and(|ids| {
            layout.permits_input(&ids, generation, fresh_grant)
                && generation == TOPOLOGY.load(Ordering::Acquire)
        })
    }

    fn set(&self, visibility: Visibility) -> bool {
        lock(&self.0).set(visibility)
    }
}

/// Owns provisioning for exactly one authorized VIEW. Factories keep only
/// the layout, so they cannot keep the display alive after authorization ends.
pub struct MacView {
    layout: Arc<ViewLayout>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl MacView {
    pub async fn prepare() -> Self {
        let layout = Arc::new(ViewLayout::default());
        let (initial, ready) = oneshot::channel();
        let worker = tokio::spawn(watch(layout.clone(), Some(initial)));
        let view = Self {
            layout,
            worker: Mutex::new(Some(worker)),
        };
        // Fast with a real display. A headless viewer can start with the
        // actual temporary display on its initial grant.
        let _ = tokio::time::timeout(Duration::from_secs(8), ready).await;
        view
    }

    pub fn capture_factory(
        &self,
    ) -> impl Fn() -> Result<Box<dyn ScreenCapturer>, MediaError> + use<> {
        let layout = self.layout.clone();
        move || Ok(Box::new(MacCapturer::for_view(Some(layout.clone()))?))
    }

    pub fn input_check(&self) -> impl Fn(bool) -> bool + use<> {
        let layout = self.layout.clone();
        move |fresh_grant| layout.input_safe(fresh_grant)
    }

    pub fn stable_display(&self) -> impl Fn() -> Option<DisplayId> + use<> {
        let layout = self.layout.clone();
        move || {
            let mut ids = online_ids().ok()?;
            layout.filter(&mut ids).map(|_| 0)
        }
    }

    fn cancel(&self) -> Option<JoinHandle<()>> {
        self.layout.set(Visibility::Ended);
        let worker = lock(&self.worker).take()?;
        worker.abort();
        Some(worker)
    }

    pub async fn stop(&self) {
        if let Some(worker) = self.cancel() {
            let _ = worker.await;
            flush_main_queue().await;
        }
    }
}

impl Drop for MacView {
    fn drop(&mut self) {
        self.cancel();
    }
}

async fn flush_main_queue() {
    let (tx, rx) = oneshot::channel();
    DispatchQueue::main().exec_async(move || {
        let _ = tx.send(());
    });
    let _ = tokio::time::timeout(Duration::from_secs(2), rx).await;
}

fn creation_empty(ids: &[u32], own: Option<u32>) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("BESIDEDESK_DEBUG_HEADLESS").as_deref() == Some("1".as_ref()) {
        return true;
    }
    ids.iter().all(|&id| Some(id) == own)
}

async fn create(layout: Arc<ViewLayout>, deadline: Instant) -> Option<Display> {
    let (tx, rx) = oneshot::channel();
    DispatchQueue::main().exec_async(move || {
        if tx.is_closed()
            || !eligible()
            || !OBSERVING_SLEEP.load(Ordering::Acquire)
            || !track_topology()
            || !online_ids().is_ok_and(|ids| creation_empty(&ids, None))
            || OWNED.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let mut id = 0;
        // SAFETY: the shim validates the private selectors and retains the result.
        let handle = unsafe { rc_create_virtual_display(&mut id) } as usize;
        if handle == 0 {
            OWNED.store(false, Ordering::Release);
            return;
        }
        let display = Display { handle, id };
        if layout.set(Visibility::Pending(id)) {
            let _ = tx.send(display);
        }
    });
    tokio::time::timeout_at(deadline.into(), rx)
        .await
        .ok()?
        .ok()
}

fn valid_geometry(id: u32) -> bool {
    let bounds = CGDisplayBounds(id);
    bounds.size.width == 1920.0
        && bounds.size.height == 1080.0
        && CGDisplayMirrorsDisplay(id) == 0
        && CGDisplayCopyDisplayMode(id).is_some_and(|mode| {
            CGDisplayMode::pixel_width(Some(&mode)) == 1920
                && CGDisplayMode::pixel_height(Some(&mode)) == 1080
        })
}

async fn watch(layout: Arc<ViewLayout>, mut initial: Option<oneshot::Sender<()>>) {
    static OBSERVE: Once = Once::new();
    OBSERVE.call_once(|| {
        DispatchQueue::main().exec_async(|| {
            // SAFETY: the static callback accesses process-lifetime state.
            let registered = unsafe { rc_observe_mac_sleep(power_changed) };
            OBSERVING_SLEEP.store(registered, Ordering::Release);
        });
    });
    let mut power = POWER.subscribe();
    let mut state = Headless::default();
    loop {
        let generation = power.borrow_and_update().1;
        let empty = online_ids().is_ok_and(|ids| creation_empty(&ids, None)) && eligible();
        if state.observe(Instant::now(), empty, false) != Action::Create {
            if !empty && let Some(initial) = initial.take() {
                let _ = initial.send(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        }

        let deadline = state.deadline().expect("creation deadline");
        layout.set(Visibility::Creating);
        if let Some(display) = create(layout.clone(), deadline).await {
            let id = display.id;
            if await_ready(id, &mut state, deadline).await && power.borrow().1 == generation {
                if layout.set(Visibility::Visible(id)) {
                    rc_core::temporary_display_active().store(true, Ordering::Release);
                    if let Some(initial) = initial.take() {
                        let _ = initial.send(());
                    }
                    while power.borrow_and_update().1 == generation {
                        if tokio::time::timeout(Duration::from_secs(2), power.changed())
                            .await
                            .is_err()
                            && online_ids().is_ok_and(|ids| !ids.contains(&id))
                        {
                            break;
                        }
                    }
                }
                // Hide a lost or sleeping display before releasing it.
                layout.set(Visibility::Creating);
                drop(display);
                flush_main_queue().await;
                layout.set(Visibility::Real);
                if power.borrow().1 == generation {
                    return;
                }
                state = Headless::default();
                continue;
            }
            drop(display);
            flush_main_queue().await;
        }
        layout.set(Visibility::Real);
        if power.borrow().1 != generation {
            state = Headless::default();
            continue;
        }
        eprintln!("besidedesk: temporary Mac display unavailable");
        return;
    }
}

async fn await_ready(id: u32, state: &mut Headless, deadline: Instant) -> bool {
    loop {
        let ids = online_ids();
        let empty = ids.as_ref().is_ok_and(|ids| creation_empty(ids, Some(id))) && eligible();
        let remaining = deadline.saturating_duration_since(Instant::now());
        let ready = if empty
            && ids.is_ok_and(|ids| ids.contains(&id))
            && valid_geometry(id)
            && !remaining.is_zero()
        {
            tokio::task::spawn_blocking(move || {
                shareable_display(id, remaining.min(Duration::from_millis(500))).is_ok_and(
                    |display| {
                        // SAFETY: these are read-only properties of a retained SCDisplay.
                        unsafe { display.width() == 1920 && display.height() == 1080 }
                    },
                )
            })
            .await
            .unwrap_or(false)
        } else {
            false
        };
        let still_empty = empty
            && !POWER.borrow().0
            && online_ids()
                .is_ok_and(|ids| creation_empty(&ids, Some(id)) && (!ready || ids.contains(&id)));
        match state.observe(Instant::now(), still_empty, ready) {
            Action::Publish => return true,
            Action::Release => return false,
            _ => tokio::time::sleep(Duration::from_millis(150)).await,
        }
    }
}
