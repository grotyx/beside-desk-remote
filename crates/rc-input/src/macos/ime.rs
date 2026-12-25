//! TIS selection and restoration on the macOS main thread.

use crate::ime::{Override, Sources};
use objc2::MainThreadMarker;
use objc2_core_foundation::{CFRetained, CFRunLoop, CFType, kCFRunLoopDefaultMode};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    fn TISCopyCurrentKeyboardInputSource() -> *mut c_void;
    fn TISCopyCurrentASCIICapableKeyboardLayoutInputSource() -> *mut c_void;
    fn TISSelectInputSource(source: *const c_void) -> i32;
}

unsafe extern "C" {
    // dispatch_get_main_queue is inline in the SDK.
    static _dispatch_main_q: u8;
    fn dispatch_async_f(
        queue: *const c_void,
        context: *mut c_void,
        work: unsafe extern "C" fn(*mut c_void),
    );
}

const WAIT: Duration = Duration::from_millis(250);
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    static OVERRIDES: RefCell<BTreeMap<u64, Override<Tis>>> = const { RefCell::new(BTreeMap::new()) };
}

struct Tis {
    _main: MainThreadMarker,
}

impl Sources for Tis {
    type Source = CFRetained<CFType>;

    fn current(&mut self) -> Result<Self::Source, String> {
        // SAFETY: The marker restricts this backend to the main thread. Copy returns +1.
        unsafe {
            NonNull::new(TISCopyCurrentKeyboardInputSource().cast())
                .map(|p| CFRetained::from_raw(p))
        }
        .ok_or_else(|| "no current input source".into())
    }

    fn latin(&self, _: &Self::Source) -> Result<Self::Source, String> {
        // SAFETY: As above. Choose a keyboard layout, which avoids choosing an IME.
        unsafe {
            NonNull::new(TISCopyCurrentASCIICapableKeyboardLayoutInputSource().cast())
                .map(|p| CFRetained::from_raw(p))
        }
        .ok_or_else(|| "no ASCII keyboard layout".into())
    }

    fn select(&self, source: &Self::Source) -> Result<(), String> {
        // SAFETY: The source is still retained and belongs to TIS.
        let code = unsafe { TISSelectInputSource(std::ptr::from_ref::<CFType>(source).cast()) };
        if code == 0 {
            Ok(())
        } else {
            Err(format!("TISSelectInputSource: {code}"))
        }
    }
}

#[derive(Default)]
pub(super) struct Ime {
    id: Option<u64>,
    active: bool,
    warned: Arc<AtomicBool>,
}

impl Ime {
    pub fn begin(&mut self) {
        if std::mem::replace(&mut self.active, true) {
            return;
        }
        let id = *self.id.get_or_insert_with(|| NEXT_ID.fetch_add(1, Relaxed));
        let deadline = Instant::now() + WAIT;
        let warned = self.warned.clone();
        self.on_main(move |main| {
            if Instant::now() >= deadline {
                return;
            }
            OVERRIDES.with_borrow_mut(|map| {
                let selection = map
                    .entry(id)
                    .or_insert_with(|| Override::new(Tis { _main: main }));
                warn(&warned, selection.begin());
            });
        });
    }

    pub fn end(&mut self) {
        self.active = false;
        self.restore(false);
    }

    fn restore(&self, dropping: bool) {
        if let Some(id) = self.id {
            let warned = self.warned.clone();
            self.on_main(move |_| {
                let selection = OVERRIDES.with_borrow_mut(|map| map.remove(&id));
                if let Some(mut selection) = selection {
                    warn(&warned, selection.end());
                    if !dropping && selection.needs_restore() {
                        OVERRIDES.with_borrow_mut(|map| map.insert(id, selection));
                    }
                }
            });
        }
    }

    fn on_main(&self, work: impl FnOnce(MainThreadMarker) + Send + 'static) {
        if let Some(main) = MainThreadMarker::new() {
            work(main);
            return;
        }
        type Work = Box<dyn FnOnce() + Send>;
        unsafe extern "C" fn call(context: *mut c_void) {
            // SAFETY: The main queue owns this allocation and invokes the callback once.
            let work = unsafe { Box::from_raw(context.cast::<Work>()) };
            work();
        }
        let (done, wait) = std::sync::mpsc::channel();
        let work: Work = Box::new(move || {
            if let Some(main) = MainThreadMarker::new() {
                work(main);
            }
            let _ = done.send(());
        });
        // SAFETY: The main queue is static and the callback takes ownership of the context.
        unsafe {
            dispatch_async_f(
                (&raw const _dispatch_main_q).cast(),
                Box::into_raw(Box::new(work)).cast(),
                call,
            )
        };
        if wait.recv_timeout(WAIT).is_err() {
            warn(&self.warned, Err("main thread did not respond".into()));
        }
    }
}

impl Drop for Ime {
    fn drop(&mut self) {
        self.restore(true);
    }
}

fn warn(warned: &AtomicBool, result: Result<(), String>) {
    if let Err(e) = result
        && !warned.swap(true, Relaxed)
    {
        eprintln!("macOS input source: {e}");
    }
}

/// Pump main-thread work while the terminal host runs or the GUI host shuts down.
pub fn run_with_main_loop<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    if MainThreadMarker::new().is_none() {
        return work();
    }
    std::thread::scope(|scope| {
        let worker = scope.spawn(work);
        while !worker.is_finished() {
            // SAFETY: The default mode is a process-lifetime Core Foundation string.
            CFRunLoop::run_in_mode(unsafe { kCFRunLoopDefaultMode }, 0.02, false);
            std::thread::sleep(Duration::from_millis(5));
        }
        worker
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}
