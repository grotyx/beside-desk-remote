//! A session-local event wakes the GUI after the launcher commits the request files.

#![allow(unsafe_code)]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
};

fn event_name(pid: u32) -> Vec<u16> {
    format!("Local\\BesideDesk.ShowWindow.{pid}")
        .encode_utf16()
        .chain([0])
        .collect()
}

pub(super) fn signal(pid: u32) {
    let name = event_name(pid);
    // SAFETY: name is NUL-terminated and valid for the call. A successful open returns ownership.
    let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
    if !event.is_null() {
        // SAFETY: event is a newly opened event handle, signaled only while the owner is live.
        unsafe {
            let handle = OwnedHandle::from_raw_handle(event);
            SetEvent(handle.as_raw_handle());
        }
    }
}

pub(crate) struct Listener {
    event: Arc<OwnedHandle>,
    stopping: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Listener {
    pub(crate) fn start(_data: &Path, wake: impl Fn() + Send + 'static) -> io::Result<Self> {
        let name = event_name(std::process::id());
        // SAFETY: default security attributes, a NUL-terminated name, and an auto-reset event.
        // GetLastError reads this thread's result immediately after creation.
        let (event, error) = unsafe {
            let event = CreateEventW(std::ptr::null(), 0, 0, name.as_ptr());
            (event, GetLastError())
        };
        if event.is_null() {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        // SAFETY: a successful CreateEventW returns a handle this process must close.
        let event = unsafe { OwnedHandle::from_raw_handle(event) };
        // The existing event may have different reset semantics. Keep the file check as fallback.
        if error == ERROR_ALREADY_EXISTS {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        let event = Arc::new(event);
        let stopping = Arc::new(AtomicBool::new(false));
        let (wait, stopped) = (event.clone(), stopping.clone());
        let worker = thread::Builder::new()
            .name("rc-ui-show".into())
            .spawn(move || {
                // SAFETY: the worker owns a reference, so the event stays open during the wait.
                while unsafe { WaitForSingleObject(wait.as_raw_handle(), INFINITE) }
                    == WAIT_OBJECT_0
                    && !stopped.load(Ordering::Acquire)
                {
                    wake();
                }
            })?;
        Ok(Self {
            event,
            stopping,
            worker: Some(worker),
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        // SAFETY: the event handle stays open until the worker has stopped.
        unsafe { SetEvent(self.event.as_raw_handle()) };
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
