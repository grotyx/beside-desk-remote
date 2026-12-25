use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
};

use crate::{AudioError, Capture, OnEnd, Output};

pub(crate) struct Startup(Option<SyncSender<Result<(), AudioError>>>);

impl Startup {
    pub(crate) fn ready(&mut self) -> Result<(), AudioError> {
        self.0
            .take()
            .ok_or(AudioError::NoDevice)?
            .send(Ok(()))
            .map_err(|_| AudioError::NoDevice)
    }
}

pub(crate) struct Worker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub(crate) fn start(
        on_end: OnEnd,
        run: impl FnOnce(&AtomicBool, &mut Startup) -> Result<(), AudioError> + Send + 'static,
    ) -> Result<Self, AudioError> {
        let stop = Arc::new(AtomicBool::new(false));
        let (ready, started) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("rc-audio-device".into())
            .spawn({
                let stop = stop.clone();
                move || {
                    let mut startup = Startup(Some(ready));
                    if let Err(error) = run(&stop, &mut startup) {
                        if let Some(ready) = startup.0.take() {
                            let _ = ready.send(Err(error));
                        } else if !stop.load(Ordering::Acquire) {
                            on_end(error);
                        }
                    }
                }
            })
            .map_err(|_| AudioError::NoDevice)?;
        let worker = Self {
            stop,
            thread: Some(thread),
        };
        started.recv().map_err(|_| AudioError::NoDevice)??;
        Ok(worker)
    }
}

impl Capture for Worker {}
impl Output for Worker {}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            if thread.thread().id() != thread::current().id() {
                let _ = thread.join();
            }
        }
    }
}
