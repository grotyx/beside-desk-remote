//! Synchronous fake devices for hardware-free tests.

use std::sync::{Arc, Mutex, Weak};

use crate::{AudioError, Capture, CaptureSink, OnEnd, Output, OutputSource};

struct Callbacks<T> {
    audio: T,
    on_end: OnEnd,
}

struct Device<T>(Arc<Mutex<Option<Callbacks<T>>>>);

impl<T: Send> Capture for Device<T> {}
impl<T: Send> Output for Device<T> {}

struct Driver<T>(Weak<Mutex<Option<Callbacks<T>>>>);

impl<T> Driver<T> {
    fn new(audio: T, on_end: OnEnd) -> (Device<T>, Self) {
        let callbacks = Arc::new(Mutex::new(Some(Callbacks { audio, on_end })));
        let driver = Self(Arc::downgrade(&callbacks));
        (Device(callbacks), driver)
    }

    fn run(&self, run: impl FnOnce(&mut T)) {
        if let Some(callbacks) = self.0.upgrade()
            && let Some(callbacks) = callbacks.lock().unwrap().as_mut()
        {
            run(&mut callbacks.audio);
        }
    }

    fn fail(&self, error: AudioError) {
        if let Some(callbacks) = self.0.upgrade() {
            let callbacks = callbacks.lock().unwrap().take();
            if let Some(callbacks) = callbacks {
                (callbacks.on_end)(error);
            }
        }
    }
}

impl<T> Drop for Device<T> {
    fn drop(&mut self) {
        self.0.lock().unwrap().take();
    }
}

pub struct CaptureDriver(Driver<CaptureSink>);

impl CaptureDriver {
    pub fn send(&self, pcm: &[f32]) {
        self.0.run(|sink| sink(pcm));
    }

    pub fn fail(&self, error: AudioError) {
        self.0.fail(error);
    }
}

pub fn capture(sink: CaptureSink, on_end: OnEnd) -> (Box<dyn Capture>, CaptureDriver) {
    let (device, driver) = Driver::new(sink, on_end);
    (Box::new(device), CaptureDriver(driver))
}

pub struct OutputDriver(Driver<OutputSource>);

impl OutputDriver {
    pub fn render(&self, pcm: &mut [f32]) {
        pcm.fill(0.0);
        self.0.run(|source| source(pcm));
    }

    pub fn fail(&self, error: AudioError) {
        self.0.fail(error);
    }
}

pub fn output(source: OutputSource, on_end: OnEnd) -> (Box<dyn Output>, OutputDriver) {
    let (device, driver) = Driver::new(source, on_end);
    (Box::new(device), OutputDriver(driver))
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn drivers_stop_on_failure_or_drop() {
        let (samples, received) = mpsc::channel();
        let (errors, ended) = mpsc::channel();
        let (device, driver) = capture(
            Box::new(move |frame| samples.send(frame.to_vec()).unwrap()),
            Box::new(move |error| errors.send(error).unwrap()),
        );
        driver.send(&[0.25, -0.25]);
        assert_eq!(received.try_recv().unwrap(), [0.25, -0.25]);
        driver.fail(AudioError::DeviceChanged);
        driver.fail(AudioError::NoDevice);
        driver.send(&[0.5; 2]);
        assert_eq!(ended.try_recv().unwrap(), AudioError::DeviceChanged);
        assert!(matches!(
            ended.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        assert!(matches!(
            received.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        drop(device);

        let (device, driver) = output(
            Box::new(|pcm| pcm.fill(0.5)),
            Box::new(|_| panic!("drop should not call on_end")),
        );
        let mut pcm = [0.0; 2];
        driver.render(&mut pcm);
        assert_eq!(pcm, [0.5; 2]);
        drop(device);
        driver.render(&mut pcm);
        assert_eq!(pcm, [0.0; 2]);
    }
}
