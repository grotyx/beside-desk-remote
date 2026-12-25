//! B9 F-MEDIA: LocalMedia after the host user stopped sharing (no probe, capture or input until
//! the last session ends) and after an injector failed (made anew, dropped at session end).

use rc_core::{
    CaptureEvent, CaptureOpts, DisplayInfo, EncoderConfig, InputError, InputEvent, InputInjector,
    MediaBackend, MediaError, ScreenCapturer, VideoStart,
};
use rc_host::LocalMedia;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn display() -> DisplayInfo {
    DisplayInfo {
        id: 0,
        width: 1280,
        height: 720,
        x: 0,
        y: 0,
        scale_milli: 1000,
        primary: true,
    }
}

/// Starts, then reports what the Wayland capturer does when sharing is stopped from the shell.
struct StoppedCap;

impl ScreenCapturer for StoppedCap {
    fn displays(&mut self) -> Result<Vec<DisplayInfo>, MediaError> {
        Ok(vec![display()])
    }
    fn start(&mut self, _: u8, _: CaptureOpts) -> Result<(), MediaError> {
        Ok(())
    }
    fn next(&mut self, _: Duration) -> Result<CaptureEvent, MediaError> {
        Err(MediaError::PermissionDenied("sharing stopped".into()))
    }
    fn stop(&mut self) {}
}

/// Fails with Os while `fail` > 0 (EIS / X connection gone); counts drops.
/// `fail` value that makes the next inject report the portal/EIS session as closed for good.
const LOST: usize = usize::MAX;
const BLOCKED: usize = usize::MAX - 1;

struct FlakyInjector {
    held_key: bool,
    released: Arc<AtomicUsize>,
    fail: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}

impl InputInjector for FlakyInjector {
    fn set_layout(&mut self, _: &[DisplayInfo]) -> Result<(), InputError> {
        Ok(())
    }
    fn inject(&mut self, ev: &InputEvent) -> Result<(), InputError> {
        match self.fail.load(Ordering::SeqCst) {
            0 => {
                if let InputEvent::Key { down, .. } = ev {
                    self.held_key = *down;
                }
                Ok(())
            }
            BLOCKED => {
                self.fail.store(0, Ordering::SeqCst);
                Err(InputError::Unavailable("input blocked".into()))
            }
            LOST => {
                self.fail.store(0, Ordering::SeqCst);
                Err(InputError::PermissionDenied("EIS: closed".into()))
            }
            n => {
                self.fail.store(n - 1, Ordering::SeqCst);
                Err(InputError::Os("connection gone".into()))
            }
        }
    }
    fn release_all(&mut self) -> Result<(), InputError> {
        if std::mem::take(&mut self.held_key) {
            self.released.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

impl Drop for FlakyInjector {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

struct Counts {
    released: Arc<AtomicUsize>,
    caps: Arc<AtomicUsize>,
    injectors: Arc<AtomicUsize>,
    fail: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}

fn media() -> (LocalMedia, Counts) {
    let c = Counts {
        released: Arc::default(),
        caps: Arc::default(),
        injectors: Arc::default(),
        fail: Arc::default(),
        drops: Arc::default(),
    };
    let (caps, injectors) = (c.caps.clone(), c.injectors.clone());
    let (fail, drops) = (c.fail.clone(), c.drops.clone());
    let released = c.released.clone();
    let m = LocalMedia::new(
        Box::new(move || {
            caps.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(StoppedCap) as Box<dyn ScreenCapturer>)
        }),
        Box::new(|c: &EncoderConfig| rc_codec::make_encoder(c)),
        Box::new(move || {
            injectors.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(FlakyInjector {
                held_key: false,
                released: released.clone(),
                fail: fail.clone(),
                drops: drops.clone(),
            }) as _)
        }),
    );
    (m, c)
}

const START: VideoStart = VideoStart {
    codec: rc_core::Codec::Vp9,
    display: 0,
    max_width: 1920,
    max_height: 1080,
    fps: 30,
    bitrate_bps: 1_000_000,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sharing_stopped_holds_until_the_session_ends() {
    let (m, c) = media();
    assert_eq!(m.displays().await.unwrap().len(), 1);
    let mut rx = m.start_video(START).await.unwrap();
    // the capture thread ends on the stop; the encoder follows and closes the packet stream
    let end = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
    assert!(end.unwrap().is_none());
    let probes = c.caps.load(Ordering::SeqCst);

    // no capturer (= no portal) until the session ends
    assert!(matches!(
        m.displays().await,
        Err(MediaError::PermissionDenied(_))
    ));
    assert!(matches!(
        m.start_video(START).await,
        Err(MediaError::PermissionDenied(_))
    ));
    let ev = InputEvent::ReleaseAll;
    assert!(matches!(
        m.inject(ev).await,
        Err(InputError::PermissionDenied(_))
    ));
    assert_eq!(c.caps.load(Ordering::SeqCst), probes);

    m.session_end().await;
    assert_eq!(m.displays().await.unwrap().len(), 1);
    assert_eq!(c.caps.load(Ordering::SeqCst), probes + 1);
}

#[tokio::test]
async fn failed_injector_is_made_anew_and_dropped_at_session_end() {
    let (m, c) = media();
    let ev = || InputEvent::Scroll { dx: 0, dy: 120 };
    m.inject(ev()).await.unwrap();
    assert_eq!(c.injectors.load(Ordering::SeqCst), 1);
    c.fail.store(1, Ordering::SeqCst);
    assert!(matches!(m.inject(ev()).await, Err(InputError::Os(_))));
    assert_eq!(c.drops.load(Ordering::SeqCst), 1, "broken injector dropped");
    m.inject(ev()).await.unwrap();
    assert_eq!(c.injectors.load(Ordering::SeqCst), 2, "made anew");

    m.session_end().await;
    assert_eq!(c.drops.load(Ordering::SeqCst), 2, "dropped at session end");
    assert!(m.input_supported().await);
    assert_eq!(c.injectors.load(Ordering::SeqCst), 3);
}

/// Security review: an EIS/portal session closed under the injector must not be made anew (that
/// could reopen the portal with the restore token): media is stopped until the session ends.
#[tokio::test]
async fn closed_eis_stops_input_until_the_session_ends() {
    let (m, c) = media();
    let ev = || InputEvent::Scroll { dx: 0, dy: 120 };
    m.inject(ev()).await.unwrap();
    c.fail.store(LOST, Ordering::SeqCst);
    assert!(matches!(
        m.inject(ev()).await,
        Err(InputError::PermissionDenied(_))
    ));
    assert_eq!(c.drops.load(Ordering::SeqCst), 1, "closed injector dropped");
    let probes = c.caps.load(Ordering::SeqCst);
    assert!(matches!(
        m.inject(ev()).await,
        Err(InputError::PermissionDenied(_))
    ));
    assert!(matches!(
        m.displays().await,
        Err(MediaError::PermissionDenied(_))
    ));
    assert_eq!(c.injectors.load(Ordering::SeqCst), 1, "not made anew");
    assert_eq!(c.caps.load(Ordering::SeqCst), probes, "no capturer probe");

    m.session_end().await;
    m.inject(ev()).await.unwrap();
    assert_eq!(c.injectors.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn blocked_injector_retains_held_keys_for_release() {
    let (m, c) = media();
    m.inject(InputEvent::Key {
        usage: 0xe1,
        down: true,
    })
    .await
    .unwrap();
    c.fail.store(BLOCKED, Ordering::SeqCst);
    let release = InputEvent::Key {
        usage: 0xe1,
        down: false,
    };
    assert!(matches!(
        m.inject(release).await,
        Err(InputError::Unavailable(_))
    ));
    m.release_all().await.unwrap();
    assert_eq!(c.released.load(Ordering::SeqCst), 1);
    assert_eq!(c.drops.load(Ordering::SeqCst), 0);
}
