use std::io;
use std::mem::MaybeUninit;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread::{self, JoinHandle};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
use rustix::io::Errno;

pub(crate) struct Listener {
    stop: Option<UnixStream>,
    worker: Option<JoinHandle<()>>,
}

impl Listener {
    pub(crate) fn start(data: &Path, wake: impl Fn() + Send + 'static) -> io::Result<Self> {
        let events = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?;
        // The launcher publishes the legacy file last, after committing its per-launch file.
        // CLOSE_WRITE also covers a legacy request written directly.
        inotify::add_watch(
            &events,
            data,
            WatchFlags::MOVED_TO | WatchFlags::CLOSE_WRITE,
        )?;
        let (stop, stopped) = UnixStream::pair()?;
        let worker = thread::Builder::new()
            .name("rc-ui-show".into())
            .spawn(move || {
                let mut buf = [MaybeUninit::uninit(); 4096];
                let mut reader = inotify::Reader::new(&events, &mut buf);
                let mut fds = [
                    PollFd::new(&stopped, PollFlags::IN),
                    PollFd::new(&events, PollFlags::IN),
                ];
                loop {
                    match poll(&mut fds, None) {
                        Ok(_) if !fds[0].revents().is_empty() => return,
                        Ok(_) => {}
                        Err(Errno::INTR) => continue,
                        Err(_) => return,
                    }
                    loop {
                        match reader.next() {
                            Ok(event) if event.events().contains(ReadFlags::IGNORED) => return,
                            Ok(event) => {
                                if event.events().contains(ReadFlags::QUEUE_OVERFLOW)
                                    || event.file_name().is_some_and(|name| {
                                        name.to_bytes() == crate::SHOW_REQUEST.as_bytes()
                                    })
                                {
                                    wake();
                                }
                            }
                            Err(Errno::AGAIN) => break,
                            Err(Errno::INTR) => continue,
                            Err(_) => return,
                        }
                        if reader.is_buffer_empty() {
                            break;
                        }
                    }
                }
            })?;
        Ok(Self {
            stop: Some(stop),
            worker: Some(worker),
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
