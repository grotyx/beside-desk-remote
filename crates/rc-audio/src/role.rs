#![allow(unsafe_code)]

use crate::AudioError;
use std::sync::atomic::{AtomicBool, Ordering};

static PROCESS_ROLE: AtomicBool = AtomicBool::new(false);

struct LocalRole;

impl LocalRole {
    fn acquire() -> Result<Self, AudioError> {
        PROCESS_ROLE
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| AudioError::RolePending)?;
        Ok(Self)
    }
}

impl Drop for LocalRole {
    fn drop(&mut self) {
        PROCESS_ROLE.store(false, Ordering::Release);
    }
}

/// An exclusive machine-wide reservation for either playback or capture.
/// Hold it until the device and its callbacks have stopped.
pub struct RoleLock {
    // Release the OS reservation before allowing another worker in this process to start.
    _platform: PlatformRole,
    _local: LocalRole,
}

impl RoleLock {
    pub fn acquire() -> Result<Self, AudioError> {
        let local = LocalRole::acquire()?;
        Ok(Self {
            _platform: PlatformRole::acquire()?,
            _local: local,
        })
    }
}

struct PlatformRole {
    #[cfg(unix)]
    _file: std::fs::File,
    #[cfg(windows)]
    _mutex: std::os::windows::io::OwnedHandle,
}

impl PlatformRole {
    #[cfg(unix)]
    pub fn acquire() -> Result<Self, AudioError> {
        use std::{os::unix::fs::MetadataExt, path::Path};

        #[cfg(target_os = "macos")]
        let temp = Path::new("/private/tmp");
        #[cfg(not(target_os = "macos"))]
        let temp = Path::new("/tmp");

        let directory = temp
            .symlink_metadata()
            .map_err(|_| AudioError::Unsupported)?;
        if !directory.is_dir() || directory.uid() != 0 || directory.mode() & 0o1000 == 0 {
            return Err(AudioError::Unsupported);
        }
        Self::acquire_at(&temp.join("besidedesk-system-audio.lock"))
    }

    #[cfg(unix)]
    fn acquire_at(path: &std::path::Path) -> Result<Self, AudioError> {
        use std::{
            fs::OpenOptions,
            io,
            os::{
                fd::AsRawFd,
                unix::fs::{MetadataExt, OpenOptionsExt},
            },
        };

        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
        let file = match OpenOptions::new().read(true).custom_flags(flags).open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // Linux sticky-directory protections reject O_CREAT on another user's file.
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o644)
                    .custom_flags(flags)
                    .open(path)
                {
                    Ok(file) => {
                        // SAFETY: file is the newly created, exclusively owned inode.
                        if unsafe { libc::fchmod(file.as_raw_fd(), 0o644) } != 0 {
                            return Err(AudioError::Unsupported);
                        }
                        file
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        OpenOptions::new()
                            .read(true)
                            .custom_flags(flags)
                            .open(path)
                            .map_err(|_| AudioError::Unsupported)?
                    }
                    Err(_) => return Err(AudioError::Unsupported),
                }
            }
            Err(_) => return Err(AudioError::Unsupported),
        };
        let metadata = file.metadata().map_err(|_| AudioError::Unsupported)?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o777 != 0o644 {
            return Err(AudioError::Unsupported);
        }
        // SAFETY: file owns a valid descriptor on the checked inode.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(
                if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
                    AudioError::Busy
                } else {
                    AudioError::Unsupported
                },
            );
        }
        let current = path
            .symlink_metadata()
            .map_err(|_| AudioError::Unsupported)?;
        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
            return Err(AudioError::Unsupported);
        }
        Ok(Self { _file: file })
    }

    #[cfg(windows)]
    pub fn acquire() -> Result<Self, AudioError> {
        use std::{
            mem::size_of,
            os::windows::io::{FromRawHandle, OwnedHandle},
        };
        use windows::{
            Win32::{
                Foundation::{
                    ERROR_ALREADY_EXISTS, GetLastError, HLOCAL, LocalFree, SetLastError,
                    WIN32_ERROR,
                },
                Security::{
                    Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
                    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
                },
                System::Threading::CreateMutexExW,
            },
            core::w,
        };

        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: The SDDL is terminated; descriptor is a writable out parameter.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w!("D:P(A;;0x00100000;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)"),
                1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|_| AudioError::Unsupported)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            ..Default::default()
        };
        // Object creation is atomic across sessions. Its existence reserves the role until
        // the last handle closes, without making release depend on the acquiring thread.
        // SAFETY: attributes and its descriptor are live. The name is terminated.
        let (result, existed) = unsafe {
            SetLastError(WIN32_ERROR(0));
            let result = CreateMutexExW(
                Some(&attributes),
                w!("Global\\BesideDesk-System-Audio"),
                0,
                0x0010_0000,
            );
            let existed = GetLastError() == ERROR_ALREADY_EXISTS;
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
            (result, existed)
        };
        let handle = result.map_err(|_| AudioError::Unsupported)?;
        // SAFETY: CreateMutexExW returned an owned handle, closed by OwnedHandle.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle.0) };
        if existed {
            return Err(AudioError::Busy);
        }
        Ok(Self { _mutex: handle })
    }

    #[cfg(not(any(unix, windows)))]
    pub fn acquire() -> Result<Self, AudioError> {
        Err(AudioError::Unsupported)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs,
        io::{BufRead, BufReader, Write},
        os::unix::fs::symlink,
        path::PathBuf,
        process::{Command, Stdio},
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    #[test]
    fn successor_can_acquire_after_detached_worker_releases_local_role() {
        let previous = LocalRole::acquire().unwrap();
        let (release, stop) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            stop.recv().unwrap();
            drop(previous);
        });
        assert!(matches!(LocalRole::acquire(), Err(AudioError::RolePending)));
        release.send(()).unwrap();
        worker.join().unwrap();
        assert!(LocalRole::acquire().is_ok());
    }

    #[test]
    fn role_excludes_another_process_until_it_exits() {
        if let Some(path) = std::env::var_os("RC_AUDIO_TEST_CHILD_LOCK") {
            let _lock = PlatformRole::acquire_at(&PathBuf::from(path)).unwrap();
            println!("LOCK ACQUIRED");
            std::io::stdout().flush().unwrap();
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line).unwrap();
            return;
        }

        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rc-audio-{}-{epoch}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("sound.lock");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "role::tests::role_excludes_another_process_until_it_exits",
                "--nocapture",
            ])
            .env("RC_AUDIO_TEST_CHILD_LOCK", &path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let ready = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .any(|line| line.is_ok_and(|line| line == "LOCK ACQUIRED"));
        let busy = PlatformRole::acquire_at(&path);
        child.kill().unwrap();
        child.wait().unwrap();

        assert!(ready);
        assert!(matches!(busy, Err(AudioError::Busy)));
        let role = PlatformRole::acquire_at(&path).unwrap();
        assert!(matches!(
            PlatformRole::acquire_at(&path),
            Err(AudioError::Busy)
        ));
        drop(role);

        let link = dir.join("link");
        symlink(&path, &link).unwrap();
        assert!(matches!(
            PlatformRole::acquire_at(&link),
            Err(AudioError::Unsupported)
        ));
        fs::remove_dir_all(dir).unwrap();
    }
}
