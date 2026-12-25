use eframe::egui_wgpu;
use egui_wgpu::wgpu;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const LOG_CAP: u64 = 256 * 1024;

pub(crate) fn diagnostic(data: &Path, args: std::fmt::Arguments<'_>) {
    let write = || -> std::io::Result<()> {
        std::fs::create_dir_all(data)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(data.join("gpu.log"))?;
        file.try_lock()?;
        if file.metadata()?.len() > LOG_CAP - 2048 {
            file.set_len(0)?;
        }
        file.seek(SeekFrom::End(0))?;
        writeln!(file, "{:?} {args}", std::time::SystemTime::now())
    };
    let _ = write();
}

fn watch_errors(device: &wgpu::Device, data: PathBuf, failed: Arc<AtomicBool>) {
    device.on_uncaptured_error(Arc::new(move |error| {
        failed.store(true, Ordering::Relaxed);
        // Validation messages can include application data. Record only the error class.
        let kind = match error {
            wgpu::Error::OutOfMemory { .. } => "out of memory",
            wgpu::Error::Validation { .. } => "validation",
            wgpu::Error::Internal { .. } => "internal",
        };
        diagnostic(&data, format_args!("wgpu uncaptured error ({kind})"));
    }));
}

pub(crate) fn selected(
    rs: &egui_wgpu::RenderState,
    data: &Path,
    role: &str,
    width: u32,
    height: u32,
) {
    let info = rs.adapter.get_info();
    let name: String = info
        .name
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    diagnostic(
        data,
        format_args!(
            "role={role} backend={:?} adapter={name:?} vendor={:#x} device={:#x} size={width}x{height}",
            info.backend, info.vendor, info.device
        ),
    );
    watch_errors(
        &rs.device,
        data.to_owned(),
        Arc::new(AtomicBool::new(false)),
    );
}

#[cfg(windows)]
pub(crate) struct Dx12 {
    pub setup: egui_wgpu::WgpuSetup,
    pub failed: Arc<AtomicBool>,
}

#[cfg(windows)]
pub(crate) fn check_surface(failed: &AtomicBool) -> eframe::Result<()> {
    if failed.load(Ordering::Relaxed) {
        return Err(eframe::Error::Wgpu(
            egui_wgpu::WgpuError::CustomNativeAdapterSelectionError(
                "DX12 surface initialization reported a GPU error".into(),
            ),
        ));
    }
    Ok(())
}

/// Try the normal configuration once if the preferred setup failed before the app was created.
#[cfg(any(windows, test))]
pub(crate) fn with_fallback<S, T>(
    preferred: Option<S>,
    mut init: impl FnMut(Option<S>) -> eframe::Result<T>,
    retry: impl FnOnce(),
    created: &std::cell::Cell<bool>,
) -> eframe::Result<T> {
    if let Some(preferred) = preferred {
        match init(Some(preferred)) {
            Err(e) if !created.get() && initialization_error(&e) => retry(),
            result => return result,
        }
    }
    init(None)
}

#[cfg(any(windows, test))]
fn initialization_error(err: &eframe::Error) -> bool {
    match err {
        eframe::Error::Wgpu(_) => true,
        // eframe wraps errors returned by the app creator during initialization.
        eframe::Error::AppCreation(source) => matches!(
            source.downcast_ref::<eframe::Error>(),
            Some(eframe::Error::Wgpu(_))
        ),
        _ => false,
    }
}

pub(crate) fn drawable(width: u32, height: u32) -> bool {
    width > 0 && height > 0
}

/// Load only DX12 if it supplies a usable device. Leave the caller's normal backend setup
/// available for fallback. With a window, also check presentation before committing to DX12.
#[cfg(windows)]
pub(crate) async fn dx12(
    window: Option<Arc<egui_winit::winit::window::Window>>,
    data: &Path,
) -> Option<Dx12> {
    let mut setup = egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends = wgpu::Backends::DX12;
    let instance = wgpu::Instance::new(setup.instance_descriptor);
    let surface = match window {
        Some(w) => Some(instance.create_surface(w).ok()?),
        None => None,
    };
    // A machine can have more than one adapter. Try the preferred one first, then the rest.
    let preferred = instance
        .request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: setup.power_preference,
            compatible_surface: surface.as_ref(),
            ..Default::default()
        })
        .await
        .ok();
    let adapters = instance.enumerate_adapters(wgpu::Backends::DX12).await;
    for adapter in preferred.into_iter().chain(adapters) {
        if let Some(surface) = &surface
            && !adapter.is_surface_supported(surface)
        {
            continue;
        }
        if let Ok((device, queue)) = adapter
            .request_device(&(setup.device_descriptor)(&adapter))
            .await
        {
            let failed = Arc::new(AtomicBool::new(false));
            watch_errors(&device, data.to_owned(), failed.clone());
            return Some(Dx12 {
                setup: egui_wgpu::WgpuSetupExisting {
                    instance,
                    adapter,
                    device,
                    queue,
                }
                .into(),
                failed,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn dx12_surface_failure_runs_normal_setup_once() {
        for wrapped in [false, true] {
            let mut attempts = Vec::new();
            let created = std::cell::Cell::new(false);
            let result = super::with_fallback(
                Some("DX12"),
                |setup| {
                    attempts.push(setup);
                    if setup.is_some() {
                        let err = eframe::Error::Wgpu(
                            super::egui_wgpu::WgpuError::NoSurfaceFormatsAvailable,
                        );
                        Err(if wrapped {
                            eframe::Error::AppCreation(Box::new(err))
                        } else {
                            err
                        })
                    } else {
                        Ok(())
                    }
                },
                || {},
                &created,
            );
            assert!(result.is_ok());
            assert_eq!(attempts, [Some("DX12"), None]);
        }
    }

    #[test]
    fn either_zero_dimension_skips_surface_paint() {
        assert!(!super::drawable(0, 100));
        assert!(!super::drawable(100, 0));
        assert!(super::drawable(1, 1));
    }
}
