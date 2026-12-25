//! Capture and input scoped to an authorized macOS view.
use rc_core::{MediaBackend, MediaError};
use rc_host::LocalMedia;
use std::sync::Arc;

pub(super) async fn authorized_view(
    paths: Option<rc_store::Paths>,
) -> Result<Option<Arc<dyn MediaBackend>>, MediaError> {
    let enabled = match paths {
        Some(paths) => tokio::task::spawn_blocking(move || {
            rc_store::load_config(&paths).is_ok_and(|cfg| cfg.mac_virtual_display)
        })
        .await
        .unwrap_or(false),
        None => true,
    };
    if !enabled {
        return Ok(None);
    }
    let view = Arc::new(rc_capture::MacView::prepare().await);
    let media = LocalMedia::new(
        Box::new(view.capture_factory()),
        Box::new(rc_codec::make_encoder),
        Box::new(rc_input::default_injector),
    )
    .with_input_check(view.input_check())
    .with_stable_display(view.stable_display())
    .with_session_end(move || {
        let view = view.clone();
        async move { view.stop().await }
    });
    Ok(Some(Arc::new(media)))
}
