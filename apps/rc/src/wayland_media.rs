//! Capture and input factories for one authorized GNOME view session.
use rc_capture::VirtualOutput;
use rc_core::{InputError, MediaBackend, MediaError};
use rc_host::LocalMedia;
use std::sync::Arc;

// The input factory can still be finishing an EIS handshake on a blocking thread
// when its caller is cancelled. End the authorization independently of those clones.
struct Lease(Arc<VirtualOutput>);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.request_stop();
    }
}

pub(super) async fn authorized_view() -> Result<Option<Arc<dyn MediaBackend>>, MediaError> {
    let Some(output) = VirtualOutput::for_authorized_view().await? else {
        return Ok(None);
    };
    let capture = output.clone();
    let input = output.clone();
    let lease = Lease(output);
    let media = LocalMedia::new(
        Box::new(move || Ok(capture.capturer())),
        Box::new(rc_codec::make_encoder),
        Box::new(move || {
            let (fd, mapping) = input
                .eis()
                .map_err(|e| InputError::Unavailable(e.to_string()))?;
            rc_input::mapped_eis_injector(fd, mapping, input.input_gate())
        }),
    )
    .with_input_gate(lease.0.input_gate())
    .with_session_end(move || {
        let output = lease.0.clone();
        async move {
            output.stop().await;
        }
    });
    Ok(Some(Arc::new(media)))
}
