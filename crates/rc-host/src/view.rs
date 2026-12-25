//! Media selected for one VIEW authorization. The router polls pending setup
//! alongside control messages. Dropping the future cancels the current attempt.
use rc_core::{DisplayInfo, MediaBackend, MediaError, Permissions};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct Prepared {
    pub backend: Arc<dyn MediaBackend>,
    pub displays: Vec<DisplayInfo>,
    pub permissions: Permissions,
}

pub(crate) struct View {
    pub backend: Arc<dyn MediaBackend>,
    pub displays: Vec<DisplayInfo>,
    pub pending: Option<Pin<Box<dyn Future<Output = Option<Prepared>> + Send>>>,
}

impl View {
    pub fn new(base: Arc<dyn MediaBackend>) -> Self {
        Self {
            backend: base,
            displays: Vec::new(),
            pending: None,
        }
    }

    pub async fn prepare(
        base: &Arc<dyn MediaBackend>,
        p: Permissions,
        initial: bool,
    ) -> Result<Prepared, MediaError> {
        let backend = match base.authorized_view().await {
            Ok(Some(backend)) => backend,
            Ok(None) => base.clone(),
            Err(MediaError::DisplayInventory(_)) if initial => base.clone(),
            Err(e) => return Err(e),
        };
        let displays = match backend.displays().await {
            Ok(d) => d,
            Err(MediaError::NoDisplay(_)) => Vec::new(),
            Err(e) => {
                if !Arc::ptr_eq(&backend, base) {
                    backend.session_end().await;
                }
                return Err(e);
            }
        };
        let permissions = crate::session::input_check(&*backend, p).await;
        Ok(Prepared {
            backend,
            displays,
            permissions,
        })
    }

    pub fn install(&mut self, ready: Prepared) -> Permissions {
        self.pending = None;
        self.backend = ready.backend;
        self.displays = ready.displays;
        ready.permissions
    }

    pub fn provision(&mut self, base: Arc<dyn MediaBackend>, p: Permissions, mut delay: bool) {
        self.pending = Some(Box::pin(async move {
            loop {
                if delay {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                match Self::prepare(&base, p, !delay).await {
                    Ok(ready) => return Some(ready),
                    Err(MediaError::PermissionDenied(_)) => return None,
                    Err(_) => delay = true,
                }
            }
        }));
    }

    pub async fn end(&mut self, base: &Arc<dyn MediaBackend>) {
        self.pending = None;
        self.displays.clear();
        if !Arc::ptr_eq(&self.backend, base) {
            let old = std::mem::replace(&mut self.backend, base.clone());
            let _ = old.release_all().await;
            old.session_end().await;
        }
    }
}
