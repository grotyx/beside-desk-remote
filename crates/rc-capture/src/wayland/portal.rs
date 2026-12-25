//! xdg-desktop-portal session: RemoteDesktop (keyboard + pointer) with ScreenCast sources in one
//! dialog, or ScreenCast alone (view only) when the portal has no usable RemoteDesktop.
use super::{displays, load_token, save_token};
use ashpd::desktop::remote_desktop::{
    ConnectToEISOptions, DeviceType, RemoteDesktop, SelectDevicesOptions, StartOptions,
};
use ashpd::desktop::screencast::{
    CursorMode, OpenPipeWireRemoteOptions, Screencast, SelectSourcesOptions, SourceType,
    StartCastOptions, Stream,
};
use ashpd::desktop::{CreateSessionOptions, PersistMode, ResponseError, Session};
use ashpd::zbus::block_on;
use rc_core::{DisplayInfo, MediaError};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

enum Kind {
    Control(RemoteDesktop, Session<RemoteDesktop>),
    View(Session<Screencast>),
}

pub(crate) struct Portal {
    cast: Screencast,
    kind: Kind,
    /// (PipeWire node id, display) per usable stream
    pub(crate) streams: Vec<(u32, DisplayInfo)>,
    /// keyboard and pointer granted in the dialog
    input: bool,
    /// the cursor comes as PipeWire metadata (not in the frames)
    pub(crate) cursor_meta: bool,
    dead: AtomicBool,
}

fn err(what: &'static str) -> impl Fn(ashpd::Error) -> MediaError {
    move |e| match e {
        ashpd::Error::Response(ResponseError::Cancelled) => {
            MediaError::PermissionDenied("screen sharing was declined in the system dialog".into())
        }
        e => MediaError::Unavailable(format!("portal {what}: {e}")),
    }
}

const CONTROL: DeviceType = DeviceType::KEYBOARD.union(DeviceType::POINTER);

impl Portal {
    /// Shows the system dialog unless `token_file` holds a token the portal still honours.
    pub(crate) fn open(token_file: Option<&Path>) -> Result<Self, MediaError> {
        block_on(Self::open_async(token_file))
    }

    async fn open_async(token_file: Option<&Path>) -> Result<Self, MediaError> {
        let token = token_file.and_then(load_token);
        let cast = Screencast::new().await.map_err(err("ScreenCast"))?;
        // metadata feeds the cursor stream; embedded (in the frames) is the fallback
        let cursor = match cast.available_cursor_modes().await {
            Ok(m) if m.contains(CursorMode::METADATA) => CursorMode::METADATA,
            Ok(m) if m.contains(CursorMode::EMBEDDED) => CursorMode::EMBEDDED,
            _ => CursorMode::HIDDEN,
        };
        let sources = SelectSourcesOptions::default()
            .set_cursor_mode(cursor)
            .set_sources(SourceType::MONITOR)
            .set_multiple(true);
        // ConnectToEIS is RemoteDesktop v2; v1-only portals (Notify* calls) count as view only.
        // shortcut: no Notify* fallback; add it if a supported desktop ships portal v1 only.
        let control = match RemoteDesktop::new().await {
            Ok(rd) if rd.version() >= 2 => match rd.available_device_types().await {
                Ok(t) if t.contains(CONTROL) => Some(rd),
                _ => None,
            },
            _ => None,
        };
        let (kind, streams, new_token, input) = match control {
            Some(rd) => {
                let s = rd
                    .create_session(CreateSessionOptions::default())
                    .await
                    .map_err(err("CreateSession"))?;
                let devices = SelectDevicesOptions::default()
                    .set_devices(CONTROL)
                    .set_persist_mode(PersistMode::ExplicitlyRevoked)
                    .set_restore_token(token.as_deref());
                rd.select_devices(&s, devices)
                    .await
                    .map_err(err("SelectDevices"))?;
                cast.select_sources(&s, sources)
                    .await
                    .map_err(err("SelectSources"))?;
                let r = rd
                    .start(&s, None, StartOptions::default())
                    .await
                    .and_then(|r| r.response())
                    .map_err(err("Start"))?;
                let input = r.devices().contains(CONTROL);
                let (streams, t) = (r.streams().to_vec(), r.restore_token().map(str::to_owned));
                (Kind::Control(rd, s), streams, t, input)
            }
            None => {
                let s = cast
                    .create_session(CreateSessionOptions::default())
                    .await
                    .map_err(err("CreateSession"))?;
                let sources = sources
                    .set_persist_mode(PersistMode::ExplicitlyRevoked)
                    .set_restore_token(token.as_deref());
                cast.select_sources(&s, sources)
                    .await
                    .map_err(err("SelectSources"))?;
                let r = cast
                    .start(&s, None, StartCastOptions::default())
                    .await
                    .and_then(|r| r.response())
                    .map_err(err("Start"))?;
                let (streams, t) = (r.streams().to_vec(), r.restore_token().map(str::to_owned));
                (Kind::View(s), streams, t, false)
            }
        };
        if let (Some(f), Some(t)) = (token_file, new_token) {
            let _ = save_token(f, &t); // a lost token only means the dialog shows next time
        }
        let geo: Vec<_> = streams.iter().map(|s| (s.position(), s.size())).collect();
        let streams = displays(&geo)
            .into_iter()
            .map(|(i, d)| (Stream::pipe_wire_node_id(&streams[i]), d))
            .collect::<Vec<_>>();
        let me = Self {
            cast,
            kind,
            streams,
            input,
            cursor_meta: cursor == CursorMode::METADATA,
            dead: AtomicBool::new(false),
        };
        if me.streams.is_empty() {
            return Err(MediaError::NoDisplay("the portal shared no monitor".into()));
        }
        Ok(me)
    }

    pub(crate) fn pipewire(&self) -> Result<OwnedFd, MediaError> {
        let o = OpenPipeWireRemoteOptions::default();
        let r = match &self.kind {
            Kind::Control(_, s) => block_on(self.cast.open_pipe_wire_remote(s, o)),
            Kind::View(s) => block_on(self.cast.open_pipe_wire_remote(s, o)),
        };
        r.map_err(err("OpenPipeWireRemote"))
    }

    /// The EIS socket, or Unavailable when this session is view only.
    pub(crate) fn eis(&self) -> Result<OwnedFd, MediaError> {
        match &self.kind {
            Kind::Control(rd, s) if self.input => {
                block_on(rd.connect_to_eis(s, ConnectToEISOptions::default()))
                    .map_err(err("ConnectToEIS"))
            }
            _ => Err(MediaError::Unavailable(
                "view only: the desktop did not grant keyboard and pointer control".into(),
            )),
        }
    }

    pub(crate) fn dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    /// A stream ended (sharing stopped from the shell, monitor gone): open a new session next time.
    pub(crate) fn kill(&self) {
        self.dead.store(true, Ordering::Relaxed);
    }
}

impl Drop for Portal {
    fn drop(&mut self) {
        let _ = match &self.kind {
            Kind::Control(_, s) => block_on(s.close()),
            Kind::View(s) => block_on(s.close()),
        };
    }
}
