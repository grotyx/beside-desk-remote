//! Manual integration test for a private headless GNOME Wayland session.
//! The GTK fixture turns green only after a center click followed by an A key.
#![cfg(all(target_os = "linux", feature = "wayland"))]

use rc::{HostOpts, ViewOpts};
use rc_core::{
    ConsentDecision, HostCommand, InputEvent, MouseButton, Permissions, ViewerCommand, ViewerEvent,
    ViewerHandle,
};
use rc_store::Paths;
use rc_testkit::AutoConsent;
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;
use zeroize::Zeroizing;

struct Window(Child);

impl Drop for Window {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn await_color(viewer: &mut ViewerHandle, red: bool) {
    timeout(Duration::from_secs(10), async {
        loop {
            viewer.frames.changed().await.unwrap();
            let frame = viewer.frames.borrow_and_update().clone().unwrap();
            assert_eq!((frame.width, frame.height), (1920, 1080));
            assert_eq!(frame.format, rc_core::PixelFormat::I420);
            let center_v = frame.offsets[2] + frame.height / 4 * frame.strides[2] + frame.width / 4;
            let v = frame.data[center_v as usize];
            if (red && v > 210) || (!red && v < 65) {
                break;
            }
        }
    })
    .await
    .expect("fixture color in decoded video");
}

// An independent Mutter session owns the second screen and moves local focus onto it.
// The click followed by C witnesses the destination before the viewer attempts input.
const SECOND_OUTPUT: &str = r#"
import sys
from pathlib import Path
import gi
gi.require_version('Gst', '1.0')
gi.require_version('Gtk', '3.0')
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gio, GLib, Gst, Gtk

Gst.init(None)
markers = Path(sys.argv[1])
bus = Gio.bus_get_sync(Gio.BusType.SESSION)
rd = 'org.gnome.Mutter.RemoteDesktop'
sc = 'org.gnome.Mutter.ScreenCast'
def call(dest, path, iface, method, args=None):
    return bus.call_sync(dest, path, iface, method, args, None, Gio.DBusCallFlags.NONE, 2000).unpack()
master, = call(rd, '/org/gnome/Mutter/RemoteDesktop', rd, 'CreateSession')
session_id, = call(rd, master, 'org.freedesktop.DBus.Properties', 'Get',
                   GLib.Variant('(ss)', (rd+'.Session', 'SessionId')))
def props(**values):
    return GLib.Variant('(a{sv})', (values,))
session, = call(sc, '/org/gnome/Mutter/ScreenCast', sc, 'CreateSession',
                props(**{'remote-desktop-session-id': GLib.Variant('s', session_id)}))
stream, = call(sc, session, sc+'.Session', 'RecordVirtual', props())
pipeline = None
def added(bus, sender, path, iface, signal, args):
    global pipeline
    node, = args.unpack()
    pipeline = Gst.parse_launch(f'pipewiresrc path={node} ! video/x-raw,width=800,height=600,format=BGRx ! fakesink')
    pipeline.set_state(Gst.State.PLAYING)
bus.signal_subscribe(sc, sc+'.Stream', 'PipeWireStreamAdded', stream, None, Gio.DBusSignalFlags.NONE, added)
call(rd, master, rd+'.Session', 'Start')

window = Gtk.Window()
window.add_events(Gdk.EventMask.BUTTON_PRESS_MASK | Gdk.EventMask.KEY_PRESS_MASK)
def click(widget, event):
    if (markers/'focused').exists():
        (markers/'escaped').touch()
    elif abs(event.x-400) < 8 and abs(event.y-300) < 8:
        (markers/'clicked').touch()
def key(widget, event):
    if event.keyval == Gdk.KEY_c and (markers/'clicked').exists():
        (markers/'focused').touch()
    if event.keyval in (Gdk.KEY_b, Gdk.KEY_B):
        (markers/'escaped').touch()
window.connect('button-press-event', click)
window.connect('key-press-event', key)

def focus_other():
    if (markers/"focused").exists(): return False
    def notify(method, sig, args):
        call(rd, master, rd+'.Session', method, GLib.Variant(sig, args))
    for down in (True, False): notify("NotifyKeyboardKeycode", "(ub)", (1, down))
    notify('NotifyPointerMotionAbsolute', '(sdd)', (stream, 400., 300.))
    for down in (True, False):
        notify('NotifyPointerButton', '(ib)', (272, down))
    for down in (True, False):
        notify('NotifyKeyboardKeycode', '(ub)', (46, down))
    return True
def show():
    display = Gdk.Display.get_default()
    for i in range(display.get_n_monitors()):
        if display.get_monitor(i).get_geometry().width == 800:
            window.fullscreen_on_monitor(Gdk.Screen.get_default(), i)
            window.show_all()
            window.present()
            GLib.timeout_add(900, focus_other)
            return False
    return True
GLib.timeout_add(50, show)
Gtk.main()
"#;

async fn await_inventory(sizes: &[&str]) {
    let mut cmd = Command::new("python3");
    cmd.arg("-c").arg(r#"
import sys, time
from gi.repository import Gio
bus = Gio.bus_get_sync(Gio.BusType.SESSION)
iface = 'org.gnome.Mutter.DisplayConfig'
deadline = time.monotonic() + 8
want = sorted(sys.argv[1:])
while True:
    _, monitors, logical, _ = bus.call_sync(iface, '/org/gnome/Mutter/DisplayConfig', iface,
        'GetCurrentState', None, None, Gio.DBusCallFlags.NONE, 2000).unpack()
    actual = sorted(f'{m[1]}x{m[2]}' for _, modes, _ in monitors for m in modes if m[-1].get('is-current'))
    if actual == want and len(logical) == len(monitors) == len(want):
        break
    assert time.monotonic() < deadline, (want, actual, len(monitors), len(logical))
    time.sleep(.05)
"#).args(sizes);
    assert!(tokio::task::spawn_blocking(move || cmd.status())
        .await
        .unwrap()
        .unwrap()
        .success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "private headless Mutter, PipeWire session manager and python3-gi with GTK 3"]
async fn capture_and_control_private_virtual_monitor() {
    assert_eq!(std::env::var("RC_PRIVATE_MUTTER_TEST").as_deref(), Ok("1"));
    let host_dir = tempfile::tempdir().unwrap();
    let consent = AutoConsent(ConsentDecision::Grant {
        permissions: Permissions::VIEW | Permissions::INPUT | Permissions::FILE_HOST_TO_VIEWER,
        remember: false,
    });
    let opts = HostOpts {
        quic_port: 0,
        probe_port: 0,
        bind_ips: vec!["127.0.0.1".parse().unwrap()],
        label: "virtual host".into(),
        incoming: true,
        lan: false,
    };
    let host = rc::start_host(
        &Paths::at(host_dir.path()),
        opts,
        rc::local_media(),
        Arc::new(consent),
    )
    .await
    .unwrap();
    let mut st = host.handle.status.clone();
    let s = st.wait_for(|s| s.otp.is_some()).await.unwrap();
    let (addr, otp) = (
        s.listen_addrs[0].to_string(),
        s.otp.as_ref().unwrap().code.clone(),
    );
    let generation = s.otp.as_ref().unwrap().generation;
    drop(s);

    let vdir = tempfile::tempdir().unwrap();
    let (mut h, side) = rc_core::viewer_channels();
    let vpaths = Paths::at(vdir.path());
    let vopts = ViewOpts {
        target: addr.clone(),
        expected_host: Some(host.endpoint.device_id()),
        want: Permissions::VIEW | Permissions::INPUT | Permissions::FILE_HOST_TO_VIEWER,
        label: "virtual viewer".into(),
        unattended: false,
        tailnet_rule_only: false,
        desktop_sound: false,
        clip_send_off: false,
        clip_recv_off: false,
    };
    tokio::spawn(
        async move { rc::view(&vpaths, vopts, Zeroizing::new(otp.to_string()), side).await },
    );

    let (session, display) = timeout(Duration::from_secs(15), async {
        loop {
            match h.events.recv().await.unwrap() {
                ViewerEvent::Granted {
                    session,
                    active,
                    displays,
                    permissions,
                    ..
                } => {
                    assert_eq!(displays.len(), 1);
                    assert_eq!(active, displays[0].id);
                    assert!(permissions.contains(Permissions::INPUT));
                    break (session, active);
                }
                ViewerEvent::Closed(why) => panic!("closed before grant: {why:?}"),
                _ => {}
            }
        }
    })
    .await
    .unwrap();
    let _window = Window(
        Command::new("python3")
            .arg("-c")
            .arg(
                r#"
import gi
gi.require_version('Gtk', '3.0')
from gi.repository import Gtk, Gdk

window = Gtk.Window()
window.set_decorated(False)
window.add_events(Gdk.EventMask.BUTTON_PRESS_MASK | Gdk.EventMask.KEY_PRESS_MASK)
clicked = False
style = Gtk.CssProvider()
style.load_from_data(b"window { background: #ff0000; } window.success { background: #00ff00; }")
window.get_style_context().add_provider(style, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
def click(widget, event):
    global clicked
    clicked = abs(event.x - 960) < 8 and abs(event.y - 540) < 8
def key(widget, event):
    if clicked and event.keyval == Gdk.KEY_a:
        widget.get_style_context().add_class('success')
window.connect('button-press-event', click)
window.connect('key-press-event', key)
window.fullscreen()
window.show_all()
window.present()
Gtk.main()
"#,
            )
            .env("GDK_BACKEND", "wayland")
            .spawn()
            .unwrap(),
    );
    await_color(&mut h, true).await;
    // A new GNOME login may start in the overview. Dismiss it as a viewer would.
    for down in [true, false] {
        h.input
            .send(InputEvent::Key { usage: 0x29, down })
            .await
            .unwrap();
    }
    // Allow the newly mapped window to finish its focus transition.
    tokio::time::sleep(Duration::from_millis(700)).await;
    h.input
        .send(InputEvent::PointerAbs {
            display,
            x: 32768,
            y: 32768,
        })
        .await
        .unwrap();
    for down in [true, false] {
        h.input
            .send(InputEvent::Button {
                button: MouseButton::Left,
                down,
            })
            .await
            .unwrap();
    }
    for down in [true, false] {
        h.input
            .send(InputEvent::Key { usage: 4, down })
            .await
            .unwrap();
    }
    await_color(&mut h, false).await;
    let markers = tempfile::tempdir().unwrap();
    let second = Window(
        Command::new("python3")
            .args(["-c", SECOND_OUTPUT])
            .arg(markers.path())
            .env("GDK_BACKEND", "wayland")
            .spawn()
            .unwrap(),
    );
    await_inventory(&["1920x1080", "800x600"]).await;
    timeout(Duration::from_secs(8), async {
        while !markers.path().join("focused").exists() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("local click and C key reached the second monitor");
    for down in [true, false] {
        h.input
            .send(InputEvent::Key { usage: 5, down })
            .await
            .unwrap();
        h.input
            .send(InputEvent::Button {
                button: MouseButton::Left,
                down,
            })
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !markers.path().join("escaped").exists(),
        "viewer input reached the second monitor"
    );

    timeout(Duration::from_secs(6), async {
        let mut revoked = false;
        loop {
            match h.events.recv().await.expect("viewer open") {
                ViewerEvent::PermissionsChanged(p) => {
                    revoked = !p.contains(Permissions::INPUT) && p.contains(Permissions::VIEW);
                }
                ViewerEvent::HostNotice { text, .. } if text.contains("shared output changed") => {
                    assert!(revoked, "permission change precedes explanation");
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("viewer informed of suspended control");
    let file = Permissions::FILE_HOST_TO_VIEWER;
    host.handle
        .commands
        .send(HostCommand::ReducePermissions {
            session,
            keep: file,
        })
        .await
        .unwrap();
    timeout(
        Duration::from_secs(8),
        st.wait_for(|s| {
            s.sessions
                .iter()
                .any(|v| v.id == session && v.permissions == file)
        }),
    )
    .await
    .unwrap()
    .unwrap();
    await_inventory(&["800x600"]).await;
    drop(second);
    await_inventory(&[]).await;
    h.commands
        .send(ViewerCommand::RequestPermissions(Permissions::VIEW | file))
        .await
        .unwrap();
    await_inventory(&["1920x1080"]).await;
    h.commands.send(ViewerCommand::Close).await.unwrap();
    timeout(
        Duration::from_secs(10),
        st.wait_for(|s| s.sessions.is_empty()),
    )
    .await
    .unwrap()
    .unwrap();
    await_inventory(&[]).await;

    host.handle
        .commands
        .send(HostCommand::RotateOtp)
        .await
        .unwrap();
    let otp = timeout(
        Duration::from_secs(5),
        st.wait_for(|s| s.otp.as_ref().is_some_and(|v| v.generation > generation)),
    )
    .await
    .unwrap()
    .unwrap()
    .otp
    .as_ref()
    .unwrap()
    .code
    .clone();
    let mut abrupt = Window(
        Command::new(env!("CARGO_BIN_EXE_besidedesk"))
            .args([
                "view",
                &addr,
                "--headless",
                "--view-only",
                "--profile",
                "mutter-abrupt",
            ])
            .env("XDG_DATA_HOME", vdir.path())
            .env("XDG_CONFIG_HOME", vdir.path())
            .env("RC_KEYSTORE", "off")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    writeln!(abrupt.0.stdin.as_mut().unwrap(), "{}", otp.as_str()).unwrap();
    timeout(
        Duration::from_secs(15),
        st.wait_for(|s| {
            s.sessions.iter().any(|v| {
                v.permissions.contains(Permissions::VIEW)
                    && !v.permissions.contains(Permissions::INPUT)
            })
        }),
    )
    .await
    .expect("view-only grant")
    .unwrap();
    await_inventory(&["1920x1080"]).await;
    drop(abrupt); // SIGKILL omits the viewer's graceful protocol shutdown.
    timeout(
        Duration::from_secs(15),
        st.wait_for(|s| s.sessions.is_empty()),
    )
    .await
    .unwrap()
    .unwrap();
    await_inventory(&[]).await;
    assert!(!host.task.is_finished());
    host.shutdown().await;
}
