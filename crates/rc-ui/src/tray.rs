//! T1 tray / menu bar (plan-ui §9.5). Menu: open, pause/resume incoming, quit. Never shows the
//! OTP. Windows and macOS: tray-icon. Linux: a StatusNotifierItem over D-Bus (ksni; tray-icon's
//! Linux backend is GTK, LGPL), shown by KDE and by GNOME with the AppIndicator extension (on by
//! default on Ubuntu). No StatusNotifier host = no tray: then closing the window quits.

use crate::i18n::S;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    Open,
    ToggleIncoming,
    StopSound,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayState {
    Off,
    Ready,
    Sharing(usize),
    SharingSound(usize),
    SoundPaused(usize),
}

impl TrayState {
    pub fn of(incoming: bool, sessions: usize) -> Self {
        match (sessions, incoming) {
            (0, false) => Self::Off,
            (0, true) => Self::Ready,
            (n, _) => Self::Sharing(n),
        }
    }

    fn can_stop_sound(self) -> bool {
        matches!(self, Self::SharingSound(_) | Self::SoundPaused(_))
    }

    /// Tooltip / accessible label: the state in words, not only the icon colour.
    pub fn tooltip(self, s: &S) -> String {
        match self {
            Self::Off => format!("{} · {}", s.app_name, s.tray_off),
            Self::Ready => format!("{} · {}", s.app_name, s.tray_ready),
            Self::Sharing(n) => format!("{} · {} {n}", s.app_name, s.tray_sharing),
            Self::SharingSound(n) => format!(
                "{} · {} {n} · {}",
                s.app_name, s.tray_sharing, s.sound.sharing
            ),
            Self::SoundPaused(n) => format!(
                "{} · {} {n} · {}",
                s.app_name, s.tray_sharing, s.sound.sharing_paused
            ),
        }
    }

    /// 32×32 RGBA app mark. Shape differs too: off = outline, ready = filled, sharing = filled
    /// red with a solid screen.
    pub fn icon_rgba(self) -> Vec<u8> {
        use crate::design::LIGHT;
        let white = eframe::egui::Color32::WHITE;
        match self {
            Self::Off => mark_rgba(32, LIGHT.text_tertiary, white, true, false),
            Self::Ready => mark_rgba(32, LIGHT.accent, white, false, false),
            Self::Sharing(_) | Self::SharingSound(_) | Self::SoundPaused(_) => {
                mark_rgba(32, LIGHT.danger, white, false, true)
            }
        }
    }
}

/// The BesideDesk mark (the sidebar's monitor tile) as `n`×`n` RGBA, 4×4 supersampled.
/// `hollow`: only the tile's outline and the glyph, both in `bg`. `solid_screen`: filled screen.
pub fn mark_rgba(
    n: usize,
    bg: eframe::egui::Color32,
    fg: eframe::egui::Color32,
    hollow: bool,
    solid_screen: bool,
) -> Vec<u8> {
    // rounded rect in unit coordinates
    let rr = |x: f32, y: f32, [x0, y0, x1, y1, r]: [f32; 5]| {
        let dx = (x0 + r - x).max(x - (x1 - r)).max(0.0);
        let dy = (y0 + r - y).max(y - (y1 - r)).max(0.0);
        x >= x0 && x <= x1 && y >= y0 && y <= y1 && dx.hypot(dy) <= r
    };
    let tile = |x, y| rr(x, y, [0.03, 0.03, 0.97, 0.97, 0.24]);
    let ring = |x, y| tile(x, y) && !rr(x, y, [0.11, 0.11, 0.89, 0.89, 0.17]);
    let glyph = |x, y| {
        let screen = rr(x, y, [0.24, 0.27, 0.76, 0.62, 0.06]);
        let inner = rr(x, y, [0.31, 0.34, 0.69, 0.55, 0.02]);
        (screen && (solid_screen || !inner))
            || rr(x, y, [0.46, 0.61, 0.54, 0.71, 0.0])
            || rr(x, y, [0.35, 0.70, 0.65, 0.76, 0.025])
    };
    const SS: usize = 4;
    let mut px = vec![0u8; n * n * 4];
    for (i, p) in px.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (mut base, mut mark) = (0u32, 0u32);
        for s in 0..SS * SS {
            let x = ((i % n) as f32 + (s % SS) as f32 / SS as f32 + 0.125) / n as f32;
            let y = ((i / n) as f32 + (s / SS) as f32 / SS as f32 + 0.125) / n as f32;
            base += u32::from(if hollow { ring(x, y) } else { tile(x, y) });
            mark += u32::from(glyph(x, y) && (hollow || tile(x, y)));
        }
        let k = (SS * SS) as u32;
        let (col, a) = if hollow {
            (bg, base.max(mark))
        } else {
            let t = mark as f32 / base.max(1) as f32;
            (crate::design::lerp_color(bg, fg, t), base)
        };
        p.copy_from_slice(&[col.r(), col.g(), col.b(), (a * 255 / k) as u8]);
    }
    px
}

/// Menu item texts: open, pause (incoming on) / resume (off), quit.
pub fn menu_labels(incoming: bool, s: &S) -> [&'static str; 3] {
    let toggle = if incoming {
        s.tray_pause
    } else {
        s.tray_resume
    };
    [s.tray_open, toggle, s.tray_quit]
}

#[cfg(any(windows, target_os = "macos", test))]
#[derive(Debug, PartialEq, Eq)]
enum LeftClick {
    Open,
    Menu,
    Ignore,
}

#[cfg(any(windows, target_os = "macos", test))]
fn left_click(mac: bool, released: bool, control: bool) -> LeftClick {
    match (mac, released, control) {
        (true, false, true) => LeftClick::Menu,
        (true, false, false) | (false, true, _) => LeftClick::Open,
        _ => LeftClick::Ignore,
    }
}

#[cfg(test)]
#[test]
fn native_left_click_opens_once_and_mac_control_click_opens_the_menu() {
    assert_eq!(left_click(true, false, false), LeftClick::Open);
    assert_eq!(left_click(true, false, true), LeftClick::Menu);
    assert_eq!(left_click(true, true, false), LeftClick::Ignore);
    assert_eq!(left_click(true, true, true), LeftClick::Ignore);
    assert_eq!(left_click(false, false, false), LeftClick::Ignore);
    assert_eq!(left_click(false, true, false), LeftClick::Open);
    assert_eq!(left_click(false, true, true), LeftClick::Open);
}

#[cfg(any(windows, target_os = "macos"))]
pub use imp::Tray;

#[cfg(any(windows, target_os = "macos"))]
mod imp {
    use super::{LeftClick, TrayAction, TrayState, left_click, menu_labels};
    use crate::i18n::{self, Lang, S};
    use eframe::egui;
    use std::sync::mpsc;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    #[cfg(target_os = "macos")]
    thread_local! {
        static STATUS_ICON: std::cell::RefCell<Option<TrayIcon>> = const { std::cell::RefCell::new(None) };
    }

    #[cfg(target_os = "macos")]
    fn control_down() -> bool {
        use objc2_app_kit::{NSApplication, NSEventModifierFlags};
        objc2::MainThreadMarker::new()
            .and_then(|mtm| NSApplication::sharedApplication(mtm).currentEvent())
            .is_some_and(|event| {
                event
                    .modifierFlags()
                    .contains(NSEventModifierFlags::Control)
            })
    }

    pub struct Tray {
        icon: TrayIcon,
        open: MenuItem,
        incoming: MenuItem,
        quit: MenuItem,
        stop_sound: MenuItem,
        rx: mpsc::Receiver<TrayAction>,
        shown: Option<(TrayState, bool, Lang)>,
    }

    fn icon(st: TrayState) -> Option<Icon> {
        Icon::from_rgba(st.icon_rgba(), 32, 32).ok()
    }

    impl Tray {
        /// Must run on the UI thread after the event loop started. `None` = no tray (the window
        /// then closes the app as on Linux).
        pub fn new(ctx: &egui::Context, s: &S) -> Option<Self> {
            let [o, i, q] = menu_labels(false, s);
            let (open, incoming, quit) = (
                MenuItem::new(o, true, None),
                MenuItem::new(i, true, None),
                MenuItem::new(q, true, None),
            );
            let stop_sound = MenuItem::new(s.sound.stop, false, None);
            let menu = Menu::new();
            menu.append_items(&[
                &open,
                &incoming,
                &stop_sound,
                &PredefinedMenuItem::separator(),
                &quit,
            ])
            .ok()?;
            let icon = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false)
                .with_tooltip(TrayState::Off.tooltip(s))
                .with_icon(icon(TrayState::Off)?)
                .build()
                .ok()?;
            #[cfg(target_os = "macos")]
            STATUS_ICON.with(|status| status.replace(Some(icon.clone())));
            let ids = [
                open.id().clone(),
                incoming.id().clone(),
                stop_sound.id().clone(),
                quit.id().clone(),
            ];
            let (tx, rx) = mpsc::channel();
            // handlers run on the UI thread; repaint wakes `logic` even while the window is hidden
            let (c, t) = (ctx.clone(), tx.clone());
            MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
                let a = [
                    TrayAction::Open,
                    TrayAction::ToggleIncoming,
                    TrayAction::StopSound,
                    TrayAction::Quit,
                ];
                if let Some(i) = ids.iter().position(|id| *id == e.id) {
                    let _ = t.send(a[i]);
                    c.request_repaint();
                }
            }));
            let c = ctx.clone();
            TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state,
                    ..
                } = e
                {
                    let released = button_state == MouseButtonState::Up;
                    #[cfg(target_os = "macos")]
                    let control = !released && control_down();
                    #[cfg(windows)]
                    let control = false;
                    let action = left_click(cfg!(target_os = "macos"), released, control);
                    // tray-icon emits the down event before deciding whether to show its menu.
                    // AppKit may also deliver Control-click as a native right click.
                    #[cfg(target_os = "macos")]
                    if !released {
                        STATUS_ICON.with(|status| {
                            if let Some(icon) = status.borrow().as_ref() {
                                icon.set_show_menu_on_left_click(action == LeftClick::Menu);
                            }
                        });
                    }
                    if action == LeftClick::Open {
                        let _ = tx.send(TrayAction::Open);
                        c.request_repaint();
                    }
                }
            }));
            Some(Self {
                icon,
                open,
                incoming,
                quit,
                stop_sound,
                rx,
                shown: None,
            })
        }

        pub fn poll(&self) -> Option<TrayAction> {
            self.rx.try_recv().ok()
        }

        pub fn update(&mut self, st: TrayState, incoming: bool, lang: Lang) {
            if self.shown == Some((st, incoming, lang)) {
                return;
            }
            self.shown = Some((st, incoming, lang));
            let s = i18n::s(lang);
            let _ = self.icon.set_icon(icon(st));
            let _ = self.icon.set_tooltip(Some(st.tooltip(s)));
            let [o, i, q] = menu_labels(incoming, s);
            self.open.set_text(o);
            self.incoming.set_text(i);
            self.quit.set_text(q);
            self.stop_sound.set_text(s.sound.stop);
            self.stop_sound.set_enabled(st.can_stop_sound());
        }
    }

    impl Drop for Tray {
        fn drop(&mut self) {
            #[cfg(target_os = "macos")]
            STATUS_ICON.with(|status| status.take());
            MenuEvent::set_event_handler(None::<fn(MenuEvent)>);
            TrayIconEvent::set_event_handler(None::<fn(TrayIconEvent)>);
        }
    }
}

#[cfg(target_os = "linux")]
pub use sni::Tray;

#[cfg(target_os = "linux")]
mod sni {
    use super::{TrayAction, TrayState, menu_labels};
    use crate::i18n::{self, Lang, S};
    use eframe::egui;
    use ksni::blocking::{Handle, TrayMethods};
    use std::sync::mpsc;

    /// What the D-Bus side shows; ksni reads it from its own thread.
    struct Item {
        title: &'static str,
        tip: String,
        icon: Vec<u8>,
        labels: [&'static str; 3],
        stop_sound: Option<&'static str>,
        tx: mpsc::Sender<TrayAction>,
        ctx: egui::Context,
    }

    impl Item {
        fn send(&self, a: TrayAction) {
            let _ = self.tx.send(a);
            self.ctx.request_repaint(); // wakes `logic` while the window is hidden
        }
        fn set(&mut self, st: TrayState, incoming: bool, s: &S) {
            self.tip = st.tooltip(s);
            self.icon = argb(st.icon_rgba());
            self.labels = menu_labels(incoming, s);
            self.stop_sound = st.can_stop_sound().then_some(s.sound.stop);
        }
    }

    /// StatusNotifierItem pixmaps are ARGB32 in network byte order.
    pub(super) fn argb(mut rgba: Vec<u8>) -> Vec<u8> {
        for p in rgba.as_chunks_mut::<4>().0 {
            p.rotate_right(1);
        }
        rgba
    }

    impl ksni::Tray for Item {
        fn id(&self) -> String {
            "besidedesk".into()
        }
        fn title(&self) -> String {
            self.title.into()
        }
        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            vec![ksni::Icon {
                width: 32,
                height: 32,
                data: self.icon.clone(),
            }]
        }
        fn tool_tip(&self) -> ksni::ToolTip {
            ksni::ToolTip {
                title: self.tip.clone(),
                ..Default::default()
            }
        }
        /// Hosts that honor ItemIsMenu=false send this on a primary click.
        fn activate(&mut self, _x: i32, _y: i32) {
            self.send(TrayAction::Open);
        }
        /// Ubuntu's AppIndicator extension uses this for middle click.
        fn secondary_activate(&mut self, _x: i32, _y: i32) {
            self.send(TrayAction::Open);
        }
        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            let item = |label: &str, a: TrayAction| {
                ksni::menu::StandardItem {
                    label: label.into(),
                    activate: Box::new(move |t: &mut Self| t.send(a)),
                    ..Default::default()
                }
                .into()
            };
            let [o, i, q] = self.labels;
            let mut menu = vec![
                item(o, TrayAction::Open),
                item(i, TrayAction::ToggleIncoming),
            ];
            if let Some(label) = self.stop_sound {
                menu.push(item(label, TrayAction::StopSound));
            }
            menu.extend([ksni::MenuItem::Separator, item(q, TrayAction::Quit)]);
            menu
        }
    }

    pub struct Tray {
        handle: Handle<Item>,
        rx: mpsc::Receiver<TrayAction>,
        shown: Option<(TrayState, bool, Lang)>,
    }

    impl Tray {
        /// `None` = no D-Bus session or no StatusNotifier host: the window then closes the app.
        pub fn new(ctx: &egui::Context, s: &S) -> Option<Self> {
            let (tx, rx) = mpsc::channel();
            let mut item = Item {
                title: s.app_name,
                tip: String::new(),
                icon: Vec::new(),
                labels: [""; 3],
                stop_sound: None,
                tx,
                ctx: ctx.clone(),
            };
            item.set(TrayState::Off, false, s);
            let handle = off_runtime(|| item.spawn()).ok()?;
            Some(Self {
                handle,
                rx,
                shown: None,
            })
        }

        pub fn poll(&self) -> Option<TrayAction> {
            self.rx.try_recv().ok()
        }

        pub fn update(&mut self, st: TrayState, incoming: bool, lang: Lang) {
            if self.shown == Some((st, incoming, lang)) {
                return;
            }
            self.shown = Some((st, incoming, lang));
            let s = i18n::s(lang);
            let h = &self.handle;
            off_runtime(|| {
                h.update(|t| {
                    t.title = s.app_name;
                    t.set(st, incoming, s);
                })
            });
        }
    }

    impl Drop for Tray {
        fn drop(&mut self) {
            let h = &self.handle;
            off_runtime(|| drop(h.shutdown()));
        }
    }

    /// ksni's blocking calls `block_on` its own runtime, which panics on a thread inside a tokio
    /// runtime (the GUI's main thread is), so they run on a short-lived plain thread.
    fn off_runtime<R: Send>(f: impl FnOnce() -> R + Send) -> R {
        std::thread::scope(|sc| sc.spawn(f).join().expect("tray thread"))
    }
}

/// No tray on this platform: never constructed.
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub enum Tray {}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
impl Tray {
    pub fn new(_ctx: &eframe::egui::Context, _s: &S) -> Option<Self> {
        None
    }
    pub fn poll(&self) -> Option<TrayAction> {
        match *self {}
    }
    pub fn update(&mut self, _st: TrayState, _incoming: bool, _lang: crate::i18n::Lang) {
        match *self {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{EN, KO};

    #[cfg(target_os = "linux")]
    #[test]
    fn sni_pixmap_is_argb() {
        assert_eq!(
            sni::argb(vec![1, 2, 3, 4, 5, 6, 7, 8]),
            [4, 1, 2, 3, 8, 5, 6, 7]
        );
    }

    #[test]
    fn state_text_and_icons() {
        assert_eq!(TrayState::of(false, 0), TrayState::Off);
        assert_eq!(TrayState::of(true, 0), TrayState::Ready);
        assert_eq!(TrayState::of(false, 2), TrayState::Sharing(2));
        assert_eq!(TrayState::Sharing(1).tooltip(&EN), "BesideDesk · Sharing 1");
        assert!(!TrayState::Sharing(1).can_stop_sound());
        assert!(TrayState::SoundPaused(1).can_stop_sound());
        assert!(TrayState::SharingSound(1).can_stop_sound());
        assert_eq!(
            TrayState::SoundPaused(1).tooltip(&EN),
            "BesideDesk · Sharing 1 · Computer sound sharing paused"
        );
        assert_eq!(menu_labels(true, &KO)[1], KO.tray_pause);
        assert_eq!(
            menu_labels(false, &EN),
            [EN.tray_open, EN.tray_resume, EN.tray_quit]
        );
        let icons: Vec<_> = [TrayState::Off, TrayState::Ready, TrayState::Sharing(1)]
            .map(TrayState::icon_rgba)
            .into();
        for i in &icons {
            assert_eq!(i.len(), 32 * 32 * 4);
            assert_eq!(i[3], 0, "corner transparent");
        }
        let centre = (15 * 32 + 16) * 4; // inside the screen glyph
        assert_eq!(icons[0][centre + 3], 0, "off: outline only");
        assert_eq!(icons[1][centre + 3], 255, "ready: filled tile");
        let a = crate::design::LIGHT.accent;
        assert_eq!(
            icons[1][centre..centre + 3],
            [a.r(), a.g(), a.b()],
            "ready: empty screen"
        );
        assert_eq!(
            icons[2][centre..centre + 3],
            [255, 255, 255],
            "sharing: solid screen"
        );
        assert_ne!(icons[1], icons[2]);
    }
}
