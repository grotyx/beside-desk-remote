# Sharing a computer that has no monitor

If the host has no screen to share, the session still connects. The viewer shows "No display is connected to the remote computer", the host's Home
shows a warning, and the host checks again every 2 seconds. As soon as a screen exists, the
picture appears on its own. To get a screen without a monitor, pick one of the options below.

**Every OS: an HDMI or DisplayPort dummy plug.** The OS sees a real monitor. A dummy plug works without additional software.

## Windows: virtual display

The BesideDesk installer (MSI) installs one: the
[Virtual Display Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver) 25.7.23
(MIT license, IddCx driver, signed through SignPath Foundation), unmodified. BesideDesk does not
make this driver; it ships the project's signed package. There is nothing to click:

- **A monitor is connected**: the virtual display stays off, so the mouse cannot wander onto a
  screen nobody sees.
- **No monitor is connected**: the BesideDesk service turns it on within about 10 seconds. Windows
  then has one 1920×1080 60 Hz screen (the driver's `C:\VirtualDisplayDriver\vdd_settings.xml`;
  resolutions and the monitor count are set there; the installer creates that folder so that
  only administrators can change it) and BesideDesk shares it.
- **A monitor comes back**: the virtual display turns off again, but never during a session of the
  service; it waits until that session ends.

Settings → Display shows whether it is installed. If it says "Not installed", run the BesideDesk
installer again (it repairs the installation); the installer's log and
`C:\Windows\System32\config\systemprofile\AppData\Roaming\BesideDesk\service\data\service.log`
say why it failed. Uninstalling BesideDesk removes the virtual display and its driver;
`C:\VirtualDisplayDriver` (your settings) stays.

To install without a prompt, Windows has to trust the driver's publisher. For the few seconds of
the install, the installer adds the signer certificate of the driver's catalog (SignPath
Foundation) to the computer's Trusted Publishers and removes it right after, whether the install
worked or not. While it is there, other drivers signed with that same certificate would also
install without asking.

## Linux

The host captures the X server named by `DISPLAY` (24-bit colour). Without a monitor, start one
that needs none.

**GNOME on Wayland (0.1.16+, automatic):** log in to the "Ubuntu" (Wayland) session. When an
authorized viewer connects and GNOME reports no monitor, the host asks Mutter for a 1920x1080
virtual monitor (`org.gnome.Mutter.ScreenCast` `RecordVirtual`, as TeamViewer does), streams it
and removes it when the session ends or VIEW is withdrawn. Control works only while that virtual
monitor is the only output; if a monitor appears, input is withdrawn and the viewer is told. It
needs a logged-in session (after a reboot someone must log in, or GDM autologin must be on) and
a package built with Wayland support. With a monitor attached the normal portal capture is used.

**NVIDIA fake monitor (X11):** `ConnectedMonitor` + `CustomEDID` in
`/etc/X11/xorg.conf.d/` makes the driver report a monitor that is not there. It is read only
when X starts, and a real monitor on another port stays dark while it is set.

**Xvfb** (simplest; no GPU):

```
sudo apt install xvfb xfce4          # any desktop to look at
Xvfb :5 -screen 0 1920x1080x24 &
DISPLAY=:5 startxfce4 &
XDG_SESSION_TYPE=x11 DISPLAY=:5 besidedesk host
```

`XDG_SESSION_TYPE=x11` matters when you start it from a Wayland session's terminal: otherwise
BesideDesk uses the Wayland portal instead of `:5`.

**Xorg dummy driver** (`xserver-xorg-video-dummy`): a real Xorg with a fake monitor. Start it
with its own config (for example `Xorg :5 -config dummy.conf`, which normally needs root or the
display manager) and run the host with `DISPLAY=:5` as above. Do not put the dummy config in
`/etc/X11/xorg.conf.d/` on a computer that sometimes has a monitor: it replaces the real one.

**GNOME**: GNOME's own remote desktop has a headless mode
(`grdctl --headless …`, `systemctl --user enable --now gnome-remote-desktop-headless.service`)
that runs a separate session for RDP/VNC clients; see
[its configuration guide](https://gitlab.gnome.org/GNOME/gnome-remote-desktop/-/blob/main/docs/configuration.md).
This is an alternative to BesideDesk, not a screen for it.

## macOS

On an awake Mac with a user logged in, BesideDesk checks for online displays when a viewer is
authorized. If two checks two seconds apart find none, it tries to create a temporary display
named **BesideDesk** at 1920×1080, 60 Hz. Allow **Screen Recording** (called **Screen & System
Audio Recording** on newer macOS versions) in System Settings first.

If another display comes online, the current picture stays available and BesideDesk withdraws
remote control. The viewer can still choose a display. When only the temporary display is online
again, the viewer can request control. BesideDesk removes the display when viewing stops.

**Settings → Remote access → Display** shows when the temporary display is active. The switch
**Create a temporary display when headless** is on by default and can be changed between sessions.
The display relies on a private macOS API. If macOS cannot create or share it, the viewer gets the
usual no-display notice. Use a dummy plug if this happens, or if macOS continues to report an online
display that it cannot share. A sleeping or logged-out Mac cannot be reached this way. Closing a
MacBook lid can put it to sleep even on AC power.
