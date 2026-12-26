# BesideDesk user manual

This guide is for new BesideDesk users on Windows, macOS, and Linux.
It uses the labels from the English interface.

## Contents

1. [Introduction](#1-introduction)
2. [Installation](#2-installation)
3. [First launch](#3-first-launch)
4. [Connect to another computer](#4-connect-to-another-computer)
5. [Share this computer](#5-share-this-computer)
6. [Use the remote screen](#6-use-the-remote-screen)
7. [Remembered devices and unattended access](#7-remembered-devices-and-unattended-access)
8. [Choose a way to connect](#8-choose-a-way-to-connect)
9. [Computers without a monitor](#9-computers-without-a-monitor)
10. [Settings](#10-settings)
11. [Troubleshooting](#11-troubleshooting)
12. [Command line](#12-command-line)

---

## 1. Introduction

BesideDesk is a remote desktop app. You can see and control another computer with your keyboard and mouse.

- **Connect to another computer** opens its screen on your computer.
- **Share this computer** lets someone see your screen.

You can share the clipboard and computer sound, transfer files, and switch between monitors. Published builds use VP9.

### Security summary

- BesideDesk uses QUIC with TLS 1.3 and password-based authentication. Screen data and input stay encrypted through a relay.
- A first connection normally needs the **8-digit one-time password** shown on the host. It expires after five minutes.
- Sessions that use this password also need approval from the person sharing the screen. They choose which permissions to grant.
- The host shows a banner during sharing. The person at the host can stop control or disconnect at any time.
- Computers connect directly by default, without an external server.

> Keep the password private. If an unexpected caller asks you to install an app or send money, do not share your screen.

---

## 2. Installation

Get installers from the [download page](https://github.com/grotyx/beside-desk-remote/releases).

### Windows

1. Open `BesideDesk-<VERSION>-x64.msi`.
2. If User Account Control (UAC) prompts you, select **Yes**. The app installs for the whole computer.
3. Open **BesideDesk** from the Start menu.

The installer adds the following components.

- `C:\Program Files\BesideDesk\besidedesk.exe`
- The virtual display driver for computers without monitors ([chapter 9](#9-computers-without-a-monitor)).
- The sign-in screen service for the lock screen and UAC. The installer registers it. It opens no ports until an administrator sets it up ([chapter 7](#windows-lock-screen-sign-in-screen-and-uac)).

A newer MSI replaces the previous version. To uninstall, open **Settings → Apps** in Windows.
Uninstalling leaves the user settings in `%APPDATA%\BesideDesk`.

### macOS

macOS installers are not published yet. See [Build from source](build.md) and [Packaging](packaging.md) to make your own app. macOS 12.3 or later is required.

1. If you created a `BesideDesk.dmg`, open it first. Drag `BesideDesk.app` to **Applications**.
2. Open the app. macOS may warn that the developer cannot be verified.
3. If macOS blocks a copy you built, open **System Settings → Privacy & Security** and select **Open Anyway**.

#### macOS permissions for sharing

A Mac that shares its screen needs two permissions. If they are missing, Home shows “Allow BesideDesk in Privacy & Security › Screen Recording and Accessibility, then reopen it”.

1. Open **System Settings → Privacy & Security → Screen Recording**. On macOS 15 or later, select **Screen & System Audio Recording**.
2. Turn on BesideDesk. If it is missing from the list, select **+** and add `/Applications/BesideDesk.app`.
3. In **Accessibility**, add and enable BesideDesk the same way.
4. Quit and reopen BesideDesk to apply the screen recording permission.

macOS can prompt for permission when someone first connects. If you run `besidedesk host` in a terminal, macOS may ask for permission for the terminal app.

On macOS 15 or later, allow local network access if prompted. LAN connections need it.

### Linux

Install the `.deb` on Debian or Ubuntu.

```
sudo apt install ./besidedesk_<VERSION>_amd64.deb
```

On Fedora or openSUSE, use an `.rpm` package if available, or [build one](packaging.md). On Fedora, for example, run `sudo dnf install ./besidedesk-<VERSION>-1.x86_64.rpm`.

Open **BesideDesk** from the app menu or run `besidedesk` in a terminal.

- The default packages can share an X11 or Wayland screen. On Wayland, accept the system prompt when sharing starts. The host needs `xdg-desktop-portal` and `pipewire`. The viewer works on X11 and Wayland.
- Packages built with `--no-wayland` share X11 screens only.
- To remove the Debian package, run `sudo apt remove besidedesk`. This leaves `~/.config/besidedesk` and `~/.local/share/besidedesk`.
- Tailscale is recommended for connections between networks ([chapter 8](#8-choose-a-way-to-connect)).

### Firewall access

The computer receiving connections uses two UDP ports.

| Port | Settings label | Default |
|:--|:--|:--|
| Session traffic | **Connection port** | UDP 47810 |
| Connection probes | **Probe port** | UDP 47809 |

- **Windows**. If Windows Firewall asks, allow BesideDesk on the network you plan to use.
- **Linux with ufw**. Run `sudo ufw allow 47809:47810/udp` where incoming LAN connections need a firewall rule.
- **macOS**. If the firewall is on, allow incoming connections for BesideDesk.

If you change the ports, use those numbers in your firewall rules. Connecting through Tailscale usually needs no extra rules.

### Automatic updates

BesideDesk checks for updates 30 seconds after launch and about every six hours after that.
On supported installations, turn off automatic installation under **Settings → General → Automatic updates**.
BesideDesk verifies the release manifest signature and checks the download against the signed size and hash.
It will not downgrade. A failed check retries later without a notification.

| Installation | How updates work |
|:--|:--|
| Windows (MSI) | The BesideDesk service downloads and installs the MSI when no sessions or viewer windows are open. The app window closes for installation and reopens minimized. |
| Linux (`.deb`) | `besidedesk-update.timer` runs as root two minutes after boot and then every six hours. It installs with `apt-get`. The app restarts after all sessions and viewer windows close. |
| macOS, Linux `.rpm`, or a manually copied executable | **Update now** opens the download page. Install the new version yourself. |

Under **Settings → General**, the **Version** section shows the last check result. Use **Check now** to check again. On supported installations, select **Update now** to install an available update. BesideDesk shows a notification the first time it opens after updating.

To check from a terminal, run `besidedesk update check`.

On Windows, administrators can read `C:\Windows\System32\config\systemprofile\AppData\Roaming\BesideDesk\service\data\service.log`. On Linux, run `journalctl -u besidedesk-update`.

---

## 3. First launch

### Change the language

BesideDesk opens in English by default.

1. Select **Settings** in the sidebar.
2. Open **General → Language** and select your language. The change takes effect immediately.

### Main window

The sidebar has four sections. In a narrow window they appear in a row across the top.

| Section | What it does |
|:--|:--|
| **Home** | Shows sharing status and lets you connect to another computer. |
| **Address book** | Saves devices under names you choose. |
| **History** | Shows incoming connections. |
| **Settings** | Changes language, network, security, and other options. |

**Home** has two cards.

- **Share this computer** shows your address or ID, connection code, and one-time password.
- **Connect to another computer** has a field for an address or ID. The **Recent** list is below it.

### Enable incoming connections

Incoming connections are off the first time you open the app. **Home** shows **Incoming paused**.

- To allow connections for this run, select **Resume incoming**.
- To allow them at startup, turn on **Settings → Remote access → Allow incoming connections**.

The status changes to **Ready**. By default, you still approve each session.

### Close and reopen the window

- **Windows and macOS**. Closing the window hides it in the tray or menu bar. Incoming connections stay on. The tray menu has **Open main window**, **Pause all incoming** or **Resume incoming**, and **Quit (ends active connections)**.
  Click the icon to reopen the window. Right-click it to open the menu. On a Mac, you can also Control-click it.
  To reopen the window, you can also launch BesideDesk from Start, the taskbar, Dock, Finder, Launchpad, or Spotlight.
- **Linux**. On desktops with a tray, closing the window hides it and leaves incoming connections on. With no tray, the window minimizes if a session is active.
  On Ubuntu 24.04 GNOME, click the icon to open its menu. Double-click or middle-click to open the main window. Right-click also opens the menu.
  On desktops that use left-click to reopen apps, click once for the window and right-click for the menu. You can also launch BesideDesk from the Dock or app list on Ubuntu.

If you start BesideDesk at login, it opens hidden or minimized. Use the same steps to reopen it.

---

## 4. Connect to another computer

### What to ask for

Ask the person at the other computer for the following details from their **Home** screen.

- An address, a **Connection code** (starts with `rc1-`), or a nine-digit ID if they use an ID server.
- The eight-digit **One-time password**. A remembered device or a device allowed by a Tailscale rule may be able to skip it ([chapter 7](#7-remembered-devices-and-unattended-access)).

### Choose a connection method

On **Home**, find **Connect to another computer** and choose a **Connect by** tab. If you have set an ID server, the **ID** tab opens first. If not, **Tailscale** opens first while Tailscale is running, and **IP / LAN** otherwise. A tab you select stays selected.

| Tab | What to enter | Example |
|:--|:--|:--|
| **Tailscale** | Tailscale device name or IP | — |
| **IP / LAN** | IP address, host name, or connection code | `192.0.2.20`, `rc1-…` |
| **ID** | Nine-digit ID | `123 456 789` |

- Below the input, BesideDesk shows hints such as **Recognized as an IP address**, **Recognized as a host name**, or **Recognized as a connection code**.
- **ID** requires an ID server in **Settings**. It is disabled by default.
- On the **Tailscale** tab, **My Tailscale devices** lists online devices you can select.
- A connection code includes the host's identity and address. Use it when the host can share one.

### Connect

1. Enter the address and select **Connect**. If the host is online in **My Tailscale devices**, BesideDesk first tries without showing the password dialog. It opens the dialog if the host needs a password.
2. In **Connect to …**, enter the eight digits in **One-time password**. Spaces and hyphens are ignored. Leave it empty if the host allows a connection without it.
3. Select **Verify password**. If the host needs a password and the field was empty, the viewer closes. The dialog reopens with “This computer needs a one-time password. Enter the 8-digit code shown on its screen.” Enter the password and try again.
4. The viewer shows **Finding the computer → Checking password → Waiting for approval → Preparing screen**.
5. The screen appears once the host approves. The request expires after 60 seconds if nobody answers.

Select **Cancel** to stop before connecting.

> Leave the password empty if the host remembers this device. The host still needs to approve the session.
>
> You can also leave it empty if the host allows this device under **Tailscale access** and you connect to a Tailscale address ([chapter 7](#tailscale-access-on-the-host)). To try a first connection without a password, run Tailscale on both computers. The host must appear in **My Tailscale devices**. A carrier or another VPN may also use a `100.x` address. Those addresses still need a password.
>
> When you first connect with only the host's Tailscale rule, BesideDesk does not remember the host. Connect once with a one-time password to remember it. For a first connection, entering a password makes BesideDesk use it to verify the host.
>
> With `besidedesk view`, press Enter at the password prompt to try without one. If the host needs it, the command reports “this computer needs a one-time password” and exits.

### Recent connections and address book

- Select an entry under **Recent** to fill the target field. Select **Connect** to start.
- To save a device, open **Address book → Add device**. Enter a **Name** and **ID or address**. Use **Connect** to open it directly, **Edit** to change it, or **Delete** to remove it.
- The address book displays the names you choose.

---

## 5. Share this computer

### What to share with the viewer

Open the **Share this computer** card on **Home**.

- Use the copy button next to **My address**, **My ID**, or **Connection code**.
- **One-time password** starts hidden. Select **Show** to reveal it or **Copy** to copy it. The countdown starts at five minutes. After it expires, select **New password**. The password hides when the window loses focus or sharing starts.
- If Tailscale is running, the card also shows its device name and address.

### Screen sharing request

A **Screen sharing request** appears after a correct one-time password or when a rule requires approval.

- **Name** is chosen by the requester.
- **Device** shows its fingerprint.
- **Route** shows **LAN**, **Internet, direct**, **Via app relay server**, or **Tailscale**.
- **Tailscale identity** shows the verified login for a Tailscale connection.
- **New device** appears with a scam warning if the device is unfamiliar.

The switches under **Allow for this session** control what the viewer can do.

| Permission | What it lets the viewer do |
|:--|:--|
| **View screen** | See your screen. |
| **Keyboard & mouse control** | Use your apps and change files. |
| **Send my clipboard** | Receive clipboard data you copy. Appears when requested. |
| **Receive their clipboard** | Put the viewer's copied data on your clipboard. Appears when requested. |
| **Receive files** | Send files to your receive folder. The default is `Downloads/BesideDesk`. Appears when requested. |
| **Send files** | Receive the files you drop on the banner. Appears when requested. |
| **Computer sound** | Hear sound playing on this computer. Appears when requested. |

- Leave **Keyboard & mouse control** off to grant viewing without control.
- **Remember this device** appears for new devices and starts off. Turn it on to save the permissions you grant ([chapter 7](#7-remembered-devices-and-unattended-access)).
- Select **Allow screen sharing** to begin. The button becomes available after three seconds for a new device and one second otherwise.
- To approve by keyboard, focus the allow button and press Enter or Space. Then select **Confirm and allow**.
- Select **Deny** or press Esc to decline. The request expires after 60 seconds.

If the viewer asks for more input, clipboard, file, or sound access during sharing, a **Permission request** appears. Select **Allow** or **Deny**.

### Sharing banner

The host shows a banner at the top of the screen during sharing.

`Sharing · Name · Viewing & control · 03:24  [Stop control] [Disconnect]`

- **Stop control** pauses the viewer's keyboard and mouse while keeping the screen visible. Select **Resume control** to restore input.
- **Disconnect** ends the session immediately.
- The banner stays visible for the whole session.
- With **Send files** allowed, drop a file or folder on the banner to send it. Select **Cancel** to stop a transfer.

### Block incoming connections

- For this run, select **Pause incoming** on **Home** or **Pause all incoming** in the tray.
- To keep incoming connections off at startup, turn off **Settings → Remote access → Allow incoming connections**.

### History

**History** shows when sessions start and end, password attempts, approvals, denials, and permission changes.
BesideDesk never logs screens, passwords, or typed text. It checks log integrity at startup.
If it detects a changed or truncated log, it shows **Log integrity check failed** and refuses new sessions until the log is fixed.

---

## 6. Use the remote screen

### Toolbar

The toolbar is at the top of the viewer. It hides after 2.5 seconds without mouse movement.
Move to the top edge to show it again. The other computer's name and **End** stay visible.

| Control | What it does |
|:--|:--|
| **Encrypted · In control** / **Encrypted · View only** | Shows the session state. |
| **Request control** | Asks to control the computer when you only have viewing access. The button changes to **Requested**. |
| **Send Ctrl+Alt+Del** | Appears when the remote computer shows its Windows sign-in or lock screen in this session ([chapter 7](#windows-lock-screen-sign-in-screen-and-uac)). |
| **100 %** / **Fit to window** | Switches between actual size and fitting the screen to the window. |
| **Quality: Auto** | Cycles through **Quality: Auto**, **Quality: Responsive**, **Quality: Balanced**, and **Quality: Sharp**. |
| **Display 1**, **Display 2**, and so on | With multiple monitors, opens a list of monitors and their resolutions. |
| **Clipboard** | Requests clipboard access. Once granted, the available switches are **Send clipboard** and **Receive clipboard**. |
| **Files** | Requests file access or opens the file panel if you already have permission. |
| **Computer sound** | Requests sound or opens the mute and volume controls. |
| **End** | Ends the session. |

### Computer sound

Turn on **Request sound** in the connection dialog or use **Computer sound** in the viewer toolbar during a session. When the host allows **Computer sound**, you hear its system output. This can include calls and notifications. The host continues to play its sound locally.

For regular connections, enable sound for the device under **Settings → Security** on the host. For **Allow without asking**, turn sound on in each Tailscale rule that needs it. A change to the account rule applies to every device covered by it. Existing devices and rules start with sound off. With **Mute** off, the viewer requests sound automatically when connecting to your own devices or connecting unattended.

Use **Mute** and **Volume** in the viewer's **Computer sound** menu. The viewer remembers them for each verified host. The default volume is 75%. The host can select **Stop sound** in the banner or tray to withdraw sound permission while keeping the screen shared.

Both apps need to support sound sharing. The Windows sign-in screen service does not share sound. On Linux, if the host cannot check whether the screen is locked, it stops sharing sound and the viewer shows **Audio unavailable**. Sound resumes once the host can confirm that the screen is unlocked. Sound also pauses during screen lock, Windows secure screens, or sleep. It resumes when normal viewing returns. A slow connection can pause sound to give screen and control traffic priority.

### Mouse and keyboard

- The viewer sends input while you have control and the remote window has focus.
- Clicks on the toolbar or black margins stay local. Click inside the remote screen to send input there again.
- Keys follow their physical positions. The remote computer's keyboard layout determines the characters.
- On a Mac viewer, **More → Send shortcuts to the remote computer** is on by default and saved per host. It needs **Accessibility**. Click outside the viewer or press Control+Option+Command+Esc to pause shortcut forwarding.
- Between Mac and Windows or Linux, **More → Adapt shortcuts to the remote computer** is on by default and saved per host. Both sides need 0.1.30 or later. Turn it off to send Ctrl+C to a Mac terminal.
- Power and sleep keys stay local.
- BesideDesk releases held keys if the viewer loses focus or the session ends.

If the network drops or the host restarts, an approved session tries to reconnect for up to 10 minutes. Reconnecting may need a new one-time password or approval.
Select **Reconnect now** to try immediately or **Cancel** to stop waiting. If the host ends the session, the viewer stops.

### Korean text input

Compose Korean text with your local input method (IME). The remote screen shows the text as you compose it.
If the OS passes the Enter key that commits Korean text to the viewer, BesideDesk also sends a line break. Enter commits other IME text without adding a line break.

To diagnose input order, run the viewer with `RC_IME_TRACE=1`. The profile data directory's `ime-trace.log` records event types and their order without recording what you type.

The text arrives as entered, regardless of the remote IME state. The Hangul/English and Hanja keys affect only the local IME. On a Windows host, BesideDesk switches to English input so remote Latin keys work as expected. The person at the host can switch back with the Hangul/English key.

### Clipboard

You can share text, PNG images with peers on 0.1.13 or later, and files and folders copied in a file manager with peers on 0.1.16 or later.

- **Send clipboard** puts your clipboard data on the remote clipboard.
- **Receive clipboard** puts the remote clipboard data on your clipboard.

The host grants each direction separately. You only see switches for the directions the host allows.
Connecting to your own computer on the same Tailscale account requests clipboard and file access up front. If the host has an **Allow without asking** rule in **Tailscale access** that grants clipboard access, you can use it right away. Otherwise select **Clipboard** and wait for the host's approval.

To copy and paste files or folders, follow these rules.

- Copy in File Explorer, Finder, or GNOME Files with `Ctrl+C` or `Cmd+C`. Paste into a folder on the other computer with `Ctrl+V` or `Cmd+V`.
- The clipboard switch must be on for that direction. You need both clipboard and file permission. To send from the viewer to the host, enable **Send clipboard** and have permission to send files.
- BesideDesk transfers the files to a private temporary `clip/` folder and verifies them before changing the receiver's clipboard. Pasting early uses the previous contents. After the files are ready, you can paste multiple times or after disconnecting. This leaves `Downloads/BesideDesk` alone.
- Empty folders are preserved. If the copy contains a symbolic link or special file, nothing is sent.
- Each copy supports 1,024 top-level items, 1,000,000 total files and folders, 32 levels of folders, and up to 4 GiB. The receiving clipboard's temporary storage limit is 8 GiB. Storage includes per-item overhead. Transfers can fail if disk space or filesystem capacity runs out. With a peer on 0.1.17 or earlier, the limits are 128 top-level items, 4,096 total items, and 1 GiB. If a copy exceeds its limits, nothing is sent and BesideDesk shows a message. Use **Files** or the sharing banner for larger transfers.
- BesideDesk keeps the latest clipboard batch until its replacement is ready. It keeps the old batch for another 30 minutes for pastes in progress. It keeps items dropped on the remote screen for at least 30 minutes after putting them on the clipboard. These files count toward the storage limit. At startup, BesideDesk cleans up temporary folders older than 24 hours.

### Send and receive files

- To send, open **Files** in the toolbar. Select **Choose files…** or **Choose folder…** to open the system picker. Selecting files or a folder starts the transfer. You can also drag files onto the viewer. If you know the path, paste it in **File or folder on this computer to send** and select **Send** or press Enter. A missing path shows an error below the field.
- On Windows, macOS, and native X11 hosts with XInput 2.2 or later, you can drop files onto a folder window or desktop on the remote screen. BesideDesk remembers the window at the start of the transfer. When the files are ready, it clicks the window, checks its focus, and sends Ctrl+V on Windows or Linux, or ⌘V on macOS. It verifies files before putting them on the clipboard and leaves the new clipboard contents in place.
- Screen drops need viewing and control, permission to send both files and clipboard from viewer to host, and the **Send clipboard** switch on. On macOS, files go to the clipboard only if **System Settings → Privacy & Security → Input Monitoring** is unavailable. BesideDesk also skips auto-paste if the host user moves the mouse during transfer, the pointer position cannot be checked, or the target rejects input directed to its window. GTK 4 apps such as Nautilus can do this. The person sharing can paste manually.
- Drops on the file panel go to the receive folder. So do drops on hosts that lack screen drop support, including older builds and Wayland or XWayland hosts. Both methods require file permission.
- Linux viewers support file drops on X11 and XWayland. In a native Wayland viewer, choose files in the **Files** panel.
- Folder transfers preserve the relative paths of files below the folder. Empty folders and links are skipped. A folder can contain up to 1,000,000 items, including subfolders. The limit is 10,000 with a peer on 0.1.17 or earlier.
- Up to 16 files transfer at once in each direction, or four with a peer on 0.1.17 or earlier. Up to 1,000,000 individual files can wait in the queue. You can cancel queued files. The individual file queue, all queued folders together, and each clipboard batch have separate 64 MiB limits for path strings. The file panel previews up to 32 queued individual files.
- Received files and folders go to the other computer's receive folder. The default is `Downloads/BesideDesk`.
- To send files back to you, the host can drop files or folders on its sharing banner. Your file panel opens when the transfer starts. Select **Open received folder** to open the receive folder.
- The file panel lists **Sent** or **Received** with a status such as **Preparing**, **Waiting**, **Transferring**, **Done**, **Failed**, or **Cancelled**. Select **Cancel** to stop an active transfer.

### Messages when a connection ends

| Message | Meaning |
|:--|:--|
| The other side declined | The host denied your request. |
| No answer from the other side | Nobody approved the request within 60 seconds. |
| Wrong password | Check the password again. It expires after five minutes. |
| Try again in N s | Too many failed attempts. Wait the displayed number of seconds. |
| Device key mismatch | The device differs from the one you connected to before ([chapter 11](#11-troubleshooting)). |
| Another session is in use | The host already has a session. Only one can run at a time. |
| Version mismatch | The two apps could not agree on a compatible video codec ([chapter 11](#11-troubleshooting)). |
| No response | The network dropped or the host did not respond. |
| The other side ended the session | The host selected **Disconnect**. |
| This computer needs a one-time password | You left the password empty and the host requires it. Enter it in the connection dialog. |

---

## 7. Remembered devices and unattended access

For computers you use regularly, you can set up access without a new one-time password or approval each time.

### Remember a device

1. On the first connection, turn on **Remember this device** in the host's request dialog and approve.
2. The device appears under **Settings → Security → Trusted devices**.
3. On later connections, you can leave the one-time password empty. The host still needs to approve.

Select **Revoke** to remove the device. This also ends its active session.

### Enable unattended access on the host

A remembered device can connect without local approval by using the host's unattended password.

1. Open **Settings → Security → Unattended access** and select **Set up…**.
2. Enter an **Unattended password** and repeat it in **Confirm password**. Use at least eight characters.
3. Select **Turn on**.

- Unattended access needs the OS keystore. Under **Settings → Security → Device key**, check for **Kept in the OS keystore**.
- End the active session before setting or changing the password. You can turn unattended access off at any time.
- After five wrong passwords in 15 minutes, unattended access locks for 15 minutes.
- The sharing banner is visible during unattended access.
- **Change password** and **Turn off** are in the same section.

### Set permissions per device

Each entry under **Trusted devices** has an **Access without asking** setting. These are the permissions it gets when connecting unattended. They are also preselected on the request dialog.

| Preset | Permissions |
|:--|:--|
| **All except sound** | Viewing, control, clipboard both ways, and files both ways. |
| **View and control** | Screen viewing and keyboard and mouse control. |
| **View only** | Screen viewing. |
| **Custom…** | Switches for individual permissions, including **Control on the lock screen and admin prompts**. |

With Tailscale, you can set two more options per device.

- **Require Tailscale** limits unattended access to the specified Tailscale login. The password is still required. Connect from the device over Tailscale once before turning this on.
- **Tailscale login instead of password** allows unattended access without the password if the login matches. A stolen device could still connect. Enable it only for devices you keep secure.

Change device permissions locally with no active remote session.

### Tailscale access on the host

Open **Settings → Security → Tailscale access** to choose which devices can skip the one-time password over Tailscale.

**Devices signed in to my Tailscale account** sets a rule for devices signed in to the same Tailscale account as this computer.

| Rule | What it does |
|:--|:--|
| **OTP required** (default) | Requires a one-time password unless the device is remembered. |
| **Ask me** | Skips the password and shows an approval request. |
| **Allow without asking** | Skips the password and approval. Choose **All except sound**, **View and control**, or **View only**. |

**Tailscale devices** shows devices visible to the local Tailscale client and ones for which you previously set a rule. Each can use **Account rule** (default), **OTP required**, **Ask me**, or **Allow without asking**.

- A device rule takes priority. You could set **Ask me** for the account, **Allow without asking** for your laptop, and **OTP required** for a shared computer.
- Devices shared with you from another account need their own rule.
- A rule is bound to the device's Tailscale login. If the login changes, the rule stops applying.
- Rules apply to incoming Tailscale connections only. On a LAN address, normal password and remembered-device rules apply. The host checks the login with its local Tailscale client. It skips the rule if the identity cannot be verified.
- A session admitted by a rule ends if it leaves the Tailscale route.
- BesideDesk warns you before enabling **Allow without asking**. Anyone who can use the allowed device may be able to control this computer without a prompt. This includes other users, containers, and virtual machines on that device. Remove a stolen device from your tailnet to revoke its access.
- **Allow without asking** remembers the first app from each allowed device. Its **App fingerprint** appears below the device. A different app on the same device skips the password and shows an approval request. This can happen after reinstalling the app or running it under another user, container, or VM. If you allow the new app and choose to remember it, it replaces the old one. The old app will need approval on future connections.
- Select **Forget fingerprint** to clear the remembered app. The next app that connects from this device can be remembered. **History** records when an app is remembered, replaced, or forgotten.
- When you decline a request admitted by **Ask me**, the device must wait before it can show another prompt without a password. The wait starts at 10 seconds and grows. Changing apps on that device does not reset it.
- The rules do not apply to users or programs on this computer connecting to its own Tailscale address.
- Change rules locally with no active session. **History** records rule changes and connections admitted by them.
- Tailscale rules do not need an unattended password. When you set up the Windows sign-in screen service, it copies eligible **Allow without asking** rules. This includes device rules and devices on your account that inherit that rule. The host must have remembered the app and granted keyboard and mouse control. These devices can then see and control sign-in, lock, and UAC screens without a prompt.

### Connect unattended from the viewer

1. Enter the address as usual and select **Connect**.
2. Turn on **Use unattended password**. This switch appears if you connected before and the viewer remembers the host.
3. Enter the password set on the host and select **Verify password**. Leave it empty if the host allows **Tailscale login instead of password** for your device.

If unattended access is refused, check whether it is enabled on the host and whether each computer remembers the other.

### Windows lock screen, sign-in screen, and UAC

Windows normally prevents the user app from controlling the sign-in screen, lock screen, or UAC. The **Lock screen and UAC service** can control these screens.

> Devices granted access to secure screens, including eligible **Allow without asking** devices imported into the service, can approve UAC remotely. This can give them administrator access. Enable it only for devices you fully trust.

On the host PC, follow these steps.

1. Enable unattended access as described above.
2. Under **Trusted devices**, choose **Custom…** for the device. Turn on **Keyboard & mouse control** and **Control on the lock screen and admin prompts**.
3. Under **Settings → Security → Windows sign-in screen service**, select **Set up again…** or, if the service is missing, **Install…**.
4. Approve the UAC prompt. The administrator window lists which devices the service will accept. Review the list and enter `y`.
5. Enter the service's unattended password twice. It is separate from the app's unattended password.
6. Copy the service device ID and the connection command to the device that will connect.

- Install and set up the service with the copy in `C:\Program Files\BesideDesk` installed by the MSI.
- The service accepts unattended access only. It has its own device identity and UDP ports. The probe port is 47811 and the connection port is 47812.
- A Tailscale session started at the default address can switch to the service automatically. Once the service reports that the desktop is unlocked for at least 10 seconds and the user app answers, the viewer can switch back. It uses the remembered app key and a rule that requires neither approval nor a password.
- If the app rejects that return, the viewer waits until the next lock and unlock. After two rejections in the same viewer window, you need to switch manually. Select **Return to app** if the service does not report the desktop state or automatic switching stops. If you connected to the service port directly, the session stays with the service.
- The service supports screen drops after a user signs in and unlocks the desktop. Allow viewing, control, files from viewer to host, and clipboard from viewer to host on the device or Tailscale rule. Then select **Set up again…**. These permissions apply to files dropped on the screen. The service does not paste into the sign-in screen, lock screen, or UAC, or send the user's clipboard to the viewer.
- After changing device permissions or Tailscale rules in the app, select **Set up again…** to copy the changes. Run Tailscale during setup to include devices that inherit its account rule.
- The service shows a banner on the user's screen with **Stop control** and **Disconnect**.
- A Windows domain policy may block Ctrl+Alt+Del.

From the viewer computer, run the command shown during setup. Replace the placeholders with the host address and the service device ID.

```
besidedesk view <HOST>:47811 --unattended --expect <DEVICE_ID>
```

Enter the service's unattended password and press Enter. When connected to the lock screen, the toolbar shows **Send Ctrl+Alt+Del**.

---

## 8. Choose a way to connect

BesideDesk connects computers directly by default. Choose a method based on your network.

| Situation | Recommended method |
|:--|:--|
| Same home or office network | Enter the host's IP or connection code in **IP / LAN**. |
| Different networks over the internet | Use **Tailscale**. |
| Tailscale is unavailable | Open a router port automatically and share the connection code. |
| You run your own servers | Use a relay and ID server. |

### Same network (LAN)

From the host's **Home** screen, take **My address** or **Connection code** and enter it in **IP / LAN**.
Turn on **Settings → Network → Advanced → LAN discovery** to let computers on the network find the host.
Look for them under **On this network** on the **IP / LAN** tab or run `besidedesk discover`.

### Tailscale (recommended)

Tailscale makes a private network between your devices. It can connect them without router setup.

1. Install Tailscale on both computers from the [Tailscale download page](https://tailscale.com/download). Sign in to the same account.
2. Open **Settings → Network → Tailscale**. Check that **Status** says **Connected · …**.
3. On the viewer's **Home** screen, select the **Tailscale** tab. Choose the host from **My Tailscale devices**, or enter its Tailscale device name or `100.x.y.z` address.

Turn on **Tailscale only** to accept incoming sessions on Tailscale addresses only. This disables relay, ID connections, LAN discovery, and router port mapping. Tailscale must be running. Restart BesideDesk to apply it.

### Open a router port automatically

Turn on **Settings → Network → Advanced → Accept connections from the internet (open router port automatically)**.
If your router supports UPnP, NAT-PMP, or PCP, the port stays open only while you allow incoming connections.
You can see the status below the connection code on **Home**.

| Status | Meaning |
|:--|:--|
| Router port open: … | The port opened. Share the connection code. |
| Behind carrier NAT (CGNAT). Use Tailscale | Port mapping cannot provide an incoming connection. |
| No UPnP on the router. Use Tailscale | The router does not support automatic port mapping. |

Opening a port leaves the normal password and approval requirements in force.

### Relay and ID servers

These options are for servers you run. They are off by default.

- **Use relay server** allows connections through the relay servers you set. Connections by ID start on the relay and switch to a direct path when one is available. Screen data and input stay encrypted. The route reads **Via app relay server**.
- Set **ID server URL** and enable the relay with its URLs to get a nine-digit **My ID** and connect through the **ID** tab. If you leave the ID server URL empty, connect by address or connection code.

---

## 9. Computers without a monitor

A computer can accept a connection without a screen to share. The viewer shows “No display is connected to the remote computer. The screen appears on its own once one is connected”. A warning also appears on the host's **Home** screen. When a display becomes available, its screen appears automatically.

An HDMI or DisplayPort **dummy plug** works on all three operating systems. The OS treats it as an attached monitor.

### Windows

The installer includes a **Virtual display** driver.

- With a monitor attached, the virtual display stays off.
- Without a monitor, the 1920×1080 display starts in about 10 seconds.
- When a monitor returns, the virtual display turns off. If a session is active, it waits for the session to end.

Check the driver under **Settings → Remote access → Display**, on the **Virtual display** row. If it says **Not installed. Reinstall BesideDesk to add it**, run the installer again.

### Linux

GNOME Wayland has automatic virtual displays starting with 0.1.16. Choose the Wayland session, such as **Ubuntu**, from the gear menu on the sign-in screen and sign in. When a connection arrives with no monitor attached, BesideDesk creates a 1920×1080 virtual monitor. It removes the monitor at the end of the session.

- Someone must sign in after reboot, or the computer must sign in automatically.
- Control works only while the virtual monitor is the only display. Connecting a physical monitor removes control and shows a notice.
- With a monitor attached, BesideDesk shares it as usual.

For an X11 session without a monitor, you can run a virtual X server such as Xvfb.

```
sudo apt install xvfb xfce4
Xvfb :5 -screen 0 1920x1080x24 &
DISPLAY=:5 startxfce4 &
XDG_SESSION_TYPE=x11 DISPLAY=:5 besidedesk host --allow-incoming
```

### macOS

When the Mac is awake, a user is signed in, and the host authorizes viewing, BesideDesk checks for a display twice, two seconds apart. If both checks find none, it creates a temporary **BesideDesk** display at 1920×1080 and 60 Hz. Allow **Screen Recording** or **Screen & System Audio Recording** first.

- Connecting another display leaves viewing on and removes control. The viewer can switch displays.
- Request control again to use the new display layout. If the layout changes again, request control again.
- The temporary display disappears when viewing ends.
- Check the status in **Settings → Remote access → Display**. **Create a temporary display when headless** is on by default. You can change it while no session is active.
- If macOS cannot create or share the temporary display, BesideDesk shows the no-display message. Use a dummy plug in that case.
- A MacBook can sleep with its lid closed even when plugged in. Keep it awake and signed in for incoming connections.

---

## 10. Settings

Open **Settings** and choose **General**, **Remote access**, **Security**, or **Network**. The app remembers the last tab you viewed.

Switches and choices save immediately. To save a field, press Enter or move focus away. If the app shows an error, correct the field and save it again. Press Esc to restore the last saved value. In **Relay server URLs (one per line)**, press Shift+Enter for a new line.

During a remote session, you can change **Language**, **Theme**, and **Motion** under **General**. Under **Security**, you can also revoke a trusted device or turn off unattended access. Settings that need a restart are listed at the top of the tab.

| Tab | Setting | What it does |
|:--|:--|:--|
| **General** | **Language**, **Theme**, **Motion** | Choose one of 15 languages. Theme and motion can follow the system. |
| | **Start when I log in** | Starts BesideDesk minimized at login. |
| | **Version** | Shows update status, **Check now**, **Update now**, and **Automatic updates** on supported installs ([chapter 2](#automatic-updates)). |
| | **About** | Starting with 0.1.31, shows the version, copyright, company contact, and license terms. It has **Homepage**, **Privacy Policy**, **License**, **Open Source Notices**, **Star on GitHub**, and **User manual** buttons. **License** and **Open Source Notices** require the corresponding installed files. |
| **Remote access** | **Can I reach this computer?** | Shows incoming connections, start at login, Tailscale, and sign-in screen status. Select a row that needs attention to open the related setting. |
| | **Allow incoming connections**, **Computer name** | Set whether the app accepts incoming connections and what name peers see. |
| | **Received files folder** | Enter a full path or leave it empty for the default folder. |
| | **Display** | Shows **Virtual display** driver status on Windows. On other systems, it shows available options or guidance. |
| **Security** | **Tailscale access**, **Trusted devices**, **Unattended access** | Set access rules and permissions ([chapter 7](#7-remembered-devices-and-unattended-access)). |
| | **Windows sign-in screen service** | Check and set up the Windows service for sign-in, lock, and UAC screens. |
| | **Device key** | Shows where the key is kept. Unattended access needs the OS keystore. |
| **Network** | **Tailscale**, **Tailscale only** | Check Tailscale status or restrict connections to Tailscale while it is running. |
| | **Advanced** | Set **LAN discovery**, router port mapping, **Use relay server**, **ID server URL**, **Connection port**, and **Probe port**. |
| | **Relay server URLs (one per line)** | Appears when you turn on **Use relay server**. |
| | **ID server URL** | Leave it empty to connect by address or connection code. |

Check **Can I reach this computer?** under **Remote access**. If incoming access is on for this run only, select the row to open the incoming connection settings. If the Windows sign-in screen service is running, test it from another device before rebooting. After a reboot, a Linux or macOS host can accept connections once someone signs in.

Under **Tailscale access**, use the buttons to choose the account rule. Use the menu at the right of each device to choose its rule.

---

## 11. Troubleshooting

### macOS says the app is damaged

Rebuild the app from the latest source. Open it using **System Settings → Privacy & Security → Open Anyway** if prompted.
If macOS still shows this message for your own build, run `xattr -dr com.apple.quarantine /Applications/BesideDesk.app` in a terminal and reopen the app.

### The screen is black or missing

- **macOS**. Allow **Screen Recording** or **Screen & System Audio Recording** on the host. Reopen BesideDesk ([chapter 2](#macos-permissions-for-sharing)).
- **No monitor**. If you see “No display is connected to the remote computer”, see [chapter 9](#9-computers-without-a-monitor).
- **Linux**. On Wayland, approve the system screen-sharing prompt. Check that `xdg-desktop-portal` and `pipewire` are installed. With a build made with `--no-wayland`, use an X11 session.
- **Screen sharing is paused on the remote computer** means the host paused capture. A Windows lock screen or UAC prompt can cause this.

### The screen is visible, but input does not work

- If the toolbar shows **View only**, select **Request control** and wait for the host to approve.
- **The remote computer paused input** means the host selected **Stop control**.
- **macOS**. Allow **Accessibility** on the host and reopen BesideDesk.
- For **The remote computer lacks a permission; some features stopped**, check the host's OS permissions. On Windows, a standard session can show this when it cannot control a window running as administrator.
- The Windows lock screen and UAC need the [Windows sign-in screen service](#windows-lock-screen-sign-in-screen-and-uac).
- Click inside the remote screen to return input focus to it.

### The app crashes

The profile data directory's `crash.log` lists the time, version, process role, and stack trace.
The `gpu.log` file lists the graphics backend, adapter, and error category.

### No response

1. Check that the host's **Home** screen says **Ready**. If it says **Incoming paused**, select **Resume incoming**.
2. Check the firewall rules for UDP 47809 and 47810 ([chapter 2](#firewall-access)).
3. Use Tailscale between networks. If a direct connection fails, router port mapping or a self-hosted relay is another option.
4. If you use Tailscale, check **Settings → Network → Tailscale → Status** for **Connected** on both computers.
5. Get a current address or connection code from the host's **Home** screen.

### Version mismatch

This message can appear when the apps have no video codec in common.
Published releases use VP9. Builds made with the `h264` feature also support H.264.
A build without VP9 cannot connect to a VP9-only build. Update BesideDesk on both computers.

### Device key mismatch

BesideDesk blocked the connection because the device key at this address differs from the saved one.
Reinstalling the app on the host can cause this. Check the new fingerprint with the host before clearing the old record.

```
besidedesk forget <TARGET>
```

### Another session is in use

The remote computer already has a session. Only one session can run at a time.

### Unattended access fails

- **Wrong unattended password**. Check the password set on the host.
- **Unattended access is locked. Try again in … s**. Wait for the displayed time after too many attempts.
- **Unattended access was refused**. Check that the host turned on unattended access and lists this device under **Trusted devices**.
- If **Use unattended password** is missing, connect with a one-time password first so the two devices can remember each other.

---

## 12. Command line

You can use BesideDesk from a terminal. On Windows the executable is `besidedesk.exe`.

| Command | What it does |
|:--|:--|
| `besidedesk gui` | Opens the app window. |
| `besidedesk host --allow-incoming` | Accepts incoming connections without a window. The approval prompt appears in the terminal. |
| `besidedesk view <TARGET>` | Connects to a host. Enter the one-time password and press Enter. |
| `besidedesk view <TARGET> --view-only` | Requests viewing only. |
| `besidedesk view <TARGET> --unattended` | Connects unattended. Enter the unattended password at the prompt. |
| `besidedesk discover` | Lists devices advertising on the LAN. |
| `besidedesk pins` | Lists remembered viewers and saved host keys. |
| `besidedesk unpin <DEVICE_ID>` | Removes a remembered viewer. Stop the local host first. |
| `besidedesk forget <TARGET>` | Clears the saved host key for that target. |
| `besidedesk autostart on\|off\|status` | Enables, disables, or checks start at login. |
| `besidedesk unattended on\|off\|status` | Enables, disables, or checks unattended access. Stop the host before running `on`. |
| `besidedesk tailscale status` | Shows local Tailscale status and its device list. |
| `besidedesk service install\|setup\|uninstall\|refresh\|status` | Manages the Windows sign-in screen service. Use an administrator terminal and the installed executable. |
| `besidedesk update check` | Shows the current version, latest version, and what happens next. |
| `besidedesk update apply` | Installs an update. On Windows, use the installed executable in an administrator terminal and end remote sessions first. On Linux `.deb`, use `sudo`. |
| `besidedesk --version` | Prints the version. |

Replace `<TARGET>` with an ID, connection code (`rc1-…`), IP address, host name, or Tailscale name. For example, use `besidedesk view 192.0.2.20`.

Enter passwords after running the command. Never pass a password as a command argument.
Run `besidedesk --help` for all options.
