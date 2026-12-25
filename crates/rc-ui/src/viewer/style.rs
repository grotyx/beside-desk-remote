//! Viewer-only chrome values and strings. Colours, radii, fonts and motion come from
//! `crate::design` and `crate::motion` (PLAN §7.2/§7.3).

use eframe::egui::Color32;
use rc_core::{PathKind, TransferState};

/// Letterbox behind the remote picture (spike viewer).
pub const LETTERBOX: Color32 = Color32::from_rgb(10, 11, 13);

/// Toolbar hides after this long without pointer activity (plan-ui §8.1, spike).
pub const AUTO_HIDE_S: f64 = 2.5;

#[cfg(target_os = "macos")]
pub struct ShortcutStrings {
    pub label: &'static str,
    pub hint: &'static str,
    pub permissions: &'static str,
    pub input_monitoring: &'static str,
}

pub struct Strings {
    pub translate_shortcuts: &'static str,
    pub translate_shortcuts_hint: &'static str,
    #[cfg(target_os = "macos")]
    pub shortcuts: ShortcutStrings,
    pub sound: &'static crate::i18n::SoundLabels,
    pub dialing: &'static str,
    pub authenticating: &'static str,
    pub awaiting_consent: &'static str,
    pub preparing: &'static str,
    pub cancel: &'static str,
    pub end: &'static str,
    pub close: &'static str,
    pub encrypted: &'static str,
    pub view_only: &'static str,
    pub controlling: &'static str,
    pub request_control: &'static str,
    pub requested: &'static str,
    pub fit: &'static str,
    pub actual: &'static str,
    pub quality: [&'static str; 4],
    pub seconds_left: &'static str,
    pub ended: &'static str,
    // why a session closed
    pub declined: &'static str,
    pub no_answer: &'static str,
    pub wrong_password: &'static str,
    pub retry_in: fn(u64) -> String,
    pub reconnect_in: fn(u64) -> String,
    pub key_mismatch: &'static str,
    pub busy: &'static str,
    pub version_mismatch: &'static str,
    pub no_response: &'static str,
    pub kicked: &'static str,
    pub refused: &'static str,
    /// B11-TAILACL: the host needs a one-time password (none was typed)
    pub needs_otp: &'static str,
    // M4-DATA: clipboard and files
    pub clipboard: &'static str,
    pub clip_send: &'static str,
    pub clip_recv: &'static str,
    pub files: &'static str,
    pub send_file: &'static str,
    pub path_hint: &'static str,
    pub drop_hint: &'static str,
    pub no_transfers: &'static str,
    pub to_remote: &'static str,
    pub from_remote: &'static str,
    pub clipboard_sending: &'static str,
    pub clipboard_receiving: &'static str,
    pub transfer_state: fn(TransferState) -> &'static str,
    // M3-MON: display picker ("Display 2"; n starts at 1)
    pub display_n: fn(usize) -> String,
    // B5-HEADLESS: the host has no monitor attached
    pub no_display: &'static str,
    // B5-UX: files panel (where the file goes; a typed path that does not exist)
    pub send_note: &'static str,
    pub path_missing: &'static str,
    // B6-SECDESK: send Ctrl+Alt+Del to the host (its sign-in screen / secure desktop)
    pub ctrl_alt_del: &'static str,
    // SEC-AUTHZ-7: host notices in the viewer's own words; other host text is attributed
    pub notice_input_paused: &'static str,
    pub notice_capture_paused: &'static str,
    pub notice_host_permission: &'static str,
    pub notice_from_host: &'static str,
    // network errors and timeouts: dial the same target again from the close card
    pub reconnect: &'static str,
    pub reconnect_now: &'static str,
    pub return_to_app: &'static str,
    // files panel: native file dialog; open the folder received files go to
    pub pick_files: &'static str,
    pub pick_folder: &'static str,
    pub open_folder: &'static str,
    pub fullscreen: &'static str,
    pub exit_fullscreen: &'static str,
    /// Toolbar menu holding the switches that do not fit a narrow window.
    pub more: &'static str,
    /// Stats pill: the network path ("" for none).
    pub path_kind: fn(PathKind) -> &'static str,
    // display picker clues: the host's primary display, its place in the host's layout
    pub primary: &'static str,
    pub position: fn(i32, i32) -> String,
    /// Screen-reader name of the display picker ("Showing: Display 1 · 1920×1080").
    pub showing: &'static str,
    // B9-SIGNIN: the locked PC's session moves to its sign-in screen service
    pub signin_handoff: &'static str,
    pub send_queue_full: &'static str,
    pub cancel_rejected: &'static str,
    pub preference_save_failed: &'static str,
    pub service_key_unknown: &'static str,
    pub signin_refused: &'static str,
    pub clipboard_items: fn(u32) -> String,
    pub clipboard_remaining: fn(String) -> String,
    pub clipboard_ready: &'static str,
    pub clipboard_sent: &'static str,
    pub clipboard_transfer_failed: &'static str,
    pub clipboard_changed: &'static str,
    pub clipboard_publish_failed: &'static str,
    pub clipboard_skipped: fn(rc_core::ClipboardSkipReason) -> &'static str,
    pub clip_files_over_limit: &'static str,
    pub drop_unavailable: &'static str,
    pub drop_clipboard_only: &'static str,
    pub notice_clip_files_over_limit: &'static str,
}

pub const KO: Strings = Strings {
    translate_shortcuts: "단축키를 상대 방식에 맞게 바꾸기",
    translate_shortcuts_hint: "Mac 터미널에 Ctrl+C를 보내려면 이 옵션을 끄세요.",
    #[cfg(target_os = "macos")]
    shortcuts: ShortcutStrings {
        label: "단축키를 상대 컴퓨터로 보내기",
        hint: "원격 화면 창 밖을 클릭하거나 Control+Option+Command+Esc를 누르면 단축키 전송을 잠시 멈춥니다.",
        input_monitoring: "입력 모니터링 설정 열기",
        permissions: "시스템 설정에서 손쉬운 사용 허용",
    },
    sound: &crate::i18n::KO.sound,
    dialing: "상대 컴퓨터 찾는 중",
    authenticating: "비밀번호 확인 중",
    awaiting_consent: "상대 승인 기다리는 중",
    preparing: "화면 준비 중",
    cancel: "취소",
    end: "종료",
    close: "닫기",
    encrypted: "암호화됨",
    view_only: "보기 전용",
    controlling: "제어 중",
    request_control: "제어 요청",
    requested: "요청됨",
    fit: "화면에 맞춤",
    actual: "100 %",
    quality: ["품질: 자동", "품질: 반응", "품질: 균형", "품질: 선명"],
    seconds_left: "초 남음",
    ended: "연결이 끝났습니다",
    declined: "상대가 거절했습니다",
    no_answer: "상대가 응답하지 않았습니다",
    wrong_password: "비밀번호가 틀렸습니다",
    retry_in: |n| format!("{n}초 후 다시 시도하세요"),
    reconnect_in: |n| format!("{n}초 뒤 자동으로 다시 연결합니다"),
    key_mismatch: "기기 키가 일치하지 않습니다",
    busy: "상대 컴퓨터가 다른 원격 접속 중입니다",
    version_mismatch: "버전이 맞지 않습니다",
    no_response: "상대 응답 없음",
    kicked: "상대가 연결을 끝냈습니다",
    refused: "연결이 거부되었습니다",
    needs_otp: "이 컴퓨터는 일회용 비밀번호가 필요합니다",
    clipboard: "클립보드",
    clip_send: "클립보드 보내기",
    clip_recv: "클립보드 받기",
    files: "파일",
    send_file: "보내기",
    path_hint: "보낼 파일이나 폴더 (이 컴퓨터의 경로)",
    drop_hint: "이 창에 파일이나 폴더를 끌어 놓아도 보냅니다",
    no_transfers: "전송 내역 없음",
    to_remote: "보냄",
    from_remote: "받음",
    clipboard_sending: "보내는 중",
    clipboard_receiving: "받는 중",
    transfer_state: |s| match s {
        TransferState::Preparing => "준비 중",
        TransferState::Waiting => "대기 중",
        TransferState::Active => "전송 중",
        TransferState::Done => "완료",
        TransferState::Failed => "실패",
        TransferState::ReceivedNotSaved => "파일을 받았지만 저장하지 못했습니다.",
        TransferState::Cancelled => "취소됨",
    },
    // M3-MON
    display_n: |n| format!("화면 {n}"),
    // B5-HEADLESS
    no_display: "원격 컴퓨터에 연결된 모니터가 없습니다. 모니터가 연결되면 화면이 자동으로 나타납니다",
    // B5-UX
    send_note: "상대 컴퓨터의 받는 폴더(기본값 Downloads/BesideDesk)에 저장됩니다",
    path_missing: "이 컴퓨터에 그런 파일이나 폴더가 없습니다",
    // B6-SECDESK
    ctrl_alt_del: "Ctrl+Alt+Del 보내기",
    // SEC-AUTHZ-7
    notice_input_paused: "원격 컴퓨터에서 입력을 일시 중지했습니다",
    notice_capture_paused: "원격 컴퓨터의 화면 전송이 일시 중지되었습니다",
    notice_host_permission: "원격 컴퓨터에 필요한 권한이 없어 일부 기능이 멈췄습니다",
    notice_from_host: "원격 컴퓨터: ",
    reconnect: "다시 연결",
    reconnect_now: "지금 다시 연결",
    return_to_app: "사용자 앱으로 돌아가기",
    pick_files: "파일 선택…",
    pick_folder: "폴더 선택…",
    open_folder: "받는 폴더 열기",
    fullscreen: "전체 화면",
    exit_fullscreen: "전체 화면 끝내기",
    more: "더 보기",
    path_kind: |p| match p {
        PathKind::Lan => "LAN",
        PathKind::Direct => "직접 연결",
        PathKind::Relay => "중계",
        PathKind::Tailnet => "Tailscale",
        PathKind::Memory => "",
    },
    primary: "주 화면",
    position: |x, y| format!("위치 {x}, {y}"),
    showing: "보고 있는 화면",
    signin_handoff: "원격 컴퓨터가 잠겨 있습니다. 로그인 화면 서비스에 연결하는 중입니다.",
    service_key_unknown: "로그인 화면 서비스의 키를 아직 모릅니다. 일회용 비밀번호로 한 번 연결한 뒤 다시 시도하세요.",
    signin_refused: "원격 컴퓨터의 로그인 화면 서비스가 이 기기를 허용하지 않습니다. 원격 컴퓨터에서 관리자 권한으로 'besidedesk service setup'을 다시 실행하세요. 잠금을 푼 뒤에는 [다시 연결]로 앱에 접속됩니다.",
    preference_save_failed: "보기 설정을 저장하지 못했습니다.",
    cancel_rejected: "전송 취소를 요청하지 못했습니다. 다시 시도하세요.",
    send_queue_full: "한 번에 너무 많이 보내서 일부 파일은 보내지 못했습니다. 나머지는 잠시 후 다시 보내세요.",
    clipboard_items: |n| format!("항목 {n}개"),
    clipboard_remaining: |size| format!("{size} 남음"),
    clipboard_ready: "붙여넣을 수 있습니다",
    clipboard_sent: "원격 컴퓨터로 파일을 보냈습니다",
    clipboard_transfer_failed: "파일을 전송하거나 확인하지 못했습니다",
    clipboard_changed: "클립보드가 바뀌어 파일을 복사하지 않았습니다",
    clipboard_publish_failed: "클립보드에 파일을 넣지 못했습니다",
    clipboard_skipped: |reason| {
        use rc_core::ClipboardSkipReason::*;
        match reason {
            UnsupportedType => {
                "선택 항목에 링크나 지원하지 않는 파일 형식이 있어 클립보드 파일을 복사하지 못했습니다."
            }
            InvalidName => {
                "선택 항목에 복사할 수 없는 이름이 있어 클립보드 파일을 복사하지 못했습니다."
            }
            Unreadable => {
                "선택 항목에 접근할 수 없거나 읽을 수 없어 클립보드 파일을 복사하지 못했습니다."
            }
            DropInProgress => "화면에 파일을 놓는 중이라 클립보드 파일을 복사하지 못했습니다.",
            InvalidRemoteList => {
                "원격 파일 목록이 올바르지 않거나 클립보드 한도를 초과해 파일을 복사하지 못했습니다."
            }
        }
    },
    clip_files_over_limit: "파일이 너무 많거나 커서 클립보드로 보낼 수 없습니다. 파일 패널을 쓰세요",
    drop_unavailable: "화면에 파일을 놓을 수 없습니다. 파일 패널에서 보내세요.",
    drop_clipboard_only: "놓은 위치에 자동으로 붙여넣을 수 없어서 파일을 원격 컴퓨터의 클립보드에만 넣었습니다.",
    notice_clip_files_over_limit: "원격 컴퓨터에서 복사한 파일이 너무 많거나 큽니다. 파일 패널이나 배너를 쓰세요",
};

pub const EN: Strings = Strings {
    translate_shortcuts: "Adapt shortcuts to the remote computer",
    translate_shortcuts_hint: "Turn this off to send Ctrl+C to a Mac terminal.",
    #[cfg(target_os = "macos")]
    shortcuts: ShortcutStrings {
        label: "Send shortcuts to the remote computer",
        hint: "Click outside the viewer or press Control+Option+Command+Esc to pause shortcut forwarding.",
        input_monitoring: "Open Input Monitoring settings",
        permissions: "Allow Accessibility in System Settings",
    },
    sound: &crate::i18n::EN.sound,
    dialing: "Finding the computer",
    authenticating: "Checking password",
    awaiting_consent: "Waiting for approval",
    preparing: "Preparing screen",
    cancel: "Cancel",
    end: "End",
    close: "Close",
    encrypted: "Encrypted",
    view_only: "View only",
    controlling: "In control",
    request_control: "Request control",
    requested: "Requested",
    fit: "Fit to window",
    actual: "100 %",
    quality: [
        "Quality: Auto",
        "Quality: Responsive",
        "Quality: Balanced",
        "Quality: Sharp",
    ],
    seconds_left: "s left",
    ended: "The session has ended",
    declined: "The other side declined",
    no_answer: "No answer from the other side",
    wrong_password: "Wrong password",
    retry_in: |n| format!("Try again in {n} s"),
    reconnect_in: |n| format!("Reconnecting by itself in {n} s"),
    key_mismatch: "Device key mismatch",
    busy: "Another session is in use",
    version_mismatch: "Version mismatch",
    no_response: "No response",
    kicked: "The other side ended the session",
    refused: "The connection was refused",
    needs_otp: "This computer needs a one-time password",
    clipboard: "Clipboard",
    clip_send: "Send clipboard",
    clip_recv: "Receive clipboard",
    files: "Files",
    send_file: "Send",
    path_hint: "File or folder on this computer to send",
    drop_hint: "You can also drop files or folders on this window",
    no_transfers: "No transfers yet",
    to_remote: "Sent",
    from_remote: "Received",
    clipboard_sending: "Sending",
    clipboard_receiving: "Receiving",
    transfer_state: |s| match s {
        TransferState::Preparing => "Preparing",
        TransferState::Waiting => "Waiting",
        TransferState::Active => "Transferring",
        TransferState::Done => "Done",
        TransferState::Failed => "Failed",
        TransferState::ReceivedNotSaved => "File received but could not be saved.",
        TransferState::Cancelled => "Cancelled",
    },
    // M3-MON
    display_n: |n| format!("Display {n}"),
    // B5-HEADLESS
    no_display: "No display is connected to the remote computer. The screen appears on its own once one is connected",
    // B5-UX
    send_note: "The other computer saves it in Downloads/BesideDesk (its default folder)",
    path_missing: "No such file or folder on this computer",
    // B6-SECDESK
    ctrl_alt_del: "Send Ctrl+Alt+Del",
    // SEC-AUTHZ-7
    notice_input_paused: "The remote computer paused input",
    notice_capture_paused: "Screen sharing is paused on the remote computer",
    notice_host_permission: "The remote computer lacks a permission; some features stopped",
    notice_from_host: "Remote computer: ",
    reconnect: "Reconnect",
    reconnect_now: "Reconnect now",
    return_to_app: "Return to app",
    pick_files: "Choose files…",
    pick_folder: "Choose folder…",
    open_folder: "Open received folder",
    fullscreen: "Full screen",
    exit_fullscreen: "Exit full screen",
    more: "More",
    path_kind: |p| match p {
        PathKind::Lan => "LAN",
        PathKind::Direct => "Direct",
        PathKind::Relay => "Relay",
        PathKind::Tailnet => "Tailscale",
        PathKind::Memory => "",
    },
    primary: "primary",
    position: |x, y| format!("at {x}, {y}"),
    showing: "Showing",
    signin_handoff: "The remote PC is locked. Connecting to its sign-in screen service.",
    service_key_unknown: "The sign-in service key is unknown. Connect once with the one-time password, then try again.",
    signin_refused: "The remote PC's sign-in screen service does not allow this device. Run 'besidedesk service setup' as administrator on the remote PC. Once it is unlocked, [Reconnect] reaches the app.",
    preference_save_failed: "Could not save view preferences.",
    cancel_rejected: "Could not request transfer cancellation. Try again.",
    send_queue_full: "Too many at once: some files were not sent. Send the rest again in a moment.",
    clipboard_items: |n| {
        if n == 1 {
            "1 item".into()
        } else {
            format!("{n} items")
        }
    },
    clipboard_remaining: |size| format!("{size} remaining"),
    clipboard_ready: "Ready to paste",
    clipboard_sent: "Files sent to the remote computer",
    clipboard_transfer_failed: "Could not transfer or verify the files",
    clipboard_changed: "The clipboard changed before the files were ready",
    clipboard_publish_failed: "Could not put the files on the clipboard",
    clipboard_skipped: |reason| {
        use rc_core::ClipboardSkipReason::*;
        match reason {
            UnsupportedType => {
                "Clipboard file copy skipped. The selection contains a link or an unsupported file type."
            }
            InvalidName => {
                "Clipboard file copy skipped. The selection contains a name that cannot be copied."
            }
            Unreadable => {
                "Clipboard file copy skipped. The selection is unavailable or cannot be read."
            }
            DropInProgress => "Clipboard file copy skipped. A screen drop is in progress.",
            InvalidRemoteList => {
                "Clipboard file copy skipped. The remote file list is invalid or exceeds clipboard limits."
            }
        }
    },
    clip_files_over_limit: "Too many or too large for the clipboard: use the Files panel",
    drop_unavailable: "Screen drop unavailable. Send the files from the Files panel.",
    drop_clipboard_only: "Could not paste at the drop location. The files are on the remote clipboard.",
    notice_clip_files_over_limit: "Copied files on the remote computer are too many or too large: use the Files panel or banner",
};
