//! 日本語 (Japanese). Fields left out fall back to English.

use super::{EN, S, SoundLabels};
use crate::viewer::style::{EN as VIEWER_EN, Strings};
use rc_core::CloseReason;

#[allow(clippy::needless_update)] // keeps the English fallback for fields added later
pub const TEXT: S = S {
    sound: SoundLabels {
        label: "コンピューターの音声",
        warning: "通話や通知の音も聞こえます。",
        remember: "端末を記憶すると、選んだ権限も保存されます。",
        existing_device: "この端末の権限を保存するには、設定で端末のアクセス権を変更してください。",
        account_warning: "このアカウントルールの対象となるすべての端末に適用されます。",
        preset: "音声以外すべて",
        enable_device: "この端末の音声を有効にする",
        sharing: "コンピューターの音声を共有中",
        sharing_paused: "コンピューターの音声共有を一時停止中",
        stop: "音声共有を停止",
        request: "音声をリクエスト",
        mute: "ミュート",
        volume: "音量",
        states: [
            "準備完了",
            "再生中",
            "停止",
            "音声は使用中",
            "音声を利用できません",
            "音声が拒否されました",
            "回線が遅いため一時停止",
            "一時停止",
        ],
    },
    transfer_state,
    app_name: "BesideDesk",
    mac_permissions_host: "プライバシーとセキュリティ › 画面収録とアクセシビリティで BesideDesk を許可し、開き直してください",
    share_title: "このコンピュータを共有",
    ready: "受付中",
    paused: "受信を一時停止中",
    sharing_now: "共有中",
    sharing_off: "共有オフ",
    sharing_off_body: "今回の起動ではこのコンピュータを共有していません。他のコンピュータへの接続は可能です。",
    my_id: "自分のID",
    my_address: "自分のアドレス",
    no_address: "アドレスを確認中",
    otp: "ワンタイムパスワード",
    otp_none: "パスワードなし · 新しく発行してください",
    otp_hidden: "ワンタイムパスワード、非表示",
    copy: "コピー",
    copied: "クリップボードにコピーしました",
    hide: "隠す",
    show: "表示",
    refresh: "新しいパスワード",
    remaining: |s| format!("残り {}:{:02}", s / 60, s % 60),
    approve_note: "共有を始める前に、毎回あなたが承認します。",
    pause_incoming: "受信を一時停止",
    resume_incoming: "受信を再開",
    connect_title: "他のコンピュータに接続",
    detected_id: "デバイスIDとして認識",
    detected_ip: "IPアドレスとして認識",
    detected_host: "ホスト名として認識",
    detect_empty: "相手の画面に表示されているIDまたはアドレスを入力してください。",
    detect_bad: "IDまたはアドレスの形式ではありません。",
    connect: "接続",
    connect_to: |t| format!("{t}に接続"),
    otp_help: "相手の画面に表示された8桁のパスワードを入力してください。相手のコンピュータがパスワードなしで許可している場合は空欄のままで構いません。",
    otp_help_pinned: "このデバイスが前回の接続を記憶している場合は空欄でも構いません。相手の許可は引き続き必要です。",
    cancel: "キャンセル",
    verify: "パスワードを確認",
    launch_failed: |e| format!("接続ウィンドウを開けませんでした: {e}"),
    consent_title: "画面共有のリクエスト",
    consent_sub: "誰かがこのコンピュータの画面を見ようとしています。",
    new_device: "新しいデバイス",
    peer_name: "名前",
    peer_name_note: "リクエストした側が設定した名前",
    device: "デバイス",
    route: "接続経路",
    tailnet_id: "Tailscale ID情報",
    scam_title: "突然の電話でアプリのインストールや送金を求められた場合は、共有しないでください。",
    scam_body: "パスワードを知っていても、信頼できる担当者とは限りません。",
    allow_header: "今回許可する操作",
    perm_view: "画面を見る",
    perm_control: "キーボードとマウスの操作",
    perm_control_note: "アプリの実行やファイルの変更が可能になります",
    expires: |s| format!("リクエストの有効期限まで {}:{:02}", s / 60, s % 60),
    deny: "拒否",
    allow: "画面共有を許可",
    allow_wait: |s| format!("画面共有を許可 · {s}秒"),
    esc_hint: "Escで拒否",
    denied_toast: "リクエストを拒否しました",
    allowed_toast: "画面共有を許可しました",
    banner_title: "共有中 · BesideDesk",
    banner_sharing: "共有中",
    banner_view: "閲覧中",
    banner_view_control: "閲覧と操作",
    banner_input_paused: "操作を停止中",
    stop_control: "操作を停止",
    resume_control: "操作を再開",
    disconnect: "切断",
    path_lan: "LAN",
    path_direct: "インターネット直接",
    path_relay: "アプリの中継サーバー経由",
    path_tailnet: "Tailscale",
    path_memory: "メモリ内(テスト)",
    nav_home: "ホーム",
    nav_devices: "アドレス帳",
    nav_history: "履歴",
    nav_settings: "設定",
    nav_group: "セクション",
    other_addrs: |a| format!("その他: {a}"),
    conn_kind: "接続方法",
    tab_id: "ID",
    tab_ip: "IP / LAN",
    tab_tailscale: "Tailscale",
    tailscale_later: "TailscaleはM4で対応予定です。",
    id_needs_server: "IDで接続するには、設定でIDサーバーを指定する必要があります。",
    partner_id: "相手のID",
    partner_addr: "相手のIPアドレスまたはホスト名",
    hint_id: "123 456 789",
    hint_ip: "192.168.0.20 または pc.local",
    detect_empty_id: "相手の画面に表示されている9桁のIDを入力してください。",
    detect_bad_id: "9桁のIDではありません。IPアドレスの場合は「IP / LAN」を選んでください。",
    detect_bad_ip: "IPアドレスまたはホスト名の形式ではありません。",
    recent: "最近の接続",
    recent_empty: "接続履歴はまだありません。",
    recent_fill: |t| format!("{t}、入力欄に入力"),
    unverified: "未確認",
    last_try: |t| format!("最終試行 {t}"),
    fingerprint: "フィンガープリント",
    not_connected_yet: "未接続",
    add_device: "デバイスを追加",
    edit_device: "デバイスを編集",
    edit: "編集",
    book_empty: "保存したデバイスはありません。",
    book_empty_body: "IDやアドレスを保存しておくと、ワンステップで接続できます。",
    book_note: "この名前はあなたが付けたものです。相手のデバイスから送られた名前ではありません。",
    name: "名前",
    name_hint: "仕事用PC",
    target: "IDまたはアドレス",
    name_empty: "名前を入力してください。",
    save: "保存",
    delete: "削除",
    book_error: |e| {
        format!(
            "アドレス帳を読み込めませんでした ({e})。ファイルを修正または移動してから、もう一度開いてください。"
        )
    },
    save_failed: |e| format!("保存できませんでした: {e}"),
    history_empty: "記録はまだありません。",
    history_note: "画面、パスワード、入力した文字は記録されません。",
    history_corrupt: "ログの整合性チェックに失敗しました",
    history_corrupt_body: |e| {
        format!(
            "ログが変更または切り詰められています ({e})。修正するまで新しいセッションは開始できません。"
        )
    },
    unknown_device: "不明なデバイス",
    ev_session_start: "セッション開始",
    ev_session_end: "セッション終了",
    ev_auth_ok: "パスワード承認",
    ev_auth_fail: "パスワード拒否",
    ev_allowed: "共有を許可",
    ev_denied: "共有を拒否",
    ev_rate: "試行回数を制限",
    ev_perm: "権限を変更",
    ev_otp: "新しいパスワードを発行",
    ev_violation: "プロトコル違反",
    ev_device_not_saved: "デバイスを保存しませんでした",
    ev_other: "その他のイベント",
    retry_after: |s| format!("{s}秒待機"),
    prev: "前へ",
    next: "次へ",
    page_of: |a, b| format!("{a} / {b}"),
    close_reason: close_reason_ja,
    sec_general: "一般",
    about: "製品情報",
    about_terms: "AGPL-3.0-only ライセンスで提供され、いかなる保証もありません。",
    about_star_note: "BesideDesk が気に入ったら、GitHub でスターを付けてください。他の人が見つけやすくなります。",
    about_star: "GitHub でスターを付ける",
    about_manual: "ユーザーマニュアル",
    about_homepage: "ホームページ",
    about_privacy: "プライバシーポリシー",
    about_license: "ライセンス",
    about_notices: "オープンソースに関する通知",
    sec_access: "リモート接続",
    sec_advanced: "詳細設定",
    sec_network: "ネットワーク",
    language: "言語",
    theme: "テーマ",
    theme_system: "システム",
    theme_light: "ライト",
    theme_dark: "ダーク",
    motion: "アニメーション",
    motion_system: "システム",
    motion_reduced: "控えめ",
    motion_off: "オフ",
    incoming: "受信接続を許可",
    incoming_help: "オフ: 誰も接続できません。オン: 毎回あなたが承認します。",
    host_label: "コンピュータ名",
    host_label_help: "接続時に相手側に表示されます。",
    lan: "LAN内で検出",
    lan_help: "このネットワーク上のデバイスがこのコンピュータを見つけられます。名前は通知されません。",
    relay: "中継サーバーを使う",
    relay_help: "中継サーバーは、直接接続できない場合にのみ使われます。画面と入力は暗号化されたままで、経路には「中継」と表示されます。",
    relay_urls: "中継サーバーのURL (1行に1つ)",
    directory: "IDサーバーのURL",
    directory_help: "空欄の場合は、IPのみで接続します。",
    url_hint: "https://relay.example.com",
    dir_hint: "https://id.example.com",
    url_bad: "http:// または https:// で始まるURLを入力してください。",
    relay_need_url: "中継サーバーを使うには、URLを1つ以上入力してください。",
    ports: "ポート",
    quic_port: "接続ポート",
    probe_port: "確認ポート",
    port_bad: "1〜65535の異なる2つの数字を入力してください。",
    restart_note: "ポートとネットワークの変更は、次回の起動時に反映されます。",
    config_error: |e| {
        format!(
            "設定ファイルを読み込めませんでした ({e})。上書きを防ぐため、保存を無効にしています。"
        )
    },
    remember_device: "このデバイスを記憶",
    remember_note: "無人アクセスは許可されません",
    // B9-AUTO
    vd_section: "ディスプレイ",
    vd_mac_title: "モニターがないときに一時ディスプレイを作成",
    vd_mac_help: "許可された画面共有用に1920×1080の画面を作成し、共有の終了時に削除します。",
    vd_mac_active: "一時ディスプレイを使用中",
    vd_title: "仮想ディスプレイ",
    vd_installed: "インストール済み。モニターが接続されていないときに自動でオンになります",
    vd_missing: "未インストール。BesideDesk を再インストールすると追加されます",
    no_display_fix_win: "設定 → リモート接続で仮想ディスプレイを確認 ›",
    // B11-TAILACL: connect without an OTP; Settings → Security → Tailscale access
    otp_needed: "このコンピュータにはワンタイムパスワードが必要です。相手の画面に表示された8桁のコードを入力してください。",
    ts_acl_title: "Tailscale アクセス",
    ts_acl_help: "ワンタイムパスワードなしで接続できる Tailscale デバイスを決めます。デバイスが誰かはこのコンピュータの Tailscale が確認し、相手の申告は使いません。",
    ts_acl_account: "自分の Tailscale アカウントでログインしているデバイス",
    ts_acl_account_help: |l| {
        format!(
            "このコンピュータのアカウント: {l}。他のアカウントや共有されたデバイスは含まれません。"
        )
    },
    ts_acl_account_unknown: "このコンピュータで Tailscale が動いていないためアカウントが分かりません。このルールはどのデバイスにも適用されません。",
    ts_acl_otp: "パスワード必須",
    ts_acl_ask: "確認する",
    ts_acl_allow: "確認せずに許可",
    ts_acl_use_account: "アカウントのルール",
    ts_acl_devices: "Tailscale デバイス",
    ts_acl_devices_help: "デバイスごとのルールがアカウントのルールより優先されます。他のアカウントのデバイス(共有されたもの)は、そのデバイスのルールでのみ接続できます。",
    ts_acl_online: "オンライン",
    ts_acl_offline: "オフライン",
    ts_acl_none: "Tailscale デバイスはまだありません",
    ts_acl_warn_account: "自分の Tailscale アカウントでログインしたデバイスを使う人は誰でも、確認なしでこのコンピュータを操作できるようになります。盗まれたデバイスは tailnet から削除するまでアクセスできます。そのデバイス上で動くもの（他のユーザーアカウント、コンテナ、仮想マシン）もすべてそのデバイスとして扱われます。",
    ts_acl_warn_device: "このデバイスを使う人は誰でも、確認なしでこのコンピュータを操作できるようになります。盗まれた場合は tailnet から削除するまでアクセスできます。そのデバイス上で動くもの（他のユーザーアカウント、コンテナ、仮想マシン）もすべてそのデバイスとして扱われます。",
    ts_acl_key: |k| format!("アプリのフィンガープリント {k}"),
    ts_acl_key_help: "このフィンガープリントのアプリだけが確認なしで接続できます。そのデバイスの他のアプリは先に確認されます。",
    ts_acl_forget_key: "フィンガープリントを削除",
    // B12-UPDATE
    update_title: |v| format!("バージョン {v}"),
    update_automatic: "自動アップデート",
    update_check_now: "今すぐ確認",
    update_install_now: "今すぐアップデート",
    update_checking: "確認中…",
    update_installing: "アップデート中…",
    update_changing: "設定を変更中…",
    update_held: |d| {
        format!(
            "セッション、ビューアーのウィンドウ、または更新ロックにより、セキュリティ修正を含む更新が {d} 日間保留されています。"
        )
    },
    update_session_busy: "ビューアーのウィンドウを閉じるか、リモートセッションが終了するまで待ってから、もう一度「今すぐアップデート」を押してください。",
    update_failed: "アップデート操作に失敗しました",
    update_unknown: "新しいバージョンはまだ確認していません",
    update_latest: "最新バージョンです",
    update_pending: |v| format!("新しいバージョン {v}: 接続がないときに自動でインストールされます"),
    update_available: |v| format!("新しいバージョン {v} があります"),
    update_installed: |v| format!("{v} をインストールしました。再起動待ちです"),
    updated_toast: |v| format!("BesideDesk を {v} にアップデートしました"),
    ..EN
};

fn transfer_state(state: rc_core::TransferState) -> &'static str {
    if state == rc_core::TransferState::ReceivedNotSaved {
        "ファイルを受信しましたが、保存できませんでした。"
    } else {
        (EN.transfer_state)(state)
    }
}

#[allow(clippy::needless_update)] // keeps the English fallback for fields added later
pub const VIEWER: Strings = Strings {
    translate_shortcuts: "接続先に合わせてショートカットを変換",
    translate_shortcuts_hint: "MacのターミナルにCtrl+Cを送るには、このオプションをオフにします。",
    #[cfg(target_os = "macos")]
    shortcuts: crate::viewer::style::ShortcutStrings {
        label: "ショートカットを接続先のコンピューターに送る",
        hint: "ビューアーの外をクリックするか、Control+Option+Command+Esc キーを押すと、転送を一時停止します。",
        input_monitoring: "入力監視の設定を開く",
        permissions: "システム設定でアクセシビリティを許可",
    },
    sound: &TEXT.sound,
    transfer_state,
    cancel_rejected: "転送のキャンセルを要求できませんでした。もう一度お試しください。",
    preference_save_failed: "表示設定を保存できませんでした。",
    clipboard_skipped: |reason| {
        use rc_core::ClipboardSkipReason::*;
        match reason {
            UnsupportedType => {
                "リンクまたは未対応のファイル形式が含まれるため、クリップボードのファイルをコピーできませんでした。"
            }
            InvalidName => {
                "コピーできない名前が含まれるため、クリップボードのファイルをコピーできませんでした。"
            }
            Unreadable => {
                "選択項目が利用できないか、読み取れないため、クリップボードのファイルをコピーできませんでした。"
            }
            DropInProgress => {
                "画面へのドロップ処理中のため、クリップボードのファイルをコピーできませんでした。"
            }
            InvalidRemoteList => {
                "リモートのファイル一覧が無効か、クリップボードの上限を超えているため、ファイルをコピーできませんでした。"
            }
        }
    },
    dialing: "コンピュータを検索中",
    authenticating: "パスワードを確認中",
    awaiting_consent: "承認を待っています",
    preparing: "画面を準備中",
    cancel: "キャンセル",
    end: "終了",
    close: "閉じる",
    encrypted: "暗号化済み",
    view_only: "閲覧のみ",
    controlling: "操作中",
    request_control: "操作を要求",
    requested: "要求済み",
    fit: "ウィンドウに合わせる",
    actual: "100 %",
    quality: [
        "画質: 自動",
        "画質: 応答優先",
        "画質: バランス",
        "画質: 高精細",
    ],
    seconds_left: "秒後",
    ended: "セッションが終了しました",
    declined: "相手が拒否しました",
    no_answer: "相手から応答がありません",
    wrong_password: "パスワードが違います",
    retry_in: |n| format!("{n}秒後にもう一度お試しください"),
    key_mismatch: "デバイスキーが一致しません",
    busy: "別のセッションが使用中です",
    version_mismatch: "バージョンが一致しません",
    no_response: "応答なし",
    kicked: "相手がセッションを終了しました",
    refused: "接続が拒否されました",
    needs_otp: "このコンピュータにはワンタイムパスワードが必要です",
    ..VIEWER_EN
};

fn close_reason_ja(r: CloseReason) -> &'static str {
    use CloseReason::*;
    match r {
        LocalClose => "こちらで終了",
        Denied => "拒否",
        ConsentTimeout => "承認がタイムアウト",
        AuthFailed => "認証に失敗",
        RateLimited { .. } => "試行回数の制限",
        Busy => "別のセッションが進行中",
        VersionMismatch => "バージョン不一致",
        Policy => "ポリシーによりブロック",
        Kicked => "相手が終了",
        PermissionViolation => "権限違反",
        ProtocolError => "プロトコルエラー",
        Timeout => "応答なし",
        Network => "ネットワーク切断",
        HostKeyMismatch => "デバイスキー不一致",
        Shutdown => "アプリを終了",
        OtpRequired => "ワンタイムパスワードが必要",
    }
}
