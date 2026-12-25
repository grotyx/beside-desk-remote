//! Bahasa Indonesia (Indonesian). Fields left out fall back to English.

use super::{EN, S, SoundLabels};
use crate::viewer::style::{EN as VIEWER_EN, Strings};
use rc_core::CloseReason;

fn close_reason(r: CloseReason) -> &'static str {
    use CloseReason::*;
    match r {
        LocalClose => "ditutup dari sini",
        Denied => "ditolak",
        ConsentTimeout => "waktu persetujuan habis",
        AuthFailed => "autentikasi gagal",
        RateLimited { .. } => "percobaan dibatasi",
        Busy => "sesi lain aktif",
        VersionMismatch => "versi tidak cocok",
        Policy => "diblokir kebijakan",
        Kicked => "diakhiri pihak lain",
        PermissionViolation => "pelanggaran izin",
        ProtocolError => "kesalahan protokol",
        Timeout => "tidak ada respons",
        Network => "jaringan terputus",
        HostKeyMismatch => "kunci perangkat tidak cocok",
        Shutdown => "aplikasi ditutup",
        OtpRequired => "perlu kata sandi sekali pakai",
    }
}

#[allow(clippy::needless_update)] // keeps `..EN` as the fallback for fields added later
pub const TEXT: S = S {
    sound: SoundLabels {
        label: "Suara komputer",
        warning: "Panggilan dan notifikasi bisa terdengar.",
        remember: "Mengingat perangkat juga menyimpan izin yang dipilih.",
        existing_device: "Untuk menyimpan perubahan, edit akses perangkat ini di Pengaturan.",
        account_warning: "Berlaku untuk semua perangkat yang tercakup aturan akun ini.",
        preset: "Semua kecuali suara",
        enable_device: "Aktifkan suara untuk perangkat ini",
        sharing: "Sedang membagikan suara komputer",
        sharing_paused: "Berbagi suara komputer dijeda",
        stop: "Hentikan berbagi suara",
        request: "Minta suara",
        mute: "Bisukan",
        volume: "Volume",
        states: [
            "Siap",
            "Sedang diputar",
            "Berhenti",
            "Audio sedang digunakan",
            "Audio tidak tersedia",
            "Suara ditolak",
            "Dijeda karena koneksi lambat",
            "Dijeda",
        ],
    },
    transfer_state,
    app_name: "BesideDesk",
    mac_permissions_host: "Izinkan BesideDesk di Privasi & Keamanan › Perekaman Layar dan Aksesibilitas, lalu buka lagi",
    share_title: "Bagikan komputer ini",
    ready: "Siap",
    paused: "Permintaan masuk dijeda",
    sharing_now: "Sedang berbagi",
    sharing_off: "Berbagi nonaktif",
    sharing_off_body: "Komputer ini tidak dibagikan pada sesi aplikasi ini. Anda tetap bisa terhubung ke komputer lain.",
    my_id: "ID saya",
    my_address: "Alamat saya",
    no_address: "Mencari alamat",
    otp: "Kata sandi sekali pakai",
    otp_none: "Belum ada kata sandi · buat yang baru",
    otp_hidden: "Kata sandi sekali pakai, disembunyikan",
    copy: "Salin",
    copied: "Disalin ke papan klip",
    hide: "Sembunyikan",
    show: "Tampilkan",
    refresh: "Sandi baru",
    remaining: |s| format!("sisa {}:{:02}", s / 60, s % 60),
    approve_note: "Anda menyetujui setiap sesi sebelum berbagi dimulai.",
    pause_incoming: "Jeda permintaan masuk",
    resume_incoming: "Lanjutkan permintaan masuk",
    connect_title: "Hubungkan ke komputer lain",
    detected_id: "Dikenali sebagai ID perangkat",
    detected_ip: "Dikenali sebagai alamat IP",
    detected_host: "Dikenali sebagai nama host",
    detect_empty: "Masukkan ID atau alamat yang tampil di layar pihak lain.",
    detect_bad: "Bukan ID atau alamat.",
    connect: "Hubungkan",
    connect_to: |t| format!("Hubungkan ke {t}"),
    otp_help: "Masukkan kata sandi 8 digit yang tampil di layar lain, atau kosongkan jika komputer itu mengizinkan Anda masuk tanpanya.",
    otp_help_pinned: "Jika perangkat ini mengingat Anda, kolom boleh dikosongkan. Pihak lain tetap harus mengizinkan.",
    cancel: "Batal",
    verify: "Verifikasi kata sandi",
    launch_failed: |e| format!("Tidak dapat membuka jendela koneksi: {e}"),
    consent_title: "Permintaan berbagi layar",
    consent_sub: "Seseorang ingin melihat layar komputer ini.",
    new_device: "Perangkat baru",
    peer_name: "Nama",
    peer_name_note: "dipilih oleh peminta",
    device: "Perangkat",
    route: "Jalur",
    tailnet_id: "Identitas Tailscale",
    scam_title: "Jika telepon tak terduga meminta Anda memasang aplikasi atau mengirim uang, jangan bagikan layar.",
    scam_body: "Mengetahui kata sandi Anda tidak membuat seseorang menjadi petugas yang tepercaya.",
    allow_header: "Izinkan untuk sesi ini",
    perm_view: "Lihat layar",
    perm_control: "Kendali keyboard dan mouse",
    perm_control_note: "memungkinkan mereka menjalankan aplikasi dan mengubah berkas",
    expires: |s| format!("Permintaan berakhir dalam {}:{:02}", s / 60, s % 60),
    deny: "Tolak",
    allow: "Izinkan berbagi layar",
    allow_wait: |s| format!("Izinkan berbagi layar · {s} dtk"),
    esc_hint: "Tekan Esc untuk menolak",
    denied_toast: "Permintaan ditolak",
    allowed_toast: "Berbagi layar diizinkan",
    banner_title: "Sedang berbagi · BesideDesk",
    banner_sharing: "Sedang berbagi",
    banner_view: "Melihat",
    banner_view_control: "Melihat dan mengendalikan",
    banner_input_paused: "Kendali dijeda",
    stop_control: "Hentikan kendali",
    resume_control: "Lanjutkan kendali",
    disconnect: "Putuskan",
    path_lan: "LAN",
    path_direct: "Internet, langsung",
    path_relay: "Lewat server relai aplikasi",
    path_tailnet: "Tailscale",
    path_memory: "Dalam memori (uji)",
    nav_home: "Beranda",
    nav_devices: "Buku alamat",
    nav_history: "Riwayat",
    nav_settings: "Pengaturan",
    nav_group: "Bagian",
    other_addrs: |a| format!("Juga: {a}"),
    conn_kind: "Hubungkan lewat",
    tab_id: "ID",
    tab_ip: "IP / LAN",
    tab_tailscale: "Tailscale",
    tailscale_later: "Tailscale hadir di M4.",
    id_needs_server: "Koneksi lewat ID memerlukan server ID (Pengaturan).",
    partner_id: "ID mitra",
    partner_addr: "Alamat IP atau nama host mitra",
    hint_id: "123 456 789",
    hint_ip: "192.168.0.20 atau pc.local",
    detect_empty_id: "Masukkan ID 9 digit yang tampil di layar pihak lain.",
    detect_bad_id: "Bukan ID 9 digit. Untuk alamat IP, pilih IP / LAN.",
    detect_bad_ip: "Bukan alamat IP atau nama host.",
    recent: "Terbaru",
    recent_empty: "Belum ada koneksi.",
    recent_fill: |t| format!("{t}, isi ke kolom"),
    unverified: "Belum diverifikasi",
    last_try: |t| format!("Terakhir dicoba {t}"),
    fingerprint: "Sidik jari",
    not_connected_yet: "Belum pernah terhubung",
    add_device: "Tambah perangkat",
    edit_device: "Ubah perangkat",
    edit: "Ubah",
    book_empty: "Belum ada perangkat tersimpan.",
    book_empty_body: "Simpan ID atau alamat untuk terhubung dalam satu langkah.",
    book_note: "Nama ini Anda yang menentukan. Nama ini tidak berasal dari perangkat.",
    name: "Nama",
    name_hint: "PC kantor",
    target: "ID atau alamat",
    name_empty: "Masukkan nama.",
    save: "Simpan",
    delete: "Hapus",
    book_error: |e| {
        format!(
            "Tidak dapat membaca buku alamat ({e}). Perbaiki atau pindahkan berkasnya, lalu buka lagi."
        )
    },
    save_failed: |e| format!("Tidak dapat menyimpan: {e}"),
    history_empty: "Belum ada catatan.",
    history_note: "Layar, kata sandi, dan teks yang diketik tidak pernah dicatat.",
    history_corrupt: "Pemeriksaan integritas log gagal",
    history_corrupt_body: |e| {
        format!(
            "Log telah diubah atau terpotong ({e}). Sesi baru ditolak sampai masalah ini diperbaiki."
        )
    },
    unknown_device: "Perangkat tak dikenal",
    ev_session_start: "Sesi dimulai",
    ev_session_end: "Sesi berakhir",
    ev_auth_ok: "Kata sandi diterima",
    ev_auth_fail: "Kata sandi ditolak",
    ev_allowed: "Berbagi diizinkan",
    ev_denied: "Berbagi ditolak",
    ev_rate: "Percobaan dibatasi",
    ev_perm: "Izin diubah",
    ev_otp: "Kata sandi baru dibuat",
    ev_violation: "Pelanggaran protokol",
    ev_device_not_saved: "Perangkat tidak disimpan",
    ev_other: "Peristiwa lain",
    retry_after: |s| format!("tunggu {s} dtk"),
    prev: "Sebelumnya",
    next: "Berikutnya",
    page_of: |a, b| format!("{a} dari {b}"),
    close_reason,
    sec_general: "Umum",
    about: "Tentang",
    about_terms: "Dilisensikan dengan AGPL-3.0-only dan disediakan tanpa jaminan.",
    about_star_note: "Suka BesideDesk? Bintang di GitHub membantu orang lain menemukannya.",
    about_star: "Beri bintang di GitHub",
    about_manual: "Panduan pengguna",
    about_homepage: "Situs web",
    about_privacy: "Kebijakan Privasi",
    about_license: "Lisensi",
    about_notices: "Pemberitahuan sumber terbuka",
    sec_access: "Akses jarak jauh",
    sec_advanced: "Lanjutan",
    sec_network: "Jaringan",
    language: "Bahasa",
    theme: "Tema",
    theme_system: "Sistem",
    theme_light: "Terang",
    theme_dark: "Gelap",
    motion: "Gerakan",
    motion_system: "Sistem",
    motion_reduced: "Kurangi",
    motion_off: "Mati",
    incoming: "Izinkan koneksi masuk",
    incoming_help: "Mati: tidak ada yang bisa terhubung. Hidup: Anda tetap menyetujui setiap sesi.",
    host_label: "Nama komputer",
    host_label_help: "Ditampilkan ke pihak lain saat Anda terhubung.",
    lan: "Penemuan LAN",
    lan_help: "Perangkat di jaringan ini dapat menemukan komputer ini. Namanya tidak diumumkan.",
    relay: "Gunakan server relai",
    relay_help: "Relai hanya dipakai bila koneksi langsung gagal. Layar dan input tetap terenkripsi, dan jalur ditampilkan sebagai \"relai\".",
    relay_urls: "URL server relai (satu per baris)",
    directory: "URL server ID",
    directory_help: "Kosongkan untuk terhubung hanya lewat IP.",
    url_hint: "https://relay.example.com",
    dir_hint: "https://id.example.com",
    url_bad: "Masukkan URL yang diawali http:// atau https://.",
    relay_need_url: "Masukkan minimal satu URL untuk memakai relai.",
    ports: "Port",
    quic_port: "Port koneksi",
    probe_port: "Port pemeriksaan",
    port_bad: "Masukkan dua angka berbeda dari 1 sampai 65535.",
    restart_note: "Perubahan port dan jaringan berlaku pada peluncuran berikutnya.",
    config_error: |e| {
        format!(
            "Tidak dapat membaca berkas pengaturan ({e}). Penyimpanan diblokir agar berkas tidak tertimpa."
        )
    },
    remember_device: "Ingat perangkat ini",
    remember_note: "Tidak mengizinkan akses tanpa pengawasan",
    // B9-AUTO
    vd_section: "Layar",
    vd_mac_title: "Buat layar sementara jika tidak ada monitor",
    vd_mac_help: "Membuat layar 1920×1080 untuk sesi berbagi yang diizinkan dan menghapusnya saat sesi selesai.",
    vd_mac_active: "Layar sementara aktif",
    vd_title: "Layar virtual",
    vd_installed: "Terpasang. Menyala sendiri saat tidak ada monitor yang terhubung",
    vd_missing: "Tidak terpasang. Pasang ulang BesideDesk untuk menambahkannya",
    no_display_fix_win: "Layar virtual di Pengaturan → Akses jarak jauh ›",
    // B11-TAILACL: connect without an OTP; Settings → Security → Tailscale access
    otp_needed: "Komputer ini memerlukan kata sandi sekali pakai. Masukkan kode 8 digit yang tampil di layarnya.",
    ts_acl_title: "Akses Tailscale",
    ts_acl_help: "Perangkat Tailscale mana yang boleh terhubung tanpa kata sandi sekali pakai. Identitas perangkat ditentukan oleh Tailscale di komputer ini, bukan oleh pihak lain.",
    ts_acl_account: "Perangkat yang masuk dengan akun Tailscale saya",
    ts_acl_account_help: |l| {
        format!(
            "Akun Anda di sini: {l}. Akun lain dan perangkat yang dibagikan kepada Anda tidak pernah termasuk."
        )
    },
    ts_acl_account_unknown: "Tailscale tidak berjalan di sini sehingga akun tidak diketahui: aturan ini tidak berlaku untuk perangkat apa pun.",
    ts_acl_otp: "Perlu kata sandi",
    ts_acl_ask: "Tanya saya",
    ts_acl_allow: "Izinkan tanpa bertanya",
    ts_acl_use_account: "Aturan akun",
    ts_acl_devices: "Perangkat Tailscale",
    ts_acl_devices_help: "Aturan perangkat mengalahkan aturan akun. Perangkat dari akun lain (dibagikan kepada Anda) hanya bisa masuk lewat aturannya sendiri.",
    ts_acl_online: "daring",
    ts_acl_offline: "luring",
    ts_acl_none: "Belum ada perangkat Tailscale",
    ts_acl_warn_account: "Siapa pun yang memakai perangkat yang masuk dengan akun Tailscale Anda dapat mengendalikan komputer ini tanpa konfirmasi. Perangkat yang dicuri tetap punya akses sampai Anda menghapusnya dari tailnet. Semua yang berjalan di perangkat itu dianggap sebagai perangkat itu: akun lain di dalamnya, kontainer, dan mesin virtual.",
    ts_acl_warn_device: "Siapa pun yang memakai perangkat ini dapat mengendalikan komputer ini tanpa konfirmasi. Jika dicuri, perangkat ini tetap punya akses sampai Anda menghapusnya dari tailnet. Semua yang berjalan di perangkat itu dianggap sebagai perangkat itu: akun lain di dalamnya, kontainer, dan mesin virtual.",
    ts_acl_key: |k| format!("Sidik jari aplikasi {k}"),
    ts_acl_key_help: "Hanya aplikasi dengan sidik jari ini yang masuk tanpa ditanya; aplikasi lain dari perangkat itu ditanyakan dulu.",
    ts_acl_forget_key: "Lupakan sidik jari",
    // B12-UPDATE
    update_title: |v| format!("Versi {v}"),
    update_automatic: "Pembaruan otomatis",
    update_check_now: "Periksa sekarang",
    update_install_now: "Perbarui sekarang",
    update_checking: "Memeriksa pembaruan…",
    update_installing: "Memperbarui…",
    update_changing: "Mengubah pengaturan…",
    update_held: |d| {
        format!(
            "Pembaruan, termasuk perbaikan keamanan, tertunda selama {d} hari karena sesi, jendela penampil, atau kunci pembaruan masih aktif."
        )
    },
    update_session_busy: "Tutup jendela penampil atau tunggu sesi jarak jauh berakhir, lalu tekan Perbarui sekarang lagi.",
    update_failed: "Tindakan pembaruan gagal",
    update_unknown: "Belum memeriksa versi baru",
    update_latest: "Anda memakai versi terbaru",
    update_pending: |v| format!("Versi baru {v}: terpasang sendiri saat tidak ada yang terhubung"),
    update_available: |v| format!("Versi {v} tersedia"),
    update_installed: |v| format!("{v} terpasang, menunggu dimulai ulang"),
    updated_toast: |v| format!("BesideDesk diperbarui ke {v}"),
    ..EN
};

fn transfer_state(state: rc_core::TransferState) -> &'static str {
    if state == rc_core::TransferState::ReceivedNotSaved {
        "Berkas diterima, tetapi tidak dapat disimpan."
    } else {
        (EN.transfer_state)(state)
    }
}

#[allow(clippy::needless_update)]
pub const VIEWER: Strings = Strings {
    translate_shortcuts: "Sesuaikan pintasan dengan komputer jarak jauh",
    translate_shortcuts_hint: "Nonaktifkan opsi ini untuk mengirim Ctrl+C ke Terminal di Mac.",
    #[cfg(target_os = "macos")]
    shortcuts: crate::viewer::style::ShortcutStrings {
        label: "Kirim pintasan ke komputer jarak jauh",
        hint: "Klik di luar jendela atau tekan Control+Option+Command+Esc untuk menjeda penerusan pintasan.",
        input_monitoring: "Buka pengaturan Pemantauan Input",
        permissions: "Izinkan Aksesibilitas di Pengaturan Sistem",
    },
    sound: &TEXT.sound,
    transfer_state,
    cancel_rejected: "Permintaan pembatalan transfer gagal. Coba lagi.",
    preference_save_failed: "Pengaturan tampilan tidak dapat disimpan.",
    clipboard_skipped: |reason| {
        use rc_core::ClipboardSkipReason::*;
        match reason {
            UnsupportedType => {
                "Berkas papan klip tidak disalin karena pilihan berisi tautan atau jenis berkas yang tidak didukung."
            }
            InvalidName => {
                "Berkas papan klip tidak disalin karena pilihan berisi nama yang tidak dapat disalin."
            }
            Unreadable => {
                "Berkas papan klip tidak disalin karena pilihan tidak tersedia atau tidak dapat dibaca."
            }
            DropInProgress => {
                "Berkas papan klip tidak disalin karena proses melepas berkas ke layar sedang berlangsung."
            }
            InvalidRemoteList => {
                "Berkas tidak disalin karena daftar berkas jarak jauh tidak valid atau melebihi batas papan klip."
            }
        }
    },
    dialing: "Mencari komputer",
    authenticating: "Memeriksa kata sandi",
    awaiting_consent: "Menunggu persetujuan",
    preparing: "Menyiapkan layar",
    cancel: "Batal",
    end: "Akhiri",
    close: "Tutup",
    encrypted: "Terenkripsi",
    view_only: "Hanya lihat",
    controlling: "Mengendalikan",
    request_control: "Minta kendali",
    requested: "Diminta",
    fit: "Pas jendela",
    actual: "100 %",
    quality: [
        "Kualitas: Otomatis",
        "Kualitas: Responsif",
        "Kualitas: Seimbang",
        "Kualitas: Tajam",
    ],
    seconds_left: "dtk tersisa",
    ended: "Sesi telah berakhir",
    declined: "Pihak lain menolak",
    no_answer: "Tidak ada jawaban dari pihak lain",
    wrong_password: "Kata sandi salah",
    retry_in: |n| format!("Coba lagi dalam {n} dtk"),
    key_mismatch: "Kunci perangkat tidak cocok",
    busy: "Sesi lain sedang digunakan",
    version_mismatch: "Versi tidak cocok",
    no_response: "Tidak ada respons",
    kicked: "Pihak lain mengakhiri sesi",
    refused: "Koneksi ditolak",
    needs_otp: "Komputer ini memerlukan kata sandi sekali pakai",
    ..VIEWER_EN
};
