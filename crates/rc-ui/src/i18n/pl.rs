//! Polski (Polish). Fields left out fall back to English.

use super::{EN, S, SoundLabels};
use crate::viewer::style::{EN as VIEWER_EN, Strings};
use rc_core::CloseReason;

fn close_reason(r: CloseReason) -> &'static str {
    use CloseReason::*;
    match r {
        LocalClose => "zamknięto tutaj",
        Denied => "odrzucono",
        ConsentTimeout => "upłynął czas zatwierdzenia",
        AuthFailed => "uwierzytelnianie nie powiodło się",
        RateLimited { .. } => "ograniczono liczbę prób",
        Busy => "trwa inna sesja",
        VersionMismatch => "niezgodność wersji",
        Policy => "zablokowano zasadą",
        Kicked => "zakończone przez drugą stronę",
        PermissionViolation => "naruszenie uprawnień",
        ProtocolError => "błąd protokołu",
        Timeout => "brak odpowiedzi",
        Network => "utracono sieć",
        HostKeyMismatch => "niezgodny klucz urządzenia",
        Shutdown => "aplikacja zamknięta",
        OtpRequired => "wymagane hasło jednorazowe",
    }
}

#[allow(clippy::needless_update)] // `..EN` stays as fallback for fields added later
pub const TEXT: S = S {
    sound: SoundLabels {
        label: "Dźwięk z komputera",
        warning: "Rozmowy i powiadomienia mogą być słyszalne.",
        remember: "Zapamiętanie urządzenia zapisuje wybrane uprawnienia.",
        existing_device: "Aby zapisać zmiany, edytuj uprawnienia tego urządzenia w ustawieniach.",
        account_warning: "Dotyczy wszystkich urządzeń objętych regułą tego konta.",
        preset: "Wszystko oprócz dźwięku",
        enable_device: "Włącz dźwięk dla tego urządzenia",
        sharing: "Udostępnianie dźwięku z komputera",
        sharing_paused: "Udostępnianie dźwięku z komputera wstrzymane",
        stop: "Przestań udostępniać dźwięk",
        request: "Poproś o dźwięk",
        mute: "Wycisz",
        volume: "Głośność",
        states: [
            "Gotowe",
            "Odtwarzanie",
            "Zatrzymano",
            "Dźwięk jest używany",
            "Dźwięk niedostępny",
            "Odmowa udostępnienia dźwięku",
            "Wstrzymano z powodu wolnego łącza",
            "Wstrzymano",
        ],
    },
    transfer_state,
    app_name: "BesideDesk",
    mac_permissions_host: "Zezwól BesideDesk w Prywatność i ochrona › Nagrywanie ekranu i Dostępność, a potem otwórz go ponownie",
    share_title: "Udostępnij ten komputer",
    ready: "Gotowy",
    paused: "Przyjmowanie wstrzymane",
    sharing_now: "Udostępnianie",
    sharing_off: "Udostępnianie wyłączone",
    sharing_off_body: "Ten komputer nie jest udostępniany w tym uruchomieniu. Nadal możesz łączyć się z innymi komputerami.",
    my_id: "Mój ID",
    my_address: "Mój adres",
    no_address: "Wyszukiwanie adresu",
    otp: "Hasło jednorazowe",
    otp_none: "Brak hasła · wygeneruj nowe",
    otp_hidden: "Hasło jednorazowe, ukryte",
    copy: "Kopiuj",
    copied: "Skopiowano do schowka",
    hide: "Ukryj",
    show: "Pokaż",
    refresh: "Nowe hasło",
    remaining: |s| format!("zostało {}:{:02}", s / 60, s % 60),
    approve_note: "Każdą sesję zatwierdzasz sam, zanim zacznie się udostępnianie.",
    pause_incoming: "Wstrzymaj przyjmowanie",
    resume_incoming: "Wznów przyjmowanie",
    connect_title: "Połącz z innym komputerem",
    detected_id: "Rozpoznano jako ID urządzenia",
    detected_ip: "Rozpoznano jako adres IP",
    detected_host: "Rozpoznano jako nazwę hosta",
    detect_empty: "Wpisz ID lub adres widoczny na drugim ekranie.",
    detect_bad: "To nie jest ID ani adres.",
    connect: "Połącz",
    connect_to: |t| format!("Połącz z: {t}"),
    otp_help: "Wpisz 8-cyfrowe hasło widoczne na drugim ekranie albo zostaw puste, jeśli tamten komputer wpuszcza cię bez niego.",
    otp_help_pinned: "Jeśli to urządzenie Cię zapamiętało, możesz zostawić to pole puste. Druga strona nadal musi wyrazić zgodę.",
    cancel: "Anuluj",
    verify: "Sprawdź hasło",
    launch_failed: |e| format!("Nie udało się otworzyć okna połączenia: {e}"),
    consent_title: "Prośba o udostępnienie ekranu",
    consent_sub: "Ktoś chce zobaczyć ekran tego komputera.",
    new_device: "Nowe urządzenie",
    peer_name: "Nazwa",
    peer_name_note: "wybrana przez proszącego",
    device: "Urządzenie",
    route: "Trasa",
    tailnet_id: "Tożsamość Tailscale",
    scam_title: "Jeśli niespodziewany telefon kazał Ci zainstalować aplikację lub wysłać pieniądze, nie udostępniaj.",
    scam_body: "To, że ktoś zna Twoje hasło, nie czyni go zaufanym konsultantem.",
    allow_header: "Zezwól na czas tej sesji",
    perm_view: "Podgląd ekranu",
    perm_control: "Sterowanie klawiaturą i myszą",
    perm_control_note: "pozwala uruchamiać aplikacje i zmieniać pliki",
    expires: |s| format!("Prośba wygaśnie za {}:{:02}", s / 60, s % 60),
    deny: "Odrzuć",
    allow: "Zezwól na udostępnianie",
    allow_wait: |s| format!("Zezwól na udostępnianie · {s} s"),
    esc_hint: "Esc, aby odrzucić",
    denied_toast: "Prośba odrzucona",
    allowed_toast: "Zezwolono na udostępnianie ekranu",
    banner_title: "Udostępnianie · BesideDesk",
    banner_sharing: "Udostępnianie",
    banner_view: "Podgląd",
    banner_view_control: "Podgląd i sterowanie",
    banner_input_paused: "Sterowanie wstrzymane",
    stop_control: "Zatrzymaj sterowanie",
    resume_control: "Wznów sterowanie",
    disconnect: "Rozłącz",
    path_lan: "LAN",
    path_direct: "Internet, bezpośrednio",
    path_relay: "Przez serwer przekazujący aplikacji",
    path_tailnet: "Tailscale",
    path_memory: "W pamięci (test)",
    nav_home: "Start",
    nav_devices: "Książka adresowa",
    nav_history: "Historia",
    nav_settings: "Ustawienia",
    nav_group: "Sekcja",
    other_addrs: |a| format!("Także: {a}"),
    conn_kind: "Połącz przez",
    tab_id: "ID",
    tab_ip: "IP / LAN",
    tab_tailscale: "Tailscale",
    tailscale_later: "Tailscale pojawi się w M4.",
    id_needs_server: "Połączenia przez ID wymagają serwera ID (Ustawienia).",
    partner_id: "ID drugiej strony",
    partner_addr: "Adres IP lub nazwa hosta drugiej strony",
    hint_id: "123 456 789",
    hint_ip: "192.168.0.20 lub pc.local",
    detect_empty_id: "Wpisz 9-cyfrowe ID widoczne na drugim ekranie.",
    detect_bad_id: "To nie jest 9-cyfrowe ID. Dla adresu IP wybierz IP / LAN.",
    detect_bad_ip: "To nie jest adres IP ani nazwa hosta.",
    recent: "Ostatnie",
    recent_empty: "Brak połączeń.",
    recent_fill: |t| format!("{t}, wstaw"),
    unverified: "Niezweryfikowane",
    last_try: |t| format!("Ostatnia próba {t}"),
    fingerprint: "Odcisk",
    not_connected_yet: "Jeszcze nie połączono",
    add_device: "Dodaj urządzenie",
    edit_device: "Edytuj urządzenie",
    edit: "Edytuj",
    book_empty: "Brak zapisanych urządzeń.",
    book_empty_body: "Zapisz ID lub adres, aby łączyć się jednym kliknięciem.",
    book_note: "Tę nazwę wybierasz Ty. Nie pochodzi z urządzenia.",
    name: "Nazwa",
    name_hint: "Komputer w pracy",
    target: "ID lub adres",
    name_empty: "Wpisz nazwę.",
    save: "Zapisz",
    delete: "Usuń",
    book_error: |e| {
        format!(
            "Nie udało się odczytać książki adresowej ({e}). Napraw lub przenieś plik, a potem otwórz ją ponownie."
        )
    },
    save_failed: |e| format!("Nie udało się zapisać: {e}"),
    history_empty: "Nic jeszcze nie zapisano.",
    history_note: "Ekrany, hasła i wpisywany tekst nigdy nie są zapisywane.",
    history_corrupt: "Kontrola integralności dziennika nie powiodła się",
    history_corrupt_body: |e| {
        format!(
            "Dziennik został zmieniony lub obcięty ({e}). Nowe sesje są odrzucane, dopóki go nie naprawisz."
        )
    },
    unknown_device: "Nieznane urządzenie",
    ev_session_start: "Sesja rozpoczęta",
    ev_session_end: "Sesja zakończona",
    ev_auth_ok: "Hasło przyjęte",
    ev_auth_fail: "Hasło odrzucone",
    ev_allowed: "Udostępnianie dozwolone",
    ev_denied: "Udostępnianie odrzucone",
    ev_rate: "Ograniczono liczbę prób",
    ev_perm: "Zmieniono uprawnienia",
    ev_otp: "Wygenerowano nowe hasło",
    ev_violation: "Naruszenie protokołu",
    ev_device_not_saved: "Nie zapisano urządzenia",
    ev_other: "Inne zdarzenie",
    retry_after: |s| format!("czekaj {s} s"),
    prev: "Wstecz",
    next: "Dalej",
    page_of: |a, b| format!("{a} z {b}"),
    close_reason,
    sec_general: "Ogólne",
    about: "O programie",
    about_terms: "Program jest udostępniany na licencji AGPL-3.0-only i bez gwarancji.",
    about_star_note: "Podoba Ci się BesideDesk? Gwiazdka na GitHubie pomoże innym go znaleźć.",
    about_star: "Daj gwiazdkę na GitHubie",
    about_manual: "Instrukcja obsługi",
    about_homepage: "Strona główna",
    about_privacy: "Polityka prywatności",
    about_license: "Licencja",
    about_notices: "Informacje o otwartym oprogramowaniu",
    sec_access: "Dostęp zdalny",
    sec_advanced: "Zaawansowane",
    sec_network: "Sieć",
    language: "Język",
    theme: "Motyw",
    theme_system: "Systemowy",
    theme_light: "Jasny",
    theme_dark: "Ciemny",
    motion: "Animacje",
    motion_system: "Systemowe",
    motion_reduced: "Ogranicz",
    motion_off: "Wyłącz",
    incoming: "Zezwalaj na połączenia przychodzące",
    incoming_help: "Wyłączone: nikt nie może się połączyć. Włączone: nadal zatwierdzasz każdą sesję.",
    host_label: "Nazwa komputera",
    host_label_help: "Widoczna dla drugiej strony podczas łączenia.",
    lan: "Wykrywanie w LAN",
    lan_help: "Urządzenia w tej sieci mogą znaleźć ten komputer. Jego nazwa nie jest rozgłaszana.",
    relay: "Użyj serwera przekazującego",
    relay_help: "Serwer przekazujący jest używany tylko wtedy, gdy połączenie bezpośrednie się nie uda. Ekran i dane wejściowe pozostają szyfrowane, a trasa pokazuje \"relay\".",
    relay_urls: "Adresy URL serwerów przekazujących (po jednym w wierszu)",
    directory: "Adres URL serwera ID",
    directory_help: "Zostaw puste, aby łączyć się tylko przez IP.",
    url_hint: "https://relay.example.com",
    dir_hint: "https://id.example.com",
    url_bad: "Wpisz adres URL zaczynający się od http:// lub https://.",
    relay_need_url: "Aby użyć serwera przekazującego, wpisz co najmniej jeden adres URL.",
    ports: "Porty",
    quic_port: "Port połączenia",
    probe_port: "Port sprawdzania",
    port_bad: "Wpisz dwie różne liczby od 1 do 65535.",
    restart_note: "Zmiany portów i sieci zaczną działać po następnym uruchomieniu.",
    config_error: |e| {
        format!(
            "Nie udało się odczytać pliku ustawień ({e}). Zapis jest zablokowany, aby go nie nadpisać."
        )
    },
    remember_device: "Zapamiętaj to urządzenie",
    remember_note: "Nie pozwala na dostęp bez nadzoru",
    // B9-AUTO
    vd_section: "Ekran",
    vd_mac_title: "Utwórz tymczasowy ekran, gdy brak monitora",
    vd_mac_help: "Tworzy ekran 1920×1080 po zezwoleniu na podgląd i usuwa go po zakończeniu udostępniania.",
    vd_mac_active: "Ekran tymczasowy jest aktywny",
    vd_title: "Wirtualny ekran",
    vd_installed: "Zainstalowany. Włącza się sam, gdy nie jest podłączony żaden monitor",
    vd_missing: "Niezainstalowany. Zainstaluj ponownie BesideDesk, aby go dodać",
    no_display_fix_win: "Wirtualny ekran w sekcji Ustawienia → Dostęp zdalny ›",
    // B11-TAILACL: connect without an OTP; Settings → Security → Tailscale access
    otp_needed: "Ten komputer wymaga hasła jednorazowego. Wpisz 8-cyfrowy kod widoczny na jego ekranie.",
    ts_acl_title: "Dostęp przez Tailscale",
    ts_acl_help: "Które urządzenia Tailscale mogą się łączyć bez hasła jednorazowego. To Tailscale tego komputera ustala, czym jest urządzenie, a nie druga strona.",
    ts_acl_account: "Urządzenia zalogowane na moje konto Tailscale",
    ts_acl_account_help: |l| {
        format!(
            "Twoje konto tutaj: {l}. Inne konta i urządzenia udostępnione tobie nigdy się nie zaliczają."
        )
    },
    ts_acl_account_unknown: "Tailscale tu nie działa, więc konto jest nieznane: ta reguła nie dotyczy żadnego urządzenia.",
    ts_acl_otp: "Wymagaj hasła",
    ts_acl_ask: "Pytaj mnie",
    ts_acl_allow: "Zezwalaj bez pytania",
    ts_acl_use_account: "Reguła konta",
    ts_acl_devices: "Urządzenia Tailscale",
    ts_acl_devices_help: "Reguła urządzenia ma pierwszeństwo przed regułą konta. Urządzenie innego konta (udostępnione tobie) wchodzi tylko na podstawie własnej reguły.",
    ts_acl_online: "online",
    ts_acl_offline: "offline",
    ts_acl_none: "Brak urządzeń Tailscale",
    ts_acl_warn_account: "Każdy, kto używa urządzenia zalogowanego na twoje konto Tailscale, będzie mógł sterować tym komputerem bez pytania. Skradzione urządzenie zachowa dostęp, dopóki nie usuniesz go z tailnetu. Wszystko, co działa na tym urządzeniu, liczy się jako to urządzenie: inne konta, kontenery i maszyny wirtualne.",
    ts_acl_warn_device: "Każdy, kto używa tego urządzenia, będzie mógł sterować tym komputerem bez pytania. Jeśli zostanie skradzione, zachowa dostęp, dopóki nie usuniesz go z tailnetu. Wszystko, co działa na tym urządzeniu, liczy się jako to urządzenie: inne konta, kontenery i maszyny wirtualne.",
    ts_acl_key: |k| format!("Odcisk aplikacji {k}"),
    ts_acl_key_help: "Bez pytania wchodzi tylko aplikacja z tym odciskiem; każda inna z tego urządzenia wymaga najpierw zgody.",
    ts_acl_forget_key: "Zapomnij odcisk",
    // B12-UPDATE
    update_title: |v| format!("Wersja {v}"),
    update_automatic: "Automatyczne aktualizacje",
    update_check_now: "Sprawdź teraz",
    update_install_now: "Aktualizuj teraz",
    update_checking: "Sprawdzanie aktualizacji…",
    update_installing: "Aktualizowanie…",
    update_changing: "Zmienianie ustawienia…",
    update_held: |d| {
        format!(
            "Aktualizacje, w tym poprawki zabezpieczeń, są opóźnione o {d} dni z powodu sesji, okna podglądu lub blokady aktualizacji."
        )
    },
    update_session_busy: "Zamknij okna podglądu lub poczekaj na zakończenie sesji zdalnej, a potem ponownie kliknij Aktualizuj teraz.",
    update_failed: "Operacja aktualizacji nie powiodła się",
    update_unknown: "Jeszcze nie sprawdzono nowej wersji",
    update_latest: "Masz najnowszą wersję",
    update_pending: |v| {
        format!("Nowa wersja {v}: zainstaluje się sama, gdy nikt nie jest połączony")
    },
    update_available: |v| format!("Dostępna jest wersja {v}"),
    update_installed: |v| format!("Zainstalowano {v}, czeka na ponowne uruchomienie"),
    updated_toast: |v| format!("BesideDesk zaktualizowano do wersji {v}"),
    ..EN
};

fn transfer_state(state: rc_core::TransferState) -> &'static str {
    if state == rc_core::TransferState::ReceivedNotSaved {
        "Plik odebrano, ale nie udało się go zapisać."
    } else {
        (EN.transfer_state)(state)
    }
}

#[allow(clippy::needless_update)]
pub const VIEWER: Strings = Strings {
    translate_shortcuts: "Dostosuj skróty do komputera zdalnego",
    translate_shortcuts_hint: "Wyłącz tę opcję, aby wysłać Ctrl+C do Terminala na Macu.",
    #[cfg(target_os = "macos")]
    shortcuts: crate::viewer::style::ShortcutStrings {
        label: "Wysyłaj skróty do komputera zdalnego",
        hint: "Kliknij poza oknem lub naciśnij Control+Option+Command+Esc, aby wstrzymać przekazywanie skrótów.",
        input_monitoring: "Otwórz ustawienia monitorowania wprowadzania",
        permissions: "Zezwól na dostęp w sekcji Dostępność w Ustawieniach systemowych",
    },
    sound: &TEXT.sound,
    transfer_state,
    cancel_rejected: "Nie udało się wysłać żądania anulowania transferu. Spróbuj ponownie.",
    preference_save_failed: "Nie udało się zapisać ustawień widoku.",
    clipboard_skipped: |reason| {
        use rc_core::ClipboardSkipReason::*;
        match reason {
            UnsupportedType => {
                "Pliki ze schowka nie zostały skopiowane, ponieważ zaznaczenie zawiera łącze lub nieobsługiwany typ pliku."
            }
            InvalidName => {
                "Pliki ze schowka nie zostały skopiowane, ponieważ zaznaczenie zawiera nazwę, której nie można skopiować."
            }
            Unreadable => {
                "Pliki ze schowka nie zostały skopiowane, ponieważ zaznaczenie jest niedostępne lub nie można go odczytać."
            }
            DropInProgress => {
                "Pliki ze schowka nie zostały skopiowane, ponieważ trwa upuszczanie plików na ekran."
            }
            InvalidRemoteList => {
                "Pliki nie zostały skopiowane, ponieważ lista plików zdalnych jest nieprawidłowa lub przekracza limity schowka."
            }
        }
    },
    dialing: "Wyszukiwanie komputera",
    authenticating: "Sprawdzanie hasła",
    awaiting_consent: "Oczekiwanie na zatwierdzenie",
    preparing: "Przygotowywanie ekranu",
    cancel: "Anuluj",
    end: "Zakończ",
    close: "Zamknij",
    encrypted: "Szyfrowane",
    view_only: "Tylko podgląd",
    controlling: "Sterowanie aktywne",
    request_control: "Poproś o sterowanie",
    requested: "Wysłano prośbę",
    fit: "Dopasuj do okna",
    actual: "100 %",
    quality: [
        "Jakość: Auto",
        "Jakość: Płynność",
        "Jakość: Zrównoważona",
        "Jakość: Ostrość",
    ],
    seconds_left: "s do końca",
    ended: "Sesja została zakończona",
    declined: "Druga strona odrzuciła prośbę",
    no_answer: "Brak odpowiedzi drugiej strony",
    wrong_password: "Błędne hasło",
    retry_in: |n| format!("Spróbuj ponownie za {n} s"),
    key_mismatch: "Niezgodny klucz urządzenia",
    busy: "Trwa już inna sesja",
    version_mismatch: "Niezgodność wersji",
    no_response: "Brak odpowiedzi",
    kicked: "Druga strona zakończyła sesję",
    refused: "Połączenie zostało odrzucone",
    needs_otp: "Ten komputer wymaga hasła jednorazowego",
    ..VIEWER_EN
};
