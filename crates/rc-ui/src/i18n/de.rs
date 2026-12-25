//! Deutsch (German). Fields left out fall back to English.

use super::{EN, S, SoundLabels};
use crate::viewer::style::{EN as VIEWER_EN, Strings};
use rc_core::CloseReason;

fn close_reason(r: CloseReason) -> &'static str {
    use CloseReason::*;
    match r {
        LocalClose => "hier beendet",
        Denied => "abgelehnt",
        ConsentTimeout => "Zeitüberschreitung bei der Freigabe",
        AuthFailed => "Authentifizierung fehlgeschlagen",
        RateLimited { .. } => "Versuche begrenzt",
        Busy => "andere Sitzung aktiv",
        VersionMismatch => "Version passt nicht",
        Policy => "durch Richtlinie blockiert",
        Kicked => "von der Gegenseite beendet",
        PermissionViolation => "Berechtigungsverstoß",
        ProtocolError => "Protokollfehler",
        Timeout => "keine Antwort",
        Network => "Netzwerk getrennt",
        HostKeyMismatch => "Gerätschlüssel passt nicht",
        Shutdown => "App beendet",
        OtpRequired => "Einmalpasswort nötig",
    }
}

#[allow(clippy::needless_update)] // `..EN` stays as fallback for fields added later
pub const TEXT: S = S {
    sound: SoundLabels {
        label: "Computerton",
        warning: "Anrufe und Benachrichtigungen sind hörbar.",
        remember: "Beim Merken des Geräts werden die gewählten Rechte gespeichert.",
        existing_device: "Zum Speichern von Änderungen bearbeiten Sie die Zugriffsrechte des Geräts in den Einstellungen.",
        account_warning: "Gilt für alle Geräte, die von dieser Kontoregel erfasst werden.",
        preset: "Alles außer Ton",
        enable_device: "Ton für dieses Gerät aktivieren",
        sharing: "Computerton wird geteilt",
        sharing_paused: "Computertonfreigabe pausiert",
        stop: "Tonfreigabe beenden",
        request: "Ton anfordern",
        mute: "Stummschalten",
        volume: "Lautstärke",
        states: [
            "Bereit",
            "Wiedergabe läuft",
            "Gestoppt",
            "Audio wird verwendet",
            "Audio nicht verfügbar",
            "Ton abgelehnt",
            "Pausiert (langsame Verbindung)",
            "Pausiert",
        ],
    },
    transfer_state,
    app_name: "BesideDesk",
    mac_permissions_host: "BesideDesk unter Datenschutz & Sicherheit › Bildschirmaufnahme und Bedienungshilfen erlauben, dann neu öffnen",
    share_title: "Diesen Computer freigeben",
    ready: "Bereit",
    paused: "Eingang pausiert",
    sharing_now: "Freigabe aktiv",
    sharing_off: "Freigabe aus",
    sharing_off_body: "Dieser Computer ist in diesem Durchlauf nicht freigegeben. Sie können sich weiterhin mit anderen Computern verbinden.",
    my_id: "Meine ID",
    my_address: "Meine Adresse",
    no_address: "Adresse wird ermittelt",
    otp: "Einmalpasswort",
    otp_none: "Kein Passwort · neues erstellen",
    otp_hidden: "Einmalpasswort, verborgen",
    copy: "Kopieren",
    copied: "In die Zwischenablage kopiert",
    hide: "Verbergen",
    show: "Anzeigen",
    refresh: "Neues Passwort",
    remaining: |s| format!("noch {}:{:02}", s / 60, s % 60),
    approve_note: "Sie genehmigen jede Sitzung, bevor die Freigabe beginnt.",
    pause_incoming: "Eingang pausieren",
    resume_incoming: "Eingang fortsetzen",
    connect_title: "Mit anderem Computer verbinden",
    detected_id: "Als Geräte-ID erkannt",
    detected_ip: "Als IP-Adresse erkannt",
    detected_host: "Als Hostname erkannt",
    detect_empty: "Geben Sie die ID oder Adresse vom anderen Bildschirm ein.",
    detect_bad: "Keine ID oder Adresse.",
    connect: "Verbinden",
    connect_to: |t| format!("Mit {t} verbinden"),
    otp_help: "Geben Sie das 8-stellige Passwort vom anderen Bildschirm ein, oder lassen Sie das Feld leer, wenn der andere Computer Sie ohne Passwort hereinlässt.",
    otp_help_pinned: "Wenn dieses Gerät Sie gespeichert hat, können Sie das Feld leer lassen. Die Gegenseite muss trotzdem zustimmen.",
    cancel: "Abbrechen",
    verify: "Passwort prüfen",
    launch_failed: |e| format!("Das Verbindungsfenster konnte nicht geöffnet werden: {e}"),
    consent_title: "Anfrage zur Bildschirmfreigabe",
    consent_sub: "Jemand möchte den Bildschirm dieses Computers sehen.",
    new_device: "Neues Gerät",
    peer_name: "Name",
    peer_name_note: "vom Anfragenden gewählt",
    device: "Gerät",
    route: "Verbindungsweg",
    tailnet_id: "Tailscale-Identität",
    scam_title: "Wenn ein unerwarteter Anruf Sie zur Installation einer App oder zu einer Überweisung aufgefordert hat, geben Sie nichts frei.",
    scam_body: "Wer Ihr Passwort kennt, ist deshalb noch kein vertrauenswürdiger Mitarbeiter.",
    allow_header: "Für diese Sitzung erlauben",
    perm_view: "Bildschirm ansehen",
    perm_control: "Tastatur- und Maussteuerung",
    perm_control_note: "erlaubt das Starten von Apps und Ändern von Dateien",
    expires: |s| format!("Anfrage läuft in {}:{:02} ab", s / 60, s % 60),
    deny: "Ablehnen",
    allow: "Bildschirmfreigabe erlauben",
    allow_wait: |s| format!("Freigabe erlauben · {s} s"),
    esc_hint: "Esc zum Ablehnen",
    denied_toast: "Anfrage abgelehnt",
    allowed_toast: "Bildschirmfreigabe erlaubt",
    banner_title: "Freigabe aktiv · BesideDesk",
    banner_sharing: "Freigabe aktiv",
    banner_view: "Ansicht",
    banner_view_control: "Ansicht und Steuerung",
    banner_input_paused: "Steuerung pausiert",
    stop_control: "Steuerung stoppen",
    resume_control: "Steuerung fortsetzen",
    disconnect: "Trennen",
    path_lan: "LAN",
    path_direct: "Internet, direkt",
    path_relay: "Über Relay-Server der App",
    path_tailnet: "Tailscale",
    path_memory: "Im Speicher (Test)",
    nav_home: "Start",
    nav_devices: "Adressbuch",
    nav_history: "Verlauf",
    nav_settings: "Einstellungen",
    nav_group: "Bereich",
    other_addrs: |a| format!("Auch: {a}"),
    conn_kind: "Verbinden per",
    tab_id: "ID",
    tab_ip: "IP / LAN",
    tab_tailscale: "Tailscale",
    tailscale_later: "Tailscale folgt in M4.",
    id_needs_server: "ID-Verbindungen benötigen einen ID-Server (Einstellungen).",
    partner_id: "ID der Gegenseite",
    partner_addr: "IP-Adresse oder Hostname der Gegenseite",
    hint_id: "123 456 789",
    hint_ip: "192.168.0.20 oder pc.local",
    detect_empty_id: "Geben Sie die 9-stellige ID vom anderen Bildschirm ein.",
    detect_bad_id: "Keine 9-stellige ID. Für eine IP-Adresse wählen Sie IP / LAN.",
    detect_bad_ip: "Keine IP-Adresse und kein Hostname.",
    recent: "Zuletzt",
    recent_empty: "Noch keine Verbindungen.",
    recent_fill: |t| format!("{t}, übernehmen"),
    unverified: "Nicht geprüft",
    last_try: |t| format!("Zuletzt versucht {t}"),
    fingerprint: "Fingerabdruck",
    not_connected_yet: "Noch nicht verbunden",
    add_device: "Gerät hinzufügen",
    edit_device: "Gerät bearbeiten",
    edit: "Bearbeiten",
    book_empty: "Keine gespeicherten Geräte.",
    book_empty_body: "Speichern Sie eine ID oder Adresse, um sich mit einem Klick zu verbinden.",
    book_note: "Diesen Namen wählen Sie selbst. Er stammt nicht vom Gerät.",
    name: "Name",
    name_hint: "Arbeits-PC",
    target: "ID oder Adresse",
    name_empty: "Geben Sie einen Namen ein.",
    save: "Speichern",
    delete: "Löschen",
    book_error: |e| {
        format!(
            "Das Adressbuch konnte nicht gelesen werden ({e}). Reparieren oder verschieben Sie die Datei und öffnen Sie es erneut."
        )
    },
    save_failed: |e| format!("Speichern fehlgeschlagen: {e}"),
    history_empty: "Noch nichts aufgezeichnet.",
    history_note: "Bildschirme, Passwörter und getippter Text werden nie aufgezeichnet.",
    history_corrupt: "Integritätsprüfung des Protokolls fehlgeschlagen",
    history_corrupt_body: |e| {
        format!(
            "Das Protokoll wurde verändert oder gekürzt ({e}). Neue Sitzungen werden abgelehnt, bis es repariert ist."
        )
    },
    unknown_device: "Unbekanntes Gerät",
    ev_session_start: "Sitzung gestartet",
    ev_session_end: "Sitzung beendet",
    ev_auth_ok: "Passwort akzeptiert",
    ev_auth_fail: "Passwort abgelehnt",
    ev_allowed: "Freigabe erlaubt",
    ev_denied: "Freigabe abgelehnt",
    ev_rate: "Versuche begrenzt",
    ev_perm: "Berechtigungen geändert",
    ev_otp: "Neues Passwort erstellt",
    ev_violation: "Protokollverstoß",
    ev_device_not_saved: "Gerät nicht gespeichert",
    ev_other: "Anderes Ereignis",
    retry_after: |s| format!("{s} s warten"),
    prev: "Zurück",
    next: "Weiter",
    page_of: |a, b| format!("{a} von {b}"),
    close_reason,
    sec_general: "Allgemein",
    about: "Über BesideDesk",
    about_terms: "Lizenziert unter AGPL-3.0-only und ohne Gewährleistung bereitgestellt.",
    about_star_note: "Gefällt Ihnen BesideDesk? Ein Stern auf GitHub hilft anderen, es zu finden.",
    about_star: "Stern auf GitHub geben",
    about_manual: "Benutzerhandbuch",
    about_homepage: "Website",
    about_privacy: "Datenschutzerklärung",
    about_license: "Lizenz",
    about_notices: "Open-Source-Hinweise",
    sec_access: "Fernzugriff",
    sec_advanced: "Erweitert",
    sec_network: "Netzwerk",
    language: "Sprache",
    theme: "Design",
    theme_system: "System",
    theme_light: "Hell",
    theme_dark: "Dunkel",
    motion: "Animationen",
    motion_system: "System",
    motion_reduced: "Reduziert",
    motion_off: "Aus",
    incoming: "Eingehende Verbindungen erlauben",
    incoming_help: "Aus: Niemand kann sich verbinden. An: Sie genehmigen weiterhin jede Sitzung.",
    host_label: "Computername",
    host_label_help: "Wird der Gegenseite beim Verbinden angezeigt.",
    lan: "LAN-Erkennung",
    lan_help: "Geräte in diesem Netzwerk können diesen Computer finden. Sein Name wird nicht bekanntgegeben.",
    relay: "Relay-Server verwenden",
    relay_help: "Das Relay wird nur genutzt, wenn eine direkte Verbindung scheitert. Bildschirm und Eingaben bleiben verschlüsselt, und der Weg zeigt \"Relay\".",
    relay_urls: "Relay-Server-URLs (eine pro Zeile)",
    directory: "URL des ID-Servers",
    directory_help: "Leer lassen, um nur per IP zu verbinden.",
    url_hint: "https://relay.example.com",
    dir_hint: "https://id.example.com",
    url_bad: "Geben Sie eine URL ein, die mit http:// oder https:// beginnt.",
    relay_need_url: "Geben Sie mindestens eine Relay-URL ein, um das Relay zu nutzen.",
    ports: "Ports",
    quic_port: "Verbindungsport",
    probe_port: "Prüfport",
    port_bad: "Geben Sie zwei verschiedene Zahlen von 1 bis 65535 ein.",
    restart_note: "Port- und Netzwerkänderungen gelten ab dem nächsten Start.",
    config_error: |e| {
        format!(
            "Die Einstellungsdatei konnte nicht gelesen werden ({e}). Speichern ist gesperrt, damit sie nicht überschrieben wird."
        )
    },
    remember_device: "Dieses Gerät merken",
    remember_note: "Erlaubt keinen unbeaufsichtigten Zugriff",
    // B9-AUTO
    vd_section: "Anzeige",
    vd_mac_title: "Ohne Monitor einen temporären Bildschirm erstellen",
    vd_mac_help: "Erstellt für eine autorisierte Freigabe einen Bildschirm mit 1920×1080 und entfernt ihn am Ende.",
    vd_mac_active: "Temporärer Bildschirm aktiv",
    vd_title: "Virtueller Bildschirm",
    vd_installed: "Installiert. Schaltet sich selbst ein, wenn kein Monitor angeschlossen ist",
    vd_missing: "Nicht installiert. Installieren Sie BesideDesk erneut, um ihn hinzuzufügen",
    no_display_fix_win: "Virtueller Bildschirm unter Einstellungen → Fernzugriff ›",
    // B11-TAILACL: connect without an OTP; Settings → Security → Tailscale access
    otp_needed: "Dieser Computer verlangt ein Einmalpasswort. Geben Sie den 8-stelligen Code von seinem Bildschirm ein.",
    ts_acl_title: "Tailscale-Zugriff",
    ts_acl_help: "Welche Tailscale-Geräte sich ohne Einmalpasswort verbinden dürfen. Wer ein Gerät ist, sagt das Tailscale dieses Computers, nicht die Gegenseite.",
    ts_acl_account: "Geräte, die mit meinem Tailscale-Konto angemeldet sind",
    ts_acl_account_help: |l| {
        format!("Ihr Konto hier: {l}. Andere Konten und mit Ihnen geteilte Geräte zählen nie dazu.")
    },
    ts_acl_account_unknown: "Tailscale läuft hier nicht, das Konto ist unbekannt: Diese Regel gilt für kein Gerät.",
    ts_acl_otp: "Passwort nötig",
    ts_acl_ask: "Mich fragen",
    ts_acl_allow: "Ohne Nachfrage erlauben",
    ts_acl_use_account: "Kontoregel",
    ts_acl_devices: "Tailscale-Geräte",
    ts_acl_devices_help: "Die Regel eines Geräts geht der Kontoregel vor. Geräte anderer Konten (mit Ihnen geteilt) kommen nur über ihre eigene Regel herein.",
    ts_acl_online: "online",
    ts_acl_offline: "offline",
    ts_acl_none: "Noch keine Tailscale-Geräte",
    ts_acl_warn_account: "Wer ein mit Ihrem Tailscale-Konto angemeldetes Gerät benutzt, kann diesen Computer dann ohne Nachfrage steuern. Ein gestohlenes Gerät behält den Zugriff, bis Sie es aus Ihrem Tailnet entfernen. Alles, was auf dem Gerät läuft, gilt als dieses Gerät: andere Benutzerkonten darauf, Container und virtuelle Maschinen.",
    ts_acl_warn_device: "Wer dieses Gerät benutzt, kann diesen Computer dann ohne Nachfrage steuern. Wird es gestohlen, behält es den Zugriff, bis Sie es aus Ihrem Tailnet entfernen. Alles, was auf dem Gerät läuft, gilt als dieses Gerät: andere Benutzerkonten darauf, Container und virtuelle Maschinen.",
    ts_acl_key: |k| format!("App-Fingerabdruck {k}"),
    ts_acl_key_help: "Nur die App mit diesem Fingerabdruck kommt ohne Nachfrage herein; jede andere von diesem Gerät wird zuerst gefragt.",
    ts_acl_forget_key: "Fingerabdruck vergessen",
    // B12-UPDATE
    update_title: |v| format!("Version {v}"),
    update_automatic: "Automatische Updates",
    update_check_now: "Jetzt prüfen",
    update_install_now: "Jetzt aktualisieren",
    update_checking: "Suche nach Updates…",
    update_installing: "Update läuft…",
    update_changing: "Einstellung wird geändert…",
    update_held: |d| {
        format!(
            "Updates mit Sicherheitskorrekturen sind seit {d} Tagen blockiert. Eine Sitzung, ein Viewer-Fenster oder die Update-Sperre ist noch aktiv."
        )
    },
    update_session_busy: "Schließe die Viewer-Fenster oder warte auf das Ende der Remotesitzung. Klicke dann erneut auf „Jetzt aktualisieren“.",
    update_failed: "Update-Aktion fehlgeschlagen",
    update_unknown: "Noch nicht nach einer neuen Version gesucht",
    update_latest: "Sie haben die neueste Version",
    update_pending: |v| {
        format!("Neue Version {v}: wird automatisch installiert, wenn niemand verbunden ist")
    },
    update_available: |v| format!("Version {v} ist verfügbar"),
    update_installed: |v| format!("{v} installiert, wartet auf Neustart"),
    updated_toast: |v| format!("BesideDesk wurde auf {v} aktualisiert"),
    ..EN
};

fn transfer_state(state: rc_core::TransferState) -> &'static str {
    if state == rc_core::TransferState::ReceivedNotSaved {
        "Datei empfangen, konnte aber nicht gespeichert werden."
    } else {
        (EN.transfer_state)(state)
    }
}

#[allow(clippy::needless_update)]
pub const VIEWER: Strings = Strings {
    translate_shortcuts: "Tastenkürzel an den entfernten Computer anpassen",
    translate_shortcuts_hint: "Deaktiviere diese Option, um Ctrl+C an das Terminal eines Mac zu senden.",
    #[cfg(target_os = "macos")]
    shortcuts: crate::viewer::style::ShortcutStrings {
        label: "Tastenkürzel an den entfernten Computer senden",
        hint: "Klicke außerhalb des Fensters oder drücke Ctrl+Option+Command+Esc, um die Weiterleitung zu pausieren.",
        input_monitoring: "Einstellungen für die Eingabeüberwachung öffnen",
        permissions: "Bedienungshilfen in den Systemeinstellungen erlauben",
    },
    sound: &TEXT.sound,
    transfer_state,
    cancel_rejected: "Der Abbruch konnte nicht angefordert werden. Erneut versuchen.",
    preference_save_failed: "Ansichtseinstellungen konnten nicht gespeichert werden.",
    clipboard_skipped: |reason| {
        use rc_core::ClipboardSkipReason::*;
        match reason {
            UnsupportedType => {
                "Die Dateien aus der Zwischenablage wurden nicht kopiert, weil die Auswahl einen Link oder einen nicht unterstützten Dateityp enthält."
            }
            InvalidName => {
                "Die Dateien aus der Zwischenablage wurden nicht kopiert, weil die Auswahl einen Namen enthält, der nicht kopiert werden kann."
            }
            Unreadable => {
                "Die Dateien aus der Zwischenablage wurden nicht kopiert, weil die Auswahl nicht verfügbar oder nicht lesbar ist."
            }
            DropInProgress => {
                "Die Dateien aus der Zwischenablage wurden nicht kopiert, weil gerade Dateien auf dem Bildschirm abgelegt werden."
            }
            InvalidRemoteList => {
                "Die Dateien wurden nicht kopiert, weil die Liste der Remotedateien ungültig ist oder die Grenzen der Zwischenablage überschreitet."
            }
        }
    },
    dialing: "Computer wird gesucht",
    authenticating: "Passwort wird geprüft",
    awaiting_consent: "Warten auf Genehmigung",
    preparing: "Bildschirm wird vorbereitet",
    cancel: "Abbrechen",
    end: "Beenden",
    close: "Schließen",
    encrypted: "Verschlüsselt",
    view_only: "Nur ansehen",
    controlling: "Steuerung aktiv",
    request_control: "Steuerung anfragen",
    requested: "Angefragt",
    fit: "An Fenster anpassen",
    actual: "100 %",
    quality: [
        "Qualität: Auto",
        "Qualität: Reaktiv",
        "Qualität: Ausgewogen",
        "Qualität: Scharf",
    ],
    seconds_left: "s übrig",
    ended: "Die Sitzung wurde beendet",
    declined: "Die Gegenseite hat abgelehnt",
    no_answer: "Keine Antwort von der Gegenseite",
    wrong_password: "Falsches Passwort",
    retry_in: |n| format!("Erneut versuchen in {n} s"),
    key_mismatch: "Gerätschlüssel passt nicht",
    busy: "Eine andere Sitzung ist aktiv",
    version_mismatch: "Version passt nicht",
    no_response: "Keine Antwort",
    kicked: "Die Gegenseite hat die Sitzung beendet",
    refused: "Die Verbindung wurde abgelehnt",
    needs_otp: "Dieser Computer verlangt ein Einmalpasswort",
    ..VIEWER_EN
};
