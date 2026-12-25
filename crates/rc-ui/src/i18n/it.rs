//! Italiano (Italian). Fields left out fall back to English.

use super::{EN, S, SoundLabels};
use crate::viewer::style::{EN as VIEWER_EN, Strings};
use rc_core::CloseReason;

fn close_reason(r: CloseReason) -> &'static str {
    use CloseReason::*;
    match r {
        LocalClose => "chiusa qui",
        Denied => "rifiutata",
        ConsentTimeout => "approvazione scaduta",
        AuthFailed => "autenticazione non riuscita",
        RateLimited { .. } => "tentativi limitati",
        Busy => "altra sessione attiva",
        VersionMismatch => "versioni incompatibili",
        Policy => "bloccata da criterio",
        Kicked => "terminata dall'altra parte",
        PermissionViolation => "violazione dei permessi",
        ProtocolError => "errore di protocollo",
        Timeout => "nessuna risposta",
        Network => "rete persa",
        HostKeyMismatch => "chiave del dispositivo non corrispondente",
        Shutdown => "app chiusa",
        OtpRequired => "serve una password monouso",
    }
}

#[allow(clippy::needless_update)] // `..EN` stays as fallback for fields added later
pub const TEXT: S = S {
    sound: SoundLabels {
        label: "Audio del computer",
        warning: "Si possono sentire chiamate e notifiche.",
        remember: "Memorizzare il dispositivo salva le autorizzazioni selezionate.",
        existing_device: "Per salvare le modifiche, cambia l’accesso del dispositivo nelle impostazioni.",
        account_warning: "Vale per tutti i dispositivi coperti da questa regola dell’account.",
        preset: "Tutto tranne l’audio",
        enable_device: "Attiva l’audio per questo dispositivo",
        sharing: "Condivisione dell’audio del computer",
        sharing_paused: "Condivisione dell’audio del computer in pausa",
        stop: "Interrompi condivisione audio",
        request: "Richiedi audio",
        mute: "Silenzia",
        volume: "Volume",
        states: [
            "Pronto",
            "In riproduzione",
            "Interrotto",
            "Audio in uso",
            "Audio non disponibile",
            "Audio negato",
            "In pausa per connessione lenta",
            "In pausa",
        ],
    },
    transfer_state,
    app_name: "BesideDesk",
    mac_permissions_host: "Consenti BesideDesk in Privacy e sicurezza › Registrazione schermo e Accessibilità, poi riaprilo",
    share_title: "Condividi questo computer",
    ready: "Pronto",
    paused: "Ricezione in pausa",
    sharing_now: "In condivisione",
    sharing_off: "Condivisione disattivata",
    sharing_off_body: "Questo computer non è condiviso in questa esecuzione. Puoi comunque connetterti ad altri computer.",
    my_id: "Il mio ID",
    my_address: "Il mio indirizzo",
    no_address: "Ricerca indirizzo",
    otp: "Password monouso",
    otp_none: "Nessuna password · creane una nuova",
    otp_hidden: "Password monouso, nascosta",
    copy: "Copia",
    copied: "Copiato negli appunti",
    hide: "Nascondi",
    show: "Mostra",
    refresh: "Nuova password",
    remaining: |s| format!("{}:{:02} rimasti", s / 60, s % 60),
    approve_note: "Approvi tu ogni sessione prima che inizi la condivisione.",
    pause_incoming: "Sospendi ricezione",
    resume_incoming: "Riprendi ricezione",
    connect_title: "Connettiti a un altro computer",
    detected_id: "Riconosciuto come ID dispositivo",
    detected_ip: "Riconosciuto come indirizzo IP",
    detected_host: "Riconosciuto come nome host",
    detect_empty: "Inserisci l'ID o l'indirizzo mostrato sull'altro schermo.",
    detect_bad: "Non è un ID né un indirizzo.",
    connect: "Connetti",
    connect_to: |t| format!("Connetti a {t}"),
    otp_help: "Inserisci la password di 8 cifre mostrata sull'altro schermo, oppure lascia vuoto se quel computer ti fa entrare senza.",
    otp_help_pinned: "Se questo dispositivo ti ha memorizzato, puoi lasciarla vuota. L'altra parte deve comunque consentire.",
    cancel: "Annulla",
    verify: "Verifica password",
    launch_failed: |e| format!("Impossibile aprire la finestra di connessione: {e}"),
    consent_title: "Condivisione schermo",
    consent_sub: "Qualcuno vuole vedere lo schermo di questo computer.",
    new_device: "Nuovo dispositivo",
    peer_name: "Nome",
    peer_name_note: "scelto da chi richiede",
    device: "Dispositivo",
    route: "Percorso",
    tailnet_id: "Identità Tailscale",
    scam_title: "Se una telefonata inattesa ti ha chiesto di installare un'app o inviare denaro, non condividere.",
    scam_body: "Conoscere la tua password non rende nessuno un operatore affidabile.",
    allow_header: "Consenti per questa sessione",
    perm_view: "Vedere lo schermo",
    perm_control: "Controllo di tastiera e mouse",
    perm_control_note: "consente di avviare app e modificare file",
    expires: |s| format!("La richiesta scade tra {}:{:02}", s / 60, s % 60),
    deny: "Rifiuta",
    allow: "Consenti condivisione",
    allow_wait: |s| format!("Consenti condivisione · {s} s"),
    esc_hint: "Esc per rifiutare",
    denied_toast: "Richiesta rifiutata",
    allowed_toast: "Condivisione schermo consentita",
    banner_title: "In condivisione · BesideDesk",
    banner_sharing: "In condivisione",
    banner_view: "Visualizzazione",
    banner_view_control: "Visualizzazione e controllo",
    banner_input_paused: "Controllo in pausa",
    stop_control: "Ferma controllo",
    resume_control: "Riprendi controllo",
    disconnect: "Disconnetti",
    path_lan: "LAN",
    path_direct: "Internet, diretta",
    path_relay: "Tramite server relay dell'app",
    path_tailnet: "Tailscale",
    path_memory: "In memoria (test)",
    nav_home: "Home",
    nav_devices: "Rubrica",
    nav_history: "Cronologia",
    nav_settings: "Impostazioni",
    nav_group: "Sezione",
    other_addrs: |a| format!("Anche: {a}"),
    conn_kind: "Connetti con",
    tab_id: "ID",
    tab_ip: "IP / LAN",
    tab_tailscale: "Tailscale",
    tailscale_later: "Tailscale arriverà in M4.",
    id_needs_server: "Le connessioni tramite ID richiedono un server ID (Impostazioni).",
    partner_id: "ID dell'altro computer",
    partner_addr: "Indirizzo IP o nome host dell'altro computer",
    hint_id: "123 456 789",
    hint_ip: "192.168.0.20 o pc.local",
    detect_empty_id: "Inserisci l'ID di 9 cifre mostrato sull'altro schermo.",
    detect_bad_id: "Non è un ID di 9 cifre. Per un indirizzo IP scegli IP / LAN.",
    detect_bad_ip: "Non è un indirizzo IP né un nome host.",
    recent: "Recenti",
    recent_empty: "Nessuna connessione finora.",
    recent_fill: |t| format!("{t}, compila"),
    unverified: "Non verificato",
    last_try: |t| format!("Ultimo tentativo {t}"),
    fingerprint: "Impronta",
    not_connected_yet: "Mai connesso",
    add_device: "Aggiungi dispositivo",
    edit_device: "Modifica dispositivo",
    edit: "Modifica",
    book_empty: "Nessun dispositivo salvato.",
    book_empty_body: "Salva un ID o un indirizzo per connetterti con un clic.",
    book_note: "Questo nome lo scegli tu. Non proviene dal dispositivo.",
    name: "Nome",
    name_hint: "PC ufficio",
    target: "ID o indirizzo",
    name_empty: "Inserisci un nome.",
    save: "Salva",
    delete: "Elimina",
    book_error: |e| {
        format!("Impossibile leggere la rubrica ({e}). Correggi o sposta il file, poi riaprila.")
    },
    save_failed: |e| format!("Impossibile salvare: {e}"),
    history_empty: "Ancora nulla registrato.",
    history_note: "Schermi, password e testo digitato non vengono mai registrati.",
    history_corrupt: "Verifica di integrità del registro non riuscita",
    history_corrupt_body: |e| {
        format!(
            "Il registro è stato modificato o troncato ({e}). Le nuove sessioni vengono rifiutate finché non è riparato."
        )
    },
    unknown_device: "Dispositivo sconosciuto",
    ev_session_start: "Sessione avviata",
    ev_session_end: "Sessione terminata",
    ev_auth_ok: "Password accettata",
    ev_auth_fail: "Password rifiutata",
    ev_allowed: "Condivisione consentita",
    ev_denied: "Condivisione rifiutata",
    ev_rate: "Tentativi limitati",
    ev_perm: "Permessi modificati",
    ev_otp: "Nuova password creata",
    ev_violation: "Violazione del protocollo",
    ev_device_not_saved: "Dispositivo non salvato",
    ev_other: "Altro evento",
    retry_after: |s| format!("attendi {s} s"),
    prev: "Precedente",
    next: "Successivo",
    page_of: |a, b| format!("{a} di {b}"),
    close_reason,
    sec_general: "Generali",
    about: "Informazioni",
    about_terms: "Distribuito con licenza AGPL-3.0-only e fornito senza garanzia.",
    about_star_note: "Ti piace BesideDesk? Una stella su GitHub aiuta altre persone a trovarlo.",
    about_star: "Metti una stella su GitHub",
    about_manual: "Manuale utente",
    about_homepage: "Sito web",
    about_privacy: "Informativa sulla privacy",
    about_license: "Licenza",
    about_notices: "Avvisi sul software open source",
    sec_access: "Accesso remoto",
    sec_advanced: "Avanzate",
    sec_network: "Rete",
    language: "Lingua",
    theme: "Tema",
    theme_system: "Sistema",
    theme_light: "Chiaro",
    theme_dark: "Scuro",
    motion: "Animazioni",
    motion_system: "Sistema",
    motion_reduced: "Riduci",
    motion_off: "No",
    incoming: "Consenti connessioni in entrata",
    incoming_help: "No: nessuno può connettersi. Sì: approvi comunque ogni sessione.",
    host_label: "Nome del computer",
    host_label_help: "Mostrato all'altra parte quando ti connetti.",
    lan: "Rilevamento LAN",
    lan_help: "I dispositivi di questa rete possono trovare questo computer. Il suo nome non viene annunciato.",
    relay: "Usa server relay",
    relay_help: "Il relay viene usato solo se la connessione diretta non riesce. Schermo e input restano cifrati e il percorso indica \"relay\".",
    relay_urls: "URL dei server relay (uno per riga)",
    directory: "URL del server ID",
    directory_help: "Lascia vuoto per connetterti solo tramite IP.",
    url_hint: "https://relay.example.com",
    dir_hint: "https://id.example.com",
    url_bad: "Inserisci un URL che inizi con http:// o https://.",
    relay_need_url: "Inserisci almeno un URL relay per usare il relay.",
    ports: "Porte",
    quic_port: "Porta di connessione",
    probe_port: "Porta di verifica",
    port_bad: "Inserisci due numeri diversi da 1 a 65535.",
    restart_note: "Le modifiche a porte e rete si applicano al prossimo avvio.",
    config_error: |e| {
        format!(
            "Impossibile leggere il file delle impostazioni ({e}). Il salvataggio è bloccato per non sovrascriverlo."
        )
    },
    remember_device: "Ricorda questo dispositivo",
    remember_note: "Non consente l'accesso non presidiato",
    // B9-AUTO
    vd_section: "Schermo",
    vd_mac_title: "Crea uno schermo temporaneo in assenza di monitor",
    vd_mac_help: "Crea uno schermo da 1920×1080 per una condivisione autorizzata e lo rimuove alla fine.",
    vd_mac_active: "Schermo temporaneo attivo",
    vd_title: "Schermo virtuale",
    vd_installed: "Installato. Si attiva da solo quando nessun monitor è collegato",
    vd_missing: "Non installato. Reinstalla BesideDesk per aggiungerlo",
    no_display_fix_win: "Schermo virtuale in Impostazioni → Accesso remoto ›",
    // B11-TAILACL: connect without an OTP; Settings → Security → Tailscale access
    otp_needed: "Questo computer richiede una password monouso. Inserisci il codice di 8 cifre mostrato sul suo schermo.",
    ts_acl_title: "Accesso Tailscale",
    ts_acl_help: "Quali dispositivi Tailscale possono connettersi senza password monouso. Chi è un dispositivo lo dice il Tailscale di questo computer, non l'altra parte.",
    ts_acl_account: "Dispositivi connessi al mio account Tailscale",
    ts_acl_account_help: |l| {
        format!(
            "Il tuo account qui: {l}. Altri account e dispositivi condivisi con te non sono mai inclusi."
        )
    },
    ts_acl_account_unknown: "Tailscale non è in esecuzione qui e l'account è sconosciuto: questa regola non vale per nessun dispositivo.",
    ts_acl_otp: "Password richiesta",
    ts_acl_ask: "Chiedimelo",
    ts_acl_allow: "Consenti senza chiedere",
    ts_acl_use_account: "Regola dell'account",
    ts_acl_devices: "Dispositivi Tailscale",
    ts_acl_devices_help: "La regola di un dispositivo prevale su quella dell'account. Un dispositivo di un altro account (condiviso con te) entra solo con la propria regola.",
    ts_acl_online: "online",
    ts_acl_offline: "offline",
    ts_acl_none: "Ancora nessun dispositivo Tailscale",
    ts_acl_warn_account: "Chiunque usi un dispositivo connesso al tuo account Tailscale potrà controllare questo computer senza conferma. Un dispositivo rubato mantiene l'accesso finché non lo rimuovi dalla tua tailnet. Tutto ciò che gira sul dispositivo conta come quel dispositivo: altri account, container e macchine virtuali.",
    ts_acl_warn_device: "Chiunque usi questo dispositivo potrà controllare questo computer senza conferma. Se viene rubato, mantiene l'accesso finché non lo rimuovi dalla tua tailnet. Tutto ciò che gira sul dispositivo conta come quel dispositivo: altri account, container e macchine virtuali.",
    ts_acl_key: |k| format!("Impronta dell'app {k}"),
    ts_acl_key_help: "Solo l'app con questa impronta entra senza conferma; qualsiasi altra da quel dispositivo richiede prima una conferma.",
    ts_acl_forget_key: "Dimentica impronta",
    // B12-UPDATE
    update_title: |v| format!("Versione {v}"),
    update_automatic: "Aggiornamenti automatici",
    update_check_now: "Verifica ora",
    update_install_now: "Aggiorna ora",
    update_checking: "Ricerca aggiornamenti…",
    update_installing: "Aggiornamento in corso…",
    update_changing: "Modifica impostazione…",
    update_held: |d| {
        format!(
            "Gli aggiornamenti, comprese le correzioni di sicurezza, sono in attesa da {d} giorni per una sessione, una finestra del visualizzatore o un blocco di aggiornamento."
        )
    },
    update_session_busy: "Chiudi le finestre del visualizzatore o attendi la fine della sessione remota, poi premi di nuovo Aggiorna ora.",
    update_failed: "Operazione di aggiornamento non riuscita",
    update_unknown: "Non è ancora stata cercata una nuova versione",
    update_latest: "Hai la versione più recente",
    update_pending: |v| {
        format!("Nuova versione {v}: si installa da sola quando nessuno è connesso")
    },
    update_available: |v| format!("La versione {v} è disponibile"),
    update_installed: |v| format!("{v} installata, in attesa di riavvio"),
    updated_toast: |v| format!("BesideDesk è stato aggiornato alla {v}"),
    ..EN
};

fn transfer_state(state: rc_core::TransferState) -> &'static str {
    if state == rc_core::TransferState::ReceivedNotSaved {
        "File ricevuto, ma non è stato possibile salvarlo."
    } else {
        (EN.transfer_state)(state)
    }
}

#[allow(clippy::needless_update)]
pub const VIEWER: Strings = Strings {
    translate_shortcuts: "Adatta le abbreviazioni al computer remoto",
    translate_shortcuts_hint: "Disattiva questa opzione per inviare Ctrl+C al Terminale di un Mac.",
    #[cfg(target_os = "macos")]
    shortcuts: crate::viewer::style::ShortcutStrings {
        label: "Invia le abbreviazioni al computer remoto",
        hint: "Fai clic fuori dalla finestra o premi Ctrl+Opzione+Comando+Esc per sospendere l’invio delle abbreviazioni.",
        input_monitoring: "Apri le impostazioni di monitoraggio input",
        permissions: "Consenti Accessibilità in Impostazioni di Sistema",
    },
    sound: &TEXT.sound,
    transfer_state,
    cancel_rejected: "Impossibile richiedere l’annullamento del trasferimento. Riprova.",
    preference_save_failed: "Impossibile salvare le preferenze di visualizzazione.",
    clipboard_skipped: |reason| {
        use rc_core::ClipboardSkipReason::*;
        match reason {
            UnsupportedType => {
                "I file degli appunti non sono stati copiati perché la selezione contiene un collegamento o un tipo di file non supportato."
            }
            InvalidName => {
                "I file degli appunti non sono stati copiati perché la selezione contiene un nome che non può essere copiato."
            }
            Unreadable => {
                "I file degli appunti non sono stati copiati perché la selezione non è disponibile o non può essere letta."
            }
            DropInProgress => {
                "I file degli appunti non sono stati copiati perché è in corso il rilascio di file sullo schermo."
            }
            InvalidRemoteList => {
                "I file non sono stati copiati perché l’elenco remoto non è valido o supera i limiti degli appunti."
            }
        }
    },
    dialing: "Ricerca del computer",
    authenticating: "Verifica della password",
    awaiting_consent: "In attesa di approvazione",
    preparing: "Preparazione dello schermo",
    cancel: "Annulla",
    end: "Termina",
    close: "Chiudi",
    encrypted: "Cifrato",
    view_only: "Solo visualizzazione",
    controlling: "Controllo attivo",
    request_control: "Richiedi controllo",
    requested: "Richiesto",
    fit: "Adatta alla finestra",
    actual: "100 %",
    quality: [
        "Qualità: Auto",
        "Qualità: Reattiva",
        "Qualità: Bilanciata",
        "Qualità: Nitida",
    ],
    seconds_left: "s rimasti",
    ended: "La sessione è terminata",
    declined: "L'altra parte ha rifiutato",
    no_answer: "Nessuna risposta dall'altra parte",
    wrong_password: "Password errata",
    retry_in: |n| format!("Riprova tra {n} s"),
    key_mismatch: "Chiave del dispositivo non corrispondente",
    busy: "Un'altra sessione è in uso",
    version_mismatch: "Versioni incompatibili",
    no_response: "Nessuna risposta",
    kicked: "L'altra parte ha terminato la sessione",
    refused: "La connessione è stata rifiutata",
    needs_otp: "Questo computer richiede una password monouso",
    ..VIEWER_EN
};
