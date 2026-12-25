//! Français (French). Fields left out fall back to English.
#![allow(clippy::needless_update)]

use super::{EN, S, SoundLabels};
use crate::viewer::style::{EN as VIEWER_EN, Strings};
use rc_core::CloseReason;

fn close_reason(r: CloseReason) -> &'static str {
    use CloseReason::*;
    match r {
        LocalClose => "fermée ici",
        Denied => "refusée",
        ConsentTimeout => "délai d’approbation dépassé",
        AuthFailed => "échec d’authentification",
        RateLimited { .. } => "tentatives limitées",
        Busy => "autre session active",
        VersionMismatch => "versions incompatibles",
        Policy => "bloquée par la politique",
        Kicked => "terminée par l’autre côté",
        PermissionViolation => "violation de permission",
        ProtocolError => "erreur de protocole",
        Timeout => "pas de réponse",
        Network => "réseau perdu",
        HostKeyMismatch => "clé de l’appareil différente",
        Shutdown => "app quittée",
        OtpRequired => "mot de passe à usage unique requis",
    }
}

pub const TEXT: S = S {
    sound: SoundLabels {
        label: "Son de l’ordinateur",
        warning: "Les appels et les notifications peuvent être entendus.",
        remember: "Mémoriser cet appareil enregistre les autorisations sélectionnées.",
        existing_device: "Pour enregistrer les changements, modifiez les accès de cet appareil dans les paramètres.",
        account_warning: "S’applique à tous les appareils couverts par cette règle de compte.",
        preset: "Tout sauf le son",
        enable_device: "Activer le son pour cet appareil",
        sharing: "Partage du son de l’ordinateur",
        sharing_paused: "Partage du son de l’ordinateur en pause",
        stop: "Arrêter le partage du son",
        request: "Demander le son",
        mute: "Couper le son",
        volume: "Volume",
        states: [
            "Prêt",
            "En lecture",
            "Arrêté",
            "Audio en cours d’utilisation",
            "Audio indisponible",
            "Son refusé",
            "En pause (connexion lente)",
            "En pause",
        ],
    },
    transfer_state,
    app_name: "BesideDesk",
    mac_permissions_host: "Autorisez BesideDesk dans Confidentialité et sécurité › Enregistrement de l'écran et Accessibilité, puis rouvrez-le",
    share_title: "Partager cet ordinateur",
    ready: "Prêt",
    paused: "Connexions entrantes en pause",
    sharing_now: "Partage en cours",
    sharing_off: "Partage désactivé",
    sharing_off_body: "Cet ordinateur n’est pas partagé pour cette exécution. Vous pouvez toujours vous connecter à d’autres ordinateurs.",
    my_id: "Mon ID",
    my_address: "Mon adresse",
    no_address: "Recherche de l’adresse",
    otp: "Mot de passe à usage unique",
    otp_none: "Aucun mot de passe · en générer un",
    otp_hidden: "Mot de passe à usage unique, masqué",
    copy: "Copier",
    copied: "Copié dans le presse-papiers",
    hide: "Masquer",
    show: "Afficher",
    refresh: "Nouveau mot de passe",
    remaining: |s| format!("Reste {}:{:02}", s / 60, s % 60),
    approve_note: "Vous approuvez chaque session avant le début du partage.",
    pause_incoming: "Suspendre les connexions",
    resume_incoming: "Reprendre les connexions",
    connect_title: "Connexion à un ordinateur",
    detected_id: "Reconnu comme ID d’appareil",
    detected_ip: "Reconnu comme adresse IP",
    detected_host: "Reconnu comme nom d’hôte",
    detect_empty: "Saisissez l’ID ou l’adresse affiché sur l’autre écran.",
    detect_bad: "Ce n’est ni un ID ni une adresse.",
    connect: "Se connecter",
    connect_to: |t| format!("Se connecter à {t}"),
    otp_help: "Saisissez le mot de passe à 8 chiffres affiché sur l'autre écran, ou laissez vide si cet ordinateur vous laisse entrer sans.",
    otp_help_pinned: "Si cet appareil vous reconnaît, vous pouvez laisser vide. L’autre côté doit quand même autoriser.",
    cancel: "Annuler",
    verify: "Vérifier le mot de passe",
    launch_failed: |e| format!("Impossible d’ouvrir la fenêtre de connexion : {e}"),
    consent_title: "Demande de partage d’écran",
    consent_sub: "Quelqu’un souhaite voir l’écran de cet ordinateur.",
    new_device: "Nouvel appareil",
    peer_name: "Nom",
    peer_name_note: "choisi par le demandeur",
    device: "Appareil",
    route: "Route",
    tailnet_id: "Identité Tailscale",
    scam_title: "Si un appel inattendu vous a demandé d’installer une app ou d’envoyer de l’argent, ne partagez pas.",
    scam_body: "Connaître votre mot de passe ne fait pas de quelqu’un un interlocuteur de confiance.",
    allow_header: "Autoriser pour cette session",
    perm_view: "Voir l’écran",
    perm_control: "Contrôle clavier et souris",
    perm_control_note: "permet de lancer des apps et de modifier des fichiers",
    expires: |s| format!("La demande expire dans {}:{:02}", s / 60, s % 60),
    deny: "Refuser",
    allow: "Autoriser le partage d’écran",
    allow_wait: |s| format!("Autoriser le partage · {s} s"),
    esc_hint: "Échap pour refuser",
    denied_toast: "Demande refusée",
    allowed_toast: "Partage d’écran autorisé",
    banner_title: "Partage en cours · BesideDesk",
    banner_sharing: "Partage en cours",
    banner_view: "Affichage",
    banner_view_control: "Affichage et contrôle",
    banner_input_paused: "Contrôle suspendu",
    stop_control: "Arrêter le contrôle",
    resume_control: "Reprendre le contrôle",
    disconnect: "Déconnecter",
    path_lan: "LAN",
    path_direct: "Internet, direct",
    path_relay: "Via le serveur relais",
    path_tailnet: "Tailscale",
    path_memory: "En mémoire (test)",
    nav_home: "Accueil",
    nav_devices: "Carnet",
    nav_history: "Historique",
    nav_settings: "Réglages",
    nav_group: "Section",
    other_addrs: |a| format!("Aussi : {a}"),
    conn_kind: "Connexion par",
    tab_id: "ID",
    tab_ip: "IP / LAN",
    tab_tailscale: "Tailscale",
    tailscale_later: "Tailscale arrive avec M4.",
    id_needs_server: "Les connexions par ID nécessitent un serveur d’ID (Réglages).",
    partner_id: "ID du partenaire",
    partner_addr: "Adresse IP ou nom d’hôte du partenaire",
    hint_id: "123 456 789",
    hint_ip: "192.168.0.20 ou pc.local",
    detect_empty_id: "Saisissez l’ID à 9 chiffres affiché sur l’autre écran.",
    detect_bad_id: "Ce n’est pas un ID à 9 chiffres. Pour une adresse IP, choisissez IP / LAN.",
    detect_bad_ip: "Ce n’est ni une adresse IP ni un nom d’hôte.",
    recent: "Récents",
    recent_empty: "Aucune connexion pour l’instant.",
    recent_fill: |t| format!("{t}, remplir"),
    unverified: "Non vérifié",
    last_try: |t| format!("Dernier essai {t}"),
    fingerprint: "Empreinte",
    not_connected_yet: "Pas encore connecté",
    add_device: "Ajouter un appareil",
    edit_device: "Modifier l’appareil",
    edit: "Modifier",
    book_empty: "Aucun appareil enregistré.",
    book_empty_body: "Enregistrez un ID ou une adresse pour vous connecter en un geste.",
    book_note: "Vous choisissez ce nom. Il ne vient pas de l’appareil.",
    name: "Nom",
    name_hint: "PC du bureau",
    target: "ID ou adresse",
    name_empty: "Saisissez un nom.",
    save: "Enregistrer",
    delete: "Supprimer",
    book_error: |e| {
        format!(
            "Impossible de lire le carnet d’adresses ({e}). Corrigez ou déplacez le fichier, puis rouvrez."
        )
    },
    save_failed: |e| format!("Impossible d’enregistrer : {e}"),
    history_empty: "Rien d’enregistré pour l’instant.",
    history_note: "Les écrans, mots de passe et textes saisis ne sont jamais enregistrés.",
    history_corrupt: "Échec du contrôle d’intégrité du journal",
    history_corrupt_body: |e| {
        format!(
            "Le journal a été modifié ou tronqué ({e}). Les nouvelles sessions sont refusées tant qu’il n’est pas réparé."
        )
    },
    unknown_device: "Appareil inconnu",
    ev_session_start: "Session démarrée",
    ev_session_end: "Session terminée",
    ev_auth_ok: "Mot de passe accepté",
    ev_auth_fail: "Mot de passe refusé",
    ev_allowed: "Partage autorisé",
    ev_denied: "Partage refusé",
    ev_rate: "Tentatives limitées",
    ev_perm: "Permissions modifiées",
    ev_otp: "Nouveau mot de passe généré",
    ev_violation: "Violation de protocole",
    ev_device_not_saved: "Appareil non enregistré",
    ev_other: "Autre événement",
    retry_after: |s| format!("attendez {s} s"),
    prev: "Précédent",
    next: "Suivant",
    page_of: |a, b| format!("{a} sur {b}"),
    close_reason,
    sec_general: "Général",
    about: "À propos",
    about_terms: "Distribué sous licence AGPL-3.0-only et fourni sans garantie.",
    about_star_note: "BesideDesk vous plaît ? Une étoile sur GitHub aide d’autres personnes à le découvrir.",
    about_star: "Mettre une étoile sur GitHub",
    about_manual: "Guide d’utilisation",
    about_homepage: "Site web",
    about_privacy: "Politique de confidentialité",
    about_license: "Licence",
    about_notices: "Avis relatifs aux logiciels libres",
    sec_access: "Accès distant",
    sec_advanced: "Avancé",
    sec_network: "Réseau",
    language: "Langue",
    theme: "Thème",
    theme_system: "Système",
    theme_light: "Clair",
    theme_dark: "Sombre",
    motion: "Animations",
    motion_system: "Système",
    motion_reduced: "Réduire",
    motion_off: "Désactiver",
    incoming: "Autoriser les connexions entrantes",
    incoming_help: "Désactivé : personne ne peut se connecter. Activé : vous approuvez toujours chaque session.",
    host_label: "Nom de l’ordinateur",
    host_label_help: "Affiché à l’autre côté lors de la connexion.",
    lan: "Détection sur le LAN",
    lan_help: "Les appareils de ce réseau peuvent trouver cet ordinateur. Son nom n’est pas annoncé.",
    relay: "Utiliser un serveur relais",
    relay_help: "Le relais n’est utilisé que si la connexion directe échoue. L’écran et la saisie restent chiffrés, et la route indique « relais ».",
    relay_urls: "URL des serveurs relais (une par ligne)",
    directory: "URL du serveur d’ID",
    directory_help: "Laissez vide pour vous connecter uniquement par IP.",
    url_hint: "https://relay.example.com",
    dir_hint: "https://id.example.com",
    url_bad: "Saisissez une URL commençant par http:// ou https://.",
    relay_need_url: "Saisissez au moins une URL de relais pour l’utiliser.",
    ports: "Ports",
    quic_port: "Port de connexion",
    probe_port: "Port de sondage",
    port_bad: "Saisissez deux nombres différents de 1 à 65535.",
    restart_note: "Les changements de port et de réseau s’appliquent au prochain démarrage.",
    config_error: |e| {
        format!(
            "Impossible de lire le fichier de réglages ({e}). L’enregistrement est bloqué pour ne pas l’écraser."
        )
    },
    remember_device: "Mémoriser cet appareil",
    remember_note: "N’autorise pas l’accès sans surveillance",
    // B9-AUTO
    vd_section: "Affichage",
    vd_mac_title: "Créer un écran temporaire en l’absence de moniteur",
    vd_mac_help: "Crée un écran de 1920×1080 pour un partage autorisé et le retire à la fin du partage.",
    vd_mac_active: "Écran temporaire actif",
    vd_title: "Écran virtuel",
    vd_installed: "Installé. S'active tout seul quand aucun écran n'est branché",
    vd_missing: "Non installé. Réinstallez BesideDesk pour l'ajouter",
    no_display_fix_win: "Écran virtuel dans Réglages → Accès distant ›",
    // B11-TAILACL: connect without an OTP; Settings → Security → Tailscale access
    otp_needed: "Cet ordinateur demande un mot de passe à usage unique. Saisissez le code à 8 chiffres affiché sur son écran.",
    ts_acl_title: "Accès Tailscale",
    ts_acl_help: "Quels appareils Tailscale peuvent se connecter sans mot de passe à usage unique. C'est le Tailscale de cet ordinateur qui identifie l'appareil, pas l'autre côté.",
    ts_acl_account: "Appareils connectés à mon compte Tailscale",
    ts_acl_account_help: |l| {
        format!(
            "Votre compte ici : {l}. Les autres comptes et les appareils partagés avec vous n'en font jamais partie."
        )
    },
    ts_acl_account_unknown: "Tailscale ne fonctionne pas ici, le compte est inconnu : cette règle ne s'applique à aucun appareil.",
    ts_acl_otp: "Mot de passe requis",
    ts_acl_ask: "Me demander",
    ts_acl_allow: "Autoriser sans demander",
    ts_acl_use_account: "Règle du compte",
    ts_acl_devices: "Appareils Tailscale",
    ts_acl_devices_help: "La règle d'un appareil l'emporte sur celle du compte. Un appareil d'un autre compte (partagé avec vous) n'entre que par sa propre règle.",
    ts_acl_online: "en ligne",
    ts_acl_offline: "hors ligne",
    ts_acl_none: "Aucun appareil Tailscale pour l'instant",
    ts_acl_warn_account: "Toute personne utilisant un appareil connecté à votre compte Tailscale pourra alors contrôler cet ordinateur sans confirmation. Un appareil volé garde cet accès jusqu'à ce que vous le retiriez de votre tailnet. Tout ce qui tourne sur l'appareil compte comme cet appareil : ses autres comptes, conteneurs et machines virtuelles.",
    ts_acl_warn_device: "Toute personne utilisant cet appareil pourra alors contrôler cet ordinateur sans confirmation. S'il est volé, il garde cet accès jusqu'à ce que vous le retiriez de votre tailnet. Tout ce qui tourne sur l'appareil compte comme cet appareil : ses autres comptes, conteneurs et machines virtuelles.",
    ts_acl_key: |k| format!("Empreinte de l'app {k}"),
    ts_acl_key_help: "Seule l'app avec cette empreinte entre sans demande ; toute autre depuis cet appareil doit d'abord être acceptée.",
    ts_acl_forget_key: "Oublier l'empreinte",
    // B12-UPDATE
    update_title: |v| format!("Version {v}"),
    update_automatic: "Mises à jour automatiques",
    update_check_now: "Vérifier",
    update_install_now: "Mettre à jour",
    update_checking: "Recherche de mises à jour…",
    update_installing: "Mise à jour en cours…",
    update_changing: "Modification du réglage…",
    update_held: |d| {
        format!(
            "Les mises à jour, y compris les correctifs de sécurité, sont retardées de {d} jours par une session, une fenêtre de visualisation ou un verrou de mise à jour."
        )
    },
    update_session_busy: "Fermez les fenêtres de visualisation ou attendez la fin de la session distante, puis cliquez à nouveau sur Mettre à jour maintenant.",
    update_failed: "Échec de la mise à jour",
    update_unknown: "Pas encore vérifié s'il y a une nouvelle version",
    update_latest: "Vous avez la dernière version",
    update_pending: |v| {
        format!("Nouvelle version {v} : s'installe toute seule quand personne n'est connecté")
    },
    update_available: |v| format!("La version {v} est disponible"),
    update_installed: |v| format!("{v} installée, en attente de redémarrage"),
    updated_toast: |v| format!("BesideDesk a été mis à jour vers {v}"),
    ..EN
};

fn transfer_state(state: rc_core::TransferState) -> &'static str {
    if state == rc_core::TransferState::ReceivedNotSaved {
        "Fichier reçu, mais impossible à enregistrer."
    } else {
        (EN.transfer_state)(state)
    }
}

pub const VIEWER: Strings = Strings {
    translate_shortcuts: "Adapter les raccourcis à l’ordinateur distant",
    translate_shortcuts_hint: "Désactivez cette option pour envoyer Ctrl+C au Terminal d’un Mac.",
    #[cfg(target_os = "macos")]
    shortcuts: crate::viewer::style::ShortcutStrings {
        label: "Envoyer les raccourcis à l’ordinateur distant",
        hint: "Cliquez en dehors de la fenêtre ou appuyez sur Contrôle+Option+Commande+Échap pour suspendre l’envoi des raccourcis.",
        input_monitoring: "Ouvrir les réglages de surveillance de l’entrée",
        permissions: "Autoriser l’accessibilité dans Réglages Système",
    },
    sound: &TEXT.sound,
    transfer_state,
    cancel_rejected: "Impossible de demander l’annulation du transfert. Réessayez.",
    preference_save_failed: "Impossible d’enregistrer les préférences d’affichage.",
    clipboard_skipped: |reason| {
        use rc_core::ClipboardSkipReason::*;
        match reason {
            UnsupportedType => {
                "La copie des fichiers du presse-papiers a été ignorée, car la sélection contient un lien ou un type de fichier non pris en charge."
            }
            InvalidName => {
                "La copie des fichiers du presse-papiers a été ignorée, car la sélection contient un nom qui ne peut pas être copié."
            }
            Unreadable => {
                "La copie des fichiers du presse-papiers a été ignorée, car la sélection est indisponible ou illisible."
            }
            DropInProgress => {
                "La copie des fichiers du presse-papiers a été ignorée, car un dépôt sur l’écran est en cours."
            }
            InvalidRemoteList => {
                "La copie a été ignorée, car la liste des fichiers distants est invalide ou dépasse les limites du presse-papiers."
            }
        }
    },
    dialing: "Recherche de l’ordinateur",
    authenticating: "Vérification du mot de passe",
    awaiting_consent: "En attente d’approbation",
    preparing: "Préparation de l’écran",
    cancel: "Annuler",
    end: "Terminer",
    close: "Fermer",
    encrypted: "Chiffré",
    view_only: "Lecture seule",
    controlling: "Aux commandes",
    request_control: "Demander le contrôle",
    requested: "Demandé",
    fit: "Ajuster à la fenêtre",
    actual: "100 %",
    quality: [
        "Qualité : Auto",
        "Qualité : Réactive",
        "Qualité : Équilibrée",
        "Qualité : Nette",
    ],
    seconds_left: "s restantes",
    ended: "La session est terminée",
    declined: "L’autre côté a refusé",
    no_answer: "Pas de réponse de l’autre côté",
    wrong_password: "Mot de passe incorrect",
    retry_in: |n| format!("Réessayez dans {n} s"),
    key_mismatch: "Clé de l’appareil non concordante",
    busy: "Une autre session est en cours",
    version_mismatch: "Versions incompatibles",
    no_response: "Pas de réponse",
    kicked: "L’autre côté a terminé la session",
    refused: "La connexion a été refusée",
    needs_otp: "Cet ordinateur demande un mot de passe à usage unique",
    ..VIEWER_EN
};
