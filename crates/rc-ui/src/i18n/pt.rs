//! Português do Brasil (Brazilian Portuguese). Fields left out fall back to English.
#![allow(clippy::needless_update)]

use super::{EN, S, SoundLabels};
use crate::viewer::style::{EN as VIEWER_EN, Strings};
use rc_core::CloseReason;

fn close_reason(r: CloseReason) -> &'static str {
    use CloseReason::*;
    match r {
        LocalClose => "encerrada aqui",
        Denied => "negada",
        ConsentTimeout => "tempo de aprovação esgotado",
        AuthFailed => "falha na autenticação",
        RateLimited { .. } => "tentativas limitadas",
        Busy => "outra sessão ativa",
        VersionMismatch => "versões incompatíveis",
        Policy => "bloqueada por política",
        Kicked => "encerrada pelo outro lado",
        PermissionViolation => "violação de permissão",
        ProtocolError => "erro de protocolo",
        Timeout => "sem resposta",
        Network => "rede perdida",
        HostKeyMismatch => "chave do dispositivo diferente",
        Shutdown => "app encerrado",
        OtpRequired => "senha de uso único necessária",
    }
}

pub const TEXT: S = S {
    sound: SoundLabels {
        label: "Som do computador",
        warning: "Chamadas e notificações podem ser ouvidas.",
        remember: "Lembrar o dispositivo salva as permissões selecionadas.",
        existing_device: "Para salvar alterações, edite o acesso deste dispositivo nas configurações.",
        account_warning: "Aplica-se a todos os dispositivos cobertos por esta regra da conta.",
        preset: "Tudo menos o som",
        enable_device: "Ativar o som para este dispositivo",
        sharing: "Compartilhando o som do computador",
        sharing_paused: "Compartilhamento do som do computador pausado",
        stop: "Parar de compartilhar som",
        request: "Solicitar som",
        mute: "Silenciar",
        volume: "Volume",
        states: [
            "Pronto",
            "Reproduzindo",
            "Parado",
            "Áudio em uso",
            "Áudio indisponível",
            "Som negado",
            "Pausado por conexão lenta",
            "Pausado",
        ],
    },
    transfer_state,
    app_name: "BesideDesk",
    mac_permissions_host: "Permita o BesideDesk em Privacidade e Segurança › Gravação de Tela e Acessibilidade e abra-o de novo",
    share_title: "Compartilhar este PC",
    ready: "Pronto",
    paused: "Recebimento pausado",
    sharing_now: "Compartilhando",
    sharing_off: "Compartilhamento desativado",
    sharing_off_body: "Este computador não está compartilhado nesta execução. Você ainda pode se conectar a outros computadores.",
    my_id: "Meu ID",
    my_address: "Meu endereço",
    no_address: "Buscando endereço",
    otp: "Senha de uso único",
    otp_none: "Sem senha · gere uma nova",
    otp_hidden: "Senha de uso único, oculta",
    copy: "Copiar",
    copied: "Copiado para a área de transferência",
    hide: "Ocultar",
    show: "Mostrar",
    refresh: "Nova senha",
    remaining: |s| format!("Restam {}:{:02}", s / 60, s % 60),
    approve_note: "Você aprova cada sessão antes de o compartilhamento começar.",
    pause_incoming: "Pausar recebimento",
    resume_incoming: "Retomar recebimento",
    connect_title: "Conectar a outro computador",
    detected_id: "Reconhecido como ID de dispositivo",
    detected_ip: "Reconhecido como endereço IP",
    detected_host: "Reconhecido como nome de host",
    detect_empty: "Digite o ID ou o endereço mostrado na outra tela.",
    detect_bad: "Não é um ID nem um endereço.",
    connect: "Conectar",
    connect_to: |t| format!("Conectar a {t}"),
    otp_help: "Digite a senha de 8 dígitos exibida na outra tela, ou deixe em branco se aquele computador deixa você entrar sem ela.",
    otp_help_pinned: "Se este dispositivo lembra de você, pode deixar em branco. O outro lado ainda precisa permitir.",
    cancel: "Cancelar",
    verify: "Verificar senha",
    launch_failed: |e| format!("Não foi possível abrir a janela de conexão: {e}"),
    consent_title: "Pedido de acesso à tela",
    consent_sub: "Alguém quer ver a tela deste computador.",
    new_device: "Novo dispositivo",
    peer_name: "Nome",
    peer_name_note: "escolhido por quem pede",
    device: "Dispositivo",
    route: "Rota",
    tailnet_id: "Identidade do Tailscale",
    scam_title: "Se uma ligação inesperada pediu que você instalasse um app ou enviasse dinheiro, não compartilhe.",
    scam_body: "Saber a sua senha não faz de ninguém um atendente confiável.",
    allow_header: "Permitir nesta sessão",
    perm_view: "Ver a tela",
    perm_control: "Controle de teclado e mouse",
    perm_control_note: "permite abrir apps e alterar arquivos",
    expires: |s| format!("O pedido expira em {}:{:02}", s / 60, s % 60),
    deny: "Negar",
    allow: "Permitir compartilhamento",
    allow_wait: |s| format!("Permitir compartilhamento · {s} s"),
    esc_hint: "Esc para negar",
    denied_toast: "Pedido negado",
    allowed_toast: "Compartilhamento de tela permitido",
    banner_title: "Compartilhando · BesideDesk",
    banner_sharing: "Compartilhando",
    banner_view: "Visualizando",
    banner_view_control: "Visualizando e controlando",
    banner_input_paused: "Controle pausado",
    stop_control: "Parar controle",
    resume_control: "Retomar controle",
    disconnect: "Desconectar",
    path_lan: "LAN",
    path_direct: "Internet, direto",
    path_relay: "Via servidor de retransmissão",
    path_tailnet: "Tailscale",
    path_memory: "Em memória (teste)",
    nav_home: "Início",
    nav_devices: "Contatos",
    nav_history: "Histórico",
    nav_settings: "Ajustes",
    nav_group: "Seção",
    other_addrs: |a| format!("Também: {a}"),
    conn_kind: "Conectar por",
    tab_id: "ID",
    tab_ip: "IP / LAN",
    tab_tailscale: "Tailscale",
    tailscale_later: "O Tailscale chega no M4.",
    id_needs_server: "Conexões por ID precisam de um servidor de ID (Ajustes).",
    partner_id: "ID do outro computador",
    partner_addr: "IP ou nome de host do outro computador",
    hint_id: "123 456 789",
    hint_ip: "192.168.0.20 ou pc.local",
    detect_empty_id: "Digite o ID de 9 dígitos mostrado na outra tela.",
    detect_bad_id: "Não é um ID de 9 dígitos. Para um endereço IP, escolha IP / LAN.",
    detect_bad_ip: "Não é um endereço IP nem um nome de host.",
    recent: "Recentes",
    recent_empty: "Nenhuma conexão ainda.",
    recent_fill: |t| format!("{t}, preencher"),
    unverified: "Não verificado",
    last_try: |t| format!("Última tentativa {t}"),
    fingerprint: "Impressão digital",
    not_connected_yet: "Ainda não conectado",
    add_device: "Adicionar dispositivo",
    edit_device: "Editar dispositivo",
    edit: "Editar",
    book_empty: "Nenhum dispositivo salvo.",
    book_empty_body: "Salve um ID ou endereço para conectar em um passo.",
    book_note: "Você escolhe este nome. Ele não vem do dispositivo.",
    name: "Nome",
    name_hint: "PC do trabalho",
    target: "ID ou endereço",
    name_empty: "Digite um nome.",
    save: "Salvar",
    delete: "Excluir",
    book_error: |e| {
        format!(
            "Não foi possível ler a lista de contatos ({e}). Corrija ou mova o arquivo e abra de novo."
        )
    },
    save_failed: |e| format!("Não foi possível salvar: {e}"),
    history_empty: "Nada registrado ainda.",
    history_note: "Telas, senhas e textos digitados nunca são registrados.",
    history_corrupt: "Falha na verificação de integridade do registro",
    history_corrupt_body: |e| {
        format!(
            "O registro foi alterado ou cortado ({e}). Novas sessões são recusadas até a correção."
        )
    },
    unknown_device: "Dispositivo desconhecido",
    ev_session_start: "Sessão iniciada",
    ev_session_end: "Sessão encerrada",
    ev_auth_ok: "Senha aceita",
    ev_auth_fail: "Senha recusada",
    ev_allowed: "Compartilhamento permitido",
    ev_denied: "Compartilhamento negado",
    ev_rate: "Tentativas limitadas",
    ev_perm: "Permissões alteradas",
    ev_otp: "Nova senha gerada",
    ev_violation: "Violação de protocolo",
    ev_device_not_saved: "Dispositivo não salvo",
    ev_other: "Outro evento",
    retry_after: |s| format!("aguarde {s} s"),
    prev: "Anterior",
    next: "Próxima",
    page_of: |a, b| format!("{a} de {b}"),
    close_reason,
    sec_general: "Geral",
    about: "Sobre",
    about_terms: "Distribuído sob a licença AGPL-3.0-only e fornecido sem garantia.",
    about_star_note: "Está gostando do BesideDesk? Uma estrela no GitHub ajuda outras pessoas a encontrá-lo.",
    about_star: "Dar uma estrela no GitHub",
    about_manual: "Manual do usuário",
    about_homepage: "Site",
    about_privacy: "Política de privacidade",
    about_license: "Licença",
    about_notices: "Avisos de código aberto",
    sec_access: "Acesso remoto",
    sec_advanced: "Avançado",
    sec_network: "Rede",
    language: "Idioma",
    theme: "Tema",
    theme_system: "Sistema",
    theme_light: "Claro",
    theme_dark: "Escuro",
    motion: "Animações",
    motion_system: "Sistema",
    motion_reduced: "Reduzir",
    motion_off: "Desativar",
    incoming: "Permitir conexões de entrada",
    incoming_help: "Desativado: ninguém consegue se conectar. Ativado: você ainda aprova cada sessão.",
    host_label: "Nome do computador",
    host_label_help: "Mostrado ao outro lado quando você se conecta.",
    lan: "Descoberta na LAN",
    lan_help: "Dispositivos nesta rede podem encontrar este computador. O nome dele não é divulgado.",
    relay: "Usar servidor de retransmissão",
    relay_help: "A retransmissão só é usada quando a conexão direta falha. Tela e entrada continuam criptografadas, e a rota mostra “retransmissão”.",
    relay_urls: "URLs de retransmissão (uma por linha)",
    directory: "URL do servidor de ID",
    directory_help: "Deixe em branco para conectar apenas por IP.",
    url_hint: "https://relay.example.com",
    dir_hint: "https://id.example.com",
    url_bad: "Digite uma URL que comece com http:// ou https://.",
    relay_need_url: "Digite ao menos uma URL de retransmissão para usá-la.",
    ports: "Portas",
    quic_port: "Porta de conexão",
    probe_port: "Porta de sondagem",
    port_bad: "Digite dois números diferentes de 1 a 65535.",
    restart_note: "Mudanças de porta e de rede valem na próxima inicialização.",
    config_error: |e| {
        format!(
            "Não foi possível ler o arquivo de ajustes ({e}). O salvamento foi bloqueado para não sobrescrevê-lo."
        )
    },
    remember_device: "Lembrar deste dispositivo",
    remember_note: "Não permite acesso sem supervisão",
    // B9-AUTO
    vd_section: "Tela",
    vd_mac_title: "Criar um ecrã temporário quando não há monitor",
    vd_mac_help: "Cria um ecrã de 1920×1080 para uma sessão autorizada e remove-o quando a partilha termina.",
    vd_mac_active: "Ecrã temporário ativo",
    vd_title: "Tela virtual",
    vd_installed: "Instalada. Liga sozinha quando nenhum monitor está conectado",
    vd_missing: "Não instalada. Reinstale o BesideDesk para adicioná-la",
    no_display_fix_win: "Tela virtual em Ajustes → Acesso remoto ›",
    // B11-TAILACL: connect without an OTP; Settings → Security → Tailscale access
    otp_needed: "Este computador exige uma senha de uso único. Digite o código de 8 dígitos exibido na tela dele.",
    ts_acl_title: "Acesso pelo Tailscale",
    ts_acl_help: "Quais dispositivos do Tailscale podem se conectar sem senha de uso único. Quem é cada dispositivo é informado pelo Tailscale deste computador, não pelo outro lado.",
    ts_acl_account: "Dispositivos conectados à minha conta do Tailscale",
    ts_acl_account_help: |l| {
        format!(
            "Sua conta aqui: {l}. Outras contas e dispositivos compartilhados com você nunca são incluídos."
        )
    },
    ts_acl_account_unknown: "O Tailscale não está em execução aqui e a conta é desconhecida: esta regra não vale para nenhum dispositivo.",
    ts_acl_otp: "Exigir senha",
    ts_acl_ask: "Perguntar",
    ts_acl_allow: "Permitir sem perguntar",
    ts_acl_use_account: "Regra da conta",
    ts_acl_devices: "Dispositivos do Tailscale",
    ts_acl_devices_help: "A regra de um dispositivo prevalece sobre a da conta. Um dispositivo de outra conta (compartilhado com você) só entra pela própria regra.",
    ts_acl_online: "online",
    ts_acl_offline: "offline",
    ts_acl_none: "Ainda não há dispositivos do Tailscale",
    ts_acl_warn_account: "Qualquer pessoa usando um dispositivo conectado à sua conta do Tailscale poderá controlar este computador sem confirmação. Um dispositivo roubado mantém o acesso até você removê-lo da sua tailnet. Tudo o que roda no dispositivo conta como esse dispositivo: outras contas, contêineres e máquinas virtuais.",
    ts_acl_warn_device: "Qualquer pessoa usando este dispositivo poderá controlar este computador sem confirmação. Se for roubado, ele mantém o acesso até você removê-lo da sua tailnet. Tudo o que roda no dispositivo conta como esse dispositivo: outras contas, contêineres e máquinas virtuais.",
    ts_acl_key: |k| format!("Impressão digital do app {k}"),
    ts_acl_key_help: "Só o app com esta impressão digital entra sem perguntar; qualquer outro desse dispositivo precisa de confirmação antes.",
    ts_acl_forget_key: "Esquecer impressão digital",
    // B12-UPDATE
    update_title: |v| format!("Versão {v}"),
    update_automatic: "Atualizações automáticas",
    update_check_now: "Verificar agora",
    update_install_now: "Atualizar agora",
    update_checking: "A verificar atualizações…",
    update_installing: "A atualizar…",
    update_changing: "A alterar a definição…",
    update_held: |d| {
        format!(
            "As atualizações, incluindo as correções de segurança, estão atrasadas há {d} dias devido a uma sessão, uma janela do visualizador ou um bloqueio de atualização."
        )
    },
    update_session_busy: "Feche as janelas do visualizador ou aguarde o fim da sessão remota. Depois, clique novamente em Atualizar agora.",
    update_failed: "Falha na operação de atualização",
    update_unknown: "Ainda não procurou uma nova versão",
    update_latest: "Você tem a versão mais recente",
    update_pending: |v| {
        format!("Nova versão {v}: instala sozinha quando ninguém estiver conectado")
    },
    update_available: |v| format!("A versão {v} está disponível"),
    update_installed: |v| format!("{v} instalada, aguardando reinício"),
    updated_toast: |v| format!("O BesideDesk foi atualizado para {v}"),
    ..EN
};

fn transfer_state(state: rc_core::TransferState) -> &'static str {
    if state == rc_core::TransferState::ReceivedNotSaved {
        "O ficheiro foi recebido, mas não pôde ser guardado."
    } else {
        (EN.transfer_state)(state)
    }
}

pub const VIEWER: Strings = Strings {
    translate_shortcuts: "Adaptar atalhos ao computador remoto",
    translate_shortcuts_hint: "Desative esta opção para enviar Ctrl+C ao Terminal de um Mac.",
    #[cfg(target_os = "macos")]
    shortcuts: crate::viewer::style::ShortcutStrings {
        label: "Enviar atalhos para o computador remoto",
        hint: "Clique fora da janela ou pressione Control+Option+Command+Esc para pausar o envio de atalhos.",
        input_monitoring: "Abrir os ajustes de Monitoramento de Entrada",
        permissions: "Permitir Acessibilidade nos Ajustes do Sistema",
    },
    sound: &TEXT.sound,
    transfer_state,
    cancel_rejected: "Não foi possível pedir o cancelamento da transferência. Tente novamente.",
    preference_save_failed: "Não foi possível guardar as preferências de visualização.",
    clipboard_skipped: |reason| {
        use rc_core::ClipboardSkipReason::*;
        match reason {
            UnsupportedType => {
                "Os arquivos da área de transferência não foram copiados porque a seleção contém um link ou um tipo de arquivo incompatível."
            }
            InvalidName => {
                "Os arquivos da área de transferência não foram copiados porque a seleção contém um nome que não pode ser copiado."
            }
            Unreadable => {
                "Os arquivos da área de transferência não foram copiados porque a seleção está indisponível ou não pode ser lida."
            }
            DropInProgress => {
                "Os arquivos da área de transferência não foram copiados porque há uma operação de soltar arquivos na tela em andamento."
            }
            InvalidRemoteList => {
                "Os arquivos não foram copiados porque a lista remota é inválida ou excede os limites da área de transferência."
            }
        }
    },
    dialing: "Procurando o computador",
    authenticating: "Verificando senha",
    awaiting_consent: "Aguardando aprovação",
    preparing: "Preparando a tela",
    cancel: "Cancelar",
    end: "Encerrar",
    close: "Fechar",
    encrypted: "Criptografado",
    view_only: "Só visualização",
    controlling: "No controle",
    request_control: "Pedir controle",
    requested: "Pedido enviado",
    fit: "Ajustar à janela",
    actual: "100 %",
    quality: [
        "Qualidade: Auto",
        "Qualidade: Rápida",
        "Qualidade: Equilibrada",
        "Qualidade: Nítida",
    ],
    seconds_left: "s restantes",
    ended: "A sessão foi encerrada",
    declined: "O outro lado recusou",
    no_answer: "Sem resposta do outro lado",
    wrong_password: "Senha incorreta",
    retry_in: |n| format!("Tente de novo em {n} s"),
    key_mismatch: "A chave do dispositivo não confere",
    busy: "Outra sessão está em uso",
    version_mismatch: "Versões incompatíveis",
    no_response: "Sem resposta",
    kicked: "O outro lado encerrou a sessão",
    refused: "A conexão foi recusada",
    needs_otp: "Este computador exige uma senha de uso único",
    ..VIEWER_EN
};
