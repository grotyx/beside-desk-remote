use crate::design::widgets as w;
use eframe::egui::{self, Color32};
use rc_core::Clock;
use rc_store::book::{Book, SignInCheck, SignInOutcome as Outcome};
use std::collections::BTreeMap;
use std::sync::{Arc, mpsc};

pub type Check = Arc<dyn Fn(&str) -> Outcome + Send + Sync>;

pub(crate) struct Checks {
    check: Check,
    pending: Option<mpsc::Receiver<(String, SignInCheck)>>,
    pub unsaved: BTreeMap<String, SignInCheck>,
}

impl Checks {
    pub fn new(check: Check) -> Self {
        Self {
            check,
            pending: None,
            unsaved: BTreeMap::new(),
        }
    }

    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    pub fn start(
        &mut self,
        book: &Book,
        target: Option<&str>,
        clock: Arc<dyn Clock>,
        ctx: egui::Context,
    ) {
        if self.busy() {
            return;
        }
        let mut targets: Vec<_> = book
            .entries
            .iter()
            .filter(|e| target.is_none_or(|target| target == e.target))
            .map(|e| e.target.clone())
            .collect();
        targets.sort_unstable();
        targets.dedup();
        if targets.is_empty() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        let check = self.check.clone();
        std::thread::spawn(move || {
            for target in targets {
                let outcome = check(&target);
                let at_ms = clock.unix_ms();
                if tx.send((target, SignInCheck { at_ms, outcome })).is_err() {
                    break;
                }
                ctx.request_repaint();
            }
            drop(tx);
            ctx.request_repaint();
        });
    }

    pub fn poll(&mut self) -> Vec<(String, SignInCheck)> {
        let mut results = Vec::new();
        if let Some(rx) = &self.pending {
            loop {
                match rx.try_recv() {
                    Ok(result) => results.push(result),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        self.pending = None;
                        break;
                    }
                }
            }
        }
        results
    }
}

pub(crate) struct Display<'a> {
    pub ko: bool,
    pub busy: bool,
    pub now_ms: u64,
    pub unsaved: &'a BTreeMap<String, SignInCheck>,
}

impl Display<'_> {
    pub fn bulk_label(&self) -> &'static str {
        if self.busy {
            self.busy_label()
        } else {
            self.idle_label()
        }
    }

    pub fn idle_label(&self) -> &'static str {
        if self.ko {
            "로그인 화면 확인"
        } else {
            "Check sign-in access"
        }
    }

    pub fn busy_label(&self) -> &'static str {
        if self.ko {
            "확인 중…"
        } else {
            "Checking…"
        }
    }

    pub fn row_label(&self) -> &'static str {
        if self.ko {
            "로그인 화면 접속 확인"
        } else {
            "Check sign-in access"
        }
    }

    pub fn description(&self) -> &'static str {
        if self.ko {
            "Windows를 다시 시작한 뒤 로그인하기 전에 접속할 수 있는지 확인합니다."
        } else {
            "Check access to the Windows sign-in screen after a restart, before anyone signs in."
        }
    }

    pub fn status(&self, check: &SignInCheck, k: &w::Kit) -> (String, Color32, usize) {
        let (label, hint, dot, lines) = match (self.ko, check.outcome) {
            (true, Outcome::Reachable) => ("접속 가능", "", k.p.success, 1),
            (false, Outcome::Reachable) => ("Reachable", "", k.p.success, 1),
            (true, Outcome::Refused) => (
                "거부됨",
                "기기 허용 후 연결하고 서비스를 다시 설정하세요.",
                k.p.danger,
                2,
            ),
            (false, Outcome::Refused) => (
                "Refused",
                "Allow the device, connect once, then rerun service setup.",
                k.p.danger,
                2,
            ),
            (true, Outcome::RateLimited) => ("거부됨", "잠시 후 다시 시도", k.p.warning, 1),
            (false, Outcome::RateLimited) => ("Refused", "Retry later", k.p.warning, 1),
            (true, Outcome::KeyMismatch) => {
                ("거부됨", "원격 PC의 서비스 키를 확인하세요.", k.p.danger, 2)
            }
            (false, Outcome::KeyMismatch) => (
                "Refused",
                "Verify the service key on the remote PC.",
                k.p.danger,
                2,
            ),
            (true, Outcome::NoResponse) => ("응답 없음", "", k.p.warning, 1),
            (false, Outcome::NoResponse) => ("No response", "", k.p.warning, 1),
            (true, Outcome::OlderHost) => ("확인할 수 없음 - 상대 버전이 낮음", "", k.p.warning, 1),
            (false, Outcome::OlderHost) => ("Cannot check", "Update the service", k.p.warning, 1),
            (true, Outcome::NoKey) => (
                "확인 안 됨",
                "잠금을 풀고 일회용 비밀번호로 앱에 한 번 연결하세요.",
                k.p.text_secondary,
                2,
            ),
            (false, Outcome::NoKey) => (
                "Unchecked",
                "Unlock the PC and connect to its app once with an OTP.",
                k.p.text_secondary,
                2,
            ),
            (true, Outcome::NeedsLogin) => ("로그인 필요", "macOS 및 Linux", k.p.text_secondary, 1),
            (false, Outcome::NeedsLogin) => {
                ("Sign-in required", "macOS and Linux", k.p.text_secondary, 1)
            }
            (true, Outcome::NeedsTailnet) => (
                "확인 안 됨",
                "Windows PC의 Tailscale 주소를 사용하세요.",
                k.p.text_secondary,
                2,
            ),
            (false, Outcome::NeedsTailnet) => (
                "Unchecked",
                "Use the Windows PC’s Tailscale address.",
                k.p.text_secondary,
                2,
            ),
            (true, Outcome::Unchecked) => ("확인 안 됨", "", k.p.text_secondary, 1),
            (false, Outcome::Unchecked) => ("Unchecked", "", k.p.text_secondary, 1),
        };
        let local = super::local_time(check.at_ms);
        let time = local
            .rsplit_once(':')
            .map_or(local.as_str(), |(time, _)| time);
        let mut text = format!("{label} · {time}");
        if check.is_old(self.now_ms) {
            text.push_str(if self.ko {
                " · 오래된 결과"
            } else {
                " · Old result"
            });
        }
        if !hint.is_empty() {
            text.push_str(" · ");
            text.push_str(hint);
        }
        (text, dot, lines)
    }
}
