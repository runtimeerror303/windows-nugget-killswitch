//! Тексты для меню, подсказки и уведомлений. Без WinAPI — покрыто тестами.

use nugget_core::machine::{Notice, Phase, TunnelState};
use nugget_core::policy::{FailureKind, TriggerReason};
use nugget_ipc::Status;

use crate::icons::Kind;

pub const APP: &str = "Nugget Killswitch";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Warning,
    Error,
}

pub fn phase_text(s: &Status) -> &'static str {
    match s.phase {
        Phase::Unconfigured => "Не настроено",
        Phase::Disarmed => "Защита снята",
        Phase::Armed if s.observe_only => "Наблюдение",
        Phase::Armed => "Защита взведена",
        Phase::CheckUnavailable => "Проверка IP недоступна",
        Phase::Paused { .. } => "Пауза",
        Phase::Triggered { .. } => "Сработала защита",
        Phase::Recovery { .. } => "Восстановление",
    }
}

pub fn icon_kind(status: Option<&Status>) -> Kind {
    let Some(s) = status else {
        return Kind::Yellow; // служба недоступна
    };
    match s.phase {
        Phase::Triggered { .. } | Phase::Recovery { .. } => Kind::Red,
        _ if s.config_error.is_some() => Kind::Yellow,
        Phase::Armed if s.observe_only => Kind::Yellow,
        Phase::Armed => Kind::Green,
        Phase::CheckUnavailable => Kind::Yellow,
        Phase::Unconfigured | Phase::Disarmed | Phase::Paused { .. } => Kind::Gray,
    }
}

pub fn address_text(s: &Status) -> Option<String> {
    match (s.last_v4, s.last_v6) {
        (Some(a), Some(b)) => Some(format!("{a} / {b}")),
        (Some(a), None) => Some(a.to_string()),
        (None, Some(b)) => Some(b.to_string()),
        (None, None) => None,
    }
}

pub fn tunnel_text(t: TunnelState) -> &'static str {
    match t {
        TunnelState::Up => "Туннель AmneziaVPN: поднят",
        TunnelState::Down => "Туннель AmneziaVPN: не поднят",
        TunnelState::Unknown => "Туннель AmneziaVPN: неизвестно",
    }
}

/// Подсказка иконки (Windows обрезает до 127 символов).
pub fn tooltip(status: Option<&Status>) -> String {
    let text = match status {
        None => format!("{APP}\nСлужба недоступна"),
        Some(s) => {
            let mut t = format!("{APP}\n{}", phase_text(s));
            if let Some(a) = address_text(s) {
                t.push('\n');
                t.push_str(&a);
            }
            if s.config_error.is_some() {
                t.push_str("\nОшибка конфига");
            }
            t
        }
    };
    text.chars().take(127).collect()
}

pub fn reason_text(r: &TriggerReason) -> String {
    match r {
        TriggerReason::AddressNotAllowed { family, addr } => {
            format!("адрес {family} {addr} не входит в разрешённые")
        }
        TriggerReason::AddressDenied {
            family,
            addr,
            entry,
        } => {
            format!("адрес {family} {addr} входит в запрещённую подсеть {entry}")
        }
        TriggerReason::FamilyMustBeUnavailable { family, addr } => {
            format!("появился адрес {family} {addr}, хотя {family} должен быть недоступен")
        }
        TriggerReason::RouteBypass => "маршрут по умолчанию идёт мимо туннеля".into(),
        TriggerReason::TunnelCrashed => "служба туннеля AmneziaVPN упала".into(),
        TriggerReason::ClientServiceCrashed => "служба AmneziaVPN упала".into(),
        TriggerReason::StateCorrupt => "файл состояния повреждён".into(),
    }
}

fn failure_text(k: FailureKind) -> &'static str {
    match k {
        FailureKind::Timeout => "тайм-аут",
        FailureKind::Network => "нет сети",
        FailureKind::Tls => "ошибка TLS",
        FailureKind::Http => "ошибка HTTP",
        FailureKind::InvalidResponse => "некорректный ответ",
        FailureKind::Disputed => "источники разошлись",
        FailureKind::NotChecked => "не проверялось",
    }
}

/// Заголовок, текст и уровень всплывающего уведомления.
pub fn notice_text(n: &Notice) -> (String, String, Level) {
    match n {
        Notice::Armed => (
            "Защита взведена".into(),
            "Туннель и адрес подтверждены".into(),
            Level::Info,
        ),
        Notice::Disarmed => (
            "Защита снята".into(),
            "VPN отключён. Подключите VPN, чтобы снова взвести защиту".into(),
            Level::Info,
        ),
        Notice::ArmRefused { reason } => (
            "Защита не взведена".into(),
            format!(
                "{}. Адрес можно добавить в разрешённые",
                capitalize(&reason_text(reason))
            ),
            Level::Warning,
        ),
        Notice::CheckUnavailable { last } => (
            "Проверка IP недоступна".into(),
            format!(
                "Последняя ошибка: {}. Сеть не блокируется только из-за этого",
                failure_text(*last)
            ),
            Level::Warning,
        ),
        Notice::CheckRestored => (
            "Проверка IP восстановлена".into(),
            "Защита взведена".into(),
            Level::Info,
        ),
        Notice::Triggered { reason, complete } => (
            "Сработала защита".into(),
            format!(
                "{}. {}",
                capitalize(&reason_text(reason)),
                if *complete {
                    "Сеть заблокирована"
                } else {
                    "Блокировка неполная — подробности в журнале"
                }
            ),
            Level::Error,
        ),
        Notice::WouldTrigger { reason } => (
            "Наблюдение: защита сработала бы".into(),
            capitalize(&reason_text(reason)),
            Level::Warning,
        ),
        Notice::Paused { until_unix_ms } => (
            "Защита на паузе".into(),
            if until_unix_ms.is_some() {
                "Возобновится автоматически".into()
            } else {
                "До ручного возобновления".into()
            },
            Level::Warning,
        ),
        Notice::Resumed => (
            "Защита возобновлена".into(),
            "Пауза закончилась".into(),
            Level::Info,
        ),
        Notice::RecoveryCheck { acceptable, .. } => (
            "Проверка в режиме восстановления".into(),
            if *acceptable {
                "Адрес входит в разрешённые".into()
            } else {
                "Адрес не входит в разрешённые".into()
            },
            Level::Info,
        ),
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nugget_core::addr::Family;

    fn status(phase: Phase) -> Status {
        Status {
            seq: 1,
            service_version: "t".into(),
            phase,
            tunnel: TunnelState::Up,
            observe_only: false,
            strict_mode: false,
            last_v4: Some("198.51.100.7".parse().unwrap()),
            last_v6: None,
            last_check_unix_ms: None,
            trigger: None,
            config_error: None,
            data_dir: Default::default(),
            notices: vec![],
            close_request: None,
        }
    }

    #[test]
    fn icon_colors() {
        assert_eq!(icon_kind(None), Kind::Yellow);
        assert_eq!(icon_kind(Some(&status(Phase::Armed))), Kind::Green);
        let mut obs = status(Phase::Armed);
        obs.observe_only = true;
        assert_eq!(icon_kind(Some(&obs)), Kind::Yellow);
        assert_eq!(icon_kind(Some(&status(Phase::Disarmed))), Kind::Gray);
        let red = status(Phase::Triggered {
            block: nugget_core::machine::BlockStatus::Complete,
        });
        assert_eq!(icon_kind(Some(&red)), Kind::Red);
        let mut bad_cfg = status(Phase::Armed);
        bad_cfg.config_error = Some("x".into());
        assert_eq!(icon_kind(Some(&bad_cfg)), Kind::Yellow);
    }

    #[test]
    fn tooltip_fits_limit() {
        let mut s = status(Phase::Armed);
        s.last_v6 = Some("2001:db8:1234:5678:9abc:def0:1234:5678".parse().unwrap());
        s.config_error = Some("x".repeat(500));
        let t = tooltip(Some(&s));
        assert!(t.chars().count() <= 127);
        assert!(t.contains("198.51.100.7"));
    }

    #[test]
    fn notice_texts() {
        let (title, body, level) = notice_text(&Notice::Triggered {
            reason: TriggerReason::AddressNotAllowed {
                family: Family::V4,
                addr: "8.8.8.8".parse().unwrap(),
            },
            complete: false,
        });
        assert_eq!(title, "Сработала защита");
        assert!(body.starts_with("Адрес IPv4 8.8.8.8"));
        assert!(body.contains("неполная"));
        assert_eq!(level, Level::Error);
    }
}
