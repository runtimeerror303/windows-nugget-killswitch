//! Подсказка и цвет иконки трея. Общие тексты — в `nugget_ipc::text`.

use nugget_core::machine::Phase;
use nugget_ipc::Status;

pub use nugget_ipc::text::*;

use crate::icons::Kind;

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

#[cfg(test)]
mod tests {
    use super::*;
    use nugget_core::machine::TunnelState;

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
}
