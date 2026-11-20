//! Преобразование статуса службы, конфига и журнала в данные для интерфейса.
//! Без WinAPI и Slint — покрыто тестами. Местное время передаётся смещением.

use std::path::Path;

use nugget_core::UnixMs;
use nugget_core::config::{Config, DisarmAction, ProgramAction, ProgramRule};
use nugget_core::journal::JournalEvent;
use nugget_core::machine::{BlockStatus, Phase, RecoveryDecision, TunnelState};
use nugget_ipc::Status;
use nugget_ipc::text::{address_text, capitalize, failure_text, phase_text, reason_text};
use serde::Deserialize;

/// Тон состояния (совпадает с `Tone` в ui-kit/theme.slint).
pub const NEUTRAL: i32 = 0;
pub const GOOD: i32 = 1;
pub const WARN: i32 = 2;
pub const ALERT: i32 = 3;
pub const PAUSED: i32 = 4;

/// Главное действие на странице состояния.
pub const ACT_CHECK: i32 = 1;
pub const ACT_ACCEPT: i32 = 2;
pub const ACT_RECOVER: i32 = 3;
pub const ACT_RESUME: i32 = 4;

/// Смещение местного времени от UTC (секунды) для момента `unix_ms`.
pub type TzFn<'a> = &'a dyn Fn(UnixMs) -> i64;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatusModel {
    pub connected: bool,
    pub tone: i32,
    pub title: String,
    pub subtitle: String,
    pub address: String,
    pub tunnel: String,
    pub checked: String,
    pub observe: bool,
    pub strict: bool,
    pub paused: bool,
    pub blocked: bool,
    pub primary: i32,
    pub config_error: String,
}

pub fn status_model(
    status: Option<&Status>,
    error: Option<&str>,
    now: UnixMs,
    tz: TzFn,
) -> StatusModel {
    let Some(s) = status else {
        return StatusModel {
            tone: NEUTRAL,
            title: "Служба недоступна".into(),
            subtitle: error
                .map(capitalize)
                .unwrap_or_else(|| "Подключаюсь к службе…".into()),
            ..Default::default()
        };
    };
    let blocked = matches!(s.phase, Phase::Triggered { .. } | Phase::Recovery { .. });
    let paused = matches!(s.phase, Phase::Paused { .. });
    let address = address_text(s);
    let tone = match s.phase {
        Phase::Triggered { .. } | Phase::Recovery { .. } => ALERT,
        Phase::Armed if s.observe_only => WARN,
        Phase::Armed => GOOD,
        Phase::CheckUnavailable => WARN,
        Phase::Paused { .. } => PAUSED,
        Phase::Unconfigured | Phase::Disarmed => NEUTRAL,
    };
    let subtitle = match &s.phase {
        Phase::Unconfigured => {
            "Подключите VPN и примите текущий IP как разрешённый — с него защита начнёт работу"
                .to_owned()
        }
        Phase::Disarmed if s.tunnel == TunnelState::Up => {
            "Туннель поднят, но адрес не входит в разрешённые. Если это ваш VPN, примите текущий IP"
                .to_owned()
        }
        Phase::Disarmed => "VPN отключён. Подключите VPN — защита взведётся сама".to_owned(),
        Phase::Armed if s.observe_only => {
            "Туннель и адрес в порядке. Срабатывания только показываются, сеть не блокируется"
                .to_owned()
        }
        Phase::Armed => "Туннель и внешний адрес подтверждены".to_owned(),
        Phase::CheckUnavailable => {
            "Не удаётся узнать внешний IP. Только из-за этого сеть не блокируется".to_owned()
        }
        Phase::Paused {
            until_unix_ms: Some(t),
        } => format!("Защита возобновится в {}", clock(*t, tz)),
        Phase::Paused {
            until_unix_ms: None,
        } => "До ручного возобновления".to_owned(),
        Phase::Triggered { block } => {
            let why = s
                .trigger
                .as_ref()
                .map(|t| capitalize(&reason_text(&t.reason)))
                .unwrap_or_else(|| "Обнаружена утечка".into());
            match block {
                BlockStatus::Partial => {
                    format!("{why}. Блокировка неполная — подробности в журнале")
                }
                BlockStatus::Applying => format!("{why}. Закрываю сеть…"),
                BlockStatus::Complete => format!("{why}. Сеть заблокирована"),
            }
        }
        Phase::Recovery { .. } => {
            "Сеть закрыта, пока вы не решите, снимать ли блокировку".to_owned()
        }
    };
    let primary = if blocked {
        ACT_RECOVER
    } else if paused {
        ACT_RESUME
    } else if s.phase == Phase::Unconfigured
        || (s.phase == Phase::Disarmed && s.tunnel == TunnelState::Up && address.is_some())
    {
        ACT_ACCEPT
    } else {
        ACT_CHECK
    };
    StatusModel {
        connected: true,
        tone,
        title: phase_text(s).to_owned(),
        subtitle,
        address: address.unwrap_or_else(|| "—".into()),
        tunnel: match s.tunnel {
            TunnelState::Up => "поднят",
            TunnelState::Down => "не поднят",
            TunnelState::Unknown => "неизвестно",
        }
        .into(),
        checked: s
            .last_check_unix_ms
            .map(|t| relative(t, now, tz))
            .unwrap_or_else(|| "—".into()),
        observe: s.observe_only,
        strict: s.strict_mode,
        paused,
        blocked,
        primary,
        config_error: s.config_error.clone().unwrap_or_default(),
    }
}

// --- время ---

/// Гражданская дата из дней с 1970-01-01 (алгоритм Говарда Хиннанта).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

struct Local {
    days: i64,
    hour: i64,
    minute: i64,
}

fn local(t: UnixMs, tz: TzFn) -> Local {
    let secs = (t / 1000) as i64 + tz(t);
    Local {
        days: secs.div_euclid(86_400),
        hour: secs.rem_euclid(86_400) / 3600,
        minute: secs.rem_euclid(3600) / 60,
    }
}

fn clock(t: UnixMs, tz: TzFn) -> String {
    let l = local(t, tz);
    format!("{:02}:{:02}", l.hour, l.minute)
}

const MONTHS: [&str; 12] = [
    "янв", "фев", "мар", "апр", "мая", "июн", "июл", "авг", "сен", "окт", "ноя", "дек",
];

fn day_month(days: i64) -> String {
    let (_, m, d) = civil(days);
    format!("{d} {}", MONTHS[(m - 1) as usize])
}

/// «только что», «5 мин назад», «3 ч назад», иначе «20 ноя, 14:05».
pub fn relative(t: UnixMs, now: UnixMs, tz: TzFn) -> String {
    let ago = now.saturating_sub(t) / 1000;
    match ago {
        0..60 => "только что".into(),
        60..3600 => format!("{} мин назад", ago / 60),
        3600..86_400 => format!("{} ч назад", ago / 3600),
        _ => format!("{}, {}", day_month(local(t, tz).days), clock(t, tz)),
    }
}

/// Время записи журнала: сегодня — «14:05», иначе «20 ноя 14:05».
pub fn journal_time(t: UnixMs, now: UnixMs, tz: TzFn) -> String {
    let l = local(t, tz);
    if l.days == local(now, tz).days {
        clock(t, tz)
    } else {
        format!("{} {}", day_month(l.days), clock(t, tz))
    }
}

// --- журнал ---

#[derive(Deserialize)]
struct Line {
    ts: UnixMs,
    #[serde(flatten)]
    event: JournalEvent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalModel {
    pub ts: UnixMs,
    pub title: String,
    pub detail: String,
    pub tone: i32,
}

pub const JOURNAL_LIMIT: usize = 300;

/// Последние записи (новые сверху) из `events.jsonl` и, если мало, из `events.1.jsonl`.
pub fn read_journal(log_dir: &Path) -> Vec<JournalModel> {
    let mut out = Vec::new();
    for name in ["events.jsonl", "events.1.jsonl"] {
        let Ok(text) = std::fs::read_to_string(log_dir.join(name)) else {
            continue;
        };
        let mut part: Vec<JournalModel> = parse_journal(&text);
        part.reverse();
        out.extend(part);
        if out.len() >= JOURNAL_LIMIT {
            break;
        }
    }
    out.truncate(JOURNAL_LIMIT);
    out
}

/// Разбор строк журнала по порядку записи; непонятные строки пропускаются.
pub fn parse_journal(text: &str) -> Vec<JournalModel> {
    text.lines()
        .filter_map(|l| serde_json::from_str::<Line>(l).ok())
        .map(|l| {
            let (title, detail, tone) = journal_text(&l.event);
            JournalModel {
                ts: l.ts,
                title,
                detail,
                tone,
            }
        })
        .collect()
}

fn phase_name_ru(name: &str) -> &str {
    match name {
        "unconfigured" => "не настроено",
        "disarmed" => "защита снята",
        "armed" => "защита взведена",
        "check_unavailable" => "проверка IP недоступна",
        "paused" => "пауза",
        "triggered" => "сработала защита",
        "recovery" => "восстановление",
        other => other,
    }
}

fn phase_tone(name: &str) -> i32 {
    match name {
        "armed" => GOOD,
        "check_unavailable" => WARN,
        "paused" => PAUSED,
        "triggered" | "recovery" => ALERT,
        _ => NEUTRAL,
    }
}

fn journal_text(e: &JournalEvent) -> (String, String, i32) {
    match e {
        JournalEvent::ServiceStarted { phase } => (
            "Служба запущена".into(),
            format!("Состояние: {}", phase_name_ru(phase)),
            NEUTRAL,
        ),
        JournalEvent::PhaseChanged { from, to } => (
            capitalize(phase_name_ru(to)),
            format!("Было: {}", phase_name_ru(from)),
            phase_tone(to),
        ),
        JournalEvent::Triggered { reason, simulated } => (
            if *simulated {
                "Защита сработала бы (наблюдение)".into()
            } else {
                "Сработала защита".into()
            },
            capitalize(&reason_text(reason)),
            if *simulated { WARN } else { ALERT },
        ),
        JournalEvent::BlockResult { complete } => {
            if *complete {
                ("Сеть заблокирована".into(), String::new(), ALERT)
            } else {
                (
                    "Блокировка неполная".into(),
                    "Часть фильтров не установлена — см. заметки ниже".into(),
                    ALERT,
                )
            }
        }
        JournalEvent::ArmRefused { reason } => (
            "Защита не взведена".into(),
            capitalize(&reason_text(reason)),
            WARN,
        ),
        JournalEvent::CheckUnavailable { failures, last } => (
            "Проверка IP недоступна".into(),
            format!(
                "Ошибок подряд: {failures}, последняя — {}",
                failure_text(*last)
            ),
            WARN,
        ),
        JournalEvent::TunnelStopped { graceful } => {
            if *graceful {
                (
                    "Туннель отключён".into(),
                    "Штатная остановка".into(),
                    NEUTRAL,
                )
            } else {
                (
                    "Туннель упал".into(),
                    "Служба туннеля завершилась с ошибкой".into(),
                    ALERT,
                )
            }
        }
        JournalEvent::ClientServiceStopped { crashed } => {
            if *crashed {
                ("Служба AmneziaVPN упала".into(), String::new(), ALERT)
            } else {
                (
                    "Служба AmneziaVPN остановлена".into(),
                    String::new(),
                    NEUTRAL,
                )
            }
        }
        JournalEvent::Paused { until_unix_ms } => (
            "Пауза".into(),
            if until_unix_ms.is_some() {
                "Возобновится автоматически".into()
            } else {
                "До ручного возобновления".into()
            },
            PAUSED,
        ),
        JournalEvent::RecoveryDecision { decision } => (
            "Решение после срабатывания".into(),
            match decision {
                RecoveryDecision::Unblock => "Блокировка снята",
                RecoveryDecision::AcceptAndUnblock => "Адрес добавлен, блокировка снята",
                RecoveryDecision::StayBlocked => "Сеть оставлена заблокированной",
            }
            .into(),
            NEUTRAL,
        ),
        JournalEvent::StateCorrupt { detail } => {
            ("Файл состояния повреждён".into(), detail.clone(), ALERT)
        }
        JournalEvent::Note { message } => ("Заметка службы".into(), message.clone(), NEUTRAL),
    }
}

// --- редактируемая часть конфига ---

/// То, что окно позволяет менять. Остальные поля конфига не трогаются.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Edits {
    pub programs: Vec<ProgramRule>,
    pub on_disarm: DisarmAction,
    pub allow_lan: bool,
    pub allow_radmin: bool,
    pub allow_dns: bool,
}

impl Edits {
    pub fn from_config(c: &Config) -> Self {
        Edits {
            programs: c.programs.clone(),
            on_disarm: c.on_disarm,
            allow_lan: c.block.allow_lan,
            allow_radmin: c.block.allow_radmin,
            allow_dns: c.block.allow_dns,
        }
    }

    /// Накладывает правки на свежепрочитанный конфиг (служба могла изменить его,
    /// например добавить разрешённый адрес) и проверяет результат.
    pub fn apply(&self, mut c: Config) -> Result<Config, String> {
        c.programs = self.programs.clone();
        c.on_disarm = self.on_disarm;
        c.block.allow_lan = self.allow_lan;
        c.block.allow_radmin = self.allow_radmin;
        c.block.allow_dns = self.allow_dns;
        c.validate().map_err(|errs| {
            errs.iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("\n")
        })?;
        Ok(c)
    }

    /// Добавляет программу; повтор пути (без учёта регистра) игнорируется.
    pub fn add_program(&mut self, path: &str) -> bool {
        if self
            .programs
            .iter()
            .any(|p| p.path.eq_ignore_ascii_case(path))
        {
            return false;
        }
        self.programs.push(ProgramRule {
            path: path.to_owned(),
            action: ProgramAction::Close,
            close_timeout_secs: 5,
            allow_force: false,
            include_children: false,
        });
        true
    }
}

pub fn disarm_index(a: DisarmAction) -> i32 {
    match a {
        DisarmAction::Nothing => 0,
        DisarmAction::CutNetwork => 1,
        DisarmAction::Close => 2,
    }
}

pub fn disarm_from_index(i: i32) -> DisarmAction {
    match i {
        1 => DisarmAction::CutNetwork,
        2 => DisarmAction::Close,
        _ => DisarmAction::Nothing,
    }
}

/// Имя программы для списка: имя файла без расширения.
pub fn program_name(path: &str) -> String {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let stem = file
        .rsplit_once('.')
        .map(|(s, _)| s)
        .filter(|s| !s.is_empty())
        .unwrap_or(file);
    stem.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nugget_core::addr::Family;
    use nugget_core::policy::TriggerReason;
    use nugget_core::state::TriggerRecord;

    fn utc(_: UnixMs) -> i64 {
        0
    }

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
            last_check_unix_ms: Some(1_000_000),
            trigger: None,
            config_error: None,
            data_dir: Default::default(),
            notices: vec![],
            close_request: None,
        }
    }

    #[test]
    fn disconnected() {
        let m = status_model(None, Some("служба недоступна: нет канала"), 0, &utc);
        assert!(!m.connected);
        assert_eq!(m.title, "Служба недоступна");
        assert!(m.subtitle.starts_with("Служба недоступна"));
    }

    #[test]
    fn tones_and_actions() {
        let now = 1_000_000 + 125_000;
        let m = status_model(Some(&status(Phase::Armed)), None, now, &utc);
        assert_eq!((m.tone, m.primary), (GOOD, ACT_CHECK));
        assert_eq!(m.checked, "2 мин назад");
        assert_eq!(m.address, "198.51.100.7");

        let mut s = status(Phase::Armed);
        s.observe_only = true;
        assert_eq!(status_model(Some(&s), None, now, &utc).tone, WARN);

        let m = status_model(Some(&status(Phase::Unconfigured)), None, now, &utc);
        assert_eq!(m.primary, ACT_ACCEPT);
        let m = status_model(Some(&status(Phase::Disarmed)), None, now, &utc);
        assert_eq!(m.primary, ACT_ACCEPT);
        let mut s = status(Phase::Disarmed);
        s.tunnel = TunnelState::Down;
        assert_eq!(status_model(Some(&s), None, now, &utc).primary, ACT_CHECK);

        let m = status_model(
            Some(&status(Phase::Paused {
                until_unix_ms: Some(3_600_000 * 14 + 60_000 * 30),
            })),
            None,
            now,
            &utc,
        );
        assert_eq!((m.tone, m.primary), (PAUSED, ACT_RESUME));
        assert!(m.paused);
        assert_eq!(m.subtitle, "Защита возобновится в 14:30");
    }

    #[test]
    fn triggered_shows_reason() {
        let mut s = status(Phase::Triggered {
            block: BlockStatus::Complete,
        });
        s.trigger = Some(TriggerRecord {
            at_unix_ms: 0,
            reason: TriggerReason::AddressNotAllowed {
                family: Family::V4,
                addr: "8.8.8.8".parse().unwrap(),
            },
            observed_v4: None,
            observed_v6: None,
        });
        let m = status_model(Some(&s), None, 0, &utc);
        assert_eq!((m.tone, m.primary), (ALERT, ACT_RECOVER));
        assert!(m.blocked);
        assert!(m.subtitle.starts_with("Адрес IPv4 8.8.8.8"));
        assert!(m.subtitle.ends_with("Сеть заблокирована"));
    }

    #[test]
    fn dates() {
        // 2026-11-20 00:00:00 UTC
        let day = 20_777_i64;
        assert_eq!(civil(day), (2026, 11, 20));
        assert_eq!(civil(0), (1970, 1, 1));
        let t = (day as u64 * 86_400 + 14 * 3600 + 5 * 60) * 1000;
        let now = t + 10 * 86_400_000;
        assert_eq!(relative(t, now, &utc), "20 ноя, 14:05");
        assert_eq!(journal_time(t, t + 1000, &utc), "14:05");
        assert_eq!(journal_time(t, now, &utc), "20 ноя 14:05");
        // смещение часового пояса (+3 ч) переносит на следующий день
        let msk = |_: UnixMs| 3 * 3600;
        let late = (day as u64 * 86_400 + 22 * 3600) * 1000;
        assert_eq!(journal_time(late, now, &msk), "21 ноя 01:00");
    }

    #[test]
    fn journal_parsing() {
        let text = concat!(
            r#"{"ts":1,"event":"service_started","phase":"armed"}"#,
            "\n",
            "мусор\n",
            r#"{"ts":2,"event":"phase_changed","from":"armed","to":"triggered"}"#,
            "\n",
            r#"{"ts":3,"event":"triggered","reason":{"kind":"route_bypass"},"simulated":true}"#,
            "\n",
            r#"{"ts":4,"event":"note","message":"адаптер включён"}"#,
            "\n",
        );
        let e = parse_journal(text);
        assert_eq!(e[0].title, "Служба запущена");
        assert_eq!(e[1].title, "Сработала защита");
        assert_eq!(e[1].tone, ALERT);
        assert_eq!(e[1].detail, "Было: защита взведена");
        assert_eq!(e.last().unwrap().detail, "адаптер включён");
    }

    #[test]
    fn edits_roundtrip() {
        let mut c = Config::default();
        c.ipv4.entries = vec!["198.51.100.7/32".parse().unwrap()];
        let mut e = Edits::from_config(&c);
        assert!(e.add_program(r"C:\Apps\Torrent.exe"));
        assert!(!e.add_program(r"c:\apps\torrent.EXE"));
        e.allow_lan = true;
        e.on_disarm = disarm_from_index(1);
        let out = e.apply(c.clone()).unwrap();
        assert_eq!(out.programs.len(), 1);
        assert!(out.block.allow_lan);
        assert_eq!(out.on_disarm, DisarmAction::CutNetwork);
        // остальные поля сохранены
        assert_eq!(out.ipv4, c.ipv4);
        // файл, записанный окном, служба прочитает так же
        let back = Config::from_json(&serde_json::to_string_pretty(&out).unwrap()).unwrap();
        assert_eq!(back, out);
        assert_eq!(disarm_index(out.on_disarm), 1);
    }

    #[test]
    fn names() {
        assert_eq!(
            program_name(r"C:\Program Files\qBittorrent\qbittorrent.exe"),
            "qbittorrent"
        );
        assert_eq!(program_name("app"), "app");
        assert_eq!(program_name(r"C:\x\.hidden"), ".hidden");
    }
}
