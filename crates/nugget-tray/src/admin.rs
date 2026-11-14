//! Режим `--admin`: копия трея, запущенная через UAC, выполняет одну команду и завершается.
//!
//! Обычный трей работает без повышенных прав; команды, меняющие защиту, служба
//! принимает только от повышенного токена администратора.

use std::ffi::OsStr;
use std::ptr::null_mut;

use std::time::{Duration, Instant};

use nugget_core::machine::{Notice, Phase, RecoveryDecision};
use nugget_ipc::{ErrorCode, Request, Response, Status};

use crate::client::{Endpoint, exchange};
use crate::text::address_text;
use crate::win::{
    Answer, Launch, ask_three, ask_yes_no, error_box, info_box, quote, shell_execute,
    wait_and_close,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminCommand {
    Pause(Option<u32>),
    Resume,
    Observe(bool),
    Strict(bool),
    Settings,
    /// Мастер восстановления после срабатывания.
    Recover,
    /// Добавить текущий внешний адрес в разрешённые.
    Accept,
}

impl AdminCommand {
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let on_off = |v: &str| match v {
            "on" => Ok(true),
            "off" => Ok(false),
            _ => Err(format!("ожидалось on/off, получено «{v}»")),
        };
        match a.as_slice() {
            ["pause", "inf"] => Ok(AdminCommand::Pause(None)),
            ["pause", m] => m
                .parse::<u32>()
                .ok()
                .filter(|m| (1..=24 * 60).contains(m))
                .map(|m| AdminCommand::Pause(Some(m)))
                .ok_or_else(|| format!("некорректная длительность паузы «{m}»")),
            ["resume"] => Ok(AdminCommand::Resume),
            ["observe", v] => on_off(v).map(AdminCommand::Observe),
            ["strict", v] => on_off(v).map(AdminCommand::Strict),
            ["settings"] => Ok(AdminCommand::Settings),
            ["recover"] => Ok(AdminCommand::Recover),
            ["accept"] => Ok(AdminCommand::Accept),
            _ => Err(format!("неизвестная команда: {}", a.join(" "))),
        }
    }

    pub fn to_args(&self) -> String {
        let flag = |b: bool| if b { "on" } else { "off" };
        match self {
            AdminCommand::Pause(None) => "pause inf".into(),
            AdminCommand::Pause(Some(m)) => format!("pause {m}"),
            AdminCommand::Resume => "resume".into(),
            AdminCommand::Observe(b) => format!("observe {}", flag(*b)),
            AdminCommand::Strict(b) => format!("strict {}", flag(*b)),
            AdminCommand::Settings => "settings".into(),
            AdminCommand::Recover => "recover".into(),
            AdminCommand::Accept => "accept".into(),
        }
    }
}

/// Запуск повышенной копии трея (из обычного трея). Отмена UAC — не ошибка.
pub fn launch_elevated(endpoint: &Endpoint, cmd: &AdminCommand) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut params = format!("--admin {}", cmd.to_args());
    if endpoint.dev {
        params.push_str(&format!(" --pipe {}", quote(&endpoint.pipe)));
    }
    match shell_execute("runas", exe.as_os_str(), &params, false)? {
        Launch::Started(_) | Launch::Cancelled => Ok(()),
    }
}

/// Выполнение команды в повышенном процессе.
pub fn run(endpoint: &Endpoint, cmd: AdminCommand) {
    let result = match cmd {
        AdminCommand::Settings => settings(endpoint),
        AdminCommand::Pause(m) => send(endpoint, Request::Pause { minutes: m }),
        AdminCommand::Resume => send(endpoint, Request::Resume),
        AdminCommand::Observe(b) => send(endpoint, Request::SetObserveOnly { enabled: b }),
        AdminCommand::Strict(b) => send(endpoint, Request::SetStrictMode { enabled: b }),
        AdminCommand::Recover => recover(endpoint),
        AdminCommand::Accept => accept(endpoint),
    };
    if let Err(e) = result {
        error_box(null_mut(), &e);
    }
}

fn send(endpoint: &Endpoint, req: Request) -> Result<(), String> {
    match endpoint.request(req)? {
        Response::Ok | Response::Status { .. } => Ok(()),
        Response::Error { code, message } => Err(describe(code, &message)),
    }
}

fn describe(code: ErrorCode, message: &str) -> String {
    match code {
        ErrorCode::AccessDenied => format!("Доступ запрещён: {message}"),
        _ => message.to_owned(),
    }
}

fn status(endpoint: &Endpoint) -> Result<Box<Status>, String> {
    match endpoint.request(Request::GetStatus)? {
        Response::Status { status } => Ok(status),
        Response::Error { message, .. } => Err(message),
        Response::Ok => Err("служба не вернула статус".into()),
    }
}

fn addresses(v4: Option<std::net::IpAddr>, v6: Option<std::net::IpAddr>) -> String {
    let mut parts = Vec::new();
    if let Some(a) = v4 {
        parts.push(format!("IPv4 {a}"));
    }
    if let Some(a) = v6 {
        parts.push(format!("IPv6 {a}"));
    }
    if parts.is_empty() {
        "адрес не получен".into()
    } else {
        parts.join(", ")
    }
}

/// «Принять текущий IP как разрешённый»: показать адрес и подтвердить.
fn accept(endpoint: &Endpoint) -> Result<(), String> {
    let s = status(endpoint)?;
    let Some(addr) = address_text(&s) else {
        return Err(
            "Служба ещё не получила внешний адрес. Выберите «Проверить сейчас» и повторите.".into(),
        );
    };
    if !ask_yes_no(
        null_mut(),
        &format!(
            "Добавить текущий внешний адрес в разрешённые?\n\n{addr}\n\nДобавляйте только адрес, \
             который вы видите при подключённом VPN."
        ),
    ) {
        return Ok(());
    }
    send(endpoint, Request::AcceptCurrentAddress)?;
    info_box(null_mut(), "Адрес добавлен в разрешённые.");
    Ok(())
}

/// Мастер восстановления: блокировка остаётся, служба проверяет адрес, пользователь решает.
fn recover(endpoint: &Endpoint) -> Result<(), String> {
    let s = status(endpoint)?;
    if !matches!(s.phase, Phase::Triggered { .. } | Phase::Recovery { .. }) {
        return Err("Блокировки нет — восстанавливать нечего.".into());
    }
    if !ask_yes_no(
        null_mut(),
        "Восстановление сети.\n\nБлокировка останется: в сеть смогут выходить только AmneziaVPN и \
         служба Nugget Killswitch.\n\n1. Подключите VPN в Amnezia.\n2. Нажмите «Да» — служба проверит \
         внешний адрес.\n\nПродолжить?",
    ) {
        return Ok(());
    }
    loop {
        let start_id = s.notices.iter().map(|n| n.id).max().unwrap_or(0);
        let fresh = status(endpoint)?;
        let start_id = start_id.max(fresh.notices.iter().map(|n| n.id).max().unwrap_or(0));
        match endpoint.request(Request::BeginRecovery)? {
            Response::Ok | Response::Status { .. } => {}
            // уже в режиме восстановления — просим только новую проверку
            Response::Error {
                code: ErrorCode::Rejected,
                ..
            } => {
                send(endpoint, Request::CheckNow)?;
            }
            Response::Error { code, message } => return Err(describe(code, &message)),
        }
        match wait_recovery_check(endpoint, start_id, Duration::from_secs(60))? {
            None => {
                if !ask_yes_no(
                    null_mut(),
                    "Служба не получила результат проверки за минуту.\n\nПроверьте, подключён ли VPN. \
                     Повторить проверку?",
                ) {
                    return finish(endpoint, RecoveryDecision::StayBlocked);
                }
            }
            Some((obs, acceptable)) => {
                let text = format!(
                    "Результат проверки: {}.\n{}\n\nДа — снять блокировку.\nНет — добавить адрес в \
                     разрешённые и снять блокировку.\nОтмена — оставить сеть заблокированной.",
                    addresses(obs.v4.addr(), obs.v6.addr()),
                    if acceptable {
                        "Адрес входит в разрешённые."
                    } else {
                        "Внимание: адрес НЕ входит в разрешённые."
                    }
                );
                let decision = match ask_three(null_mut(), &text) {
                    Answer::Yes => RecoveryDecision::Unblock,
                    Answer::No => RecoveryDecision::AcceptAndUnblock,
                    Answer::Cancel => RecoveryDecision::StayBlocked,
                };
                return finish(endpoint, decision);
            }
        }
    }
}

fn finish(endpoint: &Endpoint, decision: RecoveryDecision) -> Result<(), String> {
    send(endpoint, Request::RecoveryDecision { decision })?;
    if decision != RecoveryDecision::StayBlocked {
        info_box(
            null_mut(),
            "Блокировка снята. Защита взведётся, когда служба подтвердит туннель и адрес.",
        );
    }
    Ok(())
}

/// Ждёт уведомление о проверке в режиме восстановления (новее `after_id`).
fn wait_recovery_check(
    endpoint: &Endpoint,
    after_id: u64,
    timeout: Duration,
) -> Result<Option<(nugget_core::machine::CheckObservation, bool)>, String> {
    let deadline = Instant::now() + timeout;
    let mut stream = endpoint.connect(2000)?;
    let mut seq = 0u64;
    while Instant::now() < deadline {
        let req = if seq == 0 {
            Request::GetStatus
        } else {
            Request::WaitStatus { after_seq: seq }
        };
        match exchange(&mut stream, req)? {
            Response::Status { status } => {
                seq = status.seq;
                for n in status.notices.iter().filter(|n| n.id > after_id) {
                    if let Notice::RecoveryCheck {
                        observation,
                        acceptable,
                    } = &n.notice
                    {
                        return Ok(Some((observation.clone(), *acceptable)));
                    }
                }
            }
            Response::Error { message, .. } => return Err(message),
            Response::Ok => return Err("неожиданный ответ службы".into()),
        }
    }
    Ok(None)
}

/// Открывает config.json в Блокноте (с повышенными правами) и после закрытия
/// просит службу перечитать конфиг. Ошибочный конфиг можно сразу исправить.
fn settings(endpoint: &Endpoint) -> Result<(), String> {
    let status = match endpoint.request(Request::GetStatus)? {
        Response::Status { status } => status,
        Response::Error { message, .. } => return Err(message),
        Response::Ok => return Err("служба не вернула статус".into()),
    };
    let config = status.data_dir.join("config.json");
    loop {
        match shell_execute(
            "open",
            OsStr::new("notepad.exe"),
            &quote(&config.to_string_lossy()),
            true,
        )? {
            Launch::Started(Some(h)) => wait_and_close(h),
            Launch::Started(None) | Launch::Cancelled => return Ok(()),
        }
        match endpoint.request(Request::ReloadConfig)? {
            Response::Ok | Response::Status { .. } => {
                info_box(null_mut(), "Настройки применены.");
                return Ok(());
            }
            Response::Error { code, message } => {
                let text = format!(
                    "Служба не приняла конфиг и продолжает работать с прежним:\n\n{}\n\nОткрыть файл снова?",
                    describe(code, &message)
                );
                if !ask_yes_no(null_mut(), &text) {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parse_and_back() {
        for (s, c) in [
            ("pause 15", AdminCommand::Pause(Some(15))),
            ("pause inf", AdminCommand::Pause(None)),
            ("resume", AdminCommand::Resume),
            ("observe on", AdminCommand::Observe(true)),
            ("strict off", AdminCommand::Strict(false)),
            ("settings", AdminCommand::Settings),
            ("recover", AdminCommand::Recover),
            ("accept", AdminCommand::Accept),
        ] {
            assert_eq!(AdminCommand::parse(&args(s)).unwrap(), c);
            assert_eq!(c.to_args(), s);
        }
    }

    #[test]
    fn parse_rejects_garbage() {
        for s in [
            "pause 0",
            "pause 99999",
            "pause x",
            "observe maybe",
            "rm -rf",
            "",
        ] {
            assert!(AdminCommand::parse(&args(s)).is_err(), "{s}");
        }
    }
}
