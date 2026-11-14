//! Ядро службы: владеет конфигом, машиной состояний и журналом; исполняет действия.
//!
//! Работает в одном потоке и получает сообщения из канала. В простое поток спит
//! в `recv()`; таймер ставится только на окончание паузы.
//!
//! Этап 1: проверки IP (этап 2), WFP (этап 3) и действия с программами (этап 4)
//! ещё не реализованы — исполнитель честно пишет об этом в журнал и отвечает треям.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nugget_core::UnixMs;
use nugget_core::addr::{Family, IpNet};
use nugget_core::config::{Config, LoadError};
use nugget_core::journal::{Journal, JournalEvent};
use nugget_core::machine::{Action, Event, Machine, Phase, RejectReason};
use nugget_core::state::PersistentState;
use nugget_ipc::{ErrorCode, NOTICE_BACKLOG, NumberedNotice, Request, Response, Status};

use crate::hub::StatusHub;
use crate::paths::DataPaths;

/// Кто прислал команду (для журнала).
#[derive(Debug, Clone, Copy)]
pub struct Caller {
    pub process_id: u32,
    pub session_id: u32,
}

pub enum CoreMsg {
    Command {
        req: Request,
        caller: Caller,
        reply: Sender<Response>,
    },
    /// Сообщение для журнала из других потоков (ошибки канала и т. п.).
    Note(String),
    Shutdown,
}

pub fn now_ms() -> UnixMs {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as UnixMs)
        .unwrap_or(0)
}

pub struct Core {
    paths: DataPaths,
    cfg: Config,
    config_error: Option<String>,
    machine: Machine,
    journal: Option<Journal>,
    hub: Arc<StatusHub>,
    notices: VecDeque<NumberedNotice>,
    next_notice_id: u64,
}

impl Core {
    pub fn start(paths: DataPaths) -> (Core, Arc<StatusHub>) {
        let now = now_ms();
        let mut early_notes = Vec::new();
        if let Err(e) = std::fs::create_dir_all(&paths.dir) {
            early_notes.push(format!("Не удалось создать папку данных: {e}"));
        }

        let (cfg, config_error) = match Config::load(&paths.config) {
            Ok(c) => (c, None),
            Err(LoadError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                let c = Config::default();
                if let Err(e) = c.save(&paths.config) {
                    early_notes.push(format!("Не удалось сохранить конфиг по умолчанию: {e}"));
                }
                (c, None)
            }
            Err(e) => (Config::default(), Some(e.to_string())),
        };

        let journal = match Journal::open(&paths.log_dir, cfg.log.clone()) {
            Ok(j) => {
                let _ = j.prune(SystemTime::now());
                Some(j)
            }
            Err(e) => {
                early_notes.push(format!("Журнал недоступен: {e}"));
                None
            }
        };

        let load = PersistentState::load(&paths.state);
        let (machine, actions) = Machine::restore(load, &cfg, now);

        let hub = Arc::new(StatusHub::new(Status {
            seq: 0,
            service_version: env!("CARGO_PKG_VERSION").into(),
            phase: machine.phase().clone(),
            tunnel: machine.tunnel(),
            observe_only: cfg.observe_only,
            strict_mode: cfg.strict_mode,
            last_v4: None,
            last_v6: None,
            last_check_unix_ms: None,
            trigger: None,
            config_error: config_error.clone(),
            data_dir: paths.dir.clone(),
            notices: Vec::new(),
        }));

        let mut core = Core {
            paths,
            cfg,
            config_error,
            machine,
            journal,
            hub: hub.clone(),
            notices: VecDeque::new(),
            next_notice_id: 1,
        };
        for n in early_notes {
            core.note(n);
        }
        if let Some(e) = core.config_error.clone() {
            core.note(format!(
                "Конфиг не загружен, используются значения по умолчанию: {e}"
            ));
        }
        core.apply(actions, &mut Vec::new());
        core.publish();
        (core, hub)
    }

    #[cfg(test)]
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    #[cfg(test)]
    pub fn phase(&self) -> &Phase {
        self.machine.phase()
    }

    pub fn run(&mut self, rx: Receiver<CoreMsg>) {
        loop {
            let msg = match self.next_deadline() {
                Some(deadline) => {
                    let now = now_ms();
                    if deadline <= now {
                        self.event(Event::Tick, &mut Vec::new());
                        self.publish();
                        continue;
                    }
                    match rx.recv_timeout(Duration::from_millis(deadline - now)) {
                        Ok(m) => m,
                        Err(RecvTimeoutError::Timeout) => continue,
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
                None => match rx.recv() {
                    Ok(m) => m,
                    Err(_) => break,
                },
            };
            match msg {
                CoreMsg::Shutdown => break,
                CoreMsg::Note(text) => self.note(text),
                CoreMsg::Command { req, caller, reply } => {
                    let resp = self.command(req, caller);
                    let _ = reply.send(resp);
                }
            }
            self.publish();
        }
        self.note("Служба остановлена".into());
    }

    fn next_deadline(&self) -> Option<UnixMs> {
        match self.machine.phase() {
            Phase::Paused {
                until_unix_ms: Some(t),
            } => Some(*t),
            _ => None,
        }
    }

    pub fn command(&mut self, req: Request, caller: Caller) -> Response {
        let who = format!("сессия {}, PID {}", caller.session_id, caller.process_id);
        let mut rejects = Vec::new();
        match req {
            Request::GetStatus | Request::WaitStatus { .. } => {
                return Response::error(ErrorCode::BadRequest, "запрос обслуживается каналом");
            }
            Request::CheckNow => {
                return Response::error(
                    ErrorCode::NotImplemented,
                    "Проверка IP появится на этапе 2",
                );
            }
            Request::Pause { minutes } => {
                let until = minutes.map(|m| now_ms() + u64::from(m) * 60_000);
                self.note(format!("Пауза запрошена ({who})"));
                self.event(
                    Event::Pause {
                        until_unix_ms: until,
                    },
                    &mut rejects,
                );
            }
            Request::Resume => {
                self.note(format!("Возобновление запрошено ({who})"));
                self.event(Event::Resume, &mut rejects);
            }
            Request::SetObserveOnly { enabled } => {
                let mut next = self.cfg.clone();
                next.observe_only = enabled;
                let what = if enabled {
                    "Включён режим наблюдения"
                } else {
                    "Включён режим защиты"
                };
                if let Err(r) = self.replace_config(next, &format!("{what} ({who})")) {
                    return r;
                }
            }
            Request::SetStrictMode { enabled } => {
                let mut next = self.cfg.clone();
                next.strict_mode = enabled;
                let what = if enabled {
                    "Строгий режим включён"
                } else {
                    "Строгий режим выключен"
                };
                if let Err(r) = self.replace_config(next, &format!("{what} ({who})")) {
                    return r;
                }
            }
            Request::ReloadConfig => match Config::load(&self.paths.config) {
                Ok(c) => {
                    self.config_error = None;
                    self.cfg = c;
                    self.note(format!("Конфиг перечитан ({who})"));
                    self.event(Event::ConfigChanged, &mut rejects);
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.note(format!("Конфиг не принят ({who}): {msg}"));
                    return Response::error(ErrorCode::BadRequest, msg);
                }
            },
            Request::BeginRecovery => self.event(Event::BeginRecovery, &mut rejects),
            Request::RecoveryDecision { decision } => {
                self.event(Event::RecoveryDecision(decision), &mut rejects)
            }
        }
        match rejects.first() {
            None => Response::Ok,
            Some(r) => Response::error(ErrorCode::Rejected, reject_text(*r)),
        }
    }

    /// Проверяет, сохраняет и применяет новый конфиг.
    fn replace_config(&mut self, next: Config, journal_text: &str) -> Result<(), Response> {
        if let Err(errs) = next.validate() {
            let msg = errs
                .iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join("; ");
            return Err(Response::error(ErrorCode::BadRequest, msg));
        }
        if let Err(e) = next.save(&self.paths.config) {
            return Err(Response::error(
                ErrorCode::Internal,
                format!("не удалось сохранить конфиг: {e}"),
            ));
        }
        self.cfg = next;
        self.config_error = None;
        self.note(journal_text.into());
        self.event(Event::ConfigChanged, &mut Vec::new());
        Ok(())
    }

    fn event(&mut self, event: Event, rejects: &mut Vec<RejectReason>) {
        let actions = self.machine.handle(&self.cfg, now_ms(), event);
        self.apply(actions, rejects);
    }

    fn apply(&mut self, actions: Vec<Action>, rejects: &mut Vec<RejectReason>) {
        let mut queue = VecDeque::from(actions);
        while let Some(action) = queue.pop_front() {
            match action {
                // Этап 2: проверки IP.
                Action::RequestCheck => {}
                Action::ApplyBlock => {
                    self.note("Блокировка WFP ещё не реализована (этап 3)".into());
                    let more = self.machine.handle(
                        &self.cfg,
                        now_ms(),
                        Event::BlockApplied { complete: false },
                    );
                    queue.extend(more);
                }
                Action::RemoveBlock | Action::ApplyStrictBlock | Action::RemoveStrictBlock => {
                    self.note(format!("{action:?}: WFP ещё не реализован (этап 3)"));
                }
                Action::HandlePrograms(phase) => {
                    self.note(format!(
                        "Обработка программ ({phase:?}) ещё не реализована (этап 4)"
                    ));
                }
                Action::AcceptAddresses { v4, v6 } => self.accept_addresses(v4, v6),
                Action::Persist(state) => {
                    if let Err(e) = state.save(&self.paths.state) {
                        self.note(format!("Не удалось сохранить состояние: {e}"));
                    }
                }
                Action::Notify(notice) => {
                    self.notices.push_back(NumberedNotice {
                        id: self.next_notice_id,
                        notice,
                    });
                    self.next_notice_id += 1;
                    while self.notices.len() > NOTICE_BACKLOG {
                        self.notices.pop_front();
                    }
                }
                Action::Journal(event) => self.journal(event),
                Action::Simulated(inner) => {
                    self.note(format!("Режим наблюдения, не выполнено: {inner:?}"));
                }
                Action::Reject(r) => rejects.push(r),
            }
        }
    }

    fn accept_addresses(&mut self, v4: Option<IpAddr>, v6: Option<IpAddr>) {
        let mut next = self.cfg.clone();
        for (family, addr) in [(Family::V4, v4), (Family::V6, v6)] {
            let Some(addr) = addr else { continue };
            let policy = next.policy_mut(family);
            let prefix = policy.accept_prefix_for(family);
            match IpNet::new(addr, prefix) {
                Ok(net) if !policy.entries.contains(&net) => policy.entries.push(net),
                Ok(_) => {}
                Err(e) => self.note(format!("Адрес {addr} не добавлен: {e}")),
            }
        }
        if let Err(Response::Error { message, .. }) =
            self.replace_config(next, "Адреса добавлены в разрешённые")
        {
            self.note(format!("Не удалось добавить адреса: {message}"));
        }
    }

    fn note(&mut self, message: String) {
        self.journal(JournalEvent::Note { message });
    }

    fn journal(&mut self, event: JournalEvent) {
        if let Some(j) = self.journal.as_mut() {
            // Журнал — вспомогательный: его сбой не должен останавливать защиту.
            let _ = j.append(now_ms(), &event);
        }
    }

    fn publish(&self) {
        let last = self.machine.last_observation();
        self.hub.update(Status {
            seq: 0,
            service_version: env!("CARGO_PKG_VERSION").into(),
            phase: self.machine.phase().clone(),
            tunnel: self.machine.tunnel(),
            observe_only: self.cfg.observe_only,
            strict_mode: self.cfg.strict_mode,
            last_v4: last.and_then(|o| o.v4.addr()),
            last_v6: last.and_then(|o| o.v6.addr()),
            last_check_unix_ms: None,
            trigger: self.machine.trigger().cloned(),
            config_error: self.config_error.clone(),
            data_dir: self.paths.dir.clone(),
            notices: self.notices.iter().cloned().collect(),
        });
    }
}

fn reject_text(r: RejectReason) -> &'static str {
    match r {
        RejectReason::NotAllowedInPhase => "Команда недоступна в текущем состоянии",
        RejectReason::NoRecoveryCheck => "Сначала нужна проверка адреса в режиме восстановления",
        RejectReason::NothingToAccept => "Нет адреса, который можно добавить",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nugget_core::machine::Notice;
    use nugget_core::policy::TriggerReason;
    use nugget_core::state::TriggerRecord;

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn new(tag: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("nugget-svc-test-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            Dir(p)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const CALLER: Caller = Caller {
        process_id: 1,
        session_id: 1,
    };

    #[test]
    fn first_start_writes_default_config() {
        let d = Dir::new("first");
        let paths = DataPaths::new(&d.0);
        let (core, hub) = Core::start(paths.clone());
        assert!(paths.config.exists());
        assert_eq!(core.phase(), &Phase::Unconfigured);
        assert!(hub.snapshot().observe_only);
        assert!(paths.log_dir.join("events.jsonl").exists());
    }

    #[test]
    fn invalid_config_falls_back_and_reports() {
        let d = Dir::new("invalid");
        let paths = DataPaths::new(&d.0);
        std::fs::create_dir_all(&paths.dir).unwrap();
        std::fs::write(&paths.config, r#"{ "check": { "quorum": 9 } }"#).unwrap();
        let (core, hub) = Core::start(paths.clone());
        assert!(hub.snapshot().config_error.is_some());
        assert_eq!(core.config(), &Config::default());
        // повреждённый файл не перезаписан
        assert!(
            std::fs::read_to_string(&paths.config)
                .unwrap()
                .contains("9")
        );
    }

    #[test]
    fn mode_changes_are_saved() {
        let d = Dir::new("mode");
        let paths = DataPaths::new(&d.0);
        let (mut core, hub) = Core::start(paths.clone());
        assert_eq!(
            core.command(Request::SetObserveOnly { enabled: false }, CALLER),
            Response::Ok
        );
        assert_eq!(
            core.command(Request::SetStrictMode { enabled: true }, CALLER),
            Response::Ok
        );
        core.publish();
        let s = hub.snapshot();
        assert!(!s.observe_only && s.strict_mode);
        let saved = Config::load(&paths.config).unwrap();
        assert!(!saved.observe_only && saved.strict_mode);
    }

    #[test]
    fn pause_resume_and_rejects() {
        let d = Dir::new("pause");
        let paths = DataPaths::new(&d.0);
        let (mut core, hub) = Core::start(paths.clone());
        assert_eq!(
            core.command(Request::Pause { minutes: Some(15) }, CALLER),
            Response::Ok
        );
        assert!(matches!(
            core.phase(),
            Phase::Paused {
                until_unix_ms: Some(_)
            }
        ));
        assert!(core.next_deadline().is_some());
        assert!(matches!(
            PersistentState::load(&paths.state),
            nugget_core::state::StateLoad::Loaded(PersistentState { pause: Some(_), .. })
        ));
        assert_eq!(core.command(Request::Resume, CALLER), Response::Ok);
        assert_eq!(core.phase(), &Phase::Unconfigured);
        assert!(matches!(
            core.command(Request::Resume, CALLER),
            Response::Error {
                code: ErrorCode::Rejected,
                ..
            }
        ));
        assert!(matches!(
            core.command(Request::CheckNow, CALLER),
            Response::Error {
                code: ErrorCode::NotImplemented,
                ..
            }
        ));
        core.publish();
        assert!(
            hub.snapshot()
                .notices
                .iter()
                .any(|n| matches!(n.notice, Notice::Paused { .. }))
        );
    }

    #[test]
    fn restored_trigger_reports_partial_block_until_wfp_exists() {
        let d = Dir::new("trigger");
        let paths = DataPaths::new(&d.0);
        std::fs::create_dir_all(&paths.dir).unwrap();
        PersistentState {
            trigger: Some(TriggerRecord {
                at_unix_ms: 1,
                reason: TriggerReason::TunnelCrashed,
                observed_v4: None,
                observed_v6: None,
            }),
            ..Default::default()
        }
        .save(&paths.state)
        .unwrap();
        let (core, hub) = Core::start(paths);
        assert_eq!(
            core.phase(),
            &Phase::Triggered {
                block: nugget_core::machine::BlockStatus::Partial
            }
        );
        let s = hub.snapshot();
        assert!(s.trigger.is_some());
        assert!(s.notices.iter().any(|n| matches!(
            n.notice,
            Notice::Triggered {
                complete: false,
                ..
            }
        )));
    }

    #[test]
    fn reload_config_rejects_invalid_and_keeps_old() {
        let d = Dir::new("reload");
        let paths = DataPaths::new(&d.0);
        let (mut core, _) = Core::start(paths.clone());
        std::fs::write(&paths.config, r#"{ "observe_onyl": false }"#).unwrap();
        assert!(matches!(
            core.command(Request::ReloadConfig, CALLER),
            Response::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ));
        assert!(core.config().observe_only);

        std::fs::write(
            &paths.config,
            r#"{ "observe_only": true, "ipv4": { "entries": ["198.51.100.0/24"] } }"#,
        )
        .unwrap();
        assert_eq!(core.command(Request::ReloadConfig, CALLER), Response::Ok);
        assert_eq!(core.phase(), &Phase::Disarmed);
    }
}
