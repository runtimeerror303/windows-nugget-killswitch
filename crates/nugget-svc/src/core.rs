//! Ядро службы: владеет конфигом, машиной состояний и журналом; исполняет действия.
//!
//! Работает в одном потоке и получает сообщения из канала. В простое поток спит
//! в `recv()` до ближайшего срока: конец паузы, конец пачки сетевых событий,
//! фоновая проверка или повторная проверка маршрута.
//!
//! Проверки IP и маршрута выполняет [`Probes`] (в службе — WinHTTP и IP Helper,
//! в тестах — подставной объект). WFP (этап 3) и действия с программами (этап 4)
//! ещё не реализованы — исполнитель честно пишет об этом в журнал.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nugget_core::UnixMs;
use nugget_core::addr::{Family, IpNet};
use nugget_core::config::{Config, DisarmAction, LoadError, ProgramAction, ProgramRule};
use nugget_core::journal::{Journal, JournalEvent};
use nugget_core::machine::{
    Action, CheckObservation, Event, Machine, Notice, Phase, ProgramPhase, RejectReason,
};
use nugget_core::policy::FamilyMode;
use nugget_core::state::PersistentState;
use nugget_ipc::{
    CloseRequest, ErrorCode, NOTICE_BACKLOG, NumberedNotice, Request, Response, Status,
};
use nugget_net::check::{RouteReport, RouteVia, ServiceKind, ServiceSignal};

use crate::hub::StatusHub;
use crate::paths::DataPaths;

/// Через сколько после первого признака обхода туннеля маршрут проверяется повторно.
/// При штатном отключении VPN маршруты и служба туннеля меняются почти одновременно;
/// пауза даёт уведомлению диспетчера служб прийти раньше, чем решение о срабатывании.
pub const ROUTE_RECHECK_MS: u64 = 1500;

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
    /// Изменились интерфейсы, адреса или маршруты.
    NetChanged,
    Connectivity {
        any: bool,
        metered: bool,
    },
    /// Выход из сна.
    PowerResumed,
    Service {
        kind: ServiceKind,
        signal: ServiceSignal,
        initial: bool,
    },
    CheckDone(CheckObservation),
    Shutdown,
}

/// Источники наблюдений, которые зависят от платформы.
pub trait Probes: Send {
    /// Запустить проверку внешнего IP в фоне; результат придёт как `CoreMsg::CheckDone`.
    /// `reset_connections` — сбросить пул соединений (сеть изменилась).
    fn start_check(&mut self, cfg: &Config, reset_connections: bool);
    /// Адаптер туннеля и маршруты по умолчанию; `None` — проверить не удалось.
    fn route(&mut self, cfg: &Config) -> Option<RouteReport>;
}

/// Результат действия исполнителя: заметки для журнала и признак полного успеха.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EnforceReport {
    pub complete: bool,
    pub notes: Vec<String>,
}

impl EnforceReport {
    pub fn ok() -> Self {
        EnforceReport {
            complete: true,
            notes: Vec::new(),
        }
    }

    pub fn fail(&mut self, note: String) {
        self.complete = false;
        self.notes.push(note);
    }
}

/// Действия, меняющие систему (WFP, процессы, адаптеры). В тестах — подставной объект.
pub trait Enforcer: Send {
    /// Полная блокировка после срабатывания (+ разрыв TCP, + адаптеры по настройке).
    fn apply_block(&mut self, cfg: &Config) -> EnforceReport;
    fn remove_block(&mut self, cfg: &Config) -> EnforceReport;
    fn apply_strict(&mut self, cfg: &Config) -> EnforceReport;
    fn remove_strict(&mut self) -> EnforceReport;
    /// Отрезать сеть программам (по путям exe).
    fn cut_programs(&mut self, paths: &[String]) -> EnforceReport;
    fn restore_programs(&mut self) -> EnforceReport;
    /// Принудительно завершить ещё работающие программы (там, где это разрешено).
    fn terminate_programs(&mut self, rules: &[ProgramRule]) -> EnforceReport;
    /// Блокировка при загрузке Windows (строгий режим).
    fn sync_boot(&mut self, enabled: bool) -> EnforceReport;
    /// Снять наборы фильтров, которые не нужны текущему состоянию (после перезапуска).
    fn cleanup(&mut self, keep_full: bool, keep_strict: bool, keep_programs: bool)
    -> EnforceReport;
}

/// Закрытие программ: мягко через треи, затем принудительно.
#[derive(Debug, Clone)]
struct CloseJob {
    id: u64,
    rules: Vec<ProgramRule>,
    /// Сколько ещё проходов (программа могла перезапуститься).
    passes_left: u8,
}

/// Пауза между повторными проходами закрытия программ.
const CLOSE_REPEAT_MS: u64 = 3000;

pub fn now_ms() -> UnixMs {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as UnixMs)
        .unwrap_or(0)
}

#[derive(Debug, Default)]
struct Timers {
    /// Конец текущей пачки сетевых событий.
    debounce_until: Option<UnixMs>,
    /// Начало пачки — чтобы непрерывный поток событий не откладывал оценку бесконечно.
    burst_start: Option<UnixMs>,
    next_background: Option<UnixMs>,
    route_recheck: Option<UnixMs>,
    /// Срок принудительного закрытия программ.
    close_force: Option<UnixMs>,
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
    probes: Box<dyn Probes>,
    timers: Timers,
    check_in_flight: bool,
    /// Запрошена ещё одна проверка, пока шла текущая (`true` — со сбросом соединений).
    check_again: Option<bool>,
    any_connectivity: bool,
    metered: bool,
    last_check_ms: Option<UnixMs>,
    last_seen: [Option<IpAddr>; 2],
    route_bypass: Option<bool>,
    tunnel_running: bool,
    client_running: bool,
    enforcer: Box<dyn Enforcer>,
    close_job: Option<CloseJob>,
    next_close_id: u64,
    programs_cut: bool,
}

impl Core {
    pub fn start(
        paths: DataPaths,
        probes: Box<dyn Probes>,
        enforcer: Box<dyn Enforcer>,
        now: UnixMs,
    ) -> (Core, Arc<StatusHub>) {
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
            close_request: None,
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
            probes,
            timers: Timers::default(),
            check_in_flight: false,
            check_again: None,
            any_connectivity: true,
            metered: false,
            last_check_ms: None,
            last_seen: [None, None],
            route_bypass: None,
            tunnel_running: false,
            client_running: false,
            enforcer,
            close_job: None,
            next_close_id: 1,
            programs_cut: false,
        };
        for n in early_notes {
            core.note(n);
        }
        if let Some(e) = core.config_error.clone() {
            core.note(format!(
                "Конфиг не загружен, используются значения по умолчанию: {e}"
            ));
        }
        core.apply(actions, now, &mut Vec::new());
        // Сверка WFP с состоянием: после перезапуска могли остаться лишние наборы фильтров.
        let full = core.machine.full_block_wanted();
        let strict = core.machine.strict_block_wanted();
        let r = core.enforcer.cleanup(full, strict, full);
        core.report(r);
        core.sync_boot();
        core.publish();
        (core, hub)
    }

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
                        self.on_timers(now);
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
            if !self.handle(msg, now_ms()) {
                break;
            }
            self.publish();
        }
        self.note("Служба остановлена".into());
    }

    /// Обрабатывает сообщение. `false` — пора останавливаться.
    pub fn handle(&mut self, msg: CoreMsg, now: UnixMs) -> bool {
        match msg {
            CoreMsg::Shutdown => return false,
            CoreMsg::Note(text) => self.note(text),
            CoreMsg::Command { req, caller, reply } => {
                let resp = self.command(req, caller, now);
                let _ = reply.send(resp);
            }
            CoreMsg::NetChanged | CoreMsg::PowerResumed => self.network_event(now),
            CoreMsg::Connectivity { any, metered } => {
                let regained = any && !self.any_connectivity;
                self.any_connectivity = any;
                self.metered = metered;
                if regained {
                    self.request_check(true);
                }
            }
            CoreMsg::Service {
                kind,
                signal,
                initial,
            } => self.on_service(kind, signal, initial, now),
            CoreMsg::CheckDone(obs) => self.on_check_done(obs, now),
        }
        true
    }

    pub fn next_deadline(&self) -> Option<UnixMs> {
        let pause = match self.machine.phase() {
            Phase::Paused {
                until_unix_ms: Some(t),
            } => Some(*t),
            _ => None,
        };
        [
            pause,
            self.timers.debounce_until,
            self.timers.next_background,
            self.timers.route_recheck,
            self.timers.close_force,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn on_timers(&mut self, now: UnixMs) {
        if self.timers.close_force.is_some_and(|t| t <= now) {
            self.timers.close_force = None;
            self.force_close_pass(now);
        }
        if let Phase::Paused {
            until_unix_ms: Some(t),
        } = self.machine.phase()
            && *t <= now
        {
            self.event(Event::Tick, now, &mut Vec::new());
        }
        if self.timers.debounce_until.is_some_and(|t| t <= now) {
            self.timers.debounce_until = None;
            self.timers.burst_start = None;
            self.network_settled(now);
        }
        if self.timers.route_recheck.is_some_and(|t| t <= now) {
            self.timers.route_recheck = None;
            if self.inspect_route() {
                self.event(Event::RouteBypassed, now, &mut Vec::new());
            }
        }
        if self.timers.next_background.is_some_and(|t| t <= now) {
            self.timers.next_background = None;
            if self.wants_background() {
                self.request_check(false);
            }
        }
    }

    /// Начало или продолжение пачки сетевых событий.
    fn network_event(&mut self, now: UnixMs) {
        let debounce = u64::from(self.cfg.check.debounce_ms);
        let start = *self.timers.burst_start.get_or_insert(now);
        // Не дольше пяти интервалов от начала пачки.
        let until = (now + debounce).min(start + debounce * 5);
        self.timers.debounce_until = Some(until);
    }

    /// Пачка закончилась: смотрим маршрут и просим машину перепроверить адрес.
    fn network_settled(&mut self, now: UnixMs) {
        if self.inspect_route() && self.timers.route_recheck.is_none() {
            self.timers.route_recheck = Some(now + ROUTE_RECHECK_MS);
        }
        self.event(Event::NetworkChanged, now, &mut Vec::new());
    }

    /// Проверяет маршрут; журналирует изменения. `true` — трафик идёт мимо туннеля.
    fn inspect_route(&mut self) -> bool {
        if !self.cfg.tunnel.route_check_effective() {
            return false;
        }
        let Some(report) = self.probes.route(&self.cfg) else {
            return false;
        };
        let check_v6 = self.cfg.ipv6.mode != FamilyMode::Ignore;
        let bypass = report.bypasses_tunnel(check_v6);
        if self.route_bypass != Some(bypass) {
            self.route_bypass = Some(bypass);
            self.note(format!("Маршрут: {}", describe_route(&report)));
        }
        bypass
    }

    fn wants_background(&self) -> bool {
        match self.machine.phase() {
            Phase::Armed | Phase::CheckUnavailable => true,
            Phase::Disarmed => !self.cfg.tunnel.required || self.tunnel_running,
            _ => false,
        }
    }

    fn schedule_background(&mut self, now: UnixMs) {
        self.timers.next_background = if self.wants_background() {
            let mut secs = u64::from(self.cfg.check.background_interval_secs);
            if self.metered {
                secs *= u64::from(self.cfg.check.metered_multiplier);
            }
            Some(now + secs * 1000)
        } else {
            None
        };
    }

    fn request_check(&mut self, reset: bool) {
        if !self.any_connectivity {
            // Сети нет совсем: проверка придёт с событием о восстановлении связи.
            return;
        }
        if self.check_in_flight {
            self.check_again = Some(self.check_again.unwrap_or(false) || reset);
            return;
        }
        self.check_in_flight = true;
        self.timers.next_background = None;
        self.probes.start_check(&self.cfg, reset);
    }

    fn on_check_done(&mut self, obs: CheckObservation, now: UnixMs) {
        self.check_in_flight = false;
        self.last_check_ms = Some(now);
        for (i, family) in [Family::V4, Family::V6].into_iter().enumerate() {
            if let Some(addr) = obs.get(family).addr()
                && self.last_seen[i] != Some(addr)
            {
                let was = self.last_seen[i]
                    .map(|a| format!(" (был {a})"))
                    .unwrap_or_default();
                self.note(format!("Внешний {family}: {addr}{was}"));
                self.last_seen[i] = Some(addr);
            }
        }
        self.event(Event::CheckCompleted(obs), now, &mut Vec::new());
        if let Some(reset) = self.check_again.take() {
            self.request_check(reset);
        } else {
            self.schedule_background(now);
        }
    }

    fn on_service(&mut self, kind: ServiceKind, signal: ServiceSignal, initial: bool, now: UnixMs) {
        let mut rejects = Vec::new();
        match (kind, signal) {
            (ServiceKind::Client, ServiceSignal::Running) => self.client_running = true,
            (ServiceKind::Client, ServiceSignal::Stopped { exit_code, .. }) => {
                self.client_running = false;
                if !initial {
                    self.event(
                        Event::ClientServiceStopped {
                            crashed: exit_code != 0,
                        },
                        now,
                        &mut rejects,
                    );
                    self.note(format!("Служба клиента VPN остановлена, код {exit_code}"));
                }
            }
            (ServiceKind::Client, ServiceSignal::Missing) => {
                if self.client_running && !initial {
                    self.note("Служба клиента VPN удалена".into());
                }
                self.client_running = false;
            }
            (ServiceKind::Tunnel, ServiceSignal::Running) => {
                self.tunnel_running = true;
                self.note("Туннель VPN поднят".into());
                self.event(Event::TunnelUp, now, &mut rejects);
            }
            (
                ServiceKind::Tunnel,
                ServiceSignal::Stopped {
                    exit_code,
                    specific,
                },
            ) => {
                if self.tunnel_running {
                    self.tunnel_running = false;
                    // Штатно: нулевые коды и клиент VPN жив (он и остановил туннель).
                    let graceful = exit_code == 0 && specific == 0 && self.client_running;
                    self.note(format!(
                        "Туннель VPN остановлен: код {exit_code}/{specific}, клиент {}",
                        if self.client_running {
                            "работает"
                        } else {
                            "не работает"
                        }
                    ));
                    self.event(Event::TunnelStopped { graceful }, now, &mut rejects);
                }
            }
            (ServiceKind::Tunnel, ServiceSignal::Missing) => {
                if self.tunnel_running {
                    // Служба исчезла без уведомления об остановке — считаем это сбоем.
                    self.tunnel_running = false;
                    self.note("Служба туннеля VPN удалена без остановки".into());
                    self.event(Event::TunnelStopped { graceful: false }, now, &mut rejects);
                }
            }
        }
    }

    pub fn command(&mut self, req: Request, caller: Caller, now: UnixMs) -> Response {
        let who = format!("сессия {}, PID {}", caller.session_id, caller.process_id);
        let mut rejects = Vec::new();
        match req {
            Request::GetStatus | Request::WaitStatus { .. } => {
                return Response::error(ErrorCode::BadRequest, "запрос обслуживается каналом");
            }
            Request::CheckNow => {
                if !self.any_connectivity {
                    return Response::error(ErrorCode::Rejected, "Windows сообщает, что сети нет");
                }
                self.request_check(true);
            }
            Request::Pause { minutes } => {
                let until = minutes.map(|m| now + u64::from(m) * 60_000);
                self.note(format!("Пауза запрошена ({who})"));
                self.event(
                    Event::Pause {
                        until_unix_ms: until,
                    },
                    now,
                    &mut rejects,
                );
            }
            Request::Resume => {
                self.note(format!("Возобновление запрошено ({who})"));
                self.event(Event::Resume, now, &mut rejects);
            }
            Request::SetObserveOnly { enabled } => {
                let mut next = self.cfg.clone();
                next.observe_only = enabled;
                let what = if enabled {
                    "Включён режим наблюдения"
                } else {
                    "Включён режим защиты"
                };
                if let Err(r) = self.replace_config(next, &format!("{what} ({who})"), now) {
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
                if let Err(r) = self.replace_config(next, &format!("{what} ({who})"), now) {
                    return r;
                }
            }
            Request::ReloadConfig => match Config::load(&self.paths.config) {
                Ok(c) => {
                    self.config_error = None;
                    self.cfg = c;
                    self.note(format!("Конфиг перечитан ({who})"));
                    self.event(Event::ConfigChanged, now, &mut rejects);
                    self.sync_boot();
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.note(format!("Конфиг не принят ({who}): {msg}"));
                    return Response::error(ErrorCode::BadRequest, msg);
                }
            },
            Request::BeginRecovery => self.event(Event::BeginRecovery, now, &mut rejects),
            Request::AcceptCurrentAddress => {
                let pick = |f: Family| match self.cfg.policy(f).mode {
                    FamilyMode::Monitor => self
                        .machine
                        .last_observation()
                        .and_then(|o| o.get(f).addr()),
                    _ => None,
                };
                let (v4, v6) = (pick(Family::V4), pick(Family::V6));
                if v4.is_none() && v6.is_none() {
                    return Response::error(
                        ErrorCode::Rejected,
                        "Нет проверенного адреса для контролируемых семейств — сначала «Проверить сейчас»",
                    );
                }
                self.note(format!("Принятие текущего адреса ({who})"));
                self.accept_addresses(v4, v6, now);
            }
            Request::RecoveryDecision { decision } => {
                self.event(Event::RecoveryDecision(decision), now, &mut rejects)
            }
        }
        match rejects.first() {
            None => Response::Ok,
            Some(r) => Response::error(ErrorCode::Rejected, reject_text(*r)),
        }
    }

    /// Проверяет, сохраняет и применяет новый конфиг.
    fn replace_config(
        &mut self,
        next: Config,
        journal_text: &str,
        now: UnixMs,
    ) -> Result<(), Response> {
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
        self.event(Event::ConfigChanged, now, &mut Vec::new());
        self.sync_boot();
        Ok(())
    }

    fn event(&mut self, event: Event, now: UnixMs, rejects: &mut Vec<RejectReason>) {
        let actions = self.machine.handle(&self.cfg, now, event);
        self.apply(actions, now, rejects);
    }

    fn apply(&mut self, actions: Vec<Action>, now: UnixMs, rejects: &mut Vec<RejectReason>) {
        let mut queue = VecDeque::from(actions);
        while let Some(action) = queue.pop_front() {
            match action {
                // Машина просит проверку после событий — сеть могла измениться.
                Action::RequestCheck => self.request_check(true),
                Action::ApplyBlock => {
                    let r = self.enforcer.apply_block(&self.cfg);
                    let complete = self.report(r);
                    let more =
                        self.machine
                            .handle(&self.cfg, now, Event::BlockApplied { complete });
                    queue.extend(more);
                }
                Action::RemoveBlock => {
                    let r = self.enforcer.remove_block(&self.cfg);
                    self.report(r);
                    self.restore_programs();
                    self.cancel_close();
                }
                Action::ApplyStrictBlock => {
                    let r = self.enforcer.apply_strict(&self.cfg);
                    self.report(r);
                }
                Action::RemoveStrictBlock => {
                    let r = self.enforcer.remove_strict();
                    self.report(r);
                }
                Action::HandlePrograms(phase) => self.handle_programs(phase, now),
                Action::AcceptAddresses { v4, v6 } => self.accept_addresses(v4, v6, now),
                Action::Persist(state) => {
                    if let Err(e) = state.save(&self.paths.state) {
                        self.note(format!("Не удалось сохранить состояние: {e}"));
                    }
                }
                Action::Notify(notice) => {
                    // Защита снова взведена: программам, отрезанным при отключении VPN, сеть возвращается.
                    if notice == Notice::Armed {
                        self.restore_programs();
                    }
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

    /// Пишет заметки исполнителя в журнал. Возвращает признак полного успеха.
    fn report(&mut self, r: EnforceReport) -> bool {
        for n in r.notes {
            self.note(n);
        }
        r.complete
    }

    fn sync_boot(&mut self) {
        let enabled = self.cfg.strict_mode && !self.cfg.observe_only;
        let r = self.enforcer.sync_boot(enabled);
        self.report(r);
    }

    fn handle_programs(&mut self, phase: ProgramPhase, now: UnixMs) {
        let (cut, close): (Vec<ProgramRule>, Vec<ProgramRule>) = match phase {
            ProgramPhase::Trigger => self
                .cfg
                .programs
                .iter()
                .cloned()
                .partition(|r| r.action == ProgramAction::CutNetwork),
            ProgramPhase::Disarm(DisarmAction::Nothing) => (vec![], vec![]),
            ProgramPhase::Disarm(DisarmAction::CutNetwork) => (self.cfg.programs.clone(), vec![]),
            ProgramPhase::Disarm(DisarmAction::Close) => (vec![], self.cfg.programs.clone()),
        };
        if !cut.is_empty() {
            let paths: Vec<String> = cut.iter().map(|r| r.path.clone()).collect();
            let r = self.enforcer.cut_programs(&paths);
            self.programs_cut = true;
            self.report(r);
        }
        if !close.is_empty() {
            let id = self.next_close_id;
            self.next_close_id += 1;
            let wait = close
                .iter()
                .map(|r| r.close_timeout_secs)
                .max()
                .unwrap_or(5);
            self.note(format!(
                "Закрытие программ: треям отправлена просьба закрыть окна, принудительно — через {wait} с"
            ));
            self.close_job = Some(CloseJob {
                id,
                rules: close,
                passes_left: 3,
            });
            self.timers.close_force = Some(now + u64::from(wait) * 1000);
        }
    }

    /// Проход принудительного закрытия; повторяется, чтобы поймать перезапуск программ.
    fn force_close_pass(&mut self, now: UnixMs) {
        let Some(mut job) = self.close_job.take() else {
            return;
        };
        let r = self.enforcer.terminate_programs(&job.rules);
        self.report(r);
        job.passes_left = job.passes_left.saturating_sub(1);
        if job.passes_left > 0 {
            self.timers.close_force = Some(now + CLOSE_REPEAT_MS);
            self.close_job = Some(job);
        }
    }

    fn cancel_close(&mut self) {
        self.close_job = None;
        self.timers.close_force = None;
    }

    fn restore_programs(&mut self) {
        if self.programs_cut {
            let r = self.enforcer.restore_programs();
            self.report(r);
            self.programs_cut = false;
        }
    }

    fn accept_addresses(&mut self, v4: Option<IpAddr>, v6: Option<IpAddr>, now: UnixMs) {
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
            self.replace_config(next, "Адреса добавлены в разрешённые", now)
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

    pub fn publish(&self) {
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
            last_check_unix_ms: self.last_check_ms,
            trigger: self.machine.trigger().cloned(),
            config_error: self.config_error.clone(),
            data_dir: self.paths.dir.clone(),
            notices: self.notices.iter().cloned().collect(),
            close_request: self.close_job.as_ref().map(|j| CloseRequest {
                id: j.id,
                paths: j.rules.iter().map(|r| r.path.clone()).collect(),
            }),
        });
    }
}

fn describe_route(r: &RouteReport) -> String {
    let via = |v: RouteVia| match v {
        RouteVia::Tunnel => "через туннель".to_owned(),
        RouteVia::Other(i) => format!("мимо туннеля (интерфейс {i})"),
        RouteVia::NoRoute => "нет маршрута".to_owned(),
    };
    let adapter = match &r.adapter {
        Some(a) => format!(
            "адаптер «{}» {}",
            a.name,
            if a.up {
                "поднят"
            } else {
                "не поднят"
            }
        ),
        None => "адаптер туннеля не найден".to_owned(),
    };
    format!("IPv4 {}, IPv6 {}; {adapter}", via(r.v4), via(r.v6))
}

fn reject_text(r: RejectReason) -> &'static str {
    match r {
        RejectReason::NotAllowedInPhase => "Команда недоступна в текущем состоянии",
        RejectReason::NoRecoveryCheck => "Сначала нужна проверка адреса в режиме восстановления",
        RejectReason::NothingToAccept => "Нет адреса, который можно добавить",
    }
}

/// Пустые наблюдения (тесты).
#[cfg(test)]
pub struct NoProbes;

#[cfg(test)]
impl Probes for NoProbes {
    fn start_check(&mut self, _cfg: &Config, _reset: bool) {}
    fn route(&mut self, _cfg: &Config) -> Option<RouteReport> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nugget_core::machine::Notice;
    use nugget_core::policy::{Observation, TriggerReason};
    use nugget_core::state::TriggerRecord;
    use nugget_net::check::TunnelAdapter;
    use std::sync::Mutex;

    const T0: UnixMs = 1_763_100_000_000;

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

    #[derive(Default)]
    struct Shared {
        checks: Vec<bool>,
        route: Option<RouteReport>,
        route_calls: usize,
    }

    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<Shared>>);

    impl Probes for Fake {
        fn start_check(&mut self, _cfg: &Config, reset: bool) {
            self.0.lock().unwrap().checks.push(reset);
        }
        fn route(&mut self, _cfg: &Config) -> Option<RouteReport> {
            let mut s = self.0.lock().unwrap();
            s.route_calls += 1;
            s.route.clone()
        }
    }

    impl Fake {
        fn checks(&self) -> Vec<bool> {
            self.0.lock().unwrap().checks.clone()
        }
        fn set_route(&self, r: Option<RouteReport>) {
            self.0.lock().unwrap().route = r;
        }
    }

    /// Подставной исполнитель: записывает вызовы.
    #[derive(Clone, Default)]
    struct FakeEnf(Arc<Mutex<Vec<String>>>);

    impl FakeEnf {
        fn calls(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
        fn push(&self, s: impl Into<String>) -> EnforceReport {
            self.0.lock().unwrap().push(s.into());
            EnforceReport::ok()
        }
        fn clear(&self) {
            self.0.lock().unwrap().clear();
        }
    }

    impl Enforcer for FakeEnf {
        fn apply_block(&mut self, _: &Config) -> EnforceReport {
            self.push("apply_block")
        }
        fn remove_block(&mut self, _: &Config) -> EnforceReport {
            self.push("remove_block")
        }
        fn apply_strict(&mut self, _: &Config) -> EnforceReport {
            self.push("apply_strict")
        }
        fn remove_strict(&mut self) -> EnforceReport {
            self.push("remove_strict")
        }
        fn cut_programs(&mut self, paths: &[String]) -> EnforceReport {
            self.push(format!("cut {}", paths.join(",")))
        }
        fn restore_programs(&mut self) -> EnforceReport {
            self.push("restore_programs")
        }
        fn terminate_programs(&mut self, rules: &[ProgramRule]) -> EnforceReport {
            self.push(format!("terminate {}", rules.len()))
        }
        fn sync_boot(&mut self, enabled: bool) -> EnforceReport {
            self.push(format!("boot {enabled}"))
        }
        fn cleanup(&mut self, f: bool, s: bool, p: bool) -> EnforceReport {
            self.push(format!("cleanup {f} {s} {p}"))
        }
    }

    const CALLER: Caller = Caller {
        process_id: 1,
        session_id: 1,
    };

    fn start(tag: &str) -> (Dir, DataPaths, Core, Arc<StatusHub>, Fake) {
        let (d, paths, core, hub, fake, _) = start_with(tag, None);
        (d, paths, core, hub, fake)
    }

    /// Запуск с заранее записанным конфигом.
    fn start_with(
        tag: &str,
        config: Option<&str>,
    ) -> (Dir, DataPaths, Core, Arc<StatusHub>, Fake, FakeEnf) {
        let d = Dir::new(tag);
        let paths = DataPaths::new(&d.0);
        if let Some(c) = config {
            std::fs::create_dir_all(&paths.dir).unwrap();
            std::fs::write(&paths.config, c).unwrap();
        }
        let fake = Fake::default();
        let enf = FakeEnf::default();
        let (core, hub) = Core::start(
            paths.clone(),
            Box::new(fake.clone()),
            Box::new(enf.clone()),
            T0,
        );
        (d, paths, core, hub, fake, enf)
    }

    /// Конфиг с разрешённой подсетью, режим наблюдения.
    fn configure(core: &mut Core, paths: &DataPaths) {
        std::fs::write(
            &paths.config,
            r#"{ "ipv4": { "entries": ["198.51.100.0/24"] } }"#,
        )
        .unwrap();
        assert_eq!(
            core.command(Request::ReloadConfig, CALLER, T0),
            Response::Ok
        );
    }

    fn ok_obs() -> CheckObservation {
        CheckObservation {
            v4: Observation::seen("198.51.100.7".parse().unwrap()),
            v6: Observation::failed(nugget_core::policy::FailureKind::NotChecked),
        }
    }

    fn leak_obs() -> CheckObservation {
        CheckObservation {
            v4: Observation::seen("8.8.8.8".parse().unwrap()),
            v6: Observation::failed(nugget_core::policy::FailureKind::NotChecked),
        }
    }

    fn svc(core: &mut Core, kind: ServiceKind, signal: ServiceSignal, now: UnixMs) {
        core.handle(
            CoreMsg::Service {
                kind,
                signal,
                initial: false,
            },
            now,
        );
    }

    /// Взведённая защита: клиент и туннель работают, адрес подтверждён.
    fn armed(tag: &str) -> (Dir, DataPaths, Core, Arc<StatusHub>, Fake) {
        let (d, paths, mut core, hub, fake) = start(tag);
        configure(&mut core, &paths);
        core.handle(CoreMsg::CheckDone(ok_obs()), T0);
        svc(&mut core, ServiceKind::Client, ServiceSignal::Running, T0);
        svc(&mut core, ServiceKind::Tunnel, ServiceSignal::Running, T0);
        core.handle(CoreMsg::CheckDone(ok_obs()), T0);
        assert_eq!(core.phase(), &Phase::Armed);
        // Проверка, отложенная во время предыдущей, — тоже завершается.
        core.handle(CoreMsg::CheckDone(ok_obs()), T0);
        assert!(!core.check_in_flight);
        (d, paths, core, hub, fake)
    }

    #[test]
    fn first_start_writes_default_config_and_checks() {
        let (_d, paths, core, hub, fake) = start("first");
        assert!(paths.config.exists());
        assert_eq!(core.phase(), &Phase::Unconfigured);
        assert!(hub.snapshot().observe_only);
        assert!(paths.log_dir.join("events.jsonl").exists());
        assert_eq!(
            fake.checks(),
            vec![true],
            "проверка при старте, чтобы показать IP"
        );
    }

    #[test]
    fn invalid_config_falls_back_and_reports() {
        let d = Dir::new("invalid");
        let paths = DataPaths::new(&d.0);
        std::fs::create_dir_all(&paths.dir).unwrap();
        std::fs::write(&paths.config, r#"{ "check": { "quorum": 9 } }"#).unwrap();
        let (core, hub) = Core::start(
            paths.clone(),
            Box::new(NoProbes),
            Box::new(FakeEnf::default()),
            T0,
        );
        assert!(hub.snapshot().config_error.is_some());
        assert_eq!(core.config(), &Config::default());
        assert!(
            std::fs::read_to_string(&paths.config)
                .unwrap()
                .contains("9")
        );
    }

    #[test]
    fn mode_changes_are_saved() {
        let (_d, paths, mut core, hub, _) = start("mode");
        assert_eq!(
            core.command(Request::SetObserveOnly { enabled: false }, CALLER, T0),
            Response::Ok
        );
        assert_eq!(
            core.command(Request::SetStrictMode { enabled: true }, CALLER, T0),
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
        let (_d, paths, mut core, hub, _) = start("pause");
        assert_eq!(
            core.command(Request::Pause { minutes: Some(15) }, CALLER, T0),
            Response::Ok
        );
        assert!(matches!(
            core.phase(),
            Phase::Paused {
                until_unix_ms: Some(_)
            }
        ));
        assert_eq!(core.next_deadline(), Some(T0 + 15 * 60_000));
        assert!(matches!(
            PersistentState::load(&paths.state),
            nugget_core::state::StateLoad::Loaded(PersistentState { pause: Some(_), .. })
        ));
        core.on_timers(T0 + 15 * 60_000);
        assert_eq!(
            core.phase(),
            &Phase::Unconfigured,
            "пауза закончилась по таймеру"
        );
        assert!(matches!(
            core.command(Request::Resume, CALLER, T0),
            Response::Error {
                code: ErrorCode::Rejected,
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
    fn restored_trigger_reapplies_block() {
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
        let (core, hub) = Core::start(paths, Box::new(NoProbes), Box::new(FakeEnf::default()), T0);
        assert_eq!(
            core.phase(),
            &Phase::Triggered {
                block: nugget_core::machine::BlockStatus::Complete
            }
        );
        assert!(
            hub.snapshot()
                .notices
                .iter()
                .any(|n| matches!(n.notice, Notice::Triggered { complete: true, .. }))
        );
    }

    #[test]
    fn reload_config_rejects_invalid_and_keeps_old() {
        let (_d, paths, mut core, _, _) = start("reload");
        std::fs::write(&paths.config, r#"{ "observe_onyl": false }"#).unwrap();
        assert!(matches!(
            core.command(Request::ReloadConfig, CALLER, T0),
            Response::Error {
                code: ErrorCode::BadRequest,
                ..
            }
        ));
        assert!(core.config().observe_only);
        configure(&mut core, &paths);
        assert_eq!(core.phase(), &Phase::Disarmed);
    }

    #[test]
    fn checks_do_not_overlap_and_queue_one_more() {
        let (_d, _paths, mut core, _, fake) = start("overlap");
        assert_eq!(fake.checks().len(), 1); // стартовая, ещё идёт
        assert_eq!(core.command(Request::CheckNow, CALLER, T0), Response::Ok);
        assert_eq!(core.command(Request::CheckNow, CALLER, T0), Response::Ok);
        assert_eq!(
            fake.checks().len(),
            1,
            "пока идёт проверка, новая не запускается"
        );
        core.handle(CoreMsg::CheckDone(ok_obs()), T0 + 500);
        assert_eq!(
            fake.checks(),
            vec![true, true],
            "отложенная проверка — одна"
        );
        core.handle(CoreMsg::CheckDone(ok_obs()), T0 + 900);
        assert_eq!(fake.checks().len(), 2);
    }

    #[test]
    fn background_checks_only_when_guarding() {
        let (_d, _paths, mut core, hub, fake) = armed("background");
        let n = fake.checks().len();
        let due = core.next_deadline().unwrap();
        assert_eq!(due, T0 + 60_000);
        core.on_timers(due);
        assert_eq!(fake.checks().len(), n + 1);
        assert_eq!(
            fake.checks().last(),
            Some(&false),
            "фоновая — без сброса соединений"
        );
        core.handle(CoreMsg::CheckDone(ok_obs()), due + 300);
        core.publish();
        assert_eq!(hub.snapshot().last_check_unix_ms, Some(due + 300));

        // лимитная сеть — реже
        core.handle(
            CoreMsg::Connectivity {
                any: true,
                metered: true,
            },
            due + 400,
        );
        core.handle(check_now_msg(), due + 400);
        core.handle(CoreMsg::CheckDone(ok_obs()), due + 500);
        assert_eq!(core.next_deadline(), Some(due + 500 + 300_000));
    }

    #[test]
    fn no_checks_without_connectivity() {
        let (_d, _paths, mut core, _, fake) = start("offline");
        core.handle(CoreMsg::CheckDone(ok_obs()), T0);
        core.handle(
            CoreMsg::Connectivity {
                any: false,
                metered: false,
            },
            T0,
        );
        assert!(matches!(
            core.command(Request::CheckNow, CALLER, T0),
            Response::Error {
                code: ErrorCode::Rejected,
                ..
            }
        ));
        let n = fake.checks().len();
        core.handle(
            CoreMsg::Connectivity {
                any: true,
                metered: false,
            },
            T0 + 1,
        );
        assert_eq!(
            fake.checks().len(),
            n + 1,
            "связь вернулась — сразу проверка"
        );
    }

    #[test]
    fn network_events_are_debounced() {
        let (_d, _paths, mut core, _, fake) = armed("debounce");
        let n = fake.checks().len();
        core.handle(CoreMsg::NetChanged, T0 + 1000);
        core.handle(CoreMsg::NetChanged, T0 + 1200);
        core.handle(CoreMsg::NetChanged, T0 + 1300);
        assert_eq!(core.next_deadline(), Some(T0 + 1700));
        core.on_timers(T0 + 1700);
        assert_eq!(fake.checks().len(), n + 1, "одна проверка на пачку");
        assert_eq!(fake.checks().last(), Some(&true));
    }

    #[test]
    fn endless_event_stream_is_capped() {
        let (_d, _paths, mut core, _, _) = armed("burst");
        let mut t = T0 + 1000;
        for _ in 0..20 {
            core.handle(CoreMsg::NetChanged, t);
            t += 300;
        }
        // пачка началась в T0+1000, предел — 5 × 400 мс
        assert!(core.timers.debounce_until.unwrap() <= T0 + 1000 + 2000);
    }

    fn report(v4: RouteVia, up: bool) -> RouteReport {
        RouteReport {
            adapter: Some(TunnelAdapter {
                name: "AmneziaVPN".into(),
                if_index: 60,
                ipv6_if_index: 60,
                up,
            }),
            v4,
            v6: RouteVia::NoRoute,
        }
    }

    #[test]
    fn route_bypass_is_rechecked_before_reporting() {
        let (_d, _paths, mut core, hub, fake) = armed("route");
        fake.set_route(Some(report(RouteVia::Other(16), true)));
        core.handle(CoreMsg::NetChanged, T0 + 1000);
        core.on_timers(T0 + 1400);
        assert_eq!(core.phase(), &Phase::Armed, "сразу не срабатываем");
        assert_eq!(
            core.timers.route_recheck,
            Some(T0 + 1400 + ROUTE_RECHECK_MS)
        );
        core.on_timers(T0 + 1400 + ROUTE_RECHECK_MS);
        core.publish();
        // режим наблюдения: «сработало бы»
        assert!(hub.snapshot().notices.iter().any(|n| matches!(
            &n.notice,
            Notice::WouldTrigger {
                reason: TriggerReason::RouteBypass
            }
        )));
    }

    #[test]
    fn graceful_disconnect_during_recheck_does_not_trigger() {
        let (_d, _paths, mut core, hub, fake) = armed("graceful");
        fake.set_route(Some(report(RouteVia::Other(16), true)));
        core.handle(CoreMsg::NetChanged, T0 + 1000);
        core.on_timers(T0 + 1400);
        // пока ждём повторной проверки, пришло штатное отключение туннеля
        svc(
            &mut core,
            ServiceKind::Tunnel,
            ServiceSignal::Stopped {
                exit_code: 0,
                specific: 0,
            },
            T0 + 1600,
        );
        assert_eq!(core.phase(), &Phase::Disarmed);
        fake.set_route(Some(report(RouteVia::Other(16), false)));
        core.on_timers(T0 + 1400 + ROUTE_RECHECK_MS);
        core.publish();
        let notices = hub.snapshot().notices;
        assert!(notices.iter().any(|n| matches!(n.notice, Notice::Disarmed)));
        assert!(
            !notices
                .iter()
                .any(|n| matches!(n.notice, Notice::WouldTrigger { .. }))
        );
    }

    #[test]
    fn tunnel_crash_is_not_graceful() {
        let (_d, _paths, mut core, hub, _) = armed("crash");
        svc(
            &mut core,
            ServiceKind::Tunnel,
            ServiceSignal::Stopped {
                exit_code: 1067,
                specific: 0,
            },
            T0 + 10,
        );
        core.publish();
        assert!(hub.snapshot().notices.iter().any(|n| matches!(
            &n.notice,
            Notice::WouldTrigger {
                reason: TriggerReason::TunnelCrashed
            }
        )));
    }

    #[test]
    fn tunnel_stop_without_client_is_not_graceful() {
        let (_d, _paths, mut core, hub, _) = armed("noclient");
        svc(
            &mut core,
            ServiceKind::Client,
            ServiceSignal::Missing,
            T0 + 5,
        );
        svc(
            &mut core,
            ServiceKind::Tunnel,
            ServiceSignal::Stopped {
                exit_code: 0,
                specific: 0,
            },
            T0 + 10,
        );
        core.publish();
        assert!(hub.snapshot().notices.iter().any(|n| matches!(
            &n.notice,
            Notice::WouldTrigger {
                reason: TriggerReason::TunnelCrashed
            }
        )));
    }

    #[test]
    fn leak_after_arming_is_reported_in_observe_mode() {
        let (_d, _paths, mut core, hub, _) = armed("leak");
        core.handle(CoreMsg::CheckDone(leak_obs()), T0 + 10);
        core.publish();
        let s = hub.snapshot();
        assert_eq!(s.last_v4, Some("8.8.8.8".parse().unwrap()));
        assert!(s.notices.iter().any(|n| matches!(
            &n.notice,
            Notice::WouldTrigger {
                reason: TriggerReason::AddressNotAllowed { .. }
            }
        )));
    }

    fn check_now_msg() -> CoreMsg {
        let (tx, _rx) = std::sync::mpsc::channel();
        CoreMsg::Command {
            req: Request::CheckNow,
            caller: CALLER,
            reply: tx,
        }
    }

    const PROTECT_CFG: &str = r#"{
        "observe_only": false,
        "ipv4": { "entries": ["198.51.100.0/24"] },
        "programs": [
            { "path": "C:\\Apps\\torrent.exe", "action": "cut_network" },
            { "path": "C:\\Apps\\chat.exe", "action": "close", "close_timeout_secs": 4, "allow_force": true }
        ],
        "on_disarm": "cut_network"
    }"#;

    /// Взведённая защита в боевом режиме.
    fn armed_protect(tag: &str) -> (Dir, Core, Arc<StatusHub>, FakeEnf) {
        let (d, _paths, mut core, hub, _fake, enf) = start_with(tag, Some(PROTECT_CFG));
        core.handle(CoreMsg::CheckDone(ok_obs()), T0);
        svc(&mut core, ServiceKind::Client, ServiceSignal::Running, T0);
        svc(&mut core, ServiceKind::Tunnel, ServiceSignal::Running, T0);
        core.handle(CoreMsg::CheckDone(ok_obs()), T0);
        core.handle(CoreMsg::CheckDone(ok_obs()), T0);
        assert_eq!(core.phase(), &Phase::Armed);
        enf.clear();
        (d, core, hub, enf)
    }

    #[test]
    fn startup_cleans_stale_filters_and_syncs_boot() {
        let (_d, _p, _core, _hub, _f, enf) = start_with(
            "cleanup",
            Some(
                r#"{ "strict_mode": true, "observe_only": false, "ipv4": { "entries": ["198.51.100.0/24"] } }"#,
            ),
        );
        let calls = enf.calls();
        assert!(
            calls.contains(&"cleanup false true false".to_string()),
            "{calls:?}"
        );
        assert!(calls.contains(&"boot true".to_string()));
        assert!(
            calls.contains(&"apply_strict".to_string()),
            "строгий режим до подтверждения"
        );
    }

    #[test]
    fn trigger_blocks_cuts_and_closes_programs() {
        let (_d, mut core, hub, enf) = armed_protect("trigger-protect");
        core.handle(CoreMsg::CheckDone(leak_obs()), T0 + 100);
        let calls = enf.calls();
        assert_eq!(calls[0], "apply_block", "сначала блокировка: {calls:?}");
        assert!(
            calls.contains(&r"cut C:\Apps\torrent.exe".to_string()),
            "{calls:?}"
        );
        core.publish();
        let s = hub.snapshot();
        assert!(matches!(s.phase, Phase::Triggered { .. }));
        let req = s.close_request.expect("просьба треям закрыть окна");
        assert_eq!(req.paths, vec![r"C:\Apps\chat.exe".to_string()]);
        // через 4 с — принудительно, ещё два повторных прохода
        assert_eq!(core.next_deadline(), Some(T0 + 100 + 4000));
        core.on_timers(T0 + 4100);
        core.on_timers(T0 + 7100);
        core.on_timers(T0 + 10100);
        let n = enf
            .calls()
            .iter()
            .filter(|c| c.starts_with("terminate"))
            .count();
        assert_eq!(n, 3);
        core.publish();
        assert!(hub.snapshot().close_request.is_none());
    }

    #[test]
    fn recovery_unblock_restores_network_and_programs() {
        let (_d, mut core, _hub, enf) = armed_protect("unblock");
        core.handle(CoreMsg::CheckDone(leak_obs()), T0 + 100);
        assert_eq!(
            core.command(Request::BeginRecovery, CALLER, T0 + 200),
            Response::Ok
        );
        core.handle(CoreMsg::CheckDone(ok_obs()), T0 + 300);
        enf.clear();
        assert_eq!(
            core.command(
                Request::RecoveryDecision {
                    decision: nugget_core::machine::RecoveryDecision::Unblock
                },
                CALLER,
                T0 + 400
            ),
            Response::Ok
        );
        let calls = enf.calls();
        assert!(calls.contains(&"remove_block".to_string()), "{calls:?}");
        assert!(calls.contains(&"restore_programs".to_string()), "{calls:?}");
        assert_eq!(core.phase(), &Phase::Disarmed);
    }

    #[test]
    fn disarm_cuts_programs_and_rearm_restores() {
        let (_d, mut core, _hub, enf) = armed_protect("disarm");
        svc(
            &mut core,
            ServiceKind::Tunnel,
            ServiceSignal::Stopped {
                exit_code: 0,
                specific: 0,
            },
            T0 + 10,
        );
        assert_eq!(core.phase(), &Phase::Disarmed);
        assert!(
            enf.calls().iter().any(|c| c.starts_with("cut ")),
            "{:?}",
            enf.calls()
        );
        enf.clear();
        svc(
            &mut core,
            ServiceKind::Tunnel,
            ServiceSignal::Running,
            T0 + 20,
        );
        core.handle(CoreMsg::CheckDone(ok_obs()), T0 + 30);
        assert_eq!(core.phase(), &Phase::Armed);
        assert_eq!(enf.calls(), vec!["restore_programs".to_string()]);
    }

    #[test]
    fn accept_current_address() {
        let (_d, paths, mut core, _hub, _fake) = start("accept");
        assert!(matches!(
            core.command(Request::AcceptCurrentAddress, CALLER, T0),
            Response::Error {
                code: ErrorCode::Rejected,
                ..
            }
        ));
        core.handle(CoreMsg::CheckDone(ok_obs()), T0);
        assert_eq!(
            core.command(Request::AcceptCurrentAddress, CALLER, T0),
            Response::Ok
        );
        let saved = Config::load(&paths.config).unwrap();
        assert_eq!(saved.ipv4.entries, vec!["198.51.100.7/32".parse().unwrap()]);
        assert_eq!(core.phase(), &Phase::Disarmed, "конфиг стал настроенным");
    }

    #[test]
    fn strict_toggle_syncs_boot_filters() {
        let (_d, _p, mut core, _hub, _f, enf) =
            start_with("strictboot", Some(r#"{ "observe_only": false }"#));
        enf.clear();
        assert_eq!(
            core.command(Request::SetStrictMode { enabled: true }, CALLER, T0),
            Response::Ok
        );
        assert!(enf.calls().contains(&"boot true".to_string()));
        enf.clear();
        assert_eq!(
            core.command(Request::SetObserveOnly { enabled: true }, CALLER, T0),
            Response::Ok
        );
        assert!(
            enf.calls().contains(&"boot false".to_string()),
            "в наблюдении блокировки при загрузке нет"
        );
    }
}
