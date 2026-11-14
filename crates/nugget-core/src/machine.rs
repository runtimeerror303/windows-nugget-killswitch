//! Машина состояний службы (раздел 11 плана).
//!
//! Чистая логика: на вход — событие, конфиг и текущее время, на выход — список
//! действий в порядке исполнения. Исполнитель (служба) выполняет действия и
//! сообщает результат обратно событиями (`BlockApplied`, `CheckCompleted`, …).
//!
//! Блокировки задаются как желаемое состояние: после каждого события машина
//! сравнивает, какая блокировка должна стоять, с тем, что уже приказано, и
//! выдаёт разницу. Новая блокировка всегда ставится раньше, чем снимается старая,
//! чтобы между ними не было окна без защиты.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::UnixMs;
use crate::addr::Family;
use crate::config::{Config, DisarmAction};
use crate::journal::JournalEvent;
use crate::policy::{FailureKind, Observation, TriggerReason, Verdict};
use crate::state::{PauseRecord, PersistentState, StateLoad, TriggerRecord};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    Unknown,
    Up,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockStatus {
    /// Блокировка приказана, результат ещё не получен.
    Applying,
    Complete,
    Partial,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Phase {
    Unconfigured,
    /// Защита снята: туннель выключен намеренно или ещё не подтверждён.
    Disarmed,
    Armed,
    CheckUnavailable,
    Paused {
        until_unix_ms: Option<UnixMs>,
    },
    Triggered {
        block: BlockStatus,
    },
    Recovery {
        block: BlockStatus,
    },
}

impl Phase {
    pub fn name(&self) -> &'static str {
        match self {
            Phase::Unconfigured => "unconfigured",
            Phase::Disarmed => "disarmed",
            Phase::Armed => "armed",
            Phase::CheckUnavailable => "check_unavailable",
            Phase::Paused { .. } => "paused",
            Phase::Triggered { .. } => "triggered",
            Phase::Recovery { .. } => "recovery",
        }
    }

    /// Защита взведена (в том числе когда проверка временно недоступна).
    fn is_guarding(&self) -> bool {
        matches!(self, Phase::Armed | Phase::CheckUnavailable)
    }

    fn is_blocked(&self) -> bool {
        matches!(self, Phase::Triggered { .. } | Phase::Recovery { .. })
    }
}

/// Итог одной проверки по обоим семействам (после кворума).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckObservation {
    pub v4: Observation,
    pub v6: Observation,
}

impl CheckObservation {
    pub fn get(&self, family: Family) -> &Observation {
        match family {
            Family::V4 => &self.v4,
            Family::V6 => &self.v6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryDecision {
    Unblock,
    AcceptAndUnblock,
    StayBlocked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Конфиг перечитан или изменён.
    ConfigChanged,
    /// Объединённое сетевое событие или пробуждение из сна.
    NetworkChanged,
    TunnelUp,
    /// Служба туннеля остановилась. `graceful` — нулевой код выхода при работающем клиенте.
    TunnelStopped {
        graceful: bool,
    },
    ClientServiceStopped {
        crashed: bool,
    },
    /// Маршрут по умолчанию идёт мимо туннеля.
    RouteBypassed,
    CheckCompleted(CheckObservation),
    Tick,
    // команды пользователя (служба уже проверила права)
    Pause {
        until_unix_ms: Option<UnixMs>,
    },
    Resume,
    BeginRecovery,
    RecoveryDecision(RecoveryDecision),
    // результат исполнителя
    BlockApplied {
        complete: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramPhase {
    Trigger,
    Disarm(DisarmAction),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "notice", rename_all = "snake_case")]
pub enum Notice {
    Armed,
    Disarmed,
    ArmRefused {
        reason: TriggerReason,
    },
    CheckUnavailable {
        last: FailureKind,
    },
    CheckRestored,
    Triggered {
        reason: TriggerReason,
        complete: bool,
    },
    /// Режим наблюдения: срабатывание было бы выполнено.
    WouldTrigger {
        reason: TriggerReason,
    },
    Paused {
        until_unix_ms: Option<UnixMs>,
    },
    Resumed,
    RecoveryCheck {
        observation: CheckObservation,
        acceptable: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    NotAllowedInPhase,
    NoRecoveryCheck,
    NothingToAccept,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    RequestCheck,
    /// Полная постоянная блокировка (WFP с флагом загрузки, IPFORWARD, опц. адаптеры).
    ApplyBlock,
    RemoveBlock,
    /// Временная блокировка строгого режима (динамическая WFP-сессия).
    ApplyStrictBlock,
    RemoveStrictBlock,
    HandlePrograms(ProgramPhase),
    /// Добавить адреса в разрешённые (с длиной префикса из политики) и сохранить конфиг.
    AcceptAddresses {
        v4: Option<IpAddr>,
        v6: Option<IpAddr>,
    },
    Persist(PersistentState),
    Notify(Notice),
    Journal(JournalEvent),
    /// Режим наблюдения: действие только журналируется.
    Simulated(Box<Action>),
    Reject(RejectReason),
}

#[derive(Debug, Clone)]
pub struct Machine {
    phase: Phase,
    tunnel: TunnelState,
    failures: u32,
    first_failure_ms: Option<UnixMs>,
    /// Строгий режим: после сетевого события ждём подтверждения.
    verifying: bool,
    full_block_on: bool,
    strict_block_on: bool,
    trigger: Option<TriggerRecord>,
    last_observation: Option<CheckObservation>,
    /// Наблюдение в фазе восстановления: только его можно принять как новый адрес.
    recovery_observation: Option<CheckObservation>,
    refusal_notified: bool,
    simulated_reason: Option<TriggerReason>,
}

impl Machine {
    /// Восстановление после запуска службы.
    pub fn restore(load: StateLoad, cfg: &Config, now: UnixMs) -> (Machine, Vec<Action>) {
        let mut m = Machine {
            phase: Phase::Unconfigured,
            tunnel: TunnelState::Unknown,
            failures: 0,
            first_failure_ms: None,
            verifying: false,
            full_block_on: false,
            strict_block_on: false,
            trigger: None,
            last_observation: None,
            recovery_observation: None,
            refusal_notified: false,
            simulated_reason: None,
        };
        let mut out = Vec::new();

        match load {
            StateLoad::Corrupt(detail) => {
                // Fail-closed: неизвестно, было ли срабатывание, — считаем, что было.
                out.push(Action::Journal(JournalEvent::StateCorrupt { detail }));
                m.trigger = Some(TriggerRecord {
                    at_unix_ms: now,
                    reason: TriggerReason::StateCorrupt,
                    observed_v4: None,
                    observed_v6: None,
                });
                m.phase = Phase::Triggered {
                    block: BlockStatus::Applying,
                };
                out.push(Action::Persist(m.snapshot()));
            }
            StateLoad::Loaded(s) if s.trigger.is_some() => {
                m.trigger = s.trigger;
                m.phase = if s.recovery_in_progress {
                    Phase::Recovery {
                        block: BlockStatus::Applying,
                    }
                } else {
                    Phase::Triggered {
                        block: BlockStatus::Applying,
                    }
                };
            }
            StateLoad::Loaded(PersistentState { pause: Some(p), .. }) => {
                m.phase = Phase::Paused {
                    until_unix_ms: p.until_unix_ms,
                };
            }
            StateLoad::Loaded(_) | StateLoad::Missing => {
                m.phase = if cfg.is_configured() {
                    Phase::Disarmed
                } else {
                    Phase::Unconfigured
                };
            }
        }

        out.push(Action::Journal(JournalEvent::ServiceStarted {
            phase: m.phase.name().into(),
        }));
        // Срабатывание, сохранённое ранее, исполняется всегда — даже в режиме наблюдения.
        m.reconcile(cfg, &mut out);
        if matches!(m.phase, Phase::Recovery { .. }) {
            out.push(Action::RequestCheck);
        }
        if !m.phase.is_blocked() && !matches!(m.phase, Phase::Paused { .. }) {
            out.push(Action::RequestCheck);
        }
        (m, out)
    }

    pub fn phase(&self) -> &Phase {
        &self.phase
    }

    pub fn tunnel(&self) -> TunnelState {
        self.tunnel
    }

    pub fn trigger(&self) -> Option<&TriggerRecord> {
        self.trigger.as_ref()
    }

    pub fn last_observation(&self) -> Option<&CheckObservation> {
        self.last_observation.as_ref()
    }

    /// Приказана ли сейчас полная блокировка (для сверки с WFP при старте службы).
    pub fn full_block_wanted(&self) -> bool {
        self.full_block_on
    }

    /// Приказана ли сейчас блокировка строгого режима.
    pub fn strict_block_wanted(&self) -> bool {
        self.strict_block_on
    }

    pub fn snapshot(&self) -> PersistentState {
        PersistentState {
            trigger: self.trigger.clone(),
            recovery_in_progress: matches!(self.phase, Phase::Recovery { .. }),
            pause: match self.phase {
                Phase::Paused { until_unix_ms } => Some(PauseRecord { until_unix_ms }),
                _ => None,
            },
            ..PersistentState::default()
        }
    }

    pub fn handle(&mut self, cfg: &Config, now: UnixMs, event: Event) -> Vec<Action> {
        let before = self.phase.name();
        let mut out = Vec::new();
        self.dispatch(cfg, now, event, &mut out);
        self.reconcile(cfg, &mut out);
        let after = self.phase.name();
        if before != after {
            out.insert(
                0,
                Action::Journal(JournalEvent::PhaseChanged {
                    from: before.into(),
                    to: after.into(),
                }),
            );
        }
        out
    }

    fn dispatch(&mut self, cfg: &Config, now: UnixMs, event: Event, out: &mut Vec<Action>) {
        match event {
            Event::ConfigChanged => self.on_config_changed(cfg, out),
            Event::NetworkChanged => self.on_network_changed(cfg, out),
            Event::TunnelUp => {
                self.tunnel = TunnelState::Up;
                if matches!(
                    self.phase,
                    Phase::Disarmed | Phase::Armed | Phase::CheckUnavailable
                ) {
                    out.push(Action::RequestCheck);
                }
            }
            Event::TunnelStopped { graceful } => {
                self.tunnel = TunnelState::Down;
                out.push(Action::Journal(JournalEvent::TunnelStopped { graceful }));
                if cfg.tunnel.required && self.phase.is_guarding() {
                    if graceful {
                        self.disarm(cfg, out);
                    } else {
                        self.fire(cfg, now, TriggerReason::TunnelCrashed, out);
                    }
                }
            }
            Event::ClientServiceStopped { crashed } => {
                out.push(Action::Journal(JournalEvent::ClientServiceStopped {
                    crashed,
                }));
                if crashed && cfg.tunnel.required && self.phase.is_guarding() {
                    self.fire(cfg, now, TriggerReason::ClientServiceCrashed, out);
                }
            }
            Event::RouteBypassed => {
                if cfg.tunnel.route_check_effective() && self.phase.is_guarding() {
                    self.fire(cfg, now, TriggerReason::RouteBypass, out);
                }
            }
            Event::CheckCompleted(obs) => self.on_check(cfg, now, obs, out),
            Event::Tick => self.on_tick(cfg, now, out),
            Event::Pause { until_unix_ms } => self.on_pause(until_unix_ms, out),
            Event::Resume => {
                if matches!(self.phase, Phase::Paused { .. }) {
                    self.resume(cfg, out);
                } else {
                    out.push(Action::Reject(RejectReason::NotAllowedInPhase));
                }
            }
            Event::BeginRecovery => {
                if let Phase::Triggered { block } = self.phase {
                    self.phase = Phase::Recovery { block };
                    self.recovery_observation = None;
                    out.push(Action::Persist(self.snapshot()));
                    out.push(Action::RequestCheck);
                } else {
                    out.push(Action::Reject(RejectReason::NotAllowedInPhase));
                }
            }
            Event::RecoveryDecision(d) => self.on_recovery_decision(cfg, d, out),
            Event::BlockApplied { complete } => {
                let status = if complete {
                    BlockStatus::Complete
                } else {
                    BlockStatus::Partial
                };
                out.push(Action::Journal(JournalEvent::BlockResult { complete }));
                match &mut self.phase {
                    Phase::Triggered { block } => {
                        let first = *block == BlockStatus::Applying;
                        *block = status;
                        if first && let Some(t) = &self.trigger {
                            out.push(Action::Notify(Notice::Triggered {
                                reason: t.reason.clone(),
                                complete,
                            }));
                        }
                    }
                    Phase::Recovery { block } => *block = status,
                    _ => {}
                }
            }
        }
    }

    fn on_config_changed(&mut self, cfg: &Config, out: &mut Vec<Action>) {
        let configured = cfg.is_configured();
        match self.phase {
            Phase::Unconfigured if configured => {
                self.phase = Phase::Disarmed;
                out.push(Action::RequestCheck);
            }
            Phase::Disarmed | Phase::Armed | Phase::CheckUnavailable if !configured => {
                self.phase = Phase::Unconfigured;
                self.reset_failures();
            }
            Phase::Disarmed | Phase::Armed | Phase::CheckUnavailable => {
                // Список адресов мог измениться — оцениваем заново.
                out.push(Action::RequestCheck);
            }
            _ => {}
        }
        if cfg.observe_only {
            self.verifying = false;
        } else {
            self.simulated_reason = None;
        }
    }

    fn on_network_changed(&mut self, cfg: &Config, out: &mut Vec<Action>) {
        match self.phase {
            Phase::Armed | Phase::CheckUnavailable => {
                if cfg.strict_mode && !cfg.observe_only {
                    self.verifying = true;
                }
                out.push(Action::RequestCheck);
            }
            Phase::Unconfigured | Phase::Disarmed | Phase::Recovery { .. } => {
                out.push(Action::RequestCheck);
            }
            Phase::Paused { .. } | Phase::Triggered { .. } => {}
        }
    }

    fn on_check(
        &mut self,
        cfg: &Config,
        now: UnixMs,
        obs: CheckObservation,
        out: &mut Vec<Action>,
    ) {
        let verdict = overall(cfg, &obs);
        self.last_observation = Some(obs.clone());

        match self.phase {
            Phase::Unconfigured | Phase::Paused { .. } | Phase::Triggered { .. } => {}
            Phase::Recovery { .. } => {
                self.recovery_observation = Some(obs.clone());
                out.push(Action::Notify(Notice::RecoveryCheck {
                    observation: obs,
                    acceptable: verdict == Verdict::Ok,
                }));
            }
            Phase::Disarmed => {
                let tunnel_ok = !cfg.tunnel.required || self.tunnel == TunnelState::Up;
                match verdict {
                    Verdict::Ok if tunnel_ok => self.arm(out),
                    Verdict::Violation(reason) if tunnel_ok && !self.refusal_notified => {
                        // Например, подключились к серверу, которого нет в списке.
                        self.refusal_notified = true;
                        out.push(Action::Journal(JournalEvent::ArmRefused {
                            reason: reason.clone(),
                        }));
                        out.push(Action::Notify(Notice::ArmRefused { reason }));
                    }
                    _ => {}
                }
            }
            Phase::Armed | Phase::CheckUnavailable => match verdict {
                Verdict::Ok | Verdict::NotApplicable => {
                    self.reset_failures();
                    self.verifying = false;
                    self.simulated_reason = None;
                    if self.phase == Phase::CheckUnavailable {
                        self.phase = Phase::Armed;
                        out.push(Action::Notify(Notice::CheckRestored));
                    }
                }
                Verdict::Violation(reason) => self.fire(cfg, now, reason, out),
                Verdict::Unknown(kind) => {
                    self.failures += 1;
                    let since = *self.first_failure_ms.get_or_insert(now);
                    let window_ms = u64::from(cfg.check.failure_window_secs) * 1000;
                    let exceeded = self.failures >= cfg.check.failure_threshold
                        || now.saturating_sub(since) >= window_ms;
                    if exceeded && self.phase == Phase::Armed {
                        self.phase = Phase::CheckUnavailable;
                        out.push(Action::Journal(JournalEvent::CheckUnavailable {
                            failures: self.failures,
                            last: kind,
                        }));
                        out.push(Action::Notify(Notice::CheckUnavailable { last: kind }));
                    }
                }
            },
        }
    }

    fn on_tick(&mut self, cfg: &Config, now: UnixMs, out: &mut Vec<Action>) {
        if let Phase::Paused {
            until_unix_ms: Some(until),
        } = self.phase
            && now >= until
        {
            self.resume(cfg, out);
        }
    }

    fn on_pause(&mut self, until_unix_ms: Option<UnixMs>, out: &mut Vec<Action>) {
        match self.phase {
            Phase::Unconfigured | Phase::Disarmed | Phase::Armed | Phase::CheckUnavailable => {
                self.phase = Phase::Paused { until_unix_ms };
                self.reset_failures();
                self.verifying = false;
                out.push(Action::Persist(self.snapshot()));
                out.push(Action::Journal(JournalEvent::Paused { until_unix_ms }));
                out.push(Action::Notify(Notice::Paused { until_unix_ms }));
            }
            Phase::Paused { .. } => {
                // Продление или изменение паузы.
                self.phase = Phase::Paused { until_unix_ms };
                out.push(Action::Persist(self.snapshot()));
                out.push(Action::Journal(JournalEvent::Paused { until_unix_ms }));
            }
            Phase::Triggered { .. } | Phase::Recovery { .. } => {
                out.push(Action::Reject(RejectReason::NotAllowedInPhase));
            }
        }
    }

    fn on_recovery_decision(&mut self, cfg: &Config, d: RecoveryDecision, out: &mut Vec<Action>) {
        let Phase::Recovery { block } = self.phase else {
            out.push(Action::Reject(RejectReason::NotAllowedInPhase));
            return;
        };
        match d {
            RecoveryDecision::StayBlocked => {
                self.phase = Phase::Triggered { block };
                self.recovery_observation = None;
                out.push(Action::Journal(JournalEvent::RecoveryDecision {
                    decision: d,
                }));
                out.push(Action::Persist(self.snapshot()));
            }
            RecoveryDecision::Unblock => self.unblock(cfg, d, out),
            RecoveryDecision::AcceptAndUnblock => {
                let Some(obs) = self.recovery_observation.clone() else {
                    out.push(Action::Reject(RejectReason::NoRecoveryCheck));
                    return;
                };
                let pick = |f: Family| match cfg.policy(f).mode {
                    crate::policy::FamilyMode::Monitor => obs.get(f).addr(),
                    _ => None,
                };
                let (v4, v6) = (pick(Family::V4), pick(Family::V6));
                if v4.is_none() && v6.is_none() {
                    out.push(Action::Reject(RejectReason::NothingToAccept));
                    return;
                }
                out.push(Action::AcceptAddresses { v4, v6 });
                self.unblock(cfg, d, out);
            }
        }
    }

    fn unblock(&mut self, cfg: &Config, d: RecoveryDecision, out: &mut Vec<Action>) {
        self.trigger = None;
        self.recovery_observation = None;
        self.reset_failures();
        self.verifying = false;
        self.refusal_notified = false;
        self.phase = if cfg.is_configured() || d == RecoveryDecision::AcceptAndUnblock {
            Phase::Disarmed
        } else {
            Phase::Unconfigured
        };
        out.push(Action::Journal(JournalEvent::RecoveryDecision {
            decision: d,
        }));
        out.push(Action::Persist(self.snapshot()));
        out.push(Action::RequestCheck);
    }

    fn resume(&mut self, cfg: &Config, out: &mut Vec<Action>) {
        self.phase = if cfg.is_configured() {
            Phase::Disarmed
        } else {
            Phase::Unconfigured
        };
        self.refusal_notified = false;
        out.push(Action::Persist(self.snapshot()));
        out.push(Action::Notify(Notice::Resumed));
        out.push(Action::RequestCheck);
    }

    fn arm(&mut self, out: &mut Vec<Action>) {
        self.phase = Phase::Armed;
        self.reset_failures();
        self.verifying = false;
        self.refusal_notified = false;
        out.push(Action::Notify(Notice::Armed));
    }

    fn disarm(&mut self, cfg: &Config, out: &mut Vec<Action>) {
        self.phase = Phase::Disarmed;
        self.reset_failures();
        self.verifying = false;
        self.refusal_notified = false;
        out.push(Action::Notify(Notice::Disarmed));
        if cfg.on_disarm != DisarmAction::Nothing && !cfg.programs.is_empty() {
            let a = Action::HandlePrograms(ProgramPhase::Disarm(cfg.on_disarm));
            out.push(if cfg.observe_only {
                Action::Simulated(Box::new(a))
            } else {
                a
            });
        }
    }

    fn fire(&mut self, cfg: &Config, now: UnixMs, reason: TriggerReason, out: &mut Vec<Action>) {
        if self.phase.is_blocked() {
            return;
        }
        let observed = |f: Family| self.last_observation.as_ref().and_then(|o| o.get(f).addr());

        if cfg.observe_only {
            if self.simulated_reason.as_ref() == Some(&reason) {
                return; // то же нарушение уже показано
            }
            self.simulated_reason = Some(reason.clone());
            out.push(Action::Journal(JournalEvent::Triggered {
                reason: reason.clone(),
                simulated: true,
            }));
            out.push(Action::Notify(Notice::WouldTrigger {
                reason: reason.clone(),
            }));
            out.push(Action::Simulated(Box::new(Action::ApplyBlock)));
            if !cfg.programs.is_empty() {
                out.push(Action::Simulated(Box::new(Action::HandlePrograms(
                    ProgramPhase::Trigger,
                ))));
            }
            return;
        }

        self.trigger = Some(TriggerRecord {
            at_unix_ms: now,
            reason: reason.clone(),
            observed_v4: observed(Family::V4),
            observed_v6: observed(Family::V6),
        });
        self.phase = Phase::Triggered {
            block: BlockStatus::Applying,
        };
        self.verifying = false;
        out.push(Action::Journal(JournalEvent::Triggered {
            reason,
            simulated: false,
        }));
        // Порядок: сохранить состояние → блокировка → программы.
        out.push(Action::Persist(self.snapshot()));
        self.reconcile(cfg, out);
        if !cfg.programs.is_empty() {
            out.push(Action::HandlePrograms(ProgramPhase::Trigger));
        }
    }

    fn reset_failures(&mut self) {
        self.failures = 0;
        self.first_failure_ms = None;
    }

    /// Приводит приказанные блокировки к желаемым. Сначала ставит, потом снимает.
    fn reconcile(&mut self, cfg: &Config, out: &mut Vec<Action>) {
        let want_full = self.phase.is_blocked();
        let want_strict = !want_full
            && cfg.strict_mode
            && !cfg.observe_only
            && match self.phase {
                Phase::Disarmed | Phase::CheckUnavailable => true,
                Phase::Armed => self.verifying,
                _ => false,
            };

        if want_full && !self.full_block_on {
            out.push(Action::ApplyBlock);
            self.full_block_on = true;
        }
        if want_strict && !self.strict_block_on {
            out.push(Action::ApplyStrictBlock);
            self.strict_block_on = true;
        }
        if !want_full && self.full_block_on {
            out.push(Action::RemoveBlock);
            self.full_block_on = false;
        }
        if !want_strict && self.strict_block_on {
            out.push(Action::RemoveStrictBlock);
            self.strict_block_on = false;
        }
    }
}

/// Сводный вердикт по обоим семействам: нарушение важнее неизвестности,
/// неизвестность важнее «всё в порядке».
pub fn overall(cfg: &Config, obs: &CheckObservation) -> Verdict {
    let verdicts = [Family::V4, Family::V6].map(|f| cfg.policy(f).evaluate(f, obs.get(f)));
    if let Some(v) = verdicts.iter().find(|v| matches!(v, Verdict::Violation(_))) {
        return v.clone();
    }
    if let Some(v) = verdicts.iter().find(|v| matches!(v, Verdict::Unknown(_))) {
        return v.clone();
    }
    if verdicts.contains(&Verdict::Ok) {
        Verdict::Ok
    } else {
        Verdict::NotApplicable
    }
}
