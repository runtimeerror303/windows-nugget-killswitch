//! Сценарии машины состояний (разделы 6–11 и 15 плана).

// В тестах конфиг удобнее собирать из значения по умолчанию последовательными правками.
#![allow(clippy::field_reassign_with_default)]

use std::net::IpAddr;

use nugget_core::config::{Config, DisarmAction, ProgramAction, ProgramRule, SplitMode};
use nugget_core::machine::{
    Action, BlockStatus, CheckObservation, Event, Machine, Notice, Phase, ProgramPhase,
    RecoveryDecision, RejectReason,
};
use nugget_core::policy::{FailureKind, FamilyMode, Observation, TriggerReason};
use nugget_core::state::{PauseRecord, PersistentState, StateLoad, TriggerRecord};

const T0: u64 = 1_763_100_000_000;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Настроенный конфиг в боевом режиме: разрешена подсеть VPN-сервера.
fn cfg() -> Config {
    let mut c = Config::default();
    c.observe_only = false;
    c.ipv4.entries.push("198.51.100.0/24".parse().unwrap());
    c.ipv6.mode = FamilyMode::Ignore;
    c
}

fn with_program(mut c: Config) -> Config {
    c.programs.push(ProgramRule {
        path: r"C:\Apps\torrent.exe".into(),
        action: ProgramAction::CutNetwork,
        close_timeout_secs: 5,
        allow_force: false,
        include_children: false,
    });
    c
}

fn ok() -> Event {
    Event::CheckCompleted(CheckObservation {
        v4: Observation::seen(ip("198.51.100.7")),
        v6: Observation::failed(FailureKind::NotChecked),
    })
}

fn leak() -> Event {
    Event::CheckCompleted(CheckObservation {
        v4: Observation::seen(ip("8.8.8.8")),
        v6: Observation::failed(FailureKind::NotChecked),
    })
}

fn timeout() -> Event {
    Event::CheckCompleted(CheckObservation {
        v4: Observation::failed(FailureKind::Timeout),
        v6: Observation::failed(FailureKind::NotChecked),
    })
}

/// Машина во «взведённом» состоянии.
fn armed(c: &Config) -> Machine {
    let (mut m, _) = Machine::restore(StateLoad::Missing, c, T0);
    m.handle(c, T0, Event::TunnelUp);
    let out = m.handle(c, T0, ok());
    assert!(out.contains(&Action::Notify(Notice::Armed)));
    assert_eq!(m.phase(), &Phase::Armed);
    m
}

fn pos(out: &[Action], pred: impl Fn(&Action) -> bool) -> usize {
    out.iter()
        .position(pred)
        .unwrap_or_else(|| panic!("действие не найдено в {out:#?}"))
}

fn has_notice(out: &[Action], pred: impl Fn(&Notice) -> bool) -> bool {
    out.iter()
        .any(|a| matches!(a, Action::Notify(n) if pred(n)))
}

#[test]
fn unconfigured_start_then_configured() {
    let empty = Config::default();
    let (mut m, out) = Machine::restore(StateLoad::Missing, &empty, T0);
    assert_eq!(m.phase(), &Phase::Unconfigured);
    assert!(
        out.contains(&Action::RequestCheck),
        "проверка нужна, чтобы показать текущий IP"
    );

    let c = cfg();
    let out = m.handle(&c, T0, Event::ConfigChanged);
    assert_eq!(m.phase(), &Phase::Disarmed);
    assert!(out.contains(&Action::RequestCheck));
}

#[test]
fn arming_requires_tunnel_up() {
    let c = cfg();
    let (mut m, _) = Machine::restore(StateLoad::Missing, &c, T0);
    m.handle(&c, T0, ok());
    assert_eq!(
        m.phase(),
        &Phase::Disarmed,
        "туннель неизвестен — не взводим"
    );
    m.handle(&c, T0, Event::TunnelUp);
    m.handle(&c, T0, ok());
    assert_eq!(m.phase(), &Phase::Armed);
}

#[test]
fn arming_without_tunnel_requirement() {
    let mut c = cfg();
    c.tunnel.required = false;
    let (mut m, _) = Machine::restore(StateLoad::Missing, &c, T0);
    m.handle(&c, T0, ok());
    assert_eq!(m.phase(), &Phase::Armed);
}

#[test]
fn leak_triggers_in_order_persist_block_programs() {
    let c = with_program(cfg());
    let mut m = armed(&c);
    let out = m.handle(&c, T0 + 1000, leak());
    assert_eq!(
        m.phase(),
        &Phase::Triggered {
            block: BlockStatus::Applying
        }
    );
    let p = pos(
        &out,
        |a| matches!(a, Action::Persist(s) if s.trigger.is_some()),
    );
    let b = pos(&out, |a| *a == Action::ApplyBlock);
    let h = pos(&out, |a| {
        *a == Action::HandlePrograms(ProgramPhase::Trigger)
    });
    assert!(p < b && b < h, "{out:#?}");

    let rec = m.trigger().unwrap();
    assert_eq!(rec.observed_v4, Some(ip("8.8.8.8")));
    assert!(matches!(
        rec.reason,
        TriggerReason::AddressNotAllowed { .. }
    ));

    // уведомление — только по фактическому результату блокировки
    assert!(!has_notice(&out, |n| matches!(n, Notice::Triggered { .. })));
    let out = m.handle(&c, T0 + 1100, Event::BlockApplied { complete: false });
    assert!(has_notice(&out, |n| matches!(
        n,
        Notice::Triggered {
            complete: false,
            ..
        }
    )));
    assert_eq!(
        m.phase(),
        &Phase::Triggered {
            block: BlockStatus::Partial
        }
    );
}

#[test]
fn trigger_is_idempotent() {
    let c = cfg();
    let mut m = armed(&c);
    m.handle(&c, T0, leak());
    let out = m.handle(&c, T0, Event::TunnelStopped { graceful: false });
    assert!(!out.contains(&Action::ApplyBlock));
    assert!(matches!(
        m.trigger().unwrap().reason,
        TriggerReason::AddressNotAllowed { .. }
    ));
}

#[test]
fn observe_mode_simulates_once() {
    let mut c = with_program(cfg());
    c.observe_only = true;
    let mut m = armed(&c);
    let out = m.handle(&c, T0, leak());
    assert_eq!(m.phase(), &Phase::Armed, "в наблюдении фаза не меняется");
    assert!(out.contains(&Action::Simulated(Box::new(Action::ApplyBlock))));
    assert!(!out.contains(&Action::ApplyBlock));
    assert!(!out.iter().any(|a| matches!(a, Action::Persist(_))));
    assert!(has_notice(&out, |n| matches!(
        n,
        Notice::WouldTrigger { .. }
    )));

    let again = m.handle(&c, T0 + 60_000, leak());
    assert!(
        again.is_empty(),
        "то же нарушение повторно не показывается: {again:#?}"
    );

    m.handle(&c, T0 + 120_000, ok());
    let after_ok = m.handle(&c, T0 + 180_000, leak());
    assert!(has_notice(&after_ok, |n| matches!(
        n,
        Notice::WouldTrigger { .. }
    )));
}

#[test]
fn graceful_tunnel_stop_disarms() {
    let mut c = with_program(cfg());
    c.on_disarm = DisarmAction::Close;
    let mut m = armed(&c);
    let out = m.handle(&c, T0, Event::TunnelStopped { graceful: true });
    assert_eq!(m.phase(), &Phase::Disarmed);
    assert!(out.contains(&Action::Notify(Notice::Disarmed)));
    assert!(out.contains(&Action::HandlePrograms(ProgramPhase::Disarm(
        DisarmAction::Close
    ))));
    assert!(!out.contains(&Action::ApplyBlock));

    // повторное подключение VPN снова взводит защиту
    let out = m.handle(&c, T0, Event::TunnelUp);
    assert!(out.contains(&Action::RequestCheck));
    m.handle(&c, T0, ok());
    assert_eq!(m.phase(), &Phase::Armed);
}

#[test]
fn graceful_stop_with_default_disarm_action_leaves_programs() {
    let c = with_program(cfg());
    let mut m = armed(&c);
    let out = m.handle(&c, T0, Event::TunnelStopped { graceful: true });
    assert!(!out.iter().any(|a| matches!(a, Action::HandlePrograms(_))));
}

#[test]
fn tunnel_crash_and_client_crash_trigger() {
    let c = cfg();
    let mut m = armed(&c);
    m.handle(&c, T0, Event::TunnelStopped { graceful: false });
    assert!(matches!(
        m.trigger().unwrap().reason,
        TriggerReason::TunnelCrashed
    ));

    let mut m = armed(&c);
    let out = m.handle(&c, T0, Event::ClientServiceStopped { crashed: false });
    assert_eq!(
        m.phase(),
        &Phase::Armed,
        "штатная остановка клиента — только журнал"
    );
    assert!(!out.contains(&Action::ApplyBlock));
    m.handle(&c, T0, Event::ClientServiceStopped { crashed: true });
    assert!(matches!(
        m.trigger().unwrap().reason,
        TriggerReason::ClientServiceCrashed
    ));
}

#[test]
fn route_bypass_depends_on_split_mode() {
    let c = cfg();
    let mut m = armed(&c);
    m.handle(&c, T0, Event::RouteBypassed);
    assert!(matches!(
        m.trigger().unwrap().reason,
        TriggerReason::RouteBypass
    ));

    let mut c2 = cfg();
    c2.tunnel.split_mode = SplitMode::OnlySelected;
    let mut m = armed(&c2);
    m.handle(&c2, T0, Event::RouteBypassed);
    assert_eq!(m.phase(), &Phase::Armed);
}

#[test]
fn route_bypass_ignored_when_disarmed() {
    let c = cfg();
    let (mut m, _) = Machine::restore(StateLoad::Missing, &c, T0);
    m.handle(&c, T0, Event::RouteBypassed);
    assert_eq!(m.phase(), &Phase::Disarmed);
}

#[test]
fn check_unavailable_after_threshold_then_restored() {
    let c = cfg();
    let mut m = armed(&c);
    m.handle(&c, T0 + 1, timeout());
    m.handle(&c, T0 + 2, timeout());
    assert_eq!(m.phase(), &Phase::Armed);
    let out = m.handle(&c, T0 + 3, timeout());
    assert_eq!(m.phase(), &Phase::CheckUnavailable);
    assert!(has_notice(&out, |n| matches!(
        n,
        Notice::CheckUnavailable {
            last: FailureKind::Timeout
        }
    )));
    assert!(
        !out.contains(&Action::ApplyBlock),
        "недоступность проверки — только уведомление"
    );

    let out = m.handle(&c, T0 + 4, ok());
    assert_eq!(m.phase(), &Phase::Armed);
    assert!(out.contains(&Action::Notify(Notice::CheckRestored)));
}

#[test]
fn check_unavailable_by_time_window() {
    let mut c = cfg();
    c.check.failure_threshold = 100;
    let mut m = armed(&c);
    m.handle(&c, T0, timeout());
    m.handle(&c, T0 + 59_000, timeout());
    assert_eq!(m.phase(), &Phase::Armed);
    m.handle(&c, T0 + 60_000, timeout());
    assert_eq!(m.phase(), &Phase::CheckUnavailable);
}

#[test]
fn leak_while_check_unavailable_still_triggers() {
    let c = cfg();
    let mut m = armed(&c);
    for i in 0..3 {
        m.handle(&c, T0 + i, timeout());
    }
    assert_eq!(m.phase(), &Phase::CheckUnavailable);
    m.handle(&c, T0 + 10, leak());
    assert!(matches!(m.phase(), Phase::Triggered { .. }));
}

#[test]
fn disarmed_unknown_server_refused_once() {
    let c = cfg();
    let (mut m, _) = Machine::restore(StateLoad::Missing, &c, T0);
    m.handle(&c, T0, Event::TunnelUp);
    let out = m.handle(&c, T0, leak());
    assert_eq!(m.phase(), &Phase::Disarmed, "без взвода не срабатываем");
    assert!(has_notice(&out, |n| matches!(n, Notice::ArmRefused { .. })));
    let out = m.handle(&c, T0 + 60_000, leak());
    assert!(!has_notice(&out, |n| matches!(
        n,
        Notice::ArmRefused { .. }
    )));
}

#[test]
fn restore_triggered_enforces_even_in_observe_mode() {
    let mut c = cfg();
    c.observe_only = true;
    let state = PersistentState {
        trigger: Some(TriggerRecord {
            at_unix_ms: T0,
            reason: TriggerReason::TunnelCrashed,
            observed_v4: None,
            observed_v6: None,
        }),
        ..Default::default()
    };
    let (m, out) = Machine::restore(StateLoad::Loaded(state), &c, T0);
    assert!(matches!(m.phase(), Phase::Triggered { .. }));
    assert!(out.contains(&Action::ApplyBlock));
    assert!(!out.contains(&Action::RequestCheck));
}

#[test]
fn restore_recovery_in_progress() {
    let c = cfg();
    let state = PersistentState {
        trigger: Some(TriggerRecord {
            at_unix_ms: T0,
            reason: TriggerReason::RouteBypass,
            observed_v4: None,
            observed_v6: None,
        }),
        recovery_in_progress: true,
        ..Default::default()
    };
    let (m, out) = Machine::restore(StateLoad::Loaded(state), &c, T0);
    assert!(matches!(m.phase(), Phase::Recovery { .. }));
    assert!(out.contains(&Action::ApplyBlock));
    assert!(out.contains(&Action::RequestCheck));
}

#[test]
fn corrupt_state_is_fail_closed() {
    let c = cfg();
    let (m, out) = Machine::restore(StateLoad::Corrupt("bad".into()), &c, T0);
    assert!(matches!(m.phase(), Phase::Triggered { .. }));
    assert!(matches!(
        m.trigger().unwrap().reason,
        TriggerReason::StateCorrupt
    ));
    assert!(out.contains(&Action::ApplyBlock));
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::Persist(s) if s.trigger.is_some()))
    );
}

#[test]
fn restore_pause() {
    let c = cfg();
    let state = PersistentState {
        pause: Some(PauseRecord {
            until_unix_ms: Some(T0 + 1000),
        }),
        ..Default::default()
    };
    let (mut m, out) = Machine::restore(StateLoad::Loaded(state), &c, T0);
    assert_eq!(
        m.phase(),
        &Phase::Paused {
            until_unix_ms: Some(T0 + 1000)
        }
    );
    assert!(!out.contains(&Action::RequestCheck));
    m.handle(&c, T0 + 500, Event::Tick);
    assert!(matches!(m.phase(), Phase::Paused { .. }));
    let out = m.handle(&c, T0 + 1000, Event::Tick);
    assert_eq!(m.phase(), &Phase::Disarmed);
    assert!(out.contains(&Action::Notify(Notice::Resumed)));
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::Persist(s) if s.pause.is_none()))
    );
}

#[test]
fn pause_rejected_when_triggered_and_indefinite_pause_needs_resume() {
    let c = cfg();
    let mut m = armed(&c);
    let out = m.handle(
        &c,
        T0,
        Event::Pause {
            until_unix_ms: None,
        },
    );
    assert_eq!(
        m.phase(),
        &Phase::Paused {
            until_unix_ms: None
        }
    );
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::Persist(s) if s.pause.is_some()))
    );
    m.handle(&c, T0 + 10_000_000, Event::Tick);
    assert!(matches!(m.phase(), Phase::Paused { .. }));
    m.handle(&c, T0, Event::Resume);
    assert_eq!(m.phase(), &Phase::Disarmed);

    let mut m = armed(&c);
    m.handle(&c, T0, leak());
    let out = m.handle(
        &c,
        T0,
        Event::Pause {
            until_unix_ms: None,
        },
    );
    assert!(out.contains(&Action::Reject(RejectReason::NotAllowedInPhase)));
    assert!(matches!(m.phase(), Phase::Triggered { .. }));
}

#[test]
fn recovery_accept_and_unblock() {
    let c = cfg();
    let mut m = armed(&c);
    m.handle(&c, T0, leak());
    m.handle(&c, T0, Event::BlockApplied { complete: true });

    // принять адрес без проверки в восстановлении нельзя
    let out = m.handle(
        &c,
        T0,
        Event::RecoveryDecision(RecoveryDecision::AcceptAndUnblock),
    );
    assert!(out.contains(&Action::Reject(RejectReason::NotAllowedInPhase)));

    let out = m.handle(&c, T0, Event::BeginRecovery);
    assert!(matches!(m.phase(), Phase::Recovery { .. }));
    assert!(out.contains(&Action::RequestCheck));
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::Persist(s) if s.recovery_in_progress))
    );
    assert!(
        !out.contains(&Action::RemoveBlock),
        "блокировка остаётся на время проверки"
    );

    let out = m.handle(
        &c,
        T0,
        Event::RecoveryDecision(RecoveryDecision::AcceptAndUnblock),
    );
    assert!(out.contains(&Action::Reject(RejectReason::NoRecoveryCheck)));

    let new_server = Event::CheckCompleted(CheckObservation {
        v4: Observation::seen(ip("192.0.2.200")),
        v6: Observation::failed(FailureKind::NotChecked),
    });
    let out = m.handle(&c, T0, new_server);
    assert!(has_notice(&out, |n| matches!(
        n,
        Notice::RecoveryCheck {
            acceptable: false,
            ..
        }
    )));

    let out = m.handle(
        &c,
        T0,
        Event::RecoveryDecision(RecoveryDecision::AcceptAndUnblock),
    );
    let a = pos(&out, |a| {
        *a == Action::AcceptAddresses {
            v4: Some(ip("192.0.2.200")),
            v6: None,
        }
    });
    let r = pos(&out, |a| *a == Action::RemoveBlock);
    assert!(a < r);
    assert!(out.iter().any(
        |a| matches!(a, Action::Persist(s) if s.trigger.is_none() && !s.recovery_in_progress)
    ));
    assert!(out.contains(&Action::RequestCheck));
    assert_eq!(m.phase(), &Phase::Disarmed);
    assert!(m.trigger().is_none());
}

#[test]
fn recovery_stay_blocked() {
    let c = cfg();
    let mut m = armed(&c);
    m.handle(&c, T0, leak());
    m.handle(&c, T0, Event::BeginRecovery);
    let out = m.handle(
        &c,
        T0,
        Event::RecoveryDecision(RecoveryDecision::StayBlocked),
    );
    assert!(matches!(m.phase(), Phase::Triggered { .. }));
    assert!(!out.contains(&Action::RemoveBlock));
    assert!(out.iter().any(
        |a| matches!(a, Action::Persist(s) if s.trigger.is_some() && !s.recovery_in_progress)
    ));
}

#[test]
fn strict_mode_blocks_during_verification() {
    let mut c = cfg();
    c.strict_mode = true;
    let (mut m, out) = Machine::restore(StateLoad::Missing, &c, T0);
    assert!(
        out.contains(&Action::ApplyStrictBlock),
        "до подтверждения сеть закрыта"
    );
    m.handle(&c, T0, Event::TunnelUp);
    let out = m.handle(&c, T0, ok());
    assert_eq!(m.phase(), &Phase::Armed);
    assert!(out.contains(&Action::RemoveStrictBlock));

    let out = m.handle(&c, T0, Event::NetworkChanged);
    assert!(out.contains(&Action::ApplyStrictBlock));
    assert!(out.contains(&Action::RequestCheck));
    let out = m.handle(&c, T0, ok());
    assert!(out.contains(&Action::RemoveStrictBlock));

    // смена адреса при временной блокировке: постоянная ставится раньше снятия временной
    m.handle(&c, T0, Event::NetworkChanged);
    let out = m.handle(&c, T0, leak());
    let b = pos(&out, |a| *a == Action::ApplyBlock);
    let s = pos(&out, |a| *a == Action::RemoveStrictBlock);
    assert!(b < s, "{out:#?}");
}

#[test]
fn strict_mode_keeps_network_closed_after_graceful_disarm() {
    let mut c = cfg();
    c.strict_mode = true;
    let (mut m, _) = Machine::restore(StateLoad::Missing, &c, T0);
    m.handle(&c, T0, Event::TunnelUp);
    m.handle(&c, T0, ok());
    let out = m.handle(&c, T0, Event::TunnelStopped { graceful: true });
    assert_eq!(m.phase(), &Phase::Disarmed);
    assert!(out.contains(&Action::ApplyStrictBlock));

    // пауза открывает сеть
    let out = m.handle(
        &c,
        T0,
        Event::Pause {
            until_unix_ms: Some(T0 + 900_000),
        },
    );
    assert!(out.contains(&Action::RemoveStrictBlock));
}

#[test]
fn strict_mode_off_in_observe_mode() {
    let mut c = cfg();
    c.strict_mode = true;
    c.observe_only = true;
    let (_, out) = Machine::restore(StateLoad::Missing, &c, T0);
    assert!(!out.contains(&Action::ApplyStrictBlock));
}

#[test]
fn unblock_with_strict_mode_applies_strict_before_removing_full() {
    let mut c = cfg();
    c.strict_mode = true;
    let (mut m, _) = Machine::restore(StateLoad::Missing, &c, T0);
    m.handle(&c, T0, Event::TunnelUp);
    m.handle(&c, T0, ok());
    m.handle(&c, T0, leak());
    m.handle(&c, T0, Event::BeginRecovery);
    let out = m.handle(&c, T0, Event::RecoveryDecision(RecoveryDecision::Unblock));
    let s = pos(&out, |a| *a == Action::ApplyStrictBlock);
    let r = pos(&out, |a| *a == Action::RemoveBlock);
    assert!(s < r, "{out:#?}");
}

#[test]
fn toggling_strict_off_removes_block() {
    let mut c = cfg();
    c.strict_mode = true;
    let (mut m, out) = Machine::restore(StateLoad::Missing, &c, T0);
    assert!(out.contains(&Action::ApplyStrictBlock));
    c.strict_mode = false;
    let out = m.handle(&c, T0, Event::ConfigChanged);
    assert!(out.contains(&Action::RemoveStrictBlock));
}

#[test]
fn ipv6_must_be_unavailable_triggers() {
    let mut c = cfg();
    c.ipv6.mode = FamilyMode::MustBeUnavailable;
    let mut m = armed(&c);
    m.handle(
        &c,
        T0,
        Event::CheckCompleted(CheckObservation {
            v4: Observation::seen(ip("198.51.100.7")),
            v6: Observation::seen(ip("2a01:4f8::1")),
        }),
    );
    assert!(matches!(
        m.trigger().unwrap().reason,
        TriggerReason::FamilyMustBeUnavailable { .. }
    ));
}

#[test]
fn phase_changes_are_journaled() {
    let c = cfg();
    let mut m = armed(&c);
    let out = m.handle(&c, T0, leak());
    assert!(matches!(
        &out[0],
        Action::Journal(nugget_core::journal::JournalEvent::PhaseChanged { from, to })
            if from == "armed" && to == "triggered"
    ));
}
