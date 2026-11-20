//! Только для отладочной сборки: снимки окна в разных состояниях и темах.
//!
//! `NUGGET_GUI_SNAPSHOT=<папка> nugget-gui` — подставляет демо-статус, по очереди
//! показывает страницы в светлой и тёмной теме, сохраняет PNG и закрывается.

use std::path::PathBuf;
use std::time::Duration;

use nugget_core::addr::Family;
use nugget_core::config::{ProgramAction, ProgramRule};
use nugget_core::machine::{BlockStatus, Phase, TunnelState};
use nugget_core::policy::TriggerReason;
use nugget_core::state::TriggerRecord;
use nugget_ipc::Status;
use slint::ComponentHandle;

use crate::{AppWindow, JournalView, Theme};

pub fn demo_status(phase: Phase) -> Box<Status> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    Box::new(Status {
        seq: 1,
        service_version: env!("CARGO_PKG_VERSION").into(),
        trigger: matches!(phase, Phase::Triggered { .. }).then(|| TriggerRecord {
            at_unix_ms: now,
            reason: TriggerReason::AddressNotAllowed {
                family: Family::V4,
                addr: "203.0.113.54".parse().unwrap(),
            },
            observed_v4: None,
            observed_v6: None,
        }),
        phase,
        tunnel: TunnelState::Up,
        observe_only: false,
        strict_mode: false,
        last_v4: Some("198.51.100.7".parse().unwrap()),
        last_v6: None,
        last_check_unix_ms: Some(now - 140_000),
        config_error: None,
        data_dir: PathBuf::from(r"C:\ProgramData\NuggetKillswitch"),
        notices: vec![],
        close_request: None,
    })
}

pub fn demo_programs() -> Vec<ProgramRule> {
    let rule = |path: &str, action, force| ProgramRule {
        path: path.into(),
        action,
        close_timeout_secs: 5,
        allow_force: force,
        include_children: false,
    };
    vec![
        rule(
            r"C:\Program Files\qBittorrent\qbittorrent.exe",
            ProgramAction::Close,
            true,
        ),
        rule(
            r"C:\Users\user\AppData\Roaming\Telegram Desktop\Telegram.exe",
            ProgramAction::CutNetwork,
            false,
        ),
    ]
}

pub fn demo_journal(ui: &AppWindow) {
    let e = |time: &str, title: &str, detail: &str, tone| JournalView {
        time: time.into(),
        title: title.into(),
        detail: detail.into(),
        tone,
    };
    ui.set_journal(
        std::rc::Rc::new(slint::VecModel::from(vec![
            e("14:05", "Защита взведена", "Было: защита снята", 1),
            e("14:04", "Туннель отключён", "Штатная остановка", 0),
            e(
                "12:31",
                "Защита сработала бы (наблюдение)",
                "Маршрут по умолчанию идёт мимо туннеля",
                2,
            ),
            e(
                "19 ноя 23:10",
                "Сработала защита",
                "Служба туннеля AmneziaVPN упала",
                3,
            ),
            e("19 ноя 23:10", "Сеть заблокирована", "", 3),
            e(
                "19 ноя 09:00",
                "Служба запущена",
                "Состояние: защита взведена",
                0,
            ),
        ]))
        .into(),
    );
}

type Step = Box<dyn Fn(&AppWindow)>;

pub fn run(ui: &AppWindow, dir: PathBuf, set_status: impl Fn(Box<Status>) + 'static) {
    let _ = std::fs::create_dir_all(&dir);
    let set_status = std::rc::Rc::new(set_status);
    let mut steps: Vec<(String, Step)> = Vec::new();
    for (theme, tname) in [(1, "light"), (2, "dark")] {
        let s = set_status.clone();
        steps.push((
            format!("{tname}-status-armed"),
            Box::new(move |ui: &AppWindow| {
                ui.global::<Theme>().set_mode(theme);
                ui.set_dialog(0);
                ui.set_page(0);
                s(demo_status(Phase::Armed));
            }),
        ));
        let s = set_status.clone();
        steps.push((
            format!("{tname}-status-triggered"),
            Box::new(move |ui: &AppWindow| {
                ui.set_page(0);
                s(demo_status(Phase::Triggered {
                    block: BlockStatus::Complete,
                }));
            }),
        ));
        steps.push((
            format!("{tname}-recover-dialog"),
            Box::new(|ui: &AppWindow| {
                ui.set_recover_text("198.51.100.7".into());
                ui.set_recover_acceptable(true);
                ui.set_recover_step(2);
                ui.set_dialog(2);
            }),
        ));
        steps.push((
            format!("{tname}-programs"),
            Box::new(|ui: &AppWindow| {
                ui.set_dialog(0);
                ui.set_page(1);
            }),
        ));
        steps.push((
            format!("{tname}-journal"),
            Box::new(|ui: &AppWindow| {
                demo_journal(ui);
                ui.set_page(2);
            }),
        ));
        steps.push((
            format!("{tname}-settings"),
            Box::new(|ui: &AppWindow| ui.set_page(3)),
        ));
        // Высокий кадр — чтобы увидеть нижние карточки, включая «О программе».
        steps.push((
            format!("{tname}-settings-full"),
            Box::new(|ui: &AppWindow| {
                ui.window().set_size(slint::LogicalSize::new(960.0, 1100.0));
            }),
        ));
        steps.push((
            format!("{tname}-reset"),
            Box::new(|ui: &AppWindow| {
                ui.window().set_size(slint::LogicalSize::new(960.0, 640.0));
            }),
        ));
    }
    next(ui.as_weak(), std::rc::Rc::new(steps), 0, dir);
}

fn next(
    weak: slint::Weak<AppWindow>,
    steps: std::rc::Rc<Vec<(String, Step)>>,
    i: usize,
    dir: PathBuf,
) {
    let Some(ui) = weak.upgrade() else { return };
    if i >= steps.len() {
        let _ = slint::quit_event_loop();
        return;
    }
    (steps[i].1)(&ui);
    slint::Timer::single_shot(Duration::from_millis(1200), move || {
        if let Some(ui) = weak.upgrade() {
            let path = dir.join(format!("{}.png", steps[i].0));
            let r = ui
                .window()
                .take_snapshot()
                .map_err(|e| e.to_string())
                .and_then(|buf| {
                    crate::png::write_png(&path, buf.width(), buf.height(), buf.as_bytes())
                        .map_err(|e| e.to_string())
                });
            if let Err(e) = r {
                let _ = std::fs::write(path.with_extension("err.txt"), e);
            }
        }
        next(weak, steps, i + 1, dir);
    });
}
