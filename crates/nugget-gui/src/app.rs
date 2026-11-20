//! Связь интерфейса со службой.
//!
//! Окно работает без повышенных прав и только показывает состояние. Действия,
//! меняющие защиту, требуют прав администратора: окно перезапускает себя через UAC
//! (с той же страницей и действием), и дальше всё выполняется в повышенном окне —
//! один запрос UAC на сеанс работы. Конфиг пишет только повышенное окно; обычное
//! не передаёт ему никаких файлов.
//!
//! Состояние живёт в потоке UI (`thread_local`). Фоновые потоки возвращают результаты
//! через `slint::invoke_from_event_loop`. Во время модальных вызовов (выбор файла)
//! состояние не заимствуется.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nugget_core::config::{Config, LoadError, ProgramAction};
use nugget_core::machine::{Phase, RecoveryDecision};
use nugget_ipc::client::{Endpoint, exchange, wait_recovery_check};
use nugget_ipc::text::{address_text, capitalize};
use nugget_ipc::{ErrorCode, Request, Response, Status};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::view::{self, Edits};
use crate::win;
use crate::{AppWindow, JournalView, ProgramView, StatusView, Theme};

pub const INSTANCE_NAME: &str = "NuggetKillswitchGui";

pub struct Options {
    pub endpoint: Endpoint,
    pub page: i32,
    pub action: Option<String>,
    pub pos: Option<(i32, i32)>,
    pub size: Option<(u32, u32)>,
}

struct App {
    ui: AppWindow,
    endpoint: Endpoint,
    elevated: bool,
    status: Option<Box<Status>>,
    error: Option<String>,
    tone: i32,
    turn: i32,
    config: Option<Config>,
    config_error: Option<String>,
    seen_config_error: Option<Option<String>>,
    edits: Edits,
    snack: u64,
    busy_gen: u64,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|a| a.try_borrow_mut().ok()?.as_mut().map(f))
}

/// Выполнить в потоке UI с доступом к состоянию.
fn post(f: impl FnOnce(&mut App) + Send + 'static) {
    let _ = slint::invoke_from_event_loop(move || {
        with_app(f);
    });
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn data_dir(status: Option<&Status>) -> PathBuf {
    status.map(|s| s.data_dir.clone()).unwrap_or_else(|| {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("NuggetKillswitch")
    })
}

fn hwnd(ui: &AppWindow) -> windows_sys::Win32::Foundation::HWND {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match ui
        .window()
        .window_handle()
        .window_handle()
        .map(|h| h.as_raw())
    {
        Ok(RawWindowHandle::Win32(h)) => h.hwnd.get() as _,
        _ => std::ptr::null_mut(),
    }
}

fn describe(code: ErrorCode, message: &str) -> String {
    match code {
        ErrorCode::AccessDenied => format!("Доступ запрещён: {message}"),
        _ => capitalize(message),
    }
}

fn send(endpoint: &Endpoint, req: Request) -> Result<(), String> {
    match endpoint.request(req)? {
        Response::Ok | Response::Status { .. } => Ok(()),
        Response::Error { code, message } => Err(describe(code, &message)),
    }
}

pub fn run(opts: Options, instance: win::Instance) -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;
    let elevated = win::is_elevated();

    let theme = ui.global::<Theme>();
    theme.set_mode(win::load_theme());
    if !win::is_windows_11() {
        theme.set_font_text("Segoe UI".into());
        theme.set_font_display("Segoe UI".into());
    }
    ui.set_elevated(elevated);
    ui.set_page(opts.page.clamp(0, 3));
    ui.set_version(env!("CARGO_PKG_VERSION").into());
    if let Some((w, h)) = opts.size {
        ui.window().set_size(slint::PhysicalSize::new(w, h));
    }
    if let Some((x, y)) = opts.pos {
        ui.window().set_position(slint::PhysicalPosition::new(x, y));
    }

    wire(&ui);

    let app = App {
        ui: ui.clone_strong(),
        endpoint: opts.endpoint.clone(),
        elevated,
        status: None,
        error: None,
        tone: 0,
        turn: 0,
        config: None,
        config_error: None,
        seen_config_error: None,
        edits: Edits::default(),
        snack: 0,
        busy_gen: 0,
    };
    APP.with(|a| *a.borrow_mut() = Some(app));
    with_app(|app| {
        app.reload_config();
        app.render_status();
    });

    #[cfg(debug_assertions)]
    let snapshot_dir = std::env::var_os("NUGGET_GUI_SNAPSHOT").map(PathBuf::from);
    #[cfg(not(debug_assertions))]
    let snapshot_dir: Option<PathBuf> = None;

    // Подписка на статус службы.
    if snapshot_dir.is_none() {
        let endpoint = opts.endpoint.clone();
        std::thread::spawn(move || subscribe(endpoint));
    }

    // Второй запуск окна выводит это окно на передний план.
    instance.listen(|| {
        let _ = slint::invoke_from_event_loop(|| {
            with_app(|app| {
                let _ = app.ui.show();
                win::bring_to_front(hwnd(&app.ui));
            });
        });
    });

    // «Проверено N мин назад» стареет — обновляем раз в 30 секунд.
    let tick = slint::Timer::default();
    tick.start(slint::TimerMode::Repeated, Duration::from_secs(30), || {
        with_app(|app| app.render_status());
    });

    ui.show()?;
    win::set_window_icon(hwnd(&ui));
    apply_title_bar(&ui, ui.get_dark_mode());
    #[cfg(debug_assertions)]
    if let Some(dir) = snapshot_dir {
        with_app(|app| {
            let cfg = Config {
                programs: crate::snapshot::demo_programs(),
                ..Config::default()
            };
            app.elevated = true;
            app.ui.set_elevated(true);
            app.edits = Edits::from_config(&cfg);
            app.config = Some(cfg);
            app.config_error = None;
            app.seen_config_error = Some(None);
            app.render_edits();
        });
        crate::snapshot::run(&ui, dir, |s| {
            with_app(|app| app.on_status(Ok(s)));
        });
    }
    if let Some(action) = opts.action {
        // после показа окна: диалоги должны появиться поверх него
        slint::Timer::single_shot(Duration::from_millis(250), move || {
            with_app(|app| app.action(&action));
        });
    }
    slint::run_event_loop()?;
    drop(tick);
    APP.with(|a| a.borrow_mut().take());
    Ok(())
}

fn apply_title_bar(ui: &AppWindow, dark: bool) {
    let (caption, text) = if dark {
        ((0x0e, 0x15, 0x14), (0xdd, 0xe4, 0xe3))
    } else {
        ((0xf4, 0xfb, 0xfa), (0x16, 0x1d, 0x1d))
    };
    win::style_title_bar(hwnd(ui), dark, caption, text);
}

fn wire(ui: &AppWindow) {
    ui.on_action(|a| {
        with_app(|app| app.action(&a));
    });
    ui.on_page_changed(|p| {
        if p == 2 {
            with_app(|app| app.load_journal());
        }
    });
    ui.on_unlock(|page| {
        with_app(|app| app.relaunch_elevated(page, None));
    });
    ui.on_dialog_dismiss(|| {
        with_app(|app| app.ui.set_dialog(0));
    });
    ui.on_accept_confirm(|| {
        with_app(|app| app.accept_confirm());
    });
    ui.on_recover_check(|| {
        with_app(|app| app.recover_check());
    });
    ui.on_recover_decide(|i| {
        let d = match i {
            0 => RecoveryDecision::Unblock,
            1 => RecoveryDecision::AcceptAndUnblock,
            _ => RecoveryDecision::StayBlocked,
        };
        with_app(|app| app.recover_decide(d));
    });
    let weak = ui.as_weak();
    ui.on_program_add(move || {
        let Some(ui) = weak.upgrade() else { return };
        // Модальный диалог прокачивает сообщения — состояние в это время не заимствуем.
        let Some(path) = win::pick_exe(hwnd(&ui)) else {
            return;
        };
        with_app(|app| {
            if app.edits.add_program(&path) {
                app.render_edits();
            } else {
                app.snackbar("Эта программа уже в списке", false);
            }
        });
    });
    ui.on_program_remove(|i| {
        with_app(|app| {
            let i = i as usize;
            if i < app.edits.programs.len() {
                app.edits.programs.remove(i);
                app.render_edits();
            }
        });
    });
    ui.on_program_set_close(|i, close| {
        with_app(|app| {
            if let Some(p) = app.edits.programs.get_mut(i as usize) {
                p.action = if close {
                    ProgramAction::Close
                } else {
                    ProgramAction::CutNetwork
                };
                app.render_edits();
            }
        });
    });
    ui.on_program_set_force(|i, force| {
        with_app(|app| {
            if let Some(p) = app.edits.programs.get_mut(i as usize) {
                p.allow_force = force;
                app.render_edits();
            }
        });
    });
    ui.on_set_on_disarm(|i| {
        with_app(|app| {
            app.edits.on_disarm = view::disarm_from_index(i);
            app.render_edits();
        });
    });
    ui.on_set_allow(|key, v| {
        with_app(|app| {
            match key.as_str() {
                "lan" => app.edits.allow_lan = v,
                "radmin" => app.edits.allow_radmin = v,
                "dns" => app.edits.allow_dns = v,
                _ => {}
            }
            app.render_edits();
        });
    });
    ui.on_config_save(|| {
        with_app(|app| app.save_config());
    });
    ui.on_config_revert(|| {
        with_app(|app| {
            app.edits = Edits::from_config(&app.config.clone().unwrap_or_default());
            app.render_edits();
        });
    });
    ui.on_open_config(|| {
        with_app(|app| app.action("config"));
    });
    ui.on_open_log_folder(|| {
        with_app(|app| {
            let dir = data_dir(app.status.as_deref()).join("log");
            if let Err(e) = std::process::Command::new("explorer.exe").arg(&dir).spawn() {
                app.snackbar(&format!("Не удалось открыть {}: {e}", dir.display()), true);
            }
        });
    });
    ui.on_journal_refresh(|| {
        with_app(|app| app.load_journal());
    });
    ui.on_theme_changed(win::save_theme);
    let weak = ui.as_weak();
    ui.on_dark_changed(move |dark| {
        if let Some(ui) = weak.upgrade() {
            apply_title_bar(&ui, dark);
        }
    });
}

impl App {
    fn snackbar(&mut self, text: &str, error: bool) {
        self.snack += 1;
        let id = self.snack;
        self.ui.set_snackbar_text(text.into());
        self.ui.set_snackbar_error(error);
        self.ui.set_snackbar_shown(true);
        slint::Timer::single_shot(Duration::from_secs(if error { 7 } else { 4 }), move || {
            with_app(|app| {
                if app.snack == id {
                    app.ui.set_snackbar_shown(false);
                }
            });
        });
    }

    fn set_busy(&mut self, busy: bool) {
        self.busy_gen += 1;
        self.ui.set_busy(busy);
        if busy {
            // если служба не ответит новым статусом — снимаем индикатор сами
            let id = self.busy_gen;
            slint::Timer::single_shot(Duration::from_secs(15), move || {
                with_app(|app| {
                    if app.busy_gen == id {
                        app.ui.set_busy(false);
                    }
                });
            });
        }
    }

    fn render_status(&mut self) {
        let m = view::status_model(
            self.status.as_deref(),
            self.error.as_deref(),
            now_ms(),
            &win::tz_offset,
        );
        if m.tone != self.tone {
            self.tone = m.tone;
            self.turn += 1;
            self.ui.set_turn(self.turn);
        }
        self.ui.set_status(StatusView {
            connected: m.connected,
            tone: m.tone,
            title: m.title.into(),
            subtitle: m.subtitle.into(),
            address: m.address.into(),
            tunnel: m.tunnel.into(),
            checked: m.checked.into(),
            observe: m.observe,
            strict: m.strict,
            paused: m.paused,
            blocked: m.blocked,
            primary: m.primary,
            config_error: m.config_error.into(),
        });
        self.ui.set_service_version(
            self.status
                .as_ref()
                .map(|s| s.service_version.clone())
                .unwrap_or_default()
                .into(),
        );
    }

    fn on_status(&mut self, status: Result<Box<Status>, String>) {
        match status {
            Ok(s) => {
                let cfg_err = Some(s.config_error.clone());
                self.status = Some(s);
                self.error = None;
                self.set_busy(false);
                // Служба перечитала конфиг (или сама его изменила) — обновим, если нет своих правок.
                if self.seen_config_error != cfg_err {
                    self.seen_config_error = cfg_err;
                    if !self.dirty() {
                        self.reload_config();
                    }
                }
                if self.ui.get_page() == 2 {
                    self.load_journal();
                }
            }
            Err(e) => {
                self.status = None;
                self.error = Some(e);
            }
        }
        self.render_status();
    }

    // --- действия ---

    fn action(&mut self, a: &str) {
        if a == "check" {
            self.check_now();
            return;
        }
        if !self.elevated {
            let page = self.ui.get_page();
            self.relaunch_elevated(page, Some(a));
            return;
        }
        let req = match a {
            "pause:15" => Some((
                Request::Pause { minutes: Some(15) },
                "Защита на паузе 15 минут",
            )),
            "pause:60" => Some((
                Request::Pause { minutes: Some(60) },
                "Защита на паузе 1 час",
            )),
            "pause:inf" => Some((
                Request::Pause { minutes: None },
                "Защита на паузе до возобновления",
            )),
            "resume" => Some((Request::Resume, "Защита возобновлена")),
            "observe:on" => Some((
                Request::SetObserveOnly { enabled: true },
                "Режим наблюдения: сеть не блокируется",
            )),
            "observe:off" => Some((
                Request::SetObserveOnly { enabled: false },
                "Режим защиты включён",
            )),
            "strict:on" => Some((
                Request::SetStrictMode { enabled: true },
                "Строгий режим включён",
            )),
            "strict:off" => Some((
                Request::SetStrictMode { enabled: false },
                "Строгий режим выключен",
            )),
            _ => None,
        };
        if let Some((req, done)) = req {
            self.request(req, done);
            return;
        }
        match a {
            "accept" => self.open_accept(),
            "recover" => self.open_recover(),
            "config" => self.edit_config_file(),
            _ => {}
        }
    }

    /// Запрос службе в фоне; итог — во всплывающем сообщении.
    fn request(&mut self, req: Request, done: &'static str) {
        let endpoint = self.endpoint.clone();
        std::thread::spawn(move || {
            let r = send(&endpoint, req);
            post(move |app| match r {
                Ok(()) => app.snackbar(done, false),
                Err(e) => app.snackbar(&e, true),
            });
        });
    }

    fn check_now(&mut self) {
        self.set_busy(true);
        let endpoint = self.endpoint.clone();
        std::thread::spawn(move || {
            let r = endpoint.request(Request::CheckNow);
            post(move |app| match r {
                Ok(Response::Error { code, message }) => {
                    app.set_busy(false);
                    app.snackbar(&describe(code, &message), code != ErrorCode::NotImplemented);
                }
                Ok(_) => {}
                Err(e) => {
                    app.set_busy(false);
                    app.snackbar(&capitalize(&e), true);
                }
            });
        });
    }

    fn relaunch_elevated(&mut self, page: i32, action: Option<&str>) {
        if self.elevated {
            return;
        }
        let w = self.ui.window();
        let pos = w.position();
        let size = w.size();
        let mut params = format!(
            "--elevated --page {page} --pos {},{} --size {},{}",
            pos.x, pos.y, size.width, size.height
        );
        if let Some(a) = action {
            params.push_str(&format!(" --action {a}"));
        }
        if self.endpoint.dev {
            params.push_str(&format!(" --pipe {}", win::quote(&self.endpoint.pipe)));
        }
        match win::run_elevated(&params) {
            Ok(true) => {
                let _ = slint::quit_event_loop();
            }
            Ok(false) => {} // UAC отменён — остаёмся как есть
            Err(e) => self.snackbar(
                &format!("Не удалось запросить права администратора: {e}"),
                true,
            ),
        }
    }

    fn open_accept(&mut self) {
        let Some(addr) = self.status.as_deref().and_then(address_text) else {
            self.snackbar(
                "Служба ещё не получила внешний адрес. Нажмите «Проверить» и повторите",
                true,
            );
            return;
        };
        self.ui.set_dialog_address(addr.into());
        self.ui.set_dialog(1);
    }

    fn accept_confirm(&mut self) {
        self.ui.set_dialog(0);
        self.request(
            Request::AcceptCurrentAddress,
            "Адрес добавлен в разрешённые",
        );
    }

    fn open_recover(&mut self) {
        let blocked = self
            .status
            .as_ref()
            .is_some_and(|s| matches!(s.phase, Phase::Triggered { .. } | Phase::Recovery { .. }));
        if !blocked {
            self.snackbar("Блокировки нет — восстанавливать нечего", false);
            return;
        }
        self.ui.set_recover_step(0);
        self.ui.set_dialog(2);
    }

    /// Мастер восстановления: блокировка остаётся, служба проверяет адрес, решение — за пользователем.
    fn recover_check(&mut self) {
        self.ui.set_recover_step(1);
        let endpoint = self.endpoint.clone();
        std::thread::spawn(move || {
            let r = (|| {
                let start_id = match endpoint.request(Request::GetStatus)? {
                    Response::Status { status } => {
                        status.notices.iter().map(|n| n.id).max().unwrap_or(0)
                    }
                    _ => 0,
                };
                match endpoint.request(Request::BeginRecovery)? {
                    Response::Ok | Response::Status { .. } => {}
                    // уже в режиме восстановления — просим только новую проверку
                    Response::Error {
                        code: ErrorCode::Rejected,
                        ..
                    } => send(&endpoint, Request::CheckNow)?,
                    Response::Error { code, message } => return Err(describe(code, &message)),
                }
                wait_recovery_check(&endpoint, start_id, Duration::from_secs(60))
            })();
            post(move |app| match r {
                Ok(Some((obs, acceptable))) => {
                    let mut parts = Vec::new();
                    if let Some(a) = obs.v4.addr() {
                        parts.push(a.to_string());
                    }
                    if let Some(a) = obs.v6.addr() {
                        parts.push(a.to_string());
                    }
                    let text = if parts.is_empty() {
                        "Адрес не получен".to_owned()
                    } else {
                        parts.join("\n")
                    };
                    app.ui.set_recover_text(SharedString::from(text));
                    app.ui.set_recover_acceptable(acceptable);
                    app.ui.set_recover_step(2);
                }
                Ok(None) => app.ui.set_recover_step(3),
                Err(e) => {
                    app.ui.set_dialog(0);
                    app.snackbar(&e, true);
                }
            });
        });
    }

    fn recover_decide(&mut self, decision: RecoveryDecision) {
        self.ui.set_recover_step(4);
        let endpoint = self.endpoint.clone();
        std::thread::spawn(move || {
            let r = send(&endpoint, Request::RecoveryDecision { decision });
            post(move |app| {
                app.ui.set_dialog(0);
                match r {
                    Ok(()) if decision == RecoveryDecision::StayBlocked => {
                        app.snackbar("Сеть остаётся заблокированной", false)
                    }
                    Ok(()) => app.snackbar(
                        "Блокировка снята. Защита взведётся, когда служба подтвердит туннель и адрес",
                        false,
                    ),
                    Err(e) => app.snackbar(&e, true),
                }
            });
        });
    }

    // --- конфиг ---

    fn config_path(&self) -> PathBuf {
        data_dir(self.status.as_deref()).join("config.json")
    }

    fn dirty(&self) -> bool {
        self.config
            .as_ref()
            .is_some_and(|c| self.edits != Edits::from_config(c))
    }

    fn reload_config(&mut self) {
        match load_config(&self.config_path()) {
            Ok(c) => {
                self.edits = Edits::from_config(&c);
                self.config = Some(c);
                self.config_error = None;
            }
            Err(e) => {
                self.config = None;
                self.config_error = Some(e);
                self.edits = Edits::default();
            }
        }
        self.render_edits();
    }

    fn render_edits(&mut self) {
        let e = &self.edits;
        let programs: Vec<ProgramView> = e
            .programs
            .iter()
            .map(|p| ProgramView {
                name: view::program_name(&p.path).into(),
                path: p.path.clone().into(),
                close: p.action == ProgramAction::Close,
                force: p.allow_force,
            })
            .collect();
        let model = self.ui.get_programs();
        // тот же размер — обновляем строки на месте, чтобы не пересоздавать элементы и анимации
        match model.as_any().downcast_ref::<VecModel<ProgramView>>() {
            Some(vm) if vm.row_count() == programs.len() => {
                for (i, p) in programs.into_iter().enumerate() {
                    if vm.row_data(i).as_ref() != Some(&p) {
                        vm.set_row_data(i, p);
                    }
                }
            }
            _ => self.ui.set_programs(ModelRc::new(VecModel::from(programs))),
        }
        self.ui.set_on_disarm(view::disarm_index(e.on_disarm));
        self.ui.set_allow_lan(e.allow_lan);
        self.ui.set_allow_radmin(e.allow_radmin);
        self.ui.set_allow_dns(e.allow_dns);
        self.ui
            .set_config_load_error(self.config_error.clone().unwrap_or_default().into());
        self.ui
            .set_config_editable(self.elevated && self.config.is_some());
        let dirty = self.dirty();
        self.ui.set_config_dirty(dirty);
    }

    fn save_config(&mut self) {
        if !self.elevated {
            return;
        }
        self.ui.set_saving(true);
        let edits = self.edits.clone();
        let path = self.config_path();
        let endpoint = self.endpoint.clone();
        std::thread::spawn(move || {
            // Служба могла изменить файл (например, добавить адрес) — правки ложатся на свежую версию.
            let r = load_config(&path)
                .and_then(|fresh| edits.apply(fresh))
                .and_then(|cfg| {
                    cfg.save(&path)
                        .map_err(|e| format!("Не удалось записать {}: {e}", path.display()))
                })
                .and_then(|()| send(&endpoint, Request::ReloadConfig));
            post(move |app| {
                app.ui.set_saving(false);
                match r {
                    Ok(()) => {
                        app.reload_config();
                        app.snackbar("Настройки сохранены и применены", false);
                    }
                    Err(e) => app.snackbar(&e, true),
                }
            });
        });
    }

    /// config.json в Блокноте; после закрытия служба перечитывает настройки.
    fn edit_config_file(&mut self) {
        let path = self.config_path();
        let endpoint = self.endpoint.clone();
        std::thread::spawn(move || {
            let r = std::process::Command::new("notepad.exe")
                .arg(&path)
                .status()
                .map_err(|e| format!("Не удалось открыть Блокнот: {e}"))
                .and_then(|_| send(&endpoint, Request::ReloadConfig));
            post(move |app| {
                match r {
                    Ok(()) => app.snackbar("Настройки применены", false),
                    Err(e) => app.snackbar(
                        &format!("Служба не приняла конфиг и работает с прежним: {e}"),
                        true,
                    ),
                }
                if !app.dirty() {
                    app.reload_config();
                }
            });
        });
    }

    // --- журнал ---

    fn load_journal(&mut self) {
        let dir = data_dir(self.status.as_deref()).join("log");
        let now = now_ms();
        let items: Vec<JournalView> = view::read_journal(&dir)
            .into_iter()
            .map(|e| JournalView {
                time: view::journal_time(e.ts, now, &win::tz_offset).into(),
                title: e.title.into(),
                detail: e.detail.into(),
                tone: e.tone,
            })
            .collect();
        self.ui.set_journal(Rc::new(VecModel::from(items)).into());
    }
}

/// Нет файла — значения по умолчанию (так работает и служба).
fn load_config(path: &Path) -> Result<Config, String> {
    match Config::load(path) {
        Ok(c) => Ok(c),
        Err(LoadError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(capitalize(&e.to_string())),
    }
}

/// Поток подписки: длинный опрос статуса, при обрыве — переподключение (1 → 30 с).
fn subscribe(endpoint: Endpoint) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let error = match endpoint.connect(5000) {
            Ok(mut stream) => {
                let mut after: Option<u64> = None;
                loop {
                    let req = match after {
                        None => Request::GetStatus,
                        Some(seq) => Request::WaitStatus { after_seq: seq },
                    };
                    match exchange(&mut stream, req) {
                        Ok(Response::Status { status }) => {
                            backoff = Duration::from_secs(1);
                            after = Some(status.seq);
                            if slint::invoke_from_event_loop(move || {
                                with_app(|app| app.on_status(Ok(status)));
                            })
                            .is_err()
                            {
                                return; // цикл событий завершён
                            }
                        }
                        Ok(Response::Error { message, .. }) => break message,
                        Ok(Response::Ok) => break "неожиданный ответ службы".to_owned(),
                        Err(e) => break e,
                    }
                }
            }
            Err(e) => e,
        };
        if slint::invoke_from_event_loop(move || {
            with_app(|app| app.on_status(Err(error)));
        })
        .is_err()
        {
            return;
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}
