//! Иконка в трее, контекстное меню и уведомления.
//!
//! Поток UI спит в `GetMessageW`. Поток подписки спит в чтении из канала
//! (длинный опрос службы) и передаёт статус в окно через `PostMessageW`.
//! Правило реентерабельности: состояние приложения не удерживается во время
//! модальных вызовов (меню, окна сообщений, UAC) — они прокачивают сообщения.

use std::cell::RefCell;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use nugget_core::machine::Phase;
use nugget_ipc::{ErrorCode, Request, Response, Status};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIIF_WARNING,
    NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NIN_BALLOONUSERCLICK, NIN_SELECT,
    NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CW_USEDEFAULT, ChangeWindowMessageFilterEx, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMenuItemCount,
    GetMessageW, HMENU, MENUITEMINFOW, MF_CHECKED, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING,
    MFT_RADIOCHECK, MIIM_BITMAP, MIIM_FTYPE, MSG, MSGFLT_ALLOW, PostMessageW, PostQuitMessage,
    RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, SetMenuDefaultItem,
    SetMenuItemInfoW, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu,
    TranslateMessage, WM_APP, WM_CONTEXTMENU, WM_DESTROY, WM_NULL, WNDCLASSW,
};

use crate::admin::{AdminCommand, launch_elevated};
use crate::autostart;
use crate::client::{Endpoint, exchange};
use crate::icons::Icons;
use crate::text::{self, Level};
use crate::win::{error_box, fill, info_box, shell_execute, wide};

const WM_TRAY: u32 = WM_APP + 1;
const WM_STATUS: u32 = WM_APP + 2;
const ICON_ID: u32 = 1;
/// NIN_SELECT | NINF_KEY — выбор иконки с клавиатуры (в windows-sys нет константы).
const NIN_KEYSELECT: u32 = NIN_SELECT | 0x1;

static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

// Команды меню.
const ID_CHECK: usize = 10;
const ID_PAUSE_15: usize = 20;
const ID_PAUSE_60: usize = 21;
const ID_PAUSE_INF: usize = 22;
const ID_RESUME: usize = 23;
const ID_MODE_PROTECT: usize = 30;
const ID_MODE_OBSERVE: usize = 31;
const ID_STRICT: usize = 32;
const ID_JOURNAL: usize = 40;
const ID_SETTINGS: usize = 41;
const ID_AUTOSTART: usize = 42;
const ID_EXIT: usize = 50;
const ID_RECOVER: usize = 60;
const ID_ACCEPT: usize = 61;
const ID_INFO: usize = 90; // неактивные строки статуса
const ID_OPEN: usize = 5;

enum Update {
    Connected(Box<Status>),
    Disconnected(String),
}

struct App {
    hwnd: HWND,
    icons: Icons,
    endpoint: Endpoint,
    status: Option<Status>,
    last_notice_id: Option<u64>,
    disconnect_reason: Option<String>,
    /// Последняя обработанная просьба службы закрыть окна программ.
    last_close_id: Option<u64>,
}

/// Что сделать после выбора пункта меню — вне заимствования состояния.
enum Effect {
    None,
    OpenWindow,
    Admin(AdminCommand),
    CheckNow,
    OpenFolder(std::path::PathBuf),
    ToggleAutostart,
    Exit,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

fn with_app<R>(f: impl FnOnce(&mut App) -> R) -> Option<R> {
    APP.with(|a| a.try_borrow_mut().ok().and_then(|mut g| g.as_mut().map(f)))
}

pub fn run(endpoint: Endpoint) -> Result<(), String> {
    unsafe {
        let hinstance = GetModuleHandleW(null());
        let class = wide("NuggetKillswitchTray");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinstance,
            lpszClassName: class.as_ptr(),
            ..std::mem::zeroed()
        };
        if RegisterClassW(&wc) == 0 {
            return Err(format!(
                "окно не зарегистрировано: {}",
                std::io::Error::last_os_error()
            ));
        }
        // Обычное скрытое окно, а не HWND_MESSAGE: иначе не придёт широковещательное TaskbarCreated.
        let title = wide(text::APP);
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            0,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );
        if hwnd.is_null() {
            return Err(format!(
                "окно не создано: {}",
                std::io::Error::last_os_error()
            ));
        }

        let tc = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        TASKBAR_CREATED.store(tc, Ordering::Relaxed);
        // Нужно, если трей всё же запущен с повышенными правами (UIPI отбросит сообщение Проводника).
        ChangeWindowMessageFilterEx(hwnd, tc, MSGFLT_ALLOW, null_mut());

        APP.with(|a| {
            *a.borrow_mut() = Some(App {
                hwnd,
                icons: Icons::new(),
                endpoint: endpoint.clone(),
                status: None,
                last_notice_id: None,
                disconnect_reason: None,
                last_close_id: None,
            })
        });
        with_app(|app| app.add_icon());

        let hwnd_raw = hwnd as isize;
        std::thread::Builder::new()
            .name("subscription".into())
            .stack_size(128 * 1024)
            .spawn(move || subscribe(hwnd_raw, endpoint))
            .map_err(|e| e.to_string())?;

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        APP.with(|a| a.borrow_mut().take());
    }
    Ok(())
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            let event = (lparam as u32) & 0xFFFF;
            if event == WM_CONTEXTMENU {
                show_menu(hwnd);
            } else if event == NIN_SELECT || event == NIN_KEYSELECT {
                // Щелчок по иконке открывает окно; без окна (старая установка) — меню.
                if gui_exe().is_some() {
                    run_effect(hwnd, Effect::OpenWindow);
                } else {
                    show_menu(hwnd);
                }
            } else if event == NIN_BALLOONUSERCLICK && gui_exe().is_some() {
                run_effect(hwnd, Effect::OpenWindow);
            }
            0
        }
        WM_STATUS => {
            let update = unsafe { Box::from_raw(lparam as *mut Update) };
            with_app(|app| app.on_update(*update));
            0
        }
        WM_DESTROY => {
            with_app(|app| app.remove_icon());
            unsafe { PostQuitMessage(0) };
            0
        }
        m if m != 0 && m == TASKBAR_CREATED.load(Ordering::Relaxed) => {
            with_app(|app| app.add_icon());
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

impl App {
    fn base_nid(&self) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = ICON_ID;
        nid
    }

    fn add_icon(&mut self) {
        let mut nid = self.base_nid();
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        nid.uCallbackMessage = WM_TRAY;
        nid.hIcon = self.icons.get(text::icon_kind(self.status.as_ref()));
        fill(&mut nid.szTip, &text::tooltip(self.status.as_ref()));
        unsafe {
            Shell_NotifyIconW(NIM_ADD, &nid);
            nid.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            Shell_NotifyIconW(NIM_SETVERSION, &nid);
        }
    }

    fn remove_icon(&mut self) {
        let nid = self.base_nid();
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }

    fn refresh_icon(&mut self) {
        let mut nid = self.base_nid();
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        nid.hIcon = self.icons.get(text::icon_kind(self.status.as_ref()));
        fill(&mut nid.szTip, &text::tooltip(self.status.as_ref()));
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn balloon(&mut self, title: &str, body: &str, level: Level) {
        let mut nid = self.base_nid();
        nid.uFlags = NIF_INFO;
        fill(&mut nid.szInfoTitle, title);
        fill(&mut nid.szInfo, body);
        nid.dwInfoFlags = match level {
            Level::Info => NIIF_INFO,
            Level::Warning => NIIF_WARNING,
            Level::Error => NIIF_ERROR,
        };
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn on_update(&mut self, update: Update) {
        match update {
            Update::Connected(status) => {
                let max_id = status.notices.iter().map(|n| n.id).max();
                let newest_unseen = match (self.last_notice_id, max_id) {
                    // Первый статус или служба перезапущена (номера начались заново):
                    // старые уведомления не показываем.
                    (None, _) => None,
                    (Some(last), Some(max)) if max < last => None,
                    (Some(last), _) => status.notices.iter().rev().find(|n| n.id > last).cloned(),
                };
                self.last_notice_id = max_id.or(self.last_notice_id).or(Some(0));
                if self.status.is_none() && status.config_error.is_some() {
                    self.balloon(
                        "Ошибка конфига",
                        "Служба работает со значениями по умолчанию. Откройте «Настройки…»",
                        Level::Warning,
                    );
                }
                if let Some(req) = &status.close_request
                    && self.last_close_id != Some(req.id)
                {
                    self.last_close_id = Some(req.id);
                    crate::closewin::close_windows_of(&req.paths);
                }
                self.status = Some(*status);
                self.refresh_icon();
                if let Some(n) = newest_unseen {
                    let (title, body, level) = text::notice_text(&n.notice);
                    self.balloon(&title, &body, level);
                }
            }
            Update::Disconnected(reason) => {
                let was_connected = self.status.is_some();
                self.status = None;
                self.disconnect_reason = Some(reason);
                self.refresh_icon();
                if was_connected {
                    self.balloon(
                        "Служба недоступна",
                        "Защита не контролируется треем. Проверьте службу NuggetKillswitch",
                        Level::Warning,
                    );
                }
            }
        }
    }

    fn build_menu(&self) -> HMENU {
        unsafe {
            let menu = CreatePopupMenu();
            let shield = self.icons.shield;
            let connected = self.status.is_some();
            let enabled = |on: bool| if on { 0 } else { MF_GRAYED };

            if gui_exe().is_some() {
                append(menu, MF_STRING, ID_OPEN, "Открыть Nugget Killswitch", None);
                SetMenuDefaultItem(menu, ID_OPEN as u32, 0);
                append(menu, MF_SEPARATOR, 0, "", None);
            }

            match &self.status {
                None => {
                    append(
                        menu,
                        MF_STRING | MF_GRAYED,
                        ID_INFO,
                        "● Служба недоступна",
                        None,
                    );
                    if let Some(e) = &self.disconnect_reason {
                        let short: String = e.chars().take(80).collect();
                        append(menu, MF_STRING | MF_GRAYED, ID_INFO, &short, None);
                    }
                }
                Some(s) => {
                    let mut line = format!("● {}", text::phase_text(s));
                    if let Some(a) = text::address_text(s) {
                        line.push_str(" — ");
                        line.push_str(&a);
                    }
                    append(menu, MF_STRING | MF_GRAYED, ID_INFO, &line, None);
                    append(
                        menu,
                        MF_STRING | MF_GRAYED,
                        ID_INFO,
                        text::tunnel_text(s.tunnel),
                        None,
                    );
                    if let Some(e) = &s.config_error {
                        let short: String = e.chars().take(80).collect();
                        append(
                            menu,
                            MF_STRING | MF_GRAYED,
                            ID_INFO,
                            &format!("Ошибка конфига: {short}"),
                            None,
                        );
                    }
                }
            }
            append(menu, MF_SEPARATOR, 0, "", None);
            append(
                menu,
                MF_STRING | enabled(connected),
                ID_CHECK,
                "Проверить сейчас",
                None,
            );

            let paused = matches!(
                self.status.as_ref().map(|s| &s.phase),
                Some(Phase::Paused { .. })
            );
            let blocked = matches!(
                self.status.as_ref().map(|s| &s.phase),
                Some(Phase::Triggered { .. } | Phase::Recovery { .. })
            );
            if paused {
                append(
                    menu,
                    MF_STRING,
                    ID_RESUME,
                    "Возобновить защиту",
                    Some(shield),
                );
            } else {
                let sub = CreatePopupMenu();
                append(sub, MF_STRING, ID_PAUSE_15, "15 минут", None);
                append(sub, MF_STRING, ID_PAUSE_60, "1 час", None);
                append(sub, MF_STRING, ID_PAUSE_INF, "До возобновления", None);
                append(
                    menu,
                    MF_POPUP | enabled(connected && !blocked),
                    sub as usize,
                    "Пауза",
                    Some(shield),
                );
            }

            let observe = self.status.as_ref().is_some_and(|s| s.observe_only);
            let strict = self.status.as_ref().is_some_and(|s| s.strict_mode);
            let sub = CreatePopupMenu();
            append(
                sub,
                MF_STRING | if observe { 0 } else { MF_CHECKED },
                ID_MODE_PROTECT,
                "Защита",
                None,
            );
            append(
                sub,
                MF_STRING | if observe { MF_CHECKED } else { 0 },
                ID_MODE_OBSERVE,
                "Наблюдение (без блокировки)",
                None,
            );
            radio(sub, 0);
            radio(sub, 1);
            append(sub, MF_SEPARATOR, 0, "", None);
            append(
                sub,
                MF_STRING | if strict { MF_CHECKED } else { 0 },
                ID_STRICT,
                "Строгий режим",
                None,
            );
            append(
                menu,
                MF_POPUP | enabled(connected),
                sub as usize,
                "Режим",
                Some(shield),
            );

            append(menu, MF_SEPARATOR, 0, "", None);
            if blocked {
                append(
                    menu,
                    MF_STRING,
                    ID_RECOVER,
                    "Восстановить сеть…",
                    Some(shield),
                );
            }
            append(
                menu,
                MF_STRING | enabled(connected && !blocked),
                ID_ACCEPT,
                "Принять текущий IP как разрешённый…",
                Some(shield),
            );
            append(menu, MF_SEPARATOR, 0, "", None);
            append(
                menu,
                MF_STRING | enabled(connected),
                ID_JOURNAL,
                "Журнал…",
                None,
            );
            append(
                menu,
                MF_STRING | enabled(connected),
                ID_SETTINGS,
                "Настройки…",
                Some(shield),
            );
            if autostart::machine_wide() {
                // Включено установщиком для всех пользователей — меняется только переустановкой.
                append(
                    menu,
                    MF_STRING | MF_CHECKED | MF_GRAYED,
                    ID_INFO,
                    "Трей запускается при входе (для всех пользователей)",
                    None,
                );
            } else {
                let auto = if autostart::is_enabled() {
                    MF_CHECKED
                } else {
                    0
                };
                append(
                    menu,
                    MF_STRING | auto,
                    ID_AUTOSTART,
                    "Запускать трей при входе",
                    None,
                );
            }
            append(menu, MF_SEPARATOR, 0, "", None);
            append(
                menu,
                MF_STRING,
                ID_EXIT,
                "Закрыть трей (служба продолжит работу)",
                None,
            );
            menu
        }
    }

    fn command(&mut self, id: usize) -> Effect {
        match id {
            ID_OPEN => Effect::OpenWindow,
            ID_CHECK => Effect::CheckNow,
            ID_PAUSE_15 => Effect::Admin(AdminCommand::Pause(Some(15))),
            ID_PAUSE_60 => Effect::Admin(AdminCommand::Pause(Some(60))),
            ID_PAUSE_INF => Effect::Admin(AdminCommand::Pause(None)),
            ID_RESUME => Effect::Admin(AdminCommand::Resume),
            ID_MODE_PROTECT => Effect::Admin(AdminCommand::Observe(false)),
            ID_MODE_OBSERVE => Effect::Admin(AdminCommand::Observe(true)),
            ID_STRICT => {
                let on = self.status.as_ref().is_some_and(|s| s.strict_mode);
                Effect::Admin(AdminCommand::Strict(!on))
            }
            ID_JOURNAL => match &self.status {
                Some(s) => Effect::OpenFolder(s.data_dir.join("log")),
                None => Effect::None,
            },
            ID_SETTINGS => Effect::Admin(AdminCommand::Settings),
            ID_AUTOSTART => Effect::ToggleAutostart,
            ID_EXIT => Effect::Exit,
            ID_RECOVER => Effect::Admin(AdminCommand::Recover),
            ID_ACCEPT => Effect::Admin(AdminCommand::Accept),
            _ => Effect::None,
        }
    }
}

/// Добавляет пункт меню; `shield` — битмап щита UAC для команд, требующих повышения.
unsafe fn append(
    menu: HMENU,
    flags: u32,
    id: usize,
    label: &str,
    shield: Option<windows_sys::Win32::Graphics::Gdi::HBITMAP>,
) {
    let w = wide(label);
    unsafe {
        AppendMenuW(
            menu,
            flags,
            id,
            if flags & MF_SEPARATOR != 0 {
                null()
            } else {
                w.as_ptr()
            },
        );
        if let Some(bmp) = shield.filter(|b| !b.is_null()) {
            let mut mii: MENUITEMINFOW = std::mem::zeroed();
            mii.cbSize = size_of::<MENUITEMINFOW>() as u32;
            mii.fMask = MIIM_BITMAP;
            mii.hbmpItem = bmp;
            let pos = GetMenuItemCount(menu) - 1;
            SetMenuItemInfoW(menu, pos as u32, 1, &mii);
        }
    }
}

/// Делает пункт с номером `pos` переключателем (кружок вместо галочки).
unsafe fn radio(menu: HMENU, pos: u32) {
    unsafe {
        let mut mii: MENUITEMINFOW = std::mem::zeroed();
        mii.cbSize = size_of::<MENUITEMINFOW>() as u32;
        mii.fMask = MIIM_FTYPE;
        mii.fType = MFT_RADIOCHECK;
        SetMenuItemInfoW(menu, pos, 1, &mii);
    }
}

fn show_menu(hwnd: HWND) {
    let Some(menu) = with_app(|app| app.build_menu()) else {
        return;
    };
    let mut pt = POINT { x: 0, y: 0 };
    let cmd = unsafe {
        GetCursorPos(&mut pt);
        // Без этого меню не закрывается щелчком мимо него.
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu); // уничтожает и подменю
        cmd
    };
    if cmd <= 0 {
        return;
    }
    let effect = with_app(|app| app.command(cmd as usize)).unwrap_or(Effect::None);
    run_effect(hwnd, effect);
}

fn run_effect(hwnd: HWND, effect: Effect) {
    let endpoint = with_app(|app| app.endpoint.clone());
    let Some(endpoint) = endpoint else { return };
    match effect {
        Effect::None => {}
        Effect::OpenWindow => {
            let Some(exe) = gui_exe() else { return };
            let params = if endpoint.dev {
                format!("--pipe {}", crate::win::quote(&endpoint.pipe))
            } else {
                String::new()
            };
            if let Err(e) = shell_execute("open", exe.as_os_str(), &params, false) {
                error_box(hwnd, &format!("Не удалось открыть окно: {e}"));
            }
        }
        Effect::Admin(cmd) => {
            if let Err(e) = launch_elevated(&endpoint, &cmd) {
                error_box(
                    hwnd,
                    &format!("Не удалось запустить с правами администратора: {e}"),
                );
            }
        }
        Effect::CheckNow => match endpoint.request(Request::CheckNow) {
            Ok(Response::Error {
                code: ErrorCode::NotImplemented,
                message,
            }) => info_box(hwnd, &message),
            Ok(Response::Error { message, .. }) => error_box(hwnd, &message),
            Ok(_) => {}
            Err(e) => error_box(hwnd, &e),
        },
        Effect::OpenFolder(path) => {
            if let Err(e) = shell_execute("open", path.as_os_str(), "", false) {
                error_box(hwnd, &format!("Не удалось открыть {}: {e}", path.display()));
            }
        }
        Effect::ToggleAutostart => {
            if let Err(e) = autostart::set(!autostart::is_enabled()) {
                error_box(hwnd, &format!("Не удалось изменить автозапуск: {e}"));
            }
        }
        Effect::Exit => unsafe {
            DestroyWindow(hwnd);
        },
    }
}

/// Окно `nugget-gui.exe` рядом с треем (ставится установщиком).
fn gui_exe() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe()
        .ok()?
        .with_file_name("nugget-gui.exe");
    exe.is_file().then_some(exe)
}

/// Поток подписки: подключение, затем длинный опрос статуса. При обрыве —
/// переподключение с нарастающей задержкой (1 → 30 с), без частого опроса.
fn subscribe(hwnd: isize, endpoint: Endpoint) {
    let post = |u: Update| -> bool {
        let raw = Box::into_raw(Box::new(u));
        let ok = unsafe { PostMessageW(hwnd as HWND, WM_STATUS, 0, raw as LPARAM) } != 0;
        if !ok {
            drop(unsafe { Box::from_raw(raw) });
        }
        ok
    };
    let mut backoff = Duration::from_secs(1);
    let mut was_connected = false;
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
                            was_connected = true;
                            after = Some(status.seq);
                            if !post(Update::Connected(status)) {
                                return; // окна больше нет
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
        if was_connected || backoff == Duration::from_secs(1) {
            if !post(Update::Disconnected(error)) {
                return;
            }
            was_connected = false;
        }
        std::thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}
