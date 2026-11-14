//! Трей Windows Nugget Killswitch.
//!
//! ```text
//! nugget-tray [--pipe NAME]                 иконка в трее (без повышенных прав)
//! nugget-tray --admin <команда> [--pipe NAME]
//!                                           одна команда службе с правами администратора:
//!                                           pause <минуты|inf>, resume, observe on|off,
//!                                           strict on|off, settings, recover, accept
//! ```
//!
//! `--pipe` — отладочный канал (`nugget-svc console --pipe …`); с ним трей не требует,
//! чтобы сервер канала был службой в сессии 0.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod admin;
#[cfg(windows)]
mod autostart;
#[cfg(windows)]
mod client;
#[cfg(windows)]
mod closewin;
#[cfg(windows)]
mod icons;
mod text;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod win;

// text использует Kind из icons; на других платформах — заглушка для тестов.
#[cfg(not(windows))]
mod icons {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Kind {
        Gray,
        Green,
        Yellow,
        Red,
    }
}

#[cfg(windows)]
fn main() {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::HiDpi::{
        DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let (endpoint, rest) = match parse_endpoint(&args) {
        Ok(v) => v,
        Err(e) => {
            win::error_box(null_mut(), &e);
            std::process::exit(2);
        }
    };

    // COM нужен только для ShellExecuteEx — его инициализирует win::shell_execute
    // при первом вызове, чтобы не держать COM в памяти постоянно.
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    if rest.first().map(String::as_str) == Some("--admin") {
        match admin::AdminCommand::parse(&rest[1..]) {
            Ok(cmd) => admin::run(&endpoint, cmd),
            Err(e) => {
                win::error_box(null_mut(), &e);
                std::process::exit(2);
            }
        }
        return;
    }
    if !rest.is_empty() {
        win::error_box(
            null_mut(),
            &format!("Неизвестные параметры: {}", rest.join(" ")),
        );
        std::process::exit(2);
    }

    // Один трей на сессию.
    let name = win::wide(if endpoint.dev {
        r"Local\NuggetKillswitchTray-dev"
    } else {
        r"Local\NuggetKillswitchTray"
    });
    let _mutex = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        return;
    }

    if let Err(e) = tray::run(endpoint) {
        win::error_box(null_mut(), &e);
        std::process::exit(1);
    }
}

/// Выделяет `--pipe NAME` из аргументов; остальное возвращает как есть.
#[cfg(windows)]
fn parse_endpoint(args: &[String]) -> Result<(client::Endpoint, Vec<String>), String> {
    let mut pipe = None;
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--pipe" {
            pipe = Some(it.next().cloned().ok_or("после --pipe нужно имя канала")?);
        } else {
            rest.push(a.clone());
        }
    }
    let endpoint = match pipe {
        Some(p) => client::Endpoint { pipe: p, dev: true },
        None => client::Endpoint {
            pipe: nugget_ipc::DEFAULT_PIPE_NAME.to_owned(),
            dev: false,
        },
    };
    Ok((endpoint, rest))
}

#[cfg(not(windows))]
fn main() {
    eprintln!("nugget-tray работает только в Windows");
}
