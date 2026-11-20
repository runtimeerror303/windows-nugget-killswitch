//! Установщик Windows Nugget Killswitch.
//!
//! ```text
//! nugget-setup [--desktop-shortcut] [--no-launch] [--quiet]   установка или обновление
//! uninstall.exe --uninstall [--purge] [--quiet]               удаление
//! ```
//!
//! `--quiet` — без окна (для автоматизации): код выхода 0 — успех, 1 — ошибка;
//! подробности в `%TEMP%\NuggetKillswitch-setup.log`.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod ops;
#[cfg(all(windows, debug_assertions))]
#[path = "../../nugget-gui/src/png.rs"]
mod png;
#[cfg(windows)]
mod sys;

#[cfg(windows)]
slint::include_modules!();

#[derive(Debug, Default, PartialEq)]
struct Args {
    uninstall: bool,
    quiet: bool,
    purge: bool,
    desktop_shortcut: bool,
    no_launch: bool,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut a = Args::default();
    for s in args {
        match s.as_str() {
            "--uninstall" => a.uninstall = true,
            "--quiet" => a.quiet = true,
            "--purge" => a.purge = true,
            "--desktop-shortcut" => a.desktop_shortcut = true,
            "--no-launch" => a.no_launch = true,
            other => return Err(format!("неизвестный параметр: {other}")),
        }
    }
    Ok(a)
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(&args) {
        Ok(a) => a,
        Err(e) => {
            sys::log(&e);
            std::process::exit(2);
        }
    };
    let code = if args.quiet {
        quiet(&args)
    } else {
        match gui(&args) {
            Ok(()) => 0,
            Err(e) => {
                sys::log(&format!("окно: {e}"));
                1
            }
        }
    };
    if args.uninstall {
        ops::schedule_self_delete();
    }
    std::process::exit(code);
}

#[cfg(windows)]
fn quiet(args: &Args) -> i32 {
    let progress = |_: f32, step: &str| sys::log(step);
    let r = if args.uninstall {
        ops::uninstall(args.purge, &progress)
    } else {
        ops::install(
            &ops::InstallOptions {
                desktop_shortcut: args.desktop_shortcut,
            },
            &progress,
        )
    };
    match r {
        Ok(()) => 0,
        Err(e) => {
            sys::log(&format!("ошибка: {e}"));
            1
        }
    }
}

#[cfg(windows)]
fn hwnd(ui: &SetupWindow) -> windows_sys::Win32::Foundation::HWND {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use slint::ComponentHandle;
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

#[cfg(windows)]
fn gui(args: &Args) -> Result<(), slint::PlatformError> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use slint::ComponentHandle;

    let ui = SetupWindow::new()?;
    let win11 = sys::reg_get_sz(
        sys::HKLM,
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "CurrentBuildNumber",
    )
    .and_then(|b| b.parse::<u32>().ok())
    .is_some_and(|b| b >= 22_000);
    if !win11 {
        let t = ui.global::<Theme>();
        t.set_font_text("Segoe UI".into());
        t.set_font_display("Segoe UI".into());
    }
    ui.set_uninstall(args.uninstall);
    ui.set_update(!args.uninstall && ops::is_installed());
    ui.set_version(ops::VERSION.into());
    ui.set_install_dir(sys::install_dir().display().to_string().into());
    ui.set_desktop_shortcut(args.desktop_shortcut || sys::desktop_link().is_file());
    ui.set_launch_after(!args.no_launch);
    ui.set_purge(args.purge);
    if !args.uninstall && !ops::payload_ok() {
        ui.set_error(
            "Установщик собран без файлов программы. Соберите его скриптом scripts\\build-setup.ps1."
                .into(),
        );
        ui.set_screen(3);
    }

    let busy = Arc::new(AtomicBool::new(false));
    {
        // Во время установки окно не закрывается: прерванная установка хуже любой другой.
        let busy = busy.clone();
        ui.window().on_close_requested(move || {
            if busy.load(Ordering::SeqCst) {
                slint::CloseRequestResponse::KeepWindowShown
            } else {
                slint::CloseRequestResponse::HideWindow
            }
        });
    }

    let weak = ui.as_weak();
    let uninstall = args.uninstall;
    ui.on_begin(move || {
        let Some(ui) = weak.upgrade() else { return };
        busy.store(true, Ordering::SeqCst);
        ui.set_progress(0.0);
        ui.set_step("".into());
        ui.set_screen(1);
        let desktop = ui.get_desktop_shortcut();
        let purge = ui.get_purge();
        let weak = weak.clone();
        let busy = busy.clone();
        std::thread::spawn(move || {
            let report = {
                let weak = weak.clone();
                move |p: f32, step: &str| {
                    sys::log(step);
                    let step = step.to_owned();
                    let _ = weak.upgrade_in_event_loop(move |ui| {
                        ui.set_progress(p);
                        ui.set_step(step.into());
                    });
                }
            };
            let r = if uninstall {
                ops::uninstall(purge, &report)
            } else {
                ops::install(
                    &ops::InstallOptions {
                        desktop_shortcut: desktop,
                    },
                    &report,
                )
            };
            if let Err(e) = &r {
                sys::log(&format!("ошибка: {e}"));
            }
            // небольшая пауза, чтобы индикатор успел дойти до конца
            std::thread::sleep(std::time::Duration::from_millis(350));
            busy.store(false, Ordering::SeqCst);
            let _ = weak.upgrade_in_event_loop(move |ui| match r {
                Ok(()) => ui.set_screen(2),
                Err(e) => {
                    ui.set_error(e.into());
                    ui.set_screen(3);
                }
            });
        });
    });
    ui.on_finish(|open| {
        if open {
            sys::launch_as_user(&ops::gui_exe());
        }
        let _ = slint::quit_event_loop();
    });
    ui.on_cancel(|| {
        let _ = slint::quit_event_loop();
    });
    let weak = ui.as_weak();
    ui.on_dark_changed(move |dark| {
        if let Some(ui) = weak.upgrade() {
            sys::style_title_bar(hwnd(&ui), dark);
        }
    });

    ui.show()?;
    sys::set_window_icon(hwnd(&ui));
    sys::style_title_bar(hwnd(&ui), ui.get_dark_mode());
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os("NUGGET_SETUP_SNAPSHOT") {
        snapshots(&ui, std::path::PathBuf::from(dir));
    }
    slint::run_event_loop()?;
    Ok(())
}

/// Только для отладки: снимки экранов мастера в обеих темах (`NUGGET_SETUP_SNAPSHOT=<папка>`).
#[cfg(all(windows, debug_assertions))]
fn snapshots(ui: &SetupWindow, dir: std::path::PathBuf) {
    use slint::ComponentHandle;
    let _ = std::fs::create_dir_all(&dir);
    let mut steps: Vec<(String, bool, i32)> = Vec::new();
    for theme in ["light", "dark"] {
        for (name, uninstall, screen) in [
            ("install", false, 0),
            ("progress", false, 1),
            ("done", false, 2),
            ("error", false, 3),
            ("uninstall", true, 0),
            ("uninstall-done", true, 2),
        ] {
            steps.push((format!("{theme}-{name}"), uninstall, screen));
        }
    }
    fn next(
        weak: slint::Weak<SetupWindow>,
        steps: std::rc::Rc<Vec<(String, bool, i32)>>,
        i: usize,
        dir: std::path::PathBuf,
    ) {
        let Some(ui) = weak.upgrade() else { return };
        if i >= steps.len() {
            let _ = slint::quit_event_loop();
            return;
        }
        let (name, uninstall, screen) = steps[i].clone();
        ui.global::<Theme>()
            .set_mode(if name.starts_with("dark") { 2 } else { 1 });
        ui.set_uninstall(uninstall);
        ui.set_progress(0.62);
        ui.set_step("Устанавливаю службу".into());
        ui.set_error("Служба не установлена: нет доступа к диспетчеру служб".into());
        ui.set_screen(screen);
        slint::Timer::single_shot(std::time::Duration::from_millis(1100), move || {
            if let Some(ui) = weak.upgrade()
                && let Ok(buf) = ui.window().take_snapshot()
            {
                let _ = png::write_png(
                    &dir.join(format!("{name}.png")),
                    buf.width(),
                    buf.height(),
                    buf.as_bytes(),
                );
            }
            next(weak, steps, i + 1, dir);
        });
    }
    next(ui.as_weak(), std::rc::Rc::new(steps), 0, dir);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("nugget-setup работает только в Windows");
}
