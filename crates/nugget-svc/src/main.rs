//! Служба Windows Nugget Killswitch.
//!
//! ```text
//! nugget-svc                     запуск под диспетчером служб
//! nugget-svc install             установить и запустить службу (администратор)
//! nugget-svc uninstall           остановить и удалить службу (администратор)
//! nugget-svc console [--data-dir DIR] [--pipe NAME]
//!                                отладочный запуск в консоли, Ctrl+C — выход
//! nugget-svc emergency-unblock   остановить службу, снять все блокировки, поставить на паузу
//! nugget-svc wfp-test [СЕКУНДЫ]  проверить блокировку WFP (снимается сама по окончании)
//! ```

mod core;
mod hub;
mod paths;

#[cfg(windows)]
mod app;
#[cfg(windows)]
mod enforce;
#[cfg(windows)]
mod install;
#[cfg(windows)]
mod probes;
#[cfg(windows)]
mod procs;
#[cfg(windows)]
mod server;
#[cfg(windows)]
mod service;

#[cfg(windows)]
fn main() {
    if let Err(e) = real_main() {
        eprintln!("Ошибка: {e}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn real_main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => service::run_dispatcher().map_err(|e| {
            format!(
                "{e}\nПрограмма запускается диспетчером служб. Для установки: nugget-svc install; \
                 для отладки: nugget-svc console"
            )
        }),
        Some("install") => install::install(),
        Some("uninstall") => install::uninstall(),
        Some("console") => console(&args[1..]),
        Some("emergency-unblock" | "--emergency-unblock") => install::emergency_unblock(),
        Some("wfp-test") => {
            let secs = match args.get(1) {
                Some(s) => s
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (1..=300).contains(n))
                    .ok_or("длительность — от 1 до 300 секунд")?,
                None => 15,
            };
            let cfg = nugget_core::config::Config::load(&paths::DataPaths::system_default().config)
                .unwrap_or_default();
            enforce::self_test(&cfg, secs)
        }
        Some("--help" | "-h" | "help") => {
            println!("{}", HELP);
            Ok(())
        }
        Some(other) => Err(format!("неизвестная команда «{other}»\n{HELP}")),
    }
}

#[cfg(windows)]
const HELP: &str = "\
nugget-svc install             установить и запустить службу (администратор)
nugget-svc uninstall           остановить и удалить службу (администратор)
nugget-svc console [--data-dir DIR] [--pipe NAME]
                               отладочный запуск в консоли, Ctrl+C — выход
nugget-svc emergency-unblock   остановить службу, снять все блокировки, поставить на паузу
nugget-svc wfp-test [СЕКУНДЫ]  проверить блокировку WFP (снимается сама по окончании)";

#[cfg(windows)]
fn console(args: &[String]) -> Result<(), String> {
    use std::sync::mpsc;

    let mut data_dir = None;
    let mut pipe = nugget_ipc::DEFAULT_PIPE_NAME.to_owned();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--data-dir" => data_dir = it.next().map(std::path::PathBuf::from),
            "--pipe" => pipe = it.next().cloned().ok_or("после --pipe нужно имя канала")?,
            other => return Err(format!("неизвестный параметр «{other}»")),
        }
    }
    let paths = match data_dir {
        Some(d) => paths::DataPaths::new(&d),
        None => paths::DataPaths::system_default(),
    };

    let (tx, rx) = mpsc::channel();
    ctrl_c::install(tx.clone());
    println!("Консольный режим. Канал: {pipe}");
    println!("Данные: {}", paths.dir.display());
    println!("Ctrl+C — выход.");
    app::run(paths, &pipe, true, tx, rx)
}

#[cfg(windows)]
mod ctrl_c {
    use std::sync::Mutex;
    use std::sync::mpsc::Sender;

    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

    use crate::core::CoreMsg;

    static TX: Mutex<Option<Sender<CoreMsg>>> = Mutex::new(None);

    unsafe extern "system" fn handler(_ctrl: u32) -> i32 {
        if let Ok(g) = TX.lock()
            && let Some(tx) = g.as_ref()
        {
            let _ = tx.send(CoreMsg::Shutdown);
        }
        1
    }

    pub fn install(tx: Sender<CoreMsg>) {
        if let Ok(mut g) = TX.lock() {
            *g = Some(tx);
        }
        unsafe {
            SetConsoleCtrlHandler(Some(handler), 1);
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("nugget-svc работает только в Windows");
}
