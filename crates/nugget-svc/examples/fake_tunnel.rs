//! Служба-заглушка для проверки в ВМ: изображает службы AmneziaVPN.
//!
//! Регистрируется под именами настоящих служб (`AmneziaWGTunnel$AmneziaVPN`,
//! `AmneziaVPN-service`) и ничего не делает, пока её не остановят.
//! - `sc stop` — штатная остановка, код выхода 0 (как «Отключить» в клиенте);
//! - `taskkill /F` — аварийное завершение, диспетчер служб записывает 1067 (сбой).
//!
//! Только для тестовой ВМ: `vmtest\guest\setup.ps1` устанавливает её сам.

#[cfg(windows)]
mod imp {
    use std::ffi::OsString;
    use std::sync::mpsc;
    use std::time::Duration;

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    // Для служб SERVICE_WIN32_OWN_PROCESS имя при регистрации не проверяется.
    const NAME: &str = "FakeTunnel";

    define_windows_service!(ffi_service_main, service_main);

    pub fn main() {
        if let Err(e) = service_dispatcher::start(NAME, ffi_service_main) {
            eprintln!("fake_tunnel запускается только диспетчером служб: {e}");
            std::process::exit(2);
        }
    }

    fn service_main(_args: Vec<OsString>) {
        let _ = run();
    }

    fn run() -> windows_service::Result<()> {
        let (tx, rx) = mpsc::channel::<()>();
        let handler = move |c| match c {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let status = service_control_handler::register(NAME, handler)?;
        let set = |state, accept| {
            status.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 0,
                wait_hint: Duration::default(),
                process_id: None,
            })
        };
        set(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        )?;
        let _ = rx.recv();
        set(ServiceState::Stopped, ServiceControlAccept::empty())
    }
}

#[cfg(windows)]
fn main() {
    imp::main();
}

#[cfg(not(windows))]
fn main() {}
