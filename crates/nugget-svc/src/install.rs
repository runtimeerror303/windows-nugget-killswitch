//! Установка и удаление службы, права на папку данных.

use std::ffi::OsString;
use std::path::Path;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceDependency, ServiceErrorControl,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{LocalFree, WIN32_ERROR};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR,
};

use crate::paths::DataPaths;
use crate::service::SERVICE_NAME;

/// SYSTEM и Администраторы — полный доступ, Пользователи — только чтение.
/// Защищённый DACL не наследует права %ProgramData%, где пользователи могут создавать файлы.
const DATA_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)";

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn install() -> Result<(), String> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("нет доступа к диспетчеру служб (нужен запуск от администратора): {e}"))?;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("Nugget Killswitch"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: vec![],
        dependencies: vec![ServiceDependency::Service(OsString::from("BFE"))],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager
        .create_service(
            &info,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| format!("служба не создана: {e}"))?;

    service
        .set_description("Контроль внешнего IP и туннеля VPN, блокировка сети при утечке")
        .map_err(|e| e.to_string())?;
    let restart = |secs| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(secs),
    };
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![restart(5), restart(5), restart(30)]),
        })
        .map_err(|e| format!("действия при сбое не заданы: {e}"))?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|e| e.to_string())?;

    let paths = DataPaths::system_default();
    std::fs::create_dir_all(&paths.dir).map_err(|e| e.to_string())?;
    secure_dir(&paths.dir)?;

    service
        .start::<&str>(&[])
        .map_err(|e| format!("служба создана, но не запущена: {e}"))?;

    println!("Служба {SERVICE_NAME} установлена и запущена.");
    println!("Исполняемый файл: {}", exe.display());
    println!("Данные: {}", paths.dir.display());
    println!("Не перемещайте и не удаляйте exe, пока служба установлена.");
    Ok(())
}

pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| {
            format!("нет доступа к диспетчеру служб (нужен запуск от администратора): {e}")
        })?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| format!("служба не найдена: {e}"))?;

    let state = service
        .query_status()
        .map_err(|e| e.to_string())?
        .current_state;
    if state != ServiceState::Stopped {
        service
            .stop()
            .map_err(|e| format!("служба не остановлена: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if service
                .query_status()
                .map_err(|e| e.to_string())?
                .current_state
                == ServiceState::Stopped
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    service
        .delete()
        .map_err(|e| format!("служба не удалена: {e}"))?;
    println!("Служба {SERVICE_NAME} удалена.");
    let cfg = nugget_core::config::Config::load(&DataPaths::system_default().config).ok();
    match crate::enforce::remove_everything(cfg.as_ref()) {
        Ok(notes) => notes.iter().for_each(|n| println!("{n}")),
        Err(e) => println!("Фильтры WFP не сняты: {e}. Запустите: nugget-svc emergency-unblock"),
    }
    println!(
        "Данные оставлены: {} (удалите вручную, если не нужны).",
        DataPaths::system_default().dir.display()
    );
    Ok(())
}

/// Аварийная разблокировка: работает без сети и без трея.
/// Останавливает службу (иначе она снова поставит блокировку), снимает все фильтры
/// утилиты, включает адаптеры из конфига и записывает паузу до ручного возобновления.
pub fn emergency_unblock() -> Result<(), String> {
    if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        && let Ok(service) = manager.open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        )
        && service
            .query_status()
            .is_ok_and(|s| s.current_state != ServiceState::Stopped)
    {
        println!("Останавливаю службу {SERVICE_NAME}…");
        let _ = service.stop();
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline
            && service
                .query_status()
                .is_ok_and(|s| s.current_state != ServiceState::Stopped)
        {
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    let paths = DataPaths::system_default();
    let cfg = nugget_core::config::Config::load(&paths.config).ok();
    let notes = crate::enforce::remove_everything(cfg.as_ref())?;
    notes.iter().for_each(|n| println!("{n}"));
    let state = nugget_core::state::PersistentState {
        pause: Some(nugget_core::state::PauseRecord {
            until_unix_ms: None,
        }),
        ..Default::default()
    };
    match state.save(&paths.state) {
        Ok(()) => println!("Состояние: срабатывание сброшено, защита на паузе до возобновления."),
        Err(e) => println!(
            "Состояние не записано ({e}): после запуска службы блокировка может вернуться."
        ),
    }
    println!(
        "Сеть разблокирована. Служба остановлена; при следующей загрузке Windows она запустится на паузе."
    );
    println!("Чтобы вернуть защиту: запустите службу и выберите «Возобновить защиту» в меню трея.");
    Ok(())
}

/// Ставит защищённый DACL на папку данных; права наследуются файлами внутри.
pub fn secure_dir(dir: &Path) -> Result<(), String> {
    let sddl = wide(std::ffi::OsStr::new(DATA_SDDL));
    let path = wide(dir.as_os_str());
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(format!("SDDL: {}", std::io::Error::last_os_error()));
        }
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl: *mut ACL = null_mut();
        let ok = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let result: WIN32_ERROR = if ok == 0 {
            LocalFree(sd as _);
            return Err(format!("DACL: {}", std::io::Error::last_os_error()));
        } else {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        };
        LocalFree(sd as _);
        if result != 0 {
            return Err(format!(
                "права на {} не установлены: {}",
                dir.display(),
                std::io::Error::from_raw_os_error(result as i32)
            ));
        }
    }
    Ok(())
}
