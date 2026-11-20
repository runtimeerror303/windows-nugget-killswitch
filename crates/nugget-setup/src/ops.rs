//! Шаги установки и удаления (повторяют scripts/install.ps1 и scripts/uninstall.ps1).

use std::path::{Path, PathBuf};

use crate::sys::{self, HKCU, HKLM, RUN_KEY, RUN_VALUE, UNINSTALL_KEY, log};

static SVC: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload/nugget-svc.exe"));
static TRAY: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload/nugget-tray.exe"));
static GUI: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/payload/nugget-gui.exe"));

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const UNINSTALLER: &str = "uninstall.exe";

/// Установщик собран вместе с файлами программы.
pub fn payload_ok() -> bool {
    !SVC.is_empty() && !TRAY.is_empty() && !GUI.is_empty()
}

pub fn is_installed() -> bool {
    sys::service_exists() || sys::install_dir().join("nugget-svc.exe").is_file()
}

pub fn gui_exe() -> PathBuf {
    sys::install_dir().join("nugget-gui.exe")
}

pub struct InstallOptions {
    pub desktop_shortcut: bool,
}

pub type Progress<'a> = &'a dyn Fn(f32, &str);

/// Путь exe службы в реестре (без кавычек и аргументов).
fn service_image_path() -> Option<PathBuf> {
    let raw = sys::reg_get_sz(
        HKLM,
        r"SYSTEM\CurrentControlSet\Services\NuggetKillswitch",
        "ImagePath",
    )?;
    let raw = raw.trim();
    let path = match raw.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(rest),
        None => raw.split(' ').next().unwrap_or(raw),
    };
    Some(PathBuf::from(path))
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

pub fn install(opts: &InstallOptions, progress: Progress) -> Result<(), String> {
    log(&format!("установка {VERSION}"));
    if !payload_ok() {
        return Err(
            "Установщик собран без файлов программы. Соберите его скриптом scripts\\build-setup.ps1."
                .into(),
        );
    }
    let dir = sys::install_dir();
    let svc = dir.join("nugget-svc.exe");
    let tray = dir.join("nugget-tray.exe");
    let gui = dir.join("nugget-gui.exe");

    progress(0.05, "Закрываю трей и окно программы");
    sys::kill_apps();

    let existed = sys::service_exists();
    // Служба могла быть установлена вручную из другой папки — тогда ставим заново отсюда.
    let foreign = existed && service_image_path().is_some_and(|p| !same_path(&p, &svc));
    if existed {
        progress(0.15, "Останавливаю службу");
        sys::stop_service()?;
    }

    progress(0.3, "Копирую файлы");
    std::fs::create_dir_all(&dir).map_err(|e| format!("папка {}: {e}", dir.display()))?;
    sys::write_file(&svc, SVC)?;
    sys::write_file(&tray, TRAY)?;
    sys::write_file(&gui, GUI)?;
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let uninstaller = dir.join(UNINSTALLER);
    if !same_path(&me, &uninstaller) {
        let bytes = std::fs::read(&me).map_err(|e| format!("копия установщика: {e}"))?;
        sys::write_file(&uninstaller, &bytes)?;
    }

    if foreign {
        progress(0.5, "Переношу службу в папку программы");
        log("служба установлена из другой папки — переустановка");
        // uninstall снимает и фильтры WFP; настройки и журнал остаются
        if let Err(e) = sys::run_hidden(&svc, &["uninstall"]) {
            log(&format!("uninstall: {e}"));
            let _ = sys::delete_service();
        }
    }
    if existed && !foreign {
        progress(0.6, "Запускаю службу");
        sys::start_service()?;
    } else {
        progress(0.6, "Устанавливаю службу");
        sys::run_hidden(&svc, &["install"]).map_err(|e| format!("Служба не установлена: {e}"))?;
    }

    progress(0.75, "Настраиваю автозапуск и ярлыки");
    sys::reg_set_sz(HKLM, RUN_KEY, RUN_VALUE, &format!("\"{}\"", tray.display()))?;
    // автозапуск, включённый пользователем вручную из трея, больше не нужен
    sys::reg_delete_value(HKCU, RUN_KEY, RUN_VALUE);
    sys::create_shortcut(&sys::start_menu_link(), &gui, "Kill switch для AmneziaVPN")?;
    let desktop = sys::desktop_link();
    if opts.desktop_shortcut {
        sys::create_shortcut(&desktop, &gui, "Kill switch для AmneziaVPN")?;
    } else {
        let _ = std::fs::remove_file(&desktop);
    }

    progress(0.9, "Регистрирую в списке приложений");
    register_uninstall(&dir)?;

    // Трей — от имени пользователя, а не из этого (повышенного) процесса.
    sys::launch_as_user(&tray);
    progress(1.0, "Готово");
    log("установка завершена");
    Ok(())
}

fn register_uninstall(dir: &Path) -> Result<(), String> {
    let u = format!("\"{}\"", dir.join(UNINSTALLER).display());
    let size_kb = ((SVC.len() + TRAY.len() + GUI.len() * 2) / 1024) as u32;
    let set = |name: &str, v: &str| sys::reg_set_sz(HKLM, UNINSTALL_KEY, name, v);
    set("DisplayName", "Nugget Killswitch")?;
    set("DisplayVersion", VERSION)?;
    set("Publisher", "Nugget Killswitch")?;
    set("InstallLocation", &dir.display().to_string())?;
    set(
        "DisplayIcon",
        &format!("{},0", dir.join("nugget-gui.exe").display()),
    )?;
    set("UninstallString", &format!("{u} --uninstall"))?;
    set("QuietUninstallString", &format!("{u} --uninstall --quiet"))?;
    sys::reg_set_dword(HKLM, UNINSTALL_KEY, "NoModify", 1)?;
    sys::reg_set_dword(HKLM, UNINSTALL_KEY, "NoRepair", 1)?;
    sys::reg_set_dword(HKLM, UNINSTALL_KEY, "EstimatedSize", size_kb)?;
    Ok(())
}

/// Удаление. Служба и фильтры WFP снимаются до удаления файлов: фильтры постоянные,
/// и без nugget-svc.exe снять блокировку было бы нечем.
pub fn uninstall(purge: bool, progress: Progress) -> Result<(), String> {
    log(&format!("удаление {VERSION}, purge={purge}"));
    let dir = sys::install_dir();
    let svc = dir.join("nugget-svc.exe");

    progress(0.1, "Закрываю трей и окно программы");
    sys::kill_apps();
    sys::reg_delete_value(HKLM, RUN_KEY, RUN_VALUE);
    sys::reg_delete_value(HKCU, RUN_KEY, RUN_VALUE);

    progress(0.3, "Останавливаю службу и снимаю блокировки");
    if svc.is_file() {
        if let Err(e) = sys::run_hidden(&svc, &["uninstall"]) {
            log(&format!(
                "штатное удаление службы не удалось: {e} — аварийная разблокировка"
            ));
            sys::run_hidden(&svc, &["emergency-unblock"]).map_err(|e2| {
                format!(
                    "Не удалось снять блокировки: {e2}\nФайлы программы оставлены, чтобы можно было выполнить \
                     «{}» emergency-unblock от администратора.",
                    svc.display()
                )
            })?;
            if sys::service_exists() {
                sys::delete_service()?;
            }
        }
    } else if sys::service_exists() {
        log("nugget-svc.exe не найден — удаляю только запись службы");
        let _ = sys::stop_service();
        sys::delete_service()?;
    }

    progress(0.6, "Удаляю ярлыки и запись в списке приложений");
    let _ = std::fs::remove_file(sys::start_menu_link());
    let _ = std::fs::remove_file(sys::desktop_link());
    sys::reg_delete_tree(HKLM, UNINSTALL_KEY);

    progress(0.75, "Удаляю файлы программы");
    remove_program_files(&dir)?;

    if purge {
        progress(0.9, "Удаляю настройки и журнал");
        sys::remove_dir(&sys::data_dir())?;
    }
    progress(1.0, "Готово");
    log("удаление завершено");
    Ok(())
}

/// Удаляет файлы программы. Запущенный деинсталлятор удалить нельзя — он и папка
/// удаляются после выхода (см. `schedule_self_delete`) или при перезагрузке.
fn remove_program_files(dir: &Path) -> Result<(), String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    let me = std::env::current_exe().ok();
    for e in entries.flatten() {
        let p = e.path();
        if me.as_deref().is_some_and(|m| same_path(m, &p)) {
            continue;
        }
        let r = if p.is_dir() {
            sys::remove_dir(&p)
        } else {
            std::fs::remove_file(&p).map_err(|err| format!("{}: {err}", p.display()))
        };
        r?;
    }
    if me.as_deref().is_some_and(|m| m.starts_with(dir)) {
        if let Some(m) = &me {
            sys::delete_on_reboot(m);
        }
        sys::delete_on_reboot(dir);
    } else {
        let _ = std::fs::remove_dir(dir);
    }
    Ok(())
}

/// После выхода деинсталлятора удаляет его и папку программы (скрытый cmd с задержкой).
pub fn schedule_self_delete() {
    let Ok(me) = std::env::current_exe() else {
        return;
    };
    let dir = sys::install_dir();
    if !me.starts_with(&dir) {
        return;
    }
    use std::os::windows::process::CommandExt;
    let cmd = format!(
        "ping -n 3 127.0.0.1 >nul & del /f /q \"{}\" & rmdir /q \"{}\"",
        me.display(),
        dir.display()
    );
    let _ = std::process::Command::new("cmd.exe")
        .args(["/d", "/c"])
        .raw_arg(&cmd)
        .creation_flags(0x0800_0000)
        .current_dir(std::env::temp_dir())
        .spawn();
}
