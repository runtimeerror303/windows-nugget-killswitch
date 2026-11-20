//! Системные операции установщика: реестр, службы, процессы, ярлыки, журнал.

use std::ffi::OsStr;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_DWORD, REG_SZ, RRF_RT_REG_SZ,
    RegDeleteKeyValueW, RegDeleteTreeW, RegGetValueW, RegSetKeyValueW,
};

pub const SERVICE_NAME: &str = "NuggetKillswitch";
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE: &str = "NuggetKillswitchTray";
pub const UNINSTALL_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\NuggetKillswitch";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

fn env_dir(var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(fallback))
}

pub fn install_dir() -> PathBuf {
    env_dir("ProgramFiles", r"C:\Program Files").join("NuggetKillswitch")
}

pub fn data_dir() -> PathBuf {
    env_dir("ProgramData", r"C:\ProgramData").join("NuggetKillswitch")
}

pub fn start_menu_link() -> PathBuf {
    env_dir("ProgramData", r"C:\ProgramData")
        .join(r"Microsoft\Windows\Start Menu\Programs\Nugget Killswitch.lnk")
}

pub fn desktop_link() -> PathBuf {
    env_dir("PUBLIC", r"C:\Users\Public").join(r"Desktop\Nugget Killswitch.lnk")
}

// --- журнал установки ---

pub fn log(line: &str) {
    let path = std::env::temp_dir().join("NuggetKillswitch-setup.log");
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "[{secs}] {line}");
    }
}

// --- реестр ---

pub fn reg_set_sz(root: HKEY, key: &str, name: &str, value: &str) -> Result<(), String> {
    let (k, n, v) = (wide(key), wide(name), wide(value));
    let r = unsafe {
        RegSetKeyValueW(
            root,
            k.as_ptr(),
            n.as_ptr(),
            REG_SZ,
            v.as_ptr().cast(),
            (v.len() * 2) as u32,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(format!(
            "реестр {key}\\{name}: {}",
            std::io::Error::from_raw_os_error(r as i32)
        ))
    }
}

pub fn reg_set_dword(root: HKEY, key: &str, name: &str, value: u32) -> Result<(), String> {
    let (k, n) = (wide(key), wide(name));
    let r = unsafe {
        RegSetKeyValueW(
            root,
            k.as_ptr(),
            n.as_ptr(),
            REG_DWORD,
            (&value as *const u32).cast(),
            4,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(format!(
            "реестр {key}\\{name}: {}",
            std::io::Error::from_raw_os_error(r as i32)
        ))
    }
}

pub fn reg_get_sz(root: HKEY, key: &str, name: &str) -> Option<String> {
    let (k, n) = (wide(key), wide(name));
    let mut buf = vec![0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    let r = unsafe {
        RegGetValueW(
            root,
            k.as_ptr(),
            n.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if r != 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

pub fn reg_delete_value(root: HKEY, key: &str, name: &str) {
    let (k, n) = (wide(key), wide(name));
    unsafe { RegDeleteKeyValueW(root, k.as_ptr(), n.as_ptr()) };
}

pub fn reg_delete_tree(root: HKEY, key: &str) {
    let k = wide(key);
    unsafe { RegDeleteTreeW(root, k.as_ptr()) };
}

pub const HKLM: HKEY = HKEY_LOCAL_MACHINE;
pub const HKCU: HKEY = HKEY_CURRENT_USER;

// --- процессы ---

/// Закрывает трей и окно во всех сеансах (они держат exe открытыми).
pub fn kill_apps() {
    for name in ["nugget-tray.exe", "nugget-gui.exe"] {
        let r = Command::new("taskkill.exe")
            .args(["/F", "/IM", name])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if let Ok(o) = r
            && o.status.success()
        {
            log(&format!("закрыт {name}"));
        }
    }
    // дать процессам завершиться и освободить файлы
    std::thread::sleep(Duration::from_millis(400));
}

/// Запуск консольной программы без окна; вывод — в журнал установки.
pub fn run_hidden(exe: &Path, args: &[&str]) -> Result<String, String> {
    let o = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("{} не запущен: {e}", exe.display()))?;
    let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&o.stderr));
    log(&format!(
        "{} {} → {:?}\n{}",
        exe.display(),
        args.join(" "),
        o.status.code(),
        text.trim()
    ));
    if o.status.success() {
        Ok(text)
    } else {
        Err(text.trim().to_owned())
    }
}

/// Запуск без повышенных прав: через Проводник, а не из этого (повышенного) процесса.
pub fn launch_as_user(exe: &Path) {
    let r = Command::new("explorer.exe").arg(exe).spawn();
    log(&format!(
        "запуск {} через Проводник: {:?}",
        exe.display(),
        r.is_ok()
    ));
}

/// Файл удалится при следующей загрузке (для копии деинсталлятора во временной папке).
pub fn delete_on_reboot(path: &Path) {
    let p = wide(path.as_os_str());
    unsafe { MoveFileExW(p.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
}

// --- служба ---

pub fn service_exists() -> bool {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS))
        .is_ok()
}

pub fn stop_service() -> Result<(), String> {
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("диспетчер служб: {e}"))?;
    let s = m
        .open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| format!("служба: {e}"))?;
    let state = s.query_status().map_err(|e| e.to_string())?.current_state;
    if state == ServiceState::Stopped {
        return Ok(());
    }
    if state != ServiceState::StopPending {
        s.stop()
            .map_err(|e| format!("служба не остановлена: {e}"))?;
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if s.query_status()
            .is_ok_and(|st| st.current_state == ServiceState::Stopped)
        {
            log("служба остановлена");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err("служба не остановилась за 20 секунд".into())
}

pub fn start_service() -> Result<(), String> {
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("диспетчер служб: {e}"))?;
    let s = m
        .open_service(SERVICE_NAME, ServiceAccess::START)
        .map_err(|e| format!("служба: {e}"))?;
    s.start::<&str>(&[])
        .map_err(|e| format!("служба не запущена: {e}"))
}

pub fn delete_service() -> Result<(), String> {
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("диспетчер служб: {e}"))?;
    let s = m
        .open_service(SERVICE_NAME, ServiceAccess::DELETE)
        .map_err(|e| format!("служба: {e}"))?;
    s.delete().map_err(|e| format!("служба не удалена: {e}"))
}

// --- файлы ---

/// Запись с повторами: только что закрытый процесс может ещё держать файл.
pub fn write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("new");
    let mut last = String::new();
    for _ in 0..20 {
        let r = std::fs::write(&tmp, data).and_then(|()| std::fs::rename(&tmp, path));
        match r {
            Ok(()) => return Ok(()),
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let _ = std::fs::remove_file(&tmp);
    Err(format!("не удалось записать {}: {last}", path.display()))
}

pub fn remove_dir(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let mut last = String::new();
    for _ in 0..20 {
        match std::fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => last = e.to_string(),
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(format!("не удалось удалить {}: {last}", path.display()))
}

// --- ярлык ---

pub fn create_shortcut(link: &Path, target: &Path, description: &str) -> Result<(), String> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        IPersistFile,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::{HSTRING, Interface};

    if let Some(dir) = link.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    unsafe {
        // S_FALSE (уже инициализирован) — тоже успех
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let sl: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("ярлык: {e}"))?;
        let t = HSTRING::from(target.as_os_str());
        sl.SetPath(&t).map_err(|e| e.to_string())?;
        if let Some(dir) = target.parent() {
            sl.SetWorkingDirectory(&HSTRING::from(dir.as_os_str()))
                .map_err(|e| e.to_string())?;
        }
        sl.SetDescription(&HSTRING::from(description))
            .map_err(|e| e.to_string())?;
        sl.SetIconLocation(&t, 0).map_err(|e| e.to_string())?;
        let pf: IPersistFile = sl.cast().map_err(|e| e.to_string())?;
        pf.Save(&HSTRING::from(link.as_os_str()), true)
            .map_err(|e| format!("ярлык {} не сохранён: {e}", link.display()))?;
    }
    Ok(())
}

// --- окно ---
/// Иконки окна (панель задач, Alt+Tab, заголовок) из ресурса exe — nugget.ico
/// с отдельными кадрами под каждый размер, а не уменьшенная картинка.
pub fn set_window_icon(hwnd: HWND) {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTCOLOR, LoadImageW, SM_CXICON,
        SM_CXSMICON, SendMessageW, WM_SETICON,
    };
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let module = GetModuleHandleW(std::ptr::null());
        for (kind, metric) in [(ICON_BIG, SM_CXICON), (ICON_SMALL, SM_CXSMICON)] {
            let size = GetSystemMetrics(metric);
            // ресурс иконки с номером 1 (см. .rc): MAKEINTRESOURCE(1)
            let icon = LoadImageW(module, 1 as _, IMAGE_ICON, size, size, LR_DEFAULTCOLOR);
            if !icon.is_null() {
                SendMessageW(hwnd, WM_SETICON, kind as usize, icon as isize);
            }
        }
    }
}

pub fn style_title_bar(hwnd: HWND, dark: bool) {
    let (caption, text): (u32, u32) = if dark {
        (0x0014_150e, 0x00e3_e4dd)
    } else {
        (0x00fa_fbf4, 0x001d_1d16)
    };
    unsafe {
        let flag: i32 = dark.into();
        if DwmSetWindowAttribute(hwnd, 20, (&flag as *const i32).cast(), 4) != 0 {
            DwmSetWindowAttribute(hwnd, 19, (&flag as *const i32).cast(), 4);
        }
        DwmSetWindowAttribute(hwnd, 35, (&caption as *const u32).cast(), 4);
        DwmSetWindowAttribute(hwnd, 36, (&text as *const u32).cast(), 4);
    }
}
