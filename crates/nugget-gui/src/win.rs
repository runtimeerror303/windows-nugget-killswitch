//! Обёртки WinAPI для окна: права, перезапуск через UAC, заголовок окна в тёмной теме,
//! выбор файла, реестр, местное время, единственный экземпляр.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::Once;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, FILETIME, GetLastError, HANDLE, HWND,
    LocalFree, SYSTEMTIME, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx,
};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_DWORD, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    RegGetValueW, RegSetKeyValueW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, GetCurrentProcess, INFINITE, OpenEventW,
    OpenProcessToken, SetEvent, WaitForSingleObject,
};
use windows_sys::Win32::System::Time::{
    FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_PATHMUSTEXIST,
    OPENFILENAMEW,
};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    ASFW_ANY, AllowSetForegroundWindow, IsIconic, SW_RESTORE, SW_SHOWNORMAL, SetForegroundWindow,
    ShowWindow,
};

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Аргумент командной строки в кавычках, если нужно.
pub fn quote(arg: &str) -> String {
    if arg.is_empty() || arg.contains([' ', '\t', '"']) {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_owned()
    }
}

/// Процесс работает с повышенными правами (токен администратора после UAC).
pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

/// Запуск этого же exe через UAC. `Ok(false)` — пользователь отказал.
pub fn run_elevated(params: &str) -> Result<bool, String> {
    static COM: Once = Once::new();
    COM.call_once(|| unsafe {
        CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
    });
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let (v, f, p) = (wide("runas"), wide(exe.as_os_str()), wide(params));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOASYNC;
    info.lpVerb = v.as_ptr();
    info.lpFile = f.as_ptr();
    info.lpParameters = p.as_ptr();
    info.nShow = SW_SHOWNORMAL;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let e = unsafe { GetLastError() };
        if e == ERROR_CANCELLED {
            return Ok(false);
        }
        return Err(std::io::Error::from_raw_os_error(e as i32).to_string());
    }
    Ok(true)
}

/// Тёмный или светлый заголовок окна в цвет поверхности (цвет заголовка — Windows 11).
pub fn style_title_bar(hwnd: HWND, dark: bool, caption: (u8, u8, u8), text: (u8, u8, u8)) {
    let rgb = |(r, g, b): (u8, u8, u8)| u32::from(r) | (u32::from(g) << 8) | (u32::from(b) << 16);
    unsafe {
        let flag: i32 = dark.into();
        // 20 — DWMWA_USE_IMMERSIVE_DARK_MODE; 19 — то же в ранних сборках Windows 10.
        if DwmSetWindowAttribute(hwnd, 20, (&flag as *const i32).cast(), 4) != 0 {
            DwmSetWindowAttribute(hwnd, 19, (&flag as *const i32).cast(), 4);
        }
        let c = rgb(caption);
        let t = rgb(text);
        // 35 — DWMWA_CAPTION_COLOR, 36 — DWMWA_TEXT_COLOR.
        DwmSetWindowAttribute(hwnd, 35, (&c as *const u32).cast(), 4);
        DwmSetWindowAttribute(hwnd, 36, (&t as *const u32).cast(), 4);
    }
}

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

/// Диалог выбора exe. Модальный: прокачивает сообщения, вызывать без заимствований состояния.
pub fn pick_exe(owner: HWND) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let filter: Vec<u16> = "Программы (*.exe)\0*.exe\0Все файлы\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = wide("Выберите программу");
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY | OFN_DONTADDTORECENT;
    if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

const PREFS_KEY: &str = r"Software\NuggetKillswitch";

/// Тема окна: 0 — как в системе, 1 — светлая, 2 — тёмная. Хранится в HKCU.
pub fn load_theme() -> i32 {
    let (k, v) = (wide(PREFS_KEY), wide("Theme"));
    let mut data = 0u32;
    let mut size = 4u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut data as *mut u32).cast(),
            &mut size,
        )
    };
    if r == 0 && data <= 2 { data as i32 } else { 0 }
}

pub fn save_theme(mode: i32) {
    let (k, v) = (wide(PREFS_KEY), wide("Theme"));
    let data = mode.clamp(0, 2) as u32;
    unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            k.as_ptr(),
            v.as_ptr(),
            REG_DWORD,
            (&data as *const u32).cast(),
            4,
        );
    }
}

/// Windows 11 и новее (сборка 22000+): есть Segoe UI Variable и цвет заголовка окна.
pub fn is_windows_11() -> bool {
    let (k, v) = (
        wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
        wide("CurrentBuildNumber"),
    );
    let mut buf = [0u16; 16];
    let mut size = (buf.len() * 2) as u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if r != 0 {
        return false;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
        .parse::<u32>()
        .is_ok_and(|b| b >= 22_000)
}

/// Смещение местного времени от UTC в секундах для момента `unix_ms` (с учётом летнего времени).
pub fn tz_offset(unix_ms: u64) -> i64 {
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let ft100 = unix_ms * 10_000 + EPOCH_DIFF_100NS;
    let ft = FILETIME {
        dwLowDateTime: ft100 as u32,
        dwHighDateTime: (ft100 >> 32) as u32,
    };
    unsafe {
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        let mut loc: SYSTEMTIME = std::mem::zeroed();
        let mut lft: FILETIME = std::mem::zeroed();
        if FileTimeToSystemTime(&ft, &mut utc) == 0
            || SystemTimeToTzSpecificLocalTime(null(), &utc, &mut loc) == 0
            || SystemTimeToFileTime(&loc, &mut lft) == 0
        {
            return 0;
        }
        let l = (u64::from(lft.dwHighDateTime) << 32) | u64::from(lft.dwLowDateTime);
        (l as i64 - ft100 as i64) / 10_000_000
    }
}

pub fn bring_to_front(hwnd: HWND) {
    unsafe {
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        SetForegroundWindow(hwnd);
    }
}

/// Объекты единственного экземпляра доступны интерактивным пользователям и администраторам:
/// окно с повышенными правами и обычное должны видеть друг друга.
const INSTANCE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)";

struct Sa {
    sa: SECURITY_ATTRIBUTES,
}

impl Sa {
    fn new() -> Option<Sa> {
        let sddl = wide(INSTANCE_SDDL);
        let mut sd = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        (ok != 0).then(|| Sa {
            sa: SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            },
        })
    }

    fn ptr(this: &Option<Sa>) -> *const SECURITY_ATTRIBUTES {
        this.as_ref().map_or(null(), |s| &s.sa)
    }
}

impl Drop for Sa {
    fn drop(&mut self) {
        unsafe { LocalFree(self.sa.lpSecurityDescriptor) };
    }
}

/// Единственное окно на сеанс. Мьютекс принадлежит потоку UI до выхода из процесса.
pub struct Instance {
    _mutex: HANDLE,
    event: HANDLE,
}

unsafe impl Send for Instance {}

impl Instance {
    /// `wait_ms` > 0 — подождать, пока прежнее окно закроется (перезапуск через UAC).
    pub fn acquire(name: &str, wait_ms: u32) -> Option<Instance> {
        let sa = Sa::new();
        let m = wide(format!(r"Local\{name}"));
        let mutex = unsafe { CreateMutexW(Sa::ptr(&sa), 1, m.as_ptr()) };
        let err = unsafe { GetLastError() };
        if mutex.is_null() {
            // Обычно ERROR_ACCESS_DENIED: мьютекс уже создан другим окном.
            return None;
        }
        if err == ERROR_ALREADY_EXISTS {
            let r = if wait_ms > 0 {
                unsafe { WaitForSingleObject(mutex, wait_ms) }
            } else {
                u32::MAX
            };
            if r != WAIT_OBJECT_0 && r != WAIT_ABANDONED {
                unsafe { CloseHandle(mutex) };
                return None;
            }
        }
        let e = wide(format!(r"Local\{name}-show"));
        let event = unsafe { CreateEventW(Sa::ptr(&sa), 0, 0, e.as_ptr()) };
        Some(Instance {
            _mutex: mutex,
            event,
        })
    }

    /// Просит уже открытое окно выйти на передний план.
    pub fn signal_existing(name: &str) {
        let e = wide(format!(r"Local\{name}-show"));
        unsafe {
            let h = OpenEventW(EVENT_MODIFY_STATE, 0, e.as_ptr());
            if !h.is_null() {
                AllowSetForegroundWindow(ASFW_ANY);
                SetEvent(h);
                CloseHandle(h);
            }
        }
    }

    /// Поток, который ждёт просьб показать окно.
    pub fn listen(&self, on_show: impl Fn() + Send + 'static) {
        let event = self.event as usize;
        if event == 0 {
            return;
        }
        std::thread::spawn(move || {
            loop {
                if unsafe { WaitForSingleObject(event as HANDLE, INFINITE) } != WAIT_OBJECT_0 {
                    return;
                }
                on_show();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(quote("pause:15"), "pause:15");
        assert_eq!(quote(r"\\.\pipe\a b"), r#""\\.\pipe\a b""#);
    }
}
