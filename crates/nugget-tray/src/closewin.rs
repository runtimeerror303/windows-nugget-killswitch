//! Мягкое закрытие окон программ в сессии пользователя (служба из сессии 0 этого не может).

use std::collections::HashMap;

use windows_sys::Win32::Foundation::{CloseHandle, HWND, LPARAM};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GW_OWNER, GetWindow, GetWindowThreadProcessId, IsWindowVisible, PostMessageW,
    WM_CLOSE,
};

struct Ctx<'a> {
    paths: &'a [String],
    cache: HashMap<u32, Option<String>>,
    posted: usize,
}

fn image_of(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(h);
        ok.then(|| String::from_utf16_lossy(&buf[..len as usize]))
    }
}

unsafe extern "system" fn on_window(hwnd: HWND, lparam: LPARAM) -> i32 {
    let ctx = unsafe { &mut *(lparam as *mut Ctx) };
    unsafe {
        // Только видимые окна верхнего уровня без владельца — главные окна программ.
        if IsWindowVisible(hwnd) == 0 || !GetWindow(hwnd, GW_OWNER).is_null() {
            return 1;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        let path = ctx.cache.entry(pid).or_insert_with(|| image_of(pid));
        if let Some(p) = path
            && ctx.paths.iter().any(|q| q.eq_ignore_ascii_case(p))
            && PostMessageW(hwnd, WM_CLOSE, 0, 0) != 0
        {
            ctx.posted += 1;
        }
    }
    1
}

/// Посылает WM_CLOSE главным окнам программ с указанными путями. Возвращает число окон.
/// Окна повышенных процессов недоступны (UIPI) — их служба завершит сама, если разрешено.
pub fn close_windows_of(paths: &[String]) -> usize {
    let mut ctx = Ctx {
        paths,
        cache: HashMap::new(),
        posted: 0,
    };
    unsafe { EnumWindows(Some(on_window), &mut ctx as *mut Ctx as LPARAM) };
    ctx.posted
}
