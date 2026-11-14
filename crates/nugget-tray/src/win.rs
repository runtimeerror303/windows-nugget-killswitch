//! Мелкие обёртки WinAPI.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::Once;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError, HANDLE, HWND};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx,
};
use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDNO, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_OK,
    MB_SETFOREGROUND, MB_YESNO, MB_YESNOCANCEL, MessageBoxW, SW_SHOWNORMAL,
};

use crate::text::APP;

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

/// Копирует строку в массив фиксированной длины с завершающим нулём (с обрезкой).
pub fn fill(dst: &mut [u16], s: &str) {
    let mut n = 0;
    for (i, u) in s
        .encode_utf16()
        .take(dst.len().saturating_sub(1))
        .enumerate()
    {
        dst[i] = u;
        n = i + 1;
    }
    dst[n] = 0;
}

pub fn error_box(hwnd: HWND, text: &str) {
    message(hwnd, text, MB_OK | MB_ICONERROR);
}

pub fn info_box(hwnd: HWND, text: &str) {
    message(hwnd, text, MB_OK | MB_ICONINFORMATION);
}

pub fn ask_yes_no(hwnd: HWND, text: &str) -> bool {
    message(hwnd, text, MB_YESNO | MB_ICONWARNING) == IDYES
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    Cancel,
}

/// «Да / Нет / Отмена». Закрытие окна крестиком — «Отмена».
pub fn ask_three(hwnd: HWND, text: &str) -> Answer {
    match message(hwnd, text, MB_YESNOCANCEL | MB_ICONQUESTION) {
        IDYES => Answer::Yes,
        IDNO => Answer::No,
        _ => Answer::Cancel,
    }
}

fn message(hwnd: HWND, text: &str, flags: u32) -> i32 {
    let (t, c) = (wide(text), wide(APP));
    unsafe { MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), flags | MB_SETFOREGROUND) }
}

pub enum Launch {
    Started(Option<HANDLE>),
    Cancelled,
}

/// Запуск через оболочку. `verb` — "open" или "runas" (повышение через UAC).
pub fn shell_execute(
    verb: &str,
    file: &OsStr,
    params: &str,
    want_process: bool,
) -> Result<Launch, String> {
    // ShellExecuteEx требует COM. Все вызовы идут из потока UI, поэтому
    // инициализация один раз на процесс корректна.
    static COM: Once = Once::new();
    COM.call_once(|| unsafe {
        CoInitializeEx(
            null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
    });
    let (v, f, p) = (wide(verb), wide(file), wide(params));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = if want_process {
        SEE_MASK_NOCLOSEPROCESS
    } else {
        0
    };
    info.lpVerb = v.as_ptr();
    info.lpFile = f.as_ptr();
    info.lpParameters = if params.is_empty() {
        null_mut()
    } else {
        p.as_ptr()
    };
    info.nShow = SW_SHOWNORMAL;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let e = unsafe { GetLastError() };
        if e == ERROR_CANCELLED {
            return Ok(Launch::Cancelled);
        }
        return Err(std::io::Error::from_raw_os_error(e as i32).to_string());
    }
    let h = info.hProcess;
    Ok(Launch::Started(if h.is_null() { None } else { Some(h) }))
}

pub fn wait_and_close(h: HANDLE) {
    unsafe {
        WaitForSingleObject(h, INFINITE);
        CloseHandle(h);
    }
}

/// Аргумент командной строки в кавычках, если нужно.
pub fn quote(arg: &str) -> String {
    if arg.is_empty() || arg.contains([' ', '\t', '"']) {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_truncates_and_terminates() {
        let mut buf = [0xFFFFu16; 4];
        fill(&mut buf, "абвгд");
        assert_eq!(buf[3], 0);
        assert_eq!(String::from_utf16(&buf[..3]).unwrap(), "абв");
        let mut buf = [0xFFFFu16; 8];
        fill(&mut buf, "ab");
        assert_eq!(&buf[..3], &[b'a' as u16, b'b' as u16, 0]);
    }

    #[test]
    fn quoting() {
        assert_eq!(quote("pause"), "pause");
        assert_eq!(quote(r"\\.\pipe\a b"), r#""\\.\pipe\a b""#);
    }
}
