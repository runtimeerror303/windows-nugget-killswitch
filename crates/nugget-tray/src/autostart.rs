//! Автозапуск трея: `HKCU\...\Run` (текущий пользователь) или `HKLM\...\Run`
//! (для всех пользователей — ставит установщик, менять можно только с правами администратора).

use std::ptr::null_mut;

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_SZ, RRF_RT_REG_SZ, RegDeleteKeyValueW,
    RegGetValueW, RegSetKeyValueW,
};

use crate::win::wide;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE: &str = "NuggetKillswitchTray";

fn present(root: HKEY) -> bool {
    let (k, v) = (wide(RUN_KEY), wide(VALUE));
    let mut size = 0u32;
    let r = unsafe {
        RegGetValueW(
            root,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            null_mut(),
            &mut size,
        )
    };
    r == 0
}

/// Автозапуск для текущего пользователя.
pub fn is_enabled() -> bool {
    present(HKEY_CURRENT_USER)
}

/// Автозапуск для всех пользователей (установщик).
pub fn machine_wide() -> bool {
    present(HKEY_LOCAL_MACHINE)
}

pub fn set(enabled: bool) -> Result<(), String> {
    let (k, v) = (wide(RUN_KEY), wide(VALUE));
    let r = if enabled {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let data = wide(format!("\"{}\"", exe.display()));
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                k.as_ptr(),
                v.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        }
    } else {
        unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, k.as_ptr(), v.as_ptr()) }
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(r as i32).to_string())
    }
}
