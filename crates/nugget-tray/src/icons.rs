//! Иконки рисуются в коде: цветной круг со сглаженным краем и тёмной обводкой,
//! заметной и на светлой, и на тёмной панели задач. Ресурсы не нужны.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateCompatibleDC, CreateDIBSection,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, HBITMAP, SelectObject,
};
use windows_sys::Win32::UI::HiDpi::{GetDpiForSystem, GetSystemMetricsForDpi};
use windows_sys::Win32::UI::Shell::{
    SHGSI_ICON, SHGSI_SMALLICON, SHGetStockIconInfo, SHSTOCKICONINFO, SIID_SHIELD,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, DI_NORMAL, DestroyIcon, DrawIconEx, HICON, ICONINFO, SM_CXSMICON,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Gray,
    Green,
    Yellow,
    Red,
}

pub struct Icons {
    gray: HICON,
    green: HICON,
    yellow: HICON,
    red: HICON,
    /// Значок щита UAC для пунктов меню (может отсутствовать).
    pub shield: HBITMAP,
}

impl Icons {
    pub fn new() -> Self {
        let size = small_icon_size();
        Icons {
            gray: dot_icon(size, (0x8A, 0x8A, 0x8A)),
            green: dot_icon(size, (0x2E, 0xB8, 0x5C)),
            yellow: dot_icon(size, (0xF2, 0xB7, 0x05)),
            red: dot_icon(size, (0xE0, 0x35, 0x35)),
            shield: shield_bitmap(size),
        }
    }

    pub fn get(&self, kind: Kind) -> HICON {
        match kind {
            Kind::Gray => self.gray,
            Kind::Green => self.green,
            Kind::Yellow => self.yellow,
            Kind::Red => self.red,
        }
    }
}

impl Drop for Icons {
    fn drop(&mut self) {
        unsafe {
            for i in [self.gray, self.green, self.yellow, self.red] {
                if !i.is_null() {
                    DestroyIcon(i);
                }
            }
            if !self.shield.is_null() {
                DeleteObject(self.shield);
            }
        }
    }
}

fn small_icon_size() -> i32 {
    let s = unsafe { GetSystemMetricsForDpi(SM_CXSMICON, GetDpiForSystem()) };
    if s > 0 { s } else { 16 }
}

/// 32-битная DIB-секция «сверху вниз»; возвращает битмап и указатель на пиксели BGRA.
fn dib(size: i32) -> (HBITMAP, *mut u32) {
    let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: size,
        biHeight: -size,
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB,
        ..unsafe { std::mem::zeroed() }
    };
    let mut bits: *mut c_void = null_mut();
    let bmp =
        unsafe { CreateDIBSection(null_mut(), &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0) };
    (bmp, bits as *mut u32)
}

/// Пиксели круга (BGRA, прямая альфа) — отдельно от WinAPI ради тестов.
pub fn dot_pixels(size: i32, rgb: (u8, u8, u8)) -> Vec<u32> {
    let n = size as usize;
    let mut px = vec![0u32; n * n];
    let c = (size as f32 - 1.0) / 2.0;
    let r = size as f32 * 0.42;
    let border = (size as f32 / 16.0).max(1.0);
    let dark = |v: u8| (v as f32 * 0.55) as u32;
    for y in 0..n {
        for x in 0..n {
            let d = ((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt();
            let alpha = (r + 0.5 - d).clamp(0.0, 1.0);
            if alpha <= 0.0 {
                continue;
            }
            let (cr, cg, cb) = if d > r - border {
                (dark(rgb.0), dark(rgb.1), dark(rgb.2))
            } else {
                (rgb.0 as u32, rgb.1 as u32, rgb.2 as u32)
            };
            let a = (alpha * 255.0).round() as u32;
            px[y * n + x] = (a << 24) | (cr << 16) | (cg << 8) | cb;
        }
    }
    px
}

fn dot_icon(size: i32, rgb: (u8, u8, u8)) -> HICON {
    let (color, bits) = dib(size);
    if color.is_null() || bits.is_null() {
        return null_mut();
    }
    let px = dot_pixels(size, rgb);
    unsafe {
        std::ptr::copy_nonoverlapping(px.as_ptr(), bits, px.len());
        let mask = CreateBitmap(size, size, 1, 1, null());
        let info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask,
            hbmColor: color,
        };
        let icon = CreateIconIndirect(&info);
        DeleteObject(mask);
        DeleteObject(color);
        icon
    }
}

fn shield_bitmap(size: i32) -> HBITMAP {
    unsafe {
        let mut info: SHSTOCKICONINFO = std::mem::zeroed();
        info.cbSize = size_of::<SHSTOCKICONINFO>() as u32;
        if SHGetStockIconInfo(SIID_SHIELD, SHGSI_ICON | SHGSI_SMALLICON, &mut info) != 0
            || info.hIcon.is_null()
        {
            return null_mut();
        }
        let (bmp, _) = dib(size);
        if !bmp.is_null() {
            let dc = CreateCompatibleDC(null_mut());
            let old = SelectObject(dc, bmp);
            DrawIconEx(dc, 0, 0, info.hIcon, size, size, 0, null_mut(), DI_NORMAL);
            SelectObject(dc, old);
            DeleteDC(dc);
        }
        DestroyIcon(info.hIcon);
        bmp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_is_opaque_in_center_and_clear_in_corners() {
        let px = dot_pixels(16, (0x2E, 0xB8, 0x5C));
        let center = px[8 * 16 + 8];
        assert_eq!(center >> 24, 255);
        assert_eq!(center & 0x00FF_FFFF, 0x2EB85C);
        assert_eq!(px[0], 0);
        assert_eq!(px[15], 0);
        assert_eq!(px[15 * 16 + 15], 0);
    }

    #[test]
    fn border_is_darker() {
        let px = dot_pixels(32, (200, 200, 200));
        // точка у края круга по горизонтали через центр
        let row = 16 * 32;
        let edge = (0..32)
            .map(|x| px[row + x])
            .find(|p| p >> 24 == 255)
            .unwrap();
        assert!((edge & 0xFF) < 200);
    }
}
