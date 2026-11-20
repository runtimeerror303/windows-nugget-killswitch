//! Иконка трея — наггет (nugget.ico из ресурсов exe) со значком состояния в правом
//! нижнем углу: цветной круг с тёмной обводкой, заметный на светлой и тёмной панели.
//! Если ресурса нет, остаётся один цветной круг.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateCompatibleDC, CreateDIBSection,
    DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDIBits, HBITMAP, SelectObject,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::HiDpi::{GetDpiForSystem, GetSystemMetricsForDpi};
use windows_sys::Win32::UI::Shell::{
    SHGSI_ICON, SHGSI_SMALLICON, SHGetStockIconInfo, SHSTOCKICONINFO, SIID_SHIELD,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, DI_NORMAL, DestroyIcon, DrawIconEx, GetIconInfo, HICON, ICONINFO,
    IMAGE_ICON, LR_DEFAULTCOLOR, LoadImageW, SM_CXSMICON,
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
        let base = nugget_pixels(size);
        let make = |rgb| status_icon(size, base.as_deref(), rgb);
        Icons {
            gray: make((0x8A, 0x8A, 0x8A)),
            green: make((0x2E, 0xB8, 0x5C)),
            yellow: make((0xF2, 0xB7, 0x05)),
            red: make((0xE0, 0x35, 0x35)),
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

/// Значок состояния поверх наггета; без ресурса — только цветной круг во всю иконку.
fn status_icon(size: i32, base: Option<&[u32]>, rgb: (u8, u8, u8)) -> HICON {
    let px = match base {
        Some(b) => with_badge(b, size, rgb),
        None => dot_pixels(size, rgb),
    };
    icon_from_pixels(size, &px)
}

/// Накладывает значок состояния в правый нижний угол. Вокруг значка наггет
/// стирается тонким кольцом, чтобы значок читался и на мелкой иконке.
pub fn with_badge(base: &[u32], size: i32, rgb: (u8, u8, u8)) -> Vec<u32> {
    let n = size as usize;
    let mut px = base.to_vec();
    let d = ((size as f32 * 0.56).round() as i32).max(7);
    let off = (size - d) as usize;
    let dot = dot_pixels(d, rgb);
    let c = (d as f32 - 1.0) / 2.0;
    let r = d as f32 * 0.42;
    let gap = (size as f32 / 16.0).max(1.0);
    for y in 0..d as usize {
        for x in 0..d as usize {
            let i = (off + y) * n + off + x;
            // кольцо-зазор: альфа наггета гаснет у края значка
            let dist = ((x as f32 - c).powi(2) + (y as f32 - c).powi(2)).sqrt();
            let keep = (dist - (r + gap) + 0.5).clamp(0.0, 1.0);
            px[i] = over(dot[y * d as usize + x], scale_alpha(px[i], keep));
        }
    }
    px
}

fn scale_alpha(p: u32, k: f32) -> u32 {
    let a = ((p >> 24) as f32 * k).round() as u32;
    (a << 24) | (p & 0x00FF_FFFF)
}

/// «Поверх» для прямой (не умноженной) альфы, BGRA.
fn over(top: u32, bottom: u32) -> u32 {
    let ta = (top >> 24) as f32 / 255.0;
    let ba = (bottom >> 24) as f32 / 255.0;
    let a = ta + ba * (1.0 - ta);
    if a <= 0.0 {
        return 0;
    }
    let ch = |shift: u32| {
        let t = ((top >> shift) & 0xFF) as f32;
        let b = ((bottom >> shift) & 0xFF) as f32;
        ((t * ta + b * ba * (1.0 - ta)) / a).round() as u32
    };
    (((a * 255.0).round() as u32) << 24) | (ch(16) << 16) | (ch(8) << 8) | ch(0)
}

/// Пиксели наггета (BGRA, прямая альфа) нужного размера из ресурса иконки №1.
fn nugget_pixels(size: i32) -> Option<Vec<u32>> {
    unsafe {
        let module = GetModuleHandleW(null());
        let icon = LoadImageW(module, 1 as _, IMAGE_ICON, size, size, LR_DEFAULTCOLOR);
        if icon.is_null() {
            return None;
        }
        let mut info: ICONINFO = std::mem::zeroed();
        let ok = GetIconInfo(icon, &mut info) != 0;
        let mut px = vec![0u32; (size * size) as usize];
        let mut read = 0;
        if ok && !info.hbmColor.is_null() {
            let mut bmi: BITMAPINFO = std::mem::zeroed();
            bmi.bmiHeader = BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size,
                biHeight: -size,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                ..std::mem::zeroed()
            };
            let dc = CreateCompatibleDC(null_mut());
            read = GetDIBits(
                dc,
                info.hbmColor,
                0,
                size as u32,
                px.as_mut_ptr().cast(),
                &mut bmi,
                DIB_RGB_COLORS,
            );
            DeleteDC(dc);
        }
        if !info.hbmColor.is_null() {
            DeleteObject(info.hbmColor);
        }
        if !info.hbmMask.is_null() {
            DeleteObject(info.hbmMask);
        }
        DestroyIcon(icon);
        // кадр без альфа-канала не используем — иначе вышел бы непрозрачный квадрат
        (read == size && px.iter().any(|p| p >> 24 != 0)).then_some(px)
    }
}

fn icon_from_pixels(size: i32, px: &[u32]) -> HICON {
    let (color, bits) = dib(size);
    if color.is_null() || bits.is_null() {
        return null_mut();
    }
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
    fn badge_sits_bottom_right_and_keeps_the_rest() {
        let n = 32usize;
        let base = vec![0xFF80_4020u32; n * n]; // непрозрачный «наггет»
        let px = with_badge(&base, 32, (0x2E, 0xB8, 0x5C));
        // левый верхний угол не тронут
        assert_eq!(px[0], 0xFF80_4020);
        // центр значка — цвет состояния
        let d = (32.0f32 * 0.56).round() as usize;
        let c = 32 - d + d / 2;
        assert_eq!(px[c * n + c] & 0x00FF_FFFF, 0x2EB85C);
        // зазор: сразу за кругом значка (левее центра) наггет стёрт
        let off = 32 - d;
        let cc = (d as f32 - 1.0) / 2.0;
        let gx = off + (cc - d as f32 * 0.42 - 1.0).round() as usize;
        let gy = off + cc.round() as usize;
        assert!(px[gy * n + gx] >> 24 < 128, "{:08x}", px[gy * n + gx]);
    }

    #[test]
    fn over_blends_straight_alpha() {
        assert_eq!(over(0xFF00_FF00, 0xFFFF_0000), 0xFF00_FF00);
        assert_eq!(over(0x0000_0000, 0xFFFF_0000), 0xFFFF_0000);
        assert_eq!(over(0xFF12_3456, 0x0000_0000), 0xFF12_3456);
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
