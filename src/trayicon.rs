//! Значок в трее: «точка закрепления» — кольцо с точкой в центре, цвет по состоянию.
//! Голубой лёд — IP закреплён и прокси отвечает; янтарь — на резерве или через VPN; красный — Claude без сети.
use windows_sys::Win32::UI::WindowsAndMessaging::HICON;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State { Good, Warn, Bad }

fn color(s: State) -> (u8, u8, u8) {
    match s { State::Good => (0x4c, 0xb8, 0xe8), State::Warn => (0xf0, 0xa0, 0x3c), State::Bad => (0xe5, 0x48, 0x4d) }
}

/// ARGB (premultiplied) пиксели s×s.
pub fn pixels(state: State, s: i32) -> Vec<u32> {
    let (r, g, b) = color(state);
    let n = s as f32;
    let c = n / 2.0;
    let outer = n / 2.0 - 0.5;
    let ring_in = outer * 0.62;
    let ring_out = outer * 0.80;
    let dot = outer * 0.26;
    // покрытие окружности радиуса rad (1 px сглаживания)
    let cov = |d: f32, rad: f32| (rad - d + 0.5).clamp(0.0, 1.0);
    let mut px = Vec::with_capacity((s * s) as usize);
    for y in 0..s {
        for x in 0..s {
            let d = ((x as f32 + 0.5 - c).powi(2) + (y as f32 + 0.5 - c).powi(2)).sqrt();
            let disc = cov(d, outer);
            // белое: кольцо и точка
            let white = (cov(d, ring_out) - cov(d, ring_in)).max(0.0).max(cov(d, dot));
            let a = disc;
            let mix = |ch: u8| ((ch as f32 * (1.0 - white) + 255.0 * white) * a) as u32;
            px.push(((a * 255.0) as u32) << 24 | mix(r) << 16 | mix(g) << 8 | mix(b));
        }
    }
    px
}

pub fn render(state: State, s: i32) -> HICON { make_icon(&pixels(state, s), s) }

/// Значок из ARGB-пикселей (прозрачность — альфа-канал, маска пустая). Из RustyRAM.
fn make_icon(px: &[u32], s: i32) -> HICON {
    use windows_sys::Win32::Graphics::Gdi::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, ICONINFO};
    // SAFETY: битмапы создаём, копируем пиксели, после CreateIconIndirect удаляем (значок держит копии)
    unsafe {
        let mut bi: BITMAPINFO = std::mem::zeroed();
        bi.bmiHeader = BITMAPINFOHEADER { biSize: size_of::<BITMAPINFOHEADER>() as u32, biWidth: s, biHeight: -s, biPlanes: 1, biBitCount: 32, ..std::mem::zeroed() };
        let mut bits = std::ptr::null_mut();
        let color = CreateDIBSection(std::ptr::null_mut(), &bi, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
        if color.is_null() { return std::ptr::null_mut(); }
        std::ptr::copy_nonoverlapping(px.as_ptr(), bits as *mut u32, px.len());
        let mask_bits = vec![0u8; ((s + 15) / 16 * 2 * s) as usize];
        let mask = CreateBitmap(s, s, 1, 1, mask_bits.as_ptr().cast());
        let ii = ICONINFO { fIcon: 1, xHotspot: 0, yHotspot: 0, hbmMask: mask, hbmColor: color };
        let icon = CreateIconIndirect(&ii);
        DeleteObject(color);
        DeleteObject(mask);
        icon
    }
}

/// Файл .ico из тех же пикселей (16…256 px, PNG не нужен: 32-bit BMP внутри ICO). Для значка exe.
#[cfg_attr(not(test), allow(dead_code))]
pub fn ico_bytes(state: State) -> Vec<u8> {
    let sizes = [16, 24, 32, 48, 64, 256];
    let images: Vec<Vec<u8>> = sizes.iter().map(|&s| {
        let px = pixels(state, s);
        let mut v = Vec::new();
        // BITMAPINFOHEADER, высота удвоена (цвет + маска)
        for x in [40u32, s as u32, (s * 2) as u32] { v.extend_from_slice(&x.to_le_bytes()); }
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&32u16.to_le_bytes());
        v.extend_from_slice(&[0u8; 24]);
        for y in (0..s).rev() { for x in 0..s { v.extend_from_slice(&px[(y * s + x) as usize].to_le_bytes()); } }
        v.extend(std::iter::repeat_n(0u8, ((s + 31) / 32 * 4 * s) as usize));
        v
    }).collect();
    let mut out = Vec::new();
    out.extend_from_slice(&[0, 0, 1, 0]);
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (s, img) in sizes.iter().zip(&images) {
        let b = if *s >= 256 { 0 } else { *s as u8 };
        out.extend_from_slice(&[b, b, 0, 0, 1, 0, 32, 0]);
        out.extend_from_slice(&(img.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images { out.extend(img); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_has_transparent_corners_and_opaque_centre() {
        let p = pixels(State::Good, 32);
        assert_eq!(p[0] >> 24, 0);
        assert_eq!(p[16 * 32 + 16] >> 24, 255);
        assert!(render(State::Bad, 16) != std::ptr::null_mut());
    }

    /// Пересоздать ui/assets/icon.ico: cargo test write_app_icon -- --ignored
    #[test]
    #[ignore = "пишет файл значка в проект"]
    fn write_app_icon() {
        std::fs::write("ui/assets/icon.ico", ico_bytes(State::Good)).unwrap();
    }
}
