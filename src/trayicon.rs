//! Значок в трее: логотип (ui/assets/tray.bin, делает make_icons.py) и точка состояния в углу.
//! Без точки — IP закреплён и прокси отвечает; янтарь — на резерве или через VPN; красный — Claude без сети.
#[cfg(windows)]
use windows_sys::Win32::UI::WindowsAndMessaging::HICON;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State { Good, Warn, Bad }

static TRAY: &[u8] = include_bytes!("../ui/assets/tray.bin");

/// Логотип размера s (или ближайшего меньшего из tray.bin) — ARGB, альфа умножена.
fn logo(s: i32) -> (Vec<u32>, i32) {
    let (mut best, mut at, mut i) = (0, 0, 0);
    while i + 4 <= TRAY.len() {
        let n = u32::from_le_bytes(TRAY[i..i + 4].try_into().unwrap()) as i32;
        if best == 0 || n <= s { (best, at) = (n, i + 4); }
        i += 4 + (n * n * 4) as usize;
    }
    let px = TRAY[at..at + (best * best * 4) as usize].chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    (px, best)
}

/// ARGB (premultiplied) пиксели и их размер.
pub fn pixels(state: State, s: i32) -> (Vec<u32>, i32) {
    let (mut px, s) = logo(s);
    let (r, g, b) = match state { State::Good => return (px, s), State::Warn => (0xf0, 0xa0, 0x3c), State::Bad => (0xe5, 0x48, 0x4d) };
    // точка в правом нижнем углу с тёмной обводкой, чтобы читалась на логотипе
    let n = s as f32;
    let (c, rad) = (n * 0.74, n * 0.24);
    let cov = |d: f32, rad: f32| (rad - d + 0.5).clamp(0.0, 1.0);
    for y in 0..s {
        for x in 0..s {
            let d = ((x as f32 + 0.5 - c).powi(2) + (y as f32 + 0.5 - c).powi(2)).sqrt();
            let (ring, dot) = (cov(d, rad), cov(d, rad - (n / 16.0).max(1.0)));
            if ring == 0.0 { continue; }
            let p = &mut px[(y * s + x) as usize];
            let ch = |sh: u32, col: f32| {
                let under = (*p >> sh & 0xff) as f32;
                let over = 14.0 * (ring - dot) + col * dot; // обводка — тёмно-синий фон логотипа
                ((under * (1.0 - ring) + over) as u32).min(255) << sh
            };
            let a = (((*p >> 24) as f32) * (1.0 - ring) + 255.0 * ring) as u32;
            *p = a << 24 | ch(16, r as f32) | ch(8, g as f32) | ch(0, b as f32);
        }
    }
    (px, s)
}

#[cfg(windows)]
pub fn render(state: State, s: i32) -> HICON { let (px, s) = pixels(state, s); make_icon(&px, s) }

/// macOS: значок строки меню из тех же пикселей (RGBA без умножения на альфу).
#[cfg(target_os = "macos")]
pub fn render(state: State, s: i32) -> tray_icon::Icon {
    let (px, s) = pixels(state, s);
    let rgba: Vec<u8> = px.iter().flat_map(|&p| {
        let a = p >> 24;
        let un = |c: u32| if a == 0 { 0 } else { ((c * 255 + a / 2) / a).min(255) as u8 };
        [un(p >> 16 & 0xff), un(p >> 8 & 0xff), un(p & 0xff), a as u8]
    }).collect();
    tray_icon::Icon::from_rgba(rgba, s as u32, s as u32).expect("значок")
}

/// Значок из ARGB-пикселей (прозрачность — альфа-канал, маска пустая). Из RustyRAM.
#[cfg(windows)]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_logo_and_status_dot() {
        let (good, s) = pixels(State::Good, 32);
        assert_eq!(s, 32);
        assert_eq!(good[0] >> 24, 0, "угол прозрачный");
        assert_eq!(good[16 * 32 + 16] >> 24, 255, "центр непрозрачный");
        let (bad, _) = pixels(State::Bad, 32);
        assert_eq!(bad[0], good[0]);
        assert_ne!(bad[23 * 32 + 23], good[23 * 32 + 23], "точка состояния в углу");
        assert_eq!(pixels(State::Good, 30).1, 24, "берём ближайший меньший размер");
        assert_eq!(pixels(State::Good, 8).1, 16);
        #[cfg(windows)]
        assert!(!render(State::Bad, 16).is_null());
        #[cfg(target_os = "macos")]
        let _ = render(State::Bad, 16);
    }
}
