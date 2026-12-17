//! Claude Code через мост: пользовательские HTTPS_PROXY и HTTP_PROXY (HKCU\Environment).
//! NO_PROXY не трогаем — он у владельца свой.
use crate::winsys::wide;
use windows_sys::Win32::System::Registry::*;

const KEY: &str = "Environment";
const VARS: [&str; 2] = ["HTTPS_PROXY", "HTTP_PROXY"];

pub fn get(name: &str) -> Option<String> {
    let (key, val) = (wide(KEY), wide(name));
    let mut buf = vec![0u16; 1024];
    let mut n = (buf.len() * 2) as u32;
    // SAFETY: буфер на 1024 UTF-16 символа, размер в байтах передан
    let r = unsafe { RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), val.as_ptr(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut n) };
    if r != 0 { return None; }
    let len = (n as usize / 2).saturating_sub(1);
    Some(String::from_utf16_lossy(&buf[..len]))
}

pub fn url(port: u16) -> String { format!("http://127.0.0.1:{port}") }

/// Сейчас HTTPS_PROXY указывает на наш мост.
pub fn ours(port: u16) -> bool {
    get("HTTPS_PROXY").is_some_and(|v| v.trim_end_matches('/').eq_ignore_ascii_case(&url(port)))
}

pub fn set(on: bool, port: u16) -> Result<(), String> {
    let key = wide(KEY);
    for name in VARS {
        let n = wide(name);
        // SAFETY: строки с NUL живут до конца вызова
        let r = unsafe {
            if on {
                let v = wide(&url(port));
                RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), n.as_ptr(), REG_SZ, v.as_ptr().cast(), (v.len() * 2) as u32)
            } else {
                let r = RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), n.as_ptr());
                if r == 2 { 0 } else { r }
            }
        };
        if r != 0 { return Err(format!("Не удалось записать {name}: ошибка {r}")); }
    }
    broadcast();
    Ok(())
}

/// Сказать Проводнику и программам, что переменные поменялись (новые окна терминала их увидят).
fn broadcast() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE};
    let s = wide("Environment");
    let mut res = 0usize;
    // SAFETY: строка живёт до конца вызова
    unsafe { SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, s.as_ptr() as isize, SMTO_ABORTIFHUNG, 2000, &mut res) };
}
