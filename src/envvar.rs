//! Claude Code через мост: пользовательские HTTPS_PROXY и HTTP_PROXY (HKCU\Environment).
//! NO_PROXY не трогаем — он у владельца свой.
use crate::winsys::{reg_set, reg_str, wide};
use windows_sys::Win32::System::Registry::*;

const KEY: &str = "Environment";
const VARS: [&str; 2] = ["HTTPS_PROXY", "HTTP_PROXY"];

pub fn get(name: &str) -> Option<String> { reg_str(HKEY_CURRENT_USER, KEY, name) }

pub fn url(port: u16) -> String { format!("http://127.0.0.1:{port}") }

/// Сейчас HTTPS_PROXY указывает на наш мост.
pub fn ours(port: u16) -> bool {
    get("HTTPS_PROXY").is_some_and(|v| v.trim_end_matches('/').eq_ignore_ascii_case(&url(port)))
}

pub fn set(on: bool, port: u16) -> Result<(), String> {
    let val = on.then(|| url(port));
    for name in VARS {
        let r = reg_set(HKEY_CURRENT_USER, KEY, name, val.as_deref());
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
