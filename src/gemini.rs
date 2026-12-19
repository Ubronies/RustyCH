//! Gemini через прокси. Приложение Gemini для Windows (Electron) не запускается с `--proxy-server`
//! и ходит через системный прокси Windows: ставим туда PAC с моста (`127.0.0.1:<порт+2>/gemini.pac`) —
//! адреса Gemini идут через мост, остальное напрямую. Прежние настройки сохраняются и возвращаются
//! при выключении. Его помощник GeminiConnector (Go) берёт прокси из HTTPS_PROXY — эти адреса умный
//! режим моста тоже ведёт через прокси (`bridge::GOOGLE`). Запись в WinINet — как в Clod Helper (MIT).
use windows_sys::Win32::Foundation::GlobalFree;
use windows_sys::Win32::Networking::WinInet::{
    InternetQueryOptionW, InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
    INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTIONW,
    INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_PROXY_SERVER,
};

/// Вход моста для Gemini: всё, что приходит, — через прокси.
pub fn port(bridge: u16) -> u16 { bridge.saturating_add(2) }

pub fn pac_url(bridge: u16) -> String { format!("http://127.0.0.1:{}/gemini.pac", port(bridge)) }

/// Сценарий для Windows и браузеров. Без запасного DIRECT: мост упал — Gemini без сети, а не с настоящего IP.
pub fn pac(bridge: u16) -> String {
    let list = crate::bridge::GOOGLE.iter().map(|d| format!("\"{d}\"")).collect::<Vec<_>>().join(", ");
    format!(
        "function FindProxyForURL(url, host) {{\n  host = host.toLowerCase().replace(/\\.$/, \"\");\n  var d = [{list}];\n  \
         for (var i = 0; i < d.length; i++)\n    if (host == d[i] || dnsDomainIs(host, \".\" + d[i])) return \"PROXY 127.0.0.1:{}\";\n  \
         return \"DIRECT\";\n}}\n",
        port(bridge)
    )
}

/// Настройки прокси Windows (соединение по умолчанию), как в «Параметры → Прокси».
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Conf {
    /// 1 — напрямую, 2 — прокси, 4 — сценарий (PAC), 8 — автоопределение.
    pub flags: u32,
    pub server: Option<String>,
    pub bypass: Option<String>,
    pub pac_url: Option<String>,
}

const DIRECT: u32 = 1;
const MANUAL: u32 = 2;
const AUTO_URL: u32 = 4;

impl Conf {
    /// Только наш PAC. Автоопределение (WPAD) выключено: Windows и Chrome пробуют его раньше PAC и ждут тайм-аут.
    fn ours(bridge: u16) -> Conf { Conf { flags: DIRECT | AUTO_URL, pac_url: Some(pac_url(bridge)), ..Default::default() } }

    /// Наш PAC на любом порту: после смены порта моста старый адрес — тоже наш.
    pub fn is_ours(&self) -> bool {
        self.flags & AUTO_URL != 0 && self.pac_url.as_deref().is_some_and(|u| u.starts_with("http://127.0.0.1:") && u.ends_with("/gemini.pac"))
    }

    /// Чужой прокси или сценарий, который включение заменит.
    fn foreign(&self) -> Option<String> {
        let some = |s: &Option<String>| s.as_deref().filter(|s| !s.is_empty()).map(str::to_string);
        if self.flags & AUTO_URL != 0 && let Some(u) = some(&self.pac_url) { return Some(format!("сценарий {u}")); }
        if self.flags & MANUAL != 0 && let Some(s) = some(&self.server) { return Some(format!("прокси {s}")); }
        None
    }
}

fn option(id: u32) -> INTERNET_PER_CONN_OPTIONW {
    // SAFETY: POD-структура WinInet, нули — пустое значение
    let mut o: INTERNET_PER_CONN_OPTIONW = unsafe { std::mem::zeroed() };
    o.dwOption = id;
    o
}

fn list(opts: &mut [INTERNET_PER_CONN_OPTIONW; 4]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: std::ptr::null_mut(), // соединение по умолчанию (LAN)
        dwOptionCount: 4,
        dwOptionError: 0,
        pOptions: opts.as_mut_ptr(),
    }
}

fn options() -> [INTERNET_PER_CONN_OPTIONW; 4] {
    [INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_PROXY_SERVER, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_AUTOCONFIG_URL].map(option)
}

/// Строка от WinInet: прочитать и освободить.
unsafe fn take(p: *mut u16) -> Option<String> {
    if p.is_null() { return None; }
    // SAFETY: WinInet отдаёт строку с NUL, выделенную GlobalAlloc
    unsafe {
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        GlobalFree(p as _);
        Some(s)
    }
}

pub fn read() -> Result<Conf, String> {
    let mut opts = options();
    let mut l = list(&mut opts);
    let mut size = l.dwSize;
    // SAFETY: l и opts живы на время вызова; для FLAGS заполнен dwValue, для остальных — pszValue
    unsafe {
        if InternetQueryOptionW(std::ptr::null(), INTERNET_OPTION_PER_CONNECTION_OPTION, &mut l as *mut _ as _, &mut size) == 0 {
            return Err(format!("Не прочитать настройки прокси Windows: {}", std::io::Error::last_os_error()));
        }
        Ok(Conf { flags: opts[0].Value.dwValue, server: take(opts[1].Value.pszValue), bypass: take(opts[2].Value.pszValue), pac_url: take(opts[3].Value.pszValue) })
    }
}

fn write(c: &Conf) -> Result<(), String> {
    let w = |s: &Option<String>| crate::winsys::wide(s.as_deref().unwrap_or(""));
    let (mut server, mut bypass, mut url) = (w(&c.server), w(&c.bypass), w(&c.pac_url));
    let mut opts = options();
    opts[0].Value.dwValue = c.flags;
    opts[1].Value.pszValue = server.as_mut_ptr();
    opts[2].Value.pszValue = bypass.as_mut_ptr();
    opts[3].Value.pszValue = url.as_mut_ptr();
    let l = list(&mut opts);
    // SAFETY: строки и opts живы до конца вызовов, WinInet копирует значения
    unsafe {
        if InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_PER_CONNECTION_OPTION, &l as *const _ as _, l.dwSize) == 0 {
            return Err(format!("Не записать настройки прокси Windows: {}", std::io::Error::last_os_error()));
        }
        // браузеры и Gemini перечитают настройки сами, без перезапуска
        InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
        InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
    }
    Ok(())
}

/// Включить или выключить. Включение запоминает прежние настройки (если там не наш PAC), выключение их возвращает.
pub fn set(on: bool, bridge: u16) -> Result<(), String> {
    let now = read()?;
    if on {
        if !now.is_ours() {
            if let Some(f) = now.foreign() {
                crate::journal::add(crate::journal::Level::Warn, format!("В настройках прокси Windows был {f} — вернётся, когда Gemini выключат"));
            }
            crate::config::update(|s| s.gemini_saved = Some(now.clone()));
        }
        write(&Conf::ours(bridge))?;
    } else if now.is_ours() {
        let saved = crate::config::load().gemini_saved;
        write(&saved.filter(|c| !c.is_ours()).unwrap_or(Conf { flags: DIRECT, ..Default::default() }))?;
    }
    crate::config::update(|s| { s.gemini = on; if !on { s.gemini_saved = None; } });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pac_and_ours() {
        let p = pac(1488);
        assert!(p.contains("\"gemini.google.com\"") && p.contains("PROXY 127.0.0.1:1490") && p.contains("return \"DIRECT\""));
        assert!(Conf::ours(1488).is_ours());
        // после смены порта моста старый адрес — всё ещё наш, его и надо заменить
        assert!(Conf { flags: DIRECT | AUTO_URL, pac_url: Some(pac_url(2000)), ..Default::default() }.is_ours());
        let corp = Conf { flags: DIRECT | AUTO_URL, pac_url: Some("http://wpad.corp/proxy.pac".into()), ..Default::default() };
        assert!(!corp.is_ours() && corp.foreign().is_some());
        // адрес остался, а флаг сценария снят — это не наш и не чужой
        assert!(!Conf { flags: DIRECT, pac_url: Some(pac_url(1488)), ..Default::default() }.is_ours());
        assert_eq!(Conf { flags: DIRECT | 8, ..Default::default() }.foreign(), None);
    }
}
