//! Gemini через прокси. Приложение Gemini для Windows (Electron) не запускается с `--proxy-server`,
//! но читает настройку `proxy` из своего профиля (`%APPDATA%\gemini\Preferences`): пишем туда вход
//! моста `127.0.0.1:<порт+2>` — всё приложение идёт через прокси, браузеры и Windows не трогаем.
//! Открытый Gemini перезапишет профиль при выходе, поэтому пишем, только когда он закрыт: по действию
//! человека закрываем его сами и открываем снова (`sync_now`), в фоне — ждём (`waiting`).
//! Его помощник GeminiConnector и Antigravity (Go) берут прокси из HTTPS_PROXY — эти адреса умный
//! режим моста тоже ведёт через прокси (`bridge::GOOGLE`).
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use serde_json::Value;
use windows_sys::Win32::Foundation::GlobalFree;
use windows_sys::Win32::Networking::WinInet::{
    InternetQueryOptionW, InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
    INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTIONW,
    INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_PROXY_SERVER,
};

/// Вход моста для Gemini: всё, что приходит, — через прокси. Без запасного «напрямую»: мост упал —
/// Gemini без сети, а не с настоящего IP.
pub fn port(bridge: u16) -> u16 { bridge.saturating_add(2) }

pub fn installed() -> bool { crate::winsys::known_folder_local_appdata().join(r"Google\Gemini").is_dir() }

fn prefs() -> std::path::PathBuf { crate::winsys::known_folder_roaming_appdata().join(r"gemini\Preferences") }

/// Наш прокси на любом порту: после смены порта моста старый адрес — тоже наш.
fn is_ours(p: &Value) -> bool {
    p["mode"] == "fixed_servers" && p["server"].as_str().is_some_and(|s| s.starts_with("127.0.0.1:"))
}

/// Профиль Gemini с нашим прокси (`Some(мост)`) или без него (`None`), прочие ключи как были. None — менять нечего.
fn with_proxy(text: Option<&str>, bridge: Option<u16>) -> Result<Option<String>, String> {
    let text = text.map(|t| t.trim_start_matches('\u{feff}')).filter(|t| !t.trim().is_empty()).unwrap_or("{}");
    let mut v: Value = serde_json::from_str(text).map_err(|e| format!("Профиль Gemini (Preferences) не разобрать: {e}"))?;
    let o = v.as_object_mut().ok_or("Профиль Gemini (Preferences) — не объект JSON")?;
    match bridge {
        Some(b) => {
            let want = serde_json::json!({ "mode": "fixed_servers", "server": format!("127.0.0.1:{}", port(b)), "bypass_list": "localhost;127.0.0.1;::1" });
            if o.get("proxy") == Some(&want) { return Ok(None); }
            // shortcut: чужой прокси в профиле Gemini заменяем, не запоминая (сам Gemini его не ставит); понадобится — хранить, как gemini_saved
            o.insert("proxy".into(), want);
        }
        None if o.get("proxy").is_some_and(is_ours) => { o.remove("proxy"); }
        None => return Ok(None),
    }
    serde_json::to_string(&v).map(Some).map_err(|e| e.to_string())
}

/// Запущен ли Gemini; `kill` — заодно завершить все его процессы.
fn gemini(kill: bool) -> bool {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::new());
    let mut any = false;
    for p in sys.processes().values().filter(|p| p.name().eq_ignore_ascii_case("Gemini.exe")) {
        any = true;
        if kill { p.kill(); }
    }
    any
}

fn running() -> bool { gemini(false) }

static WAITING: AtomicBool = AtomicBool::new(false);

/// Профиль надо поменять, но Gemini открыт: ждём, пока закроют (окно зовёт `sync` каждую секунду).
pub fn waiting() -> bool { WAITING.load(Relaxed) }

/// Прописать (`on`) или убрать наш прокси в профиле Gemini. Gemini открыт — только запомнить, что ждём.
pub fn sync(on: bool, bridge: u16) -> Result<(), String> {
    WAITING.store(false, Relaxed);
    if !installed() { return Ok(()); }
    let path = prefs();
    let old = match std::fs::read_to_string(&path) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Не прочитать {}: {e}", path.display())),
    };
    let Some(new) = with_proxy(old.as_deref(), on.then_some(bridge))? else { return Ok(()) };
    if running() { WAITING.store(true, Relaxed); return Ok(()); }
    path.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|_| std::fs::write(&path, new))
        .map_err(|e| format!("Не записать {}: {e}", path.display()))?;
    crate::journal::add(crate::journal::Level::Info, if on {
        format!("Прокси прописан в Gemini: всё приложение идёт через мост :{}", port(bridge))
    } else {
        "Прокси убран из Gemini".to_string()
    });
    Ok(())
}

/// Для действий человека (галочка, порт, удаление): открытый Gemini закрываем сами — жёстко, иначе на
/// выходе он перепишет профиль без нашей настройки, — меняем профиль и открываем Gemini снова.
/// Не закрылся за 5 с — остаётся `waiting`, окно допишет, когда закроют.
pub fn sync_now(on: bool, bridge: u16) -> Result<(), String> {
    // по одному: иначе «выключить», пока «включить» ждёт закрытия Gemini, ничего не сделает, а «включить» допишет прокси
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    sync(on, bridge)?;
    if !waiting() { return Ok(()); }
    gemini(true);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while running() && std::time::Instant::now() < until { std::thread::sleep(std::time::Duration::from_millis(250)); }
    sync(on, bridge)?;
    if !waiting() {
        // тот же файл, что у ярлыка в «Пуске»
        let _ = std::process::Command::new(crate::winsys::known_folder_local_appdata().join(r"Google\Gemini\Gemini.exe")).spawn();
    }
    Ok(())
}

// --- Уборка за v0.5.0: тот ставил PAC моста в настройки прокси Windows. shortcut: убрать вместе с
// gemini_saved в config, когда 0.5.0 ни у кого не останется. Запись в WinINet — как в Clod Helper (MIT).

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
const AUTO_URL: u32 = 4;

impl Conf {
    /// PAC моста v0.5.0 на любом порту.
    fn is_ours(&self) -> bool {
        self.flags & AUTO_URL != 0 && self.pac_url.as_deref().is_some_and(|u| u.starts_with("http://127.0.0.1:") && u.ends_with("/gemini.pac"))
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

fn read() -> Result<Conf, String> {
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
        // браузеры перечитают настройки сами, без перезапуска
        InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
        InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
    }
    Ok(())
}

/// Убрать PAC моста из настроек прокси Windows и вернуть то, что было до v0.5.0.
pub fn undo_pac() -> Result<(), String> {
    let saved = crate::config::load().gemini_saved;
    if read()?.is_ours() {
        write(&saved.clone().filter(|c| !c.is_ours()).unwrap_or(Conf { flags: DIRECT, ..Default::default() }))?;
        crate::journal::add(crate::journal::Level::Info, "Сценарий Gemini убран из настроек прокси Windows: теперь прокси прописан в самом Gemini");
    }
    if saved.is_some() { crate::config::update(|s| s.gemini_saved = None); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_pref() {
        let v = |s: Option<String>| serde_json::from_str::<Value>(&s.unwrap()).unwrap();
        let ours = serde_json::json!({ "mode": "fixed_servers", "server": "127.0.0.1:1490", "bypass_list": "localhost;127.0.0.1;::1" });
        // чужие ключи остаются, BOM не мешает
        let on = v(with_proxy(Some("\u{feff}{\"spellcheck\":{\"dictionaries\":[\"ru\"]}}"), Some(1488)).unwrap());
        assert_eq!(on, serde_json::json!({ "spellcheck": { "dictionaries": ["ru"] }, "proxy": ours }));
        assert_eq!(v(with_proxy(None, Some(1488)).unwrap()), serde_json::json!({ "proxy": ours }));
        // уже стоит — не пишем; сменили порт — переписываем
        assert_eq!(with_proxy(Some(&on.to_string()), Some(1488)).unwrap(), None);
        assert!(with_proxy(Some(&on.to_string()), Some(2000)).unwrap().unwrap().contains("127.0.0.1:2002"));
        // выключение убирает только наш прокси
        assert_eq!(v(with_proxy(Some(&on.to_string()), None).unwrap()), serde_json::json!({ "spellcheck": { "dictionaries": ["ru"] } }));
        assert_eq!(with_proxy(Some(r#"{"proxy":{"mode":"fixed_servers","server":"corp:3128"}}"#), None).unwrap(), None);
        assert_eq!(with_proxy(Some("{}"), None).unwrap(), None);
        // испорченный профиль не затираем
        assert!(with_proxy(Some("{oops"), Some(1488)).is_err() && with_proxy(Some("[1]"), Some(1488)).is_err());
    }

    #[test]
    fn old_pac_is_ours() {
        let pac = |flags, url: &str| Conf { flags, pac_url: Some(url.into()), ..Default::default() };
        assert!(pac(DIRECT | AUTO_URL, "http://127.0.0.1:1490/gemini.pac").is_ours());
        assert!(!pac(DIRECT | AUTO_URL, "http://wpad.corp/proxy.pac").is_ours());
        // адрес остался, а флаг сценария снят — уже не наш
        assert!(!pac(DIRECT, "http://127.0.0.1:1490/gemini.pac").is_ours());
    }
}
