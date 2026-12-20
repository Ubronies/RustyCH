//! Настройки на диске: %APPDATA%\RustyCH\settings.json (macOS — ~/Library/Application Support/RustyCH). Строки прокси
//! (в них логин и пароль) хранятся зашифрованными DPAPI (macOS — ключом из Keychain) — расшифровать их может только
//! этот пользователь на этом ПК.
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_PORT: u16 = 1488;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Через прокси только Anthropic, остальное напрямую.
    #[default]
    Smart,
    /// Всё, что пришло в мост, — через прокси.
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Settings {
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub mode: Mode,
    /// Прокси по порядку: первый — основной, дальше резервы. Зашифрованы (см. `seal`).
    #[serde(default)]
    pub proxies: Vec<String>,
    /// IP, с которого Claude должен выходить всегда. Пусто — запомнить первый проверенный.
    #[serde(default)]
    pub locked_ip: Option<String>,
    /// Пускать через резерв с другим IP (по умолчанию нельзя: лучше без сети, чем со сменой IP).
    #[serde(default)]
    pub allow_other_ip: bool,
    #[serde(default)]
    pub autostart: bool,
    #[serde(default)]
    pub dark: Option<bool>,
    /// Путь Claude.exe, на который в последний раз ставили запрет UDP (чтобы заметить обновление Claude).
    #[serde(default)]
    pub guard_exe: Option<String>,
    /// Claude.exe, ради которого уже сами открывали окно UAC: отказали — не переспрашиваем до следующего обновления Claude.
    #[serde(default)]
    pub guard_asked: Option<String>,
    /// Ставить новые версии с GitHub самой (окно — сразу, мост — когда Claude закрыт).
    #[serde(default = "yes")]
    pub auto_update: bool,
    /// Gemini через прокси: прокси в профиле самого Gemini и адреса Google в умном режиме (см. `gemini`).
    #[serde(default)]
    pub gemini: bool,
    /// Настройки прокси Windows до PAC v0.5.0 — вернуть при уборке (`gemini::undo_pac`), потом пусто.
    #[serde(default)]
    pub gemini_saved: Option<crate::gemini::Conf>,
}

fn default_port() -> u16 { DEFAULT_PORT }
fn yes() -> bool { true }

impl Settings {
    /// Новая установка: автозапуск включён — иначе после перезагрузки Claude без сети, пока не откроешь окно.
    pub fn fresh() -> Self { Settings { port: DEFAULT_PORT, auto_update: true, autostart: true, ..Default::default() } }

    /// Строки прокси в открытом виде; битые (чужой ПК, другой пользователь) пропускаются.
    pub fn proxy_urls(&self) -> Vec<String> { self.proxies.iter().filter_map(|s| unseal(s)).collect() }

    /// Прокси, разобранные из строк; неразборчивые пропускаются.
    pub fn upstreams(&self) -> Vec<crate::upstream::Upstream> {
        self.proxy_urls().iter().filter_map(|u| crate::upstream::Upstream::parse(u).ok()).collect()
    }

    pub fn set_proxy_urls(&mut self, urls: &[String]) { self.proxies = urls.iter().map(|u| seal(u)).collect(); }
}

pub fn dir() -> PathBuf {
    crate::winsys::known_folder_roaming_appdata().join("RustyCH")
}

fn path() -> PathBuf { dir().join("settings.json") }

pub fn load() -> Settings { try_load().unwrap_or_else(|_| Settings::fresh()) }

/// Err — файл есть, но не прочитался (занят): тот, кто уже работает, пусть держит прежние настройки.
pub fn try_load() -> Result<Settings, String> { read_noted(&path()) }

fn read_noted(p: &std::path::Path) -> Result<Settings, String> {
    let (s, note) = read(p)?;
    if let Some(n) = note { crate::journal::add(crate::journal::Level::Bad, n); }
    Ok(s)
}

/// Настройки с диска. Нет файла — свежие. Битый (правили руками, другая версия) — отложить в
/// `settings.json.bad-<время>` и начать со свежих, как Clod Helper: прокси останутся в отложенном.
/// Err — файл есть, но не прочитался (занят): тогда ничего не сохраняем поверх.
/// Вторым — запись для журнала, если файл пришлось отложить.
fn read(p: &std::path::Path) -> Result<(Settings, Option<String>), String> {
    let text = match std::fs::read_to_string(p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Settings::fresh(), None)),
        Err(e) => return Err(e.to_string()),
    };
    match serde_json::from_str(&text) {
        Ok(s) => Ok((s, None)),
        Err(e) => {
            let bad = p.with_extension(format!("json.bad-{}", crate::core::unix_now()));
            std::fs::rename(p, &bad).map_err(|_| format!("настройки битые ({e}) и не откладываются"))?;
            Ok((Settings::fresh(), Some(format!("Настройки не читались ({e}), отложены в {}. Начинаю с чистых.", bad.display()))))
        }
    }
}

/// Поменять одно поле в свежепрочитанных настройках: файл пишут и окно, и мост, — так никто не затрёт чужую правку.
/// Файл не прочитался — правку не сохраняем: иначе пустые настройки легли бы поверх прокси.
/// shortcut: две записи в одну миллисекунду могут разминуться; для правок руками и редкого закрепления IP хватает.
pub fn update(f: impl FnOnce(&mut Settings)) {
    match read_noted(&path()) {
        Ok(mut s) => {
            f(&mut s);
            if let Err(e) = save(&s) { crate::journal::add(crate::journal::Level::Bad, format!("Не сохранил настройки: {e}")); }
        }
        Err(e) => crate::journal::add(crate::journal::Level::Bad, format!("Настройки не прочитались ({e}), правка не сохранена")),
    }
}

pub fn save(s: &Settings) -> Result<(), String> {
    std::fs::create_dir_all(dir()).map_err(|e| e.to_string())?;
    // у окна и моста — свой временный файл: общий они могли писать одновременно и склеить
    let tmp = path().with_extension(format!("json.tmp-{}", std::process::id()));
    let text = serde_json::to_string_pretty(s).map_err(|e| e.to_string())?;
    // через временный файл: сбой посреди записи не оставит пустые настройки
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path()).map_err(|e| e.to_string())
}

// ─── DPAPI ───────────────────────────────────────────────────────

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(windows)]
use windows_sys::Win32::Foundation::LocalFree;
#[cfg(windows)]
use windows_sys::Win32::Security::Cryptography::{CRYPT_INTEGER_BLOB, CryptProtectData, CryptUnprotectData};

#[cfg(windows)]
const PREFIX: &str = "dpapi:";

#[cfg(windows)]
fn crypt(data: &[u8], protect: bool) -> Option<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    // SAFETY: входной буфер живёт до конца вызова; выходной выделяет система, освобождаем LocalFree
    unsafe {
        let ok = if protect {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), 0, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), 0, &mut out)
        };
        if ok == 0 { return None; }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        Some(v)
    }
}

#[cfg(windows)]
pub fn seal(plain: &str) -> String {
    match crypt(plain.as_bytes(), true) {
        Some(c) => format!("{PREFIX}{}", B64.encode(c)),
        // shortcut: без DPAPI (урезанная система) храним как есть — лучше так, чем потерять прокси
        None => plain.to_string(),
    }
}

#[cfg(windows)]
pub fn unseal(stored: &str) -> Option<String> {
    let Some(b) = stored.strip_prefix(PREFIX) else { return Some(stored.to_string()) };
    String::from_utf8(crypt(&B64.decode(b).ok()?, false)?).ok()
}


// ─── macOS: ключ в файле ─────────────────────────────────────────
// Случайный ключ AES-256 лежит в файле `settings.key` (права 0600) в папке настроек, строки прокси
// шифруются им (AES-256-GCM) и хранятся в settings.json как «kc:<base64>».
// Не в Связке ключей: она пускает к записи только программу с той же подписью (cdhash), а у RustyCH без
// сертификата Apple подпись своя у каждой сборки, у копии моста она и вовсе недействительна (Info.plist
// остался в бандле). Мост не мог прочесть ключ и видел пустой список прокси, а после обновления то же
// случилось бы с окном. Ключ 0.5.4 из Связки окно один раз переносит в файл.

#[cfg(target_os = "macos")]
const PREFIX: &str = "kc:";
#[cfg(target_os = "macos")]
const KC_SERVICE: &str = "RustyCH";
#[cfg(target_os = "macos")]
const KC_ACCOUNT: &str = "settings-key";

#[cfg(target_os = "macos")]
fn key_file() -> PathBuf { dir().join("settings.key") }

#[cfg(target_os = "macos")]
fn read_key(p: &std::path::Path) -> Option<[u8; 32]> { <[u8; 32]>::try_from(std::fs::read(p).ok()?.as_slice()).ok() }

/// Записать ключ: сразу с правами 0600, через временный файл (мост не прочтёт половину).
#[cfg(target_os = "macos")]
fn write_key(p: &std::path::Path, key: &[u8; 32]) -> Option<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::create_dir_all(p.parent()?).ok()?;
    let tmp = p.with_extension("key.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).ok()?;
    f.write_all(key).ok()?;
    f.sync_all().ok()?;
    std::fs::rename(&tmp, p).ok()
}

/// В тестах — ключ в памяти: тесты не трогают настоящую папку настроек.
#[cfg(all(target_os = "macos", test))]
fn kc_key(_create: bool) -> Option<[u8; 32]> { Some([7; 32]) }

/// Ключ из файла; нет — перенести из Связки ключей (0.5.4) или создать (create = true).
#[cfg(all(target_os = "macos", not(test)))]
fn kc_key(create: bool) -> Option<[u8; 32]> {
    static KEY: std::sync::Mutex<Option<[u8; 32]>> = std::sync::Mutex::new(None);
    let mut k = KEY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = *k { return Some(v); }
    let p = key_file();
    let v = match read_key(&p) {
        Some(v) => v,
        None => {
            // Связку спрашивает только окно (из бандла): у копии моста подпись недействительна,
            // macOS ей откажет или покажет окно с паролем без программы на экране
            let old = crate::install::own_bundle().and_then(|_| {
                security_framework::passwords::get_generic_password(KC_SERVICE, KC_ACCOUNT).ok()
                    .and_then(|v| <[u8; 32]>::try_from(v.as_slice()).ok())
            });
            let v = match old {
                Some(v) => v,
                None if create => { let mut v = [0u8; 32]; getrandom::fill(&mut v).ok()?; v }
                None => return None,
            };
            write_key(&p, &v)?;
            // ключ перенесён: старая запись больше не нужна, мост пусть перечитает прокси
            if old.is_some() {
                let _ = security_framework::passwords::delete_generic_password(KC_SERVICE, KC_ACCOUNT);
                crate::link::send(crate::link::Cmd::Reload);
            }
            v
        }
    };
    *k = Some(v);
    Some(v)
}

#[cfg(target_os = "macos")]
pub fn seal(plain: &str) -> String {
    use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
    let sealed = (|| {
        let key = kc_key(true)?;
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).ok()?;
        let ct = Aes256Gcm::new(&key.into()).encrypt(&nonce.into(), plain.as_bytes()).ok()?;
        Some(format!("{PREFIX}{}", B64.encode([&nonce[..], &ct].concat())))
    })();
    // shortcut: Keychain недоступна (запрет в «Связке ключей») — храним как есть, лучше так, чем потерять прокси
    sealed.unwrap_or_else(|| plain.to_string())
}

#[cfg(target_os = "macos")]
pub fn unseal(stored: &str) -> Option<String> {
    use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
    // строки DPAPI с Windows здесь не открыть — как «битые» (перенос — файлом .rustych)
    if stored.starts_with("dpapi:") { return None; }
    let Some(b) = stored.strip_prefix(PREFIX) else { return Some(stored.to_string()) };
    let raw = B64.decode(b).ok()?;
    if raw.len() < 12 + 16 { return None; }
    let (nonce, ct) = raw.split_at(12);
    let pt = Aes256Gcm::new(&kc_key(false)?.into()).decrypt(nonce.into(), ct).ok()?;
    String::from_utf8(pt).ok()
}

/// При удалении программы: убрать ключ (файл и запись 0.5.4 в Связке ключей; на Windows ключи DPAPI убирать не нужно).
#[cfg(target_os = "macos")]
pub fn forget_secrets() {
    let _ = std::fs::remove_file(key_file());
    let _ = security_framework::passwords::delete_generic_password(KC_SERVICE, KC_ACCOUNT);
}

/// Прокси из Clod Helper (%APPDATA%\Clod Helper\settings.json): основной, его резервы, потом прочие.
pub fn clod_helper_proxies() -> Vec<String> {
    // macOS: ~/Library/Application Support/Clod Helper/settings.json — тот же формат
    let p = crate::winsys::known_folder_roaming_appdata().join("Clod Helper").join("settings.json");
    let Some(v) = std::fs::read_to_string(p).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) else {
        return Vec::new();
    };
    let strs = |v: &serde_json::Value| -> Vec<String> {
        v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
    };
    let mut out: Vec<String> = Vec::new();
    let mut add = |u: String| if !u.trim().is_empty() && !out.contains(&u) { out.push(u) };
    let main = strs(&v["proxies"]);
    if let Some(first) = main.first().cloned().or_else(|| v["proxy_url"].as_str().map(String::from)) {
        add(first.clone());
        for b in strs(&v["proxy_backups"][first.as_str()]) { add(b); }
    }
    for p in main { add(p.clone()); for b in strs(&v["proxy_backups"][p.as_str()]) { add(b); } }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_settings_are_set_aside_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("rustych-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("settings.json");
        assert_eq!(read(&p).unwrap().0.port, DEFAULT_PORT); // нет файла — свежие
        std::fs::write(&p, r#"{"port": 2000, "proxies": ["dpapi:x"]}"#).unwrap();
        assert_eq!(read(&p).unwrap().0.proxies.len(), 1);
        std::fs::write(&p, "{ битый").unwrap();
        let (s, note) = read(&p).unwrap();
        assert!(s.port == DEFAULT_PORT && note.is_some());
        assert!(!p.exists(), "битый файл должен уйти в сторону");
        let kept: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains(".bad-")).collect();
        assert_eq!(kept.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn key_file_is_private_and_roundtrips() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("rustych-key-{}", std::process::id())).join("settings.key");
        assert!(read_key(&p).is_none());
        write_key(&p, &[9; 32]).unwrap();
        assert_eq!(read_key(&p), Some([9; 32]));
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::write(&p, b"short").unwrap();
        assert!(read_key(&p).is_none(), "обрезанный файл — не ключ");
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
    }

    #[test]
    fn seal_roundtrip() {
        let s = seal("http://u:p@1.2.3.4:3128");
        assert!(s.starts_with(PREFIX));
        assert_eq!(unseal(&s).as_deref(), Some("http://u:p@1.2.3.4:3128"));
        assert_eq!(unseal("plain").as_deref(), Some("plain"));
    }
}
