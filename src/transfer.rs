//! Перенос настроек на другой ПК: файл под паролем. В настройках прокси зашифрованы DPAPI —
//! на чужом ПК их не открыть, поэтому в файл они идут открытыми, но внутри шифра от пароля:
//! PBKDF2-SHA256 (600 000 кругов) → ключ AES-256-GCM. Windows — штатный CNG; macOS — крейты RustCrypto (aes-gcm, pbkdf2).
//! Формат файла один: файл с Windows открывается на Mac и наоборот.
use crate::config::{Mode, Settings};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(windows)]
use windows_sys::Win32::Security::Cryptography::*;

const HEAD: &str = "RUSTYCH-SETTINGS 1";
const ITER: u64 = 600_000;
pub const EXT: &str = "rustych";

/// Что переезжает. Порт, автозапуск и тема — свойства этого ПК, их не трогаем.
#[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
pub struct Pack {
    pub proxies: Vec<String>,
    pub locked_ip: Option<String>,
    pub allow_other_ip: bool,
    pub mode: Mode,
}

impl Pack {
    pub fn of(s: &Settings) -> Pack {
        Pack { proxies: s.proxy_urls(), locked_ip: s.locked_ip.clone(), allow_other_ip: s.allow_other_ip, mode: s.mode }
    }

    /// В настройки этого ПК: прокси из файла становятся первыми (основной — оттуда), свои остаются резервами.
    pub fn apply(self, s: &mut Settings) {
        let mut urls = self.proxies;
        for u in s.proxy_urls() { if !urls.contains(&u) { urls.push(u); } }
        s.set_proxy_urls(&urls);
        if self.locked_ip.is_some() { s.locked_ip = self.locked_ip; }
        s.allow_other_ip = self.allow_other_ip;
        s.mode = self.mode;
    }
}

pub fn seal(pack: &Pack, password: &str) -> Result<String, String> {
    let plain = serde_json::to_vec(pack).map_err(|e| e.to_string())?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    random(&mut salt)?;
    random(&mut nonce)?;
    let (ct, tag) = gcm(&derive(password, &salt)?, &nonce, &plain, None)?;
    Ok(format!("{HEAD}\n{}\n", B64.encode([&salt[..], &nonce, &tag, &ct].concat())))
}

pub fn open(text: &str, password: &str) -> Result<Pack, String> {
    let body = text.trim_start_matches('\u{feff}').strip_prefix(HEAD).ok_or("Это не файл настроек RustyCH")?;
    let raw = B64.decode(body.trim()).map_err(|_| "Файл повреждён")?;
    if raw.len() < 16 + 12 + 16 { return Err("Файл повреждён".into()); }
    let (salt, rest) = raw.split_at(16);
    let (nonce, rest) = rest.split_at(12);
    let (tag, ct) = rest.split_at(16);
    let tag: [u8; 16] = tag.try_into().map_err(|_| "Файл повреждён")?;
    let (plain, _) = gcm(&derive(password, salt)?, nonce, ct, Some(tag)).map_err(|_| "Неверный пароль или файл повреждён".to_string())?;
    serde_json::from_slice(&plain).map_err(|_| "Файл от другой версии RustyCH".into())
}

#[cfg(windows)]
fn ok(st: i32, what: &str) -> Result<(), String> { if st >= 0 { Ok(()) } else { Err(format!("{what}: ошибка 0x{st:08X}")) } }

#[cfg(windows)]
fn random(buf: &mut [u8]) -> Result<(), String> {
    // SAFETY: буфер с длиной
    ok(unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }, "Случайные числа")
}

#[cfg(windows)]
fn derive(password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    let mut alg = std::ptr::null_mut();
    // SAFETY: буферы с длинами; провайдер закрываем в любом случае
    unsafe {
        ok(BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, std::ptr::null(), BCRYPT_ALG_HANDLE_HMAC_FLAG), "SHA-256")?;
        let r = BCryptDeriveKeyPBKDF2(alg, password.as_ptr(), password.len() as u32, salt.as_ptr(), salt.len() as u32, ITER, key.as_mut_ptr(), 32, 0);
        BCryptCloseAlgorithmProvider(alg, 0);
        ok(r, "PBKDF2")?;
    }
    Ok(key)
}

/// AES-256-GCM. tag = None — шифровать (вернёт тег), Some — расшифровать и сверить тег.
#[cfg(windows)]
fn gcm(key: &[u8; 32], nonce: &[u8], data: &[u8], tag: Option<[u8; 16]>) -> Result<(Vec<u8>, [u8; 16]), String> {
    let decrypt = tag.is_some();
    let mut tag = tag.unwrap_or_default();
    let mut out = vec![0u8; data.len()];
    let mut nonce = nonce.to_vec();
    let info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
        cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
        dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        pbNonce: nonce.as_mut_ptr(), cbNonce: nonce.len() as u32,
        pbTag: tag.as_mut_ptr(), cbTag: 16,
        ..Default::default()
    };
    let mode: Vec<u16> = "ChainingModeGCM\0".encode_utf16().collect();
    let (mut alg, mut hkey) = (std::ptr::null_mut(), std::ptr::null_mut());
    let mut n = 0u32;
    // SAFETY: все буферы живут до конца блока; ключ и провайдер освобождаем в любом случае
    unsafe {
        ok(BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_AES_ALGORITHM, std::ptr::null(), 0), "AES")?;
        let r = (|| {
            ok(BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, mode.as_ptr().cast(), (mode.len() * 2) as u32, 0), "GCM")?;
            ok(BCryptGenerateSymmetricKey(alg, &mut hkey, std::ptr::null_mut(), 0, key.as_ptr(), 32, 0), "Ключ")?;
            let p = (&info as *const BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO).cast();
            if decrypt {
                ok(BCryptDecrypt(hkey, data.as_ptr(), data.len() as u32, p, std::ptr::null_mut(), 0, out.as_mut_ptr(), out.len() as u32, &mut n, 0), "Расшифровка")
            } else {
                ok(BCryptEncrypt(hkey, data.as_ptr(), data.len() as u32, p, std::ptr::null_mut(), 0, out.as_mut_ptr(), out.len() as u32, &mut n, 0), "Шифрование")
            }
        })();
        if !hkey.is_null() { BCryptDestroyKey(hkey); }
        BCryptCloseAlgorithmProvider(alg, 0);
        r?;
    }
    out.truncate(n as usize);
    Ok((out, tag))
}

#[cfg(target_os = "macos")]
fn random(buf: &mut [u8]) -> Result<(), String> { getrandom::fill(buf).map_err(|e| format!("Случайные числа: {e}")) }

#[cfg(target_os = "macos")]
fn derive(password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), salt, ITER as u32, &mut key);
    Ok(key)
}

/// AES-256-GCM, как у Windows-версии: tag = None — шифровать (вернёт тег), Some — расшифровать и сверить.
#[cfg(target_os = "macos")]
fn gcm(key: &[u8; 32], nonce: &[u8], data: &[u8], tag: Option<[u8; 16]>) -> Result<(Vec<u8>, [u8; 16]), String> {
    use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit};
    if nonce.len() != 12 { return Err("nonce".into()); }
    let c = Aes256Gcm::new(key.into());
    let mut buf = data.to_vec();
    match tag {
        None => {
            let t = c.encrypt_in_place_detached(nonce.into(), b"", &mut buf).map_err(|_| "Шифрование".to_string())?;
            Ok((buf, t.into()))
        }
        Some(t) => {
            c.decrypt_in_place_detached(nonce.into(), b"", &mut buf, &t.into()).map_err(|_| "Расшифровка".to_string())?;
            Ok((buf, t))
        }
    }
}

/// macOS: окно Finder «Сохранить» или «Открыть» (AppleScript). None — отменили.
#[cfg(target_os = "macos")]
pub fn pick(save: bool) -> Option<std::path::PathBuf> {
    let script = if save {
        format!("POSIX path of (choose file name with prompt \"Сохранить настройки RustyCH\" default name \"RustyCH-настройки.{EXT}\")")
    } else {
        "POSIX path of (choose file with prompt \"Файл настроек RustyCH\")".to_string()
    };
    let out = std::process::Command::new("/usr/bin/osascript").args(["-e", &script]).output().ok()?;
    if !out.status.success() { return None; }
    let mut p = std::path::PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if save && p.extension().is_none_or(|e| e != EXT) { p.set_extension(EXT); }
    Some(p)
}

/// Окно Windows «Сохранить» или «Открыть». None — отменили.
#[cfg(windows)]
pub fn pick(save: bool) -> Option<std::path::PathBuf> {
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    let filter: Vec<u16> = format!("Настройки RustyCH (*.{EXT})\0*.{EXT}\0\0").encode_utf16().collect();
    let mut file = [0u16; 1024];
    if save { for (d, s) in file.iter_mut().zip("RustyCH-настройки".encode_utf16()) { *d = s; } }
    let ext = crate::winsys::wide(EXT);
    let mut o: OPENFILENAMEW = Default::default();
    o.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    o.lpstrFilter = filter.as_ptr();
    o.lpstrFile = file.as_mut_ptr();
    o.nMaxFile = file.len() as u32;
    o.lpstrDefExt = ext.as_ptr();
    o.Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | if save { OFN_OVERWRITEPROMPT } else { OFN_FILEMUSTEXIST };
    // SAFETY: все строки живут до конца вызова; диалог в своём потоке — ему нужен STA
    let picked = unsafe {
        windows_sys::Win32::System::Com::CoInitializeEx(std::ptr::null(), windows_sys::Win32::System::Com::COINIT_APARTMENTTHREADED as u32);
        if save { GetSaveFileNameW(&mut o) } else { GetOpenFileNameW(&mut o) }
    };
    if picked == 0 { return None; }
    let len = file.iter().position(|&c| c == 0).unwrap_or(file.len());
    Some(String::from_utf16_lossy(&file[..len]).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_file_opens_only_with_its_password() {
        let p = Pack { proxies: vec!["http://u:p@203.0.113.7:3128".into()], locked_ip: Some("203.0.113.7".into()), allow_other_ip: false, mode: Mode::All };
        let f = seal(&p, "пароль-1").unwrap();
        assert!(f.starts_with(HEAD) && !f.contains("203.0.113.7"), "в файле ничего открытого");
        assert_eq!(open(&f, "пароль-1").unwrap(), p);
        assert!(open(&f, "пароль-2").unwrap_err().contains("Неверный пароль"));
        let mut broken = f.clone().into_bytes();
        let i = broken.len() - 6;
        broken[i] = if broken[i] == b'A' { b'B' } else { b'A' };
        assert!(open(&String::from_utf8(broken).unwrap(), "пароль-1").is_err(), "подмену ловит тег GCM");
        assert!(open("abc", "x").is_err());
        assert_ne!(seal(&p, "пароль-1").unwrap(), f, "соль и nonce каждый раз новые");
    }

    #[test]
    fn import_puts_file_proxies_first_and_keeps_own() {
        let mut s = Settings::fresh();
        s.set_proxy_urls(&["http://a:1@198.51.100.1:80".into(), "http://b:2@198.51.100.2:80".into()]);
        Pack { proxies: vec!["http://b:2@198.51.100.2:80".into(), "http://c:3@198.51.100.3:80".into()], locked_ip: Some("198.51.100.2".into()), allow_other_ip: true, mode: Mode::Smart }.apply(&mut s);
        assert_eq!(s.proxy_urls(), ["http://b:2@198.51.100.2:80", "http://c:3@198.51.100.3:80", "http://a:1@198.51.100.1:80"]);
        assert_eq!(s.locked_ip.as_deref(), Some("198.51.100.2"));
        assert!(s.allow_other_ip);
    }
}
