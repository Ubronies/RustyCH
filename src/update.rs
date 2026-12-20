//! Обновление с GitHub Releases: единственное, что программа берёт из сети.
//! Проверка — последний релиз через API; обновление — скачать exe, текущий переименовать в `.old`, новый на его место.
use std::path::{Path, PathBuf};

/// Репозиторий программы на GitHub.
pub const REPO: &str = "Ubronies/RustyCH";
const NOT_FOUND: &str = "GitHub ответил 404";
/// Файл программы среди файлов релиза: Windows — RustyCH.exe, macOS — RustyCH-macos.zip (бандл .app в ZIP).
#[cfg(windows)]
const ASSET: &str = ".exe";
#[cfg(target_os = "macos")]
const ASSET: &str = "-macos.zip";

#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    /// «0.2.0» без «v»
    pub version: String,
    /// ссылка на exe среди файлов релиза
    pub exe_url: Option<String>,
    /// «sha256:<hex>» этого exe от GitHub
    pub digest: Option<String>,
}

/// «v1.2.3» / «1.2» → (1, 2, 3); хвост вроде «-beta» отбрасывается.
pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim().trim_start_matches(['v', 'V']);
    let core = s.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u32>());
    let major = it.next()?.ok()?;
    let minor = it.next().unwrap_or(Ok(0)).ok()?;
    let patch = it.next().unwrap_or(Ok(0)).ok()?;
    Some((major, minor, patch))
}

/// Версия релиза новее нашей.
pub fn is_newer(release: &str, current: &str) -> bool {
    matches!((parse_version(release), parse_version(current)), (Some(r), Some(c)) if r > c)
}

/// Ответ `releases/latest` → версия и exe. Чужие ссылки не берём: только файлы релизов нашего репозитория.
pub fn parse_release(json: &str) -> Option<Release> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let tag = v.get("tag_name")?.as_str()?;
    parse_version(tag)?;
    let prefix = format!("https://github.com/{REPO}/releases/download/");
    let exe = v.get("assets")?.as_array()?.iter()
        .filter_map(|a| Some((a.get("browser_download_url")?.as_str()?, a.get("digest").and_then(|d| d.as_str()))))
        .find(|(u, _)| u.starts_with(&prefix) && u.to_ascii_lowercase().ends_with(ASSET));
    let (exe_url, digest) = exe.map_or((None, None), |(u, d)| (Some(u.to_string()), d.map(str::to_string)));
    Some(Release { version: tag.trim_start_matches(['v', 'V']).to_string(), exe_url, digest })
}

/// GET по https через WinHTTP (прокси системы, редиректы сам). Тело ответа целиком; `progress(скачано, всего)`, всего = 0 — размер неизвестен.
#[cfg(windows)]
pub fn https_get(url: &str, mut progress: impl FnMut(u64, u64)) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Networking::WinHttp::*;
    let rest = url.strip_prefix("https://").ok_or("только https")?;
    let (host, path) = rest.split_once('/').map_or((rest, "/".to_string()), |(h, p)| (h, format!("/{p}")));
    let w = crate::winsys::wide;
    let (agent, host_w, path_w, get) = (w("RustyCH"), w(host), w(&path), w("GET"));
    let hdr = w("Accept: application/vnd.github+json\r\n");
    struct H(*mut core::ffi::c_void);
    // SAFETY: хэндл WinHTTP закрывается один раз
    impl Drop for H { fn drop(&mut self) { if !self.0.is_null() { unsafe { WinHttpCloseHandle(self.0) }; } } }
    let err = |what: &str| format!("{what}: ошибка {}", std::io::Error::last_os_error());
    // SAFETY: строки с NUL живут до конца функции, хэндлы закрывает H
    unsafe {
        let s = H(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, std::ptr::null(), std::ptr::null(), 0));
        if s.0.is_null() { return Err(err("WinHTTP")); }
        // зависшая сеть — ошибка через полминуты, а не бесконечное «скачиваю»
        WinHttpSetTimeouts(s.0, 0, 15_000, 30_000, 30_000);
        let c = H(WinHttpConnect(s.0, host_w.as_ptr(), 443, 0));
        if c.0.is_null() { return Err(err("соединение")); }
        let r = H(WinHttpOpenRequest(c.0, get.as_ptr(), path_w.as_ptr(), std::ptr::null(), std::ptr::null(), std::ptr::null(), WINHTTP_FLAG_SECURE));
        if r.0.is_null() { return Err(err("запрос")); }
        if WinHttpSendRequest(r.0, hdr.as_ptr(), u32::MAX, std::ptr::null(), 0, 0, 0) == 0 { return Err(err("нет связи с GitHub")); }
        if WinHttpReceiveResponse(r.0, std::ptr::null_mut()) == 0 { return Err(err("нет ответа GitHub")); }
        let (mut code, mut len) = (0u32, 4u32);
        WinHttpQueryHeaders(r.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, std::ptr::null(), (&mut code as *mut u32).cast(), &mut len, std::ptr::null_mut());
        if code == 404 { return Err(NOT_FOUND.into()); }
        if code != 200 { return Err(format!("GitHub ответил {code}")); }
        let (mut total, mut len) = (0u32, 4u32);
        WinHttpQueryHeaders(r.0, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, std::ptr::null(), (&mut total as *mut u32).cast(), &mut len, std::ptr::null_mut());
        let mut body = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut n = 0u32;
            if WinHttpReadData(r.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n) == 0 { return Err(err("обрыв загрузки")); }
            if n == 0 { break; }
            body.extend_from_slice(&buf[..n as usize]);
            progress(body.len() as u64, total as u64);
        }
        Ok(body)
    }
}

/// macOS: GET по https системным curl, напрямую: HTTPS_PROXY ведёт в мост, а упавший мост не должен мешать обновлению.
#[cfg(target_os = "macos")]
pub fn https_get(url: &str, mut progress: impl FnMut(u64, u64)) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") { return Err("только https".into()); }
    let tmp = std::env::temp_dir().join(format!("rustych-get-{}-{}", std::process::id(), crate::core::unix_now()));
    let out = std::process::Command::new("/usr/bin/curl")
        .args(["-sSL", "--noproxy", "*", "--proto", "=https", "--connect-timeout", "15", "--max-time", "600", "-A", "RustyCH",
            "-H", "Accept: application/vnd.github+json", "-w", "%{http_code}", "-o"])
        .arg(&tmp).arg(url).output().map_err(|e| format!("curl не запустился: {e}"))?;
    let body = std::fs::read(&tmp).unwrap_or_default();
    let _ = std::fs::remove_file(&tmp);
    if !out.status.success() { return Err(format!("нет связи с GitHub: {}", String::from_utf8_lossy(&out.stderr).trim())); }
    match String::from_utf8_lossy(&out.stdout).trim() {
        "200" => { progress(body.len() as u64, body.len() as u64); Ok(body) }
        "404" => Err(NOT_FOUND.into()),
        c => Err(format!("GitHub ответил {c}")),
    }
}

/// Последний релиз на GitHub; `None` — релизов ещё нет (GitHub отвечает 404).
pub fn latest() -> Result<Option<Release>, String> {
    match https_get(&format!("https://api.github.com/repos/{REPO}/releases/latest"), |_, _| {}) {
        Ok(body) => parse_release(&String::from_utf8_lossy(&body)).map(Some).ok_or_else(|| "непонятный ответ GitHub".into()),
        Err(e) if e == NOT_FOUND => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn old_path(exe: &Path) -> PathBuf { exe.with_extension("exe.old") }

/// Скачанное совпадает с дайджестом GitHub («sha256:<hex>»).
pub fn verify(bytes: &[u8], digest: &str) -> Result<(), String> {
    let want = digest.strip_prefix("sha256:").ok_or("у файла нет дайджеста sha256")?;
    let got: String = sha256(bytes)?.iter().map(|b| format!("{b:02x}")).collect();
    if got.eq_ignore_ascii_case(want) { Ok(()) } else { Err("скачанный файл не совпал с дайджестом GitHub".into()) }
}

#[cfg(target_os = "macos")]
fn sha256(bytes: &[u8]) -> Result<[u8; 32], String> {
    use sha2::Digest;
    Ok(sha2::Sha256::digest(bytes).into())
}

#[cfg(windows)]
fn sha256(bytes: &[u8]) -> Result<[u8; 32], String> {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
    let mut out = [0u8; 32];
    // SAFETY: псевдохэндл алгоритма, буферы с длинами
    let st = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, std::ptr::null(), 0, bytes.as_ptr(), bytes.len() as u32, out.as_mut_ptr(), 32) };
    if st >= 0 { Ok(out) } else { Err(format!("SHA-256: ошибка {st:#x}")) }
}

/// macOS: `new_bytes` — ZIP с RustyCH.app. Распаковать рядом, проверить и поставить на место установленного бандла
/// (`exe` — исполняемый файл внутри него; запущенный бандл переименовать можно).
#[cfg(target_os = "macos")]
pub fn swap_in(exe: &Path, new_bytes: &[u8]) -> Result<(), String> {
    if new_bytes.len() < 64 * 1024 || !new_bytes.starts_with(b"PK") { return Err("скачался не ZIP".into()); }
    let work = std::env::temp_dir().join(format!("rustych-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let zip = work.join("RustyCH-macos.zip");
    std::fs::write(&zip, new_bytes).map_err(|e| e.to_string())?;
    let ok = std::process::Command::new("/usr/bin/ditto").args(["-x", "-k"]).arg(&zip).arg(&work).status().is_ok_and(|s| s.success());
    let app = work.join("RustyCH.app");
    let r = if !ok || !app.join("Contents").join("MacOS").join("RustyCH").is_file() {
        Err("в архиве нет RustyCH.app".to_string())
    } else if !crate::install::installed_exe().exists() || std::fs::canonicalize(exe).ok() != std::fs::canonicalize(crate::install::installed_exe()).ok() {
        Err("обновляется только установленная копия".to_string())
    } else {
        crate::install::put_bundle(&app)
    };
    let _ = std::fs::remove_dir_all(&work);
    r
}

/// Новый exe на место `exe`: текущий → `.old` (запущенный exe переименовать можно, удалить — нет).
#[cfg(windows)]
pub fn swap_in(exe: &Path, new_bytes: &[u8]) -> Result<(), String> {
    // exe Windows начинается с «MZ»: страница с ошибкой вместо файла не заменит программу
    if new_bytes.len() < 64 * 1024 || !new_bytes.starts_with(b"MZ") { return Err("скачался не exe".into()); }
    let tmp = exe.with_extension("exe.new");
    std::fs::write(&tmp, new_bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let old = old_path(exe);
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old).map_err(|e| format!("{}: {e}", exe.display()))?;
    if let Err(e) = std::fs::rename(&tmp, exe) {
        // не вышло — вернуть как было, программа не должна пропасть
        let _ = std::fs::rename(&old, exe);
        return Err(format!("{}: {e}", exe.display()));
    }
    Ok(())
}

/// На старте: убрать `.old`, оставшийся от прошлого обновления.
pub fn cleanup(exe: &Path) { let _ = std::fs::remove_file(old_path(exe)); }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("0.2"), Some((0, 2, 0)));
        assert_eq!(parse_version("v0.10.0-beta"), Some((0, 10, 0)));
        assert_eq!(parse_version("latest"), None);
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(!is_newer("v0.1.0", "0.1.0"));
        assert!(!is_newer("junk", "0.1.0"));
    }

    /// Файл программы этой системы в релизе.
    pub(super) const NAME: &str = if cfg!(windows) { "RustyCH.exe" } else { "RustyCH-macos.zip" };

    #[test]
    fn release_takes_only_our_exe() {
        // в релизе файлы обеих систем: берём свой
        let j = format!(r#"{{"tag_name":"v0.2.0","assets":[
            {{"browser_download_url":"https://evil.example/{NAME}"}},
            {{"browser_download_url":"https://github.com/{REPO}/releases/download/v0.2.0/notes.txt"}},
            {{"browser_download_url":"https://github.com/{REPO}/releases/download/v0.2.0/RustyCH.exe"}},
            {{"browser_download_url":"https://github.com/{REPO}/releases/download/v0.2.0/RustyCH-macos.zip"}}]}}"#);
        let r = parse_release(&j).unwrap();
        assert_eq!(r.version, "0.2.0");
        assert_eq!(r.exe_url.as_deref(), Some(format!("https://github.com/{REPO}/releases/download/v0.2.0/{NAME}").as_str()));
        assert_eq!(parse_release(r#"{"tag_name":"v0.3.0","assets":[]}"#).unwrap().exe_url, None);
        assert_eq!(parse_release("not json"), None);
    }

    #[test]
    #[cfg(windows)]
    fn swap_replaces_exe_and_keeps_old() {
        let d = std::env::temp_dir().join(format!("rustych-swap-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let exe = d.join("RustyCH.exe");
        std::fs::write(&exe, b"MZold").unwrap();
        let mut new = b"MZ".to_vec();
        new.resize(70 * 1024, 7);
        swap_in(&exe, &new).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), new);
        assert_eq!(std::fs::read(old_path(&exe)).unwrap(), b"MZold");
        cleanup(&exe);
        assert!(!old_path(&exe).exists());
        // мусор вместо exe — программа не тронута
        assert!(swap_in(&exe, b"<html>not found</html>").is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), new);
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod digest_tests {
    use super::*;

    #[test]
    fn digest_mismatch_rejected() {
        // SHA-256 строки «abc»
        let abc = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify(b"abc", abc).is_ok());
        assert!(verify(b"abc", &abc.to_uppercase().replace("SHA256", "sha256")).is_ok());
        assert!(verify(b"abd", abc).is_err());
        assert!(verify(b"abc", "sha256:00").is_err());
        assert!(verify(b"abc", &abc["sha256:".len()..]).is_err());
    }

    #[test]
    fn release_has_digest() {
        let j = format!(r#"{{"tag_name":"v0.2.0","assets":[
            {{"browser_download_url":"https://github.com/{REPO}/releases/download/v0.2.0/{}","digest":"sha256:ab"}}]}}"#, super::tests::NAME);
        assert_eq!(parse_release(&j).unwrap().digest.as_deref(), Some("sha256:ab"));
    }

    /// С опубликованным релизом (только чтение из сети): `cargo test live_release_downloads -- --ignored --exact`.
    #[test]
    #[ignore]
    fn live_release_downloads() {
        let r = latest().unwrap().expect("есть релиз");
        let (url, digest) = (r.exe_url.expect("есть exe"), r.digest.expect("есть digest"));
        let bytes = https_get(&url, |_, _| {}).unwrap();
        verify(&bytes, &digest).unwrap();
        println!("v{}: {} байт, {digest}", r.version, bytes.len());
    }
}
