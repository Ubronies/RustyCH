//! Где стоит Claude Desktop и как его вежливо закрыть.
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const NO_WINDOW: u32 = 0x0800_0000;

static CACHE: Mutex<Option<(Instant, Option<String>)>> = Mutex::new(None);

/// Claude.exe: пакет Store (Get-AppxPackage; старое имя пакета «Claude», новое «AnthropicPBC.Claude»),
/// иначе папки установщика. Кэш на минуту: PowerShell запускается секунду.
pub fn exe() -> Option<String> {
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((t, v)) = c.as_ref() && t.elapsed() < Duration::from_secs(60) { return v.clone(); }
    let v = find();
    *c = Some((Instant::now(), v.clone()));
    v
}

pub fn forget() { *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None; }

fn find() -> Option<String> {
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command",
            // -Name принимает одно имя: «-Name A,B» в PowerShell 5.1 — ошибка и пустой ответ
            "'AnthropicPBC.Claude','Claude' | ForEach-Object { Get-AppxPackage -Name $_ } | Sort-Object Version -Descending | Select-Object -ExpandProperty InstallLocation"])
        .creation_flags(NO_WINDOW)
        .output()
        .ok()?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        for rel in ["app\\Claude.exe", "Claude.exe"] {
            let p = PathBuf::from(line.trim()).join(rel);
            if !line.trim().is_empty() && p.is_file() { return Some(p.to_string_lossy().into_owned()); }
        }
    }
    let local = crate::winsys::known_folder_local_appdata();
    // установщик Squirrel: в корне AnthropicClaude лежит только заглушка-запускалка, по сети ходит
    // AnthropicClaude\app-x.y.z\Claude.exe — правило UDP должно стоять на нём (новейшем)
    let squirrel = local.join("AnthropicClaude");
    let apps: Vec<String> = std::fs::read_dir(&squirrel).into_iter().flatten().flatten()
        .filter(|e| e.path().join("Claude.exe").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    if let Some(app) = newest_app(&apps) { return Some(squirrel.join(app).join("Claude.exe").to_string_lossy().into_owned()); }
    for rel in ["AnthropicClaude\\Claude.exe", "Programs\\Claude\\Claude.exe", "Claude\\Claude.exe"] {
        let p = local.join(rel);
        if p.is_file() { return Some(p.to_string_lossy().into_owned()); }
    }
    None
}

/// Новейшая папка `app-x.y.z` по номеру версии (строкой «app-1.10» оказалась бы раньше «app-1.9»).
fn newest_app(names: &[String]) -> Option<&str> {
    names.iter().filter_map(|n| Some((crate::update::parse_version(n.strip_prefix("app-")?)?, n.as_str())))
        .max().map(|(_, n)| n)
}

/// Попросить закрыться, как при выключении Windows (WM_QUERYENDSESSION → WM_ENDSESSION).
/// Логика — из Clod Helper (win.rs, MIT). false — отказался или завис.
pub fn end_session(pids: &[u32]) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_TIMEOUT, GetLastError, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    struct Ctx<'a> { pids: &'a [u32], found: Vec<HWND> }
    unsafe extern "system" fn each(hwnd: HWND, lparam: LPARAM) -> windows_sys::core::BOOL {
        // SAFETY: lparam — указатель на Ctx, живой на время EnumWindows
        let ctx = unsafe { &mut *(lparam as *mut Ctx) };
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        if ctx.pids.contains(&pid) { ctx.found.push(hwnd); }
        1
    }
    let mut ctx = Ctx { pids, found: Vec::new() };
    // SAFETY: колбэк не переживает вызов
    unsafe { EnumWindows(Some(each), &mut ctx as *mut Ctx as LPARAM) };
    for &w in &ctx.found {
        let mut answer: usize = 1;
        // SAFETY: сообщение без указателей; зависшее окно — отказ без ожидания
        let sent = unsafe { SendMessageTimeoutW(w, WM_QUERYENDSESSION, 0, ENDSESSION_CLOSEAPP as isize, SMTO_ABORTIFHUNG, 3000, &mut answer) };
        let refused = if sent == 0 { (unsafe { GetLastError() }) == ERROR_TIMEOUT } else { answer == 0 };
        if refused { return false; }
    }
    for &w in &ctx.found {
        let mut answer: usize = 0;
        // SAFETY: как выше
        unsafe { SendMessageTimeoutW(w, WM_ENDSESSION, 1, ENDSESSION_CLOSEAPP as isize, SMTO_ABORTIFHUNG, 5000, &mut answer) };
    }
    true
}

#[cfg(test)]
mod tests {
    #[test]
    fn newest_squirrel_app_by_version() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(super::newest_app(&v(&["app-1.9.0", "app-1.10.2", "packages", "app-1.10.0"])), Some("app-1.10.2"));
        assert_eq!(super::newest_app(&v(&["packages"])), None);
    }
}
