//! Где стоит Claude Desktop и как его вежливо закрыть.
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const NO_WINDOW: u32 = 0x0800_0000;

pub struct Installation { pub exe_path: String }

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
            "Get-AppxPackage -Name AnthropicPBC.Claude,Claude | Sort-Object Version -Descending | Select-Object -ExpandProperty InstallLocation"])
        .creation_flags(NO_WINDOW)
        .output()
        .ok()?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        for rel in ["app\\Claude.exe", "Claude.exe"] {
            let p = PathBuf::from(line.trim()).join(rel);
            if !line.trim().is_empty() && p.is_file() { return Some(p.to_string_lossy().into_owned()); }
        }
    }
    let local = dirs::data_local_dir()?;
    for rel in ["AnthropicClaude\\Claude.exe", "Programs\\Claude\\Claude.exe", "Claude\\Claude.exe"] {
        let p = local.join(rel);
        if p.is_file() { return Some(p.to_string_lossy().into_owned()); }
    }
    // установщик Squirrel: AnthropicClaude\app-x.y.z\Claude.exe — новейшая
    let mut v: Vec<PathBuf> = std::fs::read_dir(local.join("AnthropicClaude")).ok()?.flatten()
        .map(|e| e.path()).filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("app-")) && p.join("Claude.exe").is_file()).collect();
    v.sort();
    v.pop().map(|p| p.join("Claude.exe").to_string_lossy().into_owned())
}

/// Для очистки: где Claude Desktop (сравнивается с путями процессов).
pub fn detect() -> Option<Installation> { exe().map(|exe_path| Installation { exe_path }) }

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
