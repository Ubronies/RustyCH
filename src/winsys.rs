//! Мелкие обёртки над Windows: известные папки, автозапуск, версия системы.
use std::io;
use std::path::PathBuf;
use std::ptr::null_mut;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_RoamingAppData, SHGetKnownFolderPath};
use windows_sys::core::GUID;

/// Строка для WinAPI: UTF-16 с нулём на конце.
pub fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain([0]).collect() }

fn known_folder(id: &GUID) -> PathBuf {
    let mut p = null_mut();
    // SAFETY: p заполняет Shell, освобождаем CoTaskMemFree в любом случае (так велит MSDN)
    unsafe {
        let ok = SHGetKnownFolderPath(id, 0, null_mut(), &mut p) == 0;
        let path = if ok {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            Some(PathBuf::from(String::from_utf16_lossy(std::slice::from_raw_parts(p, len))))
        } else { None };
        CoTaskMemFree(p.cast());
        path.unwrap_or_else(|| PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_default()))
    }
}

pub fn known_folder_local_appdata() -> PathBuf { known_folder(&FOLDERID_LocalAppData) }
/// %APPDATA% от самой Windows: переменная окружения у процесса бывает странной (MSIX-песочница).
pub fn known_folder_roaming_appdata() -> PathBuf { known_folder(&FOLDERID_RoamingAppData) }

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

fn check(r: u32) -> io::Result<()> {
    if r == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(r as i32)) }
}

/// Автозапуск через HKCU\...\Run; путь — к текущему exe, в кавычках.
pub fn set_autostart(on: bool) -> io::Result<()> {
    let (key, name) = (wide(RUN), wide("RustyCH"));
    // SAFETY: строки с NUL живут до конца вызова
    unsafe {
        if !on {
            let r = RegDeleteKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr());
            return if r == 2 /* ERROR_FILE_NOT_FOUND */ { Ok(()) } else { check(r) };
        }
        let exe = std::env::current_exe()?;
        let val = wide(&format!("\"{}\" --tray", exe.display()));
        check(RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), REG_SZ, val.as_ptr().cast(), (val.len() * 2) as u32))
    }
}

/// Windows 10: сборка ниже 22000 (11-я так и осталась «10.0» в номере версии).
pub fn is_win10() -> bool {
    let (key, val) = (wide(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"), wide("CurrentBuildNumber"));
    let mut buf = [0u16; 16];
    let mut n = (buf.len() * 2) as u32;
    // SAFETY: буфер на 16 UTF-16 символов, размер в байтах передан
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), val.as_ptr(), RRF_RT_REG_SZ, null_mut(), buf.as_mut_ptr().cast(), &mut n) };
    let build: u32 = String::from_utf16_lossy(&buf[..(n as usize / 2).saturating_sub(1)]).parse().unwrap_or(22000);
    r == 0 && build < 22000
}

/// Тёмная тема приложений в Windows (Параметры → Персонализация → Цвета).
pub fn system_dark() -> bool {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    let (key, name) = (wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"), wide("AppsUseLightTheme"));
    let (mut light, mut size) = (1u32, 4u32);
    // SAFETY: строки с NUL, выход — DWORD на 4 байта
    unsafe { RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), RRF_RT_REG_DWORD, null_mut(), (&mut light as *mut u32).cast(), &mut size) };
    light == 0
}

/// Запустить `exe args` с правами администратора (окно UAC) и дождаться. `None` — отказались в UAC или не запустилось.
pub fn run_elevated(exe: &std::path::Path, args: &str) -> Option<u32> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
    let h = runas(exe, args)?;
    // SAFETY: хэндл процесса наш, закрываем сами
    unsafe {
        WaitForSingleObject(h, INFINITE);
        let mut code = 1u32;
        GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
        Some(code)
    }
}

/// ShellExecuteEx «runas» (окно UAC); хэндл процесса — закрыть вызывающему.
fn runas(exe: &std::path::Path, args: &str) -> Option<windows_sys::Win32::Foundation::HANDLE> {
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    let (verb, file, params) = (wide("runas"), wide(&exe.to_string_lossy()), wide(args));
    // SAFETY: строки живут до конца функции
    unsafe {
        let mut si: SHELLEXECUTEINFOW = std::mem::zeroed();
        si.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        si.fMask = SEE_MASK_NOCLOSEPROCESS;
        (si.lpVerb, si.lpFile, si.lpParameters, si.nShow) = (verb.as_ptr(), file.as_ptr(), params.as_ptr(), 1);
        (ShellExecuteExW(&mut si) != 0 && !si.hProcess.is_null()).then_some(si.hProcess)
    }
}
