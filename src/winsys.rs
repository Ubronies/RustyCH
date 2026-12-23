//! Мелкие обёртки над Windows: известные папки, автозапуск, версия системы.
use std::io;
use std::path::PathBuf;
use std::ptr::null_mut;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::UI::Shell::{FOLDERID_Downloads, FOLDERID_LocalAppData, FOLDERID_Profile, FOLDERID_RoamingAppData, SHGetKnownFolderPath};
use windows_sys::core::GUID;

/// Строка для WinAPI: UTF-16 с нулём на конце.
pub fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain([0]).collect() }

/// Название страны по коду ISO («IL») на языке Windows («Израиль»).
pub fn country_name(code: &str) -> Option<String> {
    use windows_sys::Win32::Globalization::{GEO_FRIENDLYNAME, GetGeoInfoEx};
    let c = wide(code);
    let mut buf = [0u16; 128];
    // SAFETY: строка с NUL, буфер с длиной в символах
    let n = unsafe { GetGeoInfoEx(c.as_ptr(), GEO_FRIENDLYNAME, buf.as_mut_ptr(), buf.len() as i32) };
    (n > 1).then(|| String::from_utf16_lossy(&buf[..n as usize - 1]))
}

/// Смещение часового пояса Windows от UTC сейчас, в минутах (Москва — 180).
pub fn local_utc_offset() -> Option<i32> {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    let mut tz: TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: структура заполняется системой
    let r = unsafe { GetTimeZoneInformation(&mut tz) };
    // Bias: UTC = местное + Bias; 2 — сейчас летнее время
    match r { 0 | 1 => Some(-(tz.Bias + tz.StandardBias)), 2 => Some(-(tz.Bias + tz.DaylightBias)), _ => None }
}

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
pub fn known_folder_downloads() -> PathBuf { known_folder(&FOLDERID_Downloads) }
/// Можно показать окно UAC: нет полноэкранной игры или презентации, экран не заблокирован.
pub fn screen_free() -> bool {
    use windows_sys::Win32::UI::Shell::{QUNS_ACCEPTS_NOTIFICATIONS, QUNS_QUIET_TIME, SHQueryUserNotificationState};
    let mut s = 0;
    // SAFETY: функция пишет одно число по переданному адресу
    unsafe { SHQueryUserNotificationState(&mut s) == 0 && (s == QUNS_ACCEPTS_NOTIFICATIONS || s == QUNS_QUIET_TIME) }
}

/// Папка пользователя (C:\Users\имя).
pub fn known_folder_profile() -> PathBuf { known_folder(&FOLDERID_Profile) }

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

fn check(r: u32) -> io::Result<()> {
    if r == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(r as i32)) }
}

// ─── реестр ──────────────────────────────────────────────────────

/// Строка из реестра (REG_SZ или REG_EXPAND_SZ без раскрытия). Нет значения — None.
pub fn reg_str(root: HKEY, key: &str, name: &str) -> Option<String> {
    let (key, name) = (wide(key), wide(name));
    let mut buf = vec![0u16; 1024];
    loop {
        let mut n = (buf.len() * 2) as u32;
        // SAFETY: строки с NUL, размер буфера в байтах передан
        let r = unsafe { RegGetValueW(root, key.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, null_mut(), buf.as_mut_ptr().cast(), &mut n) };
        match r {
            0 => return Some(String::from_utf16_lossy(&buf[..(n as usize / 2).saturating_sub(1)])),
            // длинное значение (NO_PROXY бывает в тысячи символов): Windows сказала, сколько нужно
            windows_sys::Win32::Foundation::ERROR_MORE_DATA if n as usize > buf.len() * 2 => buf = vec![0u16; (n as usize).div_ceil(2)],
            _ => return None,
        }
    }
}

/// DWORD из реестра. Нет значения — None.
pub fn reg_u32(root: HKEY, key: &str, name: &str) -> Option<u32> {
    let (key, name) = (wide(key), wide(name));
    let (mut v, mut n) = (0u32, 4u32);
    // SAFETY: строки с NUL, выход — DWORD на 4 байта
    let r = unsafe { RegGetValueW(root, key.as_ptr(), name.as_ptr(), RRF_RT_REG_DWORD, null_mut(), (&mut v as *mut u32).cast(), &mut n) };
    (r == 0).then_some(v)
}

/// Записать строку (REG_SZ); None — удалить значение (его и так нет — не ошибка). 0 — получилось, иначе код ошибки.
pub fn reg_set(root: HKEY, key: &str, name: &str, val: Option<&str>) -> u32 {
    let (key, name) = (wide(key), wide(name));
    // SAFETY: строки с NUL живут до конца вызова, размер — в байтах вместе с NUL
    unsafe {
        match val {
            Some(v) => { let v = wide(v); RegSetKeyValueW(root, key.as_ptr(), name.as_ptr(), REG_SZ, v.as_ptr().cast(), (v.len() * 2) as u32) }
            // 2 — нет значения, 3 — нет ключа
            None => match RegDeleteKeyValueW(root, key.as_ptr(), name.as_ptr()) { 2 | 3 => 0, r => r },
        }
    }
}

const TASK: &str = r"Rusty Inc\RustyCH";
/// Аргумент сторожа моста (см. `link::supervise`).
pub const SUPERVISE: &str = "--supervise";

/// Автозапуск из двух частей. Мост — задача Планировщика «при входе» со сторожем: срабатывает сразу, раньше
/// очереди ключа Run (тот ждёт Проводник и задержку, вместе с самим Claude), так Claude не стартует раньше моста;
/// сторож поднимает мост и после падения, без значка. Задачу на свой вход Windows даёт создать без прав
/// администратора. Значок в трее — обычный ключ Run; он же запустит мост, если задача не создалась.
pub fn set_autostart(on: bool) -> io::Result<()> {
    if !on {
        stop_supervisor();
        let _ = schtasks(&["/Delete", "/TN", TASK, "/F"]);
        return set_run(false);
    }
    let me = std::env::current_exe()?;
    // задача не создалась — не беда: мост поднимет значок, чуть позже; окно покажет это по autostart_state
    if make_task(TASK, &me.display().to_string(), SUPERVISE).is_ok() {
        // сторож из прежней версии держит её файл (.old после обновления): сменить на этот exe
        stop_supervisor();
        for _ in 0..10 {
            crate::update::cleanup(&me);
            if !crate::update::old_path(&me).exists() { break; }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let _ = schtasks(&["/Run", "/TN", TASK]);
    }
    set_run(true)
}

/// Погасить сторожа (мост при этом живёт). Нет задачи или сторожа — ничего.
pub fn stop_supervisor() { let _ = schtasks(&["/End", "/TN", TASK]); }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Task { Missing, Disabled, Stale, Ok }

/// Автозапуск на деле.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Auto {
    pub task: Task,
    /// ключ Run указывает на эту программу
    pub run: bool,
    /// сторож моста сейчас работает
    pub watching: bool,
}

pub fn autostart_state() -> Auto {
    let me = std::env::current_exe().unwrap_or_default();
    let task = match task_xml() {
        Some(x) => task_state(&x, &me.display().to_string()),
        // файл задачи не прочесть — хотя бы есть ли она
        None if schtasks(&["/Query", "/TN", TASK]).is_ok() => Task::Ok,
        None => Task::Missing,
    };
    let want = format!("\"{}\" --tray", me.display());
    Auto { task, run: run_value().is_some_and(|v| v.eq_ignore_ascii_case(&want)), watching: crate::link::supervisor_running() }
}

/// XML задачи как её хранит Планировщик (UTF-16LE). Вывод `schtasks /XML` не годится: он в OEM-кодировке,
/// кириллица в пути пропадёт.
fn task_xml() -> Option<String> {
    let root = std::env::var_os("SystemRoot")?;
    let b = std::fs::read(std::path::Path::new(&root).join("System32").join("Tasks").join(TASK)).ok()?;
    let w: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some(String::from_utf16_lossy(&w).trim_start_matches('\u{feff}').to_owned())
}

/// Отключена ли задача (в Планировщике кнопкой «Отключить») и запускает ли она сторожа из этой копии.
fn task_state(xml: &str, exe: &str) -> Task {
    let tag = |t: &str| {
        let (_, rest) = xml.split_once(&format!("<{t}>"))?;
        let (v, _) = rest.split_once(&format!("</{t}>"))?;
        Some(v.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&"))
    };
    // <Enabled> есть и у триггера; отключение задачи пишется в <Settings>
    if xml.split_once("<Settings>").is_some_and(|(_, s)| s.contains("<Enabled>false</Enabled>")) { return Task::Disabled; }
    let cmd_ok = tag("Command").is_some_and(|c| c.trim().trim_matches('"').to_lowercase() == exe.to_lowercase());
    if cmd_ok && tag("Arguments").is_some_and(|a| a.trim() == SUPERVISE) { Task::Ok } else { Task::Stale }
}

fn run_value() -> Option<String> { reg_str(HKEY_CURRENT_USER, RUN, "RustyCH") }

fn schtasks(args: &[&str]) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    let ok = std::process::Command::new("schtasks.exe").args(args).creation_flags(crate::claude_app::NO_WINDOW).output()?.status.success();
    if ok { Ok(()) } else { Err(io::Error::other("schtasks отказал")) }
}

fn make_task(name: &str, exe: &str, args: &str) -> io::Result<()> {
    let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
        (Ok(d), Ok(u)) => format!("{d}\\{u}"),
        _ => return Err(io::Error::other("неизвестен пользователь")),
    };
    let x = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    // ExecutionTimeLimit PT0S: по умолчанию Планировщик убивает задачу через 72 часа; Priority 5 — обычный, по умолчанию «ниже обычного»
    let xml = format!(r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>RustyCH: мост Claude сразу при входе в Windows и снова, если упадёт</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{u}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{u}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><StartWhenAvailable>true</StartWhenAvailable><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><Priority>5</Priority></Settings>
  <Actions Context="Author"><Exec><Command>{e}</Command><Arguments>{a}</Arguments></Exec></Actions>
</Task>"#, u = x(&user), e = x(exe), a = x(args));
    // schtasks /XML понимает только UTF-16 с BOM
    let bytes: Vec<u8> = [0xFEFFu16].into_iter().chain(xml.encode_utf16()).flat_map(u16::to_le_bytes).collect();
    let path = std::env::temp_dir().join(format!("rustych-task-{}.xml", std::process::id()));
    std::fs::write(&path, bytes)?;
    let r = schtasks(&["/Create", "/TN", name, "/XML", &path.to_string_lossy(), "/F"]);
    let _ = std::fs::remove_file(&path);
    r
}

fn set_run(on: bool) -> io::Result<()> {
    let val = if on { Some(format!("\"{}\" --tray", std::env::current_exe()?.display())) } else { None };
    check(reg_set(HKEY_CURRENT_USER, RUN, "RustyCH", val.as_deref()))
}

/// Windows 10: сборка ниже 22000 (11-я так и осталась «10.0» в номере версии).
pub fn is_win10() -> bool {
    reg_str(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber")
        .and_then(|b| b.parse::<u32>().ok()).is_some_and(|b| b < 22000)
}

/// Тёмная тема приложений в Windows (Параметры → Персонализация → Цвета).
pub fn system_dark() -> bool { reg_u32(HKEY_CURRENT_USER, PERSONALIZE, "AppsUseLightTheme") == Some(0) }

/// «Эффекты анимации» выключены (Параметры → Специальные возможности → Визуальные эффекты).
pub fn still() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW};
    let mut on: windows_sys::core::BOOL = 1;
    // SAFETY: для этого запроса pvParam — указатель на BOOL
    unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut on).cast(), 0) };
    on == 0
}

pub const PERSONALIZE: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_state_sees_disabled_and_foreign_copy() {
        let exe = r"C:\Users\Я\AppData\Local\Rusty Inc\RustyCH\RustyCH.exe";
        let xml = |enabled: &str, cmd: &str, args: &str| format!(
            "<Task><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Settings><StartWhenAvailable>true</StartWhenAvailable>{enabled}</Settings>\
             <Actions><Exec><Command>{cmd}</Command><Arguments>{args}</Arguments></Exec></Actions></Task>");
        assert_eq!(task_state(&xml("", exe, SUPERVISE), exe), Task::Ok);
        assert_eq!(task_state(&xml("", &format!("\"{exe}\""), SUPERVISE), &exe.to_lowercase()), Task::Ok);
        assert_eq!(task_state(&xml("<Enabled>false</Enabled>", exe, SUPERVISE), exe), Task::Disabled);
        assert_eq!(task_state(&xml("", r"D:\old\RustyCH.exe", SUPERVISE), exe), Task::Stale);
        // задача из 0.4.0: сразу мост, без сторожа
        assert_eq!(task_state(&xml("", r"C:\x\bridge\RustyCH-bridge.exe", "--bridge"), exe), Task::Stale);
    }
}
