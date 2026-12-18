//! Связь окна с мостом. Мост — отдельный процесс (`RustyCH-bridge.exe --bridge`, копия того же exe в папке
//! `bridge\` рядом): окно можно закрыть или обновить, а Claude не теряет сеть.
//! - состояние: мост раз в секунду пишет `status.json` в папку настроек, окно его читает;
//! - команды: именованные события Windows в сессии пользователя (перечитать настройки, проверить, закрепить IP, выйти).
//!
//! Сетевого «пульта» у моста нет нарочно: страница в браузере может слать запросы на 127.0.0.1, а события — нет.
use crate::core::{self, Snap};
use crate::winsys::wide;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, OpenMutexW, OpenProcess, PROCESS_TERMINATE,
    SYNCHRONIZATION_SYNCHRONIZE, SetEvent, TerminateProcess, WaitForMultipleObjects,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmd { Reload, Check, Relock, Quit }

const CMDS: [(Cmd, &str); 4] = [(Cmd::Reload, "reload"), (Cmd::Check, "check"), (Cmd::Relock, "relock"), (Cmd::Quit, "quit")];
const MUTEX: &str = r"Local\RustyCH.bridge";
const SUPERVISOR: &str = r"Local\RustyCH.supervisor";
/// Снимок старше — моста нет (умер или завис).
const STALE_S: u64 = 5;

fn event_name(n: &str) -> Vec<u16> { wide(&format!(r"Local\RustyCH.bridge.{n}")) }

pub fn status_path() -> PathBuf { crate::config::dir().join("status.json") }

/// Где живёт мост: `bridge\RustyCH-bridge.exe` рядом с программой (свой файл — окно обновляется, не трогая его).
pub fn bridge_exe() -> PathBuf {
    let me = std::env::current_exe().unwrap_or_default();
    me.parent().unwrap_or(std::path::Path::new(".")).join("bridge").join(BRIDGE_NAME)
}

const BRIDGE_NAME: &str = "RustyCH-bridge.exe";

// ─── сторона моста ───────────────────────────────────────────────

/// Один мост на сессию. false — уже есть другой.
pub fn claim() -> bool { claim_mutex(MUTEX) }

fn claim_mutex(name: &str) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    // SAFETY: имя с NUL; хэндл держим до конца процесса
    unsafe {
        let m = CreateMutexW(std::ptr::null(), 0, wide(name).as_ptr());
        !m.is_null() && GetLastError() != ERROR_ALREADY_EXISTS
    }
}

fn held(name: &str) -> bool {
    // SAFETY: имя с NUL, хэндл закрываем сразу
    unsafe {
        let m = OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, wide(name).as_ptr());
        if m.is_null() { return false; }
        CloseHandle(m);
        true
    }
}

// ─── сторож ──────────────────────────────────────────────────────

/// Сторож (`RustyCH.exe --supervise`, его запускает задача Планировщика при входе): поднимает мост сразу
/// и снова, если тот упал, — даже когда значка в трее нет. Живёт в основном exe, а не в файле моста:
/// иначе окно не смогло бы обновить мост копированием. Мост — его дочерний процесс, но `schtasks /End`
/// гасит только сам сторож, мост живёт дальше.
pub fn supervise() {
    if !claim_mutex(SUPERVISOR) { return; }
    let me = std::env::current_exe().unwrap_or_default();
    // наш файл переименован в .old — программу обновили: не тащить старую копию в мост, новое окно перезапустит сторожа
    if me.extension().is_some_and(|e| e.eq_ignore_ascii_case("old")) { return; }
    let mut miss = 2u8; // первый круг — сразу
    loop {
        if running() { miss = 0; } else {
            miss += 1;
            // два промаха подряд (10 с): мост мог просто перезапускаться окном
            if miss >= 2 {
                miss = 0;
                match start() {
                    Ok(()) => crate::journal::add(crate::journal::Level::Info, "Сторож запустил мост"),
                    Err(e) => crate::journal::add(crate::journal::Level::Bad, format!("Сторож не смог запустить мост: {e}")),
                }
            }
        }
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// Сторож работает.
pub fn supervisor_running() -> bool { held(SUPERVISOR) }

/// Писать снимок раз в секунду (через .tmp: окно не прочтёт половину файла).
pub async fn publish() {
    let path = status_path();
    let tmp = path.with_extension("json.tmp");
    loop {
        if let Ok(t) = serde_json::to_vec(&core::snapshot())
            && std::fs::write(&tmp, t).is_ok() { let _ = std::fs::rename(&tmp, &path); }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Ждать команды окна (в своём потоке) и звать `on` на каждую.
pub fn serve(on: impl Fn(Cmd) + Send + 'static) {
    std::thread::spawn(move || {
        // SAFETY: события создаются один раз и живут до конца процесса
        let hs: Vec<HANDLE> = CMDS.iter().map(|(_, n)| unsafe { CreateEventW(std::ptr::null(), 0, 0, event_name(n).as_ptr()) }).collect();
        if hs.iter().any(|h| h.is_null()) { crate::journal::add(crate::journal::Level::Bad, "Мост не смог открыть канал команд"); return; }
        loop {
            // SAFETY: массив хэндлов живёт весь цикл
            let r = unsafe { WaitForMultipleObjects(hs.len() as u32, hs.as_ptr(), 0, INFINITE) };
            let i = r.wrapping_sub(WAIT_OBJECT_0) as usize;
            if let Some((cmd, _)) = CMDS.get(i) { on(*cmd); } else { std::thread::sleep(Duration::from_millis(200)); }
        }
    });
}

// ─── сторона окна ────────────────────────────────────────────────

/// Мост запущен (держит свой мьютекс).
pub fn running() -> bool { held(MUTEX) }

/// Свежий снимок моста; None — моста нет или он молчит.
pub fn status() -> Option<Snap> {
    let s: Snap = serde_json::from_slice(&std::fs::read(status_path()).ok()?).ok()?;
    (core::unix_now().saturating_sub(s.at) <= STALE_S && running()).then_some(s)
}

/// Послать команду мосту. false — моста нет.
pub fn send(cmd: Cmd) -> bool {
    let Some((_, n)) = CMDS.iter().find(|(c, _)| *c == cmd) else { return false };
    // SAFETY: имя с NUL, хэндл закрываем сразу
    unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, event_name(n).as_ptr());
        if h.is_null() { return false; }
        let ok = SetEvent(h) != 0;
        CloseHandle(h);
        ok
    }
}

/// Запустить мост из его папки; перед этим положить туда себя (мост — та же программа).
/// Пока мост работает, его файл не трогаем: копия обновляется только при запуске.
pub fn start() -> Result<(), String> {
    if running() { return Ok(()); }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = bridge_exe();
    std::fs::create_dir_all(exe.parent().unwrap_or(std::path::Path::new("."))).map_err(|e| e.to_string())?;
    // сначала размер: разный — читать два файла по 20 МБ незачем
    let len = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.len()).ok();
    let same = len(&exe).is_some() && len(&exe) == len(&me)
        && std::fs::read(&exe).ok().is_some_and(|b| std::fs::read(&me).ok().is_some_and(|m| m == b));
    if !same { std::fs::copy(&me, &exe).map_err(|e| format!("мост не скопировался: {e}"))?; }
    std::process::Command::new(&exe).arg("--bridge").creation_flags(crate::claude_app::NO_WINDOW)
        .spawn().map(drop).map_err(|e| format!("мост не запустился: {e}"))
}

/// Pid моста из снимка, даже старого (мост завис), — если под этим номером и правда мост, а не чужой процесс.
fn bridge_pid() -> Option<u32> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let pid = Pid::from_u32(serde_json::from_slice::<Snap>(&std::fs::read(status_path()).ok()?).ok()?.pid);
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::new());
    sys.process(pid).is_some_and(|p| p.name().eq_ignore_ascii_case(BRIDGE_NAME)).then(|| pid.as_u32())
}

/// Остановить мост: попросить выйти, через 5 с — завершить силой (по pid из снимка).
pub fn stop() {
    let pid = bridge_pid();
    send(Cmd::Quit);
    for _ in 0..50 {
        if !running() { return; }
        std::thread::sleep(Duration::from_millis(100));
    }
    if let Some(pid) = pid {
        // SAFETY: pid проверен — это наш мост; хэндл закрываем
        unsafe {
            let p = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !p.is_null() { TerminateProcess(p, 1); CloseHandle(p); }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
