//! macOS-версия связи окна с мостом. Мост — отдельный процесс (`RustyCH-bridge --bridge`, копия того же
//! файла в папке настроек): окно можно закрыть или обновить, а Claude не теряет сеть.
//! - состояние: мост раз в секунду пишет `status.json` в папку настроек, окно его читает;
//! - команды: датаграммы в unix-сокет `bridge.sock` в папке настроек (права 0700 у папки — только этот пользователь);
//! - «один мост / один сторож»: блокировка flock на файле `.lock` (снимается системой, когда процесс умер).
//!
//! Сетевого «пульта» у моста нет нарочно: страница в браузере может слать запросы на 127.0.0.1, а в unix-сокет — нет.
use crate::core::{self, Snap};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmd { Reload, Check, Relock, Quit }

const CMDS: [(Cmd, &str); 4] = [(Cmd::Reload, "reload"), (Cmd::Check, "check"), (Cmd::Relock, "relock"), (Cmd::Quit, "quit")];
const BRIDGE_LOCK: &str = "bridge.lock";
const SUPERVISOR_LOCK: &str = "supervisor.lock";
/// Снимок старше — моста нет (умер или завис).
const STALE_S: u64 = 5;
const BRIDGE_NAME: &str = "RustyCH-bridge";

pub fn status_path() -> PathBuf { crate::config::dir().join("status.json") }
fn sock_path() -> PathBuf { crate::config::dir().join("bridge.sock") }

/// Папка настроек только для этого пользователя: в ней сокет команд и снимок.
fn private_dir() -> PathBuf {
    let d = crate::config::dir();
    let _ = std::fs::create_dir_all(&d);
    let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
    d
}

/// Где живёт мост: своя копия программы в папке настроек (окно обновляется, не трогая её).
pub fn bridge_exe() -> PathBuf { crate::config::dir().join("bridge").join(BRIDGE_NAME) }

// ─── блокировки ──────────────────────────────────────────────────

/// Взять блокировку навсегда (до конца процесса). false — её держит другой процесс.
fn claim_lock(name: &str) -> bool {
    let Ok(f) = File::options().create(true).truncate(false).write(true).open(private_dir().join(name)) else { return false };
    // окно проверяет «жив ли мост», на миг беря ту же блокировку на чтение: несколько попыток, чтобы
    // не принять эту проверку за второй мост
    // SAFETY: живой дескриптор
    let try_lock = || unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    if !(0..10).any(|i| { if i > 0 { std::thread::sleep(Duration::from_millis(30)); } try_lock() }) { return false; }
    // pid — чтобы окно могло найти и остановить зависший мост
    let _ = f.set_len(0);
    let _ = std::io::Write::write_all(&mut &f, std::process::id().to_string().as_bytes());
    std::mem::forget(f);
    true
}

/// Блокировку кто-то держит.
fn held(name: &str) -> bool {
    let Ok(f) = File::options().read(true).open(crate::config::dir().join(name)) else { return false };
    // SAFETY: живой дескриптор; взяли — сразу отпускаем (закрытием файла)
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) != 0 }
}

fn lock_pid(name: &str) -> Option<u32> {
    std::fs::read_to_string(crate::config::dir().join(name)).ok()?.trim().parse().ok()
}

// ─── сторона моста ───────────────────────────────────────────────

/// Один мост на пользователя. false — уже есть другой.
pub fn claim() -> bool { claim_lock(BRIDGE_LOCK) }

// ─── сторож ──────────────────────────────────────────────────────

/// Сторож (`RustyCH --supervise`, его запускает агент launchd при входе): поднимает мост сразу
/// и снова, если тот упал, — даже когда окна нет. Сам сторож держит launchd (KeepAlive).
pub fn supervise() {
    // другой сторож уже есть: не выходить (launchd перезапускал бы нас каждые 5 с), а ждать, пока он уйдёт
    while !claim_lock(SUPERVISOR_LOCK) { std::thread::sleep(Duration::from_secs(30)); }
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
pub fn supervisor_running() -> bool { held(SUPERVISOR_LOCK) }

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
        let p = sock_path();
        private_dir();
        // мост один (держит блокировку), поэтому старый сокет — от умершего моста
        let _ = std::fs::remove_file(&p);
        let sock = match UnixDatagram::bind(&p) {
            Ok(s) => s,
            Err(e) => { crate::journal::add(crate::journal::Level::Bad, format!("Мост не смог открыть канал команд: {e}")); return; }
        };
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        let mut buf = [0u8; 64];
        loop {
            match sock.recv(&mut buf) {
                Ok(n) => {
                    let name = std::str::from_utf8(&buf[..n]).unwrap_or("");
                    if let Some((cmd, _)) = CMDS.iter().find(|(_, c)| *c == name) { on(*cmd); }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(200)),
            }
        }
    });
}

// ─── сторона окна ────────────────────────────────────────────────

/// Мост запущен (держит свою блокировку).
pub fn running() -> bool { held(BRIDGE_LOCK) }

/// Свежий снимок моста; None — моста нет или он молчит.
pub fn status() -> Option<Snap> {
    let s: Snap = serde_json::from_slice(&std::fs::read(status_path()).ok()?).ok()?;
    (core::unix_now().saturating_sub(s.at) <= STALE_S && running()).then_some(s)
}

/// Послать команду мосту. false — моста нет.
pub fn send(cmd: Cmd) -> bool {
    let Some((_, n)) = CMDS.iter().find(|(c, _)| *c == cmd) else { return false };
    let Ok(s) = UnixDatagram::unbound() else { return false };
    s.send_to(n.as_bytes(), sock_path()).is_ok()
}

/// Запустить мост из его папки; перед этим положить туда себя (мост — та же программа).
/// Работающий мост не трогаем: копия обновляется только при запуске.
pub fn start() -> Result<(), String> {
    if running() { return Ok(()); }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = bridge_exe();
    std::fs::create_dir_all(exe.parent().unwrap_or(std::path::Path::new("."))).map_err(|e| e.to_string())?;
    let len = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.len()).ok();
    let same = len(&exe).is_some() && len(&exe) == len(&me)
        && std::fs::read(&exe).ok().is_some_and(|b| std::fs::read(&me).ok().is_some_and(|m| m == b));
    if !same {
        // через временный файл и rename: запущенную копию не портим, подпись кода не ломается на полуфайле
        let tmp = exe.with_extension("new");
        std::fs::copy(&me, &tmp).map_err(|e| format!("мост не скопировался: {e}"))?;
        std::fs::rename(&tmp, &exe).map_err(|e| format!("мост не скопировался: {e}"))?;
    }
    // своя группа процессов: мост не умирает вместе с окном или сторожем
    std::process::Command::new(&exe).arg("--bridge").process_group(0)
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .spawn().map(drop).map_err(|e| format!("мост не запустился: {e}"))
}

/// Pid моста — если под этим номером и правда мост, а не чужой процесс.
fn bridge_pid() -> Option<u32> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let pid = Pid::from_u32(lock_pid(BRIDGE_LOCK)?);
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::new());
    sys.process(pid).is_some_and(|p| p.name().to_string_lossy().starts_with(BRIDGE_NAME)).then(|| pid.as_u32())
}

/// Остановить мост: попросить выйти, через 5 с — завершить силой.
pub fn stop() {
    let pid = bridge_pid();
    send(Cmd::Quit);
    for _ in 0..50 {
        if !running() { return; }
        std::thread::sleep(Duration::from_millis(100));
    }
    if let Some(pid) = pid {
        // SAFETY: pid проверен — это наш мост
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        std::thread::sleep(Duration::from_millis(500));
    }
}
