//! Журнал событий: что видно на странице «Журнал» (смена IP, резерв, VPN, защита) и файл
//! %APPDATA%\RustyCH\journal.log для разбора потом.
use std::collections::VecDeque;
use std::io::Write;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level { Info, Good, Warn, Bad }

#[derive(Debug, Clone)]
pub struct Event { pub time: String, pub level: Level, pub text: String }

const KEEP: usize = 300;
static EVENTS: Mutex<VecDeque<Event>> = Mutex::new(VecDeque::new());

/// Строка в файл журнала (без показа в окне) — для служебных записей, например из очистки.
#[macro_export]
macro_rules! log { ($($t:tt)*) => { $crate::journal::file(&format!($($t)*)) } }

pub fn now() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    // SAFETY: структура на стеке, функция только заполняет её
    let t: SYSTEMTIME = unsafe { let mut t = std::mem::zeroed(); GetLocalTime(&mut t); t };
    format!("{:02}.{:02}.{} {:02}:{:02}:{:02}", t.wDay, t.wMonth, t.wYear, t.wHour, t.wMinute, t.wSecond)
}

pub fn file(text: &str) {
    let dir = crate::config::dir();
    let _ = std::fs::create_dir_all(&dir);
    let p = dir.join("journal.log");
    // журнал не растёт бесконечно: больше 1 МБ — начинаем заново, прошлый остаётся .old
    if std::fs::metadata(&p).is_ok_and(|m| m.len() > 1 << 20) { let _ = std::fs::rename(&p, dir.join("journal.old.log")); }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{} {}", now(), text);
    }
}

pub fn add(level: Level, text: impl Into<String>) {
    let text = text.into();
    file(&text);
    let mut e = EVENTS.lock().unwrap_or_else(|e| e.into_inner());
    e.push_front(Event { time: now(), level, text });
    e.truncate(KEEP);
}

/// Новые сверху.
pub fn list() -> Vec<Event> { EVENTS.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect() }
