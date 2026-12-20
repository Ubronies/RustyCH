//! Журнал событий: что видно на странице «Журнал» (смена IP, резерв, VPN, защита) и файл
//! %APPDATA%\RustyCH\journal.log для разбора потом.
use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level { Info, Good, Warn, Bad }

#[derive(Debug, Clone)]
pub struct Event { pub time: String, pub level: Level, pub text: String }

const KEEP: usize = 300;

/// Строка в файл журнала (без показа в окне) — для служебных записей, например из очистки.
#[macro_export]
macro_rules! log { ($($t:tt)*) => { $crate::journal::file(&format!($($t)*)) } }

#[cfg(windows)]
pub fn now() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    // SAFETY: структура на стеке, функция только заполняет её
    let t: SYSTEMTIME = unsafe { let mut t = std::mem::zeroed(); GetLocalTime(&mut t); t };
    format!("{:02}.{:02}.{} {:02}:{:02}:{:02}", t.wDay, t.wMonth, t.wYear, t.wHour, t.wMinute, t.wSecond)
}

#[cfg(target_os = "macos")]
pub fn now() -> String {
    // SAFETY: localtime_r пишет в структуру на стеке
    let t = unsafe { let now = libc::time(std::ptr::null_mut()); let mut t: libc::tm = std::mem::zeroed(); libc::localtime_r(&now, &mut t); t };
    format!("{:02}.{:02}.{} {:02}:{:02}:{:02}", t.tm_mday, t.tm_mon + 1, t.tm_year + 1900, t.tm_hour, t.tm_min, t.tm_sec)
}

fn path() -> std::path::PathBuf { crate::config::dir().join("journal.log") }

/// Пишут оба процесса (окно и мост) — короткими дописываниями в конец, это безопасно.
fn write(mark: char, text: &str) {
    let dir = crate::config::dir();
    let _ = std::fs::create_dir_all(&dir);
    let p = path();
    // журнал не растёт бесконечно: больше 1 МБ — начинаем заново, прошлый остаётся .old
    if std::fs::metadata(&p).is_ok_and(|m| m.len() > 1 << 20) { let _ = std::fs::rename(&p, dir.join("journal.old.log")); }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
        let _ = writeln!(f, "{} {mark} {}", now(), text.replace('\n', " "));
    }
}

pub fn file(text: &str) { write('-', text); }

pub fn add(level: Level, text: impl Into<String>) {
    let mark = match level { Level::Info => 'i', Level::Good => 'g', Level::Warn => 'w', Level::Bad => 'b' };
    write(mark, &text.into());
}

/// «17.12.2026 22:37:23 w текст» → событие; служебные строки и чужой формат — мимо.
fn parse(line: &str) -> Option<Event> {
    let (date, rest) = line.split_once(' ')?;
    let (time, rest) = rest.split_once(' ')?;
    let (mark, text) = rest.split_once(' ')?;
    let level = match mark { "i" => Level::Info, "g" => Level::Good, "w" => Level::Warn, "b" => Level::Bad, _ => return None };
    Some(Event { time: format!("{date} {time}"), level, text: text.to_string() })
}

/// Новые сверху, из хвоста файла.
pub fn list() -> Vec<Event> {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path()) else { return Vec::new() };
    let len = f.metadata().map_or(0, |m| m.len());
    let _ = f.seek(SeekFrom::Start(len.saturating_sub(96 * 1024)));
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).lines().rev().filter_map(parse).take(KEEP).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_marked_lines_only() {
        let e = super::parse("17.12.2026 22:37:23 w Прокси не отвечает").unwrap();
        assert_eq!((e.time.as_str(), e.level, e.text.as_str()), ("17.12.2026 22:37:23", super::Level::Warn, "Прокси не отвечает"));
        assert!(super::parse("17.12.2026 22:37:23 - служебное").is_none());
        assert!(super::parse("мусор").is_none());
    }
}
