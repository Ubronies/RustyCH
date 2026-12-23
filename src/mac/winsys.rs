//! macOS-версия `winsys`: папки, автозапуск через launchd, тема, часовой пояс, права администратора.
//! Интерфейс тот же, что у Windows-версии, — общий код не знает, на какой он системе.
//!
//! Автозапуск — два агента launchd в ~/Library/LaunchAgents (аналог задачи Планировщика и ключа Run):
//! - `…supervise`: сторож моста (`RustyCH --supervise`) сразу при входе, KeepAlive — launchd поднимет и его;
//! - `…tray`: окно в строке меню при входе. Агент запускает `RustyCH --login-item`, а тот просит LaunchServices
//!   открыть приложение (`open -g -j … --args --tray`) и сразу выходит — как в Clod Helper. Иначе окно жило бы
//!   внутри задачи launchd, и выключение автозапуска (bootout) закрыло бы само окно.
//! Права администратора — `osascript … with administrator privileges` (одно окно с паролем, как UAC).
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Название страны по-русски. shortcut: без таблицы стран — английское название из ответа сервиса.
pub fn country_name(_code: &str) -> Option<String> { None }

/// Смещение часового пояса от UTC сейчас, в минутах (Москва — 180).
pub fn local_utc_offset() -> Option<i32> {
    // SAFETY: localtime_r пишет в структуру на стеке
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() { return None; }
        Some((tm.tm_gmtoff / 60) as i32)
    }
}

pub fn home() -> PathBuf { std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/")) }

/// ~/Library/Application Support — на Mac одна папка вместо %LOCALAPPDATA% и %APPDATA%.
pub fn known_folder_local_appdata() -> PathBuf { home().join("Library").join("Application Support") }
pub fn known_folder_roaming_appdata() -> PathBuf { known_folder_local_appdata() }
pub fn known_folder_downloads() -> PathBuf { home().join("Downloads") }
pub fn known_folder_profile() -> PathBuf { home() }
/// Окно с паролем можно показать всегда: macOS сама держит его поверх.
pub fn screen_free() -> bool { true }

/// Аргумент сторожа моста (см. `link::supervise`).
pub const SUPERVISE: &str = "--supervise";
const LABEL_SUPERVISE: &str = "by.rusty.rustych.supervise";
const LABEL_TRAY: &str = "by.rusty.rustych.tray";

fn agents_dir() -> PathBuf { home().join("Library").join("LaunchAgents") }
fn agent_path(label: &str) -> PathBuf { agents_dir().join(format!("{label}.plist")) }

/// Домен launchd этого пользователя: `gui/<uid>`.
pub fn gui_domain() -> String {
    // SAFETY: getuid без побочных эффектов
    format!("gui/{}", unsafe { libc::getuid() })
}

/// `launchctl <args>` → (успех, вывод).
pub fn launchctl(args: &[&str]) -> (bool, String) {
    match Command::new("/bin/launchctl").args(args).output() {
        Ok(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            (o.status.success(), s)
        }
        Err(e) => (false, e.to_string()),
    }
}

pub fn xml(s: &str) -> String { s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;") }

/// plist агента launchd. keep_alive — перезапускать, если процесс завершился.
pub fn agent_plist(label: &str, args: &[String], keep_alive: bool) -> String {
    let args: String = args.iter().map(|a| format!("\t\t<string>{}</string>\n", xml(a))).collect();
    let keep = if keep_alive { "\t<key>KeepAlive</key>\n\t<true/>\n\t<key>ThrottleInterval</key>\n\t<integer>5</integer>\n" } else { "" };
    format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{label}</string>
	<key>ProgramArguments</key>
	<array>
{args}	</array>
	<key>RunAtLoad</key>
	<true/>
{keep}	<key>AbandonProcessGroup</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#)
}

/// Записать агента и загрузить его в launchd (bootstrap запускает его сразу: RunAtLoad).
pub fn install_agent(label: &str, args: &[String], keep_alive: bool) -> io::Result<()> {
    std::fs::create_dir_all(agents_dir())?;
    let p = agent_path(label);
    let tmp = p.with_extension("plist.tmp");
    std::fs::write(&tmp, agent_plist(label, args, keep_alive))?;
    std::fs::rename(&tmp, &p)?;
    let dom = gui_domain();
    let _ = launchctl(&["bootout", &format!("{dom}/{label}")]);
    let (ok, out) = launchctl(&["bootstrap", &dom, &p.to_string_lossy()]);
    if ok { Ok(()) } else { Err(io::Error::other(format!("launchctl bootstrap: {}", out.trim()))) }
}

/// Выгрузить агента; remove — и удалить его файл (тогда при следующем входе он не запустится).
pub fn remove_agent(label: &str, remove: bool) {
    let _ = launchctl(&["bootout", &format!("{}/{label}", gui_domain())]);
    if remove { let _ = std::fs::remove_file(agent_path(label)); }
}

/// Сам исполняемый файл программы (внутри RustyCH.app/Contents/MacOS или из target/).
fn me() -> io::Result<PathBuf> { std::env::current_exe() }

/// Автозапуск: сторож моста сразу при входе (и снова, если упадёт) и значок в строке меню.
pub fn set_autostart(on: bool) -> io::Result<()> {
    if !on {
        remove_agent(LABEL_SUPERVISE, true);
        // без bootout: задача окна уже завершилась (--login-item только открывает приложение)
        let _ = std::fs::remove_file(agent_path(LABEL_TRAY));
        return Ok(());
    }
    let exe = me()?.display().to_string();
    // сторож: уже работает от этой же копии — не перезапускаем (bootout на каждом старте окна ни к чему)
    let want = agent_plist(LABEL_SUPERVISE, &[exe.clone(), SUPERVISE.into()], true);
    let have = std::fs::read_to_string(agent_path(LABEL_SUPERVISE)).ok();
    if have.as_deref() != Some(want.as_str()) || !crate::link::supervisor_running() {
        install_agent(LABEL_SUPERVISE, &[exe.clone(), SUPERVISE.into()], true)?;
    }
    // окно не запускаем сейчас: оно уже открыто (это мы). Файл агента — для следующего входа
    std::fs::create_dir_all(agents_dir())?;
    std::fs::write(agent_path(LABEL_TRAY), agent_plist(LABEL_TRAY, &[exe, LOGIN_ITEM.into()], false))
}

/// Аргумент агента окна: открыть приложение в строке меню и выйти.
pub const LOGIN_ITEM: &str = "--login-item";

/// `RustyCH --login-item` (агент при входе): открыть свой бандл через LaunchServices скрытым и выйти.
/// Голый файл (из target/) запускаем сам с `--tray`.
pub fn login_item() {
    let Ok(exe) = me() else { return };
    match exe.ancestors().find(|p| p.extension().is_some_and(|e| e == "app")) {
        // -g: не на передний план; -j: скрытым
        Some(app) => { let _ = Command::new("/usr/bin/open").args(["-g", "-j"]).arg(app).args(["--args", "--tray"]).status(); }
        None => { let _ = Command::new(&exe).arg("--tray").spawn(); }
    }
}

/// Погасить сторожа (мост при этом живёт). При следующем входе он запустится снова.
pub fn stop_supervisor() { remove_agent(LABEL_SUPERVISE, false); }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Task { Missing, Disabled, Stale, Ok }

/// Автозапуск на деле.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Auto {
    pub task: Task,
    /// агент окна указывает на эту программу
    pub run: bool,
    /// сторож моста сейчас работает
    pub watching: bool,
}

/// Первая строка `<string>` после `<key>ProgramArguments</key>` — путь программы в агенте.
fn agent_program(plist: &str) -> Option<String> {
    let (_, rest) = plist.split_once("<key>ProgramArguments</key>")?;
    let (_, rest) = rest.split_once("<string>")?;
    let (v, _) = rest.split_once("</string>")?;
    Some(v.replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))
}

/// Агент отключён в «Настройки → Основные → Объекты входа» (launchctl print-disabled).
fn disabled(label: &str) -> bool {
    let (_, out) = launchctl(&["print-disabled", &gui_domain()]);
    out.lines().any(|l| l.contains(&format!("\"{label}\"")) && (l.contains("=> disabled") || l.contains("=> true")))
}

fn task_state(plist: Option<&str>, exe: &Path, is_disabled: bool) -> Task {
    let Some(p) = plist else { return Task::Missing };
    if is_disabled { return Task::Disabled; }
    if agent_program(p).is_some_and(|a| Path::new(&a) == exe) && p.contains(SUPERVISE) { Task::Ok } else { Task::Stale }
}

pub fn autostart_state() -> Auto {
    let exe = me().unwrap_or_default();
    let sup = std::fs::read_to_string(agent_path(LABEL_SUPERVISE)).ok();
    let tray = std::fs::read_to_string(agent_path(LABEL_TRAY)).ok();
    Auto {
        task: task_state(sup.as_deref(), &exe, disabled(LABEL_SUPERVISE)),
        run: tray.as_deref().is_some_and(|t| agent_program(t).is_some_and(|a| Path::new(&a) == exe) && t.contains(LOGIN_ITEM)),
        watching: crate::link::supervisor_running(),
    }
}

/// На Mac нет «Windows 10»: окно рисуется как на 11-й (скругления).
pub fn is_win10() -> bool { false }

/// «Уменьшить движение» (Системные настройки → Универсальный доступ → Дисплей).
pub fn still() -> bool {
    use objc2::{class, msg_send, runtime::AnyObject};
    // SAFETY: sharedWorkspace живёт до конца процесса, свойство есть с macOS 10.12
    unsafe {
        let ws: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
        let on: bool = msg_send![ws, accessibilityDisplayShouldReduceMotion];
        on
    }
}

/// Тёмное оформление macOS (Настройки → Оформление).
pub fn system_dark() -> bool {
    Command::new("/usr/bin/defaults").args(["read", "-g", "AppleInterfaceStyle"]).output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim().eq_ignore_ascii_case("dark"))
}

/// Строка в кавычках для `do shell script` (одинарные кавычки sh внутри строки AppleScript).
pub fn sh_quote(s: &str) -> String { format!("'{}'", s.replace('\'', r"'\''")) }

/// Запустить `exe args` с правами администратора (окно с паролем macOS) и дождаться.
/// `None` — отказались или не запустилось; иначе код выхода.
pub fn run_elevated(exe: &Path, args: &str) -> Option<u32> {
    let cmd = format!("{} {}", sh_quote(&exe.to_string_lossy()), args);
    run_elevated_shell(&cmd, "RustyCH меняет системные настройки.")
}

/// Команда sh под root через окно пароля. prompt — что увидит человек в окне.
pub fn run_elevated_shell(cmd: &str, prompt: &str) -> Option<u32> {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    // «|| exit $?» не нужен: do shell script сам вернёт ошибку с кодом; код достаём из текста ошибки
    let script = format!("do shell script \"{}\" with prompt \"{}\" with administrator privileges", esc(cmd), esc(prompt));
    let out = Command::new("/usr/bin/osascript").args(["-e", &script]).output().ok()?;
    if out.status.success() { return Some(0); }
    let err = String::from_utf8_lossy(&out.stderr);
    // -128 — нажали «Отменить»
    if err.contains("(-128)") { return None; }
    // «… (N)» в конце — код выхода команды
    let code = err.trim().rsplit_once('(').and_then(|(_, c)| c.trim_end_matches(')').parse::<i32>().ok()).unwrap_or(1);
    Some(code.unsigned_abs())
}

/// Открыть файл, папку или ссылку (аналог `explorer <путь>`).
pub fn open(target: &str) { let _ = Command::new("/usr/bin/open").arg(target).spawn(); }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_points_to_this_copy() {
        let exe = Path::new("/Applications/RustyCH.app/Contents/MacOS/RustyCH");
        let p = agent_plist(LABEL_SUPERVISE, &[exe.display().to_string(), SUPERVISE.into()], true);
        assert!(p.contains("<key>KeepAlive</key>"));
        assert_eq!(agent_program(&p).as_deref(), Some(exe.to_str().unwrap()));
        assert_eq!(task_state(Some(&p), exe, false), Task::Ok);
        assert_eq!(task_state(Some(&p), exe, true), Task::Disabled);
        assert_eq!(task_state(Some(&p), Path::new("/tmp/other/RustyCH"), false), Task::Stale);
        assert_eq!(task_state(None, exe, false), Task::Missing);
        // путь с & и кавычками переживает XML
        let odd = "/Users/a&b/\"x\"/RustyCH";
        assert_eq!(agent_program(&agent_plist("l", &[odd.into()], false)).as_deref(), Some(odd));
    }

    #[test]
    fn quotes_for_shell() {
        assert_eq!(sh_quote("/a b/it's"), r"'/a b/it'\''s'");
        assert!(local_utc_offset().is_some());
    }
}
