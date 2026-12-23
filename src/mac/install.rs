//! macOS: установка без прав администратора. Скачанный RustyCH.app (из «Загрузок» или с образа) сам
//! переезжает в ~/Applications/RustyCH.app и запускается уже оттуда; удаление — `RustyCH --uninstall`
//! или кнопка в «Настройках». Аналог установки в %LOCALAPPDATA%\Programs на Windows.
use crate::winsys;
use std::path::{Path, PathBuf};
use std::os::unix::process::CommandExt;
use std::process::Command;

pub const UNINSTALL_ARG: &str = "--uninstall";
const APP: &str = "RustyCH.app";

pub fn install_dir() -> PathBuf { winsys::home().join("Applications") }
pub fn installed_app() -> PathBuf { install_dir().join(APP) }
pub fn installed_exe() -> PathBuf { installed_app().join("Contents").join("MacOS").join("RustyCH") }

/// Бандл .app, из которого запущена программа (None — голый файл, например из target/).
pub fn own_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let app = exe.parent()?.parent()?.parent()?;
    app.extension().is_some_and(|e| e == "app").then(|| app.to_path_buf())
}

fn same(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) { (Ok(a), Ok(b)) => a == b, _ => false }
}

/// Запущена установленная копия.
pub fn is_installed() -> bool { std::env::current_exe().is_ok_and(|e| same(&e, &installed_exe())) }

/// Сборка из target/: её не устанавливаем и не обновляем.
pub fn is_dev_build() -> bool { std::env::current_exe().is_ok_and(|e| e.to_string_lossy().contains("/target/")) }

/// На Mac значки не кэшируются так, как в «Пуске»: ничего делать не нужно.
pub fn refresh_icons_if_updated() {}

/// Версия бандла из его Info.plist.
pub fn bundle_version(app: &Path) -> Option<String> {
    let out = Command::new("/usr/libexec/PlistBuddy").args(["-c", "Print :CFBundleShortVersionString"])
        .arg(app.join("Contents").join("Info.plist")).output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

#[derive(Debug, PartialEq)]
enum Start { Here, Install, RunInstalled }

fn on_start(here: bool, dev: bool, bundle: bool, installed: Option<&str>, ours: &str) -> Start {
    match installed {
        _ if here || dev || !bundle => Start::Here,
        Some(v) if crate::update::is_newer(v, ours) => Start::RunInstalled,
        _ => Start::Install,
    }
}

/// Открыть бандл через LaunchServices (как двойной щелчок), с аргументами для программы.
pub fn open_app(app: &Path, args: &[&str]) -> bool {
    let mut c = Command::new("/usr/bin/open");
    c.arg("-n").arg(app);
    if !args.is_empty() { c.arg("--args").args(args); }
    c.status().is_ok_and(|s| s.success())
}

/// Скопировать бандл на место установленного: через временную папку и rename — полуфайлов не бывает.
pub fn put_bundle(from: &Path) -> Result<(), String> {
    let dir = install_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let tmp = dir.join(".RustyCH.app.new");
    let _ = std::fs::remove_dir_all(&tmp);
    // ditto сохраняет подпись, права и расширенные атрибуты бандла
    let ok = Command::new("/usr/bin/ditto").arg(from).arg(&tmp).status().is_ok_and(|s| s.success());
    if !ok { return Err("не скопировался RustyCH.app".into()); }
    // из «Загрузок» бандл приходит с карантином: снимаем, иначе Gatekeeper спросит заново из новой папки
    let _ = Command::new("/usr/bin/xattr").args(["-dr", "com.apple.quarantine"]).arg(&tmp).status();
    let app = installed_app();
    let old = dir.join(".RustyCH.app.old");
    let _ = std::fs::remove_dir_all(&old);
    if app.exists() { std::fs::rename(&app, &old).map_err(|e| format!("старая версия не убралась: {e}"))?; }
    if let Err(e) = std::fs::rename(&tmp, &app) {
        let _ = std::fs::rename(&old, &app);
        return Err(format!("RustyCH.app не встал на место: {e}"));
    }
    let _ = std::fs::remove_dir_all(&old);
    Ok(())
}

/// Запущена копия не из ~/Applications (скачали): закрывает работающую, ставит или обновляет
/// установку и перезапускается оттуда. true — этой копии выйти.
pub fn take_over() -> bool {
    let bundle = own_bundle();
    let installed = if installed_exe().exists() { bundle_version(&installed_app()) } else { None };
    match on_start(is_installed(), is_dev_build(), bundle.is_some(), installed.as_deref(), env!("CARGO_PKG_VERSION")) {
        Start::Here => false,
        Start::RunInstalled => open_app(&installed_app(), &[]),
        Start::Install => {
            crate::tray::ask_running_to_quit();
            winsys::stop_supervisor();
            match bundle.ok_or_else(|| "нет бандла".to_string()).and_then(|b| put_bundle(&b)) {
                // без --after: это установка, а не обновление (иначе окно сказало бы «обновлён»)
                Ok(()) => open_app(&installed_app(), &[]),
                Err(e) => { message(&format!("Не удалось установить RustyCH в «Программы»: {e}\n\nРаботаю отсюда.")); false }
            }
        }
    }
}

fn applescript_str(s: &str) -> String { format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")) }

/// Окно с текстом и кнопкой ОК.
pub fn message(text: &str) {
    let _ = Command::new("/usr/bin/osascript").args(["-e", &format!(
        "display dialog {} with title \"RustyCH\" buttons {{\"ОК\"}} default button 1 with icon note", applescript_str(text))]).status();
}

/// Вопрос «да/нет». true — «Да».
pub fn ask(text: &str, yes: &str) -> bool {
    Command::new("/usr/bin/osascript").args(["-e", &format!(
        "display dialog {} with title \"RustyCH\" buttons {{\"Отмена\", {}}} default button 2 cancel button 1 with icon caution",
        applescript_str(text), applescript_str(yes))]).output().is_ok_and(|o| o.status.success())
}

/// `RustyCH --uninstall`: закрыть работающую копию и убрать всё, что программа меняла в системе:
/// переменные прокси (иначе Claude Code упрётся в несуществующий мост), защиту pf и политику Desktop
/// (иначе Claude без моста не выйдет к Anthropic), автозапуск, настройки вместе с ключом, сам бандл.
pub fn uninstall() {
    let port = crate::config::load().port;
    let guard_on = crate::guard::exists(crate::guard::RULE_NET) || matches!(crate::guard::policy(), crate::guard::Policy::Local(_));
    let note = if guard_on { "\n\nЗащита pf и прокси Claude Desktop от RustyCH тоже будут сняты — macOS попросит пароль администратора." } else { "" };
    if !ask(&format!("Удалить RustyCH?{note}"), "Удалить") { return; }
    // защиту — первой: отказали в правах — не удаляем ничего, иначе политика Desktop вела бы в мёртвый мост
    if guard_on && let Err(e) = crate::guard::apply(false, None, port) {
        message(&format!("RustyCH не удалён: защита не снята ({e}).\n\nБез моста Claude остался бы с ней без сети. Запустите удаление ещё раз и введите пароль администратора."));
        return;
    }
    crate::tray::ask_running_to_quit();
    let _ = winsys::set_autostart(false);
    crate::link::stop();
    // агент и блок в ~/.zshenv — всегда; сами переменные снимет, только если они ведут в наш мост
    let _ = crate::envvar::set(false, port);
    let _ = std::fs::remove_dir_all(crate::config::dir());
    if let Some(app) = own_bundle().filter(|a| same(a, &installed_app())).or_else(|| installed_app().exists().then(installed_app)) {
        // свой бандл, пока он запущен, удалить можно, но аккуратнее — после выхода
        let _ = Command::new("/bin/sh").args(["-c", &format!("sleep 2; rm -rf {}", winsys::sh_quote(&app.to_string_lossy()))])
            .process_group(0).spawn();
    }
    message("RustyCH удалён.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_decision() {
        assert_eq!(on_start(true, false, true, Some("0.1.0"), "0.1.0"), Start::Here);
        assert_eq!(on_start(false, true, true, None, "0.1.0"), Start::Here);
        assert_eq!(on_start(false, false, false, None, "0.1.0"), Start::Here, "голый файл не устанавливаем");
        assert_eq!(on_start(false, false, true, None, "0.1.0"), Start::Install);
        assert_eq!(on_start(false, false, true, Some("0.2.0"), "0.1.0"), Start::RunInstalled);
        assert_eq!(on_start(false, false, true, Some("0.1.0"), "0.2.0"), Start::Install);
        assert!(installed_exe().ends_with("Applications/RustyCH.app/Contents/MacOS/RustyCH"));
    }
}
