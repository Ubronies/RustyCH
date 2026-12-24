//! «Установка» без установщика, как у RustyRAM и RustyRDP: exe копируется в %LOCALAPPDATA%\Programs\RustyCH,
//! ярлыки — в «Пуск → Rusty Inc» (общая папка моих программ; «Пуск» показывает только один уровень папок,
//! поэтому «Удалить RustyCH» лежит рядом, а не в подпапке). Плюс запись в «Параметры → Приложения».
//! Права администратора не нужны: всё в профиле пользователя и HKCU.
use crate::winsys::{self, wide};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use crate::claude_app::NO_WINDOW;
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, REG_DWORD, RegDeleteTreeW, RegSetKeyValueW};
use windows_sys::Win32::UI::WindowsAndMessaging::{IDOK, IDYES, MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_OK, MB_OKCANCEL, MB_YESNO, MessageBoxW};

pub const UNINSTALL_ARG: &str = "--uninstall";
const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RustyCH";
const DESC: &str = "RustyCH — Claude на одном IP";

pub fn install_dir() -> PathBuf { winsys::known_folder_local_appdata().join("Programs").join("RustyCH") }
pub fn installed_exe() -> PathBuf { install_dir().join("RustyCH.exe") }

fn rusty_inc() -> PathBuf { winsys::known_folder_roaming_appdata().join(r"Microsoft\Windows\Start Menu\Programs\Rusty Inc") }
fn shortcut_path() -> PathBuf { rusty_inc().join("RustyCH.lnk") }
fn uninstall_shortcut_path() -> PathBuf { rusty_inc().join("Удалить RustyCH.lnk") }

/// PowerShell-строка в одинарных кавычках.
fn ps_quote(s: &str) -> String { format!("'{}'", s.replace('\'', "''")) }

fn uninstall_command(exe: &Path) -> String { format!("\"{}\" {UNINSTALL_ARG}", exe.display()) }

fn same(a: &Path, b: &Path) -> bool { a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()) }

/// Запущены из папки установки.
pub fn is_installed() -> bool { std::env::current_exe().is_ok_and(|e| same(&e, &installed_exe())) }

/// Сборка разработчика (target\debug|release) — её не ставим.
pub fn is_dev_build() -> bool { std::env::current_exe().is_ok_and(|e| e.to_string_lossy().to_lowercase().contains(r"\target\")) }

/// Через Shell.Application, а не WScript.Shell: тот не сохраняет ярлык с русским именем, если язык системы другой.
/// Правит только готовый файл, поэтому новый сначала создаём пустым.
fn shortcut(lnk: &Path, target: &Path, args: &str, desc: &str) -> Result<(), String> {
    let new = !lnk.exists();
    if new { std::fs::write(lnk, b"").map_err(|e| format!("ярлык не создался: {e}"))?; }
    let r = fill_shortcut(lnk, target, args, desc);
    if new && r.is_err() { let _ = std::fs::remove_file(lnk); }
    r
}

fn fill_shortcut(lnk: &Path, target: &Path, args: &str, desc: &str) -> Result<(), String> {
    let q = |p: Option<&std::ffi::OsStr>| ps_quote(&p.unwrap_or_default().to_string_lossy());
    let exe = q(Some(target.as_os_str()));
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $s = (New-Object -ComObject Shell.Application).NameSpace({}).ParseName({}).GetLink; \
         $s.Path = {exe}; $s.Arguments = {}; $s.WorkingDirectory = {}; $s.SetIconLocation({exe}, 0); $s.Description = {}; $s.Save()",
        q(lnk.parent().map(Path::as_os_str)), q(lnk.file_name()), ps_quote(args), q(target.parent().map(Path::as_os_str)), ps_quote(desc),
    );
    let out = Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(NO_WINDOW).output().map_err(|e| format!("PowerShell не запустился: {e}"))?;
    if !out.status.success() { return Err(format!("ярлык не создался: {}", String::from_utf8_lossy(&out.stderr).trim())); }
    Ok(())
}

fn reg_sz(name: &str, val: &str) { winsys::reg_set(HKEY_CURRENT_USER, UNINSTALL_KEY, name, Some(val)); }

fn reg_dword(name: &str, val: u32) {
    let (k, n) = (wide(UNINSTALL_KEY), wide(name));
    // SAFETY: DWORD по указателю, 4 байта
    unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, k.as_ptr(), n.as_ptr(), REG_DWORD, (&val as *const u32).cast(), 4) };
}

/// Версия установленной копии из «Параметров → Приложения».
fn registered_version() -> Option<String> { winsys::reg_str(HKEY_CURRENT_USER, UNINSTALL_KEY, "DisplayVersion") }

/// Новая версия установленной программы запущена впервые — Windows держит старый значок в кэше.
/// Пересоздаём ярлыки и просим перечитать значки. В фоне: PowerShell для ярлыков небыстрый.
pub fn refresh_icons_if_updated() {
    if registered_version().as_deref() == Some(env!("CARGO_PKG_VERSION")) { return; }
    std::thread::spawn(|| {
        // удаляем и создаём заново: перезапись того же .lnk «Пуск» может не заметить
        let _ = std::fs::remove_file(shortcut_path());
        let _ = std::fs::remove_file(uninstall_shortcut_path());
        let _ = shortcuts(&installed_exe());
        register_uninstall();
        let _ = Command::new("ie4uinit.exe").arg("-show").creation_flags(NO_WINDOW).spawn();
    });
}

#[derive(Debug, PartialEq)]
enum Start { Here, Install, RunInstalled }

/// Что делать при обычном запуске. `here` — запущены из папки установки, `dev` — из target\.
fn on_start(here: bool, dev: bool, installed: Option<&str>, ours: &str) -> Start {
    match installed {
        _ if here || dev => Start::Here,
        Some(v) if crate::update::is_newer(v, ours) => Start::RunInstalled,
        _ => Start::Install,
    }
}

/// Запущена копия не из папки установки (скачали): закрывает работающую, ставит или обновляет
/// установку с ярлыками и перезапускается оттуда. true — этой копии выйти.
pub fn take_over() -> bool {
    let installed = if installed_exe().exists() { registered_version() } else { None };
    match on_start(is_installed(), is_dev_build(), installed.as_deref(), env!("CARGO_PKG_VERSION")) {
        Start::Here => false,
        Start::RunInstalled => Command::new(installed_exe()).spawn().is_ok(),
        Start::Install => {
            crate::tray::ask_running_to_quit();
            // сторож — это установленный RustyCH.exe: пока он жив, файл не перезаписать. Новая копия поднимет его сама
            winsys::stop_supervisor();
            match install().and_then(|exe| Command::new(exe).spawn().map(drop).map_err(|e| e.to_string())) {
                Ok(()) => true,
                Err(e) => { message(&format!("Не удалось установить RustyCH: {e}\n\nРаботаю отсюда."), MB_OK | MB_ICONINFORMATION); false }
            }
        }
    }
}

fn shortcuts(target: &Path) -> Result<(), String> {
    std::fs::create_dir_all(rusty_inc()).map_err(|e| e.to_string())?;
    shortcut(&shortcut_path(), target, "", DESC)?;
    shortcut(&uninstall_shortcut_path(), target, UNINSTALL_ARG, "Удалить RustyCH")
}

/// Запись в «Параметры → Приложения».
fn register_uninstall() {
    let exe = installed_exe();
    reg_sz("DisplayName", "RustyCH");
    reg_sz("DisplayVersion", env!("CARGO_PKG_VERSION"));
    reg_sz("Publisher", "Rusty Inc");
    reg_sz("DisplayIcon", &format!("{},0", exe.display()));
    reg_sz("InstallLocation", &install_dir().to_string_lossy());
    reg_sz("UninstallString", &uninstall_command(&exe));
    reg_sz("URLInfoAbout", env!("CARGO_PKG_REPOSITORY"));
    reg_dword("NoModify", 1);
    reg_dword("NoRepair", 1);
    reg_dword("EstimatedSize", std::fs::metadata(&exe).map(|m| (m.len() / 1024) as u32).unwrap_or(0));
}

/// Копирует себя в папку установки, создаёт ярлыки и запись для удаления. Возвращает путь к копии.
fn install() -> Result<PathBuf, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let target = installed_exe();
    std::fs::create_dir_all(install_dir()).map_err(|e| e.to_string())?;
    if !same(&me, &target) { std::fs::copy(&me, &target).map_err(|e| format!("не скопировался exe: {e}"))?; }
    shortcuts(&target)?;
    register_uninstall();
    Ok(target)
}

fn message(text: &str, flags: u32) -> i32 {
    let (t, c) = (wide(text), wide("RustyCH"));
    // SAFETY: строки с NUL, окна-владельца нет
    unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), flags) }
}

/// `RustyCH.exe --uninstall`: закрыть работающую копию и убрать всё, что программа меняла в системе:
/// HTTPS_PROXY (иначе Claude Code упрётся в несуществующий мост), правила брандмауэра (иначе Claude
/// без прокси не выйдет к Anthropic вообще), автозапуск, ярлыки, настройки.
pub fn uninstall() {
    let port = crate::config::load().port;
    let guard_on = crate::guard::exists(crate::guard::RULE_NET) || crate::guard::exists(crate::guard::RULE_UDP)
        // любая политика на 127.0.0.1: и на старый порт RustyCH (сменили порт после уборки Clod Helper) — после удаления этот мост мёртв
        || matches!(crate::guard::policy(), crate::guard::Policy::Local(_));
    let note = if guard_on { "\n\nПравила брандмауэра и прокси Claude Desktop от RustyCH тоже будут сняты — Windows попросит права администратора." } else { "" };
    let close = if crate::config::load().apps().any() { "\n\nОткрытые Gemini, Antigravity и ChatGPT закроются: RustyCH уберёт из них свой прокси." } else { "" };
    if message(&format!("Удалить RustyCH?{note}{close}"), MB_YESNO | MB_ICONQUESTION) != IDYES { return; }
    // защиту — первой: отказали в правах — не удаляем ничего, иначе политика Desktop вела бы в мёртвый мост
    if guard_on && let Err(e) = crate::guard::apply(false, None, port) {
        message(&format!("RustyCH не удалён: защита не снята ({e}).\n\nБез моста Claude остался бы с ней без сети. Запустите удаление ещё раз и согласитесь на права администратора."), MB_OK | MB_ICONWARNING);
        return;
    }
    crate::tray::ask_running_to_quit();
    // сначала автозапуск со сторожем: иначе сторож поднимет мост обратно и не даст удалить файлы
    let _ = winsys::set_autostart(false);
    // мост — отдельный процесс из папки установки: без остановки его файл не удалить
    crate::link::stop();
    if crate::envvar::ours(port) { let _ = crate::envvar::set(false, port); }
    // прокси моста в профилях Gemini, Antigravity, ChatGPT и PAC v0.5.0 в Windows: без моста они остались бы без сети.
    // Открытые закрываем сами; кого не вышло — просим закрыть
    let _ = crate::apps::undo_pac();
    let _ = crate::apps::sync_now(Default::default(), false, port);
    while let Some(names) = match (crate::apps::waiting(false), crate::apps::waiting(true)) { (Some(a), Some(b)) => Some(format!("{a} и {b}")), (a, b) => a.or(b) }
        && message(&format!("Закройте полностью, вместе со значком в трее: {names}. Потом нажмите ОК — RustyCH уберёт оттуда свой прокси.\n\nИначе {names} останется без сети."), MB_OKCANCEL | MB_ICONWARNING) == IDOK
    {
        let _ = crate::apps::sync(Default::default(), port);
        let _ = crate::apps::agent_sync(false);
    }
    let _ = std::fs::remove_file(shortcut_path());
    let _ = std::fs::remove_file(uninstall_shortcut_path());
    let _ = std::fs::remove_dir(rusty_inc()); // только если там больше нет моих программ
    let k = wide(UNINSTALL_KEY);
    // SAFETY: строка с NUL
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, k.as_ptr()) };
    let _ = std::fs::remove_dir_all(crate::config::dir());
    let dir = install_dir();
    if std::env::current_exe().is_ok_and(|e| e.starts_with(&dir)) {
        // свой exe, пока он запущен, не удалить: cmd подождёт ~2 с, пока мы выйдем
        let _ = Command::new("cmd").raw_arg(format!("/c ping -n 3 127.0.0.1 >nul & rmdir /s /q \"{}\"", dir.display()))
            .current_dir(std::env::temp_dir()).creation_flags(NO_WINDOW).spawn();
    } else {
        let _ = std::fs::remove_dir_all(&dir);
    }
    message("RustyCH удалён.", MB_OK | MB_ICONINFORMATION);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Имя и подпись вне кодировки системы: «Удалить RustyCH» на английской Windows — то же самое.
    #[test]
    fn shortcut_with_any_letters() {
        let dir = std::env::temp_dir().join(format!("rustych-lnk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let lnk = dir.join("Удалить 日本 ελ.lnk");
        let target = std::env::current_exe().unwrap();
        for _ in 0..2 { shortcut(&lnk, &target, "--x", "Подпись 日本").unwrap(); } // второй раз — поверх готового
        let bytes = std::fs::read(&lnk).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let has = |s: &str| { let w: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect(); bytes.windows(w.len()).any(|b| b == w) };
        assert!(has("--x") && has("Подпись 日本") && has(target.file_name().unwrap().to_str().unwrap()));
    }

    #[test]
    fn start_decision() {
        assert_eq!(on_start(true, false, Some("0.1.0"), "0.1.0"), Start::Here);
        assert_eq!(on_start(false, true, None, "0.1.0"), Start::Here);
        assert_eq!(on_start(false, false, None, "0.1.0"), Start::Install);
        // та же или новее — ставим поверх
        assert_eq!(on_start(false, false, Some("0.1.0"), "0.1.0"), Start::Install);
        assert_eq!(on_start(false, false, Some("0.1.0"), "0.2.0"), Start::Install);
        // старая скачанная копия не откатывает установленную
        assert_eq!(on_start(false, false, Some("0.3.0"), "0.2.0"), Start::RunInstalled);
    }

    #[test]
    fn paths_and_quotes() {
        assert!(shortcut_path().ends_with(r"Programs\Rusty Inc\RustyCH.lnk"), "{}", shortcut_path().display());
        assert!(uninstall_shortcut_path().ends_with(r"Programs\Rusty Inc\Удалить RustyCH.lnk"));
        assert!(installed_exe().ends_with(r"AppData\Local\Programs\RustyCH\RustyCH.exe"), "{}", installed_exe().display());
        assert_eq!(uninstall_command(Path::new(r"C:\a b\RustyCH.exe")), r#""C:\a b\RustyCH.exe" --uninstall"#);
        assert_eq!(ps_quote(r"C:\O'Neil\a.lnk"), r"'C:\O''Neil\a.lnk'");
    }
}
