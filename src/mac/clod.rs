//! macOS: переезд с Clod Helper. Находит и убирает то, что он оставляет на Mac (по его исходникам, MIT):
//! - агенты launchd пользователя `ru.iimperium.clod*` (clodhelper.*, clodbridge — мост, автозапуск, переменные);
//! - службы launchd `/Library/LaunchDaemons/ru.iimperium.clodhelper.*` (защита pf, политика Desktop) — с правами администратора;
//! - якорь pf `com.apple/250.ClodHelper` и его папку `/Library/Application Support/ClodHelper` — с правами администратора;
//! - политику Claude Desktop на его мост — переводим на наш (без политики Desktop пошёл бы напрямую);
//! - HTTPS_PROXY на его мост (launchctl и блок в ~/.zshenv, у старых версий — в ~/.zshrc) — переключаем на RustyCH;
//! - его папки настроек (там пароли прокси) — только когда прокси уже есть в RustyCH;
//! - саму программу Clod Helper.app — в Корзину: она запускается при входе (SMAppService, агент
//!   `ru.iimperium.clodhelper.autostart` внутри бандла) и сама ставит свой мост обратно. Этот агент выключаем
//!   (`launchctl disable`), чтобы macOS не запускала программу и из Корзины; бандл не трогаем — подпись цела.
use crate::winsys::{self, launchctl};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ELEVATED_ARG: &str = "--clod-clean";
// и clodhelper.*, и clodbridge (у новых версий мост — отдельный агент)
const LABEL: &str = "ru.iimperium.clod";
const ROOT_DIR: &str = "/Library/Application Support/ClodHelper";
const ANCHOR: &str = "com.apple/250.ClodHelper";
const ZSH_BEGIN: &str = "# >>> clod-helper proxy >>>";
const ZSH_END: &str = "# <<< clod-helper proxy <<<";

/// Что нашлось. `items` — строки для окна; `admin` — среди них есть то, что снимается только с правами администратора.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Found { pub running: bool, pub installed: bool, pub admin: bool, pub items: Vec<String> }

impl Found {
    /// Есть что убрать (сама установленная программа — отдельной кнопкой).
    pub fn any(&self) -> bool { self.running || !self.items.is_empty() }
}

/// Адрес моста Clod Helper: 127.0.0.1, порт 8887–8899.
pub fn points_to_clod(s: &str) -> bool {
    s.match_indices("127.0.0.1:").any(|(i, m)| {
        let digits: String = s[i + m.len()..].chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u16>().is_ok_and(|p| (8887..=8899).contains(&p))
    })
}

fn plists(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| { let n = n.to_string_lossy(); n.starts_with(LABEL) && n.ends_with(".plist") }))
        .collect()
}

fn user_agents() -> Vec<PathBuf> { plists(&winsys::home().join("Library").join("LaunchAgents")) }
fn daemons() -> Vec<PathBuf> { plists(Path::new("/Library/LaunchDaemons")) }
/// Папки Clod Helper: «Clod Helper» (окно) и «ClaudeDesktopProxy» (мост, его прокси и правила).
fn data_dirs() -> Vec<PathBuf> {
    let base = winsys::known_folder_roaming_appdata();
    ["Clod Helper", "ClaudeDesktopProxy"].iter().map(|d| base.join(d)).filter(|p| p.is_dir()).collect()
}
fn apps() -> Vec<PathBuf> {
    [PathBuf::from("/Applications/Clod Helper.app"), winsys::home().join("Applications").join("Clod Helper.app")].into_iter().filter(|p| p.exists()).collect()
}

fn pids() -> Vec<u32> {
    let sys = crate::tools::wipe::process_list();
    sys.processes().iter().filter(|(_, p)| {
        let n = p.name().to_string_lossy().to_lowercase();
        n == "clod-helper" || n == "clod-bridge" || p.exe().is_some_and(|e| e.to_string_lossy().contains("/Clod Helper.app/"))
    }).map(|(pid, _)| pid.as_u32()).collect()
}

fn env_is_clod() -> bool { crate::envvar::get("HTTPS_PROXY").is_some_and(|v| points_to_clod(&v)) }
/// Его блок переменных: ~/.zshenv (так пишет Clod Helper), у первых версий — ~/.zshrc.
fn zsh_files() -> [PathBuf; 2] { [winsys::home().join(".zshenv"), winsys::home().join(".zshrc")] }
fn zsh_has_block() -> bool { zsh_files().iter().any(|f| std::fs::read_to_string(f).is_ok_and(|t| t.contains(ZSH_BEGIN))) }
/// Автозапуск окна Clod Helper (SMAppService): метка задачи в launchd.
const AUTOSTART: &str = "ru.iimperium.clodhelper.autostart";
fn desktop_is_clod() -> bool { matches!(crate::guard::policy(), crate::guard::Policy::Local(u) if points_to_clod(&u)) }
/// Папки с настройками Clod Helper удаляем, только когда прокси уже есть в RustyCH: иначе их не импортировать.
fn dirs_ok() -> bool { !crate::config::load().upstreams().is_empty() }

/// Найти следы (только чтение).
pub fn scan() -> Found {
    let mut f = Found { installed: !apps().is_empty(), ..Default::default() };
    let mut add = |admin: bool, text: String| { f.admin |= admin; f.items.push(text); };
    let running = !pids().is_empty();
    if running { add(false, "Clod Helper сейчас работает: его окно и мост будут остановлены".into()); }
    let ua = user_agents().len();
    if ua > 0 { add(false, format!("Агенты launchd Clod Helper ({ua}): автозапуск и переменные прокси при входе")); }
    let d = daemons().len();
    if d > 0 { add(true, format!("Системные службы Clod Helper ({d}): возвращают его защиту и политику после перезагрузки")); }
    if Path::new(ROOT_DIR).join("leak-guard.state").exists() {
        add(true, "Защита pf Clod Helper: без его моста она отрезает программы от Claude и Telegram — заменю защитой RustyCH".into());
    }
    if desktop_is_clod() { add(true, "Claude Desktop смотрит в мост Clod Helper (Managed Preferences): переведу на мост RustyCH".into()); }
    if env_is_clod() || zsh_has_block() { add(false, "HTTPS_PROXY ведёт в мост Clod Helper: переключу на RustyCH".into()); }
    if dirs_ok() && !data_dirs().is_empty() { add(false, "Папка Clod Helper: настройки, где пароли прокси лежат открытым текстом".into()); }
    if f.installed { add(false, "Программа Clod Helper.app: запускается при входе и ставит свой мост обратно — уйдёт в Корзину".into()); }
    f.running = running;
    f
}

/// Убрать всё и проверить заново. Сначала часть с правами администратора: отказали — дальше не идём,
/// иначе политика Desktop вела бы в остановленный мост, а защита pf держала бы Claude без сети.
pub fn clean(port: u16) -> Result<Found, String> {
    let before = scan();
    if before.admin {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        match winsys::run_elevated(&exe, &format!("{ELEVATED_ARG} {port}")) {
            None => return Err("Пароль администратора не введён, ничего не изменено".into()),
            Some(0) => {}
            Some(c) => return Err(format!("Часть с правами администратора не сработала (код {c}), остальное не трогал")),
        }
        // защита RustyCH встала вместо защиты Clod Helper — запомнить, на какой Claude, как при включении кнопкой
        if crate::guard::exists(crate::guard::RULE_NET) {
            let exe = crate::claude_app::exe();
            crate::config::update(|s| s.guard_exe = exe);
        }
    }
    // сначала агенты: мост Clod Helper — агент с KeepAlive, launchd поднял бы его сразу после остановки
    let dom = winsys::gui_domain();
    for p in user_agents() {
        if let Some(label) = p.file_stem() { let _ = launchctl(&["bootout", &format!("{dom}/{}", label.to_string_lossy())]); }
        let _ = std::fs::remove_file(&p);
    }
    let _ = launchctl(&["bootout", &format!("{dom}/{AUTOSTART}")]);
    // окно и мост Clod Helper
    for pid in pids() {
        // SAFETY: pid — процесс Clod Helper этого пользователя
        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    }
    for rc in zsh_files() {
        if let Ok(t) = std::fs::read_to_string(&rc) && t.contains(ZSH_BEGIN)
            && let Some(out) = crate::envvar::strip_block(&t, ZSH_BEGIN, ZSH_END) { let _ = std::fs::write(&rc, out); }
    }
    if env_is_clod() {
        // NO_PROXY и NODE_USE_ENV_PROXY Clod Helper ставил вместе с прокси — его NO_PROXY не наш, убираем
        for k in ["NO_PROXY", "no_proxy", "NODE_USE_ENV_PROXY"] { let _ = launchctl(&["unsetenv", k]); }
        crate::envvar::set(true, port)?;
    }
    if dirs_ok() { for d in data_dirs() { let _ = std::fs::remove_dir_all(d); } }
    // программа — последней: при ошибке всё остальное уже убрано
    let gone = uninstall_program();
    let after = scan();
    gone.map(|()| after)
}

fn run(cmd: &str, args: &[&str]) -> bool { Command::new(cmd).args(args).output().is_ok_and(|o| o.status.success()) }

/// В копии с правами администратора (root). Политика Desktop переводится на наш мост, а не удаляется.
pub fn clean_elevated(port: Option<u16>) -> i32 {
    // защита или политика Desktop от Clod Helper была — ставим вместо неё свою: иначе после перезагрузки macOS
    // сотрёт политику, вернуть её будет некому, и Desktop пойдёт к Anthropic с настоящего IP
    let had_guard = Path::new(ROOT_DIR).join("leak-guard.state").exists() || desktop_is_clod();
    for p in daemons() {
        if let Some(label) = p.file_stem() { run("/bin/launchctl", &["bootout", &format!("system/{}", label.to_string_lossy())]); }
        let _ = std::fs::remove_file(&p);
    }
    run("/sbin/pfctl", &["-a", ANCHOR, "-F", "all"]);
    if let Ok(t) = std::fs::read_to_string(Path::new(ROOT_DIR).join("leak-guard.token")) { run("/sbin/pfctl", &["-X", t.trim()]); }
    let _ = std::fs::remove_dir_all(ROOT_DIR);
    if had_guard && let Some(p) = port && crate::guard::apply_elevated(true, None, Some(p)) == 0 { return 0; }
    // своя защита не встала (pf занят другой программой) — хотя бы перевести Desktop на наш мост
    let mut code = 0;
    if desktop_is_clod() {
        let file = "/Library/Managed Preferences/com.anthropic.claudefordesktop.plist";
        let ok = match port {
            Some(p) => run("/usr/libexec/PlistBuddy", &["-c", &format!("Set :egressProxyUrl {}", crate::guard::policy_url(p)), file]),
            None => run("/usr/libexec/PlistBuddy", &["-c", "Delete :egressProxyUrl", file]),
        };
        run("/usr/bin/killall", &["cfprefsd"]);
        if !ok { code = 1; }
    }
    code
}

/// Убрать саму программу Clod Helper: бандл — в Корзину (вернуть можно).
pub fn uninstall_program() -> Result<(), String> {
    let trash = winsys::home().join(".Trash");
    let _ = std::fs::create_dir_all(&trash);
    // автозапуск выключаем в launchd (запомнит и после перезагрузки), а не правкой бандла: изменённый бандл
    // не прошёл бы проверку подписи, и вернуть Clod Helper из Корзины было бы нельзя
    let job = format!("{}/{AUTOSTART}", winsys::gui_domain());
    let _ = launchctl(&["bootout", &job]);
    let _ = launchctl(&["disable", &job]);
    for pid in pids() {
        // SAFETY: pid — процесс Clod Helper этого пользователя
        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    }
    for app in apps() {
        let to = trash.join(format!("Clod Helper {}.app", crate::core::unix_now()));
        if std::fs::rename(&app, &to).is_err() {
            // бандл ставил администратор — переносим с паролем
            let cmd = format!("/bin/mv {} {} && /usr/sbin/chown -R {} {}", winsys::sh_quote(&app.to_string_lossy()),
                winsys::sh_quote(&to.to_string_lossy()), unsafe { libc::getuid() }, winsys::sh_quote(&to.to_string_lossy()));
            if winsys::run_elevated_shell(&cmd, "RustyCH убирает Clod Helper в Корзину.") != Some(0) {
                return Err(format!("Clod Helper.app не убрался в Корзину ({}): перетащите его туда сами", app.display()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn clod_bridge_addresses() {
        assert!(super::points_to_clod("http://127.0.0.1:8889"));
        assert!(!super::points_to_clod("http://127.0.0.1:1488"));
        assert!(!super::points_to_clod("http://10.0.0.1:8889"));
    }
}
