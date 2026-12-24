//! macOS: защита от утечек. Как в Clod Helper (leak-guard.sh и claude-proxy-policy.sh, MIT):
//! - брандмауэр pf в своём якоре `com.apple/250.RustyCH` запрещает ПРЯМОЙ выход к сетям Anthropic всем программам.
//!   Мост ходит к прокси, а не к Anthropic, поэтому его это не задевает; программа мимо моста получает отказ.
//!   pf включается со своим токеном (`pfctl -E`) — выключение отдаёт только его, чужим программам pf не гасим.
//!   Если основной набор правил pf уже поставила другая программа (Zapret) без якоря com.apple — защиту не ставим.
//! - Claude Desktop получает прокси штатной политикой: `egressProxyUrl` в
//!   `/Library/Managed Preferences/com.anthropic.claudefordesktop.plist`. Чужой прокси или PAC не трогаем.
//! - служба launchd (LaunchDaemon) возвращает якорь после перезагрузки (якоря pf не сохраняются) и политику,
//!   если macOS сотрёт Managed Preferences. Её сценарий лежит в папке root — подменить его пользователь не может.
//!
//! Запрета UDP для одной программы (как на Windows) pf не умеет: он не знает, чей пакет. Поэтому правило UDP
//! здесь не ставится, и `exists(RULE_UDP)` повторяет основное правило.
//!
//! Ставит всё копия программы с правами администратора (`--guard on|off <Claude> <порт>`), одно окно с паролем.
use std::path::Path;
use std::process::Command;

pub const RULE_NET: &str = "RustyCH - Anthropic only via proxy";
pub const RULE_UDP: &str = "RustyCH - Claude Desktop no UDP";
const POLICY_DIR: &str = "/Library/Managed Preferences";
const POLICY_FILE: &str = "/Library/Managed Preferences/com.anthropic.claudefordesktop.plist";
const ANCHOR: &str = "com.apple/250.RustyCH";
/// Папка root: состояние защиты (читают все), правила, токен pf, сценарий службы.
const DIR: &str = "/Library/Application Support/RustyCH";
const DAEMON_LABEL: &str = "by.rusty.rustych.guard";
const DAEMON: &str = "/Library/LaunchDaemons/by.rusty.rustych.guard.plist";
const PB: &str = "/usr/libexec/PlistBuddy";
const PFCTL: &str = "/sbin/pfctl";

/// Код `apply_elevated`: защита стоит, но служба, которая возвращает её после перезагрузки, не запустилась.
pub const NO_DAEMON: i32 = 7;

fn state() -> std::path::PathBuf { Path::new(DIR).join("guard.state") }
fn rules_file() -> std::path::PathBuf { Path::new(DIR).join("guard.pf") }
fn token_file() -> std::path::PathBuf { Path::new(DIR).join("pf.token") }
fn restore_script() -> std::path::PathBuf { Path::new(DIR).join("guard-restore.sh") }
/// Что стояло в политике Desktop до нас: «absent» или «empty» — вернём при выключении.
fn policy_owner() -> std::path::PathBuf { Path::new(DIR).join("policy.original") }
/// Наш адрес в политике — служба вернёт его, если macOS сотрёт настройку.
fn policy_ours_file() -> std::path::PathBuf { Path::new(DIR).join("policy.url") }

/// Порт моста для Claude Desktop: следующий за портом Claude Code. Там всё идёт через прокси.
pub fn desktop_port(port: u16) -> u16 { port.saturating_add(1) }

/// Адрес, который RustyCH пишет в политику Desktop.
pub fn policy_url(port: u16) -> String { crate::envvar::url(desktop_port(port)) }

/// Что сейчас стоит в политике Desktop.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Policy {
    /// Пусто: Desktop ходит без прокси.
    #[default]
    None,
    /// Локальный мост (наш или Clod Helper): его можно заменить своим.
    Local(String),
    /// Чужой прокси или PAC-файл: не трогаем.
    Foreign(String),
}

/// Значение ключа политики: None — ключа нет, Some("") — пустая строка.
fn plist_raw(key: &str) -> Option<String> {
    let out = Command::new(PB).args(["-c", &format!("Print :{key}"), POLICY_FILE]).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn plist_get(key: &str) -> Option<String> { plist_raw(key).filter(|v| !v.is_empty()) }

pub fn policy() -> Policy { classify(plist_get("egressProxyUrl"), plist_get("egressProxyPacUrl")) }

fn classify(url: Option<String>, pac: Option<String>) -> Policy {
    if let Some(p) = pac { return Policy::Foreign(format!("PAC {p}")); }
    match url {
        None => Policy::None,
        Some(u) if u.trim_end_matches('/').to_ascii_lowercase().starts_with("http://127.0.0.1:") => Policy::Local(u),
        Some(u) => Policy::Foreign(u),
    }
}

/// Политика Desktop указывает на наш мост с этим портом.
pub fn policy_ours(port: u16) -> bool {
    matches!(policy(), Policy::Local(u) if u.trim_end_matches('/') == policy_url(port))
}

/// Защита поставлена (по файлу состояния: правила pf без root не прочесть).
pub fn exists(_rule: &str) -> bool {
    std::fs::read_to_string(state()).is_ok_and(|s| s.trim() == "RustyCH guard 1")
}

/// Проверка на деле: прямое соединение с Anthropic отклонено. Только когда защита стоит —
/// иначе сама проверка ушла бы к Anthropic с настоящего IP.
pub fn verified() -> Option<bool> {
    if !exists(RULE_NET) { return None; }
    let addr: std::net::SocketAddr = "160.79.104.10:443".parse().ok()?;
    Some(std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3)).is_err())
}

// ─── часть с правами администратора ──────────────────────────────

fn run(cmd: &str, args: &[&str]) -> (bool, String) {
    match Command::new(cmd).args(args).output() {
        Ok(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            (o.status.success(), s)
        }
        Err(e) => (false, e.to_string()),
    }
}

fn pf_rules() -> String {
    let nets = crate::bridge::ANTHROPIC_NETS.iter().map(|(n, b)| format!("{n}/{b}")).collect::<Vec<_>>().join(", ");
    format!("table <rustych_anthropic> persist {{ {nets} }}\nblock return out quick to <rustych_anthropic>\n")
}

/// Включить якорь. Err(true) — основной набор правил pf чужой (Zapret и т. п.): не трогаем.
fn pf_on() -> Result<(), bool> {
    std::fs::write(rules_file(), pf_rules()).map_err(|_| false)?;
    // якорь com.apple/* подключён в системном /etc/pf.conf; основной набор не загружен (pf выключен с загрузки) —
    // загрузить его. Правила есть, но без этого якоря — их поставила другая программа: перезагрузка стёрла бы их
    let (_, sr) = run(PFCTL, &["-sr"]);
    if !sr.contains("anchor \"com.apple/*\"") {
        let (_, sn) = run(PFCTL, &["-sn"]);
        let foreign = |t: &str| t.lines().any(|l| { let l = l.trim(); !l.is_empty() && !l.starts_with("No ALTQ") && !l.starts_with("ALTQ") });
        if foreign(&sr) || foreign(&sn) { return Err(true); }
        run(PFCTL, &["-q", "-f", "/etc/pf.conf"]);
    }
    if !run(PFCTL, &["-a", ANCHOR, "-f", &rules_file().to_string_lossy()]).0 { return Err(false); }
    // pf со своим токеном: не мешает другим, кто тоже его включил. Прежний отдаём после нового: наоборот pf на миг
    // выключился бы, а забытый держал бы его включённым и после снятия защиты
    let old = std::fs::read_to_string(token_file()).ok();
    let (_, out) = run(PFCTL, &["-E"]);
    if let Some(tok) = out.lines().find_map(|l| l.strip_prefix("Token : ")) {
        let _ = std::fs::write(token_file(), tok.trim());
        if let Some(t) = old { run(PFCTL, &["-X", t.trim()]); }
    }
    Ok(())
}

fn pf_off() {
    run(PFCTL, &["-a", ANCHOR, "-F", "all"]);
    if let Ok(t) = std::fs::read_to_string(token_file()) { run(PFCTL, &["-X", t.trim()]); }
    let _ = std::fs::remove_file(token_file());
    let _ = std::fs::remove_file(rules_file());
}

fn flush_prefs() { run("/usr/bin/killall", &["cfprefsd"]); }

/// Поставить или убрать адрес моста в политике Desktop. Чужой прокси и PAC не трогаем. false — не записалось.
fn set_policy(url: Option<&str>) -> bool {
    if matches!(policy(), Policy::Foreign(_)) { return true; }
    let file = POLICY_FILE;
    match url {
        Some(u) => {
            if !policy_owner().exists() {
                let was = match plist_raw("egressProxyUrl") { None => "absent", Some(v) if v.is_empty() => "empty", Some(_) => "absent" };
                if std::fs::write(policy_owner(), was).is_err() { return false; }
            }
            let _ = std::fs::create_dir_all(POLICY_DIR);
            let op = if plist_raw("egressProxyUrl").is_some() { format!("Set :egressProxyUrl {u}") } else { format!("Add :egressProxyUrl string {u}") };
            if !run(PB, &["-c", &op, file]).0 { return false; }
            run("/usr/sbin/chown", &["root:wheel", file]);
            run("/bin/chmod", &["644", file]);
            let _ = std::fs::write(policy_ours_file(), u);
            flush_prefs();
            plist_get("egressProxyUrl").as_deref() == Some(u)
        }
        None => {
            let _ = std::fs::remove_file(policy_ours_file());
            if matches!(policy(), Policy::Local(_)) {
                run(PB, &["-c", "Delete :egressProxyUrl", file]);
                if std::fs::read_to_string(policy_owner()).is_ok_and(|w| w == "empty") {
                    run(PB, &["-c", "Add :egressProxyUrl string", file]);
                } else if run(PB, &["-c", "Print", file]).1.split_whitespace().collect::<String>() == "Dict{}" {
                    // пустой файл создавали мы — убираем
                    let _ = std::fs::remove_file(file);
                }
                flush_prefs();
            }
            let _ = std::fs::remove_file(policy_owner());
            !matches!(policy(), Policy::Local(_))
        }
    }
}

/// Сценарий службы: после загрузки (и когда меняется папка Managed Preferences) вернуть якорь pf
/// и наш адрес в политике — только если политику стёрли, а не поменял кто-то другой.
fn restore_sh() -> String {
    format!(r#"#!/bin/sh
# RustyCH: защита после перезагрузки. Ставит программа RustyCH, убирает её «Снять защиту» или удаление.
DIR="{DIR}"
POLICY="{POLICY_FILE}"
PB={PB}
[ "$(/usr/bin/id -u)" = 0 ] || exit 0
if [ -f "$DIR/guard.pf" ]; then
    if ! {PFCTL} -sr 2>/dev/null | grep -q 'anchor "com.apple/\*"'; then
        [ -z "$({PFCTL} -sr 2>/dev/null)$({PFCTL} -sn 2>/dev/null)" ] && {PFCTL} -q -f /etc/pf.conf >/dev/null 2>&1
    fi
    {PFCTL} -a {ANCHOR} -f "$DIR/guard.pf" >/dev/null 2>&1
    # сначала новый жетон, потом отдать прежний: наоборот pf на миг выключился бы, а не отданный копился бы
    old=$(cat "$DIR/pf.token" 2>/dev/null)
    tok=$({PFCTL} -E 2>&1 | sed -n 's/^Token : //p')
    if [ -n "$tok" ]; then
        printf '%s' "$tok" > "$DIR/pf.token"
        [ -n "$old" ] && {PFCTL} -X "$old" >/dev/null 2>&1
    fi
fi
if [ -f "$DIR/policy.url" ]; then
    url=$(cat "$DIR/policy.url")
    "$PB" -c "Print :egressProxyPacUrl" "$POLICY" >/dev/null 2>&1 && exit 0
    # файла нет — PlistBuddy пишет об этом в обычный вывод: смотрим на код, иначе примем его слова за чужой адрес
    cur=$("$PB" -c "Print :egressProxyUrl" "$POLICY" 2>/dev/null) || cur=
    if [ -z "$cur" ]; then
        /bin/mkdir -p "/Library/Managed Preferences"
        "$PB" -c "Delete :egressProxyUrl" "$POLICY" >/dev/null 2>&1
        "$PB" -c "Add :egressProxyUrl string $url" "$POLICY" >/dev/null 2>&1
        /usr/sbin/chown root:wheel "$POLICY"; /bin/chmod 644 "$POLICY"
        /usr/bin/killall cfprefsd >/dev/null 2>&1
    fi
fi
exit 0
"#)
}

fn daemon_plist() -> String {
    format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{DAEMON_LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/sh</string>
		<string>{}</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>WatchPaths</key>
	<array>
		<string>{POLICY_DIR}</string>
	</array>
	<key>ThrottleInterval</key>
	<integer>10</integer>
</dict>
</plist>
"#, crate::winsys::xml(&restore_script().to_string_lossy()))
}

fn install_daemon() -> bool {
    use std::os::unix::fs::PermissionsExt;
    let write = |p: &Path, text: &str, mode: u32| {
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, text).is_ok()
            && std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)).is_ok()
            && std::fs::rename(&tmp, p).is_ok()
    };
    if !write(&restore_script(), &restore_sh(), 0o755) || !write(Path::new(DAEMON), &daemon_plist(), 0o644) { return false; }
    run("/usr/sbin/chown", &["root:wheel", &restore_script().to_string_lossy(), DAEMON]);
    run("/bin/launchctl", &["bootout", &format!("system/{DAEMON_LABEL}")]);
    // сразу после bootout launchd ещё отпускает прежнюю службу и может отказать — пробуем до 2 с
    (0..5).any(|i| {
        if i > 0 { std::thread::sleep(std::time::Duration::from_millis(500)); }
        run("/bin/launchctl", &["bootstrap", "system", DAEMON]).0
    })
}

/// Записать в журнал и вернуть для окна: защита есть, но перезагрузку не переживёт.
pub fn warn_no_daemon() -> String {
    let t = "Защита включена, но только до перезагрузки: служба, которая её возвращает, не запустилась. Разрешите RustyCH \
             в «Системные настройки → Основные → Объекты входа», потом снимите и включите защиту заново. Claude Desktop перезапустите";
    crate::journal::add(crate::journal::Level::Warn, t);
    t.into()
}

fn remove_daemon() {
    run("/bin/launchctl", &["bootout", &format!("system/{DAEMON_LABEL}")]);
    let _ = std::fs::remove_file(DAEMON);
    let _ = std::fs::remove_file(restore_script());
}

/// Выполняется в копии с правами администратора (root).
pub fn apply_elevated(on: bool, _claude_exe: Option<&str>, port: Option<u16>) -> i32 {
    // SAFETY: getuid без побочных эффектов
    if unsafe { libc::getuid() } != 0 { return 5; }
    if std::fs::create_dir_all(DIR).is_err() { return 2; }
    run("/usr/sbin/chown", &["root:wheel", DIR]);
    run("/bin/chmod", &["755", DIR]);
    if !on {
        remove_daemon();
        pf_off();
        let _ = std::fs::remove_file(state());
        return if set_policy(None) { 0 } else { 4 };
    }
    // сначала маршрут Desktop, потом запрет: иначе Desktop на миг остался бы без сети
    if let Some(p) = port && !set_policy(Some(&policy_url(p))) { return 4; }
    match pf_on() {
        Ok(()) => {}
        Err(true) => return 6,
        Err(false) => return 2,
    }
    if std::fs::write(state(), "RustyCH guard 1").is_err() { return 2; }
    run("/bin/chmod", &["644", &state().to_string_lossy()]);
    if install_daemon() { 0 } else { NO_DAEMON }
}

/// Запустить себя с правами администратора (окно с паролем) и дождаться.
pub fn apply(on: bool, claude_exe: Option<&str>, port: u16) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let args = format!("--guard {} {} {port}", if on { "on" } else { "off" }, crate::winsys::sh_quote(claude_exe.unwrap_or("")));
    match crate::winsys::run_elevated(&exe, &args) {
        None => Err("Пароль администратора не введён".into()),
        Some(0) => Ok(()),
        Some(2) => Err("Не удалось поставить правило pf для сетей Anthropic".into()),
        Some(4) => Err("Не удалось записать прокси для Claude Desktop в политику".into()),
        Some(6) => Err("Брандмауэр pf уже настроен другой программой (например, Zapret). Защиту не включаю, чтобы не стереть её правила".into()),
        Some(c) if c == NO_DAEMON as u32 => Err(warn_no_daemon()),
        Some(c) => Err(format!("Ошибка {c}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_policy_kinds() {
        assert_eq!(classify(None, None), Policy::None);
        // мост Clod Helper заменяем своим, чужой прокси и PAC — нет
        assert!(matches!(classify(Some("http://127.0.0.1:8890".into()), None), Policy::Local(_)));
        assert!(matches!(classify(Some("http://10.0.0.1:3128".into()), None), Policy::Foreign(_)));
        assert!(matches!(classify(Some("http://127.0.0.1:1489".into()), Some("http://x/p.pac".into())), Policy::Foreign(_)));
        assert_eq!(policy_url(1488), "http://127.0.0.1:1489");
    }

    #[test]
    fn pf_rules_cover_anthropic_nets() {
        let r = pf_rules();
        assert!(r.contains("160.79.104.0/21") && r.contains("2607:6bc0::/48"));
        assert!(r.contains("block return out quick to <rustych_anthropic>"));
        assert!(restore_sh().contains(ANCHOR) && daemon_plist().contains(DAEMON_LABEL));
        let sh = restore_sh();
        assert!(sh.contains("2>/dev/null) || cur=\n"), "стёртый целиком файл политики служба создаёт заново");
        assert!(sh.find(" -E ").unwrap() < sh.find(" -X ").unwrap(), "старый жетон отдаётся после нового: pf не гаснет");
    }
}
