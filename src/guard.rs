//! Защита: брандмауэр Windows не выпускает к Anthropic никого мимо моста. Мост ходит к прокси,
//! а не к Anthropic, поэтому правило его не задевает; программа, пошедшая напрямую, получает отказ.
//! Второе правило запрещает Claude Desktop UDP, чтобы WebRTC не показал настоящий IP.
//! Идея и сети — из Clod Helper (leak_guard.rs, MIT). Правила ставит копия программы с правами
//! администратора (`--guard on|off <Claude.exe>`), одно окно UAC.
use crate::claude_app::NO_WINDOW;
use std::os::windows::process::CommandExt;

pub const RULE_NET: &str = "RustyCH - Anthropic only via proxy";
pub const RULE_UDP: &str = "RustyCH - Claude Desktop no UDP";
const GROUP: &str = "RustyCH Guard";

fn netsh(args: &[&str]) -> bool {
    std::process::Command::new("netsh").args(args).creation_flags(NO_WINDOW).output().is_ok_and(|o| o.status.success())
}

pub fn exists(rule: &str) -> bool { netsh(&["advfirewall", "firewall", "show", "rule", &format!("name={rule}")]) }

/// Проверка на деле: прямое соединение с Anthropic отклонено. Только когда правило стоит —
/// иначе сама проверка ушла бы к Anthropic с настоящего IP.
pub fn verified() -> Option<bool> {
    if !exists(RULE_NET) { return None; }
    let addr: std::net::SocketAddr = "160.79.104.10:443".parse().ok()?;
    Some(std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3)).is_err())
}

/// Выполняется в копии с правами администратора.
pub fn apply_elevated(on: bool, claude_exe: Option<&str>) -> i32 {
    for r in [RULE_NET, RULE_UDP] { netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={r}")]); }
    if !on { return 0; }
    let nets = crate::bridge::ANTHROPIC_NETS.iter().map(|(n, b)| format!("{n}/{b}")).collect::<Vec<_>>().join(",");
    let ok = netsh(&["advfirewall", "firewall", "add", "rule", &format!("name={RULE_NET}"), "dir=out", "action=block",
        &format!("remoteip={nets}"), "profile=any", "enable=yes", &format!("description={GROUP}: Anthropic is reachable only through the RustyCH bridge")]);
    if !ok { return 2; }
    if let Some(exe) = claude_exe.filter(|e| !e.is_empty()) {
        if !netsh(&["advfirewall", "firewall", "add", "rule", &format!("name={RULE_UDP}"), "dir=out", "action=block", "protocol=UDP",
            &format!("program={exe}"), "profile=any", "enable=yes", &format!("description={GROUP}: WebRTC must not reveal the real IP")]) {
            return 3;
        }
    }
    0
}

/// Запустить себя с правами администратора и дождаться. Err — отказ в UAC или ошибка netsh.
pub fn apply(on: bool, claude_exe: Option<&str>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let args = format!("--guard {} \"{}\"", if on { "on" } else { "off" }, claude_exe.unwrap_or(""));
    match crate::winsys::run_elevated(&exe, &args) {
        None => Err("Права администратора не выданы".into()),
        Some(0) => Ok(()),
        Some(2) => Err("Не удалось поставить правило для сетей Anthropic".into()),
        Some(3) => Err("Не удалось запретить UDP для Claude Desktop".into()),
        Some(c) => Err(format!("Ошибка {c}")),
    }
}
