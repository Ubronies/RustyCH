//! Защита: брандмауэр Windows не выпускает к Anthropic никого мимо моста. Мост ходит к прокси,
//! а не к Anthropic, поэтому правило его не задевает; программа, пошедшая напрямую, получает отказ.
//! Второе правило запрещает Claude Desktop UDP, чтобы WebRTC не показал настоящий IP.
//! Идея и сети — из Clod Helper (leak_guard.rs, MIT). Правила ставит копия программы с правами
//! администратора (`--guard on|off <Claude.exe> <порт Desktop>`), одно окно UAC.
//!
//! Claude Desktop HTTPS_PROXY не читает, у него своя штатная политика: `HKLM\SOFTWARE\Policies\Claude`,
//! значение `egressProxyUrl` (так же делает Clod Helper, claude_policy.rs). Её ставит тот же запуск:
//! брандмауэр без неё отрезал бы Desktop от сети, а она без брандмауэра — просто маршрут.
use crate::claude_app::NO_WINDOW;
use std::os::windows::process::CommandExt;

pub const RULE_NET: &str = "RustyCH - Anthropic only via proxy";
pub const RULE_UDP: &str = "RustyCH - Claude Desktop no UDP";
const GROUP: &str = "RustyCH Guard";
const POLICY_KEY: &str = r"SOFTWARE\Policies\Claude";
const POLICY_URL: &str = "egressProxyUrl";
const POLICY_PAC: &str = "egressProxyPacUrl";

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

fn reg_get(name: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::*;
    let (key, val) = (crate::winsys::wide(POLICY_KEY), crate::winsys::wide(name));
    let mut buf = vec![0u16; 1024];
    let mut n = (buf.len() * 2) as u32;
    // SAFETY: буфер на 1024 UTF-16 символа, размер в байтах передан
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), val.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut n) };
    if r != 0 { return None; }
    let s = String::from_utf16_lossy(&buf[..(n as usize / 2).saturating_sub(1)]);
    (!s.trim().is_empty()).then_some(s)
}

pub fn policy() -> Policy { classify(reg_get(POLICY_URL), reg_get(POLICY_PAC)) }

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

/// В копии с правами администратора: поставить или убрать адрес моста. Чужой прокси не трогаем.
fn set_policy(url: Option<&str>) -> bool {
    use windows_sys::Win32::System::Registry::*;
    if matches!(policy(), Policy::Foreign(_)) { return true; }
    let (key, name) = (crate::winsys::wide(POLICY_KEY), crate::winsys::wide(POLICY_URL));
    // SAFETY: строки с NUL живут до конца вызова
    let r = unsafe {
        match url {
            Some(u) => { let v = crate::winsys::wide(u); RegSetKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr(), REG_SZ, v.as_ptr().cast(), (v.len() * 2) as u32) }
            None => { let r = RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr()); if r == 2 || r == 3 { 0 } else { r } }
        }
    };
    r == 0
}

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
pub fn apply_elevated(on: bool, claude_exe: Option<&str>, port: Option<u16>) -> i32 {
    for r in [RULE_NET, RULE_UDP] { netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={r}")]); }
    if !on { return if set_policy(None) { 0 } else { 4 }; }
    // сначала маршрут Desktop, потом запрет: иначе Desktop на миг остался бы без сети
    if let Some(p) = port && !set_policy(Some(&policy_url(p))) { return 4; }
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
pub fn apply(on: bool, claude_exe: Option<&str>, port: u16) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let args = format!("--guard {} \"{}\" {port}", if on { "on" } else { "off" }, claude_exe.unwrap_or(""));
    match crate::winsys::run_elevated(&exe, &args) {
        None => Err("Права администратора не выданы".into()),
        Some(0) => Ok(()),
        Some(2) => Err("Не удалось поставить правило для сетей Anthropic".into()),
        Some(3) => Err("Не удалось запретить UDP для Claude Desktop".into()),
        Some(4) => Err("Не удалось записать прокси для Claude Desktop в политику".into()),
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
}
