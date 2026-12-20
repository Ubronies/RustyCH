//! Проверка утечек в один клик: всё, через что Claude мог бы выйти в сеть мимо закреплённого IP.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// (хорошо ли, что сказать). Проверки идут по очереди, каждая — не дольше нескольких секунд.
pub fn check(port: u16, locked: Option<&str>, current_ip: Option<&str>) -> Vec<(bool, String)> {
    let mut out = Vec::new();

    out.push(match via_bridge(port) {
        Ok(()) => (true, format!("Мост на 127.0.0.1:{port} открывает путь к Anthropic через прокси")),
        Err(e) => (false, format!("Мост не провёл к Anthropic: {e}. Claude сейчас без сети, но и мимо прокси не выйдет")),
    });

    out.push(if crate::envvar::ours(port) {
        (true, "Claude Code: HTTPS_PROXY указывает на мост (открытые до включения терминалы — после перезапуска)".into())
    } else {
        (false, "Claude Code: HTTPS_PROXY не на мосту — Claude Code пойдёт напрямую. Включите на «Защите»".into())
    });

    // как у процесса: переменная пользователя важнее машинной; имена в реестре без учёта регистра
    #[cfg(windows)]
    let np = crate::envvar::get("NO_PROXY").or_else(|| crate::winsys::reg_str(
        windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "NO_PROXY"));
    // macOS: launchd пользователя, иначе то, что видит этот процесс (из ~/.zshrc терминала)
    #[cfg(target_os = "macos")]
    let np = crate::envvar::get("NO_PROXY").or_else(|| crate::envvar::get("no_proxy")).or_else(|| std::env::var("NO_PROXY").ok());
    if let Some(h) = np.as_deref().and_then(no_proxy_leak) {
        out.push((false, format!("NO_PROXY: «{h}» — Claude Code пойдёт к Anthropic мимо моста")));
    }

    out.push(match crate::guard::policy() {
        _ if crate::guard::policy_ours(port) => (true, "Claude Desktop: политика egressProxyUrl ведёт в мост".into()),
        crate::guard::Policy::None => (false, "Claude Desktop: прокси не задан — пойдёт напрямую. Включите защиту".into()),
        crate::guard::Policy::Local(u) | crate::guard::Policy::Foreign(u) => (false, format!("Claude Desktop: в политике {u}, это не мост RustyCH")),
    });

    out.push(match crate::guard::verified() {
        Some(true) => (true, "Брандмауэр: прямое соединение с Anthropic отклонено — мимо моста не выйти".into()),
        Some(false) => (false, "Брандмауэр: правило стоит, но прямое соединение с Anthropic прошло".into()),
        None => (false, "Брандмауэр: защита выключена — программа мимо прокси (браузер, старый терминал) выйдет к Anthropic с настоящего IP".into()),
    });

    out.push(match (locked, current_ip) {
        (Some(l), Some(c)) if l == c => (true, format!("Claude выходит с закреплённого IP {l}")),
        (Some(l), Some(c)) => (false, format!("Claude сейчас выходит с {c}, а закреплён {l}")),
        (None, Some(c)) => (false, format!("IP ещё не закреплён: сейчас {c}")),
        _ => (false, "Мост пока не знает выходной IP прокси".into()),
    });

    // не Anthropic, а сайт проверки IP: так видно, что скрывает прокси
    if let Some(real) = direct_ip() {
        let same = current_ip == Some(real.as_str());
        out.push((!same, if same { format!("Без прокси тоже {real}: прокси не прячет ваш адрес") } else { format!("Без прокси вы выходите с {real} (провайдер или VPN) — Anthropic его не видит") }));
    }
    out
}

/// Через мост — туннель к api.anthropic.com: мост отвечает 200, только когда прокси его открыл.
fn via_bridge(port: u16) -> Result<(), String> {
    let t = Duration::from_secs(15);
    let mut s = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(2)).map_err(|_| "мост не запущен".to_string())?;
    s.set_read_timeout(Some(t)).ok();
    s.write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n").map_err(|e| e.to_string())?;
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).map_err(|_| "мост не ответил".to_string())?;
    let line = String::from_utf8_lossy(&buf[..n]);
    if line.split_whitespace().nth(1) == Some("200") { Ok(()) } else { Err(format!("ответ «{}»", line.lines().next().unwrap_or("").trim())) }
}

/// Запись NO_PROXY, по которой Claude Code пойдёт мимо моста (значение бывает в тысячи символов — показываем её одну).
fn no_proxy_leak(np: &str) -> Option<String> {
    np.split([',', ';', ' ']).map(|h| h.trim().to_ascii_lowercase()).find(|h| {
        h == "*" || ["anthropic.com", "claude.ai", "claude.com"].iter().any(|d| h.trim_start_matches(['*', '.']).ends_with(d))
    })
}

/// Настоящий адрес — напрямую, без прокси.
fn direct_ip() -> Option<String> {
    // IPv4 первым: IPv6 у многих есть в DNS, но не в сети
    let mut addrs: Vec<_> = std::net::ToSocketAddrs::to_socket_addrs(&("api.ipify.org", 80)).ok()?.collect();
    addrs.sort_by_key(|a| a.is_ipv6());
    let mut s = addrs.iter().find_map(|a| TcpStream::connect_timeout(a, Duration::from_secs(4)).ok())?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n").ok()?;
    let mut body = String::new();
    let _ = s.read_to_string(&mut body);
    let text = body.split("\r\n\r\n").nth(1)?;
    text.split_whitespace().find_map(|w| w.parse::<std::net::IpAddr>().ok()).map(|ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_proxy_that_lets_claude_around_the_bridge() {
        assert_eq!(no_proxy_leak("localhost,.Anthropic.com").as_deref(), Some(".anthropic.com"));
        assert_eq!(no_proxy_leak("*").as_deref(), Some("*"));
        assert_eq!(no_proxy_leak("10.0.0.0/8, claude.ai").as_deref(), Some("claude.ai"));
        assert_eq!(no_proxy_leak("localhost,127.0.0.1,.corp.local"), None);
        assert_eq!(no_proxy_leak("*.corp.local, localhost"), None);
        assert_eq!(no_proxy_leak(""), None);
    }
}
