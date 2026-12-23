//! Кто из программ сейчас в сети и как — по живым TCP-соединениям (идея — traffic.rs Clod Helper, MIT).
//! Соединение на 127.0.0.1 к портам моста — через мост, наружу — мимо. Не в счёт: другие локальные
//! порты, своя сеть и публичные DNS-серверы (Chromium ходит к ним сам: это поиск адресов, а не трафик
//! сервиса). UDP таблица не видит — его у Claude Desktop закрывает правило защиты.
use std::net::{IpAddr, SocketAddr};
#[cfg(windows)]
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Default, Debug, PartialEq)]
pub struct App {
    /// процессов; у Claude Code — сессий
    pub procs: usize,
    /// соединений через мост
    pub via: u32,
    /// куда мимо моста
    pub direct: Vec<SocketAddr>,
}

#[derive(Clone, Default, Debug)]
pub struct Snapshot { pub desktop: App, pub code: App, pub gemini: App, pub antigravity: App, pub chatgpt: App }

#[derive(Debug, PartialEq)]
enum Kind { Bridge, Direct, Skip }

const DNS: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "172.64.41.3", "172.64.41.4", "162.159.61.3", "162.159.61.4", "104.16.248.249", "104.16.249.249",
    "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "94.140.14.14", "94.140.15.15", "77.88.8.8", "77.88.8.1",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844",
];

/// `bridge` — порт Claude Code; Desktop и программы из `apps` — следующие два.
fn kind(remote: SocketAddr, bridge: u16) -> Kind {
    let ip = remote.ip().to_canonical();
    let local = match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || v.is_unspecified() || (v.octets()[0] == 100 && v.octets()[1] & 0xc0 == 64), // 100.64/10 — CGNAT, Tailscale
        IpAddr::V6(v) => v.is_unspecified() || v.segments()[0] & 0xffc0 == 0xfe80 || v.segments()[0] & 0xfe00 == 0xfc00,
    };
    if ip.is_loopback() {
        if (bridge..=bridge.saturating_add(2)).contains(&remote.port()) { Kind::Bridge } else { Kind::Skip }
    } else if local || (matches!(remote.port(), 443 | 853) && DNS.contains(&ip.to_string().as_str())) {
        Kind::Skip
    } else {
        Kind::Direct
    }
}

/// Соединения процессов `pids`.
fn tally(pids: &[u32], conns: &[(u32, SocketAddr)], bridge: u16) -> App {
    let mut a = App { procs: pids.len(), ..Default::default() };
    for (_, remote) in conns.iter().filter(|(pid, _)| pids.contains(pid)) {
        match kind(*remote, bridge) {
            Kind::Bridge => a.via += 1,
            Kind::Direct => a.direct.push(*remote),
            Kind::Skip => {}
        }
    }
    a
}

#[derive(Debug, PartialEq)]
enum Other { Gemini, Antigravity, ChatGpt }

/// Чей процесс: имя и путь exe маленькими буквами.
fn whose(name: &str, exe: &str) -> Option<Other> {
    match name {
        "gemini.exe" => Some(Other::Gemini),
        // shortcut: language_server так же называется и у Windsurf; понадобится различать — смотреть на путь
        "antigravity.exe" | "antigravity ide.exe" | "language_server.exe" | "language_server_windows_x64.exe" => Some(Other::Antigravity),
        // codex.exe — и внутри ChatGPT, и сам по себе в терминале
        "chatgpt.exe" | "codex.exe" => Some(Other::ChatGpt),
        // помощники Antigravity — по папке установки (Windows …\Antigravity\, macOS Antigravity.app/)
        _ => [r"\antigravity\", r"\antigravity ide\", "/antigravity.app/"].iter().any(|d| exe.contains(d)).then_some(Other::Antigravity),
    }
}

pub fn snapshot(bridge: u16) -> Snapshot {
    let (desktop, cli) = crate::tools::wipe::claude_pids();
    let (mut gemini, mut agy, mut gpt) = (Vec::new(), Vec::new(), Vec::new());
    for (pid, p) in crate::tools::wipe::process_list().processes() {
        let exe = p.exe().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        match whose(&p.name().to_string_lossy().to_lowercase(), &exe) {
            Some(Other::Gemini) => gemini.push(pid.as_u32()),
            Some(Other::Antigravity) => agy.push(pid.as_u32()),
            Some(Other::ChatGpt) => gpt.push(pid.as_u32()),
            None => {}
        }
    }
    let conns = established();
    Snapshot {
        desktop: tally(&desktop, &conns, bridge),
        code: tally(&cli, &conns, bridge),
        gemini: tally(&gemini, &conns, bridge),
        antigravity: tally(&agy, &conns, bridge),
        chatgpt: tally(&gpt, &conns, bridge),
    }
}

/// macOS: установленные TCP-соединения своих процессов из `lsof -F pn` (строки «p<pid>» и «n<локальный>-><удалённый>»).
#[cfg(target_os = "macos")]
fn established() -> Vec<(u32, SocketAddr)> {
    let Ok(out) = std::process::Command::new("/usr/sbin/lsof").args(["-nP", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pn"]).output() else { return Vec::new() };
    parse_lsof(&String::from_utf8_lossy(&out.stdout))
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_lsof(text: &str) -> Vec<(u32, SocketAddr)> {
    let mut pid = 0u32;
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(p) = line.strip_prefix('p') { pid = p.parse().unwrap_or(0); continue; }
        let Some((_, remote)) = line.strip_prefix('n').and_then(|n| n.split_once("->")) else { continue };
        // IPv6 — в квадратных скобках, как и нужно SocketAddr
        if let Ok(a) = remote.parse::<SocketAddr>() { out.push((pid, a)); }
    }
    out
}

/// Установленные TCP-соединения: (PID, удалённый адрес).
#[cfg(windows)]
fn established() -> Vec<(u32, SocketAddr)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE_ESTAB, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    let estab = MIB_TCP_STATE_ESTAB as u32;
    let port = |p: u32| u16::from_be(p as u16);
    let mut out = Vec::new();
    for family in [AF_INET, AF_INET6] {
        // таблица может вырасти между вызовами — пара попыток с запасом
        let (mut buf, mut size) = (Vec::<u32>::new(), 0u32);
        let ok = (0..4).any(|_| {
            buf.resize(size as usize / 4 + 256, 0);
            size = (buf.len() * 4) as u32;
            // SAFETY: буфер выровнен по u32, длина — size байт
            unsafe { GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, family as u32, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) == 0 }
        });
        if !ok { continue; }
        let n = buf[0] as usize;
        // SAFETY: после dwNumEntries идут n строк таблицы своего вида
        unsafe {
            if family == AF_INET {
                for r in std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(), n).iter().filter(|r| r.dwState == estab) {
                    out.push((r.dwOwningPid, SocketAddr::new(Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).into(), port(r.dwRemotePort))));
                }
            } else {
                for r in std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_TCP6ROW_OWNER_PID>(), n).iter().filter(|r| r.dwState == estab) {
                    out.push((r.dwOwningPid, SocketAddr::new(Ipv6Addr::from(r.ucRemoteAddr).into(), port(r.dwRemotePort))));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_counts_as_bypass() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(kind(a("127.0.0.1:1488"), 1488), Kind::Bridge);
        assert_eq!(kind(a("[::1]:1490"), 1488), Kind::Bridge);
        assert_eq!(kind(a("[::ffff:127.0.0.1]:1489"), 1488), Kind::Bridge);
        // свой компьютер, своя сеть, DNS — не утечка
        for s in ["127.0.0.1:1491", "127.0.0.1:6463", "192.168.1.5:22", "10.1.2.3:443", "100.100.1.1:443", "[fe80::1]:443", "8.8.8.8:443", "[2606:4700:4700::1111]:443"] {
            assert_eq!(kind(a(s), 1488), Kind::Skip, "{s}");
        }
        assert_eq!(kind(a("160.79.104.10:443"), 1488), Kind::Direct);
        assert_eq!(kind(a("8.8.8.8:80"), 1488), Kind::Direct);
        assert_eq!(kind(a("[2607:6bc0::10]:443"), 1488), Kind::Direct);
        // считаем только свои процессы
        let conns = [(1, a("127.0.0.1:1489")), (1, a("160.79.104.10:443")), (2, a("203.0.113.5:443")), (1, a("192.168.0.1:80"))];
        assert_eq!(tally(&[1, 3], &conns, 1488), App { procs: 2, via: 1, direct: vec![a("160.79.104.10:443")] });
    }

    #[test]
    fn whose_process() {
        let w = |path: &str| { let p = path.to_lowercase(); whose(p.rsplit(['\\', '/']).next().unwrap(), &p) };
        for p in [r"C:\Users\u\AppData\Local\Programs\Antigravity\Antigravity.exe", r"D:\x\Antigravity IDE.exe", r"C:\a\language_server.exe", r"C:\a\language_server_windows_x64.exe",
            r"C:\Programs\antigravity\resources\bin\agy-desktop-rtc.exe", "/Applications/Antigravity.app/Contents/MacOS/Electron"] { assert_eq!(w(p), Some(Other::Antigravity), "{p}"); }
        for p in [r"C:\Program Files\WindowsApps\OpenAI.Codex_1\app\ChatGPT.exe", r"C:\Program Files\WindowsApps\OpenAI.Codex_1\app\resources\codex.exe"] { assert_eq!(w(p), Some(Other::ChatGpt), "{p}"); }
        assert_eq!(w(r"C:\Google\Gemini\app-1\Gemini.exe"), Some(Other::Gemini));
        assert_eq!(w(r"C:\Windows\explorer.exe"), None);
    }

    #[test]
    fn lsof_lines() {
        let t = "p501\nf12\nn127.0.0.1:50123->127.0.0.1:1489\nn[2a00::1]:51000->[2607:6bc0::10]:443\np77\nn10.0.0.2:1->160.79.104.10:443\nnjunk\n";
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(parse_lsof(t), vec![(501, a("127.0.0.1:1489")), (501, a("[2607:6bc0::10]:443")), (77, a("160.79.104.10:443"))]);
    }
}
