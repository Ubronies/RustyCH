//! Прокси: разбор строки `http://логин:пароль@ip:порт` / `socks5://…` и рукопожатие с ним
//! (HTTP CONNECT или SOCKS5 с паролем). Имя сайта всегда отдаём прокси: DNS Anthropic резолвит он.
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind { Http, Socks5 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
}

fn unescape(s: &str) -> String {
    // %XX в логине/пароле (например, @ в пароле)
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = std::str::from_utf8(&b[i + 1..i + 3]).map_err(|_| ()).and_then(|h| u8::from_str_radix(h, 16).map_err(|_| ())) {
                out.push(v); i += 3; continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Upstream {
    pub fn parse(raw: &str) -> Result<Upstream, String> {
        let raw = raw.trim();
        let (kind, rest) = if let Some(r) = raw.strip_prefix("http://") { (Kind::Http, r) }
            else if let Some(r) = raw.strip_prefix("socks5://").or_else(|| raw.strip_prefix("socks5h://")) { (Kind::Socks5, r) }
            else if raw.contains("://") { return Err("Поддерживаются только http:// и socks5://".into()) }
            else { (Kind::Http, raw) };
        let rest = rest.trim_end_matches('/');
        let (auth, addr) = match rest.rfind('@') { Some(i) => (&rest[..i], &rest[i + 1..]), None => ("", rest) };
        let (user, pass) = auth.split_once(':').unwrap_or((auth, ""));
        let (host, port) = addr.rsplit_once(':').ok_or("Не указан порт: нужно ip:порт")?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port: u16 = port.parse().map_err(|_| "Порт — число от 1 до 65535")?;
        if host.is_empty() || port == 0 { return Err("Нет адреса прокси".into()); }
        Ok(Upstream { kind, host: host.into(), port, user: unescape(user), pass: unescape(pass) })
    }

    /// Для показа: без пароля.
    pub fn label(&self) -> String {
        let k = match self.kind { Kind::Http => "HTTP", Kind::Socks5 => "SOCKS5" };
        format!("{k} · {}:{}", self.host, self.port)
    }
}

/// Отказ прокси (а не сети): пароль, запрет — другой путь не поможет.
#[derive(Debug)]
pub enum HsError { Refused(String), Net(String) }

impl std::fmt::Display for HsError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self { HsError::Refused(s) | HsError::Net(s) => f.write_str(s) }
    }
}

const HS_TIMEOUT: Duration = Duration::from_secs(10);

/// Попросить прокси открыть туннель до `host:port`. После Ok поток — прозрачная труба к сайту.
pub async fn handshake(s: &mut TcpStream, u: &Upstream, host: &str, port: u16) -> Result<(), HsError> {
    match tokio::time::timeout(HS_TIMEOUT, async {
        match u.kind { Kind::Http => http_connect(s, u, host, port).await, Kind::Socks5 => socks5(s, u, host, port).await }
    }).await {
        Ok(r) => r,
        Err(_) => Err(HsError::Net("прокси не ответил за 10 с".into())),
    }
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

async fn http_connect(s: &mut TcpStream, u: &Upstream, host: &str, port: u16) -> Result<(), HsError> {
    let a = authority(host, port);
    let mut req = format!("CONNECT {a} HTTP/1.1\r\nHost: {a}\r\n");
    if !u.user.is_empty() {
        req += &format!("Proxy-Authorization: Basic {}\r\n", B64.encode(format!("{}:{}", u.user, u.pass)));
    }
    req += "\r\n";
    s.write_all(req.as_bytes()).await.map_err(|e| HsError::Net(e.to_string()))?;
    // читаем по байту до конца заголовков: дальше уже данные сайта, их не трогаем
    let mut head = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = s.read(&mut b).await.map_err(|e| HsError::Net(e.to_string()))?;
        if n == 0 { return Err(HsError::Net("прокси закрыл соединение".into())); }
        head.push(b[0]);
        if head.len() > 16 * 1024 { return Err(HsError::Net("слишком длинный ответ прокси".into())); }
    }
    let line = String::from_utf8_lossy(&head);
    let code: u16 = line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    match code {
        200..=299 => Ok(()),
        407 => Err(HsError::Refused("прокси не принял логин и пароль (407)".into())),
        0 => Err(HsError::Net("непонятный ответ прокси".into())),
        c => Err(HsError::Refused(format!("прокси отказал ({c})"))),
    }
}

async fn socks5(s: &mut TcpStream, u: &Upstream, host: &str, port: u16) -> Result<(), HsError> {
    let net = |e: std::io::Error| HsError::Net(e.to_string());
    let auth = !u.user.is_empty();
    s.write_all(if auth { &[5, 1, 2] } else { &[5, 1, 0] }).await.map_err(net)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(net)?;
    if r[0] != 5 { return Err(HsError::Net("это не SOCKS5".into())); }
    match r[1] {
        0 => {}
        2 if auth => {
            let (us, ps) = (u.user.as_bytes(), u.pass.as_bytes());
            if us.len() > 255 || ps.len() > 255 { return Err(HsError::Refused("слишком длинный логин или пароль".into())); }
            let mut m = vec![1, us.len() as u8];
            m.extend_from_slice(us);
            m.push(ps.len() as u8);
            m.extend_from_slice(ps);
            s.write_all(&m).await.map_err(net)?;
            s.read_exact(&mut r).await.map_err(net)?;
            if r[1] != 0 { return Err(HsError::Refused("прокси не принял логин и пароль".into())); }
        }
        _ => return Err(HsError::Refused("прокси не принимает такой способ входа".into())),
    }
    let mut m = vec![5, 1, 0];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => { m.push(1); m.extend_from_slice(&ip.octets()); }
        Ok(std::net::IpAddr::V6(ip)) => { m.push(4); m.extend_from_slice(&ip.octets()); }
        Err(_) => {
            if host.len() > 255 { return Err(HsError::Net("слишком длинное имя сайта".into())); }
            m.push(3);
            m.push(host.len() as u8);
            m.extend_from_slice(host.as_bytes());
        }
    }
    m.extend_from_slice(&port.to_be_bytes());
    s.write_all(&m).await.map_err(net)?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await.map_err(net)?;
    if h[1] != 0 {
        return Err(match h[1] {
            2 => HsError::Refused("прокси запретил это соединение".into()),
            c => HsError::Net(format!("прокси не дошёл до сайта (SOCKS {c})")),
        });
    }
    // адрес привязки в ответе — пропускаем
    let skip = match h[3] { 1 => 4, 4 => 16, 3 => { let mut l = [0u8; 1]; s.read_exact(&mut l).await.map_err(net)?; l[0] as usize } _ => 0 };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).await.map_err(net)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_lines() {
        let u = Upstream::parse("http://user:p%40ss@85.1.2.3:3128").unwrap();
        assert_eq!((u.kind, u.host.as_str(), u.port, u.user.as_str(), u.pass.as_str()), (Kind::Http, "85.1.2.3", 3128, "user", "p@ss"));
        let s = Upstream::parse("socks5://a:b@1.1.1.1:1080/").unwrap();
        assert_eq!((s.kind, s.port), (Kind::Socks5, 1080));
        assert_eq!(Upstream::parse("1.2.3.4:80").unwrap().kind, Kind::Http);
        assert!(Upstream::parse("https://x:1").is_err());
        assert!(Upstream::parse("http://1.2.3.4").is_err());
        assert!(!Upstream::parse("http://u:secret@1.2.3.4:1").unwrap().label().contains("secret"));
    }
}
