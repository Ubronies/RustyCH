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
        let (user, pass, host, port, url) = split_parts(rest.trim_end_matches('/'))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port: u16 = port.parse().map_err(|_| "Порт — число от 1 до 65535")?;
        if host.is_empty() || port == 0 { return Err("Нет адреса прокси".into()); }
        // %XX — только в записи `логин:пароль@адрес` (так её хранит url_of); у магазинов «%41» — это сам пароль
        let un = |s: &str| if url { unescape(s) } else { s.to_string() };
        Ok(Upstream { kind, host: host.into(), port, user: un(user), pass: un(pass) })
    }

    /// Для показа: без пароля.
    pub fn label(&self) -> String {
        let k = match self.kind { Kind::Http => "HTTP", Kind::Socks5 => "SOCKS5" };
        format!("{k} · {}:{}", self.host, self.port)
    }
}

fn is_port(p: &str) -> bool { p.parse::<u16>().is_ok_and(|n| n > 0) }
/// Похоже на адрес, а не на логин: IP, домен с точкой, IPv6 в скобках, localhost. С `@` или `/` — это кусок
/// другой записи (`логин:пароль@ip`, `http://…`), не адрес.
fn is_host(h: &str) -> bool {
    !h.contains(['@', '/']) && (h.contains('.') || h.starts_with('[') || h.eq_ignore_ascii_case("localhost"))
}
fn is_ipv4(h: &str) -> bool { h.parse::<std::net::Ipv4Addr>().is_ok() }

/// Разложить строку без схемы на (логин, пароль, адрес, порт). Кроме `логин:пароль@ip:порт` — форматы
/// прокси-магазинов: `ip:порт:логин:пароль`, `логин:пароль:ip:порт`, `ip:порт@логин:пароль`, `ip:порт логин:пароль`.
/// Пятое в ответе: это запись `логин:пароль@адрес`, логин и пароль в ней экранированы (%XX).
fn split_parts(s: &str) -> Result<(&str, &str, &str, &str, bool), String> {
    fn hp(t: &str) -> Option<(&str, &str)> { t.rsplit_once(':').filter(|(h, p)| is_host(h) && is_port(p)) }
    if let Some((a, b)) = s.split_once(char::is_whitespace) {
        let (b, a) = (b.trim(), a.trim());
        let ((h, p), cred) = if let Some(x) = hp(a) { (x, b) } else { (hp(b).ok_or("Не понял строку прокси")?, a) };
        // вторая половина — тоже адрес: это два прокси через пробел, а не логин:пароль; делить будет окно
        if hp(cred).is_some() { return Err("Не понял строку прокси".into()); }
        let (u, pw) = cred.split_once(':').unwrap_or((cred, ""));
        return Ok((u, pw, h, p, false));
    }
    if let Some(i) = s.rfind('@') {
        let (l, r) = (&s[..i], &s[i + 1..]);
        // ip:порт@логин:пароль
        let (auth, addr, url) = if hp(r).is_none() && hp(l).is_some() { (r, l, false) } else { (l, r, true) };
        match addr.rsplit_once(':') {
            // справа не адрес (`ss` или `ss:1.2.3.4`): @ — внутри пароля формата магазина, разбираем ниже
            Some((h, _)) if h.contains(':') && !h.starts_with('[') => {}
            None if s.matches(':').count() >= 3 => {}
            None => return Err("Не указан порт: нужно ip:порт".into()),
            Some((h, p)) => {
                let (u, pw) = auth.split_once(':').unwrap_or((auth, ""));
                return Ok((u, pw, h, p, url));
            }
        }
    }
    if s.starts_with('[') {
        let (h, p) = s.rsplit_once(':').ok_or("Не указан порт: нужно ip:порт")?;
        return Ok(("", "", h, p, false));
    }
    let v: Vec<&str> = s.split(':').collect();
    let n = v.len();
    if n < 2 { return Err("Не указан порт: нужно ip:порт".into()); }
    if n == 2 { return Ok(("", "", v[0], v[1], false)); }
    // пароль — всё между логином и адресом в конце (может содержать двоеточия)
    let mid = || &s[v[0].len() + 1..s.len() - v[n - 2].len() - v[n - 1].len() - 2];
    let head = (is_host(v[0]) && is_port(v[1])).then_some(());
    let back = (n >= 4 && is_host(v[n - 2]) && is_port(v[n - 1])).then_some(());
    match (head, back) {
        // оба прочтения возможны: адресом считаем то, что похоже на IP; иначе — первое, так чаще у магазинов
        (Some(()), Some(())) if !is_ipv4(v[0]) && is_ipv4(v[n - 2]) => Ok((v[0], mid(), v[n - 2], v[n - 1], false)),
        // ip:порт:логин:пароль — всё после третьего двоеточия пароль
        (Some(()), _) => Ok((v[2], if n > 3 { &s[v[0].len() + v[1].len() + v[2].len() + 3..] } else { "" }, v[0], v[1], false)),
        // логин:пароль:ip:порт — пароль может содержать двоеточия
        (None, Some(())) => Ok((v[0], mid(), v[n - 2], v[n - 1], false)),
        _ => Err("Не понял строку прокси: нужно ip:порт, логин:пароль@ip:порт или ip:порт:логин:пароль".into()),
    }
}

const HS_TIMEOUT: Duration = Duration::from_secs(10);

/// Попросить прокси открыть туннель до `host:port`. После Ok поток — прозрачная труба к сайту.
pub async fn handshake(s: &mut TcpStream, u: &Upstream, host: &str, port: u16) -> Result<(), String> {
    match tokio::time::timeout(HS_TIMEOUT, async {
        match u.kind { Kind::Http => http_connect(s, u, host, port).await, Kind::Socks5 => socks5(s, u, host, port).await }
    }).await {
        Ok(r) => r,
        Err(_) => Err("прокси не ответил за 10 с".into()),
    }
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

async fn http_connect(s: &mut TcpStream, u: &Upstream, host: &str, port: u16) -> Result<(), String> {
    let a = authority(host, port);
    let mut req = format!("CONNECT {a} HTTP/1.1\r\nHost: {a}\r\n");
    if !u.user.is_empty() {
        req += &format!("Proxy-Authorization: Basic {}\r\n", B64.encode(format!("{}:{}", u.user, u.pass)));
    }
    req += "\r\n";
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    // читаем по байту до конца заголовков: дальше уже данные сайта, их не трогаем
    let mut head = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = s.read(&mut b).await.map_err(|e| e.to_string())?;
        if n == 0 { return Err("прокси закрыл соединение".into()); }
        head.push(b[0]);
        if head.len() > 16 * 1024 { return Err("слишком длинный ответ прокси".into()); }
    }
    let line = String::from_utf8_lossy(&head);
    let code: u16 = line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    match code {
        200..=299 => Ok(()),
        407 => Err("прокси не принял логин и пароль (407)".into()),
        0 => Err("непонятный ответ прокси".into()),
        c => Err(format!("прокси отказал ({c})")),
    }
}

async fn socks5(s: &mut TcpStream, u: &Upstream, host: &str, port: u16) -> Result<(), String> {
    let net = |e: std::io::Error| e.to_string();
    let auth = !u.user.is_empty();
    s.write_all(if auth { &[5, 1, 2] } else { &[5, 1, 0] }).await.map_err(net)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(net)?;
    if r[0] != 5 { return Err("это не SOCKS5".into()); }
    match r[1] {
        0 => {}
        2 if auth => {
            let (us, ps) = (u.user.as_bytes(), u.pass.as_bytes());
            if us.len() > 255 || ps.len() > 255 { return Err("слишком длинный логин или пароль".into()); }
            let mut m = vec![1, us.len() as u8];
            m.extend_from_slice(us);
            m.push(ps.len() as u8);
            m.extend_from_slice(ps);
            s.write_all(&m).await.map_err(net)?;
            s.read_exact(&mut r).await.map_err(net)?;
            if r[1] != 0 { return Err("прокси не принял логин и пароль".into()); }
        }
        _ => return Err("прокси не принимает такой способ входа".into()),
    }
    let mut m = vec![5, 1, 0];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => { m.push(1); m.extend_from_slice(&ip.octets()); }
        Ok(std::net::IpAddr::V6(ip)) => { m.push(4); m.extend_from_slice(&ip.octets()); }
        Err(_) => {
            if host.len() > 255 { return Err("слишком длинное имя сайта".into()); }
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
            2 => "прокси запретил это соединение".into(),
            c => format!("прокси не дошёл до сайта (SOCKS {c})"),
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

    #[test]
    fn parses_proxy_shop_formats() {
        let t = |s: &str| { let u = Upstream::parse(s).unwrap(); (u.host, u.port, u.user, u.pass) };
        let want = ("1.2.3.4".to_string(), 8000, "user".to_string(), "pa:ss".to_string());
        assert_eq!(t("1.2.3.4:8000:user:pa:ss"), want);
        assert_eq!(t("user:pa:ss:1.2.3.4:8000"), want);
        assert_eq!(t("1.2.3.4:8000@user:pa:ss"), want);
        assert_eq!(t("user:pa:ss@1.2.3.4:8000"), want);
        assert_eq!(t("1.2.3.4:8000 user:pa:ss"), want);
        assert_eq!(t("socks5://1.2.3.4:8000:user:pa:ss").0, "1.2.3.4");
        assert_eq!(t("proxy.example.com:3128:u:p"), ("proxy.example.com".into(), 3128, "u".into(), "p".into()));
        assert_eq!(t("[2001:db8::1]:1080").1, 1080);
        assert_eq!(t("localhost:3128").0, "localhost");
        // @ и %XX в пароле магазина — сам пароль (раньше: «нет порта» или адрес «ss:1.2.3.4»)
        let at = ("1.2.3.4".to_string(), 8000, "user".to_string(), "p@ss%41".to_string());
        assert_eq!(t("1.2.3.4:8000:user:p@ss%41"), at);
        assert_eq!(t("user:p@ss%41:1.2.3.4:8000"), at);
        assert_eq!(t("user:pass@myproxy:3128").0, "myproxy");
        assert!(Upstream::parse("user:pass@1.2.3.4").is_err());
        // логин:пароль — не прокси (раньше читалось как адрес «admin», порт 1234)
        assert!(Upstream::parse("admin:1234:x").is_err());
        assert!(Upstream::parse("1.2.3.4").is_err());
        // два прокси через пробел — не один (раньше склеивались, и пароль уходил в имя прокси)
        for two in ["u:p@1.2.3.4:80 u:p@5.6.7.8:80", "http://u:p@1.2.3.4:80 http://u:p@5.6.7.8:80", "1.2.3.4:80 5.6.7.8:80"] {
            assert!(Upstream::parse(two).is_err(), "{two}");
            assert!(two.split_whitespace().all(|w| Upstream::parse(w).is_ok()), "{two}");
        }
    }

    /// После рукопожатия поток — уже сайт: ни байта его ответа не съедено (SOCKS5 с адресом-именем, HTTP 200).
    #[tokio::test]
    async fn handshake_leaves_site_bytes() {
        use tokio::net::TcpListener;
        for (proxy, answer) in [
            // выбран вход по паролю; пароль принят; туннель открыт, адрес привязки — имя «abc», порт 80
            ("socks5://u:p@127.0.0.1:1", &[&[5u8, 2][..], &[1, 0][..], &[5, 0, 0, 3, 3][..], &b"abc"[..], &[0, 80][..], &b"hello"[..]][..]),
            ("http://u:p@127.0.0.1:1", &[&b"HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\nhello"[..]][..]),
        ] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut up = Upstream::parse(proxy).unwrap();
            up.port = l.local_addr().unwrap().port();
            let answer: Vec<u8> = answer.concat();
            let srv = tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let mut req = [0u8; 512];
                // ответ целиком сразу: прокси, который не ждёт клиента, — худший случай для «лишнего» чтения
                let _ = s.read(&mut req).await;
                s.write_all(&answer).await.unwrap();
                // держать до конца: закрыть с непрочитанным — Windows шлёт RST и может стереть «hello» у клиента
                while s.read(&mut req).await.is_ok_and(|n| n > 0) {}
            });
            let mut c = TcpStream::connect(("127.0.0.1", up.port)).await.unwrap();
            handshake(&mut c, &up, "api.anthropic.com", 443).await.unwrap();
            let mut got = [0u8; 5];
            // съели байт — «hello» не дочитать никогда: падаем по времени, а не висим
            tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut got)).await.expect("ответ сайта съеден").unwrap();
            assert_eq!(&got, b"hello", "{proxy}");
            drop(c);
            srv.await.unwrap();
        }
    }
}
