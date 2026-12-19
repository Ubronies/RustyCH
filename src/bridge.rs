//! Мост: HTTP-прокси на 127.0.0.1:<порт>. Claude Code приходит сюда через HTTPS_PROXY.
//! Anthropic (и всё, если режим «всё через прокси») — через `Core::open`, остальное напрямую,
//! внутренние адреса (локалка, VPN компании) — всегда напрямую.
use crate::config::Mode;
use crate::core::{core, lock};
use std::net::IpAddr;
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Домены Claude: сам сервис и его сторонние сборщики (список — из Clod Helper, tasks.rs).
pub const ANTHROPIC: &[&str] = &[
    "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com",
    // телеметрия Claude Code на сторонних сервисах: иначе уходила бы с настоящего IP
    "o1158394.ingest.us.sentry.io", "http-intake.logs.us5.datadoghq.com", "browser-intake-us5-datadoghq.com", "cdn.growthbook.io",
    // антифрод Sift на claude.ai: отпечаток устройства должен уходить с того же IP
    "sift.com", "siftscience.com", "hexagon-cdn.com", "hexagon-analytics.com",
];

/// Сети Anthropic (их же закрывает защита в брандмауэре).
pub const ANTHROPIC_NETS: &[(&str, u8)] = &[("160.79.104.0", 21), ("2607:6bc0::", 48)];

fn in_net(ip: IpAddr, net: &str, bits: u8) -> bool {
    match (ip, net.parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(n))) => {
            let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(a) & m == u32::from(n) & m
        }
        (IpAddr::V6(a), Ok(IpAddr::V6(n))) => {
            let m = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(a) & m == u128::from(n) & m
        }
        _ => false,
    }
}

/// Gemini (приложение, сайт, AI Studio, API) и Antigravity — из Clod Helper (tasks.rs). Включаются выключателем «Gemini».
/// robinfrontend-pa — сервер GeminiConnector, businessaicode — модель Antigravity для рабочих аккаунтов (строки в их exe).
pub const GOOGLE: &[&str] = &[
    "gemini.google.com", "gemini.google", "aistudio.google.com", "generativelanguage.googleapis.com", "ai.google.dev",
    "robinfrontend-pa.googleapis.com",
    "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "aicode.googleapis.com", "businessaicode.googleapis.com",
];

fn listed(host: &str, list: &[&str]) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    list.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

pub fn is_anthropic(host: &str) -> bool {
    if let Ok(ip) = host.trim_end_matches('.').parse::<IpAddr>() { return ANTHROPIC_NETS.iter().any(|(n, b)| in_net(ip, n, *b)); }
    listed(host, ANTHROPIC)
}

/// Локалка, VPN компании и имена без точки: прокси их не знает (отвечал бы 403).
pub fn is_internal(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local() || in_net(ip, "100.64.0.0", 10),
            IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
        };
    }
    !h.contains('.') || h.ends_with(".local") || h.ends_with(".lan") || h.ends_with(".internal") || h.ends_with(".home.arpa")
}

pub fn via_proxy(host: &str, mode: Mode, gemini: bool) -> bool {
    if is_anthropic(host) || (gemini && listed(host, GOOGLE)) { return true; }
    if is_internal(host) { return false; }
    mode == Mode::All
}

static TASK: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

/// Слушать порт; прошлый (абортнутый) слушатель отпускает его не мгновенно — пробуем 2 с.
async fn bind(port: u16) -> Result<TcpListener, String> {
    let mut tries = 0;
    loop {
        match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => return Ok(l),
            Err(_) if tries < 10 => { tries += 1; tokio::time::sleep(std::time::Duration::from_millis(200)).await; }
            Err(e) => return Err(format!("Порт {port} занят или недоступен: {e}")),
        }
    }
}

/// Вход моста: Claude Code (умный режим), Claude Desktop и Gemini (всё через прокси).
#[derive(Clone, Copy, PartialEq)]
enum Entry { Code, Desktop, Gemini }

async fn accept(l: TcpListener, entry: Entry) {
    loop {
        // ошибка accept (кончились сокеты) — пауза, иначе цикл займёт ядро целиком
        let Ok((s, _)) = l.accept().await else { tokio::time::sleep(std::time::Duration::from_millis(100)).await; continue };
        tokio::spawn(handle(s, entry));
    }
}

/// (Пере)запустить мост: `port` — для Claude Code, `port + 1` — для Claude Desktop, `port + 2` — для Gemini,
/// если он включён. Ошибка привязки входов Claude видна в `Core::listen_error`.
pub fn restart(rt: &tokio::runtime::Handle, port: u16, gemini: bool) {
    if let Some(t) = lock(&TASK).take() { t.abort(); }
    let desktop = crate::guard::desktop_port(port);
    let h = rt.spawn(async move {
        let (code, desk) = (bind(port).await, bind(desktop).await);
        let (code, desk) = match (code, desk) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                crate::journal::add(crate::journal::Level::Bad, e.clone());
                *lock(&core().listen_error) = Some(e);
                return;
            }
        };
        *lock(&core().listen_error) = None;
        // вход Gemini не обязателен: занятый порт не должен оставить без сети Claude
        let gport = crate::gemini::port(port);
        let gem = if gemini { bind(gport).await.inspect_err(|e| crate::journal::add(crate::journal::Level::Bad, e.clone())).ok() } else { None };
        core().gemini_port.store(if gem.is_some() { gport } else { 0 }, std::sync::atomic::Ordering::Relaxed);
        let g = if gem.is_some() { format!(" и :{gport} (Gemini)") } else { String::new() };
        crate::journal::add(crate::journal::Level::Info, format!("Мост слушает 127.0.0.1:{port} (Claude Code), :{desktop} (Claude Desktop){g}"));
        // abort этой задачи останавливает все слушатели
        tokio::join!(accept(code, Entry::Code), accept(desk, Entry::Desktop), async { if let Some(l) = gem { accept(l, Entry::Gemini).await } });
    });
    *lock(&TASK) = Some(h);
}

async fn read_head(s: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(std::time::Duration::from_secs(30), s.read(&mut chunk)).await.ok()?.ok()?;
        if n == 0 { return None; }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return Some((buf, rest));
        }
        if buf.len() > 64 * 1024 { return None; }
    }
}

/// `host:port` → (host, port); IPv6 в скобках.
pub fn split_authority(a: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(r) = a.strip_prefix('[') {
        let (h, tail) = r.split_once(']')?;
        let port = tail.strip_prefix(':').map(|p| p.parse().ok()).unwrap_or(Some(default_port))?;
        return Some((h.to_string(), port));
    }
    match a.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_string(), p.parse().ok()?)),
        _ => Some((a.to_string(), default_port)),
    }
}

/// Заголовки запроса без Proxy-*, со строкой запроса в обычном виде (`GET /path`) и `Connection: close`:
/// дальше мост только перекачивает байты, и следующий запрос клиента по этому же соединению
/// (возможно, к другому сайту) ушёл бы первому сайту. Закрыв соединение, клиент откроет новое.
fn origin_form(head: &[u8], path: &str, method: &str, version: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let mut out = format!("{method} {path} {version}\r\n");
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() { continue; }
        let l = line.to_ascii_lowercase();
        if l.starts_with("proxy-") || l.starts_with("connection:") || l.starts_with("keep-alive:") { continue; }
        out += line;
        out += "\r\n";
    }
    out += "Connection: close\r\n\r\n";
    out.into_bytes()
}

/// Claude Desktop и Gemini: весь их трафик — это сам сервис, поэтому всё через прокси
/// (внутренние адреса — напрямую, как в режиме «всё через прокси»). Вход Gemini ещё и отдаёт PAC для Windows.
async fn handle(mut client: TcpStream, entry: Entry) {
    let _ = client.set_nodelay(true);
    let Some((head, early)) = read_head(&mut client).await else { return };
    let first = String::from_utf8_lossy(&head[..head.iter().position(|&b| b == b'\r').unwrap_or(head.len())]).into_owned();
    let mut parts = first.split_whitespace();
    let (Some(method), Some(target), version) = (parts.next(), parts.next(), parts.next().unwrap_or("HTTP/1.1")) else { return };
    let connect = method.eq_ignore_ascii_case("CONNECT");
    let (host, port, request) = if connect {
        let Some((h, p)) = split_authority(target, 443) else { return reply(&mut client, 400).await };
        (h, p, None)
    } else if let Some(rest) = target.strip_prefix("http://") {
        let (auth, path) = rest.split_once('/').map(|(a, p)| (a, format!("/{p}"))).unwrap_or((rest, "/".into()));
        let Some((h, p)) = split_authority(auth, 80) else { return reply(&mut client, 400).await };
        (h, p, Some(origin_form(&head, &path, method, version)))
    } else if entry == Entry::Gemini && method == "GET" && target.starts_with("/gemini.pac") {
        let body = crate::gemini::pac(lock(&core().settings).port);
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", body.len());
        return answer(&mut client, head + &body).await;
    } else {
        // запрос не к прокси (например, страница в браузере стучится на 127.0.0.1) — не обслуживаем
        return reply(&mut client, 400).await;
    };
    let c = core();
    let (mode, gemini) = if entry == Entry::Code { let s = lock(&c.settings); (s.mode, s.gemini) } else { (Mode::All, false) };
    let mut proxied = via_proxy(&host, mode, gemini);
    // режим «всё через прокси»: имя, которое ведёт во внутреннюю сеть (corp.example.ru → 10.x), — напрямую
    if proxied && !is_anthropic(&host) && !listed(&host, GOOGLE)
        && let Ok(mut a) = tokio::net::lookup_host((host.as_str(), port)).await
        && a.any(|x| is_internal(&x.ip().to_string()))
    {
        proxied = false;
    }
    c.note_host(&host, proxied);
    let server = if proxied {
        c.open(&host, port).await.ok()
    } else {
        tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect((host.as_str(), port))).await.ok().and_then(|r| r.ok())
    };
    let Some(mut server) = server else { return reply(&mut client, 502).await };
    let _ = server.set_nodelay(true);
    if connect {
        if client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.is_err() { return; }
    } else if let Some(req) = request {
        if server.write_all(&req).await.is_err() { return; }
    }
    if !early.is_empty() && server.write_all(&early).await.is_err() { return; }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
}

async fn reply(s: &mut TcpStream, code: u16) {
    let text = match code { 400 => "Bad Request", _ => "Bad Gateway" };
    answer(s, format!("HTTP/1.1 {code} {text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
}

/// Ответ самого моста. Сразу после записи сокет не закрываем: на ПК с фильтром трафика (на рабочем ПК Rusty —
/// вероятно, раздельный туннель AmneziaVPN) Windows тогда иногда шлёт RST и ответ теряется целиком.
/// Проба 19.12.2026 на голых сокетах: без паузы ~10% ответов пропало, с паузой 20 мс — ни одного из 300.
async fn answer(s: &mut TcpStream, text: String) {
    let _ = s.write_all(text.as_bytes()).await;
    let _ = s.shutdown().await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing() {
        assert!(is_anthropic("api.anthropic.com"));
        assert!(is_anthropic("CLAUDE.AI."));
        assert!(is_anthropic("160.79.104.10"));
        assert!(!is_anthropic("notanthropic.com"));
        assert!(via_proxy("statsig.anthropic.com", Mode::Smart, false));
        assert!(!via_proxy("github.com", Mode::Smart, false));
        assert!(via_proxy("github.com", Mode::All, false));
        for h in ["192.168.9.44", "10.0.10.20", "localhost", "corp", "printer.local", "100.100.1.1", "::1"] {
            assert!(!via_proxy(h, Mode::All, false), "{h}");
        }
        // Gemini: адреса Google через прокси, только когда он включён, и не вся google.com
        assert!(!via_proxy("gemini.google.com", Mode::Smart, false));
        assert!(via_proxy("Gemini.Google.com.", Mode::Smart, true));
        assert!(via_proxy("daily-cloudcode-pa.googleapis.com", Mode::Smart, true));
        assert!(!via_proxy("www.google.com", Mode::Smart, true));
        assert!(!via_proxy("notgemini.google.com", Mode::Smart, true));
    }

    /// PAC отдаёт только вход Gemini; страница в браузере, стучащаяся на 127.0.0.1, получает 400.
    #[tokio::test]
    async fn pac_only_on_gemini_entry() {
        crate::core::init(crate::config::Settings::fresh());
        async fn ask(entry: Entry, req: &str) -> String {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(handle(s, entry));
            c.write_all(req.as_bytes()).await.unwrap();
            let mut out = String::new();
            // 5 с: первый запуск свежесобранного теста Defender иногда держит дольше 2 с
            tokio::time::timeout(std::time::Duration::from_secs(5), c.read_to_string(&mut out)).await.unwrap().unwrap();
            out
        }
        let pac = ask(Entry::Gemini, "GET /gemini.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await;
        assert!(pac.starts_with("HTTP/1.1 200") && pac.contains("FindProxyForURL") && pac.contains("\"gemini.google.com\""), "{pac}");
        assert!(ask(Entry::Code, "GET /gemini.pac HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 400"));
        assert!(ask(Entry::Gemini, "GET /other HTTP/1.1\r\n\r\n").await.starts_with("HTTP/1.1 400"));
    }

    #[test]
    fn authority_and_origin_form() {
        assert_eq!(split_authority("api.anthropic.com:443", 1), Some(("api.anthropic.com".into(), 443)));
        assert_eq!(split_authority("[::1]:8080", 1), Some(("::1".into(), 8080)));
        assert_eq!(split_authority("example.com", 80), Some(("example.com".into(), 80)));
        let h = b"GET http://a.com/x HTTP/1.1\r\nHost: a.com\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\r\n";
        let o = String::from_utf8(origin_form(h, "/x", "GET", "HTTP/1.1")).unwrap();
        assert_eq!(o, "GET /x HTTP/1.1\r\nHost: a.com\r\nConnection: close\r\n\r\n");
    }
}
