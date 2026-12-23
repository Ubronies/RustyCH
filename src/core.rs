//! Сердце программы: список прокси, «закреплённый» IP, выбор прокси для соединения и проверки.
//!
//! Правила:
//! - трафик Claude идёт только через прокси; ни один не ответил — соединение закрывается, напрямую нельзя;
//! - прокси подходит, только если его выходной IP совпадает с закреплённым (или это разрешено руками);
//! - закреплённый IP — первый проверенный IP основного прокси, его можно сменить кнопкой.
use crate::config::{self, Settings};
use crate::journal::{self, Level};
use crate::path::{self, Way};
use crate::upstream::{self, Upstream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct Proxy {
    pub up: Upstream,
    pub exit_ip: Option<String>,
    /// Где выходной IP: страна, часовой пояс, сеть — один запрос к ip2location на смену IP.
    pub geo: Option<Geo>,
    pub latency_ms: Option<u32>,
    /// Последняя проверка: прокси пускает к Anthropic.
    pub ok: Option<bool>,
    pub error: Option<String>,
    pub way: Option<Way>,
    pub checked: Option<Instant>,
    /// После сбоя соединения какое-то время пробуем его последним.
    pub down_until: Option<Instant>,
}

impl Proxy {
    fn new(up: Upstream) -> Self {
        Proxy { up, exit_ip: None, geo: None, latency_ms: None, ok: None, error: None, way: None, checked: None, down_until: None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fit { Yes, Unknown, OtherIp }

pub struct Core {
    pub settings: Mutex<Settings>,
    pub proxies: Mutex<Vec<Proxy>>,
    /// Через какой прокси (номер) шло последнее соединение Claude.
    pub current: Mutex<Option<usize>>,
    pub way: Mutex<Option<Way>>,
    pub listen_error: Mutex<Option<String>>,
    /// Порт входа Gemini, если мост его слушает (0 — нет).
    pub gemini_port: std::sync::atomic::AtomicU16,
    pub checking: std::sync::atomic::AtomicBool,
    /// Просили проверить, пока шла проверка (например, поменяли список): после неё — ещё круг.
    check_again: std::sync::atomic::AtomicBool,
    last_vpn: Mutex<Option<String>>,
    last_held_note: Mutex<Option<Instant>>,
    pub hosts: Mutex<Vec<HostSeen>>,
}

#[derive(Debug, Clone)]
pub struct HostSeen { pub host: String, pub via_proxy: bool, pub count: u32, pub at: Instant }

static CORE: OnceLock<Arc<Core>> = OnceLock::new();

pub fn core() -> &'static Arc<Core> { CORE.get().expect("core::init не вызван") }

pub fn init(s: Settings) -> &'static Arc<Core> {
    let proxies = s.upstreams().into_iter().map(Proxy::new).collect();
    CORE.get_or_init(|| Arc::new(Core::new(s, proxies)))
}

impl Core {
    fn new(s: Settings, proxies: Vec<Proxy>) -> Core {
        Core {
        settings: Mutex::new(s),
        proxies: Mutex::new(proxies),
        current: Mutex::new(None),
        way: Mutex::new(None),
        listen_error: Mutex::new(None),
        gemini_port: std::sync::atomic::AtomicU16::new(0),
        checking: std::sync::atomic::AtomicBool::new(false),
        check_again: std::sync::atomic::AtomicBool::new(false),
        last_vpn: Mutex::new(None),
        last_held_note: Mutex::new(None),
        hosts: Mutex::new(Vec::new()),
        }
    }
}

pub fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> { m.lock().unwrap_or_else(|e| e.into_inner()) }

impl Core {
    pub fn fit(&self, i: usize) -> Fit {
        let s = lock(&self.settings);
        let p = lock(&self.proxies);
        let Some(p) = p.get(i) else { return Fit::OtherIp };
        match (&s.locked_ip, &p.exit_ip) {
            (Some(l), Some(ip)) if l == ip => Fit::Yes,
            (Some(_), Some(_)) => Fit::OtherIp,
            (None, Some(_)) if i == 0 => Fit::Yes,
            _ => Fit::Unknown,
        }
    }

    /// Можно ли пускать Claude через прокси `i`. Непроверенный — только основной (до первой проверки).
    fn usable(&self, i: usize) -> bool {
        match self.fit(i) {
            Fit::Yes => true,
            Fit::Unknown => i == 0,
            Fit::OtherIp => lock(&self.settings).allow_other_ip,
        }
    }

    /// Очерёдность: подходящие по порядку списка, а «упавшие недавно» — в конец.
    fn order(&self) -> Vec<usize> {
        let n = lock(&self.proxies).len();
        let now = Instant::now();
        let mut v: Vec<usize> = (0..n).filter(|&i| self.usable(i)).collect();
        let p = lock(&self.proxies);
        v.retain(|&i| i < p.len()); // список могли укоротить между замками
        v.sort_by_key(|&i| p[i].down_until.is_some_and(|t| t > now));
        v
    }

    fn index_of(&self, up: &Upstream) -> Option<usize> { lock(&self.proxies).iter().position(|p| &p.up == up) }

    /// Очередь на соединение — сами прокси, не номера: пока ждём ответа (до 18 с), список могут поменять.
    fn queue(&self) -> Vec<Upstream> {
        let order = self.order();
        let p = lock(&self.proxies);
        order.into_iter().filter_map(|i| p.get(i).map(|x| x.up.clone())).collect()
    }

    /// Прокси ещё в списке и годится: его не удалили и он не сменил IP, пока пробовали другие.
    fn still_usable(&self, up: &Upstream) -> bool { self.index_of(up).is_some_and(|i| self.usable(i)) }

    pub fn note_host(&self, host: &str, via_proxy: bool) {
        let mut h = lock(&self.hosts);
        if let Some(e) = h.iter_mut().find(|e| e.host == host) { e.count += 1; e.at = Instant::now(); e.via_proxy = via_proxy; }
        else { h.push(HostSeen { host: host.to_string(), via_proxy, count: 1, at: Instant::now() }); }
        h.sort_by(|a, b| b.at.cmp(&a.at));
        h.truncate(60);
    }

    /// Туннель к `host:port` через прокси (по правилам выше). Ошибка — пускать нельзя.
    pub async fn open(&self, host: &str, port: u16) -> Result<TcpStream, String> {
        let mut last = String::from("нет подходящего прокси");
        for up in self.queue() {
            if !self.still_usable(&up) { continue; }
            match tunnel(&up, host, port).await {
                Ok((s, way)) => {
                    self.switched_to(&up, way);
                    return Ok(s);
                }
                Err(e) => {
                    if let Some(p) = lock(&self.proxies).iter_mut().find(|p| p.up == up) {
                        p.down_until = Some(Instant::now() + Duration::from_secs(30));
                        p.error = Some(e.clone());
                    }
                    last = e;
                }
            }
        }
        let mut t = lock(&self.last_held_note);
        if t.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
            *t = Some(Instant::now());
            journal::add(Level::Bad, format!("Claude без сети: ни один подходящий прокси не ответил ({last}). Напрямую не пускаю."));
        }
        Err(last)
    }

    fn switched_to(&self, up: &Upstream, way: Way) {
        // номер — на момент удачи: пока подключались, список мог сдвинуться
        if let Some(i) = self.index_of(up) {
            let prev = lock(&self.current).replace(i);
            if prev != Some(i) {
                let label = up.label();
                match (prev, i) {
                    (None, _) => {}
                    (_, 0) => journal::add(Level::Good, format!("Вернулся на основной прокси ({label})")),
                    _ => journal::add(Level::Warn, format!("Основной не отвечает — перешёл на резерв {i} ({label})")),
                }
            }
        }
        let prev_way = lock(&self.way).replace(way.clone());
        if prev_way.as_ref() != Some(&way) {
            let lvl = if matches!(way, Way::Through { .. }) { Level::Warn } else { Level::Info };
            journal::add(lvl, format!("Путь до прокси: {}", way.text().to_lowercase()));
        }
    }

    /// Перечитать настройки (их поменяло окно): прокси, режим, порт. Проверки знакомых прокси не теряем.
    pub fn reload(&self) {
        // файл не открылся — остаёмся на прежних: чистые настройки оставили бы Claude без прокси
        let s = match config::try_load() {
            Ok(s) => s,
            Err(e) => { journal::add(Level::Bad, format!("Настройки не прочитались ({e}), мост работает на прежних")); return; }
        };
        let ups = s.upstreams();
        let old = lock(&self.proxies).clone();
        let changed = old.iter().map(|p| &p.up).ne(ups.iter());
        let new = ups.into_iter().map(|u| old.iter().find(|p| p.up == u).cloned().unwrap_or_else(|| Proxy::new(u))).collect();
        *lock(&self.proxies) = new;
        if changed { *lock(&self.current) = None; }
        *lock(&self.settings) = s;
    }

    /// Закрепить IP, с которым сейчас выходит основной прокси.
    pub fn relock(&self) {
        let ip = lock(&self.proxies).first().and_then(|p| p.exit_ip.clone());
        if let Some(ip) = ip {
            lock(&self.settings).locked_ip = Some(ip.clone());
            let keep = ip.clone();
            config::update(|s| s.locked_ip = Some(keep));
            journal::add(Level::Info, format!("Закреплён IP {ip}"));
        }
    }
}

/// Строка прокси обратно (для хранения).
pub fn url_of(u: &Upstream) -> String {
    let scheme = match u.kind { upstream::Kind::Http => "http", upstream::Kind::Socks5 => "socks5" };
    // пробел — тоже: `Upstream::parse` делит по нему «ip:порт логин:пароль»
    let esc = |s: &str| s.replace('%', "%25").replace('@', "%40").replace(':', "%3A").replace(' ', "%20");
    let host = if u.host.contains(':') { format!("[{}]", u.host) } else { u.host.clone() };
    if u.user.is_empty() { format!("{scheme}://{host}:{}", u.port) }
    else { format!("{scheme}://{}:{}@{host}:{}", esc(&u.user), esc(&u.pass), u.port) }
}

async fn tunnel(up: &Upstream, host: &str, port: u16) -> Result<(TcpStream, Way), String> {
    let (mut s, way) = path::connect(&up.host, up.port).await.map_err(|e| format!("до прокси не дошёл: {e}"))?;
    upstream::handshake(&mut s, up, host, port).await?;
    Ok((s, way))
}

// ─── Проверки ────────────────────────────────────────────────────

/// GET по http через туннель к `host:80`; тело ответа.
async fn http_get(up: &Upstream, host: &str, path: &str) -> Result<(String, Way, u32), String> {
    let t0 = Instant::now();
    let (mut s, way) = tunnel(up, host, 80).await?;
    let ms = t0.elapsed().as_millis() as u32;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.take(64 * 1024).read_to_end(&mut buf)).await
        .map_err(|_| "сайт проверки не ответил".to_string())?.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").ok_or("пустой ответ")?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(format!("сайт проверки ответил: {}", head.lines().next().unwrap_or("")));
    }
    // shortcut: chunked не разбираем — берём первую строку, похожую на IP / JSON
    Ok((body.to_string(), way, ms))
}

fn pick_ip(body: &str) -> Option<String> {
    body.split(|c: char| c.is_whitespace()).find_map(|w| w.trim().parse::<std::net::IpAddr>().ok()).map(|ip| ip.to_string())
}

async fn exit_ip(up: &Upstream) -> Result<(String, Way, u32), String> {
    let mut last = String::new();
    for (host, path) in [("api.ipify.org", "/"), ("icanhazip.com", "/"), ("ifconfig.me", "/ip")] {
        match http_get(up, host, path).await {
            Ok((body, way, ms)) => match pick_ip(&body) { Some(ip) => return Ok((ip, way, ms)), None => last = "сайт проверки не дал IP".into() },
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Geo {
    /// ISO («IL»): по нему окно рисует флаг
    pub code: String,
    /// на языке Windows («Израиль»)
    pub name: String,
    /// смещение от UTC в минутах сейчас («+02:00» → 120)
    pub tz: Option<i32>,
    /// сеть-владелец адреса («Cloud Lease Ltd»): по ней видно датацентр
    pub net: Option<String>,
    /// ip2location считает адрес прокси
    pub is_proxy: bool,
}

/// ip2location (без ключа, 1000 запросов в день с IP — у нас один запрос на смену IP прокси)
/// точнее ip-api для адресов датацентров. Тип адреса (usage_type) без ключа не отдаёт.
async fn geo(up: &Upstream, ip: &str) -> Option<Geo> {
    let (body, _, _) = http_get(up, "api.ip2location.io", &format!("/?ip={ip}")).await.ok()?;
    parse_geo(&body)
}

fn parse_geo(body: &str) -> Option<Geo> {
    let start = body.find('{')?;
    let v: serde_json::Value = serde_json::from_str(body[start..].trim_end_matches(|c| c != '}')).ok()?;
    // для частных адресов ip2location отдаёт «-»
    let code = v["country_code"].as_str().filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()))?.to_ascii_uppercase();
    let name = crate::winsys::country_name(&code).or_else(|| v["country_name"].as_str().map(String::from))?;
    let tz = v["time_zone"].as_str().and_then(parse_tz);
    let net = v["as"].as_str().map(str::trim).filter(|s| !s.is_empty() && *s != "-").map(String::from);
    Some(Geo { code, name, tz, net, is_proxy: v["is_proxy"].as_bool() == Some(true) })
}

/// «+05:30» → 330, «-03:00» → -180
fn parse_tz(s: &str) -> Option<i32> {
    let (sign, rest) = match s.as_bytes().first()? { b'+' => (1, &s[1..]), b'-' => (-1, &s[1..]), _ => return None };
    let (h, m) = rest.split_once(':')?;
    let (h, m): (i32, i32) = (h.parse().ok()?, m.parse().ok()?);
    (h <= 14 && m < 60).then_some(sign * (h * 60 + m))
}

async fn check_one(i: usize) {
    let c = core();
    let Some(up) = lock(&c.proxies).get(i).map(|p| p.up.clone()) else { return };
    let res = exit_ip(&up).await;
    // до Anthropic: прокси открывает туннель на api.anthropic.com:443 (TLS не нужен — проверяем путь)
    let anth = match &res {
        Ok(_) => tunnel(&up, "api.anthropic.com", 443).await.map(|_| ()),
        Err(e) => Err(e.clone()),
    };
    let known = lock(&c.proxies).get(i).and_then(|p| p.geo.clone().zip(p.exit_ip.clone()));
    let ctry = match &res {
        Ok((ip, _, _)) => match known { Some((g, kip)) if &kip == ip => Some(g), _ => geo(&up, ip).await },
        Err(_) => None,
    };
    let label = up.label();
    let fit_before = c.fit(i);
    let mut lock_now = None;
    {
        let mut ps = lock(&c.proxies);
        let Some(p) = ps.get_mut(i) else { return };
        if p.up != up { return; } // список поменяли во время проверки
        p.checked = Some(Instant::now());
        match &res {
            Ok((ip, way, ms)) => {
                if let Some(old) = &p.exit_ip && old != ip {
                    journal::add(Level::Warn, format!("У прокси {label} сменился выходной IP: {old} → {ip}"));
                }
                p.exit_ip = Some(ip.clone());
                p.latency_ms = Some(*ms);
                p.way = Some(way.clone());
                p.geo = ctry;
                if i == 0 { lock_now = Some(ip.clone()); }
            }
            Err(_) => { p.latency_ms = None; }
        }
        let was = p.ok;
        p.ok = Some(anth.is_ok());
        p.error = anth.as_ref().err().cloned();
        if anth.is_ok() { p.down_until = None; }
        match (was, anth.is_ok()) {
            (Some(true), false) => journal::add(Level::Bad, format!("Прокси {label} перестал отвечать: {}", p.error.clone().unwrap_or_default())),
            (Some(false), true) => journal::add(Level::Good, format!("Прокси {label} снова работает")),
            (None, false) => journal::add(Level::Warn, format!("Прокси {label} не отвечает: {}", p.error.clone().unwrap_or_default())),
            _ => {}
        }
    }
    // первый проверенный IP основного — закрепляем
    if let Some(ip) = lock_now {
        let first = lock(&c.settings).locked_ip.is_none();
        if first {
            lock(&c.settings).locked_ip = Some(ip.clone());
            let keep = ip.clone();
            config::update(|s| s.locked_ip = Some(keep));
            journal::add(Level::Good, format!("Claude закреплён за IP {ip}"));
        }
    }
    // только при переходе: проверка раз в минуту иначе засыпала бы журнал одной строкой
    if c.fit(i) == Fit::OtherIp && fit_before != Fit::OtherIp {
        // замки по одному: fit() берёт настройки, потом прокси — держать прокси и ждать настройки нельзя (взаимная блокировка)
        let ip = lock(&c.proxies).get(i).and_then(|p| p.exit_ip.clone()).unwrap_or_default();
        let locked = lock(&c.settings).locked_ip.clone().unwrap_or_default();
        journal::add(Level::Warn, format!("Прокси {label} выходит с {ip}, а закреплён {locked} — Claude через него не пускаю"));
    }
}

/// Проверить все прокси сейчас (параллельно).
pub async fn check_all() {
    let c = core();
    if c.checking.swap(true, Ordering::SeqCst) { c.check_again.store(true, Ordering::SeqCst); return; }
    loop {
        c.check_again.store(false, Ordering::SeqCst);
        let n = lock(&c.proxies).len();
        let tasks: Vec<_> = (0..n).map(|i| tokio::spawn(check_one(i))).collect();
        for t in tasks { let _ = t.await; }
        if !c.check_again.load(Ordering::SeqCst) { break; }
    }
    c.checking.store(false, Ordering::SeqCst);
}

/// Фон: проверки раз в минуту, VPN — раз в 5 с.
pub async fn watch() {
    let mut tick = 0u32;
    loop {
        if tick.is_multiple_of(12) { check_all().await; }
        let vpn = tokio::task::spawn_blocking(path::vpn).await.ok().flatten().map(|b| b.tunnel);
        let c = core();
        let prev = std::mem::replace(&mut *lock(&c.last_vpn), vpn.clone());
        if prev != vpn {
            match &vpn {
                Some(v) => journal::add(Level::Info, format!("Включился VPN «{v}» — веду Claude к прокси мимо него")),
                None if prev.is_some() => journal::add(Level::Info, "VPN выключен — к прокси напрямую"),
                None => {}
            }
            if tick > 0 { tokio::spawn(check_all()); }
        }
        tick += 1;
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

// ─── Снимок для окна ─────────────────────────────────────────────
// Мост — отдельный процесс; окно раз в секунду читает этот снимок из status.json (см. link.rs).

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct ProxySnap {
    /// «HTTP · host:port» — без логина и пароля
    pub label: String,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub geo: Option<Geo>,
    pub latency_ms: Option<u32>,
    pub ok: Option<bool>,
    pub error: Option<String>,
    pub way: Option<String>,
    /// 0 — IP совпадает с закреплённым, 1 — неизвестно, 2 — другой IP
    pub fit: u8,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct HostSnap { pub host: String, pub via_proxy: bool, pub count: u32, pub secs_ago: u64 }

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Snap {
    pub version: String,
    pub pid: u32,
    /// когда записан (секунды Unix): старый снимок — мост завис или умер
    pub at: u64,
    pub port: u16,
    pub listen_error: Option<String>,
    /// Мост слушает вход Gemini (0 — нет; старый мост этого поля не пишет).
    #[serde(default)]
    pub gemini_port: u16,
    pub checking: bool,
    pub current: Option<usize>,
    /// 0 — напрямую, 1 — мимо VPN, 2 — через VPN
    pub way: u8,
    pub vpn: String,
    pub locked_ip: Option<String>,
    pub allow_other_ip: bool,
    pub proxies: Vec<ProxySnap>,
    pub hosts: Vec<HostSnap>,
}

pub fn unix_now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) }

pub fn snapshot() -> Snap {
    let c = core();
    let s = lock(&c.settings).clone();
    let n = lock(&c.proxies).len();
    let fits: Vec<u8> = (0..n).map(|i| match c.fit(i) { Fit::Yes => 0, Fit::Unknown => 1, Fit::OtherIp => 2 }).collect();
    let proxies = lock(&c.proxies).iter().zip(fits).map(|(p, fit)| ProxySnap {
        label: p.up.label(), exit_ip: p.exit_ip.clone(), country: p.geo.as_ref().map(|g| g.name.clone()), country_code: p.geo.as_ref().map(|g| g.code.clone()), geo: p.geo.clone(), latency_ms: p.latency_ms,
        ok: p.ok, error: p.error.clone(), way: p.way.as_ref().map(Way::text), fit,
    }).collect();
    let (way, vpn) = match lock(&c.way).clone() {
        Some(Way::Around { vpn, .. }) => (1, vpn),
        Some(Way::Through { vpn }) => (2, vpn),
        _ => (0, String::new()),
    };
    Snap {
        version: env!("CARGO_PKG_VERSION").into(), pid: std::process::id(), at: unix_now(), port: s.port,
        listen_error: lock(&c.listen_error).clone(), gemini_port: c.gemini_port.load(Ordering::Relaxed), checking: c.checking.load(Ordering::Relaxed),
        current: *lock(&c.current), way, vpn,
        locked_ip: s.locked_ip, allow_other_ip: s.allow_other_ip, proxies,
        hosts: lock(&c.hosts).iter().map(|h| HostSnap { host: h.host.clone(), via_proxy: h.via_proxy, count: h.count, secs_ago: h.at.elapsed().as_secs() }).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Главное правило: Claude идёт только через прокси с закреплённым IP.
    #[test]
    fn only_locked_ip_is_usable() {
        let px = |ip: Option<&str>| {
            let mut p = Proxy::new(Upstream::parse("1.2.3.4:80").unwrap());
            p.exit_ip = ip.map(String::from);
            p
        };
        let mut s = Settings::fresh();
        // до проверок: только основной, резерв — нет
        let c = Core::new(s.clone(), vec![px(None), px(None)]);
        assert!(c.usable(0) && !c.usable(1));
        // закреплён IP основного: резерв с тем же IP — да, с другим — нет
        s.locked_ip = Some("203.0.113.7".into());
        let c = Core::new(s.clone(), vec![px(Some("203.0.113.7")), px(Some("203.0.113.7")), px(Some("198.51.100.1"))]);
        assert_eq!((c.usable(0), c.usable(1), c.usable(2)), (true, true, false));
        // у основного сменился IP — и он больше не годится
        let c = Core::new(s.clone(), vec![px(Some("198.51.100.1"))]);
        assert!(!c.usable(0));
        assert_eq!(c.order(), Vec::<usize>::new());
        // другой IP разрешили руками
        s.allow_other_ip = true;
        let c = Core::new(s, vec![px(Some("198.51.100.1"))]);
        assert!(c.usable(0));
    }

    /// Список поменяли, пока мост ждал ответа прокси: очередь не съезжает на прокси с другим IP.
    #[test]
    fn queue_survives_list_change() {
        let px = |addr: &str, ip: &str| { let mut p = Proxy::new(Upstream::parse(addr).unwrap()); p.exit_ip = Some(ip.into()); p };
        let mut s = Settings::fresh();
        s.locked_ip = Some("203.0.113.7".into());
        let c = Core::new(s, vec![px("192.0.2.1:80", "203.0.113.7"), px("192.0.2.2:80", "203.0.113.7"), px("192.0.2.3:80", "198.51.100.1")]);
        let q = c.queue();
        assert_eq!(q.iter().map(|u| u.host.as_str()).collect::<Vec<_>>(), ["192.0.2.1", "192.0.2.2"]);
        // пока ждали первый, его удалили: второй годится и сдвинулся на 0, третий (другой IP) так и не в очереди
        lock(&c.proxies).remove(0);
        assert!(!c.still_usable(&q[0]) && c.still_usable(&q[1]));
        assert_eq!(c.index_of(&q[1]), Some(0));
        // а теперь второй сменил IP — тоже мимо
        lock(&c.proxies)[0].exit_ip = Some("198.51.100.1".into());
        assert!(!c.still_usable(&q[1]));
    }

    #[test]
    fn url_roundtrip_and_ip_pick() {
        for s in ["socks5://us%40er:p:ss@1.2.3.4:1080", "1.2.3.4:1080 user:pa ss", "http://user:p%20%25@1.2.3.4:1080"] {
            let u = Upstream::parse(s).unwrap();
            assert_eq!(Upstream::parse(&url_of(&u)).unwrap(), u, "{s}");
        }
        assert_eq!(pick_ip("203.0.113.7\n").as_deref(), Some("203.0.113.7"));
        assert_eq!(pick_ip("<html>"), None);
    }

    #[test]
    fn geo_from_ip2location() {
        let g = parse_geo(r#"{"ip":"203.0.113.23","country_code":"IL","country_name":"Israel","time_zone":"+02:00","as":"Cloud Lease Ltd","is_proxy":false,"message":"Limit"}"#).unwrap();
        assert_eq!((g.code.as_str(), g.tz, g.net.as_deref(), g.is_proxy), ("IL", Some(120), Some("Cloud Lease Ltd"), false));
        assert!(!g.name.is_empty());
        assert_eq!(parse_geo(r#"{"ip":"10.0.0.1","country_code":"-","country_name":"-"}"#), None);
        assert_eq!(parse_geo("<html>"), None);
        assert_eq!((parse_tz("-03:30"), parse_tz("+00:00"), parse_tz("03:00"), parse_tz("+99:00")), (Some(-210), Some(0), None, None));
    }
}
