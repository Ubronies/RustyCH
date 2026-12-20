//! Как дойти до прокси, когда включён VPN. Идея из Clod Helper (bridge/src/bypass.rs, MIT):
//! сокет привязывается к физической сетевой карте (Windows — IP_UNICAST_IF, macOS — IP_BOUND_IF) и идёт мимо туннеля; не вышло —
//! параллельно обычным путём, то есть через сам VPN. Выход в интернет в обоих случаях — прокси,
//! поэтому IP для Claude не меняется. Мимо прокси этот модуль не ходит никогда.
use crate::route_table::{self, Bypass};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Сколько ждём путь мимо VPN, прежде чем параллельно пробовать через VPN.
const HEAD_START: Duration = Duration::from_millis(1500);
const ROUTE_TTL: Duration = Duration::from_secs(5);
/// Мимо VPN не пускают (kill switch) — столько ходим сразу через VPN, потом пробуем снова.
const PREFER_VPN_FOR: Duration = Duration::from_secs(10 * 60);
/// Привязанный сокет отказал быстрее — это запрет системы/VPN, а не медленная сеть.
const LOCAL_REFUSAL: Duration = Duration::from_millis(300);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Way {
    /// VPN нет — обычный путь.
    Direct,
    /// VPN есть, идём мимо него через физическую карту.
    Around { vpn: String, iface: String },
    /// VPN не пускает мимо себя — идём к прокси через него.
    Through { vpn: String },
}

impl Way {
    pub fn text(&self) -> String {
        match self {
            Way::Direct => "Напрямую до прокси".into(),
            Way::Around { vpn, iface } => format!("Мимо VPN «{vpn}» через {iface}"),
            Way::Through { vpn } => format!("Через VPN «{vpn}» до прокси"),
        }
    }
}

struct Memo { route: Option<Bypass>, checked: Option<Instant>, prefer_vpn_until: Option<Instant> }

static MEMO: Mutex<Memo> = Mutex::new(Memo { route: None, checked: None, prefer_vpn_until: None });

fn memo() -> std::sync::MutexGuard<'static, Memo> { MEMO.lock().unwrap_or_else(|e| e.into_inner()) }

/// Есть ли VPN и через какую карту его обходить (таблица маршрутов, кэш на 5 с).
pub fn vpn() -> Option<Bypass> {
    let mut m = memo();
    if m.checked.is_none_or(|t| t.elapsed() > ROUTE_TTL) {
        let fresh = route_table::detect();
        if fresh.as_ref().map(|b| b.tunnel_index) != m.route.as_ref().map(|b| b.tunnel_index) {
            // VPN сменился — прошлое «мимо не пускают» к нему не относится
            m.prefer_vpn_until = None;
        }
        m.route = fresh;
        m.checked = Some(Instant::now());
    }
    m.route.clone()
}

async fn resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    // shortcut: обход VPN только по IPv4 (как в оригинале); адрес прокси по имени резолвим системой
    let all: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    Ok(all)
}

async fn plain(addrs: &[SocketAddr]) -> std::io::Result<TcpStream> {
    let mut last = std::io::Error::other("нет адреса");
    for a in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = e,
            Err(_) => last = std::io::Error::new(std::io::ErrorKind::TimedOut, "прокси не ответил"),
        }
    }
    Err(last)
}

async fn bound(addrs: &[SocketAddr], index: u32) -> std::io::Result<TcpStream> {
    let v4 = addrs.iter().find(|a| a.is_ipv4()).ok_or_else(|| std::io::Error::other("нет IPv4-адреса прокси"))?;
    let sock = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    bind_to_interface(&sock, index)?;
    sock.set_nonblocking(true)?;
    let std: std::net::TcpStream = sock.into();
    let ts = tokio::net::TcpSocket::from_std_stream(std);
    match tokio::time::timeout(CONNECT_TIMEOUT, ts.connect(*v4)).await {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "мимо VPN прокси не ответил")),
    }
}

/// macOS: IP_BOUND_IF — сокет уходит в маршрут этого интерфейса, мимо туннеля (как в Clod Helper).
#[cfg(target_os = "macos")]
fn bind_to_interface(sock: &socket2::Socket, index: u32) -> std::io::Result<()> {
    sock.bind_device_by_index_v4(std::num::NonZeroU32::new(index))
}

#[cfg(windows)]
fn bind_to_interface(sock: &socket2::Socket, index: u32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{IP_UNICAST_IF, IPPROTO_IP, setsockopt};
    // IP_UNICAST_IF для IPv4 ждёт номер интерфейса в сетевом порядке байт
    let v: u32 = index.to_be();
    // SAFETY: живой сокет, указатель на u32 и его размер
    let rc = unsafe { setsockopt(sock.as_raw_socket() as usize, IPPROTO_IP, IP_UNICAST_IF, (&v as *const u32).cast(), 4) };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// TCP до прокси: без VPN — обычно; с VPN — сначала мимо него, потом параллельно через него.
pub async fn connect(host: &str, port: u16) -> std::io::Result<(TcpStream, Way)> {
    let addrs = resolve(host, port).await?;
    let Some(b) = tokio::task::spawn_blocking(vpn).await.ok().flatten() else {
        return plain(&addrs).await.map(|s| (s, Way::Direct));
    };
    let around = Way::Around { vpn: b.tunnel.clone(), iface: b.iface.clone() };
    let through = Way::Through { vpn: b.tunnel.clone() };
    if memo().prefer_vpn_until.is_some_and(|t| Instant::now() < t) {
        return plain(&addrs).await.map(|s| (s, through));
    }
    let started = Instant::now();
    let by = bound(&addrs, b.index);
    tokio::pin!(by);
    // фора пути мимо VPN
    tokio::select! {
        r = &mut by => match r {
            Ok(s) => return Ok((s, around)),
            Err(_) => {
                if started.elapsed() < LOCAL_REFUSAL { memo().prefer_vpn_until = Some(Instant::now() + PREFER_VPN_FOR); }
                return plain(&addrs).await.map(|s| (s, through));
            }
        },
        _ = tokio::time::sleep(HEAD_START) => {}
    }
    let pl = plain(&addrs);
    tokio::pin!(pl);
    // гонка: кто первый соединился, тот и путь; ошибка одного — ждём второго
    let (mut by_done, mut pl_done) = (false, false);
    let mut last = std::io::Error::other("прокси не ответил ни мимо VPN, ни через него");
    while !(by_done && pl_done) {
        tokio::select! {
            r = &mut by, if !by_done => match r { Ok(s) => return Ok((s, around)), Err(e) => { by_done = true; last = e; } },
            r = &mut pl, if !pl_done => match r { Ok(s) => return Ok((s, through)), Err(e) => { pl_done = true; last = e; } },
        }
    }
    Err(last)
}
