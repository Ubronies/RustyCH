//! Окно и трей: раз в секунду снимок состояния ядра уходит в свойства Slint и в значок.
//! Всё медленное (netsh, PowerShell, сканирование папок Claude) — в отдельных потоках,
//! результат возвращается в поток UI через `invoke_from_event_loop`.
use crate::core::{self, Fit, core, lock};
use crate::journal::{self, Level};
use crate::tools::{export, wipe};
use crate::tray::{self, TrayCmd};
use crate::trayicon::{self, State};
use crate::upstream::Upstream;
use crate::{bridge, claude_app, config, envvar, guard, winsys};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::{Cell, RefCell};
use std::sync::OnceLock;
use std::sync::atomic::Ordering;
use std::time::Duration;

slint::include_modules!();

static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
fn rt() -> &'static tokio::runtime::Handle { RT.get().expect("runtime").handle() }

/// Защита: читается netsh и PowerShell, поэтому обновляется в фоне, а не каждую секунду.
#[derive(Clone, Default)]
struct GuardInfo { known: bool, on: bool, udp: bool, verified: Option<bool>, stale: bool, busy: bool, msg: String }

#[derive(Clone, Default)]
struct ToolsInfo { scanned: bool, desktop: u64, code: u64, chats: u64, running: bool, wipe_busy: bool, wipe_msg: String, archive_busy: bool, archive_msg: String }

thread_local! {
    static WIN: RefCell<Option<MainWindow>> = const { RefCell::new(None) };
    static GUARD: RefCell<GuardInfo> = RefCell::new(GuardInfo::default());
    static TOOLS: RefCell<ToolsInfo> = RefCell::new(ToolsInfo::default());
    static LAST_ICON: Cell<Option<State>> = const { Cell::new(None) };
    static LAST_LEVEL: Cell<i32> = const { Cell::new(-1) };
}

fn win() -> Option<MainWindow> { WIN.with(|w| w.borrow().as_ref().map(|w| w.clone_strong())) }

/// Выполнить в потоке UI (из любого потока).
fn later(f: impl FnOnce() + Send + 'static) { let _ = slint::invoke_from_event_loop(f); }

pub fn run(hidden: bool) {
    if !tray::single() { return; }
    let _ = RT.set(tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("tokio"));
    let settings = config::load();
    let port = settings.port;
    if crate::install::is_installed() { crate::install::refresh_icons_if_updated(); }
    // автозапуск указывает на текущий exe: после установки или переноса путь обновится сам
    if settings.autostart { let _ = winsys::set_autostart(true); }
    core::init(settings);
    journal::add(Level::Info, format!("RustyCH {} запущен, мост на 127.0.0.1:{port}", env!("CARGO_PKG_VERSION")));
    bridge::restart(rt(), port);
    rt().spawn(core::watch());

    if slint::BackendSelector::new().renderer_name("femtovg".into()).select().is_err() {
        let _ = slint::BackendSelector::new().renderer_name("software".into()).select();
    }
    let w = MainWindow::new().expect("окно");
    wire(&w);
    w.window().on_close_requested(|| slint::CloseRequestResponse::HideWindow);
    WIN.with(|c| *c.borrow_mut() = Some(w.clone_strong()));
    apply_theme(&w);
    tray::install(on_cmd);
    refresh_guard();
    tick();
    if !hidden { open(); }
    let timer = slint::Timer::default();
    timer.start(slint::TimerMode::Repeated, Duration::from_secs(1), tick);
    // защита может сломаться сама (обновился Claude, кто-то снял правило) — перепроверяем раз в 5 минут
    let gtimer = slint::Timer::default();
    gtimer.start(slint::TimerMode::Repeated, Duration::from_secs(300), refresh_guard);
    let _ = slint::run_event_loop_until_quit();
}

fn on_cmd(cmd: TrayCmd) {
    match cmd {
        TrayCmd::Open => open(),
        TrayCmd::Check => { rt().spawn(core::check_all()); }
        TrayCmd::Quit => tray::exit_now(),
    }
}

fn open() {
    let Some(w) = win() else { return };
    fill(&w);
    let _ = w.show();
    w.window().set_minimized(false);
}

fn apply_theme(w: &MainWindow) {
    let t = w.global::<Theme>();
    t.set_win10(winsys::is_win10());
    let dark = lock(&core().settings).dark;
    t.set_dark(dark.unwrap_or_else(winsys::system_dark));
    w.global::<App>().set_theme(match dark { None => 0, Some(false) => 1, Some(true) => 2 });
}

// ─── состояние ───────────────────────────────────────────────────

struct Status { level: i32, headline: String, detail: String }

fn title(i: usize) -> String { if i == 0 { "Основной".into() } else { format!("Резерв {i}") } }

fn status(guard_ok: bool, env_ok: bool) -> Status {
    let c = core();
    let px = lock(&c.proxies).clone();
    let allow = lock(&c.settings).allow_other_ip;
    let cur = *lock(&c.current);
    let listen = lock(&c.listen_error).clone();
    let fits: Vec<Fit> = (0..px.len()).map(|i| c.fit(i)).collect();
    let usable = |i: usize| match fits[i] { Fit::Yes => true, Fit::Unknown => i == 0, Fit::OtherIp => allow };
    let up = (0..px.len()).any(|i| px[i].ok == Some(true) && usable(i));
    let s = |level, h: &str, d: String| Status { level, headline: h.into(), detail: d };
    if px.is_empty() {
        return s(3, "Прокси не задан", "Добавьте прокси на странице «Прокси». До этого мост не выпускает Claude в сеть.".into());
    }
    if let Some(e) = listen { return s(2, "Мост не запустился", e); }
    if px.iter().all(|p| p.ok.is_none()) { return s(1, "Проверяю прокси…", String::new()); }
    if !up {
        return s(2, "Claude без сети", "Ни один прокси с закреплённым IP не отвечает. Claude ждёт, а не уходит с другого адреса.".into());
    }
    if let Some(i) = cur.filter(|&i| i > 0) {
        return s(1, "Работаю через резерв", format!("Основной прокси не отвечает, {} выходит с того же IP.", title(i).to_lowercase()));
    }
    if !guard_ok || !env_ok { return s(1, "Claude на одном IP, но защита не полная", String::new()); }
    s(0, "Claude выходит с одного IP", String::new())
}

fn bytes(n: u64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} ГБ", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{} МБ", n >> 20),
        n if n >= 1 << 10 => format!("{} КБ", n >> 10),
        n => format!("{n} Б"),
    }
}

/// 1 соединение, 2 соединения, 5 соединений.
fn plural(n: u64, one: &str, few: &str, many: &str) -> String {
    let w = match (n % 10, n % 100) { (1, x) if x != 11 => one, (2..=4, x) if !(12..=14).contains(&x) => few, _ => many };
    format!("{n} {w}")
}

fn ago(d: Duration) -> String {
    match d.as_secs() { s if s < 60 => format!("{s} с назад"), s if s < 3600 => format!("{} мин назад", s / 60), s => format!("{} ч назад", s / 3600) }
}

fn model<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> { ModelRc::new(VecModel::from(v)) }
fn strings(v: &[&str]) -> ModelRc<SharedString> { model(v.iter().map(|s| SharedString::from(*s)).collect()) }

/// Раз в секунду: значок трея всегда, окно — только когда видно.
fn tick() {
    let g = GUARD.with(|g| g.borrow().clone());
    let port = lock(&core().settings).port;
    let env_ok = envvar::ours(port);
    let guard_ok = !g.known || (g.on && g.verified != Some(false) && !g.stale);
    let st = status(guard_ok, env_ok);
    let icon = match st.level { 0 => State::Good, 2 => State::Bad, _ => State::Warn };
    if LAST_ICON.with(|l| l.replace(Some(icon))) != Some(icon) {
        tray::set_status(trayicon::render(icon, tray::icon_size()), &format!("RustyCH: {}", st.headline));
    }
    let prev = LAST_LEVEL.with(|l| l.replace(st.level));
    if st.level == 2 && prev != 2 && prev != -1 { tray::toast(&st.headline, &st.detail); }
    if prev == 2 && st.level < 2 { tray::toast("Claude снова в сети", "Прокси с закреплённым IP отвечает"); }
    if let Some(w) = win().filter(|w| w.window().is_visible()) { fill(&w); }
}

fn fill(w: &MainWindow) {
    let a = w.global::<App>();
    let c = core();
    let s = lock(&c.settings).clone();
    let px = lock(&c.proxies).clone();
    let cur = *lock(&c.current);
    let way = lock(&c.way).clone();
    let fits: Vec<Fit> = (0..px.len()).map(|i| c.fit(i)).collect();
    let g = GUARD.with(|g| g.borrow().clone());
    let env_on = envvar::ours(s.port);
    let guard_ok = !g.known || (g.on && g.verified != Some(false) && !g.stale);
    let st = status(guard_ok, env_on);

    a.set_level(st.level);
    a.set_headline(st.headline.into());
    a.set_detail(st.detail.into());
    let ip = s.locked_ip.clone().or_else(|| px.first().and_then(|p| p.exit_ip.clone())).unwrap_or_default();
    let country = px.iter().find(|p| p.exit_ip.as_deref() == Some(ip.as_str())).and_then(|p| p.country.clone());
    let pin = if s.locked_ip.is_some() { "закреплён за Claude" } else { "ещё не закреплён" };
    a.set_ip(ip.clone().into());
    a.set_ip_note(if ip.is_empty() { String::new() } else { match country { Some(cn) => format!("{cn}, {pin}"), None => pin.to_string() } }.into());
    a.set_port(s.port.to_string().into());
    let (vpn, wk) = match &way {
        Some(crate::path::Way::Around { vpn, .. }) => (vpn.clone(), 1),
        Some(crate::path::Way::Through { vpn }) => (vpn.clone(), 2),
        _ => (String::new(), 0),
    };
    a.set_vpn(vpn.into());
    a.set_way(wk);
    a.set_proxy_name(cur.map(title).unwrap_or_default().into());
    a.set_proxy_ok(st.level == 0 || (st.level == 1 && px.iter().any(|p| p.ok == Some(true))));
    a.set_env_ok(env_on);
    a.set_guard_ok(g.on && !g.stale);
    let active = c.active.load(Ordering::Relaxed) as u64;
    a.set_conns(format!("Сейчас {}", plural(active, "соединение", "соединения", "соединений")).into());
    a.set_traffic(format!("через прокси {}, напрямую {}", bytes(c.bytes_proxy.load(Ordering::Relaxed)), bytes(c.bytes_direct.load(Ordering::Relaxed))).into());

    // прокси
    let rows: Vec<ProxyRow> = px.iter().enumerate().map(|(i, p)| {
        let state = match (p.ok, &fits[i]) { (Some(false), _) => "down", (_, Fit::OtherIp) => "other", (Some(true), _) => "ok", _ => "unknown" };
        let note = match state {
            "down" => p.error.clone().unwrap_or_else(|| "Не отвечает".into()),
            "other" if s.allow_other_ip => "Выходит с другого IP. Разрешено как крайний случай".into(),
            "other" => "Выходит с другого IP, Claude через него не идёт".into(),
            "unknown" => "Ещё не проверен".into(),
            _ => String::new(),
        };
        ProxyRow {
            title: title(i).into(), label: p.up.label().into(),
            ip: p.exit_ip.clone().unwrap_or_default().into(), country: p.country.clone().unwrap_or_default().into(),
            ms: p.latency_ms.map(|m| format!("{m} мс")).unwrap_or_default().into(),
            state: state.into(), note: note.into(), way: p.way.as_ref().map(|w| w.text()).unwrap_or_default().into(),
            active: cur == Some(i),
        }
    }).collect();
    a.set_proxies(model(rows));
    a.set_checking(c.checking.load(Ordering::Relaxed));
    a.set_can_import(!config::clod_helper_proxies().is_empty());
    a.set_allow_other_ip(s.allow_other_ip);
    a.set_locked_ip(s.locked_ip.clone().unwrap_or_default().into());

    // защита
    a.set_guard_on(g.on);
    a.set_guard_stale(g.stale);
    a.set_guard_busy(g.busy);
    a.set_guard_msg(g.msg.clone().into());
    a.set_guard_state(match (g.known, g.on, g.verified) {
        (false, _, _) => "Проверяю…",
        (_, false, _) => "Выключено. Программа, которой не указали прокси, уйдёт к Anthropic с настоящего IP.",
        (_, true, Some(false)) => "Правило стоит, но прямое соединение прошло. Похоже, мешает другой брандмауэр или антивирус.",
        (_, true, Some(true)) => "Включено и проверено: прямое соединение с Anthropic не проходит.",
        (_, true, None) => "Включено.",
    }.into());
    a.set_env_on(env_on);
    a.set_env_current(if env_on { String::new() } else { envvar::get("HTTPS_PROXY").unwrap_or_default() }.into());
    a.set_mode(if s.mode == config::Mode::All { 1 } else { 0 });

    // инструменты
    let t = TOOLS.with(|t| t.borrow().clone());
    let (d, cd, ch) = (a.get_wipe_desktop(), a.get_wipe_code(), a.get_wipe_chats());
    let sz = |n: u64| if t.scanned { bytes(n) } else { String::new() };
    a.set_scanned(t.scanned);
    a.set_size_desktop(sz(t.desktop).into());
    a.set_size_code(sz(t.code).into());
    a.set_size_chats(sz(t.chats).into());
    let total = t.desktop * d as u64 + t.code * cd as u64 + t.chats * ch as u64;
    a.set_size_total(if t.scanned && (d || cd || ch) { bytes(total) } else { String::new() }.into());
    let mut gone = Vec::new();
    if d { gone.extend(["Вход в Claude Desktop: куки и токены", "Id устройства Claude Desktop", "Данные сайта claude.ai внутри программы", "Журналы, отчёты об ошибках, кэш"]); }
    if cd { gone.extend(["Вход в Claude Code", "Id установки Claude Code", "Телеметрия и журналы Claude Code"]); }
    if ch { gone.extend(["Локальная переписка вкладок Code и Cowork", "~/.claude/projects, там же память проектов Claude Code"]); }
    if gone.is_empty() { gone.push("Ничего: не выбрано, что очищать"); }
    a.set_wipe_gone(strings(&gone));
    let mut kept = vec!["Чаты и проекты в облаке claude.ai", "Настройки MCP, CLAUDE.md, скиллы и плагины", "Сама программа Claude и её настройки окна"];
    if !ch { kept.insert(0, "Локальные чаты Code и Cowork"); }
    a.set_wipe_kept(strings(&kept));
    a.set_claude_running(t.running);
    a.set_wipe_busy(t.wipe_busy);
    a.set_wipe_msg(t.wipe_msg.into());
    let pr = export::progress();
    a.set_archive_busy(t.archive_busy || pr.active);
    a.set_archive_progress(if pr.total > 0 { pr.done as f32 / pr.total as f32 } else { 0.0 });
    a.set_archive_msg(t.archive_msg.into());

    // журнал
    let ev: Vec<EventRow> = journal::list().into_iter().map(|e| EventRow {
        time: e.time.into(), text: e.text.into(),
        level: match e.level { Level::Info => 0, Level::Good => 1, Level::Warn => 2, Level::Bad => 3 },
    }).collect();
    a.set_events(model(ev));
    let hs: Vec<HostRow> = lock(&c.hosts).iter().map(|h| HostRow { host: h.host.clone().into(), via: h.via_proxy, count: h.count as i32, ago: ago(h.at.elapsed()).into() }).collect();
    a.set_hosts(model(hs));

    a.set_version(env!("CARGO_PKG_VERSION").into());
    a.set_autostart(s.autostart);
}

// ─── фон ─────────────────────────────────────────────────────────

fn refresh_guard() {
    std::thread::spawn(|| {
        let on = guard::exists(guard::RULE_NET);
        let udp = guard::exists(guard::RULE_UDP);
        let verified = guard::verified();
        let exe = claude_app::exe();
        let saved = lock(&core().settings).guard_exe.clone();
        // Claude обновился и лежит в новой папке — правило UDP указывает на старый exe
        let stale = on && exe.is_some() && (exe != saved || !udp);
        later(move || {
            GUARD.with(|g| { let mut g = g.borrow_mut(); (g.known, g.on, g.udp, g.verified, g.stale) = (true, on, udp, verified, stale); });
            if let Some(w) = win() { fill(&w); }
        });
    });
}

fn scan_tools() {
    std::thread::spawn(|| {
        let s = wipe::scan();
        let sum = |f: &dyn Fn(&wipe::GroupInfo) -> bool| s.groups.iter().filter(|g| f(g)).map(|g| g.bytes).sum::<u64>();
        let desktop = sum(&|g| !g.code && g.id != wipe::Group::Chats);
        let code = sum(&|g| g.code && g.id != wipe::Group::Chats);
        let chats = sum(&|g| g.id == wipe::Group::Chats);
        let running = s.desktop_running;
        later(move || {
            TOOLS.with(|t| { let mut t = t.borrow_mut(); (t.scanned, t.desktop, t.code, t.chats, t.running) = (true, desktop, code, chats, running); });
            if let Some(w) = win() { fill(&w); }
        });
    });
}

fn tools(f: impl FnOnce(&mut ToolsInfo)) {
    TOOLS.with(|t| f(&mut t.borrow_mut()));
    if let Some(w) = win() { fill(&w); }
}

fn explorer(p: std::path::PathBuf) {
    let _ = std::fs::create_dir_all(&p);
    let _ = std::process::Command::new("explorer").arg(p).spawn();
}

fn proxies_now() -> Vec<Upstream> { lock(&core().proxies).iter().map(|p| p.up.clone()).collect() }

fn set_proxies(v: Vec<Upstream>) {
    core().set_proxies(v);
    rt().spawn(core::check_all());
}

// ─── колбэки ─────────────────────────────────────────────────────

fn wire(w: &MainWindow) {
    let a = w.global::<App>();
    a.on_check_now(|| { rt().spawn(core::check_all()); });
    a.on_add_proxy(|text| {
        let Some(w) = win() else { return };
        let mut v = proxies_now();
        let mut err = String::new();
        for line in text.split([',', ';', ' ', '\n']).map(str::trim).filter(|l| !l.is_empty()) {
            match Upstream::parse(line) {
                Ok(u) if v.contains(&u) => err = "Такой прокси уже есть".into(),
                Ok(u) => v.push(u),
                Err(e) => { err = e; break; }
            }
        }
        if err.is_empty() {
            let n = v.len();
            set_proxies(v);
            journal::add(Level::Info, format!("Прокси добавлен, всего {n}"));
        }
        w.global::<App>().set_add_error(err.into());
        fill(&w);
    });
    a.on_remove_proxy(|i| {
        let mut v = proxies_now();
        if (i as usize) < v.len() {
            let u = v.remove(i as usize);
            journal::add(Level::Info, format!("Прокси {} удалён", u.label()));
            set_proxies(v);
        }
    });
    a.on_make_main(|i| {
        let mut v = proxies_now();
        if (i as usize) < v.len() && i > 0 {
            let u = v.remove(i as usize);
            journal::add(Level::Info, format!("Основной теперь {}", u.label()));
            v.insert(0, u);
            set_proxies(v);
        }
    });
    a.on_import_clod(|| {
        let mut v = proxies_now();
        let before = v.len();
        for u in config::clod_helper_proxies().iter().filter_map(|s| Upstream::parse(s).ok()) {
            if !v.contains(&u) { v.push(u); }
        }
        journal::add(Level::Info, format!("Из Clod Helper добавлено прокси: {}", v.len() - before));
        set_proxies(v);
    });
    a.on_set_allow_other(|on| {
        lock(&core().settings).allow_other_ip = on;
        core().save();
        journal::add(if on { Level::Warn } else { Level::Info }, if on { "Разрешены резервы с другим IP" } else { "Резервы с другим IP запрещены" });
    });
    a.on_relock(|| core().relock());
    a.on_guard(|on| {
        GUARD.with(|g| { let mut g = g.borrow_mut(); g.busy = true; g.msg.clear(); });
        std::thread::spawn(move || {
            claude_app::forget();
            let exe = claude_app::exe();
            let r = guard::apply(on, exe.as_deref());
            if r.is_ok() {
                lock(&core().settings).guard_exe = if on { exe.clone() } else { None };
                core().save();
                journal::add(if on { Level::Good } else { Level::Warn }, if on { "Защита в брандмауэре включена" } else { "Защита в брандмауэре снята" });
            }
            later(move || {
                GUARD.with(|g| { let mut g = g.borrow_mut(); g.busy = false; g.msg = r.err().unwrap_or_default(); });
                refresh_guard();
            });
        });
    });
    a.on_env(|on| {
        let port = lock(&core().settings).port;
        match envvar::set(on, port) {
            Ok(()) => journal::add(Level::Info, if on { "Claude Code направлен в мост (HTTPS_PROXY)" } else { "HTTPS_PROXY убран: Claude Code идёт мимо моста" }),
            Err(e) => journal::add(Level::Bad, e),
        }
        if let Some(w) = win() { fill(&w); }
    });
    a.on_set_mode(|i| {
        lock(&core().settings).mode = if i == 1 { config::Mode::All } else { config::Mode::Smart };
        core().save();
        if let Some(w) = win() { fill(&w); }
    });
    a.on_scan_tools(scan_tools);
    a.on_wipe(|| {
        let Some(w) = win() else { return };
        let a = w.global::<App>();
        let (d, c, ch, keep) = (a.get_wipe_desktop(), a.get_wipe_code(), a.get_wipe_chats(), a.get_keep_archive());
        tools(|t| { t.wipe_busy = true; t.wipe_msg.clear(); });
        std::thread::spawn(move || {
            let msg = match wipe::wipe(d, c, ch, keep) {
                Ok(r) => {
                    let mut m = format!("Удалено {}: {}.", bytes(r.removed_bytes), plural(r.removed_items as u64, "объект", "объекта", "объектов"));
                    if let Some(z) = &r.archive { m += &format!(" Чаты сохранены в {}.", z.path); }
                    if !r.failed.is_empty() { m += &format!(" Не удалось удалить: {}.", r.failed.join(", ")); }
                    journal::add(if r.failed.is_empty() { Level::Good } else { Level::Warn }, format!("Очистка Claude: {m}"));
                    m
                }
                Err(e) => e,
            };
            later(move || { tools(|t| { t.wipe_busy = false; t.wipe_msg = msg; }); scan_tools(); });
        });
    });
    a.on_archive(|| {
        tools(|t| { t.archive_busy = true; t.archive_msg.clear(); });
        std::thread::spawn(|| {
            let msg = match export::export() {
                Ok(z) => format!("Сохранено: {} ({}, {})", z.path, bytes(z.bytes), plural(z.files as u64, "файл", "файла", "файлов")),
                Err(e) => e,
            };
            later(move || tools(|t| { t.archive_busy = false; t.archive_msg = msg; }));
        });
    });
    a.on_open_downloads(|| explorer(dirs::download_dir().unwrap_or_default()));
    a.on_open_data(|| explorer(config::dir()));
    a.on_set_port(|text| {
        let Some(w) = win() else { return };
        let msg = match text.trim().parse::<u16>() {
            Ok(p) if p >= 1024 => {
                let old = lock(&core().settings).port;
                if p != old {
                    let env_was = envvar::ours(old);
                    lock(&core().settings).port = p;
                    core().save();
                    bridge::restart(rt(), p);
                    if env_was { let _ = envvar::set(true, p); }
                    journal::add(Level::Info, format!("Мост переехал на порт {p}"));
                }
                String::new()
            }
            _ => "Порт — число от 1024 до 65535".into(),
        };
        w.global::<App>().set_port_msg(msg.into());
        fill(&w);
    });
    a.on_set_autostart(|on| {
        match winsys::set_autostart(on) {
            Ok(()) => { lock(&core().settings).autostart = on; core().save(); }
            Err(e) => journal::add(Level::Bad, format!("Автозапуск не изменён: {e}")),
        }
        if let Some(w) = win() { fill(&w); }
    });
    a.on_set_theme(|i| {
        lock(&core().settings).dark = match i { 1 => Some(false), 2 => Some(true), _ => None };
        core().save();
        if let Some(w) = win() { apply_theme(&w); }
    });
    a.on_page_shown(|p| match p {
        2 => refresh_guard(),
        3 => scan_tools(),
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn russian_plurals() {
        assert_eq!(plural(1, "файл", "файла", "файлов"), "1 файл");
        assert_eq!(plural(3, "файл", "файла", "файлов"), "3 файла");
        assert_eq!(plural(11, "файл", "файла", "файлов"), "11 файлов");
        assert_eq!(plural(22, "файл", "файла", "файлов"), "22 файла");
        assert_eq!(plural(0, "файл", "файла", "файлов"), "0 файлов");
        assert_eq!(bytes(167 << 20), "167 МБ");
    }
}
