//! Окно и трей. Мост — отдельный процесс (`--bridge`): окно читает его снимок `status.json` раз в секунду
//! и шлёт команды событиями (см. `link`). Окно можно закрыть и обновить, мост при этом работает.
//! Всё медленное (netsh, PowerShell, сканирование папок, сеть) — в потоках, результат в UI через `invoke_from_event_loop`.
use crate::core::Snap;
use crate::journal::{self, Level};
use crate::link::{self, Cmd};
use crate::tools::{export, wipe};
use crate::tray::{self, TrayCmd};
use crate::trayicon::{self, State};
use crate::upstream::Upstream;
use crate::{claude_app, clod, config, envvar, guard, install, traffic, update, winsys};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

slint::include_modules!();

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Первая проверка обновлений через 20 с после запуска, дальше раз в 6 часов.
const UPDATE_FIRST_S: u64 = 20;
const UPDATE_EVERY_S: u64 = 6 * 3600;

/// Путь exe на момент запуска: после подмены файла `current_exe` может указать на `.old`.
static EXE: OnceLock<PathBuf> = OnceLock::new();
fn exe() -> PathBuf { EXE.get().cloned().unwrap_or_default() }
static BRIDGE_UPDATING: AtomicBool = AtomicBool::new(false);

/// Защита: читается netsh и PowerShell, поэтому обновляется в фоне, а не каждую секунду.
#[derive(Clone, Default)]
struct GuardInfo { known: bool, on: bool, udp: bool, verified: Option<bool>, stale: bool, busy: bool, msg: String, desktop: guard::Policy }

impl GuardInfo {
    /// Защита в порядке (или ещё не проверена — не пугаем).
    fn ok(&self) -> bool { !self.known || (self.on && self.verified != Some(false) && !self.stale) }
}

#[derive(Clone, Default)]
struct ToolsInfo {
    scanned: bool, desktop: u64, code: u64, chats: u64, running: bool, wipe_busy: bool, wipe_msg: String, archive_busy: bool, archive_msg: String,
    /// следы Clod Helper (None — ещё не искали)
    clod: Option<clod::Found>, clod_busy: bool, clod_msg: String,
}

/// Обновление: `ready` — версия уже лежит на месте exe и ждёт перезапуска.
#[derive(Clone, Default)]
struct UpdateInfo { busy: bool, ready: Option<String>, text: String }

thread_local! {
    static WIN: RefCell<Option<MainWindow>> = const { RefCell::new(None) };
    static GUARD: RefCell<GuardInfo> = RefCell::new(GuardInfo::default());
    static TOOLS: RefCell<ToolsInfo> = RefCell::new(ToolsInfo::default());
    static UPD: RefCell<UpdateInfo> = RefCell::new(UpdateInfo::default());
    static SNAP: RefCell<Option<Snap>> = const { RefCell::new(None) };
    /// что сейчас показывает трей: значок и слова подсказки
    static LAST_TRAY: RefCell<Option<(State, String)>> = const { RefCell::new(None) };
    static LAST_LEVEL: Cell<i32> = const { Cell::new(-1) };
    static SECS: Cell<u64> = const { Cell::new(0) };
    /// сколько проверок подряд мост держит мьютекс, а снимок старый
    static HUNG: Cell<u8> = const { Cell::new(0) };
    /// Mac: политики Desktop нет — служба защиты вот-вот вернёт её; ждём одну перепроверку, прежде чем звать «обновите».
    static POLICY_WAIT: Cell<bool> = const { Cell::new(false) };
    static CAN_IMPORT: RefCell<Option<bool>> = const { RefCell::new(None) };
    /// удалённый прокси и его место: вернуть можно, пока открыта страница; пароль — только в памяти
    static REMOVED: RefCell<Option<(usize, Upstream)>> = const { RefCell::new(None) };
    /// автозапуск на деле: (задача моста, ключ Run); None — ещё не проверяли
    static AUTO: Cell<Option<winsys::Auto>> = const { Cell::new(None) };
    /// кто сейчас в сети и как (раз в 5 с)
    static TRAFFIC: RefCell<traffic::Snapshot> = RefCell::new(Default::default());
    /// сколько замеров подряд Claude Desktop, Claude Code, Gemini, ChatGPT ходят мимо моста
    static BYPASS: Cell<[u8; 4]> = const { Cell::new([0; 4]) };
    /// HTTPS_PROXY пользователя (раз в 5 с, фоном: на Mac это запуск launchctl) — см. `read_env`
    static ENV: RefCell<(bool, String)> = const { RefCell::new((false, String::new())) };
}

fn win() -> Option<MainWindow> { WIN.with(|w| w.borrow().as_ref().map(|w| w.clone_strong())) }
fn snap() -> Option<Snap> { SNAP.with(|s| s.borrow().clone()) }

/// HTTPS_PROXY пользователя: (ведёт в наш мост, а если нет — что там стоит).
fn read_env(port: u16) -> (bool, String) {
    let ours = envvar::ours(port);
    (ours, if ours { String::new() } else { envvar::get("HTTPS_PROXY").unwrap_or_default() })
}
/// Перечитать сразу: при запуске и после того, как сами поменяли.
fn refresh_env(port: u16) { ENV.with(|e| *e.borrow_mut() = read_env(port)); }

/// Выполнить в потоке UI (из любого потока).
fn later(f: impl FnOnce() + Send + 'static) { let _ = slint::invoke_from_event_loop(f); }

/// Обновлять умеет только установленная копия: dev-сборку из target\ подменять нельзя.
fn can_update() -> bool { install::is_installed() && !install::is_dev_build() }

pub fn run(hidden: bool, after: bool) {
    // после обновления старая копия ещё закрывается — ждём её, иначе single() откажет
    if after { tray::wait_previous(); }
    if !tray::single() { return; }
    let _ = EXE.set(std::env::current_exe().unwrap_or_default());
    update::cleanup(&exe());
    let settings = config::load();
    if install::is_installed() { install::refresh_icons_if_updated(); }
    // автозапуск указывает на текущий exe: после установки или переноса путь обновится сам
    // путь обновляем при каждом запуске (переустановка, перенос); dev-сборку из target\ в автозапуск не ставим.
    // Фоном: schtasks — это пара сотен мс, окно ждать не должно
    if settings.autostart && can_update() {
        std::thread::spawn(|| { let _ = winsys::set_autostart(true); later(refresh_guard); });
    }
    if after { journal::add(Level::Good, format!("RustyCH обновлён до {VERSION}")); }
    if let Err(e) = crate::apps::undo_pac() { journal::add(Level::Bad, e); }
    // прокси в профиле мог пропасть (переустановка программы) или его выключили при открытой программе — доводим
    if let Err(e) = crate::apps::sync(settings.apps(), settings.port) { journal::add(Level::Bad, e); }
    start_bridge();

    if backend("femtovg").select().is_err() {
        let _ = backend("software").select();
    }
    let w = MainWindow::new().expect("окно");
    wire(&w);
    w.window().on_close_requested(|| {
        #[cfg(target_os = "macos")]
        tray::in_dock(false);
        slint::CloseRequestResponse::HideWindow
    });
    // система сменила тему (сама к вечеру или в настройках) — окно следом; на Windows об этом говорит окно значка (`TrayCmd::Theme`)
    #[cfg(target_os = "macos")]
    slint::winit_030::WinitWindowAccessor::on_winit_window_event(w.window(), |_, e| {
        use slint::winit_030::winit::event::WindowEvent;
        match e {
            WindowEvent::ThemeChanged(_) => slint::Timer::single_shot(Duration::ZERO, || if let Some(w) = win() { apply_theme(&w) }),
            WindowEvent::Focused(true) => slint::Timer::single_shot(Duration::ZERO, tray::app_menu),
            _ => {}
        }
        slint::winit_030::EventResult::Propagate
    });
    WIN.with(|c| *c.borrow_mut() = Some(w.clone_strong()));
    apply_theme(&w);
    tray::install(on_cmd);
    if after { tray::toast(&format!("RustyCH обновлён до {VERSION}"), "Мост обновится сам, когда Claude будет закрыт, или сразу кнопкой в «Настройках»"); }
    refresh_guard();
    refresh_env(settings.port);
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
        TrayCmd::Check => { link::send(Cmd::Check); }
        TrayCmd::Quit => tray::exit_now(),
        #[cfg(windows)]
        TrayCmd::Theme => if let Some(w) = win() { apply_theme(&w); },
        TrayCmd::QuitAll => {
            // иначе сторож через 10 с поднимет мост обратно
            winsys::stop_supervisor();
            link::stop();
            journal::add(Level::Info, if cfg!(target_os = "macos") { "Мост остановлен из строки меню" } else { "Мост остановлен из трея" });
            tray::exit_now()
        }
        #[cfg(target_os = "macos")]
        TrayCmd::Settings => { open(); if let Some(w) = win() { w.global::<App>().invoke_go(5); } }
        #[cfg(target_os = "macos")]
        TrayCmd::About => { open(); if let Some(w) = win() { w.global::<App>().set_about_open(true); } }
    }
}

/// Высота окна, под которую сделаны страницы (`win-height` в app.slint).
const HEIGHT: f32 = 800.0;

fn open() {
    let Some(w) = win() else { return };
    CAN_IMPORT.with(|c| *c.borrow_mut() = None);
    apply_theme(&w); // пока окна не было, система могла сменить тему
    fill(&w);
    w.set_win_height(tray::fit_height(HEIGHT));
    #[cfg(target_os = "macos")]
    tray::in_dock(true);
    let _ = w.show();
    // свёрнутое — развернуть, закрытое другими — вперёд. Через winit: у Slint окно разворачивалось, но активным не становилось
    slint::winit_030::WinitWindowAccessor::with_winit_window(w.window(), |x| { x.set_minimized(false); x.focus_window(); });
    #[cfg(target_os = "macos")]
    tray::activate();
}

fn backend(renderer: &str) -> slint::BackendSelector {
    slint::BackendSelector::new().renderer_name(renderer.into()).with_winit_window_attributes_hook(|a| {
        let a = a.with_theme(title_theme());
        #[cfg(target_os = "macos")]
        let a = tray::unified_titlebar(a);
        // шапка своя (TitleBar в app.slint); тень и скругление на Windows 11 даёт система
        #[cfg(windows)]
        let a = {
            use slint::winit_030::winit::platform::windows::{CornerPreference, WindowAttributesExtWindows};
            a.with_decorations(false).with_corner_preference(CornerPreference::Round)
        };
        #[cfg(windows)]
        let a = match tray::fit_position(900.0, HEIGHT) {
            Some((x, y)) => a.with_position(slint::winit_030::winit::dpi::PhysicalPosition::new(x, y)),
            None => a,
        };
        a
    })
}

/// Заголовок окна рисует система: сказать ей, какую тему выбрали. None — как в системе, это только для Mac: на Windows winit
/// при None перекрашивает заголовок по любому сигналу системы, а выбор программы не помнит.
fn title_theme() -> Option<slint::winit_030::winit::window::Theme> {
    use slint::winit_030::winit::window::Theme;
    let dark = config::load().dark;
    #[cfg(windows)]
    let dark = dark.or_else(|| Some(winsys::system_dark()));
    dark.map(|d| if d { Theme::Dark } else { Theme::Light })
}

/// Текст на цвете акцента Mac: белый, пока контраст хотя бы 3:1; на жёлтом, оранжевом и зелёном — чёрный.
#[cfg(any(target_os = "macos", test))]
fn ink_on(c: slint::Color) -> slint::Color {
    let lin = |v: u8| { let v = v as f32 / 255.0; if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) } };
    let light = 0.2126 * lin(c.red()) + 0.7152 * lin(c.green()) + 0.0722 * lin(c.blue());
    if 1.05 / (light + 0.05) >= 3.0 { slint::Color::from_rgb_u8(255, 255, 255) } else { slint::Color::from_rgb_u8(0, 0, 0) }
}

fn apply_theme(w: &MainWindow) {
    use slint::winit_030::WinitWindowAccessor;
    let t = w.global::<Theme>();
    #[cfg(target_os = "macos")]
    if let Some(c) = tray::accent_color() { t.set_mac_accent(c); t.set_mac_on_accent(ink_on(c)); }
    t.set_win10(winsys::is_win10());
    t.set_mac(cfg!(target_os = "macos"));
    let dark = config::load().dark;
    t.set_dark(dark.unwrap_or_else(winsys::system_dark));
    t.set_still(winsys::still());
    w.global::<App>().set_theme(match dark { None => 0, Some(false) => 1, Some(true) => 2 });
    w.window().with_winit_window(|x| x.set_theme(title_theme()));
}

/// Профили и файлы программ — под ползунки, по действию человека. Фоном: мешающие программы закрываются до 5 с.
fn apps_now() {
    std::thread::spawn(|| {
        let s = config::load();
        if let Err(e) = crate::apps::sync_now(s.apps(), s.agy(), s.port) { journal::add(Level::Bad, e); }
        later(|| if let Some(w) = win() { fill(&w) });
    });
}

fn start_bridge() {
    if let Err(e) = link::start() { journal::add(Level::Bad, e); }
}

/// Мост завис (держит мьютекс, а снимок не обновляется): погасить и поднять. Фоном: stop ждёт до 5 с.
fn restart_bridge() {
    HUNG.with(|h| h.set(0));
    if BRIDGE_UPDATING.swap(true, Ordering::SeqCst) { return; }
    journal::add(Level::Warn, "Мост не отвечает — перезапускаю");
    std::thread::spawn(|| {
        link::stop();
        start_bridge();
        BRIDGE_UPDATING.store(false, Ordering::SeqCst);
    });
}

// ─── состояние ───────────────────────────────────────────────────

/// `problem` — из-за чего Claude без сети: 1 прокси молчат, 2 моста нет, 3 порт моста занят; 0 — в сети или прокси не задан.
struct Status { level: i32, problem: i32, headline: String, detail: String }

fn title(i: usize) -> String { if i == 0 { "Основной".into() } else { format!("Резерв {i}") } }

fn status(snap: Option<&Snap>, proxies: usize, guard: &GuardInfo, env_ok: bool) -> Status {
    let s = |level, h: &str, d: &str| Status { level, problem: 0, headline: h.into(), detail: d.into() };
    let offline = |problem, h: &str, d: &str| Status { problem, ..s(2, h, d) };
    if proxies == 0 {
        return s(3, "Прокси не задан", "Начните с шага 1 ниже. До этого мост не выпускает Claude в сеть.");
    }
    let Some(snap) = snap else { return offline(2, "Claude без сети", "Мост не запущен, без него Claude не выходит в сеть.") };
    if let Some(e) = &snap.listen_error { return offline(3, "Claude без сети", e); }
    let px = &snap.proxies;
    if px.is_empty() || px.iter().all(|p| p.ok.is_none()) { return s(1, "Проверяю прокси…", ""); }
    let usable = |i: usize| match px[i].fit { 0 => true, 1 => i == 0, _ => snap.allow_other_ip };
    if !(0..px.len()).any(|i| px[i].ok == Some(true) && usable(i)) {
        return offline(1, "Claude без сети", "Ни один прокси с закреплённым IP не отвечает. Claude ждёт, а не уходит с другого адреса.");
    }
    // что не закрыто — важнее того, через какой прокси идём
    if !env_ok { return s(1, "Claude Code ходит мимо моста", "Включите шаг 2 ниже."); }
    if !guard.ok() {
        return if !guard.on { s(1, "Защита не включена", "Включите шаг 3 ниже.") }
            else if guard.stale { s(1, "Claude выходит с одного IP, но защита устарела", "") }
            else { s(1, "Защита стоит, но не работает", "Прямое соединение с Anthropic прошло. Подробности на странице «Защита».") };
    }
    if let Some(i) = snap.current.filter(|&i| i > 0) {
        return s(1, "Работаю через резерв", &format!("Основной прокси не отвечает, {} выходит с того же IP.", title(i).to_lowercase()));
    }
    s(0, "Claude выходит с одного IP", "")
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

fn ago(s: u64) -> String {
    match s { s if s < 60 => format!("{s} с назад"), s if s < 3600 => format!("{} мин назад", s / 60), s => format!("{} ч назад", s / 3600) }
}

/// Флаг страны высотой `h` (в точках окна) с flagcdn.com: скачать один раз в папку настроек, дальше — с диска.
/// Пока не скачан — пустая картинка, окно перерисуется, когда файл появится.
fn flag(code: Option<&str>, h: f32) -> slint::Image {
    thread_local! {
        static ASKED: RefCell<std::collections::HashSet<String>> = RefCell::new(Default::default());
        static READY: RefCell<std::collections::HashMap<(String, u32), slint::Image>> = RefCell::new(Default::default());
    }
    let Some(cc) = code.map(str::to_ascii_lowercase).filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_lowercase())) else { return Default::default() };
    let px = (h * win().map_or(1.0, |w| w.window().scale_factor())).round() as u32;
    if let Some(img) = READY.with(|r| r.borrow().get(&(cc.clone(), px)).cloned()) { return img; }
    let path = config::dir().join("flags").join(format!("{cc}-160.png"));
    if let Some(big) = slint::Image::load_from_path(&path).ok().and_then(|i| i.to_rgba8()) {
        let img = slint::Image::from_rgba8(shrink(&big, px));
        READY.with(|r| r.borrow_mut().insert((cc, px), img.clone()));
        return img;
    }
    if ASKED.with(|a| a.borrow_mut().insert(cc.clone())) {
        std::thread::spawn(move || {
            let Ok(png) = update::https_get(&format!("https://flagcdn.com/w160/{cc}.png"), |_, _| {}) else { return };
            if !png.starts_with(b"\x89PNG") { return; }
            let _ = std::fs::create_dir_all(config::dir().join("flags"));
            if std::fs::write(&path, png).is_ok() { later(|| if let Some(w) = win() { fill(&w) }); }
        });
    }
    Default::default()
}

type Pixels = slint::SharedPixelBuffer<slint::Rgba8Pixel>;
/// Уменьшить до высоты `h` усреднением по площади: движок окна берёт по 4 точки, и мелкие звёзды и полосы рвутся.
fn shrink(src: &Pixels, h: u32) -> Pixels {
    let (sw, sh) = (src.width() as f32, src.height() as f32);
    let h = h.clamp(1, src.height().max(1));
    let w = ((h as f32 * sw / sh).round() as u32).clamp(1, src.width().max(1));
    let mut out = Pixels::new(w, h);
    let from = src.as_slice();
    // какие точки исходника накрывает точка `i` и с каким весом
    let cover = |i: u32, step: f32| {
        let (a, b) = (i as f32 * step, (i + 1) as f32 * step);
        (a as u32..b.ceil() as u32).map(move |p| (p, (b.min(p as f32 + 1.0) - a.max(p as f32)).max(0.0)))
    };
    for (n, px) in out.make_mut_slice().iter_mut().enumerate() {
        let (mut rgb, mut alpha, mut area) = ([0f32; 3], 0f32, 0f32);
        for (y, wy) in cover(n as u32 / w, sh / h as f32).filter(|p| p.0 < src.height()) {
            for (x, wx) in cover(n as u32 % w, sw / w as f32).filter(|p| p.0 < src.width()) {
                let p = from[(y * src.width() + x) as usize];
                let k = wx * wy * p.a as f32;
                for (c, v) in rgb.iter_mut().zip([p.r, p.g, p.b]) { *c += k * v as f32; }
                alpha += k;
                area += wx * wy;
            }
        }
        let c = |v: f32| if alpha > 0.0 { (v / alpha).round() as u8 } else { 0 };
        *px = slint::Rgba8Pixel { r: c(rgb[0]), g: c(rgb[1]), b: c(rgb[2]), a: (alpha / area).round() as u8 };
    }
    out
}

/// Окно на macOS: свои слова там, где Windows-версия говорит о Планировщике, реестре и «Параметрах».
const MAC: bool = cfg!(target_os = "macos");

/// Шаг «Запуск с Windows» (на Mac — «при входе»): готово ли на деле и что сказать.
fn autostart_note(on: bool, real: Option<winsys::Auto>) -> (bool, &'static str) {
    use winsys::Task;
    if MAC && on && let Some(r) = real {
        return match (r.task, r.run) {
            (_, false) => (false, "Агент значка пропал или указывает на другую копию — включите заново"),
            (Task::Missing, _) => (false, "Агент launchd для моста не создался — выключите и включите автозапуск здесь"),
            (Task::Disabled, _) => (false, "Агент моста отключили в «Объектах входа» (Системные настройки) — включите его там"),
            (Task::Stale, _) => (false, "Агент моста указывает на другую копию RustyCH — выключите и включите автозапуск здесь"),
            (Task::Ok, _) if r.watching => (true, "Мост стартует сразу при входе в Mac, раньше Claude, и launchd поднимает его, если упадёт; значок в строке меню — следом"),
            (Task::Ok, _) => (true, "Мост стартует сразу при входе в Mac; сторож, который поднимает упавший мост, сейчас не запущен — заработает после входа"),
        };
    }
    let Some(r) = real.filter(|_| on) else {
        return if on { (false, "Проверяю…") } else { (false, "Выключен: после перезагрузки мост не поднимется, и Claude останется без сети, пока не откроете RustyCH") };
    };
    match (r.task, r.run) {
        (_, false) => (false, "Запись автозапуска пропала или указывает на другую копию — включите заново"),
        (Task::Missing, _) => (false, "Задача Планировщика для моста не создалась: мост поднимет значок, но позже — Claude может успеть раньше"),
        (Task::Disabled, _) => (false, "Задачу моста «Rusty Inc\\RustyCH» отключили в Планировщике — выключите и включите автозапуск здесь"),
        (Task::Stale, _) => (false, "Задача моста указывает на другую копию RustyCH — выключите и включите автозапуск здесь"),
        (Task::Ok, _) if r.watching => (true, "Мост стартует сразу при входе в Windows, раньше Claude, и сам поднимается, если упадёт; значок в трее — следом"),
        (Task::Ok, _) => (true, "Мост стартует сразу при входе в Windows; сторож, который поднимает упавший мост, сейчас не запущен — заработает после входа"),
    }
}

/// Что в выходном IP может насторожить сайты: часовой пояс не тот, адрес в базах прокси.
fn ip_warnings(g: &crate::core::Geo, local: Option<i32>) -> String {
    let utc = |m: i32| match (m.abs() / 60, m.abs() % 60) {
        (h, 0) => format!("UTC{}{h}", if m < 0 { '−' } else { '+' }),
        (h, mm) => format!("UTC{}{h}:{mm:02}", if m < 0 { '−' } else { '+' }),
    };
    let mut out = Vec::new();
    if let (Some(ip), Some(me)) = (g.tz, local) && ip != me {
        let (os, fix) = if MAC { ("Mac", "Системные настройки → Основные → Дата и время") } else { ("Windows", "Параметры → Время и язык") };
        out.push(format!("Часовой пояс {os} {}, а у IP {}: сайты сверяют их и могут счесть вход подозрительным. Поменять: {fix}.", utc(me), utc(ip)));
    }
    if g.is_proxy { out.push("ip2location числит этот IP прокси: часть сайтов такие адреса режет.".into()); }
    out.join("\n")
}

fn model<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> { ModelRc::new(VecModel::from(v)) }
fn strings(v: &[&str]) -> ModelRc<SharedString> { model(v.iter().map(|s| SharedString::from(*s)).collect()) }

/// Раз в секунду: снимок моста, значок трея, окно (если видно), мост и обновления по расписанию.
fn tick() {
    let n = SECS.with(|c| { c.set(c.get() + 1); c.get() });
    let sn = link::status();
    SNAP.with(|s| *s.borrow_mut() = sn.clone());
    // мост упал или его закрыли снаружи — поднимаем, но не чаще раза в 10 с;
    // держит мьютекс, а снимок старый две проверки подряд — завис (запускающийся пишет снимок за секунду)
    if sn.is_some() { HUNG.with(|h| h.set(0)); }
    else if n.is_multiple_of(10) && !BRIDGE_UPDATING.load(Ordering::SeqCst) {
        if !link::running() { start_bridge(); }
        else if HUNG.with(|h| { h.set(h.get() + 1); h.get() >= 2 }) { restart_bridge(); }
    }
    if n == UPDATE_FIRST_S || (n > UPDATE_FIRST_S && n % UPDATE_EVERY_S == UPDATE_FIRST_S) {
        if config::load().auto_update { check_update(); }
    }
    if n % 30 == 0 { update_bridge(false); }

    let s = config::load();
    if n % 5 == 1 { refresh_traffic(s.port); }
    // раз в 3 с: ждать закрытия ChatGPT можно часами, а каждая проверка перебирает процессы
    if n.is_multiple_of(3) && (crate::apps::waiting(false).is_some() || crate::apps::waiting(true).is_some()) && let Err(e) = crate::apps::sync(s.apps(), s.port) { journal::add(Level::Bad, e); }
    // Antigravity или agy обновились и вернули свой файл
    if n.is_multiple_of(3) && crate::apps::agent_due(s.agy()) {
        std::thread::spawn(|| {
            let on = config::load().agy();
            match crate::apps::agent_sync(on) {
                Err(e) => journal::add(Level::Bad, e),
                // окно закрылось и открылось само — сказать почему
                Ok(()) if on && !crate::apps::agent_due(on) => later(|| tray::toast("Antigravity обновился", "Отказ по региону снова убран")),
                Ok(()) => {}
            }
        });
    }
    let g = GUARD.with(|g| g.borrow().clone());
    let env_ok = ENV.with(|e| e.borrow().0);
    // прокси считаем как окно: нерасшифрованные (настройки с другого ПК) — не прокси
    let st = status(sn.as_ref(), s.upstreams().len(), &g, env_ok);
    let icon = match st.level { 0 => State::Good, 2 => State::Bad, _ => State::Warn }; // 3 — прокси ещё не задан: не авария, но зайти надо
    let shown = Some((icon, st.headline.clone()));
    if LAST_TRAY.with(|l| l.replace(shown.clone())) != shown {
        tray::set_status(trayicon::render(icon, tray::icon_size()), &format!("RustyCH: {}", st.headline));
    }
    let prev = LAST_LEVEL.with(|l| l.replace(st.level));
    // первые секунды мост только поднимается — не пугаем тостом
    if st.level == 2 && prev != 2 && prev != -1 && n > 5 { tray::toast(&st.headline, &st.detail); }
    if prev == 2 && st.level < 2 { tray::toast("Claude снова в сети", "Прокси с закреплённым IP отвечает"); }
    if let Some(w) = win().filter(|w| w.window().is_visible()) { fill_with(&w, &s); }
}

fn fill(w: &MainWindow) { fill_with(w, &config::load()) }

fn fill_with(w: &MainWindow, s: &config::Settings) {
    let a = w.global::<App>();
    let sn = snap();
    let urls = s.upstreams();
    // снимок моста относится к этим прокси, только если список совпал (после правки мост перечитает настройки)
    let live: Vec<Option<&crate::core::ProxySnap>> = urls.iter().enumerate().map(|(i, u)| {
        sn.as_ref().and_then(|x| x.proxies.get(i)).filter(|p| p.label == u.label())
    }).collect();
    let g = GUARD.with(|g| g.borrow().clone());
    let (env_on, env_current) = ENV.with(|e| e.borrow().clone());
    let st = status(sn.as_ref(), urls.len(), &g, env_on);

    a.set_level(st.level);
    a.set_problem(st.problem);
    a.set_checked(g.known && (!s.autostart || AUTO.with(Cell::get).is_some()));
    a.set_headline(st.headline.into());
    a.set_detail(st.detail.into());
    let ip = s.locked_ip.clone().or_else(|| live.first().copied().flatten().and_then(|p| p.exit_ip.clone())).unwrap_or_default();
    let here = live.iter().flatten().find(|p| p.exit_ip.as_deref() == Some(ip.as_str()));
    let geo = here.and_then(|p| p.geo.as_ref());
    // мост версии до 0.3.9 присылает только страну
    let country = geo.map(|g| g.name.clone()).or_else(|| here.and_then(|p| p.country.clone()));
    a.set_ip_flag(flag(geo.map(|g| g.code.as_str()).or_else(|| here.and_then(|p| p.country_code.as_deref())), 22.0));
    let pin = if s.locked_ip.is_some() { "закреплён за Claude" } else { "ещё не закреплён" };
    a.set_ip(ip.clone().into());
    let place = [country, geo.and_then(|g| g.net.clone())].into_iter().flatten().collect::<Vec<_>>().join(" · ");
    a.set_ip_note(if ip.is_empty() { String::new() } else if place.is_empty() { pin.to_string() } else { format!("{place}, {pin}") }.into());
    a.set_ip_warn(geo.map(|g| ip_warnings(g, winsys::local_utc_offset())).unwrap_or_default().into());
    a.set_port(s.port.to_string().into());
    a.set_vpn(sn.as_ref().map(|x| x.vpn.clone()).unwrap_or_default().into());
    a.set_way(sn.as_ref().map_or(0, |x| x.way as i32));
    a.set_proxy_name(sn.as_ref().and_then(|x| x.current).map(title).unwrap_or_default().into());
    a.set_proxy_ok(st.level == 0 || (st.level == 1 && live.iter().flatten().any(|p| p.ok == Some(true))));

    // прокси
    let rows: Vec<ProxyRow> = urls.iter().zip(&live).enumerate().map(|(i, (u, p))| {
        let (ok, fit) = p.map_or((None, 1), |p| (p.ok, p.fit));
        let state = match (ok, fit) { (Some(false), _) => "down", (_, 2) => "other", (Some(true), _) => "ok", _ => "unknown" };
        let note = match state {
            "down" => p.and_then(|p| p.error.clone()).unwrap_or_else(|| "Не отвечает".into()),
            "other" if s.allow_other_ip => "Выходит с другого IP. Разрешено как крайний случай".into(),
            "other" => "Выходит с другого IP, Claude через него не идёт".into(),
            "unknown" => "Ещё не проверен".into(),
            _ => String::new(),
        };
        let pf = |f: fn(&crate::core::ProxySnap) -> Option<String>| p.and_then(f).unwrap_or_default();
        ProxyRow {
            title: title(i).into(), label: u.label().into(),
            ip: pf(|p| p.exit_ip.clone()).into(), country: pf(|p| p.country.clone()).into(), flag: flag(p.and_then(|p| p.country_code.as_deref()), 13.0),
            ms: pf(|p| p.latency_ms.map(|m| format!("{m} мс"))).into(),
            state: state.into(), note: note.into(), way: pf(|p| p.way.clone()).into(),
            active: sn.as_ref().and_then(|x| x.current) == Some(i),
        }
    }).collect();
    a.set_proxies(model(rows));
    a.set_removed(REMOVED.with(|r| r.borrow().as_ref().map(|(_, u)| u.label())).unwrap_or_default().into());
    a.set_checking(sn.as_ref().is_some_and(|x| x.checking));
    // файл Clod Helper читаем не каждую секунду, а при открытии окна и смене страницы
    let can_import = CAN_IMPORT.with(|c| *c.borrow_mut().get_or_insert_with(|| !config::clod_helper_proxies().is_empty()));
    a.set_can_import(can_import);
    a.set_allow_other_ip(s.allow_other_ip);
    a.set_locked_ip(s.locked_ip.clone().unwrap_or_default().into());

    // защита
    a.set_guard_on(g.on);
    a.set_guard_stale(g.stale);
    a.set_guard_busy(g.busy);
    a.set_guard_msg(g.msg.clone().into());
    a.set_guard_state(match (g.known, g.on, g.verified) {
        (false, _, _) => "Проверяю…",
        _ if g.stale && MAC => "Обновился Claude Desktop или сменился порт моста: правила смотрят не туда. Mac один раз спросит пароль.",
        _ if g.stale => "Обновился Claude Desktop или сменился порт моста: правила смотрят не туда. Windows один раз спросит права.",
        (_, false, _) => "Выключено. Программа, которой не указали прокси, уйдёт к Anthropic с настоящего IP.",
        (_, true, Some(false)) => "Правило стоит, но прямое соединение прошло. Похоже, мешает другой брандмауэр или антивирус. Повторно проверю, когда защиту включат заново.",
        (_, true, Some(true)) => "Включено и проверено: прямое соединение с Anthropic не проходит.",
        (_, true, None) => "Включено.",
    }.into());
    let dport = guard::desktop_port(s.port);
    a.set_desktop_note(match (&g.desktop, g.on) {
        (guard::Policy::Foreign(u), _) => format!("Claude Desktop настроен на другой прокси ({u}). RustyCH эту настройку не трогает."),
        (_, true) if !g.stale => format!("Claude Desktop ходит через мост на 127.0.0.1:{dport}, весь его трафик — через прокси."),
        _ => format!("Claude Desktop пойдёт через мост на 127.0.0.1:{dport}."),
    }.into());
    a.set_desktop_foreign(matches!(g.desktop, guard::Policy::Foreign(_)));
    a.set_env_on(env_on);
    a.set_env_current(env_current.into());
    a.set_mode(if s.mode == config::Mode::All { 1 } else { 0 });
    let gport = crate::apps::port(s.port);
    let listening = sn.as_ref().is_some_and(|x| x.gemini_port == gport);
    let old_bridge = sn.as_ref().is_some_and(|x| x.version != VERSION);
    let close = |names: &str, on| format!("Не вышло закрыть: {names}. Закройте сами, вместе со значком в трее, — и я {} прокси.", if on { "пропишу" } else { "уберу" });
    let deaf = || if old_bridge { "Мост старой версии — обновите его в «Настройках».".to_string() } else { format!("Мост не слушает :{gport} — порт занят? Подробности в журнале.") };
    let waiting = crate::apps::waiting(false);
    a.set_gemini_on(s.gemini);
    a.set_gemini_warn(waiting.is_some() || (s.gemini && !listening));
    a.set_gemini_note(if let Some(names) = waiting {
        close(&names, s.gemini)
    } else if !s.gemini {
        "Прокси пишется в сами программы: открытые Gemini и Antigravity закрою и открою снова.".to_string()
    } else if !crate::apps::installed(false) {
        format!("Программы Gemini и Antigravity не найдены. Gemini CLI идёт через :{} (HTTPS_PROXY), если включён «Claude Code через мост».", s.port)
    } else if !listening {
        deaf()
    } else if env_on {
        format!("Окна — через мост :{gport}, агент Antigravity и Gemini CLI — через :{} (HTTPS_PROXY).", s.port)
    } else {
        "Gemini CLI и агент Antigravity берут прокси из HTTPS_PROXY — включите «Claude Code через мост».".to_string()
    }.into());
    a.set_agy_here(crate::apps::agent_installed());
    a.set_agy_on(s.agy());
    let (stuck, error) = (crate::apps::agent_waiting(), crate::apps::agent_error().filter(|_| s.agy()));
    a.set_agy_warn(stuck.is_some() || error.is_some());
    a.set_agy_note(if let Some(names) = stuck {
        format!("Не вышло закрыть: {names}. Закройте сами, и я {} файл.", if s.agy() { "изменю" } else { "верну" })
    } else if let Some(e) = error {
        e
    } else if s.agy() {
        "Включено: Antigravity и консольный agy отказа не замечают.".to_string()
    } else if !s.gemini {
        "Не рекомендуется. Сначала включите прокси строкой выше.".to_string()
    } else {
        "Не рекомендуется: меняет файл Antigravity, Google может заблокировать аккаунт.".to_string()
    }.into());
    let waiting = crate::apps::waiting(true);
    a.set_chatgpt_on(s.chatgpt);
    // старый мост адресов OpenAI не знает и повёл бы codex.exe напрямую
    a.set_chatgpt_warn(waiting.is_some() || (s.chatgpt && (!listening || old_bridge || !env_on)));
    a.set_chatgpt_note(if let Some(names) = waiting {
        close(&names, s.chatgpt)
    } else if !s.chatgpt {
        "Прокси пишется в саму программу: открытый ChatGPT закрою, потом откройте его сами.".to_string()
    } else if !listening || old_bridge {
        deaf()
    } else if !env_on {
        "Codex берёт прокси из HTTPS_PROXY и сейчас идёт напрямую — включите «Claude Code через мост».".to_string()
    } else if !crate::apps::installed(true) {
        format!("Программа ChatGPT не найдена. Codex в терминале идёт через :{} (HTTPS_PROXY).", s.port)
    } else {
        format!("Окно — через мост :{gport}, Codex — через :{} (HTTPS_PROXY).", s.port)
    }.into());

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
    let mut kept = vec!["Чаты и проекты в облаке claude.ai", "Настройки MCP, CLAUDE.md, скиллы и плагины", "Сама программа Claude и её настройки окна",
        "IP, с которого Claude ходит в сеть, аккаунт и подписка", "Куки claude.ai в обычном браузере: их чистите в самом браузере"];
    if !ch { kept.insert(0, "Локальные чаты Code и Cowork"); }
    a.set_wipe_kept(strings(&kept));
    a.set_claude_running(t.running);
    a.set_wipe_busy(t.wipe_busy);
    a.set_wipe_msg(t.wipe_msg.into());
    let pr = export::progress();
    a.set_archive_busy(t.archive_busy || pr.active);
    a.set_archive_progress(if pr.total > 0 { pr.done as f32 / pr.total as f32 } else { 0.0 });
    a.set_archive_msg(t.archive_msg.into());
    let cf = t.clod.clone().unwrap_or_default();
    a.set_clod_items(strings(&cf.items.iter().map(String::as_str).collect::<Vec<_>>()));
    a.set_clod_any(cf.any());
    a.set_clod_admin(cf.admin);
    a.set_clod_installed(cf.installed);
    a.set_clod_busy(t.clod_busy);
    a.set_clod_msg(t.clod_msg.into());

    // программы
    let t = TRAFFIC.with(|x| x.borrow().clone());
    let alarm = BYPASS.with(Cell::get).map(|n| n >= 2);
    let offline = st.level >= 2;
    let row = |name, a, sessions, alarm, on: bool| AppRow { on, ..app_row(name, a, sessions, alarm, offline && on) };
    let mut rows = vec![
        row("Claude Desktop", &t.desktop, false, alarm[0], true),
        row("Claude Code", &t.code, true, alarm[1], true),
        row("Gemini", &t.gemini, false, alarm[2], s.gemini),
        row("Antigravity", &t.antigravity, false, false, s.gemini),
    ];
    if !MAC { rows.push(row("ChatGPT", &t.chatgpt, false, alarm[3], s.chatgpt)); }
    a.set_apps(model(rows));

    // журнал: общий файл, туда пишут и окно, и мост
    // разбор журнала (до 96 КБ) — только когда он на экране
    if matches!(a.get_page(), 0 | 4) {
        // столько последних, сколько влезает в окно без прокрутки; весь журнал — файл в папке данных
        let ev: Vec<EventRow> = journal::list().into_iter().take(if a.get_page() == 4 { 14 } else { 3 }).map(|e| EventRow {
            time: e.time.into(), text: e.text.into(),
            level: match e.level { Level::Info => 0, Level::Good => 1, Level::Warn => 2, Level::Bad => 3 },
        }).collect();
        a.set_events(model(ev));
    }
    let hs: Vec<HostRow> = sn.as_ref().map(|x| x.hosts.iter().take(15).map(|h| HostRow {
        host: h.host.clone().into(), via: h.via_proxy, count: h.count as i32, ago: ago(h.secs_ago).into(),
    }).collect()).unwrap_or_default();
    a.set_hosts(model(hs));

    // мост и обновления
    let u = UPD.with(|u| u.borrow().clone());
    let old = sn.as_ref().is_some_and(|x| update::is_newer(VERSION, &x.version));
    a.set_bridge_up(sn.is_some());
    a.set_bridge_old(old);
    a.set_bridge_text(match &sn {
        None => "Не запущен: Claude без сети".to_string(),
        Some(x) if old => format!("Версия {}, порт {}. До {VERSION} обновится сам, когда Claude закроют. Кнопкой — сейчас: оборвутся только ответы, которые идут в эту секунду", x.version, x.port),
        Some(x) => format!("Работает отдельно от окна: версия {}, порт {}", x.version, x.port),
    }.into());
    a.set_update_busy(u.busy);
    a.set_update_ready(u.ready.is_some());
    a.set_auto_update(s.auto_update);
    a.set_dev_build(!can_update());
    a.set_update_text(if !can_update() { "Обновляется только установленная копия".to_string() }
        else if let Some(v) = &u.ready { format!("Версия {v} скачана. Перезапуск займёт секунду, мост не прервётся") }
        else if !u.text.is_empty() { u.text.clone() }
        else if s.auto_update { "Проверяю сам раз в 6 часов и ставлю тихо".to_string() }
        else { "Автообновление выключено".to_string() }.into());

    a.set_version(VERSION.into());
    a.set_autostart(s.autostart);
    let (ok, note) = autostart_note(s.autostart, AUTO.with(Cell::get));
    a.set_autostart_ok(ok);
    a.set_autostart_note(note.into());
}

// ─── обновление ──────────────────────────────────────────────────

fn upd(f: impl FnOnce(&mut UpdateInfo)) {
    UPD.with(|u| f(&mut u.borrow_mut()));
    if let Some(w) = win() { fill(&w); }
}

/// Проверить релиз, скачать, сверить SHA-256 и положить на место exe. Само окно перезапускается,
/// когда оно скрыто (иначе — кнопкой); мост — отдельно, когда Claude закрыт.
fn check_update() {
    if !can_update() || UPD.with(|u| { let u = u.borrow(); u.busy || u.ready.is_some() }) { return; }
    upd(|u| { u.busy = true; u.text = "Проверяю…".into(); });
    let exe = exe();
    std::thread::spawn(move || {
        let r = (|| -> Result<Option<String>, String> {
            let Some(rel) = update::latest()? else { return Ok(None) };
            if !update::is_newer(&rel.version, VERSION) { return Ok(None); }
            let (Some(url), Some(digest)) = (&rel.exe_url, &rel.digest) else { return Err(format!("в релизе {} нет exe или его SHA-256", rel.version)) };
            let v = rel.version.clone();
            later({ let v = v.clone(); move || upd(|u| u.text = format!("Скачиваю {v}…")) });
            let bytes = update::https_get(url, |_, _| {})?;
            update::verify(&bytes, digest)?;
            update::swap_in(&exe, &bytes)?;
            Ok(Some(v))
        })();
        let when = journal::now();
        later(move || {
            match r {
                Ok(Some(v)) => {
                    journal::add(Level::Good, format!("Скачана версия {v}"));
                    upd(|u| { u.busy = false; u.ready = Some(v.clone()); u.text.clear(); });
                    let hidden = win().is_none_or(|w| !w.window().is_visible());
                    if hidden { restart_when_idle(); }
                }
                Ok(None) => upd(|u| { u.busy = false; u.text = format!("Версия {VERSION}, последняя. Проверено в {}", when.get(11..16).unwrap_or(&when)); }),
                Err(e) => {
                    journal::add(Level::Warn, format!("Обновление не удалось: {e}"));
                    upd(|u| { u.busy = false; u.text = format!("Не удалось: {e}"); });
                }
            }
        });
    });
}

/// Скрытое окно после обновления: перезапуск, но не посреди архива, очистки или окна UAC —
/// иначе ZIP оборвётся. Заняты — пробуем раз в минуту.
fn restart_when_idle() {
    let busy = TOOLS.with(|t| { let t = t.borrow(); t.archive_busy || t.wipe_busy }) || export::progress().active
        || GUARD.with(|g| g.borrow().busy);
    let shown = win().is_some_and(|w| w.window().is_visible());
    if shown { return; } // открыли окно — дальше кнопкой «Перезапустить»
    if !busy { return restart(true); }
    slint::Timer::single_shot(Duration::from_secs(60), restart_when_idle);
}

/// Запустить новую версию и выйти. Мост не трогаем: он живёт своим процессом.
fn restart(hidden: bool) {
    let mut c = std::process::Command::new(exe());
    c.arg("--after");
    if hidden { c.arg("--tray"); }
    match c.spawn() {
        Ok(_) => tray::exit_now(),
        Err(e) => journal::add(Level::Bad, format!("Новая версия не запустилась: {e}")),
    }
}

/// Мост старее окна — перезапустить его новой копией. Сам (`now` = false) — только когда Claude закрыт:
/// перезапуск рвёт идущие ответы. Кнопкой — сразу: Claude и Gemini переподключатся сами, а мимо
/// прокси за эту секунду ничего не уйдёт — без моста им просто некуда.
fn update_bridge(now: bool) {
    let Some(sn) = snap() else { return };
    if !update::is_newer(VERSION, &sn.version) { return; }
    // пока мост обновляется, tick его не поднимает: иначе два запуска разом пишут один exe
    if BRIDGE_UPDATING.swap(true, Ordering::SeqCst) { return; }
    std::thread::spawn(move || {
        if now || { let r = wipe::running(); !r.desktop_running && r.cli_running == 0 } {
            link::stop();
            match link::start() {
                Ok(()) => journal::add(Level::Good, format!("Мост обновлён: {} → {VERSION}", sn.version)),
                Err(e) => journal::add(Level::Bad, e),
            }
        }
        BRIDGE_UPDATING.store(false, Ordering::SeqCst);
    });
}

// ─── фон ─────────────────────────────────────────────────────────

fn addrs(v: &[std::net::SocketAddr]) -> String {
    let head: Vec<String> = v.iter().take(3).map(ToString::to_string).collect();
    if v.len() > 3 { format!("{} и ещё {}", head.join(", "), v.len() - 3) } else { head.join(", ") }
}

fn app_row(name: &str, a: &traffic::App, sessions: bool, alarm: bool, offline: bool) -> AppRow {
    let mut v = Vec::new();
    if a.procs == 0 { v.push("Не запущен".to_string()); } else {
        if sessions { v.push(plural(a.procs as u64, "сессия", "сессии", "сессий")); }
        v.push(match a.via {
            _ if offline => "ждёт сеть".to_string(),
            0 => "через мост сейчас ничего".to_string(),
            n => format!("через мост: {}", plural(n as u64, "соединение", "соединения", "соединений")),
        });
    }
    // мимо моста при живом мосте — ещё не беда (Gemini входит в аккаунт Google напрямую), беду решает `bypassing`
    let dot = if a.procs == 0 { 3 } else if alarm { 2 } else if offline || (a.via == 0 && !a.direct.is_empty()) { 1 } else { 0 };
    let mut short = v.join(" · ");
    if !a.direct.is_empty() { v.push(format!("мимо моста: {}", addrs(&a.direct))); }
    let state = v.join(" · ");
    if dot == 2 || (dot == 1 && !offline) { short = state.clone(); }
    AppRow { name: name.into(), state: state.into(), short: short.into(), dot, on: true }
}

/// Кто ходит мимо моста так, что надо бить тревогу: [Claude Desktop, Claude Code, Gemini, ChatGPT]. Только тот, кого
/// направили в мост. Вход в аккаунт Google у Gemini (Argo) ходит напрямую всегда — тревожно, только если
/// через мост у Gemini нет ничего.
fn bypassing(t: &traffic::Snapshot, desktop_ours: bool, env_on: bool, on: config::Apps) -> [bool; 4] {
    [
        desktop_ours && !t.desktop.direct.is_empty(),
        env_on && !t.code.direct.is_empty(),
        on.gemini && t.gemini.via == 0 && !t.gemini.direct.is_empty(),
        on.chatgpt && !t.chatgpt.direct.is_empty(),
    ]
}

/// Замер соединений фоном; тревога — после двух замеров подряд (10 с): короткое соединение
/// при запуске программы — ещё не утечка. Одна запись и одно уведомление на случай.
fn refresh_traffic(port: u16) {
    std::thread::spawn(move || {
        let t = traffic::snapshot(port);
        let s = config::load();
        let desktop_ours = guard::policy_ours(port);
        let env = read_env(port);
        // пока ждём, что ChatGPT закроют, он и должен идти мимо — об этом говорит «Защита»
        let on = config::Apps { chatgpt: s.chatgpt && crate::apps::waiting(true).is_none(), ..s.apps() };
        let bad = bypassing(&t, desktop_ours, env.0, on);
        later(move || {
            ENV.with(|e| *e.borrow_mut() = env);
            let mut n = BYPASS.with(Cell::get);
            for (i, (name, a)) in [("Claude Desktop", &t.desktop), ("Claude Code", &t.code), ("Gemini", &t.gemini), ("ChatGPT", &t.chatgpt)].into_iter().enumerate() {
                n[i] = if bad[i] { n[i].saturating_add(1) } else { 0 };
                if n[i] == 2 {
                    journal::add(Level::Warn, format!("{name} ходит мимо моста: {}", addrs(&a.direct)));
                    tray::toast(&format!("{name} ходит мимо моста"), "Куда — в «Журнал → Программы»");
                }
            }
            BYPASS.with(|b| b.set(n));
            TRAFFIC.with(|x| *x.borrow_mut() = t);
        });
    });
}

fn refresh_guard() {
    // прямое соединение уже раз прошло — не повторяем: каждая проверка уходила бы к Anthropic с настоящего IP.
    // Снова проверим после включения защиты (on_guard сбрасывает) или перезапуска окна.
    let failed = GUARD.with(|g| g.borrow().verified == Some(false));
    std::thread::spawn(move || {
        let on = guard::exists(guard::RULE_NET);
        let udp = guard::exists(guard::RULE_UDP);
        let verified = if failed && on { Some(false) } else { guard::verified() };
        let exe = claude_app::exe();
        let s = config::load();
        let desktop = guard::policy();
        let auto = winsys::autostart_state();
        // Desktop смотрит в наш мост (или в чужой прокси, который мы не трогаем); сменили порт — уже нет
        let desktop_ok = guard::policy_ours(s.port) || matches!(desktop, guard::Policy::Foreign(_));
        // Claude обновился и лежит в новой папке — правило UDP указывает на старый exe. На Mac такого правила нет:
        // pf режет сети Anthropic всем, и где лежит Claude, защите всё равно
        let stale = on && ((!MAC && exe.is_some() && (exe != s.guard_exe || !udp)) || !desktop_ok);
        // Mac: при входе macOS стирает /Library/Managed Preferences, служба защиты возвращает политику за ~10 с.
        // Окно, открытое при входе, попадало в этот промежуток и звало «обновите» на ровном месте
        let wiped = MAC && on && desktop == guard::Policy::None;
        // dev-сборка не спрашивает сама: её запускают для проверок
        let ask = !MAC && claude_updated(on, &exe, &s) && can_update() && winsys::screen_free();
        later(move || {
            let stale = if wiped && !POLICY_WAIT.replace(true) {
                slint::Timer::single_shot(Duration::from_secs(20), refresh_guard);
                false
            } else {
                if !wiped { POLICY_WAIT.set(false); }
                stale
            };
            GUARD.with(|g| { let mut g = g.borrow_mut(); (g.known, g.on, g.udp, g.verified, g.stale, g.desktop) = (true, on, udp, verified, stale, desktop); });
            AUTO.with(|a| a.set(Some(auto)));
            if let Some(w) = win() { fill(&w); }
            if ask && !GUARD.with(|g| g.borrow().busy) {
                config::update(|s| s.guard_asked = exe);
                journal::add(Level::Info, "Claude Desktop обновился — прошу права перевести защиту на новую версию");
                apply_guard(true);
            }
        });
    });
}

/// Claude Desktop обновился (новая папка, правило UDP на старом exe), а про эту версию ещё не спрашивали.
/// Тогда окно UAC открываем сами: правила брандмауэра без прав администратора не поменять.
fn claude_updated(on: bool, exe: &Option<String>, s: &config::Settings) -> bool {
    on && exe.is_some() && *exe != s.guard_exe && *exe != s.guard_asked
}

/// Поставить или снять защиту одним окном UAC; удалось — запомнить, на какой Claude.exe стоит правило UDP.
fn apply_guard(on: bool) {
    GUARD.with(|g| { let mut g = g.borrow_mut(); g.busy = true; g.msg.clear(); });
    std::thread::spawn(move || {
        claude_app::forget();
        let exe = claude_app::exe();
        let port = config::load().port;
        // политика уже наша (обновился только Claude) — перезапуск Desktop не нужен: правило UDP действует сразу
        let new_policy = !on || !guard::policy_ours(port);
        let r = guard::apply(on, exe.as_deref(), port);
        if r.is_ok() {
            config::update(|s| s.guard_exe = if on { exe.clone() } else { None });
            journal::add(if on { Level::Good } else { Level::Warn }, if on { "Защита включена: Claude Desktop через мост, Anthropic мимо прокси закрыт" } else { "Защита снята, Claude Desktop без прокси" });
            // Desktop читает политику при запуске
            if new_policy && wipe::running().desktop_running { tray::toast("Перезапустите Claude Desktop", "Тогда он пойдёт через мост по новым настройкам"); }
        }
        later(move || {
            GUARD.with(|g| { let mut g = g.borrow_mut(); g.busy = false; g.verified = None; g.msg = r.err().unwrap_or_default(); });
            refresh_guard();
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

/// Один поиск за раз и не во время уборки: иначе устаревший список «до уборки» перезапишет свежий.
fn scan_clod() {
    static SCANNING: AtomicBool = AtomicBool::new(false);
    if TOOLS.with(|t| t.borrow().clod_busy) || SCANNING.swap(true, Ordering::SeqCst) { return; }
    std::thread::spawn(|| {
        let f = clod::scan();
        SCANNING.store(false, Ordering::SeqCst);
        later(move || tools(|t| if !t.clod_busy { t.clod = Some(f) }));
    });
}

fn tools(f: impl FnOnce(&mut ToolsInfo)) {
    TOOLS.with(|t| f(&mut t.borrow_mut()));
    if let Some(w) = win() { fill(&w); }
}

fn explorer(p: std::path::PathBuf) {
    let _ = std::fs::create_dir_all(&p);
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(p).spawn();
    #[cfg(target_os = "macos")]
    winsys::open(&p.to_string_lossy());
}

/// Правка списка прокси в той же записи, что и чтение: файл не прочитался — правки нет (None),
/// иначе список, собранный из пустых настроек, лёг бы поверх настоящих прокси.
fn edit_proxies<R>(f: impl FnOnce(&mut Vec<Upstream>) -> R) -> Option<R> {
    let mut out = None;
    config::update(|s| {
        let mut v = s.upstreams();
        let before = v.clone();
        out = Some(f(&mut v));
        if v != before { s.set_proxy_urls(&v.iter().map(crate::core::url_of).collect::<Vec<_>>()); }
    });
    // мост перечитает настройки и сам проверит новый список
    if out.is_some() { link::send(Cmd::Reload); }
    out
}

const NOT_READ: &str = "Настройки не прочитались, попробуйте ещё раз";

// ─── колбэки ─────────────────────────────────────────────────────

fn wire(w: &MainWindow) {
    let a = w.global::<App>();
    let ww = w.as_weak();
    a.on_drag_window(move || {
        use slint::winit_030::WinitWindowAccessor;
        if let Some(w) = ww.upgrade() { w.window().with_winit_window(|x| { let _ = x.drag_window(); }); }
    });
    a.on_check_now(|| { link::send(Cmd::Check); });
    a.on_add_proxy(|text| {
        let Some(w) = win() else { return };
        let r = edit_proxies(|v| {
            let before = v.len();
            let mut err = String::new();
            // «ip:порт логин:пароль» — один прокси; иначе пробелы делят список
            let words = text.split([',', ';', '\n']).map(str::trim).filter(|l| !l.is_empty()).flat_map(|l| match Upstream::parse(l) {
                Ok(_) => vec![l],
                Err(_) => l.split_whitespace().collect(),
            });
            for line in words {
                match Upstream::parse(line) {
                    // повторы в списке пропускаем молча, остальное добавляем
                    Ok(u) if v.contains(&u) => {}
                    Ok(u) => v.push(u),
                    Err(e) => { err = e; break; }
                }
            }
            if err.is_empty() && v.len() == before { err = "Такой прокси уже есть".into(); }
            // ошибка в строке — не сохраняем ничего из вставленного
            if !err.is_empty() { v.truncate(before); }
            (err, v.len())
        });
        let err = match r {
            None => NOT_READ.to_string(),
            Some((e, n)) => { if e.is_empty() { journal::add(Level::Info, format!("Прокси добавлен, всего {n}")); } e }
        };
        w.global::<App>().set_add_error(err.into());
        fill(&w);
    });
    a.on_remove_proxy(|i| {
        if let Some(Some(u)) = edit_proxies(|v| ((i as usize) < v.len()).then(|| v.remove(i as usize))) {
            journal::add(Level::Info, format!("Прокси {} удалён", u.label()));
            REMOVED.with(|r| *r.borrow_mut() = Some((i as usize, u)));
            if let Some(w) = win() { fill(&w); }
        }
    });
    a.on_undo_remove(|| {
        let Some((i, u)) = REMOVED.with(|r| r.borrow_mut().take()) else { return };
        let label = u.label();
        if edit_proxies(|v| if !v.contains(&u) { v.insert(i.min(v.len()), u.clone()) }).is_some() {
            journal::add(Level::Info, format!("Прокси {label} возвращён"));
        } else {
            REMOVED.with(|r| *r.borrow_mut() = Some((i, u))); // настройки не прочитались — кнопка остаётся
        }
        if let Some(w) = win() { fill(&w); }
    });
    a.on_make_main(|i| {
        let main = edit_proxies(|v| ((i as usize) < v.len() && i > 0).then(|| {
            let u = v.remove(i as usize);
            v.insert(0, u.clone());
            u
        }));
        if let Some(Some(u)) = main { journal::add(Level::Info, format!("Основной теперь {}", u.label())); }
    });
    a.on_import_clod(|| {
        let from = config::clod_helper_proxies();
        let n = edit_proxies(|v| {
            let before = v.len();
            for u in from.iter().filter_map(|s| Upstream::parse(s).ok()) {
                if !v.contains(&u) { v.push(u); }
            }
            v.len() - before
        });
        match n {
            Some(n) => journal::add(Level::Info, format!("Из Clod Helper добавлено прокси: {n}")),
            None => journal::add(Level::Bad, format!("Прокси из Clod Helper не добавлены: {}", NOT_READ.to_lowercase())),
        }
    });
    a.on_set_allow_other(|on| {
        config::update(|s| s.allow_other_ip = on);
        link::send(Cmd::Reload);
        journal::add(if on { Level::Warn } else { Level::Info }, if on { "Разрешены резервы с другим IP" } else { "Резервы с другим IP запрещены" });
    });
    a.on_relock(|| { link::send(Cmd::Relock); });
    a.on_guard(apply_guard);
    a.on_env(|on| {
        let port = config::load().port;
        match envvar::set(on, port) {
            Ok(()) => journal::add(Level::Info, if on { "Claude Code направлен в мост (HTTPS_PROXY)" } else { "HTTPS_PROXY убран: Claude Code идёт мимо моста" }),
            Err(e) => journal::add(Level::Bad, e),
        }
        refresh_env(port);
        if let Some(w) = win() { fill(&w); }
    });
    a.on_set_mode(|i| {
        config::update(|s| s.mode = if i == 1 { config::Mode::All } else { config::Mode::Smart });
        link::send(Cmd::Reload);
        if let Some(w) = win() { fill(&w); }
    });
    a.on_gemini(|on| {
        config::update(|s| s.gemini = on);
        link::send(Cmd::Reload);
        apps_now();
    });
    a.on_agy(|on| {
        config::update(|s| s.agy_unlock = on);
        apps_now();
    });
    a.on_chatgpt(|on| {
        config::update(|s| s.chatgpt = on);
        link::send(Cmd::Reload);
        apps_now();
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
                Ok(z) => {
                    let mut m = format!("Сохранено: {} ({}, {}).", z.path, bytes(z.bytes), plural(z.files as u64, "файл", "файла", "файлов"));
                    if z.skipped > 0 { m += &format!(" Не вошло файлов: {} — их держит другая программа, список в README.md внутри архива.", z.skipped); }
                    m
                }
                Err(e) => e,
            };
            later(move || tools(|t| { t.archive_busy = false; t.archive_msg = msg; }));
        });
    });
    a.on_clod_clean(|| {
        tools(|t| { t.clod_busy = true; t.clod_msg.clear(); });
        std::thread::spawn(|| {
            let r = clod::clean(config::load().port);
            let msg = match &r {
                Ok(f) if !f.any() => {
                    journal::add(Level::Good, "Следы Clod Helper убраны");
                    // уже запущенные программы держат старые переменные прокси до своего перезапуска
                    tray::toast("Следы Clod Helper убраны", "Перезагрузите компьютер, чтобы все программы ушли с его прокси");
                    "Следы Clod Helper убраны. Перезагрузите компьютер: уже запущенные программы помнят его прокси, пока их не перезапустить.".to_string()
                }
                Ok(f) => { journal::add(Level::Warn, format!("Следы Clod Helper убраны не все: {}", f.items.join("; "))); "Убрано не всё: что осталось — в списке выше.".to_string() }
                Err(e) => e.clone(),
            };
            later(move || {
                tools(|t| { t.clod_busy = false; t.clod_msg = msg; if let Ok(f) = r { t.clod = Some(f); } });
                // политика Desktop и переменные могли поменяться
                refresh_env(config::load().port);
                refresh_guard();
            });
        });
    });
    // окно выбора файла — в своём потоке, чтобы не держать цикл событий Slint
    fn transfer(export: bool, pw: SharedString) {
        let say = |msg: String, bad: bool| later(move || if let Some(w) = win() {
            let a = w.global::<App>();
            a.set_transfer_busy(false); a.set_transfer_bad(bad); a.set_transfer_msg(msg.into());
        });
        if pw.chars().count() < 8 { return say("Пароль — от 8 символов".into(), true); }
        if let Some(w) = win() { w.global::<App>().set_transfer_busy(true); }
        std::thread::spawn(move || {
            let Some(path) = crate::transfer::pick(export) else { return say(String::new(), false) };
            let r = if export {
                let s = config::load();
                if s.proxy_urls().is_empty() { return say("Нечего переносить: прокси нет".into(), true); }
                crate::transfer::seal(&crate::transfer::Pack::of(&s), &pw)
                    .and_then(|text| std::fs::write(&path, text).map_err(|e| e.to_string()))
                    .map(|()| format!("Сохранено в {}. Пароль передавайте отдельно от файла.", path.display()))
            } else {
                std::fs::read_to_string(&path).map_err(|e| e.to_string())
                    .and_then(|t| crate::transfer::open(&t, &pw))
                    .and_then(|p| {
                        let n = p.proxies.len();
                        let mut done = false;
                        config::update(|s| { p.apply(s); done = true; });
                        if !done { return Err(NOT_READ.to_string()); }
                        link::send(Cmd::Reload);
                        journal::add(Level::Good, format!("Настройки загружены из файла: прокси — {n}"));
                        Ok(format!("Загружено: прокси — {n}, они теперь первые в списке. Мост уже проверяет их."))
                    })
            };
            match r { Ok(m) => say(m, false), Err(e) => say(e, true) }
            later(|| if let Some(w) = win() { fill(&w) });
        });
    }
    a.on_settings_export(|pw| transfer(true, pw));
    a.on_settings_import(|pw| transfer(false, pw));
    a.on_leak_check(|| {
        let Some(w) = win() else { return };
        w.global::<App>().set_leak_busy(true);
        let s = config::load();
        let sn = snap();
        // текущий прокси, а если Claude ещё не ходил — первый с закреплённым IP
        let cur = sn.as_ref().and_then(|x| x.current.and_then(|i| x.proxies.get(i)).or_else(|| x.proxies.iter().find(|p| p.fit == 0)))
            .and_then(|p| p.exit_ip.clone());
        std::thread::spawn(move || {
            let rows = crate::leak::check(s.port, s.locked_ip.as_deref(), cur.as_deref());
            let bad = rows.iter().filter(|r| !r.0).count();
            journal::add(if bad == 0 { Level::Good } else { Level::Warn }, if bad == 0 { "Проверка утечек: всё закрыто".to_string() } else { format!("Проверка утечек: замечаний — {bad}") });
            later(move || if let Some(w) = win() {
                let a = w.global::<App>();
                a.set_leaks(model(rows.into_iter().map(|(ok, text)| LeakRow { ok, text: text.into() }).collect()));
                a.set_leak_busy(false);
            });
        });
    });
    a.on_clod_uninstall(|| {
        if let Err(e) = clod::uninstall_program() { tools(|t| t.clod_msg = e); }
    });
    a.on_open_downloads(|| explorer(winsys::known_folder_downloads()));
    a.on_open_data(|| explorer(config::dir()));
    a.on_open_repo(|| {
        let url = format!("https://github.com/{}", update::REPO);
        #[cfg(windows)]
        let _ = std::process::Command::new("explorer").arg(url).spawn();
        #[cfg(target_os = "macos")]
        winsys::open(&url);
    });
    a.on_set_port(|text| {
        let Some(w) = win() else { return };
        let msg = match text.trim().parse::<u16>() {
            // следующие два порта — Claude Desktop и другие программы (Gemini, ChatGPT)
            Ok(p) if (1024..u16::MAX - 1).contains(&p) => {
                let old = config::load().port;
                if p != old {
                    let env_was = envvar::ours(old);
                    config::update(|s| s.port = p);
                    link::send(Cmd::Reload);
                    if env_was { let _ = envvar::set(true, p); }
                    refresh_env(p);
                    if config::load().apps().any() { apps_now(); }
                    journal::add(Level::Info, format!("Мост переехал на порты {p} и {}", crate::guard::desktop_port(p)));
                    // политика Desktop смотрит на старый порт — защита покажет «обновить»
                    refresh_guard();
                }
                String::new()
            }
            _ => "Порт — число от 1024 до 65533".into(),
        };
        w.global::<App>().set_port_msg(msg.into());
        fill(&w);
    });
    a.on_set_autostart(|on| {
        std::thread::spawn(move || {
            match winsys::set_autostart(on) {
                Ok(()) => { config::update(|s| s.autostart = on); }
                Err(e) => journal::add(Level::Bad, format!("Автозапуск не изменён: {e}")),
            }
            later(refresh_guard);
        });
    });
    a.on_set_theme(|i| {
        config::update(|s| s.dark = match i { 1 => Some(false), 2 => Some(true), _ => None });
        if let Some(w) = win() { apply_theme(&w); }
    });
    a.on_check_update(check_update);
    a.on_restart_now(|| restart(false));
    a.on_set_auto_update(|on| {
        config::update(|s| s.auto_update = on);
        journal::add(Level::Info, if on { "Автообновление включено" } else { "Автообновление выключено" });
        if let Some(w) = win() { fill(&w); }
    });
    a.on_start_bridge(|| if link::running() { restart_bridge() } else { start_bridge() });
    a.on_update_bridge(|| update_bridge(true));
    a.on_page_shown(|p| {
        CAN_IMPORT.with(|c| *c.borrow_mut() = None);
        REMOVED.with(|r| *r.borrow_mut() = None);
        if let Some(w) = win() {
            // начатый вопрос не ждёт на странице, с которой ушли
            let a = w.global::<App>();
            a.set_relock_confirm(false);
            a.set_wipe_confirm(false);
            fill(&w);
        }
        match p {
            2 => refresh_guard(),
            3 => { scan_tools(); scan_clod(); }
            // check_update сразу и ставит: при выключенном автообновлении — только кнопкой «Проверить»
            5 if config::load().auto_update => check_update(),
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn button_text_reads_on_every_mac_accent() {
        let ink = |r, g, b| super::ink_on(slint::Color::from_rgb_u8(r, g, b)).red();
        // синий, фиолетовый, розовый, красный, графит
        for (r, g, b) in [(0, 122, 255), (165, 80, 167), (247, 79, 158), (255, 82, 87), (140, 140, 140)] { assert_eq!(ink(r, g, b), 255, "{r} {g} {b}"); }
        // оранжевый, жёлтый, зелёный
        for (r, g, b) in [(247, 130, 27), (255, 198, 0), (98, 186, 70)] { assert_eq!(ink(r, g, b), 0, "{r} {g} {b}"); }
    }

    #[test]
    fn russian_plurals() {
        assert_eq!(plural(1, "файл", "файла", "файлов"), "1 файл");
        assert_eq!(plural(3, "файл", "файла", "файлов"), "3 файла");
        assert_eq!(plural(11, "файл", "файла", "файлов"), "11 файлов");
        assert_eq!(plural(22, "файл", "файла", "файлов"), "22 файла");
        assert_eq!(plural(0, "файл", "файла", "файлов"), "0 файлов");
        assert_eq!(bytes(167 << 20), "167 МБ");
    }

    #[test]
    fn bypass_alarm() {
        let out: std::net::SocketAddr = "160.79.104.10:443".parse().unwrap();
        let app = |via, direct: bool| traffic::App { procs: 1, via, direct: if direct { vec![out] } else { vec![] } };
        let t = |d, c, g| traffic::Snapshot { desktop: d, code: c, gemini: g, antigravity: app(0, true), chatgpt: app(3, false) };
        let both = config::Apps { gemini: true, chatgpt: true };
        // все мимо, но в мост никого не направляли — тревоги нет; Antigravity не в счёт никогда
        assert_eq!(bypassing(&t(app(0, true), app(0, true), app(0, true)), false, false, config::Apps::default()), [false; 4]);
        assert_eq!(bypassing(&t(app(3, true), app(1, true), app(0, true)), true, true, both), [true, true, true, false]);
        // Gemini: Argo напрямую при живом мосте — норма; ничего через мост — тревога
        assert_eq!(bypassing(&t(app(1, false), app(1, false), app(12, true)), true, true, both), [false; 4]);
        assert_eq!(bypassing(&t(app(1, false), app(1, false), app(0, false)), true, true, both), [false; 4]);
        // ChatGPT весь идёт через мост: любое прямое соединение — утечка
        let leak = traffic::Snapshot { chatgpt: app(3, true), ..Default::default() };
        assert_eq!(bypassing(&leak, true, true, both), [false, false, false, true]);
    }

    #[test]
    fn bridge_down_is_offline_unless_nothing_set_up() {
        let on = GuardInfo { known: true, on: true, ..Default::default() };
        let off = GuardInfo { known: true, ..Default::default() };
        let old = GuardInfo { stale: true, ..on.clone() };
        assert_eq!(status(None, 0, &on, true).level, 3);
        let st = status(None, 1, &on, true);
        assert_eq!((st.level, st.problem), (2, 2));
        let mut s = Snap { proxies: vec![crate::core::ProxySnap { ok: Some(true), fit: 0, ..Default::default() }], ..Default::default() };
        assert_eq!(status(Some(&s), 1, &on, true).level, 0);
        // работает, но не закрыто: каждое своими словами, «без сети» не пишем
        for (g, env, word) in [(&off, true, "не включена"), (&old, true, "устарела"), (&on, false, "мимо моста")] {
            let st = status(Some(&s), 1, g, env);
            assert!(st.level == 1 && st.problem == 0 && st.headline.contains(word), "{}", st.headline);
        }
        s.proxies[0].fit = 2;
        let st = status(Some(&s), 1, &on, true);
        assert_eq!((st.level, st.problem), (2, 1));
        s.allow_other_ip = true;
        assert_eq!(status(Some(&s), 1, &on, true).level, 0);
        s.listen_error = Some("порт занят".into());
        assert_eq!(status(Some(&s), 1, &on, true).problem, 3);
    }

    #[test]
    fn program_row_is_calm_unless_something_leaks() {
        let out: std::net::SocketAddr = "142.250.1.1:443".parse().unwrap();
        let app = |procs, via, direct: bool| traffic::App { procs, via, direct: if direct { vec![out] } else { vec![] } };
        // Gemini входит в Google напрямую при живом мосте: зелёный, адрес — только в журнале
        let r = app_row("Gemini", &app(1, 4, true), false, false, false);
        assert!(r.dot == 0 && !r.short.contains("мимо") && r.state.contains("мимо"));
        let r = app_row("Claude Code", &app(2, 3, true), true, true, false);
        assert!(r.dot == 2 && r.short.contains("мимо"));
        let r = app_row("Claude Code", &app(2, 3, false), true, false, true);
        assert!(r.dot == 1 && r.short.contains("ждёт сеть"));
        assert_eq!(app_row("Gemini", &app(0, 0, false), false, false, true).dot, 3);
    }

    #[test]
    fn flags_shrink_by_area() {
        let px = |r, a| slint::Rgba8Pixel { r, g: 0, b: 0, a };
        // полосы в точку шириной: каждая точка результата — поровну из обеих
        let mut b = Pixels::new(8, 4);
        for (i, p) in b.make_mut_slice().iter_mut().enumerate() { *p = px(if i % 2 == 0 { 200 } else { 100 }, 255); }
        let s = shrink(&b, 2);
        assert_eq!((s.width(), s.height()), (4, 2));
        assert!(s.as_slice().iter().all(|p| *p == px(150, 255)));
        // прозрачные точки не темнят край, а дробный размер не выходит за картинку
        for (i, p) in b.make_mut_slice().iter_mut().enumerate() { *p = if i % 8 < 4 { px(200, 255) } else { px(0, 0) }; }
        assert!(shrink(&b, 3).as_slice().iter().all(|p| p.a == 0 || p.r == 200));
        assert_eq!(shrink(&b, 100).height(), 4);
    }

    #[test]
    fn asks_uac_once_per_claude_update() {
        let new = Some(r"C:\Program Files\WindowsApps\Claude_2_x64\app\Claude.exe".to_string());
        let mut s = config::Settings { guard_exe: Some(r"C:\Program Files\WindowsApps\Claude_1_x64\app\Claude.exe".into()), ..Default::default() };
        assert!(claude_updated(true, &new, &s));
        // защита выключена или Claude не найден — спрашивать не о чем
        assert!(!claude_updated(false, &new, &s));
        assert!(!claude_updated(true, &None, &s));
        // про эту версию уже спрашивали (отказали) — до следующего обновления молчим
        s.guard_asked = new.clone();
        assert!(!claude_updated(true, &new, &s));
        // защита уже стоит на новом exe
        (s.guard_exe, s.guard_asked) = (new.clone(), None);
        assert!(!claude_updated(true, &new, &s));
    }

    #[test]
    fn autostart_step_done_only_when_both_parts_exist() {
        use winsys::{Auto, Task};
        let ok = Auto { task: Task::Ok, run: true, watching: true };
        assert!(autostart_note(true, Some(ok)).0);
        assert!(autostart_note(true, Some(Auto { watching: false, ..ok })).0);
        for (on, real) in [
            (false, Some(ok)), (true, None), (true, Some(Auto { run: false, ..ok })),
            (true, Some(Auto { task: Task::Missing, ..ok })), (true, Some(Auto { task: Task::Disabled, ..ok })), (true, Some(Auto { task: Task::Stale, ..ok })),
        ] {
            assert!(!autostart_note(on, real).0, "{on} {real:?}");
        }
    }

    #[test]
    fn ip_warnings_on_tz_and_proxy() {
        let mut g = crate::core::Geo { code: "IL".into(), name: "Израиль".into(), tz: Some(120), net: None, is_proxy: false };
        assert_eq!(ip_warnings(&g, Some(120)), "");
        assert_eq!(ip_warnings(&g, None), "");
        assert!(ip_warnings(&g, Some(180)).contains(if MAC { "Mac UTC+3, а у IP UTC+2" } else { "Windows UTC+3, а у IP UTC+2" }));
        g.tz = Some(-210);
        assert!(ip_warnings(&g, Some(0)).contains("UTC−3:30"));
        g.is_proxy = true;
        assert_eq!(ip_warnings(&g, Some(-210)).lines().count(), 1);
    }
}
