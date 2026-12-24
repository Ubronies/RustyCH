//! Gemini, Antigravity и ChatGPT (в нём же Codex) через прокси. Их окна — на движке Chrome: HTTPS_PROXY
//! он не читает, а ключ `--proxy-server` ярлыку «Пуска» не добавить, зато настройку `proxy` берёт из профиля
//! программы. Пишем туда вход моста `127.0.0.1:<порт+2>` — вся программа идёт через прокси, браузеры и
//! Windows не трогаем. Открытая программа перезапишет профиль при выходе, поэтому пишем, только когда она
//! закрыта: по действию человека закрываем её сами (`sync_now`), Gemini и Antigravity потом открываем снова.
//! Агенты (GeminiConnector, language_server, codex.exe) берут прокси из HTTPS_PROXY — их адреса умный режим
//! моста тоже ведёт через прокси (`bridge::GOOGLE`, `bridge::OPENAI`).
use crate::config::Apps;
use crate::winsys::{known_folder_local_appdata as local, known_folder_roaming_appdata as roaming};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use serde_json::Value;
use windows_sys::Win32::Foundation::GlobalFree;
use windows_sys::Win32::Networking::WinInet::{
    InternetQueryOptionW, InternetSetOptionW, INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
    INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_OPTIONW,
    INTERNET_PER_CONN_OPTION_LISTW, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_PROXY_SERVER,
};

/// Вход моста для этих программ: всё, что приходит, — через прокси. Без запасного «напрямую»: мост упал —
/// программа без сети, а не с настоящего IP.
pub fn port(bridge: u16) -> u16 { bridge.saturating_add(2) }

struct App {
    name: &'static str,
    /// под выключателем «ChatGPT» (иначе — «Gemini»)
    chatgpt: bool,
    /// пока этот процесс жив, профиль не трогаем
    exe: &'static str,
    /// есть эта папка — программа стоит
    home: fn() -> PathBuf,
    profile: fn() -> PathBuf,
    /// у каждого встроенного браузера свои настройки, а в «Local State» — у служебных запросов движка
    files: &'static [&'static str],
    /// чем открыть снова; None — пакет из Microsoft Store, просто файлом его не запустить
    open: Option<fn() -> PathBuf>,
}

/// Проверено 23.12.2026 на Antigravity и ChatGPT 26.1218 прокси-пустышкой: с этими файлами (и `NODE`) прямых
/// соединений у ChatGPT не остаётся, без любого из них — остаются. Папка Antigravity IDE — по образцу VS Code, на деле не проверена.
const APPS: [App; 4] = [
    App { name: "Gemini", chatgpt: false, exe: "Gemini.exe", home: || local().join(r"Google\Gemini"), profile: || roaming().join("gemini"), files: &["Preferences"], open: Some(|| local().join(r"Google\Gemini\Gemini.exe")) },
    App { name: "Antigravity", chatgpt: false, exe: "Antigravity.exe", home: || roaming().join("Antigravity"), profile: || roaming().join("Antigravity"),
        files: &["Preferences", r"Partitions\hub-browser-anonymous\Preferences"], open: Some(|| local().join(r"Programs\antigravity\Antigravity.exe")) },
    App { name: "Antigravity IDE", chatgpt: false, exe: "Antigravity IDE.exe", home: || roaming().join("Antigravity IDE"), profile: || roaming().join("Antigravity IDE"), files: &["Preferences"],
        open: Some(|| local().join(r"Programs\Antigravity IDE\Antigravity IDE.exe")) },
    // пакет из Microsoft Store: с 07.2026 ChatGPT и Codex — одно приложение
    App { name: "ChatGPT", chatgpt: true, exe: "ChatGPT.exe", home: || local().join(r"Packages\OpenAI.Codex_2p2nqsd0c76g0"), profile: || roaming().join(r"Codex\web\Codex"),
        files: &[r"Default\Preferences", "Local State", r"Default\Partitions\codex-browser-app\Preferences"], open: None },
];

/// Стоит ли хоть одна программа выключателя «ChatGPT» (`true`) или «Gemini».
pub fn installed(chatgpt: bool) -> bool { APPS.iter().any(|a| a.chatgpt == chatgpt && (a.home)().is_dir()) }

/// Наш прокси на любом порту: после смены порта моста старый адрес — тоже наш.
fn is_ours(p: &Value) -> bool {
    p["mode"] == "fixed_servers" && p["server"].as_str().is_some_and(|s| s.starts_with("127.0.0.1:"))
}

/// Профиль программы с нашим прокси (`Some(мост)`) или без него (`None`), прочие ключи как были. None — менять нечего.
fn with_proxy(name: &str, text: Option<&str>, bridge: Option<u16>) -> Result<Option<String>, String> {
    let text = text.map(|t| t.trim_start_matches('\u{feff}')).filter(|t| !t.trim().is_empty()).unwrap_or("{}");
    let mut v: Value = serde_json::from_str(text).map_err(|e| format!("Профиль {name} не разобрать: {e}"))?;
    let o = v.as_object_mut().ok_or_else(|| format!("Профиль {name} — не объект JSON"))?;
    match bridge {
        Some(b) => {
            let want = serde_json::json!({ "mode": "fixed_servers", "server": format!("127.0.0.1:{}", port(b)), "bypass_list": "localhost;127.0.0.1;::1" });
            if o.get("proxy") == Some(&want) { return Ok(None); }
            // shortcut: чужой прокси в профиле заменяем, не запоминая (сами программы его не ставят); понадобится — хранить, как gemini_saved
            o.insert("proxy".into(), want);
        }
        None if o.get("proxy").is_some_and(is_ours) => { o.remove("proxy"); }
        None => return Ok(None),
    }
    serde_json::to_string(&v).map(Some).map_err(|e| e.to_string())
}

/// Запущена ли программа — по имени или по полному пути; `kill` — заодно завершить все её процессы.
fn running(exe: &str, kill: bool) -> bool {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let what = if exe.contains('\\') { ProcessRefreshKind::new().with_exe(UpdateKind::Always) } else { ProcessRefreshKind::new() };
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, what);
    let mut any = false;
    for p in sys.processes().values().filter(|p| p.name().eq_ignore_ascii_case(exe) || p.exe().is_some_and(|x| x.as_os_str().eq_ignore_ascii_case(exe))) {
        any = true;
        if kill { p.kill(); }
    }
    any
}

/// Кому надо поменять профиль, но он открыт (места в `APPS`): окно зовёт `sync` каждую секунду, пока не закроют.
static WAITING: Mutex<Vec<usize>> = Mutex::new(Vec::new());
fn waits() -> std::sync::MutexGuard<'static, Vec<usize>> { WAITING.lock().unwrap_or_else(|e| e.into_inner()) }

/// Кого ждём под выключателем «ChatGPT» (`true`) или «Gemini»: «Antigravity и Antigravity IDE».
pub fn waiting(chatgpt: bool) -> Option<String> {
    let v: Vec<&str> = waits().iter().map(|&i| &APPS[i]).filter(|a| a.chatgpt == chatgpt).map(|a| a.name).collect();
    (!v.is_empty()).then(|| v.join(" и "))
}

/// Какие файлы профиля `dir` надо переписать, чтобы прокси был (`Some(мост)`) или не был.
fn pending(a: &App, dir: &Path, bridge: Option<u16>) -> Result<Vec<(PathBuf, String)>, String> {
    let mut new = Vec::new();
    for f in a.files {
        let path = dir.join(f);
        let old = match std::fs::read_to_string(&path) {
            Ok(t) => Some(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("Не прочитать {}: {e}", path.display())),
        };
        if let Some(text) = with_proxy(a.name, old.as_deref(), bridge)? { new.push((path, text)); }
    }
    Ok(new)
}

/// Через временный файл: в «Local State» лежит ключ от входа, обрубок стоил бы человеку входа в аккаунт.
fn save(path: &Path, text: &str) -> Result<(), String> {
    let tmp = path.with_extension("rustych-tmp");
    path.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|_| std::fs::write(&tmp, text)).and_then(|_| std::fs::rename(&tmp, path))
        .map_err(|e| format!("Не записать {}: {e}", path.display()))
}

/// Прописать или убрать наш прокси в профиле. true — программа открыта, надо ждать.
fn apply(a: &App, bridge: Option<u16>) -> Result<bool, String> {
    if !(a.home)().is_dir() { return Ok(false); }
    let new = pending(a, &(a.profile)(), bridge)?;
    if new.is_empty() { return Ok(false); }
    if running(a.exe, false) { return Ok(true); }
    for (path, text) in new { save(&path, &text)?; }
    crate::journal::add(crate::journal::Level::Info, match bridge {
        Some(b) => format!("Прокси прописан в {}: вся программа идёт через мост :{}", a.name, port(b)),
        None => format!("Прокси убран из {}", a.name),
    });
    Ok(false)
}

/// Node внутри ChatGPT смотрит на HTTPS_PROXY, только если ему это сказать; без этого ходит к OpenAI напрямую.
/// Переменная — на все программы пользователя, но остальные адреса мост всё равно ведёт напрямую.
const NODE: &str = "NODE_USE_ENV_PROXY";

fn node_env(on: bool) -> Result<(), String> {
    // своё от чужого отличаем пометкой в настройках: поставленное человеком не убираем
    let ours = crate::config::load().node_env;
    let set = crate::envvar::get(NODE).is_some();
    if on == set || (set && !ours) { return Ok(()); }
    crate::envvar::set_one(NODE, on.then_some("1"))?;
    crate::config::update(|s| s.node_env = on);
    Ok(())
}

/// Довести профили до выключателей. Открытую программу только запоминаем (`waiting`). Сбой одной не мешает остальным.
pub fn sync(on: Apps, bridge: u16) -> Result<(), String> {
    let mut bad: Vec<String> = node_env(on.chatgpt).err().into_iter().collect();
    let mut wait = Vec::new();
    for (i, a) in APPS.iter().enumerate() {
        match apply(a, (if a.chatgpt { on.chatgpt } else { on.gemini }).then_some(bridge)) {
            Ok(true) => wait.push(i),
            Ok(false) => {}
            Err(e) => bad.push(e),
        }
    }
    *waits() = wait;
    if bad.is_empty() { Ok(()) } else { Err(bad.join("; ")) }
}

/// Подождать до 5 с, пока программы закроются.
fn patience(closed: impl Fn() -> bool) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !closed() && std::time::Instant::now() < until { std::thread::sleep(std::time::Duration::from_millis(250)); }
}

/// Открыть снова то, что закрыли. Адрес моста берём из реестра: RustyCH мог запуститься раньше, чем его прописали,
/// и передал бы программе своё старое окружение — её агент пошёл бы к Google с настоящего IP.
fn reopen(a: &App) {
    let Some(exe) = a.open else { return };
    let mut c = std::process::Command::new(exe());
    for k in crate::envvar::VARS {
        if let Some(v) = crate::envvar::get(k) { c.env(k, v); }
        // при удалении RustyCH моста уже нет, а в нашем окружении его адрес ещё остался
        else if std::env::var(k).is_ok_and(|v| v.starts_with("http://127.0.0.1:")) { c.env_remove(k); }
    }
    let _ = c.spawn();
}

/// Для действий человека (ползунки, порт, удаление): всё, что мешает, закрываем сами — жёстко, иначе на выходе
/// программа перепишет профиль без нашей настройки, — меняем и открываем снова (ChatGPT человек откроет сам).
/// Не закрылось за 5 с (запущено от администратора) — остаётся `waiting`, окно допишет, когда закроют.
pub fn sync_now(on: Apps, agy: bool, bridge: u16) -> Result<(), String> {
    // по одному: иначе «выключить», пока «включить» ждёт закрытия, ничего не сделает, а «включить» допишет прокси
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut last = sync(on, bridge);
    let open = waits().clone();
    if !open.is_empty() {
        for &i in &open { running(APPS[i].exe, true); }
        patience(|| !open.iter().any(|&i| running(APPS[i].exe, false)));
        last = sync(on, bridge);
    }
    let agent = agent_sync(agy);
    for i in open { if !waits().contains(&i) { reopen(&APPS[i]); } }
    last.and(agent)
}

// --- Отказ Antigravity по региону. По желанию человека и с предупреждением: файл чужой, Google может забанить.
// Прокси тут не помогает: аккаунт и адрес в разрешённой стране, а сервер всё равно присылает отказ (23.12.2026).

/// Кто сам ходит к Google за правом на вход. Проверено: Antigravity 2.42.0 и 2.43.1, `agy` 1.6.4. Antigravity IDE — только прокси.
struct Agent {
    name: &'static str,
    /// от %LOCALAPPDATA%
    file: &'static str,
    /// чьё окно держит этот файл (место в `APPS`)
    app: Option<usize>,
}
const AGENTS: [Agent; 2] = [
    Agent { name: "Antigravity", file: r"Programs\antigravity\resources\bin\language_server.exe", app: Some(1) },
    Agent { name: "agy", file: r"agy\bin\agy.exe", app: None },
];
fn agent(i: usize) -> PathBuf { local().join(AGENTS[i].file) }

/// Имя поля с отказом в ответе Google. Меняем в нём букву — агент поля не узнаёт и входит дальше. Длина та же:
/// файл не сдвигается, а обратная замена возвращает его байт в байт, вместе с подписью Google.
const REFUSAL: [(&[u8], &[u8]); 2] = [(b"ineligible_tiers", b"iceligible_tiers"), (b"ineligibleTiers", b"iceligibleTiers")];

/// Размер и время файла: Antigravity обновился — отметка другая, и файл надо менять заново.
pub type Stamp = (u64, u64);

fn stamp(path: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.len(), m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_millis() as u64))
}

/// Спрятать отказ (`hide`) или вернуть. Сколько мест поменяли и сколько уже были такими.
fn hide_refusal(data: &mut [u8], hide: bool) -> (usize, usize) {
    let (mut new, mut same) = (0, 0);
    for i in 0..data.len() {
        if data[i] != b'i' { continue; }
        for (plain, ours) in REFUSAL {
            let (from, to) = if hide { (plain, ours) } else { (ours, plain) };
            if data[i..].starts_with(from) { data[i..i + to.len()].copy_from_slice(to); new += 1; }
            else if data[i..].starts_with(to) { same += 1; }
        }
    }
    (new, same)
}

fn rewrite(path: &Path, hide: bool) -> Result<Stamp, String> {
    let fail = |e: std::io::Error| format!("Файл Antigravity не изменить: {e}");
    let mut data = std::fs::read(path).map_err(fail)?;
    match hide_refusal(&mut data, hide) {
        (0, 0) => return Err("В этой версии Antigravity нужного места в файле нет, ничего не изменено.".into()),
        (0, _) => {}
        _ => {
            // через временный файл: обрубок вместо агента — Antigravity не запустится
            let tmp = path.with_extension("rustych-tmp");
            std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, path)).inspect_err(|_| { let _ = std::fs::remove_file(&tmp); }).map_err(fail)?;
        }
    }
    stamp(path).ok_or_else(|| "Файл Antigravity пропал".into())
}

/// Чем кончилась последняя попытка: не закрылся или не вышло. И то и другое — для этого файла: обновился — пробуем заново.
struct Tried { wait: Option<Stamp>, bad: Option<(bool, Stamp, String)> }
static TRIED: Mutex<[Tried; 2]> = Mutex::new([const { Tried { wait: None, bad: None } }; 2]);
fn tried() -> std::sync::MutexGuard<'static, [Tried; 2]> { TRIED.lock().unwrap_or_else(|e| e.into_inner()) }

pub fn agent_installed() -> bool { (0..AGENTS.len()).any(|i| agent(i).is_file()) }
/// Кого не вышло закрыть: «Antigravity и agy».
pub fn agent_waiting() -> Option<String> {
    let v: Vec<&str> = AGENTS.iter().zip(tried().iter()).filter(|(_, t)| t.wait.is_some()).map(|(a, _)| a.name).collect();
    (!v.is_empty()).then(|| v.join(" и "))
}
pub fn agent_error() -> Option<String> { tried().iter().find_map(|t| t.bad.as_ref().map(|b| b.2.clone())) }

/// Отметка файла после нашей правки — у каждого своя.
fn saved(s: &mut crate::config::Settings, i: usize) -> &mut Option<Stamp> { if i == 0 { &mut s.agy_stamp } else { &mut s.agy_cli_stamp } }

/// `ours` — отметка файла после нашей правки: совпала — он изменён нами.
fn due(on: bool, now: Option<Stamp>, ours: Option<Stamp>) -> bool { now.is_some() && on != (now == ours) }

fn agent_due_at(i: usize, on: bool, s: &mut crate::config::Settings) -> bool {
    let now = stamp(&agent(i));
    due(on, now, *saved(s, i)) && !tried()[i].bad.as_ref().is_some_and(|b| b.0 == on && Some(b.1) == now)
}

/// Надо ли менять чей-то файл. Дёшево: только размер и время.
pub fn agent_due(on: bool) -> bool {
    let mut s = crate::config::load();
    (0..AGENTS.len()).any(|i| agent_due_at(i, on, &mut s))
}

/// Запущенный exe Windows не даёт открыть на запись.
fn busy(path: &Path) -> bool { std::fs::OpenOptions::new().write(true).open(path).is_err_and(|e| e.raw_os_error() == Some(32)) }

/// Довести файлы до выключателя. Долго (сотни МБ) — звать фоном. Занятый файл освобождаем сами: пока он не изменён,
/// Antigravity всё равно не пускает, терять там нечего.
pub fn agent_sync(on: bool) -> Result<(), String> {
    static ONE: Mutex<()> = Mutex::new(());
    // уже работает — окно позовёт снова через 3 с
    let Ok(_one) = ONE.try_lock() else { return Ok(()) };
    let bad: Vec<String> = (0..AGENTS.len()).filter_map(|i| agent_one(i, on).err()).collect();
    if bad.is_empty() { Ok(()) } else { Err(bad.join("; ")) }
}

fn agent_one(i: usize, on: bool) -> Result<(), String> {
    let (path, name) = (agent(i), AGENTS[i].name);
    if !agent_due_at(i, on, &mut crate::config::load()) { tried()[i].wait = None; return Ok(()); }
    let (mut closed, mut done) = (None, Ok(()));
    // второй заход — если программа запустилась, пока мы меняли файл (сразу после её обновления)
    for _ in 0..2 {
        // уже закрывали, и не вышло (запущен от администратора) — только ждём
        if busy(&path) && (tried()[i].wait.is_none() || tried()[i].wait != stamp(&path)) {
            closed = AGENTS[i].app.map(|a| &APPS[a]).filter(|a| running(a.exe, true)).or(closed);
            running(&path.to_string_lossy(), true);
            patience(|| !busy(&path));
        }
        let wait = if busy(&path) { stamp(&path) } else { None };
        tried()[i] = Tried { wait, bad: None };
        done = if wait.is_some() { Ok(()) } else { rewrite(&path, on).map(|s| {
            crate::config::update(|c| *saved(c, i) = on.then_some(s));
            crate::journal::add(crate::journal::Level::Info, if on { format!("Файл {name} изменён: отказ по региону он больше не замечает") } else { format!("Файл {name} снова как был") });
        }) };
        if done.is_ok() || !busy(&path) { break; }
    }
    if let (Err(e), Some(s)) = (&done, stamp(&path)) { tried()[i].bad = Some((on, s, format!("{name}: {e}"))); }
    if let Some(a) = closed { reopen(a); }
    done.map_err(|e| format!("{name}: {e}"))
}

// --- Уборка за v0.5.0: тот ставил PAC моста в настройки прокси Windows. shortcut: убрать вместе с
// gemini_saved в config, когда 0.5.0 ни у кого не останется. Запись в WinINet — как в Clod Helper (MIT).

/// Настройки прокси Windows (соединение по умолчанию), как в «Параметры → Прокси».
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Conf {
    /// 1 — напрямую, 2 — прокси, 4 — сценарий (PAC), 8 — автоопределение.
    pub flags: u32,
    pub server: Option<String>,
    pub bypass: Option<String>,
    pub pac_url: Option<String>,
}

const DIRECT: u32 = 1;
const AUTO_URL: u32 = 4;

impl Conf {
    /// PAC моста v0.5.0 на любом порту.
    fn is_ours(&self) -> bool {
        self.flags & AUTO_URL != 0 && self.pac_url.as_deref().is_some_and(|u| u.starts_with("http://127.0.0.1:") && u.ends_with("/gemini.pac"))
    }
}

fn option(id: u32) -> INTERNET_PER_CONN_OPTIONW {
    // SAFETY: POD-структура WinInet, нули — пустое значение
    let mut o: INTERNET_PER_CONN_OPTIONW = unsafe { std::mem::zeroed() };
    o.dwOption = id;
    o
}

fn list(opts: &mut [INTERNET_PER_CONN_OPTIONW; 4]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: std::ptr::null_mut(), // соединение по умолчанию (LAN)
        dwOptionCount: 4,
        dwOptionError: 0,
        pOptions: opts.as_mut_ptr(),
    }
}

fn options() -> [INTERNET_PER_CONN_OPTIONW; 4] {
    [INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_PROXY_SERVER, INTERNET_PER_CONN_PROXY_BYPASS, INTERNET_PER_CONN_AUTOCONFIG_URL].map(option)
}

/// Строка от WinInet: прочитать и освободить.
unsafe fn take(p: *mut u16) -> Option<String> {
    if p.is_null() { return None; }
    // SAFETY: WinInet отдаёт строку с NUL, выделенную GlobalAlloc
    unsafe {
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        GlobalFree(p as _);
        Some(s)
    }
}

fn read() -> Result<Conf, String> {
    let mut opts = options();
    let mut l = list(&mut opts);
    let mut size = l.dwSize;
    // SAFETY: l и opts живы на время вызова; для FLAGS заполнен dwValue, для остальных — pszValue
    unsafe {
        if InternetQueryOptionW(std::ptr::null(), INTERNET_OPTION_PER_CONNECTION_OPTION, &mut l as *mut _ as _, &mut size) == 0 {
            return Err(format!("Не прочитать настройки прокси Windows: {}", std::io::Error::last_os_error()));
        }
        Ok(Conf { flags: opts[0].Value.dwValue, server: take(opts[1].Value.pszValue), bypass: take(opts[2].Value.pszValue), pac_url: take(opts[3].Value.pszValue) })
    }
}

fn write(c: &Conf) -> Result<(), String> {
    let w = |s: &Option<String>| crate::winsys::wide(s.as_deref().unwrap_or(""));
    let (mut server, mut bypass, mut url) = (w(&c.server), w(&c.bypass), w(&c.pac_url));
    let mut opts = options();
    opts[0].Value.dwValue = c.flags;
    opts[1].Value.pszValue = server.as_mut_ptr();
    opts[2].Value.pszValue = bypass.as_mut_ptr();
    opts[3].Value.pszValue = url.as_mut_ptr();
    let l = list(&mut opts);
    // SAFETY: строки и opts живы до конца вызовов, WinInet копирует значения
    unsafe {
        if InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_PER_CONNECTION_OPTION, &l as *const _ as _, l.dwSize) == 0 {
            return Err(format!("Не записать настройки прокси Windows: {}", std::io::Error::last_os_error()));
        }
        // браузеры перечитают настройки сами, без перезапуска
        InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
        InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
    }
    Ok(())
}

/// Убрать PAC моста из настроек прокси Windows и вернуть то, что было до v0.5.0.
pub fn undo_pac() -> Result<(), String> {
    let saved = crate::config::load().gemini_saved;
    if read()?.is_ours() {
        write(&saved.clone().filter(|c| !c.is_ours()).unwrap_or(Conf { flags: DIRECT, ..Default::default() }))?;
        crate::journal::add(crate::journal::Level::Info, "Сценарий Gemini убран из настроек прокси Windows: теперь прокси прописан в самом Gemini");
    }
    if saved.is_some() { crate::config::update(|s| s.gemini_saved = None); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_pref() {
        let v = |s: Option<String>| serde_json::from_str::<Value>(&s.unwrap()).unwrap();
        let ours = serde_json::json!({ "mode": "fixed_servers", "server": "127.0.0.1:1490", "bypass_list": "localhost;127.0.0.1;::1" });
        // чужие ключи остаются, BOM не мешает
        let on = v(with_proxy("Gemini", Some("\u{feff}{\"spellcheck\":{\"dictionaries\":[\"ru\"]}}"), Some(1488)).unwrap());
        assert_eq!(on, serde_json::json!({ "spellcheck": { "dictionaries": ["ru"] }, "proxy": ours }));
        assert_eq!(v(with_proxy("Gemini", None, Some(1488)).unwrap()), serde_json::json!({ "proxy": ours }));
        // уже стоит — не пишем; сменили порт — переписываем
        assert_eq!(with_proxy("Gemini", Some(&on.to_string()), Some(1488)).unwrap(), None);
        assert!(with_proxy("Gemini", Some(&on.to_string()), Some(2000)).unwrap().unwrap().contains("127.0.0.1:2002"));
        // выключение убирает только наш прокси
        assert_eq!(v(with_proxy("Gemini", Some(&on.to_string()), None).unwrap()), serde_json::json!({ "spellcheck": { "dictionaries": ["ru"] } }));
        assert_eq!(with_proxy("Gemini", Some(r#"{"proxy":{"mode":"fixed_servers","server":"corp:3128"}}"#), None).unwrap(), None);
        assert_eq!(with_proxy("Gemini", Some("{}"), None).unwrap(), None);
        // испорченный профиль не затираем
        assert!(with_proxy("Gemini", Some("{oops"), Some(1488)).is_err() && with_proxy("Gemini", Some("[1]"), Some(1488)).is_err());
    }

    /// Номера и имена, на которые опирается остальной код.
    #[test]
    fn table() {
        assert!(AGENTS.iter().all(|a| a.app.is_none_or(|i| APPS[i].name == a.name)));
        assert_eq!(APPS.iter().filter(|a| a.chatgpt).map(|a| a.name).collect::<Vec<_>>(), ["ChatGPT"]);
        assert!(APPS.iter().all(|a| a.exe.trim_end_matches(".exe") == a.name && !a.files.is_empty()));
    }

    /// ChatGPT: прокси встаёт во все три файла, даже которых ещё нет, и уходит, не тронув чужого.
    #[test]
    fn profile_files() {
        let dir = std::env::temp_dir().join(format!("rustych-apps-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Local State"), r#"{"os_crypt":{"encrypted_key":"abc"}}"#).unwrap();
        let gpt = APPS.iter().find(|a| a.chatgpt).unwrap();
        let on = pending(gpt, &dir, Some(1488)).unwrap();
        assert_eq!(on.len(), 3);
        for (p, t) in &on { save(p, t).unwrap(); }
        assert!(pending(gpt, &dir, Some(1488)).unwrap().is_empty());
        let off = pending(gpt, &dir, None).unwrap();
        assert_eq!(off.len(), 3);
        for (p, t) in &off { save(p, t).unwrap(); }
        assert_eq!(std::fs::read_to_string(dir.join("Local State")).unwrap(), r#"{"os_crypt":{"encrypted_key":"abc"}}"#);
        assert!(pending(gpt, &dir, None).unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Отказ прячется и возвращается байт в байт; файл без нужного места не трогаем.
    #[test]
    fn refusal() {
        assert!(REFUSAL.iter().all(|(a, b)| a.len() == b.len() && a != b));
        let plain = b"\x12\x10ineligible_tiers\x18\x05 ineligibleTiers;ineligible;ineligibleReason;ineligible_tier".to_vec();
        let mut d = plain.clone();
        assert_eq!(hide_refusal(&mut d, true), (2, 0));
        assert_eq!(d, b"\x12\x10iceligible_tiers\x18\x05 iceligibleTiers;ineligible;ineligibleReason;ineligible_tier");
        assert_eq!(hide_refusal(&mut d, true), (0, 2));
        assert_eq!(hide_refusal(&mut d, false), (2, 0));
        assert_eq!(d, plain);

        let f = std::env::temp_dir().join(format!("rustych-agent-{}.exe", std::process::id()));
        std::fs::write(&f, &plain).unwrap();
        assert_eq!(rewrite(&f, true).unwrap(), stamp(&f).unwrap());
        assert!(std::fs::read(&f).unwrap().windows(15).any(|w| w == b"iceligibleTiers"));
        rewrite(&f, false).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), plain);
        std::fs::write(&f, b"new version").unwrap();
        assert!(rewrite(&f, true).is_err() && std::fs::read(&f).unwrap() == b"new version");
        assert!(!f.with_extension("rustych-tmp").exists());
        std::fs::remove_file(&f).unwrap();
        // на настоящем файле — руками: AGY_EXE=<копия> cargo test --release refusal
        if let Some(p) = std::env::var_os("AGY_EXE").map(PathBuf::from) {
            let was = std::fs::read(&p).unwrap();
            rewrite(&p, true).unwrap();
            std::fs::copy(&p, p.with_extension("hidden.exe")).unwrap();
            rewrite(&p, false).unwrap();
            assert!(std::fs::read(&p).unwrap() == was);
        }
    }

    /// Запущенный файл занят; закрываем его по полному пути, и он освобождается.
    #[test]
    fn busy_exe() {
        let f = std::env::temp_dir().join(format!("rustych-busy-{}.exe", std::process::id()));
        std::fs::copy(Path::new(&std::env::var_os("SystemRoot").unwrap()).join(r"System32\PING.EXE"), &f).unwrap();
        assert!(!busy(&f) && !busy(Path::new("Z:\\нет такого")));
        let mut p = std::process::Command::new(&f).args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        assert!(busy(&f));
        assert!(running(&f.to_string_lossy(), true));
        patience(|| !busy(&f));
        assert!(!busy(&f));
        let _ = p.wait();
        std::fs::remove_file(&f).unwrap();
    }

    #[test]
    fn agent_due_cases() {
        let (a, b) = (Some((1, 1)), Some((1, 2)));
        assert!(due(true, a, None) && due(true, b, a)); // включили; Antigravity обновился
        assert!(!due(true, a, a) && due(false, a, a)); // уже изменён; выключили — вернуть
        assert!(!due(false, a, None) && !due(false, b, a)); // не трогали; обновился сам
        assert!(!due(true, None, None) && !due(false, None, a)); // не установлен
    }

    #[test]
    fn old_pac_is_ours() {
        let pac = |flags, url: &str| Conf { flags, pac_url: Some(url.into()), ..Default::default() };
        assert!(pac(DIRECT | AUTO_URL, "http://127.0.0.1:1490/gemini.pac").is_ours());
        assert!(!pac(DIRECT | AUTO_URL, "http://wpad.corp/proxy.pac").is_ours());
        // адрес остался, а флаг сценария снят — уже не наш
        assert!(!pac(DIRECT, "http://127.0.0.1:1490/gemini.pac").is_ours());
    }
}
