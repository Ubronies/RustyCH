//! macOS: значок в строке меню, меню, уведомления и одна копия окна на пользователя.
//! Значок и меню — крейт tray-icon (NSStatusItem). Вторая копия и `--uninstall` говорят с первой через
//! unix-сокет `window.sock` в папке настроек: «show» — показать окно, «quit» — выйти.
//! Повторное открытие уже запущенной программы (двойной щелчок по RustyCH.app, Spotlight, Launchpad) macOS
//! шлёт событием «reopen», а не новым процессом — на него тоже показываем окно: значок в строке меню
//! macOS прячет, когда значков больше, чем помещается.
use block2::RcBlock;
use objc2::{rc::Retained, runtime::{Bool, NSObjectProtocol}};
use objc2_foundation::{NSError, NSString};
use objc2_user_notifications::*;
use std::cell::RefCell;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TrayCmd { Open, Check, Quit, QuitAll, Settings, About }

type Handler = Box<dyn Fn(TrayCmd)>;

thread_local! {
    static HANDLER: RefCell<Option<Handler>> = const { RefCell::new(None) };
    static TRAY: RefCell<Option<TrayIcon>> = const { RefCell::new(None) };
    static ICON: RefCell<Option<(Icon, String)>> = const { RefCell::new(None) };
}

const LOCK: &str = "window.lock";
fn sock_path() -> std::path::PathBuf { crate::config::dir().join("window.sock") }

fn lock_held() -> bool {
    let Ok(f) = File::options().read(true).open(crate::config::dir().join(LOCK)) else { return false };
    // SAFETY: живой дескриптор; взятую блокировку отпускает закрытие файла
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) != 0 }
}

fn tell(msg: &str) -> bool {
    UnixDatagram::unbound().is_ok_and(|s| s.send_to(msg.as_bytes(), sock_path()).is_ok())
}

/// false — окно уже запущено: ему отправлена просьба показаться, этой копии выйти.
pub fn single() -> bool {
    let _ = std::fs::create_dir_all(crate::config::dir());
    let Ok(f) = File::options().create(true).truncate(false).write(true).open(crate::config::dir().join(LOCK)) else { return true };
    // SAFETY: живой дескриптор; файл держим до конца процесса. Несколько попыток: другая копия могла на миг
    // взять блокировку на чтение, проверяя, живо ли окно
    let try_lock = || unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    if !(0..5).any(|i| { if i > 0 { std::thread::sleep(Duration::from_millis(30)); } try_lock() }) {
        tell("show");
        return false;
    }
    std::mem::forget(f);
    listen();
    true
}

/// Слушать просьбы второй копии в своём потоке; команды — в поток окна.
fn listen() {
    let p = sock_path();
    let _ = std::fs::remove_file(&p);
    let Ok(sock) = UnixDatagram::bind(&p) else { return };
    std::thread::spawn(move || {
        let mut buf = [0u8; 16];
        while let Ok(n) = sock.recv(&mut buf) {
            let cmd = match &buf[..n] { b"show" => TrayCmd::Open, b"quit" => TrayCmd::Quit, _ => continue };
            let _ = slint::invoke_from_event_loop(move || send(cmd));
        }
    });
}

/// После обновления старая копия ещё закрывается — подождать её (до 10 с).
pub fn wait_previous() {
    for _ in 0..100 {
        if !lock_held() { return; }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Попросить работающее окно выйти и подождать (до 5 с). Мост это не трогает.
pub fn ask_running_to_quit() {
    if !lock_held() { return; }
    tell("quit");
    for _ in 0..50 {
        if !lock_held() { return; }
        std::thread::sleep(Duration::from_millis(100));
    }
}

const MENU: &[(&str, &str, Option<TrayCmd>)] = &[
    ("open", "Открыть RustyCH", Some(TrayCmd::Open)),
    ("check", "Проверить прокси", Some(TrayCmd::Check)),
    ("", "", None),
    ("quit", "Выйти, мост оставить", Some(TrayCmd::Quit)),
    ("quitall", "Остановить мост и выйти", Some(TrayCmd::QuitAll)),
];

/// Поставить значок. Создаётся, когда цикл событий уже идёт: так требует AppKit.
pub fn install(on_cmd: impl Fn(TrayCmd) + 'static) {
    HANDLER.with(|h| *h.borrow_mut() = Some(Box::new(on_cmd)));
    MenuEvent::set_event_handler(Some(|e: MenuEvent| {
        let id = e.id().0.clone();
        let own = match id.as_str() { "settings" => Some(TrayCmd::Settings), "about" => Some(TrayCmd::About), _ => None };
        if let Some(cmd) = own.or_else(|| MENU.iter().find(|m| m.0 == id).and_then(|m| m.2)) {
            let _ = slint::invoke_from_event_loop(move || send(cmd));
        }
    }));
    slint::Timer::single_shot(Duration::ZERO, create);
}

/// Меню программы вверху экрана: по-русски, с ⌘W, ⌘M и ⌘,. Slint при каждом выходе окна вперёд ставит своё, английское
/// и без них, поэтому зовём сразу после него (`ui::run`, событие Focused).
pub fn app_menu() {
    use tray_icon::menu::{Submenu, accelerator::{Accelerator, Code, Modifiers}};
    thread_local! {
        static BAR: Option<Menu> = {
            let line = PredefinedMenuItem::separator;
            let app = Submenu::with_items("RustyCH", true, &[
                &MenuItem::with_id("about", "О программе RustyCH", true, None), &line(),
                &MenuItem::with_id("settings", "Настройки…", true, Some(Accelerator::new(Some(Modifiers::SUPER), Code::Comma))), &line(),
                &PredefinedMenuItem::hide(Some("Скрыть RustyCH")), &PredefinedMenuItem::hide_others(Some("Скрыть остальные")),
                &PredefinedMenuItem::show_all(Some("Показать все")), &line(),
                &PredefinedMenuItem::quit(Some("Завершить RustyCH")),
            ]);
            let window = Submenu::with_items("Окно", true, &[&PredefinedMenuItem::close_window(Some("Закрыть")), &PredefinedMenuItem::minimize(Some("Свернуть"))]);
            app.and_then(|a| Menu::with_items(&[&a, &window?])).ok()
        };
    }
    BAR.with(|m| if let Some(m) = m { m.init_for_nsapp(); });
}

/// Пока окно открыто, программа есть в Dock и ⌘Tab; без окна — только значок в строке меню.
pub fn in_dock(on: bool) {
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy as Policy};
    let Some(mtm) = objc2::MainThreadMarker::new() else { return };
    NSApplication::sharedApplication(mtm).setActivationPolicy(if on { Policy::Regular } else { Policy::Accessory });
}

objc2::define_class!(
    // SAFETY: NSObject без своих полей; метод вызывает AppKit в главном потоке
    #[unsafe(super(objc2::runtime::NSObject))]
    #[thread_kind = objc2::MainThreadOnly]
    #[name = "RustyCHReopenHandler"]
    struct Reopen;

    impl Reopen {
        #[unsafe(method(handleReopen:withReply:))]
        fn handle_reopen(&self, _event: &objc2_foundation::NSAppleEventDescriptor, _reply: &objc2_foundation::NSAppleEventDescriptor) {
            send(TrayCmd::Open);
        }
    }
);

/// Событие «reopen» ('aevt'/'rapp') → показать окно. Ставим, когда цикл событий уже идёт: иначе AppKit
/// при запуске поставил бы поверх свой обработчик.
fn handle_reopen() {
    use objc2::{MainThreadMarker, MainThreadOnly, msg_send, sel};
    let Some(mtm) = MainThreadMarker::new() else { return };
    // SAFETY: init у NSObject; обработчик живёт до конца процесса (forget)
    let h: Retained<Reopen> = unsafe { msg_send![Reopen::alloc(mtm), init] };
    let mgr = objc2_foundation::NSAppleEventManager::sharedAppleEventManager();
    const AEVT: u32 = u32::from_be_bytes(*b"aevt");
    const RAPP: u32 = u32::from_be_bytes(*b"rapp");
    // SAFETY: селектор есть у класса выше, сигнатура (событие, ответ)
    let _: () = unsafe { msg_send![&*mgr, setEventHandler: &*h, andSelector: sel!(handleReopen:withReply:), forEventClass: AEVT, andEventID: RAPP] };
    std::mem::forget(h);
}

/// Вывести окно программы на передний план: у программы без значка в Dock (LSUIElement) само оно не выходит.
pub fn activate() {
    let Some(mtm) = objc2::MainThreadMarker::new() else { return };
    #[allow(deprecated)] // activate() — только с macOS 14, а мы поддерживаем с 11
    objc2_app_kit::NSApplication::sharedApplication(mtm).activateIgnoringOtherApps(true);
}

/// Заголовок окна как у приложений Apple: прозрачный, без надписи, содержимое уходит под него,
/// и светофор ложится на боковую панель. Тянуть окно — за полосу сверху (App.drag-window).
/// Первый щелчок по окну на заднем плане только выводит его вперёд: winit без просьбы отдал бы его кнопке под курсором.
pub fn unified_titlebar(a: slint::winit_030::winit::window::WindowAttributes) -> slint::winit_030::winit::window::WindowAttributes {
    use slint::winit_030::winit::platform::macos::WindowAttributesExtMacOS;
    a.with_titlebar_transparent(true).with_title_hidden(true).with_fullsize_content_view(true).with_accepts_first_mouse(false)
}

/// Цвет акцента из «Системных настроек → Оформление» (синий, фиолетовый…), в sRGB.
pub fn accent_color() -> Option<slint::Color> {
    use objc2_app_kit::{NSColor, NSColorSpace};
    let c = NSColor::controlAccentColor().colorUsingColorSpace(&NSColorSpace::sRGBColorSpace())?;
    let b = |v: f64| (v.clamp(0.0, 1.0) * 255.0).round() as u8;
    Some(slint::Color::from_rgb_u8(b(c.redComponent()), b(c.greenComponent()), b(c.blueComponent())))
}

/// Высота окна под экран: строка меню и Dock съедают часть, а на 1280×800
/// окно в 800 pt не влезало, и нижние пункты страниц уходили за край. Ниже — страницы прокручиваются.
pub fn fit_height(want: f32) -> f32 {
    let Some(mtm) = objc2::MainThreadMarker::new() else { return want };
    // по самому низкому из экранов: на каком откроется окно, заранее не знаем (ноутбук + монитор)
    let Some(low) = objc2_app_kit::NSScreen::screens(mtm).iter().map(|s| s.visibleFrame().size.height).reduce(f64::min) else { return want };
    // заголовок окна прозрачный и лежит поверх содержимого (unified_titlebar): отдельно его не вычитаем
    let free = low as f32 - 8.0;
    want.min(free).max(420.0)
}

fn create() {
    handle_reopen();
    listen_notes();
    let menu = Menu::new();
    for &(id, text, _) in MENU {
        let _ = if id.is_empty() { menu.append(&PredefinedMenuItem::separator()) } else { menu.append(&MenuItem::with_id(id, text, true, None)) };
    }
    let (icon, tip) = ICON.with(|i| i.borrow().clone()).unwrap_or_else(|| (crate::trayicon::render(crate::trayicon::State::Good, icon_size()), "RustyCH".into()));
    match TrayIconBuilder::new().with_menu(Box::new(menu)).with_icon(icon).with_icon_as_template(true).with_tooltip(tip).build() {
        Ok(t) => TRAY.with(|c| *c.borrow_mut() = Some(t)),
        Err(e) => crate::journal::add(crate::journal::Level::Bad, format!("Значок в строке меню не появился: {e}")),
    }
}

/// Размер значка в пикселях: tray-icon рисует его высотой 18 pt, на Retina это 36.
pub fn icon_size() -> i32 { 36 }

/// Новый значок и подсказка.
pub fn set_status(icon: Icon, tip: &str) {
    ICON.with(|i| *i.borrow_mut() = Some((icon.clone(), tip.to_string())));
    TRAY.with(|t| if let Some(t) = t.borrow().as_ref() {
        let _ = t.set_icon(Some(icon));
        let _ = t.set_tooltip(Some(tip));
    });
}

objc2::define_class!(
    // SAFETY: NSObject без своих полей
    #[unsafe(super(objc2::runtime::NSObject))]
    #[name = "RustyCHNotes"]
    struct Notes;

    unsafe impl NSObjectProtocol for Notes {}

    unsafe impl UNUserNotificationCenterDelegate for Notes {
        /// Показывать, даже когда окно программы впереди.
        #[unsafe(method(userNotificationCenter:willPresentNotification:withCompletionHandler:))]
        fn will_present(&self, _center: &UNUserNotificationCenter, _note: &UNNotification, done: &block2::DynBlock<dyn Fn(UNNotificationPresentationOptions)>) {
            done.call((UNNotificationPresentationOptions::Banner | UNNotificationPresentationOptions::List,));
        }

        /// Щелчок по уведомлению — показать окно.
        #[unsafe(method(userNotificationCenter:didReceiveNotificationResponse:withCompletionHandler:))]
        fn clicked(&self, _center: &UNUserNotificationCenter, _answer: &UNNotificationResponse, done: &block2::DynBlock<dyn Fn()>) {
            let _ = slint::invoke_from_event_loop(|| send(TrayCmd::Open));
            done.call(());
        }
    }
);

/// Программу без .app (`cargo run`) macOS за обращение к уведомлениям роняет.
fn notes() -> Option<Retained<UNUserNotificationCenter>> {
    crate::install::own_bundle().map(|_| UNUserNotificationCenter::currentNotificationCenter())
}

/// Слушать щелчки и сразу спросить разрешение: важное («Claude без сети») приходит, когда окна уже нет.
fn listen_notes() {
    use objc2::{AnyThread, msg_send, runtime::ProtocolObject};
    let Some(center) = notes() else { return };
    // SAFETY: init у NSObject; центр держит делегата слабо, поэтому не отпускаем (forget)
    let d: Retained<Notes> = unsafe { msg_send![Notes::alloc(), init] };
    center.setDelegate(Some(ProtocolObject::from_ref(&*d)));
    std::mem::forget(d);
    center.requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert, &RcBlock::new(|_: Bool, _: *mut NSError| {}));
}

/// Системное уведомление от имени RustyCH. Человек запретил — молчим; не дала сама macOS (подпись не от Apple) —
/// через osascript, тогда оно от «Редактора скриптов».
pub fn toast(title: &str, text: &str) {
    fn by_script(title: &str, text: &str) {
        let q = |s: &str| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""));
        let script = format!("display notification {} with title \"RustyCH\" subtitle {}", q(text), q(title));
        let _ = std::process::Command::new("/usr/bin/osascript").args(["-e", &script]).spawn();
    }
    let Some(center) = notes() else { return by_script(title, text) };
    let (title, text, c) = (title.to_string(), text.to_string(), center.clone());
    center.requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert, &RcBlock::new(move |ok: Bool, _: *mut NSError| {
        if ok.as_bool() {
            let note = UNMutableNotificationContent::new();
            note.setTitle(&NSString::from_str(&title));
            note.setBody(&NSString::from_str(&text));
            // имя — заголовок: повтор того же заменяет прошлое, а не копится
            let r = UNNotificationRequest::requestWithIdentifier_content_trigger(&NSString::from_str(&title), &note, None);
            return c.addNotificationRequest_withCompletionHandler(&r, None);
        }
        let (title, text) = (title.clone(), text.clone());
        c.getNotificationSettingsWithCompletionHandler(&RcBlock::new(move |s: std::ptr::NonNull<UNNotificationSettings>| {
            // SAFETY: настройки живы до конца вызова
            if unsafe { s.as_ref() }.authorizationStatus() != UNAuthorizationStatus::Denied { by_script(&title, &text); }
        }));
    }));
}

/// Завершиться сразу (настройки уже на диске — пишутся при каждом изменении).
pub fn exit_now() -> ! {
    let _ = std::fs::remove_file(sock_path());
    std::process::exit(0)
}

fn send(cmd: TrayCmd) {
    slint::Timer::single_shot(Duration::ZERO, move || HANDLER.with(|h| if let Some(f) = h.borrow().as_ref() { f(cmd) }));
}
