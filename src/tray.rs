//! Значок в трее, меню, уведомления и один экземпляр на сессию (из RustyCH). Win32 напрямую
//! (схема из RustShooter): окно-невидимка ловит клики по значку и просьбу второго экземпляра открыть настройки.
use crate::winsys::wide;
use std::cell::{Cell, RefCell};
use std::ptr::{null, null_mut};
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::HKEY_CURRENT_USER;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum TrayCmd { Open, Check, Quit, QuitAll, Theme }

const CLASS: &str = "RustyCH.tray";
const WM_TRAY: u32 = WM_APP + 1;
/// Второй экземпляр просит первый показать окно.
const WM_SHOW: u32 = WM_APP + 2;
/// Просьба выйти от `--uninstall`.
const WM_EXIT: u32 = WM_APP + 3;

type Handler = Box<dyn Fn(TrayCmd)>;

thread_local! {
    static HANDLER: RefCell<Option<Handler>> = const { RefCell::new(None) };
    static WND: Cell<HWND> = const { Cell::new(null_mut()) };
    static TASKBAR: Cell<u32> = const { Cell::new(0) };
    static ICON: Cell<HICON> = const { Cell::new(null_mut()) };
    static TIP: RefCell<String> = const { RefCell::new(String::new()) };
    static MUTEX: Cell<windows_sys::Win32::Foundation::HANDLE> = const { Cell::new(null_mut()) };
}

fn put(dst: &mut [u16], s: &str) {
    let n = dst.len() - 1;
    for (d, c) in dst.iter_mut().zip(s.encode_utf16().take(n).chain(std::iter::repeat(0))) { *d = c; }
}

fn data(h: HWND) -> NOTIFYICONDATAW {
    // SAFETY: NOTIFYICONDATAW — простая C-структура, нули в ней допустимы
    let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    (d.cbSize, d.hWnd, d.uID) = (size_of::<NOTIFYICONDATAW>() as u32, h, 1);
    d
}

/// false — программа в этой сессии уже запущена: ей отправлена просьба открыть настройки, этому экземпляру выйти.
pub fn single() -> bool {
    // SAFETY: имя — строка с NUL; мьютекс держим до конца процесса
    unsafe {
        let m = CreateMutexW(null(), 0, wide(r"Local\RustyCH.single").as_ptr());
        if m.is_null() || GetLastError() != ERROR_ALREADY_EXISTS { MUTEX.with(|c| c.set(m)); return true; }
        CloseHandle(m);
        let h = FindWindowW(wide(CLASS).as_ptr(), null());
        if !h.is_null() {
            AllowSetForegroundWindow(ASFW_ANY);
            PostMessageW(h, WM_SHOW, 0, 0);
        }
        false
    }
}

/// Подождать (до 10 с), пока прошлая копия выйдет и отпустит значок (перезапуск после обновления).
pub fn wait_previous() {
    use windows_sys::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};
    for _ in 0..100 {
        // SAFETY: имя с NUL; хэндл закрываем сразу
        let m = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, wide(r"Local\RustyCH.single").as_ptr()) };
        if m.is_null() { return; }
        unsafe { CloseHandle(m) };
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Попросить запущенную копию выйти (установка поверх, удаление) и дождаться, пока её exe освободится.
pub fn ask_running_to_quit() {
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject};
    // SAFETY: имя класса — строка с NUL; хэндл процесса закрываем в конце
    unsafe {
        let h = FindWindowW(wide(CLASS).as_ptr(), null());
        if h.is_null() { return; }
        let mut pid = 0;
        GetWindowThreadProcessId(h, &mut pid);
        let p = OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid);
        PostMessageW(h, WM_EXIT, 0, 0);
        if p.is_null() { std::thread::sleep(Duration::from_secs(3)); return; }
        // за 3 с не закрылась — зависла: завершаем сами
        if WaitForSingleObject(p, 3000) != 0 { TerminateProcess(p, 0); WaitForSingleObject(p, 2000); }
        CloseHandle(p);
    }
}

/// Окно-невидимка и значок; вызывать в потоке UI. Команды приходят в `on_cmd` после текущего сообщения.
pub fn install(on_cmd: impl Fn(TrayCmd) + 'static) {
    HANDLER.with(|h| *h.borrow_mut() = Some(Box::new(on_cmd)));
    let (class, tb) = (wide(CLASS), wide("TaskbarCreated"));
    // SAFETY: строки живут до конца вызовов, класс регистрируется один раз за запуск
    unsafe {
        let inst = GetModuleHandleW(null());
        let wc = WNDCLASSW { lpfnWndProc: Some(proc_), hInstance: inst, lpszClassName: class.as_ptr(), ..std::mem::zeroed() };
        RegisterClassW(&wc);
        let h = CreateWindowExW(0, class.as_ptr(), null(), 0, 0, 0, 0, 0, null_mut(), null_mut(), inst, null());
        WND.with(|w| w.set(h));
        let taskbar = RegisterWindowMessageW(tb.as_ptr());
        TASKBAR.with(|t| t.set(taskbar));
        // запущены с правами администратора — Windows (UIPI) не пропустит к нам сообщения обычных процессов:
        // «покажись» от второго запуска, «выйди» от удаления и Проводник, пересоздавший панель задач
        for m in [WM_SHOW, WM_EXIT, taskbar] { ChangeWindowMessageFilterEx(h, m, MSGFLT_ALLOW, null_mut()); }
        apply(h, NIM_ADD);
    }
}

/// Светлая панель задач → тёмные цифры.
pub fn light_taskbar() -> bool { crate::winsys::reg_u32(HKEY_CURRENT_USER, crate::winsys::PERSONALIZE, "SystemUsesLightTheme") == Some(1) }

/// Размер значка трея в пикселях для текущего DPI.
pub fn icon_size() -> i32 {
    // SAFETY: без указателей
    unsafe { windows_sys::Win32::UI::HiDpi::GetSystemMetricsForDpi(SM_CXSMICON, windows_sys::Win32::UI::HiDpi::GetDpiForSystem()) }
}

/// Рабочая область главного экрана (без панели задач) и его масштаб.
// shortcut: считаем по главному экрану, а окно могут открыть и на другом; станет мешать — MonitorFromWindow
fn work_area() -> (RECT, f32) {
    // SAFETY: SPI_GETWORKAREA пишет RECT по указателю на живую переменную
    unsafe {
        let mut r = RECT::default();
        SystemParametersInfoW(SPI_GETWORKAREA, 0, (&raw mut r).cast(), 0);
        (r, windows_sys::Win32::UI::HiDpi::GetDpiForSystem() as f32 / 96.0)
    }
}

/// Высота окна под экран: на ноутбуке 1920×1080 с масштабом 150% окно в 800 не влезало, и «Настройки» уходили за край.
/// Ниже — страницы прокручиваются. 34 — своя шапка (Theme.title-bar).
pub fn fit_height(want: f32) -> f32 {
    let (r, k) = work_area();
    want.min((r.bottom - r.top) as f32 / k - 34.0).max(420.0)
}

/// Экран маленький — окно к верхнему краю, посередине: само оно встало бы ниже, и низ ушёл бы под панель задач.
pub fn fit_position(width: f32, height: f32) -> Option<(i32, i32)> {
    let (r, k) = work_area();
    (fit_height(height) < height).then(|| ((r.left + r.right - (width * k) as i32) / 2, r.top))
}

/// Новый значок и подсказка. Старый значок уничтожается.
pub fn set_status(icon: HICON, tip: &str) {
    let old = ICON.with(|i| i.replace(icon));
    TIP.with(|t| *t.borrow_mut() = tip.to_string());
    let h = WND.with(Cell::get);
    // SAFETY: окно-невидимка наше, значок уже добавлен; старый значок больше нигде не используется
    unsafe {
        if !h.is_null() { apply(h, NIM_MODIFY); }
        if !old.is_null() { DestroyIcon(old); }
    }
}

unsafe fn apply(h: HWND, op: u32) {
    let mut d = data(h);
    d.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
    d.uCallbackMessage = WM_TRAY;
    d.hIcon = ICON.with(Cell::get);
    TIP.with(|t| { let t = t.borrow(); put(&mut d.szTip, if t.is_empty() { "RustyCH" } else { &t }) });
    // SAFETY: d заполнена для нашего окна
    unsafe {
        Shell_NotifyIconW(op, &d);
        if op == NIM_ADD {
            d.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            Shell_NotifyIconW(NIM_SETVERSION, &d);
        }
    }
}

/// Уведомление у значка; без значка — молча ничего.
pub fn toast(title: &str, text: &str) {
    let h = WND.with(Cell::get);
    if h.is_null() { return; }
    let mut d = data(h);
    (d.uFlags, d.dwInfoFlags) = (NIF_INFO, NIIF_INFO | NIIF_RESPECT_QUIET_TIME);
    put(&mut d.szInfoTitle, title);
    put(&mut d.szInfo, text);
    // SAFETY: d заполнена для нашего окна и значка
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &d) };
}

/// Убрать значок и завершиться сразу (настройки уже на диске — пишутся при каждом изменении).
pub fn exit_now() -> ! {
    let h = WND.with(Cell::get);
    // SAFETY: тот же значок, что добавлен в install
    if !h.is_null() { unsafe { Shell_NotifyIconW(NIM_DELETE, &data(h)) }; }
    std::process::exit(0)
}

/// Команду выполняем после текущего сообщения: изнутри оконной процедуры Slint не трогаем.
fn send(cmd: TrayCmd) {
    slint::Timer::single_shot(Duration::ZERO, move || HANDLER.with(|h| if let Some(f) = h.borrow().as_ref() { f(cmd) }));
}

const MENU: &[(usize, &str, Option<TrayCmd>)] = &[
    (1, "Открыть RustyCH", Some(TrayCmd::Open)),
    (2, "Проверить прокси", Some(TrayCmd::Check)),
    (0, "", None),
    (3, "Закрыть окно (мост работает)", Some(TrayCmd::Quit)),
    (4, "Остановить мост и выйти", Some(TrayCmd::QuitAll)),
];

/// Меню в цвет панели задач, как у значков Windows. Документированного способа нет: uxtheme.dll
/// по номерам — 135 SetPreferredAppMode (2 — тёмные, 3 — светлые), 136 FlushMenuThemes. Нет функций — меню светлое.
fn theme_menus() {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    // SAFETY: системная библиотека; сигнатуры функций по номерам стабильны с Windows 10 1903
    unsafe {
        let m = LoadLibraryW(wide("uxtheme.dll").as_ptr());
        if m.is_null() { return; }
        if let Some(f) = GetProcAddress(m, 135usize as *const u8) {
            let set: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(f);
            set(if light_taskbar() { 3 } else { 2 });
        }
        if let Some(f) = GetProcAddress(m, 136usize as *const u8) {
            let flush: unsafe extern "system" fn() = std::mem::transmute(f);
            flush();
        }
    }
}

unsafe fn menu(h: HWND) {
    theme_menus();
    // SAFETY: меню создаём и уничтожаем здесь
    unsafe {
        let m = CreatePopupMenu();
        for &(id, text, _) in MENU {
            if id == 0 { AppendMenuW(m, MF_SEPARATOR, 0, null()); continue; }
            AppendMenuW(m, MF_STRING, id, wide(text).as_ptr());
        }
        SetMenuDefaultItem(m, 1, 0);
        let mut p = POINT { x: 0, y: 0 };
        GetCursorPos(&mut p);
        SetForegroundWindow(h); // без этого меню не закрывается кликом мимо
        let id = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, p.x, p.y, 0, h, null()) as usize;
        DestroyMenu(m);
        PostMessageW(h, WM_NULL, 0, 0); // MSDN: иначе меню при следующем вызове может не закрыться
        if let Some(cmd) = MENU.iter().find(|e| e.0 == id && id != 0).and_then(|e| e.2) { send(cmd); }
    }
}

unsafe extern "system" fn proc_(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_SHOW => send(TrayCmd::Open),
        WM_EXIT => send(TrayCmd::Quit),
        // NOTIFYICON_VERSION_4: событие — в младшем слове lParam
        WM_TRAY => match (l as u32) & 0xffff {
            // NIN_SELECT (WM_USER), NIN_KEYSELECT (WM_USER + 1) и щелчок по уведомлению, NIN_BALLOONUSERCLICK (WM_USER + 5)
            0x400 | 0x401 | 0x405 => send(TrayCmd::Open),
            WM_CONTEXTMENU => unsafe { menu(h) },
            _ => {}
        },
        // сменили тему, анимацию или что-то ещё: winit о теме на Windows молчит (проверено 24.12.2026), узнаём сами
        WM_SETTINGCHANGE => send(TrayCmd::Theme),
        // Проводник перезапустился — значок пропал, ставим заново
        m if m != 0 && m == TASKBAR.with(Cell::get) => unsafe { apply(h, NIM_ADD) },
        _ => return unsafe { DefWindowProcW(h, msg, w, l) },
    }
    0
}
