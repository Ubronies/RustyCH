//! Снимки окна с примерными данными, без моста и настроек: `cargo run --example shot -- <page 0-5, 6 — «О программе»> <light|dark|light10|dark10> <out.png> [stay]`; «10» — вид на Windows 10.
slint::include_modules!();
use slint::{ModelRc, SharedString, VecModel};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let page: i32 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let (dark, win10) = a.get(2).map_or((false, false), |s| (s.starts_with("dark"), s.ends_with("10")));
    let out = a.get(3).cloned().unwrap_or_else(|| "shot.png".into());
    let b = slint::BackendSelector::new().renderer_name("femtovg".into());
    #[cfg(target_os = "macos")]
    let b = b.with_winit_window_attributes_hook(|a| {
        use slint::winit_030::winit::platform::macos::WindowAttributesExtMacOS;
        a.with_titlebar_transparent(true).with_title_hidden(true).with_fullsize_content_view(true)
    });
    // как в ui.rs: на экране (`stay`) видны скругление и тень
    #[cfg(windows)]
    let b = b.with_winit_window_attributes_hook(move |a| {
        use slint::winit_030::winit::platform::windows::{CornerPreference, WindowAttributesExtWindows};
        a.with_decorations(false).with_corner_preference(if win10 { CornerPreference::DoNotRound } else { CornerPreference::Round })
    });
    b.select().unwrap();
    let w = MainWindow::new().unwrap();
    let t = w.global::<Theme>();
    t.set_mac(cfg!(target_os = "macos"));
    t.set_dark(dark);
    t.set_win10(win10);
    let app = w.global::<App>();
    app.set_page(page.min(5));
    app.set_about_open(page == 6);
    app.set_checked(true);
    app.set_version(env!("CARGO_PKG_VERSION").into());
    app.set_bridge_up(true);
    app.set_bridge_text(concat!("Работает отдельно от окна: версия ", env!("CARGO_PKG_VERSION"), ", порт 1488").into());
    app.set_level(0);
    app.set_headline("Claude выходит с одного IP".into());
    app.set_ip("203.0.113.23".into());
    app.set_ip_note("Нидерланды · Example Hosting, закреплён за Claude".into());
    app.set_port("1488".into());
    app.set_way(1);
    app.set_vpn("AmneziaWG".into());
    app.set_proxy_name("Основной".into());
    app.set_proxy_ok(true);
    app.set_locked_ip("203.0.113.23".into());
    app.set_guard_on(true);
    app.set_guard_state("Включено и проверено: прямое соединение с Anthropic не проходит.".into());
    app.set_desktop_note("Claude Desktop ходит через мост на 127.0.0.1:1489, весь его трафик — через прокси.".into());
    app.set_gemini_on(true);
    app.set_gemini_note("Окна — через мост :1490, агент Antigravity и Gemini CLI — через :1488 (HTTPS_PROXY).".into());
    app.set_agy_here(true);
    app.set_agy_note("Не рекомендуется: меняет файл Antigravity, Google может заблокировать аккаунт.".into());
    app.set_chatgpt_on(true);
    app.set_chatgpt_note("Окно — через мост :1490, Codex — через :1488 (HTTPS_PROXY).".into());
    app.set_autostart_note("Мост стартует сразу при входе, раньше Claude, и сам поднимается, если упадёт; значок в трее — следом".into());
    app.set_update_text("Проверяю сам раз в 6 часов и ставлю тихо".into());
    app.set_auto_update(true);
    app.set_size_desktop("412 МБ".into());
    app.set_size_code("38 МБ".into());
    app.set_size_chats("1.2 ГБ".into());
    app.set_size_total("450 МБ".into());
    app.set_env_on(true);
    app.set_autostart(true);
    app.set_autostart_ok(true);
    app.set_scanned(true);
    // флаг Нидерландов: три полосы; в программе — картинка с flagcdn.com
    let flag = |h: u32| {
        let mut b = slint::SharedPixelBuffer::<slint::Rgb8Pixel>::new(h * 3 / 2, h);
        for (i, p) in b.make_mut_slice().iter_mut().enumerate() {
            *p = [slint::Rgb8Pixel::new(174, 28, 40), slint::Rgb8Pixel::new(255, 255, 255), slint::Rgb8Pixel::new(33, 70, 139)][(i as u32 / (h * 3 / 2) * 3 / h) as usize];
        }
        slint::Image::from_rgb8(b)
    };
    app.set_ip_flag(flag(22));
    let row = |title: &str, label: &str, active| ProxyRow {
        title: title.into(), label: label.into(), ip: "203.0.113.23".into(), country: "Нидерланды".into(),
        flag: flag(14), ms: "84 мс".into(), state: "ok".into(), note: "".into(), way: "мимо VPN".into(), active,
    };
    app.set_proxies(ModelRc::new(VecModel::from(vec![row("Основной", "HTTP · 203.0.113.23:3128", true), row("Резерв 1", "SOCKS5 · 203.0.113.23:1080", false)])));
    let ev = |time: &str, text: &str, level| EventRow { time: time.into(), text: text.into(), level };
    app.set_events(ModelRc::new(VecModel::from(vec![
        ev("24.12 11:24:18", "Прокси проверены: 2 из 2 отвечают", 0), ev("24.12 11:02:13", "Мост обновлён: 0.7.0 → 0.7.1", 1), ev("24.12 09:12:05", "Claude Code направлен в мост (HTTPS_PROXY)", 0),
    ])));
    let app_row = |name: &str, state: &str, dot| AppRow { name: name.into(), state: state.into(), short: state.into(), dot, on: true };
    app.set_apps(ModelRc::new(VecModel::from(vec![
        app_row("Claude Desktop", "через мост: 6 соединений", 0), app_row("Claude Code", "2 сессии · через мост: 3 соединения", 0),
        app_row("Gemini", "через мост: 4 соединения", 0), app_row("Antigravity", "Не запущен", 3), app_row("ChatGPT", "через мост: 9 соединений", 0),
    ])));
    let leaks = ["Мост отвечает на 127.0.0.1:1488", "HTTPS_PROXY ведёт в мост", "Claude Desktop настроен на мост", "Прямое соединение с Anthropic не проходит", "Прокси выпускает с закреплённого IP 203.0.113.23"];
    app.set_leaks(ModelRc::new(VecModel::from(leaks.map(|t| LeakRow { ok: true, text: t.into() }).to_vec())));
    app.set_clod_items(ModelRc::new(VecModel::<SharedString>::default()));
    w.show().unwrap();
    let w2 = w.as_weak();
    slint::Timer::single_shot(std::time::Duration::from_millis(800), move || {
        let w = w2.unwrap();
        let img = w.window().take_snapshot().unwrap();
        let f = std::io::BufWriter::new(std::fs::File::create(&out).unwrap());
        let mut e = png::Encoder::new(f, img.width(), img.height());
        e.set_color(png::ColorType::Rgba);
        e.set_depth(png::BitDepth::Eight);
        e.set_compression(png::Compression::Best);
        e.set_adaptive_filter(png::AdaptiveFilterType::Adaptive);
        e.write_header().unwrap().write_image_data(img.as_bytes()).unwrap();
        if std::env::args().nth(4).as_deref() != Some("stay") { slint::quit_event_loop().unwrap(); }
    });
    slint::run_event_loop().unwrap();
}
