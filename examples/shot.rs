//! Снимки окна с примерными данными, без моста и настроек: `cargo run --example shot -- <page 0-5> <light|dark> <out.png>`.
slint::include_modules!();
use slint::{ModelRc, SharedString, VecModel};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let page: i32 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let dark = a.get(2).map(|s| s == "dark").unwrap_or(false);
    let out = a.get(3).cloned().unwrap_or_else(|| "shot.png".into());
    let b = slint::BackendSelector::new().renderer_name("femtovg".into());
    #[cfg(target_os = "macos")]
    let b = b.with_winit_window_attributes_hook(|a| {
        use slint::winit_030::winit::platform::macos::WindowAttributesExtMacOS;
        a.with_titlebar_transparent(true).with_title_hidden(true).with_fullsize_content_view(true)
    });
    b.select().unwrap();
    let w = MainWindow::new().unwrap();
    let t = w.global::<Theme>();
    t.set_mac(cfg!(target_os = "macos"));
    t.set_dark(dark);
    let app = w.global::<App>();
    app.set_page(page);
    app.set_version("0.6.0".into());
    app.set_bridge_up(true);
    app.set_bridge_text("Мост работает · 127.0.0.1:1488".into());
    app.set_level(0);
    app.set_headline("Claude на одном IP".into());
    app.set_detail("Все запросы Claude идут через основной прокси".into());
    app.set_ip("203.0.113.23".into());
    app.set_ip_note("Нидерланды · закреплён".into());
    app.set_port("1488".into());
    app.set_way(1);
    app.set_vpn("".into());
    app.set_proxy_name("Основной".into());
    app.set_proxy_ok(true);
    app.set_locked_ip("203.0.113.23".into());
    app.set_guard_on(true);
    app.set_guard_state("Включена".into());
    app.set_env_on(true);
    app.set_autostart(true);
    app.set_autostart_ok(true);
    app.set_scanned(true);
    let row = |title: &str, label: &str, active| ProxyRow {
        title: title.into(), label: label.into(), ip: "203.0.113.23".into(), country: "Нидерланды".into(),
        flag: Default::default(), ms: "84 мс".into(), state: "ok".into(), note: "".into(), way: "мимо VPN".into(), active,
    };
    app.set_proxies(ModelRc::new(VecModel::from(vec![row("Основной", "HTTP · 203.0.113.23:3128", true), row("Резерв 1", "SOCKS5 · 203.0.113.23:1080", false)])));
    let ev = |time: &str, text: &str, level| EventRow { time: time.into(), text: text.into(), level };
    app.set_events(ModelRc::new(VecModel::from(vec![
        ev("11:24:18", "Мак проснулся, мост на месте", 0), ev("11:02:13", "RustyCH обновлён до 0.6.0", 0), ev("10:58:40", "Прокси проверены: 2 из 2 отвечают", 0),
    ])));
    app.set_leaks(ModelRc::new(VecModel::from(vec![LeakRow { ok: true, text: "Claude Code идёт через мост".into() }, LeakRow { ok: true, text: "Anthropic мимо прокси закрыт".into() }])));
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
        e.write_header().unwrap().write_image_data(img.as_bytes()).unwrap();
        if std::env::args().nth(4).as_deref() != Some("stay") { slint::quit_event_loop().unwrap(); }
    });
    slint::run_event_loop().unwrap();
}
