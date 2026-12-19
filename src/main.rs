//! RustyCH (Rusty Clod Helper): мост-прокси, чтобы Claude всегда выходил в сеть с одного IP —
//! и с VPN, и без. Одна программа в трёх ролях: окно с трэем; `--bridge` — сам мост, отдельный процесс
//! без окна (живёт, пока окно закрывают и обновляют); `--guard on|off <Claude.exe>` — копия с правами
//! администратора ставит правила брандмауэра и выходит.
#![cfg_attr(windows, windows_subsystem = "windows")]

// Системные модули: на Windows — src/*.rs, на macOS — src/mac/*.rs с тем же интерфейсом
// (имя `winsys` осталось историческим: на Mac это launchd, Keychain, папки ~/Library).
mod bridge;
#[cfg_attr(target_os = "macos", path = "mac/claude_app.rs")]
mod claude_app;
#[cfg_attr(target_os = "macos", path = "mac/clod.rs")]
mod clod;
mod config;
mod core;
#[cfg_attr(target_os = "macos", path = "mac/envvar.rs")]
mod envvar;
#[cfg_attr(target_os = "macos", path = "mac/gemini.rs")]
mod gemini;
#[cfg_attr(target_os = "macos", path = "mac/guard.rs")]
mod guard;
#[cfg_attr(target_os = "macos", path = "mac/install.rs")]
mod install;
mod journal;
mod leak;
#[cfg_attr(target_os = "macos", path = "mac/link.rs")]
mod link;
mod path;
mod route_table;
mod transfer;
mod traffic;
#[cfg_attr(target_os = "macos", path = "mac/tray.rs")]
mod tray;
mod trayicon;
mod ui;
mod update;
mod upstream;
#[cfg_attr(target_os = "macos", path = "mac/winsys.rs")]
mod winsys;
mod tools {
    pub mod export;
    pub mod wipe;
}


fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--guard") {
        let on = args.get(1).map(String::as_str) == Some("on");
        std::process::exit(guard::apply_elevated(on, args.get(2).map(String::as_str), args.get(3).and_then(|p| p.parse().ok())));
    }
    if args.first().map(String::as_str) == Some(clod::ELEVATED_ARG) {
        std::process::exit(clod::clean_elevated(args.get(1).and_then(|p| p.parse().ok())));
    }
    match args.first().map(String::as_str) {
        Some("--bridge") => return bridge_main(),
        Some(winsys::SUPERVISE) => return link::supervise(),
        Some(install::UNINSTALL_ARG) => return install::uninstall(),
        #[cfg(target_os = "macos")]
        Some(winsys::LOGIN_ITEM) => return winsys::login_item(),
        #[cfg(target_os = "macos")]
        Some(envvar::APPLY_ENV) => std::process::exit(envvar::apply_env(&args[1..])),
        _ => {}
    }
    let after = args.iter().any(|a| a == "--after");
    // скачанная копия ставит себя в «Пуск → Rusty Inc» и запускается уже оттуда
    if !after && install::take_over() { return; }
    ui::run(args.iter().any(|a| a == "--tray"), after);
}

/// Мост: без окна, пока его не попросят выйти. Один на сессию.
fn bridge_main() {
    if !link::claim() { return; }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().expect("tokio");
    let s = config::load();
    let (port, gemini) = (s.port, s.gemini);
    core::init(s);
    journal::add(journal::Level::Info, format!("Мост {} запущен", env!("CARGO_PKG_VERSION")));
    bridge::restart(rt.handle(), port, gemini);
    let h = rt.handle().clone();
    link::serve(move |cmd| match cmd {
        link::Cmd::Reload => {
            let c = core::core();
            let ports = |s: &config::Settings| (s.port, s.gemini);
            let old = ports(&core::lock(&c.settings));
            c.reload();
            let new = ports(&core::lock(&c.settings));
            if new != old { bridge::restart(&h, new.0, new.1); }
            h.spawn(core::check_all());
        }
        link::Cmd::Check => { h.spawn(core::check_all()); }
        link::Cmd::Relock => core::core().relock(),
        link::Cmd::Quit => {
            journal::add(journal::Level::Info, "Мост остановлен");
            let _ = std::fs::remove_file(link::status_path());
            std::process::exit(0);
        }
    });
    rt.spawn(link::publish());
    rt.block_on(core::watch());
}
