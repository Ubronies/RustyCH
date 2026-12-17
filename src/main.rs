//! RustyCH (Rusty Clod Helper): мост-прокси, чтобы Claude всегда выходил в сеть с одного IP —
//! и с VPN, и без. Одна программа в двух ролях: значок в трее с окном и `--guard on|off <Claude.exe>`
//! (копия с правами администратора ставит правила брандмауэра и выходит).
#![windows_subsystem = "windows"]

mod bridge;
mod claude_app;
mod config;
mod core;
mod envvar;
mod guard;
mod install;
mod journal;
mod path;
mod route_table;
mod tray;
mod trayicon;
mod ui;
mod upstream;
mod winsys;
mod tools {
    pub mod export;
    pub mod wipe;
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--guard") {
        let on = args.get(1).map(String::as_str) == Some("on");
        std::process::exit(guard::apply_elevated(on, args.get(2).map(String::as_str)));
    }
    if args.first().map(String::as_str) == Some(install::UNINSTALL_ARG) { return install::uninstall(); }
    // скачанная копия ставит себя в «Пуск → Rusty Inc» и запускается уже оттуда
    if install::take_over() { return; }
    let hidden = args.iter().any(|a| a == "--tray");
    ui::run(hidden);
}
