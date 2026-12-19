//! macOS: где стоит Claude Desktop и как его вежливо закрыть.
use std::path::PathBuf;

/// Совместимость с Windows-версией (флаг «без окна» для дочерних процессов); на Mac не нужен.
#[allow(dead_code)]
pub const NO_WINDOW: u32 = 0;
const BUNDLE_ID: &str = "com.anthropic.claudefordesktop";

/// Исполняемый файл Claude Desktop: /Applications, ~/Applications, иначе поиск Spotlight по bundle id.
pub fn exe() -> Option<String> {
    let home = crate::winsys::home();
    let mut apps = vec![PathBuf::from("/Applications/Claude.app"), home.join("Applications").join("Claude.app")];
    if let Ok(o) = std::process::Command::new("/usr/bin/mdfind").arg(format!("kMDItemCFBundleIdentifier == '{BUNDLE_ID}'")).output() {
        apps.extend(String::from_utf8_lossy(&o.stdout).lines().map(PathBuf::from));
    }
    apps.into_iter().map(|a| a.join("Contents").join("MacOS").join("Claude")).find(|e| e.is_file()).map(|e| e.to_string_lossy().into_owned())
}

/// Кэша нет: поиск дешёвый.
pub fn forget() {}

/// Попросить Claude Desktop выйти: SIGTERM главному процессу — Electron выходит штатно, как по Cmd+Q, и сохраняет данные.
/// AppleScript «quit» не годится: macOS спросила бы разрешение «RustyCH хочет управлять Claude» (так в Clod Helper).
pub fn end_session(pids: &[u32]) -> bool {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, Signal, System, UpdateKind};
    let mut sys = System::new();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::new().with_exe(UpdateKind::OnlyIfNotSet));
    for pid in pids {
        if let Some(p) = sys.process(Pid::from_u32(*pid)) && p.exe().is_some_and(|e| e.ends_with("Contents/MacOS/Claude")) {
            let _ = p.kill_with(Signal::Term);
        }
    }
    true
}
