//! macOS: Claude Code через мост — HTTPS_PROXY и HTTP_PROXY пользователя. Как в Clod Helper (env_proxy.rs, MIT):
//! - `launchctl setenv` — их видят программы, запущенные после (Терминал, VS Code, Claude Desktop);
//! - агент launchd повторяет это при каждом входе (setenv не переживает перезагрузку);
//! - блок в ~/.zshrc — для терминалов, открытых по ssh или из уже запущенного Терминала.
//!
//! NO_PROXY не трогаем — он у владельца свой. Имена — в обоих регистрах: curl читает только `http_proxy`.
use std::path::PathBuf;

use crate::winsys::{self, launchctl};

const VARS: [&str; 2] = ["HTTPS_PROXY", "HTTP_PROXY"];
const AGENT: &str = "by.rusty.rustych.env";
const BEGIN: &str = "# >>> RustyCH: Claude Code через мост >>>";
const END: &str = "# <<< RustyCH <<<";

/// Значение переменной пользователя (launchd). Окружение этого процесса не в счёт: оно могло остаться
/// от запуска, а важно, что получат программы, запущенные дальше.
pub fn get(name: &str) -> Option<String> {
    let (ok, out) = launchctl(&["getenv", name]);
    let v = out.trim().to_string();
    (ok && !v.is_empty()).then_some(v)
}

pub fn url(port: u16) -> String { format!("http://127.0.0.1:{port}") }

/// Сейчас HTTPS_PROXY указывает на наш мост.
pub fn ours(port: u16) -> bool {
    get("HTTPS_PROXY").is_some_and(|v| v.trim_end_matches('/').eq_ignore_ascii_case(&url(port)))
}

fn names() -> impl Iterator<Item = String> { VARS.iter().flat_map(|v| [v.to_string(), v.to_lowercase()]) }

fn zshrc() -> PathBuf { winsys::home().join(".zshrc") }

/// Текст ~/.zshrc без нашего блока; с `add` — с блоком в конце.
fn with_block(text: &str, add: Option<&str>) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.trim() == BEGIN { inside = true; continue; }
        if inside { if line.trim() == END { inside = false; } continue; }
        out.push_str(line);
        out.push('\n');
    }
    if let Some(u) = add {
        if !out.is_empty() && !out.ends_with("\n\n") { out.push('\n'); }
        out.push_str(BEGIN);
        out.push('\n');
        for n in names() { out.push_str(&format!("export {n}=\"{u}\"\n")); }
        out.push_str(END);
        out.push('\n');
    }
    out
}

pub fn set(on: bool, port: u16) -> Result<(), String> {
    let u = url(port);
    for n in names() {
        let (ok, out) = if on { launchctl(&["setenv", &n, &u]) } else { launchctl(&["unsetenv", &n]) };
        if !ok { return Err(format!("Не удалось записать {n}: {}", out.trim())); }
    }
    if on {
        let mut args = vec!["/bin/launchctl".to_string(), "setenv".into()];
        // одна команда setenv принимает несколько пар
        for n in names() { args.push(n); args.push(u.clone()); }
        let p = winsys::home().join("Library").join("LaunchAgents").join(format!("{AGENT}.plist"));
        std::fs::create_dir_all(p.parent().unwrap_or(&winsys::home())).map_err(|e| e.to_string())?;
        std::fs::write(&p, winsys::agent_plist(AGENT, &args, false)).map_err(|e| format!("Агент переменных не записался: {e}"))?;
    } else {
        winsys::remove_agent(AGENT, true);
    }
    let rc = zshrc();
    let old = std::fs::read_to_string(&rc).unwrap_or_default();
    let new = with_block(&old, on.then_some(u.as_str()));
    if new != old {
        std::fs::write(&rc, new).map_err(|e| format!("~/.zshrc не записался: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zshrc_block_is_added_once_and_removed_cleanly() {
        let mine = "export PATH=\"$HOME/.local/bin:$PATH\"\n";
        let on = with_block(mine, Some("http://127.0.0.1:1488"));
        assert!(on.starts_with(mine) && on.contains("export https_proxy=\"http://127.0.0.1:1488\""));
        assert_eq!(with_block(&on, Some("http://127.0.0.1:1488")), on, "второй раз блок не дублируется");
        let moved = with_block(&on, Some("http://127.0.0.1:2000"));
        assert!(!moved.contains("1488") && moved.matches(BEGIN).count() == 1);
        assert_eq!(with_block(&on, None).trim_end(), mine.trim_end());
    }
}
