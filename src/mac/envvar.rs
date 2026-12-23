//! macOS: Claude Code через мост — HTTPS_PROXY и HTTP_PROXY пользователя. Как в Clod Helper (env_proxy.rs, MIT):
//! - `launchctl setenv` — их видят программы, запущенные после (Терминал, VS Code, Claude Desktop);
//! - агент launchd повторяет это при каждом входе (setenv не переживает перезагрузку): он запускает
//!   `RustyCH --apply-env K=V …`, а не голый launchctl — в «Объектах входа» виден RustyCH, а не «launchctl»;
//! - блок в ~/.zshenv — для новых вкладок уже открытого Терминала, ssh и скриптов (zshenv читают все zsh).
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

/// ~/.zshenv — его читает любой zsh (и не интерактивный, например из скриптов и IDE).
fn zshenv() -> PathBuf { winsys::home().join(".zshenv") }
/// Где блок мог остаться от первых сборок для Mac.
fn zshrc() -> PathBuf { winsys::home().join(".zshrc") }

/// Аргумент агента переменных.
pub const APPLY_ENV: &str = "--apply-env";

/// `RustyCH --apply-env K=V …` (агент при входе): выставить переменные и выйти. Только наши имена —
/// агент не превращается в «setenv чего угодно».
pub fn apply_env(pairs: &[String]) -> i32 {
    let mut code = 0;
    for pair in pairs {
        let Some((k, v)) = pair.split_once('=') else { continue };
        if !names().any(|n| n == k) || !v.starts_with("http://127.0.0.1:") { continue; }
        if !launchctl(&["setenv", k, v]).0 { code = 1; }
    }
    code
}

/// Текст без блока `begin`…`end`. None — начало есть, а конца нет (правили руками): тогда файл не трогаем,
/// иначе ушло бы всё до конца файла.
pub fn strip_block(text: &str, begin: &str, end: &str) -> Option<String> {
    let mut out = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.trim() == begin { inside = true; continue; }
        if inside { if line.trim() == end { inside = false; } continue; }
        out.push_str(line);
        out.push('\n');
    }
    (!inside).then_some(out)
}

/// Текст ~/.zshenv без нашего блока; с `add` — с блоком в конце. None — блок без конца, не трогаем.
fn with_block(text: &str, add: Option<&str>) -> Option<String> {
    let mut out = strip_block(text, BEGIN, END)?;
    if let Some(u) = add {
        if !out.is_empty() && !out.ends_with("\n\n") { out.push('\n'); }
        out.push_str(BEGIN);
        out.push('\n');
        for n in names() { out.push_str(&format!("export {n}=\"{u}\"\n")); }
        out.push_str(END);
        out.push('\n');
    }
    Some(out)
}

/// Файл настроек zsh. Пустой — только если его нет: не прочитался (права, не UTF-8) — ошибка,
/// иначе наш блок лёг бы вместо всего, что там было.
fn read_rc(p: &std::path::Path) -> Result<String, String> {
    match std::fs::read_to_string(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        r => r.map_err(|e| format!("{} не прочитался ({e}), блок RustyCH в нём не изменён", p.display())),
    }
}

pub fn set(on: bool, port: u16) -> Result<(), String> {
    let u = url(port);
    // чужой HTTPS_PROXY (Clod Helper, свой прокси) при выключении не трогаем — только агент и блок
    let mine = on || ours(port);
    for n in names().filter(|_| mine) {
        let (ok, out) = if on { launchctl(&["setenv", &n, &u]) } else { launchctl(&["unsetenv", &n]) };
        if !ok { return Err(format!("Не удалось записать {n}: {}", out.trim())); }
    }
    if on {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut args = vec![exe.display().to_string(), APPLY_ENV.into()];
        for n in names() { args.push(format!("{n}={u}")); }
        let p = winsys::home().join("Library").join("LaunchAgents").join(format!("{AGENT}.plist"));
        std::fs::create_dir_all(p.parent().unwrap_or(&winsys::home())).map_err(|e| e.to_string())?;
        std::fs::write(&p, winsys::agent_plist(AGENT, &args, false)).map_err(|e| format!("Агент переменных не записался: {e}"))?;
    } else {
        winsys::remove_agent(AGENT, true);
    }
    // блок первых сборок в ~/.zshrc — убрать (с ним новый блок в zshenv перекрывался бы старым портом)
    let rc = zshrc();
    if let Ok(old) = std::fs::read_to_string(&rc) && old.contains(BEGIN) && let Some(new) = with_block(&old, None) { let _ = std::fs::write(&rc, new); }
    let env = zshenv();
    let old = read_rc(&env)?;
    let new = with_block(&old, on.then_some(u.as_str())).ok_or("В ~/.zshenv блок RustyCH без строки конца — поправьте файл руками")?;
    if new != old {
        std::fs::write(&env, new).map_err(|e| format!("~/.zshenv не записался: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zshrc_block_is_added_once_and_removed_cleanly() {
        let mine = "export PATH=\"$HOME/.local/bin:$PATH\"\n";
        let on = with_block(mine, Some("http://127.0.0.1:1488")).unwrap();
        assert!(on.starts_with(mine) && on.contains("export https_proxy=\"http://127.0.0.1:1488\""));
        assert_eq!(with_block(&on, Some("http://127.0.0.1:1488")).unwrap(), on, "второй раз блок не дублируется");
        let moved = with_block(&on, Some("http://127.0.0.1:2000")).unwrap();
        assert!(!moved.contains("1488") && moved.matches(BEGIN).count() == 1);
        assert_eq!(with_block(&on, None).unwrap().trim_end(), mine.trim_end());
        // начало без конца: файл не трогаем, а не стираем всё после метки
        let broken = format!("{BEGIN}\nexport X=1\nalias ll='ls -l'\n");
        assert!(with_block(&broken, None).is_none());
    }

    #[test]
    fn unreadable_rc_is_an_error_not_an_empty_file() {
        let p = std::env::temp_dir().join(format!("rustych-rc-{}", std::process::id()));
        assert_eq!(read_rc(&p).unwrap(), "", "файла нет — пустой");
        std::fs::write(&p, b"# \xcf\xf0\xe8\nexport A=1\n").unwrap(); // комментарий в CP1251
        assert!(read_rc(&p).is_err());
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn login_agent_sets_only_our_proxy_vars() {
        // чужие имена и адреса не на этом компьютере агент не ставит (проверка до launchctl)
        assert_eq!(apply_env(&["PATH=/tmp".into(), "HTTPS_PROXY=http://evil:1".into(), "junk".into()]), 0);
    }
}
