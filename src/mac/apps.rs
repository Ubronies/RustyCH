//! macOS: «Gemini через прокси» и «ChatGPT через прокси» пока только для Windows (там прокси пишется в профиль программы).
//! Здесь — тот же интерфейс без действий, чтобы общий код не ветвился.
use crate::config::Apps;

/// Порт моста для этих программ: порт Claude Code + 2.
pub fn port(bridge: u16) -> u16 { bridge.saturating_add(2) }

pub fn installed(_chatgpt: bool) -> bool { false }
pub fn waiting(_chatgpt: bool) -> Option<String> { None }
pub fn sync(_on: Apps, _bridge: u16) -> Result<(), String> { Ok(()) }
pub fn sync_now(_on: Apps, _agy: bool, _bridge: u16) -> Result<(), String> { Ok(()) }
pub fn undo_pac() -> Result<(), String> { Ok(()) }

/// Обход отказа Antigravity — тоже только Windows.
pub type Stamp = (u64, u64);
pub fn agent_installed() -> bool { false }
pub fn agent_waiting() -> Option<String> { None }
pub fn agent_error() -> Option<String> { None }
pub fn agent_due(_on: bool) -> bool { false }
pub fn agent_sync(_on: bool) -> Result<(), String> { Ok(()) }

/// Настройки прокси Windows из v0.5.0 (поле `gemini_saved` в общих настройках). На Mac не бывает.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Conf {
    pub flags: u32,
    pub server: Option<String>,
    pub bypass: Option<String>,
    pub pac_url: Option<String>,
}
