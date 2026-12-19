//! macOS: «Gemini через прокси» пока только для Windows (там прокси пишется в профиль приложения Gemini).
//! Здесь — тот же интерфейс без действий, чтобы общий код не ветвился.

/// Порт моста для Gemini: порт Claude Code + 2.
pub fn port(bridge: u16) -> u16 { bridge.saturating_add(2) }

pub fn installed() -> bool { false }
pub fn waiting() -> bool { false }
pub fn sync(_on: bool, _bridge: u16) -> Result<(), String> { Ok(()) }
pub fn sync_now(_on: bool, _bridge: u16) -> Result<(), String> { Ok(()) }
pub fn undo_pac() -> Result<(), String> { Ok(()) }

/// Настройки прокси Windows из v0.5.0 (поле `gemini_saved` в общих настройках). На Mac не бывает.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Conf {
    pub flags: u32,
    pub server: Option<String>,
    pub bypass: Option<String>,
    pub pac_url: Option<String>,
}
