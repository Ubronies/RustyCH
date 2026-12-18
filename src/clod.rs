//! Следы Clod Helper: что он оставил в системе и что без его моста мешает (у него мост на 127.0.0.1:8887–8899).
//! Список — из его «Отключить и вернуть как было» (restore.rs): правила брандмауэра (защита от утечек и
//! kill switch, они отрезают Claude, Telegram, node.exe, git.exe), прокси в политиках Claude Desktop,
//! браузеров и программ из магазина, системный PAC, переменные среды, автозапуск, задача ClodBridge,
//! ярлыки «(proxy)». Параллельно с RustyCH Clod Helper не живёт, поэтому всё это убираем.
//!
//! Работает PowerShell-скрипт в трёх режимах: `scan` (только читает), `admin` (копия с правами
//! администратора, одно окно UAC) и `user`. Итог не берём из вывода — после уборки проверяем заново.
use crate::claude_app::NO_WINDOW;
use std::os::windows::process::CommandExt;

pub const ELEVATED_ARG: &str = "--clod-clean";

const SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$re = '127\.0\.0\.1:88(8[7-9]|9\d)(\D|$)'
$pol = 'HKLM:\SOFTWARE\Policies'
$browsers = 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave', 'Chromium'
$owner = 'HKLM:\SOFTWARE\ClodHelper'
$wv = "$pol\Microsoft\Edge\WebView2\AdditionalBrowserArguments"
$run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$inet = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$groups = 'ClodHelper', 'ClodHelper LeakGuard'
function Val($k, $n) { (Get-ItemProperty -LiteralPath $k -Name $n).$n }
function Names($k) { (Get-Item -LiteralPath $k).Property }
$uninst = Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' |
    Where-Object { $_.PSChildName -like '{53F49750-6209-4FBF-9CA8-7A333C87D1ED}*' } | Select-Object -First 1
$lnks = @(Get-ChildItem -LiteralPath ([Environment]::GetFolderPath('Desktop')) -Filter '* (proxy).lnk')
$dirs = @("$env:LOCALAPPDATA\ClaudeDesktopProxy", "$env:APPDATA\Clod Helper" | Where-Object { Test-Path -LiteralPath $_ })
$dirsGo = $dirsOk -and -not $uninst
if ($mode -eq 'scan') {
    if (Get-Process -Name clod-helper, clod-bridge) { 'running' }
    if ($uninst) { 'installed' }
    $n = @(Get-NetFirewallRule -Group $groups).Count; if ($n) { "fw $n" }
    if ((Val "$pol\Claude" 'egressProxyUrl') -match $re) { 'desktop' }
    $n = @($browsers | Where-Object { (Val "$pol\$_" 'ProxySettings') -match $re }).Count; if ($n) { "browsers $n" }
    $n = @(Names $wv | Where-Object { (Val $wv $_) -match $re }).Count; if ($n) { "storeapps $n" }
    if (Test-Path -LiteralPath $owner) { 'owner' }
    if ((Val $inet 'AutoConfigURL') -match $re) { 'pac' }
    if (@(Names $run | Where-Object { (Val $run $_) -match 'clod-helper\.exe' }).Count) { 'autostart' }
    if (Get-ScheduledTask -TaskName ClodBridge) { 'task' }
    if ($lnks.Count) { "lnk $($lnks.Count)" }
    if ($dirsGo -and $dirs.Count) { "dirs $($dirs.Count)" }
}
if ($mode -eq 'admin') {
    # сначала блокировки, потом политики (как в restore.rs Clod Helper)
    Remove-NetFirewallRule -Group $groups
    if ((Val "$pol\Claude" 'egressProxyUrl') -match $re) {
        if ($ours) { Set-ItemProperty -LiteralPath "$pol\Claude" -Name egressProxyUrl -Value $ours }
        else { Remove-ItemProperty -LiteralPath "$pol\Claude" -Name egressProxyUrl }
    }
    $mine = Test-Path -LiteralPath "$owner\BrowserProxyPolicy"
    foreach ($b in $browsers) {
        $k = "$pol\$b"
        if ((Val $k 'ProxySettings') -match $re) { Remove-ItemProperty -LiteralPath $k -Name ProxySettings }
        # запрет WebRTC без прокси ставил он сам: без прокси он ломает звонки в браузере
        if ($mine -and (Val $k 'WebRtcIPHandling') -eq 'disable_non_proxied_udp') { Remove-ItemProperty -LiteralPath $k -Name WebRtcIPHandling }
    }
    foreach ($n in @(Names $wv)) { if ((Val $wv $n) -match $re) { Remove-ItemProperty -LiteralPath $wv -Name $n } }
    Remove-Item -LiteralPath $owner -Recurse -Force
}
if ($mode -eq 'user') {
    # задачу и её сторожа — до моста, иначе сторож поднимет мост снова
    Stop-ScheduledTask -TaskName ClodBridge
    Unregister-ScheduledTask -TaskName ClodBridge -Confirm:$false
    Get-CimInstance Win32_Process -Filter "Name='wscript.exe'" | Where-Object { $_.CommandLine -match 'clod-bridge' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Stop-Process -Name clod-helper, clod-bridge -Force
    foreach ($n in @(Names $run)) { if ((Val $run $n) -match 'clod-helper\.exe') { Remove-ItemProperty -LiteralPath $run -Name $n } }
    if ((Val $inet 'AutoConfigURL') -match $re) { Remove-ItemProperty -LiteralPath $inet -Name AutoConfigURL }
    $lnks | Remove-Item -Force
    if ($dirsGo) { Start-Sleep -Milliseconds 500; $dirs | ForEach-Object { Remove-Item -LiteralPath $_ -Recurse -Force } }
}
if ($mode -eq 'uninstall' -and $uninst) {
    $s = [string]$uninst.GetValue('UninstallString')
    if ($s -match '^"([^"]+)"\s*(.*)$') { $exe, $rest = $Matches[1], $Matches[2] } else { $exe, $rest = $s, '' }
    if ($rest) { Start-Process -FilePath $exe -ArgumentList $rest } else { Start-Process -FilePath $exe }
}
"#;

/// Что нашлось. `items` — строки для окна; `admin` — среди них есть то, что снимается только с правами администратора.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Found { pub running: bool, pub installed: bool, pub admin: bool, pub items: Vec<String> }

impl Found {
    /// Есть что убрать (сама установленная программа — отдельной кнопкой).
    pub fn any(&self) -> bool { self.running || !self.items.is_empty() }
}

fn ps(mode: &str, ours: &str, dirs_ok: bool) -> Result<String, String> {
    let vars = format!("$mode = '{mode}'; $ours = '{}'; $dirsOk = ${dirs_ok};", ours.replace('\'', "''"));
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &format!("{vars}{SCRIPT}")])
        .creation_flags(NO_WINDOW).output().map_err(|e| format!("PowerShell не запустился: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Адрес моста Clod Helper: 127.0.0.1, порт 8887–8899.
pub fn points_to_clod(s: &str) -> bool {
    s.match_indices("127.0.0.1:").any(|(i, m)| {
        let digits: String = s[i + m.len()..].chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u16>().is_ok_and(|p| (8887..=8899).contains(&p))
    })
}

/// Строки скрипта (`fw 2`, `desktop`…) → то, что покажет окно. `env` — HTTPS_PROXY смотрит в Clod Helper.
fn parse(out: &str, env: bool) -> Found {
    let mut f = Found::default();
    for line in out.lines().map(str::trim) {
        let (id, n) = line.split_once(' ').map_or((line, 0), |(a, b)| (a, b.parse().unwrap_or(0)));
        let (admin, text) = match id {
            "running" => { f.running = true; (false, "Clod Helper сейчас работает: его окно и мост будут остановлены".to_string()) }
            "installed" => { f.installed = true; continue; }
            "fw" => (true, format!("Правила брандмауэра Clod Helper ({n}): без его моста они отрезают программы от сети")),
            "desktop" => (true, "Claude Desktop смотрит в мост Clod Helper (политика в реестре)".into()),
            "browsers" => (true, format!("Прокси Clod Helper в политике браузеров ({n})")),
            "storeapps" => (true, format!("Прокси Clod Helper у программ из Microsoft Store ({n})")),
            "owner" => (true, "Служебные записи Clod Helper в реестре (HKLM\\SOFTWARE\\ClodHelper)".into()),
            "pac" => (false, "Системная автонастройка прокси ведёт в Clod Helper".into()),
            "autostart" => (false, "Автозапуск Clod Helper при входе в Windows".into()),
            "task" => (false, "Задача планировщика ClodBridge: поднимает мост Clod Helper".into()),
            "lnk" => (false, format!("Ярлыки «(proxy)» на рабочем столе ({n})")),
            "dirs" => (false, "Папки Clod Helper: мост и настройки, где пароли прокси лежат открытым текстом".into()),
            _ => continue,
        };
        f.admin |= admin;
        f.items.push(text);
    }
    if env { f.items.push("HTTPS_PROXY ведёт в мост Clod Helper: переключу на RustyCH".into()); }
    f
}

fn env_is_clod() -> bool { crate::envvar::get("HTTPS_PROXY").is_some_and(|v| points_to_clod(&v)) }

/// Папки с настройками Clod Helper удаляем, только когда прокси уже есть в RustyCH: иначе их не импортировать.
fn dirs_ok() -> bool { !crate::config::load().upstreams().is_empty() }

/// Найти следы (только чтение).
pub fn scan() -> Found {
    let out = ps("scan", "", dirs_ok()).unwrap_or_default();
    parse(&out, env_is_clod())
}

/// Убрать всё и проверить заново. Сначала часть с правами администратора: отказали в UAC — дальше не идём,
/// иначе политики Clod Helper вели бы в остановленный мост, а его правила держали бы прямой выход закрытым.
pub fn clean(port: u16) -> Result<Found, String> {
    let before = scan();
    if before.admin {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        match crate::winsys::run_elevated(&exe, &format!("{ELEVATED_ARG} {port}")) {
            None => return Err("Права администратора не выданы, ничего не изменено".into()),
            Some(0) => {}
            Some(c) => return Err(format!("Часть с правами администратора не сработала (код {c}), остальное не трогал")),
        }
    }
    ps("user", "", dirs_ok())?;
    if env_is_clod() { crate::envvar::set(true, port)?; }
    Ok(scan())
}

/// В копии с правами администратора. Политика Desktop переводится на наш мост (он слушает всегда, пока работает
/// мост), а не удаляется: без политики Desktop пошёл бы напрямую, с настоящего IP.
pub fn clean_elevated(port: Option<u16>) -> i32 {
    let ours = port.map(crate::guard::policy_url).unwrap_or_default();
    match ps("admin", &ours, false) { Ok(_) => 0, Err(_) => 1 }
}

/// Открыть деинсталлятор самого Clod Helper.
pub fn uninstall_program() -> Result<(), String> { ps("uninstall", "", false).map(drop) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clod_bridge_addresses() {
        assert!(points_to_clod("http://127.0.0.1:8889"));
        assert!(points_to_clod(r#"{"ProxyMode":"pac_script","ProxyPacUrl":"http://127.0.0.1:8887/proxy.pac"}"#));
        assert!(points_to_clod("--proxy-server=http://127.0.0.1:8899"));
        assert!(!points_to_clod("http://127.0.0.1:1488"));
        assert!(!points_to_clod("http://127.0.0.1:88900"));
        assert!(!points_to_clod("http://10.0.0.1:8890"));
    }

    #[test]
    fn scan_lines_to_items() {
        let f = parse("running\r\ninstalled\r\nfw 2\r\ntask\r\nmusor\r\n", true);
        assert!(f.running && f.installed && f.admin);
        assert_eq!(f.items.len(), 4); // работает, правила, задача, HTTPS_PROXY
        assert!(f.items[1].contains("(2)"));
        let f = parse("installed\n", false);
        assert!(f.installed && !f.any() && !f.admin);
    }

    /// Следы на этой машине (только чтение): `cargo test live_clod_scan -- --ignored --exact --nocapture`.
    #[test]
    #[ignore]
    fn live_clod_scan() { println!("{:#?}", scan()); }
}
