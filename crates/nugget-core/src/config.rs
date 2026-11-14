//! Конфигурация (`%ProgramData%\NuggetKillswitch\config.json`).
//!
//! Любое поле можно опустить — будет взято значение по умолчанию. Неизвестные
//! поля отвергаются, чтобы опечатка не превращалась молча в значение по умолчанию.

use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::addr::Family;
use crate::persist;
use crate::policy::{FamilyMode, FamilyPolicy};

pub const CONFIG_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub schema: u32,
    /// Режим наблюдения: срабатывания только журналируются и показываются, без блокировки.
    pub observe_only: bool,
    /// Строгий режим (fail-closed): сеть закрыта, пока туннель и адрес не подтверждены.
    pub strict_mode: bool,
    pub check: CheckConfig,
    pub ipv4: FamilyPolicy,
    pub ipv6: FamilyPolicy,
    pub tunnel: TunnelConfig,
    pub block: BlockConfig,
    pub programs: Vec<ProgramRule>,
    /// Что делать с программами из списка при намеренном отключении VPN.
    pub on_disarm: DisarmAction,
    pub log: LogConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            schema: CONFIG_SCHEMA,
            observe_only: true,
            strict_mode: false,
            check: CheckConfig::default(),
            ipv4: FamilyPolicy::default(),
            // Режим IPv6 определяется в режиме наблюдения; до этого не проверяем.
            ipv6: FamilyPolicy {
                mode: FamilyMode::Ignore,
                ..FamilyPolicy::default()
            },
            tunnel: TunnelConfig::default(),
            block: BlockConfig::default(),
            programs: Vec::new(),
            on_disarm: DisarmAction::Nothing,
            log: LogConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CheckConfig {
    pub background_interval_secs: u32,
    /// Во сколько раз реже опрос в лимитной сети.
    pub metered_multiplier: u32,
    pub timeout_ms: u32,
    /// 1 — срабатывание по одному источнику, 2 — нужно подтверждение вторым.
    pub quorum: u8,
    pub failure_threshold: u32,
    pub failure_window_secs: u32,
    pub debounce_ms: u32,
    pub sources_v4: Vec<String>,
    pub sources_v6: Vec<String>,
}

impl Default for CheckConfig {
    fn default() -> Self {
        CheckConfig {
            background_interval_secs: 60,
            metered_multiplier: 5,
            timeout_ms: 3000,
            quorum: 2,
            failure_threshold: 3,
            failure_window_secs: 60,
            debounce_ms: 400,
            sources_v4: vec![
                "https://api4.ipify.org".into(),
                "https://ipv4.icanhazip.com".into(),
                "https://v4.ident.me".into(),
            ],
            sources_v6: vec![
                "https://api6.ipify.org".into(),
                "https://ipv6.icanhazip.com".into(),
                "https://v6.ident.me".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitMode {
    /// «Через VPN все, кроме исключений»: маршрут по умолчанию идёт через туннель.
    #[default]
    AllExceptExcluded,
    /// «Через VPN только выбранные приложения»: проверка маршрута не применяется.
    OnlySelected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunnelConfig {
    /// Взводить защиту только при поднятом туннеле.
    pub required: bool,
    pub service_name: String,
    pub client_service_name: String,
    /// Подстрока имени или описания адаптера туннеля.
    pub adapter_match: String,
    pub route_check: bool,
    pub split_mode: SplitMode,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        TunnelConfig {
            required: true,
            service_name: "AmneziaWGTunnel$AmneziaVPN".into(),
            client_service_name: "AmneziaVPN-service".into(),
            adapter_match: "AmneziaVPN".into(),
            route_check: true,
            split_mode: SplitMode::AllExceptExcluded,
        }
    }
}

impl TunnelConfig {
    /// Проверка маршрута действует только в режиме «все, кроме исключений».
    pub fn route_check_effective(&self) -> bool {
        self.required && self.route_check && self.split_mode == SplitMode::AllExceptExcluded
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlockConfig {
    /// Разрешать DNS (порт 53) при блокировке. Без этого служба не сможет проверить
    /// адрес в режиме восстановления и в строгом режиме: DNS-запросы Windows делает
    /// системная служба DNS-клиента, а не процесс, которому разрешена сеть.
    pub allow_dns: bool,
    pub allow_lan: bool,
    pub allow_radmin: bool,
    pub radmin_adapter_match: String,
    /// Исполняемые файлы VPN-клиента, которым разрешена сеть при блокировке.
    pub vpn_client_paths: Vec<String>,
    /// Адреса VPN-серверов `ip:порт`, разрешённые при блокировке.
    pub vpn_server_endpoints: Vec<String>,
    /// Адаптеры, которые дополнительно отключаются при срабатывании (по умолчанию нет).
    pub disable_adapters: Vec<String>,
}

impl Default for BlockConfig {
    fn default() -> Self {
        let amnezia = |exe: &str| format!(r"C:\Program Files\AmneziaVPN\{exe}");
        BlockConfig {
            allow_dns: true,
            allow_lan: false,
            allow_radmin: false,
            radmin_adapter_match: "Radmin VPN".into(),
            vpn_client_paths: vec![
                amnezia("AmneziaVPN-service.exe"),
                amnezia("AmneziaVPN.exe"),
                amnezia("openvpn.exe"),
                amnezia("tun2socks.exe"),
            ],
            vpn_server_endpoints: Vec::new(),
            disable_adapters: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramAction {
    /// Отрезать сеть (WFP по пути exe), программа продолжает работать.
    CutNetwork,
    /// Мягко закрыть, затем при разрешении завершить принудительно.
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramRule {
    pub path: String,
    pub action: ProgramAction,
    #[serde(default = "default_close_timeout")]
    pub close_timeout_secs: u32,
    #[serde(default)]
    pub allow_force: bool,
    #[serde(default)]
    pub include_children: bool,
}

fn default_close_timeout() -> u32 {
    5
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisarmAction {
    #[default]
    Nothing,
    CutNetwork,
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    pub max_file_bytes: u64,
    pub max_files: u32,
    pub retention_days: u32,
}

impl Default for LogConfig {
    fn default() -> Self {
        LogConfig {
            max_file_bytes: 1024 * 1024,
            max_files: 5,
            retention_days: 90,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub field: String,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

#[derive(Debug)]
pub enum LoadError {
    Io(std::io::Error),
    Parse(serde_json::Error),
    Invalid(Vec<ConfigError>),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Io(e) => write!(f, "не удалось прочитать конфиг: {e}"),
            LoadError::Parse(e) => write!(f, "ошибка разбора конфига: {e}"),
            LoadError::Invalid(errs) => {
                f.write_str("конфиг содержит ошибки:")?;
                for e in errs {
                    write!(f, "\n  {e}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for LoadError {}

impl Config {
    pub fn policy(&self, family: Family) -> &FamilyPolicy {
        match family {
            Family::V4 => &self.ipv4,
            Family::V6 => &self.ipv6,
        }
    }

    pub fn policy_mut(&mut self, family: Family) -> &mut FamilyPolicy {
        match family {
            Family::V4 => &mut self.ipv4,
            Family::V6 => &mut self.ipv6,
        }
    }

    /// Политика достаточна для взвода: хотя бы одно семейство проверяется,
    /// и у каждого проверяемого по списку семейства список не пуст.
    pub fn is_configured(&self) -> bool {
        let watched = [Family::V4, Family::V6]
            .iter()
            .any(|f| self.policy(*f).mode != FamilyMode::Ignore);
        watched && self.ipv4.is_configured() && self.ipv6.is_configured()
    }

    pub fn validate(&self) -> Result<(), Vec<ConfigError>> {
        let mut errs = Vec::new();
        let mut err = |field: &str, message: String| {
            errs.push(ConfigError {
                field: field.to_owned(),
                message,
            })
        };

        if self.schema != CONFIG_SCHEMA {
            err(
                "schema",
                format!(
                    "поддерживается версия {CONFIG_SCHEMA}, указана {}",
                    self.schema
                ),
            );
        }

        let c = &self.check;
        if !(15..=600).contains(&c.background_interval_secs) {
            err("check.background_interval_secs", "допустимо 15–600".into());
        }
        if !(1..=20).contains(&c.metered_multiplier) {
            err("check.metered_multiplier", "допустимо 1–20".into());
        }
        if !(500..=30_000).contains(&c.timeout_ms) {
            err("check.timeout_ms", "допустимо 500–30000".into());
        }
        if !(1..=2).contains(&c.quorum) {
            err("check.quorum", "допустимо 1 или 2".into());
        }
        if c.failure_threshold == 0 {
            err("check.failure_threshold", "должно быть не меньше 1".into());
        }
        if !(10..=3600).contains(&c.failure_window_secs) {
            err("check.failure_window_secs", "допустимо 10–3600".into());
        }
        if c.debounce_ms > 5000 {
            err("check.debounce_ms", "допустимо 0–5000".into());
        }

        for (family, name, sources) in [
            (Family::V4, "check.sources_v4", &c.sources_v4),
            (Family::V6, "check.sources_v6", &c.sources_v6),
        ] {
            for s in sources {
                if !s.starts_with("https://") || s.len() <= "https://".len() {
                    err(name, format!("источник «{s}» должен быть HTTPS-адресом"));
                }
            }
            if self.policy(family).mode != FamilyMode::Ignore {
                let needed = usize::from(c.quorum.max(1));
                if sources.len() < needed {
                    err(
                        name,
                        format!("для кворума {} нужно минимум {needed} источника", c.quorum),
                    );
                }
            }
        }

        for (family, name) in [(Family::V4, "ipv4"), (Family::V6, "ipv6")] {
            let p = self.policy(family);
            for e in &p.entries {
                if e.family() != family {
                    err(
                        &format!("{name}.entries"),
                        format!("{e} не относится к {family}"),
                    );
                }
            }
            if let Some(prefix) = p.accept_prefix
                && (prefix == 0 || prefix > family.max_prefix())
            {
                err(
                    &format!("{name}.accept_prefix"),
                    format!("допустимо 1–{}", family.max_prefix()),
                );
            }
        }

        if self.tunnel.required {
            if self.tunnel.service_name.trim().is_empty() {
                err("tunnel.service_name", "не задано".into());
            }
            if self.tunnel.adapter_match.trim().is_empty() {
                err("tunnel.adapter_match", "не задано".into());
            }
        }

        for p in &self.block.vpn_client_paths {
            if !is_absolute_windows_path(p) {
                err("block.vpn_client_paths", format!("«{p}» — не полный путь"));
            }
        }
        if self.block.vpn_client_paths.len() + self.block.vpn_server_endpoints.len() > 64 {
            err(
                "block",
                "не больше 64 исключений (программы VPN и адреса серверов)".into(),
            );
        }
        if self.programs.len() > 128 {
            err("programs", "не больше 128 программ".into());
        }
        for ep in &self.block.vpn_server_endpoints {
            if ep.parse::<SocketAddr>().is_err() {
                err(
                    "block.vpn_server_endpoints",
                    format!("«{ep}» — ожидается ip:порт"),
                );
            }
        }

        let mut seen = HashSet::new();
        for (i, r) in self.programs.iter().enumerate() {
            let field = format!("programs[{i}]");
            if !is_absolute_windows_path(&r.path) {
                err(&field, format!("«{}» — нужен полный путь к exe", r.path));
            }
            if !seen.insert(r.path.to_lowercase()) {
                err(&field, format!("«{}» указан повторно", r.path));
            }
            if !(1..=120).contains(&r.close_timeout_secs) {
                err(&field, "close_timeout_secs: допустимо 1–120".into());
            }
        }

        if self.log.max_file_bytes < 16 * 1024 {
            err("log.max_file_bytes", "не меньше 16384".into());
        }
        if !(1..=50).contains(&self.log.max_files) {
            err("log.max_files", "допустимо 1–50".into());
        }
        if self.log.retention_days == 0 {
            err("log.retention_days", "не меньше 1".into());
        }

        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    pub fn from_json(text: &str) -> Result<Config, LoadError> {
        let cfg: Config = serde_json::from_str(text).map_err(LoadError::Parse)?;
        cfg.validate().map_err(LoadError::Invalid)?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Config, LoadError> {
        let text = std::fs::read_to_string(path).map_err(LoadError::Io)?;
        // Некоторые редакторы (и PowerShell 5.1) сохраняют UTF-8 с меткой BOM.
        Config::from_json(text.strip_prefix('\u{feff}').unwrap_or(&text))
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let json = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        persist::atomic_write(path, &json)
    }
}

/// Полный путь Windows: `C:\…` или UNC `\\server\…`. Проверка текстовая,
/// чтобы не зависеть от платформы, на которой идут тесты.
fn is_absolute_windows_path(p: &str) -> bool {
    let b = p.as_bytes();
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    let unc = p.starts_with(r"\\") && p.len() > 2;
    drive || unc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_valid_but_unconfigured() {
        let c = Config::default();
        assert_eq!(c.validate(), Ok(()));
        assert!(!c.is_configured());
        assert!(c.observe_only, "по умолчанию — режим наблюдения");
        assert!(!c.strict_mode);
    }

    #[test]
    fn empty_json_gives_defaults() {
        assert_eq!(Config::from_json("{}").unwrap(), Config::default());
    }

    #[test]
    fn load_accepts_utf8_bom() {
        let p = std::env::temp_dir().join(format!("nugget-bom-{}.json", std::process::id()));
        std::fs::write(&p, "\u{feff}{ \"observe_only\": false }").unwrap();
        let c = Config::load(&p);
        let _ = std::fs::remove_file(&p);
        assert!(!c.unwrap().observe_only);
    }

    #[test]
    fn roundtrip() {
        let mut c = Config::default();
        c.ipv4.entries.push("198.51.100.0/24".parse().unwrap());
        c.programs.push(ProgramRule {
            path: r"C:\Apps\qbittorrent.exe".into(),
            action: ProgramAction::CutNetwork,
            close_timeout_secs: 5,
            allow_force: false,
            include_children: false,
        });
        let json = serde_json::to_string_pretty(&c).unwrap();
        assert_eq!(Config::from_json(&json).unwrap(), c);
        assert!(c.is_configured());
    }

    #[test]
    fn partial_json() {
        let c = Config::from_json(
            r#"{ "observe_only": false, "ipv4": { "entries": ["198.51.100.7"] },
                 "programs": [ { "path": "C:\\Apps\\a.exe", "action": "close" } ] }"#,
        )
        .unwrap();
        assert!(!c.observe_only);
        assert_eq!(c.check, CheckConfig::default());
        assert_eq!(c.programs[0].close_timeout_secs, 5);
        assert!(c.is_configured());
    }

    #[test]
    fn unknown_field_rejected() {
        assert!(matches!(
            Config::from_json(r#"{ "observe_onyl": false }"#),
            Err(LoadError::Parse(_))
        ));
        assert!(matches!(
            Config::from_json(r#"{ "check": { "quorun": 1 } }"#),
            Err(LoadError::Parse(_))
        ));
    }

    #[test]
    fn invalid_values_reported() {
        let mut c = Config::default();
        c.check.background_interval_secs = 5;
        c.check.quorum = 3;
        c.check.sources_v4 = vec!["http://plain.example".into()];
        c.ipv4.entries.push("2001:db8::/32".parse().unwrap());
        c.ipv6.accept_prefix = Some(129);
        c.block
            .vpn_server_endpoints
            .push("vpn.example:51820".into());
        c.programs.push(ProgramRule {
            path: "a.exe".into(),
            action: ProgramAction::Close,
            close_timeout_secs: 0,
            allow_force: true,
            include_children: false,
        });
        let errs = c.validate().unwrap_err();
        let fields: Vec<_> = errs.iter().map(|e| e.field.as_str()).collect();
        for f in [
            "check.background_interval_secs",
            "check.quorum",
            "check.sources_v4",
            "ipv4.entries",
            "ipv6.accept_prefix",
            "block.vpn_server_endpoints",
            "programs[0]",
        ] {
            assert!(fields.contains(&f), "нет ошибки для {f}: {fields:?}");
        }
    }

    #[test]
    fn duplicate_programs_case_insensitive() {
        let mut c = Config::default();
        for p in [r"C:\Apps\A.exe", r"c:\apps\a.exe"] {
            c.programs.push(ProgramRule {
                path: p.into(),
                action: ProgramAction::Close,
                close_timeout_secs: 5,
                allow_force: false,
                include_children: false,
            });
        }
        assert!(c.validate().is_err());
    }

    #[test]
    fn quorum_needs_enough_sources_only_for_watched_family() {
        let mut c = Config::default();
        c.check.sources_v6.clear(); // IPv6 игнорируется — допустимо
        assert_eq!(c.validate(), Ok(()));
        c.ipv6.mode = FamilyMode::Monitor;
        assert!(c.validate().is_err());
    }

    #[test]
    fn route_check_effective_by_split_mode() {
        let mut t = TunnelConfig::default();
        assert!(t.route_check_effective());
        t.split_mode = SplitMode::OnlySelected;
        assert!(!t.route_check_effective());
    }

    #[test]
    fn windows_paths() {
        assert!(is_absolute_windows_path(r"C:\Program Files\x.exe"));
        assert!(is_absolute_windows_path(r"\\srv\share\x.exe"));
        assert!(!is_absolute_windows_path(r"x.exe"));
        assert!(!is_absolute_windows_path(r"C:x.exe"));
    }
}
