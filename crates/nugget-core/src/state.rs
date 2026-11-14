//! Сохраняемое состояние (`%ProgramData%\NuggetKillswitch\state.json`).
//!
//! Хранится только то, что должно пережить перезапуск: срабатывание, идущее
//! восстановление и пауза. Всё остальное служба выясняет заново при старте.

use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::UnixMs;
use crate::persist;
use crate::policy::TriggerReason;

pub const STATE_SCHEMA: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistentState {
    pub schema: u32,
    pub trigger: Option<TriggerRecord>,
    #[serde(default)]
    pub recovery_in_progress: bool,
    pub pause: Option<PauseRecord>,
}

impl Default for PersistentState {
    fn default() -> Self {
        PersistentState {
            schema: STATE_SCHEMA,
            trigger: None,
            recovery_in_progress: false,
            pause: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerRecord {
    pub at_unix_ms: UnixMs,
    pub reason: TriggerReason,
    pub observed_v4: Option<IpAddr>,
    pub observed_v6: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseRecord {
    /// `None` — пауза до ручного возобновления.
    pub until_unix_ms: Option<UnixMs>,
}

/// Результат чтения состояния. Повреждённый файл служба обязана трактовать
/// как срабатывание (fail-closed), а не как «срабатывания не было».
#[derive(Debug)]
pub enum StateLoad {
    Missing,
    Loaded(PersistentState),
    Corrupt(String),
}

impl PersistentState {
    pub fn load(path: &Path) -> StateLoad {
        match std::fs::read(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StateLoad::Missing,
            Err(e) => StateLoad::Corrupt(format!("ошибка чтения: {e}")),
            Ok(bytes) => match serde_json::from_slice::<PersistentState>(
                bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes),
            ) {
                Ok(s) if s.schema == STATE_SCHEMA => StateLoad::Loaded(s),
                Ok(s) => StateLoad::Corrupt(format!("неизвестная версия схемы {}", s.schema)),
                Err(e) => StateLoad::Corrupt(format!("ошибка разбора: {e}")),
            },
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let json = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        persist::atomic_write(path, &json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::Family;
    use crate::persist::test_dir::TestDir;

    #[test]
    fn missing_loaded_corrupt() {
        let d = TestDir::new("state");
        let p = d.0.join("state.json");
        assert!(matches!(PersistentState::load(&p), StateLoad::Missing));

        let s = PersistentState {
            trigger: Some(TriggerRecord {
                at_unix_ms: 1_700_000_000_000,
                reason: TriggerReason::AddressNotAllowed {
                    family: Family::V4,
                    addr: "8.8.8.8".parse().unwrap(),
                },
                observed_v4: Some("8.8.8.8".parse().unwrap()),
                observed_v6: None,
            }),
            ..Default::default()
        };
        s.save(&p).unwrap();
        match PersistentState::load(&p) {
            StateLoad::Loaded(l) => assert_eq!(l, s),
            other => panic!("{other:?}"),
        }

        std::fs::write(&p, b"{ \"schema\": 1, \"trig").unwrap();
        assert!(matches!(PersistentState::load(&p), StateLoad::Corrupt(_)));

        std::fs::write(&p, br#"{ "schema": 99, "trigger": null, "pause": null }"#).unwrap();
        assert!(matches!(PersistentState::load(&p), StateLoad::Corrupt(_)));
    }
}
