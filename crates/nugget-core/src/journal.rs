//! Журнал событий: JSON Lines с ротацией по размеру и сроку хранения.
//!
//! Пишутся только события и смены состояния, а не каждая проверка, поэтому
//! в простое журнал не обращается к диску.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::UnixMs;
use crate::config::LogConfig;
use crate::machine::RecoveryDecision;
use crate::policy::{FailureKind, TriggerReason};

const BASE: &str = "events";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum JournalEvent {
    ServiceStarted {
        phase: String,
    },
    PhaseChanged {
        from: String,
        to: String,
    },
    Triggered {
        reason: TriggerReason,
        simulated: bool,
    },
    BlockResult {
        complete: bool,
    },
    ArmRefused {
        reason: TriggerReason,
    },
    CheckUnavailable {
        failures: u32,
        last: FailureKind,
    },
    TunnelStopped {
        graceful: bool,
    },
    ClientServiceStopped {
        crashed: bool,
    },
    Paused {
        until_unix_ms: Option<UnixMs>,
    },
    RecoveryDecision {
        decision: RecoveryDecision,
    },
    StateCorrupt {
        detail: String,
    },
    /// Результаты исполнителя: адаптеры, программы, ошибки WFP и т. п.
    Note {
        message: String,
    },
}

#[derive(Serialize)]
struct Line<'a> {
    ts: UnixMs,
    #[serde(flatten)]
    event: &'a JournalEvent,
}

pub struct Journal {
    dir: PathBuf,
    cfg: LogConfig,
    file: Option<File>,
    size: u64,
}

impl Journal {
    pub fn open(dir: &Path, cfg: LogConfig) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let mut j = Journal {
            dir: dir.to_owned(),
            cfg,
            file: None,
            size: 0,
        };
        j.reopen()?;
        Ok(j)
    }

    /// Путь файла: 0 — текущий `events.jsonl`, n — `events.n.jsonl`.
    pub fn path_of(&self, index: u32) -> PathBuf {
        if index == 0 {
            self.dir.join(format!("{BASE}.jsonl"))
        } else {
            self.dir.join(format!("{BASE}.{index}.jsonl"))
        }
    }

    fn reopen(&mut self) -> io::Result<()> {
        let path = self.path_of(0);
        let f = OpenOptions::new().create(true).append(true).open(&path)?;
        self.size = f.metadata()?.len();
        self.file = Some(f);
        Ok(())
    }

    pub fn append(&mut self, ts: UnixMs, event: &JournalEvent) -> io::Result<()> {
        let mut line = serde_json::to_vec(&Line { ts, event }).map_err(io::Error::other)?;
        line.push(b'\n');
        if self.size > 0 && self.size + line.len() as u64 > self.cfg.max_file_bytes {
            self.rotate()?;
        }
        let f = match self.file.as_mut() {
            Some(f) => f,
            None => {
                self.reopen()?;
                self.file.as_mut().expect("файл журнала открыт")
            }
        };
        f.write_all(&line)?;
        f.flush()?;
        self.size += line.len() as u64;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file = None;
        let max = self.cfg.max_files.max(1);
        if max == 1 {
            remove_if_exists(&self.path_of(0))?;
        } else {
            remove_if_exists(&self.path_of(max - 1))?;
            for i in (1..max - 1).rev() {
                let from = self.path_of(i);
                if from.exists() {
                    fs::rename(&from, self.path_of(i + 1))?;
                }
            }
            fs::rename(self.path_of(0), self.path_of(1))?;
        }
        self.reopen()
    }

    /// Удаляет архивные файлы старше срока хранения. Возвращает число удалённых.
    pub fn prune(&self, now: SystemTime) -> io::Result<usize> {
        let limit = Duration::from_secs(u64::from(self.cfg.retention_days) * 86_400);
        let mut removed = 0;
        for i in 1..self.cfg.max_files.max(1) {
            let p = self.path_of(i);
            let Ok(meta) = fs::metadata(&p) else { continue };
            let age = meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .unwrap_or_default();
            if age > limit {
                fs::remove_file(&p)?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

fn remove_if_exists(p: &Path) -> io::Result<()> {
    match fs::remove_file(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persist::test_dir::TestDir;

    fn note(i: usize) -> JournalEvent {
        JournalEvent::Note {
            message: format!("событие {i} {}", "x".repeat(100)),
        }
    }

    fn small_cfg() -> LogConfig {
        LogConfig {
            max_file_bytes: 1024,
            max_files: 3,
            retention_days: 90,
        }
    }

    #[test]
    fn lines_are_json_with_timestamp_and_tag() {
        let d = TestDir::new("journal-line");
        let mut j = Journal::open(&d.0, LogConfig::default()).unwrap();
        j.append(42, &JournalEvent::BlockResult { complete: true })
            .unwrap();
        let text = fs::read_to_string(j.path_of(0)).unwrap();
        let v: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(v["ts"], 42);
        assert_eq!(v["event"], "block_result");
        assert_eq!(v["complete"], true);
    }

    #[test]
    fn rotation_keeps_max_files_and_size_limit() {
        let d = TestDir::new("journal-rotate");
        let mut j = Journal::open(&d.0, small_cfg()).unwrap();
        for i in 0..100 {
            j.append(i as u64, &note(i)).unwrap();
        }
        assert!(j.path_of(0).exists());
        assert!(j.path_of(1).exists());
        assert!(j.path_of(2).exists());
        assert!(!j.path_of(3).exists());
        for i in 0..3 {
            assert!(fs::metadata(j.path_of(i)).unwrap().len() <= 1024);
        }
        // последнее событие — в текущем файле
        let cur = fs::read_to_string(j.path_of(0)).unwrap();
        assert!(cur.contains("событие 99"));
    }

    #[test]
    fn reopen_continues_size_accounting() {
        let d = TestDir::new("journal-reopen");
        {
            let mut j = Journal::open(&d.0, small_cfg()).unwrap();
            for i in 0..5 {
                j.append(i, &note(i as usize)).unwrap();
            }
        }
        let mut j = Journal::open(&d.0, small_cfg()).unwrap();
        for i in 5..12 {
            j.append(i, &note(i as usize)).unwrap();
        }
        assert!(j.path_of(1).exists(), "ротация с учётом уже записанного");
    }

    #[test]
    fn prune_removes_old_archives_only() {
        let d = TestDir::new("journal-prune");
        let mut j = Journal::open(&d.0, small_cfg()).unwrap();
        for i in 0..30 {
            j.append(i, &note(i as usize)).unwrap();
        }
        let future = SystemTime::now() + Duration::from_secs(91 * 86_400);
        let removed = j.prune(future).unwrap();
        assert_eq!(removed, 2);
        assert!(j.path_of(0).exists());
        assert_eq!(j.prune(SystemTime::now()).unwrap(), 0);
    }
}
