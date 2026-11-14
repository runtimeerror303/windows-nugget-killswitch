use std::path::{Path, PathBuf};

pub const DATA_FOLDER: &str = "NuggetKillswitch";

#[derive(Debug, Clone)]
pub struct DataPaths {
    pub dir: PathBuf,
    pub config: PathBuf,
    pub state: PathBuf,
    pub log_dir: PathBuf,
}

impl DataPaths {
    pub fn new(dir: &Path) -> Self {
        DataPaths {
            dir: dir.to_owned(),
            config: dir.join("config.json"),
            state: dir.join("state.json"),
            log_dir: dir.join("log"),
        }
    }

    /// `%ProgramData%\NuggetKillswitch`.
    pub fn system_default() -> Self {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        DataPaths::new(&base.join(DATA_FOLDER))
    }
}
