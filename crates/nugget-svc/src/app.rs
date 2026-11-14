//! Запуск ядра и сервера канала; общий для режима службы и консольного режима.

use std::sync::mpsc::{Receiver, Sender};

use crate::core::{Core, CoreMsg};
use crate::paths::DataPaths;
use crate::server::Server;

pub fn run(
    paths: DataPaths,
    pipe_name: &str,
    tx: Sender<CoreMsg>,
    rx: Receiver<CoreMsg>,
) -> Result<(), String> {
    let (mut core, hub) = Core::start(paths);
    let server = Server::start(pipe_name, hub, tx).map_err(|e| {
        format!("не удалось открыть канал {pipe_name} (возможно, служба уже запущена): {e}")
    })?;
    core.run(rx);
    server.stop();
    Ok(())
}
