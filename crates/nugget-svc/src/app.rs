//! Запуск ядра, наблюдателей и сервера канала; общий для режима службы и консоли.

use std::sync::mpsc::{Receiver, Sender};

use nugget_net::notify::{NetSignal, NetWatcher};

use crate::core::{Core, CoreMsg, now_ms};
use crate::enforce::WinEnforcer;
use crate::paths::DataPaths;
use crate::probes::WinProbes;
use crate::server::Server;

/// `dev` — консольный запуск от имени пользователя (отладка).
pub fn run(
    paths: DataPaths,
    pipe_name: &str,
    dev: bool,
    tx: Sender<CoreMsg>,
    rx: Receiver<CoreMsg>,
) -> Result<(), String> {
    let probes = WinProbes::spawn(tx.clone()).map_err(|e| format!("поток проверок: {e}"))?;
    let (mut core, hub) = Core::start(
        paths,
        Box::new(probes),
        Box::new(WinEnforcer::new()),
        now_ms(),
    );

    // Сетевые события: обратные вызовы из пула потоков системы.
    let net_tx = tx.clone();
    let _net = match NetWatcher::start(move |s| {
        let msg = match s {
            NetSignal::Changed => CoreMsg::NetChanged,
            NetSignal::Connectivity(c) => CoreMsg::Connectivity {
                any: c.any,
                metered: c.metered,
            },
        };
        let _ = net_tx.send(msg);
    }) {
        Ok(w) => Some(w),
        Err(e) => {
            let _ = tx.send(CoreMsg::Note(format!(
                "Уведомления о сети недоступны: {e}. Остаются фоновые проверки"
            )));
            None
        }
    };

    // Службы VPN. Имена берутся из конфига при старте (смена имён — после перезапуска службы).
    let tunnel = &core.config().tunnel;
    if tunnel.required {
        let scm_tx = tx.clone();
        if let Err(e) = nugget_net::scm::spawn(
            &tunnel.service_name,
            &tunnel.client_service_name,
            move |kind, signal, initial| {
                let _ = scm_tx.send(CoreMsg::Service {
                    kind,
                    signal,
                    initial,
                });
            },
        ) {
            let _ = tx.send(CoreMsg::Note(format!(
                "Наблюдение за службами VPN недоступно: {e}"
            )));
        }
    }

    let server = Server::start(pipe_name, dev, hub, tx).map_err(|e| {
        format!("не удалось открыть канал {pipe_name} (возможно, служба уже запущена): {e}")
    })?;
    core.run(rx);
    server.stop();
    Ok(())
}
