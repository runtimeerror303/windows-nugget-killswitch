//! Реализация [`Probes`] для Windows: поток проверок IP (WinHTTP) и маршрут (IP Helper).

use std::sync::mpsc::{self, Sender};

use nugget_core::config::Config;
use nugget_core::machine::CheckObservation;
use nugget_core::policy::{FailureKind, Observation};
use nugget_net::check::{RouteReport, run_check};
use nugget_net::http::HttpClient;

use crate::core::{CoreMsg, Probes};

struct Job {
    cfg: Box<Config>,
    reset: bool,
}

pub struct WinProbes {
    jobs: Sender<Job>,
}

impl WinProbes {
    /// Поток проверок спит в ожидании задания; WinHTTP-сессия живёт между проверками.
    pub fn spawn(core: Sender<CoreMsg>) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("ip-check".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut client: Option<HttpClient> = None;
                for job in rx {
                    let timeout = job.cfg.check.timeout_ms;
                    let need_new =
                        job.reset || client.as_ref().is_none_or(|c| c.timeout_ms() != timeout);
                    if need_new {
                        // Новая сессия = новый пул соединений (сеть могла смениться).
                        client = HttpClient::new(timeout).ok();
                    }
                    let obs = match client.as_mut() {
                        Some(c) => run_check(&job.cfg, |url, family| c.fetch_ip(url, family)),
                        None => CheckObservation {
                            v4: Observation::failed(FailureKind::Network),
                            v6: Observation::failed(FailureKind::Network),
                        },
                    };
                    if core.send(CoreMsg::CheckDone(obs)).is_err() {
                        break;
                    }
                }
            })?;
        Ok(WinProbes { jobs: tx })
    }
}

impl Probes for WinProbes {
    fn start_check(&mut self, cfg: &Config, reset_connections: bool) {
        let _ = self.jobs.send(Job {
            cfg: Box::new(cfg.clone()),
            reset: reset_connections,
        });
    }

    fn route(&mut self, cfg: &Config) -> Option<RouteReport> {
        Some(nugget_net::route::inspect(&cfg.tunnel.adapter_match))
    }
}
