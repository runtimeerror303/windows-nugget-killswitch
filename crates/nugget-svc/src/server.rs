//! Сервер именованного канала: поток приёма и по потоку на клиента.
//!
//! Клиентов немного (по трею на сессию и кратковременные админ-процессы),
//! поэтому поток на клиента проще перекрывающегося ввода-вывода. Все потоки
//! в простое заблокированы в ядре (ожидание подключения, чтение, условная переменная).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use nugget_ipc::pipe::{PipeListener, PipeStream, connect, identify_client};
use nugget_ipc::{
    ErrorCode, FrameError, PROTOCOL_VERSION, Request, RequestEnvelope, Response, read_frame,
    write_frame,
};

use crate::core::{Caller, CoreMsg};
use crate::hub::StatusHub;

const MAX_CLIENTS: usize = 32;
/// Длинный опрос возвращается хотя бы раз в 5 минут — так обнаруживаются ушедшие клиенты.
const WAIT_STATUS_TIMEOUT: Duration = Duration::from_secs(300);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Server {
    name: String,
    stop: Arc<AtomicBool>,
    acceptor: Option<JoinHandle<()>>,
}

impl Server {
    /// `dev` — консольный запуск от имени пользователя (см. `PipeListener::bind_with`).
    pub fn start(
        name: &str,
        dev: bool,
        hub: Arc<StatusHub>,
        core: Sender<CoreMsg>,
    ) -> std::io::Result<Self> {
        let mut listener = PipeListener::bind_with(name, dev)?;
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let stop2 = stop.clone();
        let acceptor = std::thread::Builder::new()
            .name("pipe-accept".into())
            .spawn(move || {
                let mut last_error: Option<String> = None;
                let mut backoff = Duration::from_millis(500);
                loop {
                    let stream = match listener.accept() {
                        Ok(s) => {
                            last_error = None;
                            backoff = Duration::from_millis(500);
                            s
                        }
                        Err(e) => {
                            if stop2.load(Ordering::SeqCst) {
                                break;
                            }
                            // Одинаковую ошибку пишем в журнал один раз, паузу наращиваем.
                            let text = e.to_string();
                            if last_error.as_deref() != Some(text.as_str()) {
                                let _ = core.send(CoreMsg::Note(format!("Ошибка канала: {text}")));
                                last_error = Some(text);
                            }
                            std::thread::sleep(backoff);
                            backoff = (backoff * 2).min(Duration::from_secs(30));
                            continue;
                        }
                    };
                    if stop2.load(Ordering::SeqCst) {
                        break;
                    }
                    if active.load(Ordering::SeqCst) >= MAX_CLIENTS {
                        continue; // поток не создаём, соединение закрывается
                    }
                    active.fetch_add(1, Ordering::SeqCst);
                    let (hub2, core2, active2) = (hub.clone(), core.clone(), active.clone());
                    let spawned = std::thread::Builder::new()
                        .name("pipe-client".into())
                        .stack_size(128 * 1024)
                        .spawn(move || {
                            serve(stream, &hub2, &core2);
                            active2.fetch_sub(1, Ordering::SeqCst);
                        });
                    if spawned.is_err() {
                        // Поток не создан: соединение закрыто вместе с замыканием, счётчик возвращаем.
                        active.fetch_sub(1, Ordering::SeqCst);
                    }
                }
            })?;
        Ok(Server {
            name: name.to_owned(),
            stop,
            acceptor: Some(acceptor),
        })
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Разбудить поток, ожидающий подключения.
        let _ = connect(&self.name, 100);
        if let Some(h) = self.acceptor.take() {
            let _ = h.join();
        }
    }
}

fn serve(mut stream: PipeStream, hub: &StatusHub, core: &Sender<CoreMsg>) {
    let mut identity = None;
    loop {
        let env: RequestEnvelope = match read_frame(&mut stream) {
            Ok(e) => e,
            Err(FrameError::Json(_)) | Err(FrameError::TooLarge(_)) => {
                let _ = write_frame(
                    &mut stream,
                    &Response::error(ErrorCode::BadRequest, "некорректный запрос"),
                );
                return;
            }
            Err(_) => return,
        };

        // Олицетворение возможно только после чтения данных от клиента.
        let id = match identity {
            Some(id) => id,
            None => match identify_client(&stream) {
                Ok(id) => {
                    identity = Some(id);
                    id
                }
                Err(e) => {
                    let _ = write_frame(
                        &mut stream,
                        &Response::error(ErrorCode::Internal, format!("клиент не опознан: {e}")),
                    );
                    return;
                }
            },
        };

        let resp = if env.v != PROTOCOL_VERSION {
            Response::error(
                ErrorCode::VersionMismatch,
                format!(
                    "версия протокола клиента {}, службы {PROTOCOL_VERSION}",
                    env.v
                ),
            )
        } else if env.req.requires_admin() && !id.is_admin {
            Response::error(
                ErrorCode::AccessDenied,
                "Нужны права администратора (подтверждение UAC)",
            )
        } else {
            match env.req {
                Request::GetStatus => Response::Status {
                    status: Box::new(hub.snapshot()),
                },
                Request::WaitStatus { after_seq } => Response::Status {
                    status: Box::new(hub.wait_after(after_seq, WAIT_STATUS_TIMEOUT)),
                },
                req => {
                    let (tx, rx) = mpsc::channel();
                    let caller = Caller {
                        process_id: id.process_id,
                        session_id: id.session_id,
                    };
                    if core
                        .send(CoreMsg::Command {
                            req,
                            caller,
                            reply: tx,
                        })
                        .is_err()
                    {
                        Response::error(ErrorCode::Internal, "служба останавливается")
                    } else {
                        rx.recv_timeout(COMMAND_TIMEOUT).unwrap_or_else(|_| {
                            Response::error(ErrorCode::Busy, "служба не ответила вовремя")
                        })
                    }
                }
            }
        };

        if write_frame(&mut stream, &resp).is_err() {
            return;
        }
    }
}
