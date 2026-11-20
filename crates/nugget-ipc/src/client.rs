//! Клиент канала для трея и окна: подключение с проверкой сервера и обмен «запрос → ответ».

use std::time::{Duration, Instant};

use nugget_core::machine::{CheckObservation, Notice};

use crate::pipe::{PipeStream, connect};
use crate::{Request, RequestEnvelope, Response, read_frame, write_frame};

/// Куда подключаться. В отладочном режиме (`--pipe`) не требуем, чтобы сервер был службой.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub pipe: String,
    pub dev: bool,
}

impl Endpoint {
    pub fn connect(&self, wait_ms: u32) -> Result<PipeStream, String> {
        let s = connect(&self.pipe, wait_ms).map_err(|e| format!("служба недоступна: {e}"))?;
        if !self.dev {
            // Служба работает в сессии 0; процесс пользователя туда попасть не может.
            match s.server_session_id() {
                Ok(0) => {}
                Ok(n) => {
                    return Err(format!(
                        "канал открыт не службой (сессия {n}) — подключение отклонено"
                    ));
                }
                Err(e) => return Err(format!("не удалось проверить сервер канала: {e}")),
            }
        }
        Ok(s)
    }

    pub fn request(&self, req: Request) -> Result<Response, String> {
        let mut s = self.connect(2000)?;
        exchange(&mut s, req)
    }
}

pub fn exchange(s: &mut PipeStream, req: Request) -> Result<Response, String> {
    write_frame(s, &RequestEnvelope::new(req)).map_err(|e| e.to_string())?;
    read_frame(s).map_err(|e| e.to_string())
}

/// Ждёт уведомление о проверке в режиме восстановления (новее `after_id`).
pub fn wait_recovery_check(
    endpoint: &Endpoint,
    after_id: u64,
    timeout: Duration,
) -> Result<Option<(CheckObservation, bool)>, String> {
    let deadline = Instant::now() + timeout;
    let mut stream = endpoint.connect(2000)?;
    let mut seq = 0u64;
    while Instant::now() < deadline {
        let req = if seq == 0 {
            Request::GetStatus
        } else {
            Request::WaitStatus { after_seq: seq }
        };
        match exchange(&mut stream, req)? {
            Response::Status { status } => {
                seq = status.seq;
                for n in status.notices.iter().filter(|n| n.id > after_id) {
                    if let Notice::RecoveryCheck {
                        observation,
                        acceptable,
                    } = &n.notice
                    {
                        return Ok(Some((observation.clone(), *acceptable)));
                    }
                }
            }
            Response::Error { message, .. } => return Err(message),
            Response::Ok => return Err("неожиданный ответ службы".into()),
        }
    }
    Ok(None)
}
