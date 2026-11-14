//! Обращения к службе по каналу.

use nugget_ipc::pipe::{PipeStream, connect};
use nugget_ipc::{Request, RequestEnvelope, Response, read_frame, write_frame};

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
