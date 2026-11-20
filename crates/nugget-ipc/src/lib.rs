//! Протокол обмена между службой (`nugget-svc`) и треем (`nugget-tray`).
//!
//! Кадр: длина `u32` (little-endian) + JSON. Размер кадра ограничен, версия
//! протокола передаётся в каждом запросе.
//!
//! Модель обмена — «запрос → ответ» на одном соединении. Подписка на статус
//! сделана длинным опросом: `WaitStatus { after_seq }` возвращается, когда статус
//! изменился (или по тайм-ауту служебного пинга). Поэтому треду трея достаточно
//! блокирующего чтения, а в простое никто не просыпается.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;

use nugget_core::UnixMs;
use nugget_core::machine::{Notice, Phase, RecoveryDecision, TunnelState};
use nugget_core::state::TriggerRecord;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[cfg(windows)]
pub mod client;
#[cfg(windows)]
pub mod pipe;
pub mod text;

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\NuggetKillswitch";
pub const MAX_FRAME: usize = 64 * 1024;
/// Сколько последних уведомлений служба держит для треев.
pub const NOTICE_BACKLOG: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub v: u32,
    pub req: Request,
}

impl RequestEnvelope {
    pub fn new(req: Request) -> Self {
        RequestEnvelope {
            v: PROTOCOL_VERSION,
            req,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    GetStatus,
    /// Длинный опрос: ответ придёт, когда `seq` статуса станет больше `after_seq`.
    WaitStatus {
        after_seq: u64,
    },
    CheckNow,
    /// `None` — до ручного возобновления.
    Pause {
        minutes: Option<u32>,
    },
    Resume,
    SetObserveOnly {
        enabled: bool,
    },
    SetStrictMode {
        enabled: bool,
    },
    ReloadConfig,
    BeginRecovery,
    RecoveryDecision {
        decision: RecoveryDecision,
    },
    /// Добавить последний наблюдаемый адрес контролируемых семейств в разрешённые.
    AcceptCurrentAddress,
}

impl Request {
    /// Команды, меняющие защиту, доступны только повышенному токену администратора.
    pub fn requires_admin(&self) -> bool {
        !matches!(
            self,
            Request::GetStatus | Request::WaitStatus { .. } | Request::CheckNow
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "snake_case")]
pub enum Response {
    Status { status: Box<Status> },
    Ok,
    Error { code: ErrorCode, message: String },
}

impl Response {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Response::Error {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    AccessDenied,
    Rejected,
    BadRequest,
    VersionMismatch,
    NotImplemented,
    Busy,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub seq: u64,
    pub service_version: String,
    pub phase: Phase,
    pub tunnel: TunnelState,
    pub observe_only: bool,
    pub strict_mode: bool,
    pub last_v4: Option<IpAddr>,
    pub last_v6: Option<IpAddr>,
    pub last_check_unix_ms: Option<UnixMs>,
    pub trigger: Option<TriggerRecord>,
    /// Ошибка конфига (служба работает на последнем корректном или на значениях по умолчанию).
    pub config_error: Option<String>,
    pub data_dir: PathBuf,
    /// Последние уведомления с возрастающими номерами.
    pub notices: Vec<NumberedNotice>,
    /// Просьба к треям мягко закрыть окна программ (служба из сессии 0 этого не может).
    #[serde(default)]
    pub close_request: Option<CloseRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseRequest {
    pub id: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumberedNotice {
    pub id: u64,
    pub notice: Notice,
}

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    /// Соединение закрыто между кадрами.
    Closed,
    TooLarge(usize),
    Json(serde_json::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Io(e) => write!(f, "ошибка ввода-вывода: {e}"),
            FrameError::Closed => f.write_str("соединение закрыто"),
            FrameError::TooLarge(n) => write!(f, "кадр слишком большой: {n} байт"),
            FrameError::Json(e) => write!(f, "некорректный кадр: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        FrameError::Io(e)
    }
}

pub fn write_frame<W: Write, T: Serialize>(w: &mut W, value: &T) -> Result<(), FrameError> {
    let body = serde_json::to_vec(value).map_err(FrameError::Json)?;
    if body.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(body.len()));
    }
    let mut buf = Vec::with_capacity(4 + body.len());
    buf.extend_from_slice(&(body.len() as u32).to_le_bytes());
    buf.extend_from_slice(&body);
    w.write_all(&buf)?;
    w.flush()?;
    Ok(())
}

pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> Result<T, FrameError> {
    let mut len = [0u8; 4];
    // Отличаем аккуратное закрытие между кадрами от обрыва посреди кадра.
    let mut got = 0;
    while got < len.len() {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Err(FrameError::Closed),
            Ok(0) => return Err(FrameError::Io(io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(FrameError::Json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sample_status() -> Status {
        Status {
            seq: 7,
            service_version: "0.1.0".into(),
            phase: Phase::Armed,
            tunnel: TunnelState::Up,
            observe_only: true,
            strict_mode: false,
            last_v4: Some("198.51.100.7".parse().unwrap()),
            last_v6: None,
            last_check_unix_ms: Some(1),
            trigger: None,
            config_error: None,
            data_dir: PathBuf::from(r"C:\ProgramData\NuggetKillswitch"),
            notices: vec![NumberedNotice {
                id: 3,
                notice: Notice::Armed,
            }],
            close_request: Some(CloseRequest {
                id: 1,
                paths: vec![r"C:\Apps.exe".into()],
            }),
        }
    }

    #[test]
    fn roundtrip_requests_and_responses() {
        let mut buf = Vec::new();
        let reqs = [
            Request::GetStatus,
            Request::WaitStatus { after_seq: 5 },
            Request::Pause { minutes: Some(15) },
            Request::Pause { minutes: None },
            Request::RecoveryDecision {
                decision: RecoveryDecision::Unblock,
            },
        ];
        for r in &reqs {
            write_frame(&mut buf, &RequestEnvelope::new(r.clone())).unwrap();
        }
        let resp = Response::Status {
            status: Box::new(sample_status()),
        };
        write_frame(&mut buf, &resp).unwrap();

        let mut c = Cursor::new(buf);
        for r in &reqs {
            let env: RequestEnvelope = read_frame(&mut c).unwrap();
            assert_eq!(env.v, PROTOCOL_VERSION);
            assert_eq!(&env.req, r);
        }
        let back: Response = read_frame(&mut c).unwrap();
        assert_eq!(back, resp);
        assert!(matches!(
            read_frame::<_, Response>(&mut c),
            Err(FrameError::Closed)
        ));
    }

    #[test]
    fn rejects_oversized_frame() {
        let mut data = ((MAX_FRAME + 1) as u32).to_le_bytes().to_vec();
        data.extend_from_slice(b"{}");
        assert!(matches!(
            read_frame::<_, Response>(&mut Cursor::new(data)),
            Err(FrameError::TooLarge(_))
        ));
    }

    #[test]
    fn truncated_frame_is_io_error_not_closed() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &Response::Ok).unwrap();
        buf.truncate(buf.len() - 1);
        assert!(matches!(
            read_frame::<_, Response>(&mut Cursor::new(buf)),
            Err(FrameError::Io(_))
        ));
        assert!(matches!(
            read_frame::<_, Response>(&mut Cursor::new(vec![1u8, 0])),
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn garbage_is_json_error() {
        let mut data = 3u32.to_le_bytes().to_vec();
        data.extend_from_slice(b"abc");
        assert!(matches!(
            read_frame::<_, Response>(&mut Cursor::new(data)),
            Err(FrameError::Json(_))
        ));
    }

    #[test]
    fn admin_requirement() {
        assert!(!Request::GetStatus.requires_admin());
        assert!(!Request::WaitStatus { after_seq: 0 }.requires_admin());
        assert!(!Request::CheckNow.requires_admin());
        for r in [
            Request::Pause { minutes: None },
            Request::Resume,
            Request::SetObserveOnly { enabled: false },
            Request::SetStrictMode { enabled: true },
            Request::ReloadConfig,
            Request::BeginRecovery,
            Request::RecoveryDecision {
                decision: RecoveryDecision::StayBlocked,
            },
            Request::AcceptCurrentAddress,
        ] {
            assert!(r.requires_admin(), "{r:?}");
        }
    }

    #[test]
    fn json_shape_is_stable() {
        let json =
            serde_json::to_string(&RequestEnvelope::new(Request::Pause { minutes: Some(15) }))
                .unwrap();
        assert_eq!(json, r#"{"v":1,"req":{"cmd":"pause","minutes":15}}"#);
    }
}
