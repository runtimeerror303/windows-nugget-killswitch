//! Запрос внешнего IP через WinHTTP (синхронно, в отдельном потоке проверок).
//!
//! - напрямую, без прокси: проверяется путь, которым идёт трафик по умолчанию;
//! - только HTTPS (TLS 1.2/1.3), перенаправления и cookies отключены;
//! - соединения переиспользуются между проверками (keep-alive экономит TLS-рукопожатия);
//!   после смены сети пул сбрасывается — старое соединение могло идти прежним маршрутом.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use nugget_core::addr::{Family, MAX_RESPONSE_LEN, parse_ip_response};
use nugget_core::policy::{FailureKind, Observation};
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::{
    ERROR_WINHTTP_CANNOT_CONNECT, ERROR_WINHTTP_CONNECTION_ERROR, ERROR_WINHTTP_NAME_NOT_RESOLVED,
    ERROR_WINHTTP_SECURE_FAILURE, ERROR_WINHTTP_TIMEOUT, WINHTTP_ACCESS_TYPE_NO_PROXY,
    WINHTTP_DISABLE_COOKIES, WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE,
    WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
    WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_OPTION_SECURE_PROTOCOLS, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetOption, WinHttpSetTimeouts,
};

use crate::check::parse_https_url;

const AGENT: &str = concat!("NuggetKillswitch/", env!("CARGO_PKG_VERSION"));

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct Handle(*mut c_void);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { WinHttpCloseHandle(self.0) };
        }
    }
}

/// Сопоставление кода ошибки WinHTTP с видом сбоя.
pub fn failure_of(code: u32) -> FailureKind {
    match code {
        ERROR_WINHTTP_TIMEOUT => FailureKind::Timeout,
        ERROR_WINHTTP_NAME_NOT_RESOLVED
        | ERROR_WINHTTP_CANNOT_CONNECT
        | ERROR_WINHTTP_CONNECTION_ERROR => FailureKind::Network,
        ERROR_WINHTTP_SECURE_FAILURE | 12037..=12045 | 12169 | 12157 => FailureKind::Tls,
        _ => FailureKind::Network,
    }
}

pub struct HttpClient {
    session: Handle,
    timeout_ms: u32,
}

// Сессия используется только потоком проверок, которому она передана.
unsafe impl Send for HttpClient {}

impl HttpClient {
    pub fn new(timeout_ms: u32) -> std::io::Result<Self> {
        Ok(HttpClient {
            session: open_session(timeout_ms)?,
            timeout_ms,
        })
    }

    /// Закрывает сессию со всеми соединениями и открывает новую.
    pub fn reset(&mut self, timeout_ms: u32) -> std::io::Result<()> {
        self.session = open_session(timeout_ms)?;
        self.timeout_ms = timeout_ms;
        Ok(())
    }

    pub fn timeout_ms(&self) -> u32 {
        self.timeout_ms
    }

    pub fn fetch_ip(&mut self, url: &str, family: Family) -> Observation {
        match self.get(url) {
            Ok(body) => match parse_ip_response(&body, family) {
                Ok(ip) => Observation::seen(ip),
                Err(_) => Observation::failed(FailureKind::InvalidResponse),
            },
            Err(kind) => Observation::failed(kind),
        }
    }

    fn get(&mut self, url: &str) -> Result<Vec<u8>, FailureKind> {
        let u = parse_https_url(url).map_err(|_| FailureKind::InvalidResponse)?;
        let last = || failure_of(unsafe { GetLastError() });
        unsafe {
            let host = wide(&u.host);
            let conn = Handle(WinHttpConnect(self.session.0, host.as_ptr(), u.port, 0));
            if conn.0.is_null() {
                return Err(last());
            }
            let (verb, path) = (wide("GET"), wide(&u.path));
            let req = Handle(WinHttpOpenRequest(
                conn.0,
                verb.as_ptr(),
                path.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            ));
            if req.0.is_null() {
                return Err(last());
            }
            let features: u32 = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES;
            WinHttpSetOption(
                req.0,
                WINHTTP_OPTION_DISABLE_FEATURE,
                &features as *const u32 as *const c_void,
                4,
            );
            if WinHttpSendRequest(req.0, null(), 0, null(), 0, 0, 0) == 0 {
                return Err(last());
            }
            if WinHttpReceiveResponse(req.0, null_mut()) == 0 {
                return Err(last());
            }
            let mut status: u32 = 0;
            let mut len = 4u32;
            if WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                &mut status as *mut u32 as *mut c_void,
                &mut len,
                null_mut(),
            ) == 0
            {
                return Err(last());
            }
            if status != 200 {
                return Err(FailureKind::Http);
            }
            // Читаем на байт больше лимита, чтобы отличить слишком длинный ответ.
            let mut body = Vec::with_capacity(MAX_RESPONSE_LEN + 1);
            let mut chunk = [0u8; MAX_RESPONSE_LEN + 1];
            loop {
                let mut n = 0u32;
                let want = (MAX_RESPONSE_LEN + 1 - body.len()) as u32;
                if want == 0 {
                    break;
                }
                if WinHttpReadData(req.0, chunk.as_mut_ptr() as *mut c_void, want, &mut n) == 0 {
                    return Err(last());
                }
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n as usize]);
            }
            Ok(body)
        }
    }
}

fn open_session(timeout_ms: u32) -> std::io::Result<Handle> {
    let agent = wide(AGENT);
    let s = unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            null(),
            null(),
            0,
        )
    };
    if s.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let h = Handle(s);
    let t = timeout_ms as i32;
    let protocols: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    unsafe {
        WinHttpSetTimeouts(h.0, t, t, t, t);
        if WinHttpSetOption(
            h.0,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            &protocols as *const u32 as *const c_void,
            4,
        ) == 0
        {
            // Старые сборки Windows без TLS 1.3 в WinHTTP: оставляем только TLS 1.2.
            let tls12: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
            WinHttpSetOption(
                h.0,
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                &tls12 as *const u32 as *const c_void,
                4,
            );
        }
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_mapping() {
        assert_eq!(failure_of(ERROR_WINHTTP_TIMEOUT), FailureKind::Timeout);
        assert_eq!(
            failure_of(ERROR_WINHTTP_NAME_NOT_RESOLVED),
            FailureKind::Network
        );
        assert_eq!(failure_of(ERROR_WINHTTP_SECURE_FAILURE), FailureKind::Tls);
        assert_eq!(failure_of(12038), FailureKind::Tls);
    }

    #[test]
    fn invalid_url_is_not_a_network_request() {
        let mut c = HttpClient::new(1000).unwrap();
        assert_eq!(
            c.fetch_ip("http://plain.example", Family::V4),
            Observation::failed(FailureKind::InvalidResponse)
        );
    }

    #[test]
    fn unresolvable_host_fails_fast() {
        let mut c = HttpClient::new(3000).unwrap();
        let o = c.fetch_ip("https://nugget-killswitch-test.invalid/", Family::V4);
        assert!(matches!(o, Observation::Failed { .. }), "{o:?}");
    }
}
