//! Именованный канал Windows: сервер с ACL, клиент, определение прав клиента.
//!
//! Меры безопасности:
//! - DACL канала: SYSTEM и Администраторы — полный доступ; интерактивные
//!   пользователи — только чтение/запись данных, **без** права создавать
//!   экземпляры канала (иначе обычный процесс мог бы подменить сервер);
//! - первый экземпляр создаётся с `FILE_FLAG_FIRST_PIPE_INSTANCE`: если имя
//!   уже кем-то занято, служба не стартует, а не делит канал с чужим процессом;
//! - удалённые клиенты отвергаются (`PIPE_REJECT_REMOTE_CLIENTS`);
//! - клиент подключается с уровнем олицетворения «идентификация»: сервер может
//!   проверить его группы, но не может действовать от его имени;
//! - клиент может проверить, что сервер работает в сессии 0 (служба).

use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, PSECURITY_DESCRIPTOR, RevertToSelf,
    SECURITY_ATTRIBUTES, TOKEN_QUERY, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeClientSessionId, GetNamedPipeServerSessionId, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

/// SYSTEM и Администраторы — всё; интерактивные пользователи — 0x120083:
/// FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE.
/// Без FILE_CREATE_PIPE_INSTANCE (0x4), который входит в GENERIC_WRITE.
const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x120083;;;IU)";
/// Отладочный режим (служба в консоли от имени пользователя): владелец канала
/// получает полный доступ, иначе он не сможет создавать следующие экземпляры.
/// В режиме службы владелец — SYSTEM, и эта запись не нужна.
const PIPE_SDDL_DEV: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x120083;;;IU)";
const BUFFER: u32 = 64 * 1024;
const SYNCHRONIZE: u32 = 0x0010_0000;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

/// Владение дескриптором канала. Серверная сторона перед закрытием отключает клиента.
pub struct PipeStream {
    handle: HANDLE,
    server: bool,
}

// Дескриптор принадлежит только этому объекту; Windows допускает работу с ним из любого потока.
unsafe impl Send for PipeStream {}

impl PipeStream {
    pub fn raw(&self) -> HANDLE {
        self.handle
    }

    /// Сессия процесса-сервера (служба работает в сессии 0).
    pub fn server_session_id(&self) -> io::Result<u32> {
        let mut id = 0u32;
        if unsafe { GetNamedPipeServerSessionId(self.handle, &mut id) } == 0 {
            return Err(last_error());
        }
        Ok(id)
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(u32::MAX as usize) as u32;
        let mut n = 0u32;
        let ok = unsafe { ReadFile(self.handle, buf.as_mut_ptr(), len, &mut n, null_mut()) };
        if ok == 0 {
            let e = unsafe { GetLastError() };
            if e == ERROR_BROKEN_PIPE || e == ERROR_PIPE_NOT_CONNECTED {
                return Ok(0);
            }
            return Err(io::Error::from_raw_os_error(e as i32));
        }
        Ok(n as usize)
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(u32::MAX as usize) as u32;
        let mut n = 0u32;
        let ok = unsafe { WriteFile(self.handle, buf.as_ptr(), len, &mut n, null_mut()) };
        if ok == 0 {
            let e = unsafe { GetLastError() };
            if e == ERROR_NO_DATA || e == ERROR_BROKEN_PIPE {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            return Err(io::Error::from_raw_os_error(e as i32));
        }
        Ok(n as usize)
    }

    /// Не вызываем FlushFileBuffers: на сервере он ждёт, пока клиент прочитает данные,
    /// и зависший клиент заблокировал бы поток.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for PipeStream {
    /// Экземпляры канала не переиспользуются, поэтому достаточно закрыть дескриптор.
    /// `DisconnectNamedPipe` здесь вреден: он выбрасывает ещё не прочитанный клиентом ответ.
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

impl PipeStream {
    /// Принудительно отключить клиента (непрочитанные данные теряются).
    pub fn disconnect(&self) {
        if self.server {
            unsafe {
                DisconnectNamedPipe(self.handle);
            }
        }
    }
}

struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let w = wide(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(SecurityDescriptor(sd))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0 as _);
        }
    }
}

pub struct PipeListener {
    name: Vec<u16>,
    sd: SecurityDescriptor,
    pending: Option<PipeStream>,
}

unsafe impl Send for PipeListener {}

impl PipeListener {
    /// Занимает имя канала. Ошибка, если имя уже занято другим процессом.
    pub fn bind(name: &str) -> io::Result<Self> {
        Self::bind_with(name, false)
    }

    /// `dev` — отладочный запуск не от SYSTEM (см. [`PIPE_SDDL_DEV`]).
    pub fn bind_with(name: &str, dev: bool) -> io::Result<Self> {
        let mut l = PipeListener {
            name: wide(name),
            sd: SecurityDescriptor::from_sddl(if dev { PIPE_SDDL_DEV } else { PIPE_SDDL })?,
            pending: None,
        };
        l.pending = Some(l.create_instance(true)?);
        Ok(l)
    }

    fn create_instance(&self, first: bool) -> io::Result<PipeStream> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.sd.0,
            bInheritHandle: 0,
        };
        let mut open_mode = PIPE_ACCESS_DUPLEX;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let h = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER,
                BUFFER,
                0,
                &sa,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(last_error());
        }
        Ok(PipeStream {
            handle: h,
            server: true,
        })
    }

    /// Ждёт подключения клиента (блокирующе). Сразу готовит следующий экземпляр.
    pub fn accept(&mut self) -> io::Result<PipeStream> {
        let stream = match self.pending.take() {
            Some(s) => s,
            None => self.create_instance(false)?,
        };
        let ok = unsafe { ConnectNamedPipe(stream.handle, null_mut()) };
        if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            return Err(last_error());
        }
        self.pending = self.create_instance(false).ok();
        Ok(stream)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIdentity {
    pub process_id: u32,
    pub session_id: u32,
    /// Токен клиента содержит активную группу «Администраторы» (то есть повышен через UAC).
    pub is_admin: bool,
}

/// Определяет клиента. Вызывать после того, как от клиента прочитан хотя бы один кадр.
pub fn identify_client(stream: &PipeStream) -> io::Result<ClientIdentity> {
    let h = stream.handle;
    let mut session_id = u32::MAX;
    let mut process_id = 0u32;
    unsafe {
        GetNamedPipeClientSessionId(h, &mut session_id);
        GetNamedPipeClientProcessId(h, &mut process_id);
    }

    if unsafe { ImpersonateNamedPipeClient(h) } == 0 {
        return Err(last_error());
    }
    let mut token: HANDLE = null_mut();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    let open_err = last_error();
    if unsafe { RevertToSelf() } == 0 {
        // Поток остался бы с чужим токеном — продолжать нельзя.
        std::process::abort();
    }
    if opened == 0 {
        return Err(open_err);
    }

    let mut sid = [0u8; 68]; // SECURITY_MAX_SID_SIZE
    let mut sid_len = sid.len() as u32;
    let mut member = 0i32;
    let ok = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            sid.as_mut_ptr() as *mut c_void,
            &mut sid_len,
        ) != 0
            && CheckTokenMembership(token, sid.as_mut_ptr() as *mut c_void, &mut member) != 0
    };
    let result = if ok { Ok(()) } else { Err(last_error()) };
    unsafe {
        CloseHandle(token);
    }
    result?;
    Ok(ClientIdentity {
        process_id,
        session_id,
        is_admin: member != 0,
    })
}

/// Подключение клиента. `wait_ms` — сколько ждать, если все экземпляры заняты.
pub fn connect(name: &str, wait_ms: u32) -> io::Result<PipeStream> {
    let w = wide(name);
    for _ in 0..3 {
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            return Ok(PipeStream {
                handle: h,
                server: false,
            });
        }
        let e = unsafe { GetLastError() };
        if e != ERROR_PIPE_BUSY || unsafe { WaitNamedPipeW(w.as_ptr(), wait_ms) } == 0 {
            return Err(io::Error::from_raw_os_error(e as i32));
        }
    }
    Err(io::Error::from_raw_os_error(ERROR_PIPE_BUSY as i32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Request, RequestEnvelope, Response, read_frame, write_frame};

    fn unique_name(tag: &str) -> String {
        format!(
            r"\\.\pipe\NuggetKillswitch-test-{}-{tag}",
            std::process::id()
        )
    }

    #[test]
    fn roundtrip_over_real_pipe() {
        let name = unique_name("rt");
        let mut listener = PipeListener::bind(&name).unwrap();
        let server = std::thread::spawn(move || {
            let mut s = listener.accept().unwrap();
            let env: RequestEnvelope = read_frame(&mut s).unwrap();
            let id = identify_client(&s).unwrap();
            assert_eq!(id.process_id, std::process::id());
            write_frame(&mut s, &Response::Ok).unwrap();
            env
        });
        let mut c = connect(&name, 2000).unwrap();
        assert_ne!(c.server_session_id().unwrap(), u32::MAX);
        write_frame(&mut c, &RequestEnvelope::new(Request::CheckNow)).unwrap();
        let resp: Response = read_frame(&mut c).unwrap();
        assert_eq!(resp, Response::Ok);
        assert_eq!(server.join().unwrap().req, Request::CheckNow);
    }

    #[test]
    fn second_listener_on_same_name_fails() {
        let name = unique_name("dup");
        let _first = PipeListener::bind(&name).unwrap();
        assert!(PipeListener::bind(&name).is_err());
    }

    #[test]
    fn dev_listener_serves_concurrent_clients() {
        let name = unique_name("dev");
        let mut listener = PipeListener::bind_with(&name, true).unwrap();
        let server = std::thread::spawn(move || {
            let a = listener.accept().unwrap();
            // Следующий экземпляр должен быть готов, пока первый клиент подключён.
            assert!(listener.pending.is_some(), "следующий экземпляр не создан");
            let b = listener.accept().unwrap();
            (a, b)
        });
        let c1 = connect(&name, 2000).unwrap();
        let c2 = connect(&name, 2000).unwrap();
        let _ = server.join().unwrap();
        drop((c1, c2));
    }

    #[test]
    fn connect_to_missing_pipe_fails() {
        assert!(connect(&unique_name("missing"), 100).is_err());
    }
}
