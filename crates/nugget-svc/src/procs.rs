//! Процессы и TCP-соединения: поиск программ по пути, дочерние процессы,
//! принудительное завершение, разрыв установленных соединений.
//!
//! Перечисление выполняется только при срабатывании — постоянного слежения нет.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::ptr::null_mut;

use nugget_core::config::Config;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCPROW_LH,
    MIB_TCPROW_OWNER_PID, SetTcpEntry, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
};

#[derive(Debug, Clone)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub path: Option<String>,
    /// Время создания (FILETIME), 0 — неизвестно.
    pub created: u64,
}

fn query(pid: u32) -> (Option<String>, u64) {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return (None, 0);
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let path =
            if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0 {
                Some(String::from_utf16_lossy(&buf[..len as usize]))
            } else {
                None
            };
        let z = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut c, mut e, mut k, mut u) = (z, z, z, z);
        let created = if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0 {
            (u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime)
        } else {
            0
        };
        CloseHandle(h);
        (path, created)
    }
}

pub fn list() -> Vec<Proc> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut e) != 0;
        while ok {
            if e.th32ProcessID != 0 {
                let (path, created) = query(e.th32ProcessID);
                out.push(Proc {
                    pid: e.th32ProcessID,
                    ppid: e.th32ParentProcessID,
                    path,
                    created,
                });
            }
            ok = Process32NextW(snap, &mut e) != 0;
        }
        CloseHandle(snap);
    }
    out
}

/// Процессы с указанным путём и (по желанию) их потомки.
/// Потомок засчитывается, только если создан не раньше родителя: PID переиспользуются.
pub fn matching(procs: &[Proc], path: &str, include_children: bool) -> Vec<Proc> {
    let mut found: Vec<Proc> = procs
        .iter()
        .filter(|p| {
            p.path
                .as_deref()
                .is_some_and(|x| x.eq_ignore_ascii_case(path))
        })
        .cloned()
        .collect();
    if include_children {
        loop {
            let known: HashSet<u32> = found.iter().map(|p| p.pid).collect();
            let more: Vec<Proc> = procs
                .iter()
                .filter(|c| !known.contains(&c.pid))
                .filter(|c| {
                    found
                        .iter()
                        .any(|p| p.pid == c.ppid && (c.created == 0 || c.created >= p.created))
                })
                .cloned()
                .collect();
            if more.is_empty() {
                break;
            }
            found.extend(more);
        }
    }
    found
}

pub fn terminate(pid: u32) -> Result<(), String> {
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let ok = TerminateProcess(h, 1) != 0;
        let err = std::io::Error::last_os_error();
        CloseHandle(h);
        if ok { Ok(()) } else { Err(err.to_string()) }
    }
}

/// PID процессов, запущенных из перечисленных файлов.
pub fn pids_of(procs: &[Proc], paths: &[String]) -> HashSet<u32> {
    procs
        .iter()
        .filter(|p| {
            p.path
                .as_deref()
                .is_some_and(|x| paths.iter().any(|q| q.eq_ignore_ascii_case(x)))
        })
        .map(|p| p.pid)
        .collect()
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct TcpReset {
    pub closed: usize,
    pub failed: usize,
}

/// Разрывает установленные IPv4 TCP-соединения, кроме разрешённых процессов и адресов.
/// Для IPv6 в Windows такого вызова нет — там полагаемся на переавторизацию потоков WFP.
pub fn reset_tcp(cfg: &Config, allowed_pids: &HashSet<u32>) -> TcpReset {
    let mut res = TcpReset::default();
    let mut size = 0u32;
    unsafe {
        GetExtendedTcpTable(
            null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if size == 0 {
        return res;
    }
    let mut buf = vec![0u64; (size as usize).div_ceil(8) + 64];
    size = (buf.len() * 8) as u32;
    let r = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if r != 0 {
        res.failed += 1;
        return res;
    }
    let count = unsafe { *(buf.as_ptr() as *const u32) } as usize;
    let rows = unsafe {
        std::slice::from_raw_parts(
            (buf.as_ptr() as *const u8).add(4) as *const MIB_TCPROW_OWNER_PID,
            count,
        )
    };
    for row in rows {
        if row.dwState != MIB_TCP_STATE_ESTAB as u32 || allowed_pids.contains(&row.dwOwningPid) {
            continue;
        }
        let remote = IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()));
        if nugget_wfp::plan::remote_is_exempt(cfg, remote) {
            continue;
        }
        let mut set: MIB_TCPROW_LH = unsafe { std::mem::zeroed() };
        set.Anonymous.dwState = MIB_TCP_STATE_DELETE_TCB as u32;
        set.dwLocalAddr = row.dwLocalAddr;
        set.dwLocalPort = row.dwLocalPort;
        set.dwRemoteAddr = row.dwRemoteAddr;
        set.dwRemotePort = row.dwRemotePort;
        if unsafe { SetTcpEntry(&set) } == 0 {
            res.closed += 1;
        } else {
            res.failed += 1;
        }
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, ppid: u32, path: &str, created: u64) -> Proc {
        Proc {
            pid,
            ppid,
            path: if path.is_empty() {
                None
            } else {
                Some(path.into())
            },
            created,
        }
    }

    #[test]
    fn children_respect_creation_time() {
        let procs = vec![
            p(10, 1, r"C:\App\app.exe", 100),
            p(11, 10, r"C:\App\helper.exe", 150),
            p(12, 11, r"C:\App\grand.exe", 160),
            // PID 10 переиспользован: «потомок» старше родителя — не наш
            p(13, 10, r"C:\Other\old.exe", 50),
            p(14, 2, r"C:\APP\APP.EXE", 200),
        ];
        let only = matching(&procs, r"c:\app\app.exe", false);
        assert_eq!(only.iter().map(|x| x.pid).collect::<Vec<_>>(), vec![10, 14]);
        let mut all: Vec<u32> = matching(&procs, r"C:\App\app.exe", true)
            .iter()
            .map(|x| x.pid)
            .collect();
        all.sort();
        assert_eq!(all, vec![10, 11, 12, 14]);
    }

    #[test]
    fn real_process_list_contains_self() {
        let me = std::process::id();
        let procs = list();
        let mine = procs
            .iter()
            .find(|p| p.pid == me)
            .expect("свой процесс в списке");
        let exe = std::env::current_exe().unwrap().display().to_string();
        assert!(mine.path.as_deref().unwrap().eq_ignore_ascii_case(&exe));
        assert!(pids_of(&procs, &[exe]).contains(&me));
    }
}
