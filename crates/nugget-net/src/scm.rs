//! Состояние служб VPN через `NotifyServiceStatusChangeW` — без опроса.
//!
//! Уведомления доставляются как APC в поток, который их запросил, поэтому у
//! наблюдателя свой поток в бесконечном «тревожном» ожидании (`SleepEx`).
//! Читается только состояние и код выхода службы — ни конфигурация, ни
//! командная строка (у службы туннеля Amnezia в ней хранится закрытый ключ).

use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, NotifyServiceStatusChangeW, OpenSCManagerW, OpenServiceW,
    QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_NOTIFY_2W, SERVICE_NOTIFY_CREATED,
    SERVICE_NOTIFY_DELETE_PENDING, SERVICE_NOTIFY_DELETED, SERVICE_NOTIFY_RUNNING,
    SERVICE_NOTIFY_STATUS_CHANGE, SERVICE_NOTIFY_STOPPED, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
};
use windows_sys::Win32::System::Threading::{INFINITE, SleepEx};

pub use crate::check::{ServiceKind, ServiceSignal};

const SCM_TAG: usize = usize::MAX;
const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;

thread_local! {
    static FIRED: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

unsafe extern "system" fn on_notify(p: *const c_void) {
    let n = unsafe { &*(p as *const SERVICE_NOTIFY_2W) };
    let tag = n.pContext as usize;
    FIRED.with(|f| f.borrow_mut().push(tag));
}

fn new_buf(tag: usize) -> Box<SERVICE_NOTIFY_2W> {
    let mut b: Box<SERVICE_NOTIFY_2W> = Box::new(unsafe { std::mem::zeroed() });
    b.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
    b.pfnNotifyCallback = Some(on_notify);
    b.pContext = tag as *mut c_void;
    b
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct Watch {
    kind: ServiceKind,
    name: Vec<u16>,
    handle: SC_HANDLE,
    buf: Box<SERVICE_NOTIFY_2W>,
    pending: bool,
    last: Option<ServiceSignal>,
}

fn signal_of(s: &SERVICE_STATUS_PROCESS) -> Option<ServiceSignal> {
    match s.dwCurrentState {
        SERVICE_RUNNING => Some(ServiceSignal::Running),
        SERVICE_STOPPED => Some(ServiceSignal::Stopped {
            exit_code: s.dwWin32ExitCode,
            specific: s.dwServiceSpecificExitCode,
        }),
        _ => None, // промежуточные состояния не сообщаем
    }
}

/// Маска уведомлений без текущего состояния: иначе уведомление срабатывает сразу
/// и после перерегистрации снова — бесконечный цикл.
fn mask_for(last: Option<ServiceSignal>) -> u32 {
    match last {
        Some(ServiceSignal::Running) => SERVICE_NOTIFY_STOPPED | SERVICE_NOTIFY_DELETE_PENDING,
        Some(ServiceSignal::Stopped { .. }) => {
            SERVICE_NOTIFY_RUNNING | SERVICE_NOTIFY_DELETE_PENDING
        }
        _ => SERVICE_NOTIFY_STOPPED | SERVICE_NOTIFY_RUNNING | SERVICE_NOTIFY_DELETE_PENDING,
    }
}

/// Запускает поток наблюдения. `cb(kind, signal, initial)`; `initial` — состояние на момент старта.
pub fn spawn(
    tunnel_service: &str,
    client_service: &str,
    cb: impl Fn(ServiceKind, ServiceSignal, bool) + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    let names = [
        (ServiceKind::Tunnel, wide(tunnel_service)),
        (ServiceKind::Client, wide(client_service)),
    ];
    std::thread::Builder::new()
        .name("scm-watch".into())
        .stack_size(128 * 1024)
        .spawn(move || run(names, cb))
}

fn run(names: [(ServiceKind, Vec<u16>); 2], cb: impl Fn(ServiceKind, ServiceSignal, bool)) {
    let scm = unsafe {
        OpenSCManagerW(
            null(),
            null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        )
    };
    if scm.is_null() {
        return;
    }
    let mut watches: Vec<Watch> = names
        .into_iter()
        .enumerate()
        .map(|(i, (kind, name))| Watch {
            kind,
            name,
            handle: null_mut(),
            buf: new_buf(i),
            pending: false,
            last: None,
        })
        .collect();
    let scm_buf = new_buf(SCM_TAG);
    let mut scm_pending = false;
    let mut initial = true;

    let emit = |w: &mut Watch, s: ServiceSignal, initial: bool| {
        if w.last != Some(s) {
            w.last = Some(s);
            cb(w.kind, s, initial);
        }
    };

    loop {
        for w in watches.iter_mut() {
            if w.handle.is_null() {
                w.handle = unsafe { OpenServiceW(scm, w.name.as_ptr(), SERVICE_QUERY_STATUS) };
                w.pending = false;
                if w.handle.is_null() {
                    emit(w, ServiceSignal::Missing, initial);
                    continue;
                }
                let mut st: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
                let mut need = 0u32;
                let ok = unsafe {
                    QueryServiceStatusEx(
                        w.handle,
                        SC_STATUS_PROCESS_INFO,
                        &mut st as *mut _ as *mut u8,
                        size_of::<SERVICE_STATUS_PROCESS>() as u32,
                        &mut need,
                    )
                };
                if ok != 0
                    && let Some(s) = signal_of(&st)
                {
                    emit(w, s, initial);
                }
            }
            if !w.pending {
                let r = unsafe { NotifyServiceStatusChangeW(w.handle, mask_for(w.last), &*w.buf) };
                if r == 0 {
                    w.pending = true;
                } else if r == ERROR_SERVICE_MARKED_FOR_DELETE {
                    unsafe { CloseServiceHandle(w.handle) };
                    w.handle = null_mut();
                    emit(w, ServiceSignal::Missing, initial);
                }
            }
        }
        if !scm_pending {
            // Появление службы (туннель Amnezia может создаваться при подключении).
            let r = unsafe {
                NotifyServiceStatusChangeW(
                    scm,
                    SERVICE_NOTIFY_CREATED | SERVICE_NOTIFY_DELETED,
                    &*scm_buf,
                )
            };
            scm_pending = r == 0;
        }
        initial = false;

        // Ждём APC. Если ни одна регистрация не удалась, просыпаемся раз в минуту,
        // чтобы попробовать снова (например, служба ещё не установлена и SCM отказал).
        let any_pending = scm_pending || watches.iter().any(|w| w.pending);
        unsafe { SleepEx(if any_pending { INFINITE } else { 60_000 }, 1) };

        let fired: Vec<usize> = FIRED.with(|f| std::mem::take(&mut *f.borrow_mut()));
        for tag in fired {
            if tag == SCM_TAG {
                scm_pending = false;
                if !scm_buf.pszServiceNames.is_null() {
                    unsafe { LocalFree(scm_buf.pszServiceNames as _) };
                }
                continue;
            }
            let Some(w) = watches.get_mut(tag) else {
                continue;
            };
            w.pending = false;
            if w.buf.dwNotificationStatus != 0 {
                continue;
            }
            if w.buf.dwNotificationTriggered & SERVICE_NOTIFY_DELETE_PENDING != 0 {
                unsafe { CloseServiceHandle(w.handle) };
                w.handle = null_mut();
                emit(w, ServiceSignal::Missing, false);
                continue;
            }
            if let Some(s) = signal_of(&w.buf.ServiceStatus) {
                emit(w, s, false);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn reports_initial_state_of_real_and_missing_services() {
        let (tx, rx) = mpsc::channel();
        // Служба BFE есть всегда (зависимость WFP); вторая — заведомо отсутствует.
        spawn(
            "BFE",
            "NuggetKillswitch-no-such-service",
            move |k, s, initial| {
                let _ = tx.send((k, s, initial));
            },
        )
        .unwrap();
        let mut got = Vec::new();
        for _ in 0..2 {
            got.push(rx.recv_timeout(Duration::from_secs(5)).unwrap());
        }
        assert!(got.contains(&(ServiceKind::Tunnel, ServiceSignal::Running, true)));
        assert!(got.contains(&(ServiceKind::Client, ServiceSignal::Missing, true)));
        // повторных уведомлений о том же состоянии нет
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    }

    #[test]
    fn masks_exclude_current_state() {
        assert_eq!(
            mask_for(Some(ServiceSignal::Running)) & SERVICE_NOTIFY_RUNNING,
            0
        );
        assert_eq!(
            mask_for(Some(ServiceSignal::Stopped {
                exit_code: 0,
                specific: 0
            })) & SERVICE_NOTIFY_STOPPED,
            0
        );
    }
}
