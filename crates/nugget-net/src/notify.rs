//! Уведомления Windows о смене сети: интерфейсы, адреса, маршруты, связность.
//!
//! Обратные вызовы приходят из пула потоков системы; здесь они только передают
//! сигнал дальше (служба объединяет пачку событий за `debounce_ms`).

use std::ffi::c_void;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyNetworkConnectivityHintChange,
    NotifyRouteChange2, NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_UNSPEC, NL_NETWORK_CONNECTIVITY_HINT, NetworkConnectivityCostHintFixed,
    NetworkConnectivityCostHintVariable, NetworkConnectivityLevelHintNone,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connectivity {
    /// `false` — Windows сообщает, что связи нет совсем (даже локальной).
    pub any: bool,
    /// Лимитная сеть, роуминг или близость к лимиту.
    pub metered: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetSignal {
    Changed,
    Connectivity(Connectivity),
}

struct Ctx {
    cb: Box<dyn Fn(NetSignal) + Send + Sync>,
}

pub struct NetWatcher {
    handles: Vec<HANDLE>,
    ctx: *mut Ctx,
}

// Дескрипторы уведомлений и контекст принадлежат наблюдателю и освобождаются в Drop.
unsafe impl Send for NetWatcher {}

unsafe extern "system" fn on_iface(
    ctx: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { ((*(ctx as *const Ctx)).cb)(NetSignal::Changed) }
}

unsafe extern "system" fn on_addr(
    ctx: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { ((*(ctx as *const Ctx)).cb)(NetSignal::Changed) }
}

unsafe extern "system" fn on_route(
    ctx: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe { ((*(ctx as *const Ctx)).cb)(NetSignal::Changed) }
}

unsafe extern "system" fn on_hint(ctx: *const c_void, hint: NL_NETWORK_CONNECTIVITY_HINT) {
    unsafe { ((*(ctx as *const Ctx)).cb)(NetSignal::Connectivity(connectivity(&hint))) }
}

pub fn connectivity(h: &NL_NETWORK_CONNECTIVITY_HINT) -> Connectivity {
    Connectivity {
        any: h.ConnectivityLevel != NetworkConnectivityLevelHintNone,
        metered: h.ConnectivityCost == NetworkConnectivityCostHintFixed
            || h.ConnectivityCost == NetworkConnectivityCostHintVariable
            || h.ApproachingDataLimit != 0
            || h.OverDataLimit != 0
            || h.Roaming != 0,
    }
}

impl NetWatcher {
    pub fn start(cb: impl Fn(NetSignal) + Send + Sync + 'static) -> std::io::Result<Self> {
        let ctx = Box::into_raw(Box::new(Ctx { cb: Box::new(cb) }));
        let mut w = NetWatcher {
            handles: Vec::new(),
            ctx,
        };
        let c = ctx as *const c_void;
        let mut reg = |r: u32, h: HANDLE| -> std::io::Result<()> {
            if r != 0 {
                return Err(std::io::Error::from_raw_os_error(r as i32));
            }
            w.handles.push(h);
            Ok(())
        };
        unsafe {
            let mut h: HANDLE = null_mut();
            reg(
                NotifyIpInterfaceChange(AF_UNSPEC, Some(on_iface), c, 0, &mut h),
                h,
            )?;
            let mut h: HANDLE = null_mut();
            reg(
                NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_addr), c, 0, &mut h),
                h,
            )?;
            let mut h: HANDLE = null_mut();
            reg(
                NotifyRouteChange2(AF_UNSPEC, Some(on_route), c, 0, &mut h),
                h,
            )?;
            // Начальное уведомление о связности приходит сразу — это текущее состояние.
            let mut h: HANDLE = null_mut();
            reg(
                NotifyNetworkConnectivityHintChange(Some(on_hint), c, 1, &mut h),
                h,
            )?;
        }
        Ok(w)
    }
}

impl Drop for NetWatcher {
    fn drop(&mut self) {
        unsafe {
            // CancelMibChangeNotify2 ждёт завершения выполняющихся обратных вызовов.
            for h in self.handles.drain(..) {
                CancelMibChangeNotify2(h);
            }
            drop(Box::from_raw(self.ctx));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn registers_and_reports_initial_connectivity() {
        let (tx, rx) = mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        let w = NetWatcher::start(move |s| {
            let _ = tx.lock().unwrap().send(s);
        })
        .unwrap();
        let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(first, NetSignal::Connectivity(_)));
        drop(w);
    }

    #[test]
    fn metered_mapping() {
        let mut h: NL_NETWORK_CONNECTIVITY_HINT = unsafe { std::mem::zeroed() };
        h.ConnectivityLevel = 3;
        h.ConnectivityCost = 1;
        assert_eq!(
            connectivity(&h),
            Connectivity {
                any: true,
                metered: false
            }
        );
        h.ConnectivityCost = NetworkConnectivityCostHintVariable;
        assert!(connectivity(&h).metered);
        h.ConnectivityCost = 1;
        h.Roaming = 1;
        assert!(connectivity(&h).metered);
        h.ConnectivityLevel = NetworkConnectivityLevelHintNone;
        assert!(!connectivity(&h).any);
    }
}
