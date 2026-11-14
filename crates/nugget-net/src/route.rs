//! Адаптер туннеля и интерфейс маршрута по умолчанию (без сетевого трафика).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr::null;

use nugget_core::addr::Family;
use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, GetBestRoute2, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

use crate::check::{RouteReport, TunnelAdapter, adapter_matches, classify};

/// Адреса только для поиска маршрута в таблице; пакеты на них не отправляются.
const PROBE_V4: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const PROBE_V6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);

unsafe fn pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
}

/// Первый адаптер, подходящий под шаблон. Поднятые адаптеры предпочтительнее.
pub fn find_adapter(pattern: &str) -> std::io::Result<Option<TunnelAdapter>> {
    let flags = GAA_FLAG_SKIP_UNICAST
        | GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64>;
    loop {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        let r = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        match r {
            0 => break,
            ERROR_BUFFER_OVERFLOW => continue,
            232 /* ERROR_NO_DATA: адаптеров нет */ => return Ok(None),
            e => return Err(std::io::Error::from_raw_os_error(e as i32)),
        }
    }
    let mut best: Option<TunnelAdapter> = None;
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        let a = unsafe { &*cur };
        let name = unsafe { pwstr(a.FriendlyName) };
        let desc = unsafe { pwstr(a.Description) };
        if adapter_matches(pattern, &name, &desc) {
            let found = TunnelAdapter {
                name,
                if_index: unsafe { a.Anonymous1.Anonymous.IfIndex },
                ipv6_if_index: a.Ipv6IfIndex,
                up: a.OperStatus == IfOperStatusUp,
            };
            if found.up {
                return Ok(Some(found));
            }
            best.get_or_insert(found);
        }
        cur = a.Next;
    }
    Ok(best)
}

/// Индекс интерфейса, через который ушёл бы трафик в интернет для семейства.
pub fn best_route_interface(family: Family) -> Option<u32> {
    let mut dest: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    // Запись в поля объединения безопасна; чтение — нет.
    match family {
        Family::V4 => {
            dest.Ipv4.sin_family = AF_INET;
            dest.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(PROBE_V4.octets());
        }
        Family::V6 => {
            dest.Ipv6.sin6_family = AF_INET6;
            dest.Ipv6.sin6_addr.u.Byte = PROBE_V6.octets();
        }
    }
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    let mut src: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    let r = unsafe { GetBestRoute2(null(), 0, null(), &dest, 0, &mut row, &mut src) };
    if r == 0 {
        Some(row.InterfaceIndex)
    } else {
        None
    }
}

pub fn inspect(pattern: &str) -> RouteReport {
    let adapter = find_adapter(pattern).ok().flatten();
    let v4 = classify(
        adapter.as_ref(),
        Family::V4,
        best_route_interface(Family::V4),
    );
    let v6 = classify(
        adapter.as_ref(),
        Family::V6,
        best_route_interface(Family::V6),
    );
    RouteReport { adapter, v4, v6 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adapter_lookup_does_not_fail() {
        // Конкретные адаптеры зависят от машины: проверяем только, что вызов работает.
        assert!(
            find_adapter("NuggetKillswitch-no-such-adapter")
                .unwrap()
                .is_none()
        );
        let _ = inspect("NuggetKillswitch-no-such-adapter");
    }
}
