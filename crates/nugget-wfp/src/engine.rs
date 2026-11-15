//! Установка и удаление фильтров через WFP API (нужны права администратора).

use std::ffi::c_void;
use std::fmt;
use std::net::IpAddr;
use std::ptr::{null, null_mut};

use nugget_core::addr::IpNet;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

use crate::plan::{
    Cond, FilterSet, FilterSpec, Layer, MAX_FILTERS_PER_SET, PROVIDER_KEY, SUBLAYER_KEY, Verdict,
    filter_key,
};

const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
/// Вес подслоя: выше обычных, но не максимальный (не мешаем системным компонентам).
const SUBLAYER_WEIGHT: u16 = 0x8000;

#[derive(Debug, Clone)]
pub struct WfpError {
    pub code: u32,
    pub context: String,
}

impl WfpError {
    fn new(code: u32, context: impl Into<String>) -> Self {
        WfpError {
            code,
            context: context.into(),
        }
    }

    pub fn access_denied(&self) -> bool {
        self.code == ERROR_ACCESS_DENIED
    }
}

impl fmt::Display for WfpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hint = match self.code {
            ERROR_ACCESS_DENIED => " (нужны права администратора)",
            FWP_E_ALREADY_EXISTS => " (уже существует)",
            _ => "",
        };
        write!(f, "{}: код 0x{:08X}{hint}", self.context, self.code)
    }
}

impl std::error::Error for WfpError {}

fn check(code: u32, context: &str) -> Result<(), WfpError> {
    if code == 0 {
        Ok(())
    } else {
        Err(WfpError::new(code, context))
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn layer_key(l: Layer) -> GUID {
    match l {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::RecvV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::RecvV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        Layer::ForwardV4 => FWPM_LAYER_IPFORWARD_V4,
        Layer::ForwardV6 => FWPM_LAYER_IPFORWARD_V6,
    }
}

/// LUID интерфейса по его индексу (для условия «локальный интерфейс»).
pub fn luid_of_index(index: u32) -> Option<u64> {
    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } == 0 {
        Some(unsafe { luid.Value })
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SetFlags {
    /// Переживает перезапуск BFE и Windows.
    pub persistent: bool,
    /// Действует при загрузке до запуска BFE (несовместимо с `persistent`).
    pub boot_time: bool,
}

#[derive(Debug, Default)]
pub struct ApplyReport {
    pub added: usize,
    /// Пропущенные фильтры (например, исполняемый файл не найден).
    pub skipped: Vec<String>,
}

pub struct Engine {
    h: HANDLE,
}

// Дескриптор сессии принадлежит объекту; WFP допускает вызовы из любого потока.
unsafe impl Send for Engine {}

/// Освобождает память, выделенную WFP.
struct WfpBlob(*mut FWP_BYTE_BLOB);

impl Drop for WfpBlob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut p = self.0 as *mut c_void;
            unsafe { FwpmFreeMemory0(&mut p) };
        }
    }
}

impl Engine {
    /// `dynamic` — объекты сессии удаляются автоматически при её закрытии
    /// (в том числе при аварийном завершении процесса).
    pub fn open(dynamic: bool) -> Result<Self, WfpError> {
        let name = wide("Nugget Killswitch");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_ptr() as *mut u16;
        if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
        session.txnWaitTimeoutInMSec = 10_000;
        let mut h: HANDLE = null_mut();
        let r = unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut h) };
        check(r, "открытие WFP")?;
        Ok(Engine { h })
    }

    /// Постоянные провайдер и подслой (повторный вызов безопасен).
    pub fn ensure_objects(&self) -> Result<(), WfpError> {
        let name = wide("Nugget Killswitch");
        let mut provider_key = GUID::from_u128(PROVIDER_KEY);
        let mut p: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
        p.providerKey = provider_key;
        p.displayData.name = name.as_ptr() as *mut u16;
        p.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        let r = unsafe { FwpmProviderAdd0(self.h, &p, null_mut()) };
        if r != FWP_E_ALREADY_EXISTS {
            check(r, "регистрация провайдера WFP")?;
        }
        let mut s: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        s.subLayerKey = GUID::from_u128(SUBLAYER_KEY);
        s.displayData.name = name.as_ptr() as *mut u16;
        s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        s.providerKey = &mut provider_key;
        s.weight = SUBLAYER_WEIGHT;
        let r = unsafe { FwpmSubLayerAdd0(self.h, &s, null_mut()) };
        if r != FWP_E_ALREADY_EXISTS {
            check(r, "регистрация подслоя WFP")?;
        }
        Ok(())
    }

    fn transaction<T>(&self, f: impl FnOnce(&Self) -> Result<T, WfpError>) -> Result<T, WfpError> {
        check(
            unsafe { FwpmTransactionBegin0(self.h, 0) },
            "начало транзакции WFP",
        )?;
        match f(self) {
            Ok(v) => {
                check(
                    unsafe { FwpmTransactionCommit0(self.h) },
                    "фиксация транзакции WFP",
                )?;
                Ok(v)
            }
            Err(e) => {
                unsafe { FwpmTransactionAbort0(self.h) };
                Err(e)
            }
        }
    }

    /// Заменяет набор фильтров одной транзакцией: либо новый набор целиком, либо прежний.
    pub fn replace(
        &self,
        set: FilterSet,
        specs: &[FilterSpec],
        flags: SetFlags,
    ) -> Result<ApplyReport, WfpError> {
        self.ensure_objects()?;
        self.transaction(|e| {
            e.delete_set(set)?;
            let mut report = ApplyReport::default();
            for spec in specs {
                if report.added >= MAX_FILTERS_PER_SET {
                    report
                        .skipped
                        .push(format!("{}: превышен предел фильтров", spec.name));
                    continue;
                }
                match e.add(set, report.added as u16, spec, flags)? {
                    // Одно приложение даёт фильтр на каждом уровне — сообщаем о нём один раз.
                    Some(skip) if !report.skipped.contains(&skip) => report.skipped.push(skip),
                    Some(_) => {}
                    None => report.added += 1,
                }
            }
            Ok(report)
        })
    }

    pub fn remove(&self, set: FilterSet) -> Result<usize, WfpError> {
        self.transaction(|e| e.delete_set(set))
    }

    /// Есть ли в WFP хотя бы первый фильтр набора.
    pub fn has_set(&self, set: FilterSet) -> bool {
        let key = GUID::from_u128(filter_key(set, 0));
        let mut f: *mut FWPM_FILTER0 = null_mut();
        let r = unsafe { FwpmFilterGetByKey0(self.h, &key, &mut f) };
        if r == 0 && !f.is_null() {
            let mut p = f as *mut c_void;
            unsafe { FwpmFreeMemory0(&mut p) };
            true
        } else {
            false
        }
    }

    /// Удаляет все наборы, подслой и провайдер (удаление программы, аварийная разблокировка).
    pub fn remove_everything(&self) -> Result<usize, WfpError> {
        let n = self.transaction(|e| {
            let mut n = 0;
            for set in FilterSet::ALL {
                n += e.delete_set(set)?;
            }
            Ok(n)
        })?;
        let sub = GUID::from_u128(SUBLAYER_KEY);
        let r = unsafe { FwpmSubLayerDeleteByKey0(self.h, &sub) };
        if r != FWP_E_SUBLAYER_NOT_FOUND {
            check(r, "удаление подслоя WFP")?;
        }
        let prov = GUID::from_u128(PROVIDER_KEY);
        let r = unsafe { FwpmProviderDeleteByKey0(self.h, &prov) };
        if r != FWP_E_PROVIDER_NOT_FOUND {
            check(r, "удаление провайдера WFP")?;
        }
        Ok(n)
    }

    /// Фильтры набора добавляются с номерами подряд, поэтому удаляем до первого отсутствующего.
    fn delete_set(&self, set: FilterSet) -> Result<usize, WfpError> {
        for i in 0..MAX_FILTERS_PER_SET {
            let key = GUID::from_u128(filter_key(set, i as u16));
            let r = unsafe { FwpmFilterDeleteByKey0(self.h, &key) };
            if r == FWP_E_FILTER_NOT_FOUND {
                return Ok(i);
            }
            check(r, &format!("удаление фильтра «{}»", set.name()))?;
        }
        Ok(MAX_FILTERS_PER_SET)
    }

    /// Добавляет фильтр. `Ok(Some(причина))` — фильтр пропущен (не ошибка набора).
    fn add(
        &self,
        set: FilterSet,
        index: u16,
        spec: &FilterSpec,
        flags: SetFlags,
    ) -> Result<Option<String>, WfpError> {
        // Хранилище значений условий: должно жить до вызова FwpmFilterAdd0.
        let mut blobs: Vec<WfpBlob> = Vec::new();
        let mut u64s: Vec<Box<u64>> = Vec::new();
        let mut v4: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
        let mut v6: Vec<Box<FWP_V6_ADDR_AND_MASK>> = Vec::new();
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(spec.conds.len());

        for c in &spec.conds {
            let mut fc: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
            fc.matchType = FWP_MATCH_EQUAL;
            match c {
                Cond::Loopback => {
                    if !spec.layer.is_ale() {
                        continue;
                    }
                    fc.fieldKey = FWPM_CONDITION_FLAGS;
                    fc.matchType = FWP_MATCH_FLAGS_ALL_SET;
                    fc.conditionValue.r#type = FWP_UINT32;
                    fc.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                }
                Cond::App(path) => {
                    let w = wide(path);
                    let mut blob: *mut FWP_BYTE_BLOB = null_mut();
                    let r = unsafe { FwpmGetAppIdFromFileName0(w.as_ptr(), &mut blob) };
                    if r == ERROR_FILE_NOT_FOUND || r == ERROR_PATH_NOT_FOUND {
                        return Ok(Some(format!("{}: файл не найден", spec.name)));
                    }
                    check(r, &format!("идентификатор приложения {path}"))?;
                    blobs.push(WfpBlob(blob));
                    fc.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                    fc.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                    fc.conditionValue.Anonymous.byteBlob = blob;
                }
                Cond::RemoteNet(net) => {
                    fc.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                    set_net(&mut fc, net, &mut v4, &mut v6);
                }
                Cond::RemotePort(p) => {
                    fc.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                    fc.conditionValue.r#type = FWP_UINT16;
                    fc.conditionValue.Anonymous.uint16 = *p;
                }
                Cond::LocalPort(p) => {
                    fc.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
                    fc.conditionValue.r#type = FWP_UINT16;
                    fc.conditionValue.Anonymous.uint16 = *p;
                }
                Cond::Protocol(p) => {
                    fc.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                    fc.conditionValue.r#type = FWP_UINT8;
                    fc.conditionValue.Anonymous.uint8 = *p;
                }
                Cond::LocalInterface(luid) => {
                    let b = Box::new(*luid);
                    fc.fieldKey = if spec.layer.is_ale() {
                        FWPM_CONDITION_IP_LOCAL_INTERFACE
                    } else {
                        FWPM_CONDITION_IP_FORWARD_INTERFACE
                    };
                    fc.conditionValue.r#type = FWP_UINT64;
                    fc.conditionValue.Anonymous.uint64 = &*b as *const u64 as *mut u64;
                    u64s.push(b);
                }
            }
            conds.push(fc);
        }

        let name = wide(&spec.name);
        let mut provider_key = GUID::from_u128(PROVIDER_KEY);
        let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        f.filterKey = GUID::from_u128(filter_key(set, index));
        f.displayData.name = name.as_ptr() as *mut u16;
        f.flags = if flags.boot_time {
            FWPM_FILTER_FLAG_BOOTTIME
        } else if flags.persistent {
            FWPM_FILTER_FLAG_PERSISTENT
        } else {
            0
        };
        f.providerKey = &mut provider_key;
        f.layerKey = layer_key(spec.layer);
        f.subLayerKey = GUID::from_u128(SUBLAYER_KEY);
        f.weight.r#type = FWP_UINT8;
        f.weight.Anonymous.uint8 = spec.weight;
        f.numFilterConditions = conds.len() as u32;
        f.filterCondition = if conds.is_empty() {
            null_mut()
        } else {
            conds.as_mut_ptr()
        };
        f.action.r#type = match spec.verdict {
            Verdict::Permit => FWP_ACTION_PERMIT,
            Verdict::Block => FWP_ACTION_BLOCK,
        };
        let mut id = 0u64;
        let r = unsafe { FwpmFilterAdd0(self.h, &f, null_mut(), &mut id) };
        check(r, &format!("фильтр «{}»", spec.name))?;
        drop((blobs, u64s, v4, v6));
        Ok(None)
    }
}

// Box обязателен: WFP получает указатели на значения, а Vec<T> перемещает элементы при росте.
#[allow(clippy::vec_box)]
fn set_net(
    fc: &mut FWPM_FILTER_CONDITION0,
    net: &IpNet,
    v4: &mut Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6: &mut Vec<Box<FWP_V6_ADDR_AND_MASK>>,
) {
    match net.addr() {
        IpAddr::V4(a) => {
            let p = net.prefix();
            let b = Box::new(FWP_V4_ADDR_AND_MASK {
                addr: u32::from(a),
                mask: if p == 0 { 0 } else { u32::MAX << (32 - p) },
            });
            fc.conditionValue.r#type = FWP_V4_ADDR_MASK;
            fc.conditionValue.Anonymous.v4AddrMask = &*b as *const _ as *mut _;
            v4.push(b);
        }
        IpAddr::V6(a) => {
            let b = Box::new(FWP_V6_ADDR_AND_MASK {
                addr: a.octets(),
                prefixLength: net.prefix(),
            });
            fc.conditionValue.r#type = FWP_V6_ADDR_MASK;
            fc.conditionValue.Anonymous.v6AddrMask = &*b as *const _ as *mut _;
            v6.push(b);
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.h) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_engine_and_reads_without_admin() {
        // Открыть сессию и прочитать можно без прав администратора; изменения — нельзя.
        let e = Engine::open(true).unwrap();
        let _ = e.has_set(FilterSet::Full);
    }

    /// Только разрешающие фильтры в динамической сессии: тест ничего не блокирует,
    /// даже если запущен от администратора (тогда фильтры исчезнут при закрытии сессии).
    #[test]
    fn converts_all_condition_kinds() {
        use crate::plan::{PROTO_UDP, WEIGHT_PERMIT};
        let e = Engine::open(true).unwrap();
        let exe = std::env::current_exe().unwrap().display().to_string();
        let spec = |layer, conds| FilterSpec {
            name: "nugget-test".into(),
            layer,
            verdict: Verdict::Permit,
            weight: WEIGHT_PERMIT,
            conds,
        };
        let specs = vec![
            spec(
                Layer::ConnectV4,
                vec![Cond::Loopback, Cond::App(exe.clone())],
            ),
            spec(
                Layer::ConnectV4,
                vec![
                    Cond::RemoteNet("192.0.2.0/24".parse().unwrap()),
                    Cond::RemotePort(9),
                ],
            ),
            spec(
                Layer::ConnectV6,
                vec![
                    Cond::RemoteNet("2001:db8::/32".parse().unwrap()),
                    Cond::Protocol(PROTO_UDP),
                ],
            ),
            spec(
                Layer::RecvV4,
                vec![
                    Cond::LocalPort(9),
                    Cond::LocalInterface(luid_of_index(1).unwrap()),
                ],
            ),
            spec(Layer::ForwardV4, vec![Cond::LocalInterface(1)]),
            spec(
                Layer::ConnectV4,
                vec![Cond::App(r"C:\nugget-no-such-file.exe".into())],
            ),
        ];
        match e.replace(FilterSet::Programs, &specs, SetFlags::default()) {
            Ok(r) => {
                assert_eq!(r.added, 5);
                assert_eq!(r.skipped.len(), 1, "отсутствующий файл пропускается");
            }
            Err(err) => assert!(err.access_denied(), "{err}"),
        }
    }

    #[test]
    fn luid_lookup_for_loopback() {
        // Индекс 1 — loopback во всех версиях Windows.
        assert!(luid_of_index(1).is_some());
    }

    #[test]
    fn error_text() {
        let e = WfpError::new(5, "фильтр");
        assert!(e.access_denied());
        assert!(e.to_string().contains("администратора"));
    }
}
