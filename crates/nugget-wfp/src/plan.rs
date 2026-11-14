//! Состав фильтров. Без WinAPI.
//!
//! Внутри собственного подслоя разрешающие фильтры имеют больший вес, чем
//! блокирующий «всё», поэтому побеждают его. Между подслоями WFP блокировка
//! любого подслоя сильнее разрешения в другом: наш блок нельзя ослабить чужим
//! разрешением, а блок KillSwitch Amnezia может перекрыть наши разрешения —
//! это допустимо (проверка IP тогда станет «недоступна»).

use std::net::IpAddr;

use nugget_core::addr::{Family, IpNet};
use nugget_core::config::Config;

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

/// Наборы фильтров. Номер входит в ключ фильтра.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilterSet {
    /// Блокировка после срабатывания (постоянная).
    Full = 1,
    /// Строгий режим (постоянная, снимается после подтверждения адреса).
    Strict = 2,
    /// Действует при загрузке Windows до запуска BFE (только в строгом режиме).
    Boot = 3,
    /// Сеть отрезана выбранным программам.
    Programs = 4,
}

impl FilterSet {
    pub const ALL: [FilterSet; 4] = [
        FilterSet::Full,
        FilterSet::Strict,
        FilterSet::Boot,
        FilterSet::Programs,
    ];

    pub fn name(self) -> &'static str {
        match self {
            FilterSet::Full => "блокировка после срабатывания",
            FilterSet::Strict => "строгий режим",
            FilterSet::Boot => "блокировка при загрузке",
            FilterSet::Programs => "сеть выбранных программ",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    RecvV4,
    RecvV6,
    ForwardV4,
    ForwardV6,
}

impl Layer {
    pub fn family(self) -> Family {
        match self {
            Layer::ConnectV4 | Layer::RecvV4 | Layer::ForwardV4 => Family::V4,
            _ => Family::V6,
        }
    }

    pub fn is_ale(self) -> bool {
        !matches!(self, Layer::ForwardV4 | Layer::ForwardV6)
    }

    pub const ALE: [Layer; 4] = [
        Layer::ConnectV4,
        Layer::ConnectV6,
        Layer::RecvV4,
        Layer::RecvV6,
    ];
    pub const FORWARD: [Layer; 2] = [Layer::ForwardV4, Layer::ForwardV6];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cond {
    Loopback,
    /// Полный путь исполняемого файла (переводится в идентификатор приложения WFP).
    App(String),
    RemoteNet(IpNet),
    RemotePort(u16),
    LocalPort(u16),
    Protocol(u8),
    /// LUID локального интерфейса.
    LocalInterface(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    pub name: String,
    pub layer: Layer,
    pub verdict: Verdict,
    pub weight: u8,
    /// Условия с разными полями объединяются по «И», с одинаковыми — по «ИЛИ».
    pub conds: Vec<Cond>,
}

pub const WEIGHT_BLOCK: u8 = 0;
pub const WEIGHT_PERMIT: u8 = 10;

/// Окружение, которое нельзя вывести из конфига.
#[derive(Debug, Clone, Default)]
pub struct Context {
    /// Путь исполняемого файла службы (её проверки IP должны проходить).
    pub self_exe: String,
    /// LUID адаптера Radmin VPN, если он найден и разрешён.
    pub radmin_luid: Option<u64>,
}

const LAN_V4: [&str; 4] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];
const LAN_V6: [&str; 2] = ["fe80::/10", "fc00::/7"];

fn permit(name: &str, layer: Layer, conds: Vec<Cond>) -> FilterSpec {
    FilterSpec {
        name: name.to_owned(),
        layer,
        verdict: Verdict::Permit,
        weight: WEIGHT_PERMIT,
        conds,
    }
}

fn block(name: &str, layer: Layer, conds: Vec<Cond>) -> FilterSpec {
    FilterSpec {
        name: name.to_owned(),
        layer,
        verdict: Verdict::Block,
        weight: WEIGHT_BLOCK,
        conds,
    }
}

/// DHCP: клиентский и серверный порты для семейства.
fn dhcp_ports(f: Family) -> (u16, u16) {
    match f {
        Family::V4 => (68, 67),
        Family::V6 => (546, 547),
    }
}

/// Блокировка всей сети с исключениями. `forward` — также транзитный трафик (WSL, Hyper-V NAT).
pub fn network_block(cfg: &Config, ctx: &Context, forward: bool) -> Vec<FilterSpec> {
    let b = &cfg.block;
    let mut out = Vec::new();
    let mut apps: Vec<String> = Vec::new();
    if !ctx.self_exe.is_empty() {
        apps.push(ctx.self_exe.clone());
    }
    for p in &b.vpn_client_paths {
        if !apps.iter().any(|a| a.eq_ignore_ascii_case(p)) {
            apps.push(p.clone());
        }
    }
    let endpoints: Vec<std::net::SocketAddr> = b
        .vpn_server_endpoints
        .iter()
        .filter_map(|e| e.parse().ok())
        .collect();

    for layer in Layer::ALE {
        let fam = layer.family();
        out.push(block("Блокировать всё", layer, vec![]));
        out.push(permit("Loopback", layer, vec![Cond::Loopback]));
        for app in &apps {
            out.push(permit(
                &format!("Приложение {app}"),
                layer,
                vec![Cond::App(app.clone())],
            ));
        }
        for ep in endpoints.iter().filter(|e| Family::of(&e.ip()) == fam) {
            out.push(permit(
                &format!("Сервер VPN {ep}"),
                layer,
                vec![
                    Cond::RemoteNet(IpNet::host(ep.ip())),
                    Cond::RemotePort(ep.port()),
                ],
            ));
        }
        let (client, server) = dhcp_ports(fam);
        out.push(permit(
            "DHCP",
            layer,
            vec![
                Cond::Protocol(PROTO_UDP),
                Cond::LocalPort(client),
                Cond::RemotePort(server),
            ],
        ));
        if b.allow_dns {
            out.push(permit("DNS", layer, vec![Cond::RemotePort(53)]));
        }
        if b.allow_lan {
            let nets: &[&str] = match fam {
                Family::V4 => &LAN_V4,
                Family::V6 => &LAN_V6,
            };
            let conds = nets
                .iter()
                .map(|n| Cond::RemoteNet(n.parse().expect("константа")))
                .collect();
            out.push(permit("Локальная сеть", layer, conds));
        }
        if b.allow_radmin
            && let Some(luid) = ctx.radmin_luid
        {
            out.push(permit(
                "Radmin VPN",
                layer,
                vec![Cond::LocalInterface(luid)],
            ));
        }
    }
    if forward {
        for layer in Layer::FORWARD {
            out.push(block("Блокировать транзит (WSL, Hyper-V)", layer, vec![]));
        }
    }
    out
}

/// Блокировка при загрузке: до запуска BFE идентификаторы приложений недоступны,
/// поэтому исключения — только loopback и DHCP.
pub fn boot_block() -> Vec<FilterSpec> {
    let mut out = Vec::new();
    for layer in Layer::ALE {
        let (client, server) = dhcp_ports(layer.family());
        out.push(block("Блокировать всё до запуска BFE", layer, vec![]));
        out.push(permit("Loopback", layer, vec![Cond::Loopback]));
        out.push(permit(
            "DHCP",
            layer,
            vec![
                Cond::Protocol(PROTO_UDP),
                Cond::LocalPort(client),
                Cond::RemotePort(server),
            ],
        ));
    }
    out
}

/// Отрезать сеть выбранным программам (кроме loopback).
pub fn program_block(paths: &[String]) -> Vec<FilterSpec> {
    let mut out = Vec::new();
    for layer in Layer::ALE {
        for p in paths {
            out.push(block(
                &format!("Программа {p}"),
                layer,
                vec![Cond::App(p.clone())],
            ));
        }
    }
    out
}

/// Адрес удалённой стороны разрешён исключениями блокировки (для разрыва TCP).
pub fn remote_is_exempt(cfg: &Config, remote: IpAddr) -> bool {
    if remote.is_loopback() {
        return true;
    }
    if cfg
        .block
        .vpn_server_endpoints
        .iter()
        .filter_map(|e| e.parse::<std::net::SocketAddr>().ok())
        .any(|e| e.ip() == remote)
    {
        return true;
    }
    if cfg.block.allow_lan {
        let nets: &[&str] = match Family::of(&remote) {
            Family::V4 => &LAN_V4,
            Family::V6 => &LAN_V6,
        };
        return nets
            .iter()
            .any(|n| n.parse::<IpNet>().is_ok_and(|n| n.contains(&remote)));
    }
    false
}

/// Ключ фильтра: база + номер набора + порядковый номер.
pub fn filter_key(set: FilterSet, index: u16) -> u128 {
    FILTER_KEY_BASE | ((set as u128) << 16) | index as u128
}

pub const FILTER_KEY_BASE: u128 = 0x8f3c_2a10_6b5e_4d7a_9c21_0000_0000_0000;
pub const PROVIDER_KEY: u128 = 0x8f3c_2a10_6b5e_4d7a_9c21_4e75_6767_6574;
pub const SUBLAYER_KEY: u128 = 0x8f3c_2a10_6b5e_4d7a_9c21_4e75_6767_6575;
/// Наибольшее число фильтров в наборе.
pub const MAX_FILTERS_PER_SET: usize = 1024;

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        let mut c = Config::default();
        c.block.vpn_server_endpoints =
            vec!["203.0.113.10:51820".into(), "[2001:db8::1]:443".into()];
        c
    }

    fn ctx() -> Context {
        Context {
            self_exe: r"C:\Program Files\NuggetKillswitch\nugget-svc.exe".into(),
            radmin_luid: Some(42),
        }
    }

    fn count(specs: &[FilterSpec], layer: Layer, v: Verdict) -> usize {
        specs
            .iter()
            .filter(|s| s.layer == layer && s.verdict == v)
            .count()
    }

    #[test]
    fn every_ale_layer_blocks_and_permits_service_and_vpn() {
        let c = cfg();
        let specs = network_block(&c, &ctx(), true);
        for layer in Layer::ALE {
            assert_eq!(count(&specs, layer, Verdict::Block), 1, "{layer:?}");
            let apps: Vec<_> = specs
                .iter()
                .filter(|s| s.layer == layer)
                .flat_map(|s| s.conds.iter())
                .filter_map(|c| match c {
                    Cond::App(a) => Some(a.as_str()),
                    _ => None,
                })
                .collect();
            assert!(apps.contains(&r"C:\Program Files\NuggetKillswitch\nugget-svc.exe"));
            assert!(apps.contains(&r"C:\Program Files\AmneziaVPN\AmneziaVPN-service.exe"));
        }
        for layer in Layer::FORWARD {
            assert_eq!(count(&specs, layer, Verdict::Block), 1);
            assert_eq!(count(&specs, layer, Verdict::Permit), 0);
        }
        assert!(
            specs
                .iter()
                .all(|s| s.verdict == Verdict::Block || s.weight > WEIGHT_BLOCK)
        );
    }

    #[test]
    fn endpoints_go_to_matching_family_only() {
        let specs = network_block(&cfg(), &ctx(), false);
        let ep = |layer| {
            specs
                .iter()
                .filter(|s| s.layer == layer && s.name.starts_with("Сервер VPN"))
                .count()
        };
        assert_eq!(ep(Layer::ConnectV4), 1);
        assert_eq!(ep(Layer::ConnectV6), 1);
        assert!(!specs.iter().any(|s| !s.layer.is_ale()), "без транзита");
    }

    #[test]
    fn optional_exceptions_follow_flags() {
        let mut c = cfg();
        c.block.allow_dns = false;
        let off = network_block(&c, &ctx(), false);
        assert!(
            !off.iter()
                .any(|s| s.name == "DNS" || s.name == "Локальная сеть" || s.name == "Radmin VPN")
        );
        c.block.allow_dns = true;
        c.block.allow_lan = true;
        c.block.allow_radmin = true;
        let on = network_block(&c, &ctx(), false);
        for name in ["DNS", "Локальная сеть", "Radmin VPN"] {
            assert_eq!(on.iter().filter(|s| s.name == name).count(), 4, "{name}");
        }
        // Radmin без найденного адаптера — без фильтра
        let none = network_block(
            &c,
            &Context {
                radmin_luid: None,
                ..ctx()
            },
            false,
        );
        assert!(!none.iter().any(|s| s.name == "Radmin VPN"));
    }

    #[test]
    fn duplicate_app_paths_collapsed() {
        let mut c = cfg();
        let svc = ctx().self_exe;
        c.block.vpn_client_paths.push(svc.to_uppercase());
        let specs = network_block(&c, &ctx(), false);
        let n = specs
            .iter()
            .filter(|s| s.layer == Layer::ConnectV4 && matches!(&s.conds[..], [Cond::App(_)]))
            .count();
        assert_eq!(n, 1 + Config::default().block.vpn_client_paths.len());
    }

    #[test]
    fn boot_block_has_no_app_conditions() {
        let specs = boot_block();
        assert_eq!(specs.len(), 12);
        assert!(
            specs
                .iter()
                .flat_map(|s| &s.conds)
                .all(|c| !matches!(c, Cond::App(_)))
        );
    }

    #[test]
    fn program_block_per_layer() {
        let specs = program_block(&[r"C:\a.exe".into(), r"C:\b.exe".into()]);
        assert_eq!(specs.len(), 8);
        assert!(specs.iter().all(|s| s.verdict == Verdict::Block));
    }

    #[test]
    fn exemptions_for_tcp_reset() {
        let mut c = cfg();
        assert!(remote_is_exempt(&c, "127.0.0.1".parse().unwrap()));
        assert!(remote_is_exempt(&c, "203.0.113.10".parse().unwrap()));
        assert!(!remote_is_exempt(&c, "192.168.1.5".parse().unwrap()));
        c.block.allow_lan = true;
        assert!(remote_is_exempt(&c, "192.168.1.5".parse().unwrap()));
        assert!(!remote_is_exempt(&c, "8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn keys_are_distinct_per_set() {
        assert_ne!(
            filter_key(FilterSet::Full, 0),
            filter_key(FilterSet::Strict, 0)
        );
        assert_ne!(
            filter_key(FilterSet::Full, 0),
            filter_key(FilterSet::Full, 1)
        );
        assert_eq!(filter_key(FilterSet::Programs, 5) & 0xFFFF, 5);
        const { assert!(MAX_FILTERS_PER_SET < 0xFFFF) };
    }
}
