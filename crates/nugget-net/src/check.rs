//! Чистая логика проверки: без WinAPI, покрыта тестами.

use nugget_core::addr::Family;
use nugget_core::config::Config;
use nugget_core::machine::CheckObservation;
use nugget_core::policy::{FailureKind, FamilyMode, Observation};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Разбор `https://host[:port][/path]`. Логин, фрагмент и не-HTTPS не допускаются.
pub fn parse_https_url(s: &str) -> Result<HttpsUrl, String> {
    let rest = s
        .strip_prefix("https://")
        .ok_or_else(|| format!("«{s}»: нужен https://"))?;
    if rest.contains(['@', '#', ' ']) {
        return Err(format!("«{s}»: недопустимые символы"));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        // IPv6-литерал в скобках без порта: [::1]
        _ if authority.starts_with('[') && authority.ends_with(']') => (authority, 443),
        Some((h, p)) => {
            let port = p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("«{s}»: некорректный порт"))?;
            (h, port)
        }
        None => (authority, 443),
    };
    if host.is_empty() {
        return Err(format!("«{s}»: нет имени хоста"));
    }
    Ok(HttpsUrl {
        host: host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned(),
        port,
        path: path.to_owned(),
    })
}

fn sources(cfg: &Config, family: Family) -> &[String] {
    match family {
        Family::V4 => &cfg.check.sources_v4,
        Family::V6 => &cfg.check.sources_v6,
    }
}

/// Одна проверка обоих семейств. `fetch(url, family)` выполняет один запрос.
///
/// - «контролировать»: источники перебираются по порядку до первого ответа;
///   нарушение подтверждается другим источником (кворум);
/// - «должен быть недоступен»: спрашивается только первый источник — при отсутствии
///   IPv6 перебор всех источников дал бы несколько тайм-аутов на каждую проверку;
/// - «игнорировать»: запросов нет.
pub fn run_check(
    cfg: &Config,
    mut fetch: impl FnMut(&str, Family) -> Observation,
) -> CheckObservation {
    let mut one = |family: Family| -> Observation {
        let policy = cfg.policy(family);
        let list = sources(cfg, family);
        let quorum = cfg.check.quorum;
        match policy.mode {
            FamilyMode::Ignore => Observation::failed(FailureKind::NotChecked),
            FamilyMode::MustBeUnavailable => {
                let Some(src) = list.first() else {
                    return Observation::failed(FailureKind::NotChecked);
                };
                let first = fetch(src, family);
                let second = if policy.needs_confirmation(family, &first, quorum) {
                    list.get(1).map(|s| fetch(s, family))
                } else {
                    None
                };
                policy.resolve(family, first, second)
            }
            FamilyMode::Monitor => {
                let mut first = Observation::failed(FailureKind::NotChecked);
                let mut used = None;
                for (i, s) in list.iter().enumerate() {
                    first = fetch(s, family);
                    if first.addr().is_some() {
                        used = Some(i);
                        break;
                    }
                }
                let second = if policy.needs_confirmation(family, &first, quorum) {
                    let mut second = None;
                    for (i, s) in list.iter().enumerate() {
                        if Some(i) == used {
                            continue;
                        }
                        let o = fetch(s, family);
                        let seen = o.addr().is_some();
                        second = Some(o);
                        if seen {
                            break;
                        }
                    }
                    second
                } else {
                    None
                };
                policy.resolve(family, first, second)
            }
        }
    };
    CheckObservation {
        v4: one(Family::V4),
        v6: one(Family::V6),
    }
}

/// Какая из наблюдаемых служб VPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    Tunnel,
    Client,
}

/// Состояние службы VPN (только состояние и код выхода).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceSignal {
    Running,
    Stopped {
        exit_code: u32,
        specific: u32,
    },
    /// Служба не установлена или удалена.
    Missing,
}

/// Куда ведёт маршрут по умолчанию для семейства.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteVia {
    Tunnel,
    Other(u32),
    NoRoute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelAdapter {
    pub name: String,
    pub if_index: u32,
    pub ipv6_if_index: u32,
    pub up: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteReport {
    pub adapter: Option<TunnelAdapter>,
    pub v4: RouteVia,
    pub v6: RouteVia,
}

impl RouteReport {
    /// Трафик идёт мимо поднятого туннеля. IPv6 учитывается, только если
    /// семейство не игнорируется политикой.
    pub fn bypasses_tunnel(&self, check_v6: bool) -> bool {
        let up = self.adapter.as_ref().is_some_and(|a| a.up);
        up && (matches!(self.v4, RouteVia::Other(_))
            || (check_v6 && matches!(self.v6, RouteVia::Other(_))))
    }
}

/// Сопоставление интерфейса маршрута с адаптером туннеля.
pub fn classify(
    adapter: Option<&TunnelAdapter>,
    family: Family,
    route_if: Option<u32>,
) -> RouteVia {
    match route_if {
        None => RouteVia::NoRoute,
        Some(i) => {
            let tunnel_if = adapter.map(|a| match family {
                Family::V4 => a.if_index,
                Family::V6 => a.ipv6_if_index,
            });
            if tunnel_if == Some(i) && i != 0 {
                RouteVia::Tunnel
            } else {
                RouteVia::Other(i)
            }
        }
    }
}

/// Подходит ли адаптер под шаблон (подстрока имени или описания без учёта регистра).
pub fn adapter_matches(pattern: &str, friendly_name: &str, description: &str) -> bool {
    let p = pattern.to_lowercase();
    !p.is_empty()
        && (friendly_name.to_lowercase().contains(&p) || description.to_lowercase().contains(&p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::IpAddr;

    #[test]
    fn url_parsing() {
        assert_eq!(
            parse_https_url("https://api4.ipify.org").unwrap(),
            HttpsUrl {
                host: "api4.ipify.org".into(),
                port: 443,
                path: "/".into()
            }
        );
        assert_eq!(
            parse_https_url("https://example.org:8443/ip?f=text").unwrap(),
            HttpsUrl {
                host: "example.org".into(),
                port: 8443,
                path: "/ip?f=text".into()
            }
        );
        assert_eq!(
            parse_https_url("https://[2001:db8::1]/").unwrap().host,
            "2001:db8::1"
        );
        for bad in [
            "http://a.b",
            "https://",
            "https://user@a.b",
            "https://a.b:0",
            "https://a.b:99999",
            "ftp://a",
        ] {
            assert!(parse_https_url(bad).is_err(), "{bad}");
        }
    }

    fn cfg_v4(entries: &[&str]) -> Config {
        let mut c = Config::default();
        c.ipv4.entries = entries.iter().map(|e| e.parse().unwrap()).collect();
        c
    }

    type Calls = std::rc::Rc<std::cell::RefCell<Vec<String>>>;

    /// Подставной источник: url → результат; записывает порядок вызовов.
    fn fake(
        answers: &[(&str, Observation)],
    ) -> (impl FnMut(&str, Family) -> Observation + use<>, Calls) {
        let map: HashMap<String, Observation> = answers
            .iter()
            .map(|(u, o)| (u.to_string(), o.clone()))
            .collect();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let c2 = calls.clone();
        (
            move |url: &str, _f: Family| {
                c2.borrow_mut().push(url.to_owned());
                map.get(url)
                    .cloned()
                    .unwrap_or(Observation::failed(FailureKind::Network))
            },
            calls,
        )
    }

    fn seen(s: &str) -> Observation {
        Observation::seen(s.parse::<IpAddr>().unwrap())
    }

    const S1: &str = "https://api4.ipify.org";
    const S2: &str = "https://ipv4.icanhazip.com";
    const S3: &str = "https://v4.ident.me";

    #[test]
    fn allowed_address_needs_one_request() {
        let c = cfg_v4(&["198.51.100.0/24"]);
        let (f, calls) = fake(&[(S1, seen("198.51.100.7"))]);
        let obs = run_check(&c, f);
        assert_eq!(obs.v4, seen("198.51.100.7"));
        assert_eq!(obs.v6, Observation::failed(FailureKind::NotChecked));
        assert_eq!(*calls.borrow(), vec![S1]);
    }

    #[test]
    fn failover_to_next_source() {
        let c = cfg_v4(&["198.51.100.0/24"]);
        let (f, calls) = fake(&[(S2, seen("198.51.100.7"))]);
        assert_eq!(run_check(&c, f).v4, seen("198.51.100.7"));
        assert_eq!(*calls.borrow(), vec![S1, S2]);
    }

    #[test]
    fn all_sources_failed() {
        let c = cfg_v4(&["198.51.100.0/24"]);
        let (f, calls) = fake(&[]);
        assert_eq!(
            run_check(&c, f).v4,
            Observation::failed(FailureKind::Network)
        );
        assert_eq!(calls.borrow().len(), 3);
    }

    #[test]
    fn violation_confirmed_by_other_source() {
        let c = cfg_v4(&["198.51.100.0/24"]);
        let (f, calls) = fake(&[(S1, seen("8.8.8.8")), (S2, seen("8.8.8.8"))]);
        assert_eq!(run_check(&c, f).v4, seen("8.8.8.8"));
        assert_eq!(*calls.borrow(), vec![S1, S2]);
    }

    #[test]
    fn violation_disputed() {
        let c = cfg_v4(&["198.51.100.0/24"]);
        let (f, _) = fake(&[(S1, seen("8.8.8.8")), (S2, seen("198.51.100.7"))]);
        assert_eq!(
            run_check(&c, f).v4,
            Observation::failed(FailureKind::Disputed)
        );
    }

    #[test]
    fn confirmation_skips_used_source_and_fails_over() {
        let c = cfg_v4(&["198.51.100.0/24"]);
        // первый ответил S2 (S1 упал); подтверждение: S1 снова упал, S3 подтвердил
        let (f, calls) = fake(&[(S2, seen("8.8.8.8")), (S3, seen("8.8.4.4"))]);
        assert_eq!(run_check(&c, f).v4, seen("8.8.8.8"));
        assert_eq!(*calls.borrow(), vec![S1, S2, S1, S3]);
    }

    #[test]
    fn quorum_one_needs_no_confirmation() {
        let mut c = cfg_v4(&["198.51.100.0/24"]);
        c.check.quorum = 1;
        let (f, calls) = fake(&[(S1, seen("8.8.8.8"))]);
        assert_eq!(run_check(&c, f).v4, seen("8.8.8.8"));
        assert_eq!(calls.borrow().len(), 1);
    }

    #[test]
    fn must_be_unavailable_asks_only_first_source_on_failure() {
        let mut c = cfg_v4(&["198.51.100.0/24"]);
        c.ipv6.mode = FamilyMode::MustBeUnavailable;
        let (f, calls) = fake(&[(S1, seen("198.51.100.7"))]);
        let obs = run_check(&c, f);
        assert_eq!(obs.v6, Observation::failed(FailureKind::Network));
        let v6_calls: Vec<_> = calls
            .borrow()
            .iter()
            .filter(|u| u.contains("6"))
            .cloned()
            .collect();
        assert_eq!(v6_calls, vec!["https://api6.ipify.org".to_string()]);
    }

    #[test]
    fn must_be_unavailable_confirms_presence() {
        let mut c = cfg_v4(&["198.51.100.0/24"]);
        c.ipv6.mode = FamilyMode::MustBeUnavailable;
        let (f, _) = fake(&[
            (S1, seen("198.51.100.7")),
            ("https://api6.ipify.org", seen("2a01:4f8::1")),
            ("https://ipv6.icanhazip.com", seen("2a01:4f8::1")),
        ]);
        assert_eq!(run_check(&c, f).v6, seen("2a01:4f8::1"));
    }

    fn adapter() -> TunnelAdapter {
        TunnelAdapter {
            name: "AmneziaVPN".into(),
            if_index: 60,
            ipv6_if_index: 60,
            up: true,
        }
    }

    #[test]
    fn route_classification_and_bypass() {
        let a = adapter();
        assert_eq!(classify(Some(&a), Family::V4, Some(60)), RouteVia::Tunnel);
        assert_eq!(
            classify(Some(&a), Family::V4, Some(16)),
            RouteVia::Other(16)
        );
        assert_eq!(classify(None, Family::V4, Some(16)), RouteVia::Other(16));
        assert_eq!(classify(Some(&a), Family::V6, None), RouteVia::NoRoute);

        let mut r = RouteReport {
            adapter: Some(a.clone()),
            v4: RouteVia::Tunnel,
            v6: RouteVia::NoRoute,
        };
        assert!(!r.bypasses_tunnel(true));
        r.v6 = RouteVia::Other(16);
        assert!(r.bypasses_tunnel(true), "утечка IPv6 мимо туннеля");
        assert!(!r.bypasses_tunnel(false), "IPv6 игнорируется политикой");
        r.v4 = RouteVia::Other(16);
        assert!(r.bypasses_tunnel(false));
        // туннель не поднят — это не «обход», а отключённый VPN (решает машина состояний)
        r.adapter = Some(TunnelAdapter { up: false, ..a });
        assert!(!r.bypasses_tunnel(true));
        r.adapter = None;
        assert!(!r.bypasses_tunnel(true));
    }

    #[test]
    fn adapter_matching() {
        assert!(adapter_matches(
            "AmneziaVPN",
            "AmneziaVPN",
            "WireGuard Tunnel"
        ));
        assert!(adapter_matches("amnezia", "AmneziaVPN", ""));
        assert!(adapter_matches("wireguard", "x", "WireGuard Tunnel"));
        assert!(!adapter_matches("Radmin", "AmneziaVPN", "WireGuard Tunnel"));
        assert!(!adapter_matches("", "AmneziaVPN", ""));
    }
}
