//! Политика адресов для семейства IPv4/IPv6 и оценка результатов проверки.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::addr::{Family, IpNet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FamilyMode {
    /// Адрес проверяется по списку.
    #[default]
    Monitor,
    /// Семейство не проверяется.
    Ignore,
    /// Любой успешно полученный адрес семейства — нарушение (утечка IPv6 мимо VPN).
    MustBeUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    /// Адрес обязан входить в одну из подсетей списка.
    #[default]
    Allow,
    /// Адрес не должен входить ни в одну подсеть списка (например, реальный IP провайдера).
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FamilyPolicy {
    pub mode: FamilyMode,
    pub list_kind: ListKind,
    pub entries: Vec<IpNet>,
    /// Длина префикса при «Принять текущий IP». По умолчанию /32 для IPv4 и /64 для IPv6.
    pub accept_prefix: Option<u8>,
}

/// Результат одного источника (или итог после кворума) для одного семейства.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Observation {
    Seen { addr: IpAddr },
    Failed { kind: FailureKind },
}

impl Observation {
    pub fn seen(addr: IpAddr) -> Self {
        Observation::Seen { addr }
    }

    pub fn failed(kind: FailureKind) -> Self {
        Observation::Failed { kind }
    }

    pub fn addr(&self) -> Option<IpAddr> {
        match self {
            Observation::Seen { addr } => Some(*addr),
            Observation::Failed { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    Timeout,
    Network,
    Tls,
    Http,
    InvalidResponse,
    /// Источники разошлись: первый показал нарушение, второй его не подтвердил.
    Disputed,
    /// Проверка этого семейства не выполнялась.
    NotChecked,
}

/// Причина срабатывания. Сохраняется в состоянии и журнале.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerReason {
    AddressNotAllowed {
        family: Family,
        addr: IpAddr,
    },
    AddressDenied {
        family: Family,
        addr: IpAddr,
        entry: IpNet,
    },
    FamilyMustBeUnavailable {
        family: Family,
        addr: IpAddr,
    },
    RouteBypass,
    TunnelCrashed,
    ClientServiceCrashed,
    /// Файл состояния повреждён: безопаснее считать, что срабатывание было.
    StateCorrupt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Violation(TriggerReason),
    Unknown(FailureKind),
    NotApplicable,
}

impl FamilyPolicy {
    pub fn accept_prefix_for(&self, family: Family) -> u8 {
        self.accept_prefix.unwrap_or(match family {
            Family::V4 => 32,
            Family::V6 => 64,
        })
    }

    /// Политика достаточна для взвода защиты.
    pub fn is_configured(&self) -> bool {
        match self.mode {
            FamilyMode::Ignore | FamilyMode::MustBeUnavailable => true,
            FamilyMode::Monitor => !self.entries.is_empty(),
        }
    }

    pub fn evaluate(&self, family: Family, obs: &Observation) -> Verdict {
        match (self.mode, obs) {
            (FamilyMode::Ignore, _) => Verdict::NotApplicable,
            (FamilyMode::MustBeUnavailable, Observation::Seen { addr }) => {
                Verdict::Violation(TriggerReason::FamilyMustBeUnavailable {
                    family,
                    addr: *addr,
                })
            }
            (FamilyMode::MustBeUnavailable, Observation::Failed { .. }) => Verdict::Ok,
            (FamilyMode::Monitor, Observation::Failed { kind }) => Verdict::Unknown(*kind),
            (FamilyMode::Monitor, Observation::Seen { addr }) => {
                if Family::of(addr) != family {
                    return Verdict::Unknown(FailureKind::InvalidResponse);
                }
                let hit = self.entries.iter().find(|n| n.contains(addr));
                match (self.list_kind, hit) {
                    (ListKind::Allow, Some(_)) => Verdict::Ok,
                    (ListKind::Allow, None) => {
                        Verdict::Violation(TriggerReason::AddressNotAllowed {
                            family,
                            addr: *addr,
                        })
                    }
                    (ListKind::Deny, None) => Verdict::Ok,
                    (ListKind::Deny, Some(entry)) => {
                        Verdict::Violation(TriggerReason::AddressDenied {
                            family,
                            addr: *addr,
                            entry: *entry,
                        })
                    }
                }
            }
        }
    }

    /// Нужен ли запрос ко второму источнику перед тем, как считать результат нарушением.
    pub fn needs_confirmation(&self, family: Family, first: &Observation, quorum: u8) -> bool {
        quorum >= 2 && matches!(self.evaluate(family, first), Verdict::Violation(_))
    }

    /// Итог кворума: нарушение засчитывается, только если второй источник тоже его показал.
    pub fn resolve(
        &self,
        family: Family,
        first: Observation,
        second: Option<Observation>,
    ) -> Observation {
        let Some(second) = second else {
            return first;
        };
        let first_violates = matches!(self.evaluate(family, &first), Verdict::Violation(_));
        if !first_violates {
            return first;
        }
        match self.evaluate(family, &second) {
            Verdict::Violation(_) => first,
            _ => Observation::failed(FailureKind::Disputed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn seen(s: &str) -> Observation {
        Observation::seen(s.parse().unwrap())
    }

    fn allow(entries: &[&str]) -> FamilyPolicy {
        FamilyPolicy {
            entries: entries.iter().map(|e| net(e)).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn allow_list() {
        let p = allow(&["198.51.100.0/24"]);
        assert_eq!(p.evaluate(Family::V4, &seen("198.51.100.9")), Verdict::Ok);
        assert!(matches!(
            p.evaluate(Family::V4, &seen("8.8.8.8")),
            Verdict::Violation(TriggerReason::AddressNotAllowed { .. })
        ));
    }

    #[test]
    fn deny_list() {
        let p = FamilyPolicy {
            list_kind: ListKind::Deny,
            ..allow(&["8.8.8.0/24"])
        };
        assert_eq!(p.evaluate(Family::V4, &seen("198.51.100.9")), Verdict::Ok);
        assert!(matches!(
            p.evaluate(Family::V4, &seen("8.8.8.8")),
            Verdict::Violation(TriggerReason::AddressDenied { .. })
        ));
    }

    #[test]
    fn failure_is_unknown_not_violation() {
        let p = allow(&["198.51.100.0/24"]);
        assert_eq!(
            p.evaluate(Family::V4, &Observation::failed(FailureKind::Timeout)),
            Verdict::Unknown(FailureKind::Timeout)
        );
    }

    #[test]
    fn must_be_unavailable() {
        let p = FamilyPolicy {
            mode: FamilyMode::MustBeUnavailable,
            ..Default::default()
        };
        assert!(p.is_configured());
        assert_eq!(
            p.evaluate(Family::V6, &Observation::failed(FailureKind::Network)),
            Verdict::Ok
        );
        assert!(matches!(
            p.evaluate(Family::V6, &seen("2606:4700::1111")),
            Verdict::Violation(TriggerReason::FamilyMustBeUnavailable { .. })
        ));
    }

    #[test]
    fn ignore_and_configured() {
        let p = FamilyPolicy {
            mode: FamilyMode::Ignore,
            ..Default::default()
        };
        assert_eq!(
            p.evaluate(Family::V6, &seen("2606:4700::1")),
            Verdict::NotApplicable
        );
        assert!(!FamilyPolicy::default().is_configured());
        assert!(allow(&["1.1.1.1"]).is_configured());
    }

    #[test]
    fn wrong_family_is_unknown() {
        let p = allow(&["198.51.100.0/24"]);
        assert_eq!(
            p.evaluate(Family::V4, &seen("2606:4700::1")),
            Verdict::Unknown(FailureKind::InvalidResponse)
        );
    }

    #[test]
    fn quorum_resolution() {
        let p = allow(&["198.51.100.0/24"]);
        let bad = seen("8.8.8.8");
        assert!(p.needs_confirmation(Family::V4, &bad, 2));
        assert!(!p.needs_confirmation(Family::V4, &bad, 1));
        assert!(!p.needs_confirmation(Family::V4, &seen("198.51.100.1"), 2));

        // подтверждено вторым источником
        assert_eq!(
            p.resolve(Family::V4, bad.clone(), Some(seen("8.8.4.4"))),
            bad
        );
        // второй источник показал разрешённый адрес
        assert_eq!(
            p.resolve(Family::V4, bad.clone(), Some(seen("198.51.100.1"))),
            Observation::failed(FailureKind::Disputed)
        );
        // второй источник недоступен
        assert_eq!(
            p.resolve(
                Family::V4,
                bad.clone(),
                Some(Observation::failed(FailureKind::Timeout))
            ),
            Observation::failed(FailureKind::Disputed)
        );
        // без второго источника — как есть
        assert_eq!(p.resolve(Family::V4, bad.clone(), None), bad);
    }

    #[test]
    fn accept_prefix_defaults() {
        let p = FamilyPolicy::default();
        assert_eq!(p.accept_prefix_for(Family::V4), 32);
        assert_eq!(p.accept_prefix_for(Family::V6), 64);
    }
}
