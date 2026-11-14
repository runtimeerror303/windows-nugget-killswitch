//! Адреса: семейства, подсети CIDR, проверка публичности, разбор ответа сервиса проверки.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Максимальный размер ответа сервиса проверки IP (байт).
pub const MAX_RESPONSE_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(ip: &IpAddr) -> Family {
        match ip {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }

    pub fn max_prefix(self) -> u8 {
        match self {
            Family::V4 => 32,
            Family::V6 => 128,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Family::V4 => "IPv4",
            Family::V6 => "IPv6",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrError {
    Syntax(String),
    PrefixTooLong { prefix: u8, max: u8 },
}

impl fmt::Display for AddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddrError::Syntax(s) => write!(f, "некорректный адрес или подсеть: «{s}»"),
            AddrError::PrefixTooLong { prefix, max } => {
                write!(f, "длина префикса /{prefix} больше допустимой /{max}")
            }
        }
    }
}

impl std::error::Error for AddrError {}

/// Подсеть CIDR. Адрес хранится нормализованным (биты хоста обнулены).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, AddrError> {
        let max = Family::of(&addr).max_prefix();
        if prefix > max {
            return Err(AddrError::PrefixTooLong { prefix, max });
        }
        Ok(IpNet {
            addr: mask(addr, prefix),
            prefix,
        })
    }

    /// Подсеть из одного адреса (/32 или /128).
    pub fn host(addr: IpAddr) -> Self {
        IpNet {
            addr,
            prefix: Family::of(&addr).max_prefix(),
        }
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn family(&self) -> Family {
        Family::of(&self.addr)
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        Family::of(ip) == self.family() && mask(*ip, self.prefix) == self.addr
    }
}

fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let m = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
        }
    }
}

impl FromStr for IpNet {
    type Err = AddrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let syntax = || AddrError::Syntax(s.to_owned());
        match s.split_once('/') {
            None => s.parse::<IpAddr>().map(IpNet::host).map_err(|_| syntax()),
            Some((a, p)) => {
                let addr = a.parse::<IpAddr>().map_err(|_| syntax())?;
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(syntax());
                }
                let prefix = p.parse::<u8>().map_err(|_| syntax())?;
                IpNet::new(addr, prefix)
            }
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Serialize for IpNet {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for IpNet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Адрес может быть внешним адресом компьютера в интернете.
///
/// Частные, служебные, документационные и групповые адреса отвергаются:
/// такой ответ сервиса проверки означает ошибку или подмену, а не смену IP.
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_unspecified()
                || a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_broadcast()
                || a.is_documentation()
                || a.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 (CGNAT)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 198 && (o[1] & 0xFE) == 18)) // 198.18.0.0/15
        }
        IpAddr::V6(a) => {
            let bits = u128::from(*a);
            let global_unicast = (bits >> 125) == 0b001; // 2000::/3
            let documentation = (bits >> 96) == 0x2001_0db8; // 2001:db8::/32
            global_unicast && !documentation
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseError {
    TooLong(usize),
    NotUtf8,
    NotAnAddress,
    WrongFamily { expected: Family, got: Family },
    NotPublic(IpAddr),
}

impl fmt::Display for ResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResponseError::TooLong(n) => write!(f, "ответ слишком длинный ({n} байт)"),
            ResponseError::NotUtf8 => f.write_str("ответ не является текстом"),
            ResponseError::NotAnAddress => f.write_str("ответ не является IP-адресом"),
            ResponseError::WrongFamily { expected, got } => {
                write!(f, "ожидался адрес {expected}, получен {got}")
            }
            ResponseError::NotPublic(ip) => write!(f, "адрес {ip} не является публичным"),
        }
    }
}

impl std::error::Error for ResponseError {}

/// Строгий разбор ответа сервиса проверки: голый IP-литерал нужного семейства.
pub fn parse_ip_response(body: &[u8], expected: Family) -> Result<IpAddr, ResponseError> {
    if body.len() > MAX_RESPONSE_LEN {
        return Err(ResponseError::TooLong(body.len()));
    }
    let text = std::str::from_utf8(body).map_err(|_| ResponseError::NotUtf8)?;
    let ip: IpAddr = text
        .trim_matches(|c: char| c.is_ascii_whitespace())
        .parse()
        .map_err(|_| ResponseError::NotAnAddress)?;
    let got = Family::of(&ip);
    if got != expected {
        return Err(ResponseError::WrongFamily { expected, got });
    }
    if !is_public(&ip) {
        return Err(ResponseError::NotPublic(ip));
    }
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_is_normalized_and_contains() {
        let n: IpNet = "198.51.100.77/24".parse().unwrap();
        assert_eq!(n.to_string(), "198.51.100.0/24");
        assert!(n.contains(&ip("198.51.100.1")));
        assert!(!n.contains(&ip("198.51.101.1")));
        assert!(!n.contains(&ip("2001:db8::1")));
    }

    #[test]
    fn bare_address_is_host_net() {
        let n: IpNet = "203.0.113.5".parse().unwrap();
        assert_eq!(n.prefix(), 32);
        assert!(n.contains(&ip("203.0.113.5")));
        assert!(!n.contains(&ip("203.0.113.6")));
    }

    #[test]
    fn ipv6_prefix_64_survives_privacy_rotation() {
        let n: IpNet = "2a01:4f8:1:2:aaaa:bbbb:cccc:dddd/64".parse().unwrap();
        assert!(n.contains(&ip("2a01:4f8:1:2::1234")));
        assert!(!n.contains(&ip("2a01:4f8:1:3::1234")));
    }

    #[test]
    fn zero_prefix_matches_whole_family() {
        let n: IpNet = "0.0.0.0/0".parse().unwrap();
        assert!(n.contains(&ip("8.8.8.8")));
        assert!(!n.contains(&ip("2606:4700::1111")));
    }

    #[test]
    fn invalid_cidr_rejected() {
        assert!(matches!(
            "1.2.3.4/33".parse::<IpNet>(),
            Err(AddrError::PrefixTooLong { .. })
        ));
        for bad in ["1.2.3.4/", "1.2.3.4/+8", "1.2.3/8", "host/8", ""] {
            assert!(bad.parse::<IpNet>().is_err(), "{bad}");
        }
    }

    #[test]
    fn serde_as_string() {
        let n: IpNet = "2001:db8::/32".parse().unwrap();
        let json = serde_json::to_string(&n).unwrap();
        assert_eq!(json, "\"2001:db8::/32\"");
        assert_eq!(serde_json::from_str::<IpNet>(&json).unwrap(), n);
    }

    #[test]
    fn public_classification() {
        for p in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2a00:1450::1"] {
            assert!(is_public(&ip(p)), "{p}");
        }
        for np in [
            "10.8.1.1",
            "192.168.1.1",
            "172.16.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "203.0.113.1",
            "::1",
            "fe80::1",
            "fd58:baa6:dead::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_public(&ip(np)), "{np}");
        }
    }

    #[test]
    fn response_parsing() {
        assert_eq!(
            parse_ip_response(b"8.8.8.8\n", Family::V4),
            Ok(ip("8.8.8.8"))
        );
        assert_eq!(
            parse_ip_response(b"  2606:4700::1111\r\n", Family::V6),
            Ok(ip("2606:4700::1111"))
        );
        assert_eq!(
            parse_ip_response(b"<html>login</html>", Family::V4),
            Err(ResponseError::NotAnAddress)
        );
        assert_eq!(
            parse_ip_response(b"2606:4700::1111", Family::V4),
            Err(ResponseError::WrongFamily {
                expected: Family::V4,
                got: Family::V6
            })
        );
        assert_eq!(
            parse_ip_response(b"192.168.0.1", Family::V4),
            Err(ResponseError::NotPublic(ip("192.168.0.1")))
        );
        assert!(matches!(
            parse_ip_response(&[b'1'; 65], Family::V4),
            Err(ResponseError::TooLong(65))
        ));
        assert_eq!(
            parse_ip_response(&[0xff, 0xfe], Family::V4),
            Err(ResponseError::NotUtf8)
        );
    }
}
