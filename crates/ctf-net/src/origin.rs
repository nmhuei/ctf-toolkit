use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ctf_core::error::{CtfError, CtfResult};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OriginKey {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
}

impl OriginKey {
    pub fn from_url(url: &Url) -> CtfResult<Self> {
        let scheme = match url.scheme() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            other => {
                return Err(CtfError::validation(
                    "url",
                    format!("unsupported URL scheme '{other}'; expected http or https"),
                ));
            }
        };

        let host = match url.host() {
            Some(Host::Domain(domain)) => {
                let normalized = domain.trim_end_matches('.').to_ascii_lowercase();
                if normalized.is_empty() {
                    return Err(CtfError::validation("url", "URL host is empty"));
                }
                normalized
            }
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => {
                return Err(CtfError::validation("url", "URL is missing a host"));
            }
        };

        let port = url.port_or_known_default().unwrap_or(scheme.default_port());

        Ok(Self { scheme, host, port })
    }

    pub const fn is_downgrade_to(&self, next: &Self) -> bool {
        matches!(self.scheme, Scheme::Https) && matches!(next.scheme, Scheme::Http)
    }

    pub fn is_same_origin(&self, other: &Self) -> bool {
        self == other
    }
}

impl fmt::Display for OriginKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let needs_brackets = self.host.contains(':');
        if needs_brackets {
            write!(f, "{}://[{}]", self.scheme, self.host)?;
        } else {
            write!(f, "{}://{}", self.scheme, self.host)?;
        }
        if self.port != self.scheme.default_port() {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

pub fn normalize_origin(url: &Url) -> CtfResult<OriginKey> {
    OriginKey::from_url(url)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpClass {
    Public,
    PrivateOrLocal,
    CloudMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SsrfPolicy {
    #[default]
    StrictPublicOnly,
    AllowPrivateOrigin {
        allow_private_redirects: bool,
    },
}

impl SsrfPolicy {
    pub const fn allows_ip(self, class: IpClass, is_redirect: bool) -> bool {
        match class {
            IpClass::CloudMetadata => false,
            IpClass::Public => true,
            IpClass::PrivateOrLocal => match self {
                Self::StrictPublicOnly => false,
                Self::AllowPrivateOrigin {
                    allow_private_redirects,
                } => !is_redirect || allow_private_redirects,
            },
        }
    }

    pub const fn for_redirect(self) -> Self {
        match self {
            Self::StrictPublicOnly => Self::StrictPublicOnly,
            Self::AllowPrivateOrigin {
                allow_private_redirects: true,
            } => Self::AllowPrivateOrigin {
                allow_private_redirects: true,
            },
            Self::AllowPrivateOrigin {
                allow_private_redirects: false,
            } => Self::StrictPublicOnly,
        }
    }
}

pub const fn classify_ipv4(ip: Ipv4Addr) -> IpClass {
    let [a, b, c, d] = ip.octets();

    if (a == 169 && b == 254 && c == 169 && d == 254)
        || (a == 169 && b == 254 && c == 170 && (d == 2 || d == 23))
        || (a == 100 && b == 100 && c == 100 && d == 200)
        || (a == 168 && b == 63 && c == 129 && d == 16)
        || (a == 192 && b == 0 && c == 0 && d == 192)
    {
        return IpClass::CloudMetadata;
    }

    if a == 0
        || a == 10
        || (a == 100 && b >= 64 && b <= 127)
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && b >= 16 && b <= 31)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
    {
        return IpClass::PrivateOrLocal;
    }

    IpClass::Public
}

const fn ipv4_from_u16_pair(hi: u16, lo: u16) -> Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

const fn classify_embedded_ipv4(embedded: Ipv4Addr) -> IpClass {
    match classify_ipv4(embedded) {
        IpClass::CloudMetadata => IpClass::CloudMetadata,
        IpClass::PrivateOrLocal | IpClass::Public => IpClass::PrivateOrLocal,
    }
}

pub const fn classify_ipv6(ip: Ipv6Addr) -> IpClass {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = ip.segments();

    if s0 == 0xfd00
        && s1 == 0x0ec2
        && s2 == 0
        && s3 == 0
        && s4 == 0
        && s5 == 0
        && s6 == 0
        && (s7 == 0x0254 || s7 == 0x0023)
    {
        return IpClass::CloudMetadata;
    }

    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0xffff {
        return classify_embedded_ipv4(ipv4_from_u16_pair(s6, s7));
    }

    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0xffff && s5 == 0 {
        return classify_embedded_ipv4(ipv4_from_u16_pair(s6, s7));
    }

    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        if s6 == 0 && (s7 == 0 || s7 == 1) {
            return IpClass::PrivateOrLocal;
        }
        return classify_embedded_ipv4(ipv4_from_u16_pair(s6, s7));
    }

    if s0 == 0x0064 && s1 == 0xff9b && s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0 {
        return classify_embedded_ipv4(ipv4_from_u16_pair(s6, s7));
    }

    if s0 == 0x0064 && s1 == 0xff9b && s2 == 0x0001 {
        let e96 = ipv4_from_u16_pair(s6, s7);
        let e48 = ipv4_from_u16_pair(s3, s4);
        let e48_rfc6052 = ipv4_from_u16_pair(s3, ((s4 & 0xff) << 8) | (s5 >> 8));
        let e64 = ipv4_from_u16_pair((s4 << 8) | (s5 >> 8), (s5 << 8) | (s6 >> 8));
        let e56 = ipv4_from_u16_pair(((s3 & 0xff) << 8) | (s4 >> 8), (s4 << 8) | (s5 >> 8));
        let e56_rfc6052 = ipv4_from_u16_pair(((s3 & 0xff) << 8) | (s4 & 0xff), s5);
        if matches!(classify_ipv4(e96), IpClass::CloudMetadata)
            || matches!(classify_ipv4(e48), IpClass::CloudMetadata)
            || matches!(classify_ipv4(e48_rfc6052), IpClass::CloudMetadata)
            || matches!(classify_ipv4(e64), IpClass::CloudMetadata)
            || matches!(classify_ipv4(e56), IpClass::CloudMetadata)
            || matches!(classify_ipv4(e56_rfc6052), IpClass::CloudMetadata)
        {
            return IpClass::CloudMetadata;
        }
        return IpClass::PrivateOrLocal;
    }

    if s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0 {
        return IpClass::PrivateOrLocal;
    }

    if s0 == 0x2001 && s1 == 0x0000 {
        return classify_embedded_ipv4(ipv4_from_u16_pair(!s6, !s7));
    }

    if s0 == 0x2001 && s1 == 0x0002 && s2 == 0 {
        return IpClass::PrivateOrLocal;
    }

    if s0 == 0x2001 && s1 == 0x0db8 {
        return IpClass::PrivateOrLocal;
    }

    if s0 == 0x2002 {
        return classify_embedded_ipv4(ipv4_from_u16_pair(s1, s2));
    }

    if (s0 == 0x2001 && (s1 & 0xfe00) == 0)
        || (s0 == 0x3fff && (s1 & 0xf000) == 0)
        || s0 == 0x5f00
        || (s0 & 0xfe00) == 0xfc00
        || (s0 & 0xffc0) == 0xfe80
        || (s0 & 0xffc0) == 0xfec0
        || (s0 & 0xff00) == 0xff00
    {
        return IpClass::PrivateOrLocal;
    }

    if (s0 & 0xe000) != 0x2000 {
        return IpClass::PrivateOrLocal;
    }

    IpClass::Public
}

pub const fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => classify_ipv6(v6),
    }
}

pub fn validate_url_ip_literal(url: &Url, policy: SsrfPolicy) -> CtfResult<Option<IpClass>> {
    let origin = OriginKey::from_url(url)?;
    let ip = match url.host() {
        Some(Host::Ipv4(v4)) => IpAddr::V4(v4),
        Some(Host::Ipv6(v6)) => IpAddr::V6(v6),
        Some(Host::Domain(_)) => return Ok(None),
        None => {
            return Err(CtfError::validation("url", "URL is missing a host"));
        }
    };

    let class = classify_ip(ip);
    if !policy.allows_ip(class, false) {
        let reason = match class {
            IpClass::CloudMetadata => "cloud metadata address is unconditionally blocked",
            IpClass::PrivateOrLocal => "private or local address is blocked by SSRF policy",
            IpClass::Public => "address blocked by SSRF policy",
        };
        return Err(CtfError::ssrf_blocked(origin.host, reason));
    }

    Ok(Some(class))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_key_normalizes_scheme_host_and_ports() -> Result<(), Box<dyn std::error::Error>> {
        let u1 = Url::parse("HTTPS://CTF.Example.COM.:443/challenges")?;
        let u2 = Url::parse("https://ctf.example.com/api/v1")?;
        let o1 = OriginKey::from_url(&u1)?;
        let o2 = normalize_origin(&u2)?;
        assert_eq!(o1, o2);
        assert_eq!(o1.to_string(), "https://ctf.example.com");
        assert_eq!(o1.port, 443);

        let u3 = Url::parse("http://127.0.0.1:8000/a")?;
        let u4 = Url::parse("http://127.0.0.1:9000/a")?;
        let o3 = OriginKey::from_url(&u3)?;
        let o4 = OriginKey::from_url(&u4)?;
        assert_ne!(o3, o4);
        assert_eq!(o3.to_string(), "http://127.0.0.1:8000");

        let v6a = OriginKey::from_url(&Url::parse("http://[0:0:0:0:0:0:0:1]:8080/")?)?;
        let v6b = OriginKey::from_url(&Url::parse("http://[::1]:8080/")?)?;
        assert_eq!(v6a, v6b);
        assert_eq!(v6a.to_string(), "http://[::1]:8080");

        assert!(o1.is_downgrade_to(&o3));
        assert!(!o3.is_downgrade_to(&o1));
        assert!(OriginKey::from_url(&Url::parse("ftp://example.com/")?).is_err());
        Ok(())
    }

    #[test]
    fn ipv4_ssrf_classifications() {
        assert_eq!(classify_ipv4(Ipv4Addr::new(169, 254, 169, 254)), IpClass::CloudMetadata);
        assert_eq!(classify_ipv4(Ipv4Addr::new(169, 254, 170, 2)), IpClass::CloudMetadata);
        assert_eq!(classify_ipv4(Ipv4Addr::new(169, 254, 170, 23)), IpClass::CloudMetadata);
        assert_eq!(classify_ipv4(Ipv4Addr::new(100, 100, 100, 200)), IpClass::CloudMetadata);

        assert_eq!(classify_ipv4(Ipv4Addr::new(0, 0, 0, 0)), IpClass::PrivateOrLocal);
        assert_eq!(classify_ipv4(Ipv4Addr::new(10, 0, 0, 1)), IpClass::PrivateOrLocal);
        assert_eq!(classify_ipv4(Ipv4Addr::new(100, 64, 0, 1)), IpClass::PrivateOrLocal);
        assert_eq!(classify_ipv4(Ipv4Addr::new(100, 127, 255, 254)), IpClass::PrivateOrLocal);
        assert_eq!(classify_ipv4(Ipv4Addr::new(127, 0, 0, 1)), IpClass::PrivateOrLocal);
        assert_eq!(classify_ipv4(Ipv4Addr::new(169, 254, 1, 1)), IpClass::PrivateOrLocal);
        assert_eq!(classify_ipv4(Ipv4Addr::new(172, 16, 0, 1)), IpClass::PrivateOrLocal);
        assert_eq!(classify_ipv4(Ipv4Addr::new(172, 31, 255, 254)), IpClass::PrivateOrLocal);
        assert_eq!(classify_ipv4(Ipv4Addr::new(192, 168, 1, 1)), IpClass::PrivateOrLocal);
        assert_eq!(classify_ipv4(Ipv4Addr::new(224, 0, 0, 1)), IpClass::PrivateOrLocal);
        assert_eq!(classify_ipv4(Ipv4Addr::new(255, 255, 255, 255)), IpClass::PrivateOrLocal);

        assert_eq!(classify_ipv4(Ipv4Addr::new(1, 1, 1, 1)), IpClass::Public);
        assert_eq!(classify_ipv4(Ipv4Addr::new(8, 8, 8, 8)), IpClass::Public);
        assert_eq!(classify_ipv4(Ipv4Addr::new(100, 63, 255, 255)), IpClass::Public);
        assert_eq!(classify_ipv4(Ipv4Addr::new(100, 128, 0, 1)), IpClass::Public);
        assert_eq!(classify_ipv4(Ipv4Addr::new(172, 32, 0, 1)), IpClass::Public);
    }

    #[test]
    fn ipv6_ssrf_classifications() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(classify_ip("fd00:ec2::254".parse()?), IpClass::CloudMetadata);
        assert_eq!(classify_ip("::ffff:169.254.169.254".parse()?), IpClass::CloudMetadata);
        assert_eq!(classify_ip("64:ff9b::169.254.169.254".parse()?), IpClass::CloudMetadata);
        assert_eq!(classify_ip("64:ff9b:1::169.254.169.254".parse()?), IpClass::CloudMetadata);
        assert_eq!(classify_ip("64:ff9b:1:42::169.254.170.23".parse()?), IpClass::CloudMetadata);
        assert_eq!(classify_ip("64:ff9b:1::1.1.1.1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("2002:a9fe:a9fe::1".parse()?), IpClass::CloudMetadata);
        assert_eq!(classify_ip("2001:0:4136:e378:8000:63bf:5601:5601".parse()?), IpClass::CloudMetadata);

        assert_eq!(classify_ip("::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("::".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("::ffff:127.0.0.1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("::ffff:1.1.1.1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("64:ff9b::1.1.1.1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("2002:0101:0101::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("2001:0000:4136:e378:8000:63bf:3fff:fdd2".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("fc00::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("fd12:3456::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("fe80::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("ff02::1".parse()?), IpClass::PrivateOrLocal);

        assert_eq!(classify_ip("2606:4700:4700::1111".parse()?), IpClass::Public);
        assert_eq!(classify_ip("2001:4860:4860::8888".parse()?), IpClass::Public);
        Ok(())
    }

    #[test]
    fn url_ip_literal_validation_enforces_policies() -> Result<(), Box<dyn std::error::Error>> {
        let imds = Url::parse("http://169.254.169.254/latest/meta-data/")?;
        assert!(validate_url_ip_literal(&imds, SsrfPolicy::StrictPublicOnly).is_err());
        assert!(
            validate_url_ip_literal(
                &imds,
                SsrfPolicy::AllowPrivateOrigin {
                    allow_private_redirects: true,
                }
            )
            .is_err()
        );

        let hex_loopback = Url::parse("http://0x7f000001:8000/")?;
        assert!(validate_url_ip_literal(&hex_loopback, SsrfPolicy::StrictPublicOnly).is_err());
        assert_eq!(
            validate_url_ip_literal(
                &hex_loopback,
                SsrfPolicy::AllowPrivateOrigin {
                    allow_private_redirects: false,
                }
            )?,
            Some(IpClass::PrivateOrLocal)
        );

        let mapped_imds = Url::parse("http://[::ffff:169.254.169.254]/")?;
        assert!(
            validate_url_ip_literal(
                &mapped_imds,
                SsrfPolicy::AllowPrivateOrigin {
                    allow_private_redirects: true,
                }
            )
            .is_err()
        );

        let public_ip = Url::parse("https://1.1.1.1/")?;
        assert_eq!(
            validate_url_ip_literal(&public_ip, SsrfPolicy::StrictPublicOnly)?,
            Some(IpClass::Public)
        );

        let domain = Url::parse("https://ctf.example.com/")?;
        assert_eq!(
            validate_url_ip_literal(&domain, SsrfPolicy::StrictPublicOnly)?,
            None
        );
        Ok(())
    }

    #[test]
    fn extended_cloud_metadata_nat64_and_special_ipv6_ranges()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            classify_ipv4(Ipv4Addr::new(168, 63, 129, 16)),
            IpClass::CloudMetadata
        );
        assert_eq!(
            classify_ipv4(Ipv4Addr::new(192, 0, 0, 192)),
            IpClass::CloudMetadata
        );
        assert_eq!(classify_ip("fd00:ec2::23".parse()?), IpClass::CloudMetadata);
        assert_eq!(
            classify_ip("64:ff9b:1:a9fe:a9fe::".parse()?),
            IpClass::CloudMetadata
        );
        assert_eq!(
            classify_ip("64:ff9b:1::a9:fea9:fe00:0".parse()?),
            IpClass::CloudMetadata
        );
        assert_eq!(
            classify_ip("64:ff9b:1:a9:fea9:fe00::".parse()?),
            IpClass::CloudMetadata
        );
        assert_eq!(classify_ip("3fff::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("5f00::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("2001:1::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("2001:1ff::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("2001:200::1".parse()?), IpClass::Public);
        Ok(())
    }

    #[test]
    fn ipv6_rfc6052_nat64_imds_and_global_unicast_allowlist()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            classify_ip("64:ff9b:1:a9fe:00a9:fe00::".parse()?),
            IpClass::CloudMetadata
        );
        assert_eq!(
            classify_ip("64:ff9b:1:00a9:00fe:a9fe::".parse()?),
            IpClass::CloudMetadata
        );
        assert_eq!(
            classify_ip("64:ff9b:1::00a9:fea9:fe00:0".parse()?),
            IpClass::CloudMetadata
        );
        assert_eq!(classify_ip("fe00::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("0:1::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("4000::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(classify_ip("f000::1".parse()?), IpClass::PrivateOrLocal);
        assert_eq!(
            classify_ip("2606:4700:4700::1111".parse()?),
            IpClass::Public
        );
        Ok(())
    }
}
