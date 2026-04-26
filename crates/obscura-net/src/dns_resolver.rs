use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

pub struct SafeDnsResolver;

impl SafeDnsResolver {
    pub fn new() -> Self {
        SafeDnsResolver
    }
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let host = name.as_str();
            let lookup = tokio::net::lookup_host(format!("{}:0", host)).await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("DNS resolution failed for {}: {}", host, e)))?;

            let addrs: Vec<SocketAddr> = lookup.collect();
            let safe_addrs: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(|addr| !is_blocked_ip(&addr.ip()))
                .collect();

            if safe_addrs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("DNS rebinding protection: all resolved IPs for '{}' are private/blocked", host),
                ).into());
            }

            Ok(Box::new(safe_addrs.into_iter()) as Addrs)
        })
    }
}

fn is_blocked_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => is_blocked_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_blocked_ipv6(ipv6),
    }
}

fn is_blocked_ipv4(ip: &Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || is_cgnat(ip)
        || is_metadata(ip)
}

fn is_cgnat(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (octets[1] & 0xC0) == 64
}

fn is_metadata(ip: &Ipv4Addr) -> bool {
    *ip == Ipv4Addr::new(169, 254, 169, 254)
}

fn is_blocked_ipv6(ip: &Ipv6Addr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || is_ipv6_unicast_link_local(ip)
        || is_ipv6_ula(ip)
        || is_ipv4_mapped_private(ip)
}

fn is_ipv6_unicast_link_local(ip: &Ipv6Addr) -> bool {
    let segments = ip.segments();
    (segments[0] & 0xffc0) == 0xfe80
}

fn is_ipv6_ula(ip: &Ipv6Addr) -> bool {
    let segments = ip.segments();
    (segments[0] & 0xfe00) == 0xfc00
}

fn is_ipv4_mapped_private(ip: &Ipv6Addr) -> bool {
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        is_blocked_ipv4(&ipv4)
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_loopback_blocked() {
        assert!(is_blocked_ip(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn test_private_blocked() {
        assert!(is_blocked_ip(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_blocked_ip(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_blocked_ip(&IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
    }

    #[test]
    fn test_metadata_blocked() {
        assert!(is_blocked_ip(&IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    }

    #[test]
    fn test_cgnat_blocked() {
        assert!(is_blocked_ip(&IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_blocked_ip(&IpAddr::V4(Ipv4Addr::new(100, 127, 255, 255))));
    }

    #[test]
    fn test_public_allowed() {
        assert!(!is_blocked_ip(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_blocked_ip(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    #[test]
    fn test_ipv6_loopback_blocked() {
        assert!(is_blocked_ip(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn test_ipv4_mapped_blocked() {
        let mapped = Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped();
        assert!(is_blocked_ip(&IpAddr::V6(mapped)));
    }
}
