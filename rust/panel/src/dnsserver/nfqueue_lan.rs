//! LAN discovery for NFQUEUE rules — detects router IPs and LAN subnets dynamically.
use crate::dnsserver::lan::{addresses, InterfaceAddress};
use nfqws2_awg_rules::kernel::valid_dns_bridge;
use std::{io, net::IpAddr};

/// Result of LAN discovery for NFQUEUE INPUT protection
#[derive(Debug, Clone, Default)]
pub struct LanDiscovery {
    /// Router IP addresses on LAN interfaces (for -d in INPUT rules)
    pub router_ips: Vec<IpAddr>,
    /// LAN subnets with their bridge interfaces (for -s/-i in INPUT rules)
    pub lan_subnets: Vec<LanSubnet>,
    /// Whether discovery succeeded
    pub ok: bool,
}

/// A LAN subnet with its bridge interface
#[derive(Debug, Clone)]
pub struct LanSubnet {
    /// Network address (e.g., 192.168.1.0)
    pub network: IpAddr,
    /// Netmask (e.g., 255.255.255.0)
    pub netmask: IpAddr,
    /// Bridge interface name (e.g., "br0")
    pub bridge: String,
    /// CIDR notation (e.g., "192.168.1.0/24")
    pub cidr: String,
}

impl LanSubnet {
    /// Check if this is a private LAN subnet (not VPN, not public)
    fn is_private_lan(&self) -> bool {
        match (&self.network, &self.netmask) {
            (IpAddr::V4(net), IpAddr::V4(mask)) => {
                let net = u32::from(*net);
                let mask = u32::from(*mask);
                let prefix = mask.leading_ones() as u8;
                // Private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (CGNAT)
                (net & 0xFF000000 == 0x0A000000 && prefix >= 8) ||       // 10/8
                (net & 0xFFF00000 == 0xAC100000 && prefix >= 12) ||     // 172.16/12
                (net & 0xFFFF0000 == 0xC0A80000 && prefix >= 16) ||     // 192.168/16
                (net & 0xFFC00000 == 0x64400000 && prefix >= 10)        // 100.64/10
            }
            (IpAddr::V6(net), IpAddr::V6(mask)) => {
                let net = u128::from(*net);
                let mask = u128::from(*mask);
                let prefix = mask.leading_ones() as u8;
                // ULA: fc00::/7, link-local: fe80::/10
                (net & 0xFE000000000000000000000000000000 == 0xFC000000000000000000000000000000 && prefix >= 7) ||
                (net & 0xFFC00000000000000000000000000000 == 0xFE800000000000000000000000000000 && prefix >= 10)
            }
            _ => false,
        }
    }
}

/// Discover LAN interfaces and subnets for NFQUEUE rules
pub fn discover_lan() -> io::Result<LanDiscovery> {
    let ifaces = crate::dnsserver::lan::interface_addresses_full()?;
    let mut router_ips = Vec::new();
    let mut lan_subnets = Vec::new();

    for iface in ifaces {
        let InterfaceAddress { name, ip, mask } = iface;
        // Skip loopback, down interfaces, VPN/tunnel interfaces
        if ip.is_loopback() {
            continue;
        }
        if !is_lan_bridge(&name) {
            continue;
        }
        if let Some(mask) = mask {
            // Router IP on this bridge
            router_ips.push(ip);
            // LAN subnet
            let network = network_address(ip, mask);
            let cidr = format!("{}/{}", network, prefix_length(mask));
            let subnet = LanSubnet {
                network,
                netmask: mask,
                bridge: name.clone(),
                cidr,
            };
            // Only include private LAN subnets
            if subnet.is_private_lan() {
                lan_subnets.push(subnet);
            }
        }
    }

    // De-duplicate router IPs
    router_ips.sort();
    router_ips.dedup();

    let ok = !router_ips.is_empty() || !lan_subnets.is_empty();

    Ok(LanDiscovery {
        router_ips,
        lan_subnets,
        ok,
    })
}

/// Check if interface name looks like a LAN bridge (br0, br1, etc.)
fn is_lan_bridge(name: &str) -> bool {
    // Valid DNS bridge check from kernel
    valid_dns_bridge(name)
}

/// Calculate network address from IP and netmask
fn network_address(ip: IpAddr, mask: IpAddr) -> IpAddr {
    match (ip, mask) {
        (IpAddr::V4(ip), IpAddr::V4(mask)) => {
            IpAddr::V4(std::net::Ipv4Addr::from(u32::from(ip) & u32::from(mask)))
        }
        (IpAddr::V6(ip), IpAddr::V6(mask)) => {
            IpAddr::V6(std::net::Ipv6Addr::from(u128::from(ip) & u128::from(mask)))
        }
        _ => ip, // fallback
    }
}

/// Calculate prefix length from netmask
fn prefix_length(mask: IpAddr) -> u8 {
    match mask {
        IpAddr::V4(mask) => u32::from(mask).leading_ones() as u8,
        IpAddr::V6(mask) => u128::from(mask).leading_ones() as u8,
    }
}

/// Get the best router IP for INPUT rules (prefers IPv4 br0)
pub fn best_router_ip(discovery: &LanDiscovery) -> Option<IpAddr> {
    // Prefer IPv4 on br0
    discovery.router_ips.iter().find(|ip| ip.is_ipv4()).copied()
        .or_else(|| discovery.router_ips.first().copied())
}

/// Generate INPUT rule destination match from discovery
pub fn input_dest_match(discovery: &LanDiscovery) -> Option<String> {
    best_router_ip(discovery).map(|ip| {
        let prefix = if ip.is_ipv4() { 32 } else { 128 };
        format!("-d {}/{}", ip, prefix)
    })
}

/// Generate INPUT rule source matches from discovery (one per LAN subnet)
pub fn input_src_matches(discovery: &LanDiscovery) -> Vec<String> {
    discovery.lan_subnets.iter()
        .map(|s| format!("-s {} -i {}", s.cidr, s.bridge))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_lan_subnet_private_v4() {
        let subnet = LanSubnet {
            network: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)),
            netmask: IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
            bridge: "br0".to_string(),
            cidr: "192.168.1.0/24".to_string(),
        };
        assert!(subnet.is_private_lan());

        let subnet10 = LanSubnet {
            network: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            netmask: IpAddr::V4(Ipv4Addr::new(255, 0, 0, 0)),
            bridge: "br0".to_string(),
            cidr: "10.0.0.0/8".to_string(),
        };
        assert!(subnet10.is_private_lan());

        let subnet172 = LanSubnet {
            network: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)),
            netmask: IpAddr::V4(Ipv4Addr::new(255, 240, 0, 0)),
            bridge: "br0".to_string(),
            cidr: "172.16.0.0/12".to_string(),
        };
        assert!(subnet172.is_private_lan());

        let subnet100 = LanSubnet {
            network: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)),
            netmask: IpAddr::V4(Ipv4Addr::new(255, 192, 0, 0)),
            bridge: "br0".to_string(),
            cidr: "100.64.0.0/10".to_string(),
        };
        assert!(subnet100.is_private_lan());
    }

    #[test]
    fn test_lan_subnet_public_v4() {
        let subnet = LanSubnet {
            network: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 0)),
            netmask: IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0)),
            bridge: "br0".to_string(),
            cidr: "8.8.8.0/24".to_string(),
        };
        assert!(!subnet.is_private_lan());

        let subnet172 = LanSubnet {
            network: IpAddr::V4(Ipv4Addr::new(172, 32, 0, 0)),
            netmask: IpAddr::V4(Ipv4Addr::new(255, 240, 0, 0)),
            bridge: "br0".to_string(),
            cidr: "172.32.0.0/12".to_string(),
        };
        assert!(!subnet172.is_private_lan());
    }

    #[test]
    fn test_lan_subnet_private_v6() {
        let subnet = LanSubnet {
            network: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)),
            netmask: IpAddr::V6(Ipv6Addr::new(0xfe00, 0, 0, 0, 0, 0, 0, 0)),
            bridge: "br0".to_string(),
            cidr: "fd00::/7".to_string(),
        };
        assert!(subnet.is_private_lan());

        let subnet_ll = LanSubnet {
            network: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)),
            netmask: IpAddr::V6(Ipv6Addr::new(0xffc0, 0, 0, 0, 0, 0, 0, 0)),
            bridge: "br0".to_string(),
            cidr: "fe80::/10".to_string(),
        };
        assert!(subnet_ll.is_private_lan());
    }

    #[test]
    fn test_valid_dns_bridge() {
        assert!(valid_dns_bridge("br0"));
        assert!(valid_dns_bridge("br1"));
        assert!(valid_dns_bridge("br-lan"));
        assert!(valid_dns_bridge("br_home"));
        assert!(!valid_dns_bridge("eth0"));
        assert!(!valid_dns_bridge("wg0"));
        assert!(!valid_dns_bridge("tun0"));
        assert!(!valid_dns_bridge("ppp0"));
        // "br" is technically valid per kernel check (starts with "br", len < 16)
        assert!(valid_dns_bridge("br"));
        assert!(!valid_dns_bridge("br-very-long-name-that-exceeds-limit"));
    }

    #[test]
    fn test_network_address() {
        assert_eq!(
            network_address(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 129)),
                IpAddr::V4(Ipv4Addr::new(255, 255, 255, 128))
            ),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 128))
        );
        assert_eq!(
            network_address(
                IpAddr::V4(Ipv4Addr::new(10, 5, 3, 1)),
                IpAddr::V4(Ipv4Addr::new(255, 255, 0, 0))
            ),
            IpAddr::V4(Ipv4Addr::new(10, 5, 0, 0))
        );
    }

    #[test]
    fn test_prefix_length() {
        assert_eq!(prefix_length(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0))), 24);
        assert_eq!(prefix_length(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 128))), 25);
        assert_eq!(prefix_length(IpAddr::V4(Ipv4Addr::new(255, 0, 0, 0))), 8);
    }
}