use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::audit::EgressBlockReason;

/// Reason an IP address was rejected by egress filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpBlockReason {
    Loopback,
    LinkLocalOrMetadata,
    Unspecified,
    Nat64,
    Multicast,
    HostManagementIp,
    PrivateRange,
}

impl From<IpBlockReason> for EgressBlockReason {
    fn from(reason: IpBlockReason) -> Self {
        match reason {
            IpBlockReason::Loopback => Self::ForbiddenIpLoopback,
            IpBlockReason::LinkLocalOrMetadata => Self::ForbiddenIpLinkLocal,
            IpBlockReason::Unspecified => Self::ForbiddenIpUnspecified,
            IpBlockReason::Nat64 => Self::ForbiddenIpNat64,
            IpBlockReason::Multicast => Self::ForbiddenIpMulticast,
            IpBlockReason::HostManagementIp => Self::ForbiddenIpHostManagement,
            IpBlockReason::PrivateRange => Self::PrivateEgressDisabled,
        }
    }
}

/// Unconditionally forbidden IP networks that are ALWAYS blocked regardless of
/// `allow_private_egress`.
pub const UNCONDITIONALLY_FORBIDDEN_NETS: &[(IpNet, IpBlockReason)] = &[
    // 127.0.0.0/8 (IPv4 loopback)
    (
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8)),
        IpBlockReason::Loopback,
    ),
    // ::1/128 (IPv6 loopback)
    (
        IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::LOCALHOST, 128)),
        IpBlockReason::Loopback,
    ),
    // 169.254.0.0/16 (IPv4 link-local & cloud metadata 169.254.169.254)
    (
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16)),
        IpBlockReason::LinkLocalOrMetadata,
    ),
    // fe80::/10 (IPv6 link-local)
    (
        IpNet::V6(Ipv6Net::new_assert(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
            10,
        )),
        IpBlockReason::LinkLocalOrMetadata,
    ),
    // fd00:ec2::254/128 (AWS IPv6 IMDS; falls within fc00::/7 ULA so must be blocked unconditionally)
    (
        IpNet::V6(Ipv6Net::new_assert(
            Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
            128,
        )),
        IpBlockReason::LinkLocalOrMetadata,
    ),
    // 100.100.100.200/32 (Alibaba Cloud metadata; falls within 100.64.0.0/10 CGNAT so must be blocked unconditionally)
    (
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(100, 100, 100, 200), 32)),
        IpBlockReason::LinkLocalOrMetadata,
    ),
    // 0.0.0.0/8 (IPv4 unspecified / "this network")
    (
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 8)),
        IpBlockReason::Unspecified,
    ),
    // ::/128 (IPv6 unspecified)
    (
        IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 128)),
        IpBlockReason::Unspecified,
    ),
    // 64:ff9b::/96 (RFC 6052 well-known NAT64 prefix)
    (
        IpNet::V6(Ipv6Net::new_assert(
            Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0),
            96,
        )),
        IpBlockReason::Nat64,
    ),
    // 64:ff9b:1::/48 (RFC 8215 local-use NAT64 prefix)
    (
        IpNet::V6(Ipv6Net::new_assert(
            Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0),
            48,
        )),
        IpBlockReason::Nat64,
    ),
    // 240.0.0.0/4 (IPv4 reserved / limited broadcast 255.255.255.255)
    (
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4)),
        IpBlockReason::Unspecified,
    ),
    // fec0::/10 (deprecated IPv6 site-local)
    (
        IpNet::V6(Ipv6Net::new_assert(
            Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0),
            10,
        )),
        IpBlockReason::LinkLocalOrMetadata,
    ),
    // 224.0.0.0/4 (IPv4 multicast)
    (
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4)),
        IpBlockReason::Multicast,
    ),
    // ff00::/8 (IPv6 multicast)
    (
        IpNet::V6(Ipv6Net::new_assert(
            Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
            8,
        )),
        IpBlockReason::Multicast,
    ),
];

/// Private IP networks gated by `allow_private_egress`.
pub const PRIVATE_NETS: &[IpNet] = &[
    // RFC 1918: 10.0.0.0/8
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8)),
    // RFC 1918: 172.16.0.0/12
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12)),
    // RFC 1918: 192.168.0.0/16
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16)),
    // RFC 4193 IPv6 ULA: fc00::/7
    IpNet::V6(Ipv6Net::new_assert(
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
        7,
    )),
    // RFC 6598 CGNAT: 100.64.0.0/10
    IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10)),
];

/// Canonicalizes `ip` via [`IpAddr::to_canonical`] and checks it against
/// `UNCONDITIONALLY_FORBIDDEN_NETS`, `host_management_ips`, and (when
/// `allow_private_egress` is `false`) `PRIVATE_NETS`.
///
/// Returns `Ok(canonical_ip)` if allowed, or `Err((canonical_ip, reason))` if blocked.
pub fn check_ip(
    ip: IpAddr,
    allow_private_egress: bool,
    host_management_ips: &[IpAddr],
) -> Result<IpAddr, (IpAddr, IpBlockReason)> {
    let canonical = ip.to_canonical();

    for (net, reason) in UNCONDITIONALLY_FORBIDDEN_NETS {
        if net.contains(&canonical) {
            return Err((canonical, *reason));
        }
    }

    if host_management_ips
        .iter()
        .any(|mgmt| mgmt.to_canonical() == canonical)
    {
        return Err((canonical, IpBlockReason::HostManagementIp));
    }

    if !allow_private_egress && PRIVATE_NETS.iter().any(|net| net.contains(&canonical)) {
        return Err((canonical, IpBlockReason::PrivateRange));
    }

    Ok(canonical)
}

/// Validates EVERY IP address in `ips`, canonicalizing each via [`IpAddr::to_canonical`].
///
/// Fails closed if ANY returned IP hits a forbidden/blocked range.
pub fn validate_all_ips(
    ips: &[IpAddr],
    allow_private_egress: bool,
    host_management_ips: &[IpAddr],
) -> Result<Vec<IpAddr>, (IpAddr, IpBlockReason)> {
    let mut validated = Vec::with_capacity(ips.len());
    for &ip in ips {
        let canonical = check_ip(ip, allow_private_egress, host_management_ips)?;
        validated.push(canonical);
    }
    Ok(validated)
}

/// Merges base host management IPs with additional management IPs (such as configured remote
/// RBI broker worker IPs), canonicalizing and deduplicating entries.
pub fn merge_host_management_ips(base: &[IpAddr], extra: &[IpAddr]) -> Vec<IpAddr> {
    let mut merged = Vec::with_capacity(base.len().saturating_add(extra.len()));
    for &ip in base.iter().chain(extra.iter()) {
        let canonical = ip.to_canonical();
        if !merged.contains(&canonical) {
            merged.push(canonical);
        }
    }
    merged
}
