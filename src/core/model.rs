use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::core::config::AppConfig;

/// IP address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    /// Returns the canonical address family of an [`IpAddr`], classifying
    /// IPv4-mapped IPv6 addresses as [`IpFamily::V4`].
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

impl fmt::Display for IpFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 => f.write_str("IPv4"),
            Self::V6 => f.write_str("IPv6"),
        }
    }
}

/// Evaluation state of a discovered CDN node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeStatus {
    Good,
    Normal,
    Blocked,
    Expired,
}

impl fmt::Display for NodeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Good => f.write_str("Good"),
            Self::Normal => f.write_str("Normal"),
            Self::Blocked => f.write_str("Blocked"),
            Self::Expired => f.write_str("Expired"),
        }
    }
}

/// Aggregated TCP probe statistics for a single node.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ProbeMetrics {
    pub success: usize,
    pub total: usize,
    pub median_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
}

impl ProbeMetrics {
    /// Returns the probe success ratio in `0.0..=1.0`, or `0.0` when `total == 0`.
    pub fn success_rate(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.success as f64 / self.total as f64
        }
    }
}

/// Discovered runtime metadata for a configured target application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetInfo {
    pub name: String,
    pub pids: Vec<u32>,
    pub executable: Option<PathBuf>,
}

/// Active outbound TCP connection owned by a target process.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ActiveConnection {
    pub target_name: String,
    pub pid: u32,
    pub app_path: Option<PathBuf>,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub is_ipv6: bool,
}

/// Tracked state of a remote CDN endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub ip: IpAddr,
    pub family: IpFamily,
    pub subnet: String,
    pub port: u16,
    pub target_name: String,
    pub app_path: Option<PathBuf>,
    pub status: NodeStatus,
    pub metrics: Option<ProbeMetrics>,
    pub consecutive_bad: u32,
    pub active_connections: usize,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub last_probed: Option<DateTime<Utc>>,
    pub blocked_at: Option<DateTime<Utc>>,
    pub blocked_until: Option<DateTime<Utc>>,
    pub block_reason: Option<String>,
}

/// Tracked quarantine state of a `/24` (IPv4) or `/48` (IPv6) subnet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubnetRecord {
    pub prefix: String,
    pub family: IpFamily,
    pub port: u16,
    pub target_name: String,
    pub app_path: Option<PathBuf>,
    pub bad_node_count: usize,
    pub quarantined: bool,
    pub quarantined_at: Option<DateTime<Utc>>,
    pub quarantined_until: Option<DateTime<Utc>>,
    pub reason: Option<String>,
}

/// Runtime platform and firewall backend metadata exposed to frontends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub os: String,
    pub backend_name: String,
    pub is_elevated: bool,
    pub per_app_blocking: bool,
    pub supports_ipv6: bool,
}

/// Severity of an [`EngineEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventLevel {
    Info,
    Warn,
    Error,
    Action,
}

/// Timestamped engine log entry surfaced to frontends with a monotonic event ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineEvent {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub level: EventLevel,
    pub message: String,
}

/// Immutable point-in-time snapshot of engine state for TUI or GUI rendering.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineSnapshot {
    pub running: bool,
    pub auto_block: bool,
    pub dry_run: bool,
    /// Whether firewall rules are really applied: `false` in dry-run and when the backend could not start.
    pub enforcing: bool,
    pub platform: PlatformInfo,
    pub config: AppConfig,
    pub targets: Vec<TargetInfo>,
    pub nodes: Vec<NodeRecord>,
    pub subnets: Vec<SubnetRecord>,
    pub active_block_count: usize,
    pub events: Vec<EngineEvent>,
}

/// Control commands sent from frontends to the running engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EngineCommand {
    PauseAutoBlock,
    ResumeAutoBlock,
    ToggleAutoBlock,
    ManualBlockNode(IpAddr),
    UnblockNode(IpAddr),
    ReprobeNode(IpAddr),
    QuarantineSubnet(String),
    UnblockSubnet(String),
    ClearAll,
    AdjustMaxLatency(f64),
    AdjustMaxJitter(f64),
    SetCooldownMinutes(u64),
    ToggleIpv6,
    ToggleSubnetQuarantine,
    ToggleRestartNetworkService,
    AddTarget(String),
    RemoveTarget(String),
    SetPorts(Vec<u16>),
    Shutdown,
}

/// Returns `true` when `ip` is a globally routable public IPv4 or IPv6 address.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    if v4.is_unspecified()
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
    {
        return false;
    }

    // 0.0.0.0/8 ("this host on this network")
    if a == 0 {
        return false;
    }
    // 100.64.0.0/10 (Shared Address Space / CGNAT, RFC 6598)
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 192.0.0.0/24 (IETF Protocol Assignments, RFC 6890)
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    // 198.18.0.0/15 (Benchmarking, RFC 2544)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 240.0.0.0/4 (Reserved for future use, RFC 1112)
    if a >= 240 {
        return false;
    }

    true
}

fn is_public_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return false;
    }

    let segments = v6.segments();
    // ULA fc00::/7
    if (segments[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local unicast fe80::/10
    if (segments[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Documentation 2001:db8::/32
    if segments[0] == 0x2001 && segments[1] == 0x0db8 {
        return false;
    }
    // Global unicast 2000::/3
    (segments[0] & 0xe000) == 0x2000
}

/// Returns the canonical subnet CIDR prefix for `ip`: `/24` for IPv4 (including
/// IPv4-mapped IPv6 addresses) and `/48` for IPv6.
pub fn subnet_prefix(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let [s0, s1, s2, ..] = v6.segments();
            let network = Ipv6Addr::new(s0, s1, s2, 0, 0, 0, 0, 0);
            format!("{network}/48")
        }
    }
}

/// Parses a CIDR string such as `"1.2.3.0/24"` or `"2408:8000:1234::/48"`.
pub fn parse_subnet_prefix(prefix: &str) -> Option<(IpAddr, u8)> {
    let (addr_str, len_str) = prefix.split_once('/')?;
    let addr: IpAddr = addr_str.parse().ok()?;
    let prefix_len: u8 = len_str.parse().ok()?;
    let max_len = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix_len <= max_len {
        Some((addr, prefix_len))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod ip_family {
        use super::*;

        #[test]
        fn classifies_canonical_address_families() {
            assert_eq!(
                IpFamily::from_ip("110.242.68.66".parse().unwrap()),
                IpFamily::V4
            );
            assert_eq!(
                IpFamily::from_ip("::ffff:110.242.68.66".parse().unwrap()),
                IpFamily::V4
            );
            assert_eq!(
                IpFamily::from_ip("2408:8000:1234::1".parse().unwrap()),
                IpFamily::V6
            );
        }
    }

    mod is_public_ip {
        use super::*;

        #[test]
        fn accepts_public_ipv4() {
            assert!(is_public_ip("1.1.1.1".parse().unwrap()));
            assert!(is_public_ip("110.242.68.66".parse().unwrap()));
        }

        #[test]
        fn rejects_non_public_ipv4() {
            for addr in [
                "0.0.0.0",
                "0.1.2.3",
                "127.0.0.1",
                "10.0.0.1",
                "172.16.5.1",
                "192.168.1.1",
                "169.254.1.1",
                "100.64.0.1",
                "192.0.0.1",
                "192.0.2.1",
                "198.18.0.1",
                "224.0.0.1",
                "240.0.0.1",
                "255.255.255.255",
            ] {
                assert!(
                    !is_public_ip(addr.parse().unwrap()),
                    "expected non-public: {addr}"
                );
            }
        }

        #[test]
        fn accepts_public_ipv6() {
            assert!(is_public_ip("2408:8000:1234::1".parse().unwrap()));
            assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
            assert!(is_public_ip("::ffff:1.1.1.1".parse().unwrap()));
        }

        #[test]
        fn rejects_non_public_ipv6() {
            for addr in [
                "::",
                "::1",
                "fe80::1",
                "fc00::1",
                "fd12:3456:789a::1",
                "ff02::1",
                "2001:db8::1",
                "::ffff:192.168.1.1",
            ] {
                assert!(
                    !is_public_ip(addr.parse().unwrap()),
                    "expected non-public: {addr}"
                );
            }
        }
    }

    mod subnet_prefix {
        use super::*;

        #[test]
        fn formats_ipv4_as_slash_24() {
            assert_eq!(
                subnet_prefix("110.242.68.66".parse().unwrap()),
                "110.242.68.0/24"
            );
        }

        #[test]
        fn canonicalizes_ipv4_mapped_ipv6_as_slash_24() {
            assert_eq!(
                subnet_prefix("::ffff:110.242.68.66".parse().unwrap()),
                "110.242.68.0/24"
            );
        }

        #[test]
        fn formats_ipv6_as_slash_48() {
            assert_eq!(
                subnet_prefix("2408:8000:1234:abcd::55".parse().unwrap()),
                "2408:8000:1234::/48"
            );
        }
    }

    mod parse_subnet_prefix {
        use super::*;

        #[test]
        fn parses_valid_ipv4_and_ipv6_prefixes() {
            assert_eq!(
                parse_subnet_prefix("110.242.68.0/24"),
                Some(("110.242.68.0".parse().unwrap(), 24))
            );
            assert_eq!(
                parse_subnet_prefix("2408:8000:1234::/48"),
                Some(("2408:8000:1234::".parse().unwrap(), 48))
            );
        }

        #[test]
        fn rejects_out_of_range_or_malformed_prefixes() {
            assert_eq!(parse_subnet_prefix("110.242.68.0/33"), None);
            assert_eq!(parse_subnet_prefix("2408:8000:1234::/129"), None);
            assert_eq!(parse_subnet_prefix("not-a-cidr"), None);
            assert_eq!(parse_subnet_prefix("110.242.68.0/"), None);
        }
    }

    mod probe_metrics {
        use super::*;

        #[test]
        fn computes_success_rate_safely() {
            let empty = ProbeMetrics {
                success: 0,
                total: 0,
                median_ms: None,
                avg_ms: None,
                jitter_ms: None,
            };
            assert_eq!(empty.success_rate(), 0.0);

            let partial = ProbeMetrics {
                success: 4,
                total: 5,
                median_ms: Some(42.0),
                avg_ms: Some(45.0),
                jitter_ms: Some(5.0),
            };
            assert!((partial.success_rate() - 0.8).abs() < f64::EPSILON);
        }
    }
}
