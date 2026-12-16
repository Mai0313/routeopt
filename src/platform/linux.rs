use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::core::model::{ActiveConnection, PlatformInfo, parse_subnet_prefix};
use crate::platform::unsupported::{DryRunBlocker, NoopProcessHelper};
use crate::platform::{
    BlockerCapabilities, ConnectionMonitor, PlatformBackend, PlatformError, ProcessHelper,
    RouteBlocker,
};

const PROC_DIR: &str = "/proc";
const NFT_CANDIDATES: [&str; 3] = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"];
const NFT_TABLE: &str = "inet routeopt";
const NFT_CHAIN: &str = "output";
const TCP_STATE_ESTABLISHED: u8 = 1;
const TCP_STATE_SYN_SENT: u8 = 2;
/// The kernel truncates `/proc/<pid>/comm` to this many bytes.
const COMM_MAX_LEN: usize = 15;
const NETWORK_SERVICE_TYPE_FLAG: &str = "--type=utility";
const NETWORK_SERVICE_SUBTYPE_FLAG: &str = "--utility-sub-type=network.mojom.NetworkService";
const ROOT_REQUIRED_MSG: &str = "nftables control requires root privileges (run with sudo)";

/// Returns `true` when the current process is running with effective UID 0 (`root`).
pub fn is_root() -> bool {
    // SAFETY: `geteuid` is thread-safe, takes no arguments, and has no failure mode.
    unsafe { libc::geteuid() == 0 }
}

/// Linux TCP connection and process monitor backed by procfs.
#[derive(Debug, Default)]
pub struct LinuxMonitor;

impl ConnectionMonitor for LinuxMonitor {
    fn find_target_pids(&self, target_process: &str) -> Result<Vec<u32>, PlatformError> {
        let target = normalize_process_name(target_process);
        if target.is_empty() {
            return Ok(Vec::new());
        }

        let mut pids = Vec::new();
        for entry in fs::read_dir(PROC_DIR)? {
            let Some(pid) = entry
                .ok()
                .and_then(|e| e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()))
            else {
                continue;
            };
            let exe_name = process_executable(pid)
                .and_then(|path| path.file_name().map(|n| n.to_string_lossy().into_owned()));
            let comm = fs::read_to_string(format!("{PROC_DIR}/{pid}/comm")).unwrap_or_default();
            if process_name_matches(exe_name.as_deref(), comm.trim_end(), &target) {
                pids.push(pid);
            }
        }
        pids.sort_unstable();
        Ok(pids)
    }

    fn find_target_executable(
        &self,
        target_process: &str,
        override_path: Option<&Path>,
    ) -> Result<Option<PathBuf>, PlatformError> {
        if let Some(path) = override_path
            && path.exists()
        {
            return Ok(Some(path.to_path_buf()));
        }
        Ok(self
            .find_target_pids(target_process)?
            .into_iter()
            .find_map(process_executable))
    }

    fn list_tcp_connections(
        &self,
        target_name: &str,
        pids: &[u32],
        app_path: Option<&Path>,
        ports: &[u16],
    ) -> Result<Vec<ActiveConnection>, PlatformError> {
        if pids.is_empty() || ports.is_empty() {
            return Ok(Vec::new());
        }

        let mut socket_owners: HashMap<u64, u32> = HashMap::new();
        for &pid in pids {
            let Ok(fds) = fs::read_dir(format!("{PROC_DIR}/{pid}/fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Some(inode) = fs::read_link(fd.path())
                    .ok()
                    .and_then(|link| parse_socket_inode(&link.to_string_lossy()))
                {
                    socket_owners.entry(inode).or_insert(pid);
                }
            }
        }

        let mut connections = Vec::new();
        let v4_table = fs::read_to_string(format!("{PROC_DIR}/net/tcp"))?;
        collect_connections(
            &v4_table,
            &socket_owners,
            target_name,
            app_path,
            ports,
            &mut connections,
        );
        // Absent when the kernel runs without IPv6.
        if let Ok(v6_table) = fs::read_to_string(format!("{PROC_DIR}/net/tcp6")) {
            collect_connections(
                &v6_table,
                &socket_owners,
                target_name,
                app_path,
                ports,
                &mut connections,
            );
        }
        Ok(connections)
    }
}

/// Linux nftables route blocker owning a dedicated `inet routeopt` table.
#[derive(Debug, Default)]
pub struct LinuxBlocker {
    initialized: bool,
    ports: BTreeSet<u16>,
    elements: HashMap<String, BTreeSet<String>>,
}

impl LinuxBlocker {
    fn ensure_port_registered(&mut self, port: u16) -> Result<(), PlatformError> {
        if self.ports.contains(&port) {
            return Ok(());
        }
        run_nft(&render_port_additions(port))?;
        self.ports.insert(port);
        Ok(())
    }

    fn add_element(&mut self, target: &BlockTarget, port: u16) -> Result<(), PlatformError> {
        if port == 0 {
            return Err(PlatformError::InvalidInput(
                "port must be greater than 0".to_string(),
            ));
        }
        if !self.initialized {
            return Err(PlatformError::OsError(
                "nftables blocker is not initialized".to_string(),
            ));
        }
        self.ensure_port_registered(port)?;
        let set = target.set_name(port);
        let mut members = self.elements.get(&set).cloned().unwrap_or_default();
        if !members.insert(target.element.clone()) {
            return Ok(());
        }
        run_nft(&render_set_contents(&set, &members))?;
        self.elements.insert(set, members);
        Ok(())
    }

    fn remove_element(&mut self, target: &BlockTarget, port: u16) -> Result<(), PlatformError> {
        let set = target.set_name(port);
        let Some(mut members) = self.elements.get(&set).cloned() else {
            return Ok(());
        };
        if !members.remove(&target.element) {
            return Ok(());
        }
        run_nft(&render_set_contents(&set, &members))?;
        self.elements.insert(set, members);
        Ok(())
    }
}

impl RouteBlocker for LinuxBlocker {
    fn probe(&self) -> Result<BlockerCapabilities, PlatformError> {
        nft_binary()?;
        if !is_root() {
            return Err(PlatformError::PermissionDenied(
                ROOT_REQUIRED_MSG.to_string(),
            ));
        }
        Ok(self.capabilities())
    }

    fn initialize(&mut self, ports: &[u16]) -> Result<(), PlatformError> {
        if !is_root() {
            return Err(PlatformError::PermissionDenied(
                ROOT_REQUIRED_MSG.to_string(),
            ));
        }
        let ports: BTreeSet<u16> = ports.iter().copied().filter(|&port| port > 0).collect();
        run_nft(&render_table(&ports))?;
        self.ports = ports;
        self.elements.clear();
        self.initialized = true;
        Ok(())
    }

    fn block_ip(
        &mut self,
        _app_path: Option<&Path>,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PlatformError> {
        self.add_element(&BlockTarget::from_ip(ip)?, port)
    }

    fn unblock_ip(
        &mut self,
        _app_path: Option<&Path>,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PlatformError> {
        self.remove_element(&BlockTarget::from_ip(ip)?, port)
    }

    fn block_subnet(
        &mut self,
        _app_path: Option<&Path>,
        subnet: &str,
        port: u16,
    ) -> Result<(), PlatformError> {
        self.add_element(&BlockTarget::from_subnet(subnet)?, port)
    }

    fn unblock_subnet(
        &mut self,
        _app_path: Option<&Path>,
        subnet: &str,
        port: u16,
    ) -> Result<(), PlatformError> {
        self.remove_element(&BlockTarget::from_subnet(subnet)?, port)
    }

    fn clear_all(&mut self) -> Result<(), PlatformError> {
        if !self.initialized {
            return Ok(());
        }
        run_nft(&render_table(&self.ports))?;
        self.elements.clear();
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), PlatformError> {
        if !self.initialized {
            return Ok(());
        }
        run_nft(&format!("delete table {NFT_TABLE}\n"))?;
        self.initialized = false;
        self.ports.clear();
        self.elements.clear();
        Ok(())
    }

    fn capabilities(&self) -> BlockerCapabilities {
        BlockerCapabilities {
            backend_name: "linux-nftables".to_string(),
            is_elevated: is_root(),
            per_app_blocking: false,
            supports_ipv6: true,
            supports_subnet_blocking: true,
        }
    }
}

impl Drop for LinuxBlocker {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// Linux process helper for restarting target Chromium network utility subprocesses.
#[derive(Debug, Default)]
pub struct LinuxProcessHelper;

impl ProcessHelper for LinuxProcessHelper {
    fn restart_network_service(
        &self,
        _target_process: &str,
        pids: &[u32],
    ) -> Result<usize, PlatformError> {
        let mut terminated = 0usize;
        for &pid in pids {
            let Ok(cmdline) = fs::read(format!("{PROC_DIR}/{pid}/cmdline")) else {
                continue;
            };
            if !is_network_service_cmdline(&cmdline) {
                continue;
            }
            let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
                continue;
            };
            // SAFETY: `raw_pid` comes from a `u32` PID that is never 0 for a `/proc` entry, so
            // `kill` signals a single target process.
            if raw_pid > 0 && unsafe { libc::kill(raw_pid, libc::SIGTERM) } == 0 {
                terminated += 1;
            }
        }
        Ok(terminated)
    }
}

/// Creates the Linux [`PlatformBackend`].
pub fn create_backend(dry_run: bool) -> PlatformBackend {
    let blocker: Box<dyn RouteBlocker> = if dry_run {
        Box::new(DryRunBlocker::default())
    } else {
        Box::new(LinuxBlocker::default())
    };
    let process_helper: Box<dyn ProcessHelper> = if dry_run {
        Box::new(NoopProcessHelper)
    } else {
        Box::new(LinuxProcessHelper)
    };
    let caps = blocker.capabilities();
    PlatformBackend {
        monitor: Box::new(LinuxMonitor),
        blocker,
        process_helper,
        info: PlatformInfo {
            os: std::env::consts::OS.to_string(),
            backend_name: caps.backend_name,
            is_elevated: is_root(),
            per_app_blocking: caps.per_app_blocking,
            supports_ipv6: caps.supports_ipv6,
        },
    }
}

/// One nftables set element and the kind of set it belongs in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BlockTarget {
    is_v6: bool,
    is_subnet: bool,
    element: String,
}

impl BlockTarget {
    fn from_ip(ip: IpAddr) -> Result<Self, PlatformError> {
        let ip = ip.to_canonical();
        if ip.is_unspecified() {
            return Err(PlatformError::InvalidInput(format!(
                "cannot target unspecified IP address: {ip}"
            )));
        }
        Ok(Self {
            is_v6: ip.is_ipv6(),
            is_subnet: false,
            element: ip.to_string(),
        })
    }

    fn from_subnet(subnet: &str) -> Result<Self, PlatformError> {
        let invalid = || PlatformError::InvalidInput(format!("invalid CIDR subnet: {subnet}"));
        let (addr, prefix_len) = parse_subnet_prefix(subnet.trim()).ok_or_else(invalid)?;
        if prefix_len == 0 {
            return Err(PlatformError::InvalidInput(format!(
                "cannot target default route subnet: {subnet}"
            )));
        }
        // nftables rejects an interval whose host bits are set.
        let network = match addr {
            IpAddr::V4(v4) => {
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & (!0u32 << (32 - prefix_len))))
            }
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(
                u128::from(v6) & (!0u128 << (128 - prefix_len)),
            )),
        };
        Ok(Self {
            is_v6: network.is_ipv6(),
            is_subnet: true,
            element: format!("{network}/{prefix_len}"),
        })
    }

    fn set_name(&self, port: u16) -> String {
        set_name(self.is_subnet, self.is_v6, port)
    }
}

fn set_name(is_subnet: bool, is_v6: bool, port: u16) -> String {
    let kind = if is_subnet { "net" } else { "host" };
    let family = if is_v6 { 6 } else { 4 };
    format!("{kind}{family}_{port}")
}

/// Renders one port's sets and reject rules as lines inside their enclosing blocks.
///
/// Hosts and subnets get separate sets because an interval set refuses a host that falls
/// inside a subnet it already holds.
fn render_port(port: u16, sets: &mut String, rules: &mut String) {
    for is_v6 in [false, true] {
        let (addr_type, selector) = if is_v6 {
            ("ipv6_addr", "ip6 daddr")
        } else {
            ("ipv4_addr", "ip daddr")
        };
        for is_subnet in [false, true] {
            let name = set_name(is_subnet, is_v6, port);
            let flags = if is_subnet {
                " flags interval; auto-merge;"
            } else {
                ""
            };
            let _ = writeln!(sets, "\tset {name} {{ type {addr_type};{flags} }}");
            let _ = writeln!(
                rules,
                "\t\ttcp dport {port} {selector} @{name} reject with tcp reset"
            );
        }
    }
}

/// Renders a script that replaces the whole table, dropping whatever a crashed session left.
fn render_table(ports: &BTreeSet<u16>) -> String {
    let mut sets = String::new();
    let mut rules = String::new();
    for &port in ports {
        render_port(port, &mut sets, &mut rules);
    }
    format!(
        "add table {NFT_TABLE}\ndelete table {NFT_TABLE}\ntable {NFT_TABLE} {{\n{sets}\tchain {NFT_CHAIN} {{\n\t\ttype filter hook output priority 0; policy accept;\n{rules}\t}}\n}}\n"
    )
}

/// Renders a script that replaces a set's contents in one transaction.
///
/// Subnets may overlap, and an interval set merges those into one element that could not be
/// deleted piecewise, so every change rewrites the set from the members still wanted.
fn render_set_contents(set: &str, members: &BTreeSet<String>) -> String {
    let mut script = format!("flush set {NFT_TABLE} {set}\n");
    if !members.is_empty() {
        let list = members
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(script, "add element {NFT_TABLE} {set} {{ {list} }}");
    }
    script
}

/// Renders a script that adds one more port's sets and rules to the live table.
fn render_port_additions(port: u16) -> String {
    let mut sets = String::new();
    let mut rules = String::new();
    render_port(port, &mut sets, &mut rules);
    let mut script = String::new();
    for line in sets.lines() {
        let _ = writeln!(
            script,
            "add set {NFT_TABLE} {}",
            line.trim().trim_start_matches("set ")
        );
    }
    for line in rules.lines() {
        let _ = writeln!(script, "add rule {NFT_TABLE} {NFT_CHAIN} {}", line.trim());
    }
    script
}

fn nft_binary() -> Result<&'static str, PlatformError> {
    NFT_CANDIDATES
        .into_iter()
        .find(|candidate| Path::new(candidate).exists())
        .ok_or_else(|| {
            PlatformError::Unsupported("the nft command (nftables) is not installed".to_string())
        })
}

fn run_nft(script: &str) -> Result<(), PlatformError> {
    let mut child = Command::new(nft_binary()?)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    // A failed write means nft already exited; its status and stderr say why.
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes());
    }
    let output = child.wait_with_output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let message = format!("nft failed (status {}): {}", output.status, stderr.trim());
    if stderr.contains("Operation not permitted") {
        Err(PlatformError::PermissionDenied(message))
    } else {
        Err(PlatformError::CommandFailed(message))
    }
}

fn normalize_process_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    trimmed
        .rsplit('/')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn process_executable(pid: u32) -> Option<PathBuf> {
    let link = fs::read_link(format!("{PROC_DIR}/{pid}/exe")).ok()?;
    // The kernel appends this once the binary has been replaced on disk, as after an update.
    match link.to_str().and_then(|s| s.strip_suffix(" (deleted)")) {
        Some(stripped) => Some(PathBuf::from(stripped)),
        None => Some(link),
    }
}

fn process_name_matches(exe_name: Option<&str>, comm: &str, normalized_target: &str) -> bool {
    if exe_name.is_some_and(|name| name.eq_ignore_ascii_case(normalized_target)) {
        return true;
    }
    let truncated = normalized_target
        .char_indices()
        .nth(COMM_MAX_LEN)
        .map_or(normalized_target, |(idx, _)| &normalized_target[..idx]);
    !comm.is_empty() && comm.eq_ignore_ascii_case(truncated)
}

fn parse_socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Parses a `/proc/net/tcp` endpoint such as `0100007F:01BB`, whose address words are
/// printed in host byte order.
fn parse_proc_endpoint(raw: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = raw.rsplit_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |chunk: &str| u32::from_str_radix(chunk, 16).ok().map(u32::to_ne_bytes);
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(addr)?)),
        32 => {
            let mut octets = [0u8; 16];
            for (idx, slot) in octets.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                slot.copy_from_slice(&word(addr.get(idx * 8..idx * 8 + 8)?)?);
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    Some((ip, port))
}

fn collect_connections(
    table: &str,
    socket_owners: &HashMap<u64, u32>,
    target_name: &str,
    app_path: Option<&Path>,
    ports: &[u16],
    out: &mut Vec<ActiveConnection>,
) {
    for line in table.lines() {
        let mut fields = line.split_whitespace().skip(1);
        let (Some(local), Some(remote), Some(state)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        // After the state come the queues, timer, retransmits, uid and timeout, then the inode.
        let Some(inode) = fields.nth(5).and_then(|raw| raw.parse::<u64>().ok()) else {
            continue;
        };
        let Some(&pid) = socket_owners.get(&inode) else {
            continue;
        };
        if !matches!(
            u8::from_str_radix(state, 16),
            Ok(TCP_STATE_ESTABLISHED | TCP_STATE_SYN_SENT)
        ) {
            continue;
        }
        let (Some((_, local_port)), Some((remote_ip, remote_port))) =
            (parse_proc_endpoint(local), parse_proc_endpoint(remote))
        else {
            continue;
        };
        if !ports.contains(&remote_port) {
            continue;
        }
        let remote_ip = remote_ip.to_canonical();
        out.push(ActiveConnection {
            target_name: target_name.to_string(),
            pid,
            app_path: app_path.map(Path::to_path_buf),
            local_port,
            remote_ip,
            remote_port,
            is_ipv6: remote_ip.is_ipv6(),
        });
    }
}

fn is_network_service_cmdline(cmdline: &[u8]) -> bool {
    let has = |flag: &str| cmdline.split(|&b| b == 0).any(|arg| arg == flag.as_bytes());
    has(NETWORK_SERVICE_TYPE_FLAG) && has(NETWORK_SERVICE_SUBTYPE_FLAG)
}

#[cfg(test)]
mod tests {
    use super::*;

    mod process_matching {
        use super::*;

        #[test]
        fn matches_executable_name_or_truncated_comm() {
            assert!(process_name_matches(
                Some("MediaApp"),
                "MainThread",
                "mediaapp"
            ));
            assert!(process_name_matches(None, "mediaapp", "mediaapp"));
            assert!(process_name_matches(
                None,
                "a-very-long-pro",
                "a-very-long-process-name"
            ));
            assert!(!process_name_matches(
                Some("mediaapp-helper"),
                "mediaapp-helper",
                "mediaapp"
            ));
            assert!(!process_name_matches(None, "", "mediaapp"));
        }

        #[test]
        fn normalizes_target_to_lowercase_basename() {
            assert_eq!(normalize_process_name("/opt/MediaApp/MediaApp"), "mediaapp");
            assert_eq!(normalize_process_name(" curl "), "curl");
            assert_eq!(normalize_process_name(""), "");
        }

        #[test]
        fn finds_only_network_service_command_lines() {
            let network = b"/opt/app/app\0--type=utility\0--utility-sub-type=network.mojom.NetworkService\0--lang=en-US\0";
            let audio =
                b"/opt/app/app\0--type=utility\0--utility-sub-type=audio.mojom.AudioService\0";
            assert!(is_network_service_cmdline(network));
            assert!(!is_network_service_cmdline(audio));
            assert!(!is_network_service_cmdline(b"/opt/app/app\0"));
        }
    }

    mod proc_net_tcp {
        use super::*;

        const HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

        fn owners() -> HashMap<u64, u32> {
            HashMap::from([(1001, 42), (1002, 42), (1003, 42), (1004, 42), (1005, 42)])
        }

        #[test]
        fn parses_socket_links() {
            assert_eq!(parse_socket_inode("socket:[53921]"), Some(53921));
            assert_eq!(parse_socket_inode("pipe:[53921]"), None);
            assert_eq!(parse_socket_inode("/dev/null"), None);
        }

        #[cfg(target_endian = "little")]
        #[test]
        fn parses_host_order_endpoints() {
            assert_eq!(
                parse_proc_endpoint("4244F26E:01BB"),
                Some(("110.242.68.66".parse().unwrap(), 443))
            );
            assert_eq!(
                parse_proc_endpoint("00800824000034120000000001000000:20FB"),
                Some(("2408:8000:1234::1".parse().unwrap(), 8443))
            );
            assert_eq!(parse_proc_endpoint("4244F26E"), None);
            assert_eq!(parse_proc_endpoint("4244:01BB"), None);
        }

        #[cfg(target_endian = "little")]
        #[test]
        fn keeps_owned_active_rows_on_monitored_ports() {
            let table = format!(
                "{HEADER}\n\
                 0: 0A01A8C0:C822 4244F26E:01BB 01 00000000:00000000 02:000005DC 00000000  1000        0 1001 2 0000000000000000 20 4 30 10 -1\n\
                 1: 0A01A8C0:C823 01010101:20FB 02 00000000:00000000 01:00000064 00000000  1000        0 1002 2 0000000000000000 20 4 30 10 -1\n\
                 2: 0A01A8C0:C824 09090909:0050 01 00000000:00000000 00:00000000 00000000  1000        0 1003 2 0000000000000000 20 4 30 10 -1\n\
                 3: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1004 2 0000000000000000 20 4 30 10 -1\n\
                 4: 0A01A8C0:C825 08080808:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 9999 2 0000000000000000 20 4 30 10 -1\n"
            );
            let app = Path::new("/opt/MediaApp/MediaApp");
            let mut out = Vec::new();
            collect_connections(
                &table,
                &owners(),
                "mediaapp",
                Some(app),
                &[443, 8443],
                &mut out,
            );

            assert_eq!(
                out,
                vec![
                    ActiveConnection {
                        target_name: "mediaapp".to_string(),
                        pid: 42,
                        app_path: Some(app.to_path_buf()),
                        local_port: 0xC822,
                        remote_ip: "110.242.68.66".parse().unwrap(),
                        remote_port: 443,
                        is_ipv6: false,
                    },
                    ActiveConnection {
                        target_name: "mediaapp".to_string(),
                        pid: 42,
                        app_path: Some(app.to_path_buf()),
                        local_port: 0xC823,
                        remote_ip: "1.1.1.1".parse().unwrap(),
                        remote_port: 8443,
                        is_ipv6: false,
                    },
                ]
            );
        }

        #[cfg(target_endian = "little")]
        #[test]
        fn canonicalizes_ipv4_mapped_ipv6_rows() {
            let table = "   0: 0000000000000000FFFF00000A01A8C0:C826 0000000000000000FFFF00004244F26E:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1005 1 0000000000000000 20 4 30 10 -1\n";
            let mut out = Vec::new();
            collect_connections(table, &owners(), "mediaapp", None, &[443], &mut out);

            assert_eq!(out.len(), 1);
            assert_eq!(out[0].remote_ip, "110.242.68.66".parse::<IpAddr>().unwrap());
            assert!(!out[0].is_ipv6);
        }
    }

    mod nft_scripts {
        use super::*;

        #[test]
        fn renders_a_table_that_replaces_any_stale_one() {
            let script = render_table(&BTreeSet::from([443]));
            assert_eq!(
                script,
                "add table inet routeopt\n\
                 delete table inet routeopt\n\
                 table inet routeopt {\n\
                 \tset host4_443 { type ipv4_addr; }\n\
                 \tset net4_443 { type ipv4_addr; flags interval; auto-merge; }\n\
                 \tset host6_443 { type ipv6_addr; }\n\
                 \tset net6_443 { type ipv6_addr; flags interval; auto-merge; }\n\
                 \tchain output {\n\
                 \t\ttype filter hook output priority 0; policy accept;\n\
                 \t\ttcp dport 443 ip daddr @host4_443 reject with tcp reset\n\
                 \t\ttcp dport 443 ip daddr @net4_443 reject with tcp reset\n\
                 \t\ttcp dport 443 ip6 daddr @host6_443 reject with tcp reset\n\
                 \t\ttcp dport 443 ip6 daddr @net6_443 reject with tcp reset\n\
                 \t}\n\
                 }\n"
            );
        }

        #[test]
        fn renders_additions_for_a_port_registered_later() {
            assert_eq!(
                render_port_additions(8443),
                "add set inet routeopt host4_8443 { type ipv4_addr; }\n\
                 add set inet routeopt net4_8443 { type ipv4_addr; flags interval; auto-merge; }\n\
                 add set inet routeopt host6_8443 { type ipv6_addr; }\n\
                 add set inet routeopt net6_8443 { type ipv6_addr; flags interval; auto-merge; }\n\
                 add rule inet routeopt output tcp dport 8443 ip daddr @host4_8443 reject with tcp reset\n\
                 add rule inet routeopt output tcp dport 8443 ip daddr @net4_8443 reject with tcp reset\n\
                 add rule inet routeopt output tcp dport 8443 ip6 daddr @host6_8443 reject with tcp reset\n\
                 add rule inet routeopt output tcp dport 8443 ip6 daddr @net6_8443 reject with tcp reset\n"
            );
        }

        #[test]
        fn maps_targets_to_sets_and_masks_host_bits() {
            let host = BlockTarget::from_ip("::ffff:110.242.68.66".parse().unwrap()).unwrap();
            assert_eq!(host.element, "110.242.68.66");
            assert_eq!(host.set_name(443), "host4_443");

            let v4 = BlockTarget::from_subnet("110.242.68.66/24").unwrap();
            assert_eq!(v4.element, "110.242.68.0/24");
            assert_eq!(v4.set_name(443), "net4_443");

            let v6 = BlockTarget::from_subnet("2408:8000:1234:abcd::1/48").unwrap();
            assert_eq!(v6.element, "2408:8000:1234::/48");
            assert_eq!(v6.set_name(8443), "net6_8443");
        }

        #[test]
        fn renders_a_whole_set_replacement() {
            let members = BTreeSet::from(["10.0.0.0/8".to_string(), "10.1.2.0/24".to_string()]);
            assert_eq!(
                render_set_contents("net4_443", &members),
                "flush set inet routeopt net4_443\n\
                 add element inet routeopt net4_443 { 10.0.0.0/8, 10.1.2.0/24 }\n"
            );
            assert_eq!(
                render_set_contents("net4_443", &BTreeSet::new()),
                "flush set inet routeopt net4_443\n"
            );
        }

        fn live_table() -> Option<String> {
            let output = Command::new(nft_binary().unwrap())
                .args(["list", "table", "inet", "routeopt"])
                .output()
                .unwrap();
            output
                .status
                .success()
                .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
        }

        /// Drives the real nftables backend, so it needs root and runs only in the `Live Blocking` CI job.
        #[test]
        #[ignore = "changes real firewall state"]
        fn live_blocker_applies_and_removes_rules() {
            let mut blocker = LinuxBlocker::default();
            blocker.initialize(&[443]).unwrap();
            let ip: IpAddr = "192.0.2.10".parse().unwrap();

            blocker.block_ip(None, ip, 443).unwrap();
            blocker.block_ip(None, ip, 8443).unwrap();
            blocker
                .block_ip(None, "2001:db8::10".parse().unwrap(), 443)
                .unwrap();
            blocker.block_subnet(None, "192.0.2.0/24", 443).unwrap();
            blocker.block_subnet(None, "192.0.0.0/16", 443).unwrap();
            blocker.block_subnet(None, "2001:db8::/48", 443).unwrap();
            let table = live_table().unwrap();
            assert!(table.contains("192.0.2.10"), "{table}");
            assert!(table.contains("host4_8443"), "{table}");
            assert!(table.contains("2001:db8::10"), "{table}");
            assert!(table.contains("192.0.0.0/16"), "{table}");
            assert!(table.contains("2001:db8::/48"), "{table}");

            blocker.unblock_subnet(None, "192.0.0.0/16", 443).unwrap();
            blocker.unblock_ip(None, ip, 443).unwrap();
            let table = live_table().unwrap();
            assert!(table.contains("192.0.2.0/24"), "{table}");
            assert!(!table.contains("192.0.0.0/16"), "{table}");
            assert!(table.contains("192.0.2.10"), "{table}");

            blocker.clear_all().unwrap();
            let table = live_table().unwrap();
            assert!(!table.contains("192.0.2."), "{table}");

            blocker.shutdown().unwrap();
            assert_eq!(live_table(), None);
        }

        #[test]
        fn rejects_invalid_targets_before_running_nft() {
            let mut blocker = LinuxBlocker::default();
            let ip: IpAddr = "1.1.1.1".parse().unwrap();
            assert!(matches!(
                blocker.block_ip(None, "0.0.0.0".parse().unwrap(), 443),
                Err(PlatformError::InvalidInput(_))
            ));
            assert!(matches!(
                blocker.block_ip(None, ip, 0),
                Err(PlatformError::InvalidInput(_))
            ));
            assert!(matches!(
                blocker.block_subnet(None, "not-a-cidr", 443),
                Err(PlatformError::InvalidInput(_))
            ));
            assert!(matches!(
                blocker.block_subnet(None, "0.0.0.0/0", 443),
                Err(PlatformError::InvalidInput(_))
            ));
            assert!(matches!(
                blocker.block_ip(None, ip, 443),
                Err(PlatformError::OsError(_))
            ));
            assert!(blocker.unblock_ip(None, ip, 443).is_ok());
            assert!(blocker.shutdown().is_ok());
        }
    }
}
