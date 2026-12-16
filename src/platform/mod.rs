#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod unsupported;
#[cfg(windows)]
pub mod windows;

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::core::model::{ActiveConnection, PlatformInfo};

/// Errors produced by OS-specific monitoring, firewall, or process operations.
#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("unsupported platform operation: {0}")]
    Unsupported(String),
    #[error("insufficient privileges: {0}")]
    PermissionDenied(String),
    #[error("invalid platform input: {0}")]
    InvalidInput(String),
    #[error("external command failed: {0}")]
    CommandFailed(String),
    #[error("OS error: {0}")]
    OsError(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Static and runtime capabilities reported by a [`RouteBlocker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockerCapabilities {
    pub backend_name: String,
    pub is_elevated: bool,
    pub per_app_blocking: bool,
    pub supports_ipv6: bool,
    pub supports_subnet_blocking: bool,
}

/// Discovers target application processes and their active outbound TCP connections.
pub trait ConnectionMonitor: Send {
    /// Returns active process IDs matching `target_process`.
    fn find_target_pids(&self, target_process: &str) -> Result<Vec<u32>, PlatformError>;

    /// Resolves the target application's executable path, preferring `override_path` when valid.
    fn find_target_executable(
        &self,
        target_process: &str,
        override_path: Option<&Path>,
    ) -> Result<Option<PathBuf>, PlatformError>;

    /// Lists active TCP connections belonging to `pids` on the specified `ports`.
    fn list_tcp_connections(
        &self,
        target_name: &str,
        pids: &[u32],
        app_path: Option<&Path>,
        ports: &[u16],
    ) -> Result<Vec<ActiveConnection>, PlatformError>;
}

/// Dynamic OS firewall blocker scoped to the current foreground session.
///
/// Implementations must release all firewall rules both in [`RouteBlocker::shutdown`]
/// and inside `Drop`.
pub trait RouteBlocker: Send {
    /// Checks backend availability and elevation status without mutating OS firewall state.
    fn probe(&self) -> Result<BlockerCapabilities, PlatformError>;

    /// Initializes the dynamic firewall session or anchor for the configured `ports`.
    fn initialize(&mut self, ports: &[u16]) -> Result<(), PlatformError>;

    /// Blocks outbound traffic to a single remote IP address and port, optionally scoped to `app_path`.
    fn block_ip(
        &mut self,
        app_path: Option<&Path>,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PlatformError>;

    /// Removes a previously added IP block rule.
    fn unblock_ip(
        &mut self,
        app_path: Option<&Path>,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PlatformError>;

    /// Blocks outbound traffic to a CIDR subnet prefix and port, optionally scoped to `app_path`.
    fn block_subnet(
        &mut self,
        app_path: Option<&Path>,
        subnet: &str,
        port: u16,
    ) -> Result<(), PlatformError>;

    /// Removes a previously added subnet block rule.
    fn unblock_subnet(
        &mut self,
        app_path: Option<&Path>,
        subnet: &str,
        port: u16,
    ) -> Result<(), PlatformError>;

    /// Clears all IP and subnet rules created during this session.
    fn clear_all(&mut self) -> Result<(), PlatformError>;

    /// Releases all rules and tears down the dynamic firewall session or anchor.
    fn shutdown(&mut self) -> Result<(), PlatformError>;

    /// Returns backend capabilities.
    fn capabilities(&self) -> BlockerCapabilities;
}

/// Platform helper for nudging target application network subprocesses to reconnect.
pub trait ProcessHelper: Send {
    /// Restarts matching network utility subprocesses and returns the count restarted.
    fn restart_network_service(
        &self,
        target_process: &str,
        pids: &[u32],
    ) -> Result<usize, PlatformError>;
}

/// Bundled platform components constructed by [`create_platform`].
///
/// Dropping `PlatformBackend` invokes [`RouteBlocker::shutdown`] so session firewall
/// rules are released even on early exits.
pub struct PlatformBackend {
    pub monitor: Box<dyn ConnectionMonitor>,
    pub blocker: Box<dyn RouteBlocker>,
    pub process_helper: Box<dyn ProcessHelper>,
    pub info: PlatformInfo,
}

impl Drop for PlatformBackend {
    fn drop(&mut self) {
        let _ = self.blocker.shutdown();
    }
}

/// Restarts this program with the rights live blocking needs, asking through the OS prompt.
/// The copy gets this process's arguments followed by `extra_args`.
///
/// Returns the privileged copy's exit code once it has finished, which means the caller should
/// exit with it, or `None` when no copy ran.
/// On Unix the copy takes this process's place through `sudo`, so a call that works never returns.
pub fn relaunch_elevated(extra_args: &[std::ffi::OsString]) -> Option<u32> {
    let mut args: Vec<_> = std::env::args_os().skip(1).collect();
    args.extend_from_slice(extra_args);
    #[cfg(windows)]
    {
        windows::relaunch_elevated(&args).ok()
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let exe = std::env::current_exe().ok()?;
        // Asking whether the command is allowed settles the password first, and leaves this
        // process running when the answer is no.
        let allowed = Command::new("sudo")
            .args(["-l", "--"])
            .arg(&exe)
            .args(&args)
            .stdout(Stdio::null())
            .status();
        if allowed.is_ok_and(|status| status.success()) {
            let _ = Command::new("sudo").arg("--").arg(exe).args(args).exec();
        }
        None
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = args;
        None
    }
}

/// Creates the platform backend for the current operating system.
///
/// When `dry_run` is `true`, live OS connection monitoring stays active while firewall
/// mutations and process restarts use in-memory/no-op implementations.
pub fn create_platform(dry_run: bool) -> PlatformBackend {
    #[cfg(windows)]
    {
        windows::create_backend(dry_run)
    }
    #[cfg(target_os = "macos")]
    {
        macos::create_backend(dry_run)
    }
    #[cfg(target_os = "linux")]
    {
        linux::create_backend(dry_run)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        unsupported::create_backend(dry_run)
    }
}
