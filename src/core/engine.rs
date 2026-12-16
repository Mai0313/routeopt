use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use thiserror::Error;

use crate::core::config::{AppConfig, ConfigError, save_config};
use crate::core::model::{
    EngineCommand, EngineEvent, EngineSnapshot, EventLevel, IpFamily, NodeRecord, NodeStatus,
    ProbeMetrics, SubnetRecord, TargetInfo, is_public_ip, parse_subnet_prefix, subnet_prefix,
};
use crate::core::probe::{ProbeConfig, probe_tcp_endpoint_cancellable, sleep_cancellable};
use crate::platform::{PlatformBackend, PlatformError};

const MAX_EVENTS: usize = 200;
const COMMAND_WAIT_SLICE: Duration = Duration::from_millis(100);
const REPROBE_DELAY: Duration = Duration::from_millis(400);
/// Probes kept per node to judge loss that no single probe shows.
const LOSS_WINDOW_PROBES: usize = 6;
const LOSS_WINDOW_MIN_PROBES: usize = 3;
const PROBE_CONCURRENCY: usize = 8;
const SUBNET_ESCALATION_THRESHOLD: usize = 3;
const NETWORK_RESTART_COOLDOWN: Duration = Duration::from_secs(5);
const DEFAULT_BASELINE_MS: f64 = 30.0;
const DEFAULT_PORT: u16 = 443;
const MIN_LATENCY_THRESHOLD_MS: f64 = 20.0;
const MAX_LATENCY_THRESHOLD_MS: f64 = 2000.0;
const MIN_JITTER_THRESHOLD_MS: f64 = 10.0;
const MAX_JITTER_THRESHOLD_MS: f64 = 1000.0;
const MIN_COOLDOWN_MINUTES: u64 = 1;
const MAX_COOLDOWN_MINUTES: u64 = 1440;

type AppliedIpKey = (Option<PathBuf>, IpAddr, u16);
type AppliedSubnetKey = (Option<PathBuf>, String, u16);
type NodeKey = (String, u16, IpAddr);
type SubnetKey = (String, u16, String);
type SocketKey = (String, u32, u16, IpAddr, u16);

#[derive(Debug, Clone)]
struct ActiveEndpointMeta {
    port: u16,
    target_name: String,
    app_path: Option<PathBuf>,
}

/// Errors returned by engine startup or command dispatch.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("engine command channel is closed")]
    ChannelClosed,
    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),
}

/// Startup options for the headless optimizer engine.
#[derive(Debug, Clone)]
pub struct EngineOptions {
    pub config: AppConfig,
    pub config_dir: PathBuf,
    pub dry_run: bool,
}

/// Handle to a running headless optimizer engine thread.
///
/// Dropping `EngineHandle` signals shutdown and waits for the worker thread to exit
/// so session firewall rules are always released.
pub struct EngineHandle {
    command_tx: mpsc::Sender<EngineCommand>,
    snapshot: Arc<RwLock<EngineSnapshot>>,
    cancel: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl EngineHandle {
    /// Returns the latest immutable snapshot of engine state.
    pub fn snapshot(&self) -> EngineSnapshot {
        self.snapshot
            .read()
            .expect("engine snapshot lock poisoned")
            .clone()
    }

    /// Sends a control command to the running engine.
    pub fn send(&self, cmd: EngineCommand) -> Result<(), EngineError> {
        if matches!(cmd, EngineCommand::Shutdown) {
            self.cancel.store(true, Ordering::SeqCst);
        }
        self.command_tx
            .send(cmd)
            .map_err(|_| EngineError::ChannelClosed)
    }

    /// Returns a cloned command sender for signal handlers or auxiliary controllers.
    pub fn command_sender(&self) -> mpsc::Sender<EngineCommand> {
        self.command_tx.clone()
    }

    /// Returns the shared cancellation flag for signal handlers and frontends.
    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    /// Returns `true` once engine shutdown has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// Requests engine shutdown and waits for the engine thread to finish cleanup.
    pub fn shutdown(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        let _ = self.command_tx.send(EngineCommand::Shutdown);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Spawns the headless route optimizer engine on a dedicated worker thread.
pub fn spawn_engine(
    options: EngineOptions,
    platform: PlatformBackend,
) -> Result<EngineHandle, EngineError> {
    spawn_engine_with_prober(options, platform, probe_tcp_endpoint_cancellable)
}

/// Spawns the headless route optimizer engine with a custom probe function.
pub fn spawn_engine_with_prober<F>(
    options: EngineOptions,
    platform: PlatformBackend,
    prober: F,
) -> Result<EngineHandle, EngineError>
where
    F: Fn(IpAddr, u16, &ProbeConfig, &AtomicBool) -> ProbeMetrics + Send + Sync + 'static,
{
    let cancel = Arc::new(AtomicBool::new(false));
    let mut state = EngineState::initialize(options, platform, Arc::clone(&cancel), prober);
    let initial_snapshot = state.build_snapshot(true);

    let snapshot = Arc::new(RwLock::new(initial_snapshot));
    let worker_snapshot = Arc::clone(&snapshot);
    let worker_cancel = Arc::clone(&cancel);
    let (command_tx, command_rx) = mpsc::channel();

    let join_handle = thread::Builder::new()
        .name("routeopt-engine".to_string())
        .spawn(move || {
            state.run(command_rx, &worker_snapshot);
            state.finish(&worker_snapshot);
        })
        .map_err(|err| EngineError::Platform(PlatformError::Io(err)))?;

    Ok(EngineHandle {
        command_tx,
        snapshot,
        cancel: worker_cancel,
        join_handle: Some(join_handle),
    })
}

struct EngineState<F> {
    config: AppConfig,
    config_dir: PathBuf,
    dry_run: bool,
    auto_block: bool,
    platform: PlatformBackend,
    blocker_active: bool,
    applied_ips: HashSet<AppliedIpKey>,
    applied_subnets: HashSet<AppliedSubnetKey>,
    target_states: HashMap<String, TargetInfo>,
    runtime_overrides: HashMap<String, PathBuf>,
    nodes: HashMap<NodeKey, NodeRecord>,
    /// Successes and attempts of each node's most recent probes, oldest first.
    loss_windows: HashMap<NodeKey, VecDeque<(usize, usize)>>,
    subnets: HashMap<SubnetKey, SubnetRecord>,
    events: Vec<EngineEvent>,
    next_event_id: u64,
    known_sockets: HashSet<SocketKey>,
    last_restart_by_subnet: HashMap<(String, String), Instant>,
    last_monitor_error: Option<String>,
    cancel: Arc<AtomicBool>,
    prober: F,
}

impl<F> EngineState<F>
where
    F: Fn(IpAddr, u16, &ProbeConfig, &AtomicBool) -> ProbeMetrics + Send + Sync + 'static,
{
    fn initialize(
        mut options: EngineOptions,
        platform: PlatformBackend,
        cancel: Arc<AtomicBool>,
        prober: F,
    ) -> Self {
        options.config.targets = normalize_targets(options.config.targets);
        options.config.ports = normalize_ports(options.config.ports);

        let runtime_overrides: HashMap<String, PathBuf> = options
            .config
            .app_paths
            .iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.clone()))
            .collect();

        let mut state = Self {
            auto_block: options.config.auto_block,
            config: options.config,
            config_dir: options.config_dir,
            dry_run: options.dry_run,
            platform,
            blocker_active: false,
            applied_ips: HashSet::new(),
            applied_subnets: HashSet::new(),
            target_states: HashMap::new(),
            runtime_overrides,
            nodes: HashMap::new(),
            loss_windows: HashMap::new(),
            subnets: HashMap::new(),
            events: Vec::new(),
            next_event_id: 1,
            known_sockets: HashSet::new(),
            last_restart_by_subnet: HashMap::new(),
            last_monitor_error: None,
            cancel,
            prober,
        };

        let initial_targets = state.config.targets.clone();
        for target_name in initial_targets {
            state.init_target_state(&target_name);
        }

        state.initialize_blocker_if_needed();
        state
    }

    fn init_target_state(&mut self, target_name: &str) {
        let key = target_key(target_name);
        let override_path = self.runtime_overrides.get(&key).cloned();

        let executable = match self
            .platform
            .monitor
            .find_target_executable(target_name, override_path.as_deref())
        {
            Ok(Some(path)) => {
                self.push_event(
                    EventLevel::Info,
                    format!(
                        "Resolved target '{}' executable: {}",
                        target_name,
                        path.display()
                    ),
                );
                Some(path)
            }
            Ok(None) => {
                if let Some(invalid_path) = override_path {
                    self.runtime_overrides.remove(&key);
                    self.push_event(
                        EventLevel::Warn,
                        format!(
                            "Configured executable {} for target '{}' was not found; will auto-discover when it starts",
                            invalid_path.display(),
                            target_name
                        ),
                    );
                }
                None
            }
            Err(_) => None,
        };

        self.target_states.insert(
            key,
            TargetInfo {
                name: target_name.to_string(),
                pids: Vec::new(),
                executable,
            },
        );
    }

    fn initialize_blocker_if_needed(&mut self) {
        if self.dry_run {
            return;
        }

        match self.platform.blocker.initialize(&self.config.ports) {
            Ok(()) => {
                self.blocker_active = true;
            }
            Err(PlatformError::PermissionDenied(reason)) => {
                self.blocker_active = false;
                self.platform.info.is_elevated = false;
                self.push_event(
                    EventLevel::Warn,
                    format!(
                        "Administrator/sudo privileges required to manage firewall rules ({reason}); continuing in observe-only mode"
                    ),
                );
            }
            Err(PlatformError::Unsupported(reason)) => {
                self.blocker_active = false;
                self.push_event(
                    EventLevel::Warn,
                    format!(
                        "Firewall blocking is unsupported on this platform ({reason}); continuing in observe-only mode"
                    ),
                );
            }
            Err(err) => {
                self.blocker_active = false;
                self.push_event(
                    EventLevel::Error,
                    format!(
                        "Failed to initialize firewall backend ({err}); continuing in observe-only mode"
                    ),
                );
            }
        }
    }

    fn run(
        &mut self,
        command_rx: mpsc::Receiver<EngineCommand>,
        snapshot_lock: &Arc<RwLock<EngineSnapshot>>,
    ) {
        let mut next_poll_at = Instant::now();

        loop {
            if self.cancel.load(Ordering::SeqCst) {
                break;
            }

            let now_instant = Instant::now();
            if now_instant >= next_poll_at {
                self.poll_once();
                if self.cancel.load(Ordering::SeqCst) {
                    break;
                }
                self.publish_snapshot(snapshot_lock, true);
                let poll_interval = Duration::from_millis(self.config.poll_interval_ms.max(10));
                next_poll_at = Instant::now() + poll_interval;
                continue;
            }

            let wait = next_poll_at
                .saturating_duration_since(now_instant)
                .min(COMMAND_WAIT_SLICE);

            match command_rx.recv_timeout(wait) {
                Ok(cmd) => {
                    let should_stop = self.handle_command(cmd);
                    if should_stop || self.cancel.load(Ordering::SeqCst) {
                        break;
                    }
                    while let Ok(next_cmd) = command_rx.try_recv() {
                        if self.handle_command(next_cmd) || self.cancel.load(Ordering::SeqCst) {
                            return;
                        }
                    }
                    self.publish_snapshot(snapshot_lock, true);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    }

    fn finish(&mut self, snapshot_lock: &Arc<RwLock<EngineSnapshot>>) {
        let _ = self.platform.blocker.shutdown();
        self.applied_ips.clear();
        self.applied_subnets.clear();
        self.publish_snapshot(snapshot_lock, false);
    }

    fn handle_command(&mut self, cmd: EngineCommand) -> bool {
        match cmd {
            EngineCommand::PauseAutoBlock => {
                self.auto_block = false;
                self.config.auto_block = false;
                self.persist_config();
                self.push_event(EventLevel::Action, "Auto-block paused".to_string());
                false
            }
            EngineCommand::ResumeAutoBlock => {
                self.auto_block = true;
                self.config.auto_block = true;
                self.persist_config();
                self.push_event(EventLevel::Action, "Auto-block resumed".to_string());
                let now = Utc::now();
                self.expire_stale(now);
                self.restore_active_rules(now, false);
                false
            }
            EngineCommand::ToggleAutoBlock => {
                self.auto_block = !self.auto_block;
                self.config.auto_block = self.auto_block;
                self.persist_config();
                let status = if self.auto_block { "enabled" } else { "paused" };
                self.push_event(EventLevel::Action, format!("Auto-block {status}"));
                if self.auto_block {
                    let now = Utc::now();
                    self.expire_stale(now);
                    self.restore_active_rules(now, false);
                }
                false
            }
            EngineCommand::ManualBlockNode(raw_ip) => {
                self.handle_manual_block_node(raw_ip.to_canonical());
                false
            }
            EngineCommand::UnblockNode(raw_ip) => {
                self.handle_unblock_node(raw_ip.to_canonical());
                false
            }
            EngineCommand::ReprobeNode(raw_ip) => {
                self.handle_reprobe_node(raw_ip.to_canonical());
                false
            }
            EngineCommand::QuarantineSubnet(prefix) => {
                self.handle_manual_quarantine_subnet(&prefix);
                false
            }
            EngineCommand::UnblockSubnet(prefix) => {
                self.handle_unblock_subnet(&prefix);
                false
            }
            EngineCommand::ClearAll => {
                if !self.dry_run
                    && self.blocker_active
                    && let Err(err) = self.platform.blocker.clear_all()
                {
                    self.push_event(
                        EventLevel::Warn,
                        format!("Failed to clear firewall rules: {err}"),
                    );
                }
                self.nodes.clear();
                self.subnets.clear();
                self.applied_ips.clear();
                self.applied_subnets.clear();
                self.last_restart_by_subnet.clear();
                self.push_event(
                    EventLevel::Action,
                    "Cleared all tracked nodes, subnets, and session firewall rules".to_string(),
                );
                false
            }
            EngineCommand::AdjustMaxLatency(delta) => {
                self.config.max_latency_ms = (self.config.max_latency_ms + delta)
                    .clamp(MIN_LATENCY_THRESHOLD_MS, MAX_LATENCY_THRESHOLD_MS);
                self.persist_config();
                self.push_event(
                    EventLevel::Action,
                    format!(
                        "Adjusted max latency threshold to {:.0} ms",
                        self.config.max_latency_ms
                    ),
                );
                false
            }
            EngineCommand::AdjustMaxJitter(delta) => {
                self.config.max_jitter_ms = (self.config.max_jitter_ms + delta)
                    .clamp(MIN_JITTER_THRESHOLD_MS, MAX_JITTER_THRESHOLD_MS);
                self.persist_config();
                self.push_event(
                    EventLevel::Action,
                    format!(
                        "Adjusted max jitter threshold to {:.0} ms",
                        self.config.max_jitter_ms
                    ),
                );
                false
            }
            EngineCommand::SetCooldownMinutes(minutes) => {
                self.config.cooldown_minutes =
                    minutes.clamp(MIN_COOLDOWN_MINUTES, MAX_COOLDOWN_MINUTES);
                self.persist_config();
                self.push_event(
                    EventLevel::Action,
                    format!(
                        "Set session cooldown to {} minute(s)",
                        self.config.cooldown_minutes
                    ),
                );
                false
            }
            EngineCommand::ToggleIpv6 => {
                self.handle_toggle_ipv6();
                false
            }
            EngineCommand::ToggleSubnetQuarantine => {
                self.handle_toggle_subnet_quarantine();
                false
            }
            EngineCommand::ToggleRestartNetworkService => {
                self.config.restart_network_service = !self.config.restart_network_service;
                self.persist_config();
                let status = if self.config.restart_network_service {
                    "enabled"
                } else {
                    "disabled"
                };
                self.push_event(
                    EventLevel::Action,
                    format!("Network service restart {status}"),
                );
                false
            }
            EngineCommand::AddTarget(raw_name) => {
                self.handle_add_target(&raw_name);
                false
            }
            EngineCommand::RemoveTarget(raw_name) => {
                self.handle_remove_target(&raw_name);
                false
            }
            EngineCommand::SetPorts(ports) => {
                self.handle_set_ports(ports);
                false
            }
            EngineCommand::Shutdown => {
                self.cancel.store(true, Ordering::SeqCst);
                true
            }
        }
    }

    fn handle_manual_block_node(&mut self, ip: IpAddr) {
        let now = Utc::now();
        let cooldown = chrono::Duration::minutes(self.config.cooldown_minutes as i64);
        let prefix = subnet_prefix(ip);

        let mut matching_keys: Vec<NodeKey> = self
            .nodes
            .keys()
            .filter(|(_, _, node_ip)| *node_ip == ip)
            .cloned()
            .collect();
        matching_keys.sort();

        if matching_keys.is_empty() {
            let default_port = self.default_port();
            let (default_target, default_app_path) = self.default_target_and_path();
            let key = (target_key(&default_target), default_port, ip);
            self.nodes.insert(
                key.clone(),
                NodeRecord {
                    ip,
                    family: IpFamily::from_ip(ip),
                    subnet: prefix,
                    port: default_port,
                    target_name: default_target,
                    app_path: default_app_path,
                    status: NodeStatus::Normal,
                    metrics: None,
                    consecutive_bad: 0,
                    active_connections: 0,
                    first_seen: now,
                    last_seen: now,
                    last_probed: None,
                    blocked_at: None,
                    blocked_until: None,
                    block_reason: None,
                },
            );
            matching_keys.push(key);
        }

        for key in matching_keys {
            let (port, app_path) = {
                let Some(entry) = self.nodes.get_mut(&key) else {
                    continue;
                };
                entry.status = NodeStatus::Blocked;
                entry.blocked_at = Some(now);
                entry.blocked_until = Some(now + cooldown);
                entry.block_reason = Some("manual block".to_string());
                (entry.port, entry.app_path.clone())
            };

            if !self.dry_run && self.blocker_active {
                if let Err(err) = self.apply_block_ip(app_path.as_deref(), ip, port) {
                    self.push_event(
                        EventLevel::Warn,
                        format!("Failed to block node {ip}:{port}: {err}"),
                    );
                    continue;
                }
                self.push_event(
                    EventLevel::Action,
                    format!("Manually blocked node {ip}:{port}"),
                );
            } else {
                let mode = if self.dry_run {
                    "dry-run"
                } else {
                    "observe-only"
                };
                self.push_event(
                    EventLevel::Action,
                    format!("Manually marked node {ip}:{port} blocked [{mode}]"),
                );
            }
        }
        self.refresh_subnet_counts();
    }

    fn handle_unblock_node(&mut self, ip: IpAddr) {
        let mut matching_keys: Vec<NodeKey> = self
            .nodes
            .keys()
            .filter(|(_, _, node_ip)| *node_ip == ip)
            .cloned()
            .collect();
        matching_keys.sort();

        if matching_keys.is_empty() {
            let fallback_port = self.default_port();
            self.release_all_ip_rules(ip, None, fallback_port);
            self.push_event(EventLevel::Action, format!("Unblocked node {ip}"));
            return;
        }

        let mut rules_to_release: HashSet<AppliedIpKey> = HashSet::new();
        for key in &matching_keys {
            if let Some(node) = self.nodes.get_mut(key) {
                rules_to_release.insert((node.app_path.clone(), node.ip, node.port));
                node.status = NodeStatus::Expired;
                node.blocked_at = None;
                node.blocked_until = None;
                node.block_reason = None;
                node.consecutive_bad = 0;
            }
        }
        for applied in &self.applied_ips {
            if applied.1 == ip {
                rules_to_release.insert(applied.clone());
            }
        }

        let mut ordered_rules: Vec<AppliedIpKey> = rules_to_release.into_iter().collect();
        ordered_rules.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.0.cmp(&b.0))
        });
        for (app_path, rule_ip, port) in ordered_rules {
            self.release_exact_ip_rule(app_path.as_deref(), rule_ip, port);
        }

        self.refresh_subnet_counts();
        self.push_event(EventLevel::Action, format!("Unblocked node {ip}"));
    }

    fn handle_reprobe_node(&mut self, ip: IpAddr) {
        if self.cancel.load(Ordering::SeqCst) {
            return;
        }

        let mut matching_keys: Vec<NodeKey> = self
            .nodes
            .keys()
            .filter(|(_, _, node_ip)| *node_ip == ip)
            .cloned()
            .collect();
        matching_keys.sort();

        let entries: Vec<(NodeKey, ActiveEndpointMeta, usize, bool)> = if matching_keys.is_empty() {
            let default_port = self.default_port();
            let (default_target, default_app_path) = self.default_target_and_path();
            let key = (target_key(&default_target), default_port, ip);
            vec![(
                key,
                ActiveEndpointMeta {
                    port: default_port,
                    target_name: default_target,
                    app_path: default_app_path,
                },
                0,
                false,
            )]
        } else {
            matching_keys
                .into_iter()
                .filter_map(|key| {
                    let node = self.nodes.get(&key)?;
                    Some((
                        key,
                        ActiveEndpointMeta {
                            port: node.port,
                            target_name: node.target_name.clone(),
                            app_path: node.app_path.clone(),
                        },
                        node.active_connections,
                        node.status == NodeStatus::Blocked,
                    ))
                })
                .collect()
        };

        let mut entries_by_port: BTreeMap<u16, Vec<(NodeKey, ActiveEndpointMeta, usize, bool)>> =
            BTreeMap::new();
        for entry in entries {
            entries_by_port.entry(entry.1.port).or_default().push(entry);
        }

        let probe_cfg = ProbeConfig {
            count: self.config.probe_count,
            timeout: Duration::from_millis(self.config.probe_timeout_ms),
        };

        for (port, port_entries) in entries_by_port {
            let Some((metrics, confirmed_bad)) = probe_and_confirm_endpoint(
                ip,
                port,
                &probe_cfg,
                &self.config,
                &self.cancel,
                &self.prober,
            ) else {
                return;
            };

            let baseline_ms = self.baseline_latency_ms();
            let mut rules_to_release: HashSet<AppliedIpKey> = HashSet::new();
            let mut last_status = NodeStatus::Normal;

            for (key, meta, active_connections, was_blocked) in port_entries {
                self.apply_probe_outcome(
                    key.clone(),
                    &meta,
                    metrics,
                    confirmed_bad,
                    active_connections,
                    baseline_ms,
                );
                if let Some(node) = self.nodes.get(&key) {
                    last_status = node.status;
                }
                if !confirmed_bad && was_blocked {
                    rules_to_release.insert((meta.app_path, ip, port));
                }
            }

            if !confirmed_bad {
                let mut ordered_rules: Vec<AppliedIpKey> = rules_to_release.into_iter().collect();
                ordered_rules.sort_by(|a, b| {
                    a.1.cmp(&b.1)
                        .then_with(|| a.2.cmp(&b.2))
                        .then_with(|| a.0.cmp(&b.0))
                });
                for (app_path, rule_ip, rule_port) in ordered_rules {
                    self.release_ip_rule_if_unused(app_path.as_deref(), rule_ip, rule_port);
                }

                let median = metrics
                    .median_ms
                    .map(|v| format!("{v:.1}ms"))
                    .unwrap_or_else(|| "-".to_string());
                self.push_event(
                    EventLevel::Info,
                    format!("Re-probed node {ip}:{port} -> {last_status} (median {median})"),
                );
            }
        }

        self.refresh_subnet_counts();
    }

    fn handle_manual_quarantine_subnet(&mut self, raw_prefix: &str) {
        let prefix = raw_prefix.trim();
        let Some((addr, _prefix_len)) = parse_subnet_prefix(prefix) else {
            self.push_event(
                EventLevel::Warn,
                format!("Invalid subnet CIDR '{raw_prefix}'"),
            );
            return;
        };

        let now = Utc::now();
        let cooldown = chrono::Duration::minutes(self.config.cooldown_minutes as i64);
        let family = IpFamily::from_ip(addr);

        let mut scopes: BTreeMap<(String, u16), (String, Option<PathBuf>)> = BTreeMap::new();
        for (key, subnet) in &self.subnets {
            if key.2 == prefix {
                scopes.insert(
                    (key.0.clone(), key.1),
                    (subnet.target_name.clone(), subnet.app_path.clone()),
                );
            }
        }
        if scopes.is_empty() {
            for (key, node) in &self.nodes {
                if node.subnet == prefix {
                    scopes
                        .entry((key.0.clone(), key.1))
                        .or_insert_with(|| (node.target_name.clone(), node.app_path.clone()));
                }
            }
        }
        if scopes.is_empty() {
            let (target, path) = self.default_target_and_path();
            scopes.insert((target_key(&target), self.default_port()), (target, path));
        }

        let supports_subnet = self
            .platform
            .blocker
            .capabilities()
            .supports_subnet_blocking;

        for ((t_key, port), (target_name, app_path)) in scopes {
            let dead_count = self.dead_node_count_in_subnet(&t_key, port, prefix);
            let subnet_key: SubnetKey = (t_key, port, prefix.to_string());
            let record = self
                .subnets
                .entry(subnet_key)
                .or_insert_with(|| SubnetRecord {
                    prefix: prefix.to_string(),
                    family,
                    port,
                    target_name: target_name.clone(),
                    app_path: app_path.clone(),
                    bad_node_count: dead_count,
                    quarantined: false,
                    quarantined_at: None,
                    quarantined_until: None,
                    reason: None,
                });
            record.bad_node_count = dead_count;
            record.quarantined = true;
            record.quarantined_at = Some(now);
            record.quarantined_until = Some(now + cooldown);
            record.reason = Some("manual quarantine".to_string());

            if !self.dry_run && self.blocker_active {
                if !supports_subnet {
                    self.push_event(
                        EventLevel::Warn,
                        format!(
                            "Backend does not support subnet blocking; marked {prefix} quarantined in memory only"
                        ),
                    );
                    continue;
                }
                if let Err(err) = self.apply_block_subnet(app_path.as_deref(), prefix, port) {
                    self.push_event(
                        EventLevel::Warn,
                        format!("Failed to quarantine subnet {prefix}: {err}"),
                    );
                    continue;
                }
                self.push_event(
                    EventLevel::Action,
                    format!("Quarantined subnet {prefix} (manual quarantine)"),
                );
            } else {
                let mode = if self.dry_run {
                    "dry-run"
                } else {
                    "observe-only"
                };
                self.push_event(
                    EventLevel::Action,
                    format!("Marked subnet {prefix} quarantined [{mode}] (manual quarantine)"),
                );
            }
        }
    }

    fn handle_unblock_subnet(&mut self, raw_prefix: &str) {
        let prefix = raw_prefix.trim();
        if prefix.is_empty() {
            return;
        }

        let mut matching_keys: Vec<SubnetKey> = self
            .subnets
            .keys()
            .filter(|(_, _, subnet_prefix)| subnet_prefix == prefix)
            .cloned()
            .collect();
        matching_keys.sort();

        if matching_keys.is_empty() {
            let fallback_port = self.default_port();
            self.release_all_subnet_rules(prefix, None, fallback_port);
            self.push_event(EventLevel::Action, format!("Unblocked subnet {prefix}"));
            return;
        }

        let mut rules_to_release: HashSet<AppliedSubnetKey> = HashSet::new();
        for key in &matching_keys {
            if let Some(subnet) = self.subnets.get_mut(key) {
                rules_to_release.insert((
                    subnet.app_path.clone(),
                    subnet.prefix.clone(),
                    subnet.port,
                ));
                subnet.quarantined = false;
                subnet.quarantined_at = None;
                subnet.quarantined_until = None;
                subnet.reason = None;
            }
        }
        for applied in &self.applied_subnets {
            if applied.1 == prefix {
                rules_to_release.insert(applied.clone());
            }
        }

        let mut ordered_rules: Vec<AppliedSubnetKey> = rules_to_release.into_iter().collect();
        ordered_rules.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.0.cmp(&b.0))
        });
        for (app_path, rule_prefix, port) in ordered_rules {
            self.release_exact_subnet_rule(app_path.as_deref(), &rule_prefix, port);
        }

        self.push_event(EventLevel::Action, format!("Unblocked subnet {prefix}"));
    }

    fn handle_toggle_ipv6(&mut self) {
        self.config.enable_ipv6 = !self.config.enable_ipv6;
        if !self.config.enable_ipv6 {
            let ipv6_nodes: Vec<(NodeKey, Option<PathBuf>, IpAddr, u16)> = self
                .nodes
                .iter()
                .filter(|(_, n)| n.family == IpFamily::V6 && n.status == NodeStatus::Blocked)
                .map(|(k, n)| (k.clone(), n.app_path.clone(), n.ip, n.port))
                .collect();
            for (key, _, _, _) in &ipv6_nodes {
                if let Some(node) = self.nodes.get_mut(key) {
                    node.status = NodeStatus::Expired;
                    node.blocked_at = None;
                    node.blocked_until = None;
                    node.block_reason = None;
                    node.consecutive_bad = 0;
                }
            }
            let mut ip_rules: Vec<AppliedIpKey> = ipv6_nodes
                .into_iter()
                .map(|(_, app_path, ip, port)| (app_path, ip, port))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            ip_rules.sort_by(|a, b| {
                a.1.cmp(&b.1)
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.0.cmp(&b.0))
            });
            for (app_path, ip, port) in ip_rules {
                self.release_ip_rule_if_unused(app_path.as_deref(), ip, port);
            }

            let ipv6_subnets: Vec<(SubnetKey, Option<PathBuf>, String, u16)> = self
                .subnets
                .iter()
                .filter(|(_, s)| s.family == IpFamily::V6 && s.quarantined)
                .map(|(k, s)| (k.clone(), s.app_path.clone(), s.prefix.clone(), s.port))
                .collect();
            for (key, _, _, _) in &ipv6_subnets {
                if let Some(subnet) = self.subnets.get_mut(key) {
                    subnet.quarantined = false;
                    subnet.quarantined_at = None;
                    subnet.quarantined_until = None;
                    subnet.reason = None;
                }
            }
            let mut subnet_rules: Vec<AppliedSubnetKey> = ipv6_subnets
                .into_iter()
                .map(|(_, app_path, prefix, port)| (app_path, prefix, port))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            subnet_rules.sort_by(|a, b| {
                a.1.cmp(&b.1)
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.0.cmp(&b.0))
            });
            for (app_path, prefix, port) in subnet_rules {
                self.release_subnet_rule_if_unused(app_path.as_deref(), &prefix, port);
            }
            self.refresh_subnet_counts();
        }

        self.persist_config();
        let status = if self.config.enable_ipv6 {
            "enabled"
        } else {
            "disabled"
        };
        self.push_event(EventLevel::Action, format!("IPv6 monitoring {status}"));
        if self.config.enable_ipv6 {
            let now = Utc::now();
            self.expire_stale(now);
            self.restore_active_rules(now, false);
        }
    }

    fn handle_toggle_subnet_quarantine(&mut self) {
        self.config.subnet_quarantine = !self.config.subnet_quarantine;
        if !self.config.subnet_quarantine {
            let active_subnets: Vec<(SubnetKey, Option<PathBuf>, String, u16)> = self
                .subnets
                .iter()
                .filter(|(_, s)| s.quarantined)
                .map(|(k, s)| (k.clone(), s.app_path.clone(), s.prefix.clone(), s.port))
                .collect();
            for (key, _, _, _) in &active_subnets {
                if let Some(subnet) = self.subnets.get_mut(key) {
                    subnet.quarantined = false;
                    subnet.quarantined_at = None;
                    subnet.quarantined_until = None;
                    subnet.reason = None;
                }
            }
            let mut subnet_rules: Vec<AppliedSubnetKey> = active_subnets
                .into_iter()
                .map(|(_, app_path, prefix, port)| (app_path, prefix, port))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            subnet_rules.sort_by(|a, b| {
                a.1.cmp(&b.1)
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.0.cmp(&b.0))
            });
            for (app_path, prefix, port) in subnet_rules {
                self.release_subnet_rule_if_unused(app_path.as_deref(), &prefix, port);
            }
        }

        self.persist_config();
        let status = if self.config.subnet_quarantine {
            "enabled"
        } else {
            "disabled"
        };
        self.push_event(EventLevel::Action, format!("Subnet quarantine {status}"));
        if self.config.subnet_quarantine {
            let now = Utc::now();
            self.expire_stale(now);
            self.reevaluate_all_subnet_escalations(now);
            self.restore_active_rules(now, false);
        }
    }

    fn handle_add_target(&mut self, raw_name: &str) {
        let name = raw_name.trim();
        if name.is_empty() {
            self.push_event(EventLevel::Warn, "Target name cannot be empty".to_string());
            return;
        }
        let key = target_key(name);
        if self
            .config
            .targets
            .iter()
            .any(|existing| target_key(existing) == key)
        {
            self.push_event(
                EventLevel::Info,
                format!("Target '{name}' is already configured"),
            );
            return;
        }

        self.config.targets.push(name.to_string());
        if let Some(override_path) = lookup_app_path(&self.config.app_paths, name) {
            self.runtime_overrides.insert(key, override_path);
        }
        self.init_target_state(name);
        self.persist_config();
        self.push_event(EventLevel::Info, format!("Added target '{name}'"));
    }

    fn handle_remove_target(&mut self, raw_name: &str) {
        let key = target_key(raw_name.trim());
        let Some(pos) = self
            .config
            .targets
            .iter()
            .position(|existing| target_key(existing) == key)
        else {
            return;
        };

        let removed = self.config.targets.remove(pos);
        self.target_states.remove(&key);
        self.runtime_overrides.remove(&key);

        let removed_nodes: Vec<(NodeKey, Option<PathBuf>, IpAddr, u16, bool)> = self
            .nodes
            .iter()
            .filter(|((t_key, _, _), _)| t_key == &key)
            .map(|(k, n)| {
                (
                    k.clone(),
                    n.app_path.clone(),
                    n.ip,
                    n.port,
                    n.status == NodeStatus::Blocked,
                )
            })
            .collect();
        for (node_key, _, _, _, _) in &removed_nodes {
            self.nodes.remove(node_key);
        }
        for (_, app_path, ip, port, was_blocked) in removed_nodes {
            let applied_key = (app_path.clone(), ip, port);
            if was_blocked || self.applied_ips.contains(&applied_key) {
                self.release_ip_rule_if_unused(app_path.as_deref(), ip, port);
            }
        }

        let removed_subnets: Vec<(SubnetKey, Option<PathBuf>, String, u16, bool)> = self
            .subnets
            .iter()
            .filter(|((t_key, _, _), _)| t_key == &key)
            .map(|(k, s)| {
                (
                    k.clone(),
                    s.app_path.clone(),
                    s.prefix.clone(),
                    s.port,
                    s.quarantined,
                )
            })
            .collect();
        for (subnet_key, _, _, _, _) in &removed_subnets {
            self.subnets.remove(subnet_key);
        }
        for (_, app_path, prefix, port, was_quarantined) in removed_subnets {
            let applied_key = (app_path.clone(), prefix.clone(), port);
            if was_quarantined || self.applied_subnets.contains(&applied_key) {
                self.release_subnet_rule_if_unused(app_path.as_deref(), &prefix, port);
            }
        }

        self.known_sockets.retain(|(t_key, ..)| t_key != &key);
        self.last_restart_by_subnet
            .retain(|(_, t), _| target_key(t) != key);
        self.refresh_subnet_counts();
        self.persist_config();
        self.push_event(EventLevel::Info, format!("Removed target '{removed}'"));
    }

    fn handle_set_ports(&mut self, raw_ports: Vec<u16>) {
        let ports = normalize_ports(raw_ports);
        self.config.ports = ports.clone();
        self.persist_config();

        // Release and expire nodes/subnets on ports removed from config.
        let removed_port_nodes: Vec<(NodeKey, Option<PathBuf>, IpAddr, u16)> = self
            .nodes
            .iter()
            .filter(|(_, n)| {
                n.status == NodeStatus::Blocked && !self.config.ports.contains(&n.port)
            })
            .map(|(k, n)| (k.clone(), n.app_path.clone(), n.ip, n.port))
            .collect();
        for (key, _, _, _) in &removed_port_nodes {
            if let Some(node) = self.nodes.get_mut(key) {
                node.status = NodeStatus::Expired;
                node.blocked_at = None;
                node.blocked_until = None;
                node.block_reason = None;
                node.consecutive_bad = 0;
            }
        }
        let mut ip_rules: Vec<AppliedIpKey> = removed_port_nodes
            .into_iter()
            .map(|(_, app_path, ip, port)| (app_path, ip, port))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        ip_rules.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.0.cmp(&b.0))
        });
        for (app_path, ip, port) in ip_rules {
            self.release_ip_rule_if_unused(app_path.as_deref(), ip, port);
        }

        let removed_port_subnets: Vec<(SubnetKey, Option<PathBuf>, String, u16)> = self
            .subnets
            .iter()
            .filter(|(_, s)| s.quarantined && !self.config.ports.contains(&s.port))
            .map(|(k, s)| (k.clone(), s.app_path.clone(), s.prefix.clone(), s.port))
            .collect();
        for (key, _, _, _) in &removed_port_subnets {
            if let Some(subnet) = self.subnets.get_mut(key) {
                subnet.quarantined = false;
                subnet.quarantined_at = None;
                subnet.quarantined_until = None;
                subnet.reason = None;
            }
        }
        let mut subnet_rules: Vec<AppliedSubnetKey> = removed_port_subnets
            .into_iter()
            .map(|(_, app_path, prefix, port)| (app_path, prefix, port))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        subnet_rules.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.0.cmp(&b.0))
        });
        for (app_path, prefix, port) in subnet_rules {
            self.release_subnet_rule_if_unused(app_path.as_deref(), &prefix, port);
        }
        self.refresh_subnet_counts();

        if !self.dry_run && self.blocker_active {
            match self.platform.blocker.initialize(&self.config.ports) {
                Ok(()) => {
                    self.applied_ips.clear();
                    self.applied_subnets.clear();
                    let now = Utc::now();
                    self.expire_stale(now);
                    self.restore_active_rules(now, true);
                }
                Err(PlatformError::PermissionDenied(reason)) => {
                    self.blocker_active = false;
                    self.platform.info.is_elevated = false;
                    self.push_event(
                        EventLevel::Warn,
                        format!(
                            "Administrator/sudo privileges required to update firewall ports ({reason}); continuing in observe-only mode"
                        ),
                    );
                }
                Err(err) => {
                    self.push_event(
                        EventLevel::Warn,
                        format!("Failed to re-initialize firewall backend for new ports: {err}"),
                    );
                }
            }
        }

        self.push_event(
            EventLevel::Action,
            format!("Updated monitored ports to {ports:?}"),
        );
    }

    fn poll_once(&mut self) {
        if self.cancel.load(Ordering::SeqCst) {
            return;
        }
        let now = Utc::now();
        self.expire_stale(now);

        let configured_targets = self.config.targets.clone();
        let mut all_connections = Vec::new();
        let mut monitor_failed = false;

        for target_name in &configured_targets {
            if self.cancel.load(Ordering::SeqCst) {
                return;
            }
            let key = target_key(target_name);
            let had_pids = self
                .target_states
                .get(&key)
                .is_some_and(|info| !info.pids.is_empty());

            let pids = match self.platform.monitor.find_target_pids(target_name) {
                Ok(mut pids) => {
                    pids.sort_unstable();
                    pids.dedup();
                    pids
                }
                Err(err) => {
                    monitor_failed = true;
                    let message =
                        format!("Failed to inspect target '{target_name}' processes: {err}");
                    if self.last_monitor_error.as_deref() != Some(&message) {
                        self.push_event(EventLevel::Warn, message.clone());
                        self.last_monitor_error = Some(message);
                    }
                    continue;
                }
            };

            let has_pids = !pids.is_empty();
            if !had_pids && has_pids {
                self.push_event(
                    EventLevel::Info,
                    format!("Detected target '{target_name}' (PIDs: {pids:?})"),
                );
            } else if had_pids && !has_pids {
                self.push_event(EventLevel::Info, format!("Target '{target_name}' exited"));
            }

            let entry = self
                .target_states
                .entry(key.clone())
                .or_insert_with(|| TargetInfo {
                    name: target_name.clone(),
                    pids: Vec::new(),
                    executable: None,
                });
            entry.pids = pids.clone();

            let mut executable = entry.executable.clone();
            if executable.is_none()
                && has_pids
                && let Ok(Some(path)) = self
                    .platform
                    .monitor
                    .find_target_executable(target_name, None)
            {
                if let Some(info) = self.target_states.get_mut(&key) {
                    info.executable = Some(path.clone());
                }
                executable = Some(path.clone());
                self.push_event(
                    EventLevel::Info,
                    format!(
                        "Discovered target '{}' executable: {}",
                        target_name,
                        path.display()
                    ),
                );
                self.rescope_target_rules(target_name, &path);
            }

            if !has_pids {
                continue;
            }

            match self.platform.monitor.list_tcp_connections(
                target_name,
                &pids,
                executable.as_deref(),
                &self.config.ports,
            ) {
                Ok(conns) => all_connections.extend(conns),
                Err(err) => {
                    monitor_failed = true;
                    let message =
                        format!("Failed to list TCP connections for '{target_name}': {err}");
                    if self.last_monitor_error.as_deref() != Some(&message) {
                        self.push_event(EventLevel::Warn, message.clone());
                        self.last_monitor_error = Some(message);
                    }
                }
            }
        }

        if !monitor_failed {
            self.last_monitor_error = None;
        }

        if self.cancel.load(Ordering::SeqCst) {
            return;
        }

        let mut active_counts: HashMap<NodeKey, usize> = HashMap::new();
        let mut active_meta: HashMap<NodeKey, ActiveEndpointMeta> = HashMap::new();
        let mut current_sockets: HashSet<SocketKey> = HashSet::new();
        let mut new_keys: HashSet<NodeKey> = HashSet::new();

        for conn in all_connections {
            let remote_ip = conn.remote_ip.to_canonical();
            if !self.config.ports.contains(&conn.remote_port) || !is_public_ip(remote_ip) {
                continue;
            }
            if !self.config.enable_ipv6 && remote_ip.is_ipv6() {
                continue;
            }

            let t_key = target_key(&conn.target_name);
            let resolved_path = conn.app_path.or_else(|| {
                self.target_states
                    .get(&t_key)
                    .and_then(|t| t.executable.clone())
            });

            let node_key: NodeKey = (t_key.clone(), conn.remote_port, remote_ip);
            *active_counts.entry(node_key.clone()).or_insert(0) += 1;
            active_meta
                .entry(node_key.clone())
                .or_insert_with(|| ActiveEndpointMeta {
                    port: conn.remote_port,
                    target_name: conn.target_name,
                    app_path: resolved_path,
                });

            let socket_key: SocketKey = (
                t_key,
                conn.pid,
                conn.local_port,
                remote_ip,
                conn.remote_port,
            );
            if !self.known_sockets.contains(&socket_key) {
                new_keys.insert(node_key);
            }
            current_sockets.insert(socket_key);
        }
        self.known_sockets = current_sockets;

        for node in self.nodes.values_mut() {
            node.active_connections = 0;
        }
        let mut rescope_blocked_nodes: Vec<(Option<PathBuf>, PathBuf, IpAddr, u16)> = Vec::new();
        for (node_key, &count) in &active_counts {
            if let Some(node) = self.nodes.get_mut(node_key) {
                node.active_connections = count;
                node.last_seen = now;
                if let Some(meta) = active_meta.get(node_key) {
                    if !meta.target_name.is_empty() {
                        node.target_name = meta.target_name.clone();
                    }
                    if let Some(new_path) = &meta.app_path
                        && node.app_path.as_ref() != Some(new_path)
                    {
                        let old_path = node.app_path.clone();
                        node.app_path = Some(new_path.clone());
                        if node.status == NodeStatus::Blocked {
                            rescope_blocked_nodes.push((
                                old_path,
                                new_path.clone(),
                                node.ip,
                                node.port,
                            ));
                        }
                    }
                }
            }
        }
        if !self.dry_run && self.blocker_active {
            for (old_path, new_path, ip, port) in rescope_blocked_nodes {
                self.release_ip_rule_if_unused(old_path.as_deref(), ip, port);
                let _ = self.apply_block_ip(Some(new_path.as_path()), ip, port);
            }
        }

        self.handle_quarantined_subnet_traffic(&active_meta, &new_keys);

        let reprobe_cutoff =
            now - chrono::Duration::milliseconds(self.config.reprobe_interval_ms as i64);
        let mut candidates: Vec<NodeKey> = Vec::new();
        let mut due: Vec<(DateTime<Utc>, NodeKey)> = Vec::new();
        for node_key in active_counts.keys() {
            match self.nodes.get(node_key) {
                Some(node) if node.status == NodeStatus::Blocked => {}
                Some(node) if node.status != NodeStatus::Expired => match node.last_probed {
                    Some(probed) if probed > reprobe_cutoff => {}
                    Some(probed) => due.push((probed, node_key.clone())),
                    None => candidates.push(node_key.clone()),
                },
                _ => candidates.push(node_key.clone()),
            }
        }
        // Re-checks take the longest-waiting nodes first, a batch per poll, so a large node set
        // cannot hold up the loop.
        due.sort();
        candidates.extend(
            due.into_iter()
                .take(PROBE_CONCURRENCY)
                .map(|(_, node_key)| node_key),
        );
        candidates.sort();

        if !candidates.is_empty() && !self.cancel.load(Ordering::SeqCst) {
            self.probe_and_evaluate_candidates(&candidates, &active_counts, &active_meta);
        }

        self.loss_windows
            .retain(|node_key, _| self.nodes.contains_key(node_key));
        self.refresh_subnet_counts();
    }

    fn rescope_target_rules(&mut self, target_name: &str, app_path: &Path) {
        let key = target_key(target_name);
        let nodes_to_rescope: Vec<(NodeKey, IpAddr, u16, bool)> = self
            .nodes
            .iter()
            .filter(|((t_key, _, _), n)| t_key == &key && n.app_path.is_none())
            .map(|(k, n)| (k.clone(), n.ip, n.port, n.status == NodeStatus::Blocked))
            .collect();

        for (node_key, _, _, _) in &nodes_to_rescope {
            if let Some(node) = self.nodes.get_mut(node_key) {
                node.app_path = Some(app_path.to_path_buf());
            }
        }
        if !self.dry_run && self.blocker_active {
            for (_, ip, port, is_blocked) in nodes_to_rescope {
                if is_blocked {
                    self.release_ip_rule_if_unused(None, ip, port);
                    let _ = self.apply_block_ip(Some(app_path), ip, port);
                }
            }
        }

        let subnets_to_rescope: Vec<(SubnetKey, String, u16, bool)> = self
            .subnets
            .iter()
            .filter(|((t_key, _, _), s)| t_key == &key && s.app_path.is_none())
            .map(|(k, s)| (k.clone(), s.prefix.clone(), s.port, s.quarantined))
            .collect();

        for (subnet_key, _, _, _) in &subnets_to_rescope {
            if let Some(subnet) = self.subnets.get_mut(subnet_key) {
                subnet.app_path = Some(app_path.to_path_buf());
            }
        }
        if !self.dry_run && self.blocker_active {
            for (_, prefix, port, is_quarantined) in subnets_to_rescope {
                if is_quarantined {
                    self.release_subnet_rule_if_unused(None, &prefix, port);
                    let _ = self.apply_block_subnet(Some(app_path), &prefix, port);
                }
            }
        }
    }

    fn handle_quarantined_subnet_traffic(
        &mut self,
        active_meta: &HashMap<NodeKey, ActiveEndpointMeta>,
        new_keys: &HashSet<NodeKey>,
    ) {
        struct QuarantinedSubnetHit {
            app_path: Option<PathBuf>,
            target_name: String,
            had_new_socket: bool,
        }

        let mut quarantined_hits: HashMap<SubnetKey, QuarantinedSubnetHit> = HashMap::new();

        for (node_key, meta) in active_meta {
            let (t_key, port, ip) = node_key;
            let prefix = subnet_prefix(*ip);
            let subnet_key: SubnetKey = (t_key.clone(), *port, prefix);
            if let Some(subnet) = self.subnets.get(&subnet_key)
                && subnet.quarantined
            {
                let entry =
                    quarantined_hits
                        .entry(subnet_key)
                        .or_insert_with(|| QuarantinedSubnetHit {
                            app_path: subnet.app_path.clone(),
                            target_name: meta.target_name.clone(),
                            had_new_socket: false,
                        });
                if new_keys.contains(node_key) {
                    entry.had_new_socket = true;
                }
            }
        }

        if quarantined_hits.is_empty() {
            return;
        }

        let supports_subnet = self
            .platform
            .blocker
            .capabilities()
            .supports_subnet_blocking;

        let mut ordered_hits: Vec<(SubnetKey, QuarantinedSubnetHit)> =
            quarantined_hits.into_iter().collect();
        ordered_hits.sort_by(|a, b| a.0.cmp(&b.0));

        for (
            (t_key, port, prefix),
            QuarantinedSubnetHit {
                app_path,
                target_name,
                had_new_socket,
            },
        ) in ordered_hits
        {
            if self.auto_block
                && !self.dry_run
                && self.blocker_active
                && self.config.subnet_quarantine
                && supports_subnet
                && let Err(err) = self.apply_block_subnet(app_path.as_deref(), &prefix, port)
            {
                self.push_event(
                    EventLevel::Warn,
                    format!("Failed to apply subnet quarantine for {prefix}: {err}"),
                );
            }

            if had_new_socket && self.config.restart_network_service && !self.dry_run {
                let rate_key = (prefix.clone(), t_key.clone());
                let rate_limited = self
                    .last_restart_by_subnet
                    .get(&rate_key)
                    .is_some_and(|last| last.elapsed() < NETWORK_RESTART_COOLDOWN);
                if !rate_limited {
                    let pids = self
                        .target_states
                        .get(&t_key)
                        .map(|t| t.pids.clone())
                        .unwrap_or_default();
                    if pids.is_empty() {
                        continue;
                    }
                    self.last_restart_by_subnet.insert(rate_key, Instant::now());
                    match self
                        .platform
                        .process_helper
                        .restart_network_service(&target_name, &pids)
                    {
                        Ok(count) => {
                            self.push_event(
                                EventLevel::Action,
                                format!(
                                    "Restarted {count} network service process(es) for '{target_name}' after new connection hit quarantined subnet {prefix}"
                                ),
                            );
                        }
                        Err(err) => {
                            self.push_event(
                                EventLevel::Warn,
                                format!(
                                    "Failed to restart network service for '{target_name}' on quarantined subnet {prefix}: {err}"
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    fn probe_and_evaluate_candidates(
        &mut self,
        candidates: &[NodeKey],
        active_counts: &HashMap<NodeKey, usize>,
        active_meta: &HashMap<NodeKey, ActiveEndpointMeta>,
    ) {
        let probe_cfg = ProbeConfig {
            count: self.config.probe_count,
            timeout: Duration::from_millis(self.config.probe_timeout_ms),
        };
        let default_port = self.default_port();

        let mut unique_endpoints: Vec<(IpAddr, u16)> = candidates
            .iter()
            .map(|(_, port, ip)| (*ip, *port))
            .collect();
        unique_endpoints.sort_unstable();
        unique_endpoints.dedup();

        let mut probe_results: HashMap<(IpAddr, u16), (ProbeMetrics, bool)> =
            HashMap::with_capacity(unique_endpoints.len());

        for chunk in unique_endpoints.chunks(PROBE_CONCURRENCY) {
            if self.cancel.load(Ordering::SeqCst) {
                return;
            }

            let config = &self.config;
            let cancel = &self.cancel;
            let prober = &self.prober;

            let results: Vec<Option<(IpAddr, u16, ProbeMetrics, bool)>> = thread::scope(|scope| {
                let mut handles = Vec::with_capacity(chunk.len());
                for &(ip, port) in chunk {
                    handles.push(scope.spawn(move || {
                        probe_and_confirm_endpoint(ip, port, &probe_cfg, config, cancel, prober)
                            .map(|(metrics, confirmed)| (ip, port, metrics, confirmed))
                    }));
                }

                handles
                    .into_iter()
                    .map(|handle| handle.join().ok().flatten())
                    .collect()
            });

            if self.cancel.load(Ordering::SeqCst) {
                return;
            }

            for (ip, port, metrics, confirmed_bad) in results.into_iter().flatten() {
                probe_results.insert((ip, port), (metrics, confirmed_bad));
            }
        }

        let baseline_ms = self.baseline_latency_ms();
        let (default_target, default_app_path) = self.default_target_and_path();
        for node_key in candidates {
            let Some(&(metrics, confirmed_bad)) = probe_results.get(&(node_key.2, node_key.1))
            else {
                continue;
            };
            let active = active_counts.get(node_key).copied().unwrap_or(0);
            let meta = active_meta
                .get(node_key)
                .cloned()
                .unwrap_or_else(|| ActiveEndpointMeta {
                    port: if node_key.1 > 0 {
                        node_key.1
                    } else {
                        default_port
                    },
                    target_name: default_target.clone(),
                    app_path: default_app_path.clone(),
                });
            self.apply_probe_outcome(
                node_key.clone(),
                &meta,
                metrics,
                confirmed_bad,
                active,
                baseline_ms,
            );
        }
    }

    fn apply_probe_outcome(
        &mut self,
        node_key: NodeKey,
        meta: &ActiveEndpointMeta,
        metrics: ProbeMetrics,
        confirmed_bad: bool,
        active_connections: usize,
        baseline_ms: f64,
    ) {
        let now = Utc::now();
        let ip = node_key.2;
        let prefix = subnet_prefix(ip);

        let window = self.loss_windows.entry(node_key.clone()).or_default();
        window.push_back((metrics.success, metrics.total));
        if window.len() > LOSS_WINDOW_PROBES {
            window.pop_front();
        }
        let (window_ok, window_total) = window
            .iter()
            .fold((0, 0), |(ok, total), &(s, t)| (ok + s, total + t));
        // Half the loss one probe may show is too much once it keeps recurring.
        let sustained_floor = (self.config.min_success_rate + 1.0) / 2.0;
        let sustained_loss = !confirmed_bad
            && window.len() >= LOSS_WINDOW_MIN_PROBES
            && (window_ok as f64) < window_total as f64 * sustained_floor;
        let window_probes = window.len();
        let confirmed_bad = confirmed_bad || sustained_loss;
        if confirmed_bad {
            self.loss_windows.remove(&node_key);
        }

        let entry = self.nodes.entry(node_key).or_insert_with(|| NodeRecord {
            ip,
            family: IpFamily::from_ip(ip),
            subnet: prefix.clone(),
            port: meta.port,
            target_name: meta.target_name.clone(),
            app_path: meta.app_path.clone(),
            status: NodeStatus::Normal,
            metrics: None,
            consecutive_bad: 0,
            active_connections,
            first_seen: now,
            last_seen: now,
            last_probed: None,
            blocked_at: None,
            blocked_until: None,
            block_reason: None,
        });

        entry.port = meta.port;
        if !meta.target_name.is_empty() {
            entry.target_name = meta.target_name.clone();
        }
        if meta.app_path.is_some() {
            entry.app_path = meta.app_path.clone();
        }
        entry.active_connections = active_connections;
        entry.last_seen = now;
        entry.last_probed = Some(now);
        entry.metrics = Some(metrics);

        let app_path = entry.app_path.clone();
        let target_name = entry.target_name.clone();
        let port = entry.port;

        if confirmed_bad {
            entry.consecutive_bad = entry.consecutive_bad.saturating_add(1);
            entry.status = NodeStatus::Blocked;
            let cooldown = chrono::Duration::minutes(self.config.cooldown_minutes as i64);
            let reason = if sustained_loss {
                format!("ok {window_ok}/{window_total} over {window_probes} probes")
            } else {
                format_block_reason(&metrics)
            };
            entry.blocked_at = Some(now);
            entry.blocked_until = Some(now + cooldown);
            entry.block_reason = Some(reason.clone());

            if self.auto_block && !self.dry_run && self.blocker_active {
                match self.apply_block_ip(app_path.as_deref(), ip, port) {
                    Ok(()) => {
                        self.push_event(
                            EventLevel::Action,
                            format!("Blocked node {ip}:{port} ({reason})"),
                        );
                    }
                    Err(err) => {
                        self.push_event(
                            EventLevel::Warn,
                            format!("Failed to block node {ip}:{port} ({reason}): {err}"),
                        );
                    }
                }
            } else {
                let mode = if self.dry_run {
                    "dry-run"
                } else if !self.auto_block {
                    "auto-block paused"
                } else {
                    "observe-only"
                };
                self.push_event(
                    EventLevel::Action,
                    format!("Marked node {ip}:{port} bad [{mode}] ({reason})"),
                );
            }

            self.evaluate_subnet_escalation(
                ip,
                &prefix,
                port,
                &target_name,
                app_path.as_deref(),
                now,
            );
        } else {
            entry.consecutive_bad = 0;
            entry.blocked_at = None;
            entry.blocked_until = None;
            entry.block_reason = None;

            let is_good = metrics.median_ms.is_some_and(|median| {
                median <= (baseline_ms * 2.5).max(80.0) && median < self.config.max_latency_ms * 0.7
            });
            entry.status = if is_good {
                NodeStatus::Good
            } else {
                NodeStatus::Normal
            };
        }
    }

    fn reevaluate_all_subnet_escalations(&mut self, now: DateTime<Utc>) {
        let mut representatives: HashMap<SubnetKey, (IpAddr, ActiveEndpointMeta)> = HashMap::new();
        for (key, node) in &self.nodes {
            if node.status == NodeStatus::Blocked
                && node.metrics.is_some_and(|m| m.success == 0)
                && (self.config.enable_ipv6 || node.family == IpFamily::V4)
                && self.config.ports.contains(&node.port)
            {
                let subnet_key: SubnetKey = (key.0.clone(), node.port, node.subnet.clone());
                representatives.entry(subnet_key).or_insert_with(|| {
                    (
                        node.ip,
                        ActiveEndpointMeta {
                            port: node.port,
                            target_name: node.target_name.clone(),
                            app_path: node.app_path.clone(),
                        },
                    )
                });
            }
        }

        let mut scoped_prefixes: Vec<(SubnetKey, (IpAddr, ActiveEndpointMeta))> =
            representatives.into_iter().collect();
        scoped_prefixes.sort_by(|a, b| a.0.cmp(&b.0));

        for ((_, _, prefix), (rep_ip, meta)) in scoped_prefixes {
            self.evaluate_subnet_escalation(
                rep_ip,
                &prefix,
                meta.port,
                &meta.target_name,
                meta.app_path.as_deref(),
                now,
            );
        }
    }

    fn evaluate_subnet_escalation(
        &mut self,
        ip: IpAddr,
        prefix: &str,
        port: u16,
        target_name: &str,
        app_path: Option<&Path>,
        now: DateTime<Utc>,
    ) {
        if !self.config.subnet_quarantine
            || !self
                .platform
                .blocker
                .capabilities()
                .supports_subnet_blocking
        {
            return;
        }

        let t_key = target_key(target_name);
        let subnet_key: SubnetKey = (t_key.clone(), port, prefix.to_string());
        let dead_count = self.dead_node_count_in_subnet(&t_key, port, prefix);
        if dead_count < SUBNET_ESCALATION_THRESHOLD {
            if let Some(subnet) = self.subnets.get_mut(&subnet_key) {
                subnet.bad_node_count = dead_count;
            }
            return;
        }

        let already_quarantined = self.subnets.get(&subnet_key).is_some_and(|s| s.quarantined);
        let cooldown = chrono::Duration::minutes(self.config.cooldown_minutes as i64);
        let reason = format!("{dead_count} unreachable nodes in {prefix}");

        let record = self
            .subnets
            .entry(subnet_key)
            .or_insert_with(|| SubnetRecord {
                prefix: prefix.to_string(),
                family: IpFamily::from_ip(ip),
                port,
                target_name: target_name.to_string(),
                app_path: app_path.map(Path::to_path_buf),
                bad_node_count: dead_count,
                quarantined: false,
                quarantined_at: None,
                quarantined_until: None,
                reason: None,
            });
        record.bad_node_count = dead_count;

        if already_quarantined {
            return;
        }

        record.quarantined = true;
        record.quarantined_at = Some(now);
        record.quarantined_until = Some(now + cooldown);
        record.reason = Some(reason.clone());

        if self.auto_block && !self.dry_run && self.blocker_active {
            match self.apply_block_subnet(app_path, prefix, port) {
                Ok(()) => {
                    self.push_event(
                        EventLevel::Action,
                        format!("Quarantined subnet {prefix} ({reason})"),
                    );
                }
                Err(err) => {
                    self.push_event(
                        EventLevel::Warn,
                        format!("Failed to quarantine subnet {prefix}: {err}"),
                    );
                }
            }
        } else {
            self.push_event(
                EventLevel::Action,
                format!("Marked subnet {prefix} quarantined ({reason})"),
            );
        }
    }

    fn restore_active_rules(&mut self, now: DateTime<Utc>, include_manual_when_paused: bool) {
        if self.dry_run || !self.blocker_active {
            return;
        }
        if !self.auto_block && !include_manual_when_paused {
            return;
        }

        let mut nodes_to_apply: Vec<(Option<PathBuf>, IpAddr, u16)> = self
            .nodes
            .values()
            .filter(|node| {
                node.status == NodeStatus::Blocked
                    && node.blocked_until.is_some_and(|until| until > now)
                    && (self.config.enable_ipv6 || node.family == IpFamily::V4)
                    && self.config.ports.contains(&node.port)
                    && (self.auto_block || node.block_reason.as_deref() == Some("manual block"))
            })
            .map(|node| (node.app_path.clone(), node.ip, node.port))
            .filter(|key| !self.applied_ips.contains(key))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        nodes_to_apply.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.0.cmp(&b.0))
        });

        let mut applied_ip_count = 0usize;
        for (app_path, ip, port) in nodes_to_apply {
            match self.apply_block_ip(app_path.as_deref(), ip, port) {
                Ok(()) => applied_ip_count += 1,
                Err(err) => self.push_event(
                    EventLevel::Warn,
                    format!("Failed to apply IP block for {ip}:{port}: {err}"),
                ),
            }
        }

        let mut applied_subnet_count = 0usize;
        if self
            .platform
            .blocker
            .capabilities()
            .supports_subnet_blocking
        {
            let mut subnets_to_apply: Vec<(Option<PathBuf>, String, u16)> = self
                .subnets
                .values()
                .filter(|subnet| {
                    let is_manual = subnet.reason.as_deref() == Some("manual quarantine");
                    subnet.quarantined
                        && subnet.quarantined_until.is_some_and(|until| until > now)
                        && (self.config.enable_ipv6 || subnet.family == IpFamily::V4)
                        && self.config.ports.contains(&subnet.port)
                        && (self.config.subnet_quarantine || is_manual)
                        && (self.auto_block || is_manual)
                })
                .map(|subnet| (subnet.app_path.clone(), subnet.prefix.clone(), subnet.port))
                .filter(|key| !self.applied_subnets.contains(key))
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            subnets_to_apply.sort_by(|a, b| {
                a.1.cmp(&b.1)
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.0.cmp(&b.0))
            });

            for (app_path, prefix, port) in subnets_to_apply {
                match self.apply_block_subnet(app_path.as_deref(), &prefix, port) {
                    Ok(()) => applied_subnet_count += 1,
                    Err(err) => self.push_event(
                        EventLevel::Warn,
                        format!("Failed to apply subnet quarantine for {prefix}: {err}"),
                    ),
                }
            }
        }

        if applied_ip_count > 0 || applied_subnet_count > 0 {
            self.push_event(
                EventLevel::Info,
                format!(
                    "Applied {applied_ip_count} blocked node(s) and {applied_subnet_count} quarantined subnet(s)"
                ),
            );
        }
    }

    fn expire_stale(&mut self, now: DateTime<Utc>) {
        let expired_nodes: Vec<(NodeKey, Option<PathBuf>, IpAddr, u16)> = self
            .nodes
            .iter()
            .filter(|(_, node)| {
                node.status == NodeStatus::Blocked
                    && node.blocked_until.is_some_and(|until| until <= now)
            })
            .map(|(key, node)| (key.clone(), node.app_path.clone(), node.ip, node.port))
            .collect();

        let mut any_expired = false;
        for (key, _, _, _) in &expired_nodes {
            if let Some(node) = self.nodes.get_mut(key) {
                node.status = NodeStatus::Expired;
                node.blocked_at = None;
                node.blocked_until = None;
                node.block_reason = None;
                node.consecutive_bad = 0;
                any_expired = true;
            }
        }
        for (_, app_path, ip, port) in expired_nodes {
            self.release_ip_rule_if_unused(app_path.as_deref(), ip, port);
            self.push_event(EventLevel::Info, format!("Cooldown expired for node {ip}"));
        }

        let expired_subnets: Vec<(SubnetKey, Option<PathBuf>, String, u16)> = self
            .subnets
            .iter()
            .filter(|(_, subnet)| {
                subnet.quarantined && subnet.quarantined_until.is_some_and(|until| until <= now)
            })
            .map(|(key, subnet)| {
                (
                    key.clone(),
                    subnet.app_path.clone(),
                    subnet.prefix.clone(),
                    subnet.port,
                )
            })
            .collect();

        for (key, _, _, _) in &expired_subnets {
            if let Some(subnet) = self.subnets.get_mut(key) {
                subnet.quarantined = false;
                subnet.quarantined_at = None;
                subnet.quarantined_until = None;
                subnet.reason = None;
                any_expired = true;
            }
        }
        for (_, app_path, prefix, port) in expired_subnets {
            self.release_subnet_rule_if_unused(app_path.as_deref(), &prefix, port);
            self.push_event(
                EventLevel::Info,
                format!("Quarantine expired for subnet {prefix}"),
            );
        }

        if any_expired {
            self.refresh_subnet_counts();
        }
    }

    fn apply_block_ip(
        &mut self,
        app_path: Option<&Path>,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PlatformError> {
        let key = (app_path.map(Path::to_path_buf), ip, port);
        if self.applied_ips.contains(&key) {
            return Ok(());
        }
        self.platform.blocker.block_ip(app_path, ip, port)?;
        self.applied_ips.insert(key);
        Ok(())
    }

    fn apply_block_subnet(
        &mut self,
        app_path: Option<&Path>,
        prefix: &str,
        port: u16,
    ) -> Result<(), PlatformError> {
        let key = (app_path.map(Path::to_path_buf), prefix.to_string(), port);
        if self.applied_subnets.contains(&key) {
            return Ok(());
        }
        self.platform.blocker.block_subnet(app_path, prefix, port)?;
        self.applied_subnets.insert(key);
        Ok(())
    }

    fn release_exact_ip_rule(&mut self, app_path: Option<&Path>, ip: IpAddr, port: u16) {
        let key: AppliedIpKey = (app_path.map(Path::to_path_buf), ip, port);
        self.applied_ips.remove(&key);
        if !self.dry_run
            && self.blocker_active
            && let Err(err) = self.platform.blocker.unblock_ip(app_path, ip, port)
        {
            self.push_event(
                EventLevel::Warn,
                format!("Failed to unblock node {ip}:{port}: {err}"),
            );
        }
    }

    fn release_ip_rule_if_unused(&mut self, app_path: Option<&Path>, ip: IpAddr, port: u16) {
        let still_needed = self.nodes.values().any(|node| {
            node.status == NodeStatus::Blocked
                && node.ip == ip
                && node.port == port
                && node.app_path.as_deref() == app_path
        });
        if still_needed {
            return;
        }
        self.release_exact_ip_rule(app_path, ip, port);
    }

    fn release_all_ip_rules(
        &mut self,
        ip: IpAddr,
        fallback_path: Option<&Path>,
        fallback_port: u16,
    ) {
        let mut keys: Vec<AppliedIpKey> = self
            .applied_ips
            .iter()
            .filter(|(_, applied_ip, _)| *applied_ip == ip)
            .cloned()
            .collect();
        if keys.is_empty() {
            self.release_exact_ip_rule(fallback_path, ip, fallback_port);
            return;
        }
        keys.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.0.cmp(&b.0))
        });
        for (app_path, rule_ip, port) in keys {
            self.release_exact_ip_rule(app_path.as_deref(), rule_ip, port);
        }
    }

    fn release_exact_subnet_rule(&mut self, app_path: Option<&Path>, prefix: &str, port: u16) {
        let key: AppliedSubnetKey = (app_path.map(Path::to_path_buf), prefix.to_string(), port);
        self.applied_subnets.remove(&key);
        if !self.dry_run
            && self.blocker_active
            && let Err(err) = self.platform.blocker.unblock_subnet(app_path, prefix, port)
        {
            self.push_event(
                EventLevel::Warn,
                format!("Failed to unblock subnet {prefix}: {err}"),
            );
        }
    }

    fn release_subnet_rule_if_unused(&mut self, app_path: Option<&Path>, prefix: &str, port: u16) {
        let still_needed = self.subnets.values().any(|subnet| {
            subnet.quarantined
                && subnet.prefix == prefix
                && subnet.port == port
                && subnet.app_path.as_deref() == app_path
        });
        if still_needed {
            return;
        }
        self.release_exact_subnet_rule(app_path, prefix, port);
    }

    fn release_all_subnet_rules(
        &mut self,
        prefix: &str,
        fallback_path: Option<&Path>,
        fallback_port: u16,
    ) {
        let mut keys: Vec<AppliedSubnetKey> = self
            .applied_subnets
            .iter()
            .filter(|(_, applied_prefix, _)| applied_prefix == prefix)
            .cloned()
            .collect();
        if keys.is_empty() {
            self.release_exact_subnet_rule(fallback_path, prefix, fallback_port);
            return;
        }
        keys.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.0.cmp(&b.0))
        });
        for (app_path, rule_prefix, port) in keys {
            self.release_exact_subnet_rule(app_path.as_deref(), &rule_prefix, port);
        }
    }

    fn dead_node_count_in_subnet(&self, target_lower: &str, port: u16, prefix: &str) -> usize {
        self.nodes
            .iter()
            .filter(|((t_key, node_port, _), node)| {
                t_key == target_lower
                    && *node_port == port
                    && node.subnet == prefix
                    && node.status == NodeStatus::Blocked
                    && node.metrics.is_some_and(|m| m.success == 0)
            })
            .count()
    }

    fn refresh_subnet_counts(&mut self) {
        let mut counts: HashMap<(&str, u16, &str), usize> = HashMap::new();
        for ((t_key, port, _), node) in &self.nodes {
            if node.status == NodeStatus::Blocked && node.metrics.is_some_and(|m| m.success == 0) {
                *counts
                    .entry((t_key.as_str(), *port, node.subnet.as_str()))
                    .or_insert(0) += 1;
            }
        }
        for ((t_key, port, prefix), subnet) in &mut self.subnets {
            subnet.bad_node_count = counts
                .get(&(t_key.as_str(), *port, prefix.as_str()))
                .copied()
                .unwrap_or(0);
        }
    }

    fn baseline_latency_ms(&self) -> f64 {
        let mut medians: Vec<f64> = self
            .nodes
            .values()
            .filter(|node| node.status == NodeStatus::Good)
            .filter_map(|node| node.metrics.and_then(|m| m.median_ms))
            .collect();

        if medians.is_empty() {
            return DEFAULT_BASELINE_MS;
        }
        medians.sort_by(f64::total_cmp);
        medians[(medians.len() - 1) / 2]
    }

    fn default_port(&self) -> u16 {
        self.config.ports.first().copied().unwrap_or(DEFAULT_PORT)
    }

    fn default_target_and_path(&self) -> (String, Option<PathBuf>) {
        let Some(name) = self.config.targets.first() else {
            return (String::new(), None);
        };
        let path = self
            .target_states
            .get(&target_key(name))
            .and_then(|t| t.executable.clone());
        (name.clone(), path)
    }

    fn push_event(&mut self, level: EventLevel, message: String) {
        let id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        self.events.push(EngineEvent {
            id,
            timestamp: Utc::now(),
            level,
            message,
        });
        if self.events.len() > MAX_EVENTS {
            let excess = self.events.len() - MAX_EVENTS;
            self.events.drain(..excess);
        }
    }

    fn persist_config(&mut self) {
        if let Err(err) = save_config(&self.config_dir, &self.config) {
            self.push_event(
                EventLevel::Warn,
                format!("Failed to persist configuration: {err}"),
            );
        }
    }

    fn ordered_targets(&self) -> Vec<TargetInfo> {
        self.config
            .targets
            .iter()
            .map(|name| {
                self.target_states
                    .get(&target_key(name))
                    .cloned()
                    .unwrap_or_else(|| TargetInfo {
                        name: name.clone(),
                        pids: Vec::new(),
                        executable: None,
                    })
            })
            .collect()
    }

    fn sorted_nodes(&self) -> Vec<NodeRecord> {
        let mut nodes: Vec<NodeRecord> = self.nodes.values().cloned().collect();
        nodes.sort_by(|a, b| {
            let a_rank = usize::from(a.status != NodeStatus::Blocked);
            let b_rank = usize::from(b.status != NodeStatus::Blocked);
            a_rank
                .cmp(&b_rank)
                .then_with(|| b.active_connections.cmp(&a.active_connections))
                .then_with(|| a.ip.cmp(&b.ip))
                .then_with(|| a.port.cmp(&b.port))
                .then_with(|| a.target_name.cmp(&b.target_name))
        });
        nodes
    }

    fn sorted_subnets(&self) -> Vec<SubnetRecord> {
        let mut subnets: Vec<SubnetRecord> = self.subnets.values().cloned().collect();
        subnets.sort_by(|a, b| {
            b.quarantined
                .cmp(&a.quarantined)
                .then_with(|| b.bad_node_count.cmp(&a.bad_node_count))
                .then_with(|| a.prefix.cmp(&b.prefix))
                .then_with(|| a.port.cmp(&b.port))
                .then_with(|| a.target_name.cmp(&b.target_name))
        });
        subnets
    }

    fn build_snapshot(&self, running: bool) -> EngineSnapshot {
        let nodes = self.sorted_nodes();
        let subnets = self.sorted_subnets();
        let blocked_nodes = nodes
            .iter()
            .filter(|n| n.status == NodeStatus::Blocked)
            .count();
        let quarantined_subnets = subnets.iter().filter(|s| s.quarantined).count();

        EngineSnapshot {
            running,
            auto_block: self.auto_block,
            dry_run: self.dry_run,
            enforcing: !self.dry_run && self.blocker_active,
            platform: self.platform.info.clone(),
            config: self.config.clone(),
            targets: self.ordered_targets(),
            nodes,
            subnets,
            active_block_count: blocked_nodes + quarantined_subnets,
            events: self.events.clone(),
        }
    }

    fn publish_snapshot(&self, snapshot_lock: &Arc<RwLock<EngineSnapshot>>, running: bool) {
        let next = self.build_snapshot(running);
        if let Ok(mut guard) = snapshot_lock.write() {
            *guard = next;
        }
    }
}

fn probe_and_confirm_endpoint<F>(
    ip: IpAddr,
    port: u16,
    probe_cfg: &ProbeConfig,
    config: &AppConfig,
    cancel: &AtomicBool,
    prober: &F,
) -> Option<(ProbeMetrics, bool)>
where
    F: Fn(IpAddr, u16, &ProbeConfig, &AtomicBool) -> ProbeMetrics,
{
    if cancel.load(Ordering::SeqCst) {
        return None;
    }
    let first = prober(ip, port, probe_cfg, cancel);
    if cancel.load(Ordering::SeqCst) {
        return None;
    }

    let immediate_bad = is_immediate_bad(&first, config);
    let suspect = is_suspect(&first, config);

    if suspect && !immediate_bad {
        if !sleep_cancellable(REPROBE_DELAY, cancel) {
            return None;
        }
        let second = prober(ip, port, probe_cfg, cancel);
        if cancel.load(Ordering::SeqCst) {
            return None;
        }
        let confirmed = is_immediate_bad(&second, config) || is_suspect(&second, config);
        Some((second, confirmed))
    } else {
        Some((first, immediate_bad))
    }
}

fn target_key(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

fn normalize_targets(targets: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::new();
    for raw in targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_ascii_lowercase()) {
            normalized.push(trimmed.to_string());
        }
    }
    normalized
}

fn normalize_ports(ports: Vec<u16>) -> Vec<u16> {
    let mut normalized: Vec<u16> = ports.into_iter().filter(|&p| p > 0).collect();
    normalized.sort_unstable();
    normalized.dedup();
    if normalized.is_empty() {
        normalized.push(DEFAULT_PORT);
    }
    normalized
}

fn lookup_app_path(app_paths: &BTreeMap<String, PathBuf>, target_name: &str) -> Option<PathBuf> {
    let key = target_key(target_name);
    app_paths
        .iter()
        .find(|(k, _)| target_key(k) == key)
        .map(|(_, v)| v.clone())
}

fn is_immediate_bad(metrics: &ProbeMetrics, config: &AppConfig) -> bool {
    metrics.success == 0
        || metrics.success_rate() <= 0.25
        || metrics
            .median_ms
            .is_some_and(|median| median >= config.immediate_bad_latency_ms)
        || metrics
            .jitter_ms
            .is_some_and(|jitter| jitter >= config.immediate_bad_jitter_ms)
}

fn is_suspect(metrics: &ProbeMetrics, config: &AppConfig) -> bool {
    metrics.success_rate() < config.min_success_rate
        || metrics
            .median_ms
            .is_some_and(|median| median >= config.max_latency_ms)
        || metrics
            .jitter_ms
            .is_some_and(|jitter| jitter > config.max_jitter_ms)
}

fn format_block_reason(metrics: &ProbeMetrics) -> String {
    if metrics.success == 0 {
        return format!("unreachable {}/{}", metrics.success, metrics.total);
    }

    let median = metrics
        .median_ms
        .map(|v| format!("{v:.1}ms"))
        .unwrap_or_else(|| "-".to_string());
    let jitter = metrics
        .jitter_ms
        .map(|v| format!("{v:.1}ms"))
        .unwrap_or_else(|| "-".to_string());
    format!(
        "ok {}/{}, median {median}, jitter {jitter}",
        metrics.success, metrics.total
    )
}
