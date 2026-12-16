use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use routeopt::core::config::{AppConfig, load_config};
use routeopt::core::engine::{EngineHandle, EngineOptions, spawn_engine_with_prober};
use routeopt::core::model::{
    ActiveConnection, EngineCommand, EngineSnapshot, EventLevel, IpFamily, NodeStatus,
    PlatformInfo, ProbeMetrics,
};
use routeopt::platform::{
    BlockerCapabilities, ConnectionMonitor, PlatformBackend, PlatformError, ProcessHelper,
    RouteBlocker,
};

static TEST_DIR_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or_default();
        let path = std::env::temp_dir().join(format!(
            "routeopt-engine-test-{label}-{}-{id}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Default)]
struct MockMonitorState {
    pids_by_target: HashMap<String, Vec<u32>>,
    executables_by_target: HashMap<String, PathBuf>,
    connections_by_target: HashMap<String, Vec<ActiveConnection>>,
}

struct MockMonitor {
    state: Arc<Mutex<MockMonitorState>>,
}

impl ConnectionMonitor for MockMonitor {
    fn find_target_pids(&self, target_process: &str) -> Result<Vec<u32>, PlatformError> {
        let key = target_process.trim().to_ascii_lowercase();
        Ok(self
            .state
            .lock()
            .expect("monitor lock")
            .pids_by_target
            .get(&key)
            .cloned()
            .unwrap_or_default())
    }

    fn find_target_executable(
        &self,
        target_process: &str,
        override_path: Option<&Path>,
    ) -> Result<Option<PathBuf>, PlatformError> {
        if let Some(path) = override_path
            && path.is_file()
        {
            return Ok(Some(path.to_path_buf()));
        }
        let key = target_process.trim().to_ascii_lowercase();
        Ok(self
            .state
            .lock()
            .expect("monitor lock")
            .executables_by_target
            .get(&key)
            .cloned())
    }

    fn list_tcp_connections(
        &self,
        target_name: &str,
        _pids: &[u32],
        _app_path: Option<&Path>,
        _ports: &[u16],
    ) -> Result<Vec<ActiveConnection>, PlatformError> {
        let key = target_name.trim().to_ascii_lowercase();
        Ok(self
            .state
            .lock()
            .expect("monitor lock")
            .connections_by_target
            .get(&key)
            .cloned()
            .unwrap_or_default())
    }
}

#[derive(Default)]
struct SpyBlockerState {
    init_calls: Vec<Vec<u16>>,
    blocked_ips: Vec<(Option<PathBuf>, IpAddr, u16)>,
    unblocked_ips: Vec<(Option<PathBuf>, IpAddr, u16)>,
    blocked_subnets: Vec<(Option<PathBuf>, String, u16)>,
    unblocked_subnets: Vec<(Option<PathBuf>, String, u16)>,
    clear_all_calls: usize,
    shutdown_calls: usize,
    deny_initialize: bool,
    supports_subnet_blocking: bool,
}

struct SpyBlocker {
    state: Arc<Mutex<SpyBlockerState>>,
}

impl RouteBlocker for SpyBlocker {
    fn probe(&self) -> Result<BlockerCapabilities, PlatformError> {
        Ok(self.capabilities())
    }

    fn initialize(&mut self, ports: &[u16]) -> Result<(), PlatformError> {
        let mut guard = self.state.lock().expect("blocker lock");
        guard.init_calls.push(ports.to_vec());
        if guard.deny_initialize {
            return Err(PlatformError::PermissionDenied(
                "administrator privileges required".to_string(),
            ));
        }
        Ok(())
    }

    fn block_ip(
        &mut self,
        app_path: Option<&Path>,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PlatformError> {
        self.state.lock().expect("blocker lock").blocked_ips.push((
            app_path.map(Path::to_path_buf),
            ip,
            port,
        ));
        Ok(())
    }

    fn unblock_ip(
        &mut self,
        app_path: Option<&Path>,
        ip: IpAddr,
        port: u16,
    ) -> Result<(), PlatformError> {
        self.state
            .lock()
            .expect("blocker lock")
            .unblocked_ips
            .push((app_path.map(Path::to_path_buf), ip, port));
        Ok(())
    }

    fn block_subnet(
        &mut self,
        app_path: Option<&Path>,
        subnet: &str,
        port: u16,
    ) -> Result<(), PlatformError> {
        self.state
            .lock()
            .expect("blocker lock")
            .blocked_subnets
            .push((app_path.map(Path::to_path_buf), subnet.to_string(), port));
        Ok(())
    }

    fn unblock_subnet(
        &mut self,
        app_path: Option<&Path>,
        subnet: &str,
        port: u16,
    ) -> Result<(), PlatformError> {
        self.state
            .lock()
            .expect("blocker lock")
            .unblocked_subnets
            .push((app_path.map(Path::to_path_buf), subnet.to_string(), port));
        Ok(())
    }

    fn clear_all(&mut self) -> Result<(), PlatformError> {
        self.state.lock().expect("blocker lock").clear_all_calls += 1;
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), PlatformError> {
        self.state.lock().expect("blocker lock").shutdown_calls += 1;
        Ok(())
    }

    fn capabilities(&self) -> BlockerCapabilities {
        let guard = self.state.lock().expect("blocker lock");
        BlockerCapabilities {
            backend_name: "SpyFirewall".to_string(),
            is_elevated: !guard.deny_initialize,
            per_app_blocking: true,
            supports_ipv6: true,
            supports_subnet_blocking: guard.supports_subnet_blocking,
        }
    }
}

type RestartLog = Arc<Mutex<Vec<(String, Vec<u32>)>>>;

struct SpyProcessHelper {
    restart_calls: RestartLog,
}

impl ProcessHelper for SpyProcessHelper {
    fn restart_network_service(
        &self,
        target_process: &str,
        pids: &[u32],
    ) -> Result<usize, PlatformError> {
        self.restart_calls
            .lock()
            .expect("helper lock")
            .push((target_process.to_string(), pids.to_vec()));
        Ok(1)
    }
}

struct TestHarness {
    monitor_state: Arc<Mutex<MockMonitorState>>,
    blocker_state: Arc<Mutex<SpyBlockerState>>,
    restart_calls: RestartLog,
    platform: PlatformBackend,
}

fn build_harness(supports_subnet: bool, deny_init: bool) -> TestHarness {
    let monitor_state = Arc::new(Mutex::new(MockMonitorState {
        pids_by_target: HashMap::from([("alpha".to_string(), vec![1001])]),
        executables_by_target: HashMap::from([("alpha".to_string(), PathBuf::from("/mock/alpha"))]),
        connections_by_target: HashMap::new(),
    }));
    let blocker_state = Arc::new(Mutex::new(SpyBlockerState {
        deny_initialize: deny_init,
        supports_subnet_blocking: supports_subnet,
        ..SpyBlockerState::default()
    }));
    let restart_calls = Arc::new(Mutex::new(Vec::new()));

    let platform = PlatformBackend {
        monitor: Box::new(MockMonitor {
            state: Arc::clone(&monitor_state),
        }),
        blocker: Box::new(SpyBlocker {
            state: Arc::clone(&blocker_state),
        }),
        process_helper: Box::new(SpyProcessHelper {
            restart_calls: Arc::clone(&restart_calls),
        }),
        info: PlatformInfo {
            os: "test-os".to_string(),
            backend_name: "SpyFirewall".to_string(),
            is_elevated: true,
            per_app_blocking: true,
            supports_ipv6: true,
        },
    };

    TestHarness {
        monitor_state,
        blocker_state,
        restart_calls,
        platform,
    }
}

fn fast_config(targets: &[&str]) -> AppConfig {
    AppConfig {
        targets: targets.iter().map(|s| (*s).to_string()).collect(),
        ports: vec![443],
        poll_interval_ms: 20,
        subnet_quarantine: true,
        restart_network_service: true,
        ..AppConfig::default()
    }
}

fn conn(
    target: &str,
    pid: u32,
    app_path: Option<&str>,
    local_port: u16,
    ip: &str,
    remote_port: u16,
) -> ActiveConnection {
    let remote_ip: IpAddr = ip.parse().expect("valid test IP");
    ActiveConnection {
        target_name: target.to_string(),
        pid,
        app_path: app_path.map(PathBuf::from),
        local_port,
        remote_ip,
        remote_port,
        is_ipv6: remote_ip.is_ipv6(),
    }
}

fn metrics_ok(median_ms: f64, jitter_ms: f64) -> ProbeMetrics {
    ProbeMetrics {
        success: 5,
        total: 5,
        median_ms: Some(median_ms),
        avg_ms: Some(median_ms),
        jitter_ms: Some(jitter_ms),
    }
}

fn metrics_dead() -> ProbeMetrics {
    ProbeMetrics {
        success: 0,
        total: 5,
        median_ms: None,
        avg_ms: None,
        jitter_ms: None,
    }
}

fn wait_for_snapshot<F>(handle: &EngineHandle, timeout: Duration, predicate: F) -> EngineSnapshot
where
    F: Fn(&EngineSnapshot) -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        let snap = handle.snapshot();
        if predicate(&snap) {
            return snap;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for snapshot condition; last snapshot: {snap:?}"
        );
        thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn multi_target_multi_port_tracking_is_strictly_session_ephemeral() {
    let dir = TempDirGuard::new("multi-target");
    let harness = build_harness(true, false);

    {
        let mut mon = harness.monitor_state.lock().unwrap();
        mon.pids_by_target.insert("beta".to_string(), vec![2002]);
        mon.executables_by_target
            .insert("beta".to_string(), PathBuf::from("/mock/beta"));
        mon.connections_by_target.insert(
            "alpha".to_string(),
            vec![
                conn("alpha", 1001, Some("/mock/alpha"), 50001, "1.1.1.1", 443),
                conn("alpha", 1001, Some("/mock/alpha"), 50002, "1.1.1.1", 443),
                conn("alpha", 1001, Some("/mock/alpha"), 50003, "8.8.8.8", 443),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    50004,
                    "192.168.1.5",
                    443,
                ),
                conn("alpha", 1001, Some("/mock/alpha"), 50005, "4.4.4.4", 80),
            ],
        );
        mon.connections_by_target.insert(
            "beta".to_string(),
            vec![conn(
                "beta",
                2002,
                Some("/mock/beta"),
                51001,
                "9.9.9.9",
                8443,
            )],
        );
    }

    let good_ip: IpAddr = "1.1.1.1".parse().unwrap();
    let normal_ip: IpAddr = "8.8.8.8".parse().unwrap();
    let bad_ip: IpAddr = "9.9.9.9".parse().unwrap();
    let probe_table = Arc::new(HashMap::from([
        (good_ip, metrics_ok(25.0, 4.0)),
        (normal_ip, metrics_ok(100.0, 10.0)),
        (bad_ip, metrics_dead()),
    ]));
    let table_clone = Arc::clone(&probe_table);

    let mut cfg = fast_config(&["alpha", "beta"]);
    cfg.ports = vec![8443, 443, 443, 0];

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: cfg,
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        move |ip, _port, _cfg, _cancel| table_clone.get(&ip).copied().unwrap_or_else(metrics_dead),
    )
    .expect("spawn engine");

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| s.nodes.len() == 3);

    // Ports normalized and passed to blocker.initialize.
    assert_eq!(snap.config.ports, vec![443, 8443]);
    assert_eq!(
        harness.blocker_state.lock().unwrap().init_calls,
        vec![vec![443, 8443]]
    );

    // Deterministic sort: Blocked first, then active connections desc, then IP.
    assert_eq!(snap.nodes[0].ip, bad_ip);
    assert_eq!(snap.nodes[0].status, NodeStatus::Blocked);
    assert_eq!(snap.nodes[0].port, 8443);
    assert_eq!(snap.nodes[0].target_name, "beta");
    assert_eq!(snap.nodes[0].app_path, Some(PathBuf::from("/mock/beta")));

    assert_eq!(snap.nodes[1].ip, good_ip);
    assert_eq!(snap.nodes[1].status, NodeStatus::Good);
    assert_eq!(snap.nodes[1].active_connections, 2);
    assert_eq!(snap.nodes[1].target_name, "alpha");

    assert_eq!(snap.nodes[2].ip, normal_ip);
    assert_eq!(snap.nodes[2].status, NodeStatus::Normal);
    assert_eq!(snap.active_block_count, 1);

    // Monotonic event IDs starting at 1.
    assert!(!snap.events.is_empty());
    for pair in snap.events.windows(2) {
        assert!(pair[1].id > pair[0].id);
    }
    assert_eq!(snap.events[0].id, 1);

    // Per-app scoped block on port 8443.
    assert_eq!(
        harness.blocker_state.lock().unwrap().blocked_ips,
        vec![(Some(PathBuf::from("/mock/beta")), bad_ip, 8443)]
    );

    handle.shutdown();
    assert!(!handle.snapshot().running);
    assert!(!dir.path().join("state.json").exists());

    // A fresh session on the same config_dir starts clean with zero carried-over blocks.
    let harness2 = build_harness(true, false);
    let mut handle2 = spawn_engine_with_prober(
        EngineOptions {
            config: fast_config(&["alpha"]),
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness2.platform,
        |_ip, _port, _cfg, _cancel| metrics_ok(20.0, 2.0),
    )
    .expect("spawn second engine");
    let fresh = handle2.snapshot();
    assert!(fresh.nodes.is_empty());
    assert!(fresh.subnets.is_empty());
    assert_eq!(fresh.active_block_count, 0);
    assert!(
        harness2
            .blocker_state
            .lock()
            .unwrap()
            .blocked_ips
            .is_empty()
    );
    handle2.shutdown();
}

#[test]
fn suspect_node_reprobes_to_confirm_or_recover() {
    let dir = TempDirGuard::new("reprobe");
    let harness = build_harness(true, false);

    let flaky_bad: IpAddr = "1.2.3.10".parse().unwrap();
    let flaky_recover: IpAddr = "1.2.3.11".parse().unwrap();
    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "alpha".to_string(),
            vec![
                conn("alpha", 1001, Some("/mock/alpha"), 51001, "1.2.3.10", 443),
                conn("alpha", 1001, Some("/mock/alpha"), 51002, "1.2.3.11", 443),
            ],
        );

    let counts = Arc::new(Mutex::new(HashMap::<IpAddr, usize>::new()));
    let counts_clone = Arc::clone(&counts);

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: fast_config(&["alpha"]),
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        move |ip, _port, _cfg, _cancel| {
            let mut map = counts_clone.lock().unwrap();
            let call_idx = *map.entry(ip).and_modify(|c| *c += 1).or_insert(1);
            if ip == flaky_bad || call_idx == 1 {
                metrics_ok(180.0, 20.0)
            } else {
                metrics_ok(25.0, 5.0)
            }
        },
    )
    .expect("spawn engine");

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| s.nodes.len() == 2);
    let bad_node = snap.nodes.iter().find(|n| n.ip == flaky_bad).unwrap();
    let ok_node = snap.nodes.iter().find(|n| n.ip == flaky_recover).unwrap();
    assert_eq!(bad_node.status, NodeStatus::Blocked);
    assert_eq!(ok_node.status, NodeStatus::Good);

    let calls = counts.lock().unwrap();
    assert_eq!(calls.get(&flaky_bad).copied(), Some(2));
    assert_eq!(calls.get(&flaky_recover).copied(), Some(2));

    handle.shutdown();
}

#[test]
fn manual_block_unblock_and_reprobe_commands_work() {
    let dir = TempDirGuard::new("manual-node");
    let harness = build_harness(true, false);
    let target_ip: IpAddr = "1.1.1.1".parse().unwrap();

    let probe_healthy = Arc::new(AtomicBool::new(true));
    let healthy_clone = Arc::clone(&probe_healthy);

    let mut cfg = fast_config(&["alpha"]);
    cfg.auto_block = false;

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: cfg,
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        move |_ip, _port, _cfg, _cancel| {
            if healthy_clone.load(Ordering::SeqCst) {
                metrics_ok(22.0, 3.0)
            } else {
                metrics_dead()
            }
        },
    )
    .expect("spawn engine");

    // ManualBlockNode blocks even while auto_block is paused.
    handle
        .send(EngineCommand::ManualBlockNode(target_ip))
        .unwrap();
    let snap = wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.nodes.iter().any(|n| {
            n.ip == target_ip
                && n.status == NodeStatus::Blocked
                && n.block_reason.as_deref() == Some("manual block")
        })
    });
    assert_eq!(snap.active_block_count, 1);
    assert_eq!(
        harness.blocker_state.lock().unwrap().blocked_ips,
        vec![(Some(PathBuf::from("/mock/alpha")), target_ip, 443)]
    );

    // ReprobeNode with healthy metrics releases firewall rule and marks Good.
    handle.send(EngineCommand::ReprobeNode(target_ip)).unwrap();
    let snap = wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.nodes
            .iter()
            .any(|n| n.ip == target_ip && n.status == NodeStatus::Good)
    });
    assert_eq!(snap.active_block_count, 0);
    assert_eq!(
        harness.blocker_state.lock().unwrap().unblocked_ips,
        vec![(Some(PathBuf::from("/mock/alpha")), target_ip, 443)]
    );

    // Enable auto-block, fail probes, ReprobeNode -> marks Blocked and blocks via firewall.
    handle.send(EngineCommand::ResumeAutoBlock).unwrap();
    probe_healthy.store(false, Ordering::SeqCst);
    handle.send(EngineCommand::ReprobeNode(target_ip)).unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.nodes
            .iter()
            .any(|n| n.ip == target_ip && n.status == NodeStatus::Blocked)
    });
    assert_eq!(harness.blocker_state.lock().unwrap().blocked_ips.len(), 2);

    // UnblockNode -> transitions to Expired and calls unblock_ip.
    handle.send(EngineCommand::UnblockNode(target_ip)).unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.nodes.iter().any(|n| {
            n.ip == target_ip && n.status == NodeStatus::Expired && n.blocked_until.is_none()
        })
    });
    assert_eq!(harness.blocker_state.lock().unwrap().unblocked_ips.len(), 2);

    handle.shutdown();
}

#[test]
fn subnet_auto_escalation_manual_quarantine_and_rate_limited_restart() {
    let dir = TempDirGuard::new("subnet-flow");
    let harness = build_harness(true, false);

    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "alpha".to_string(),
            vec![
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    52001,
                    "110.242.68.1",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    52002,
                    "110.242.68.2",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    52003,
                    "110.242.68.3",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    52004,
                    "2408:8000:1234::1",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    52005,
                    "2408:8000:1234::2",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    52006,
                    "2408:8000:1234::3",
                    443,
                ),
            ],
        );

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: fast_config(&["alpha"]),
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        |_ip, _port, _cfg, _cancel| metrics_dead(),
    )
    .expect("spawn engine");

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.subnets.iter().filter(|sub| sub.quarantined).count() == 2
    });
    assert!(
        snap.subnets
            .iter()
            .any(|s| s.prefix == "110.242.68.0/24" && s.quarantined && s.bad_node_count == 3)
    );
    assert!(
        snap.subnets
            .iter()
            .any(|s| s.prefix == "2408:8000:1234::/48" && s.quarantined && s.bad_node_count == 3)
    );
    assert_eq!(snap.active_block_count, 8);

    // New socket hitting quarantined subnet triggers restart_network_service once per 5s.
    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .get_mut("alpha")
        .unwrap()
        .push(conn(
            "alpha",
            1001,
            Some("/mock/alpha"),
            52099,
            "110.242.68.4",
            443,
        ));
    wait_for_snapshot(&handle, Duration::from_secs(3), |_| {
        harness.restart_calls.lock().unwrap().len() == 1
    });

    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .get_mut("alpha")
        .unwrap()
        .push(conn(
            "alpha",
            1001,
            Some("/mock/alpha"),
            52100,
            "110.242.68.5",
            443,
        ));
    thread::sleep(Duration::from_millis(80));
    assert_eq!(harness.restart_calls.lock().unwrap().len(), 1);

    // Manual QuarantineSubnet (invalid ignored with Warn, valid quarantined) & UnblockSubnet.
    handle
        .send(EngineCommand::QuarantineSubnet("not-a-cidr".to_string()))
        .unwrap();
    handle
        .send(EngineCommand::QuarantineSubnet("1.2.3.0/24".to_string()))
        .unwrap();
    let snap = wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.subnets
            .iter()
            .any(|sub| sub.prefix == "1.2.3.0/24" && sub.quarantined)
    });
    assert!(
        snap.events
            .iter()
            .any(|e| e.level == EventLevel::Warn && e.message.contains("Invalid subnet"))
    );

    handle
        .send(EngineCommand::UnblockSubnet("  1.2.3.0/24  ".to_string()))
        .unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.subnets
            .iter()
            .any(|sub| sub.prefix == "1.2.3.0/24" && !sub.quarantined)
    });

    handle.shutdown();
}

#[test]
fn subnet_quarantine_disabled_skips_auto_escalation() {
    let dir = TempDirGuard::new("subnet-off");
    let harness = build_harness(true, false);

    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "alpha".to_string(),
            vec![
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    53001,
                    "110.242.68.1",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    53002,
                    "110.242.68.2",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    53003,
                    "110.242.68.3",
                    443,
                ),
            ],
        );

    let mut cfg = fast_config(&["alpha"]);
    cfg.subnet_quarantine = false;

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: cfg,
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        |_ip, _port, _cfg, _cancel| metrics_dead(),
    )
    .expect("spawn engine");

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| s.nodes.len() == 3);
    assert_eq!(snap.active_block_count, 3);
    assert!(snap.subnets.iter().all(|s| !s.quarantined));
    assert!(
        harness
            .blocker_state
            .lock()
            .unwrap()
            .blocked_subnets
            .is_empty()
    );

    handle.shutdown();
}

#[test]
fn handles_targets_ports_thresholds_toggles_and_clear_all_commands() {
    let dir = TempDirGuard::new("config-cmds");
    let harness = build_harness(true, false);

    let ip_alpha: IpAddr = "110.242.68.1".parse().unwrap();
    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "alpha".to_string(),
            vec![conn(
                "alpha",
                1001,
                Some("/mock/alpha"),
                54001,
                "110.242.68.1",
                443,
            )],
        );

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: fast_config(&["alpha"]),
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        |_ip, _port, _cfg, _cancel| metrics_dead(),
    )
    .expect("spawn engine");

    wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.nodes
            .iter()
            .any(|n| n.ip == ip_alpha && n.status == NodeStatus::Blocked)
    });

    // AddTarget (trims, deduplicates case-insensitively).
    handle
        .send(EngineCommand::AddTarget("  beta  ".to_string()))
        .unwrap();
    handle
        .send(EngineCommand::AddTarget("BETA".to_string()))
        .unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.config.targets == vec!["alpha".to_string(), "beta".to_string()]
    });
    assert_eq!(
        load_config(dir.path()).unwrap().targets,
        vec!["alpha".to_string(), "beta".to_string()]
    );

    // SetPorts normalizes, re-initializes blocker, and re-applies active rule on retained port 443.
    handle
        .send(EngineCommand::SetPorts(vec![8443, 0, 443, 8443]))
        .unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.config.ports == vec![443, 8443]
    });
    assert_eq!(load_config(dir.path()).unwrap().ports, vec![443, 8443]);
    {
        let blocker = harness.blocker_state.lock().unwrap();
        assert_eq!(blocker.init_calls, vec![vec![443], vec![443, 8443]]);
        assert_eq!(blocker.blocked_ips.len(), 2);
    }

    // Empty SetPorts falls back to [443].
    handle.send(EngineCommand::SetPorts(vec![0])).unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.config.ports == vec![443]
    });

    // AdjustMaxLatency, AdjustMaxJitter, SetCooldownMinutes, ToggleRestartNetworkService.
    handle
        .send(EngineCommand::AdjustMaxLatency(-5000.0))
        .unwrap();
    handle.send(EngineCommand::AdjustMaxJitter(5000.0)).unwrap();
    handle.send(EngineCommand::SetCooldownMinutes(0)).unwrap();
    handle
        .send(EngineCommand::ToggleRestartNetworkService)
        .unwrap();
    let snap = wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        (s.config.max_latency_ms - 20.0).abs() < f64::EPSILON
            && (s.config.max_jitter_ms - 1000.0).abs() < f64::EPSILON
            && s.config.cooldown_minutes == 1
            && !s.config.restart_network_service
    });
    assert_eq!(snap.config.cooldown_minutes, 1);

    handle
        .send(EngineCommand::SetCooldownMinutes(99999))
        .unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.config.cooldown_minutes == 1440
    });
    assert_eq!(load_config(dir.path()).unwrap().cooldown_minutes, 1440);

    // RemoveTarget unblocks and removes nodes owned by removed target.
    handle
        .send(EngineCommand::RemoveTarget("ALPHA".to_string()))
        .unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.config.targets == vec!["beta".to_string()] && s.nodes.is_empty()
    });
    assert!(
        harness
            .blocker_state
            .lock()
            .unwrap()
            .unblocked_ips
            .iter()
            .any(|(_, ip, port)| *ip == ip_alpha && *port == 443)
    );

    // ClearAll invokes blocker.clear_all() and wipes tracked records.
    handle
        .send(EngineCommand::ManualBlockNode("1.1.1.1".parse().unwrap()))
        .unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| s.nodes.len() == 1);
    handle.send(EngineCommand::ClearAll).unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.nodes.is_empty() && s.subnets.is_empty() && s.active_block_count == 0
    });
    assert_eq!(harness.blocker_state.lock().unwrap().clear_all_calls, 1);
    assert!(!dir.path().join("state.json").exists());

    handle.shutdown();
}

#[test]
fn enabling_runtime_toggles_reconciles_rules_and_escalates_subnets() {
    let dir = TempDirGuard::new("toggle-reconcile");
    let harness = build_harness(true, false);

    let v4_1: IpAddr = "110.242.68.1".parse().unwrap();
    let v4_2: IpAddr = "110.242.68.2".parse().unwrap();
    let v4_3: IpAddr = "110.242.68.3".parse().unwrap();
    let v6_1: IpAddr = "2408:8000:1234::1".parse().unwrap();

    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "alpha".to_string(),
            vec![
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    58001,
                    "110.242.68.1",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    58002,
                    "110.242.68.2",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    58003,
                    "110.242.68.3",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    58004,
                    "2408:8000:1234::1",
                    443,
                ),
            ],
        );

    let mut cfg = fast_config(&["alpha"]);
    cfg.auto_block = false;
    cfg.subnet_quarantine = false;

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: cfg,
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        |_ip, _port, _cfg, _cancel| metrics_dead(),
    )
    .expect("spawn engine");

    wait_for_snapshot(&handle, Duration::from_secs(3), |s| s.nodes.len() == 4);
    assert!(harness.blocker_state.lock().unwrap().blocked_ips.is_empty());

    // ToggleAutoBlock ON reconciles all 4 blocked nodes.
    handle.send(EngineCommand::ToggleAutoBlock).unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| s.auto_block);
    {
        let blocker = harness.blocker_state.lock().unwrap();
        for ip in [v4_1, v4_2, v4_3, v6_1] {
            assert!(blocker.blocked_ips.iter().any(|(_, b, _)| *b == ip));
        }
        assert!(blocker.blocked_subnets.is_empty());
    }

    // ToggleSubnetQuarantine ON immediately escalates the 3 dead IPv4 nodes to /24 quarantine.
    handle.send(EngineCommand::ToggleSubnetQuarantine).unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.config.subnet_quarantine
            && s.subnets
                .iter()
                .any(|sub| sub.prefix == "110.242.68.0/24" && sub.quarantined)
    });
    assert!(
        harness
            .blocker_state
            .lock()
            .unwrap()
            .blocked_subnets
            .iter()
            .any(|(_, p, _)| p == "110.242.68.0/24")
    );

    // ToggleIpv6 OFF unblocks active IPv6 node.
    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .clear();
    thread::sleep(Duration::from_millis(50));

    handle.send(EngineCommand::ToggleIpv6).unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        !s.config.enable_ipv6
            && s.nodes
                .iter()
                .any(|n| n.ip == v6_1 && n.status == NodeStatus::Expired)
    });
    assert!(
        harness
            .blocker_state
            .lock()
            .unwrap()
            .unblocked_ips
            .iter()
            .any(|(_, ip, _)| *ip == v6_1)
    );

    // ToggleSubnetQuarantine OFF unblocks quarantined subnet, and PauseAutoBlock pauses auto-blocking.
    handle.send(EngineCommand::ToggleSubnetQuarantine).unwrap();
    handle.send(EngineCommand::PauseAutoBlock).unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        !s.config.subnet_quarantine
            && !s.auto_block
            && s.subnets
                .iter()
                .all(|sub| sub.prefix != "110.242.68.0/24" || !sub.quarantined)
    });
    assert!(
        harness
            .blocker_state
            .lock()
            .unwrap()
            .unblocked_subnets
            .iter()
            .any(|(_, prefix, _)| prefix == "110.242.68.0/24")
    );

    handle.shutdown();
}

#[test]
fn canonicalizes_ipv4_mapped_ipv6_endpoints_and_commands() {
    let dir = TempDirGuard::new("ipv4-mapped");
    let harness = build_harness(true, false);

    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "alpha".to_string(),
            vec![
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    59001,
                    "::ffff:110.242.68.1",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    59002,
                    "::ffff:110.242.68.2",
                    443,
                ),
                conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    59003,
                    "::ffff:110.242.68.3",
                    443,
                ),
            ],
        );

    let mut cfg = fast_config(&["alpha"]);
    cfg.enable_ipv6 = false;

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: cfg,
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        |_ip, _port, _cfg, _cancel| metrics_dead(),
    )
    .expect("spawn engine");

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.subnets
            .iter()
            .any(|sub| sub.prefix == "110.242.68.0/24" && sub.quarantined)
    });

    let canonical_1: IpAddr = "110.242.68.1".parse().unwrap();
    assert_eq!(snap.nodes.len(), 3);
    assert!(snap.nodes.iter().all(|n| n.family == IpFamily::V4));
    assert!(snap.nodes.iter().all(|n| n.subnet == "110.242.68.0/24"));
    assert!(snap.subnets.iter().all(|s| s.prefix != "::/48"));

    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .clear();
    thread::sleep(Duration::from_millis(50));

    let mapped_1: IpAddr = "::ffff:110.242.68.1".parse().unwrap();
    handle.send(EngineCommand::UnblockNode(mapped_1)).unwrap();
    wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.nodes
            .iter()
            .any(|n| n.ip == canonical_1 && n.status == NodeStatus::Expired)
    });

    let blocker = harness.blocker_state.lock().unwrap();
    assert!(
        blocker
            .blocked_ips
            .iter()
            .any(|(_, ip, _)| *ip == canonical_1)
    );
    assert!(
        blocker
            .unblocked_ips
            .iter()
            .any(|(_, ip, _)| *ip == canonical_1)
    );
    assert!(
        blocker
            .blocked_subnets
            .iter()
            .any(|(_, prefix, _)| prefix == "110.242.68.0/24")
    );
    drop(blocker);

    handle.shutdown();
}

#[test]
fn permission_denied_falls_back_to_observe_only_mode() {
    let dir = TempDirGuard::new("perm-denied");
    let harness = build_harness(true, true);

    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "alpha".to_string(),
            vec![conn(
                "alpha",
                1001,
                Some("/mock/alpha"),
                55001,
                "1.1.1.1",
                443,
            )],
        );

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: fast_config(&["alpha"]),
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        |_ip, _port, _cfg, _cancel| metrics_dead(),
    )
    .expect("startup must not fail on PermissionDenied");

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| s.nodes.len() == 1);
    assert!(!snap.platform.is_elevated);
    assert!(snap.events.iter().any(|e| {
        e.level == EventLevel::Warn
            && (e.message.to_lowercase().contains("admin")
                || e.message.to_lowercase().contains("sudo"))
    }));
    assert_eq!(snap.nodes[0].status, NodeStatus::Blocked);
    assert!(harness.blocker_state.lock().unwrap().blocked_ips.is_empty());

    handle.shutdown();
}

#[test]
fn clears_invalid_app_path_override_and_emits_target_lifecycle_events() {
    let dir = TempDirGuard::new("invalid-override");
    let harness = build_harness(true, false);

    {
        let mut mon = harness.monitor_state.lock().unwrap();
        mon.pids_by_target.clear();
        mon.executables_by_target.clear();
    }

    let mut cfg = fast_config(&["alpha"]);
    cfg.app_paths = BTreeMap::from([("alpha".to_string(), dir.path().join("missing-alpha.exe"))]);

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: cfg,
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        |_ip, _port, _cfg, _cancel| metrics_ok(20.0, 2.0),
    )
    .expect("spawn engine");

    let initial = handle.snapshot();
    assert_eq!(initial.targets.len(), 1);
    assert_eq!(initial.targets[0].executable, None);
    assert!(initial.events.iter().any(|e| e.level == EventLevel::Warn));

    let discovered = PathBuf::from("/valid/alpha.exe");
    {
        let mut mon = harness.monitor_state.lock().unwrap();
        mon.pids_by_target.insert("alpha".to_string(), vec![7777]);
        mon.executables_by_target
            .insert("alpha".to_string(), discovered.clone());
    }

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.targets
            .iter()
            .any(|t| t.name == "alpha" && t.executable.as_ref() == Some(&discovered))
    });
    assert!(
        snap.events
            .iter()
            .any(|e| e.level == EventLevel::Info && e.message.contains("Detected target"))
    );
    assert!(
        snap.events
            .iter()
            .any(|e| e.level == EventLevel::Info && e.message.contains("Discovered target"))
    );

    harness.monitor_state.lock().unwrap().pids_by_target.clear();
    wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.targets.iter().all(|t| t.pids.is_empty())
            && s.events
                .iter()
                .any(|e| e.level == EventLevel::Info && e.message.contains("exited"))
    });

    handle.shutdown();
}

#[test]
fn cancel_flag_shutdown_and_drop_cancel_probes_and_release_blocker() {
    // 1. Signal-driven cancel_flag cancels slow probe in <250ms and calls blocker.shutdown().
    {
        let dir = TempDirGuard::new("cancel-flag");
        let harness = build_harness(true, false);
        harness
            .monitor_state
            .lock()
            .unwrap()
            .connections_by_target
            .insert(
                "alpha".to_string(),
                vec![conn(
                    "alpha",
                    1001,
                    Some("/mock/alpha"),
                    56001,
                    "1.1.1.1",
                    443,
                )],
            );

        let probe_started = Arc::new(AtomicBool::new(false));
        let started_clone = Arc::clone(&probe_started);

        let mut handle = spawn_engine_with_prober(
            EngineOptions {
                config: fast_config(&["alpha"]),
                config_dir: dir.path().to_path_buf(),
                dry_run: false,
            },
            harness.platform,
            move |_ip, _port, _cfg, cancel| {
                started_clone.store(true, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline && !cancel.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(10));
                }
                metrics_dead()
            },
        )
        .expect("spawn engine");

        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while !probe_started.load(Ordering::SeqCst) && Instant::now() < wait_deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(probe_started.load(Ordering::SeqCst));
        assert!(!handle.is_cancelled());

        let start = Instant::now();
        handle.cancel_flag().store(true, Ordering::SeqCst);
        let _ = handle.command_sender().send(EngineCommand::Shutdown);

        assert!(handle.is_cancelled());
        wait_for_snapshot(&handle, Duration::from_millis(250), |s| !s.running);
        assert!(start.elapsed() < Duration::from_millis(250));
        assert!(harness.blocker_state.lock().unwrap().shutdown_calls >= 1);

        handle.shutdown();
    }

    // 2. Dropping EngineHandle without calling shutdown() still invokes blocker.shutdown().
    {
        let dir = TempDirGuard::new("drop-shutdown");
        let harness = build_harness(true, false);
        let blocker_state = Arc::clone(&harness.blocker_state);

        let handle = spawn_engine_with_prober(
            EngineOptions {
                config: fast_config(&["alpha"]),
                config_dir: dir.path().to_path_buf(),
                dry_run: false,
            },
            harness.platform,
            |_ip, _port, _cfg, _cancel| metrics_ok(15.0, 1.0),
        )
        .expect("spawn engine");

        drop(handle);
        assert!(blocker_state.lock().unwrap().shutdown_calls >= 1);
    }
}

#[test]
fn shared_ip_and_subnet_across_targets_isolate_per_app_rules_and_remove_target() {
    let dir = TempDirGuard::new("shared-targets");
    let harness = build_harness(true, false);

    let bad_1: IpAddr = "110.242.68.1".parse().unwrap();
    let bad_2: IpAddr = "110.242.68.2".parse().unwrap();
    let bad_3: IpAddr = "110.242.68.3".parse().unwrap();
    let path_a = PathBuf::from("/mock/appA");
    let path_b = PathBuf::from("/mock/appB");

    {
        let mut mon = harness.monitor_state.lock().unwrap();
        mon.pids_by_target.clear();
        mon.executables_by_target.clear();
        mon.pids_by_target.insert("appa".to_string(), vec![101]);
        mon.pids_by_target.insert("appb".to_string(), vec![202]);
        mon.executables_by_target
            .insert("appa".to_string(), path_a.clone());
        mon.executables_by_target
            .insert("appb".to_string(), path_b.clone());
        // Start with only appA hitting the bad IPs/subnet.
        mon.connections_by_target.insert(
            "appa".to_string(),
            vec![
                conn("appA", 101, Some("/mock/appA"), 50001, "110.242.68.1", 443),
                conn("appA", 101, Some("/mock/appA"), 50002, "110.242.68.2", 443),
                conn("appA", 101, Some("/mock/appA"), 50003, "110.242.68.3", 443),
            ],
        );
    }

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: fast_config(&["appA", "appB"]),
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        |_ip, _port, _cfg, _cancel| metrics_dead(),
    )
    .expect("spawn engine");

    // Wait for appA to block all 3 IPs and quarantine 110.242.68.0/24.
    wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.nodes.len() == 3
            && s.subnets.iter().any(|sub| {
                sub.target_name == "appA" && sub.prefix == "110.242.68.0/24" && sub.quarantined
            })
    });

    // Now appB connects to the exact same 3 bad IPs on port 443.
    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "appb".to_string(),
            vec![
                conn("appB", 202, Some("/mock/appB"), 51001, "110.242.68.1", 443),
                conn("appB", 202, Some("/mock/appB"), 51002, "110.242.68.2", 443),
                conn("appB", 202, Some("/mock/appB"), 51003, "110.242.68.3", 443),
            ],
        );

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.nodes.len() == 6
            && s.subnets
                .iter()
                .filter(|sub| sub.prefix == "110.242.68.0/24" && sub.quarantined)
                .count()
                == 2
    });
    assert_eq!(snap.active_block_count, 8);
    {
        let blocker = harness.blocker_state.lock().unwrap();
        for ip in [bad_1, bad_2, bad_3] {
            assert!(
                blocker
                    .blocked_ips
                    .contains(&(Some(path_a.clone()), ip, 443))
            );
            assert!(
                blocker
                    .blocked_ips
                    .contains(&(Some(path_b.clone()), ip, 443))
            );
        }
        assert!(blocker.blocked_subnets.contains(&(
            Some(path_a.clone()),
            "110.242.68.0/24".to_string(),
            443
        )));
        assert!(blocker.blocked_subnets.contains(&(
            Some(path_b.clone()),
            "110.242.68.0/24".to_string(),
            443
        )));
    }

    // Removing appA must unblock ONLY appA's IP and subnet rules, keeping appB intact.
    handle
        .send(EngineCommand::RemoveTarget("appA".to_string()))
        .unwrap();
    let snap = wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.config.targets == vec!["appB".to_string()] && s.nodes.len() == 3 && s.subnets.len() == 1
    });
    assert!(
        snap.nodes
            .iter()
            .all(|n| n.target_name == "appB" && n.status == NodeStatus::Blocked)
    );
    assert_eq!(snap.subnets[0].target_name, "appB");
    assert!(snap.subnets[0].quarantined);
    assert_eq!(snap.active_block_count, 4);

    {
        let blocker = harness.blocker_state.lock().unwrap();
        for ip in [bad_1, bad_2, bad_3] {
            assert!(
                blocker
                    .unblocked_ips
                    .contains(&(Some(path_a.clone()), ip, 443))
            );
            assert!(
                !blocker
                    .unblocked_ips
                    .iter()
                    .any(|(p, _, _)| p.as_ref() == Some(&path_b))
            );
        }
        assert!(blocker.unblocked_subnets.contains(&(
            Some(path_a),
            "110.242.68.0/24".to_string(),
            443
        )));
        assert!(
            !blocker
                .unblocked_subnets
                .iter()
                .any(|(p, _, _)| p.as_ref() == Some(&path_b))
        );
    }

    handle.shutdown();
}

#[test]
fn shared_ip_across_multiple_ports_isolates_port_rules_and_set_ports() {
    let dir = TempDirGuard::new("shared-ports");
    let harness = build_harness(true, false);

    let shared_ip: IpAddr = "9.9.9.9".parse().unwrap();
    let alpha_path = PathBuf::from("/mock/alpha");

    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "alpha".to_string(),
            vec![conn(
                "alpha",
                1001,
                Some("/mock/alpha"),
                57001,
                "9.9.9.9",
                443,
            )],
        );

    let mut cfg = fast_config(&["alpha"]);
    cfg.ports = vec![443, 8443];

    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: cfg,
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        |_ip, _port, _cfg, _cancel| metrics_dead(),
    )
    .expect("spawn engine");

    // Wait for port 443 to be blocked first.
    wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.nodes
            .iter()
            .any(|n| n.ip == shared_ip && n.port == 443 && n.status == NodeStatus::Blocked)
    });

    // Now the same target connects to the same IP on port 8443.
    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .get_mut("alpha")
        .unwrap()
        .push(conn(
            "alpha",
            1001,
            Some("/mock/alpha"),
            57002,
            "9.9.9.9",
            8443,
        ));

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.nodes.len() == 2
            && s.nodes
                .iter()
                .any(|n| n.ip == shared_ip && n.port == 443 && n.status == NodeStatus::Blocked)
            && s.nodes
                .iter()
                .any(|n| n.ip == shared_ip && n.port == 8443 && n.status == NodeStatus::Blocked)
    });
    assert_eq!(snap.active_block_count, 2);
    {
        let blocker = harness.blocker_state.lock().unwrap();
        assert!(
            blocker
                .blocked_ips
                .contains(&(Some(alpha_path.clone()), shared_ip, 443))
        );
        assert!(
            blocker
                .blocked_ips
                .contains(&(Some(alpha_path.clone()), shared_ip, 8443))
        );
    }

    // Remove port 8443 via SetPorts([443]): unblocks 8443 and keeps 443 active & restored.
    handle.send(EngineCommand::SetPorts(vec![443])).unwrap();
    let snap = wait_for_snapshot(&handle, Duration::from_secs(2), |s| {
        s.config.ports == vec![443]
            && s.nodes
                .iter()
                .any(|n| n.ip == shared_ip && n.port == 443 && n.status == NodeStatus::Blocked)
            && s.nodes
                .iter()
                .any(|n| n.ip == shared_ip && n.port == 8443 && n.status == NodeStatus::Expired)
    });
    assert_eq!(snap.active_block_count, 1);

    {
        let blocker = harness.blocker_state.lock().unwrap();
        assert_eq!(blocker.init_calls, vec![vec![443, 8443], vec![443]]);
        assert!(
            blocker
                .unblocked_ips
                .contains(&(Some(alpha_path.clone()), shared_ip, 8443))
        );
        assert!(
            !blocker
                .unblocked_ips
                .contains(&(Some(alpha_path.clone()), shared_ip, 443))
        );
        // Port 443 was applied initially and restored once after SetPorts; port 8443 was never restored.
        let blocks_443 = blocker
            .blocked_ips
            .iter()
            .filter(|(p, ip, port)| {
                p.as_ref() == Some(&alpha_path) && *ip == shared_ip && *port == 443
            })
            .count();
        let blocks_8443 = blocker
            .blocked_ips
            .iter()
            .filter(|(p, ip, port)| {
                p.as_ref() == Some(&alpha_path) && *ip == shared_ip && *port == 8443
            })
            .count();
        assert_eq!(blocks_443, 2);
        assert_eq!(blocks_8443, 1);
    }

    handle.shutdown();
}

#[test]
fn live_nodes_are_probed_again_and_blocked_once_they_turn_bad() {
    let dir = TempDirGuard::new("reprobe-interval");
    let harness = build_harness(true, false);
    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "alpha".to_string(),
            vec![conn(
                "alpha",
                1001,
                Some("/mock/alpha"),
                51001,
                "1.2.3.20",
                443,
            )],
        );

    let calls = Arc::new(Mutex::new(0usize));
    let calls_clone = Arc::clone(&calls);
    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: AppConfig {
                reprobe_interval_ms: 60,
                ..fast_config(&["alpha"])
            },
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        move |_ip, _port, _cfg, _cancel| {
            let mut count = calls_clone.lock().unwrap();
            *count += 1;
            if *count <= 2 {
                metrics_ok(20.0, 5.0)
            } else {
                metrics_ok(400.0, 5.0)
            }
        },
    )
    .expect("spawn engine");

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| s.nodes.len() == 1);
    assert_eq!(snap.nodes[0].status, NodeStatus::Good);

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.nodes[0].status == NodeStatus::Blocked
    });
    assert_eq!(snap.nodes[0].metrics.unwrap().median_ms, Some(400.0));
    assert_eq!(*calls.lock().unwrap(), 3);

    handle.shutdown();
}

#[test]
fn loss_that_keeps_recurring_blocks_a_node_no_single_probe_condemns() {
    let dir = TempDirGuard::new("loss-window");
    let harness = build_harness(true, false);
    let lossy: IpAddr = "1.2.3.30".parse().unwrap();
    let clean: IpAddr = "1.2.4.31".parse().unwrap();
    harness
        .monitor_state
        .lock()
        .unwrap()
        .connections_by_target
        .insert(
            "alpha".to_string(),
            vec![
                conn("alpha", 1001, Some("/mock/alpha"), 51001, "1.2.3.30", 443),
                conn("alpha", 1001, Some("/mock/alpha"), 51002, "1.2.4.31", 443),
            ],
        );

    let clean_calls = Arc::new(Mutex::new(0usize));
    let clean_calls_clone = Arc::clone(&clean_calls);
    let mut handle = spawn_engine_with_prober(
        EngineOptions {
            config: AppConfig {
                reprobe_interval_ms: 40,
                ..fast_config(&["alpha"])
            },
            config_dir: dir.path().to_path_buf(),
            dry_run: false,
        },
        harness.platform,
        move |ip, _port, _cfg, _cancel| {
            if ip == lossy {
                ProbeMetrics {
                    success: 4,
                    ..metrics_ok(30.0, 5.0)
                }
            } else {
                *clean_calls_clone.lock().unwrap() += 1;
                metrics_ok(30.0, 5.0)
            }
        },
    )
    .expect("spawn engine");

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |s| {
        s.nodes
            .iter()
            .any(|n| n.ip == lossy && n.status == NodeStatus::Blocked)
    });
    let lossy_node = snap.nodes.iter().find(|n| n.ip == lossy).unwrap();
    assert_eq!(
        lossy_node.block_reason.as_deref(),
        Some("ok 12/15 over 3 probes")
    );

    let snap = wait_for_snapshot(&handle, Duration::from_secs(3), |_| {
        *clean_calls.lock().unwrap() >= 6
    });
    let clean_node = snap.nodes.iter().find(|n| n.ip == clean).unwrap();
    assert_eq!(clean_node.status, NodeStatus::Good);

    handle.shutdown();
}
