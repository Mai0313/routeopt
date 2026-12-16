use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use clap::Parser;

use crate::core::config::{AppConfig, default_config_dir, load_config};
use crate::core::engine::{EngineHandle, EngineOptions, spawn_engine};
use crate::core::model::{EngineCommand, EngineEvent, EventLevel};
use crate::core::probe::{ProbeConfig, probe_tcp_endpoint};
use crate::platform::create_platform;
use crate::tui;

const DEFAULT_PROBE_PORT: u16 = 443;
const HEADLESS_POLL_INTERVAL: Duration = Duration::from_millis(250);
#[cfg(windows)]
const CONSOLE_CLOSE_TIMEOUT: Duration = Duration::from_secs(4);

struct ShutdownGuard {
    done: Arc<(Mutex<bool>, Condvar)>,
}

impl ShutdownGuard {
    fn new(done: Arc<(Mutex<bool>, Condvar)>) -> Self {
        Self { done }
    }
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.done;
        let mut finished = lock.lock().unwrap_or_else(|poison| poison.into_inner());
        *finished = true;
        cvar.notify_all();
    }
}

/// Cross-platform CDN route optimizer.
#[derive(Debug, Parser)]
#[command(
    name = "routeopt",
    about = "Cross-platform CDN route optimizer with a mouse-driven TUI and dynamic OS firewall blocking",
    disable_version_flag = true
)]
pub struct Cli {
    /// Print build version metadata and exit.
    #[arg(short = 'V', long = "version")]
    pub version: bool,

    /// Monitor connections and probe nodes without modifying OS firewall rules.
    #[arg(long)]
    pub dry_run: bool,

    /// Run without the interactive TUI.
    #[arg(long)]
    pub headless: bool,

    /// Target process name(s) to monitor (repeatable).
    #[arg(short = 't', long = "target", value_name = "NAME")]
    pub targets: Vec<String>,

    /// Explicit executable path override for a target in `TARGET=PATH` form (repeatable).
    #[arg(long = "app-path", value_name = "TARGET=PATH", value_parser = parse_app_path)]
    pub app_paths: Vec<(String, PathBuf)>,

    /// Remote TCP port(s) to monitor (repeatable; defaults to 443).
    #[arg(short = 'p', long = "port", value_name = "PORT")]
    pub ports: Vec<u16>,

    /// Override the directory used for config.json.
    #[arg(long, value_name = "DIR")]
    pub config_dir: Option<PathBuf>,

    /// Override the maximum latency threshold in milliseconds.
    #[arg(long, value_name = "MS")]
    pub max_latency: Option<f64>,

    /// Override the maximum jitter threshold in milliseconds.
    #[arg(long, value_name = "MS")]
    pub max_jitter: Option<f64>,

    /// Override the session block cooldown duration in minutes.
    #[arg(long, value_name = "MIN")]
    pub cooldown: Option<u64>,

    /// Run a one-shot TCP probe against `IP` or `IP:PORT` without modifying firewall rules.
    #[arg(long, value_name = "IP[:PORT]", value_parser = parse_probe_target)]
    pub probe: Option<(IpAddr, u16)>,

    /// Start with automatic blocking paused.
    #[arg(long)]
    pub no_auto_block: bool,

    /// Disable IPv6 monitoring and blocking.
    #[arg(long)]
    pub no_ipv6: bool,

    /// Do not ask for Administrator or root rights when started without them.
    #[arg(long)]
    pub no_elevate: bool,

    /// Process whose console this elevated copy takes over.
    #[cfg(windows)]
    #[arg(long, hide = true, value_name = "PID")]
    pub attach_console: Option<u32>,

    /// Variable describing that console's terminal, which an elevated copy does not inherit.
    #[cfg(windows)]
    #[arg(long, hide = true, value_name = "NAME=VALUE")]
    pub terminal_env: Vec<String>,
}

/// Exit code of an elevated copy that could not reach the console it was started for.
const NO_CONSOLE_EXIT: u8 = 3;

/// Variables the interface reads to learn what the terminal can show.
const TERMINAL_ENV: [&str; 5] = [
    "WT_SESSION",
    "TERM_PROGRAM",
    "COLORFGBG",
    "NO_COLOR",
    "TERM",
];

/// Parses a `TARGET=PATH` CLI argument for `--app-path`.
pub fn parse_app_path(raw: &str) -> Result<(String, PathBuf), String> {
    let (target, path) = raw
        .split_once('=')
        .ok_or_else(|| "expected TARGET=PATH (for example: douyin=/path/to/bin)".to_string())?;
    let target = target.trim();
    let path = path.trim();
    if target.is_empty() || path.is_empty() {
        return Err("both TARGET and PATH must be non-empty in TARGET=PATH".to_string());
    }
    Ok((target.to_string(), PathBuf::from(path)))
}

/// Parses an `IP` (defaulting to port 443) or `IP:PORT` / `[IPv6]:PORT` probe endpoint.
pub fn parse_probe_target(raw: &str) -> Result<(IpAddr, u16), String> {
    let trimmed = raw.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if sock.port() == 0 {
            return Err("probe port must be between 1 and 65535".to_string());
        }
        return Ok((sock.ip(), sock.port()));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok((ip, DEFAULT_PROBE_PORT));
    }
    Err(format!(
        "invalid probe target '{trimmed}': expected IP, IP:PORT, or [IPv6]:PORT"
    ))
}

/// Applies CLI overrides to a loaded [`AppConfig`].
pub fn apply_cli_overrides(config: &mut AppConfig, cli: &Cli) {
    if !cli.targets.is_empty() {
        let mut deduped = Vec::new();
        for target in &cli.targets {
            let trimmed = target.trim();
            if !trimmed.is_empty()
                && !deduped
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
            {
                deduped.push(trimmed.to_string());
            }
        }
        if !deduped.is_empty() {
            config.targets = deduped;
        }
    }

    for (target, path) in &cli.app_paths {
        config
            .app_paths
            .retain(|k, _| !k.trim().eq_ignore_ascii_case(target));
        config.app_paths.insert(target.clone(), path.clone());
    }

    if !cli.ports.is_empty() {
        let mut ports: Vec<u16> = cli.ports.iter().copied().filter(|&p| p > 0).collect();
        ports.sort_unstable();
        ports.dedup();
        if !ports.is_empty() {
            config.ports = ports;
        }
    }

    if let Some(max_latency) = cli.max_latency {
        config.max_latency_ms = max_latency;
    }
    if let Some(max_jitter) = cli.max_jitter {
        config.max_jitter_ms = max_jitter;
    }
    if let Some(cooldown) = cli.cooldown {
        config.cooldown_minutes = cooldown;
    }
    if cli.no_auto_block {
        config.auto_block = false;
    }
    if cli.no_ipv6 {
        config.enable_ipv6 = false;
    }
}

/// Executes the `routeopt` CLI entry point.
pub fn run() -> ExitCode {
    let cli = Cli::parse();

    #[cfg(windows)]
    if let Some(pid) = cli.attach_console
        && crate::platform::windows::attach_console(pid).is_err()
    {
        return ExitCode::from(NO_CONSOLE_EXIT);
    }
    #[cfg(windows)]
    for (name, value) in cli
        .terminal_env
        .iter()
        .filter_map(|pair| pair.split_once('='))
    {
        // SAFETY: no other thread has been started yet.
        unsafe { std::env::set_var(name, value) };
    }

    if cli.version {
        println!("routeopt v{}", crate::version());
        println!(
            "Built with Rust {} and Cargo {}",
            crate::rust_version(),
            crate::cargo_version()
        );
        return ExitCode::SUCCESS;
    }

    if let Some((ip, port)) = cli.probe {
        return run_one_shot_probe(ip, port);
    }

    let config_dir = match &cli.config_dir {
        Some(dir) => dir.clone(),
        None => match default_config_dir() {
            Ok(dir) => dir,
            Err(err) => {
                eprintln!("Error: {err}");
                return ExitCode::FAILURE;
            }
        },
    };

    let mut config = match load_config(&config_dir) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Error loading config: {err}");
            return ExitCode::FAILURE;
        }
    };

    apply_cli_overrides(&mut config, &cli);

    let shutdown_done = Arc::new((Mutex::new(false), Condvar::new()));
    let shutdown_guard = ShutdownGuard::new(Arc::clone(&shutdown_done));

    let platform = create_platform(cli.dry_run);
    // Without the rights to block, the interactive session would only watch; a headless run
    // may be writing to a pipe, which a restarted copy would lose.
    if !cli.dry_run && !cli.headless && !cli.no_elevate && !platform.info.is_elevated {
        // The copy must never ask again.
        let mut extra_args = vec![OsString::from("--no-elevate")];
        if cfg!(windows) {
            // It must keep this user's settings even when another account approves the prompt.
            // Under `sudo` it uses root's instead, as `sudo routeopt` always has: root writing
            // into this user's directory would leave files they can no longer change.
            if cli.config_dir.is_none() {
                extra_args.push("--config-dir".into());
                extra_args.push(config_dir.clone().into_os_string());
            }
            extra_args.push("--attach-console".into());
            extra_args.push(std::process::id().to_string().into());
            for name in TERMINAL_ENV {
                if let Ok(value) = std::env::var(name) {
                    extra_args.push("--terminal-env".into());
                    extra_args.push(format!("{name}={value}").into());
                }
            }
        } else {
            eprintln!("Blocking needs root, asking through sudo (--no-elevate skips this).");
        }
        match crate::platform::relaunch_elevated(&extra_args) {
            // The copy drew nothing, so this process carries on without the rights.
            Some(exit_code) if exit_code == u32::from(NO_CONSOLE_EXIT) => {}
            Some(0) => return ExitCode::SUCCESS,
            Some(_) => return ExitCode::FAILURE,
            None => {}
        }
    }
    let options = EngineOptions {
        config,
        config_dir,
        dry_run: cli.dry_run,
    };

    let engine = match spawn_engine(options, platform) {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("Error starting engine: {err}");
            return ExitCode::FAILURE;
        }
    };

    let stop_flag = Arc::new(AtomicBool::new(false));
    install_signal_handlers(&stop_flag, &engine, &shutdown_done);

    #[cfg(windows)]
    if let Some(pid) = cli.attach_console {
        // This copy is the session of the process that started it, and ends with it.
        let stop = Arc::clone(&stop_flag);
        let cancel = engine.cancel_flag();
        let commands = engine.command_sender();
        thread::spawn(move || {
            if crate::platform::windows::wait_for_exit(pid) {
                stop.store(true, Ordering::SeqCst);
                cancel.store(true, Ordering::SeqCst);
                let _ = commands.send(EngineCommand::Shutdown);
            }
        });
    }

    let exit_code = if cli.headless {
        run_headless(engine, &stop_flag);
        ExitCode::SUCCESS
    } else if let Err(err) = tui::run_tui(engine) {
        eprintln!("TUI error: {err}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    };

    drop(shutdown_guard);
    exit_code
}

fn run_one_shot_probe(ip: IpAddr, port: u16) -> ExitCode {
    let config = ProbeConfig::default();
    let endpoint = SocketAddr::new(ip, port);
    println!(
        "Probing {endpoint} ({} attempts, timeout {}ms)...",
        config.count,
        config.timeout.as_millis()
    );

    let metrics = probe_tcp_endpoint(ip, port, &config);
    let pct = metrics.success_rate() * 100.0;
    println!("Success: {}/{} ({pct:.0}%)", metrics.success, metrics.total);
    println!("Median:  {}", format_optional_ms(metrics.median_ms));
    println!("Average: {}", format_optional_ms(metrics.avg_ms));
    println!("Jitter:  {}", format_optional_ms(metrics.jitter_ms));

    if metrics.success > 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn format_optional_ms(value: Option<f64>) -> String {
    match value {
        Some(ms) => format!("{ms:.1} ms"),
        None => "N/A".to_string(),
    }
}

fn install_signal_handlers(
    stop_flag: &Arc<AtomicBool>,
    engine: &EngineHandle,
    shutdown_done: &Arc<(Mutex<bool>, Condvar)>,
) {
    let ctrlc_stop = Arc::clone(stop_flag);
    let ctrlc_cancel = engine.cancel_flag();
    let ctrlc_tx = engine.command_sender();
    if let Err(err) = ctrlc::set_handler(move || {
        ctrlc_stop.store(true, Ordering::SeqCst);
        ctrlc_cancel.store(true, Ordering::SeqCst);
        let _ = ctrlc_tx.send(EngineCommand::Shutdown);
    }) {
        eprintln!("Warning: failed to install termination signal handler: {err}");
    }

    // Register after ctrlc because Windows invokes SetConsoleCtrlHandler callbacks in LIFO order.
    #[cfg(windows)]
    {
        let close_stop = Arc::clone(stop_flag);
        let close_cancel = engine.cancel_flag();
        let close_tx = engine.command_sender();
        if let Err(err) = crate::platform::windows::install_console_close_handler(
            move || {
                close_stop.store(true, Ordering::SeqCst);
                close_cancel.store(true, Ordering::SeqCst);
                let _ = close_tx.send(EngineCommand::Shutdown);
            },
            Arc::clone(shutdown_done),
            CONSOLE_CLOSE_TIMEOUT,
        ) {
            eprintln!("Warning: failed to install Windows console close handler: {err}");
        }
    }

    #[cfg(not(windows))]
    let _ = shutdown_done;
}

fn run_headless(mut engine: EngineHandle, stop_flag: &AtomicBool) {
    let initial = engine.snapshot();
    let targets_display = if initial.config.targets.is_empty() {
        "(none)".to_string()
    } else {
        initial.config.targets.join(", ")
    };
    let ports_display = initial
        .config
        .ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "routeopt v{} headless mode | backend: {} | targets: {} | ports: {} | dry-run: {}",
        crate::version(),
        initial.platform.backend_name,
        targets_display,
        ports_display,
        initial.dry_run
    );

    let mut last_event_id: u64 = 0;
    loop {
        let snapshot = engine.snapshot();
        for event in events_after(&snapshot.events, last_event_id) {
            print_event(event);
            last_event_id = last_event_id.max(event.id);
        }

        if stop_flag.load(Ordering::SeqCst) || engine.is_cancelled() || !snapshot.running {
            break;
        }

        thread::sleep(HEADLESS_POLL_INTERVAL);
    }

    engine.shutdown();
    let final_snapshot = engine.snapshot();
    for event in events_after(&final_snapshot.events, last_event_id) {
        print_event(event);
    }
}

fn events_after(events: &[EngineEvent], last_event_id: u64) -> impl Iterator<Item = &EngineEvent> {
    events.iter().filter(move |ev| ev.id > last_event_id)
}

fn print_event(event: &EngineEvent) {
    let level = match event.level {
        EventLevel::Info => "INFO",
        EventLevel::Warn => "WARN",
        EventLevel::Error => "ERROR",
        EventLevel::Action => "ACTION",
    };
    println!(
        "[{}] [{level:<6}] {}",
        event.timestamp.format("%H:%M:%S"),
        event.message
    );
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;

    #[test]
    fn parses_all_cli_flags_and_repeatable_options() {
        let cli = Cli::try_parse_from([
            "routeopt",
            "--dry-run",
            "--headless",
            "-t",
            "douyin",
            "--target",
            "bilibili",
            "--app-path",
            "douyin=/opt/douyin/douyin",
            "-p",
            "443",
            "--port",
            "8443",
            "--max-latency",
            "120",
            "--max-jitter",
            "80",
            "--cooldown",
            "45",
            "--probe",
            "[2408:8000:1234::1]:8443",
            "--no-auto-block",
            "--no-ipv6",
        ])
        .expect("parse cli");

        assert!(cli.dry_run);
        assert!(cli.headless);
        assert_eq!(cli.targets, vec!["douyin", "bilibili"]);
        assert_eq!(
            cli.app_paths,
            vec![("douyin".to_string(), PathBuf::from("/opt/douyin/douyin"))]
        );
        assert_eq!(cli.ports, vec![443, 8443]);
        assert_eq!(cli.max_latency, Some(120.0));
        assert_eq!(cli.max_jitter, Some(80.0));
        assert_eq!(cli.cooldown, Some(45));
        assert_eq!(
            cli.probe,
            Some(("2408:8000:1234::1".parse().unwrap(), 8443))
        );
        assert!(cli.no_auto_block);
        assert!(cli.no_ipv6);

        let mut cfg = AppConfig::default();
        apply_cli_overrides(&mut cfg, &cli);
        assert_eq!(cfg.targets, vec!["douyin", "bilibili"]);
        assert_eq!(cfg.ports, vec![443, 8443]);
        assert_eq!(
            cfg.app_paths.get("douyin"),
            Some(&PathBuf::from("/opt/douyin/douyin"))
        );
        assert_eq!(cfg.max_latency_ms, 120.0);
        assert_eq!(cfg.max_jitter_ms, 80.0);
        assert_eq!(cfg.cooldown_minutes, 45);
        assert!(!cfg.auto_block);
        assert!(!cfg.enable_ipv6);
    }

    #[test]
    fn parses_probe_targets_and_app_paths() {
        assert_eq!(
            parse_probe_target("1.1.1.1").unwrap(),
            ("1.1.1.1".parse().unwrap(), 443)
        );
        assert_eq!(
            parse_probe_target("1.1.1.1:8443").unwrap(),
            ("1.1.1.1".parse().unwrap(), 8443)
        );
        assert_eq!(
            parse_probe_target("2408:8000:1234::1").unwrap(),
            ("2408:8000:1234::1".parse().unwrap(), 443)
        );
        assert_eq!(
            parse_probe_target("[2408:8000:1234::1]:443").unwrap(),
            ("2408:8000:1234::1".parse().unwrap(), 443)
        );
        assert!(parse_probe_target("1.1.1.1:0").is_err());
        assert!(parse_probe_target("not-an-ip").is_err());

        assert!(parse_app_path("douyin=/usr/bin/douyin").is_ok());
        assert!(parse_app_path("missing-equals").is_err());
        assert!(parse_app_path("=/usr/bin/douyin").is_err());
    }

    #[test]
    fn app_path_override_replaces_existing_key_case_insensitively() {
        let mut cfg = AppConfig::default();
        cfg.app_paths
            .insert("douyin".to_string(), PathBuf::from("/old/douyin"));

        let cli = Cli::try_parse_from(["routeopt", "--app-path", "Douyin=/new/douyin"])
            .expect("parse cli");
        apply_cli_overrides(&mut cfg, &cli);

        assert_eq!(cfg.app_paths.len(), 1);
        assert_eq!(
            cfg.app_paths.get("Douyin"),
            Some(&PathBuf::from("/new/douyin"))
        );
    }

    #[test]
    fn filters_headless_events_by_monotonic_id() {
        let now = Utc::now();
        let events = vec![
            EngineEvent {
                id: 1,
                timestamp: now,
                level: EventLevel::Info,
                message: "first".to_string(),
            },
            EngineEvent {
                id: 2,
                timestamp: now,
                level: EventLevel::Action,
                message: "second".to_string(),
            },
            EngineEvent {
                id: 3,
                timestamp: now,
                level: EventLevel::Warn,
                message: "third".to_string(),
            },
        ];

        let all: Vec<u64> = events_after(&events, 0).map(|e| e.id).collect();
        assert_eq!(all, vec![1, 2, 3]);

        let tail: Vec<u64> = events_after(&events, 2).map(|e| e.id).collect();
        assert_eq!(tail, vec![3]);

        assert_eq!(events_after(&events, 3).count(), 0);
    }

    #[test]
    fn shutdown_guard_notifies_waiters_on_drop() {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let guard = ShutdownGuard::new(Arc::clone(&done));
        assert!(!*done.0.lock().unwrap());
        drop(guard);
        assert!(*done.0.lock().unwrap());
    }
}
