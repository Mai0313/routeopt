use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

const APP_DIR_NAME: &str = "routeopt";
const CONFIG_FILE_NAME: &str = "config.json";

/// Errors returned when loading or saving configuration files.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("unable to determine default configuration directory")]
    ConfigDirUnavailable,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Persistent user configuration for the optimizer engine.
///
/// Only user preferences are persisted in `config.json`. Blocked nodes,
/// quarantined subnets, and cooldowns are strictly session-ephemeral in memory
/// and are never saved to disk or carried over across sessions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub targets: Vec<String>,
    pub app_paths: BTreeMap<String, PathBuf>,
    pub ports: Vec<u16>,
    pub auto_block: bool,
    pub enable_ipv6: bool,
    pub subnet_quarantine: bool,
    pub cooldown_minutes: u64,
    pub max_latency_ms: f64,
    pub immediate_bad_latency_ms: f64,
    pub max_jitter_ms: f64,
    pub immediate_bad_jitter_ms: f64,
    pub min_success_rate: f64,
    pub probe_count: usize,
    pub probe_timeout_ms: u64,
    pub poll_interval_ms: u64,
    /// How often a node that still has live connections is probed again.
    pub reprobe_interval_ms: u64,
    pub restart_network_service: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            app_paths: BTreeMap::new(),
            ports: vec![443],
            auto_block: true,
            enable_ipv6: true,
            // Default to per-app subnet quarantine on Windows WFP, off on macOS global pf.
            subnet_quarantine: cfg!(windows),
            cooldown_minutes: 30,
            max_latency_ms: 150.0,
            immediate_bad_latency_ms: 300.0,
            max_jitter_ms: 100.0,
            immediate_bad_jitter_ms: 150.0,
            min_success_rate: 0.8,
            probe_count: 5,
            probe_timeout_ms: 900,
            poll_interval_ms: 1000,
            reprobe_interval_ms: 30_000,
            restart_network_service: cfg!(windows),
        }
    }
}

/// Returns the platform-standard configuration directory for `routeopt`.
pub fn default_config_dir() -> Result<PathBuf, ConfigError> {
    let base = dirs::config_dir().ok_or(ConfigError::ConfigDirUnavailable)?;
    Ok(base.join(APP_DIR_NAME))
}

/// Loads `config.json` from `dir`, returning [`AppConfig::default`] when absent.
pub fn load_config(dir: &Path) -> Result<AppConfig, ConfigError> {
    let path = dir.join(CONFIG_FILE_NAME);
    if !path.exists() {
        return Ok(AppConfig::default());
    }
    let content = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&content)?)
}

/// Saves `config` to `config.json` inside `dir`, creating parent directories as needed.
pub fn save_config(dir: &Path, config: &AppConfig) -> Result<(), ConfigError> {
    fs::create_dir_all(dir)?;
    let path = dir.join(CONFIG_FILE_NAME);
    let content = serde_json::to_string_pretty(config)?;
    fs::write(path, content)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "routeopt-config-test-{label}-{}-{nanos}",
                std::process::id()
            ));
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    mod defaults {
        use super::*;

        #[test]
        fn matches_expected_thresholds() {
            let cfg = AppConfig::default();
            assert!(cfg.targets.is_empty());
            assert!(cfg.app_paths.is_empty());
            assert_eq!(cfg.ports, vec![443]);
            assert!(cfg.auto_block);
            assert!(cfg.enable_ipv6);
            assert_eq!(cfg.subnet_quarantine, cfg!(windows));
            assert_eq!(cfg.cooldown_minutes, 30);
            assert_eq!(cfg.max_latency_ms, 150.0);
            assert_eq!(cfg.immediate_bad_latency_ms, 300.0);
            assert_eq!(cfg.max_jitter_ms, 100.0);
            assert_eq!(cfg.immediate_bad_jitter_ms, 150.0);
            assert_eq!(cfg.min_success_rate, 0.8);
            assert_eq!(cfg.probe_count, 5);
            assert_eq!(cfg.probe_timeout_ms, 900);
            assert_eq!(cfg.poll_interval_ms, 1000);
            assert_eq!(cfg.reprobe_interval_ms, 30_000);
            assert_eq!(cfg.restart_network_service, cfg!(windows));
        }
    }

    mod persistence {
        use super::*;

        #[test]
        fn loads_defaults_when_file_missing() {
            let dir = TempDirGuard::new("missing");
            let cfg = load_config(&dir.0).unwrap();
            assert_eq!(cfg, AppConfig::default());
        }

        #[test]
        fn round_trips_config_without_persisting_session_state() {
            let dir = TempDirGuard::new("roundtrip");
            let mut app_paths = BTreeMap::new();
            app_paths.insert("demo".to_string(), PathBuf::from("/usr/bin/demo"));

            let cfg = AppConfig {
                targets: vec!["demo".to_string(), "player".to_string()],
                app_paths,
                ports: vec![443, 8443],
                max_latency_ms: 120.0,
                cooldown_minutes: 45,
                ..AppConfig::default()
            };
            save_config(&dir.0, &cfg).unwrap();
            let loaded_cfg = load_config(&dir.0).unwrap();
            assert_eq!(loaded_cfg, cfg);
            assert!(dir.0.join(CONFIG_FILE_NAME).exists());
            assert!(!dir.0.join("state.json").exists());
        }
    }
}
