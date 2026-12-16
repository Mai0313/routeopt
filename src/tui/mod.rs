pub mod hit;
pub mod layout;
pub mod theme;

use std::error::Error;
use std::io::{self, Stdout};
use std::time::Duration;

use chrono::Utc;
use crossterm::cursor::Show;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use crate::core::engine::EngineHandle;
use crate::core::model::{EngineCommand, EngineSnapshot, NodeStatus};
use crate::tui::hit::{HitAction, HitMap};
use crate::tui::layout::{
    InputMode, Tab, UiState, filtered_events, filtered_sorted_nodes, node_selection_key,
    render_app, resolve_selected_node,
};

const POLL_INTERVAL: Duration = Duration::from_millis(100);
const TOAST_TTL: Duration = Duration::from_millis(2500);
const LATENCY_STEP_MS: f64 = 25.0;

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, EnableMouseCapture) {
            let _ = disable_raw_mode();
            return Err(err);
        }

        let backend = CrosstermBackend::new(stdout);
        let terminal = match Terminal::new(backend) {
            Ok(term) => term,
            Err(err) => {
                let _ = execute!(io::stdout(), DisableMouseCapture, LeaveAlternateScreen);
                let _ = disable_raw_mode();
                return Err(err);
            }
        };

        let mut guard = Self { terminal };
        guard.terminal.hide_cursor()?;
        guard.terminal.clear()?;
        Ok(guard)
    }

    fn terminal_mut(&mut self) -> &mut Terminal<CrosstermBackend<Stdout>> {
        &mut self.terminal
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            self.terminal.backend_mut(),
            DisableMouseCapture,
            LeaveAlternateScreen,
            Show
        );
        let _ = self.terminal.show_cursor();
    }
}

/// Runs the interactive mouse-driven terminal user interface until quit or stop signal.
pub fn run_tui(mut engine: EngineHandle) -> Result<(), Box<dyn Error>> {
    // Probe OSC 10/11 before entering alternate screen or starting crossterm event polling.
    let palette = theme::probe_theme();
    let mut guard = TerminalGuard::enter()?;
    let mut state = UiState::default();
    let mut hit_map: HitMap<HitAction> = HitMap::default();

    loop {
        if engine.is_cancelled() {
            break;
        }
        let snapshot = engine.snapshot();
        if !snapshot.running {
            break;
        }

        state.expire_toast(TOAST_TTL);
        let now = Utc::now();
        guard
            .terminal_mut()
            .draw(|frame| render_app(frame, &snapshot, &mut state, &palette, &mut hit_map, now))?;

        if !event::poll(POLL_INTERVAL)? {
            continue;
        }

        match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => {
                let should_quit = dispatch_key_event(key, &snapshot, &mut state, |cmd| {
                    let _ = engine.send(cmd);
                });
                if should_quit {
                    break;
                }
            }
            Event::Mouse(mouse) => {
                dispatch_mouse_event(mouse, &snapshot, &mut state, &hit_map, |cmd| {
                    let _ = engine.send(cmd);
                });
            }
            _ => {}
        }
    }

    drop(guard);
    engine.shutdown();
    Ok(())
}

/// Processes a single pressed key event, returning `true` when the TUI should exit.
pub fn dispatch_key_event(
    key: KeyEvent,
    snapshot: &EngineSnapshot,
    state: &mut UiState,
    mut emit: impl FnMut(EngineCommand),
) -> bool {
    // Ctrl+C always exits cleanly regardless of modal or input state.
    if matches!(key.code, KeyCode::Char('c')) && key.modifiers.contains(KeyModifiers::CONTROL) {
        return true;
    }

    // Inline Settings text input captures typing and Esc (never quits on 'q' or 'Esc').
    if state.input_mode.is_some() {
        handle_text_input_key(key, snapshot, state, &mut emit);
        return false;
    }

    // Help modal intercepts Esc/? to close and blocks background tab navigation.
    if state.show_help {
        match key.code {
            KeyCode::Esc | KeyCode::Char('?') => state.show_help = false,
            KeyCode::Char('q') => return true,
            _ => {}
        }
        return false;
    }

    match key.code {
        KeyCode::Char('q') => return true,
        // Esc only closes modals/input modes and never quits.
        KeyCode::Esc => {}
        KeyCode::Char('?') => state.show_help = true,
        KeyCode::Char('1') => state.tab = Tab::Monitor,
        KeyCode::Char('2') => state.tab = Tab::Subnets,
        KeyCode::Char('3') => state.tab = Tab::Events,
        KeyCode::Char('4') => state.tab = Tab::Settings,
        KeyCode::Tab => state.tab = state.tab.next(),
        KeyCode::BackTab => state.tab = state.tab.prev(),
        KeyCode::Char(' ') => {
            emit(EngineCommand::ToggleAutoBlock);
            state.set_toast(if snapshot.auto_block {
                "Auto-block paused"
            } else {
                "Auto-block resumed"
            });
        }
        KeyCode::Up | KeyCode::Char('k') => scroll_active_view(snapshot, state, -1),
        KeyCode::Down | KeyCode::Char('j') => scroll_active_view(snapshot, state, 1),
        KeyCode::Char('u') => match state.tab {
            Tab::Monitor => {
                if let Some(ip) = selected_node_if(snapshot, state, |s| s == NodeStatus::Blocked) {
                    emit(EngineCommand::UnblockNode(ip));
                    state.set_toast(format!("Unblocked {ip}"));
                }
            }
            Tab::Subnets => {
                if let Some(subnet) = snapshot.subnets.get(state.selected_subnet_idx)
                    && subnet.quarantined
                {
                    emit(EngineCommand::UnblockSubnet(subnet.prefix.clone()));
                    state.set_toast(format!("Released {}", subnet.prefix));
                }
            }
            _ => {}
        },
        KeyCode::Char('b') => match state.tab {
            Tab::Monitor => {
                if let Some(ip) = selected_node_if(snapshot, state, |s| s != NodeStatus::Blocked) {
                    emit(EngineCommand::ManualBlockNode(ip));
                    state.set_toast(format!("Blocked {ip}"));
                }
            }
            Tab::Subnets => {
                if let Some(subnet) = snapshot.subnets.get(state.selected_subnet_idx)
                    && !subnet.quarantined
                {
                    emit(EngineCommand::QuarantineSubnet(subnet.prefix.clone()));
                    state.set_toast(format!("Quarantined {}", subnet.prefix));
                }
            }
            _ => {}
        },
        KeyCode::Char('r') if state.tab == Tab::Monitor => {
            let nodes = filtered_sorted_nodes(snapshot, state);
            if let Some((_, node)) = resolve_selected_node(&nodes, state) {
                let ip = node.ip;
                emit(EngineCommand::ReprobeNode(ip));
                state.set_toast(format!("Re-probing {ip}"));
            }
        }
        KeyCode::Char('c') => {
            emit(EngineCommand::ClearAll);
            state.set_toast("Cleared all session rules");
        }
        KeyCode::Char('6') => {
            emit(EngineCommand::ToggleIpv6);
            state.set_toast(if snapshot.config.enable_ipv6 {
                "IPv6 disabled"
            } else {
                "IPv6 enabled"
            });
        }
        KeyCode::Char('s') => {
            emit(EngineCommand::ToggleSubnetQuarantine);
            state.set_toast(if snapshot.config.subnet_quarantine {
                "Subnet quarantine OFF"
            } else {
                "Subnet quarantine ON"
            });
        }
        KeyCode::Char('+' | '=') => {
            emit(EngineCommand::AdjustMaxLatency(LATENCY_STEP_MS));
            state.set_toast(format!("Max latency +{LATENCY_STEP_MS:.0}ms"));
        }
        KeyCode::Char('-') => {
            emit(EngineCommand::AdjustMaxLatency(-LATENCY_STEP_MS));
            state.set_toast(format!("Max latency -{LATENCY_STEP_MS:.0}ms"));
        }
        KeyCode::Char('a') if state.tab == Tab::Settings => {
            state.input_mode = Some(InputMode::AddTarget(String::new()));
        }
        KeyCode::Char('p') if state.tab == Tab::Settings => {
            state.input_mode = Some(InputMode::AddPort(String::new()));
        }
        _ => {}
    }

    false
}

/// Processes a mouse event against the current frame's `HitMap`.
pub fn dispatch_mouse_event(
    mouse: MouseEvent,
    snapshot: &EngineSnapshot,
    state: &mut UiState,
    hit_map: &HitMap<HitAction>,
    mut emit: impl FnMut(EngineCommand),
) {
    match mouse.kind {
        MouseEventKind::Down(MouseButton::Left) => {
            let Some(action) = hit_map.hit_test(mouse.column, mouse.row).cloned() else {
                return;
            };
            dispatch_hit_action(&action, snapshot, state, &mut emit);
        }
        MouseEventKind::ScrollUp if !state.show_help => {
            scroll_active_view(snapshot, state, -1);
        }
        MouseEventKind::ScrollDown if !state.show_help => {
            scroll_active_view(snapshot, state, 1);
        }
        _ => {}
    }
}

/// Dispatches a clicked [`HitAction`] to UI state mutations and [`EngineCommand`]s.
pub fn dispatch_hit_action(
    action: &HitAction,
    snapshot: &EngineSnapshot,
    state: &mut UiState,
    mut emit: impl FnMut(EngineCommand),
) {
    if state.show_help {
        if matches!(action, HitAction::CloseModal | HitAction::ToggleHelp) {
            state.show_help = false;
        }
        return;
    }

    if !matches!(
        action,
        HitAction::SettingsStartAddTarget | HitAction::SettingsStartAddPort
    ) {
        state.input_mode = None;
    }

    match action {
        HitAction::SelectTab(tab) => state.tab = *tab,
        HitAction::ToggleAutoBlock => {
            emit(EngineCommand::ToggleAutoBlock);
            state.set_toast(if snapshot.auto_block {
                "Auto-block paused"
            } else {
                "Auto-block resumed"
            });
        }
        HitAction::SetNodeFilter(filter) => {
            state.node_filter = *filter;
            state.node_scroll = 0;
            state.selected_node_idx = 0;
        }
        HitAction::SortBy(col) => {
            state.toggle_sort(*col);
        }
        HitAction::SelectNodeRow(idx) => {
            let nodes = filtered_sorted_nodes(snapshot, state);
            if let Some(node) = nodes.get(*idx) {
                state.selected_node_idx = *idx;
                state.selected_node_key = Some(node_selection_key(node));
            }
        }
        HitAction::SetNodeBlocked { ip, block } => {
            if *block {
                emit(EngineCommand::ManualBlockNode(*ip));
                state.set_toast(format!("Blocked {ip}"));
            } else {
                emit(EngineCommand::UnblockNode(*ip));
                state.set_toast(format!("Unblocked {ip}"));
            }
        }
        HitAction::ReprobeNode(ip) => {
            emit(EngineCommand::ReprobeNode(*ip));
            state.set_toast(format!("Re-probing {ip}"));
        }
        HitAction::ClearAll => {
            emit(EngineCommand::ClearAll);
            state.set_toast("Cleared all session rules");
        }
        HitAction::SetSubnetQuarantined { prefix, quarantine } => {
            if *quarantine {
                emit(EngineCommand::QuarantineSubnet(prefix.clone()));
                state.set_toast(format!("Quarantined {prefix}"));
            } else {
                emit(EngineCommand::UnblockSubnet(prefix.clone()));
                state.set_toast(format!("Released {prefix}"));
            }
        }
        HitAction::SelectSubnetRow(idx) => {
            if *idx < snapshot.subnets.len() {
                state.selected_subnet_idx = *idx;
            }
        }
        HitAction::SetEventFilter(filter) => {
            state.event_filter = *filter;
            state.event_scroll = 0;
        }
        HitAction::SettingsToggleTarget(name) => {
            if let Some(existing) = snapshot
                .config
                .targets
                .iter()
                .find(|t| t.eq_ignore_ascii_case(name))
            {
                emit(EngineCommand::RemoveTarget(existing.clone()));
                state.set_toast(format!("Removed target {existing}"));
            } else {
                emit(EngineCommand::AddTarget(name.clone()));
                state.set_toast(format!("Added target {name}"));
            }
        }
        HitAction::SettingsStartAddTarget => {
            state.input_mode = Some(InputMode::AddTarget(String::new()));
        }
        HitAction::SettingsTogglePort(port) => {
            let mut next_ports = snapshot.config.ports.clone();
            if let Some(pos) = next_ports.iter().position(|&p| p == *port) {
                if next_ports.len() <= 1 {
                    state.set_toast("At least one port is required");
                    return;
                }
                next_ports.remove(pos);
                state.set_toast(format!("Removed port {port}"));
            } else {
                next_ports.push(*port);
                next_ports.sort_unstable();
                next_ports.dedup();
                state.set_toast(format!("Added port {port}"));
            }
            emit(EngineCommand::SetPorts(next_ports));
        }
        HitAction::SettingsStartAddPort => {
            state.input_mode = Some(InputMode::AddPort(String::new()));
        }
        HitAction::SettingsToggleIpv6 => {
            emit(EngineCommand::ToggleIpv6);
            state.set_toast(if snapshot.config.enable_ipv6 {
                "IPv6 disabled"
            } else {
                "IPv6 enabled"
            });
        }
        HitAction::SettingsToggleSubnet => {
            emit(EngineCommand::ToggleSubnetQuarantine);
            state.set_toast(if snapshot.config.subnet_quarantine {
                "Subnet quarantine OFF"
            } else {
                "Subnet quarantine ON"
            });
        }
        HitAction::SettingsToggleRestartNetSvc => {
            emit(EngineCommand::ToggleRestartNetworkService);
            state.set_toast(if snapshot.config.restart_network_service {
                "NetworkService restart OFF"
            } else {
                "NetworkService restart ON"
            });
        }
        HitAction::SettingsAdjustLatency(delta) => {
            emit(EngineCommand::AdjustMaxLatency(*delta));
            state.set_toast(format!("Max latency {delta:+.0}ms"));
        }
        HitAction::SettingsAdjustJitter(delta) => {
            emit(EngineCommand::AdjustMaxJitter(*delta));
            state.set_toast(format!("Max jitter {delta:+.0}ms"));
        }
        HitAction::SettingsSetCooldown(mins) => {
            emit(EngineCommand::SetCooldownMinutes(*mins));
            state.set_toast(format!("Cooldown set to {mins}m"));
        }
        HitAction::ToggleHelp => state.show_help = !state.show_help,
        HitAction::CloseModal => state.show_help = false,
        HitAction::ModalBody => {}
    }
}

fn handle_text_input_key(
    key: KeyEvent,
    snapshot: &EngineSnapshot,
    state: &mut UiState,
    emit: &mut impl FnMut(EngineCommand),
) {
    match key.code {
        KeyCode::Esc => {
            state.input_mode = None;
        }
        KeyCode::Enter => {
            let Some(mode) = state.input_mode.take() else {
                return;
            };
            match mode {
                InputMode::AddTarget(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        state.set_toast("Target name cannot be empty");
                    } else {
                        emit(EngineCommand::AddTarget(trimmed.to_string()));
                        state.set_toast(format!("Added target {trimmed}"));
                    }
                }
                InputMode::AddPort(raw) => match raw.trim().parse::<u16>() {
                    Ok(port) if port > 0 => {
                        let mut next_ports = snapshot.config.ports.clone();
                        if !next_ports.contains(&port) {
                            next_ports.push(port);
                            next_ports.sort_unstable();
                        }
                        emit(EngineCommand::SetPorts(next_ports));
                        state.set_toast(format!("Added port {port}"));
                    }
                    _ => state.set_toast("Invalid TCP port (1-65535)"),
                },
            }
        }
        KeyCode::Backspace => {
            if let Some(InputMode::AddTarget(buf) | InputMode::AddPort(buf)) = &mut state.input_mode
            {
                buf.pop();
            }
        }
        KeyCode::Char(ch)
            if !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
        {
            match &mut state.input_mode {
                Some(InputMode::AddTarget(buf)) if buf.len() < 64 && !ch.is_control() => {
                    buf.push(ch);
                }
                Some(InputMode::AddPort(buf)) if buf.len() < 5 && ch.is_ascii_digit() => {
                    buf.push(ch);
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn scroll_active_view(snapshot: &EngineSnapshot, state: &mut UiState, delta: isize) {
    match state.tab {
        Tab::Monitor => {
            let nodes = filtered_sorted_nodes(snapshot, state);
            if nodes.is_empty() {
                return;
            }
            let current = resolve_selected_node(&nodes, state)
                .map(|(idx, _)| idx)
                .unwrap_or(0);
            let next = if delta < 0 {
                current.saturating_sub(delta.unsigned_abs())
            } else {
                (current + delta as usize).min(nodes.len() - 1)
            };
            state.selected_node_idx = next;
            state.selected_node_key = Some(node_selection_key(nodes[next]));
        }
        Tab::Subnets => {
            if snapshot.subnets.is_empty() {
                return;
            }
            state.selected_subnet_idx = if delta < 0 {
                state
                    .selected_subnet_idx
                    .saturating_sub(delta.unsigned_abs())
            } else {
                (state.selected_subnet_idx + delta as usize).min(snapshot.subnets.len() - 1)
            };
        }
        Tab::Events => {
            let count = filtered_events(snapshot, state).len();
            if count == 0 {
                return;
            }
            state.event_scroll = if delta < 0 {
                state.event_scroll.saturating_sub(delta.unsigned_abs())
            } else {
                (state.event_scroll + delta as usize).min(count.saturating_sub(1))
            };
        }
        Tab::Settings => {}
    }
}

fn selected_node_if(
    snapshot: &EngineSnapshot,
    state: &mut UiState,
    predicate: impl Fn(NodeStatus) -> bool,
) -> Option<std::net::IpAddr> {
    let nodes = filtered_sorted_nodes(snapshot, state);
    let (_, node) = resolve_selected_node(&nodes, state)?;
    predicate(node.status).then_some(node.ip)
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, TimeDelta};
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::core::config::AppConfig;
    use crate::core::model::{
        EngineEvent, EventLevel, IpFamily, NodeRecord, PlatformInfo, ProbeMetrics, SubnetRecord,
        TargetInfo,
    };
    use crate::tui::theme::Theme;

    fn render_frame(
        width: u16,
        height: u16,
        snapshot: &EngineSnapshot,
        state: &mut UiState,
        now: DateTime<Utc>,
    ) -> (String, HitMap<HitAction>) {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        let theme = Theme::default();
        let mut hit_map = HitMap::default();
        terminal
            .draw(|frame| render_app(frame, snapshot, state, &theme, &mut hit_map, now))
            .expect("render frame");

        let buffer = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        (out, hit_map)
    }

    fn empty_snapshot(elevated: bool) -> EngineSnapshot {
        EngineSnapshot {
            running: true,
            auto_block: true,
            dry_run: false,
            enforcing: elevated,
            platform: PlatformInfo {
                os: "windows".to_string(),
                backend_name: "windows-wfp".to_string(),
                is_elevated: elevated,
                per_app_blocking: true,
                supports_ipv6: true,
            },
            config: AppConfig::default(),
            targets: Vec::new(),
            nodes: Vec::new(),
            subnets: Vec::new(),
            active_block_count: 0,
            events: Vec::new(),
        }
    }

    fn populated_snapshot(now: DateTime<Utc>) -> EngineSnapshot {
        let mut snap = empty_snapshot(true);
        snap.config.targets = vec!["douyin".to_string()];
        snap.config.ports = vec![443];
        snap.targets = vec![TargetInfo {
            name: "douyin".to_string(),
            pids: vec![1024, 2048],
            executable: None,
        }];
        snap.active_block_count = 2;
        snap.nodes = vec![
            NodeRecord {
                ip: "139.177.246.206".parse().unwrap(),
                family: IpFamily::V4,
                subnet: "139.177.246.0/24".to_string(),
                port: 443,
                target_name: "douyin".to_string(),
                app_path: None,
                status: NodeStatus::Blocked,
                metrics: Some(ProbeMetrics {
                    success: 5,
                    total: 5,
                    median_ms: Some(28.7),
                    avg_ms: Some(41.2),
                    jitter_ms: Some(122.8),
                }),
                consecutive_bad: 2,
                active_connections: 0,
                first_seen: now - TimeDelta::minutes(10),
                last_seen: now - TimeDelta::minutes(1),
                last_probed: Some(now - TimeDelta::minutes(1)),
                blocked_at: Some(now - TimeDelta::minutes(5)),
                blocked_until: Some(now + TimeDelta::seconds(24 * 60 + 18)),
                block_reason: Some("jitter 122.8ms > 100ms".to_string()),
            },
            NodeRecord {
                ip: "2408:8000:1234::1".parse().unwrap(),
                family: IpFamily::V6,
                subnet: "2408:8000:1234::/48".to_string(),
                port: 443,
                target_name: "douyin".to_string(),
                app_path: None,
                status: NodeStatus::Good,
                metrics: Some(ProbeMetrics {
                    success: 5,
                    total: 5,
                    median_ms: Some(18.4),
                    avg_ms: Some(19.0),
                    jitter_ms: Some(2.1),
                }),
                consecutive_bad: 0,
                active_connections: 3,
                first_seen: now - TimeDelta::minutes(4),
                last_seen: now,
                last_probed: Some(now),
                blocked_at: None,
                blocked_until: None,
                block_reason: None,
            },
            NodeRecord {
                ip: "175.12.79.103".parse().unwrap(),
                family: IpFamily::V4,
                subnet: "175.12.79.0/24".to_string(),
                port: 443,
                target_name: "douyin".to_string(),
                app_path: None,
                status: NodeStatus::Blocked,
                metrics: Some(ProbeMetrics {
                    success: 0,
                    total: 5,
                    median_ms: None,
                    avg_ms: None,
                    jitter_ms: None,
                }),
                consecutive_bad: 3,
                active_connections: 0,
                first_seen: now - TimeDelta::minutes(8),
                last_seen: now - TimeDelta::minutes(2),
                last_probed: Some(now - TimeDelta::minutes(2)),
                blocked_at: Some(now - TimeDelta::minutes(2)),
                blocked_until: Some(now + TimeDelta::seconds(28 * 60)),
                block_reason: Some("0/5 timeout".to_string()),
            },
        ];
        snap.subnets = vec![
            SubnetRecord {
                prefix: "175.12.79.0/24".to_string(),
                family: IpFamily::V4,
                port: 443,
                target_name: "douyin".to_string(),
                app_path: None,
                bad_node_count: 3,
                quarantined: true,
                quarantined_at: Some(now - TimeDelta::minutes(4)),
                quarantined_until: Some(now + TimeDelta::seconds(26 * 60 + 10)),
                reason: Some("3 unreachable nodes".to_string()),
            },
            SubnetRecord {
                prefix: "2408:8000:1234::/48".to_string(),
                family: IpFamily::V6,
                port: 443,
                target_name: "douyin".to_string(),
                app_path: None,
                bad_node_count: 1,
                quarantined: false,
                quarantined_at: None,
                quarantined_until: None,
                reason: Some("1 slow node".to_string()),
            },
        ];
        snap.events = vec![
            EngineEvent {
                id: 1,
                timestamp: now - TimeDelta::seconds(20),
                level: EventLevel::Info,
                message: "Detected target douyin (2 PIDs)".to_string(),
            },
            EngineEvent {
                id: 2,
                timestamp: now - TimeDelta::seconds(10),
                level: EventLevel::Action,
                message: "Blocked 139.177.246.206".to_string(),
            },
            EngineEvent {
                id: 3,
                timestamp: now,
                level: EventLevel::Warn,
                message: "Probe timeout on 175.12.79.103".to_string(),
            },
        ];
        snap
    }

    #[test]
    fn renders_empty_targets_guided_state_at_120x38_and_80x24() {
        let now = Utc::now();
        let snap = empty_snapshot(false);
        let mut state = UiState::default();

        for (w, h) in [(120, 38), (80, 24)] {
            let (out, hit_map) = render_frame(w, h, &snap, &mut state, now);
            assert!(out.contains("routeopt"));
            assert!(out.contains("OBSERVE ONLY"));
            assert!(out.contains("NOT BLOCKING"));
            assert!(!out.contains("ACTIVE"));
            assert!(out.contains("No targets configured"));
            assert!(
                hit_map
                    .regions()
                    .iter()
                    .any(|r| r.target == HitAction::SelectTab(Tab::Settings))
            );
        }
    }

    #[test]
    fn renders_all_four_tabs_and_help_modal_at_120x38_and_80x24() {
        let now = Utc::now();
        let snap = populated_snapshot(now);

        for (w, h) in [(120, 38), (80, 24)] {
            // Tab 1: Monitor
            let mut state = UiState::default();
            let (monitor, _) = render_frame(w, h, &snap, &mut state, now);
            assert!(monitor.contains("139.177.246.206"));
            assert!(monitor.contains("2408:8000:1234::1"));
            assert!(monitor.contains("✕ timeout"));
            assert!(monitor.contains("Node Inspector"));
            assert!(monitor.contains("[✓ Unblock]"));
            assert!(monitor.contains("[↻ Re-probe]"));

            // Tab 2: Subnets
            state.tab = Tab::Subnets;
            let (subnets, _) = render_frame(w, h, &snap, &mut state, now);
            assert!(subnets.contains("175.12.79.0/24"));
            assert!(subnets.contains("[Release]"));
            assert!(subnets.contains("[Quarantine]"));

            // Tab 3: Events
            state.tab = Tab::Events;
            let (events, _) = render_frame(w, h, &snap, &mut state, now);
            assert!(events.contains("[ACTION]"));
            assert!(events.contains("Blocked 139.177.246.206"));
            assert!(events.contains("[WARN]"));

            // Tab 4: Settings
            state.tab = Tab::Settings;
            let (settings, _) = render_frame(w, h, &snap, &mut state, now);
            assert!(settings.contains("Targets & Protocols"));
            assert!(settings.contains("Probe Thresholds & Cooldown"));
            assert!(settings.contains("[+ Add]"));
            assert!(settings.contains("150 ms"));

            // Help Modal
            state.show_help = true;
            let (help, hit_map) = render_frame(w, h, &snap, &mut state, now);
            assert!(help.contains("routeopt Mouse & Keybindings"));
            assert!(help.contains("Esc never quits"));
            // Top-left corner outside modal must resolve to CloseModal.
            assert_eq!(hit_map.hit_test(0, 0), Some(&HitAction::CloseModal));
        }
    }

    #[test]
    fn hit_map_click_dispatch_drives_tabs_actions_and_settings() {
        let now = Utc::now();
        let snap = populated_snapshot(now);
        let mut state = UiState::default();
        let (_, hit_map) = render_frame(120, 38, &snap, &mut state, now);

        // Find and click the [✓ Unblock] button recorded in HitMap.
        let unblock_region = hit_map
            .regions()
            .iter()
            .find(|r| matches!(r.target, HitAction::SetNodeBlocked { block: false, .. }))
            .expect("unblock button hit region")
            .clone();

        let mut sent = Vec::new();
        let click = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: unblock_region.rect.x + 1,
            row: unblock_region.rect.y,
            modifiers: KeyModifiers::NONE,
        };
        dispatch_mouse_event(click, &snap, &mut state, &hit_map, |cmd| sent.push(cmd));
        assert_eq!(
            sent,
            vec![EngineCommand::UnblockNode(
                "139.177.246.206".parse().unwrap()
            )]
        );

        // Click the [4 Settings] tab recorded in HitMap.
        let settings_tab = hit_map
            .regions()
            .iter()
            .find(|r| r.target == HitAction::SelectTab(Tab::Settings))
            .expect("settings tab region")
            .clone();
        let click_tab = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: settings_tab.rect.x,
            row: settings_tab.rect.y,
            modifiers: KeyModifiers::NONE,
        };
        dispatch_mouse_event(click_tab, &snap, &mut state, &hit_map, |_| {});
        assert_eq!(state.tab, Tab::Settings);

        // Render Settings and click [+25] latency button.
        let (_, settings_map) = render_frame(120, 38, &snap, &mut state, now);
        let inc_latency = settings_map
            .regions()
            .iter()
            .find(|r| r.target == HitAction::SettingsAdjustLatency(25.0))
            .expect("+25 button")
            .clone();
        sent.clear();
        dispatch_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: inc_latency.rect.x,
                row: inc_latency.rect.y,
                modifiers: KeyModifiers::NONE,
            },
            &snap,
            &mut state,
            &settings_map,
            |cmd| sent.push(cmd),
        );
        assert_eq!(sent, vec![EngineCommand::AdjustMaxLatency(25.0)]);
    }

    #[test]
    fn key_invariants_esc_never_quits_and_q_types_during_input() {
        let now = Utc::now();
        let snap = populated_snapshot(now);
        let mut state = UiState::default();
        let mut sent = Vec::new();

        // Esc on main view does NOT quit.
        let esc = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        assert!(!dispatch_key_event(esc, &snap, &mut state, |c| sent.push(c)));

        // '?' opens Help; Esc closes Help without quitting.
        let help_key = KeyEvent::new(KeyCode::Char('?'), KeyModifiers::NONE);
        assert!(!dispatch_key_event(help_key, &snap, &mut state, |_| {}));
        assert!(state.show_help);
        assert!(!dispatch_key_event(esc, &snap, &mut state, |_| {}));
        assert!(!state.show_help);

        // On Settings tab, 'a' opens target input where 'q' appends text instead of quitting.
        state.tab = Tab::Settings;
        assert!(!dispatch_key_event(
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
            &snap,
            &mut state,
            |_| {}
        ));
        assert!(!dispatch_key_event(
            KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
            &snap,
            &mut state,
            |_| {}
        ));
        assert!(!dispatch_key_event(
            KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
            &snap,
            &mut state,
            |_| {}
        ));
        assert!(!dispatch_key_event(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &snap,
            &mut state,
            |c| sent.push(c)
        ));
        assert_eq!(sent, vec![EngineCommand::AddTarget("qq".to_string())]);

        // Outside text input, 'q' quits cleanly.
        assert!(dispatch_key_event(
            KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
            &snap,
            &mut state,
            |_| {}
        ));
    }

    #[test]
    fn shared_ip_rows_remain_navigable_by_keys_and_clicks() {
        let now = Utc::now();
        let shared_ip: std::net::IpAddr = "110.242.68.66".parse().unwrap();
        let other_ip: std::net::IpAddr = "155.102.184.145".parse().unwrap();

        let mut snap = empty_snapshot(true);
        snap.config.targets = vec!["appA".to_string(), "appB".to_string()];
        snap.config.ports = vec![443, 8443];
        snap.nodes = vec![
            NodeRecord {
                ip: shared_ip,
                family: IpFamily::V4,
                subnet: "110.242.68.0/24".to_string(),
                port: 443,
                target_name: "appA".to_string(),
                app_path: None,
                status: NodeStatus::Good,
                metrics: None,
                consecutive_bad: 0,
                active_connections: 1,
                first_seen: now,
                last_seen: now,
                last_probed: None,
                blocked_at: None,
                blocked_until: None,
                block_reason: None,
            },
            NodeRecord {
                ip: shared_ip,
                family: IpFamily::V4,
                subnet: "110.242.68.0/24".to_string(),
                port: 8443,
                target_name: "appB".to_string(),
                app_path: None,
                status: NodeStatus::Good,
                metrics: None,
                consecutive_bad: 0,
                active_connections: 1,
                first_seen: now,
                last_seen: now,
                last_probed: None,
                blocked_at: None,
                blocked_until: None,
                block_reason: None,
            },
            NodeRecord {
                ip: other_ip,
                family: IpFamily::V4,
                subnet: "155.102.184.0/24".to_string(),
                port: 443,
                target_name: "appA".to_string(),
                app_path: None,
                status: NodeStatus::Good,
                metrics: None,
                consecutive_bad: 0,
                active_connections: 1,
                first_seen: now,
                last_seen: now,
                last_probed: None,
                blocked_at: None,
                blocked_until: None,
                block_reason: None,
            },
        ];

        let mut state = UiState::default();
        let (_, hit_map) = render_frame(120, 38, &snap, &mut state, now);
        assert_eq!(state.selected_node_idx, 0);

        // Pressing Down moves through both shared-IP rows and onto the third row without snapping back.
        let down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        dispatch_key_event(down, &snap, &mut state, |_| {});
        let _ = render_frame(120, 38, &snap, &mut state, now);
        assert_eq!(state.selected_node_idx, 1);
        assert_eq!(
            state.selected_node_key,
            Some(("appb".to_string(), 8443, shared_ip))
        );

        dispatch_key_event(down, &snap, &mut state, |_| {});
        let _ = render_frame(120, 38, &snap, &mut state, now);
        assert_eq!(state.selected_node_idx, 2);
        assert_eq!(
            state.selected_node_key,
            Some(("appa".to_string(), 443, other_ip))
        );

        // Clicking row 1 directly selects the second shared-IP row and holds across re-render.
        let row1 = hit_map
            .regions()
            .iter()
            .find(|r| r.target == HitAction::SelectNodeRow(1))
            .expect("row 1 hit region")
            .clone();
        dispatch_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: row1.rect.x + 1,
                row: row1.rect.y,
                modifiers: KeyModifiers::NONE,
            },
            &snap,
            &mut state,
            &hit_map,
            |_| {},
        );
        let _ = render_frame(120, 38, &snap, &mut state, now);
        assert_eq!(state.selected_node_idx, 1);
        assert_eq!(
            state.selected_node_key,
            Some(("appb".to_string(), 8443, shared_ip))
        );
    }

    #[test]
    fn mixed_status_shared_ip_and_subnet_buttons_honor_clicked_row() {
        let now = Utc::now();
        let shared_ip: std::net::IpAddr = "175.12.79.103".parse().unwrap();
        let shared_subnet = "175.12.79.0/24".to_string();

        let mut snap = empty_snapshot(true);
        snap.config.targets = vec!["appA".to_string(), "appB".to_string()];
        snap.nodes = vec![
            NodeRecord {
                ip: shared_ip,
                family: IpFamily::V4,
                subnet: shared_subnet.clone(),
                port: 443,
                target_name: "appA".to_string(),
                app_path: None,
                status: NodeStatus::Blocked,
                metrics: None,
                consecutive_bad: 3,
                active_connections: 0,
                first_seen: now,
                last_seen: now,
                last_probed: None,
                blocked_at: Some(now),
                blocked_until: Some(now + TimeDelta::minutes(20)),
                block_reason: Some("timeout".to_string()),
            },
            NodeRecord {
                ip: shared_ip,
                family: IpFamily::V4,
                subnet: shared_subnet.clone(),
                port: 443,
                target_name: "appB".to_string(),
                app_path: None,
                status: NodeStatus::Good,
                metrics: None,
                consecutive_bad: 0,
                active_connections: 2,
                first_seen: now,
                last_seen: now,
                last_probed: None,
                blocked_at: None,
                blocked_until: None,
                block_reason: None,
            },
        ];
        snap.subnets = vec![
            SubnetRecord {
                prefix: shared_subnet.clone(),
                family: IpFamily::V4,
                port: 443,
                target_name: "appA".to_string(),
                app_path: None,
                bad_node_count: 3,
                quarantined: true,
                quarantined_at: Some(now),
                quarantined_until: Some(now + TimeDelta::minutes(20)),
                reason: Some("3 unreachable".to_string()),
            },
            SubnetRecord {
                prefix: shared_subnet.clone(),
                family: IpFamily::V4,
                port: 443,
                target_name: "appB".to_string(),
                app_path: None,
                bad_node_count: 0,
                quarantined: false,
                quarantined_at: None,
                quarantined_until: None,
                reason: None,
            },
        ];

        // Select the unblocked appB row (index 1, after Blocked appA at index 0).
        let mut state = UiState {
            selected_node_key: Some(("appb".to_string(), 443, shared_ip)),
            ..UiState::default()
        };
        let (monitor_out, hit_map) = render_frame(120, 38, &snap, &mut state, now);
        assert!(monitor_out.contains("[✕ Block Now]"));
        assert!(monitor_out.contains("[Quarantine Subnet]"));

        let block_btn = hit_map
            .regions()
            .iter()
            .find(|r| {
                r.target
                    == HitAction::SetNodeBlocked {
                        ip: shared_ip,
                        block: true,
                    }
            })
            .expect("Block Now hit region")
            .clone();
        let quar_btn = hit_map
            .regions()
            .iter()
            .find(|r| {
                r.target
                    == HitAction::SetSubnetQuarantined {
                        prefix: shared_subnet.clone(),
                        quarantine: true,
                    }
            })
            .expect("Quarantine Subnet hit region")
            .clone();

        let mut sent = Vec::new();
        for btn in [block_btn, quar_btn] {
            dispatch_mouse_event(
                MouseEvent {
                    kind: MouseEventKind::Down(MouseButton::Left),
                    column: btn.rect.x + 1,
                    row: btn.rect.y,
                    modifiers: KeyModifiers::NONE,
                },
                &snap,
                &mut state,
                &hit_map,
                |cmd| sent.push(cmd),
            );
        }
        assert_eq!(
            sent,
            vec![
                EngineCommand::ManualBlockNode(shared_ip),
                EngineCommand::QuarantineSubnet(shared_subnet.clone()),
            ]
        );

        // On Subnets tab, clicking [Quarantine] on the unquarantined appB row dispatches QuarantineSubnet.
        state.tab = Tab::Subnets;
        let (_, subnets_map) = render_frame(120, 38, &snap, &mut state, now);
        let subnet_quar_btn = subnets_map
            .regions()
            .iter()
            .find(|r| {
                r.target
                    == HitAction::SetSubnetQuarantined {
                        prefix: shared_subnet.clone(),
                        quarantine: true,
                    }
            })
            .expect("Subnets Quarantine button")
            .clone();
        sent.clear();
        dispatch_mouse_event(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: subnet_quar_btn.rect.x + 1,
                row: subnet_quar_btn.rect.y,
                modifiers: KeyModifiers::NONE,
            },
            &snap,
            &mut state,
            &subnets_map,
            |cmd| sent.push(cmd),
        );
        assert_eq!(sent, vec![EngineCommand::QuarantineSubnet(shared_subnet)]);
    }
}
