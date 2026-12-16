//! Compact 4-tab plus inspector layout geometry and rendering for the TUI.

use std::cmp::Ordering;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table, TableState, Wrap};

use crate::core::model::{
    EngineEvent, EngineSnapshot, EventLevel, IpFamily, NodeRecord, NodeStatus, SubnetRecord,
};
use crate::tui::hit::{HitAction, HitMap};
use crate::tui::theme::Theme;

/// Optional clickable preset process names offered on the Settings tab.
pub const PRESET_TARGETS: &[&str] = &["douyin", "bilibili", "qqmusic", "cloudmusic"];

/// Common TCP port chips offered on the Settings tab.
pub const PRESET_PORTS: &[u16] = &[443, 80, 8443];

/// Quick cooldown duration presets (in minutes) offered on the Settings tab.
pub const COOLDOWN_PRESETS: &[u64] = &[15, 30, 60, 120];

const LATENCY_BAR_MAX_MS: f64 = 200.0;
const LATENCY_BAR_CELLS: usize = 8;

/// Primary navigation tabs exposed in the compact TUI shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Tab {
    #[default]
    Monitor,
    Subnets,
    Events,
    Settings,
}

impl Tab {
    /// Cycles to the next tab in display order.
    pub fn next(self) -> Self {
        match self {
            Self::Monitor => Self::Subnets,
            Self::Subnets => Self::Events,
            Self::Events => Self::Settings,
            Self::Settings => Self::Monitor,
        }
    }

    /// Cycles to the previous tab in display order.
    pub fn prev(self) -> Self {
        match self {
            Self::Monitor => Self::Settings,
            Self::Subnets => Self::Monitor,
            Self::Events => Self::Subnets,
            Self::Settings => Self::Events,
        }
    }
}

/// Filter applied to the Monitor tab's Nodes table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum NodeFilter {
    #[default]
    All,
    Blocked,
    V4,
    V6,
}

/// Sort column for the Monitor tab's Nodes table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SortColumn {
    #[default]
    Status,
    Ip,
    Latency,
    Jitter,
    Conns,
}

/// Severity filter applied on the Events tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EventFilter {
    #[default]
    All,
    Action,
    Info,
    Warn,
}

/// Active inline text input in the Settings tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputMode {
    AddTarget(String),
    AddPort(String),
}

/// Unique selection key for a node row across multi-target and multi-port scopes.
pub type NodeSelectionKey = (String, u16, IpAddr);

/// Returns the canonical selection key `(target_lower, port, ip)` for `node`.
pub fn node_selection_key(node: &NodeRecord) -> NodeSelectionKey {
    (node.target_name.to_ascii_lowercase(), node.port, node.ip)
}

/// Ephemeral TUI navigation, selection, filter, and modal state.
#[derive(Debug, Clone)]
pub struct UiState {
    pub tab: Tab,
    pub node_filter: NodeFilter,
    pub sort_by: SortColumn,
    pub sort_asc: bool,
    pub selected_node_key: Option<NodeSelectionKey>,
    pub selected_node_idx: usize,
    pub node_scroll: usize,
    pub selected_subnet_idx: usize,
    pub subnet_scroll: usize,
    pub event_filter: EventFilter,
    pub event_scroll: usize,
    pub show_help: bool,
    pub input_mode: Option<InputMode>,
    pub toast: Option<(String, Instant)>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            tab: Tab::Monitor,
            node_filter: NodeFilter::All,
            sort_by: SortColumn::Status,
            sort_asc: true,
            selected_node_key: None,
            selected_node_idx: 0,
            node_scroll: 0,
            selected_subnet_idx: 0,
            subnet_scroll: 0,
            event_filter: EventFilter::All,
            event_scroll: 0,
            show_help: false,
            input_mode: None,
            toast: None,
        }
    }
}

impl UiState {
    /// Displays a brief status toast in the footer.
    pub fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }

    /// Clears the toast once its display duration has elapsed.
    pub fn expire_toast(&mut self, ttl: Duration) {
        if let Some((_, created)) = &self.toast
            && created.elapsed() >= ttl
        {
            self.toast = None;
        }
    }

    /// Toggles sort direction if `col` is already active, otherwise sorts ascending by `col`.
    pub fn toggle_sort(&mut self, col: SortColumn) {
        if self.sort_by == col {
            self.sort_asc = !self.sort_asc;
        } else {
            self.sort_by = col;
            self.sort_asc = true;
        }
    }
}

/// Returns filtered and sorted node references matching the active Monitor UI state.
pub fn filtered_sorted_nodes<'a>(
    snapshot: &'a EngineSnapshot,
    state: &UiState,
) -> Vec<&'a NodeRecord> {
    let mut nodes: Vec<&NodeRecord> = snapshot
        .nodes
        .iter()
        .filter(|node| match state.node_filter {
            NodeFilter::All => true,
            NodeFilter::Blocked => node.status == NodeStatus::Blocked,
            NodeFilter::V4 => node.family == IpFamily::V4,
            NodeFilter::V6 => node.family == IpFamily::V6,
        })
        .collect();

    nodes.sort_by(|a, b| {
        let tie_break = || {
            a.ip.cmp(&b.ip)
                .then_with(|| a.port.cmp(&b.port))
                .then_with(|| {
                    a.target_name
                        .to_ascii_lowercase()
                        .cmp(&b.target_name.to_ascii_lowercase())
                })
        };
        let cmp = match state.sort_by {
            SortColumn::Status => status_rank(a.status)
                .cmp(&status_rank(b.status))
                .then_with(|| b.active_connections.cmp(&a.active_connections))
                .then_with(tie_break),
            SortColumn::Ip => tie_break(),
            SortColumn::Latency => opt_f64_cmp(
                a.metrics.and_then(|m| m.median_ms),
                b.metrics.and_then(|m| m.median_ms),
            )
            .then_with(tie_break),
            SortColumn::Jitter => opt_f64_cmp(
                a.metrics.and_then(|m| m.jitter_ms),
                b.metrics.and_then(|m| m.jitter_ms),
            )
            .then_with(tie_break),
            SortColumn::Conns => b
                .active_connections
                .cmp(&a.active_connections)
                .then_with(tie_break),
        };
        if state.sort_asc { cmp } else { cmp.reverse() }
    });

    nodes
}

/// Returns events filtered by `state.event_filter`, newest first.
pub fn filtered_events<'a>(snapshot: &'a EngineSnapshot, state: &UiState) -> Vec<&'a EngineEvent> {
    snapshot
        .events
        .iter()
        .rev()
        .filter(|ev| match state.event_filter {
            EventFilter::All => true,
            EventFilter::Action => ev.level == EventLevel::Action,
            EventFilter::Info => ev.level == EventLevel::Info,
            EventFilter::Warn => matches!(ev.level, EventLevel::Warn | EventLevel::Error),
        })
        .collect()
}

/// Resolves and synchronizes the selected node index against the filtered/sorted list.
pub fn resolve_selected_node<'a>(
    nodes: &[&'a NodeRecord],
    state: &mut UiState,
) -> Option<(usize, &'a NodeRecord)> {
    if nodes.is_empty() {
        state.selected_node_idx = 0;
        state.selected_node_key = None;
        state.node_scroll = 0;
        return None;
    }

    if let Some(ref key) = state.selected_node_key
        && let Some(idx) = nodes.iter().position(|n| node_selection_key(n) == *key)
    {
        state.selected_node_idx = idx;
        return Some((idx, nodes[idx]));
    }

    let idx = state.selected_node_idx.min(nodes.len() - 1);
    state.selected_node_idx = idx;
    state.selected_node_key = Some(node_selection_key(nodes[idx]));
    Some((idx, nodes[idx]))
}

/// Renders the entire Compact TUI frame and populates `hit_map` with clickable regions.
pub fn render_app(
    frame: &mut Frame,
    snapshot: &EngineSnapshot,
    state: &mut UiState,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
    now: DateTime<Utc>,
) {
    hit_map.clear();
    let area = frame.area();
    let chrome_height = if area.height <= 25 { 1 } else { 2 };

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(chrome_height),
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .split(area);

    render_chrome_bar(frame, outer[0], snapshot, state, theme, hit_map);
    render_kpi_strip(frame, outer[1], snapshot, theme);

    match state.tab {
        Tab::Monitor => render_monitor_tab(frame, outer[2], snapshot, state, theme, hit_map, now),
        Tab::Subnets => render_subnets_tab(frame, outer[2], snapshot, state, theme, hit_map, now),
        Tab::Events => render_events_tab(frame, outer[2], snapshot, state, theme, hit_map),
        Tab::Settings => render_settings_tab(frame, outer[2], snapshot, state, theme, hit_map),
    }

    render_footer(frame, outer[3], state, theme, hit_map);

    if state.show_help {
        render_help_modal(frame, area, theme, hit_map);
    }
}

fn render_chrome_bar(
    frame: &mut Frame,
    area: Rect,
    snapshot: &EngineSnapshot,
    state: &UiState,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
) {
    let row_area = Rect::new(area.x, area.y, area.width, 1);
    let compact_tabs = area.width < 104;

    let quarantined_count = snapshot.subnets.iter().filter(|s| s.quarantined).count();
    let event_count = snapshot.events.len();

    let mode_label = if snapshot.dry_run {
        "[◈ DRY-RUN]"
    } else if !snapshot.enforcing {
        "[✕ NOT BLOCKING]"
    } else if snapshot.auto_block {
        "[● ACTIVE]"
    } else {
        "[○ PAUSED]"
    };
    let mode_color = if snapshot.dry_run {
        theme.accent
    } else if !snapshot.enforcing {
        theme.bad
    } else if snapshot.auto_block {
        theme.good
    } else {
        theme.warn
    };

    let (priv_label, priv_color) = if snapshot.platform.is_elevated {
        ("ADMIN", theme.good)
    } else {
        ("OBSERVE ONLY", theme.warn)
    };
    let backend_text = if compact_tabs {
        format!(" {} ", priv_label)
    } else {
        format!(" {} · {} ", snapshot.platform.backend_name, priv_label)
    };

    let right_width = (display_width(mode_label) + 1 + display_width(&backend_text)) as u16;
    let right_width = right_width.min(row_area.width);
    let left_width = row_area.width.saturating_sub(right_width);

    let left_rect = Rect::new(row_area.x, row_area.y, left_width, 1);
    let right_rect = Rect::new(row_area.x + left_width, row_area.y, right_width, 1);

    let mut left = ClickStrip::new(left_rect);
    left.push_text(
        "routeopt",
        Style::default()
            .fg(theme.accent)
            .add_modifier(Modifier::BOLD),
    );
    if !compact_tabs {
        left.push_text(
            format!(" v{}", crate::version()),
            Style::default().fg(theme.dim),
        );
    }
    left.push_text(" │ ", Style::default().fg(theme.border));

    let tab_specs = if compact_tabs {
        [
            (Tab::Monitor, "[1 Mon]".to_string()),
            (Tab::Subnets, format!("[2 Sub({quarantined_count})]")),
            (Tab::Events, format!("[3 Evt({event_count})]")),
            (Tab::Settings, "[4 Set]".to_string()),
        ]
    } else {
        [
            (Tab::Monitor, "[1 Monitor]".to_string()),
            (Tab::Subnets, format!("[2 Subnets ({quarantined_count})]")),
            (Tab::Events, format!("[3 Events ({event_count})]")),
            (Tab::Settings, "[4 Settings]".to_string()),
        ]
    };

    for (idx, (tab, label)) in tab_specs.into_iter().enumerate() {
        if idx > 0 {
            left.push_text(" ", Style::default());
        }
        let style = if state.tab == tab {
            Style::default()
                .fg(theme.accent)
                .bg(theme.pill_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.dim)
        };
        left.push_clickable(label, style, HitAction::SelectTab(tab), hit_map);
    }
    frame.render_widget(Paragraph::new(left.into_line()), left_rect);

    let mut right = ClickStrip::new(right_rect);
    right.push_clickable(
        mode_label,
        Style::default()
            .fg(mode_color)
            .bg(theme.pill_bg)
            .add_modifier(Modifier::BOLD),
        HitAction::ToggleAutoBlock,
        hit_map,
    );
    right.push_text(" ", Style::default());
    if compact_tabs {
        right.push_text(
            priv_label,
            Style::default().fg(priv_color).add_modifier(Modifier::BOLD),
        );
    } else {
        right.push_text(
            format!("{} · ", snapshot.platform.backend_name),
            Style::default().fg(theme.dim),
        );
        right.push_text(
            priv_label,
            Style::default().fg(priv_color).add_modifier(Modifier::BOLD),
        );
    }
    frame.render_widget(Paragraph::new(right.into_line()), right_rect);

    if area.height >= 2 {
        let sep = "─".repeat(area.width as usize);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                sep,
                Style::default().fg(theme.border),
            ))),
            Rect::new(area.x, area.y + 1, area.width, 1),
        );
    }
}

fn render_kpi_strip(frame: &mut Frame, area: Rect, snapshot: &EngineSnapshot, theme: &Theme) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
            Constraint::Ratio(1, 4),
        ])
        .split(area);

    // Card 1: Targets & Ports
    let ports_str = if snapshot.config.ports.is_empty() {
        "none".to_string()
    } else {
        snapshot
            .config
            .ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let total_pids: usize = snapshot.targets.iter().map(|t| t.pids.len()).sum();
    let target_line = if snapshot.config.targets.is_empty() {
        Line::from(Span::styled(
            "None configured",
            Style::default().fg(theme.warn),
        ))
    } else {
        let names = snapshot.config.targets.join(", ");
        Line::from(vec![
            Span::styled(
                names,
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" · {total_pids} PIDs"),
                Style::default().fg(theme.dim),
            ),
        ])
    };
    render_kpi_card(
        frame,
        cols[0],
        format!(" Targets (TCP {ports_str}) "),
        target_line,
        theme,
    );

    // Card 2: Observed Nodes
    let good_count = snapshot
        .nodes
        .iter()
        .filter(|n| n.status == NodeStatus::Good)
        .count();
    let blocked_count = snapshot
        .nodes
        .iter()
        .filter(|n| n.status == NodeStatus::Blocked)
        .count();
    let nodes_line = Line::from(vec![
        Span::styled(
            snapshot.nodes.len().to_string(),
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" (", Style::default().fg(theme.dim)),
        Span::styled(
            format!("{good_count} good"),
            Style::default().fg(theme.good),
        ),
        Span::styled(" · ", Style::default().fg(theme.dim)),
        Span::styled(
            if snapshot.enforcing {
                format!("{blocked_count} blk")
            } else {
                format!("{blocked_count} bad")
            },
            Style::default().fg(if blocked_count > 0 {
                theme.bad
            } else {
                theme.dim
            }),
        ),
        Span::styled(")", Style::default().fg(theme.dim)),
    ]);
    render_kpi_card(
        frame,
        cols[1],
        " Observed Nodes ".to_string(),
        nodes_line,
        theme,
    );

    // Card 3: Active Firewall Rules
    let live_sockets: usize = snapshot.nodes.iter().map(|n| n.active_connections).sum();
    let rule_count = if snapshot.enforcing {
        snapshot.active_block_count
    } else {
        0
    };
    let rules_line = Line::from(vec![
        Span::styled(
            format!("{rule_count} rules"),
            Style::default()
                .fg(if rule_count > 0 { theme.bad } else { theme.fg })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" · {live_sockets} live"),
            Style::default().fg(theme.dim),
        ),
    ]);
    render_kpi_card(
        frame,
        cols[2],
        " Active Rules ".to_string(),
        rules_line,
        theme,
    );

    // Card 4: Policy
    let v6_on = snapshot.config.enable_ipv6;
    let sub_on = snapshot.config.subnet_quarantine;
    let policy_line = Line::from(vec![
        Span::styled(
            format!("<= {:.0}ms", snapshot.config.max_latency_ms),
            Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" · v6 ", Style::default().fg(theme.dim)),
        Span::styled(
            if v6_on { "ON" } else { "OFF" },
            Style::default().fg(if v6_on { theme.good } else { theme.dim }),
        ),
        Span::styled(" · /24 ", Style::default().fg(theme.dim)),
        Span::styled(
            if sub_on { "ON" } else { "OFF" },
            Style::default().fg(if sub_on { theme.good } else { theme.dim }),
        ),
    ]);
    render_kpi_card(frame, cols[3], " Policy ".to_string(), policy_line, theme);
}

fn render_kpi_card(frame: &mut Frame, area: Rect, title: String, line: Line<'_>, theme: &Theme) {
    let block = bordered_block(title, theme.dim, theme.border);
    frame.render_widget(Paragraph::new(line).block(block), area);
}

fn render_monitor_tab(
    frame: &mut Frame,
    area: Rect,
    snapshot: &EngineSnapshot,
    state: &mut UiState,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
    now: DateTime<Utc>,
) {
    let panes = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(area);

    let nodes = filtered_sorted_nodes(snapshot, state);
    let selected_pair = resolve_selected_node(&nodes, state);
    let selected_idx = selected_pair.map(|(i, _)| i);
    let selected_node = selected_pair.map(|(_, n)| n);

    render_nodes_pane(
        frame,
        panes[0],
        snapshot,
        &nodes,
        selected_idx,
        state,
        theme,
        hit_map,
    );
    render_inspector_drawer(
        frame,
        panes[1],
        snapshot,
        selected_node,
        theme,
        hit_map,
        now,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_nodes_pane(
    frame: &mut Frame,
    area: Rect,
    snapshot: &EngineSnapshot,
    nodes: &[&NodeRecord],
    selected_idx: Option<usize>,
    state: &mut UiState,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
) {
    let block = bordered_block(
        format!(" Nodes ({}) ", nodes.len()),
        theme.accent,
        theme.border,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);

    // Filter pills + Clear Rules strip
    let blocked_count = snapshot
        .nodes
        .iter()
        .filter(|n| n.status == NodeStatus::Blocked)
        .count();
    let v4_count = snapshot
        .nodes
        .iter()
        .filter(|n| n.family == IpFamily::V4)
        .count();
    let v6_count = snapshot
        .nodes
        .iter()
        .filter(|n| n.family == IpFamily::V6)
        .count();

    let clear_label = "[Clear Rules]";
    let clear_w = (display_width(clear_label) as u16).min(chunks[0].width);
    let filter_rect = Rect::new(
        chunks[0].x,
        chunks[0].y,
        chunks[0].width.saturating_sub(clear_w + 1),
        1,
    );
    let clear_rect = Rect::new(
        chunks[0].x + chunks[0].width.saturating_sub(clear_w),
        chunks[0].y,
        clear_w,
        1,
    );

    let mut strip = ClickStrip::new(filter_rect);
    let filter_specs = [
        (NodeFilter::All, format!("[All ({})]", snapshot.nodes.len())),
        (NodeFilter::Blocked, format!("[Blocked ({blocked_count})]")),
        (NodeFilter::V4, format!("[IPv4 ({v4_count})]")),
        (NodeFilter::V6, format!("[IPv6 ({v6_count})]")),
    ];
    for (idx, (filter, label)) in filter_specs.into_iter().enumerate() {
        if idx > 0 {
            strip.push_text(" ", Style::default());
        }
        let style = if state.node_filter == filter {
            Style::default()
                .fg(theme.accent)
                .bg(theme.pill_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.dim)
        };
        strip.push_clickable(label, style, HitAction::SetNodeFilter(filter), hit_map);
    }
    frame.render_widget(Paragraph::new(strip.into_line()), filter_rect);

    let clear_style = if snapshot.active_block_count > 0 {
        Style::default().fg(theme.bad).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(theme.dim)
    };
    let mut clear_strip = ClickStrip::new(clear_rect);
    clear_strip.push_clickable(clear_label, clear_style, HitAction::ClearAll, hit_map);
    frame.render_widget(Paragraph::new(clear_strip.into_line()), clear_rect);

    let table_area = chunks[1];
    if snapshot.config.targets.is_empty() && snapshot.nodes.is_empty() {
        let mut lines = vec![
            Line::from(""),
            Line::from(Span::styled(
                "No targets configured — click [4 Settings] to add a target or run routeopt --target <app>",
                Style::default().fg(theme.warn),
            )),
        ];
        if table_area.height >= 4 {
            lines.push(Line::from(Span::styled(
                "Tip: press 4 or click [4 Settings] above to pick a preset or enter any process name.",
                Style::default().fg(theme.dim),
            )));
        }
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), table_area);
        if table_area.height >= 2 {
            hit_map.push(
                Rect::new(table_area.x, table_area.y + 1, table_area.width, 1),
                HitAction::SelectTab(Tab::Settings),
            );
        }
        return;
    }

    if nodes.is_empty() {
        let msg = if snapshot.nodes.is_empty() {
            "Waiting for active outbound TCP connections on configured targets..."
        } else {
            "No observed nodes match the active filter."
        };
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(msg, Style::default().fg(theme.dim))),
            ])
            .wrap(Wrap { trim: true }),
            table_area,
        );
        return;
    }

    let widths = [
        Constraint::Length(11),
        Constraint::Fill(2),
        Constraint::Length(3),
        Constraint::Length(5),
        Constraint::Length(17),
        Constraint::Length(8),
        Constraint::Length(6),
    ];

    // Record clickable sort column headers on row 0 of `table_area`.
    let header_row_rect = Rect::new(table_area.x, table_area.y, table_area.width, 1);
    let col_rects = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(widths)
        .spacing(1)
        .split(header_row_rect);

    let sort_columns = [
        (0, SortColumn::Status, "Status"),
        (1, SortColumn::Ip, "Remote IP"),
        (4, SortColumn::Latency, "Latency"),
        (5, SortColumn::Jitter, "Jitter"),
        (6, SortColumn::Conns, "Conns"),
    ];
    for (col_idx, col, _) in sort_columns {
        hit_map.push(col_rects[col_idx], HitAction::SortBy(col));
    }

    let header_label = |col: SortColumn, name: &str| -> String {
        if state.sort_by == col {
            let arrow = if state.sort_asc { "▲" } else { "▼" };
            format!("{name} {arrow}")
        } else {
            name.to_string()
        }
    };

    let header = Row::new([
        Cell::from(header_label(SortColumn::Status, "Status")),
        Cell::from(header_label(SortColumn::Ip, "Remote IP")),
        Cell::from("Ver"),
        Cell::from("Port"),
        Cell::from(header_label(SortColumn::Latency, "Latency")),
        Cell::from(header_label(SortColumn::Jitter, "Jitter")),
        Cell::from(header_label(SortColumn::Conns, "Conns")),
    ])
    .style(Style::default().fg(theme.dim).add_modifier(Modifier::BOLD));

    let rows: Vec<Row> = nodes
        .iter()
        .map(|node| {
            let s_color = status_color(node.status, theme);
            let status_cell = Cell::from(Line::from(vec![
                Span::styled("● ", Style::default().fg(s_color)),
                Span::styled(node.status.to_string(), Style::default().fg(theme.fg)),
            ]));

            let ver = match node.family {
                IpFamily::V4 => "v4",
                IpFamily::V6 => "v6",
            };

            let latency_cell = Cell::from(format_latency_bar(node, theme));
            let jitter = node
                .metrics
                .and_then(|m| m.jitter_ms)
                .map(|ms| format!("{ms:.1}ms"))
                .unwrap_or_else(|| "-".to_string());

            Row::new([
                status_cell,
                Cell::from(node.ip.to_string()).style(Style::default().fg(theme.fg)),
                Cell::from(ver).style(Style::default().fg(theme.dim)),
                Cell::from(node.port.to_string()).style(Style::default().fg(theme.dim)),
                latency_cell,
                Cell::from(jitter).style(Style::default().fg(theme.dim)),
                Cell::from(node.active_connections.to_string())
                    .style(Style::default().fg(theme.dim)),
            ])
        })
        .collect();

    let visible_rows = table_area.height.saturating_sub(1) as usize;
    if let Some(sel) = selected_idx {
        if sel < state.node_scroll {
            state.node_scroll = sel;
        } else if visible_rows > 0 && sel >= state.node_scroll + visible_rows {
            state.node_scroll = sel + 1 - visible_rows;
        }
    }
    let max_scroll = nodes.len().saturating_sub(visible_rows.max(1));
    state.node_scroll = state.node_scroll.min(max_scroll);

    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(1)
        .row_highlight_style(
            Style::default()
                .bg(theme.selected_bg)
                .add_modifier(Modifier::BOLD),
        );

    let mut table_state = TableState::default()
        .with_offset(state.node_scroll)
        .with_selected(selected_idx);
    frame.render_stateful_widget(table, table_area, &mut table_state);

    for v in 0..visible_rows {
        let idx = state.node_scroll + v;
        if idx >= nodes.len() {
            break;
        }
        let row_y = table_area.y + 1 + v as u16;
        hit_map.push(
            Rect::new(table_area.x, row_y, table_area.width, 1),
            HitAction::SelectNodeRow(idx),
        );
    }
}

fn render_inspector_drawer(
    frame: &mut Frame,
    area: Rect,
    snapshot: &EngineSnapshot,
    selected: Option<&NodeRecord>,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
    now: DateTime<Utc>,
) {
    let block = bordered_block(" Node Inspector ".to_string(), theme.accent, theme.border);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let Some(node) = selected else {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "Select a node above to inspect latency metrics, cooldown, and firewall actions.",
                Style::default().fg(theme.dim),
            )))
            .wrap(Wrap { trim: true }),
            inner,
        );
        return;
    };

    let subnet_quarantined = snapshot.subnets.iter().any(|s| {
        s.quarantined
            && s.prefix == node.subnet
            && s.port == node.port
            && s.target_name.eq_ignore_ascii_case(&node.target_name)
    });

    let compact = inner.height < 9;
    let mut y = inner.y;
    let bottom = inner.y + inner.height;

    // Row 1: IP + Status pill + Subnet/Target/Port
    if y < bottom {
        let s_color = status_color(node.status, theme);
        let ver = match node.family {
            IpFamily::V4 => "IPv4",
            IpFamily::V6 => "IPv6",
        };
        let target_label = if node.target_name.is_empty() {
            "unknown"
        } else {
            node.target_name.as_str()
        };
        let line = Line::from(vec![
            Span::styled(
                node.ip.to_string(),
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled(
                format!("[● {}]", node.status),
                Style::default().fg(s_color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(
                    "  Subnet: {} · {} · {} · TCP/{}",
                    node.subnet, target_label, ver, node.port
                ),
                Style::default().fg(theme.dim),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), Rect::new(inner.x, y, inner.width, 1));
        y += 1;
    }

    // Metrics: 3 bordered cards when tall enough, single compact strip on 80x24
    let median_str = match node.metrics {
        Some(m) => m
            .median_ms
            .map(|ms| format!("{ms:.1} ms"))
            .unwrap_or_else(|| "TIMEOUT".to_string()),
        None => "-".to_string(),
    };
    let jitter_str = node
        .metrics
        .and_then(|m| m.jitter_ms)
        .map(|ms| format!("{ms:.1} ms"))
        .unwrap_or_else(|| "N/A".to_string());
    let success_str = node
        .metrics
        .map(|m| format!("{}/{}", m.success, m.total))
        .unwrap_or_else(|| "-".to_string());

    if !compact && y + 3 <= bottom {
        let cards = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Ratio(1, 3),
                Constraint::Ratio(1, 3),
                Constraint::Ratio(1, 3),
            ])
            .split(Rect::new(inner.x, y, inner.width, 3));
        render_kpi_card(
            frame,
            cards[0],
            " Median ".to_string(),
            Line::from(Span::styled(
                median_str,
                Style::default()
                    .fg(status_color(node.status, theme))
                    .add_modifier(Modifier::BOLD),
            )),
            theme,
        );
        render_kpi_card(
            frame,
            cards[1],
            " Jitter ".to_string(),
            Line::from(Span::styled(
                jitter_str,
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            )),
            theme,
        );
        render_kpi_card(
            frame,
            cards[2],
            " Success ".to_string(),
            Line::from(Span::styled(
                success_str,
                Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
            )),
            theme,
        );
        y += 3;
    } else if y < bottom {
        let line = Line::from(vec![
            Span::styled("Median: ", Style::default().fg(theme.dim)),
            Span::styled(
                median_str,
                Style::default()
                    .fg(status_color(node.status, theme))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  |  Jitter: ", Style::default().fg(theme.dim)),
            Span::styled(jitter_str, Style::default().fg(theme.fg)),
            Span::styled("  |  Success: ", Style::default().fg(theme.dim)),
            Span::styled(success_str, Style::default().fg(theme.fg)),
        ]);
        frame.render_widget(Paragraph::new(line), Rect::new(inner.x, y, inner.width, 1));
        y += 1;
    }

    // Cooldown / Reason row
    if y < bottom {
        let detail = format_cooldown_reason(node, now);
        let detail_line = if node.status == NodeStatus::Blocked {
            Line::from(vec![
                Span::styled("Cooldown: ", Style::default().fg(theme.dim)),
                Span::styled(detail, Style::default().fg(theme.bad)),
            ])
        } else {
            Line::from(vec![
                Span::styled(
                    format!(
                        "Live sockets: {} · Consecutive bad: {}",
                        node.active_connections, node.consecutive_bad
                    ),
                    Style::default().fg(theme.dim),
                ),
                if let Some(reason) = &node.block_reason {
                    Span::styled(format!(" · {reason}"), Style::default().fg(theme.dim))
                } else {
                    Span::raw("")
                },
            ])
        };
        frame.render_widget(
            Paragraph::new(detail_line),
            Rect::new(inner.x, y, inner.width, 1),
        );
        y += 1;
    }

    // Action buttons strip
    if y < bottom {
        let btn_rect = Rect::new(inner.x, y, inner.width, 1);
        let mut strip = ClickStrip::new(btn_rect);
        if node.status == NodeStatus::Blocked {
            strip.push_clickable(
                "[✓ Unblock]",
                Style::default()
                    .fg(theme.good)
                    .bg(theme.pill_bg)
                    .add_modifier(Modifier::BOLD),
                HitAction::SetNodeBlocked {
                    ip: node.ip,
                    block: false,
                },
                hit_map,
            );
        } else {
            strip.push_clickable(
                "[✕ Block Now]",
                Style::default()
                    .fg(theme.bad)
                    .bg(theme.pill_bg)
                    .add_modifier(Modifier::BOLD),
                HitAction::SetNodeBlocked {
                    ip: node.ip,
                    block: true,
                },
                hit_map,
            );
        }
        strip.push_text(" ", Style::default());
        strip.push_clickable(
            "[↻ Re-probe]",
            Style::default()
                .fg(theme.accent)
                .bg(theme.pill_bg)
                .add_modifier(Modifier::BOLD),
            HitAction::ReprobeNode(node.ip),
            hit_map,
        );
        strip.push_text(" ", Style::default());
        let (sub_label, sub_color) = if subnet_quarantined {
            ("[Release Subnet]", theme.good)
        } else {
            ("[Quarantine Subnet]", theme.warn)
        };
        strip.push_clickable(
            sub_label,
            Style::default().fg(sub_color).bg(theme.pill_bg),
            HitAction::SetSubnetQuarantined {
                prefix: node.subnet.clone(),
                quarantine: !subnet_quarantined,
            },
            hit_map,
        );
        frame.render_widget(Paragraph::new(strip.into_line()), btn_rect);
        y += 1;
    }

    // Recent Activity lines with clickable "All ->" jumping to Events tab
    if y < bottom {
        let header_rect = Rect::new(inner.x, y, inner.width, 1);
        let all_label = "All ->";
        let all_w = (display_width(all_label) as u16).min(header_rect.width);
        let left_r = Rect::new(
            header_rect.x,
            header_rect.y,
            header_rect.width.saturating_sub(all_w + 1),
            1,
        );
        let right_r = Rect::new(
            header_rect.x + header_rect.width.saturating_sub(all_w),
            header_rect.y,
            all_w,
            1,
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "Recent Activity",
                Style::default().fg(theme.dim).add_modifier(Modifier::BOLD),
            ))),
            left_r,
        );
        let mut all_strip = ClickStrip::new(right_r);
        all_strip.push_clickable(
            all_label,
            Style::default()
                .fg(theme.accent)
                .add_modifier(Modifier::BOLD),
            HitAction::SelectTab(Tab::Events),
            hit_map,
        );
        frame.render_widget(Paragraph::new(all_strip.into_line()), right_r);
        y += 1;
    }

    let remaining_lines = bottom.saturating_sub(y) as usize;
    if remaining_lines > 0 {
        let take_count = remaining_lines.min(3);
        let latest: Vec<Line> = if snapshot.events.is_empty() {
            vec![Line::from(Span::styled(
                "Waiting for engine events...",
                Style::default().fg(theme.dim),
            ))]
        } else {
            snapshot
                .events
                .iter()
                .rev()
                .take(take_count)
                .map(|ev| format_event_line(ev, theme))
                .collect()
        };
        frame.render_widget(
            Paragraph::new(latest),
            Rect::new(inner.x, y, inner.width, take_count as u16),
        );
    }
}

fn render_subnets_tab(
    frame: &mut Frame,
    area: Rect,
    snapshot: &EngineSnapshot,
    state: &mut UiState,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
    now: DateTime<Utc>,
) {
    let block = bordered_block(
        format!(
            " Subnet Quarantine (/24 IPv4 & /48 IPv6) ({}) ",
            snapshot.subnets.len()
        ),
        theme.accent,
        theme.border,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);

    // Header strip with clickable Auto Quarantine toggle pill
    let auto_on = snapshot.config.subnet_quarantine;
    let toggle_label = if auto_on {
        "[Auto Quarantine: ● ON]"
    } else {
        "[Auto Quarantine: ○ OFF]"
    };
    let toggle_w = (display_width(toggle_label) as u16).min(chunks[0].width);
    let left_r = Rect::new(
        chunks[0].x,
        chunks[0].y,
        chunks[0].width.saturating_sub(toggle_w + 1),
        1,
    );
    let right_r = Rect::new(
        chunks[0].x + chunks[0].width.saturating_sub(toggle_w),
        chunks[0].y,
        toggle_w,
        1,
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Tracked subnets escalate when multiple nodes fail in the same prefix",
            Style::default().fg(theme.dim),
        ))),
        left_r,
    );
    let mut toggle_strip = ClickStrip::new(right_r);
    toggle_strip.push_clickable(
        toggle_label,
        Style::default()
            .fg(if auto_on { theme.accent } else { theme.dim })
            .bg(if auto_on { theme.pill_bg } else { theme.bg })
            .add_modifier(Modifier::BOLD),
        HitAction::SettingsToggleSubnet,
        hit_map,
    );
    frame.render_widget(Paragraph::new(toggle_strip.into_line()), right_r);

    let list_area = chunks[1];
    if snapshot.subnets.is_empty() {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(
                    "No subnets tracked yet. Subnets appear automatically as CDN nodes are probed.",
                    Style::default().fg(theme.dim),
                )),
            ])
            .wrap(Wrap { trim: true }),
            list_area,
        );
        return;
    }

    let visible_rows = list_area.height.saturating_sub(1) as usize;
    state.selected_subnet_idx = state
        .selected_subnet_idx
        .min(snapshot.subnets.len().saturating_sub(1));
    if state.selected_subnet_idx < state.subnet_scroll {
        state.subnet_scroll = state.selected_subnet_idx;
    } else if visible_rows > 0 && state.selected_subnet_idx >= state.subnet_scroll + visible_rows {
        state.subnet_scroll = state.selected_subnet_idx + 1 - visible_rows;
    }
    let max_scroll = snapshot.subnets.len().saturating_sub(visible_rows.max(1));
    state.subnet_scroll = state.subnet_scroll.min(max_scroll);

    // Header row
    let btn_col_w: u16 = 13;
    let body_w = list_area.width.saturating_sub(btn_col_w + 1);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Status  Prefix                   Ver  Bad  Cooldown / Reason",
            Style::default().fg(theme.dim).add_modifier(Modifier::BOLD),
        ))),
        Rect::new(list_area.x, list_area.y, body_w, 1),
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Action",
            Style::default().fg(theme.dim).add_modifier(Modifier::BOLD),
        ))),
        Rect::new(list_area.x + body_w + 1, list_area.y, btn_col_w, 1),
    );

    for v in 0..visible_rows {
        let idx = state.subnet_scroll + v;
        let Some(subnet) = snapshot.subnets.get(idx) else {
            break;
        };
        let row_y = list_area.y + 1 + v as u16;
        let selected = idx == state.selected_subnet_idx;
        let row_bg = if selected {
            theme.selected_bg
        } else {
            theme.bg
        };

        let dot_color = if subnet.quarantined {
            theme.bad
        } else {
            theme.dim
        };
        let ver = match subnet.family {
            IpFamily::V4 => "v4",
            IpFamily::V6 => "v6",
        };
        let detail = format_subnet_detail(subnet, now);
        let row_rect = Rect::new(list_area.x, row_y, body_w, 1);
        let line = Line::from(vec![
            Span::styled("● ", Style::default().fg(dot_color).bg(row_bg)),
            Span::styled(
                if subnet.quarantined {
                    "Quar  "
                } else {
                    "Watch "
                },
                Style::default().fg(theme.fg).bg(row_bg),
            ),
            Span::styled(
                format!("{:<24} ", subnet.prefix),
                Style::default()
                    .fg(theme.fg)
                    .bg(row_bg)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{ver:<4} "),
                Style::default().fg(theme.dim).bg(row_bg),
            ),
            Span::styled(
                format!("{:<4} ", subnet.bad_node_count),
                Style::default().fg(theme.fg).bg(row_bg),
            ),
            Span::styled(
                detail,
                Style::default()
                    .fg(if subnet.quarantined {
                        theme.bad
                    } else {
                        theme.dim
                    })
                    .bg(row_bg),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), row_rect);
        hit_map.push(row_rect, HitAction::SelectSubnetRow(idx));

        let btn_rect = Rect::new(list_area.x + body_w + 1, row_y, btn_col_w, 1);
        let (btn_label, btn_color) = if subnet.quarantined {
            ("[Release]", theme.good)
        } else {
            ("[Quarantine]", theme.bad)
        };
        let mut strip = ClickStrip::new(btn_rect);
        strip.push_clickable(
            btn_label,
            Style::default()
                .fg(btn_color)
                .bg(theme.pill_bg)
                .add_modifier(Modifier::BOLD),
            HitAction::SetSubnetQuarantined {
                prefix: subnet.prefix.clone(),
                quarantine: !subnet.quarantined,
            },
            hit_map,
        );
        frame.render_widget(Paragraph::new(strip.into_line()), btn_rect);
    }
}

fn render_events_tab(
    frame: &mut Frame,
    area: Rect,
    snapshot: &EngineSnapshot,
    state: &mut UiState,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
) {
    let events = filtered_events(snapshot, state);
    let block = bordered_block(
        format!(" Engine Activity Log ({}) ", events.len()),
        theme.accent,
        theme.border,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(inner);

    // Filter pills strip
    let mut strip = ClickStrip::new(chunks[0]);
    let specs = [
        (EventFilter::All, "[All]"),
        (EventFilter::Action, "[ACTION]"),
        (EventFilter::Info, "[INFO]"),
        (EventFilter::Warn, "[WARN]"),
    ];
    for (idx, (filter, label)) in specs.into_iter().enumerate() {
        if idx > 0 {
            strip.push_text(" ", Style::default());
        }
        let style = if state.event_filter == filter {
            Style::default()
                .fg(theme.accent)
                .bg(theme.pill_bg)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.dim)
        };
        strip.push_clickable(label, style, HitAction::SetEventFilter(filter), hit_map);
    }
    if state.event_scroll > 0 {
        strip.push_text(
            format!("  (offset {})", state.event_scroll),
            Style::default().fg(theme.dim),
        );
    }
    frame.render_widget(Paragraph::new(strip.into_line()), chunks[0]);

    let log_area = chunks[1];
    let visible = log_area.height as usize;
    if events.is_empty() || visible == 0 {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(""),
                Line::from(Span::styled(
                    "No activity events matching this filter.",
                    Style::default().fg(theme.dim),
                )),
            ]),
            log_area,
        );
        return;
    }

    let max_scroll = events.len().saturating_sub(visible);
    state.event_scroll = state.event_scroll.min(max_scroll);

    let lines: Vec<Line> = events
        .iter()
        .skip(state.event_scroll)
        .take(visible)
        .map(|ev| format_event_line(ev, theme))
        .collect();
    frame.render_widget(Paragraph::new(lines), log_area);
}

fn render_settings_tab(
    frame: &mut Frame,
    area: Rect,
    snapshot: &EngineSnapshot,
    state: &UiState,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
) {
    let block = bordered_block(
        " Settings (Click to edit · saved to config.json) ".to_string(),
        theme.accent,
        theme.border,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let sections = if inner.width >= 88 {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
            .split(inner)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(inner)
    };

    render_settings_targets_section(frame, sections[0], snapshot, state, theme, hit_map);
    render_settings_thresholds_section(frame, sections[1], snapshot, theme, hit_map);
}

fn render_settings_targets_section(
    frame: &mut Frame,
    area: Rect,
    snapshot: &EngineSnapshot,
    state: &UiState,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
) {
    let block = bordered_block(" Targets & Protocols ".to_string(), theme.dim, theme.border);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let mut y = inner.y;
    let bottom = inner.y + inner.height;

    // Active targets row (click chip to remove) + [+ Add] button
    if y < bottom {
        let row = Rect::new(inner.x, y, inner.width, 1);
        let mut strip = ClickStrip::new(row);
        strip.push_text("Targets: ", Style::default().fg(theme.dim));
        if snapshot.config.targets.is_empty() {
            strip.push_text("(none) ", Style::default().fg(theme.warn));
        } else {
            for target in &snapshot.config.targets {
                strip.push_clickable(
                    format!("[✓ {target} ×]"),
                    Style::default()
                        .fg(theme.accent)
                        .bg(theme.pill_bg)
                        .add_modifier(Modifier::BOLD),
                    HitAction::SettingsToggleTarget(target.clone()),
                    hit_map,
                );
                strip.push_text(" ", Style::default());
            }
        }
        strip.push_clickable(
            "[+ Add]",
            Style::default()
                .fg(theme.good)
                .bg(theme.pill_bg)
                .add_modifier(Modifier::BOLD),
            HitAction::SettingsStartAddTarget,
            hit_map,
        );
        frame.render_widget(Paragraph::new(strip.into_line()), row);
        y += 1;
    }

    // Presets row
    if y < bottom {
        let row = Rect::new(inner.x, y, inner.width, 1);
        let mut strip = ClickStrip::new(row);
        strip.push_text(
            if inner.width >= 60 {
                "Presets: "
            } else {
                "Pre: "
            },
            Style::default().fg(theme.dim),
        );
        for preset in PRESET_TARGETS {
            let active = snapshot
                .config
                .targets
                .iter()
                .any(|t| t.eq_ignore_ascii_case(preset));
            let label = if active {
                format!("[✓ {preset}]")
            } else {
                format!("[+ {preset}]")
            };
            let style = if active {
                Style::default()
                    .fg(theme.accent)
                    .bg(theme.pill_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.dim)
            };
            strip.push_clickable(
                label,
                style,
                HitAction::SettingsToggleTarget((*preset).to_string()),
                hit_map,
            );
            strip.push_text(" ", Style::default());
        }
        frame.render_widget(Paragraph::new(strip.into_line()), row);
        y += 1;
    }

    // Inline text input row if active
    if let Some(input) = &state.input_mode
        && y < bottom
    {
        let (prompt, buf) = match input {
            InputMode::AddTarget(buf) => ("Add target: ", buf.as_str()),
            InputMode::AddPort(buf) => ("Add port:   ", buf.as_str()),
        };
        let line = Line::from(vec![
            Span::styled(prompt, Style::default().fg(theme.accent)),
            Span::styled(
                format!("{buf}█"),
                Style::default()
                    .fg(theme.fg)
                    .bg(theme.selected_bg)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  (Enter save · Esc cancel)",
                Style::default().fg(theme.dim),
            ),
        ]);
        frame.render_widget(Paragraph::new(line), Rect::new(inner.x, y, inner.width, 1));
        y += 1;
    }

    // Ports chips row
    if y < bottom {
        let row = Rect::new(inner.x, y, inner.width, 1);
        let mut strip = ClickStrip::new(row);
        strip.push_text("Ports:   ", Style::default().fg(theme.dim));
        let mut all_ports: Vec<u16> = PRESET_PORTS.to_vec();
        for &port in &snapshot.config.ports {
            if !all_ports.contains(&port) {
                all_ports.push(port);
            }
        }
        for port in all_ports {
            let active = snapshot.config.ports.contains(&port);
            let label = if active {
                format!("[✓ {port}]")
            } else {
                format!("[{port}]")
            };
            let style = if active {
                Style::default()
                    .fg(theme.accent)
                    .bg(theme.pill_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.dim)
            };
            strip.push_clickable(label, style, HitAction::SettingsTogglePort(port), hit_map);
            strip.push_text(" ", Style::default());
        }
        strip.push_clickable(
            "[+ Port]",
            Style::default().fg(theme.good).bg(theme.pill_bg),
            HitAction::SettingsStartAddPort,
            hit_map,
        );
        frame.render_widget(Paragraph::new(strip.into_line()), row);
        y += 1;
    }

    // Spacing line when room permits
    if y + 3 < bottom {
        y += 1;
    }

    // Toggles
    let toggles = [
        (
            "IPv6 Monitoring & Blocking",
            snapshot.config.enable_ipv6,
            HitAction::SettingsToggleIpv6,
        ),
        (
            "Subnet Quarantine (/24 & /48)",
            snapshot.config.subnet_quarantine,
            HitAction::SettingsToggleSubnet,
        ),
        (
            "Restart Chromium NetworkService",
            snapshot.config.restart_network_service,
            HitAction::SettingsToggleRestartNetSvc,
        ),
    ];

    for (label, enabled, action) in toggles {
        if y >= bottom {
            break;
        }
        let pill = if enabled { "[● ON]" } else { "[○ OFF]" };
        let pill_w = display_width(pill) as u16;
        let left_r = Rect::new(inner.x, y, inner.width.saturating_sub(pill_w + 1), 1);
        let right_r = Rect::new(inner.x + inner.width.saturating_sub(pill_w), y, pill_w, 1);

        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                label,
                Style::default().fg(theme.fg),
            ))),
            left_r,
        );
        let mut strip = ClickStrip::new(right_r);
        strip.push_clickable(
            pill,
            Style::default()
                .fg(if enabled { theme.good } else { theme.dim })
                .bg(if enabled { theme.pill_bg } else { theme.bg })
                .add_modifier(Modifier::BOLD),
            action,
            hit_map,
        );
        frame.render_widget(Paragraph::new(strip.into_line()), right_r);
        y += 1;
    }
}

fn render_settings_thresholds_section(
    frame: &mut Frame,
    area: Rect,
    snapshot: &EngineSnapshot,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
) {
    let block = bordered_block(
        " Probe Thresholds & Cooldown ".to_string(),
        theme.dim,
        theme.border,
    );
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let mut y = inner.y;
    let bottom = inner.y + inner.height;

    // Max Latency -25 / +25
    if y < bottom {
        render_stepper_row(
            frame,
            Rect::new(inner.x, y, inner.width, 1),
            "Max Latency",
            &format!("{:.0} ms", snapshot.config.max_latency_ms),
            "[-25]",
            "[+25]",
            HitAction::SettingsAdjustLatency(-25.0),
            HitAction::SettingsAdjustLatency(25.0),
            theme,
            hit_map,
        );
        y += 1;
    }

    // Max Jitter -10 / +10
    if y < bottom {
        render_stepper_row(
            frame,
            Rect::new(inner.x, y, inner.width, 1),
            "Max Jitter",
            &format!("{:.0} ms", snapshot.config.max_jitter_ms),
            "[-10]",
            "[+10]",
            HitAction::SettingsAdjustJitter(-10.0),
            HitAction::SettingsAdjustJitter(10.0),
            theme,
            hit_map,
        );
        y += 1;
    }

    // Cooldown pills: 15m / 30m / 60m / 120m
    if y < bottom {
        let row = Rect::new(inner.x, y, inner.width, 1);
        let mut strip = ClickStrip::new(row);
        strip.push_text("Cooldown: ", Style::default().fg(theme.fg));
        for &mins in COOLDOWN_PRESETS {
            let active = snapshot.config.cooldown_minutes == mins;
            let style = if active {
                Style::default()
                    .fg(theme.accent)
                    .bg(theme.pill_bg)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(theme.dim)
            };
            strip.push_clickable(
                format!("[{mins}m]"),
                style,
                HitAction::SettingsSetCooldown(mins),
                hit_map,
            );
            strip.push_text(" ", Style::default());
        }
        frame.render_widget(Paragraph::new(strip.into_line()), row);
        y += 1;
    }

    if y + 2 < bottom {
        y += 1;
    }

    if y < bottom {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "Foreground only · Session rules cleared on exit",
                Style::default().fg(theme.dim),
            )))
            .wrap(Wrap { trim: true }),
            Rect::new(inner.x, y, inner.width, bottom.saturating_sub(y)),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn render_stepper_row(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    value: &str,
    dec_label: &str,
    inc_label: &str,
    dec_action: HitAction,
    inc_action: HitAction,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
) {
    let controls_w =
        (display_width(dec_label) + 2 + display_width(value) + 2 + display_width(inc_label)) as u16;
    let controls_w = controls_w.min(area.width);
    let left_r = Rect::new(area.x, area.y, area.width.saturating_sub(controls_w + 1), 1);
    let right_r = Rect::new(
        area.x + area.width.saturating_sub(controls_w),
        area.y,
        controls_w,
        1,
    );

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            label,
            Style::default().fg(theme.fg),
        ))),
        left_r,
    );

    let mut strip = ClickStrip::new(right_r);
    strip.push_clickable(
        dec_label,
        Style::default().fg(theme.accent).bg(theme.pill_bg),
        dec_action,
        hit_map,
    );
    strip.push_text(
        format!("  {value}  "),
        Style::default().fg(theme.fg).add_modifier(Modifier::BOLD),
    );
    strip.push_clickable(
        inc_label,
        Style::default().fg(theme.accent).bg(theme.pill_bg),
        inc_action,
        hit_map,
    );
    frame.render_widget(Paragraph::new(strip.into_line()), right_r);
}

fn render_footer(
    frame: &mut Frame,
    area: Rect,
    state: &UiState,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
) {
    let toast_text = state
        .toast
        .as_ref()
        .map(|(msg, _)| msg.as_str())
        .unwrap_or("");
    let toast_w = if toast_text.is_empty() {
        0
    } else {
        (display_width(toast_text) as u16 + 1).min(area.width / 2)
    };
    let hint_w = area.width.saturating_sub(toast_w);
    let hint_rect = Rect::new(area.x, area.y, hint_w, 1);

    let mut strip = ClickStrip::new(hint_rect);
    if hint_w >= 80 {
        strip.push_text(
            "Click tabs/rows/buttons · Scroll · Tab Switch · Space Auto-block · ",
            Style::default().fg(theme.dim),
        );
    } else {
        strip.push_text(
            "Click · Scroll · Tab · Space Auto · ",
            Style::default().fg(theme.dim),
        );
    }
    strip.push_clickable(
        "? Help",
        Style::default().fg(theme.accent),
        HitAction::ToggleHelp,
        hit_map,
    );
    strip.push_text(" · q Quit", Style::default().fg(theme.dim));
    frame.render_widget(Paragraph::new(strip.into_line()), hint_rect);

    if toast_w > 0 {
        let toast_rect = Rect::new(area.x + hint_w, area.y, toast_w, 1);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                toast_text,
                Style::default()
                    .fg(theme.accent)
                    .add_modifier(Modifier::BOLD),
            ))),
            toast_rect,
        );
    }
}

fn render_help_modal(
    frame: &mut Frame,
    area: Rect,
    theme: &Theme,
    hit_map: &mut HitMap<HitAction>,
) {
    // Clicking anywhere outside the centered modal dismisses it.
    hit_map.push(area, HitAction::CloseModal);

    let modal_w = area.width.saturating_sub(6).clamp(44, 68).min(area.width);
    let modal_h = area.height.saturating_sub(4).clamp(13, 17).min(area.height);
    let modal_x = area.x + (area.width.saturating_sub(modal_w)) / 2;
    let modal_y = area.y + (area.height.saturating_sub(modal_h)) / 2;
    let modal_rect = Rect::new(modal_x, modal_y, modal_w, modal_h);

    hit_map.push(modal_rect, HitAction::ModalBody);

    frame.render_widget(Clear, modal_rect);
    let block = bordered_block(
        " routeopt Mouse & Keybindings ".to_string(),
        theme.accent,
        theme.accent,
    );
    let inner = block.inner(modal_rect);
    frame.render_widget(block, modal_rect);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let close_label = "[Esc Close]";
    let close_w = (display_width(close_label) as u16).min(inner.width);
    let close_rect = Rect::new(
        inner.x + inner.width.saturating_sub(close_w),
        inner.y,
        close_w,
        1,
    );
    let mut close_strip = ClickStrip::new(close_rect);
    close_strip.push_clickable(
        close_label,
        Style::default()
            .fg(theme.accent)
            .bg(theme.pill_bg)
            .add_modifier(Modifier::BOLD),
        HitAction::CloseModal,
        hit_map,
    );
    frame.render_widget(Paragraph::new(close_strip.into_line()), close_rect);

    let bindings = [
        (
            "Mouse Click",
            "Tabs, rows, column sort, filters, inspector & settings",
        ),
        ("Mouse Wheel", "Scroll active node, subnet, or event list"),
        ("1-4 / Tab", "Switch Monitor / Subnets / Events / Settings"),
        ("Up/Down, j/k", "Move selection in active list"),
        ("Space", "Toggle auto-blocking (ACTIVE / PAUSED)"),
        ("u / b / r", "Unblock / Block / Re-probe selected node"),
        ("c", "Clear all active session firewall rules"),
        ("6 / s", "Toggle IPv6 / Toggle subnet quarantine"),
        ("+/-", "Adjust max latency threshold (+/-25ms)"),
        ("a / p", "Add custom target / port on Settings tab"),
        ("Esc / ?", "Close modal or input (Esc never quits)"),
        ("q / Ctrl+C", "Quit cleanly and release all firewall rules"),
    ];

    let lines: Vec<Line> = bindings
        .iter()
        .map(|(k, desc)| {
            Line::from(vec![
                Span::styled(
                    format!("{k:<14}"),
                    Style::default()
                        .fg(theme.accent)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(*desc, Style::default().fg(theme.fg)),
            ])
        })
        .collect();

    if inner.height > 1 {
        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: true }),
            Rect::new(inner.x, inner.y + 1, inner.width, inner.height - 1),
        );
    }
}

fn bordered_block<'a>(
    title: String,
    title_color: ratatui::style::Color,
    border_color: ratatui::style::Color,
) -> Block<'a> {
    Block::default()
        .borders(Borders::ALL)
        .title(Span::styled(
            title,
            Style::default()
                .fg(title_color)
                .add_modifier(Modifier::BOLD),
        ))
        .border_style(Style::default().fg(border_color))
}

fn status_color(status: NodeStatus, theme: &Theme) -> ratatui::style::Color {
    match status {
        NodeStatus::Good => theme.good,
        NodeStatus::Normal => theme.warn,
        NodeStatus::Blocked => theme.bad,
        NodeStatus::Expired => theme.dim,
    }
}

fn status_rank(status: NodeStatus) -> u8 {
    match status {
        NodeStatus::Blocked => 0,
        NodeStatus::Normal => 1,
        NodeStatus::Good => 2,
        NodeStatus::Expired => 3,
    }
}

fn opt_f64_cmp(a: Option<f64>, b: Option<f64>) -> Ordering {
    let av = a.unwrap_or(f64::INFINITY);
    let bv = b.unwrap_or(f64::INFINITY);
    av.partial_cmp(&bv).unwrap_or(Ordering::Equal)
}

fn format_latency_bar(node: &NodeRecord, theme: &Theme) -> Line<'static> {
    let Some(metrics) = node.metrics else {
        return Line::from(Span::styled("-", Style::default().fg(theme.dim)));
    };
    let Some(ms) = metrics.median_ms else {
        return Line::from(Span::styled("✕ timeout", Style::default().fg(theme.bad)));
    };

    let ratio = (ms / LATENCY_BAR_MAX_MS).clamp(0.0, 1.0);
    let filled = ((ratio * LATENCY_BAR_CELLS as f64).round() as usize).clamp(1, LATENCY_BAR_CELLS);
    let bar = format!(
        "{}{}",
        "█".repeat(filled),
        "░".repeat(LATENCY_BAR_CELLS - filled)
    );
    Line::from(vec![
        Span::styled(bar, Style::default().fg(status_color(node.status, theme))),
        Span::styled(format!(" {ms:.1}ms"), Style::default().fg(theme.fg)),
    ])
}

fn format_event_line<'a>(ev: &'a EngineEvent, theme: &Theme) -> Line<'a> {
    let ts = ev.timestamp.format("%H:%M:%S").to_string();
    let (tag, level_color, msg_color) = match ev.level {
        EventLevel::Action => ("[ACTION]", theme.accent, theme.fg),
        EventLevel::Info => ("[INFO]  ", theme.dim, theme.fg),
        EventLevel::Warn => ("[WARN]  ", theme.warn, theme.warn),
        EventLevel::Error => ("[ERROR] ", theme.bad, theme.bad),
    };
    Line::from(vec![
        Span::styled(ts, Style::default().fg(theme.dim)),
        Span::raw(" "),
        Span::styled(
            tag,
            Style::default()
                .fg(level_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(ev.message.as_str(), Style::default().fg(msg_color)),
    ])
}

/// Formats a blocked node's remaining cooldown duration and block reason.
pub fn format_cooldown_reason(node: &NodeRecord, now: DateTime<Utc>) -> String {
    if node.status == NodeStatus::Blocked {
        let remaining = node
            .blocked_until
            .and_then(|until| (until - now).to_std().ok())
            .map(format_remaining);

        match (remaining, node.block_reason.as_deref()) {
            (Some(rem), Some(reason)) => format!("{rem} ({reason})"),
            (Some(rem), None) => rem,
            (None, Some(reason)) => reason.to_string(),
            (None, None) => "expiring".to_string(),
        }
    } else {
        node.block_reason.clone().unwrap_or_else(|| "-".to_string())
    }
}

fn format_subnet_detail(subnet: &SubnetRecord, now: DateTime<Utc>) -> String {
    if subnet.quarantined {
        let remaining = subnet
            .quarantined_until
            .and_then(|until| (until - now).to_std().ok())
            .map(format_remaining);
        match (remaining, subnet.reason.as_deref()) {
            (Some(rem), Some(reason)) => format!("{rem} ({reason})"),
            (Some(rem), None) => rem,
            (None, Some(reason)) => reason.to_string(),
            (None, None) => "quarantined".to_string(),
        }
    } else {
        subnet
            .reason
            .clone()
            .unwrap_or_else(|| format!("{} bad node(s)", subnet.bad_node_count))
    }
}

/// Formats a remaining cooldown duration as `XmYYs` or `Xs`.
pub fn format_remaining(duration: Duration) -> String {
    let total_secs = duration.as_secs();
    let mins = total_secs / 60;
    let secs = total_secs % 60;
    if mins > 0 {
        format!("{mins}m{secs:02}s")
    } else {
        format!("{secs}s")
    }
}

fn display_width(text: &str) -> usize {
    Span::raw(text).width()
}

/// Horizontal single-line builder that records exact clickable `Rect`s into a `HitMap`.
struct ClickStrip<'a> {
    spans: Vec<Span<'a>>,
    x: u16,
    y: u16,
    max_x: u16,
}

impl<'a> ClickStrip<'a> {
    fn new(area: Rect) -> Self {
        Self {
            spans: Vec::new(),
            x: area.x,
            y: area.y,
            max_x: area.x.saturating_add(area.width),
        }
    }

    fn push_text(&mut self, text: impl Into<String>, style: Style) {
        let s = text.into();
        let w = display_width(&s) as u16;
        self.x = self.x.saturating_add(w);
        self.spans.push(Span::styled(s, style));
    }

    fn push_clickable(
        &mut self,
        text: impl Into<String>,
        style: Style,
        action: HitAction,
        hit_map: &mut HitMap<HitAction>,
    ) {
        let s = text.into();
        let start_x = self.x;
        let w = display_width(&s) as u16;
        if start_x < self.max_x && w > 0 {
            let visible_w = w.min(self.max_x.saturating_sub(start_x));
            hit_map.push(Rect::new(start_x, self.y, visible_w, 1), action);
        }
        self.x = self.x.saturating_add(w);
        self.spans.push(Span::styled(s, style));
    }

    fn into_line(self) -> Line<'a> {
        Line::from(self.spans)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn click_strip_aligns_hit_regions_after_cjk_labels() {
        let mut hit_map = HitMap::default();
        let mut strip = ClickStrip::new(Rect::new(0, 3, 40, 1));

        // "[✓ 抖音 ×]" renders as 10 terminal cells (2 CJK chars x 2 cols + 6 narrow chars),
        // not 8 code points.
        strip.push_clickable(
            "[✓ 抖音 ×]",
            Style::default(),
            HitAction::SettingsToggleTarget("抖音".to_string()),
            &mut hit_map,
        );
        strip.push_text(" ", Style::default());
        strip.push_clickable(
            "[+ Add]",
            Style::default(),
            HitAction::SettingsStartAddTarget,
            &mut hit_map,
        );
        let _ = strip.into_line();

        assert_eq!(
            hit_map.hit_test(9, 3),
            Some(&HitAction::SettingsToggleTarget("抖音".to_string()))
        );
        assert_eq!(hit_map.hit_test(10, 3), None);
        assert_eq!(
            hit_map.hit_test(11, 3),
            Some(&HitAction::SettingsStartAddTarget)
        );
        assert_eq!(
            hit_map.hit_test(17, 3),
            Some(&HitAction::SettingsStartAddTarget)
        );
        assert_eq!(hit_map.hit_test(18, 3), None);
    }
}
