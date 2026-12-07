use std::time::{Duration, Instant};

use crossterm::event::{Event as CrosstermEvent, KeyCode, KeyEvent, KeyModifiers};
use futures_lite::future;
use helios_wit_rpc::inspector::helios::system::instances;
use helios_wit_rpc::inspector_snapshot::{self as inspect, MemoryPressure};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Bar, BarChart, BarGroup, Block, Borders, Cell, Gauge, Paragraph, Row, Table, Wrap,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use helios_ops::transport::ProtocolClient;

use crate::system;
use crate::tui::{self, TerminalError};

const LIVE_STATS_PERIOD_MS: u64 = 1_000;

/// The view's name, which every terminal fault it raises is reported
/// against.
const STATS_VIEW: &str = "stats view";

pub async fn run(client: &ProtocolClient) -> Result<(), TerminalError> {
    let mut session = tui::Session::open(false, STATS_VIEW)?;
    let events = tui::spawn_events();
    let mut app = App::new(LIVE_STATS_PERIOD_MS);

    app.refresh(client).await;

    loop {
        session
            .terminal()
            .draw(|frame| draw(frame, &app))
            .map_err(|source| TerminalError::Draw {
                view: STATS_VIEW,
                source,
            })?;
        match future::or(
            async { events.recv().await.ok().and_then(UiEvent::from_crossterm) },
            async {
                async_io::Timer::after(Duration::from_millis(100)).await;
                Some(UiEvent::Tick)
            },
        )
        .await
        {
            Some(UiEvent::Key(key)) => {
                let quit = matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)
                    || matches!(
                        key.code,
                        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL)
                    );
                if quit {
                    break;
                }
            }
            Some(UiEvent::Resize) => {}
            Some(UiEvent::Tick) => {
                if app.should_refresh() {
                    app.refresh(client).await;
                }
            }
            None => break,
        }
    }

    session.close()
}

struct App {
    period_ms: u64,
    sample: Option<inspect::KernelSnapshot>,
    instances: Vec<instances::Instance>,
    last_updated: Option<Instant>,
    status: String,
}

enum UiEvent {
    Key(KeyEvent),
    Resize,
    Tick,
}

impl UiEvent {
    fn from_crossterm(event: CrosstermEvent) -> Option<Self> {
        match event {
            CrosstermEvent::Key(key) => Some(Self::Key(key)),
            CrosstermEvent::Resize(_, _) => Some(Self::Resize),
            _ => None,
        }
    }
}

impl App {
    fn new(period_ms: u64) -> Self {
        Self {
            period_ms,
            sample: None,
            instances: Vec::new(),
            last_updated: None,
            status: "live stats view; press q to return to the shell".to_owned(),
        }
    }

    fn should_refresh(&self) -> bool {
        match self.last_updated {
            None => true,
            Some(last_updated) => last_updated.elapsed() >= Duration::from_millis(self.period_ms),
        }
    }

    async fn refresh(&mut self, client: &ProtocolClient) {
        match (
            system::fetch_kernel_snapshot(client).await,
            system::fetch_instances(client).await,
        ) {
            (Ok(sample), Ok(instances)) => {
                self.sample = Some(sample);
                self.instances = instances;
                self.last_updated = Some(Instant::now());
                self.status = "live stats view; press q to return to the shell".to_owned();
            }
            (Err(error), _) | (_, Err(error)) => {
                self.status = error.to_string();
            }
        }
    }
}

fn draw(frame: &mut ratatui::Frame<'_>, app: &App) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Min(14),
            Constraint::Length(1),
        ])
        .split(frame.area());

    match &app.sample {
        Some(sample) => {
            draw_summary(frame, layout[0], sample);
            draw_main_panels(frame, layout[1], sample, &app.instances);
        }
        None => draw_empty(frame, layout[0], layout[1], app),
    }

    draw_status(frame, layout[2], app);
}

fn draw_summary(frame: &mut ratatui::Frame<'_>, area: Rect, sample: &inspect::KernelSnapshot) {
    let cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
            Constraint::Percentage(25),
        ])
        .split(area);

    let memory = MemoryView::new(sample);
    render_card(
        frame,
        cards[0],
        "Uptime",
        &format_duration(sample.uptime),
        Some(&format_wall_clock(sample.wall_clock)),
        Color::Cyan,
    );
    let cores = &sample.processors;
    let cores_detail =
        (cores.online != cores.configured).then(|| format!("{} online", cores.online));
    render_card(
        frame,
        cards[1],
        "Cores",
        &cores.configured.to_string(),
        cores_detail.as_deref(),
        Color::Green,
    );
    render_card(
        frame,
        cards[2],
        "Busiest Core",
        &busiest_core_text(sample),
        Some(&peak_cpu_percent(sample)),
        cpu_color(peak_cpu_busy(sample)),
    );
    render_card(
        frame,
        cards[3],
        "Memory",
        &memory.available_label(),
        Some(&memory.card_detail()),
        memory.accent(sample.memory.pressure),
    );
}

fn draw_main_panels(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    sample: &inspect::KernelSnapshot,
    instances: &[instances::Instance],
) {
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(11), Constraint::Min(6)])
        .split(area);

    let panels = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(24),
            Constraint::Percentage(13),
            Constraint::Percentage(16),
            Constraint::Percentage(16),
            Constraint::Percentage(15),
            Constraint::Percentage(16),
        ])
        .split(sections[0]);

    draw_cpu_chart(frame, panels[0], sample);
    draw_memory_panel(frame, panels[1], sample);
    draw_block_panel(frame, panels[2], sample);
    draw_iommu_panel(frame, panels[3], sample);
    draw_host_share_panel(frame, panels[4], sample);
    draw_network_panel(frame, panels[5], sample);

    // A device the kernel handed to a user-mode driver belongs beside
    // the instances, because that is what one of those instances is
    // doing. Both halves answer the same question from opposite ends:
    // who is running, and what does it hold.
    let bottom = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(64), Constraint::Percentage(36)])
        .split(sections[1]);
    draw_instances_panel(frame, bottom[0], instances);
    // The things the kernel hands out share the column, because they
    // all answer "who holds this piece of hardware": the registers a
    // user-mode driver drives, the events a compositor reads, and the
    // stream a player writes.
    let held = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(34),
            Constraint::Percentage(33),
            Constraint::Percentage(33),
        ])
        .split(bottom[1]);
    draw_devices_panel(frame, held[0], sample);
    draw_input_panel(frame, held[1], sample);
    draw_audio_panel(frame, held[2], sample);
}

/// The input devices the kernel drains, and who is reading them.
fn draw_input_panel(frame: &mut ratatui::Frame<'_>, area: Rect, sample: &inspect::KernelSnapshot) {
    if sample.inputs.is_empty() {
        let empty = Paragraph::new(Text::from(vec![Line::from(Span::styled(
            "no input devices on this machine",
            Style::default().fg(Color::DarkGray),
        ))]))
        .block(
            Block::default()
                .title("Input devices")
                .borders(Borders::ALL),
        )
        .wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }
    let rows = sample.inputs.iter().map(|device| {
        let owner = if device.claimed { "held" } else { "free" };
        let style = if device.claimed {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        // A lost report is a reader that did not keep up, which is the
        // one number on this row that means something is wrong.
        let lost = if device.lost_reports == 0 {
            Style::default().fg(Color::DarkGray)
        } else {
            Style::default().fg(Color::Red)
        };
        Row::new(vec![
            Cell::from(device.name.clone()),
            Cell::from(owner).style(style),
            Cell::from(format!("{}", device.events_delivered)),
            Cell::from(format!("{}", device.lost_reports)).style(lost),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Min(12),
            Constraint::Length(5),
            Constraint::Length(9),
            Constraint::Length(5),
        ],
    )
    .header(
        Row::new(vec!["device", "owner", "events", "lost"]).style(Style::default().fg(Color::Cyan)),
    )
    .block(
        Block::default()
            .title("Input devices")
            .borders(Borders::ALL),
    );
    frame.render_widget(table, area);
}

/// The playback streams the kernel pumps, and who is playing them.
fn draw_audio_panel(frame: &mut ratatui::Frame<'_>, area: Rect, sample: &inspect::KernelSnapshot) {
    if sample.audio.is_empty() {
        let empty = Paragraph::new(Text::from(vec![Line::from(Span::styled(
            "no playback streams on this machine",
            Style::default().fg(Color::DarkGray),
        ))]))
        .block(
            Block::default()
                .title("Audio streams")
                .borders(Borders::ALL),
        )
        .wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }
    let rows = sample.audio.iter().map(|stream| {
        let owner = if stream.claimed { "held" } else { "free" };
        let style = if stream.claimed {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        // A climbing underrun or lost-feedback count is a player that
        // did not keep up — the rows' one number that means something
        // is wrong, the same reading the input panel gives `lost`.
        let trouble = |count: u64| {
            if count == 0 {
                Style::default().fg(Color::DarkGray)
            } else {
                Style::default().fg(Color::Red)
            }
        };
        Row::new(vec![
            Cell::from(format!("{}", stream.id)),
            Cell::from(owner).style(style),
            Cell::from(format_bytes(stream.played_bytes)),
            Cell::from(format!("{}", stream.xruns)).style(trouble(stream.xruns)),
            Cell::from(format!("{}", stream.lost_feedback)).style(trouble(stream.lost_feedback)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Min(9),
            Constraint::Length(5),
            Constraint::Length(5),
        ],
    )
    .header(
        Row::new(vec!["stream", "owner", "played", "xrun", "lost"])
            .style(Style::default().fg(Color::Cyan)),
    )
    .block(
        Block::default()
            .title("Audio streams")
            .borders(Borders::ALL),
    );
    frame.render_widget(table, area);
}

/// The hardware the kernel does not drive itself, and who holds it.
fn draw_devices_panel(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    sample: &inspect::KernelSnapshot,
) {
    let rows = sample.devices.iter().map(|device| {
        let owner = if device.claimed { "held" } else { "free" };
        let style = if device.claimed {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        Row::new(vec![
            Cell::from(device.name.clone()),
            Cell::from(owner).style(style),
            Cell::from(format_bytes(device.region_bytes)),
            Cell::from(format!("{}", device.interrupts)),
            Cell::from(format!(
                "{}/{}",
                device.interrupts_forwarded, device.masked_sources
            )),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Min(12),
            Constraint::Length(5),
            Constraint::Length(8),
            Constraint::Length(4),
            Constraint::Length(9),
        ],
    )
    .header(
        Row::new(vec!["device", "owner", "regs", "irq", "fwd/msk"])
            .style(Style::default().fg(Color::Cyan)),
    )
    .block(
        Block::default()
            .title("Granted devices")
            .borders(Borders::ALL),
    );
    if sample.devices.is_empty() {
        let empty = Paragraph::new(Text::from(vec![Line::from(Span::styled(
            "no grantable devices on this machine",
            Style::default().fg(Color::DarkGray),
        ))]))
        .block(
            Block::default()
                .title("Granted devices")
                .borders(Borders::ALL),
        )
        .wrap(Wrap { trim: true });
        frame.render_widget(empty, area);
        return;
    }
    frame.render_widget(table, area);
}

fn draw_empty(frame: &mut ratatui::Frame<'_>, top: Rect, body: Rect, app: &App) {
    let placeholder = Paragraph::new("waiting for first stats snapshot")
        .block(Block::default().title("Stats").borders(Borders::ALL))
        .wrap(Wrap { trim: true });
    frame.render_widget(placeholder, top);
    frame.render_widget(
        Paragraph::new(app.status.clone())
            .block(Block::default().title("Stats").borders(Borders::ALL))
            .wrap(Wrap { trim: true }),
        body,
    );
}

fn draw_status(frame: &mut ratatui::Frame<'_>, area: Rect, app: &App) {
    let status = Paragraph::new(Text::from(app.status.clone()))
        .style(Style::default().fg(Color::DarkGray))
        .wrap(Wrap { trim: true });
    frame.render_widget(status, area);
}

fn draw_instances_panel(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    instances: &[instances::Instance],
) {
    if instances.is_empty() {
        frame.render_widget(
            Paragraph::new("no live wasm instances reported")
                .block(Block::default().title("Instances").borders(Borders::ALL))
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }

    let rows = instances.iter().map(|instance| {
        Row::new([
            Cell::from(instance.id.to_string()),
            Cell::from(instance.name.clone()),
            Cell::from(format_duration(instance.started_at)),
            Cell::from(format_duration(instance.uptime)),
            Cell::from(format!("{:>5.1}%", f64::from(instance.cpu_busy) / 10.0)),
            Cell::from(format_bytes(instance.memory_bytes)),
            Cell::from(format_bytes(instance.storage_bytes)),
        ])
    });
    let header = Row::new([
        "id", "name", "started", "uptime", "cpu", "memory", "storage",
    ])
    .style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    )
    .bottom_margin(1);
    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Min(16),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Length(12),
            Constraint::Length(12),
        ],
    )
    .header(header)
    .block(Block::default().title("Instances").borders(Borders::ALL))
    .column_spacing(1);
    frame.render_widget(table, area);
}

fn draw_cpu_chart(frame: &mut ratatui::Frame<'_>, area: Rect, sample: &inspect::KernelSnapshot) {
    let bars: Vec<Bar<'_>> = sample
        .processors
        .utilization
        .iter()
        .map(|processor| {
            let label = Line::from(format!("cpu{}", processor.id));
            let style = Style::default().fg(cpu_color(processor.busy));
            Bar::default()
                .value(u64::from(processor.busy))
                .label(label)
                .text_value(format!("{:>5.1}%", f64::from(processor.busy) / 10.0))
                .style(style)
                .value_style(Style::default().add_modifier(Modifier::BOLD))
        })
        .collect();

    let chart = BarChart::default()
        .block(
            Block::default()
                .title("CPU Utilization")
                .borders(Borders::ALL),
        )
        .data(BarGroup::default().bars(&bars))
        .max(1_000)
        .direction(Direction::Horizontal)
        .bar_width(1)
        .bar_gap(0);

    frame.render_widget(chart, area);
}

fn draw_memory_panel(frame: &mut ratatui::Frame<'_>, area: Rect, sample: &inspect::KernelSnapshot) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(1),
        ])
        .split(area);

    let memory = MemoryView::new(sample);

    let used_gauge = Gauge::default()
        .block(Block::default().title("Used Memory").borders(Borders::ALL))
        .gauge_style(pressure_color(sample.memory.pressure))
        .ratio(memory.used_ratio())
        .use_unicode(true)
        .label(memory.used_label());
    frame.render_widget(used_gauge, layout[0]);

    let free_gauge = Gauge::default()
        .block(
            Block::default()
                .title("Available Memory")
                .borders(Borders::ALL),
        )
        .gauge_style(Color::Green)
        .ratio(memory.free_ratio())
        .use_unicode(true)
        .label(memory.available_label());
    frame.render_widget(free_gauge, layout[1]);

    let mut lines = vec![
        Line::from(vec![
            Span::styled("pressure ", Style::default().fg(Color::Cyan)),
            Span::styled(
                memory_pressure_label(sample.memory.pressure),
                Style::default().fg(pressure_color(sample.memory.pressure)),
            ),
        ]),
        Line::from(vec![
            Span::styled("used     ", Style::default().fg(Color::Cyan)),
            Span::raw(memory.used_detail()),
        ]),
        Line::from(vec![
            Span::styled("free     ", Style::default().fg(Color::Cyan)),
            Span::raw(memory.free_detail()),
        ]),
    ];
    lines.extend(node_lines(sample));
    lines.extend(balloon_lines(sample));
    lines.extend(swap_lines(sample));
    let details = Paragraph::new(Text::from(lines))
        .block(Block::default().title("Memory").borders(Borders::ALL))
        .wrap(Wrap { trim: true });
    frame.render_widget(details, layout[2]);
}

/// How the user pool is split across NUMA nodes, one line per node.
///
/// A machine with one node reports one record that repeats the gauges
/// above it, so nothing is drawn for it. The off-node count is the number
/// worth seeing: a node whose processors keep being served from another
/// node has run its own memory out.
fn node_lines(sample: &inspect::KernelSnapshot) -> Vec<Line<'static>> {
    if sample.memory.nodes.len() < 2 {
        return Vec::new();
    }
    sample
        .memory
        .nodes
        .iter()
        .map(|node| {
            Line::from(vec![
                Span::styled(
                    format!("node {:<4}", node.id),
                    Style::default().fg(Color::Cyan),
                ),
                Span::raw(format!(
                    "{} free of {}, {} off-node",
                    format_bytes(node.available_bytes),
                    format_bytes(node.total_bytes),
                    node.off_node_allocations
                )),
            ])
        })
        .collect()
}

/// What the host is holding through the memory balloon, on a machine
/// that has one.
///
/// A balloon that is following its target reads as one number; a
/// balloon that stopped short of what the host asked for is the case
/// worth seeing, so the target is shown alongside whenever the two
/// differ.
fn balloon_lines(sample: &inspect::KernelSnapshot) -> Vec<Line<'static>> {
    let Some(balloon) = &sample.balloon else {
        return Vec::new();
    };
    let held = if balloon.actual_bytes == balloon.target_bytes {
        format_bytes(balloon.actual_bytes)
    } else {
        format!(
            "{} of {} asked",
            format_bytes(balloon.actual_bytes),
            format_bytes(balloon.target_bytes)
        )
    };
    vec![Line::from(vec![
        Span::styled("balloon  ", Style::default().fg(Color::Cyan)),
        Span::raw(format!(
            "{held}, {} reported free",
            format_bytes(balloon.reported_bytes)
        )),
    ])]
}

/// What the kernel has swapped out, on a machine that has swap.
///
/// The number that matters when a guest feels slow is the mean fault
/// latency, so it is shown next to how much is out rather than in a
/// panel of its own.
fn swap_lines(sample: &inspect::KernelSnapshot) -> Vec<Line<'static>> {
    let Some(swap) = &sample.swap else {
        return Vec::new();
    };
    let latency = if swap.faults_served == 0 {
        String::from("no faults yet")
    } else {
        format!(
            "{} faults (zero {}, store {}, disk {}), {} mean",
            swap.faults_served,
            swap.faults_zero.count,
            swap.faults_store.count,
            swap.faults_disk.count,
            format_duration_nanos(swap.mean_fault_latency)
        )
    };
    let store_bytes = swap.store_frames.saturating_mul(4096);
    let tier_summary = match &swap.disk {
        Some(disk) => format!(
            "zpool {} ({} pg) + zero {} pg + {} / {} on {}",
            format_bytes(store_bytes),
            swap.store_pages,
            swap.zero_pages,
            format_bytes(disk.stored_bytes),
            format_bytes(disk.capacity_bytes),
            disk.backend,
        ),
        None => format!(
            "zpool {} / {} ({} pg) + zero {} pg (RAM only)",
            format_bytes(store_bytes),
            format_bytes(swap.store_limit_bytes),
            swap.store_pages,
            swap.zero_pages,
        ),
    };
    vec![Line::from(vec![
        Span::styled("swap     ", Style::default().fg(Color::Cyan)),
        Span::raw(format!("{tier_summary}, {latency}")),
    ])]
}

/// The block device the kernel identified at boot, or the fact that it
/// has none.
fn draw_block_panel(frame: &mut ratatui::Frame<'_>, area: Rect, sample: &inspect::KernelSnapshot) {
    let lines = match &sample.block {
        Some(block) => {
            let mut features = Vec::new();
            if block.flush {
                features.push("flush");
            }
            if block.discard {
                features.push("discard");
            }
            if block.write_zeroes {
                features.push("write-zeroes");
            }
            if features.is_empty() {
                features.push("none");
            }
            vec![
                block_line("capacity", format_bytes(block.capacity_bytes)),
                block_line(
                    "block",
                    format!(
                        "{} logical / {} physical",
                        format_bytes(u64::from(block.block_bytes)),
                        format_bytes(u64::from(block.physical_block_bytes))
                    ),
                ),
                block_line(
                    "queues",
                    format!("{} x {} deep", block.queues, block.queue_depth),
                ),
                block_line("offloads", features.join(" ")),
                block_line(
                    "requests",
                    format!(
                        "{} read  {} write  {} flush  {} discard  {} zero",
                        block.reads,
                        block.writes,
                        block.flushes,
                        block.discards,
                        block.write_zeroes_requests
                    ),
                ),
            ]
        }
        None => vec![Line::from(Span::styled(
            "no block device",
            Style::default().fg(Color::DarkGray),
        ))],
    };

    let panel = Paragraph::new(Text::from(lines))
        .block(Block::default().title("Disk").borders(Borders::ALL))
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

/// How well the in-kernel 9p client's caches are keeping the guest from
/// re-walking the host share, or the fact that there is no share.
fn draw_host_share_panel(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    sample: &inspect::KernelSnapshot,
) {
    let lines = match &sample.host_share {
        Some(cache) => {
            let hits =
                cache.attribute_hits + cache.negative_hits + cache.directory_hits + cache.fid_hits;
            let misses = cache.attribute_misses + cache.directory_misses + cache.fid_misses;
            let lookups = hits + misses;
            vec![
                block_line(
                    "hit rate",
                    match lookups {
                        0 => "no lookups yet".to_owned(),
                        _ => format!(
                            "{:.1}%  ({hits}/{lookups})",
                            (hits as f64 * 100.0) / lookups as f64
                        ),
                    },
                ),
                block_line(
                    "attrs",
                    format!(
                        "{} hit  {} miss  {} negative",
                        cache.attribute_hits, cache.attribute_misses, cache.negative_hits
                    ),
                ),
                block_line(
                    "dirs",
                    format!(
                        "{} hit  {} miss",
                        cache.directory_hits, cache.directory_misses
                    ),
                ),
                block_line(
                    "fids",
                    format!("{} hit  {} miss", cache.fid_hits, cache.fid_misses),
                ),
                block_line(
                    "dropped",
                    format!(
                        "{} evicted  {} invalidated",
                        cache.evictions, cache.invalidations
                    ),
                ),
            ]
        }
        None => vec![Line::from(Span::styled(
            "no 9p host share",
            Style::default().fg(Color::DarkGray),
        ))],
    };

    let panel = Paragraph::new(Text::from(lines))
        .block(Block::default().title("Host share").borders(Borders::ALL))
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

/// What the platform's translation unit confines, or the fact that the
/// machine has none and its devices reach all of memory.
fn draw_iommu_panel(frame: &mut ratatui::Frame<'_>, area: Rect, sample: &inspect::KernelSnapshot) {
    let lines = match &sample.iommu {
        Some(iommu) => {
            let mut lines = vec![
                block_line("granule", format_bytes(iommu.granule_bytes)),
                block_line(
                    "bypass",
                    match iommu.global_bypass {
                        true => "unattached endpoints pass through".to_owned(),
                        false => "off".to_owned(),
                    },
                ),
                block_line("faults", iommu.faults.to_string()),
            ];
            lines.extend(iommu.endpoints.iter().map(|endpoint| {
                Line::from(vec![
                    Span::styled(
                        format!("{:<9}", format!("{:#06x}", endpoint.endpoint)),
                        Style::default().fg(Color::Cyan),
                    ),
                    Span::raw(format!(
                        "domain {}  {}",
                        endpoint.domain,
                        format_bytes(endpoint.mapped_bytes)
                    )),
                ])
            }));
            lines
        }
        None => vec![Line::from(Span::styled(
            "devices reach all of memory",
            Style::default().fg(Color::DarkGray),
        ))],
    };

    let panel = Paragraph::new(Text::from(lines))
        .block(Block::default().title("IOMMU").borders(Borders::ALL))
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

/// Whether the interface's work is actually spread across processors.
///
/// One line per shard, which is one per processor. A device that steers
/// by flow hash raises each queue pair's interrupt on the processor that
/// drains it, so the frame and interrupt counts spread down the column;
/// a device that cannot steer leaves everything on shard 0, which is
/// what the summary line names.
fn draw_network_panel(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    sample: &inspect::KernelSnapshot,
) {
    let lines = match &sample.network {
        Some(network) if !network.queues.is_empty() => {
            let rx: u64 = network.queues.iter().map(|queue| queue.rx_frames).sum();
            let interrupts: u64 = network.queues.iter().map(|queue| queue.interrupts).sum();
            let busiest = network
                .queues
                .iter()
                .max_by_key(|queue| queue.rx_frames)
                .map_or(0, |queue| queue.rx_frames);
            let mut lines = vec![block_line(
                "spread",
                match rx {
                    0 => "no frames yet".to_owned(),
                    _ => format!(
                        "{:.0}% on the busiest of {} shards",
                        (busiest as f64 * 100.0) / rx as f64,
                        network.queues.len()
                    ),
                },
            )];
            if interrupts == 0 {
                lines.push(block_line("irqs", "one shared line".to_owned()));
            }
            // A shard holding connections that advertise no window is a
            // receiver that has stopped taking data, and one holding a
            // backpressured socket count with no sockets left to relieve
            // it will never take data again (#143). Both are worth a
            // line of their own rather than a column to squint at.
            let stalled: Vec<String> = network
                .queues
                .iter()
                .filter(|queue| {
                    (queue.tcp_sockets != 0 && queue.tcp_receive_window_bytes == 0)
                        || (queue.tcp_sockets == 0 && queue.tcp_receive_backpressured_sockets != 0)
                })
                .map(|queue| format!("cpu{}", queue.id))
                .collect();
            if !stalled.is_empty() {
                lines.push(block_line(
                    "shut",
                    format!("{} advertising no receive window", stalled.join(" ")),
                ));
            }
            lines.extend(network.queues.iter().flat_map(|queue| {
                [
                    Line::from(vec![
                        Span::styled(
                            format!("cpu{:<6}", queue.id),
                            Style::default().fg(Color::Cyan),
                        ),
                        Span::raw(format!(
                            "{} rx  {} tx  {} irq  {} refused  {} dev-refused",
                            queue.rx_frames,
                            queue.tx_frames,
                            queue.interrupts,
                            queue.rx_refused_frames,
                            queue.rx_device_refusals
                        )),
                    ]),
                    Line::from(vec![
                        Span::raw("       "),
                        Span::styled(
                            format!(
                                "{} sock  {} orphan (fw1 {} fw2 {} closing {} last-ack {} tw {} other {} rexmit-armed {})  {}B orphan-queued  {} shut  {}B win  {} ack  {} winupd  {} rexmit",
                                queue.tcp_sockets,
                                queue.tcp_orphan_sockets,
                                queue.tcp_orphan_fin_wait_1,
                                queue.tcp_orphan_fin_wait_2,
                                queue.tcp_orphan_closing,
                                queue.tcp_orphan_last_ack,
                                queue.tcp_orphan_time_wait,
                                queue.tcp_orphan_other_state,
                                queue.tcp_orphan_retransmit_armed,
                                queue.tcp_orphan_send_queued_bytes,
                                queue.tcp_receive_backpressured_sockets,
                                queue.tcp_receive_window_bytes,
                                queue.tcp_acks_sent,
                                queue.tcp_window_updates_sent,
                                queue.tcp_retransmits_sent
                            ),
                            Style::default().fg(Color::DarkGray),
                        ),
                    ]),
                ]
            }));
            lines
        }
        Some(_) | None => vec![Line::from(Span::styled(
            "no network device",
            Style::default().fg(Color::DarkGray),
        ))],
    };

    let panel = Paragraph::new(Text::from(lines))
        .block(Block::default().title("Network").borders(Borders::ALL))
        .wrap(Wrap { trim: true });
    frame.render_widget(panel, area);
}

fn block_line(label: &'static str, value: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label:<9}"), Style::default().fg(Color::Cyan)),
        Span::raw(value),
    ])
}

fn render_card(
    frame: &mut ratatui::Frame<'_>,
    area: Rect,
    title: &str,
    value: &str,
    detail: Option<&str>,
    accent: Color,
) {
    let mut lines = vec![Line::from(Span::styled(
        value.to_owned(),
        Style::default().fg(accent).add_modifier(Modifier::BOLD),
    ))];
    if let Some(detail) = detail {
        lines.push(Line::from(detail.to_owned()));
    }

    let card = Paragraph::new(Text::from(lines))
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(accent)),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(card, area);
}

struct MemoryView {
    total_bytes: Option<u64>,
    available_bytes: u64,
}

impl MemoryView {
    fn new(sample: &inspect::KernelSnapshot) -> Self {
        let total_bytes = (sample.memory.total_bytes != 0).then_some(sample.memory.total_bytes);
        let available_bytes = total_bytes
            .map(|total| sample.memory.available_bytes.min(total))
            .unwrap_or(0);

        Self {
            total_bytes,
            available_bytes,
        }
    }

    fn used_bytes(&self) -> Option<u64> {
        self.total_bytes
            .map(|total_bytes| total_bytes.saturating_sub(self.available_bytes))
    }

    fn used_ratio(&self) -> f64 {
        match (self.used_bytes(), self.total_bytes) {
            (Some(used_bytes), Some(total_bytes)) if total_bytes != 0 => {
                used_bytes as f64 / total_bytes as f64
            }
            _ => 0.0,
        }
    }

    fn free_ratio(&self) -> f64 {
        match self.total_bytes {
            Some(total_bytes) if total_bytes != 0 => {
                self.available_bytes as f64 / total_bytes as f64
            }
            _ => 0.0,
        }
    }

    fn card_detail(&self) -> String {
        match self.total_bytes {
            Some(total_bytes) => format!("{} total", format_bytes(total_bytes)),
            None => "stats unavailable".to_owned(),
        }
    }

    fn accent(&self, pressure: MemoryPressure) -> Color {
        match self.total_bytes {
            Some(_) => pressure_color(pressure),
            None => Color::DarkGray,
        }
    }

    fn used_label(&self) -> String {
        match (self.used_bytes(), self.total_bytes) {
            (Some(used_bytes), Some(total_bytes)) => {
                format!(
                    "{} / {}",
                    format_bytes(used_bytes),
                    format_bytes(total_bytes)
                )
            }
            _ => "unreported".to_owned(),
        }
    }

    fn available_label(&self) -> String {
        match self.available_bytes() {
            Some(available_bytes) => format!("{} free", format_bytes(available_bytes)),
            None => "unreported".to_owned(),
        }
    }

    fn used_detail(&self) -> String {
        self.used_bytes()
            .map(format_bytes)
            .unwrap_or_else(|| "unreported".to_owned())
    }

    fn free_detail(&self) -> String {
        self.available_bytes()
            .map(format_bytes)
            .unwrap_or_else(|| "unreported".to_owned())
    }

    fn available_bytes(&self) -> Option<u64> {
        self.total_bytes.map(|_| self.available_bytes)
    }
}

/// Renders the kernel's wall clock, which a machine whose kernel found
/// no real-time clock leaves at the epoch.
fn format_wall_clock(unix_nanos: u64) -> String {
    if unix_nanos == 0 {
        return "clock unseeded".to_owned();
    }

    let unseeded = || format!("unix {unix_nanos}ns");
    let Ok(instant) = OffsetDateTime::from_unix_timestamp_nanos(i128::from(unix_nanos)) else {
        return unseeded();
    };
    // Seconds are as fine as a boot-seeded clock is meaningful.
    let Ok(instant) = instant.replace_nanosecond(0) else {
        return unseeded();
    };
    instant.format(&Rfc3339).unwrap_or_else(|_| unseeded())
}

fn format_duration(nanos: u64) -> String {
    let seconds = nanos / 1_000_000_000;
    let hours = seconds / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let seconds = seconds % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}")
}

/// A duration in the unit a reader can act on: sub-millisecond waits in
/// microseconds, anything longer in milliseconds.
pub(crate) fn format_duration_nanos(nanos: u64) -> String {
    if nanos < 1_000_000 {
        format!("{:.1}us", nanos as f64 / 1_000.0)
    } else {
        format!("{:.1}ms", nanos as f64 / 1_000_000.0)
    }
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn peak_cpu_busy(sample: &inspect::KernelSnapshot) -> u16 {
    sample
        .processors
        .utilization
        .iter()
        .map(|processor| processor.busy)
        .max()
        .unwrap_or(0)
}

fn peak_cpu_percent(sample: &inspect::KernelSnapshot) -> String {
    format!("{:.1}%", f64::from(peak_cpu_busy(sample)) / 10.0)
}

fn busiest_core_text(sample: &inspect::KernelSnapshot) -> String {
    sample
        .processors
        .utilization
        .iter()
        .max_by_key(|processor| processor.busy)
        .map(|processor| format!("cpu{}", processor.id))
        .unwrap_or_else(|| "n/a".to_owned())
}

fn cpu_color(busy: u16) -> Color {
    match busy {
        0..=249 => Color::Green,
        250..=599 => Color::Yellow,
        600..=849 => Color::LightRed,
        _ => Color::Red,
    }
}

fn pressure_color(pressure: MemoryPressure) -> Color {
    match pressure {
        MemoryPressure::Nominal => Color::Green,
        MemoryPressure::Elevated => Color::Yellow,
        MemoryPressure::High => Color::LightRed,
        MemoryPressure::Critical => Color::Red,
    }
}

fn memory_pressure_label(pressure: MemoryPressure) -> &'static str {
    match pressure {
        MemoryPressure::Nominal => "nominal",
        MemoryPressure::Elevated => "elevated",
        MemoryPressure::High => "high",
        MemoryPressure::Critical => "critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(nodes: Vec<inspect::MemoryNode>) -> inspect::KernelSnapshot {
        inspect::KernelSnapshot {
            timestamp: 0,
            uptime: 0,
            wall_clock: 0,
            processors: inspect::Processors {
                configured: 0,
                online: 0,
                utilization: Vec::new(),
                guest_isa_level: String::new(),
                guest_isa_extras: Vec::new(),
            },
            memory: inspect::Memory {
                total_bytes: 0,
                available_bytes: 0,
                pressure: MemoryPressure::Nominal,
                nodes,
            },
            block: None,
            iommu: None,
            balloon: None,
            swap: None,
            host_share: None,
            network: None,
            devices: Vec::new(),
            inputs: Vec::new(),
            audio: Vec::new(),
            containers: Vec::new(),
            hv_vms: Vec::new(),
        }
    }

    fn node(id: u32, total_bytes: u64, available_bytes: u64, off: u64) -> inspect::MemoryNode {
        inspect::MemoryNode {
            id,
            total_bytes,
            available_bytes,
            off_node_allocations: off,
        }
    }

    fn text(line: &Line<'_>) -> String {
        line.spans
            .iter()
            .map(|span| span.content.as_ref())
            .collect()
    }

    #[test]
    fn a_single_node_draws_no_node_lines() {
        assert!(node_lines(&sample(vec![node(0, 1 << 30, 1 << 29, 0)])).is_empty());
        assert!(node_lines(&sample(Vec::new())).is_empty());
    }

    #[test]
    fn each_node_gets_a_line_with_its_own_numbers() {
        let lines = node_lines(&sample(vec![
            node(0, 1 << 30, 1 << 29, 0),
            node(1, 2 << 30, 1 << 20, 12),
        ]));
        let lines: Vec<_> = lines.iter().map(text).collect();
        assert_eq!(
            lines,
            [
                "node 0   512.0 MiB free of 1.0 GiB, 0 off-node",
                "node 1   1.0 MiB free of 2.0 GiB, 12 off-node",
            ]
        );
    }
}
