use async_signal::{Signal, Signals};
use futures_lite::{StreamExt as _, future};
use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::Write as _;
use std::time::Duration;

use helios_wit_rpc::inspector::helios::system::{filters, inspect, instances, tracing};
use helios_wit_rpc::inspector_snapshot::KernelSnapshot;
use nu_ansi_term::{Color, Style as AnsiStyle};

use crate::TracingCommand;
use crate::remote::{self, RemoteError};
use crate::serial::RpcClient;

const LIVE_TRACING_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Why the inspector could not read or render what the guest reports.
///
/// The fetches and the rendering are separate variants because they fail
/// for unrelated reasons: a fetch fails at the guest, and a render fails
/// at this process's own formatter, which is a defect here rather than
/// there.
#[derive(Debug, thiserror::Error)]
pub enum SystemError {
    #[error("failed to fetch {what}: {source}")]
    Fetch {
        /// What was being read, spelled the way the message reads it.
        what: &'static str,
        #[source]
        source: RemoteError,
    },
    #[error("unknown tracing level {level}")]
    UnknownLevel { level: String },
    #[error("no live instance is named {name}")]
    NoInstanceNamed { name: String },
    #[error("the guest refused to stop instance {id}: {reason}")]
    KillRefused { id: u64, reason: &'static str },
    #[error("the guest refused to enable the tracing target {target}: {detail}")]
    TargetRefused { target: String, detail: String },
    #[error("the guest refused the filter for {what}: {error:?}")]
    FilterRefused {
        /// What was being read, spelled the way the message reads it.
        what: &'static str,
        error: filters::FilterError,
    },
    #[error("failed to render a guest tracing event: {source}")]
    Render {
        #[from]
        source: core::fmt::Error,
    },
    #[error("failed to listen for SIGINT and SIGTERM: {source}")]
    Signals {
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write the guest tracing stream: {source}")]
    Write {
        #[source]
        source: std::io::Error,
    },
}

impl SystemError {
    /// The guest's panic report when a fetch failed because the guest
    /// kernel died.
    pub fn guest_panic(&self) -> Option<&str> {
        match self {
            Self::Fetch { source, .. } => source.guest_panic(),
            Self::UnknownLevel { .. }
            | Self::NoInstanceNamed { .. }
            | Self::KillRefused { .. }
            | Self::TargetRefused { .. }
            | Self::FilterRefused { .. }
            | Self::Render { .. }
            | Self::Signals { .. }
            | Self::Write { .. } => None,
        }
    }
}

pub struct TracingConfig {
    pub limit: u32,
    pub min_level: Option<tracing::Level>,
    pub target_prefixes: Vec<String>,
}

impl TracingConfig {
    pub fn new() -> Self {
        Self {
            limit: 64,
            min_level: Some(tracing::Level::Info),
            target_prefixes: Vec::new(),
        }
    }

    pub fn filter(&self) -> tracing::Filter {
        tracing::Filter {
            min_level: self.min_level,
            target_prefixes: self.target_prefixes.clone(),
        }
    }
}

pub async fn fetch_inspect(
    client: &helios_ops::transport::ProtocolClient,
    prefixes: &[&str],
    limit: u32,
) -> Result<inspect::SnapshotResult, SystemError> {
    let query = inspect::Query {
        prefixes: prefixes.iter().map(|prefix| (*prefix).to_owned()).collect(),
    };
    remote::call(
        inspect::RpcClient::new(client.clone()).snapshot(query, limit),
        "remote inspect snapshot",
    )
    .await
    .map_err(|source| SystemError::Fetch {
        what: "remote inspect snapshot",
        source,
    })?
    .map_err(|error| SystemError::FilterRefused {
        what: "remote inspect snapshot",
        error,
    })
}

pub async fn fetch_kernel_snapshot(
    client: &helios_ops::transport::ProtocolClient,
) -> Result<KernelSnapshot, SystemError> {
    fetch_kernel_snapshot_prefixes(client, &["/kernel/"], 0).await
}

pub async fn fetch_kernel_snapshot_prefixes(
    client: &helios_ops::transport::ProtocolClient,
    prefixes: &[&str],
    limit: u32,
) -> Result<KernelSnapshot, SystemError> {
    let raw = fetch_inspect(client, prefixes, limit).await?;
    Ok(KernelSnapshot::from_snapshot(&raw))
}

pub async fn fetch_instances(
    client: &helios_ops::transport::ProtocolClient,
) -> Result<Vec<instances::Instance>, SystemError> {
    remote::call(
        instances::RpcClient::new(client.clone()).snapshot(),
        "remote instances snapshot",
    )
    .await
    .map_err(|source| SystemError::Fetch {
        what: "remote instances snapshot",
        source,
    })
}

/// Prints the live instances, and stops one when asked to.
///
/// The listing is printed whichever way the call goes, because what an
/// operator wants to see after asking for a kill is the registry the
/// kill was aimed at.
pub async fn run_instances(
    client: &RpcClient,
    kill_id: Option<u64>,
    kill_name: Option<&str>,
) -> Result<(), SystemError> {
    let live = fetch_instances(client).await?;
    let target = match (kill_id, kill_name) {
        (Some(id), _) => Some(id),
        (None, Some(name)) => Some(named_instance(&live, name)?),
        (None, None) => None,
    };
    let theme = crate::diagnostics::CliTheme::stdout();
    let mut out = std::io::stdout();
    if live.is_empty() {
        writeln!(out, "{}", theme.dim("no running instances"))
            .map_err(|source| SystemError::Write { source })?;
    } else {
        writeln!(
            out,
            "{}",
            theme.dim(format!(
                "{:>6}  {:<24} {:>11}  {:>14}  {:>18}  {:>8}",
                "ID", "NAME", "UPTIME", "MEMORY", "STORAGE", "CPU"
            ))
        )
        .map_err(|source| SystemError::Write { source })?;
        for instance in &live {
            writeln!(
                out,
                "{:>6}  {} up {:>8} ms  {:>9} KiB mem  {:>9} KiB storage  {:>4}‰ cpu",
                instance.id,
                theme.bold(format!("{:<24}", instance.name)),
                instance.uptime / 1_000_000,
                instance.memory_bytes / 1024,
                instance.storage_bytes / 1024,
                instance.cpu_busy,
            )
            .map_err(|source| SystemError::Write { source })?;
        }
    }
    let Some(id) = target else {
        return Ok(());
    };
    kill(client, id).await?;
    writeln!(out, "{} killed instance {id}", theme.check())
        .map_err(|source| SystemError::Write { source })?;
    Ok(())
}

/// The identifier the instance registered under `name` holds.
fn named_instance(live: &[instances::Instance], name: &str) -> Result<u64, SystemError> {
    live.iter()
        .find(|instance| instance.name == name)
        .map(|instance| instance.id)
        .ok_or_else(|| SystemError::NoInstanceNamed {
            name: name.to_owned(),
        })
}

/// Stops the instance registered under `name`, and reports which one it
/// was.
///
/// The kill is a flag the instance observes at its next yield point, so
/// this returns when the guest has been told, not when the instance is
/// gone. What proves it went is what happens next: the instance leaving a
/// later snapshot, or its supervisor's own line on the way back up.
pub async fn kill_named_instance(client: &RpcClient, name: &str) -> Result<u64, SystemError> {
    let id = named_instance(&fetch_instances(client).await?, name)?;
    kill(client, id).await?;
    Ok(id)
}

async fn kill(client: &RpcClient, id: u64) -> Result<(), SystemError> {
    let answer = remote::call(
        instances::RpcClient::new(client.peer()).kill(id),
        "remote instance kill",
    )
    .await
    .map_err(|source| SystemError::Fetch {
        what: "remote instance kill",
        source,
    })?;
    match answer {
        Ok(()) => Ok(()),
        Err(instances::KillError::NoSuchInstance) => Err(SystemError::KillRefused {
            id,
            reason: "no live instance carries that identifier",
        }),
        Err(instances::KillError::AlreadyStopping) => Err(SystemError::KillRefused {
            id,
            reason: "it is already stopping",
        }),
        Err(instances::KillError::Denied) => Err(SystemError::KillRefused {
            id,
            reason: "the session does not hold instance-control over that instance",
        }),
    }
}

pub async fn fetch_tracing(
    client: &mut RpcClient,
    config: &TracingConfig,
) -> Result<Vec<tracing::Event>, SystemError> {
    remote::call(
        tracing::RpcClient::new(client.peer()).recent(config.filter(), config.limit),
        "remote tracing events",
    )
    .await
    .map_err(|source| SystemError::Fetch {
        what: "remote tracing events",
        source,
    })?
    .map_err(|error| SystemError::FilterRefused {
        what: "remote tracing events",
        error,
    })
}

pub async fn fetch_tracing_after(
    client: &RpcClient,
    config: &TracingConfig,
    after: Option<u64>,
) -> Result<tracing::CursorPage, SystemError> {
    remote::call(
        tracing::RpcClient::new(client.peer()).after(config.filter(), after, config.limit),
        "remote tracing events",
    )
    .await
    .map_err(|source| SystemError::Fetch {
        what: "remote tracing events",
        source,
    })?
    .map_err(|error| SystemError::FilterRefused {
        what: "remote tracing events",
        error,
    })
}

pub async fn run_tracing(
    mut client: RpcClient,
    command: &TracingCommand,
) -> Result<(), SystemError> {
    enable_tracing_targets(&client, &command.enable_target).await?;
    let config = tracing_config(
        command.limit,
        command.min_level.as_deref(),
        command.target_prefix.clone(),
    )?;
    stream_tracing(&mut client, &config).await
}

/// Turns each kernel diagnostic target in `targets` on for the rest of
/// the boot. The guest refuses a name no kernel module registered, and
/// that refusal is the error — a session that asked for a target it
/// misspelled fails here rather than streaming an empty log.
pub async fn enable_tracing_targets(
    client: &RpcClient,
    targets: &[String],
) -> Result<(), SystemError> {
    for target in targets {
        let refused = remote::call(
            tracing::RpcClient::new(client.peer()).set_target_enabled(target.clone(), true),
            "remote tracing target enablement",
        )
        .await
        .map_err(|source| SystemError::Fetch {
            what: "tracing target enablement",
            source,
        })?;
        refused.map_err(|error| SystemError::TargetRefused {
            target: target.clone(),
            detail: match error {
                tracing::TargetError::UnknownTarget(name) => name,
                tracing::TargetError::Denied => {
                    "the session does not hold the right to observe the machine".to_owned()
                }
            },
        })?;
    }
    Ok(())
}

pub fn tracing_config(
    limit: u32,
    min_level: Option<&str>,
    target_prefixes: Vec<String>,
) -> Result<TracingConfig, SystemError> {
    let mut config = TracingConfig::new();
    config.limit = limit;
    config.min_level = match min_level {
        Some(level) => parse_level(level)?,
        None => config.min_level,
    };
    config.target_prefixes = target_prefixes;
    Ok(config)
}

pub fn parse_level(value: &str) -> Result<Option<tracing::Level>, SystemError> {
    use tracing::Level;

    let level = match value {
        "none" => return Ok(None),
        "error" => Level::Error,
        "warn" => Level::Warn,
        "info" => Level::Info,
        "debug" => Level::Debug,
        "trace" => Level::Trace,
        _ => {
            return Err(SystemError::UnknownLevel {
                level: value.to_owned(),
            });
        }
    };
    Ok(Some(level))
}

pub async fn stream_tracing(
    client: &mut RpcClient,
    config: &TracingConfig,
) -> Result<(), SystemError> {
    let mut stdout = std::io::stdout().lock();
    let mut emitted = EmittedEvents::new(config.limit);
    let mut signals =
        Signals::new([Signal::Int]).map_err(|source| SystemError::Signals { source })?;

    loop {
        let events = fetch_tracing(client, config).await?;
        for event in events {
            let key = tracing_event_key(&event)?;
            let line = render_tracing_event(&event)?;
            if emitted.insert(key) {
                write_line(&mut stdout, line.as_bytes())?;
                write_line(&mut stdout, b"\n")?;
            }
        }
        stdout
            .flush()
            .map_err(|source| SystemError::Write { source })?;
        if wait_for_tracing_tick_or_interrupt(&mut signals)
            .await
            .map_err(|source| SystemError::Signals { source })?
        {
            write_line(&mut stdout, b"interrupted\n")?;
            stdout
                .flush()
                .map_err(|source| SystemError::Write { source })?;
            return Ok(());
        }
    }
}

fn write_line(sink: &mut impl std::io::Write, bytes: &[u8]) -> Result<(), SystemError> {
    sink.write_all(bytes)
        .map_err(|source| SystemError::Write { source })
}

async fn wait_for_tracing_tick_or_interrupt(signals: &mut Signals) -> std::io::Result<bool> {
    future::or(
        async {
            async_io::Timer::after(LIVE_TRACING_POLL_INTERVAL).await;
            Ok(false)
        },
        async {
            match signals.next().await {
                Some(Ok(Signal::Int)) => Ok(true),
                Some(Ok(signal)) => {
                    panic!("unexpected signal while waiting for tracing cancellation: {signal:?}")
                }
                Some(Err(error)) => Err(error),
                None => panic!("signal stream ended while waiting for tracing cancellation"),
            }
        },
    )
    .await
}

/// How a rendered tracing event is coloured.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TracingPalette {
    /// ANSI colour, for a terminal.
    Terminal,
    /// No escape sequences, for a log file the inspector retains — escape
    /// sequences in an artifact are noise a reader has to strip back out.
    Plain,
}

impl TracingPalette {
    /// Selects ANSI styling only when stdout is a color-capable TTY and `NO_COLOR` is unset.
    #[must_use]
    pub fn for_stdout() -> Self {
        if crate::diagnostics::stdout_colors_enabled() {
            Self::Terminal
        } else {
            Self::Plain
        }
    }

    fn apply(self, style: AnsiStyle) -> AnsiStyle {
        match self {
            Self::Terminal => style,
            Self::Plain => AnsiStyle::new(),
        }
    }
}

pub fn render_tracing_event(event: &tracing::Event) -> Result<String, SystemError> {
    render_tracing_event_with(event, TracingPalette::for_stdout())
}

pub fn render_tracing_event_with(
    event: &tracing::Event,
    palette: TracingPalette,
) -> Result<String, SystemError> {
    let mut text = String::new();
    write!(
        &mut text,
        "{}",
        palette
            .apply(level_style(event.level))
            .paint(level_name(event.level))
    )?;
    write!(
        &mut text,
        " {}",
        palette
            .apply(AnsiStyle::new().fg(Color::Fixed(244)))
            .paint(&event.target)
    )?;
    for field in &event.fields {
        if field.key == "message" {
            write!(&mut text, " ")?;
            write!(
                &mut text,
                "{}",
                palette
                    .apply(AnsiStyle::new().fg(Color::White))
                    .paint(render_value(&field.value)?)
            )?;
            continue;
        }
        write!(
            &mut text,
            " {}={}",
            palette
                .apply(AnsiStyle::new().fg(Color::Fixed(109)))
                .paint(&field.key),
            palette
                .apply(AnsiStyle::new().fg(Color::Fixed(252)))
                .paint(render_value(&field.value)?)
        )?;
    }
    Ok(text)
}

/// Renders a gap marker recording that the guest trace ring evicted `dropped`
/// entries before the drain read past the capture's cursor.
pub fn render_dropped_marker(dropped: u64) -> String {
    format!(
        "WARN helios_inspector::tracing guest trace ring evicted {dropped} event(s) before drain dropped={dropped}"
    )
}

/// Captures the guest's tracing around a command that runs on the same RPC
/// client.
///
/// The guest keeps a bounded ring of recent events indexed by a monotonic
/// sequence number. `start` anchors a cursor at the ring's current tail before
/// the command runs, and `drain` reads every matching page after that cursor in
/// order — inserting an explicit gap marker whenever the guest evicted entries
/// past the cursor before the drain read them.
pub struct TracingCapture {
    config: TracingConfig,
    cursor: u64,
}

impl TracingCapture {
    /// Anchors the capture at the guest ring's current tail.
    pub async fn start(client: &mut RpcClient, config: TracingConfig) -> Result<Self, SystemError> {
        let anchor = fetch_tracing_after(client, &config, None).await?;
        Ok(Self {
            config,
            cursor: anchor.next_cursor,
        })
    }

    /// Returns the events that reached the ring since the last call, rendered
    /// without escape sequences, with gap markers wherever the guest evicted
    /// entries before this drain read them.
    pub async fn drain(&mut self, client: &mut RpcClient) -> Result<Vec<String>, SystemError> {
        let client: &RpcClient = client;
        let config = &self.config;
        let cursor = &mut self.cursor;
        drain_cursor_pages(cursor, config.limit, |after| async move {
            fetch_tracing_after(client, config, Some(after)).await
        })
        .await
    }
}

async fn drain_cursor_pages<F, Fut>(
    cursor: &mut u64,
    limit: u32,
    mut fetch_page: F,
) -> Result<Vec<String>, SystemError>
where
    F: FnMut(u64) -> Fut,
    Fut: std::future::Future<Output = Result<tracing::CursorPage, SystemError>>,
{
    let mut lines = Vec::new();
    loop {
        let previous = *cursor;
        let page = fetch_page(previous).await?;
        *cursor = page.next_cursor;
        if page.dropped > 0 {
            lines.push(render_dropped_marker(page.dropped));
        }
        for event in &page.events {
            lines.push(render_tracing_event_with(event, TracingPalette::Plain)?);
        }
        if !page.has_more || limit == 0 || page.next_cursor <= previous {
            break;
        }
    }
    Ok(lines)
}

fn tracing_event_key(event: &tracing::Event) -> Result<String, SystemError> {
    let mut text = String::new();
    write!(
        &mut text,
        "{}|{}|{}",
        event.timestamp,
        level_name(event.level),
        event.target
    )?;
    for field in &event.fields {
        write!(&mut text, "|{}=", field.key)?;
        text.push_str(&render_value(&field.value)?);
    }
    Ok(text)
}

fn level_name(level: tracing::Level) -> &'static str {
    use tracing::Level;

    match level {
        Level::Error => "ERROR",
        Level::Warn => "WARN",
        Level::Info => "INFO",
        Level::Debug => "DEBUG",
        Level::Trace => "TRACE",
    }
}

fn level_style(level: tracing::Level) -> AnsiStyle {
    use tracing::Level;

    match level {
        Level::Error => AnsiStyle::new().fg(Color::Red).bold(),
        Level::Warn => AnsiStyle::new().fg(Color::Yellow),
        Level::Info => AnsiStyle::new().fg(Color::Green),
        Level::Debug => AnsiStyle::new().fg(Color::Blue),
        Level::Trace => AnsiStyle::new().dimmed(),
    }
}

fn render_value(value: &tracing::Value) -> Result<String, SystemError> {
    use tracing::Value;

    let mut output = String::new();
    match value {
        Value::Boolean(value) => write!(output, "{value}")?,
        Value::Signed64(value) => write!(output, "{value}")?,
        Value::Unsigned64(value) => write!(output, "{value}")?,
        Value::Float64(value) => write!(output, "{value}")?,
        Value::Text(value) => write!(output, "{value}")?,
        Value::Blob(value) => write!(output, "{value:?}")?,
    }
    Ok(output)
}

struct EmittedEvents {
    capacity: usize,
    keys: VecDeque<String>,
    seen: HashSet<String>,
}

impl EmittedEvents {
    fn new(limit: u32) -> Self {
        let capacity = usize::try_from(limit.max(1))
            .expect("tracing limit does not fit into usize")
            .saturating_mul(4);
        Self {
            capacity,
            keys: VecDeque::with_capacity(capacity),
            seen: HashSet::with_capacity(capacity),
        }
    }

    fn insert(&mut self, key: String) -> bool {
        if !self.seen.insert(key.clone()) {
            return false;
        }

        self.keys.push_back(key);
        while self.keys.len() > self.capacity {
            let removed = self
                .keys
                .pop_front()
                .expect("emitted tracing event ring must not underflow");
            self.seen.remove(&removed);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use helios_wit_rpc::inspector::helios::system::tracing::{
        CursorPage, Event, Field, Level, Value,
    };

    use super::{
        EmittedEvents, drain_cursor_pages, render_dropped_marker, render_tracing_event,
        tracing_event_key,
    };
    use crate::runtime;

    fn sample_event(timestamp: u64, msg: &str) -> Event {
        Event {
            timestamp,
            level: Level::Info,
            target: "helios_kernel".to_owned(),
            fields: vec![Field {
                key: "message".to_owned(),
                value: Value::Text(msg.to_owned()),
            }],
        }
    }

    #[test]
    fn tracing_render_omits_timestamp_and_message_prefix() {
        let event = Event {
            timestamp: 8_059_000,
            level: Level::Info,
            target: "helios_kernel".to_owned(),
            fields: vec![
                Field {
                    key: "message".to_owned(),
                    value: Value::Text("Kernel initialized".to_owned()),
                },
                Field {
                    key: "processor".to_owned(),
                    value: Value::Unsigned64(1),
                },
            ],
        };

        let rendered = render_tracing_event(&event).expect("tracing render must succeed");

        assert!(!rendered.contains("[8059000]"));
        assert!(!rendered.contains("message="));
        assert!(rendered.contains("Kernel initialized"));
        assert!(rendered.contains("processor"));
    }

    #[test]
    fn tracing_dedup_key_keeps_distinct_timestamps() {
        let first = Event {
            timestamp: 1,
            level: Level::Info,
            target: "helios_kernel".to_owned(),
            fields: vec![Field {
                key: "message".to_owned(),
                value: Value::Text("tick".to_owned()),
            }],
        };
        let second = Event {
            timestamp: 2,
            level: Level::Info,
            target: "helios_kernel".to_owned(),
            fields: vec![Field {
                key: "message".to_owned(),
                value: Value::Text("tick".to_owned()),
            }],
        };
        let mut emitted = EmittedEvents::new(4);

        assert!(emitted.insert(tracing_event_key(&first).expect("key generation must succeed")));
        assert!(emitted.insert(tracing_event_key(&second).expect("key generation must succeed")));
    }

    #[test]
    fn cursor_drain_collects_multiple_pages_without_gaps_or_duplicates() {
        let mut cursor = 10;
        let mut pages = VecDeque::from([
            CursorPage {
                events: vec![sample_event(1, "same"), sample_event(1, "same")],
                next_cursor: 12,
                dropped: 0,
                has_more: true,
            },
            CursorPage {
                events: vec![sample_event(2, "last")],
                next_cursor: 13,
                dropped: 0,
                has_more: false,
            },
        ]);
        let mut requested = Vec::new();
        let lines = runtime::block_on(drain_cursor_pages(&mut cursor, 2, |after| {
            requested.push(after);
            let page = pages.pop_front().expect("expected queued page");
            async move { Ok(page) }
        }))
        .expect("cursor drain must succeed");

        assert_eq!(requested, vec![10, 12]);
        assert_eq!(cursor, 13);
        assert_eq!(
            lines,
            vec![
                "INFO helios_kernel same",
                "INFO helios_kernel same",
                "INFO helios_kernel last",
            ]
        );
    }

    #[test]
    fn cursor_drain_records_exact_eviction_gap_marker_before_retained_events() {
        let mut cursor = 5;
        let mut pages = VecDeque::from([CursorPage {
            events: vec![sample_event(10, "survived")],
            next_cursor: 20,
            dropped: 14,
            has_more: false,
        }]);
        let lines = runtime::block_on(drain_cursor_pages(&mut cursor, 512, |_after| {
            let page = pages.pop_front().expect("expected queued page");
            async move { Ok(page) }
        }))
        .expect("cursor drain must succeed");

        assert_eq!(cursor, 20);
        assert_eq!(
            lines,
            vec![
                render_dropped_marker(14),
                "INFO helios_kernel survived".to_owned(),
            ]
        );
        assert!(lines[0].contains("dropped=14"));
        assert!(lines[0].contains("evicted 14"));
    }
}
