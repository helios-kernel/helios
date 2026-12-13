#![forbid(unsafe_code)]

use std::env;
use std::fmt::{self, Write as _};
use std::io::{self, Write as _};

use helios_api::profiling::{
    self, ControlError, Filter, FilterError, FoldedSample, MetricFilter, MetricSample, Scope,
};
use serde::Serialize;

const DEFAULT_LIMIT: u32 = 40;

#[derive(Clone, Copy)]
enum Command {
    Enable,
    Disable,
    Clear,
    Folded,
    Metrics,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
    Folded,
}

struct Options {
    command: Command,
    format: OutputFormat,
    scope: Option<Scope>,
    limit: u32,
    prefixes: Vec<String>,
}

#[derive(Debug)]
enum PerfError {
    MissingCommand,
    UnknownCommand(String),
    UnknownFlag(String),
    MissingValue(&'static str),
    InvalidFormat(String),
    InvalidScope(String),
    InvalidLimit(String),
    FoldedMetrics,
    FilterRefused(FilterError),
    ControlRefused(ControlError),
    Io(io::Error),
    Fmt(fmt::Error),
    Json(serde_json::Error),
}

impl fmt::Display for PerfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCommand => f.write_str("usage: perf <enable|disable|clear|folded|metrics> [--format text|json|folded] [--scope kernel|user] [--prefix value] [--limit n]"),
            Self::UnknownCommand(command) => write!(f, "unknown perf command: {command}"),
            Self::UnknownFlag(flag) => write!(f, "unknown perf flag: {flag}"),
            Self::MissingValue(flag) => write!(f, "missing value for {flag}"),
            Self::InvalidFormat(format) => write!(f, "invalid perf output format: {format}"),
            Self::InvalidScope(scope) => write!(f, "invalid perf scope: {scope}"),
            Self::InvalidLimit(limit) => write!(f, "invalid perf limit: {limit}"),
            Self::FoldedMetrics => f.write_str("metrics output does not support folded format"),
            Self::FilterRefused(FilterError::TooManyPrefixes(limit)) => {
                write!(f, "perf takes at most {limit} --prefix flags")
            }
            Self::FilterRefused(FilterError::PrefixTooLong(limit)) => {
                write!(f, "a perf --prefix is at most {limit} bytes")
            }
            Self::ControlRefused(ControlError::Denied) => f.write_str(
                "perf cannot control machine-wide profiling: this program was not granted the \
                 right to observe the machine",
            ),
            Self::Io(error) => write!(f, "{error}"),
            Self::Fmt(error) => write!(f, "{error}"),
            Self::Json(error) => write!(f, "{error}"),
        }
    }
}

impl From<io::Error> for PerfError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<fmt::Error> for PerfError {
    fn from(error: fmt::Error) -> Self {
        Self::Fmt(error)
    }
}

impl From<serde_json::Error> for PerfError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

#[helios_api::main]
async fn main() -> Result<(), PerfError> {
    let options = Options::parse(env::args().skip(1))?;
    match options.command {
        Command::Enable => {
            profiling::set_enabled(true).map_err(PerfError::ControlRefused)?;
            print_status("enabled")?;
        }
        Command::Disable => {
            profiling::set_enabled(false).map_err(PerfError::ControlRefused)?;
            print_status("disabled")?;
        }
        Command::Clear => {
            profiling::clear().map_err(PerfError::ControlRefused)?;
            print_status("cleared")?;
        }
        Command::Folded => write_folded(&options)?,
        Command::Metrics => write_metrics(&options)?,
    }
    Ok(())
}

impl Options {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, PerfError> {
        let mut args = args.into_iter();
        let command = match args.next() {
            Some(command) => parse_command(command)?,
            None => return Err(PerfError::MissingCommand),
        };
        let mut format = OutputFormat::Text;
        let mut scope = None;
        let mut limit = DEFAULT_LIMIT;
        let mut prefixes = Vec::new();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--format" => format = parse_format(next_value(&mut args, "--format")?)?,
                "--scope" => scope = Some(parse_scope(next_value(&mut args, "--scope")?)?),
                "--prefix" => prefixes.push(next_value(&mut args, "--prefix")?),
                "--limit" => limit = parse_limit(next_value(&mut args, "--limit")?)?,
                flag => return Err(PerfError::UnknownFlag(flag.to_owned())),
            }
        }

        Ok(Self {
            command,
            format,
            scope,
            limit,
            prefixes,
        })
    }
}

fn parse_command(command: String) -> Result<Command, PerfError> {
    Ok(match command.as_str() {
        "enable" => Command::Enable,
        "disable" => Command::Disable,
        "clear" => Command::Clear,
        "folded" => Command::Folded,
        "metrics" => Command::Metrics,
        _ => return Err(PerfError::UnknownCommand(command)),
    })
}

fn parse_format(format: String) -> Result<OutputFormat, PerfError> {
    Ok(match format.as_str() {
        "text" => OutputFormat::Text,
        "json" => OutputFormat::Json,
        "folded" => OutputFormat::Folded,
        _ => return Err(PerfError::InvalidFormat(format)),
    })
}

fn parse_scope(scope: String) -> Result<Scope, PerfError> {
    Ok(match scope.as_str() {
        "kernel" => Scope::Kernel,
        "user" => Scope::User,
        _ => return Err(PerfError::InvalidScope(scope)),
    })
}

fn parse_limit(limit: String) -> Result<u32, PerfError> {
    limit
        .parse::<u32>()
        .map_err(|_| PerfError::InvalidLimit(limit))
}

fn next_value(
    args: &mut impl Iterator<Item = String>,
    flag: &'static str,
) -> Result<String, PerfError> {
    args.next().ok_or(PerfError::MissingValue(flag))
}

fn write_folded(options: &Options) -> Result<(), PerfError> {
    let samples = profiling::folded(
        &Filter {
            scope: options.scope,
            stack_prefixes: options.prefixes.clone(),
        },
        options.limit,
    )
    .map_err(PerfError::FilterRefused)?;
    let mut output = String::new();
    match options.format {
        OutputFormat::Text => {
            for sample in &samples {
                writeln!(
                    output,
                    "{:<6} {:>14} {}",
                    scope_name(sample.scope),
                    sample.weight,
                    sample.stack
                )?;
            }
        }
        OutputFormat::Json => {
            output = format_folded_json(&samples)?;
        }
        OutputFormat::Folded => {
            for sample in &samples {
                writeln!(output, "{} {}", sample.stack, sample.weight)?;
            }
        }
    }
    write_stdout(output.as_bytes())?;
    Ok(())
}

fn write_metrics(options: &Options) -> Result<(), PerfError> {
    if options.format == OutputFormat::Folded {
        return Err(PerfError::FoldedMetrics);
    }
    let samples = profiling::metrics(
        &MetricFilter {
            name_prefixes: options.prefixes.clone(),
        },
        options.limit,
    )
    .map_err(PerfError::FilterRefused)?;
    let mut output = String::new();
    match options.format {
        OutputFormat::Text => {
            writeln!(
                output,
                "{:<6} {:>8} {:>14} {:>14} {:>14} {:>14} {:>14} {:>14} {:>14} name",
                "scope",
                "count",
                "events",
                "total_ns",
                "min_ns",
                "max_ns",
                "cycles",
                "bytes",
                "B/s"
            )?;
            for sample in &samples {
                writeln!(
                    output,
                    "{:<6} {:>8} {:>14} {:>14} {:>14} {:>14} {:>14} {:>14} {:>14} {}",
                    scope_name(sample.scope),
                    sample.count,
                    sample.total_events,
                    sample.total_nanos,
                    sample.min_nanos,
                    sample.max_nanos,
                    sample.total_cpu_cycles,
                    sample.total_bytes,
                    bytes_per_second(sample.total_bytes, sample.total_nanos),
                    sample.name
                )?;
            }
        }
        OutputFormat::Json => {
            output = format_metrics_json(&samples)?;
        }
        OutputFormat::Folded => return Err(PerfError::FoldedMetrics),
    }
    write_stdout(output.as_bytes())?;
    Ok(())
}

fn print_status(status: &str) -> Result<(), PerfError> {
    let mut output = String::new();
    writeln!(output, "perf {status}")?;
    write_stdout(output.as_bytes())
}

fn write_stdout(bytes: &[u8]) -> Result<(), PerfError> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(bytes)?;
    stdout.flush()?;
    Ok(())
}

fn scope_name(scope: Scope) -> &'static str {
    match scope {
        Scope::Kernel => "kernel",
        Scope::User => "user",
    }
}

fn bytes_per_second(total_bytes: u64, total_nanos: u64) -> u64 {
    if total_bytes == 0 || total_nanos == 0 {
        return 0;
    }
    let bytes_per_second = (u128::from(total_bytes) * 1_000_000_000) / u128::from(total_nanos);
    bytes_per_second.min(u128::from(u64::MAX)) as u64
}

#[derive(Serialize)]
struct FoldedSampleJson<'a> {
    scope: &'static str,
    stack: &'a str,
    weight: u64,
}

#[derive(Serialize)]
struct MetricSampleJson<'a> {
    scope: &'static str,
    name: &'a str,
    count: u64,
    total_events: u64,
    total_nanos: u64,
    min_nanos: u64,
    max_nanos: u64,
    total_bytes: u64,
    bytes_per_second: u64,
    total_reference_cycles: u64,
    total_cpu_cycles: u64,
    total_instructions_retired: u64,
}

fn format_folded_json(samples: &[FoldedSample]) -> Result<String, serde_json::Error> {
    let records: Vec<FoldedSampleJson<'_>> = samples
        .iter()
        .map(|sample| FoldedSampleJson {
            scope: scope_name(sample.scope),
            stack: &sample.stack,
            weight: sample.weight,
        })
        .collect();
    let mut output = serde_json::to_string(&records)?;
    output.push('\n');
    Ok(output)
}

fn format_metrics_json(samples: &[MetricSample]) -> Result<String, serde_json::Error> {
    let records: Vec<MetricSampleJson<'_>> = samples
        .iter()
        .map(|sample| MetricSampleJson {
            scope: scope_name(sample.scope),
            name: &sample.name,
            count: sample.count,
            total_events: sample.total_events,
            total_nanos: sample.total_nanos,
            min_nanos: sample.min_nanos,
            max_nanos: sample.max_nanos,
            total_bytes: sample.total_bytes,
            bytes_per_second: bytes_per_second(sample.total_bytes, sample.total_nanos),
            total_reference_cycles: sample.total_reference_cycles,
            total_cpu_cycles: sample.total_cpu_cycles,
            total_instructions_retired: sample.total_instructions_retired,
        })
        .collect();
    let mut output = serde_json::to_string(&records)?;
    output.push('\n');
    Ok(output)
}

#[cfg(test)]
mod tests {
    use helios_api::profiling::{FoldedSample, MetricSample, Scope};

    use super::{bytes_per_second, format_folded_json, format_metrics_json};

    #[test]
    fn byte_rate_uses_nanosecond_duration() {
        assert_eq!(bytes_per_second(1_500, 1_000), 1_500_000_000);
        assert_eq!(bytes_per_second(0, 1_000), 0);
        assert_eq!(bytes_per_second(1_500, 0), 0);
    }

    #[test]
    fn folded_json_serializes_typed_records_and_escapes_strings() {
        let empty = format_folded_json(&[]).expect("empty folded samples serialize");
        assert_eq!(empty, "[]\n");

        let samples = [
            FoldedSample {
                scope: Scope::Kernel,
                stack: "kernel::main;\"quoted\"\\path\n\r\t\x01".to_owned(),
                weight: 42,
            },
            FoldedSample {
                scope: Scope::User,
                stack: "user::中文::日本語::한국어".to_owned(),
                weight: 7,
            },
        ];
        let encoded = format_folded_json(&samples).expect("folded samples serialize");
        assert_eq!(
            encoded,
            "[{\"scope\":\"kernel\",\"stack\":\"kernel::main;\\\"quoted\\\"\\\\path\\n\\r\\t\\u0001\",\"weight\":42},\
             {\"scope\":\"user\",\"stack\":\"user::中文::日本語::한국어\",\"weight\":7}]\n"
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&encoded).expect("folded output is valid JSON");
        assert_eq!(parsed[0]["scope"], "kernel");
        assert_eq!(parsed[0]["stack"], samples[0].stack);
        assert_eq!(parsed[0]["weight"], 42);
        assert_eq!(parsed[1]["scope"], "user");
        assert_eq!(parsed[1]["stack"], samples[1].stack);
        assert_eq!(parsed[1]["weight"], 7);
    }

    #[test]
    fn metrics_json_serializes_typed_records_with_expected_schema() {
        let empty = format_metrics_json(&[]).expect("empty metric samples serialize");
        assert_eq!(empty, "[]\n");

        let samples = [
            MetricSample {
                scope: Scope::Kernel,
                name: "net.tcp.\"tx\"\\中文日本語한국어".to_owned(),
                count: 5,
                total_events: 12,
                total_nanos: 1_000,
                min_nanos: 100,
                max_nanos: 300,
                total_bytes: 1_500,
                total_reference_cycles: 900,
                total_cpu_cycles: 1_100,
                total_instructions_retired: 2_200,
            },
            MetricSample {
                scope: Scope::User,
                name: "idle\tprobe".to_owned(),
                count: 1,
                total_events: 1,
                total_nanos: 0,
                min_nanos: 0,
                max_nanos: 0,
                total_bytes: 64,
                total_reference_cycles: 0,
                total_cpu_cycles: 0,
                total_instructions_retired: 0,
            },
        ];
        let encoded = format_metrics_json(&samples).expect("metric samples serialize");
        assert_eq!(
            encoded,
            "[{\"scope\":\"kernel\",\"name\":\"net.tcp.\\\"tx\\\"\\\\中文日本語한국어\",\
             \"count\":5,\"total_events\":12,\"total_nanos\":1000,\"min_nanos\":100,\
             \"max_nanos\":300,\"total_bytes\":1500,\"bytes_per_second\":1500000000,\
             \"total_reference_cycles\":900,\"total_cpu_cycles\":1100,\
             \"total_instructions_retired\":2200},\
             {\"scope\":\"user\",\"name\":\"idle\\tprobe\",\"count\":1,\"total_events\":1,\
             \"total_nanos\":0,\"min_nanos\":0,\"max_nanos\":0,\"total_bytes\":64,\
             \"bytes_per_second\":0,\"total_reference_cycles\":0,\"total_cpu_cycles\":0,\
             \"total_instructions_retired\":0}]\n"
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&encoded).expect("metrics output is valid JSON");
        assert_eq!(parsed[0]["bytes_per_second"], 1_500_000_000_u64);
        assert_eq!(parsed[1]["bytes_per_second"], 0);
    }
}
