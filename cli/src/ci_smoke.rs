//! `helios-cli boot-smoke`: typed boot-and-assert runner for CI smoke lanes.
//!
//! Replaces duplicated `set -o pipefail` / `mkdir -p` / `2>&1 > ... | tee` /
//! `grep` inline bash blocks in `.github/workflows/ci.yml` while keeping the
//! `helios vm ...` flag matrix visible in the workflow YAML.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;

/// A `PATTERN=COUNT` assertion specification parsed from the command line.
///
/// Splits on the final `=` so `PATTERN` itself may contain `=`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CountExpectation {
    pub(crate) pattern: String,
    pub(crate) count: usize,
}

impl FromStr for CountExpectation {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let Some((pattern, count_raw)) = raw.rsplit_once('=') else {
            return Err(format!("expected `<PATTERN>=<COUNT>`, got `{raw}`"));
        };
        if pattern.is_empty() {
            return Err(format!("pattern must not be empty in `{raw}`"));
        }
        let count = count_raw
            .parse::<usize>()
            .map_err(|_| format!("invalid count `{count_raw}` in `{raw}`"))?;
        Ok(Self {
            pattern: pattern.to_owned(),
            count,
        })
    }
}

/// A conjunction of substrings (`A&&B&&...`) that must all appear together on
/// at least one single line of `debug-serial.log`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LineAllOf {
    pub(crate) needles: Vec<String>,
}

impl FromStr for LineAllOf {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let needles: Vec<String> = raw.split("&&").map(str::to_owned).collect();
        if needles.is_empty() || needles.iter().any(String::is_empty) {
            return Err(format!(
                "expected non-empty `&&`-separated substrings, got `{raw}`"
            ));
        }
        Ok(Self { needles })
    }
}

/// Options for `helios-cli boot-smoke`.
#[derive(Debug, Parser)]
pub(crate) struct BootSmokeCommand {
    /// Human-readable check name included in failure diagnostics.
    #[arg(long, value_name = "NAME")]
    pub(crate) name: String,
    /// Path to the `helios` inspector executable.
    #[arg(long, value_name = "PATH", default_value = "./target/release/helios")]
    pub(crate) inspector: PathBuf,
    /// Runtime directory created before boot and passed as
    /// `--runtime-dir <DIR> --keep-runtime-dir` after `vm`. Inspector stderr
    /// is tee'd to `<DIR>/inspector.log` and guest stdout is saved to
    /// `<DIR>/shell.out`.
    #[arg(long, value_name = "DIR")]
    pub(crate) runtime_dir: Option<PathBuf>,
    /// Print `<runtime-dir>/guest-tracing.log` after guest stdout when present.
    #[arg(long, default_value_t = false)]
    pub(crate) print_trace_log: bool,
    /// Require an exact line match in guest stdout (repeatable).
    #[arg(long = "expect-line", value_name = "LINE")]
    pub(crate) expect_lines: Vec<String>,
    /// Require a substring in guest stdout (repeatable).
    #[arg(long = "expect-stdout", value_name = "TEXT")]
    pub(crate) expect_stdout: Vec<String>,
    /// Forbid a substring anywhere in guest stdout (repeatable).
    #[arg(long = "forbid-stdout", value_name = "TEXT")]
    pub(crate) forbid_stdout: Vec<String>,
    /// Require an exact count of guest stdout lines matching `LINE` (`LINE=N`, repeatable).
    #[arg(long = "expect-line-count", value_name = "LINE=N")]
    pub(crate) expect_line_counts: Vec<CountExpectation>,
    /// Require a substring in `inspector.log` / inspector stderr (repeatable).
    #[arg(long = "expect-inspector", value_name = "TEXT")]
    pub(crate) expect_inspector: Vec<String>,
    /// Forbid a substring in `inspector.log` / inspector stderr (repeatable).
    #[arg(long = "forbid-inspector", value_name = "TEXT")]
    pub(crate) forbid_inspector: Vec<String>,
    /// Require a substring in `<runtime-dir>/debug-serial.log` (repeatable).
    #[arg(long = "expect-serial", value_name = "TEXT")]
    pub(crate) expect_serial: Vec<String>,
    /// Require at least one line in `<runtime-dir>/debug-serial.log` containing
    /// every `&&`-separated substring (repeatable).
    #[arg(long = "expect-serial-line", value_name = "A&&B")]
    pub(crate) expect_serial_lines: Vec<LineAllOf>,
    /// Require an exact count of `<runtime-dir>/debug-serial.log` lines
    /// containing `TEXT` (`TEXT=N`, repeatable).
    #[arg(long = "expect-serial-count", value_name = "TEXT=N")]
    pub(crate) expect_serial_counts: Vec<CountExpectation>,
    /// Forbid a substring in `<runtime-dir>/debug-serial.log` (repeatable).
    #[arg(long = "forbid-serial", value_name = "TEXT")]
    pub(crate) forbid_serial: Vec<String>,
    /// Require a substring in the combined boot log (`inspector.log` +
    /// `<runtime-dir>/guest-tracing.log`, repeatable).
    #[arg(long = "expect-boot-log", value_name = "TEXT")]
    pub(crate) expect_boot_log: Vec<String>,
    /// Forbid a substring in the combined boot log (`inspector.log` +
    /// `<runtime-dir>/guest-tracing.log`, repeatable).
    #[arg(long = "forbid-boot-log", value_name = "TEXT")]
    pub(crate) forbid_boot_log: Vec<String>,
    /// Assert guest stdout carries `unix_seconds=<epoch>` within this many
    /// seconds of the host system clock.
    #[arg(long, value_name = "SECS")]
    pub(crate) wall_clock_tolerance_secs: Option<u64>,
    /// Arguments passed directly to `--inspector` (after `--`).
    #[arg(required = true, last = true, allow_hyphen_values = true)]
    pub(crate) inspector_args: Vec<String>,
}

/// Why a `helios-cli boot-smoke` check failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BootSmokeError {
    #[error("boot-smoke `{name}` requires `--runtime-dir` for {requirement}")]
    MissingRuntimeDir {
        name: String,
        requirement: &'static str,
    },
    #[error("boot-smoke `{name}`: failed to spawn inspector `{program}`: {source}")]
    InspectorSpawn {
        name: String,
        program: String,
        #[source]
        source: io::Error,
    },
    #[error("boot-smoke `{name}`: inspector exited with {status}")]
    InspectorFailed { name: String, status: String },
    #[error("boot-smoke `{name}`: stdout missing expected exact line `{expected}`")]
    MissingExactLine { name: String, expected: String },
    #[error("boot-smoke `{name}`: {stream} missing expected text `{expected}`")]
    MissingSubstring {
        name: String,
        stream: &'static str,
        expected: String,
    },
    #[error("boot-smoke `{name}`: {stream} contained forbidden text `{forbidden}`")]
    ForbiddenTextFound {
        name: String,
        stream: &'static str,
        forbidden: String,
    },
    #[error(
        "boot-smoke `{name}`: {stream} matched `{pattern}` {actual} time(s), expected {expected}"
    )]
    CountMismatch {
        name: String,
        stream: &'static str,
        pattern: String,
        expected: usize,
        actual: usize,
    },
    #[error(
        "boot-smoke `{name}`: debug-serial.log had no single line containing all of: {needles}"
    )]
    MissingSerialLine { name: String, needles: String },
    #[error("boot-smoke `{name}`: expected log file {path} does not exist")]
    LogFileMissing { name: String, path: PathBuf },
    #[error("boot-smoke `{name}`: guest stdout printed no `unix_seconds=` line")]
    WallClockMissing { name: String },
    #[error(
        "boot-smoke `{name}`: guest epoch {guest_epoch} is {skew_secs}s from host epoch \
         {host_epoch} (tolerance {tolerance_secs}s)"
    )]
    WallClockSkew {
        name: String,
        guest_epoch: u64,
        host_epoch: u64,
        skew_secs: u64,
        tolerance_secs: u64,
    },
    #[error("host system clock is before the UNIX epoch")]
    HostClockBeforeEpoch,
    #[error("failed to {action} {path}: {source}")]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Runs the configured inspector boot and verifies every declared assertion.
pub(crate) fn run(command: &BootSmokeCommand) -> Result<(), BootSmokeError> {
    let needs_serial = !command.expect_serial.is_empty()
        || !command.expect_serial_lines.is_empty()
        || !command.expect_serial_counts.is_empty()
        || !command.forbid_serial.is_empty();
    if needs_serial && command.runtime_dir.is_none() {
        return Err(BootSmokeError::MissingRuntimeDir {
            name: command.name.clone(),
            requirement: "debug-serial.log assertions",
        });
    }
    if command.print_trace_log && command.runtime_dir.is_none() {
        return Err(BootSmokeError::MissingRuntimeDir {
            name: command.name.clone(),
            requirement: "--print-trace-log",
        });
    }

    if let Some(dir) = command.runtime_dir.as_deref() {
        fs::create_dir_all(dir).map_err(|source| BootSmokeError::Io {
            action: "create",
            path: dir.to_owned(),
            source,
        })?;
    }

    let argv = build_inspector_argv(&command.inspector_args, command.runtime_dir.as_deref());
    let inspector_log_path = command
        .runtime_dir
        .as_deref()
        .map(|dir| dir.join("inspector.log"));

    let (status, stdout_bytes, stderr_bytes) = spawn_and_capture(
        &command.name,
        &command.inspector,
        &argv,
        inspector_log_path.as_deref(),
    )?;

    if let Some(dir) = command.runtime_dir.as_deref() {
        let shell_out = dir.join("shell.out");
        fs::write(&shell_out, &stdout_bytes).map_err(|source| BootSmokeError::Io {
            action: "write",
            path: shell_out,
            source,
        })?;
    }

    // Echo guest stdout (and optional trace log) so CI logs always show what
    // the guest emitted before any assertion runs.
    let mut stdout_handle = io::stdout();
    let _ = stdout_handle.write_all(&stdout_bytes);
    let _ = stdout_handle.flush();

    if command.print_trace_log
        && let Some(dir) = command.runtime_dir.as_deref()
    {
        let trace_path = dir.join("guest-tracing.log");
        if trace_path.is_file() {
            let trace_bytes = fs::read(&trace_path).map_err(|source| BootSmokeError::Io {
                action: "read",
                path: trace_path,
                source,
            })?;
            let _ = stdout_handle.write_all(&trace_bytes);
            let _ = stdout_handle.flush();
        }
    }

    if !status.success() {
        return Err(BootSmokeError::InspectorFailed {
            name: command.name.clone(),
            status: status.to_string(),
        });
    }

    let stdout_text = String::from_utf8_lossy(&stdout_bytes);
    let inspector_text = String::from_utf8_lossy(&stderr_bytes);

    let serial_text = if needs_serial {
        let dir = command
            .runtime_dir
            .as_deref()
            .expect("checked runtime_dir above");
        let serial_path = dir.join("debug-serial.log");
        if !serial_path.is_file() {
            return Err(BootSmokeError::LogFileMissing {
                name: command.name.clone(),
                path: serial_path,
            });
        }
        let bytes = fs::read(&serial_path).map_err(|source| BootSmokeError::Io {
            action: "read",
            path: serial_path,
            source,
        })?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        None
    };

    let boot_log_text =
        if !command.expect_boot_log.is_empty() || !command.forbid_boot_log.is_empty() {
            let mut combined = inspector_text.to_string();
            if let Some(dir) = command.runtime_dir.as_deref() {
                let trace_path = dir.join("guest-tracing.log");
                if trace_path.is_file() {
                    let bytes = fs::read(&trace_path).map_err(|source| BootSmokeError::Io {
                        action: "read",
                        path: trace_path,
                        source,
                    })?;
                    if !combined.is_empty() && !combined.ends_with('\n') {
                        combined.push('\n');
                    }
                    combined.push_str(&String::from_utf8_lossy(&bytes));
                }
            }
            Some(combined)
        } else {
            None
        };

    let host_epoch = if command.wall_clock_tolerance_secs.is_some() {
        Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| BootSmokeError::HostClockBeforeEpoch)?
                .as_secs(),
        )
    } else {
        None
    };

    evaluate_assertions(
        command,
        &stdout_text,
        &inspector_text,
        serial_text.as_deref(),
        boot_log_text.as_deref(),
        host_epoch,
    )?;

    Ok(())
}

/// Inserts `--runtime-dir <DIR> --keep-runtime-dir` immediately after `vm` when
/// `runtime_dir` is set and the caller did not already pass `--runtime-dir`.
pub(crate) fn build_inspector_argv(raw_args: &[String], runtime_dir: Option<&Path>) -> Vec<String> {
    let Some(dir) = runtime_dir else {
        return raw_args.to_vec();
    };
    if raw_args.iter().any(|arg| arg == "--runtime-dir") {
        return raw_args.to_vec();
    }
    let insert_at = raw_args
        .iter()
        .position(|arg| arg == "vm")
        .map_or(0, |idx| idx + 1);
    let mut out = Vec::with_capacity(raw_args.len() + 3);
    out.extend_from_slice(&raw_args[..insert_at]);
    out.push("--runtime-dir".to_owned());
    out.push(dir.display().to_string());
    out.push("--keep-runtime-dir".to_owned());
    out.extend_from_slice(&raw_args[insert_at..]);
    out
}

fn spawn_and_capture(
    name: &str,
    inspector: &Path,
    argv: &[String],
    inspector_log_path: Option<&Path>,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), BootSmokeError> {
    let mut child = Command::new(inspector)
        .args(argv)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| BootSmokeError::InspectorSpawn {
            name: name.to_owned(),
            program: inspector.display().to_string(),
            source,
        })?;

    let mut child_stdout = child.stdout.take().expect("stdout piped");
    let mut child_stderr = child.stderr.take().expect("stderr piped");

    let log_file = match inspector_log_path {
        Some(path) => Some(File::create(path).map_err(|source| BootSmokeError::Io {
            action: "create",
            path: path.to_owned(),
            source,
        })?),
        None => None,
    };

    let stdout_thread = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        child_stdout.read_to_end(&mut buf)?;
        Ok(buf)
    });

    let stderr_thread = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut log_file = log_file;
        let mut captured = Vec::new();
        let mut host_stderr = io::stderr();
        let mut chunk = [0u8; 8192];
        loop {
            let read = child_stderr.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            let slice = &chunk[..read];
            let _ = host_stderr.write_all(slice);
            let _ = host_stderr.flush();
            if let Some(file) = log_file.as_mut() {
                file.write_all(slice)?;
            }
            captured.extend_from_slice(slice);
        }
        Ok(captured)
    });

    let status = child
        .wait()
        .map_err(|source| BootSmokeError::InspectorSpawn {
            name: name.to_owned(),
            program: inspector.display().to_string(),
            source,
        })?;

    let stdout_bytes = stdout_thread
        .join()
        .expect("stdout reader thread panicked")
        .map_err(|source| BootSmokeError::Io {
            action: "read stdout of",
            path: inspector.to_owned(),
            source,
        })?;
    let stderr_bytes = stderr_thread
        .join()
        .expect("stderr reader thread panicked")
        .map_err(|source| BootSmokeError::Io {
            action: "read stderr of",
            path: inspector.to_owned(),
            source,
        })?;

    Ok((status, stdout_bytes, stderr_bytes))
}

/// Evaluates every assertion declared on `command` against captured streams.
pub(crate) fn evaluate_assertions(
    command: &BootSmokeCommand,
    stdout: &str,
    inspector: &str,
    serial: Option<&str>,
    boot_log: Option<&str>,
    host_epoch: Option<u64>,
) -> Result<(), BootSmokeError> {
    let stdout_lines: Vec<&str> = stdout.lines().collect();

    for expected in &command.expect_lines {
        if !stdout_lines.contains(&expected.as_str()) {
            return Err(BootSmokeError::MissingExactLine {
                name: command.name.clone(),
                expected: expected.clone(),
            });
        }
    }

    for expected in &command.expect_stdout {
        if !stdout.contains(expected.as_str()) {
            return Err(BootSmokeError::MissingSubstring {
                name: command.name.clone(),
                stream: "stdout",
                expected: expected.clone(),
            });
        }
    }

    for forbidden in &command.forbid_stdout {
        if stdout.contains(forbidden.as_str()) {
            return Err(BootSmokeError::ForbiddenTextFound {
                name: command.name.clone(),
                stream: "stdout",
                forbidden: forbidden.clone(),
            });
        }
    }

    for spec in &command.expect_line_counts {
        let actual = stdout_lines
            .iter()
            .filter(|line| **line == spec.pattern.as_str())
            .count();
        if actual != spec.count {
            return Err(BootSmokeError::CountMismatch {
                name: command.name.clone(),
                stream: "stdout",
                pattern: spec.pattern.clone(),
                expected: spec.count,
                actual,
            });
        }
    }

    for expected in &command.expect_inspector {
        if !inspector.contains(expected.as_str()) {
            return Err(BootSmokeError::MissingSubstring {
                name: command.name.clone(),
                stream: "inspector.log",
                expected: expected.clone(),
            });
        }
    }

    for forbidden in &command.forbid_inspector {
        if inspector.contains(forbidden.as_str()) {
            return Err(BootSmokeError::ForbiddenTextFound {
                name: command.name.clone(),
                stream: "inspector.log",
                forbidden: forbidden.clone(),
            });
        }
    }

    if let Some(serial) = serial {
        let serial_lines: Vec<&str> = serial.lines().collect();
        for expected in &command.expect_serial {
            if !serial.contains(expected.as_str()) {
                return Err(BootSmokeError::MissingSubstring {
                    name: command.name.clone(),
                    stream: "debug-serial.log",
                    expected: expected.clone(),
                });
            }
        }
        for spec in &command.expect_serial_lines {
            let matched = serial_lines.iter().any(|line| {
                spec.needles
                    .iter()
                    .all(|needle| line.contains(needle.as_str()))
            });
            if !matched {
                return Err(BootSmokeError::MissingSerialLine {
                    name: command.name.clone(),
                    needles: spec.needles.join(" && "),
                });
            }
        }
        for spec in &command.expect_serial_counts {
            let actual = serial_lines
                .iter()
                .filter(|line| line.contains(spec.pattern.as_str()))
                .count();
            if actual != spec.count {
                return Err(BootSmokeError::CountMismatch {
                    name: command.name.clone(),
                    stream: "debug-serial.log",
                    pattern: spec.pattern.clone(),
                    expected: spec.count,
                    actual,
                });
            }
        }
        for forbidden in &command.forbid_serial {
            if serial.contains(forbidden.as_str()) {
                return Err(BootSmokeError::ForbiddenTextFound {
                    name: command.name.clone(),
                    stream: "debug-serial.log",
                    forbidden: forbidden.clone(),
                });
            }
        }
    }

    if let Some(boot_log) = boot_log {
        for expected in &command.expect_boot_log {
            if !boot_log.contains(expected.as_str()) {
                return Err(BootSmokeError::MissingSubstring {
                    name: command.name.clone(),
                    stream: "boot log",
                    expected: expected.clone(),
                });
            }
        }
        for forbidden in &command.forbid_boot_log {
            if boot_log.contains(forbidden.as_str()) {
                return Err(BootSmokeError::ForbiddenTextFound {
                    name: command.name.clone(),
                    stream: "boot log",
                    forbidden: forbidden.clone(),
                });
            }
        }
    }

    if let Some(tolerance_secs) = command.wall_clock_tolerance_secs {
        let host_epoch = host_epoch.expect("host_epoch supplied with wall_clock_tolerance_secs");
        let Some(guest_epoch) = parse_wall_clock_epoch(stdout) else {
            return Err(BootSmokeError::WallClockMissing {
                name: command.name.clone(),
            });
        };
        let skew_secs = guest_epoch.abs_diff(host_epoch);
        println!("guest {guest_epoch}, host {host_epoch}, skew {skew_secs}s");
        if skew_secs > tolerance_secs {
            return Err(BootSmokeError::WallClockSkew {
                name: command.name.clone(),
                guest_epoch,
                host_epoch,
                skew_secs,
                tolerance_secs,
            });
        }
    }

    Ok(())
}

/// Parses the last `unix_seconds=<digits>` line from guest stdout.
pub(crate) fn parse_wall_clock_epoch(output: &str) -> Option<u64> {
    output
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("unix_seconds=")?;
            let digits_end = rest
                .find(|ch: char| !ch.is_ascii_digit())
                .unwrap_or(rest.len());
            if digits_end == 0 {
                return None;
            }
            rest[..digits_end].parse::<u64>().ok()
        })
        .next_back()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Commands};

    fn parse_boot_smoke(argv: &[&str]) -> Result<BootSmokeCommand, clap::Error> {
        let mut full = vec!["helios-cli", "boot-smoke"];
        full.extend_from_slice(argv);
        let cli = Cli::try_parse_from(full)?;
        match cli.command {
            Commands::BootSmoke(cmd) => Ok(*cmd),
            _ => panic!("expected boot-smoke subcommand"),
        }
    }

    #[test]
    fn flag_and_spec_parsing_handles_equality_and_conjunction_syntax() {
        let cmd = parse_boot_smoke(&[
            "--name",
            "x86-boot",
            "--runtime-dir",
            "/tmp/smoke",
            "--expect-line",
            "ok",
            "--expect-line-count",
            "atomic-wait-timeout:ok=1",
            "--expect-serial-count",
            "virtio-input online=3",
            "--expect-serial-line",
            "mount source online serial=\"src-a\"&&read_only=false",
            "--forbid-serial",
            "Kernel panic",
            "--wall-clock-tolerance-secs",
            "60",
            "--",
            "vm",
            "--arch",
            "x86-64",
            "--accel",
            "kvm",
            "shell",
            "-c",
            "echo ok",
        ])
        .expect("boot-smoke flags parse");

        assert_eq!(cmd.name, "x86-boot");
        assert_eq!(cmd.runtime_dir, Some(PathBuf::from("/tmp/smoke")));
        assert_eq!(cmd.expect_lines, vec!["ok"]);
        assert_eq!(
            cmd.expect_line_counts,
            vec![CountExpectation {
                pattern: "atomic-wait-timeout:ok".to_owned(),
                count: 1,
            }]
        );
        assert_eq!(
            cmd.expect_serial_counts,
            vec![CountExpectation {
                pattern: "virtio-input online".to_owned(),
                count: 3,
            }]
        );
        assert_eq!(
            cmd.expect_serial_lines,
            vec![LineAllOf {
                needles: vec![
                    "mount source online serial=\"src-a\"".to_owned(),
                    "read_only=false".to_owned(),
                ],
            }]
        );
        assert_eq!(cmd.wall_clock_tolerance_secs, Some(60));
        assert_eq!(cmd.inspector_args[0], "vm");

        // `PATTERN=COUNT` splits on the last `=`, preserving `=` inside pattern.
        let eq_in_pattern: CountExpectation = "key=val=2".parse().expect("parse with = in pattern");
        assert_eq!(eq_in_pattern.pattern, "key=val");
        assert_eq!(eq_in_pattern.count, 2);
        assert!("missing-equals".parse::<CountExpectation>().is_err());
        assert!("=1".parse::<CountExpectation>().is_err());
        assert!("foo=notanumber".parse::<CountExpectation>().is_err());
        assert!("a&&".parse::<LineAllOf>().is_err());
    }

    #[test]
    fn build_inspector_argv_injects_runtime_dir_after_vm_unless_already_present() {
        let args: Vec<String> = ["vm", "--arch", "riscv64", "shell", "-c", "echo ok"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let injected = build_inspector_argv(&args, Some(Path::new("/tmp/rt")));
        assert_eq!(
            injected,
            vec![
                "vm",
                "--runtime-dir",
                "/tmp/rt",
                "--keep-runtime-dir",
                "--arch",
                "riscv64",
                "shell",
                "-c",
                "echo ok",
            ]
        );

        let already_has: Vec<String> = ["vm", "--runtime-dir", "/custom", "shell"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            build_inspector_argv(&already_has, Some(Path::new("/tmp/rt"))),
            already_has
        );
    }

    #[test]
    fn evaluate_assertions_checks_stdout_inspector_serial_boot_log_and_clock() {
        let cmd = parse_boot_smoke(&[
            "--name",
            "full-check",
            "--runtime-dir",
            "/tmp/rt",
            "--expect-line",
            "ok",
            "--expect-stdout",
            "unix_seconds=",
            "--forbid-stdout",
            "Kernel panic",
            "--expect-line-count",
            "ok=1",
            "--expect-inspector",
            "platform described by acpi",
            "--forbid-inspector",
            "device grant published",
            "--expect-serial",
            "virtio-iommu online",
            "--expect-serial-line",
            "NUMA node node=0&&processors=0-1",
            "--expect-serial-count",
            "virtio-input online=3",
            "--forbid-serial",
            "translation fault",
            "--expect-boot-log",
            "Processor topology possible=4",
            "--forbid-boot-log",
            "Processor online processor=2",
            "--wall-clock-tolerance-secs",
            "60",
            "--",
            "vm",
        ])
        .expect("parse full check");

        let stdout = "ok\nunix_seconds=1788381065\n";
        let inspector = "platform described by acpi\n";
        let serial = "\
virtio-iommu online
virtio-input online keyboard
virtio-input online mouse
virtio-input online tablet
NUMA node node=0 memory=1024M processors=0-1
";
        let boot_log = "Processor topology possible=4\nProcessor online processor=0\n";

        evaluate_assertions(
            &cmd,
            stdout,
            inspector,
            Some(serial),
            Some(boot_log),
            Some(1_788_381_080),
        )
        .expect("all assertions pass");

        // Missing exact line.
        let err = evaluate_assertions(
            &cmd,
            "not-ok\nunix_seconds=1788381065\n",
            inspector,
            Some(serial),
            Some(boot_log),
            Some(1_788_381_080),
        )
        .expect_err("missing line fails");
        assert!(matches!(err, BootSmokeError::MissingExactLine { .. }));

        // Forbidden text in inspector.
        let err = evaluate_assertions(
            &cmd,
            stdout,
            "platform described by acpi\ndevice grant published\n",
            Some(serial),
            Some(boot_log),
            Some(1_788_381_080),
        )
        .expect_err("forbidden inspector text fails");
        assert!(matches!(
            err,
            BootSmokeError::ForbiddenTextFound {
                stream: "inspector.log",
                ..
            }
        ));

        // Serial count mismatch.
        let err = evaluate_assertions(
            &cmd,
            stdout,
            inspector,
            Some("virtio-iommu online\nvirtio-input online\nNUMA node node=0 processors=0-1\n"),
            Some(boot_log),
            Some(1_788_381_080),
        )
        .expect_err("wrong serial count fails");
        assert!(matches!(
            err,
            BootSmokeError::CountMismatch {
                stream: "debug-serial.log",
                expected: 3,
                actual: 1,
                ..
            }
        ));

        // Wall-clock skew exceeded.
        let err = evaluate_assertions(
            &cmd,
            stdout,
            inspector,
            Some(serial),
            Some(boot_log),
            Some(1_788_381_200),
        )
        .expect_err("clock skew fails");
        assert!(matches!(
            err,
            BootSmokeError::WallClockSkew {
                skew_secs: 135,
                tolerance_secs: 60,
                ..
            }
        ));
    }

    #[test]
    fn end_to_end_boot_smoke_runs_fake_inspector_and_catches_nonzero_exit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runtime = dir.path().join("rt");
        let fake = dir.path().join("fake-helios");
        fs::write(
            &fake,
            "#!/bin/sh\nset -eu\n\
             rt=\"$3\"\n\
             mkdir -p \"$rt\"\n\
             printf 'virtio-iommu online\\n' > \"$rt/debug-serial.log\"\n\
             printf 'inspector ready\\n' >&2\n\
             printf 'ok\\n'\n",
        )
        .expect("write fake inspector");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).expect("chmod fake");
        }

        let cmd = parse_boot_smoke(&[
            "--name",
            "e2e-ok",
            "--inspector",
            fake.to_str().unwrap(),
            "--runtime-dir",
            runtime.to_str().unwrap(),
            "--expect-line",
            "ok",
            "--expect-inspector",
            "inspector ready",
            "--expect-serial",
            "virtio-iommu online",
            "--",
            "vm",
            "--arch",
            "x86-64",
        ])
        .expect("parse e2e");
        run(&cmd).expect("e2e boot-smoke passes");
        assert_eq!(
            fs::read_to_string(runtime.join("shell.out")).expect("read shell.out"),
            "ok\n"
        );
        assert_eq!(
            fs::read_to_string(runtime.join("inspector.log")).expect("read inspector.log"),
            "inspector ready\n"
        );

        // Non-zero inspector exit fails immediately (no pipefail masking).
        let failing = dir.path().join("failing-helios");
        fs::write(&failing, "#!/bin/sh\necho ok\nexit 17\n").expect("write failing");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&failing, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let fail_cmd = parse_boot_smoke(&[
            "--name",
            "e2e-fail",
            "--inspector",
            failing.to_str().unwrap(),
            "--expect-line",
            "ok",
            "--",
            "vm",
        ])
        .expect("parse failing");
        let err = run(&fail_cmd).expect_err("nonzero inspector exit must fail");
        assert!(
            matches!(err, BootSmokeError::InspectorFailed { ref name, .. } if name == "e2e-fail")
        );
    }
}
