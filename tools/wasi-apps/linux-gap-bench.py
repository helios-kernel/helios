#!/usr/bin/env python3
import argparse
import hashlib
import html
import http.server
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socketserver
import subprocess
import sys
import threading
import time
import tomllib
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

import linux_workload_runner as runner
from owned_tcp_server import OwnedTCPServer
from fedora_qemu_baseline import (
    DEFAULT_DISK_SIZE,
    DEFAULT_MEMORY,
    DEFAULT_SMP,
    FEDORA_IMAGE_SHA256,
    FEDORA_IMAGE_URLS,
    QEMU_BINS,
    default_asset_dir,
    host_arch,
    run_fedora_qemu_linux,
)
from fedora_qemu_baseline import (
    wasm_uses_simd as fedora_wasm_uses_simd,
)

# Helios inspector arch name -> Fedora guest arch name.
LINUX_GUEST_ARCHES = {"aarch64": "aarch64", "x86-64": "x86_64"}
# The Helios backends whose timer samples instruction addresses. Any other
# guest refuses an instruction profile, so it is not asked for one.
INSTRUCTION_SAMPLING_ARCHES = {"x86-64"}
# The `workload-bench` option an image's own inspector samples under. An
# inspector whose help does not list it was built from a checkout that
# predates the sampler, and its guest cannot be sampled at all.
INSTRUCTION_PROFILE_OPTION = "--instruction-profile-output"
# The line every inspector that takes the option prints on stderr once it
# has written a boot's profile (inspector/src/vm/instruction_profile.rs),
# in this form since the sampler landed. Its period is the guest's own
# statement of how often each processor was interrupted to take a sample.
INSTRUCTION_PROFILE_REPORT = re.compile(
    r"^instruction_profile_output=(?P<path>.+) samples=(?P<samples>\d+) "
    r"dropped=(?P<dropped>\d+) period_ns=(?P<period>\d+)$"
)
# Beside each image's JSONL: how its boots were sampled, for the report.
INSTRUCTION_SAMPLING_RECORD = "instruction-sampling.json"
# The span profiler and the kernel counters cost every guest a stamp per
# span, and the Linux guests carry nothing like it, so no timed boot runs
# with them (#747). The kernel profile, its flamegraph and `perf.json` come
# from a second boot of the same image and workloads that is never timed;
# its own JSONL, which nothing reads, is kept in this directory under the
# image's output directory, and what it booted is recorded beside the
# image's JSONL for the report.
PROFILE_BOOT_DIR = "profile-boot"
PROFILE_BOOT_RECORD = "profile-boot.json"
# What the inspector turns into guest profiling for a whole boot
# (`helios-cli bench workload` maps each to a `workload-bench` option). Every one
# is withheld from a timed boot.
TIMED_BOOT_PROFILE_VARIABLES = (
    "HELIOS_WORKLOAD_BENCH_KERNEL_PROFILE_OUTPUT",
    "HELIOS_WORKLOAD_BENCH_PERF_METRICS_OUTPUT",
    "HELIOS_WORKLOAD_BENCH_PROFILE_OUTPUT",
    "HELIOS_WORKLOAD_BENCH_USER_PROFILE_OUTPUT",
)
from tcp_echo_server import TcpEchoServer, start_tcp_echo_server
from tcp_throughput_server import (
    DEFAULT_PAYLOAD_BYTES,
    start_tcp_download_server,
    start_tcp_upload_server,
)

# Workload classes in the order the report lists them; each names the design
# claim its workloads isolate (see docs/benchmarks.md).
WORKLOAD_CLASSES = ["startup", "hostcall", "ipc", "sched", "net", "fs", "compute", "memory"]

HTTP_PAYLOAD_FILE = "payload.txt"
HTTP_LARGE_PAYLOAD_FILE = "payload-64m.bin"
HTTP_PAYLOAD = b"helios-linux-gap:ok\n"
HTTP_LARGE_PAYLOAD_BYTES = DEFAULT_PAYLOAD_BYTES
HTTP_LARGE_PAYLOAD_CHUNK = bytes(range(251))
# Where the host-side HTTP and TCP servers listen.
#
# Which host address the guest dials is a property of the packet path
# its virtio-net device sits on, not of this script. Slirp translates
# the guest's 10.0.2.2 into the host's loopback, so a loopback-bound
# server answers. A tap puts the guest on a real bridge, where the
# address it dials is the bridge's own; a loopback-bound server is not
# listening there, the host kernel answers the SYN with a RST, and the
# workload reports `ErrorCode::ConnectionRefused`. Listening on every
# address is the one bind that serves both paths. The ports are
# ephemeral and the servers live only for the run.
HOST_SERVER_BIND_ADDRESS = "0.0.0.0"
DEFAULT_MAX_HOST_LOAD_PER_CPU = 0.75
TOP_CPU_PROCESS_LIMIT = 8
DEFAULT_HELIOS_TIMEOUT_SECONDS = 600
# The whole Helios side of a lane, control runs included. A hosted CI job
# is capped at six hours whatever its `timeout-minutes` says, and the
# Linux side of the same lane needs provisioning plus its own budget, so
# the Helios side is bounded well inside that rather than at it.
DEFAULT_HELIOS_SIDE_TIMEOUT_SECONDS = 10800
# The one build the side does before its budget starts. A cold cache on a
# hosted runner compiles the whole workspace twice over — host tools and
# a bare-metal target — and none of it belongs to a workload.
DEFAULT_HELIOS_BUILD_TIMEOUT_SECONDS = 3600
STALE_PROCESS_COMMAND_LIMIT = 240


class QuietHttpHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def run(command: list[str], env: dict[str, str] | None = None) -> None:
    subprocess.run(command, cwd=repo_root(), env=env, check=True)


def terminate_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except PermissionError:
        return
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            return
        time.sleep(0.05)
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        return
    except PermissionError:
        return


class HeliosRunFailed(RuntimeError):
    """One `helios-cli bench workload` invocation did not finish its workloads.

    A guest that dies costs the invocation it was serving and nothing
    else: the suite boots one VM per workload class, so the caller
    records the class it lost and keeps the classes it can still measure.
    """


def class_budget(
    remaining_seconds: float,
    classes_left: int,
    per_class_cap: int,
    *,
    min_budget: int = 0,
) -> int:
    """How long the next workload class may hold the Helios side.

    The side's budget is shared out as the classes run rather than split
    up front, so a class that finishes early hands the rest back and a
    class that wedges cannot take more than its share of what is left.
    The per-class cap still applies: it is what a healthy class is
    allowed, and the share is only ever smaller unless a workload names
    an explicit `min_budget` floor (such as `swap-cycle`, whose idle
    eviction cadence exceeds the equal share in a 3-image paired run),
    which is still bounded by both `per_class_cap` and `remaining_seconds`.
    """
    if classes_left <= 0 or remaining_seconds <= 0:
        return 0
    equal_share = int(remaining_seconds // classes_left)
    budget = max(equal_share, min_budget)
    return max(0, min(per_class_cap, int(remaining_seconds), budget))


def side_boots(
    units: int, images: int, control_workload: dict | None, profile_boot: bool
) -> int:
    """Every boot the Helios side's budget has to cover.

    One per image per unit, plus the control workload before and after
    for each image, plus a second, untimed boot per image per unit when
    the run takes the kernel profile (#747). The control boots are counted
    rather than reserved:
    reserving them at the per-unit cap instead put two caps, 18 000
    seconds of them, in front of a three-hour side budget, and run
    33997256902 refused all forty-eight of its boots as over budget
    twenty-six minutes in without booting once. Counted, each boot takes
    at most its share of what is left, so the boots at the end of the run
    are protected by the same arithmetic that bounds the ones before
    them, and a boot that finishes early hands the rest back.
    """
    controls = 2 * images if control_workload is not None else 0
    profiles = units * images if profile_boot else 0
    return units * images + controls + profiles


# How long a relayed stderr may stay open once its command's process
# group has been torn down.
STDERR_RELAY_DRAIN_SECONDS = 30
# How long an inspector may take to print its own help.
INSPECTOR_HELP_TIMEOUT_SECONDS = 60


def relay_stderr(stream, lines: list[str]) -> None:
    for line in stream:
        sys.stderr.write(line)
        sys.stderr.flush()
        lines.append(line.rstrip("\n"))


def run_isolated(
    command: list[str],
    env: dict[str, str] | None = None,
    timeout_seconds: int = DEFAULT_HELIOS_TIMEOUT_SECONDS,
    cwd: Path | None = None,
    stderr_lines: list[str] | None = None,
    stdout: TextIO | None = None,
) -> None:
    """Runs `command` in a process group of its own, torn down on return.

    With `stderr_lines`, the command's stderr is still relayed to this
    process's as it arrives, and every line of it is also kept there for
    the caller to read what the command reported.
    """
    process = subprocess.Popen(
        command,
        cwd=cwd or repo_root(),
        env=env,
        start_new_session=True,
        stdout=stdout,
        stderr=subprocess.PIPE if stderr_lines is not None else None,
        text=stderr_lines is not None,
        errors="replace" if stderr_lines is not None else None,
    )
    relay = None
    if stderr_lines is not None:
        relay = threading.Thread(
            target=relay_stderr, args=(process.stderr, stderr_lines), daemon=True
        )
        relay.start()
    try:
        returncode = process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired as error:
        raise HeliosRunFailed(
            f"command timed out after {timeout_seconds}s: {shlex.join(command)}"
        ) from error
    finally:
        terminate_process_group(process.pid)
        process.wait(timeout=timeout_seconds)
        if relay is not None:
            # The whole process group is gone, so its end of the pipe is
            # closed and the relay is at end of file.
            relay.join(timeout=STDERR_RELAY_DRAIN_SECONDS)
    if relay is not None and relay.is_alive():
        raise HeliosRunFailed(
            f"{shlex.join(command)} exited, and its stderr was still open "
            f"{STDERR_RELAY_DRAIN_SECONDS}s after its process group was torn down: a "
            "process outside the group holds it, so what the command reported is incomplete"
        )
    if returncode != 0:
        raise HeliosRunFailed(f"{shlex.join(command)} exited with status {returncode}")


def output(command: list[str]) -> str:
    completed = subprocess.run(
        command,
        cwd=repo_root(),
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()


def load_manifest(path: Path) -> dict:
    return runner.load_manifest(path)


def selected_workloads(
    manifest: dict,
    classes: list[str],
    names: list[str],
    skipped: list[str] | None = None,
) -> list[dict]:
    skipped = skipped or []
    known = {workload["name"] for workload in manifest["workloads"]}
    for name in skipped:
        if name not in known:
            raise SystemExit(f"unknown skipped workload {name}")
    selected = []
    for workload in manifest["workloads"]:
        if workload["name"] in skipped:
            continue
        if names and workload["name"] not in names:
            continue
        if classes and workload["class"] not in classes:
            continue
        selected.append(workload)
    if not selected:
        raise SystemExit("workload selection matched no manifest entries")
    for name in names:
        # A name asked for and skipped in the same breath is skipped: the
        # caller names every workload it wants and then subtracts the ones
        # this side cannot compare, and the subtraction has to win.
        if name in skipped:
            continue
        if not any(workload["name"] == name for workload in selected):
            raise SystemExit(f"unknown or filtered workload {name}")
    return selected


def git_short_sha() -> str:
    return output(["git", "rev-parse", "--short", "HEAD"])


def git_sha() -> str:
    return output(["git", "rev-parse", "HEAD"])


def host_memory() -> str:
    if sys.platform == "darwin":
        try:
            bytes_total = int(output(["sysctl", "-n", "hw.memsize"]))
            return f"{bytes_total // (1024 * 1024)} MiB"
        except subprocess.CalledProcessError:
            return "unknown"
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                return " ".join(line.split()[1:])
    return "unknown"


def host_cpu() -> str:
    if sys.platform == "darwin":
        try:
            return output(["sysctl", "-n", "machdep.cpu.brand_string"])
        except subprocess.CalledProcessError:
            pass
    return platform.processor() or platform.machine()


def top_cpu_processes(limit: int = TOP_CPU_PROCESS_LIMIT) -> list[dict]:
    completed = subprocess.run(
        ["ps", "-axo", "pid=,pcpu=,command="],
        cwd=repo_root(),
        capture_output=True,
        text=True,
        check=False,
    )
    processes = []
    for line in completed.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pcpu = float(parts[1])
        except ValueError:
            continue
        processes.append(
            {
                "pid": parts[0],
                "pcpu": pcpu,
                "command": parts[2][:160],
            }
        )
    processes.sort(key=lambda process: process["pcpu"], reverse=True)
    return processes[:limit]


def process_table() -> list[dict]:
    completed = subprocess.run(
        ["ps", "-axo", "pid=,ppid=,command="],
        cwd=repo_root(),
        capture_output=True,
        text=True,
        check=False,
    )
    processes = []
    for line in completed.stdout.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        processes.append(
            {
                "pid": parts[0],
                "ppid": parts[1],
                "command": parts[2],
            }
        )
    return processes


def is_stale_helios_benchmark_process(command: str) -> bool:
    argv0 = command.split(None, 1)[0] if command.strip() else ""
    executable = Path(argv0).name
    inspector_workload = (
        executable == "helios"
        and " vm " in f" {command} "
        and " workload-bench" in f" {command} "
    )
    qemu_workload = executable.startswith("qemu-system-") and "helios-inspector-vm." in command
    return inspector_workload or qemu_workload


def enforce_no_stale_helios_benchmark_processes() -> None:
    current_pid = str(os.getpid())
    stale = [
        process
        for process in process_table()
        if process["pid"] != current_pid
        and is_stale_helios_benchmark_process(process["command"])
    ]
    if not stale:
        return
    details = "; ".join(
        f"{process['pid']} ppid={process['ppid']} {process['command'][:STALE_PROCESS_COMMAND_LIMIT]}"
        for process in stale[:5]
    )
    raise SystemExit(
        "refusing to start Helios benchmark while stale Helios VM workload processes exist: "
        f"{details}"
    )


def host_load_snapshot() -> dict:
    cpu_count = os.cpu_count() or 1
    try:
        load1, load5, load15 = os.getloadavg()
        load = {
            "one_minute": load1,
            "five_minutes": load5,
            "fifteen_minutes": load15,
            "one_minute_per_cpu": load1 / cpu_count,
        }
    except OSError:
        load = {
            "one_minute": None,
            "five_minutes": None,
            "fifteen_minutes": None,
            "one_minute_per_cpu": None,
        }
    return {
        "cpu_count": cpu_count,
        "load": load,
        "top_cpu_processes": top_cpu_processes(),
    }


def enforce_host_load(snapshot: dict, max_load_per_cpu: float, allow_busy_host: bool) -> None:
    load_per_cpu = snapshot["load"]["one_minute_per_cpu"]
    if load_per_cpu is None or allow_busy_host or load_per_cpu <= max_load_per_cpu:
        return
    top = ", ".join(
        f"{process['pid']}:{process['pcpu']:.1f}% {process['command']}"
        for process in snapshot["top_cpu_processes"][:3]
    )
    raise SystemExit(
        f"host is too busy for benchmark evidence: 1m load/cpu={load_per_cpu:.2f} "
        f"> {max_load_per_cpu:.2f}; top CPU: {top}; rerun with --allow-busy-host to record noisy diagnostics"
    )


def format_load(value: float | None) -> str:
    return "unknown" if value is None else f"{value:.2f}"


def start_host_http(root: Path) -> tuple[socketserver.TCPServer, int]:
    handler = lambda *args, **kwargs: QuietHttpHandler(*args, directory=str(root), **kwargs)
    server = OwnedTCPServer((HOST_SERVER_BIND_ADDRESS, 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, int(server.server_address[1])


def start_host_tcp_echo() -> tuple[TcpEchoServer, int]:
    """Starts the round-trip echo server the `tcp-latency` workloads talk to.

    Every guest reaches the host at the lane's `net_host` — 10.77.0.1 on
    the tap lane, 10.0.2.2 on a user-net one — never at the host's own
    loopback, so this binds every interface exactly as the HTTP and
    throughput servers do. Bound to 127.0.0.1 it was unreachable from all
    three sides at once, which is how the workload came back as `failed`
    in every column of run 33959252438 (#150).
    """
    return start_tcp_echo_server(HOST_SERVER_BIND_ADDRESS, 0)


def write_http_payloads(root: Path) -> None:
    (root / HTTP_PAYLOAD_FILE).write_bytes(HTTP_PAYLOAD)
    large_path = root / HTTP_LARGE_PAYLOAD_FILE
    remaining = HTTP_LARGE_PAYLOAD_BYTES
    with large_path.open("wb") as handle:
        while remaining:
            chunk = HTTP_LARGE_PAYLOAD_CHUNK[: min(remaining, len(HTTP_LARGE_PAYLOAD_CHUNK))]
            handle.write(chunk)
            remaining -= len(chunk)


@dataclass(frozen=True)
class HostEndpoints:
    http_url: str | None = None
    local_http_url: str | None = None
    tcp_host: str | None = None
    tcp_port: int | None = None
    tcp_upload_port: int | None = None
    tcp_echo_port: int | None = None


@dataclass(frozen=True)
class HostServices:
    http_root: Path
    http_host: str
    tcp_host: str
    http: bool = False
    tcp: bool = False
    tcp_echo: bool = False

    @contextmanager
    def serve(self) -> Iterator[HostEndpoints]:
        with ExitStack() as cleanup:

            def retain(started: tuple[socketserver.BaseServer, int]) -> int:
                server, port = started
                cleanup.callback(server.server_close)
                cleanup.callback(server.shutdown)
                return port

            http_url = None
            local_http_url = None
            if self.http:
                port = retain(start_host_http(self.http_root))
                http_url = f"http://{self.http_host}:{port}/{HTTP_PAYLOAD_FILE}"
                local_http_url = f"http://127.0.0.1:{port}/{HTTP_PAYLOAD_FILE}"
            tcp_port = None
            tcp_upload_port = None
            if self.tcp:
                tcp_port = retain(
                    start_tcp_download_server(HOST_SERVER_BIND_ADDRESS, 0, HTTP_LARGE_PAYLOAD_BYTES)
                )
                tcp_upload_port = retain(start_tcp_upload_server(HOST_SERVER_BIND_ADDRESS, 0))
            echo_port = retain(start_host_tcp_echo()) if self.tcp_echo else None
            yield HostEndpoints(
                http_url=http_url,
                local_http_url=local_http_url,
                tcp_host=self.tcp_host if self.tcp or self.tcp_echo else None,
                tcp_port=tcp_port,
                tcp_upload_port=tcp_upload_port,
                tcp_echo_port=echo_port,
            )


@dataclass(frozen=True)
class HeliosImage:
    """One guest image the Helios side times, and where its records land.

    An ordinary run times one image: the checkout this driver lives in.
    A paired run times two, so that a few-percent effect can be seen on a
    shared runner where two runs of one lane may not even land on the same
    CPU model (#173). Two things can differ between them, and a paired run
    varies exactly one:

    - the **commit**, `workspace_root`: a baseline built from another
      commit in its own worktree, which is what a pull request is timed
      against;
    - the **build**, `profile_use`: the same commit compiled against a
      collected profile, which is what says whether profile-guided
      optimisation of the kernel pays (docs/pgo.md, #211).

    A pairing whose baseline is built against a profile collected in the
    run adds a third image: the baseline commit built once more, against
    a second, independent collection. It varies nothing but the
    collection, so how far it lands from the baseline is how far two
    builds of one commit move apart — the drift the gate judges every
    row against (#479).

    An image is a guest plus the tooling its own commit compiles. One
    harness times both images — this checkout's `helios-cli bench workload`, its
    workload manifest, its budgets — and timing two guests with two
    harnesses would compare the harnesses as much as the kernels. But the
    `helios-inspector` and `helios-cli` a side builds and boots with are
    that side's own: the inspector and the guest's debugger speak
    helios-inspector-protocol, and a record added to it between the two
    refs is unanswerable by the other side's tooling — run 34551261487's
    baseline boot died in the readiness probe with
    `DeserializeUnexpectedEnd` under the candidate's inspector (#356).
    What an image contributes is the workspace root the protocol peer and
    the build resolve the guest against, through `HELIOS_WORKSPACE_ROOT`
    — the kernel image, the bootfs it carries, the compiler plugin, and
    the guest programs the prebuild signs.
    """

    name: str
    workspace_root: Path
    out_dir: Path
    # The merged `.profdata` this image's kernel is compiled against, or
    # None for the ordinary release build. The inspector puts a
    # `--profile-use` kernel in a target directory of its own, so the two
    # images of a PGO pairing share a checkout without sharing artifacts.
    profile_use: Path | None = None
    # Built without the fetched kernel profile: the plain control of a
    # PGO measurement on the target whose release builds read one
    # (docs/pgo.md, #322). The inspector puts it in the `release`
    # directory, beside the `profile-use` build it is measured against.
    without_kernel_profile: bool = False

    def log(self, key: str | None = None) -> Path:
        return self.out_dir / ("helios.jsonl" if key is None else f"helios-{key}.jsonl")

    def control_log(self, moment: str) -> Path:
        return self.out_dir / f"helios-control-{moment}.jsonl"


@dataclass(frozen=True)
class HeliosUnit:
    """What one guest boot runs: a key for its log, its classes, its names.

    An ordinary run boots one guest per workload class, so a workload
    that takes the kernel down with it costs its class and no other. A
    paired run boots one guest per workload instead: the pairing exists
    so that the two images meet the machine in the same state, and a
    candidate boot that follows its baseline boot by one boot is as close
    as two guest images can be brought together. Two images cannot share
    a guest, and a guest per iteration would make every iteration a cold
    one — the warm series, the CV bound and the cross-run comparison all
    rest on iteration 1 being the only cold one — so the boot is the
    smallest unit the pairing can use.
    """

    key: str
    classes: list[str]
    names: list[str]
    vm_memory: str | None = None
    iteration_budget_seconds: int = 0

    def min_budget(self, iterations: int) -> int:
        if self.iteration_budget_seconds <= 0:
            return 0
        return 60 + iterations * self.iteration_budget_seconds


class ProfileBootFailed(HeliosRunFailed):
    """A profile boot that did not finish, after every timed record was taken.

    Raised once the run's timed work is complete and written: `log` is the
    first image's JSONL, whole, and the caller may finish its report from
    it before ending the run with this failure. The run still fails — a
    report whose kernel profile is missing is not the report that was asked
    for.
    """

    def __init__(self, message: str, log: Path) -> None:
        super().__init__(message)
        self.log = log


class IdenticalHeliosImages(RuntimeError):
    """A paired run whose two images are the same build.

    The comparison exists to attribute a difference between the columns
    to the one thing that varies between them: the commit, or the profile
    the kernel was compiled against. Two identical guest images have
    nothing to attribute, so the run says so rather than reporting the
    noise between one build and itself — which is also what a paired run
    would silently become if both checkouts ever shared a target
    directory or a workspace root, or if two kernels that differ only by
    the profile they read shared the one directory their cargo profile
    names (#327).
    """


class AsymmetricInstructionSampling(RuntimeError):
    """A sampled run whose images would not be, or were not, sampled alike.

    Sampling changes what is measured: every sampled boot runs each
    processor's timer at the sampling rate instead of the scheduler tick,
    and a kernel task drains the samples on an interval of its own. A
    paired comparison attributes every shift between its columns to the
    one thing that varies between them, so a column sampled differently
    from the other — or not at all — puts the sampler inside that shift:
    run 38886442613 reported +4.8-8.5% on compute that was the sampler
    alone (#475). Not a `HeliosRunFailed`, because it is never one lost
    boot to record and continue past: it is the run's own premise failing.
    """


@dataclass(frozen=True)
class SampledBoot:
    """What one sampled boot's inspector reported about its capture."""

    period_nanos: int
    samples: int
    dropped: int


UNIT_ORDER_FORWARD = "forward"
UNIT_ORDER_REVERSED = "reversed"


def parse_unit_orders(values: list[str]) -> dict[str, str]:
    """`WORKLOAD=forward|reversed` arguments, by workload."""
    orders: dict[str, str] = {}
    for value in values:
        name, separator, order = value.partition("=")
        if not separator or order not in (UNIT_ORDER_FORWARD, UNIT_ORDER_REVERSED):
            raise SystemExit(
                f"--helios-unit-order {value!r} is not WORKLOAD={UNIT_ORDER_FORWARD} "
                f"or WORKLOAD={UNIT_ORDER_REVERSED}"
            )
        if name in orders:
            raise SystemExit(f"--helios-unit-order names {name!r} twice")
        orders[name] = order
    return orders


def helios_units(workloads: list[dict], paired: bool) -> list[HeliosUnit]:
    if paired:
        return [
            HeliosUnit(
                key=workload["name"],
                classes=[workload["class"]],
                names=[workload["name"]],
                vm_memory=workload.get("vm_memory"),
                iteration_budget_seconds=int(workload.get("iteration_budget_seconds") or 0),
            )
            for workload in workloads
        ]
    groups: dict[tuple[str, str | None], list[dict]] = {}
    for workload in workloads:
        groups.setdefault((workload["class"], workload.get("vm_memory")), []).append(workload)
    class_counts: dict[str, int] = {}
    for cls, _ in groups:
        class_counts[cls] = class_counts.get(cls, 0) + 1
    units: list[HeliosUnit] = []
    for (cls, vm_memory), group in groups.items():
        key = cls if class_counts[cls] == 1 else f"{cls}-{vm_memory or 'default'}"
        names = [w["name"] for w in group]
        iteration_budget_seconds = sum(int(w.get("iteration_budget_seconds") or 0) for w in group)
        units.append(
            HeliosUnit(
                key=key,
                classes=[cls],
                names=names,
                vm_memory=vm_memory,
                iteration_budget_seconds=iteration_budget_seconds,
            )
        )
    return units


def workload_bench_command() -> list[str]:
    """The one harness, this checkout's, whatever image it is timing."""
    cli = helios_cli_bin()
    if cli.is_file() and os.access(cli, os.X_OK):
        return [str(cli), "bench", "workload"]
    return ["cargo", "run", "--release", "-p", "helios-cli", "--", "bench", "workload"]


def inspector_bin() -> Path:
    return Path(
        os.environ.get(
            "HELIOS_INSPECTOR_BIN", str(repo_root() / "target" / "release" / "helios")
        )
    )


def helios_cli_bin() -> Path:
    return Path(
        os.environ.get("HELIOS_CLI_BIN", str(repo_root() / "target" / "release" / "helios-cli"))
    )


def instruction_profile_requested() -> bool:
    """Whether the run asked for instruction-address sampling.

    `HELIOS_BENCH_INSTRUCTION_PROFILE=1` asks for it; unset or `0` does not,
    and any other value is refused rather than guessed at.
    """
    value = os.environ.get("HELIOS_BENCH_INSTRUCTION_PROFILE", "0")
    if value not in ("0", "1"):
        raise SystemExit(f"HELIOS_BENCH_INSTRUCTION_PROFILE must be 0 or 1, got {value!r}")
    return value == "1"


def samples_instructions(arch: str) -> bool:
    """Whether this run samples every Helios boot at the instruction level.

    Every boot, of every image: a paired run samples both columns or
    neither (#475).
    """
    return instruction_profile_requested() and arch in INSTRUCTION_SAMPLING_ARCHES


def require_instruction_sampling(image: HeliosImage, arch: str) -> None:
    """Refuses an image whose own tooling cannot sample its guest.

    An image is booted by the inspector its own checkout compiled (#356),
    so whether its guest can be sampled is that inspector's to answer: one
    built from a checkout that predates the sampler does not take the
    option, and its guest has no sampler to start. Asked before the first
    boot, so the refusal names the reason instead of the first boot dying
    on an option it does not know.
    """
    inspector, _ = image_tools(image)
    env = os.environ.copy()
    env["HELIOS_WORKSPACE_ROOT"] = str(image.workspace_root)
    argv = [str(inspector), "vm", "--arch", arch, "workload-bench", "--help"]
    completed = subprocess.run(
        argv,
        cwd=repo_root(),
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=INSPECTOR_HELP_TIMEOUT_SECONDS,
    )
    if completed.returncode != 0:
        raise HeliosRunFailed(
            f"{shlex.join(argv)} for image {image.name!r} exited with status "
            f"{completed.returncode}: {completed.stderr.strip()}"
        )
    if INSTRUCTION_PROFILE_OPTION not in completed.stdout.split():
        raise AsymmetricInstructionSampling(
            f"instruction sampling was asked for, and the {image.name} image cannot be "
            f"sampled: its own inspector {inspector}, built from {image.workspace_root}, "
            f"does not take {INSTRUCTION_PROFILE_OPTION}, so that checkout predates the "
            "sampler. Sampling the other image alone would time the sampler as part of "
            "the change (#475): pair against a ref that carries the sampler, or run "
            "without instruction sampling"
        )


def sampled_boot(image: HeliosImage, profile: Path, stderr_lines: list[str]) -> SampledBoot:
    """What the inspector of a finished sampled boot said it captured.

    A boot that finished without saying so was not shown to be sampled,
    and a column with such a boot cannot stand beside one that was.
    """
    reports = [
        match
        for match in map(INSTRUCTION_PROFILE_REPORT.match, stderr_lines)
        if match is not None and match.group("path") == str(profile)
    ]
    if len(reports) != 1:
        raise AsymmetricInstructionSampling(
            f"a {image.name} boot was asked to sample into {profile} and finished with "
            f"{len(reports)} capture reports for it on its inspector's stderr instead of one, "
            "so this column's boots are not known to be sampled the way the other's are"
        )
    report = reports[0]
    return SampledBoot(
        period_nanos=int(report.group("period")),
        samples=int(report.group("samples")),
        dropped=int(report.group("dropped")),
    )


def write_sampling_record(image: HeliosImage, boots: list[SampledBoot]) -> None:
    """How this image's boots were sampled, beside its JSONL, for the report.

    Every boot of a run shares one period by the time this is written:
    `run_helios` refuses the first boot that reports another.
    """
    record = {
        "period_nanos": boots[0].period_nanos,
        "boots": len(boots),
        "samples": sum(boot.samples for boot in boots),
        "dropped": sum(boot.dropped for boot in boots),
    }
    (image.out_dir / INSTRUCTION_SAMPLING_RECORD).write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )


def own_checkout(image: HeliosImage) -> bool:
    """Whether `image` is built and booted by this checkout's tooling."""
    return image.workspace_root.resolve() == repo_root().resolve()


def image_tools(image: HeliosImage) -> tuple[Path, Path]:
    """The `helios-inspector`/`helios-cli` an image is built and booted by.

    The ones its own checkout compiles under `target/release`: the
    inspector and the guest speak helios-inspector-protocol, so the
    baseline of a pairing can only ever be served by the baseline ref's
    tooling — the candidate's decoder asking a baseline guest for a
    record the ref predates is the `DeserializeUnexpectedEnd` of #356's
    run 34551261487. The pins a process-level environment sets name
    *this* checkout's tools and so apply to its image only.
    """
    if own_checkout(image):
        return inspector_bin(), helios_cli_bin()
    release = image.workspace_root / "target" / "release"
    return release / "helios", release / "helios-cli"


def require_image_tools(image: HeliosImage) -> None:
    """Refuses an image whose own tooling the build did not leave behind.

    A baseline image is booted by the inspector and helios-cli its own
    checkout compiles — never by the candidate's, which is the skew of
    #356 — and one absent under the baseline's `target/release` means the
    pairing was asked to boot a guest it has no matching tooling for.
    Checked once after the builds rather than discovered inside a boot:
    the run has failed, not the workload.
    """
    if own_checkout(image):
        # This checkout's own tools, whose absence the script's own -x
        # check already refuses at the boot that needs them.
        return
    missing = [
        tool for tool in image_tools(image) if not (tool.is_file() and os.access(tool, os.X_OK))
    ]
    if missing:
        raise HeliosRunFailed(
            f"the {image.name} image is built and booted by the tooling its own checkout "
            f"compiles, and {missing[0]} does not exist or is not executable under "
            f"{image.workspace_root}"
        )


def harness_environment(image: HeliosImage, paired: bool) -> dict[str, str]:
    """What points one harness at one image's guest.

    `HELIOS_WORKSPACE_ROOT` is the checkout the inspector resolves the
    guest against: the kernel artifact, the prebuild manifest, the bootfs
    sources and the program manifests. The two binary pins are the other
    half of the same statement, and they are set only when there are two
    checkouts to confuse: with one, this checkout's layout already
    answers, and a lane that builds under another profile keeps doing so.
    Each image's pair names the tooling its own ref compiled — the
    candidate's inspector asking a baseline guest's protocol a question
    it predates is the skew of #356.
    """
    env = {"HELIOS_WORKSPACE_ROOT": str(image.workspace_root)}
    if paired:
        inspector, cli = image_tools(image)
        env["HELIOS_INSPECTOR_BIN"] = str(inspector)
        env["HELIOS_CLI_BIN"] = str(cli)
    # Set for the image that has one and cleared for the image that does
    # not: the caller's environment is inherited, and a leaked profile
    # would silently make a PGO pairing two PGO kernels.
    env["HELIOS_WORKLOAD_BENCH_PROFILE_USE"] = str(image.profile_use) if image.profile_use else ""
    env["HELIOS_WORKLOAD_BENCH_WITHOUT_KERNEL_PROFILE"] = "1" if image.without_kernel_profile else ""
    return env


def guest_artifact(image: HeliosImage, arch: str, accel: str | None = None) -> Path:
    """The guest kernel this image would boot.

    Asked of the image's own inspector rather than rebuilt here: the
    mapping from architecture and profile to Cargo target and artifact
    name is the inspector's, a second copy of it in this file would be a
    second thing to keep true, and the answer is only self-consistent
    when the build that produced the artifact and the question about it
    come from the same ref (#356).
    """
    inspector, _ = image_tools(image)
    env = os.environ.copy()
    env["HELIOS_WORKSPACE_ROOT"] = str(image.workspace_root)
    argv = [str(inspector), "vm", "--arch", arch, "--release"]
    if image.profile_use is not None:
        # The PGO kernel of a pairing is a different artifact in a
        # different directory, and this is what identifies it.
        argv.extend(["--profile-use", str(image.profile_use)])
    if image.without_kernel_profile:
        argv.append("--without-kernel-profile")
    if accel:
        # The lane's accelerator, for the same reason every boot names
        # it: a resolved command needs one, and rediscovering it here
        # could refuse on a host the boots are perfectly happy on.
        argv.extend(["--accel", accel])
    argv.append("kernel-path")
    completed = subprocess.run(
        argv,
        cwd=repo_root(),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise HeliosRunFailed(
            f"{inspector} vm kernel-path for image {image.name!r} exited with status "
            f"{completed.returncode}: {completed.stderr.strip()}"
        )
    return Path(completed.stdout.strip())


def guest_artifact_digest(
    image: HeliosImage, arch: str, accel: str | None = None
) -> tuple[Path, str]:
    path = guest_artifact(image, arch, accel)
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return path, digest.hexdigest()


def refuse_identical_images(
    images: list[HeliosImage], arch: str, accel: str | None = None
) -> None:
    """Refuses a paired run that would time one build twice."""
    seen: dict[str, tuple[str, Path]] = {}
    for image in images:
        path, digest = guest_artifact_digest(image, arch, accel)
        if digest in seen:
            other_name, other_path = seen[digest]
            raise IdenticalHeliosImages(
                f"images {other_name!r} and {image.name!r} are the same guest build "
                f"(sha256 {digest}): {other_path} and {path}. A paired run compares two "
                "guest images; there is no difference here to attribute to a commit or a build."
            )
        seen[digest] = (image.name, path)


def run_helios(
    manifest: Path,
    images: list[HeliosImage],
    iterations: int,
    workloads: list[dict],
    arch: str,
    accel: str | None,
    host_services: HostServices,
    timeout_seconds: int,
    side_timeout_seconds: int,
    build_timeout_seconds: int,
    skip_build: bool,
    control_workload: dict | None,
    keep_going: bool,
    shared_endpoints: HostEndpoints | None = None,
    unit_orders: dict[str, str] | None = None,
    *,
    profile_boot: bool,
) -> Path:
    """Times every image of the Helios side and returns the first image's JSONL.

    With `profile_boot`, every image then boots each unit it finished a
    second time, untimed, to produce the kernel profile and the perf
    metrics (#747). Those boots run after every timed boot and control of
    the run, and nothing they write is read as a timing. When one fails
    the rest still run under `keep_going`, and the run then ends in
    `ProfileBootFailed` with the timed records already on disk.
    """
    paired = len(images) > 1
    units = helios_units(workloads, paired)
    if unit_orders:
        # Stated for every unit or for none: a run whose caller ordered
        # some units and left the rest to the alternation would mix two
        # orderings whose balance nobody stated.
        keys = {unit.key for unit in units}
        if set(unit_orders) != keys:
            raise SystemExit(
                f"--helios-unit-order names {sorted(unit_orders)} and the run's units are "
                f"{sorted(keys)}; an order is given for every unit or for none"
            )

    # Every image is built once, before the budget starts and outside
    # every boot's share of it. A cold cargo cache is minutes of
    # compiling that has nothing to do with any workload, and charging it
    # to the first boot made the lane's outcome depend on the runner's
    # cache state: #153. A baseline image that will not build ends the
    # run here: a paired report without its baseline column is the one
    # thing the pairing exists to produce.
    if not skip_build:
        for image in images:
            build_helios(image, arch, accel, build_timeout_seconds, paired)

    for image in images:
        # A baseline image is booted by the tooling its own ref compiled;
        # a run that cannot produce it is refused before its first boot
        # rather than served by the candidate's (#356).
        require_image_tools(image)

    # Sampling is a property of the run, never of one image: every boot of
    # every image is sampled, or none is (#475). An image whose tooling
    # cannot sample is refused here, before any boot of either.
    sampling = samples_instructions(arch)
    if sampling:
        for image in images:
            require_instruction_sampling(image, arch)
    sampled: dict[str, list[SampledBoot]] = {image.name: [] for image in images}

    def record_sampled(image: HeliosImage, boot: SampledBoot | None) -> None:
        # The period is what the guest says its sampler ran at. Two images
        # whose kernels sample at different periods are not sampled alike
        # even though both were asked to be, so the first boot that
        # disagrees with any earlier one ends the run — the control boots
        # of both images come first, so that is before the suite proper.
        if boot is None:
            return
        for name, boots in sampled.items():
            if boots and boots[0].period_nanos != boot.period_nanos:
                raise AsymmetricInstructionSampling(
                    f"the {name} image's boots were sampled every {boots[0].period_nanos} ns "
                    f"and a {image.name} boot every {boot.period_nanos} ns: the two columns "
                    "do not carry the same sampler, so their difference would include it"
                )
        sampled[image.name].append(boot)

    if paired:
        # Before the first boot, not after the run: two images that turn
        # out to be one build make every number below a measurement of
        # the machine, and the report would not say so.
        refuse_identical_images(images, arch, accel)

    # The whole Helios side runs inside one budget, the way the Linux
    # side does. A guest that stops answering is bounded by the
    # inspector's own deadlines, but a boot that never reaches the
    # debugger is not, so without this a wedged boot holds the runner
    # until the CI job's own cap: run 33952047436 spent ninety-five of
    # its final minutes there.
    deadline = time.monotonic() + side_timeout_seconds

    def remaining() -> float:
        return deadline - time.monotonic()

    # Every boot of the side, the control runs included, shares one
    # budget as it goes: nothing is reserved up front, so the first boot
    # sees the whole of it and each later one sees what its predecessors
    # handed back.
    boots_left = side_boots(len(units), len(images), control_workload, profile_boot)

    def next_budget(min_budget: int = 0) -> int:
        nonlocal boots_left
        budget = class_budget(remaining(), boots_left, timeout_seconds, min_budget=min_budget)
        boots_left -= 1
        return budget

    def run_boot(
        image: HeliosImage,
        log: Path,
        classes: list[str],
        names: list[str],
        budget: int,
        profile_for: Path | None = None,
        vm_memory: str | None = None,
    ) -> None:
        scope = nullcontext(shared_endpoints) if shared_endpoints is not None else host_services.serve()
        with scope as endpoints:
            boot = run_helios_once(
                image,
                manifest,
                log,
                iterations,
                classes,
                names,
                arch,
                accel,
                endpoints.http_url,
                endpoints.tcp_host,
                endpoints.tcp_port,
                endpoints.tcp_upload_port,
                endpoints.tcp_echo_port,
                timeout_seconds=budget,
                keep_going=keep_going,
                paired=paired,
                profile_for=profile_for,
                vm_memory=vm_memory,
            )
        record_sampled(image, boot)

    def run_control(moment: str) -> None:
        # The control workload measures the machine, not Helios: the same
        # program before and after the suite bounds how much the host
        # drifted while the numbers in between were taken. It is the run's
        # own precondition, so losing it fails the run. Every image runs
        # it, so a paired report carries a noise floor from each.
        if control_workload is None:
            return
        for image in images:
            run_boot(image, image.control_log(moment), [], [control_workload["name"]], next_budget())

    try:
        run_control("before")
    except HeliosRunFailed as error:
        raise SystemExit(f"the control workload could not be measured: {error}") from error

    unit_logs: dict[str, list[Path]] = {image.name: [] for image in images}
    measured = dict.fromkeys((image.name for image in images), 0)
    first_refusal: dict[str, str] = {}
    lost = []
    for index, unit in enumerate(units):
        # Which image boots first alternates from unit to unit, so that
        # neither of them systematically holds the earlier slot of the
        # pair and any drift between the two boots cancels over the run
        # rather than accumulating on one side. A caller that repeats a
        # unit states its order instead: a reconfirm boots the images in
        # the reverse of the order the pass it repeats did.
        if unit_orders:
            forward = unit_orders[unit.key] == UNIT_ORDER_FORWARD
        else:
            forward = index % 2 == 0
        ordered = images if forward else list(reversed(images))
        for image in ordered:
            log = image.log(unit.key)
            budget = next_budget(min_budget=unit.min_budget(iterations))
            try:
                if budget <= 0:
                    raise HeliosRunFailed(
                        "the Helios side's budget was spent before this boot could run"
                    )
                run_boot(image, log, unit.classes, unit.names, budget, vm_memory=unit.vm_memory)
                measured[image.name] += 1
            except HeliosRunFailed as error:
                if not keep_going:
                    raise
                # One unit runs in one guest, so a guest this unit killed
                # costs this unit and no other. Whatever it managed to
                # write stays; the workloads it never reached become
                # failed cells naming the reason, and the next unit gets
                # a fresh guest.
                print(
                    f"helios image {image.name!r} unit {unit.key!r} did not finish; recording its "
                    f"unmeasured workloads as failed and continuing: {error}",
                    file=sys.stderr,
                    flush=True,
                )
                record_unmeasured(log, workloads, unit.names, str(error))
                lost.append(f"{image.name}/{unit.key}")
                first_refusal.setdefault(image.name, str(error))
            unit_logs[image.name].append(log)

    for image in images:
        with image.log().open("w", encoding="utf-8") as output_handle:
            for path in unit_logs[image.name]:
                if path.exists():
                    output_handle.write(path.read_text(encoding="utf-8"))

    for image in images:
        # An image that never booted has no run record, and the report
        # assembly meets that as a missing line in a file rather than as
        # what it is. The reason the first boot was refused is the reason
        # the run failed, so it is the one that gets reported.
        if measured[image.name] == 0:
            raise HeliosRunFailed(
                f"the {image.name!r} image measured nothing: not one of its "
                f"{len(units)} boots produced a record. The first was refused because "
                f"{first_refusal.get(image.name, 'no boot was attempted')}"
            )

    try:
        run_control("after")
    except HeliosRunFailed as error:
        raise SystemExit(f"the control workload could not be measured: {error}") from error
    if sampling:
        for image in images:
            write_sampling_record(image, sampled[image.name])
    if lost:
        print(
            "helios boots recorded as failed: " + ", ".join(lost),
            file=sys.stderr,
            flush=True,
        )

    if not profile_boot:
        for image in images:
            # A record left by an earlier run into this directory would
            # tell the report these artifacts came from a boot this run
            # did not take.
            (image.out_dir / PROFILE_BOOT_RECORD).unlink(missing_ok=True)
        return images[0].log()

    # The profile boots come last, so that nothing a timed boot or a
    # control measured sat behind a profiled one, and every timed record
    # of the run is already written when one of them can fail. A unit
    # whose timed boot was lost is not booted again: a guest that just
    # died on it would spend the budget a second time. Nothing a profile
    # boot writes is a timing: its own JSONL goes under `profile-boot/`,
    # where no reader looks, and only the kernel profile and the perf
    # metrics land beside the timed logs, under their names.
    profiled: dict[str, list[str]] = {image.name: [] for image in images}
    profile_failed: dict[str, dict[str, str]] = {image.name: {} for image in images}
    stopped = False
    for unit in units:
        for image in images:
            if stopped or f"{image.name}/{unit.key}" in lost:
                continue
            timed_log = image.log(unit.key)
            profile_log = image.out_dir / PROFILE_BOOT_DIR / timed_log.name
            profile_log.parent.mkdir(parents=True, exist_ok=True)
            try:
                budget = next_budget(min_budget=unit.min_budget(iterations))
                if budget <= 0:
                    raise HeliosRunFailed(
                        "the Helios side's budget was spent before this boot could run"
                    )
                run_boot(
                    image,
                    profile_log,
                    unit.classes,
                    unit.names,
                    budget,
                    timed_log,
                    vm_memory=unit.vm_memory,
                )
                profiled[image.name].append(unit.key)
            except HeliosRunFailed as error:
                print(
                    f"helios image {image.name!r} unit {unit.key!r}: the profile boot did not "
                    f"finish, so its kernel profile and perf metrics are missing: {error}",
                    file=sys.stderr,
                    flush=True,
                )
                profile_failed[image.name][unit.key] = str(error)
                # Without `keep_going` the first failure ends the run, the
                # way a lost timed boot does; with it, every other unit
                # still gets its profile before the run fails.
                stopped = not keep_going
    for image in images:
        (image.out_dir / PROFILE_BOOT_RECORD).write_text(
            json.dumps(
                {
                    "timed": False,
                    "iterations": iterations,
                    "units": profiled[image.name],
                    "failed": sorted(profile_failed[image.name]),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    failures = [
        f"{name}/{key}: {error}"
        for name, units_failed in profile_failed.items()
        for key, error in units_failed.items()
    ]
    if failures:
        raise ProfileBootFailed(
            "the profile boots of these units failed, so they have no kernel profile or perf "
            "metrics; every timed record of the run is complete: " + "; ".join(failures),
            images[0].log(),
        )
    return images[0].log()


def record_unmeasured(
    log: Path,
    workloads: list[dict],
    selected: list[str],
    error: str,
) -> None:
    """Appends a failure record for every selected workload the log misses.

    A workload with no record at all disappears from the report, which is
    the one outcome a published table must never have: a cell is either a
    number or a stated failure.
    """
    measured = set()
    if log.exists():
        with log.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                if record["type"] in ("summary", "failure"):
                    measured.add(record["workload"])
    by_name = {workload["name"]: workload for workload in workloads}
    with log.open("a", encoding="utf-8") as handle:
        for name in selected:
            if name in measured:
                continue
            workload = by_name[name]
            handle.write(
                json.dumps(
                    {
                        "type": "failure",
                        "workload": name,
                        "class": workload["class"],
                        "headline": bool(workload.get("headline", False)),
                        "runner": workload["runner"],
                        "error": error,
                    }
                )
                + "\n"
            )


def build_helios(
    image: HeliosImage, arch: str, accel: str | None, timeout_seconds: int, paired: bool
) -> None:
    """Builds the guest artifacts this image's boots reuse.

    Run through this checkout's harness with the image's workspace root
    and the image's own tooling, so the compile that produces a baseline
    guest — its `helios-cli kernel-prebuild` manifest included — is
    driven by the same ref's inspector that will boot it (#356). A
    baseline image whose checkout does not compile its tooling fails the
    run here, naming the checkout, rather than at its first boot.
    """
    env = os.environ.copy()
    env["HELIOS_WORKLOAD_BENCH_ARCH"] = arch
    if accel:
        env["HELIOS_WORKLOAD_BENCH_ACCEL"] = accel
    env["HELIOS_WORKLOAD_BENCH_BUILD_ONLY"] = "1"
    env.pop("HELIOS_WORKLOAD_BENCH_NO_BUILD", None)
    env.update(harness_environment(image, paired))
    try:
        run_isolated(
            workload_bench_command(),
            env=env,
            timeout_seconds=timeout_seconds,
            cwd=repo_root(),
        )
    except HeliosRunFailed as error:
        raise HeliosRunFailed(
            f"the {image.name} image is built and booted by the tooling its own checkout "
            f"compiles, and the build under {image.workspace_root} failed: {error}"
        ) from error


RUNTIME_DIR_IMAGE_SUFFIXES = (".img", ".fd", ".qcow2", ".iso")


def prune_runtime_dir_images(runtime_dir: Path) -> None:
    """Drop per-boot VM disk and firmware images once the guest has exited.

    `helios-cli bench workload` passes `--keep-runtime-dir` so bring-up logs and
    packet captures survive on disk for CI upload (`bench-runtime/**/*.log`
    and `bench-runtime/**/*.pcap`). Leaving `kernel.uefi.img` and `data.img`
    behind across 160+ boots in a paired suite (and its noise retry) fills a
    CI runner's disk before the retry finishes.
    """
    if not runtime_dir.is_dir():
        return
    for entry in runtime_dir.iterdir():
        if entry.is_file() and entry.suffix in RUNTIME_DIR_IMAGE_SUFFIXES:
            entry.unlink(missing_ok=True)


def run_helios_once(
    image: HeliosImage,
    manifest: Path,
    log: Path,
    iterations: int,
    classes: list[str],
    names: list[str],
    arch: str,
    accel: str | None,
    host_http_url: str | None,
    host_tcp_host: str | None,
    host_tcp_port: int | None,
    host_tcp_upload_port: int | None,
    host_tcp_echo_port: int | None,
    timeout_seconds: int,
    keep_going: bool,
    paired: bool,
    profile_for: Path | None = None,
    vm_memory: str | None = None,
) -> SampledBoot | None:
    """Boots `image` once for `names`; what its sampler captured, if it ran.

    A timed boot (`profile_for` is None) is asked for no profile of any
    kind, whatever its caller's environment names: the span profiler and
    the kernel counters would be inside every iteration (#747). The
    profile boot of the same unit passes the timed boot's log as
    `profile_for`; the kernel profile and the perf metrics are written
    under that log's name, so the artifacts keep one name however they
    were produced, and `log` is only where this boot's own, never-read
    records go. It does not sample instructions: the sampler stays a
    property of the timed boots, whose timings carry it.
    """
    env = os.environ.copy()
    if profile_for is None:
        for variable in TIMED_BOOT_PROFILE_VARIABLES:
            env[variable] = ""
    env["HELIOS_WORKLOAD_BENCH_ARCH"] = arch
    if vm_memory is not None:
        env["HELIOS_WORKLOAD_BENCH_VM_MEMORY"] = vm_memory
    if accel:
        # The inspector requires the profile's native accelerator when
        # nobody names one, so the lane's choice is passed down rather
        # than rediscovered per boot.
        env["HELIOS_WORKLOAD_BENCH_ACCEL"] = accel
    env["HELIOS_WORKLOAD_BENCH_ITERATIONS"] = str(iterations)
    # Absolute, because a paired run's baseline image reads it from
    # another checkout: both images answer the same manifest, and the one
    # the run was asked for is this checkout's.
    env["HELIOS_WORKLOAD_BENCH_MANIFEST"] = str(Path(manifest).resolve())
    env["HELIOS_WORKLOAD_BENCH_LOG"] = str(log)
    if profile_for is not None:
        env["HELIOS_WORKLOAD_BENCH_KERNEL_PROFILE_OUTPUT"] = str(
            profile_for.with_suffix(".kernel.folded")
        )
        env["HELIOS_WORKLOAD_BENCH_PERF_METRICS_OUTPUT"] = str(profile_for.with_suffix(".perf.json"))
    sampling = profile_for is None and samples_instructions(arch)
    profile = log.with_suffix(".pc.folded")
    if sampling:
        # Beside the scoped profile, the functions the processors were
        # executing, sampled at the instruction level. Opt-in only:
        # sampling raises every guest processor's timer rate tenfold, so a
        # sampled run is a diagnosis whose timings carry the sampler. Asked
        # of every image alike, the baseline's included, so that the two
        # columns of a pairing carry the same sampler and the comparison
        # between them stays like with like (#475); `run_helios` has
        # already refused an image whose own tooling cannot sample.
        env["HELIOS_WORKLOAD_BENCH_INSTRUCTION_PROFILE_OUTPUT"] = str(profile)
    boot_runtime_dir: Path | None = None
    runtime_dir = env.get("HELIOS_WORKLOAD_BENCH_RUNTIME_DIR")
    if runtime_dir:
        # One runtime directory per boot. `helios-cli bench workload` already puts
        # each invocation under `$(basename "${log%.jsonl}")`, so the driver
        # scopes by image name (a paired run boots the same unit under more
        # than one image) and puts profile boots under `profile-boot/` so
        # they do not share a directory with the timed boot whose log name
        # they match.
        base = Path(runtime_dir) / image.name
        if profile_for is not None:
            base = base / PROFILE_BOOT_DIR
        env["HELIOS_WORKLOAD_BENCH_RUNTIME_DIR"] = str(base)
        boot_runtime_dir = base / log.name.removesuffix(".jsonl")
    if classes:
        env["HELIOS_WORKLOAD_BENCH_CLASSES"] = ",".join(classes)
    if names:
        env["HELIOS_WORKLOAD_BENCH_WORKLOADS"] = ",".join(names)
    if host_http_url:
        env["HELIOS_WORKLOAD_BENCH_HOST_HTTP_URL"] = host_http_url
    if host_tcp_host:
        env["HELIOS_WORKLOAD_BENCH_HOST_TCP_HOST"] = host_tcp_host
    if host_tcp_port is not None:
        env["HELIOS_WORKLOAD_BENCH_HOST_TCP_PORT"] = str(host_tcp_port)
    if host_tcp_upload_port is not None:
        env["HELIOS_WORKLOAD_BENCH_HOST_TCP_UPLOAD_PORT"] = str(host_tcp_upload_port)
    if host_tcp_echo_port is not None:
        env["HELIOS_WORKLOAD_BENCH_HOST_TCP_ECHO_PORT"] = str(host_tcp_echo_port)
    if keep_going:
        env["HELIOS_WORKLOAD_BENCH_KEEP_GOING"] = "1"
    # Everything this boot needs was built before the budget started.
    env["HELIOS_WORKLOAD_BENCH_NO_BUILD"] = "1"
    env.pop("HELIOS_WORKLOAD_BENCH_BUILD_ONLY", None)
    env.update(harness_environment(image, paired))
    stderr_lines: list[str] | None = [] if sampling else None
    try:
        run_isolated(
            workload_bench_command(),
            env=env,
            timeout_seconds=timeout_seconds,
            cwd=repo_root(),
            stderr_lines=stderr_lines,
        )
    finally:
        if boot_runtime_dir is not None:
            prune_runtime_dir_images(boot_runtime_dir)
    if stderr_lines is None:
        return None
    return sampled_boot(image, profile, stderr_lines)


def run_linux(
    manifest: Path,
    out_dir: Path,
    iterations: int,
    workloads: list[dict],
    fedora_image_url: str,
    fedora_image_sha256: str,
    linux_vm_dir: Path,
    linux_vm_qemu_bin: str,
    linux_vm_ssh_port: int | None,
    linux_vm_memory: str,
    linux_vm_smp: int,
    linux_vm_disk_size: str,
    linux_vm_setup_timeout_seconds: int,
    host_http_url: str | None,
    host_tcp_host: str | None,
    linux_tcp_port: int | None,
    linux_tcp_upload_port: int | None,
    linux_tcp_echo_port: int | None,
    quickjs_source_archive: Path | None,
    wasmtime_linux_bin: Path | None,
    wasmtime_linux_archive: Path | None,
    guest_arch: str,
    accel: str | None,
    native_bin_dir: Path | None,
    control_workload: dict | None,
    keep_going: bool,
    compiler_plugin_wasm: Path | None,
    compiler: runner.CompilerRequest,
) -> tuple[Path | None, Path | None, dict]:
    return run_fedora_qemu_linux(
        repo_root(),
        out_dir,
        iterations,
        workloads,
        fedora_image_url,
        fedora_image_sha256,
        linux_vm_dir,
        linux_vm_qemu_bin,
        linux_vm_ssh_port,
        linux_vm_memory,
        linux_vm_smp,
        linux_vm_disk_size,
        linux_vm_setup_timeout_seconds,
        host_http_url,
        host_tcp_host,
        linux_tcp_port,
        linux_tcp_upload_port,
        linux_tcp_echo_port,
        quickjs_source_archive,
        wasmtime_linux_bin,
        wasmtime_linux_archive,
        guest_arch=guest_arch,
        accel=accel,
        native_bin_dir=native_bin_dir,
        control_workload=control_workload,
        keep_going=keep_going,
        compiler_plugin_wasm=compiler_plugin_wasm,
        compiler=compiler,
    )


def run_wasmtime_profiles(
    manifest: Path,
    out_dir: Path,
    workload_names: list[str],
    mode: str,
    host_http_url: str | None,
    wasmtime_bin: str,
    no_flamegraph: bool,
    guest_interval: str,
    perf_event: str,
) -> list[Path]:
    outputs = []
    for workload_name in workload_names:
        profile_out = out_dir / f"wasmtime-profile-{workload_name}-{mode}"
        command = [
            "tools/wasi-apps/wasmtime-profile.sh",
            "--manifest",
            str(manifest),
            "--workload",
            workload_name,
            "--mode",
            mode,
            "--out-dir",
            str(profile_out),
            "--wasmtime-bin",
            wasmtime_bin,
            "--guest-interval",
            guest_interval,
            "--perf-event",
            perf_event,
        ]
        if host_http_url:
            command.extend(["--host-http-url", host_http_url])
        if no_flamegraph:
            command.append("--no-flamegraph")
        run(command)
        outputs.append(profile_out / "wasmtime-profile.json")
    return outputs


def parse_jsonl(path: Path | None) -> tuple[dict, dict[str, dict]]:
    if path is None or not path.exists():
        return {}, {}
    run_record = {}
    summaries = {}
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            if record["type"] == "run":
                run_record = record
            if record["type"] == "summary":
                summaries[record["workload"]] = record
    return run_record, summaries


def guest_isa_level_name(run_record: dict) -> str:
    """The ISA level name a Helios side's `run` record says its guest compiled for.

    The record's `level` and `extras` are the name split at its `+`
    (`IsaLevel::base_name` and `IsaLevel::extras` in `artifact/src/isa.rs`), so
    joining them gives the exact name the kernel sends the compiler plugin.
    """
    guest_isa = run_record.get("guest_isa")
    if guest_isa is None:
        raise SystemExit(
            "the Helios run record carries no `guest_isa`, so the ISA level the Linux compile asks for "
            "is not known"
        )
    return "+".join([guest_isa["level"], *guest_isa["extras"]])


def parse_linux_jsonl(path: Path | None) -> dict[str, dict]:
    """Per-workload summaries of one Linux side, keyed by workload name.

    ``median`` is kept in seconds because that is the unit every comparison
    below derives its milliseconds from.
    """
    if path is None or not path.exists():
        return {}
    summaries: dict[str, dict] = {}
    metrics: dict[str, list[dict]] = {}
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            if record["type"] == "iteration":
                metrics.setdefault(record["workload"], []).append(record["metrics"])
            if record["type"] == "summary":
                summaries[record["workload"]] = {
                    "median": record["median_elapsed_ms"] / 1000.0,
                    "elapsed_ms": record["elapsed_ms"],
                    "metrics": metrics.get(record["workload"], []),
                }
    return summaries


def read_profile_boot_record(helios_jsonl: Path | None) -> dict | None:
    """What the run's profile boots booted, or None when it took none."""
    if helios_jsonl is None:
        return None
    record = helios_jsonl.parent / PROFILE_BOOT_RECORD
    if not record.is_file():
        return None
    return json.loads(record.read_text(encoding="utf-8"))


def helios_perf_metric_paths(helios_jsonl: Path | None) -> list[Path]:
    if helios_jsonl is None:
        return []
    return sorted(helios_jsonl.parent.glob("helios*.perf.json"))


def render_helios_kernel_flamegraphs(helios_jsonl: Path | None) -> list[Path]:
    if helios_jsonl is None:
        return []
    profile_paths = sorted(helios_jsonl.parent.glob("helios*.kernel.folded"))
    if not profile_paths:
        return []
    flamegraph = shutil.which("inferno-flamegraph")
    if flamegraph is None:
        raise SystemExit(
            "inferno-flamegraph is required to render Helios kernel flamegraphs; install the `inferno` cargo package"
        )
    outputs = []
    for profile_path in profile_paths:
        output = profile_path.with_suffix(".flamegraph.svg")
        with output.open("w", encoding="utf-8") as handle:
            subprocess.run(
                [flamegraph, str(profile_path)],
                cwd=repo_root(),
                stdout=handle,
                check=True,
            )
        outputs.append(output)
    return outputs


def folded_profile_top_rows(profile_path: Path, limit: int) -> list[dict]:
    rows = []
    total = 0
    with profile_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            stack, raw_value = line.rsplit(" ", 1)
            value = int(raw_value)
            total += value
            rows.append({"stack": stack, "nanos": value})
    if total == 0:
        return []
    rows.sort(key=lambda row: row["nanos"], reverse=True)
    return [
        {
            "stack": row["stack"],
            "nanos": row["nanos"],
            "percent": row["nanos"] * 100.0 / total,
            "source": profile_path,
        }
        for row in rows[:limit]
    ]


def helios_kernel_profile_top_rows(helios_jsonl: Path | None, limit: int = 12) -> list[dict]:
    if helios_jsonl is None:
        return []
    rows = []
    for profile_path in sorted(helios_jsonl.parent.glob("helios*.kernel.folded")):
        rows.extend(folded_profile_top_rows(profile_path, limit))
    rows.sort(key=lambda row: row["nanos"], reverse=True)
    return rows[:limit]


def parse_perf_metrics(paths: list[Path]) -> list[dict]:
    samples = []
    for path in paths:
        if not path.exists():
            continue
        with path.open("r", encoding="utf-8") as handle:
            for sample in json.load(handle):
                sample = dict(sample)
                sample["_source"] = path
                samples.append(sample)
    return samples


def metric_field(sample: dict, name: str) -> int | str | None:
    return sample.get(name, sample.get(name.replace("_", "-")))


def metric_u64(sample: dict, name: str) -> int:
    value = metric_field(sample, name)
    return int(value) if value is not None else 0


def metric_name(sample: dict) -> str:
    value = metric_field(sample, "name")
    return str(value) if value is not None else ""


def network_perf_rows(paths: list[Path]) -> list[dict]:
    rows = []
    for sample in parse_perf_metrics(paths):
        name = metric_name(sample)
        if not name.startswith("kernel;network;"):
            continue
        total_nanos = metric_u64(sample, "total_nanos")
        total_bytes = metric_u64(sample, "total_bytes")
        total_reference_cycles = metric_u64(sample, "total_reference_cycles")
        rows.append(
            {
                "name": name,
                "events": metric_u64(sample, "total_events"),
                "nanos": total_nanos,
                "bytes": total_bytes,
                "reference_cycles": total_reference_cycles,
                "nanos_per_event": average_or_none(
                    total_nanos,
                    metric_u64(sample, "total_events"),
                ),
                "bytes_per_event": average_or_none(
                    total_bytes,
                    metric_u64(sample, "total_events"),
                ),
                "reference_cycles_per_event": average_or_none(
                    total_reference_cycles,
                    metric_u64(sample, "total_events"),
                ),
                "mib_s": throughput_mib_s(total_bytes, total_nanos / 1_000_000.0),
                "source": sample["_source"],
            }
        )
    rows.sort(key=lambda row: row["nanos"], reverse=True)
    return rows


def component_heap_rows(paths: list[Path]) -> list[dict]:
    rows = []
    for sample in parse_perf_metrics(paths):
        name = metric_name(sample)
        if not name.startswith("kernel;component-host-heap;"):
            continue
        total_bytes = metric_u64(sample, "total_bytes")
        total_events = metric_u64(sample, "total_events")
        rows.append(
            {
                "name": name,
                "events": total_events,
                "bytes": total_bytes,
                "bytes_per_event": average_or_none(total_bytes, total_events),
                "source": sample["_source"],
            }
        )
    rows.sort(key=lambda row: (row["bytes"], row["events"]), reverse=True)
    return rows


def average_or_none(total: int, count: int) -> float | None:
    if count == 0:
        return None
    return total / count


def artifact_provenance(manifest: dict, workloads: list[dict]) -> list[dict]:
    boot_path = repo_root() / "tools/wasi-apps/boot-artifacts.toml"
    with boot_path.open("rb") as handle:
        boot = tomllib.load(handle)
    needed = {"dash"}
    for workload in workloads:
        needed.update(workload.get("boot_programs", []))
        if workload["runner"] == "helios-aot":
            needed.add("curl")
    artifacts = []
    for artifact in boot.get("artifact", []):
        if artifact["command"] not in needed:
            continue
        artifacts.append(
            {
                "command": artifact["command"],
                "package": artifact["package"],
                "version": artifact["version"],
                "source": artifact["source_url"],
                "wasm": artifact["source"],
            }
        )
    return artifacts


def wasm_uses_simd(path: Path) -> bool:
    try:
        return fedora_wasm_uses_simd(repo_root(), path)
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"failed to inspect wasm artifact for SIMD: {path}") from error


def wasm_simd_provenance(manifest: dict, workloads: list[dict]) -> list[dict]:
    provenance = []
    for artifact in artifact_provenance(manifest, workloads):
        wasm_path = repo_root() / artifact["wasm"]
        provenance.append(
            {
                "command": artifact["command"],
                "wasm": artifact["wasm"],
                "uses_simd": wasm_uses_simd(wasm_path),
            }
        )
    return provenance


def quickjs_simd_fairness(linux_provenance: dict | None) -> dict | None:
    if not linux_provenance or "quickjs_native_policy_id" not in linux_provenance:
        return None
    return {
        "wasm_path": linux_provenance["quickjs_wasm_path"],
        "wasm_uses_simd": linux_provenance["quickjs_wasm_uses_simd"],
        "native_policy_id": linux_provenance["quickjs_native_policy_id"],
        "native_c_flags_release": linux_provenance["quickjs_native_c_flags_release"],
        "native_simd_policy": linux_provenance["quickjs_native_simd_policy"],
        "baseline_strategy": linux_provenance["quickjs_baseline_strategy"],
    }


def ratio(helios_ms: int | None, linux_seconds: float | None) -> str:
    if helios_ms is None or linux_seconds is None:
        return "n/a"
    linux_ms = linux_seconds * 1000.0
    if linux_ms == 0:
        return "n/a"
    return f"{helios_ms / linux_ms:.2f}x"


def comparison_rows(
    workloads: list[dict],
    helios: dict[str, dict],
    linux: dict[str, dict],
    wasmtime_linux: dict[str, dict],
) -> list[dict]:
    rows = []
    for workload in workloads:
        helios_summary = helios.get(workload["name"])
        linux_summary = linux.get(workload["name"])
        wasmtime_summary = wasmtime_linux.get(workload["name"])
        helios_ms = helios_summary.get("median_elapsed_ms") if helios_summary else None
        linux_seconds = linux_summary.get("median") if linux_summary else None
        wasmtime_seconds = wasmtime_summary.get("median") if wasmtime_summary else None
        throughput_bytes = workload.get("throughput_bytes")
        rows.append(
            {
                "name": workload["name"],
                "class": workload["class"],
                "helios_ms": helios_ms,
                "linux_ms": linux_seconds * 1000.0 if linux_seconds is not None else None,
                "wasmtime_linux_ms": wasmtime_seconds * 1000.0
                if wasmtime_seconds is not None
                else None,
                "throughput_bytes": throughput_bytes,
            }
        )
    return rows


def comparison_summary(
    workloads: list[dict],
    helios: dict[str, dict],
    linux: dict[str, dict],
    wasmtime_linux: dict[str, dict],
) -> list[dict]:
    summary = []
    for workload in workloads:
        helios_summary = helios.get(workload["name"])
        linux_summary = linux.get(workload["name"])
        wasmtime_summary = wasmtime_linux.get(workload["name"])
        helios_ms = helios_summary.get("median_elapsed_ms") if helios_summary else None
        linux_seconds = linux_summary.get("median") if linux_summary else None
        linux_ms = linux_seconds * 1000.0 if linux_seconds is not None else None
        wasmtime_seconds = wasmtime_summary.get("median") if wasmtime_summary else None
        wasmtime_ms = wasmtime_seconds * 1000.0 if wasmtime_seconds is not None else None
        byte_count = workload.get("throughput_bytes")
        ratio_value = helios_ms / linux_ms if helios_ms is not None and linux_ms else None
        wasmtime_ratio_value = (
            helios_ms / wasmtime_ms
            if helios_ms is not None and wasmtime_ms
            else None
        )
        summary.append(
            {
                "name": workload["name"],
                "class": workload["class"],
                "helios_median_ms": helios_ms,
                "linux_median_ms": linux_ms,
                "wasmtime_linux_median_ms": wasmtime_ms,
                "helios_to_linux_ratio": ratio_value,
                "helios_to_wasmtime_linux_ratio": wasmtime_ratio_value,
                "helios_beats_wasmtime_linux": (
                    helios_ms < wasmtime_ms
                    if helios_ms is not None and wasmtime_ms is not None
                    else None
                ),
                "throughput_bytes": byte_count,
                "helios_mib_per_second": throughput_mib_s(byte_count, helios_ms),
                "linux_mib_per_second": throughput_mib_s(byte_count, linux_ms),
                "wasmtime_linux_mib_per_second": throughput_mib_s(byte_count, wasmtime_ms),
                "helios_validation_ok": bool(
                    helios_summary and helios_summary["validation"]["ok"]
                ),
            }
        )
    return summary


def write_summary_json(
    path: Path,
    manifest: dict,
    workloads: list[dict],
    run_record: dict,
    helios: dict[str, dict],
    linux: dict[str, dict],
    wasmtime_linux: dict[str, dict],
    linux_provenance: dict | None,
    host_load: dict,
    network_perf: list[dict],
    component_heap: list[dict],
    helios_kernel_flamegraphs: list[Path],
    helios_kernel_profile_top: list[dict],
    helios_profile_boot: dict | None,
) -> None:
    payload = {
        "schema_version": 1,
        "helios_git_sha": run_record.get("git_sha", git_sha()),
        "linux_baseline": linux_provenance,
        "wasmtime_linux_baseline": {
            "kind": (
                f"wasmtime-on-{linux_provenance['kind']}" if linux_provenance else "not-run"
            ),
            "release": (linux_provenance or {}).get("wasmtime_linux_release"),
            "workloads": [
                workload["name"]
                for workload in runner.workloads_with_counterpart(workloads, "linux_wasmtime")
            ],
        },
        "vm": run_record.get("vm"),
        "host": {
            "cpu": host_cpu(),
            "logical_cpus": os.cpu_count(),
            "memory": host_memory(),
            "load": host_load["load"],
            "top_cpu_processes": host_load["top_cpu_processes"],
        },
        "workloads": comparison_summary(workloads, helios, linux, wasmtime_linux),
        "network_hotspots": [
            {
                "name": row["name"],
                "events": row["events"],
                "total_bytes": row["bytes"],
                "total_nanos": row["nanos"],
                "total_reference_cycles": row["reference_cycles"],
                "nanos_per_event": row["nanos_per_event"],
                "bytes_per_event": row["bytes_per_event"],
                "reference_cycles_per_event": row["reference_cycles_per_event"],
                "mib_per_second": row["mib_s"],
                "source": str(row["source"]),
            }
            for row in network_perf[:16]
        ],
        "component_host_heap_hotspots": [
            {
                "name": row["name"],
                "events": row["events"],
                "total_bytes": row["bytes"],
                "bytes_per_event": row["bytes_per_event"],
                "source": str(row["source"]),
            }
            for row in component_heap[:16]
        ],
        "wasm_simd": wasm_simd_provenance(manifest, workloads),
        "quickjs_simd_fairness": quickjs_simd_fairness(linux_provenance),
        # Which boot the kernel profile, the flamegraphs and the perf
        # metrics above came from: an untimed second boot of the same
        # workloads (#747), or null when the run took no profile boot.
        "helios_profile_boot": helios_profile_boot,
        "helios_kernel_flamegraphs": [str(path) for path in helios_kernel_flamegraphs],
        "helios_kernel_profile_top": [
            {
                "stack": row["stack"],
                "total_nanos": row["nanos"],
                "percent": row["percent"],
                "source": str(row["source"]),
            }
            for row in helios_kernel_profile_top
        ],
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def throughput_mib_s(byte_count: int | None, elapsed_ms: float | None) -> float | None:
    if byte_count is None or elapsed_ms is None or elapsed_ms == 0:
        return None
    return (byte_count / (1024.0 * 1024.0)) / (elapsed_ms / 1000.0)


def throughput_pair(
    workload: dict,
    helios_ms: int | None,
    linux_seconds: float | None,
    wasmtime_seconds: float | None,
) -> str:
    byte_count = workload.get("throughput_bytes")
    helios_rate = throughput_mib_s(byte_count, helios_ms)
    linux_rate = throughput_mib_s(
        byte_count,
        linux_seconds * 1000.0 if linux_seconds is not None else None,
    )
    wasmtime_rate = throughput_mib_s(
        byte_count,
        wasmtime_seconds * 1000.0 if wasmtime_seconds is not None else None,
    )
    helios_text = "n/a" if helios_rate is None else f"{helios_rate:.1f} MiB/s"
    linux_text = "n/a" if linux_rate is None else f"{linux_rate:.1f} MiB/s"
    wasmtime_text = "n/a" if wasmtime_rate is None else f"{wasmtime_rate:.1f} MiB/s"
    if byte_count is None:
        return "n/a"
    return f"H {helios_text} / L {linux_text} / W {wasmtime_text}"


def linux_baseline_label(linux_provenance: dict | None) -> str:
    """Name the guest both Linux lanes ran in, as recorded by the VM itself."""
    if not linux_provenance:
        return "the Fedora QEMU Linux guest"
    return f"the {linux_provenance['kind']} guest"


def write_svg(path: Path, rows: list[dict], baseline_label: str) -> None:
    drawable_rows = [
        row
        for row in rows
        if row["helios_ms"] is not None
        or row["linux_ms"] is not None
        or row["wasmtime_linux_ms"] is not None
    ]
    if not drawable_rows:
        return
    width = 1180
    left = 180
    right = 190
    top = 70
    row_height = 68
    bar_height = 14
    gap = 4
    max_ms = max(
        value
        for row in drawable_rows
        for value in [row["helios_ms"], row["linux_ms"], row["wasmtime_linux_ms"]]
        if value is not None
    )
    max_ms = max(max_ms, 1.0)
    height = top + row_height * len(drawable_rows) + 70
    chart_width = width - left - right
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<text x="32" y="34" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="22" font-weight="700" fill="#111827">Helios vs Fedora Native vs Fedora Wasmtime</text>',
        f'<text x="32" y="58" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="13" fill="#4b5563">Lower is better. Both baselines run inside {html.escape(baseline_label)}.</text>',
        f'<line x1="{left}" y1="{top - 14}" x2="{left + chart_width}" y2="{top - 14}" stroke="#d1d5db" stroke-width="1"/>',
        f'<text x="{left}" y="{top - 22}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="12" fill="#6b7280">0 ms</text>',
        f'<text x="{left + chart_width - 64}" y="{top - 22}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="12" fill="#6b7280">{max_ms:.1f} ms</text>',
        f'<rect x="{width - 390}" y="28" width="14" height="14" fill="#2563eb" rx="2"/>',
        f'<text x="{width - 370}" y="40" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="13" fill="#374151">Helios</text>',
        f'<rect x="{width - 295}" y="28" width="14" height="14" fill="#f97316" rx="2"/>',
        f'<text x="{width - 275}" y="40" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="13" fill="#374151">Fedora native</text>',
        f'<rect x="{width - 165}" y="28" width="14" height="14" fill="#10b981" rx="2"/>',
        f'<text x="{width - 145}" y="40" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="13" fill="#374151">Wasmtime</text>',
    ]
    previous_class = None
    for index, row in enumerate(drawable_rows):
        y = top + index * row_height
        if row["class"] != previous_class:
            lines.append(
                f'<text x="32" y="{y + 2}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="11" font-weight="700" fill="#6b7280">{html.escape(row["class"].upper())}</text>'
            )
            previous_class = row["class"]
        name = html.escape(row["name"])
        lines.append(
            f'<text x="32" y="{y + 26}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="14" fill="#111827">{name}</text>'
        )
        for offset, key, color in [
            (12, "helios_ms", "#2563eb"),
            (12 + bar_height + gap, "linux_ms", "#f97316"),
            (12 + (bar_height + gap) * 2, "wasmtime_linux_ms", "#10b981"),
        ]:
            value = row[key]
            label = "n/a" if value is None else f"{value:.2f} ms"
            bar_width = 0 if value is None else max(1, value / max_ms * chart_width)
            lines.append(
                f'<rect x="{left}" y="{y + offset}" width="{bar_width:.1f}" height="{bar_height}" fill="{color}" rx="3"/>'
            )
            lines.append(
                f'<text x="{left + bar_width + 8:.1f}" y="{y + offset + 12}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="12" fill="#374151">{label}</text>'
            )
        helios_ms = row["helios_ms"]
        linux_ms = row["linux_ms"]
        wasmtime_ms = row["wasmtime_linux_ms"]
        linux_ratio = "n/a" if helios_ms is None or linux_ms in (None, 0) else f"L {helios_ms / linux_ms:.2f}x"
        wasmtime_ratio = (
            "W n/a"
            if helios_ms is None or wasmtime_ms in (None, 0)
            else f"W {helios_ms / wasmtime_ms:.2f}x"
        )
        ratio_text = f"{linux_ratio} / {wasmtime_ratio}"
        lines.append(
            f'<text x="{width - 160}" y="{y + 38}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="12" font-weight="700" fill="#111827">{ratio_text}</text>'
        )
    lines.append("</svg>")
    path.write_text("\n".join(lines), encoding="utf-8")


def write_throughput_svg(path: Path, rows: list[dict]) -> bool:
    drawable_rows = []
    for row in rows:
        helios_rate = throughput_mib_s(row["throughput_bytes"], row["helios_ms"])
        linux_rate = throughput_mib_s(row["throughput_bytes"], row["linux_ms"])
        wasmtime_rate = throughput_mib_s(row["throughput_bytes"], row["wasmtime_linux_ms"])
        if helios_rate is None and linux_rate is None and wasmtime_rate is None:
            continue
        drawable_rows.append(
            {
                **row,
                "helios_rate": helios_rate,
                "linux_rate": linux_rate,
                "wasmtime_linux_rate": wasmtime_rate,
            }
        )
    if not drawable_rows:
        return False

    width = 1180
    left = 220
    right = 190
    top = 74
    row_height = 72
    bar_height = 15
    gap = 5
    max_rate = max(
        value
        for row in drawable_rows
        for value in [row["helios_rate"], row["linux_rate"], row["wasmtime_linux_rate"]]
        if value is not None
    )
    max_rate = max(max_rate, 1.0)
    height = top + row_height * len(drawable_rows) + 70
    chart_width = width - left - right
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<text x="32" y="34" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="22" font-weight="700" fill="#111827">Local Network Throughput</text>',
        '<text x="32" y="58" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="13" fill="#4b5563">Higher is better. Payloads are generated on the host and reached through QEMU user/virtio-net; no external network is used.</text>',
        f'<line x1="{left}" y1="{top - 14}" x2="{left + chart_width}" y2="{top - 14}" stroke="#d1d5db" stroke-width="1"/>',
        f'<text x="{left}" y="{top - 22}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="12" fill="#6b7280">0 MiB/s</text>',
        f'<text x="{left + chart_width - 86}" y="{top - 22}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="12" fill="#6b7280">{max_rate:.1f} MiB/s</text>',
        f'<rect x="{width - 390}" y="28" width="14" height="14" fill="#2563eb" rx="2"/>',
        f'<text x="{width - 370}" y="40" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="13" fill="#374151">Helios</text>',
        f'<rect x="{width - 295}" y="28" width="14" height="14" fill="#f97316" rx="2"/>',
        f'<text x="{width - 275}" y="40" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="13" fill="#374151">Fedora native</text>',
        f'<rect x="{width - 165}" y="28" width="14" height="14" fill="#10b981" rx="2"/>',
        f'<text x="{width - 145}" y="40" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="13" fill="#374151">Wasmtime</text>',
    ]
    for index, row in enumerate(drawable_rows):
        y = top + index * row_height
        name = html.escape(row["name"])
        payload_mib = row["throughput_bytes"] / (1024 * 1024)
        lines.append(
            f'<text x="32" y="{y + 28}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="14" fill="#111827">{name}</text>'
        )
        lines.append(
            f'<text x="32" y="{y + 45}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="11" fill="#6b7280">{payload_mib:.0f} MiB local payload</text>'
        )
        for offset, key, color in [
            (12, "helios_rate", "#2563eb"),
            (12 + bar_height + gap, "linux_rate", "#f97316"),
            (12 + (bar_height + gap) * 2, "wasmtime_linux_rate", "#10b981"),
        ]:
            value = row[key]
            label = "n/a" if value is None else f"{value:.1f} MiB/s"
            bar_width = 0 if value is None else max(1, value / max_rate * chart_width)
            lines.append(
                f'<rect x="{left}" y="{y + offset}" width="{bar_width:.1f}" height="{bar_height}" fill="{color}" rx="3"/>'
            )
            lines.append(
                f'<text x="{left + bar_width + 8:.1f}" y="{y + offset + 13}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="12" fill="#374151">{label}</text>'
            )
        helios_rate = row["helios_rate"]
        linux_rate = row["linux_rate"]
        wasmtime_rate = row["wasmtime_linux_rate"]
        linux_ratio = (
            "L n/a"
            if helios_rate is None or linux_rate in (None, 0)
            else f"L {helios_rate / linux_rate:.2f}x"
        )
        wasmtime_ratio = (
            "W n/a"
            if helios_rate is None or wasmtime_rate in (None, 0)
            else f"W {helios_rate / wasmtime_rate:.2f}x"
        )
        ratio_text = f"{linux_ratio} / {wasmtime_ratio}"
        lines.append(
            f'<text x="{width - 160}" y="{y + 40}" font-family="ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="12" font-weight="700" fill="#111827">{ratio_text}</text>'
        )
    lines.append("</svg>")
    path.write_text("\n".join(lines), encoding="utf-8")
    return True


def write_report(
    path: Path,
    manifest: dict,
    workloads: list[dict],
    helios_jsonl: Path | None,
    linux_json: Path | None,
    wasmtime_linux_json: Path | None,
    linux_provenance: dict | None,
    host_load: dict,
    wasmtime_profiles: list[Path],
) -> None:
    run_record, helios = parse_jsonl(helios_jsonl)
    linux = parse_linux_jsonl(linux_json)
    wasmtime_linux = parse_linux_jsonl(wasmtime_linux_json)
    rows = comparison_rows(workloads, helios, linux, wasmtime_linux)
    perf_metric_paths = helios_perf_metric_paths(helios_jsonl)
    helios_kernel_flamegraphs = render_helios_kernel_flamegraphs(helios_jsonl)
    helios_kernel_profile_top = helios_kernel_profile_top_rows(helios_jsonl)
    helios_profile_boot = read_profile_boot_record(helios_jsonl)
    baseline_label = linux_baseline_label(linux_provenance)
    svg_path = path.with_name("helios-vs-linux.svg")
    write_svg(svg_path, rows, baseline_label)
    throughput_svg_path = path.with_name("network-throughput.svg")
    has_throughput_svg = write_throughput_svg(throughput_svg_path, rows)
    network_perf = network_perf_rows(perf_metric_paths)
    component_heap = component_heap_rows(perf_metric_paths)
    summary_json = path.with_name("summary.json")
    write_summary_json(
        summary_json,
        manifest,
        workloads,
        run_record,
        helios,
        linux,
        wasmtime_linux,
        linux_provenance,
        host_load,
        network_perf,
        component_heap,
        helios_kernel_flamegraphs,
        helios_kernel_profile_top,
        helios_profile_boot,
    )
    lines = [
        "# Helios vs Fedora QEMU Linux and Wasmtime Benchmark",
        "",
        "![Helios vs Fedora native and Wasmtime median timings](helios-vs-linux.svg)",
        "",
        f"- Helios JSONL: `{helios_jsonl or 'not-run'}`",
        f"- Linux native JSONL: `{linux_json or 'not-run'}`",
        f"- Wasmtime-on-Linux JSONL: `{wasmtime_linux_json or 'not-run'}`",
        f"- Machine-readable summary: `{summary_json}`",
        f"- Helios git SHA: `{run_record.get('git_sha', git_sha())}`",
        f"- Linux baseline: `{(linux_provenance or {}).get('kind', 'not-run')}`",
        f"- Wasmtime-on-Linux: `{(linux_provenance or {}).get('wasmtime_linux', 'not-run')}`",
        f"- Host CPU: `{host_cpu()}`",
        f"- Host logical CPUs: `{os.cpu_count()}`",
        f"- Host memory: `{host_memory()}`",
        f"- Host load average: `1m={format_load(host_load['load']['one_minute'])}, 5m={format_load(host_load['load']['five_minutes'])}, 15m={format_load(host_load['load']['fifteen_minutes'])}`",
        f"- Host 1m load per logical CPU: `{format_load(host_load['load']['one_minute_per_cpu'])}`",
        "",
    ]
    if linux_provenance:
        lines.extend(["## Linux VM", ""])
        for key, value in linux_provenance.items():
            lines.append(f"- {key.replace('_', ' ').title()}: `{value}`")
        lines.append("")
    wasmtime_floor_failures = []
    wasmtime_floor_missing = []
    for workload in workloads:
        helios_summary = helios.get(workload["name"])
        wasmtime_summary = wasmtime_linux.get(workload["name"])
        if runner.counterpart(workload, "linux_wasmtime") is None:
            wasmtime_floor_missing.append(workload["name"])
            continue
        helios_ms = helios_summary.get("median_elapsed_ms") if helios_summary else None
        wasmtime_seconds = wasmtime_summary.get("median") if wasmtime_summary else None
        wasmtime_ms = wasmtime_seconds * 1000.0 if wasmtime_seconds is not None else None
        if helios_ms is None or wasmtime_ms is None or helios_ms >= wasmtime_ms:
            wasmtime_floor_failures.append((workload["name"], helios_ms, wasmtime_ms))
    if wasmtime_linux or wasmtime_floor_failures or wasmtime_floor_missing:
        lines.extend(
            [
                "## Wasmtime-On-Linux Floor",
                "",
                f"Target: Helios must be faster than Wasmtime running the same wasm artifact inside {baseline_label}. Native Linux remains the aspirational CPU baseline and the IO target to beat.",
                "",
            ]
        )
        if wasmtime_floor_failures:
            lines.extend(["| Workload | Helios median | Wasmtime median | Floor |", "| --- | ---: | ---: | --- |"])
            for name, helios_ms, wasmtime_ms in wasmtime_floor_failures:
                helios_text = "n/a" if helios_ms is None else f"{helios_ms} ms"
                wasmtime_text = "n/a" if wasmtime_ms is None else f"{wasmtime_ms:.2f} ms"
                lines.append(f"| `{name}` | {helios_text} | {wasmtime_text} | fail |")
            lines.append("")
        else:
            lines.extend(["- All workloads with a Wasmtime-on-Linux baseline pass the floor.", ""])
        if wasmtime_floor_missing:
            missing = ", ".join(f"`{name}`" for name in wasmtime_floor_missing)
            lines.extend(
                [
                    f"- No Wasmtime-on-Linux baseline is defined for: {missing}.",
                    "",
                ]
            )
    quickjs_fairness = quickjs_simd_fairness(linux_provenance)
    if quickjs_fairness:
        lines.extend(
            [
                "## QuickJS SIMD Fairness",
                "",
                f"- Helios QuickJS wasm: `{quickjs_fairness['wasm_path']}`",
                f"- Helios QuickJS uses wasm SIMD: `{str(quickjs_fairness['wasm_uses_simd']).lower()}`",
                f"- Fedora native policy: `{quickjs_fairness['native_policy_id']}`",
                f"- Fedora release C flags: `{quickjs_fairness['native_c_flags_release']}`",
                f"- Decision: `{quickjs_fairness['native_simd_policy']}`",
                f"- Strategy: `{quickjs_fairness['baseline_strategy']}`",
                "",
            ]
        )
    simd_rows = wasm_simd_provenance(manifest, workloads)
    if simd_rows:
        lines.extend(
            [
                "## WASM SIMD Provenance",
                "",
                "| Command | WASM | Uses SIMD |",
                "| --- | --- | ---: |",
            ]
        )
        for row in simd_rows:
            simd_text = "yes" if row["uses_simd"] else "no"
            lines.append(f"| `{row['command']}` | `{row['wasm']}` | {simd_text} |")
        lines.append("")
    if host_load["top_cpu_processes"]:
        lines.extend(["## Host Load Provenance", ""])
        for process in host_load["top_cpu_processes"]:
            command = process["command"].replace("`", "'")
            lines.append(f"- PID `{process['pid']}` CPU `{process['pcpu']:.1f}%`: `{command}`")
        lines.append("")
    vm = run_record.get("vm")
    if vm:
        lines.extend(
            [
                "## Helios VM",
                "",
                f"- Arch: `{vm['arch']}`",
                f"- Release: `{str(vm['release']).lower()}`",
                f"- QEMU accel: `{', '.join(vm['accel']) or 'none'}`",
                f"- Inspector RPC transport: `{vm.get('rpc_transport', 'unrecorded')}`",
                f"- CPU: `{vm.get('cpu') or 'default'}`",
                f"- SMP: `{vm['smp']}`",
                f"- Memory: `{vm['memory']}`",
                "",
        ]
    )
    if has_throughput_svg:
        lines.extend(
            [
                "",
                "## Network Throughput",
                "",
                "![Local network throughput](network-throughput.svg)",
                "",
            ]
        )
    if network_perf:
        lines.extend(
            [
                "## Helios Network Perf Metrics",
                "",
                "Read this table as kernel-path evidence, not as an HTTP or curl verdict: low payload bytes with high `ns/event` points at ACK/control submission cost, while high wall time with low reference cycles points at waiting for device or scheduler progress rather than CPU burn.",
                "",
                "| Metric | Events | Total bytes | Total time | Ref cycles | ns/event | ref/event | bytes/event | Throughput | Source |",
                "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
            ]
        )
        for row in network_perf[:16]:
            throughput = "n/a" if row["mib_s"] is None else f"{row['mib_s']:.1f} MiB/s"
            nanos_per_event = (
                "n/a" if row["nanos_per_event"] is None else f"{row['nanos_per_event']:.1f}"
            )
            reference_cycles_per_event = (
                "n/a"
                if row["reference_cycles_per_event"] is None
                else f"{row['reference_cycles_per_event']:.1f}"
            )
            bytes_per_event = (
                "n/a" if row["bytes_per_event"] is None else f"{row['bytes_per_event']:.1f}"
            )
            lines.append(
                f"| `{row['name']}` | {row['events']} | {row['bytes']} | {row['nanos']} ns | {row['reference_cycles']} | {nanos_per_event} | {reference_cycles_per_event} | {bytes_per_event} | {throughput} | `{row['source']}` |"
            )
        lines.append("")
    if component_heap:
        lines.extend(
            [
                "## Component Host Heap Hotspots",
                "",
                "These rows are phase-local heap deltas captured while kernel profiling is enabled. They are inclusive for outer phases, so use the most specific matching phase when chasing allocation sources.",
                "",
                "| Metric | Events | Total bytes | bytes/event | Source |",
                "| --- | ---: | ---: | ---: | --- |",
            ]
        )
        for row in component_heap[:16]:
            bytes_per_event = (
                "n/a" if row["bytes_per_event"] is None else f"{row['bytes_per_event']:.1f}"
            )
            lines.append(
                f"| `{row['name']}` | {row['events']} | {row['bytes']} | {bytes_per_event} | `{row['source']}` |"
            )
        lines.append("")
    if helios_kernel_flamegraphs:
        lines.extend(["## Helios Kernel Flamegraphs", ""])
        for flamegraph_path in helios_kernel_flamegraphs:
            lines.append(f"![{flamegraph_path.name}]({flamegraph_path.name})")
            lines.append("")
    if helios_kernel_profile_top:
        lines.extend(
            [
                "## Helios Kernel Profile Top Stacks",
                "",
                "| Stack | Total time | Share | Source |",
                "| --- | ---: | ---: | --- |",
            ]
        )
        for row in helios_kernel_profile_top:
            lines.append(
                f"| `{row['stack']}` | {row['nanos']} ns | {row['percent']:.2f}% | `{row['source']}` |"
            )
        lines.append("")

    for workload_class in WORKLOAD_CLASSES:
        title = workload_class.capitalize()
        class_workloads = [workload for workload in workloads if workload["class"] == workload_class]
        if not class_workloads:
            continue
        lines.extend(
            [
                f"## {title}",
                "",
                "| Workload | Helios median | Linux median | Wasmtime median | H/Linux | H/Wasmtime | Throughput | Validation |",
                "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
            ]
        )
        for workload in class_workloads:
            helios_summary = helios.get(workload["name"])
            linux_summary = linux.get(workload["name"])
            wasmtime_summary = wasmtime_linux.get(workload["name"])
            helios_ms = helios_summary.get("median_elapsed_ms") if helios_summary else None
            linux_seconds = linux_summary.get("median") if linux_summary else None
            wasmtime_seconds = wasmtime_summary.get("median") if wasmtime_summary else None
            helios_text = f"{helios_ms} ms" if helios_ms is not None else "n/a"
            linux_text = f"{linux_seconds * 1000.0:.2f} ms" if linux_seconds is not None else "n/a"
            wasmtime_text = (
                f"{wasmtime_seconds * 1000.0:.2f} ms"
                if wasmtime_seconds is not None
                else "n/a"
            )
            validation = "ok" if helios_summary and helios_summary["validation"]["ok"] else "missing"
            if workload["runner"] == "helios-aot":
                validation = "helios-aot"
            lines.append(
                f"| `{workload['name']}` | {helios_text} | {linux_text} | {wasmtime_text} | {ratio(helios_ms, linux_seconds)} | {ratio(helios_ms, wasmtime_seconds)} | {throughput_pair(workload, helios_ms, linux_seconds, wasmtime_seconds)} | {validation} |"
            )
        lines.append("")

    lines.extend(["## Artifact Provenance", ""])
    for artifact in artifact_provenance(manifest, workloads):
        lines.append(
            f"- `{artifact['command']}`: `{artifact['package']}@{artifact['version']}`, source `{artifact['source']}`"
        )
    lines.extend(
        [
            "",
            "## Raw Iterations",
            "",
            f"- Helios raw iteration timings are in `{helios_jsonl or 'not-run'}`.",
            f"- Linux native raw iteration timings are in `{linux_json or 'not-run'}`.",
            f"- Wasmtime-on-Linux raw iteration timings are in `{wasmtime_linux_json or 'not-run'}`.",
        ]
    )
    if helios_profile_boot is not None:
        lines.append(
            "- The Helios perf metrics, kernel profile and flamegraphs below come from a "
            f"second, untimed boot of the same workloads ({helios_profile_boot['iterations']} "
            "iterations each, recorded in `profile-boot.json`); no timed iteration ran with "
            "them enabled."
        )
    for perf_path in perf_metric_paths:
        lines.append(f"- Helios perf metrics are in `{perf_path}`.")
    if helios_jsonl:
        for profile_path in sorted(helios_jsonl.parent.glob("helios*.kernel.folded")):
            lines.append(f"- Helios kernel folded profile is in `{profile_path}`.")
        for profile_path in sorted(helios_jsonl.parent.glob("helios*.pc.folded")):
            lines.append(f"- Helios instruction-level folded profile is in `{profile_path}`.")
        for flamegraph_path in helios_kernel_flamegraphs:
            lines.append(f"- Helios kernel flamegraph SVG is in `{flamegraph_path}`.")
    if wasmtime_profiles:
        lines.extend(["", "## Wasmtime Native Profiling Artifacts", ""])
        for profile_path in wasmtime_profiles:
            profile = json.loads(profile_path.read_text(encoding="utf-8"))
            profile_kind = profile.get("profile_kind", "unknown")
            profile_scope = profile.get("profile_scope", "unknown")
            sample_source = profile.get("sample_source", "unknown")
            lines.append(
                f"- `{profile['workload']}` `{profile['mode']}` `{profile_kind}` `{profile_scope}` `{sample_source}` metadata: `{profile_path}`"
            )
            if "description" in profile:
                lines.append(f"- `{profile['workload']}` profiler meaning: {profile['description']}")
            if "firefox_profile_json" in profile:
                lines.append(f"- `{profile['workload']}` Firefox profiler JSON: `{profile['firefox_profile_json']}`")
            if "perf_data" in profile:
                lines.append(f"- `{profile['workload']}` perf data: `{profile['perf_data']}`")
            if "perf_jit_data" in profile:
                lines.append(f"- `{profile['workload']}` jit-injected perf data: `{profile['perf_jit_data']}`")
            if "perf_script" in profile:
                lines.append(f"- `{profile['workload']}` perf script: `{profile['perf_script']}`")
            if "svg" in profile:
                lines.append(f"- `{profile['workload']}` flamegraph SVG: `{profile['svg']}`")
            if "folded" in profile:
                lines.append(f"- `{profile['workload']}` folded perf stacks: `{profile['folded']}`")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    """This driver's command line.

    Built apart from `main` so the argv `helios-bench` emits can be parsed
    by the very parser that will receive it: the two are edited together
    and otherwise only meet forty minutes into a lane.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=repo_root() / "tools/wasi-apps/workloads.json")
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--class", dest="classes", action="append", choices=WORKLOAD_CLASSES, default=[])
    parser.add_argument("--workload", dest="workloads", action="append", default=[])
    parser.add_argument(
        "--skip-workload",
        dest="skip_workloads",
        action="append",
        default=[],
        help="leave a workload out of the run entirely, by name",
    )
    parser.add_argument("--arch", default="aarch64")
    parser.add_argument(
        "--helios-accel",
        default=None,
        help="accelerator the Helios guest boots on; the inspector requires one to be named",
    )
    parser.add_argument("--helios-host-http-host", default="10.0.2.2")
    parser.add_argument("--helios-host-tcp-host", default="10.0.2.2")
    parser.add_argument("--fedora-image-url", default=None)
    parser.add_argument(
        "--fedora-image-sha256",
        default=None,
        help="SHA256 of --fedora-image-url. Required with it; the pinned per-architecture images carry their own.",
    )
    parser.add_argument(
        "--linux-guest-arch",
        choices=sorted(set(LINUX_GUEST_ARCHES.values())),
        default=None,
        help=(
            "Fedora guest architecture for the Linux lane. Defaults to this host's "
            "architecture, the only guest that boots at a usable speed here."
        ),
    )
    parser.add_argument("--linux-vm-dir", type=Path, default=None)
    parser.add_argument(
        "--native-bin-dir",
        type=Path,
        default=None,
        help="Linux binaries from `helios-cli bench native`; defaults to artifacts/bench-native/<guest-arch>.",
    )
    parser.add_argument(
        "--compiler-plugin-wasm",
        type=Path,
        default=None,
        help=(
            "The compiler plugin's core module (kernel-prebuild's compiler_plugin.wasm) that a "
            "Linux counterpart naming {compiler_plugin} hosts."
        ),
    )
    parser.add_argument(
        "--compiler-target",
        default=None,
        help="The Helios kernel target triple a counterpart naming {compiler_target} compiles for.",
    )
    parser.add_argument(
        "--compiler-isa-level",
        default=None,
        help=(
            "The name of the ISA level the Helios guest compiled for, such as x86-64-v4+vbmi+bitalg, "
            "that a counterpart naming {compiler_isa_level} compiles for."
        ),
    )
    parser.add_argument(
        "--compiler-workers",
        type=int,
        default=None,
        help="The kernel's compiler worker count a counterpart naming {compiler_workers} compiles with.",
    )
    parser.add_argument("--linux-vm-qemu-bin", default=None)
    parser.add_argument(
        "--linux-vm-accel",
        default=None,
        help="QEMU accelerator for the Fedora guest (default: hvf/kvm when native, else tcg).",
    )
    parser.add_argument("--linux-vm-ssh-port", type=int)
    parser.add_argument("--linux-vm-memory", default=DEFAULT_MEMORY)
    parser.add_argument("--linux-vm-smp", type=int, default=DEFAULT_SMP)
    parser.add_argument("--linux-vm-disk-size", default=DEFAULT_DISK_SIZE)
    parser.add_argument("--linux-vm-setup-timeout-seconds", type=int, default=900)
    parser.add_argument(
        "--quickjs-source-archive",
        type=Path,
        help="Pre-staged QuickJS-NG source archive used to build the Fedora native qjs baseline without guest internet access.",
    )
    parser.add_argument(
        "--wasmtime-linux-bin",
        type=Path,
        help="Pre-staged Linux wasmtime executable for the guest architecture, copied into the Fedora guest for the Wasmtime-on-Linux timing baseline. Without it the pinned Wasmtime release for the guest architecture is staged into the VM asset directory.",
    )
    parser.add_argument(
        "--wasmtime-linux-archive",
        type=Path,
        help="Pre-staged Linux Wasmtime tar archive for the guest architecture, copied into the Fedora guest for the Wasmtime-on-Linux timing baseline.",
    )
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument(
        "--control",
        action="store_true",
        help="Run the manifest's control_workload before and after the suite on every side to measure machine noise.",
    )
    parser.add_argument(
        "--keep-going",
        action="store_true",
        help="record a workload that fails and continue with the next one, on every side",
    )
    parser.add_argument(
        "--reuse-host-listeners",
        action="store_true",
        help="reuse peer connection state across guest boots for reconnect diagnosis, not performance acceptance",
    )
    parser.add_argument("--skip-helios", action="store_true")
    parser.add_argument("--skip-linux", action="store_true")
    parser.add_argument("--wasmtime-profile-workload", action="append", default=[])
    parser.add_argument(
        "--wasmtime-profile-mode",
        choices=["guest", "perfmap", "jitdump"],
        default="jitdump",
        help="Wasmtime profiling mode for selected native runs. Default jitdump uses Linux perf and emits flamegraph artifacts.",
    )
    parser.add_argument("--wasmtime-bin", default=os.environ.get("WASMTIME_BIN", "wasmtime"))
    parser.add_argument("--wasmtime-no-flamegraph", action="store_true")
    parser.add_argument("--wasmtime-profile-guest-interval", default="1ms")
    parser.add_argument("--wasmtime-profile-perf-event", default="cycles:u")
    parser.add_argument("--max-host-load-per-cpu", type=float, default=DEFAULT_MAX_HOST_LOAD_PER_CPU)
    parser.add_argument("--allow-busy-host", action="store_true")
    parser.add_argument(
        "--helios-timeout-seconds",
        type=int,
        default=DEFAULT_HELIOS_TIMEOUT_SECONDS,
        help="Maximum wall-clock seconds for each isolated Helios VM workload command.",
    )
    parser.add_argument(
        "--helios-baseline-root",
        type=Path,
        default=None,
        help=(
            "Checkout of a second Helios commit whose guest image is timed against "
            "this one, on this host and in this job. It supplies the guest and "
            "nothing else: this checkout's harness, inspector and helios-cli boot "
            "both images, back to back for every workload, so the comparison "
            "carries no change of machine and no change of host tooling."
        ),
    )
    parser.add_argument(
        "--helios-profile-use",
        type=Path,
        default=None,
        help=(
            "Merged .profdata the timed Helios image is compiled against, which "
            "pairs the profile-guided kernel of docs/pgo.md against the plain "
            "release kernel of this same checkout. The baseline image is that "
            "plain build unless --helios-baseline-root names another commit."
        ),
    )
    parser.add_argument(
        "--helios-baseline-profile-use",
        type=Path,
        default=None,
        help=(
            "Merged .profdata the baseline image of --helios-baseline-root is "
            "compiled against: the baseline column's own collection, so a paired "
            "run holds each commit's kernel to a profile collected from that "
            "commit rather than both to one fetched profile (docs/pgo.md, #384)."
        ),
    )
    parser.add_argument(
        "--helios-baseline-without-kernel-profile",
        action="store_true",
        help=(
            "Build the baseline image without the fetched kernel profile: the plain "
            "control of a PGO measurement on a target whose release builds read one "
            "(docs/pgo.md). Alone, it pairs this checkout's profile-guided release "
            "kernel against its plain one."
        ),
    )
    parser.add_argument(
        "--helios-baseline-out-dir",
        type=Path,
        default=None,
        help=(
            "Where the baseline image's records go; defaults to a "
            "`helios-baseline` directory beside the run's own output. Each image "
            "writes the same file names, so they cannot share a directory."
        ),
    )
    parser.add_argument(
        "--helios-baseline-rebuild-profile-use",
        type=Path,
        default=None,
        help=(
            "A second merged .profdata of the --helios-baseline-root commit, "
            "collected independently of --helios-baseline-profile-use. The "
            "baseline commit is built once more against it and timed as a third "
            "image in every unit, so the run measures how far two builds of one "
            "commit move apart (#479)."
        ),
    )
    parser.add_argument(
        "--helios-baseline-rebuild-out-dir",
        type=Path,
        default=None,
        help=(
            "Where the baseline rebuild's records go; defaults to a "
            "`helios-baseline-rebuild` directory beside the run's own output."
        ),
    )
    parser.add_argument(
        "--helios-unit-order",
        dest="helios_unit_orders",
        action="append",
        default=[],
        metavar="WORKLOAD=forward|reversed",
        help=(
            "The order one unit of a paired run boots its images in: `forward` "
            "boots the candidate first and the baseline images after it, "
            "`reversed` the other way round. Given for one unit, it has to be "
            "given for every unit; without it the order alternates from unit to "
            "unit."
        ),
    )
    parser.add_argument(
        "--helios-no-profile-boot",
        action="store_true",
        help=(
            "Take no kernel profile, flamegraph or perf metrics. By default every "
            "Helios image boots each unit a second time after all timed boots, "
            "untimed and with the span profiler on, to produce them: no timed "
            "boot runs with profiling, because the Linux columns carry nothing "
            "like it (#747). This skips that second boot, for a run that only "
            "wants timings."
        ),
    )
    parser.add_argument(
        "--helios-skip-build",
        action="store_true",
        help=(
            "The caller has already built the guest image and the inspector into "
            "the same target directory, so this run boots them rather than "
            "building again. A CI lane uses it to make the compile its own step."
        ),
    )
    parser.add_argument(
        "--helios-build-timeout-seconds",
        type=int,
        default=DEFAULT_HELIOS_BUILD_TIMEOUT_SECONDS,
        help=(
            "Maximum wall-clock seconds for the one build the Helios side does "
            "before its budget starts. A cold cargo cache compiles the kernel, "
            "the bootfs programs and the inspector; none of that is a workload."
        ),
    )
    parser.add_argument(
        "--helios-side-timeout-seconds",
        type=int,
        default=DEFAULT_HELIOS_SIDE_TIMEOUT_SECONDS,
        help=(
            "Maximum wall-clock seconds for the whole Helios side, control runs "
            "included. The classes share what is left of it as they run, so a "
            "guest that wedges costs its own class rather than the runner."
        ),
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()

    if args.iterations <= 0:
        raise SystemExit("--iterations must be a positive integer")
    if args.max_host_load_per_cpu <= 0:
        raise SystemExit("--max-host-load-per-cpu must be positive")
    if args.helios_build_timeout_seconds <= 0:
        raise SystemExit("--helios-build-timeout-seconds must be a positive integer")
    if args.helios_side_timeout_seconds <= 0:
        raise SystemExit("--helios-side-timeout-seconds must be a positive integer")
    if args.helios_timeout_seconds <= 0:
        raise SystemExit("--helios-timeout-seconds must be positive")
    if args.helios_profile_use is not None:
        if args.skip_helios:
            raise SystemExit("--helios-profile-use has nothing to build under --skip-helios")
        args.helios_profile_use = args.helios_profile_use.resolve()
        if not args.helios_profile_use.is_file():
            raise SystemExit(f"{args.helios_profile_use} is not a file")
    if (
        args.helios_baseline_out_dir is not None
        and args.helios_baseline_root is None
        and args.helios_profile_use is None
        and not args.helios_baseline_without_kernel_profile
    ):
        raise SystemExit(
            "--helios-baseline-out-dir needs --helios-baseline-root, --helios-profile-use or "
            "--helios-baseline-without-kernel-profile"
        )
    if args.helios_no_profile_boot and args.skip_helios:
        raise SystemExit("--helios-no-profile-boot has no profile boot to skip under --skip-helios")
    if args.helios_baseline_without_kernel_profile and args.skip_helios:
        raise SystemExit("--helios-baseline-without-kernel-profile has nothing to build under --skip-helios")
    if args.helios_baseline_root is not None:
        if args.skip_helios:
            raise SystemExit("--helios-baseline-root has nothing to pair with under --skip-helios")
        args.helios_baseline_root = args.helios_baseline_root.resolve()
        if not (args.helios_baseline_root / "Cargo.toml").is_file():
            raise SystemExit(
                f"{args.helios_baseline_root} is not a Helios checkout: it has no Cargo.toml"
            )
    if args.helios_baseline_profile_use is not None:
        if args.skip_helios:
            raise SystemExit(
                "--helios-baseline-profile-use has nothing to build under --skip-helios"
            )
        if args.helios_baseline_root is None:
            raise SystemExit(
                "--helios-baseline-profile-use names the profile of the "
                "--helios-baseline-root image, which is not set"
            )
        if args.helios_baseline_without_kernel_profile:
            raise SystemExit(
                "--helios-baseline-profile-use and "
                "--helios-baseline-without-kernel-profile ask for two builds of "
                "the baseline image"
            )
        args.helios_baseline_profile_use = args.helios_baseline_profile_use.resolve()
        if not args.helios_baseline_profile_use.is_file():
            raise SystemExit(f"{args.helios_baseline_profile_use} is not a file")
    if args.helios_baseline_rebuild_out_dir is not None and args.helios_baseline_rebuild_profile_use is None:
        raise SystemExit("--helios-baseline-rebuild-out-dir needs --helios-baseline-rebuild-profile-use")
    if args.helios_baseline_rebuild_profile_use is not None:
        if args.helios_baseline_profile_use is None:
            raise SystemExit(
                "--helios-baseline-rebuild-profile-use names the second profile of a "
                "--helios-baseline-profile-use baseline, which is not set"
            )
        args.helios_baseline_rebuild_profile_use = args.helios_baseline_rebuild_profile_use.resolve()
        if not args.helios_baseline_rebuild_profile_use.is_file():
            raise SystemExit(f"{args.helios_baseline_rebuild_profile_use} is not a file")
    args.helios_unit_orders = parse_unit_orders(args.helios_unit_orders)
    if args.linux_vm_smp <= 0:
        raise SystemExit("--linux-vm-smp must be positive")
    if args.linux_vm_setup_timeout_seconds <= 0:
        raise SystemExit("--linux-vm-setup-timeout-seconds must be positive")
    if args.wasmtime_linux_bin is not None and args.wasmtime_linux_archive is not None:
        raise SystemExit("pass either --wasmtime-linux-bin or --wasmtime-linux-archive, not both")

    linux_guest_arch = args.linux_guest_arch
    if not args.skip_linux:
        if linux_guest_arch is None:
            linux_guest_arch = host_arch()
        if not args.skip_helios:
            helios_guest_arch = LINUX_GUEST_ARCHES.get(args.arch)
            if helios_guest_arch is None:
                raise SystemExit(
                    f"no Fedora baseline mapping for --arch {args.arch}; pass --skip-linux"
                )
            # A Fedora guest of a different architecture than the host runs
            # under cross-architecture TCG, where the cloud image's own device
            # and service timeouts expire before it finishes booting. Split the
            # two lanes across hosts instead of producing a cross-ISA gap.
            if helios_guest_arch != linux_guest_arch:
                raise SystemExit(
                    f"Helios --arch {args.arch} needs a {helios_guest_arch} Linux baseline, but "
                    f"this {platform.machine()} host can only run a {linux_guest_arch} Fedora "
                    "guest. Run each lane on its own hardware with --skip-linux and "
                    "--skip-helios, or force the guest with --linux-guest-arch."
                )
        if args.fedora_image_url is None:
            args.fedora_image_url = FEDORA_IMAGE_URLS[linux_guest_arch]
            args.fedora_image_sha256 = FEDORA_IMAGE_SHA256[linux_guest_arch]
        elif args.fedora_image_sha256 is None:
            raise SystemExit("--fedora-image-url requires --fedora-image-sha256")
        if args.linux_vm_qemu_bin is None:
            args.linux_vm_qemu_bin = QEMU_BINS[linux_guest_arch]
        if args.linux_vm_dir is None:
            args.linux_vm_dir = default_asset_dir(linux_guest_arch)
        if args.native_bin_dir is None:
            args.native_bin_dir = repo_root() / "artifacts/bench-native" / linux_guest_arch

    if not args.skip_helios:
        enforce_no_stale_helios_benchmark_processes()
    host_load = host_load_snapshot()
    enforce_host_load(host_load, args.max_host_load_per_cpu, args.allow_busy_host)
    manifest = load_manifest(args.manifest)
    workloads = selected_workloads(manifest, args.classes, args.workloads, args.skip_workloads)
    control_workload = None
    if args.control:
        control_workload = runner.selected_workload(manifest, manifest["control_workload"])
    out_dir = args.out_dir or repo_root() / "target/perf-baselines" / f"linux-gap-{git_short_sha()}-{int(time.time())}"
    if not out_dir.is_absolute():
        out_dir = repo_root() / out_dir
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    http_root = out_dir / "http-root"
    http_root.mkdir(exist_ok=True)
    write_http_payloads(http_root)

    profile_workloads = selected_workloads(manifest, [], args.wasmtime_profile_workload) if args.wasmtime_profile_workload else []
    needs_http = any(workload.get("requires_host_http", False) for workload in workloads + profile_workloads)
    needs_tcp = any(workload.get("requires_host_tcp", False) for workload in workloads)
    needs_tcp_echo = any(workload.get("requires_host_tcp_echo", False) for workload in workloads)
    services = HostServices(
        http_root=http_root,
        http_host=args.helios_host_http_host,
        tcp_host=args.helios_host_tcp_host,
        http=needs_http,
        tcp=needs_tcp and (not args.skip_helios or not args.skip_linux),
        tcp_echo=needs_tcp_echo and (not args.skip_helios or not args.skip_linux),
    )

    with services.serve() as endpoints:
        helios_jsonl = None
        profile_failure: ProfileBootFailed | None = None
        linux_json = None
        wasmtime_linux_json = None
        linux_provenance = None
        wasmtime_profiles = []
        if not args.skip_helios:
            images = [
                HeliosImage(
                    name="helios",
                    workspace_root=repo_root(),
                    out_dir=out_dir,
                    profile_use=args.helios_profile_use,
                )
            ]
            # A pairing varies one thing: the commit the baseline is built
            # from, the profile the candidate is built against, or whether
            # the baseline reads a profile at all. The baseline is the
            # release build of whichever checkout it names —
            # --helios-baseline-profile-use instead names its own column's
            # collection, so a paired run holds each commit's kernel to a
            # profile of that commit (#384) — plain when the control is
            # asked for, which is what the candidate is measured against
            # in every case.
            paired = (
                args.helios_baseline_root is not None
                or args.helios_profile_use is not None
                or args.helios_baseline_without_kernel_profile
            )
            if paired:
                baseline_out_dir = args.helios_baseline_out_dir or out_dir.parent / "helios-baseline"
                if not baseline_out_dir.is_absolute():
                    baseline_out_dir = repo_root() / baseline_out_dir
                baseline_out_dir = baseline_out_dir.resolve()
                baseline_out_dir.mkdir(parents=True, exist_ok=True)
                images.append(
                    HeliosImage(
                        name="helios-baseline",
                        workspace_root=args.helios_baseline_root or repo_root(),
                        out_dir=baseline_out_dir,
                        profile_use=args.helios_baseline_profile_use,
                        without_kernel_profile=args.helios_baseline_without_kernel_profile,
                    )
                )
            if args.helios_baseline_rebuild_profile_use is not None:
                # The baseline commit once more, from its own worktree,
                # against the second collection: the inspector keys a
                # kernel built against a named profile by that profile's
                # digest, so the two builds of one checkout do not share a
                # kernel directory.
                rebuild_out_dir = (
                    args.helios_baseline_rebuild_out_dir or out_dir.parent / "helios-baseline-rebuild"
                )
                if not rebuild_out_dir.is_absolute():
                    rebuild_out_dir = repo_root() / rebuild_out_dir
                rebuild_out_dir = rebuild_out_dir.resolve()
                rebuild_out_dir.mkdir(parents=True, exist_ok=True)
                images.append(
                    HeliosImage(
                        name="helios-baseline-rebuild",
                        workspace_root=args.helios_baseline_root,
                        out_dir=rebuild_out_dir,
                        profile_use=args.helios_baseline_rebuild_profile_use,
                    )
                )
            if args.helios_unit_orders and not paired:
                raise SystemExit(
                    "--helios-unit-order orders the images of a paired run; this run times one image"
                )
            try:
                helios_jsonl = run_helios(
                    args.manifest,
                    images,
                    args.iterations,
                    workloads,
                    args.arch,
                    args.helios_accel,
                    services,
                    args.helios_timeout_seconds,
                    args.helios_side_timeout_seconds,
                    args.helios_build_timeout_seconds,
                    args.helios_skip_build,
                    control_workload,
                    args.keep_going,
                    shared_endpoints=endpoints if args.reuse_host_listeners else None,
                    unit_orders=args.helios_unit_orders,
                    profile_boot=not args.helios_no_profile_boot,
                )
            except ProfileBootFailed as error:
                # Every timed record is on disk and complete, so the report
                # is still written from them; the run ends failed below.
                helios_jsonl = error.log
                profile_failure = error
        if not args.skip_linux:
            compiler_isa_level = args.compiler_isa_level
            if not args.skip_helios:
                # The level is the processor's, so the Linux compile asks for
                # the one this invocation's Helios guest just reported.
                if compiler_isa_level is not None:
                    raise SystemExit(
                        "--compiler-isa-level names the level of a run that does not time Helios; "
                        "this run times it, and the Linux compile follows the level its guest reports"
                    )
                compiler_isa_level = guest_isa_level_name(parse_jsonl(helios_jsonl)[0])
            linux_json, wasmtime_linux_json, linux_provenance = run_linux(
                args.manifest,
                out_dir,
                args.iterations,
                workloads,
                args.fedora_image_url,
                args.fedora_image_sha256,
                args.linux_vm_dir,
                args.linux_vm_qemu_bin,
                args.linux_vm_ssh_port,
                args.linux_vm_memory,
                args.linux_vm_smp,
                args.linux_vm_disk_size,
                args.linux_vm_setup_timeout_seconds,
                endpoints.http_url,
                endpoints.tcp_host,
                endpoints.tcp_port,
                endpoints.tcp_upload_port,
                endpoints.tcp_echo_port,
                args.quickjs_source_archive,
                args.wasmtime_linux_bin,
                args.wasmtime_linux_archive,
                linux_guest_arch,
                args.linux_vm_accel,
                args.native_bin_dir,
                control_workload,
                args.keep_going,
                args.compiler_plugin_wasm,
                runner.CompilerRequest(args.compiler_target, args.compiler_workers, compiler_isa_level),
            )
        if args.wasmtime_profile_workload:
            wasmtime_profiles = run_wasmtime_profiles(
                args.manifest,
                out_dir,
                args.wasmtime_profile_workload,
                args.wasmtime_profile_mode,
                endpoints.local_http_url,
                args.wasmtime_bin,
                args.wasmtime_no_flamegraph,
                args.wasmtime_profile_guest_interval,
                args.wasmtime_profile_perf_event,
            )
        report = out_dir / "report.md"
        write_report(
            report,
            manifest,
            workloads,
            helios_jsonl,
            linux_json,
            wasmtime_linux_json,
            linux_provenance,
            host_load,
            wasmtime_profiles,
        )
        print(report)
        if profile_failure is not None:
            raise profile_failure


if __name__ == "__main__":
    try:
        main()
    except (HeliosRunFailed, IdenticalHeliosImages, AsymmetricInstructionSampling) as error:
        # A run that gave up says so in one line; the traceback of a
        # subprocess exit code told the reader nothing.
        raise SystemExit(str(error)) from error
