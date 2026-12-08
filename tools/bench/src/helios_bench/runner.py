"""Drives one benchmark run on one lane and assembles its report.

The harness under tools/wasi-apps already knows how to boot Helios,
provision the pinned Fedora guest, and time every side; this module only
decides what to run, refuses hosts that deviate from the lane, records
every pin, and turns the raw JSONL into a report.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shlex
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

from helios_bench import REPO_ROOT, WASI_APPS_ROOT
from helios_bench.assemble import assemble_report, build_cell, build_control
from helios_bench.asymmetries import collect_asymmetries
from helios_bench.baseline import Baseline
from helios_bench.baseline import prepare as prepare_baseline
from helios_bench.gate import evaluate_paired
from helios_bench.host_gate import HostGateRecorder, gate_deviations
from helios_bench.manifest import (
    Lane,
    Manifest,
    fedora_image,
    host_arch,
    host_cpu_model,
    host_deviations,
    host_memory_bytes,
    qemu_version,
    validate_rounds,
    vendored_wasmtime_pin,
    wasmtime_linux_release,
)
from helios_bench.profile import read_profile_cpu
from helios_bench.report import (
    HELIOS_SIDES,
    Control,
    GuestIsa,
    GuestRam,
    Hardware,
    InstructionSampling,
    NoiseRetry,
    Pins,
    Report,
    RetriedForNoise,
    RetrySkippedForBudget,
    RunInfo,
    Side,
    Thresholds,
)
from helios_bench.sources import (
    SIDE_CONTROL_JSONL,
    SIDE_JSONL,
    RawCell,
    RawSide,
    read_control,
    read_optional_side,
    read_run_record,
)
from helios_bench.wasi_apps import fedora_baseline, gap_bench, workload_runner
from helios_bench.workloads import load_workloads, select_workloads

GAP_BENCH = WASI_APPS_ROOT / "linux-gap-bench.py"
NATIVE_ARTIFACTS = REPO_ROOT / "artifacts" / "bench-native"
BOOT_ARTIFACTS = WASI_APPS_ROOT / "boot-artifacts.toml"
CARGO_TARGETS = {"aarch64": "aarch64-unknown-none", "x86-64": "x86_64-unknown-none"}
# What `helios-cli kernel-prebuild` names the compiler plugin's core module
# beside the `compiler_plugin.cwasm` it precompiles from it.
COMPILER_PLUGIN_WASM = "compiler_plugin.wasm"
# The host that runs that module under Wasmtime on Linux, one of the native
# counterparts `helios-cli bench native` builds.
COMPILER_HOST = "helios-compiler-host"
HELIOS_OUT = "helios"
HELIOS_BASELINE_OUT = "helios-baseline"
HELIOS_BASELINE_REBUILD_OUT = "helios-baseline-rebuild"
RETAKE_OUT = "retake"
RECONFIRM_OUT = "reconfirm"
RETRY_OUT = "retry"
LINUX_OUT = "linux"
LINUX_SIDES = {Side.LINUX_NATIVE, Side.LINUX_WASMTIME}
#: How every Helios boot's RAM is backed (`--guest-ram`): preallocated, as
#: the Fedora guest's always is (`guest_ram_backend` in
#: fedora_qemu_baseline.py), so neither column pays host page faults the
#: other does not (#491).
HELIOS_GUEST_RAM = "prealloc"
# The cargo profiles a Helios image of a run can be built with, as the
# inspector names them. The baseline image is always the plain one: a
# pairing varies the candidate.
RELEASE_BUILD = "release"
PROFILE_USE_BUILD = "profile-use"
# The `target/<triple>/` and `target/kernel-prebuild/<triple>/` directory
# each build lands in: its cargo profile (`KernelBuildProfile::directory` in
# inspector/src/vm.rs). A plain release image is the `kernel-release`
# profile.
KERNEL_BUILD_DIRECTORIES = {RELEASE_BUILD: "kernel-release", PROFILE_USE_BUILD: "profile-use"}
# Architectures whose `--release` kernel is built against the profile the
# latest release published (docs/pgo.md, #226). On those there is no plain
# release kernel: the inspector compiles one with `-C profile-use` and its
# artifacts land in the `profile-use` directory, so the run record and the
# bootfs pins below have to say so.
RELEASE_PROFILE_ARCHS = frozenset({"x86-64"})
# Where `helios-cli profile-fetch` records which profile this checkout
# builds against.
KERNEL_PROFILE_RECORD = REPO_ROOT / "target" / "profiles" / "fetched.json"
# Which subdirectory of the run's output each side's raw JSONL lands in.
# The two Helios images write the same file names, so the directory is
# what tells their records apart.
SIDE_OUT = {
    Side.HELIOS: HELIOS_OUT,
    Side.HELIOS_BASELINE: HELIOS_BASELINE_OUT,
    Side.HELIOS_BASELINE_REBUILD: HELIOS_BASELINE_REBUILD_OUT,
    Side.LINUX_NATIVE: LINUX_OUT,
    Side.LINUX_WASMTIME: LINUX_OUT,
}


def native_build_command(guest_arch: str) -> list[str]:
    """Command that builds Linux-native benchmark counterparts for `guest_arch`."""
    cli = os.environ.get("HELIOS_CLI_BIN")
    if cli and Path(cli).is_file() and os.access(cli, os.X_OK):
        return [cli, "bench", "native", "--arch", guest_arch]
    release_cli = REPO_ROOT / "target" / "release" / "helios-cli"
    if release_cli.is_file() and os.access(release_cli, os.X_OK):
        return [str(release_cli), "bench", "native", "--arch", guest_arch]
    return ["cargo", "run", "--release", "-p", "helios-cli", "--", "bench", "native", "--arch", guest_arch]


class UnitOrder(StrEnum):
    """Which way one paired unit boots the run's Helios images.

    `forward` boots them candidate first, then the baseline, then the
    baseline rebuild; `reversed` the other way round. The driver takes one
    per unit (`--helios-unit-order`), so the order of every boot is the
    runner's to state rather than a side effect of where a workload falls
    in whichever subset one pass of the driver was handed.
    """

    FORWARD = "forward"
    REVERSED = "reversed"

    def flipped(self) -> UnitOrder:
        return UnitOrder.REVERSED if self is UnitOrder.FORWARD else UnitOrder.FORWARD


def boot_orders(options: RunOptions, workloads: list[dict]) -> dict[str, UnitOrder]:
    """The order each workload's boots take in the suite's pass, by name.

    Alternating by the workload's position in the run's selection, so
    neither end of a unit is systematically held by one image and any
    drift between adjacent boots cancels over the run. With three images
    the baseline is always the middle boot and the candidate and the
    rebuild trade the two ends, so a position effect lands on the
    candidate's shift and on the build drift alike. An unpaired run boots
    one guest per class and states no order.
    """
    if not options.paired:
        return {}
    return {
        workload["name"]: UnitOrder.FORWARD if index % 2 == 0 else UnitOrder.REVERSED
        for index, workload in enumerate(workloads)
    }


@dataclass(frozen=True)
class NetworkOptions:
    ifname: str | None = None
    bridge: str | None = None
    queues: int | None = None
    reuse_host_listeners: bool = False


@dataclass(frozen=True)
class RunOptions:
    lane: Lane
    out_dir: Path
    advisory: bool
    sides: frozenset[Side]
    workload_names: list[str] = field(default_factory=list)
    iterations: int | None = None
    runner_label: str | None = None
    allow_busy_host: bool = False
    helios_timeout_seconds: int = 9000
    # The whole Helios side of the lane, control runs included. The
    # per-class cap above is what a healthy class may take; this is what
    # all of them together may take, so a class whose guest stops
    # answering cannot spend the job.
    helios_side_timeout_seconds: int = 10800
    # Workloads to leave out of the Linux side. A cell whose Helios half
    # cannot be measured has nothing to compare a Linux number against,
    # and the Linux side's budget is shared out between the workloads it
    # runs, so an uncomparable one takes its share from the rest.
    skip_linux_workloads: tuple[str, ...] = ()
    linux_setup_timeout_seconds: int = 5400
    # The timeout of the job this run executes inside, in minutes —
    # `bench-suite.yml` passes its own `timeout-minutes`. The one retry of
    # an inconclusive paired control is sized against it: a second pass
    # that would outlast what remains is skipped rather than killed
    # mid-flight, and the run record says so. None bounds nothing: a local
    # run has no job to outlast.
    job_timeout_minutes: int | None = None
    network: NetworkOptions = NetworkOptions()
    # The second Helios image this run is timed against, or None for an
    # ordinary run. Its presence adds the `helios_baseline` side and makes
    # the Helios half boot both images for every workload. The side
    # timeout above still bounds that half as a whole: a paired run
    # shares it out over twice as many boots, and each of those boots
    # carries one workload rather than a whole class.
    baseline: Baseline | None = None
    # The host compiles nothing: the inspector, helios-cli, the kernel
    # image, its `helios-bootfs` and the native counterparts were put in
    # place beforehand (a CI artifact and files copied from the machine
    # that built them). The run refuses to start when any of them is
    # missing, and never builds one.
    prebuilt: bool = False
    # The merged `.profdata` the candidate kernel is compiled against
    # (docs/pgo.md). It pairs the same way a baseline commit does, and
    # against the plain release build of this checkout: what varies
    # between the columns is the profile, not the source.
    profile_use: Path | None = None
    # The merged `.profdata` the second image of a `--baseline-ref`
    # pairing is compiled against: the baseline column's own collection,
    # so a paired run holds each commit's kernel to a profile collected
    # from that commit rather than both to one fetched profile (#384).
    baseline_profile_use: Path | None = None
    # A second merged `.profdata` of the baseline commit, collected
    # independently of `baseline_profile_use`: the baseline commit is built
    # once more against it and timed as a third column, so every row can
    # be judged against how far two builds of one commit move apart
    # (#479). A pairing that builds its baseline against a per-run
    # collection carries that build-to-build variance in every shift, and
    # this is the only in-job measurement of it, so the one requires the
    # other.
    baseline_rebuild_profile_use: Path | None = None
    # The baseline built without the fetched kernel profile: the plain
    # control of a PGO measurement (docs/pgo.md, #322). Alone, it pairs
    # this checkout's profile-guided release kernel against its plain one;
    # with a baseline commit, that commit's plain kernel.
    plain_baseline: bool = False
    # The name of the ISA level a counterpart naming `{compiler_isa_level}`
    # compiles for, such as `x86-64-v4+vbmi+bitalg`, for a run that does not
    # time the `helios` side. A run that does takes it from that side's own
    # `run` record, because the level is the processor's and the CI runner's
    # CPU model changes from run to run; the two together are refused.
    compiler_isa_level: str | None = None
    # Whether the first Helios pass ends with an untimed second boot of
    # every unit that takes the kernel profile, the flamegraph and the perf
    # metrics the report publishes (#747). No timed boot ever runs with the
    # profiler on; false is a run that only wants timings. The passes that
    # repeat a measurement (retake, reconfirm, retry) never take one: the
    # artifacts are the first pass's.
    profile_boot: bool = True
    # The alternating rounds of the run (#491), overriding the lane's own
    # count: each round times both sides once, and consecutive rounds swap
    # which goes first. None takes the lane's setting.
    rounds: int | None = None
    # Subdirectory under `HELIOS_WORKLOAD_BENCH_RUNTIME_DIR` this options
    # instance writes into, relative to the run's root: `.` for the top-level
    # pass, `retry/` for a noise retry so its boots (and its own retake and
    # reconfirm passes) never share a runtime directory with the first pass.
    runtime_subdir: Path = Path()

    def __post_init__(self) -> None:
        if self.rounds is not None:
            try:
                validate_rounds(self.rounds)
            except ValueError as error:
                raise SystemExit(f"--rounds: {error}") from None
        if self.effective_rounds is not None:
            if self.paired:
                raise SystemExit(
                    f"lane {self.lane.name} alternates rounds between its Helios and Linux sides, "
                    "and a paired run times a second Helios image beside the first: "
                    "the two orderings are not defined together"
                )
            if Side.HELIOS not in self.sides or not self.sides & LINUX_SIDES:
                raise SystemExit(
                    f"a run of {self.effective_rounds} alternating rounds times both sides in every "
                    "round: --sides has to name helios and a Linux side"
                )
        if self.plain_baseline and not self.reads_release_profile:
            raise SystemExit(
                f"--baseline-kernel-build {RELEASE_BUILD} is the control of a PGO measurement, "
                f"and a release kernel of lane {self.lane.name} ({self.lane.helios_arch}) reads "
                "no profile: its plain build is the only build (docs/pgo.md)"
            )
        if self.baseline_profile_use is not None:
            if self.baseline is None:
                raise SystemExit(
                    "--baseline-profile-use names the profile the second image of a "
                    "--baseline-ref pairing is built against; without a baseline ref "
                    "there is no second image to name it for"
                )
            if self.plain_baseline:
                raise SystemExit(
                    "--baseline-profile-use with --baseline-kernel-build release: "
                    "the plain control reads no profile"
                )
            if self.baseline_rebuild_profile_use is None:
                raise SystemExit(
                    "--baseline-profile-use builds the baseline against a profile collected in "
                    "this run, and two collections of one commit build kernels that time "
                    "differently (#479): name a second, independent collection with "
                    "--baseline-rebuild-profile-use so the gate can measure that drift"
                )
        if self.baseline_rebuild_profile_use is not None:
            if self.baseline_profile_use is None:
                raise SystemExit(
                    "--baseline-rebuild-profile-use names the second profile of a baseline "
                    "built against --baseline-profile-use, which is not set"
                )
            if self.baseline_rebuild_profile_use.resolve() == self.baseline_profile_use.resolve():
                raise SystemExit(
                    f"--baseline-rebuild-profile-use and --baseline-profile-use both name "
                    f"{self.baseline_profile_use}: the rebuild is the baseline commit built "
                    "against a second, independent collection"
                )

    @property
    def effective_rounds(self) -> int | None:
        """The number of alternating rounds this run takes; None is one single pass."""
        return self.rounds if self.rounds is not None else self.lane.rounds

    @property
    def rebuilt(self) -> bool:
        """Whether this run builds the baseline commit a second time."""
        return self.baseline_rebuild_profile_use is not None

    @property
    def paired(self) -> bool:
        """Whether this run times a second Helios image beside the first."""
        return self.baseline is not None or self.profile_use is not None or self.plain_baseline

    @property
    def reads_release_profile(self) -> bool:
        """Whether a plain release build of this lane reads a profile."""
        return self.lane.helios_arch in RELEASE_PROFILE_ARCHS

    @property
    def kernel_build(self) -> str:
        """The cargo profile the candidate kernel is built with."""
        if self.profile_use or self.reads_release_profile:
            return PROFILE_USE_BUILD
        return RELEASE_BUILD

    @property
    def baseline_kernel_build(self) -> str | None:
        """The cargo profile the second image is built with, if there is one.

        The baseline image is built the way a `--release` build of this
        lane is, which on an architecture whose release builds read a
        profile is itself a `profile-use` build: what separates the two
        columns of a PGO pairing is then the profile, not the build kind.
        The plain control (`--baseline-kernel-build release`) is the one
        baseline built without a profile on such a lane.
        """
        if not self.paired:
            return None
        if self.plain_baseline:
            return RELEASE_BUILD
        return (
            PROFILE_USE_BUILD
            if self.reads_release_profile or self.baseline_profile_use is not None
            else RELEASE_BUILD
        )


@dataclass(frozen=True)
class PlannedCommand:
    description: str
    argv: list[str]
    env: dict[str, str]
    cwd: Path
    #: Whether this invocation is the suite's Helios pass — the one the
    #: retry of an inconclusive paired control repeats, whose wall time is
    #: the estimate that retry is sized against.
    helios_pass: bool = False
    #: The side (`helios` or `linux`) and alternating round this invocation
    #: times, for the host gate to bracket; None for a step that times nothing.
    side: str | None = None
    round: int | None = None
    #: The directory of a Helios invocation's output whose `run` record
    #: names the ISA level this invocation's compile asks for. The record
    #: exists only once that invocation has run, so the flag is appended
    #: when this one starts (`resolved`), not when the plan is made.
    isa_level_source: Path | None = None

    def resolved(self) -> list[str]:
        """The argv to run: ``argv`` plus the ISA level read from the Helios
        record this invocation follows."""
        if self.isa_level_source is None:
            return self.argv
        return [*self.argv, "--compiler-isa-level", guest_isa_level_name(self.isa_level_source)]

    def shell(self) -> str:
        exports = " ".join(f"{key}={shlex.quote(value)}" for key, value in sorted(self.env.items()))
        return f"{exports} {shlex.join(self.argv)}".strip()


def guest_isa_level_name(helios_out: Path) -> str:
    """The ISA level name the Helios guest compiled for, from its `run` record.

    The driver owns the reading of the record: its `level` and `extras` are
    the level name split at its `+`, and it joins them back.
    """
    path = helios_out / SIDE_JSONL[Side.HELIOS]
    if not path.is_file():
        raise SystemExit(
            f"{path} does not exist, so the ISA level of the Helios guest is not known: the Helios "
            "invocation must run before the Linux one, or pass --compiler-isa-level to a run that "
            "does not time the helios side"
        )
    return gap_bench().guest_isa_level_name(read_run_record(path))


def git_sha() -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, capture_output=True, text=True, check=True
    ).stdout.strip()


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def driver_arguments(options: RunOptions, iterations: int, workloads: list[dict], control: bool) -> list[str]:
    """The driver argv every side shares: the iteration count, the workload
    selection, and the control pass when the invocation is the suite."""
    lane = options.lane
    arguments = ["python3", str(GAP_BENCH), "--iterations", str(iterations)]
    if control:
        arguments.append("--control")
    arguments.extend(
        [
            # Every cell of the report is accounted for: a workload that fails
            # is recorded as failed on that side and the run goes on.
            "--keep-going",
            "--helios-host-http-host",
            lane.net_host,
            "--helios-host-tcp-host",
            lane.net_host,
        ]
    )
    if options.allow_busy_host:
        arguments.append("--allow-busy-host")
    if options.network.reuse_host_listeners:
        arguments.append("--reuse-host-listeners")
    for workload in workloads:
        arguments.extend(["--workload", workload["name"]])
    return arguments


def runtime_dir_for(options: RunOptions, out_root: Path) -> Path | None:
    """The runtime directory one Helios invocation writes its per-boot
    artifacts under, or None when the caller asked for none.

    Mirrors ``out_root`` under the run's root (`round-1/`, `round-2/`,
    `retake/`, `reconfirm/`, `retry/`), so a second round or a repeat pass
    never overwrites an earlier boot's `net.pcap`, QEMU log, or raw
    debug-serial capture (#903).
    """
    raw = os.environ.get("HELIOS_WORKLOAD_BENCH_RUNTIME_DIR")
    if not raw:
        return None
    return Path(raw) / options.runtime_subdir / out_root.relative_to(options.out_dir)


def helios_command(
    options: RunOptions,
    common: list[str],
    out_root: Path,
    description: str,
    unit_order: dict[str, UnitOrder],
    profile_boot: bool,
    helios_pass: bool = False,
    *,
    build_images: bool,
) -> PlannedCommand:
    """The driver invocation that times the Helios image, and the baseline
    images beside it when the run is paired, under ``out_root``.

    ``unit_order`` names the order every unit of a paired invocation boots
    the images in, and is empty for an unpaired one. ``profile_boot`` asks
    the driver for the untimed second boot that produces the kernel
    profile; without it the invocation takes none.
    """
    lane = options.lane
    env = {
        "HELIOS_WORKLOAD_BENCH_VM_MEMORY": lane.memory,
        "HELIOS_WORKLOAD_BENCH_GUEST_RAM": HELIOS_GUEST_RAM,
        "HELIOS_WORKLOAD_BENCH_VM_SMP": str(lane.vcpus),
        "HELIOS_WORKLOAD_BENCH_NET_BACKEND": lane.net_backend,
        "HELIOS_WORKLOAD_BENCH_RPC_TRANSPORT": lane.rpc_transport,
    }
    runtime_dir = runtime_dir_for(options, out_root)
    if runtime_dir is not None:
        env["HELIOS_WORKLOAD_BENCH_RUNTIME_DIR"] = str(runtime_dir)
    if options.network.ifname:
        env["HELIOS_WORKLOAD_BENCH_NET_IFNAME"] = options.network.ifname
    if options.network.bridge:
        env["HELIOS_WORKLOAD_BENCH_NET_BRIDGE"] = options.network.bridge
    if options.network.queues:
        env["HELIOS_WORKLOAD_BENCH_NET_QUEUES"] = str(options.network.queues)
    return PlannedCommand(
        description=description,
        argv=[
            *common,
            "--arch",
            lane.helios_arch,
            "--helios-accel",
            lane.accelerator,
            "--skip-linux",
            # Only the first pass builds. Repeat measurements keep the
            # same artifacts, including each column's profile and tooling.
            *([] if build_images else ["--helios-skip-build"]),
            *([] if profile_boot else ["--helios-no-profile-boot"]),
            "--helios-timeout-seconds",
            str(options.helios_timeout_seconds),
            "--helios-side-timeout-seconds",
            str(options.helios_side_timeout_seconds),
            "--out-dir",
            str(out_root / HELIOS_OUT),
            *baseline_arguments(options, out_root),
            *[
                argument
                for name, order in unit_order.items()
                for argument in ("--helios-unit-order", f"{name}={order}")
            ],
        ],
        env=env,
        cwd=REPO_ROOT,
        helios_pass=helios_pass,
    )


def round_out_root(options: RunOptions, number: int) -> Path:
    """Where the raw output of round ``number`` goes: the run's own directory
    for a single pass, and one directory per round otherwise."""
    return options.out_dir / f"round-{number}" if options.effective_rounds else options.out_dir


def linux_command(
    options: RunOptions,
    common: list[str],
    out_root: Path,
    description: str,
    number: int,
    isa_level_source: Path | None,
) -> PlannedCommand:
    """The driver invocation that times both Linux counterparts in the pinned Fedora guest.

    ``isa_level_source`` is the output directory of a Helios invocation that
    runs before this one, whose guest's ISA level the Linux compile asks for;
    None for a run that does not time the `helios` side, which names the
    level itself with ``--compiler-isa-level`` or has the driver refuse a
    counterpart that needs it.
    """
    lane = options.lane
    return PlannedCommand(
        description=f"{description} in the pinned Fedora guest",
        isa_level_source=isa_level_source,
        argv=[
            *common,
            "--skip-helios",
            "--linux-guest-arch",
            lane.guest_arch,
            "--linux-vm-accel",
            lane.accelerator,
            "--linux-vm-memory",
            lane.linux_vm_memory,
            "--linux-vm-smp",
            str(lane.vcpus),
            "--linux-vm-setup-timeout-seconds",
            str(options.linux_setup_timeout_seconds),
            *[argument for name in options.skip_linux_workloads for argument in ("--skip-workload", name)],
            "--native-bin-dir",
            str(NATIVE_ARTIFACTS / lane.guest_arch),
            # The compile the Helios column's plugin does: the module it
            # runs, the kernel's target and the kernel's worker count, for
            # a counterpart hosting that plugin.
            "--compiler-plugin-wasm",
            str(compiler_plugin_wasm(lane, options.kernel_build)),
            "--compiler-target",
            CARGO_TARGETS[lane.helios_arch],
            "--compiler-workers",
            str(lane.compiler_workers),
            *(
                ["--compiler-isa-level", options.compiler_isa_level]
                if options.compiler_isa_level is not None
                else []
            ),
            "--out-dir",
            str(out_root / LINUX_OUT),
        ],
        env={},
        cwd=REPO_ROOT,
        side="linux",
        round=number,
    )


def plan(options: RunOptions, manifest: Manifest, workloads: list[dict]) -> list[PlannedCommand]:
    lane = options.lane
    iterations = options.iterations or manifest.statistics.iterations
    commands = []
    if options.sides & LINUX_SIDES and not options.prebuilt:
        commands.append(
            PlannedCommand(
                description=f"build the native counterparts for {lane.guest_arch}",
                argv=native_build_command(lane.guest_arch),
                env={},
                cwd=REPO_ROOT,
            )
        )
    common = driver_arguments(options, iterations, workloads, control=True)
    rounds = options.effective_rounds
    for number in range(1, (rounds or 1) + 1):
        out_root = round_out_root(options, number)
        label = f"round {number}: " if rounds else ""
        side_commands = []
        if Side.HELIOS in options.sides:
            side_commands.append(
                replace(
                    helios_command(
                        options,
                        common,
                        out_root,
                        f"{label}time every workload on Helios",
                        boot_orders(options, workloads),
                        # The untimed profile boot is the first pass's artifact.
                        options.profile_boot and number == 1,
                        helios_pass=True,
                        build_images=number == 1 and not options.prebuilt,
                    ),
                    side="helios",
                    round=number,
                )
            )
        if options.sides & LINUX_SIDES:
            side_commands.append(
                linux_command(
                    options,
                    common,
                    out_root,
                    f"{label}time every counterpart",
                    number,
                    # Round 1 times Helios first, so its record exists before
                    # any Linux invocation starts, even one of an even round,
                    # which runs ahead of its own round's Helios.
                    round_out_root(options, 1) / HELIOS_OUT if Side.HELIOS in options.sides else None,
                )
            )
        # Consecutive rounds swap which side goes first: Helios on the odd
        # rounds, Linux on the even ones.
        commands.extend(side_commands if number % 2 == 1 else reversed(side_commands))
    return commands


def fetched_kernel_profile_label() -> str:
    """The profile this checkout's release kernel was built against.

    `helios-cli profile-fetch` writes the record and the inspector
    refuses a release build without it, so a run that has already booted
    a guest has one; a missing record is a run that never built what it
    says it built. The label is the record's own: `release <tag>` for a
    release's asset, or the branch, commit and run of a `kernel-profile.yml`
    collection (docs/pgo.md, #313).
    """
    if not KERNEL_PROFILE_RECORD.is_file():
        raise SystemExit(
            f"{KERNEL_PROFILE_RECORD} is not there, so this lane's release kernel was not built "
            "against a fetched profile: run `helios-cli profile-fetch` (docs/pgo.md)"
        )
    record = json.loads(KERNEL_PROFILE_RECORD.read_text())
    source = record["source"]
    if source == "release":
        return f"release {record['tag']}"
    if source == "collection":
        return f"{record['head_branch']}@{record['head_sha'][:7]} run {record['run_id']}"
    raise SystemExit(f"{KERNEL_PROFILE_RECORD} names a profile source {source!r} this tool does not know")


def profile_label(path: Path) -> str:
    """A profile named short enough for a table cell."""
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


@dataclass(frozen=True)
class KernelProfiles:
    """The profile each column's kernel was built against, as labelled."""

    candidate: str | None
    baseline: str | None = None
    baseline_rebuild: str | None = None


def kernel_profiles(options: RunOptions) -> KernelProfiles:
    """Which profile each column's kernel was built against.

    The candidate reads the profile the run named, and otherwise the
    release's on a lane whose release builds read one. The baseline image
    reads the profile `--baseline-profile-use` named — its own column's
    collection, when a paired run gathers one per column — and otherwise
    the release's or none, which is exactly what a PGO pairing measures
    once every release publishes a profile: the release's counts against
    a freshly collected set (#226, #384). The baseline rebuild reads the
    second collection `--baseline-rebuild-profile-use` named (#479).
    """
    fetched = fetched_kernel_profile_label() if options.reads_release_profile else None
    candidate = profile_label(options.profile_use) if options.profile_use else fetched
    if not options.paired or options.plain_baseline:
        return KernelProfiles(candidate=candidate)
    baseline = (
        profile_label(options.baseline_profile_use) if options.baseline_profile_use is not None else fetched
    )
    rebuild = (
        profile_label(options.baseline_rebuild_profile_use)
        if options.baseline_rebuild_profile_use is not None
        else None
    )
    return KernelProfiles(candidate=candidate, baseline=baseline, baseline_rebuild=rebuild)


def baseline_arguments(options: RunOptions, out_root: Path) -> list[str]:
    """What the driver needs to time the second image beside the first.

    Either axis of a pairing names the same second output directory: the
    two images write the same file names and the directory is what tells
    their records apart.
    """
    arguments = []
    if options.profile_use is not None:
        arguments.extend(["--helios-profile-use", str(options.profile_use)])
    if options.baseline is not None:
        arguments.extend(["--helios-baseline-root", str(options.baseline.worktree)])
    if options.baseline_profile_use is not None:
        arguments.extend(["--helios-baseline-profile-use", str(options.baseline_profile_use)])
    if options.plain_baseline:
        arguments.append("--helios-baseline-without-kernel-profile")
    if not arguments:
        return []
    arguments.extend(["--helios-baseline-out-dir", str(out_root / HELIOS_BASELINE_OUT)])
    if options.baseline_rebuild_profile_use is not None:
        arguments.extend(
            [
                "--helios-baseline-rebuild-profile-use",
                str(options.baseline_rebuild_profile_use),
                "--helios-baseline-rebuild-out-dir",
                str(out_root / HELIOS_BASELINE_REBUILD_OUT),
            ]
        )
    return arguments


def execute_gated(command: PlannedCommand, gate: HostGateRecorder) -> None:
    """Runs ``command``, reading the host gate before and after a step that times a side (#491)."""
    if command.side is None or command.round is None:
        execute(command)
        return
    gate.take(command.round, command.side, "before")
    execute(command)
    gate.take(command.round, command.side, "after")


def execute(command: PlannedCommand) -> None:
    env = os.environ.copy()
    env.update(command.env)
    argv = command.resolved()
    print(f"==> {command.description}\n    {replace(command, argv=argv).shell()}", flush=True)
    subprocess.run(argv, cwd=command.cwd, env=env, check=True)


def wasm_artifact_digests(workloads: list[dict]) -> dict[str, str]:
    """SHA256 of every wasm any side ran, keyed by repo-relative path."""
    runner = workload_runner()
    digests: dict[str, str] = {}
    for path in runner.guest_paths(REPO_ROOT, workloads):
        if path.is_file() and path.suffix == ".wasm":
            digests[str(path.relative_to(REPO_ROOT))] = sha256_of(path)
    import tomllib

    with BOOT_ARTIFACTS.open("rb") as handle:
        boot = tomllib.load(handle)
    needed = {"dash", "inspector-host", "inspector-tls", "inspector-worker"}
    for workload in workloads:
        needed.update(workload.get("boot_programs", []))
    for artifact in boot["artifact"]:
        if artifact["command"] in needed:
            source = REPO_ROOT / artifact["source"]
            if source.is_file():
                digests[artifact["source"]] = sha256_of(source)
    return dict(sorted(digests.items()))


#: The first two lines of a `<kernel>.pgo-uncovered.txt`: the figures the
#: build wrote (`# uncovered: <n> of <functions>` and `# warnings
#: emitted: <m>`).
PGO_UNCOVERED_HEADER = re.compile(r"# uncovered:\s*(\d+)\s+of\s+(\d+)\s+functions")
PGO_WARNINGS_HEADER = re.compile(r"# warnings emitted:\s*(\d+)")


def inspector_for(workspace_root: Path) -> Path:
    """The `helios-inspector` the checkout at ``workspace_root`` compiles.

    A question about a workspace's kernel artifacts goes to that
    workspace's own tooling: a paired run builds and boots each image
    with the `helios-inspector`/`helios-cli` of its own ref (#356), so a
    baseline worktree's kernel is asked of the baseline's inspector under
    its `target/release`. `HELIOS_INSPECTOR_BIN` names this checkout's
    inspector and no other — it is the pin a run sets for the candidate.
    """
    if workspace_root.resolve() == REPO_ROOT.resolve():
        return Path(os.environ.get("HELIOS_INSPECTOR_BIN", workspace_root / "target" / "release" / "helios"))
    return workspace_root / "target" / "release" / "helios"


def kernel_path(workspace_root: Path, lane: Lane, profile_use: Path | None) -> Path:
    """The kernel image the inspector of ``workspace_root`` boots on ``lane``.

    Asked of the inspector, which owns the mapping from architecture and
    build profile to artifact directory. The answer is a path and not a
    promise that the file exists. A failing `kernel-path` is a broken
    inspector, a wrong workspace root or a refused profile (a `--release`
    x86-64 kernel reads the fetched profile, `helios-cli profile-fetch`),
    and is fatal.
    """
    argv = [
        str(inspector_for(workspace_root)),
        "vm",
        "--arch",
        lane.helios_arch,
        "--release",
        "--accel",
        lane.accelerator,
    ]
    if profile_use is not None:
        argv += ["--profile-use", str(profile_use)]
    argv.append("kernel-path")
    env = os.environ.copy()
    env["HELIOS_WORKSPACE_ROOT"] = str(workspace_root)
    completed = subprocess.run(argv, cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise SystemExit(
            f"`{shlex.join(argv)}` exited with status {completed.returncode}: {completed.stderr.strip()}"
        )
    return Path(completed.stdout.strip())


def helios_cli_for_repo() -> Path:
    """The `helios-cli` this checkout's driver boots with (`HELIOS_CLI_BIN` pins it)."""
    return Path(os.environ.get("HELIOS_CLI_BIN", REPO_ROOT / "target" / "release" / "helios-cli"))


NATIVE_BIN_REFERENCE = re.compile(r"\{native_bin\}/([\w.+-]+)")


def native_counterparts(options: RunOptions, workloads: list[dict]) -> list[str]:
    """The native binaries the Linux sides of the selected workloads run."""
    runner = workload_runner()
    names = set()
    for workload in workloads:
        if workload["name"] in options.skip_linux_workloads:
            continue
        for side in options.sides & LINUX_SIDES:
            for template in runner.counterpart_templates(workload, side.value):
                names.update(NATIVE_BIN_REFERENCE.findall(template))
    return sorted(names)


def missing_prebuilt_files(options: RunOptions, workloads: list[dict]) -> list[str]:
    """Every file a prebuilt run reads that is not on disk, as one line each.

    The kernel image and `helios-bootfs` are named by the inspector's
    `kernel-path`. The inspector has no question for the payload, which
    `kernel-prebuild` writes at `target/kernel-prebuild/<triple>/<build>/`,
    beside the kernel's `target/<triple>/<build>/` (inspector/src/vm.rs,
    `kernel_prebuild_dir`).
    """
    lane = options.lane
    missing = []
    manifest = load_workloads()
    inputs = list(workloads)
    control = manifest["control_workload"]
    if not any(workload["name"] == control for workload in inputs):
        inputs.extend(select_workloads(manifest, [control]))
    for source in sorted(
        {artifact["wasm"] for artifact in gap_bench().artifact_provenance(manifest, inputs)}
    ):
        path = REPO_ROOT / source
        if not path.is_file():
            missing.append(f"{path} (workload or control wasm input)")
    if Side.HELIOS in options.sides:
        inspector = inspector_for(REPO_ROOT)
        cli = helios_cli_for_repo()
        for what, tool in (("helios-inspector", inspector), ("helios-cli", cli)):
            if not (tool.is_file() and os.access(tool, os.X_OK)):
                missing.append(f"{tool} ({what}, not an executable file)")
        if inspector.is_file() and os.access(inspector, os.X_OK):
            kernel = kernel_path(REPO_ROOT, lane, None)
            build_dir, triple_dir = kernel.parent, kernel.parent.parent
            bootfs = (
                triple_dir.parent / "kernel-prebuild" / triple_dir.name / build_dir.name / "helios-bootfs"
            )
            for what, path in (("kernel image", kernel), ("helios-bootfs", bootfs)):
                if not path.is_file():
                    missing.append(f"{path} ({what})")
        else:
            missing.append(
                "the kernel image and helios-bootfs paths (they are asked of the inspector, which is missing)"
            )
    if options.sides & LINUX_SIDES:
        for name in native_counterparts(options, inputs):
            path = NATIVE_ARTIFACTS / lane.guest_arch / name
            if not path.is_file():
                missing.append(f"{path} (native counterpart)")
        runner = workload_runner()
        hosts_plugin = any(
            runner.uses_placeholder(workload, side.value, runner.COMPILER_PLUGIN_PLACEHOLDER)
            for workload in inputs
            if workload["name"] not in options.skip_linux_workloads
            for side in options.sides & LINUX_SIDES
        )
        plugin = compiler_plugin_wasm(lane, options.kernel_build)
        if hosts_plugin and not plugin.is_file():
            missing.append(f"{plugin} (the compiler plugin the helios-bootfs was precompiled from)")
    return missing


def require_prebuilt(options: RunOptions, workloads: list[dict]) -> None:
    """Refuses a prebuilt run before any guest starts if a file it reads is missing."""
    missing = missing_prebuilt_files(options, workloads)
    if missing:
        raise SystemExit(
            "--prebuilt builds nothing, and these files the run reads are missing:\n  - "
            + "\n  - ".join(missing)
        )


def kernel_pgo_uncovered(
    workspace_root: Path,
    lane: Lane,
    profile_use: Path | None,
) -> tuple[int, int] | None:
    """The uncovered/function counts a Helios image's kernel build recorded.

    The inspector counts the `no profile data available for function`
    warnings of a profile-use build and writes them beside the kernel as
    `<kernel>.pgo-uncovered.txt`, headed by the image functions a warning
    named — `<uncovered> of <functions>`, the functions the image defines
    (docs/pgo.md). The kernel's own path is asked of the inspector rather
    than rebuilt here: the mapping from architecture and profile to
    target directory is the inspector's, and a second copy of it in this
    file would be a second thing to keep true. `None` when the build kept
    no list — a plain release build, a target whose releases read no
    profile, or a kernel built before the list existed. A `kernel-path`
    that fails is not that case: it is a broken inspector, a wrong
    workspace root, or a refused profile, and it is fatal rather than a
    missing count.
    """
    listing = Path(str(kernel_path(workspace_root, lane, profile_use)) + ".pgo-uncovered.txt")
    if not listing.is_file():
        return None
    with listing.open("r", encoding="utf-8") as handle:
        first, second = handle.readline(), handle.readline()
    match, warnings = PGO_UNCOVERED_HEADER.match(first), PGO_WARNINGS_HEADER.match(second)
    if match is None or warnings is None:
        raise SystemExit(
            f"{listing} does not open with its `# uncovered:`/`# warnings emitted:` "
            f"lines: {first!r} {second!r}"
        )
    listed = sum(
        1 for line in listing.open("r", encoding="utf-8") if line.strip() and not line.startswith("#")
    )
    if listed != int(warnings.group(1)):
        raise SystemExit(f"{listing} names {warnings.group(1)} emitted warnings but lists {listed}")
    return int(match.group(1)), int(match.group(2))


def kernel_prebuild_dir(lane: Lane, kernel_build: str) -> Path:
    """Where the candidate's `kernel-prebuild` wrote its payload.

    Under the candidate's own build directory: the inspector's prebuild
    writes beside the kernel it prebuilds for, so a PGO candidate's
    bootfs is not in the plain release directory. The directory is the
    build's cargo profile, which for a plain release build is not the
    build's own name.
    """
    return (
        REPO_ROOT
        / "target"
        / "kernel-prebuild"
        / CARGO_TARGETS[lane.helios_arch]
        / KERNEL_BUILD_DIRECTORIES[kernel_build]
    )


def compiler_plugin_wasm(lane: Lane, kernel_build: str) -> Path:
    """The compiler plugin's core module the candidate's prebuild
    precompiled into its bootfs, which the Linux + Wasmtime column of
    `aot-curl` hosts directly, so both columns run one plugin build."""
    return kernel_prebuild_dir(lane, kernel_build) / COMPILER_PLUGIN_WASM


def bootfs_cwasm_digests(lane: Lane, kernel_build: str) -> dict[str, str]:
    """SHA256 of the signed cwasm files the Helios guest loaded."""
    prebuild = kernel_prebuild_dir(lane, kernel_build)
    if not prebuild.is_dir():
        return {}
    return {path.name: sha256_of(path) for path in sorted(prebuild.glob("*.cwasm"))}


def guest_isa_of(run: dict, side: Side, *, required: bool) -> GuestIsa | None:
    """The ISA level a Helios side's `run` record says its guest compiled for.

    The `helios` side is the candidate, built from this commit, so its guest
    always reports one and a record without it is a broken run. The baseline
    image is an older commit that may predate the report.
    """
    raw = run.get("guest_isa")
    if raw is None:
        if required:
            raise SystemExit(f"the {side} side's run record carries no `guest_isa`")
        return None
    return GuestIsa.model_validate(raw)


def linux_wasmtime_isa_flags(run: dict) -> list[str]:
    """The ISA flags the Linux guest's Wasmtime inferred, from its `run` record."""
    flags = run.get("inferred_isa_flags")
    if flags is None:
        raise SystemExit("the linux_wasmtime side's run record carries no `inferred_isa_flags`")
    return list(flags)


def helios_guest_ram(run: dict) -> GuestRam:
    """How the Helios guest's RAM was backed, as its inspector's run record states (#491)."""
    vm = run.get("vm")
    if vm is None or "guest_ram" not in vm:
        raise SystemExit(
            "the helios run record states no vm.guest_ram, so the inspector that boots it "
            "predates --guest-ram and the report cannot say how its RAM was backed"
        )
    backing = vm["guest_ram"]
    return GuestRam(
        backing=backing["backing"], size=vm["memory"], prealloc_threads=backing.get("prealloc_threads")
    )


def linux_guest_ram(lane: Lane) -> GuestRam:
    """How the Fedora guest's RAM is backed: the `-object` its script hands QEMU (#491)."""
    spec = fedora_baseline().guest_ram_backend(lane.linux_vm_memory)
    kind, *entries = spec.split(",")
    if kind != "memory-backend-ram":
        raise SystemExit(f"the Fedora guest's RAM backend is {spec!r}, not a memory-backend-ram")
    options = dict(entry.split("=", 1) for entry in entries)
    return GuestRam(
        backing="prealloc" if options.get("prealloc") == "on" else "lazy",
        size=options["size"],
        prealloc_threads=int(options["prealloc-threads"]) if "prealloc-threads" in options else None,
    )


def compiler_pins(lane: Lane, workloads: list[dict], kernel_build: str) -> tuple[str | None, str | None]:
    """The digests of the compiler plugin build and of the
    `helios-compiler-host` the selection's workloads hosted it with, each
    None when no selected workload names it or it is not on disk."""
    runner = workload_runner()
    plugin = compiler_plugin_wasm(lane, kernel_build)
    host = NATIVE_ARTIFACTS / lane.guest_arch / COMPILER_HOST
    plugin_digest = (
        sha256_of(plugin) if runner.needs_compiler_plugin(workloads) and plugin.is_file() else None
    )
    host_named = any(
        f"{{native_bin}}/{COMPILER_HOST}" in template
        for workload in workloads
        for side in LINUX_SIDES
        for template in runner.counterpart_templates(workload, side.value)
    )
    host_digest = sha256_of(host) if host_named and host.is_file() else None
    return plugin_digest, host_digest


def collect_pins(
    lane: Lane,
    workloads: list[dict],
    kernel_build: str,
    baseline: Baseline | None,
    sides: dict[Side, RawSide],
) -> Pins:
    """Every pin of the run. ``sides`` holds the sides this run timed; a
    side it did not time contributes no pin read from its run record."""
    image_url, image_sha256 = fedora_image(lane.guest_arch)
    plugin_digest, host_digest = compiler_pins(lane, workloads, kernel_build)
    helios = sides.get(Side.HELIOS)
    helios_baseline = sides.get(Side.HELIOS_BASELINE)
    linux_wasmtime = sides.get(Side.LINUX_WASMTIME)
    wasmtime_revision = vendored_wasmtime_pin().revision
    linux_release = wasmtime_linux_release(lane.guest_arch)
    return Pins(
        asymmetries=collect_asymmetries(lane, wasmtime_revision, linux_release),
        guest_isa=guest_isa_of(helios.run, Side.HELIOS, required=True) if helios is not None else None,
        baseline_guest_isa=(
            guest_isa_of(helios_baseline.run, Side.HELIOS_BASELINE, required=False)
            if helios_baseline is not None
            else None
        ),
        linux_wasmtime_inferred_isa_flags=(
            linux_wasmtime_isa_flags(linux_wasmtime.run) if linux_wasmtime is not None else None
        ),
        wasmtime_revision=wasmtime_revision,
        baseline_wasmtime_revision=baseline.wasmtime.revision if baseline is not None else None,
        wasmtime_linux_release=linux_release,
        fedora_image_url=image_url,
        fedora_image_sha256=image_sha256,
        qemu_version=lane.qemu_version,
        vcpus=lane.vcpus,
        memory=lane.memory,
        linux_vm_memory=lane.linux_vm_memory,
        helios_guest_ram=helios_guest_ram(helios.run) if helios is not None else None,
        linux_guest_ram=linux_guest_ram(lane),
        net_backend=lane.net_backend,
        rpc_transport=lane.rpc_transport,
        devices=lane.devices,
        wasm_artifacts=wasm_artifact_digests(workloads),
        bootfs_cwasm=bootfs_cwasm_digests(lane, kernel_build),
        compiler_plugin_wasm=plugin_digest,
        compiler_host=host_digest,
    )


def collect_hardware(lane: Lane) -> Hardware:
    return Hardware(
        host_os=f"{platform.system()} {platform.release()}",
        host_arch=host_arch(),
        cpu=host_cpu_model(),
        logical_cpus=os.cpu_count() or 0,
        memory_bytes=host_memory_bytes(),
        accelerator=lane.accelerator,
        qemu_version=qemu_version(lane.qemu_binary),
    )


def github_run() -> tuple[str | None, str | None, int | None]:
    run_id = os.environ.get("GITHUB_RUN_ID")
    if not run_id:
        return None, None, None
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT")
    return run_id, f"{server}/{repository}/actions/runs/{run_id}", int(attempt) if attempt else None


def samples_instructions(options: RunOptions) -> bool:
    """Whether the driver samples this run's Helios boots at the instruction level.

    The driver's own answer (`HELIOS_BENCH_INSTRUCTION_PROFILE` on a lane
    whose backend has a sampler), for a run that boots Helios at all.
    """
    return Side.HELIOS in options.sides and gap_bench().samples_instructions(options.lane.helios_arch)


def read_instruction_sampling(options: RunOptions, side: Side) -> InstructionSampling | None:
    """How the driver says one Helios column of the run was sampled.

    The driver writes the record for every image of a sampled run and for
    none of an unsampled one, so a record missing from a sampled run, or
    present in an unsampled one, is a column whose sampling the report
    would misstate.
    """
    path = options.out_dir / SIDE_OUT[side] / gap_bench().INSTRUCTION_SAMPLING_RECORD
    sampled = samples_instructions(options)
    if sampled != path.is_file():
        raise SystemExit(
            f"the run {'samples' if sampled else 'does not sample'} its Helios boots at the "
            f"instruction level, and the {side} column {'has no' if sampled else 'has a'} "
            f"sampling record at {path}"
        )
    if not sampled:
        return None
    return InstructionSampling.model_validate_json(path.read_text(encoding="utf-8"))


def thresholds_from(manifest: Manifest, iterations: int | None) -> Thresholds:
    statistics = manifest.statistics
    return Thresholds(
        iterations=iterations or statistics.iterations,
        warmup_discard=statistics.warmup_discard,
        cv_bound=statistics.cv_bound,
        bootstrap_resamples=statistics.bootstrap_resamples,
        confidence=statistics.confidence,
        bootstrap_seed=statistics.bootstrap_seed,
    )


def read_side_rounds(options: RunOptions, side: Side, thresholds: Thresholds) -> RawSide:
    """One side's cells with every alternating round's launches pooled (#491).

    A workload every round has a cell for is pooled; one any round failed
    is a failed cell, since a pool missing a round is not the series the
    run set out to take. A round missing a workload another has is a
    broken run, not a failure of the workload.
    """
    per_round: list[RawSide] = []
    for number in range(1, (options.effective_rounds or 0) + 1):
        out_dir = round_out_root(options, number) / SIDE_OUT[side]
        raw = read_optional_side(out_dir, side, options.lane.rpc_transport, thresholds.warmup_discard, number)
        if raw is None:
            raise SystemExit(f"the {side} side produced no JSONL in round {number} under {out_dir}")
        per_round.append(raw)
    names = sorted({name for raw in per_round for name in raw.cells})
    cells: dict[str, RawCell] = {}
    for name in names:
        missing = [number for number, raw in enumerate(per_round, 1) if name not in raw.cells]
        if missing:
            raise SystemExit(f"the {side} side recorded nothing for {name} in round(s) {missing}")
        failures = [
            f"round {number}: {raw.cells[name].failure}"
            for number, raw in enumerate(per_round, 1)
            if raw.cells[name].failure is not None
        ]
        cells[name] = (
            RawCell(failure="; ".join(failures))
            if failures
            else RawCell(iterations=[it for raw in per_round for it in raw.cells[name].iterations])
        )
    boot_timings = [timing for raw in per_round for timing in raw.boot_timings]
    return RawSide(run=per_round[0].run, cells=cells, boot_timings=boot_timings)


def read_sides(options: RunOptions, thresholds: Thresholds) -> dict[Side, RawSide]:
    sides = {}
    for side in options.sides:
        if options.effective_rounds:
            sides[side] = read_side_rounds(options, side, thresholds)
            continue
        out_dir = options.out_dir / SIDE_OUT[side]
        raw = read_optional_side(out_dir, side, options.lane.rpc_transport, thresholds.warmup_discard)
        if raw is None:
            raise SystemExit(f"the {side} side produced no JSONL under {out_dir}")
        sides[side] = raw
    return sides


def read_controls(options: RunOptions, thresholds: Thresholds) -> dict[Side, tuple[RawSide, RawSide]]:
    """The control pair of each side; over alternating rounds, the first
    round's `before` and the last round's `after`, so the floor is the
    drift of the control across the whole run."""
    rounds = options.effective_rounds
    controls = {}
    for side in options.sides:
        transport = options.lane.rpc_transport
        before = read_control(
            round_out_root(options, 1) / SIDE_OUT[side], side, transport, "before", thresholds.warmup_discard
        )
        after = read_control(
            round_out_root(options, rounds or 1) / SIDE_OUT[side],
            side,
            transport,
            "after",
            thresholds.warmup_discard,
        )
        if before is not None and after is not None:
            controls[side] = (before, after)
    return controls


def collect_control_boot_timings(
    sides: dict[Side, RawSide],
    controls: dict[Side, tuple[RawSide, RawSide]],
) -> None:
    """Attaches `before` and `after` control-boot timings onto each Helios side
    so `boot-to-ready` summarizes every timed boot the pass performed (#569)."""
    for side, (before, after) in controls.items():
        if side in HELIOS_SIDES and side in sides:
            sides[side].boot_timings = [
                *before.boot_timings,
                *sides[side].boot_timings,
                *after.boot_timings,
            ]


def dispersed_headline_workloads(
    sides: dict[Side, RawSide], workloads: list[dict], thresholds: Thresholds
) -> list[str]:
    """The headline workloads whose Helios or baseline cell the gate would
    reject for dispersion, in manifest order."""
    dispersed = []
    for workload in workloads:
        if not workload.get("headline", False):
            continue
        for side in HELIOS_SIDES:
            raw = sides.get(side)
            raw_cell = raw.cells.get(workload["name"]) if raw is not None else None
            if raw_cell is None or raw_cell.failure is not None:
                continue
            if build_cell(side, raw_cell.iterations, thresholds).rejected:
                dispersed.append(workload["name"])
                break
    return dispersed


def retake_plan(
    options: RunOptions,
    iterations: int,
    names: list[str],
    out_name: str,
    reason: str,
    unit_order: dict[str, UnitOrder],
) -> PlannedCommand:
    """The driver invocation that times the workloads ``names`` again on
    every Helios image the run has, under ``out_name/`` beside the first pass."""
    return helios_command(
        options,
        driver_arguments(options, iterations, [{"name": name} for name in names], control=False),
        options.out_dir / out_name,
        f"measure {', '.join(names)} again on every Helios image: {reason}",
        unit_order,
        profile_boot=False,
        build_images=False,
    )


def retake_workloads(
    options: RunOptions,
    iterations: int,
    names: list[str],
    sides: dict[Side, RawSide],
    thresholds: Thresholds,
    out_name: str,
    reason: str,
    unit_order: dict[str, UnitOrder],
) -> dict[Side, dict[str, RawCell]]:
    """Times the workloads ``names`` again on every Helios image the run has,
    back to back through the same driver, and replaces their cells on every
    image so the columns stay paired. Returns the cells the second pass
    replaced, per image: the first pass of those workloads."""
    if not names:
        return {}
    execute(retake_plan(options, iterations, names, out_name, reason, unit_order))
    replaced: dict[Side, dict[str, RawCell]] = {}
    for side in options.sides & HELIOS_SIDES:
        out_dir = options.out_dir / out_name / SIDE_OUT[side]
        raw = read_optional_side(out_dir, side, options.lane.rpc_transport, thresholds.warmup_discard)
        if raw is None:
            raise SystemExit(f"the second pass produced no JSONL for the {side} side under {out_dir}")
        for name in names:
            cell = raw.cells.get(name)
            if cell is None:
                raise SystemExit(
                    f"the second pass of {name} wrote no records for the {side} side under {out_dir}"
                )
            first = sides[side].cells.get(name)
            if first is not None:
                replaced.setdefault(side, {})[name] = first
            sides[side].cells[name] = cell
    return replaced


def retake(
    options: RunOptions,
    iterations: int,
    workloads: list[dict],
    sides: dict[Side, RawSide],
    thresholds: Thresholds,
    orders: dict[str, UnitOrder],
) -> list[str]:
    """Re-measures, once, each headline workload whose cell the gate would
    reject for dispersion.

    A cell past the dispersion bound cannot be trusted to detect a
    regression, and a headline workload without a trustworthy pair blocks
    (run 34390597958: one baseline cell at CV 0.15012 against 0.150 cost
    the whole hour). A retake that is still dispersed stands: a host that
    cannot produce two clean series in a row is the inconclusive case, not
    a loop. The retake replaces the pass it repeats, so it boots each
    workload's images in the order that pass did (``orders``).
    """
    # Over alternating rounds a retake would replace a pooled cell with one
    # pass of one side, breaking the alternation the cell was taken under.
    if Side.HELIOS not in options.sides or options.effective_rounds:
        return []
    names = dispersed_headline_workloads(sides, workloads, thresholds)
    retake_workloads(
        options,
        iterations,
        names,
        sides,
        thresholds,
        RETAKE_OUT,
        "the first pass was too dispersed to gate on",
        {name: orders[name] for name in names} if options.paired else {},
    )
    return names


def regressed_headline_workloads(report: Report) -> list[str]:
    """The headline workloads the paired gate would block on, in report order."""
    result = evaluate_paired(report)
    if result is None or result.inconclusive:
        return []
    names: list[str] = []
    for row in result.headline_regressions:
        if row.workload not in names:
            names.append(row.workload)
    return names


@dataclass(frozen=True)
class Reconfirmation:
    """The workloads the reconfirm measured again, and their first pair.

    `first_pass` holds, per Helios image, the cells the second pair
    replaced. The report keeps them beside the second pair: how far one
    image moved between its two boots is part of the row's floor.
    """

    names: list[str] = field(default_factory=list)
    first_pass: dict[Side, dict[str, RawCell]] = field(default_factory=dict)


def reconfirm(
    options: RunOptions,
    iterations: int,
    report: Report,
    sides: dict[Side, RawSide],
    thresholds: Thresholds,
    orders: dict[str, UnitOrder],
) -> Reconfirmation:
    """Measures, once, every headline workload the paired gate would block on.

    A regression that is the change's own reproduces on a second pair of
    boots; a drift between two boots does not (run 34404354482:
    `sched-tasks` +6.9% on a 6.7% floor, identical kernels). The regressed
    workloads are timed again on every image back to back, and the second
    pair is what the gate reads, so a regression has to show twice. One
    pass: a host that drifts twice in a row still fails the check.

    The second pair boots each workload's images in the reverse of the
    order its first pair did (``orders``): a replicate that put the same
    image in the same slot as the original would share any bias of that
    slot with it. The first pair is returned rather than dropped, so the
    report keeps both and the gate can hold each row to how far one image
    moved between its two boots — run 38940834451's baseline image put
    `fs-smallfiles` at 193 ms on one boot and 233 ms on the next.
    """
    if not report.run.paired:
        return Reconfirmation()
    names = regressed_headline_workloads(report)
    first_pass = retake_workloads(
        options,
        iterations,
        names,
        sides,
        thresholds,
        RECONFIRM_OUT,
        "the first pair of boots regressed and a regression has to show twice",
        {name: orders[name].flipped() for name in names},
    )
    return Reconfirmation(names=names, first_pass=first_pass)


#: What `run_suite`'s report assembly takes: the cells of one pass, its
#: control, the workloads it retook, its reconfirmation, and the noise
#: retry record when there is one.
BuildReport = Callable[
    [dict[Side, RawSide], Control | None, list[str], Reconfirmation, NoiseRetry | None], Report
]


def retry(
    options: RunOptions,
    iterations: int,
    workloads: list[dict],
    report: Report,
    first_sides: dict[Side, RawSide],
    first_reconfirmation: Reconfirmation,
    thresholds: Thresholds,
    build: BuildReport,
    helios_seconds: float,
    run_started: float,
) -> Report | None:
    """Measures the paired suite a second time when the first pass's control is unreadable.

    An inconclusive control means the host moved by more than any effect a
    change could show while the suite ran, so no row can take a verdict —
    but one noisy stretch says nothing about the same machine an hour later,
    and redispatching would only hope to draw a quieter one. The control
    pair and the suite therefore run once more in the same job, on the same
    host, under ``retry/`` beside the first pass; retake and reconfirm apply
    to the second pass as they did to the first, and the report the gate
    reads is the second pass's. One retry: a second pass still past the
    bound is a host that could not produce a clean control twice, and the
    run fails as it would have without one (#375). An unpaired run has no
    paired verdict to retry and is never re-measured, and neither is a
    first pass whose floor stayed under the bound.

    The second pass re-runs only the Helios images — the Linux sides'
    first-pass cells stand — so a retry pass needs a baseline
    (``--baseline-ref`` or ``--profile-use``) to compare, which every paired
    run already has. When the run carries a ``--job-timeout-minutes`` the
    retry is sized against it first: a second pass is estimated at the
    first pass's Helios wall time (``helios_seconds``, measured against the
    monotonic ``run_started``), and one that would outlast what the budget
    has left is not started — the first pass's report stands, still
    inconclusive, with a ``skipped-for-budget`` record on the run. And a retry
    pass that comes back without the control pair it was asked to measure
    is a failed pass, not a clean one: the run stops naming the side and
    the files it expected rather than reporting a floor of zero.
    """
    result = evaluate_paired(report)
    # Only the floor can be redrawn on this host: an under-profiled column
    # needs a profile collected from its own commit, which a second pass
    # of the same builds cannot produce (#384).
    if result is None or result.noise_floor <= result.floor_bound:
        return None
    if options.job_timeout_minutes is not None:
        remaining = options.job_timeout_minutes * 60 - (time.monotonic() - run_started)
        if helios_seconds > remaining:
            print(
                f"the second pass would need {helios_seconds:.0f} s and "
                f"{remaining:.0f} s remain of the job's budget; the run stays inconclusive",
                flush=True,
            )
            return build(
                first_sides,
                report.control,
                report.run.retaken,
                first_reconfirmation,
                RetrySkippedForBudget(
                    first_noise_floor=result.noise_floor,
                    needed_seconds=helios_seconds,
                    remaining_seconds=remaining,
                ),
            )
    retry_options = replace(
        options,
        out_dir=options.out_dir / RETRY_OUT,
        sides=options.sides & HELIOS_SIDES,
        runtime_subdir=options.runtime_subdir / RETRY_OUT,
    )
    orders = boot_orders(retry_options, workloads)
    execute(
        helios_command(
            retry_options,
            driver_arguments(retry_options, iterations, workloads, control=True),
            retry_options.out_dir,
            "measure the control pair and every workload on every Helios image once more: "
            f"the first pass's noise floor crossed the {result.floor_bound:.3f} bound",
            orders,
            profile_boot=False,
            build_images=False,
        )
    )
    second_sides = read_sides(retry_options, thresholds)
    retaken = retake(retry_options, iterations, workloads, second_sides, thresholds, orders)
    controls = read_controls(retry_options, thresholds)
    for side in sorted(retry_options.sides):
        out_dir = retry_options.out_dir / SIDE_OUT[side]
        pair = controls.get(side)
        if pair is None:
            raise SystemExit(
                f"the retry pass produced no control pair for the {side} side: "
                f"{out_dir / SIDE_CONTROL_JSONL[side].format(moment='before')} and "
                f"{out_dir / SIDE_CONTROL_JSONL[side].format(moment='after')} were expected"
            )
        for moment, raw in (("before", pair[0]), ("after", pair[1])):
            if report.control.workload not in raw.cells:
                raise SystemExit(
                    f"the retry pass's {side} side control at "
                    f"{out_dir / SIDE_CONTROL_JSONL[side].format(moment=moment)} "
                    f"recorded no `{report.control.workload}` cell"
                )
    control = build_control(report.control.workload, controls, thresholds)
    collect_control_boot_timings(second_sides, controls)
    for side, raw in first_sides.items():
        second_sides.setdefault(side, raw)
    record = RetriedForNoise(
        first_noise_floor=result.noise_floor,
        second_noise_floor=control.noise_floor,
    )
    second = build(second_sides, control, retaken, Reconfirmation(), record)
    reconfirmation = reconfirm(retry_options, iterations, second, second_sides, thresholds, orders)
    if reconfirmation.names:
        second = build(second_sides, control, retaken, reconfirmation, record)
    return second


def run_suite(options: RunOptions, manifest: Manifest, dry_run: bool = False) -> Report | None:
    lane = options.lane
    deviations = host_deviations(lane)
    if options.network.reuse_host_listeners:
        deviations.append(
            "shared host listeners requested for reconnect diagnosis; not performance acceptance"
        )
    if samples_instructions(options):
        deviations.append(
            "instruction sampling requested for diagnosis: every Helios timing carries the "
            "sampler's overhead; not performance acceptance"
        )
    if deviations and not options.advisory:
        raise SystemExit(
            "this host deviates from lane "
            f"{lane.name}; refusing to produce a publishable report:\n  - " + "\n  - ".join(deviations)
        )
    paired = options.paired
    if paired and not {Side.HELIOS, Side.HELIOS_BASELINE} <= options.sides:
        raise SystemExit(
            "a paired run times both Helios images: --sides has to name helios and helios_baseline"
        )
    if not paired and Side.HELIOS_BASELINE in options.sides:
        raise SystemExit(
            "the helios_baseline side needs --baseline-ref or --profile-use to say what it is built from"
        )
    if options.rebuilt != (Side.HELIOS_BASELINE_REBUILD in options.sides):
        raise SystemExit(
            "a run that rebuilds the baseline times it as the helios_baseline_rebuild side, and "
            "only such a run has that side: --sides and --baseline-rebuild-profile-use disagree"
        )
    if options.prebuilt and paired:
        raise SystemExit(
            "--prebuilt builds nothing, and a paired run builds its second Helios image: "
            "drop --prebuilt or the pairing options"
        )
    if options.compiler_isa_level is not None and Side.HELIOS in options.sides:
        raise SystemExit(
            "--compiler-isa-level names the level of a run that does not time the helios side; "
            "this run times it, and the Linux compile follows the level its guest reports"
        )
    workload_manifest = load_workloads()
    workloads = select_workloads(workload_manifest, options.workload_names)
    commands = plan(options, manifest, workloads)
    if dry_run:
        for deviation in deviations:
            print(f"deviation: {deviation}")
        for command in commands:
            print(f"# {command.description}\n{command.shell()}")
        return None
    if options.prebuilt:
        require_prebuilt(options, workloads)

    # The monotonic clock the retry's budget check reads, started before
    # the baseline is prepared and the first command runs: `started`
    # below is the report's wall timestamp.
    run_started = time.monotonic()
    if options.baseline is not None:
        # Before the clock starts: the worktree, the links it shares with
        # the candidate, and the build the driver then does are all fixed
        # costs of the pairing, not of any workload.
        prepare_baseline(options.baseline)

    started = datetime.now(UTC).isoformat(timespec="seconds")
    options.out_dir.mkdir(parents=True, exist_ok=True)
    helios_seconds = 0.0
    gate = HostGateRecorder()
    for command in commands:
        before = time.monotonic()
        execute_gated(command, gate)
        if command.helios_pass:
            helios_seconds = time.monotonic() - before
    host_gate = gate.record()
    deviations = [*deviations, *gate_deviations(host_gate)]
    thresholds = thresholds_from(manifest, options.iterations)
    orders = boot_orders(options, workloads)
    sides = read_sides(options, thresholds)
    retaken = retake(options, thresholds.iterations, workloads, sides, thresholds, orders)
    controls = read_controls(options, thresholds)
    collect_control_boot_timings(sides, controls)
    control = build_control(workload_manifest["control_workload"], controls, thresholds)
    run_id, run_url, attempt = github_run()

    profiles = kernel_profiles(options)
    # Both builds of the baseline commit come out of its one worktree.
    baseline_root = options.baseline.worktree if options.baseline is not None else REPO_ROOT

    def build(
        sides: dict[Side, RawSide],
        control: Control | None,
        retaken: list[str],
        reconfirmation: Reconfirmation,
        noise_retry: NoiseRetry | None = None,
    ) -> Report:
        finished = datetime.now(UTC).isoformat(timespec="seconds")
        # The uncovered/function counts each profile-use image's build
        # left beside its kernel; None where the build kept no list.
        candidate_uncovered = (
            kernel_pgo_uncovered(REPO_ROOT, lane, options.profile_use)
            if options.kernel_build == PROFILE_USE_BUILD
            else None
        )
        baseline_uncovered = (
            kernel_pgo_uncovered(
                baseline_root,
                lane,
                # A per-column profile names the baseline's own
                # pgo-kernels/<digest> build directory the same way the
                # candidate's does (#384); None is the shared
                # fetched-profile build it replaces.
                options.baseline_profile_use,
            )
            if options.baseline_kernel_build == PROFILE_USE_BUILD
            else None
        )
        rebuild_uncovered = (
            kernel_pgo_uncovered(baseline_root, lane, options.baseline_rebuild_profile_use)
            if options.baseline_rebuild_profile_use is not None
            else None
        )
        run = RunInfo(
            id=run_id,
            url=run_url,
            attempt=attempt,
            lane=lane.name,
            runner_label=options.runner_label or lane.runs_on(options.advisory),
            advisory=options.advisory,
            publishable=not options.advisory and not deviations,
            deviations=deviations,
            started_at=started,
            finished_at=finished,
            helios_git_sha=git_sha(),
            # A PGO pairing varies the build and not the commit, so the
            # baseline image is this same commit: the run record says so
            # rather than leaving the column unattributed.
            baseline_git_sha=options.baseline.sha if options.baseline else (git_sha() if paired else None),
            baseline_ref=options.baseline.ref if options.baseline else None,
            # The tooling is the same statement as the kernel's: each
            # side's helios-inspector/helios-cli are built from the commit
            # its guest is built from (#356).
            inspector_git_sha=git_sha(),
            baseline_inspector_git_sha=options.baseline.sha
            if options.baseline
            else (git_sha() if paired else None),
            kernel_build=options.kernel_build,
            prebuilt=options.prebuilt,
            baseline_kernel_build=options.baseline_kernel_build,
            kernel_profile=profiles.candidate,
            baseline_kernel_profile=profiles.baseline,
            kernel_pgo_uncovered=(candidate_uncovered[0] if candidate_uncovered is not None else None),
            kernel_pgo_functions=(candidate_uncovered[1] if candidate_uncovered is not None else None),
            baseline_kernel_pgo_uncovered=(baseline_uncovered[0] if baseline_uncovered is not None else None),
            baseline_kernel_pgo_functions=(baseline_uncovered[1] if baseline_uncovered is not None else None),
            baseline_rebuild_kernel_profile=profiles.baseline_rebuild,
            kernel_profile_cpu=read_profile_cpu(options.profile_use),
            baseline_kernel_profile_cpu=(
                read_profile_cpu(options.baseline_profile_use)
                if paired and not options.plain_baseline
                else None
            ),
            baseline_rebuild_kernel_profile_cpu=read_profile_cpu(options.baseline_rebuild_profile_use),
            baseline_rebuild_kernel_pgo_uncovered=(
                rebuild_uncovered[0] if rebuild_uncovered is not None else None
            ),
            baseline_rebuild_kernel_pgo_functions=(
                rebuild_uncovered[1] if rebuild_uncovered is not None else None
            ),
            instruction_sampling=read_instruction_sampling(options, Side.HELIOS),
            baseline_instruction_sampling=(
                read_instruction_sampling(options, Side.HELIOS_BASELINE) if paired else None
            ),
            baseline_rebuild_instruction_sampling=(
                read_instruction_sampling(options, Side.HELIOS_BASELINE_REBUILD) if options.rebuilt else None
            ),
            retaken=retaken,
            reconfirmed=reconfirmation.names,
            noise_retry=noise_retry,
            rounds=options.effective_rounds,
            host_gate=host_gate,
        )
        return assemble_report(
            workloads=workloads,
            sides=sides,
            control=control,
            run=run,
            hardware=collect_hardware(lane),
            pins=collect_pins(lane, workloads, options.kernel_build, options.baseline, sides),
            thresholds=thresholds,
            first_pass=reconfirmation.first_pass,
        )

    report = build(sides, control, retaken, Reconfirmation())
    reconfirmation = reconfirm(options, thresholds.iterations, report, sides, thresholds, orders)
    if reconfirmation.names:
        report = build(sides, control, retaken, reconfirmation)
    retried = retry(
        options,
        thresholds.iterations,
        workloads,
        report,
        sides,
        reconfirmation,
        thresholds,
        build,
        helios_seconds,
        run_started,
    )
    return retried or report
