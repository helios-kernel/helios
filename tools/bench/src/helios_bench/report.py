"""The report a benchmark run produces: one JSON document, fully typed.

Everything a reader needs to reproduce or dispute a number is in here:
the hardware, every pin, every iteration of every cell, the derived
statistics, and the verdicts the tables print.
"""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, Field

REPORT_SCHEMA_VERSION = 1


class Side(StrEnum):
    HELIOS = "helios"
    #: A second Helios image, built from another commit and timed against
    #: `HELIOS` on the same host in the same job. Present only in a paired
    #: run; see `helios_bench.baseline`.
    HELIOS_BASELINE = "helios_baseline"
    #: The baseline commit built a second time, from a second profile
    #: collected independently of the one `HELIOS_BASELINE` was built
    #: against, and timed beside both other images in the same job. How
    #: far it lands from `HELIOS_BASELINE` is how far a column moves
    #: between two builds of one commit, which is what a per-run profile
    #: collection adds to every shift the paired comparison reads (#479).
    HELIOS_BASELINE_REBUILD = "helios_baseline_rebuild"
    LINUX_WASMTIME = "linux_wasmtime"
    LINUX_NATIVE = "linux_native"


SIDE_LABELS = {
    Side.HELIOS: "Helios",
    Side.HELIOS_BASELINE: "Helios (baseline)",
    Side.HELIOS_BASELINE_REBUILD: "Helios (baseline rebuild)",
    Side.LINUX_WASMTIME: "Linux + Wasmtime",
    Side.LINUX_NATIVE: "Native Linux",
}

#: The order a table and a plot put the sides in. The baseline columns
#: are printed only by a run that produced them, so an unpaired report
#: renders exactly as it did before the paired mode existed.
TABLE_SIDE_ORDER = [
    Side.HELIOS,
    Side.HELIOS_BASELINE,
    Side.HELIOS_BASELINE_REBUILD,
    Side.LINUX_WASMTIME,
    Side.LINUX_NATIVE,
]

#: The sides only a paired run measures.
PAIRED_SIDES = frozenset({Side.HELIOS_BASELINE, Side.HELIOS_BASELINE_REBUILD})

#: Every column a Helios image produces; the rest are the Linux guest's.
HELIOS_SIDES = frozenset({Side.HELIOS, Side.HELIOS_BASELINE, Side.HELIOS_BASELINE_REBUILD})


class Clock(StrEnum):
    """What a row's compared `elapsed_ms` was timed with (#491).

    `helios_bench.sources.compared_clock` chooses the process clock a row
    starts from; a workload declaring `primary_metric_ms` is re-rooted onto
    `WORKLOAD_METRIC` during assembly.
    """

    #: The inspector's host-side `Instant` around the guest RPC: the
    #: transport the RPC rode is inside every value.
    HOST_ROUND_TRIP = "host-round-trip"
    #: The kernel's own launch duration, the `exec` reply's
    #: `launch-nanos`: from the launch call's arrival in the kernel to
    #: its result being in hand, with no transport inside it.
    KERNEL_LAUNCH = "kernel-launch"
    #: `time.perf_counter_ns()` around `subprocess.run` inside the Linux
    #: guest (`linux_workload_runner.py`).
    GUEST_PROCESS = "guest-process"
    #: The inspector's host-side `Instant` from QEMU spawn until the initial
    #: readiness RPC answered (#569).
    HOST_BOOT = "host-boot"
    #: A phase timer the workload itself emitted as a `bench.<name>` metric,
    #: re-rooted onto the compared value because the two sides' process wall
    #: times contain deliberately different policy waits.
    WORKLOAD_METRIC = "workload-metric"


CLOCK_LABELS = {
    Clock.HOST_ROUND_TRIP: "the host-side round trip of the inspector RPC",
    Clock.KERNEL_LAUNCH: "the kernel's launch duration from the `exec` reply",
    Clock.GUEST_PROCESS: "the in-guest time around the process",
    Clock.HOST_BOOT: "the inspector's host-side clock from QEMU spawn to RPC ready",
    Clock.WORKLOAD_METRIC: "the workload's own in-guest phase timer",
}


class WorkloadClass(StrEnum):
    STARTUP = "startup"
    HOSTCALL = "hostcall"
    IPC = "ipc"
    SCHED = "sched"
    NET = "net"
    FS = "fs"
    COMPUTE = "compute"
    MEMORY = "memory"


CLASS_LABELS = {
    WorkloadClass.STARTUP: "Instance start-up",
    WorkloadClass.HOSTCALL: "Host call vs syscall",
    WorkloadClass.IPC: "IPC",
    WorkloadClass.SCHED: "Scheduling",
    WorkloadClass.NET: "Network",
    WorkloadClass.FS: "File I/O",
    WorkloadClass.COMPUTE: "Compute parity",
    WorkloadClass.MEMORY: "Memory & swap",
}


class RetriedForNoise(BaseModel):
    """The paired suite was measured once more because the first pass's
    noise floor crossed the bound (#375): a noisy stretch says something
    about that hour of the host and nothing about the next, so both
    floors are kept and the second pass's is the one this report's
    verdicts read."""

    kind: Literal["retried"] = "retried"
    first_noise_floor: float = Field(
        description="the first pass's noise floor — the one that crossed cv_bound"
    )
    second_noise_floor: float = Field(
        description="the retry pass's noise floor — the one this report's verdicts read"
    )


class RetrySkippedForBudget(BaseModel):
    """The first pass's noise floor crossed the bound but the one retry
    was not started: a second pass, estimated at the first pass's Helios
    wall time, would have outlasted what remained of the job's
    ``--job-timeout-minutes``. The report is the first pass's — still
    inconclusive — and the two numbers are what the decision was made
    from."""

    kind: Literal["skipped-for-budget"] = "skipped-for-budget"
    first_noise_floor: float = Field(
        description="the first pass's noise floor — the one that crossed cv_bound"
    )
    needed_seconds: float = Field(
        description="the first pass's Helios wall time — what a second pass was sized at"
    )
    remaining_seconds: float = Field(
        description="what remained of the run's --job-timeout-minutes when the retry was weighed"
    )


#: What `RunInfo.noise_retry` carries: the retry either ran or it did
#: not, and each outcome's shape has exactly the fields it can produce —
#: an impossible combination has no representation.
NoiseRetry = Annotated[RetriedForNoise | RetrySkippedForBudget, Field(discriminator="kind")]


class InstructionSampling(BaseModel):
    """How one Helios column's boots were sampled at the instruction level.

    Sampling is a diagnosis that changes what is timed: every processor's
    timer interrupts at the sampling period instead of the scheduler tick,
    and a kernel task drains the samples, so every timing of a sampled
    column carries the sampler's overhead (docs/benchmarks.md). The driver
    samples every boot of every image of a run alike or refuses the run
    (#475); this is what the guests said about it.
    """

    period_nanos: int = Field(
        description="the interval between two samples on one processor, as every boot's guest reported it"
    )
    boots: int = Field(description="boots whose inspector reported a capture")
    samples: int = Field(description="samples captured over those boots")
    dropped: int = Field(description="samples the guest's rings refused over those boots")


class PressureReading(BaseModel):
    """One `kern.memorystatus_vm_pressure_level` reading around a side of a round."""

    round: int
    side: str = Field(description="`helios` or `linux`: the side the reading brackets")
    moment: Literal["before", "after"]
    level: int


#: What `kern.memorystatus_vm_pressure_level` reads on a host under no
#: memory pressure; 2 is warn and 4 is critical.
PRESSURE_NORMAL = 1


class HostGate(BaseModel):
    """The host state a run was gated on, and what it read (#491).

    On macOS memory pressure is read around every side of every round,
    and the run is inconclusive unless it was normal throughout. A Linux
    host is not gated: there is no equivalent reading this tool takes.
    """

    applies: bool
    note: str = Field(description="what was read and why, or why the gate does not apply to this host")
    readings: list[PressureReading] = Field(default_factory=list)

    @property
    def violations(self) -> list[PressureReading]:
        return [reading for reading in self.readings if reading.level != PRESSURE_NORMAL]

    @property
    def inconclusive(self) -> bool:
        return bool(self.violations)


class RunInfo(BaseModel):
    id: str | None
    url: str | None
    attempt: int | None
    lane: str
    runner_label: str
    advisory: bool
    publishable: bool
    deviations: list[str]
    started_at: str
    finished_at: str
    helios_git_sha: str = Field(description="the candidate: the commit the `helios` side was built from")
    baseline_git_sha: str | None = Field(
        default=None,
        description="the commit the `helios_baseline` side was built from, when the run was paired",
    )
    baseline_ref: str | None = Field(
        default=None, description="what the run was asked to pair against, before it was resolved"
    )
    inspector_git_sha: str | None = Field(
        default=None,
        description=(
            "the commit the `helios` side's `helios-inspector` and `helios-cli` were built "
            "from — the tooling that builds the kernel and speaks the guest's "
            "helios-inspector-protocol at boot (#356)"
        ),
    )
    baseline_inspector_git_sha: str | None = Field(
        default=None,
        description=(
            "the commit the `helios_baseline` side's `helios-inspector` and `helios-cli` "
            "were built from, when the run was paired"
        ),
    )
    kernel_build: str = Field(
        default="release",
        description=(
            "the cargo profile the `helios` kernel was built with: `release`, or "
            "`profile-use` for the profile-guided build of docs/pgo.md"
        ),
    )
    baseline_kernel_build: str | None = Field(
        default=None,
        description=(
            "the cargo profile the `helios_baseline` kernel was built with, when the run was paired"
        ),
    )
    prebuilt: bool = Field(
        default=False,
        description=(
            "the host compiled nothing: the kernel, the tooling and the native counterparts were "
            "put in place beforehand, so `helios_git_sha` is the checkout the run read its "
            "manifests from, not a statement of what built them"
        ),
    )
    retaken: list[str] = Field(
        default_factory=list,
        description="headline workloads timed again on every Helios image after a dispersed first pass",
    )
    reconfirmed: list[str] = Field(
        default_factory=list,
        description="headline workloads timed again on both images after the first pair of boots regressed",
    )
    instruction_sampling: InstructionSampling | None = Field(
        default=None,
        description=(
            "how the `helios` column was sampled at the instruction level; None when it was "
            "not, which is every run that did not ask for an instruction profile"
        ),
    )
    baseline_instruction_sampling: InstructionSampling | None = Field(
        default=None,
        description="how the `helios_baseline` column was sampled, when the run was paired and sampled",
    )
    noise_retry: NoiseRetry | None = Field(
        default=None,
        description=(
            "the paired suite was measured once more because the first pass's noise floor "
            "crossed the bound (#375); None when the first pass was readable or the run "
            "was not paired"
        ),
    )
    kernel_profile: str | None = Field(
        default=None,
        description=(
            "the kernel profile the `helios` kernel was built against: the fetched one as its "
            "record labels it (`release <tag>`, or `<branch>@<sha> run <id>` for a "
            "kernel-profile.yml collection), or the file the run named (docs/pgo.md)"
        ),
    )
    baseline_kernel_profile: str | None = Field(
        default=None,
        description=(
            "the kernel profile the `helios_baseline` kernel was built against, when the run was paired"
        ),
    )
    kernel_pgo_uncovered: int | None = Field(
        default=None,
        description=(
            "functions the `helios` kernel's profile-use build listed as uncovered "
            "(`helios-kernel.pgo-uncovered.txt` beside the kernel image, docs/pgo.md); "
            "None when the build was not a profile-use one or recorded no list"
        ),
    )
    kernel_pgo_functions: int | None = Field(
        default=None,
        description=(
            "functions the `helios` kernel image defines — the denominator of "
            "`kernel_pgo_uncovered`, read off the image's symbol table"
        ),
    )
    baseline_kernel_pgo_uncovered: int | None = Field(
        default=None,
        description="the uncovered count for the baseline image, when the run was paired",
    )
    baseline_kernel_pgo_functions: int | None = Field(
        default=None,
        description="the denominator for the baseline image, when the run was paired",
    )
    baseline_rebuild_kernel_profile: str | None = Field(
        default=None,
        description=(
            "the second, independently collected kernel profile the `helios_baseline_rebuild` "
            "column's kernel was built against: the baseline commit built a second time, so "
            "the comparison can measure how far two builds of one commit move apart (#479); "
            "None when the run built no rebuild column"
        ),
    )
    kernel_profile_cpu: str | None = Field(
        default=None,
        description=(
            "the host CPU model that collected the `helios` column's kernel profile, when "
            "recorded beside the `.profdata` (#906)"
        ),
    )
    baseline_kernel_profile_cpu: str | None = Field(
        default=None,
        description=(
            "the host CPU model that collected the `helios_baseline` column's kernel profile, "
            "when recorded beside the `.profdata` (#906)"
        ),
    )
    baseline_rebuild_kernel_profile_cpu: str | None = Field(
        default=None,
        description=(
            "the host CPU model that collected the `helios_baseline_rebuild` column's kernel "
            "profile, when recorded beside the `.profdata` (#906)"
        ),
    )
    baseline_rebuild_kernel_pgo_uncovered: int | None = Field(
        default=None,
        description="the uncovered count for the baseline rebuild image, when the run built one",
    )
    baseline_rebuild_kernel_pgo_functions: int | None = Field(
        default=None,
        description="the denominator for the baseline rebuild image, when the run built one",
    )
    baseline_rebuild_instruction_sampling: InstructionSampling | None = Field(
        default=None,
        description="how the `helios_baseline_rebuild` column was sampled, when the run built and sampled it",
    )
    rounds: int | None = Field(
        default=None,
        description=(
            "the number of alternating rounds the run took (#491): each round times both sides "
            "once and consecutive rounds swap which goes first; None is a single pass"
        ),
    )
    host_gate: HostGate | None = Field(
        default=None,
        description="the host state the run was gated on and every reading it took; None for a report "
        "written before the gate existed",
    )

    @property
    def paired(self) -> bool:
        return self.baseline_git_sha is not None

    @property
    def rebuilt(self) -> bool:
        """Whether the run built the baseline commit twice, from two profiles."""
        return self.baseline_rebuild_kernel_profile is not None


class Hardware(BaseModel):
    host_os: str
    host_arch: str
    cpu: str
    logical_cpus: int
    memory_bytes: int
    accelerator: str
    qemu_version: str | None


class GuestIsa(BaseModel):
    """The instruction-set level a Helios guest compiled guest code for."""

    level: str = Field(description="the level name the guest reports, such as `x86-64-v4`")
    extras: list[str] = Field(
        description="the features the compiled code uses beyond `level`; empty when there are none"
    )

    def describe(self) -> str:
        return "+".join([self.level, *self.extras])


class Asymmetry(BaseModel):
    """One thing the two columns of a lane still differ in by construction (#491)."""

    what: str
    helios: str
    linux: str


class GuestRam(BaseModel, frozen=True):
    """How the host backed one guest's RAM (#491).

    A guest whose RAM QEMU maps lazily pays a host page fault on the
    first touch of every page, and one whose RAM is preallocated does
    not, so the two columns compare alike only when this is equal.
    """

    backing: Literal["lazy", "prealloc"]
    size: str = Field(description="the guest's `-m` size, which a backend must match")
    prealloc_threads: int | None = Field(
        default=None, description="the threads QEMU populated a preallocated backend with"
    )

    def describe(self) -> str:
        if self.backing == "lazy":
            return f"{self.size}, mapped lazily"
        return f"{self.size}, `memory-backend-ram` preallocated by {self.prealloc_threads} threads"


class Pins(BaseModel):
    guest_isa: GuestIsa | None = Field(
        default=None,
        description=(
            "the ISA level the `helios` side's guest compiled guest code for, as the guest "
            "reported it over the inspector RPC; None for a report written before the "
            "field existed, or one whose run did not boot the `helios` side"
        ),
    )
    baseline_guest_isa: GuestIsa | None = Field(
        default=None,
        description=(
            "the same for the `helios_baseline` side; None when the run was not paired or "
            "the baseline commit's guest does not report it"
        ),
    )
    linux_wasmtime_inferred_isa_flags: list[str] | None = Field(
        default=None,
        description=(
            "the Cranelift ISA flags the Linux column's Wasmtime enabled on the Linux guest "
            "(`wasmtime settings --json`, `inferred`), sorted; None for a report written "
            "before the field existed, or one whose run did not time the `linux_wasmtime` side"
        ),
    )
    wasmtime_revision: str = Field(
        description="the Wasmtime fork revision the `helios` side was built against"
    )
    baseline_wasmtime_revision: str | None = Field(
        default=None,
        description=(
            "the Wasmtime fork revision the `helios_baseline` side and its rebuild were "
            "built against — the one the baseline commit pins (#486) — when the run was paired"
        ),
    )
    wasmtime_linux_release: str
    fedora_image_url: str
    fedora_image_sha256: str
    qemu_version: str
    vcpus: int
    memory: str
    linux_vm_memory: str
    helios_guest_ram: GuestRam | None = Field(
        default=None,
        description=(
            "how the `helios` guest's RAM was backed, as its inspector's run record states; "
            "None for a report written before the field existed or a run without a Helios side"
        ),
    )
    linux_guest_ram: GuestRam | None = Field(
        default=None,
        description=(
            "how the Fedora guest's RAM was backed, from `guest_ram_backend` in "
            "fedora_qemu_baseline.py; None for a report written before the field existed"
        ),
    )
    net_backend: str
    rpc_transport: Literal["serial", "vsock"] | None = Field(
        default=None,
        description=(
            "the transport the inspector RPC every Helios row is timed around rode; "
            "None for a report written before the field existed, which the gate "
            "still reads as the lane's previous run"
        ),
    )
    devices: list[str]
    wasm_artifacts: dict[str, str] = Field(
        description="repo-relative path -> sha256 of every wasm the run used"
    )
    bootfs_cwasm: dict[str, str] = Field(
        description="bootfs asset -> sha256 of the signed cwasm Helios loaded"
    )
    compiler_plugin_wasm: str | None = Field(
        default=None,
        description=(
            "sha256 of the compiler plugin's core module both `aot-curl` columns ran: Helios "
            "through the bootfs cwasm precompiled from it, Linux + Wasmtime directly; None when "
            "the run selected no workload that hosts it"
        ),
    )
    compiler_host: str | None = Field(
        default=None,
        description=(
            "sha256 of the `helios-compiler-host` binary the Linux + Wasmtime column hosted the "
            "plugin with, built from this checkout against `wasmtime_revision`"
        ),
    )
    asymmetries: list[Asymmetry] = Field(
        default_factory=list,
        description="what still differs between the Helios and Linux columns by construction (#491)",
    )


class Thresholds(BaseModel):
    iterations: int
    warmup_discard: int
    cv_bound: float
    bootstrap_resamples: int
    confidence: float
    bootstrap_seed: int


class Iteration(BaseModel):
    round: int = Field(
        default=1,
        description="the alternating round (#491) this launch was timed in; `index` counts within it",
    )
    index: int
    elapsed_ms: float = Field(description="the compared value: what `clock` timed")
    clock: Clock | None = Field(
        default=None,
        description="what `elapsed_ms` was timed with; None for a report written before the field existed",
    )
    host_elapsed_ms: float | None = Field(
        default=None,
        description="a Helios launch's host-side round trip, kept beside the value compared",
    )
    launch_elapsed_ms: float | None = Field(
        default=None,
        description="a Helios program launch's own duration as the kernel reported it",
    )
    cold: bool
    metrics: dict[str, float]


class SeriesStats(BaseModel):
    count: int
    median: float
    q1: float
    q3: float
    iqr: float
    mean: float
    stdev: float
    cv: float
    ci_low: float
    ci_high: float
    min: float
    max: float


class Cell(BaseModel):
    side: Side
    iterations: list[Iteration]
    clock: Clock | None = Field(
        default=None,
        description="what every iteration's compared value was timed with; None when unrecorded",
    )
    cold: SeriesStats
    warm: SeriesStats
    rejected: bool
    rejection_reason: str | None
    metrics: dict[str, SeriesStats] = Field(description="warm-series statistics of every bench.<name> metric")
    round_medians: list[float] = Field(
        default_factory=list,
        description="the warm median of each alternating round, in round order; empty for a single pass",
    )


class Comparison(BaseModel):
    against: Side
    speedup: float = Field(
        description="other median / Helios median over the warm series; >1 means Helios is faster"
    )
    significant: bool = Field(description="the two bootstrap intervals do not overlap")
    beyond_noise: bool = Field(description="|speedup - 1| exceeds the run's noise floor")


class WorkloadResult(BaseModel):
    name: str
    workload_class: WorkloadClass
    headline: bool
    description: str
    throughput_bytes: int | None
    matched_metrics: tuple[str, ...] = Field(
        default=(),
        description=(
            "metrics the manifest holds equal across the compared columns: conditions the "
            "comparison runs at, never measurements the gate judges"
        ),
    )
    cells: dict[Side, Cell]
    failures: dict[Side, str] = Field(
        default_factory=dict,
        description="sides that could not measure this workload, with the harness's reason",
    )
    uncompared: dict[Side, str] = Field(
        default_factory=dict,
        description="sides the manifest records as uncompared for this workload, with the reason",
    )
    comparisons: list[Comparison]
    first_pass: dict[Side, Cell] = Field(
        default_factory=dict,
        description=(
            "the first pair of boots of a workload the reconfirm measured again, one cell per "
            "Helios image; `cells` holds the second pair, which the verdicts read. How far one "
            "image moved between its two boots is part of that workload's floor"
        ),
    )
    parity_bug: bool = Field(
        description="compared workload where Helios is significantly slower than Linux + Wasmtime, "
        "whatever its class"
    )


class ControlSide(BaseModel):
    before: SeriesStats
    after: SeriesStats
    noise_floor: float


class Control(BaseModel):
    workload: str
    sides: dict[Side, ControlSide]
    noise_floor: float = Field(description="largest per-side floor; what every comparison must clear")


class Report(BaseModel):
    schema_version: int = REPORT_SCHEMA_VERSION
    run: RunInfo
    hardware: Hardware
    pins: Pins
    thresholds: Thresholds
    control: Control | None
    workloads: list[WorkloadResult]

    def workload(self, name: str) -> WorkloadResult | None:
        for workload in self.workloads:
            if workload.name == name:
                return workload
        return None

    def measured_sides(self) -> set[Side]:
        return {side for workload in self.workloads for side in workload.cells}

    def table_sides(self) -> list[Side]:
        """The columns a table and a plot print, in report order."""
        measured = self.measured_sides()
        return [side for side in TABLE_SIDE_ORDER if side not in PAIRED_SIDES or side in measured]

    def headline_workloads(self) -> list[WorkloadResult]:
        return [workload for workload in self.workloads if workload.headline]

    def by_class(self) -> dict[WorkloadClass, list[WorkloadResult]]:
        grouped: dict[WorkloadClass, list[WorkloadResult]] = {}
        for workload_class in WorkloadClass:
            members = [workload for workload in self.workloads if workload.workload_class == workload_class]
            if members:
                grouped[workload_class] = members
        return grouped


def load_report(path: Path) -> Report:
    with path.open("r", encoding="utf-8") as handle:
        raw = json.load(handle)
    if raw.get("schema_version") != REPORT_SCHEMA_VERSION:
        raise SystemExit(f"{path}: unsupported report schema_version {raw.get('schema_version')}")
    return Report.model_validate(raw)


def save_report(report: Report, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
