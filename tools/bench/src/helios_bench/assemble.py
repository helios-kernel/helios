"""Turns raw iterations into a report: statistics, comparisons, verdicts."""

from __future__ import annotations

import statistics

from helios_bench.report import (
    HELIOS_SIDES,
    Cell,
    Clock,
    Comparison,
    Control,
    ControlSide,
    Hardware,
    Iteration,
    Pins,
    Report,
    RunInfo,
    Side,
    Thresholds,
    WorkloadClass,
    WorkloadResult,
)
from helios_bench.sources import RawCell, RawSide
from helios_bench.stats import (
    StatsConfig,
    intervals_overlap,
    noise_floor,
    relative_shift,
    series_stats,
    split_cold_warm,
)


def stats_config(thresholds: Thresholds) -> StatsConfig:
    return StatsConfig(
        bootstrap_resamples=thresholds.bootstrap_resamples,
        confidence=thresholds.confidence,
        bootstrap_seed=thresholds.bootstrap_seed,
        cv_bound=thresholds.cv_bound,
    )


def _group_by_round(iterations: list[Iteration]) -> dict[int, list[Iteration]]:
    by_round: dict[int, list[Iteration]] = {}
    for iteration in sorted(iterations, key=lambda iteration: (iteration.round, iteration.index)):
        by_round.setdefault(iteration.round, []).append(iteration)
    return by_round


def warm_iterations(iterations: list[Iteration], warmup_discard: int) -> list[Iteration]:
    """The steady-state iterations of a cell: every round after its ``warmup_discard`` cold launches."""
    by_round = _group_by_round(iterations)
    warm: list[Iteration] = []
    for members in by_round.values():
        if len(members) <= warmup_discard:
            raise ValueError(
                f"{len(members)} iterations leave no warm series after discarding {warmup_discard}"
            )
        warm.extend(members[warmup_discard:])
    if not warm:
        raise ValueError("cell has no warm iterations")
    return warm


def primary_metric_iterations(workload: dict, iterations: list[Iteration]) -> list[Iteration]:
    """Re-roots a workload's compared value onto its declared in-workload timer.

    A workload that declares ``primary_metric_ms`` times the operation the
    comparison means to measure itself, because the process wall time around
    it contains policy the two systems deliberately express differently. The
    original launch and host durations stay on each iteration record beside
    the compared value.
    """
    metric = workload.get("primary_metric_ms")
    if metric is None:
        return iterations
    missing = [
        f"round {iteration.round} iteration {iteration.index}"
        for iteration in iterations
        if metric not in iteration.metrics
    ]
    if missing:
        raise SystemExit(
            f"workload {workload['name']}: {', '.join(missing)} does not report `{metric}`, "
            "which the manifest declares as primary_metric_ms"
        )
    return [
        iteration.model_copy(update={"elapsed_ms": iteration.metrics[metric], "clock": Clock.WORKLOAD_METRIC})
        for iteration in iterations
    ]


def build_cell(
    side: Side, iterations: list[Iteration], thresholds: Thresholds, round_floor: float | None = None
) -> Cell:
    """One cell's statistics, pooling the alternating rounds it was timed in (#491).

    Each round's first ``warmup_discard`` launches are its cold series and
    the rest its warm one; the cell's warm series pools every round's. A
    cell timed in more than one round is also rejected, like a dispersed
    one, when its rounds' warm medians spread by more than ``round_floor``,
    the noise floor: two orders of the same run that disagree by more than
    the host moved by say the order, not the system, set the number.
    """
    config = stats_config(thresholds)
    clocks = {iteration.clock for iteration in iterations}
    if len(clocks) > 1:
        raise ValueError(
            f"a {side} cell pools iterations timed with different clocks "
            f"({sorted(str(clock) for clock in clocks)}), which are not one series"
        )
    by_round = _group_by_round(iterations)
    ordered = [iteration for members in by_round.values() for iteration in members]
    cold_values: list[float] = []
    warm_values: list[float] = []
    round_warm: list[list[float]] = []
    for members in by_round.values():
        cold, warm = split_cold_warm([it.elapsed_ms for it in members], thresholds.warmup_discard)
        cold_values += cold
        warm_values += warm
        round_warm.append(warm)
    warm = series_stats(warm_values, config)
    cold = series_stats(cold_values, config)
    reasons = []
    if warm.cv > thresholds.cv_bound:
        reasons.append(f"warm CV {warm.cv:.3f} exceeds bound {thresholds.cv_bound:.3f}")
    round_medians: list[float] = []
    if len(by_round) > 1:
        if round_floor is None:
            raise ValueError(
                f"a cell timed in {len(by_round)} rounds is judged against the noise floor, "
                "and the run has no control workload to give one"
            )
        round_medians = [float(statistics.median(values)) for values in round_warm]
        disagreement = relative_shift(min(round_medians), max(round_medians))
        if disagreement > round_floor:
            reasons.append(
                f"round medians disagree by {disagreement:.3f}, beyond the noise floor {round_floor:.3f}"
            )
    steady = warm_iterations(ordered, thresholds.warmup_discard)
    metric_names = sorted({name for it in steady for name in it.metrics})
    metrics = {}
    for name in metric_names:
        values = [it.metrics[name] for it in steady if name in it.metrics]
        metrics[name] = series_stats(values, config)
    return Cell(
        side=side,
        iterations=ordered,
        clock=next(iter(clocks), None),
        cold=cold,
        warm=warm,
        rejected=bool(reasons),
        rejection_reason="; ".join(reasons) if reasons else None,
        metrics=metrics,
        round_medians=round_medians,
    )


def compare(helios: Cell, other: Cell, floor: float) -> Comparison:
    speedup = other.warm.median / helios.warm.median
    return Comparison(
        against=other.side,
        speedup=speedup,
        significant=not intervals_overlap(helios.warm, other.warm),
        beyond_noise=abs(speedup - 1.0) > floor,
    )


def build_workload(
    workload: dict,
    cells: dict[Side, Cell],
    floor: float,
    failures: dict[Side, str] | None = None,
) -> WorkloadResult:
    comparisons = []
    parity_bug = False
    uncompared = {Side(side): reason for side, reason in workload.get("uncompared", {}).items()}
    helios = cells.get(Side.HELIOS)
    if helios is not None and not helios.rejected:
        for side in (Side.LINUX_WASMTIME, Side.LINUX_NATIVE):
            other = cells.get(side)
            # An uncompared side that was measured is a reference shown
            # beside the Helios number, never a speedup against it.
            if other is None or other.rejected or side in uncompared:
                continue
            comparison = compare(helios, other, floor)
            comparisons.append(comparison)
            if (
                side is Side.LINUX_WASMTIME
                and comparison.speedup < 1.0
                and comparison.significant
                and comparison.beyond_noise
            ):
                parity_bug = True
    return WorkloadResult(
        name=workload["name"],
        workload_class=WorkloadClass(workload["class"]),
        headline=bool(workload.get("headline", False)),
        uncompared=uncompared,
        description=workload["description"],
        throughput_bytes=workload.get("throughput_bytes"),
        matched_metrics=tuple(workload.get("matched_metrics", [])),
        cells=cells,
        failures=failures or {},
        comparisons=comparisons,
        parity_bug=parity_bug,
    )


#: The sides a workload's `matched_metrics` hold equal: the Helios column and
#: the Linux column that runs the same wasm. A baseline image is driven by its
#: own commit's tooling, which may predate the metric.
MATCHED_SIDES = (Side.HELIOS, Side.LINUX_WASMTIME)


def check_matched_metrics(workload: dict, cells: dict[Side, Cell], warmup_discard: int) -> None:
    """Stops assembly when the sides a comparison holds a metric fixed for
    ran with different values of it on their warm series, or one of them
    did not report it there.

    `aot-curl` compares one compiler on two systems only at one worker
    count; a cell whose steady-state iterations compiled with another count
    is a different measurement, and the run's raw JSONL says which. Cold
    warmup launches (``warmup_discard`` per round) are excluded, matching
    the window `build_cell` computes `warm` and `metrics` over (#1287).
    """
    for name in workload.get("matched_metrics", []):
        values: dict[Side, set[float]] = {}
        for side in MATCHED_SIDES:
            cell = cells.get(side)
            if cell is None:
                continue
            warm = warm_iterations(cell.iterations, warmup_discard)
            missing = [it.index for it in warm if name not in it.metrics]
            if missing:
                raise SystemExit(
                    f"workload {workload['name']}: {side} warm iterations {missing} do not report "
                    f"`{name}`, which the manifest holds equal across {', '.join(MATCHED_SIDES)}"
                )
            values[side] = {it.metrics[name] for it in warm}
        if len(set().union(*values.values())) > 1:
            seen = "; ".join(f"{side}: {sorted(found)}" for side, found in values.items())
            raise SystemExit(
                f"workload {workload['name']}: `{name}` must be one value across "
                f"{', '.join(MATCHED_SIDES)}, found {seen}"
            )


def build_control(
    workload_name: str,
    sides: dict[Side, tuple[RawSide, RawSide]],
    thresholds: Thresholds,
) -> Control | None:
    if not sides:
        return None
    control_sides = {}
    for side, (before, after) in sides.items():
        before_cell = build_cell(side, before.cells[workload_name].iterations, thresholds)
        after_cell = build_cell(side, after.cells[workload_name].iterations, thresholds)
        floor = noise_floor(before_cell.warm, after_cell.warm)
        control_sides[side] = ControlSide(before=before_cell.warm, after=after_cell.warm, noise_floor=floor)
    return Control(
        workload=workload_name,
        sides=control_sides,
        noise_floor=max(side.noise_floor for side in control_sides.values()),
    )


#: Synthetic row summarizing every cold Helios VM boot the suite performed (#569).
BOOT_TO_READY_WORKLOAD = "boot-to-ready"
BOOT_TO_READY_UNCOMPARED_REASON = (
    "VM boot timing measures Helios bring-up across every suite boot; the Linux guest is "
    "booted once up front rather than per workload unit."
)
#: Kernel boot-phase nanosecond fields emitted by `[helios_kernel::boot::phases]`,
#: in chronological bring-up order.
KERNEL_BOOT_PHASE_NAMES = (
    "allocator_primed",
    "logger_up",
    "root_entropy_seeded",
    "devices_installed",
    "engine_built",
    "program_service_ready",
    "secondaries_online",
    "init_spawned",
)
#: Order of per-phase millisecond metrics reported on a `boot-to-ready` cell.
BOOT_PHASE_METRIC_ORDER = (
    "first_kernel_byte_ms",
    "first_byte_to_rpc_ready_ms",
    *(f"{name}_ms" for name in KERNEL_BOOT_PHASE_NAMES),
)


def boot_timing_to_iteration(index: int, timing: dict, round_number: int = 1) -> Iteration:
    """Turns one `run.boot_timing` record into a `boot-to-ready` iteration."""
    rpc_ready_ms = float(timing["rpc_ready_ms"])
    metrics: dict[str, float] = {}
    first_kernel_byte = timing.get("first_kernel_byte_ms")
    if first_kernel_byte is not None:
        first_ms = float(first_kernel_byte)
        metrics["first_kernel_byte_ms"] = first_ms
        metrics["first_byte_to_rpc_ready_ms"] = max(0.0, rpc_ready_ms - first_ms)
    kernel_phases = timing.get("kernel_phases")
    if isinstance(kernel_phases, dict):
        for phase in KERNEL_BOOT_PHASE_NAMES:
            raw_ns = kernel_phases.get(f"{phase}_ns")
            if raw_ns is not None:
                metrics[f"{phase}_ms"] = float(raw_ns) / 1_000_000.0
    return Iteration(
        round=round_number,
        index=index,
        elapsed_ms=rpc_ready_ms,
        clock=Clock.HOST_BOOT,
        host_elapsed_ms=rpc_ready_ms,
        cold=index == 1,
        metrics=metrics,
    )


def build_boot_cell(side: Side, timings: list[dict], thresholds: Thresholds) -> Cell:
    """Aggregates every cold VM boot of `side` into one `boot-to-ready` cell.

    Every boot is a fresh cold QEMU process, so no boot is discarded as a
    warmup: `warm` and `metrics` summarize all recorded boots, while `cold`
    retains the first boot to keep `Cell`'s schema uniform.
    """
    if not timings:
        raise ValueError(f"{side} boot-to-ready cell requires at least one boot timing")
    config = stats_config(thresholds)
    ordered = [boot_timing_to_iteration(index, timing) for index, timing in enumerate(timings, 1)]
    values = [it.elapsed_ms for it in ordered]
    warm = series_stats(values, config)
    cold = series_stats(values[:1], config)
    reasons = []
    if warm.cv > thresholds.cv_bound:
        reasons.append(f"warm CV {warm.cv:.3f} exceeds bound {thresholds.cv_bound:.3f}")
    metrics = {}
    for name in BOOT_PHASE_METRIC_ORDER:
        samples = [it.metrics[name] for it in ordered if name in it.metrics]
        if samples:
            metrics[name] = series_stats(samples, config)
    return Cell(
        side=side,
        iterations=ordered,
        clock=Clock.HOST_BOOT,
        cold=cold,
        warm=warm,
        rejected=bool(reasons),
        rejection_reason="; ".join(reasons) if reasons else None,
        metrics=metrics,
        round_medians=[],
    )


def build_boot_to_ready(sides: dict[Side, RawSide], thresholds: Thresholds) -> WorkloadResult | None:
    """Builds the `boot-to-ready` row when any Helios side recorded boot timings."""
    cells: dict[Side, Cell] = {}
    for side, raw in sides.items():
        if side in HELIOS_SIDES and raw.boot_timings:
            cells[side] = build_boot_cell(side, raw.boot_timings, thresholds)
    if not cells:
        return None
    return WorkloadResult(
        name=BOOT_TO_READY_WORKLOAD,
        workload_class=WorkloadClass.STARTUP,
        headline=False,
        description=(
            "Cold Helios VM boot from QEMU spawn to first answered inspector RPC, "
            "split by host and kernel bring-up phases."
        ),
        throughput_bytes=None,
        cells=cells,
        uncompared={
            Side.LINUX_WASMTIME: BOOT_TO_READY_UNCOMPARED_REASON,
            Side.LINUX_NATIVE: BOOT_TO_READY_UNCOMPARED_REASON,
        },
        comparisons=[],
        parity_bug=False,
    )


def assemble_report(
    workloads: list[dict],
    sides: dict[Side, RawSide],
    control: Control | None,
    run: RunInfo,
    hardware: Hardware,
    pins: Pins,
    thresholds: Thresholds,
    first_pass: dict[Side, dict[str, RawCell]] | None = None,
) -> Report:
    """The report of one pass of the suite.

    ``first_pass`` holds, per Helios image, the cells of the first pair
    of boots of each workload the reconfirm measured again; ``sides``
    already carries the second pair. A first-pass cell that failed was
    never compared, so it is not one.
    """
    floor = control.noise_floor if control is not None else 0.0
    round_floor = control.noise_floor if control is not None else None
    results = []
    for workload in workloads:
        cells: dict[Side, Cell] = {}
        failures: dict[Side, str] = {}
        for side, raw in sides.items():
            raw_cell = raw.cells.get(workload["name"])
            if raw_cell is None:
                continue
            if raw_cell.failure is not None:
                failures[side] = raw_cell.failure
                continue
            cells[side] = build_cell(
                side,
                primary_metric_iterations(workload, raw_cell.iterations),
                thresholds,
                round_floor,
            )
        if not cells and not failures:
            continue
        check_matched_metrics(workload, cells, thresholds.warmup_discard)
        result = build_workload(workload, cells, floor, failures)
        for side, raw_cells in (first_pass or {}).items():
            raw_cell = raw_cells.get(workload["name"])
            if raw_cell is not None and raw_cell.failure is None:
                result.first_pass[side] = build_cell(
                    side,
                    primary_metric_iterations(workload, raw_cell.iterations),
                    thresholds,
                )
        results.append(result)
    boot_row = build_boot_to_ready(sides, thresholds)
    if boot_row is not None:
        results.append(boot_row)
    return Report(
        run=run,
        hardware=hardware,
        pins=pins,
        thresholds=thresholds,
        control=control,
        workloads=results,
    )
