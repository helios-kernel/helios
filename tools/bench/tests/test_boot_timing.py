"""Tests for boot-phase JSONL ingestion and the `boot-to-ready` report row (#569)."""

from __future__ import annotations

import json
from pathlib import Path

from conftest import THRESHOLDS, WORKLOADS, iterations, make_report

from helios_bench.assemble import (
    BOOT_PHASE_METRIC_ORDER,
    BOOT_TO_READY_WORKLOAD,
    assemble_report,
    build_boot_cell,
    build_boot_to_ready,
)
from helios_bench.gate import evaluate_paired
from helios_bench.plots import plot_report
from helios_bench.render import render_tables
from helios_bench.report import Clock, Side, WorkloadClass, load_report, save_report
from helios_bench.runner import collect_control_boot_timings
from helios_bench.sources import RawCell, RawSide, read_side_jsonl


def _boot_timing(offset_ms: float) -> dict:
    return {
        "first_kernel_byte_ms": 140.0 + offset_ms,
        "rpc_ready_ms": 500.0 + offset_ms * 2.0,
        "kernel_phases": {
            "phase_count": 8,
            "allocator_primed_ns": int((1.0 + offset_ms * 0.1) * 1_000_000),
            "logger_up_ns": int((5.0 + offset_ms * 0.1) * 1_000_000),
            "root_entropy_seeded_ns": int((11.0 + offset_ms * 0.1) * 1_000_000),
            "devices_installed_ns": int((48.0 + offset_ms * 0.2) * 1_000_000),
            "engine_built_ns": int((62.0 + offset_ms * 0.2) * 1_000_000),
            "program_service_ready_ns": int((64.0 + offset_ms * 0.2) * 1_000_000),
            "secondaries_online_ns": int((68.0 + offset_ms * 0.2) * 1_000_000),
            "init_spawned_ns": int((180.0 + offset_ms * 0.5) * 1_000_000),
        },
    }


def test_read_side_jsonl_collects_boot_timings_across_all_unit_run_records(tmp_path: Path) -> None:
    path = tmp_path / "helios.jsonl"
    records = [
        {"type": "run", "schema_version": 1, "boot_timing": _boot_timing(0.0)},
        {
            "type": "iteration",
            "workload": "hostcall-loop",
            "runner": "program",
            "iteration": 1,
            "elapsed_ms": 10.0,
            "metrics": {},
        },
        {"type": "run", "schema_version": 1, "boot_timing": _boot_timing(4.0)},
        {
            "type": "iteration",
            "workload": "quickjs-loop",
            "runner": "program",
            "iteration": 1,
            "elapsed_ms": 20.0,
            "metrics": {},
        },
        {"type": "run", "schema_version": 1},
    ]
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    raw = read_side_jsonl(path, Side.HELIOS, "vsock", warmup_discard=1)
    assert len(raw.boot_timings) == 2
    assert raw.boot_timings[0]["rpc_ready_ms"] == 500.0
    assert raw.boot_timings[1]["rpc_ready_ms"] == 508.0


def test_build_boot_cell_computes_medians_per_phase_including_single_boot() -> None:
    single = build_boot_cell(Side.HELIOS, [_boot_timing(0.0)], THRESHOLDS)
    assert single.clock is Clock.HOST_BOOT
    assert single.warm.count == 1
    assert single.warm.median == 500.0
    assert list(single.metrics) == list(BOOT_PHASE_METRIC_ORDER)
    assert single.metrics["first_kernel_byte_ms"].median == 140.0
    assert single.metrics["first_byte_to_rpc_ready_ms"].median == 360.0
    assert single.metrics["allocator_primed_ms"].median == 1.0
    assert single.metrics["init_spawned_ms"].median == 180.0

    multi = build_boot_cell(
        Side.HELIOS,
        [_boot_timing(0.0), _boot_timing(2.0), _boot_timing(10.0)],
        THRESHOLDS,
    )
    assert multi.warm.count == 3
    assert multi.warm.median == 504.0
    assert multi.metrics["first_kernel_byte_ms"].median == 142.0
    assert multi.metrics["devices_installed_ms"].median == 48.4
    assert multi.metrics["init_spawned_ms"].median == 181.0


def test_assemble_report_adds_boot_to_ready_row_and_renders_tables_and_plots(tmp_path: Path) -> None:
    base = make_report({"hostcall-loop": 100.0, "quickjs-loop": 90.0, "fs-smallfiles": 40.0})
    helios_side = RawSide(
        run={"type": "run"},
        cells={"hostcall-loop": RawCell(iterations=iterations(100.0, 2.0, seed=1))},
        boot_timings=[_boot_timing(2.0)],
    )
    controls = {
        Side.HELIOS: (
            RawSide(run={"type": "run"}, cells={}, boot_timings=[_boot_timing(0.0)]),
            RawSide(run={"type": "run"}, cells={}, boot_timings=[_boot_timing(4.0)]),
        )
    }
    sides = {Side.HELIOS: helios_side}
    collect_control_boot_timings(sides, controls)
    assert len(sides[Side.HELIOS].boot_timings) == 3

    report = assemble_report(
        workloads=WORKLOADS,
        sides=sides,
        control=base.control,
        run=base.run,
        hardware=base.hardware,
        pins=base.pins,
        thresholds=THRESHOLDS,
    )
    row = report.workload(BOOT_TO_READY_WORKLOAD)
    assert row is not None
    assert row.workload_class is WorkloadClass.STARTUP
    assert not row.headline
    cell = row.cells[Side.HELIOS]
    assert cell.warm.count == 3
    assert cell.warm.median == 504.0
    assert cell.metrics["init_spawned_ms"].median == 181.0

    # Round-trip through report.json
    report_path = tmp_path / "report.json"
    save_report(report, report_path)
    loaded = load_report(report_path)
    assert loaded.workload(BOOT_TO_READY_WORKLOAD) is not None

    # Renders into tables.md with medians per phase
    tables = render_tables(loaded)
    assert "## Instance start-up" in tables
    assert "`boot-to-ready`" in tables
    assert "`first_kernel_byte_ms`=142.0" in tables
    assert "`init_spawned_ms`=181.0" in tables
    assert "from QEMU spawn to RPC ready: `boot-to-ready`" in tables

    # Plots cleanly without error
    written = plot_report(loaded, tmp_path / "plots")
    assert any(path.name == "x86-64-kvm-startup.svg" for path in written)


def test_paired_gate_compares_boot_to_ready_and_skips_when_baseline_predates_it() -> None:
    paired = make_report(
        {"hostcall-loop": 100.0, "quickjs-loop": 90.0},
        baseline_centers={"hostcall-loop": 100.0, "quickjs-loop": 90.0},
    )

    # Candidate-only boot-to-ready (baseline predates #569): non-blocking, skipped cleanly.
    cand_only_row = build_boot_to_ready(
        {Side.HELIOS: RawSide(run={}, cells={}, boot_timings=[_boot_timing(0.0), _boot_timing(1.0)])},
        THRESHOLDS,
    )
    assert cand_only_row is not None
    report_cand_only = paired.model_copy(update={"workloads": [*paired.workloads, cand_only_row]})
    result_cand_only = evaluate_paired(report_cand_only)
    assert result_cand_only is not None
    assert not result_cand_only.blocking

    # Both columns carry boot-to-ready: compared cleanly with all phase metrics.
    both_row = build_boot_to_ready(
        {
            Side.HELIOS: RawSide(
                run={}, cells={}, boot_timings=[_boot_timing(0.0), _boot_timing(1.0), _boot_timing(2.0)]
            ),
            Side.HELIOS_BASELINE: RawSide(
                run={}, cells={}, boot_timings=[_boot_timing(0.0), _boot_timing(1.0), _boot_timing(2.0)]
            ),
        },
        THRESHOLDS,
    )
    assert both_row is not None
    report_both = paired.model_copy(update={"workloads": [*paired.workloads, both_row]})
    result_both = evaluate_paired(report_both)
    assert result_both is not None
    boot_measurements = {
        row.measurement for row in result_both.rows if row.workload == BOOT_TO_READY_WORKLOAD
    }
    assert "elapsed_ms" in boot_measurements
    assert "first_kernel_byte_ms" in boot_measurements
    assert "init_spawned_ms" in boot_measurements
