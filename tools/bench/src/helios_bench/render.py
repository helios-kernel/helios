"""Markdown rendering from reports, through compiled Jinja templates."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from helios_bench import PACKAGE_ROOT
from helios_bench.gate import (
    GATE_TITLES,
    UNDERPROFILED_SHARE,
    Direction,
    FloorSource,
    GateKind,
    GateReport,
    GateRow,
    format_period,
)
from helios_bench.report import (
    CLASS_LABELS,
    CLOCK_LABELS,
    HELIOS_SIDES,
    SIDE_LABELS,
    Clock,
    Report,
    Side,
    WorkloadClass,
    WorkloadResult,
)

TEMPLATES_ROOT = PACKAGE_ROOT / "templates"
README_BEGIN = "<!-- helios-bench:begin run={run_id} -->"
README_END = "<!-- helios-bench:end -->"
MARKER_PATTERN = re.compile(
    r"<!-- helios-bench:begin run=(?P<run>[^ ]+) -->\n(?P<body>.*?)\n<!-- helios-bench:end -->", re.S
)


def format_ms(value: float) -> str:
    if value >= 100:
        return f"{value:,.0f}"
    if value >= 10:
        return f"{value:.1f}"
    return f"{value:.2f}"


def format_ci(low: float, high: float) -> str:
    return f"[{format_ms(low)}, {format_ms(high)}]"


def format_speedup(value: float) -> str:
    return f"{value:.2f}x"


def format_percent(value: float) -> str:
    return f"{value * 100:+.1f}%"


def format_floor(row: GateRow) -> str:
    """The floor a row was judged against, in its own unit, and its source."""
    if row.relative_floor:
        amount = f"{row.floor * 100:.1f}%"
    elif row.floor_source is FloorSource.RATIO:
        amount = f"{row.floor:.2f}"
    elif row.floor_source is FloorSource.COUNT:
        amount = f"{row.floor:,.0f}"
    else:
        amount = f"{row.floor:,.0f} B"
    return f"{amount} {row.floor_source}"


def format_seconds(value: float) -> str:
    """A count of seconds, for the budget the retry was sized against."""
    return f"{value:.0f} s"


@dataclass(frozen=True)
class ClockNote:
    """Which clock one column's compared rows were timed with (#491)."""

    side: Side
    clock: Clock | None
    workloads: list[str]
    #: A Helios row on a serial lane that is still on the host clock,
    #: because it is no program launch and has no launch duration.
    unlaunched: bool


def clock_notes(report: Report, workloads: list[WorkloadResult], sides: list[Side]) -> list[ClockNote]:
    """Each column's rows grouped by the clock their compared value was read from."""
    notes = []
    for side in sides:
        by_clock: dict[Clock | None, list[str]] = {}
        for workload in workloads:
            cell = workload.cells.get(side)
            if cell is not None:
                by_clock.setdefault(cell.clock, []).append(workload.name)
        for clock, names in by_clock.items():
            unlaunched = (
                side in HELIOS_SIDES
                and clock is Clock.HOST_ROUND_TRIP
                and report.pins.rpc_transport == "serial"
            )
            notes.append(ClockNote(side=side, clock=clock, workloads=names, unlaunched=unlaunched))
    return notes


def environment() -> Environment:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES_ROOT),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
        autoescape=False,
    )
    env.filters["ms"] = format_ms
    env.filters["ci"] = format_ci
    env.filters["speedup"] = format_speedup
    env.filters["percent"] = format_percent
    env.filters["seconds"] = format_seconds
    env.filters["floor"] = format_floor
    env.filters["period"] = format_period
    env.globals["Side"] = Side
    env.globals["SIDE_LABELS"] = SIDE_LABELS
    env.globals["CLASS_LABELS"] = CLASS_LABELS
    env.globals["CLOCK_LABELS"] = CLOCK_LABELS
    env.globals["clock_notes"] = clock_notes
    env.globals["WorkloadClass"] = WorkloadClass
    env.globals["GateKind"] = GateKind
    env.globals["GATE_TITLES"] = GATE_TITLES
    env.globals["Direction"] = Direction
    env.globals["UNDERPROFILED_SHARE"] = UNDERPROFILED_SHARE
    return env


def render_tables(report: Report) -> str:
    return environment().get_template("tables.md.j2").render(report=report)


def render_readme_section(reports: list[Report], run_id: str) -> str:
    return environment().get_template("readme.md.j2").render(reports=reports, run_id=run_id)


def render_docs_results(reports: list[Report], run_id: str) -> str:
    return environment().get_template("docs_results.md.j2").render(reports=reports, run_id=run_id)


def render_gate(report: GateReport, lane: str) -> str:
    return environment().get_template("gate.md.j2").render(report=report, lane=lane)


def render_pins(report: Report) -> str:
    return environment().get_template("pins.md.j2").render(report=report)


def replace_marked_section(document: str, run_id: str, body: str) -> str:
    """Replaces the marked section of ``document`` with ``body``.

    The section is delimited by ``README_BEGIN``/``README_END`` markers; the
    begin marker carries the run id every number inside was rendered from.
    """
    replacement = f"{README_BEGIN.format(run_id=run_id)}\n{body.rstrip()}\n{README_END}"
    if MARKER_PATTERN.search(document) is None:
        raise SystemExit("the document has no helios-bench marker block to replace")
    return MARKER_PATTERN.sub(lambda _: replacement, document, count=1)


def marked_section(document: str) -> tuple[str, str]:
    """The run id and body of the marked section of ``document``."""
    match = MARKER_PATTERN.search(document)
    if match is None:
        raise SystemExit("the document has no helios-bench marker block")
    return match.group("run"), match.group("body")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
