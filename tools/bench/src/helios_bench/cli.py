"""Command-line entry point: ``helios-bench <command>``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from helios_bench import REPO_ROOT
from helios_bench.artifacts import RUNS_DIR, committed_reports, fetch_reports, run_dir
from helios_bench.baseline import MERGE_BASE, fork_root, pinned_wasmtime
from helios_bench.baseline import resolve as resolve_baseline
from helios_bench.gate import gate_report
from helios_bench.manifest import host_deviations, load_manifest
from helios_bench.plots import plot_report
from helios_bench.profile import collect_workloads, write_profile_metadata
from helios_bench.render import (
    marked_section,
    render_docs_results,
    render_gate,
    render_readme_section,
    render_tables,
    replace_marked_section,
    write_text,
)
from helios_bench.report import Side, load_report, save_report
from helios_bench.runner import PROFILE_USE_BUILD, RELEASE_BUILD, NetworkOptions, RunOptions, run_suite
from helios_bench.symbols import export_kernel_symbols

README_PATH = REPO_ROOT / "README.md"
DOCS_PATH = REPO_ROOT / "docs" / "benchmarks.md"
# Marker run id of a section that no run has been rendered into yet.
PENDING_RUN = "pending"


def parse_sides(raw: str) -> frozenset[Side]:
    sides = frozenset(Side(item.strip()) for item in raw.split(",") if item.strip())
    if not sides:
        raise SystemExit("--sides names no side")
    return sides


def command_run(args: argparse.Namespace) -> int:
    manifest = load_manifest()
    lane = manifest.lane(args.lane)
    if args.memory is not None:
        lane = lane.model_copy(
            update={"memory": args.memory, "linux_vm_memory": args.memory, "memory_differs_because": None}
        )
    ref = MERGE_BASE if args.baseline_merge_base else args.baseline_ref
    baseline = resolve_baseline(ref) if ref else None
    sides = parse_sides(args.sides)
    plain_baseline = args.baseline_kernel_build == RELEASE_BUILD
    if baseline is not None or args.profile_use is not None or plain_baseline:
        sides |= {Side.HELIOS_BASELINE}
    if args.baseline_rebuild_profile_use is not None:
        sides |= {Side.HELIOS_BASELINE_REBUILD}
    options = RunOptions(
        lane=lane,
        out_dir=args.out_dir.resolve(),
        advisory=args.advisory,
        sides=sides,
        workload_names=args.workloads,
        iterations=args.iterations,
        rounds=args.rounds,
        runner_label=args.runner_label,
        allow_busy_host=args.allow_busy_host,
        prebuilt=args.prebuilt,
        helios_timeout_seconds=args.helios_timeout_seconds,
        helios_side_timeout_seconds=args.helios_side_timeout_seconds,
        skip_linux_workloads=tuple(args.skip_linux_workloads),
        linux_setup_timeout_seconds=args.linux_setup_timeout_seconds,
        job_timeout_minutes=args.job_timeout_minutes,
        network=NetworkOptions(
            ifname=args.net_ifname,
            bridge=args.net_bridge,
            queues=args.net_queues,
            reuse_host_listeners=args.reuse_host_listeners,
        ),
        baseline=baseline,
        profile_use=args.profile_use.resolve() if args.profile_use else None,
        baseline_profile_use=(args.baseline_profile_use.resolve() if args.baseline_profile_use else None),
        baseline_rebuild_profile_use=(
            args.baseline_rebuild_profile_use.resolve() if args.baseline_rebuild_profile_use else None
        ),
        plain_baseline=plain_baseline,
        compiler_isa_level=args.compiler_isa_level,
        profile_boot=not args.no_profile_boot,
    )
    report = run_suite(options, manifest, dry_run=args.dry_run)
    if report is None:
        return 0
    report_path = options.out_dir / "report.json"
    save_report(report, report_path)
    write_text(options.out_dir / "tables.md", render_tables(report))
    plot_report(report, options.out_dir)
    print(report_path)
    return 0


def command_lanes(args: argparse.Namespace) -> int:
    manifest = load_manifest()
    lanes = manifest.lanes if args.select == "all" else [manifest.lane(args.select)]
    if args.format == "github-matrix":
        if args.select == "all":
            # `all` is every lane a workflow can schedule; a lane without a
            # hosted runner is run by hand and named explicitly.
            lanes = [lane for lane in lanes if lane.shared_runner is not None]
        print(json.dumps([lane.github_matrix_entry() for lane in lanes]))
    else:
        for lane in lanes:
            print(lane.name)
    return 0


def command_collect_profile(args: argparse.Namespace) -> int:
    collect_workloads(
        load_manifest().lane(args.lane),
        args.checkout_path.resolve(),
        args.output.resolve(),
        args.net_ifname,
        args.net_bridge,
        args.net_queues,
        args.timeout_seconds,
    )
    return 0


def command_profile_meta(args: argparse.Namespace) -> int:
    print(write_profile_metadata(args.output.resolve()))
    return 0


def command_baseline_fork(args: argparse.Namespace) -> int:
    pin = pinned_wasmtime(args.sha)
    print(json.dumps({"root": fork_root(pin), "repository": pin.repository, "revision": pin.revision}))
    return 0


def command_host_check(args: argparse.Namespace) -> int:
    lane = load_manifest().lane(args.lane)
    deviations = host_deviations(lane)
    for deviation in deviations:
        print(f"deviation: {deviation}")
    if not deviations:
        print(f"host matches lane {lane.name}")
    return 1 if deviations else 0


def command_render_tables(args: argparse.Namespace) -> int:
    text = render_tables(load_report(args.report))
    if args.out:
        write_text(args.out, text)
    else:
        sys.stdout.write(text)
    return 0


def command_render_plots(args: argparse.Namespace) -> int:
    for path in plot_report(load_report(args.report), args.out_dir):
        print(path)
    return 0


def readme_text(run_id: str, runs_dir: Path) -> str:
    return render_readme_section(committed_reports(run_id, runs_dir), run_id)


def docs_text(run_id: str, runs_dir: Path) -> str:
    return render_docs_results(committed_reports(run_id, runs_dir), run_id)


def command_render_readme(args: argparse.Namespace) -> int:
    document = args.readme.read_text(encoding="utf-8")
    updated = replace_marked_section(document, args.run, readme_text(args.run, args.runs_dir))
    args.readme.write_text(updated, encoding="utf-8")
    print(f"rendered README performance section from run {args.run}")
    return 0


def command_render_docs(args: argparse.Namespace) -> int:
    reports = committed_reports(args.run, args.runs_dir)
    for report in reports:
        plot_report(report, run_dir(args.run, args.runs_dir))
    document = args.doc.read_text(encoding="utf-8")
    updated = replace_marked_section(document, args.run, render_docs_results(reports, args.run))
    args.doc.write_text(updated, encoding="utf-8")
    print(f"rendered {args.doc} results from run {args.run}")
    return 0


def command_render_check(args: argparse.Namespace) -> int:
    """Fails when a committed rendered section no longer matches the
    committed report of the run its marker names."""
    failures = []
    for path, renderer in ((args.readme, readme_text), (args.doc, docs_text)):
        marker_run, body = marked_section(path.read_text(encoding="utf-8"))
        if args.run and marker_run != args.run:
            failures.append(f"{path}: marker names run {marker_run}, expected {args.run}")
            continue
        if marker_run == PENDING_RUN:
            print(f"{path}: no run rendered yet (marker run={PENDING_RUN})")
            continue
        expected = renderer(marker_run, args.runs_dir).rstrip()
        if body.rstrip() != expected:
            failures.append(f"{path}: rendered section differs from run {marker_run}'s report; re-run render")
    for failure in failures:
        print(failure, file=sys.stderr)
    if not failures:
        print("rendered benchmark sections match their reports")
    return 1 if failures else 0


def command_fetch(args: argparse.Namespace) -> int:
    for path in fetch_reports(args.run, args.runs_dir, args.repo):
        print(path)
    return 0


def command_gate(args: argparse.Namespace) -> int:
    candidate = load_report(args.candidate)
    baseline = load_report(args.baseline) if args.baseline else None
    report = gate_report(candidate, baseline)
    if not report.results and report.cross_run_refused is not None:
        # A requested comparison was refused; this is not a standalone run.
        raise SystemExit(
            f"{args.candidate}: the run was not paired and the cross-run comparison "
            f"is refused: {report.cross_run_refused.reason}"
        )
    text = render_gate(report, candidate.run.lane)
    if args.out:
        write_text(args.out, text)
    sys.stdout.write(text)
    return 1 if report.blocking else 0


def command_symbols(args: argparse.Namespace) -> int:
    for path in export_kernel_symbols(args.root, args.out_dir):
        print(path)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="helios-bench", description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)

    profile = subcommands.add_parser("collect-profile", help="collect all workload instrumentation")
    profile.add_argument("--lane", required=True)
    profile.add_argument("--checkout-path", type=Path, required=True)
    profile.add_argument("--output", type=Path, required=True)
    profile.add_argument("--net-ifname", required=True)
    profile.add_argument("--net-bridge", required=True)
    profile.add_argument("--net-queues", type=int, required=True)
    profile.add_argument("--timeout-seconds", type=int, required=True)
    profile.set_defaults(func=command_collect_profile)

    run = subcommands.add_parser("run", help="time every side on one lane and write report.json")
    run.add_argument("--lane", required=True)
    run.add_argument("--out-dir", type=Path, required=True)
    run.add_argument(
        "--advisory", action="store_true", help="mark the report non-publishable (shared runner)"
    )
    run.add_argument("--dry-run", action="store_true", help="print the plan and host deviations, run nothing")
    run.add_argument("--sides", default="helios,linux_native,linux_wasmtime")
    run.add_argument("--workload", dest="workloads", action="append", default=[])
    run.add_argument("--iterations", type=int)
    run.add_argument("--memory", help="guest memory for both Helios and Linux (defaults to the lane)")
    run.add_argument(
        "--rounds",
        type=int,
        help="alternating rounds (an even number): each round times both sides once and consecutive "
        "rounds swap which goes first; overrides the lane's `rounds`",
    )
    run.add_argument(
        "--compiler-isa-level",
        help="the name of the ISA level a counterpart naming {compiler_isa_level} compiles for, such as "
        "x86-64-v4+vbmi+bitalg; for a run that does not time the helios side, whose guest otherwise "
        "reports it",
    )
    run.add_argument("--runner-label")
    run.add_argument("--allow-busy-host", action="store_true")
    run.add_argument(
        "--prebuilt",
        action="store_true",
        help=(
            "build nothing on this host: the inspector, helios-cli, the kernel image, its "
            "helios-bootfs and the native counterparts must already be in place, and the run "
            "lists every one that is missing before it starts a guest"
        ),
    )
    run.add_argument(
        "--no-profile-boot",
        action="store_true",
        help=(
            "skip the untimed second boot of every Helios unit that produces the kernel "
            "profile, flamegraph and perf metrics (docs/benchmarks.md): for a run that only "
            "wants timings. Timed boots run with no profiler either way"
        ),
    )
    run.add_argument("--helios-timeout-seconds", type=int, default=9000)
    run.add_argument("--helios-side-timeout-seconds", type=int, default=10800)
    run.add_argument(
        "--skip-linux-workload",
        dest="skip_linux_workloads",
        action="append",
        default=[],
        help="leave a workload out of the Linux side, by name",
    )
    run.add_argument("--linux-setup-timeout-seconds", type=int, default=5400)
    run.add_argument(
        "--job-timeout-minutes",
        type=int,
        default=None,
        help=(
            "the timeout-minutes of the job this run executes inside (bench-suite.yml "
            "passes its own): the one retry of an inconclusive paired control is "
            "skipped when a second pass would outlast what remains of it"
        ),
    )
    run.add_argument(
        "--baseline-ref",
        nargs="?",
        const=MERGE_BASE,
        default=None,
        help=(
            "time a second Helios image, built from this ref in a worktree beside this "
            "checkout (<dir>-baseline-<sha12>), against this one on this host in this "
            f"job; without a value, {MERGE_BASE} with the upstream default branch"
        ),
    )
    run.add_argument(
        "--profile-use",
        type=Path,
        default=None,
        help=(
            "build the timed Helios kernel against this merged .profdata and pair it "
            "against the plain release kernel of this same commit, on this host in this "
            "job (docs/pgo.md); the profile is what bench-suite.yml's profile-generate "
            "job uploads"
        ),
    )
    run.add_argument(
        "--baseline-profile-use",
        type=Path,
        default=None,
        help=(
            "build the second image of a --baseline-ref pairing against this merged "
            ".profdata — the baseline column's own collection, so a paired run holds "
            "each commit's kernel to a profile collected from that commit "
            "(docs/pgo.md, #384); refused with --baseline-kernel-build release, the "
            "plain control that reads no profile"
        ),
    )
    run.add_argument(
        "--baseline-rebuild-profile-use",
        type=Path,
        default=None,
        help=(
            "build the baseline commit of a --baseline-profile-use pairing a second time, "
            "against this second, independently collected .profdata, and time it as a third "
            "column: how far the two builds of one commit move apart is the build-to-build "
            "drift every paired row is judged against (#479). Required with "
            "--baseline-profile-use"
        ),
    )
    run.add_argument(
        "--baseline-kernel-build",
        choices=[PROFILE_USE_BUILD, RELEASE_BUILD],
        default=PROFILE_USE_BUILD,
        help=(
            "How the second image is built. `profile-use` is what a release build of the "
            "lane is; `release` builds the baseline without the fetched kernel profile, the "
            "plain control of a PGO measurement (docs/pgo.md): alone it pairs this "
            "checkout's profile-guided kernel against its plain one, with --baseline-ref "
            "that commit's plain kernel."
        ),
    )
    run.add_argument(
        "--baseline-merge-base",
        action="store_true",
        help="pair against the merge base with the upstream default branch",
    )
    run.add_argument("--net-ifname")
    run.add_argument("--net-bridge")
    run.add_argument("--net-queues", type=int)
    run.add_argument(
        "--reuse-host-listeners",
        action="store_true",
        help="preserve peer connection state across guest boots for diagnosis; not performance acceptance",
    )
    run.set_defaults(func=command_run)

    symbols = subcommands.add_parser(
        "symbols", help="export kernel function symbols without code or data contents"
    )
    symbols.add_argument("--root", type=Path, default=REPO_ROOT)
    symbols.add_argument("--out-dir", type=Path, required=True)
    symbols.set_defaults(func=command_symbols)

    lanes = subcommands.add_parser("lanes", help="list the lanes of the manifest")
    lanes.add_argument("--select", default="all", help="a lane name, or all")
    lanes.add_argument("--format", choices=["names", "github-matrix"], default="names")
    lanes.set_defaults(func=command_lanes)

    baseline_fork = subcommands.add_parser(
        "baseline-fork",
        help=(
            "print, as JSON, the Wasmtime fork a baseline commit pins and the directory "
            "beside the candidate its checkout and profile collection are laid out in"
        ),
    )
    baseline_fork.add_argument("--sha", required=True, help="the baseline commit, resolved")
    baseline_fork.set_defaults(func=command_baseline_fork)

    profile_meta = subcommands.add_parser(
        "profile-meta",
        help="record the collecting host CPU model beside a merged .profdata file",
    )
    profile_meta.add_argument("--output", type=Path, required=True)
    profile_meta.set_defaults(func=command_profile_meta)

    host_check = subcommands.add_parser("host-check", help="list how this host deviates from a lane")
    host_check.add_argument("--lane", required=True)
    host_check.set_defaults(func=command_host_check)

    render = subcommands.add_parser("render", help="render tables, plots and documentation sections")
    render_commands = render.add_subparsers(dest="render_command", required=True)

    tables = render_commands.add_parser("tables")
    tables.add_argument("--report", type=Path, required=True)
    tables.add_argument("--out", type=Path)
    tables.set_defaults(func=command_render_tables)

    plots = render_commands.add_parser("plots")
    plots.add_argument("--report", type=Path, required=True)
    plots.add_argument("--out-dir", type=Path, required=True)
    plots.set_defaults(func=command_render_plots)

    readme = render_commands.add_parser("readme", help="rewrite the README performance section from a run")
    readme.add_argument("--run", required=True, help="CI run id whose committed reports are rendered")
    readme.add_argument("--runs-dir", type=Path, default=RUNS_DIR)
    readme.add_argument("--readme", type=Path, default=README_PATH)
    readme.set_defaults(func=command_render_readme)

    docs = render_commands.add_parser("docs", help="rewrite the docs/benchmarks.md results from a run")
    docs.add_argument("--run", required=True)
    docs.add_argument("--runs-dir", type=Path, default=RUNS_DIR)
    docs.add_argument("--doc", type=Path, default=DOCS_PATH)
    docs.set_defaults(func=command_render_docs)

    check = render_commands.add_parser("check", help="verify committed sections match their run's report")
    check.add_argument("--run", help="run id the markers must name")
    check.add_argument("--runs-dir", type=Path, default=RUNS_DIR)
    check.add_argument("--readme", type=Path, default=README_PATH)
    check.add_argument("--doc", type=Path, default=DOCS_PATH)
    check.set_defaults(func=command_render_check)

    fetch = subcommands.add_parser(
        "fetch", help="download a run's report artifacts into docs/benchmarks/runs"
    )
    fetch.add_argument("--run", required=True)
    fetch.add_argument("--runs-dir", type=Path, default=RUNS_DIR)
    fetch.add_argument("--repo")
    fetch.set_defaults(func=command_fetch)

    gate = subcommands.add_parser("gate", help="compare a candidate report against a baseline")
    gate.add_argument(
        "--baseline",
        type=Path,
        help=(
            "a report from another run of the same lane, for the cross-run table. "
            "The paired table needs no baseline: it is in the candidate report."
        ),
    )
    gate.add_argument("--candidate", type=Path, required=True)
    gate.add_argument("--out", type=Path)
    gate.set_defaults(func=command_gate)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    raise SystemExit(args.func(args))
