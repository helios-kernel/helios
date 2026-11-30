import json
import os
import re
import subprocess
from pathlib import Path

import pytest
import yaml

from helios_bench.manifest import REPO_ROOT


@pytest.fixture
def workflow():
    path = REPO_ROOT / ".github/workflows/bench-suite.yml"
    return yaml.load(path.read_text(), Loader=yaml.BaseLoader)


@pytest.fixture
def jobs(workflow):
    return workflow["jobs"]


CANDIDATE_SHA = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize(
    (
        "event",
        "requested",
        "baseline",
        "build",
        "pr_bench",
        "tcp_probe",
        "advisory",
        "paired",
        "per_column",
        "baseline_profile",
    ),
    [
        ("workflow_dispatch", "true", "baseline", "profile-use", "", "false", "true", "true", "true", "true"),
        ("workflow_dispatch", "true", "", "profile-use", "", "false", "true", "false", "false", "false"),
        # The plain control (#322) is a pairing of one commit against itself built
        # plain; it collects the candidate's profile and no baseline's.
        ("workflow_dispatch", "true", "", "release", "", "false", "true", "true", "true", "false"),
        # A baseline ref outside acceptance still names a column with a
        # profile to collect; `per_column_profiles` is what keeps a
        # non-paired run from spending it.
        (
            "workflow_dispatch",
            "false",
            "baseline",
            "profile-use",
            "",
            "false",
            "false",
            "false",
            "false",
            "true",
        ),
        ("workflow_dispatch", "false", "", "release", "", "false", "false", "false", "false", "false"),
        ("workflow_dispatch", "false", "", "profile-use", "", "false", "false", "false", "false", "false"),
        # The TCP probe pairs for diagnosis and reads the fetched profile.
        ("workflow_dispatch", "true", "baseline", "profile-use", "", "true", "true", "true", "false", "true"),
        # Pull requests run tooling only, regardless of their labels.
        ("pull_request", "", "", "", "true", "", "true", "false", "false", "false"),
        ("pull_request", "", "", "", "false", "", "true", "false", "false", "false"),
        ("push", "", "", "", "", "", "false", "false", "false", "false"),
        ("schedule", "true", "", "", "", "", "true", "false", "false", "false"),
        ("schedule", "false", "", "", "", "", "false", "false", "false", "false"),
    ],
)
def test_workflow_mode(
    jobs,
    tmp_path,
    event,
    requested,
    baseline,
    build,
    pr_bench,
    tcp_probe,
    advisory,
    paired,
    per_column,
    baseline_profile,
):
    mode = next(step for step in jobs["tooling"]["steps"] if step.get("id") == "mode")
    output = tmp_path / "outputs"
    subprocess.run(
        ["bash", "-eu", "-c", mode["run"]],
        check=True,
        env=os.environ
        | {
            "EVENT_NAME": event,
            "REQUESTED_ADVISORY": requested,
            "BASELINE_REF": baseline,
            "BASELINE_KERNEL_BUILD": build,
            "TCP_PROBE": tcp_probe,
            "PR_BENCH": pr_bench,
            "PR_MERGE_SHA": CANDIDATE_SHA if event == "pull_request" else "",
            "GITHUB_OUTPUT": str(output),
        },
    )
    outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert outputs["advisory"] == advisory
    assert outputs["paired_acceptance"] == paired
    assert outputs["per_column_profiles"] == per_column
    assert outputs["baseline_profile"] == baseline_profile
    # Pairing uses the dispatch's explicit ref.
    assert outputs["pairing_ref"] == baseline


def git(repo: Path, *arguments: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *arguments], check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def history(tmp_path: Path) -> tuple[Path, str, str]:
    """A repository with a `main` the candidate branched from: the merge
    base and its short SHA are what the columns step has to resolve."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "bench@helios.test")
    git(repo, "config", "user.name", "bench")
    (repo / "a").write_text("base\n")
    git(repo, "add", "a")
    git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "base")
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "update-ref", "refs/remotes/origin/main", base)
    git(repo, "checkout", "-q", "-b", "topic")
    (repo / "a").write_text("topic\n")
    git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-am", "topic")
    return repo, base, git(repo, "rev-parse", "HEAD")


@pytest.mark.parametrize(
    ("baseline_profile", "pairing_ref"),
    [
        ("true", "short"),
        ("true", "merge-base"),
        ("false", ""),
    ],
)
def test_profile_columns_resolve_the_pairing_ref_to_its_commit(
    jobs, history, tmp_path: Path, baseline_profile: str, pairing_ref: str
):
    """#384: `actions/checkout` reads a `ref` that is not forty hex digits
    as a branch or tag — run 34749184432's baseline collection fetched
    `refs/heads/c2acd7a4*` and found nothing — so the matrix carries
    commits, resolved where the history is."""
    repo, base, head = history
    columns = next(step for step in jobs["tooling"]["steps"] if step.get("id") == "columns")
    output = tmp_path / "outputs"
    # `helios-bench baseline-fork` reads the pin from the baseline commit
    # (tests/test_baseline.py); here it answers for a baseline pinning
    # another fork than the candidate's, and records what it was asked.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    asked = tmp_path / "asked"
    fork = {
        "root": "wasmtime-fork-2fb47b20aaaa",
        "repository": "lexoliu/wasmtime",
        "revision": "2fb47b20" + "a" * 32,
    }
    (bin_dir / "uv").write_text(f"#!/bin/sh\necho \"$*\" >> {asked}\necho '{json.dumps(fork)}'\n")
    (bin_dir / "uv").chmod(0o755)
    subprocess.run(
        ["bash", "-eu", "-c", columns["run"]],
        check=True,
        cwd=repo,
        env=os.environ
        | {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "CANDIDATE_SHA": head,
            "PAIRING_REF": base[:8] if pairing_ref == "short" else pairing_ref,
            "BASELINE_PROFILE": baseline_profile,
            "GITHUB_OUTPUT": str(output),
        },
    )
    outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
    expected = [
        {"column": "candidate", "ref": head, "artifact": "helios-kernel-profdata-candidate", "root": ""}
    ]
    if baseline_profile == "true":
        # #486: each baseline collection is laid out beside the fork its
        # commit pins, at the root the suite builds it in.
        expected.append(
            {
                "column": "baseline",
                "ref": base,
                "artifact": "helios-kernel-profdata-baseline",
                "root": fork["root"],
            }
        )
        # #479: the same commit collected a second time, independently,
        # for the baseline's rebuild.
        expected.append(
            {
                "column": "baseline-rebuild",
                "ref": base,
                "artifact": "helios-kernel-profdata-baseline-rebuild",
                "root": fork["root"],
            }
        )
    assert json.loads(outputs["profile_columns"]) == expected
    # #773: the suite job pairs against this output, the same commit the
    # collections were given.
    assert outputs["baseline_sha"] == (base if pairing_ref else "")
    if pairing_ref:
        assert asked.read_text().split() == [
            "run",
            "--project",
            "tools/bench",
            "--quiet",
            "helios-bench",
            "baseline-fork",
            "--sha",
            base,
        ]
        assert outputs["baseline_fork_root"] == fork["root"]
        assert outputs["baseline_wasmtime_repository"] == fork["repository"]
        assert outputs["baseline_wasmtime_revision"] == fork["revision"]
    else:
        assert not asked.exists()
        assert outputs["baseline_fork_root"] == ""


def test_dispatch_can_pair_a_merge_against_its_first_parent(jobs, history, tmp_path: Path):
    """#773: run 43091069072 timed a pull request's merge commit against
    the tip `main` had when the pull request was opened, 21 merges behind
    the one it was built on. The baseline is the merge commit's first
    parent — neither that stale tip nor the merge base — and the suite
    job reads the commit the collections were given."""
    repo, base, head = history
    git(repo, "checkout", "-q", "main")
    (repo / "b").write_text("main moved\n")
    git(repo, "add", "b")
    git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "main moved")
    merged_against = git(repo, "rev-parse", "HEAD")
    git(repo, "update-ref", "refs/remotes/origin/main", merged_against)
    git(repo, "-c", "commit.gpgsign=false", "merge", "-q", "--no-ff", "-m", "merge", head)
    merge = git(repo, "rev-parse", "HEAD")

    steps = {step["id"]: step for step in jobs["tooling"]["steps"] if "id" in step}
    mode_output = tmp_path / "mode"
    subprocess.run(
        ["bash", "-eu", "-c", steps["mode"]["run"]],
        check=True,
        env=os.environ
        | {
            "EVENT_NAME": "workflow_dispatch",
            "REQUESTED_ADVISORY": "true",
            "BASELINE_REF": f"{merge}^1",
            "BASELINE_KERNEL_BUILD": "",
            "TCP_PROBE": "",
            "GITHUB_OUTPUT": str(mode_output),
        },
    )
    mode = dict(line.split("=", 1) for line in mode_output.read_text().splitlines())

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "uv").write_text('#!/bin/sh\necho \'{"root": "", "repository": "", "revision": ""}\'\n')
    (bin_dir / "uv").chmod(0o755)
    columns_output = tmp_path / "columns"
    subprocess.run(
        ["bash", "-eu", "-c", steps["columns"]["run"]],
        check=True,
        cwd=repo,
        env=os.environ
        | {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "CANDIDATE_SHA": merge,
            "PAIRING_REF": mode["pairing_ref"],
            "BASELINE_PROFILE": mode["baseline_profile"],
            "GITHUB_OUTPUT": str(columns_output),
        },
    )
    columns = dict(line.split("=", 1) for line in columns_output.read_text().splitlines())
    assert merged_against != base
    assert columns["baseline_sha"] == merged_against
    refs = {column["column"]: column["ref"] for column in json.loads(columns["profile_columns"])}
    assert refs == {"candidate": merge, "baseline": merged_against, "baseline-rebuild": merged_against}
    assert jobs["tooling"]["outputs"]["baseline_sha"] == "${{ steps.columns.outputs.baseline_sha }}"
    assert jobs["suite"]["env"]["BENCH_BASELINE_REF"] == "${{ needs.tooling.outputs.baseline_sha }}"


def run_arguments(
    script: str,
    tmp_path: Path,
    paired: str,
    baseline: str = "baseline",
    baseline_kernel_build: str = "profile-use",
    per_column_profiles: str = "false",
    baseline_profile: str = "false",
) -> list[str]:
    expressions = {
        "matrix.lane": "x86-64-kvm",
        "runner.name": "test-runner",
        "inputs.iterations": "11",
        "matrix.net-backend": "user",
        "steps.lane.outputs.net-backend": "user",
    }
    script = re.sub(r"\$\{\{(.*?)\}\}", lambda match: expressions[match[1].strip()], script)
    invocation = 'uv run helios-bench "${args[@]}"'
    assert script.count(invocation) == 1
    script = script.replace(invocation, 'printf "%s\\n" "${args[@]}"')
    result = subprocess.run(
        ["bash", "-eu", "-c", script],
        check=True,
        capture_output=True,
        text=True,
        env=os.environ
        | {
            "GITHUB_WORKSPACE": str(tmp_path),
            "BENCH_ADVISORY": "true",
            "BENCH_BASELINE_REF": baseline,
            "BENCH_PAIRED_ACCEPTANCE": paired,
            "BENCH_BASELINE_KERNEL_BUILD": baseline_kernel_build,
            "BENCH_PER_COLUMN_PROFILES": per_column_profiles,
            "BENCH_BASELINE_PROFILE": baseline_profile,
            "BENCH_LANE": "x86-64-kvm",
        },
    )
    return result.stdout.splitlines()


@pytest.mark.parametrize("paired", ["true", "false"])
@pytest.mark.parametrize("per_column_profiles", ["true", "false"])
@pytest.mark.parametrize("baseline_profile", ["true", "false"])
def test_suite_preserves_workloads_and_pairing(
    jobs, tmp_path: Path, paired, per_column_profiles, baseline_profile
):
    suite = next(step for step in jobs["suite"]["steps"] if step.get("name") == "Run the suite")
    assert suite["if"] == "${{ !inputs.tcp_probe }}"
    arguments = run_arguments(
        suite["run"],
        tmp_path,
        paired,
        per_column_profiles=per_column_profiles,
        baseline_profile=baseline_profile,
    )
    assert arguments[arguments.index("--baseline-ref") + 1] == "baseline"
    assert arguments[arguments.index("--iterations") + 1] == "11"
    assert "--workload" not in arguments
    assert "--reuse-host-listeners" not in arguments
    if paired == "true":
        assert arguments[arguments.index("--sides") + 1] == "helios,helios_baseline"
    else:
        assert "--sides" not in arguments
    # Each column is built against the profile its own collection produced
    # this run, never the fetched one both would otherwise share (#384) —
    # in acceptance and in a labelled pull request's pairing alike; a
    # plain `release` control has no profile to name.
    if per_column_profiles == "true":
        assert arguments[arguments.index("--profile-use") + 1] == (
            f"{tmp_path}/helios/target/pgo-candidate/helios-kernel.profdata"
        )
        if baseline_profile == "true":
            assert arguments[arguments.index("--baseline-profile-use") + 1] == (
                f"{tmp_path}/helios/target/pgo-baseline/helios-kernel.profdata"
            )
            # The baseline's second build, against its second collection
            # (#479): `helios-bench run` refuses the one without the other.
            assert arguments[arguments.index("--baseline-rebuild-profile-use") + 1] == (
                f"{tmp_path}/helios/target/pgo-baseline-rebuild/helios-kernel.profdata"
            )
        else:
            assert "--baseline-profile-use" not in arguments
            assert "--baseline-rebuild-profile-use" not in arguments
    else:
        assert "--profile-use" not in arguments
        assert "--baseline-profile-use" not in arguments
        assert "--baseline-rebuild-profile-use" not in arguments


@pytest.mark.parametrize(
    ("job", "step_name"),
    [
        ("suite", "Run the suite"),
        ("suite-pgo", "Time the profile-guided kernel against the plain one"),
    ],
)
def test_the_retry_budget_is_the_job_timeout(jobs, tmp_path, job, step_name):
    """`--job-timeout-minutes` is the same literal as the job's
    `timeout-minutes`: the one retry of an inconclusive paired control is
    sized against what remains of the job it runs in, so the two cannot
    drift."""
    step = next(step for step in jobs[job]["steps"] if step.get("name") == step_name)
    if job == "suite":
        # The step runs only when tcp_probe is off, which is when the
        # job's timeout expression resolves to its second arm: 420 minutes.
        assert step["if"] == "${{ !inputs.tcp_probe }}"
        assert jobs[job]["timeout-minutes"] == "${{ inputs.tcp_probe && 40 || 420 }}"
    else:
        assert str(jobs[job]["timeout-minutes"]) == "420"
    arguments = run_arguments(step["run"], tmp_path, "true")
    assert arguments[arguments.index("--job-timeout-minutes") + 1] == "420"


@pytest.mark.parametrize(("build", "asked"), [("profile-use", False), ("release", True)])
def test_suite_passes_the_plain_baseline_control_through(jobs, tmp_path: Path, build, asked):
    """`baseline_kernel_build: release` reaches `helios-bench run` as the
    PGO control (#322); the default asks for nothing."""
    suite = next(step for step in jobs["suite"]["steps"] if step.get("name") == "Run the suite")
    assert jobs["suite"]["env"]["BENCH_BASELINE_KERNEL_BUILD"] == "${{ inputs.baseline_kernel_build }}"
    arguments = run_arguments(suite["run"], tmp_path, "true", baseline_kernel_build=build)
    assert ("--baseline-kernel-build" in arguments) is asked
    if asked:
        assert arguments[arguments.index("--baseline-kernel-build") + 1] == "release"


@pytest.mark.parametrize(("probe", "queues"), [("true", "1"), ("false", "8"), ("", "8")])
def test_tap_setup_matches_the_probe_queue_mode(jobs, probe, queues):
    setup = next(
        step for step in jobs["suite"]["steps"] if step.get("name") == "Provision the tap network backend"
    )
    assert setup["env"]["TCP_PROBE"] == "${{ inputs.tcp_probe }}"
    script = setup["run"].replace('"$(nproc)"', '"8"')
    script = script.replace("./target/release/helios", 'printf "%s\\n"')
    result = subprocess.run(
        ["bash", "-eu", "-c", script],
        check=True,
        capture_output=True,
        text=True,
        env=os.environ
        | {"TCP_PROBE": probe, "HELIOS_NET_IFNAME": "helios0", "HELIOS_NET_BRIDGE": "helios-br0"},
    )
    arguments = result.stdout.splitlines()
    assert arguments[:2] == ["vm", "net-setup"]
    assert arguments[arguments.index("--net-queues") + 1] == queues
    assert "--net-dhcp" in arguments


def test_profile_jobs_follow_the_mode_output(jobs):
    assert jobs["tooling"]["outputs"]["paired_acceptance"] == "${{ steps.mode.outputs.paired_acceptance }}"
    assert jobs["tooling"]["outputs"]["profile_columns"] == "${{ steps.columns.outputs.profile_columns }}"
    checkout = next(step for step in jobs["tooling"]["steps"] if step.get("uses") == "actions/checkout@v4")
    assert checkout["with"]["fetch-depth"] == "0"
    assert jobs["tooling"]["outputs"]["baseline_profile"] == "${{ steps.mode.outputs.baseline_profile }}"
    assert jobs["suite"]["env"]["BENCH_PAIRED_ACCEPTANCE"] == "${{ needs.tooling.outputs.paired_acceptance }}"
    assert jobs["suite"]["env"]["BENCH_BASELINE_PROFILE"] == "${{ needs.tooling.outputs.baseline_profile }}"
    # All columns of a paired run collect their kernel profiles in ONE job on
    # ONE host (#906) so heterogeneous shared runners cannot put `baseline`
    # and `baseline-rebuild` on one CPU model and `candidate` on another.
    profile_columns = jobs["profile-columns"]
    assert profile_columns["needs"] == "tooling"
    assert profile_columns["if"] == "needs.tooling.outputs.per_column_profiles == 'true'"
    assert (
        jobs["tooling"]["outputs"]["per_column_profiles"] == "${{ steps.mode.outputs.per_column_profiles }}"
    )
    assert (
        jobs["suite"]["env"]["BENCH_PER_COLUMN_PROFILES"]
        == "${{ needs.tooling.outputs.per_column_profiles }}"
    )
    assert "strategy" not in profile_columns
    assert "uses" not in profile_columns
    assert profile_columns["runs-on"] == "ubuntu-24.04"
    profile_steps = {step.get("name"): step for step in profile_columns["steps"] if step.get("name")}
    assert (
        profile_steps["Collect the candidate column's kernel profile"]["uses"]
        == "./helios/.github/actions/collect-kernel-profile"
    )
    assert (
        profile_steps["Upload the candidate column's kernel profile"]["with"]["name"]
        == "helios-kernel-profdata-candidate"
    )
    assert (
        profile_steps["Upload the candidate column's kernel profile"]["with"]["path"]
        == "profiles/candidate/helios-kernel.profdata*"
    )
    for step_name, artifact_name, path in (
        (
            "Upload the baseline column's kernel profile",
            "helios-kernel-profdata-baseline",
            "profiles/baseline/helios-kernel.profdata*",
        ),
        (
            "Upload the baseline rebuild's kernel profile",
            "helios-kernel-profdata-baseline-rebuild",
            "profiles/baseline-rebuild/helios-kernel.profdata*",
        ),
    ):
        assert profile_steps[step_name]["if"] == "needs.tooling.outputs.baseline_profile == 'true'"
        assert profile_steps[step_name]["with"]["name"] == artifact_name
        assert profile_steps[step_name]["with"]["path"] == path
    # A non-paired run is not held to a skipped collection job; a paired
    # one fails here rather than comparing a column on a stale profile.
    assert jobs["suite"]["needs"] == ["tooling", "profile-columns"]
    assert "always()" in jobs["suite"]["if"]
    assert "needs.profile-columns.result == 'success'" in jobs["suite"]["if"]
    assert "needs.profile-columns.result == 'skipped'" in jobs["suite"]["if"]
    assert jobs["profile-generate"]["needs"] == "tooling"
    assert jobs["profile-generate"]["if"].startswith("needs.tooling.outputs.paired_acceptance != 'true'")
    assert jobs["suite-pgo"]["needs"] == "profile-generate"
    assert jobs["suite-pgo"]["if"] == "needs.profile-generate.result == 'success'"
    assert jobs["gate"]["needs"] == ["tooling", "suite"]


def test_a_paired_run_downloads_each_columns_own_profile(jobs):
    """#384: each column of a paired run builds against the profile
    its own collection produced, named for the column and downloaded under
    the path `run` is told to read."""
    steps = {step.get("name"): step for step in jobs["suite"]["steps"]}
    candidate = steps["Download the candidate column's kernel profile"]
    assert candidate["if"] == "env.BENCH_PER_COLUMN_PROFILES == 'true'"
    assert candidate["uses"] == "actions/download-artifact@v4"
    assert candidate["with"]["name"] == "helios-kernel-profdata-candidate"
    assert candidate["with"]["path"] == "helios/target/pgo-candidate"
    baseline = steps["Download the baseline column's kernel profile"]
    assert "env.BENCH_PER_COLUMN_PROFILES == 'true'" in baseline["if"]
    assert "env.BENCH_BASELINE_PROFILE == 'true'" in baseline["if"]
    assert baseline["with"]["name"] == "helios-kernel-profdata-baseline"
    assert baseline["with"]["path"] == "helios/target/pgo-baseline"
    rebuild = steps["Download the baseline rebuild's kernel profile"]
    assert rebuild["if"] == baseline["if"], "the rebuild exists exactly when the baseline's profile does"
    assert rebuild["with"]["name"] == "helios-kernel-profdata-baseline-rebuild"
    assert rebuild["with"]["path"] == "helios/target/pgo-baseline-rebuild"
    # The rebuild column's records travel with the report like the others'.
    report = next(
        step
        for step in jobs["suite"]["steps"]
        if step.get("uses") == "actions/upload-artifact@v4" and "report.json" in step["with"]["path"]
    )
    assert (
        "bench-out/${{ matrix.lane }}/helios-baseline-rebuild/*.jsonl" in report["with"]["path"].splitlines()
    )


def test_kernel_profile_collects_the_ref_it_is_asked_for():
    """`kernel-profile.yml` is reusable per column: the ref it checks out
    and the artifact it uploads are the caller's."""
    workflow = yaml.load(
        (REPO_ROOT / ".github/workflows/kernel-profile.yml").read_text(), Loader=yaml.BaseLoader
    )
    inputs = workflow["on"]["workflow_call"]["inputs"]
    assert inputs["ref"]["type"] == "string"
    assert inputs["ref"]["default"] == ""
    assert inputs["artifact"]["type"] == "string"
    assert inputs["artifact"]["default"] == "helios-kernel-profdata"
    # Every call of one run is a concurrency group of its own: one group
    # per run serialised the column collections (run 38940834451) and
    # would cancel a third column queued behind a pending second.
    group = workflow["jobs"]["kernel-profile"]["concurrency"]["group"]
    assert "inputs.artifact" in group
    steps = workflow["jobs"]["kernel-profile"]["steps"]
    checkout = next(
        step
        for step in steps
        if step.get("uses") == "actions/checkout@v4" and step["with"]["path"] == "helios"
    )
    assert checkout["with"]["ref"] == "${{ inputs.ref || github.sha }}"
    upload = next(step for step in steps if step.get("uses") == "actions/upload-artifact@v4")
    assert "inputs.artifact" in upload["with"]["name"]
    # A run nobody called — the schedule, a manual dispatch — keeps
    # publishing the fetched profile under its stable name.
    assert "helios-kernel-profdata" in upload["with"]["name"]


def test_keep_going_preserves_failed_workload_logs(jobs):
    upload = next(
        step
        for step in jobs["suite"]["steps"]
        if step.get("name") == "Upload the inspector runtime directory"
    )
    assert upload["if"] == "always()"
    assert "bench-runtime/**/*.log" in upload["with"]["path"].splitlines()


@pytest.mark.parametrize(
    ("filename", "job", "condition"),
    [("bench-lane.yml", "bench", "failure()"), ("bench-suite.yml", "suite", "always()")],
)
def test_benchmark_diagnostics_keep_symbols_but_not_kernels_or_keys(filename, job, condition, tmp_path):
    workflow = yaml.load((REPO_ROOT / ".github/workflows" / filename).read_text(), Loader=yaml.BaseLoader)
    upload = next(
        step
        for step in workflow["jobs"][job]["steps"]
        if step.get("name") == "Upload the inspector runtime directory"
    )
    assert upload["if"] == condition
    paths = upload["with"]["path"].splitlines()
    candidate = Path("helios/target/x86_64-unknown-none/kernel-release/helios-kernel")
    baseline = Path(
        "helios/target/perf-baselines/worktrees/baseline/target/x86_64-unknown-none/kernel-release/helios-kernel"
    )
    kernels = [candidate, baseline] if job == "suite" else [candidate]
    snapshots = set()
    for kernel in kernels:
        image = tmp_path / kernel
        image.parent.mkdir(parents=True, exist_ok=True)
        image.write_bytes(b"\x7fELF")
        relative = Path("kernel-symbols") / kernel.with_suffix(".symbols.json")
        snapshot = tmp_path / relative
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        snapshot.write_text("{}")
        snapshots.add(relative)
    key = Path("helios/target/kernel-prebuild/x86_64-unknown-none/kernel-release/helios-root-secret.key")
    (tmp_path / key).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / key).write_bytes(b"test-only-private-key")
    matched = {path.relative_to(tmp_path) for pattern in paths for path in tmp_path.glob(pattern)}
    assert snapshots <= matched
    assert not (set(kernels) | {key}) & matched


def test_bench_lane_preserves_the_built_kernel_before_starting_guests():
    workflow = yaml.load((REPO_ROOT / ".github/workflows/bench-lane.yml").read_text(), Loader=yaml.BaseLoader)
    steps = workflow["jobs"]["bench"]["steps"]
    names = [step.get("name") for step in steps]
    build = names.index("Build the Helios guest and inspector")
    export = names.index("Export benchmark function symbols")
    preserve = names.index("Preserve benchmark function symbols before boot")
    upload = steps[preserve]
    assert build < export < preserve < names.index("Run Helios workload benchmarks")
    assert "if" not in upload
    assert upload["with"]["if-no-files-found"] == "error"
    assert upload["with"]["path"] == "kernel-symbols/**/*.symbols.json"
    assert "helios-bench symbols" in steps[export]["run"]
    assert any(step.get("uses") == "astral-sh/setup-uv@v6" for step in steps[:export])


def test_tcp_probe_is_opt_in_and_not_acceptance(workflow, jobs, tmp_path):
    assert workflow["on"]["workflow_dispatch"]["inputs"]["tcp_probe"]["default"] == "false"
    probe = next(step for step in jobs["suite"]["steps"] if step.get("name") == "Run TCP reconnect probe")
    assert probe["if"] == "inputs.tcp_probe"
    assert probe["env"]["HELIOS_WORKLOAD_BENCH_NET_PCAP"] == "1"
    assert "!inputs.tcp_probe" in jobs["gate"]["if"]
    assert "!inputs.tcp_probe" in jobs["profile-generate"]["if"]
    arguments = run_arguments(probe["run"], tmp_path, "true")
    assert arguments[arguments.index("--workload") + 1] == "tcp-throughput"
    assert arguments[arguments.index("--iterations") + 1] == "2"
    assert arguments[arguments.index("--net-queues") + 1] == "1"
    assert "--reuse-host-listeners" in arguments
    assert arguments[arguments.index("--baseline-ref") + 1] == "baseline"
    assert arguments[arguments.index("--sides") + 1] == "helios,helios_baseline"
    assert "--advisory" in arguments
    upload = next(
        step
        for step in jobs["suite"]["steps"]
        if step.get("name") == "Upload the inspector runtime directory"
    )
    assert "bench-runtime/**/*.pcap" in upload["with"]["path"].splitlines()


def test_tcp_probe_requires_a_baseline(jobs, tmp_path):
    probe = next(step for step in jobs["suite"]["steps"] if step.get("name") == "Run TCP reconnect probe")
    with pytest.raises(subprocess.CalledProcessError) as error:
        run_arguments(probe["run"], tmp_path, "true", baseline="")
    assert "tcp_probe requires baseline_ref" in error.value.stdout


@pytest.mark.parametrize("gate_status", [0, 1, 2])
def test_gate_pipeline_preserves_the_producer_exit_status(jobs, tmp_path, gate_status):
    compare = next(step for step in jobs["gate"]["steps"] if step.get("name") == "Compare")
    script = compare["run"].replace("uv sync --quiet", ":")
    script = script.replace("${{ steps.baseline.outputs.run_id }}", "")
    producer = 'uv run helios-bench "${args[@]}"'
    assert script.count(producer) == 1
    script = script.replace(producer, f'(printf "gate verdict\\n"; exit {gate_status})')
    shell = (
        ["bash", "--noprofile", "--norc", "-eo", "pipefail"]
        if compare.get("shell") == "bash"
        else ["bash", "-e"]
    )
    summary = tmp_path / "summary"
    result = subprocess.run(
        [*shell, "-c", script],
        capture_output=True,
        text=True,
        env=os.environ | {"GITHUB_WORKSPACE": str(tmp_path), "GITHUB_STEP_SUMMARY": str(summary)},
    )
    assert summary.read_text() == "gate verdict\n"
    assert result.returncode == gate_status


VHOST_VSOCK_ACTION = "./helios/.github/actions/vhost-vsock"


def test_vsock_setup_waits_for_device_rules_before_setting_permissions():
    action = yaml.load(
        (REPO_ROOT / ".github/actions/vhost-vsock/action.yml").read_text(), Loader=yaml.BaseLoader
    )
    (step,) = action["runs"]["steps"]
    script = step["run"]
    assert script.index("sudo modprobe vhost_vsock") < script.index("sudo udevadm settle")
    assert script.index("sudo udevadm settle") < script.index("sudo chmod 0666 /dev/vhost-vsock")


def _step_index(steps: list[dict], predicate) -> int:
    return next(index for index, step in enumerate(steps) if predicate(step))


def test_every_vsock_boot_is_preceded_by_the_device_provisioning():
    """The device is provisioned by one action wherever a guest is booted
    with `--rpc-transport vsock`: the riscv64 smoke step, the nightly bench
    lane, and `bench-host` for the suite and the PGO collection (#413)."""
    workflow = yaml.load((REPO_ROOT / ".github/workflows/ci.yml").read_text(), Loader=yaml.BaseLoader)
    smoke = workflow["jobs"]["smoke-riscv64"]["steps"]
    provision = _step_index(smoke, lambda step: step.get("uses") == VHOST_VSOCK_ACTION)
    boot = _step_index(
        smoke,
        lambda step: step.get("name") == "Boot riscv64 guest with the inspector RPC on vsock",
    )
    assert provision < boot
    assert "--rpc-transport vsock" in smoke[boot]["run"]

    lane_workflow = yaml.load(
        (REPO_ROOT / ".github/workflows/bench-lane.yml").read_text(), Loader=yaml.BaseLoader
    )
    bench = lane_workflow["jobs"]["bench"]["steps"]
    provision = _step_index(bench, lambda step: step.get("uses") == VHOST_VSOCK_ACTION)
    run = _step_index(bench, lambda step: step.get("name") == "Run Helios workload benchmarks")
    assert provision < run
    assert bench[run]["env"]["HELIOS_WORKLOAD_BENCH_RPC_TRANSPORT"] == "${{ matrix.rpc-transport }}"
    (lane,) = lane_workflow["jobs"]["bench"]["strategy"]["matrix"]["include"]
    assert lane["rpc-transport"] == "vsock"

    host = yaml.load(
        (REPO_ROOT / ".github/actions/bench-host/action.yml").read_text(), Loader=yaml.BaseLoader
    )
    assert any(step.get("uses") == VHOST_VSOCK_ACTION for step in host["runs"]["steps"])

    collect = yaml.load(
        (REPO_ROOT / ".github/actions/collect-kernel-profile/action.yml").read_text(),
        Loader=yaml.BaseLoader,
    )
    boots = [step["run"] for step in collect["runs"]["steps"] if "collect-profile" in step.get("run", "")]
    assert boots
    assert all('--lane "${{ inputs.lane }}"' in run for run in boots)


def test_the_baseline_builds_against_the_fork_its_commit_pins(jobs):
    """#486: the suite checks the baseline commit's own fork out where
    tools/bench lays the baseline checkout out, and only when it is not
    the candidate's; `kernel-profile.yml` collects each column under the
    root it is handed, so the profile and the build see one fork path."""
    outputs = jobs["tooling"]["outputs"]
    for name in ("baseline_fork_root", "baseline_wasmtime_repository", "baseline_wasmtime_revision"):
        assert outputs[name] == f"${{{{ steps.columns.outputs.{name} }}}}"
    steps = jobs["suite"]["steps"]
    names = [step.get("name") or step.get("uses") for step in steps]
    fork = steps[names.index("Check out the baseline's Wasmtime fork")]
    assert names.index("./helios/.github/actions/checkout-wasmtime") < names.index(
        "Check out the baseline's Wasmtime fork"
    )
    assert fork["if"] == "needs.tooling.outputs.baseline_fork_root != ''"
    assert fork["with"] == {
        "repository": "${{ needs.tooling.outputs.baseline_wasmtime_repository }}",
        "ref": "${{ needs.tooling.outputs.baseline_wasmtime_revision }}",
        "path": "${{ needs.tooling.outputs.baseline_fork_root }}/wasmtime",
    }
    profile = yaml.load(
        (REPO_ROOT / ".github/workflows/kernel-profile.yml").read_text(), Loader=yaml.BaseLoader
    )
    assert "root" in profile["on"]["workflow_call"]["inputs"]
    job = profile["jobs"]["kernel-profile"]
    assert (
        job["env"]["CHECKOUT_PATH"] == "${{ inputs.root && format('{0}/helios', inputs.root) || 'helios' }}"
    )
    assert (
        job["env"]["WASMTIME_PATH"]
        == "${{ inputs.root && format('{0}/wasmtime', inputs.root) || 'wasmtime' }}"
    )
    by_uses = {step.get("uses"): step for step in job["steps"]}
    assert by_uses["./helios/.github/actions/checkout-wasmtime"]["with"]["path"] == "${{ env.WASMTIME_PATH }}"
    assert (
        by_uses["./helios/.github/actions/bench-host"]["with"]["checkout-path"] == "${{ env.CHECKOUT_PATH }}"
    )
    assert (
        by_uses["./profile-tooling/.github/actions/collect-kernel-profile"]["with"]["checkout-path"]
        == "${{ env.CHECKOUT_PATH }}"
    )
    collect = by_uses["./profile-tooling/.github/actions/collect-kernel-profile"]["with"]
    assert collect["tooling-path"] == "profile-tooling"
    tooling = next(
        step for step in job["steps"] if step.get("name") == "Check out the shared collection tools"
    )
    assert tooling["with"]["ref"] == "${{ github.sha }}"


def evaluate(expression: str, event_name: str, action: str = "", labels=(), label: str = "") -> bool:
    """Evaluate the boolean subset of GitHub's expression language the
    workflows' conditions use: `==`, `!=`, `!`, `&&`, `||`, parentheses,
    string literals, `github.event_name`, `github.event.action`,
    `github.event.label.name` and `contains(...labels.*.name, '<name>')`."""
    python = expression.strip().removeprefix("${{").removesuffix("}}")
    python = re.sub(
        r"contains\(github\.event\.pull_request\.labels\.\*\.name,\s*('[^']*')\)", r"(\1 in labels)", python
    )
    python = python.replace("&&", " and ").replace("||", " or ")
    python = re.sub(r"!(?!=)", " not ", python)
    python = python.replace("github.event.label.name", "label")
    python = python.replace("github.event.action", "action").replace("github.event_name", "event_name")
    scope = {"event_name": event_name, "action": action, "labels": list(labels), "label": label}
    return eval(python, {"__builtins__": {}}, scope)  # noqa: S307 - the expression is the repository's own


PULL_REQUEST_ACTIONS = ["opened", "synchronize", "reopened", "ready_for_review"]


@pytest.mark.parametrize(
    ("event_name", "action", "cancels"),
    [
        # Only a new head cancels the run that is measuring or building it.
        ("pull_request", "synchronize", True),
        ("pull_request", "opened", False),
        ("pull_request", "reopened", False),
        ("pull_request", "labeled", False),
        ("pull_request", "ready_for_review", False),
        # The suite's push and dispatch supersede their predecessors; the
        # CI workflow's `main` push runs to completion.
        ("push", "", None),
        ("workflow_dispatch", "", None),
    ],
)
def test_only_a_new_head_cancels_a_run(workflow, event_name, action, cancels):
    """The expressions are evaluated by `evaluate`, a translation of the
    boolean subset they use, not by GitHub."""
    ci = yaml.load((REPO_ROOT / ".github/workflows/ci.yml").read_text(), Loader=yaml.BaseLoader)
    suite = workflow["concurrency"]["cancel-in-progress"]
    ci_cancel = ci["concurrency"]["cancel-in-progress"]
    if cancels is None:
        assert evaluate(suite, event_name, action) is True
        assert evaluate(ci_cancel, event_name, action) is False
    else:
        assert evaluate(suite, event_name, action) is cancels
        assert evaluate(ci_cancel, event_name, action) is cancels


def test_pull_requests_only_trigger_tooling(workflow, jobs):
    assert workflow["on"]["pull_request"]["types"] == PULL_REQUEST_ACTIONS
    assert "if" not in jobs["changes"]
    assert "pull_request" not in jobs["suite"]["if"]
    assert "pull_request" not in jobs["profile-generate"]["if"]
    assert "schedule" in jobs["suite"]["if"]
    assert "schedule" in jobs["profile-generate"]["if"]


def test_release_signs_the_boot_payload_with_the_secret_key_and_removes_it_last():
    workflow = yaml.load((REPO_ROOT / ".github/workflows/release.yml").read_text(), Loader=yaml.BaseLoader)
    steps = workflow["jobs"]["kernel-profile"]["steps"]
    names = [step.get("name") for step in steps]
    install = names.index("Install the release signing key")
    build = names.index("Build the released kernel against the profile")
    attach = names.index("Attach the profile, the profile-guided kernel and its boot payload to the release")
    remove = names.index("Remove the release signing key")
    assert install < build < attach < remove == len(steps) - 1
    assert steps[remove]["if"] == "always()"
    # The secret reaches only the step that decodes it, and the key lands
    # outside the checkout.
    assert steps[install]["env"]["HELIOS_BOOTFS_ROOT_KEY"] == "${{ secrets.HELIOS_BOOTFS_ROOT_KEY }}"
    assert sum("secrets.HELIOS_BOOTFS_ROOT_KEY" in str(step) for step in steps) == 1
    assert 'key="${RUNNER_TEMP}/' in steps[install]["run"]
    assert "install -m 600" in steps[install]["run"]
    assert '--root-secret-key "${HELIOS_ROOT_KEY_FILE}"' in steps[build]["run"]
    upload = steps[attach]["run"]
    assert "bootfs-path" in upload
    assert "assets/helios-bootfs-x86-64 \\" in upload


@pytest.mark.parametrize(
    ("pulls_json", "expected"),
    [
        ("[]", "false"),
        ('[{"merged_at": "2026-11-22T00:00:00Z", "head": {"ref": "feat/something"}}]', "false"),
        ('[{"merged_at": null, "head": {"ref": "release-plz-2026-11-22T00-00-00Z"}}]', "false"),
        (
            '[{"merged_at": "2026-11-22T00:00:00Z", "head": {"ref": "release-plz-2026-11-22T00-00-00Z"}}]',
            "true",
        ),
    ],
)
def test_release_classify_distinguishes_regular_merges_from_release_prs(
    tmp_path: Path, pulls_json: str, expected: str
):
    workflow = yaml.load((REPO_ROOT / ".github/workflows/release.yml").read_text(), Loader=yaml.BaseLoader)
    jobs = workflow["jobs"]
    assert jobs["release"]["if"] == "needs.classify.outputs.is_release_pr == 'true'"
    assert jobs["release-pr"]["if"] == "needs.classify.outputs.is_release_pr == 'false'"
    assert jobs["kernel-release-tag"]["needs"] == "release"
    for job_name, command in (("release", "release"), ("release-pr", "release-pr")):
        steps = jobs[job_name]["steps"]
        assert any(step.get("uses") == "./helios/.github/actions/checkout-wasmtime" for step in steps)
        plz = next(step for step in steps if step.get("uses") == "release-plz/action@v0.5")
        assert plz["with"]["command"] == command
        assert plz["with"]["config"] == "helios/release-plz.toml"
        assert plz["with"]["manifest_path"] == "helios/Cargo.toml"

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "gh").write_text(f"#!/bin/sh\nprintf '%s\\n' '{pulls_json}'\n")
    (bin_dir / "gh").chmod(0o755)
    output = tmp_path / "outputs"
    script = jobs["classify"]["steps"][0]["run"]
    subprocess.run(
        ["bash", "-eu", "-c", script],
        check=True,
        env=os.environ
        | {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "GITHUB_REPOSITORY": "lexoliu/helios",
            "HEAD_SHA": "a" * 40,
            "GITHUB_OUTPUT": str(output),
        },
    )
    outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
    assert outputs["head_sha"] == "a" * 40
    assert outputs["is_release_pr"] == expected
