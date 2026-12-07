"""A stand-in for `helios-cli bench workload`, and the checkouts that carry it.

The Helios side of the driver is a scheduler around one bench harness:
which guests it boots, in what order, under what budget, and what it does
when one never answers. That is what these tests are about, so the harness
is replaced by one that answers instantly, or never, on demand — and no
test in this directory boots a guest.
"""

from __future__ import annotations

import json
from pathlib import Path

WEDGED = "net"

# Stands in for `helios-cli bench workload`: writes a summary line per workload
# and exits, unless it is serving the class that wedges, in which case it
# never returns and leaves a child behind to prove the whole process
# group is torn down rather than just the harness.
FAKE_BENCH = """#!/bin/sh
set -eu
if [ -n "${HELIOS_WORKLOAD_BENCH_BUILD_ONLY:-}" ]; then
    sleep "$HELIOS_TEST_BUILD_SECONDS"
    echo built >> "$HELIOS_TEST_BUILD_LOG"
    # The guest artifact this image would boot, standing in for the
    # kernel: its content is the workspace root, so two images are two
    # builds unless a test says otherwise.
    printf '%s\n' "${HELIOS_TEST_KERNEL_CONTENT:-$HELIOS_WORKSPACE_ROOT}" \
        > "$HELIOS_WORKSPACE_ROOT/kernel"
    # And the tooling the image's own checkout would compile, where the
    # driver pinned it — HELIOS_TEST_TOOLS_ABSENT names one a broken
    # build leaves behind, so the refusal that checks it can be seen.
    # Each tool's help lists the sampling option unless
    # HELIOS_TEST_SAMPLER_ABSENT names it: a checkout that predates the
    # sampler.
    for tool in "${HELIOS_INSPECTOR_BIN:-}" "${HELIOS_CLI_BIN:-}"; do
        if [ -z "$tool" ]; then
            continue
        fi
        if [ "$tool" = "${HELIOS_TEST_TOOLS_ABSENT:-}" ]; then
            rm -f "$tool"
            continue
        fi
        if [ "$tool" = "$0" ]; then
            continue
        fi
        mkdir -p "$(dirname "$tool")"
        if [ "$tool" = "${HELIOS_TEST_SAMPLER_ABSENT:-}" ]; then
            printf '#!/bin/sh\necho "      --kernel-profile-output <PATH>"\n' > "$tool"
        else
            printf '#!/bin/sh\necho "      --instruction-profile-output <PATH>"\n' > "$tool"
        fi
        chmod +x "$tool"
    done
    exit 0
fi
log="$HELIOS_WORKLOAD_BENCH_LOG"
mkdir -p "$(dirname "$log")"
if [ -n "${HELIOS_TEST_ORDER:-}" ]; then
    # The harness that ran, the guest it was pointed at, the inspector
    # it was pinned to, and what it ran.
    printf '%s %s %s %s\n' "$(basename "$PWD")" "$(basename "$HELIOS_WORKSPACE_ROOT")" \
        "${HELIOS_INSPECTOR_BIN:--}" "$HELIOS_WORKLOAD_BENCH_WORKLOADS" >> "$HELIOS_TEST_ORDER"
fi
# What each boot was asked to profile, one line per boot, so a test can
# tell a timed boot from a profile boot by the variables it was handed.
# The profile boot writes the artifacts the inspector would, and
# HELIOS_TEST_PROFILE_FAIL makes it die the way a failed guest does.
if [ -n "${HELIOS_TEST_PROFILE_LOG:-}" ]; then
    printf '%s|%s|%s|%s|%s|%s\n' "$(basename "$HELIOS_WORKSPACE_ROOT")" \
        "$(basename "$log")" "${HELIOS_WORKLOAD_BENCH_KERNEL_PROFILE_OUTPUT:-}" \
        "${HELIOS_WORKLOAD_BENCH_PERF_METRICS_OUTPUT:-}" \
        "${HELIOS_WORKLOAD_BENCH_PROFILE_OUTPUT:-}" \
        "${HELIOS_WORKLOAD_BENCH_USER_PROFILE_OUTPUT:-}" >> "$HELIOS_TEST_PROFILE_LOG"
fi
if [ -n "${HELIOS_WORKLOAD_BENCH_KERNEL_PROFILE_OUTPUT:-}" ]; then
    if [ -n "${HELIOS_TEST_PROFILE_FAIL:-}" ]; then
        exit 1
    fi
    printf 'kernel;network;rx 5\n' > "$HELIOS_WORKLOAD_BENCH_KERNEL_PROFILE_OUTPUT"
fi
if [ -n "${HELIOS_WORKLOAD_BENCH_PERF_METRICS_OUTPUT:-}" ]; then
    printf '[]\n' > "$HELIOS_WORKLOAD_BENCH_PERF_METRICS_OUTPUT"
fi
if [ "$HELIOS_WORKLOAD_BENCH_CLASSES" = "@WEDGED@" ]; then
    sleep 600 &
    echo $! > "$HELIOS_TEST_WEDGE_PID_FILE"
    wait
fi
# A sampled boot writes its profile and reports it on stderr the way the
# inspector does; the period is the guest's, so a checkout can name its
# own in `sampling-period`.
if [ -n "${HELIOS_WORKLOAD_BENCH_INSTRUCTION_PROFILE_OUTPUT:-}" ]; then
    period=1000000
    if [ -f "$HELIOS_WORKSPACE_ROOT/sampling-period" ]; then
        period="$(cat "$HELIOS_WORKSPACE_ROOT/sampling-period")"
    fi
    printf 'wasm;quickjs;main 7\n' > "$HELIOS_WORKLOAD_BENCH_INSTRUCTION_PROFILE_OUTPUT"
    printf 'instruction_profile_output=%s samples=7 dropped=1 period_ns=%s\n' \
        "$HELIOS_WORKLOAD_BENCH_INSTRUCTION_PROFILE_OUTPUT" "$period" >&2
fi
for name in $(echo "$HELIOS_WORKLOAD_BENCH_WORKLOADS" | tr ',' ' '); do
    printf '{"type":"summary","workload":"%s","class":"%s","headline":false,\
"runner":"program","median_elapsed_ms":1.125,"iterations":1,"elapsed_ms":[1.125],\
"validation":{"ok":true}}\\n' "$name" "$HELIOS_WORKLOAD_BENCH_CLASSES" >> "$log"
done
""".replace("@WEDGED@", WEDGED)


# Stands in for `helios-inspector vm … kernel-path`: the question decides
# the answer. The real one resolves the image from the workspace root it
# is pointed at and from the build the flags describe — a profile named
# with `--profile-use` keys a directory of its own (#327) — so the
# stand-in keys its answer by exactly those two, and leaves an image
# there because a query in a real run follows the build that produced
# one.
FAKE_INSPECTOR = """#!/usr/bin/env python3
import hashlib
import os
import sys
from pathlib import Path

argv = sys.argv[1:]
if argv[-1] != "kernel-path":
    raise SystemExit(f"the stand-in answers kernel-path and nothing else: {argv}")
root = Path(os.environ["HELIOS_WORKSPACE_ROOT"])
build = hashlib.sha256(" ".join([str(root), *argv]).encode()).hexdigest()[:16]
image = root / "target" / build / "helios-kernel"
image.parent.mkdir(parents=True, exist_ok=True)
image.write_text(build, encoding="utf-8")
print(image)
"""


def fake_inspector(root: Path) -> Path:
    """An inspector whose `kernel-path` answers without a build."""
    root.mkdir(parents=True, exist_ok=True)
    inspector = root / "helios"
    inspector.write_text(FAKE_INSPECTOR, encoding="utf-8")
    inspector.chmod(0o755)
    return inspector


def workload(name: str, workload_class: str) -> dict:
    return {"name": name, "class": workload_class, "runner": "program", "headline": False}


WORKLOADS = [
    workload("quickjs-loop", "compute"),
    workload("wasi-tcp-throughput", WEDGED),
    workload("hostcall-loop", "hostcall"),
]


def fake_checkout(root: Path) -> Path:
    """A checkout whose `helios-cli` bench harness we control."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
    cli = root / "target/release/helios-cli"
    cli.parent.mkdir(parents=True, exist_ok=True)
    cli.write_text(FAKE_BENCH, encoding="utf-8")
    cli.chmod(0o755)
    return root


def records(log: Path) -> dict[str, dict]:
    return {
        json.loads(line)["workload"]: json.loads(line)
        for line in log.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
