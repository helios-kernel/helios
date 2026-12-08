"""Collect workload instrumentation with the benchmark's host services."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from helios_bench.manifest import Lane, host_cpu_model
from helios_bench.wasi_apps import gap_bench, workload_runner

#: Suffix appended to a merged `.profdata` file to record the host that
#: collected it (`helios-kernel.profdata.meta.json`, #906).
PROFILE_META_SUFFIX = ".meta.json"


def profile_metadata_path(profile: Path) -> Path:
    """The metadata sidecar recorded beside a merged `.profdata` file."""
    return profile.with_name(f"{profile.name}{PROFILE_META_SUFFIX}")


def write_profile_metadata(profile: Path, cpu: str | None = None) -> Path:
    """Record the collecting host's CPU model beside `profile`."""
    meta = profile_metadata_path(profile)
    meta.parent.mkdir(parents=True, exist_ok=True)
    record = {"cpu": host_cpu_model() if cpu is None else cpu}
    meta.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return meta


def read_profile_cpu(profile: Path | None) -> str | None:
    """The CPU model recorded beside `profile`, or None when absent."""
    if profile is None:
        return None
    meta = profile_metadata_path(profile)
    if not meta.is_file():
        return None
    record = json.loads(meta.read_text(encoding="utf-8"))
    cpu = record.get("cpu")
    return cpu if isinstance(cpu, str) and cpu else None


def validate_workloads(log: Path, workloads: list[dict]) -> None:
    expected = {workload["name"] for workload in workloads}
    completed = set()
    with log.open() as records:
        for line in records:
            record = json.loads(line)
            if record["type"] == "failure":
                raise SystemExit(f"profile workload {record['workload']} failed: {record['error']}")
            if record["type"] == "summary":
                name = record["workload"]
                if record["validation"]["ok"] is not True:
                    raise SystemExit(f"profile workload {name} failed validation")
                if name not in expected or name in completed:
                    raise SystemExit(f"unexpected or repeated profile workload: {name}")
                completed.add(name)
    if missing := expected - completed:
        raise SystemExit(f"profile workloads have no successful summary: {sorted(missing)}")


def collect_workloads(
    lane: Lane,
    checkout: Path,
    output: Path,
    ifname: str,
    bridge: str,
    queues: int,
    timeout_seconds: int,
) -> None:
    driver = gap_bench()
    manifest = checkout / "tools/wasi-apps/workloads.json"
    workloads = workload_runner().load_manifest(manifest)["workloads"]
    output.parent.mkdir(parents=True, exist_ok=True)
    # Group workloads by guest memory size so memory-pressure workloads (which
    # require a smaller guest to cross Yellow quickly) boot at their own
    # `vm_memory` while the rest share `lane.memory`.
    memory_groups: dict[str, list[dict]] = {}
    for workload in workloads:
        memory = workload.get("vm_memory") or lane.memory
        memory_groups.setdefault(memory, []).append(workload)
    multi_group = len(memory_groups) > 1
    with TemporaryDirectory(prefix="profile-http-", dir=output.parent) as directory:
        http_root = Path(directory)
        driver.write_http_payloads(http_root)
        services = driver.HostServices(
            http_root=http_root,
            http_host=lane.net_host,
            tcp_host=lane.net_host,
            http=any(workload.get("requires_host_http", False) for workload in workloads),
            tcp=any(workload.get("requires_host_tcp", False) for workload in workloads),
            tcp_echo=any(workload.get("requires_host_tcp_echo", False) for workload in workloads),
        )
        log = output.with_suffix(".jsonl")
        part_profiles: list[Path] = []
        with services.serve() as endpoints, log.open("w") as records:
            for index, (memory, group) in enumerate(memory_groups.items()):
                part_output = (
                    output.with_name(f"{output.stem}-{index}{output.suffix}") if multi_group else output
                )
                runtime_name = f"workload-runtime-{index}" if multi_group else "workload-runtime"
                command = [
                    str(checkout / "target/release/helios"),
                    "vm",
                    "--arch",
                    lane.helios_arch,
                    "--profile-generate",
                    "--accel",
                    lane.accelerator,
                    "--memory",
                    memory,
                    "--smp",
                    str(lane.vcpus),
                    "--rpc-transport",
                    lane.rpc_transport,
                    "--net-backend",
                    lane.net_backend,
                    "--net-queues",
                    str(queues),
                    "--net-ifname",
                    ifname,
                    "--net-bridge",
                    bridge,
                    "--runtime-dir",
                    str(output.parent / runtime_name),
                    "--keep-runtime-dir",
                    "workload-bench",
                    "--manifest",
                    str(manifest),
                    "--iterations",
                    "1",
                    "--keep-going",
                    "--llvm-raw-profile-output",
                    str(part_output),
                ]
                if multi_group:
                    for workload in group:
                        command.extend(["--workload", workload["name"]])
                for flag, value in (
                    ("--host-http-url", endpoints.http_url),
                    ("--host-tcp-host", endpoints.tcp_host),
                    ("--host-tcp-port", endpoints.tcp_port),
                    ("--host-tcp-upload-port", endpoints.tcp_upload_port),
                    ("--host-tcp-echo-port", endpoints.tcp_echo_port),
                ):
                    if value is not None:
                        command.extend([flag, str(value)])
                driver.run_isolated(command, cwd=checkout, timeout_seconds=timeout_seconds, stdout=records)
                part_profiles.append(part_output)
        if multi_group:
            subprocess.run(
                ["llvm-profdata", "merge", "--output", str(output), *(str(p) for p in part_profiles)],
                check=True,
            )
    with log.open() as records:
        shutil.copyfileobj(records, sys.stdout)
    validate_workloads(log, workloads)
