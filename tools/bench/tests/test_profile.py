import json
import socket
from pathlib import Path
from urllib.request import urlopen

import pytest

from helios_bench import REPO_ROOT
from helios_bench.manifest import load_manifest
from helios_bench.profile import (
    collect_workloads,
    profile_metadata_path,
    read_profile_cpu,
    validate_workloads,
    write_profile_metadata,
)
from helios_bench.wasi_apps import gap_bench
from helios_bench.workloads import load_workloads


def test_profile_serves_network_endpoints_and_validates_all_workloads(tmp_path, monkeypatch):
    import helios_bench.profile as profile_mod

    driver = gap_bench()
    lane = load_manifest().lane("x86-64-kvm").model_copy(update={"net_host": "127.0.0.1"})
    workloads = load_workloads()["workloads"]
    seen_groups: list[tuple[str, list[str]]] = []
    merged: list[list[str]] = []

    def inspect(command, *, cwd, timeout_seconds, stdout):
        def option(name):
            return command[command.index(name) + 1]

        def options(name):
            return [command[i + 1] for i, token in enumerate(command) if token == name]

        assert cwd == REPO_ROOT
        assert Path(command[0]) == REPO_ROOT / "target/release/helios"
        memory = option("--memory")
        selected = options("--workload")
        seen_groups.append((memory, selected))
        assert int(option("--smp")) == lane.vcpus
        assert option("--rpc-transport") == lane.rpc_transport
        assert timeout_seconds == 60
        with urlopen(option("--host-http-url"), timeout=5) as response:
            assert response.read() == driver.HTTP_PAYLOAD
        host = option("--host-tcp-host")
        for name in ("--host-tcp-port", "--host-tcp-upload-port", "--host-tcp-echo-port"):
            assert int(option(name)) > 0
        with socket.create_connection((host, int(option("--host-tcp-echo-port"))), timeout=5) as stream:
            stream.sendall(b"profile-echo")
            with stream.makefile("rb") as response:
                assert response.read(12) == b"profile-echo"
        for name in selected or [w["name"] for w in workloads]:
            stdout.write(json.dumps({"type": "summary", "workload": name, "validation": {"ok": True}}) + "\n")

    def fake_merge(cmd, *, check):
        assert check is True
        merged.append(cmd)

    monkeypatch.setattr(driver, "run_isolated", inspect)
    monkeypatch.setattr(profile_mod.subprocess, "run", fake_merge)
    collect_workloads(lane, REPO_ROOT, tmp_path / "workloads.profraw", "helios0", "helios-br0", 4, 60)
    assert [memory for memory, _ in seen_groups] == [lane.memory, "1536M"]
    assert seen_groups[1][1] == ["swap-cycle"]
    assert len(merged) == 1
    assert merged[0][:4] == ["llvm-profdata", "merge", "--output", str(tmp_path / "workloads.profraw")]


@pytest.mark.parametrize(
    "record",
    [
        {"type": "failure", "workload": "tcp-throughput", "error": "missing endpoint"},
        {"type": "summary", "workload": "tcp-throughput", "validation": {"ok": False}},
    ],
)
def test_profile_rejects_failed_workloads_even_with_successful_process_exit(tmp_path, record):
    log = tmp_path / "workloads.jsonl"
    log.write_text(json.dumps(record) + "\n")
    with pytest.raises(SystemExit, match="failed"):
        validate_workloads(log, [{"name": "tcp-throughput"}])


def test_profile_rejects_missing_network_summary(tmp_path):
    log = tmp_path / "workloads.jsonl"
    log.write_text(
        json.dumps({"type": "summary", "workload": "hostcall-loop", "validation": {"ok": True}}) + "\n"
    )
    with pytest.raises(SystemExit, match="tcp-throughput"):
        validate_workloads(log, [{"name": "hostcall-loop"}, {"name": "tcp-throughput"}])


def test_profile_metadata_roundtrip_and_missing_sidecar(tmp_path):
    profile = tmp_path / "helios-kernel.profdata"
    assert read_profile_cpu(None) is None
    assert read_profile_cpu(profile) is None

    meta = write_profile_metadata(profile, cpu="AMD EPYC 7763 64-Core Processor")
    assert meta == profile_metadata_path(profile)
    assert meta.name == "helios-kernel.profdata.meta.json"
    assert read_profile_cpu(profile) == "AMD EPYC 7763 64-Core Processor"
