"""Per-boot runtime directories and packet captures across rounds and repeat passes (#903).

A lane that runs alternating rounds boots Helios once per round for the same
units. Without round-scoped runtime directories, round 2 writes its `net.pcap`
(and QEMU / debug-serial logs) on top of round 1's. These tests cover both the
runner's plan and the real `linux-gap-bench.py` -> `workload-bench.sh` handoff.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from helios_bench.manifest import load_manifest
from helios_bench.report import Side
from helios_bench.runner import (
    RECONFIRM_OUT,
    RETAKE_OUT,
    RETRY_OUT,
    RunOptions,
    plan,
    retake_plan,
)
from helios_bench.wasi_apps import gap_bench
from helios_bench.workloads import load_workloads

SIDES = frozenset({Side.HELIOS, Side.LINUX_NATIVE, Side.LINUX_WASMTIME})

# Minimal stand-in for `helios` (the inspector binary): parses `--runtime-dir`
# and `--net-pcap`, writes a distinct marker into each, and emits a valid JSONL
# run/summary pair so `workload-bench.sh` succeeds end-to-end without booting QEMU.
FAKE_INSPECTOR = """#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

argv = sys.argv[1:]
runtime_dir = Path(argv[argv.index("--runtime-dir") + 1])
pcap = Path(argv[argv.index("--net-pcap") + 1])
marker = os.environ["HELIOS_TEST_BOOT_MARKER"]
runtime_dir.mkdir(parents=True, exist_ok=True)
(runtime_dir / "debug-serial.log").write_text(f"serial:{marker}\\n", encoding="utf-8")
(runtime_dir / "kernel.uefi.img").write_bytes(b"uefi-image")
(runtime_dir / "data.img").write_bytes(b"scratch-disk")
(runtime_dir / "edk2-x86_64-vars.fd").write_bytes(b"firmware-vars")
pcap.write_text(f"pcap:{marker}\\n", encoding="utf-8")
print(json.dumps({"type": "run", "schema_version": 1}))
print(
    json.dumps(
        {
            "type": "summary",
            "workload": "tcp-throughput",
            "class": "net",
            "headline": True,
            "runner": "program",
            "median_elapsed_ms": 1.0,
            "iterations": 1,
            "elapsed_ms": [1.0],
            "validation": {"ok": True},
        }
    )
)
"""


def write_fake_inspector(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(FAKE_INSPECTOR, encoding="utf-8")
    path.chmod(0o755)
    return path


def hvf_options(tmp_path: Path, **overrides) -> RunOptions:
    return RunOptions(
        lane=load_manifest().lane("aarch64-hvf"),
        out_dir=tmp_path / "out",
        advisory=True,
        **{"sides": SIDES, **overrides},
    )


def test_rounds_scope_runtime_dir_per_round(tmp_path: Path, monkeypatch) -> None:
    runtime = tmp_path / "runtime"
    monkeypatch.setenv("HELIOS_WORKLOAD_BENCH_RUNTIME_DIR", str(runtime))
    commands = plan(hvf_options(tmp_path, rounds=4), load_manifest(), load_workloads()["workloads"])
    helios = [command for command in commands if command.side == "helios"]
    linux = [command for command in commands if command.side == "linux"]

    assert [(command.round, command.env["HELIOS_WORKLOAD_BENCH_RUNTIME_DIR"]) for command in helios] == [
        (number, str(runtime / f"round-{number}")) for number in (1, 2, 3, 4)
    ]
    assert all("HELIOS_WORKLOAD_BENCH_RUNTIME_DIR" not in command.env for command in linux)


def test_unset_or_empty_runtime_dir_is_not_synthesized(tmp_path: Path, monkeypatch) -> None:
    for value in (None, ""):
        if value is None:
            monkeypatch.delenv("HELIOS_WORKLOAD_BENCH_RUNTIME_DIR", raising=False)
        else:
            monkeypatch.setenv("HELIOS_WORKLOAD_BENCH_RUNTIME_DIR", value)
        commands = plan(hvf_options(tmp_path, rounds=2), load_manifest(), load_workloads()["workloads"])
        assert all("HELIOS_WORKLOAD_BENCH_RUNTIME_DIR" not in command.env for command in commands)


def test_single_pass_retake_reconfirm_and_retry_each_get_their_own_runtime_dir(
    tmp_path: Path, monkeypatch
) -> None:
    runtime = tmp_path / "runtime"
    monkeypatch.setenv("HELIOS_WORKLOAD_BENCH_RUNTIME_DIR", str(runtime))
    options = RunOptions(
        lane=load_manifest().lane("x86-64-kvm"),
        out_dir=tmp_path / "out",
        advisory=True,
        sides=SIDES,
    )
    workloads = load_workloads()["workloads"]
    (first_pass,) = [
        command for command in plan(options, load_manifest(), workloads) if command.side == "helios"
    ]
    assert first_pass.env["HELIOS_WORKLOAD_BENCH_RUNTIME_DIR"] == str(runtime)

    retake_cmd = retake_plan(options, 5, ["tcp-throughput"], RETAKE_OUT, "dispersed", {})
    reconfirm_cmd = retake_plan(options, 5, ["tcp-throughput"], RECONFIRM_OUT, "regressed", {})
    assert retake_cmd.env["HELIOS_WORKLOAD_BENCH_RUNTIME_DIR"] == str(runtime / RETAKE_OUT)
    assert reconfirm_cmd.env["HELIOS_WORKLOAD_BENCH_RUNTIME_DIR"] == str(runtime / RECONFIRM_OUT)

    retry_options = replace(
        options,
        out_dir=options.out_dir / RETRY_OUT,
        sides=frozenset({Side.HELIOS}),
        runtime_subdir=options.runtime_subdir / RETRY_OUT,
    )
    (retry_pass,) = [
        command for command in plan(retry_options, load_manifest(), workloads) if command.side == "helios"
    ]
    retry_retake = retake_plan(retry_options, 5, ["tcp-throughput"], RETAKE_OUT, "dispersed", {})
    retry_reconfirm = retake_plan(retry_options, 5, ["tcp-throughput"], RECONFIRM_OUT, "regressed", {})
    assert retry_pass.env["HELIOS_WORKLOAD_BENCH_RUNTIME_DIR"] == str(runtime / RETRY_OUT)
    assert retry_retake.env["HELIOS_WORKLOAD_BENCH_RUNTIME_DIR"] == str(runtime / RETRY_OUT / RETAKE_OUT)
    assert retry_reconfirm.env["HELIOS_WORKLOAD_BENCH_RUNTIME_DIR"] == str(
        runtime / RETRY_OUT / RECONFIRM_OUT
    )


def test_two_rounds_of_one_unit_keep_separate_pcaps_through_workload_bench(
    tmp_path: Path, monkeypatch
) -> None:
    """Two alternating rounds of one unit (plus round 1's profile boot) keep
    distinct runtime directories and `net.pcap` captures through the real
    `linux-gap-bench.py` -> `workload-bench.sh` path (#903)."""
    runtime = tmp_path / "runtime"
    inspector = write_fake_inspector(tmp_path / "bin" / "helios")
    manifest = load_manifest()
    workloads = [w for w in load_workloads()["workloads"] if w["name"] == "tcp-throughput"]
    driver = gap_bench()

    monkeypatch.setenv("HELIOS_WORKLOAD_BENCH_RUNTIME_DIR", str(runtime))
    monkeypatch.setenv("HELIOS_WORKLOAD_BENCH_NET_PCAP", "1")
    monkeypatch.setenv("HELIOS_INSPECTOR_BIN", str(inspector))
    monkeypatch.setenv("HELIOS_BENCH_INSTRUCTION_PROFILE", "0")

    options = hvf_options(tmp_path, rounds=2, workload_names=["tcp-throughput"])
    helios_commands = [command for command in plan(options, manifest, workloads) if command.side == "helios"]
    assert [command.round for command in helios_commands] == [1, 2]

    manifest_path = driver.repo_root() / "tools/wasi-apps/workloads.json"
    for command in helios_commands:
        assert command.round is not None
        out_dir = tmp_path / "out" / f"round-{command.round}" / "helios"
        out_dir.mkdir(parents=True, exist_ok=True)
        image = driver.HeliosImage(name="helios", workspace_root=driver.repo_root(), out_dir=out_dir)
        timed_log = image.log("net")

        with monkeypatch.context() as round_env:
            for key, value in command.env.items():
                round_env.setenv(key, value)
            round_env.setenv("HELIOS_TEST_BOOT_MARKER", f"round-{command.round}-timed")
            driver.run_helios_once(
                image=image,
                manifest=manifest_path,
                log=timed_log,
                iterations=1,
                classes=["net"],
                names=["tcp-throughput"],
                arch="aarch64",
                accel="hvf",
                host_http_url=None,
                host_tcp_host=None,
                host_tcp_port=None,
                host_tcp_upload_port=None,
                host_tcp_echo_port=None,
                timeout_seconds=30,
                keep_going=True,
                paired=False,
            )
            if command.round == 1:
                profile_log = out_dir / driver.PROFILE_BOOT_DIR / timed_log.name
                profile_log.parent.mkdir(parents=True, exist_ok=True)
                round_env.setenv("HELIOS_TEST_BOOT_MARKER", "round-1-profile")
                driver.run_helios_once(
                    image=image,
                    manifest=manifest_path,
                    log=profile_log,
                    iterations=1,
                    classes=["net"],
                    names=["tcp-throughput"],
                    arch="aarch64",
                    accel="hvf",
                    host_http_url=None,
                    host_tcp_host=None,
                    host_tcp_port=None,
                    host_tcp_upload_port=None,
                    host_tcp_echo_port=None,
                    timeout_seconds=30,
                    keep_going=True,
                    paired=False,
                    profile_for=timed_log,
                )

    round_1_dir = runtime / "round-1" / "helios" / "helios-net"
    round_1_profile_dir = runtime / "round-1" / "helios" / "profile-boot" / "helios-net"
    round_2_dir = runtime / "round-2" / "helios" / "helios-net"

    assert (round_1_dir / "net.pcap").read_text(encoding="utf-8") == "pcap:round-1-timed\n"
    assert (round_1_dir / "debug-serial.log").read_text(encoding="utf-8") == "serial:round-1-timed\n"
    assert (round_1_profile_dir / "net.pcap").read_text(encoding="utf-8") == "pcap:round-1-profile\n"
    assert (round_2_dir / "net.pcap").read_text(encoding="utf-8") == "pcap:round-2-timed\n"
    assert (round_2_dir / "debug-serial.log").read_text(encoding="utf-8") == "serial:round-2-timed\n"
    # No doubled unit directory (`helios-net/helios-net`).
    assert not (round_1_dir / "helios-net").exists()
    assert not (round_2_dir / "helios-net").exists()


def test_paired_images_keep_separate_pcaps_without_doubled_unit_dir(tmp_path: Path, monkeypatch) -> None:
    runtime = tmp_path / "runtime"
    driver = gap_bench()
    manifest_path = driver.repo_root() / "tools/wasi-apps/workloads.json"
    candidate_root = tmp_path / "candidate"
    baseline_root = tmp_path / "baseline"
    write_fake_inspector(candidate_root / "target/release/helios")
    write_fake_inspector(baseline_root / "target/release/helios")

    monkeypatch.setenv("HELIOS_WORKLOAD_BENCH_RUNTIME_DIR", str(runtime))
    monkeypatch.setenv("HELIOS_WORKLOAD_BENCH_NET_PCAP", "1")
    monkeypatch.setenv("HELIOS_BENCH_INSTRUCTION_PROFILE", "0")

    for name, root in (("helios", candidate_root), ("helios-baseline", baseline_root)):
        out_dir = tmp_path / "out" / name
        out_dir.mkdir(parents=True, exist_ok=True)
        image = driver.HeliosImage(name=name, workspace_root=root, out_dir=out_dir)
        monkeypatch.setenv("HELIOS_TEST_BOOT_MARKER", name)
        driver.run_helios_once(
            image=image,
            manifest=manifest_path,
            log=image.log("tcp-throughput"),
            iterations=1,
            classes=["net"],
            names=["tcp-throughput"],
            arch="x86-64",
            accel="kvm",
            host_http_url=None,
            host_tcp_host=None,
            host_tcp_port=None,
            host_tcp_upload_port=None,
            host_tcp_echo_port=None,
            timeout_seconds=30,
            keep_going=True,
            paired=True,
        )

    assert (runtime / "helios" / "helios-tcp-throughput" / "net.pcap").read_text(
        encoding="utf-8"
    ) == "pcap:helios\n"
    assert (runtime / "helios-baseline" / "helios-tcp-throughput" / "net.pcap").read_text(
        encoding="utf-8"
    ) == "pcap:helios-baseline\n"
    assert not (runtime / "helios" / "helios-tcp-throughput" / "helios-tcp-throughput").exists()
    for name in ("helios", "helios-baseline"):
        boot_dir = runtime / name / "helios-tcp-throughput"
        assert (boot_dir / "debug-serial.log").exists()
        assert (boot_dir / "net.pcap").exists()
        assert not (boot_dir / "kernel.uefi.img").exists()
        assert not (boot_dir / "data.img").exists()
        assert not (boot_dir / "edk2-x86_64-vars.fd").exists()


def test_prune_runtime_dir_images_removes_images_and_preserves_logs(tmp_path: Path) -> None:
    driver = gap_bench()
    boot_dir = tmp_path / "helios-cpython-startup"
    boot_dir.mkdir()
    for keep in ("debug-serial.log", "qemu.log", "net.pcap"):
        (boot_dir / keep).write_text("keep", encoding="utf-8")
    for drop in ("kernel.uefi.img", "data.img", "hibernate.img", "edk2-x86_64-vars.fd", "disk.qcow2"):
        (boot_dir / drop).write_bytes(b"drop")

    driver.prune_runtime_dir_images(boot_dir)

    assert sorted(p.name for p in boot_dir.iterdir()) == ["debug-serial.log", "net.pcap", "qemu.log"]
