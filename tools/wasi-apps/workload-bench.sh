#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${repo_root}"

cargo_bin="${CARGO:-cargo}"
arch="${HELIOS_WORKLOAD_BENCH_ARCH:-aarch64}"
target_label="${HELIOS_WORKLOAD_BENCH_TARGET_LABEL:-${arch}-hvf}"
iterations="${HELIOS_WORKLOAD_BENCH_ITERATIONS:-5}"
inspector="${HELIOS_INSPECTOR_BIN:-target/release/helios}"
manifest="${HELIOS_WORKLOAD_BENCH_MANIFEST:-tools/wasi-apps/workloads.json}"

if [[ ! "${iterations}" =~ ^[0-9]+$ ]] || (( iterations == 0 )); then
    printf 'HELIOS_WORKLOAD_BENCH_ITERATIONS must be a non-zero integer\n' >&2
    exit 1
fi

# Two modes exist so that whatever times the boots does not also time a
# cold cargo cache: `BUILD_ONLY` produces the guest image and the
# inspector and stops, and `NO_BUILD` runs the workloads against what a
# previous `BUILD_ONLY` left in the same target directory.
build_only="${HELIOS_WORKLOAD_BENCH_BUILD_ONLY:-}"
no_build="${HELIOS_WORKLOAD_BENCH_NO_BUILD:-}"
if [[ -n "${build_only}" && -n "${no_build}" ]]; then
    printf 'HELIOS_WORKLOAD_BENCH_BUILD_ONLY and _NO_BUILD contradict each other\n' >&2
    exit 1
fi

# The inspector and helios-cli an image is built and booted by are the
# ones the image's own checkout compiles. `HELIOS_WORKSPACE_ROOT` names
# the checkout a guest image is selected from, and for a paired run's
# baseline that is the baseline worktree, not this one: the inspector and
# the guest speak helios-inspector-protocol, and a record changed between
# the two refs is unanswerable by the other side's tooling (#356 — run
# 34551261487's baseline readiness probe failed DeserializeUnexpectedEnd
# under the candidate's inspector). For an unpaired build the two are the
# same directory.
build_root="${HELIOS_WORKSPACE_ROOT:-${repo_root}}"
if [[ -z "${no_build}" ]]; then
    (cd "${build_root}" && "${cargo_bin}" build --release -p helios-inspector -p helios-cli)
elif [[ ! -x "${inspector}" ]]; then
    printf '%s does not exist; run this script with HELIOS_WORKLOAD_BENCH_BUILD_ONLY=1 first\n' \
        "${inspector}" >&2
    exit 1
fi

mkdir -p target/perf-baselines
short_sha="$(git rev-parse --short HEAD)"
log="${HELIOS_WORKLOAD_BENCH_LOG:-target/perf-baselines/${target_label}-wasi-workloads-${short_sha}.jsonl}"

command=(
    "${inspector}"
    vm
    --arch
    "${arch}"
    --release
)

# The profile-guided build of docs/pgo.md. It reads a merged `.profdata`
# and is otherwise the release build, so it composes with `--release`
# above and lands in a target directory of its own — which is what lets a
# paired run time a PGO image against a plain one out of one checkout.
if [[ -n "${HELIOS_WORKLOAD_BENCH_PROFILE_USE:-}" ]]; then
    command+=(--profile-use "${HELIOS_WORKLOAD_BENCH_PROFILE_USE}")
fi

# The plain control of a PGO measurement (docs/pgo.md, #322): the release
# kernel built without the fetched profile, on the one target whose
# release builds otherwise read it.
if [[ -n "${HELIOS_WORKLOAD_BENCH_WITHOUT_KERNEL_PROFILE:-}" ]]; then
    command+=(--without-kernel-profile)
fi

# The build depends on the architecture and the profile and on nothing
# else, so it is issued before the boot's own flags are gathered: a
# machine description this host cannot satisfy must not stop the compile
# that a later boot on a prepared host will reuse.
if [[ -n "${build_only}" ]]; then
    printf 'building the Helios guest and the inspector\n' >&2
    exec "${command[@]}" build
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_VM_MEMORY:-}" ]]; then
    command+=(--memory "${HELIOS_WORKLOAD_BENCH_VM_MEMORY}")
fi

# How the host backs guest RAM. The Fedora baseline's is preallocated
# (`guest_ram_backend` in fedora_qemu_baseline.py), so a comparison boots
# Helios with `prealloc` too: otherwise only Helios pays a host page
# fault on the first touch of every page (#491).
if [[ -n "${HELIOS_WORKLOAD_BENCH_GUEST_RAM:-}" ]]; then
    command+=(--guest-ram "${HELIOS_WORKLOAD_BENCH_GUEST_RAM}")
fi

# The inspector requires the profile's native accelerator when nobody
# names one, so a host that means to measure the emulator has to say so.
# Naming it here also puts the accelerator in the run record every
# summary is read back from.
if [[ -n "${HELIOS_WORKLOAD_BENCH_ACCEL:-}" ]]; then
    command+=(--accel "${HELIOS_WORKLOAD_BENCH_ACCEL}")
fi

# Which transport carries the inspector RPC that every workload is timed
# around. The inspector's default is the debug serial line, which on
# x86-64 is QEMU's 16550: one I/O-port exit per byte each way, and 10–20
# ms of round trip inside every `elapsed_ms` (#413). A lane that can
# provide vhost-vsock names `vsock` here and the inspector refuses rather
# than falling back when the host cannot, so a number's transport is
# never a guess.
if [[ -n "${HELIOS_WORKLOAD_BENCH_RPC_TRANSPORT:-}" ]]; then
    command+=(--rpc-transport "${HELIOS_WORKLOAD_BENCH_RPC_TRANSPORT}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_VM_SMP:-}" ]]; then
    command+=(--smp "${HELIOS_WORKLOAD_BENCH_VM_SMP}")
fi

# A benchmark that never boots leaves nothing behind to say why. Keeping
# the runtime directory puts the guest console, QEMU's own stderr and the
# inspector's log on disk, which is the only place a CI lane can collect
# a bring-up failure from.
#
# One subdirectory per invocation, named after this invocation's log: a
# benchmark run boots one guest per workload class through this script,
# and they cannot share a directory. The boot image and the debug socket
# live at fixed names inside it, so the next guest's QEMU fails to take
# the write lock on `kernel.uefi.img` while the previous one still holds
# it, and two guests would otherwise bind one `debug.sock`.
if [[ -n "${HELIOS_WORKLOAD_BENCH_RUNTIME_DIR:-}" ]]; then
    runtime_dir="${HELIOS_WORKLOAD_BENCH_RUNTIME_DIR}/$(basename "${log%.jsonl}")"
    mkdir -p "${runtime_dir}"
    command+=(--runtime-dir "${runtime_dir}" --keep-runtime-dir)
    # Keep bring-up logs and packet captures for CI upload while dropping
    # per-boot disk and firmware images (`kernel.uefi.img`, `data.img`,
    # `edk2-*-vars.fd`) once the guest exits so multi-boot suites do not
    # exhaust the runner's disk.
    prune_runtime_dir_images() {
        rm -f "${runtime_dir}"/*.img "${runtime_dir}"/*.fd "${runtime_dir}"/*.qcow2 "${runtime_dir}"/*.iso
    }
    trap prune_runtime_dir_images EXIT
    # A network workload that fails leaves an exit status and nothing
    # about the wire. The capture sits between the virtio-net device and
    # the host backend, so it records what the guest driver actually
    # sent and received; it lives in the runtime directory because that
    # is already one per boot, and a shared path would let the second
    # workload class overwrite the first's capture.
    if [[ -n "${HELIOS_WORKLOAD_BENCH_NET_PCAP:-}" ]]; then
        command+=(--net-pcap "${runtime_dir}/net.pcap")
    fi
fi

# Host packet path for the guest's virtio-net device. Only a multi-queue
# backend can exercise the driver's multiqueue and offload paths; see
# docs/networking.md.
if [[ -n "${HELIOS_WORKLOAD_BENCH_NET_BACKEND:-}" ]]; then
    command+=(--net-backend "${HELIOS_WORKLOAD_BENCH_NET_BACKEND}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_NET_QUEUES:-}" ]]; then
    command+=(--net-queues "${HELIOS_WORKLOAD_BENCH_NET_QUEUES}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_NET_IFNAME:-}" ]]; then
    command+=(--net-ifname "${HELIOS_WORKLOAD_BENCH_NET_IFNAME}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_NET_BRIDGE:-}" ]]; then
    command+=(--net-bridge "${HELIOS_WORKLOAD_BENCH_NET_BRIDGE}")
fi

if [[ -n "${no_build}" ]]; then
    command+=(--no-build)
fi

command+=(
    workload-bench
    --manifest
    "${manifest}"
    --iterations
    "${iterations}"
)

if [[ -n "${HELIOS_WORKLOAD_BENCH_CLASSES:-}" ]]; then
    IFS=',' read -r -a classes <<<"${HELIOS_WORKLOAD_BENCH_CLASSES}"
    for class in "${classes[@]}"; do
        command+=(--class "${class}")
    done
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_WORKLOADS:-}" ]]; then
    IFS=',' read -r -a workloads <<<"${HELIOS_WORKLOAD_BENCH_WORKLOADS}"
    for workload in "${workloads[@]}"; do
        command+=(--workload "${workload}")
    done
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_HOST_HTTP_URL:-}" ]]; then
    command+=(--host-http-url "${HELIOS_WORKLOAD_BENCH_HOST_HTTP_URL}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_HOST_TCP_HOST:-}" ]]; then
    command+=(--host-tcp-host "${HELIOS_WORKLOAD_BENCH_HOST_TCP_HOST}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_HOST_TCP_PORT:-}" ]]; then
    command+=(--host-tcp-port "${HELIOS_WORKLOAD_BENCH_HOST_TCP_PORT}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_HOST_TCP_UPLOAD_PORT:-}" ]]; then
    command+=(--host-tcp-upload-port "${HELIOS_WORKLOAD_BENCH_HOST_TCP_UPLOAD_PORT}")
fi

# A workload runs inside the guest and is reported by an RPC that never
# answers if the guest stops making progress, so the runner fails an
# iteration that overruns rather than holding the lane. The inspector's
# own default applies unless a slower surface asks for more.
if [[ -n "${HELIOS_WORKLOAD_BENCH_WORKLOAD_TIMEOUT_SECONDS:-}" ]]; then
    command+=(--workload-timeout-seconds "${HELIOS_WORKLOAD_BENCH_WORKLOAD_TIMEOUT_SECONDS}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_HOST_TCP_ECHO_PORT:-}" ]]; then
    command+=(--host-tcp-echo-port "${HELIOS_WORKLOAD_BENCH_HOST_TCP_ECHO_PORT}")
fi
if [[ "${HELIOS_WORKLOAD_BENCH_KEEP_GOING:-0}" == "1" ]]; then
    command+=(--keep-going)
fi

# Diagnosis: the guest's network counters on stderr before each workload's
# first iteration and after its last, outside every measured interval.
if [[ "${HELIOS_WORKLOAD_BENCH_NETWORK_COUNTERS:-0}" == "1" ]]; then
    command+=(--network-counters)
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_PROFILE_OUTPUT:-}" ]]; then
    command+=(--profile-output "${HELIOS_WORKLOAD_BENCH_PROFILE_OUTPUT}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_KERNEL_PROFILE_OUTPUT:-}" ]]; then
    command+=(--kernel-profile-output "${HELIOS_WORKLOAD_BENCH_KERNEL_PROFILE_OUTPUT}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_INSTRUCTION_PROFILE_OUTPUT:-}" ]]; then
    command+=(--instruction-profile-output "${HELIOS_WORKLOAD_BENCH_INSTRUCTION_PROFILE_OUTPUT}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_USER_PROFILE_OUTPUT:-}" ]]; then
    command+=(--user-profile-output "${HELIOS_WORKLOAD_BENCH_USER_PROFILE_OUTPUT}")
fi

if [[ -n "${HELIOS_WORKLOAD_BENCH_PERF_METRICS_OUTPUT:-}" ]]; then
    command+=(--perf-metrics-output "${HELIOS_WORKLOAD_BENCH_PERF_METRICS_OUTPUT}")
fi

printf 'writing WASI workload benchmark JSONL to %s\n' "${log}" >&2
"${command[@]}" | tee "${log}"
