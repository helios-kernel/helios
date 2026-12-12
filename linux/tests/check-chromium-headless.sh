#!/usr/bin/env bash
# End-to-end headless Chromium smoke check on Helios x86-64 KVM (`--kernel-feature linux`):
# 1. Stages a self-contained Chromium rootfs disk image (EROFS or btrfs) via
#    `linux/tests/stage-chromium-rootfs.sh` (unless `--rootfs-image` is given).
# 2. Starts a local Python HTTP server serving an HTML page with JS DOM
#    mutation and a WebAssembly module.
# 3. Boots Helios x86-64 with `--kernel-feature linux` and the rootfs attached
#    as a read-only virtio-blk disk (`serial=chromium`).
# 4. Mounts the disk inside the guest, launches a `LinuxContainer` with an
#    ephemeral overlay over `/run/chromium`, and runs
#    `/usr/local/bin/chromium-smoke.sh http://10.0.2.2:<port>/test.html`.
# 5. Verifies both JS and WebAssembly DOM markers and clean teardown.
#
# Usage:
#   check-chromium-headless.sh [options]
#
# Options:
#   --chrome <path>          Explicit Chrome/Chromium binary (passed to staging)
#   --format <erofs|btrfs>   Disk image format (default: erofs if mkfs.erofs exists, else btrfs)
#   --rootfs-image <path>    Reuse an existing staged disk image
#   --inspector <path>       Path to `helios` inspector binary
#   --runtime-dir <dir>      Runtime directory for VM artifacts and logs
#   --keep-runtime-dir       Retain runtime directory after completion
#   --memory <size>          VM memory size (default: 4G)
#   --smp <count>            VM vCPU count (default: 4)
#   --accel <kvm|tcg>        Hypervisor accelerator (default: kvm)
#   --prebuilt-dir <dir>     Prebuilt `--prebuilt image` directory
#   --no-verify-host         Skip host chroot pre-verification during staging
#   -h, --help               Show this help message
set -euo pipefail
cd "$(dirname "$0")/../.."

usage() {
    sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
}

chrome_arg=""
format=""
rootfs_image=""
inspector_bin="${HELIOS_INSPECTOR_BIN:-}"
runtime_dir=""
keep_runtime=0
vm_memory="${HELIOS_VM_MEMORY:-4G}"
vm_smp="${HELIOS_VM_SMP:-4}"
vm_accel="${HELIOS_VM_ACCEL:-kvm}"
prebuilt_dir=""
verify_host=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --chrome)
            chrome_arg="${2:?--chrome requires a path}"
            shift 2
            ;;
        --format)
            format="${2:?--format requires erofs or btrfs}"
            shift 2
            ;;
        --rootfs-image)
            rootfs_image="${2:?--rootfs-image requires a path}"
            shift 2
            ;;
        --inspector)
            inspector_bin="${2:?--inspector requires a path}"
            shift 2
            ;;
        --runtime-dir)
            runtime_dir="${2:?--runtime-dir requires a directory}"
            shift 2
            ;;
        --keep-runtime-dir)
            keep_runtime=1
            shift
            ;;
        --memory)
            vm_memory="${2:?--memory requires a size}"
            shift 2
            ;;
        --smp)
            vm_smp="${2:?--smp requires a count}"
            shift 2
            ;;
        --accel)
            vm_accel="${2:?--accel requires kvm or tcg}"
            shift 2
            ;;
        --prebuilt-dir)
            prebuilt_dir="${2:?--prebuilt-dir requires a directory}"
            shift 2
            ;;
        --no-verify-host)
            verify_host=0
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "check-chromium-headless: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -z "$format" ]]; then
    if command -v mkfs.erofs >/dev/null 2>&1; then
        format="erofs"
    else
        format="btrfs"
    fi
fi

case "$format" in
    erofs) mount_source="disk:chromium" ;;
    btrfs) mount_source="btrfs:chromium" ;;
    *)
        echo "check-chromium-headless: unsupported --format '$format' (expected erofs or btrfs)" >&2
        exit 2
        ;;
esac

if [[ -z "$inspector_bin" ]]; then
    if [[ -x ./target/release/helios ]]; then
        inspector_bin="./target/release/helios"
    elif [[ -x ./target/debug/helios ]]; then
        inspector_bin="./target/debug/helios"
    else
        echo "check-chromium-headless: helios inspector binary not found; build with 'cargo build --release -p helios-inspector' or pass --inspector" >&2
        exit 1
    fi
fi

created_runtime=0
if [[ -z "$runtime_dir" ]]; then
    runtime_dir="$(mktemp -d)"
    created_runtime=1
else
    mkdir -p "$runtime_dir"
fi

srv_pid=""
cleanup() {
    if [[ -n "$srv_pid" ]]; then
        kill "$srv_pid" 2>/dev/null || true
        wait "$srv_pid" 2>/dev/null || true
    fi
    if [[ "$created_runtime" -eq 1 && "$keep_runtime" -eq 0 ]]; then
        rm -rf "$runtime_dir"
    fi
}
trap cleanup EXIT

if [[ -z "$rootfs_image" ]]; then
    rootfs_image="$runtime_dir/chromium.$format"
    stage_args=(--format "$format")
    if [[ -n "$chrome_arg" ]]; then
        stage_args+=(--chrome "$chrome_arg")
    fi
    if [[ "$verify_host" -eq 0 ]]; then
        stage_args+=(--no-verify)
    fi
    bash linux/tests/stage-chromium-rootfs.sh "${stage_args[@]}" "$rootfs_image"
elif [[ ! -f "$rootfs_image" ]]; then
    echo "check-chromium-headless: rootfs image not found: $rootfs_image" >&2
    exit 1
fi

mkdir -p "$runtime_dir/www"
cat > "$runtime_dir/www/test.html" <<'HTML'
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Helios Chromium Smoke</title></head>
<body>
<div id="js-result">pending</div>
<div id="wasm-result">pending</div>
<script>
document.getElementById("js-result").textContent =
  "js-ok:" + [1, 2, 3, 4].map(function (x) { return x * x; }).join(",");

// Minimal WebAssembly binary module exporting add(i32, i32) -> i32.
var wasmBytes = new Uint8Array([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b
]);
var mod = new WebAssembly.Module(wasmBytes);
var inst = new WebAssembly.Instance(mod);
document.getElementById("wasm-result").textContent =
  "wasm-ok:" + inst.exports.add(19, 23);
</script>
</body>
</html>
HTML

python3 -c '
import http.server, sys
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=sys.argv[1], **kwargs)
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()
    def log_message(self, *args):
        pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(sys.argv[2], "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
' "$runtime_dir/www" "$runtime_dir/http-port" </dev/null >/dev/null 2>&1 &
srv_pid=$!

for _ in $(seq 1 50); do
    [[ -s "$runtime_dir/http-port" ]] && break
    sleep 0.1
done
if [[ ! -s "$runtime_dir/http-port" ]]; then
    echo "check-chromium-headless: local HTTP server failed to start" >&2
    exit 1
fi
http_port="$(cat "$runtime_dir/http-port")"
target_url="http://10.0.2.2:${http_port}/test.html"

vm_args=(
    vm
    --arch x86-64
    --release
    --memory "$vm_memory"
    --smp "$vm_smp"
    --accel "$vm_accel"
    --kernel-feature linux
    --runtime-dir "$runtime_dir"
    --keep-runtime-dir
    --disk "$rootfs_image,serial=chromium,readonly"
    --boot-program inspector-host
    --boot-program inspector-tls
    --boot-program inspector-worker
    --no-compiler-plugin
)
if [[ -n "$prebuilt_dir" ]]; then
    vm_args+=(--prebuilt image --prebuilt-dir "$prebuilt_dir")
fi

nu_script=$(cat <<NU
mount ${mount_source} /run/chromium --ro
let ctr = (container create --rootfs /run/chromium --hostname chromium-smoke --grants ["net:all" "tty:all" "process:all" "link:all"])
let run = (container spawn \$ctr /usr/local/bin/chromium-smoke.sh "${target_url}" | complete)
container rm \$ctr
let remaining = (container ls | where hostname == "chromium-smoke" | length)
if \$remaining != 0 {
  error make { msg: \$"container leak: (\$remaining) chromium-smoke container(s) remained" }
}
if \$run.exit_code != 0 {
  error make { msg: \$"chromium-smoke exited with (\$run.exit_code): (\$run.stderr)" }
}
\$run.stdout
NU
)

echo "check-chromium-headless: booting Helios x86-64 ($vm_accel, $vm_memory, $format) for $target_url"
set -o pipefail
if command -v timeout >/dev/null 2>&1; then
    timeout -k 10 900 "$inspector_bin" "${vm_args[@]}" nu -c "$nu_script" \
        > "$runtime_dir/dom.html" 2> "$runtime_dir/inspector.log"
else
    "$inspector_bin" "${vm_args[@]}" nu -c "$nu_script" \
        > "$runtime_dir/dom.html" 2> "$runtime_dir/inspector.log"
fi

if [[ -f "$runtime_dir/debug-serial.log" ]] && grep -Fq 'Kernel panic' "$runtime_dir/debug-serial.log"; then
    echo "check-chromium-headless: kernel panic detected in debug-serial.log" >&2
    cat "$runtime_dir/debug-serial.log" >&2
    exit 1
fi

if ! grep -Fq 'js-ok:1,4,9,16' "$runtime_dir/dom.html" || ! grep -Fq 'wasm-ok:42' "$runtime_dir/dom.html"; then
    echo "check-chromium-headless: expected JS/Wasm DOM markers not found in dumped DOM" >&2
    cat "$runtime_dir/dom.html" >&2
    cat "$runtime_dir/inspector.log" >&2
    exit 1
fi

echo "check-chromium-headless: passed (js-ok:1,4,9,16 and wasm-ok:42 rendered under Helios $vm_accel)"
