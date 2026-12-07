#!/usr/bin/env bash
#
# Build helios's WASI side tooling.
#
# - Downloads the official (unofficial-but-canonical) CPython WASI build
#   from `brettcannon/cpython-wasi-build`, compiles the stdlib to
#   bytecode with the interpreter itself, and stashes the preview1 core
#   module + stdlib under `$out_dir/../python3-root`.
# - Builds our Rust `curl-wasi`, the TCP throughput tools, and the
#   benchmark-suite workload programs from source.
# - Stages standard Wasmer WASIX shell/coreutils artifacts, derives the
#   WASI-loadable `coreutils-wasi.wasm` for the Linux + Wasmtime bench
#   side, and builds QuickJS with wasm SIMD enabled for the boot
#   filesystem.
# - Writes the recorded branch hints back into every artifact a profile
#   exists for, so a rebuilt artifact keeps the hints the compiler plugin
#   reads (docs/pgo.md section (b)).
#
# Network-gated: the CPython download needs internet; pass a pre-staged
# zip via `CPYTHON_WASI_ZIP=<path>` to skip the download step, and a
# wasmtime CLI via `WASMTIME_BIN=<path>` to skip fetching the pinned
# release's binary that compiles the stdlib. Wasmer
# artifacts may be supplied as raw modules (`*_WASM=<path>`) or WEBc images
# (`*_WEBC=<path>`); otherwise this script downloads the pinned official WEBc
# images and extracts their wasm atoms. QuickJS may be supplied as a raw SIMD
# module (`QUICKJS_WASM=<path>`) or as a source archive
# (`QUICKJS_SOURCE_ARCHIVE=<path>`); otherwise this script downloads the pinned
# source archive and builds the wasm module locally.

set -euo pipefail

# Every download this script makes goes through here.
#
# A staged artifact is fetched once per cache miss and every lane that
# misses runs this script, so a bare `curl` makes one reset TCP
# connection cost a whole lane: `check-aarch64` of run 34204734734 died
# in 38 seconds on `curl: (35) Recv failure` while fetching CPython
# (#282). Retrying costs seconds and changes nothing about what is
# fetched — the URL is pinned and the artifact is validated downstream —
# and a download that genuinely cannot be had still fails the script.
download() {
  local output="$1"
  local url="$2"
  curl -fL --retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 30 \
    -o "$output" "$url"
}

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
artifacts_root="${ARTIFACTS_ROOT:-$repo_root/artifacts}"
out_dir="${1:-$artifacts_root/wasi-tools}"
python_root="$artifacts_root/python3-root"
dash_root="$artifacts_root/wasix/dash"
bash_root="$artifacts_root/wasix/bash"
quickjs_root="$artifacts_root/wasix/quickjs"
coreutils_root="$artifacts_root/wasix/coreutils"

mkdir -p "$out_dir" "$python_root" "$dash_root" "$bash_root" "$quickjs_root" "$coreutils_root"

cpython_version="${CPYTHON_VERSION:-3.14.4}"
wasmtime_version="${WASMTIME_CLI_VERSION:-43.0.1}"
dash_package="${WASIX_DASH_PACKAGE:-sharrattj/dash}"
dash_version="${WASIX_DASH_VERSION:-1.0.19}"
dash_webc_url="${WASIX_DASH_WEBC_URL:-https://cdn.wasmer.io/webcimages/05e14719a38cc0cc84823ecabec48ca2b76f82187a7c4833bee82e5dbcbf4c30.webc}"

bash_package="${WASIX_BASH_PACKAGE:-wasmer/bash}"
bash_version="${WASIX_BASH_VERSION:-1.0.25}"
bash_webc_url="${WASIX_BASH_WEBC_URL:-https://cdn.wasmer.io/webcimages/059606d132e2e6bc1afe3b432ee64dcb1b1b059815c8bb213cf3b24798ef21e1.webc}"

quickjs_package="${QUICKJS_PACKAGE:-quickjs-ng/quickjs}"
quickjs_version_tag="${QUICKJS_VERSION:-v0.14.0}"
quickjs_version="${quickjs_version_tag#v}"
quickjs_source_url="${QUICKJS_SOURCE_URL:-https://github.com/quickjs-ng/quickjs/archive/refs/tags/$quickjs_version_tag.tar.gz}"

coreutils_package="${COREUTILS_PACKAGE:-wasmer/coreutils}"
coreutils_version="${COREUTILS_VERSION:-1.0.19}"
coreutils_webc_url="${COREUTILS_WEBC_URL:-https://cdn.wasmer.io/webcimages/6b2fd4494bd198f60859987608a7633f807a05147e4d8398ec061639d047ce75.webc}"

branch_profiles="${BRANCH_PROFILE_DIR:-$repo_root/tools/wasi-apps/branch-profiles}"

staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT

# Writes the recorded branch hints into a staged artifact, when a profile
# for it exists. A profile that does not match the module it names is a
# hard failure: the offsets it carries index a code section that has
# changed, and a hint written from one of them would be a silently wrong
# compilation. Re-record with tools/wasi-apps/collect-branch-profiles.py.
branch_hints_bin=""
apply_branch_hints() {
  local name="$1"
  local module="$2"
  local profile="$branch_profiles/$name.json"
  if [[ ! -f "$profile" ]]; then
    return 0
  fi
  if [[ -z "$branch_hints_bin" ]]; then
    cargo build --release --manifest-path "$repo_root/Cargo.toml" -p helios-branch-hints
    branch_hints_bin="$repo_root/target/release/helios-branch-hints"
  fi
  "$branch_hints_bin" hint --input "$module" --profile "$profile" --output "$module.hinted"
  mv -f "$module.hinted" "$module"
  wasm-tools validate "$module"
}

verify_wasm_uses_simd() {
  local path="$1"
  if ! wasm-tools strip --all --wat "$path" | grep -E '(^|[[:space:]()])(v128|i8x16|i16x8|i32x4|i64x2|f32x4|f64x2)\.' >/dev/null; then
    printf 'wasm SIMD instructions missing from %s\n' "$path" >&2
    exit 1
  fi
}

stage_wasmer_webc_atom() {
  local label="$1"
  local raw_wasm_source="$2"
  local webc_source="$3"
  local webc_url="$4"
  local output="$5"

  if [[ -n "$raw_wasm_source" ]]; then
    cp -f "$raw_wasm_source" "$output"
  else
    local webc_path="$webc_source"
    if [[ -z "$webc_path" ]]; then
      webc_path="$staging/$label.webc"
      echo "Downloading $label WEBc image..."
      download "$webc_path" "$webc_url"
    fi
    "$repo_root/tools/wasi-apps/extract-webc-wasm.pl" "$webc_path" "$output"
  fi

  wasm-tools validate "$output"
}

require_tool() {
  local name="$1"
  if ! command -v "$name" >/dev/null; then
    printf 'required tool missing: %s\n' "$name" >&2
    exit 1
  fi
}

# The wasmtime CLI of the pinned release, for running a staged
# interpreter on the host: `WASMTIME_BIN` when the caller has one,
# otherwise the release asset for this machine.
stage_wasmtime_cli() {
  if [[ -n "${WASMTIME_BIN:-}" ]]; then
    printf '%s\n' "$WASMTIME_BIN"
    return 0
  fi
  local machine os
  case "$(uname -m)" in
    x86_64 | amd64) machine=x86_64 ;;
    aarch64 | arm64) machine=aarch64 ;;
    *)
      printf 'no wasmtime release asset for machine %s; set WASMTIME_BIN\n' "$(uname -m)" >&2
      exit 1
      ;;
  esac
  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=macos ;;
    *)
      printf 'no wasmtime release asset for OS %s; set WASMTIME_BIN\n' "$(uname -s)" >&2
      exit 1
      ;;
  esac
  local asset="wasmtime-v${wasmtime_version}-${machine}-${os}"
  local archive="$staging/$asset.tar.xz"
  echo "Downloading wasmtime $wasmtime_version CLI ($machine-$os)..." >&2
  download "$archive" \
    "https://github.com/bytecodealliance/wasmtime/releases/download/v${wasmtime_version}/$asset.tar.xz"
  tar -C "$staging" -xf "$archive"
  printf '%s\n' "$staging/$asset/wasmtime"
}

build_quickjs_wasm() {
  local output="$1"
  local archive="${QUICKJS_SOURCE_ARCHIVE:-}"
  if [[ -z "$archive" ]]; then
    archive="$staging/quickjs-$quickjs_version.tar.gz"
    echo "Downloading QuickJS $quickjs_package@$quickjs_version_tag source..."
    download "$archive" "$quickjs_source_url"
  fi

  require_tool zig
  require_tool cmake
  require_tool ninja

  local llvm_ar="${LLVM_AR:-}"
  local llvm_ranlib="${LLVM_RANLIB:-}"
  if [[ -z "$llvm_ar" ]]; then
    llvm_ar="$(command -v llvm-ar || true)"
  fi
  if [[ -z "$llvm_ranlib" ]]; then
    llvm_ranlib="$(command -v llvm-ranlib || true)"
  fi
  if [[ -z "$llvm_ar" || -z "$llvm_ranlib" ]]; then
    if [[ -x /opt/homebrew/opt/llvm/bin/llvm-ar && -x /opt/homebrew/opt/llvm/bin/llvm-ranlib ]]; then
      llvm_ar="/opt/homebrew/opt/llvm/bin/llvm-ar"
      llvm_ranlib="/opt/homebrew/opt/llvm/bin/llvm-ranlib"
    else
      # No LLVM binutils on this host; zig ships them as subcommands.
      # CMake needs plain executables, so wrap the subcommands.
      llvm_ar="$staging/zig-ar"
      llvm_ranlib="$staging/zig-ranlib"
      printf '#!/bin/sh\nexec zig ar "$@"\n' > "$llvm_ar"
      printf '#!/bin/sh\nexec zig ranlib "$@"\n' > "$llvm_ranlib"
      chmod +x "$llvm_ar" "$llvm_ranlib"
    fi
  fi
  if [[ ! -x "$llvm_ar" || ! -x "$llvm_ranlib" ]]; then
    printf 'required LLVM archive tools missing: llvm-ar=%s llvm-ranlib=%s\n' "$llvm_ar" "$llvm_ranlib" >&2
    exit 1
  fi

  local source_dir="$staging/quickjs-src"
  local build_dir="$staging/quickjs-build"
  mkdir -p "$source_dir"
  tar -C "$source_dir" --strip-components=1 -xf "$archive"
  CC='zig cc -target wasm32-wasi -msimd128' cmake \
    -S "$source_dir" \
    -B "$build_dir" \
    -G Ninja \
    -DCMAKE_SYSTEM_NAME=WASI \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_AR="$llvm_ar" \
    -DCMAKE_RANLIB="$llvm_ranlib" \
    -DCMAKE_C_FLAGS_RELEASE='-O3 -DNDEBUG -msimd128' \
    -DQJS_BUILD_EXAMPLES=OFF \
    -DQJS_BUILD_CLI_WITH_MIMALLOC=OFF
  cmake --build "$build_dir" --target qjs_exe -j"$(sysctl -n hw.ncpu 2>/dev/null || nproc)"
  wasm-tools strip "$build_dir/qjs" -o "$output"
}

zip_path="${CPYTHON_WASI_ZIP:-}"
if [[ -z "$zip_path" ]]; then
  zip_path="$staging/cpython.zip"
  echo "Downloading CPython $cpython_version WASI build..."
  download "$zip_path" \
    "https://github.com/brettcannon/cpython-wasi-build/releases/download/v${cpython_version}/python-${cpython_version}-wasi_sdk-24.zip"
fi

echo "Extracting CPython..."
rm -rf "$python_root/lib" "$python_root/python3.wasm"
mkdir -p "$python_root"
unzip -q "$zip_path" -d "$staging/cpython"

# CPython is a WASI Preview 1 core module, which the kernel runs as it is.
echo "Staging python.wasm..."
wasm-tools strip "$staging/cpython/python.wasm" -o "$python_root/python3.wasm"
apply_branch_hints python3 "$python_root/python3.wasm"

# CPython compiles every stdlib module it imports from source unless a
# `__pycache__` entry exists, and the release zip ships none. In the
# guest the stdlib is a read-only bootfs tree, so without this step
# every run of `python3` recompiles its whole import closure (`import
# json` alone is 21 modules); the Linux + Wasmtime bench side, on a
# writable `--dir`, compiles once and reads bytecode from then on (#374).
# The interpreter compiles its own stdlib so the magic number and marshal
# format match by construction, and hash-based unchecked bytecode is
# never validated against a source mtime the image does not carry.
# `-B` keeps the interpreter's own start-up imports from writing
# timestamp-validated bytecode first, and `-f` recompiles a module even
# when such an entry exists: without both, `encodings`, `re`, `enum` and
# everything else `compileall` itself imports stayed timestamp-based and
# the guest, whose mtimes never match, rejected them as stale.
echo "Compiling the CPython stdlib to bytecode..."
wasmtime_bin="$(stage_wasmtime_cli)"
"$wasmtime_bin" run --dir "$staging/cpython::/" "$staging/cpython/python.wasm" -B \
  -m compileall -f --invalidation-mode unchecked-hash -q /lib

cp -r "$staging/cpython/lib" "$python_root/"

echo "CPython installed at: $python_root"
ls -lh "$python_root/python3.wasm"

echo "Staging WASIX dash $dash_package@$dash_version..."
stage_wasmer_webc_atom \
  "dash-$dash_version" \
  "${WASIX_DASH_WASM:-}" \
  "${WASIX_DASH_WEBC:-}" \
  "$dash_webc_url" \
  "$dash_root/dash.wasm"

echo "WASIX dash installed at: $dash_root/dash.wasm"
ls -lh "$dash_root/dash.wasm"

echo "Staging WASIX bash $bash_package@$bash_version..."
stage_wasmer_webc_atom \
  "bash-$bash_version" \
  "${WASIX_BASH_WASM:-}" \
  "${WASIX_BASH_WEBC:-}" \
  "$bash_webc_url" \
  "$bash_root/bash.wasm"

echo "WASIX bash installed at: $bash_root/bash.wasm"
ls -lh "$bash_root/bash.wasm"

echo "Staging QuickJS $quickjs_package@$quickjs_version_tag..."
if [[ -n "${QUICKJS_WASM:-}" ]]; then
  cp -f "$QUICKJS_WASM" "$quickjs_root/qjs.wasm"
else
  build_quickjs_wasm "$quickjs_root/qjs.wasm"
fi
wasm-tools validate "$quickjs_root/qjs.wasm"
verify_wasm_uses_simd "$quickjs_root/qjs.wasm"
apply_branch_hints quickjs "$quickjs_root/qjs.wasm"

echo "QuickJS installed at: $quickjs_root/qjs.wasm"
ls -lh "$quickjs_root/qjs.wasm"

echo "Staging coreutils $coreutils_package@$coreutils_version..."
stage_wasmer_webc_atom \
  "coreutils-$coreutils_version" \
  "${COREUTILS_WASM:-}" \
  "${COREUTILS_WEBC:-}" \
  "$coreutils_webc_url" \
  "$coreutils_root/coreutils.wasm"

echo "coreutils installed at: $coreutils_root/coreutils.wasm"
ls -lh "$coreutils_root/coreutils.wasm"

echo "Deriving a WASI-loadable coreutils for the Linux + Wasmtime side..."
"$repo_root/tools/wasi-apps/stub-wasix-imports.py" \
  "$coreutils_root/coreutils.wasm" \
  "$coreutils_root/coreutils-wasi.wasm"

echo "coreutils-wasi installed at: $coreutils_root/coreutils-wasi.wasm"
ls -lh "$coreutils_root/coreutils-wasi.wasm"

echo "Building Helios WASIX conformance artifacts..."
for test_name in thread-futex continuation atomic-wait-timeout atomic-wait-kill orphan-threads thread-proc-exit thread-exec thread-trap simd-lanes port-list; do
  test_root="$artifacts_root/wasix/$test_name"
  mkdir -p "$test_root"
  wasm-tools parse \
    "$repo_root/tools/wasi-apps/wasix-tests/$test_name.wat" \
    -o "$test_root/$test_name.wasm"
  wasm-tools validate "$test_root/$test_name.wasm"
  if [[ "$test_name" == "simd-lanes" ]]; then
    verify_wasm_uses_simd "$test_root/$test_name.wasm"
  fi
done

echo "WASIX conformance artifacts installed at: $artifacts_root/wasix"
ls -lh "$artifacts_root"/wasix/{thread-futex,continuation,atomic-wait-timeout,atomic-wait-kill,orphan-threads,thread-proc-exit,thread-exec,thread-trap,simd-lanes,port-list}/*.wasm

build_env=(
  CARGO_PROFILE_RELEASE_OPT_LEVEL=3
  CARGO_PROFILE_RELEASE_DEBUG=0
  CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
  CARGO_PROFILE_RELEASE_LTO=fat
  RUSTFLAGS='-C debuginfo=0 -C strip=debuginfo'
)

# Builds one Rust WASI tool crate from tools/wasi-apps/<crate> and stages
# the raw and stripped modules under $out_dir/<name>.wasm.
build_wasi_tool() {
  local crate="$1"
  local artifact="$2"
  local target="$3"
  local name="$4"
  env "${build_env[@]}" cargo build \
    --manifest-path "$repo_root/tools/wasi-apps/$crate/Cargo.toml" \
    --target "$target" \
    --release
  cp -f \
    "$repo_root/tools/wasi-apps/$crate/target/$target/release/$artifact.wasm" \
    "$out_dir/$name.wasm"
  wasm-tools strip "$out_dir/$name.wasm" -o "$out_dir/$name-stripped.wasm"
  # After the strip, which drops every custom section the hints would
  # otherwise ride in.
  apply_branch_hints "$name" "$out_dir/$name.wasm"
  apply_branch_hints "$name" "$out_dir/$name-stripped.wasm"
}

build_wasi_tool curl helios_curl_wasi wasm32-wasip3 curl
build_wasi_tool tcp-throughput helios_tcp_throughput_wasi wasm32-wasip3 tcp-throughput
build_wasi_tool wasi-tcp-throughput helios_wasi_tcp_throughput wasm32-wasip3 wasi-tcp-throughput
build_wasi_tool wasix-tcp-throughput wasix-tcp-throughput wasm32-wasip1 wasix-tcp-throughput
# The Helios curl imports helios:system/programs and wasi:http@0.3.0,
# which upstream Wasmtime cannot instantiate; the Linux + Wasmtime side
# runs this plain-WASI HTTP/1.1 client instead.
build_wasi_tool wasi-curl helios_wasi_curl wasm32-wasip3 wasi-curl
# Benchmark-suite workloads that run unchanged on Helios and under Wasmtime
# on Linux; docs/benchmarks.md lists what each one measures.
build_wasi_tool hello helios_hello_wasi wasm32-wasip3 hello
build_wasi_tool pipe-echo helios_pipe_echo_wasi wasm32-wasip3 pipe-echo
build_wasi_tool hostcall-loop helios_hostcall_loop_wasi wasm32-wasip3 hostcall-loop
build_wasi_tool tcp-latency helios_tcp_latency_wasi wasm32-wasip3 tcp-latency
build_wasi_tool swap-child helios_swap_child_wasi wasm32-wasip3 swap-child

echo "wasi artifacts written to: $out_dir and $python_root"
ls -lh "$out_dir"/{curl,tcp-throughput,wasi-tcp-throughput,wasix-tcp-throughput,wasi-curl,hello,pipe-echo,hostcall-loop,tcp-latency,swap-child}*.wasm
