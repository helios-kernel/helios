set shell := ["bash", "-uc"]

repo_root := justfile_directory()

# The `helios-cli` the recipes run: the binary `HELIOS_CLI_BIN` names (CI's
# `helios-cli` action exports the run's prebuilt one), else this checkout's.
cli := env_var_or_default("HELIOS_CLI_BIN", "cargo run -p helios-cli --quiet --")

# Default profile directory used by `kernel-prebuild --profile`.
default_profile := "debug"

# Bare-metal-only backends (`#![no_main]`) whose tests cannot run on the host
# and whose `critical-section/restore-state-usize` pin conflicts with host
# crates; they are linted by `clippy-target`.
bare_metal_packages := "helios-aarch64 helios-riscv helios-x86"

# Guest wasm programs under `programs/` that select mutually exclusive
# `helios-api` WIT worlds and cannot share a feature-unified cargo invocation.
# Excluded from `clippy-host`, linted one by one in `clippy-programs`, and
# tested one by one in `test-libraries`.
guest_program_packages := "helios-audio-mixer helios-audio-test helios-compositor helios-console-session helios-cpu helios-date helios-display-test helios-gpu-test helios-hda-driver helios-http-client helios-init helios-input-test helios-inspector-host helios-inspector-tls helios-inspector-worker helios-nu-shell helios-oob-load helios-perf helios-ping helios-pride-flag helios-procbench helios-sched-tasks helios-stack-test helios-surface-test helios-sysctl helios-vmm-program helios-wayland-bridge helios-webgpu-provider"

# The packages whose tests `test-kernel` runs (all targets, including
# integration tests such as `hal_layering`), and the host tools (plus
# `helios-compiler-plugin`, which shares their Wasmtime/Cranelift closure)
# `test-host-tools` tests; each recipe and its `warm-` twin read the one list.
kernel_unit_packages := "-p helios-hal -p helios-chunked-slab -p helios-virtio -p helios-netstack -p helios-artifact -p helios-kernel"
host_tool_inspector_packages := "-p helios-ops -p helios-inspector-shell -p helios-inspector -p helios-nu"
host_tool_compiler_packages := "-p helios-artifact -p helios-profdata -p helios-cli -p helios-compiler-support -p helios-compiler-host -p helios-compiler-plugin -p helios-branch-hints"
host_tool_packages := "-p helios-ops -p helios-inspector-shell -p helios-inspector -p helios-nu -p helios-artifact -p helios-profdata -p helios-cli -p helios-compiler-support -p helios-compiler-host -p helios-compiler-plugin -p helios-branch-hints"

# Bare-metal targets that rebuild `core`, `alloc` and `compiler_builtins`:
# `aarch64-unknown-none` passes `-Zbranch-protection` (a target modifier), and
# `x86_64-helios-none` is a custom hard-float legacy-SSE2 target spec
# (`x86/x86_64-helios-none.json`).
x86_target_spec := "x86/x86_64-helios-none.json"
build_std_flag := "-Zbuild-std=core,alloc"

# Prepare the trusted root for `target` and check the kernel and backend.
# helios-kernel is checked with the feature set the bare-metal backends select,
# not its host defaults: `wasmtime-host` on a `target_os = "none"` target is a
# configuration no backend ever builds, and wasmtime's pooling allocator needs
# the custom-virtual-memory ABI that only `wasmtime-bare-metal` turns on.
# Usage: just check-target riscv64gc-unknown-none-elf helios-riscv
check-target target package:
    #!/usr/bin/env bash
    set -euo pipefail
    out_dir="{{ repo_root }}/target/kernel-prebuild/{{ target }}/{{ default_profile }}"
    just kernel-keys "${out_dir}"
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    cargo_flags=()
    target_arg="{{ target }}"
    case "{{ target }}" in
        aarch64-unknown-none)
            cargo_flags+=({{ build_std_flag }})
            ;;
        x86_64-helios-none)
            cargo_flags+=({{ build_std_flag }} -Zjson-target-spec)
            target_arg="{{ repo_root }}/{{ x86_target_spec }}"
            ;;
    esac
    cargo check "${cargo_flags[@]}" -p helios-kernel \
        --no-default-features --features wasmtime-bare-metal \
        --target "${target_arg}"
    cargo check "${cargo_flags[@]}" -p "{{ package }}" --target "${target_arg}"

# Every clippy and rustfmt gate CI enforces.
lint:
    just fmt-check
    just deny-check
    just clippy-host
    just clippy-programs
    just clippy-wasi-apps
    just clippy-target aarch64-unknown-none helios-aarch64
    just clippy-target riscv64gc-unknown-none-elf helios-riscv
    just clippy-target x86_64-helios-none helios-x86

# Check formatting of this workspace's own crates.
fmt-check:
    {{ repo_root }}/tools/fmt.sh --check

# Refuse the dependencies deny.toml bans (anyhow, per AGENTS.md §3.2).
deny-check:
    cargo deny --workspace check bans
    cargo deny --manifest-path ops-py/Cargo.toml --config deny.toml check bans

# Reformat this workspace's own crates.
fmt:
    {{ repo_root }}/tools/fmt.sh

# Clippy every crate that builds for the host, denying warnings.
clippy-host:
    #!/usr/bin/env bash
    set -euo pipefail
    # `--workspace` cannot be used here: cargo unifies features across
    # the selected packages, and the bare-metal backends pin
    # `critical-section/restore-state-usize` while the host crates pull
    # in its `std` backend, which is a hard conflict. Those backends are
    # covered by `clippy-target` and the guest programs by
    # `clippy-programs`.
    target="$(rustc -vV | sed -n 's/^host: //p')"
    out_dir="{{ repo_root }}/target/kernel-prebuild/${target}/{{ default_profile }}"
    just kernel-keys "${out_dir}"
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    export HELIOS_KERNEL_ROOT_SECRET_KEY="${out_dir}/helios-root-secret.key"
    # `helios-venus` generates its protocol module from the pinned
    # venus-protocol inputs when it builds.
    just venus-protocol-fetch
    cargo clippy -p helios-sync --all-targets --features runtime -- -D warnings
    cargo clippy -p helios-unix --all-targets --features runtime -- -D warnings
    cargo clippy -p helios-linux --all-targets --features runtime -- -D warnings
    excludes=()
    for package in {{ bare_metal_packages }} {{ guest_program_packages }}; do
        excludes+=(--exclude "${package}")
    done
    cargo clippy \
        --workspace --all-targets \
        --features helios-webgpu/runtime --features helios-btrfs/write \
        "${excludes[@]}" \
        -- -D warnings
    cargo clippy --manifest-path ops-py/Cargo.toml --all-targets --features extension-module -- -D warnings

# Clippy the workspace guest programs one by one, denying warnings.
clippy-programs:
    #!/usr/bin/env bash
    set -euo pipefail
    # `helios-venus` generates its protocol module from the pinned
    # venus-protocol inputs when `helios-gpu-test` or `helios-webgpu-provider`
    # builds.
    just venus-protocol-fetch
    # One program per invocation: they select mutually exclusive
    # `helios-api` worlds, and a single invocation covering several of
    # them would unify those features and fail to build.
    for package in {{ guest_program_packages }}; do
        cargo clippy -p "${package}" --all-targets -- -D warnings
    done

# Clippy one contiguous shard (`1..=total`) of `guest_program_packages` so CI
# stays within its 15-minute job cap even on a cold cache.
clippy-programs-shard shard total:
    #!/usr/bin/env bash
    set -euo pipefail
    just venus-protocol-fetch
    read -ra packages <<< "{{ guest_program_packages }}"
    count="${#packages[@]}"
    start=$(( ({{ shard }} - 1) * count / {{ total }} ))
    end=$(( {{ shard }} * count / {{ total }} ))
    for ((i = start; i < end; i++)); do
        cargo clippy -p "${packages[i]}" --all-targets -- -D warnings
    done

# Clippy the standalone `tools/wasi-apps/*` crates, denying warnings.
clippy-wasi-apps:
    #!/usr/bin/env bash
    set -euo pipefail
    # Standalone Rust crates under `tools/wasi-apps/` declare their own
    # `[workspace]` so they are skipped by the workspace clippy run above.
    # Share a single target directory under `target/` so dependencies compile
    # once and CI's Rust cache retains them.
    workspace_manifests="$(cargo metadata --no-deps --format-version 1 | python3 -c '
    import json, os, sys
    data = json.load(sys.stdin)
    root = data["workspace_root"]
    for package in data["packages"]:
        print(os.path.relpath(package["manifest_path"], root))
    ')"
    for manifest in tools/wasi-apps/*/Cargo.toml; do
        if grep -Fxq "${manifest}" <<< "${workspace_manifests}"; then
            continue
        fi
        cargo clippy \
            --manifest-path "${manifest}" \
            --target-dir "{{ repo_root }}/target/wasi-apps-clippy" \
            --all-targets -- -D warnings
    done

# Unit and integration tests that need no emulator.
test-units: test-kernel test-libraries test-host-tools

# `all` also mounts intact and corrupted mkfs.erofs images and needs erofs-utils.
test-kernel run_ignored="default":
    #!/usr/bin/env bash
    set -euo pipefail
    target="$(rustc -vV | sed -n 's/^host: //p')"
    out_dir="{{ repo_root }}/target/kernel-prebuild/${target}/{{ default_profile }}"
    {{ cli }} kernel-prebuild \
        --out-dir "${out_dir}" \
        --target "${target}" \
        --profile "{{ default_profile }}" \
        --cargo cargo \
        --boot-program inspector-host \
        --boot-program inspector-tls \
        --boot-program inspector-worker \
        --no-compiler-plugin
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    export HELIOS_KERNEL_ROOT_SECRET_KEY="${out_dir}/helios-root-secret.key"
    cargo nextest run {{ kernel_unit_packages }} --run-ignored "{{ run_ignored }}"
    # The Linux process host is behind a feature the run above leaves off.
    cargo nextest run -p helios-kernel --lib --features linux --run-ignored "{{ run_ignored }}"
    # The user address spaces' page-table code (over host memory and real
    # threads), the hosted backend (memory-policy density checks, OOM killer,
    # and `embedded_debugger_is_provisioned` reading the prebuild payload above),
    # and the root kernel image package.
    HELIOS_BOOTFS="${out_dir}/helios-bootfs" cargo nextest run -p helios-x86-vmm -p helios-aarch64-vmm -p helios-riscv-vmm -p helios-hosted -p helios

# Compile every test binary `test-kernel` runs and run none of them. The
# binaries depend on the trusted-root keys and on nothing the prebuild's
# guest wasm holds, so CI runs this while the guest wasm is still building
# and `test-kernel` then compiles nothing. The package lists are the
# recipe's own, so the two build the same units.
warm-test-kernel:
    #!/usr/bin/env bash
    set -euo pipefail
    target="$(rustc -vV | sed -n 's/^host: //p')"
    out_dir="{{ repo_root }}/target/kernel-prebuild/${target}/{{ default_profile }}"
    just kernel-keys "${out_dir}"
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    export HELIOS_KERNEL_ROOT_SECRET_KEY="${out_dir}/helios-root-secret.key"
    cargo nextest run --no-run {{ kernel_unit_packages }}
    cargo nextest run --no-run -p helios-kernel --lib --features linux
    HELIOS_BOOTFS="${out_dir}/helios-bootfs" cargo nextest run --no-run -p helios-x86-vmm -p helios-aarch64-vmm -p helios-riscv-vmm -p helios-hosted -p helios

test-libraries:
    just test-libraries-core
    just test-libraries-user
    just test-programs

test-libraries-core:
    #!/usr/bin/env bash
    set -euo pipefail
    # The Venus protocol is generated from pinned venus-protocol inputs that
    # the CLI fetches and hash-verifies; the parity test then compares the
    # generated encoders with the pinned Mesa generator's output. The ACPI
    # library runs QEMU's own CPU hotplug AML from pinned tables.
    just venus-protocol-fetch
    just acpi-tables-fetch
    cargo nextest run -p helios-sync -p helios-dma -p helios-unix -p helios-linux \
        --features helios-sync/runtime,helios-unix/runtime,helios-linux/runtime
    cargo nextest run -p helios-workspace-root
    # Batch the non-guest-world host library crates into one cargo invocation so
    # compilation and linking run in parallel. Btrfs `mkfs.btrfs` tests need
    # btrfs-progs and run in `test-btrfs-mkfs`.
    cargo nextest run \
        -p helios-firmware \
        -p helios-tpm \
        -p helios-inspector-protocol -p helios-wit-rpc -p helios-wit-rpc-macro \
        -p helios-btrfs \
        -p helios-component-manager \
        -p helios-venus -p helios-venus-gen \
        -p helios-nu \
        -p helios-oci \
        -p helios-acpi \
        -p helios-compiler-abi \
        -p helios-bench-metrics \
        -p helios-paged-bytes \
        -p helios-timer-wheel \
        -p i6300esb \
        -p helios-api-macro \
        --features helios-btrfs/write,helios-venus/driver,helios-wit-rpc/inspector-rpc
    python3 "{{ repo_root }}/x86/tests/interrupt_state.py"
    python3 "{{ repo_root }}/x86/tests/mem.py"

# Run `helios-sync` tests under Miri with both Stacked Borrows and Tree Borrows,
# strict pointer provenance, and aggressive thread preemption.
miri-sync:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! rustup component list --installed | grep -q '^miri'; then
        rustup component add miri
    fi
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    runner_env="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<< "${host_triple}")_RUNNER"
    cargo_miri="$(rustup which cargo-miri)"
    export "${runner_env}=${cargo_miri} runner"
    MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-sync --features runtime
    MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-sync --features runtime

# Run `helios-aarch64-vmm` tests under Miri with both Stacked Borrows and Tree
# Borrows, strict pointer provenance, and aggressive thread preemption.
miri-aarch64-vmm:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! rustup component list --installed | grep -q '^miri'; then
        rustup component add miri
    fi
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    out_dir="{{ repo_root }}/target/kernel-prebuild/${host_triple}/{{ default_profile }}"
    just kernel-keys "${out_dir}"
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    runner_env="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<< "${host_triple}")_RUNNER"
    cargo_miri="$(rustup which cargo-miri)"
    export "${runner_env}=${cargo_miri} runner"
    MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-aarch64-vmm
    MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-aarch64-vmm

# Run `helios-riscv-vmm` tests under Miri with both Stacked Borrows and Tree
# Borrows, strict pointer provenance, and aggressive thread preemption.
miri-riscv-vmm:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! rustup component list --installed | grep -q '^miri'; then
        rustup component add miri
    fi
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    out_dir="{{ repo_root }}/target/kernel-prebuild/${host_triple}/{{ default_profile }}"
    just kernel-keys "${out_dir}"
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    runner_env="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<< "${host_triple}")_RUNNER"
    cargo_miri="$(rustup which cargo-miri)"
    export "${runner_env}=${cargo_miri} runner"
    MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-riscv-vmm
    MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-riscv-vmm

# Run `helios-x86-vmm` tests under Miri with both Stacked Borrows and Tree Borrows,
# strict pointer provenance, and aggressive thread preemption.
miri-x86-vmm:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! rustup component list --installed | grep -q '^miri'; then
        rustup component add miri
    fi
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    out_dir="{{ repo_root }}/target/kernel-prebuild/${host_triple}/{{ default_profile }}"
    just kernel-keys "${out_dir}"
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    runner_env="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<< "${host_triple}")_RUNNER"
    cargo_miri="$(rustup which cargo-miri)"
    export "${runner_env}=${cargo_miri} runner"
    MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-x86-vmm
    MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-x86-vmm

# Run `helios-paged-bytes` tests under Miri with both Stacked Borrows and Tree
# Borrows and strict pointer provenance.
miri-paged-bytes:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! rustup component list --installed | grep -q '^miri'; then
        rustup component add miri
    fi
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    runner_env="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<< "${host_triple}")_RUNNER"
    cargo_miri="$(rustup which cargo-miri)"
    export "${runner_env}=${cargo_miri} runner"
    MIRIFLAGS="-Zmiri-strict-provenance" \
        cargo miri test -p helios-paged-bytes
    MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
        cargo miri test -p helios-paged-bytes

# Run `helios-chunked-slab` tests under Miri with both Stacked Borrows and Tree
# Borrows, and strict pointer provenance.
miri-chunked-slab:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! rustup component list --installed | grep -q '^miri'; then
        rustup component add miri
    fi
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    runner_env="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<< "${host_triple}")_RUNNER"
    cargo_miri="$(rustup which cargo-miri)"
    export "${runner_env}=${cargo_miri} runner"
    MIRIFLAGS="-Zmiri-strict-provenance" \
        cargo miri test -p helios-chunked-slab
    MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" \
        cargo miri test -p helios-chunked-slab

# Run `helios-hal` MMIO, `helios-tpm` (lib), `i6300esb`, and every
# `unsafe`-exercising module of `helios-virtio` under Miri with both Stacked
# Borrows and Tree Borrows and strict pointer provenance.
miri-virtio:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! rustup component list --installed | grep -q '^miri'; then
        rustup component add miri
    fi
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    runner_env="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<< "${host_triple}")_RUNNER"
    cargo_miri="$(rustup which cargo-miri)"
    export "${runner_env}=${cargo_miri} runner"
    for flags in \
        "-Zmiri-strict-provenance" \
        "-Zmiri-tree-borrows -Zmiri-strict-provenance"
    do
        MIRIFLAGS="${flags}" cargo miri test -p helios-hal -- mmio::tests
        MIRIFLAGS="${flags}" cargo miri test -p helios-tpm --lib
        MIRIFLAGS="${flags}" cargo miri test -p i6300esb
        MIRIFLAGS="${flags}" cargo miri test -p helios-virtio --lib -- \
            queue:: bus:: pci:: transport:: discovery::tests::mmio_ \
            block:: net:: console:: inflight::
    done

# Run `helios-sync` weak-memory-order model checks under Loom.
loom-sync:
    #!/usr/bin/env bash
    set -euo pipefail
    RUSTFLAGS="--cfg loom" cargo nextest run -p helios-sync --features runtime --test loom

# Run `helios-dma` tests under Miri with both Stacked Borrows and Tree Borrows,
# strict pointer provenance, and aggressive thread preemption.
miri-dma:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! rustup component list --installed | grep -q '^miri'; then
        rustup component add miri
    fi
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    runner_env="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<< "${host_triple}")_RUNNER"
    cargo_miri="$(rustup which cargo-miri)"
    export "${runner_env}=${cargo_miri} runner"
    MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-dma
    MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-dma

# Run `helios-dma` weak-memory-order model checks under Loom.
loom-dma:
    #!/usr/bin/env bash
    set -euo pipefail
    RUSTFLAGS="--cfg loom" cargo nextest run -p helios-dma --test loom

# Run `helios-timer-wheel` tests under Miri with both Stacked Borrows and Tree
# Borrows, strict pointer provenance, and aggressive thread preemption.
miri-timer-wheel:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! rustup component list --installed | grep -q '^miri'; then
        rustup component add miri
    fi
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    runner_env="CARGO_TARGET_$(tr '[:lower:]-' '[:upper:]_' <<< "${host_triple}")_RUNNER"
    cargo_miri="$(rustup which cargo-miri)"
    export "${runner_env}=${cargo_miri} runner"
    MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-timer-wheel
    MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-preemption-rate=0.1" \
        cargo miri test -p helios-timer-wheel

# Run `helios-timer-wheel` weak-memory-order model checks under Loom.
loom-timer-wheel:
    #!/usr/bin/env bash
    set -euo pipefail
    RUSTFLAGS="--cfg loom" cargo nextest run -p helios-timer-wheel --test loom

# Run `helios-sync` unit, state-machine, and multi-thread stress tests under
# ThreadSanitizer with an instrumented `std`.
tsan-sync:
    #!/usr/bin/env bash
    set -euo pipefail
    host_triple="$(rustc -vV | sed -n 's/^host: //p')"
    CARGO_PROFILE_DEV_PANIC=unwind CARGO_PROFILE_DEV_DEBUG=1 CARGO_PROFILE_DEV_STRIP=none \
        RUSTFLAGS="-Z sanitizer=thread --cfg tsan" \
        cargo nextest run -Z build-std --target "${host_triple}" -p helios-sync --features runtime

test-libraries-user:
    #!/usr/bin/env bash
    set -euo pipefail
    just venus-protocol-fetch
    cargo nextest run -p helios-webgpu --features runtime
    # Guest programs select mutually exclusive `helios-api` WIT worlds and
    # cannot share one feature-unified cargo invocation. Run every program in
    # `guest_program_packages` that defines unit or integration tests (0-test
    # programs are still compiled with `--all-targets` by `clippy-programs`),
    # so adding a test to any program runs it automatically without paying
    # redundant test-binary builds for empty crates.
    cargo nextest run -p helios-api --features hv,oci
    cargo nextest run -p helios-vmm
    cargo nextest run -p helios-compositor-render -p helios-desktop-text-check
    cargo nextest run -p helios-component-manager --features dynamic-components
    # Catch-all from `cargo metadata`: any newly added workspace crate that is
    # not in `bare_metal_packages` or already covered by `test-kernel`,
    # `test-host-tools` or the invocations above still runs all its host test
    # targets rather than falling out silently.
    declare -A known=()
    for package in \
        {{ bare_metal_packages }} \
        {{ guest_program_packages }} \
        helios-hal helios-virtio helios-netstack helios-artifact helios-kernel \
        helios-x86-vmm helios-aarch64-vmm helios-riscv-vmm helios-hosted helios \
        helios-ops helios-inspector-shell helios-inspector helios-nu \
        helios-profdata helios-cli helios-compiler-support helios-compiler-host \
        helios-compiler-plugin helios-branch-hints \
        helios-sync helios-timer-wheel helios-dma helios-unix helios-linux helios-workspace-root \
        helios-firmware helios-tpm helios-inspector-protocol helios-wit-rpc \
        helios-wit-rpc-macro helios-btrfs helios-component-manager \
        helios-venus helios-venus-gen helios-oci helios-acpi \
        helios-compiler-abi helios-bench-metrics helios-paged-bytes i6300esb helios-api-macro \
        helios-webgpu helios-api helios-vmm \
        helios-compositor-render helios-desktop-text-check; do
        known["${package}"]=1
    done
    while IFS= read -r package; do
        if [[ -z "${known[${package}]:-}" ]]; then
            cargo nextest run -p "${package}" --no-tests=pass
        fi
    done < <(cargo metadata --no-deps --format-version 1 | python3 -c '
    import json, sys
    for package in json.load(sys.stdin)["packages"]:
        print(package["name"])
    ')

test-programs:
    #!/usr/bin/env bash
    set -euo pipefail
    just venus-protocol-fetch
    while IFS= read -r package; do
        cargo nextest run -p "${package}"
    done < <(cargo metadata --no-deps --format-version 1 | python3 -c '
    import json, os, re, sys
    test_attr = re.compile(r"#\s*\[\s*(?:[a-zA-Z0-9_:]+::)?test\b")
    pkgs = {p["name"]: p for p in json.load(sys.stdin)["packages"]}
    for name in sys.argv[1:]:
        p = pkgs[name]
        has_test = any("test" in t["kind"] for t in p["targets"])
        if not has_test:
            src_dir = os.path.join(os.path.dirname(p["manifest_path"]), "src")
            if os.path.isdir(src_dir):
                for root, _, files in os.walk(src_dir):
                    for fname in files:
                        if fname.endswith(".rs"):
                            with open(os.path.join(root, fname), encoding="utf-8", errors="ignore") as fh:
                                if test_attr.search(fh.read()):
                                    has_test = True
                                    break
                    if has_test:
                        break
        if has_test:
            print(name)
    ' {{ guest_program_packages }})
    # Standalone `tools/wasi-apps/*` crates that define host unit or
    # integration tests.
    while IFS= read -r manifest; do
        cargo nextest run \
            --manifest-path "${manifest}" \
            --target-dir "{{ repo_root }}/target/wasi-apps-clippy"
    done < <(cargo metadata --no-deps --format-version 1 | python3 -c '
    import glob, json, os, re, sys
    data = json.load(sys.stdin)
    root = data["workspace_root"]
    ws = {os.path.relpath(p["manifest_path"], root) for p in data["packages"]}
    test_attr = re.compile(r"#\s*\[\s*(?:[a-zA-Z0-9_:]+::)?test\b")
    for manifest in sorted(glob.glob("tools/wasi-apps/*/Cargo.toml")):
        if manifest in ws:
            continue
        crate_dir = os.path.dirname(manifest)
        has_test = os.path.isdir(os.path.join(crate_dir, "tests"))
        if not has_test:
            src_dir = os.path.join(crate_dir, "src")
            if os.path.isdir(src_dir):
                for walk_root, _, files in os.walk(src_dir):
                    for fname in files:
                        if fname.endswith(".rs"):
                            with open(os.path.join(walk_root, fname), encoding="utf-8", errors="ignore") as fh:
                                if test_attr.search(fh.read()):
                                    has_test = True
                                    break
                    if has_test:
                        break
        if has_test:
            print(manifest)
    ')

test-programs-shard shard total:
    #!/usr/bin/env bash
    set -euo pipefail
    just venus-protocol-fetch
    while IFS= read -r package; do
        cargo nextest run -p "${package}"
    done < <(cargo metadata --no-deps --format-version 1 | python3 -c '
    import json, os, re, sys
    shard = int(sys.argv[1])
    total = int(sys.argv[2])
    if not (1 <= shard <= total):
        raise SystemExit(f"invalid shard {shard}/{total}")
    test_attr = re.compile(r"#\s*\[\s*(?:[a-zA-Z0-9_:]+::)?test\b")
    pkgs = {p["name"]: p for p in json.load(sys.stdin)["packages"]}
    tested = []
    for name in sys.argv[3:]:
        p = pkgs[name]
        has_test = any("test" in t["kind"] for t in p["targets"])
        if not has_test:
            src_dir = os.path.join(os.path.dirname(p["manifest_path"]), "src")
            if os.path.isdir(src_dir):
                for root, _, files in os.walk(src_dir):
                    for fname in files:
                        if fname.endswith(".rs"):
                            with open(os.path.join(root, fname), encoding="utf-8", errors="ignore") as fh:
                                if test_attr.search(fh.read()):
                                    has_test = True
                                    break
                    if has_test:
                        break
        if has_test:
            tested.append(name)
    # Measured compile weights (seconds on partial cache miss) so heavy crates
    # such as `helios-nu-shell` and `helios-http-client` land on separate shards.
    weights = {
        "helios-nu-shell": 345,
        "helios-http-client": 200,
        "helios-init": 105,
        "helios-inspector-host": 50,
    }
    loads = [0] * total
    buckets = [[] for _ in range(total)]
    for name in sorted(tested, key=lambda n: (-weights.get(n, 10), n)):
        target_shard = min(range(total), key=lambda i: (loads[i], i))
        buckets[target_shard].append(name)
        loads[target_shard] += weights.get(name, 10)
    for name in sorted(buckets[shard - 1]):
        print(name)
    ' "{{ shard }}" "{{ total }}" {{ guest_program_packages }})
    if (( {{ shard }} == {{ total }} )); then
        while IFS= read -r manifest; do
            cargo nextest run \
                --manifest-path "${manifest}" \
                --target-dir "{{ repo_root }}/target/wasi-apps-clippy"
        done < <(cargo metadata --no-deps --format-version 1 | python3 -c '
    import glob, json, os, re, sys
    data = json.load(sys.stdin)
    root = data["workspace_root"]
    ws = {os.path.relpath(p["manifest_path"], root) for p in data["packages"]}
    test_attr = re.compile(r"#\s*\[\s*(?:[a-zA-Z0-9_:]+::)?test\b")
    for manifest in sorted(glob.glob("tools/wasi-apps/*/Cargo.toml")):
        if manifest in ws:
            continue
        crate_dir = os.path.dirname(manifest)
        has_test = os.path.isdir(os.path.join(crate_dir, "tests"))
        if not has_test:
            src_dir = os.path.join(crate_dir, "src")
            if os.path.isdir(src_dir):
                for walk_root, _, files in os.walk(src_dir):
                    for fname in files:
                        if fname.endswith(".rs"):
                            with open(os.path.join(walk_root, fname), encoding="utf-8", errors="ignore") as fh:
                                if test_attr.search(fh.read()):
                                    has_test = True
                                    break
                    if has_test:
                        break
        if has_test:
            print(manifest)
    ')
    fi

test-host-tools:
    just test-host-tools-inspector
    just test-host-tools-compiler
    just test-ops-py

test-host-tools-inspector:
    cargo nextest run {{ host_tool_inspector_packages }}

test-host-tools-compiler:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ -n "${HELIOS_PREBUILT_WASM:-}" ]]; then
        plugin="${HELIOS_PREBUILT_WASM}/{{ default_profile }}/helios_compiler_plugin.wasm"
    else
        target="$(rustc -vV | sed -n 's/^host: //p')"
        out_dir="{{ repo_root }}/target/kernel-prebuild/${target}/{{ default_profile }}"
        {{ cli }} kernel-prebuild \
            --out-dir "${out_dir}" \
            --target "${target}" \
            --profile "{{ default_profile }}" \
            --cargo cargo \
            --boot-program init
        plugin="${out_dir}/compiler_plugin.wasm"
    fi
    # These tools read no bootfs. The compiler-host test needs only the
    # original wasm, which CI's shared producer already built.
    if [[ ! -f "$plugin" ]]; then
        echo "compiler plugin wasm is missing: $plugin" >&2
        exit 1
    fi
    HELIOS_COMPILER_PLUGIN_WASM="$plugin" cargo nextest run {{ host_tool_compiler_packages }}

test-ops-py:
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-{{ repo_root }}/ops-py/target}" uv sync --locked --directory "{{ repo_root }}/ops-py" --extra dev
    uv run --directory "{{ repo_root }}/ops-py" --extra dev --no-sync ruff check
    uv run --directory "{{ repo_root }}/ops-py" --extra dev --no-sync pytest

# Compile every test binary `test-host-tools-compiler` runs and run none of
# them; CI runs it while the compiler plugin is still building, which only the
# compiler-host test reads, when it runs.
warm-test-host-tools-compiler:
    cargo nextest run --no-run {{ host_tool_compiler_packages }}

warm-test-host-tools:
    cargo nextest run --no-run {{ host_tool_inspector_packages }}
    just warm-test-host-tools-compiler
    uv sync --locked --directory "{{ repo_root }}/ops-py" --extra dev

# Mount the images `mkfs.btrfs --rootdir` builds, one per checksum type and
# node size. Needs btrfs-progs on PATH; CI's test-libraries lane installs it.
# The log replay of images Linux leaves pending runs in
# `test-btrfs-log-replay`, which needs those images.
test-btrfs-mkfs:
    cargo nextest run -p helios-btrfs --features write --run-ignored ignored-only -E 'not test(/^log_replay::/)'

# Replay the images `tools/btrfs/fstests/log-replay.sh` makes from Linux's
# own btrfs into `images` (run.sh calls it in test-btrfs-fstests), and hold
# each replay to Linux's. Needs btrfs-progs on PATH.
test-btrfs-log-replay images:
    HELIOS_BTRFS_LOG_IMAGES="{{ images }}" cargo nextest run -p helios-btrfs --features write --test images --run-ignored ignored-only -E 'test(/^log_replay::/)'
# Prepare the Ed25519 trusted-root keypair in `out_dir` without compiling
# `helios-cli`. When `HELIOS_ROOT_SECRET_KEY` is set, reads that 32-byte seed
# in place and writes only `helios-root-public.key`; otherwise creates a
# mode-0600 `helios-root-secret.key` in `out_dir` if absent and derives its
# public half. Existing matching `helios-root-public.key` is left untouched so
# Cargo's `rerun-if-changed` mtime stays stable.
kernel-keys out_dir:
    #!/usr/bin/env bash
    set -euo pipefail
    python3 - "{{ out_dir }}" <<'PY'
    import os, stat, subprocess, sys

    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)
    pub_path = os.path.join(out_dir, "helios-root-public.key")
    supplied = os.environ.get("HELIOS_ROOT_SECRET_KEY")

    def read_seed(path):
        st = os.stat(path)
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077:
            raise SystemExit(f"{path} is a secret key with mode {mode:03o}; it must be readable by its owner alone (600)")
        with open(path, "rb") as fh:
            data = fh.read()
        if len(data) != 32:
            raise SystemExit(f"{path} must hold a 32-byte Ed25519 secret key, got {len(data)}")
        return data

    if supplied:
        if not os.path.isfile(supplied):
            raise SystemExit(f"HELIOS_ROOT_SECRET_KEY {supplied} is not a file")
        seed = read_seed(supplied)
    else:
        secret_path = os.path.join(out_dir, "helios-root-secret.key")
        if os.path.isfile(secret_path):
            seed = read_seed(secret_path)
        else:
            seed = os.urandom(32)
            fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, seed)
            finally:
                os.close(fd)

    # RFC 8410 Ed25519 PKCS#8 OneAsymmetricKey prefix (16 bytes) + 32-byte seed.
    pkcs8 = bytes.fromhex("302e020100300506032b657004220420") + seed
    spki = subprocess.check_output(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=pkcs8,
    )
    spki_prefix = bytes.fromhex("302a300506032b6570032100")
    if len(spki) != 44 or spki[:12] != spki_prefix:
        raise SystemExit(f"unexpected Ed25519 SPKI output from openssl ({len(spki)} bytes)")
    pub = spki[12:]
    if not (os.path.isfile(pub_path) and open(pub_path, "rb").read() == pub):
        with open(pub_path, "wb") as fh:
            fh.write(pub)
    PY

# Fetch the pinned venus-protocol inputs `venus/protocol-inputs.toml` names
# into `target/venus-protocol` (or `$HELIOS_VENUS_PROTOCOL_DIR`) without
# compiling `helios-cli`, verifying every file against its pinned SHA-256.
venus-protocol-fetch:
    #!/usr/bin/env bash
    set -euo pipefail
    python3 - "{{ repo_root }}/venus/protocol-inputs.toml" "${HELIOS_VENUS_PROTOCOL_DIR:-{{ repo_root }}/target/venus-protocol}" <<'PY'
    import concurrent.futures, hashlib, os, re, subprocess, sys

    manifest_path, cache_dir = sys.argv[1], sys.argv[2]
    entry_re = re.compile(
        r'\{\s*path\s*=\s*"([^"]+)"\s*,\s*url\s*=\s*"([^"]+)"\s*,\s*sha256\s*=\s*"([0-9a-f]{64})"\s*\}'
    )
    entries = entry_re.findall(open(manifest_path, encoding="utf-8").read())
    if not entries:
        raise SystemExit(f"no pinned files found in {manifest_path}")

    def sha256_file(path):
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def ensure_file(item):
        rel_path, url, expected = item
        dest = os.path.join(cache_dir, rel_path)
        if os.path.isfile(dest) and sha256_file(dest) == expected:
            return
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        part = f"{dest}.part.{os.getpid()}"
        try:
            subprocess.run(
                ["curl", "--fail", "--silent", "--show-error", "--location", "--retry", "3", "--output", part, url],
                check=True,
            )
            actual = sha256_file(part)
            if actual != expected:
                raise SystemExit(f"{url} answered SHA-256 {actual}, expected {expected} for {rel_path}")
            os.replace(part, dest)
        finally:
            if os.path.exists(part):
                os.unlink(part)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for _ in pool.map(ensure_file, entries):
            pass
    PY

# Fetch the ACPI tables `acpi/tests/qemu-tables.sha256` pins — QEMU's own
# expected tables for its q35 machine, from its `tests/data/acpi` at the
# v9.2.0 commit — into `target/acpi-tables` (or `$HELIOS_ACPI_TABLES_DIR`).
# A file already there at its pinned hash is kept; a fetched one replaces
# nothing unless it matches.
acpi-tables-fetch:
    #!/usr/bin/env bash
    set -euo pipefail
    # QEMU v9.2.0.
    commit="ae35f033b874c627d81d51070187fbf55f0bf1a7"
    dir="${HELIOS_ACPI_TABLES_DIR:-{{ repo_root }}/target/acpi-tables}"
    while read -r hash path; do
        file="${dir}/${path}"
        if [[ -f "${file}" ]] && echo "${hash}  ${file}" | shasum -a 256 -c --status; then
            continue
        fi
        mkdir -p "$(dirname "${file}")"
        curl --fail --silent --show-error --location --retry 3 --output "${file}.part" \
            "https://gitlab.com/qemu-project/qemu/-/raw/${commit}/tests/data/acpi/${path}"
        if ! echo "${hash}  ${file}.part" | shasum -a 256 -c --status; then
            echo "QEMU ${path} at ${commit} does not hash to the pinned ${hash}; nothing was stored" >&2
            rm -f "${file}.part"
            exit 1
        fi
        mv "${file}.part" "${file}"
    done < "{{ repo_root }}/acpi/tests/qemu-tables.sha256"

# Prepare the trusted root for `target` and lint the kernel and backend.
# Usage: just clippy-target riscv64gc-unknown-none-elf helios-riscv
clippy-target target package:
    #!/usr/bin/env bash
    set -euo pipefail
    out_dir="{{ repo_root }}/target/kernel-prebuild/{{ target }}/{{ default_profile }}"
    just kernel-keys "${out_dir}"
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    # Two invocations, for the same reason `check-target` uses explicit
    # features: cargo would otherwise unify helios-kernel's host defaults with
    # the backend's `wasmtime-bare-metal` selection.
    cargo_flags=()
    target_arg="{{ target }}"
    case "{{ target }}" in
        aarch64-unknown-none)
            cargo_flags+=({{ build_std_flag }})
            ;;
        x86_64-helios-none)
            cargo_flags+=({{ build_std_flag }} -Zjson-target-spec)
            target_arg="{{ repo_root }}/{{ x86_target_spec }}"
            ;;
    esac
    cargo clippy "${cargo_flags[@]}" \
        -p helios-kernel --no-default-features \
        --features wasmtime-bare-metal \
        --target "${target_arg}" -- -D warnings
    cargo clippy "${cargo_flags[@]}" \
        -p "{{ package }}" --target "${target_arg}" -- -D warnings
    cargo clippy "${cargo_flags[@]}" \
        -p helios --target "${target_arg}" -- -D warnings
    if [[ "{{ package }}" == helios-x86 ]]; then
        cargo clippy "${cargo_flags[@]}" \
            -p helios --features linux --target "${target_arg}" -- -D warnings
    fi

# Build the instrumented kernel image of docs/pgo.md for `arch` (aarch64,
# riscv64, x86-64) and stop there.
#
# The instrumented rustflags have exactly one definition, in the inspector,
# so what this builds and what a `--profile-generate` boot builds cannot
# drift. `vm` always wants an accelerator named; this recipe boots nothing,
# so the one named here means only "not a boot".
# Usage: just build-instrumented aarch64
build-instrumented arch:
    cargo run -p helios-inspector --quiet -- \
        vm --arch {{ arch }} --profile-generate build

# Build the PGO kernel image of docs/pgo.md for `arch` (aarch64, riscv64,
# x86-64) against `profile`, a merged `.profdata`, and stop there.
#
# The mirror of `build-instrumented`: the PGO rustflags have one
# definition, in the inspector, so what this builds and what a
# `--profile-use` boot builds cannot drift. The profile is an argument
# because a PGO kernel is only as good as the profile behind it, and the
# inspector refuses one this toolchain cannot read before cargo starts.
# `bench-suite.yml` uploads one as `helios-kernel-profdata`.
# Further arguments are `vm` options: the release workflow passes
# `--root-secret-key <file>` so the kernel it ships trusts the release key
# (docs/boot.md).
# Usage: just kernel-pgo-use x86-64 target/pgo/helios-kernel.profdata
kernel-pgo-use arch profile *vm_options:
    cargo run -p helios-inspector --quiet -- \
        vm --arch {{ arch }} --profile-use {{ profile }} {{ vm_options }} build

# Equivalent of AGENTS §7 required checks. Run before declaring a change complete.
check-all:
    just check-host
    just check-target aarch64-unknown-none helios-aarch64
    just check-target riscv64gc-unknown-none-elf helios-riscv
    just check-target x86_64-helios-none helios-x86
    just test-embedded-debugger

# Quick host-only check.
check-host:
    #!/usr/bin/env bash
    set -euo pipefail
    target="$(rustc -vV | sed -n 's/^host: //p')"
    if [[ -z "${target}" ]]; then
        echo "failed to detect rust host target" >&2
        exit 1
    fi
    out_dir="{{ repo_root }}/target/kernel-prebuild/${target}/{{ default_profile }}"
    just kernel-keys "${out_dir}"
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    cargo check \
        -p helios-kernel \
        -p helios \
        -p helios-component-manager \
        -p helios-hosted \
        -p helios-oci \
        -p helios-ops \
        -p helios-inspector-shell \
        -p helios-inspector \
        -p helios-nu \
        -p helios-wit-rpc \
        -p helios-compositor-render \
        -p helios-desktop-text-check
    cargo check -p helios-component-manager --features dynamic-components
    cargo check --manifest-path ops-py/Cargo.toml --all-targets --features extension-module

# Run hosted embedded-debugger smoke test.
test-embedded-debugger:
    #!/usr/bin/env bash
    set -euo pipefail
    target="$(rustc -vV | sed -n 's/^host: //p')"
    if [[ -z "${target}" ]]; then
        echo "failed to detect rust host target" >&2
        exit 1
    fi
    out_dir="{{ repo_root }}/target/kernel-prebuild/${target}/{{ default_profile }}"
    {{ cli }} kernel-prebuild \
        --out-dir "${out_dir}" \
        --target "${target}" \
        --profile "{{ default_profile }}" \
        --cargo cargo \
        --boot-program inspector-host \
        --boot-program inspector-tls \
        --boot-program inspector-worker \
        --no-compiler-plugin
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    export HELIOS_BOOTFS="${out_dir}/helios-bootfs"
    cargo nextest run -p helios-hosted --no-capture init_program::tests::embedded_debugger_

# Compile the test binary `test-embedded-debugger` runs and run nothing; CI
# runs it while the guest wasm is still building, which the test reads when
# it runs and the compile does not.
warm-test-embedded-debugger:
    #!/usr/bin/env bash
    set -euo pipefail
    target="$(rustc -vV | sed -n 's/^host: //p')"
    out_dir="{{ repo_root }}/target/kernel-prebuild/${target}/{{ default_profile }}"
    just kernel-keys "${out_dir}"
    export HELIOS_KERNEL_ROOT_PUBLIC_KEY="${out_dir}/helios-root-public.key"
    export HELIOS_BOOTFS="${out_dir}/helios-bootfs"
    cargo nextest run --no-run -p helios-hosted

# Stage and verify the WASI/WASIX tooling artifacts under `artifacts/`.
wasi-tools-build *args:
    {{ cli }} wasi-tools build {{ args }}

# Run the local WASI/WASIX smoke suite through `helios-inspector`.
wasi-tools-smoke *args:
    {{ cli }} wasi-tools smoke {{ args }}

# Run the Helios WASI workload benchmark suite.
bench-workload *args:
    {{ cli }} bench workload {{ args }}

# Run the in-kernel compiler AOT benchmark.
bench-aot *args:
    {{ cli }} bench aot {{ args }}

# Cross-build Linux-native benchmark counterparts for a guest architecture.
bench-native *args:
    {{ cli }} bench native {{ args }}

# Unit tests and lint of the benchmark-suite tooling (tools/bench); no benchmark runs.
check-bench-tools:
    #!/usr/bin/env bash
    set -euo pipefail
    cd "{{ repo_root }}/tools/bench"
    uv sync --quiet
    uv run ruff check .
    uv run ruff format --check .
    uv run pytest -q

# Sign a built macOS `helios` binary with a stable code-signing identity and
# identifier (`cool.lexo.helios`) so `login.keychain-db` binds Touch ID items
# to the certificate's Team ID instead of a per-build ad-hoc CDHash.
# Resolves identity from the `identity` arg, `HELIOS_CODESIGN_IDENTITY`, or the
# sole valid code-signing certificate in the user's keychain.
sign-helios binary="target/release/helios" identity="":
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "$(uname -s)" != "Darwin" ]]; then
        echo "sign-helios is only supported on macOS" >&2
        exit 1
    fi
    bin="{{ binary }}"
    if [[ ! -f "${bin}" ]]; then
        echo "binary not found: ${bin}" >&2
        exit 1
    fi
    resolved="{{ identity }}"
    if [[ -z "${resolved}" ]]; then
        resolved="${HELIOS_CODESIGN_IDENTITY:-}"
    fi
    if [[ -z "${resolved}" ]]; then
        identities=()
        while IFS= read -r line; do
            if [[ -n "${line}" ]]; then
                identities+=("${line}")
            fi
        done < <(
            security find-identity -v -p codesigning \
                | sed -n 's/^[[:space:]]*[0-9][0-9]*)[[:space:]]\([0-9A-F]\{40\}\)[[:space:]]"\(.*\)"$/\1\t\2/p'
        )
        if [[ "${#identities[@]}" -eq 0 ]]; then
            echo "no valid macOS code-signing identity found; install an Apple Development or Developer ID certificate, or pass identity=<SHA1-or-name>" >&2
            exit 1
        elif [[ "${#identities[@]}" -gt 1 ]]; then
            echo "multiple macOS code-signing identities found; pass identity=<SHA1-or-name> or set HELIOS_CODESIGN_IDENTITY:" >&2
            printf '  %s\n' "${identities[@]}" >&2
            exit 1
        fi
        resolved="${identities[0]%%$'\t'*}"
    fi
    codesign --force --sign "${resolved}" --identifier cool.lexo.helios "${bin}"
    codesign --verify --strict "${bin}"
    codesign -dvv "${bin}" 2>&1 | grep -E '^(Executable|Identifier|TeamIdentifier|Authority)='

# Build `helios` (`helios-inspector`) and sign it on macOS with a stable
# code-signing identity so Touch ID Keychain items survive rebuilds.
build-helios-signed profile="release" identity="":
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{ profile }}" in
        release)
            cargo build --release -p helios-inspector
            bin="{{ repo_root }}/target/release/helios"
            ;;
        debug)
            cargo build -p helios-inspector
            bin="{{ repo_root }}/target/debug/helios"
            ;;
        *)
            cargo build --profile "{{ profile }}" -p helios-inspector
            bin="{{ repo_root }}/target/{{ profile }}/helios"
            ;;
    esac
    just sign-helios "${bin}" "{{ identity }}"
