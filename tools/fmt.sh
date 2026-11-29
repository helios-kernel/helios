#!/usr/bin/env bash
# Runs rustfmt over this workspace's own crates and the standalone Rust crates
# outside the workspace (`ops-py` and `tools/wasi-apps/*`).
#
# Deliberately not `cargo fmt --all`: cargo-fmt's `--all` also formats
# every local path-based dependency, which reaches into the vendored
# `../wasmtime` checkout. That tree tracks upstream and is not ours to
# reformat, so the workspace package list is taken from
# `cargo metadata --no-deps` instead. Extra arguments are passed through to
# `cargo fmt`, so `tools/fmt.sh --check` is the gate and `tools/fmt.sh` is the
# fixer.
set -euo pipefail

cd "$(dirname "$0")/.."

packages=()
workspace_manifests=()
while IFS=$'\t' read -r name manifest; do
    packages+=(-p "${name}")
    workspace_manifests+=("${manifest}")
done < <(cargo metadata --no-deps --format-version 1 | python3 -c '
import json
import os
import sys

data = json.load(sys.stdin)
root = data["workspace_root"]
for package in data["packages"]:
    rel = os.path.relpath(package["manifest_path"], root)
    print(package["name"] + "\t" + rel)
')

if [[ ${#packages[@]} -eq 0 ]]; then
    echo "cargo metadata reported no workspace packages" >&2
    exit 1
fi

cargo fmt "${packages[@]}" "$@"

for manifest in tools/wasi-apps/*/Cargo.toml; do
    is_member=0
    for ws_manifest in "${workspace_manifests[@]}"; do
        if [[ "${manifest}" == "${ws_manifest}" ]]; then
            is_member=1
            break
        fi
    done
    if [[ "${is_member}" -eq 0 ]]; then
        cargo fmt --manifest-path "${manifest}" "$@"
    fi
done

exec cargo fmt --manifest-path ops-py/Cargo.toml "$@"
