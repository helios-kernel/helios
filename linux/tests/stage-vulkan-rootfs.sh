#!/usr/bin/env bash
# Builds the dynamically linked Linux Vulkan compute test and stages a minimal
# bootfs root containing Mesa's libvulkan_virtio.so, libvulkan.so.1, libdrm.so.2,
# glibc dynamic linker, and their runtime shared library closure for
# `helios vm --kernel-feature linux --bootfs-root`.
#
# Usage: stage-vulkan-rootfs.sh <output directory>
set -euo pipefail
cd "$(dirname "$0")/../.."

out="${1:?bootfs output directory required}"
mkdir -p "$out/linux" "$out/lib64" "$out/usr/lib/x86_64-linux-gnu" "$out/usr/share/vulkan/icd.d"
cp -R programs/init/bootfs/. "$out/"

gcc -O2 -Wall -Wextra -o "$out/linux/vulkan-compute" linux/tests/vulkan-compute.c -lvulkan

# Locate Mesa's virtio-gpu Venus ICD and shared library on the host.
icd_src="$(find /usr/share/vulkan/icd.d -maxdepth 1 -name 'virtio_icd*.json' -print -quit)"
if [[ -z "$icd_src" ]]; then
    echo "stage-vulkan-rootfs: virtio_icd*.json not found under /usr/share/vulkan/icd.d" >&2
    exit 1
fi
virtio_so="$(python3 - "$icd_src" <<'PY'
import json, os, sys
doc = json.load(open(sys.argv[1]))
lib = doc["ICD"]["library_path"]
if os.path.isabs(lib) and os.path.exists(lib):
    print(lib)
else:
    for d in ("/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu", "/usr/lib64"):
        cand = os.path.join(d, lib)
        if os.path.exists(cand):
            print(cand)
            break
PY
)"
if [[ -z "$virtio_so" || ! -f "$virtio_so" ]]; then
    echo "stage-vulkan-rootfs: libvulkan_virtio.so not found (from $icd_src)" >&2
    exit 1
fi

# Copy the dynamic linker at its PT_INTERP path.
interp="$(readelf -l "$out/linux/vulkan-compute" | sed -n 's/.*Requesting program interpreter: \(.*\)\]/\1/p')"
if [[ -z "$interp" || ! -f "$interp" ]]; then
    echo "stage-vulkan-rootfs: dynamic linker not found ($interp)" >&2
    exit 1
fi
mkdir -p "$out$(dirname "$interp")"
cp -L "$interp" "$out$interp"
chmod 755 "$out$interp"

# Copy libvulkan_virtio.so and every transitive shared library needed by both
# the Vulkan test binary and Mesa's Venus ICD into /usr/lib/x86_64-linux-gnu.
cp -L "$virtio_so" "$out/usr/lib/x86_64-linux-gnu/libvulkan_virtio.so"
python3 - "$out/linux/vulkan-compute" "$virtio_so" "$out/usr/lib/x86_64-linux-gnu" <<'PY'
import os, re, shutil, subprocess, sys

roots = [sys.argv[1], sys.argv[2]]
dest_dir = sys.argv[3]
seen = set()
queue = list(roots)
pat = re.compile(r"^\s*(\S+)\s+=>\s+(\S+)\s+\(0x")

while queue:
    target = queue.pop()
    out = subprocess.check_output(["ldd", target], text=True)
    for line in out.splitlines():
        m = pat.match(line)
        if not m:
            continue
        soname = os.path.basename(m.group(1))
        src = m.group(2)
        if not os.path.exists(src):
            continue
        dst = os.path.join(dest_dir, soname)
        if soname not in seen:
            seen.add(soname)
            shutil.copy2(os.path.realpath(src), dst)
            queue.append(os.path.realpath(src))
PY

# Emit a self-contained Venus ICD manifest pointing directly at the staged
# libvulkan_virtio.so path so the Vulkan loader never needs ldconfig cache.
python3 - "$icd_src" "$out/usr/share/vulkan/icd.d/virtio_icd.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
doc["ICD"]["library_path"] = "/usr/lib/x86_64-linux-gnu/libvulkan_virtio.so"
with open(sys.argv[2], "w") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
PY

echo "stage-vulkan-rootfs: staged $(find "$out/usr/lib/x86_64-linux-gnu" -type f | wc -l) shared libraries ($(du -sh "$out" | cut -f1))"
