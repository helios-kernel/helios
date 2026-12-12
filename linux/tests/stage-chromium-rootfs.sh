#!/usr/bin/env bash
# Stages a minimal, self-contained headless Chromium/Chrome rootfs (browser
# binary, transitive shared library closure, dynamic linker PT_INTERP,
# NSS/NSPR modules, fontconfig + minimal TTF font + fonts.conf, CA certs,
# /etc/{resolv.conf,hosts,nsswitch.conf,passwd,group}, /bin/sh, and a small
# test harness) into a directory or disk image (btrfs or erofs) for mounting
# into a Helios `LinuxContainer`.
#
# Usage:
#   stage-chromium-rootfs.sh [options] <output>
#
# Options:
#   --chrome <path>          Explicit Chrome/Chromium binary, wrapper, or dir
#   --format <dir|btrfs|erofs>  Output format (default: dir)
#   --size <size>            Image size for btrfs (e.g. 768M; default: auto)
#   --no-verify              Skip host self-containment verification
#   --verify-only <dir>      Verify an already-staged rootfs directory
#   -h, --help               Show this help message
set -euo pipefail
cd "$(dirname "$0")/../.."

usage() {
    sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'
}

is_elf_file() {
    local path="$1"
    [[ -f "$path" && -r "$path" ]] || return 1
    local magic
    magic="$(dd if="$path" bs=4 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')"
    [[ "$magic" == "7f454c46" ]]
}

resolve_elf_browser() {
    local cand="$1"
    if [[ -d "$cand" ]]; then
        for name in chrome chromium chromium-browser headless_shell; do
            if is_elf_file "$cand/$name"; then
                readlink -f "$cand/$name"
                return 0
            fi
        done
        return 1
    fi

    [[ -e "$cand" ]] || return 1
    local real
    real="$(readlink -f "$cand")"
    if is_elf_file "$real"; then
        printf '%s\n' "$real"
        return 0
    fi

    # Handle wrapper scripts (e.g., /opt/google/chrome/google-chrome,
    # /opt/.devin/google-chrome.sh, /usr/bin/chromium).
    local real_dir
    real_dir="$(dirname "$real")"
    for sibling in chrome chromium chromium-browser headless_shell; do
        if is_elf_file "$real_dir/$sibling"; then
            readlink -f "$real_dir/$sibling"
            return 0
        fi
    done

    if grep -q '/opt/.devin/chrome' "$real" 2>/dev/null; then
        local devin_bin
        devin_bin="$(ls /opt/.devin/chrome/chrome/linux-*/chrome-linux64/chrome 2>/dev/null | sort -V | tail -n 1 || true)"
        if [[ -n "$devin_bin" ]] && is_elf_file "$devin_bin"; then
            readlink -f "$devin_bin"
            return 0
        fi
    fi

    local exec_target
    exec_target="$(python3 - "$real" <<'PY'
import os, re, sys
text = open(sys.argv[1], errors="ignore").read()
for m in re.finditer(r'exec\s+"?([^"\s]+)"?', text):
    cand = m.group(1)
    if cand.startswith("/") and os.path.isfile(cand):
        print(cand)
        break
PY
)"
    if [[ -n "$exec_target" ]] && is_elf_file "$exec_target"; then
        readlink -f "$exec_target"
        return 0
    fi

    return 1
}

discover_chrome() {
    local explicit="${1:-}"
    if [[ -n "$explicit" ]]; then
        resolve_elf_browser "$explicit" && return 0
        echo "stage-chromium-rootfs: --chrome '$explicit' is not a valid ELF Chrome/Chromium binary" >&2
        return 1
    fi

    if [[ -n "${CHROME_BIN:-}" ]]; then
        resolve_elf_browser "$CHROME_BIN" && return 0
        echo "stage-chromium-rootfs: CHROME_BIN='$CHROME_BIN' is not a valid ELF Chrome/Chromium binary" >&2
        return 1
    fi

    local candidates=()
    local devin_bin
    devin_bin="$(ls /opt/.devin/chrome/chrome/linux-*/chrome-linux64/chrome 2>/dev/null | sort -V | tail -n 1 || true)"
    if [[ -n "$devin_bin" ]]; then
        candidates+=("$devin_bin")
    fi

    candidates+=(
        /opt/google/chrome/chrome
        /usr/bin/google-chrome-stable
        /usr/bin/google-chrome
        /usr/lib/chromium/chromium
        /usr/lib/chromium-browser/chromium-browser
        /usr/bin/chromium
        /usr/bin/chromium-browser
    )

    local pw
    for pw in \
        "${HOME:-/root}/.cache/ms-playwright"/chromium-*/chrome-linux*/chrome \
        /root/.cache/ms-playwright/chromium-*/chrome-linux*/chrome \
        /ms-playwright/chromium-*/chrome-linux*/chrome; do
        [[ -e "$pw" ]] && candidates+=("$pw")
    done

    local cand resolved
    for cand in "${candidates[@]}"; do
        if resolved="$(resolve_elf_browser "$cand" 2>/dev/null)"; then
            printf '%s\n' "$resolved"
            return 0
        fi
    done

    for cmd in google-chrome-stable google-chrome chromium chromium-browser chrome; do
        if cand="$(command -v "$cmd" 2>/dev/null)"; then
            if resolved="$(resolve_elf_browser "$cand" 2>/dev/null)"; then
                printf '%s\n' "$resolved"
                return 0
            fi
        fi
    done

    echo "stage-chromium-rootfs: could not locate a Linux ELF Chrome/Chromium binary; pass --chrome <path>" >&2
    return 1
}

write_smoke_html() {
    local dst="$1"
    cat > "$dst" <<'HTML'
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
}

verify_staged_rootfs() {
    local rootfs="$1"
    rootfs="$(readlink -f "$rootfs")"

    echo "stage-chromium-rootfs: verifying staged rootfs at $rootfs"

    local req
    for req in \
        "opt/chromium/chrome" \
        "bin/dash" \
        "bin/sh" \
        "etc/fonts/fonts.conf" \
        "etc/ssl/certs/ca-certificates.crt" \
        "etc/resolv.conf" \
        "etc/hosts" \
        "etc/nsswitch.conf" \
        "etc/passwd" \
        "etc/group" \
        "etc/machine-id" \
        "usr/local/bin/chromium-smoke.sh" \
        "usr/local/share/chromium-smoke/test.html"; do
        if [[ ! -e "$rootfs/$req" ]]; then
            echo "stage-chromium-rootfs: missing required staged path: $req" >&2
            return 1
        fi
    done

    if [[ -z "$(find "$rootfs/usr/share/fonts" -type f -name '*.ttf' -print -quit)" ]]; then
        echo "stage-chromium-rootfs: no .ttf font staged under usr/share/fonts" >&2
        return 1
    fi

    local interp
    interp="$(readelf -l "$rootfs/opt/chromium/chrome" | sed -n 's/.*Requesting program interpreter: \(.*\)\]/\1/p')"
    if [[ -z "$interp" || ! -x "$rootfs$interp" ]]; then
        echo "stage-chromium-rootfs: staged PT_INTERP missing or not executable ($interp)" >&2
        return 1
    fi

    # Static DT_NEEDED closure check inside the staged rootfs (never consulting host dirs).
    python3 - "$rootfs" <<'PY'
import os, re, subprocess, sys

rootfs = sys.argv[1]
lib_dirs = [
    os.path.join(rootfs, "opt/chromium"),
    os.path.join(rootfs, "usr/lib/x86_64-linux-gnu"),
    os.path.join(rootfs, "usr/lib/x86_64-linux-gnu/nss"),
    os.path.join(rootfs, "lib64"),
]

available = {}
for d in lib_dirs:
    if not os.path.isdir(d):
        continue
    for entry in os.listdir(d):
        p = os.path.join(d, entry)
        if os.path.isfile(p) or os.path.islink(p):
            available.setdefault(entry, p)

roots = [
    os.path.join(rootfs, "opt/chromium/chrome"),
    os.path.join(rootfs, "bin/dash"),
]
for d in lib_dirs:
    if os.path.isdir(d):
        for entry in sorted(os.listdir(d)):
            p = os.path.join(d, entry)
            if os.path.isfile(p) and (".so" in entry or entry == "chrome_crashpad_handler"):
                roots.append(p)

needed_re = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")
checked = set()
missing = []
queue = list(roots)

while queue:
    path = queue.pop()
    real = os.path.realpath(path)
    if real in checked:
        continue
    checked.add(real)
    out = subprocess.check_output(["readelf", "-d", real], text=True, stderr=subprocess.DEVNULL)
    for line in out.splitlines():
        m = needed_re.search(line)
        if not m:
            continue
        soname = m.group(1)
        if soname.startswith("linux-vdso"):
            continue
        if soname not in available:
            missing.append((os.path.relpath(path, rootfs), soname))
        else:
            target = available[soname]
            if os.path.realpath(target) not in checked:
                queue.append(target)

if missing:
    for owner, soname in missing:
        print(f"MISSING DT_NEEDED: {soname} (needed by {owner})", file=sys.stderr)
    sys.exit(1)

print(f"stage-chromium-rootfs: verified {len(checked)} ELF objects, zero missing DT_NEEDED entries")
PY

    # Ask the staged dynamic linker itself to resolve chrome with ONLY staged dirs.
    local staged_ld_list
    staged_ld_list="$("$rootfs$interp" --library-path "$rootfs/opt/chromium:$rootfs/usr/lib/x86_64-linux-gnu:$rootfs/usr/lib/x86_64-linux-gnu/nss" --list "$rootfs/opt/chromium/chrome")"
    if grep -q 'not found' <<< "$staged_ld_list"; then
        echo "stage-chromium-rootfs: staged ld.so reported unresolved libraries:" >&2
        grep 'not found' <<< "$staged_ld_list" >&2
        return 1
    fi

    # Live host smoke verification against a local HTTP server (if x86_64 Linux).
    if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
        echo "stage-chromium-rootfs: skipping host execution check on $(uname -s)/$(uname -m)"
        return 0
    fi

    local srv_dir
    srv_dir="$(mktemp -d)"
    cp "$rootfs/usr/local/share/chromium-smoke/test.html" "$srv_dir/test.html"
    python3 -c '
import http.server, sys
class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=sys.argv[1], **kwargs)
    def log_message(self, *args):
        pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
with open(sys.argv[2], "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
' "$srv_dir" "$srv_dir/port" </dev/null >/dev/null 2>&1 &
    local srv_pid=$!
    cleanup_verify() {
        kill "$srv_pid" 2>/dev/null || true
        wait "$srv_pid" 2>/dev/null || true
        rm -rf "$srv_dir"
    }
    trap cleanup_verify RETURN

    for _ in $(seq 1 50); do
        [[ -s "$srv_dir/port" ]] && break
        sleep 0.1
    done
    if [[ ! -s "$srv_dir/port" ]]; then
        echo "stage-chromium-rootfs: local HTTP server failed to start" >&2
        return 1
    fi
    local port
    port="$(cat "$srv_dir/port")"
    local url="http://127.0.0.1:${port}/test.html"
    local dom_out="$srv_dir/dom.html"
    local err_out="$srv_dir/chrome.err"
    local smoke_rc=0

    # Prefer a full user-namespace chroot so the binary cannot see host /usr, /lib, or /etc.
    if unshare --user --map-root-user --mount --pid --fork true 2>/dev/null; then
        timeout -k 5 60 unshare --user --map-root-user --mount --pid --fork bash -c '
            set -euo pipefail
            rootfs="$1"
            url="$2"
            (mount --bind "$rootfs" "$rootfs" && mount -o remount,ro,bind "$rootfs") 2>/dev/null || true
            mount -t proc proc "$rootfs/proc"
            mount -t tmpfs tmpfs "$rootfs/tmp"
            mount -t tmpfs tmpfs "$rootfs/dev/shm"
            for dev in null zero urandom random tty; do
                mount --bind "/dev/$dev" "$rootfs/dev/$dev"
            done
            exec chroot "$rootfs" /usr/local/bin/chromium-smoke.sh "$url"
        ' _ "$rootfs" "$url" > "$dom_out" 2> "$err_out" || smoke_rc=$?
        if [[ "$smoke_rc" -ne 0 ]]; then
            echo "stage-chromium-rootfs: host isolated chroot smoke failed (rc=$smoke_rc)" >&2
            cat "$err_out" >&2 || true
            return "$smoke_rc"
        fi
        echo "stage-chromium-rootfs: host isolated chroot smoke passed"
    elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
        timeout -k 5 60 sudo unshare --mount --pid --fork bash -c '
            set -euo pipefail
            rootfs="$1"
            url="$2"
            cleanup() {
                for dev in tty random urandom zero null; do
                    umount -l "$rootfs/dev/$dev" 2>/dev/null || true
                done
                umount -l "$rootfs/dev/shm" 2>/dev/null || true
                umount -l "$rootfs/tmp" 2>/dev/null || true
                umount -l "$rootfs/proc" 2>/dev/null || true
                umount -l "$rootfs" 2>/dev/null || true
            }
            trap cleanup EXIT
            mount --make-rprivate /
            mount --bind "$rootfs" "$rootfs"
            mount -o remount,ro,bind "$rootfs"
            mount -t proc proc "$rootfs/proc"
            mount -t tmpfs tmpfs "$rootfs/tmp"
            mount -t tmpfs tmpfs "$rootfs/dev/shm"
            for dev in null zero urandom random tty; do
                mount --bind "/dev/$dev" "$rootfs/dev/$dev"
            done
            chroot "$rootfs" /usr/local/bin/chromium-smoke.sh "$url"
        ' _ "$rootfs" "$url" > "$dom_out" 2> "$err_out" || smoke_rc=$?
        if [[ "$smoke_rc" -ne 0 ]]; then
            echo "stage-chromium-rootfs: host sudo chroot smoke failed (rc=$smoke_rc)" >&2
            cat "$err_out" >&2 || true
            return "$smoke_rc"
        fi
        echo "stage-chromium-rootfs: host sudo chroot smoke passed"
    else
        # Fallback when AppArmor blocks unprivileged userns and sudo is unavailable:
        # invoke the staged dynamic linker with staged libraries, fontconfig, and CA certs.
        local ud="$srv_dir/ud"
        mkdir -p "$ud"
        FONTCONFIG_PATH="$rootfs/etc/fonts" \
        FONTCONFIG_FILE="$rootfs/etc/fonts/fonts.conf" \
        SSL_CERT_FILE="$rootfs/etc/ssl/certs/ca-certificates.crt" \
        HOME="$srv_dir" \
        TMPDIR="$srv_dir" \
        timeout 60 "$rootfs$interp" \
            --library-path "$rootfs/opt/chromium:$rootfs/usr/lib/x86_64-linux-gnu:$rootfs/usr/lib/x86_64-linux-gnu/nss" \
            "$rootfs/opt/chromium/chrome" \
            --headless --no-sandbox --disable-gpu --disable-dbus \
            --no-first-run --no-default-browser-check \
            --user-data-dir="$ud" --dump-dom "$url" \
            > "$dom_out" 2> "$err_out" || smoke_rc=$?
        if [[ "$smoke_rc" -ne 0 ]]; then
            echo "stage-chromium-rootfs: host staged ld.so smoke failed (rc=$smoke_rc)" >&2
            cat "$err_out" >&2 || true
            return "$smoke_rc"
        fi
        echo "stage-chromium-rootfs: host staged ld.so smoke passed (chroot unavailable)"
    fi

    if ! grep -Fq 'js-ok:1,4,9,16' "$dom_out" || ! grep -Fq 'wasm-ok:42' "$dom_out"; then
        echo "stage-chromium-rootfs: DOM verification failed!" >&2
        echo "--- stdout ---" >&2
        cat "$dom_out" >&2
        echo "--- stderr ---" >&2
        cat "$err_out" >&2
        return 1
    fi
    echo "stage-chromium-rootfs: verified JS marker (js-ok:1,4,9,16) and Wasm marker (wasm-ok:42)"
}

normalize_stage_permissions() {
    local stage="$1"
    chmod -R u+rwX,go+rX "$stage"
    chmod 1777 "$stage/tmp" "$stage/var/tmp" "$stage/dev/shm"
}

stage_tree() {
    local chrome_elf="$1"
    local stage="$2"
    local chrome_dir
    chrome_dir="$(dirname "$chrome_elf")"

    mkdir -p \
        "$stage/bin" \
        "$stage/dev/shm" \
        "$stage/etc/fonts/conf.d" \
        "$stage/etc/ssl/certs" \
        "$stage/home" \
        "$stage/lib" \
        "$stage/lib64" \
        "$stage/opt/chromium/locales" \
        "$stage/proc" \
        "$stage/root" \
        "$stage/run" \
        "$stage/sys" \
        "$stage/tmp" \
        "$stage/usr/bin" \
        "$stage/usr/lib/x86_64-linux-gnu/nss" \
        "$stage/usr/local/bin" \
        "$stage/usr/local/share/chromium-smoke" \
        "$stage/usr/share/fonts/truetype" \
        "$stage/var/cache/fontconfig" \
        "$stage/var/tmp"

    for dev in null zero urandom random tty; do
        : > "$stage/dev/$dev"
    done
    chmod 1777 "$stage/tmp" "$stage/var/tmp" "$stage/dev/shm"

    # Stage Chromium/Chrome ELF binary and required companion runtime files.
    cp -L "$chrome_elf" "$stage/opt/chromium/chrome"
    chmod 0755 "$stage/opt/chromium/chrome"

    local item
    for item in \
        chrome_crashpad_handler \
        headless_shell \
        chrome_100_percent.pak \
        chrome_200_percent.pak \
        resources.pak \
        headless_lib_data.pak \
        headless_lib_strings.pak \
        icudtl.dat \
        v8_context_snapshot.bin \
        snapshot_blob.bin \
        natives_blob.bin \
        libEGL.so \
        libGLESv2.so \
        libvk_swiftshader.so \
        libvulkan.so.1 \
        vk_swiftshader_icd.json \
        liboptimization_guide_internal.so \
        libffmpeg.so; do
        if [[ -e "$chrome_dir/$item" ]]; then
            cp -L "$chrome_dir/$item" "$stage/opt/chromium/$item"
        fi
    done
    for item in chrome_crashpad_handler headless_shell; do
        if [[ -f "$stage/opt/chromium/$item" ]]; then
            chmod 0755 "$stage/opt/chromium/$item"
        fi
    done

    if [[ -d "$chrome_dir/resources" && -r "$chrome_dir/resources" && -x "$chrome_dir/resources" ]]; then
        python3 - "$chrome_dir/resources" "$stage/opt/chromium/resources" <<'PY'
import os, shutil, sys

src_root, dst_root = sys.argv[1], sys.argv[2]

def ignore_unreadable(dirpath, names):
    ignored = []
    for name in names:
        p = os.path.join(dirpath, name)
        if not os.access(p, os.R_OK):
            ignored.append(name)
        elif os.path.isdir(p) and not os.access(p, os.X_OK):
            ignored.append(name)
    return ignored

shutil.copytree(
    src_root,
    dst_root,
    symlinks=False,
    ignore=ignore_unreadable,
    dirs_exist_ok=True,
)
PY
    fi
    if [[ -f "$chrome_dir/locales/en-US.pak" ]]; then
        cp -L "$chrome_dir/locales/en-US.pak" "$stage/opt/chromium/locales/en-US.pak"
    elif [[ -d "$chrome_dir/locales" ]]; then
        local first_pak
        first_pak="$(find "$chrome_dir/locales" -maxdepth 1 -name '*.pak' -print -quit || true)"
        if [[ -n "$first_pak" ]]; then
            cp -L "$first_pak" "$stage/opt/chromium/locales/$(basename "$first_pak")"
        fi
    fi

    ln -sfn /opt/chromium/chrome "$stage/usr/bin/chromium"
    ln -sfn /opt/chromium/chrome "$stage/usr/bin/google-chrome"

    # Stage /bin/dash + /bin/sh for running in-container test scripts.
    local shell_bin="/bin/dash"
    if [[ ! -x "$shell_bin" ]]; then
        shell_bin="$(readlink -f /bin/sh)"
    fi
    if ! is_elf_file "$shell_bin"; then
        echo "stage-chromium-rootfs: host shell $shell_bin is not an ELF binary" >&2
        return 1
    fi
    cp -L "$shell_bin" "$stage/bin/dash"
    chmod 0755 "$stage/bin/dash"
    ln -sfn dash "$stage/bin/sh"

    # Copy the dynamic linker at its exact PT_INTERP path.
    local interp
    interp="$(readelf -l "$stage/opt/chromium/chrome" | sed -n 's/.*Requesting program interpreter: \(.*\)\]/\1/p')"
    if [[ -z "$interp" || ! -f "$interp" ]]; then
        echo "stage-chromium-rootfs: dynamic linker not found ($interp)" >&2
        return 1
    fi
    mkdir -p "$stage$(dirname "$interp")"
    cp -L "$interp" "$stage$interp"
    chmod 0755 "$stage$interp"

    # Copy transitive shared library closure + runtime-dlopen'd NSS/NSPR and
    # glibc NSS modules.
    python3 - "$stage" "$chrome_dir" "$interp" <<'PY'
import os, re, shutil, subprocess, sys

stage = sys.argv[1]
chrome_dir = os.path.realpath(sys.argv[2])
interp_real = os.path.realpath(sys.argv[3])
dest_lib = os.path.join(stage, "usr/lib/x86_64-linux-gnu")
dest_nss = os.path.join(dest_lib, "nss")

roots = [
    os.path.join(stage, "opt/chromium/chrome"),
    os.path.join(stage, "bin/dash"),
]
for entry in sorted(os.listdir(os.path.join(stage, "opt/chromium"))):
    p = os.path.join(stage, "opt/chromium", entry)
    if os.path.isfile(p) and (".so" in entry or entry == "chrome_crashpad_handler"):
        roots.append(p)

search_dirs = [
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/lib64",
    "/usr/lib64",
]

# Runtime-dlopen'd NSS crypto modules + .chk files.
nss_dirs = [
    "/usr/lib/x86_64-linux-gnu/nss",
    "/lib/x86_64-linux-gnu/nss",
    "/usr/lib64/nss",
]
for d in nss_dirs:
    if not os.path.isdir(d):
        continue
    for name in sorted(os.listdir(d)):
        if name.endswith(".so") or name.endswith(".chk"):
            src = os.path.join(d, name)
            dst = os.path.join(dest_nss, name)
            if os.path.isfile(src) and not os.path.exists(dst):
                shutil.copy2(os.path.realpath(src), dst)
                if name.endswith(".so"):
                    roots.append(dst)

# Ubuntu 24.04+/26.04+ and some distros place NSS crypto modules directly under
# /usr/lib/x86_64-linux-gnu/ (or p11-kit/pkcs11) instead of .../nss/.
nss_crypto_files = [
    "libsoftokn3.so",
    "libsoftokn3.chk",
    "libfreebl3.so",
    "libfreebl3.chk",
    "libfreeblpriv3.so",
    "libfreeblpriv3.chk",
    "libnssdbm3.so",
    "libnssdbm3.chk",
    "libnssckbi.so",
]
nss_search_dirs = search_dirs + nss_dirs + [
    "/usr/lib/x86_64-linux-gnu/p11-kit",
    "/usr/lib/x86_64-linux-gnu/pkcs11",
]
for name in nss_crypto_files:
    for d in nss_search_dirs:
        cand = os.path.join(d, name)
        if os.path.isfile(cand):
            dst = os.path.join(dest_lib, name)
            if not os.path.exists(dst):
                shutil.copy2(os.path.realpath(cand), dst)
            if name.endswith(".so") and dst not in roots:
                roots.append(dst)
            break

if not (
    os.path.isfile(os.path.join(dest_lib, "libsoftokn3.so"))
    or os.path.isfile(os.path.join(dest_nss, "libsoftokn3.so"))
):
    raise SystemExit("stage-chromium-rootfs: libsoftokn3.so not found in NSS or system library directories")

# Runtime-dlopen'd glibc NSS + resolver + libgcc_s / libstdc++ helpers.
runtime_libs = [
    "libnss_files.so.2",
    "libnss_dns.so.2",
    "libnss_compat.so.2",
    "libresolv.so.2",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "libpci.so.3",
]
for name in runtime_libs:
    for d in search_dirs:
        cand = os.path.join(d, name)
        if os.path.exists(cand):
            dst = os.path.join(dest_lib, name)
            if not os.path.exists(dst):
                shutil.copy2(os.path.realpath(cand), dst)
                roots.append(dst)
            break

env = os.environ.copy()
ld_paths = [chrome_dir, "/usr/lib/x86_64-linux-gnu", "/lib/x86_64-linux-gnu"]
if env.get("LD_LIBRARY_PATH"):
    ld_paths.append(env["LD_LIBRARY_PATH"])
env["LD_LIBRARY_PATH"] = ":".join(ld_paths)

pat = re.compile(r"^\s*(\S+)\s+=>\s+(\S+)\s+\(0x")
seen = set()
queue = list(roots)

while queue:
    target = queue.pop()
    out = subprocess.check_output(["ldd", target], env=env, text=True)
    for line in out.splitlines():
        m = pat.match(line)
        if not m:
            continue
        soname = os.path.basename(m.group(1))
        src = m.group(2)
        if not os.path.exists(src):
            continue
        real_src = os.path.realpath(src)
        if real_src == interp_real:
            continue
        if os.path.dirname(real_src) == chrome_dir:
            # Already staged under /opt/chromium/.
            continue
        if soname not in seen:
            seen.add(soname)
            dst = os.path.join(dest_lib, soname)
            shutil.copy2(real_src, dst)
            queue.append(real_src)
PY

    ln -sfn ../usr/lib/x86_64-linux-gnu "$stage/lib/x86_64-linux-gnu"

    # Stage minimal TTF font(s) + self-contained fontconfig configuration.
    local sans_font=""
    local cand_font
    for cand_font in \
        /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf \
        /usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf \
        /usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf \
        /usr/share/fonts/truetype/freefont/FreeSans.ttf; do
        if [[ -f "$cand_font" ]]; then
            sans_font="$cand_font"
            break
        fi
    done
    if [[ -z "$sans_font" ]]; then
        sans_font="$(find /usr/share/fonts -type f -name '*.ttf' 2>/dev/null | sort | head -n 1 || true)"
    fi
    if [[ -z "$sans_font" || ! -f "$sans_font" ]]; then
        echo "stage-chromium-rootfs: no TTF font found under /usr/share/fonts" >&2
        return 1
    fi
    cp -L "$sans_font" "$stage/usr/share/fonts/truetype/default.ttf"

    local mono_font=""
    for cand_font in \
        /usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf \
        /usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf \
        /usr/share/fonts/truetype/freefont/FreeMono.ttf; do
        if [[ -f "$cand_font" ]]; then
            mono_font="$cand_font"
            break
        fi
    done
    if [[ -n "$mono_font" ]]; then
        cp -L "$mono_font" "$stage/usr/share/fonts/truetype/mono.ttf"
    fi

    cat > "$stage/etc/fonts/fonts.conf" <<'XML'
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <dir>/usr/share/fonts</dir>
  <cachedir>/tmp</cachedir>
  <config>
    <rescan><int>0</int></rescan>
  </config>
</fontconfig>
XML

    # Stage CA bundle.
    local ca_src=""
    for cand_ca in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
        if [[ -f "$cand_ca" ]]; then
            ca_src="$cand_ca"
            break
        fi
    done
    if [[ -z "$ca_src" ]]; then
        echo "stage-chromium-rootfs: CA certificate bundle not found" >&2
        return 1
    fi
    cp -L "$ca_src" "$stage/etc/ssl/certs/ca-certificates.crt"
    chmod 0644 "$stage/etc/ssl/certs/ca-certificates.crt"

    # Stage minimal resolver and user/group files.
    printf 'nameserver 10.0.2.3\n' > "$stage/etc/resolv.conf"
    printf '127.0.0.1 localhost\n::1 localhost\n' > "$stage/etc/hosts"
    printf 'passwd: files\ngroup: files\nhosts: files dns\n' > "$stage/etc/nsswitch.conf"
    printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n' > "$stage/etc/passwd"
    printf 'root:x:0:\nnogroup:x:65534:\n' > "$stage/etc/group"
    printf '0123456789abcdef0123456789abcdef\n' > "$stage/etc/machine-id"

    write_smoke_html "$stage/usr/local/share/chromium-smoke/test.html"

    cat > "$stage/usr/local/bin/chromium-smoke.sh" <<'SH'
#!/bin/sh
set -eu

url="${1:-file:///usr/local/share/chromium-smoke/test.html}"
if [ $# -ge 1 ]; then
    shift
fi

profile_dir="/tmp/chromium-smoke-$$"

export HOME=/tmp
export TMPDIR=/tmp
export XDG_CONFIG_HOME=/tmp
export XDG_CACHE_HOME=/tmp
export FONTCONFIG_PATH=/etc/fonts
export FONTCONFIG_FILE=/etc/fonts/fonts.conf
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
export LD_LIBRARY_PATH="/opt/chromium:/usr/lib/x86_64-linux-gnu:/usr/lib/x86_64-linux-gnu/nss"

exec /opt/chromium/chrome \
    --headless \
    --no-sandbox \
    --disable-gpu \
    --disable-dbus \
    --no-first-run \
    --no-default-browser-check \
    --user-data-dir="$profile_dir" \
    --dump-dom \
    "$@" \
    "$url"
SH
    chmod 0755 "$stage/usr/local/bin/chromium-smoke.sh"
    normalize_stage_permissions "$stage"

    local lib_count
    lib_count="$(find "$stage/usr/lib/x86_64-linux-gnu" -type f -name '*.so*' | wc -l)"
    echo "stage-chromium-rootfs: staged $chrome_elf + $lib_count shared libraries ($(du -sh "$stage" | cut -f1))"
}

chrome_arg=""
format="dir"
btrfs_size=""
verify=1
verify_only_dir=""
out=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --chrome)
            chrome_arg="${2:?--chrome requires a path}"
            shift 2
            ;;
        --format)
            format="${2:?--format requires dir, btrfs, or erofs}"
            shift 2
            ;;
        --size)
            btrfs_size="${2:?--size requires a value like 768M}"
            shift 2
            ;;
        --no-verify)
            verify=0
            shift
            ;;
        --verify)
            verify=1
            shift
            ;;
        --verify-only)
            verify_only_dir="${2:?--verify-only requires a directory}"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "stage-chromium-rootfs: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
        *)
            if [[ -n "$out" ]]; then
                echo "stage-chromium-rootfs: unexpected extra argument: $1" >&2
                exit 2
            fi
            out="$1"
            shift
            ;;
    esac
done

if [[ -n "$verify_only_dir" ]]; then
    verify_staged_rootfs "$verify_only_dir"
    exit 0
fi

if [[ -z "$out" ]]; then
    echo "stage-chromium-rootfs: output path required" >&2
    usage >&2
    exit 2
fi

case "$format" in
    dir|btrfs|erofs) ;;
    *)
        echo "stage-chromium-rootfs: unsupported --format '$format' (expected dir, btrfs, or erofs)" >&2
        exit 2
        ;;
esac

chrome_elf="$(discover_chrome "$chrome_arg")"
echo "stage-chromium-rootfs: using browser $chrome_elf"

if [[ "$format" == "dir" ]]; then
    stage_tree "$chrome_elf" "$out"
    if [[ "$verify" -eq 1 ]]; then
        verify_staged_rootfs "$out"
    fi
    exit 0
fi

tmp_stage="$(mktemp -d)"
trap 'rm -rf "$tmp_stage"' EXIT
stage_tree "$chrome_elf" "$tmp_stage"
if [[ "$verify" -eq 1 ]]; then
    verify_staged_rootfs "$tmp_stage"
fi
normalize_stage_permissions "$tmp_stage"

mkdir -p "$(dirname "$out")"
if [[ "$format" == "erofs" ]]; then
    if ! command -v mkfs.erofs >/dev/null 2>&1; then
        echo "stage-chromium-rootfs: mkfs.erofs not found (install erofs-utils)" >&2
        exit 1
    fi
    rm -f "$out"
    mkfs.erofs -zlz4 "$out" "$tmp_stage"
    echo "stage-chromium-rootfs: wrote EROFS image $out ($(du -sh "$out" | cut -f1))"
elif [[ "$format" == "btrfs" ]]; then
    if ! command -v mkfs.btrfs >/dev/null 2>&1; then
        echo "stage-chromium-rootfs: mkfs.btrfs not found (install btrfs-progs)" >&2
        exit 1
    fi
    if [[ -z "$btrfs_size" ]]; then
        staged_mib="$(du -sm "$tmp_stage" | cut -f1)"
        # Reserve generous metadata + tree headroom (minimum 256 MiB).
        size_mib=$(( staged_mib + 192 ))
        if [[ "$size_mib" -lt 256 ]]; then
            size_mib=256
        fi
        btrfs_size="${size_mib}M"
    fi
    rm -f "$out"
    truncate -s "$btrfs_size" "$out"
    mkfs.btrfs -q -f --rootdir "$tmp_stage" "$out"
    echo "stage-chromium-rootfs: wrote btrfs image $out ($btrfs_size, $(du -sh "$out" | cut -f1) actual)"
fi
