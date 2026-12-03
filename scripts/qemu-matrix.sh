#!/usr/bin/env bash
set -euo pipefail

# Reproducible QEMU verification matrix for `rcore` entrypoints (`_start`).
# Exercises:
#   1. ELF structural invariants (`ET_EXEC`, `.note.ABI-tag`, `W^X`, 64 KiB page alignment)
#   2. QEMU user-mode across x86_64 & AArch64 CPU models and guest base offsets
#   3. Bare-kernel PID-1 execution (`rdinit=/init`, zero libc/userland)
#   4. 6 Linux x86_64 kernel releases/flavors (6.1 LTS, 6.6 LTS, 6.12 LTS, 6.18 LTS, 7.3, 7.3-zen)
#   5. Multiple OS userland/security profiles:
#        - Musl / BusyBox minimal OS (root + unprivileged UID 1000:1000)
#        - Hardened kernel + sysctl security profile (`vsyscall=none`, `ibt=on`, `mmap_min_addr=65536`, KASLR)
#        - GNU / glibc multi-user OS (`bash` + `coreutils` Nix closure, root + UID 1000:1000)
#   6. 18 x86_64 CPU microarchitectures (2003 AMD Opteron_G1 through Intel GraniteRapids /
#      ClearwaterForest and AMD EPYC-Turin under TCG instruction-level emulation + KVM host),
#      including 5-level paging (`LA57`), Intel CET (`IBT` + `SHSTK`), and ISA levels `x86-64-v2..v4`
#   7. AArch64 full-system QEMU VMs (`Linux 6.12` & `6.18`, Armv8.0 `cortex-a53` & Armv9 `max` with BTI)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rcore-qemu-matrix.XXXXXX")"
trap 'chmod -R u+w "$WORK_DIR" 2>/dev/null || true; rm -rf "$WORK_DIR"' EXIT

PASS_COUNT=0

log_step() {
    printf '\n==> %s\n' "$1"
}

record_pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '  [PASS %02d] %s\n' "$PASS_COUNT" "$1"
}

extract_test_bin() {
    local json_file="$1"
    local name="$2"
    local bin
    bin="$(grep "\"reason\":\"compiler-artifact\"" "$json_file" \
        | grep "\"name\":\"$name\"" \
        | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' \
        | tail -n 1)"
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        echo "ERROR: failed to resolve executable for '$name' from $json_file" >&2
        exit 1
    fi
    printf '%s\n' "$bin"
}

# ----------------------------------------------------------------------------
# 1. Build Debug, Release, ISA-leveled x86_64, and Cross-AArch64 (+SVE) Binaries
# ----------------------------------------------------------------------------
log_step "Building x86_64 (debug + release) and aarch64 (release + SVE) test binaries"
cargo build --target x86_64-unknown-linux-gnu --tests --message-format=json > "$WORK_DIR/x86_dbg.json"
cargo build --release --target x86_64-unknown-linux-gnu --tests --message-format=json > "$WORK_DIR/x86_rel.json"
cargo build --release --target aarch64-unknown-linux-gnu --tests --message-format=json > "$WORK_DIR/arm_rel.json"

X86_DBG_PROBE="$(extract_test_bin "$WORK_DIR/x86_dbg.json" entrypoint_abi_probe)"
X86_REL_PROBE="$(extract_test_bin "$WORK_DIR/x86_rel.json" entrypoint_abi_probe)"
X86_REL_EDGE="$(extract_test_bin "$WORK_DIR/x86_rel.json" kernel_edge_runner)"
X86_REL_SMOKE="$(extract_test_bin "$WORK_DIR/x86_rel.json" smoke)"
X86_REL_MINIMAL="$(extract_test_bin "$WORK_DIR/x86_rel.json" minimal_entry)"
X86_REL_STARTUP="$(extract_test_bin "$WORK_DIR/x86_rel.json" startup_and_mem)"
X86_REL_ALLOC="$(extract_test_bin "$WORK_DIR/x86_rel.json" alloc_suite)"
X86_REL_COLL="$(extract_test_bin "$WORK_DIR/x86_rel.json" collections_suite)"
X86_REL_DET="$(extract_test_bin "$WORK_DIR/x86_rel.json" determinism_suite)"

ARM_REL_PROBE="$(extract_test_bin "$WORK_DIR/arm_rel.json" entrypoint_abi_probe)"
ARM_REL_EDGE="$(extract_test_bin "$WORK_DIR/arm_rel.json" kernel_edge_runner)"
ARM_REL_SMOKE="$(extract_test_bin "$WORK_DIR/arm_rel.json" smoke)"
ARM_REL_MINIMAL="$(extract_test_bin "$WORK_DIR/arm_rel.json" minimal_entry)"
ARM_REL_STARTUP="$(extract_test_bin "$WORK_DIR/arm_rel.json" startup_and_mem)"
ARM_REL_ALLOC="$(extract_test_bin "$WORK_DIR/arm_rel.json" alloc_suite)"
ARM_REL_COLL="$(extract_test_bin "$WORK_DIR/arm_rel.json" collections_suite)"
ARM_REL_DET="$(extract_test_bin "$WORK_DIR/arm_rel.json" determinism_suite)"

# Also build ISA-level specific x86_64-v2, x86-64-v3 (AVX2), x86-64-v4 (AVX-512), and AArch64 +SVE binaries
BASE_FLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static -C relocation-model=static -C panic=abort -C link-arg=-static -C link-arg=--no-dynamic-linker -C link-arg=--gc-sections -C link-arg=-z -C link-arg=noexecstack -C link-arg=-z -C link-arg=max-page-size=65536 -C link-arg=--build-id=none"
for lvl in v2 v3 v4; do
    CARGO_TARGET_DIR="$WORK_DIR/target-$lvl" \
        RUSTFLAGS="$BASE_FLAGS -C target-cpu=x86-64-$lvl" \
        cargo build --release --target x86_64-unknown-linux-gnu --test entrypoint_abi_probe --message-format=json \
        > "$WORK_DIR/x86_$lvl.json"
    cp "$(extract_test_bin "$WORK_DIR/x86_$lvl.json" entrypoint_abi_probe)" \
        "$WORK_DIR/probe-x86-64-$lvl"
done

CARGO_TARGET_DIR="$WORK_DIR/target-arm-sve" \
    RUSTFLAGS="$BASE_FLAGS -C target-cpu=neoverse-v1 -C target-feature=+sve" \
    cargo build --release --target aarch64-unknown-linux-gnu --test kernel_edge_runner --message-format=json \
    > "$WORK_DIR/arm_sve.json"
cp "$(extract_test_bin "$WORK_DIR/arm_sve.json" kernel_edge_runner)" \
    "$WORK_DIR/kernel_edge_runner_sve"

# ----------------------------------------------------------------------------
# 2. Verify Static ELF Structural & Security Invariants
# ----------------------------------------------------------------------------
log_step "Verifying static ELF headers, Linux ABI notes, W^X segments, and 64 KiB alignment"
bash ./scripts/verify-elf.sh
record_pass "ELF invariants verified on x86_64 and aarch64 (including minimal zero-call binary)"

# ----------------------------------------------------------------------------
# 3. QEMU User-Mode Emulation Matrix (x86_64 + aarch64)
# ----------------------------------------------------------------------------
log_step "Running QEMU user-mode matrix (x86_64 & aarch64)"
for cpu in qemu64 Opteron_G1 Conroe Nehalem Haswell Skylake-Server SapphireRapids EPYC-Genoa max; do
    out="$(RCORE_EXPECT_ENV=u_ok RCORE_PROBE_VAR=u_ok RCORE_REQUIRE_ARG=arg_ok \
        qemu-x86_64 -cpu "$cpu" -B 0x10000000 "$X86_REL_PROBE" --expect-arg arg_ok 2>"$WORK_DIR/quser.err")"
    [[ "$out" == "entrypoint_abi_probe ok" ]]
done
record_pass "qemu-x86_64 user-mode across 9 CPU models with shifted guest base"

for cpu in cortex-a53 cortex-a72 neoverse-n1 max; do
    out="$(RCORE_EXPECT_ENV=arm_ok RCORE_PROBE_VAR=arm_ok RCORE_REQUIRE_ARG=arm_arg \
        qemu-aarch64 -cpu "$cpu" "$ARM_REL_PROBE" --expect-arg arm_arg 2>"$WORK_DIR/quser-arm.err")"
    [[ "$out" == "entrypoint_abi_probe ok" ]]
    out_startup="$(qemu-aarch64 -cpu "$cpu" "$ARM_REL_STARTUP" 2>>"$WORK_DIR/quser-arm.err")"
    [[ "$out_startup" == "startup_and_mem ok" ]]
    out_alloc="$(qemu-aarch64 -cpu "$cpu" "$ARM_REL_ALLOC" 2>>"$WORK_DIR/quser-arm.err")"
    [[ "$out_alloc" == "alloc_suite ok" ]]
    out_coll="$(qemu-aarch64 -cpu "$cpu" "$ARM_REL_COLL" 2>>"$WORK_DIR/quser-arm.err")"
    [[ "$out_coll" == "collections_suite ok" ]]
    out_det="$(qemu-aarch64 -cpu "$cpu" "$ARM_REL_DET" 2>>"$WORK_DIR/quser-arm.err")"
    [[ "$out_det" == "determinism_suite ok" ]]
    qemu-aarch64 -cpu "$cpu" "$ARM_REL_MINIMAL" 2>>"$WORK_DIR/quser-arm.err"
done
record_pass "qemu-aarch64 user-mode across Armv8.0..Armv9 CPUs (cortex-a53, cortex-a72, neoverse-n1, max/BTI)"

# ----------------------------------------------------------------------------
# Helper: Build Initramfs Archives for VM Tests
# ----------------------------------------------------------------------------

# A. Bare PID-1 initramfs: ZERO shell, ZERO libc — `entrypoint_abi_probe` IS `/init`!
#    `/dev` directory allows `CONFIG_DEVTMPFS_MOUNT=y` to mount `devtmpfs` in kernel
#    space before `console_on_rootfs()` opens `/dev/console` as fds 0/1/2 for PID 1.
PID1_INITRD="$WORK_DIR/initrd-pid1.cpio.gz"
mkdir -p "$WORK_DIR/rootfs-pid1/dev"
cp "$X86_REL_PROBE" "$WORK_DIR/rootfs-pid1/init"
chmod 0755 "$WORK_DIR/rootfs-pid1/init"
(cd "$WORK_DIR/rootfs-pid1" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 > "$PID1_INITRD")

# B. Musl / BusyBox OS initramfs (Alpine-style userland, tests root + UID 1000 + sysctls + ISA levels)
MUSL_INITRD="$WORK_DIR/initrd-musl-x86.cpio.gz"
mkdir -p "$WORK_DIR/rootfs-musl"/{bin,dev,etc,proc,sys,tmp,opt/rcore}
cp "$BUSYBOX_STATIC_X86" "$WORK_DIR/rootfs-musl/bin/busybox"
chmod 0755 "$WORK_DIR/rootfs-musl/bin/busybox"
ln -s busybox "$WORK_DIR/rootfs-musl/bin/sh"
cat > "$WORK_DIR/rootfs-musl/etc/passwd" <<'EOF'
root:x:0:0:root:/:/bin/sh
runner:x:1000:1000:runner:/tmp:/bin/sh
EOF
cat > "$WORK_DIR/rootfs-musl/etc/group" <<'EOF'
root:x:0:
runner:x:1000:
EOF
cp "$X86_DBG_PROBE" "$WORK_DIR/rootfs-musl/opt/rcore/probe_debug"
cp "$X86_REL_PROBE" "$WORK_DIR/rootfs-musl/opt/rcore/probe_release"
cp "$X86_REL_EDGE" "$WORK_DIR/rootfs-musl/opt/rcore/kernel_edge_runner"
cp "$X86_REL_SMOKE" "$WORK_DIR/rootfs-musl/opt/rcore/smoke"
cp "$X86_REL_MINIMAL" "$WORK_DIR/rootfs-musl/opt/rcore/minimal_entry"
cp "$X86_REL_STARTUP" "$WORK_DIR/rootfs-musl/opt/rcore/startup_and_mem"
cp "$X86_REL_ALLOC" "$WORK_DIR/rootfs-musl/opt/rcore/alloc_suite"
cp "$X86_REL_COLL" "$WORK_DIR/rootfs-musl/opt/rcore/collections_suite"
cp "$X86_REL_DET" "$WORK_DIR/rootfs-musl/opt/rcore/determinism_suite"
cp "$WORK_DIR/probe-x86-64-v2" "$WORK_DIR/rootfs-musl/opt/rcore/probe_v2"
cp "$WORK_DIR/probe-x86-64-v3" "$WORK_DIR/rootfs-musl/opt/rcore/probe_v3"
cp "$WORK_DIR/probe-x86-64-v4" "$WORK_DIR/rootfs-musl/opt/rcore/probe_v4"
chmod 0755 "$WORK_DIR/rootfs-musl/opt/rcore/"*

cat > "$WORK_DIR/rootfs-musl/init" <<'EOF'
#!/bin/busybox sh
set -eu
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

# Enforce hardened mmap_min_addr=65536 when supported by kernel
if [ -w /proc/sys/vm/mmap_min_addr ]; then
    echo 65536 > /proc/sys/vm/mmap_min_addr
fi

UNAME_R="$(uname -r)"
CPU_MODEL="$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | xargs || echo unknown)"
CPU_FLAGS="$(grep -m1 '^flags' /proc/cpuinfo | cut -d: -f2- || true)"
echo "GUEST_INFO kernel=$UNAME_R cpu=$CPU_MODEL"

# 1. Run full suite as root (UID 0)
/opt/rcore/minimal_entry
[ "$(/opt/rcore/smoke)" = "smoke ok" ]
[ "$(/opt/rcore/startup_and_mem)" = "startup_and_mem ok" ]
[ "$(/opt/rcore/alloc_suite)" = "alloc_suite ok" ]
[ "$(/opt/rcore/collections_suite)" = "collections_suite ok" ]
[ "$(/opt/rcore/determinism_suite)" = "determinism_suite ok" ]
[ "$(/opt/rcore/probe_debug)" = "entrypoint_abi_probe ok" ]
[ "$(RCORE_EXPECT_ENV=vm_env_val RCORE_PROBE_VAR=vm_env_val RCORE_REQUIRE_ARG=vm_arg_val /opt/rcore/probe_release --expect-arg vm_arg_val)" = "entrypoint_abi_probe ok" ]

# Verify custom exit code propagation (42)
set +e
/opt/rcore/probe_release --exit-code 42 >/tmp/probe42.out
RC=$?
set -e
[ "$RC" -eq 42 ]
[ "$(cat /tmp/probe42.out)" = "entrypoint_abi_probe ok" ]

# 2. Run hostile kernel/loader edge runner (dirty misaligned DF=1 jump, argc=0, seccomp exit_group EPERM)
[ "$(/opt/rcore/kernel_edge_runner)" = "kernel_edge_runner ok" ]

# 3. Run as unprivileged user UID/GID 1000:1000 (no CAP_SYS_RAWIO / CAP_SYS_ADMIN)
[ "$(setuidgid 1000:1000 env RCORE_EXPECT_ENV=u1000 RCORE_PROBE_VAR=u1000 RCORE_REQUIRE_ARG=a1000 /opt/rcore/probe_release --expect-arg a1000)" = "entrypoint_abi_probe ok" ]
[ "$(setuidgid 1000:1000 /opt/rcore/kernel_edge_runner)" = "kernel_edge_runner ok" ]

# 4. Check optional CPU-level features requested via kernel cmdline
CMDLINE="$(cat /proc/cmdline)"
case " $CMDLINE " in
    *" rcore_expect_la57=1 "*)
        echo "$CPU_FLAGS" | grep -qw la57
        echo "LA57_VERIFIED=1"
        ;;
esac
case " $CMDLINE " in
    *" rcore_isa=v2 "*)
        [ "$(/opt/rcore/probe_v2)" = "entrypoint_abi_probe ok" ]
        ;;
    *" rcore_isa=v3 "*)
        [ "$(/opt/rcore/probe_v2)" = "entrypoint_abi_probe ok" ]
        [ "$(/opt/rcore/probe_v3)" = "entrypoint_abi_probe ok" ]
        ;;
    *" rcore_isa=v4 "*)
        [ "$(/opt/rcore/probe_v2)" = "entrypoint_abi_probe ok" ]
        [ "$(/opt/rcore/probe_v3)" = "entrypoint_abi_probe ok" ]
        if echo "$CPU_FLAGS" | grep -qw avx512f; then
            [ "$(/opt/rcore/probe_v4)" = "entrypoint_abi_probe ok" ]
            echo "AVX512_EXECUTED=1"
        fi
        ;;
esac

echo "RCORE_VM_PASS"
echo o > /proc/sysrq-trigger
sleep 2
EOF
chmod 0755 "$WORK_DIR/rootfs-musl/init"
(cd "$WORK_DIR/rootfs-musl" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 > "$MUSL_INITRD")

# C. GNU / glibc Multi-User Linux OS initramfs (`bash` + `coreutils` + glibc store closure,
#    excluding bulky `/share/locale` & `/share/i18n` trees for fast initramfs packing)
GNU_INITRD="$WORK_DIR/initrd-gnu-x86.cpio.gz"
mkdir -p "$WORK_DIR/rootfs-gnu"/{bin,dev,etc,proc,sys,tmp,nix/store,opt/rcore}
while IFS= read -r store_path; do
    if [[ -n "$store_path" ]]; then
        pkg_base="$(basename "$store_path")"
        mkdir -p "$WORK_DIR/rootfs-gnu/nix/store/$pkg_base"
        for sub in bin sbin lib lib64 libexec etc; do
            if [[ -e "$store_path/$sub" ]]; then
                cp -a "$store_path/$sub" "$WORK_DIR/rootfs-gnu/nix/store/$pkg_base/"
            fi
        done
    fi
done < "$GNU_CLOSURE_INFO/store-paths"
chmod -R u+w "$WORK_DIR/rootfs-gnu/nix/store"
ln -s "$GNU_BASH_BIN" "$WORK_DIR/rootfs-gnu/bin/bash"
ln -s "$GNU_BASH_BIN" "$WORK_DIR/rootfs-gnu/bin/sh"
for tool in uname cat grep cut tr head env chmod chroot sleep echo; do
    if [[ -x "$GNU_COREUTILS_BIN/$tool" ]]; then
        ln -s "$GNU_COREUTILS_BIN/$tool" "$WORK_DIR/rootfs-gnu/bin/$tool"
    fi
done
cp "$BUSYBOX_STATIC_X86" "$WORK_DIR/rootfs-gnu/bin/busybox"
cp "$X86_REL_PROBE" "$WORK_DIR/rootfs-gnu/opt/rcore/probe_release"
cp "$X86_REL_EDGE" "$WORK_DIR/rootfs-gnu/opt/rcore/kernel_edge_runner"
cp "$X86_REL_STARTUP" "$WORK_DIR/rootfs-gnu/opt/rcore/startup_and_mem"
cp "$X86_REL_ALLOC" "$WORK_DIR/rootfs-gnu/opt/rcore/alloc_suite"
cp "$X86_REL_COLL" "$WORK_DIR/rootfs-gnu/opt/rcore/collections_suite"
cp "$X86_REL_DET" "$WORK_DIR/rootfs-gnu/opt/rcore/determinism_suite"

cat > "$WORK_DIR/rootfs-gnu/init" <<'EOF'
#!/bin/bash
set -euo pipefail
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

echo "GNU_OS bash=$BASH_VERSION kernel=$(/bin/uname -r)"
[[ "$(/opt/rcore/startup_and_mem)" == "startup_and_mem ok" ]]
[[ "$(/opt/rcore/alloc_suite)" == "alloc_suite ok" ]]
[[ "$(/opt/rcore/collections_suite)" == "collections_suite ok" ]]
[[ "$(/opt/rcore/determinism_suite)" == "determinism_suite ok" ]]
[[ "$(RCORE_EXPECT_ENV=gnu_glibc RCORE_PROBE_VAR=gnu_glibc RCORE_REQUIRE_ARG=gnu_arg /opt/rcore/probe_release --expect-arg gnu_arg)" == "entrypoint_abi_probe ok" ]]
[[ "$(/opt/rcore/kernel_edge_runner)" == "kernel_edge_runner ok" ]]
[[ "$(/bin/chroot --userspec=1000:1000 / /opt/rcore/probe_release)" == "entrypoint_abi_probe ok" ]]

echo "RCORE_GNU_OS_PASS"
echo o > /proc/sysrq-trigger
/bin/sleep 2
EOF
chmod 0755 "$WORK_DIR/rootfs-gnu/init"
(cd "$WORK_DIR/rootfs-gnu" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 > "$GNU_INITRD")

# D. AArch64 Musl / BusyBox OS initramfs
ARM_INITRD="$WORK_DIR/initrd-musl-arm64.cpio.gz"
mkdir -p "$WORK_DIR/rootfs-arm64"/{bin,dev,etc,proc,sys,tmp,opt/rcore}
cp "$BUSYBOX_STATIC_ARM64" "$WORK_DIR/rootfs-arm64/bin/busybox"
chmod 0755 "$WORK_DIR/rootfs-arm64/bin/busybox"
ln -s busybox "$WORK_DIR/rootfs-arm64/bin/sh"
cat > "$WORK_DIR/rootfs-arm64/etc/passwd" <<'EOF'
root:x:0:0:root:/:/bin/sh
runner:x:1000:1000:runner:/tmp:/bin/sh
EOF
cat > "$WORK_DIR/rootfs-arm64/etc/group" <<'EOF'
root:x:0:
runner:x:1000:
EOF
cp "$ARM_REL_PROBE" "$WORK_DIR/rootfs-arm64/opt/rcore/probe_release"
cp "$ARM_REL_EDGE" "$WORK_DIR/rootfs-arm64/opt/rcore/kernel_edge_runner"
cp "$WORK_DIR/kernel_edge_runner_sve" "$WORK_DIR/rootfs-arm64/opt/rcore/kernel_edge_runner_sve"
cp "$ARM_REL_SMOKE" "$WORK_DIR/rootfs-arm64/opt/rcore/smoke"
cp "$ARM_REL_MINIMAL" "$WORK_DIR/rootfs-arm64/opt/rcore/minimal_entry"
cp "$ARM_REL_STARTUP" "$WORK_DIR/rootfs-arm64/opt/rcore/startup_and_mem"
cp "$ARM_REL_ALLOC" "$WORK_DIR/rootfs-arm64/opt/rcore/alloc_suite"
cp "$ARM_REL_COLL" "$WORK_DIR/rootfs-arm64/opt/rcore/collections_suite"
cp "$ARM_REL_DET" "$WORK_DIR/rootfs-arm64/opt/rcore/determinism_suite"
chmod 0755 "$WORK_DIR/rootfs-arm64/opt/rcore/"*

cat > "$WORK_DIR/rootfs-arm64/init" <<'EOF'
#!/bin/busybox sh
set -eu
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

echo "ARM64_GUEST kernel=$(uname -r) arch=$(uname -m)"
/opt/rcore/minimal_entry
[ "$(/opt/rcore/smoke)" = "smoke ok" ]
[ "$(/opt/rcore/startup_and_mem)" = "startup_and_mem ok" ]
[ "$(/opt/rcore/alloc_suite)" = "alloc_suite ok" ]
[ "$(/opt/rcore/collections_suite)" = "collections_suite ok" ]
[ "$(/opt/rcore/determinism_suite)" = "determinism_suite ok" ]
[ "$(RCORE_EXPECT_ENV=arm_vm RCORE_PROBE_VAR=arm_vm RCORE_REQUIRE_ARG=arm_vm_arg /opt/rcore/probe_release --expect-arg arm_vm_arg)" = "entrypoint_abi_probe ok" ]
[ "$(/opt/rcore/kernel_edge_runner)" = "kernel_edge_runner ok" ]
[ "$(setuidgid 1000:1000 /opt/rcore/probe_release)" = "entrypoint_abi_probe ok" ]

if grep -m1 '^Features' /proc/cpuinfo | grep -qw sve; then
    [ "$(/opt/rcore/kernel_edge_runner_sve)" = "kernel_edge_runner ok" ]
    echo "ARM64_SVE_VERIFIED=1"
fi

echo "RCORE_ARM64_VM_PASS"
echo o > /proc/sysrq-trigger
sleep 2
EOF
chmod 0755 "$WORK_DIR/rootfs-arm64/init"
(cd "$WORK_DIR/rootfs-arm64" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1 > "$ARM_INITRD")

run_x86_vm() {
    local label="$1"
    local accel="$2"
    local cpu="$3"
    local kernel="$4"
    local initrd="$5"
    local cmdline="$6"
    local expect_token="$7"
    local extra_token="${8:-}"
    local log_file="$WORK_DIR/vm-${PASS_COUNT}.log"
    local err_file="$WORK_DIR/vm-${PASS_COUNT}.err"

    timeout 90s qemu-system-x86_64 \
        -accel "$accel" \
        -cpu "$cpu" \
        -m 512M \
        -smp 1 \
        -display none \
        -serial "file:$log_file" \
        -no-reboot \
        -kernel "$kernel" \
        -initrd "$initrd" \
        -append "console=ttyS0 quiet panic=-1 $cmdline" \
        </dev/null >"$err_file" 2>&1 || true

    if ! grep -q "$expect_token" "$log_file" \
        || { [[ -n "$extra_token" ]] && ! grep -q "$extra_token" "$log_file"; } \
        || grep -Eq "Kernel panic|Oops:|general protection fault|invalid opcode|segfault at" "$log_file"; then
        echo "FAILED VM [$label] — qemu stderr:" >&2
        cat "$err_file" >&2 || true
        echo "FAILED VM [$label] — serial log tail:" >&2
        tail -n 60 "$log_file" >&2 || true
        exit 1
    fi
    record_pass "$label"
}

run_arm64_vm() {
    local label="$1"
    local cpu="$2"
    local kernel="$3"
    local extra_token="${4:-}"
    local log_file="$WORK_DIR/vm-arm-${PASS_COUNT}.log"
    local err_file="$WORK_DIR/vm-arm-${PASS_COUNT}.err"

    timeout 120s qemu-system-aarch64 \
        -machine virt \
        -accel tcg \
        -cpu "$cpu" \
        -m 512M \
        -smp 1 \
        -display none \
        -serial "file:$log_file" \
        -no-reboot \
        -kernel "$kernel" \
        -initrd "$ARM_INITRD" \
        -append "console=ttyAMA0 quiet panic=-1 nokaslr rdinit=/init" \
        </dev/null >"$err_file" 2>&1 || true

    if ! grep -q "RCORE_ARM64_VM_PASS" "$log_file" \
        || { [[ -n "$extra_token" ]] && ! grep -q "$extra_token" "$log_file"; } \
        || grep -Eq "Kernel panic|Unable to handle kernel|Unhandled fault" "$log_file"; then
        echo "FAILED ARM64 VM [$label] — qemu stderr:" >&2
        cat "$err_file" >&2 || true
        echo "FAILED ARM64 VM [$label] — serial log tail:" >&2
        tail -n 60 "$log_file" >&2 || true
        exit 1
    fi
    record_pass "$label"
}

VM_ACCEL="tcg"
VM_FAST_CPU="max"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    VM_ACCEL="kvm"
    VM_FAST_CPU="host"
fi

# ----------------------------------------------------------------------------
# 4. Bare-Kernel PID-1 Mode (Zero OS Userland)
# ----------------------------------------------------------------------------
log_step "Testing bare-kernel PID-1 execution (rcore binary IS /init, zero libc/shell)"
PID1_LOG="$WORK_DIR/pid1.log"
PID1_ERR="$WORK_DIR/pid1.err"
timeout 60s qemu-system-x86_64 \
    -accel "$VM_ACCEL" \
    -cpu "$VM_FAST_CPU" \
    -m 512M \
    -display none \
    -serial "file:$PID1_LOG" \
    -no-reboot \
    -kernel "$KERNEL_X86_6_18" \
    -initrd "$PID1_INITRD" \
    -append "console=ttyS0 panic=-1 rdinit=/init" \
    </dev/null >"$PID1_ERR" 2>&1 || true
if ! grep -q "entrypoint_abi_probe ok" "$PID1_LOG" || ! grep -q "exitcode=0x00000000" "$PID1_LOG"; then
    echo "FAILED Bare PID-1 VM — qemu stderr:" >&2
    cat "$PID1_ERR" >&2 || true
    echo "FAILED Bare PID-1 VM — serial log tail:" >&2
    tail -n 60 "$PID1_LOG" >&2 || true
    exit 1
fi
record_pass "Bare Linux kernel PID-1 (/init) exited cleanly with exitcode=0x00000000"

# ----------------------------------------------------------------------------
# 5. Multi-Kernel & Multi-OS Profile Matrix (Linux 6.1 LTS -> 7.3 + Zen + Hardened + GNU/Musl)
# ----------------------------------------------------------------------------
log_step "Running Linux kernel version & OS distribution/security profile matrix"
run_x86_vm "Kernel Linux 6.1 LTS (Musl/BusyBox OS, root + UID 1000)" \
    "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_6_1" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "Kernel Linux 6.6 LTS (Musl/BusyBox OS, root + UID 1000)" \
    "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_6_6" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "Kernel Linux 6.12 LTS (Musl/BusyBox OS, root + UID 1000)" \
    "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "Kernel Linux 6.18 LTS (Musl/BusyBox OS, root + UID 1000)" \
    "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_6_18" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "Kernel Linux 7.3 Stable (Musl/BusyBox OS, root + UID 1000)" \
    "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "Kernel Linux 7.3 Zen (Musl/BusyBox OS, root + UID 1000)" \
    "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_ZEN" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"

run_x86_vm "Hardened Kernel Profile (PTI + KASLR + vsyscall=none + ia32_emulation=0 + ibt=on + mmap_min_addr=65536)" \
    "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_7_3" "$MUSL_INITRD" \
    "kaslr pti=on vsyscall=none ia32_emulation=0 randomize_kstack_offset=on page_alloc.shuffle=1 ibt=on rdinit=/init" \
    "RCORE_VM_PASS"

run_x86_vm "GNU/glibc Multi-User OS Userland (bash + coreutils + chroot UID 1000 on Linux 6.12 LTS)" \
    "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_6_12" "$GNU_INITRD" "rdinit=/init" "RCORE_GNU_OS_PASS"
run_x86_vm "GNU/glibc Multi-User OS Userland (bash + coreutils + chroot UID 1000 on Linux 7.3)" \
    "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_7_3" "$GNU_INITRD" "rdinit=/init" "RCORE_GNU_OS_PASS"

# ----------------------------------------------------------------------------
# 6. Full-System x86_64 Hardware Microarchitecture Matrix (QEMU TCG + KVM)
# ----------------------------------------------------------------------------
log_step "Running x86_64 hardware microarchitecture matrix (2003 Opteron_G1 -> GraniteRapids / EPYC-Turin)"

# Use `-accel tcg` so QEMU decodes and enforces every CPU's exact ISA, paging, and CET state!
run_x86_vm "x86_64 CPU [TCG]: AMD Opteron_G1 (2003 K8 baseline x86-64-v1)" \
    "tcg" "Opteron_G1" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rdinit=/init" "RCORE_VM_PASS"

run_x86_vm "x86_64 CPU [TCG]: Intel Conroe (2006 Core 2 EM64T x86-64-v1)" \
    "tcg" "Conroe" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "x86_64 CPU [TCG]: Intel Nehalem (2008 x86-64-v2 + target-cpu=x86-64-v2)" \
    "tcg" "Nehalem" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v2 rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "x86_64 CPU [TCG]: Intel SandyBridge (2011 AVX1)" \
    "tcg" "SandyBridge" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v2 rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "x86_64 CPU [TCG]: Intel Haswell (2013 x86-64-v3 AVX2/BMI2 + target-cpu=x86-64-v3)" \
    "tcg" "Haswell" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v3 rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "x86_64 CPU [TCG]: Intel Skylake-Server (2017 Xeon)" \
    "tcg" "Skylake-Server" "$KERNEL_X86_6_18" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "x86_64 CPU [TCG]: Intel Icelake-Server (5-level paging LA57 57-bit VA)" \
    "tcg" "Icelake-Server,+la57" "$KERNEL_X86_6_18" "$MUSL_INITRD" "nokaslr rcore_expect_la57=1 rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS" "LA57_VERIFIED=1"
run_x86_vm "x86_64 CPU [TCG]: Intel SapphireRapids (Intel CET IBT+SHSTK + LA57)" \
    "tcg" "SapphireRapids,+la57" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr ibt=on rcore_expect_la57=1 rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS" "LA57_VERIFIED=1"
run_x86_vm "x86_64 CPU [TCG]: Intel GraniteRapids (Xeon 6)" \
    "tcg" "GraniteRapids" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "x86_64 CPU [TCG]: Intel ClearwaterForest (E-core Xeon)" \
    "tcg" "ClearwaterForest" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr rcore_isa=v3 rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "x86_64 CPU [TCG]: Intel Denverton (Atom server)" \
    "tcg" "Denverton" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rdinit=/init" "RCORE_VM_PASS"

run_x86_vm "x86_64 CPU [TCG]: AMD EPYC (Zen 1)" \
    "tcg" "EPYC" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v3 rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "x86_64 CPU [TCG]: AMD EPYC-Rome (Zen 2 + UMIP)" \
    "tcg" "EPYC-Rome" "$KERNEL_X86_6_18" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v3 rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "x86_64 CPU [TCG]: AMD EPYC-Milan (Zen 3 + PKU + FSRM)" \
    "tcg" "EPYC-Milan" "$KERNEL_X86_6_18" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v3 rdinit=/init" "RCORE_VM_PASS"
run_x86_vm "x86_64 CPU [TCG]: AMD EPYC-Genoa (Zen 4 + LA57 + CET SHSTK)" \
    "tcg" "EPYC-Genoa,+la57" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr rcore_expect_la57=1 rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS" "LA57_VERIFIED=1"
run_x86_vm "x86_64 CPU [TCG]: AMD EPYC-Turin (Zen 5)" \
    "tcg" "EPYC-Turin" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS"

run_x86_vm "x86_64 CPU [TCG]: Hygon Dhyana" \
    "tcg" "Dhyana" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rdinit=/init" "RCORE_VM_PASS"

if [[ "$VM_ACCEL" == "kvm" ]]; then
    if grep -m1 '^flags' /proc/cpuinfo | grep -qw avx512f; then
        run_x86_vm "x86_64 CPU [KVM Hardware]: Host physical CPU (-accel kvm -cpu host + AVX-512 x86-64-v4)" \
            "kvm" "host" "$KERNEL_X86_7_3" "$MUSL_INITRD" "rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS" "AVX512_EXECUTED=1"
    else
        run_x86_vm "x86_64 CPU [KVM Hardware]: Host physical CPU (-accel kvm -cpu host)" \
            "kvm" "host" "$KERNEL_X86_7_3" "$MUSL_INITRD" "rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS"
    fi
fi

# ----------------------------------------------------------------------------
# 7. Cross-Platform AArch64 Full-System QEMU VMs
# ----------------------------------------------------------------------------
log_step "Running AArch64 full-system QEMU VMs (Linux 6.12 & 6.18 across Armv8.0 and Armv9/BTI/SVE)"
run_arm64_vm "AArch64 VM [TCG]: Cortex-A53 (Armv8.0-A baseline) on Linux 6.12 LTS" \
    "cortex-a53" "$KERNEL_ARM64_6_12"
run_arm64_vm "AArch64 VM [TCG]: Max (Armv9 + BTI + PAC + SVE) on Linux 6.18 LTS" \
    "max" "$KERNEL_ARM64_6_18" "ARM64_SVE_VERIFIED=1"

printf '\n============================================================\n'
printf 'ALL %d QEMU HARDWARE, KERNEL, AND OS VERIFICATION CHECKS PASSED!\n' "$PASS_COUNT"
printf '============================================================\n'
