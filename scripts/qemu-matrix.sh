#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

# Reproducible, parallel QEMU verification matrix for `rcore` entrypoints (`_start`).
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
#   7. AArch64 full-system QEMU VMs (`Linux 6.12` & `6.18`, Armv8.0 `cortex-a53` & Armv9 `max` with BTI/SVE)

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rcore-qemu-matrix.XXXXXX")"
trap 'chmod -R u+w "$WORK_DIR" 2>/dev/null || true; rm -rf "$WORK_DIR"' EXIT

log_step() {
    printf '\n==> %s\n' "$1"
}

extract_test_bin() {
    local json_file="$1"
    local target_triple="$2"
    local name="$3"
    local bin
    bin="$(awk -v tgt="/$target_triple/" -v pat="\"name\":\"$name\"" '
        index($0, "\"reason\":\"compiler-artifact\"") && index($0, pat) && index($0, tgt) {
            if (match($0, /"executable":"[^"]+"/)) {
                last = substr($0, RSTART + 14, RLENGTH - 15)
            }
        }
        END { if (last != "") print last }
    ' "$json_file")"
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        echo "ERROR: failed to resolve executable for '$name' ($target_triple) from $json_file" >&2
        exit 1
    fi
    printf '%s\n' "$bin"
}

# ----------------------------------------------------------------------------
# 1. Build Debug, Release, ISA-leveled x86_64, and Cross-AArch64 (+SVE) Binaries
# ----------------------------------------------------------------------------
log_step "Building x86_64 (debug + release), aarch64 (release + SVE), and ISA-level binaries"

BASE_FLAGS="-C linker-flavor=ld.lld -C target-feature=+crt-static -C relocation-model=static -C panic=abort -C link-arg=-static -C link-arg=--no-dynamic-linker -C link-arg=--gc-sections -C link-arg=-z -C link-arg=noexecstack -C link-arg=-z -C link-arg=max-page-size=65536 -C link-arg=--build-id=none"

if [[ -d "$ROOT_DIR/target/isa-arm-sve" ]]; then
    cargo build --offline --locked --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --tests --message-format=json > "$WORK_DIR/dbg.json"
    cargo build --offline --locked --release --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --tests --message-format=json > "$WORK_DIR/rel.json"
    for lvl in v2 v3 v4; do
        CARGO_TARGET_DIR="$ROOT_DIR/target/isa-x86-$lvl" \
            RUSTFLAGS="$BASE_FLAGS -C target-cpu=x86-64-$lvl" \
            cargo build --offline --locked --release --target x86_64-unknown-linux-gnu --test entrypoint_abi_probe --message-format=json \
            > "$WORK_DIR/x86_$lvl.json"
        cp "$(extract_test_bin "$WORK_DIR/x86_$lvl.json" "x86_64-unknown-linux-gnu" entrypoint_abi_probe)" \
            "$WORK_DIR/probe-x86-64-$lvl"
    done
    CARGO_TARGET_DIR="$ROOT_DIR/target/isa-arm-sve" \
        RUSTFLAGS="$BASE_FLAGS -C target-cpu=neoverse-v1 -C target-feature=+sve" \
        cargo build --offline --locked --release --target aarch64-unknown-linux-gnu --test kernel_edge_runner --message-format=json \
        > "$WORK_DIR/arm_sve.json"
    cp "$(extract_test_bin "$WORK_DIR/arm_sve.json" "aarch64-unknown-linux-gnu" kernel_edge_runner)" \
        "$WORK_DIR/kernel_edge_runner_sve"
else
    BUILD_PIDS=()
    (
        cargo build -q --offline --locked --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --tests --message-format=json > "$WORK_DIR/dbg.json"
        cargo build -q --offline --locked --release --target x86_64-unknown-linux-gnu --target aarch64-unknown-linux-gnu --tests --message-format=json > "$WORK_DIR/rel.json"
    ) &
    BUILD_PIDS+=("$!")

    for lvl in v2 v3 v4; do
        (
            CARGO_TARGET_DIR="$ROOT_DIR/target/isa-x86-$lvl" \
                RUSTFLAGS="$BASE_FLAGS -C target-cpu=x86-64-$lvl" \
                cargo build -q --offline --locked --release --target x86_64-unknown-linux-gnu --test entrypoint_abi_probe --message-format=json \
                > "$WORK_DIR/x86_$lvl.json"
            cp "$(extract_test_bin "$WORK_DIR/x86_$lvl.json" "x86_64-unknown-linux-gnu" entrypoint_abi_probe)" \
                "$WORK_DIR/probe-x86-64-$lvl"
        ) &
        BUILD_PIDS+=("$!")
    done

    (
        CARGO_TARGET_DIR="$ROOT_DIR/target/isa-arm-sve" \
            RUSTFLAGS="$BASE_FLAGS -C target-cpu=neoverse-v1 -C target-feature=+sve" \
            cargo build -q --offline --locked --release --target aarch64-unknown-linux-gnu --test kernel_edge_runner --message-format=json \
            > "$WORK_DIR/arm_sve.json"
        cp "$(extract_test_bin "$WORK_DIR/arm_sve.json" "aarch64-unknown-linux-gnu" kernel_edge_runner)" \
            "$WORK_DIR/kernel_edge_runner_sve"
    ) &
    BUILD_PIDS+=("$!")

    for pid in "${BUILD_PIDS[@]}"; do
        wait "$pid"
    done
fi

X86_DBG_PROBE="$(extract_test_bin "$WORK_DIR/dbg.json" "x86_64-unknown-linux-gnu" entrypoint_abi_probe)"
X86_REL_PROBE="$(extract_test_bin "$WORK_DIR/rel.json" "x86_64-unknown-linux-gnu" entrypoint_abi_probe)"
X86_REL_EDGE="$(extract_test_bin "$WORK_DIR/rel.json" "x86_64-unknown-linux-gnu" kernel_edge_runner)"
X86_REL_MINIMAL="$(extract_test_bin "$WORK_DIR/rel.json" "x86_64-unknown-linux-gnu" minimal_entry)"
X86_REL_STARTUP="$(extract_test_bin "$WORK_DIR/rel.json" "x86_64-unknown-linux-gnu" startup_and_mem)"
X86_REL_ALLOC="$(extract_test_bin "$WORK_DIR/rel.json" "x86_64-unknown-linux-gnu" alloc_suite)"
X86_REL_COLL="$(extract_test_bin "$WORK_DIR/rel.json" "x86_64-unknown-linux-gnu" collections_suite)"
X86_REL_DET="$(extract_test_bin "$WORK_DIR/rel.json" "x86_64-unknown-linux-gnu" determinism_suite)"

ARM_REL_PROBE="$(extract_test_bin "$WORK_DIR/rel.json" "aarch64-unknown-linux-gnu" entrypoint_abi_probe)"
ARM_REL_EDGE="$(extract_test_bin "$WORK_DIR/rel.json" "aarch64-unknown-linux-gnu" kernel_edge_runner)"
ARM_REL_MINIMAL="$(extract_test_bin "$WORK_DIR/rel.json" "aarch64-unknown-linux-gnu" minimal_entry)"
ARM_REL_STARTUP="$(extract_test_bin "$WORK_DIR/rel.json" "aarch64-unknown-linux-gnu" startup_and_mem)"
ARM_REL_ALLOC="$(extract_test_bin "$WORK_DIR/rel.json" "aarch64-unknown-linux-gnu" alloc_suite)"
ARM_REL_COLL="$(extract_test_bin "$WORK_DIR/rel.json" "aarch64-unknown-linux-gnu" collections_suite)"
ARM_REL_DET="$(extract_test_bin "$WORK_DIR/rel.json" "aarch64-unknown-linux-gnu" determinism_suite)"

# ----------------------------------------------------------------------------
# 2. Verify Static ELF Structural & Security Invariants
# ----------------------------------------------------------------------------
log_step "Verifying static ELF headers, Linux ABI notes, W^X segments, and 64 KiB alignment"
bash ./scripts/verify-elf.sh
printf '  [PASS 01] ELF invariants verified on x86_64 and aarch64 (including minimal zero-call binary)\n'

# ----------------------------------------------------------------------------
# 3. Build Uncompressed Initramfs Archives in Parallel (Zero Guest gunzip)
# ----------------------------------------------------------------------------
PID1_INITRD="$WORK_DIR/initrd-pid1.cpio"
MUSL_INITRD="$WORK_DIR/initrd-musl-x86.cpio"
GNU_INITRD="$WORK_DIR/initrd-gnu-x86.cpio"
ARM_INITRD="$WORK_DIR/initrd-musl-arm64.cpio"

INITRD_PIDS=()

# A. Bare PID-1 initramfs: ZERO shell, ZERO libc — `entrypoint_abi_probe` IS `/init`.
(
    mkdir -p "$WORK_DIR/rootfs-pid1/dev"
    cp "$X86_REL_PROBE" "$WORK_DIR/rootfs-pid1/init"
    chmod 0755 "$WORK_DIR/rootfs-pid1/init"
    (cd "$WORK_DIR/rootfs-pid1" && find . -print0 | cpio --null -o -H newc --quiet > "$PID1_INITRD")
) &
INITRD_PIDS+=("$!")

# B. Musl / BusyBox OS initramfs (root + UID 1000 + sysctls + ISA levels)
(
    mkdir -p "$WORK_DIR/rootfs-musl"/{bin,dev,etc,proc,sys,tmp,opt/rcore}
    cp "$BUSYBOX_STATIC_X86" "$WORK_DIR/rootfs-musl/bin/busybox"
    chmod 0755 "$WORK_DIR/rootfs-musl/bin/busybox"
    for applet in sh mount uname grep cut cat xargs setuidgid env sleep; do
        ln -s busybox "$WORK_DIR/rootfs-musl/bin/$applet"
    done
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
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

if [ -w /proc/sys/vm/mmap_min_addr ]; then
    echo 65536 > /proc/sys/vm/mmap_min_addr
fi

UNAME_R="$(uname -r)"
CPU_MODEL="$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | xargs || echo unknown)"
CPU_FLAGS="$(grep -m1 '^flags' /proc/cpuinfo | cut -d: -f2- || true)"
echo "GUEST_INFO kernel=$UNAME_R cpu=$CPU_MODEL"

# 1. Run full suite as root (UID 0)
/opt/rcore/minimal_entry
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
    (cd "$WORK_DIR/rootfs-musl" && find . -print0 | cpio --null -o -H newc --quiet > "$MUSL_INITRD")
) &
INITRD_PIDS+=("$!")

# C. GNU / glibc Multi-User Linux OS initramfs
(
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
    (cd "$WORK_DIR/rootfs-gnu" && find . -print0 | cpio --null -o -H newc --quiet > "$GNU_INITRD")
) &
INITRD_PIDS+=("$!")

# D. AArch64 Musl / BusyBox OS initramfs
(
    mkdir -p "$WORK_DIR/rootfs-arm64"/{bin,dev,etc,proc,sys,tmp,opt/rcore}
    cp "$BUSYBOX_STATIC_ARM64" "$WORK_DIR/rootfs-arm64/bin/busybox"
    chmod 0755 "$WORK_DIR/rootfs-arm64/bin/busybox"
    for applet in sh mount uname grep setuidgid sleep; do
        ln -s busybox "$WORK_DIR/rootfs-arm64/bin/$applet"
    done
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
    cp "$ARM_REL_MINIMAL" "$WORK_DIR/rootfs-arm64/opt/rcore/minimal_entry"
    cp "$ARM_REL_STARTUP" "$WORK_DIR/rootfs-arm64/opt/rcore/startup_and_mem"
    cp "$ARM_REL_ALLOC" "$WORK_DIR/rootfs-arm64/opt/rcore/alloc_suite"
    cp "$ARM_REL_COLL" "$WORK_DIR/rootfs-arm64/opt/rcore/collections_suite"
    cp "$ARM_REL_DET" "$WORK_DIR/rootfs-arm64/opt/rcore/determinism_suite"
    chmod 0755 "$WORK_DIR/rootfs-arm64/opt/rcore/"*

    cat > "$WORK_DIR/rootfs-arm64/init" <<'EOF'
#!/bin/busybox sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

echo "ARM64_GUEST kernel=$(uname -r) arch=$(uname -m)"
/opt/rcore/minimal_entry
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
    (cd "$WORK_DIR/rootfs-arm64" && find . -print0 | cpio --null -o -H newc --quiet > "$ARM_INITRD")
) &
INITRD_PIDS+=("$!")

for pid in "${INITRD_PIDS[@]}"; do
    wait "$pid"
done

# ----------------------------------------------------------------------------
# 4. Parallel Check Runner Infrastructure (Longest-Processing-Time-First)
# ----------------------------------------------------------------------------
check_quser_x86() {
    local sub_pids=()
    for cpu in qemu64 Opteron_G1 Conroe Nehalem Haswell Skylake-Server SapphireRapids EPYC-Genoa max; do
        (
            out="$(RCORE_EXPECT_ENV=u_ok RCORE_PROBE_VAR=u_ok RCORE_REQUIRE_ARG=arg_ok \
                qemu-x86_64 -cpu "$cpu" -B 0x10000000 "$X86_REL_PROBE" --expect-arg arg_ok)"
            [[ "$out" == "entrypoint_abi_probe ok" ]]
        ) &
        sub_pids+=("$!")
    done
    for pid in "${sub_pids[@]}"; do
        wait "$pid"
    done
}

check_quser_arm64() {
    local sub_pids=()
    for cpu in cortex-a53 cortex-a72 neoverse-n1 max; do
        (
            out="$(RCORE_EXPECT_ENV=arm_ok RCORE_PROBE_VAR=arm_ok RCORE_REQUIRE_ARG=arm_arg \
                qemu-aarch64 -cpu "$cpu" "$ARM_REL_PROBE" --expect-arg arm_arg)"
            [[ "$out" == "entrypoint_abi_probe ok" ]]
            [[ "$(qemu-aarch64 -cpu "$cpu" "$ARM_REL_STARTUP")" == "startup_and_mem ok" ]]
            [[ "$(qemu-aarch64 -cpu "$cpu" "$ARM_REL_ALLOC")" == "alloc_suite ok" ]]
            [[ "$(qemu-aarch64 -cpu "$cpu" "$ARM_REL_COLL")" == "collections_suite ok" ]]
            [[ "$(qemu-aarch64 -cpu "$cpu" "$ARM_REL_DET")" == "determinism_suite ok" ]]
            qemu-aarch64 -cpu "$cpu" "$ARM_REL_MINIMAL"
        ) &
        sub_pids+=("$!")
    done
    for pid in "${sub_pids[@]}"; do
        wait "$pid"
    done
}

check_pid1_vm() {
    local id="$1"
    local log_file="$WORK_DIR/vm-${id}.log"
    local err_file="$WORK_DIR/vm-${id}.err"
    timeout 60s qemu-system-x86_64 \
        -accel "$VM_ACCEL" \
        -cpu "$VM_FAST_CPU" \
        -m 256M \
        -vga none \
        -nic none \
        -display none \
        -serial "file:$log_file" \
        -no-reboot \
        -kernel "$KERNEL_X86_6_18" \
        -initrd "$PID1_INITRD" \
        -append "console=ttyS0 quiet panic=-1 rdinit=/init" \
        </dev/null >"$err_file" 2>&1 || true
    if ! grep -q "entrypoint_abi_probe ok" "$log_file" || ! grep -q "exitcode=0x00000000" "$log_file"; then
        echo "FAILED Bare PID-1 VM — qemu stderr:" >&2
        cat "$err_file" >&2 || true
        echo "FAILED Bare PID-1 VM — serial log tail:" >&2
        tail -n 60 "$log_file" >&2 || true
        return 1
    fi
}

check_x86_vm() {
    local id="$1"
    local label="$2"
    local accel="$3"
    local cpu="$4"
    local kernel="$5"
    local initrd="$6"
    local cmdline="$7"
    local expect_token="$8"
    local extra_token="${9:-}"
    local log_file="$WORK_DIR/vm-${id}.log"
    local err_file="$WORK_DIR/vm-${id}.err"

    local extra_kargs=""
    if [[ "$accel" == "tcg" ]]; then
        extra_kargs="pci=off i8042.noaux i8042.nokbd"
    fi

    timeout 90s qemu-system-x86_64 \
        -accel "$accel" \
        -cpu "$cpu" \
        -m 256M \
        -smp 1 \
        -vga none \
        -nic none \
        -display none \
        -serial "file:$log_file" \
        -no-reboot \
        -kernel "$kernel" \
        -initrd "$initrd" \
        -append "console=ttyS0 quiet panic=-1 $extra_kargs $cmdline" \
        </dev/null >"$err_file" 2>&1 || true

    if ! grep -q "$expect_token" "$log_file" \
        || { [[ -n "$extra_token" ]] && ! grep -q "$extra_token" "$log_file"; } \
        || grep -Eq "Kernel panic|Oops:|general protection fault|invalid opcode|segfault at" "$log_file"; then
        echo "FAILED VM [$label] — qemu stderr:" >&2
        cat "$err_file" >&2 || true
        echo "FAILED VM [$label] — serial log tail:" >&2
        tail -n 60 "$log_file" >&2 || true
        return 1
    fi
}

check_arm64_vm() {
    local id="$1"
    local label="$2"
    local cpu="$3"
    local kernel="$4"
    local extra_token="${5:-}"
    local log_file="$WORK_DIR/vm-${id}.log"
    local err_file="$WORK_DIR/vm-${id}.err"

    timeout 120s qemu-system-aarch64 \
        -machine virt \
        -accel tcg,thread=multi \
        -cpu "$cpu" \
        -m 256M \
        -smp 2 \
        -nodefaults \
        -no-user-config \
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
        return 1
    fi
}

VM_ACCEL="tcg"
VM_FAST_CPU="max"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    VM_ACCEL="kvm"
    VM_FAST_CPU="host"
fi

declare -A LABELS=()
LABELS[2]="qemu-x86_64 user-mode across 9 CPU models with shifted guest base"
LABELS[3]="qemu-aarch64 user-mode across Armv8.0..Armv9 CPUs (cortex-a53, cortex-a72, neoverse-n1, max/BTI)"
LABELS[4]="Bare Linux kernel PID-1 (/init) exited cleanly with exitcode=0x00000000"
LABELS[5]="Kernel Linux 6.1 LTS (Musl/BusyBox OS, root + UID 1000)"
LABELS[6]="Kernel Linux 6.6 LTS (Musl/BusyBox OS, root + UID 1000)"
LABELS[7]="Kernel Linux 6.12 LTS (Musl/BusyBox OS, root + UID 1000)"
LABELS[8]="Kernel Linux 6.18 LTS (Musl/BusyBox OS, root + UID 1000)"
LABELS[9]="Kernel Linux 7.3 Stable (Musl/BusyBox OS, root + UID 1000)"
LABELS[10]="Kernel Linux 7.3 Zen (Musl/BusyBox OS, root + UID 1000)"
LABELS[11]="Hardened Kernel Profile (PTI + KASLR + vsyscall=none + ia32_emulation=0 + ibt=on + mmap_min_addr=65536)"
LABELS[12]="GNU/glibc Multi-User OS Userland (bash + coreutils + chroot UID 1000 on Linux 6.12 LTS)"
LABELS[13]="GNU/glibc Multi-User OS Userland (bash + coreutils + chroot UID 1000 on Linux 7.3)"
LABELS[14]="x86_64 CPU [TCG]: AMD Opteron_G1 (2003 K8 baseline x86-64-v1)"
LABELS[15]="x86_64 CPU [TCG]: Intel Conroe (2006 Core 2 EM64T x86-64-v1)"
LABELS[16]="x86_64 CPU [TCG]: Intel Nehalem (2008 x86-64-v2 + target-cpu=x86-64-v2)"
LABELS[17]="x86_64 CPU [TCG]: Intel SandyBridge (2011 AVX1)"
LABELS[18]="x86_64 CPU [TCG]: Intel Haswell (2013 x86-64-v3 AVX2/BMI2 + target-cpu=x86-64-v3)"
LABELS[19]="x86_64 CPU [TCG]: Intel Skylake-Server (2017 Xeon)"
LABELS[20]="x86_64 CPU [TCG]: Intel Icelake-Server (5-level paging LA57 57-bit VA)"
LABELS[21]="x86_64 CPU [TCG]: Intel SapphireRapids (Intel CET IBT+SHSTK + LA57)"
LABELS[22]="x86_64 CPU [TCG]: Intel GraniteRapids (Xeon 6)"
LABELS[23]="x86_64 CPU [TCG]: Intel ClearwaterForest (E-core Xeon)"
LABELS[24]="x86_64 CPU [TCG]: Intel Denverton (Atom server)"
LABELS[25]="x86_64 CPU [TCG]: AMD EPYC (Zen 1)"
LABELS[26]="x86_64 CPU [TCG]: AMD EPYC-Rome (Zen 2 + UMIP)"
LABELS[27]="x86_64 CPU [TCG]: AMD EPYC-Milan (Zen 3 + PKU + FSRM)"
LABELS[28]="x86_64 CPU [TCG]: AMD EPYC-Genoa (Zen 4 + LA57 + CET SHSTK)"
LABELS[29]="x86_64 CPU [TCG]: AMD EPYC-Turin (Zen 5)"
LABELS[30]="x86_64 CPU [TCG]: Hygon Dhyana"

HAS_KVM_HOST_CHECK=0
if [[ "$VM_ACCEL" == "kvm" ]]; then
    HAS_KVM_HOST_CHECK=1
    if grep -m1 '^flags' /proc/cpuinfo | grep -qw avx512f; then
        LABELS[31]="x86_64 CPU [KVM Hardware]: Host physical CPU (-accel kvm -cpu host + AVX-512 x86-64-v4)"
        KVM_EXTRA_TOKEN="AVX512_EXECUTED=1"
    else
        LABELS[31]="x86_64 CPU [KVM Hardware]: Host physical CPU (-accel kvm -cpu host)"
        KVM_EXTRA_TOKEN=""
    fi
fi

ARM_BASE_ID=$((31 + HAS_KVM_HOST_CHECK))
ARM_MAX_ID=$((32 + HAS_KVM_HOST_CHECK))
TOTAL_CHECKS="$ARM_MAX_ID"
LABELS[$ARM_BASE_ID]="AArch64 VM [TCG]: Cortex-A53 (Armv8.0-A baseline) on Linux 6.12 LTS"
LABELS[$ARM_MAX_ID]="AArch64 VM [TCG]: Max (Armv9 + BTI + PAC + SVE) on Linux 6.18 LTS"

MAX_JOBS="$(nproc 2>/dev/null || echo 4)"
ACTIVE_JOBS=0
CHECK_PIDS=()

spawn_check() {
    local id="$1"
    shift
    if (( ACTIVE_JOBS >= MAX_JOBS )); then
        wait -n || true
        ACTIVE_JOBS=$((ACTIVE_JOBS - 1))
    fi
    (
        if "$@" >"$WORK_DIR/check-$id.out" 2>&1; then
            touch "$WORK_DIR/check-$id.ok"
        else
            exit 1
        fi
    ) &
    CHECK_PIDS+=("$!")
    ACTIVE_JOBS=$((ACTIVE_JOBS + 1))
}

log_step "Executing parallel QEMU user-mode, multi-kernel, multi-OS, x86_64 TCG/KVM, and AArch64 VM matrix ($MAX_JOBS workers)"

# Launch Longest-Processing-Time-First: AArch64 TCG VMs + x86_64 TCG VMs first, then KVM + user-mode.
# `pauth-impdef=on` uses QEMU's fast implementation-defined PAC hash instead of software QARMA5
# block ciphers on every kernel function call while still enforcing Armv9 PAC + BTI + SVE!
spawn_check "$ARM_MAX_ID" check_arm64_vm "$ARM_MAX_ID" "${LABELS[$ARM_MAX_ID]}" "max,pauth-impdef=on" "$KERNEL_ARM64_6_18" "ARM64_SVE_VERIFIED=1"
spawn_check "$ARM_BASE_ID" check_arm64_vm "$ARM_BASE_ID" "${LABELS[$ARM_BASE_ID]}" "cortex-a53" "$KERNEL_ARM64_6_12"

spawn_check 14 check_x86_vm 14 "${LABELS[14]}" "tcg" "Opteron_G1" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rdinit=/init" "RCORE_VM_PASS"
spawn_check 15 check_x86_vm 15 "${LABELS[15]}" "tcg" "Conroe" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rdinit=/init" "RCORE_VM_PASS"
spawn_check 16 check_x86_vm 16 "${LABELS[16]}" "tcg" "Nehalem" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v2 rdinit=/init" "RCORE_VM_PASS"
spawn_check 17 check_x86_vm 17 "${LABELS[17]}" "tcg" "SandyBridge" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v2 rdinit=/init" "RCORE_VM_PASS"
spawn_check 18 check_x86_vm 18 "${LABELS[18]}" "tcg" "Haswell" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v3 rdinit=/init" "RCORE_VM_PASS"
spawn_check 19 check_x86_vm 19 "${LABELS[19]}" "tcg" "Skylake-Server" "$KERNEL_X86_6_18" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS"
spawn_check 20 check_x86_vm 20 "${LABELS[20]}" "tcg" "Icelake-Server,+la57" "$KERNEL_X86_6_18" "$MUSL_INITRD" "nokaslr rcore_expect_la57=1 rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS" "LA57_VERIFIED=1"
spawn_check 21 check_x86_vm 21 "${LABELS[21]}" "tcg" "SapphireRapids,+la57" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr ibt=on rcore_expect_la57=1 rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS" "LA57_VERIFIED=1"
spawn_check 22 check_x86_vm 22 "${LABELS[22]}" "tcg" "GraniteRapids" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS"
spawn_check 23 check_x86_vm 23 "${LABELS[23]}" "tcg" "ClearwaterForest" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr rcore_isa=v3 rdinit=/init" "RCORE_VM_PASS"
spawn_check 24 check_x86_vm 24 "${LABELS[24]}" "tcg" "Denverton" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rdinit=/init" "RCORE_VM_PASS"
spawn_check 25 check_x86_vm 25 "${LABELS[25]}" "tcg" "EPYC" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v3 rdinit=/init" "RCORE_VM_PASS"
spawn_check 26 check_x86_vm 26 "${LABELS[26]}" "tcg" "EPYC-Rome" "$KERNEL_X86_6_18" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v3 rdinit=/init" "RCORE_VM_PASS"
spawn_check 27 check_x86_vm 27 "${LABELS[27]}" "tcg" "EPYC-Milan" "$KERNEL_X86_6_18" "$MUSL_INITRD" "nokaslr no5lvl rcore_isa=v3 rdinit=/init" "RCORE_VM_PASS"
spawn_check 28 check_x86_vm 28 "${LABELS[28]}" "tcg" "EPYC-Genoa,+la57" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr rcore_expect_la57=1 rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS" "LA57_VERIFIED=1"
spawn_check 29 check_x86_vm 29 "${LABELS[29]}" "tcg" "EPYC-Turin" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS"
spawn_check 30 check_x86_vm 30 "${LABELS[30]}" "tcg" "Dhyana" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr no5lvl rdinit=/init" "RCORE_VM_PASS"

spawn_check 12 check_x86_vm 12 "${LABELS[12]}" "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_6_12" "$GNU_INITRD" "rdinit=/init" "RCORE_GNU_OS_PASS"
spawn_check 13 check_x86_vm 13 "${LABELS[13]}" "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_7_3" "$GNU_INITRD" "rdinit=/init" "RCORE_GNU_OS_PASS"
spawn_check 11 check_x86_vm 11 "${LABELS[11]}" "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_7_3" "$MUSL_INITRD" "kaslr pti=on vsyscall=none ia32_emulation=0 randomize_kstack_offset=on page_alloc.shuffle=1 ibt=on rdinit=/init" "RCORE_VM_PASS"
spawn_check 5 check_x86_vm 5 "${LABELS[5]}" "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_6_1" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
spawn_check 6 check_x86_vm 6 "${LABELS[6]}" "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_6_6" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
spawn_check 7 check_x86_vm 7 "${LABELS[7]}" "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_6_12" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
spawn_check 8 check_x86_vm 8 "${LABELS[8]}" "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_6_18" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
spawn_check 9 check_x86_vm 9 "${LABELS[9]}" "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_7_3" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
spawn_check 10 check_x86_vm 10 "${LABELS[10]}" "$VM_ACCEL" "$VM_FAST_CPU" "$KERNEL_X86_ZEN" "$MUSL_INITRD" "nokaslr rdinit=/init" "RCORE_VM_PASS"
spawn_check 4 check_pid1_vm 4

if (( HAS_KVM_HOST_CHECK == 1 )); then
    spawn_check 31 check_x86_vm 31 "${LABELS[31]}" "kvm" "host" "$KERNEL_X86_7_3" "$MUSL_INITRD" "rcore_isa=v4 rdinit=/init" "RCORE_VM_PASS" "$KVM_EXTRA_TOKEN"
fi

spawn_check 2 check_quser_x86
spawn_check 3 check_quser_arm64

for pid in "${CHECK_PIDS[@]}"; do
    wait "$pid" || true
done

FAILED=0
for (( id = 2; id <= TOTAL_CHECKS; id++ )); do
    if [[ -f "$WORK_DIR/check-$id.ok" ]]; then
        printf '  [PASS %02d] %s\n' "$id" "${LABELS[$id]}"
    else
        FAILED=1
        printf '  [FAIL %02d] %s\n' "$id" "${LABELS[$id]}" >&2
        cat "$WORK_DIR/check-$id.out" >&2 || true
    fi
done

if (( FAILED != 0 )); then
    exit 1
fi

printf '\n============================================================\n'
printf 'ALL %d QEMU HARDWARE, KERNEL, AND OS VERIFICATION CHECKS PASSED!\n' "$TOTAL_CHECKS"
printf '============================================================\n'
