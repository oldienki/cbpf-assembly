#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

log() {
    printf "\n\033[1;34m==>\033[0m \033[1m%s\033[0m\n" "$1"
}

warn() {
    printf "\033[1;33m[WARN]\033[0m %s\n" "$1"
}

log "1/5 Running unit and macro tests (default / no_std mode)"
cargo test --no-default-features --lib --test macro_coverage --test proptest_vm

log "2/5 Running tests with 'libc' feature enabled"
cargo test --features libc --lib --test macro_coverage

log "3/5 Running kernel differential & proptest verification"
if [[ "$(uname -s)" == "Linux" ]]; then
    if command -v unshare >/dev/null 2>&1 && unshare -Urn true >/dev/null 2>&1; then
        unshare -Urn bash -c "
            ip link set lo up
            cargo test --features libc --test kernel_diff
            CBPF_KERNEL_DIFF=1 cargo test --features libc --test proptest_vm -- --nocapture
        "
    else
        warn "unshare -Urn is unavailable (user namespaces disabled); running userspace-only proptest"
        cargo test --features libc --test proptest_vm
    fi
else
    warn "Non-Linux host detected; skipping Linux kernel SO_ATTACH_FILTER differential tests"
fi

log "4/5 Checking pure no_std + alloc compilation"
if rustup target list --installed | grep -q "^thumbv7em-none-eabihf$"; then
    cargo check --no-default-features --target thumbv7em-none-eabihf
else
    warn "Target thumbv7em-none-eabihf not installed; skipping bare-metal check"
fi

log "5/5 Checking OpenWrt musl release build"
for target in aarch64-unknown-linux-musl x86_64-unknown-linux-musl; do
    if rustup target list --installed | grep -q "^${target}$"; then
        cargo build --release --features libc --target "$target"
    else
        warn "Target $target not installed; skipping cross-build"
    fi
done

log "All cbpf_assembly_rs verification suites passed!"
