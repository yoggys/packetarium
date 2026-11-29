#!/usr/bin/env bash
# Installs what Packetarium needs on macOS and builds it. The packet capture
# library ships with macOS; only the Xcode command line tools and Rust are needed.
#
#   bash scripts/setup-macos.sh              install, build
#   bash scripts/setup-macos.sh --run        ... and start it (with sudo, to capture)
#   bash scripts/setup-macos.sh --bpf        let admin users capture without sudo until the next reboot
#   bash scripts/setup-macos.sh --skip-build only install the prerequisites
set -euo pipefail
cd "$(dirname "$0")/.."

RUN=0 BPF=0 BUILD=1
for arg in "$@"; do
    case "$arg" in
        --run) RUN=1 ;;
        --bpf) BPF=1 ;;
        --skip-build) BUILD=0 ;;
        -h | --help) sed -n '2,9p' "$0"; exit 0 ;;
        *) echo "Unknown option: $arg (see --help)"; exit 1 ;;
    esac
done

step() { printf '\n\033[36m==> %s\033[0m\n' "$*"; }
ok() { printf '    \033[32m%s\033[0m\n' "$*"; }

step "Xcode command line tools (C compiler and SDK)"
if ! xcode-select -p >/dev/null 2>&1; then
    xcode-select --install || true
    echo "    Finish the installer that just opened, then run this script again."
    exit 1
fi
ok "$(xcode-select -p)"

step "Rust toolchain"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
if ! command -v cargo >/dev/null; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    . "$HOME/.cargo/env"
fi
ok "$(cargo --version)"

if [ "$BUILD" = 0 ]; then
    step "Done (build skipped)"
    exit 0
fi

step "Building Packetarium (release)"
cargo build --release
BIN="$PWD/target/release/packetarium"
ok "built $BIN"

if [ "$BPF" = 1 ]; then
    step "Capture rights (until reboot)"
    sudo chgrp admin /dev/bpf*
    sudo chmod g+rw /dev/bpf*
    ok "admin users can now capture without sudo"
fi

step "Run it"
echo "    sudo $BIN      (capturing needs access to /dev/bpf*; use --bpf to skip sudo)"
if [ "$RUN" = 1 ]; then
    if [ "$BPF" = 1 ]; then exec "$BIN"; else exec sudo "$BIN"; fi
fi
exit 0
