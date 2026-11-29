#!/usr/bin/env bash
# Installs what Packetarium needs on Linux, builds it, and lets it capture without sudo.
#
#   bash scripts/setup-linux.sh               install, build, grant capture rights
#   bash scripts/setup-linux.sh --run         ... and start it
#   bash scripts/setup-linux.sh --no-setcap   don't grant capture rights (use sudo instead)
#   bash scripts/setup-linux.sh --skip-build  only install the prerequisites
set -euo pipefail
cd "$(dirname "$0")/.."

RUN=0 SETCAP=1 BUILD=1
for arg in "$@"; do
    case "$arg" in
        --run) RUN=1 ;;
        --no-setcap) SETCAP=0 ;;
        --skip-build) BUILD=0 ;;
        -h | --help) sed -n '2,8p' "$0"; exit 0 ;;
        *) echo "Unknown option: $arg (see --help)"; exit 1 ;;
    esac
done

step() { printf '\n\033[36m==> %s\033[0m\n' "$*"; }
ok() { printf '    \033[32m%s\033[0m\n' "$*"; }
warn() { printf '    \033[33m%s\033[0m\n' "$*"; }
SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

step "System packages (packet capture library, GTK 3 for file dialogs, C toolchain)"
if command -v apt-get >/dev/null; then
    $SUDO apt-get update
    $SUDO apt-get install -y build-essential pkg-config curl libpcap-dev libgtk-3-dev libxkbcommon-dev libcap2-bin
elif command -v dnf >/dev/null; then
    $SUDO dnf install -y gcc make pkgconf-pkg-config curl libpcap-devel gtk3-devel libxkbcommon-devel libcap
elif command -v pacman >/dev/null; then
    $SUDO pacman -S --needed --noconfirm base-devel pkgconf curl libpcap gtk3 libxkbcommon libcap
elif command -v zypper >/dev/null; then
    $SUDO zypper install -y gcc make pkg-config curl libpcap-devel gtk3-devel libxkbcommon-devel libcap-progs
else
    warn "Unknown package manager: install a C compiler, pkg-config and the libpcap + GTK 3 development packages yourself."
fi
ok "done"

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

if [ "$SETCAP" = 1 ]; then
    step "Capture rights"
    if $SUDO setcap cap_net_raw,cap_net_admin=eip "$BIN"; then
        ok "Packetarium can capture without sudo (this is lost when you rebuild; run the script again)"
    else
        warn "setcap failed; run Packetarium with sudo to capture"
    fi
fi

step "Run it"
echo "    $BIN"
[ "$RUN" = 1 ] && exec "$BIN"
exit 0
