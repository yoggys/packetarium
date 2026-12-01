#!/usr/bin/env bash
# Builds the Linux downloads: the program with the packet-capture library built
# in (so it needs only GTK 3 at runtime), as a .tar.gz and as an AppImage.
#
#   bash scripts/linux-release.sh packetarium-v0.0.2-linux-x86_64
#
# Writes <name>.tar.gz and <name>.AppImage here. Needs a C compiler, flex,
# bison, curl, desktop-file-utils and the GTK 3 development packages. Used by the release and
# nightly workflows.
set -euo pipefail
cd "$(dirname "$0")/.."

NAME="${1:?usage: linux-release.sh <name>}"
PCAP_VERSION=1.10.5
APPIMAGETOOL_VERSION=1.9.0
WORK="$PWD/target/linux-release"
mkdir -p "$WORK"

step() { printf '\n==> %s\n' "$*"; }

step "libpcap $PCAP_VERSION, static, without optional extras (D-Bus, RDMA, USB, Bluetooth)"
if [ ! -f "$WORK/pcap/lib/libpcap.a" ]; then
    curl -sSfL "https://www.tcpdump.org/release/libpcap-$PCAP_VERSION.tar.xz" | tar xJ -C "$WORK"
    (
        cd "$WORK/libpcap-$PCAP_VERSION"
        ./configure --prefix="$WORK/pcap" --disable-shared --disable-usb --disable-netmap \
            --disable-bluetooth --disable-dbus --disable-rdma --without-libnl --quiet
        make -j"$(nproc)" >/dev/null
        make install >/dev/null
    )
fi

step "Building Packetarium"
# Only the static library is in this folder, so the linker takes it.
LIBPCAP_LIBDIR="$WORK/pcap/lib" LIBPCAP_VER="$PCAP_VERSION" cargo build --release
BIN=target/release/packetarium
if ldd "$BIN" | grep -q libpcap; then
    echo "libpcap is still linked as a shared library"
    exit 1
fi

step "$NAME.tar.gz"
rm -rf "${WORK:?}/$NAME"
mkdir -p "$WORK/$NAME"
cp "$BIN" README.md LICENSE "$WORK/$NAME/"
tar czf "$NAME.tar.gz" -C "$WORK" "$NAME"

step "$NAME.AppImage"
APPDIR="$WORK/AppDir"
rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor/256x256/apps"
cp "$BIN" "$APPDIR/usr/bin/packetarium"
cp assets/icon.png "$APPDIR/packetarium.png"
cp assets/icon.png "$APPDIR/usr/share/icons/hicolor/256x256/apps/packetarium.png"
cat >"$APPDIR/packetarium.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Packetarium
Comment=Capture and explore network traffic
Exec=packetarium %F
Icon=packetarium
Terminal=false
Categories=Network;Monitor;
MimeType=application/vnd.tcpdump.pcap;application/x-pcapng;
DESKTOP
cp "$APPDIR/packetarium.desktop" "$APPDIR/usr/share/applications/"
cat >"$APPDIR/AppRun" <<'APPRUN'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/packetarium" "$@"
APPRUN
chmod +x "$APPDIR/AppRun"

TOOL="$WORK/appimagetool-$APPIMAGETOOL_VERSION"
if [ ! -x "$TOOL" ]; then
    curl -sSfL -o "$TOOL" "https://github.com/AppImage/appimagetool/releases/download/$APPIMAGETOOL_VERSION/appimagetool-x86_64.AppImage"
    chmod +x "$TOOL"
fi
# Extract-and-run: CI machines have no FUSE to mount the tool itself.
ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" --no-appstream "$APPDIR" "$NAME.AppImage"

step "Done"
ls -l "$NAME.tar.gz" "$NAME.AppImage"
