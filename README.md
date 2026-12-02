<div align="center">

<img src="assets/icon.png" width="112" alt="Packetarium icon">

# Packetarium

**A fast, friendly network traffic explorer, built in Rust.**

Capture packets, filter them without learning a syntax,<br>
follow conversations and read the data inside them.

[![CI](https://github.com/yoggys/packetarium/actions/workflows/ci.yml/badge.svg)](https://github.com/yoggys/packetarium/actions/workflows/ci.yml)
![Built with Rust](https://img.shields.io/badge/built_with-Rust-dea584)
![Windows | Linux | macOS](https://img.shields.io/badge/platform-Windows_%7C_Linux_%7C_macOS-9d80ff)
[![MIT license](https://img.shields.io/badge/license-MIT-54d6ff)](LICENSE)

[**Download**](https://github.com/yoggys/packetarium/releases/latest) · [Build from source](#getting-started)

<img src="assets/screenshots/packets.png" width="720" alt="The packet list with a decoded HTTP response">

</div>

## Features

- **Fast and native** – written in Rust and compiled to a single native executable: no language runtime, no interpreter. The interface is drawn on the GPU and only renders what's on screen, so long packet lists, big hex views and large JSON documents stay smooth. Protocol decoders, TLS decryption and the cryptography behind it are implemented in Rust too.
- **Live capture or capture files** – pick a network interface, or open a `.pcap` / `.pcapng` file.
- **One filter language, two places** – the *capture* filter decides what gets recorded, the *display* filter decides what you see. Both use the same readable syntax (`host == 10.0.0.5 && port == 443`).
- **Filter builder** – click any filter box and a builder drops down: saved filters, field / operator / value, protocol and busiest-host quick picks, and examples. Type, click, or mix both.
- **Saved filters** – keep the filters you use often, with an optional name.
- **Packets** – a live list; select one to see it decoded, layer by layer, as text, or in the hex inspector.
- **Streams** – packets merged into conversations, with TCP reassembled (reordering, retransmissions and gaps handled):
  - **Messages** – custom protocols are split into individual messages by detecting length-prefixed framing. Each message shows its type, a preview, embedded **JSON as a collapsible tree**, extracted text strings and an annotated hex view. A search starting with `.` is a **jq-style JSON query** (`.user.id`, `.items[] | select(.price > 10) | .name`): it lists the messages it finds something in, with the values.
  - **Conversation** – both directions in one colour-coded view, with runs of binary bytes collapsed so the readable parts stand out. Conversations of any size scroll smoothly, even while they grow.
  - **Decoded** – HTTP requests and responses paired up (chunked and gzip / deflate / brotli bodies decoded, JSON pretty-printed, forms decoded), DNS queries and answers, TLS handshake details. **Copy as curl** turns each HTTP request into a command you can replay.
  - **Hex** – the whole conversation, coloured by direction.
- **Protocols** – Ethernet, VLAN, ARP, IPv4/IPv6, TCP, UDP, ICMP (echo ids, the packet an error refers to), DNS / mDNS / LLMNR, DHCP, NTP, SSDP, NetBIOS names, HTTP/1.x, HTTP/2, HTTP/3, TLS and QUIC.
- **TLS & QUIC details** – Client/Server Hello, server names, ALPN, JA3 / JA3S / JA4 fingerprints and the certificate chain (subject, issuer, validity, alternative names, key, SHA-256). QUIC Initial packets are decrypted (their keys are public), so QUIC server names show up too.
- **HTTPS decryption** – load a TLS key log file (the `SSLKEYLOGFILE` format browsers and many apps can write; **HTTPS keys ▾ → Make browsers log their keys** sets it up on Windows) and TLS 1.2 / 1.3 connections (AES-GCM, ChaCha20-Poly1305, and for TLS 1.2 also AES-CBC) and QUIC connections are decrypted: their requests, responses, WebSocket messages and certificates show up like plain traffic. A connection that can't be decrypted says why (no key, unsupported cipher, handshake not captured).
- **HTTP/2** – frames and HPACK-compressed headers are decoded; each stream's request and response appear in the Decoded and Messages tabs, and gRPC payloads are split into Protobuf messages.
- **HTTP/3** – decrypted QUIC connections are put back together stream by stream (reordering, retransmissions and key updates handled); HTTP/3 requests and responses, with their QPACK-compressed headers, appear in the Decoded and Messages tabs like HTTP/2.
- **WebSocket** – upgraded connections are split into WebSocket messages: unmasked, joined from fragments and decompressed.
- **Binary formats** – Protobuf (without a schema), MessagePack, CBOR, BSON, gzip / zlib and base64 inside messages and packets are recognised and shown as a JSON tree.
- **Programs** – during a live capture each connection is matched to the program that owns it (Windows and Linux): a *Program* column, `process == game.exe` filters and a per-program overview.
- **TCP health** – retransmissions, out-of-order segments, duplicate ACKs, zero windows, resets and missing data are flagged on packets (filter with `tcp.problem` or `retransmission`), and each stream shows connect time, round-trip times and a traffic graph.
- **Find** – Ctrl+F searches packet bytes and Info text (or stream data, decrypted when it was) for text, hex bytes or a regular expression. Every match is highlighted: in the packet's hex view, and in a stream's Conversation and Hex tabs, where F3 / Shift+F3 step through the matches one by one and then on to the next matching stream.
- **Overview** – totals, protocol mix, top hosts, biggest conversations and traffic over time; click anything to filter by it.
- **Hex inspector** – offset / hex / ASCII columns, bytes coloured by protocol layer or message field, and hover details showing 16/32/64-bit integers and floats in both byte orders.
- **Hostnames everywhere** – names are learned from DNS answers, TLS server names and HTTP `Host` headers, so `host == example.com` works even though packets only carry addresses.
- **Import / Export** – open `.pcap` / `.pcapng` files (button, recent files, drag and drop, or double-click once *Open .pcap files with Packetarium* is enabled in Help); export the shown packets as `.pcap`, CSV or JSON (with decoded layers), streams as CSV, a stream's messages as JSON with their decoded documents, and HTTP requests and responses as a **HAR** file for browser developer tools, Postman or Fiddler (decrypted HTTPS, HTTP/2 and HTTP/3 included).
- **Long captures** – optionally keep only the newest packets in memory (100k – 5M); older ones are dropped or saved to rolling `.pcap` files in a folder you choose.
- **Columns & colours** – choose the packet-list columns and the time format (since start, since previous packet, local clock, date, Unix time), and colour rows with display-filter rules.
- **Remembers your setup** – interface, promiscuous mode, capture filter, columns, time format, colouring rules, recent files and memory limit are restored next time.
- **Comfortable** – custom dark "galaxy" theme with its own title bar, keyboard shortcuts and right-click actions. On Windows it asks for administrator rights at launch (live capture usually needs them) and still works if you decline.

## Screenshots

<table>
  <tr>
    <td align="center"><img src="assets/screenshots/messages.png" width="400" alt="Messages of a connection with a JSON tree"><br><sub>Messages as JSON trees</sub></td>
    <td align="center"><img src="assets/screenshots/tls.png" width="400" alt="TLS handshake, fingerprints and certificate chain"><br><sub>TLS details and certificates</sub></td>
  </tr>
</table>

<sub>All screenshots use a made-up demo capture.</sub>

## Download

Grab `packetarium-…-windows-x64.exe` from the [latest release](https://github.com/yoggys/packetarium/releases/latest) and run it. That's all: on first launch Packetarium offers to install the packet-capture driver if it's missing.

The executable isn't code-signed, so Windows may show a SmartScreen warning ("Windows protected your PC" → **More info** → **Run anyway**) and the administrator prompt lists the publisher as unknown. If you prefer, build it yourself as described below.

Each release also has:

- **Linux**: an AppImage (`…-linux-x86_64.AppImage`, one file: make it executable and start it) or a plain program (`…-linux-x86_64.tar.gz`). Both include the packet-capture library and only need GTK 3, which desktop systems have. Capturing needs extra rights, see [Linux](#linux).
- **macOS** on Apple silicon (`…-macos-arm64.tar.gz`): not notarized, so macOS blocks the first start. Allow it under System Settings → Privacy & Security → **Open Anyway**, or run `xattr -d com.apple.quarantine packetarium`. Capturing needs `sudo`, see [macOS](#macos).

## Getting started

Setup scripts for each system live in [`scripts/`](scripts). They install what's missing, build the app and tell you how to start it.

### Windows

Double-click **`scripts\setup.bat`** (or run `.\scripts\setup.ps1` in PowerShell). It:

1. installs the Rust toolchain if `cargo` is missing,
2. checks for the C++ build tools (and offers to install them),
3. downloads the packet-capture SDK into `.\npcap-sdk` (needed for linking),
4. builds the app.

`scripts\setup.bat -Run` also starts it afterwards; `-SkipBuild` only installs the prerequisites.

Then start `target\release\packetarium.exe`. The executable is self-contained, so you can copy it anywhere.

On first launch, if the packet-capture driver isn't installed, Packetarium shows a setup screen: **Download and install** fetches the driver installer (kept in a `redist` folder next to the app, so it's only downloaded once) and runs it, and the app continues as soon as it's done. A driver that's already installed is used as-is.

Each time it starts, Packetarium asks Windows for administrator rights. Accept to capture right away; decline and it runs normally, and **Start** offers to restart elevated later if capturing needs it. To stop the prompt, untick *Ask for administrator rights when Packetarium starts* in Help (F1), or start it with `--no-admin-prompt`.

### Linux

```bash
bash scripts/setup-linux.sh          # add --run to start it afterwards
```

It installs the packet-capture and GTK 3 development packages (apt, dnf, pacman or zypper), Rust if needed, builds the app and grants it capture rights, so it runs without `sudo`:

```bash
./target/release/packetarium
```

Capture rights are lost when the binary is rebuilt; run the script again, or `sudo setcap cap_net_raw,cap_net_admin=eip target/release/packetarium`.

The release downloads need only GTK 3 (`sudo apt install libgtk-3-0` if it's missing). Opening capture files works right away; for live capture, give the program capture rights once. With the `.tar.gz`, run the `setcap` command above on the extracted `packetarium`. An AppImage can't keep capture rights itself, so unpack it once and start it from there:

```bash
./packetarium-…-linux-x86_64.AppImage --appimage-extract    # creates squashfs-root/
sudo setcap cap_net_raw,cap_net_admin=eip squashfs-root/usr/bin/packetarium
squashfs-root/AppRun
```

### macOS

```bash
bash scripts/setup-macos.sh          # add --run to start it afterwards
```

It checks for the Xcode command line tools, installs Rust if needed and builds the app. The packet-capture library ships with macOS. Capturing needs access to `/dev/bpf*`, so start it with `sudo ./target/release/packetarium`, or run the script with `--bpf` to let admin users capture without `sudo` until the next reboot.

## Using it

1. **Capture row** – pick an interface and press **Start** (Ctrl+E). **Import…** opens a `.pcap` / `.pcapng` file (Ctrl+O), **Export…** saves what's shown.
2. **Filters row** – click the *Capture* box to limit what gets recorded (applied when a capture starts), or the *Display* box to choose what's shown (applies as you type). Each box opens its builder.
3. **Packets** – click a packet to inspect it; double-click to open its conversation; right-click to filter by host, port or conversation.
4. **Streams** – click a conversation. *Messages* is usually the most readable view for custom protocols; *Decoded* for HTTP, DNS and TLS.
5. **Overview** – the big picture; click a protocol, host or conversation to drill in.

### Filter syntax

Both filter boxes understand this syntax:

| Filter | Meaning |
|---|---|
| `host == 10.0.0.5` | either address (`host 10.0.0.5` works too) |
| `host == example.com` | an address seen with that name (subdomains match too) |
| `src == 192.168.1.0/24`, `dst != 10.0.0.1` | source / destination address or network |
| `port == 443`, `sport`, `dport` | either / source / destination port; ranges: `port == 8000-8080`; also `<` `>` |
| `tcp.port == 80`, `udp.port == 53` | port together with a protocol |
| `tcp` `udp` `dns` `icmp` `arp` `ipv6` | protocols as bare words |
| `len > 1000` | packet length |
| `a && b`, `a \|\| b`, `!a`, `( … )` | combine conditions (`and`, `or`, `not` also work) |

Display filter only:

| Filter | Meaning |
|---|---|
| `http` `tls` `quic` `mdns` | protocols recognised from the packet contents |
| `host contains cdn` | substring of an address or learned name |
| `payload contains "GET"` | bytes in the payload; `~` ignores case; hex: `payload contains 0x160301` |
| `info contains login` | text of the Info column |
| `stream == 12` | one conversation |
| `process == game.exe`, `process contains game` | traffic of one program (live capture) |
| `retransmission` `out_of_order` `duplicate_ack` `zero_window` `reset` | TCP problems; `tcp.problem` matches any of them. `retransmission` includes `fast_retransmission` and `spurious_retransmission` |
| `keep_alive` | keep-alive packets (normal, not counted as a problem) |

The capture filter is translated into the kernel's packet-filter language before the capture starts (hover the ✓ next to it to see the result). Raw kernel syntax such as `net 10.0.0.0/8` is accepted there as well.

### Keyboard shortcuts

On macOS use ⌘ instead of Ctrl.

| Keys | Action |
|---|---|
| Ctrl+E | start / stop capturing |
| Ctrl+O | import (open) a capture file |
| Ctrl+S | export the shown packets as `.pcap` |
| Ctrl+F | find text, hex bytes or a regex |
| F3 / Shift+F3 | next / previous match |
| Ctrl+L | jump to the display filter |
| Ctrl+1 / 2 / 3 | Packets / Streams / Overview |
| Esc | close the filter builder |
| F1 | help and filter cheat sheet |

### Saved filters and settings

Saved filters (`filters.txt`) and remembered settings (`settings.txt`) are plain text files you can edit or share:

- Windows: `%APPDATA%\Packetarium\`
- Linux / macOS: `~/.config/Packetarium/`

### Command line

```
packetarium [FILE]                         open a capture file
packetarium --capture DEVICE [--bpf FILTER] [--no-promisc]
                                           start capturing on DEVICE right away
packetarium --device DEVICE                preselect DEVICE without starting
packetarium --no-admin-prompt              don't ask for administrator rights (Windows)
```

## Limitations

- Encrypted traffic shows only handshake details unless a key log with that connection's keys is loaded. TLS 1.0 / 1.1 connections and QUIC 0-RTT data aren't decrypted, and HTTP/3 server push isn't decoded.
- By default everything is kept in memory. For long captures, set a limit under the capture **Options ▾** (older packets can be saved to rolling `.pcap` files) or use a capture filter.

## Development

```bash
cargo test            # parsers, filters, reassembly, decoders, export
cargo build --release
```

Every push is checked by [CI](.github/workflows/ci.yml): formatting, lints, tests and builds on Windows, Linux and macOS. Releases are made from [conventional commit](https://www.conventionalcommits.org) messages; see [CONTRIBUTING.md](CONTRIBUTING.md) for how versions, the changelog and the downloads are produced.

| Path | Contents |
|---|---|
| `src/app.rs` | the user interface |
| `src/titlebar.rs`, `src/theme.rs` | window chrome, colours, fonts, background |
| `src/capture.rs` | interface list, capture thread, capture-filter validation |
| `src/driver.rs` | capture-driver detection and first-launch setup (Windows) |
| `src/packet.rs` | link / IP / TCP / UDP / ICMP / ARP parsing, protocol detection, learned names |
| `src/stream.rs` | conversations and TCP reassembly |
| `src/filter.rs` | filter language: parser, evaluator, capture-filter translation |
| `src/decode/` | HTTP, HTTP/2, HTTP/3, DNS, TLS, QUIC (and their decryption), WebSocket, certificates, local-network protocols, binary formats, JSON, message framing |
| `src/crypto.rs` | hashes, HKDF, TLS PRF, AES-GCM and ChaCha20-Poly1305 (QUIC Initial packets, HTTPS decryption) |
| `src/overview.rs`, `src/export.rs` | statistics and `.pcap` export |
| `src/procs.rs`, `src/search.rs` | connection → program mapping, Find |
| `src/clock.rs`, `src/assoc.rs` | local time formatting, file-type registration (Windows) |
| `src/hexview.rs`, `src/jsonview.rs` | hex inspector, JSON tree and large-text widgets |
| `src/saved.rs`, `src/settings.rs` | saved filters, remembered settings |
| `src/elevation.rs`, `src/dropfiles.rs` | administrator prompt and restart, file drops while elevated (Windows) |
| `src/inflate.rs` | gzip / zlib / deflate / brotli decompression |
| `src/icon.rs`, `src/icons.rs` | app icon, vector UI icons |
| `assets/` | app icon images |
| `scripts/` | setup scripts for Windows, Linux and macOS |

## License

MIT © YoggieS, see [LICENSE](LICENSE). The libraries Packetarium is built on use permissive open-source licences (MIT, Apache-2.0, BSD, Zlib and similar). The packet-capture driver is not part of this project or its releases; on Windows the app downloads it from its official site when you choose to install it.
