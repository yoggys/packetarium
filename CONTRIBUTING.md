# Contributing to Packetarium

Thanks for helping! Bug reports, protocol ideas and pull requests are all welcome.

## Building

See [Getting started](README.md#getting-started). In short: install Rust, then

```bash
cargo test
cargo run --release
```

Setup scripts install everything needed: `scripts\setup.bat` on Windows (including the packet-capture SDK used for linking), `bash scripts/setup-linux.sh` on Linux and `bash scripts/setup-macos.sh` on macOS.

## Before opening a pull request

- `cargo fmt` — formatting is checked in CI.
- `cargo test` — add a test for new decoders or filter features; the decoders in `src/decode/` are plain functions over bytes and easy to test.
- `cargo clippy --all-targets` — fix what's reasonable.
- Keep the UI consistent with the existing look (colours in `src/theme.rs`, icons in `src/icons.rs`).

## Fuzzing

The decoders read untrusted network data, so `fuzz/` feeds them random and broken input to find crashes and hangs. It runs weekly in CI and on pull requests that change the decoders. To run it yourself (Linux or macOS, nightly Rust):

```bash
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run packet     # single frames, every link type
cargo +nightly fuzz run stream     # conversations: reassembly and stream decoders
cargo +nightly fuzz run formats    # message bodies and protocol records
```

A crash saves its input under `fuzz/artifacts/`; `cargo +nightly fuzz run <target> <file>` replays it. Please report crashes privately (see [SECURITY.md](SECURITY.md)).

## Commit messages

Pull request titles (and commits) use [conventional commits](https://www.conventionalcommits.org), because the changelog and version numbers are generated from them:

| Prefix | Use for | Version bump |
|---|---|---|
| `feat: …` | a new feature or protocol | minor |
| `fix: …` | a bug fix | patch |
| `perf:`, `refactor:`, `docs:`, `ci:`, `chore:` | everything else | none |
| `feat!: …` or `BREAKING CHANGE:` in the body | incompatible changes | major |

Example: `feat: decode MQTT publish messages`.

While the version is below 1.0, every bump moves one place down: `feat` bumps the patch number (0.0.1 → 0.0.2) and breaking changes bump the minor number (0.0.1 → 0.1.0).

## Releases

The first release (`v0.0.1`) is made by pushing its tag: `git tag v0.0.1 && git push origin v0.0.1`. After that, merging to `main` updates a *release PR* (release-please). Merging that PR bumps the version, updates `CHANGELOG.md`, creates the tag and builds the Windows, Linux and macOS downloads. Every push to `main` also refreshes the *nightly* pre-release.

## Privacy

Never attach captures, key logs or screenshots that contain private data (passwords, cookies, tokens, personal traffic).
