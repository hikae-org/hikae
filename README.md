# Hikae

Hikae (控え: a copy, a record, a reserve) synchronizes folders between your own devices without a central server. You can also keep an encrypted copy on machines you do not trust, such as a rented server or a friend's NAS.

> [!WARNING]
> Hikae is at the design stage. There is no working release yet, and neither the protocol nor the cryptography has been externally reviewed. Do not rely on it for real data.

## Design goals

- **No silent data loss.** A replaced file goes to the trash first, and conflicting edits are both kept. Device clocks never decide which edit wins.
- **No required server.** Devices connect directly on a local network or across the internet. When a direct connection is impossible, traffic goes through a relay that you can host yourself.
- **Blind storage nodes.** A storage node holds encrypted objects padded to a few standard sizes. It does not see file names, folder structure or contents.
- **Post-quantum key exchange.** Every connection requires hybrid X25519 + ML-KEM-768. There is no classical fallback.
- **Cheap renames.** Files and folders have permanent IDs, so renaming a folder of any size is a single operation.
- **History.** Files and folders can be returned to an earlier version.

## How it is designed to work

Each device keeps its own append-only log of operations. Devices exchange logs, and each one computes the folder state from them. The same set of operations gives the same state in any delivery order.

File contents are split into content-defined chunks, so a small edit to a large file transfers only the chunks that changed.

## Threat model

Only your own full devices are trusted. The network, relays and blind storage nodes are treated as hostile.

Some things remain visible or possible:

- A network observer sees addresses, timing and traffic volume.
- A relay also learns device IDs.
- A blind node learns the number of devices, the approximate amount of data and the time of writes. It can refuse to return its copy.
- Revoking a device does not erase data it has already downloaded.

An attacker with administrator rights on a running trusted device is out of scope.

## Platforms

| Platform | Planned for |
| --- | --- |
| Linux (x86-64, ARM64) | 1.0 |
| macOS | 1.0 |
| Android | 1.0 |
| Windows | 2.0 |
| iOS | after 2.0 |

## Not planned for 1.0

- Sharing folders with other people. All full devices belong to one owner.
- Simultaneous editing of one file or automatic merging of contents.

## Building from source

So far the workspace contains the crate structure, a reader and writer for the log entry format, defined in `proto/entry.proto`, the cryptography (key derivation, hashes, encryption, hybrid device keys that sign records and receive wrapped secrets, and log entries that are encrypted, padded to standard sizes and chained by their hashes), and content-defined chunking of file contents. The `hikae` and `hikaed` programs do nothing yet.

Install a C compiler and [rustup](https://rustup.rs), which picks the Rust version from `rust-toolchain.toml`. On Windows, also install [NASM](https://www.nasm.us). Then run:

```sh
cargo build --workspace
cargo test --workspace
```

The minimum supported Rust version is 1.100. Before opening a pull request, also run the checks below. The last one needs [cargo-deny](https://github.com/EmbarkStudios/cargo-deny).

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo deny check
```

### Fuzzing

The readers of log entries and the check of the hash chain have fuzz targets in `fuzz/`: `decode_raw`, `decode_body` and `chain_accept`. They run every night. To run one on Linux or macOS, install a nightly compiler and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), then give the target and the number of seconds:

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --version 0.13.2 --locked
fuzz/run.sh decode_raw 600
```

The script makes the seed inputs from `testdata/vectors/` first. An input that fails is saved in `fuzz/artifacts/`, and `cargo +nightly fuzz run <target> <file>` runs it again. `fuzz/` is a separate workspace, so after changing it, run `cargo fmt`, `cargo clippy` and `cargo test` with `--manifest-path fuzz/Cargo.toml`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues. Public documentation lives in [docs/](docs/README.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
