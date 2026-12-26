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

## Log entry format

> [!NOTE]
> The format is a draft. It will still change, and later versions will not read the entries that this one writes.

An entry holds up to 1000 operations on files and folders. It is built like this:

- The contents are encrypted with XChaCha20-Poly1305 and padded, so that the whole entry takes exactly 4, 16, 64 or 256 KiB.
- A short header stays readable: the folder, the device, the number of the entry in the log of this device, the hash of the previous entry, and the epoch, which names the encryption key.
- The device signs the entry with both Ed25519 and ML-DSA-65, and both signatures have to be valid. So whoever knows only the encryption key, like a device that was removed from the group, cannot write in the name of another device. The signatures take 3.3 KiB of every entry.
- The signatures and the chain of hashes can be checked without the encryption key. A blind node can therefore refuse forged entries, and it cannot change, reorder or insert entries unnoticed.

[`proto/entry.proto`](proto/entry.proto) describes every field, the algorithms and the order of checks. [`testdata/vectors/entries-v1.json`](testdata/vectors/entries-v1.json) has entries to test another implementation with, both valid ones and ones that have to be refused.

## Threat model

Only your own full devices are trusted. The network, relays and blind storage nodes are treated as hostile.

Some things remain visible or possible:

- A network observer sees addresses, timing and traffic volume.
- A relay also learns device IDs.
- A blind node learns the number of folders and devices, the number, time and approximate size of the entries that each device writes in each folder, when a device starts a new log, how often the encryption key changes, and the approximate amount of data. It can refuse to return its copy or withhold the newest entries.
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

So far the workspace contains the crate structure and these libraries:

- a reader and writer for the draft [log entry format](#log-entry-format);
- the cryptography: key derivation, hashes, hybrid device keys that sign and receive wrapped secrets, and log entries that are encrypted, padded, signed by their device and chained by their hashes;
- content-defined chunking of file contents;
- the model, which computes the state of a folder from log entries in any delivery order: files and folders, their versions, conflicts, renames, deletions, pinned versions, and logs that have forked or contain damaged entries. If a rename would put a folder into itself, it is skipped. The model also works out what to call every file on a disk, so that the file system cannot take two files for one. When a device is removed, its entries after those that the removal names count only if another device has vouched for them. The model reports the changes that are lost this way. If the user gives up on them, or has to confirm a deletion of a removed device, it says what a device has to write. It does not yet say how to get lost changes back: the format has the operation `Restate` for this, which names lost entries again, but the model ignores it;
- a second implementation of the synchronization rules, to check the model with. It is simple and slow;
- histories to test synchronization with, some short and written by hand, and some random, and a [simulator](#simulator) that checks the model with them.

The records about the members of the group, in `proto/membership.proto`, are only a draft that no code reads. The `hikae` and `hikaed` programs do nothing yet.

Install a C compiler and [rustup](https://rustup.rs), which picks the Rust version from `rust-toolchain.toml`. On Windows, also install [NASM](https://www.nasm.us). Then run:

```sh
cargo build --workspace
cargo test --workspace
```

The minimum supported Rust version is 1.100. Before opening a pull request, also run the checks below. The last one needs [cargo-deny](https://github.com/EmbarkStudios/cargo-deny).

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo deny check
```

### Simulator

The simulator makes random histories of a few devices that share a folder: edits, renames and deletions, entries that arrive late, twice or never, wrong clocks, devices restored from old backups, devices that lose entries, forked logs, removed and stolen devices. Each device gets its entries one by one. After every one, the simulator compares the model with the second implementation. It also checks that all devices end with the same state, that no change is lost without a message, and that a stolen device gets nothing in after its removal unless another device had already applied it.

This is still about the model alone. There is no disk and no network in a history.

`cargo test` checks a fixed set of histories, without limits of time or memory for each of them. To check more, and with these limits, run:

```sh
cargo run --profile sim -p hikae-sim -- --histories 1000000 --first-seed 0
```

It uses all cores unless you give `--threads`. While it runs, it prints its speed, the time left and the seed from which an interrupted run can go on. If it ends for any reason, all processes that it has started end too. At the end it prints how many histories had each kind of situation. `--minutes` ends it after some time. A history that takes more than 60 seconds or 256 MB counts as a failure. `--history-seconds` and `--history-megabytes` change these limits.

A seed always gives the same history, as long as the simulator itself does not change. If a history fails, the program stops, prints its seed, makes the history shorter, and prints it as Rust code together with what is wrong. To keep it as a test, put the code into a file in `crates/sim/tests/regressions/` and add its name to `main.rs` there.

Every night, the simulator checks new histories for 20 minutes.

### Fuzzing

The readers of log entries and the checks of their signatures and hash chain have fuzz targets in `fuzz/`: `decode_raw`, `decode_body` and `chain_accept`. They run every night. To run one on Linux or macOS, install a nightly compiler and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), then give the target and the number of seconds:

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
