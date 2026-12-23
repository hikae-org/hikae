#!/bin/sh
# Runs one fuzz target with the limits of the nightly job.
#
#   fuzz/run.sh <target> <seconds> [libFuzzer options]
#
# FUZZ_TOOLCHAIN chooses the compiler, `nightly` by default.
set -eu

usage="usage: fuzz/run.sh <target> <seconds> [libFuzzer options]"
target=${1:?$usage}
seconds=${2:?$usage}
shift 2
# libFuzzer takes 0 and words for "no limit".
case $seconds in
    *[!0-9]* | 0*)
        echo "not a number of seconds: $seconds" >&2
        exit 2
        ;;
esac

case $target in
    # A little over the limits of the format. Mutations seldom make an input this
    # long, so the seed inputs include some at the limits and just above.
    decode_raw) max_len=262400 ;;
    decode_body) max_len=258304 ;;
    # A step of this input takes a few bytes, and a longer list of entries
    # mostly costs time.
    chain_accept) max_len=2048 ;;
    *)
        echo "unknown target: $target" >&2
        exit 2
        ;;
esac

cd "$(dirname "$0")/.."
# Checks what the targets rely on and writes the seed inputs to fuzz/corpus.
cargo test --locked --manifest-path fuzz/Cargo.toml
# The limit of 64 MiB is for one allocation here and for all allocations of one
# input inside the targets, see src/lib.rs. The limit on the memory of the
# process stays at the default of libFuzzer, because the sanitizer alone uses
# more than 64 MiB.
exec cargo "+${FUZZ_TOOLCHAIN:-nightly}" fuzz run "$target" -- \
    -max_total_time="$seconds" -max_len="$max_len" -timeout=10 \
    -malloc_limit_mb=64 -print_final_stats=1 "$@"
