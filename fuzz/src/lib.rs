//! What the fuzz targets check. Each target passes its input to one of the
//! functions here, which panic when a property does not hold.
//!
//! # Memory
//!
//! The code under test may allocate at most [`MEMORY_LIMIT`] bytes for one
//! input. A limit on the memory of the process cannot express this, because
//! AddressSanitizer keeps shadow memory and a quarantine of freed blocks far
//! larger than what is measured. So the allocator counts the bytes requested
//! while a parser runs. That total is never below the peak, and it does not
//! depend on the sanitizer. `run.sh` also tells libFuzzer to stop at a single
//! allocation of that size, which catches a request too large to succeed.

mod mutator;

use std::alloc::System;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use crypto::{ChainError, ChainVerifier, CryptoError, SUITE_V1, entry_hash};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use wire::limits::{MAX_CHUNK_BYTES, MAX_INLINE_MANIFEST_ROWS};
use wire::{
    ChunkRef, DeviceId, EntryHeader, EntryRef, EpochId, FolderId, Hash32, MAX_BODY_BYTES,
    MAX_ENTRY_BYTES, MAX_NAME_BYTES, MAX_OPS_PER_ENTRY, Manifest, Op, RawEntry, VersionId,
    decode_body, decode_header, decode_raw, encode_body, encode_header, encode_raw,
};

pub use mutator::mutate;

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The most the code under test may allocate for one input.
pub const MEMORY_LIMIT: usize = 64 * 1024 * 1024;

/// Runs `code` and panics if it allocated more than [`MEMORY_LIMIT`] bytes.
///
/// Prints the largest total seen whenever it grows noticeably, so the log of a
/// run shows how far from the limit it stayed.
pub fn within_limit<T>(code: impl FnOnce() -> T) -> T {
    static REPORTED: AtomicUsize = AtomicUsize::new(0);
    let region = Region::new(ALLOCATOR);
    let result = code();
    let used = region.change().bytes_allocated;
    assert!(
        used <= MEMORY_LIMIT,
        "allocated {used} bytes, the limit is {MEMORY_LIMIT}"
    );
    let reported = REPORTED.load(Ordering::Relaxed);
    if used > reported + reported / 16 {
        REPORTED.store(used, Ordering::Relaxed);
        eprintln!("most allocated in one call so far: {used} bytes");
    }
    result
}

/// Reads the input as an entry and, on its own, as a header. A blind node reads
/// headers without the rest.
///
/// An accepted entry must encode to the same bytes. Returns whether the input is
/// an accepted entry.
pub fn check_decode_raw(data: &[u8]) -> bool {
    if let Ok(header) = within_limit(|| decode_header(data)) {
        assert_eq!(decode_header(&encode_header(&header)), Ok(header));
        check_numbers(data, &header);
    }
    let Ok((raw, header)) = within_limit(|| decode_raw(data)) else {
        return false;
    };
    assert!(
        data.len() <= MAX_ENTRY_BYTES,
        "an entry over the limit passed"
    );
    assert!(
        within_limit(|| encode_raw(&raw)) == data,
        "an accepted entry has one encoding"
    );
    assert_eq!(decode_header(&raw.header_bytes), Ok(header));
    true
}

/// Compares the numbers of a header with the ones in its bytes. The parser is
/// not used here, so a number that it cuts short is noticed.
fn check_numbers(bytes: &[u8], header: &EntryHeader) {
    let entry = field(bytes, 3).1;
    let epoch = field(bytes, 5).1;
    for (name, read, sent) in [
        ("suite", u128::from(header.suite), field(bytes, 1).0),
        (
            "incarnation",
            u128::from(header.entry.incarnation),
            field(entry, 2).0,
        ),
        ("seq", u128::from(header.entry.seq), field(entry, 3).0),
        ("epoch", u128::from(header.epoch.number), field(epoch, 1).0),
    ] {
        assert_eq!(read, sent, "{name} changed while it was read");
    }
}

/// The number and the bytes of a field in an accepted message, which has only
/// numbers and fields with a length. A field that is absent is 0 and empty.
fn field(mut bytes: &[u8], wanted: u128) -> (u128, &[u8]) {
    while !bytes.is_empty() {
        let key = number(&mut bytes);
        let value = number(&mut bytes);
        let content = match key & 7 {
            0 => &[],
            2 => bytes.split_off(..value as usize).unwrap(),
            kind => panic!("a field of kind {kind} was accepted"),
        };
        if key >> 3 == wanted {
            return (value, content);
        }
    }
    (0, &[])
}

/// Wide enough for every number of ten bytes, so nothing is lost here.
fn number(bytes: &mut &[u8]) -> u128 {
    let mut number = 0;
    for shift in (0..70).step_by(7) {
        let byte = *bytes.split_off_first().unwrap();
        number |= u128::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return number;
        }
    }
    panic!("a number longer than ten bytes was accepted");
}

/// Reads the input as the body of an entry.
///
/// An accepted body must keep the limits, and must stay the same after being
/// encoded and read again. Returns whether the input is accepted.
pub fn check_decode_body(data: &[u8]) -> bool {
    let Ok(body) = within_limit(|| decode_body(data)) else {
        return false;
    };
    assert!(data.len() <= MAX_BODY_BYTES, "a body over the limit passed");
    assert!(body.ops.len() <= MAX_OPS_PER_ENTRY, "too many operations");
    check_logs(&body.deps);
    body.ops.iter().for_each(check_limits);

    let bytes = within_limit(|| encode_body(&body));
    // Otherwise a body that is read could be too long to be sealed again.
    assert!(bytes.len() <= data.len(), "the encoding grew");
    assert!(
        within_limit(|| decode_body(&bytes)) == Ok(body),
        "the body changed on the way"
    );
    true
}

fn check_logs(entries: &[EntryRef]) {
    let logs: BTreeSet<_> = entries
        .iter()
        .map(|entry| (entry.device, entry.incarnation))
        .collect();
    assert_eq!(logs.len(), entries.len(), "a log is named twice");
}

fn check_limits(op: &Op) {
    let name = |name: &str| {
        assert!(name.len() <= MAX_NAME_BYTES, "a name over the limit");
        assert!(!matches!(name, "" | "." | ".."), "a reserved name");
        assert!(!name.contains(['/', '\0']), "a forbidden character");
    };
    let chunks = |chunks: &[ChunkRef]| {
        for chunk in chunks {
            assert!(
                (1..=MAX_CHUNK_BYTES).contains(&chunk.len),
                "a chunk length out of range"
            );
        }
    };
    let versions = |base: &[VersionId]| {
        let versions: BTreeSet<_> = base
            .iter()
            .map(|version| {
                let entry = version.entry;
                (entry.device, entry.incarnation, entry.seq, version.op)
            })
            .collect();
        assert_eq!(versions.len(), base.len(), "a version is named twice");
    };
    match op {
        Op::Create { name: n, .. } | Op::Move { name: n, .. } => name(n),
        Op::Put {
            base,
            manifest,
            mtime,
            ..
        } => {
            versions(base);
            assert!(
                mtime.nanos < 1_000_000_000,
                "a second has fewer nanoseconds"
            );
            match manifest {
                Manifest::Inline(rows) => {
                    assert!(rows.len() <= MAX_INLINE_MANIFEST_ROWS, "too many rows");
                    chunks(rows);
                }
                Manifest::Segmented(segments) => chunks(segments),
            }
        }
        Op::Delete { base, .. } => versions(base),
        Op::Ack { heads } => check_logs(heads),
        Op::PackAdded { chunks: rows, .. } => chunks(rows),
        _ => {}
    }
}

/// Reads the input as a list of entries, gives them to one [`ChainVerifier`] in
/// order and returns its answers. Each answer is compared with a model, and an
/// entry that is not added must leave the verifier as it was.
///
/// The entries are built here, so that the fuzzer gets to the checks of numbers,
/// hashes and epochs without having to find a hash by chance. Every step starts
/// with a byte that selects its kind, and a byte missing at the end reads as 0.
///
/// - 0 or 1 (modulo 4), an entry with a new header. The next seven bytes choose
///   the log, the number, the previous hash, the epoch, the size, the byte that
///   fills the ciphertext and the suite.
/// - 2, an entry with a header from the input. The next bytes are a flag, the
///   size, the fill byte, the length of the header (two bytes, little-endian)
///   and the header. With an odd flag, `prev_hash` is replaced by the hash of
///   the last entry of that log.
/// - 3, an earlier entry again. The next bytes choose the entry and the bit to
///   change in it, if any.
pub fn check_chain(data: &[u8]) -> Vec<Result<Hash32, ChainError>> {
    let mut input = Input(data);
    let mut chain = ChainVerifier::default();
    let mut model = Model::default();
    let mut sent: Vec<RawEntry> = Vec::new();
    let mut answers = Vec::new();
    // Everything the verifier holds, as `Debug` shows it.
    let mut state = format!("{chain:?}");
    while !input.0.is_empty() {
        let raw = match input.byte() % 4 {
            0 | 1 => built(&mut input, &model, &sent),
            2 => given(&mut input, &model),
            _ => match again(&mut input, &sent) {
                Some(raw) => raw,
                None => continue,
            },
        };
        let answer = within_limit(|| chain.accept(&raw));
        let (expected, added) = model.accept(&raw);
        assert_eq!(answer, expected, "entry {}", answers.len());
        let after = format!("{chain:?}");
        if !added {
            assert_eq!(
                after,
                state,
                "entry {} was not added and changed the verifier",
                answers.len()
            );
        }
        state = after;
        answers.push(answer);
        sent.push(raw);
    }
    answers
}

/// The input of `check_chain` not yet read.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn byte(&mut self) -> u8 {
        let Some((&byte, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        byte
    }

    fn bytes(&mut self, len: usize) -> &'a [u8] {
        let (bytes, rest) = self.0.split_at(len.min(self.0.len()));
        self.0 = rest;
        bytes
    }
}

/// The hash that stands for the previous entry in the first entry of a log.
const NO_ENTRY: Hash32 = Hash32([0; 32]);

/// A few logs, so that entries often meet in one of them.
fn log_of(byte: u8) -> (FolderId, DeviceId, u32) {
    let folder = FolderId([byte & 1; 16]);
    let device = DeviceId([(byte >> 1 & 3) % 3; 32]);
    let incarnation = [0, 1, u32::MAX][usize::from(byte >> 3 & 3) % 3];
    (folder, device, incarnation)
}

fn built(input: &mut Input, model: &Model, sent: &[RawEntry]) -> RawEntry {
    let log = log_of(input.byte());
    let (last, linked) = model.last(log);
    let seq = match input.byte() % 9 {
        0..=2 => last + 1,
        3 => last,
        4 => last.saturating_sub(1),
        5 => last + 2,
        6 => 1,
        7 => u64::MAX,
        _ => 0,
    };
    let prev = input.byte();
    let prev_hash = match prev % 4 {
        0 | 1 => linked,
        2 => NO_ENTRY,
        // The hash of some earlier entry, or one bit off the right one.
        _ => match sent.get(usize::from(prev >> 2)) {
            Some(raw) => entry_hash(&encode_raw(raw)),
            None => {
                let mut hash = linked;
                hash.0[usize::from(prev >> 2) % 32] ^= 1;
                hash
            }
        },
    };
    let epoch = input.byte();
    let epoch = EpochId {
        number: [0, 1, 2, u32::MAX][usize::from(epoch & 3)],
        hash: Hash32([epoch >> 2 & 3; 32]),
    };
    let size = input.byte();
    let fill = input.byte();
    let suite = match input.byte() {
        byte @ 240.. => u16::from(byte - 240),
        _ => SUITE_V1,
    };
    let header = EntryHeader {
        suite,
        folder: log.0,
        entry: EntryRef {
            device: log.1,
            incarnation: log.2,
            seq,
        },
        prev_hash,
        epoch,
    };
    entry(encode_header(&header), size, fill)
}

fn given(input: &mut Input, model: &Model) -> RawEntry {
    let link = input.byte() % 2 == 1;
    let size = input.byte();
    let fill = input.byte();
    let len = u16::from_le_bytes([input.byte(), input.byte()]);
    let mut header_bytes = input.bytes(len.into()).to_vec();
    if link && let Ok(mut header) = decode_header(&header_bytes) {
        let log = (header.folder, header.entry.device, header.entry.incarnation);
        header.prev_hash = model.last(log).1;
        header_bytes = encode_header(&header);
    }
    entry(header_bytes, size, fill)
}

fn again(input: &mut Input, sent: &[RawEntry]) -> Option<RawEntry> {
    let index = usize::from(input.byte());
    let change = input.byte();
    let mut raw = sent.get(index.checked_rem(sent.len())?)?.clone();
    let place = usize::from(change >> 2);
    let flip = |bytes: &mut [u8]| {
        if let Some(len) = std::num::NonZeroUsize::new(bytes.len()) {
            bytes[place % len] ^= 1 << (place % 8);
        }
    };
    match change % 4 {
        0 => {}
        1 => flip(&mut raw.ciphertext),
        2 => flip(&mut raw.nonce),
        _ => flip(&mut raw.header_bytes),
    }
    Some(raw)
}

/// An entry with junk for a ciphertext, as long as `size` selects. The chain
/// does not decrypt, so it cannot tell the difference.
fn entry(header_bytes: Vec<u8>, size: u8, fill: u8) -> RawEntry {
    const KIB: usize = 1024;
    // Mostly the smallest size, which is the fastest to hash, two larger ones
    // now and then, and two sizes that are one byte off.
    let size = match size % 16 {
        4 => 16 * KIB,
        5 => 4 * KIB - 1,
        6 => 4 * KIB + 1,
        7 => 64 * KIB,
        _ => 4 * KIB,
    };
    // Each field takes a byte for its number, then its length, then its bytes.
    let header = 1 + length_of_length(header_bytes.len()) + header_bytes.len();
    let nonce = 1 + 1 + 24;
    let len = (1..=3)
        .filter_map(|field| {
            let len = size.checked_sub(header + nonce + 1 + field)?;
            (length_of_length(len) == field).then_some(len)
        })
        .next()
        // No entry of this size holds such a header.
        .unwrap_or(16);
    RawEntry {
        header_bytes,
        nonce: [fill; 24],
        ciphertext: vec![fill; len],
    }
}

/// The bytes a protobuf length takes: one for every seven bits.
fn length_of_length(len: usize) -> usize {
    (len.max(1).ilog2() / 7 + 1) as usize
}

/// What a chain verifier has to do, written the plainest way: every accepted
/// entry of a log is kept, so its number is its place in the list.
#[derive(Default)]
struct Model {
    logs: BTreeMap<(FolderId, DeviceId, u32), Vec<(Hash32, EpochId)>>,
}

impl Model {
    /// The number and the hash of the last entry of a log, or zeros.
    fn last(&self, log: (FolderId, DeviceId, u32)) -> (u64, Hash32) {
        match self.logs.get(&log) {
            Some(entries) => (
                entries.len() as u64,
                entries.last().map_or(NO_ENTRY, |last| last.0),
            ),
            None => (0, NO_ENTRY),
        }
    }

    /// The expected answer, and whether the entry is added.
    fn accept(&mut self, raw: &RawEntry) -> (Result<Hash32, ChainError>, bool) {
        let refuse = |error| (Err(error), false);
        let header = match decode_header(&raw.header_bytes) {
            Ok(header) => header,
            Err(error) => return refuse(CryptoError::Header(error).into()),
        };
        if header.suite != SUITE_V1 {
            return refuse(CryptoError::UnknownSuite(header.suite).into());
        }
        let bytes = encode_raw(raw);
        if ![4, 16, 64, 256]
            .map(|kib| kib * 1024)
            .contains(&bytes.len())
        {
            return refuse(CryptoError::EntrySize.into());
        }
        let log = (header.folder, header.entry.device, header.entry.incarnation);
        let (last, last_hash) = self.last(log);
        let hash = entry_hash(&bytes);
        let seq = header.entry.seq;
        if seq < last {
            return refuse(ChainError::Old);
        }
        if seq > last + 1 {
            return refuse(ChainError::Gap);
        }
        // A header has no number 0, so here the log is not empty.
        if seq == last {
            return if hash == last_hash {
                (Ok(hash), false)
            } else {
                refuse(ChainError::Fork)
            };
        }
        if header.prev_hash != last_hash {
            return refuse(ChainError::BadPrevHash);
        }
        let order = |epoch: EpochId| (epoch.number, epoch.hash);
        let entries = self.logs.entry(log).or_default();
        if entries
            .last()
            .is_some_and(|last| order(header.epoch) < order(last.1))
        {
            return refuse(ChainError::OlderEpoch);
        }
        entries.push((hash, header.epoch));
        (Ok(hash), true)
    }
}
