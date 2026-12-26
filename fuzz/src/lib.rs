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

mod signing;

use std::alloc::System;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use crypto::{ChainError, ChainVerifier, CryptoError, SUITE_V1, entry_hash};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use wire::limits::{MAX_CHUNK_BYTES, MAX_INLINE_MANIFEST_ROWS};
use wire::{
    ChunkRef, DeviceId, EntryHeader, EntryRef, EpochId, FolderId, Hash32, LogHead, MAX_BODY_BYTES,
    MAX_NAME_BYTES, MAX_OPS_PER_ENTRY, Manifest, NodeId, Op, RawEntry, VersionId, WireError,
    decode_body, decode_header, decode_raw, encode_body, encode_header, encode_raw,
    encode_unsigned,
};

pub use mutator::mutate;
pub use signing::device;
use signing::{device_id, sign, verify};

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
/// An entry of a wrong length is refused before anything else is looked at, and the
/// fuzzer would seldom keep the length. So such an input is also read once more after
/// [`fitted`].
///
/// An accepted entry must encode to the same bytes, and an accepted header to as many
/// bytes. Returns whether the input is an accepted entry, after `fitted` if it was needed.
pub fn check_decode_raw(data: &[u8]) -> bool {
    if let Ok(header) = within_limit(|| decode_header(data)) {
        check_header(data, &header);
    }
    if !SIZES.contains(&data.len()) {
        let result = within_limit(|| decode_raw(data));
        assert_eq!(result, Err(WireError::EntrySize));
        return check_entry(&fitted(data));
    }
    check_entry(data)
}

/// The lengths of an entry, written here once more.
const SIZES: [usize; 4] = [4 << 10, 16 << 10, 64 << 10, 256 << 10];

fn check_entry(data: &[u8]) -> bool {
    let Ok((raw, header)) = within_limit(|| decode_raw(data)) else {
        return false;
    };
    assert!(SIZES.contains(&data.len()), "a wrong length passed");
    assert!(
        within_limit(|| encode_raw(&raw)) == data,
        "an accepted entry has one encoding"
    );
    assert_eq!(decode_header(&raw.header_bytes), Ok(header));
    check_header(&raw.header_bytes, &header);
    // The entry hash covers all but the two signatures, which come last. Each of them has
    // a byte for its number and two or less for its length.
    let signatures = data
        .strip_prefix(&encode_unsigned(&raw)[..])
        .expect("an entry begins with what is signed");
    assert!(signatures.starts_with(&[0x22, 64]) && signatures[2..].starts_with(&raw.ed25519));
    assert!(signatures[66..].starts_with(&[0x2a, 0xed, 0x19]) && signatures[69..] == raw.mldsa65);
    true
}

/// Makes the input as long as the smallest entry that can hold it, by putting zeros into
/// the first field 3, the ciphertext. All other bytes stay. If there is no such field, it
/// is added at the end.
pub fn fitted(data: &[u8]) -> Vec<u8> {
    let (start, end) = mutator::field_with_bytes(data, 3).unwrap_or((data.len(), data.len()));
    let rest = [&data[..start], &data[end..]];
    let len = rest.concat().len();
    SIZES
        .iter()
        .find_map(|size| {
            let zeros = content_len(size.checked_sub(len)?)?;
            let mut field = vec![3 << 3 | 2];
            mutator::write_number(zeros as u64, &mut None, &mut field);
            field.resize(field.len() + zeros, 0);
            Some([rest[0], &field, rest[1]].concat())
        })
        .unwrap_or_else(|| data.to_vec())
}

/// How many bytes a field holds if the whole field takes `size` bytes: one for its number,
/// one to three for the length, and the rest.
fn content_len(size: usize) -> Option<usize> {
    (1..=3).find_map(|field| {
        let len = size.checked_sub(1 + field)?;
        (length_of_length(len) == field).then_some(len)
    })
}

/// Compares an accepted header with its bytes. The parser is not used to find the numbers,
/// so one that it cuts short is noticed.
fn check_header(bytes: &[u8], header: &EntryHeader) {
    let encoded = encode_header(header);
    assert_eq!(decode_header(&encoded), Ok(*header));
    // Only the order of the fields is free.
    assert_eq!(encoded.len(), bytes.len(), "a header with bytes to spare");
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

/// The value and the bytes of a field in an accepted message. A field that is absent is 0
/// and empty.
fn field(mut bytes: &[u8], wanted: u128) -> (u128, &[u8]) {
    while !bytes.is_empty() {
        let (field, value, content) = next_field(&mut bytes);
        if field == wanted {
            return (value, content);
        }
    }
    (0, &[])
}

/// The number, the value and the bytes of the next field in an accepted message, which has
/// only numbers and fields with a length.
fn next_field<'a>(bytes: &mut &'a [u8]) -> (u128, u128, &'a [u8]) {
    let key = number(bytes);
    let (value, content) = match key & 7 {
        0 => (number(bytes), &[][..]),
        1 => {
            let value = bytes.split_off(..8).unwrap().try_into().unwrap();
            (u64::from_le_bytes(value).into(), &[][..])
        }
        2 => {
            let len = number(bytes);
            (len, bytes.split_off(..len as usize).unwrap())
        }
        kind => panic!("a field of kind {kind} was accepted"),
    };
    (key >> 3, value, content)
}

/// Wide enough for every number of ten bytes, so nothing is lost here.
fn number(bytes: &mut &[u8]) -> u128 {
    let mut number = 0;
    for shift in (0..70).step_by(7) {
        let byte = *bytes.split_off_first().unwrap();
        number |= u128::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            assert!(byte > 0 || shift == 0, "a number with a byte to spare");
            return number;
        }
    }
    panic!("a number longer than ten bytes was accepted");
}

/// Reads every number, key and length of an accepted body once more, with [`number`].
/// `path` has the numbers of the fields that lead to the message in `bytes`.
fn check_numbers(mut bytes: &[u8], path: &mut Vec<u128>) {
    while !bytes.is_empty() {
        let (field, _, content) = next_field(&mut bytes);
        path.push(field);
        let is_message = match path[..] {
            // `deps`, and the entry in each of them.
            [2] | [2, 1] => true,
            // Operations, and the versions that they name.
            [4] | [4, _] | [4, 2 | 4 | 8 | 9, 2] => true,
            // The entries that a Settle and a Restate name.
            [4, 10, 1] | [4, 10, 1, 1] => true,
            [4, 11, 1 | 3] | [4, 11, 1 | 3, 1] => true,
            // Chunks of a pack and of a file.
            [4, 5, 3] | [4, 2, 4 | 5] | [4, 2, 4 | 5, 1] => true,
            _ => false,
        };
        if is_message {
            check_numbers(content, path);
        }
        path.pop();
    }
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
    // Two entries of one log are fine: after a fork, it has several last entries.
    let entries: BTreeSet<_> = body.deps.iter().map(|head| head.hash).collect();
    assert_eq!(entries.len(), body.deps.len(), "an entry is named twice");
    for (place, op) in body.ops.iter().enumerate() {
        check_limits(place, op);
    }
    let restates = body.ops.iter().filter_map(|op| match op {
        Op::Restate { count, against, .. } => Some((u64::from(*count), against.len())),
        _ => None,
    });
    let (counts, rows): (Vec<_>, Vec<_>) = restates.unzip();
    assert!(counts.iter().sum::<u64>() <= 10_000, "too many entries");
    assert!(rows.iter().sum::<usize>() <= 1000, "too many rows");

    check_numbers(data, &mut vec![]);

    let bytes = within_limit(|| encode_body(&body));
    // Otherwise a body that is read could be too long to be sealed again.
    assert!(bytes.len() <= data.len(), "the encoding grew");
    assert!(
        within_limit(|| decode_body(&bytes)) == Ok(body),
        "the body changed on the way"
    );
    true
}

fn check_limits(place: usize, op: &Op) {
    // The last byte is the kind: a file, a folder or a symbolic link.
    let node = |node: &NodeId| assert!(matches!(node.0[15], 1..=3), "a node of no kind");
    let placed = |node: &NodeId, parent: &NodeId, name: &str| {
        assert_ne!(node, parent, "a node inside itself");
        let is_folder = parent.0 == [0; 16] || parent.0[15] == 2;
        assert!(is_folder, "a parent that is not a folder");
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
    let versions = |versions: &[VersionId]| {
        let mut seen = BTreeSet::new();
        for version in versions {
            let (entry, op) = match version {
                VersionId::SameEntry { op } => {
                    assert!(usize::from(*op) < place, "a later operation is named");
                    (None, op)
                }
                VersionId::OtherEntry { hash, op } => (Some(hash), op),
            };
            assert!(usize::from(*op) < MAX_OPS_PER_ENTRY, "no such operation");
            assert!(seen.insert((entry, op)), "a version is named twice");
        }
    };
    let named = |head: &LogHead| {
        assert_ne!(head.entry.seq, 0, "an entry without a number");
        assert_ne!(head.entry.incarnation, 0, "an entry without a log");
    };
    match op {
        Op::Create {
            node: n,
            parent,
            name,
        }
        | Op::Move {
            node: n,
            parent,
            name,
        } => {
            node(n);
            placed(n, parent, name);
        }
        Op::Put {
            node: n,
            base,
            manifest,
            mtime,
            ..
        } => {
            node(n);
            assert_ne!(n.0[15], 2, "a folder with contents");
            if n.0[15] == 3 {
                let is_target = matches!(manifest, Manifest::Inline(rows)
                    if matches!(rows[..], [ChunkRef { len: 1..=4095, .. }]));
                assert!(is_target, "not the target of a link");
            }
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
                Manifest::Segmented { segments, size } => check_segments(segments, *size),
            }
        }
        Op::Delete { node: n, base } => {
            node(n);
            versions(base);
        }
        Op::PackAdded { chunks: rows, .. } => {
            chunks(rows);
            let ids: BTreeSet<_> = rows.iter().map(|row| row.id).collect();
            assert_eq!(ids.len(), rows.len(), "a chunk is twice in a pack");
        }
        Op::Pin { node: n, version } => {
            node(n);
            versions(&[*version]);
        }
        Op::Unpin { node: n, pins } => {
            node(n);
            versions(pins);
            assert!(!pins.is_empty(), "no pin is named");
        }
        Op::Settle { entry } => named(entry),
        Op::Restate {
            last,
            count,
            against,
        } => {
            assert_ne!(*count, 0, "no entry is named");
            named(last);
            against.iter().for_each(named);
        }
        Op::PackRetired { .. } | Op::Ack { .. } => {}
    }
}

/// A row is 36 bytes. Only the last segment may have fewer than 64 rows.
fn check_segments(segments: &[ChunkRef], size: u64) {
    let mut all_rows = 0;
    for (i, segment) in segments.iter().enumerate() {
        let least = if i + 1 == segments.len() { 1 } else { 64 };
        let rows = segment.len / 36;
        assert_eq!(rows * 36, segment.len, "a row is cut");
        assert!((least..=1024).contains(&rows), "{rows} rows in a segment");
        all_rows += u64::from(rows);
    }
    assert!(segments.len() >= 2, "too few segments");
    assert!(all_rows > 1024, "the rows fit into the operation");
    let most = all_rows * u64::from(MAX_CHUNK_BYTES);
    assert!((all_rows..=most).contains(&size), "an impossible size");
}

/// Why an entry was not added, by the step that refused it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The author in the header is not shown to have written it.
    Author(CryptoError),
    Chain(ChainError),
}

/// Reads the input as a list of entries. Each of them goes through [`verify_entry`] and
/// then to one [`ChainVerifier`], which follows one branch of each log. Returns the
/// answers. Each answer is compared with a model, and an entry that is not added must leave
/// the verifier as it was.
///
/// The entries are built and signed here, so that the fuzzer gets to the checks of
/// numbers, hashes and epochs without having to find a hash or a signature by chance.
/// Every step starts with a byte that selects its kind, and a byte missing at the end
/// reads as 0.
///
/// - 0 or 1 (modulo 4), an entry with a new header. The next eight bytes choose
///   the log, the number, the previous hash, the epoch, the size, the byte that
///   fills the ciphertext, the suite and the device that signs.
/// - 2, an entry with a header from the input. The next bytes are the flags, the
///   size, the fill byte, the length of the header (two bytes, little-endian)
///   and the header. The device in the header is replaced by one that is known here,
///   unless the second lowest flag is set. With the lowest flag, `prev_hash` is replaced
///   by the hash of the last entry of that log. Both keep the other bytes as they are.
///   The device in the header signs, if it is known.
/// - 3, an earlier entry again. The next bytes choose the entry, the part of it to
///   change, if any, the bit in that part, and with an odd number that the author signs
///   the result.
///
/// [`verify_entry`]: crypto::verify_entry
pub fn check_chain(data: &[u8]) -> Vec<Result<Hash32, Refusal>> {
    let mut input = Input(data);
    let mut chain = ChainVerifier::default();
    let mut model = Model::default();
    let mut sent: Vec<RawEntry> = Vec::new();
    let mut answers = Vec::new();
    // Everything the verifier holds, as `Debug` shows it.
    let mut state = format!("{chain:?}");
    while !input.0.is_empty() {
        let raw = match input.byte() % 4 {
            0 | 1 => built(&mut input, &mut model, &sent),
            2 => given(&mut input, &mut model),
            _ => match again(&mut input, &mut model, &sent) {
                Some(raw) => raw,
                None => continue,
            },
        };
        let answer = match verify(&raw) {
            Ok(entry) => within_limit(|| chain.accept(&entry)).map_err(Refusal::Chain),
            Err(error) => Err(Refusal::Author(error)),
        };
        let (expected, added) = match model.author(&raw) {
            Ok(header) => {
                let (expected, added) = model.accept(entry_hash(&raw), &header);
                (expected.map_err(Refusal::Chain), added)
            }
            Err(error) => (Err(Refusal::Author(error)), false),
        };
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

/// Folder, device and incarnation.
type Log = (FolderId, DeviceId, u64);

/// A few logs, so that entries often meet in one of them.
fn log_of(byte: u8) -> Log {
    let folder = FolderId([byte & 1; 16]);
    let device = device_id(byte >> 1 & 3);
    let incarnation = [1, 2, u64::MAX][usize::from(byte >> 3 & 3) % 3];
    (folder, device, incarnation)
}

fn built(input: &mut Input, model: &mut Model, sent: &[RawEntry]) -> RawEntry {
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
            Some(raw) => entry_hash(raw),
            None => {
                let mut hash = linked;
                hash.0[usize::from(prev >> 2) % 32] ^= 1;
                hash
            }
        },
    };
    let epoch = input.byte();
    let epoch = EpochId {
        number: match epoch {
            240.. => 0,
            _ => [1, 2, 3, u32::MAX][usize::from(epoch & 3)],
        },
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
    let mut raw = entry(encode_header(&header), size, fill);
    // Mostly the author. Another device may sign too, but that does not count.
    let signer = match input.byte() {
        byte @ 240.. => device_id(byte - 240),
        _ => log.1,
    };
    model.sign(signer, &mut raw);
    raw
}

fn given(input: &mut Input, model: &mut Model) -> RawEntry {
    let flags = input.byte();
    let size = input.byte();
    let fill = input.byte();
    let len = u16::from_le_bytes([input.byte(), input.byte()]);
    let mut header_bytes = input.bytes(len.into()).to_vec();
    if flags & 2 == 0
        && let Ok(header) = decode_header(&header_bytes)
    {
        let device = header.entry.device;
        replace(&mut header_bytes, &device.0, device_id(device.0[0]).0);
    }
    let header = decode_header(&header_bytes);
    if flags & 1 == 1
        && let Ok(header) = &header
    {
        let last = model.last(log_in(header)).1;
        replace(&mut header_bytes, &header.prev_hash.0, last.0);
    }
    let mut raw = entry(header_bytes, size, fill);
    if let Ok(header) = header {
        model.sign(header.entry.device, &mut raw);
    }
    raw
}

fn replace(bytes: &mut [u8], old: &[u8; 32], new: [u8; 32]) {
    let place = bytes.windows(32).position(|window| window == old);
    let place = place.expect("an accepted header has these bytes in it");
    bytes[place..place + 32].copy_from_slice(&new);
}

fn log_in(header: &EntryHeader) -> Log {
    (header.folder, header.entry.device, header.entry.incarnation)
}

fn again(input: &mut Input, model: &mut Model, sent: &[RawEntry]) -> Option<RawEntry> {
    let index = usize::from(input.byte());
    let part = input.byte();
    let bit = usize::from(input.byte());
    let signs = input.byte() % 2 == 1;
    let mut raw = sent.get(index.checked_rem(sent.len())?)?.clone();
    let part: &mut [u8] = match part % 6 {
        0 => &mut [],
        1 => &mut raw.ciphertext,
        2 => &mut raw.nonce,
        3 => &mut raw.header_bytes,
        4 => &mut raw.ed25519,
        _ => &mut raw.mldsa65,
    };
    // Bytes from the beginning and from the end, whatever the length.
    if let Some(last) = part.len().checked_sub(1) {
        let place = (bit / 16).min(last);
        let place = if bit & 8 == 0 { place } else { last - place };
        part[place] ^= 1 << (bit % 8);
    }
    if signs && let Ok(header) = decode_header(&raw.header_bytes) {
        model.sign(header.entry.device, &mut raw);
    }
    Some(raw)
}

/// An entry with junk for a ciphertext and for the signatures, as long as `size`
/// selects. The chain does not decrypt, so it cannot tell the difference.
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
    let signatures = 1 + 1 + 64 + 1 + 2 + 3309;
    let len = size
        .checked_sub(header + nonce + signatures)
        .and_then(content_len)
        // No entry of this size holds such a header.
        .unwrap_or(16);
    RawEntry {
        header_bytes,
        nonce: [fill; 24],
        ciphertext: vec![fill; len],
        ed25519: [fill; 64],
        mldsa65: [fill; 3309],
    }
}

/// The bytes a protobuf length takes: one for every seven bits.
fn length_of_length(len: usize) -> usize {
    (len.max(1).ilog2() / 7 + 1) as usize
}

/// What the checks have to do, written the plainest way: every accepted entry of a log
/// is kept, so its number is its place in the list, and so are all signatures that count.
/// Like the verifier, this knows one branch of each log.
#[derive(Default)]
struct Model {
    logs: BTreeMap<Log, Vec<(Hash32, EpochId)>>,
    /// Entry hashes with the signatures of their authors.
    signed: BTreeSet<(Hash32, [u8; 64], [u8; 3309])>,
}

impl Model {
    /// The number and the hash of the last entry of a log, or zeros.
    fn last(&self, log: Log) -> (u64, Hash32) {
        match self.logs.get(&log) {
            Some(entries) => (
                entries.len() as u64,
                entries.last().map_or(NO_ENTRY, |last| last.0),
            ),
            None => (0, NO_ENTRY),
        }
    }

    /// Signs the entry, if `signer` is known here.
    fn sign(&mut self, signer: DeviceId, raw: &mut RawEntry) {
        let hash = entry_hash(raw);
        let author = decode_header(&raw.header_bytes).map(|header| header.entry.device);
        if sign(signer, hash, raw) && author == Ok(signer) {
            self.signed.insert((hash, raw.ed25519, raw.mldsa65));
        }
    }

    /// The header, if the device in it wrote the entry.
    fn author(&self, raw: &RawEntry) -> Result<EntryHeader, CryptoError> {
        if !SIZES.contains(&encode_raw(raw).len()) {
            return Err(CryptoError::EntrySize);
        }
        let header = decode_header(&raw.header_bytes).map_err(CryptoError::Header)?;
        if header.suite != SUITE_V1 {
            return Err(CryptoError::UnknownSuite(header.suite));
        }
        if (0..3).all(|device| header.entry.device != device_id(device)) {
            return Err(CryptoError::WrongAuthor);
        }
        let signatures = (entry_hash(raw), raw.ed25519, raw.mldsa65);
        if !self.signed.contains(&signatures) {
            return Err(CryptoError::Signature);
        }
        Ok(header)
    }

    /// The expected answer, and whether the entry is added.
    fn accept(&mut self, hash: Hash32, header: &EntryHeader) -> (Result<Hash32, ChainError>, bool) {
        let refuse = |error| (Err(error), false);
        let log = log_in(header);
        let (last, last_hash) = self.last(log);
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
