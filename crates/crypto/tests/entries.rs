//! Sealed entries and the chain of a log, through the public interface.

use hikae_crypto::*;
use serde_json::Value;
use wire::*;

const KIB: usize = 1024;
const SIZES: [usize; 4] = [4 * KIB, 16 * KIB, 64 * KIB, 256 * KIB];
const FOLDER: FolderId = FolderId([0xf0; 16]);
const NONCE: [u8; 24] = *b"twenty-four nonce bytes!";
const NO_HASH: Hash32 = Hash32([0; 32]);
/// Differs from [`NO_HASH`] in one bit.
const SOME_HASH: Hash32 = {
    let mut hash = [0; 32];
    hash[31] = 1;
    Hash32(hash)
};

fn key_of(epoch: u8) -> FolderKey {
    folder_key(
        &EpochSecret::from_bytes(Zeroizing::new([epoch; 32])),
        &FOLDER,
    )
}

fn key() -> FolderKey {
    key_of(7)
}

/// A header whose numbers take as few bytes as possible.
fn header(seq: u64, prev_hash: Hash32) -> EntryHeader {
    EntryHeader {
        suite: SUITE_V1,
        folder: FOLDER,
        entry: EntryRef {
            device: DeviceId([0xd0; 32]),
            incarnation: 0,
            seq,
        },
        prev_hash,
        epoch: EpochId {
            number: 0,
            hash: Hash32([0xe0; 32]),
        },
    }
}

/// A header whose numbers take as many bytes as possible.
fn largest_header() -> EntryHeader {
    let mut header = header(u64::MAX, Hash32([0xa0; 32]));
    header.entry.incarnation = u32::MAX;
    header.epoch.number = u32::MAX;
    header
}

fn body(ops: Vec<Op>) -> EntryBody {
    EntryBody {
        lamport: 0,
        deps: vec![],
        wall_time_ms: 0,
        ops,
    }
}

fn rename(name: String) -> Op {
    Op::Move {
        node: NodeId([1; 16]),
        parent: NodeId([2; 16]),
        name,
    }
}

fn small_body() -> EntryBody {
    body(vec![rename("name".into())])
}

/// A body that takes exactly `len` bytes.
fn body_of(len: usize) -> EntryBody {
    let op = |name| rename("a".repeat(name));
    let op_len = |name| encode_body(&body(vec![op(name)])).len();
    let (count, last) = (0..=len / op_len(220))
        .rev()
        .find_map(|count| {
            let rest = len - count * op_len(220);
            let last = (1..=MAX_NAME_BYTES).find(|name| op_len(*name) == rest)?;
            Some((count, last))
        })
        .expect("the length can be reached");
    let mut ops = vec![op(220); count];
    ops.push(op(last));
    let body = body(ops);
    assert_eq!(encode_body(&body).len(), len);
    body
}

fn seal_small(header: &EntryHeader) -> RawEntry {
    seal_entry(&key(), header, &small_body(), NONCE).unwrap()
}

/// Seals a plaintext as it is, which `seal_entry` would not do.
fn seal_plain(header_bytes: &[u8], plain: &[u8]) -> RawEntry {
    RawEntry {
        header_bytes: header_bytes.to_vec(),
        nonce: NONCE,
        ciphertext: seal(&key(), &NONCE, header_bytes, plain),
    }
}

/// Appends zeros to a plaintext until its entry takes `size` bytes.
fn seal_filled(header: &EntryHeader, plain: &[u8], size: usize) -> RawEntry {
    let header_bytes = encode_header(header);
    let mut plain = plain.to_vec();
    plain.resize(size - overhead(header_bytes.len(), size), 0);
    let raw = seal_plain(&header_bytes, &plain);
    assert_eq!(encode_raw(&raw).len(), size);
    raw
}

/// What an entry of a standard size holds besides its plaintext. The header has
/// 128 bytes or more.
fn overhead(header_len: usize, size: usize) -> usize {
    let ciphertext_len_field = if size > 16 * KIB { 3 } else { 2 };
    let tag = 16;
    (1 + 2 + header_len) + (1 + 1 + 24) + (1 + ciphertext_len_field) + tag
}

/// An entry without a real ciphertext, as someone without the key can make it.
fn junk(header: &EntryHeader, fill: u8) -> RawEntry {
    let header_bytes = encode_header(header);
    let len = 4 * KIB - overhead(header_bytes.len(), 4 * KIB) + 16;
    let raw = RawEntry {
        header_bytes,
        nonce: NONCE,
        ciphertext: vec![fill; len],
    };
    assert_eq!(encode_raw(&raw).len(), 4 * KIB);
    raw
}

fn hash(raw: &RawEntry) -> Hash32 {
    entry_hash(&encode_raw(raw))
}

/// A correct log. Its key is gone when this returns.
fn log(first: EntryHeader, len: u64) -> Vec<RawEntry> {
    let key = key();
    let mut header = first;
    (1..=len)
        .map(|seq| {
            header.entry.seq = seq;
            let mut body = small_body();
            body.lamport = seq;
            let mut nonce = NONCE;
            nonce[..8].copy_from_slice(&seq.to_le_bytes());
            let raw = seal_entry(&key, &header, &body, nonce).unwrap();
            header.prev_hash = hash(&raw);
            raw
        })
        .collect()
}

// Sealing and opening.

#[test]
fn sealed_entry_opens() {
    for header in [header(1, NO_HASH), largest_header()] {
        for body in [body(vec![]), small_body(), body_of(100_000)] {
            let raw = seal_entry(&key(), &header, &body, NONCE).unwrap();
            assert_eq!(raw.nonce, NONCE);
            assert_eq!(raw.header_bytes, encode_header(&header));
            let received = decode_raw(&encode_raw(&raw)).unwrap();
            assert_eq!(received, (raw, header));
            assert_eq!(open_entry(&key(), &received.0), Ok(body));
        }
    }
}

#[test]
fn every_standard_size_is_filled_to_the_last_byte() {
    for header in [header(1, NO_HASH), header(2, SOME_HASH), largest_header()] {
        let header_len = encode_header(&header).len();
        let size_of = |len| {
            let raw = seal_entry(&key(), &header, &body_of(len), NONCE).unwrap();
            assert_eq!(open_entry(&key(), &raw), Ok(body_of(len)));
            encode_raw(&raw).len()
        };
        for sizes in SIZES.windows(2) {
            let marker = 1;
            let longest = sizes[0] - overhead(header_len, sizes[0]) - marker;
            assert_eq!(size_of(longest - 1), sizes[0]);
            assert_eq!(size_of(longest), sizes[0]);
            assert_eq!(size_of(longest + 1), sizes[1]);
        }
        assert_eq!(size_of(MAX_BODY_BYTES), 256 * KIB);
    }
}

#[test]
fn entries_that_others_reject_are_not_sealed() {
    let refuses = |header: &EntryHeader, body: &EntryBody, error| {
        assert_eq!(seal_entry(&key(), header, body, NONCE), Err(error));
    };
    let good = header(1, NO_HASH);

    for suite in [2, 0x0100, u16::MAX] {
        let bad = EntryHeader { suite, ..good };
        refuses(&bad, &small_body(), CryptoError::UnknownSuite(suite));
    }
    let bad = EntryHeader { suite: 0, ..good };
    let error = WireError::MissingField("suite");
    refuses(&bad, &small_body(), CryptoError::Header(error));
    let error = WireError::MissingField("seq");
    refuses(
        &header(0, NO_HASH),
        &small_body(),
        CryptoError::Header(error),
    );

    let bad = header(1, SOME_HASH);
    refuses(&bad, &small_body(), CryptoError::PrevHash);
    let bad = header(2, NO_HASH);
    refuses(&bad, &small_body(), CryptoError::PrevHash);

    let dep = good.entry;
    let repeated = EntryBody {
        deps: vec![dep, EntryRef { seq: 9, ..dep }],
        ..small_body()
    };
    let too_many = body(vec![rename("a".into()); MAX_OPS_PER_ENTRY + 1]);
    for (bad, error) in [
        (repeated, WireError::DuplicateItem("deps")),
        (body(vec![rename("..".into())]), WireError::BadName),
        (
            too_many,
            WireError::OverLimit {
                what: "ops",
                max: MAX_OPS_PER_ENTRY,
            },
        ),
        (
            body_of(MAX_BODY_BYTES + 1),
            WireError::OverLimit {
                what: "body",
                max: MAX_BODY_BYTES,
            },
        ),
    ] {
        refuses(&good, &bad, CryptoError::Body(error));
    }
}

#[test]
fn header_swap_fails() {
    let log = log(header(1, NO_HASH), 3);
    for (i, one) in log.iter().enumerate() {
        for (j, two) in log.iter().enumerate() {
            let swapped = RawEntry {
                header_bytes: two.header_bytes.clone(),
                ..one.clone()
            };
            assert_eq!(open_entry(&key(), &swapped).is_ok(), i == j, "{i} {j}");
        }
    }

    let good = header(2, SOME_HASH);
    let raw = seal_small(&good);
    let mut others = [good; 6];
    others[0].folder.0[0] ^= 1;
    others[1].entry.device.0[0] ^= 1;
    others[2].entry.incarnation = 1;
    others[3].entry.seq = 3;
    others[4].prev_hash.0[0] ^= 1;
    others[5].epoch.hash.0[0] ^= 1;
    for (i, other) in others.iter().enumerate() {
        let swapped = RawEntry {
            header_bytes: encode_header(other),
            ..raw.clone()
        };
        let result = open_entry(&key(), &swapped);
        // A new incarnation takes two more bytes.
        let error = match i {
            2 => CryptoError::EntrySize,
            _ => CryptoError::Open,
        };
        assert_eq!(result, Err(error), "field {i}");
    }
}

#[test]
fn any_flipped_bit_fails() {
    let good = seal_small(&header(1, NO_HASH));
    assert_eq!(open_entry(&key(), &good), Ok(small_body()));
    let flip = |bytes: &mut [u8], bit: usize| bytes[bit / 8] ^= 1 << (bit % 8);
    for bit in 0..8 * good.header_bytes.len() {
        let mut bad = good.clone();
        flip(&mut bad.header_bytes, bit);
        assert!(open_entry(&key(), &bad).is_err(), "header bit {bit}");
    }
    for bit in 0..8 * 24 {
        let mut bad = good.clone();
        flip(&mut bad.nonce, bit);
        let result = open_entry(&key(), &bad);
        assert_eq!(result, Err(CryptoError::Open), "nonce bit {bit}");
    }
    // A sample: every byte of the ciphertext is checked in the tests of `open`.
    for bit in (0..8 * good.ciphertext.len()).step_by(61) {
        let mut bad = good.clone();
        flip(&mut bad.ciphertext, bit);
        let result = open_entry(&key(), &bad);
        assert_eq!(result, Err(CryptoError::Open), "ciphertext bit {bit}");
    }
    for epoch in [6, 8] {
        let result = open_entry(&key_of(epoch), &good);
        assert_eq!(result, Err(CryptoError::Open), "epoch {epoch}");
    }
}

/// The header with its first field moved to the end. It means the same.
fn reordered(header: &EntryHeader) -> Vec<u8> {
    let bytes = encode_header(header);
    let reordered = [&bytes[2..], &bytes[..2]].concat();
    assert_ne!(reordered, bytes);
    assert_eq!(decode_header(&reordered), Ok(*header));
    reordered
}

#[test]
fn header_is_authenticated_as_received() {
    let header = header(1, NO_HASH);
    let good = seal_small(&header);
    let swapped = RawEntry {
        header_bytes: reordered(&header),
        ..good.clone()
    };
    assert_eq!(open_entry(&key(), &swapped), Err(CryptoError::Open));

    let plain = open(&key(), &NONCE, &good.header_bytes, &good.ciphertext).unwrap();
    let unusual = seal_plain(&reordered(&header), &plain);
    assert_eq!(open_entry(&key(), &unusual), Ok(small_body()));

    let mut chain = ChainVerifier::default();
    assert_eq!(chain.accept(&unusual), Ok(hash(&unusual)));
    assert_eq!(chain.accept(&good), Err(ChainError::Fork));
}

#[test]
fn wrong_padding_fails() {
    let header = header(1, NO_HASH);
    let bytes = encode_body(&small_body());
    let open = |tail: &[u8]| {
        let plain = [&bytes, tail].concat();
        open_entry(&key(), &seal_filled(&header, &plain, 4 * KIB))
    };
    assert_eq!(open(&[0x80]), Ok(small_body()));

    let end = 4 * KIB - overhead(encode_header(&header).len(), 4 * KIB) - bytes.len();
    for marker in (0..=u8::MAX).filter(|byte| *byte != 0x80) {
        assert_eq!(open(&[marker]), Err(CryptoError::Padding), "{marker:#x}");
    }
    for place in [1, 2, 1000, end - 1] {
        for byte in [1, 0x7f, 0x81, 0xff] {
            let mut tail = vec![0; place + 1];
            tail[0] = 0x80;
            tail[place] = byte;
            let result = open(&tail);
            assert_eq!(result, Err(CryptoError::Padding), "{byte:#x} at {place}");
        }
        // The last marker counts, so the first one becomes a part of the body.
        let mut tail = vec![0; place + 1];
        tail[0] = 0x80;
        tail[place] = 0x80;
        let error = CryptoError::Body(WireError::Malformed);
        assert_eq!(open(&tail), Err(error), "second marker at {place}");
    }

    let nothing = seal_filled(&header, &[], 4 * KIB);
    assert_eq!(open_entry(&key(), &nothing), Err(CryptoError::Padding));
}

#[test]
fn only_standard_sizes_open() {
    let header = header(1, NO_HASH);
    let marked = [encode_body(&small_body()), vec![0x80]].concat();
    for size in SIZES {
        // A larger size than needed hides more and is allowed.
        let raw = seal_filled(&header, &marked, size);
        assert_eq!(open_entry(&key(), &raw), Ok(small_body()), "{size}");
    }
    let good = seal_filled(&header, &marked, 4 * KIB);
    let len = good.ciphertext.len() - 16;
    for len in [marked.len(), len - 1, len + 1, 2 * len, 300_000] {
        let mut plain = marked.clone();
        plain.resize(len, 0);
        let raw = seal_plain(&good.header_bytes, &plain);
        let result = open_entry(&key(), &raw);
        assert_eq!(result, Err(CryptoError::EntrySize), "{len}");
        let result = ChainVerifier::default().accept(&raw);
        assert_eq!(result, Err(CryptoError::EntrySize.into()), "{len}");
    }
    for ciphertext in [vec![], vec![0; 16]] {
        let raw = RawEntry {
            ciphertext,
            ..good.clone()
        };
        assert_eq!(open_entry(&key(), &raw), Err(CryptoError::EntrySize));
    }
}

/// The author is genuine here, so the errors come from the body itself.
#[test]
fn bad_body_of_a_genuine_entry_fails() {
    let header = header(1, NO_HASH);
    let unknown_op = [4 << 3 | 2, 3, 9 << 3 | 2, 1, 0];
    let unknown_field = [5 << 3, 1];
    let too_long = encode_body(&body_of(MAX_BODY_BYTES + 1));
    let over_limit = WireError::OverLimit {
        what: "body",
        max: MAX_BODY_BYTES,
    };
    for (bytes, size, error) in [
        (&unknown_op[..], 4 * KIB, WireError::UnknownOp),
        (&unknown_field, 4 * KIB, WireError::UnknownField(5)),
        (&too_long, 256 * KIB, over_limit),
    ] {
        let raw = seal_filled(&header, &[bytes, &[0x80]].concat(), size);
        assert_eq!(open_entry(&key(), &raw), Err(CryptoError::Body(error)));
    }
}

/// An entry must not wait for its own log.
#[test]
fn own_log_in_deps_fails() {
    let mut header = header(5, SOME_HASH);
    header.entry.incarnation = 3;
    let own = header.entry;
    let mut other_device = own;
    other_device.device.0[31] ^= 1;
    let others = [2, 4].map(|incarnation| EntryRef { incarnation, ..own });
    let others = [&others[..], &[other_device]].concat();
    let body_with = |deps| EntryBody {
        deps,
        ..small_body()
    };

    let good = body_with(others.clone());
    let raw = seal_entry(&key(), &header, &good, NONCE).unwrap();
    assert_eq!(open_entry(&key(), &raw), Ok(good));

    let error = CryptoError::Body(WireError::BadValue("deps"));
    for seq in [1, 4, 5, 6, u64::MAX] {
        for place in 0..=others.len() {
            let mut deps = others.clone();
            deps.insert(place, EntryRef { seq, ..own });
            let bad = body_with(deps);
            let result = seal_entry(&key(), &header, &bad, NONCE);
            assert_eq!(result, Err(error), "sealing, {seq} at {place}");
            let marked = [encode_body(&bad), vec![0x80]].concat();
            let raw = seal_filled(&header, &marked, 4 * KIB);
            let result = open_entry(&key(), &raw);
            assert_eq!(result, Err(error), "opening, {seq} at {place}");
        }
    }
}

#[test]
fn bad_header_is_reported() {
    let good = header(1, NO_HASH);
    let marked = [encode_body(&small_body()), vec![0x80]].concat();
    let check = |raw: &RawEntry, error: CryptoError| {
        assert_eq!(open_entry(&key(), raw), Err(error));
        let result = ChainVerifier::default().accept(raw);
        assert_eq!(result, Err(ChainError::Entry(error)));
    };
    for suite in [2, 0x0100, u16::MAX] {
        let header = EntryHeader { suite, ..good };
        let raw = seal_filled(&header, &marked, 4 * KIB);
        check(&raw, CryptoError::UnknownSuite(suite));
    }
    let mut header = largest_header();
    header.entry.seq = 0;
    let raw = seal_filled(&header, &marked, 4 * KIB);
    check(&raw, CryptoError::Header(WireError::MissingField("seq")));
}

// The chain of a log.

#[test]
fn chain_without_keys() {
    let log = log(header(1, NO_HASH), 100);
    let mut chain = ChainVerifier::default();
    for raw in &log {
        assert_eq!(chain.accept(raw), Ok(hash(raw)));
    }
    let last = decode_header(&log[99].header_bytes).unwrap();
    assert_eq!(last.entry.seq, 100);
    assert_eq!(last.prev_hash, hash(&log[98]));
}

#[test]
fn chain_does_not_prove_the_author() {
    let forged = junk(&header(1, NO_HASH), 0x55);
    assert!(ChainVerifier::default().accept(&forged).is_ok());
    assert_eq!(open_entry(&key(), &forged), Err(CryptoError::Open));
}

#[test]
fn fork_and_gap_detected() {
    let log = log(header(1, NO_HASH), 5);
    let mut chain = ChainVerifier::default();
    assert_eq!(chain.accept(&log[1]), Err(ChainError::Gap));
    for i in 0..3 {
        let accepted = chain.accept(&log[i]);
        assert_eq!(accepted, Ok(hash(&log[i])));

        // Each error below leaves the chain as it was, or the next turn fails.
        let mut same_number = decode_header(&log[i].header_bytes).unwrap();
        assert_eq!(chain.accept(&junk(&same_number, 1)), Err(ChainError::Fork));
        same_number.prev_hash.0[0] ^= 1;
        assert_eq!(chain.accept(&junk(&same_number, 1)), Err(ChainError::Fork));
        let mut other_nonce = log[i].clone();
        other_nonce.nonce[23] ^= 1;
        assert_eq!(chain.accept(&other_nonce), Err(ChainError::Fork));

        assert_eq!(chain.accept(&log[i + 2]), Err(ChainError::Gap));
        let mut far = decode_header(&log[i + 1].header_bytes).unwrap();
        far.entry.seq = u64::MAX;
        assert_eq!(chain.accept(&junk(&far, 1)), Err(ChainError::Gap));

        let mut next = decode_header(&log[i + 1].header_bytes).unwrap();
        next.prev_hash.0[31] ^= 1;
        let next = junk(&next, 1);
        assert_eq!(chain.accept(&next), Err(ChainError::BadPrevHash));

        let mut unknown = log[i + 1].clone();
        unknown.header_bytes[1] = 2;
        let error = CryptoError::UnknownSuite(2).into();
        assert_eq!(chain.accept(&unknown), Err(error));
    }
}

#[test]
fn first_entry_starts_the_log() {
    let mut chain = ChainVerifier::default();
    for (seq, prev_hash, error) in [
        (1, SOME_HASH, ChainError::BadPrevHash),
        (2, NO_HASH, ChainError::Gap),
        (2, SOME_HASH, ChainError::Gap),
        (u64::MAX, NO_HASH, ChainError::Gap),
    ] {
        let raw = junk(&header(seq, prev_hash), 1);
        assert_eq!(chain.accept(&raw), Err(error), "{seq}");
    }
    assert!(chain.accept(&junk(&header(1, NO_HASH), 1)).is_ok());
}

#[test]
fn repeated_delivery_is_not_a_fork() {
    let log = log(header(1, NO_HASH), 4);
    let mut chain = ChainVerifier::default();
    for (i, raw) in log.iter().enumerate() {
        for _ in 0..3 {
            assert_eq!(chain.accept(raw), Ok(hash(raw)));
            for old in &log[..i] {
                assert_eq!(chain.accept(old), Err(ChainError::Old));
            }
        }
    }
    // The hash of an older entry is gone, so a fork there looks the same.
    let forked = junk(&header(1, NO_HASH), 1);
    assert_eq!(chain.accept(&forked), Err(ChainError::Old));
}

#[test]
fn logs_are_independent() {
    let first = header(1, NO_HASH);
    let mut firsts = [first; 5];
    firsts[1].folder.0[15] ^= 1;
    firsts[2].entry.device.0[31] ^= 1;
    firsts[3].entry.incarnation = 1;
    firsts[4].entry.incarnation = u32::MAX;
    let logs = firsts.map(|first| log(first, 3));

    let mut chain = ChainVerifier::default();
    for seq in 0..3 {
        for log in &logs {
            assert_eq!(chain.accept(&log[seq]), Ok(hash(&log[seq])));
        }
    }

    // Another epoch continues the same log.
    let mut next = header(4, hash(&logs[0][2]));
    next.epoch.number = 1;
    next.epoch.hash = Hash32([0xe1; 32]);
    assert!(chain.accept(&seal_small(&next)).is_ok());
}

fn epoch(number: u32, hash: [u8; 32]) -> EpochId {
    EpochId {
        number,
        hash: Hash32(hash),
    }
}

/// [`junk`] in the given epoch.
fn junk_in(epoch: EpochId, header: EntryHeader) -> RawEntry {
    junk(&EntryHeader { epoch, ..header }, 1)
}

#[test]
fn epoch_does_not_go_back() {
    let mut middle = [0x80; 32];
    middle[31] = 5;
    let mut below = middle;
    below[31] = 4;
    let mut above = middle;
    above[31] = 6;
    let current = epoch(5, middle);
    let lower = [
        epoch(5, below),
        epoch(5, [0; 32]),
        epoch(4, middle),
        epoch(4, [0xff; 32]),
        epoch(0, [0xff; 32]),
    ];
    let allowed = [
        current,
        epoch(5, above),
        epoch(6, [0; 32]),
        epoch(6, middle),
        epoch(u32::MAX, [0; 32]),
    ];

    for next in allowed {
        let mut chain = ChainVerifier::default();
        let first = junk_in(epoch(1, middle), header(1, NO_HASH));
        let second = junk_in(current, header(2, hash(&first)));
        assert!(chain.accept(&first).is_ok());
        assert_eq!(chain.accept(&second), Ok(hash(&second)));

        // None of these errors changes the log, or a later line fails.
        let third = header(3, hash(&second));
        for _ in 0..2 {
            for old in lower {
                let result = chain.accept(&junk_in(old, third));
                assert_eq!(result, Err(ChainError::OlderEpoch), "{old:?}");
            }
        }
        let newest = epoch(u32::MAX, [0xff; 32]);
        for (seq, prev_hash, error) in [
            (1, NO_HASH, ChainError::Old),
            (2, hash(&first), ChainError::Fork),
            (3, SOME_HASH, ChainError::BadPrevHash),
            (4, SOME_HASH, ChainError::Gap),
        ] {
            let result = chain.accept(&junk_in(newest, header(seq, prev_hash)));
            assert_eq!(result, Err(error), "{seq}");
        }
        assert_eq!(chain.accept(&second), Ok(hash(&second)));

        let third = junk_in(next, third);
        assert_eq!(chain.accept(&third), Ok(hash(&third)), "{next:?}");
    }
}

#[test]
fn every_log_starts_in_any_epoch() {
    let newest = epoch(u32::MAX, [0xff; 32]);
    let oldest = epoch(0, [0; 32]);
    let mut chain = ChainVerifier::default();
    let first = junk_in(newest, header(1, NO_HASH));
    assert!(chain.accept(&first).is_ok());

    let mut others = [header(1, NO_HASH); 3];
    others[0].entry.incarnation = 1;
    others[1].entry.device.0[31] ^= 1;
    others[2].folder.0[15] ^= 1;
    for (i, other) in others.into_iter().enumerate() {
        assert!(chain.accept(&junk_in(oldest, other)).is_ok(), "log {i}");
    }

    let second = header(2, hash(&first));
    let result = chain.accept(&junk_in(oldest, second));
    assert_eq!(result, Err(ChainError::OlderEpoch));
    assert!(chain.accept(&junk_in(newest, second)).is_ok());
}

/// The entry breaks every rule at first. Then its faults are repaired one by one.
#[test]
fn broken_rules_are_reported_in_order() {
    let mut chain = ChainVerifier::default();
    let mut prev_hash = NO_HASH;
    for seq in 1..=3 {
        let raw = junk_in(epoch(5, [0; 32]), header(seq, prev_hash));
        prev_hash = chain.accept(&raw).unwrap();
    }

    let mut bad = header(9, SOME_HASH);
    bad.epoch = epoch(4, [0; 32]);
    bad.suite = 2;
    let mut raw = junk(&bad, 1);
    raw.ciphertext.push(0);
    let error = CryptoError::UnknownSuite(2).into();
    assert_eq!(chain.accept(&raw), Err(error));

    bad.suite = SUITE_V1;
    raw.header_bytes = encode_header(&bad);
    assert_eq!(chain.accept(&raw), Err(CryptoError::EntrySize.into()));

    assert_eq!(chain.accept(&junk(&bad, 1)), Err(ChainError::Gap));
    bad.entry.seq = 2;
    assert_eq!(chain.accept(&junk(&bad, 1)), Err(ChainError::Old));
    bad.entry.seq = 3;
    assert_eq!(chain.accept(&junk(&bad, 1)), Err(ChainError::Fork));
    bad.entry.seq = 4;
    assert_eq!(chain.accept(&junk(&bad, 1)), Err(ChainError::BadPrevHash));
    bad.prev_hash = prev_hash;
    assert_eq!(chain.accept(&junk(&bad, 1)), Err(ChainError::OlderEpoch));
    bad.epoch.number = 5;
    assert!(chain.accept(&junk(&bad, 1)).is_ok());
}

// The frozen format.

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn number(value: &Value) -> u64 {
    value.as_u64().expect("a number")
}

fn list(value: &Value) -> &[Value] {
    value.as_array().expect("an array")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = text(value);
    assert!(text.len().is_multiple_of(2));
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(value: &Value) -> [u8; N] {
    unhex(value).try_into().expect("the right length")
}

/// The body of the first vector: every operation, with every kind of node and
/// manifest.
fn every_operation() -> EntryBody {
    let node = NodeId([1; 16]);
    let parent = NodeId([2; 16]);
    let storage_node = DeviceId([0x5a; 32]);
    let pack_id = Hash32([0x9a; 32]);
    let entry = |device, incarnation, seq| EntryRef {
        device: DeviceId([device; 32]),
        incarnation,
        seq,
    };
    let version = |seq, op| VersionId {
        entry: entry(0xb0, 1, seq),
        op,
    };
    let chunk = |id, len| ChunkRef {
        id: Hash32([id; 32]),
        len,
    };
    let create = |name: &str, kind| Op::Create {
        node,
        parent,
        name: name.into(),
        kind,
    };
    let put = |base, manifest, secs, nanos, exec| Op::Put {
        node,
        base,
        content_id: Hash32([0xc0; 32]),
        manifest,
        mtime: Mtime { secs, nanos },
        exec,
    };
    EntryBody {
        lamport: u64::MAX,
        deps: vec![entry(0xd2, 0, 4), entry(0xd2, 1, u64::MAX)],
        wall_time_ms: -1,
        ops: vec![
            create("фото", NodeKind::Dir),
            create("link", NodeKind::Symlink),
            create("a.txt", NodeKind::File),
            put(vec![], Manifest::Inline(vec![]), 0, 0, false),
            put(
                vec![version(9, 0), version(9, 999)],
                Manifest::Inline(vec![chunk(0x11, 1), chunk(0x12, 4_194_304)]),
                -1,
                999_999_999,
                true,
            ),
            put(
                vec![version(10, 1)],
                Manifest::Segmented(vec![chunk(0x13, 40_960), chunk(0x14, 2_560)]),
                1_700_000_000,
                0,
                false,
            ),
            rename("b.txt".into()),
            Op::Delete {
                node,
                base: vec![version(11, 2)],
            },
            Op::PackAdded {
                storage_node,
                pack_id,
                chunks: vec![chunk(0x15, 20)],
            },
            Op::PackRetired {
                storage_node,
                pack_id,
            },
            Op::Ack {
                heads: vec![entry(0xd1, 6, 12)],
            },
            Op::Pin {
                node,
                version: version(9, 1),
            },
        ],
    }
}

/// The file says how the vectors were computed without this code.
#[test]
fn vectors_v1_stable() {
    let file = include_str!("../../../testdata/vectors/entries-v1.json");
    let file: Value = serde_json::from_str(file).unwrap();
    let folder = FolderId(array(&file["folder"]));
    let vectors = list(&file["entries"]);
    assert_eq!(vectors.len(), 10);

    let mut chain = ChainVerifier::default();
    let mut sizes = vec![];
    for (i, vector) in vectors.iter().enumerate() {
        let name = text(&vector["name"]);
        let epoch = list(&file["epochs"])
            .iter()
            .find(|epoch| epoch["number"] == vector["epoch"])
            .unwrap();
        let header = EntryHeader {
            suite: 1,
            folder,
            entry: EntryRef {
                device: DeviceId(array(&file["device"])),
                incarnation: number(&vector["incarnation"]).try_into().unwrap(),
                seq: number(&vector["seq"]),
            },
            prev_hash: Hash32(array(&vector["prev_hash"])),
            epoch: EpochId {
                number: number(&vector["epoch"]).try_into().unwrap(),
                hash: Hash32(array(&epoch["hash"])),
            },
        };
        let secret = EpochSecret::from_bytes(Zeroizing::new(array(&epoch["secret"])));
        let key = folder_key(&secret, &folder);
        let body_bytes: Vec<u8> = list(&vector["body"])
            .iter()
            .flat_map(|part| unhex(&part["hex"]).repeat(number(&part["times"]) as usize))
            .collect();
        let body = decode_body(&body_bytes).unwrap();
        if i == 0 {
            assert_eq!(body, every_operation());
        }

        let raw = seal_entry(&key, &header, &body, array(&vector["nonce"])).unwrap();
        let bytes = encode_raw(&raw);
        let tag = &raw.ciphertext[raw.ciphertext.len() - 16..];
        assert_eq!(hex(&raw.header_bytes), text(&vector["header"]), "{name}");
        assert_eq!(bytes.len() as u64, number(&vector["size"]), "{name}");
        assert_eq!(hex(tag), text(&vector["tag"]), "{name}");
        assert_eq!(hex(&entry_hash(&bytes).0), text(&vector["hash"]), "{name}");
        assert_eq!(open_entry(&key, &raw), Ok(body), "{name}");
        sizes.push(bytes.len());

        let result = chain.accept(&raw);
        if i + 1 < vectors.len() {
            assert_eq!(result, Ok(entry_hash(&bytes)), "{name}");
        } else {
            assert_eq!(result, Err(ChainError::Gap), "{name}");
        }
    }
    sizes.sort();
    sizes.dedup();
    assert_eq!(sizes, SIZES);
}
