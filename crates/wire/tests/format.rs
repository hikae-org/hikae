//! The entry format, checked against hand-assembled protobuf.

use std::collections::BTreeSet;

use hikae_wire::*;
use proptest::collection::vec;
use proptest::prelude::*;

const LEN: u64 = 2;

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = vec![];
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

/// A field with a number.
fn num(field: u64, value: u64) -> Vec<u8> {
    [varint(field << 3), varint(value)].concat()
}

/// A field with a 64-bit number of fixed length.
fn fixed(field: u64, value: u64) -> Vec<u8> {
    [varint(field << 3 | 1), value.to_le_bytes().to_vec()].concat()
}

/// A field with bytes, a string or a message made of `parts`.
fn len<T: AsRef<[u8]>>(field: u64, parts: &[T]) -> Vec<u8> {
    let payload: Vec<u8> = parts
        .iter()
        .flat_map(|part| part.as_ref())
        .copied()
        .collect();
    [
        varint(field << 3 | LEN),
        varint(payload.len() as u64),
        payload,
    ]
    .concat()
}

fn entry_ref(field: u64, device: u8, incarnation: u64, seq: u64) -> Vec<u8> {
    len(
        field,
        &[len(1, &[[device; 32]]), fixed(2, incarnation), num(3, seq)],
    )
}

fn log_head(field: u64, device: u8, incarnation: u64, seq: u64, hash: u8) -> Vec<u8> {
    len(
        field,
        &[
            entry_ref(1, device, incarnation, seq),
            len(2, &[[hash; 32]]),
        ],
    )
}

/// Parts of a message by field number, so that tests can damage one of them.
type Parts = Vec<(u64, Vec<u8>)>;

fn join(parts: &Parts) -> Vec<u8> {
    parts.iter().flat_map(|(_, bytes)| bytes).copied().collect()
}

/// All its bytes are different, so their order shows.
const INCARNATION: u64 = 0x0102_0304_0506_0708;

fn header_parts() -> Parts {
    vec![
        (1, num(1, 1)),
        (2, len(2, &[[0xf0; 16]])),
        (3, entry_ref(3, 0xd0, INCARNATION, 7)),
        (4, len(4, &[[0xa0; 32]])),
        (5, len(5, &[num(1, 3), len(2, &[[0xe0; 32]])])),
    ]
}

fn header() -> EntryHeader {
    EntryHeader {
        suite: 1,
        folder: FolderId([0xf0; 16]),
        entry: EntryRef {
            device: DeviceId([0xd0; 32]),
            incarnation: INCARNATION,
            seq: 7,
        },
        prev_hash: Hash32([0xa0; 32]),
        epoch: EpochId {
            number: 3,
            hash: Hash32([0xe0; 32]),
        },
    }
}

fn node() -> Vec<u8> {
    len(1, &[[1u8; 16]])
}

fn version(field: u64, op: u64) -> Vec<u8> {
    len(field, &[len(1, &[[0xb0; 32]]), num(2, op)])
}

fn chunk(field: u64, id: u8, length: u64) -> Vec<u8> {
    len(field, &[len(1, &[[id; 32]]), num(2, length)])
}

/// Every operation with its field number and the parts of its message.
fn op_parts() -> Vec<(u64, Parts)> {
    let storage = || (1, len(1, &[[0x5a; 32]]));
    let pack = || (2, len(2, &[[0x9a; 32]]));
    let parent = || (2, len(2, &[[2u8; 16]]));
    let name = || (3, len(3, &["файл"]));
    vec![
        (1, vec![(1, node()), parent(), name()]),
        (
            2,
            vec![
                (1, node()),
                (2, version(2, 5)),
                (4, len(4, &[chunk(1, 0x11, 10), chunk(1, 0x12, 4194304)])),
                (6, num(6, (-1i64) as u64)),
                (7, num(7, 999_999_999)),
                (8, num(8, 1)),
            ],
        ),
        (3, vec![(1, node()), parent(), name()]),
        (4, vec![(1, node()), (2, version(2, 999))]),
        (5, vec![storage(), pack(), (3, chunk(3, 0x13, 20))]),
        (6, vec![storage(), pack()]),
        (7, vec![(1, len(1, &[[0x6a; 32]]))]),
        (8, vec![(1, node()), (2, version(2, 1))]),
        (9, vec![(1, node()), (2, version(2, 3))]),
        (10, vec![(1, log_head(1, 0x5e, 2, 7, 0x5f))]),
        (
            11,
            vec![
                (1, log_head(1, 0x5e, 2, 7, 0x5f)),
                (2, num(2, 3)),
                (3, log_head(3, 0x6e, 3, 8, 0x6f)),
            ],
        ),
    ]
}

fn ops() -> Vec<Op> {
    let node = NodeId([1; 16]);
    let parent = NodeId([2; 16]);
    let version = |op| VersionId::OtherEntry {
        hash: Hash32([0xb0; 32]),
        op,
    };
    let head = |device, incarnation, seq, hash| LogHead {
        entry: EntryRef {
            device: DeviceId([device; 32]),
            incarnation,
            seq,
        },
        hash: Hash32([hash; 32]),
    };
    let chunk = |id, len| ChunkRef {
        id: Hash32([id; 32]),
        len,
    };
    let storage_node = DeviceId([0x5a; 32]);
    let pack_id = Hash32([0x9a; 32]);
    vec![
        Op::Create {
            node,
            parent,
            name: "файл".into(),
        },
        Op::Put {
            node,
            base: vec![version(5)],
            manifest: Manifest::Inline(vec![chunk(0x11, 10), chunk(0x12, 4194304)]),
            mtime: Mtime {
                secs: -1,
                nanos: 999_999_999,
            },
            exec: true,
        },
        Op::Move {
            node,
            parent,
            name: "файл".into(),
        },
        Op::Delete {
            node,
            base: vec![version(999)],
        },
        Op::PackAdded {
            storage_node,
            pack_id,
            chunks: vec![chunk(0x13, 20)],
        },
        Op::PackRetired {
            storage_node,
            pack_id,
        },
        Op::Ack {
            group: Hash32([0x6a; 32]),
        },
        Op::Pin {
            node,
            version: version(1),
        },
        Op::Unpin {
            node,
            pins: vec![version(3)],
        },
        Op::Settle {
            entry: head(0x5e, 2, 7, 0x5f),
        },
        Op::Restate {
            last: head(0x5e, 2, 7, 0x5f),
            count: 3,
            against: vec![head(0x6e, 3, 8, 0x6f)],
        },
    ]
}

/// An encoded body with the given operation messages.
fn body_with(ops: &[Vec<u8>]) -> Vec<u8> {
    let ops: Vec<Vec<u8>> = ops.iter().map(|op| len(4, &[op])).collect();
    ops.concat()
}

fn op_error(kind: u64, message: &[u8]) -> WireError {
    decode_body(&body_with(&[len(kind, &[message])])).unwrap_err()
}

/// The size of the entries here, unless a test says otherwise.
const SMALLEST: usize = 4096;

/// How long a ciphertext makes an entry take `size` bytes. Its other fields take `rest`.
fn ciphertext_len(rest: usize, size: usize) -> usize {
    (1..size - rest)
        .find(|count| 1 + varint(*count as u64).len() + count == size - rest)
        .expect("the size can be reached")
}

fn entry_with(header: &[u8]) -> Vec<u8> {
    [unsigned_with(header), signatures()].concat()
}

/// The part of an entry that its hash covers.
fn unsigned_with(header: &[u8]) -> Vec<u8> {
    let first = [len(1, &[header]), len(2, &[[7u8; 24]])].concat();
    let count = ciphertext_len(first.len() + signatures().len(), SMALLEST);
    [first, len(3, &[vec![0xc7; count]])].concat()
}

fn signatures() -> Vec<u8> {
    [len(4, &[[0x44; 64]]), len(5, &[[0x55; 3309]])].concat()
}

fn raw_with(header_bytes: Vec<u8>) -> RawEntry {
    raw_of_size(header_bytes, SMALLEST)
}

fn raw_of_size(header_bytes: Vec<u8>, size: usize) -> RawEntry {
    let rest = [len(1, &[&header_bytes]), len(2, &[[7u8; 24]]), signatures()].concat();
    RawEntry {
        header_bytes,
        nonce: [7; 24],
        ciphertext: vec![0xc7; ciphertext_len(rest.len(), size)],
        ed25519: [0x44; 64],
        mldsa65: [0x55; 3309],
    }
}

/// The name of a message, its valid parts and a decoder for a damaged version.
type Message = (String, Parts, Box<dyn Fn(&[u8]) -> Result<(), WireError>>);

/// Every message of the format.
fn messages() -> Vec<Message> {
    let in_put = |field: u64| {
        move |bytes: &[u8]| {
            let mut parts = op_parts()[1].1.clone();
            for part in &mut parts {
                if part.0 == field {
                    part.1 = len(field, &[bytes]);
                }
            }
            decode_body(&body_with(&[len(2, &[join(&parts)])])).map(drop)
        }
    };
    let in_header = |field: u64| {
        move |bytes: &[u8]| {
            let mut parts = header_parts();
            parts[field as usize - 1].1 = len(field, &[bytes]);
            decode_header(&join(&parts)).map(drop)
        }
    };
    let in_settle = |bytes: &[u8]| {
        let entry = len(1, &[bytes]);
        decode_body(&body_with(&[len(10, &[entry])])).map(drop)
    };
    let in_restate = |field: u64| {
        move |bytes: &[u8]| {
            let mut parts = op_parts()[10].1.clone();
            parts[field as usize - 1].1 = len(field, &[bytes]);
            decode_body(&body_with(&[len(11, &[join(&parts)])])).map(drop)
        }
    };
    let head_parts = || vec![(1, entry_ref(1, 1, 1, 1)), (2, len(2, &[[1u8; 32]]))];
    let entry_parts = || vec![(1, len(1, &[[1u8; 32]])), (2, fixed(2, 1)), (3, num(3, 1))];
    let head_of = |bytes: &[u8]| [len(1, &[bytes]), len(2, &[[1u8; 32]])].concat();
    let mut all: Vec<Message> = vec![
        (
            "header".into(),
            header_parts(),
            Box::new(|bytes| decode_raw(&entry_with(bytes)).map(drop)),
        ),
        (
            "header.entry".into(),
            vec![(1, len(1, &[[1u8; 32]])), (2, fixed(2, 1)), (3, num(3, 1))],
            Box::new(in_header(3)),
        ),
        (
            "header.epoch".into(),
            vec![(1, num(1, 1)), (2, len(2, &[[1u8; 32]]))],
            Box::new(in_header(5)),
        ),
        (
            "body".into(),
            vec![
                (2, log_head(2, 1, 1, 1, 1)),
                (3, num(3, 1)),
                (4, len(4, &[len(6, &[join(&op_parts()[5].1)])])),
            ],
            Box::new(|bytes| decode_body(bytes).map(drop)),
        ),
        (
            "body.deps".into(),
            vec![(1, entry_ref(1, 1, 1, 1)), (2, len(2, &[[1u8; 32]]))],
            Box::new(|bytes| decode_body(&len(2, &[bytes])).map(drop)),
        ),
        (
            "body.deps.entry".into(),
            vec![(1, len(1, &[[1u8; 32]])), (2, fixed(2, 1)), (3, num(3, 1))],
            Box::new(|bytes| {
                decode_body(&len(2, &[len(1, &[bytes]), len(2, &[[1u8; 32]])])).map(drop)
            }),
        ),
        (
            "put.base".into(),
            vec![(1, len(1, &[[1u8; 32]])), (2, num(2, 1))],
            Box::new(in_put(2)),
        ),
        (
            "put.inline".into(),
            vec![(1, chunk(1, 1, 1))],
            Box::new(in_put(4)),
        ),
        (
            "put.inline.chunk".into(),
            vec![(1, len(1, &[[1u8; 32]])), (2, num(2, 1))],
            Box::new({
                let decode = in_put(4);
                move |bytes| decode(&len(1, &[bytes]))
            }),
        ),
        (
            "put.segmented".into(),
            segmented_parts(&[1024 * 36, 1024 * 36], 1 << 33),
            Box::new(|bytes| decode_body(&segmented_put(bytes)).map(drop)),
        ),
        ("settle.entry".into(), head_parts(), Box::new(in_settle)),
        (
            "settle.entry.entry".into(),
            entry_parts(),
            Box::new(move |bytes| in_settle(&head_of(bytes))),
        ),
        ("restate.last".into(), head_parts(), Box::new(in_restate(1))),
        (
            "restate.last.entry".into(),
            entry_parts(),
            Box::new(move |bytes| in_restate(1)(&head_of(bytes))),
        ),
        (
            "restate.against".into(),
            head_parts(),
            Box::new(in_restate(3)),
        ),
        (
            "restate.against.entry".into(),
            entry_parts(),
            Box::new(move |bytes| in_restate(3)(&head_of(bytes))),
        ),
    ];
    for (kind, parts) in op_parts() {
        all.push((
            format!("operation {kind}"),
            parts,
            Box::new(move |bytes| decode_body(&body_with(&[len(kind, &[bytes])])).map(drop)),
        ));
    }
    all
}

/// The parts of a segmented manifest.
fn segmented_parts(lens: &[u64], size: u64) -> Parts {
    let segments = lens.iter().map(|len| chunk(1, 1, *len)).collect::<Vec<_>>();
    vec![(1, segments.concat()), (2, num(2, size))]
}

/// A body with a file whose manifest is the given SegmentedManifest message.
fn segmented_put(manifest: &[u8]) -> Vec<u8> {
    body_with(&[len(2, &[node(), len(5, &[manifest])])])
}

/// Repeated fields as (message, field number).
const REPEATED: [(&str, u64); 9] = [
    ("body", 2),
    ("body", 4),
    ("put.inline", 1),
    ("put.segmented", 1),
    ("operation 2", 2),
    ("operation 4", 2),
    ("operation 5", 3),
    ("operation 9", 2),
    ("operation 11", 3),
];

/// Repeated fields that need at least one item.
const NOT_EMPTY: [(&str, u64); 2] = [("put.segmented", 1), ("operation 9", 2)];

/// Repeated fields whose elements must differ, with the name in the error.
const DISTINCT: [(&str, u64, &str); 5] = [
    ("body", 2, "deps"),
    ("operation 2", 2, "base"),
    ("operation 4", 2, "base"),
    ("operation 5", 3, "chunks"),
    ("operation 9", 2, "pins"),
];

/// Fields that may be absent although they are not repeated.
const OPTIONAL: [(&str, u64); 5] = [
    ("body", 3),
    ("put.base", 2),
    ("operation 2", 6),
    ("operation 2", 7),
    ("operation 2", 8),
];

#[test]
fn encoding_is_pinned() {
    let encoded_ops: Vec<Vec<u8>> = op_parts()
        .iter()
        .map(|(kind, parts)| len(*kind, &[join(parts)]))
        .collect();
    let bytes = [
        log_head(2, 0xd2, 1, 4, 0xd3),
        num(3, (-5i64) as u64),
        body_with(&encoded_ops),
    ]
    .concat();
    let body = EntryBody {
        deps: vec![LogHead {
            entry: EntryRef {
                device: DeviceId([0xd2; 32]),
                incarnation: 1,
                seq: 4,
            },
            hash: Hash32([0xd3; 32]),
        }],
        wall_time_ms: -5,
        ops: ops(),
    };
    assert_eq!(decode_body(&bytes), Ok(body.clone()));
    assert_eq!(encode_body(&body), bytes);

    let empty = EntryBody {
        deps: vec![],
        wall_time_ms: 0,
        ops: vec![],
    };
    assert_eq!(encode_body(&empty), b"");
    assert_eq!(decode_body(b""), Ok(empty));

    assert_eq!(encode_header(&header()), join(&header_parts()));
    let raw = raw_with(join(&header_parts()));
    let bytes = entry_with(&raw.header_bytes);
    assert_eq!(encode_raw(&raw), bytes);
    assert_eq!(encode_unsigned(&raw), unsigned_with(&raw.header_bytes));
    assert_eq!(decode_raw(&bytes), Ok((raw, header())));
}

#[test]
fn unknown_op_is_error() {
    let known = len(1, &[join(&op_parts()[0].1)]);
    for unknown in [
        len(999, &[b""]),
        len(12, &[b""]),
        len(12, &[b"abc"]),
        num(999, 1),
        [known.clone(), len(999, &[b""])].concat(),
        [len(999, &[b""]), known.clone()].concat(),
    ] {
        let bytes = body_with(&[known.clone(), unknown]);
        assert_eq!(decode_body(&bytes), Err(WireError::UnknownOp));
    }
    assert_eq!(
        decode_body(&body_with(&[vec![]])),
        Err(WireError::MissingField("operation"))
    );
}

#[test]
fn one_operation_and_one_manifest() {
    let parts = op_parts();
    let two_kinds = [len(6, &[join(&parts[5].1)]), len(1, &[join(&parts[0].1)])].concat();
    let same_kind = len(6, &[join(&parts[5].1)]).repeat(2);
    for op in [two_kinds, same_kind] {
        assert_eq!(
            decode_body(&body_with(&[op])),
            Err(WireError::DuplicateField("operation"))
        );
    }

    let without_manifest: Parts = parts[1]
        .1
        .iter()
        .filter(|(f, _)| *f != 4)
        .cloned()
        .collect();
    let base = join(&without_manifest);
    let inline = len(4, &[chunk(1, 1, 1)]);
    let segmented = len(5, &[join(&segmented_parts(&[1024 * 36, 36], 1025))]);
    assert_eq!(op_error(2, &base), WireError::MissingField("manifest"));
    for pair in [[&inline, &segmented], [&segmented, &segmented]] {
        let message = [&base[..], pair[0], pair[1]].concat();
        assert_eq!(op_error(2, &message), WireError::DuplicateField("manifest"));
    }

    // An empty file has exactly one form.
    let empty = |field| body_with(&[len(2, &[&base[..], &len::<&[u8]>(field, &[])])]);
    assert!(decode_body(&empty(4)).is_ok());
    assert_eq!(
        decode_body(&empty(5)),
        Err(WireError::MissingField("segments"))
    );
}

#[test]
fn dangerous_names_rejected() {
    let with_name = |kind: u64, name: &[u8]| {
        let mut parts = op_parts()[kind as usize - 1].1.clone();
        parts[2].1 = len(3, &[name]);
        decode_body(&body_with(&[len(kind, &[join(&parts)])]))
    };
    for kind in [1, 3] {
        for name in ["", ".", "..", "a/b", "/", "a\0b", "\0"] {
            assert_eq!(
                with_name(kind, name.as_bytes()),
                Err(WireError::BadName),
                "{name:?}"
            );
        }
        for bytes in [&b"\xff"[..], b"a\xc0\xafb", b"\xed\xa0\x80"] {
            assert_eq!(with_name(kind, bytes), Err(WireError::BadName));
        }
        for name in ["...", ".a", " ", "a\\b", "a:b", "\n", "e\u{301}", "\u{e9}"] {
            assert!(with_name(kind, name.as_bytes()).is_ok(), "{name:?}");
        }
    }
}

#[test]
fn unknown_fields_rejected() {
    for (name, parts, decode) in messages() {
        assert_eq!(decode(&join(&parts)), Ok(()), "{name}");
        for extra in [
            num(15, 0),
            len(15, &[b"x"]),
            [varint(15 << 3 | 1), vec![0; 8]].concat(),
            [varint(15 << 3 | 5), vec![0; 4]].concat(),
        ] {
            for bytes in [
                [join(&parts), extra.clone()].concat(),
                [extra, join(&parts)].concat(),
            ] {
                assert_eq!(decode(&bytes), Err(WireError::UnknownField(15)), "{name}");
            }
        }
    }
}

#[test]
fn repeated_singular_fields_rejected() {
    for (name, parts, decode) in messages() {
        for (field, bytes) in &parts {
            let doubled = decode(&[join(&parts), bytes.clone()].concat());
            if let Some((.., list)) = DISTINCT
                .iter()
                .find(|(message, number, _)| *message == name && number == field)
            {
                assert_eq!(doubled, Err(WireError::DuplicateItem(list)), "{name}");
            } else if REPEATED.contains(&(name.as_str(), *field)) {
                assert_eq!(doubled, Ok(()), "{name}, field {field}");
            } else {
                assert!(
                    matches!(doubled, Err(WireError::DuplicateField(_))),
                    "{name}, field {field}: {doubled:?}"
                );
            }
        }
    }
}

#[test]
fn lists_name_each_item_once() {
    let entry = |device: u8, incarnation, seq| EntryRef {
        device: DeviceId([device; 32]),
        incarnation,
        seq,
    };
    let body = |deps, ops| EntryBody {
        deps,
        wall_time_ms: 0,
        ops,
    };
    let check = |body: EntryBody, expected: Result<(), WireError>| {
        assert_eq!(decode_body(&encode_body(&body)).map(drop), expected);
    };
    let expected = |name, distinct| match distinct {
        true => Ok(()),
        false => Err(WireError::DuplicateItem(name)),
    };

    // An entry is known by its hash. The rest of the item does not make it another entry.
    let heads = [
        (vec![(entry(1, 1, 3), 7), (entry(1, 1, 3), 7)], false),
        (vec![(entry(1, 1, 3), 7), (entry(1, 1, 5), 7)], false),
        (vec![(entry(1, 1, 3), 7), (entry(1, 2, 3), 7)], false),
        (vec![(entry(1, 1, 3), 7), (entry(2, 1, 3), 7)], false),
        (
            vec![
                (entry(1, 1, 3), 7),
                (entry(1, 1, 3), 8),
                (entry(2, 9, 4), 7),
            ],
            false,
        ),
        // After a fork, one log has several last entries.
        (vec![(entry(1, 1, 3), 7), (entry(1, 1, 3), 8)], true),
        (
            vec![
                (entry(1, 1, 5), 9),
                (entry(1, 1, 3), 7),
                (entry(1, 1, 4), 8),
            ],
            true,
        ),
        (
            vec![
                (entry(2, 1, 5), 9),
                (entry(1, 2, 5), 7),
                (entry(1, 1, 5), 8),
            ],
            true,
        ),
    ];
    for (list, distinct) in heads {
        let head = |(entry, hash)| LogHead {
            entry,
            hash: Hash32([hash; 32]),
        };
        let deps = list.into_iter().map(head).collect();
        check(body(deps, vec![]), expected("deps", distinct));
    }

    let version = |hash, op| VersionId::OtherEntry {
        hash: Hash32([hash; 32]),
        op,
    };
    let here = |op| VersionId::SameEntry { op };
    let versions = [
        (vec![version(1, 2), version(1, 2)], false),
        (vec![version(1, 2), version(2, 2), version(1, 2)], false),
        (vec![here(2), here(2)], false),
        (
            vec![
                version(1, 2),
                version(1, 1),
                version(2, 2),
                here(1),
                here(2),
            ],
            true,
        ),
    ];
    for (list, distinct) in versions {
        let node = NodeId([1; 16]);
        let before = Op::Delete { node, base: vec![] };
        let put = Op::Put {
            node,
            base: list.clone(),
            manifest: Manifest::Inline(vec![]),
            mtime: Mtime { secs: 0, nanos: 0 },
            exec: false,
        };
        let delete = Op::Delete {
            node,
            base: list.clone(),
        };
        let unpin = Op::Unpin { node, pins: list };
        for (op, name) in [(put, "base"), (delete, "base"), (unpin, "pins")] {
            let ops = vec![before.clone(), before.clone(), before.clone(), op];
            check(body(vec![], ops), expected(name, distinct));
        }
    }

    // A chunk lies in a pack once, so another length does not make it another chunk.
    let chunk = |id, len| ChunkRef {
        id: Hash32([id; 32]),
        len,
    };
    for (chunks, distinct) in [
        (vec![chunk(1, 5), chunk(1, 5)], false),
        (vec![chunk(1, 5), chunk(2, 5), chunk(1, 6)], false),
        (vec![chunk(1, 5), chunk(2, 5)], true),
    ] {
        let op = Op::PackAdded {
            storage_node: DeviceId([1; 32]),
            pack_id: Hash32([2; 32]),
            chunks,
        };
        check(body(vec![], vec![op]), expected("chunks", distinct));
    }
}

/// An operation can name only what is there already. Otherwise a version would be
/// replaced before it exists, and the edit would be lost without a conflict.
#[test]
fn versions_of_the_same_entry_come_first() {
    let node = NodeId([1; 16]);
    let ops_with = |version: VersionId| {
        [
            (
                "base",
                Op::Put {
                    node,
                    base: vec![version],
                    manifest: Manifest::Inline(vec![]),
                    mtime: Mtime { secs: 0, nanos: 0 },
                    exec: false,
                },
            ),
            (
                "base",
                Op::Delete {
                    node,
                    base: vec![version],
                },
            ),
            ("version", Op::Pin { node, version }),
            (
                "pins",
                Op::Unpin {
                    node,
                    pins: vec![version],
                },
            ),
        ]
    };
    let filler = Op::Delete { node, base: vec![] };
    let decode_at = |place: usize, op: Op| {
        let mut ops = vec![filler.clone(); 1000];
        ops[place] = op;
        let body = EntryBody {
            deps: vec![],
            wall_time_ms: 0,
            ops,
        };
        let result = decode_body(&encode_body(&body));
        result.map(|decoded| assert_eq!(decoded, body))
    };
    for place in [0, 1, 7, 999] {
        for named in [0, 1, 6, 7, 8, 998, 999] {
            for (field, op) in ops_with(VersionId::SameEntry { op: named }) {
                let expected = match usize::from(named) < place {
                    true => Ok(()),
                    false => Err(WireError::BadValue(field)),
                };
                assert_eq!(decode_at(place, op), expected, "{named} at {place}");
            }
            // The place in another entry says nothing.
            let hash = Hash32([0; 32]);
            for (_, op) in ops_with(VersionId::OtherEntry { hash, op: named }) {
                assert_eq!(decode_at(place, op), Ok(()), "{named} at {place}");
            }
        }
    }
}

/// An empty hash must not pass for an absent one, which has another meaning.
#[test]
fn version_has_a_whole_hash_or_none() {
    let decode = |version: Vec<u8>| {
        let first = len(4, &[node()]);
        let second = len(4, &[node(), len(2, &[version])]);
        decode_body(&body_with(&[first, second])).map(|body| match &body.ops[1] {
            Op::Delete { base, .. } => base.clone(),
            other => panic!("read as {other:?}"),
        })
    };
    assert_eq!(decode(vec![]), Ok(vec![VersionId::SameEntry { op: 0 }]));
    assert_eq!(decode(num(2, 0)), Ok(vec![VersionId::SameEntry { op: 0 }]));
    let hash = Hash32([0; 32]);
    assert_eq!(
        decode(len(1, &[[0u8; 32]])),
        Ok(vec![VersionId::OtherEntry { hash, op: 0 }])
    );
    for wrong in [0, 1, 31, 33] {
        let result = decode(len(1, &[vec![0u8; wrong]]));
        assert_eq!(result, Err(WireError::BadValue("entry_hash")), "{wrong}");
    }
}

#[test]
fn root_is_only_a_parent() {
    let root = len(1, &[[0u8; 16]]);
    for (kind, parts) in op_parts() {
        if parts[0].1 != node() {
            continue;
        }
        let mut parts = parts.clone();
        parts[0].1 = root.clone();
        assert_eq!(
            op_error(kind, &join(&parts)),
            WireError::BadValue("node"),
            "operation {kind}"
        );
    }
    for kind in [1, 3] {
        let mut parts = op_parts()[kind as usize - 1].1.clone();
        parts[0].1 = len(1, &[[2u8; 16]]);
        parts[1].1 = len(2, &[[0u8; 16]]);
        let bytes = body_with(&[len(kind, &[join(&parts)])]);
        let body = decode_body(&bytes).unwrap();
        assert!(matches!(
            body.ops[..],
            [Op::Create { parent, .. } | Op::Move { parent, .. }] if parent == NodeId::ROOT
        ));
        // The same bytes as in `node`.
        parts[1].1 = len(2, &[[2u8; 16]]);
        assert_eq!(
            op_error(kind, &join(&parts)),
            WireError::BadValue("parent"),
            "operation {kind}"
        );
    }
}

/// The lengths alone show that the cutting rule never makes such a list. If it was
/// accepted, one file could have two manifests.
#[test]
fn impossible_segments_are_refused() {
    let decode = |rows: &[u64], size: u64| {
        let lens: Vec<u64> = rows.iter().map(|rows| rows * 36).collect();
        decode_body(&segmented_put(&join(&segmented_parts(&lens, size)))).map(drop)
    };
    let bad = Err(WireError::BadValue("segments"));
    for (rows, expected) in [
        (&[1024, 1][..], Ok(())),
        (&[1024, 1024], Ok(())),
        (&[64, 1024], Ok(())),
        (&[64, 961], Ok(())),
        (&[64, 64, 1024, 1], Ok(())),
        (&[1024], bad),
        (&[1025], bad),
        (&[63, 1024], bad),
        (&[1024, 63, 1024], bad),
        (&[1025, 1], bad),
        (&[1024, 1025], bad),
        (&[64, 64], bad),
        (&[1023, 1], bad),
        (&[64, 960], bad),
    ] {
        let size = rows.iter().sum();
        assert_eq!(decode(rows, size), expected, "{rows:?}");
    }
    for lens in [[1024 * 36 - 1, 72], [1024 * 36, 35], [1024 * 36, 37]] {
        let manifest = join(&segmented_parts(&lens, 1025));
        assert_eq!(decode_body(&segmented_put(&manifest)).map(drop), bad);
    }

    // Every chunk has 1 to 4194304 bytes.
    let bad = Err(WireError::BadValue("size"));
    for (size, expected) in [
        (1025, Ok(())),
        (1025 * 4_194_304, Ok(())),
        (1024, bad),
        (1, bad),
        (1025 * 4_194_304 + 1, bad),
        (u64::MAX, bad),
    ] {
        assert_eq!(decode(&[1024, 1], size), expected, "{size}");
    }
}

/// These fields were in an earlier draft. Their numbers are not used again, so an old
/// entry is refused and not read as something else.
#[test]
fn removed_fields_are_unknown() {
    for lamport in [0, 1, u64::MAX] {
        let result = decode_body(&num(1, lamport));
        assert_eq!(result, Err(WireError::UnknownField(1)), "{lamport}");
    }
    let content_id = len(3, &[[0xc0; 32]]);
    let put = [join(&op_parts()[1].1), content_id].concat();
    assert_eq!(op_error(2, &put), WireError::UnknownField(3));
    for kind in 0..5 {
        let create = [join(&op_parts()[0].1), num(4, kind)].concat();
        assert_eq!(op_error(1, &create), WireError::UnknownField(4), "{kind}");
    }
}

fn head(seq: u64) -> LogHead {
    LogHead {
        entry: EntryRef {
            device: DeviceId([0xd2; 32]),
            incarnation: 1,
            seq,
        },
        hash: Hash32([0xd3; 32]),
    }
}

/// Unlike `deps`, `Settle` and `Restate` can name an entry of their own log, or one that `deps`
/// name too. Naming an entry once more is not an error, and neither is a count that is larger
/// than the number of the last entry.
#[test]
fn settle_and_restate_name_any_entry() {
    let restate = |seq, count, against| Op::Restate {
        last: head(seq),
        count,
        against,
    };
    for ops in [
        vec![Op::Settle { entry: head(1) }; 2],
        vec![Op::Settle { entry: head(7) }, restate(7, 1, vec![])],
        vec![restate(1, 1, vec![]), restate(1, 1, vec![])],
        vec![restate(7, 8, vec![head(7)])],
        vec![restate(1, 10_000, vec![head(1), head(1)])],
        vec![restate(u64::MAX, 1, vec![head(u64::MAX)])],
    ] {
        let body = EntryBody {
            deps: vec![head(7)],
            wall_time_ms: 0,
            ops,
        };
        assert_eq!(decode_body(&encode_body(&body)), Ok(body));
    }
}

/// A `Settle` names one entry. An earlier draft had a count after it.
#[test]
fn settle_has_no_count() {
    let entry = log_head(1, 0xd2, 1, 7, 0xd3);
    assert_eq!(
        op_error(10, &[entry, num(2, 1)].concat()),
        WireError::UnknownField(2)
    );
}

/// The limits are for all operations of an entry together, because each name makes others look for
/// an entry.
#[test]
fn restated_entries_are_limited_together() {
    let restate = |count: u64| len(11, &[log_head(1, 0xd2, 1, 7, 0xd3), num(2, count)]);
    let settle = || len(10, &[log_head(1, 0xd2, 1, 7, 0xd3)]);
    for counts in [
        vec![10_000],
        vec![9_999, 1],
        vec![5_000, 5_000],
        vec![10; 1000],
    ] {
        let ops: Vec<_> = counts.iter().map(|count| restate(*count)).collect();
        assert!(decode_body(&body_with(&ops)).is_ok(), "{counts:?}");
    }
    let error = WireError::OverLimit {
        what: "restated entries",
        max: 10_000,
    };
    let most = u32::MAX.into();
    for counts in [
        vec![10_001],
        vec![10_000, 1],
        vec![1, 10_000],
        vec![5_000, 5_000, 1],
        vec![most],
        vec![most, most],
        vec![1, most],
    ] {
        let mut ops: Vec<_> = counts.iter().map(|count| restate(*count)).collect();
        // Other operations between them change nothing.
        ops.insert(1, settle());
        assert_eq!(decode_body(&body_with(&ops)), Err(error), "{counts:?}");
    }
}

#[test]
fn rows_of_against_are_limited_together() {
    let restate = |rows: usize| {
        let row = log_head(3, 0xd2, 1, 8, 0xd4);
        let last = log_head(1, 0xd2, 1, 7, 0xd3);
        len(11, &[last, num(2, 1), row.repeat(rows)])
    };
    for rows in [vec![1000], vec![999, 1], vec![500, 0, 500]] {
        let ops: Vec<_> = rows.iter().map(|rows| restate(*rows)).collect();
        assert!(decode_body(&body_with(&ops)).is_ok(), "{rows:?}");
    }
    let error = WireError::OverLimit {
        what: "against",
        max: 1000,
    };
    for rows in [vec![1001], vec![1000, 1], vec![1, 1000], vec![500, 0, 501]] {
        let ops: Vec<_> = rows.iter().map(|rows| restate(*rows)).collect();
        assert_eq!(decode_body(&body_with(&ops)), Err(error), "{rows:?}");
    }
}

#[test]
fn limits_are_pinned() {
    assert_eq!(limits::ENTRY_SIZES, [4096, 16_384, 65_536, 262_144]);
    assert_eq!(limits::MAX_ENTRY_BYTES, 262_144);
    assert_eq!(limits::MAX_BODY_BYTES, 258_048);
    assert_eq!(limits::MAX_OPS_PER_ENTRY, 1000);
    assert_eq!(limits::MAX_RESTATED_PER_ENTRY, 10_000);
    assert_eq!(limits::MAX_AGAINST_PER_ENTRY, 1000);
    assert_eq!(limits::MAX_CONTROL_BYTES, 1_048_576);
    assert_eq!(limits::MAX_NAME_BYTES, 1024);
    assert_eq!(limits::MAX_INLINE_MANIFEST_ROWS, 1024);
    assert_eq!(limits::MAX_CHUNK_BYTES, 4_194_304);
    assert_eq!(limits::MAX_LINK_TARGET_BYTES, 4095);
    assert_eq!(limits::SEGMENT_ROW_BYTES, 36);
    assert_eq!(limits::MIN_SEGMENT_ROWS, 64);
    assert_eq!(limits::MAX_SEGMENT_ROWS, 1024);
}

/// An ID that ends with the given byte.
fn id_ending(last: u8) -> [u8; 16] {
    let mut id = [0xa5; 16];
    id[15] = last;
    id
}

/// The result for operation `op` with other bytes in one of its fields.
fn op_with(op: u64, field: u64, id: [u8; 16]) -> Result<EntryBody, WireError> {
    let mut parts = op_parts()[op as usize - 1].1.clone();
    parts[field as usize - 1].1 = len(field, &[id]);
    decode_body(&body_with(&[len(op, &[join(&parts)])]))
}

#[test]
fn node_kinds_are_pinned() {
    for last in 0..=255 {
        let kind = match last {
            1 => Some(NodeKind::File),
            2 => Some(NodeKind::Dir),
            3 => Some(NodeKind::Symlink),
            _ => None,
        };
        assert_eq!(NodeId(id_ending(last)).kind(), kind, "{last}");
    }
    assert_eq!(NodeId::ROOT.kind(), Some(NodeKind::Dir));
}

/// The kind is a part of the ID, so no operation of another device can change it.
#[test]
fn node_has_a_known_kind() {
    for op in [1, 2, 3, 4, 8, 9] {
        for last in 0..=255 {
            let result = op_with(op, 1, id_ending(last)).map(drop);
            let expected = match (op, last) {
                (2, 2) => Err(WireError::BadValue("node")),
                // The manifest here has two chunks.
                (2, 3) => Err(WireError::BadValue("manifest")),
                (_, 1..=3) => Ok(()),
                _ => Err(WireError::BadValue("node")),
            };
            assert_eq!(result, expected, "operation {op}, last byte {last}");
        }
    }
}

#[test]
fn parent_is_a_folder() {
    for op in [1, 3] {
        for last in 0..=255 {
            let result = op_with(op, 2, id_ending(last)).map(drop);
            let expected = match last {
                2 => Ok(()),
                _ => Err(WireError::BadValue("parent")),
            };
            assert_eq!(result, expected, "operation {op}, last byte {last}");
        }
        // One byte away from the root.
        for place in 0..15 {
            let mut id = [0; 16];
            id[place] = 1;
            let result = op_with(op, 2, id).map(drop);
            assert_eq!(result, Err(WireError::BadValue("parent")), "{place}");
        }
    }
}

/// The versions of a folder are the operations that create it.
#[test]
fn folder_has_no_content() {
    let put = |id: u8, manifest: Vec<u8>| {
        let node = len(1, &[id_ending(id)]);
        decode_body(&body_with(&[len(2, &[node, manifest])])).map(drop)
    };
    let segmented = len(5, &[join(&segmented_parts(&[1024 * 36, 36], 1025))]);
    for manifest in [
        len::<&[u8]>(4, &[]),
        len(4, &[chunk(1, 1, 1)]),
        len(4, &[chunk(1, 1, 1), chunk(1, 2, 1)]),
        segmented,
    ] {
        assert_eq!(put(1, manifest.clone()), Ok(()));
        assert_eq!(put(2, manifest), Err(WireError::BadValue("node")));
    }
}

#[test]
fn link_has_one_short_chunk() {
    let put = |id: u8, manifest: Vec<u8>| {
        let node = len(1, &[id_ending(id)]);
        decode_body(&body_with(&[len(2, &[node, manifest])])).map(drop)
    };
    for size in [1, 2, 4094, 4095] {
        assert_eq!(put(3, len(4, &[chunk(1, 1, size)])), Ok(()), "{size}");
    }
    let segmented = len(5, &[join(&segmented_parts(&[1024 * 36, 36], 1025))]);
    for manifest in [
        len::<&[u8]>(4, &[]),
        len(4, &[chunk(1, 1, 4096)]),
        len(4, &[chunk(1, 1, 4_194_304)]),
        len(4, &[chunk(1, 1, 1), chunk(1, 2, 1)]),
        segmented,
    ] {
        assert_eq!(put(1, manifest.clone()), Ok(()), "{manifest:x?}");
        let result = put(3, manifest.clone());
        let expected = Err(WireError::BadValue("manifest"));
        assert_eq!(result, expected, "{manifest:x?}");
    }
}

#[test]
fn ids_are_ordered_by_field() {
    fn assert_ascending<T: Ord + std::fmt::Debug>(ids: &[T]) {
        for pair in ids.windows(2) {
            assert!(pair[0] < pair[1], "{pair:?}");
        }
    }
    // In each list a later field would sort the neighbors the other way round.
    let entry = |device: u8, incarnation, seq| EntryRef {
        device: DeviceId([device; 32]),
        incarnation,
        seq,
    };
    assert_ascending(&[
        entry(1, 2, 2),
        entry(2, 1, 2),
        entry(2, 2, 1),
        entry(2, 2, 2),
        // Numbers of different lengths are compared as numbers.
        entry(2, 256, 1),
        entry(2, 1 << 63, 1),
    ]);
    let epoch = |number, hash: u8| EpochId {
        number,
        hash: Hash32([hash; 32]),
    };
    assert_ascending(&[epoch(1, 2), epoch(2, 1), epoch(2, 2)]);
}

#[test]
fn missing_fields_rejected() {
    for (name, parts, decode) in messages() {
        for (field, _) in &parts {
            let rest: Parts = parts.iter().filter(|(f, _)| f != field).cloned().collect();
            let result = decode(&join(&rest));
            let key = (name.as_str(), *field);
            // Without its hash, the version would be in this entry, and there is
            // nothing before the operation: `versions_of_the_same_entry_come_first`.
            if key == ("put.base", 1) {
                assert_eq!(result, Err(WireError::BadValue("base")));
            } else if (REPEATED.contains(&key) && !NOT_EMPTY.contains(&key))
                || OPTIONAL.contains(&key)
            {
                assert_eq!(result, Ok(()), "{name}, field {field}");
            } else {
                assert!(
                    matches!(result, Err(WireError::MissingField(_))),
                    "{name}, field {field}: {result:?}"
                );
            }
        }
    }
}

#[test]
fn field_order_is_free_inside_header_and_body() {
    for (name, mut parts, decode) in messages() {
        parts.reverse();
        assert_eq!(decode(&join(&parts)), Ok(()), "{name}");
    }
}

/// The varint at the start of `bytes`, and what follows it.
fn split_varint(bytes: &[u8]) -> (&[u8], &[u8]) {
    let last = bytes.iter().position(|byte| *byte < 0x80).unwrap();
    bytes.split_at(last + 1)
}

/// All longer ways to write a varint. It has no more than 10 bytes.
fn longer(varint: &[u8]) -> Vec<Vec<u8>> {
    let (last, first) = varint.split_last().unwrap();
    (varint.len() + 1..=10)
        .map(|len| {
            let mut bytes = [first, &[last | 0x80]].concat();
            bytes.resize(len - 1, 0x80);
            bytes.push(0);
            bytes
        })
        .collect()
}

#[test]
fn numbers_keys_and_lengths_are_as_short_as_possible() {
    let error = Err(WireError::NotCanonical);
    for (name, parts, decode) in messages() {
        let mut parts = parts.clone();
        for (message, field) in OPTIONAL {
            if message == name {
                let place = parts.iter().position(|part| part.0 == field).unwrap();
                parts[place].1 = num(field, 0);
            }
        }
        assert_eq!(decode(&join(&parts)), Ok(()), "{name} with zeros");

        for (place, (field, bytes)) in parts.iter().enumerate() {
            let with = |start: &[u8], rest: &[u8]| {
                let mut parts = parts.clone();
                parts[place].1 = [start, rest].concat();
                decode(&join(&parts))
            };
            let (key, rest) = split_varint(bytes);
            for key in longer(key) {
                assert_eq!(with(&key, rest), error, "{name}, key of {field}: {key:x?}");
            }
            // A value of eight bytes has no other form.
            if key[0] & 7 == 1 {
                continue;
            }
            let (number, rest) = split_varint(rest);
            for number in longer(number) {
                let result = with(&[key, &number].concat(), rest);
                assert_eq!(result, error, "{name}, field {field}: {number:x?}");
            }
        }
    }
}

#[test]
fn wrong_lengths_and_types_rejected() {
    // Every field that holds bytes of a fixed length, by message.
    let lengths = [
        ("header", 2, 16),
        ("header", 4, 32),
        ("header.entry", 1, 32),
        ("header.epoch", 2, 32),
        ("body.deps", 2, 32),
        ("body.deps.entry", 1, 32),
        ("put.base", 1, 32),
        ("put.inline.chunk", 1, 32),
        ("operation 1", 1, 16),
        ("operation 1", 2, 16),
        ("operation 2", 1, 16),
        ("operation 3", 1, 16),
        ("operation 3", 2, 16),
        ("operation 4", 1, 16),
        ("operation 5", 1, 32),
        ("operation 5", 2, 32),
        ("operation 6", 1, 32),
        ("operation 6", 2, 32),
        ("operation 7", 1, 32),
        ("operation 8", 1, 16),
        ("operation 9", 1, 16),
        ("settle.entry", 2, 32),
        ("settle.entry.entry", 1, 32),
        ("restate.last", 2, 32),
        ("restate.last.entry", 1, 32),
        ("restate.against", 2, 32),
        ("restate.against.entry", 1, 32),
    ];
    for (name, parts, decode) in messages() {
        let replaced = |field: u64, bytes: Vec<u8>| {
            let mut parts = parts.clone();
            for part in &mut parts {
                if part.0 == field {
                    part.1 = bytes.clone();
                }
            }
            decode(&join(&parts))
        };
        for (_, field, size) in lengths.iter().filter(|(message, ..)| *message == name) {
            for wrong in [0, size - (*size).min(1), size + 1, size * 2 + 1] {
                if wrong != *size {
                    let result = replaced(*field, len(*field, &[vec![1u8; wrong]]));
                    assert!(
                        matches!(result, Err(WireError::BadValue(_) | WireError::Malformed)),
                        "{name}, field {field}, {wrong} bytes: {result:?}"
                    );
                }
            }
        }
        for (field, bytes) in &parts {
            // The value of each other type.
            let wrong_types = [
                (0, num(*field, 1)),
                (1, fixed(*field, 1)),
                (2, len(*field, &[b"\x01"])),
                (5, [varint(field << 3 | 5), vec![1, 0, 0, 0]].concat()),
            ];
            for (_, wrong) in wrong_types.iter().filter(|(kind, _)| *kind != bytes[0] & 7) {
                let result = replaced(*field, wrong.clone());
                assert!(
                    matches!(result, Err(WireError::BadValue(_))),
                    "{name}, field {field}: {result:?}"
                );
            }
        }
    }
}

#[test]
fn numbers_out_of_range_rejected() {
    let allowed: [(&str, u64, &[u64], &[u64]); 13] = [
        ("header", 1, &[1, 65535], &[65536, 1 << 32 | 1, u64::MAX]),
        ("header.entry", 3, &[1, u64::MAX], &[]),
        ("header.epoch", 1, &[1, u32::MAX as u64], &[1 << 32]),
        ("body.deps.entry", 3, &[1, u64::MAX], &[]),
        ("body", 3, &[0, i64::MIN as u64], &[]),
        ("put.base", 2, &[0, 999], &[1000, 65536]),
        (
            "put.inline.chunk",
            2,
            &[1, 4194304],
            &[4194305, 1 << 32 | 1],
        ),
        (
            "operation 2",
            7,
            &[0, 999_999_999],
            &[1_000_000_000, 1 << 32],
        ),
        ("operation 2", 8, &[0, 1], &[2]),
        (
            "operation 11",
            2,
            &[1, 10_000],
            &[1 << 32, 1 << 32 | 1, u64::MAX],
        ),
        ("settle.entry.entry", 3, &[1, u64::MAX], &[]),
        ("restate.last.entry", 3, &[1, u64::MAX], &[]),
        ("restate.against.entry", 3, &[1, u64::MAX], &[]),
    ];
    // Zero means the same as an absent field.
    let required = [
        ("header", 1),
        ("header.entry", 3),
        ("header.epoch", 1),
        ("body.deps.entry", 3),
        ("put.inline.chunk", 2),
        ("put.segmented", 2),
        ("settle.entry.entry", 3),
        ("operation 11", 2),
        ("restate.last.entry", 3),
        ("restate.against.entry", 3),
    ];
    let mut checked = 0;
    for (name, parts, decode) in messages() {
        let with = |field: u64, value: u64| {
            let mut parts = parts.clone();
            for part in &mut parts {
                if part.0 == field {
                    part.1 = num(field, value);
                }
            }
            decode(&join(&parts))
        };
        for (_, field, good, bad) in allowed.iter().filter(|(message, ..)| *message == name) {
            checked += 1;
            for value in *good {
                assert_eq!(with(*field, *value), Ok(()), "{name}, {field} = {value}");
            }
            for value in *bad {
                let result = with(*field, *value);
                assert!(
                    matches!(result, Err(WireError::BadValue(_))),
                    "{name}, {field} = {value}: {result:?}"
                );
            }
        }
        for (_, field) in required.iter().filter(|(message, _)| *message == name) {
            let result = with(*field, 0);
            assert!(
                matches!(result, Err(WireError::MissingField(_))),
                "{name}, {field} = 0: {result:?}"
            );
        }
    }
    assert_eq!(checked, allowed.len());
}

#[test]
fn incarnation_is_any_number_except_zero() {
    let decode = |incarnation| {
        let mut parts = header_parts();
        parts[2].1 = entry_ref(3, 1, incarnation, 1);
        decode_header(&join(&parts)).map(|header| header.entry.incarnation)
    };
    for incarnation in [1, 1 << 32, INCARNATION, u64::MAX] {
        assert_eq!(decode(incarnation), Ok(incarnation));
    }
    assert_eq!(decode(0), Err(WireError::MissingField("incarnation")));
}

#[test]
fn malformed_protobuf_rejected() {
    for bytes in [
        &[0x08][..],         // no value
        &[0x08, 0x80],       // unfinished number
        &[0x80],             // unfinished tag
        &[0x00, 0x00],       // field number 0
        &[0x0b],             // group start
        &[0x0c],             // group end
        &[0x0e],             // wire type 6
        &[0x22, 0x05, 0x00], // too few bytes
        &[
            0x22, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ], // length 2^64 - 1
        &[
            0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02,
        ], // above 64 bits
        &[
            0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ],
        &[0x88, 0x80, 0x80, 0x80, 0x10, 0x00], // field number above 29 bits
        &[0x79, 0, 0, 0, 0, 0, 0, 0],          // unfinished 64-bit value
        &[0x7d, 0x00],                         // unfinished 32-bit value
    ] {
        assert_eq!(decode_body(bytes), Err(WireError::Malformed), "{bytes:x?}");
    }
}

/// The length comes first, so junk of a wrong length costs nothing, and an entry of a
/// wrong length is not blamed on anyone.
#[test]
fn entry_has_a_standard_size() {
    let header_bytes = join(&header_parts());
    for size in limits::ENTRY_SIZES {
        let raw = raw_of_size(header_bytes.clone(), size);
        let bytes = encode_raw(&raw);
        assert_eq!(bytes.len(), size);
        assert_eq!(decode_raw(&bytes), Ok((raw, header())));
        for other in [size - 1, size + 1] {
            let raw = raw_of_size(header_bytes.clone(), other);
            let bytes = encode_raw(&raw);
            assert_eq!(bytes.len(), other);
            assert_eq!(decode_raw(&bytes), Err(WireError::EntrySize), "{other}");
        }
        let longer = [&bytes[..], &[0]].concat();
        assert_eq!(decode_raw(&longer), Err(WireError::EntrySize));
        // Nothing else is looked at before the length.
        assert_eq!(decode_raw(&vec![0; size]), Err(WireError::Malformed));
        assert_eq!(decode_raw(&vec![0; size + 1]), Err(WireError::EntrySize));
    }
    let entry = entry_with(&header_bytes);
    for end in 0..entry.len() {
        let result = decode_raw(&entry[..end]);
        assert_eq!(result, Err(WireError::EntrySize), "cut at {end}");
    }
}

#[test]
fn entry_has_one_encoding() {
    let header = join(&header_parts());
    let ciphertext = raw_with(header.clone()).ciphertext;
    let parts = [
        len(1, &[&header]),
        len(2, &[[7u8; 24]]),
        len(3, &[&ciphertext]),
        len(4, &[[0x44; 64]]),
        len(5, &[[0x55; 3309]]),
    ];
    let entry = parts.concat();
    assert_eq!(entry, entry_with(&header));
    assert!(decode_raw(&entry).is_ok());

    // The ciphertext makes up for the bytes that the change adds or takes away, so the
    // length of the entry is never the reason.
    let filled = |mut parts: Vec<Vec<u8>>, place: usize| {
        parts[place].clear();
        let rest = parts.concat().len();
        // Two ML-DSA signatures do not fit in the smallest size.
        let size = if rest < 4000 { SMALLEST } else { 4 * SMALLEST };
        parts[place] = len(3, &[vec![0xc7; ciphertext_len(rest, size)]]);
        let entry = parts.concat();
        assert_eq!(entry.len(), size);
        decode_raw(&entry)
    };
    let with = |index: usize, part: &[u8]| {
        let mut parts = parts.to_vec();
        parts[index] = part.to_vec();
        filled(parts, 2)
    };
    for index in 0..4 {
        let mut swapped = parts.to_vec();
        swapped.swap(index, index + 1);
        let result = decode_raw(&swapped.concat());
        assert_eq!(result, Err(WireError::NotCanonical), "{index}");
    }
    for (index, part) in [
        (0, [&[0x8a, 0x00][..], &parts[0][1..]].concat()),
        (3, [&[0x22, 0xc0, 0x00][..], &[0x44; 64]].concat()),
        (4, [&[0xaa, 0x00, 0xed, 0x19][..], &[0x55; 3309]].concat()),
    ] {
        assert_eq!(with(index, &part), Err(WireError::NotCanonical));
    }
    // One byte more in the key or in the length, one byte less in the ciphertext.
    let count = ciphertext.len() - 1;
    let long_key = [&[0x9a, 0x00][..], &varint(count as u64)].concat();
    let mut long_length = [&[0x1a][..], &varint(count as u64), &[0x00]].concat();
    long_length[2] |= 0x80;
    for start in [long_key, long_length] {
        let mut parts = parts.to_vec();
        parts[2] = [&start, &ciphertext[1..]].concat();
        let entry = parts.concat();
        assert_eq!(entry.len(), SMALLEST);
        assert_eq!(decode_raw(&entry), Err(WireError::NotCanonical));
    }

    for (index, number, name, size) in [
        (1, 2, "nonce", 24),
        (3, 4, "ed25519", 64),
        (4, 5, "mldsa65", 3309),
    ] {
        for wrong in [0, 1, size - 1, size + 1] {
            let result = with(index, &len(number, &[vec![1; wrong]]));
            assert_eq!(result, Err(WireError::BadValue(name)), "{wrong}");
        }
        // All zeros are read. They are just not a valid signature.
        assert!(with(index, &len(number, &[vec![0; size]])).is_ok());
    }
    for index in [0, 1, 3, 4] {
        assert!(matches!(with(index, b""), Err(WireError::MissingField(_))));
        let doubled = [&parts[..], &parts[index..=index]].concat();
        let result = filled(doubled, 2);
        assert!(matches!(result, Err(WireError::DuplicateField(_))));
    }
    let doubled = [&parts[..], &[len(3, &[b"ciphertext"])]].concat();
    let error = Err(WireError::DuplicateField("ciphertext"));
    assert_eq!(filled(doubled, 2), error);
    // Without a ciphertext, the other fields do not add up to a standard size.
    for empty in [vec![], len(3, &[b""])] {
        let mut parts = parts.to_vec();
        parts[2] = empty;
        let result = decode_raw(&parts.concat());
        assert_eq!(result, Err(WireError::EntrySize));
    }

    let extended = [&parts[..], &[num(6, 1)]].concat();
    assert_eq!(filled(extended, 2), Err(WireError::UnknownField(6)));
}

fn any_entry_ref() -> impl Strategy<Value = EntryRef> {
    // Small values make lists that differ in a single field common.
    let device = prop_oneof![any::<[u8; 32]>(), (0..3u8).prop_map(|byte| [byte; 32])];
    let incarnation = prop_oneof![1..=u64::MAX, 1..4u64];
    let seq = prop_oneof![1..=u64::MAX, 1..4u64];
    (device, incarnation, seq).prop_map(|(device, incarnation, seq)| EntryRef {
        device: DeviceId(device),
        incarnation,
        seq,
    })
}

/// Drops the elements that the format forbids to repeat.
fn distinct<T, K: Ord>(mut list: Vec<T>, key: impl Fn(&T) -> K) -> Vec<T> {
    let mut seen = BTreeSet::new();
    list.retain(|item| seen.insert(key(item)));
    list
}

fn any_head() -> impl Strategy<Value = LogHead> {
    // A few hashes repeat, and several entries of one log are common.
    let hash = prop_oneof![any::<[u8; 32]>(), (0..9u8).prop_map(|byte| [byte; 32])];
    (any_entry_ref(), hash).prop_map(|(entry, hash)| LogHead {
        entry,
        hash: Hash32(hash),
    })
}

fn any_deps() -> impl Strategy<Value = Vec<LogHead>> {
    vec(any_head(), 0..8).prop_map(|list| distinct(list, |head| head.hash))
}

fn any_versions(min: usize) -> impl Strategy<Value = Vec<VersionId>> {
    vec(any_version(), min..5).prop_map(|list| distinct(list, |version| *version))
}

/// A version of the same entry may turn out to be too late for its operation. See
/// [`any_body`].
fn any_version() -> impl Strategy<Value = VersionId> {
    let op = || prop_oneof![0..MAX_OPS_PER_ENTRY as u16, 0..3u16];
    let hash = prop_oneof![any::<[u8; 32]>(), (0..3u8).prop_map(|byte| [byte; 32])];
    prop_oneof![
        (hash, op()).prop_map(|(hash, op)| VersionId::OtherEntry {
            hash: Hash32(hash),
            op,
        }),
        (0..4u16).prop_map(|op| VersionId::SameEntry { op }),
    ]
}

fn any_chunk() -> impl Strategy<Value = ChunkRef> {
    (any::<[u8; 32]>(), 1..=limits::MAX_CHUNK_BYTES).prop_map(|(id, len)| ChunkRef {
        id: Hash32(id),
        len,
    })
}

fn any_name() -> impl Strategy<Value = String> {
    "[^/\0]{1,60}".prop_filter("reserved name", |name| name != "." && name != "..")
}

fn any_manifest() -> impl Strategy<Value = Manifest> {
    prop_oneof![
        vec(any_chunk(), 0..20).prop_map(Manifest::Inline),
        any_segments(),
    ]
}

fn any_segments() -> impl Strategy<Value = Manifest> {
    let row = limits::SEGMENT_ROW_BYTES as u32;
    let most = limits::MAX_SEGMENT_ROWS as u32;
    // The first segment is full, so there are always more rows than fit inline.
    let middle = vec(limits::MIN_SEGMENT_ROWS as u32..=most, 0..10);
    (any::<[u8; 32]>(), middle, 1..=most, any::<u64>()).prop_map(move |(id, middle, last, size)| {
        let counts = [vec![most], middle, vec![last]].concat();
        let rows: u64 = counts.iter().copied().map(u64::from).sum();
        let segments = counts.iter().map(|count| ChunkRef {
            id: Hash32(id),
            len: count * row,
        });
        Manifest::Segmented {
            segments: segments.collect(),
            size: rows + size % (rows * u64::from(limits::MAX_CHUNK_BYTES - 1) + 1),
        }
    })
}

fn any_mtime() -> impl Strategy<Value = Mtime> {
    (any::<i64>(), 0..1_000_000_000u32).prop_map(|(secs, nanos)| Mtime { secs, nanos })
}

fn any_op() -> impl Strategy<Value = Op> {
    let id = |first, kinds: std::ops::RangeInclusive<u8>| {
        (any::<[u8; 16]>(), kinds).prop_map(move |(mut id, kind)| {
            // Keeps `node` apart from the root and from every parent.
            id[0] = id[0] & 0xfe | first;
            id[15] = kind;
            NodeId(id)
        })
    };
    let node = || id(1, 1..=3);
    let parent = || prop_oneof![id(0, 2..=2), Just(NodeId::ROOT)];
    let target = (any_chunk(), 1..=limits::MAX_LINK_TARGET_BYTES)
        .prop_map(|(chunk, len)| Manifest::Inline(vec![ChunkRef { len, ..chunk }]));
    let content = prop_oneof![
        3 => (id(1, 1..=1), any_manifest()),
        1 => (id(1, 3..=3), target),
    ];
    let hash = || any::<[u8; 32]>().prop_map(Hash32);
    let device = || any::<[u8; 32]>().prop_map(DeviceId);
    let chunks = vec(any_chunk(), 0..20).prop_map(|list| distinct(list, |chunk| chunk.id));
    prop_oneof![
        (node(), parent(), any_name()).prop_map(|(node, parent, name)| Op::Create {
            node,
            parent,
            name
        }),
        (content, any_versions(0), any_mtime(), any::<bool>()).prop_map(
            |((node, manifest), base, mtime, exec)| Op::Put {
                node,
                base,
                manifest,
                mtime,
                exec
            }
        ),
        (node(), parent(), any_name()).prop_map(|(node, parent, name)| Op::Move {
            node,
            parent,
            name
        }),
        (node(), any_versions(0)).prop_map(|(node, base)| Op::Delete { node, base }),
        (device(), hash(), chunks).prop_map(|(storage_node, pack_id, chunks)| {
            Op::PackAdded {
                storage_node,
                pack_id,
                chunks,
            }
        }),
        (device(), hash()).prop_map(|(storage_node, pack_id)| Op::PackRetired {
            storage_node,
            pack_id
        }),
        hash().prop_map(|group| Op::Ack { group }),
        (node(), any_version()).prop_map(|(node, version)| Op::Pin { node, version }),
        (node(), any_versions(1)).prop_map(|(node, pins)| Op::Unpin { node, pins }),
        any_head().prop_map(|entry| Op::Settle { entry }),
        (any_head(), 1..=600u32, vec(any_head(), 0..4)).prop_map(|(last, count, against)| {
            Op::Restate {
                last,
                count,
                against,
            }
        }),
    ]
}

/// Whether the operation at `place` names only earlier operations of its entry.
fn names_earlier(op: &Op, place: usize) -> bool {
    let versions = match op {
        Op::Put { base, .. } | Op::Delete { base, .. } => &base[..],
        Op::Pin { version, .. } => std::slice::from_ref(version),
        Op::Unpin { pins, .. } => pins,
        _ => &[],
    };
    versions.iter().all(|version| match version {
        VersionId::SameEntry { op } => usize::from(*op) < place,
        VersionId::OtherEntry { .. } => true,
    })
}

fn any_body() -> impl Strategy<Value = EntryBody> {
    (any_deps(), any::<i64>(), vec(any_op(), 0..16)).prop_map(|(deps, wall_time_ms, list)| {
        let mut ops = vec![];
        for op in list {
            if names_earlier(&op, ops.len()) {
                ops.push(op);
            }
        }
        EntryBody {
            deps,
            wall_time_ms,
            ops,
        }
    })
}

fn any_header() -> impl Strategy<Value = EntryHeader> {
    (
        1..=u16::MAX,
        any::<[u8; 16]>(),
        any_entry_ref(),
        any::<[u8; 32]>(),
        1..=u32::MAX,
        any::<[u8; 32]>(),
    )
        .prop_map(
            |(suite, folder, entry, prev_hash, number, hash)| EntryHeader {
                suite,
                folder: FolderId(folder),
                entry,
                prev_hash: Hash32(prev_hash),
                epoch: EpochId {
                    number,
                    hash: Hash32(hash),
                },
            },
        )
}

proptest! {
    #[test]
    fn body_round_trip(body in any_body()) {
        prop_assert_eq!(decode_body(&encode_body(&body)), Ok(body));
    }

    #[test]
    fn raw_round_trip(
        header in any_header(),
        nonce in any::<[u8; 24]>(),
        size in prop::sample::select(&limits::ENTRY_SIZES[..3]),
        fill in any::<u8>(),
    ) {
        let mut raw = raw_of_size(encode_header(&header), size);
        raw.nonce = nonce;
        raw.ciphertext.fill(fill);
        let bytes = encode_raw(&raw);
        let unsigned = [encode_unsigned(&raw), signatures()].concat();
        prop_assert_eq!(&unsigned, &bytes);
        prop_assert_eq!(decode_raw(&bytes), Ok((raw, header)));
    }

    #[test]
    fn random_bytes_do_not_panic(bytes in vec(any::<u8>(), 0..200)) {
        let _ = decode_raw(&bytes);
        let _ = decode_body(&bytes);
        let _ = decode_header(&bytes);
    }

    #[test]
    fn damaged_body_stays_consistent(
        body in any_body(),
        changes in vec((any::<prop::sample::Index>(), any::<u8>()), 1..4),
    ) {
        let mut bytes = encode_body(&body);
        prop_assume!(!bytes.is_empty());
        for (at, value) in changes {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        if let Ok(accepted) = decode_body(&bytes) {
            let mut ops = accepted.ops.iter().enumerate();
            prop_assert!(ops.all(|(place, op)| names_earlier(op, place)));
            prop_assert_eq!(decode_body(&encode_body(&accepted)), Ok(accepted));
        }
    }

    #[test]
    fn accepted_entry_encodes_to_the_same_bytes(
        header in any_header(),
        at in any::<prop::sample::Index>(),
        value in any::<u8>(),
    ) {
        let mut bytes = entry_with(&encode_header(&header));
        let at = at.index(bytes.len());
        bytes[at] = value;
        if let Ok((raw, _)) = decode_raw(&bytes) {
            prop_assert_eq!(encode_raw(&raw), bytes);
        }
    }
}
