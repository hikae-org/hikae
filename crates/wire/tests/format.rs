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
        &[len(1, &[[device; 32]]), num(2, incarnation), num(3, seq)],
    )
}

/// Parts of a message by field number, so that tests can damage one of them.
type Parts = Vec<(u64, Vec<u8>)>;

fn join(parts: &Parts) -> Vec<u8> {
    parts.iter().flat_map(|(_, bytes)| bytes).copied().collect()
}

fn header_parts() -> Parts {
    vec![
        (1, num(1, 1)),
        (2, len(2, &[[0xf0; 16]])),
        (3, entry_ref(3, 0xd0, 2, 7)),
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
            incarnation: 2,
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
    len(field, &[entry_ref(1, 0xb0, 1, 9), num(2, op)])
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
        (1, vec![(1, node()), parent(), name(), (4, num(4, 3))]),
        (
            2,
            vec![
                (1, node()),
                (2, version(2, 5)),
                (3, len(3, &[[0xc0; 32]])),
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
        (7, vec![(1, entry_ref(1, 0xd1, 6, 12))]),
        (8, vec![(1, node()), (2, version(2, 1))]),
    ]
}

fn ops() -> Vec<Op> {
    let node = NodeId([1; 16]);
    let parent = NodeId([2; 16]);
    let version = |op| VersionId {
        entry: EntryRef {
            device: DeviceId([0xb0; 32]),
            incarnation: 1,
            seq: 9,
        },
        op,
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
            kind: NodeKind::Symlink,
        },
        Op::Put {
            node,
            base: vec![version(5)],
            content_id: Hash32([0xc0; 32]),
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
            heads: vec![EntryRef {
                device: DeviceId([0xd1; 32]),
                incarnation: 6,
                seq: 12,
            }],
        },
        Op::Pin {
            node,
            version: version(1),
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

fn entry_with(header: &[u8]) -> Vec<u8> {
    [
        len(1, &[header]),
        len(2, &[[7u8; 24]]),
        len(3, &[b"ciphertext"]),
    ]
    .concat()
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
    let mut all: Vec<Message> = vec![
        (
            "header".into(),
            header_parts(),
            Box::new(|bytes| decode_raw(&entry_with(bytes)).map(drop)),
        ),
        (
            "header.entry".into(),
            vec![(1, len(1, &[[1u8; 32]])), (2, num(2, 1)), (3, num(3, 1))],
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
                (1, num(1, 1)),
                (2, entry_ref(2, 1, 1, 1)),
                (3, num(3, 1)),
                (4, len(4, &[len(6, &[join(&op_parts()[5].1)])])),
            ],
            Box::new(|bytes| decode_body(bytes).map(drop)),
        ),
        (
            "put.base".into(),
            vec![(1, entry_ref(1, 1, 1, 1)), (2, num(2, 1))],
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

/// Repeated fields as (message, field number).
const REPEATED: [(&str, u64); 7] = [
    ("body", 2),
    ("body", 4),
    ("put.inline", 1),
    ("operation 2", 2),
    ("operation 4", 2),
    ("operation 5", 3),
    ("operation 7", 1),
];

/// Repeated fields whose elements must differ, with the name in the error.
const DISTINCT: [(&str, u64, &str); 4] = [
    ("body", 2, "deps"),
    ("operation 2", 2, "base"),
    ("operation 4", 2, "base"),
    ("operation 7", 1, "heads"),
];

/// Fields that may be absent although they are not repeated.
const OPTIONAL: [(&str, u64); 8] = [
    ("header.entry", 2),
    ("header.epoch", 1),
    ("body", 1),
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
        num(1, 300),
        entry_ref(2, 0xd2, 1, 4),
        num(3, (-5i64) as u64),
        body_with(&encoded_ops),
    ]
    .concat();
    let body = EntryBody {
        lamport: 300,
        deps: vec![EntryRef {
            device: DeviceId([0xd2; 32]),
            incarnation: 1,
            seq: 4,
        }],
        wall_time_ms: -5,
        ops: ops(),
    };
    assert_eq!(decode_body(&bytes), Ok(body.clone()));
    assert_eq!(encode_body(&body), bytes);

    let empty = EntryBody {
        lamport: 0,
        deps: vec![],
        wall_time_ms: 0,
        ops: vec![],
    };
    assert_eq!(encode_body(&empty), b"");
    assert_eq!(decode_body(b""), Ok(empty));

    assert_eq!(encode_header(&header()), join(&header_parts()));
    let raw = RawEntry {
        header_bytes: join(&header_parts()),
        nonce: [7; 24],
        ciphertext: b"ciphertext".to_vec(),
    };
    let bytes = entry_with(&raw.header_bytes);
    assert_eq!(encode_raw(&raw), bytes);
    assert_eq!(decode_raw(&bytes), Ok((raw, header())));
}

#[test]
fn unknown_op_is_error() {
    let known = len(1, &[join(&op_parts()[0].1)]);
    for unknown in [
        len(999, &[b""]),
        len(9, &[b"abc"]),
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
    let segmented = len(5, &[chunk(1, 1, 1)]);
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
fn lists_name_each_log_and_version_once() {
    let entry = |device: u8, incarnation, seq| EntryRef {
        device: DeviceId([device; 32]),
        incarnation,
        seq,
    };
    let version = |device, incarnation, seq, op| VersionId {
        entry: entry(device, incarnation, seq),
        op,
    };
    let body = |deps, ops| EntryBody {
        lamport: 1,
        deps,
        wall_time_ms: 0,
        ops,
    };
    let check = |body: EntryBody, expected: Result<(), WireError>| {
        assert_eq!(decode_body(&encode_body(&body)).map(drop), expected);
    };

    // One log is a device with an incarnation, whatever the number of the entry.
    let logs = [
        (vec![entry(1, 0, 5), entry(1, 0, 3)], false),
        (vec![entry(1, 0, 3), entry(1, 0, 3)], false),
        (vec![entry(1, 0, 5), entry(2, 0, 5), entry(1, 0, 6)], false),
        (vec![entry(2, 0, 5), entry(1, 1, 5), entry(1, 0, 5)], true),
    ];
    for (list, distinct) in logs {
        let expected = |name| match distinct {
            true => Ok(()),
            false => Err(WireError::DuplicateItem(name)),
        };
        check(body(list.clone(), vec![]), expected("deps"));
        check(
            body(vec![], vec![Op::Ack { heads: list }]),
            expected("heads"),
        );
    }

    let versions = [
        (vec![version(1, 0, 5, 2), version(1, 0, 5, 2)], false),
        (
            vec![
                version(1, 0, 5, 2),
                version(2, 0, 5, 2),
                version(1, 0, 5, 2),
            ],
            false,
        ),
        (
            vec![
                version(1, 0, 5, 2),
                version(1, 0, 5, 1),
                version(1, 0, 4, 2),
                version(1, 1, 5, 2),
                version(2, 0, 5, 2),
            ],
            true,
        ),
    ];
    for (base, distinct) in versions {
        let expected = match distinct {
            true => Ok(()),
            false => Err(WireError::DuplicateItem("base")),
        };
        let node = NodeId([1; 16]);
        let delete = Op::Delete {
            node,
            base: base.clone(),
        };
        let put = Op::Put {
            node,
            base,
            content_id: Hash32([2; 32]),
            manifest: Manifest::Inline(vec![]),
            mtime: Mtime { secs: 0, nanos: 0 },
            exec: false,
        };
        check(body(vec![], vec![delete]), expected);
        check(body(vec![], vec![put]), expected);
    }
}

#[test]
fn limits_are_pinned() {
    assert_eq!(limits::MAX_ENTRY_BYTES, 262_144);
    assert_eq!(limits::MAX_BODY_BYTES, 261_120);
    assert_eq!(limits::MAX_OPS_PER_ENTRY, 1000);
    assert_eq!(limits::MAX_CONTROL_BYTES, 1_048_576);
    assert_eq!(limits::MAX_NAME_BYTES, 1024);
    assert_eq!(limits::MAX_INLINE_MANIFEST_ROWS, 1024);
    assert_eq!(limits::MAX_CHUNK_BYTES, 4_194_304);
}

#[test]
fn node_kinds_are_pinned() {
    for (kind, number) in [
        (NodeKind::File, 1),
        (NodeKind::Dir, 2),
        (NodeKind::Symlink, 3),
    ] {
        let mut parts = op_parts()[0].1.clone();
        parts[3].1 = num(4, number);
        let bytes = body_with(&[len(1, &[join(&parts)])]);
        let body = decode_body(&bytes).unwrap();
        assert!(
            matches!(body.ops[..], [Op::Create { kind: decoded, .. }] if decoded == kind),
            "{number} was read as {body:?}"
        );
        assert_eq!(encode_body(&body), bytes);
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
    ]);
    let version = |seq, op| VersionId {
        entry: entry(1, 1, seq),
        op,
    };
    assert_ascending(&[version(1, 2), version(2, 1), version(2, 2)]);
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
            if REPEATED.contains(&key) || OPTIONAL.contains(&key) {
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

#[test]
fn wrong_lengths_and_types_rejected() {
    // Every field that holds bytes of a fixed length, by message.
    let fixed = [
        ("header", 2, 16),
        ("header", 4, 32),
        ("header.entry", 1, 32),
        ("header.epoch", 2, 32),
        ("put.base", 1, 0),
        ("put.inline.chunk", 1, 32),
        ("operation 1", 1, 16),
        ("operation 1", 2, 16),
        ("operation 2", 1, 16),
        ("operation 2", 3, 32),
        ("operation 3", 1, 16),
        ("operation 3", 2, 16),
        ("operation 4", 1, 16),
        ("operation 5", 1, 32),
        ("operation 5", 2, 32),
        ("operation 6", 1, 32),
        ("operation 6", 2, 32),
        ("operation 8", 1, 16),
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
        for (_, field, size) in fixed.iter().filter(|(message, ..)| *message == name) {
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
            // A number where bytes belong, and bytes where a number belongs.
            let swapped = if bytes[0] & 7 == 0 {
                len(*field, &[b"\x01"])
            } else {
                num(*field, 1)
            };
            let result = replaced(*field, swapped);
            assert!(
                matches!(result, Err(WireError::BadValue(_))),
                "{name}, field {field}: {result:?}"
            );
        }
    }
}

#[test]
fn numbers_out_of_range_rejected() {
    let allowed: [(&str, u64, &[u64], &[u64]); 11] = [
        ("header", 1, &[1, 65535], &[65536, 1 << 32 | 1, u64::MAX]),
        ("header.entry", 2, &[0, u32::MAX as u64], &[1 << 32]),
        ("header.entry", 3, &[1, u64::MAX], &[]),
        ("header.epoch", 1, &[0, u32::MAX as u64], &[1 << 32]),
        ("body", 1, &[0, u64::MAX], &[]),
        ("body", 3, &[0, i64::MIN as u64], &[]),
        ("put.base", 2, &[0, 999], &[1000, 65536]),
        (
            "put.inline.chunk",
            2,
            &[1, 4194304],
            &[4194305, 1 << 32 | 1],
        ),
        ("operation 1", 4, &[1, 2, 3], &[4, 1 << 32 | 1]),
        (
            "operation 2",
            7,
            &[0, 999_999_999],
            &[1_000_000_000, 1 << 32],
        ),
        ("operation 2", 8, &[0, 1], &[2]),
    ];
    // Zero means the same as an absent field.
    let required = [
        ("header", 1),
        ("header.entry", 3),
        ("put.inline.chunk", 2),
        ("operation 1", 4),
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
        &[0x79, 0x00],                         // unfinished 64-bit value
        &[0x7d, 0x00],                         // unfinished 32-bit value
    ] {
        assert_eq!(decode_body(bytes), Err(WireError::Malformed), "{bytes:x?}");
    }

    let entry = entry_with(&join(&header_parts()));
    for end in 0..entry.len() {
        assert!(decode_raw(&entry[..end]).is_err(), "cut at {end}");
    }
}

#[test]
fn entry_has_one_encoding() {
    let header = join(&header_parts());
    let parts = [
        len(1, &[&header]),
        len(2, &[[7u8; 24]]),
        len(3, &[b"ciphertext"]),
    ];
    let entry = parts.concat();
    assert!(decode_raw(&entry).is_ok());

    let reordered = [&parts[1][..], &parts[0], &parts[2]].concat();
    let long_length = [&parts[0][..], &parts[1], b"\x1a\x8a\x00ciphertext"].concat();
    let long_tag = [&parts[0][..], &parts[1], b"\x9a\x00\x0aciphertext"].concat();
    for bytes in [reordered, long_length, long_tag] {
        assert_eq!(decode_raw(&bytes), Err(WireError::NotCanonical));
    }

    let with = |nonce: &[u8], ciphertext: &[u8]| {
        decode_raw(&[parts[0].clone(), len(2, &[nonce]), len(3, &[ciphertext])].concat())
    };
    assert_eq!(with(&[7; 23], b"c"), Err(WireError::BadValue("nonce")));
    assert_eq!(with(&[7; 25], b"c"), Err(WireError::BadValue("nonce")));
    assert_eq!(
        with(&[7; 24], b""),
        Err(WireError::MissingField("ciphertext"))
    );
    for index in 0..3 {
        let mut fewer = parts.to_vec();
        fewer.remove(index);
        let result = decode_raw(&fewer.concat());
        assert!(matches!(result, Err(WireError::MissingField(_))));
        let doubled = [&entry[..], &parts[index]].concat();
        let result = decode_raw(&doubled);
        assert!(matches!(result, Err(WireError::DuplicateField(_))));
    }
    let extended = [&entry[..], &num(4, 1)].concat();
    assert_eq!(decode_raw(&extended), Err(WireError::UnknownField(4)));
}

fn any_entry_ref() -> impl Strategy<Value = EntryRef> {
    // Small values make lists that differ in a single field common.
    let device = prop_oneof![any::<[u8; 32]>(), (0..3u8).prop_map(|byte| [byte; 32])];
    let incarnation = prop_oneof![any::<u32>(), 0..3u32];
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

fn any_logs() -> impl Strategy<Value = Vec<EntryRef>> {
    vec(any_entry_ref(), 0..8)
        .prop_map(|list| distinct(list, |entry| (entry.device, entry.incarnation)))
}

fn any_base() -> impl Strategy<Value = Vec<VersionId>> {
    vec(any_version(), 0..5).prop_map(|list| distinct(list, |version| *version))
}

fn any_version() -> impl Strategy<Value = VersionId> {
    let op = prop_oneof![0..MAX_OPS_PER_ENTRY as u16, 0..3u16];
    (any_entry_ref(), op).prop_map(|(entry, op)| VersionId { entry, op })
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
        vec(any_chunk(), 1..20).prop_map(Manifest::Segmented),
    ]
}

fn any_mtime() -> impl Strategy<Value = Mtime> {
    (any::<i64>(), 0..1_000_000_000u32).prop_map(|(secs, nanos)| Mtime { secs, nanos })
}

fn any_op() -> impl Strategy<Value = Op> {
    let node = || any::<[u8; 16]>().prop_map(NodeId);
    let hash = || any::<[u8; 32]>().prop_map(Hash32);
    let device = || any::<[u8; 32]>().prop_map(DeviceId);
    let kind = prop_oneof![
        Just(NodeKind::File),
        Just(NodeKind::Dir),
        Just(NodeKind::Symlink)
    ];
    prop_oneof![
        (node(), node(), any_name(), kind).prop_map(|(node, parent, name, kind)| Op::Create {
            node,
            parent,
            name,
            kind
        }),
        (
            node(),
            any_base(),
            hash(),
            any_manifest(),
            any_mtime(),
            any::<bool>()
        )
            .prop_map(|(node, base, content_id, manifest, mtime, exec)| Op::Put {
                node,
                base,
                content_id,
                manifest,
                mtime,
                exec
            }),
        (node(), node(), any_name()).prop_map(|(node, parent, name)| Op::Move {
            node,
            parent,
            name
        }),
        (node(), any_base()).prop_map(|(node, base)| Op::Delete { node, base }),
        (device(), hash(), vec(any_chunk(), 0..20)).prop_map(|(storage_node, pack_id, chunks)| {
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
        any_logs().prop_map(|heads| Op::Ack { heads }),
        (node(), any_version()).prop_map(|(node, version)| Op::Pin { node, version }),
    ]
}

fn any_body() -> impl Strategy<Value = EntryBody> {
    (any::<u64>(), any_logs(), any::<i64>(), vec(any_op(), 0..16)).prop_map(
        |(lamport, deps, wall_time_ms, ops)| EntryBody {
            lamport,
            deps,
            wall_time_ms,
            ops,
        },
    )
}

fn any_header() -> impl Strategy<Value = EntryHeader> {
    (
        1..=u16::MAX,
        any::<[u8; 16]>(),
        any_entry_ref(),
        any::<[u8; 32]>(),
        any::<u32>(),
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
        ciphertext in vec(any::<u8>(), 1..2000),
    ) {
        let raw = RawEntry { header_bytes: encode_header(&header), nonce, ciphertext };
        let bytes = encode_raw(&raw);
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
