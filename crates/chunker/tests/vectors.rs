//! The frozen format. The vectors were computed with a separate implementation,
//! and their file describes how the data is generated.

mod common;

use common::{Random, random};
use crypto::{ChunkIdKey, Zeroizing};
use fastcdc::v2020::{get_gear_with_seed, select_masks};
use hikae_chunker::*;
use serde_json::Value;
use wire::Hash32;

const VECTORS: &str = include_str!("../../../testdata/vectors/chunks-v1.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

fn number(value: &Value) -> u64 {
    value.as_u64().expect("a number")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn list(value: &Value) -> &[Value] {
    value.as_array().expect("an array")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64);
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn key(vectors: &Value) -> ChunkIdKey {
    ChunkIdKey::from_bytes(Zeroizing::new(unhex(text(&vectors["chunk_id_key"]))))
}

fn data(parts: &Value) -> Vec<u8> {
    let mut data = vec![];
    for part in list(parts) {
        let len = number(&part["len"]) as usize;
        match part.get("random") {
            Some(seed) => data.extend(random(number(seed), len)),
            None => data.resize(data.len() + len, number(&part["byte"]) as u8),
        }
    }
    data
}

fn assert_refs(actual: &[ChunkRef], expected: &Value, name: &str) {
    let actual: Vec<_> = actual
        .iter()
        .map(|row| (hex(&row.id.0), u64::from(row.len)))
        .collect();
    let expected: Vec<_> = list(expected)
        .iter()
        .map(|row| (text(&row["id"]).to_owned(), number(&row["len"])))
        .collect();
    assert_eq!(actual, expected, "{name}");
}

/// Another version of `fastcdc` with a different table would cut every file in
/// new places.
#[test]
fn parameters_are_frozen() {
    let vectors = vectors();
    let parameters = &vectors["parameters"];
    assert_eq!(number(&parameters["min"]), MIN_CHUNK as u64);
    assert_eq!(number(&parameters["avg"]), AVG_CHUNK as u64);
    assert_eq!(number(&parameters["max"]), MAX_CHUNK as u64);

    let mask = |name: &str| u64::from_str_radix(text(&parameters[name]), 16).unwrap();
    let (strict, loose) = select_masks(AVG_CHUNK, fastcdc::v2020::Normalization::Level1);
    assert_eq!((strict, loose), (mask("strict_mask"), mask("loose_mask")));

    let (gear, shifted) = get_gear_with_seed(0);
    let expected: Vec<u64> = list(&parameters["gear"])
        .iter()
        .map(|entry| u64::from_str_radix(text(entry), 16).unwrap())
        .collect();
    assert_eq!(expected.len(), 256);
    assert_eq!(*gear, expected);
    assert!(
        gear.iter()
            .zip(&*shifted)
            .all(|(one, two)| one << 1 == *two)
    );
}

#[test]
fn files_match_vectors() {
    let vectors = vectors();
    let key = key(&vectors);
    let files = list(&vectors["files"]);
    assert!(!files.is_empty());
    for file in files {
        let name = text(&file["name"]);
        let chunks = chunk_stream(&data(&file["data"])[..], &key, |_, _| Ok(())).unwrap();
        assert_refs(&chunks, &file["chunks"], name);
        let (manifest, segments) = build_manifest(chunks, &key);
        assert!(segments.is_empty(), "{name}");
        let id = content_id(&manifest, &key);
        assert_eq!(hex(&id.0), text(&file["content_id"]), "{name}");
    }
}

#[test]
fn manifests_match_vectors() {
    let vectors = vectors();
    let key = key(&vectors);
    let manifests = list(&vectors["manifests"]);
    assert!(!manifests.is_empty());
    for vector in manifests {
        let name = text(&vector["name"]);
        let source = &vector["rows"];
        let count = number(&source["count"]) as usize;
        let rows = match source.get("id") {
            Some(id) => {
                let row = ChunkRef {
                    id: Hash32(unhex(text(id))),
                    len: number(&source["len"]) as u32,
                };
                vec![row; count]
            }
            None => {
                let mut random = Random(number(&source["random"]));
                let mut rows: Vec<_> = (0..count).map(|_| random.row()).collect();
                if let Some(byte) = source.get("first_byte") {
                    for row in &mut rows {
                        row.id.0[0] = number(byte) as u8;
                    }
                }
                rows
            }
        };

        let (manifest, segments) = build_manifest(rows, &key);
        match &manifest {
            Manifest::Inline(_) => {
                assert!(vector["segments"].is_null(), "{name}");
                assert!(vector["size"].is_null(), "{name}");
            }
            Manifest::Segmented { segments, size } => {
                assert_refs(segments, &vector["segments"], name);
                assert_eq!(*size, number(&vector["size"]), "{name}");
            }
        }
        assert_eq!(
            segments.len(),
            vector["segments"].as_array().map_or(0, Vec::len)
        );
        let id = content_id(&manifest, &key);
        assert_eq!(hex(&id.0), text(&vector["content_id"]), "{name}");
    }
}
