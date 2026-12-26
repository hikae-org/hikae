//! Log entries.

use prost::Message;

use crate::ids::{EntryRef, EpochId, FolderId, Hash32, LogHead};
use crate::limits::{
    ENTRY_SIZES, MAX_AGAINST_PER_ENTRY, MAX_BODY_BYTES, MAX_OPS_PER_ENTRY, MAX_RESTATED_PER_ENTRY,
};
use crate::ops::Op;
use crate::reader::{Field, Fields, Slot, check_count, check_distinct};
use crate::{WireError, proto};

/// The part of an entry that is readable without keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryHeader {
    pub suite: u16,
    pub folder: FolderId,
    pub entry: EntryRef,
    pub prev_hash: Hash32,
    pub epoch: EpochId,
}

/// An entry as it is stored and sent. Nothing here shows who wrote it: that takes a
/// check of both signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEntry {
    /// The header exactly as received, because it is authenticated and hashed.
    pub header_bytes: Vec<u8>,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    pub ed25519: [u8; 64],
    pub mldsa65: [u8; 3309],
}

/// The decrypted content of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryBody {
    /// The last entries of other logs that the author had already seen. After a fork, there
    /// can be one for each branch of a log.
    pub deps: Vec<LogHead>,
    /// Clock of the author, for display only.
    pub wall_time_ms: i64,
    pub ops: Vec<Op>,
}

/// Accepts only one of the standard lengths, which is checked before anything else, and
/// only the bytes that [`encode_raw`] would produce, so the entry hash can be computed
/// from a [`RawEntry`].
pub fn decode_raw(bytes: &[u8]) -> Result<(RawEntry, EntryHeader), WireError> {
    if !ENTRY_SIZES.contains(&bytes.len()) {
        return Err(WireError::EntrySize);
    }
    let mut header_bytes = Slot::new("header");
    let mut nonce = Slot::new("nonce");
    let mut ciphertext = Slot::new("ciphertext");
    let mut ed25519 = Slot::new("ed25519");
    let mut mldsa65 = Slot::new("mldsa65");
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => header_bytes.scalar(field, Field::bytes)?,
            2 => nonce.scalar(field, Field::array)?,
            3 => ciphertext.scalar(field, Field::bytes)?,
            4 => ed25519.scalar(field, Field::array)?,
            5 => mldsa65.scalar(field, Field::array)?,
            _ => return Err(field.unknown()),
        }
    }
    let header_bytes = header_bytes.required()?;
    let header = decode_header(header_bytes)?;
    let raw = RawEntry {
        header_bytes: header_bytes.to_vec(),
        nonce: nonce.required()?,
        ciphertext: ciphertext.required_nonzero()?.to_vec(),
        ed25519: ed25519.required()?,
        mldsa65: mldsa65.required()?,
    };
    if encode_raw(&raw) != bytes {
        return Err(WireError::NotCanonical);
    }
    Ok((raw, header))
}

pub fn encode_raw(entry: &RawEntry) -> Vec<u8> {
    proto::Entry {
        ed25519: entry.ed25519.to_vec(),
        mldsa65: entry.mldsa65.to_vec(),
        ..unsigned(entry)
    }
    .encode_to_vec()
}

/// The beginning of [`encode_raw`], up to the signatures. The entry hash covers
/// exactly these bytes.
pub fn encode_unsigned(entry: &RawEntry) -> Vec<u8> {
    unsigned(entry).encode_to_vec()
}

/// Empty fields are not written, and the length is not checked.
fn unsigned(entry: &RawEntry) -> proto::Entry {
    proto::Entry {
        header: entry.header_bytes.clone(),
        nonce: entry.nonce.to_vec(),
        ciphertext: entry.ciphertext.clone(),
        ed25519: vec![],
        mldsa65: vec![],
    }
}

/// Does not check whether the algorithm suite is supported.
pub fn decode_header(bytes: &[u8]) -> Result<EntryHeader, WireError> {
    let mut suite = Slot::new("suite");
    let mut folder = Slot::new("folder");
    let mut entry = Slot::new("entry");
    let mut prev_hash = Slot::new("prev_hash");
    let mut epoch = Slot::new("epoch");
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => suite.scalar(field, Field::u16)?,
            2 => folder.scalar(field, Field::array)?,
            3 => entry.message(field, EntryRef::decode)?,
            4 => prev_hash.scalar(field, Field::array)?,
            5 => epoch.message(field, EpochId::decode)?,
            _ => return Err(field.unknown()),
        }
    }
    Ok(EntryHeader {
        suite: suite.required_nonzero()?,
        folder: FolderId(folder.required()?),
        entry: entry.required()?,
        prev_hash: Hash32(prev_hash.required()?),
        epoch: epoch.required()?,
    })
}

pub fn encode_header(header: &EntryHeader) -> Vec<u8> {
    proto::EntryHeader {
        suite: header.suite.into(),
        folder: header.folder.0.to_vec(),
        entry: Some(header.entry.to_proto()),
        prev_hash: header.prev_hash.0.to_vec(),
        epoch: Some(header.epoch.to_proto()),
    }
    .encode_to_vec()
}

/// Does not know the header, so the caller has to check that `deps` does not name the
/// log of the entry itself.
pub fn decode_body(bytes: &[u8]) -> Result<EntryBody, WireError> {
    if bytes.len() > MAX_BODY_BYTES {
        return Err(WireError::OverLimit {
            what: "body",
            max: MAX_BODY_BYTES,
        });
    }
    check_count(bytes, 4, "ops", MAX_OPS_PER_ENTRY)?;
    let mut deps = Vec::new();
    let mut wall_time_ms = Slot::new("wall_time_ms");
    let mut ops = Vec::new();
    let mut restated = 0;
    let mut rows = 0;
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            2 => deps.push(LogHead::decode(field.element("deps")?)?),
            3 => wall_time_ms.scalar(field, Field::i64)?,
            4 => {
                let op = Op::decode(field.element("ops")?)?;
                op.check_versions(ops.len())?;
                if let Op::Restate { count, against, .. } = &op {
                    add(
                        &mut restated,
                        *count as usize,
                        "restated entries",
                        MAX_RESTATED_PER_ENTRY,
                    )?;
                    add(&mut rows, against.len(), "against", MAX_AGAINST_PER_ENTRY)?;
                }
                ops.push(op);
            }
            _ => return Err(field.unknown()),
        }
    }
    // The hash names the entry. After a fork, one log can have several entries here.
    check_distinct(&deps, "deps", |dep| dep.hash)?;
    Ok(EntryBody {
        deps,
        wall_time_ms: wall_time_ms.or_zero(),
        ops,
    })
}

/// Adds to a sum over all operations of an entry. The sum so far is within the limit.
fn add(sum: &mut usize, more: usize, what: &'static str, max: usize) -> Result<(), WireError> {
    if more > max - *sum {
        return Err(WireError::OverLimit { what, max });
    }
    *sum += more;
    Ok(())
}

/// Does not check the limits. [`decode_body`] rejects a body that breaks them.
pub fn encode_body(body: &EntryBody) -> Vec<u8> {
    proto::EntryBody {
        deps: body.deps.iter().map(|dep| dep.to_proto()).collect(),
        wall_time_ms: body.wall_time_ms,
        ops: body.ops.iter().map(Op::to_proto).collect(),
    }
    .encode_to_vec()
}
