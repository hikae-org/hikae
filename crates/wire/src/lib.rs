//! Message schemas, limits and parsing.

pub mod entry;
pub mod ids;
pub mod limits;
pub mod ops;
mod reader;

pub use entry::{
    EntryBody, EntryHeader, RawEntry, decode_body, decode_header, decode_raw, encode_body,
    encode_header, encode_raw, encode_unsigned,
};
pub use ids::{DeviceId, EntryRef, EpochId, FolderId, Hash32, LogHead, NodeId, VersionId};
pub use limits::{
    ENTRY_SIZES, MAX_BODY_BYTES, MAX_CONTROL_BYTES, MAX_ENTRY_BYTES, MAX_NAME_BYTES,
    MAX_OPS_PER_ENTRY,
};
pub use ops::{ChunkRef, Manifest, Mtime, NodeKind, Op};

mod proto {
    include!(concat!(env!("OUT_DIR"), "/hikae.entry.v1.rs"));
}

/// Why received bytes were rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WireError {
    #[error("an entry does not have this length")]
    EntrySize,
    #[error("{what} is over the limit of {max}")]
    OverLimit { what: &'static str, max: usize },
    #[error("the bytes are not valid protobuf")]
    Malformed,
    #[error("unknown operation")]
    UnknownOp,
    #[error("unknown field {0}")]
    UnknownField(u32),
    #[error("field `{0}` is missing")]
    MissingField(&'static str),
    #[error("field `{0}` occurs twice")]
    DuplicateField(&'static str),
    #[error("`{0}` names the same item twice")]
    DuplicateItem(&'static str),
    #[error("field `{0}` has a wrong type, length or value")]
    BadValue(&'static str),
    #[error("the name is empty, reserved or contains a forbidden character")]
    BadName,
    /// Another program could read the bytes, but the format allows only one way to write
    /// this.
    #[error("a number is longer than needed, or the fields of the entry are out of order")]
    NotCanonical,
}
