//! Upper bounds on data received from other devices.

/// The lengths an encoded entry can have, with its header, nonce and signatures. Any
/// other length would tell something about the contents.
pub const ENTRY_SIZES: [usize; 4] = [4 * 1024, 16 * 1024, 64 * 1024, MAX_ENTRY_BYTES];
pub const MAX_ENTRY_BYTES: usize = 256 * 1024;
/// An encoded body. The last 4 KiB of an entry are left for the signatures, the
/// header, the nonce, the authentication tag and padding, so that any accepted
/// body still fits once it is sealed.
pub const MAX_BODY_BYTES: usize = 252 * 1024;
pub const MAX_OPS_PER_ENTRY: usize = 1000;
/// The sum of `count` in all [`Restate`](crate::Op::Restate) operations of an entry. Without it,
/// one entry could make every device walk through whole logs.
pub const MAX_RESTATED_PER_ENTRY: usize = 10_000;
/// The rows of `against` in all [`Restate`](crate::Op::Restate) operations of an entry.
pub const MAX_AGAINST_PER_ENTRY: usize = 1000;
/// A control message of the network protocol.
pub const MAX_CONTROL_BYTES: usize = 1024 * 1024;
/// The name of one file or folder, not a whole path.
pub const MAX_NAME_BYTES: usize = 1024;
/// Rows of a manifest stored inside an operation.
pub const MAX_INLINE_MANIFEST_ROWS: usize = 1024;
pub const MAX_CHUNK_BYTES: u32 = 4 * 1024 * 1024;
/// The target of a symbolic link. This is the longest one that Linux allows.
pub const MAX_LINK_TARGET_BYTES: u32 = 4095;
/// A row of a manifest inside a segment: the ID of a chunk and its length.
pub const SEGMENT_ROW_BYTES: usize = 36;
/// Rows of a segment. The last segment of a manifest can have fewer.
pub const MIN_SEGMENT_ROWS: usize = 64;
pub const MAX_SEGMENT_ROWS: usize = 1024;
