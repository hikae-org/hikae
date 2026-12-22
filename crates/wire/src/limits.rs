//! Upper bounds on data received from other devices.

/// An encoded entry with its header and nonce.
pub const MAX_ENTRY_BYTES: usize = 256 * 1024;
/// An encoded body. The last kilobyte of an entry is left for the header, the
/// nonce, the authentication tag and padding, so that any accepted body still
/// fits once it is sealed.
pub const MAX_BODY_BYTES: usize = 255 * 1024;
pub const MAX_OPS_PER_ENTRY: usize = 1000;
/// A control message of the network protocol.
pub const MAX_CONTROL_BYTES: usize = 1024 * 1024;
/// The name of one file or folder, not a whole path.
pub const MAX_NAME_BYTES: usize = 1024;
/// Rows of a manifest stored inside an operation.
pub const MAX_INLINE_MANIFEST_ROWS: usize = 1024;
pub const MAX_CHUNK_BYTES: u32 = 4 * 1024 * 1024;
