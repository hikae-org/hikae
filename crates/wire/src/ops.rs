//! Operations of the entry log.

use crate::ids::{DeviceId, Hash32, LogHead, NodeId, VersionId};
use crate::limits::{
    MAX_AGAINST_PER_ENTRY, MAX_CHUNK_BYTES, MAX_INLINE_MANIFEST_ROWS, MAX_LINK_TARGET_BYTES,
    MAX_NAME_BYTES, MAX_SEGMENT_ROWS, MIN_SEGMENT_ROWS, SEGMENT_ROW_BYTES,
};
use crate::reader::{Field, Fields, Slot, check_count, check_distinct};
use crate::{WireError, proto};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// If a node has several, only the smallest one can give it a place.
    Create {
        node: NodeId,
        parent: NodeId,
        name: String,
    },
    /// New content of a file or a symbolic link. It replaces the versions in `base`.
    Put {
        node: NodeId,
        base: Vec<VersionId>,
        /// For a symbolic link, a single chunk that holds its target.
        manifest: Manifest,
        mtime: Mtime,
        exec: bool,
    },
    Move {
        node: NodeId,
        parent: NodeId,
        name: String,
    },
    /// Deletes only the versions in `base`.
    Delete { node: NodeId, base: Vec<VersionId> },
    /// Tells where chunks lie on a blind node.
    PackAdded {
        storage_node: DeviceId,
        pack_id: Hash32,
        /// In the order they lie in the pack.
        chunks: Vec<ChunkRef>,
    },
    PackRetired {
        storage_node: DeviceId,
        pack_id: Hash32,
    },
    /// The author has these entries, and they have acted there: its own branch of the log up to
    /// this entry, every entry that this branch names in `deps`, all entries before those, and what
    /// the [`Restate`](Op::Restate) operations in them name. This says nothing about other branches.
    Ack {
        /// Hash of the state of the group that the author knows. How it is computed is
        /// not defined yet.
        group: Hash32,
    },
    /// Keeps a version in the history.
    Pin { node: NodeId, version: VersionId },
    /// Cancels earlier pins.
    Unpin {
        node: NodeId,
        /// The [`Pin`](Op::Pin) operations, not the versions they keep.
        pins: Vec<VersionId>,
    },
    /// The answer that an entry is not needed. Its [`Create`](Op::Create), [`Put`](Op::Put),
    /// [`Move`](Op::Move), [`Delete`](Op::Delete), [`Pin`](Op::Pin) and [`Unpin`](Op::Unpin)
    /// operations do not run, and there is no message about it. Its other operations stay as they
    /// are.
    ///
    /// The entry with the answer does not wait for `entry` and does not come after it. The answer
    /// has no effect once its author is removed, or if a [`Restate`](Op::Restate) lifts it.
    Settle {
        /// In any log.
        entry: LogHead,
    },
    /// These entries run under their own names, also if they do not count or an entry before them is
    /// missing. This is how a device brings back a change that it had applied.
    ///
    /// The entry with this operation waits until all of them are here and can be read. Of their
    /// operations, [`Ack`](Op::Ack) and `Restate` do not run.
    Restate {
        /// The last of the entries, in any log.
        last: LogHead,
        /// How many entries: `last` and those before it on its branch. At least 1. It can be more
        /// than there are.
        count: u32,
        /// Entries with answers ([`Settle`](Op::Settle)) that this lifts, as far as they are about
        /// the entries named here. Nothing waits for a row, and one that does not fit is not an
        /// error.
        against: Vec<LogHead>,
    },
}

/// What a node is. [`NodeId::kind`] tells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    File,
    Dir,
    Symlink,
}

/// Modification time of a file, as precise as file systems report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mtime {
    /// Whole seconds since the Unix epoch, rounded down.
    pub secs: i64,
    /// Counted forward from `secs`, less than a second.
    pub nanos: u32,
}

/// The list of chunks a file consists of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Manifest {
    /// The chunks themselves. An empty file has none.
    Inline(Vec<ChunkRef>),
    /// Chunks that hold the rows of a longer manifest.
    Segmented {
        segments: Vec<ChunkRef>,
        /// Size of the file in bytes. It has to match the rows once they are loaded.
        size: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRef {
    pub id: Hash32,
    pub len: u32,
}

impl Op {
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut op = Slot::new("operation");
        for field in Fields::new(bytes) {
            let field = field?;
            let decode = match field.number {
                1 => decode_create,
                2 => decode_put,
                3 => decode_move,
                4 => decode_delete,
                5 => decode_pack_added,
                6 => decode_pack_retired,
                7 => decode_ack,
                8 => decode_pin,
                9 => decode_unpin,
                10 => decode_settle,
                11 => decode_restate,
                _ => return Err(WireError::UnknownOp),
            };
            op.message(field, decode)?;
        }
        op.required()
    }

    /// Rejects an operation that names itself or a later operation of its own entry.
    /// `place` is its position there.
    pub(crate) fn check_versions(&self, place: usize) -> Result<(), WireError> {
        let (versions, name) = match self {
            Self::Put { base, .. } | Self::Delete { base, .. } => (&base[..], "base"),
            Self::Pin { version, .. } => (std::slice::from_ref(version), "version"),
            Self::Unpin { pins, .. } => (&pins[..], "pins"),
            _ => return Ok(()),
        };
        let is_late = |version: &VersionId| match version {
            VersionId::SameEntry { op } => usize::from(*op) >= place,
            VersionId::OtherEntry { .. } => false,
        };
        if versions.iter().any(is_late) {
            return Err(WireError::BadValue(name));
        }
        Ok(())
    }

    pub(crate) fn to_proto(&self) -> proto::Op {
        use proto::op::Kind;

        let kind = match self {
            Self::Create { node, parent, name } => Kind::Create(proto::Create {
                node: node.0.to_vec(),
                parent: parent.0.to_vec(),
                name: name.clone(),
            }),
            Self::Put {
                node,
                base,
                manifest,
                mtime,
                exec,
            } => Kind::Put(proto::Put {
                node: node.0.to_vec(),
                base: versions_to_proto(base),
                manifest: Some(manifest.to_proto()),
                mtime_s: mtime.secs,
                mtime_ns: mtime.nanos,
                exec: *exec,
            }),
            Self::Move { node, parent, name } => Kind::Move(proto::Move {
                node: node.0.to_vec(),
                parent: parent.0.to_vec(),
                name: name.clone(),
            }),
            Self::Delete { node, base } => Kind::Delete(proto::Delete {
                node: node.0.to_vec(),
                base: versions_to_proto(base),
            }),
            Self::PackAdded {
                storage_node,
                pack_id,
                chunks,
            } => Kind::PackAdded(proto::PackAdded {
                storage_node: storage_node.0.to_vec(),
                pack_id: pack_id.0.to_vec(),
                chunks: chunks_to_proto(chunks),
            }),
            Self::PackRetired {
                storage_node,
                pack_id,
            } => Kind::PackRetired(proto::PackRetired {
                storage_node: storage_node.0.to_vec(),
                pack_id: pack_id.0.to_vec(),
            }),
            Self::Ack { group } => Kind::Ack(proto::Ack {
                group: group.0.to_vec(),
            }),
            Self::Pin { node, version } => Kind::Pin(proto::Pin {
                node: node.0.to_vec(),
                version: Some(version.to_proto()),
            }),
            Self::Unpin { node, pins } => Kind::Unpin(proto::Unpin {
                node: node.0.to_vec(),
                pins: versions_to_proto(pins),
            }),
            Self::Settle { entry } => Kind::Settle(proto::Settle {
                entry: Some(entry.to_proto()),
            }),
            Self::Restate {
                last,
                count,
                against,
            } => Kind::Restate(proto::Restate {
                last: Some(last.to_proto()),
                count: *count,
                against: against.iter().map(|head| head.to_proto()).collect(),
            }),
        };
        proto::Op { kind: Some(kind) }
    }
}

/// The node an operation changes. The root of a folder never changes.
fn changed_node(node: Slot<[u8; 16]>) -> Result<NodeId, WireError> {
    let node = NodeId(node.required()?);
    if node == NodeId::ROOT || node.kind().is_none() {
        return Err(WireError::BadValue("node"));
    }
    Ok(node)
}

fn parent_of(node: NodeId, parent: Slot<[u8; 16]>) -> Result<NodeId, WireError> {
    let parent = NodeId(parent.required()?);
    if parent == node || parent.kind() != Some(NodeKind::Dir) {
        return Err(WireError::BadValue("parent"));
    }
    Ok(parent)
}

fn decode_create(bytes: &[u8]) -> Result<Op, WireError> {
    let mut node = Slot::new("node");
    let mut parent = Slot::new("parent");
    let mut name = Slot::new("name");
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => node.scalar(field, Field::array)?,
            2 => parent.scalar(field, Field::array)?,
            3 => name.message(field, decode_name)?,
            _ => return Err(field.unknown()),
        }
    }
    let node = changed_node(node)?;
    Ok(Op::Create {
        node,
        parent: parent_of(node, parent)?,
        name: name.required()?,
    })
}

fn decode_put(bytes: &[u8]) -> Result<Op, WireError> {
    let mut node = Slot::new("node");
    let mut base = Vec::new();
    let mut manifest = Slot::new("manifest");
    let mut secs = Slot::new("mtime_s");
    let mut nanos = Slot::new("mtime_ns");
    let mut exec = Slot::new("exec");
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => node.scalar(field, Field::array)?,
            2 => base.push(VersionId::decode(field.element("base")?)?),
            4 => manifest.message(field, decode_inline_manifest)?,
            5 => manifest.message(field, decode_segmented_manifest)?,
            6 => secs.scalar(field, Field::i64)?,
            7 => nanos.scalar(field, |field| {
                field.u32().filter(|nanos| *nanos < 1_000_000_000)
            })?,
            8 => exec.scalar(field, Field::bool)?,
            _ => return Err(field.unknown()),
        }
    }
    check_distinct(&base, "base", VersionId::clone)?;
    let node = changed_node(node)?;
    let manifest = manifest.required()?;
    match node.kind() {
        Some(NodeKind::Dir) => return Err(WireError::BadValue("node")),
        Some(NodeKind::Symlink) if !manifest.is_link_target() => {
            return Err(WireError::BadValue("manifest"));
        }
        _ => {}
    }
    Ok(Op::Put {
        node,
        base,
        manifest,
        mtime: Mtime {
            secs: secs.or_zero(),
            nanos: nanos.or_zero(),
        },
        exec: exec.or_zero(),
    })
}

fn decode_move(bytes: &[u8]) -> Result<Op, WireError> {
    let mut node = Slot::new("node");
    let mut parent = Slot::new("parent");
    let mut name = Slot::new("name");
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => node.scalar(field, Field::array)?,
            2 => parent.scalar(field, Field::array)?,
            3 => name.message(field, decode_name)?,
            _ => return Err(field.unknown()),
        }
    }
    let node = changed_node(node)?;
    Ok(Op::Move {
        node,
        parent: parent_of(node, parent)?,
        name: name.required()?,
    })
}

fn decode_delete(bytes: &[u8]) -> Result<Op, WireError> {
    let mut node = Slot::new("node");
    let mut base = Vec::new();
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => node.scalar(field, Field::array)?,
            2 => base.push(VersionId::decode(field.element("base")?)?),
            _ => return Err(field.unknown()),
        }
    }
    check_distinct(&base, "base", VersionId::clone)?;
    Ok(Op::Delete {
        node: changed_node(node)?,
        base,
    })
}

fn decode_pack_added(bytes: &[u8]) -> Result<Op, WireError> {
    let mut storage_node = Slot::new("storage_node");
    let mut pack_id = Slot::new("pack_id");
    let mut chunks = Vec::new();
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => storage_node.scalar(field, Field::array)?,
            2 => pack_id.scalar(field, Field::array)?,
            3 => chunks.push(ChunkRef::decode(field.element("chunks")?)?),
            _ => return Err(field.unknown()),
        }
    }
    check_distinct(&chunks, "chunks", |chunk| chunk.id)?;
    Ok(Op::PackAdded {
        storage_node: DeviceId(storage_node.required()?),
        pack_id: Hash32(pack_id.required()?),
        chunks,
    })
}

fn decode_pack_retired(bytes: &[u8]) -> Result<Op, WireError> {
    let mut storage_node = Slot::new("storage_node");
    let mut pack_id = Slot::new("pack_id");
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => storage_node.scalar(field, Field::array)?,
            2 => pack_id.scalar(field, Field::array)?,
            _ => return Err(field.unknown()),
        }
    }
    Ok(Op::PackRetired {
        storage_node: DeviceId(storage_node.required()?),
        pack_id: Hash32(pack_id.required()?),
    })
}

fn decode_ack(bytes: &[u8]) -> Result<Op, WireError> {
    let mut group = Slot::new("group");
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => group.scalar(field, Field::array)?,
            _ => return Err(field.unknown()),
        }
    }
    Ok(Op::Ack {
        group: Hash32(group.required()?),
    })
}

fn decode_pin(bytes: &[u8]) -> Result<Op, WireError> {
    let mut node = Slot::new("node");
    let mut version = Slot::new("version");
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => node.scalar(field, Field::array)?,
            2 => version.message(field, VersionId::decode)?,
            _ => return Err(field.unknown()),
        }
    }
    Ok(Op::Pin {
        node: changed_node(node)?,
        version: version.required()?,
    })
}

fn decode_unpin(bytes: &[u8]) -> Result<Op, WireError> {
    let mut node = Slot::new("node");
    let mut pins = Vec::new();
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => node.scalar(field, Field::array)?,
            2 => pins.push(VersionId::decode(field.element("pins")?)?),
            _ => return Err(field.unknown()),
        }
    }
    if pins.is_empty() {
        return Err(WireError::MissingField("pins"));
    }
    check_distinct(&pins, "pins", VersionId::clone)?;
    Ok(Op::Unpin {
        node: changed_node(node)?,
        pins,
    })
}

fn decode_settle(bytes: &[u8]) -> Result<Op, WireError> {
    let mut entry = Slot::new("entry");
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => entry.message(field, LogHead::decode)?,
            _ => return Err(field.unknown()),
        }
    }
    Ok(Op::Settle {
        entry: entry.required()?,
    })
}

fn decode_restate(bytes: &[u8]) -> Result<Op, WireError> {
    check_count(bytes, 3, "against", MAX_AGAINST_PER_ENTRY)?;
    let mut last = Slot::new("last");
    let mut count = Slot::new("count");
    let mut against = Vec::new();
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => last.message(field, LogHead::decode)?,
            2 => count.scalar(field, Field::u32)?,
            3 => against.push(LogHead::decode(field.element("against")?)?),
            _ => return Err(field.unknown()),
        }
    }
    Ok(Op::Restate {
        last: last.required()?,
        count: count.required_nonzero()?,
        against,
    })
}

fn decode_name(bytes: &[u8]) -> Result<String, WireError> {
    if bytes.len() > MAX_NAME_BYTES {
        return Err(WireError::OverLimit {
            what: "name",
            max: MAX_NAME_BYTES,
        });
    }
    let name = str::from_utf8(bytes).map_err(|_| WireError::BadName)?;
    if matches!(name, "" | "." | "..") || name.contains(['/', '\0']) {
        return Err(WireError::BadName);
    }
    Ok(name.to_owned())
}

impl Manifest {
    fn is_link_target(&self) -> bool {
        matches!(self, Self::Inline(chunks)
            if matches!(chunks[..], [ChunkRef { len: 1..=MAX_LINK_TARGET_BYTES, .. }]))
    }

    fn to_proto(&self) -> proto::put::Manifest {
        match self {
            Self::Inline(chunks) => proto::put::Manifest::Inline(proto::InlineManifest {
                chunks: chunks_to_proto(chunks),
            }),
            Self::Segmented { segments, size } => {
                proto::put::Manifest::Segmented(proto::SegmentedManifest {
                    segments: chunks_to_proto(segments),
                    size: *size,
                })
            }
        }
    }
}

fn decode_inline_manifest(bytes: &[u8]) -> Result<Manifest, WireError> {
    check_count(bytes, 1, "manifest rows", MAX_INLINE_MANIFEST_ROWS)?;
    let mut chunks = Vec::new();
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => chunks.push(ChunkRef::decode(field.element("chunks")?)?),
            _ => return Err(field.unknown()),
        }
    }
    Ok(Manifest::Inline(chunks))
}

fn decode_segmented_manifest(bytes: &[u8]) -> Result<Manifest, WireError> {
    let mut segments = Vec::new();
    let mut size = Slot::new("size");
    for field in Fields::new(bytes) {
        let field = field?;
        match field.number {
            1 => segments.push(ChunkRef::decode(field.element("segments")?)?),
            2 => size.scalar(field, Field::u64)?,
            _ => return Err(field.unknown()),
        }
    }
    if segments.is_empty() {
        return Err(WireError::MissingField("segments"));
    }
    let size = size.required_nonzero()?;
    let rows = segment_rows(&segments).ok_or(WireError::BadValue("segments"))?;
    // Every row is a chunk of at least one byte.
    if size < rows || size > rows * u64::from(MAX_CHUNK_BYTES) {
        return Err(WireError::BadValue("size"));
    }
    Ok(Manifest::Segmented { segments, size })
}

/// Counts the rows of all segments, or returns nothing if the rule for cutting a
/// manifest never gives segments of these lengths.
fn segment_rows(segments: &[ChunkRef]) -> Option<u64> {
    let mut total = 0;
    for (i, segment) in segments.iter().enumerate() {
        let len = segment.len as usize;
        let rows = len / SEGMENT_ROW_BYTES;
        let is_last = i + 1 == segments.len();
        let fewest = if is_last { 1 } else { MIN_SEGMENT_ROWS };
        if !len.is_multiple_of(SEGMENT_ROW_BYTES) || !(fewest..=MAX_SEGMENT_ROWS).contains(&rows) {
            return None;
        }
        total += rows;
    }
    // A single segment cannot get past this either.
    (total > MAX_INLINE_MANIFEST_ROWS).then_some(total as u64)
}

impl ChunkRef {
    fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut id = Slot::new("chunk id");
        let mut len = Slot::new("chunk len");
        for field in Fields::new(bytes) {
            let field = field?;
            match field.number {
                1 => id.scalar(field, Field::array)?,
                2 => len.scalar(field, |field| {
                    field.u32().filter(|len| *len <= MAX_CHUNK_BYTES)
                })?,
                _ => return Err(field.unknown()),
            }
        }
        Ok(Self {
            id: Hash32(id.required()?),
            len: len.required_nonzero()?,
        })
    }
}

fn chunks_to_proto(chunks: &[ChunkRef]) -> Vec<proto::ChunkRef> {
    chunks
        .iter()
        .map(|chunk| proto::ChunkRef {
            id: chunk.id.0.to_vec(),
            len: chunk.len,
        })
        .collect()
}

fn versions_to_proto(versions: &[VersionId]) -> Vec<proto::VersionId> {
    versions.iter().map(|version| version.to_proto()).collect()
}
