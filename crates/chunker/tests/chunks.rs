//! Cutting a stream into chunks.

mod common;

use std::collections::BTreeSet;
use std::io::{self, ErrorKind, Read};

use common::{chunks, key, lens, random};
use hikae_chunker::*;
use wire::Hash32;

/// Gives at most `step` bytes at a time.
struct Pieces<'a> {
    data: &'a [u8],
    step: usize,
    /// Fail with `Interrupted` before every successful read.
    interrupt: bool,
    interrupted: bool,
}

impl<'a> Pieces<'a> {
    fn new(data: &'a [u8], step: usize) -> Self {
        Self {
            data,
            step,
            interrupt: false,
            interrupted: false,
        }
    }
}

impl Read for Pieces<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.interrupt {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(ErrorKind::Interrupted.into());
            }
        }
        let limit = buf.len().min(self.step);
        self.data.read(&mut buf[..limit])
    }
}

fn file_id(data: impl Read) -> Hash32 {
    content_id(&build_manifest(chunks(data), &key(1)).0, &key(1))
}

#[test]
fn small_and_empty() {
    assert_eq!(chunks(&[][..]), []);
    for len in [1, 2, MIN_CHUNK - 1, MIN_CHUNK] {
        let data = random(1, len);
        let expected = ChunkRef {
            id: crypto::chunk_id(&key(1), &data),
            len: len as u32,
        };
        assert_eq!(chunks(&data[..]), [expected], "{len}");
    }
}

#[test]
fn chunks_end_at_the_maximum() {
    // Equal bytes have no cut point.
    for (len, expected) in [
        (MAX_CHUNK - 1, vec![MAX_CHUNK - 1]),
        (MAX_CHUNK, vec![MAX_CHUNK]),
        (MAX_CHUNK + 1, vec![MAX_CHUNK, 1]),
        (2 * MAX_CHUNK, vec![MAX_CHUNK, MAX_CHUNK]),
        (
            2 * MAX_CHUNK + MIN_CHUNK,
            vec![MAX_CHUNK, MAX_CHUNK, MIN_CHUNK],
        ),
    ] {
        assert_eq!(lens(&chunks(&vec![0; len][..])), expected, "{len}");
    }
}

#[test]
fn chunk_sizes_stay_within_bounds() {
    let data = random(11, 64 << 20);
    let lens = lens(&chunks(&data[..]));
    let (_, all_but_last) = lens.split_last().unwrap();
    for len in all_but_last {
        assert!((MIN_CHUNK..=MAX_CHUNK).contains(len), "{len}");
    }
    let average = data.len() / lens.len();
    assert!((AVG_CHUNK / 2..2 * AVG_CHUNK).contains(&average));
}

#[test]
fn insert_changes_few_chunks() {
    let before = random(12, 64 << 20);
    let old = BTreeSet::from_iter(chunks(&before[..]).iter().map(|chunk| chunk.id.0));
    assert!(old.len() > 30, "{}", old.len());
    for position in [0, before.len() / 2, before.len()] {
        let after = before[..position]
            .chain(&b"!"[..])
            .chain(&before[position..]);
        let new = BTreeSet::from_iter(chunks(after).iter().map(|chunk| chunk.id.0));
        for changed in [new.difference(&old), old.difference(&new)] {
            let changed = changed.count();
            assert!(changed <= 3, "{changed} chunks changed at {position}");
        }
        assert_ne!(old, new);
    }
}

#[test]
fn stream_equals_slice() {
    // Two maximum chunks, then data with cut points and an odd length.
    let data = [vec![0; 2 * MAX_CHUNK], random(13, (6 << 20) + 5)].concat();
    let expected = file_id(&data[..]);
    for step in [7, 4096, MAX_CHUNK - 1, MAX_CHUNK + 1] {
        assert_eq!(file_id(Pieces::new(&data, step)), expected, "{step}");
    }
}

#[test]
fn interrupted_reads_are_repeated() {
    let data = random(14, 6 << 20);
    let mut reader = Pieces::new(&data, 100_000);
    reader.interrupt = true;
    assert_eq!(chunks(reader), chunks(&data[..]));
}

#[test]
fn sink_gets_every_chunk_in_order() {
    let data = [random(15, 7 << 20), vec![0; MAX_CHUNK + 1]].concat();
    let mut seen = vec![];
    let mut joined = vec![];
    let chunks = chunk_stream(&data[..], &key(1), |chunk, bytes| {
        assert_eq!(bytes.len(), chunk.len as usize);
        assert_eq!(crypto::chunk_id(&key(1), bytes), chunk.id);
        seen.push(*chunk);
        joined.extend_from_slice(bytes);
        Ok(())
    })
    .unwrap();
    assert!(chunks.len() > 3);
    assert_eq!(seen, chunks);
    assert!(joined == data);
}

#[test]
fn key_changes_ids_but_not_cuts() {
    let data = random(16, 8 << 20);
    let one = chunk_stream(&data[..], &key(1), |_, _| Ok(())).unwrap();
    let two = chunk_stream(&data[..], &key(2), |_, _| Ok(())).unwrap();
    assert_eq!(lens(&one), lens(&two));
    assert!(one.iter().zip(&two).all(|(one, two)| one.id != two.id));
}

#[test]
fn read_errors_are_returned() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("disk is on fire"))
        }
    }
    // Before the first chunk, in the middle of a chunk and right after one.
    for len in [0, 1000, MAX_CHUNK, MAX_CHUNK + 1000, 2 * MAX_CHUNK] {
        let mut whole_chunks = 0;
        let error = chunk_stream(
            vec![0; len].as_slice().chain(Broken),
            &key(1),
            |chunk, _| {
                // A chunk cut short by the error must never be reported.
                assert_eq!(chunk.len as usize, MAX_CHUNK);
                whole_chunks += 1;
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "disk is on fire", "{len}");
        assert_eq!(whole_chunks, len / MAX_CHUNK, "{len}");
    }
}

#[test]
fn sink_errors_stop_the_reading() {
    let data = vec![0; 5 * MAX_CHUNK];
    // `Interrupted` is retried for reads only.
    for kind in [ErrorKind::StorageFull, ErrorKind::Interrupted] {
        let mut calls = 0;
        let error = chunk_stream(&data[..], &key(1), |_, _| {
            calls += 1;
            if calls == 2 { Err(kind.into()) } else { Ok(()) }
        })
        .unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(calls, 2);
    }
}

#[test]
fn reading_stops_at_the_first_end() {
    // A file can grow while it is read. Bytes that appear after the end must
    // not follow a short chunk.
    struct Growing(Vec<&'static [u8]>);
    impl Read for Growing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let Some(part) = self.0.first_mut() else {
                return Ok(0);
            };
            let len = part.read(buf)?;
            if part.is_empty() {
                self.0.remove(0);
            }
            Ok(len)
        }
    }
    let file = Growing(vec![&[1; 1000], &[], &[2; 1000]]);
    assert_eq!(lens(&chunks(file)), [1000]);
}
