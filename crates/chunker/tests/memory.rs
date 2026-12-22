//! Memory use on large files. This file holds a single test, because the
//! counters are shared by the whole process.

mod common;

use std::alloc::System;
use std::io::{self, Read};

use common::{key, random};
use hikae_chunker::{MAX_CHUNK, chunk_stream};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The same block over and over.
struct Repeat<'a> {
    block: &'a [u8],
    position: usize,
}

impl Read for Repeat<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = (&self.block[self.position..]).read(buf)?;
        self.position = (self.position + count) % self.block.len();
        Ok(count)
    }
}

/// Bytes allocated in total, so the amount held at any moment is not larger.
fn allocated(block: &[u8], len: u64) -> usize {
    let source = Repeat { block, position: 0 };
    let mut total = 0;
    let region = Region::new(ALLOCATOR);
    chunk_stream(source.take(len), &key(1), |chunk, _| {
        total += u64::from(chunk.len);
        Ok(())
    })
    .unwrap();
    let allocated = region.change().bytes_allocated;
    assert_eq!(total, len);
    allocated
}

#[test]
fn memory_does_not_grow_with_the_file() {
    let block = random(31, 8 << 20);
    let small = allocated(&block, 32 << 20);
    let large = allocated(&block, 256 << 20);
    // The buffer is the same, only the list of chunks gets longer.
    assert!(large < small + 64 * 1024, "{small} and {large} bytes");
    assert!(large < 3 * MAX_CHUNK, "{large} bytes");
}
