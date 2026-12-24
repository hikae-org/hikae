//! Attempts to lose data or bypass protection. Each confirmed finding becomes a test here.
//!
//! An ignored test shows a weakness that is still open, and it fails until the
//! weakness is closed. To see all of them, run
//! `cargo test -p hikae-tests -- --ignored`.

mod answers;
mod cuts;
mod format;
mod support;
