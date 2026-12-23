//! Deterministic simulator.
//!
//! It [builds histories](story) of a few devices, by hand or [from a random number](generate).
//! Some [short ones](scenarios) have the state that a folder has to end in. For random ones, it
//! can check from the history alone that [no change was lost](oracle).
//!
//! With the feature `reference`, which is on by default, it also has a second implementation of
//! the synchronization rules, to compare the first one with.

pub mod cases;
pub mod deliver;
pub mod generate;
pub mod oracle;
pub mod random;
#[cfg(feature = "reference")]
pub mod reference;
pub mod scenarios;
pub mod shrink;
pub mod story;
