//! Deterministic simulator.
//!
//! So far it can [build histories](story) by hand, and it has a list of [`scenarios`] with the
//! state that each of them has to end in. With the feature `reference`, which is on by default,
//! it also has a second implementation of the synchronization rules, to compare the first one
//! with.

#[cfg(feature = "reference")]
pub mod reference;
pub mod scenarios;
pub mod story;
