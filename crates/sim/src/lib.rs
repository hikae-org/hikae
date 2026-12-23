//! Deterministic simulator.
//!
//! So far it can only [build histories](story) by hand, and it has a list of
//! [`scenarios`] with the state that each of them has to end in.

#[cfg(feature = "reference")]
pub mod reference;
pub mod scenarios;
pub mod story;
