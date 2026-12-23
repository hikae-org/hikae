//! Operations, folder tree, conflicts and checkpoints.
//!
//! So far this crate only has the types that the synchronization rules take and give. The
//! rules turn a set of [entries and cuts](input) into the [state of a folder](snapshot).

pub mod input;
pub mod snapshot;
