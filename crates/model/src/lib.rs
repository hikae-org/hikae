//! Operations, folder tree, conflicts and checkpoints.
//!
//! [`FolderState`] takes the [entries](input) of all devices and computes the
//! [state of the folder](snapshot). The same set of entries gives the same state, in whatever
//! order they arrive. [`FolderState::list`] tells what to call the files and folders on a disk with
//! certain [rules for names](NameRules).
//!
//! One part of the rules is still missing. There is no way yet to pass in [cuts](input::Cut), so
//! the entries of all devices count, and no log is ever closed.

pub mod input;
mod log;
mod renames;
mod seen;
pub mod snapshot;
mod state;
mod tree;
mod versions;
mod view;

pub use state::{Changed, FolderState};
pub use view::{NameRules, Shown, Suffix};
