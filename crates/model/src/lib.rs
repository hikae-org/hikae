//! Operations, folder tree, conflicts and checkpoints.
//!
//! [`FolderState`] takes the [entries](input) of all devices and computes the
//! [state of the folder](snapshot). The same set of entries gives the same state, in whatever
//! order they arrive. [`FolderState::list`] tells what to call the files and folders on a disk with
//! certain [rules for names](NameRules).

mod cuts;
pub mod input;
mod log;
mod lost;
mod renames;
mod seen;
pub mod snapshot;
mod state;
mod time;
mod tree;
mod versions;
mod view;
mod vouch;

pub use state::{Changed, FolderState};
pub use view::{NameRules, Shown, Suffix};
