//! Operations, folder tree, conflicts and checkpoints.
//!
//! [`FolderState`] takes the [entries](input) of all devices and computes the
//! [state of the folder](snapshot). The same set of entries gives the same state, in whatever
//! order they arrive. [`FolderState::list`] tells what to call the files and folders on a disk with
//! certain [rules for names](NameRules).
//!
//! Two parts of the rules are still missing. A `Move` is kept, but it does not move anything: a
//! node stays where it was created. And there is no way yet to pass in [cuts](input::Cut), so
//! the entries of all devices count, and no log is ever closed.

pub mod input;
mod log;
pub mod snapshot;
mod state;
mod versions;
mod view;

pub use state::{Changed, FolderState};
pub use view::{NameRules, Shown, arrange};
