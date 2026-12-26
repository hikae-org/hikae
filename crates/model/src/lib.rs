//! Operations, folder tree, conflicts and checkpoints.
//!
//! [`FolderState`] takes the [entries](input) of all devices and computes the
//! [state of the folder](snapshot). The same set of entries gives the same state, in whatever
//! order they arrive. [`FolderState::list`] tells what to call the files and folders on a disk with
//! certain [rules for names](NameRules).
//!
//! After a [cut](input::Cut), some changes can be lost, and some deletions need the consent of the user.
//! For the answers of the user to these [messages](snapshot::Notice), there are methods that give the
//! operations that this device has to write, like [`FolderState::keep_deleted`]. There is none yet that
//! names lost entries again, and a [`Restate`](wire::Op::Restate) in an entry does nothing. The
//! [types](duty) for this are there.

mod cuts;
pub mod duty;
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
