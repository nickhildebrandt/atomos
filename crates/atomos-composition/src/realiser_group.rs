// SPDX-License-Identifier: Apache-2.0

//! The group's realiser (decision 0275 point 4; roadmap M3.140): nothing
//! of its own, since its entry in the databases is the accounts' owner's
//! composer's (`realiser_owns`).

use crate::realise::Patch;
use crate::resource::Group;

/// The entries `group` adds to the tree: none, whatever it is.
pub(crate) fn realise(_group: &Group) -> Patch {
    Patch::new()
}
