// SPDX-License-Identifier: Apache-2.0

//! The directory's realiser (decision 0275 points 1 and 2; roadmap M3.139,
//! its first part): a directory at its path with its mode and owner -- the
//! parent a file needs, or a directory a module keeps whole. Whether it
//! holds nothing but what is declared within it is its claim
//! ([`crate::Resource::footprint`]), never a read: what else is below it is
//! judged among the claims, not by this realisation.

use crate::realise::{Body, Entry, Patch, Refusal, View, owned};
use crate::resource::Directory;

/// The entry `directory` adds to the tree.
///
/// # Errors
///
/// [`Refusal::Unmet`] for an owner the composition does not have.
pub(crate) fn realise(directory: &Directory, view: &mut dyn View) -> Result<Patch, Refusal> {
    let (uid, gid) = owned(&directory.owner, view)?;
    Patch::new().with(
        directory.path.clone(),
        Entry {
            body: Body::Directory,
            mode: directory.mode,
            uid,
            gid,
        },
    )
}
