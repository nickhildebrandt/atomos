// SPDX-License-Identifier: Apache-2.0

//! The directory's realiser (decision 0275 points 1 and 2; roadmap M3.139):
//! a directory at its path with its mode and owner -- the parent a file
//! needs, or a directory a module keeps whole. Whether it holds nothing but
//! what is declared within it (`exclusive`) is its claim
//! ([`crate::Resource::footprint`]), never a read: what else is below it is
//! judged among the claims, against every other claimant, not swept by
//! this realisation. A directory in a place another kind keeps is that
//! kind's and is refused; above one, it decides nothing below it.

use crate::node::ResourceKind;
use crate::realise::{Body, Entry, Patch, Refusal, View, owned};
use crate::resource::Directory;
use crate::tree_places;

/// The entry `directory` adds to the tree.
///
/// # Errors
///
/// [`Refusal::Unmet`] for a directory in a place another kind keeps and
/// for an owner the composition does not have.
pub(crate) fn realise(directory: &Directory, view: &mut dyn View) -> Result<Patch, Refusal> {
    if let Some(kept) = tree_places::kept(&directory.path)
        && !kept.above
    {
        return Err(tree_places::refused(
            ResourceKind::Directory,
            &directory.path,
            kept,
        ));
    }
    let (uid, gid) = owned(&directory.owner, &directory.path, view)?;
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
