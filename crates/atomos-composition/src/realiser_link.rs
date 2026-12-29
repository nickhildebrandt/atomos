// SPDX-License-Identifier: Apache-2.0

//! The symbolic link's realiser (decision 0275 points 1 and 2; roadmap
//! M3.139), a resource at a time: a link at its path holding its target as
//! written, root's and `0777` -- a link's mode and owner, which nothing
//! consults, as every tool writes them. It reads nothing: what the target
//! names is the link's need (`path:`), met by whatever provides the path,
//! never read to make the link. A link in a place another kind keeps -- a
//! directory of units, where a link enables, aliases or masks one; a
//! directory of the kernel's settings -- is refused, naming the kind to
//! declare instead (Q-099).

use crate::node::ResourceKind;
use crate::realise::{Body, Entry, Patch, Refusal};
use crate::resource::{Link, Mode};
use crate::tree_places;

/// The entry `link` adds to the tree.
///
/// # Errors
///
/// [`Refusal::Unmet`] for a link in a place another kind keeps.
pub(crate) fn realise(link: &Link) -> Result<Patch, Refusal> {
    if let Some(kept) = tree_places::kept(&link.path) {
        return Err(tree_places::refused(ResourceKind::Link, &link.path, kept));
    }
    Patch::new().with(
        link.path.clone(),
        Entry {
            body: Body::Link(link.target.clone()),
            mode: Mode::LINK,
            uid: 0,
            gid: 0,
        },
    )
}
