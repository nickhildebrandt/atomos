// SPDX-License-Identifier: Apache-2.0

//! The directory's realiser (decision 0275 points 1 and 2; roadmap
//! M3.139), a resource at a time: a directory at its path, with its mode
//! and its owner's identifiers, read through the view. A directory that
//! holds nothing but what is declared within it (`exclusive`) is realised
//! alike: what it claims -- everything below its path -- is the
//! composition's to hold, by its claim, against every other claimant, never
//! a realisation's to sweep.

use crate::declaration::Resource;
use crate::node::ResourceKind;
use crate::realise::{Body, Entry, Patch, Refusal, View};
use crate::resource::Directory;
use crate::tree_places;

/// The directory `resource` is, reading through `view`.
///
/// # Errors
///
/// [`Refusal::Mixed`] for a resource of another kind, and
/// [`Refusal::Unmet`] for a directory in a place another kind keeps and
/// for an owner the composition does not have.
pub(crate) fn realise(resource: &Resource, view: &mut dyn View) -> Result<Patch, Refusal> {
    let Resource::Directory(Directory {
        path,
        mode,
        owner,
        exclusive: _,
    }) = resource
    else {
        return Err(Refusal::Mixed {
            kind: ResourceKind::Directory,
            resource: resource.canonical(),
        });
    };
    // In a place another kind keeps, a directory is that kind's; above
    // one, it decides nothing below it.
    if let Some(kept) = tree_places::kept(path)
        && !kept.above
    {
        return Err(tree_places::refused(ResourceKind::Directory, path, kept));
    }
    let (uid, gid) = tree_places::identifiers(owner, path, view)?;
    Patch::new().with(
        path.clone(),
        Entry {
            body: Body::Directory,
            mode: *mode,
            uid,
            gid,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::realise;
    use crate::declaration::Resource;
    use crate::node::ResourceKind;
    use crate::realise::Refusal;

    /// Verifies: REQ-RESOURCE-79. Technique: partition -- a resource of
    /// another kind handed to this realiser straight, past the registry,
    /// which refuses it before any realiser is asked. Oracle: decision 0275
    /// (one realiser a kind).
    #[test]
    fn a_resource_of_another_kind_is_no_directory() {
        let other = Resource::read("(boot-critical nftables.service)")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            realise(&other, &mut crate::realise::Nothing),
            Err(Refusal::Mixed {
                kind: ResourceKind::Directory,
                resource: other.canonical(),
            })
        );
    }
}
