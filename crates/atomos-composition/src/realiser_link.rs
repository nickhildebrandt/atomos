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

use crate::declaration::Resource;
use crate::node::ResourceKind;
use crate::realise::{Body, Entry, Patch, Refusal};
use crate::resource::{Link, Mode};
use crate::tree_places;

/// The link `resource` is.
///
/// # Errors
///
/// [`Refusal::Mixed`] for a resource of another kind, and
/// [`Refusal::Unmet`] for a link in a place another kind keeps.
pub(crate) fn realise(resource: &Resource) -> Result<Patch, Refusal> {
    let Resource::Link(Link {
        path,
        target,
        replaces: _,
    }) = resource
    else {
        return Err(Refusal::Mixed {
            kind: ResourceKind::Link,
            resource: resource.canonical(),
        });
    };
    if let Some(kept) = tree_places::kept(path) {
        return Err(tree_places::refused(ResourceKind::Link, path, kept));
    }
    Patch::new().with(
        path.clone(),
        Entry {
            body: Body::Link(target.clone()),
            mode: Mode::LINK,
            uid: 0,
            gid: 0,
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
    fn a_resource_of_another_kind_is_no_link() {
        let other = Resource::read("(boot-critical nftables.service)")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            realise(&other),
            Err(Refusal::Mixed {
                kind: ResourceKind::Link,
                resource: other.canonical(),
            })
        );
    }
}
