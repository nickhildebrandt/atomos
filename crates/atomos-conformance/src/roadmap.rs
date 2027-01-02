// SPDX-License-Identifier: Apache-2.0

//! The roadmap as the rules read it from a tree: its pages, by the one
//! reader of the roadmap ([`atomos_roadmap`]), so that every rule that asks
//! a row's share, mark or page asks the same pages.

use atomos_roadmap::{DIRECTORY, Roadmap};

use crate::Tree;

/// The roadmap the pages of `tree` make: each file of its directory
/// ([`DIRECTORY`]) that is UTF-8 -- one that is not is the records' rule's
/// finding (C-RECORDS-1), and no page here.
pub(crate) fn pages(tree: &Tree) -> Roadmap<'_> {
    Roadmap::new(
        tree.under(&[DIRECTORY])
            .filter_map(|(path, bytes)| Some((path, std::str::from_utf8(bytes).ok()?))),
    )
}

/// The roadmap of `tree`, where it holds one: a milestone's page at least.
pub(crate) fn held(tree: &Tree) -> Option<Roadmap<'_>> {
    let roadmap = pages(tree);
    (!roadmap.pages().is_empty()).then_some(roadmap)
}
