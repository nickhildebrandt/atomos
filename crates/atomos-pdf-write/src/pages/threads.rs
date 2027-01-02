// SPDX-License-Identifier: Apache-2.0

//! Article threads (ISO 32000-2 section 12.4.3): the beads on deleted
//! pages unlinked from their thread's ring, each bead once.

use std::collections::BTreeSet;

use super::{Fetch, dictionary, references, rewrite};
use crate::draft::Edit;
use crate::object::{Dictionary, Object, Reference};

/// A thread's beads that stay on their pages, and whether any went.
struct Ring {
    /// The thread.
    thread: Reference,
    /// Its dictionary.
    entries: Dictionary,
    /// The beads that stay, in the ring's order, from the first.
    kept: Vec<(Reference, Dictionary)>,
    /// The beads on pages gone.
    removed: Vec<Reference>,
}

/// The ring of `thread`, from its first bead, each bead once.
fn ring(fetch: &Fetch<'_>, thread: Reference, gone: &BTreeSet<Reference>) -> Option<Ring> {
    let entries = dictionary(fetch, thread)?;
    let mut ring = Ring {
        thread,
        kept: Vec::new(),
        removed: Vec::new(),
        entries,
    };
    let mut visited = BTreeSet::new();
    let mut next = ring.entries.reference(b"F");
    while let Some((bead, entries)) = next
        .filter(|bead| visited.insert(*bead))
        .and_then(|bead| dictionary(fetch, bead).map(|entries| (bead, entries)))
    {
        next = entries.reference(b"N");
        if entries
            .reference(b"P")
            .is_some_and(|page| gone.contains(&page))
        {
            ring.removed.push(bead);
        } else {
            ring.kept.push((bead, entries));
        }
    }
    Some(ring)
}

/// The beads on the pages `gone` unlinked: each thread's ring closed over
/// them, its first bead the first that stays, which names the thread; a
/// thread left without a bead taken out of the catalogue's `/Threads`.
/// The beads unlinked are returned.
pub(super) fn prune(
    draft: &mut Edit<'_>,
    catalogue: Reference,
    gone: &BTreeSet<Reference>,
) -> BTreeSet<Reference> {
    let rings: Vec<Ring> = {
        let fetch = |reference| draft.object(reference);
        let threads = dictionary(&fetch, catalogue).map_or_else(Vec::new, |entries| {
            references(&fetch, entries.get(b"Threads"))
        });
        threads
            .into_iter()
            .filter_map(|thread| ring(&fetch, thread, gone))
            .collect()
    };
    let mut removed = BTreeSet::new();
    let mut threads = Vec::new();
    for ring in rings {
        removed.extend(ring.removed.iter().copied());
        let count = ring.kept.len();
        if count > 0 {
            threads.push(Object::Reference(ring.thread));
        }
        if ring.removed.is_empty() || count == 0 {
            continue;
        }
        let beads: Vec<Reference> = ring.kept.iter().map(|(bead, _)| *bead).collect();
        for (index, (bead, entries)) in ring.kept.into_iter().enumerate() {
            let after = beads.get((index + 1) % count).copied().unwrap_or(bead);
            let before = beads
                .get((index + count - 1) % count)
                .copied()
                .unwrap_or(bead);
            let mut entries = entries.with("N", after).with("V", before);
            if index == 0 {
                entries.set("T", ring.thread);
            }
            rewrite(draft, bead, entries);
        }
        rewrite(
            draft,
            ring.thread,
            ring.entries.with(
                "F",
                beads
                    .first()
                    .copied()
                    .map_or(Object::Null, Object::Reference),
            ),
        );
    }
    if !removed.is_empty()
        && let Some(entries) = dictionary(&|reference| draft.object(reference), catalogue)
    {
        let entries = if threads.is_empty() {
            let mut entries = entries;
            entries.remove(b"Threads");
            entries
        } else {
            entries.with("Threads", threads)
        };
        rewrite(draft, catalogue, entries);
    }
    removed
}
