// SPDX-License-Identifier: Apache-2.0

//! What changed in a texture: each update's region, kept for the last
//! [`KEPT_REVISIONS`] updates, so that a compositor that last drew the
//! texture at one revision redraws only what the updates since covered --
//! a client's damage carried through the upload to the screen, with no
//! second record of it beside the pixels. Older than that, or from another
//! texture, the whole texture is new.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::geometry::Rect;

/// How many updates a texture remembers the regions of: four frames of a
/// client that commits four times a frame, more than a compositor drawing
/// on a buffer of age four (its swap chain's depth) ever asks.
pub const KEPT_REVISIONS: usize = 16;

/// The next texture's identity: identities start at 1 and are never
/// reused in a process, so that a texture deleted and another made with
/// the same GL name are never taken for each other.
static NEXT_IDENTITY: AtomicU64 = AtomicU64::new(1);

/// A new texture's or offscreen target's identity.
pub(crate) fn identity() -> u64 {
    // Ordering: Relaxed -- a sequence that makes identities unique; the read-modify-write
    // alone yields distinct values, and no other data is published through it.
    NEXT_IDENTITY.fetch_add(1, Ordering::Relaxed)
}

/// The regions a texture's updates covered: its revision, the number of
/// updates since it was made, and the last [`KEPT_REVISIONS`] regions in a
/// ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Revisions {
    count: u64,
    regions: [Rect; KEPT_REVISIONS],
}

impl Revisions {
    /// A new texture's: revision 0, nothing updated.
    pub(crate) const fn new() -> Self {
        Self {
            count: 0,
            regions: [Rect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            }; KEPT_REVISIONS],
        }
    }

    /// The current revision.
    pub(crate) const fn current(&self) -> u64 {
        self.count
    }

    /// `region` updated: the next revision.
    pub(crate) fn record(&mut self, region: Rect) {
        self.regions[slot(self.count)] = region;
        self.count = self.count.wrapping_add(1);
    }

    /// The regions updated since `revision`, oldest first; `None` where the
    /// ring no longer holds all of them, or `revision` is ahead of this
    /// texture's: then the whole texture is to be taken as new.
    pub(crate) fn since(&self, revision: u64) -> Option<Changed> {
        let behind = self.count.checked_sub(revision)?;
        if behind > KEPT_REVISIONS as u64 {
            return None;
        }
        Some(Changed {
            regions: self.regions,
            next: revision,
            end: self.count,
        })
    }
}

/// The ring slot of revision `count`.
fn slot(count: u64) -> usize {
    // The remainder is below KEPT_REVISIONS, which fits.
    usize::try_from(count % KEPT_REVISIONS as u64).unwrap_or_default()
}

/// The regions of a texture's updates since a revision, oldest first
/// ([`crate::Texture::changed_since`]): a copy, so that it is read with no
/// borrow of the texture and no allocation.
#[derive(Debug, Clone)]
pub struct Changed {
    regions: [Rect; KEPT_REVISIONS],
    next: u64,
    end: u64,
}

impl Iterator for Changed {
    type Item = Rect;

    fn next(&mut self) -> Option<Rect> {
        if self.next == self.end {
            return None;
        }
        let region = self.regions[slot(self.next)];
        self.next += 1;
        Some(region)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = usize::try_from(self.end - self.next).unwrap_or(KEPT_REVISIONS);
        (left, Some(left))
    }
}

impl ExactSizeIterator for Changed {}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{KEPT_REVISIONS, Revisions, identity};
    use crate::geometry::Rect;

    fn band(row: u32) -> Rect {
        Rect {
            x: 0,
            y: i32::try_from(row).expect("a small row"),
            width: 10,
            height: 1,
        }
    }

    #[test]
    fn identities_are_never_handed_out_twice() {
        let first = identity();
        let second = identity();
        assert!(first >= 1);
        assert!(second > first);
    }

    #[test]
    fn a_new_texture_has_changed_nothing_since_its_own_revision() {
        let revisions = Revisions::new();
        assert_eq!(revisions.current(), 0);
        let changed = revisions.since(0).expect("its own revision");
        assert_eq!(changed.len(), 0);
        assert_eq!(changed.count(), 0);
    }

    #[test]
    fn the_regions_since_a_revision_come_oldest_first() {
        let mut revisions = Revisions::new();
        for row in 0..5 {
            revisions.record(band(row));
        }
        assert_eq!(revisions.current(), 5);
        let since: Vec<Rect> = revisions.since(2).expect("kept").collect();
        assert_eq!(since, vec![band(2), band(3), band(4)]);
    }

    #[test]
    fn a_revision_older_than_the_ring_or_ahead_of_it_is_the_whole_texture() {
        let mut revisions = Revisions::new();
        for row in 0..40 {
            revisions.record(band(row));
        }
        let oldest = 40 - KEPT_REVISIONS as u64;
        let kept: Vec<Rect> = revisions.since(oldest).expect("just kept").collect();
        assert_eq!(kept.len(), KEPT_REVISIONS);
        assert_eq!(kept.first(), Some(&band(24)));
        assert!(revisions.since(oldest - 1).is_none());
        assert!(revisions.since(41).is_none());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_regions_since_any_kept_revision_are_exactly_those_recorded(
            rows in proptest::collection::vec(0_u32..1000, 0..64),
            back in 0_usize..=KEPT_REVISIONS,
        ) {
            let mut revisions = Revisions::new();
            for row in &rows {
                revisions.record(band(*row));
            }
            let back = back.min(rows.len());
            let since = u64::try_from(rows.len() - back).expect("a small count");
            let changed = revisions.since(since).expect("kept");
            prop_assert_eq!(changed.len(), back);
            let expected: Vec<Rect> = rows[rows.len() - back..].iter().map(|row| band(*row)).collect();
            prop_assert_eq!(changed.collect::<Vec<Rect>>(), expected);
        }
    }
}
