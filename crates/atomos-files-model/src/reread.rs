// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-directory.c`; the place read whole
//! again and its changes said from the two readings.
//!
//! A place read again, kept as it is shown: what a reading of the place a
//! view shows changes of the items it lists. Upstream's directory reports
//! the files added, changed and gone, and its view applies each to the
//! items it holds (`src/nautilus-directory.c`'s `files-added` and
//! `files-changed`, taken in `src/nautilus-files-view.c`); atomos reads the
//! place whole again, and [`changes`] says the same three from the two
//! readings.
//!
//! **Why.** A view keeps what a person did to its items by the items
//! themselves: the selection, the item that has the keyboard, the place
//! scrolled to. Items listed anew at every change in the folder -- a
//! download that grows, a file saved beside -- took all three away while
//! the person looked: the selection emptied, and an action asked of it
//! then acted on nothing (open-reds row 31). So an item read again is the
//! item shown, told what it is now: only a file gone leaves the list, and
//! with it the selection; no other file takes its place, so that what a
//! person chose is all an action can reach.

use std::collections::{BTreeMap, VecDeque};

/// What a place read again changes of the items shown: each item matched
/// with the one of its key read again -- the n-th of a key shown with the
/// n-th read --, and the rest gone or new.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes<T> {
    /// The places in the list shown of the items gone, the last first, so
    /// that taking each away leaves the places of those before it as they
    /// are.
    pub gone: Vec<usize>,
    /// The places in the list shown of the items read otherwise, in their
    /// order, each with what it is now; the item shown is told so, and
    /// stays the item shown.
    pub changed: Vec<(usize, T)>,
    /// What is read and was not shown, in the order read, to be listed
    /// after the items shown.
    pub new: Vec<T>,
}

impl<T> Changes<T> {
    /// `shown` made what the place holds now, as a view applies the
    /// changes: each item changed told what it is, then each gone taken
    /// away, then the new ones listed after the rest.
    pub fn apply(self, shown: &mut Vec<T>) {
        for (place, now) in self.changed {
            if let Some(item) = shown.get_mut(place) {
                *item = now;
            }
        }
        for place in self.gone {
            if place < shown.len() {
                shown.remove(place);
            }
        }
        shown.extend(self.new);
    }
}

/// What reading the place again as `read` changes of the items `shown`,
/// each item's key being `key`'s: an item shown whose key is read again is
/// kept, as changed where it is read otherwise; one whose key is not read
/// is gone; one read whose key was not shown is new.
#[must_use]
pub fn changes<T: PartialEq, K: Ord + ?Sized>(
    shown: &[T],
    read: Vec<T>,
    key: impl Fn(&T) -> &K,
) -> Changes<T> {
    let mut places: BTreeMap<&K, VecDeque<usize>> = BTreeMap::new();
    for (place, item) in read.iter().enumerate() {
        places.entry(key(item)).or_default().push_back(place);
    }
    // Each item shown matched with the first of its key not yet matched.
    let mut matched = vec![None; read.len()];
    let mut gone = Vec::new();
    for (place, item) in shown.iter().enumerate() {
        match places.get_mut(key(item)).and_then(VecDeque::pop_front) {
            Some(now) => {
                if let Some(slot) = matched.get_mut(now) {
                    *slot = Some(place);
                }
            }
            None => gone.push(place),
        }
    }
    gone.reverse();
    let mut changed = Vec::new();
    let mut new = Vec::new();
    for (now, place) in read.into_iter().zip(matched) {
        match place {
            Some(place) if shown.get(place) == Some(&now) => {}
            Some(place) => changed.push((place, now)),
            None => new.push(now),
        }
    }
    changed.sort_by_key(|(place, _)| *place);
    Changes { gone, changed, new }
}
