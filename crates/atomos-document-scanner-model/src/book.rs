// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `simple-scan`: `src/book.vala`; ported to Rust, each change counted as a version so that
//! a change made while a save runs is still one after it.
//!
//! The document's page set (upstream's `Book`, `src/book.vala`): its pages
//! in order, the reorderings upstream offers for a feeder that scans one
//! side -- the fronts, then the backs in either order, to be put together
//! -- and whether anything changed since the document was last saved:
//! each change counts a version, and a save names the version it wrote,
//! so that a change made while a save runs is still a change after it.
//!
//! An index out of the set changes nothing: the window asks only for
//! pages it shows.

use crate::page::Page;

/// Which pages are turned over by [`Book::flip_every_second`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Every {
    /// The first, third, fifth.
    Odd,
    /// The second, fourth, sixth.
    Even,
}

/// The pages of a document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Book {
    pages: Vec<Page>,
    /// The changes made since it was begun.
    version: u64,
    /// The version last saved.
    saved: u64,
}

impl Book {
    /// A document of no pages.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Its pages.
    #[must_use]
    pub fn pages(&self) -> &[Page] {
        &self.pages
    }

    /// The page at `index`.
    #[must_use]
    pub fn page(&self, index: usize) -> Option<&Page> {
        self.pages.get(index)
    }

    /// The page at `index`, to change; the document counts as changed.
    pub fn page_mut(&mut self, index: usize) -> Option<&mut Page> {
        let page = self.pages.get_mut(index);
        self.version += u64::from(page.is_some());
        page
    }

    /// The page at `index` changed by `change`; the document counts as
    /// changed. An index past the last page changes nothing.
    pub fn change(&mut self, index: usize, change: impl FnOnce(&mut Page)) {
        if let Some(page) = self.page_mut(index) {
            change(page);
        }
    }

    /// The number of its pages.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pages.len()
    }

    /// Whether it has no pages.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    /// Whether it changed since it was last saved or begun.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.version != self.saved
    }

    /// Its version: the number of changes made to it, which a save names.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// That it was saved as it was at `version`: changed still where a
    /// change came after.
    pub fn saved(&mut self, version: u64) {
        self.saved = self.saved.max(version);
    }

    /// Its pages removed, as a new document.
    pub fn clear(&mut self) {
        self.pages.clear();
        self.saved = self.version;
    }

    /// `page` added at the end.
    pub fn append(&mut self, page: Page) {
        self.pages.push(page);
        self.version += 1;
    }

    /// The page at `index` removed.
    pub fn delete(&mut self, index: usize) -> Option<Page> {
        (index < self.pages.len()).then(|| {
            self.version += 1;
            self.pages.remove(index)
        })
    }

    /// The page at `from` moved to `to`.
    pub fn move_page(&mut self, from: usize, to: usize) {
        if from < self.pages.len() && to < self.pages.len() && from != to {
            let page = self.pages.remove(from);
            self.pages.insert(to, page);
            self.version += 1;
        }
    }

    /// The order reversed.
    pub fn reverse(&mut self) {
        self.pages.reverse();
        self.version += u64::from(self.pages.len() > 1);
    }

    /// The fronts, then the backs in the same order, put together: a
    /// front, its back, the next front (upstream's `combine_sides`).
    pub fn combine_sides(&mut self) {
        let count = self.pages.len();
        let fronts = count - count / 2;
        self.reorder(|index| {
            if index % 2 == 0 {
                index / 2
            } else {
                fronts + index / 2
            }
        });
    }

    /// The fronts, then the backs in the reverse order -- the stack turned
    /// over -- put together (upstream's `combine_sides_reverse`).
    pub fn combine_sides_reverse(&mut self) {
        let count = self.pages.len();
        self.reorder(|index| {
            if index % 2 == 0 {
                index / 2
            } else {
                count - 1 - index / 2
            }
        });
    }

    /// Every second page turned upside down (upstream's
    /// `flip_every_second`).
    pub fn flip_every_second(&mut self, every: Every) {
        let first = match every {
            Every::Odd => 0,
            Every::Even => 1,
        };
        for page in self.pages.iter_mut().skip(first).step_by(2) {
            page.rotate_right();
            page.rotate_right();
            self.version += 1;
        }
    }

    /// The pages put in the order `source` gives: the page at each index
    /// is the one that was at `source(index)`.
    fn reorder(&mut self, source: impl Fn(usize) -> usize) {
        let reordered: Vec<Page> = (0..self.pages.len())
            .filter_map(|index| self.pages.get(source(index)).cloned())
            .collect();
        if reordered != self.pages {
            self.pages = reordered;
            self.version += 1;
        }
    }
}
