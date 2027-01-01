// SPDX-License-Identifier: Apache-2.0

//! The history: every visit to a page of a kept window, with its time and
//! how it came about, the pages' titles, and the pages a person took off
//! the start page.
//!
//! **Kept as a log, read into an index** (browserdesign §10: no database
//! engine). The file ([`History`]) is an append-only run of CBOR records, one a
//! visit, a title or a page hidden; the [`Index`] in memory is what the log
//! says, counted per page -- its visits, how many were typed, the first and
//! the last -- for the address field's ranking, the start page's most
//! visited and the history's window. The log is compacted now and then,
//! and at once when a person clears history: what is cleared is gone from
//! the file, never only marked.
//!
//! **Only kept windows' visits reach it.** A [`Visit`] is made in one place
//! of the crate, [`crate::session::Session::commit`], and only for a tab of
//! a kept window; an import makes them in [`crate::import`] from another
//! browser's history. [`History::record`] takes nothing else, so a private
//! window's navigation has no way into the history at all. The same holds
//! for a title the page gives later ([`Retitled`]).
//!
//! **Most visited** ranks by frecency: each visit weighted by its age --
//! 100 within four days, 70 within fourteen, 50 within 31, 30 within 90,
//! then 10 -- and by how it came about -- typed twice, from a bookmark 1.4
//! times, a link once, a reload or a step back or forward not at all --
//! the buckets and bonuses of Firefox's frecency, which ranks a page a
//! person returns to over one they once opened many times.

mod log;

use std::collections::BTreeMap;

use crate::address::{Address, Site};
use crate::moment::{Moment, Span};

pub use log::{Cleared, History, Opened, Read, read, written};

/// How a visit came about, as the engine reports a navigation's transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transition {
    /// A link followed, or a page opened by the page.
    Link,
    /// An address typed into the address field, or chosen from its
    /// suggestions.
    Typed,
    /// A bookmark opened.
    Bookmark,
    /// A search from the address field: the address made from the query.
    Generated,
    /// The page reloaded.
    Reload,
    /// A step back or forward through the tab's entries.
    BackForward,
    /// A page restored from the session or reopened: no visit at all.
    Restored,
}

impl Transition {
    /// Every transition a visit is recorded with.
    pub const RECORDED: [Self; 6] = [
        Self::Link,
        Self::Typed,
        Self::Bookmark,
        Self::Generated,
        Self::Reload,
        Self::BackForward,
    ];

    /// The word it is written with in the log.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Link => "link",
            Self::Typed => "typed",
            Self::Bookmark => "bookmark",
            Self::Generated => "generated",
            Self::Reload => "reload",
            Self::BackForward => "back-forward",
            Self::Restored => "restored",
        }
    }

    /// The transition a recorded visit is written with as `word`.
    #[must_use]
    pub fn of_word(word: &str) -> Option<Self> {
        Self::RECORDED
            .into_iter()
            .find(|transition| transition.word() == word)
    }

    /// Its bonus in frecency, in hundredths.
    const fn bonus(self) -> u64 {
        match self {
            Self::Typed => 200,
            Self::Bookmark => 140,
            Self::Link | Self::Generated => 100,
            Self::Reload | Self::BackForward | Self::Restored => 0,
        }
    }
}

/// A visit to a page of a kept window, for the history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visit {
    /// The page's address.
    address: Address,
    /// Its title as the visit committed, if it had one.
    title: Option<String>,
    /// When.
    at: Moment,
    /// How it came about.
    transition: Transition,
}

impl Visit {
    /// The visit to `address` at `at`: made by the session for a kept
    /// window's commit, and by an import, and nowhere else.
    pub(crate) const fn new(
        address: Address,
        title: Option<String>,
        at: Moment,
        transition: Transition,
    ) -> Self {
        Self {
            address,
            title,
            at,
            transition,
        }
    }

    /// The page's address.
    #[must_use]
    pub const fn address(&self) -> &Address {
        &self.address
    }

    /// Its title as the visit committed.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// When.
    #[must_use]
    pub const fn at(&self) -> Moment {
        self.at
    }

    /// How it came about.
    #[must_use]
    pub const fn transition(&self) -> Transition {
        self.transition
    }
}

/// A title a page of a kept window gave after its visit committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retitled {
    /// The page's address's text.
    address: String,
    /// The title.
    title: String,
}

impl Retitled {
    /// The title `title` of the page at `address`: made by the session for
    /// a kept window's page, and nowhere else.
    pub(crate) const fn new(address: String, title: String) -> Self {
        Self { address, title }
    }
}

/// A page the history knows, with what its visits add up to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Its address.
    address: Address,
    /// Its latest title.
    title: Option<String>,
    /// How many visits it had.
    visits: u64,
    /// How many of them were typed.
    typed: u64,
    /// The first visit's time.
    first: Moment,
    /// The last visit's time.
    last: Moment,
    /// Whether a person took it off the start page.
    hidden: bool,
    /// Where its visits stand among the index's, so that its frecency is
    /// counted from its own visits alone ([`Index::frecency`]).
    visited: Vec<usize>,
}

impl Page {
    /// Its address.
    #[must_use]
    pub const fn address(&self) -> &Address {
        &self.address
    }

    /// Its latest title.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// How many visits it had.
    #[must_use]
    pub const fn visits(&self) -> u64 {
        self.visits
    }

    /// How many of its visits were typed.
    #[must_use]
    pub const fn typed(&self) -> u64 {
        self.typed
    }

    /// When it was first visited.
    #[must_use]
    pub const fn first(&self) -> Moment {
        self.first
    }

    /// When it was last visited.
    #[must_use]
    pub const fn last(&self) -> Moment {
        self.last
    }

    /// Whether a person took it off the start page.
    #[must_use]
    pub const fn hidden(&self) -> bool {
        self.hidden
    }
}

/// A visit as the index keeps it: its page, its time and how it came about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Visited {
    /// The page's index among [`Index::pages`].
    pub page: usize,
    /// When.
    pub at: Moment,
    /// How it came about.
    pub transition: Transition,
}

impl Visited {
    /// What it adds to its page's frecency at `now`: its transition's
    /// bonus, weighed by its age in days.
    fn weight(&self, now: Moment) -> u64 {
        let weight = match now.since(self.at).as_secs() / 86_400 {
            0..=4 => 100,
            5..=14 => 70,
            15..=31 => 50,
            32..=90 => 30,
            _ => 10,
        };
        weight * self.transition.bonus() / 100
    }
}

/// What the history says, in memory: its pages, and every visit in the
/// order it was recorded.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Index {
    /// The pages, in the order their first visit was recorded.
    pages: Vec<Page>,
    /// Each page's index, by its address's text.
    by_address: BTreeMap<String, usize>,
    /// Every visit, in the order recorded.
    visits: Vec<Visited>,
}

impl Index {
    /// An index of no visit.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The pages, in the order their first visit was recorded.
    #[must_use]
    pub fn pages(&self) -> &[Page] {
        &self.pages
    }

    /// Every visit, in the order recorded.
    #[must_use]
    pub fn visits(&self) -> &[Visited] {
        &self.visits
    }

    /// The page at `address`, if the history knows it.
    #[must_use]
    pub fn page(&self, address: &str) -> Option<&Page> {
        self.by_address
            .get(address)
            .map(|&index| &self.pages[index])
    }

    /// `visit` added.
    pub fn add(&mut self, visit: &Visit) {
        let page = if let Some(&page) = self.by_address.get(visit.address.text()) {
            page
        } else {
            self.pages.push(Page {
                address: visit.address.clone(),
                title: None,
                visits: 0,
                typed: 0,
                first: visit.at,
                last: visit.at,
                hidden: false,
                visited: Vec::new(),
            });
            self.by_address
                .insert(visit.address.text().to_owned(), self.pages.len() - 1);
            self.pages.len() - 1
        };
        let counted = &mut self.pages[page];
        counted.visits += 1;
        counted.typed += u64::from(visit.transition == Transition::Typed);
        counted.first = counted.first.min(visit.at);
        counted.last = counted.last.max(visit.at);
        if visit.title.is_some() {
            counted.title.clone_from(&visit.title);
        }
        counted.visited.push(self.visits.len());
        self.visits.push(Visited {
            page,
            at: visit.at,
            transition: visit.transition,
        });
    }

    /// The page at `address` given `title`, where the history knows it.
    /// Whether it did.
    pub fn retitle(&mut self, address: &str, title: &str) -> bool {
        match self.by_address.get(address) {
            Some(&page) => {
                self.pages[page].title = Some(title.to_owned());
                true
            }
            None => false,
        }
    }

    /// The page at `address` taken off the start page, where the history
    /// knows it. Whether it did.
    pub fn hide(&mut self, address: &str) -> bool {
        match self.by_address.get(address) {
            Some(&page) => {
                self.pages[page].hidden = true;
                true
            }
            None => false,
        }
    }

    /// The index with only the visits `keep` keeps, and only the pages
    /// one of them is of, their counts made again from those visits. A
    /// page that lost a visit loses its title too, which that visit may
    /// have given: what was cleared leaves no title behind, and the page's
    /// next visit titles it again.
    #[must_use]
    pub fn kept(&self, keep: impl Fn(&Visited, &Page) -> bool) -> Self {
        let mut kept = Self::new();
        let mut lost = vec![false; self.pages.len()];
        for visited in &self.visits {
            let page = &self.pages[visited.page];
            if !keep(visited, page) {
                lost[visited.page] = true;
                continue;
            }
            kept.add(&Visit::new(
                page.address.clone(),
                None,
                visited.at,
                visited.transition,
            ));
        }
        for (page, lost) in self.pages.iter().zip(lost) {
            if let Some(&index) = kept.by_address.get(page.address.text()) {
                if !lost {
                    kept.pages[index].title.clone_from(&page.title);
                }
                kept.pages[index].hidden = page.hidden;
            }
        }
        kept
    }

    /// Each page's frecency at `now`, by its index.
    #[must_use]
    pub fn frecencies(&self, now: Moment) -> Vec<u64> {
        let mut scores = vec![0_u64; self.pages.len()];
        for visited in &self.visits {
            scores[visited.page] += visited.weight(now);
        }
        scores
    }

    /// The frecency at `now` of the page at `page` among [`Index::pages`],
    /// counted from its own visits alone: what [`Index::frecencies`] gives
    /// it, in a time that grows with its visits, never with the history's.
    #[must_use]
    pub fn frecency(&self, page: usize, now: Moment) -> u64 {
        self.pages.get(page).map_or(0, |page| {
            page.visited
                .iter()
                .map(|&at| self.visits[at].weight(now))
                .sum()
        })
    }

    /// The `most` pages visited most at `now`, by frecency, for the start
    /// page: none a person hid, and none that only reloads and steps back
    /// and forward reached. Ties go to the page visited last, then by
    /// address, so that the order is one for one history.
    #[must_use]
    pub fn most_visited(&self, now: Moment, most: usize) -> Vec<&Page> {
        let scores = self.frecencies(now);
        let mut ranked: Vec<(u64, &Page)> = self
            .pages
            .iter()
            .zip(scores)
            .filter(|(page, score)| !page.hidden && *score > 0)
            .map(|(page, score)| (score, page))
            .collect();
        ranked.sort_by(|(left_score, left), (right_score, right)| {
            right_score
                .cmp(left_score)
                .then(right.last.cmp(&left.last))
                .then(left.address.text().cmp(right.address.text()))
        });
        ranked
            .into_iter()
            .take(most)
            .map(|(_, page)| page)
            .collect()
    }

    /// The pages last visited within `span`, the latest first.
    #[must_use]
    pub fn visited_within(&self, span: Span) -> Vec<&Page> {
        let mut pages: Vec<&Page> = self
            .pages
            .iter()
            .filter(|page| span.holds(page.last))
            .collect();
        pages.sort_by(|left, right| {
            right
                .last
                .cmp(&left.last)
                .then(left.address.text().cmp(right.address.text()))
        });
        pages
    }

    /// The index with every visit within `span` gone.
    #[must_use]
    pub fn cleared(&self, span: Span) -> Self {
        self.kept(|visited, _| !span.holds(visited.at))
    }

    /// The index with every page of `site` gone.
    #[must_use]
    pub fn cleared_of(&self, site: &Site) -> Self {
        self.kept(|_, page| !page.address.lies_in(site))
    }
}

#[cfg(test)]
mod tests;
