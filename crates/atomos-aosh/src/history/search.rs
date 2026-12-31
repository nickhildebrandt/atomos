// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/history/history.rs`; the search in a module of
//! its own; with no item found it stands on the empty item, not on none.
//!
//! A search through a history, from the newest item to the oldest and
//! back: what `history search` and the line editor's history search walk.
//! A module of its own because it only reads a history through its items.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use super::item::{HistoryItem, PersistenceMode, Timestamps};
use super::store::History;
use crate::prelude::*;

/// How a search term is matched against a command.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SearchType {
    /// The command equals the term.
    Exact,
    /// The command contains the term.
    Contains,
    /// The command starts with the term.
    Prefix,
    /// One of the command's lines starts with the term.
    LinePrefix,
    /// The command contains the glob pattern.
    ContainsGlob,
    /// The command starts with the glob pattern.
    PrefixGlob,
    /// The command contains the term's characters in their order.
    ContainsSubsequence,
}

/// Which way a search walks: towards older items or newer ones.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SearchDirection {
    /// Towards newer items.
    Forward,
    /// Towards older items.
    Backward,
}

/// Options of a history search.
#[derive(Debug, Clone, Copy, Default)]
pub struct SearchFlags {
    /// Ignore case.
    pub ignore_case: bool,
    /// Do not deduplicate, which can help performance.
    pub no_dedup: bool,
}

/// A search of a history: the item it stands on and how to find the next.
/// Without `no_dedup` it finds each command once.
#[derive(Debug)]
pub struct HistorySearch {
    /// The history searched.
    history: Arc<History>,
    /// The search term as given.
    original: WString,
    /// The search term as compared: lower case where case is ignored.
    canonical: WString,
    /// How the term is matched.
    search_type: SearchType,
    /// The search's options.
    flags: SearchFlags,
    /// The item found last, or the empty item that ends a history where
    /// none was found.
    current_item: HistoryItem,
    /// The index of the item found last, 0 before the newest.
    current_index: usize,
    /// The commands found so far, where the search deduplicates.
    seen: HashSet<WString>,
}

/// The empty item a search stands on where it found none: the end of a
/// history, which no item added can be.
fn no_item() -> HistoryItem {
    HistoryItem::new(
        WString::new(),
        Timestamps {
            last_added: UNIX_EPOCH,
            first_added: UNIX_EPOCH,
        },
        PersistenceMode::Memory,
    )
}

impl HistorySearch {
    /// A search of `history` for `term` by `search_type`, with `flags`,
    /// that starts after the item at `starting_index` (0: before the newest).
    #[must_use]
    pub fn new_with(
        history: Arc<History>,
        term: WString,
        search_type: SearchType,
        flags: SearchFlags,
        starting_index: usize,
    ) -> Self {
        let canonical = if flags.ignore_case {
            term.to_lowercase()
        } else {
            term.clone()
        };
        Self {
            history,
            original: term,
            canonical,
            search_type,
            flags,
            current_item: no_item(),
            current_index: starting_index,
            seen: HashSet::new(),
        }
    }

    /// The search term as given.
    #[must_use]
    pub fn original_term(&self) -> &wstr {
        &self.original
    }

    /// Steps back onto the index before the current one, after the current
    /// item was deleted, so that the next search backwards finds the item
    /// that took its place. At the newest end it stays.
    pub fn prepare_to_search_after_deletion(&mut self) {
        self.current_index = self.current_index.saturating_sub(1);
        self.current_item = no_item();
    }

    /// Finds the next match in `direction`; returns whether one was found.
    /// Where none is, the search stands past the end it walked to.
    pub fn go_to_next_match(&mut self, direction: SearchDirection) -> bool {
        let mut index = self.current_index;
        loop {
            let next = match direction {
                SearchDirection::Backward => index.checked_add(1),
                SearchDirection::Forward => index.checked_sub(1),
            };
            let Some(next) = next else {
                return false;
            };
            index = next;
            let Some(item) = self.history.item_at_index(index) else {
                self.current_index = match direction {
                    SearchDirection::Backward => self.history.size() + 1,
                    SearchDirection::Forward => 0,
                };
                self.current_item = no_item();
                return false;
            };
            if !item.matches_search(&self.canonical, self.search_type, !self.ignores_case()) {
                continue;
            }
            if self.deduplicates() && !self.seen.insert(item.str().to_owned()) {
                continue;
            }
            self.current_item = item;
            self.current_index = index;
            return true;
        }
    }

    /// Moves towards newer items until `count` distinct commands lie
    /// between the old and the new index.
    pub fn search_forward(&mut self, count: usize) {
        while self.go_to_next_match(SearchDirection::Forward) && self.seen.len() <= count {}
        self.seen.clear();
    }

    /// The item found last: the empty item where none was.
    #[must_use]
    pub fn current_item(&self) -> &HistoryItem {
        &self.current_item
    }

    /// The search term as compared: lower case where case is ignored.
    #[must_use]
    pub fn canon_term(&self) -> &wstr {
        &self.canonical
    }

    /// The command found last: empty where none was.
    #[must_use]
    pub fn current_string(&self) -> &wstr {
        self.current_item.str()
    }

    /// The index of the item found last.
    #[must_use]
    pub fn current_index(&self) -> usize {
        self.current_index
    }

    /// Whether the search ignores case.
    #[must_use]
    pub fn ignores_case(&self) -> bool {
        self.flags.ignore_case
    }

    /// Whether the search finds each command once.
    fn deduplicates(&self) -> bool {
        !self.flags.no_dedup
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{HistorySearch, SearchDirection, SearchFlags, SearchType};
    use crate::history::History;
    use crate::prelude::*;

    /// The commands a search for `term` finds walking backwards.
    fn found(
        history: &Arc<History>,
        term: &str,
        search_type: SearchType,
        ignore_case: bool,
    ) -> Vec<String> {
        let mut search = HistorySearch::new_with(
            Arc::clone(history),
            WString::from(term),
            search_type,
            SearchFlags {
                ignore_case,
                no_dedup: false,
            },
            0,
        );
        let mut found = vec![];
        while search.go_to_next_match(SearchDirection::Backward) {
            found.push(search.current_string().to_string());
        }
        found
    }

    /// The items of fish's own test, added in this order.
    const ITEMS: [&str; 10] = [
        "Gamma", "beta", "BetA", "Beta", "alpha", "AlphA", "Alpha", "alph", "ALPH", "ZZZ",
    ];

    /// The items of [`ITEMS`] `holds` takes, newest first.
    fn expected(holds: fn(&str) -> bool) -> Vec<String> {
        ITEMS
            .iter()
            .rev()
            .filter(|item| holds(item))
            .map(|item| (*item).to_owned())
            .collect()
    }

    mod finding {
        use std::sync::Arc;

        use super::super::{HistorySearch, SearchDirection, SearchFlags, SearchType};
        use super::{ITEMS, expected, found};
        use crate::history::store::tests::{TestClock, history_in};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-307, REQ-SHELL-432, REQ-SHELL-433. Technique: decision-table.
        /// Oracle: fish 4.10.0's own test `test_history` and fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`--contains`, `--prefix`, `--exact`, `--case-sensitive`,
        /// newest to oldest).
        #[test]
        fn a_search_finds_newest_first_by_its_type_and_case() {
            let directory = crate::tests::prelude::scratch_directory();
            let clock = TestClock::new();
            let history = history_in("search", directory.path(), &clock);
            for item in ITEMS {
                history.add_commandline(WString::from(item));
            }
            assert_eq!(
                found(&history, "a", SearchType::Contains, false),
                expected(|item| item.contains('a'))
            );
            assert_eq!(
                found(&history, "AlPhA", SearchType::Contains, true),
                expected(|item| item.to_lowercase().contains("alpha"))
            );
            assert_eq!(
                found(&history, "be", SearchType::Prefix, false),
                expected(|item| item.starts_with("be"))
            );
            assert_eq!(
                found(&history, "be", SearchType::Prefix, true),
                expected(|item| item.to_lowercase().starts_with("be"))
            );
            assert_eq!(
                found(&history, "alph", SearchType::Exact, false),
                expected(|item| item == "alph")
            );
            assert_eq!(
                found(&history, "alph", SearchType::Exact, true),
                expected(|item| item.to_lowercase() == "alph")
            );
            history.remove(L!("Alpha"));
            assert_eq!(
                found(&history, "Alpha", SearchType::Exact, false),
                Vec::<String>::new()
            );
        }

        /// Verifies: REQ-SHELL-434. Technique: partition. Oracle: an invariant: a search finds each
        /// command once, at its newest place, unless it keeps duplicates.
        #[test]
        fn each_command_is_found_once_unless_the_search_keeps_duplicates() {
            let directory = crate::tests::prelude::scratch_directory();
            let clock = TestClock::new();
            let writer = history_in("dedup", directory.path(), &clock);
            for item in ["make", "ls", "make"] {
                writer.add_commandline(WString::from(item));
            }
            // The file holds `make` twice: a session's repeated command is
            // kept once in its memory, but appended where it repeats.
            clock.advance(1);
            let history = history_in("dedup", directory.path(), &clock);
            assert_eq!(history.size(), 3);
            assert_eq!(
                found(&history, "", SearchType::Contains, false),
                ["make", "ls"]
            );
            let mut search = HistorySearch::new_with(
                Arc::clone(&history),
                WString::new(),
                SearchType::Contains,
                SearchFlags {
                    ignore_case: false,
                    no_dedup: true,
                },
                0,
            );
            let mut all = 0;
            while search.go_to_next_match(SearchDirection::Backward) {
                all += 1;
            }
            assert_eq!(all, 3);
        }
    }

    mod walking {
        use std::sync::Arc;

        use super::super::{HistorySearch, SearchDirection, SearchFlags, SearchType};
        use crate::history::store::tests::{TestClock, history_in};
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-307. Technique: state-transition. Oracle: fish 4.10.0's manual, the
        /// interactive page (searchable history: up walks to older matches, down to newer) and an
        /// invariant: the index runs from 0 to one past the oldest.
        #[test]
        fn a_search_walks_back_past_the_oldest_and_forward_to_the_newest() {
            let directory = crate::tests::prelude::scratch_directory();
            let clock = TestClock::new();
            let history = history_in("walk", directory.path(), &clock);
            for item in ["one", "two", "three"] {
                history.add_commandline(WString::from(item));
            }
            let mut search = HistorySearch::new_with(
                Arc::clone(&history),
                WString::from("T"),
                SearchType::Contains,
                SearchFlags {
                    ignore_case: true,
                    no_dedup: true,
                },
                0,
            );
            assert_eq!(search.original_term(), "T");
            assert_eq!(search.canon_term(), "t");
            assert!(search.ignores_case());
            // Before any match it stands on the empty item.
            assert!(search.current_item().is_empty());
            assert!(!search.go_to_next_match(SearchDirection::Forward));

            assert!(search.go_to_next_match(SearchDirection::Backward));
            assert_eq!(
                (search.current_string(), search.current_index()),
                (L!("three"), 1)
            );
            assert!(search.go_to_next_match(SearchDirection::Backward));
            assert_eq!(
                (search.current_string(), search.current_index()),
                (L!("two"), 2)
            );
            // Past the oldest: no match, the index one past the end.
            assert!(!search.go_to_next_match(SearchDirection::Backward));
            assert_eq!(search.current_index(), 4);
            assert!(search.current_string().is_empty());
            // Forward from there to the newest, then past it to 0.
            assert!(search.go_to_next_match(SearchDirection::Forward));
            assert_eq!(search.current_string(), "two");
            assert!(search.go_to_next_match(SearchDirection::Forward));
            assert_eq!(search.current_string(), "three");
            assert!(!search.go_to_next_match(SearchDirection::Forward));
            assert_eq!(search.current_index(), 0);
        }

        /// Verifies: REQ-SHELL-307. Technique: boundary. Oracle: an invariant: a search never steps
        /// past the largest index.
        #[test]
        fn a_search_at_the_largest_index_finds_nothing_further_back() {
            let directory = crate::tests::prelude::scratch_directory();
            let clock = TestClock::new();
            let history = history_in("largest", directory.path(), &clock);
            history.add_commandline(WString::from("one"));
            let mut search = HistorySearch::new_with(
                history,
                WString::new(),
                SearchType::Contains,
                SearchFlags::default(),
                usize::MAX,
            );
            assert!(!search.go_to_next_match(SearchDirection::Backward));
            assert_eq!(search.current_index(), usize::MAX);
        }

        /// Verifies: REQ-SHELL-306. Technique: state-transition. Oracle: fish 4.10.0's manual, the
        /// interactive page (a match deleted during a history search) and an invariant: the next
        /// match is the item that took its place.
        #[test]
        fn after_a_deletion_the_search_finds_the_item_that_took_its_place() {
            let directory = crate::tests::prelude::scratch_directory();
            let clock = TestClock::new();
            let history = history_in("deletion", directory.path(), &clock);
            for item in ["a1", "a2", "a3"] {
                history.add_commandline(WString::from(item));
            }
            let mut search = HistorySearch::new_with(
                Arc::clone(&history),
                WString::from("a"),
                SearchType::Prefix,
                SearchFlags::default(),
                0,
            );
            assert!(search.go_to_next_match(SearchDirection::Backward));
            assert!(search.go_to_next_match(SearchDirection::Backward));
            assert_eq!(search.current_string(), "a2");
            history.remove(L!("a2"));
            search.prepare_to_search_after_deletion();
            assert!(search.current_item().is_empty());
            assert!(search.go_to_next_match(SearchDirection::Backward));
            assert_eq!(search.current_string(), "a1");
            // At the newest end, stepping back stays at 0.
            let mut fresh = HistorySearch::new_with(
                history,
                WString::new(),
                SearchType::Contains,
                SearchFlags::default(),
                0,
            );
            fresh.prepare_to_search_after_deletion();
            assert_eq!(fresh.current_index(), 0);
        }

        /// Verifies: REQ-SHELL-307. Technique: scenario. Oracle: an invariant: a search forward by
        /// n passes n distinct commands.
        #[test]
        fn searching_forward_by_a_count_passes_that_many_distinct_commands() {
            let directory = crate::tests::prelude::scratch_directory();
            let clock = TestClock::new();
            let history = history_in("forward", directory.path(), &clock);
            for item in ["one", "two", "three", "four"] {
                history.add_commandline(WString::from(item));
            }
            let mut search = HistorySearch::new_with(
                history,
                WString::new(),
                SearchType::Contains,
                SearchFlags::default(),
                5,
            );
            // "one" is the first distinct command passed, "two" the second.
            search.search_forward(1);
            assert_eq!(search.current_string(), "two");
            assert_eq!(search.current_index(), 3);
        }
    }
}
