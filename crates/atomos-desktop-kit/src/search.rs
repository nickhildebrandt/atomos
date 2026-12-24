// SPDX-License-Identifier: Apache-2.0

//! A search entry's search and what its keys ask, in one order (the
//! desktop's rulebook, R23.4: Enter acts on what is typed).
//!
//! GTK emits a search entry's `search-changed` a delay after the last key
//! (its `search-delay`, 150 ms), and its `activate`, `next-match` and
//! `previous-match` at once, and none of them brings a search that waits
//! forward: an app that searches on the first and acts on the results at
//! the others acts, after a key quicker than the delay, on a result of
//! what was searched before -- or on none where that found none (GTK 4.18,
//! measured on Weather's places 2026-12-23: "Bergen" typed and Enter
//! pressed in one turn picked nothing). A [`Search`] searches what is
//! typed, where it was not searched yet, before Enter or a match's key
//! acts, and a `search-changed` that comes after for the text searched
//! already asks nothing again. It is the one way an entry's search is
//! joined: the lint stage's rule R23.4 holds every crate to it.

use std::cell::RefCell;
use std::rc::Rc;

use gtk::prelude::*;

/// What a search entry searched last, and how it searches.
struct Searches {
    /// The text searched last; none before the first search.
    searched: RefCell<Option<String>>,
    /// The app's search.
    search: Box<dyn Fn(&str)>,
}

impl Searches {
    /// Searches `text` where it is not the text searched last.
    fn search(&self, text: &str) {
        if self.searched.borrow().as_deref() == Some(text) {
            return;
        }
        self.searched.replace(Some(text.to_owned()));
        (self.search)(text);
    }
}

/// A search entry joined to the app's search: what it searched last, and
/// the entry. The entry's handlers hold what was searched, not the entry
/// or this, so that no cycle keeps the entry.
pub struct Search {
    /// What was searched, and how.
    searches: Rc<Searches>,
    /// The entry.
    entry: gtk::SearchEntry,
}

impl std::fmt::Debug for Search {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Search")
            .field("searched", &self.searches.searched.borrow())
            .field("entry", &self.entry)
            .finish_non_exhaustive()
    }
}

impl Search {
    /// Joins `entry` to the app's `search`, which `entry` calls with its
    /// text as GTK says it changed.
    pub fn new(entry: &gtk::SearchEntry, search: impl Fn(&str) + 'static) -> Self {
        let searches = Rc::new(Searches {
            searched: RefCell::new(None),
            search: Box::new(search),
        });
        let changed = Rc::clone(&searches);
        entry.connect_search_changed(move |entry| changed.search(&entry.text()));
        Self {
            searches,
            entry: entry.clone(),
        }
    }

    /// Searches what the entry holds, where it was not searched yet: for a
    /// text the app sets in the entry and acts on at once.
    pub fn search_typed(&self) {
        self.searches.search(&self.entry.text());
    }

    /// Calls `act` at an Enter in the entry, once what is typed is searched.
    pub fn on_enter(&self, act: impl Fn() + 'static) {
        let searches = Rc::clone(&self.searches);
        self.entry.connect_activate(move |entry| {
            searches.search(&entry.text());
            act();
        });
    }

    /// Calls `act` as the entry asks for the next match (`Ctrl+G`, or a
    /// key the app binds to it), once what is typed is searched.
    pub fn on_next_match(&self, act: impl Fn() + 'static) {
        let searches = Rc::clone(&self.searches);
        self.entry.connect_next_match(move |entry| {
            searches.search(&entry.text());
            act();
        });
    }

    /// Calls `act` as the entry asks for the previous match
    /// (`Shift+Ctrl+G`, or a key the app binds to it), once what is typed
    /// is searched.
    pub fn on_previous_match(&self, act: impl Fn() + 'static) {
        let searches = Rc::clone(&self.searches);
        self.entry.connect_previous_match(move |entry| {
            searches.search(&entry.text());
            act();
        });
    }
}
