// SPDX-License-Identifier: Apache-2.0

//! What another browser kept, read once to be taken over: bookmarks from a
//! Netscape bookmark file ([`crate::bookmarks::netscape`]), and bookmarks
//! and history from a GNOME Web profile ([`gnome_web`]).
//!
//! An import reads addresses as the text the other browser kept. Each is
//! made canonical by the engine -- the browser's one URL parser -- before
//! it is bookmarked or recorded: the surface hands the text to the engine,
//! which answers with the canonical address and its origin
//! ([`crate::address::Address`]), or refuses it. So an import is two
//! steps, the reading here and the taking over in
//! [`crate::bookmarks::Bookmarks::add_imported`] and
//! [`Visit::recorded`].

pub mod gnome_web;
pub mod gvdb;
pub mod sqlite;

use crate::address::Address;
use crate::history::{self, Transition};
use crate::moment::Moment;

/// A bookmark as another browser kept it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bookmark {
    /// Its address, as the other browser wrote it.
    pub address: String,
    /// Its title, none where it had none.
    pub title: Option<String>,
    /// Its tags' names, in the order read.
    pub tags: Vec<String>,
    /// When it was added, none where that is not known.
    pub added: Option<Moment>,
}

/// A visit as another browser kept it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Visit {
    /// The page's address, as the other browser wrote it.
    pub address: String,
    /// The page's title, none where it had none.
    pub title: Option<String>,
    /// When.
    pub at: Moment,
    /// How it came about, as far as the other browser said.
    pub transition: Transition,
}

impl Visit {
    /// The visit for the history, at `address`, the canonical form the
    /// engine gave of this visit's.
    #[must_use]
    pub fn recorded(&self, address: Address) -> history::Visit {
        history::Visit::new(address, self.title.clone(), self.at, self.transition)
    }
}
