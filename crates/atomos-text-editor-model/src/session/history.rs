// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-session.c`, `src/editor-document.c`; ported to
//! Rust, kept in the session's file with five of upstream's defects mended.
//!
//! The documents a person opened, most recently visited first: upstream's
//! `recently-used.xbel` (`editor_session_update_recent_worker`,
//! src/editor-session.c:1105), and what upstream kept of each file in GIO's
//! metadata (`metadata::gte-cursor`, `metadata::gte-syntax`,
//! `metadata::gte-spelling`, src/editor-document.c:39), which only a
//! running gvfs metadata daemon stores.
//!
//! Upstream's history went wrong in five ways, each mended here:
//!
//! - a document visited again in a session kept the time of its first
//!   visit: `_editor_session_document_seen` inserted a new copy of the
//!   file into a hash table that already held one, and `g_hash_table_insert`
//!   keeps the old key and frees the new one with the time attached to it
//!   (src/editor-session.c:2197), so a document used all afternoon stayed
//!   below one opened once after it;
//! - the history was cut to `MAX_BOOKMARKS` before the session's documents
//!   were added (src/editor-session.c:1139-1184), so it held a thousand
//!   and every document of the session besides;
//! - a document forgotten stayed forgotten for the rest of the session,
//!   since the set of forgotten files was applied after the visited ones at
//!   every save and never emptied (src/editor-session.c:1186-1194, 2420),
//!   though the person opened it again;
//! - clearing the history emptied the file and the list, but not the
//!   session's visited documents, which the next save wrote back
//!   (`_editor_session_clear_history`, src/editor-session.c:2514);
//! - a document's cursor, highlighting and spelling language were kept by
//!   the gvfs metadata daemon, so without one -- in a sandbox, on a
//!   system without gvfs -- none was kept at all. Here they are kept with
//!   the document's visit, and go with it when the history is cleared.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use serde::{Deserialize, Serialize};

use super::Error;
use super::identifiers::{Language, SpellingLanguage, Uri};
use super::windows::Position;

/// The most documents the history keeps: upstream's `MAX_BOOKMARKS`
/// (src/editor-session.c:36). A visit beyond it forgets the document
/// visited longest ago.
pub const MOST_RECENTS: usize = 1000;

/// A document the person opened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recent {
    /// The document's file.
    pub uri: Uri,
    /// When the document was last loaded, saved or closed, in seconds since
    /// the Unix epoch.
    pub visited: i64,
    /// Where the cursor was when the document was last saved or closed.
    pub cursor: Option<Position>,
    /// The highlighting the person chose for the document.
    pub language: Option<Language>,
    /// The language the person chose to check the document's spelling in.
    pub spelling: Option<SpellingLanguage>,
}

/// The documents a person opened: each file once, most recently visited
/// first, at most [`MOST_RECENTS`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct History {
    /// The documents, most recently visited first; of two visited in the
    /// same second, the one recorded later first.
    recents: Vec<Recent>,
}

impl History {
    /// A history of no documents.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that a document was loaded, saved or closed at a time, in
    /// seconds since the Unix epoch: it moves to the place its time gives
    /// it -- the front, unless the clock was set back -- with what was
    /// remembered of it, or joins the history there; where the history then
    /// holds more than [`MOST_RECENTS`], the document visited longest ago
    /// is forgotten.
    pub fn visit(&mut self, uri: &Uri, at: i64) {
        let recent = match self.recents.iter().position(|recent| &recent.uri == uri) {
            Some(position) => {
                let mut recent = self.recents.remove(position);
                recent.visited = at;
                recent
            }
            None => Recent {
                uri: uri.clone(),
                visited: at,
                cursor: None,
                language: None,
                spelling: None,
            },
        };
        let place = self.recents.partition_point(|earlier| earlier.visited > at);
        self.recents.insert(place, recent);
        self.recents.truncate(MOST_RECENTS);
    }

    /// Remembers where a document's cursor was; whether the history holds
    /// the document.
    pub fn remember_cursor(&mut self, uri: &Uri, cursor: Position) -> bool {
        let Some(recent) = self.recent_mut(uri) else {
            return false;
        };
        recent.cursor = Some(cursor);
        true
    }

    /// Remembers the highlighting a person chose for a document, or that
    /// they took their choice back; whether the history holds the document.
    pub fn remember_language(&mut self, uri: &Uri, language: Option<Language>) -> bool {
        let Some(recent) = self.recent_mut(uri) else {
            return false;
        };
        recent.language = language;
        true
    }

    /// Remembers the language a person chose to check a document's spelling
    /// in; whether the history holds the document.
    pub fn remember_spelling(&mut self, uri: &Uri, spelling: Option<SpellingLanguage>) -> bool {
        let Some(recent) = self.recent_mut(uri) else {
            return false;
        };
        recent.spelling = spelling;
        true
    }

    /// Forgets a document, and returns what was remembered of it.
    pub fn forget(&mut self, uri: &Uri) -> Option<Recent> {
        let position = self.recents.iter().position(|recent| &recent.uri == uri)?;
        Some(self.recents.remove(position))
    }

    /// Forgets every document (upstream's "Clear History"; drafts, which
    /// hold unsaved text, are not part of the history).
    pub fn clear(&mut self) {
        self.recents.clear();
    }

    /// What is remembered of a document.
    #[must_use]
    pub fn get(&self, uri: &Uri) -> Option<&Recent> {
        self.recents.iter().find(|recent| &recent.uri == uri)
    }

    /// The documents, most recently visited first.
    pub fn iter(&self) -> std::slice::Iter<'_, Recent> {
        self.recents.iter()
    }

    /// How many documents the history holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.recents.len()
    }

    /// Whether the history holds no document.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.recents.is_empty()
    }

    /// The documents as a slice, for the session's writer.
    pub(super) fn as_slice(&self) -> &[Recent] {
        &self.recents
    }

    /// The history a file holds, where it holds each file once, by
    /// descending time and at most [`MOST_RECENTS`].
    pub(super) fn of(recents: Vec<Recent>) -> Result<Self, Error> {
        if recents.len() > MOST_RECENTS {
            return Err(Error::TooManyRecents {
                count: recents.len(),
            });
        }
        if let Some(position) = recents
            .windows(2)
            .position(|pair| pair[0].visited < pair[1].visited)
        {
            // The later of the pair, counted from 1.
            return Err(Error::Unordered {
                position: position + 2,
            });
        }
        let mut seen = BTreeMap::new();
        for (second, recent) in (1..).zip(&recents) {
            match seen.entry(&recent.uri) {
                Entry::Occupied(first) => {
                    return Err(Error::RecentTwice {
                        first: *first.get(),
                        second,
                    });
                }
                Entry::Vacant(place) => {
                    place.insert(second);
                }
            }
        }
        Ok(Self { recents })
    }

    /// The document of a URI, to change what is remembered of it.
    fn recent_mut(&mut self, uri: &Uri) -> Option<&mut Recent> {
        self.recents.iter_mut().find(|recent| &recent.uri == uri)
    }
}

impl<'a> IntoIterator for &'a History {
    type Item = &'a Recent;
    type IntoIter = std::slice::Iter<'a, Recent>;

    fn into_iter(self) -> Self::IntoIter {
        self.recents.iter()
    }
}
