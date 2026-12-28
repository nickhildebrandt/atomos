// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Text Editor keeps between runs: its windows and their pages,
//! the drafts of unsaved documents, and the documents a person opened, in
//! one JSON document the program writes atomically (`session.json` in the
//! program's data directory, beside the drafts directory). Ported from GNOME
//! Text Editor 51.0's src/editor-session.c, with the order of the open
//! popover from src/editor-sidebar-model.c and src/editor-sidebar-item.c,
//! and the drafts' and the metadata's handling from src/editor-document.c.
//!
//! Upstream kept this in four places: the windows and drafts in
//! `session.gvariant`, a `GVariant` dictionary of version 1; the documents
//! opened in a `recently-used.xbel` of its own (`GBookmarkFile`); each
//! file's cursor, highlighting and spelling language in GIO metadata, which
//! only a running gvfs metadata daemon stores; and the drafts' text in the
//! drafts directory, one file a draft, named by its identifier. Here the
//! first three are one [`State`], read by [`read`] and written by
//! [`State::json`], and only the drafts' text stays in files of its own.
//!
//! # The document
//!
//! ```json
//! {
//!   "shutdown": true,
//!   "default_window_size": { "width": 900, "height": 700 },
//!   "windows": [
//!     {
//!       "size": { "width": 900, "height": 700 },
//!       "maximised": false,
//!       "active": true,
//!       "folder": "file:///home/ada/project",
//!       "pages": [
//!         {
//!           "uri": "file:///home/ada/notes.md",
//!           "draft": "4f9ae3c2-8d1b-4e63-a0f5-0c2b7d1e9a44",
//!           "encoding": "UTF-8",
//!           "language": { "id": "markdown" },
//!           "selection": {
//!             "insert": { "line": 3, "column": 4 },
//!             "bound": { "line": 3, "column": 4 }
//!           },
//!           "active": true
//!         }
//!       ]
//!     }
//!   ],
//!   "drafts": [
//!     {
//!       "id": "0b8c4c56-2a9e-4d1f-9b3e-6f7a8c9d0e1f",
//!       "title": "Shopping list",
//!       "uri": null,
//!       "stashed": 1765000000,
//!       "remnant": false,
//!       "codes": false
//!     }
//!   ],
//!   "history": [
//!     {
//!       "uri": "file:///home/ada/notes.md",
//!       "visited": 1765000100,
//!       "cursor": { "line": 3, "column": 4 },
//!       "language": "plain",
//!       "spelling": "en_GB"
//!     }
//!   ]
//! }
//! ```
//!
//! Every field is written, an absent value as `null`; a field the format
//! does not name is refused. The document carries no version or format
//! number: none is written before 1.0 (Q-535), there is no other writer,
//! and before 1.0 no older format to read. The program
//! starts with an empty session where [`read`] refuses one, and keeps the
//! refused file aside rather than writing over it, which upstream did not
//! (a damaged `recently-used.xbel` was replaced by the session's documents,
//! src/editor-session.c:1132).
//!
//! # Bounds
//!
//! A file longer than [`LARGEST_FILE`] is not read. It holds at most
//! [`MOST_WINDOWS`] windows, [`MOST_PAGES`] pages in all of them,
//! [`MOST_DRAFTS`] drafts and [`MOST_RECENTS`] documents of the history;
//! each word is bounded by its type ([`LONGEST_URI`], [`LONGEST_TITLE`],
//! [`LONGEST_ENCODING`], [`LONGEST_LANGUAGE`]) and a window's size by
//! [`LARGEST_WINDOW`]. [`LARGEST_FILE`] is computed from those, so that
//! every session [`State::json`] writes is one [`read`] reads.
//!
//! # What is decided here
//!
//! Which windows a start restores and in which order
//! ([`State::restoration`]), which files of the drafts directory are no
//! draft's ([`State::unused_drafts`]), what the open popover lists and in
//! which order ([`State::items`]), whether its history may be cleared
//! ([`State::can_clear_history`]), what is forgotten ([`State::forget`]),
//! and which languages the language dialog offers first
//! ([`frequent_languages`]).

mod drafts;
mod history;
mod identifiers;
mod windows;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub use drafts::{Draft, Drafts, Full, MOST_DRAFTS};
pub use history::{History, MOST_RECENTS, Recent};
pub use identifiers::{
    DraftId, Encoding, LONGEST_ENCODING, LONGEST_LANGUAGE, LONGEST_TITLE, LONGEST_URI, Language,
    LanguageId, Malformed, SpellingLanguage, Title, Uri,
};
pub use windows::{LARGEST_WINDOW, Page, Position, Selection, Size, Window};

/// The session's file name in the program's data directory.
pub const FILE_NAME: &str = "session.json";

/// The drafts directory's name in the program's data directory; a draft's
/// file in it is named by [`DraftId::file_name`].
pub const DRAFTS_DIRECTORY: &str = "drafts";

/// How the name begins that the program writes a draft's new content under
/// where it is written under one -- on a file system without unnamed
/// files, or killed between its two names -- before it takes the draft's:
/// this prefix and 16 lowercase hexadecimal digits, which the drafts'
/// sweep deletes ([`State::unused_drafts`]).
pub const DRAFT_STAGING: &str = ".atomos-draft-";

/// The number of hexadecimal digits after [`DRAFT_STAGING`]: 64 random
/// bits.
const STAGING_DIGITS: usize = 16;

/// The most windows a session holds. Upstream kept any number; a person
/// works in far fewer than sixty-four.
pub const MOST_WINDOWS: usize = 64;

/// The most pages a session holds, in all its windows together: each page
/// is a document the program opens again at its start.
pub const MOST_PAGES: usize = 1024;

/// What a page, a draft, a document of the history or a window writes
/// besides its words, in bytes, at most: the names of its fields, their
/// numbers, the punctuation and the indentation of a pretty-printed
/// document.
const FIELDS_AROUND: usize = 1024;

/// How many bytes JSON writes a byte of a title as, at most: a control
/// character is written `\u00XX`.
const ESCAPED: usize = 6;

/// The length of a draft identifier, in bytes.
const DRAFT_ID_BYTES: usize = 36;

/// The largest session file read, in bytes: the largest session
/// [`State::json`] writes, every count and every word at its bound, some
/// 45 MiB. A person's session is a few kibibytes.
pub const LARGEST_FILE: usize = FIELDS_AROUND
    + MOST_WINDOWS * FIELDS_AROUND
    + MOST_PAGES
        * (LONGEST_URI + DRAFT_ID_BYTES + LONGEST_ENCODING + LONGEST_LANGUAGE + FIELDS_AROUND)
    + MOST_DRAFTS * (DRAFT_ID_BYTES + ESCAPED * LONGEST_TITLE + LONGEST_URI + FIELDS_AROUND)
    + MOST_RECENTS * (LONGEST_URI + 2 * LONGEST_LANGUAGE + FIELDS_AROUND);

/// A session that could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file is longer than a session can be.
    #[error("the session is {length} bytes long, longer than the {LARGEST_FILE} a session can be")]
    TooLarge {
        /// The file's length in bytes.
        length: usize,
    },
    /// The file is no JSON document of the session's form: said by what
    /// JSON's reader found and where, by line and column, never by its
    /// text, which quotes the value it refused -- a title, a document's
    /// URI: the person's content, which no journal entry holds
    /// (CONTRIBUTING §12d). (Writing a session, which cannot fail so,
    /// would say the same.)
    #[error(
        "the session is not JSON of the session's form: {fault}, at line {line}, column {column}"
    )]
    Json {
        /// What JSON's reader found, in the one wording
        /// (`atomos_json::Error::fault`).
        fault: &'static str,
        /// The line, from 1.
        line: usize,
        /// The column, as JSON's reader counts it: from 1, and 0 where a
        /// line ends before its first character.
        column: usize,
    },
    /// The session holds more windows than a session can.
    #[error("the session holds {count} windows, more than the {MOST_WINDOWS} it can")]
    TooManyWindows {
        /// How many windows it holds.
        count: usize,
    },
    /// The session holds more pages than a session can.
    #[error("the session holds {count} pages, more than the {MOST_PAGES} it can")]
    TooManyPages {
        /// How many pages its windows hold together.
        count: usize,
    },
    /// The session lists more drafts than a session can.
    #[error("the session lists {count} drafts, more than the {MOST_DRAFTS} it can")]
    TooManyDrafts {
        /// How many drafts it lists.
        count: usize,
    },
    /// The history holds more documents than a history can.
    #[error("the history holds {count} documents, more than the {MOST_RECENTS} it can")]
    TooManyRecents {
        /// How many documents it holds.
        count: usize,
    },
    /// More than one window says it was the one in front.
    #[error("windows {first} and {second} both say they were in front")]
    ActiveWindows {
        /// The first window that says so, counted from 1.
        first: usize,
        /// The second, counted from 1.
        second: usize,
    },
    /// More than one page of a window says it was the one shown.
    #[error("window {window} shows two pages, {first} and {second}")]
    ActivePages {
        /// The window, counted from 1.
        window: usize,
        /// The first page that says so, counted from 1.
        first: usize,
        /// The second, counted from 1.
        second: usize,
    },
    /// Two pages keep their text in one draft, and would write over each
    /// other's.
    #[error("two pages keep their text in the draft {id}")]
    PagesShareDraft {
        /// The draft.
        id: DraftId,
    },
    /// The drafts list one identifier twice.
    #[error("the drafts list {id} twice")]
    DraftTwice {
        /// The identifier.
        id: DraftId,
    },
    /// The history holds one file twice: said by the documents' positions,
    /// never by the file's URI, the person's content (CONTRIBUTING §12d).
    #[error("documents {first} and {second} of the history are one file")]
    RecentTwice {
        /// The first document of the file, counted from 1.
        first: usize,
        /// The second, counted from 1.
        second: usize,
    },
    /// The history is not ordered by the time of its visits.
    #[error("document {position} of the history was visited later than the one before it")]
    Unordered {
        /// The document's position in the history, counted from 1.
        position: usize,
    },
}

impl From<atomos_json::Error> for Error {
    /// What JSON's reader found and where, without its text.
    fn from(error: atomos_json::Error) -> Self {
        Self::Json {
            fault: error.fault(),
            line: error.line(),
            column: error.column(),
        }
    }
}

/// What the Text Editor keeps between runs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    /// The windows, in the order they were opened.
    pub windows: Vec<Window>,
    /// The size a new window is given, where one is known: the size of the
    /// last window closed.
    pub default_window_size: Option<Size>,
    /// The drafts the open popover offers to reopen.
    pub drafts: Drafts,
    /// The documents the person opened.
    pub history: History,
    /// Whether the program ended as it should when it wrote the session; a
    /// session written while it ran says no, so that the next start after
    /// a crash restores the drafts it left.
    pub shutdown: bool,
}

/// What a start restores of a session: which windows to open, in which
/// order, and the size a new window is given.
///
/// The program opens each window at its size, maximised where it was, and
/// in it each page whose file exists or which has no file, raising the
/// page [`Window::active_page`] names. A window none of whose pages could be
/// opened is given a new draft, as is a start that restores no window.
/// Upstream gave the new draft only to the first such window -- it asked
/// whether the session had any page yet, not whether the window had
/// (src/editor-session.c:1857) -- and left the others empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restoration<'a> {
    /// The windows to open, in the order to open them: each window with a
    /// page, the one that was in front last, so that it is in front again.
    /// Upstream wrote which window was in front (src/editor-session.c:227)
    /// and never read it.
    pub windows: Vec<&'a Window>,
    /// The size a new window is given.
    pub default_window_size: Option<Size>,
}

/// An entry of the open popover's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item<'a> {
    /// A draft of unsaved text.
    Draft(&'a Draft),
    /// A document of the history.
    Recent(&'a Recent),
}

impl Item<'_> {
    /// The time the entry is sorted by, in seconds since the Unix epoch:
    /// when a draft was stashed, or a document visited.
    #[must_use]
    pub fn age(&self) -> i64 {
        match self {
            Self::Draft(draft) => draft.stashed,
            Self::Recent(recent) => recent.visited,
        }
    }

    /// The entry's file, where it has one.
    #[must_use]
    pub fn uri(&self) -> Option<&Uri> {
        match self {
            Self::Draft(draft) => draft.uri.as_ref(),
            Self::Recent(recent) => Some(&recent.uri),
        }
    }

    /// Whether the entry holds unsaved text, which upstream's list marks
    /// and its "Clear History" keeps (`_editor_sidebar_item_get_is_modified`,
    /// src/editor-sidebar-item.c:472): a draft does, a document of the
    /// history does not.
    #[must_use]
    pub fn is_modified(&self) -> bool {
        matches!(self, Self::Draft(_))
    }
}

/// Reads a session file.
///
/// # Errors
///
/// The file is longer than [`LARGEST_FILE`], is no JSON document of the
/// session's form, or holds more than a session can,
/// one draft for two pages, two windows or two pages of a window in front,
/// a draft or a document twice, or a history out of order.
pub fn read(bytes: &[u8]) -> Result<State, Error> {
    if bytes.len() > LARGEST_FILE {
        return Err(Error::TooLarge {
            length: bytes.len(),
        });
    }
    let written: Written = atomos_json::from_slice(bytes)?;
    check_windows(&written.windows)?;
    Ok(State {
        windows: written.windows,
        default_window_size: written.default_window_size,
        drafts: Drafts::of(written.drafts)?,
        history: History::of(written.history)?,
        shutdown: written.shutdown,
    })
}

/// A session as the file holds it, before its lists are held to their
/// bounds.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    /// Whether the program ended as it should.
    shutdown: bool,
    /// The size a new window is given.
    default_window_size: Option<Size>,
    /// The windows.
    windows: Vec<Window>,
    /// The drafts.
    drafts: Vec<Draft>,
    /// The history.
    history: Vec<Recent>,
}

/// A session as [`State::json`] writes it, in the order of [`Written`].
#[derive(Debug, Serialize)]
struct Writing<'a> {
    /// Whether the program ended as it should.
    shutdown: bool,
    /// The size a new window is given.
    default_window_size: Option<Size>,
    /// The windows.
    windows: &'a [Window],
    /// The drafts.
    drafts: &'a [Draft],
    /// The history.
    history: &'a [Recent],
}

/// Holds windows to the bounds and to what a session can mean: at most
/// [`MOST_WINDOWS`] of them and [`MOST_PAGES`] pages, one window in front,
/// one page shown in each, each draft kept by one page.
fn check_windows(windows: &[Window]) -> Result<(), Error> {
    if windows.len() > MOST_WINDOWS {
        return Err(Error::TooManyWindows {
            count: windows.len(),
        });
    }
    let pages: usize = windows.iter().map(|window| window.pages.len()).sum();
    if pages > MOST_PAGES {
        return Err(Error::TooManyPages { count: pages });
    }
    if let [first, second, ..] = positions(windows.iter().map(|window| window.active))[..] {
        return Err(Error::ActiveWindows { first, second });
    }
    let mut drafts = BTreeSet::new();
    for (position, window) in (1..).zip(windows) {
        if let [first, second, ..] = positions(window.pages.iter().map(|page| page.active))[..] {
            return Err(Error::ActivePages {
                window: position,
                first,
                second,
            });
        }
        if let Some(page) = window.pages.iter().find(|page| !drafts.insert(&page.draft)) {
            return Err(Error::PagesShareDraft {
                id: page.draft.clone(),
            });
        }
    }
    Ok(())
}

/// The positions of the true values, counted from 1 as an error says
/// them.
fn positions(flags: impl Iterator<Item = bool>) -> Vec<usize> {
    (1..)
        .zip(flags)
        .filter(|&(_, flag)| flag)
        .map(|(position, _)| position)
        .collect()
}

impl State {
    /// The session as its file holds it: a pretty-printed JSON document,
    /// which [`read`] reads back to the same session.
    ///
    /// # Errors
    ///
    /// The windows hold more than a session can, one draft for two pages,
    /// or two windows or two pages of a window in front: a session [`read`]
    /// would refuse, which is not written.
    pub fn json(&self) -> Result<Vec<u8>, Error> {
        check_windows(&self.windows)?;
        let writing = Writing {
            shutdown: self.shutdown,
            default_window_size: self.default_window_size,
            windows: &self.windows,
            drafts: self.drafts.as_slice(),
            history: self.history.as_slice(),
        };
        // atomos-json fails to write only a map whose keys are not strings
        // and a value whose own serialiser fails; the session holds
        // neither, so this answers its bytes, and the conversion is the
        // reader's.
        atomos_json::to_vec_pretty(&writing).map_err(Error::from)
    }

    /// The session without its history, for a person whose privacy setting
    /// says not to remember recent files (`remember-recent-files` of
    /// `org.gnome.desktop.privacy`): the program writes this, and keeps
    /// its history in memory for the rest of the run, as upstream deleted
    /// its `recently-used.xbel` at every save then and still listed the
    /// session's documents (src/editor-session.c:1120). What was
    /// remembered of each document -- its cursor, its highlighting, its
    /// spelling language -- goes with the history.
    #[must_use]
    pub fn without_history(&self) -> Self {
        Self {
            history: History::new(),
            ..self.clone()
        }
    }

    /// What a start restores: the windows, where the person's setting says
    /// to restore the session (`restore-session`) or the program did not
    /// end as it should, which a session always restores, so that the
    /// drafts of a crash are found again (src/editor-session.c:1808); and
    /// the size a new window is given, which a window without pages sets,
    /// as upstream's did, since such a window held nothing but an empty
    /// draft (src/editor-session.c:1870). A window with a folder and no
    /// pages holds its folder, and is restored.
    #[must_use]
    pub fn restoration(&self, restore_session: bool) -> Restoration<'_> {
        if !restore_session && self.shutdown {
            return Restoration {
                windows: Vec::new(),
                default_window_size: self.default_window_size,
            };
        }
        let (mut windows, pageless): (Vec<&Window>, Vec<&Window>) = self
            .windows
            .iter()
            .partition(|window| !window.pages.is_empty() || window.folder.is_some());
        if let Some(front) = windows.iter().position(|window| window.active) {
            let window = windows.remove(front);
            windows.push(window);
        }
        let default_window_size = match pageless.last() {
            Some(window) => window.size,
            None => self.default_window_size,
        };
        Restoration {
            windows,
            default_window_size,
        }
    }

    /// The files of the drafts directory no draft of the session needs,
    /// which the program deletes: the drafts, by their identifier's form,
    /// that the session lists neither as a draft nor as a page's, whether
    /// or not the start restores the page; and what a draft's write a
    /// crash cut short left ([`DRAFT_STAGING`] and 16 lowercase hexadecimal
    /// digits), no write running while the directory is listed. A file of
    /// any other name is no draft's and is left alone -- upstream deleted
    /// every name it did not know
    /// (src/editor-session.c:1890).
    ///
    /// The program lists the directory before it makes a document of its
    /// own, so that no draft it writes later is among the names. Upstream
    /// deleted only at a start that restored the session
    /// (src/editor-session.c:1817, 1890), so with `restore-session` off a
    /// draft the person forgot from the open popover stayed on the disk for
    /// good.
    #[must_use]
    pub fn unused_drafts<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Vec<&'n str> {
        let kept: BTreeSet<&str> = self
            .drafts
            .iter()
            .map(|draft| draft.id.file_name())
            .chain(
                self.windows
                    .iter()
                    .flat_map(|window| &window.pages)
                    .map(|page| page.draft.file_name()),
            )
            .collect();
        names
            .into_iter()
            .filter(|name| {
                let draft = name.parse::<DraftId>().is_ok() && !kept.contains(name);
                draft || staged(name)
            })
            .collect()
    }

    /// The open popover's list: the drafts and the documents of the history
    /// that no open page shows, newest first.
    ///
    /// A document with a draft is listed once, as its first draft, as
    /// upstream listed it (`editor_sidebar_model_constructed` and
    /// `editor_sidebar_model_load_recent_cb`,
    /// src/editor-sidebar-model.c:444, 365). Entries of one age keep the
    /// order of the drafts, then of the history -- upstream sorted by age
    /// alone (`_editor_sidebar_item_compare`, src/editor-sidebar-item.c:667),
    /// leaving such ties to the order of insertion.
    #[must_use]
    pub fn items(&self, open_uris: &[&Uri], open_drafts: &[&DraftId]) -> Vec<Item<'_>> {
        let open_uris: BTreeSet<&Uri> = open_uris.iter().copied().collect();
        let open_drafts: BTreeSet<&DraftId> = open_drafts.iter().copied().collect();
        let mut listed_uris = BTreeSet::new();
        let mut items = Vec::new();
        for draft in &self.drafts {
            if open_drafts.contains(&draft.id) {
                continue;
            }
            if let Some(uri) = &draft.uri
                && (open_uris.contains(uri) || !listed_uris.insert(uri))
            {
                continue;
            }
            items.push(Item::Draft(draft));
        }
        for recent in &self.history {
            if !open_uris.contains(&recent.uri) && !listed_uris.contains(&recent.uri) {
                items.push(Item::Recent(recent));
            }
        }
        items.sort_by_key(|item| std::cmp::Reverse(item.age()));
        items
    }

    /// Whether the open popover's "Clear History" has anything to clear:
    /// whether it lists a document without unsaved text
    /// (`editor_session_recents_items_changed_cb`,
    /// src/editor-session.c:1902).
    #[must_use]
    pub fn can_clear_history(&self, open_uris: &[&Uri], open_drafts: &[&DraftId]) -> bool {
        self.items(open_uris, open_drafts)
            .iter()
            .any(|item| !item.is_modified())
    }

    /// Forgets an entry of the open popover (upstream's
    /// `_editor_session_forget`): its file from the history, and its draft
    /// from the drafts, which is returned so that the program deletes its
    /// file now rather than at the next start.
    pub fn forget(&mut self, uri: Option<&Uri>, draft: Option<&DraftId>) -> Option<Draft> {
        if let Some(uri) = uri {
            self.history.forget(uri);
        }
        draft.and_then(|id| self.drafts.remove(id))
    }
}

/// The languages the language dialog offers first, most often used first:
/// the languages of the open pages and of the history's documents, each
/// named once for every document of it (upstream's
/// `editor_session_list_recent_syntaxes`, src/editor-session.c:2636, whose
/// program guesses a document's language from its file's name). Languages
/// used equally often stand in the order of their identifiers.
///
/// Upstream sorted the least used first (`sort_languages`,
/// src/editor-session.c:2618, answers -1 for the smaller count), and ties
/// in the order of a hash table.
#[must_use]
pub fn frequent_languages<'a>(languages: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for language in languages {
        *counts.entry(language).or_default() += 1;
    }
    let mut ranked: Vec<(&str, usize)> = counts.into_iter().collect();
    ranked.sort_by_key(|&(_, count)| std::cmp::Reverse(count));
    ranked.into_iter().map(|(language, _)| language).collect()
}

/// Whether `name` is one a draft's write is staged under: [`DRAFT_STAGING`]
/// and 16 lowercase hexadecimal digits.
fn staged(name: &str) -> bool {
    name.strip_prefix(DRAFT_STAGING).is_some_and(|digits| {
        digits.len() == STAGING_DIGITS
            && digits
                .bytes()
                .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
    })
}
