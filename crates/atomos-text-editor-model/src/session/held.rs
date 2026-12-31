// SPDX-License-Identifier: GPL-3.0-or-later

//! The session as a running program holds it: not read yet, or read
//! ([`Held`]); what a write of it puts where ([`Write`]); and the windows
//! a program kept beside its session file while it had not read it
//! ([`Pending`]), which the next start takes into the session it reads
//! ([`State::merge`]).
//!
//! A session file not read yet is never written over: what it holds is not
//! known, and an empty session written in its place would lose its history
//! and its list of drafts. Nor does a quit wait for the read, which a slow
//! file -- a FIFO no one writes yet, a mount that answers late -- may hold
//! long. What the program holds meanwhile -- the windows of a command
//! being opened -- goes into a pending session beside the file, under a
//! name of the program's own ([`pending_name`]), and nothing else is
//! written. (A directory that answers nothing at all holds that write as
//! it holds the read, and the quit with it.)

use super::identifiers::{DraftId, Uri};
use super::windows::{Page, Selection, Window};
use super::{Error, MOST_PAGES, MOST_WINDOWS, State, Writing, check_windows};

/// How the name of a pending session begins, beside the session file: this
/// prefix and 16 lowercase hexadecimal digits ([`pending_name`]).
pub const PENDING_PREFIX: &str = "session.json.pending-";

/// The number of hexadecimal digits after [`PENDING_PREFIX`]: 64 random
/// bits.
const PENDING_DIGITS: usize = 16;

/// The session as a running program holds it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Held {
    /// The session file is not read yet: nothing of it is known, and
    /// nothing is written in its place ([`Self::written`]).
    #[default]
    Unread,
    /// The session file was read -- a file that is not there as an empty
    /// session, one refused once it was set aside -- with what the program
    /// changed since.
    Read(State),
}

/// What a write of a [`Held`] session puts where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Write {
    /// The session file's whole new content.
    Session(Vec<u8>),
    /// A pending session's whole content ([`Pending`]), which the program
    /// writes beside the unread session file under its own
    /// [`pending_name`].
    Pending(Vec<u8>),
    /// Nothing: the session is unread and the program holds no window.
    Nothing,
}

/// The windows a program kept while it had not read its session file,
/// written beside it in the session file's own form -- without drafts and
/// without a history, which only the read session knows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pending {
    /// The windows, in the order they were opened.
    pub windows: Vec<Window>,
    /// Whether the program ended as it should when it wrote them.
    pub shutdown: bool,
}

impl Held {
    /// The session, where it is read.
    #[must_use]
    pub fn state(&self) -> Option<&State> {
        match self {
            Self::Unread => None,
            Self::Read(state) => Some(state),
        }
    }

    /// The session, where it is read, to change.
    pub fn state_mut(&mut self) -> Option<&mut State> {
        match self {
            Self::Unread => None,
            Self::Read(state) => Some(state),
        }
    }

    /// The page `uri` opens as, where it has no draft of its own yet: as
    /// [`State::opened_page`] says, and, where the session is unread, a
    /// page of `draft` with neither a cursor nor a language remembered.
    #[must_use]
    pub fn opened_page(&self, uri: Uri, draft: DraftId) -> Page {
        match self {
            Self::Unread => State::default().opened_page(uri, draft),
            Self::Read(state) => state.opened_page(uri, draft),
        }
    }

    /// What a write of the session puts where, its windows `windows` and
    /// `shutdown` saying whether the program ends as it should; without its
    /// history where `remember_history` is false (see
    /// [`State::without_history`]). A read session is written whole, and
    /// keeps whether it ended. An unread one is never written: its windows
    /// are a [`Pending`] session, and without windows there is nothing to
    /// write.
    ///
    /// # Errors
    ///
    /// The windows hold more than a session can, one draft for two pages,
    /// or two windows or two pages of a window in front (see
    /// [`State::json`]).
    pub fn written(
        &mut self,
        windows: Vec<Window>,
        shutdown: bool,
        remember_history: bool,
    ) -> Result<Write, Error> {
        match self {
            Self::Unread if windows.is_empty() => Ok(Write::Nothing),
            Self::Unread => Pending { windows, shutdown }.json().map(Write::Pending),
            Self::Read(state) => {
                let mut writing = State {
                    windows,
                    shutdown,
                    ..state.clone()
                };
                if !remember_history {
                    writing = writing.without_history();
                }
                let json = writing.json()?;
                state.shutdown = shutdown;
                Ok(Write::Session(json))
            }
        }
    }
}

impl Pending {
    /// The pending session as its file holds it: the session file's form,
    /// with no drafts and no history, which [`read_pending`] reads back.
    ///
    /// # Errors
    ///
    /// The windows hold more than a session can, one draft for two pages,
    /// or two windows or two pages of a window in front (see
    /// [`State::json`]).
    pub fn json(&self) -> Result<Vec<u8>, Error> {
        check_windows(&self.windows)?;
        let writing = Writing {
            shutdown: self.shutdown,
            windows: &self.windows,
            drafts: &[],
            history: &[],
        };
        // As the session's own (see [`State::json`]).
        atomos_json::to_vec_pretty(&writing).map_err(Error::from)
    }
}

/// Reads a pending session's file.
///
/// # Errors
///
/// What [`super::read`] refuses, and a file that lists drafts or holds a
/// history, which only the session file keeps.
pub fn read_pending(bytes: &[u8]) -> Result<Pending, Error> {
    let state = super::read(bytes)?;
    if !state.drafts.is_empty() || !state.history.is_empty() {
        return Err(Error::PendingKeepsMore);
    }
    Ok(Pending {
        windows: state.windows,
        shutdown: state.shutdown,
    })
}

/// The name of the pending session a program writes, of the random number
/// `random` it drew once: [`PENDING_PREFIX`] and `random` in 16 lowercase
/// hexadecimal digits, so that two programs' pending sessions never share
/// a name, and one written by a program that ended before the next start
/// read it is not written over.
#[must_use]
pub fn pending_name(random: u64) -> String {
    format!("{PENDING_PREFIX}{random:016x}")
}

/// Whether `name`, a name beside the session file, is a pending session's
/// ([`pending_name`]).
#[must_use]
pub fn is_pending(name: &str) -> bool {
    name.strip_prefix(PENDING_PREFIX).is_some_and(|digits| {
        digits.len() == PENDING_DIGITS
            && digits
                .bytes()
                .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
    })
}

impl State {
    /// The page `uri` opens as, where it has no draft of its own yet: from
    /// the draft the session lists for it, else `draft`, with the cursor
    /// and the language its history remembers.
    #[must_use]
    pub fn opened_page(&self, uri: Uri, draft: DraftId) -> Page {
        let draft = self
            .drafts
            .for_uri(&uri)
            .map_or(draft, |listed| listed.id.clone());
        let recent = self.history.get(&uri);
        let cursor = recent.and_then(|recent| recent.cursor).unwrap_or_default();
        Page {
            language: recent.and_then(|recent| recent.language.clone()),
            uri: Some(uri),
            draft,
            encoding: None,
            selection: Selection {
                insert: cursor,
                bound: cursor,
            },
            active: false,
        }
    }

    /// Takes `pending` in, a pending session found beside the file this
    /// session was read from: each of its windows after this session's, as
    /// [`kept_after`] keeps it; each page with a file opened as the
    /// command that named it would have, once the session was read
    /// ([`Self::opened_page`]), as the program that wrote it knew neither
    /// its listed draft nor its history -- the page's draft, the session's
    /// listing none, is no one's text. The session ended as it should only
    /// where both did. Returns how many windows the session's bounds left
    /// out ([`MOST_WINDOWS`], [`MOST_PAGES`]).
    pub fn merge(&mut self, pending: Pending) -> usize {
        self.shutdown &= pending.shutdown;
        let mut left_out = 0;
        for window in pending.windows {
            let pages = window
                .pages
                .into_iter()
                .map(|page| match page.uri {
                    Some(uri) => Page {
                        active: page.active,
                        encoding: page.encoding,
                        ..self.opened_page(uri, page.draft)
                    },
                    None => page,
                })
                .collect();
            let Some(window) = kept_after(&self.windows, Window { pages, ..window }) else {
                continue;
            };
            let held: usize = self.windows.iter().map(|kept| kept.pages.len()).sum();
            if self.windows.len() >= MOST_WINDOWS || held + window.pages.len() > MOST_PAGES {
                left_out += 1;
                continue;
            }
            self.windows.push(window);
        }
        left_out
    }
}

/// `window` as a session keeps it after the windows `before`: without each
/// page whose draft, or file, a page before it has -- in `before` or in
/// it --, as a session keeps a draft for one page alone and the program
/// shows a file once; in front only where no window before is; none where
/// it is left with neither page nor folder.
#[must_use]
pub fn kept_after(before: &[Window], window: Window) -> Option<Window> {
    let mut pages: Vec<Page> = Vec::new();
    for page in window.pages {
        let known = before
            .iter()
            .flat_map(|kept| &kept.pages)
            .chain(&pages)
            .any(|kept| kept.draft == page.draft || (page.uri.is_some() && kept.uri == page.uri));
        if !known {
            pages.push(page);
        }
    }
    if pages.is_empty() && window.folder.is_none() {
        return None;
    }
    Some(Window {
        active: window.active && !before.iter().any(|kept| kept.active),
        folder: window.folder,
        pages,
    })
}
