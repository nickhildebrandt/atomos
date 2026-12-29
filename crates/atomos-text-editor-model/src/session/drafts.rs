// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-session.c`, `src/editor-sidebar-model.c`; ported
//! to Rust, a list of the session's one JSON document.
//!
//! The drafts a session lists: documents whose unsaved text is kept in the
//! drafts directory, which the open popover offers to reopen. Upstream's
//! `EditorSessionDraft` array with `_editor_session_add_draft`,
//! `_editor_session_remove_draft` and `get_draft_id_for_file`
//! (src/editor-session.c:2212, 2254, 1368).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::Error;
use super::identifiers::{DraftId, Stamp, Title, Uri};

/// The most drafts a session lists. Upstream listed any number; a draft is
/// listed while a document's text is unsaved, and a person keeps far fewer
/// than a thousand of those.
pub const MOST_DRAFTS: usize = 1024;

/// A draft the session lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    /// The draft's identifier, its file's name in the drafts directory.
    pub id: DraftId,
    /// The title the document had, where it had one.
    pub title: Option<Title>,
    /// The document's file, where it has one.
    pub uri: Option<Uri>,
    /// The stamp of the document's file when the person last read or saved
    /// it, where the file was there then and its file system told one: a
    /// draft restored is compared with the file, and one changed since --
    /// or there now where the draft has no stamp, or gone where it has one
    /// -- is told as a file changed while it is open (roadmap M22.737). A
    /// draft listed without the field, as a session written before the
    /// stamp was listed holds it, is read without a stamp.
    pub stamp: Option<Stamp>,
    /// When the draft was last stashed, in seconds since the Unix epoch:
    /// the age the open popover sorts it by. Upstream sorted a draft by
    /// its file's modification time, and a draft without a file by none,
    /// asking GIO about a file it did not have
    /// (`g_file_query_info (NULL, ...)`, src/editor-sidebar-model.c:464),
    /// so every new document's draft sank to the end of the list.
    pub stashed: i64,
    /// Whether the draft holds only the part a read in part took in of a
    /// file that is gone since: restored, the document says so again
    /// (new in the port; upstream had no such state).
    pub remnant: bool,
    /// Whether the draft's text shows bytes no encoding read as their
    /// codes, `\89`: restored, the document says so again, and a save asks
    /// before it writes the codes (new in the port, roadmap M22.706).
    pub codes: bool,
}

/// The drafts' list is full: a new draft is not listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the session lists {MOST_DRAFTS} drafts, the most it lists")]
pub struct Full;

/// The drafts a session lists, in the order they were first stashed: each
/// identifier once, at most [`MOST_DRAFTS`] of them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Drafts {
    /// The drafts, in the order they were first stashed.
    drafts: Vec<Draft>,
}

impl Drafts {
    /// A list of no drafts.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Lists a draft, or updates the title, the file and the time of the
    /// one listed under its identifier (upstream's
    /// `_editor_session_add_draft`, which a document calls each time it
    /// stashes its text).
    ///
    /// # Errors
    ///
    /// [`Full`], where the draft is not listed yet and [`MOST_DRAFTS`]
    /// are; the program keeps the document's page open then, so that its
    /// text stays where the person can find it.
    pub fn stash(&mut self, draft: Draft) -> Result<(), Full> {
        if let Some(listed) = self.drafts.iter_mut().find(|listed| listed.id == draft.id) {
            *listed = draft;
            return Ok(());
        }
        if self.drafts.len() >= MOST_DRAFTS {
            return Err(Full);
        }
        self.drafts.push(draft);
        Ok(())
    }

    /// Takes the draft of an identifier off the list (upstream's
    /// `_editor_session_remove_draft`), and returns it; the program deletes
    /// its file where the person discarded it.
    pub fn remove(&mut self, id: &DraftId) -> Option<Draft> {
        let position = self.drafts.iter().position(|listed| &listed.id == id)?;
        Some(self.drafts.remove(position))
    }

    /// The draft of an identifier.
    #[must_use]
    pub fn get(&self, id: &DraftId) -> Option<&Draft> {
        self.drafts.iter().find(|listed| &listed.id == id)
    }

    /// The first draft listed for a file: the one a page opened on that
    /// file reads its unsaved text from (upstream's
    /// `get_draft_id_for_file`).
    #[must_use]
    pub fn for_uri(&self, uri: &Uri) -> Option<&Draft> {
        self.drafts
            .iter()
            .find(|listed| listed.uri.as_ref() == Some(uri))
    }

    /// The drafts, in the order they were first stashed.
    pub fn iter(&self) -> std::slice::Iter<'_, Draft> {
        self.drafts.iter()
    }

    /// How many drafts are listed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.drafts.len()
    }

    /// Whether no draft is listed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.drafts.is_empty()
    }

    /// The drafts as a slice, for the session's writer.
    pub(super) fn as_slice(&self) -> &[Draft] {
        &self.drafts
    }

    /// The drafts a file lists, where it lists each identifier once and at
    /// most [`MOST_DRAFTS`].
    pub(super) fn of(drafts: Vec<Draft>) -> Result<Self, Error> {
        if drafts.len() > MOST_DRAFTS {
            return Err(Error::TooManyDrafts {
                count: drafts.len(),
            });
        }
        let mut seen = BTreeSet::new();
        if let Some(twice) = drafts.iter().find(|draft| !seen.insert(&draft.id)) {
            return Err(Error::DraftTwice {
                id: twice.id.clone(),
            });
        }
        Ok(Self { drafts })
    }
}

impl<'a> IntoIterator for &'a Drafts {
    type Item = &'a Draft;
    type IntoIter = std::slice::Iter<'a, Draft>;

    fn into_iter(self) -> Self::IntoIter {
        self.drafts.iter()
    }
}
