// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-session.c`, `src/editor-document.c`; ported to
//! Rust, without a window's size and maximised state, which the compositor keeps.
//!
//! The windows a session holds, and their pages: what
//! `add_window_state` (src/editor-session.c:196) wrote of each window and
//! each page, and `editor_session_restore_v1` (src/editor-session.c:1782)
//! read back -- but a window's size and whether it was maximised, which
//! the compositor keeps of every window (decision 0361).

use serde::{Deserialize, Serialize};

use super::identifiers::{DraftId, Encoding, Language, Uri};

/// A place in a document: a line and a character within it, both counted
/// from zero, as `GtkTextIter` counts them (`gtk_text_iter_get_line`,
/// `gtk_text_iter_get_line_offset`). A place beyond the end of the text is
/// the end of the text, as `gtk_text_buffer_get_iter_at_line_offset` takes
/// it, so every value has a meaning and none is refused.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct Position {
    /// The line, from zero.
    pub line: u32,
    /// The character within the line, from zero.
    pub column: u32,
}

/// What a page had selected: the cursor, `GtkTextBuffer`'s `insert` mark,
/// and the other end of the selection, its `selection_bound`; the two are
/// one place where nothing is selected.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    /// The cursor.
    pub insert: Position,
    /// The other end of the selection.
    pub bound: Position,
}

/// A page of a window: a document, with or without a file, and where its
/// cursor was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    /// The document's file, where it has one.
    pub uri: Option<Uri>,
    /// The draft the document's unsaved text is kept in. Every document
    /// has one, a file or not, as upstream's has
    /// (`editor_document_init`, src/editor-document.c:918); the draft
    /// need not be in the session's drafts, which list the drafts of
    /// documents a person may reopen from the open popover.
    pub draft: DraftId,
    /// The encoding the document was read in, where it was not guessed.
    pub encoding: Option<Encoding>,
    /// The highlighting chosen for the document. Upstream wrote it
    /// (src/editor-session.c:276) and never read it back, so a draft's
    /// chosen language was gone after a restart; here it is restored.
    pub language: Option<Language>,
    /// What was selected.
    pub selection: Selection,
    /// Whether the page was the one its window showed.
    pub active: bool,
}

/// A window and its pages, in the order its tabs stood.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    /// Whether the window was the one in front.
    pub active: bool,
    /// The folder the window's folder pane showed, where it had one (new
    /// in the port, which opens a folder in a window).
    pub folder: Option<Uri>,
    /// The pages, in the order of the window's tabs. A page of an empty,
    /// unchanged draft is not kept, as upstream kept none
    /// (`editor_page_get_can_discard`, src/editor-session.c:263).
    pub pages: Vec<Page>,
}

impl Window {
    /// The position of the page the window showed, where one of its pages
    /// says so.
    #[must_use]
    pub fn active_page(&self) -> Option<usize> {
        self.pages.iter().position(|page| page.active)
    }
}
