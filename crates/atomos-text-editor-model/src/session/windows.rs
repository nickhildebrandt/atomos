// SPDX-License-Identifier: GPL-3.0-or-later

//! The windows a session holds, and their pages: what
//! `add_window_state` (src/editor-session.c:196) wrote of each window and
//! each page, and `editor_session_restore_v1` (src/editor-session.c:1782)
//! read back.

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

use super::identifiers::{DraftId, Encoding, Language, Uri};

/// The largest width or height a window is kept at, in pixels: upstream's
/// `HUGE_WINDOW` (src/editor-session.c:37), beyond which a size is taken
/// for a damaged one and a window is given the default size instead.
pub const LARGEST_WINDOW: u32 = 8000;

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

/// A window's size in pixels, each side from one to [`LARGEST_WINDOW`].
/// Upstream clamped a size it wrote to 10,000 pixels and refused one above
/// 8,000 or, for the default size, of 8,000 itself when it read it back
/// (src/editor-session.c:234, 1802, 1829, 1042); here one bound holds for
/// both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Size {
    /// The width in pixels.
    width: u32,
    /// The height in pixels.
    height: u32,
}

impl Size {
    /// A size, where both sides lie within one to [`LARGEST_WINDOW`]
    /// pixels; none otherwise, as a window GTK says is of no size or
    /// larger is kept at no size.
    #[must_use]
    pub fn new(width: u32, height: u32) -> Option<Self> {
        let fits = |side: u32| (1..=LARGEST_WINDOW).contains(&side);
        (fits(width) && fits(height)).then_some(Self { width, height })
    }

    /// The width in pixels.
    #[must_use]
    pub fn width(self) -> u32 {
        self.width
    }

    /// The height in pixels.
    #[must_use]
    pub fn height(self) -> u32 {
        self.height
    }
}

/// A size as the file writes it, before it is held to its bounds.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dimensions {
    /// The width in pixels.
    width: u32,
    /// The height in pixels.
    height: u32,
}

impl<'de> Deserialize<'de> for Size {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let Dimensions { width, height } = Dimensions::deserialize(deserializer)?;
        Self::new(width, height).ok_or_else(|| {
            D::Error::custom(format_args!(
                "a window of {width} by {height} pixels has a side outside 1 to {LARGEST_WINDOW}"
            ))
        })
    }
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
    /// The window's size when it was not maximised, where it had one.
    pub size: Option<Size>,
    /// Whether the window was maximised.
    pub maximised: bool,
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
