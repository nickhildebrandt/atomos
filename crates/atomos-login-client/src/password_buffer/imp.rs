// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The password buffer's subclass: GTK's entry buffer, whose own storage
//! holds the mask while the text is hidden, and the text kept beside it.
//!
//! Only insertion and deletion are the subclass's: each changes the text
//! kept, and hands GTK's storage the mask of what was typed, or, while the
//! text is shown, what was typed itself. GTK's own functions read GTK's
//! own storage, whose text they may hold across calls; a reading of the
//! subclass's would be a string the binding frees at the next reading.

use std::cell::{Cell, RefCell};

use adw::subclass::prelude::*;
use atomos_secret::Buffer;

use super::{LONGEST, MASK};

/// The password buffer's subclass.
#[derive(Debug)]
pub struct PasswordBuffer {
    /// The text's bytes, UTF-8, in [`LONGEST`] bytes of secret memory
    /// reserved once.
    pub(super) kept: RefCell<Buffer>,
    /// Whether GTK's storage holds the text itself.
    pub(super) shown: Cell<bool>,
}

impl Default for PasswordBuffer {
    fn default() -> Self {
        Self {
            kept: RefCell::new(Buffer::with_capacity(LONGEST)),
            shown: Cell::new(false),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for PasswordBuffer {
    const NAME: &'static str = "AtomosLoginPasswordBuffer";
    type Type = super::PasswordBuffer;
    type ParentType = gtk::EntryBuffer;
}

impl ObjectImpl for PasswordBuffer {}

impl EntryBufferImpl for PasswordBuffer {
    fn insert_text(&self, position: u32, chars: &str) -> u32 {
        let mut kept = self.kept.borrow_mut();
        let at = offset(text(kept.expose_secret()), position);
        let taken = fitting(chars, LONGEST.saturating_sub(kept.len()));
        // Within the capacity reserved: the bytes never move.
        kept.extend_from_slice(taken.as_bytes());
        kept.expose_secret_mut()[at..].rotate_right(taken.len());
        drop(kept);
        if self.shown.get() {
            self.parent_insert_text(position, taken)
        } else {
            self.parent_insert_text(position, &masked(count(taken)))
        }
    }

    fn delete_text(&self, position: u32, n_chars: Option<u32>) -> u32 {
        let mut kept = self.kept.borrow_mut();
        let text = text(kept.expose_secret());
        let start = offset(text, position);
        let end = n_chars.map_or(text.len(), |n| offset(text, position.saturating_add(n)));
        let length = kept.len();
        kept.expose_secret_mut()[start..].rotate_left(end - start);
        // The bytes the tail moved from, cut off and wiped.
        kept.truncate(length - (end - start));
        drop(kept);
        self.parent_delete_text(position, n_chars)
    }
}

impl PasswordBuffer {
    /// GTK's storage given the text itself where `shown`, else its mask.
    pub(super) fn swapped(&self, shown: bool) {
        self.parent_delete_text(0, None);
        let kept = self.kept.borrow();
        let text = text(kept.expose_secret());
        if shown {
            self.parent_insert_text(0, text);
        } else {
            self.parent_insert_text(0, &masked(count(text)));
        }
    }
}

/// The text `bytes` hold: always UTF-8, as only whole characters are
/// taken in and taken away.
pub(super) fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or_default()
}

/// The number of characters of `text`, as GTK counts them.
fn count(text: &str) -> usize {
    text.chars().count()
}

/// The byte where the character at `position` of `text` begins, or its
/// end.
fn offset(text: &str, position: u32) -> usize {
    let position = usize::try_from(position).unwrap_or(usize::MAX);
    text.char_indices()
        .nth(position)
        .map_or(text.len(), |(at, _)| at)
}

/// The longest beginning of `chars` that is whole characters within
/// `room` bytes.
fn fitting(chars: &str, room: usize) -> &str {
    let mut end = chars.len().min(room);
    while !chars.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    &chars[..end]
}

/// The mask of `characters` characters.
fn masked(characters: usize) -> String {
    MASK.to_string().repeat(characters)
}
