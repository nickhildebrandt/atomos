// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! A password entry's text kept as a secret: typed into memory that is
//! wiped when it goes, read from there by the program, and never handed to
//! GTK while it is hidden.
//!
//! GTK's own buffer of a password entry, `GtkPasswordEntryBuffer`, keeps
//! the text in locked memory, but every safe reading of it --
//! `gtk_editable_get_text` through `EditableExt::text` -- is a copy GLib
//! makes into memory it frees unwiped, and so is every insertion GTK tells
//! its listeners of: a password, whole or in pieces, outlives the prompt
//! in the program's heap (a core dump holds it). [`PasswordBuffer`] is the
//! entry's buffer instead:
//!
//! - **Kept.** What the person types is written into an
//!   [`atomos_secret::Buffer`] of [`LONGEST`] bytes of secret memory, sized
//!   once so that it never moves, wiped where text is taken away and when it
//!   goes.
//! - **Masked.** GTK's own storage of the buffer holds a mask of as many
//!   characters while the text is hidden (GTK draws a hidden text by its
//!   length alone), and every listener of an insertion is told the mask:
//!   the text itself never reaches GTK's memory, nor any listener's. GTK's
//!   readings read its own storage, whose text it may hold across calls.
//! - **Read in place.** The program reads the text by
//!   [`PasswordBuffer::with_text`], borrowed, without a copy.
//! - **Shown when shown.** While the person has the entry show the text
//!   (its peek icon), GTK's storage holds the text itself: it is on the
//!   screen then, and its copies are GTK's, as for any text shown -- GTK
//!   wipes its own storage where it frees it.
//!
//! What stays: what GTK's input path holds of each piece typed on its way
//! in -- the input method's commit, a key's text -- before the piece
//! reaches the buffer. No safe binding reaches that, and it is never the
//! text whole.
//!
//! [`PasswordBuffer::kept_by`] gives a `gtk::PasswordEntry` its buffer and
//! keeps it told whether the text is shown.

mod imp;

use adw::prelude::*;
use adw::subclass::prelude::*;

/// The longest text kept, in bytes: PAM's longest answer
/// (`PAM_MAX_RESP_SIZE`), which no module reads past and polkit's helper
/// and the login daemon pass on whole. A character that would end past it
/// is not taken, and the entry rings its bell.
pub const LONGEST: usize = 512;

/// The character GTK is given for each character of a hidden text.
pub const MASK: char = '*';

glib::wrapper! {
    /// A password entry's text, kept as a secret.
    pub struct PasswordBuffer(ObjectSubclass<imp::PasswordBuffer>)
        @extends gtk::EntryBuffer;
}

impl Default for PasswordBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordBuffer {
    /// An empty buffer, its text hidden.
    #[must_use]
    pub fn new() -> Self {
        glib::Object::new()
    }

    /// A buffer made `entry`'s: the text it types into, told each time the
    /// entry shows or hides it.
    #[must_use]
    pub fn kept_by(entry: &gtk::PasswordEntry) -> Self {
        let buffer = Self::new();
        // GTK's password entry types into a text, always; its visibility
        // is `Text::is_visible`, the inherent one, not the widget's.
        let text = entry
            .delegate()
            .and_downcast::<gtk::Text>()
            .unwrap_or_default();
        buffer.set_shown(text.is_visible());
        text.set_buffer(&buffer);
        // The text given anew where the entry shows or hides it, the place
        // typed at kept.
        text.connect_visibility_notify(glib::clone!(
            #[weak]
            buffer,
            move |text| {
                let position = text.position();
                buffer.set_shown(text.is_visible());
                text.set_position(position);
            }
        ));
        buffer
    }

    /// `read` given the text, borrowed where it is kept.
    pub fn with_text<T>(&self, read: impl FnOnce(&str) -> T) -> T {
        let kept = self.imp().kept.borrow();
        read(imp::text(kept.expose_secret()))
    }

    /// Whether GTK's storage holds the text itself, as the entry shows it,
    /// or its mask: given the one or the other where it changes.
    pub fn set_shown(&self, shown: bool) {
        if self.imp().shown.replace(shown) != shown {
            self.imp().swapped(shown);
        }
    }

    /// Whether GTK's storage holds the text itself.
    #[must_use]
    pub fn is_shown(&self) -> bool {
        self.imp().shown.get()
    }
}
