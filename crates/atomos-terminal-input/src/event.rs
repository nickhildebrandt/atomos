// SPDX-License-Identifier: Apache-2.0

//! What one whole sequence of a terminal's input is.

use std::fmt;

use atomos_secret::Zeroize as _;
use atomos_terminal_text::Foreign;

use crate::key::Key;
use crate::mouse::Mouse;
use crate::reply::Reply;

/// One thing the terminal said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A key.
    Key(Key),
    /// A text pasted whole, between bracketed paste's marks (private mode
    /// 2004; ctlseqs, "Bracketed Paste Mode"), while the program set the
    /// mode.
    Paste(Paste),
    /// A paste longer than the decoder's bound, or one still open when the
    /// program reset the mode, refused whole: none of it reaches the
    /// program, which says so to the person.
    PasteRefused {
        /// How many bytes the paste held.
        length: usize,
    },
    /// What the mouse did (SGR reports, private mode 1006).
    Mouse(Mouse),
    /// The terminal's window gained or lost the focus (private mode 1004).
    Focus(Focus),
    /// A reply to a query.
    Reply(Reply),
    /// A sequence the decoder does not know, consumed whole so that none of
    /// its bytes reaches the program as typed text: its bytes, at most the
    /// first [`SEQUENCE_LIMIT`](crate::SEQUENCE_LIMIT) of a control sequence
    /// or [`STRING_LIMIT`](crate::STRING_LIMIT) of a string; or the bytes,
    /// one to three, of what begins as UTF-8 and is no character.
    Unrecognised(Vec<u8>),
}

/// The focus gained or lost (`CSI I`, `CSI O`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    /// The window gained the focus.
    Gained,
    /// The window lost it.
    Lost,
}

/// A pasted text: another's text, which may hold anything -- a control
/// sequence, a secret, bytes that are no UTF-8.
///
/// It is reached only as a [`Foreign`] text, atomos's one classification
/// of text from outside, so that what a field takes of it and how it is
/// shown are decided there (CONTRIBUTING §6b); its `Debug` shows its
/// length alone and its bytes are overwritten when it goes, since a paste
/// may be a passphrase.
#[derive(Clone, PartialEq, Eq)]
pub struct Paste {
    bytes: Vec<u8>,
}

impl Paste {
    /// The paste of `bytes`.
    pub(crate) const fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// The pasted text.
    #[must_use]
    pub fn text(&self) -> Foreign<'_> {
        Foreign::new(&self.bytes)
    }

    /// How many bytes were pasted.
    #[must_use]
    pub fn length(&self) -> usize {
        self.bytes.len()
    }
}

impl Drop for Paste {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for Paste {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Paste")
            .field("length", &self.bytes.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use atomos_terminal_text::Foreign;

    use super::Paste;

    /// Verifies: REQ-CLI-287. Technique: partition. Oracle: specification (a
    /// paste is reached as foreign text, whatever it holds).
    #[test]
    fn a_paste_is_reached_as_foreign_text() {
        let paste = Paste::new(b"rm -rf /\x1b[2J".to_vec());
        assert_eq!(paste.text(), Foreign::new(b"rm -rf /\x1b[2J"));
        assert_eq!(paste.length(), 12);
    }

    /// Verifies: REQ-CLI-287. Technique: partition. Oracle: specification (its
    /// `Debug` shows the length and no byte).
    #[test]
    fn a_paste_s_debug_shows_its_length_and_never_its_text() {
        let paste = Paste::new(b"correct horse".to_vec());
        assert_eq!(format!("{paste:?}"), "Paste { length: 13 }");
    }
}
