// SPDX-License-Identifier: GPL-3.0-or-later

//! A QR code the viewfinder read: what it says, how it is shown, and what
//! the person may do with it (upstream's `qr_bottom_sheet.rs`: the
//! contents shown, Copy, and Open Link where the contents are a link).
//!
//! Nothing is done with a code by itself: it is shown, and the person
//! copies it or opens it (the coordinator's 2026-12-22 "an action, never
//! automatic"). A code is anyone's to print, so its contents are no one's
//! word:
//!
//! - **a link** is offered to open only where it is `http` or `https`
//!   and written in printable ASCII alone, with an authority after `//`:
//!   no other scheme -- `file:`, `javascript:`, a desktop file's, an app's
//!   own -- is opened from a code, and an internationalised name, whose
//!   letters may imitate another's, is shown as text to copy rather than
//!   offered to open. Upstream offered "Open Link" for any text GLib could
//!   parse as a URI (`qr_bottom_sheet.rs`), any scheme included;
//! - **the text shown** has every control character and every character
//!   that reorders text (the Unicode bidirectional controls, which can
//!   make a link read as another) replaced by U+FFFD, so that what is
//!   shown is what it says; what is copied is the code's text as it is;
//! - **a code that is not UTF-8** is not shown: upstream logs it and shows
//!   nothing; so does the port.

/// What a code says.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Content {
    /// A link the person may open: `http` or `https`, printable ASCII.
    Link(String),
    /// Text the person may copy.
    Text(String),
}

impl Content {
    /// The code's text, as it is: what is copied.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Link(text) | Self::Text(text) => text,
        }
    }

    /// Whether the person may open it.
    #[must_use]
    pub const fn opens(&self) -> bool {
        matches!(self, Self::Link(_))
    }
}

/// The text shown: every control and every bidirectional control
/// replaced by U+FFFD; line breaks and tabs kept. What is copied is
/// [`Content::text`].
impl std::fmt::Display for Content {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.text()
            .chars()
            .map(|character| {
                if hidden(character) {
                    char::REPLACEMENT_CHARACTER
                } else {
                    character
                }
            })
            .try_for_each(|character| std::fmt::Write::write_char(formatter, character))
    }
}

/// The schemes a link from a code may be opened with.
pub const SCHEMES: [&str; 2] = ["http", "https"];

/// What the code whose payload is `payload` says; nothing where it is not
/// UTF-8.
#[must_use]
pub fn content(payload: &[u8]) -> Option<Content> {
    let text = std::str::from_utf8(payload).ok()?;
    Some(if is_link(text) {
        Content::Link(text.to_owned())
    } else {
        Content::Text(text.to_owned())
    })
}

/// Whether `text` is a link a code may open: printable ASCII alone, a
/// scheme of [`SCHEMES`] in either case, `://` and an authority that is
/// not empty.
fn is_link(text: &str) -> bool {
    if !text.bytes().all(|byte| byte.is_ascii_graphic()) {
        return false;
    }
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    SCHEMES
        .iter()
        .any(|known| scheme.eq_ignore_ascii_case(known))
        && !authority.is_empty()
}

/// Whether `character` is replaced where a code's text is shown: a control
/// other than a line break or a tab, or a bidirectional control.
fn hidden(character: char) -> bool {
    (character.is_control() && !matches!(character, '\n' | '\t'))
        || matches!(
            character,
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{061c}'
        )
}
