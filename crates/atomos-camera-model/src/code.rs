// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `snapshot`: `src/widgets/qr_bottom_sheet.rs`; ported to Rust, a link offered to
//! open only where it is `http` or `https` in printable ASCII.
//!
//! A QR code the viewfinder read: what it says and what the person may do
//! with it (upstream's `qr_bottom_sheet.rs`: the contents shown, Copy, and
//! Open Link where the contents are a link).
//!
//! Nothing is done with a code by itself: it is shown, and the person
//! copies it or opens it (the coordinator's 2026-12-22 "an action, never
//! automatic"). A code is anyone's to print, so its contents are no one's
//! word: **a link** is offered to open only where it is `http` or `https`
//! and written in printable ASCII alone, with an authority after `//`. No
//! other scheme -- `file:`, `javascript:`, a desktop file's, an app's own
//! -- is opened from a code, and an internationalised name, whose letters
//! may imitate another's, is shown as text to copy rather than offered to
//! open. Upstream offered "Open Link" for any text GLib could parse as a
//! URI (`qr_bottom_sheet.rs`), any scheme included.
//!
//! The text is the program's: it converts each run of a code's bytes from
//! the character set the code designates, and shows the text with every
//! character that hides or reorders it replaced, asking GLib for each
//! character's general category (`atomos-camera`'s `codes`). What is
//! copied is the text as it is.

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

/// The schemes a link from a code may be opened with.
pub const SCHEMES: [&str; 2] = ["http", "https"];

/// What the code whose text is `text` says: a link where [`SCHEMES`] and
/// printable ASCII allow one, text otherwise.
#[must_use]
pub fn content(text: &str) -> Content {
    if is_link(text) {
        Content::Link(text.to_owned())
    } else {
        Content::Text(text.to_owned())
    }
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
