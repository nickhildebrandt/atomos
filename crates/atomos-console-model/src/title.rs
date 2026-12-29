// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The title a program gives its terminal, read before a tab or the window
//! shows it.
//!
//! A program sets the title with the escape sequences OSC 0 and OSC 2
//! (`ESC ] 2 ; <text> ST`); VTE frames them and hands the text on as the
//! terminal's title, which upstream shows as it came (`kgx-tab.c`). Any
//! program can write the sequence -- one on another host, a file `cat`
//! shows -- so a title is text an untrusted party chose, and the header
//! bar, the tab and the overview are where a person reads what they are
//! looking at. Here it is read first:
//!
//! - every run of white space, a tab or a line break among it, becomes one
//!   space, and the ends are trimmed;
//! - every other control character is removed (C0, DEL and C1), and so is every
//!   character that changes the direction of the text around it -- the
//!   bidirectional embeddings, overrides and isolates and the marks,
//!   U+061C, U+200E, U+200F, U+202A to U+202E and U+2066 to U+2069 -- by
//!   which a title could show its words in another order than they are
//!   written (CVE-2021-42574's class);
//! - it is cut to [`MAX_CHARACTERS`] characters, with an ellipsis where it
//!   was cut;
//! - a title that is empty after this is none ([`read`] returns `None`),
//!   and the tab falls back to its directory or its command, as upstream's
//!   does.

/// The most characters of a title shown: more than a tab or a header bar
/// shows, few enough that no program can make a window's title a document.
pub const MAX_CHARACTERS: usize = 256;

/// What ends a title cut short.
pub const ELLIPSIS: char = '\u{2026}';

/// The title `text` gives, as a tab and the window show it; none where
/// nothing of it is shown.
#[must_use]
pub fn read(text: &str) -> Option<String> {
    let mut title = String::with_capacity(text.len().min(MAX_CHARACTERS * 4));
    let mut characters = 0;
    let mut space = false;
    for character in text.chars() {
        if character.is_whitespace() {
            space = characters > 0;
            continue;
        }
        if !is_shown(character) {
            continue;
        }
        if characters + usize::from(space) >= MAX_CHARACTERS {
            title.push(ELLIPSIS);
            return Some(title);
        }
        if space {
            title.push(' ');
            characters += 1;
            space = false;
        }
        title.push(character);
        characters += 1;
    }
    (!title.is_empty()).then_some(title)
}

/// Whether `character` is shown: neither a control character nor one that
/// changes the direction of the text around it.
const fn is_shown(character: char) -> bool {
    !matches!(
        character,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}
