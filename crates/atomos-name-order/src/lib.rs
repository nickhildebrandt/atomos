// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `glib`: `glib/gunicollate.c`; `nautilus`: `src/nautilus-file.c`; ported to Rust, the
//! text between numbers collated by code point rather than `strxfrm`, ties broken by the bytes.
//!
//! The order a person reads file names in, written one way: the key GLib's
//! `g_utf8_collate_key_for_filename` makes of a name, and GNOME Files's
//! names sorted last (`nautilus_file_compare_for_sort` of
//! `src/nautilus-file.c`).
//!
//! A name sorts as a person reads it ([`NameKey`]): numbers by their value
//! -- `file2` before `file10` --, a dot before any other character, so that
//! `event.c` and `event.h` stand together before `eventgenerator.c`, and
//! the text between by its letters with case and accents weighed only where
//! the letters are alike, lower case first. A name that starts with `.` or
//! `#` sorts after every other (upstream's `SORT_LAST_CHAR1` and `2`), and
//! two names whose keys are equal by their bytes, so that the order is
//! total ([`compare_names`]).
//!
//! ```
//! use std::cmp::Ordering;
//!
//! use atomos_name_order::compare_names;
//!
//! assert_eq!(compare_names("file2", "file10"), Ordering::Less);
//! assert_eq!(compare_names("event.c", "eventgenerator.c"), Ordering::Less);
//! assert_eq!(compare_names(".hidden", "zebra"), Ordering::Greater);
//! ```
//!
//! GLib collates the text between with the C library's collation of the
//! person's language (`strxfrm`); here it is collated by its letters --
//! compatibility-decomposed (NFKD), combining marks set aside for the
//! second level, lowered -- in the order of their code points, the same in
//! every language.
//!
//! ## Why it is a crate of its own
//!
//! Every list of files of the atomos Desktop orders names by it: Files's
//! views, and the Image Viewer's pictures of a folder, which a person walks
//! in the order Files shows them (GNOME Image Viewer orders them by GLib's
//! same key). Both models may reach only leaves (the desktop's rulebook,
//! R3.1), and a second copy of the order would let the two disagree about
//! which picture comes next. So the order is here, once, and depends on
//! nothing of this project.

#![forbid(unsafe_code)]

use std::cmp::Ordering;

use unicode_normalization::UnicodeNormalization as _;
use unicode_normalization::char::is_combining_mark;

/// How two names stand as a person reads them: a name that starts with
/// `.` or `#` after every other, then by their [`NameKey`]s, then by their
/// bytes. Equal only for equal names.
#[must_use]
pub fn compare_names(a: &str, b: &str) -> Ordering {
    let last = |name: &str| name.starts_with(['.', '#']);
    last(a)
        .cmp(&last(b))
        .then_with(|| NameKey::of(a).cmp(&NameKey::of(b)))
        .then_with(|| a.cmp(b))
}

/// What a name sorts by, made once where a view compares a name often:
/// its parts -- text, numbers and dots -- and then the leading zeros of
/// its numbers (GLib's `g_utf8_collate_key_for_filename`). Two names may
/// have equal keys; [`compare_names`] then orders them by their bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameKey {
    /// The name's parts, in order.
    parts: Vec<Part>,
    /// How many leading zeros each number of the name had, in order.
    zeros: Vec<usize>,
}

/// A part of a name. The order of the variants is the order of the parts
/// at one place in two names: a name that ends there first, then a dot,
/// then a number, then text (GLib's sentinels `\1\1\1\1` and `\1\1\1\2`,
/// which sort before every byte of text).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Part {
    /// A full stop.
    Dot,
    /// A run of ASCII digits, by its value: its count of digits without
    /// leading zeros, then those digits; zero is one digit.
    Number {
        /// How many digits the value has.
        length: usize,
        /// The digits, without leading zeros.
        digits: String,
    },
    /// A run of anything else.
    Text {
        /// The letters, decomposed, without combining marks, lowered.
        letters: String,
        /// The same with their combining marks.
        accented: String,
        /// For each letter, whether it was upper case.
        upper: Vec<bool>,
    },
}

impl NameKey {
    /// The key of `name`.
    #[must_use]
    pub fn of(name: &str) -> Self {
        let mut parts = Vec::new();
        let mut zeros = Vec::new();
        let mut rest = name;
        while let Some(first) = rest.chars().next() {
            if first == '.' {
                parts.push(Part::Dot);
                rest = &rest[1..];
            } else if first.is_ascii_digit() {
                let end = rest
                    .find(|character: char| !character.is_ascii_digit())
                    .unwrap_or(rest.len());
                let run = &rest[..end];
                let digits = match run.trim_start_matches('0') {
                    "" => "0",
                    digits => digits,
                };
                zeros.push(run.len() - digits.len());
                parts.push(Part::Number {
                    length: digits.len(),
                    digits: digits.to_owned(),
                });
                rest = &rest[end..];
            } else {
                let end = rest
                    .find(|character: char| character == '.' || character.is_ascii_digit())
                    .unwrap_or(rest.len());
                parts.push(text(&rest[..end]));
                rest = &rest[end..];
            }
        }
        Self { parts, zeros }
    }
}

/// The part a run of text is.
fn text(run: &str) -> Part {
    let mut letters = String::new();
    let mut accented = String::new();
    let mut upper = Vec::new();
    for character in run.nfkd() {
        accented.extend(character.to_lowercase());
        if !is_combining_mark(character) {
            letters.extend(character.to_lowercase());
            upper.push(character.is_uppercase());
        }
    }
    Part::Text {
        letters,
        accented,
        upper,
    }
}
