// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-filename-utilities.c`, `src/nautilus-file-operations.c`;
//! ported to Rust, a name kept free rather than a conflict asked, nothing replaced.
//!
//! A name kept free: what a copy is called beside what it would replace.
//!
//! GNOME Files never names two things alike, and neither does atomos: a
//! file copied or moved to a folder where its name is taken keeps both,
//! the newcomer under a name of its own. The names are upstream's
//! (`src/nautilus-filename-utilities.c`):
//!
//! - a name taken in another folder is kept free as the conflict dialog
//!   suggests it ([`keep_both`], `nautilus_generate_unique_file_in_directory`
//!   over `nautilus_filename_for_conflict`): `report (2).txt`, then
//!   `report (3).txt`; a name that already ends so counts on from there;
//! - a file copied into its own folder is a duplicate ([`duplicate`],
//!   `get_unique_target_file` over `nautilus_filename_for_copy`):
//!   `report (Copy).txt`, then `report (Copy 2).txt`, the words translated
//!   ([`COPY`], [`NTH_COPY`]), and a copy of a copy counts on.
//!
//! The appendix goes before the extension of a file
//! ([`naming::extension_start`]), after
//! the whole name of a folder. A name longer than `NAME_MAX` bytes would
//! be refused by the kernel, so the name before the appendix is shortened
//! at a character's boundary until it fits, as upstream shortens a copy's
//! name; where even an empty one would not fit, no name is found. How a
//! number in a name is read is upstream's, the C library's `sscanf(3)` and
//! `strtoull(3)` with them -- `report (Copy03)` reads as the third copy --
//! so that a name upstream counts on is counted on here.
//!
//! A name that is no UTF-8 is numbered as upstream numbers a duplicate it
//! cannot show (`get_unique_target_file`'s last resort): `name.2`, the
//! number after a last dot counted on.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use atomos_gettext::Message;

use crate::naming;

/// The longest name a folder holds, in bytes (`NAME_MAX`, `limits.h`).
pub const NAME_MAX: usize = 255;

/// How many names are tried before no free one is found: upstream tries
/// for ever.
pub const TRIES: u64 = 10_000;

/// The appendix of a file's first copy (`COPY_APPENDIX_FIRST_COPY`).
pub const COPY: Message = Message::in_context("Noun", "Copy");

/// The appendix of a file's second copy and those after it, `%zu` its
/// number (`COPY_APPENDIX_NTH_COPY`).
pub const NTH_COPY: Message = Message::in_context("Noun", "Copy %zu");

/// The appendices of a duplicate's name, as the person's language says
/// them: [`COPY`] and [`NTH_COPY`], translated.
///
/// `nth` holds `%zu` once, where the number goes; text before it is
/// matched as `sscanf(3)` matches a format -- a blank matches any blanks,
/// none among them -- and a further directive of `printf(3)` in it is not
/// read: such a translation counts no copy on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appendix<'a> {
    /// The first copy's appendix.
    pub first: &'a str,
    /// Every later copy's appendix.
    pub nth: &'a str,
}

impl Appendix<'static> {
    /// The appendices untranslated, as upstream's identifiers say them.
    pub const ENGLISH: Self = Self {
        first: COPY.identifier,
        nth: NTH_COPY.identifier,
    };
}

/// A free name for a file or folder called `name` in a folder where
/// `taken` says which names are used: `name` itself where it is free,
/// otherwise the first free one of `name (2)`, `name (3)` and on, the
/// extension of a file kept after it (`folder` is false).
///
/// Nothing where no free name is found within [`TRIES`] names, or none
/// fits in [`NAME_MAX`] bytes.
#[must_use]
pub fn keep_both(name: &OsStr, folder: bool, taken: &dyn Fn(&OsStr) -> bool) -> Option<OsString> {
    if !taken(name) {
        return Some(name.to_owned());
    }
    first_free(name, taken, |text, counter| {
        for_conflict(text, counter, folder)
    })
}

/// A free name for a duplicate of `name` in its own folder, where `taken`
/// says which names are used: the first free one of `name (Copy)`,
/// `name (Copy 2)` and on, in the words of `appendix`, the extension of a
/// file kept after it (`folder` is false). A duplicate's name never is
/// `name` itself.
///
/// Nothing where no free name is found within [`TRIES`] names, or none
/// fits in [`NAME_MAX`] bytes.
#[must_use]
pub fn duplicate(
    name: &OsStr,
    folder: bool,
    appendix: &Appendix<'_>,
    taken: &dyn Fn(&OsStr) -> bool,
) -> Option<OsString> {
    first_free(name, taken, |text, counter| {
        for_copy(text, counter, folder, appendix)
    })
}

/// The name of a copy of `name` as it was kept at a moment, `stamp`: the
/// moment in brackets where a conflict's number goes, `report (2026-12-15
/// 02-00).txt` -- before the extension of a file (`folder` is false), after
/// a folder's whole name -- shortened to [`NAME_MAX`] bytes as a
/// conflict's name is. A copy of an earlier version is named so where its
/// own name is taken, and a conflict's number follows where this one is
/// too.
#[must_use]
pub fn as_of(name: &str, stamp: &str, folder: bool) -> String {
    let end = if folder {
        name.len()
    } else {
        naming::extension_start(name)
    };
    let base = &name[..end];
    shortened(format!("{base} ({stamp}){}", &name[end..]), base, NAME_MAX)
}

/// The name for a conflict with `name`, its number `increment` past the
/// one `name` ends with (`nautilus_filename_for_conflict`): `foo (2)` for
/// `foo` and an increment of one, `foo (14)` for `foo (13)`. The number is
/// two at the least. Shortened to [`NAME_MAX`] bytes where it can be.
#[must_use]
pub fn for_conflict(name: &str, increment: u64, folder: bool) -> String {
    appended(name, increment, folder, conflict_count, |count| {
        count.max(2).to_string()
    })
}

/// The name for a copy of `name`, its number `increment` past the one
/// `name` ends with (`nautilus_filename_for_copy`): `foo (Copy)` for `foo`
/// and an increment of one, `foo (Copy 3)` for `foo (Copy 2)`, in the
/// words of `appendix`. Shortened to [`NAME_MAX`] bytes where it can be.
#[must_use]
pub fn for_copy(name: &str, increment: u64, folder: bool, appendix: &Appendix<'_>) -> String {
    appended(
        name,
        increment,
        folder,
        |rest, length| copy_count(rest, length, appendix),
        |count| {
            if count == 1 {
                appendix.first.to_owned()
            } else {
                numbered(appendix.nth, count)
            }
        },
    )
}

/// The first name `made` makes for the counters from one on that `taken`
/// does not hold, `name` numbered as upstream's last resort where it is no
/// UTF-8.
fn first_free(
    name: &OsStr,
    taken: &dyn Fn(&OsStr) -> bool,
    made: impl Fn(&str, u64) -> String,
) -> Option<OsString> {
    for counter in 1..=TRIES {
        let candidate = match name.to_str() {
            Some(text) => OsString::from(made(text, counter)),
            None => OsString::from_vec(numbered_bytes(name.as_bytes(), counter)),
        };
        // A longer number never makes a shorter name.
        if candidate.as_bytes().len() > NAME_MAX {
            return None;
        }
        if !taken(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// `name` with an appendix (`create_appendix_name`): the number a previous
/// appendix of `name` says, which `count` reads, moved on by `increment`
/// and made an appendix by `appendix`, in brackets after the name without
/// that previous appendix, before the extension of a file.
fn appended(
    name: &str,
    increment: u64,
    folder: bool,
    count: impl Fn(&str, usize) -> Option<u64>,
    appendix: impl Fn(u64) -> String,
) -> String {
    let end = if folder {
        name.len()
    } else {
        naming::extension_start(name)
    };
    let (base_length, previous) = previous(name, end, count);
    let base = &name[..base_length];
    let written = format!(
        "{base} ({}){}",
        appendix(previous.wrapping_add(increment)),
        &name[end..]
    );
    shortened(written, base, NAME_MAX)
}

/// How long `name` is without an appendix that ends it before `end`, and
/// the number the appendix says, which `count` reads from the text after
/// the bracket and the appendix's length (`parse_previous_name`): `name`
/// to `end`, and nought, where it has none.
fn previous(name: &str, end: usize, count: impl Fn(&str, usize) -> Option<u64>) -> (usize, u64) {
    // An appendix is four bytes at the least: " ()" and one more.
    if end <= 4 || name.as_bytes().get(end - 1) != Some(&b')') {
        return (end, 0);
    }
    let last = end - 1;
    let opening = match name[..last].rfind(" (") {
        Some(0) | None => return (end, 0),
        Some(opening) => opening,
    };
    let start = opening + 2;
    match count(&name[start..], last - start) {
        Some(number) => (opening, number),
        None => (end, 0),
    }
}

/// The number of a conflict's appendix that starts `rest` and is `length`
/// bytes long: decimal digits written as `printf(3)` writes the number
/// they make (`parse_previous_conflict_name`).
fn conflict_count(rest: &str, length: usize) -> Option<u64> {
    let count = scanned(rest.as_bytes())?;
    (count.to_string().len() == length).then_some(count)
}

/// The number of a copy's appendix that starts `rest` and is `length`
/// bytes long (`parse_previous_copy_name`): one where the appendix begins
/// the first copy's -- the C library's `strncmp(3)`, so that `Co` is read
/// as `Copy` too -- otherwise the number after the later copies' text, an
/// appendix that writes back at its own length.
fn copy_count(rest: &str, length: usize, appendix: &Appendix<'_>) -> Option<u64> {
    let written = rest.get(..length)?;
    if appendix.first.starts_with(written) {
        return Some(1);
    }
    let count = scanned_after(rest.as_bytes(), appendix.nth)?;
    (numbered(appendix.nth, count).len() == length).then_some(count)
}

/// `template` with `%zu` written as `count`, as `printf(3)` writes it.
fn numbered(template: &str, count: u64) -> String {
    template.replacen("%zu", &count.to_string(), 1)
}

/// The number `sscanf(input, template)` reads into the `%zu` of
/// `template`: the text before it matched -- a blank of the template
/// matching any blanks of the input, none among them -- then the number.
fn scanned_after(input: &[u8], template: &str) -> Option<u64> {
    let (prefix, _) = template.split_once("%zu")?;
    let mut input = input;
    for &expected in prefix.as_bytes() {
        if c_blank(expected) {
            input = &input[input.iter().take_while(|byte| c_blank(**byte)).count()..];
        } else if expected == b'%' {
            return None;
        } else {
            input = input.strip_prefix(&[expected])?;
        }
    }
    scanned(input)
}

/// The number `%zu` reads at the start of `input`, as `sscanf(3)` reads
/// it: blanks skipped, a sign, then decimal digits -- at least one --
/// made a number by `strtoull(3)`, which wraps a negative one and answers
/// the largest where the digits are more.
fn scanned(input: &[u8]) -> Option<u64> {
    let blanks = input.iter().take_while(|byte| c_blank(**byte)).count();
    let mut rest = &input[blanks..];
    let negative = match rest.first() {
        Some(b'-') => {
            rest = &rest[1..];
            true
        }
        Some(b'+') => {
            rest = &rest[1..];
            false
        }
        _ => false,
    };
    let digits: Vec<u8> = rest
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .map(|byte| byte - b'0')
        .collect();
    if digits.is_empty() {
        return None;
    }
    let value = digits.iter().try_fold(0_u64, |value, digit| {
        value.checked_mul(10)?.checked_add(u64::from(*digit))
    });
    Some(match value {
        None => u64::MAX,
        Some(value) if negative => value.wrapping_neg(),
        Some(value) => value,
    })
}

/// Whether the C library counts `byte` as a blank (`isspace(3)` in the C
/// locale).
fn c_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `name`, no UTF-8, numbered as upstream numbers a duplicate it cannot
/// show: `name.N`, `N` the counter and the number `atoi(3)` reads after
/// its last dot, added up.
fn numbered_bytes(name: &[u8], counter: u64) -> Vec<u8> {
    let after = name
        .iter()
        .rposition(|byte| *byte == b'.')
        .map_or(0, |dot| leading_integer(&name[dot + 1..]));
    let number = i64::try_from(counter)
        .unwrap_or(i64::MAX)
        .saturating_add(after);
    let mut numbered = name.to_vec();
    numbered.extend_from_slice(format!(".{number}").as_bytes());
    numbered
}

/// The integer `atoi(3)` reads at the start of `input`: blanks skipped, a
/// sign, decimal digits, the bounds of an `i64` where they are more;
/// nought where there are none.
fn leading_integer(input: &[u8]) -> i64 {
    let blanks = input.iter().take_while(|byte| c_blank(**byte)).count();
    let rest = &input[blanks..];
    let (negative, digits) = match rest.split_first() {
        Some((b'-', digits)) => (true, digits),
        Some((b'+', digits)) => (false, digits),
        _ => (false, rest),
    };
    digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .fold(0_i64, |value, digit| {
            let digit = i64::from(digit - b'0');
            let value = value.saturating_mul(10);
            if negative {
                value.saturating_sub(digit)
            } else {
                value.saturating_add(digit)
            }
        })
}

/// `name`, made of `base` and what follows it, with `base` cut at a
/// character's boundary until `name` is no longer than `limit` bytes
/// (`nautilus_filename_shorten_base`); `name` as it is where it is short
/// enough, or where even all of `base` cut would not make it so.
fn shortened(name: String, base: &str, limit: usize) -> String {
    let Some(excess) = name.len().checked_sub(limit).filter(|excess| *excess > 0) else {
        return name;
    };
    let Some(room) = base.len().checked_sub(excess) else {
        return name;
    };
    let kept = base.floor_char_boundary(room);
    format!("{}{}", &base[..kept], &name[base.len()..])
}

#[cfg(test)]
mod tests {
    use super::{c_blank, leading_integer, scanned, scanned_after, shortened};

    #[test]
    fn a_number_is_read_as_the_c_library_reads_it() {
        assert_eq!(scanned(b"13)"), Some(13));
        assert_eq!(scanned(b" \t7)"), Some(7));
        assert_eq!(scanned(b"+3"), Some(3));
        assert_eq!(scanned(b"-1"), Some(u64::MAX));
        assert_eq!(scanned(b"99999999999999999999"), Some(u64::MAX));
        assert_eq!(scanned(b"-99999999999999999999"), Some(u64::MAX));
        assert_eq!(scanned(b"-"), None);
        assert_eq!(scanned(b"x1"), None);
        assert_eq!(scanned(b""), None);
    }

    #[test]
    fn a_template_s_text_is_matched_before_its_number() {
        assert_eq!(scanned_after(b"Copy 3)", "Copy %zu"), Some(3));
        // A blank of the template matches any blanks, none among them.
        assert_eq!(scanned_after(b"Copy03)", "Copy %zu"), Some(3));
        assert_eq!(scanned_after(b"Copy \t 3)", "Copy %zu"), Some(3));
        assert_eq!(scanned_after(b"Cop 3)", "Copy %zu"), None);
        assert_eq!(scanned_after(b"3. Kopie)", "%zu. Kopie"), Some(3));
        // A template without the number, or with another directive before
        // it, reads none.
        assert_eq!(scanned_after(b"Copy 3)", "Copy"), None);
        assert_eq!(scanned_after(b"Copy 3)", "%s %zu"), None);
    }

    #[test]
    fn the_leading_integer_is_read_as_atoi_reads_it() {
        assert_eq!(leading_integer(b"12abc"), 12);
        assert_eq!(leading_integer(b" -4"), -4);
        assert_eq!(leading_integer(b"+5"), 5);
        assert_eq!(leading_integer(b"x"), 0);
        assert_eq!(leading_integer(b"99999999999999999999"), i64::MAX);
        assert_eq!(leading_integer(b"-99999999999999999999"), i64::MIN);
    }

    #[test]
    fn the_c_library_s_blanks_are_its_six() {
        let blanks: Vec<u8> = (0..=u8::MAX).filter(|byte| c_blank(*byte)).collect();
        assert_eq!(blanks, vec![b'\t', b'\n', 0x0b, 0x0c, b'\r', b' ']);
    }

    #[test]
    fn a_base_is_cut_at_a_character_s_boundary() {
        // "\u{e9}" is two bytes: cutting one byte off "a\u{e9}" cuts both.
        assert_eq!(
            shortened("a\u{e9} (2)".to_owned(), "a\u{e9}", 6),
            "a (2)".to_owned()
        );
        assert_eq!(shortened("ab (2)".to_owned(), "ab", 6), "ab (2)");
        assert_eq!(shortened("ab (2)".to_owned(), "ab", 3), "ab (2)");
        assert_eq!(shortened("ab (2)".to_owned(), "ab", 4), " (2)");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// A name too long keeps the longest beginning of its base that is
        /// whole characters and makes it fit, and what follows the base
        /// whole; a name that fits, or that no cut of its base would make
        /// fit, is kept as it is. Technique: property. Oracle: invariant.
        #[test]
        fn a_base_keeps_the_longest_whole_characters_that_fit(
            base in "\\PC{0,12}",
            limit in 0usize..40,
        ) {
            let name = format!("{base} (2)");
            let made = shortened(name.clone(), &base, limit);
            let Some(room) = name.len().checked_sub(limit).filter(|excess| *excess > 0)
                .and_then(|excess| base.len().checked_sub(excess))
            else {
                proptest::prop_assert_eq!(made, name);
                return Ok(());
            };
            let kept = made.strip_suffix(" (2)").expect("what follows the base");
            proptest::prop_assert!(base.starts_with(kept));
            proptest::prop_assert!(kept.len() <= room);
            let next = base[kept.len()..].chars().next();
            proptest::prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > room));
        }
    }
}
