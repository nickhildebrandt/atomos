// SPDX-License-Identifier: Apache-2.0

//! Which of two versions is the newer, as systemd-boot compares an entry's
//! version and its ID: the UAPI Group's Version Format Specification,
//! systemd's `strverscmp_improved()` (`src/fundamental/string-util.c`,
//! systemd 257 and 263 alike), ported step by step.
//!
//! A version is read as segments, each a run of digits or of letters, every
//! other character a separator that is dropped. Four characters before a
//! segment say what it is: `~` a pre-release, older than anything, `-` the
//! release after the version, `^` a patch of it, newer than a release, and
//! `.` a point release. A segment of digits is newer than one of letters,
//! digits compare as numbers (noughts before them dropped), letters by their
//! bytes, the longer run the newer; and of two versions equal as far as both
//! go, the one with more segments is the newer -- but where the rest begins
//! with `~`.

use std::cmp::Ordering;

/// How `one` compares with `other` as versions: [`Ordering::Greater`] where
/// `one` is the newer, as `strverscmp_improved(one, other)` is above nought.
/// An absent version is the empty one, as systemd's `strempty()` makes it.
#[must_use]
pub fn compare(one: &str, other: &str) -> Ordering {
    let (mut a, mut b) = (one.as_bytes(), other.as_bytes());
    loop {
        a = from_a_valid_character(a);
        b = from_a_valid_character(b);
        // A pre-release, `~`: the version prefixed with it is the older.
        if let Some(both) = before_both(&mut a, &mut b, b'~') {
            return both;
        }
        // At the end of either: the longer is the newer.
        if a.is_empty() || b.is_empty() {
            return first(a).cmp(&first(b));
        }
        // The release, the patch and the point release, in this order.
        for separator in *b"-^." {
            if let Some(both) = before_both(&mut a, &mut b, separator) {
                return both;
            }
        }
        let (segment, rest) = if first(a).is_ascii_digit() || first(b).is_ascii_digit() {
            numeric(a, b)
        } else {
            alphabetic(a, b)
        };
        if segment != Ordering::Equal {
            return segment;
        }
        (a, b) = rest;
    }
}

/// The first byte of `text`, or nought at its end -- the terminating NUL
/// systemd compares there.
fn first(text: &[u8]) -> u8 {
    text.first().copied().unwrap_or(0)
}

/// `text` from its first character a version may hold: a digit, a letter,
/// or one of `~-^.`.
fn from_a_valid_character(text: &[u8]) -> &[u8] {
    let at = text
        .iter()
        .position(|byte| byte.is_ascii_alphanumeric() || b"~-^.".contains(byte))
        .unwrap_or(text.len());
    &text[at..]
}

/// Where either of `a` and `b` begins with `separator`: the older the one
/// that does not -- [`Ordering`] of `a` to `b` -- where only one does, and
/// where both do, both read on after it. Nothing where neither does, or
/// both.
fn before_both(a: &mut &[u8], b: &mut &[u8], separator: u8) -> Option<Ordering> {
    let (at_a, at_b) = (first(a) == separator, first(b) == separator);
    if !at_a && !at_b {
        return None;
    }
    // `CMP(*a != separator, *b != separator)`: the one with it is the older,
    // but for `~`, the pre-release, whose rule is the same.
    let order = (!at_a).cmp(&!at_b);
    if order != Ordering::Equal {
        return Some(order);
    }
    *a = &a[1..];
    *b = &b[1..];
    None
}

/// The leading digits of `a` and `b` compared, where either begins with
/// one: a run of digits is newer than none, then the longer number -- its
/// noughts before it dropped -- then the greater; and what follows each.
fn numeric<'a, 'b>(a: &'a [u8], b: &'b [u8]) -> (Ordering, (&'a [u8], &'b [u8])) {
    let run = |text: &[u8]| text.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let (length_a, length_b) = (run(a), run(b));
    let rest = (&a[length_a..], &b[length_b..]);
    let order = (length_a > 0).cmp(&(length_b > 0));
    if order != Ordering::Equal {
        return (order, rest);
    }
    let (digits_a, digits_b) = (significant(a, length_a), significant(b, length_b));
    let order = digits_a
        .len()
        .cmp(&digits_b.len())
        .then_with(|| digits_a.cmp(digits_b));
    (order, rest)
}

/// The first `length` bytes of `text`, digits, without the noughts before
/// them.
fn significant(text: &[u8], length: usize) -> &[u8] {
    let noughts = text[..length]
        .iter()
        .take_while(|byte| **byte == b'0')
        .count();
    &text[noughts..length]
}

/// The leading letters of `a` and `b` compared: by their bytes as far as
/// the shorter goes, then the longer run the newer; and what follows each.
fn alphabetic<'a, 'b>(a: &'a [u8], b: &'b [u8]) -> (Ordering, (&'a [u8], &'b [u8])) {
    let run = |text: &[u8]| {
        text.iter()
            .take_while(|byte| byte.is_ascii_alphabetic())
            .count()
    };
    let (length_a, length_b) = (run(a), run(b));
    let shorter = length_a.min(length_b);
    let order = a[..shorter]
        .cmp(&b[..shorter])
        .then_with(|| length_a.cmp(&length_b));
    (order, (&a[length_a..], &b[length_b..]))
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::compare;

    /// Verifies: REQ-BOOT-216. Technique: partition. Oracle: specification.
    #[test]
    fn versions_are_ordered_as_the_uapi_version_format_lists_them() {
        // the UAPI Group's Version Format Specification, the
        // order systemd-boot ranks entries' versions and IDs by. Technique:
        // the specification's own example list, each later version newer
        // than every earlier one. Oracle: the list in systemd's
        // `strverscmp_improved()`, oldest first.
        let listed = [
            "122.1",
            "123~rc1-1",
            "123",
            "123-a",
            "123-a.1",
            "123-1",
            "123-1.1",
            "123^post1",
            "123.a-1",
            "123.1-1",
            "123a-1",
            "124-1",
        ];
        for (at, older) in listed.iter().enumerate() {
            for newer in &listed[at + 1..] {
                assert_eq!(compare(older, newer), Ordering::Less, "{older} < {newer}");
                assert_eq!(
                    compare(newer, older),
                    Ordering::Greater,
                    "{newer} > {older}"
                );
            }
            assert_eq!(compare(older, older), Ordering::Equal, "{older}");
        }
    }

    /// Verifies: REQ-BOOT-216. Technique: boundary. Oracle: specification.
    #[test]
    fn noughts_before_a_number_and_characters_no_version_holds_change_nothing() {
        // systemd's `strverscmp_improved()` -- leading noughts
        // skipped, and every character but a digit, a letter and `~-^.` a
        // separator dropped. Technique: equivalence partition. Oracle: the
        // function's own comment, "'123_a' is equivalent to '123a'".
        for (one, other) in [
            ("00123", "123"),
            ("123_a", "123a"),
            ("1.0", "1.0"),
            ("", ""),
            ("_", ""),
        ] {
            assert_eq!(compare(one, other), Ordering::Equal, "{one} = {other}");
        }
        // A number longer is greater, though its first digit is smaller.
        assert_eq!(compare("12345", "999"), Ordering::Greater);
        // Letters by their bytes: capitals before small letters.
        assert_eq!(compare("T", "t"), Ordering::Less);
        assert_eq!(compare("abc", "abcde"), Ordering::Less);
        // More segments is newer, but where the rest is a pre-release.
        assert_eq!(compare("1.0", "1"), Ordering::Greater);
        assert_eq!(compare("1~rc1", "1"), Ordering::Less);
        assert_eq!(compare("", "1"), Ordering::Less);
        // A run of digits is newer than a run of letters.
        assert_eq!(compare("1.1", "1.a"), Ordering::Greater);
    }

    /// Verifies: REQ-BOOT-216. Technique: partition. Oracle: specification.
    #[test]
    fn atomos_s_versions_are_ordered_by_their_moment() {
        // decision 0078 as amended 2026-12-23 -- a version is the
        // moment of its inputs, `20261209T0130Z`, newer the later.
        // Technique: boundary, a minute apart and a year apart. Oracle: the
        // moments' own order.
        assert_eq!(
            compare("20261209T0131Z", "20261209T0130Z"),
            Ordering::Greater
        );
        assert_eq!(compare("20251231T2359Z", "20261209T0130Z"), Ordering::Less);
        // Under its name, folded or not, the same moment is the same version
        // but for its letters' case: `T` and `Z` are older than `t` and `z`.
        assert_eq!(
            compare("atomos_20261209T0130Z.efi", "atomos_20261209t0130z.efi"),
            Ordering::Less
        );
    }
}
