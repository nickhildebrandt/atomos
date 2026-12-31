// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/fallback/src/lib.rs`; its names by atomos's
//! rules, in British spelling, the width table widecharwidth's static built
//! at compile time, its items documented and its tests named as the
//! sentences they prove.
//!
//! This file only contains fallback implementations of functions which have been found to be missing
//! or broken by the configuration scripts.
//!
//! Many of these functions are more or less broken and incomplete.
//!
//! ```
//! use atomos_aosh_fallback::{fish_wcswidth, wcscasecmp};
//! use atomos_aosh_widestring::L;
//!
//! // A CJK ideograph takes two columns of a terminal, a control character no defined width.
//! assert_eq!(fish_wcswidth(L!("ab\u{4e00}")), Some(4));
//! assert_eq!(fish_wcswidth(L!("a\x07")), None);
//! assert!(wcscasecmp(L!("Fish"), L!("fISH")).is_eq());
//! ```

#![forbid(unsafe_code)]

use std::{
    cmp,
    sync::atomic::{AtomicUsize, Ordering},
};

use atomos_aosh_widecharwidth::{LOOKUP_TABLE, WcWidth};
use atomos_aosh_widestring::wstr;

/// Width of ambiguous East Asian characters and, as of TR11, all private-use characters.
/// 1 is the typical default, but we accept any non-negative override via `$fish_ambiguous_width`.
pub static FISH_AMBIGUOUS_WIDTH: AtomicUsize = AtomicUsize::new(1);

/// Width of emoji characters.
///
/// This must be configurable because the value changed between Unicode 8 and Unicode 9, `wcwidth()`
/// is emoji-unaware, and terminal emulators do different things.
///
/// See issues like fish-shell issue 4539 and neovim issue 4976
/// (<https://github.com/neovim/neovim/issues/4976>) for how painful this is.
///
/// Valid values are 1, and 2. 1 is the typical emoji width used in Unicode 8 while some newer
/// terminals use a width of 2 since Unicode 9.
// For some reason, this is declared here and exposed here, but is set in `env_dispatch`.
pub static FISH_EMOJI_WIDTH: AtomicUsize = AtomicUsize::new(2);

/// The number of terminal columns a character takes, or `None` for a character with no defined
/// width (a control character): Unicode's East Asian widths, the ambiguous and private-use ones
/// [`FISH_AMBIGUOUS_WIDTH`] wide and the emoji widened in Unicode 9 [`FISH_EMOJI_WIDTH`] wide.
pub fn fish_wcwidth(c: char) -> Option<usize> {
    // Check for VS16 which selects emoji presentation. This "promotes" a character like U+2764
    // (width 1) to an emoji (probably width 2). So treat it as width 1 so the sums work. See
    // fish-shell issue 2652. VS15 selects text presentation.
    let variation_selector_16 = '\u{FE0F}';
    let variation_selector_15 = '\u{FE0E}';
    if c == variation_selector_16 {
        return Some(1);
    } else if c == variation_selector_15 {
        return Some(0);
    }

    // Check for Emoji_Modifier property. Only the Fitzpatrick modifiers have this, in range
    // 1F3FB..1F3FF. This is a hack because such an emoji appearing on its own would be drawn as
    // width 2, but that's unlikely to be useful. See fish-shell issue 8275.
    if ('\u{1F3FB}'..='\u{1F3FF}').contains(&c) {
        return Some(0);
    }

    let width = LOOKUP_TABLE.classify(c);
    Some(match width {
        WcWidth::NonPrint => return None,
        WcWidth::NonCharacter | WcWidth::Combining | WcWidth::Unassigned => 0,
        WcWidth::Ambiguous | WcWidth::PrivateUse => {
            // TR11: "All private-use characters are by default classified as Ambiguous".
            // Ordering: Relaxed -- a setting read alone, which orders no other memory.
            FISH_AMBIGUOUS_WIDTH.load(Ordering::Relaxed)
        }
        WcWidth::One => 1,
        WcWidth::Two => 2,
        // Ordering: Relaxed -- a setting read alone, which orders no other memory.
        WcWidth::WidenedIn9 => FISH_EMOJI_WIDTH.load(Ordering::Relaxed),
    })
}

/// The number of terminal columns a string takes, the sum of its characters' [`fish_wcwidth`],
/// or `None` where one of them has no defined width.
pub fn fish_wcswidth(s: &wstr) -> Option<usize> {
    fish_wcswidth_canonicalising(s, std::convert::identity)
}

/// [`fish_wcswidth`] of the string with each character first mapped by `canonicalise`: the
/// width of the characters a terminal is shown in place of the string's own.
pub fn fish_wcswidth_canonicalising(s: &wstr, canonicalise: fn(char) -> char) -> Option<usize> {
    let chars = s.chars().map(canonicalise);
    // ascii fast path
    if chars.clone().all(|c| c.is_ascii() && !c.is_ascii_control()) {
        return Some(s.len());
    }

    let mut result = 0;
    for c in chars {
        result += fish_wcwidth(c)?;
    }
    Some(result)
}

/// Compare two wide strings in a case-insensitive fashion: by their characters' full lowercase
/// mappings, so that a character whose lowercase is two characters compares as those two.
pub fn wcscasecmp(lhs: &wstr, rhs: &wstr) -> cmp::Ordering {
    wcscasecmp_fuzzy(lhs, rhs, std::convert::identity)
}

/// Compare two wide strings in a case-insensitive fashion
pub fn wcscasecmp_fuzzy(
    lhs: &wstr,
    rhs: &wstr,
    extra_canonicalisation: fn(char) -> char,
) -> cmp::Ordering {
    lowercase(lhs.chars())
        .map(extra_canonicalisation)
        .cmp(lowercase(rhs.chars()).map(extra_canonicalisation))
}

/// The characters' full lowercase mappings, one after another, read as the characters are read
/// and without a buffer.
pub fn lowercase(chars: impl Iterator<Item = char>) -> impl Iterator<Item = char> {
    lowercase_impl(chars, char::to_lowercase)
}

/// The characters' full lowercase mappings from the last to the first: [`lowercase`] of the
/// characters, reversed, for comparing the ends of strings.
pub fn lowercase_rev(chars: impl DoubleEndedIterator<Item = char>) -> impl Iterator<Item = char> {
    lowercase_impl(chars.rev(), |c| c.to_lowercase().rev())
}

fn lowercase_impl<ToLowercase: Iterator<Item = char>>(
    chars: impl Iterator<Item = char>,
    to_lowercase: fn(char) -> ToLowercase,
) -> impl Iterator<Item = char> {
    /// This struct streams the underlying lowercase chars of a string without allocating.
    struct ToLowerBuffer<Chars: Iterator<Item = char>, ToLowercase: Iterator<Item = char>> {
        to_lowercase: fn(char) -> ToLowercase,
        current: ToLowercase,
        chars: Chars,
    }

    impl<Chars: Iterator<Item = char>, ToLowercase: Iterator<Item = char>> Iterator
        for ToLowerBuffer<Chars, ToLowercase>
    {
        type Item = char;

        fn next(&mut self) -> Option<Self::Item> {
            if let Some(c) = self.current.next() {
                return Some(c);
            }

            self.current = (self.to_lowercase)(self.chars.next()?);
            self.current.next()
        }
    }

    impl<Chars: Iterator<Item = char>, ToLowercase: Iterator<Item = char>>
        ToLowerBuffer<Chars, ToLowercase>
    {
        fn new(mut chars: Chars, to_lowercase: fn(char) -> ToLowercase) -> Self {
            Self {
                to_lowercase,
                current: chars.next().map_or_else(
                    || {
                        let mut empty = to_lowercase('a');
                        _ = empty.next();
                        debug_assert!(empty.next().is_none());
                        empty
                    },
                    to_lowercase,
                ),
                chars,
            }
        }
    }
    ToLowerBuffer::new(chars, to_lowercase)
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use atomos_aosh_widestring::{L, WString};

    use super::{
        fish_wcswidth, fish_wcswidth_canonicalising, fish_wcwidth, lowercase, lowercase_rev,
        wcscasecmp,
    };

    /// Verifies: REQ-SHELL-53. Technique: partition, boundary. Oracle: specification.
    ///
    /// Strings compare by their characters' full lowercase mappings: the empty string first,
    /// case alone no difference, and the dotted capital I (U+0130) equal to the two characters
    /// of its lowercase, `i` and the combining dot above (U+0307).
    #[test]
    fn strings_compare_by_their_full_lowercase_mappings() {
        // Comparison with empty
        assert_eq!(wcscasecmp(L!("a"), L!("")), Ordering::Greater);
        assert_eq!(wcscasecmp(L!(""), L!("a")), Ordering::Less);
        assert_eq!(wcscasecmp(L!(""), L!("")), Ordering::Equal);

        // Basic comparison
        assert_eq!(wcscasecmp(L!("A"), L!("a")), Ordering::Equal);
        assert_eq!(wcscasecmp(L!("B"), L!("a")), Ordering::Greater);
        assert_eq!(wcscasecmp(L!("A"), L!("B")), Ordering::Less);

        // Multi-byte comparison: the dotted capital I (U+0130) lowercases to two characters.
        assert_eq!(wcscasecmp(L!("\u{130}"), L!("i\u{307}")), Ordering::Equal);
        assert_eq!(wcscasecmp(L!("ia"), L!("\u{130}a")), Ordering::Less);
    }

    /// Verifies: REQ-SHELL-53. Technique: partition. Oracle: specification.
    ///
    /// The lowercase of a string is each character's full lowercase mapping in order, and its
    /// reverse the same characters from the last; an empty string has none.
    #[test]
    fn the_lowercase_runs_forwards_and_backwards_over_full_mappings() {
        let forwards: WString = lowercase(L!("Ab\u{130}").chars()).collect();
        assert_eq!(forwards, L!("abi\u{307}"));
        let backwards: WString = lowercase_rev(L!("Ab\u{130}").chars()).collect();
        assert_eq!(backwards, L!("\u{307}iba"));
        assert_eq!(lowercase(L!("").chars()).count(), 0);
        assert_eq!(lowercase_rev(L!("").chars()).count(), 0);
    }

    /// Verifies: REQ-SHELL-145. Technique: partition. Oracle: specification.
    ///
    /// A character's width on a terminal is Unicode's East Asian width: one column for a narrow
    /// letter and for an ambiguous one by default, two for a wide ideograph and an emoji, none
    /// for a combining mark, the text presentation selector and a skin-tone modifier, one for
    /// the emoji presentation selector, and no defined width for a control character.
    #[test]
    fn a_characters_width_is_its_east_asian_width() {
        assert_eq!(fish_wcwidth('a'), Some(1));
        assert_eq!(fish_wcwidth('\u{a1}'), Some(1)); // inverted exclamation mark, ambiguous
        assert_eq!(fish_wcwidth('\u{4e00}'), Some(2)); // CJK ideograph one
        assert_eq!(fish_wcwidth('\u{1f600}'), Some(2)); // grinning face
        assert_eq!(fish_wcwidth('\u{301}'), Some(0)); // combining acute accent
        assert_eq!(fish_wcwidth('\u{fe0e}'), Some(0)); // variation selector 15
        assert_eq!(fish_wcwidth('\u{fe0f}'), Some(1)); // variation selector 16
        assert_eq!(fish_wcwidth('\u{1f3fb}'), Some(0)); // light skin tone modifier
        assert_eq!(fish_wcwidth('\u{1f3ff}'), Some(0)); // dark skin tone modifier
        assert_eq!(fish_wcwidth('\x07'), None);
    }

    /// Verifies: REQ-SHELL-145. Technique: partition. Oracle: specification.
    ///
    /// A string's width is the sum of its characters' widths, and none where one character has
    /// no defined width -- unless the canonical form shown in its place has one.
    #[test]
    fn a_strings_width_is_the_sum_of_its_characters_widths() {
        fn shown(c: char) -> char {
            if c.is_control() { '?' } else { c }
        }

        assert_eq!(fish_wcswidth(L!("")), Some(0));
        assert_eq!(fish_wcswidth(L!("abc")), Some(3));
        assert_eq!(fish_wcswidth(L!("a\u{4e00}e\u{301}")), Some(4));
        assert_eq!(fish_wcswidth(L!("a\tb")), None);
        assert_eq!(fish_wcswidth_canonicalising(L!("a\tb"), shown), Some(3));
        assert_eq!(
            fish_wcswidth_canonicalising(L!("\u{4e00}\x07"), shown),
            Some(3)
        );
        assert_eq!(fish_wcswidth_canonicalising(L!(""), shown), Some(0));
    }
}
