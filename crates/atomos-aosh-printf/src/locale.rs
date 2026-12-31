// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/printf/src/locale.rs`; its items
//! documented, its tests named as the sentences they prove, and a locale
//! without a thousands separator leaving the digits ungrouped rather than
//! panicking.
//!
//! The numeric locale printf formats by: its decimal point, and how the
//! `'` flag groups the digits of a number (POSIX.1-2024, XBD 7.3.4
//! `LC_NUMERIC`).

/// The numeric locale. Note this is a pure value type.
#[derive(Debug, Clone, Copy)]
pub struct Locale {
    /// The decimal point. Only single-char decimal points are supported.
    pub decimal_point: char,

    /// The thousands separator, or None if none.
    /// Note some obscure locales like it_IT.ISO8859-15 seem to have a multi-char thousands separator!
    /// We do not support that.
    pub thousands_sep: Option<char>,

    /// The grouping of digits.
    /// This is to be read from left to right.
    /// For example, the number 88888888888888 with a grouping of [2, 3, 4, 4]
    /// would produce the string "8,8888,8888,888,88".
    /// If 0, no grouping at all.
    pub grouping: [u8; 4],

    /// If true, the group is repeated.
    /// If false, there are no groups after the last.
    pub group_repeat: bool,
}

impl Locale {
    /// Given a string containing only ASCII digits, return a new string with thousands separators applied.
    /// A locale without a thousands separator groups nothing: the digits
    /// come back as they are, as [`Locale::separator_count`] counts no
    /// separator for them.
    #[must_use]
    pub fn apply_grouping(&self, mut input: &str) -> String {
        debug_assert!(input.bytes().all(|b| b.is_ascii_digit()));
        let Some(separator) = self.thousands_sep else {
            return input.to_owned();
        };
        let mut result = String::with_capacity(input.len() + self.separator_count(input.len()));
        while !input.is_empty() {
            let group_size = self.next_group_size(input.len());
            let (group, rest) = input.split_at(group_size);
            result.push_str(group);
            if !rest.is_empty() {
                result.push(separator);
            }
            input = rest;
        }
        result
    }

    /// The group repeated beyond the last of [`Locale::grouping`], or 0 where none is.
    fn repeat_group(&self) -> u8 {
        let [.., last] = self.grouping;
        if self.group_repeat { last } else { 0 }
    }

    // Given a count of remaining digits, return the number of characters in the next group, from the left (most significant).
    fn next_group_size(&self, digits_left: usize) -> usize {
        let mut accum: usize = 0;
        for group in self.grouping {
            if digits_left <= accum + group as usize {
                return digits_left - accum;
            }
            accum += group as usize;
        }
        // accum now contains the sum of all groups.
        // Maybe repeat.
        debug_assert!(digits_left >= accum);
        let repeat_group = self.repeat_group();

        if repeat_group == 0 {
            // No further grouping.
            digits_left - accum
        } else {
            // Divide remaining digits by repeat_group.
            // Apply any remainder to the first group.
            let res = (digits_left - accum) % (repeat_group as usize);
            if res > 0 { res } else { repeat_group as usize }
        }
    }

    /// How many thousands separators grouping `digits_count` digits
    /// writes: none where the locale has no separator.
    #[must_use]
    pub fn separator_count(&self, digits_count: usize) -> usize {
        if self.thousands_sep.is_none() {
            return 0;
        }
        let mut sep_count = 0;
        let mut accum = 0;
        for group in self.grouping {
            if digits_count <= accum + group as usize {
                return sep_count;
            }
            if group > 0 {
                sep_count += 1;
            }
            accum += group as usize;
        }
        debug_assert!(digits_count >= accum);
        let repeat_group = self.repeat_group();
        // Divide remaining digits by repeat_group.
        // -1 because it's "100,000" and not ",100,100".
        if repeat_group > 0 && digits_count > accum {
            sep_count += (digits_count - accum - 1) / repeat_group as usize;
        }
        sep_count
    }
}

/// The "C" numeric locale.
pub const C_LOCALE: Locale = Locale {
    decimal_point: '.',
    thousands_sep: None,
    grouping: [0; 4],
    group_repeat: false,
};

/// The numeric locale of `en_US`: a point, and a comma between each three
/// digits; the examples' and the tests' locale with a separator.
pub const EN_US_LOCALE: Locale = Locale {
    decimal_point: '.',
    thousands_sep: Some(','),
    grouping: [3, 3, 3, 3],
    group_repeat: true,
};

#[cfg(test)]
mod tests {
    use super::{C_LOCALE, EN_US_LOCALE, Locale};

    /// Verifies: REQ-SHELL-224. Technique: partition (a locale of equal
    /// groups, and groups of several sizes, ending in 0 or repeated or
    /// not). Oracle: specification (POSIX.1-2024, XBD 7.3.4 `grouping`:
    /// each group's size from the right, the last repeated, a 0 ending
    /// the grouping).
    #[test]
    fn digits_are_grouped_by_each_group_size_of_the_locale() {
        let input = "123456789";
        let mut result: String;

        // en_US has commas.
        assert_eq!(EN_US_LOCALE.thousands_sep, Some(','));
        result = EN_US_LOCALE.apply_grouping(input);
        assert_eq!(result, "123,456,789");

        // Test weird locales.
        let input: &str = "1234567890123456";
        let mut locale: Locale = C_LOCALE;
        locale.thousands_sep = Some('!');

        locale.grouping = [5, 3, 1, 0];
        locale.group_repeat = false;
        result = locale.apply_grouping(input);
        assert_eq!(result, "1234567!8!901!23456");

        // group_repeat doesn't matter because trailing group is 0
        locale.grouping = [5, 3, 1, 0];
        locale.group_repeat = true;
        result = locale.apply_grouping(input);
        assert_eq!(result, "1234567!8!901!23456");

        locale.grouping = [5, 3, 1, 2];
        locale.group_repeat = false;
        result = locale.apply_grouping(input);
        assert_eq!(result, "12345!67!8!901!23456");

        locale.grouping = [5, 3, 1, 2];
        locale.group_repeat = true;
        result = locale.apply_grouping(input);
        assert_eq!(result, "1!23!45!67!8!901!23456");
    }

    /// Verifies: REQ-SHELL-224. Technique: partition (the locale without
    /// a separator). Oracle: specification (POSIX.1-2024, XBD 7.3.4: an
    /// empty `thousands_sep` puts no separator between the groups).
    #[test]
    fn a_locale_without_a_separator_leaves_the_digits_ungrouped() {
        assert_eq!(C_LOCALE.thousands_sep, None);
        assert_eq!(C_LOCALE.apply_grouping("123"), "123");
        assert_eq!(C_LOCALE.separator_count(3), 0);
    }

    /// Verifies: REQ-SHELL-224. Technique: partition (the locales above,
    /// each length of digits up to 16). Oracle: invariant (the digits
    /// with the separators counted are as long as the grouped text).
    #[test]
    fn the_separator_count_foretells_the_grouped_length() {
        fn validate_grouping_length_hint(locale: Locale, mut input: &str) {
            loop {
                let expected = locale.separator_count(input.len()) + input.len();
                let actual = locale.apply_grouping(input).len();
                assert_eq!(expected, actual);
                if input.is_empty() {
                    break;
                }
                input = &input[1..];
            }
        }

        validate_grouping_length_hint(EN_US_LOCALE, "123456789");

        // Test weird locales.
        let input = "1234567890123456";
        let mut locale: Locale = C_LOCALE;
        locale.thousands_sep = Some('!');

        locale.grouping = [5, 3, 1, 0];
        locale.group_repeat = false;
        validate_grouping_length_hint(locale, input);

        // group_repeat doesn't matter because trailing group is 0
        locale.grouping = [5, 3, 1, 0];
        locale.group_repeat = true;
        validate_grouping_length_hint(locale, input);

        locale.grouping = [5, 3, 1, 2];
        locale.group_repeat = false;
        validate_grouping_length_hint(locale, input);

        locale.grouping = [5, 3, 1, 2];
        locale.group_repeat = true;
        validate_grouping_length_hint(locale, input);
    }
}
