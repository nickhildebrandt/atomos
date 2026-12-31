// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/wcstringutil/src/lib.rs`; the Cygwin
//! executable suffix's stripping cut, its items documented and named by
//! atomos's rules, its `expect` and `unwrap` made constructions that cannot
//! fail, `#[inline(always)]` made `#[inline]`, `truncate` to nought
//! answering nothing where fish panicked, tests added that hold every line,
//! and its tests named as the sentences they prove, their macros functions.
//!
//! Helper functions for working with wcstring.
//!
//! ```
//! use atomos_aosh_wcstringutil::{ContainType, join_strings, split_string_tok, string_fuzzy_match_string};
//! use atomos_aosh_widestring::L;
//!
//! let words = split_string_tok(L!(" fish  shell "), L!(" "), None);
//! assert_eq!(join_strings(&words, '-'), "fish-shell");
//! let found = string_fuzzy_match_string(L!("sh"), L!("fish"), false);
//! assert_eq!(found.map(|found| found.typ), Some(ContainType::Substr));
//! ```

#![forbid(unsafe_code)]

use atomos_aosh_fallback::{fish_wcwidth, lowercase, lowercase_rev, wcscasecmp, wcscasecmp_fuzzy};
use atomos_aosh_widestring::{ELLIPSIS_CHAR, L, WExt as _, WString, wstr};

/// Return the number of newlines in a string.
#[must_use]
pub fn count_newlines(s: &wstr) -> usize {
    // This is a performance-sensitive function.
    // The native filter().count() produces sub-optimal codegen because of overflow checks,
    // which we currently enable in release mode. Implement it more efficiently.
    let mut count: usize = 0;
    for c in s.as_char_slice() {
        if *c == '\n' {
            count = count.wrapping_add(1);
        }
    }
    count
}

/// How one sequence of characters begins another, as [`is_prefix`] answers.
#[derive(Debug, PartialEq)]
pub enum IsPrefix {
    /// The first sequence is a proper prefix of the second: shorter, and its beginning.
    Prefix,
    /// The two sequences are equal.
    Equal,
}

/// Whether the characters of `lhs` begin those of `rhs`: `Equal` where they are the same,
/// `Prefix` where `lhs` ends first, and `None` where they differ or `rhs` ends first.
pub fn is_prefix(
    mut lhs: impl Iterator<Item = char>,
    mut rhs: impl Iterator<Item = char>,
) -> Option<IsPrefix> {
    use IsPrefix::{Equal, Prefix};
    loop {
        match (lhs.next(), rhs.next()) {
            (None, None) => return Some(Equal),
            (None, Some(_)) => return Some(Prefix),
            (Some(_), None) => return None,
            (Some(lhs), Some(rhs)) => {
                if lhs != rhs {
                    return None;
                }
            }
        }
    }
}

/// Test if a string prefixes another without regard to case. Returns true if a is a prefix of b.
#[must_use]
pub fn string_prefixes_string_case_insensitive(proposed_prefix: &wstr, value: &wstr) -> bool {
    let proposed_prefix = lowercase(proposed_prefix.chars());
    let value = lowercase(value.chars());
    is_prefix(proposed_prefix, value).is_some()
}

/// [`string_prefixes_string_case_insensitive`] where `icase`, [`string_prefixes_string`]
/// otherwise.
#[must_use]
pub fn string_prefixes_string_maybe_case_insensitive(
    icase: bool,
    proposed_prefix: &wstr,
    value: &wstr,
) -> bool {
    (if icase {
        string_prefixes_string_case_insensitive
    } else {
        string_prefixes_string
    })(proposed_prefix, value)
}

/// Test if a string is a suffix of another without regard to case.
#[must_use]
pub fn string_suffixes_string_case_insensitive(proposed_suffix: &wstr, value: &wstr) -> bool {
    let proposed_suffix = lowercase_rev(proposed_suffix.chars());
    let value = lowercase_rev(value.chars());
    is_prefix(proposed_suffix, value).is_some()
}

/// Test if a string prefixes another. Returns true if a is a prefix of b.
#[must_use]
pub fn string_prefixes_string(proposed_prefix: &wstr, value: &wstr) -> bool {
    value.as_slice().starts_with(proposed_prefix.as_slice())
}

/// Test if a string is a suffix of another.
#[must_use]
pub fn string_suffixes_string(proposed_suffix: &wstr, value: &wstr) -> bool {
    value.as_slice().ends_with(proposed_suffix.as_slice())
}

/// Test if a string matches a subsequence of another.
/// Note subsequence is not substring: "foo" is a subsequence of "follow" for example.
#[must_use]
pub fn subsequence_in_string(needle: &wstr, haystack: &wstr) -> bool {
    // Impossible if needle is larger than haystack.
    if needle.len() > haystack.len() {
        return false;
    }

    if needle.is_empty() {
        // Empty strings are considered to be subsequences of everything.
        return true;
    }

    let mut needle_it = needle.chars().peekable();
    for c in haystack.chars() {
        needle_it.next_if_eq(&c);

        if needle_it.peek().is_none() {
            return true;
        }
    }
    // We succeeded if we exhausted our sequence.
    needle_it.peek().is_none()
}

/// The character fuzzy matching compares in place of `c`: `-` for `_`, so
/// that the two are equal (fish-shell issue 3584), and `c` itself otherwise.
fn fuzzy_canonicalise(c: char) -> char {
    if c == '_' { '-' } else { c }
}

/// Case-insensitive string search, modelled after C++'s `std::string::find()`.
/// `fuzzy` indicates this is being used for fuzzy matching and case insensitivity is
/// expanded to include symbolic characters (fish-shell issue 3584).
/// Return the offset of the first case-insensitive matching instance of `needle` within
/// `haystack`, or `None` if no results were found.
#[must_use]
pub fn ifind(haystack: &wstr, needle: &wstr, fuzzy: bool /* = false */) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .as_char_slice()
        .windows(needle.len())
        .position(|window| {
            wcscasecmp_fuzzy(
                wstr::from_char_slice(window),
                needle,
                if fuzzy {
                    fuzzy_canonicalise
                } else {
                    std::convert::identity
                },
            )
            .is_eq()
        })
}

/// The ways one string can contain another.
///
/// Note that the order of entries below affects the sort order of completions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ContainType {
    /// Exact match
    Exact,
    /// Prefix match: `foo` matches `foobar`
    Prefix,
    /// Substring match: `ooba` matches `foobar`
    Substr,
    /// Subsequence match: `fbr` matches `foobar`
    Subseq,
}

/// The case-folding required for the match.
///
/// Note that the order of entries below affects the sort order of completions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CaseSensitivity {
    /// Exact match: `foobar` only matches `foobar`
    Sensitive,
    /// Case insensitive match if lowercase input: `foobar` matches `FooBar`.
    Smart,
    /// Case insensitive: `FooBaR` matches `foobAr`
    Insensitive,
}

/// A lightweight value-type describing how closely a string fuzzy-matches another string.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StringFuzzyMatch {
    /// Whether the match begins after a separator of the candidate rather than at its start,
    /// which ranks it after every match that does not.
    pub from_separator: bool,
    /// How the string is contained in the other.
    pub typ: ContainType,
    /// The case-folding the match needed.
    pub case_fold: CaseSensitivity,
}

impl StringFuzzyMatch {
    /// A match of the kind `typ` with the case-folding `case_fold`, not from a separator.
    #[must_use]
    pub fn new(typ: ContainType, case_fold: CaseSensitivity) -> Self {
        Self {
            from_separator: false,
            typ,
            case_fold,
        }
    }
    /// Helper to return an exact match, of the same case.
    #[inline]
    #[must_use]
    pub fn exact_match() -> Self {
        Self::new(ContainType::Exact, CaseSensitivity::Sensitive)
    }
    /// Return whether this is a samecase exact match.
    #[inline]
    #[must_use]
    pub fn is_samecase_exact(&self) -> bool {
        self.typ == ContainType::Exact && self.case_fold == CaseSensitivity::Sensitive
    }
    /// Return if we are exact or prefix match.
    #[inline]
    #[must_use]
    pub fn is_exact_or_prefix(&self) -> bool {
        matches!(self.typ, ContainType::Exact | ContainType::Prefix)
    }
    /// Return if our match requires a full replacement, i.e. is not a strict extension of our
    /// existing string. This is false only if our case matches and our type is prefix or exact.
    #[inline]
    #[must_use]
    pub fn requires_full_replacement(&self) -> bool {
        if self.case_fold != CaseSensitivity::Sensitive {
            return true;
        }
        matches!(self.typ, ContainType::Substr | ContainType::Subseq)
    }

    /// Try creating a fuzzy match for `string` against `match_against`.
    /// `string` is something like `foo` and `match_against` is like `FooBar`.
    /// If `anchor_start` is set, then only exact and prefix matches are permitted.
    #[must_use]
    pub fn try_create(
        string: &wstr,
        match_against: &wstr,
        anchor_start: bool,
    ) -> Option<StringFuzzyMatch> {
        // Helper to lazily compute if case insensitive matches should use icase or smartcase.
        // Use icase if the input contains any uppercase characters, smartcase otherwise.
        #[inline]
        fn get_case_fold(s: &wstr) -> CaseSensitivity {
            if s.chars().any(char::is_uppercase) {
                CaseSensitivity::Insensitive
            } else {
                CaseSensitivity::Smart
            }
        }

        // A string cannot fuzzy match against a shorter string.
        if string.len() > match_against.len() {
            return None;
        }

        // exact samecase
        if string == match_against {
            return Some(StringFuzzyMatch::new(
                ContainType::Exact,
                CaseSensitivity::Sensitive,
            ));
        }

        // prefix samecase
        if match_against.starts_with(string) {
            return Some(StringFuzzyMatch::new(
                ContainType::Prefix,
                CaseSensitivity::Sensitive,
            ));
        }

        // exact icase
        if wcscasecmp(string, match_against).is_eq() {
            return Some(StringFuzzyMatch::new(
                ContainType::Exact,
                get_case_fold(string),
            ));
        }

        // prefix icase
        if string_prefixes_string_case_insensitive(string, match_against) {
            return Some(StringFuzzyMatch::new(
                ContainType::Prefix,
                get_case_fold(string),
            ));
        }

        // If anchor_start is set, this is as far as we go.
        if anchor_start {
            return None;
        }

        // substr samecase
        if match_against
            .as_char_slice()
            .windows(string.len())
            .any(|window| wstr::from_char_slice(window) == string)
        {
            return Some(StringFuzzyMatch::new(
                ContainType::Substr,
                CaseSensitivity::Sensitive,
            ));
        }

        // substr icase
        if ifind(match_against, string, true /* fuzzy */).is_some() {
            return Some(StringFuzzyMatch::new(
                ContainType::Substr,
                get_case_fold(string),
            ));
        }

        // subseq samecase
        if subsequence_in_string(string, match_against) {
            return Some(StringFuzzyMatch::new(
                ContainType::Subseq,
                CaseSensitivity::Sensitive,
            ));
        }

        // We do not currently test subseq icase.
        None
    }

    /// The match's rank among a candidate's matches, smaller for a better one: a match not from
    /// a separator before one from a separator, then by its kind (exact and prefix alike), then
    /// by its case-folding (smart case as same case).
    #[must_use]
    pub fn rank(&self) -> u32 {
        // Combine our type and our case fold into a single number, such that better matches are
        // smaller. Treat 'exact' types the same as 'prefix' types; this is because we do not
        // prefer exact matches to prefix matches when presenting completions to the user.
        // Treat smartcase the same as samecase; see fish-shell issue 3978.
        let effective_type = if self.typ == ContainType::Exact {
            ContainType::Prefix
        } else {
            self.typ
        };
        let effective_case = if self.case_fold == CaseSensitivity::Smart {
            CaseSensitivity::Sensitive
        } else {
            self.case_fold
        };

        // Separator dominates type dominates fold.
        (u32::from(self.from_separator) << 4)
            + ((effective_type as u32) << 2)
            + (effective_case as u32)
    }
}

/// Cover over [`StringFuzzyMatch::try_create`].
#[must_use]
pub fn string_fuzzy_match_string(
    string: &wstr,
    match_against: &wstr,
    anchor_start: bool, /* = false */
) -> Option<StringFuzzyMatch> {
    StringFuzzyMatch::try_create(string, match_against, anchor_start)
}

/// Split a string by runs of any of the separator characters provided in `seps`.
/// Note the delimiters are the characters in `seps`, not `seps` itself.
/// `seps` may contain the NUL character.
/// Do not output more than `max_results` results. If we are to output exactly that much,
/// the last output is the remainder of the input, including leading delimiters,
/// except for the first. This is historical behaviour.
/// Example: `split_string_tok(" a  b   c ", " ", 3)` -> `{"a", "b", "  c  "}`
///
/// # Panics
///
/// Only on a broken invariant of its own: more results than `max_results`.
#[must_use]
pub fn split_string_tok<'val>(
    val: &'val wstr,
    seps: &wstr,
    max_results: Option<usize>,
) -> Vec<&'val wstr> {
    let mut out = vec![];
    let val = val.as_char_slice();
    let end = val.len();
    let mut pos = 0;
    let max_results = max_results.unwrap_or(usize::MAX);
    while pos < end && out.len() + 1 < max_results {
        // Skip leading seps.
        let Some(skipped) = val[pos..].iter().position(|c| !seps.contains(*c)) else {
            pos = end;
            break;
        };
        pos += skipped;

        // Find next sep.
        let next_sep = val[pos..]
            .iter()
            .position(|c| seps.contains(*c))
            .map_or(end, |p| pos + p);
        out.push(wstr::from_char_slice(&val[pos..next_sep]));
        // Note we skip exactly one sep here. This is because on the last iteration we retain all
        // but the first leading separators. This is historical.
        pos = next_sep + 1;
    }
    if pos < end && max_results > 0 {
        assert_eq!(out.len() + 1, max_results, "Should have split the max");
        out.push(wstr::from_char_slice(&val[pos..]));
    }
    assert!(out.len() <= max_results, "Got too many results");
    out
}

/// Joins strings with a separator.
/// This supports both <code>&[&[wstr]]</code> and <code>&[&[WString]]</code>
pub fn join_strings<S: AsRef<wstr>>(strs: &[S], sep: char) -> WString {
    if strs.is_empty() {
        return WString::new();
    }
    let capacity = strs.iter().fold(0, |acc, s| acc + s.as_ref().len()) + strs.len() - 1;
    let mut result = WString::with_capacity(capacity);
    for (i, s) in strs.iter().enumerate() {
        if i > 0 {
            result.push(sep);
        }
        result.push_utfstr(&s);
    }
    result
}

/// Whether a text reads as true: it begins with `Y`, `T`, `y`, `t` or `1`.
#[must_use]
pub fn bool_from_string(x: &wstr) -> bool {
    matches!(x.chars().next(), Some('Y' | 'T' | 'y' | 't' | '1'))
}

/// Given iterators into a string (forward or reverse), splits the haystack iterators
/// about the needle sequence, up to max times. Inserts splits into the output array.
/// If the iterators are forward, this does the normal thing.
/// If the iterators are backward, this returns reversed strings, in reversed order!
/// If the needle is empty, split on individual elements (characters).
/// Max output entries will be max + 1 (after max splits)
#[must_use]
pub fn split_about<'haystack>(
    haystack: &'haystack wstr,
    needle: &wstr,
    max: usize,     /*=usize::MAX*/
    no_empty: bool, /*=false*/
) -> Vec<&'haystack wstr> {
    let mut output = vec![];
    let mut remaining = max;
    let mut haystack = haystack.as_char_slice();
    while remaining > 0 && !haystack.is_empty() {
        let split_point = if needle.is_empty() {
            // empty needle, we split on individual elements
            1
        } else {
            match haystack
                .windows(needle.len())
                .position(|window| window == needle.as_char_slice())
            {
                Some(pos) => pos,
                None => break, // not found
            }
        };

        if haystack.len() == split_point {
            break;
        }

        if !no_empty || split_point != 0 {
            output.push(wstr::from_char_slice(&haystack[..split_point]));
        }
        remaining -= 1;
        // Need to skip over the needle for the next search note that the needle may be empty.
        haystack = &haystack[split_point + needle.len()..];
    }
    // Trailing component, possibly empty.
    if !no_empty || !haystack.is_empty() {
        output.push(wstr::from_char_slice(haystack));
    }
    output
}

/// The string cut to `max_len` characters, its last one the ellipsis where it was longer.
// TODO: This should work on render width rather than the number of codepoints.
#[must_use]
pub fn truncate(input: &wstr, max_len: usize) -> WString {
    if input.len() <= max_len {
        return input.to_owned();
    }
    // Nothing fits in nought characters, not even the ellipsis (fish
    // subtracted one from nought here and panicked).
    let Some(kept) = max_len.checked_sub(1) else {
        return WString::new();
    };
    let mut output = input[..kept].to_owned();
    output.push(ELLIPSIS_CHAR);
    output
}

fn trim_indices(input: &wstr, any_of: Option<&wstr>) -> std::ops::Range<usize> {
    let any_of = any_of.unwrap_or(L!("\t\x0B \r\n"));
    let Some(prefix) = input.chars().position(|c| !any_of.contains(c)) else {
        return 0..0;
    };
    // The character kept first is kept last where no later one is.
    let suffix = input
        .chars()
        .rposition(|c| !any_of.contains(c))
        .unwrap_or(prefix);
    prefix..(suffix + 1)
}

/// Remove leading and trailing characters in `any_of` from the string.
/// By default, trim whitespace.
#[must_use]
pub fn trim<'a>(input: &'a wstr, any_of: Option<&wstr>) -> &'a wstr {
    let range = trim_indices(input, any_of);
    &input[range]
}

/// Remove leading and trailing characters in `any_of` from the string.
/// By default, trim whitespace.
/// This trims in-place.
pub fn trim_in_place(input: &mut WString, any_of: Option<&wstr>) {
    let range = trim_indices(input, any_of);
    input.truncate(range.end);
    input.drain(0..range.start);
}

/// Return the number of escaping backslashes before a character.
/// `index` may be "one past the end."
///
/// # Panics
///
/// Where `index` lies beyond one past the end of `text`.
#[must_use]
pub fn count_preceding_backslashes(text: &wstr, index: usize) -> usize {
    assert!(index <= text.len(), "Out of bounds");
    text.chars()
        .take(index)
        .rev()
        .take_while(|&c| c == '\\')
        .count()
}

/// Support for iterating over a newline-separated string.
#[derive(Debug)]
pub struct LineIterator<'a> {
    // The string we're iterating.
    coll: &'a [u8],

    // The current location in the iteration.
    current: usize,
}

impl<'a> LineIterator<'a> {
    /// An iterator over the lines of `coll`, each without its newline.
    #[must_use]
    pub fn new(coll: &'a [u8]) -> Self {
        Self { coll, current: 0 }
    }
}

impl<'a> Iterator for LineIterator<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.current == self.coll.len() {
            return None;
        }
        let newline_or_end = self.coll[self.current..]
            .iter()
            .position(|b| *b == b'\n')
            .map_or(self.coll.len(), |pos| self.current + pos);
        let result = &self.coll[self.current..newline_or_end];
        self.current = newline_or_end;

        // Skip the newline.
        if self.current != self.coll.len() {
            self.current += 1;
        }
        Some(result)
    }
}

/// Like [`fish_wcwidth`], but returns 0 for characters with no real width instead of none,
/// and -1 for a backspace, which takes a column back. A width beyond `isize` (set through
/// `$fish_ambiguous_width`) reads as its bound.
#[must_use]
pub fn fish_wcwidth_visible(c: char) -> isize {
    if c == '\x08' {
        return -1;
    }
    isize::try_from(fish_wcwidth(c).unwrap_or_default()).unwrap_or(isize::MAX)
}
#[cfg(test)]
mod tests {
    use atomos_aosh_widestring::{L, WString, wstr};

    use super::{
        CaseSensitivity, ContainType, IsPrefix, LineIterator, StringFuzzyMatch, bool_from_string,
        count_newlines, count_preceding_backslashes, fish_wcwidth_visible, ifind, is_prefix,
        join_strings, split_about, split_string_tok, string_fuzzy_match_string,
        string_prefixes_string, string_prefixes_string_case_insensitive,
        string_prefixes_string_maybe_case_insensitive, string_suffixes_string,
        string_suffixes_string_case_insensitive, subsequence_in_string, trim, trim_in_place,
        truncate,
    };

    /// Asserts whether `prefix` begins `text` without regard to case.
    fn validate_prefix(prefix: &wstr, text: &wstr, expected: bool) {
        assert_eq!(
            string_prefixes_string_case_insensitive(prefix, text),
            expected,
            "{prefix} of {text}"
        );
    }

    /// Asserts whether `suffix` ends `text` without regard to case.
    fn validate_suffix(suffix: &wstr, text: &wstr, expected: bool) {
        assert_eq!(
            string_suffixes_string_case_insensitive(suffix, text),
            expected,
            "{suffix} of {text}"
        );
    }

    /// Asserts where `needle` is found in `haystack` without regard to case, fuzzily where
    /// `fuzzy`.
    fn validate_find(haystack: &wstr, needle: &wstr, fuzzy: bool, expected: Option<usize>) {
        assert_eq!(
            ifind(haystack, needle, fuzzy),
            expected,
            "{needle} in {haystack}"
        );
    }

    /// Asserts the kind and the case-folding of the fuzzy match of `needle` in `haystack`, or
    /// that there is none.
    fn validate_fuzzy(
        needle: &wstr,
        haystack: &wstr,
        expected: Option<(ContainType, CaseSensitivity)>,
    ) {
        let found = string_fuzzy_match_string(needle, haystack, false);
        assert_eq!(
            found.map(|found| (found.typ, found.case_fold)),
            expected,
            "{needle} in {haystack}"
        );
    }

    /// Asserts the fields `split_string_tok` cuts `val` into by `seps`, at most `max_len`.
    fn validate_split(val: &wstr, seps: &wstr, max_len: Option<usize>, expected: &[&str]) {
        assert_eq!(split_string_tok(val, seps, max_len), expected, "{val}");
    }

    /// Asserts the fields `split_about` cuts `haystack` into at `needle`, at most `max` times,
    /// leaving out the empty ones where `no_empty`.
    fn validate_split_about(
        haystack: &wstr,
        needle: &wstr,
        max: usize,
        no_empty: bool,
        expected: &[&str],
    ) {
        assert_eq!(
            split_about(haystack, needle, max, no_empty),
            expected,
            "{haystack} at {needle}"
        );
    }

    /// Asserts that `trim` and `trim_in_place` leave `expected` of `input`.
    fn validate_trim(input: &wstr, any_of: Option<&wstr>, expected: &wstr) {
        assert_eq!(trim(input, any_of), expected);

        let mut trimmed = input.to_owned();
        trim_in_place(&mut trimmed, any_of);
        assert_eq!(trimmed, expected);
    }

    /// Verifies: REQ-SHELL-53. Technique: partition, boundary. Oracle: specification.
    ///
    /// A case-insensitive prefix compares full lowercase mappings: the dotted capital I
    /// (U+0130) and `i` with the combining dot above (U+0307) prefix each other, and a prefix
    /// longer than its text is none.
    #[test]
    fn a_case_insensitive_prefix_compares_full_lowercase_mappings() {
        validate_prefix(L!("i"), L!("i_"), true);
        validate_prefix(L!("\u{130}"), L!("i\u{307}_"), true);
        validate_prefix(L!("i\u{307}"), L!("\u{130}"), true); // prefix is longer
        validate_prefix(L!("i"), L!("\u{130}"), true);
        validate_prefix(L!("gs"), L!("gs_"), true);
        validate_prefix(L!("gs_"), L!("gs"), false);
        assert_eq!("\u{130}n".to_lowercase().as_str(), "i\u{307}n");
        validate_prefix(L!("echo in"), L!("echo \u{130}nstall"), false);
    }

    /// Verifies: REQ-SHELL-457. Technique: partition, boundary. Oracle: specification.
    ///
    /// A case-insensitive suffix compares full lowercase mappings from the end: the dotted
    /// capital I (U+0130) ends with the combining dot above (U+0307), not with `i`.
    #[test]
    fn a_case_insensitive_suffix_compares_full_lowercase_mappings() {
        validate_suffix(L!("i"), L!("_i"), true);
        validate_suffix(L!("i\u{307}"), L!("\u{130}"), true);
        validate_suffix(L!("\u{130}"), L!("i\u{307}"), true); // suffix is longer
        validate_suffix(L!("\u{130}"), L!("_\u{130}"), true);
        validate_suffix(L!("i"), L!("_\u{130}"), false);
        validate_suffix(L!("gs"), L!("_gs"), true);
        validate_suffix(L!("_gs "), L!("gs"), false);
    }

    /// Verifies: REQ-SHELL-457. Technique: partition. Oracle: specification.
    ///
    /// A case-insensitive search finds the first place the needle occurs without regard to
    /// case, and none where it does not occur in order.
    #[test]
    fn a_case_insensitive_search_finds_the_first_occurrence() {
        validate_find(L!("alpha"), L!("alpha"), false, Some(0));
        validate_find(L!("alphab"), L!("alpha"), false, Some(0));
        validate_find(L!("alpha"), L!("balpha"), false, None);
        validate_find(L!("balpha"), L!("alpha"), false, Some(1));
        validate_find(L!("alphab"), L!("balpha"), false, None);
        validate_find(L!("balpha"), L!("lPh"), false, Some(2));
        validate_find(L!("balpha"), L!("Plh"), false, None);
        // O with diaeresis (U+00D6) found by its lowercase (U+00F6).
        validate_find(L!("echo \u{d6}"), L!("\u{f6}"), false, Some(5));
        validate_find(L!("alpha"), L!(""), false, Some(0));
    }

    /// Verifies: REQ-SHELL-53. Technique: partition. Oracle: specification.
    ///
    /// A fuzzy search takes `-` and `_` as one character (fish-shell issue 3584), but no other
    /// two characters.
    #[test]
    fn a_fuzzy_search_takes_dash_and_underscore_as_one() {
        validate_find(L!("alpha"), L!("alpha"), true, Some(0));
        validate_find(L!("alphab"), L!("alpha"), true, Some(0));
        validate_find(L!("alpha-b"), L!("alpha_b"), true, Some(0));
        validate_find(L!("alpha-_"), L!("alpha_-"), true, Some(0));
        validate_find(L!("alpha-b"), L!("alpha b"), true, None);
    }

    /// Verifies: REQ-SHELL-53. Technique: decision-table. Oracle: specification.
    ///
    /// A fuzzy match names its kind -- exact, prefix, substring or subsequence -- and the
    /// case-folding it needed -- same case, smart case for a lowercase needle, insensitive for
    /// one with capitals; a subsequence is found in the same case only.
    #[test]
    fn a_fuzzy_match_names_its_kind_and_its_case_folding() {
        use CaseSensitivity::{Insensitive, Sensitive, Smart};
        use ContainType::{Exact, Prefix, Subseq, Substr};

        validate_fuzzy(L!(""), L!(""), Some((Exact, Sensitive)));
        validate_fuzzy(L!("alpha"), L!("alpha"), Some((Exact, Sensitive)));
        validate_fuzzy(L!("alp"), L!("alpha"), Some((Prefix, Sensitive)));
        validate_fuzzy(L!("alpha"), L!("AlPhA"), Some((Exact, Smart)));
        validate_fuzzy(L!("alpha"), L!("AlPhA!"), Some((Prefix, Smart)));
        validate_fuzzy(L!("ALPHA"), L!("alpha!"), Some((Prefix, Insensitive)));
        validate_fuzzy(L!("ALPHA!"), L!("alPhA!"), Some((Exact, Insensitive)));
        validate_fuzzy(L!("alPh"), L!("ALPHA!"), Some((Prefix, Insensitive)));
        validate_fuzzy(L!("LPH"), L!("ALPHA!"), Some((Substr, Sensitive)));
        validate_fuzzy(L!("lph"), L!("AlPhA!"), Some((Substr, Smart)));
        validate_fuzzy(L!("lPh"), L!("ALPHA!"), Some((Substr, Insensitive)));
        validate_fuzzy(L!("AA"), L!("ALPHA!"), Some((Subseq, Sensitive)));
        // no subseq icase
        validate_fuzzy(L!("lh"), L!("ALPHA!"), None);
        validate_fuzzy(L!("BB"), L!("ALPHA!"), None);
        assert_eq!(
            string_fuzzy_match_string(L!("al"), L!("lalpha"), true),
            None,
            "an anchored match is exact or a prefix"
        );
    }

    /// Verifies: REQ-SHELL-53. Technique: decision-table. Oracle: specification.
    ///
    /// Matches rank by kind -- exact and prefix alike, then substring, then subsequence -- and
    /// within a kind by case, smart case as same case (fish-shell issue 3978) before
    /// insensitive; a match from a separator ranks after every other.
    #[test]
    fn better_matches_rank_lower() {
        use CaseSensitivity::{Insensitive, Sensitive, Smart};
        use ContainType::{Exact, Prefix, Subseq, Substr};

        let rank = |typ, case_fold| StringFuzzyMatch::new(typ, case_fold).rank();
        assert_eq!(rank(Exact, Sensitive), rank(Prefix, Sensitive));
        assert_eq!(rank(Prefix, Smart), rank(Prefix, Sensitive));
        assert!(rank(Prefix, Sensitive) < rank(Prefix, Insensitive));
        assert!(rank(Prefix, Insensitive) < rank(Substr, Sensitive));
        assert!(rank(Substr, Insensitive) < rank(Subseq, Sensitive));

        let mut from_separator = StringFuzzyMatch::exact_match();
        from_separator.from_separator = true;
        assert!(rank(Subseq, Insensitive) < from_separator.rank());
        assert!(StringFuzzyMatch::exact_match().is_samecase_exact());
        assert!(!StringFuzzyMatch::exact_match().requires_full_replacement());
        assert!(StringFuzzyMatch::new(Prefix, Smart).requires_full_replacement());
        assert!(StringFuzzyMatch::new(Substr, Sensitive).requires_full_replacement());
    }

    /// Verifies: REQ-SHELL-457. Technique: boundary. Oracle: specification.
    ///
    /// Splitting by runs of separators gives the fields between them, at most the count
    /// asked, the last of them the rest of the text but its first separator; a NUL may be a
    /// separator.
    #[test]
    fn splitting_by_separator_runs_keeps_the_rest_in_the_last_field() {
        validate_split(
            L!(" hello \t   world"),
            L!(" \t\n"),
            None,
            &["hello", "world"],
        );
        validate_split(L!(" stuff "), L!(" "), Some(0), &[]);
        validate_split(L!(" stuff "), L!(" "), Some(1), &[" stuff "]);
        validate_split(
            L!(" hello \t   world  andstuff "),
            L!(" \t\n"),
            Some(3),
            &["hello", "world", " andstuff "],
        );
        // NUL chars are OK.
        validate_split(
            L!("hello \x00  world"),
            L!(" \0"),
            None,
            &["hello", "world"],
        );
        validate_split(L!("   "), L!(" "), None, &[]);
    }

    /// Verifies: REQ-SHELL-457. Technique: boundary. Oracle: specification.
    ///
    /// Joining puts the separator between each two strings and nowhere else, nothing for no
    /// strings.
    #[test]
    fn joining_puts_the_separator_between_each_two_strings() {
        let empty: &[&wstr] = &[];
        assert_eq!(join_strings(empty, '/'), "");
        assert_eq!(join_strings(&[] as &[&wstr], '/'), "");
        assert_eq!(join_strings(&[L!("foo")], '/'), "foo");
        assert_eq!(
            join_strings(&[L!("foo"), L!("bar"), L!("baz")], '/'),
            "foo/bar/baz"
        );
    }

    /// Verifies: REQ-SHELL-457. Technique: boundary. Oracle: specification.
    ///
    /// The lines of a text are the stretches between its newlines, an empty one between two
    /// newlines kept, none after the last newline.
    #[test]
    fn lines_are_the_stretches_between_newlines() {
        let text = b"Alpha\nBeta\nGamma\n\nDelta\n";
        let mut lines = vec![];
        let iter = LineIterator::new(text);
        assert!(format!("{iter:?}").starts_with("LineIterator"));
        for line in iter {
            lines.push(line);
        }
        assert_eq!(
            lines,
            vec![
                &b"Alpha"[..],
                &b"Beta"[..],
                &b"Gamma"[..],
                &b""[..],
                &b"Delta"[..]
            ]
        );
        assert_eq!(LineIterator::new(b"one").collect::<Vec<_>>(), [&b"one"[..]]);
        assert_eq!(LineIterator::new(b"").count(), 0);
    }

    /// Verifies: REQ-SHELL-457. Technique: boundary. Oracle: specification.
    ///
    /// Each newline counts once, and a text without one counts none.
    #[test]
    fn each_newline_counts_once() {
        assert_eq!(count_newlines(L!("")), 0);
        assert_eq!(count_newlines(L!("foo")), 0);
        assert_eq!(count_newlines(L!("foo\nbar")), 1);
        assert_eq!(count_newlines(L!("foo\nbar\nbaz")), 2);
        assert_eq!(count_newlines(L!("\n")), 1);
        assert_eq!(count_newlines(L!("\n\n")), 2);
    }

    /// Verifies: REQ-SHELL-457. Technique: boundary. Oracle: specification.
    ///
    /// Trimming removes the characters given, whitespace by default, from both ends and
    /// nothing between; a text of nothing else becomes empty.
    #[test]
    fn trimming_removes_the_given_characters_from_both_ends() {
        validate_trim(L!("foo"), None, L!("foo"));
        validate_trim(L!("fooff"), Some(L!("f")), L!("oo"));
        validate_trim(L!("  foo  "), None, L!("foo"));
        validate_trim(L!(""), None, L!(""));
        validate_trim(L!("  \n\n\n"), None, L!(""));
        validate_trim(L!(" a b "), None, L!("a b"));
        validate_trim(L!("\tx"), None, L!("x"));
    }

    /// Verifies: REQ-SHELL-457. Technique: boundary. Oracle: specification.
    ///
    /// The backslashes before a place are counted back to the first other character, one past
    /// the end included.
    #[test]
    fn the_backslashes_before_a_place_are_counted_back() {
        let text = L!("a\\\\b\\");
        assert_eq!(count_preceding_backslashes(text, 0), 0);
        assert_eq!(count_preceding_backslashes(text, 3), 2);
        assert_eq!(count_preceding_backslashes(text, 4), 0);
        assert_eq!(count_preceding_backslashes(text, 5), 1);
    }

    /// Verifies: REQ-SHELL-145. Technique: partition. Oracle: specification.
    ///
    /// A character's visible width is its width on a terminal, none for one without a defined
    /// width, and one column back for a backspace.
    #[test]
    fn a_backspace_takes_a_column_back_and_a_control_none() {
        assert_eq!(fish_wcwidth_visible('a'), 1);
        assert_eq!(fish_wcwidth_visible('\u{4e00}'), 2);
        assert_eq!(fish_wcwidth_visible('\x07'), 0);
        assert_eq!(fish_wcwidth_visible('\x08'), -1);
    }

    /// Verifies: REQ-SHELL-457. Technique: partition. Oracle: specification.
    ///
    /// One sequence is equal to another, a proper prefix of it, or neither.
    #[test]
    fn a_sequence_is_equal_to_another_its_prefix_or_neither() {
        let chars = |text: &'static str| text.chars();
        assert_eq!(is_prefix(chars("ab"), chars("ab")), Some(IsPrefix::Equal));
        assert_eq!(is_prefix(chars("a"), chars("ab")), Some(IsPrefix::Prefix));
        assert_eq!(is_prefix(chars("ab"), chars("a")), None);
        assert_eq!(is_prefix(chars("b"), chars("ab")), None);
    }

    /// Verifies: REQ-SHELL-457. Technique: partition, boundary. Oracle: specification.
    ///
    /// A prefix and a suffix compare characters in their case: a text begins and ends with
    /// itself and with the empty text, and not with a longer text, one differing in case or one
    /// found only elsewhere in it.
    #[test]
    fn a_prefix_and_a_suffix_compare_characters_in_their_case() {
        assert!(string_prefixes_string(L!("fi"), L!("fish")));
        assert!(string_prefixes_string(L!("fish"), L!("fish")));
        assert!(string_prefixes_string(L!(""), L!("fish")));
        assert!(!string_prefixes_string(L!("Fi"), L!("fish")));
        assert!(!string_prefixes_string(L!("fishy"), L!("fish")));
        assert!(!string_prefixes_string(L!("sh"), L!("fish")));

        assert!(string_suffixes_string(L!("sh"), L!("fish")));
        assert!(string_suffixes_string(L!("fish"), L!("fish")));
        assert!(string_suffixes_string(L!(""), L!("fish")));
        assert!(!string_suffixes_string(L!("SH"), L!("fish")));
        assert!(!string_suffixes_string(L!("afish"), L!("fish")));
        assert!(!string_suffixes_string(L!("fi"), L!("fish")));
    }

    /// Verifies: REQ-SHELL-457. Technique: decision-table. Oracle: specification.
    ///
    /// A prefix asked without regard to case is compared so, and one asked in case is compared
    /// in case.
    #[test]
    fn a_prefix_ignores_case_only_where_asked() {
        assert!(string_prefixes_string_maybe_case_insensitive(
            true,
            L!("FI"),
            L!("fish")
        ));
        assert!(!string_prefixes_string_maybe_case_insensitive(
            false,
            L!("FI"),
            L!("fish")
        ));
        assert!(string_prefixes_string_maybe_case_insensitive(
            false,
            L!("fi"),
            L!("fish")
        ));
        assert!(!string_prefixes_string_maybe_case_insensitive(
            true,
            L!("sh"),
            L!("fish")
        ));
    }

    /// Verifies: REQ-SHELL-53. Technique: partition, boundary. Oracle: specification.
    ///
    /// A subsequence is the needle's characters in their order, not necessarily adjacent: the
    /// empty needle is one of every text, a needle longer than the text none, and one whose
    /// characters stand in another order or case none.
    #[test]
    fn a_subsequence_keeps_the_needles_characters_in_order() {
        assert!(subsequence_in_string(L!("foo"), L!("follow")));
        assert!(subsequence_in_string(L!("fish"), L!("fish")));
        assert!(subsequence_in_string(L!(""), L!("")));
        assert!(subsequence_in_string(L!(""), L!("fish")));
        assert!(!subsequence_in_string(L!("fishy"), L!("fish")));
        assert!(!subsequence_in_string(L!("hsif"), L!("fish")));
        assert!(!subsequence_in_string(L!("F"), L!("fish")));
    }

    /// Verifies: REQ-SHELL-53. Technique: boundary. Oracle: specification.
    ///
    /// A token longer than a candidate matches it in no way, in case or without; one of the
    /// candidate's length may still match it exactly.
    #[test]
    fn a_token_longer_than_its_candidate_matches_it_in_no_way() {
        validate_fuzzy(L!("alphas"), L!("alpha"), None);
        validate_fuzzy(L!("ALPHAS"), L!("alpha"), None);
        validate_fuzzy(
            L!("ALPHA"),
            L!("alpha"),
            Some((ContainType::Exact, CaseSensitivity::Insensitive)),
        );
    }

    /// Verifies: REQ-SHELL-53. Technique: partition. Oracle: specification.
    ///
    /// An exact and a prefix match count as exact or prefix in every case-folding, a substring
    /// and a subsequence match in none.
    #[test]
    fn exact_and_prefix_matches_alone_are_exact_or_prefix() {
        use CaseSensitivity::{Insensitive, Sensitive, Smart};
        use ContainType::{Exact, Prefix, Subseq, Substr};

        for case_fold in [Sensitive, Smart, Insensitive] {
            assert!(StringFuzzyMatch::new(Exact, case_fold).is_exact_or_prefix());
            assert!(StringFuzzyMatch::new(Prefix, case_fold).is_exact_or_prefix());
            assert!(!StringFuzzyMatch::new(Substr, case_fold).is_exact_or_prefix());
            assert!(!StringFuzzyMatch::new(Subseq, case_fold).is_exact_or_prefix());
        }
    }

    /// Verifies: REQ-SHELL-485. Technique: partition. Oracle: specification
    /// (`crates/atomos-aosh/doc_src/cmds/set_color.rst`: `fish_term24bit` set to 0 is off; fish
    /// 4.10.0's reading of a switch's first character).
    ///
    /// A text reads as true where its first character is `y`, `t` or `1`, in either case, and
    /// as false otherwise: empty, `0`, `n`, `f`, `o`, or such a letter after the first character.
    #[test]
    fn a_text_reads_as_true_by_its_first_character() {
        for text in [L!("y"), L!("Yes"), L!("t"), L!("TRUE"), L!("1"), L!("10")] {
            assert!(bool_from_string(text), "{text}");
        }
        for text in [L!(""), L!("0"), L!("no"), L!("False"), L!("on"), L!(" yes")] {
            assert!(!bool_from_string(text), "{text}");
        }
    }

    /// Verifies: REQ-SHELL-158. Technique: partition, boundary. Oracle: specification (fish's
    /// documentation `crates/atomos-aosh/doc_src/cmds/string-split.rst`).
    ///
    /// Splitting at a separator gives the fields between its occurrences, the separator the
    /// whole string given, an empty field before a leading and after a trailing one, the text
    /// whole where it does not occur, and each character where it is empty.
    #[test]
    fn splitting_at_a_separator_gives_the_fields_between_its_occurrences() {
        validate_split_about(
            L!("example.com"),
            L!("."),
            usize::MAX,
            false,
            &["example", "com"],
        );
        validate_split_about(L!("a--b--c"), L!("--"), usize::MAX, false, &["a", "b", "c"]);
        validate_split_about(L!("a-b"), L!("--"), usize::MAX, false, &["a-b"]);
        validate_split_about(L!("a."), L!("."), usize::MAX, false, &["a", ""]);
        validate_split_about(L!(".a"), L!("."), usize::MAX, false, &["", "a"]);
        validate_split_about(L!(""), L!("."), usize::MAX, false, &[""]);
        validate_split_about(L!("abc"), L!(""), usize::MAX, false, &["a", "b", "c"]);
        validate_split_about(L!("a"), L!(""), usize::MAX, false, &["a"]);
    }

    /// Verifies: REQ-SHELL-158. Technique: boundary, decision-table. Oracle: specification
    /// (fish's documentation `crates/atomos-aosh/doc_src/cmds/string-split.rst`).
    ///
    /// Splitting stops after the most splits asked, the rest of the text the last field, splits
    /// that left an empty field counted too; with the text and the separator reversed it splits
    /// from the end; empty fields are left out where asked.
    #[test]
    fn splitting_stops_after_the_most_splits_and_leaves_out_empty_fields_where_asked() {
        validate_split_about(L!("a.b.c"), L!("."), 1, false, &["a", "b.c"]);
        validate_split_about(L!("a.b.c"), L!("."), 0, false, &["a.b.c"]);
        validate_split_about(L!("abc"), L!(""), 1, false, &["a", "bc"]);
        validate_split_about(L!("..a.b"), L!("."), 2, true, &["a.b"]);

        // `string split -r -m1 / /usr/local/bin/fish`
        let reversed: WString = L!("/usr/local/bin/fish").chars().rev().collect();
        let from_the_end: Vec<WString> = split_about(&reversed, L!("/"), 1, false)
            .into_iter()
            .rev()
            .map(|field| field.chars().rev().collect())
            .collect();
        assert_eq!(
            from_the_end,
            [
                WString::from_str("/usr/local/bin"),
                WString::from_str("fish")
            ]
        );

        validate_split_about(
            L!("hello\n\nworld"),
            L!("\n"),
            usize::MAX,
            false,
            &["hello", "", "world"],
        );
        validate_split_about(
            L!("hello\n\nworld"),
            L!("\n"),
            usize::MAX,
            true,
            &["hello", "world"],
        );
        validate_split_about(L!(".a."), L!("."), usize::MAX, true, &["a"]);
        validate_split_about(L!(""), L!("."), usize::MAX, true, &[]);
    }

    /// Verifies: REQ-SHELL-486. Technique: boundary. Oracle: specification.
    ///
    /// A text of no more characters than the length is kept whole, and a longer one is cut to
    /// the length, its last character an ellipsis (U+2026); a length of nought keeps nothing.
    #[test]
    fn a_text_longer_than_its_length_is_cut_to_it_with_an_ellipsis() {
        assert_eq!(truncate(L!("abc"), 4), "abc");
        assert_eq!(truncate(L!("abcd"), 4), "abcd");
        assert_eq!(truncate(L!("abcde"), 4), "abc\u{2026}");
        assert_eq!(truncate(L!("ab"), 1), "\u{2026}");
        assert_eq!(truncate(L!(""), 0), "");
        assert_eq!(truncate(L!("a"), 0), "");
    }
}
