// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31.
//! Follows `rust-pcre2`: `src/utf32.rs`; laid out by rustfmt, its tests'
//! names atomos's and their texts in ASCII; tests of a substitution that names
//! no character and of the groups' counts and forms added.

use crate::ffi::CodeUnitWidth32;

pub use crate::regex_impl::{Captures as CapturesImpl, Match as MatchImpl};
#[doc(inline)]
pub use crate::regex_impl::{Regex as RegexImpl, RegexBuilder as RegexBuilderImpl};

/// A compiled PCRE2 regular expression for matching sequences of Rust chars.
///
/// This regex is safe to use from multiple threads simultaneously. For top
/// performance, it is better to clone a new regex for each thread.
pub type Regex = RegexImpl<CodeUnitWidth32>;

/// A builder for configuring the compilation of a PCRE2 regex.
pub type RegexBuilder = RegexBuilderImpl<CodeUnitWidth32>;

/// Match represents a single match of a regex in a subject string.
///
/// The lifetime parameter `'s` refers to the lifetime of the matched portion
/// of the subject string.
pub type Match<'s> = MatchImpl<'s, CodeUnitWidth32>;

/// `Captures` represents a group of captured character strings for a single match.
///
/// The 0th capture always corresponds to the entire match. Each subsequent
/// index corresponds to the next capture group in the regex. If a capture
/// group is named, then the matched string is *also* available via the
/// `name` method. (Note that the 0th capture is always unnamed and so must be
/// accessed with the `get` method.)
///
/// Positions returned from a capture group are always character indices.
///
/// `'s` is the lifetime of the matched subject string.
pub type Captures<'s> = CapturesImpl<'s, CodeUnitWidth32>;

// The tests kept from rust-pcre2 trace to the regular expressions of
// `string match -r` and `string replace -r`, whose syntax fish's documentation
// gives as PCRE2's. Technique: example, unless a test says otherwise; oracle:
// PCRE2's documented behaviour (pcre2pattern(3), pcre2api(3)) for the options
// and the text each names.
#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{CodeUnitWidth32, Regex, RegexBuilder};
    use crate::{
        ErrorKind, is_jit_available,
        sys::{PCRE2_ERROR_UTF32_ERR1, PCRE2_ERROR_UTF32_ERR2},
    };

    fn chars(string: &str) -> Box<[char]> {
        string.chars().collect::<Vec<_>>().into_boxed_slice()
    }

    fn find_iter_tuples(regex: &Regex, subject: &[char]) -> Vec<(usize, usize)> {
        let mut tuples = vec![];
        for result in regex.find_iter(subject) {
            let found = result.unwrap();
            tuples.push((found.start(), found.end()));
        }
        tuples
    }

    fn captures_iter_tuples(regex: &Regex, subject: &str) -> Vec<(usize, usize)> {
        let subject = subject.chars().collect::<Vec<_>>();
        let mut tuples = vec![];
        for result in regex.captures_iter(&subject) {
            let groups = result.unwrap();
            let found = groups.get(0).unwrap();
            tuples.push((found.start(), found.end()));
        }
        tuples
    }

    #[test]
    fn caseless_matching_folds_ascii_and_unicode_case() {
        let regex = RegexBuilder::new()
            .caseless(true)
            .build(chars("a"))
            .unwrap();
        assert!(regex.is_match(&chars("A")).unwrap());

        // GREEK SMALL LETTER BETA against GREEK CAPITAL LETTER BETA.
        let regex = RegexBuilder::new()
            .caseless(true)
            .ucp(true)
            .build(chars("\u{3b2}"))
            .unwrap();
        assert!(regex.is_match(&chars("\u{392}")).unwrap());
    }

    #[test]
    fn crlf_mode_ends_a_line_before_a_carriage_return() {
        let subject = &chars("a\r\n");
        let regex = RegexBuilder::new().crlf(true).build(chars("a$")).unwrap();
        let found = regex.find(subject).unwrap().unwrap();
        assert_eq!(found.as_pair(), (0, 1));
    }

    #[test]
    fn dotall_mode_lets_the_dot_match_a_newline() {
        let regex = RegexBuilder::new().dotall(false).build(chars(".")).unwrap();
        assert!(!regex.is_match(&chars("\n")).unwrap());

        let regex = RegexBuilder::new().dotall(true).build(chars(".")).unwrap();
        assert!(regex.is_match(&chars("\n")).unwrap());
    }

    #[test]
    fn extended_mode_ignores_whitespace_in_the_pattern() {
        let regex = RegexBuilder::new()
            .extended(true)
            .build(chars("a b c"))
            .unwrap();
        assert!(regex.is_match(&chars("abc")).unwrap());
    }

    #[test]
    fn multi_line_mode_anchors_at_every_line() {
        let regex = RegexBuilder::new()
            .multi_line(false)
            .build(chars("^abc$"))
            .unwrap();
        assert!(!regex.is_match(&chars("foo\nabc\nbar")).unwrap());

        let regex = RegexBuilder::new()
            .multi_line(true)
            .build(chars("^abc$"))
            .unwrap();
        assert!(regex.is_match(&chars("foo\nabc\nbar")).unwrap());
    }

    #[test]
    fn replacing_a_match_gives_a_new_string() {
        let regex = RegexBuilder::new().build(chars(".")).unwrap();
        let subject = chars("abc");
        let replacement = chars("");
        let replaced = regex.replace(&subject, &replacement, true).unwrap();
        assert!(
            matches!(replaced, Cow::Owned(_)),
            "a replacement should give a new string"
        );
        let replaced = replaced.into_owned();
        assert_eq!(replaced, &*chars("bc"));
    }

    #[test]
    fn a_replacement_without_a_match_returns_the_subject_itself() {
        let regex = RegexBuilder::new().build(chars("d")).unwrap();
        let subject = chars("abc");
        let replacement = chars("");
        let replaced = regex.replace(&subject, &replacement, true).unwrap();
        assert!(
            matches!(replaced, Cow::Borrowed(_)),
            "when there is no match, the original string should be returned"
        );
        let replaced = replaced.into_owned();
        assert_eq!(replaced, &*chars("abc"));
    }

    #[test]
    fn a_replacement_puts_its_text_where_the_match_was() {
        let regex = RegexBuilder::new().build(chars("b")).unwrap();
        let subject = chars("abc");
        let replacement = chars("d");
        let replaced = regex.replace(&subject, &replacement, true).unwrap();
        assert!(
            matches!(replaced, Cow::Owned(_)),
            "a replacement should give a new string"
        );
        let replaced = replaced.into_owned();
        assert_eq!(replaced, &*chars("adc"));
    }

    #[test]
    fn replace_changes_the_first_match_alone() {
        let regex = RegexBuilder::new().build(chars("a")).unwrap();
        let subject = chars("aaa");
        let replacement = chars("b");
        let replaced = regex.replace(&subject, &replacement, false).unwrap();
        assert!(
            matches!(replaced, Cow::Owned(_)),
            "a replacement should give a new string"
        );
        let replaced = replaced.into_owned();
        assert_eq!(replaced, &*chars("baa"));
    }

    #[test]
    fn replace_all_changes_every_match() {
        let regex = RegexBuilder::new().build(chars("a")).unwrap();
        let subject = chars("aaa");
        let replacement = chars("b");
        let replaced = regex.replace_all(&subject, &replacement, false).unwrap();
        assert!(
            matches!(replaced, Cow::Owned(_)),
            "a replacement should give a new string"
        );
        let replaced = replaced.into_owned();
        assert_eq!(replaced, &*chars("bbb"));
    }

    #[test]
    fn an_empty_pattern_inserts_the_replacement_at_the_start() {
        let regex = RegexBuilder::new().build(chars("")).unwrap();
        let subject = chars("abc");
        let replacement = chars("d");
        let replaced = regex.replace(&subject, &replacement, true).unwrap();
        assert!(
            matches!(replaced, Cow::Owned(_)),
            "a replacement should give a new string"
        );
        let replaced = replaced.into_owned();
        assert_eq!(replaced, &*chars("dabc"));
    }

    #[test]
    fn an_empty_pattern_and_replacement_leave_an_empty_subject_empty() {
        let regex = RegexBuilder::new().build(chars("")).unwrap();
        let subject = chars("");
        let replacement = chars("");
        let replaced = regex
            .replace(&subject, &replacement, true)
            .unwrap()
            .into_owned();
        assert_eq!(replaced, &*chars(""));
    }

    #[test]
    fn a_replacement_in_a_long_subject_changes_its_first_match_alone() {
        let long_string = vec!['a'; 1024]; // 1024 characters, each 'a'
        let regex = RegexBuilder::new().build(chars("a")).unwrap();
        let replacement = chars("b");
        let replaced = regex.replace(&long_string, &replacement, false).unwrap();
        assert!(
            matches!(replaced, Cow::Owned(_)),
            "a replacement should give a new string"
        );
        let replaced = replaced.into_owned();
        let mut expected = long_string.clone();
        expected[0] = 'b';
        assert_eq!(replaced, expected);
    }

    #[test]
    fn replace_all_in_a_long_subject_outgrows_the_first_buffer() {
        let long_string = vec!['a'; 1024];
        let regex = RegexBuilder::new().build(chars("a")).unwrap();
        let replacement = chars("b");
        let replaced = regex
            .replace_all(&long_string, &replacement, false)
            .unwrap();
        assert!(
            matches!(replaced, Cow::Owned(_)),
            "a replacement should give a new string"
        );
        let replaced = replaced.into_owned();
        let all_b = vec!['b'; 1024];
        assert_eq!(replaced, all_b);
    }

    #[test]
    fn a_longer_replacement_of_every_match_doubles_a_long_subject() {
        let long_string = vec!['a'; 1024];
        let regex = RegexBuilder::new().build(chars("a")).unwrap();
        let replacement = chars("bx");
        let replaced = regex
            .replace_all(&long_string, &replacement, false)
            .unwrap();
        assert!(
            matches!(replaced, Cow::Owned(_)),
            "a replacement should give a new string"
        );
        let replaced = replaced.into_owned();
        let mut all_bx = Vec::new();
        for _ in long_string {
            all_bx.push('b');
            all_bx.push('x');
        }
        assert_eq!(replaced, all_bx);
    }

    #[test]
    fn an_empty_replacement_of_every_match_leaves_nothing() {
        let long_string = vec!['a'; 1024];
        let regex = RegexBuilder::new().build(chars("a")).unwrap();
        let replacement = chars("");
        let replaced = regex
            .replace_all(&long_string, &replacement, false)
            .unwrap();
        let replaced = replaced.into_owned();
        assert_eq!(replaced, &[]);
    }

    #[test]
    fn unicode_properties_make_a_greek_letter_a_word_character() {
        let regex = RegexBuilder::new().ucp(false).build(chars(r"\w")).unwrap();
        assert!(!regex.is_match(&chars("\u{3b2}")).unwrap());

        let regex = RegexBuilder::new().ucp(true).build(chars(r"\w")).unwrap();
        assert!(regex.is_match(&chars("\u{3b2}")).unwrap());
    }

    #[test]
    fn utf_mode_matches_one_code_unit_per_character() {
        let regex = RegexBuilder::new().utf(false).build(chars(".")).unwrap();
        assert_eq!(
            regex.find(&chars("\u{3b2}")).unwrap().unwrap().as_pair(),
            (0, 1)
        );

        let regex = RegexBuilder::new().utf(true).build(chars(".")).unwrap();
        assert_eq!(
            regex.find(&chars("\u{3b2}")).unwrap().unwrap().as_pair(),
            (0, 1)
        );
    }

    #[test]
    fn a_match_shows_its_bounds_in_its_debug_form() {
        let subject = &chars("x");
        let regex = RegexBuilder::new().utf(false).build(chars(".")).unwrap();
        let found = regex.find(subject).unwrap().unwrap();
        let shown = format!("{found:?}");
        assert!(
            shown.contains("start: 0") && shown.contains("end: 1"),
            "{shown}"
        );
    }

    #[test]
    fn a_required_jit_compiles_where_the_library_has_one_and_is_refused_elsewhere() {
        if is_jit_available::<CodeUnitWidth32>() {
            let regex = RegexBuilder::new().jit(true).build(chars(r"\w")).unwrap();
            assert!(regex.is_match(&chars("a")).unwrap());
        } else {
            // Check that if JIT isn't enabled, then we get an error if we
            // require JIT.
            RegexBuilder::new()
                .jit(true)
                .build(chars(r"\w"))
                .unwrap_err();
        }
    }

    // Unlike the test of a required JIT, this tests that everything works when
    // requesting the JIT only if it's available. There, we require the JIT or
    // fail.
    // If the JIT isn't available, then in this test, we simply don't use it.
    #[test]
    fn an_optional_jit_matches_whether_or_not_the_library_has_one() {
        let regex = RegexBuilder::new()
            .jit_if_available(true)
            .build(chars(r"\w"))
            .unwrap();
        assert!(regex.is_match(&chars("a")).unwrap());
    }

    // This tests a regression caused a segfault in the pcre2 library:
    // `BurntSushi/rust-pcre2` issue 10 (<https://github.com/BurntSushi/rust-pcre2/issues/10>)
    #[test]
    fn the_jit_matches_an_empty_subject_without_reading_it() {
        let subject: Vec<char> = vec![];

        let regex = RegexBuilder::new()
            .jit_if_available(true)
            .build(chars(r"xxxx|xxxx|xxxx"))
            .unwrap();
        assert!(!regex.is_match(&subject).unwrap());
    }

    #[test]
    fn a_character_beyond_ascii_matches_the_dot_with_or_without_utf() {
        let regex = RegexBuilder::new().build(chars(r".")).unwrap();
        assert_eq!(
            regex.find(&chars("\u{FF}")).unwrap().unwrap().as_pair(),
            (0, 1)
        );

        let regex = RegexBuilder::new().utf(true).build(chars(r".")).unwrap();
        assert_eq!(
            regex.find(&chars("\u{FF}")).unwrap().unwrap().as_pair(),
            (0, 1)
        );
    }

    #[test]
    fn capture_names_are_listed_by_group_and_indexed_by_name() {
        let regex = RegexBuilder::new()
            .build(chars(r"(?P<foo>abc)|(def)|(?P<a>ghi)|(?P<springsteen>jkl)"))
            .unwrap();
        assert_eq!(
            regex.capture_names().to_vec(),
            vec![
                None,
                Some("foo".to_string()),
                None,
                Some("a".to_string()),
                Some("springsteen".to_string()),
            ]
        );

        // Test our internal map as well.
        let indices = regex.capture_indices();
        assert_eq!(indices.len(), 3);
        assert_eq!(indices["foo"], 1);
        assert_eq!(indices["a"], 3);
        assert_eq!(indices["springsteen"], 4);
    }

    #[test]
    fn a_group_that_did_not_take_part_in_the_match_is_none() {
        let subject = &chars("abc123");
        let regex = Regex::new(chars(r"[a-z]+(?:([0-9]+)|([A-Z]+))")).unwrap();
        let groups = regex.captures(subject).unwrap().unwrap();

        let text1: &[char] = groups.get(1).map_or(&[], |found| found.as_bytes());
        let text2: &[char] = groups.get(2).map_or(&[], |found| found.as_bytes());
        assert_eq!(text1, &*chars("123"));
        assert_eq!(text2, &*chars(""));
    }

    #[test]
    fn empty_matches_are_found_once_at_each_line_start() {
        let regex = Regex::new(chars(r"(?m:^)")).unwrap();
        assert_eq!(find_iter_tuples(&regex, &chars("")), &[(0, 0)]);
        assert_eq!(find_iter_tuples(&regex, &chars("\n")), &[(0, 0)]);
        assert_eq!(find_iter_tuples(&regex, &chars("\n\n")), &[(0, 0), (1, 1)]);
        assert_eq!(find_iter_tuples(&regex, &chars("\na\n")), &[(0, 0), (1, 1)]);
        assert_eq!(
            find_iter_tuples(&regex, &chars("\na\n\n")),
            vec![(0, 0), (1, 1), (3, 3),]
        );
    }

    #[test]
    fn empty_captures_are_found_once_at_each_line_start() {
        let regex = Regex::new(chars(r"(?m:^)")).unwrap();
        assert_eq!(captures_iter_tuples(&regex, ""), &[(0, 0)]);
        assert_eq!(captures_iter_tuples(&regex, "\n"), &[(0, 0)]);
        assert_eq!(captures_iter_tuples(&regex, "\n\n"), &[(0, 0), (1, 1)]);
        assert_eq!(captures_iter_tuples(&regex, "\na\n"), &[(0, 0), (1, 1)]);
        assert_eq!(
            captures_iter_tuples(&regex, "\na\n\n"),
            &[(0, 0), (1, 1), (3, 3),]
        );
    }

    #[test]
    fn a_jit_stack_too_small_is_refused_and_a_larger_one_matches() {
        if !is_jit_available::<CodeUnitWidth32>() {
            return;
        }

        let hundred = "\
            ABCDEFGHIJKLMNOPQRSTUVWXY\
            ABCDEFGHIJKLMNOPQRSTUVWXY\
            ABCDEFGHIJKLMNOPQRSTUVWXY\
            ABCDEFGHIJKLMNOPQRSTUVWXY\
        ";
        let text = hundred.repeat(100);

        // First, try a regex that checks that we can blow the JIT stack limit.
        let regex = RegexBuilder::new()
            .ucp(true)
            .jit(true)
            .max_jit_stack_size(Some(1))
            .build(chars(r"((((\w{10})){100}))+"))
            .unwrap();
        let result = regex.is_match(&chars(&text));
        if result.is_ok() {
            // Skip this test, since for some reason we weren't able to blow
            // the stack limit.
            return;
        }
        let error = result.unwrap_err();
        assert!(error.to_string().contains("JIT stack limit reached"));

        // Now bump up the JIT stack limit and check that it succeeds.
        let regex = RegexBuilder::new()
            .ucp(true)
            .jit_if_available(true)
            .max_jit_stack_size(Some(1 << 20))
            .build(chars(r"((((\w{10})){100}))+"))
            .unwrap();
        assert!(regex.is_match(&chars(&text)).unwrap());
    }

    #[test]
    fn characters_beyond_the_basic_plane_are_matched_whole() {
        let text: Vec<char> = "0123456789\u{1f600}\u{1f44d}\u{1f3fc}\u{1f389}abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
            .chars()
            .collect();
        let pattern: Vec<char> = r"(*UTF)
            (?x)    (?#: Allow comments and whitespace.)

            [^\N{U+0000}-\N{U+007F}]    (?#: Non-ascii code points.)
            +                           (?#: One or more times.)
            "
        .chars()
        .collect();
        let regex = RegexBuilder::new()
            .extended(true)
            .utf(true)
            .jit_if_available(true)
            .build(pattern)
            .unwrap();
        let matched = regex.find(&text).unwrap().unwrap();
        assert!(
            matched
                .as_bytes()
                .iter()
                .copied()
                .eq("\u{1f600}\u{1f44d}\u{1f3fc}\u{1f389}".chars())
        );
    }

    // Technique: example; oracle: pcre2api(3), "Extended replacement
    // processing": `\x{...}` writes the code point it names, which in non-UTF
    // mode the library does not check, and Unicode's scalar values, which
    // leave out the surrogates and everything beyond U+10FFFF.
    #[test]
    fn a_replacement_naming_no_character_is_refused_as_an_error() {
        let regex = RegexBuilder::new().build(chars("a")).unwrap();
        let subject = chars("xax");
        for (replacement, code) in [
            (r"\x{d800}", PCRE2_ERROR_UTF32_ERR1),
            (r"\x{dfff}", PCRE2_ERROR_UTF32_ERR1),
            (r"\x{110000}", PCRE2_ERROR_UTF32_ERR2),
        ] {
            let error = regex
                .replace(&subject, &chars(replacement), true)
                .unwrap_err();
            assert_eq!(
                (error.kind(), error.code()),
                (ErrorKind::Match, code),
                "the replacement {replacement}"
            );
        }
        let replaced = regex
            .replace(&subject, &chars(r"\x{10ffff}"), true)
            .unwrap();
        assert_eq!(&*replaced, &*chars("x\u{10ffff}x"));
    }

    // Technique: example; oracle: pcre2api(3), PCRE2_INFO_CAPTURECOUNT, one
    // group more for the whole match.
    #[test]
    fn the_groups_are_counted_with_the_whole_match_first() {
        assert_eq!(Regex::new(chars("abc")).unwrap().captures_len(), 1);
        let regex = Regex::new(chars("(a)(?<second>b)?(c)")).unwrap();
        assert_eq!(regex.captures_len(), 4);

        let mut locations = regex.capture_locations();
        let subject = chars("ac");
        let found = regex.captures_read(&mut locations, &subject).unwrap();
        assert_eq!(found.map(|found| found.as_pair()), Some((0, 2)));
        assert_eq!(locations.len(), 4);
        assert_eq!(locations.get(1), Some((0, 1)));
        assert_eq!(locations.get(2), None, "the optional group took no part");
        assert_eq!(locations.get(3), Some((1, 2)));
        assert_eq!(locations.get(4), None, "there is no fourth group");
    }

    // Technique: example; oracle: the groups' names and the text each matched.
    #[test]
    fn the_groups_show_their_names_and_texts_in_their_debug_form() {
        let regex = Regex::new(chars("(?<word>[a-z]+)([0-9])")).unwrap();
        let subject = chars("ab1");
        let groups = regex.captures(&subject).unwrap().unwrap();
        assert_eq!(groups.len(), 3);
        assert_eq!(&groups["word"], &*chars("ab"));
        assert_eq!(&groups[2], &*chars("1"));
        let shown = format!("{groups:?}");
        assert!(shown.starts_with("Captures({0: Some("), "{shown}");
        assert!(shown.contains(r#""word": Some("#), "{shown}");
        assert!(format!("{:?}", regex.find_iter(&subject)).starts_with("Matches {"));
        assert!(format!("{:?}", regex.captures_iter(&subject)).starts_with("CaptureMatches {"));
    }

    // Technique: example; oracle: pcre2api(3), PCRE2_NEWLINE_ANYCRLF, which
    // ends a line at a carriage return alone too.
    #[test]
    fn crlf_mode_ends_a_line_at_a_lone_carriage_return() {
        let regex = RegexBuilder::new()
            .crlf(true)
            .multi_line(true)
            .build(chars("^b"))
            .unwrap();
        assert_eq!(
            regex.find(&chars("a\rb")).unwrap().unwrap().as_pair(),
            (2, 3)
        );
    }
}
