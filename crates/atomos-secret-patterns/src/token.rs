// SPDX-License-Identifier: Apache-2.0

//! Whether a text holds a token whose form only a secret has: the second
//! judgement of the crate, beside a private key's ([`crate::private_key()`]),
//! which the configuration refuses a field of text by. A token is known by
//! its service's prefix, the characters of its body and their count:
//! GitHub's two forms, GitLab's, Slack's, an AWS access key, Anthropic's and
//! `OpenAI`'s API keys ([`FORMS`]). The age identity is a private key's
//! form, that judgement's.
//!
//! The list is one, and both readers read it: this judgement, and the
//! secrets scan of the repository (the feature `scan`), which finds every
//! token of a form on a line where this one asks for the first. Each
//! prefix is written as its plain alternatives, so that neither reader
//! needs a regular expression and a program that asks the judgement links
//! none.
//!
//! A token is found as Python's `re` found it with the expression the scan
//! wrote for its form before it read this list: the first place, from the
//! text's start, where an alternative of the prefix and at least the body's
//! fewest characters stand -- the alternatives in their order, the longer
//! `sk-proj-` before `sk-` --, and, where the form is bounded, a word
//! boundary before the prefix and after the body, the body the longest it
//! can be with one after it; the next token searched for from its end, a
//! place refused from the character after its start. Who asks says where a
//! boundary stands. The scan gives Python's, a word character a letter or a
//! number of any script or `_`; this judgement takes one to stand between
//! ASCII's letters, digits and `_` and any other ASCII character, and
//! beside every character beyond ASCII, so that it finds every token the
//! scan finds, and beside a letter of another script one that Python's
//! `\b` joins to a longer word: a token's prefix and body are ASCII, no
//! service writes one glued to a letter of another script, and a refusal
//! errs toward the secret.
//!
//! ```
//! use atomos_secret_patterns::token;
//!
//! let written = ["because the token gh", "p_", &"A1".repeat(18), " expired"].concat();
//! assert_eq!(token(&written).map(|form| form.to_string()).as_deref(), Some("a GitHub token"));
//! assert_eq!(token("the GitHub token of the build is in the vault"), None);
//! ```

use std::fmt;

use memchr::memchr;

/// The characters a token's body is written in, each an ASCII class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Body {
    /// The letters of either case and the digits.
    Alphanumeric,
    /// The letters of either case, the digits and `_`.
    Word,
    /// The letters of either case, the digits, `_` and `-`.
    WordOrHyphen,
    /// The letters of either case, the digits and `-`.
    AlphanumericOrHyphen,
    /// The upper-case letters and the digits.
    UpperOrDigit,
}

impl Body {
    /// Whether `byte` is a character of the body.
    pub(crate) const fn holds(self, byte: u8) -> bool {
        match self {
            Self::Alphanumeric => byte.is_ascii_alphanumeric(),
            Self::Word => byte.is_ascii_alphanumeric() || byte == b'_',
            Self::WordOrHyphen => byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'),
            Self::AlphanumericOrHyphen => byte.is_ascii_alphanumeric() || byte == b'-',
            Self::UpperOrDigit => byte.is_ascii_uppercase() || byte.is_ascii_digit(),
        }
    }
}

/// A token's form: an alternative of its prefix, then a body of `body`'s
/// characters -- exactly `least` of them where `exact`, else `least` or
/// more -- between word boundaries where `bounded`. It says what a token of
/// it is: "a GitHub token".
#[derive(Debug, PartialEq, Eq)]
pub struct Form {
    /// The prefix's alternatives, in the order a search prefers them, each
    /// beginning with the same byte.
    pub(crate) prefixes: &'static [&'static str],
    /// The body's characters.
    pub(crate) body: Body,
    /// The fewest characters of the body.
    pub(crate) least: usize,
    /// Whether the body has exactly `least` characters.
    pub(crate) exact: bool,
    /// Whether a word boundary stands before the prefix and after the body.
    pub(crate) bounded: bool,
    /// What a token of the form is, as a finding and a refusal say it.
    pub(crate) what: &'static str,
}

impl fmt::Display for Form {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.what)
    }
}

/// The forms of a token only a secret has: those the secrets scan has found
/// since it was a script of Python's.
pub(crate) const FORMS: [Form; 7] = [
    Form {
        prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
        body: Body::Alphanumeric,
        least: 36,
        exact: true,
        bounded: true,
        what: "a GitHub token",
    },
    Form {
        prefixes: &["github_pat_"],
        body: Body::Word,
        least: 60,
        exact: false,
        bounded: true,
        what: "a GitHub token",
    },
    Form {
        prefixes: &["glpat-"],
        body: Body::WordOrHyphen,
        least: 20,
        exact: true,
        bounded: true,
        what: "a GitLab token",
    },
    Form {
        prefixes: &["xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-"],
        body: Body::AlphanumericOrHyphen,
        least: 10,
        exact: false,
        bounded: true,
        what: "a Slack token",
    },
    Form {
        prefixes: &["AKIA", "ASIA"],
        body: Body::UpperOrDigit,
        least: 16,
        exact: true,
        bounded: true,
        what: "an AWS access key",
    },
    Form {
        prefixes: &["sk-ant-"],
        body: Body::WordOrHyphen,
        least: 20,
        exact: false,
        bounded: true,
        what: "an Anthropic API key",
    },
    Form {
        prefixes: &["sk-proj-", "sk-"],
        body: Body::Alphanumeric,
        least: 32,
        exact: false,
        bounded: true,
        what: "an OpenAI API key",
    },
];

/// The form of the first token `text` holds, the one that starts first;
/// `None` where it holds none. See the module for the forms and how a token
/// is found.
#[must_use]
pub fn token(text: &str) -> Option<&'static Form> {
    FORMS
        .iter()
        .filter_map(|form| {
            tokens(form, text, |at| ascii_boundary(text, at))
                .next()
                .map(|(start, _)| (start, form))
        })
        .min_by_key(|(start, _)| *start)
        .map(|(_, form)| form)
}

/// Every token of `form` in `text`, in order, each as where it starts and
/// its text: where an alternative of the prefix and at least the body's
/// fewest characters stand, the first alternative that has them; where the
/// form is bounded, only where `boundary` holds before it, its body the
/// longest it can be with `boundary` after it. The next one is searched for
/// from its end, a place refused from the next character.
pub(crate) fn tokens<'t>(
    form: &'t Form,
    text: &'t str,
    boundary: impl Fn(usize) -> bool + 't,
) -> impl Iterator<Item = (usize, &'t str)> + 't {
    let bytes = text.as_bytes();
    let first = form.prefixes[0].as_bytes()[0];
    let mut at = 0;
    std::iter::from_fn(move || {
        while let Some(offset) = memchr(first, &bytes[at..]) {
            let start = at + offset;
            // The prefix's first byte is ASCII, a character of its own, so
            // the next character begins after it.
            at = start + 1;
            if let Some(end) = taken(form, bytes, start, &boundary) {
                at = end;
                return Some((start, &text[start..end]));
            }
        }
        at = bytes.len();
        None
    })
}

/// Where the token of `form` that starts at `start` in `bytes` ends, where
/// one does; see [`tokens`].
fn taken(
    form: &Form,
    bytes: &[u8],
    start: usize,
    boundary: impl Fn(usize) -> bool,
) -> Option<usize> {
    // A bounded form is asked its start's boundary before its body is
    // counted, so that a run of prefixes inside a word -- each refused at
    // its start -- is read once and not to its end from each of them.
    if form.bounded && !boundary(start) {
        return None;
    }
    let (body, run) = form.prefixes.iter().find_map(|prefix| {
        let body = start + prefix.len();
        if !bytes[start..].starts_with(prefix.as_bytes()) {
            return None;
        }
        // An exact body is counted to its length alone, so that a run of
        // prefixes a search refuses one by one is read once each.
        let most = if form.exact { form.least } else { usize::MAX };
        let run = bytes[body..]
            .iter()
            .take(most)
            .take_while(|byte| form.body.holds(**byte))
            .count();
        (run >= form.least).then_some((body, run))
    })?;
    if !form.bounded {
        return Some(body + run);
    }
    // The body is ASCII, so each of its bytes is a character's end.
    (body + form.least..=body + run)
        .rev()
        .find(|end| boundary(*end))
}

/// Whether the judgement takes a word boundary to stand at `at` in `text`:
/// beside a character beyond ASCII, and elsewhere where an ASCII letter,
/// digit or `_` stands on one side of it and none on the other.
fn ascii_boundary(text: &str, at: usize) -> bool {
    let bytes = text.as_bytes();
    let before = at.checked_sub(1).and_then(|before| bytes.get(before));
    let after = bytes.get(at);
    if before.is_some_and(|byte| !byte.is_ascii()) || after.is_some_and(|byte| !byte.is_ascii()) {
        return true;
    }
    let word = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    before.is_some_and(word) != after.is_some_and(word)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Body, FORMS, Form, ascii_boundary, token, tokens};

    /// `prefix`, then `count` times `character`: a token built at run
    /// time, its prefix written in parts, so that this file holds none
    /// whole.
    fn of(prefix: &str, character: char, count: usize) -> String {
        [prefix, &character.to_string().repeat(count)].concat()
    }

    /// What `text` holds by the judgement: its token's form, said.
    fn judged(text: &str) -> Option<String> {
        token(text).map(Form::to_string)
    }

    /// Every token of every form in `text`, in the forms' order.
    fn every(text: &str) -> Vec<(usize, &str)> {
        FORMS
            .iter()
            .flat_map(|form| tokens(form, text, |at| ascii_boundary(text, at)))
            .collect()
    }

    /// Verifies: REQ-SEC-286. Technique: partition, one token of each form
    /// at its body's fewest characters, among words. Oracle: the
    /// specification, the forms `ci/secrets.py` wrote.
    #[test]
    fn a_token_of_each_form_among_words_is_found_by_its_form() {
        let cases = [
            (["gh", "p_"].concat() + &"A1".repeat(18), "a GitHub token"),
            (["gh", "o_"].concat() + &"A1".repeat(18), "a GitHub token"),
            (["gh", "u_"].concat() + &"A1".repeat(18), "a GitHub token"),
            (["gh", "s_"].concat() + &"A1".repeat(18), "a GitHub token"),
            (["gh", "r_"].concat() + &"A1".repeat(18), "a GitHub token"),
            (
                ["github", "_pat_"].concat() + &"A_1".repeat(20),
                "a GitHub token",
            ),
            (
                ["glp", "at-"].concat() + &"a_-1".repeat(5),
                "a GitLab token",
            ),
            (["xo", "xa-"].concat() + &"a-1B9".repeat(2), "a Slack token"),
            (["xo", "xb-"].concat() + &"a-1B9".repeat(2), "a Slack token"),
            (["xo", "xp-"].concat() + &"a-1B9".repeat(2), "a Slack token"),
            (["xo", "xr-"].concat() + &"a-1B9".repeat(2), "a Slack token"),
            (["xo", "xs-"].concat() + &"a-1B9".repeat(2), "a Slack token"),
            (["AK", "IA"].concat() + &"A1".repeat(8), "an AWS access key"),
            (["AS", "IA"].concat() + &"A1".repeat(8), "an AWS access key"),
            (
                ["sk-", "ant-"].concat() + &"a_-1".repeat(5),
                "an Anthropic API key",
            ),
            (
                ["sk-", "proj-"].concat() + &"a1".repeat(16),
                "an OpenAI API key",
            ),
            ("sk-".to_owned() + &"a1".repeat(16), "an OpenAI API key"),
        ];
        for (written, what) in &cases {
            let text = format!("the old one, {written}, is revoked");
            assert_eq!(judged(&text).as_deref(), Some(*what), "{text:?}");
            assert_eq!(judged(written).as_deref(), Some(*what), "{written:?}");
        }
        // Every form is among the cases.
        for form in &FORMS {
            assert!(cases.iter().any(|(_, what)| *what == form.what), "{form:?}");
        }
    }

    /// Verifies: REQ-SEC-286. Technique: boundary of the body's count and
    /// of a word boundary. Oracle: the specification.
    #[test]
    fn a_body_one_short_or_a_prefix_inside_a_longer_word_is_no_token() {
        let github = ["gh", "p_"].concat();
        assert_eq!(judged(&of(&github, 'A', 35)), None);
        assert_eq!(
            judged(&of(&github, 'A', 36)).as_deref(),
            Some("a GitHub token")
        );
        // An exact body that runs on is no token: its end is no boundary.
        assert_eq!(judged(&of(&github, 'A', 37)), None);
        // Inside a longer word, either side: none.
        assert_eq!(judged(&format!("x{}", of(&github, 'A', 36))), None);
        assert_eq!(judged(&format!("_{}", of(&github, 'A', 36))), None);
        assert_eq!(judged(&format!("{}_", of(&github, 'A', 36))), None);
        // Beside punctuation, white space or a letter beyond ASCII: one.
        for beside in [" ", "-", ".", "\"", "\u{E9}", "\u{4E00}"] {
            let text = format!("{beside}{}{beside}", of(&github, 'A', 36));
            assert_eq!(judged(&text).as_deref(), Some("a GitHub token"), "{text:?}");
        }
        let aws = ["AK", "IA"].concat();
        assert_eq!(judged(&of(&aws, 'Q', 15)), None);
        assert_eq!(judged(&of(&aws, 'q', 16)), None);
        assert_eq!(judged(&format!("M{}", of(&aws, 'Q', 16))), None);
        let slack = ["xo", "xb-"].concat();
        assert_eq!(judged(&of(&slack, 'a', 9)), None);
        assert_eq!(
            judged(&of(&slack, 'a', 10)).as_deref(),
            Some("a Slack token")
        );
        // A body of word and other characters backs off to the longest a
        // boundary ends; none ends one, no token.
        let body = format!("{slack}abcdefghij");
        assert_eq!(every(&format!("{body}_")), []);
        let slack = format!("{body}-");
        assert_eq!(
            every(&format!("{slack}x\u{E9}")),
            [(0, &*format!("{slack}x"))]
        );
        assert_eq!(every(&format!("{slack}x_")), [(0, slack.as_str())]);
        // The project's prefix whose body is cut short: the shorter prefix,
        // whose body the project's letters begin.
        let openai = ["sk-", "proj-"].concat();
        assert_eq!(judged(&of(&openai, '1', 31)), None);
        let openai = ["sk-", "proja"].concat();
        assert_eq!(
            judged(&of(&openai, '1', 31)).as_deref(),
            Some("an OpenAI API key")
        );
    }

    /// Verifies: REQ-SEC-286. Technique: boundary beside a character
    /// beyond ASCII. Oracle: the specification -- a boundary stands there
    /// whatever ends the body, so that the judgement finds what Python's
    /// `\b` finds there and more.
    #[test]
    fn beside_a_character_beyond_ascii_a_boundary_stands() {
        // A body that ends in `-`, before a letter: Python's `\b` stands
        // between them, and so does the judgement's.
        let gitlab = ["glp", "at-", &"a".repeat(19), "-"].concat();
        for beside in ["\u{E9}", "\u{4E00}", "\u{301}"] {
            let text = format!("{beside}{gitlab}{beside}");
            assert_eq!(judged(&text).as_deref(), Some("a GitLab token"), "{text:?}");
        }
        let slack = ["xo", "xb-", &"a".repeat(9), "-"].concat();
        assert_eq!(
            judged(&format!("{slack}\u{E9}")).as_deref(),
            Some("a Slack token")
        );
        // Between two ASCII characters of no word, none.
        assert!(!ascii_boundary("--", 1));
        assert!(ascii_boundary("-\u{E9}", 1));
        assert!(ascii_boundary("\u{E9}-", 2));
        assert!(!ascii_boundary("", 0));
    }

    /// Technique: example of a form between no boundaries. Oracle: the
    /// specification -- its body the longest run, wherever it stands.
    #[test]
    fn a_form_between_no_boundaries_is_found_inside_a_word() {
        let open = Form {
            prefixes: &["k-"],
            body: Body::Alphanumeric,
            least: 3,
            exact: false,
            bounded: false,
            what: "a key",
        };
        let text = "xk-abcd_k-ab k-abc";
        assert_eq!(
            tokens(&open, text, |_| false).collect::<Vec<_>>(),
            [(1, "k-abcd"), (13, "k-abc")]
        );
    }

    /// Technique: boundary of the work a search does. Oracle: the
    /// specification -- a run of prefixes the search refuses one by one is
    /// no token, and is read once each, as an exact body is counted to its
    /// length alone: a million characters, which a count to the run's end
    /// would read a quarter of a million times.
    #[test]
    fn a_long_run_of_refused_prefixes_is_no_token() {
        let run = ["AK", "IA"].concat().repeat(250_000);
        assert_eq!(judged(&run), None);
    }

    /// Technique: boundary of the work a search does. Oracle: the
    /// specification -- an open body's prefixes inside a word are no token,
    /// each refused at its start before its body is counted: a word of a
    /// hundred thousand prefixes, more than a million characters, whose
    /// body a count from each of them would read to its end.
    #[test]
    fn a_long_word_of_open_prefixes_is_no_token() {
        let word = ["x".to_owned(), ["github", "_pat_"].concat().repeat(100_000)].concat();
        assert_eq!(judged(&word), None);
    }

    /// Verifies: REQ-SEC-286. Technique: partition of what names a secret
    /// and is none. Oracle: the specification -- the words alone, and a
    /// prefix with no body, are no token.
    #[test]
    fn the_words_and_a_prefix_alone_are_no_token() {
        for text in [
            "",
            "token",
            "the GitHub token of the build is kept in the vault, never here",
            "an AWS access key and a Slack token",
            "ghp_ gho_ ghu_ ghs_ ghr_ github_pat_ glpat- xoxb- AKIA ASIA sk-ant- sk-proj- sk-",
            "sk-ant-short sk-proj-short xoxb-short",
            "AGE-SECRET-KEY-1",
        ] {
            assert_eq!(judged(text), None, "{text:?}");
        }
    }

    /// Verifies: REQ-SEC-286. Technique: example. Oracle: the
    /// specification -- the first token, by where it starts, whatever the
    /// forms' order; and every token of a form on a line.
    #[test]
    fn the_first_token_is_the_one_that_starts_first() {
        let aws = ["AK", "IA"].concat() + &"Q".repeat(16);
        let github = ["gh", "p_"].concat() + &"A".repeat(36);
        assert_eq!(
            judged(&format!("{aws} {github}")).as_deref(),
            Some("an AWS access key")
        );
        assert_eq!(
            judged(&format!("{github} {aws}")).as_deref(),
            Some("a GitHub token")
        );
        assert_eq!(
            every(&format!("x{aws} {aws} {aws}")),
            [(22, aws.as_str()), (43, aws.as_str())]
        );
    }

    /// Technique: exhaustive over every byte. Oracle: the classes' names --
    /// ASCII's, each as it says.
    #[test]
    fn a_body_s_characters_are_its_class_s_and_ascii() {
        for byte in 0..=u8::MAX {
            let alphanumeric = byte.is_ascii_alphanumeric();
            assert_eq!(Body::Alphanumeric.holds(byte), alphanumeric);
            assert_eq!(Body::Word.holds(byte), alphanumeric || byte == b'_');
            assert_eq!(
                Body::WordOrHyphen.holds(byte),
                alphanumeric || byte == b'_' || byte == b'-'
            );
            assert_eq!(
                Body::AlphanumericOrHyphen.holds(byte),
                alphanumeric || byte == b'-'
            );
            assert_eq!(
                Body::UpperOrDigit.holds(byte),
                byte.is_ascii_uppercase() || byte.is_ascii_digit()
            );
        }
    }

    /// Technique: example over the list. Oracle: the form of a search the
    /// finder relies on -- each form's alternatives begin with one byte,
    /// the one it looks for.
    #[test]
    fn each_form_s_alternatives_begin_with_one_byte() {
        for form in &FORMS {
            let first = form.prefixes[0].as_bytes()[0];
            assert!(
                form.prefixes
                    .iter()
                    .all(|prefix| prefix.as_bytes()[0] == first),
                "{form:?}"
            );
            assert!(
                form.prefixes.iter().all(|prefix| prefix.is_ascii()),
                "{form:?}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_token_among_any_words_is_found_and_the_words_alone_hold_none(
            before in "[ -~\u{E9}\n]{0,60}",
            after in "[ -~\u{E9}\n]{0,60}",
            index in 0..FORMS.len(),
        ) {
            // Metamorphic, oracle: the invariant that a token set apart by
            // white space is found whatever words surround it, where the
            // words alone hold none.
            prop_assume!(token(&format!("{before} {after}")).is_none());
            let form = &FORMS[index];
            let body = if form.body == Body::UpperOrDigit { 'Q' } else { 'a' };
            let written = of(form.prefixes[0], body, form.least);
            let text = format!("{before} {written} {after}");
            prop_assert_eq!(token(&text).map(|found| found.what), Some(form.what), "{:?}", text);
        }
    }
}
