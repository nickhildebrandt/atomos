// SPDX-License-Identifier: Apache-2.0

//! What the comments of an adopted crate's Rust files cite of an upstream's
//! or another project's tracker (CONTRIBUTING §5d rule 47, `## Changes
//! taken`): each citation in the one form -- `<upstream> issue <N>`,
//! `<upstream> pull request <N>` -- resolved to a line of the record, each
//! other project's issue, pull request or bug carrying its address after
//! it, and every other form of a citation named so that it is written in
//! the one form.
//!
//! The comments are what the compiler does not read of the file: every
//! byte no token of its covers, and the doc comments, whose tokens begin
//! with `/`. The text inside a code span, between backticks, is no
//! citation: a PDF name's escape `` `#20` `` stays one; a span of one word
//! a reference follows is the project it cites (`` `serde_json` issue 160
//! ``), a name with `_` being code to `clippy::doc_markdown`.

use std::sync::LazyLock;

use regex::Regex;

use super::lines::Reference;
use crate::flat::{Stream, Token};

/// A citation of a tracker, as a comment writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Cited {
    /// `<word> issue <N>` or `<word> pull request <N>`: the word before
    /// it, the reference, and whether its address follows it.
    Change {
        /// The word before the reference: an upstream's name, or another
        /// project's.
        project: String,
        /// The issue or the pull request.
        reference: Reference,
        /// Whether `(<address>)` holding its number follows it.
        addressed: bool,
    },
    /// `bug <N>`, and whether its address follows it.
    Bug {
        /// Whether `(<address>)` holding its number follows it.
        addressed: bool,
    },
    /// Any other form: what it says.
    Other(String),
}

/// A citation and the line it is on, from one.
pub(super) type Citation = (Cited, usize);

/// An expression, built once, or why it could not be.
type Pattern = LazyLock<Result<Regex, regex::Error>>;

/// A reference in the one form, and the forms that are none: a number after
/// `#` alone or after a project's name (`s3s#942`, `owner/repo#5`), a
/// plural, `PR`, a `#` after the word, an address of an issue or a pull
/// request standing alone -- the words in any case, so that `Issue 5` is
/// read as the reference it is.
pub(super) static CITATIONS: Pattern = LazyLock::new(|| {
    Regex::new(
        r"(?xi)
        (?P<one>\b(?P<kind>issue|pull\s+request|bug)\s+(?P<number>[0-9]+)\b)
        | (?P<hashed>\b(?:issues?|pull\s+requests?|bugs?|PRs?)\s+\#[0-9]+)
        | (?P<plural>\b(?:issues|pull\s+requests|bugs|PRs?)\s+[0-9]+)
        | (?P<bare>(?:^|[\s(\[,;])\#[0-9]+\b)
        | (?P<named>(?:^|[\s(\[,;])[a-z0-9_.-]+(?:/[a-z0-9_.-]+)?\#[0-9]+\b)
        | (?P<address>https?://\S+/(?:issues|pull|pulls)/[0-9]+)",
    )
});

/// The comments of `text`, whose tokens are `tokens`: `text` with every
/// byte a token of code covers, every code span's inside and every
/// comment's leader made a space, so that a byte stays on its line.
pub(super) fn comments(text: &str, tokens: Stream<'_>) -> String {
    let mut code = vec![false; text.len()];
    let mut mark = |start: usize, end: usize| {
        if text.as_bytes().get(start) != Some(&b'/') {
            for byte in code.iter_mut().take(end).skip(start) {
                *byte = true;
            }
        }
    };
    let mut stack = vec![tokens.into_iter()];
    while let Some(top) = stack.last_mut() {
        let Some(token) = top.next() else {
            stack.pop();
            continue;
        };
        match token {
            Token::Group(group) => {
                let open = group.span_open().byte_range();
                let close = group.span_close().byte_range();
                mark(open.start, open.end);
                mark(close.start, close.end);
                stack.push(group.stream().into_iter());
            }
            other => {
                let range = other.span().byte_range();
                mark(range.start, range.end);
            }
        }
    }
    let mut said: Vec<u8> = text
        .bytes()
        .zip(&code)
        .map(|(byte, code)| if *code && byte != b'\n' { b' ' } else { byte })
        .collect();
    let mut quoted = false;
    // Whether the code span open names the project a citation after it
    // cites, and is read as its word.
    let mut naming = false;
    let mut line_start = true;
    for at in 0..said.len() {
        match said[at] {
            b'\n' => {
                quoted = false;
                line_start = true;
            }
            b'`' => {
                quoted = !quoted;
                naming = quoted && names_a_project(&said[at + 1..]);
                said[at] = b' ';
                line_start = false;
            }
            b'/' | b'!' | b'*' if line_start => said[at] = b' ',
            byte if quoted && !naming && byte.is_ascii() => said[at] = b' ',
            b' ' | b'\t' => {}
            _ => line_start = false,
        }
    }
    String::from_utf8_lossy(&said).into_owned()
}

/// Whether the code span whose inside `after` begins with is one word -- a
/// project's name, `` `serde_json` `` -- that a reference in the one form
/// follows: `` `serde_json` issue 160 ``, a name of a project that is code
/// to `clippy::doc_markdown`.
fn names_a_project(after: &[u8]) -> bool {
    let Some(end) = after.iter().position(|byte| *byte == b'`') else {
        return false;
    };
    let (name, rest) = (&after[..end], &after[end + 1..]);
    let word = !name.is_empty()
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
    let rest = rest.strip_prefix(b" ").unwrap_or_default();
    word && [&b"issue "[..], b"pull request ", b"bug "]
        .iter()
        .any(|kind| rest.starts_with(kind))
}

/// Whether an address follows at the start of `after` -- white space,
/// then `(<address>)` -- that holds the number `number`, and how many bytes
/// it takes.
fn addressed(after: &str, number: &str) -> (bool, usize) {
    let trimmed = after.trim_start();
    trimmed
        .strip_prefix("(<")
        .and_then(|inner| inner.split_once(">)"))
        .filter(|(address, _)| address.contains(number) && !address.contains(char::is_whitespace))
        .map_or((false, 0), |(address, _)| {
            (true, after.len() - trimmed.len() + address.len() + 4)
        })
}

/// The word before byte `at` of `said`: its last word, without the
/// brackets and quotes before it.
fn word_before(said: &str, at: usize) -> String {
    said[..at]
        .split_whitespace()
        .next_back()
        .unwrap_or_default()
        .trim_start_matches(['(', '[', '"', '\''])
        .to_owned()
}

/// Every citation in the comments `said` (as [`comments`] gives them),
/// read by `pattern` -- the rule's is [`CITATIONS`] -- or why `pattern`
/// could not be built.
pub(super) fn read<'a>(
    pattern: &'a Result<Regex, regex::Error>,
    said: &str,
) -> Result<Vec<Citation>, &'a regex::Error> {
    let pattern = pattern.as_ref()?;
    let line_of = |at: usize| said[..at].matches('\n').count() + 1;
    let mut found = Vec::new();
    // The end of the last address read as a citation's, which no other
    // citation is read in.
    let mut consumed = 0;
    for capture in pattern.captures_iter(said) {
        let whole = capture.get_match();
        if whole.start() < consumed {
            continue;
        }
        let line = line_of(whole.start());
        if let (Some(kind), Some(number)) = (capture.name("kind"), capture.name("number")) {
            let (addressed, length) = addressed(&said[whole.end()..], number.as_str());
            consumed = whole.end() + length;
            let number_value: u64 = number.as_str().parse().unwrap_or(u64::MAX);
            let kind = kind
                .as_str()
                .to_ascii_lowercase()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let cited = match kind.as_str() {
                "issue" => Cited::Change {
                    project: word_before(said, whole.start()),
                    reference: Reference::Issue(number_value),
                    addressed,
                },
                "pull request" => Cited::Change {
                    project: word_before(said, whole.start()),
                    reference: Reference::PullRequest(number_value),
                    addressed,
                },
                _ => Cited::Bug { addressed },
            };
            found.push((cited, line));
        } else {
            let other = whole.as_str().trim_start_matches(|character: char| {
                character.is_whitespace() || "([,;".contains(character)
            });
            found.push((
                Cited::Other(other.split_whitespace().collect::<Vec<_>>().join(" ")),
                line,
            ));
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{CITATIONS, Cited, comments, read};
    use crate::origin::lines::Reference;

    /// The citations of the Rust text `text`.
    fn of(text: &str) -> Vec<(Cited, usize)> {
        let tokens = crate::flat::Tokens::lexed(text);
        read(&CITATIONS, &comments(text, tokens.stream())).expect("the expression")
    }

    /// Verifies: REQ-CI-635. Technique: error guessing, an expression that
    /// cannot be built. Oracle: specification (no citation is read, and
    /// why is said).
    #[test]
    fn an_expression_that_cannot_be_built_reads_nothing_and_says_why() {
        // Built from a string the compiler does not see as an expression.
        let source = String::from("(");
        let broken = regex::Regex::new(&source);
        assert_eq!(
            read(&broken, "// up issue 5"),
            Err(broken.as_ref().expect_err("no expression"))
        );
    }

    /// Verifies: REQ-CI-635 (citations, CONTRIBUTING §5d rule 47).
    /// Technique: partition, comments of each kind against code and
    /// literals. Oracle: specification (a comment is what the compiler does
    /// not read; a code span is no citation).
    #[test]
    fn only_comments_are_read_and_code_spans_are_none() {
        let text = "//! s3s pull request 942.\n/// s3s issue 5, and `#20` a name, `serde_json` issue 160.\nfn f() -> &'static str {\n    let _ = 4 / 2; // up issue 7\n    /* up\n     * issue 8 */\n    \"s3s issue 9 #10\"\n}\n";
        assert_eq!(
            of(text),
            [
                (
                    Cited::Change {
                        project: "s3s".to_owned(),
                        reference: Reference::PullRequest(942),
                        addressed: false,
                    },
                    1
                ),
                (
                    Cited::Change {
                        project: "s3s".to_owned(),
                        reference: Reference::Issue(5),
                        addressed: false,
                    },
                    2
                ),
                (
                    Cited::Change {
                        project: "serde_json".to_owned(),
                        reference: Reference::Issue(160),
                        addressed: false,
                    },
                    2
                ),
                (
                    Cited::Change {
                        project: "up".to_owned(),
                        reference: Reference::Issue(7),
                        addressed: false,
                    },
                    4
                ),
                (
                    Cited::Change {
                        project: "up".to_owned(),
                        reference: Reference::Issue(8),
                        addressed: false,
                    },
                    6
                ),
            ]
        );
    }

    /// Verifies: REQ-CI-635. Technique: a table of cases, one a form of
    /// citation. Oracle: specification (the one form, an address after
    /// another project's, and the forms that are none).
    #[test]
    fn each_form_of_citation_is_read_as_what_it_is() {
        let cases: &[(&str, Cited)] = &[
            (
                "// pdf.js issue 9367 (<https://github.com/mozilla/pdf.js/issues/9367>).",
                Cited::Change {
                    project: "pdf.js".to_owned(),
                    reference: Reference::Issue(9367),
                    addressed: true,
                },
            ),
            (
                "// pdf.js issue 9367 (<https://github.com/mozilla/pdf.js/issues/1>).",
                Cited::Change {
                    project: "pdf.js".to_owned(),
                    reference: Reference::Issue(9367),
                    addressed: false,
                },
            ),
            (
                "// (Mozilla bug 1753983\n// (<https://bugzilla.mozilla.org/show_bug.cgi?id=1753983>))",
                Cited::Bug { addressed: true },
            ),
            ("// Mozilla bug 1753983.", Cited::Bug { addressed: false }),
            ("// main's #934 and", Cited::Other("#934".to_owned())),
            ("// (#942)", Cited::Other("#942".to_owned())),
            ("// PR 15563", Cited::Other("PR 15563".to_owned())),
            (
                "// issues 9252, 1753983",
                Cited::Other("issues 9252".to_owned()),
            ),
            ("// issue #12", Cited::Other("issue #12".to_owned())),
            ("// as s3s#942 does", Cited::Other("s3s#942".to_owned())),
            (
                "// as owner/repo#5 does",
                Cited::Other("owner/repo#5".to_owned()),
            ),
            (
                "// up Issue 5 and",
                Cited::Change {
                    project: "up".to_owned(),
                    reference: Reference::Issue(5),
                    addressed: false,
                },
            ),
            (
                "// see https://github.com/serde-rs/json/issues/123 there",
                Cited::Other("https://github.com/serde-rs/json/issues/123".to_owned()),
            ),
            (
                "// rqrr's issue\n// 57",
                Cited::Change {
                    project: "rqrr's".to_owned(),
                    reference: Reference::Issue(57),
                    addressed: false,
                },
            ),
        ];
        for (text, wanted) in cases {
            let read = of(&format!("{text}\nfn f() {{}}\n"));
            assert_eq!(
                read.first().map(|(cited, _)| cited),
                Some(wanted),
                "{text}: {read:?}"
            );
        }
        for none in [
            "// 16#FFFE and /A#42, Technical Note 5176, PDFBOX-2599.",
            "// the issue is a request of 3 bytes",
            "// a `#20` and `issue 5`",
            "// a span `up issue 5 never closed",
        ] {
            assert_eq!(of(&format!("{none}\nfn f() {{}}\n")), Vec::new(), "{none}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-635. Technique: property, a citation in any
        /// comment. Oracle: invariant (the citation written is read, on the
        /// line it is on).
        #[test]
        fn a_citation_in_a_comment_is_read_on_its_line(
            before in proptest::collection::vec("[a-z ]{0,20}", 0..4),
            number in 1_u64..1_000_000,
        ) {
            let mut text = String::new();
            for line in &before {
                let _ = writeln!(text, "// {line}");
            }
            let _ = write!(text, "// up issue {number}\nfn f() {{}}\n");
            prop_assert_eq!(
                of(&text),
                vec![(Cited::Change { project: "up".to_owned(), reference: Reference::Issue(number), addressed: false }, before.len() + 1)]
            );
        }
    }
}
