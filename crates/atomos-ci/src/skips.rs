// SPDX-License-Identifier: Apache-2.0

//! The skips a run may make (CONTRIBUTING §10): the reader of
//! `ci/skips-allowed.tsv`.
//!
//! A row is a skip's reason, as a pattern of the shell's -- `*` any text,
//! `?` one character, `[...]` one of a set, a backslash the next character
//! as itself -- matched against the whole reason, a tab, and why the skip
//! is allowed. A list with a row that says not why, or a row twice, is no
//! list a skip is judged by: it is refused as it is read, naming the line
//! ([`Allowed::read`]), where the shell's `check_skips_allowed` once read
//! it as a check of its own after the skips it judged.
//!
//! No job of the driver's own skips: no rule's verdict moves with the
//! calendar (a page due to be checked again is a date item of the upstream
//! watch, decision 0412 point 3). The stages of `ci/legacy.sh` judge their
//! skips by the same list themselves until each is ported -- a skip no row
//! allows fails its stage, and a strict run fails every skip -- and a
//! stage run in parts fails, strict, on what any part skipped
//! ([`crate::partition`]). This reader holds the list's form, the
//! repository's own list read by its test, and is the one a ported stage
//! that skips is to judge by.

/// Where the list is, from the repository's root.
pub const LIST: &str = "ci/skips-allowed.tsv";

/// The rows of the list, each a pattern and why, in the list's order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Allowed {
    rows: Vec<(String, String)>,
}

/// What is wrong with a list: each wrong row, by its line.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{LIST} is no list a skip is judged by: {}", .wrong.join("; "))]
pub struct Unreadable {
    /// What is wrong, a sentence a row, each naming its line.
    pub wrong: Vec<String>,
}

/// The columns the list declares: a row's pattern and why; a debt's or a
/// grant's columns, which a row of a list of exceptions may have, stand
/// undeclared before its why ([`atomos_tsv::list`]).
const COLUMNS: [&str; 2] = ["reason", "why"];

impl Allowed {
    /// The list `text` holds: every row but a comment (`#`) and a blank
    /// line.
    ///
    /// # Errors
    ///
    /// A header that does not declare the list's columns; a row out of its
    /// form -- a pattern, a debt's or a grant's columns where it has them,
    /// and why, a tab between two -- and a row whose pattern an earlier row
    /// has: each named by its line.
    pub fn read(text: &str) -> Result<Self, Unreadable> {
        let declaration =
            atomos_tsv::list::declaration(text, &COLUMNS).map_err(|undeclared| Unreadable {
                wrong: vec![atomos_error::said(&undeclared)],
            })?;
        let (read, misread) = atomos_tsv::list::rows(text, &declaration);
        let mut wrong: Vec<(usize, String)> = misread
            .into_iter()
            .map(|(line, why)| (line, format!("line {line} {why}")))
            .collect();
        let mut rows: Vec<(String, String)> = Vec::new();
        let mut lines: Vec<usize> = Vec::new();
        for row in read {
            if let Some(first) = rows.iter().position(|(seen, _)| *seen == row.subject) {
                wrong.push((
                    row.line,
                    format!(
                        "line {} is the row of line {} again",
                        row.line, lines[first]
                    ),
                ));
                continue;
            }
            rows.push((row.subject, row.why));
            lines.push(row.line);
        }
        wrong.sort_by_key(|(line, _)| *line);
        if wrong.is_empty() {
            Ok(Self { rows })
        } else {
            Err(Unreadable {
                wrong: wrong.into_iter().map(|(_, why)| why).collect(),
            })
        }
    }

    /// Why the first row that allows `reason` allows it, where one does.
    #[must_use]
    pub fn why(&self, reason: &str) -> Option<&str> {
        self.rows
            .iter()
            .find(|(pattern, _)| matches(pattern, reason))
            .map(|(_, why)| why.as_str())
    }
}

/// Whether `text` matches `pattern` whole, as the shell's `[[ text ==
/// pattern ]]` matches it: `*`, `?`, a bracket expression with ranges and
/// `!` or `^`, and `\` escaping one character. Bash's extended patterns
/// (`@(...)` and the like) and its character classes (`[[:alpha:]]`) are
/// not read: no row of the list uses them, and one that did would match
/// as its characters are written.
#[must_use]
pub fn matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    matched(&pattern, &text)
}

/// [`matches()`], over characters: the classic backtracking of the last `*`,
/// which tries every place a star can end at most once each.
fn matched(pattern: &[char], text: &[char]) -> bool {
    let (mut at, mut from) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while from < text.len() {
        let step = match pattern.get(at) {
            Some('*') => {
                star = Some((at + 1, from));
                at += 1;
                continue;
            }
            Some('?') => Some(at + 1),
            Some('[') => match bracket(&pattern[at..], text[from]) {
                Some((true, length)) => Some(at + length),
                Some((false, _)) => None,
                // A bracket that does not close is the character itself.
                None => (text[from] == '[').then_some(at + 1),
            },
            Some('\\') if at + 1 < pattern.len() => {
                (pattern[at + 1] == text[from]).then_some(at + 2)
            }
            Some(&character) => (character == text[from]).then_some(at + 1),
            None => None,
        };
        if let Some(next) = step {
            at = next;
            from += 1;
        } else if let Some((after, began)) = star {
            at = after;
            from = began + 1;
            star = Some((after, began + 1));
        } else {
            return false;
        }
    }
    pattern[at..].iter().all(|character| *character == '*')
}

/// Whether `character` is one of the set `pattern` opens with, `[...]`,
/// and how many characters the set takes; none where it does not close. A
/// `!` or `^` first takes the set's complement, a `]` first is a member,
/// and `a-z` a range.
fn bracket(pattern: &[char], character: char) -> Option<(bool, usize)> {
    let mut at = 1;
    let negated = matches!(pattern.get(at), Some('!' | '^'));
    if negated {
        at += 1;
    }
    let first = at;
    let mut member = false;
    while let Some(&current) = pattern.get(at) {
        if current == ']' && at > first {
            return Some((member != negated, at + 1));
        }
        if pattern.get(at + 1) == Some(&'-')
            && let Some(&last) = pattern.get(at + 2)
            && last != ']'
        {
            member |= (current..=last).contains(&character);
            at += 3;
            continue;
        }
        member |= current == character;
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Allowed, matches};

    /// The list's header, which declares its columns: a debt's and a
    /// grant's stand undeclared before a row's why.
    const HEADER: &str = "# kind: exceptions\n# columns:\treason\twhy\n";

    /// Verifies: REQ-CI-25. Technique: partition. Oracle: specification.
    /// §10: a skip is allowed only by a row of the list, which says why -- a
    /// comment, a blank, a row, a row without why, a row without a tab, a row
    /// twice.
    #[test]
    fn a_list_is_read_with_every_row_that_says_why_and_refused_with_one_that_does_not() {
        let allowed = Allowed::read(&format!(
            "# the list\n{HEADER}\nthe tool: * is down\tanother's service\n"
        ))
        .expect("a list");
        assert_eq!(
            allowed.why("the tool: the mirror is down"),
            Some("another's service")
        );
        assert_eq!(allowed.why("the tool: the mirror is slow"), None);
        assert_eq!(
            Allowed::read(&format!(
                "{HEADER}a\t \nb\n\tno pattern\nc\twhy\nc\twhy again\n"
            ))
            .map_err(|error| error.wrong),
            Err(vec![
                "line 3 has an empty column: separate its columns by one tab each".to_owned(),
                "line 4 has no column `why`, which its list declares: write it, a tab before it"
                    .to_owned(),
                "line 5 has an empty column: separate its columns by one tab each".to_owned(),
                "line 7 is the row of line 6 again".to_owned(),
            ])
        );
        let refused = Allowed::read(&format!("{HEADER}a\n")).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            "ci/skips-allowed.tsv is no list a skip is judged by: line 3 has no column `why`, \
             which its list declares: write it, a tab before it"
        );
        // A debt's columns stand before the row's why, which is said alone.
        let owed = Allowed::read(&format!(
            "{HEADER}a *\tuntil: 2027-01-31\trow: M0.165\tanother's service\n"
        ))
        .expect("a list");
        assert_eq!(owed.why("a b"), Some("another's service"));
        assert_eq!(Allowed::read(HEADER), Ok(Allowed::default()));
        // A list whose header declares other columns than its rows'.
        assert_eq!(
            Allowed::read("# kind: exceptions\n# columns:\tpattern\twhy\na\twhy\n")
                .map_err(|error| error.wrong),
            Err(vec![
                "declares the columns `pattern why`, where its reader reads `reason why`"
                    .to_owned()
            ])
        );
    }

    /// Verifies: REQ-CI-25. Technique: partition, boundary. Oracle:
    /// specification.
    /// The list's rows are the shell's patterns, matched whole as `[[ reason ==
    /// pattern ]]` matches by bash's manual, a star at either end the
    /// boundaries.
    #[test]
    fn a_row_matches_as_the_shell_s_pattern_matches() {
        for (pattern, text, expected) in [
            ("abc", "abc", true),
            ("abc", "abcd", false),
            ("abc", "ab", false),
            ("*", "", true),
            ("*", "anything at all", true),
            ("a*", "a", true),
            ("*c", "abc", true),
            ("*c", "abd", false),
            ("a*b*c", "axxbyyc", true),
            ("a*b*c", "axxbyy", false),
            ("a*a*a", "aaaa", true),
            ("?", "x", true),
            ("?", "", false),
            ("a?c", "abc", true),
            ("[ab]c", "bc", true),
            ("[ab]c", "cc", false),
            ("[!ab]c", "cc", true),
            ("[^ab]c", "ac", false),
            ("[a-c]x", "bx", true),
            ("[a-c]x", "dx", false),
            ("[]a]", "]", true),
            ("[a-]", "-", true),
            ("[ab", "[ab", true),
            ("[ab", "a", false),
            ("\\*", "*", true),
            ("\\*", "x", false),
            ("a\\", "a\\", true),
            (
                "docs/modules/*.md was last checked against its sources on *, and is due again (\u{a7}12e)",
                "docs/modules/firewall.md was last checked against its sources on 2026-01-01, 355 days ago, and is due again (\u{a7}12e)",
                true,
            ),
        ] {
            assert_eq!(
                matches(pattern, text),
                expected,
                "{pattern:?} against {text:?}"
            );
        }
    }

    /// Verifies: REQ-CI-25. Technique: scenario. Oracle: specification.
    /// The list this repository holds is one a skip is judged by, and allows
    /// no skip for a page checked more than half a year ago (§12e), in
    /// atomos-conformance's old wording: that is a date item of the upstream
    /// watch.
    #[test]
    fn the_repository_s_list_reads_and_allows_no_skip_for_the_calendar() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../ci/skips-allowed.tsv"
        ))
        .expect("the list read");
        let allowed = Allowed::read(&text).expect("a list a skip is judged by");
        // A page checked long ago is the upstream watch's date item, no
        // stage's skip: the calendar moves no verdict.
        assert!(
            allowed
                .why(
                    "docs/modules/firewall.md was last checked against its sources on \
                     2026-01-01, 355 days ago, and is due again (\u{a7}12e)"
                )
                .is_none()
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-25. Technique: property. Oracle: invariant.
        /// A row without a wildcard allows exactly its own text.
        #[test]
        fn a_pattern_without_a_wildcard_matches_only_itself(
            text in "[a-z :.()\u{a7}0-9-]{0,40}",
            other in "[a-z :.()\u{a7}0-9-]{0,40}",
        ) {
            prop_assert!(matches(&text, &text));
            prop_assert_eq!(matches(&text, &other), text == other);
            // A star matches any text around what it stands beside.
            let starred = format!("*{text}*");
            let around = format!("{other}{text}{other}");
            prop_assert!(matches(&starred, &around));
        }
    }
}
