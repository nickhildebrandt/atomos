// SPDX-License-Identifier: Apache-2.0

//! The skips a run may make (CONTRIBUTING §10): the reader of
//! `ci/skips-allowed.tsv`.
//!
//! A row is a skip's reason, as a pattern of the shell's -- `*` any text,
//! `?` one character, `[...]` one of a set, a backslash the next character
//! as itself -- matched against the whole reason by `fnmatch(3)` with no
//! flags (the one matcher, `atomos_fnmatch`), a tab, and why the skip is
//! allowed. A list with a row that says not why, or a row twice, is no
//! list a skip is judged by: it is refused as it is read, naming the line
//! ([`Allowed::read`]), where the shell's `check_skips_allowed` once read
//! it as a check of its own after the skips it judged.
//!
//! A skip of the driver's own jobs no row allows fails its job, and so
//! does every skip of a strict run ([`judged`]); no rule's verdict moves
//! with the calendar (a page due to be checked again is a date item of
//! the upstream watch, decision 0412 point 3). The stages of
//! `ci/legacy.sh` judge their skips by the same list themselves until each
//! is ported -- a skip no row allows fails its stage, and a strict run fails every skip -- and a
//! stage run in parts fails, strict, on what any part skipped
//! ([`crate::partition`]). This reader holds the list's form, the
//! repository's own list read by its test, and is the one a ported stage
//! that skips is to judge by.

use std::fmt;

use atomos_fnmatch::Flags;

use crate::run::Outcome;

/// Where the list is, from the repository's root.
pub const LIST: &str = "ci/skips-allowed.tsv";

/// The rows of the list, each a pattern and why, in the list's order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Allowed {
    rows: Vec<(String, String)>,
}

atomos_error::error! {
    /// What is wrong with a list: each wrong row, by its line.
    #[error("{LIST} is no list a skip is judged by: {}", wrong.join("; "))]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unreadable {
        /// What is wrong, a sentence a row, each naming its line.
        pub wrong: Vec<String>,
    }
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
            .find(|(pattern, _)| atomos_fnmatch::matches(pattern, reason, Flags::NONE))
            .map(|(_, why)| why.as_str())
    }
}

/// A skip judged: allowed, with why, or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// A row allows it.
    Allowed {
        /// The skip's reason.
        reason: String,
        /// Why the row allows it.
        why: String,
    },
    /// No row allows it, or the run is strict.
    Refused {
        /// The skip's reason.
        reason: String,
        /// Whether a row allows it, the run being strict.
        strict: bool,
    },
}

impl fmt::Display for Judged {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowed { reason, why } => {
                write!(formatter, "SKIP  {reason}\n        allowed: {why}")
            }
            Self::Refused {
                reason,
                strict: true,
            } => write!(formatter, "FAIL  a check did not run: {reason} (--strict)"),
            Self::Refused { reason, .. } => write!(
                formatter,
                "FAIL  a check did not run, and no row of {LIST} allows it: {reason} (\u{a7}10)"
            ),
        }
    }
}

/// The skips `reasons` judged by `allowed`, in a run `strict` or not, and
/// the job's outcome with `findings` more failures of its own: failed where
/// it found something or a skip was refused, skipped where every skip was
/// allowed, passed where it skipped nothing.
#[must_use]
pub fn judged(
    reasons: &[String],
    allowed: &Allowed,
    strict: bool,
    findings: usize,
) -> (Vec<Judged>, Outcome) {
    let whys: Vec<(String, Option<String>)> = reasons
        .iter()
        .map(|reason| (reason.clone(), allowed.why(reason).map(str::to_owned)))
        .collect();
    weighed(&whys, strict, findings)
}

/// The skips `reasons`, each with why it is allowed where something allows
/// it -- a row of the list ([`judged`]), or the consent a table of its own
/// holds beside it (`crate::outstanding`) -- judged in a run `strict` or
/// not, and the job's outcome with `findings` more failures of its own, as
/// [`judged`] judges them.
#[must_use]
pub fn weighed(
    reasons: &[(String, Option<String>)],
    strict: bool,
    findings: usize,
) -> (Vec<Judged>, Outcome) {
    let said: Vec<Judged> = reasons
        .iter()
        .map(|(reason, allows)| match allows {
            Some(why) if !strict => Judged::Allowed {
                reason: reason.clone(),
                why: why.clone(),
            },
            allows => Judged::Refused {
                reason: reason.clone(),
                strict: allows.is_some(),
            },
        })
        .collect();
    let refused = said
        .iter()
        .filter(|judged| matches!(judged, Judged::Refused { .. }))
        .count();
    let outcome = if findings + refused > 0 {
        let mut parts = Vec::new();
        if findings > 0 {
            parts.push(format!("{findings} finding(s)"));
        }
        if refused > 0 {
            parts.push(format!("{refused} skip(s) refused"));
        }
        Outcome::Failed(parts.join(" and "))
    } else if said.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Skipped(reasons.iter().map(|(reason, _)| reason.clone()).collect())
    };
    (said, outcome)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Allowed, Judged, LIST, judged};
    use crate::run::Outcome;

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

    /// Whether the list of the one row `pattern` allows `reason`.
    fn allows(pattern: &str, reason: &str) -> bool {
        Allowed::read(&format!("{HEADER}{pattern}\twhy\n"))
            .expect("a list")
            .why(reason)
            .is_some()
    }

    /// Verifies: REQ-CI-25. Technique: partition, boundary. Oracle:
    /// specification (`fnmatch(3)` with no flags, as its manual reads).
    /// The list's rows are shell patterns, matched whole as `fnmatch(3)`
    /// matches them, a star at either end the boundaries.
    #[test]
    fn a_row_matches_as_fnmatch_matches_the_shell_s_pattern() {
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
            // A trailing `\` escapes nothing and matches nothing, where
            // bash's `[[ == ]]` took it as itself.
            ("a\\", "a\\", false),
            (
                "docs/modules/*.md was last checked against its sources on *, and is due again (\u{a7}12e)",
                "docs/modules/firewall.md was last checked against its sources on 2026-01-01, 355 days ago, and is due again (\u{a7}12e)",
                true,
            ),
        ] {
            assert_eq!(
                allows(pattern, text),
                expected,
                "{pattern:?} against {text:?}"
            );
        }
    }

    /// Verifies: REQ-CI-25. Technique: decision-table. Oracle: specification.
    /// §10: a skip no row allows fails, an allowed one is a skip, and a strict
    /// run fails every one -- a job's outcome over findings, skips and
    /// strictness.
    #[test]
    fn a_job_s_skips_are_judged_by_the_list_and_by_strictness() {
        let allowed = Allowed::read(&format!("{HEADER}allowed *\tby design\n")).expect("a list");
        let reasons = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            judged(&[], &allowed, false, 0),
            (Vec::new(), Outcome::Passed)
        );
        let (said, outcome) = judged(&reasons(&["allowed one"]), &allowed, false, 0);
        assert_eq!(outcome, Outcome::Skipped(reasons(&["allowed one"])));
        assert_eq!(
            said[0].to_string(),
            "SKIP  allowed one\n        allowed: by design"
        );
        let (said, outcome) = judged(&reasons(&["allowed one", "other"]), &allowed, false, 0);
        assert_eq!(outcome, Outcome::Failed("1 skip(s) refused".to_owned()));
        assert_eq!(
            said[1].to_string(),
            format!("FAIL  a check did not run, and no row of {LIST} allows it: other (\u{a7}10)")
        );
        let (said, outcome) = judged(&reasons(&["allowed one"]), &allowed, true, 2);
        assert_eq!(
            outcome,
            Outcome::Failed("2 finding(s) and 1 skip(s) refused".to_owned())
        );
        assert_eq!(
            said,
            [Judged::Refused {
                reason: "allowed one".to_owned(),
                strict: true
            }]
        );
        assert_eq!(
            said[0].to_string(),
            "FAIL  a check did not run: allowed one (--strict)"
        );
        assert_eq!(
            judged(&[], &allowed, false, 1).1,
            Outcome::Failed("1 finding(s)".to_owned())
        );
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
        /// A row without a wildcard allows exactly its own text (a row's
        /// pattern holds more than blanks: the list refuses an empty
        /// column).
        #[test]
        fn a_pattern_without_a_wildcard_matches_only_itself(
            text in "[a-z :.()\u{a7}0-9-]{0,39}[a-z.()\u{a7}0-9-]",
            other in "[a-z :.()\u{a7}0-9-]{0,40}",
        ) {
            prop_assert!(allows(&text, &text));
            prop_assert_eq!(allows(&text, &other), text == other);
            // A star matches any text around what it stands beside.
            let starred = format!("*{text}*");
            let around = format!("{other}{text}{other}");
            prop_assert!(allows(&starred, &around));
        }
    }
}
