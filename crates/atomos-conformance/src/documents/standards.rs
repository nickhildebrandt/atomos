// SPDX-License-Identifier: Apache-2.0

//! A standard of atomos's -- the API Standard (Q-355), the database
//! standards (§12g, decision 0230) -- is a table of rules that its checks
//! will read by their ids. Until they are built, its form is held here:
//! every rule row is an id used once, a level of BCP 14 (or `withdrawn`),
//! the rule, its source and its checks, each one of the standard's kinds;
//! every conflict row's id is used once on its page; and every rule a page
//! names is a row of the standard, so that no reference points at nothing.
//!
//! A standard of several pages is read as one: each page holds the rules of
//! its own prefix, and may name the others'; a page given without a prefix
//! holds none and only names them. A page is read line by line, outside its
//! code fences, a row's cells split at each pipe no backslash escapes.

use std::collections::{BTreeMap, BTreeSet};

use super::missing;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The levels a rule may have: BCP 14's, and `withdrawn`, in the order of
/// their bytes, as a finding names them.
const LEVELS: &[&str] = &[
    "MAY",
    "MUST",
    "MUST NOT",
    "SHOULD",
    "SHOULD NOT",
    "withdrawn",
];

/// A standard: what it is called, its kinds of check, and its pages, each
/// with the prefix of the rules it holds, or none.
#[derive(Debug, Clone, Copy)]
struct Standard {
    /// What it is called, as a finding names it.
    what: &'static str,
    /// Its kinds of check, in the order of their bytes.
    checks: &'static [&'static str],
    /// Its pages, and the prefix of each one's rules.
    pages: &'static [(&'static str, Option<&'static str>)],
}

/// The API Standard (Q-355).
const API_STANDARD: Standard = Standard {
    what: "the API standard",
    checks: &["diff", "fuzz", "lint", "review", "system"],
    pages: &[("docs/api/standard.md", Some("API"))],
};

/// The database standards (Q-581, decision 0230): the design standard's
/// `DDS-` rules and the access standard's `DAS-` rules, which name each
/// other's, and the design review, which names both.
const DATABASE_STANDARDS: Standard = Standard {
    what: "the database standards",
    checks: &["catalogue", "lint", "plan", "review", "system", "test"],
    pages: &[
        ("docs/database/design.md", Some("DDS")),
        ("docs/database/access.md", Some("DAS")),
        ("docs/database/review.md", None),
    ],
};

/// The head of a rule table, which the cases share.
macro_rules! head {
    () => {
        "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n"
    };
}

/// The id of [`API`] (decision 0279), written in CONTRIBUTING §12g beside
/// the database standards' twin.
const API_ID: &str = "C-API-1";

/// The rule of the API Standard.
pub(crate) const API: Rule = Rule {
    id: API_ID,
    statement: "every rule of the API Standard is an id used once, with a level, its text, its \
                source and its checks, and every rule it names is one of its rows",
    verifies: &[],
    // The standard's table matched to its own form.
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &["docs/api/standard.md"],
    check: |tree| check(tree, API_STANDARD, API_ID),
    breakers: Cases::of(&[
        Breaker {
            name: "the standard moved",
            files: &[],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/api/standard.md",
                line: 0,
                says: "is not there, and the API standard's check reads it",
            }]),
        },
        Breaker {
            name: "a rule of a level BCP 14 does not have",
            files: &[(
                "docs/api/standard.md",
                concat!(
                    head!(),
                    "| API-001 | MUSTN'T | A rule. | RFC 9110 | lint |\n"
                ),
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/api/standard.md",
                line: 3,
                says: "API-001's level \"MUSTN'T\" is none of",
            }]),
        },
        Breaker {
            name: "a rule whose id is not three digits",
            files: &[(
                "docs/api/standard.md",
                concat!(head!(), "| API-01 | MUST | A rule. | RFC 9110 | lint |\n"),
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/api/standard.md",
                line: 3,
                says: "\"API-01\" is not a rule id",
            }]),
        },
        Breaker {
            name: "a rule of four cells",
            files: &[(
                "docs/api/standard.md",
                concat!(head!(), "| API-001 | MUST | A rule. | lint |\n"),
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/api/standard.md",
                line: 3,
                says: "API-001 has 4 cells, not five",
            }]),
        },
        Breaker {
            name: "a rule without its source, and one of a check twice",
            files: &[(
                "docs/api/standard.md",
                concat!(
                    head!(),
                    "| API-001 | MUST | A rule. |  | lint |\n",
                    "| API-002 | MUST | A rule. | RFC 9110 | lint, lint |\n",
                ),
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/api/standard.md",
                    line: 3,
                    says: "API-001 has no source",
                },
                Expected {
                    path: "docs/api/standard.md",
                    line: 4,
                    says: "API-002's check \"lint, lint\" is not a list of",
                },
            ]),
        },
        Breaker {
            name: "a withdrawn rule that names a check, and a check of no kind",
            files: &[(
                "docs/api/standard.md",
                concat!(
                    head!(),
                    "| API-001 | withdrawn | Gone. | RFC 9110 | lint |\n",
                    "| API-002 | MAY |  | RFC 9110 | guess |\n",
                ),
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/api/standard.md",
                    line: 3,
                    says: "API-001 is withdrawn and still names a check",
                },
                Expected {
                    path: "docs/api/standard.md",
                    line: 4,
                    says: "API-002 has no rule",
                },
                Expected {
                    path: "docs/api/standard.md",
                    line: 4,
                    says: "API-002's check \"guess\" is not a list of",
                },
            ]),
        },
        Breaker {
            name: "two conflict rows of one id",
            files: &[("docs/api/standard.md", "| C-01 | One. |\n| C-01 | Two. |\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/api/standard.md",
                line: 0,
                says: "C-01 is the id of 2 rows, lines 1, 2",
            }]),
        },
        Breaker {
            name: "a rule named that is no row",
            files: &[(
                "docs/api/standard.md",
                concat!(
                    head!(),
                    "| API-001 | MUST | As API-002 says. | RFC 9110 | lint |\n"
                ),
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/api/standard.md",
                line: 0,
                says: "API-002 is named but is no rule of the standard",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a table of rules, a withdrawn one, conflicts, and names in a fence and of other ids",
        files: &[(
            "docs/api/standard.md",
            concat!(
                "See API-001 and API-002, not XAPI-9 or API-1x.\n\n",
                head!(),
                "| API-001 | MUST | A rule \\| with a pipe, as API-002 says. | RFC 9110 | lint, review |\n",
                "| API-002 | withdrawn | Moved to API-001. | -- | -- |\n",
                "| APIX-1 | not a rule of the prefix |\n",
                "| C-01 | A conflict. |\n| C-02 | Another. |\n",
                "```\n| API-003 | NOT | a | b | c |\nAPI-999\n```\n",
            ),
        )],
        links: &[],
    }]),
};

/// The id of [`DATABASE`] (decision 0279).
const DATABASE_ID: &str = "C-DATABASE-1";

/// The rule of the database standards.
pub(crate) const DATABASE: Rule = Rule {
    id: DATABASE_ID,
    statement: "every rule of the database standards is an id used once, with a level, its text, \
                its source and its checks, and every rule a page names is one of their rows",
    verifies: &[],
    // The standards' tables matched to their own form.
    class: Class::Positive,
    set: Set::Docs,
    reach: Reach::Tree,
    places: &[
        "docs/database/access.md",
        "docs/database/design.md",
        "docs/database/review.md",
    ],
    check: |tree| check(tree, DATABASE_STANDARDS, DATABASE_ID),
    breakers: Cases::of(&[
        Breaker {
            name: "the standards moved",
            files: &[],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "docs/database/design.md",
                    line: 0,
                    says: "is not there, and the database standards's check reads it",
                },
                Expected {
                    path: "docs/database/access.md",
                    line: 0,
                    says: "is not there, and the database standards's check reads it",
                },
                Expected {
                    path: "docs/database/review.md",
                    line: 0,
                    says: "is not there, and the database standards's check reads it",
                },
            ]),
        },
        Breaker {
            name: "a rule the access standard names and no page holds",
            files: &[
                (
                    "docs/database/design.md",
                    concat!(
                        head!(),
                        "| DDS-001 | MUST | A rule. | A source | review |\n"
                    ),
                ),
                (
                    "docs/database/access.md",
                    concat!(
                        head!(),
                        "| DAS-001 | MUST | A rule, beside DDS-001. | A source | test |\n",
                        "And DDS-999.\n",
                    ),
                ),
                ("docs/database/review.md", "Holds DDS-001 and DAS-001.\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/database/access.md",
                line: 0,
                says: "DDS-999 is named but is no rule of the standard",
            }]),
        },
        Breaker {
            name: "an id two rows give",
            files: &[
                (
                    "docs/database/design.md",
                    concat!(
                        head!(),
                        "| DDS-001 | MUST | A rule. | A source | review |\n"
                    ),
                ),
                (
                    "docs/database/access.md",
                    concat!(
                        head!(),
                        "| DAS-001 | MUST | A rule, beside DDS-001. | A source | test |\n",
                        "| DAS-001 | MUST | The same id again. | A source | test |\n",
                    ),
                ),
                ("docs/database/review.md", "Holds DDS-001 and DAS-001.\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/database/access.md",
                line: 0,
                says: "DAS-001 is the id of 2 rows",
            }]),
        },
        Breaker {
            name: "a rule the review names and no page holds",
            files: &[
                ("docs/database/design.md", "\n"),
                ("docs/database/access.md", "\n"),
                ("docs/database/review.md", "DDS-001\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "docs/database/review.md",
                line: 0,
                says: "DDS-001 is named but is no rule of the standard",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the standards laid out as their pages are",
        files: &[
            (
                "docs/database/design.md",
                concat!(
                    head!(),
                    "| DDS-001 | MUST | A rule. | A source | review |\n"
                ),
            ),
            (
                "docs/database/access.md",
                concat!(
                    head!(),
                    "| DAS-001 | MUST | A rule, beside DDS-001. | A source | test, plan |\n"
                ),
            ),
            ("docs/database/review.md", "Holds DDS-001 and DAS-001.\n"),
        ],
        links: &[],
    }]),
};

/// Whether `character` is of a word, as an expression's `\w` reads one.
fn is_word(character: char) -> bool {
    character.is_alphanumeric() || character == '_'
}

/// Whether `text` is `prefix`, a hyphen and at least `least` digits.
fn is_id(text: &str, prefix: &str, least: usize) -> bool {
    text.strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|digits| {
            digits.len() >= least && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Every rule id of one of `prefixes` that `text` names: a prefix, a
/// hyphen and digits, a word of its own.
fn mentions<'a>(text: &'a str, prefixes: &[&str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut from = 0;
    while from < text.len() {
        let rest = &text[from..];
        let before = text[..from].chars().next_back();
        let named = prefixes.iter().find_map(|prefix| {
            let digits = rest.strip_prefix(prefix)?.strip_prefix('-')?;
            let length = digits.bytes().take_while(u8::is_ascii_digit).count();
            let after = digits[length..].chars().next();
            (length > 0 && !before.is_some_and(is_word) && !after.is_some_and(is_word))
                .then(|| &rest[..prefix.len() + 1 + length])
        });
        if let Some(name) = named {
            found.push(name);
            from += name.len();
        } else {
            from += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    found
}

/// The cells of a table's row `line`: split at each pipe no backslash
/// escapes, the text before the first and after the last left out, each
/// trimmed.
fn cells(line: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let bytes = line.as_bytes();
    for (at, byte) in bytes.iter().enumerate() {
        if *byte == b'|' && (at == 0 || bytes[at - 1] != b'\\') {
            parts.push(&line[start..at]);
            start = at + 1;
        }
    }
    parts.push(&line[start..]);
    let inner = parts.len().saturating_sub(2);
    parts
        .into_iter()
        .skip(1)
        .take(inner)
        .map(str::trim)
        .collect()
}

/// What one row of rules says against the standard, where it is a rule of
/// `prefix`: the findings of its line, and the ids it names.
fn row<'a>(
    standard: Standard,
    prefixes: &[&str],
    cells: &[&'a str],
    prefix: &str,
) -> (Vec<String>, Vec<&'a str>) {
    let rule = cells[0];
    if !is_id(rule, prefix, 3) {
        return (
            vec![format!(
                "\"{rule}\" is not a rule id, {prefix}- and three digits or more"
            )],
            Vec::new(),
        );
    }
    let [_, level, text, source, check] = cells else {
        return (
            vec![format!(
                "{rule} has {} cells, not five: id, level, rule, source, check",
                cells.len()
            )],
            Vec::new(),
        );
    };
    let named = mentions(text, prefixes)
        .into_iter()
        .chain(mentions(source, prefixes))
        .filter(|name| *name != rule)
        .collect();
    let mut said = Vec::new();
    if !LEVELS.contains(level) {
        said.push(format!(
            "{rule}'s level \"{level}\" is none of {}",
            LEVELS.join(", ")
        ));
    }
    if text.is_empty() || source.is_empty() {
        let missing = if text.is_empty() { "rule" } else { "source" };
        said.push(format!("{rule} has no {missing}"));
    }
    let kinds: Vec<&str> = check.split(',').map(str::trim).collect();
    let distinct: BTreeSet<&str> = kinds.iter().copied().collect();
    if *level == "withdrawn" {
        if *check != "--" {
            said.push(format!(
                "{rule} is withdrawn and still names a check, \"{check}\""
            ));
        }
    } else if kinds.iter().any(|kind| !standard.checks.contains(kind))
        || distinct.len() != kinds.len()
    {
        said.push(format!(
            "{rule}'s check \"{check}\" is not a list of {}, each once",
            standard.checks.join(", ")
        ));
    }
    (said, named)
}

/// What the pages of a standard say, read so far: each rule's rows, by page
/// and line; each id named, by the pages that name it; and what is wrong,
/// by page and line.
#[derive(Debug, Clone, Default)]
struct Reading<'a> {
    /// Each rule's rows.
    rules: BTreeMap<String, Vec<(&'a str, usize)>>,
    /// Each id named, and the pages that name it.
    named: BTreeMap<String, BTreeSet<&'a str>>,
    /// What is wrong: the page, the line -- nought for the page as a whole
    /// -- and what.
    said: Vec<(&'a str, usize, String)>,
}

impl<'a> Reading<'a> {
    /// The page `page` of `standard`, holding the rules of `prefix`, read
    /// from `text`.
    fn page(&mut self, standard: Standard, page: &'a str, prefix: Option<&str>, text: &str) {
        let prefixes: Vec<&str> = standard
            .pages
            .iter()
            .filter_map(|(_, prefix)| *prefix)
            .collect();
        let mut conflicts: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut fenced = false;
        for (number, line) in (1..).zip(text.lines()) {
            if line.trim_start().starts_with("```") {
                fenced = !fenced;
                continue;
            }
            if fenced {
                continue;
            }
            let cells = cells(line);
            if cells.first().is_some_and(|first| is_id(first, "C", 2)) {
                conflicts.entry(cells[0]).or_default().push(number);
            }
            let Some(prefix) = prefix.filter(|prefix| {
                cells
                    .first()
                    .and_then(|first| first.strip_prefix(prefix))
                    .is_some_and(|rest| rest.starts_with('-'))
            }) else {
                for name in mentions(line, &prefixes) {
                    self.named.entry(name.to_owned()).or_default().insert(page);
                }
                continue;
            };
            let (said, mentioned) = row(standard, &prefixes, &cells, prefix);
            if is_id(cells[0], prefix, 3) {
                self.rules
                    .entry(cells[0].to_owned())
                    .or_default()
                    .push((page, number));
            }
            for name in mentioned {
                self.named.entry(name.to_owned()).or_default().insert(page);
            }
            self.said
                .extend(said.into_iter().map(|message| (page, number, message)));
        }
        for (id, lines) in conflicts.iter().filter(|(_, lines)| lines.len() > 1) {
            let listed: Vec<String> = lines.iter().map(ToString::to_string).collect();
            self.said.push((
                page,
                0,
                format!(
                    "{id} is the id of {} rows, lines {}",
                    lines.len(),
                    listed.join(", ")
                ),
            ));
        }
    }

    /// What is wrong across the pages: an id two rows give, and an id named
    /// that no row gives.
    fn across(&mut self) {
        for (id, rows) in self.rules.iter().filter(|(_, rows)| rows.len() > 1) {
            let listed: Vec<String> = rows
                .iter()
                .map(|(page, line)| format!("{page}:{line}"))
                .collect();
            self.said.push((
                rows[0].0,
                0,
                format!(
                    "{id} is the id of {} rows: {}",
                    rows.len(),
                    listed.join(", ")
                ),
            ));
        }
        for (id, pages) in self
            .named
            .iter()
            .filter(|(id, _)| !self.rules.contains_key(*id))
        {
            for page in pages {
                self.said.push((
                    page,
                    0,
                    format!("{id} is named but is no rule of the standard"),
                ));
            }
        }
    }
}

/// Every place the pages of `standard` break its form, for the rule whose
/// id is `rule`.
fn check(tree: &Tree, standard: Standard, rule: &'static str) -> Vec<Finding> {
    let reader = format!("{}'s check", standard.what);
    let absent: Vec<Finding> = standard
        .pages
        .iter()
        .filter(|(page, _)| tree.file(page).is_none())
        .map(|(page, _)| missing(page, &reader, rule))
        .collect();
    if !absent.is_empty() {
        return absent;
    }
    let mut reading = Reading::default();
    for (page, prefix) in standard.pages {
        match std::str::from_utf8(tree.file(page).unwrap_or_default()) {
            Ok(text) => reading.page(standard, page, *prefix, text),
            Err(_) => reading.said.push((
                page,
                0,
                format!("is not UTF-8, so {} could not be read", standard.what),
            )),
        }
    }
    reading.across();
    reading
        .said
        .into_iter()
        .map(|(page, line, message)| Finding {
            path: page.to_owned(),
            line,
            column: 0,
            rule,
            message,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{API, DATABASE, cells, mentions};
    use crate::{Finding, Tree};

    /// Each breaker's findings of `rule`, as `path:line message`.
    fn found(rule: &crate::Rule) -> Vec<Vec<String>> {
        rule.breakers
            .all()
            .iter()
            .map(|case| {
                (rule.check)(&case.tree())
                    .iter()
                    .map(|finding: &Finding| {
                        format!("{}:{} {}", finding.path, finding.line, finding.message)
                    })
                    .collect()
            })
            .collect()
    }

    #[test]
    fn every_breaker_of_the_api_standard_is_found_for_what_it_breaks() {
        // One breaker per kind of finding; the oracle is the legacy
        // check's wording.
        let page = "docs/api/standard.md";
        assert_eq!(
            found(&API),
            [
                vec![format!(
                    "{page}:0 is not there, and the API standard's check reads it: a check with \
                     nothing to read holds nothing"
                )],
                vec![format!(
                    "{page}:3 API-001's level \"MUSTN'T\" is none of MAY, MUST, MUST NOT, SHOULD, \
                     SHOULD NOT, withdrawn"
                )],
                vec![format!(
                    "{page}:3 \"API-01\" is not a rule id, API- and three digits or more"
                )],
                vec![format!(
                    "{page}:3 API-001 has 4 cells, not five: id, level, rule, source, check"
                )],
                vec![
                    format!("{page}:3 API-001 has no source"),
                    format!(
                        "{page}:4 API-002's check \"lint, lint\" is not a list of diff, fuzz, lint, \
                         review, system, each once"
                    ),
                ],
                vec![
                    format!("{page}:3 API-001 is withdrawn and still names a check, \"lint\""),
                    format!("{page}:4 API-002 has no rule"),
                    format!(
                        "{page}:4 API-002's check \"guess\" is not a list of diff, fuzz, lint, review, \
                         system, each once"
                    ),
                ],
                vec![format!("{page}:0 C-01 is the id of 2 rows, lines 1, 2")],
                vec![format!(
                    "{page}:0 API-002 is named but is no rule of the standard"
                )],
            ]
        );
    }

    #[test]
    fn every_breaker_of_the_database_standards_is_found_for_what_it_breaks() {
        let reads = "is not there, and the database standards's check reads it: a check with \
                     nothing to read holds nothing";
        assert_eq!(
            found(&DATABASE),
            [
                vec![
                    format!("docs/database/design.md:0 {reads}"),
                    format!("docs/database/access.md:0 {reads}"),
                    format!("docs/database/review.md:0 {reads}"),
                ],
                vec![
                    "docs/database/access.md:0 DDS-999 is named but is no rule of the standard"
                        .to_owned()
                ],
                vec![
                    "docs/database/access.md:0 DAS-001 is the id of 2 rows: \
                     docs/database/access.md:3, docs/database/access.md:4"
                        .to_owned()
                ],
                vec![
                    "docs/database/review.md:0 DDS-001 is named but is no rule of the standard"
                        .to_owned()
                ],
            ]
        );
    }

    #[test]
    fn a_page_that_is_not_utf_8_is_a_finding_and_the_others_are_read() {
        let mut tree = Tree::new();
        tree.insert(
            "docs/database/design.md",
            b"| DDS-001 | caf\xe9 |\n".to_vec(),
        );
        tree.insert("docs/database/access.md", "| DAS-01 | x |\n");
        tree.insert("docs/database/review.md", "\n");
        let said: Vec<String> = (DATABASE.check)(&tree)
            .iter()
            .map(|finding| format!("{}:{} {}", finding.path, finding.line, finding.message))
            .collect();
        assert_eq!(
            said,
            [
                "docs/database/design.md:0 is not UTF-8, so the database standards could not be read",
                "docs/database/access.md:1 \"DAS-01\" is not a rule id, DAS- and three digits or more",
            ]
        );
    }

    #[test]
    fn a_row_is_split_at_its_unescaped_pipes() {
        // Partition: a row, an escaped pipe, a line with one pipe, none.
        assert_eq!(cells("| a | b \\| c |"), ["a", "b \\| c"]);
        assert_eq!(cells("| a | b"), ["a"]);
        assert_eq!(cells("| a"), Vec::<&str>::new());
        assert_eq!(cells("|"), Vec::<&str>::new());
        assert_eq!(cells("no table"), Vec::<&str>::new());
        assert_eq!(cells("\\|a|"), Vec::<&str>::new());
    }

    #[test]
    fn an_id_is_named_where_it_is_a_word_of_its_own() {
        // Boundaries of a word: before, after, and the digits' run.
        assert_eq!(
            mentions(
                "API-1, (API-22) xAPI-3 API-4x API- API-5_ \u{e9}API-6 API-7\u{e9} API-8",
                &["API", "DAS"]
            ),
            ["API-1", "API-22", "API-8"]
        );
        assert_eq!(
            mentions("DAS-001 and DDS-002", &["DAS", "DDS"]),
            ["DAS-001", "DDS-002"]
        );
    }
}
