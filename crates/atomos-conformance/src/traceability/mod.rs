// SPDX-License-Identifier: Apache-2.0

//! The traceability check (roadmap M0.131; decision 0259 §2 and §7a.4,
//! decision 0279 §1, §2 and §5; CONTRIBUTING §7a rules 4 and 6): every
//! test traced to what it verifies, and every requirement in force
//! verified by the techniques its row demands -- on the one reader of the
//! trace ([`crate::trace`]) and the registry's books
//! ([`crate::registry::Books`]), never a reader of its own. The ids are
//! the registry's: C-TRACE-1 and C-TRACE-3 are the rules of §7a the checks
//! hold, C-TRACE-12 the lists' rule beside them.
//!
//! - [`TESTS`], C-TRACE-1: every test of the suite ([`suite`]) says in its
//!   documentation, in the one trace form, what it verifies -- each id a
//!   requirement in force or a rule of the registry's books, each
//!   technique by a name of rule 6's table (CONTRIBUTING's, as the book's
//!   [`crate::specification::Vocabulary`] reads it) -- or is a row of
//!   `ci/untraced-tests.tsv`, the tests that owe their trace. The list
//!   names exactly those: a row whose test carries its trace now, or whose
//!   test is gone, is taken off.
//! - [`REQUIREMENTS`], C-TRACE-3: every requirement in force whose code
//!   meets it -- `in force; not met until <row>` is carried, not untested
//!   -- is verified, for each technique its `test:` clauses demand, by a
//!   test that names it in its `Verifies:` line and the technique in its
//!   `Technique:` list; or the pair is a row of
//!   `ci/unverified-requirements.tsv`, which names exactly the pairs owed.
//!
//! - [`LISTS`], C-TRACE-12, over a change: each list names no subject its
//!   base's list does not -- no test, no pair -- so that it only shrinks:
//!   a test the change adds, moves or renames carries its trace, and a
//!   requirement it adds is verified. C-LISTS-2 lets a debt's subject be
//!   renamed when its every other column is kept; these lists' rows share
//!   their columns by the thousand, so a rename here would let a new test
//!   take a traced one's place.
//!
//! Both lists are debts in decision 0279 §5's grammar: each row its last
//! day and the roadmap row whose work ends it, which C-LISTS-1 holds, and
//! no debt widened against the base, which C-LISTS-2 holds. The rules are
//! class T, a property over the inventory of the tests; each reads the
//! whole tree, since a row of its list rests on every file.

mod cases;
mod harness;
mod suite;

use std::collections::{BTreeMap, BTreeSet};

use self::suite::Test;
use crate::registry::{Books, Defined};
use crate::specification::{CONTRIBUTING, Vocabulary};
use crate::{Cases, Change, ChangeRule, Class, Compared, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of the rule over the tests.
const TESTS_ID: &str = "C-TRACE-1";

/// The id of the rule over the requirements.
const REQUIREMENTS_ID: &str = "C-TRACE-3";

/// The id of the rule over the lists' change.
const LISTS_ID: &str = "C-TRACE-12";

/// The tests that owe their trace.
pub(crate) const UNTRACED: &str = "ci/untraced-tests.tsv";

/// The requirements' techniques no test uses yet.
pub(crate) const UNVERIFIED: &str = "ci/unverified-requirements.tsv";

/// The rule over the tests.
pub(crate) const TESTS: Rule = Rule {
    id: TESTS_ID,
    statement: "every test -- a libtest test, a harness's test, a fuzz target -- names what it \
                verifies in a paragraph of its own, `Verifies: <id>`, read whole, each id a \
                requirement in force or a rule of the registry's books and each technique a name \
                of rule 6's table; or it is a row of ci/untraced-tests.tsv, which names exactly \
                the tests that owe their trace",
    verifies: &["REQ-CI-473", "REQ-CI-477"],
    class: Class::TestRegistry,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[
        suite::CRATES,
        suite::FUZZ_TARGETS,
        crate::specification::DIRECTORY,
        "docs/schema/rules.md",
        CONTRIBUTING,
        UNTRACED,
    ],
    // The suite's tests are read from tokens alone, flat.
    reads: Reads::Tokens,
    check: tests_traced,
    breakers: Cases::of(cases::TESTS_BREAKERS),
    passers: Cases::of(cases::TESTS_PASSERS),
};

/// The rule over the requirements.
pub(crate) const REQUIREMENTS: Rule = Rule {
    id: REQUIREMENTS_ID,
    statement: "every requirement in force that its code meets is verified, for each technique \
                its row demands, by a test whose trace names it and the technique; or the pair \
                is a row of ci/unverified-requirements.tsv, which names exactly the pairs owed",
    verifies: &["REQ-CI-474", "REQ-CI-475"],
    class: Class::TestRegistry,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[
        suite::CRATES,
        suite::FUZZ_TARGETS,
        crate::specification::DIRECTORY,
        UNVERIFIED,
    ],
    // The suite's tests are read from tokens alone, flat.
    reads: Reads::Tokens,
    check: requirements_verified,
    breakers: Cases::of(cases::REQUIREMENTS_BREAKERS),
    passers: Cases::of(cases::REQUIREMENTS_PASSERS),
};

/// The rule over the lists' change against their base.
pub(crate) const LISTS: ChangeRule = ChangeRule {
    id: LISTS_ID,
    statement: "ci/untraced-tests.tsv and ci/unverified-requirements.tsv each name no test and no \
                pair their base's list does not: a subject is never renamed, so each list only \
                shrinks, entered once where the base has none",
    verifies: &["REQ-CI-477"],
    class: Class::TestRegistry,
    places: &[UNTRACED, UNVERIFIED],
    // Compared from the first tree that declares a list of `ci/`, and read
    // as C-LISTS-2 reads them: a step that enters the two lists is judged
    // as one that enters their rows, never as one without a verdict, and a
    // list whose declaration a step broke is compared as the base holds it,
    // so that the step that mends it adds no row.
    compared: Some(Compared {
        subject: "ci/",
        places: &["ci/"],
        present: crate::lists::declares,
        reads: crate::lists::reads,
        introduced: crate::lists::INTRODUCED,
        grown: lists_shrink,
    }),
    held: None,
    breakers: Cases::of(cases::LISTS_BREAKERS),
    passers: Cases::of(cases::LISTS_PASSERS),
};

/// A finding of `rule` at `line` of `path`, column `column`.
fn finding(
    rule: &'static str,
    path: &str,
    (line, column): (usize, usize),
    message: String,
) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column,
        rule,
        message,
    }
}

/// The rows of the list at `path` in `tree` by their subject, its first two
/// columns, each with its lines, in order: as C-LISTS-1 reads them, so that
/// a row out of the list's declaration is its finding, never one here.
fn rows(tree: &Tree, path: &str) -> BTreeMap<(String, String), Vec<usize>> {
    let mut rows: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    let Some(bytes) = tree.file(path) else {
        return rows;
    };
    for row in crate::lists::listed(&String::from_utf8_lossy(bytes)) {
        if let [first, second] = row.named.as_slice() {
            rows.entry((first.clone(), second.clone()))
                .or_default()
                .push(row.line);
        }
    }
    rows
}

/// The first line of `subject` among `rows`, taken out of them.
fn take(
    rows: &mut BTreeMap<(String, String), Vec<usize>>,
    subject: &(String, String),
) -> Option<usize> {
    let lines = rows.get_mut(subject)?;
    (!lines.is_empty()).then(|| lines.remove(0))
}

/// What is wrong with the trace of `test` against `books` and rule 6's
/// `techniques`, a sentence each; none where it is traced.
fn untraced(test: &Test, books: &Books, techniques: &BTreeSet<String>) -> Vec<String> {
    let Some(said) = &test.said else {
        return vec![
            "runs a closure, or a function its target's files do not define once by its path, \
             which carries no documentation for its trace: register a function of the target by \
             its path, its documentation naming what it verifies"
                .to_owned(),
        ];
    };
    if said.ids.is_empty() {
        return vec![
            "carries no `Verifies:` line: name what it verifies in a paragraph of its own in its \
             documentation, `Verifies: <id>. Technique: <technique>. Oracle: <oracle>.` \
             (CONTRIBUTING §7a rule 4)"
                .to_owned(),
        ];
    }
    let mut wrong = Vec::new();
    if said.joined {
        wrong.push(
            "has its `Verifies:` line joined to the paragraph before it, which rustdoc reads it \
             into: write a blank documentation line before it"
                .to_owned(),
        );
    }
    if !said.whole {
        wrong.push(
            "has a `Verifies:` list that does not end on its line, or documentation a macro \
             writes, so that an id may go unread: write every id on the line, a full stop after \
             the last"
                .to_owned(),
        );
    }
    for id in &said.ids {
        match books.defines(id) {
            Some(Defined::InForce | Defined::Rule) => {}
            Some(Defined::Superseded) => wrong.push(format!(
                "verifies {id}, which is superseded: trace it to what superseded it"
            )),
            None => wrong.push(format!(
                "verifies {id}, which no book of the registry defines: name a requirement of \
                 docs/specification/ or a rule's id"
            )),
        }
    }
    for verification in &said.verifications {
        for technique in &verification.techniques {
            if !techniques.contains(technique) {
                wrong.push(format!(
                    "names {technique} as a technique, which is no name of rule 6's table \
                     (CONTRIBUTING §7a): write the technique by its name, as `partition` or \
                     `state-transition`"
                ));
            }
        }
    }
    wrong
}

/// Every test of `tree` that says not whole what it verifies and is no row
/// of [`UNTRACED`], and every row of it whose test is traced or gone.
fn tests_traced(tree: &Tree) -> Vec<Finding> {
    let (tests, mut findings) = suite::of(tree, TESTS_ID);
    let books = Books::of(tree);
    let vocabulary = crate::specification::text(tree, CONTRIBUTING)
        .map_or_else(Vocabulary::default, |text| Vocabulary::read(&text));
    let mut owed = rows(tree, UNTRACED);
    for test in &tests {
        let wrong = untraced(test, &books, &vocabulary.techniques);
        match take(&mut owed, &(test.path.clone(), test.name.clone())) {
            Some(line) if wrong.is_empty() => findings.push(finding(
                TESTS_ID,
                UNTRACED,
                (line, 0),
                format!(
                    "names the test {} of {}, which says what it verifies now: take the row off",
                    test.name, test.path
                ),
            )),
            Some(_) => {}
            None => findings.extend(wrong.into_iter().map(|why| {
                finding(
                    TESTS_ID,
                    &test.path,
                    test.place,
                    format!("the test {} {why}", test.name),
                )
            })),
        }
    }
    for ((path, name), lines) in owed {
        for line in lines {
            findings.push(finding(
                TESTS_ID,
                UNTRACED,
                (line, 0),
                format!("names the test {name} of {path}, which the tree does not hold: take the row off"),
            ));
        }
    }
    findings
}

/// Every technique a requirement in force and met demands that no test of
/// it names and that is no row of [`UNVERIFIED`], and every row of it that
/// is not owed.
fn requirements_verified(tree: &Tree) -> Vec<Finding> {
    let (tests, mut findings) = suite::of(tree, REQUIREMENTS_ID);
    let mut used: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for said in tests.iter().filter_map(|test| test.said.as_ref()) {
        for verification in &said.verifications {
            for id in &verification.ids {
                used.entry(id)
                    .or_default()
                    .extend(verification.techniques.iter().map(String::as_str));
            }
        }
    }
    let mut owed = rows(tree, UNVERIFIED);
    for requirement in crate::specification::requirements(tree)
        .iter()
        .filter(|requirement| requirement.in_force && requirement.carrier.is_none())
    {
        let id = requirement.id.as_str();
        let demanded: BTreeSet<&str> = requirement.techniques.iter().map(String::as_str).collect();
        for technique in demanded {
            let wanted = !used.get(id).is_some_and(|used| used.contains(technique));
            match take(&mut owed, &(id.to_owned(), technique.to_owned())) {
                Some(line) if !wanted => findings.push(finding(
                    REQUIREMENTS_ID,
                    UNVERIFIED,
                    (line, 0),
                    format!(
                        "names {id} and {technique}, which a test of it names now: take the row off"
                    ),
                )),
                None if wanted => findings.push(finding(
                    REQUIREMENTS_ID,
                    &requirement.path,
                    (requirement.line, 0),
                    if used.contains_key(id) {
                        format!(
                            "{id} demands the technique {technique}, which no test that \
                             verifies it names in its `Technique:` list: write the test, or name \
                             the technique where a test uses it"
                        )
                    } else {
                        format!(
                            "{id} is verified by no test, and its row demands the technique \
                             {technique}: write the test, its `Verifies:` line naming {id}"
                        )
                    },
                )),
                _ => {}
            }
        }
    }
    for ((id, technique), lines) in owed {
        for line in lines {
            findings.push(finding(
                REQUIREMENTS_ID,
                UNVERIFIED,
                (line, 0),
                format!(
                    "names {id} and {technique}, which no requirement in force and met demands: \
                     take the row off"
                ),
            ));
        }
    }
    findings
}

/// Every row of the two lists in `change` whose subject the base's list
/// does not name, a list the base lacks entered once.
fn lists_shrink(change: &Change<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in [UNTRACED, UNVERIFIED] {
        if !change.before.holds(path) {
            continue;
        }
        let mut before = rows(change.before, path);
        for (subject, lines) in rows(change.tree, path) {
            for line in lines {
                if take(&mut before, &subject).is_none() {
                    let (first, second) = &subject;
                    findings.push(finding(
                        LISTS_ID,
                        path,
                        (line, 0),
                        if path == UNTRACED {
                            format!(
                                "names the test {second} of {first}, which the base's list does \
                                 not: a test enters no list of debts -- trace it"
                            )
                        } else {
                            format!(
                                "names {first} and {second}, which the base's list does not: a \
                                 pair enters no list of debts -- write the test of the technique"
                            )
                        },
                    ));
                }
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write;

    use proptest::prelude::*;

    use super::{LISTS, REQUIREMENTS, TESTS, UNTRACED, UNVERIFIED};
    use crate::{Day, History, Step, Tree, check_history};

    /// Rule 6's techniques the generated rows and traces draw from.
    const TECHNIQUES: [&str; 3] = ["partition", "boundary", "property"];

    /// CONTRIBUTING's table of rule 6, holding the techniques drawn from.
    const VOCABULARY: &str = "| Technique | 29119-4 | Its coverage items |\n| --- | --- | --- |\n\
                              | `partition` | 5.2.1 | x |\n| `boundary` | 5.2.3 | x |\n\
                              | `property` | 5.2.10 | x |\n";

    /// A requirement's status, as its row's Status cell writes it.
    const STATUSES: [&str; 3] = [
        "in force",
        "superseded by Q-1",
        "in force; not met until M8.30",
    ];

    /// The techniques of `mask`'s bits, in [`TECHNIQUES`]' order.
    fn techniques(mask: u8) -> Vec<&'static str> {
        TECHNIQUES
            .iter()
            .enumerate()
            .filter(|(bit, _)| mask & (1 << bit) != 0)
            .map(|(_, technique)| *technique)
            .collect()
    }

    /// A page of one requirement of `status` whose row demands `partition`.
    fn page(status: &str) -> String {
        format!(
            "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n\
             | REQ-CI-1 | x | y | {status} | functional.correctness | major | test: partition |\n"
        )
    }

    /// The tree of `page`, the test file `source` and the two lists, each
    /// with `untraced` and `unverified` as its rows.
    fn tree(page: &str, source: &str, untraced: &str, unverified: &str) -> Tree {
        let mut tree = Tree::new();
        tree.insert("docs/specification/ci.md", page);
        tree.insert("CONTRIBUTING.md", VOCABULARY);
        tree.insert("crates/atomos-a/src/lib.rs", source);
        tree.insert(
            UNTRACED,
            format!("# kind: exceptions\n# columns:\tpath\ttest\twhy\n{untraced}"),
        );
        tree.insert(
            UNVERIFIED,
            format!("# kind: exceptions\n# columns:\trequirement\ttechnique\twhy\n{unverified}"),
        );
        tree
    }

    /// The row of the test `name` of the generated file.
    fn untraced_row(name: &str) -> String {
        format!("crates/atomos-a/src/lib.rs\t{name}\tuntil: 2027-01-31\trow: M0.8\twhy\n")
    }

    /// Where each finding of `rule` over `tree` lies: its file and line.
    fn places(rule: &crate::Rule, tree: &Tree) -> Vec<(String, usize)> {
        (rule.check)(tree)
            .into_iter()
            .map(|finding| (finding.path, finding.line))
            .collect()
    }

    /// Verifies: REQ-CI-473, REQ-CI-477. Technique: decision-table -- the
    /// trace's every state (none, an id in force, one superseded, one no
    /// book defines, a line joined to the summary, a list that runs on, a
    /// technique by rule 6's name and one by none) against the test listed
    /// or not. Oracle: specification (CONTRIBUTING
    /// §7a rule 4: a test owes its trace unless it names, whole, ids in
    /// force; the list names exactly the tests that owe it).
    #[test]
    fn each_state_of_a_trace_and_its_row_meets_its_verdict() {
        let traces = [
            ("", true),
            ("/// Verifies: REQ-CI-1.\n", false),
            ("/// Verifies: REQ-CI-1.\n", true),
            ("/// Verifies: REQ-CI-9.\n", true),
            ("/// A test.\n/// Verifies: REQ-CI-1.\n", true),
            ("/// Verifies: REQ-CI-1,\n/// more\n", true),
            ("/// Verifies: REQ-CI-1. Technique: boundary.\n", false),
            (
                "/// Verifies: REQ-CI-1. Technique: equivalence partitioning.\n",
                true,
            ),
        ];
        for (at, (doc, owes)) in traces.iter().enumerate() {
            // The third is superseded on its page.
            let status = if at == 2 {
                "superseded by Q-1"
            } else {
                "in force"
            };
            let source = format!("{doc}#[test]\nfn the_test_is_judged() {{}}\n");
            let line = doc.lines().count() + 2;
            for listed in [false, true] {
                let row = if listed {
                    untraced_row("the_test_is_judged")
                } else {
                    String::new()
                };
                let found = places(&TESTS, &tree(&page(status), &source, &row, ""));
                let expected: Vec<(String, usize)> = match (owes, listed) {
                    (true, false) => vec![("crates/atomos-a/src/lib.rs".to_owned(), line)],
                    (false, true) => vec![(UNTRACED.to_owned(), 3)],
                    _ => Vec::new(),
                };
                assert_eq!(found, expected, "trace {at}, listed {listed}");
            }
        }
    }

    /// Verifies: REQ-CI-474, REQ-CI-475. Technique: decision-table -- the
    /// requirement's status (in force, not met, superseded) against its
    /// tests (none, one without the technique, one with it) and its pair
    /// listed or not. Oracle: specification (CONTRIBUTING §7a rules 4 and
    /// 6: a requirement in force and met owes each technique no test of it
    /// names; the list names exactly the pairs owed).
    #[test]
    fn each_state_of_a_requirement_and_its_row_meets_its_verdict() {
        let tests = [
            ("", false),
            (
                "/// Verifies: REQ-CI-1. Technique: boundary.\n#[test]\nfn one_test() {}\n",
                false,
            ),
            (
                "/// Verifies: REQ-CI-1. Technique: partition.\n#[test]\nfn one_test() {}\n",
                true,
            ),
        ];
        let statuses = [
            ("in force", true),
            ("in force; not met until M8.30", false),
            ("superseded by Q-1", false),
        ];
        for (status, demanded) in statuses {
            for (source, used) in tests {
                for listed in [false, true] {
                    let row = if listed {
                        "REQ-CI-1\tpartition\tuntil: 2027-01-31\trow: M0.8\twhy\n"
                    } else {
                        ""
                    };
                    let found = places(&REQUIREMENTS, &tree(&page(status), source, "", row));
                    let owed = demanded && !used;
                    let expected: Vec<(String, usize)> = match (owed, listed) {
                        (true, false) => vec![("docs/specification/ci.md".to_owned(), 3)],
                        (false, true) => vec![(UNVERIFIED.to_owned(), 3)],
                        _ => Vec::new(),
                    };
                    assert_eq!(found, expected, "{status}, {source:?}, listed {listed}");
                }
            }
        }
    }

    /// Verifies: REQ-CI-473, REQ-CI-474, REQ-CI-475, REQ-CI-477. Technique:
    /// fault-injection -- a file the lexer refuses, a list whose
    /// declaration does not read, and no specification at all. Oracle:
    /// specification (decision 0279 §2: a check fails closed; what it
    /// cannot read never passes).
    #[test]
    fn what_cannot_be_read_passes_nothing() {
        let traced = "/// Verifies: REQ-CI-1. Technique: partition.\n#[test]\nfn one_test() {}\n";
        let mut refused = tree(&page("in force"), traced, "", "");
        refused.insert("crates/atomos-a/src/broken.rs", "fn f() { \"open }");
        assert_eq!(
            places(&TESTS, &refused),
            [("crates/atomos-a/src/broken.rs".to_owned(), 0)]
        );
        assert_eq!(
            places(&REQUIREMENTS, &refused),
            [("crates/atomos-a/src/broken.rs".to_owned(), 0)]
        );
        // A list that declares nothing excepts nothing.
        let mut undeclared = tree(&page("in force"), "#[test]\nfn one_test() {}\n", "", "");
        undeclared.insert(UNTRACED, untraced_row("one_test"));
        undeclared.insert(
            UNVERIFIED,
            "REQ-CI-1\tpartition\tuntil: 2027-01-31\trow: M0.8\twhy\n",
        );
        assert_eq!(
            places(&TESTS, &undeclared),
            [("crates/atomos-a/src/lib.rs".to_owned(), 2)]
        );
        assert_eq!(
            places(&REQUIREMENTS, &undeclared),
            [("docs/specification/ci.md".to_owned(), 3)]
        );
        // Without the specification no id is defined, and without
        // CONTRIBUTING no technique is named.
        let mut unspecified = Tree::new();
        unspecified.insert("crates/atomos-a/src/lib.rs", traced);
        assert_eq!(
            places(&TESTS, &unspecified),
            [
                ("crates/atomos-a/src/lib.rs".to_owned(), 3),
                ("crates/atomos-a/src/lib.rs".to_owned(), 3)
            ]
        );
    }

    /// Verifies: REQ-CI-477. Technique: boundary -- the list at exactly the
    /// tests that owe their trace, one row fewer and one row more. Oracle:
    /// specification (CONTRIBUTING §7a rule 4: the list names exactly the
    /// tests that owe their trace).
    #[test]
    fn the_list_holds_exactly_the_tests_that_owe_their_trace() {
        let source =
            "#[test]\nfn first_untraced_test() {}\n\n#[test]\nfn second_untraced_test() {}\n";
        let both = untraced_row("first_untraced_test") + &untraced_row("second_untraced_test");
        let judged = |rows: &str| places(&TESTS, &tree(&page("in force"), source, rows, ""));
        assert_eq!(judged(&both), Vec::new());
        assert_eq!(
            judged(&untraced_row("first_untraced_test")),
            [("crates/atomos-a/src/lib.rs".to_owned(), 5)]
        );
        assert_eq!(
            judged(&(both + &untraced_row("third_untraced_test"))),
            [(UNTRACED.to_owned(), 5)]
        );
    }

    /// Verifies: REQ-CI-477. Technique: boundary -- the change's list at
    /// exactly its base's rows, one row fewer, one row more, and one row's
    /// test renamed with its every other column kept. Oracle: specification
    /// (REQ-CI-477: the list holds no test it did not hold at the merge
    /// base).
    #[test]
    fn the_list_never_holds_a_test_its_base_did_not() {
        let list = |rows: &[&str]| {
            let mut text = "# kind: exceptions\n# columns:\tpath\ttest\twhy\n".to_owned();
            for name in rows {
                text.push_str(&untraced_row(name));
            }
            text
        };
        let base = ["first_test", "second_test"];
        let judged = |rows: &[&str]| {
            let mut before = Tree::new();
            before.insert(UNTRACED, list(&base));
            let mut after = Tree::new();
            after.insert(UNTRACED, list(rows));
            let base = Step {
                name: "the base".to_owned(),
                tree: before,
            };
            let history = History {
                start: Some(base.clone()),
                base,
                based: BTreeSet::new(),
                steps: vec![Step {
                    name: "the change".to_owned(),
                    tree: after,
                }],
                today: Day::written("2026-12-26").expect("a day of the calendar"),
            };
            check_history(&[LISTS], &history)
                .findings
                .into_iter()
                .map(|finding| (finding.path, finding.line))
                .collect::<Vec<_>>()
        };
        assert_eq!(judged(&base), Vec::new());
        assert_eq!(judged(&["second_test"]), Vec::new());
        assert_eq!(
            judged(&["first_test", "second_test", "third_test"]),
            [(UNTRACED.to_owned(), 5)]
        );
        assert_eq!(
            judged(&["renamed_test", "second_test"]),
            [(UNTRACED.to_owned(), 3)]
        );
    }

    /// A list broken by one commit and mended by the next is compared as
    /// its base holds it: mended with the base's rows it adds none, mended
    /// wider it adds the one row (REQ-CI-477: the list holds no test it did
    /// not hold at the merge base).
    ///
    /// Verifies: REQ-CI-477. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_list_broken_and_mended_holds_only_what_its_base_held() {
        let rows = untraced_row("first_test") + &untraced_row("second_test");
        let declared =
            |rows: &str| format!("# kind: exceptions\n# columns:\tpath\ttest\twhy\n{rows}");
        let tree = |list: &str| {
            let mut tree = Tree::new();
            tree.insert(UNTRACED, list);
            tree.insert(
                "ci/fuzz-regressions.tsv",
                "# kind: data\n# columns:\ttarget\twhy\n",
            );
            tree
        };
        let judged = |mended: &str| {
            let base = Step {
                name: "the base".to_owned(),
                tree: tree(&declared(&rows)),
            };
            let history = History {
                start: Some(base.clone()),
                base,
                based: BTreeSet::new(),
                steps: vec![
                    Step {
                        name: "the commit that breaks it".to_owned(),
                        tree: tree(&format!("# columns:\tpath\ttest\twhy\n{rows}")),
                    },
                    Step {
                        name: "the commit that mends it".to_owned(),
                        tree: tree(&declared(mended)),
                    },
                ],
                today: Day::written("2026-12-26").expect("a day of the calendar"),
            };
            check_history(&[LISTS], &history)
                .findings
                .into_iter()
                .map(|finding| (finding.path, finding.line))
                .collect::<Vec<_>>()
        };
        assert_eq!(judged(&rows), Vec::new());
        assert_eq!(
            judged(&(rows.clone() + &untraced_row("third_test"))),
            [(UNTRACED.to_owned(), 5)]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-473, REQ-CI-474, REQ-CI-475, REQ-CI-477.
        /// Technique: property, over generated registries -- requirements
        /// of every status and set of techniques -- and generated test
        /// files -- tests untraced, traced to ids in force, superseded or
        /// defined nowhere, naming techniques, listed or not -- and lists.
        /// Oracle: specification (CONTRIBUTING §7a rules 4 and 6, decision
        /// 0259 §7a.4's grammar): the tests each rule names are those the
        /// model of the registry owes, and the pairs those it owes.
        #[test]
        fn the_findings_are_what_the_registry_s_model_owes(
            requirements in proptest::collection::vec((0_usize..3, 1_u8..8), 1..6),
            tests in proptest::collection::vec(
                (proptest::collection::vec(0_usize..8, 0..3), 0_u8..8, any::<bool>()),
                0..8,
            ),
            listed_pairs in proptest::collection::vec((0_usize..6, 0_usize..3), 0..4),
        ) {
            let mut page = "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
                            | --- | --- | --- | --- | --- | --- | --- |\n"
                .to_owned();
            for (at, (status, mask)) in requirements.iter().enumerate() {
                writeln!(
                    page,
                    "| REQ-CI-{at} | x | y | {} | functional.correctness | major | test: {} |",
                    STATUSES[*status],
                    techniques(*mask).join(", ")
                ).expect("a string takes any text");
            }
            let mut source = String::new();
            let mut untraced = "# kind: exceptions\n# columns:\tpath\ttest\twhy\n".to_owned();
            let mut owed_tests = BTreeSet::new();
            let mut used: Vec<BTreeSet<&str>> = vec![BTreeSet::new(); requirements.len()];
            for (number, (ids, mask, listed)) in tests.iter().enumerate() {
                let name = format!("test_number_{number}");
                if !ids.is_empty() {
                    let named: Vec<String> = ids.iter().map(|id| format!("REQ-CI-{id}")).collect();
                    writeln!(
                        source,
                        "/// Verifies: {}. Technique: {}.",
                        named.join(", "),
                        techniques(*mask).join(", ")
                    ).expect("a string takes any text");
                    for id in ids {
                        if let Some(used) = used.get_mut(*id) {
                            used.extend(techniques(*mask));
                        }
                    }
                }
                write!(source, "#[test]\nfn {name}() {{}}\n\n").expect("a string takes any text");
                let owes = ids.is_empty()
                    || ids.iter().any(|id| requirements.get(*id).is_none_or(|(status, _)| *status == 1));
                if *listed {
                    writeln!(
                        untraced,
                        "crates/atomos-a/src/lib.rs\t{name}\tuntil: 2027-01-31\trow: M0.8\twhy"
                    ).expect("a string takes any text");
                }
                if owes != *listed {
                    owed_tests.insert(name);
                }
            }
            let mut unverified =
                "# kind: exceptions\n# columns:\trequirement\ttechnique\twhy\n".to_owned();
            let listed: BTreeSet<(usize, &str)> = listed_pairs
                .iter()
                .filter(|(id, _)| *id < requirements.len())
                .map(|(id, technique)| (*id, TECHNIQUES[*technique]))
                .collect();
            for (id, technique) in &listed {
                writeln!(
                    unverified,
                    "REQ-CI-{id}\t{technique}\tuntil: 2027-01-31\trow: M0.8\twhy"
                )
                .expect("a string takes any text");
            }
            let mut owed_pairs = BTreeSet::new();
            for (id, (status, mask)) in requirements.iter().enumerate() {
                for technique in techniques(*mask) {
                    let owes = *status == 0 && !used[id].contains(technique);
                    if owes != listed.contains(&(id, technique)) {
                        owed_pairs.insert(format!("REQ-CI-{id} {technique}"));
                    }
                }
            }
            for (id, technique) in &listed {
                let demanded = requirements[*id].0 == 0 && techniques(requirements[*id].1).contains(technique);
                if !demanded {
                    owed_pairs.insert(format!("REQ-CI-{id} {technique}"));
                }
            }
            let mut tree = Tree::new();
            tree.insert("docs/specification/ci.md", page);
            tree.insert("CONTRIBUTING.md", VOCABULARY);
            tree.insert("crates/atomos-a/src/lib.rs", source);
            tree.insert(UNTRACED, untraced);
            tree.insert(UNVERIFIED, unverified);
            let found_tests: BTreeSet<String> = (TESTS.check)(&tree)
                .into_iter()
                .filter_map(|finding| {
                    finding
                        .message
                        .split(' ')
                        .find(|word| word.starts_with("test_number_"))
                        .map(ToOwned::to_owned)
                })
                .collect();
            prop_assert_eq!(found_tests, owed_tests);
            let found_pairs: BTreeSet<String> = (REQUIREMENTS.check)(&tree)
                .into_iter()
                .map(|finding| {
                    let words: Vec<&str> = finding.message.split([' ', ',', ':']).collect();
                    let id = words.iter().find(|word| word.starts_with("REQ-CI-")).copied().unwrap_or_default();
                    let technique = words
                        .iter()
                        .find(|word| TECHNIQUES.contains(word))
                        .copied()
                        .unwrap_or_default();
                    format!("{id} {technique}")
                })
                .collect();
            prop_assert_eq!(found_pairs, owed_pairs);
        }
    }
}
