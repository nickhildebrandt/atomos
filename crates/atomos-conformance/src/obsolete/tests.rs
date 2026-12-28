// SPDX-License-Identifier: Apache-2.0

//! The list's reader, its rule and what a run leaves out, each against the
//! rule's points (CONTRIBUTING §9, D-20261224-0210).

use std::collections::{BTreeMap, BTreeSet};

use atomos_roadmap::Debt;
use proptest::prelude::*;

use super::class::{Characteristic, Integrity, Requirement};
use super::inventory::{Inventory, Test, Tests};
use super::{
    Decision, Entry, Facts, Left, Records, Refusal, Subject, Unread, entries, judged, leaves_out,
    left, read, skips,
};
use crate::lists::identity::{Target, TargetKind, TestIdentity};
use crate::{Day, Tree};

/// The day the tests judge on.
fn today() -> Day {
    Day::written("2026-12-24").expect("a day")
}

/// A day of the calendar.
fn day(text: &str) -> Day {
    Day::written(text).expect("a day")
}

/// A target.
fn target(kind: TargetKind, name: &str) -> Target {
    Target {
        kind,
        name: name.to_owned(),
    }
}

/// A program's tests, each with the ids it verifies.
fn tests(tests: &[(&str, &[&str])]) -> Tests {
    tests
        .iter()
        .map(|(name, ids)| {
            (
                (*name).to_owned(),
                Test {
                    ids: ids.iter().map(|id| (*id).to_owned()).collect(),
                    ignored: false,
                    tokens: 0,
                },
            )
        })
        .collect()
}

/// The base's programs: crate `a`'s library, whose tests verify an
/// ordinary requirement, one of security, a critical one, none, a
/// standard's, two whose names hold one another, one named as a trial of
/// `e` is, an oracle's, `#[ignore]`d, and one the quarantine's ledger
/// holds; crate `c`'s test
/// program `whole` of two ordinary tests; crate `e`'s program of none
/// the source names, `harness = false`, whose trial is `mimicked` as one of
/// `a`'s tests is;
/// crate `f`'s program of two tests whose names hold one another.
fn base() -> Inventory {
    let mut library = tests(&[
        ("old::kept", &["REQ-A-1"]),
        ("old::secret", &["REQ-A-2"]),
        ("old::critical", &["REQ-A-3"]),
        ("old::untraced", &[]),
        ("old::standard", &["STD-SEC-1"]),
        ("old::short", &["REQ-A-1"]),
        ("old::short_and_long", &["REQ-A-1"]),
        ("old::mimicked", &["REQ-A-1"]),
        ("old::consulted", &["REQ-A-1"]),
        ("old::wobbly", &["REQ-A-1"]),
    ]);
    library
        .get_mut("old::consulted")
        .expect("the oracle's test")
        .ignored = true;
    Inventory {
        programs: BTreeMap::from([
            (("a".to_owned(), target(TargetKind::Lib, "a")), library),
            (
                ("c".to_owned(), target(TargetKind::Test, "whole")),
                tests(&[("first_case", &["REQ-A-1"]), ("second_case", &["REQ-A-1"])]),
            ),
            (
                ("e".to_owned(), target(TargetKind::Test, "empty")),
                Tests::new(),
            ),
            (
                ("g".to_owned(), target(TargetKind::Test, "grown")),
                tests(&[("kept_case", &["REQ-A-1"])]),
            ),
            (
                ("f".to_owned(), target(TargetKind::Test, "nested")),
                tests(&[
                    ("nested_case", &["REQ-A-1"]),
                    ("nested_case_more", &["REQ-A-1"]),
                ]),
            ),
        ]),
        unseen: BTreeMap::from([(
            ("e".to_owned(), target(TargetKind::Test, "empty")),
            "crates/e/tests/empty.rs\nfn main() { run(vec![Trial::test(\"mimicked\", it)]) }\n"
                .to_owned(),
        )]),
        trials: BTreeMap::new(),
    }
}

/// The tree's programs: the base's, a test of crate `a` new in the
/// change, and crate `d`'s program the base has not.
fn tree() -> Inventory {
    let mut tree = base();
    tree.programs
        .get_mut(&("a".to_owned(), target(TargetKind::Lib, "a")))
        .expect("the library")
        .insert(
            "old::new_one".to_owned(),
            Test {
                ids: vec!["REQ-A-1".to_owned()],
                ignored: false,
                tokens: 0,
            },
        );
    tree.programs
        .get_mut(&("g".to_owned(), target(TargetKind::Test, "grown")))
        .expect("the program that grows")
        .insert(
            "grown_case".to_owned(),
            Test {
                ids: vec!["REQ-A-1".to_owned()],
                ignored: false,
                tokens: 0,
            },
        );
    tree.programs.insert(
        ("d".to_owned(), target(TargetKind::Test, "fresh")),
        tests(&[("fresh_case", &["REQ-A-1"])]),
    );
    tree
}

/// The specification: an ordinary requirement, one of security, a
/// critical one.
fn requirements() -> BTreeMap<String, Requirement> {
    BTreeMap::from([
        (
            "REQ-A-1".to_owned(),
            Requirement {
                characteristic: Characteristic::Reliability,
                integrity: Integrity::Major,
            },
        ),
        (
            "REQ-A-2".to_owned(),
            Requirement {
                characteristic: Characteristic::Security,
                integrity: Integrity::Minor,
            },
        ),
        (
            "REQ-A-3".to_owned(),
            Requirement {
                characteristic: Characteristic::Maintainability,
                integrity: Integrity::Critical,
            },
        ),
    ])
}

/// The base's records: a settled question, an open one, a registered
/// decision, roadmap rows open, built and without a share, and the
/// quarantine's ledger of one test.
fn records() -> Records {
    Records {
        questions: BTreeMap::from([("Q-1".to_owned(), false), ("Q-2".to_owned(), true)]),
        registered: BTreeSet::from(["D-20261224-0210".to_owned()]),
        said: BTreeMap::from([
            (
                "Q-1".to_owned(),
                " **Decided.** The old paths go with M0.1, M0.2, M0.3 and M0.9. |".to_owned(),
            ),
            ("Q-2".to_owned(), " **Open.** |".to_owned()),
            (
                "D-20261224-0210".to_owned(),
                " the owner: what M0.1 removes |\n".to_owned(),
            ),
        ]),
        roadmap: BTreeMap::from([
            ("M0.1".to_owned(), Some("0".to_owned())),
            ("M0.2".to_owned(), Some("90".to_owned())),
            ("M0.3".to_owned(), None),
        ]),
        flaky: Some(BTreeSet::from(["a/lib/a/old::wobbly".to_owned()])),
    }
}

/// A row read, at `line`.
fn entry(line: usize, kind: &str, name: &str, decision: &str, until: &str, row: &str) -> Entry {
    Entry {
        line,
        subject: Subject::of(kind, name).expect("a name"),
        decision: Decision::of(decision).expect("a decision"),
        debt: Debt {
            until: day(until).date(),
            row: row.to_owned(),
            granted: None,
        },
        why: "why".to_owned(),
    }
}

/// What the rule refuses of `entries`, judged on the fixtures with the
/// rows' first days `entered`.
fn refused(entries: &[Entry], entered: &[(&str, &str)]) -> Vec<(usize, Refusal)> {
    let (tree, base, requirements, records) = (tree(), base(), requirements(), records());
    let entered: BTreeMap<String, Day> = entered
        .iter()
        .map(|(name, first)| ((*name).to_owned(), day(first)))
        .collect();
    judged(
        entries,
        &Facts {
            today: today(),
            entered: &entered,
            tree: &tree,
            base: &base,
            requirements: &requirements,
            records: &records,
        },
    )
}

/// A row that the rule admits, but for what `kind`, `name`, `decision`,
/// `until` and `row` change.
fn alone(kind: &str, name: &str, decision: &str, until: &str, row: &str) -> Vec<Refusal> {
    refused(&[entry(3, kind, name, decision, until, row)], &[])
        .into_iter()
        .map(|(_, refusal)| refusal)
        .collect()
}

/// Verifies: REQ-CI-616. Technique: decision table, one condition of the
/// rule's broken in each row, the others held, and the passers. Oracle:
/// specification -- the owner's rule (D-20261224-0210) points 1 to 4,
/// which grants each row that meets it (D-20261224-1413-4, Q-657), and the
/// brief's refusals: a day past 14 days from the first commit, a name of
/// no test, a decision or a row not on paper, a class that may never be
/// left out or is not known, a test once proven flaky. Every row is judged
/// without a grant of its own; a day passed is none of this rule's, but the
/// landing's and the release's (decision 0412 point 6).
#[test]
fn each_refusal_of_the_rule_is_one_row_of_its_decision_table() {
    let table: Vec<Case> = [days_and_records(), names(), classes()].concat();
    assert_eq!(table.len(), 27);
    for (case, found, expected) in table {
        assert_eq!(found, expected, "{case}");
        // Each refusal says what to do, by its own words.
        for refusal in found {
            assert!(refusal.to_string().len() > 40, "{case}: {refusal}");
        }
    }
}

/// A row of the decision table: its name, what the rule found, what it
/// should find.
type Case = (&'static str, Vec<Refusal>, Vec<Refusal>);

/// A name of the fixture's tests that passes every check of its own.
const ORDINARY: &str = "a/lib/a/old::kept";

/// The latest day a row entered today may hold.
const FOURTEEN: &str = "2027-01-07";

/// The decision table's passers and its rows on days, decisions and
/// roadmap rows (points 1 and 3).
fn days_and_records() -> Vec<Case> {
    vec![
        (
            "passes: a test",
            alone("test", ORDINARY, "D-20261224-0210", FOURTEEN, "M0.1"),
            vec![],
        ),
        (
            "passes: a program",
            alone("program", "c/test/whole", "Q-1", "2026-12-24", "M0.1"),
            vec![],
        ),
        (
            "passes: a program whose tests' names hold one another",
            alone("program", "f/test/nested", "Q-1", "2026-12-24", "M0.1"),
            vec![],
        ),
        (
            "point 3: its day passed, which the landing and the release judge, no stage",
            alone("test", ORDINARY, "Q-1", "2026-12-23", "M0.1"),
            vec![],
        ),
        (
            "point 3: more than 14 days ahead",
            alone("test", ORDINARY, "Q-1", "2027-01-08", "M0.1"),
            vec![Refusal::TooLong {
                entered: today(),
                until: day("2027-01-08"),
                latest: day(FOURTEEN),
            }],
        ),
        (
            "point 1: a decision no record holds",
            alone("test", ORDINARY, "D-20261201-0000", FOURTEEN, "M0.1"),
            vec![Refusal::Unrecorded("D-20261201-0000".to_owned())],
        ),
        (
            "point 1: a question the base has not",
            alone("test", ORDINARY, "Q-99", FOURTEEN, "M0.1"),
            vec![Refusal::Unrecorded("Q-99".to_owned())],
        ),
        (
            "point 1: an open question",
            alone("test", ORDINARY, "Q-2", FOURTEEN, "M0.1"),
            vec![Refusal::Open("Q-2".to_owned())],
        ),
        (
            "point 1: a row the base has not",
            alone("test", ORDINARY, "Q-1", FOURTEEN, "M0.9"),
            vec![Refusal::Rowless("M0.9".to_owned())],
        ),
        (
            "point 1: a row built",
            alone("test", ORDINARY, "Q-1", FOURTEEN, "M0.2"),
            vec![Refusal::Built {
                row: "M0.2".to_owned(),
                done: "90".to_owned(),
            }],
        ),
        (
            "point 1: a row without a share",
            alone("test", ORDINARY, "Q-1", FOURTEEN, "M0.3"),
            vec![Refusal::Built {
                row: "M0.3".to_owned(),
                done: "none".to_owned(),
            }],
        ),
    ]
}

/// The decision table's rows on names (points 3 and 4).
fn names() -> Vec<Case> {
    let test = |name: &str| alone("test", name, "Q-1", FOURTEEN, "M0.1");
    let program = |name: &str| alone("program", name, "Q-1", FOURTEEN, "M0.1");
    vec![
        (
            "a test the tree has not",
            test("a/lib/a/old::gone"),
            vec![Refusal::Unfound("a/lib/a/old::gone".to_owned())],
        ),
        (
            "a program the tree has not",
            program("z/lib/z"),
            vec![Refusal::Unfound("z/lib/z".to_owned())],
        ),
        (
            "a program of no test",
            program("e/test/empty"),
            vec![Refusal::Unfound("e/test/empty".to_owned())],
        ),
        (
            "point 4: the new path's own test",
            test("a/lib/a/old::new_one"),
            vec![Refusal::New("a/lib/a/old::new_one".to_owned())],
        ),
        (
            "point 4: the new path's own program",
            program("d/test/fresh"),
            vec![Refusal::New("d/test/fresh".to_owned())],
        ),
        (
            "point 4: a program grown by a test of the new path",
            program("g/test/grown"),
            vec![Refusal::New("g/test/grown/grown_case".to_owned())],
        ),
        (
            "a name libtest matches twice",
            test("a/lib/a/old::short"),
            vec![Refusal::Inexact {
                name: "a/lib/a/old::short".to_owned(),
                others: "a/lib/a/old::short_and_long".to_owned(),
            }],
        ),
        (
            "point 4: a test once proven flaky, a defect (Q-643)",
            test("a/lib/a/old::wobbly"),
            vec![Refusal::Flaky("a/lib/a/old::wobbly".to_owned())],
        ),
        (
            "a test run only by the steps that must run one",
            test("a/lib/a/old::consulted"),
            vec![Refusal::Ignored("a/lib/a/old::consulted".to_owned())],
        ),
        (
            "a name a program of trials libtest cannot list might hold",
            test("a/lib/a/old::mimicked"),
            vec![Refusal::Unseen {
                name: "a/lib/a/old::mimicked".to_owned(),
                programs: "e/test/empty".to_owned(),
            }],
        ),
    ]
}

/// The decision table's rows on the classes a test or a claim is of
/// (point 4).
fn classes() -> Vec<Case> {
    let test = |name: &str| alone("test", name, "Q-1", FOURTEEN, "M0.1");
    let claim = |name: &str| alone("claim", name, "Q-1", FOURTEEN, "M0.1");
    vec![
        (
            "point 4: a test of security",
            test("a/lib/a/old::secret"),
            vec![Refusal::Protected {
                test: "a/lib/a/old::secret".to_owned(),
                id: "REQ-A-2".to_owned(),
                protection: "of security".to_owned(),
            }],
        ),
        (
            "point 4: a critical test",
            test("a/lib/a/old::critical"),
            vec![Refusal::Protected {
                test: "a/lib/a/old::critical".to_owned(),
                id: "REQ-A-3".to_owned(),
                protection: "critical".to_owned(),
            }],
        ),
        (
            "a test of no trace",
            test("a/lib/a/old::untraced"),
            vec![Refusal::Unclassed {
                test: "a/lib/a/old::untraced".to_owned(),
                why: "it names no requirement, no Verifies: line".to_owned(),
            }],
        ),
        (
            "a test of a standard's id",
            test("a/lib/a/old::standard"),
            vec![Refusal::Unclassed {
                test: "a/lib/a/old::standard".to_owned(),
                why: "it verifies STD-SEC-1, which is no requirement of the specification with \
                      a characteristic and a level"
                    .to_owned(),
            }],
        ),
        (
            "point 4: a claim of security",
            claim("firewall:refused/ssh"),
            vec![Refusal::Claim("firewall:refused/ssh".to_owned())],
        ),
        (
            "point 4: a claim of none",
            claim("system:hostname/live"),
            vec![Refusal::Claim("system:hostname/live".to_owned())],
        ),
    ]
}

/// Verifies: REQ-CI-616. Technique: state transition of a row over the
/// days from its first commit. Oracle: specification -- 14 days at most
/// after the row's first commit, read from Git, not from the row; a row
/// written twice is one row too many.
#[test]
fn a_row_s_days_count_from_its_first_commit_and_a_name_stands_once() {
    let row = entry(4, "test", "a/lib/a/old::kept", "Q-1", "2027-01-03", "M0.1");
    assert_eq!(
        refused(
            std::slice::from_ref(&row),
            &[("a/lib/a/old::kept", "2026-12-20")]
        ),
        Vec::<(usize, Refusal)>::new()
    );
    assert_eq!(
        refused(
            &[entry(
                4,
                "test",
                "a/lib/a/old::kept",
                "Q-1",
                "2027-01-04",
                "M0.1"
            )],
            &[("a/lib/a/old::kept", "2026-12-20")]
        ),
        [(
            4,
            Refusal::TooLong {
                entered: day("2026-12-20"),
                until: day("2027-01-04"),
                latest: day("2027-01-03"),
            }
        )]
    );
    // A commit's day ahead of the run's, its author's to write, counts as
    // today: the row's days are not stretched by it.
    assert_eq!(
        refused(
            &[entry(
                4,
                "test",
                "a/lib/a/old::kept",
                "Q-1",
                "2027-02-10",
                "M0.1"
            )],
            &[("a/lib/a/old::kept", "2027-02-01")]
        ),
        [(
            4,
            Refusal::TooLong {
                entered: today(),
                until: day("2027-02-10"),
                latest: day(FOURTEEN),
            }
        )]
    );
    let again = Entry { line: 9, ..row };
    assert_eq!(
        refused(
            &[
                entry(4, "test", "a/lib/a/old::kept", "Q-1", "2027-01-03", "M0.1"),
                again
            ],
            &[]
        ),
        [(
            9,
            Refusal::Twice {
                name: "a/lib/a/old::kept".to_owned(),
                first: 4,
            }
        )]
    );
}

/// The list's header, as the repository writes it.
const HEADER: &str = "# The tests of what is on its way out.\n# kind: exceptions\n\
                      # columns:\tkind\tname\tdecision\twhy\n";

/// Verifies: REQ-CI-615. Technique: equivalence partitioning over a row's
/// columns, each malformed in turn. Oracle: specification -- the list's
/// one row form: kind, exact name, decision and debt, no grant of its own,
/// since the owner's rule grants each row (Q-657, D-20261224-1413-4).
#[test]
fn the_reader_types_every_row_and_refuses_each_malformed_column() {
    let text = format!(
        "{HEADER}test\ta/lib/a/old::kept\tD-20261224-0210\tuntil: 2027-01-07\trow: M0.1\tthe \
         owner took the old path away\n\
         program\tc/test/whole\tQ-1\tuntil: 2027-01-07\trow: M0.1\tall of it\n\
         claim\tsystem:hostname/live\tQ-1\tuntil: 2027-01-07\trow: M0.1\ta claim\n"
    );
    let entries = read(&text).expect("the rows read");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].line, 4);
    assert_eq!(entries[0].subject.to_string(), "a/lib/a/old::kept");
    assert_eq!(entries[0].subject.kind(), "test");
    assert_eq!(entries[0].decision.id(), "D-20261224-0210");
    assert_eq!(entries[0].debt.until, day("2027-01-07").date());
    assert_eq!(entries[0].debt.row, "M0.1");
    assert_eq!(entries[0].debt.granted, None);
    assert_eq!(entries[0].why, "the owner took the old path away");
    assert_eq!(entries[1].subject.kind(), "program");
    assert_eq!(entries[1].subject.to_string(), "c/test/whole");
    assert_eq!(entries[2].subject.kind(), "claim");
    assert_eq!(entries[2].subject.to_string(), "system:hostname/live");
    assert_eq!(read(HEADER), Ok(Vec::new()), "the list starts empty");
    let debt = "until: 2027-01-07\trow: M0.1";
    for (row, expected) in [
        (
            format!("case\ta/lib/a/x\tQ-1\t{debt}\twhy"),
            Unread::Kind("case".to_owned()),
        ),
        (
            format!("test\ta/lib/a/old::*\tQ-1\t{debt}\twhy"),
            Unread::Name {
                kind: "test".to_owned(),
                name: "a/lib/a/old::*".to_owned(),
            },
        ),
        (
            format!("test\ta/lib/a/old::kept\tsoon\t{debt}\twhy"),
            Unread::Decision("soon".to_owned()),
        ),
        (
            "test\ta/lib/a/old::kept\tQ-1\tgranted: Q-1\twhy".to_owned(),
            Unread::Debtless,
        ),
        (
            "test\ta/lib/a/old::kept\tQ-1\tuntil: 2027-01-07\trow: M0.1\tgranted: Q-1\twhy"
                .to_owned(),
            Unread::Granted,
        ),
    ] {
        let found = read(&format!("{HEADER}{row}\n")).expect_err("refused");
        assert_eq!(found, [(4, expected.clone())], "{row}");
        assert!(expected.to_string().len() > 30);
    }
    let unread = read(&format!("{HEADER}test\t\twhy\n")).expect_err("an empty column");
    assert!(
        matches!(unread.as_slice(), [(4, Unread::Row(_))]),
        "{unread:?}"
    );
    for header in [
        "# columns:\tkind\tname\tdecision\twhy\n",
        "# kind: data\n# columns:\tkind\tname\tdecision\twhy\n",
        "# kind: exceptions\n# columns:\tname\tkind\tdecision\twhy\n",
    ] {
        let unread = read(header).expect_err("not the list's header");
        assert!(
            unread
                .iter()
                .all(|(_, why)| matches!(why, Unread::Declaration(_))),
            "{header}: {unread:?}"
        );
    }
}

/// Verifies: REQ-CI-615. Technique: equivalence partitioning and boundary
/// values over a name's and a decision's forms. Oracle: specification --
/// one test, one program or one claim each, never a pattern; a decision a
/// settled question or a registered one.
#[test]
fn a_name_is_one_thing_of_its_kind_and_a_decision_one_id() {
    // One identity of a test, which every list naming one reads.
    let identity = TestIdentity::of("atomos-files/test/window/closes").expect("a test");
    assert_eq!(
        identity,
        TestIdentity {
            crate_name: "atomos-files".to_owned(),
            target: target(TargetKind::Test, "window"),
            test: "closes".to_owned(),
        }
    );
    assert_eq!(identity.to_string(), "atomos-files/test/window/closes");
    assert_eq!(
        Subject::of("test", "atomos-files/test/window/closes"),
        Some(Subject::Test(identity))
    );
    assert_eq!(TestIdentity::of("atomos-files/test/window"), None);
    for (kind, name) in [
        ("test", "atomos-ci/lib/atomos_ci/plan::tests::a_case"),
        ("test", "a/bin/a-b/_x"),
        ("test", "a1/test/plan_2/x"),
        ("program", "atomos-cli/test/qemu"),
        ("claim", "dns:reaches/9.9.9.9"),
        ("claim", "firewall-v6:x"),
    ] {
        let subject = Subject::of(kind, name).expect(name);
        assert_eq!(subject.to_string(), name);
        assert_eq!(subject.kind(), kind);
    }
    for (kind, name) in [
        ("test", "a/lib/a"),
        ("test", "a/lib/a/"),
        ("test", "a/lib/a/x::"),
        ("test", "a/lib/a/x::1y"),
        ("test", "a/lib/a/x y"),
        ("test", "A/lib/a/x"),
        ("test", "-a/lib/a/x"),
        ("test", "a/bench/a/x"),
        ("test", "a/lib//x"),
        ("test", "a/lib/a.b/x"),
        ("program", "a/lib/a/x"),
        ("program", "a/lib"),
        ("claim", "dns"),
        ("claim", "dns:"),
        ("claim", ":x"),
        ("claim", "Dns:x"),
        ("claim", "dns:x*"),
        ("claim", "dns_a:x"),
        ("claim", "dns:x y"),
        ("other", "a/lib/a/x"),
    ] {
        assert_eq!(Subject::of(kind, name), None, "{kind} {name}");
    }
    for id in ["Q-1", "Q-657", "D-20261224-0210", "D-20261223-0809-8"] {
        assert_eq!(
            Decision::of(id).map(|decision| decision.id().to_owned()),
            Some(id.to_owned())
        );
    }
    assert_eq!(
        Decision::of("Q-1"),
        Some(Decision::Question("Q-1".to_owned()))
    );
    assert_eq!(
        Decision::of("D-20261224-0210"),
        Some(Decision::Registered("D-20261224-0210".to_owned()))
    );
    for id in [
        "Q-",
        "Q-1a",
        "D-2026122-0210",
        "D-20261224-021",
        "D-20261224-0210-",
        "D-20261224-0210-0",
        "D-20261224-0210-1-2",
        "D-20261224",
        "0279",
    ] {
        assert_eq!(Decision::of(id), None, "{id}");
    }
}

/// Verifies: REQ-CI-616. Technique: equivalence partitioning over where a
/// decision's id stands; breakers: a mention, and the change's own entry.
/// Oracle: specification -- the coordinator's ruling of 2026-12-24 on
/// finding 2: a decision counts as registered only by its own entry in the
/// base's register, never by a mention, never by the change that cites it.
#[test]
fn a_decision_is_registered_only_by_its_own_entry_in_the_base_s_register() {
    assert_eq!(
        entries(
            "| D-20261223-0809-8 | an entry |\n| D-20261223-0824 |\n\
             | Q-1 | settled by D-20261224-0210 |\n\
             the owner, D-20261224-0211, in prose\n\
             | xD-20261224-0212 | not an id |\n| D-day | not an id |\n"
        ),
        [
            ("D-20261223-0809-8".to_owned(), " an entry |".to_owned()),
            ("D-20261223-0824".to_owned(), String::new())
        ]
    );
    let mut base = Tree::new();
    base.insert(
        "docs/decisions/0279-the-rules-and-checks-of-the-test-strategy.md",
        "the owner, D-20261224-0159\n| D-20261224-0200 | the owner's rule |\n",
    );
    base.insert("docs/decisions/README.txt", "| D-20261224-0201 | x |\n");
    base.insert("docs/planning/decided.md", "| D-20261224-0202 | x |\n");
    base.insert("docs/planning/other.md", "| D-20261224-0203 | x |\n");
    base.insert(
        "docs/QUESTIONS.md",
        "| Q-1 | **A.** settled, D-20261224-0204 |\n| Q-2 | **Open.** |\n",
    );
    base.insert(
        "docs/planning/roadmap.md",
        "| M0.1 | an item | 1 | 0 | x |\n",
    );
    let records = Records::read(&base);
    assert_eq!(
        records.registered,
        BTreeSet::from(["D-20261224-0200".to_owned(), "D-20261224-0202".to_owned(),])
    );
    assert_eq!(
        records.questions,
        BTreeMap::from([("Q-1".to_owned(), false), ("Q-2".to_owned(), true)])
    );
    // What each says: a question's row, a registered decision's entries.
    assert_eq!(
        records.said.get("Q-1").map(String::as_str),
        Some(" **A.** settled, D-20261224-0204 |")
    );
    assert_eq!(
        records.said.get("D-20261224-0200").map(String::as_str),
        Some(" the owner's rule |\n")
    );
    assert_eq!(records.said.get("D-20261224-0159"), None);
    assert_eq!(
        records.roadmap.get("M0.1").cloned().flatten().as_deref(),
        Some("0")
    );
    // The quarantine's ledger: its tests, none where the base has none, and
    // no set where it does not read.
    assert_eq!(records.flaky, Some(BTreeSet::new()));
    base.insert(
        "ci/quarantine-entries.tsv",
        "# kind: data\n# columns:\ttest\tsignature\tentered\twhy\n\
         a/lib/a/old::wobbly\tboom\t2026-12-20\tit raced\n",
    );
    assert_eq!(
        Records::read(&base).flaky,
        Some(BTreeSet::from(["a/lib/a/old::wobbly".to_owned()]))
    );
    base.insert("ci/quarantine-entries.tsv", "# columns:\ttest\twhy\n");
    assert_eq!(Records::read(&base).flaky, None);
    assert_eq!(
        Records::read(&Tree::new()),
        Records {
            flaky: Some(BTreeSet::new()),
            ..Records::default()
        }
    );
}

/// Verifies: REQ-CI-616. Technique: error guessing, the ledger that does
/// not read. Oracle: specification -- a flaky test is never obsolete
/// (Q-643), so where the base's ledger cannot say which tests were proven
/// flaky, every test row is refused (fail closed), and a claim's as ever.
#[test]
fn a_ledger_that_does_not_read_leaves_no_test_out() {
    let (tree, base, requirements) = (tree(), base(), requirements());
    let records = Records {
        flaky: None,
        ..records()
    };
    let entered = BTreeMap::new();
    let found = judged(
        &[entry(3, "test", ORDINARY, "Q-1", FOURTEEN, "M0.1")],
        &Facts {
            today: today(),
            entered: &entered,
            tree: &tree,
            base: &base,
            requirements: &requirements,
            records: &records,
        },
    );
    assert_eq!(found, [(3, Refusal::Unledgered(ORDINARY.to_owned()))]);
    assert!(found[0].1.to_string().contains("ci/quarantine-entries.tsv"));
}

/// Verifies: REQ-CI-617, REQ-CI-6170. Technique: equivalence partitioning
/// over rows admitted, refused, ended and of each kind. Oracle:
/// specification -- a run leaves out exactly the tests of the rows the rule
/// admits, a program's every test, a row past its day as well (the landing
/// and the release judge the day, decision 0412 point 6), and never a
/// claim.
#[test]
fn a_run_leaves_out_exactly_the_tests_of_the_rows_the_rule_admits() {
    // A claim leaves out no test of any program: none runs it.
    assert_eq!(
        leaves_out(
            &Subject::of("claim", "system:hostname/live").expect("a claim"),
            &tree()
        ),
        Vec::<(String, String)>::new()
    );
    let (tree, base, requirements, records) = (tree(), base(), requirements(), records());
    let entered = BTreeMap::new();
    let facts = Facts {
        today: today(),
        entered: &entered,
        tree: &tree,
        base: &base,
        requirements: &requirements,
        records: &records,
    };
    let entries = [
        entry(4, "test", "a/lib/a/old::kept", "Q-1", "2027-01-07", "M0.1"),
        entry(
            5,
            "test",
            "a/lib/a/old::secret",
            "Q-1",
            "2027-01-07",
            "M0.1",
        ),
        entry(
            6,
            "program",
            "c/test/whole",
            "D-20261224-0210",
            "2026-12-24",
            "M0.1",
        ),
        entry(
            7,
            "test",
            "a/lib/a/old::short_and_long",
            "Q-1",
            "2026-12-23",
            "M0.1",
        ),
        entry(
            8,
            "claim",
            "system:hostname/live",
            "Q-1",
            "2027-01-07",
            "M0.1",
        ),
    ];
    let found = left(&entries, &facts);
    let said: Vec<(String, String, String)> = found
        .iter()
        .map(|left| (left.program.clone(), left.test.clone(), left.name.clone()))
        .collect();
    assert_eq!(
        said,
        [
            (
                "a/lib/a".to_owned(),
                "old::kept".to_owned(),
                "a/lib/a/old::kept".to_owned()
            ),
            (
                "c/test/whole".to_owned(),
                "first_case".to_owned(),
                "c/test/whole".to_owned()
            ),
            (
                "c/test/whole".to_owned(),
                "second_case".to_owned(),
                "c/test/whole".to_owned()
            ),
            (
                "a/lib/a".to_owned(),
                "old::short_and_long".to_owned(),
                "a/lib/a/old::short_and_long".to_owned()
            ),
        ]
    );
    assert_eq!(found[0].decision, "Q-1");
    assert_eq!(found[1].decision, "D-20261224-0210");
    assert_eq!(found[1].row, "M0.1");
    assert_eq!(found[1].until, today());
    assert_eq!(
        skips(&found),
        [
            "--skip",
            "old::kept",
            "--skip",
            "first_case",
            "--skip",
            "second_case",
            "--skip",
            "old::short_and_long"
        ]
    );
    assert_eq!(skips(&[]), Vec::<String>::new());
}

/// The tests libtest runs of `tests` when handed `arguments`, as it reads
/// a `--skip` without `--exact`: every test whose full name holds none of
/// the skipped words.
fn run_by_libtest(tests: &[String], arguments: &[String]) -> Vec<String> {
    let skipped: Vec<&String> = arguments
        .chunks(2)
        .filter(|pair| pair[0] == "--skip")
        .map(|pair| &pair[1])
        .collect();
    tests
        .iter()
        .filter(|test| !skipped.iter().any(|word| test.contains(word.as_str())))
        .cloned()
        .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CI-617. Technique: property over every subset of a
    /// program's tests listed, whose names hold one another (`case_1` is in
    /// `case_10` to `case_19`). Oracle: invariant -- the rule refuses
    /// exactly the rows whose name another test's holds, and with the n
    /// rows it admits exactly the n named tests are missing from the run
    /// and nothing else changes: the arguments grow by the n skips alone,
    /// and libtest, matching by substring, runs every other test.
    #[test]
    fn with_n_rows_exactly_the_n_named_tests_are_left_out_and_nothing_else(
        chosen in proptest::collection::vec(any::<bool>(), 1..24)
    ) {
        let names: Vec<String> = (0..chosen.len()).map(|number| format!("case_{number}")).collect();
        let mut inventory = Inventory::default();
        let mut tests_of = tests(&[]);
        for name in &names {
            tests_of.insert(
                name.clone(),
                Test {
                    ids: vec!["REQ-A-1".to_owned()],
                    ignored: false,
                    tokens: 0,
                },
            );
        }
        inventory
            .programs
            .insert(("a".to_owned(), target(TargetKind::Lib, "a")), tests_of);
        let entries: Vec<Entry> = names
            .iter()
            .zip(&chosen)
            .filter(|(_, chosen)| **chosen)
            .enumerate()
            .map(|(line, (name, _))| {
                entry(line + 4, "test", &format!("a/lib/a/{name}"), "Q-1", "2027-01-07", "M0.1")
            })
            .collect();
        let (requirements, records, entered) = (requirements(), records(), BTreeMap::new());
        let facts = Facts {
            today: today(),
            entered: &entered,
            tree: &inventory,
            base: &inventory,
            requirements: &requirements,
            records: &records,
        };
        // The oracle's own: a name another test's holds is refused.
        let held = |name: &String| names.iter().any(|other| other != name && other.contains(name.as_str()));
        let refused: Vec<usize> = judged(&entries, &facts)
            .into_iter()
            .map(|(line, refusal)| {
                assert!(matches!(refusal, Refusal::Inexact { .. }), "{refusal}");
                line
            })
            .collect();
        let expected_refused: Vec<usize> = entries
            .iter()
            .filter(|entry| held(&entry.subject.to_string().replace("a/lib/a/", "")))
            .map(|entry| entry.line)
            .collect();
        prop_assert_eq!(refused, expected_refused);
        let admitted: Vec<String> = names
            .iter()
            .zip(&chosen)
            .filter(|(name, chosen)| **chosen && !held(name))
            .map(|(name, _)| name.clone())
            .collect();
        let found: Vec<Left> = left(&entries, &facts);
        prop_assert_eq!(found.len(), admitted.len());
        let handed = vec!["--test-threads".to_owned(), "4".to_owned()];
        let mut with_list = handed.clone();
        with_list.extend(skips(&found));
        prop_assert_eq!(&with_list[..handed.len()], handed.as_slice());
        prop_assert_eq!(with_list.len(), handed.len() + 2 * admitted.len());
        let ran = run_by_libtest(&names, &with_list);
        let expected: Vec<String> = names
            .iter()
            .filter(|name| !admitted.contains(name))
            .cloned()
            .collect();
        prop_assert_eq!(ran, expected);
        prop_assert_eq!(run_by_libtest(&names, &handed), names.clone());
    }
}

/// Verifies: REQ-CI-616. Technique: decision table over what a row's
/// decision's record names -- the row that removes the thing, the thing by
/// its whole name or its function's, neither, or only a longer row's id or
/// a longer function's name -- for a settled question and a registered
/// decision; the breaker the reviewer's own: a live test left out under
/// Q-555, the PDF engine's question, by a row of M22.26 its record does not
/// name. Oracle: specification -- the coordinator's ruling on archreview
/// finding 4: obsolete is a fact on paper, the owner's recorded decision
/// and the roadmap row that removes the thing, both named, so the
/// question's answer or the register's entry names the row or the thing.
#[test]
fn a_decision_stands_for_a_row_only_where_its_record_names_the_row_or_the_thing() {
    let (tree, base, requirements) = (tree(), base(), requirements());
    let judged_under = |said: &str, decision: &str| {
        let mut records = records();
        records.questions.insert("Q-555".to_owned(), false);
        records.registered.insert("D-20261229-1500".to_owned());
        records.said.insert(decision.to_owned(), said.to_owned());
        records
            .roadmap
            .insert("M22.26".to_owned(), Some("0".to_owned()));
        let entered = BTreeMap::new();
        judged(
            &[entry(3, "test", ORDINARY, decision, FOURTEEN, "M22.26")],
            &Facts {
                today: today(),
                entered: &entered,
                tree: &tree,
                base: &base,
                requirements: &requirements,
                records: &records,
            },
        )
    };
    let unrelated = |decision: &str| {
        vec![(
            3,
            Refusal::Unrelated {
                decision: decision.to_owned(),
                row: "M22.26".to_owned(),
                thing: ORDINARY.to_owned(),
            },
        )]
    };
    for decision in ["Q-555", "D-20261229-1500"] {
        for said in [
            " **Decided.** The PDF engine's old renderer goes with M22.26. |",
            " **Decided.** a/lib/a/old::kept goes. |",
            " **Decided.** The test kept goes with the old path. |",
        ] {
            assert_eq!(judged_under(said, decision), [], "{decision}: {said}");
        }
        for said in [
            " **Decided.** The PDF engine draws with its own rasteriser. |",
            " **Decided.** It goes with M22.2 and M22.260. |",
            " **Decided.** kept_too goes. |",
            "",
        ] {
            assert_eq!(
                judged_under(said, decision),
                unrelated(decision),
                "{decision}: {said}"
            );
        }
    }
    let refusal = &unrelated("Q-555")[0].1;
    assert_eq!(
        refusal.to_string(),
        "cites Q-555, whose record names neither M22.26 nor a/lib/a/old::kept: obsolete is a fact \
         on paper -- the owner's recorded decision and the roadmap row that removes the thing, \
         both named (Q-657) --, so the question's answer or the register's entry names the row or \
         what it removes"
    );
}
