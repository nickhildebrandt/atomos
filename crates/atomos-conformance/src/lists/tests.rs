// SPDX-License-Identifier: Apache-2.0

//! The tests of the lists of `ci/`: their forms, their debts and the
//! change that moves them.

#![cfg(test)]

use std::collections::BTreeSet;

use proptest::prelude::*;

use super::{BASE, ROWS, crate_named, crate_of, ending, reads};
use crate::{Change, Day, Tree};

/// An exception list of figures, one row a debt for each of `rows`: its
/// name's number, its crate's, its figure, and whether the owner granted
/// it.
fn figures(rows: impl IntoIterator<Item = (usize, u8, u64, bool)>) -> String {
    let header = "# kind: exceptions\n# columns:\tpath\t#lines\twhy\n".to_owned();
    rows.into_iter()
        .fold(header, |text, (name, krate, figure, granted)| {
            let grant = if granted { "\tgranted: Q-1" } else { "" };
            text + &format!(
                "crates/c{krate}/src/x{name}.rs\t{figure}\tuntil: 2027-01-31\trow: M0.8{grant}\twhy\n"
            )
        })
}

/// The findings of [`BASE`] over the list `base` and the list `now`.
fn against(base: &str, now: &str) -> Vec<String> {
    let tree = |text: &str| {
        let mut tree = Tree::new();
        tree.insert("ci/a.tsv", text);
        tree
    };
    let (base, now) = (tree(base), tree(now));
    let change = Change {
        before: &base,
        parent: &base,
        tree: &now,
        grants: &base,
        earlier: &[&base],
        // The comparison counts no day: any day stands.
        today: crate::Day::from_unix_days(0),
        written: None,
    };
    let grown = BASE.compared.expect("C-LISTS-2 compares").grown;
    grown(&change).iter().map(ToString::to_string).collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Property (metamorphic, over the comparison of C-LISTS-2): a list
    /// equal to its base breaks nothing; one shrunk from it -- rows
    /// taken off, figures lowered -- breaks nothing; one whose rows are
    /// renamed, each debt kept, breaks nothing; one breach more,
    /// ungranted, always does.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_list_only_falls_against_its_base(
        rows in proptest::collection::vec((0_u8..4, 0_u64..6, any::<bool>()), 0..8),
        kept in proptest::collection::vec(any::<bool>(), 8),
        lowered in proptest::collection::vec(0_u64..3, 8),
    ) {
        let numbered = || {
            rows.iter()
                .enumerate()
                .map(|(name, (krate, figure, granted))| (name, *krate, *figure, *granted))
        };
        let base = figures(numbered());
        prop_assert_eq!(against(&base, &base), Vec::<String>::new());
        let shrunk = figures(
            numbered()
                .filter(|(name, ..)| kept[*name])
                .map(|(name, krate, figure, granted)| {
                    (name, krate, figure.saturating_sub(lowered[name]), granted)
                }),
        );
        prop_assert_eq!(against(&base, &shrunk), Vec::<String>::new());
        let renamed = figures(numbered()).replace("/src/x", "/src/renamed");
        prop_assert_eq!(against(&base, &renamed), Vec::<String>::new());
        let grown = format!(
            "{base}crates/new/src/x.rs\t0\tuntil: 2027-01-31\trow: M0.8\twhy\n"
        );
        let found = against(&base, &grown);
        prop_assert!(
            found.iter().any(|finding| {
                finding.contains("crates/new/src/x.rs is a breach the list before had not")
            }),
            "{:?}",
            found
        );
    }

    /// Property: any text as a list is read, every finding of either
    /// rule in that list or, where the base declares none, `ci/`, never
    /// a panic.
    /// Verifies: C-LISTS-1, C-LISTS-2
    #[test]
    fn any_list_is_read_without_a_panic(base in ".{0,300}", now in ".{0,300}") {
        let step = |name: &str, text: &str| {
            let mut tree = Tree::new();
            tree.insert("ci/a.tsv", text);
            crate::Step { name: name.to_owned(), tree, day: Some(Day::from_unix_days(20_809)) }
        };
        let base = step("the base", &base);
        let history = crate::History {
            start: Some(base.clone()),
            base,
            steps: vec![step("the change", &now)],
            today: Day::from_unix_days(20_809),
            based: BTreeSet::new(),
        };
        for finding in crate::check_history(crate::CHANGE_RULES, &history).findings {
            prop_assert!(
                finding.path == "ci/a.tsv" || finding.path == "ci/",
                "{}",
                finding
            );
        }
    }
}

/// State transition over a line of commits (archreview-r47 R47-3): a
/// row granted on the base, taken out by one commit and put back by a
/// later one wider under the same grant, is a rise the grant was not
/// given for; a list taken out and put back with a breach more is
/// judged against the base's list. The oracle is C-LISTS-2's statement,
/// that a grant is given for what it comes with and a list only falls.
/// Verifies: C-LISTS-2
#[test]
fn a_grant_is_not_given_again_by_a_row_taken_out_and_put_back() {
    let step = |name: &str, list: Option<&str>| {
        let mut tree = Tree::new();
        tree.insert(
            "docs/QUESTIONS.md",
            "| ID | Answer |\n|---|---|\n| Q-1 | granted for `ci/a.tsv` |\n",
        );
        tree.insert("ci/b.tsv", "# kind: data\n# columns:\tpath\twhy\nx\twhy\n");
        if let Some(list) = list {
            tree.insert("ci/a.tsv", list);
        }
        crate::Step {
            name: name.to_owned(),
            tree,
            day: Some(Day::written("2026-12-22").expect("a day")),
        }
    };
    let said = |steps: Vec<crate::Step>| -> Vec<String> {
        let base = step(
            "the base",
            Some(&figures([(0, 1, 2, true), (1, 1, 1, false)])),
        );
        let history = crate::History {
            start: Some(base.clone()),
            base,
            steps,
            today: Day::written("2026-12-22").expect("a day"),
            based: BTreeSet::new(),
        };
        crate::check_history(&[BASE], &history)
            .findings
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let found = said(vec![
        step("first", Some(&figures([(1, 1, 1, false)]))),
        step(
            "second",
            Some(&figures([(0, 1, 5, true), (1, 1, 1, false)])),
        ),
    ]);
    for says in [
        "crates/c1/src/x0.rs is a breach the list before had not",
        "raises the lines of crates/c1 from 1 to 6",
    ] {
        assert!(
            found.iter().any(|finding| finding.contains(says)
                && finding.ends_with("-- by second, against first (C-LISTS-2, \u{a7}10)")),
            "{says}: {found:?}"
        );
    }
    let found = said(vec![
        step("first", None),
        step(
            "second",
            Some(&figures([
                (0, 1, 2, true),
                (1, 1, 1, false),
                (2, 2, 0, false),
            ])),
        ),
    ]);
    assert!(
        found.iter().any(|finding| finding.starts_with(
            "ci/a.tsv:5:0: crates/c2/src/x2.rs is a breach the list before had not"
        )),
        "{found:?}"
    );
}

/// State transition over a line of commits (toolsgrammar2's review,
/// finding 4, the coordinator's ruling (c)): a debt row of a list of
/// data renamed in its subject, its keyed columns kept, is the same
/// debt, and so is one renamed in a keyed column alone, its subject
/// kept, in a change of its own; renamed in its subject by one commit
/// and in a keyed column by the next, each step passes against the tree
/// before it, and the change as a whole, judged against its base, finds
/// a breach the list before had not. The oracle is C-LISTS-2's
/// statement: a subject renamed keeps its debt and its keyed columns, a
/// keyed column changed widens only a row that excepts a whole, and no
/// way through the trees in between leaves more than the base held.
/// Verifies: C-LISTS-2
#[test]
fn a_debt_renamed_a_part_at_a_time_is_judged_whole_against_its_base() {
    let list = |generator: &str, held: &str| {
        format!(
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[unmarked:]\t[held:]\twhy\n\
             ci/a.lock\t{generator}\tci/a\tunmarked: the format's header\theld: {held}\t\
             until: 2027-01-31\trow: M0.173\tthe pins\n"
        )
    };
    let step = |name: &str, generator: &str, held: &str| {
        let mut tree = Tree::new();
        tree.insert("ci/g.tsv", list(generator, held));
        crate::Step {
            name: name.to_owned(),
            tree,
            day: Some(Day::written("2026-12-29").expect("a day")),
        }
    };
    let said_from = |base: crate::Step, steps: Vec<crate::Step>| -> Vec<String> {
        let history = crate::History {
            start: Some(base.clone()),
            base,
            steps,
            today: Day::written("2026-12-29").expect("a day"),
            based: BTreeSet::new(),
        };
        crate::check_history(&[BASE], &history)
            .findings
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let said = |steps: Vec<crate::Step>| {
        said_from(
            step(
                "the base",
                "cargo xtask oracles pin",
                "cargo xtask oracles lay",
            ),
            steps,
        )
    };
    assert_eq!(
        said(vec![step(
            "the subject",
            "cargo xtask oracle update",
            "cargo xtask oracles lay",
        )]),
        Vec::<String>::new()
    );
    assert_eq!(
        said(vec![
            step(
                "first",
                "cargo xtask oracle update",
                "cargo xtask oracles lay"
            ),
            step(
                "second",
                "cargo xtask oracle update",
                "cargo xtask build oracles"
            ),
        ]),
        [
            "ci/g.tsv:3:0: ci/a.lock cargo xtask oracle update ci/a is a breach the list \
             before had not: end a breach instead, or cite the owner's grant beside it, \
             granted: Q-<n>, a settled question that names ci/g.tsv and that the list cites \
             nowhere else -- by the change as a whole, against the base (C-LISTS-2, \u{a7}10)"
        ]
    );
    // The change of its own after the subject's: `held:` alone.
    assert_eq!(
        said_from(
            step(
                "the base",
                "cargo xtask oracle update",
                "cargo xtask oracles lay",
            ),
            vec![step(
                "the keyed column",
                "cargo xtask oracle update",
                "cargo xtask build oracles",
            )],
        ),
        Vec::<String>::new()
    );
}

/// State transition over three commits (archreview-r47 R47-3): a
/// commit that leaves a list's declaration unread, and a later one
/// that mends it with a breach more, is judged against the list as the
/// base declares it -- not as a list new as a whole, whose rows are
/// debts the rule does not ask about. The oracle is C-LISTS-2's
/// statement, that a list only shrinks commit by commit.
/// Verifies: C-LISTS-2
#[test]
fn a_commit_that_breaks_a_list_is_no_way_past_it_for_the_next_that_mends_it_wider() {
    // Beside another list, which the tree keeps declaring throughout.
    let step = |name: &str, list: &str| {
        let mut tree = Tree::new();
        tree.insert("ci/a.tsv", list);
        tree.insert("ci/b.tsv", "# kind: data\n# columns:\tpath\twhy\nx\twhy\n");
        crate::Step {
            name: name.to_owned(),
            tree,
            day: Some(Day::written("2026-12-22").expect("a day")),
        }
    };
    let kept = figures([(0, 1, 2, false), (1, 1, 1, false)]);
    let base = step("the base", &kept);
    let history = crate::History {
        start: Some(base.clone()),
        base,
        steps: vec![
            step(
                "broken",
                &kept.replace("# kind: exceptions", "# kind: unknown"),
            ),
            step(
                "mended",
                &figures([(0, 1, 2, false), (1, 1, 1, false), (2, 2, 3, false)]),
            ),
        ],
        today: Day::written("2026-12-22").expect("a day"),
        based: BTreeSet::new(),
    };
    let found: Vec<String> = crate::check_history(&[BASE], &history)
        .findings
        .iter()
        .map(ToString::to_string)
        .collect();
    for says in [
        "ci/a.tsv:5:0: crates/c2/src/x2.rs is a breach the list before had not",
        "ci/a.tsv:5:0: raises the lines of crates/c2 from 0 to 3 against the tree before",
    ] {
        assert!(
            found.iter().any(|finding| finding.starts_with(says)
                && finding.ends_with("-- by mended, against broken (C-LISTS-2, \u{a7}10)")),
            "{says}: {found:?}"
        );
    }
}

/// What [`BASE`] finds over a history from the base `base` through
/// `steps`, each a name and its tree's lists, on 2026-12-22.
fn judged(base: &[(&str, &str)], steps: &[(&str, &[(&str, &str)])]) -> Vec<String> {
    let step = |name: &str, lists: &[(&str, &str)]| {
        let mut tree = Tree::new();
        for (path, text) in lists {
            tree.insert(*path, *text);
        }
        crate::Step {
            name: name.to_owned(),
            tree,
            day: Some(Day::written("2026-12-22").expect("a day")),
        }
    };
    let base = step("the base", base);
    let history = crate::History {
        start: Some(base.clone()),
        base,
        steps: steps
            .iter()
            .map(|(name, lists)| step(name, lists))
            .collect(),
        today: Day::written("2026-12-22").expect("a day"),
        based: BTreeSet::new(),
    };
    crate::check_history(&[BASE], &history)
        .findings
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// Whether `found` holds a finding that starts with `says` and ends
/// with `by`.
fn holds(found: &[String], says: &str, by: &str) -> bool {
    found
        .iter()
        .any(|finding| finding.starts_with(says) && finding.ends_with(by))
}

/// State transition over two commits, an attack on the last day: a
/// commit that writes a debt's day as no day, and the next that writes
/// a day later than the base's. Each step alone compares no two days;
/// the change as a whole, judged against its base, moves the day. The
/// oracle is C-LISTS-2's statement, that a later day is the owner's to
/// grant, held of the change as of each commit.
/// Verifies: C-LISTS-2
#[test]
fn a_change_is_judged_as_a_whole_against_its_base_besides_each_commit() {
    let kept = figures([(0, 1, 2, false)]);
    let soon = kept.replace("until: 2027-01-31", "until: soon");
    let later = kept.replace("until: 2027-01-31", "until: 2027-03-01");
    let found = judged(
        &[("ci/a.tsv", &kept)],
        &[
            ("first", &[("ci/a.tsv", &soon)]),
            ("second", &[("ci/a.tsv", &later)]),
        ],
    );
    assert!(
        holds(
            &found,
            "ci/a.tsv:3:0: moves the last day of crates/c1/src/x0.rs from 2027-01-31 to \
             2027-03-01 against the list before",
            "-- by the change as a whole, against the base (C-LISTS-2, \u{a7}10)"
        ),
        "{found:?}"
    );
    // A change that keeps to the base as a whole, and to each commit,
    // says nothing of it.
    let earlier = kept.replace("until: 2027-01-31", "until: 2027-01-20");
    assert_eq!(
        judged(
            &[("ci/a.tsv", &kept)],
            &[
                ("first", &[("ci/a.tsv", &earlier)]),
                ("second", &[("ci/a.tsv", &earlier)])
            ],
        ),
        Vec::<String>::new()
    );
}

/// State transition over two commits, an attack through a day that is
/// no day: the commit that writes a debt's last day as text no day
/// reads is found itself, so that no later commit moves the day from
/// nothing. The oracle is C-LISTS-2's statement, that a debt's day only
/// moves earlier but by the owner's grant.
/// Verifies: C-LISTS-2
#[test]
fn a_last_day_written_as_no_day_is_found_where_it_is_written() {
    let kept = figures([(0, 1, 2, false)]);
    let soon = kept.replace("until: 2027-01-31", "until: soon");
    let later = kept.replace("until: 2027-01-31", "until: 2027-03-01");
    let found = judged(
        &[("ci/a.tsv", &kept)],
        &[
            ("first", &[("ci/a.tsv", &soon)]),
            ("second", &[("ci/a.tsv", &later)]),
        ],
    );
    assert!(
        holds(
            &found,
            "ci/a.tsv:3:0: writes the last day of crates/c1/src/x0.rs as `soon`, which is no \
             day, where the list before ends it on 2027-01-31",
            "-- by first, against the base (C-LISTS-2, \u{a7}10)"
        ),
        "{found:?}"
    );
}

/// State transition over two commits, an attack on a crate's sum: one
/// commit moves a list's figure to a new list and takes the first out;
/// the next puts the first back from the base -- or one commit takes
/// the list out and the next writes its figure into another. The list put back is
/// compared as the base held it, but the sum before is what the tree
/// before reached: the crate's figure doubled is found where it
/// doubled. The oracle is C-LISTS-2's statement, that a figure summed
/// over its lists only falls but by the owner's grant.
/// Verifies: C-LISTS-2
#[test]
fn a_list_put_back_from_the_base_raises_no_sum_the_tree_before_did_not_reach() {
    let a = figures([(0, 1, 10, false)]);
    let b = "# kind: exceptions\n# columns:\tpath\t#lines\twhy\n\
             crates/c1/src/y0.rs\t10\tuntil: 2027-01-31\trow: M0.8\twhy\n";
    let found = judged(
        &[("ci/a.tsv", &a)],
        &[
            ("first", &[("ci/b.tsv", b)]),
            ("second", &[("ci/a.tsv", &a), ("ci/b.tsv", b)]),
        ],
    );
    assert!(
        holds(
            &found,
            "ci/a.tsv:3:0: raises the lines of crates/c1 from 10 to 20 against the tree before",
            "-- by second, against first (C-LISTS-2, \u{a7}10)"
        ),
        "{found:?}"
    ); // The list taken out, and its figure written into another while
    // the step still lacks it: the base's list counts to no sum.
    let found = judged(
        &[("ci/a.tsv", &a)],
        &[
            ("first", &[("ci/c.tsv", &figures([]))]),
            ("second", &[("ci/b.tsv", b), ("ci/c.tsv", &figures([]))]),
        ],
    );
    assert!(
        holds(
            &found,
            "ci/b.tsv:3:0: raises the lines of crates/c1 from 0 to 10 against the tree before",
            "-- by second, against first (C-LISTS-2, \u{a7}10)"
        ),
        "{found:?}"
    );
}

/// Equivalence partitioning over the files of `ci/`: a list whose
/// declaration reads, one whose declaration does not, none, and a file
/// that is no list, which reads as it is. The oracle is what C-LISTS-2
/// reads of a list, its declaration.
/// Verifies: C-LISTS-2
#[test]
fn a_file_of_ci_reads_as_the_rule_reads_it() {
    let read: Vec<bool> = [
        (
            "ci/a.tsv",
            Some("# kind: data\n# columns:\tpath\twhy\nx\twhy\n"),
        ),
        ("ci/a.tsv", Some("# kind: unknown\n")),
        ("ci/a.tsv", None),
        ("ci/run-all.sh", Some("# kind: unknown\n")),
        ("ci/nested/a.tsv", Some("# kind: unknown\n")),
    ]
    .iter()
    .map(|(path, text)| {
        let mut tree = Tree::new();
        if let Some(text) = text {
            tree.insert(*path, *text);
        }
        reads(&tree, path)
    })
    .collect();
    assert_eq!(read, [true, false, false, true, true]);
}

/// Partition: a path of a crate counts to the crate, any other to its
/// first part.
/// Verifies: C-LISTS-2
#[test]
fn a_figure_counts_to_its_crate() {
    assert_eq!(crate_of("crates/atomos-a/src/x.rs"), "crates/atomos-a");
    assert_eq!(crate_of("crates/atomos-a"), "crates/atomos-a");
    // After the move, the crate under its place.
    assert_eq!(
        crate_of("crates/foundation/atomos-a/src/x.rs"),
        "crates/foundation/atomos-a"
    );
    assert_eq!(
        crate_of("crates/desktop/apps/clocks/atomos-a/tests/x.rs"),
        "crates/desktop/apps/clocks/atomos-a"
    );
    assert_eq!(crate_of("fuzz/targets/x.rs"), "fuzz");
    assert_eq!(crate_of("x"), "x");
}

/// Partition: a crate is one by its name on both sides of the move --
/// flat, placed, and renamed by a declaration -- and anything else by
/// its first part.
/// Verifies: C-LISTS-2
#[test]
fn a_figure_counts_to_its_crate_by_its_name_across_the_move() {
    let renames: std::collections::BTreeMap<String, String> =
        [("atomos-a".to_owned(), "atomos-alpha".to_owned())].into();
    for (path, named) in [
        ("crates/atomos-b/src/x.rs", "atomos-b"),
        ("crates/foundation/atomos-b/src/x.rs", "atomos-b"),
        ("crates/atomos-a/src/x.rs", "atomos-alpha"),
        ("crates/foundation/atomos-alpha/src/x.rs", "atomos-alpha"),
        ("fuzz/targets/x.rs", "fuzz"),
    ] {
        assert_eq!(crate_named(path, &renames), named, "{path}");
    }
}

/// The rules' messages say what to do, whole: the oracle is CONTRIBUTING
/// §10's account of each failure and its remedy, read on one breaker of
/// each rule.
/// Verifies: C-LISTS-1, C-LISTS-2
#[test]
fn a_finding_says_what_is_wrong_and_what_to_do() {
    let found = |rule: &crate::ChangeRule, name: &str| {
        let pair = rule
            .breakers
            .iter()
            .find(|pair| pair.name == name)
            .unwrap_or_else(|| panic!("no breaker '{name}'"));
        crate::check_history(&[*rule], &pair.history().expect("a day"))
            .findings
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        found(&ROWS, "a debt one day past the horizon"),
        [
            "ci/a.tsv:3:0: a.rs stands until 2027-03-23, more than 3 calendar months after \
          2026-12-22, the day it was written: a debt of this list ends soon after it is \
          written -- set until: from 2026-12-22 to 2027-03-22 -- by the change, against the \
          base (C-LISTS-1, \u{a7}10)"
        ]
    );
    assert_eq!(
        found(&BASE, "a crate's lines risen in a list of their own"),
        [
            "ci/a.tsv:3:0: raises the lines of crates/a from 1 to 2 against the tree before, summed \
          over every list that counts them, 0 of them granted: lower them, or cite the owner's \
          grant on the rows that raise them, granted: Q-<n>, a settled question that names \
          their list and that it cites nowhere else -- by the change, against the base \
          (C-LISTS-2, \u{a7}10)"
        ]
    );
}

/// Decision table over a row the obsolete list gains or changes: under
/// a decision still open on the base, under none, or its last day moved
/// later, it is found; under the owner's settled or registered
/// decision, no grant cited, it passes -- his rule grants each row
/// (Q-657, D-20261224-1413-4).
/// Verifies: REQ-CI-618
#[test]
fn the_obsolete_list_grows_by_the_owner_s_decision_its_row_names() {
    let found = |pairs: &[crate::Pair], name: &str| {
        let pair = pairs
            .iter()
            .find(|pair| pair.name == name)
            .unwrap_or_else(|| panic!("no case '{name}'"));
        crate::check_history(&[BASE], &pair.history().expect("a day"))
            .findings
            .iter()
            .map(|finding| (finding.path.clone(), finding.line))
            .collect::<Vec<_>>()
    };
    for breaker in [
        "a row of the obsolete list whose last day moves later under its decision",
        "a row of the obsolete list under no decision of the owner's",
        "a row of the obsolete list under a decision still open on the base",
    ] {
        assert_eq!(
            found(BASE.breakers, breaker),
            [("ci/obsolete.tsv".to_owned(), 3)],
            "{breaker}"
        );
    }
    assert_eq!(
        found(
            BASE.passers,
            "the obsolete list grown by rows under the owner's decisions, no grant cited"
        ),
        Vec::<(String, usize)>::new()
    );
}

/// What [`ROWS`] finds of a change of one commit, written on `written`,
/// that writes `list` as `ci/a.tsv` on a base that holds `base` there,
/// judged on `today`.
fn rows_of(base: &str, list: &str, written: &str, today: &str) -> Vec<String> {
    let day = |text: &str| Day::written(text).expect("a day");
    let step = |name: &str, list: &str, on: &str| {
        let mut tree = Tree::new();
        tree.insert("ci/a.tsv", list);
        tree.insert(
            "docs/planning/roadmap.md",
            "| ID | Item | Days | Done | Source |\n|---|---|---|---|---|\n| M0.8 | x | 1 | 0 | x |\n",
        );
        crate::Step {
            name: name.to_owned(),
            tree,
            day: Some(day(on)),
        }
    };
    let base = step("the base", base, "2026-11-01");
    let history = crate::History {
        start: Some(base.clone()),
        base,
        steps: vec![step("the commit", list, written)],
        today: day(today),
        based: std::collections::BTreeSet::new(),
    };
    crate::check_history(&[ROWS], &history)
        .findings
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// A list of `ci/` of one debt of `a.rs`, its last day `until`.
fn one(until: &str) -> String {
    format!("# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: {until}\trow: M0.8\twhy\n")
}

/// Boundary values over the horizon, from the day of the commit that
/// writes a last day, judged on many days of the run (decision 0412
/// point 6): a commit of 2026-12-01 may write 2026-12-01 to 2027-03-01,
/// three calendar months later, and never 2026-11-30 nor 2027-03-02,
/// whether the run is on the commit's day,
/// weeks later or after the day itself has passed; a commit whose
/// author's day is ahead of the run is judged on the run's day; a day
/// the commit keeps from the base is not judged again. The oracle is
/// C-LISTS-1's statement in CONTRIBUTING §10.
/// Verifies: C-LISTS-1
#[test]
fn a_last_day_is_held_to_the_horizon_of_the_day_its_commit_was_written_whatever_the_run_s() {
    let empty = "# kind: exceptions\n# columns:\tpath\twhy\n";
    let refused = "ci/a.tsv:3:0: a.rs stands until 2027-03-02, more than 3 calendar months \
                   after 2026-12-01, the day it was written: a debt of this list ends soon \
                   after it is written -- set until: from 2026-12-01 to 2027-03-01 -- by the \
                   commit, against the base (C-LISTS-1, \u{a7}10)";
    let before = "ci/a.tsv:3:0: a.rs stands until 2026-11-30, before 2026-12-01, the day it \
                  was written: a debt ends on the day it is written or after it, never before \
                  -- set until: from 2026-12-01 to 2027-03-01 -- by the commit, against the \
                  base (C-LISTS-1, \u{a7}10)";
    for today in ["2026-12-01", "2027-01-15", "2027-03-01", "2027-06-01"] {
        assert_eq!(
            rows_of(empty, &one("2027-03-01"), "2026-12-01", today),
            Vec::<String>::new(),
            "{today}"
        );
        assert_eq!(
            rows_of(empty, &one("2027-03-02"), "2026-12-01", today),
            [refused],
            "{today}"
        );
        assert_eq!(
            rows_of(empty, &one("2026-12-01"), "2026-12-01", today),
            Vec::<String>::new(),
            "{today}"
        );
        assert_eq!(
            rows_of(empty, &one("2026-11-30"), "2026-12-01", today),
            [before],
            "{today}"
        );
    }
    // Kept from the base, its day long past the commit's.
    assert_eq!(
        rows_of(
            &one("2026-11-15"),
            &one("2026-11-15"),
            "2026-12-01",
            "2027-06-01"
        ),
        Vec::<String>::new()
    );
    // An author's day ahead of the run's: the run's day counts.
    assert!(
        rows_of(empty, &one("2027-03-10"), "2026-12-30", "2026-12-01")[0]
            .contains("more than 3 calendar months after 2026-12-01, the day it was written"),
    );
    // Kept from the base, however far ahead of the commit's day.
    assert_eq!(
        rows_of(
            &one("2027-06-01"),
            &one("2027-06-01"),
            "2026-12-01",
            "2026-12-01"
        ),
        Vec::<String>::new()
    );
    // The same subject dated anew is written by the commit.
    assert_eq!(
        rows_of(
            &one("2027-03-01"),
            &one("2027-03-02"),
            "2026-12-01",
            "2027-06-01"
        ),
        [refused]
    );
}

/// Boundary values over the run's day against each debt's last day, and
/// equivalence partitions over the lists: a debt is expired from the day
/// after its last, in every list the rules read -- the one the owner's
/// question leaves open and the obsolete tests' among them -- and a list
/// whose declaration does
/// not read, a grant, and a last day that is no day are no expiry (each
/// C-LISTS-1's in every stage). The oracle is decision 0412 point 6 and
/// CONTRIBUTING §10: the landing and the release refuse a debt past its
/// day.
/// Verifies: REQ-CI-6170
#[test]
fn a_debt_is_expired_from_the_day_after_its_last() {
    let mut tree = Tree::new();
    tree.insert(
        "ci/a.tsv",
        "# kind: exceptions\n# columns:\tpath\twhy\n\
         a.rs\tuntil: 2026-12-21\trow: M0.8\twhy\n\
         b.rs\tuntil: 2026-12-22\trow: M0.8\twhy\n\
         c.rs\tgranted: Q-1\twhy\n\
         d.rs\tuntil: 2026-02-30\trow: M0.8\twhy\n",
    );
    tree.insert(
        "ci/coverage-gaps.tsv",
        "# kind: exceptions\n# columns:\tpath\t#lines\ne.rs\t3\tuntil: 2026-12-01\trow: M0.8\n",
    );
    tree.insert(
        "ci/obsolete.tsv",
        "# kind: exceptions\n# columns:\tkind\tname\tdecision\twhy\n\
         test\ta/lib/a/t\tQ-1\tuntil: 2026-12-20\trow: M0.8\tgranted: Q-2\twhy\n",
    );
    tree.insert("ci/unread.tsv", "x.rs\tuntil: 2026-12-01\trow: M0.8\twhy\n");
    let today = Day::written("2026-12-22").expect("a day");
    let found = super::expired(&tree, today);
    assert_eq!(
        found
            .iter()
            .map(|expired| (
                expired.path.as_str(),
                expired.line,
                expired.until.to_string()
            ))
            .collect::<Vec<_>>(),
        [
            ("ci/a.tsv", 3, "2026-12-21".to_owned()),
            ("ci/coverage-gaps.tsv", 3, "2026-12-01".to_owned()),
            ("ci/obsolete.tsv", 3, "2026-12-20".to_owned())
        ]
    );
    assert_eq!(
        found[0].to_string(),
        "ci/a.tsv:3: a.rs expired on 2026-12-21: end the breach and take the row off -- a \
         later day is the owner's to grant (granted: Q-<n>)"
    );
    assert_eq!(
        super::expired(&tree, Day::written("2026-12-01").expect("a day")),
        Vec::new()
    );
    assert_eq!(super::expired(&Tree::new(), today), Vec::new());
}

/// Boundary: a debt is said from fourteen days before its last day to
/// that day, and no other row is.
/// Verifies: C-LISTS-1
#[test]
fn a_debt_is_said_in_its_last_fourteen_days() {
    let mut tree = Tree::new();
    tree.insert(
        "ci/a.tsv",
        "# kind: exceptions\n# columns:\tpath\twhy\n\
         a.rs\tuntil: 2027-01-05\trow: M0.8\twhy\n\
         b.rs\tuntil: 2027-01-06\trow: M0.8\twhy\n\
         c.rs\tuntil: 2026-12-21\trow: M0.8\twhy\n\
         d.rs\tgranted: Q-1\twhy\n",
    );
    tree.insert("ci/coverage-gaps.tsv", "a\tb\tc\td\n");
    let today = Day::written("2026-12-22").expect("a day");
    assert_eq!(
        ending(&tree, today),
        ["ci/a.tsv:3: a.rs ends on 2027-01-05: its row M0.8 is to end it before"]
    );
    assert_eq!(ending(&Tree::new(), today), Vec::<String>::new());
}

/// A register's row as its crate writes it into its list: its subject's
/// number, its last day in days from the run's, the roadmap row that
/// ends it ([`REGISTER_ROWS`]) and the question it cites, if any
/// ([`REGISTER_GRANTS`]).
type Entry = (u8, i64, usize, usize);

/// The roadmap rows a register's row may name: open, open at the last
/// share short of built, built, dropped, merged into the first,
/// superseded by it.
const REGISTER_ROWS: [&str; 6] = ["M0.1", "M0.2", "M0.3", "M0.4", "M0.5", "M0.6"];

/// What a register's row may cite: nothing, the settled question that
/// names its list, a settled one that names another list, an open one
/// that names it.
const REGISTER_GRANTS: [Option<&str>; 4] = [None, Some("Q-1"), Some("Q-2"), Some("Q-3")];

/// The list a register writes, `ci/cryptography-planned.tsv`'s form:
/// the generator's mark and declaration, then a row for each entry, its
/// reason its subject's own so that no row takes another's place.
fn register(entries: &[Entry], today: Day) -> String {
    entries.iter().fold(
        "# @generated\n# kind: exceptions\n# columns:\tpurpose\twhy\n".to_owned(),
        |text, (subject, days, row, grant)| {
            let grant = REGISTER_GRANTS[*grant]
                .map_or_else(String::new, |grant| format!("\tgranted: {grant}"));
            text + &format!(
                "P{subject}\tuntil: {}\trow: {}{grant}\twhy of P{subject}\n",
                today.plus(*days),
                REGISTER_ROWS[*row]
            )
        },
    )
}

/// The specification of C-LISTS-1 and C-LISTS-2 over a register's
/// list, written from CONTRIBUTING §10 and not from the rules: the
/// indices of `now`'s entries that fail against `base`'s, the change
/// written on the run's day. One fails whose row is built or closed,
/// that cites an open question, or whose last day the change writes --
/// its subject and day not the base's -- more than three calendar
/// months after the day it was written (2026-12-22's three months,
/// 2027-03-22, 90 days); one past its day does not, which the landing
/// judges; and, unless it cites the question that names its list,
/// settled on the base (`settled`) and that the base's list cites
/// nowhere, one whose subject the base has not, or whose last day is
/// later or row another than the base's.
fn failing(base: &[Entry], now: &[Entry], settled: bool) -> BTreeSet<usize> {
    let cited: BTreeSet<usize> = base.iter().map(|entry| entry.3).collect();
    now.iter()
        .enumerate()
        .filter(|(_, (subject, days, row, grant))| {
            let granted = *grant == 1 && settled && !cited.contains(&1);
            let written = !base
                .iter()
                .any(|entry| entry.0 == *subject && entry.1 == *days);
            let own = (written && !(0..=90).contains(days)) || *row >= 2 || *grant == 3;
            let widened = match base.iter().find(|entry| entry.0 == *subject) {
                None => true,
                Some((_, was_days, was_row, _)) => days > was_days || row != was_row,
            };
            own || (widened && !granted)
        })
        .map(|(index, _)| index)
        .collect()
}

/// Entries with distinct subjects, as a register's are.
fn entries() -> impl Strategy<Value = Vec<Entry>> {
    proptest::collection::vec((0_u8..8, -3_i64..96, 0_usize..6, 0_usize..4), 0..6).prop_map(
        |mut entries| {
            let mut seen = BTreeSet::new();
            entries.retain(|entry| seen.insert(entry.0));
            entries
        },
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Property (model-based, over the registers' lists): for a
    /// register's list on the base and in the change -- rows kept,
    /// taken off, added, dated earlier or later, tied to another row,
    /// granted or not, by a question settled on the base or only by the
    /// change -- the rows the lists' rules find are exactly the rows the
    /// specification says fail ([`failing`]).
    /// Verifies: C-LISTS-1, C-LISTS-2
    #[test]
    fn a_register_s_list_fails_where_the_specification_says(
        base in entries(),
        now in entries(),
        settled in any::<bool>(),
    ) {
        let today = Day::written("2026-12-22").expect("a day");
        let tree = |entries: &[Entry], settled: bool| {
            let mut tree = Tree::new();
            tree.insert("ci/cryptography-planned.tsv", register(entries, today).as_bytes());
            tree.insert(
                "docs/planning/roadmap.md",
                "| ID | Item | Days | Done | Source |\n|---|---|---|---|---|\n\
                 | M0.1 | open | 1 | 0 | x |\n| M0.2 | open | 1 | 89 | x |\n\
                 | M0.3 | built | 1 | 90 | x |\n\
                 | M0.4 | **Dropped 2026-12-20** (owner): gone | 0 | 0 | x |\n\
                 | M0.5 | **Merged 2026-12-21** into M0.1: one block | 0 | 0 | x |\n\
                 | M0.6 | **Superseded 2026-12-21** by M0.1 (owner) | 0 | 0 | x |\n"
                    .as_bytes(),
            );
            let first = if settled { "granted" } else { "**Open -- asked**" };
            tree.insert(
                "docs/QUESTIONS.md",
                format!(
                    "| ID | Answer |\n|---|---|\n\
                     | Q-1 | {first} for `ci/cryptography-planned.tsv` |\n\
                     | Q-2 | granted for `ci/a.tsv` |\n\
                     | Q-3 | **Open -- for `ci/cryptography-planned.tsv`** |\n"
                )
                .as_bytes(),
            );
            tree
        };
        // The owner's grants are read in the change's base; the rules'
        // comparisons hold the one step, and what they hold of the last
        // tree is held on the run's day.
        let (before, last) = (tree(&base, settled), tree(&now, true));
        let change = Change {
            before: &before,
            parent: &before,
            tree: &last,
            grants: &before,
            earlier: &[&before],
            today,
            written: Some(today),
        };
        let rules = [ROWS, BASE];
        let grown = rules
            .iter()
            .filter_map(|rule| rule.compared)
            .flat_map(|compared| (compared.grown)(&change));
        let held = rules
            .iter()
            .filter_map(|rule| rule.held)
            .flat_map(|held| {
                held(&crate::LastTree {
                    tree: &last,
                    base: &before,
                    based: &BTreeSet::new(),
                    today,
                })
            });
        let found: BTreeSet<usize> = grown
            .chain(held)
            .map(|finding| {
                prop_assert_eq!(&finding.path, "ci/cryptography-planned.tsv");
                prop_assert!(finding.line >= 4, "{}", finding);
                Ok(finding.line - 4)
            })
            .collect::<Result<_, _>>()?;
        prop_assert_eq!(found, failing(&base, &now, settled));
    }
}
