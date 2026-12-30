// SPDX-License-Identifier: Apache-2.0

//! The tests of the quarantine: its reading, its signatures, its
//! transitions, and its two rules at their boundaries, each against
//! decision 0259 §9's text as the oracle.

#![cfg(test)]

use std::collections::BTreeSet;

use proptest::prelude::*;

use super::{
    Captured, Entry, GUARDED, HORIZON_DAYS, INTRODUCED, LEDGER, LIST, Listed, MENDED_AFTER, PROOF,
    SECURITY_PLACES, Standing, grown, guarded, is_normal, normalised, proven as held, read,
    signature, standing, unguarded, unlined,
};
use crate::lists::debt::Debt;
use crate::lists::identity::{Identity, TestIdentity};
use crate::{Change, Day, Finding, History, LastTree, Step, Tree, check_history};

/// What C-QUARANTINE-2 finds in `tree` judged as its own base, on
/// 2026-12-23: its flaky rows alone, every landed row the base's.
fn unguarded_in(tree: &Tree) -> Vec<Finding> {
    unguarded(&LastTree {
        tree,
        base: tree,
        based: &BTreeSet::new(),
        paths: None,
        today: day("2026-12-23"),
    })
}

/// The quarantine's header.
const HEADER: &str = "# kind: exceptions\n# columns:\ttest\tsignature\t[kind:]\t[class:]\t[verifies:]\t\
                      [measures:]\t[failed:]\t[runs:]\t[condition:]\t[captured:]\t[owner:]\t[entered:]\twhy\n";

/// The ledger's header.
const LEDGER_HEADER: &str = "# kind: data\n# columns:\ttest\tsignature\tentered\twhy\n";

/// The commit the tests' captures ran on.
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

/// The signature of the tests' failure, in its normal form.
const CAUSE: &str = "src/window.rs:61: assertion failed: <n> windows";

/// A day written `YYYY-MM-DD`.
fn day(text: &str) -> Day {
    Day::written(text).expect("a day")
}

/// A row of the quarantine for `a_window_opens` of the signature
/// `signature`, `failed` failures in `runs` runs, entered on `entered` and
/// standing until `until`.
fn row(signature: &str, failed: u32, runs: u32, entered: &str, until: &str) -> String {
    format!(
        "atomos-files/test/window/browser::tests::a_window_opens\t{signature}\tkind: flaky\tfailed: {failed}\t\
         runs: {runs}\tcondition: stage 2 coverage\tcaptured: 0123456789abcdef0123456789abcdef01234567 gate-1.log gate-2.log\towner: \
         00-windowflakes\tentered: {entered}\tuntil: {until}\trow: M0.180\tgranted: Q-643\twhy\n"
    )
}

/// The ledger's row of `a_window_opens` for `signature`, entered on
/// `entered`.
fn entered(signature: &str, entered: &str) -> String {
    format!(
        "atomos-files/test/window/browser::tests::a_window_opens\t{signature}\t{entered}\tentered\n"
    )
}

/// A tree of the quarantine `rows` and the ledger `ledger`, each after its
/// header.
fn tree(rows: &[String], ledger: &[String]) -> Tree {
    let mut tree = Tree::new();
    tree.insert(LIST, format!("{HEADER}{}", rows.concat()));
    tree.insert(LEDGER, format!("{LEDGER_HEADER}{}", ledger.concat()));
    tree
}

/// What C-QUARANTINE-1 finds in `now` on `today`, and against `base`, the
/// tree before it.
fn proven(base: &Tree, now: &Tree, today: &str) -> Vec<String> {
    let change = Change {
        before: base,
        parent: base,
        tree: now,
        grants: base,
        earlier: &[base],
        today: day(today),
    };
    held(&LastTree {
        tree: now,
        base,
        based: &BTreeSet::new(),
        paths: None,
        today: day(today),
    })
    .into_iter()
    .chain(grown(&change))
    .map(|finding| finding.to_string())
    .collect()
}

/// What C-QUARANTINE-1 finds in one entry of `failed` failures in `runs`
/// runs, entered on `entered` and standing until `until`, its ledger row
/// beside it, judged on the day it entered.
fn judged(failed: u32, runs: u32, entered_on: &str, until: &str) -> Vec<String> {
    proven(
        &Tree::new(),
        &tree(
            &[row(CAUSE, failed, runs, entered_on, until)],
            &[entered(CAUSE, entered_on)],
        ),
        entered_on,
    )
}

/// An entry entered on `entered` and standing until `until`.
fn entry(entered_on: Day, until: Day) -> Entry {
    Entry {
        line: 3,
        test: TestIdentity::of("atomos-files/test/window/browser::tests::a_window_opens")
            .expect("a test"),
        signature: CAUSE.to_owned(),
        failed: 3,
        runs: 41,
        condition: "stage 2 coverage".to_owned(),
        captured: Captured {
            commit: COMMIT.to_owned(),
            failed: "gate-1.log".to_owned(),
            passed: "gate-2.log".to_owned(),
        },
        owner: "00-windowflakes".to_owned(),
        entered: entered_on,
        debt: Debt {
            until,
            row: "M0.180".to_owned(),
            granted: Some("Q-643".to_owned()),
        },
    }
}

/// Example: a row of the quarantine's grammar reads into its entry, each
/// field as written; the oracle is the grammar of decision 0259 §9 and
/// CONTRIBUTING §10, written out by hand.
/// Verifies: C-QUARANTINE-1
#[test]
fn a_row_reads_into_its_entry() {
    let text = format!(
        "{HEADER}\n{}",
        row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")
    );
    assert_eq!(
        read(&text),
        Ok(Listed {
            flaky: vec![Entry {
                line: 4,
                ..entry(day("2026-12-23"), day("2026-12-30"))
            }],
            landed: Vec::new(),
        })
    );
    let without_grant = text.replace("\tgranted: Q-643", "");
    let ungranted = read(&without_grant).expect("read");
    assert_eq!(ungranted.flaky[0].debt.granted, None);
    assert_eq!(read(HEADER), Ok(Listed::default()));
}

/// Partition over the ways a list is no quarantine: no declaration, a
/// declaration of other columns or of data, a row not of its columns, and
/// every field of a row missing at once; each error names its line and the
/// field, and how to write it. The oracle is CONTRIBUTING §10's grammar.
/// Verifies: C-QUARANTINE-1
#[test]
fn a_list_that_is_no_quarantine_says_each_place_that_does_not_read() {
    let wrong = |text: &str| match read(text) {
        Ok(read) => panic!("{text:?} read as {read:?}"),
        Err(wrong) => wrong,
    };
    assert_eq!(wrong("a\tb\n")[0].0, 0);
    assert!(
        wrong("# kind: data\n# columns:\ttest\tsignature\twhy\n")[0]
            .1
            .starts_with("declares another list than the quarantine")
    );
    // The former columns, which one identity replaced: said as such, and
    // never read (decision 0082).
    let former = HEADER.replace("\ttest\tsignature", "\tcrate\ttarget\ttest\tsignature");
    assert!(
        wrong(&format!(
            "{former}atomos-files\twindow\tbrowser::tests::a_window_opens\t{CAUSE}\twhy\n"
        ))[0]
            .1
            .starts_with(
                "declares the quarantine's former columns crate, target and test, which one test \
                 column replaced"
            )
    );
    assert!(
        wrong(&HEADER.replace("exceptions", "data"))[0]
            .1
            .starts_with("declares another list than the quarantine")
    );
    assert_eq!(
        wrong(&format!("{HEADER}a\t\tb\n")),
        [(
            3,
            "has an empty column: separate its columns by one tab each".to_owned()
        )]
    );
    let said: Vec<String> = wrong(&format!("{HEADER}atomos-a/lib-x/t\ts\twhy\n"))
        .into_iter()
        .map(|(line, why)| {
            assert_eq!(line, 3);
            why
        })
        .collect();
    for field in [
        "has no `entered:` column",
        "has no `kind:` column: write `kind: <flaky or landed>`",
        "has no `owner:` column",
        "has no last day: write `until: <YYYY-MM-DD>` before its why",
        "names no roadmap row that ends it",
        "names the test `atomos-a/lib-x/t`",
    ] {
        assert!(
            said.iter().any(|why| why.starts_with(field)),
            "{field}: {said:?}"
        );
    }
    // A flaky row lacks its proof's every column, each said; a kind the
    // list does not know is said as such.
    let flaky = wrong(&format!("{HEADER}atomos-a/lib-x/t\ts\tkind: flaky\twhy\n"));
    for field in [
        "has no `captured:` column",
        "has no `condition:` column",
        "has no `failed:` column",
        "has no `runs:` column",
    ] {
        assert!(
            flaky.iter().any(|(_, why)| why.starts_with(field)),
            "{field}: {flaky:?}"
        );
    }
    assert!(
        wrong(&format!("{HEADER}atomos-a/lib-x/t\ts\tkind: chance\twhy\n"))
            .iter()
            .any(|(_, why)| why
                == "`kind: chance` is no kind of the list's: write `kind: flaky` or `kind: landed`"),
    );
    let until = row(CAUSE, 3, 41, "2026-12-23", "2026-13-01").replace("runs: 41", "runs: -1");
    let said = wrong(&format!("{HEADER}{until}"));
    assert_eq!(
        said,
        [
            (
                3,
                "`runs: -1` is no whole number: write `runs: <n>`, digits".to_owned()
            ),
            (
                3,
                "`until: 2026-13-01` is no day of the calendar: write `until: <YYYY-MM-DD>` -- a \
                 quarantine is a debt, its last day and the roadmap row that mends it, and a grant \
                 alone holds no test out of a gate's way"
                    .to_owned()
            ),
        ]
    );
    let captured = row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")
        .replace("gate-1.log gate-2.log", "gate-1.log  gate-2.log");
    assert!(
        wrong(&format!("{HEADER}{captured}"))[0]
            .1
            .contains("is not a commit and two captures")
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Property: any text as the quarantine is read without a panic -- its
    /// entries, or each place that does not read, by a line of the text.
    /// Verifies: C-QUARANTINE-1
    #[test]
    fn any_text_is_read_without_a_panic(text in ".{0,400}", rows in "[a-z0-9:\t ./<>-]{0,300}") {
        for text in [text, format!("{HEADER}{rows}")] {
            if let Err(wrong) = read(&text) {
                let lines = text.lines().count();
                prop_assert!(wrong.iter().all(|(line, _)| *line <= lines), "{:?}", wrong);
            }
        }
    }

    /// Property (state transition, decision 0259 §9): an entry is in
    /// quarantine every day from its entry to its last day, expired every
    /// day after, and mended at 300 passes in a row on any day; 299 do not
    /// mend it.
    /// Verifies: C-QUARANTINE-1
    #[test]
    fn an_entry_stands_quarantined_then_expired_unless_mended(
        start in 18_000_i64..30_000,
        length in 0_i64..=HORIZON_DAYS,
        into in 0_i64..=HORIZON_DAYS,
        after in 1_i64..400,
        clean in 0_u32..MENDED_AFTER,
        mended in MENDED_AFTER..u32::MAX,
    ) {
        let entered_on = Day::from_unix_days(start);
        let until = entered_on.plus(length);
        let entry = entry(entered_on, until);
        let within = entered_on.plus(into.min(length));
        prop_assert_eq!(standing(&entry, within, clean), Standing::Quarantined);
        prop_assert_eq!(standing(&entry, until.plus(after), clean), Standing::Expired);
        for today in [within, until.plus(after)] {
            prop_assert_eq!(standing(&entry, today, mended), Standing::Mended);
        }
    }

    /// Property (idempotence): a text in its normal form is its own, and a
    /// signature is in its normal form; the oracle is the definition of a
    /// normal form.
    /// Verifies: C-QUARANTINE-1
    #[test]
    fn a_normal_form_is_its_own(
        text in ".{0,300}",
        shaped in "[0-9a-fA-F/ \t:.<>a-z\n-]{0,240}",
        site in "[a-z0-9/:.-]{0,60}",
    ) {
        for text in [&text, &shaped, &format!("{site}: {shaped}")] {
            let normal = normalised(text);
            prop_assert_eq!(normalised(&normal), normal.clone());
            prop_assert!(is_normal(&normal));
            prop_assert!(normal.chars().count() <= 160);
            prop_assert!(!normal.contains(['\n', '\t']));
            let signed = signature(&site, text);
            prop_assert!(is_normal(&signed), "{}", signed);
        }
    }

    /// Property (metamorphic): the same panic in two checkouts at different
    /// absolute paths, its message naming the checkout, has one signature,
    /// which names the file within its crate.
    /// Verifies: C-QUARANTINE-1
    #[test]
    fn a_panic_has_one_signature_wherever_it_is_checked_out(
        first in "/[a-z]{1,8}(/[a-z0-9.-]{1,8}){0,3}",
        second in "/[a-z]{1,8}(/[a-z0-9.-]{1,8}){0,3}",
        line in 1_u32..10_000,
        column in 1_u32..200,
        count in 0_u32..1_000,
    ) {
        let at = |checkout: &str| {
            signature(
                &format!("{checkout}/crates/atomos-files/src/window.rs:{line}:{column}"),
                &format!("assertion failed: {count} windows in {checkout}/target/x\nnext line"),
            )
        };
        prop_assert_eq!(at(&first), at(&second));
        prop_assert_eq!(
            at(&first),
            format!("src/window.rs:{line}: assertion failed: <n> windows in <path>")
        );
    }
}

/// Example and boundary over the normal form, each against its definition
/// in decision 0259 §9's terms (one cause, one signature): the site reduced
/// to its crate's file and line, the message's first line, numbers, long
/// hexadecimal runs and absolute paths written as their kinds, a site
/// beyond the crates kept absolute, the cut at 160 characters.
/// Verifies: C-QUARANTINE-1
#[test]
fn a_signature_is_the_site_within_its_crate_and_the_message_s_kinds() {
    assert_eq!(
        signature(
            "/home/x/tcc/atomos-y/crates/atomos-files/src/window.rs:61:9",
            "  assertion failed: 2 windows  \nleft: 3"
        ),
        "src/window.rs:61: assertion failed: <n> windows"
    );
    assert_eq!(
        signature(
            "crates/atomos-a/tests/window.rs:7",
            "hash deadbeef01 and cafe12, file /tmp/x.y:3\tnext"
        ),
        "tests/window.rs:7: hash <h> and cafe<n>, file <path> next"
    );
    // After the move, the crate's directory under its place is taken off
    // whole: the signature a row holds stays as it was.
    assert_eq!(
        signature(
            "/home/x/tcc/atomos-y/crates/desktop/apps/files/atomos-files/src/window.rs:61:9",
            "  assertion failed: 2 windows  \nleft: 3"
        ),
        "src/window.rs:61: assertion failed: <n> windows"
    );
    assert_eq!(
        signature("crates/foundation/atomos-a/tests/window.rs:7", "x"),
        "tests/window.rs:7: x"
    );
    // A crates directory within a crate, and a name that only ends in one.
    assert_eq!(
        signature("/a/crates/b/crates/c/src/d.rs:1:2", "x"),
        "src/d.rs:1: x"
    );
    assert_eq!(signature("/a/mycrates/b/src/d.rs:4:2", "x"), "<path> x");
    assert_eq!(signature("crates//x.rs:4", "x"), "crates//x.rs:4: x");
    assert_eq!(signature("src/a.rs:x:1", ""), "src/a.rs:x:<n>:");
    let long = "z".repeat(200);
    let said = signature("src/a.rs:1:1", &long);
    assert_eq!(said.chars().count(), 160);
    assert!(said.starts_with("src/a.rs:1: zzz"));
    assert_eq!(normalised(""), "");
    assert_eq!(normalised("  \u{e9} 1  \n2"), "\u{e9} <n>");
    assert!(is_normal(CAUSE));
    assert!(!is_normal("src/window.rs:61: 2 windows"));
}

/// Verifies: REQ-CI-781. Technique: boundary value analysis at its last
/// day -- six, seven and eight days after it entered. Oracle:
/// specification -- decision 0358: the last day is seven days after the
/// day it entered.
#[test]
fn an_entry_stands_seven_days_exactly() {
    assert_eq!(
        judged(3, 41, "2026-12-23", "2026-12-30"),
        Vec::<String>::new()
    );
    for until in ["2026-12-29", "2026-12-31"] {
        let found = judged(3, 41, "2026-12-23", until);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains(&format!(
                "stands until {until}, where it entered on 2026-12-23: its last day is 7 days \
                 after it entered"
            )),
            "{found:?}"
        );
    }
}

/// Verifies: REQ-CI-781. Technique: equivalence partitioning over a
/// proof -- a commit and two runs, a commit short of its digits, one in
/// upper case, no commit, one run written twice. Oracle: specification --
/// decision 0358: an entry's proof names the tree without the change it
/// ran on.
#[test]
fn a_proof_names_its_commit_and_two_runs() {
    let wrong = |text: &str| -> Vec<String> {
        read(text)
            .err()
            .unwrap_or_default()
            .into_iter()
            .map(|(_, why)| why)
            .collect()
    };
    let good = row(CAUSE, 3, 41, "2026-12-23", "2026-12-30");
    let entries = read(&format!("{HEADER}{good}")).expect("read").flaky;
    assert_eq!(
        entries[0].captured,
        Captured {
            commit: COMMIT.to_owned(),
            failed: "gate-1.log".to_owned(),
            passed: "gate-2.log".to_owned(),
        }
    );
    for proof in [
        "0123456789abcdef gate-1.log gate-2.log",
        "0123456789ABCDEF0123456789ABCDEF01234567 gate-1.log gate-2.log",
        "gate-1.log gate-2.log",
        "0123456789abcdef0123456789abcdef01234567 gate-1.log gate-1.log",
    ] {
        let bad = good.replace(
            &format!("captured: {COMMIT} gate-1.log gate-2.log"),
            &format!("captured: {proof}"),
        );
        let said = wrong(&format!("{HEADER}{bad}"));
        assert!(
            said.iter()
                .any(|why| why.contains("is not a commit and two captures")),
            "{proof}: {said:?}"
        );
    }
    assert!(super::is_commit(COMMIT));
    assert!(!super::is_commit(&COMMIT[1..]));
}

/// Boundary (decision 0259 §9: failing each time it is broken, not flaky;
/// a quarantine stands on proof): a test that failed every run is refused,
/// one that passed one run of them admitted, one that never failed refused.
/// Verifies: C-QUARANTINE-1
#[test]
fn a_test_in_quarantine_failed_and_passed() {
    assert_eq!(judged(41, 41, "2026-12-23", "2026-12-30").len(), 1);
    assert_eq!(judged(42, 41, "2026-12-23", "2026-12-30").len(), 1);
    assert_eq!(
        judged(40, 41, "2026-12-23", "2026-12-30"),
        Vec::<String>::new()
    );
    assert_eq!(
        judged(1, 2, "2026-12-23", "2026-12-30"),
        Vec::<String>::new()
    );
    let never = judged(0, 41, "2026-12-23", "2026-12-30");
    assert!(
        never.len() == 1 && never[0].contains("failed in none of its 41 runs"),
        "{never:?}"
    );
}

/// Boundary (decision 0259 §9: 300 passes in a row under the condition it
/// failed under, the rule of three): 299 leave it in quarantine, 300 mend
/// it.
/// Verifies: C-QUARANTINE-1
#[test]
fn three_hundred_passes_in_a_row_mend_a_test() {
    let entry = entry(day("2026-12-23"), day("2026-12-30"));
    let today = day("2026-12-24");
    assert_eq!(standing(&entry, today, 299), Standing::Quarantined);
    assert_eq!(standing(&entry, today, 300), Standing::Mended);
    assert_eq!(MENDED_AFTER, 300);
}

/// Boundary values of a cause's site: a line, none, a file that is no
/// relative path, and a message that names a line of its own. The oracle
/// is decision 0259 §9's "the same cause": the file and the message.
/// Verifies: C-QUARANTINE-1
#[test]
fn a_cause_is_its_file_and_message_without_its_line() {
    assert_eq!(
        unlined("src/window.rs:61: assertion failed: <n> windows"),
        "src/window.rs: assertion failed: <n> windows"
    );
    assert_eq!(
        unlined(&signature(
            "crates/atomos-files/src/window.rs:64:9",
            "assertion failed: 3 windows"
        )),
        unlined(CAUSE)
    );
    assert_eq!(unlined("-: boom"), "-: boom");
    assert_eq!(
        unlined("<path>: boom at a.rs:3: x"),
        "<path>: boom at a.rs:3: x"
    );
    assert_eq!(
        unlined("src/a.rs:1: at b.rs:2: x"),
        "src/a.rs: at b.rs:2: x"
    );
}

/// State transition (decision 0259 §9: not entered a second time for the
/// same cause): a test whose cause the ledger before holds is refused when
/// it enters again; for another cause it is admitted; an entry the list
/// before has already is no second entry.
/// Verifies: C-QUARANTINE-1
#[test]
fn a_cause_enters_the_quarantine_once() {
    let old = "src/window.rs:9: an old cause";
    let ledger = |rows: &[&str]| {
        let mut tree = Tree::new();
        tree.insert(LEDGER, format!("{LEDGER_HEADER}{}", rows.concat()));
        tree
    };
    let again = proven(
        &ledger(&[&entered(CAUSE, "2026-12-01")]),
        &tree(
            &[row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")],
            &[entered(CAUSE, "2026-12-01"), entered(CAUSE, "2026-12-23")],
        ),
        "2026-12-23",
    );
    // Re-entered, the cause is found twice: its ledger's second row, and
    // the row the ledger before already holds.
    assert_eq!(again.len(), 2, "{again:?}");
    assert!(again[0].contains("a second time: the ledger holds one row a cause"));
    assert!(again[1].contains("a test is not entered a second time for the same cause"));
    // The same failure after an edit moved the test's lines: the same
    // cause, refused all the same.
    let moved = CAUSE.replace(":61:", ":64:");
    let shifted = proven(
        &ledger(&[&entered(CAUSE, "2026-12-01")]),
        &tree(
            &[row(&moved, 3, 41, "2026-12-23", "2026-12-30")],
            &[entered(CAUSE, "2026-12-01"), entered(&moved, "2026-12-23")],
        ),
        "2026-12-23",
    );
    assert_eq!(shifted.len(), 2, "{shifted:?}");
    assert!(shifted[0].contains("a second time: the ledger holds one row a cause"));
    assert!(shifted[1].contains("a test is not entered a second time for the same cause"));
    let other = proven(
        &ledger(&[&entered(old, "2026-12-01")]),
        &tree(
            &[row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")],
            &[entered(old, "2026-12-01"), entered(CAUSE, "2026-12-23")],
        ),
        "2026-12-23",
    );
    assert_eq!(other, Vec::<String>::new());
    let kept = tree(
        &[row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")],
        &[entered(CAUSE, "2026-12-23")],
    );
    assert_eq!(proven(&kept, &kept, "2026-12-24"), Vec::<String>::new());
}

/// Partition: a list without a row that reads asks nothing of the ledger;
/// a ledger changed against the one before is found at that one's row. The
/// oracle is decision 0259 §9 (the ledger only grows).
/// Verifies: C-QUARANTINE-1
#[test]
fn the_ledger_only_grows() {
    let mut empty = Tree::new();
    empty.insert(LIST, HEADER);
    assert_eq!(
        proven(&Tree::new(), &empty, "2026-12-23"),
        Vec::<String>::new()
    );
    let base = tree(&[], &[entered(CAUSE, "2026-12-01")]);
    let mut changed = Tree::new();
    changed.insert(
        LEDGER,
        format!("{LEDGER_HEADER}{}", entered(CAUSE, "2026-12-02")),
    );
    let found = proven(&base, &changed, "2026-12-23");
    assert_eq!(
        found,
        ["ci/quarantine-entries.tsv:3:0: the row of \
          atomos-files/test/window/browser::tests::a_window_opens entered 2026-12-01 that the \
          ledger before holds is gone or changed: the ledger only grows, so that no cause enters \
          twice -- put the row back as it was (C-QUARANTINE-1, \u{a7}10)"]
    );
    assert_eq!(proven(&base, &Tree::new(), "2026-12-23").len(), 1);
}

/// What C-QUARANTINE-2 finds in a quarantine of the firewall's test
/// `rules::tests::a_port_opens`, its documentation `doc`.
fn firewall(doc: &str) -> Vec<String> {
    entered_with(Some(format!(
        "#[cfg(test)]\nmod tests {{\n{doc}#[test]\nfn a_port_opens() {{}}\n}}\n"
    )))
}

/// What the security rule says of the firewall's test in quarantine, with
/// `rules`, the source of its module, where the tree holds it.
fn entered_with(rules: Option<String>) -> Vec<String> {
    let mut tree = Tree::new();
    tree.insert(
        LIST,
        format!(
            "{HEADER}atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens\tsrc/rules.rs:9: x\t\
             kind: flaky\tfailed: 1\truns: 2\tcondition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: o\tentered: 2026-12-23\t\
             until: 2026-12-30\trow: M0.180\twhy\n"
        ),
    );
    if let Some(rules) = rules {
        tree.insert("crates/atomos-ingress/src/rules.rs", rules);
    }
    tree.insert(
        "docs/specification/network.md",
        "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
         | --- | --- | --- | --- | --- | --- | --- |\n\
         | REQ-NET-1 | A port opens. | Case | in force | reliability.faultlessness | major | test |\n\
         | REQ-NET-2 | A port shuts. | Case | in force | security | critical | test |\n",
    );
    tree.insert(
        "docs/specification/old/network.md",
        "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
         | --- | --- | --- | --- | --- | --- | --- |\n\
         | REQ-NET-9 | A page below the book. | Case | in force | functional | major | test |\n",
    );
    unguarded_in(&tree)
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// Partition over a guarded test's trace (decision 0259 §9: a test of
/// security is never exempt): without a trace, traced to a requirement of
/// security by its id or its characteristic, or to one the specification
/// has not, refused; traced to requirements all outside security, admitted.
/// Verifies: C-QUARANTINE-2
#[test]
fn a_test_of_security_enters_only_traced_outside_security() {
    assert_eq!(firewall("/// Verifies: REQ-NET-1\n"), Vec::<String>::new());
    for (doc, why) in [
        ("/// A port opens.\n", "says no `Verifies:` trace"),
        ("/// Verifies:\n", "says no `Verifies:` trace"),
        (
            "/// Verifies: REQ-SEC-1\n",
            "REQ-SEC-1, a requirement of security",
        ),
        (
            "/// Verifies: STD-SEC-2\n",
            "STD-SEC-2, a requirement of security",
        ),
        (
            "/// Verifies: REQ-NET-1, REQ-NET-2\n",
            "REQ-NET-2, whose quality characteristic is security",
        ),
        (
            "/// Verifies: REQ-NET-9\n",
            "REQ-NET-9, which no table of docs/specification/ holds",
        ),
    ] {
        let found = firewall(doc);
        assert!(
            found.len() == 1
                && found[0].contains(
                    "is a test of the firewall, and a test of the firewall is never in quarantine"
                )
                && found[0].contains(why),
            "{doc}: {found:?}"
        );
    }
}

/// Partition over where a guarded test is found: a crate the tree holds
/// no file of has no test program, so the test's trace is not read and it
/// is refused (decision 0259 §9).
/// Verifies: C-QUARANTINE-2
#[test]
fn a_test_of_a_crate_the_tree_does_not_hold_is_refused() {
    let found = entered_with(None);
    assert!(
        found.len() == 1
            && found[0].contains(
                "its function is found in no file of the test program lib/atomos_ingress of \
                 atomos-ingress"
            ),
        "{found:?}"
    );
}

/// Partition over the guarded set's three kinds of part -- a whole crate,
/// a test program, a module -- each against the program, the module path
/// and the crate one off; the oracle is decision 0259 §9's list.
/// Verifies: C-QUARANTINE-2
#[test]
fn a_test_is_guarded_by_its_crate_its_program_or_its_module() {
    let why =
        |written: &str| guarded(&TestIdentity::of(written).expect("a test")).map(|part| part.why);
    assert_eq!(
        why("atomos-vault/lib/atomos_vault/a"),
        Some("the vault and its keys")
    );
    assert_eq!(why("atomos-config/test/filtering/a"), Some("the firewall"));
    // A program is guarded by its kind and its name: a binary of the
    // guarded test program's name is another program.
    assert_eq!(why("atomos-config/bin/filtering/a"), None);
    assert_eq!(why("atomos-config/lib/atomos_config/a"), None);
    assert_eq!(
        why("atomos-config/lib/atomos_config/expectations::updates::tests::a"),
        Some("updates")
    );
    assert_eq!(
        why("atomos-config/lib/atomos_config/expectations::updates_x::a"),
        None
    );
    assert_eq!(
        why("atomos-config/lib/atomos_config/expectations::updates"),
        None
    );
    assert_eq!(
        why("atomos-network-manager/lib/atomos_network_manager/supplicant::tests::a"),
        Some("permissions")
    );
    // The tests the brief names as never admissible, each where it lives.
    assert_eq!(
        why("atomos-network-manager/test/supplicant/\
             a_stranger_s_forged_signal_is_not_heard_and_a_malformed_one_is_passed_over"),
        Some("permissions")
    );
    for target in ["lib/atomos_cli", "bin/atomos"] {
        assert_eq!(
            why(&format!(
                "atomos-cli/{target}/publish::tests::\
                 a_machine_a_generation_behind_and_more_is_pushed_each_barrier_and_each_proven_first"
            )),
            Some("updates")
        );
    }
    assert_eq!(why("atomos-cli/lib/atomos_cli/dns::tests::a"), None);
    assert_eq!(
        why("atomos-modules/test/firewall/\
             a_configuration_that_never_mentions_a_firewall_still_gets_one"),
        Some("the firewall")
    );
    assert_eq!(
        why("atomos-modules/lib/atomos_modules/firewall::tests::\
             a_set_s_expired_elements_are_collected_every_tenth_of_its_timeout"),
        Some("the firewall")
    );
    assert_eq!(
        why("atomos-config/test/expectations/firewall::\
             every_ordered_pair_of_networks_is_claimed_one_way_or_the_other"),
        Some("the firewall")
    );
    assert_eq!(
        why("atomos-config/test/expectations/vault::a"),
        Some("the vault and its keys")
    );
    // A module of one program guards that program's alone.
    assert_eq!(why("atomos-config/test/expectations/dns::a"), None);
    assert_eq!(why("atomos-config/lib/atomos_config/firewall::a"), None);
    assert_eq!(why("atomos-node/test/shipped/a"), Some("signatures"));
    assert_eq!(why("atomos-node/lib/atomos_node/a"), None);
    assert_eq!(why("atomos-files/test/window/a"), None);
    // The packet socket's tests, of its card alone, and no other module's.
    assert_eq!(
        why(
            "atomos-syscall/lib/atomos_syscall/net::tests::a_dhcp_discovery_an_arp_probe_and_a_padi_leave_by_one_card_which_alone_is_heard"
        ),
        Some("permissions")
    );
    assert_eq!(why("atomos-syscall/lib/atomos_syscall/fs::tests::a"), None);
}

/// Example over the registry: the rule over the tests of security reads
/// the list, the specification and every crate, where a row's test and its
/// trace are, whether a part of security or not (decision 0358: a test of
/// security is told by its registry class wherever it lies).
/// Verifies: C-QUARANTINE-2
#[test]
fn the_security_rule_reads_every_crate() {
    assert_eq!(SECURITY_PLACES, [LIST, "docs/specification/", "crates/"]);
    assert!(
        GUARDED
            .iter()
            .all(|part| format!("crates/{}/", part.krate).starts_with(SECURITY_PLACES[2]))
    );
}

/// Partition over the guarded set: each part -- a whole crate, a test
/// program, a module -- is what the constructor of its kind builds, and
/// none is both a program and a module; the oracle is the three kinds
/// decision 0259 §9's list names.
/// Verifies: C-QUARANTINE-2
#[test]
fn every_guarded_part_is_of_one_kind() {
    for part in GUARDED {
        let built = match (part.target, part.module) {
            (Some((_, target)), Some(beneath)) => {
                super::within(part.krate, target, beneath, part.why)
            }
            (Some((_, target)), None) => super::program(part.krate, target, part.why),
            (None, Some(beneath)) => super::module(part.krate, beneath, part.why),
            (None, None) => super::whole(part.krate, part.why),
        };
        assert_eq!(built, *part);
    }
}

/// Example: a test of boot in its binary's root module and one in a binary
/// of `src/bin/` are found and admitted by a trace outside security; the
/// oracle is the program cargo builds of each file.
/// Verifies: C-QUARANTINE-2
#[test]
fn a_binary_s_tests_are_found_in_its_root() {
    let mut tree = Tree::new();
    tree.insert(
        LIST,
        format!(
            "{HEADER}atomos-init/bin/atomos-init/a_unit_starts\tsrc/main.rs:1: x\tkind: flaky\tfailed: 1\truns: 2\t\
             condition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: o\tentered: 2026-12-23\tuntil: 2026-12-30\t\
             row: M0.180\twhy\n\
             atomos-init/bin/mount-all/its::a_mount_holds\tsrc/bin/x.rs:1: x\tkind: flaky\tfailed: 1\truns: 2\t\
             condition: c\tcaptured: 0123456789abcdef0123456789abcdef01234567 a b\towner: o\tentered: 2026-12-23\tuntil: 2026-12-30\t\
             row: M0.180\twhy\n"
        ),
    );
    tree.insert(
        "crates/atomos-init/src/main.rs",
        "/// Verifies: REQ-NET-1\n#[test]\nfn a_unit_starts() {}\n",
    );
    tree.insert(
        "crates/atomos-init/src/bin/mount-all.rs",
        "mod its {\n    /// Verifies: REQ-NET-1\n    #[test]\n    fn a_mount_holds() {}\n}\n",
    );
    tree.insert(
        "docs/specification/a.md",
        "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
         | --- | --- | --- | --- | --- | --- | --- |\n\
         | REQ-NET-1 | A unit starts. | Case | in force | reliability.faultlessness | major | test |\n",
    );
    assert_eq!(unguarded_in(&tree), []);
}

/// State transition over a change's commits (decision 0259 §9: the ledger
/// only grows): a commit that breaks the ledger, and the next that mends it
/// without the base's row, is found at that row, judged against the base's
/// ledger, never against the broken one; the commit that introduced the
/// ledger alone stands without a verdict.
/// Verifies: C-QUARANTINE-1
#[test]
fn a_commit_that_breaks_the_ledger_is_no_way_past_it_for_the_next_that_mends_it_wider() {
    let step = |name: &str, tree: Tree| Step {
        name: name.to_owned(),
        tree,
    };
    let base = tree(&[], &[entered(CAUSE, "2026-12-01")]);
    let mut broken = Tree::new();
    broken.insert(LIST, HEADER);
    broken.insert(LEDGER, "# kind: exceptions\n");
    let history = |steps: Vec<Step>| History {
        base: step("the base", base.clone()),
        start: Some(step("the base", base.clone())),
        steps,
        today: day("2026-12-23"),
        based: BTreeSet::new(),
        paths: None,
    };
    let found = check_history(
        &[PROOF],
        &history(vec![
            step("one", broken),
            step("two", tree(&[], &[entered(CAUSE, "2026-12-02")])),
        ]),
    );
    assert_eq!(
        found
            .findings
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "ci/quarantine-entries.tsv:3:0: the row of \
             atomos-files/test/window/browser::tests::a_window_opens entered 2026-12-01 that the \
             ledger before holds is gone or changed: the ledger only grows, so that no cause \
             enters twice -- put the row back as it was -- by one, against the base \
             (C-QUARANTINE-1, \u{a7}10)",
            "ci/quarantine-entries.tsv:3:0: the row of \
             atomos-files/test/window/browser::tests::a_window_opens entered 2026-12-01 that the \
             ledger before holds is gone or changed: the ledger only grows, so that no cause \
             enters twice -- put the row back as it was -- by two, against one \
             (C-QUARANTINE-1, \u{a7}10)"
        ]
    );
    let mut empty = Tree::new();
    empty.insert(LIST, HEADER);
    let introduced = History {
        base: step("the base", empty.clone()),
        start: Some(step("the base", empty)),
        steps: vec![step(INTRODUCED, base)],
        today: day("2026-12-23"),
        based: BTreeSet::new(),
        paths: None,
    };
    let judged = check_history(&[PROOF], &introduced);
    assert_eq!(judged.findings, []);
    assert_eq!(judged.introduced.len(), 1, "{judged:?}");
}

/// A landed row of the list for `a_window_opens` of the signature
/// `signature`, first seen on [`COMMIT`] in the run `seen`, entered on
/// `entered`, standing until `until` and citing `grant`.
fn landed_row(signature: &str, seen: &str, entered: &str, until: &str, grant: &str) -> String {
    format!(
        "atomos-files/test/window/browser::tests::a_window_opens\t{signature}\tkind: landed\t\
         captured: {COMMIT} {seen}\towner: 00-windowmend\tentered: {entered}\tuntil: {until}\t\
         row: M0.180\tgranted: {grant}\tthe effect stage's window test, red since the landing\n"
    )
}

/// The workspace's manifest of the version `version`.
fn manifest(version: &str) -> String {
    format!("[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"{version}\"\n")
}

/// What C-QUARANTINE-1 finds in a list of the rows `rows` -- each entered
/// on 2026-12-23, the ledger holding each -- in a workspace whose
/// manifest is `manifest`, where there is one, on 2026-12-23.
fn landed_judged(rows: &[String], manifest: Option<&str>) -> Vec<String> {
    let ledger: Vec<String> = rows
        .iter()
        .map(|row| {
            let signature = row.split('\t').nth(1).unwrap_or_default();
            entered(signature, "2026-12-23")
        })
        .collect();
    let mut now = tree(rows, &ledger);
    if let Some(manifest) = manifest {
        now.insert(super::MANIFEST, manifest);
    }
    proven(&Tree::new(), &now, "2026-12-23")
}

/// Verifies: REQ-CI-6152. Technique: example -- a landed row of the
/// list's grammar beside a flaky one. Oracle: decision 0438's columns
/// (test, signature, first seen, owner, opened, term, evidence), written
/// out by hand: the row reads into its red, and the rows of both kinds
/// are said in the order of their lines.
#[test]
fn a_landed_row_reads_into_its_red_beside_the_flaky() {
    let text = format!(
        "{HEADER}{}{}",
        landed_row(CAUSE, "effect-7.log", "2026-12-29", "2027-01-05", "Q-723"),
        row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")
    );
    let listed = read(&text).expect("read");
    assert_eq!(
        listed.landed,
        [super::Landed {
            line: 3,
            identity: Identity::Test(
                TestIdentity::of("atomos-files/test/window/browser::tests::a_window_opens")
                    .expect("a test")
            ),
            signature: CAUSE.to_owned(),
            seen: super::Seen {
                commit: COMMIT.to_owned(),
                run: "effect-7.log".to_owned(),
            },
            class: None,
            verifies: None,
            measures: None,
            owner: "00-windowmend".to_owned(),
            entered: day("2026-12-29"),
            debt: Debt {
                until: day("2027-01-05"),
                row: "M0.180".to_owned(),
                granted: Some("Q-723".to_owned()),
            },
            why: "the effect stage's window test, red since the landing".to_owned(),
        }]
    );
    assert_eq!(listed.flaky.len(), 1);
    assert_eq!(
        listed
            .rows()
            .iter()
            .map(|listing| (listing.line, listing.entered.to_string()))
            .collect::<Vec<_>>(),
        [(3, "2026-12-29".to_owned()), (4, "2026-12-23".to_owned())]
    );
}

/// Verifies: REQ-CI-6152. Technique: equivalence partitioning over a
/// landed row's proof -- a commit and a run; a commit and two runs; a
/// commit short of its digits; no `captured:`; a flaky test's count beside
/// it. Oracle: decision 0438: a landed red is proven by the run it failed
/// in on the tree it was first seen on, never by a flaky test's count.
#[test]
fn a_landed_row_is_proven_by_the_run_it_failed_in() {
    let wrong = |row: &str| -> Vec<String> {
        read(&format!("{HEADER}{row}"))
            .err()
            .unwrap_or_default()
            .into_iter()
            .map(|(_, why)| why)
            .collect()
    };
    let good = landed_row(CAUSE, "effect-7.log", "2026-12-23", "2026-12-30", "Q-723");
    assert_eq!(wrong(&good), Vec::<String>::new());
    for seen in [
        format!("{COMMIT} effect-7.log effect-8.log"),
        "0123456789abcdef effect-7.log".to_owned(),
        COMMIT.to_owned(),
    ] {
        let said = wrong(&good.replace(
            &format!("captured: {COMMIT} effect-7.log"),
            &format!("captured: {seen}"),
        ));
        assert_eq!(
            said,
            [format!(
                "`captured: {seen}` is not a commit and a run: write `captured: <the commit it \
                 was first seen on, 40 hexadecimal digits> <the run it failed in there>, one \
                 space between`"
            )],
            "{seen}"
        );
    }
    let unseen = wrong(&good.replace(&format!("captured: {COMMIT} effect-7.log\t"), ""));
    assert_eq!(
        unseen,
        [
            "has no `captured:` column: write `captured: <the commit it was first seen on, 40 \
          hexadecimal digits> <the run it failed in there>, one space between` in its place, a \
          tab before it"
        ]
    );
    let counted = wrong(&good.replace(
        "kind: landed\t",
        "kind: landed\tfailed: 3\truns: 3\tcondition: c\t",
    ));
    assert_eq!(counted.len(), 3, "{counted:?}");
    for key in ["condition", "failed", "runs"] {
        assert!(
            counted.contains(&format!(
                "`{key}:` proves a flaky test, and a landed red is proven by the run it failed \
                 in: take it out, and write `captured: <the commit it was first seen on, 40 \
                 hexadecimal digits> <the run it failed in there>, one space between`"
            )),
            "{key}: {counted:?}"
        );
    }
}

/// Verifies: REQ-CI-6152. Technique: decision table over the workspace's
/// version -- before 1.0, 1.0 itself, a pre-release of 1.0, later; no
/// manifest, one that names no version, one whose version is none, one
/// that does not read -- with a landed row and with a flaky row alone.
/// Oracle: decision 0438: from 1.0 no red lands, and a landed row stands
/// only where the tree is known to be before 1.0; a flaky row stands
/// whatever the version.
#[test]
fn a_landed_row_stands_only_in_a_tree_before_one() {
    let landed = landed_row(CAUSE, "effect-7.log", "2026-12-23", "2026-12-30", "Q-723");
    assert_eq!(
        landed_judged(std::slice::from_ref(&landed), Some(&manifest("0.1.0"))),
        Vec::<String>::new()
    );
    assert_eq!(
        landed_judged(std::slice::from_ref(&landed), Some(&manifest("0.99.7"))),
        Vec::<String>::new()
    );
    for version in ["1.0.0", "1.0.0-nightly.20270101", "2.3.1"] {
        let found = landed_judged(std::slice::from_ref(&landed), Some(&manifest(version)));
        assert_eq!(
            found,
            [
                "ci/quarantine.tsv:3:0: the workspace's version is of 1.0 or later (Cargo.toml): \
              from 1.0 no red lands and every change is gated in full (decision 0438) -- mend \
              each landed red, or take out the change that brought it, before the version says \
              1.0 (C-QUARANTINE-1, \u{a7}10)"
            ],
            "{version}"
        );
    }
    for (manifest, why) in [
        (
            None,
            "Cargo.toml is not there to say the workspace's version",
        ),
        (
            Some("[workspace]\nmembers = []\n".to_owned()),
            "Cargo.toml names no version of [workspace.package]",
        ),
        (
            Some(manifest("one")),
            "Cargo.toml's version `one` is no version",
        ),
        (
            Some("[workspace\n".to_owned()),
            "Cargo.toml does not read: line 1",
        ),
    ] {
        let found = landed_judged(std::slice::from_ref(&landed), manifest.as_deref());
        assert!(
            found.len() == 1
                && found[0].starts_with(&format!("ci/quarantine.tsv:3:0: {why}"))
                && found[0].contains("and a landed row stands only in a tree before 1.0"),
            "{manifest:?}: {found:?}"
        );
    }
    let flaky = row(CAUSE, 3, 41, "2026-12-23", "2026-12-30");
    assert_eq!(
        landed_judged(&[flaky], Some(&manifest("1.0.0"))),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-CI-6152. Technique: decision table over a row's kind and
/// the standing grant it cites -- its own kind's, the other kind's, none.
/// Oracle: decision 0438 and Q-723: each standing grant is given for the
/// rows of its kind alone.
#[test]
fn a_row_cites_no_standing_grant_but_its_own_kind_s() {
    for grant in ["Q-723", "Q-1"] {
        assert_eq!(
            landed_judged(
                &[landed_row(
                    CAUSE,
                    "e.log",
                    "2026-12-23",
                    "2026-12-30",
                    grant
                )],
                Some(&manifest("0.1.0"))
            ),
            Vec::<String>::new(),
            "{grant}"
        );
    }
    let without = landed_row(CAUSE, "e.log", "2026-12-23", "2026-12-30", "Q-723")
        .replace("\tgranted: Q-723", "");
    assert_eq!(
        landed_judged(&[without], Some(&manifest("0.1.0"))),
        Vec::<String>::new()
    );
    let landed = landed_judged(
        &[landed_row(
            CAUSE,
            "e.log",
            "2026-12-23",
            "2026-12-30",
            "Q-643",
        )],
        Some(&manifest("0.1.0")),
    );
    assert!(
        landed.len() == 1
            && landed[0].contains(
                "is a landed row and cites Q-643, the standing grant of another kind: cite \
                 granted: Q-723, its own kind's"
            ),
        "{landed:?}"
    );
    let flaky = row(CAUSE, 3, 41, "2026-12-23", "2026-12-30").replace("Q-643", "Q-723");
    let found = landed_judged(&[flaky], None);
    assert!(
        found.len() == 1
            && found[0].contains(
                "is a flaky row and cites Q-723, the standing grant of another kind: cite \
                 granted: Q-643, its own kind's"
            ),
        "{found:?}"
    );
    assert!(super::is_standing("Q-643") && super::is_standing("Q-723"));
    assert!(!super::is_standing("Q-1"));
    assert_eq!(super::Red::named("chance"), None);
}

/// Verifies: REQ-CI-6152. Technique: boundary values of a landed row's
/// term -- seven days, a day short, a day more -- and partition over what
/// every row owes: an owner that is no lane, a signature not in its normal
/// form, an entry after today. Oracle: the owner's rule of 2026-12-29: a
/// term of seven days, never extended.
#[test]
fn a_landed_row_owes_what_every_row_owes() {
    let judged = |row: String| landed_judged(&[row], Some(&manifest("0.1.0")));
    assert_eq!(
        judged(landed_row(
            CAUSE,
            "e.log",
            "2026-12-23",
            "2026-12-30",
            "Q-723"
        )),
        Vec::<String>::new()
    );
    for until in ["2026-12-29", "2026-12-31"] {
        let found = judged(landed_row(CAUSE, "e.log", "2026-12-23", until, "Q-723"));
        assert!(
            found.len() == 1
                && found[0].contains(&format!(
                    "stands until {until}, where it entered on 2026-12-23: its last day is 7 \
                     days after it entered, never extended"
                )),
            "{until}: {found:?}"
        );
    }
    let owner = judged(
        landed_row(CAUSE, "e.log", "2026-12-23", "2026-12-30", "Q-723")
            .replace("00-windowmend", "QA"),
    );
    assert!(
        owner.len() == 1 && owner[0].contains("is owned by `QA`, which is no lane"),
        "{owner:?}"
    );
    let raw = judged(landed_row(
        "src/window.rs:61: 3 windows",
        "e.log",
        "2026-12-23",
        "2026-12-30",
        "Q-723",
    ));
    assert!(
        raw.iter()
            .any(|why| why.contains("is not in its normal form")),
        "{raw:?}"
    );
    let early = judged(landed_row(
        CAUSE,
        "e.log",
        "2026-12-24",
        "2026-12-31",
        "Q-723",
    ));
    assert!(
        early
            .iter()
            .any(|why| why.contains("entered on 2026-12-24, after today")),
        "{early:?}"
    );
}

/// Verifies: REQ-CI-6152. Technique: state transition -- a cause the
/// ledger before holds, as a flaky test or as a landed red, entered again
/// as a landed red, and a landed row's ledger row missing. Oracle: decision
/// 0438: a term is never extended, so a row that ends is never entered
/// again for its cause.
#[test]
fn a_landed_cause_enters_once_and_its_term_is_never_extended() {
    let mut before = Tree::new();
    before.insert(
        LEDGER,
        format!("{LEDGER_HEADER}{}", entered(CAUSE, "2026-12-16")),
    );
    let mut now = tree(
        &[landed_row(
            CAUSE,
            "e.log",
            "2026-12-23",
            "2026-12-30",
            "Q-723",
        )],
        &[entered(CAUSE, "2026-12-16"), entered(CAUSE, "2026-12-23")],
    );
    now.insert(super::MANIFEST, manifest("0.1.0"));
    let again = proven(&before, &now, "2026-12-23");
    assert!(
        again.iter().any(|why| why.contains(
            "entered the list before, as the ledger before says: a landed test enters once, and \
             no term is extended by a new signature or a new day"
        )),
        "{again:?}"
    );
    let mut unledgered = tree(
        &[landed_row(
            CAUSE,
            "e.log",
            "2026-12-23",
            "2026-12-30",
            "Q-723",
        )],
        &[],
    );
    unledgered.insert(super::MANIFEST, manifest("0.1.0"));
    let found = proven(&Tree::new(), &unledgered, "2026-12-23");
    assert!(
        found.len() == 1 && found[0].contains("is in no row of the ledger"),
        "{found:?}"
    );
    let mut alone = Tree::new();
    alone.insert(
        LIST,
        format!(
            "{HEADER}{}",
            landed_row(CAUSE, "e.log", "2026-12-23", "2026-12-30", "Q-723")
        ),
    );
    alone.insert(super::MANIFEST, manifest("0.1.0"));
    let found = proven(&Tree::new(), &alone, "2026-12-23");
    assert!(
        found.len() == 1
            && found[0].contains(
                "ci/quarantine-entries.tsv is not there: every test that enters the list is a row \
                 of its ledger"
            ),
        "{found:?}"
    );
}

/// Verifies: REQ-CI-6152. Technique: boundary values of a version's first
/// number and partition over what is no version. Oracle: decision 0438 --
/// 1.0 and every version after it, pre-releases of 1.0 among them, end
/// the landing rule; the workspace's one reader of a version.
#[test]
fn the_first_release_is_reached_at_one() {
    for (version, reached) in [
        ("0.1.0", Some(false)),
        ("0.99.99", Some(false)),
        ("0.1.0-nightly.20261229", Some(false)),
        ("1.0.0", Some(true)),
        ("1.0.0-nightly.20270101", Some(true)),
        ("1", Some(true)),
        ("12.4.0", Some(true)),
        ("", None),
        ("one", None),
    ] {
        assert_eq!(
            super::reached_first_release(version),
            reached,
            "{version:?}"
        );
    }
    assert_eq!(super::FIRST_RELEASE, 1);
}

/// The firewall's test the security tests name, of a guarded part.
const FIREWALL: &str = "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_opens";

/// The window test, of no guarded part.
const WINDOW: &str = "atomos-files/test/window/browser::tests::a_window_opens";

/// A tree of the specification's two network requirements -- REQ-NET-1
/// outside security, REQ-NET-2 of it -- and the firewall's test, its
/// documentation `doc`.
fn firewall_tree(doc: &str) -> Tree {
    let mut tree = Tree::new();
    tree.insert(
        "docs/specification/network.md",
        "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
         | --- | --- | --- | --- | --- | --- | --- |\n\
         | REQ-NET-1 | A port opens. | Case | in force | reliability.faultlessness | major | test |\n\
         | REQ-NET-2 | A port shuts. | Case | in force | security | critical | test |\n",
    );
    tree.insert(
        "crates/atomos-ingress/src/rules.rs",
        format!("#[cfg(test)]\nmod tests {{\n{doc}#[test]\nfn a_port_opens() {{}}\n}}\n"),
    );
    tree
}

/// A landed row of `test`, first seen on [`COMMIT`], sorted by `class`
/// where it is sorted -- `class: <class>` -- entered on 2026-12-23.
fn sorted_row(test: &str, class: Option<&str>) -> String {
    let class = class.map_or_else(String::new, |class| format!("\tclass: {class}"));
    format!(
        "{test}\tsrc/rules.rs:9: x\tkind: landed{class}\tcaptured: {COMMIT} e.log\towner: o\t\
         entered: 2026-12-23\tuntil: 2026-12-30\trow: M0.180\twhy\n"
    )
}

/// The landed row `row`, read.
fn landed_of(row: &str) -> super::Landed {
    read(&format!("{HEADER}{row}"))
        .expect("read")
        .landed
        .pop()
        .expect("a landed row")
}

/// Verifies: REQ-CI-6152. Technique: equivalence partitioning over a
/// landed row's `class:` -- each sort with its reason, none, a word the
/// list does not know (among them the withdrawn `data-or-start`), a sort
/// without its reason, and a sorting on a flaky row. Oracle: the
/// coordinator's ruling of 2026-12-29 10:30 on decision 0438: the sorter
/// writes `class: security` or `class: other` with one line of reason, and
/// a flaky row is never one of security.
#[test]
fn a_landed_row_is_sorted_by_its_class_and_one_line_of_reason() {
    for (word, sort) in [
        ("security", super::Sort::Security),
        ("other", super::Sort::Other),
    ] {
        let landed = landed_of(&sorted_row(
            WINDOW,
            Some(&format!("{word}, it waits on a clock")),
        ));
        assert_eq!(
            landed.class,
            Some(super::Sorted {
                sort,
                why: "it waits on a clock".to_owned()
            })
        );
    }
    assert_eq!(landed_of(&sorted_row(WINDOW, None)).class, None);
    for wrong in [
        "chance, it waits",
        "data-or-start, it starts no machine",
        "other",
        "other,it waits",
        "Other, it waits",
    ] {
        let read = read(&format!("{HEADER}{}", sorted_row(WINDOW, Some(wrong))));
        assert_eq!(
            read,
            Err(vec![(
                3,
                format!(
                    "`class: {wrong}` is not a sort and why: write `class: security, <why>` or \
                     `class: other, <why>`, one line of reason after the comma"
                )
            )]),
            "{wrong}"
        );
    }
    let flaky = row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")
        .replace("kind: flaky\t", "kind: flaky\tclass: other, it waits\t");
    assert_eq!(
        read(&format!("{HEADER}{flaky}")),
        Err(vec![(
            3,
            "`class:` sorts a landed red, and a flaky row is never one of security \
             (C-QUARANTINE-2): take it out"
                .to_owned()
        )])
    );
}

/// Verifies: REQ-CI-6153. Technique: decision table over a landed red's
/// trace -- to a requirement of security, outside it, not found -- and its
/// class -- security, other, none. Oracle: the coordinator's ruling of
/// 2026-12-29 10:30 on decision 0438: a trace to a security requirement
/// always counts as security, whatever is written; else the class says
/// it; a row without a class counts as security; only security holds
/// images -- and that of 2026-12-30: a trace not found counts as security
/// whatever the class.
#[test]
fn a_landed_red_is_of_security_by_its_trace_then_its_class() {
    let of = |tree: &Tree, test: &str, class: Option<&str>| {
        super::of_security(tree, tree, &landed_of(&sorted_row(test, class)))
    };
    let traced = firewall_tree("/// Verifies: REQ-NET-2\n");
    assert!(
        of(&traced, FIREWALL, Some("other, a slow port")).is_some_and(|said| said.contains(
            "is a test of security: it verifies REQ-NET-2, whose quality characteristic is security"
        ))
    );
    let outside = firewall_tree("/// Verifies: REQ-NET-1\n");
    assert_eq!(of(&outside, FIREWALL, Some("other, a slow port")), None);
    assert_eq!(
        of(&outside, FIREWALL, Some("security, a port left open")),
        Some(format!(
            "{FIREWALL} is sorted `class: security`: a port left open"
        ))
    );
    assert_eq!(
        of(&outside, FIREWALL, None),
        Some(format!(
            "{FIREWALL} is sorted by no `class:`, and a landed red not sorted counts as one of \
             security"
        ))
    );
    // Its function found nowhere: of security whatever its class says.
    assert!(of(&outside, WINDOW, Some("other, a slow window")).is_some());
    assert!(of(&outside, WINDOW, None).is_some());
}

/// What C-QUARANTINE-2 finds in `tree`, the change's last, against the
/// base `base`, the driver having found the landed rows `based` the base's
/// red, each its test and the commit it was first seen on.
fn guarded_against(tree: &Tree, base: &Tree, based: &[(&str, &str)]) -> Vec<String> {
    unguarded(&LastTree {
        tree,
        base,
        based: &based
            .iter()
            .map(|(test, commit)| ((*test).to_owned(), (*commit).to_owned()))
            .collect(),
        paths: None,
        today: day("2026-12-23"),
    })
    .iter()
    .map(ToString::to_string)
    .collect()
}

/// Verifies: REQ-CI-6175. Technique: decision table over a landed red of
/// security -- the base's list holding it or not, the driver finding it
/// the base's red or not, or finding another row of its commit so -- and
/// one traced and sorted outside security. Oracle: the owner's rule of
/// 2026-12-29 02:15, point 4 -- a security property the change itself
/// breaks never lands, a security red develop has stops no other change --
/// as the coordinator ruled it: a landed row of security stands only where
/// the base's list holds it already or the driver found that row the
/// base's red, by its commit in the base's history and the evidence of the
/// run it names (the ruling of 2026-12-30: a row's word alone shows
/// nothing).
#[test]
fn a_landed_red_of_security_lands_only_as_the_base_s() {
    let mut tree = firewall_tree("/// Verifies: REQ-NET-1\n");
    tree.insert(LIST, format!("{HEADER}{}", sorted_row(FIREWALL, None)));
    let mut empty = firewall_tree("/// Verifies: REQ-NET-1\n");
    empty.insert(LIST, HEADER);
    let found = guarded_against(&tree, &empty, &[]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with(&format!(
            "ci/quarantine.tsv:3:0: {FIREWALL} is sorted by no `class:`, and a landed red not \
             sorted counts as one of security -- and the change brings it: the base's list does \
             not hold it, and nothing shows it the base's red -- {COMMIT}, where it was first \
             seen, is not in the base's history, or `e.log`, the run it failed in there, could \
             not be read where this check runs"
        )),
        "{found:?}"
    );
    assert!(
        found[0].ends_with("(C-QUARANTINE-2, \u{a7}10)"),
        "{found:?}"
    );
    assert_eq!(guarded_against(&tree, &tree, &[]), Vec::<String>::new());
    assert_eq!(
        guarded_against(&tree, &empty, &[(FIREWALL, COMMIT)]),
        Vec::<String>::new()
    );
    // Another row of the same commit found the base's shows nothing of
    // this one.
    assert_eq!(guarded_against(&tree, &empty, &[(WINDOW, COMMIT)]).len(), 1);
    let mut other = tree.clone();
    other.insert(
        LIST,
        format!(
            "{HEADER}{}",
            sorted_row(FIREWALL, Some("other, a slow port"))
        ),
    );
    assert_eq!(guarded_against(&other, &empty, &[]), Vec::<String>::new());
    let mut unsorted = tree.clone();
    unsorted.insert(LIST, format!("{HEADER}{}", sorted_row(WINDOW, None)));
    assert_eq!(guarded_against(&unsorted, &empty, &[]).len(), 1);
}

/// Verifies: REQ-CI-6175, REQ-CI-6153. Technique: decision table over a
/// landed red sorted `class: other` whose trace cannot be read -- its
/// function found nowhere, a line not read whole, a requirement the
/// specification does not hold -- beside one traced outside security. Oracle: the coordinator's ruling of 2026-12-30 on the
/// review of landuntilone: a trace that cannot be read counts as security
/// whatever class the row names, as it refuses a flaky row, so such a red
/// holds every release and lands only as the base's.
#[test]
fn a_landed_red_whose_trace_cannot_be_read_is_of_security_whatever_its_class() {
    let of = |tree: &Tree, test: &str| {
        super::of_security(
            tree,
            tree,
            &landed_of(&sorted_row(test, Some("other, a slow port"))),
        )
    };
    for (tree, test) in [
        (firewall_tree("/// Verifies: REQ-NET-1\n"), WINDOW),
        (
            firewall_tree("/// Verifies: REQ-NET-1,\n/// REQ-NET-2\n"),
            FIREWALL,
        ),
        (firewall_tree("/// Verifies: REQ-NET-9\n"), FIREWALL),
    ] {
        let said = of(&tree, test).expect("of security");
        assert!(
            said.starts_with(&format!(
                "{test} counts as a test of security whatever its class says, since its trace \
                 cannot be read, as a flaky test's counts: "
            )),
            "{said}"
        );
        let mut empty = tree.clone();
        empty.insert(LIST, HEADER);
        let mut listed = tree;
        listed.insert(
            LIST,
            format!("{HEADER}{}", sorted_row(test, Some("other, a slow port"))),
        );
        assert_eq!(guarded_against(&listed, &empty, &[]).len(), 1, "{test}");
    }
    assert_eq!(
        of(&firewall_tree("/// Verifies: REQ-NET-1\n"), FIREWALL),
        None
    );
}

/// A landed row of `test` sorted `class: other`, naming the requirement
/// `id` its test verifies where it names one.
fn classed_row(test: &str, id: Option<&str>) -> String {
    let row = sorted_row(test, Some("other, a slow port"));
    match id {
        Some(id) => row.replace("\tcaptured: ", &format!("\tverifies: {id}\tcaptured: ")),
        None => row,
    }
}

/// Verifies: REQ-CI-6175, REQ-CI-6153. Technique: decision table over a
/// landed red of a test of no trace by its kind, sorted `class: other` --
/// its row naming no requirement, one the base's specification lacks
/// though the change's holds it, one of the base's of security, one of
/// the base's outside it. Oracle: the coordinator's ruling of 2026-12-30
/// on decision 0438: a QEMU test carries no `Verifies:` line by design; its
/// row may name the requirement, which must be the base's and whose class
/// holds; without it the red counts as security for the release and the
/// landing -- whoever classes a red clears it in one line, nobody by
/// silence.
#[test]
fn a_red_of_no_trace_by_its_kind_is_classed_by_the_base_s_requirement_its_row_names() {
    let untraced = firewall_tree("");
    let mut grown = untraced.clone();
    grown.insert(
        "docs/specification/network.md",
        "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
         | --- | --- | --- | --- | --- | --- | --- |\n\
         | REQ-NET-1 | A port opens. | Case | in force | reliability.faultlessness | major | test |\n\
         | REQ-NET-2 | A port shuts. | Case | in force | security | critical | test |\n\
         | REQ-NET-3 | A port waits. | Case | in force | reliability.faultlessness | major | test |\n",
    );
    let of = |base: &Tree, tree: &Tree, id: Option<&str>| {
        super::of_security(base, tree, &landed_of(&classed_row(FIREWALL, id)))
    };
    let unnamed = of(&untraced, &untraced, None).expect("of security");
    assert!(
        unnamed.starts_with(&format!(
            "{FIREWALL} has no trace by its kind (its documentation says no `Verifies:` trace) \
             and its row names no requirement it verifies, and a red nobody classed counts as \
             one of security"
        )),
        "{unnamed}"
    );
    let missing = of(&untraced, &grown, Some("REQ-NET-3")).expect("of security");
    assert!(
        missing.starts_with(&format!(
            "{FIREWALL} is classed by `verifies: REQ-NET-3`, which the base's specification \
             does not hold"
        )),
        "{missing}"
    );
    assert_eq!(
        of(&untraced, &untraced, Some("REQ-NET-2")),
        Some(format!(
            "{FIREWALL} is classed by `verifies: REQ-NET-2`, a requirement of security"
        ))
    );
    assert_eq!(of(&untraced, &untraced, Some("REQ-NET-1")), None);
    assert_eq!(of(&grown, &grown, Some("REQ-NET-3")), None);
    // The landing: the rule refuses the unnamed and the missing, and lets
    // the one classed by a requirement of the base's outside security pass.
    let listed = |tree: &Tree, id: Option<&str>| {
        let mut listed = tree.clone();
        listed.insert(LIST, format!("{HEADER}{}", classed_row(FIREWALL, id)));
        listed
    };
    let mut base = untraced.clone();
    base.insert(LIST, HEADER);
    assert_eq!(
        guarded_against(&listed(&untraced, None), &base, &[]).len(),
        1
    );
    assert_eq!(
        guarded_against(&listed(&grown, Some("REQ-NET-3")), &base, &[]).len(),
        1
    );
    assert_eq!(
        guarded_against(&listed(&untraced, Some("REQ-NET-1")), &base, &[]),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-CI-6175, REQ-CI-455. Technique: decision table over a
/// test the change traces out of security -- its trace moved to a
/// requirement outside it, or its requirement made another class's in the
/// specification -- of a landed row and of a flaky row, beside a test new
/// in the change. Oracle: the coordinator's ruling of 2026-12-30 on the
/// review of landuntilone: the class is read in the base's tree and in the
/// change's, the stricter winning; a test new in the change is read in the
/// change alone.
#[test]
fn a_change_that_traces_its_test_out_of_security_finds_it_security_still() {
    let base = firewall_tree("/// Verifies: REQ-NET-2\n");
    let retraced = firewall_tree("/// Verifies: REQ-NET-1\n");
    let mut reclassed = base.clone();
    reclassed.insert(
        "docs/specification/network.md",
        "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
         | --- | --- | --- | --- | --- | --- | --- |\n\
         | REQ-NET-1 | A port opens. | Case | in force | reliability.faultlessness | major | test |\n\
         | REQ-NET-2 | A port shuts. | Case | in force | reliability.faultlessness | critical | test |\n",
    );
    let landed = landed_of(&classed_row(FIREWALL, None));
    for change in [&retraced, &reclassed] {
        assert_eq!(
            super::of_security(&base, change, &landed),
            Some(format!(
                "{FIREWALL} is a test of security: it verifies REQ-NET-2, whose quality \
                 characteristic is security"
            ))
        );
        assert_eq!(super::of_security(change, change, &landed), None);
    }
    // A test new in the change: read in the change alone.
    assert_eq!(super::of_security(&Tree::new(), &retraced, &landed), None);
    // The rule: a landed row and a flaky row of the test re-traced.
    let mut listed = retraced.clone();
    listed.insert(LIST, format!("{HEADER}{}", classed_row(FIREWALL, None)));
    let mut before = base.clone();
    before.insert(LIST, HEADER);
    assert_eq!(guarded_against(&listed, &before, &[]).len(), 1);
    let mut empty = retraced.clone();
    empty.insert(LIST, HEADER);
    assert_eq!(guarded_against(&listed, &empty, &[]), Vec::<String>::new());
    let flaky = format!(
        "{FIREWALL}\tsrc/rules.rs:9: x\tkind: flaky\tfailed: 1\truns: 2\tcondition: c\t\
         captured: {COMMIT} a b\towner: o\tentered: 2026-12-23\tuntil: 2026-12-30\t\
         row: M0.180\twhy\n"
    );
    listed.insert(LIST, format!("{HEADER}{flaky}"));
    assert_eq!(guarded_against(&listed, &before, &[]).len(), 1);
    assert_eq!(guarded_against(&listed, &empty, &[]), Vec::<String>::new());
}

/// Verifies: REQ-CI-6152. Technique: equivalence partitioning over a
/// row's `verifies:` -- one id on a landed row, two, none after the key,
/// and one on a flaky row. Oracle: the coordinator's ruling of 2026-12-30
/// on decision 0438: a landed row may name the one requirement its test
/// verifies; a flaky row is never sorted.
#[test]
fn a_landed_row_names_one_requirement_and_a_flaky_row_none() {
    let named = |id: &str| read(&format!("{HEADER}{}", classed_row(WINDOW, Some(id))));
    assert_eq!(
        landed_of(&classed_row(WINDOW, Some("REQ-NET-1"))).verifies,
        Some("REQ-NET-1".to_owned())
    );
    assert_eq!(landed_of(&classed_row(WINDOW, None)).verifies, None);
    for wrong in ["REQ-NET-1, REQ-NET-2", "REQ-NET-1 REQ-NET-2"] {
        assert_eq!(
            named(wrong),
            Err(vec![(
                3,
                format!(
                    "`verifies: {wrong}` is not one requirement: write `verifies: <id>`, the one \
                     requirement the test verifies as the base's specification names it, \
                     `REQ-NET-1`"
                )
            )]),
            "{wrong}"
        );
    }
    let flaky = row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")
        .replace("kind: flaky\t", "kind: flaky\tverifies: REQ-NET-1\t");
    assert_eq!(
        read(&format!("{HEADER}{flaky}")),
        Err(vec![(
            3,
            "`verifies:` sorts a landed red, and a flaky row is never one of security \
             (C-QUARANTINE-2): take it out"
                .to_owned()
        )])
    );
}

/// Verifies: REQ-CI-6175. Technique: example -- a landed red of the
/// firewall, untraced, the base's own. Oracle: decision 0438: a landed row
/// takes no test out of a gate's way, and a security red develop has is
/// known by its row, which holds every release instead.
#[test]
fn the_security_rule_holds_no_landed_row_of_the_base_s() {
    let mut tree = firewall_tree("");
    tree.insert(LIST, format!("{HEADER}{}", sorted_row(FIREWALL, None)));
    assert_eq!(unguarded_in(&tree), []);
}

/// What C-QUARANTINE-1 finds of a step from `before` to `now` whose base
/// holds the decision records `decisions`, each its path and its text, on
/// 2026-12-29.
fn redecided(before: &Tree, now: &Tree, decisions: &[(&str, &str)]) -> Vec<String> {
    let mut base = before.clone();
    for (path, text) in decisions {
        base.insert(*path, *text);
    }
    let change = Change {
        before,
        parent: before,
        tree: now,
        grants: &base,
        earlier: &[&base],
        today: day("2026-12-29"),
    };
    grown(&change).iter().map(ToString::to_string).collect()
}

/// A landed row of the window test of the signature `signature`, entered
/// on `entered`, its why `why`.
fn again(signature: &str, entered_on: &str, why: &str) -> String {
    let until = day(entered_on).plus(HORIZON_DAYS).to_string();
    landed_row(signature, "effect-9.log", entered_on, &until, "Q-723")
        .replace("the effect stage's window test, red since the landing", why)
}

/// Verifies: REQ-CI-6152. Technique: decision table over a landed test the
/// ledger before holds -- under a new signature on a new day, its row
/// naming a decision that names the test, a decision that names another
/// test, a decision the base has not, no decision, and kept on the same day
/// as the list before held it or not. Oracle: the coordinator's ruling of
/// 2026-12-29 10:30 on decision 0438: a landed test enters once; a second
/// entry under another signature needs a decision of its own, named in the
/// row; a term is never extended by a new signature.
#[test]
fn a_landed_test_enters_once_but_by_a_decision_of_its_own_its_row_names() {
    const NEW: &str = "src/window.rs:70: assertion failed: a title";
    const NAMED: &str = "a title it never shows, again by decision 0438";
    let before = tree(&[], &[entered(CAUSE, "2026-12-20")]);
    let now = |why: &str| {
        tree(
            &[again(NEW, "2026-12-29", why)],
            &[entered(CAUSE, "2026-12-20"), entered(NEW, "2026-12-29")],
        )
    };
    let record = format!("# 0438 -- `{WINDOW}` enters again\n\nIts title is a new cause.\n");
    let decided = [("docs/decisions/0438-landing-until-1-0.md", record.as_str())];
    let found = redecided(&before, &now("a title it never shows"), &decided);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with(&format!(
            "ci/quarantine.tsv:3:0: {WINDOW} entered the list before, as the ledger before says: \
             a landed test enters once, and no term is extended by a new signature or a new day"
        )),
        "{found:?}"
    );
    assert_eq!(
        redecided(&before, &now(NAMED), &decided),
        Vec::<String>::new()
    );
    let elsewhere = record.replace(WINDOW, FIREWALL);
    let other = [(
        "docs/decisions/0438-landing-until-1-0.md",
        elsewhere.as_str(),
    )];
    assert_eq!(redecided(&before, &now(NAMED), &other).len(), 1);
    assert_eq!(redecided(&before, &now(NAMED), &[]).len(), 1);
    let unrecorded = [("docs/decisions/0438-landing-until-1-0.txt", record.as_str())];
    assert_eq!(redecided(&before, &now(NAMED), &unrecorded).len(), 1);
    assert_eq!(
        redecided(&before, &now("again by decision 05x0"), &decided).len(),
        1
    );
    // Kept as the list before held it, entered the same day: its signature
    // mended in place extends no term.
    let held = tree(
        &[again(CAUSE, "2026-12-29", "red")],
        &[entered(CAUSE, "2026-12-29")],
    );
    let renamed = tree(
        &[again(NEW, "2026-12-29", "red")],
        &[entered(CAUSE, "2026-12-29"), entered(NEW, "2026-12-29")],
    );
    assert_eq!(redecided(&held, &renamed, &[]), Vec::<String>::new());
    let later = tree(
        &[again(NEW, "2026-12-29", "red")],
        &[entered(CAUSE, "2026-12-28"), entered(NEW, "2026-12-29")],
    );
    let held_earlier = tree(
        &[again(CAUSE, "2026-12-28", "red")],
        &[entered(CAUSE, "2026-12-28")],
    );
    assert_eq!(redecided(&held_earlier, &later, &[]).len(), 1);
}

/// Verifies: REQ-CI-6175. Technique: example -- a list of a flaky row and
/// three landed rows, two of one commit, and a tree without a list.
/// Oracle: the rows the lint driver asks Git and the runs' evidence of are
/// exactly the landed rows, each by its test, its commit and its run, no
/// flaky row's proof among them.
#[test]
fn the_rows_cited_are_the_landed_rows_with_where_each_was_seen() {
    const OTHER: &str = "fedcba9876543210fedcba9876543210fedcba98";
    let list = format!(
        "{HEADER}{}{}{}{}",
        row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")
            .replace(COMMIT, "1111111111111111111111111111111111111111"),
        sorted_row(WINDOW, None),
        sorted_row(FIREWALL, None),
        sorted_row("atomos-files/test/window/a_file_opens", None).replace(COMMIT, OTHER),
    );
    let mut tree = Tree::new();
    tree.insert(LIST, list);
    let cited: Vec<(String, String, String)> = super::cited(&tree)
        .into_iter()
        .map(|(test, seen)| (test.to_string(), seen.commit, seen.run))
        .collect();
    let seen = |test: &str, commit: &str| (test.to_owned(), commit.to_owned(), "e.log".to_owned());
    assert_eq!(
        cited,
        [
            seen(WINDOW, COMMIT),
            seen(FIREWALL, COMMIT),
            seen("atomos-files/test/window/a_file_opens", OTHER),
        ]
    );
    assert_eq!(super::cited(&Tree::new()), []);
}

/// Verifies: REQ-CI-6231. Technique: equivalence partitioning over what a
/// row names -- a job of one crate's program and one of the whole
/// workspace on a landed row, the same job on a flaky row, and text of
/// neither form. Oracle: decision 0424 point 5 and 01-redcourse's R117-7
/// addendum: a landed red that is no test's is keyed by the gate's job,
/// `<stage>/<job>[/<crate>]`, a test being one kind of a row's key; a
/// flaky row names the test a run repeats.
#[test]
fn a_landed_row_names_a_job_and_a_flaky_row_a_test() {
    let test = "atomos-files/test/window/browser::tests::a_window_opens";
    for (job, row) in [
        (
            "coverage/measured/atomos-tpm",
            landed_row(CAUSE, "run-1", "2026-12-29", "2027-01-05", "Q-723")
                .replace(test, "coverage/measured/atomos-tpm"),
        ),
        ("readme/legacy", measuring("readme/legacy", "README.md")),
    ] {
        let landed = landed_of(&row);
        assert_eq!(landed.identity, Identity::of(job).expect("a job"));
        assert!(matches!(landed.identity, Identity::Job(_)), "{job}");
        // The rows of either kind say it as the ledger writes it.
        let listed = read(&format!("{HEADER}{row}")).expect("read");
        assert_eq!(listed.rows()[0].identity.to_string(), job);
        assert_eq!(
            listed.rows()[0].cause(),
            format!("{job}\t{}", super::unlined(CAUSE))
        );
    }
    let flaky =
        row(CAUSE, 3, 41, "2026-12-23", "2026-12-30").replace(test, "coverage/measured/atomos-tpm");
    assert_eq!(
        read(&format!("{HEADER}{flaky}")),
        Err(vec![(
            3,
            "names the job `coverage/measured/atomos-tpm` on a flaky row: a run honours a flaky \
             row by the test it repeats, and a job is no test -- a red of a job is a landed row, \
             `kind: landed`"
                .to_owned()
        )])
    );
    let neither = landed_row(CAUSE, "run-1", "2026-12-29", "2027-01-05", "Q-723")
        .replace(test, "release measurements: atomos-cli/variants_booted");
    let wrong = read(&format!("{HEADER}{neither}")).expect_err("refused");
    assert_eq!(wrong.len(), 1, "{wrong:?}");
    assert!(
        wrong[0]
            .1
            .contains("or, for a landed red that is no test's, the driver's job"),
        "{wrong:?}"
    );
}

/// A landed row of `job`, a job of the whole workspace, measuring
/// `place`, entered on 2026-12-29.
fn measuring(job: &str, place: &str) -> String {
    landed_row(CAUSE, "run-1", "2026-12-29", "2027-01-05", "Q-723")
        .replace(
            "atomos-files/test/window/browser::tests::a_window_opens",
            job,
        )
        .replace(
            "kind: landed\t",
            &format!("kind: landed\tmeasures: {place}\t"),
        )
}

/// Verifies: REQ-CI-6231. Technique: decision table over a row's
/// `measures:` -- on a landed row of a job of the whole workspace, present
/// or missing; on a landed row of a test or of one crate's job, and on a
/// flaky row; written as a path from the repository's root or as none.
/// Oracle: the coordinator's ruling on the review, decision 1 (a): every
/// row of a job of the whole workspace names the place it measures, and no
/// other row names one; the place is a relative path of the tree's form.
#[test]
fn a_job_of_the_whole_workspace_and_no_other_row_names_the_place_it_measures() {
    let test = "atomos-files/test/window/browser::tests::a_window_opens";
    for place in [
        "README.md",
        "crates",
        "docs/decisions/0438-landing-until-1-0.md",
    ] {
        let landed = landed_of(&measuring("readme/legacy", place));
        assert_eq!(landed.measures.as_deref(), Some(place));
        let listed = read(&format!("{HEADER}{}", measuring("readme/legacy", place))).expect("read");
        assert_eq!(listed.rows()[0].measures, Some(place));
    }
    let refused = |row: &str| read(&format!("{HEADER}{row}")).expect_err("refused");
    let unmeasured = landed_row(CAUSE, "run-1", "2026-12-29", "2027-01-05", "Q-723")
        .replace(test, "readme/legacy");
    assert_eq!(
        refused(&unmeasured),
        [(
            3,
            "names the job `readme/legacy` of the whole workspace and no place it measures: write \
             `measures: <the file or directory it measures, a path from the repository's root>`, \
             which the landing holds the row by past its last day (decision 0424 point 5)"
                .to_owned()
        )]
    );
    for (named, text) in [
        (test, measuring(test, "README.md")),
        (
            "coverage/measured/atomos-tpm",
            measuring("coverage/measured/atomos-tpm", "crates"),
        ),
        (
            test,
            row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")
                .replace("kind: flaky\t", "kind: flaky\tmeasures: README.md\t"),
        ),
    ] {
        let wrong = refused(&text);
        assert!(
            wrong.iter().any(|(_, why)| why.starts_with(&format!(
                "names `{named}`, judged by its crate, and a place it measures"
            ))),
            "{text}: {wrong:?}"
        );
    }
    for place in [
        "/etc",
        "crates/../x",
        "crates//a",
        "crates/",
        "./README.md",
        "a b",
    ] {
        let wrong = refused(&measuring("readme/legacy", place));
        assert!(
            wrong
                .iter()
                .any(|(_, why)| why.starts_with(&format!("`measures: {place}` is no path"))),
            "{place}: {wrong:?}"
        );
    }
}

/// Verifies: REQ-CI-6231. Technique: equivalence partitioning over the
/// place a job of the whole workspace measures -- a file of the tree, a
/// directory of it, neither. Oracle: the coordinator's ruling on the
/// review, decision 1 (a): the place is checked against the tree, as a
/// job's crate is, so that no row holds nothing by a typo.
#[test]
fn a_job_of_the_whole_workspace_measures_a_place_of_the_tree() {
    let judged = |place: &str| {
        let ledger = format!("readme/legacy\t{CAUSE}\t2026-12-29\tentered\n");
        let mut now = tree(&[measuring("readme/legacy", place)], &[ledger]);
        now.insert(super::MANIFEST, manifest("0.1.0"));
        now.insert("README.md", "atomos\n");
        now.insert("crates/atomos-a/src/lib.rs", "a\n");
        proven(&Tree::new(), &now, "2026-12-29")
    };
    assert_eq!(judged("README.md"), Vec::<String>::new());
    assert_eq!(judged("crates"), Vec::<String>::new());
    assert_eq!(judged("crates/atomos-a"), Vec::<String>::new());
    for typo in ["READMe.md", "crates/atomos-b", "crates/atomos-a/src/lib"] {
        let found = judged(typo);
        assert_eq!(found.len(), 1, "{typo}: {found:?}");
        assert!(
            found[0].starts_with(&format!(
                "ci/quarantine.tsv:3:0: measures {typo}, which the tree holds neither as a file \
                 nor as a directory"
            )),
            "{typo}: {found:?}"
        );
    }
}

/// Verifies: REQ-CI-6231. Technique: decision table over where a place a
/// job of the whole workspace measures stands -- among the paths the
/// driver lists, among the files the rules read, both, neither. Oracle:
/// pastdaystop's second review, decision 1 (b): the driver reads only the
/// rules' places' files, and `README.md` is none of them, so the place is
/// held to every path the index lists, and where the driver lists them,
/// to that listing alone.
#[test]
fn a_place_is_held_to_every_path_the_driver_lists_not_to_the_files_read() {
    let judged = |place: &str, read: &[&str], listed: Option<&[&str]>| {
        let ledger = format!("readme/legacy\t{CAUSE}\t2026-12-29\tentered\n");
        let mut now = tree(&[measuring("readme/legacy", place)], &[ledger]);
        now.insert(super::MANIFEST, manifest("0.1.0"));
        for file in read {
            now.insert(*file, "x\n");
        }
        let paths: Option<BTreeSet<String>> =
            listed.map(|listed| listed.iter().map(|path| (*path).to_owned()).collect());
        held(&LastTree {
            tree: &now,
            base: &Tree::new(),
            based: &BTreeSet::new(),
            paths: paths.as_ref(),
            today: day("2026-12-29"),
        })
        .into_iter()
        .map(|finding| finding.to_string())
        .filter(|finding| finding.contains("which the tree holds neither"))
        .count()
    };
    let listing: &[&str] = &["Cargo.toml", "README.md", "crates/atomos-a/src/lib.rs"];
    // Listed, not read: the driver's case, held.
    assert_eq!(judged("README.md", &[], Some(listing)), 0);
    assert_eq!(judged("crates/atomos-a", &[], Some(listing)), 0);
    // A typo, or a sibling's name, listed by no path: refused.
    assert_eq!(judged("READMe.md", &[], Some(listing)), 1);
    assert_eq!(judged("crates/atomos", &[], Some(listing)), 1);
    assert_eq!(judged("README", &[], Some(listing)), 1);
    // Read but not listed: the listing is the tree's every path, so the
    // place is not there.
    assert_eq!(judged("NOTES.md", &["NOTES.md"], Some(listing)), 1);
    // No listing, a case's: the files read are every path.
    assert_eq!(judged("NOTES.md", &["NOTES.md"], None), 0);
    assert_eq!(judged("README.md", &[], None), 1);
}

/// Verifies: REQ-CI-6231. Technique: equivalence partitioning over the
/// crate a job's landed row names -- one the workspace holds, in a domain
/// or not; one it does not hold; none, a job of the whole workspace -- and
/// a test's row beside them. Oracle: decision 0424 point 5: the landing
/// holds by the crate a job's row names, so the crate is one of the
/// workspace's, known by its manifest in its folder.
#[test]
fn a_job_s_row_names_a_crate_of_the_workspace_or_none() {
    let test = "atomos-files/test/window/browser::tests::a_window_opens";
    let judged = |job: &str, files: &[&str]| {
        let row = landed_row(CAUSE, "effect-7.log", "2026-12-23", "2026-12-30", "Q-723")
            .replace(test, job);
        let ledger = format!("{job}\t{CAUSE}\t2026-12-23\tentered\n");
        let mut now = tree(&[row], &[ledger]);
        now.insert(super::MANIFEST, manifest("0.1.0"));
        for file in files {
            now.insert(*file, "[package]\n");
        }
        proven(&Tree::new(), &now, "2026-12-23")
    };
    assert_eq!(
        judged(
            "coverage/measured/atomos-tpm",
            &["crates/atomos-tpm/Cargo.toml"]
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        judged(
            "coverage/measured/atomos-tpm",
            &["crates/foundation/atomos-tpm/Cargo.toml"]
        ),
        Vec::<String>::new()
    );
    // A folder without its manifest is no crate.
    for files in [
        &[][..],
        &[
            "crates/atomos-tmp/Cargo.toml",
            "crates/atomos-tpm/src/lib.rs",
        ],
    ] {
        let found = judged("coverage/measured/atomos-tpm", files);
        assert_eq!(found.len(), 1, "{files:?}: {found:?}");
        assert!(
            found[0].starts_with(
                "ci/quarantine.tsv:3:0: names the crate atomos-tpm of the job measured, and the \
                 workspace holds no crate of that folder"
            ),
            "{found:?}"
        );
    }
}

/// Verifies: REQ-CI-6231, REQ-CI-6175, REQ-CI-6153. Technique: decision
/// table over a landed row keyed by a job, sorted `class: other` -- naming
/// no requirement, one of security, one of the base's outside security --
/// and the job's evidence found the base's or not. Oracle: decision 0438
/// as the coordinator ruled it on 2026-12-30: a red of no trace by its kind
/// is classed by the requirement its row names, and without one counts as
/// security; a job carries no `Verifies:` line, so its row is read so.
#[test]
fn a_job_s_row_is_of_no_trace_by_its_kind_and_classed_by_its_requirement() {
    let job = "coverage/measured/atomos-ingress";
    // The specification of REQ-NET-1, outside security, and REQ-NET-2, of
    // it.
    let specified = firewall_tree("");
    let of = |id: Option<&str>| {
        super::of_security(&specified, &specified, &landed_of(&classed_row(job, id)))
    };
    let unnamed = of(None).expect("of security");
    assert!(
        unnamed.starts_with(&format!(
            "{job} has no trace by its kind ({job} is a job of the driver's, whose red is no \
             test's) and its row names no requirement it verifies"
        )),
        "{unnamed}"
    );
    assert_eq!(
        of(Some("REQ-NET-2")),
        Some(format!(
            "{job} is classed by `verifies: REQ-NET-2`, a requirement of security"
        ))
    );
    assert_eq!(of(Some("REQ-NET-1")), None);
    // The landing: a job's row of security stands only as the base's red,
    // which the driver found by its run's evidence.
    let mut listed = specified.clone();
    listed.insert(LIST, format!("{HEADER}{}", classed_row(job, None)));
    let mut base = specified;
    base.insert(LIST, HEADER);
    assert_eq!(guarded_against(&listed, &base, &[]).len(), 1);
    assert_eq!(
        guarded_against(&listed, &base, &[(job, COMMIT)]),
        Vec::<String>::new()
    );
}

/// Verifies: REQ-CI-6230. Technique: boundary value analysis of a flaky
/// row's term: its last day and the day after. Oracle: decision 0424 point
/// 5: on its last day a row stands; from the day after it is past it
/// (`past`, the one reading of a row's term the run's word and the
/// landing's judgement share), and `standing` says it so.
#[test]
fn a_row_is_past_its_last_day_from_the_day_after() {
    let until = day("2026-12-30");
    assert!(!super::past(until, until));
    assert!(!super::past(until, day("2026-12-23")));
    assert!(super::past(until, day("2026-12-31")));
    let entry = read(&format!(
        "{HEADER}{}",
        row(CAUSE, 3, 41, "2026-12-23", "2026-12-30")
    ))
    .expect("read")
    .flaky
    .pop()
    .expect("a flaky row");
    assert_eq!(standing(&entry, until, 0), Standing::Quarantined);
    assert_eq!(standing(&entry, day("2026-12-31"), 0), Standing::Expired);
}

/// The firewall's tree, its test documented `doc`, and a list of the
/// landed row `row` -- of none where `row` is empty.
fn landed_tree(doc: &str, row: &str) -> Tree {
    let mut tree = firewall_tree(doc);
    tree.insert(LIST, format!("{HEADER}{row}"));
    tree
}

/// The way out every finding of a landed row of security of the base's
/// made one of none says.
const IN_THE_OPEN: &str = "a landed row of security leaves security only in the open: a security \
                           test that rightly ceases to be one changes its requirement first, in \
                           the open, and its quarantine row goes with it";

/// Verifies: REQ-CI-6202. Technique: decision table over a landed row of
/// security of the base's that the change's list keeps -- its test traced
/// away from security, its requirement made another class's, its
/// `verifies:` moved to a requirement outside security, its class changed
/// to `other` -- beside the driver finding it the base's red, and the
/// row taken out with its trace's change. Oracle: the coordinator's ruling
/// of 2026-12-30 on the follow-up of landuntilone: where the base found the
/// row security and the change does not, the change is refused, naming the
/// requirement lost; a security test that rightly ceases to be one changes
/// its requirement first, in the open, and its quarantine row goes with it.
#[test]
fn a_change_makes_no_landed_red_of_security_of_the_base_s_one_of_none() {
    let row = classed_row(FIREWALL, None);
    let base = landed_tree("/// Verifies: REQ-NET-2\n", &row);
    let retraced = landed_tree("/// Verifies: REQ-NET-1\n", &row);
    let found = guarded_against(&retraced, &base, &[]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with(&format!(
            "ci/quarantine.tsv:3:0: {FIREWALL} is a test of security: it verifies REQ-NET-2, \
             whose quality characteristic is security, as the base reads it, and the change's \
             last tree, read alone as a release of it reads it, finds it no red of security"
        )),
        "{found:?}"
    );
    assert!(
        found[0].contains(&format!(
            "the change loses REQ-NET-2, the requirement of security it verified there -- \
             {IN_THE_OPEN} (C-QUARANTINE-2, \u{a7}10)"
        )),
        "{found:?}"
    );
    // The driver finding it the base's red changes nothing.
    assert_eq!(
        guarded_against(&retraced, &base, &[(FIREWALL, COMMIT)]).len(),
        1
    );
    // Its row going with the change of its trace, the change passes.
    assert_eq!(
        guarded_against(&landed_tree("/// Verifies: REQ-NET-1\n", ""), &base, &[]),
        Vec::<String>::new()
    );
    // Its requirement made another class's, the row kept.
    let mut reclassed = base.clone();
    reclassed.insert(
        "docs/specification/network.md",
        "| ID | Requirement | Source | Status | Quality | Level | Verified by |\n\
         | --- | --- | --- | --- | --- | --- | --- |\n\
         | REQ-NET-1 | A port opens. | Case | in force | reliability.faultlessness | major | test |\n\
         | REQ-NET-2 | A port shuts. | Case | in force | reliability.faultlessness | critical | test |\n",
    );
    let found = guarded_against(&reclassed, &base, &[]);
    assert!(
        found.len() == 1 && found[0].contains("the change loses REQ-NET-2, the requirement"),
        "{found:?}"
    );
    // A test of no trace by its kind, its row's `verifies:` moved outside
    // security.
    let named = landed_tree("", &classed_row(FIREWALL, Some("REQ-NET-2")));
    let outside = landed_tree("", &classed_row(FIREWALL, Some("REQ-NET-1")));
    let found = guarded_against(&outside, &named, &[]);
    assert!(
        found.len() == 1
            && found[0].starts_with(&format!(
                "ci/quarantine.tsv:3:0: {FIREWALL} is classed by `verifies: REQ-NET-2`, a \
                 requirement of security, as the base reads it"
            ))
            && found[0].contains("the change loses REQ-NET-2, the requirement"),
        "{found:?}"
    );
    // Sorted security on the base, `other` in the change: no requirement
    // of security named, the base's reading lost.
    let sorted = landed_tree(
        "/// Verifies: REQ-NET-1\n",
        &sorted_row(FIREWALL, Some("security, a port left open")),
    );
    let resorted = landed_tree("/// Verifies: REQ-NET-1\n", &row);
    let found = guarded_against(&resorted, &sorted, &[]);
    assert!(
        found.len() == 1
            && found[0].contains(
                "the base traced it to no requirement of security, and the change loses the \
                 base's reading of it"
            ),
        "{found:?}"
    );
}

/// Verifies: REQ-CI-6202. Technique: decision table over the test of a
/// landed row of security of the base's -- renamed, moved to another
/// module, removed with its row kept, removed with its row taken out, and
/// renamed with its row renamed along and traced outside security. Oracle:
/// the coordinator's ruling of 2026-12-30 on the follow-up of landuntilone:
/// a change that renames, moves or removes the row's test while the row is
/// security on the base is refused, naming the requirement the base's
/// trace named.
#[test]
fn a_change_keeps_the_test_of_a_landed_red_of_security_of_the_base_s() {
    let row = classed_row(FIREWALL, None);
    let base = landed_tree("/// Verifies: REQ-NET-2\n", &row);
    let rewritten = |rules: &str, listed: &str| {
        let mut tree = landed_tree("", listed);
        tree.insert("crates/atomos-ingress/src/rules.rs", rules);
        tree
    };
    let shuts =
        "#[cfg(test)]\nmod tests {\n/// Verifies: REQ-NET-1\n#[test]\nfn a_port_shuts() {}\n}\n";
    let moved =
        "#[cfg(test)]\nmod checks {\n/// Verifies: REQ-NET-2\n#[test]\nfn a_port_opens() {}\n}\n";
    let along = classed_row(
        "atomos-ingress/lib/atomos_ingress/rules::tests::a_port_shuts",
        None,
    );
    for (rules, listed, line) in [
        (shuts, row.as_str(), 3),
        (moved, row.as_str(), 3),
        ("pub fn open() {}\n", row.as_str(), 3),
        ("pub fn open() {}\n", "", 0),
        (shuts, along.as_str(), 0),
    ] {
        let found = guarded_against(&rewritten(rules, listed), &base, &[]);
        assert_eq!(found.len(), 1, "{rules}: {found:?}");
        assert!(
            found[0].starts_with(&format!(
                "ci/quarantine.tsv:{line}:0: {FIREWALL} is a test of security: it verifies \
                 REQ-NET-2, whose quality characteristic is security, as the base reads it, and \
                 the change renames, moves or removes its test -- its function is found in no \
                 file of the test program lib/atomos_ingress of atomos-ingress -- while the \
                 base's list holds its row: the change loses REQ-NET-2, the requirement of \
                 security it verified there -- {IN_THE_OPEN}; else mend it"
            )),
            "{rules}: {found:?}"
        );
    }
}

/// Verifies: REQ-CI-6202. Technique: decision table over a landed row of
/// the base's -- of security by its trace, by its `verifies:`, by its class
/// and by none, each kept as it is or taken out with its test kept,
/// mended; and one of no security re-traced, named or its test renamed.
/// Oracle: the coordinator's ruling of 2026-12-30 on the follow-up of
/// landuntilone: only a row the base found security and the change does not,
/// or whose test the change renames, moves or removes, is refused.
#[test]
fn a_landed_red_of_the_base_s_kept_mended_or_of_no_security_passes() {
    for (doc, row) in [
        ("/// Verifies: REQ-NET-2\n", classed_row(FIREWALL, None)),
        ("", classed_row(FIREWALL, Some("REQ-NET-2"))),
        (
            "/// Verifies: REQ-NET-1\n",
            sorted_row(FIREWALL, Some("security, a port left open")),
        ),
        ("/// Verifies: REQ-NET-1\n", sorted_row(FIREWALL, None)),
    ] {
        let base = landed_tree(doc, &row);
        assert!(
            super::of_security(&base, &base, &landed_of(&row)).is_some(),
            "{row}"
        );
        assert_eq!(
            guarded_against(&base, &base, &[]),
            Vec::<String>::new(),
            "{row}"
        );
        assert_eq!(
            guarded_against(&landed_tree(doc, ""), &base, &[]),
            Vec::<String>::new(),
            "{row}"
        );
    }
    let row = classed_row(FIREWALL, None);
    let base = landed_tree("/// Verifies: REQ-NET-1\n", &row);
    assert_eq!(super::of_security(&base, &base, &landed_of(&row)), None);
    let mut renamed = base.clone();
    renamed.insert(
        "crates/atomos-ingress/src/rules.rs",
        "#[cfg(test)]\nmod tests {\n/// Verifies: REQ-NET-1\n#[test]\nfn a_port_shuts() {}\n}\n",
    );
    for tree in [
        landed_tree("/// Verifies: REQ-NET-2\n", &row),
        landed_tree(
            "/// Verifies: REQ-NET-1\n",
            &classed_row(FIREWALL, Some("REQ-NET-1")),
        ),
        renamed,
    ] {
        assert_eq!(guarded_against(&tree, &base, &[]), Vec::<String>::new());
    }
}
