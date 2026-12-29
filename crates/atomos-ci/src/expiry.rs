// SPDX-License-Identifier: Apache-2.0

//! The calendar over the lists of `ci/` (CONTRIBUTING §10; decision 0412
//! point 6, the coordinator's answer (a) to its PF6, 2026-12-27 20:45): a
//! debt past its last day ([`atomos_conformance::lists::expired`]) is
//! refused where work lands and where a release is made, never by a
//! block's stages, whose verdict must not change because a day came -- the
//! toolchain's rule ([`crate::toolchain`]; the coordinator's rulings of
//! 2026-12-23 22:09 and 2026-12-24 11:50) made general. The owner's rule
//! that a row past its day fails (D-20261224-0210, item 3; decision 0279
//! §5) is kept there. Two places ask it, by one judgement:
//!
//! - **the landing**, `cargo xtask validate fold` after each block picked onto
//!   the stack ([`landed`]), by the coordinator's ruling of 2026-12-29
//!   10:50: the result against the stack -- a landing that brings a debt
//!   past its day is refused, and so is one that ends none where the stack
//!   -- `develop` -- holds some, until the debts are ended or their rows
//!   taken off; one that ends some and brings none lands, so that a day
//!   past many debts holds no mend of a part of them. A pick whose change
//!   is the exact inverse of a commit the stack landed -- a revert, judged
//!   on the trees, never on its message -- lands whatever the calendar, as
//!   a revert goes first (decision 0424 point 7; the same ruling). The quarantine's
//!   rows count as every list's until its own verdict narrows what a row
//!   past its day holds to the landings that change its test program's
//!   crate (decision 0424 point 5, roadmap row of 01-redcourse);
//! - **the release tier**'s job `contract/expiry` ([`run`]): every debt,
//!   the quarantine's too -- the release gate refuses a release over a
//!   departure past its day (decision 0412 point 9).
//!
//! What the tree alone decides of a debt -- its form, its horizon from the
//! day of the commit that writes it, its row, its grant -- C-LISTS-1 holds
//! in every stage; and the driver notes in every run each debt in its last
//! fourteen days and each past them, so that a lane knows before it hands
//! a tree over (`crate::rules`).

use std::collections::BTreeSet;
use std::fs::File;
use std::path::Path;

use atomos_conformance::Day;
use atomos_conformance::lists::{Expired, expired};

use crate::repository::{self, Changed};
use crate::run::Outcome;

/// What the judgement reads of a tree: the lists.
const PLACES: &[&str] = &["ci/"];

/// A pick: the commit `theirs` on its one parent, `base`.
#[derive(Debug, Clone, Copy)]
pub struct Pick<'a> {
    /// The commit's parent.
    pub base: &'a str,
    /// The block's commit.
    pub theirs: &'a str,
}

/// What the landing judged of the calendar ([`landed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landing {
    /// What it refuses; empty where it lands.
    pub refused: Vec<String>,
    /// The commit of the stack the pick undoes exactly, where it lands
    /// only for that.
    pub undoes: Option<String>,
}

/// What the landing of the index -- `pick` applied -- onto the commit
/// `stack` of the repository at `root` brings of debts past their last day
/// on `today`: each that the stack does not hold, and -- where the stack
/// holds some and the index ends none of them -- each the stack holds;
/// nothing where the pick undoes a commit of the stack exactly.
///
/// # Errors
///
/// Git could not read the stack, the index or the pick's change.
pub fn landed(
    root: &Path,
    stack: &str,
    pick: Pick<'_>,
    today: Day,
) -> Result<Landing, repository::Error> {
    let refused = refused(
        &expired(&repository::committed(root, stack, PLACES)?, today),
        &expired(&repository::index(root, PLACES)?, today),
    );
    if refused.is_empty() {
        return Ok(Landing {
            refused,
            undoes: None,
        });
    }
    let undoes = reverted(root, stack, pick)?;
    Ok(Landing {
        refused: if undoes.is_some() {
            Vec::new()
        } else {
            refused
        },
        undoes,
    })
}

/// The commit of the history up to `stack` whose change `pick`'s undoes
/// exactly, file by file, judged on the trees alone; none where it undoes
/// none, or changes nothing.
///
/// # Errors
///
/// Git could not read the changes.
fn reverted(root: &Path, stack: &str, pick: Pick<'_>) -> Result<Option<String>, repository::Error> {
    let changed = repository::changed_between(root, pick.base, pick.theirs)?;
    if changed.is_empty() {
        return Ok(None);
    }
    let paths: Vec<&str> = changed.iter().map(|file| file.path.as_str()).collect();
    Ok(undone(
        &changed,
        &repository::changes_of(root, stack, &paths)?,
    ))
}

/// The first of `landed`, commits with the files each changes, whose change
/// `pick` undoes exactly: the same files, each put back as it was before.
fn undone(pick: &[Changed], landed: &[(String, Vec<Changed>)]) -> Option<String> {
    let wanted: BTreeSet<Changed> = pick.iter().map(Changed::undone).collect();
    landed
        .iter()
        .find(|(_, changed)| changed.iter().cloned().collect::<BTreeSet<_>>() == wanted)
        .map(|(commit, _)| commit.clone())
}

/// What a landing whose stack holds the debts past their day `held` and
/// whose result holds `left` brings that it may not ([`landed`]): a debt is
/// one by its list, its subject and its keyed columns, wherever its row
/// stands.
fn refused(held: &[Expired], left: &[Expired]) -> Vec<String> {
    let key = |debt: &Expired| (debt.path.clone(), debt.subject.clone(), debt.keyed.clone());
    let before: BTreeSet<_> = held.iter().map(key).collect();
    let after: BTreeSet<_> = left.iter().map(key).collect();
    let mut found: Vec<String> = left
        .iter()
        .filter(|debt| !before.contains(&key(debt)))
        .map(|debt| format!("{debt}; the landing brings it"))
        .collect();
    if !held.is_empty() && before.is_subset(&after) {
        found.extend(left.iter().filter(|debt| before.contains(&key(debt))).map(|debt| {
            format!(
                "{debt}; the stack holds it, and a landing past a debt's day ends at least one \
                 of the stack's"
            )
        }));
    }
    found
}

/// The release tier's job: every debt of the index of the repository at
/// `root` against `today`, the day of the run, what it found written to
/// `log`; how the job comes out.
#[must_use]
pub fn run(root: &Path, log: File, today: Day) -> Outcome {
    let (lines, outcome) = judged(root, today);
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes and how the job comes out, on `today`.
fn judged(root: &Path, today: Day) -> (Vec<String>, Outcome) {
    let tree = match repository::index(root, PLACES) {
        Ok(tree) => tree,
        Err(error) => {
            let why = format!(
                "the index could not be read: {}",
                atomos_error::said(&error)
            );
            return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
        }
    };
    let found = expired(&tree, today);
    let mut lines: Vec<String> = found.iter().map(|debt| format!("  FAIL  {debt}")).collect();
    lines.push(format!(
        "        {} debt(s) of the lists of ci/ past their last day on {today}: judged where work \
         lands and where a release is made, never in a block's stages (decision 0412 point 6)",
        found.len()
    ));
    let outcome = if found.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "{} debt(s) of ci/ past their last day",
            found.len()
        ))
    };
    (lines, outcome)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_conformance::Day;
    use atomos_conformance::lists::Expired;

    use super::{Landing, Pick, judged, landed, refused, run};
    use crate::run::Outcome;

    /// Git asked in `root`, which must agree.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// `text` written to `path` under `root` and staged.
    fn staged(root: &Path, path: &str, text: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
        git(root, &["add", path]);
    }

    /// The day `text` writes.
    fn day(text: &str) -> Day {
        Day::written(text).expect("a day")
    }

    /// A repository whose index holds a list of one debt ending on
    /// 2026-01-07, and the quarantine of one test ending on 2026-01-03:
    /// days before any run of these tests.
    fn repository() -> tempfile::TempDir {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        git(directory.path(), &["init", "-q"]);
        repository_in(directory.path());
        directory
    }

    /// The lists of [`repository`] staged in the repository at `root`.
    fn repository_in(root: &Path) {
        staged(
            root,
            "ci/a.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2026-01-07\trow: M0.1\twhy\n",
        );
        staged(
            root,
            "ci/quarantine.tsv",
            "# kind: exceptions\n# columns:\ttest\twhy\n\
             a/lib/a/t\tuntil: 2026-01-03\trow: M0.1\tgranted: Q-643\twhy\n",
        );
    }

    /// A debt of `path` past its day, of `subject`, its row on `line`.
    fn debt(path: &str, line: usize, subject: &str) -> Expired {
        Expired {
            path: path.to_owned(),
            line,
            subject: subject.to_owned(),
            keyed: Vec::new(),
            until: day("2026-01-07"),
        }
    }

    /// Verifies: REQ-CI-6170. Technique: equivalence partitions over what
    /// the stack holds of debts past their day against what the landing
    /// leaves -- none and none, none and one, two and one of them, two and
    /// both, two and one of them beside one more, one of them moved to
    /// another line, one of the same subject in another list, two of one
    /// subject told apart by their keyed columns. Oracle: specification
    /// (decision 0412 point 6) -- a landing brings no debt past its day
    /// and, where the stack holds some, ends one; a debt is one by its
    /// list, its subject and its keyed columns.
    #[test]
    fn a_landing_brings_no_debt_past_its_day_and_ends_one_where_the_stack_holds_some() {
        let said = |held: &[Expired], left: &[Expired]| {
            refused(held, left)
                .iter()
                .map(|found| {
                    found
                        .split(" expired")
                        .next()
                        .unwrap_or_default()
                        .to_owned()
                })
                .collect::<Vec<_>>()
        };
        let (a, b, c) = (
            debt("ci/a.tsv", 3, "a.rs"),
            debt("ci/a.tsv", 4, "b.rs"),
            debt("ci/a.tsv", 5, "c.rs"),
        );
        assert_eq!(said(&[], &[]), Vec::<String>::new());
        assert_eq!(said(&[], std::slice::from_ref(&a)), ["ci/a.tsv:3: a.rs"]);
        assert_eq!(
            said(&[a.clone(), b.clone()], std::slice::from_ref(&b)),
            Vec::<String>::new()
        );
        assert_eq!(
            said(&[a.clone(), b.clone()], &[a.clone(), b.clone()]),
            ["ci/a.tsv:3: a.rs", "ci/a.tsv:4: b.rs"]
        );
        assert_eq!(
            said(&[a.clone(), b.clone()], &[b.clone(), c]),
            ["ci/a.tsv:5: c.rs"]
        );
        assert_eq!(
            said(std::slice::from_ref(&a), &[debt("ci/a.tsv", 9, "a.rs")]),
            ["ci/a.tsv:9: a.rs"]
        );
        assert_eq!(
            said(std::slice::from_ref(&a), &[debt("ci/b.tsv", 3, "a.rs")]),
            ["ci/b.tsv:3: a.rs"]
        );
        assert_eq!(
            refused(&[a.clone(), b], std::slice::from_ref(&a)),
            Vec::<String>::new()
        );
        let keyed = |lines: &str| Expired {
            keyed: vec![lines.to_owned()],
            ..a.clone()
        };
        assert_eq!(
            said(&[keyed("1-3"), keyed("9")], &[keyed("9")]),
            Vec::<String>::new()
        );
        // One brought, and the stack's ended by none.
        assert_eq!(refused(&[keyed("9")], &[keyed("9"), keyed("1-3")]).len(), 2);
        assert_eq!(
            refused(&[], std::slice::from_ref(&a)),
            [
                "ci/a.tsv:3: a.rs expired on 2026-01-07: end the breach and take the row off -- a \
                 later day is the owner's to grant (granted: Q-<n>); the landing brings it"
            ]
        );
        assert_eq!(
            refused(std::slice::from_ref(&a), std::slice::from_ref(&a)),
            [
                "ci/a.tsv:3: a.rs expired on 2026-01-07: end the breach and take the row off -- a \
                 later day is the owner's to grant (granted: Q-<n>); the stack holds it, and a \
                 landing past a debt's day ends at least one of the stack's"
            ]
        );
    }

    /// The staged tree committed in `root` as `message`: the commit's name.
    fn committed(root: &Path, message: &str) -> String {
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                message,
            ],
        );
        let said = atomos_testkit::run::Run::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// Verifies: REQ-CI-6170. Technique: boundary values over the day of
    /// the landing against each debt's last day, and fault injection -- a
    /// stack Git cannot read. Oracle: specification (decision 0412 point 6)
    /// -- the landing reads the stack's lists from its commit and the
    /// result's from the index, and refuses from the day after a debt's
    /// last and not on it, the quarantine's too until its verdict narrows
    /// what a row of it holds (decision 0424 point 5); a pick that changes
    /// nothing undoes nothing.
    #[test]
    fn the_landing_reads_the_stack_s_lists_and_the_index_s() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        staged(root, "README.md", "the stack\n");
        let stack = committed(root, "the stack");
        repository_in(root);
        let pick = Pick {
            base: &stack,
            theirs: &stack,
        };
        let refused = |today: &str| landed(root, "HEAD", pick, day(today)).expect("read");
        for passing in ["2026-01-01", "2026-01-03"] {
            assert_eq!(
                refused(passing),
                Landing {
                    refused: Vec::new(),
                    undoes: None
                },
                "{passing}"
            );
        }
        let found = refused("2026-01-04").refused;
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with("ci/quarantine.tsv:3: a/lib/a/t expired on 2026-01-03"));
        let found = refused("2026-01-08");
        assert_eq!(found.undoes, None);
        let found = found.refused;
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].starts_with("ci/a.tsv:3: a.rs expired on 2026-01-07"));
        assert!(found[1].starts_with("ci/quarantine.tsv:3: a/lib/a/t expired on 2026-01-03"));
        assert!(
            found
                .iter()
                .all(|found| found.ends_with("the landing brings it"))
        );
        assert!(landed(root, "no-such-commit", pick, day("2026-01-08")).is_err());
    }

    /// Verifies: REQ-CI-6170. Technique: scenario over a real history -- a
    /// stack past two debts' day, a block landed on it, and picks of its
    /// revert as Git writes it, of the revert with one line more, and of
    /// one that changes the files another way. Oracle: the coordinator's
    /// ruling of 2026-12-29 10:50 (decision 0424 point 7, a revert goes
    /// first): a pick whose change is the exact inverse of a landed commit
    /// lands whatever the calendar, judged on the trees, never on the
    /// message; one line more, and it is held as every landing is.
    #[test]
    fn an_exact_revert_lands_on_a_day_past_debts_and_one_line_more_is_held() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q", "-b", "develop"]);
        staged(root, "README.md", "the stack\n");
        repository_in(root);
        committed(root, "the stack, past two debts' day");
        staged(root, "a.rs", "fn a() {}\n");
        staged(root, "README.md", "the stack, and a block\n");
        let block = committed(root, "a block that went wrong");
        let judged = |theirs: &str| {
            git(root, &["checkout", "-q", "--detach", &block]);
            git(root, &["cherry-pick", "--no-commit", theirs]);
            let base = format!("{theirs}^");
            let said = landed(
                root,
                "develop",
                Pick {
                    base: &base,
                    theirs,
                },
                day("2026-01-08"),
            )
            .expect("read");
            git(root, &["reset", "-q", "--hard", &block]);
            said
        };
        // Its revert, as `git revert` writes it, and with a message of no
        // revert's.
        git(root, &["checkout", "-q", "-b", "revert"]);
        git(root, &["rm", "-q", "a.rs"]);
        staged(root, "README.md", "the stack\n");
        let revert = committed(root, "the stack as it was");
        assert_eq!(
            judged(&revert),
            Landing {
                refused: Vec::new(),
                undoes: Some(block.clone())
            }
        );
        // The revert with one line more.
        git(root, &["checkout", "-q", "-b", "more", &block]);
        git(root, &["rm", "-q", "a.rs"]);
        staged(root, "README.md", "the stack\none line more\n");
        let more = committed(root, "Revert \"a block that went wrong\"");
        let held = judged(&more);
        assert_eq!(held.undoes, None);
        assert_eq!(held.refused.len(), 2, "{held:?}");
        // One file of it undone alone.
        git(root, &["checkout", "-q", "-b", "half", &block]);
        git(root, &["rm", "-q", "a.rs"]);
        let half = committed(root, "half of it");
        assert_eq!(judged(&half).undoes, None);
    }

    /// Verifies: REQ-CI-6170. Technique: boundary values over the day of
    /// the release against each debt's last day, and fault injection -- an
    /// index Git cannot read. Oracle: specification (decision 0412 points 6
    /// and 9) -- the release tier's job fails on every debt past its day,
    /// the quarantine's too, says each and how many, passes on their last
    /// days, and fails where the lists cannot be read.
    #[test]
    fn the_release_tier_refuses_every_debt_past_its_day() {
        let directory = repository();
        let root = directory.path();
        let (lines, outcome) = judged(root, day("2026-01-03"));
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(
            lines,
            [
                "        0 debt(s) of the lists of ci/ past their last day on 2026-01-03: judged \
              where work lands and where a release is made, never in a block's stages (decision \
              0412 point 6)"
            ]
        );
        let (lines, outcome) = judged(root, day("2026-01-08"));
        assert_eq!(
            outcome,
            Outcome::Failed("2 debt(s) of ci/ past their last day".to_owned())
        );
        assert!(lines[0].starts_with("  FAIL  ci/a.tsv:3: a.rs expired on 2026-01-07"));
        assert!(
            lines[1].starts_with("  FAIL  ci/quarantine.tsv:3: a/lib/a/t expired on 2026-01-03")
        );
        assert!(lines[2].starts_with("        2 debt(s)"), "{lines:?}");
        let nowhere = tempfile::tempdir().expect("a directory");
        let (lines, outcome) = judged(nowhere.path(), day("2026-01-08"));
        assert!(matches!(outcome, Outcome::Failed(_)));
        assert!(
            lines[0].starts_with("  FAIL  the index could not be read"),
            "{lines:?}"
        );
        // The job writes what it judged to its log.
        let log = directory.path().join("expiry.log");
        let outcome = run(
            root,
            std::fs::File::create(&log).expect("made"),
            day("2026-01-08"),
        );
        assert_eq!(
            outcome,
            Outcome::Failed("2 debt(s) of ci/ past their last day".to_owned())
        );
        assert!(
            std::fs::read_to_string(&log)
                .expect("read")
                .contains("FAIL  ci/a.tsv:3: a.rs expired on 2026-01-07"),
        );
    }
}
