// SPDX-License-Identifier: Apache-2.0

//! The runner's tests: the record, the moves, the reds sorted and queued,
//! the bisect's unit, the predicates, and the runs end to end. Apart from
//! the runner so that each file stays within CONTRIBUTING.md 5d rule 10's
//! 3,000 lines.

#![cfg(test)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::bisect::{self, Block, Found, Predicate, Probed, Trees};
use super::probe::{BuildPredicate, StagePredicate, TestPredicate, verdict_of};
use super::record::{Record, RunRow, TestRow};
use super::{
    BATCHES, GitTrees, Kind, Move, Next, OVERDUE, Outcome, QUEUE, Sorted, any_started, badness,
    batches_between, batches_listed, bisect_next, host_of, new_reds, outcome_of, overdue, sorted,
    taken, tests_of,
};
use crate::process::Program;

/// Git in `directory`, its answer.
fn git(directory: &Path, arguments: &[&str]) -> String {
    let said = Program::new("git")
        .args(arguments)
        .current_dir(directory)
        .env("GIT_AUTHOR_NAME", "atomos")
        .env("GIT_AUTHOR_EMAIL", "fixture@atomos.invalid")
        .env("GIT_COMMITTER_NAME", "atomos")
        .env("GIT_COMMITTER_EMAIL", "fixture@atomos.invalid")
        .output(atomos_testkit::timeout::Timeout::Start.duration())
        .expect("git ran");
    assert!(said.exit.success(), "git {arguments:?}: {said:?}");
    String::from_utf8_lossy(&said.output).trim().to_owned()
}

/// A repository of a first commit and eight batches of eight commits
/// on `develop`, the file `broken` added by the sixth commit of the
/// third batch; each batch's move written into `spool`, two blocks of
/// four each. The repository, its first commit, and every commit by
/// its name `c<batch>-<commit>`.
fn scratch(directory: &Path, spool: &Path) -> (PathBuf, String, Vec<(String, String)>) {
    let repository = directory.join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    git(&repository, &["init", "-q", "-b", "develop"]);
    std::fs::write(repository.join("Cargo.lock"), "version = 4\n").expect("written");
    git(&repository, &["add", "--all"]);
    git(&repository, &["commit", "-q", "-m", "g"]);
    let good = git(&repository, &["rev-parse", "HEAD"]);
    let mut commits = Vec::new();
    for batch in 0..8 {
        let mut hashes = Vec::new();
        for commit in 0..8 {
            let name = format!("c{batch}-{commit}");
            std::fs::write(repository.join("counter"), &name).expect("written");
            if name == "c2-5" {
                std::fs::write(repository.join("broken"), "planted\n").expect("written");
            }
            git(&repository, &["add", "--all"]);
            git(&repository, &["commit", "-q", "-m", &name]);
            let hash = git(&repository, &["rev-parse", "HEAD"]);
            commits.push((name, hash.clone()));
            hashes.push(hash);
        }
        std::fs::write(
            spool.join(format!("move-{batch}")),
            format!(
                "{}\nlane{batch}a\t{}\nlane{batch}b\t{}\n",
                hashes[7],
                hashes[..4].join(" "),
                hashes[4..].join(" ")
            ),
        )
        .expect("written");
    }
    (repository, good, commits)
}

/// The planted test: red where its tree holds `broken`, and the lock
/// as committed.
struct Planted {
    locks: Vec<String>,
}

impl Predicate for Planted {
    fn said(&self) -> String {
        "the planted file".to_owned()
    }

    fn judge(&mut self, _: &str, tree: &Path) -> Probed {
        self.locks
            .push(std::fs::read_to_string(tree.join("Cargo.lock")).expect("a lock"));
        if tree.join("broken").exists() {
            Probed::Red
        } else {
            Probed::Green
        }
    }
}

/// Verifies: the study landingdesign §3.7 and the coordinator's
/// addendum of 2026-12-28 05:19 (point 1) -- on a scratch repository,
/// a culprit planted inside the third of eight batches of eight is
/// found to its commit and its block over the batches the landing's
/// moves listed; every probe runs in a fresh tree of its commit, which
/// a changed lock left in the checkout never reaches (a breaker), and
/// no tree is left behind. Technique: scenario on a real repository,
/// state transition of the spool (moves taken, files removed). Oracle:
/// the planted commit and lane; Git's own list of worktrees; the lock
/// as committed.
#[test]
fn a_culprit_planted_in_a_scratch_repository_is_found_in_fresh_trees() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let spool = directory.path().join("spool");
    let record = directory.path().join("record");
    std::fs::create_dir_all(&spool).expect("made");
    std::fs::create_dir_all(&record).expect("made");
    let (repository, good, commits) = scratch(directory.path(), &spool);
    // A lock changed in the checkout, as a bisect's build once left one.
    std::fs::write(repository.join("Cargo.lock"), "changed by a run\n").expect("written");
    assert_eq!(taken(&spool, &record, 1000).expect("taken"), 8);
    assert_eq!(std::fs::read_dir(&spool).expect("read").count(), 0);
    let bad = commits
        .last()
        .map(|(_, hash)| hash.clone())
        .expect("commits");
    let batches = batches_between(&repository, &record, &good, &bad).expect("batches");
    assert_eq!(batches.len(), 8);
    assert!(
        batches
            .iter()
            .all(|batch| batch.commits.len() == 8 && batch.blocks.len() == 2)
    );
    let scratch = directory.path().join("trees");
    std::fs::create_dir_all(&scratch).expect("made");
    let mut trees = GitTrees::of(&repository, &scratch).expect("trees");
    let mut predicate = Planted { locks: Vec::new() };
    let found = bisect::bisect(&mut trees, &mut predicate, &good, &batches);
    let culprit = found.culprit().expect("a culprit");
    let hash = |name: &str| {
        commits
            .iter()
            .find(|(commit, _)| commit == name)
            .map(|(_, hash)| hash.clone())
            .expect("named")
    };
    assert_eq!(culprit.commits, [hash("c2-5")]);
    assert_eq!(culprit.without, hash("c2-4"));
    assert_eq!(
        culprit.block.as_ref().map(|block| block.lane.as_str()),
        Some("lane2b")
    );
    assert!(culprit.proven());
    assert!(predicate.locks.iter().all(|lock| lock == "version = 4\n"));
    // Nothing left behind: Git knows the checkout alone, and the
    // trees' directory is empty.
    let listed = git(&repository, &["worktree", "list", "--porcelain"]);
    assert_eq!(listed.matches("worktree ").count(), 1, "{listed}");
    drop(trees);
    assert_eq!(std::fs::read_dir(&scratch).expect("read").count(), 0);
    // A tree of no commit is refused, said, and judges nothing.
    let mut trees = GitTrees::of(&repository, &scratch).expect("trees");
    assert!(
        trees
            .laid("0000000000000000000000000000000000000000")
            .is_err()
    );
}

/// Verifies: a probe's tree leaves with Git's note of it alone -- a
/// second worktree of the repository whose folder is away keeps its
/// registration through a probe, and through the removal of a tree Git
/// cannot remove itself (its folder gone first), whose note goes all
/// the same. Technique: state transition of Git's list of worktrees.
/// Oracle: the coordinator's note of 2026-12-31 05:08 (no prune of the
/// whole repository); Git's own list.
#[test]
fn a_probe_s_tree_leaves_another_tree_s_registration_alone() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let repository = directory.path().join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    git(&repository, &["init", "-q", "-b", "develop"]);
    std::fs::write(repository.join("file"), "one\n").expect("written");
    git(&repository, &["add", "--all"]);
    git(&repository, &["commit", "-q", "-m", "one"]);
    let commit = git(&repository, &["rev-parse", "HEAD"]);
    // Another lane's worktree, its folder away (a disk not mounted).
    let other = directory.path().join("other");
    let path = other.display().to_string();
    git(
        &repository,
        &["worktree", "add", "--detach", "--quiet", &path, &commit],
    );
    std::fs::remove_dir_all(&other).expect("away");
    let registered = |repository: &Path| {
        let listed = git(repository, &["worktree", "list", "--porcelain"]);
        listed
            .lines()
            .filter_map(|line| line.strip_prefix("worktree "))
            .map(PathBuf::from)
            .collect::<Vec<_>>()
    };
    let scratch = directory.path().join("trees");
    let mut trees = GitTrees::of(&repository, &scratch).expect("trees");
    let tree = trees.laid(&commit).expect("laid");
    assert_eq!(registered(&repository).len(), 3);
    trees.removed(&tree);
    assert!(!tree.exists());
    let left = registered(&repository);
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(left.iter().any(|kept| kept.ends_with("other")), "{left:?}");
    // A tree whose folder went first: Git's remove refuses it, its note
    // goes alone.
    let tree = trees.laid(&commit).expect("laid");
    std::fs::remove_dir_all(&tree).expect("removed");
    trees.removed(&tree);
    let left = registered(&repository);
    assert_eq!(left.len(), 2, "{left:?}");
    assert!(left.iter().any(|kept| kept.ends_with("other")), "{left:?}");
}

/// Verifies: the coalescing of moves -- every move in the spool taken
/// by one start, each once; a move written during a run stays for the
/// next start; a move of no top is taken and said as nothing. Technique:
/// state transition of the spool over three starts. Oracle: the
/// batches' table and the spool's files.
#[test]
fn the_moves_are_taken_once_each_by_the_next_start() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let spool = directory.path().join("spool");
    let record = directory.path().join("record");
    std::fs::create_dir_all(&spool).expect("made");
    std::fs::create_dir_all(&record).expect("made");
    std::fs::write(spool.join("1"), "aaa\nlane1\tx1 x2\n").expect("written");
    std::fs::write(spool.join("2"), "bbb\n").expect("written");
    assert_eq!(taken(&spool, &record, 10).expect("taken"), 2);
    // Written while the run went on: the next start's.
    std::fs::write(spool.join("3"), "ccc\nlane3\tx3\n").expect("written");
    std::fs::write(spool.join("4"), "\n\n").expect("written");
    assert_eq!(taken(&spool, &record, 20).expect("taken"), 2);
    assert_eq!(taken(&spool, &record, 30).expect("taken"), 0);
    // The batches as the record lists them: a row of no block is a
    // batch with none; a line that is no row refuses the list, named,
    // never passed over (review posttier finding 8).
    let listed = batches_listed(&record).expect("listed");
    assert_eq!(listed.get("bbb"), Some(&(10, Vec::new())));
    assert_eq!(
        listed.get("aaa"),
        Some(&(
            10,
            vec![Block {
                lane: "lane1".to_owned(),
                commits: vec!["x1".to_owned(), "x2".to_owned()]
            }]
        ))
    );
    let broken = directory.path().join("broken");
    std::fs::create_dir_all(&broken).expect("made");
    for line in ["10\taaa\t-", "soon\taaa\t-\t-"] {
        std::fs::write(
            broken.join(BATCHES),
            format!("{}\n{line}\n", super::record::header(&super::BATCHES_FORM)),
        )
        .expect("written");
        let refused = batches_listed(&broken).expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains("line 3"),
            "{refused:?}"
        );
        assert!(taken(&spool, &broken, 1).is_err(), "{line}");
    }
    // A spool that is not there, a list that cannot be read: errors.
    assert!(taken(&directory.path().join("gone"), &record, 1).is_err());
    let unreadable = directory.path().join("unreadable");
    std::fs::create_dir_all(unreadable.join(BATCHES)).expect("made");
    assert!(taken(&spool, &unreadable, 1).is_err());
    // A move still being written, under a name with a dot: not taken.
    std::fs::write(spool.join(".5"), "ddd\n").expect("written");
    assert_eq!(taken(&spool, &record, 40).expect("taken"), 0);
    assert!(spool.join(".5").is_file());
    assert_eq!(
        std::fs::read_to_string(record.join(BATCHES)).expect("read"),
        "# kind: data\n# columns:\twhen\ttop\tlane\tcommits\n10\taaa\tlane1\tx1 x2\n\
         10\tbbb\t-\t-\n20\tccc\tlane3\tx3\n"
    );
    assert_eq!(Move::read("a b\n"), Ok(None));
    assert_eq!(Move::read("\n \n"), Ok(None));
    // A line after the top that is no lane and its commits: refused by its
    // line, never passed over (coretech-r65 K13), and the move left in the
    // spool.
    for (text, line) in [
        ("top\n\nlane1 x1\n", 3),
        ("top\nlane1\tx1\tx2\n", 2),
        ("\ntop\nlane1\t\n", 3),
    ] {
        assert_eq!(
            Move::read(text).map_err(|refused| refused.line),
            Err(line),
            "{text:?}"
        );
    }
    std::fs::write(spool.join("6"), "eee\nlane6 x6\n").expect("written");
    let refused = taken(&spool, &record, 50).expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains("line 2"),
        "{refused:?}"
    );
    assert!(spool.join("6").is_file());
    std::fs::remove_file(spool.join("6")).expect("removed");
    // A block of no commits: written as one that says none.
    let empty = Move {
        top: "t".to_owned(),
        blocks: vec![Block {
            lane: "l".to_owned(),
            commits: Vec::new(),
        }],
    };
    assert_eq!(empty.rows(1)[0][3], "-");
}

/// Verifies: a move no judging run started after within three hours is
/// said, and only such a move -- one a run took, and one still in the
/// spool, which no run started to take -- whatever order the batches'
/// rows are in: two moves taken together, the newer judged, the older's
/// row last, is said never (review posttier finding 7, its breaker).
/// Technique: boundary at three hours; partition of the runs (none,
/// judged, unjudged, cut, started before the taking). Oracle:
/// landingdesign §3.2.
#[test]
fn a_move_without_its_run_within_three_hours_is_said() {
    let three = OVERDUE.as_secs();
    let batches = |rows: &[(&str, u64)]| -> BTreeMap<String, (u64, Vec<Block>)> {
        rows.iter()
            .map(|(top, when)| ((*top).to_owned(), (*when, Vec::new())))
            .collect()
    };
    let apart = batches(&[("old", 100), ("top", 200)]);
    let run = |outcome: &str, started: u64| Record {
        runs: vec![RunRow {
            tree: "top".to_owned(),
            base: None,
            started,
            ended: started + 100,
            outcome: outcome.to_owned(),
        }],
        ..Record::default()
    };
    assert_eq!(overdue(&Record::default(), &apart, &[], 100 + three), None);
    let late = overdue(&Record::default(), &apart, &[], 101 + three).expect("overdue");
    assert!(
        late.starts_with("develop moved to old 180 minutes ago"),
        "{late}"
    );
    // A judging run started after both were taken: both judged.
    assert_eq!(overdue(&run("failed", 300), &apart, &[], 10 * three), None);
    assert_eq!(overdue(&run("passed", 200), &apart, &[], 10 * three), None);
    // One started between the two: the newer stays unjudged.
    let late = overdue(&run("failed", 150), &apart, &[], 201 + three).expect("overdue");
    assert!(late.starts_with("develop moved to top"), "{late}");
    // A run that judged nothing whole judges no move.
    for outcome in ["unjudged", "cut"] {
        assert!(
            overdue(&run(outcome, 300), &apart, &[], 201 + three).is_some(),
            "{outcome}"
        );
    }
    // Taken together by one start, the newer judged: the older's row,
    // wherever it sorts, is judged with it.
    let together = batches(&[("zzz-older", 200), ("aaa-newer", 200)]);
    assert_eq!(
        overdue(&run("failed", 200), &together, &[], 10 * three),
        None
    );
    assert_eq!(
        overdue(&Record::default(), &BTreeMap::new(), &[], 10 * three),
        None
    );
    // A move no run took from the spool.
    let spooled = [("new".to_owned(), 300), ("newer".to_owned(), 400)];
    assert_eq!(
        overdue(&run("failed", 300), &apart, &spooled, 300 + three),
        None
    );
    let late = overdue(&run("failed", 300), &apart, &spooled, 301 + three).expect("overdue");
    assert!(
        late.starts_with("develop moved to new 180 minutes ago")
            && late.contains("took it from the spool"),
        "{late}"
    );
}

/// Verifies: the coordinator's addendum of 2026-12-28 05:19, point 2 --
/// a run in which no stage started is unjudged, never red; and the
/// runner's exits. Technique: decision table over the driver's status
/// and whether a job started. Oracle: the addendum, and the driver's
/// exit codes (0, 2 with skips, 1).
#[test]
fn a_run_in_which_no_stage_started_is_unjudged_never_red() {
    assert_eq!(outcome_of(Some(0), true, false), Outcome::Passed);
    assert_eq!(outcome_of(Some(2), true, false), Outcome::Passed);
    assert_eq!(outcome_of(Some(1), true, false), Outcome::Failed);
    assert_eq!(outcome_of(None, true, false), Outcome::Failed);
    assert_eq!(outcome_of(None, true, true), Outcome::Cut);
    assert_eq!(outcome_of(Some(1), false, false), Outcome::Unjudged);
    assert_eq!(outcome_of(None, false, true), Outcome::Unjudged);
    assert_eq!(
        [
            Outcome::Passed,
            Outcome::Failed,
            Outcome::Cut,
            Outcome::Unjudged
        ]
        .map(Outcome::exit),
        [0, 1, 124, 75]
    );
    assert_eq!(Outcome::Cut.word(), "cut");
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    assert!(!any_started(directory.path()));
    std::fs::write(
        directory.path().join("events.jsonl"),
        "{\"event\":\"part\"}\nnot json\n",
    )
    .expect("written");
    assert!(!any_started(directory.path()));
    std::fs::write(
        directory.path().join("events.jsonl"),
        "{\"event\":\"started\",\"job\":\"docs/rules\"}\n",
    )
    .expect("written");
    assert!(any_started(directory.path()));
}

/// Verifies: develop's record holds every test a run's logs name, by
/// the lists' one identity where its start was recorded, its failure's
/// signature in 0358's normal form, a program that failed naming no
/// test, and every job the run's events say ended, each with the log it
/// came out worst in; a test several jobs ran keeps its worst outcome; a
/// probe's verdict is libtest's own. Technique: equivalence
/// partitions of libtest's outcomes, and of a probe's (ran and passed,
/// ran and failed, not held, ignored, status and line disagreeing).
/// Oracle: libtest's line forms; `atomos_conformance::quarantine::
/// signature`.
#[test]
fn a_run_s_tests_are_read_into_the_record_and_a_probe_judged_by_its_verdict() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    std::fs::write(
        directory.path().join("affected-legacy.log"),
        "     Running /w/deps/policy-0123\nrunning 2 tests\ntest a::passes ... ok\n\
         test a::fails ... FAILED\n\nfailures:\n\n---- a::fails stdout ----\n\
         thread 'a::fails' (7) panicked at crates/atomos-bus/tests/policy.rs:9:5:\n\
         left != right\n\ntest result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; \
         0 filtered out; finished in 0.00s\n\nerror: test failed: /w/deps/policy-0123 of \
         atomos-bus ended with status 101\n     Running /w/deps/aborts-00ff\nrunning 1 test\n\
         error: test failed: /w/deps/aborts-00ff of atomos-c ended with status 139\n",
    )
    .expect("written");
    // A later job ran them again: the failed test stays failed, the
    // ignored one stays passed.
    std::fs::write(
        directory.path().join("flakes-rounds.log"),
        "     Running /w/deps/policy-0123\nrunning 2 tests\ntest a::passes ... ignored\n\
         test a::fails ... ok\n",
    )
    .expect("written");
    std::fs::create_dir_all(directory.path().join("unread.log")).expect("made");
    std::fs::write(
        directory.path().join("events.jsonl"),
        "{\"event\":\"started\",\"job\":\"affected/legacy\"}\nnot json\n\
         {\"event\":\"ended\",\"job\":\"affected/legacy\",\"outcome\":\"failed\"}\n\
         {\"event\":\"ended\",\"job\":\"docs/rules\",\"outcome\":\"skipped\"}\n\
         {\"event\":\"ended\",\"job\":\"docs/style\"}\n",
    )
    .expect("written");
    let named = tests_of(directory.path(), "c9", "build5", 77);
    let rows = &named.rows;
    let mut said: Vec<(&str, &str, Option<&str>)> = rows
        .iter()
        .map(|row| {
            (
                row.test.as_str(),
                row.outcome.as_str(),
                row.signature.as_deref(),
            )
        })
        .collect();
    said.sort_unstable();
    let signature = atomos_conformance::quarantine::signature(
        "crates/atomos-bus/tests/policy.rs:9:5",
        "left != right",
    );
    assert_eq!(
        said,
        [
            ("-/aborts-00ff", "unnamed", Some("ended with status <n>")),
            ("-/policy-0123/a::fails", "failed", Some(signature.as_str())),
            ("-/policy-0123/a::passes", "passed", None),
            ("job:affected/legacy", "failed", None),
            ("job:docs/rules", "skipped", None),
        ]
    );
    let affected = directory.path().join("affected-legacy.log");
    assert_eq!(named.logs.get("-/policy-0123/a::fails"), Some(&affected));
    assert_eq!(named.logs.get("job:affected/legacy"), Some(&affected));
    assert!(rows.iter().all(|row| row.tree == "c9" && row.when == 77));
    assert!(
        badness("failed") > badness("unnamed")
            && badness("overran") == badness("failed")
            && badness("unnamed") > badness("passed")
            && badness("skipped") == badness("passed")
            && badness("passed") > badness("ignored")
    );
    assert_eq!(host_of(None), "-");
    assert_eq!(host_of(Some("\n".to_owned())), "-");
    assert_eq!(host_of(Some("Build5\n".to_owned())), "build5");
    let log = |line: &str| format!("     Running /w/deps/t-01\nrunning 1 test\n{line}\n");
    assert_eq!(verdict_of("x", &log("test x ... ok"), true), Probed::Green);
    assert_eq!(
        verdict_of("x", &log("test x ... FAILED"), false),
        Probed::Red
    );
    for (output, success) in [
        (log("test y ... ok"), true),
        (log("test x ... ignored"), true),
        (log("test x ... ok"), false),
    ] {
        assert!(
            matches!(verdict_of("x", &output, success), Probed::Unjudged(_)),
            "{output}"
        );
    }
}

/// Verifies: the new reds of a run are the tests and jobs red on its
/// tree -- failed, past their deadline, or a program ended naming no
/// test -- that passed on the tree the run before judged: what is
/// bisected or said. Technique: partition of a row's two outcomes.
/// Oracle: landingdesign §3.7 ("a test that fails on develop and passed
/// on the previous run"); the coordinator's ruling of 2026-12-29, point
/// 5 (a build, the docs, a replay).
#[test]
fn a_new_red_failed_now_and_passed_on_the_run_before() {
    let row = |tree: &str, test: &str, outcome: &str| TestRow {
        tree: tree.to_owned(),
        test: test.to_owned(),
        outcome: outcome.to_owned(),
        signature: None,
        seconds: None,
        level: None,
        when: 1,
        host: "h".to_owned(),
    };
    let record = Record {
        tests: vec![
            row("a", "t/new", "passed"),
            row("a", "t/old", "failed"),
            row("a", "t/kept", "passed"),
            row("b", "t/new", "failed"),
            row("b", "t/old", "failed"),
            row("b", "t/kept", "passed"),
            row("b", "t/unseen", "failed"),
            row("a", "job:docs/rules", "skipped"),
            row("b", "job:docs/rules", "failed"),
            row("a", "job:affected/legacy", "passed"),
            row("b", "job:affected/legacy", "overran"),
            row("a", "-/crash", "passed"),
            row("b", "-/crash", "unnamed"),
            row("a", "job:replay/corpus", "failed"),
            row("b", "job:replay/corpus", "failed"),
        ],
        ..Record::default()
    };
    assert_eq!(
        new_reds(&record, "a", "b"),
        ["t/new", "job:docs/rules", "job:affected/legacy", "-/crash"]
    );
}

/// Verifies: a bisect whose trees cannot be laid judges nothing and
/// says so, and a tree Git cannot remove is removed all the same.
/// Technique: error guessing (a repository that is not there).
/// Oracle: the addendum of 2026-12-28 05:19, points 1 and 3.
#[test]
fn a_bisect_without_trees_judges_nothing() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let mut nowhere =
        GitTrees::of(&directory.path().join("gone"), directory.path()).expect("trees");
    let left = directory.path().join("left");
    std::fs::create_dir_all(left.join("in")).expect("made");
    nowhere.removed(&left);
    assert!(!left.exists(), "removed without Git");
    let batch = bisect::Batch {
        top: "b".to_owned(),
        commits: vec!["b".to_owned()],
        blocks: Vec::new(),
    };
    let mut predicate = Planted { locks: Vec::new() };
    assert_eq!(predicate.said(), "the planted file");
    let found = bisect::bisect(&mut nowhere, &mut predicate, "a", &[batch]);
    assert!(matches!(&found, Found::Unjudged { why } if why.contains("no tree of b")));
    assert_eq!(predicate.locks, Vec::<String>::new());
}

/// The stand-in of the driver a scratch workspace's `cargo xtask` runs:
/// a run's directory as the driver writes it -- a job started, its
/// program's start recorded, its log -- its one test failing where the
/// tree holds `broken` -- three more said failing there, which the
/// tree does not hold -- the coverage then naming two losses; the job's
/// end in its events; it exits as the driver would, and where the tree
/// holds `slow`, says so and sleeps past every wall a test gives it.
/// Where [`AWAY`] names a dependency's repository, its job moves it
/// away as it starts and then builds the stand-in crate, failing where
/// that cannot be built. Asked for the mutation stage alone, it writes
/// what it was asked and the base it was named into its target
/// directory's `asked`, the tree's `survivor` and `timeout` -- where the
/// tree holds them -- as its unit's lists of survivors and of mutants
/// timed out, its unit's mark of a verdict on every mutant unless the tree
/// holds `unfinished`, and fails where a mutant survived.
const DRIVER: &str = r#"fn main() {
    let target = std::env::var("CARGO_TARGET_DIR").expect("a target directory");
    let words: Vec<String> = std::env::args().skip(1).collect();
    if words.iter().any(|word| word == "mutation") {
        let run = std::path::Path::new(&target).join("ci").join(std::process::id().to_string());
        std::fs::create_dir_all(&run).expect("made");
        let base = std::env::var("ATOMOS_AFFECTED_BASE").unwrap_or_default();
        std::fs::write(std::path::Path::new(&target).join("asked"), format!("{} {base}", words.join(" "))).expect("written");
        let survivor = std::fs::read_to_string("survivor").ok();
        std::fs::create_dir_all("target/mutants/0").expect("made");
        if let Some(survivor) = &survivor {
            std::fs::write("target/mutants/0/missed.txt", survivor).expect("written");
        }
        if let Ok(timed_out) = std::fs::read_to_string("timeout") {
            std::fs::write("target/mutants/0/timeout.txt", timed_out).expect("written");
        }
        if !std::path::Path::new("unfinished").exists() {
            std::fs::write("target/mutants/0/whole", "").expect("written");
        }
        let outcome = if survivor.is_some() { "failed" } else { "passed" };
        std::fs::write(run.join("events.jsonl"), format!("{{\"event\":\"started\",\"job\":\"mutation/mutants\"}}\n{{\"event\":\"ended\",\"job\":\"mutation/mutants\",\"outcome\":\"{outcome}\"}}\n")).expect("written");
        std::process::exit(i32::from(survivor.is_some()));
    }
    let broken = std::path::Path::new("broken").exists();
    let run = std::path::Path::new(&target).join("ci").join(std::process::id().to_string());
    std::fs::create_dir_all(run.join("programs")).expect("made");
    let started = "{\"event\":\"started\",\"job\":\"affected/legacy\"}\n";
    std::fs::write(run.join("events.jsonl"), started).expect("written");
    if std::path::Path::new("slow").exists() {
        println!("the stand-in is slow");
        std::thread::sleep(std::time::Duration::from_secs(600));
    }
    if let Ok(away) = std::env::var("STAND_IN_AWAY") {
        std::fs::rename(&away, format!("{away}.away")).expect("moved away");
        let built = std::process::Command::new("cargo")
            .args(["build", "--quiet", "-p", "stand-in"])
            .env("CARGO_TARGET_DIR", format!("{target}/away"))
            .status()
            .expect("cargo ran");
        if !built.success() {
            std::process::exit(1);
        }
    }
    std::fs::write(run.join("programs/1.jsonl"), "{\"program\":\"/w/deps/stand_in-01\",\"arguments\":[],\"directory\":\"/w\",\"environment\":{\"CARGO_PKG_NAME\":\"stand-in\"},\"target\":\"lib/stand_in\"}\n").expect("written");
    let came = if broken { "FAILED" } else { "ok" };
    let mut log = format!("     Running /w/deps/stand_in-01\nrunning 4 tests\ntest tests::holds ... {came}\ntest tests::later_a ... {came}\ntest tests::later_b ... {came}\ntest tests::later_c ... {came}\n");
    if broken {
        log.push_str("\nfailures:\n\n---- tests::holds stdout ----\nthread 'tests::holds' (1) panicked at crates/stand-in/src/lib.rs:6:9:\nbroken\n\ntest result: FAILED. 0 passed; 4 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n\nerror: test failed: /w/deps/stand_in-01 of stand-in ended with status 101\n");
        std::fs::write(run.join("coverage-legacy.log"), "FAIL\tcrates/stand-in/src/lib.rs has 2 uncovered lines, and is on no list (lines 3-4): cover them -- a loss of the whole tree, which gets an owner and is mended within a day (decision 0358)\nFAIL\tcrates/other/src/lib.rs has 1 uncovered lines, and is on no list (lines 1): cover them -- a loss of the whole tree, which gets an owner and is mended within a day (decision 0358)\nFAIL\tthe lists could not be read\nNOTE\tsaid\n").expect("written");
    }
    std::fs::write(run.join("affected-legacy.log"), log).expect("written");
    let outcome = if broken { "failed" } else { "passed" };
    std::fs::write(run.join("events.jsonl"), format!("{started}{{\"event\":\"ended\",\"job\":\"affected/legacy\",\"outcome\":\"{outcome}\"}}\n")).expect("written");
    std::process::exit(i32::from(broken));
}
"#;

/// The stand-in crate's one test: it fails where the tree holds
/// `broken`.
const LIBRARY: &str = "//! A stand-in.\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn holds() {\n        assert!(!std::path::Path::new(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../broken\")).exists(), \"broken\");\n    }\n}\n";

/// A workspace in `repository`: the stand-in crate and the driver's,
/// `cargo xtask` running the driver's, its lock generated; committed
/// on `develop`.
fn workspace(repository: &Path) -> String {
    workspace_with(repository, None)
}

/// [`workspace`], the stand-in crate depending on the crate of the
/// Git repository `dependency` where one is named, its lock then
/// generated by fetching it.
fn workspace_with(repository: &Path, dependency: Option<&Path>) -> String {
    let write = |path: &str, text: &str| {
        let path = repository.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, text).expect("written");
    };
    write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/stand-in\", \"crates/stand-in-xtask\"]\nresolver = \"3\"\n",
    );
    let package = |name: &str| {
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n")
    };
    let depending = dependency.map_or_else(String::new, |dependency| {
        format!(
            "\n[dependencies]\ndependency = {{ git = \"file://{}\" }}\n",
            dependency.display()
        )
    });
    write(
        "crates/stand-in/Cargo.toml",
        &format!("{}{depending}", package("stand-in")),
    );
    write("crates/stand-in/src/lib.rs", LIBRARY);
    write(
        "crates/stand-in-xtask/Cargo.toml",
        &package("stand-in-xtask"),
    );
    write("crates/stand-in-xtask/src/main.rs", DRIVER);
    write(
        ".cargo/config.toml",
        "[alias]\nxtask = \"run --quiet -p stand-in-xtask --\"\n",
    );
    write(".gitignore", "/target\n");
    let offline: &[&str] = if dependency.is_some() {
        &[]
    } else {
        &["--offline"]
    };
    let said = Program::new("cargo")
        .arg("generate-lockfile")
        .args(offline)
        .current_dir(repository)
        .output(atomos_testkit::timeout::Timeout::Start.duration())
        .expect("cargo ran");
    assert!(said.exit.success(), "{said:?}");
    git(repository, &["init", "-q", "-b", "develop"]);
    git(repository, &["add", "--all"]);
    git(repository, &["commit", "-q", "-m", "g"]);
    git(repository, &["rev-parse", "HEAD"])
}

/// A commit on `work` in `repository` writing `path`, its hash.
fn committed(repository: &Path, path: &str, text: &str) -> String {
    std::fs::write(repository.join(path), text).expect("written");
    git(repository, &["add", "--all"]);
    git(repository, &["commit", "-q", "-m", path]);
    git(repository, &["rev-parse", "HEAD"])
}

/// The places of a runner below `directory`, judging `repository`.
fn places_in(directory: &Path, repository: &Path) -> super::Places {
    let places = super::Places {
        repository: repository.to_owned(),
        record: directory.join("record"),
        spool: directory.join("spool"),
        target: directory.join("target"),
        attention: Some(directory.join("attention.log")),
        history: directory.join("history"),
        wall: super::WALL,
    };
    std::fs::create_dir_all(&places.spool).expect("made");
    places
}

/// What the runner said for the duty in `places`, or nothing.
fn attention_of(places: &super::Places) -> String {
    places
        .attention
        .as_ref()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .unwrap_or_default()
}

/// The day's four automatic reverts written into the record at
/// `record` already: the fifth is proposed.
fn four_automatic_today(record: &Path) {
    let first = [
        super::now().to_string(),
        "automatic".to_owned(),
        "other".to_owned(),
    ];
    let row: [String; 10] =
        std::array::from_fn(|at| first.get(at).cloned().unwrap_or_else(|| "-".to_owned()));
    std::fs::create_dir_all(record).expect("made");
    super::record::table_written(
        &record.join(bisect::Reverts::TABLE),
        &bisect::Reverts::FORM,
        &[row.clone(), row.clone(), row.clone(), row],
    )
    .expect("written");
}

/// Each test of the record's tree `tree` and how it came out.
fn outcomes_of(record: &Record, tree: &str) -> Vec<(String, String)> {
    record
        .tests
        .iter()
        .filter(|row| row.tree == tree)
        .map(|row| (row.test.clone(), row.outcome.clone()))
        .collect()
}

/// The stand-in's four tests, each come out as `outcome`.
fn all_four(outcome: &str) -> Vec<(String, String)> {
    ["holds", "later_a", "later_b", "later_c"]
        .map(|name| {
            (
                format!("stand-in/lib/stand_in/tests::{name}"),
                outcome.to_owned(),
            )
        })
        .to_vec()
}

/// Verifies: the study landingdesign §3.2, §3.5 and §3.7 end to end --
/// a run of the tier on each move of `develop`, its record of every
/// test and job with the failure's signature, a move judged once; each
/// test new to fail queued for the bisect's unit, three a run, the
/// fourth said; the unit bisecting one a start by cargo in fresh trees
/// to the commit and block that made it fail, proven and -- the day's
/// four automatic ones written already -- proposed to the duty, its
/// revert prepared as a commit under refs of its own, no branch moved;
/// each coverage loss said with the lanes that touched its file, or
/// none, and its log; nothing left behind in the repository.
/// Technique: scenario over a scratch repository with a stand-in driver
/// and a stand-in crate, state transition over the runner's and the
/// unit's starts. Oracle: the planted commit and lane; the record's
/// tables; the attention file's lines; Git's refs and the revert's tree.
#[test]
fn the_runner_judges_each_move_keeps_its_record_and_finds_the_culprit() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let repository = directory.path().join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    let good = workspace(&repository);
    git(&repository, &["checkout", "-q", "-b", "work"]);
    let touch = committed(
        &repository,
        "crates/stand-in/src/lib.rs",
        &format!("{LIBRARY}// touched\n"),
    );
    let culprit = committed(&repository, "broken", "planted\n");
    let after = committed(&repository, "notes", "after\n");
    let places = places_in(directory.path(), &repository);
    let (output, _said) = atomos_output::Output::kept(false);
    // The first run: develop at the green tree.
    assert_eq!(
        super::run(&places, &output).expect("ran"),
        Some(Outcome::Passed)
    );
    // Judged once: a second start finds nothing to judge.
    assert_eq!(super::run(&places, &output).expect("ran"), None);
    // Two batches land: the first of two blocks, the second of one.
    let moves = [
        format!("{culprit}\nlane-a\t{touch}\nlane-b\t{culprit}\n"),
        format!("{after}\nlane-c\t{after}\n"),
    ];
    for (name, text) in ["1", "2"].iter().zip(moves) {
        std::fs::write(places.spool.join(name), text).expect("written");
    }
    git(&repository, &["branch", "-f", "develop", &after]);
    four_automatic_today(&places.record);
    assert_eq!(
        super::run(&places, &output).expect("ran"),
        Some(Outcome::Failed)
    );
    let record = super::record::read(&places.record).expect("read");
    let test = "stand-in/lib/stand_in/tests::holds";
    let job = ("job:affected/legacy".to_owned(), String::new());
    let with_job = |outcome: &str| {
        let mut all = all_four(outcome);
        all.push((job.0.clone(), outcome.to_owned()));
        all
    };
    assert_eq!(outcomes_of(&record, &good), with_job("passed"));
    assert_eq!(outcomes_of(&record, &after), with_job("failed"));
    assert_eq!(
        record
            .tests
            .iter()
            .find(|row| row.tree == after && row.test == test)
            .and_then(|row| row.signature.as_deref()),
        Some(
            atomos_conformance::quarantine::signature("crates/stand-in/src/lib.rs:6:9", "broken")
                .as_str()
        )
    );
    assert_eq!(
        record
            .runs
            .iter()
            .map(|run| (run.base.clone(), run.outcome.as_str()))
            .collect::<Vec<_>>(),
        [(None, "passed"), (Some(good.clone()), "failed")]
    );
    // Three queued, the fourth said; the job's red is its tests'.
    let queue = places.record.join(QUEUE);
    assert_eq!(std::fs::read_dir(&queue).expect("read").count(), 3);
    let attention = attention_of(&places);
    for said in [
        "tests::holds is red on develop",
        "queued for the bisect (test)",
        "tests::later_c is red on develop",
        "beyond the run's 3 bisects",
        "crates/stand-in/src/lib.rs; owner lane-a; mended by",
        "crates/other/src/lib.rs; owner the duty's to name; mended by",
        "coverage-legacy.log",
    ] {
        assert!(attention.contains(said), "{said}: {attention}");
    }
    assert!(
        !attention.contains("job:affected/legacy is red"),
        "{attention}"
    );
    assert!(!attention.contains("the lists could not be read"));
    the_unit_proves_the_culprit_and_prepares_its_revert(
        &places,
        &repository,
        &output,
        [test, &culprit, &after],
    );
}

/// The unit's part of the runner's scenario: three queued reds bisected
/// one a start, the oldest first, then idle; the fifth reverts row the
/// planted culprit's, its revert a commit on develop's tree.
fn the_unit_proves_the_culprit_and_prepares_its_revert(
    places: &super::Places,
    repository: &Path,
    output: &atomos_output::Output,
    [test, culprit, after]: [&str; 3],
) {
    // The bisect's unit: one a start, the oldest first, then idle.
    let mut trees = GitTrees::of(repository, &places.target.join("unit")).expect("trees");
    let next = |trees: &mut GitTrees| bisect_next(places, trees, output).expect("bisected");
    for _ in 0..3 {
        assert_eq!(next(&mut trees), Next::Bisected);
    }
    assert_eq!(next(&mut trees), Next::Idle);
    let reverts = super::record::rows_of(
        &places.record.join(bisect::Reverts::TABLE),
        &bisect::Reverts::FORM,
    )
    .expect("read");
    let [
        _,
        standing,
        red,
        batch,
        lane,
        commits,
        candidates,
        with,
        without,
        revert,
    ] = reverts
        .get(4)
        .map(|(_, row)| row.clone())
        .expect("the fifth row");
    let attention = attention_of(places);
    assert_eq!(
        [
            standing.as_str(),
            red.as_str(),
            batch.as_str(),
            lane.as_str()
        ],
        ["proposed", test, culprit, "lane-b"],
        "{attention}"
    );
    assert_eq!(
        [
            commits.as_str(),
            candidates.as_str(),
            with.as_str(),
            without.as_str()
        ],
        [culprit, culprit, "5/5", "5/5"]
    );
    // The revert prepared as a commit on develop's tree, under refs of
    // its own: the planted file gone in it, develop where it was.
    assert_eq!(
        git(
            repository,
            &["rev-parse", &format!("{}{culprit}", super::REVERTS_REFS)]
        ),
        revert
    );
    assert_eq!(
        git(repository, &["rev-parse", &format!("{revert}^")]),
        after
    );
    assert_eq!(
        git(repository, &["ls-tree", "--name-only", &revert, "broken"]),
        ""
    );
    assert_eq!(git(repository, &["rev-parse", "develop"]), after);
    for said in [
        "proven",
        &format!(
            "the revert of {culprit} is proposed to the duty, prepared as the commit {revert}"
        ),
        "nothing moved a branch",
        "tests::later_a: not judged",
    ] {
        assert!(attention.contains(said), "{said}: {attention}");
    }
    let listed = git(repository, &["worktree", "list", "--porcelain"]);
    assert_eq!(listed.matches("worktree ").count(), 1, "{listed}");
}

/// Verifies: a run whose driver starts no stage is unjudged, never
/// red, ends with 75, and leaves the tree judged last as it was, so
/// the next start judges the move again (the coordinator's addendum
/// of 2026-12-28 05:19, point 2). Technique: state transition over two
/// starts, the second in a tree without its driver. Oracle: the
/// record's runs; the exit the task's usage names.
#[test]
fn a_tree_whose_driver_starts_no_stage_is_unjudged_and_judged_again() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let repository = directory.path().join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    let good = workspace(&repository);
    let places = places_in(directory.path(), &repository);
    let (output, _said) = atomos_output::Output::kept(false);
    assert_eq!(
        super::run(&places, &output).expect("ran"),
        Some(Outcome::Passed)
    );
    std::fs::remove_file(repository.join(".cargo/config.toml")).expect("removed");
    let unstarted = committed(&repository, "notes", "no driver\n");
    let ended = super::main(
        &[
            "run".to_owned(),
            places.repository.display().to_string(),
            places.record.display().to_string(),
            places.spool.display().to_string(),
            places.target.display().to_string(),
        ],
        &output,
    );
    assert_eq!(
        format!("{ended:?}"),
        format!("{:?}", std::process::ExitCode::from(75)),
        "{}",
        attention_of(&places)
    );
    let record = super::record::read(&places.record).expect("read");
    assert_eq!(
        record
            .runs
            .last()
            .map(|run| (run.tree.as_str(), run.outcome.as_str())),
        Some((unstarted.as_str(), "unjudged"))
    );
    assert_eq!(
        record.last_judged().map(|run| run.tree.as_str()),
        Some(good.as_str())
    );
    let listed = git(&repository, &["worktree", "list", "--porcelain"]);
    assert_eq!(listed.matches("worktree ").count(), 1, "{listed}");
    // A develop whose tree cannot be laid: unjudged.
    let mut nowhere =
        GitTrees::of(&directory.path().join("gone"), directory.path()).expect("trees");
    assert_eq!(
        super::run_in(&places, &mut nowhere, &output).expect("ran"),
        Some(Outcome::Unjudged)
    );
    // A tree that is not there: its driver cannot be started.
    assert_eq!(
        super::judged(&places, &directory.path().join("gone"), None, 1, &output).outcome,
        Outcome::Unjudged
    );
}

/// `from` moved to `to`, as a name is moved here.
fn moved_to(from: &Path, to: &Path) {
    use atomos_syscall_process::replacement::{Existing, Name, moved};
    moved(Name::path(from), Name::path(to), Existing::Refused).expect("moved");
}

/// The variable the stand-in driver reads the dependency's repository
/// from, which only the child of the test of an unreachable source
/// sets.
const AWAY: &str = "STAND_IN_AWAY";

/// The name the test of an unreachable source runs under.
const UNREACHABLE: &str = "after_landing::tests::a_source_unreachable_before_the_fetch_judges_nothing_and_after_it_every_stage_judges";

/// Verifies: archreview-r98 R98-6 (5) and (6) -- the crates fetched
/// once, `--locked`, before any stage, and every stage then offline: a
/// source unreachable before the fetch leaves the run unjudged, never
/// red; one unreachable after it leaves every stage judging. Technique:
/// breakers, a dependency's Git repository moved away before the
/// runner's fetch, then by the stand-in driver's job as it starts, in
/// a process of a cargo home of its own. Oracle: the record's runs.
#[test]
fn a_source_unreachable_before_the_fetch_judges_nothing_and_after_it_every_stage_judges() {
    let Some(away) = std::env::var_os(AWAY).map(PathBuf::from) else {
        // The test again, in a process whose cargo home is its own, so
        // that the runner's fetch is the first.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let program = std::env::current_exe().expect("the test's own program");
        let mut child = atomos_testkit::run::cleared(program);
        child
            .args(["--exact", UNREACHABLE, "--test-threads", "1"])
            .env(AWAY, directory.path().join("dependency"))
            .env("CARGO_HOME", directory.path().join("cargo-home"));
        for kept in [
            "PATH",
            "HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
            "TMPDIR",
            "LLVM_PROFILE_FILE",
        ] {
            if let Some(value) = std::env::var_os(kept) {
                child.env(kept, value);
            }
        }
        let said = child.output().expect("run");
        assert!(
            said.status.success(),
            "{:?}: {}{}",
            said.status,
            String::from_utf8_lossy(&said.stdout),
            String::from_utf8_lossy(&said.stderr)
        );
        return;
    };
    let directory = away.parent().expect("the test's directory").to_owned();
    std::fs::create_dir_all(away.join("src")).expect("made");
    std::fs::write(
        away.join("Cargo.toml"),
        "[package]\nname = \"dependency\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("written");
    std::fs::write(away.join("src/lib.rs"), "//! A dependency.\n").expect("written");
    git(&away, &["init", "-q", "-b", "develop"]);
    git(&away, &["add", "--all"]);
    git(&away, &["commit", "-q", "-m", "d"]);
    let repository = directory.join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    let good = workspace_with(&repository, Some(&away));
    // What the lock's generation fetched, gone: the runner's is the
    // first fetch.
    let home = PathBuf::from(std::env::var_os("CARGO_HOME").expect("a cargo home"));
    std::fs::remove_dir_all(home.join("git")).expect("removed");
    let places = places_in(&directory, &repository);
    let (output, _said) = atomos_output::Output::kept(false);
    let moved = away.with_extension("away");
    // Breaker: unreachable before the fetch -- nothing judged.
    moved_to(&away, &moved);
    assert_eq!(
        super::run(&places, &output).expect("ran"),
        Some(Outcome::Unjudged)
    );
    // Breaker: unreachable after it -- the stages build offline.
    moved_to(&moved, &away);
    assert_eq!(
        super::run(&places, &output).expect("ran"),
        Some(Outcome::Passed)
    );
    assert!(
        moved.is_dir() && !away.exists(),
        "the driver's job moved it"
    );
    let record = super::record::read(&places.record).expect("read");
    assert_eq!(
        record
            .runs
            .iter()
            .map(|run| run.outcome.as_str())
            .collect::<Vec<_>>(),
        ["unjudged", "passed"]
    );
    assert_eq!(
        record.last_judged().map(|run| run.tree.as_str()),
        Some(good.as_str())
    );
}

/// Verifies: the probe judges only by the test's own verdict -- a tree
/// whose crates cannot be fetched, or whose test's program does not
/// build, is unjudged with its reason. Technique: error guessing.
/// Oracle: the addendum of 2026-12-28 05:19, point 3, and R98-6 (6).
#[test]
fn a_probe_that_cannot_fetch_or_build_is_unjudged() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let tree = directory.path().join("tree");
    std::fs::create_dir_all(&tree).expect("made");
    let identity =
        atomos_conformance::lists::identity::TestIdentity::of("stand-in/lib/stand_in/tests::holds")
            .expect("an identity");
    let mut predicate = TestPredicate {
        test: identity,
        target: directory.path().join("target"),
        until: Instant::now() + super::BISECT_WITHIN,
    };
    assert_eq!(
        predicate.said(),
        "the test stand-in/lib/stand_in/tests::holds fails"
    );
    let why = format!("{:?}", predicate.judge("x", &tree));
    assert!(
        why.starts_with("Unjudged(\"the crates of Cargo.toml could not be fetched"),
        "{why}"
    );
    // A tree that is not there: cargo cannot even be started in it.
    let why = format!("{:?}", predicate.judge("x", &directory.path().join("gone")));
    assert!(
        why.starts_with("Unjudged(") && why.contains("could not be started"),
        "{why}"
    );
    workspace(&tree);
    std::fs::write(tree.join("crates/stand-in/src/lib.rs"), "fn broken( {}\n").expect("written");
    let why = format!("{:?}", predicate.judge("x", &tree));
    assert!(
        why.starts_with("Unjudged(\"the test's program does not build here"),
        "{why}"
    );
    for (kind, words) in [("bin/x", ["--bin", "x"]), ("test/y", ["--test", "y"])] {
        predicate.test.target =
            atomos_conformance::lists::identity::Target::of(kind).expect("a target");
        let arguments = predicate.arguments(&["test"]);
        assert_eq!(arguments[arguments.len() - 2..], words.map(str::to_owned));
    }
    // Past the bisect's bound: every probe unjudged, nothing run.
    predicate.until = Instant::now();
    let why = format!("{:?}", predicate.judge("x", &tree));
    assert!(
        why.contains("the bisect's bound of 4 hours passed"),
        "{why}"
    );
}

/// Verifies: the coordinator's ruling of 2026-12-29, point 5 -- a red
/// that is no test is looked for by the same engine, one run each way:
/// a deterministic stage by the driver's run of it alone, red where a
/// job of it started and failed; the workspace's build, red where a
/// crate could not be compiled; anything else unjudged, with why.
/// Technique: equivalence partitions of each predicate's verdict, over a
/// stand-in workspace (a tree that passes, one that fails, one without
/// its driver, one past the bound). Oracle: the driver's exit codes and
/// cargo's own words.
#[test]
fn a_stage_and_a_build_are_judged_once_each_way() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let tree = directory.path().join("tree");
    std::fs::create_dir_all(&tree).expect("made");
    workspace(&tree);
    let until = Instant::now() + super::BISECT_WITHIN;
    let mut stage = StagePredicate {
        stage: "docs".to_owned(),
        target: directory.path().join("target"),
        until,
    };
    assert_eq!(
        (stage.said(), stage.runs()),
        ("the stage docs fails".to_owned(), 1)
    );
    assert_eq!(stage.judge("x", &tree), Probed::Green);
    std::fs::write(tree.join("broken"), "planted\n").expect("written");
    assert_eq!(stage.judge("x", &tree), Probed::Red);
    std::fs::remove_file(tree.join(".cargo/config.toml")).expect("removed");
    assert!(
        matches!(stage.judge("x", &tree), Probed::Unjudged(why) if why.contains("no job of the stage docs started"))
    );
    let gone = directory.path().join("gone");
    assert!(matches!(stage.judge("x", &gone), Probed::Unjudged(_)));
    stage.until = Instant::now();
    assert!(matches!(stage.judge("x", &tree), Probed::Unjudged(why) if why.contains("bound")));
    let mut build = BuildPredicate {
        target: directory.path().join("target"),
        until,
    };
    assert_eq!(
        (build.said(), build.runs()),
        ("the workspace's tests do not build".to_owned(), 1)
    );
    assert_eq!(build.judge("x", &tree), Probed::Green);
    std::fs::write(tree.join("crates/stand-in/src/lib.rs"), "fn broken( {}\n").expect("written");
    assert_eq!(build.judge("x", &tree), Probed::Red);
    // A target that is a file: cargo fails, naming no crate it could not
    // compile -- the host's, never the tree's.
    let file = directory.path().join("a file");
    std::fs::write(&file, "").expect("written");
    let mut hosted = BuildPredicate {
        target: file,
        until,
    };
    assert!(
        matches!(hosted.judge("x", &tree), Probed::Unjudged(why) if why.contains("said no crate"))
    );
    assert!(matches!(build.judge("x", &gone), Probed::Unjudged(_)));
    build.until = Instant::now();
    assert!(matches!(build.judge("x", &tree), Probed::Unjudged(why) if why.contains("bound")));
}

/// Verifies: the runner's tasks read their words, and the overdue
/// check says a late move with exit 4. Technique: partition of the
/// command lines. Oracle: the task's usage.
#[test]
fn the_runner_s_tasks_read_their_words() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (output, _said) = atomos_output::Output::kept(false);
    let exit = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
    let record = directory.path().display().to_string();
    // Named by the driver's task table, as `cargo xtask after-landing` is.
    assert_eq!(
        format!(
            "{:?}",
            crate::task::dispatch(["xtask", super::TASK].map(Into::into).to_vec(), &output)
        ),
        exit(3)
    );
    let spool = directory.path().join("spool");
    std::fs::create_dir_all(&spool).expect("made");
    std::fs::write(spool.join(".written"), "half a move").expect("written");
    // A move written just now: not late.
    std::fs::write(spool.join("1"), "top\n").expect("written");
    let spool = spool.display().to_string();
    assert_eq!(
        format!(
            "{:?}",
            super::main(
                &["overdue".to_owned(), record.clone(), spool.clone()],
                &output
            )
        ),
        exit(0)
    );
    std::fs::write(
        directory.path().join(BATCHES),
        format!(
            "{}\n1\ttop\t-\t-\n",
            super::record::header(&super::BATCHES_FORM)
        ),
    )
    .expect("written");
    let attention = directory.path().join("attention.log");
    assert_eq!(
        format!(
            "{:?}",
            super::main(
                &[
                    "overdue".to_owned(),
                    record.clone(),
                    spool.clone(),
                    attention.display().to_string()
                ],
                &output
            )
        ),
        exit(4)
    );
    assert!(
        std::fs::read_to_string(&attention)
            .expect("said")
            .contains("no run of the after-landing tier judged it")
    );
    std::fs::write(directory.path().join(super::record::RUNS), "other\n").expect("written");
    assert_eq!(
        format!(
            "{:?}",
            super::main(
                &["overdue".to_owned(), record.clone(), spool.clone()],
                &output
            )
        ),
        exit(1)
    );
    std::fs::remove_file(directory.path().join(super::record::RUNS)).expect("removed");
    std::fs::write(directory.path().join(BATCHES), "other\n").expect("written");
    assert_eq!(
        format!(
            "{:?}",
            super::main(
                &["overdue".to_owned(), record.clone(), spool.clone()],
                &output
            )
        ),
        exit(1)
    );
}

/// Verifies: the bisect's unit reads its words: with nothing queued it
/// is idle and ends 0, with too few words its usage, with trees that
/// cannot be made its error; the mutation job's unit the same, and with a
/// move waiting in the spool it ends 75; and the bisect's words after
/// `cargo xtask ci bisect` too few, its usage. Technique: partition of the
/// command lines. Oracle: the task's usage.
#[test]
fn the_bisect_s_unit_reads_its_words() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (output, _said) = atomos_output::Output::kept(false);
    let exit = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
    let record = directory.path().display().to_string();
    let spool = directory.path().join("spool");
    std::fs::create_dir_all(&spool).expect("made");
    let spool = spool.display().to_string();
    // The bisect's unit with nothing queued: idle, exit 0; and its words.
    let target = directory.path().join("target").display().to_string();
    let unit = |words: &[&str]| {
        let mut all = vec!["bisect".to_owned()];
        all.extend(words.iter().map(|word| (*word).to_owned()));
        format!("{:?}", super::main(&all, &output))
    };
    assert_eq!(unit(&[&record, &record, &spool, &target]), exit(0));
    assert_eq!(unit(&[&record]), exit(3));
    // Trees that cannot be made: the unit's error.
    let file = directory.path().join("a file");
    std::fs::write(&file, "").expect("written");
    assert_eq!(
        unit(&[&record, &record, &spool, &file.display().to_string()]),
        exit(1)
    );
    // The mutation job's unit the same: nothing judged, idle, exit 0; a
    // move waiting in the spool, judged first, exit 75; trees that cannot
    // be made, its error.
    let mutate = |words: &[&str]| {
        let mut all = vec!["mutate".to_owned()];
        all.extend(words.iter().map(|word| (*word).to_owned()));
        format!("{:?}", super::main(&all, &output))
    };
    assert_eq!(mutate(&[&record, &record, &spool, &target]), exit(0));
    assert_eq!(mutate(&[&record]), exit(3));
    assert_eq!(
        mutate(&[&record, &record, &spool, &file.display().to_string()]),
        exit(1)
    );
    std::fs::write(Path::new(&spool).join("1"), "top\n").expect("written");
    assert_eq!(
        mutate(&[&record, &record, &spool, &target]),
        exit(Outcome::Unjudged.exit())
    );
    std::fs::remove_file(Path::new(&spool).join("1")).expect("removed");
    // The bisect's words after `cargo xtask ci bisect`, as the driver's
    // task table hands them: too few, its usage.
    assert_eq!(
        format!(
            "{:?}",
            crate::task::dispatch(
                ["xtask", "ci", "bisect", "x"].map(Into::into).to_vec(),
                &output
            )
        ),
        exit(3)
    );
}

/// Verifies: the one bisect engine's command reads its words and
/// bisects nothing it cannot: a name that is no test's, a `develop`
/// that does not descend from the green end -- refolded since --, a
/// repository that is not there; and a run whose spool is not there
/// fails. Technique: error guessing over the command lines. Oracle:
/// the task's usage; landingdesign §3.7.
#[test]
fn the_bisect_s_command_bisects_nothing_it_cannot() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (output, _said) = atomos_output::Output::kept(false);
    let exit = |code: u8| format!("{:?}", std::process::ExitCode::from(code));
    let record = directory.path().display().to_string();
    // A name that is no test's identity: said, nothing bisected.
    let repository = directory.path().join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    let good = workspace(&repository);
    let target = directory.path().join("target").display().to_string();
    let bisected = |words: [&str; 6]| {
        format!(
            "{:?}",
            super::bisect_task(&words.map(str::to_owned), &output)
        )
    };
    let at = repository.display().to_string();
    assert_eq!(
        bisected(["x", &good, &good, &at, &record, &target]),
        exit(0)
    );
    // A develop that does not descend from the green end: said,
    // nothing bisected.
    git(&repository, &["checkout", "-q", "-b", "side"]);
    let side = committed(&repository, "notes", "side\n");
    let test = "stand-in/lib/stand_in/tests::holds";
    assert_eq!(
        bisected([test, &side, &good, &at, &record, &target]),
        exit(0)
    );
    // A repository that is not there: an error.
    let gone = directory.path().join("gone").display().to_string();
    assert_eq!(
        bisected([test, &good, &side, &gone, &record, &target]),
        exit(1)
    );
    // A spool that is not there: the run's error.
    assert_eq!(
        format!(
            "{:?}",
            super::main(
                &[
                    "run",
                    at.as_str(),
                    record.as_str(),
                    gone.as_str(),
                    target.as_str()
                ]
                .map(str::to_owned),
                &output
            )
        ),
        exit(1)
    );
}

/// Verifies: the study qualityconcept's E2 -- a run's timed rows read
/// from every table of the machine's history, a level that moved with
/// them written into develop's record as an event and said for the
/// duty. Technique: scenario, a level of eight runs and the run's third
/// slower one. Oracle: the judge's moved rule (decision 0358 rule 3).
#[test]
fn a_level_that_moved_with_a_run_is_an_event_said_for_the_duty() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let places = places_in(directory.path(), &directory.path().join("repository"));
    let timed = crate::history::Row {
        when: "500".to_owned(),
        tier: "after-landing".to_owned(),
        tree: "t8".to_owned(),
        seconds: 30.5,
        result: "ok".to_owned(),
        name: "affected".to_owned(),
        processor: None,
        work: None,
        load: None,
    };
    crate::history::append(&places.history.join("build5.tsv"), &timed).expect("appended");
    // An entry of the history that is no table: passed over.
    std::fs::create_dir_all(places.history.join("a directory")).expect("made");
    let level = [10.0, 10.2, 9.9, 10.1, 10.0, 9.8, 30.0, 31.0];
    let mut record = Record {
        tests: level
            .iter()
            .enumerate()
            .map(|(index, seconds)| TestRow {
                tree: format!("t{index}"),
                test: "affected".to_owned(),
                outcome: "ok".to_owned(),
                signature: None,
                seconds: Some(*seconds),
                level: None,
                when: 100 + index as u64,
                host: "h".to_owned(),
            })
            .collect(),
        ..Record::default()
    };
    let (output, _said) = atomos_output::Output::kept(false);
    let at = super::Kept {
        tree: "t8",
        host: "h",
        started: 400,
        ended: 600,
    };
    super::recorded(&places, &output, &mut record, directory.path(), &at);
    assert_eq!(
        record
            .events
            .iter()
            .map(|event| (event.kind.as_str(), event.from.as_str(), event.to.as_str()))
            .collect::<Vec<_>>(),
        [("slower", "t5", "t6")]
    );
    let attention = attention_of(&places);
    assert!(
        attention.contains("the level of affected moved (slower) on h"),
        "{attention}"
    );
}

/// Verifies: a run's timed rows are the after-landing tier's rows of the
/// history since it started, each with the level the runs before it
/// held it to. Technique: partition of the history's rows (another
/// tier, before the run, unreadable time). Oracle: the judge's level
/// (decision 0358 rule 3).
#[test]
fn a_run_s_timed_rows_carry_their_level() {
    let row = |when: &str, tier: &str, seconds: f64| crate::history::Row {
        when: when.to_owned(),
        tier: tier.to_owned(),
        tree: "t".to_owned(),
        seconds,
        result: "ok".to_owned(),
        name: "affected".to_owned(),
        processor: None,
        work: None,
        load: None,
    };
    let mut history: Vec<crate::history::Row> = (0..6)
        .map(|index| row(&index.to_string(), "after-landing", 10.0))
        .collect();
    history.push(row("90", "feature", 99.0));
    history.push(row("x", "after-landing", 99.0));
    history.push(row("100", "after-landing", 12.0));
    let rows = super::timed_of(&history, "c", "h", 50);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].seconds, Some(12.0));
    assert!(
        rows[0]
            .level
            .is_some_and(|level| (level - 10.0).abs() < 1e-9),
        "{:?}",
        rows[0].level
    );
    assert_eq!(
        (rows[0].tree.as_str(), rows[0].outcome.as_str()),
        ("c", "ok")
    );
}

/// Verifies: review posttier finding 2 -- a run past its wall is `cut`:
/// its driver's log kept whole and named, said for the duty, and never
/// the tree the next run's range begins after. Technique: a stand-in
/// driver that sleeps past a wall of seconds, after a green run. Oracle:
/// the record's runs; the kept log's words; the attention file.
#[test]
fn a_run_past_its_wall_is_cut_said_and_never_a_base() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let repository = directory.path().join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    let good = workspace(&repository);
    let mut places = places_in(directory.path(), &repository);
    let (output, _said) = atomos_output::Output::kept(false);
    assert_eq!(
        super::run(&places, &output).expect("ran"),
        Some(Outcome::Passed)
    );
    let slow = committed(&repository, "slow", "slow\n");
    places.wall = Duration::from_secs(60);
    assert_eq!(
        super::run(&places, &output).expect("ran"),
        Some(Outcome::Cut)
    );
    let record = super::record::read(&places.record).expect("read");
    assert_eq!(
        record
            .runs
            .last()
            .map(|run| (run.tree.as_str(), run.outcome.as_str())),
        Some((slow.as_str(), "cut"))
    );
    assert_eq!(
        record.last_judged().map(|run| run.tree.as_str()),
        Some(good.as_str())
    );
    let attention = attention_of(&places);
    assert!(
        attention.contains(&format!(
            "develop {slow}: the run was cut at its wall of 1 minutes"
        )) && attention.contains(&format!("judges its range again from {good}")),
        "{attention}"
    );
    let log = attention
        .rsplit("the driver's log: ")
        .next()
        .map(str::trim)
        .expect("a log named");
    assert!(
        std::fs::read_to_string(log)
            .expect("kept")
            .contains("the stand-in is slow"),
        "{log}"
    );
    // A runner whose logs cannot be written judges nothing.
    let file = directory.path().join("a file");
    std::fs::write(&file, "").expect("written");
    places.target = file;
    let tree = directory.path().join("tree");
    std::fs::create_dir_all(&tree).expect("made");
    workspace(&tree);
    assert_eq!(
        super::judged(&places, &tree, None, 1, &output).outcome,
        Outcome::Unjudged
    );
}

/// Verifies: the coordinator's ruling of 2026-12-29, point 5 -- a new
/// red that is no test is looked for by its kind: a docs, doc build or
/// replay job by the stage, a job whose log says a crate could not be
/// compiled by the build; a job whose log names failed tests by their
/// own bisects; a coverage red or a program that ended naming no test
/// said. Technique: decision table over a red's name and its log.
/// Oracle: the ruling.
#[test]
fn a_red_that_is_no_test_is_sorted_by_its_kind_and_its_log() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let [compiled, coverage, flakes] = red_logs(directory.path());
    for (red, log, expected) in [
        ("job:docbuild/legacy", None, Sorted::Bisected(Kind::Stage)),
        ("job:docs", None, Sorted::Bisected(Kind::Stage)),
        ("job:replay/corpus", None, Sorted::Bisected(Kind::Stage)),
        (
            "job:affected/legacy",
            Some(&compiled),
            Sorted::Bisected(Kind::Build),
        ),
        ("job:flakes/rounds", Some(&flakes), Sorted::ByItsTests),
        ("a/lib/a/t", None, Sorted::Bisected(Kind::Test)),
    ] {
        assert_eq!(sorted(red, log.map(PathBuf::as_path)), expected, "{red}");
    }
    assert!(matches!(
        sorted("job:coverage/legacy", Some(&coverage)),
        Sorted::Said(_)
    ));
    assert!(matches!(sorted("-/crash", None), Sorted::Said(_)));
    assert_eq!(
        [Kind::Test, Kind::Stage, Kind::Build].map(|kind| Kind::of(kind.word())),
        [Some(Kind::Test), Some(Kind::Stage), Some(Kind::Build)]
    );
    assert_eq!(Kind::of("other"), None);
}

/// A run's directory below `directory` with three jobs' logs: one that
/// says a crate could not be compiled, a coverage red's, and one that
/// names a failed test.
fn red_logs(directory: &Path) -> [PathBuf; 3] {
    let run = directory.join("run");
    std::fs::create_dir_all(&run).expect("made");
    let log = |name: &str, text: &str| {
        let path = run.join(name);
        std::fs::write(&path, text).expect("written");
        path
    };
    [
        log(
            "affected-legacy.log",
            "error: could not compile `x` (lib) due to 1 previous error\n",
        ),
        log("coverage-legacy.log", "  FAIL  a test failed\n"),
        log(
            "flakes-rounds.log",
            "     Running /w/deps/t-01\nrunning 1 test\ntest t ... FAILED\n",
        ),
    ]
}

/// Verifies: the coordinator's ruling of 2026-12-29, point 5 -- a run's
/// new reds are queued by their kind: the stage and the build for the
/// bisect's unit; a job that names failed tests by their own bisects; a
/// coverage red and a program that ended naming no test said for the
/// duty with its log; nothing where no run before judged. Technique:
/// scenario over a record of two trees. Oracle: the ruling; the queue's
/// files and the attention file.
#[test]
fn a_red_that_is_no_test_is_queued_by_its_kind_or_said_with_its_log() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let [compiled, coverage, flakes] = red_logs(directory.path());
    let run = directory.path().join("run");
    let places = places_in(directory.path(), &directory.path().join("repository"));
    let row = |tree: &str, test: &str, outcome: &str| TestRow {
        tree: tree.to_owned(),
        test: test.to_owned(),
        outcome: outcome.to_owned(),
        signature: None,
        seconds: None,
        level: None,
        when: 1,
        host: "h".to_owned(),
    };
    let reds = [
        ("job:docbuild/legacy", "failed"),
        ("job:affected/legacy", "failed"),
        ("job:coverage/legacy", "failed"),
        ("job:flakes/rounds", "failed"),
        ("-/crash", "unnamed"),
    ];
    let mut tests = Vec::new();
    for (red, outcome) in reds {
        tests.push(row("a", red, "passed"));
        tests.push(row("b", red, outcome));
    }
    let record = Record {
        tests,
        ..Record::default()
    };
    let named = super::Named {
        rows: Vec::new(),
        logs: BTreeMap::from([
            ("job:affected/legacy".to_owned(), compiled.clone()),
            ("job:coverage/legacy".to_owned(), coverage.clone()),
            ("job:flakes/rounds".to_owned(), flakes),
        ]),
    };
    let (output, _said) = atomos_output::Output::kept(false);
    let judged = super::Judged {
        develop: "b",
        base: Some("a"),
        found: Some(&named),
        run: Some(&run),
    };
    super::queued_reds(&places, &output, &record, &judged, 9).expect("queued");
    let queue = places.record.join(QUEUE);
    let queued: Vec<(String, String)> = super::spool_files(&queue)
        .iter()
        .flat_map(|file| super::record::rows_of(file, &super::QUEUED_FORM).expect("read"))
        .map(|(_, [kind, red, ..])| (kind, red))
        .collect();
    assert_eq!(
        queued,
        [
            ("stage".to_owned(), "job:docbuild/legacy".to_owned()),
            ("build".to_owned(), "job:affected/legacy".to_owned())
        ]
    );
    let attention = attention_of(&places);
    for said in [
        format!(
            "job:coverage/legacy is red on develop b, new since a: it names no failed test and \
             no build that broke -- the duty's, its log: {}",
            coverage.display()
        ),
        format!(
            "-/crash is red on develop b, new since a: it names no test a bisect can run: a \
             program that ended naming none -- the duty's, its log: {}",
            run.display()
        ),
    ] {
        assert!(attention.contains(&said), "{said}: {attention}");
    }
    assert!(
        !attention.contains("job:flakes/rounds is red"),
        "{attention}"
    );
    // No run before it judged: nothing is new, nothing queued.
    let first = super::Judged {
        base: None,
        ..judged
    };
    super::queued_reds(&places, &output, &record, &first, 10).expect("queued");
    assert_eq!(super::spool_files(&queue).len(), 2);
}

/// Fresh trees that are plain directories, no repository's.
struct Plain(PathBuf);

impl Trees for Plain {
    fn laid(&mut self, commit: &str) -> Result<PathBuf, bisect::Error> {
        let tree = self.0.join(commit);
        std::fs::create_dir_all(&tree).expect("made");
        Ok(tree)
    }

    fn removed(&mut self, tree: &Path) {
        std::fs::remove_dir_all(tree).expect("removed");
    }
}

/// Verifies: review posttier finding 3 -- the bisect's unit takes the
/// oldest queued red one at a time, never while a move waits in the
/// spool (judged first), and refuses a queued file that is no bisect;
/// and a revert that cannot be prepared says why. Technique: state
/// transition of the queue and the spool; error guessing over the queued
/// files. Oracle: the coordinator's ruling of 2026-12-29, point 3; the
/// queue's form.
#[test]
fn the_bisect_s_unit_judges_a_move_first_and_refuses_what_is_no_bisect() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let places = places_in(directory.path(), &directory.path().join("repository"));
    let (output, _said) = atomos_output::Output::kept(false);
    let mut trees = Plain(directory.path().join("trees"));
    assert_eq!(
        bisect_next(&places, &mut trees, &output).expect("idle"),
        Next::Idle
    );
    let queue = places.record.join(QUEUE);
    std::fs::create_dir_all(&queue).expect("made");
    let queued = |name: &str, row: [&str; 5]| {
        super::record::table_written(
            &queue.join(name),
            &super::QUEUED_FORM,
            &[row.map(str::to_owned)],
        )
        .expect("written");
    };
    queued("1-00", ["test", "x", "a", "b", "-"]);
    std::fs::write(places.spool.join("move"), "top\n").expect("written");
    assert_eq!(
        bisect_next(&places, &mut trees, &output).expect("waited"),
        Next::Waited
    );
    assert!(queue.join("1-00").is_file(), "kept for its next start");
    std::fs::remove_file(places.spool.join("move")).expect("removed");
    assert_eq!(
        bisect_next(&places, &mut trees, &output).expect("bisected"),
        Next::Bisected
    );
    assert!(!queue.join("1-00").exists());
    assert!(
        attention_of(&places).contains("x is red on develop b and names no test a bisect can run")
    );
    // A queued file of no row: taken. One of no kind, or no form: refused.
    std::fs::write(
        queue.join("2-00"),
        format!("{}\n", super::record::header(&super::QUEUED_FORM)),
    )
    .expect("written");
    assert_eq!(
        bisect_next(&places, &mut trees, &output).expect("taken"),
        Next::Bisected
    );
    queued("3-00", ["other", "x", "a", "b", "-"]);
    let refused = bisect_next(&places, &mut trees, &output).expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains("the kind \"other\""),
        "{refused:?}"
    );
    std::fs::write(queue.join("3-00"), "broken\n").expect("written");
    assert!(bisect_next(&places, &mut trees, &output).is_err());
    // A revert of no commit, or in a tree of no repository: not prepared,
    // and said so.
    let none = super::prepared(&mut trees, "b", &[]);
    assert!(super::revert_said(&none).contains("no commit to revert"));
    let refused = super::prepared(&mut trees, "b", &["c".to_owned()]);
    assert!(
        super::revert_said(&refused).starts_with("not prepared: git "),
        "{refused:?}"
    );
    let mut nowhere =
        GitTrees::of(&directory.path().join("gone"), directory.path()).expect("trees");
    assert!(super::prepared(&mut nowhere, "b", &["c".to_owned()]).is_err());
}

/// The mutation job's runs the record at `record` holds.
fn mutations_of(record: &Path) -> Vec<super::record::MutationRow> {
    super::record::table(
        record,
        super::record::MUTATIONS,
        &super::record::MUTATIONS_FORM,
        super::record::MutationRow::read,
    )
    .expect("read")
}

/// A repository whose range of two commits after its root `good` -- the
/// first writing the line the stand-in driver's survivor stands on, the
/// second, the tip, another line of the file -- the judging run judged and
/// lane-a landed, and its runner's places below `directory`: `(good, first,
/// tip, places)`.
fn a_landed_range(directory: &Path) -> (String, String, String, super::Places) {
    let repository = directory.join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    let good = workspace(&repository);
    // The range: its first commit writes the line the mutant stands on,
    // its second -- the landing's tip -- another line of the same file.
    let first = committed(&repository, "core.rs", "let a = 1;\nlet b = 2;\n");
    std::fs::write(
        repository.join("survivor"),
        "core.rs:1:9: replace 1 with 0\tin a\n",
    )
    .expect("written");
    let tip = committed(&repository, "core.rs", "let a = 1;\nlet b = 3;\n");
    let places = places_in(directory, &repository);
    // The judging run judged the range's tip, its range after `good`, and
    // the landing's move named the lane.
    std::fs::create_dir_all(&places.record).expect("made");
    Record {
        runs: vec![RunRow {
            tree: tip.clone(),
            base: Some(good.clone()),
            started: super::now(),
            ended: super::now(),
            outcome: "passed".to_owned(),
        }],
        ..Record::default()
    }
    .write(&places.record)
    .expect("written");
    super::record::table_written(
        &places.record.join(BATCHES),
        &super::BATCHES_FORM,
        &[[
            super::now().to_string(),
            tip.clone(),
            "lane-a".to_owned(),
            format!("{first} {tip}"),
        ]],
    )
    .expect("written");
    (good, first, tip, places)
}

/// Verifies: REQ-CI-6269, REQ-CI-6270. Technique: scenario over a scratch
/// repository with a stand-in driver -- a range of two commits landed by
/// one lane, the judging run's record naming its tree judged; the job's
/// starts as state transitions: a move waiting, the range run, the range
/// mutated already. Oracle: the coordinator's ruling mut-3 (a) on the
/// owner's D-20261223-0803: a survivor of the range's changed core lines
/// is a red of develop's record with its file, line, column and change,
/// and the commit of the range that last changed its line (Git's blame,
/// never the landing's tip alone, never a bisect), and the lane that
/// landed it; nothing queued for the bisect, no revert prepared. The
/// breaker: the mutation stage taken out of the tier after landing leaves
/// the job nothing apart to run, and this scenario idle.
#[test]
fn a_survivor_after_a_landing_names_the_commit_that_last_changed_its_line() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (output, _said) = atomos_output::Output::kept(false);
    let (good, first, tip, places) = a_landed_range(directory.path());
    let repository = places.repository.clone();
    let mut trees = GitTrees::of(&repository, &directory.path().join("trees")).expect("trees");
    // A move waiting in the spool is judged first: nothing run.
    std::fs::write(places.spool.join("1"), format!("{tip}\n")).expect("written");
    assert_eq!(
        super::mutants::mutated_next(&places, &mut trees, super::mutants::WALL, &output)
            .expect("asked"),
        super::mutants::Mutated::Waited
    );
    assert!(!places.target.join("mutation/asked").exists());
    std::fs::remove_file(places.spool.join("1")).expect("removed");
    assert_eq!(
        super::mutants::mutated_next(&places, &mut trees, super::mutants::WALL, &output)
            .expect("ran"),
        super::mutants::Mutated::Judged(Outcome::Failed)
    );
    // The driver asked for the stages the tier leaves apart, from the
    // range's base.
    assert_eq!(
        std::fs::read_to_string(places.target.join("mutation/asked")).expect("asked"),
        format!("ci --tier after-landing mutation {good}")
    );
    let survivors = super::record::table(
        &places.record,
        super::record::SURVIVORS,
        &super::record::SURVIVORS_FORM,
        super::record::SurvivorRow::read,
    )
    .expect("read");
    assert_eq!(survivors.len(), 1, "{survivors:?}");
    let survivor = &survivors[0];
    assert_eq!(
        (
            survivor.tree.as_str(),
            survivor.base.as_str(),
            survivor.mutant.name(),
            survivor.culprit.as_deref(),
            survivor.lane.as_deref(),
        ),
        (
            tip.as_str(),
            good.as_str(),
            "core.rs:1:9: replace 1 with 0 in a".to_owned(),
            Some(first.as_str()),
            Some("lane-a"),
        )
    );
    let attention = attention_of(&places);
    for said in [
        format!("a mutant survived develop's tests on {tip}, of the lines the range after {good}"),
        format!("its line was last changed in the range by {first}, landed by lane-a"),
        "not bisected and no revert prepared".to_owned(),
    ] {
        assert!(attention.contains(&said), "{said}: {attention}");
    }
    let runs = mutations_of(&places.record);
    assert_eq!(
        runs.iter()
            .map(|row| (
                row.run.tree.as_str(),
                row.run.base.as_deref(),
                row.run.outcome.as_str(),
                row.whole
            ))
            .collect::<Vec<_>>(),
        [(tip.as_str(), Some(good.as_str()), "failed", true)]
    );
    // Never queued for the bisect, no revert prepared, and the judging
    // run's own tables left as they were.
    assert!(!places.record.join(QUEUE).exists());
    assert!(!places.record.join(bisect::Reverts::TABLE).exists());
    assert_eq!(git(&repository, &["for-each-ref", super::REVERTS_REFS]), "");
    assert_eq!(
        super::record::read(&places.record)
            .expect("read")
            .runs
            .len(),
        1
    );
    // The range mutated: the next start finds nothing.
    assert_eq!(
        super::mutants::mutated_next(&places, &mut trees, super::mutants::WALL, &output)
            .expect("asked"),
        super::mutants::Mutated::Idle
    );
    // The unit's words: each range until none is left.
    assert_eq!(super::mutated(&places, &output).expect("ran"), 0);
}

/// Verifies: REQ-CI-6270. Technique: scenario over a scratch repository
/// with a stand-in driver, after the range of two commits is mutated: a
/// later range whose survivor stands on a line Git blames on no commit of
/// it, and a tree that cannot be laid. Oracle: the module's rule -- a
/// survivor without a culprit is kept and said for the duty to name; a
/// tree that cannot be laid judges nothing, its range run by a later start
/// (exit 75).
#[test]
fn a_survivor_no_commit_of_its_range_is_blamed_for_is_the_duty_s_to_name() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (output, _said) = atomos_output::Output::kept(false);
    let (good, _first, tip, places) = a_landed_range(directory.path());
    let repository = places.repository.clone();
    assert_eq!(super::mutated(&places, &output).expect("ran"), 0);
    // A survivor on a line the tip does not hold has no culprit Git can
    // say: kept, and said for the duty to name.
    std::fs::write(
        repository.join("survivor"),
        "gone.rs:4:1: replace f with g\n",
    )
    .expect("written");
    let later = committed(&repository, "notes", "later\n");
    let judged = |tree: &str, base: &str| RunRow {
        tree: tree.to_owned(),
        base: Some(base.to_owned()),
        started: super::now(),
        ended: super::now(),
        outcome: "passed".to_owned(),
    };
    Record {
        runs: vec![judged(&tip, &good), judged(&later, &tip)],
        ..Record::default()
    }
    .write(&places.record)
    .expect("written");
    assert_eq!(super::mutated(&places, &output).expect("ran"), 0);
    let attention = attention_of(&places);
    assert!(
        attention.contains(&format!(
            "a mutant survived develop's tests on {later}, of the lines the range after {tip} \
             changed: gone.rs:4:1: replace f with g -- no commit of the range is blamed"
        )),
        "{attention}"
    );
    // A tree that cannot be laid judges nothing, and its range waits for
    // the next start: the unit exits 75.
    let gone = committed(&repository, "notes", "gone\n");
    Record {
        runs: vec![judged(&later, &tip), judged(&gone, &later)],
        ..Record::default()
    }
    .write(&places.record)
    .expect("written");
    let mut nowhere =
        GitTrees::of(&directory.path().join("gone"), directory.path()).expect("trees");
    assert_eq!(
        super::mutants::mutated_next(&places, &mut nowhere, super::mutants::WALL, &output)
            .expect("asked"),
        super::mutants::Mutated::Judged(Outcome::Unjudged)
    );
    std::fs::write(places.spool.join("2"), format!("{gone}\n")).expect("written");
    assert_eq!(super::mutated(&places, &output).expect("asked"), 75);
    let runs = mutations_of(&places.record);
    assert_eq!(
        runs.iter()
            .map(|row| (row.run.tree.as_str(), row.run.outcome.as_str(), row.whole))
            .collect::<Vec<_>>(),
        [
            (tip.as_str(), "failed", true),
            (later.as_str(), "failed", true),
            (gone.as_str(), "unjudged", false)
        ]
    );
}

/// Verifies: REQ-CI-6269, REQ-CI-6270. Technique: scenario over a scratch
/// repository with a stand-in driver whose run names a survivor and a
/// mutant timed out, and then ends without its mark of a verdict on every
/// mutant -- a copy cut short. Oracle: the review of landedmutants: such a
/// run is not whole, so that its range is judged again from its base with
/// what lands next (finding 2); each mutant timed out is said to the duty
/// by its name, a survivor possibly hidden by a freeze (decision 3 (a)).
#[test]
fn a_run_cut_short_is_judged_again_and_its_timed_out_mutants_are_said() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (output, _said) = atomos_output::Output::kept(false);
    let (good, _first, _tip, places) = a_landed_range(directory.path());
    let repository = places.repository.clone();
    std::fs::write(repository.join("unfinished"), "").expect("written");
    std::fs::write(
        repository.join("timeout"),
        "core.rs:2:9: replace 3 with 0\n",
    )
    .expect("written");
    let cut = committed(&repository, "notes", "cut short\n");
    let judged = |tree: &str, base: &str| RunRow {
        tree: tree.to_owned(),
        base: Some(base.to_owned()),
        started: super::now(),
        ended: super::now(),
        outcome: "passed".to_owned(),
    };
    Record {
        runs: vec![judged(&cut, &good)],
        ..Record::default()
    }
    .write(&places.record)
    .expect("written");
    assert_eq!(super::mutated(&places, &output).expect("ran"), 0);
    assert_eq!(
        mutations_of(&places.record)
            .iter()
            .map(|row| (row.run.tree.as_str(), row.run.outcome.as_str(), row.whole))
            .collect::<Vec<_>>(),
        [(cut.as_str(), "failed", false)]
    );
    let attention = attention_of(&places);
    assert!(
        attention.contains(&format!(
            "ran into its time on develop {cut}: core.rs:2:9: replace 3 with 0 -- counted caught"
        )),
        "{attention}"
    );
    assert!(
        attention.contains(&format!("a mutant survived develop's tests on {cut}")),
        "{attention}"
    );
    assert!(
        attention.contains(&format!(
            "up to develop {cut} came to no verdict on every mutant"
        )),
        "{attention}"
    );
    // Its range is judged again, from its base, once more lands.
    let more = committed(&repository, "notes", "more\n");
    Record {
        runs: vec![judged(&cut, &good), judged(&more, &cut)],
        ..Record::default()
    }
    .write(&places.record)
    .expect("written");
    assert_eq!(
        super::mutants::next_range(&repository, &places.record, &good).expect("read"),
        Some((more.clone(), good.clone()))
    );
}

/// Verifies: REQ-CI-6269. Technique: error guessing over a scratch
/// repository with a stand-in driver whose run fails by a survivors' list
/// the job cannot read -- a line that is no mutant, as a change of
/// cargo-mutants' format would write -- beside its mark of a verdict on
/// every mutant. Oracle: the interdiff review of landedmutants (finding 1):
/// a list unread may hide a survivor, so that the run is no whole one and
/// is said, and its range is judged again with what lands next -- never
/// lost.
#[test]
fn a_run_whose_survivors_do_not_read_is_no_whole_one() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let (output, _said) = atomos_output::Output::kept(false);
    let (good, _first, _tip, places) = a_landed_range(directory.path());
    let repository = places.repository.clone();
    std::fs::write(repository.join("survivor"), "no place\n").expect("written");
    let misread = committed(&repository, "notes", "misread\n");
    Record {
        runs: vec![RunRow {
            tree: misread.clone(),
            base: Some(good.clone()),
            started: super::now(),
            ended: super::now(),
            outcome: "passed".to_owned(),
        }],
        ..Record::default()
    }
    .write(&places.record)
    .expect("written");
    assert_eq!(super::mutated(&places, &output).expect("ran"), 0);
    assert_eq!(
        mutations_of(&places.record)
            .iter()
            .map(|row| (row.run.tree.as_str(), row.run.outcome.as_str(), row.whole))
            .collect::<Vec<_>>(),
        [(misread.as_str(), "failed", false)]
    );
    let attention = attention_of(&places);
    assert!(
        attention.contains(&format!(
            "up to develop {misread} came to no verdict on every mutant"
        )),
        "{attention}"
    );
}

/// Verifies: REQ-CI-6270. Technique: state transitions of the job's
/// survivors' table over two runs -- a first that names a survivor, a
/// second over an older base, as after a cut, that names it again with
/// the same culprit and one more. Oracle: the module's rule -- every
/// survivor a run names is kept, each said for the duty once.
#[test]
fn a_survivor_named_again_with_its_culprit_is_kept_and_said_once() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let record = directory.path().join("record");
    let survivor = |line: u32, culprit: &str, tree: &str| super::record::SurvivorRow {
        tree: tree.to_owned(),
        base: "b".to_owned(),
        mutant: crate::continuous::mutants::Mutant {
            path: "core.rs".to_owned(),
            line,
            column: 9,
            mutation: "replace 1 with 0".to_owned(),
        },
        culprit: Some(culprit.to_owned()),
        lane: None,
        when: 10,
    };
    let run = |tree: &str, outcome: &str| super::record::MutationRow {
        run: RunRow {
            tree: tree.to_owned(),
            base: Some("b".to_owned()),
            started: 1,
            ended: 10,
            outcome: outcome.to_owned(),
        },
        whole: false,
    };
    let first = [survivor(1, "c1", "t1")];
    let new = super::mutants::kept(&record, &first, &run("t1", "cut")).expect("kept");
    assert_eq!(new, first);
    let again = [
        survivor(1, "c1", "t2"),
        survivor(2, "c1", "t2"),
        survivor(1, "c2", "t2"),
    ];
    let new = super::mutants::kept(&record, &again, &run("t2", "failed")).expect("kept");
    assert_eq!(new, again[1..]);
    let kept = super::record::table(
        &record,
        super::record::SURVIVORS,
        &super::record::SURVIVORS_FORM,
        super::record::SurvivorRow::read,
    )
    .expect("read");
    assert_eq!(kept.len(), 4, "{kept:?}");
    // A record whose directory cannot be made: its error, nothing kept.
    let closed = directory.path().join("closed");
    std::fs::create_dir(&closed).expect("made");
    let mode = |bits: u32| {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(bits)).expect("set");
    };
    mode(0o555);
    let refused = super::mutants::kept(&closed.join("record"), &first, &run("t1", "cut"));
    mode(0o755);
    assert!(
        matches!(
            &refused,
            Err(super::record::Error::Written { path, .. }) if path.ends_with("closed/record")
        ),
        "{refused:?}"
    );
}

/// Verifies: REQ-CI-6269. Technique: equivalence partitioning of the two
/// drives of the driver -- the judging run's and the mutation job's.
/// Oracle: the review of landedmutants (finding 1): the mutation job is a
/// guest whose copies the claims' yield freezes; a claim of its own would
/// freeze its own holder and never lapse, so the claims' variable never
/// reaches its driver, while the judging run keeps what it is handed.
#[test]
fn the_mutation_job_s_driver_claims_no_machine() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let places = places_in(directory.path(), directory.path());
    let stages = super::mutants::apart();
    let target = directory.path().join("mutation");
    let guest = super::mutants::drive(&places, (&stages, "b", &target), 1, super::mutants::WALL);
    let tree = directory.path().join("tree");
    let driver = super::driver(&tree, &guest);
    assert!(driver.withholds(crate::continuous::claims::CLAIMS));
    assert_eq!(
        driver.sets(crate::base::VARIABLE),
        Some(std::ffi::OsStr::new("b"))
    );
    assert!(
        driver.said().ends_with("ci --tier after-landing mutation"),
        "{}",
        driver.said()
    );
    let judging = super::Drive {
        guest: false,
        ..guest
    };
    assert!(!super::driver(&tree, &judging).withholds(crate::continuous::claims::CLAIMS));
}

/// Verifies: REQ-CI-6270. Technique: decision table of a run's outcome
/// and whether it came to a verdict on every mutant. Oracle: the module's
/// rule -- each survivor is said by itself; a failure short of a whole
/// verdict, whatever survivors it named, and a run past its wall, are said
/// with the driver's log; a pass, a failure by its survivors alone, and a
/// run that judged nothing, which the next start runs again, say nothing.
#[test]
fn a_run_short_of_a_whole_verdict_is_said_with_its_log() {
    let asked = ["b", "t", "l.log"];
    let report =
        |outcome, whole| super::mutants::reported(outcome, whole, asked, super::mutants::WALL);
    let failed = report(Outcome::Failed, false).expect("said");
    assert!(
        failed.starts_with(
            "the mutants of the range after b up to develop t came to no verdict on every mutant"
        ) && failed.ends_with("the driver's log: l.log"),
        "{failed}"
    );
    let cut = report(Outcome::Cut, false).expect("said");
    assert!(
        cut.contains("ran past the job's wall of 2880 minutes and were cut"),
        "{cut}"
    );
    assert_eq!(report(Outcome::Cut, true), Some(cut));
    for (outcome, whole) in [
        (Outcome::Failed, true),
        (Outcome::Passed, true),
        (Outcome::Unjudged, false),
    ] {
        assert_eq!(report(outcome, whole), None, "{outcome:?}");
    }
}

/// Verifies: REQ-CI-6269. Technique: partition of where a range begins
/// -- after the tree last mutated, after the judging run's own base, or
/// after the tip's parent where neither is below it (develop refolded,
/// or the tier's first run). Oracle: the tier's other stages' range,
/// which begins after the tree the last run judged; a refold leaves an
/// older tree aside, as the base resolver refuses a base not below HEAD.
#[test]
fn a_range_begins_after_the_tree_last_mutated_or_the_judged_base() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let repository = directory.path().join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    let root = workspace(&repository);
    let one = committed(&repository, "a", "1\n");
    let two = committed(&repository, "a", "2\n");
    git(&repository, &["checkout", "-q", "-b", "aside", &root]);
    let aside = committed(&repository, "b", "aside\n");
    let begun = |mutated: Option<&str>, judged: Option<&str>| {
        super::mutants::begun(&repository, &two, mutated, judged).expect("begun")
    };
    assert_eq!(begun(Some(&one), Some(&root)), one);
    assert_eq!(begun(None, Some(&root)), root);
    assert_eq!(begun(Some(&aside), Some(&root)), root);
    assert_eq!(begun(Some(&aside), None), one);
    assert_eq!(begun(None, None), one);
    assert!(super::mutants::begun(&repository, &root, None, None).is_err());
    // The record's answer: the judging run's last tree and where it
    // begins; none where it is mutated, or nothing is judged.
    let record = directory.path().join("record");
    let next = |first: &str| super::mutants::next_range(&repository, &record, first).expect("read");
    assert_eq!(next(&one), None);
    std::fs::create_dir_all(&record).expect("made");
    let run = |tree: &str, base: Option<&str>, outcome: &str| RunRow {
        tree: tree.to_owned(),
        base: base.map(str::to_owned),
        started: 1,
        ended: 2,
        outcome: outcome.to_owned(),
    };
    Record {
        runs: vec![run(&two, Some(&root), "passed"), run(&aside, None, "cut")],
        ..Record::default()
    }
    .write(&record)
    .expect("written");
    // The base named for the job's first run: the develop before cuts 6
    // and 7 landed (the coordinator, archreview-r177-1 (b)); the range
    // ends at the newest tree the judging run judged, cut 8's included
    // (its ruling of 12:26 on archreview-r184 R184-3 (b)).
    assert_eq!(
        super::mutants::FIRST_BASE,
        "2e09ef8e6bc63b2a7528a98c7614ee6a9f83ce3b"
    );
    // The job's first run, no run of it recorded: from the named base,
    // never the judging run's own, the day the job starts on; a named base
    // develop no longer holds is left aside.
    assert_eq!(next(&one), Some((two.clone(), one.clone())));
    assert_eq!(next(&aside), Some((two.clone(), root.clone())));
    super::record::table_written(
        &record.join(super::record::MUTATIONS),
        &super::record::MUTATIONS_FORM,
        &[super::record::MutationRow {
            run: run(&two, Some(&root), "failed"),
            whole: true,
        }
        .columns()],
    )
    .expect("written");
    assert_eq!(next(&one), None);
    std::fs::write(record.join(super::record::MUTATIONS), "broken\n").expect("written");
    assert!(super::mutants::next_range(&repository, &record, &one).is_err());
}

/// Verifies: REQ-CI-6269. Technique: decision table of the job's last runs
/// -- cut, failed with a copy cut short or a baseline failed, failed by its
/// survivors alone, none judged whole -- against the judging run's newest
/// tree, the one tried or a later one. Oracle: the module's rule and the
/// review of landedmutants (finding 2): a tree tried is not run again at
/// once; a range not judged whole, whatever survivors it named, is judged
/// again with what lands next, from the last run that judged its range
/// whole, however old (the interdiff review's finding 2), else from the
/// named first base, so that no landing's lines are lost.
#[test]
fn a_range_not_judged_whole_is_judged_again_with_what_lands_next() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let repository = directory.path().join("repository");
    std::fs::create_dir_all(&repository).expect("made");
    let root = workspace(&repository);
    let one = committed(&repository, "a", "1\n");
    let two = committed(&repository, "a", "2\n");
    let three = committed(&repository, "a", "3\n");
    let record = directory.path().join("record");
    std::fs::create_dir_all(&record).expect("made");
    let run = |tree: &str, base: Option<&str>, outcome: &str| RunRow {
        tree: tree.to_owned(),
        base: base.map(str::to_owned),
        started: 1,
        ended: 2,
        outcome: outcome.to_owned(),
    };
    let mutated = |rows: &[(&str, &str, &str, bool)]| {
        let rows: Vec<[String; 6]> = rows
            .iter()
            .map(|(tree, base, outcome, whole)| {
                super::record::MutationRow {
                    run: run(tree, Some(*base), outcome),
                    whole: *whole,
                }
                .columns()
            })
            .collect();
        super::record::table_written(
            &record.join(super::record::MUTATIONS),
            &super::record::MUTATIONS_FORM,
            &rows,
        )
        .expect("written");
    };
    let judged_up_to = |top: &str| {
        Record {
            runs: vec![
                run(&two, Some(&root), "passed"),
                run(top, Some(&two), "passed"),
            ],
            ..Record::default()
        }
        .write(&record)
        .expect("written");
    };
    let next = || super::mutants::next_range(&repository, &record, &root).expect("read");
    for tried in ["cut", "failed"] {
        mutated(&[
            (one.as_str(), root.as_str(), "passed", true),
            (two.as_str(), one.as_str(), tried, false),
            (two.as_str(), one.as_str(), "unjudged", false),
        ]);
        judged_up_to(&two);
        assert_eq!(next(), None, "{tried}");
        judged_up_to(&three);
        assert_eq!(next(), Some((three.clone(), one.clone())), "{tried}");
    }
    // A failure by its survivors alone judged its range whole.
    mutated(&[
        (one.as_str(), root.as_str(), "passed", true),
        (two.as_str(), one.as_str(), "failed", true),
    ]);
    assert_eq!(next(), Some((three.clone(), two.clone())));
    // None judged whole yet: from the named first base.
    mutated(&[(two.as_str(), one.as_str(), "failed", false)]);
    assert_eq!(next(), Some((three.clone(), root.clone())));
    // A whole run older than the record keeps its rows stays where the next
    // range begins while no whole run follows it; the one that does drops
    // it.
    mutated(&[(one.as_str(), root.as_str(), "passed", true)]);
    let later = |tree: &str, whole: bool| super::record::MutationRow {
        run: RunRow {
            ended: 3 + super::record::KEPT_FOR,
            ..run(tree, Some(&one), if whole { "passed" } else { "cut" })
        },
        whole,
    };
    super::mutants::kept(&record, &[], &later(&two, false)).expect("kept");
    let four = committed(&repository, "a", "4\n");
    judged_up_to(&four);
    assert_eq!(next(), Some((four.clone(), one.clone())));
    super::mutants::kept(&record, &[], &later(&four, true)).expect("kept");
    assert_eq!(
        mutations_of(&record)
            .iter()
            .map(|row| row.run.tree.as_str())
            .collect::<Vec<_>>(),
        [two.as_str(), four.as_str()]
    );
}

/// Verifies: REQ-CI-6270. Technique: partition of Git's blame of one
/// line -- a commit of the range, the range's boundary, no answer -- and
/// of the lanes the batches name. Oracle: git-blame(1)'s porcelain form:
/// a line of the commit first, a `boundary` header where the line is
/// older than the range, the line's text after a tab.
#[test]
fn a_line_s_culprit_is_its_commit_of_the_range_and_none_at_its_boundary() {
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let headers = "author a\nsummary s\nfilename core.rs\n";
    assert_eq!(
        super::mutants::blamed(&format!("{commit} 1 1 1\n{headers}\tlet a = 1;\n")),
        Some(commit.to_owned())
    );
    assert_eq!(
        super::mutants::blamed(&format!(
            "{commit} 1 1 1\n{headers}boundary\n\tlet a = 1;\n"
        )),
        None
    );
    // A text line that reads `boundary` is the line's, never a header.
    assert_eq!(
        super::mutants::blamed(&format!("{commit} 1 1 1\n{headers}\tboundary\n")),
        Some(commit.to_owned())
    );
    assert_eq!(super::mutants::blamed(""), None);
    assert_eq!(super::mutants::blamed("not-a-commit 1 1 1\n"), None);
    let batches: BTreeMap<String, (u64, Vec<Block>)> = [(
        "t".to_owned(),
        (
            1,
            vec![
                Block {
                    lane: "lane-a".to_owned(),
                    commits: vec!["c1".to_owned()],
                },
                Block {
                    lane: "lane-b".to_owned(),
                    commits: vec!["c2".to_owned(), "c3".to_owned()],
                },
            ],
        ),
    )]
    .into_iter()
    .collect();
    assert_eq!(
        super::mutants::lane_of(&batches, "c3").as_deref(),
        Some("lane-b")
    );
    assert_eq!(super::mutants::lane_of(&batches, "c"), None);
    // A culprit said without a lane, and a line older than the range.
    let mut survivor = super::record::SurvivorRow {
        tree: "t".to_owned(),
        base: "b".to_owned(),
        mutant: crate::continuous::mutants::Mutant {
            path: "core.rs".to_owned(),
            line: 1,
            column: 9,
            mutation: "replace 1 with 0".to_owned(),
        },
        culprit: Some("c9".to_owned()),
        lane: None,
        when: 1,
    };
    assert!(
        super::mutants::said(&survivor)
            .contains("by c9, landed by a lane the record's batches do not name"),
        "{}",
        super::mutants::said(&survivor)
    );
    survivor.culprit = None;
    assert!(
        super::mutants::said(&survivor).contains("no commit of the range is blamed for its line")
    );
}

/// Verifies: REQ-CI-6270. Technique: partition of a run's results -- none
/// written, units in their order, a unit without survivors, a change's
/// text with a control character, a list out of its form. Oracle:
/// cargo-mutants' `missed.txt`, a mutant a line as `--list` names it; a
/// record's row holds no tab.
#[test]
fn the_survivors_are_each_unit_s_missed_list_in_the_units_order() {
    let root = tempfile::tempdir().expect("a directory of the test's own");
    assert_eq!(
        super::mutants::survived(root.path()).expect("none written"),
        []
    );
    let results = root.path().join(crate::mutation::RESULTS);
    for (unit, missed) in [
        ("10", Some("b.rs:3:1: replace f with g\n")),
        ("2", Some("a.rs:1:2: replace \"x\\ty\" with\t\"\"\n")),
        ("3", None),
        ("copies", Some("not read\n")),
    ] {
        std::fs::create_dir_all(results.join(unit)).expect("made");
        if let Some(missed) = missed {
            std::fs::write(results.join(unit).join("missed.txt"), missed).expect("written");
        }
    }
    let names: Vec<String> = super::mutants::survived(root.path())
        .expect("read")
        .iter()
        .map(crate::continuous::mutants::Mutant::name)
        .collect();
    assert_eq!(
        names,
        [
            "a.rs:1:2: replace \"x\\ty\" with \"\"",
            "b.rs:3:1: replace f with g"
        ]
    );
    std::fs::write(results.join("3/missed.txt"), "no place\n").expect("written");
    let refused = super::mutants::survived(root.path()).expect_err("refused");
    assert!(
        atomos_error::said(&refused).contains("is no list of mutants"),
        "{refused:?}"
    );
    std::fs::remove_file(results.join("3/missed.txt")).expect("removed");
    std::fs::create_dir(results.join("3/missed.txt")).expect("made");
    assert!(matches!(
        super::mutants::survived(root.path()),
        Err(super::mutants::Error::Unread { .. })
    ));
    // The stages the tier leaves to the job: the mutants alone.
    assert_eq!(super::mutants::apart(), [crate::model::Stage::Mutation]);
}
