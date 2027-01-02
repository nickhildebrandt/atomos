// SPDX-License-Identifier: Apache-2.0

//! The mutation stage's tests: its scopes, copies, verdicts and the gate's
//! record, against cargo-mutants' options and the stage's own programs
//! standing in.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use super::{
    BASELINE_WITHIN, CHANGE_WITHIN, CORES_PER_COPY, Cut, DISK_PER_COPY, MEMORY_PER_COPY,
    MOST_COPIES, MOST_LANES, MUTANT_WITHIN, Part, Scope, Tally, Verdict, WHOLE_WITHIN, Work,
    arguments, available, bound, complete, copies, core, ended, fitting, held, joined, judged,
    lanes, removed, shard, units_at_most, verdict,
};
use crate::continuous::mutants::Mutant;
use crate::model::Tier;
use crate::process::{Exit, Waited};
use crate::run::Outcome;

/// cargo-mutants' outcomes with the baseline's summary `summary`.
fn outcomes(summary: &str) -> String {
    format!(
        r#"{{"outcomes":[{{"scenario":"Baseline","summary":"{summary}"}}],"end_time":"2026-12-23T08:00:00Z"}}"#
    )
}

/// Verifies: REQ-CI-265, REQ-CI-266. Technique: equivalence
/// partitioning over the tiers, and the base that could not be told.
/// Oracle: decision 0059 as amended 2026-12-23 -- a block's change of
/// the core in stage 2, the whole core in stage 3; the stage named
/// alone runs in the commit tier, which runs no mutation of its own,
/// and mutates the block's change.
#[test]
fn each_tier_mutates_what_the_decision_gives_it() {
    let base = || Ok::<_, ()>("abc".to_owned());
    let change = Scope::Changed {
        base: "abc".to_owned(),
        cut: Cut::Commits,
    };
    assert_eq!(Scope::of(Tier::Commit, base), Ok(change.clone()));
    assert_eq!(Scope::of(Tier::Feature, base), Ok(change.clone()));
    assert_eq!(Scope::of(Tier::Release, base), Ok(Scope::Core));
    // The tier after a landing mutates the landed range's change, from the
    // range's base, as one (the coordinator's ruling mut-3 (a)).
    let landed = Scope::Changed {
        base: "abc".to_owned(),
        cut: Cut::Range,
    };
    assert_eq!(Scope::of(Tier::AfterLanding, base), Ok(landed.clone()));
    assert_eq!(
        Scope::of(Tier::AfterLanding, || Err::<String, _>("no base")),
        Err("no base")
    );
    // The whole core asks no base; a change's base that cannot be told
    // is the stage's failure.
    assert_eq!(
        Scope::of(Tier::Release, || Err::<String, _>("no base")),
        Ok(Scope::Core)
    );
    assert_eq!(
        Scope::of(Tier::Feature, || Err::<String, _>("no base")),
        Err("no base")
    );
    // A block's change is bounded tighter than the whole core; a landed
    // range's mutants are of the core's lines, bounded as the core.
    assert_eq!(change.within(), CHANGE_WITHIN);
    assert_eq!(landed.within(), super::LANDED_WITHIN);
    assert!(super::LANDED_WITHIN > WHOLE_WITHIN);
    assert_eq!(Scope::Core.within(), WHOLE_WITHIN);
    // A gate's mutants weigh as any unit's; the continuous job's yield.
    assert_eq!(Scope::Core.weight(), "CPUWeight=100");
    assert_eq!(
        Scope::Changed {
            base: "abc".to_owned(),
            cut: Cut::Commits,
        }
        .weight(),
        "CPUWeight=100"
    );
    assert_eq!(
        Scope::Part {
            package: "atomos-dhcp".to_owned(),
            part: Part { index: 0, count: 1 }
        }
        .weight(),
        "CPUWeight=idle"
    );
    // A gate's mutants in the run's own slice, under the run's bound; the
    // continuous job's in its own, which it freezes to yield.
    assert_eq!(Scope::Core.placed(), "--slice-inherit");
    assert_eq!(
        Scope::Part {
            package: "atomos-dhcp".to_owned(),
            part: Part { index: 0, count: 1 }
        }
        .placed(),
        format!("--slice={}", crate::continuous::claims::SLICE)
    );
    assert_eq!(
        Scope::Changed {
            base: "abc".to_owned(),
            cut: Cut::Commits,
        }
        .said(),
        "the lines of the core changed since abc"
    );
    assert_eq!(
        landed.said(),
        "the lines of the core the range since abc changed, as one"
    );
    // A landed range's mutants give way to every gate: at idle weight, in
    // the continuous job's slice, which the claims' yield freezes while a
    // gate holds the machine (the coordinator, 2027-01-01, coord-0101-lm).
    assert_eq!(landed.weight(), "CPUWeight=idle");
    assert_eq!(
        landed.placed(),
        format!("--slice={}", crate::continuous::claims::SLICE)
    );
    assert_eq!(change.slice(), None);
    // Each of its copies takes three cores at the most, whatever threads it
    // runs; a gate's copies are bounded by their grant alone.
    assert_eq!(landed.quota().as_deref(), Some("CPUQuota=300%"));
    assert_eq!(change.quota(), None);
    assert_eq!(Scope::Core.quota(), None);
    // Every copy is held back above the most its compilers and tests were
    // measured to hold, which no reclaim frees without swap (4.0 GiB,
    // measurement 0597), and bounded above that.
    const {
        assert!(
            super::MEMORY_HIGH_PER_COPY > 4 && super::MEMORY_PER_COPY > super::MEMORY_HIGH_PER_COPY
        );
    };
    assert_eq!(
        Scope::Part {
            package: "atomos-dhcp".to_owned(),
            part: Part { index: 2, count: 8 }
        }
        .said(),
        "part 2/8 of atomos-dhcp's mutants"
    );
}

/// Verifies: REQ-CI-265. Technique: equivalence partitioning of a
/// list's lines -- a row, a comment, a blank line, a row without its
/// reason. Oracle: the list's form (its header): a row is a path and
/// why it is of the core.
#[test]
fn the_core_is_the_path_of_each_row() {
    let list =
        "# The core.\n\ncrates/a/src/plan.rs\tthe planner\n# more\ncrates/b/src/x.rs\tits reader\n";
    assert_eq!(
        core(list),
        Ok(vec!["crates/a/src/plan.rs", "crates/b/src/x.rs"])
    );
    assert_eq!(core("# nothing\n\n"), Ok(Vec::new()));
    // A row without its reason is no row of the list: refused at its line.
    assert_eq!(
        core("crates/a/src/plan.rs\tthe planner\ncrates/b/src/x.rs\n"),
        Err(atomos_tsv::Refused {
            line: 2,
            misfit: atomos_tsv::Misfit::Missing("why")
        })
    );
    // The repository's own list: the core's Rust sources.
    let paths = core(include_str!("../../../../ci/core-paths.tsv")).expect("its form");
    assert!(paths.len() > 100, "{}", paths.len());
    for path in paths {
        assert!(
            path.starts_with("crates/")
                && Path::new(path)
                    .extension()
                    .is_some_and(|extension| extension == "rs"),
            "{path}"
        );
    }
}

/// Verifies: REQ-CI-328. Technique: boundary values of the disk's room
/// -- none, a byte short of a copy, exactly one copy's, more than the
/// cores take -- and equivalence classes of what df says. Oracle: the
/// constant's definition; df's documented form.
#[test]
fn the_copies_are_bounded_by_the_disk_s_room() {
    let copy = DISK_PER_COPY << 30;
    assert_eq!(fitting(4, 0), 0);
    assert_eq!(fitting(4, copy - 1), 0);
    assert_eq!(fitting(4, copy), 1);
    assert_eq!(fitting(4, 2 * copy + copy / 2), 2);
    assert_eq!(fitting(4, 100 * copy), 4);
    assert_eq!(fitting(4, u64::MAX), 4);
    assert_eq!(available("   Avail\n12345678\n"), Some(12_345_678));
    assert_eq!(available("Avail\n 42"), Some(42));
    assert_eq!(available("Avail\n"), None);
    assert_eq!(available("Avail\n-\n"), None);
    assert_eq!(available(""), None);
}

/// Verifies: REQ-CI-265. Technique: boundary values of the cores
/// granted -- none, fewer than a copy takes, exactly one copy's, one
/// lane's most, every lane's most and beyond -- of the memory -- none,
/// short of a copy's, a copy's, past what a count holds -- and of the
/// lanes -- one copy, a lane's most, one past it, every lane's most, a
/// single unit, none. Oracle: the constants' definition, and the
/// coordinator's ruling of 2026-12-27: units side by side where memory
/// allows.
#[test]
fn a_copy_is_built_for_each_three_cores_within_its_bounds() {
    assert_eq!(copies(0), 1);
    assert_eq!(copies(CORES_PER_COPY - 1), 1);
    assert_eq!(copies(CORES_PER_COPY), 1);
    assert_eq!(copies(2 * CORES_PER_COPY), 2);
    assert_eq!(copies(2 * CORES_PER_COPY + 2), 2);
    assert_eq!(copies(MOST_COPIES * CORES_PER_COPY), MOST_COPIES);
    assert_eq!(copies(48), MOST_COPIES * MOST_LANES);
    assert_eq!(copies(64), MOST_COPIES * MOST_LANES);
    let gib = 1_u64 << 30;
    assert_eq!(held(0), 1);
    assert_eq!(held(MEMORY_PER_COPY * gib - 1), 1);
    assert_eq!(held(2 * MEMORY_PER_COPY * gib), 2);
    assert_eq!(held(128 * gib), 16);
    assert_eq!(
        held(u64::MAX),
        usize::try_from(u64::MAX / (MEMORY_PER_COPY * gib)).expect("fits")
    );
    assert_eq!(lanes(1, 5), (1, 1));
    assert_eq!(lanes(MOST_COPIES, 5), (1, MOST_COPIES));
    assert_eq!(lanes(MOST_COPIES + 1, 5), (2, MOST_COPIES + 1));
    let most = MOST_COPIES * MOST_LANES;
    assert_eq!(lanes(most, 5), (MOST_LANES, most));
    // A single unit: one lane, never more copies than a unit takes.
    assert_eq!(lanes(most, 1), (1, MOST_COPIES));
    assert_eq!(lanes(most, 0), (1, MOST_COPIES));
    // A part holds at most PART mutants, and a crate at least one part.
    assert_eq!(Part::count_for(0), 1);
    assert_eq!(Part::count_for(super::PART), 1);
    assert_eq!(Part::count_for(super::PART + 1), 2);
}

/// Verifies: REQ-CI-265, REQ-CI-266, REQ-CI-328. Technique: equivalence
/// partitioning over the scopes. Oracle: cargo-mutants 27's options --
/// `--in-diff` for a change, `--file` for each file of the core,
/// `--package` for a crate -- and the copies' needs: each mutates the
/// copy it runs in (`--in-place`), its shard of the mutants by
/// `--shard` and round-robin, the timeout's multiplier, the output.
#[test]
fn each_scope_hands_cargo_mutants_its_own_selection() {
    let words = |scope: &Scope, shard: Part| -> Vec<String> {
        arguments(
            scope,
            &["crates/a/src/x.rs", "crates/b/src/y.rs"],
            Path::new("/w/change.diff"),
            shard,
            Path::new("/w/out"),
        )
        .into_iter()
        .map(|word: OsString| word.to_string_lossy().into_owned())
        .collect()
    };
    let tail = |shard: &'static str| {
        [
            "--shard",
            shard,
            "--sharding",
            "round-robin",
            "--no-shuffle",
            "--timeout-multiplier",
            "5",
            "--output",
            "/w/out",
        ]
    };
    let changed = Scope::Changed {
        base: "abc".to_owned(),
        cut: Cut::Commits,
    };
    assert_eq!(
        words(&changed, shard(&changed, 1, 4)),
        [
            &[
                "mutants",
                "--in-place",
                "--workspace",
                "--in-diff",
                "/w/change.diff"
            ][..],
            &tail("1/4")[..]
        ]
        .concat()
    );
    assert_eq!(
        words(&Scope::Core, shard(&Scope::Core, 0, 1)),
        [
            &[
                "mutants",
                "--in-place",
                "--workspace",
                "--file",
                "crates/a/src/x.rs",
                "--file",
                "crates/b/src/y.rs"
            ][..],
            &tail("0/1")[..]
        ]
        .concat()
    );
    let part = Scope::Part {
        package: "atomos-vault".to_owned(),
        part: Part { index: 3, count: 7 },
    };
    assert_eq!(
        words(&part, shard(&part, 2, 3)),
        [
            &["mutants", "--in-place", "--package", "atomos-vault"][..],
            &tail("17/21")[..]
        ]
        .concat()
    );
}

/// Verifies: REQ-CI-328. Technique: property over the shards -- every
/// place of a crate's list, every part, every count of copies. Oracle:
/// cargo-mutants' round-robin sharding (the mutant of place `p` to the
/// shard `p` modulo the shards): the copies of a part test together
/// exactly the mutants the part holds alone, each once.
#[test]
fn the_copies_of_a_part_test_its_mutants_and_no_other() {
    for count in 1..6 {
        for copies in 1..5 {
            for index in 0..count {
                let scope = Scope::Part {
                    package: "a".to_owned(),
                    part: Part { index, count },
                };
                for place in 0..(count * copies * 3) {
                    let holders: Vec<usize> = (0..copies)
                        .filter(|&copy| {
                            let shard = shard(&scope, copy, copies);
                            place % shard.count == shard.index
                        })
                        .collect();
                    let alone = usize::from(place % count == index);
                    assert_eq!(holders.len(), alone, "{place} {index}/{count} {copies}");
                }
            }
        }
    }
    // A gate's scope is one part: each copy a share of it.
    assert_eq!(shard(&Scope::Core, 2, 8), Part { index: 2, count: 8 });
}

/// Verifies: REQ-CI-265. Technique: boundary values of the mutants a
/// change holds and the copies that share them. Oracle: the constants'
/// definition -- a baseline, and each copy's share at a mutant's time;
/// a change too large for the stage's most is not judged.
#[test]
fn a_change_s_bound_is_sized_from_its_mutants() {
    assert_eq!(bound(0, 4), BASELINE_WITHIN);
    assert_eq!(bound(1, 4), BASELINE_WITHIN + MUTANT_WITHIN);
    assert_eq!(bound(8, 4), BASELINE_WITHIN + MUTANT_WITHIN * 2);
    assert_eq!(bound(9, 4), BASELINE_WITHIN + MUTANT_WITHIN * 3);
    assert_eq!(bound(3, 0), BASELINE_WITHIN + MUTANT_WITHIN * 3);
    assert!(bound(usize::MAX, 1) > CHANGE_WITHIN);
    // The trial's 79 mutants of 2026-12-23 at eight copies fit; the
    // 857 of a line's whole change since its merge base do not.
    assert!(bound(79, 8) <= CHANGE_WITHIN);
    assert!(bound(857, 8) > CHANGE_WITHIN);
}

/// Verifies: REQ-CI-265. Technique: boundary values of the mutants a
/// unit's copies came to against those cargo-mutants listed -- fewer by
/// one, as many, none of several -- beside a verdict that is no tally
/// and a run that listed none. Oracle: the stage's definition -- a run
/// that judged a part of its mutants is no result.
#[test]
fn a_run_that_came_to_fewer_mutants_than_it_listed_is_no_result() {
    let came = Verdict::Caught(Tally {
        caught: 2,
        missed: Vec::new(),
        timeout: Vec::new(),
        unviable: 1,
    });
    assert_eq!(complete(came.clone(), Some(3)), came);
    assert_eq!(complete(came.clone(), None), came);
    assert!(matches!(
        complete(came, Some(4)),
        Verdict::Unfinished(why) if why == "cargo-mutants listed 4 mutant(s), and its copies came to 3 of them"
    ));
    assert!(matches!(
        complete(Verdict::Nothing, Some(1)),
        Verdict::Unfinished(_)
    ));
    assert_eq!(complete(Verdict::Nothing, None), Verdict::Nothing);
    let failed = Verdict::BaselineFailed("x".to_owned());
    assert_eq!(complete(failed.clone(), Some(9)), failed);
}

/// Verifies: REQ-CI-265. Technique: equivalence partitioning of the
/// copies' verdicts joined -- one cut short, one whose baseline failed,
/// none tested, caught and survived together. Oracle: decision 0059:
/// the run is as good as its worst copy, its tally theirs together.
#[test]
fn the_copies_verdicts_are_one_run_s() {
    let one = |caught: usize, missed: usize| Tally {
        caught,
        missed: (0..u32::try_from(missed).expect("a few"))
            .map(|line| Mutant {
                path: "crates/a/src/x.rs".to_owned(),
                line,
                column: 1,
                mutation: "replace f -> u8 with 0".to_owned(),
            })
            .collect(),
        timeout: Vec::new(),
        unviable: 1,
    };
    assert_eq!(joined(Vec::new()), Verdict::Nothing);
    assert_eq!(
        joined(vec![Verdict::Nothing, Verdict::Nothing]),
        Verdict::Nothing
    );
    assert_eq!(
        joined(vec![
            Verdict::Caught(one(2, 0)),
            Verdict::Nothing,
            Verdict::Caught(one(3, 0))
        ]),
        Verdict::Caught(Tally {
            caught: 5,
            unviable: 2,
            ..Tally::default()
        })
    );
    assert!(matches!(
        joined(vec![Verdict::Caught(one(2, 0)), Verdict::Survived(one(1, 2))]),
        Verdict::Survived(tally) if tally.caught == 3 && tally.missed.len() == 2
    ));
    assert_eq!(
        joined(vec![
            Verdict::Survived(one(1, 1)),
            Verdict::BaselineFailed("Failure".to_owned())
        ]),
        Verdict::BaselineFailed("Failure".to_owned())
    );
    assert_eq!(
        joined(vec![
            Verdict::BaselineFailed("Failure".to_owned()),
            Verdict::Unfinished("cut".to_owned()),
            Verdict::Caught(one(1, 0))
        ]),
        Verdict::Unfinished("cut".to_owned())
    );
}

/// Git asked `arguments` in `root`, held to succeed: what it said.
fn git(root: &Path, arguments: &[&str]) -> String {
    let said = atomos_testkit::run::command("git")
        .args(arguments)
        .current_dir(root)
        .output()
        .expect("git ran");
    assert!(said.status.success(), "{arguments:?}: {said:?}");
    String::from_utf8_lossy(&said.stdout).trim().to_owned()
}

/// A repository in a directory of its own, `files` written -- each a
/// path, its text and whether it is a program -- and committed: the
/// directory, and the commit's name.
fn repository(files: &[(&str, &str, bool)]) -> (tempfile::TempDir, String) {
    let directory = tempfile::tempdir().expect("a directory");
    git(directory.path(), &["init", "-q"]);
    let commit = committed(directory.path(), files);
    (directory, commit)
}

/// `files` written in the repository at `root` and committed: the
/// commit's name.
fn committed(root: &Path, files: &[(&str, &str, bool)]) -> String {
    for (path, text, program) in files {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        if *program {
            atomos_testkit::executable::write(&path, text, 0o755);
        } else {
            std::fs::write(&path, text).expect("written");
        }
    }
    git(root, &["add", "--all"]);
    git(
        root,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=",
            "commit",
            "-qm",
            "a commit",
        ],
    );
    git(root, &["rev-parse", "HEAD"])
}

/// Verifies: REQ-CI-265. Technique: partition of a run's units -- the
/// release tier, commits since the base, none, a base Git does not
/// know. Oracle: the stage's deadline, two hours a unit
/// ([`crate::deadline::Work`]) -- each commit and the change not yet
/// committed counted, one where there is nothing to count.
#[test]
fn a_run_s_units_are_its_commits_and_its_change_not_yet_committed() {
    let (directory, base) = repository(&[("a.rs", "1\n", false)]);
    let root = directory.path();
    committed(root, &[("a.rs", "2\n", false)]);
    committed(root, &[("a.rs", "3\n", false)]);
    assert_eq!(units_at_most(root, Tier::Feature, Some(&base)), 3);
    assert_eq!(units_at_most(root, Tier::Commit, Some("HEAD")), 1);
    assert_eq!(units_at_most(root, Tier::Release, Some(&base)), 1);
    assert_eq!(units_at_most(root, Tier::Feature, Some("no-such-base")), 1);
}

/// Verifies: REQ-CI-265. Technique: state transitions of a copy --
/// made, turned to a commit, built in, turned to the next, the job's
/// environment pointing Git elsewhere -- over a
/// program's mode, a file the next commit takes away, what the build
/// and a test left. Oracle: Git's checkout, which writes each file of
/// the commit with its mode (cargo-mutants' own copies lose it); the
/// module's definition: a copy holds its commit's files and its own
/// build directory alone.
#[test]
fn a_copy_is_its_commit_s_tree_each_file_with_its_mode() {
    use std::os::unix::fs::PermissionsExt as _;
    let (checkout, first) = repository(&[
        ("Cargo.toml", "[workspace]\n", false),
        ("crates/a/tests/zfs", "#!/bin/sh\n", true),
        ("crates/a/src/old.rs", "", false),
    ]);
    let root = checkout.path();
    std::fs::remove_file(root.join("crates/a/src/old.rs")).expect("removed");
    let second = committed(root, &[("crates/a/src/new.rs", "", false)]);
    // The job's environment pointing Git at another repository and
    // index: each copy is still its own.
    let mut system = setting(root, "/usr/bin:/bin");
    system.environment.extend(
        [
            ("GIT_DIR", "/nonexistent/.git"),
            ("GIT_WORK_TREE", "/nonexistent"),
            ("GIT_INDEX_FILE", "/nonexistent/index"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    );
    let parent = tempfile::tempdir().expect("a directory");
    let copies = super::Copies::made(&system, &parent.path().join("copies"), 2).expect("copied");
    assert_eq!(copies.each().len(), 2);
    // Made, a copy holds no file of the checkout's.
    for copy in copies.each() {
        assert!(!copy.join("Cargo.toml").exists());
    }
    copies.at(&system, &first).expect("turned");
    for copy in copies.each() {
        assert_eq!(
            std::fs::metadata(copy.join("crates/a/tests/zfs"))
                .expect("there")
                .permissions()
                .mode()
                & 0o111,
            0o111,
            "a program as Git keeps it: executable, the rest of its mode the umask's"
        );
        assert!(copy.join("crates/a/src/old.rs").is_file());
        assert_eq!(git(copy, &["rev-parse", "HEAD"]), first);
        for left in ["target/build/kept", "stray"] {
            std::fs::create_dir_all(copy.join(left).parent().expect("a parent")).expect("made");
            std::fs::write(copy.join(left), "x").expect("written");
        }
    }
    copies.at(&system, &second).expect("turned");
    for copy in copies.each() {
        assert!(!copy.join("crates/a/src/old.rs").exists());
        assert!(copy.join("crates/a/src/new.rs").is_file());
        assert!(!copy.join("stray").exists());
        assert!(copy.join("target/build/kept").is_file());
    }
    // A commit the repository does not hold: Git's refusal, said.
    assert!(matches!(
        copies.at(&system, "0000000000000000000000000000000000000000"),
        Err(super::Error::CopyFailed { .. })
    ));
    let made = parent.path().join("copies");
    drop(copies);
    assert!(!made.exists());
}

/// Verifies: REQ-CI-265. Technique: error guessing over the making of
/// the copies -- no Git, a checkout that is no repository, a parent
/// below a file -- and over cargo-mutants' list, refused. Oracle: §7
/// -- each failure is the stage's, said.
#[test]
fn what_a_copy_cannot_read_or_make_is_said() {
    let (checkout, _) = repository(&[("Cargo.toml", "x", false)]);
    let root = checkout.path();
    let parent = tempfile::tempdir().expect("a directory");
    assert!(matches!(
        super::Copies::made(
            &setting(root, "/nonexistent"),
            &parent.path().join("again"),
            1
        ),
        Err(super::Error::Run { .. })
    ));
    let elsewhere = tempfile::tempdir().expect("a directory");
    let said = super::Copies::made(
        &setting(elsewhere.path(), "/usr/bin:/bin"),
        &parent.path().join("none"),
        1,
    );
    assert!(
        matches!(&said, Err(super::Error::CopyFailed { said, .. }) if said.contains("rev-parse")),
        "{said:?}"
    );
    let system = setting(root, "/usr/bin:/bin");
    let file = parent.path().join("file");
    std::fs::write(&file, "x").expect("written");
    let said = super::Copies::made(&system, &file.join("copies"), 1);
    assert!(
        matches!(&said, Err(super::Error::Uncopied { path, .. }) if *path == file.join("copies")),
        "{said:?}"
    );
    // No workspace to list the mutants of: its manifest out of form.
    let said = super::counted(
        &system,
        root,
        &Scope::Core,
        &["src/lib.rs"],
        &parent.path().join("change.diff"),
    );
    assert!(
        matches!(said, Err(super::Error::Uncounted { .. })),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-265. Technique: equivalence partitioning of the
/// copies' results -- a baseline that failed in one, passed in a later
/// one, a list some wrote and one none wrote. Oracle: one run's
/// results: each list the copies' together, the outcomes of the copy
/// whose baseline failed.
#[test]
fn the_copies_results_are_gathered_as_one_run_s() {
    let outputs = tempfile::tempdir().expect("a directory");
    let each = [outputs.path().join("0"), outputs.path().join("1")];
    for (output, (summary, caught)) in each.iter().zip([("Failure", "a\n"), ("Success", "b\n")]) {
        let results = output.join("mutants.out");
        std::fs::create_dir_all(&results).expect("made");
        std::fs::write(results.join("outcomes.json"), outcomes(summary)).expect("written");
        std::fs::write(results.join("caught.txt"), caught).expect("written");
    }
    let into = outputs.path().join("into");
    std::fs::create_dir_all(&into).expect("made");
    super::gathered(&each, &into).expect("gathered");
    let read = |name: &str| std::fs::read_to_string(into.join(name)).expect("read");
    assert_eq!(read("caught.txt"), "a\nb\n");
    assert_eq!(read("outcomes.json"), outcomes("Failure"));
    assert!(!into.join("missed.txt").exists());
}

/// Verifies: REQ-CI-265. Technique: equivalence partitioning of how the
/// copies' runs start and end -- none can start, the job asked to end
/// while the first runs. Oracle: a run that cannot start is the copy's
/// failure; asked to end, every copy ends with the job, none waited for.
#[test]
fn the_copies_runs_end_with_the_job() {
    let (checkout, _) = repository(&[("Cargo.toml", "x", false)]);
    let root = checkout.path();
    let parent = tempfile::tempdir().expect("a directory");
    let copies = super::Copies::made(
        &setting(root, "/usr/bin:/bin"),
        &parent.path().join("copies"),
        2,
    )
    .expect("copied");
    let work = Work::made(parent.path()).expect("made");
    let outputs: Vec<std::path::PathBuf> = (0..2)
        .map(|copy| work.path().join(copy.to_string()))
        .collect();
    let log = tempfile::tempfile().expect("a log");
    let diff = work.path().join("change.diff");
    let asked = super::Asked {
        scope: &Scope::Core,
        paths: &[],
        diff: &diff,
        work: &work,
        within: CHANGE_WITHIN,
    };
    let none = tempfile::tempdir().expect("a directory");
    let waited = super::mutated(
        &setting(root, none.path().to_str().expect("UTF-8")),
        &log,
        &asked,
        copies.each(),
        &outputs,
    );
    assert_eq!(waited.len(), 2);
    for result in &waited {
        assert!(result.is_err(), "{result:?}");
    }
    let programs = tempfile::tempdir().expect("a directory");
    atomos_testkit::executable::write(
        programs.path().join("systemd-run"),
        "#!/bin/sh\nexec /bin/sleep 60\n",
        0o755,
    );
    let stopping = setting(root, programs.path().to_str().expect("UTF-8"));
    stopping
        .stop
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let waited = super::mutated(&stopping, &log, &asked, copies.each(), &outputs);
    assert!(
        matches!(
            waited.as_slice(),
            [Ok(Waited::Stopped), Ok(Waited::Stopped)]
        ),
        "{waited:?}"
    );
}

/// Verifies: REQ-CI-265. Technique: equivalence partitioning of how a
/// run ends -- a status that ends no run, a signal, no outcomes after
/// a status of 0 and after another, outcomes out of form, the baseline
/// failed, a list out of form, every mutant caught, one survived --
/// with the boundary of no list written. Oracle: cargo-mutants 27's
/// statuses and results (outcomes.json, the four lists; a change that
/// holds no mutant exits 0 and writes none, tried on a build VM
/// 2026-12-23) and §7: a survivor fails, a timeout is caught, an
/// unviable mutant is none, a run cut short is no result.
#[test]
fn a_run_s_results_are_judged_by_its_status_its_baseline_and_its_lists() {
    let ended = Exit::Code(0);
    let missed_some = Exit::Code(2);
    assert!(matches!(
        verdict(missed_some, None, [None; 4]),
        Verdict::Unfinished(why) if why == "cargo-mutants wrote no outcomes.json"
    ));
    assert_eq!(verdict(ended, None, [None; 4]), Verdict::Nothing);
    // Cut short, its lists those of the mutants it came to: no result,
    // however many it caught.
    for exit in [
        Exit::Code(1),
        Exit::Code(5),
        Exit::Code(70),
        Exit::Signal(9),
    ] {
        assert!(
            matches!(
                verdict(
                    exit,
                    Some(&outcomes("Success")),
                    [
                        None,
                        Some("crates/a/src/x.rs:4:1: replace f -> u8 with 0\n"),
                        None,
                        None
                    ]
                ),
                Verdict::Unfinished(_)
            ),
            "{exit:?}"
        );
    }
    assert!(matches!(
        verdict(ended, Some("{"), [None; 4]),
        Verdict::Unfinished(_)
    ));
    assert_eq!(
        verdict(Exit::Code(4), Some(&outcomes("Failure")), [None; 4]),
        Verdict::BaselineFailed("Failure".to_owned())
    );
    assert!(matches!(
        verdict(missed_some, Some(&outcomes("Success")), [Some("no place"), None, None, None]),
        Verdict::Unfinished(why) if why.starts_with("a list of cargo-mutants' is out of its form")
    ));
    let missed = "crates/a/src/x.rs:3:9: replace + with - in add\n";
    let caught = "crates/a/src/x.rs:4:1: replace f -> u8 with 0\ncrates/a/src/x.rs:5:1: replace g -> u8 with 1\n";
    let timeout = "crates/a/src/x.rs:6:5: delete ! in h\n";
    let unviable = "crates/a/src/x.rs:7:1: replace k -> Box<u8> with Default::default()\n";
    let slow = Mutant {
        path: "crates/a/src/x.rs".to_owned(),
        line: 6,
        column: 5,
        mutation: "delete ! in h".to_owned(),
    };
    assert_eq!(
        verdict(
            Exit::Code(3),
            Some(&outcomes("Success")),
            [None, Some(caught), Some(timeout), Some(unviable)]
        ),
        Verdict::Caught(Tally {
            caught: 2,
            missed: Vec::new(),
            timeout: vec![slow],
            unviable: 1
        })
    );
    let survived = verdict(
        missed_some,
        Some(&outcomes("Success")),
        [Some(missed), Some(caught), None, None],
    );
    assert_eq!(
        survived,
        Verdict::Survived(Tally {
            caught: 2,
            missed: vec![Mutant {
                path: "crates/a/src/x.rs".to_owned(),
                line: 3,
                column: 9,
                mutation: "replace + with - in add".to_owned()
            }],
            timeout: Vec::new(),
            unviable: 0
        })
    );
    // Tested are the caught, the missed and the timed out alone.
    if let Verdict::Survived(tally) = &survived {
        assert_eq!(tally.tested(), 3);
    }
}

/// Verifies: REQ-CI-265. Technique: equivalence partitioning of results
/// that are no result -- a status the lists contradict four ways, a list
/// and the outcomes that are there and cannot be read. Oracle: §7 -- a
/// run whose survivors cannot be told is never judged caught.
#[test]
fn a_run_s_results_it_contradicts_or_cannot_read_are_no_result() {
    let ended = Exit::Code(0);
    let missed_some = Exit::Code(2);
    let missed = "crates/a/src/x.rs:3:9: replace + with - in add\n";
    let caught = "crates/a/src/x.rs:4:1: replace f -> u8 with 0\n";
    let timeout = "crates/a/src/x.rs:6:5: delete ! in h\n";
    // A status its lists contradict is no result: mutants missed and
    // none named, none missed and some named, timeouts said and none
    // named, all caught and some timed out.
    for (code, lists) in [
        (2, [None, Some(caught), None, None]),
        (0, [Some(missed), Some(caught), None, None]),
        (3, [None, Some(caught), None, None]),
        (0, [None, Some(caught), Some(timeout), None]),
    ] {
        assert!(
            matches!(
                verdict(Exit::Code(code), Some(&outcomes("Success")), lists),
                Verdict::Unfinished(why) if why.starts_with("cargo-mutants' results contradict themselves")
            ),
            "{code} {lists:?}"
        );
    }
    // Timeouts outrank survivors in cargo-mutants' status: a run that
    // timed out and missed ends 3 (the router's atomos-cache, part 0
    // of 5, 2026-12-23), and its survivors fail it.
    assert!(matches!(
        verdict(
            Exit::Code(3),
            Some(&outcomes("Success")),
            [Some(missed), Some(caught), Some(timeout), None]
        ),
        Verdict::Survived(tally) if tally.missed.len() == 1 && tally.timeout.len() == 1
    ));
    // A result that is there and cannot be read is no result: never a
    // list of none.
    let output = tempfile::tempdir().expect("a directory");
    let results = output.path().join("mutants.out");
    std::fs::create_dir_all(results.join("missed.txt")).expect("made");
    std::fs::write(results.join("outcomes.json"), outcomes("Success")).expect("written");
    std::fs::write(results.join("caught.txt"), caught).expect("written");
    assert!(matches!(
        super::read(output.path(), missed_some),
        Verdict::Unfinished(why) if why.contains("missed.txt could not be read")
    ));
    std::fs::remove_dir(results.join("missed.txt")).expect("removed");
    std::fs::remove_file(results.join("outcomes.json")).expect("removed");
    std::fs::create_dir(results.join("outcomes.json")).expect("made");
    assert!(matches!(
        super::read(output.path(), ended),
        Verdict::Unfinished(why) if why.contains("outcomes.json could not be read")
    ));
}

/// A setting of the checkout `root` whose programs are looked for along
/// `path` alone.
fn setting(root: &Path, path: &str) -> super::Setting {
    super::Setting {
        root: root.to_owned(),
        build: root.join(crate::replay::BUILD),
        environment: vec![("PATH".to_owned(), path.to_owned())],
        jobserver: Some(jobserver::Client::new(1).expect("a jobserver")),
        stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    }
}

/// The outcome of the stage's job over `scope` in `setting`, the
/// gate naming no record, and what it wrote to its log.
fn ran(setting: &super::Setting, scope: &Scope) -> (Outcome, String) {
    recorded_in(setting, scope, None)
}

/// The outcome of the stage's job over `scope` in `setting`, the
/// gate's record `record`, and what it wrote to its log.
fn recorded_in(
    setting: &super::Setting,
    scope: &Scope,
    record: Option<&Path>,
) -> (Outcome, String) {
    let log = tempfile::NamedTempFile::new().expect("a log");
    let outcome = super::run(
        setting,
        log.reopen().expect("the log"),
        scope,
        3,
        record.map(|path| super::recorded::Gate { path, run: "1-2" }),
    );
    (
        outcome,
        std::fs::read_to_string(log.path()).expect("the log read"),
    )
}

/// Verifies: REQ-CI-265. Technique: error guessing over what the
/// stage's job needs before cargo-mutants runs -- the core's list
/// missing or naming nothing, a base Git does not know, no Git, no df,
/// a change that cannot be written, a directory that cannot be read.
/// Oracle: §7 -- each is the job's failure, said with its cause; none
/// passes.
#[test]
fn what_the_job_cannot_set_up_fails_it_saying_why() {
    let checkout = tempfile::tempdir().expect("a directory");
    let root = checkout.path();
    let nowhere = setting(root, "/nonexistent");
    let (outcome, log) = ran(&nowhere, &Scope::Core);
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
    assert!(log.contains("ci/core-paths.tsv could not be read"), "{log}");
    std::fs::create_dir_all(root.join("ci")).expect("made");
    std::fs::write(root.join(super::CORE), "# none\n").expect("written");
    let (_, log) = ran(&nowhere, &Scope::Core);
    assert!(log.contains("names no file"), "{log}");
    // A row without its reason: the list out of its form, at its line.
    std::fs::write(root.join(super::CORE), "src/lib.rs\n").expect("written");
    let (_, log) = ran(&nowhere, &Scope::Core);
    assert!(
        log.contains("ci/core-paths.tsv is out of its form: line 1 has no column `why`"),
        "{log}"
    );
    std::fs::write(root.join(super::CORE), "src/lib.rs\tthe core\n").expect("written");
    // A row of the core whose file is not there.
    let (_, log) = ran(&nowhere, &Scope::Core);
    assert!(
        log.contains("names src/lib.rs, which is no file of the checkout"),
        "{log}"
    );
    std::fs::create_dir_all(root.join("src")).expect("made");
    std::fs::write(root.join("src/lib.rs"), "fn one() {}\n").expect("written");
    // Neither Git nor df on the way: each said as not run.
    let changed = Scope::Changed {
        base: "abc".to_owned(),
        cut: Cut::Commits,
    };
    let (_, log) = ran(&nowhere, &changed);
    assert!(
        log.contains("git could not say what the run judges: git log"),
        "{log}"
    );
    let (_, log) = ran(&nowhere, &Scope::Core);
    assert!(log.contains("git read-tree"), "{log}");
    // Git, in no repository: it refuses to say the change.
    let system = setting(root, "/usr/bin:/bin");
    let (_, log) = ran(&system, &changed);
    assert!(
        log.contains("git could not say what the run judges: git log") && log.contains("failed"),
        "{log}"
    );
    // A repository: its tree made a commit of its own, and no df on the
    // way to the copies' room.
    for arguments in [
        &["init", "-q"][..],
        &["add", "."],
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=",
            "commit",
            "-qm",
            "one",
        ],
    ] {
        let said = atomos_testkit::run::command("git")
            .args(arguments)
            .current_dir(root)
            .output()
            .expect("git ran");
        assert!(said.status.success(), "{said:?}");
    }
    std::fs::write(root.join("src/lib.rs"), "fn two() {}\n").expect("written");
    let git_alone = tempfile::tempdir().expect("a directory");
    std::os::unix::fs::symlink("/usr/bin/git", git_alone.path().join("git")).expect("linked");
    let (_, log) = ran(
        &setting(root, git_alone.path().to_str().expect("UTF-8")),
        &Scope::Core,
    );
    assert!(log.contains("df --output=avail"), "{log}");
    // A directory that cannot be looked into, as the person.
    let closed = root.join("closed");
    std::fs::create_dir_all(closed.join("inner")).expect("made");
    std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .expect("closed");
    let refused = removed(&closed.join("inner"));
    std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .expect("opened");
    assert!(refused.is_err(), "{refused:?}");
    // Results that cannot be made anew: the build directory a file.
    removed(&root.join("target")).expect("removed");
    std::fs::write(root.join("target"), "a file").expect("written");
    let (_, log) = ran(&system, &Scope::Core);
    assert!(
        log.contains("target/mutants could not be made anew"),
        "{log}"
    );
    // A change with no base to measure it from: no repository.
    let elsewhere = tempfile::tempdir().expect("a directory");
    let log = tempfile::NamedTempFile::new().expect("a log");
    let outcome = super::stage(
        &setting(elsewhere.path(), "/usr/bin:/bin"),
        log.reopen().expect("the log"),
        Tier::Feature,
        3,
        (None, None),
    );
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
    let said = std::fs::read_to_string(log.path()).expect("the log read");
    assert!(
        said.contains("where the block's change begins could not be told"),
        "{said}"
    );
}

/// A block of one commit that changed the core, and one after it that
/// changed none, with the tests' df, cargo-mutants and systemd-run --
/// room for a copy, one mutant listed, a run that writes nothing --
/// before cargo's own: its checkout, the tests' programs, a directory
/// of the test's own, the job's setting and the block's scope.
fn one_commit_block() -> (
    tempfile::TempDir,
    tempfile::TempDir,
    tempfile::TempDir,
    super::Setting,
    Scope,
) {
    let checkout = tempfile::tempdir().expect("a directory");
    let root = checkout.path();
    git(root, &["init", "-q"]);
    for (path, text) in [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/a\"]\nresolver = \"3\"\n",
        ),
        (
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        ("crates/a/src/lib.rs", "pub fn one() -> u8 { 1 }\n"),
        (".gitignore", "/target/\n"),
        (super::CORE, "crates/a/src/lib.rs\tthe core\n"),
        (
            crate::tools::LIST,
            "cargo\tcargo-mutants\t27.1.0\tmutation\tx.rs\twhy\n",
        ),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(&path, text).expect("written");
    }
    let cargo = std::env::var("CARGO").expect("cargo runs the tests");
    let locked = atomos_testkit::run::command(&cargo)
        .args(["generate-lockfile", "--offline"])
        .current_dir(root)
        .output()
        .expect("cargo ran");
    assert!(locked.status.success(), "{locked:?}");
    let base = committed(root, &[]);
    committed(
        root,
        &[("crates/a/src/lib.rs", "pub fn one() -> u8 { 2 }\n", false)],
    );
    // A commit that changes no line of the core: no unit to judge.
    committed(root, &[("notes.md", "beside the core\n", false)]);
    let programs = tempfile::tempdir().expect("a directory");
    for (name, text) in [
        ("df", "#!/bin/sh\nprintf '   Avail\\n1099511627776\\n'\n"),
        (
            "cargo-mutants",
            "#!/bin/sh\n[ \"$2\" = --list ] && echo 'crates/a/src/lib.rs:1:24: replace one'\n",
        ),
        ("systemd-run", "#!/bin/sh\nexit 1\n"),
    ] {
        atomos_testkit::executable::write(programs.path().join(name), text, 0o755);
    }
    // A cargo home of nothing, so that cargo finds the tests'
    // cargo-mutants on the way first.
    let home = tempfile::tempdir().expect("a directory");
    let path = format!(
        "{}:{}",
        programs.path().display(),
        std::env::var("PATH").expect("a PATH")
    );
    let asked = super::Setting {
        root: root.to_owned(),
        build: root.join(crate::replay::BUILD),
        environment: vec![
            ("PATH".to_owned(), path),
            ("CARGO_HOME".to_owned(), home.path().display().to_string()),
        ],
        jobserver: Some(jobserver::Client::new(1).expect("a jobserver")),
        stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };
    let changed = Scope::Changed {
        base,
        cut: Cut::Commits,
    };
    (checkout, programs, home, asked, changed)
}

/// Verifies: REQ-CI-265, REQ-CI-6101. Technique: scenario of a block of
/// one commit that changed the core, whose copies' cargo-mutants came
/// to no result -- the gate naming no record, then one that cannot be
/// read -- and again with the job asked to end while it runs. Oracle:
/// §7 -- a commit whose run came to no result fails the job, said with
/// the count of the commits that failed; a job asked to end is
/// cancelled, never passed -- and the module's record: none named is
/// said, one that cannot be read fails the job.
#[test]
fn a_commit_whose_run_came_to_nothing_fails_and_one_asked_to_end_is_cancelled() {
    let (_checkout, programs, home, asked, changed) = one_commit_block();
    let (outcome, log) = ran(&asked, &changed);
    assert!(
        matches!(&outcome, Outcome::Failed(why)
            if why.starts_with("1 of the 1 commit(s) that changed the core failed")),
        "{outcome:?}"
    );
    assert!(log.contains("did not come to a result"), "{log}");
    assert!(
        log.contains("the gate named no record of verdicts (ATOMOS_MUTATION_RECORD)"),
        "{log}"
    );
    // A record the gate named that cannot be read -- a directory in its
    // place: no unit judged, the job failed saying so.
    let (outcome, log) = recorded_in(&asked, &changed, Some(home.path()));
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
    assert!(
        log.contains("the gate's record of verdicts")
            && log.contains("could not be read or written")
            && !log.contains("the gate named no record"),
        "{log}"
    );
    // Asked to end while cargo-mutants runs.
    atomos_testkit::executable::write(
        programs.path().join("systemd-run"),
        "#!/bin/sh\nexec /bin/sleep 60\n",
        0o755,
    );
    asked.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let (outcome, log) = ran(&asked, &changed);
    assert!(matches!(outcome, Outcome::Cancelled), "{outcome:?}: {log}");
}

/// Verifies: REQ-CI-6269. Technique: equivalence partitioning of landed
/// ranges -- one whose two commits changed the core's lines, and one
/// that changed none -- with the tests' cargo-mutants keeping the change
/// it was handed, the scope the tier after landing gives the stage. Oracle: the coordinator's ruling mut-3 (a) on the
/// owner's D-20261223-0803: after a landing, the core's lines the landed
/// range changed are mutated, as one change at the tree it ends on, from
/// the range's base; a range that changed none runs no mutant.
#[test]
fn a_landed_range_that_changed_the_core_is_mutated_as_one_and_one_that_did_not_runs_none() {
    let (checkout, programs, _home, asked, changed) = one_commit_block();
    let root = checkout.path();
    let Scope::Changed { base, .. } = changed else {
        panic!("the block's scope is a change");
    };
    // A second commit of the core, and one beside it.
    committed(
        root,
        &[(
            "crates/a/src/lib.rs",
            "pub fn one() -> u8 { 2 }\npub fn two() -> u8 { 2 }\n",
            false,
        )],
    );
    let core = git(root, &["rev-parse", "HEAD"]);
    committed(root, &[("notes.md", "beside the core, again\n", false)]);
    let handed = programs.path().join("handed.diff");
    atomos_testkit::executable::write(
        programs.path().join("cargo-mutants"),
        format!(
            "#!/bin/sh\n[ \"$2\" = --list ] || exit 0\nwhile [ \"$1\" != --in-diff ]; do shift; \
             done\ncp \"$2\" {}\necho 'crates/a/src/lib.rs:2:22: replace two'\n",
            handed.display()
        ),
        0o755,
    );
    let placed = programs.path().join("placed");
    atomos_testkit::executable::write(
        programs.path().join("systemd-run"),
        format!("#!/bin/sh\necho \"$*\" >> {}\nexit 1\n", placed.display()),
        0o755,
    );
    // The stage runs in the tier after landing, whose scope is the landed
    // range's: taken out of the tier, this case fails.
    let landed = crate::model::Stage::Mutation
        .tiers()
        .iter()
        .find(|tier| **tier == Tier::AfterLanding)
        .map(|tier| Scope::of(*tier, || Ok::<_, std::convert::Infallible>(base.clone())))
        .expect("the stage runs after a landing")
        .expect("a base");
    assert_eq!(
        landed,
        Scope::Changed {
            base: base.clone(),
            cut: Cut::Range,
        }
    );
    let (outcome, log) = ran(&asked, &landed);
    // One unit, the range's, whose copies the tests' systemd-run never
    // starts: run, and come to no result -- never a commit's.
    assert_eq!(log.matches("copies of the checkout").count(), 1, "{log}");
    // Each copy a guest: idle, in the slice the gates' claims freeze, and
    // held to its three cores.
    let placed = std::fs::read_to_string(&placed).expect("the copies placed");
    assert!(!placed.is_empty(), "{log}");
    for copy in placed.lines() {
        assert!(
            copy.contains(&format!("--slice={}", crate::continuous::claims::SLICE))
                && copy.contains("--property CPUWeight=idle")
                && copy.contains("--property CPUQuota=300%")
                && copy.contains(&format!(
                    "--property MemoryHigh={}G --property MemoryMax={}G",
                    super::MEMORY_HIGH_PER_COPY,
                    super::MEMORY_PER_COPY
                )),
            "{copy}"
        );
    }
    assert!(
        log.contains(&format!("the landed range {}..", &base[..12])),
        "{log}"
    );
    assert!(
        matches!(&outcome, Outcome::Failed(why)
            if why.contains("did not come to a result") && !why.contains("commit(s)")),
        "{outcome:?}"
    );
    // A run cut short is no whole verdict on its change.
    assert!(
        !root
            .join(super::RESULTS)
            .join("0")
            .join(super::WHOLE)
            .exists()
    );
    // Its change the range's whole, from its base to the tree it ends on.
    let diff = std::fs::read_to_string(&handed).expect("the change handed");
    assert!(
        diff.contains("-pub fn one() -> u8 { 1 }")
            && diff.contains("+pub fn one() -> u8 { 2 }")
            && diff.contains("+pub fn two() -> u8 { 2 }")
            && !diff.contains("notes.md"),
        "{diff}"
    );
    // A range that changed no line of the core runs no mutant.
    std::fs::remove_file(&handed).expect("removed");
    let quiet = Scope::Changed {
        base: core.clone(),
        cut: Cut::Range,
    };
    let (outcome, log) = ran(&asked, &quiet);
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains(&format!("no line of the core changed since {core}")),
        "{log}"
    );
    assert!(!handed.exists());
}

/// Verifies: REQ-CI-6270. Technique: equivalence partitioning of a
/// survivor's file -- a crate's, a nested crate's, a directory whose name
/// begins as a crate's, none, a member outside the workspace's root --, of
/// a crate's dependents -- normal, of development, a crate outside the
/// workspace, none --, of what cargo says of failed tests -- as each fails,
/// the list at its end, a build's failure --, and boundary values of the
/// pass's time. Oracle: the coordinator's note of 2027-01-01 on
/// archreview-r182 R182-5: a survivor is tested again against its
/// package's direct dependents' tests; cargo-mutants' rule of a mutant's
/// time, five times its baseline's tests, at least 20 s; a name matched by
/// itself alone; cargo's words to run a failed target again.
#[test]
fn a_survivor_s_package_and_its_direct_dependents_are_read_from_the_workspace() {
    use super::dependents::{LEAST, arguments, exact, failing, left, package_of, testing, timeout};
    let said = r#"{"packages": [
        {"id": "a", "name": "a", "version": "0.1.0", "manifest_path": "/w/crates/a/Cargo.toml",
         "dependencies": []},
        {"id": "n", "name": "a-nested", "version": "0.1.0",
         "manifest_path": "/w/crates/a/nested/Cargo.toml", "dependencies": [{"name": "a"}]},
        {"id": "c", "name": "c", "version": "0.1.0", "manifest_path": "/w/crates/c/Cargo.toml",
         "dependencies": [{"name": "a", "kind": "dev"}, {"name": "serde"}]},
        {"id": "d", "name": "d", "version": "0.1.0", "manifest_path": "/w/crates/d/Cargo.toml",
         "dependencies": [{"name": "c"}]},
        {"id": "o", "name": "outside", "version": "0.1.0",
         "manifest_path": "/elsewhere/crates/a/Cargo.toml", "dependencies": [{"name": "a"}]}],
        "workspace_members": ["a", "n", "c", "d"], "workspace_root": "/w",
        "target_directory": "/w/target"}"#;
    let members: crate::deps::metadata::Members =
        atomos_json::from_slice(said.as_bytes()).expect("a workspace's members");
    for (path, package) in [
        ("crates/a/src/lib.rs", Some("a")),
        ("crates/a/nested/src/lib.rs", Some("a-nested")),
        ("crates/ab/src/lib.rs", None),
        ("notes.md", None),
    ] {
        assert_eq!(package_of(&members, path).as_deref(), package, "{path}");
    }
    // A member outside the workspace's root holds none of its files, yet
    // its tests test what it depends on.
    assert_eq!(testing(&members, "a"), ["a", "a-nested", "c", "outside"]);
    assert_eq!(testing(&members, "c"), ["c", "d"]);
    assert_eq!(testing(&members, "d"), ["d"]);
    assert_eq!(
        failing(
            "error: test failed, to rerun pass `-p b --lib`\nerror: 2 targets failed:\n    \
             `-p b --lib`\n    `-p a-nested --test tasks`\n"
        ),
        ["a-nested", "b"]
    );
    assert_eq!(
        failing("error: could not compile `a` (lib test)\n"),
        Vec::<String>::new()
    );
    assert_eq!(
        exact("crates/a/src/lib.rs:1:24: replace || with && in once"),
        r"^crates/a/src/lib\.rs:1:24: replace \|\| with && in once$"
    );
    assert_eq!(
        exact("a.rs:2:3: replace f() -> [u8; 2] with {} + ^$*?"),
        r"^a\.rs:2:3: replace f\(\) -> \[u8; 2\] with \{\} \+ \^\$\*\?$"
    );
    let second = |seconds: u64| Duration::from_secs(seconds);
    assert_eq!(timeout(second(0), second(0)), LEAST);
    assert_eq!(timeout(second(5), second(3)), LEAST);
    assert_eq!(timeout(second(6), second(3)), LEAST + second(1));
    assert_eq!(timeout(second(60), second(10)), second(110));
    // What is left of a range's time: none once it is spent.
    assert_eq!(left(second(60), second(59)), second(1));
    assert_eq!(left(second(60), second(60)), Duration::ZERO);
    assert_eq!(left(second(60), second(61)), Duration::ZERO);
    let survivor = Mutant {
        path: "crates/a/src/lib.rs".to_owned(),
        line: 1,
        column: 24,
        mutation: "replace one".to_owned(),
    };
    let packages = ["a".to_owned(), "c".to_owned()];
    assert_eq!(
        arguments(
            Path::new("change.diff"),
            std::slice::from_ref(&survivor),
            &packages,
            second(110),
            Path::new("out"),
        ),
        [
            "mutants",
            "--in-place",
            "--workspace",
            "--in-diff",
            "change.diff",
            "--re",
            r"^crates/a/src/lib\.rs:1:24: replace one$",
            "--test-package",
            "a",
            "--test-package",
            "c",
            "--baseline",
            "skip",
            "--timeout",
            "110",
            "--no-shuffle",
            "--output",
            "out",
        ]
        .map(OsString::from)
    );
}

/// Verifies: REQ-CI-6270. Technique: state transitions of a unit's lists
/// after the second pass -- survivors and mutants timed out left, none
/// left, a verdict of no tally, a list that cannot be removed. Oracle: the
/// job reads a range's survivors from `missed.txt` and its mutants timed
/// out from `timeout.txt` (`after_landing::mutants`): each holds what the
/// second pass left, a list of none no file.
#[test]
fn a_unit_s_lists_are_written_anew_as_the_second_pass_left_them() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let results = directory.path();
    let mutant = |line: u32| Mutant {
        path: "crates/a/src/lib.rs".to_owned(),
        line,
        column: 1,
        mutation: "replace one".to_owned(),
    };
    let left = Tally {
        caught: 1,
        missed: vec![mutant(1), mutant(2)],
        timeout: vec![mutant(3)],
        unviable: 0,
    };
    super::listed_anew(results, &Verdict::Survived(left)).expect("written");
    let read = |name: &str| std::fs::read_to_string(results.join(name)).expect("a list");
    assert_eq!(
        read("missed.txt"),
        "crates/a/src/lib.rs:1:1: replace one\ncrates/a/src/lib.rs:2:1: replace one\n"
    );
    assert_eq!(
        read("timeout.txt"),
        "crates/a/src/lib.rs:3:1: replace one\n"
    );
    for _ in 0..2 {
        super::listed_anew(results, &Verdict::Caught(Tally::default())).expect("removed");
        assert!(!results.join("missed.txt").exists() && !results.join("timeout.txt").exists());
    }
    std::fs::write(results.join("missed.txt"), "kept\n").expect("written");
    super::listed_anew(results, &Verdict::Nothing).expect("nothing to write");
    assert_eq!(read("missed.txt"), "kept\n");
    std::fs::remove_file(results.join("missed.txt")).expect("removed");
    std::fs::create_dir(results.join("missed.txt")).expect("made");
    assert!(matches!(
        super::listed_anew(results, &Verdict::Caught(Tally::default())),
        Err(super::Error::NoResults(_))
    ));
}

/// A block of the core's crate and one that depends on it, as
/// [`one_commit_block`] makes it with a crate more, and the scope of its
/// range as the tier after landing asks it: its checkout, the directory of
/// its programs, its setting and the scope.
fn dependent_block() -> (tempfile::TempDir, tempfile::TempDir, super::Setting, Scope) {
    let (checkout, programs, _home, asked, changed) = one_commit_block();
    let root = checkout.path();
    let Scope::Changed { base, .. } = changed else {
        panic!("the block's scope is a change");
    };
    for (path, text) in [
        (
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\nresolver = \"3\"\n",
        ),
        (
            "crates/b/Cargo.toml",
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
             [dependencies]\na = { path = \"../a\" }\n",
        ),
        ("crates/b/src/lib.rs", "pub use a::one;\n"),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(&path, text).expect("written");
    }
    let cargo = std::env::var("CARGO").expect("cargo runs the tests");
    let locked = atomos_testkit::run::command(&cargo)
        .args(["generate-lockfile", "--offline"])
        .current_dir(root)
        .output()
        .expect("cargo ran");
    assert!(locked.status.success(), "{locked:?}");
    committed(root, &[]);
    let landed = Scope::Changed {
        base,
        cut: Cut::Range,
    };
    (checkout, programs, asked, landed)
}

/// The survivor the stand-ins of [`dependent_block`] name.
const A_SURVIVOR: &str = "crates/a/src/lib.rs:1:24: replace one";

/// The block's `systemd-run` in `programs` stood in, each command it
/// starts written to its `placed`: the first pass names `first` survived;
/// the second, with the dependents' tests, writes `second`'s list of
/// [`A_SURVIVOR`] -- `none`: no outcomes -- and ends with `code`; the tests
/// run unmutated end with `unmutated`, and their build moves the copy away
/// where `gone`.
fn second_stand_in(
    programs: &Path,
    first: &str,
    (second, code): (&str, u8),
    (unmutated, gone, said): (u8, bool, &str),
) {
    let placed = programs.join("placed");
    atomos_testkit::executable::write(
        programs.join("systemd-run"),
        format!(
            "#!/bin/sh\necho \"$*\" >> {placed}\nall=\"$*\"\noutput=\nwhile [ $# -gt 0 ]; do \
             [ \"$1\" = --output ] && output=$2; shift; done\ncase \"$all\" in\n\
             *--test-package*) list={second}; line='{A_SURVIVOR}'; code={code} ;;\n\
             *' --no-run'*) {moved}exit 0 ;;\n\
             *' test --locked'*) printf '%s\\n' '{said}'; exit {unmutated} ;;\n\
             *) list=missed; line='{first}'; code=2 ;;\nesac\n\
             mkdir -p \"$output/mutants.out\"\n[ $list = none ] && exit $code\nprintf '%s' \
             '{{\"outcomes\":[{{\"scenario\":\"Baseline\",\"summary\":\"Success\"}}],\
             \"end_time\":\"2026-12-23T08:00:00Z\"}}' > \"$output/mutants.out/outcomes.json\"\n\
             echo \"$line\" > \"$output/mutants.out/$list.txt\"\nexit $code\n",
            placed = placed.display(),
            moved = if gone {
                "mv \"$(pwd -P)\" \"$(pwd -P).moved\"; "
            } else {
                ""
            },
        ),
        0o755,
    );
    let _ = std::fs::remove_file(&placed);
}

/// Verifies: REQ-CI-6269, REQ-CI-6270. Technique: state transitions of
/// a landed range's survivor through the second pass, in a workspace of
/// the core's crate and one that depends on it -- caught by the
/// dependent's tests, caught by its own package's with the dependent's
/// failing unmutated, surviving them too, of no package. Oracle: the
/// coordinator's note of 2027-01-01 on archreview-r182 R182-5: a
/// survivor is a red of develop only once its dependents' tests did not
/// catch it either; diffmutants: cargo-mutants' baseline ignores
/// `--test-package`, so the pass runs the tests unmutated itself, built
/// and run, and skips its own; a dependent whose tests fail unmutated
/// can tell no mutant.
#[test]
fn a_landed_range_s_survivor_is_tested_again_against_its_dependents_tests() {
    let (checkout, programs, asked, landed) = dependent_block();
    let placed = programs.path().join("placed");
    let mark = checkout
        .path()
        .join(super::RESULTS)
        .join("0")
        .join(super::WHOLE);
    let missed = checkout
        .path()
        .join(super::RESULTS)
        .join("0")
        .join("missed.txt");
    // Caught by the dependent's tests: no survivor, the unit whole.
    second_stand_in(programs.path(), A_SURVIVOR, ("caught", 0), (0, false, ""));
    let (outcome, log) = ran(&asked, &landed);
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains(
            "the survivors of a tested again against its tests and its 1 direct dependents' \
             (archreview-r182 R182-5): 1 of 1 caught"
        ),
        "{log}"
    );
    let asked_of = std::fs::read_to_string(&placed).expect("placed");
    let second = asked_of
        .lines()
        .find(|line| line.contains("--test-package"))
        .expect("a second pass");
    assert!(
        second.contains(r"--re ^crates/a/src/lib\.rs:1:24: replace one$")
            && second.contains("--test-package a --test-package b")
            && second.contains("--baseline skip --timeout ")
            && second.contains("--property CPUQuota=300%"),
        "{second}"
    );
    assert_eq!(
        asked_of
            .lines()
            .filter(|line| line.contains(" test --locked --no-fail-fast -p a -p b"))
            .count(),
        2,
        "{asked_of}"
    );
    assert!(!missed.exists() && mark.exists(), "{log}");
    // The dependent's tests failing unmutated: left out by name, the
    // survivor tested against its own package's alone.
    let failed = "error: test failed, to rerun pass `-p b --lib`";
    second_stand_in(
        programs.path(),
        A_SURVIVOR,
        ("caught", 0),
        (101, false, failed),
    );
    let (outcome, log) = ran(&asked, &landed);
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains(failed)
            && log.contains("1 of 1 caught")
            && log.contains("; the tests of b left out, as they failed unmutated"),
        "{log}"
    );
    let asked_of = std::fs::read_to_string(&placed).expect("placed");
    let second = asked_of
        .lines()
        .find(|line| line.contains("--test-package"))
        .expect("a second pass");
    assert!(
        second.contains("--test-package a ") && !second.contains("--test-package b"),
        "{second}"
    );
    // Surviving the dependent's tests too: a survivor, its list kept.
    second_stand_in(programs.path(), A_SURVIVOR, ("missed", 2), (0, false, ""));
    let (outcome, log) = ran(&asked, &landed);
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}\n{log}");
    assert!(log.contains("0 of 1 caught"), "{log}");
    assert_eq!(
        std::fs::read_to_string(&missed).expect("the survivors"),
        format!("{A_SURVIVOR}\n")
    );
    assert!(mark.exists(), "{log}");
    // A survivor of no package of the workspace: no second pass, kept.
    let elsewhere = "tools/x.rs:1:1: replace y";
    second_stand_in(programs.path(), elsewhere, ("caught", 0), (0, false, ""));
    let (outcome, log) = ran(&asked, &landed);
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}\n{log}");
    let asked_of = std::fs::read_to_string(&placed).expect("placed");
    assert!(!asked_of.contains("--test-package"), "{asked_of}");
    assert_eq!(
        std::fs::read_to_string(&missed).expect("the survivors"),
        format!("{elsewhere}\n")
    );
}

/// Verifies: REQ-CI-6269, REQ-CI-6270. Technique: error guessing over
/// the second pass -- the tests failing unmutated, with no package
/// named or the survivors' own, cargo-mutants finding none of the
/// survivors, coming to fewer, ending short, and the copy gone so that
/// cargo's run of the tests cannot start. Oracle: the coordinator's
/// note of 2027-01-01 on archreview-r182 R182-5: no survivor is said
/// that no set of tests judged, so the first pass's list is left for
/// none of them (interdiff4 finding 1); a pass with no verdict leaves
/// the unit none, so that its range is judged again; each failure names
/// the program that failed (finding 3).
#[test]
fn a_second_pass_without_a_verdict_leaves_the_unit_none() {
    let (checkout, programs, asked, landed) = dependent_block();
    let mark = checkout
        .path()
        .join(super::RESULTS)
        .join("0")
        .join(super::WHOLE);
    let missed = mark.with_file_name("missed.txt");
    for (second, unmutated, said) in [
        (
            ("caught", 0),
            (1, false, ""),
            "the tests of a, b failed unmutated (status 1)",
        ),
        (
            ("caught", 0),
            (101, false, "error: test failed, to rerun pass `-p a --lib`"),
            "the tests of a, b failed unmutated (status 101)",
        ),
        (
            ("none", 0),
            (0, false, ""),
            "cargo-mutants found none of the 1 survivors again for the tests of a, b",
        ),
        (
            ("timeout-free", 0),
            (0, false, ""),
            "the tests of a, b came to 0 of their 1 survivors again",
        ),
        (
            ("caught", 1),
            (0, false, ""),
            "the tests of a, b tested no survivor again: cargo-mutants exited with status 1",
        ),
        // The copy gone after the build: cargo's run of the tests, not
        // cargo-mutants, is what could not be run.
        (("caught", 0), (0, true, ""), "cargo test could not be run"),
    ] {
        second_stand_in(programs.path(), A_SURVIVOR, second, unmutated);
        let (outcome, log) = ran(&asked, &landed);
        assert!(
            matches!(&outcome, Outcome::Failed(_)) && log.contains(said),
            "{said}: {outcome:?}\n{log}"
        );
        assert!(!mark.exists(), "{said}: {log}");
        // No survivor the pass did not judge is left for the job to say.
        assert!(!missed.exists(), "{said}: {log}");
    }
}

/// Verifies: REQ-CI-6269, REQ-CI-6270. Technique: boundary values of the
/// second pass's time -- a first pass that took all but a second of the
/// range's -- and error guessing: the job asked to end while the pass
/// runs. Oracle: REQ-CI-6269's bound of 44 hours is the range's, the
/// second pass's within it (interdiff4 finding 2); the coordinator's note
/// of 2027-01-01 on archreview-r182 R182-5: a survivor the pass did not
/// judge is no red, its list withdrawn, the mutants timed out kept.
#[test]
fn a_second_pass_runs_within_the_range_s_time_and_ends_with_the_job() {
    let (checkout, programs, setting, landed) = dependent_block();
    // Built at once; the tests run longer than any time left.
    atomos_testkit::executable::write(
        programs.path().join("systemd-run"),
        "#!/bin/sh\ncase \"$*\" in *' --no-run'*) exit 0 ;; esac\nexec /bin/sleep 30\n",
        0o755,
    );
    let work = Work::made(checkout.path()).expect("made");
    let diff = work.path().join("change.diff");
    let results = tempfile::tempdir().expect("a directory");
    let missed = results.path().join("missed.txt");
    let timeout = results.path().join("timeout.txt");
    let mutant = |mutation: &str| Mutant {
        path: "crates/a/src/lib.rs".to_owned(),
        line: 1,
        column: 24,
        mutation: mutation.to_owned(),
    };
    let asked = super::Asked {
        scope: &landed,
        paths: &[],
        diff: &diff,
        work: &work,
        within: Duration::from_secs(60),
    };
    let copies = [checkout.path().to_path_buf()];
    let log = tempfile::NamedTempFile::new().expect("a log");
    let second = |setting: &super::Setting, began: std::time::Instant| {
        std::fs::write(&missed, format!("{A_SURVIVOR}\n")).expect("the survivors");
        std::fs::write(&timeout, "crates/a/src/lib.rs:1:24: replace two\n").expect("the timeouts");
        let verdict = super::Verdict::Survived(super::Tally {
            caught: 0,
            missed: vec![mutant("replace one")],
            timeout: vec![mutant("replace two")],
            unviable: 0,
        });
        super::dependents::after(
            setting,
            log.as_file(),
            &asked,
            (&copies, results.path(), true),
            verdict,
            began,
        )
        .expect("the pass ran")
    };
    // The first pass took 59 s of the range's 60: the pass is ended within
    // the one second left, never given 60 of its own -- given them, the
    // stand-in's tests would end after their 30 s and the pass come to
    // another end.
    let began = std::time::Instant::now()
        .checked_sub(Duration::from_secs(59))
        .expect("a minute since the machine started");
    let retested = second(&setting, began);
    assert!(
        matches!(
            &retested,
            super::dependents::Retested::Ended(Outcome::Failed(why), _)
                if why == "the range's 60 s ran out during cargo test, which was ended: the tests of a, b"
        ),
        "{retested:?}"
    );
    assert!(!missed.exists());
    assert_eq!(
        std::fs::read_to_string(&timeout).expect("the timeouts kept"),
        "crates/a/src/lib.rs:1:24: replace two\n"
    );
    // Asked to end while the pass runs: the job ends, no survivor said.
    setting
        .stop
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let retested = second(&setting, std::time::Instant::now());
    assert!(
        matches!(
            &retested,
            super::dependents::Retested::Ended(Outcome::Cancelled, lines)
                if lines == &["the job was asked to end, and ended cargo test".to_owned()]
        ),
        "{retested:?}"
    );
    assert!(!missed.exists());
}

/// Verifies: REQ-CI-265, REQ-CI-6269. Technique: boundary values of a
/// change's mutants against the time its scope gives it -- a commit's
/// change and a landed range's, each listing more mutants than its copies
/// test within it. Oracle: the constants' definition: such a change is not
/// judged, so not passed, and the failure says what to do of each -- a
/// commit's cut into commits, a landed range's given more copies.
#[test]
fn a_change_too_large_for_its_time_is_not_judged_and_says_why() {
    let (_checkout, programs, _home, asked, changed) = one_commit_block();
    let Scope::Changed { base, .. } = &changed else {
        panic!("the block's scope is a change");
    };
    // More mutants than a copy tests within a landed range's two days,
    // let alone a commit's ninety minutes; nothing is run.
    atomos_testkit::executable::write(
        programs.path().join("cargo-mutants"),
        "#!/bin/sh\n[ \"$2\" = --list ] || exit 1\ni=0\nwhile [ $i -lt 3000 ]; do echo \
         \"crates/a/src/lib.rs:1:24: replace one $i\"; i=$((i + 1)); done\n",
        0o755,
    );
    for (scope, why) in [
        (
            changed.clone(),
            "a commit whose change of the core is this large is cut into commits",
        ),
        (
            Scope::Changed {
                base: base.clone(),
                cut: Cut::Range,
            },
            "the machine holds too few copies for a landed range",
        ),
    ] {
        let (outcome, log) = recorded_in(&asked, &scope, None);
        assert!(
            matches!(&outcome, Outcome::Failed(said)
                if said.contains("3000 mutants") && said.contains("not judged, so not passed")
                    && said.ends_with(why)),
            "{scope:?}: {outcome:?}\n{log}"
        );
    }
}

/// Verifies: REQ-CI-6269. Technique: error guessing over a block of one
/// commit whose every mutant is caught, the unit's list of them not to be
/// written where its copies' lists are gathered. Oracle: the interdiff
/// review of landedmutants (finding 1): lists that could not be gathered
/// may have lost a survivor, so that the unit bears no mark of a verdict on
/// every mutant, and the log says why.
#[test]
fn a_unit_whose_lists_could_not_be_gathered_bears_no_mark_of_a_whole_verdict() {
    let (checkout, programs, _home, asked, changed) = one_commit_block();
    // Each copy caught its mutant, and stood a directory where the unit's
    // gathered list of the caught is to be written.
    atomos_testkit::executable::write(
        programs.path().join("systemd-run"),
        "#!/bin/sh\noutput=\nwhile [ $# -gt 0 ]; do [ \"$1\" = --output ] && output=$2; shift; \
         done\nmkdir -p \"$output/mutants.out\" \"$output/../caught.txt\"\nprintf '%s' \
         '{\"outcomes\":[{\"scenario\":\"Baseline\",\"summary\":\"Success\"}],\
         \"end_time\":\"2026-12-23T08:00:00Z\"}' > \"$output/mutants.out/outcomes.json\"\n\
         echo 'crates/a/src/lib.rs:1:24: replace one' > \"$output/mutants.out/caught.txt\"\n",
        0o755,
    );
    let (outcome, log) = recorded_in(&asked, &changed, None);
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains("its copies' lists could not be gathered"),
        "{log}"
    );
    assert!(
        !checkout
            .path()
            .join(super::RESULTS)
            .join("0")
            .join(super::WHOLE)
            .exists(),
        "{log}"
    );
}

/// Verifies: REQ-CI-6101. Technique: state transitions of the gate's
/// record over a block of one commit whose every mutant is caught --
/// not there yet, holding the unit's verdict, holding it of another
/// version of cargo-mutants or without the version and the run's id,
/// the checkout pinning no version, holding none and closed to writing.
/// Oracle: the coordinator's rulings of 2026-12-27 -- a verdict kept in
/// the gate's record alone, taken from it at its key, which is never
/// said; one that cannot be kept fails the job -- and of 2026-12-28: a
/// verdict counts only where the runner wrote it with the tool's version
/// and the run's id; anything else runs the unit again.
#[test]
fn a_unit_s_verdict_is_kept_in_the_gate_s_record_and_taken_from_it() {
    let (checkout, programs, home, asked, changed) = one_commit_block();
    // Every mutant caught, the record not there yet: written, its key
    // said nowhere.
    let noted = home.path().join("ran");
    atomos_testkit::executable::write(
        programs.path().join("systemd-run"),
        format!(
            "#!/bin/sh\necho ran >> {}\noutput=\nwhile [ $# -gt 0 ]; do [ \"$1\" = --output ] && \
             output=$2; shift; done\nmkdir -p \"$output/mutants.out\"\nprintf '%s' \
             '{{\"outcomes\":[{{\"scenario\":\"Baseline\",\"summary\":\"Success\"}}],\
             \"end_time\":\"2026-12-23T08:00:00Z\"}}' > \"$output/mutants.out/outcomes.json\"\n\
             echo 'crates/a/src/lib.rs:1:24: replace one' > \"$output/mutants.out/caught.txt\"\n",
            noted.display()
        ),
        0o755,
    );
    let record = home.path().join("record");
    let (outcome, log) = recorded_in(&asked, &changed, Some(&record));
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains("every mutant caught; its verdict is kept in the gate's record"),
        "{log}"
    );
    // A run that came to every mutant listed says so beside its lists.
    assert!(
        checkout
            .path()
            .join(super::RESULTS)
            .join("0")
            .join(super::WHOLE)
            .exists()
    );
    let kept = std::fs::read_to_string(&record).expect("the record");
    let verdict = super::recorded::Recorded::read(kept.trim_end()).expect("a verdict");
    assert_eq!(
        (
            verdict.caught,
            verdict.timeout,
            verdict.unviable,
            verdict.tool.as_str(),
            verdict.run.as_str()
        ),
        (1, 0, 0, "27.1.0", "1-2")
    );
    assert!(!log.contains(verdict.key.as_text()), "{log}");
    // Held by the record: taken, nothing run, the key said nowhere.
    std::fs::remove_file(&noted).expect("removed");
    let (outcome, log) = recorded_in(&asked, &changed, Some(&record));
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains("the gate's record holds its verdict at the key its tree gives: 1 caught")
            && !log.contains(verdict.key.as_text()),
        "{log}"
    );
    assert!(!noted.exists());
    // The verdict of another version of cargo-mutants, and one without
    // the version and the run's id: no verdict, the unit run again.
    let tail = ", cargo-mutants 27.1.0, run 1-2";
    let held = kept.trim_end().strip_suffix(tail).expect("the tail");
    for line in [
        format!("{held}, cargo-mutants 27.0.0, run 1-2\n"),
        format!("{held}\n"),
    ] {
        std::fs::write(&record, &line).expect("written");
        let (outcome, log) = recorded_in(&asked, &changed, Some(&record));
        assert_eq!(outcome, Outcome::Passed, "{log}");
        assert!(noted.exists(), "{line}: {log}");
        std::fs::remove_file(&noted).expect("removed");
    }
    // A checkout that pins no version: nothing taken, nothing kept.
    std::fs::remove_file(asked.root.join(crate::tools::LIST)).expect("removed");
    std::fs::write(&record, &kept).expect("written");
    let (outcome, log) = recorded_in(&asked, &changed, Some(&record));
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains("the checkout's ci/tools.tsv pins no version of cargo-mutants"),
        "{log}"
    );
    assert!(noted.exists());
    assert_eq!(std::fs::read_to_string(&record).expect("the record"), kept);
    git(&asked.root, &["checkout", "--", crate::tools::LIST]);
    // A record that holds no verdict of the key and cannot be written:
    // run, every mutant caught, and failed all the same.
    std::fs::write(&record, "forged\n").expect("written");
    std::fs::set_permissions(&record, std::os::unix::fs::PermissionsExt::from_mode(0o444))
        .expect("closed");
    let (outcome, log) = recorded_in(&asked, &changed, Some(&record));
    assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}: {log}");
    assert!(log.contains("could not be read or written"), "{log}");
    assert!(noted.exists());
}

/// Verifies: REQ-CI-265. Technique: equivalence partitioning of how a
/// wait for cargo-mutants ends -- a status, a signal noted, the job
/// stopped, its time run out, no start. Oracle: the job's outcomes --
/// cancelled where it was asked to end, failed where the run came to no
/// result.
#[test]
fn a_wait_that_came_to_no_status_is_the_job_s_outcome() {
    let scope = Scope::Core.said();
    let within = WHOLE_WITHIN;
    assert_eq!(
        ended(Ok(Waited::Exited(Exit::Code(2))), within, &scope),
        Ok(Exit::Code(2))
    );
    for waited in [Waited::Interrupted(15), Waited::Stopped] {
        assert!(
            matches!(ended(Ok(waited), within, &scope), Err((Outcome::Cancelled, lines)) if lines.len() == 1)
        );
    }
    let overran = format!(
        "cargo-mutants ran past {} s and was ended: every mutant of the core",
        within.as_secs()
    );
    assert_eq!(
        ended(Ok(Waited::Overran), within, &scope),
        Err((Outcome::Failed(overran.clone()), vec![overran.clone()]))
    );
    let nowhere = [
        Path::new("/nowhere").to_owned(),
        Path::new("/nowhere").to_owned(),
    ];
    // One copy past its time leaves the run without a result; one the
    // job was asked to end ends the job.
    assert_eq!(
        super::concluded(
            vec![Ok(Waited::Exited(Exit::Code(0))), Ok(Waited::Overran)],
            within,
            &scope,
            &nowhere
        ),
        Ok(Verdict::Unfinished(overran))
    );
    assert!(matches!(
        super::concluded(vec![Ok(Waited::Stopped)], within, &scope, &nowhere),
        Err((Outcome::Cancelled, _))
    ));
    assert!(matches!(
        ended(Err(std::io::Error::other("no such program")), within, &scope),
        Err((Outcome::Failed(why), _)) if why.starts_with("cargo-mutants could not be run: no such program")
    ));
}

/// Verifies: REQ-CI-265. Technique: equivalence partitioning of the
/// verdicts as a gate reads them. Oracle: §7 and decision 0059 -- a
/// survivor fails the job, named by its file, line, column and change,
/// with what to do; a run that tested nothing fails, never passes.
#[test]
fn a_survivor_fails_the_gate_named_by_its_place_and_its_change() {
    let scope = Scope::Changed {
        base: "abc".to_owned(),
        cut: Cut::Commits,
    };
    let tally = Tally {
        caught: 4,
        missed: vec![Mutant {
            path: "crates/a/src/x.rs".to_owned(),
            line: 3,
            column: 9,
            mutation: "replace + with - in add".to_owned(),
        }],
        timeout: vec![Mutant {
            path: "crates/a/src/x.rs".to_owned(),
            line: 8,
            column: 2,
            mutation: "replace wait -> () with ()".to_owned(),
        }],
        unviable: 2,
    };
    let (outcome, lines) = judged(&Verdict::Survived(tally.clone()), &scope.said());
    assert_eq!(
        outcome,
        Outcome::Failed(
            "1 mutant(s) survived the tests: the lines of the core changed since abc".to_owned()
        )
    );
    assert!(
        lines[0].contains("crates/a/src/x.rs:3:9: replace + with - in add")
            && lines[0].contains(".cargo/mutants.toml with the proof why"),
        "{lines:?}"
    );
    // A mutant that ran into its time is caught, and named.
    assert!(
        lines[1].starts_with(
            "a mutant ran into its tests' time, and is caught: crates/a/src/x.rs:8:2: \
             replace wait -> () with ()"
        ),
        "{lines:?}"
    );
    assert_eq!(
        lines[2],
        "the lines of the core changed since abc: 4 caught, 1 by running out of time, 2 \
         unviable, 1 survived"
    );
    let caught = Tally {
        missed: Vec::new(),
        ..tally
    };
    let (outcome, lines) = judged(&Verdict::Caught(caught), &scope.said());
    assert_eq!(outcome, Outcome::Passed);
    assert!(lines[0].contains("replace wait -> () with ()"), "{lines:?}");
    // A change that holds no mutant passes, saying so.
    assert_eq!(
        judged(&Verdict::Nothing, &scope.said()),
        (
            Outcome::Passed,
            vec!["the lines of the core changed since abc: no mutant to test".to_owned()]
        )
    );
    for verdict in [
        Verdict::BaselineFailed("Failure".to_owned()),
        Verdict::Unfinished("no outcomes".to_owned()),
    ] {
        assert!(
            matches!(judged(&verdict, &scope.said()).0, Outcome::Failed(_)),
            "{verdict:?}"
        );
    }
}

/// Verifies: REQ-CI-265. Technique: state transition of a run's own
/// directory -- made, filled as a test a mutant stopped leaves it (a
/// directory closed to its owner, a link out of it), dropped. Oracle:
/// mkdir(2)'s exclusivity and mode, and the directory gone whole
/// without following the link.
#[test]
fn a_run_s_directory_is_its_own_and_goes_with_what_the_tests_left() {
    use std::os::unix::fs::PermissionsExt as _;
    let parent = tempfile::tempdir().expect("a directory");
    let outside = parent.path().join("outside");
    std::fs::write(&outside, "kept").expect("written");
    let work = Work::made(parent.path()).expect("made");
    let path = work.path().to_owned();
    assert_eq!(
        std::fs::metadata(&path)
            .expect("there")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for inner in ["home", "tmp", "out"] {
        assert!(path.join(inner).is_dir(), "{inner}");
    }
    // Short: below /var/tmp its tmp is 34 bytes, which leaves a test's
    // own directory of the longest topic (`atomos-document-scanner-`
    // and six, 30) and a socket's name of 32 bytes within the 107 an
    // address holds.
    let name = path
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    assert!(
        name.len() == 21
            && name.starts_with("atomos-mutants-")
            && name[15..].bytes().all(|byte| byte.is_ascii_alphanumeric()),
        "{name}"
    );
    assert!(
        "/var/tmp/".len() + name.len() + "/tmp/".len() + 30 + "/".len() + 32 <= 107,
        "{name}"
    );
    let closed = path.join("tmp/closed");
    std::fs::create_dir_all(closed.join("inner")).expect("made");
    std::fs::write(closed.join("inner/file"), "x").expect("written");
    std::os::unix::fs::symlink(&outside, path.join("tmp/link")).expect("linked");
    std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .expect("closed");
    drop(work);
    assert!(!path.exists());
    assert_eq!(std::fs::read_to_string(&outside).expect("kept"), "kept");
    // Nothing to remove is no failure; a second directory of the same
    // moment is a directory of its own.
    assert!(removed(&path).is_ok());
    let one = Work::made(parent.path()).expect("made");
    let two = Work::made(parent.path()).expect("made");
    assert_ne!(one.path(), two.path());
}
