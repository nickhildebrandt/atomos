// SPDX-License-Identifier: Apache-2.0

//! The mutation stage's tests: its scopes, copies, verdicts and the gate's
//! record, against cargo-mutants' options and the stage's own programs
//! standing in.

use std::ffi::OsString;
use std::path::Path;

use atomos_syscall_process::supervision::{Exit, Stop, Waited};

use super::{
    Asked, BASELINE_WITHIN, CHANGE_WITHIN, CORES_PER_COPY, DISK_PER_COPY, MEMORY_PER_COPY,
    MOST_COPIES, MOST_LANES, MUTANT_WITHIN, Part, Scope, Tally, Verdict, WHOLE_WITHIN, Work,
    arguments, available, bound, complete, copies, copy_program, core, ended, fitting, held,
    joined, judged, lanes, removed, shard, units_at_most, verdict,
};
use crate::continuous::mutants::Mutant;
use crate::model::Tier;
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
    };
    assert_eq!(Scope::of(Tier::Commit, base), Ok(change.clone()));
    assert_eq!(Scope::of(Tier::Feature, base), Ok(change.clone()));
    assert_eq!(Scope::of(Tier::Release, base), Ok(Scope::Core));
    // The tier after a landing runs no mutation, and judges the whole
    // tree as the release tier does.
    assert_eq!(Scope::of(Tier::AfterLanding, base), Ok(Scope::Core));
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
    // A block's change is bounded tighter than the whole core.
    assert_eq!(change.within(), CHANGE_WITHIN);
    assert_eq!(Scope::Core.within(), WHOLE_WITHIN);
    // A gate's mutants weigh as any unit's; the continuous job's yield.
    assert_eq!(Scope::Core.weight(), "CPUWeight=100");
    assert_eq!(
        Scope::Changed {
            base: "abc".to_owned()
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
            base: "abc".to_owned()
        }
        .said(),
        "the lines of the core changed since abc"
    );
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
    assert_eq!(held(128 * gib), 21);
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
/// `--shard` and round-robin, the timeout's multiplier, its jobserver
/// held to the copy's share of three cores -- two tokens besides the one
/// its cargo counts as its own, make's rule for a recipe (decision 0200;
/// measurement 0592) -- and the output.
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
            "--jobserver-tasks",
            "2",
            "--output",
            "/w/out",
        ]
    };
    let changed = Scope::Changed {
        base: "abc".to_owned(),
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

/// Verifies: REQ-CI-265, REQ-CI-328. Technique: equivalence partitioning
/// over the scopes -- a gate's, the continuous job's. Oracle:
/// systemd-run(1) and systemd.resource-control(5) -- a scope of the
/// person's service manager in the job's slice or the run's, its memory
/// at most 6 GiB and held back above 4 GiB, no swap -- and the copy's
/// share of the cores, three, both as cargo-mutants' jobserver
/// (cargo-mutants 27's `--jobserver-tasks`: two tokens besides the one
/// its cargo counts as its own, make's rule for a recipe, decision 0200;
/// measurement 0592) and as `CARGO_BUILD_JOBS` for a cargo that inherits
/// none; the gate's record withheld: each copy's start, word by word.
#[test]
fn a_copy_runs_in_its_scope_held_to_its_share_of_the_cores_and_its_memory() {
    let parent = tempfile::tempdir().expect("a directory");
    let work = Work::made(parent.path()).expect("made");
    let directory = parent.path().join("copies/1");
    let setting = setting(&parent.path().join("checkout"), "/usr/bin");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let unit = format!(
        "--unit=atomos-mutation-{}-1",
        work.path().file_name().expect("a name").to_string_lossy()
    );
    let changed = Scope::Changed {
        base: "abc".to_owned(),
    };
    let part = Scope::Part {
        package: "atomos-config".to_owned(),
        part: Part { index: 0, count: 2 },
    };
    for (scope, placed, weight, chosen, shard_said) in [
        (
            &changed,
            "--slice-inherit",
            "CPUWeight=100",
            &["--workspace", "--in-diff", "/w/change.diff"][..],
            "1/2",
        ),
        (
            &part,
            "--slice=atomos-mutation.slice",
            "CPUWeight=idle",
            &["--package", "atomos-config"][..],
            "2/4",
        ),
    ] {
        let asked = Asked {
            scope,
            paths: &[],
            diff: Path::new("/w/change.diff"),
            work: &work,
            within: WHOLE_WITHIN,
        };
        let program = copy_program(
            &setting,
            &asked,
            &directory,
            shard(scope, 1, 2),
            Path::new("/w/out"),
        );
        let words: Vec<&str> = [
            &[
                "systemd-run",
                "--user",
                "--scope",
                "--quiet",
                "--collect",
                placed,
                unit.as_str(),
                "--property",
                "MemoryHigh=4G",
                "--property",
                "MemoryMax=6G",
                "--property",
                "MemorySwapMax=0",
                "--property",
                "OOMPolicy=continue",
                "--property",
                weight,
                "--",
                cargo.as_str(),
                "mutants",
                "--in-place",
            ][..],
            chosen,
            &[
                "--shard",
                shard_said,
                "--sharding",
                "round-robin",
                "--no-shuffle",
                "--timeout-multiplier",
                "5",
                "--jobserver-tasks",
                "2",
                "--output",
                "/w/out",
            ][..],
        ]
        .concat();
        assert_eq!(program.said(), words.join(" "));
        assert_eq!(
            program.holds("CARGO_BUILD_JOBS"),
            Some(std::ffi::OsString::from("3"))
        );
        assert!(program.withholds("CARGO_TARGET_DIR"));
        assert!(program.withholds(super::recorded::RECORD));
    }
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
    stopping.stop.set();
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
        jobserver: Some(
            atomos_syscall_process::jobserver::Server::new_in(
                root.parent().expect("a directory above the checkout"),
                1,
            )
            .expect("a jobserver"),
        ),
        stop: std::sync::Arc::new(Stop::new()),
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
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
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
            atomos_conformance::tools::LIST,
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
        jobserver: Some(
            atomos_syscall_process::jobserver::Server::new_in(
                root.parent().expect("a directory above the checkout"),
                1,
            )
            .expect("a jobserver"),
        ),
        stop: std::sync::Arc::new(Stop::new()),
    };
    let changed = Scope::Changed { base };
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
    asked.stop.set();
    let (outcome, log) = ran(&asked, &changed);
    assert!(matches!(outcome, Outcome::Cancelled), "{outcome:?}: {log}");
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
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_unit_s_verdict_is_kept_in_the_gate_s_record_and_taken_from_it() {
    let (_checkout, programs, home, asked, changed) = one_commit_block();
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
    std::fs::remove_file(asked.root.join(atomos_conformance::tools::LIST)).expect("removed");
    std::fs::write(&record, &kept).expect("written");
    let (outcome, log) = recorded_in(&asked, &changed, Some(&record));
    assert_eq!(outcome, Outcome::Passed, "{log}");
    assert!(
        log.contains("the checkout's ci/tools.tsv pins no version of cargo-mutants"),
        "{log}"
    );
    assert!(noted.exists());
    assert_eq!(std::fs::read_to_string(&record).expect("the record"), kept);
    git(
        &asked.root,
        &["checkout", "--", atomos_conformance::tools::LIST],
    );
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
/// stopped, its time run out, more said than its cap, no start. Oracle:
/// the job's outcomes -- cancelled where it was asked to end, failed where
/// the run came to no result.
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
    let excess = "cargo-mutants said more than its cap and was ended: every mutant of the core";
    assert_eq!(
        ended(Ok(Waited::Excess), within, &scope),
        Err((Outcome::Failed(excess.to_owned()), vec![excess.to_owned()]))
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
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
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

/// Verifies: REQ-CI-265. Technique: error guessing -- a run that names no
/// cores for the job. Oracle: decision 0144 -- the mutation job runs on the
/// cores its run granted it: told none, it fails, naming what it lacks, and
/// counts no work.
#[test]
fn the_mutation_job_told_no_cores_fails_and_counts_no_work() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let uncounted = crate::task::Within::of(|name| match name {
        "ATOMOS_CI_TIER" => Some("feature".into()),
        "ATOMOS_CI_STRICT" => Some("0".into()),
        "ATOMOS_CI_RUN" => Some("/run/1-2".into()),
        "ATOMOS_CI_HISTORY" => Some("/history".into()),
        "ATOMOS_CI_DRIVER" => Some("/driver".into()),
        _ => None,
    })
    .expect("within a run");
    assert_eq!(uncounted.cores, None);
    let log = std::fs::File::create(directory.path().join("mutation")).expect("made");
    assert_eq!(
        crate::task::ran(
            &crate::plan::Work::Mutation,
            directory.path(),
            log,
            &uncounted
        ),
        (
            Outcome::Failed(
                "the mutation job runs on the cores its run granted it, which \
                 ATOMOS_CI_JOB_CORES names"
                    .to_owned()
            ),
            None
        )
    );
}
