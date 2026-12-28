// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask fold`, `cargo xtask bless` and `cargo xtask generate` end
//! to end (decision 0252, roadmap M0.172):
//! each fold a real cherry-pick in a repository of the test's own, which
//! stops on the conflict the test laid or applies without one, and the
//! program run on what Git left -- the base, ours and theirs in the
//! index's stages, the stack with the pick in its index. Cargo is a script
//! of the test's, named by `CARGO` as cargo names itself to what it runs:
//! it says what it was asked, and does what the test asks of it.

mod common;

use std::path::PathBuf;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::Said;

/// The tasks' program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// Cargo, as the tests' repositories have it: each call written down; the
/// compile failing where the test asks, with an error or without saying
/// one; a graph of no package where its metadata is asked; a test writing a golden file where it is asked to bless, and
/// writing one it holds back as committed.
const CARGO: &str = r#"#!/bin/bash
echo "$*" >> "$FIXTURE_CARGO_LOG"
case "$1" in
    check)
        [ -z "$FIXTURE_SILENT" ] || { echo "it stopped" >&2; exit 101; }
        [ -z "$FIXTURE_BROKEN" ] || { echo "error[E0425]: cannot find value \`x\` in this scope" >&2; exit 101; } ;;
    metadata)
        [ -z "$FIXTURE_STALE" ] || { echo "error: the lock file needs to be updated but --locked was passed" >&2; exit 101; }
        echo '{"packages":[],"workspace_members":[],"resolve":{"nodes":[]}}' ;;
    test)
        if [ "$ATOMOS_BLESS" = 1 ]; then
            echo "blessed" > tests/golden/answer.txt
            rm -f tests/golden/stale.txt
            [ ! -f tests/golden/restored.txt ] || echo "committed" > tests/golden/restored.txt
        fi
        [ -z "$FIXTURE_FAILING" ] || { echo "test answer ... FAILED"; exit 101; } ;;
esac
exit 0
"#;

/// The records the repository's rules read (§8), each at its least: a
/// fold of a repository without them breaks the records' rule.
const RECORDS: [(&str, &str); 5] = [
    ("CONTRIBUTING.md", "# Contributing\n"),
    ("docs/QUESTIONS.md", "| Q-1 | a question |\n"),
    ("docs/planning/roadmap.md", "# Roadmap\n"),
    (
        "docs/decisions/README.md",
        "# Decisions\n\n## Shape\n\n**Status:** proposed | accepted | amended | superseded in \
         part | superseded | absorbed | withdrawn\n\n## Index\n",
    ),
    ("docs/measurements/README.md", "# Measurements\n"),
];

/// A repository of a test's own, and cargo's script beside it.
struct Repository {
    directory: tempfile::TempDir,
}

impl Repository {
    /// A repository whose first commit holds `files`.
    fn new(files: &[(&str, &str)]) -> Self {
        let directory = tempfile::Builder::new()
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let fixture = Self { directory };
        std::fs::create_dir_all(fixture.root()).expect("made");
        atomos_testkit::executable::write(fixture.cargo(), CARGO, 0o755);
        fixture.git(&["init", "-q", "-b", "main"]);
        fixture.commit(files, "the base");
        fixture
    }

    fn root(&self) -> PathBuf {
        self.directory.path().join("repository")
    }

    fn cargo(&self) -> PathBuf {
        self.directory.path().join("cargo")
    }

    fn cargo_log(&self) -> PathBuf {
        self.directory.path().join("cargo.log")
    }

    /// `files` written and committed as `message`: the commit's name.
    fn commit(&self, files: &[(&str, &str)], message: &str) -> String {
        for (path, text) in files {
            self.write(path, text);
        }
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "--allow-empty", "-m", message]);
        self.git(&["rev-parse", "HEAD"]).trim().to_owned()
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.root().join(path);
        std::fs::create_dir_all(path.parent().expect("a file in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }

    fn read(&self, path: &str) -> String {
        std::fs::read_to_string(self.root().join(path)).expect("read")
    }

    /// Git asked in the repository, as no machine's own configuration
    /// would change it; what it said.
    fn git(&self, arguments: &[&str]) -> String {
        let said = self.git_said(arguments);
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.stdout).into_owned()
    }

    fn git_said(&self, arguments: &[&str]) -> std::process::Output {
        Run::new("git")
            .args([
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=fixture@atomos.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(arguments)
            .current_dir(self.root())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", self.directory.path())
            .output()
            .expect("git ran")
    }

    /// `theirs` -- a commit made on the base -- picked onto `ours`, made on
    /// the base as well: whether Git applied it without a conflict.
    fn pick(&self, ours: &[(&str, &str)], theirs: &[(&str, &str)]) -> (String, bool) {
        let base = self.git(&["rev-parse", "HEAD"]).trim().to_owned();
        self.git(&["checkout", "-q", "-b", "theirs"]);
        let picked = self.commit(theirs, "theirs");
        self.git(&["checkout", "-q", &base]);
        self.git(&["checkout", "-q", "-B", "main"]);
        self.commit(ours, "ours");
        let applied = self.git_said(&["cherry-pick", &picked]).status.success();
        (picked, applied)
    }

    /// The program run in the repository.
    fn xtask(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Said {
        let mut run = Run::new(PROGRAM)
            .args(arguments)
            .current_dir(self.root())
            .env("CARGO", self.cargo())
            .env("FIXTURE_CARGO_LOG", self.cargo_log())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", self.directory.path())
            .timeout(Timeout::Start);
        for (name, value) in environment {
            run = run.env(name, value);
        }
        Said::from(run.output().expect("the program ran"))
    }

    /// The paths Git calls in conflict.
    fn unmerged(&self) -> String {
        self.git(&["diff", "--name-only", "--diff-filter=U"])
    }
}

const HEAD: &str = "| Id | Text |\n| --- | --- |\n";

fn table(rows: &[(&str, &str)]) -> String {
    let mut text = HEAD.to_owned();
    for (key, value) in rows {
        text.push_str(&["| ", key, " | ", value, " |\n"].concat());
    }
    text
}

/// The table `README.md` holds after `fold rows` resolved the pick of
/// `theirs` onto `ours`, both made on `base`, and what the program said.
fn rows_folded(base: &str, ours: &str, theirs: &str) -> (Repository, Said) {
    let fixture = Repository::new(&[("README.md", base)]);
    let (_, applied) = fixture.pick(&[("README.md", ours)], &[("README.md", theirs)]);
    assert!(!applied, "the case must stop on a conflict");
    let said = fixture.xtask(&["fold", "rows", "README.md"], &[]);
    (fixture, said)
}

#[test]
fn rows_added_on_both_sides_are_both_kept() {
    let (fixture, said) = rows_folded(
        &table(&[("1", "a")]),
        &table(&[("1", "a"), ("2", "b")]),
        &table(&[("1", "a"), ("3", "c")]),
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        fixture.read("README.md"),
        table(&[("1", "a"), ("2", "b"), ("3", "c")])
    );
    assert_eq!(fixture.unmerged(), "", "merged and staged");
}

#[test]
fn a_row_deleted_on_one_side_unchanged_on_the_other_is_deleted() {
    // The gatespeed rows of 2026-12-21: a removed block's rows came back.
    let (fixture, said) = rows_folded(
        &table(&[("1", "a"), ("2", "b")]),
        &table(&[("1", "a"), ("4", "d")]),
        &table(&[("1", "a"), ("2", "b"), ("3", "c")]),
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        fixture.read("README.md"),
        table(&[("1", "a"), ("3", "c"), ("4", "d")])
    );
}

#[test]
fn a_row_deleted_on_their_side_unchanged_on_ours_is_deleted() {
    let (fixture, said) = rows_folded(
        &table(&[("1", "a"), ("2", "b")]),
        &table(&[("1", "a"), ("2", "b"), ("4", "d")]),
        &table(&[("1", "a"), ("3", "c")]),
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        fixture.read("README.md"),
        table(&[("1", "a"), ("3", "c"), ("4", "d")])
    );
}

#[test]
fn a_row_deleted_on_one_side_and_changed_on_the_other_is_unresolved() {
    let (fixture, said) = rows_folded(
        &table(&[("1", "a"), ("2", "b")]),
        &table(&[("1", "a"), ("4", "d")]),
        &table(&[("1", "a"), ("2", "B changed"), ("3", "c")]),
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("the row 2: ours deleted it, and theirs changed it"),
        "{said:?}"
    );
    let written = fixture.read("README.md");
    assert!(
        written.contains("=======\n| 2 | B changed |\n>>>>>>> theirs\n"),
        "{written}"
    );
    assert_eq!(fixture.unmerged(), "README.md\n", "left unstaged");
}

/// The row of `docs/unassertable-schema-fields.md` whose first cell both
/// sides changed, as train T's fold of 2026-12-26 read it -- the base
/// `901ef8a542`, ours R's `08954e0789` (the observation's fields inserted),
/// theirs siteobjectives1's `272889fddd` (the continuity objectives'
/// appended) -- between the rows before and after it: each line its side's
/// name, a tab, and the row.
const WORKLOADS: &str = include_str!("fixtures/fold/workloads.rows");

/// The row of `side` in [`WORKLOADS`].
fn workloads(side: &str) -> &'static str {
    WORKLOADS
        .lines()
        .find_map(|line| line.strip_prefix(side)?.strip_prefix('\t'))
        .expect("the fixture holds the side")
}

/// Verifies: REQ-CI-509. Technique: scenario. Oracle: the fold's reader
/// who merged the row by hand: one row changed twice, never two.
#[test]
fn a_row_whose_first_cell_both_sides_changed_is_a_conflict_with_its_three_versions() {
    let path = "docs/unassertable-schema-fields.md";
    let file = |row: &str| {
        [
            "| Field | Reason it cannot be asserted |\n| --- | --- |\n",
            workloads("before"),
            "\n",
            row,
            "\n",
            workloads("after"),
            "\n",
        ]
        .concat()
    };
    let fixture = Repository::new(&[(path, &file(workloads("base")))]);
    let (_, applied) = fixture.pick(
        &[(path, &file(workloads("ours")))],
        &[(path, &file(workloads("theirs")))],
    );
    assert!(!applied, "the case must stop on a conflict");
    let said = fixture.xtask(&["fold", "rows", path], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let base_key = workloads("base")
        .split(" | ")
        .next()
        .and_then(|cell| cell.strip_prefix("| "))
        .expect("the base's first cell");
    assert!(
        said.all().contains(&format!(
            "the row {base_key}: neither side kept it, and each put a row of its own at its place"
        )),
        "{said:?}"
    );
    assert_eq!(
        fixture.read(path),
        [
            "| Field | Reason it cannot be asserted |\n| --- | --- |\n",
            workloads("before"),
            "\n<<<<<<< ours\n",
            workloads("ours"),
            "\n||||||| base\n",
            workloads("base"),
            "\n=======\n",
            workloads("theirs"),
            "\n>>>>>>> theirs\n",
            workloads("after"),
            "\n",
        ]
        .concat()
    );
    assert_eq!(fixture.unmerged(), format!("{path}\n"), "left unstaged");
}

/// Verifies: REQ-CI-509. Technique: scenario. Oracle: the specification:
/// a row deleted beside a row added is no row changed twice.
#[test]
fn a_row_deleted_beside_a_row_added_is_merged_as_a_deletion_and_an_addition() {
    let base = table(&[("1", "a"), ("2", "b"), ("3", "c")]);
    let want = table(&[("1", "a"), ("9", "z"), ("3", "c")]);
    // Ours deleted the row, theirs put a new row at its place.
    let (fixture, said) = rows_folded(&base, &table(&[("1", "a"), ("3", "c")]), &want);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(fixture.read("README.md"), want);
    assert_eq!(fixture.unmerged(), "", "merged and staged");
    // Ours deleted the row, theirs kept it and added a row after it.
    let (fixture, said) = rows_folded(
        &base,
        &table(&[("1", "a"), ("3", "c")]),
        &table(&[("1", "a"), ("2", "b"), ("9", "z"), ("3", "c")]),
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(fixture.read("README.md"), want);
}

/// A list's row both blocks appended a sentence to, sharing words: the
/// kind of row a merge by words mixed (escape ESC-10).
const DIRECTIONS: [&str; 3] = [
    "atomos-cli\tlinks: atomos-a\tThe tool. And a coverage run's answers, read by the one reader.\n",
    "atomos-cli\tlinks: atomos-a atomos-c\tThe tool. And a coverage run's answers, read by the one reader. \
     And the journal's shipper, read by the one reader of it.\n",
    "atomos-cli\tlinks: atomos-a atomos-m\tThe tool. And a coverage run's answers, read by the one reader. \
     And a moment of the backup's, which a restore order names its moments by: a leaf.\n",
];

/// Verifies: REQ-CI-6098. Technique: scenario. Oracle: the specification:
/// the base, then ours' sentences, then theirs', each whole. Escape: ESC-10.
#[test]
fn sentences_both_blocks_appended_to_a_cell_are_kept_whole_ours_first() {
    let fixture = Repository::new(&[("ci/directions.tsv", DIRECTIONS[0])]);
    let (_, applied) = fixture.pick(
        &[("ci/directions.tsv", DIRECTIONS[1])],
        &[("ci/directions.tsv", DIRECTIONS[2])],
    );
    assert!(!applied, "the case must stop on a conflict");
    let said = fixture.xtask(&["fold", "rows", "ci/directions.tsv"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        fixture.read("ci/directions.tsv"),
        "atomos-cli\tlinks: atomos-a atomos-c atomos-m\tThe tool. And a coverage run's answers, \
         read by the one reader. And the journal's shipper, read by the one reader of it. And a \
         moment of the backup's, which a restore order names its moments by: a leaf.\n"
    );
    assert_eq!(fixture.unmerged(), "", "merged and staged");
}

#[test]
fn a_path_whose_two_sides_cannot_be_read_is_refused() {
    let fixture = Repository::new(&[("README.md", &table(&[("1", "a")])), ("other.md", "x\n")]);
    let said = fixture.xtask(&["fold", "rows", "README.md"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("README.md: both sides cannot be read from the index (no stage)"),
        "{said:?}"
    );
    // Deleted on one side, changed on the other: ours has no version.
    let base = fixture.git(&["rev-parse", "HEAD"]).trim().to_owned();
    fixture.git(&["checkout", "-q", "-b", "theirs"]);
    let changed = fixture.commit(&[("other.md", "z\n")], "theirs changed it");
    fixture.git(&["checkout", "-q", "main"]);
    assert_eq!(fixture.git(&["rev-parse", "HEAD"]).trim(), base);
    fixture.git(&["rm", "-q", "other.md"]);
    fixture.commit(&[], "ours deleted it");
    assert!(
        !fixture
            .git_said(&["cherry-pick", &changed])
            .status
            .success()
    );
    let said = fixture.xtask(&["fold", "rows", "other.md"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("other.md: both sides cannot be read from the index (base, theirs)"),
        "{said:?}"
    );
    let said = fixture.xtask(&["fold", "rows"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
}

/// A lock of `packages`, each a name, a version and what it depends on.
fn lock(packages: &[(&str, &str, &[&str])]) -> String {
    let blocks: Vec<String> = packages
        .iter()
        .map(|(name, version, dependencies)| {
            let mut block = format!(
                "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{name}{version}\"\n"
            );
            if !dependencies.is_empty() {
                block.push_str("dependencies = [\n");
                for dependency in *dependencies {
                    block.push_str(&[" \"", dependency, "\",\n"].concat());
                }
                block.push_str("]\n");
            }
            block
        })
        .collect();
    format!(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n{}",
        blocks.join("\n")
    )
}

#[test]
fn a_lock_is_merged_package_by_package_and_keeps_every_version_of_a_name() {
    let fixture = Repository::new(&[(
        "Cargo.lock",
        &lock(&[
            ("a", "1.0.0", &["io"]),
            ("io", "1.0.11", &[]),
            ("old", "0.1.0", &[]),
        ]),
    )]);
    let (_, applied) = fixture.pick(
        &[(
            "Cargo.lock",
            &lock(&[
                ("a", "1.0.0", &["io 1.0.11"]),
                ("b", "1.0.0", &["io 2.0.3"]),
                ("io", "1.0.11", &[]),
                ("io", "2.0.3", &[]),
                ("old", "0.1.0", &[]),
            ]),
        )],
        &[(
            "Cargo.lock",
            &lock(&[
                ("a", "1.0.0", &["io"]),
                ("c", "1.0.0", &["io"]),
                ("io", "1.0.11", &[]),
            ]),
        )],
    );
    assert!(!applied);
    let said = fixture.xtask(&["fold", "locks", "Cargo.lock"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        fixture.read("Cargo.lock"),
        lock(&[
            ("a", "1.0.0", &["io 1.0.11"]),
            ("b", "1.0.0", &["io 2.0.3"]),
            ("c", "1.0.0", &["io 1.0.11"]),
            ("io", "1.0.11", &[]),
            ("io", "2.0.3", &[]),
        ])
    );
    assert_eq!(fixture.unmerged(), "");
    let log = std::fs::read_to_string(fixture.cargo_log()).expect("cargo was asked");
    assert!(
        log.contains("metadata --locked --format-version 1 --manifest-path Cargo.toml"),
        "{log}"
    );
}

#[test]
fn a_merged_lock_cargo_refuses_fails_the_fold_and_is_not_staged() {
    let fixture = Repository::new(&[(
        "fuzz/Cargo.lock",
        &lock(&[("fuzz", "0.1.0", &["x"]), ("x", "1", &[])]),
    )]);
    let (_, applied) = fixture.pick(
        &[(
            "fuzz/Cargo.lock",
            &lock(&[
                ("fuzz", "0.1.0", &["a", "x"]),
                ("a", "1", &[]),
                ("x", "1", &[]),
            ]),
        )],
        &[(
            "fuzz/Cargo.lock",
            &lock(&[
                ("fuzz", "0.1.0", &["b", "x"]),
                ("b", "1", &[]),
                ("x", "1", &[]),
            ]),
        )],
    );
    assert!(!applied);
    let said = fixture.xtask(
        &["fold", "locks", "fuzz/Cargo.lock"],
        &[("FIXTURE_STALE", "1")],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "cargo metadata --locked refuses the merged fuzz/Cargo.lock, written and not staged"
        ),
        "{said:?}"
    );
    assert!(
        said.all().contains("the lock file needs to be updated"),
        "{said:?}"
    );
    assert_eq!(
        fixture.read("fuzz/Cargo.lock"),
        lock(&[
            ("a", "1", &[]),
            ("b", "1", &[]),
            ("fuzz", "0.1.0", &["a", "b", "x"]),
            ("x", "1", &[]),
        ])
    );
    assert_eq!(fixture.unmerged(), "fuzz/Cargo.lock\n");
    let log = std::fs::read_to_string(fixture.cargo_log()).expect("cargo was asked");
    assert!(log.contains("--manifest-path fuzz/Cargo.toml"), "{log}");
}

/// QA's fold of 2026-12-22: ours moved `zeroize` from the base's 1.9.0 to
/// 1.9.2, and theirs, at 1.9.0 still, added a package beside it. The
/// moved version stands in the merge, the base's is gone.
#[test]
fn a_version_one_side_moved_stands_where_the_other_left_the_base_s() {
    let fixture = Repository::new(&[(
        "Cargo.lock",
        &lock(&[("a", "1.0.0", &["zeroize"]), ("zeroize", "1.9.0", &[])]),
    )]);
    let (_, applied) = fixture.pick(
        &[(
            "Cargo.lock",
            &lock(&[("a", "1.0.0", &["zeroize"]), ("zeroize", "1.9.2", &[])]),
        )],
        &[(
            "Cargo.lock",
            &lock(&[
                ("a", "1.0.0", &["zeroize"]),
                ("zeroize", "1.9.0", &[]),
                ("zz", "1.0.0", &[]),
            ]),
        )],
    );
    assert!(!applied);
    assert_eq!(fixture.unmerged(), "Cargo.lock\n");
    let said = fixture.xtask(&["fold", "locks", "Cargo.lock"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let merged = lock(&[
        ("a", "1.0.0", &["zeroize"]),
        ("zeroize", "1.9.2", &[]),
        ("zz", "1.0.0", &[]),
    ]);
    assert_eq!(fixture.read("Cargo.lock"), merged);
    assert_eq!(fixture.git(&["show", ":0:Cargo.lock"]), merged, "staged");
}

/// A lock Git merged clean holds no stages to read: the fold refuses it
/// and leaves Git's merge as it stands, never a lock of no packages
/// (QA's fold of 2026-12-22 wrote one where its script read no stages).
#[test]
fn a_lock_git_merged_clean_is_refused_and_left_as_git_merged_it() {
    let fixture = Repository::new(&[
        ("README.md", "base\n"),
        (
            "Cargo.lock",
            &lock(&[
                ("a", "1.0.0", &[]),
                ("m", "1.0.0", &[]),
                ("n", "1.0.0", &[]),
                ("z", "1.0.0", &[]),
            ]),
        ),
    ]);
    let (_, applied) = fixture.pick(
        &[
            ("README.md", "ours\n"),
            (
                "Cargo.lock",
                &lock(&[
                    ("a", "1.0.0", &["m"]),
                    ("m", "1.0.0", &[]),
                    ("n", "1.0.0", &[]),
                    ("z", "1.0.0", &[]),
                ]),
            ),
        ],
        &[
            ("README.md", "theirs\n"),
            (
                "Cargo.lock",
                &lock(&[
                    ("a", "1.0.0", &[]),
                    ("m", "1.0.0", &[]),
                    ("n", "1.0.0", &[]),
                    ("z", "1.0.0", &["n"]),
                ]),
            ),
        ],
    );
    assert!(!applied);
    assert_eq!(
        fixture.unmerged(),
        "README.md\n",
        "Git merged the lock clean"
    );
    let merged = lock(&[
        ("a", "1.0.0", &["m"]),
        ("m", "1.0.0", &[]),
        ("n", "1.0.0", &[]),
        ("z", "1.0.0", &["n"]),
    ]);
    assert_eq!(fixture.read("Cargo.lock"), merged);
    let said = fixture.xtask(&["fold", "locks", "Cargo.lock"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("Cargo.lock: both sides cannot be read from the index (no stage)"),
        "{said:?}"
    );
    assert_eq!(fixture.read("Cargo.lock"), merged, "left as Git merged it");
    assert_eq!(
        fixture.git(&["show", ":0:Cargo.lock"]),
        merged,
        "the index holds Git's merge"
    );
    assert!(
        !fixture.cargo_log().exists(),
        "cargo is not asked about a lock that was not merged"
    );
}

#[test]
fn a_lock_that_does_not_merge_is_left_as_it_was() {
    let fixture = Repository::new(&[(
        "Cargo.lock",
        &lock(&[("a", "1.0.0", &[]), ("old", "0.1.0", &[])]),
    )]);
    let (_, applied) = fixture.pick(
        &[(
            "Cargo.lock",
            &lock(&[("a", "1.0.0", &[]), ("x", "1.0.0", &[])]),
        )],
        &[(
            "Cargo.lock",
            &lock(&[("a", "1.0.0", &[]), ("old", "0.1.0", &["a"])]),
        )],
    );
    assert!(!applied);
    let before = fixture.read("Cargo.lock");
    let said = fixture.xtask(&["fold", "locks", "Cargo.lock"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("old 0.1.0: ours took it out of the lock, and theirs changed it"),
        "{said:?}"
    );
    assert_eq!(fixture.read("Cargo.lock"), before);
    assert_eq!(fixture.unmerged(), "Cargo.lock\n");
}

#[test]
fn counts_both_sides_raised_are_raised_by_both_and_said() {
    let fixture = Repository::new(&[("docs/counts.md", "The 120 crates.\n\nExpectations 7\n")]);
    let (_, applied) = fixture.pick(
        &[("docs/counts.md", "The 121 crates.\n\nExpectations 7\n")],
        &[("docs/counts.md", "The 122 crates.\n\nExpectations 8\n")],
    );
    assert!(!applied);
    let said = fixture.xtask(&["fold", "numbers", "docs/counts.md"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(
        fixture.read("docs/counts.md"),
        "The 123 crates.\n\nExpectations 8\n"
    );
    assert!(
        said.all()
            .contains("docs/counts.md: counted: The 123 crates."),
        "{said:?}"
    );
}

/// A pick Git applies without a word, which loses the deletion: the stack
/// moved the line, the block deleted it where it was.
fn silently_kept() -> (Repository, String) {
    let fixture = Repository::new(&[
        (
            "crates/a/Cargo.toml",
            "[dependencies]\natomos-wake = { workspace = true }\nbeta = 1\ngamma = 1\ndelta = 1\nzeta = 1\n",
        ),
        // A file neither side touched, holding the line as well: counted
        // on every side, and no deletion of the block's.
        (
            "crates/b/Cargo.toml",
            "[dependencies]\natomos-wake = { workspace = true }\n",
        ),
    ]);
    let (picked, applied) = fixture.pick(
        &[(
            "crates/a/Cargo.toml",
            "[dependencies]\nbeta = 1\ngamma = 1\ndelta = 1\natomos-wake = { workspace = true }\nzeta = 1\n",
        )],
        &[
            (
                "crates/a/Cargo.toml",
                "[dependencies]\nbeta = 1\ngamma = 1\ndelta = 1\nzeta = 1\n",
            ),
            ("crates/a/src/lib.rs", "//! What the block brought besides.\n"),
        ],
    );
    assert!(applied, "Git applies it, which is the defect");
    assert!(
        fixture.read("crates/a/Cargo.toml").contains("atomos-wake"),
        "and keeps the line"
    );
    (fixture, picked)
}

#[test]
fn a_deletion_git_applied_nowhere_is_found_after_the_pick() {
    let (fixture, picked) = silently_kept();
    let said = fixture.xtask(&["fold", "check", "--onto", "HEAD~1", &picked], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "\"atomos-wake = { workspace = true }\": a merge of both sides holds it 1 time(s), \
             the result 2: crates/a/Cargo.toml:5"
        ),
        "{said:?}"
    );
    // The rest held: the whole workspace compiled, as cargo was asked.
    let asked = std::fs::read_to_string(fixture.cargo_log()).expect("cargo was asked");
    assert!(
        asked.contains("check --workspace --all-targets --all-features --locked"),
        "{asked}"
    );
}

#[test]
fn a_line_the_block_moved_to_another_file_and_git_kept_as_well_is_found() {
    // The block moved the dependency from x to y; the stack re-sorted x.
    let fixture = Repository::new(&[
        (
            "crates/x/Cargo.toml",
            "[dependencies]\natomos-wake = { workspace = true }\nbeta = 1\ngamma = 1\ndelta = 1\nzeta = 1\n",
        ),
        ("crates/y/Cargo.toml", "[dependencies]\nomega = 1\n"),
    ]);
    let (picked, applied) = fixture.pick(
        &[(
            "crates/x/Cargo.toml",
            "[dependencies]\nbeta = 1\ngamma = 1\ndelta = 1\natomos-wake = { workspace = true }\nzeta = 1\n",
        )],
        &[
            (
                "crates/x/Cargo.toml",
                "[dependencies]\nbeta = 1\ngamma = 1\ndelta = 1\nzeta = 1\n",
            ),
            (
                "crates/y/Cargo.toml",
                "[dependencies]\natomos-wake = { workspace = true }\nomega = 1\n",
            ),
        ],
    );
    assert!(applied, "Git applies it");
    assert!(
        fixture.read("crates/x/Cargo.toml").contains("atomos-wake")
            && fixture.read("crates/y/Cargo.toml").contains("atomos-wake"),
        "and keeps the line in x as it adds it in y"
    );
    let said = fixture.xtask(&["fold", "check", "--onto", "HEAD~1", &picked], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "\"atomos-wake = { workspace = true }\": a merge of both sides holds it 1 time(s), \
             the result 2: crates/x/Cargo.toml:5, crates/y/Cargo.toml:2"
        ),
        "{said:?}"
    );
}

#[test]
fn a_pick_that_applied_both_sides_passes_and_what_breaks_is_named() {
    let fixture = Repository::new(&[
        ("README.md", &table(&[("1", "a")])),
        ("fuzz/Cargo.toml", "[package]\n"),
        // What the repository's rules ask of every tree besides: the
        // registry of generated files and the documentation's two entries.
        (
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\twhy\n",
        ),
        ("docs/README.md", "# The brain\n"),
        ("manual/src/SUMMARY.md", "# Summary\n"),
    ]);
    fixture.commit(&RECORDS, "the records");
    let (picked, applied) = fixture.pick(
        &[("README.md", &table(&[("0", "z"), ("1", "a")]))],
        &[("README.md", &table(&[("1", "a"), ("2", "b")]))],
    );
    assert!(applied);
    let said = fixture.xtask(&["fold", "check", &picked, "--onto", "HEAD~1"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains("the fuzz targets' lock is current"),
        "{said:?}"
    );
    let said = fixture.xtask(
        &["fold", "check", "--onto", "HEAD~1", &picked],
        &[("FIXTURE_BROKEN", "1"), ("FIXTURE_STALE", "1")],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains("cannot find value `x` in this scope")
            && said
                .all()
                .contains("needs to be updated but --locked was passed"),
        "{said:?}"
    );
    // A failure that names no error is said by its last lines; a cargo
    // that cannot be started, by why.
    let said = fixture.xtask(
        &["fold", "check", "--onto", "HEAD~1", &picked],
        &[("FIXTURE_SILENT", "1")],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains("ended with status 101") && said.all().contains("it stopped"),
        "{said:?}"
    );
    let nowhere = fixture.root().join("no-cargo-here");
    let said = fixture.xtask(
        &["fold", "check", "--onto", "HEAD~1", &picked],
        &[("CARGO", nowhere.to_str().expect("a path in UTF-8"))],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("no-cargo-here"), "{said:?}");
}

/// `[toolchain]` pinned to `release`.
fn pin(release: &str) -> String {
    format!("[toolchain]\nchannel = \"{release}\"\n")
}

/// A stack pinned to Rust 1.100.1, the newest release its machine's
/// toolchain snapshot -- current, in the repository's own `RUSTUP_HOME` --
/// knows, with `theirs` picked onto it: the landing's check, and what it
/// said.
fn landing(theirs: &[(&str, &str)]) -> Said {
    let fixture = Repository::new(&[("rust-toolchain.toml", &pin("1.100.1"))]);
    fixture.commit(&RECORDS, "the records");
    let rustup = fixture.directory.path().join("rustup");
    let snapshot = rustup.join("atomos-toolchain-snapshot");
    std::fs::create_dir_all(&snapshot).expect("made");
    let stamp = Run::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date ran");
    std::fs::write(snapshot.join("atomos-refreshed"), &stamp.stdout).expect("stamped");
    std::fs::write(
        snapshot.join("stable"),
        "1.100.0 2026-11-12\n1.100.1 2026-11-27\n",
    )
    .expect("written");
    let (picked, applied) = fixture.pick(&[("README.md", "the stack\n")], theirs);
    assert!(applied);
    fixture.xtask(
        &["fold", "check", "--onto", "HEAD~1", &picked],
        &[("RUSTUP_HOME", rustup.to_str().expect("a UTF-8 path"))],
    )
}

/// Verifies: REQ-CI-590. Technique: scenario -- a block that lowers the
/// pin, and one that keeps it, picked onto a stack pinned to the newest
/// release. Oracle: the coordinator's ruling of 2026-12-24 11:50 (decision
/// 3): the landing never lowers the toolchain's pin nor lands a stale one,
/// judged against the machine's toolchain snapshot.
#[test]
fn a_landing_holds_the_toolchain_s_pin() {
    let said = landing(&[("rust-toolchain.toml", &pin("1.100.0"))]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "toolchain currency: the pin, 1.100.0, is lower than the stack's, 1.100.1: a landing \
             never lowers the toolchain"
        ) && said
            .all()
            .contains("pinned to 1.100.0 but Rust 1.100.1 came out on 2026-11-27"),
        "{said:?}"
    );
    // A file no rule of the repository's reads: a page of docs/ would be
    // one no link leads to (C-DOCS-1).
    let said = landing(&[("a.txt", "a block that keeps the pin\n")]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all()
            .contains("the toolchain's pin is no lower than the stack's, and current"),
        "{said:?}"
    );
}

#[test]
fn a_path_is_a_file_s_name_and_a_file_both_sides_added_has_no_base() {
    let fixture = Repository::new(&[("docs/table.md", &table(&[("1", "a")]))]);
    let (_, applied) = fixture.pick(
        &[
            ("docs/table.md", &table(&[("1", "ours")])),
            ("docs/new.md", "| 1 | a |\n"),
        ],
        &[
            ("docs/table.md", &table(&[("1", "theirs")])),
            ("docs/new.md", "| 2 | b |\n"),
        ],
    );
    assert!(!applied);
    // Neither a directory nor a pattern names the files in it.
    for named in ["docs", "docs/*.md"] {
        let said = fixture.xtask(&["fold", "rows", named], &[]);
        assert_eq!(said.code, Some(1), "{said:?}");
        assert!(said.all().contains("no stage"), "{named}: {said:?}");
    }
    assert_eq!(fixture.unmerged(), "docs/new.md\ndocs/table.md\n");
    let said = fixture.xtask(&["fold", "rows", "docs/new.md"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(fixture.read("docs/new.md"), "| 1 | a |\n| 2 | b |\n");
    assert_eq!(fixture.unmerged(), "docs/table.md\n");
}

#[test]
fn outside_a_repository_neither_task_starts() {
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let inside = directory.path().join("inside");
    std::fs::create_dir_all(&inside).expect("made");
    for arguments in [
        &["fold", "rows", "a.md"][..],
        &["bless", "atomos-alpha", "lib"],
        &["generate"],
    ] {
        let said = Said::from(
            Run::new(PROGRAM)
                .args(arguments)
                .current_dir(&inside)
                // Git looks no further up than the test's own directory:
                // the workspace it lies in is a repository.
                .env("GIT_CEILING_DIRECTORIES", directory.path())
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("HOME", directory.path())
                .timeout(Timeout::Start)
                .output()
                .expect("ran"),
        );
        assert_eq!(said.code, Some(1), "{arguments:?}: {said:?}");
        assert!(
            said.all().contains("git rev-parse --show-toplevel failed"),
            "{said:?}"
        );
    }
}

#[test]
fn a_line_both_sides_added_and_a_conflict_s_marker_are_found() {
    let helper = "check_shared_helper() {\n    true\n}\n";
    let fixture = Repository::new(&[("ci/checks.sh", "check_a() { :; }\n\ncheck_b() { :; }\n")]);
    let (picked, applied) = fixture.pick(
        &[(
            "ci/checks.sh",
            &format!("{helper}check_a() {{ :; }}\n\ncheck_b() {{ :; }}\n"),
        )],
        &[(
            "ci/checks.sh",
            &format!("check_a() {{ :; }}\n\ncheck_b() {{ :; }}\n{helper}"),
        )],
    );
    assert!(applied);
    fixture.write("notes.md", "<<<<<<< ours\n");
    fixture.git(&["add", "notes.md"]);
    let said = fixture.xtask(&["fold", "check", "--onto", "HEAD~1", &picked], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "ci/checks.sh: lines 1, 7: \"check_shared_helper() {\", added once by each side"
        ),
        "{said:?}"
    );
    assert!(
        said.all()
            .contains("notes.md:1:1: \"<<<<<<< ours\" is a conflict's marker"),
        "{said:?}"
    );
}

#[test]
fn a_check_refuses_a_work_tree_that_is_not_the_index_and_a_commit_that_is_no_pick() {
    let (fixture, picked) = silently_kept();
    fixture.write("scratch.txt", "x\n");
    let said = fixture.xtask(&["fold", "check", "--onto", "HEAD~1", &picked], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("the work tree is not the index: ?? scratch.txt"),
        "{said:?}"
    );
    std::fs::remove_file(fixture.root().join("scratch.txt")).expect("removed");
    let root = fixture
        .git(&["rev-list", "--max-parents=0", "HEAD"])
        .trim()
        .to_owned();
    let said = fixture.xtask(&["fold", "check", "--onto", "HEAD~1", &root], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("has 0 parent(s)"), "{said:?}");
    let said = fixture.xtask(&["fold", "check", "--onto", "nothing", &picked], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("git rev-parse --verify"), "{said:?}");
}

#[test]
fn a_bless_lists_what_the_test_wrote_and_a_list_is_verified_where_it_arrived() {
    let fixture = Repository::new(&[
        ("tests/golden/answer.txt", "old\n"),
        ("tests/golden/stale.txt", "stale\n"),
        ("mine.txt", "mine\n"),
    ]);
    // A change of the person's own, made before the run, is not the run's.
    fixture.write("mine.txt", "changed by me\n");
    let said = fixture.xtask(&["bless", "atomos-alpha", "answers", "golden"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let asked = std::fs::read_to_string(fixture.cargo_log()).expect("cargo was asked");
    assert_eq!(
        asked,
        "test --locked --package atomos-alpha --all-features --test answers -- golden\n"
    );
    let list = fixture.read("target/bless/written.tsv");
    let object = fixture
        .git(&["hash-object", "tests/golden/answer.txt"])
        .trim()
        .to_owned();
    assert_eq!(
        list,
        format!("{object}\ttests/golden/answer.txt\ndeleted\ttests/golden/stale.txt\n")
    );
    assert!(said.all().contains(&list), "{said:?}");
    let said = fixture.xtask(&["bless", "--verify", "target/bless/written.tsv"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    fixture.write("tests/golden/answer.txt", "not what was blessed\n");
    fixture.write("tests/golden/stale.txt", "back\n");
    let said = fixture.xtask(&["bless", "--verify", "target/bless/written.tsv"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains("tests/golden/answer.txt holds ")
            && said
                .all()
                .contains("tests/golden/stale.txt is there, and the list took it away"),
        "{said:?}"
    );
    // A failing test says so, its list written all the same; unit tests
    // are `lib`.
    let said = fixture.xtask(
        &["bless", "atomos-alpha", "lib"],
        &[("FIXTURE_FAILING", "1")],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("test answer ... FAILED"), "{said:?}");
    assert!(
        std::fs::read_to_string(fixture.cargo_log())
            .expect("asked")
            .ends_with("test --locked --package atomos-alpha --all-features --lib\n")
    );
    let said = fixture.xtask(&["bless", "atomos-alpha"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    let missing = fixture.xtask(&["bless", "--verify", "nowhere.tsv"], &[]);
    assert_eq!(missing.code, Some(1), "{missing:?}");
}

/// A registry of generated files: the driver's two pages, a generator of
/// the product's, a test's two files, and a file from outside the tree.
const REGISTRY: &str = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\twhy\n\
    docs/host-tools.md\tcargo xtask generate host-tools\tci/tools.tsv\tthe page\n\
    docs/dependencies.md\tcargo xtask generate dependencies\tCargo.lock\tthe tables\n\
    docs/requirements.md\tcargo xtask generate requirements\tsrc/\tpart: tail\tthe table\n\
    tests/golden/answer.txt\tcargo xtask bless atomos-alpha answers\ttests/\tthe answer\n\
    tests/golden/stale.txt\tcargo xtask bless atomos-alpha answers\ttests/\tthe other\n\
    Cargo.lock\tcargo update\tCargo.toml\theld: cargo --locked\tthe lock\n";

/// State transition of `cargo xtask generate` over a registry: checked
/// with the pages missing -- held to nothing written, the product told
/// `--check` and the driver's names, the test run once without blessing --
/// then written, the test blessed, every file changed listed once, the row
/// from outside named and not run; checked again, held; one generator
/// named alone, the driver's own, running nothing else; a failing test
/// failing the run; and a command line it does not take.
#[test]
fn generate_writes_the_page_hands_the_product_its_part_and_runs_each_test_once() {
    let fixture = Repository::new(&[
        ("ci/generated.tsv", REGISTRY),
        (
            "ci/tools.tsv",
            "# kind: data\n# columns:\tkind\tname\tversion\tstages\twhy\n\
             device\t/dev/null\t-\tall\tthe one need\n",
        ),
        ("tests/golden/answer.txt", "old\n"),
        // A workspace of no member: the dependency tables, empty.
        ("Cargo.toml", "[workspace]\nmembers = []\n"),
        ("Cargo.lock", "version = 4\n"),
    ]);
    let asked = || std::fs::read_to_string(fixture.cargo_log()).unwrap_or_default();
    let said = fixture.xtask(&["generate", "--check"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(!fixture.root().join("docs/host-tools.md").exists());
    assert!(!fixture.root().join("docs/dependencies.md").exists());
    assert_eq!(
        asked(),
        "metadata --format-version 1 --all-features --locked --offline\n\
         run --quiet --package atomos-manual-build -- generate --check --driver host-tools \
         --driver dependencies\n\
         test --locked --package atomos-alpha --all-features --test answers\n"
    );
    assert_eq!(fixture.read("tests/golden/answer.txt"), "old\n");

    let said = fixture.xtask(&["generate"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        fixture
            .read("docs/host-tools.md")
            .starts_with("<!-- @generated by `cargo xtask generate host-tools`"),
        "{said:?}"
    );
    assert!(
        fixture
            .read("docs/dependencies.md")
            .starts_with("<!-- @generated by `cargo xtask generate dependencies`"),
        "{said:?}"
    );
    assert_eq!(fixture.read("tests/golden/answer.txt"), "blessed\n");
    // Every file the run changed listed once, the page and the test's
    // alike, and said.
    let list = fixture.read("target/bless/written.tsv");
    assert_eq!(
        list.lines()
            .map(|line| line.split_once('\t').map(|(_, path)| path))
            .collect::<Vec<_>>(),
        [
            Some("docs/dependencies.md"),
            Some("docs/host-tools.md"),
            Some("tests/golden/answer.txt")
        ],
        "{list}"
    );
    assert!(said.all().contains(&list), "{said:?}");
    assert!(
        asked().ends_with(
            "metadata --format-version 1 --all-features --locked --offline\n\
             run --quiet --package atomos-manual-build -- generate --driver host-tools \
             --driver dependencies\n\
             test --locked --package atomos-alpha --all-features --test answers\n"
        ),
        "{}",
        asked()
    );
    assert!(
        said.all()
            .contains("Cargo.lock: written from outside the tree, by `cargo update`"),
        "{said:?}"
    );

    let said = fixture.xtask(&["generate", "--check"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let before = asked();
    let said = fixture.xtask(&["generate", "--check", "host-tools"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(asked(), before, "nothing but the driver's own ran");

    let said = fixture.xtask(&["generate", "--check"], &[("FIXTURE_FAILING", "1")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("the test failed"), "{said:?}");
    let said = fixture.xtask(&["generate", "--checked"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    let said = fixture.xtask(&["generate", "tools"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("`tools` is no generator a row of ci/generated.tsv names"),
        "{said:?}"
    );
}

#[test]
fn a_bless_lists_a_file_it_gave_back_and_refuses_what_it_cannot_list() {
    let fixture = Repository::new(&[
        ("tests/golden/answer.txt", "old\n"),
        ("tests/golden/restored.txt", "committed\n"),
    ]);
    // From a clean tree.
    let said = fixture.xtask(&["bless", "atomos-alpha", "lib"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let answer = fixture
        .git(&["hash-object", "tests/golden/answer.txt"])
        .trim()
        .to_owned();
    assert_eq!(
        fixture.read("target/bless/written.tsv"),
        format!("{answer}\ttests/golden/answer.txt\n")
    );
    // A file changed before the run that the run gave back holds the
    // index's object.
    fixture.write("tests/golden/restored.txt", "changed\n");
    let said = fixture.xtask(&["bless", "atomos-alpha", "lib"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let restored = fixture
        .git(&["rev-parse", ":tests/golden/restored.txt"])
        .trim()
        .to_owned();
    assert_eq!(
        fixture.read("target/bless/written.tsv"),
        format!("{restored}\ttests/golden/restored.txt\n")
    );
    let said = fixture.xtask(&["bless", "--verify", "target/bless/written.tsv"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    // A list of what is gone, and what is gone, holds; a path listed that
    // is not there, and a list that is none, do not.
    fixture.write("gone.tsv", "deleted\tnever.txt\n");
    let said = fixture.xtask(&["bless", "--verify", "gone.tsv"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    fixture.write("missing.tsv", &format!("{answer}\tnever.txt\n"));
    let said = fixture.xtask(&["bless", "--verify", "missing.tsv"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("never.txt is not there"), "{said:?}");
    fixture.write("none.tsv", "no tab\n");
    let said = fixture.xtask(&["bless", "--verify", "none.tsv"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("none.tsv is no list of what a bless wrote"),
        "{said:?}"
    );
    // A path Git cannot be handed a line at a time is refused.
    fixture.write("two\nlines.txt", "x\n");
    let said = fixture.xtask(&["bless", "atomos-alpha", "lib"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("holds a line's end"), "{said:?}");
    std::fs::remove_file(fixture.root().join("two\nlines.txt")).expect("removed");
    // A list with nowhere to be kept is said.
    std::fs::remove_dir_all(fixture.root().join("target/bless")).expect("removed");
    fixture.write("target/bless", "a file where the directory goes\n");
    let said = fixture.xtask(&["bless", "atomos-alpha", "lib"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("target/bless/written.tsv could not be read or written"),
        "{said:?}"
    );
}

#[test]
fn the_tasks_are_named_in_the_usage() {
    let said = Run::new(PROGRAM)
        .args(["help"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    let usage = String::from_utf8_lossy(&said.stdout);
    assert!(
        usage.contains("fold rows|locks|numbers <path>..., fold check --onto <stack> <commit>")
            && usage.contains(
                "bless [--ignored] <package> <test> [<filter>...], bless --verify <list>"
            ),
        "{usage}"
    );
}
