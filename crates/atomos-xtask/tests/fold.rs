// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask fold merge`, `validate fold`, `build golden`, `validate
//! golden`, `build generated` and `validate generated` end to end
//! (decision 0252, roadmap M0.172):
//! each fold a real cherry-pick in a repository of the test's own, which
//! stops on the conflict the test laid or applies without one, and the
//! program run on what Git left -- the base, ours and theirs in the
//! index's stages, the stack with the pick in its index. Cargo is a script
//! of the test's, named by `CARGO` as cargo names itself to what it runs:
//! it says what it was asked, and does what the test asks of it.
//!
//! The merges as Git's merge drivers (decision 0252, amended 2026-12-28;
//! roadmap M0.538): the repository's `.gitattributes` names a driver for
//! each kind of file, and where its configuration defines the three as
//! `cargo xtask setup` writes them, Git runs the program itself at the
//! pick -- through the script, which hands `cargo --locked xtask ...` to
//! the program as cargo's alias does.

mod common;

use std::path::PathBuf;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::Said;

/// The tasks' program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// Cargo, as the tests' repositories have it: each call written down; the
/// compile failing where the test asks, with an error or without saying
/// one; a graph of no package where its metadata is asked; a test writing
/// a golden file where it is asked to bless -- drawn anew each run where
/// the test asks --, and writing one it holds back as committed; the
/// members of a workspace of one package where the test asks, whose test
/// records the golden it reads as `atomos_testkit::golden` does and skips
/// a test where the test asks, and whose benchmark Cargo tests where the
/// test asks.
const CARGO: &str = r#"#!/bin/bash
echo "$*" >> "$FIXTURE_CARGO_LOG"
# The alias `cargo xtask`, as Git's merge driver runs it.
[ "$1 $2" = "--locked xtask" ] && { shift 2; exec "$FIXTURE_PROGRAM" "$@"; }
# The driver's cargo holds the lock by cargo's global option, first.
[ "$1" != --locked ] || shift
case "$1" in
    check)
        [ -z "$FIXTURE_SILENT" ] || { echo "it stopped" >&2; exit 101; }
        [ -z "$FIXTURE_BROKEN" ] || { echo "error[E0425]: cannot find value \`x\` in this scope" >&2; exit 101; } ;;
    metadata)
        [ -z "$FIXTURE_STALE" ] || { echo "error: the lock file needs to be updated but --locked was passed" >&2; exit 101; }
        if [ -n "$FIXTURE_MEMBERS" ]; then
            alpha="$PWD/crates/alpha"
            echo '{"packages":[{"id":"alpha","name":"atomos-alpha","version":"0.1.0","source":null,'\
'"manifest_path":"'"$alpha"'/Cargo.toml","targets":['\
'{"name":"machine","kind":["test"],"src_path":"'"$alpha"'/tests/machine.rs","required-features":["qemu"],"test":true},'\
'{"name":"atomos_alpha","kind":["cdylib","rlib"],"src_path":"'"$alpha"'/src/lib.rs","test":true,"doctest":true},'\
'{"name":"answers","kind":["test"],"src_path":"'"$alpha"'/tests/answers.rs","test":true},'\
'{"name":"replay","kind":["test"],"src_path":"'"$alpha"'/tests/replay.rs","test":true},'\
'{"name":"alpha","kind":["bin"],"src_path":"'"$alpha"'/src/main.rs","test":true},'\
'{"name":"speed","kind":["bench"],"src_path":"'"$alpha"'/benches/speed.rs","test":'"${FIXTURE_BENCHED:-false}"'}]}],'\
'"workspace_members":["alpha"],"workspace_root":"'"$PWD"'","target_directory":"'"$PWD"'/target"}'
        else
            echo '{"packages":[],"workspace_members":[],"resolve":{"nodes":[]}}'
        fi ;;
    test)
        if [ -n "$ATOMOS_GOLDEN_RECORD" ] && [ -d crates/alpha ]; then
            filtered="${FIXTURE_FILTERED:-0}" ignored=0
            case " $* " in
                # The replay reads its golden as an input, past the compare.
                *" --test replay "*) ;;
                # The library's examples read a golden of their own; one is
                # marked ignore, which no stage runs.
                *" --doc "*)
                    echo "$PWD/crates/alpha/tests/golden/documented.txt" > "$ATOMOS_GOLDEN_RECORD/$$-0"
                    filtered=0 ignored=1 ;;
                *)
                    echo "$PWD/crates/alpha/tests/golden/read.txt" > "$ATOMOS_GOLDEN_RECORD/$$-0"
                    # A compare only the release's tier makes, as the test is told.
                    if [ "$ATOMOS_TIER" = release ] && [ -f crates/alpha/tests/golden/released.txt ]; then
                        echo "$PWD/crates/alpha/tests/golden/released.txt" > "$ATOMOS_GOLDEN_RECORD/$$-1"
                    fi ;;
            esac
            echo "test result: ok. 1 passed; 0 failed; $ignored ignored; 0 measured; $filtered filtered out; finished in 0.00s"
        fi
        if [ "$ATOMOS_BLESS" = 1 ] && [ -d tests/golden ]; then
            if [ -n "$FIXTURE_DRAWN" ]; then echo "drawn $(date +%s%N)" > tests/golden/answer.txt; else echo "blessed" > tests/golden/answer.txt; fi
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

/// How the tests' repositories merge each kind of file, as the
/// repository's own `.gitattributes` names the drivers.
const ATTRIBUTES: &str = "*.md merge=atomos-rows\n*.tsv merge=atomos-rows\n\
                          Cargo.lock merge=atomos-locks\ndata/derived.tsv merge=atomos-derived\n";

/// The three drivers, each its name and its command, as `cargo xtask setup`
/// writes them into a repository's configuration.
const DRIVERS: [(&str, &str); 3] = [
    (
        "atomos-rows",
        "timeout --kill-after=30 600 cargo --locked xtask fold merge --kind rows --ancestor %O \
         --ours %A --theirs %B %P",
    ),
    (
        "atomos-locks",
        "timeout --kill-after=30 600 cargo --locked xtask fold merge --kind locks --ancestor %O \
         --ours %A --theirs %B %P",
    ),
    (
        "atomos-derived",
        "timeout --kill-after=30 600 cargo --locked xtask build derived --ancestor %O --ours %A \
         --theirs %B %P",
    ),
];

/// A repository of a test's own, and cargo's script beside it.
struct Repository {
    directory: tempfile::TempDir,
}

impl Repository {
    /// A repository whose first commit holds `files` and the table of
    /// merges.
    fn new(files: &[(&str, &str)]) -> Self {
        let directory = tempfile::Builder::new()
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        let fixture = Self { directory };
        std::fs::create_dir_all(fixture.root()).expect("made");
        atomos_testkit::executable::write(fixture.cargo(), CARGO, 0o755);
        atomos_testkit::repository::made(&fixture.root(), &["-b", "main"]);
        fixture.write(".gitattributes", ATTRIBUTES);
        fixture.commit(files, "the base");
        fixture
    }

    /// The three drivers defined in the repository's configuration, as
    /// `cargo xtask setup` defines them: from now on Git runs them.
    fn configure(&self) {
        for (name, command) in DRIVERS {
            self.git(&[
                "config",
                "--local",
                &format!("merge.{name}.driver"),
                command,
            ]);
        }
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

    /// `theirs` -- a commit made on the base -- picked onto `ours`, made on
    /// the base as well, with the drivers defined: whether Git applied it
    /// without a conflict, and what it said.
    fn pick_driven(&self, ours: &[(&str, &str)], theirs: &[(&str, &str)]) -> (bool, String) {
        self.pick_driven_as(ours, theirs, &[])
    }

    /// [`Self::pick_driven`], each of `commands` -- a driver's name and the
    /// command it is defined as -- in place of the fold's.
    fn pick_driven_as(
        &self,
        ours: &[(&str, &str)],
        theirs: &[(&str, &str)],
        commands: &[(&str, &str)],
    ) -> (bool, String) {
        let base = self.git(&["rev-parse", "HEAD"]).trim().to_owned();
        self.git(&["checkout", "-q", "-b", "theirs"]);
        let picked = self.commit(theirs, "theirs");
        self.git(&["checkout", "-q", &base]);
        self.git(&["checkout", "-q", "-B", "main"]);
        self.commit(ours, "ours");
        self.configure();
        for (name, command) in commands {
            self.git(&[
                "config",
                "--local",
                &format!("merge.{name}.driver"),
                command,
            ]);
        }
        let path = format!(
            "{}:{}",
            self.directory.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let said = Run::new("git")
            .args([
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=fixture@atomos.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                "cherry-pick",
                &picked,
            ])
            .current_dir(self.root())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", self.directory.path())
            .env("PATH", path)
            .env("FIXTURE_PROGRAM", PROGRAM)
            .env("FIXTURE_CARGO_LOG", self.cargo_log())
            .timeout(Timeout::Start)
            .output()
            .expect("git ran");
        (
            said.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&said.stdout),
                String::from_utf8_lossy(&said.stderr)
            ),
        )
    }

    /// The drivers taken out of the repository's configuration again: a
    /// pick after it is Git's text merge, as the index's tests lay it.
    fn unconfigure(&self) {
        for (name, _) in DRIVERS {
            self.git_said(&[
                "config",
                "--local",
                "--unset",
                &format!("merge.{name}.driver"),
            ]);
        }
    }

    /// The program run in the repository, its drivers defined while it
    /// runs, as a clone set up by `cargo xtask setup` is.
    fn xtask(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Said {
        self.configure();
        let said = self.xtask_unconfigured(arguments, environment);
        self.unconfigure();
        said
    }

    /// The program run in the repository as its configuration stands.
    fn xtask_unconfigured(&self, arguments: &[&str], environment: &[(&str, &str)]) -> Said {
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

/// The table `README.md` holds after `fold merge --kind rows` resolved the pick of
/// `theirs` onto `ours`, both made on `base`, and what the program said.
fn rows_folded(base: &str, ours: &str, theirs: &str) -> (Repository, Said) {
    let fixture = Repository::new(&[("README.md", base)]);
    let (_, applied) = fixture.pick(&[("README.md", ours)], &[("README.md", theirs)]);
    assert!(!applied, "the case must stop on a conflict");
    let said = fixture.xtask(&["fold", "merge", "--kind", "rows", "README.md"], &[]);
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
    let said = fixture.xtask(&["fold", "merge", "--kind", "rows", path], &[]);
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
    let said = fixture.xtask(
        &["fold", "merge", "--kind", "rows", "ci/directions.tsv"],
        &[],
    );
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
    let said = fixture.xtask(&["fold", "merge", "--kind", "rows", "README.md"], &[]);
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
    let said = fixture.xtask(&["fold", "merge", "--kind", "rows", "other.md"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("other.md: both sides cannot be read from the index (base, theirs)"),
        "{said:?}"
    );
    let said = fixture.xtask(&["fold", "merge", "--kind", "rows"], &[]);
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
    let said = fixture.xtask(&["fold", "merge", "--kind", "locks", "Cargo.lock"], &[]);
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
        log.contains("--locked metadata --format-version 1 --manifest-path Cargo.toml"),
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
        &["fold", "merge", "--kind", "locks", "fuzz/Cargo.lock"],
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
    let said = fixture.xtask(&["fold", "merge", "--kind", "locks", "Cargo.lock"], &[]);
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
    let said = fixture.xtask(&["fold", "merge", "--kind", "locks", "Cargo.lock"], &[]);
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
    let said = fixture.xtask(&["fold", "merge", "--kind", "locks", "Cargo.lock"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("old 0.1.0: ours took it out of the lock, and theirs changed it"),
        "{said:?}"
    );
    assert_eq!(fixture.read("Cargo.lock"), before);
    assert_eq!(fixture.unmerged(), "Cargo.lock\n");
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
    let said = fixture.xtask(&["validate", "fold", "--onto", "HEAD~1", &picked], &[]);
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
        asked.contains("--locked check --workspace --all-targets --all-features"),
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
    let said = fixture.xtask(&["validate", "fold", "--onto", "HEAD~1", &picked], &[]);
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
    let said = fixture.xtask(&["validate", "fold", &picked, "--onto", "HEAD~1"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains("the fuzz targets' lock is current"),
        "{said:?}"
    );
    let said = fixture.xtask(
        &["validate", "fold", "--onto", "HEAD~1", &picked],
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
        &["validate", "fold", "--onto", "HEAD~1", &picked],
        &[("FIXTURE_SILENT", "1")],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains("ended with status 101") && said.all().contains("it stopped"),
        "{said:?}"
    );
    let nowhere = fixture.root().join("no-cargo-here");
    let said = fixture.xtask(
        &["validate", "fold", "--onto", "HEAD~1", &picked],
        &[("CARGO", nowhere.to_str().expect("a path in UTF-8"))],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("no-cargo-here"), "{said:?}");
}

/// The catalogue of an app's German translations: its header, and each
/// message of `translated` with its translation.
fn catalogue(translated: &[(&str, &str)]) -> String {
    let mut text = "msgid \"\"\nmsgstr \"\"\n\"Content-Type: text/plain; charset=UTF-8\\n\"\n\
                    \"Plural-Forms: nplurals=2; plural=(n != 1);\\n\"\n"
        .to_owned();
    for (message, translation) in translated {
        text.push_str(&["\nmsgid \"", message, "\"\nmsgstr \"", translation, "\"\n"].concat());
    }
    text
}

/// The app's catalogue, its template beside it, a `.po` of a test's
/// fixtures with no template, and the registry naming the template's
/// command.
const CATALOGUE: &str = "crates/atomos-app/po/de.po";
const TEMPLATE: &str = "crates/atomos-app/po/atomos-app.pot";
const FIXTURE: &str = "crates/atomos-app/tests/fixtures/translation/de.po";

/// A repository whose app has the template of `General` and `Automatic`,
/// the catalogue translating `General`, and what every tree's rules ask of
/// it besides.
fn translated_app() -> Repository {
    let fixture = Repository::new(&[
        (
            TEMPLATE,
            "# @generated by the app's translations test under ATOMOS_BLESS=1\n\
             msgid \"\"\nmsgstr \"\"\n\nmsgid \"General\"\nmsgstr \"\"\n\n\
             msgid \"Automatic\"\nmsgstr \"\"\n",
        ),
        (CATALOGUE, &catalogue(&[("General", "Allgemein")])),
        (FIXTURE, &catalogue(&[("General", "Allgemein")])),
        (
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\twhy\n\
             crates/atomos-app/po/atomos-app.pot\tcargo xtask build golden --package atomos-app --test \
             translations\tcrates/atomos-app/\tthe translation template\n",
        ),
        ("docs/README.md", "# The brain\n"),
        ("manual/src/SUMMARY.md", "# Summary\n"),
    ]);
    fixture.commit(&RECORDS, "the records");
    fixture
}

/// Verifies: M3.342. Technique: scenario -- train D's pick: the stack
/// translated a message, the block wrote the catalogue on an older base
/// without it, and the pick took the block's catalogue whole. Oracle:
/// specification (every message translated on either side and in the
/// result's template is translated in the result). Escape: ESC-14.
#[test]
fn a_translation_a_pick_lost_is_found_and_one_it_kept_passes() {
    let fixture = translated_app();
    let (picked, applied) = fixture.pick(
        &[(
            CATALOGUE,
            &catalogue(&[("General", "Allgemein"), ("Automatic", "Automatisch")]),
        )],
        &[
            (CATALOGUE, &catalogue(&[("General", "Allgemeines")])),
            // A fixture's catalogue, which no template is beside: no
            // catalogue merged from one.
            (FIXTURE, &catalogue(&[])),
        ],
    );
    assert!(!applied, "both changed the catalogue's lines");
    fixture.git(&["checkout", "--theirs", "--", CATALOGUE]);
    fixture.git(&["add", "--", CATALOGUE]);
    let said = fixture.xtask(&["validate", "fold", "--onto", "HEAD", &picked], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "        crates/atomos-app/po/de.po: msgid \"Automatic\", translated by ours, is absent from \
             the result: take ours's translation, then merge crates/atomos-app/po/atomos-app.pot \
             into the catalogue again by `cargo xtask build golden --package atomos-app --test \
             translations`"
        ) && said.all().contains("(1 catalogue(s) judged)")
            && said.all().contains("1 finding(s)"),
        "{said:?}"
    );
    // Theirs's own translation of the other message in its stead passes.
    fixture.write(
        CATALOGUE,
        &catalogue(&[("General", "Allgemeines"), ("Automatic", "Automatisch")]),
    );
    fixture.git(&["add", "--", CATALOGUE]);
    let said = fixture.xtask(&["validate", "fold", "--onto", "HEAD", &picked], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
}

/// Verifies: M3.342. Technique: scenario -- a pin that lost a translation
/// its base held, one that kept it, and one whose catalogues are its
/// base's. Oracle: specification (every message translated at the base and
/// in the pin's template is translated at the pin).
#[test]
fn a_pin_keeps_every_translation_its_base_holds() {
    let fixture = translated_app();
    let base = fixture.commit(
        &[(
            CATALOGUE,
            &catalogue(&[("General", "Allgemein"), ("Automatic", "Automatisch")]),
        )],
        "the base",
    );
    let lost = fixture.commit(
        &[(CATALOGUE, &catalogue(&[("General", "Allgemein")]))],
        "lost",
    );
    let said = fixture.xtask(&["validate", "fold", "--base", &base, &lost], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        // Said as every part of the fold's check is: the count of its
        // findings, each under it.
        said.all().contains(
            "        crates/atomos-app/po/de.po: msgid \"Automatic\", translated by the base, is \
             absent from the pin: take the base's translation"
        ) && said.all().contains("1 finding(s)"),
        "{said:?}"
    );
    // The registry's rows gone, the template's command is the one it is to name.
    let unregistered = fixture.commit(&[("ci/generated.tsv", "# kind: data\n")], "unregistered");
    let said = fixture.xtask(&["validate", "fold", &unregistered, "--base", &base], &[]);
    assert!(
        said.all().contains(
            "by the command ci/generated.tsv is to name for crates/atomos-app/po/atomos-app.pot"
        ),
        "{said:?}"
    );
    let kept = fixture.commit(
        &[(
            CATALOGUE,
            &catalogue(&[("General", "Allgemeines"), ("Automatic", "Automatisch")]),
        )],
        "kept",
    );
    let said = fixture.xtask(&["validate", "fold", "--base", &base, &kept], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains(
            "every message the base translated is translated at the pin, where its template \
             holds it (1 catalogue(s) judged)"
        ),
        "{said:?}"
    );
    let said = fixture.xtask(&["validate", "fold", "--base", &kept, "HEAD"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.all().contains("(0 catalogue(s) judged)"), "{said:?}");
    let said = fixture.xtask(&["validate", "fold", "--base", "nothing", &kept], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("git rev-parse --verify"), "{said:?}");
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
    landing_over(
        Some(atomos_ci::snapshot::TOOLCHAIN_FORM),
        "1.100.0 2026-11-12\n1.100.1 2026-11-27\n",
        theirs,
    )
}

/// [`landing`] over a toolchain snapshot whose form file says `form` with
/// its stamp (none: no such file) and whose list of releases is `stable`.
fn landing_over(form: Option<u32>, stable: &str, theirs: &[(&str, &str)]) -> Said {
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
    if let Some(form) = form {
        std::fs::write(
            snapshot.join("atomos-form"),
            format!("{form} {}", String::from_utf8_lossy(&stamp.stdout)),
        )
        .expect("its form said");
    }
    std::fs::write(snapshot.join("stable"), stable).expect("written");
    let (picked, applied) = fixture.pick(&[("README.md", "the stack\n")], theirs);
    assert!(applied);
    fixture.xtask(
        &["validate", "fold", "--onto", "HEAD~1", &picked],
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

/// Verifies: REQ-CI-6146. Technique: scenario -- the landing's check over
/// the toolchain snapshot every build VM held on 2026-12-28: a list of
/// versions without their days, written by an installed program older
/// than the checking tree, which says no form. Oracle: the brief
/// schedulerenewed (found by foldtraini, the check red on every commit
/// "holding 0 versions"): the check names the older program and the
/// install that renews it.
#[test]
fn a_landing_over_an_older_program_s_toolchain_snapshot_names_that_program() {
    let said = landing_over(
        None,
        "1.100.0\n1.100.1\n",
        &[("a.txt", "a block that keeps the pin\n")],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(&format!(
            "/atomos-toolchain-snapshot was written by an older program, which says no form, and \
             this one reads form {}: run cargo xtask schedule install from a checkout of the \
             live head -- develop, or the newest line QA has pinned -- never a lane's, then \
             cargo xtask schedule run toolchain-snapshot",
            atomos_ci::snapshot::TOOLCHAIN_FORM
        )),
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
    // Neither a directory nor a pattern names the files in it: the
    // table names no merge for a directory, and a pattern is read as a
    // file's name, of which the index holds no stage.
    let said = fixture.xtask(&["fold", "merge", "--kind", "rows", "docs"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("docs: .gitattributes names no merge of the fold's, not merge=atomos-rows"),
        "{said:?}"
    );
    let said = fixture.xtask(&["fold", "merge", "--kind", "rows", "docs/*.md"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("no stage"), "{said:?}");
    // A directory the table did name: its files' stages are none of its
    // own.
    fixture.write(
        ".gitattributes",
        &format!("{ATTRIBUTES}docs merge=atomos-rows\n"),
    );
    let said = fixture.xtask(&["fold", "merge", "--kind", "rows", "docs"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("docs: both sides cannot be read from the index (no stage)"),
        "{said:?}"
    );
    fixture.write(".gitattributes", ATTRIBUTES);
    assert_eq!(fixture.unmerged(), "docs/new.md\ndocs/table.md\n");
    let said = fixture.xtask(&["fold", "merge", "--kind", "rows", "docs/new.md"], &[]);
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
        &["fold", "merge", "--kind", "rows", "a.md"][..],
        &[
            "build",
            "golden",
            "--package",
            "atomos-alpha",
            "--test",
            "lib",
        ],
        &["build", "generated"],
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
    let said = fixture.xtask(&["validate", "fold", "--onto", "HEAD~1", &picked], &[]);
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
    let said = fixture.xtask(&["validate", "fold", "--onto", "HEAD~1", &picked], &[]);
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
    let said = fixture.xtask(&["validate", "fold", "--onto", "HEAD~1", &root], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("has 0 parent(s)"), "{said:?}");
    let said = fixture.xtask(&["validate", "fold", "--onto", "nothing", &picked], &[]);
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
    let said = fixture.xtask(
        &[
            "build",
            "golden",
            "--package",
            "atomos-alpha",
            "--test",
            "answers",
            "--only",
            "golden",
        ],
        &[],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let asked = std::fs::read_to_string(fixture.cargo_log()).expect("cargo was asked");
    assert_eq!(
        asked,
        "--locked test --package atomos-alpha --all-features --test answers -- golden\n"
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
    let said = fixture.xtask(
        &["validate", "golden", "--list", "target/bless/written.tsv"],
        &[],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    fixture.write("tests/golden/answer.txt", "not what was blessed\n");
    fixture.write("tests/golden/stale.txt", "back\n");
    let said = fixture.xtask(
        &["validate", "golden", "--list", "target/bless/written.tsv"],
        &[],
    );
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
        &[
            "build",
            "golden",
            "--package",
            "atomos-alpha",
            "--test",
            "lib",
        ],
        &[("FIXTURE_FAILING", "1")],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("test answer ... FAILED"), "{said:?}");
    assert!(
        std::fs::read_to_string(fixture.cargo_log())
            .expect("asked")
            .ends_with("--locked test --package atomos-alpha --all-features --lib\n")
    );
    let said = fixture.xtask(
        &["build", "golden", "--ignored", "--package", "atomos-alpha"],
        &[],
    );
    assert_eq!(said.code, Some(3), "{said:?}");
    let missing = fixture.xtask(&["validate", "golden", "--list", "nowhere.tsv"], &[]);
    assert_eq!(missing.code, Some(1), "{missing:?}");
}

/// A workspace of one package, atomos-alpha, as the fake cargo says its
/// members -- its QEMU test first, a library of two crate types, a
/// program, two more tests and a benchmark: a golden
/// its library and test read, one its library's examples read, one its
/// QEMU test declares, one its replay reads past the compare, with its
/// row, and one no test reads, though a test that runs names it.
fn alpha() -> Repository {
    Repository::new(&[
        (
            "crates/alpha/Cargo.toml",
            "[package]\nname = \"atomos-alpha\"\n",
        ),
        ("crates/alpha/src/lib.rs", "//! The library.\n"),
        ("crates/alpha/src/main.rs", "//! The program.\n"),
        // A test that runs names a golden in a string, which holds it no
        // more than a comment would: only a QEMU test's source declares.
        (
            "crates/alpha/tests/answers.rs",
            "//! The answers.\n\nconst NAMED: &str = \"tests/golden/orphan.txt\";\n",
        ),
        (
            "crates/alpha/tests/machine.rs",
            "//! A test on a machine of QEMU's.\n\nconst SHOWN: &str = \"tests/golden/boot.txt\";\n",
        ),
        ("crates/alpha/tests/golden/read.txt", "read\n"),
        ("crates/alpha/tests/golden/documented.txt", "an example's\n"),
        ("crates/alpha/tests/golden/boot.txt", "booted\n"),
        ("crates/alpha/tests/golden/orphan.txt", "no test reads me\n"),
        ("crates/alpha/tests/replay.rs", "//! A replay.\n"),
        ("crates/alpha/tests/golden/replayed.txt", "an input\n"),
        (
            "ci/goldens.tsv",
            "# kind: data\n# columns:\tgolden\ttest\n\
             crates/alpha/tests/golden/replayed.txt\tatomos-alpha/test/replay\n",
        ),
    ])
}

/// Verifies: REQ-CI-6251. Technique: state-transition over two runs of
/// every test of a package -- one that skipped a test, one that ran every
/// test -- partition over its targets' kinds, and an unknown package.
/// Oracle: specification; the register as
/// `atomos_conformance::blessing::register` writes it.
#[test]
fn a_golden_no_test_reads_is_named_and_taken_away_where_every_test_ran() {
    let fixture = alpha();
    let members = [("FIXTURE_MEMBERS", "1")];
    // A run that skipped a test names the golden no test read, and keeps it.
    let said = fixture.xtask(
        &["build", "golden", "--package", "atomos-alpha"],
        &[("FIXTURE_MEMBERS", "1"), ("FIXTURE_FILTERED", "1")],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains(
            "crates/alpha/tests/golden/orphan.txt: no test of atomos-alpha read it, and it is \
             kept, as 4 test(s) were skipped"
        ),
        "{said:?}"
    );
    assert!(
        fixture
            .root()
            .join("crates/alpha/tests/golden/orphan.txt")
            .is_file()
    );
    // Every target Cargo tests but the one QEMU runs is run -- its library
    // with its documentation's examples, its tests, its program -- at the
    // release's tier with its ignored tests, the examples' ignored one no
    // skip; a benchmark Cargo does not test is not.
    let asked = std::fs::read_to_string(fixture.cargo_log()).expect("cargo was asked");
    assert!(
        asked.contains(
            "--locked test --package atomos-alpha --all-features --lib -- --include-ignored\n\
             --locked test --package atomos-alpha --all-features --doc\n\
             --locked test --package atomos-alpha --all-features --test answers -- \
             --include-ignored\n"
        ) && asked.contains(
            "--locked test --package atomos-alpha --all-features --bin alpha -- \
             --include-ignored\n"
        ) && !asked.contains("--test machine")
            && !asked.contains("speed"),
        "{asked}"
    );
    // A run of every test: the golden no test read is named and taken away,
    // listed as the run's, though a test that is no QEMU test's names it;
    // the register holds what was read, and what the QEMU test's source
    // declares.
    let said = fixture.xtask(&["build", "golden", "--package", "atomos-alpha"], &members);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains(
            "crates/alpha/tests/golden/orphan.txt: taken away, as no test of atomos-alpha read it"
        ),
        "{said:?}"
    );
    assert!(
        !fixture
            .root()
            .join("crates/alpha/tests/golden/orphan.txt")
            .exists()
    );
    // A golden its test replays as an input, past the compare, is held by
    // its row while that test reads none: neither named nor taken away.
    assert!(
        fixture
            .root()
            .join("crates/alpha/tests/golden/replayed.txt")
            .is_file()
            && !said.all().contains("replayed.txt"),
        "{said:?}"
    );
    let list = fixture.read("target/bless/written.tsv");
    assert!(
        list.contains("deleted\tcrates/alpha/tests/golden/orphan.txt\n"),
        "{list}"
    );
    assert_eq!(
        fixture.read("ci/goldens.tsv"),
        atomos_conformance::blessing::register(
            &[
                ("boot.txt", "test/machine"),
                ("documented.txt", "lib/atomos_alpha"),
                ("read.txt", "lib/atomos_alpha"),
                ("replayed.txt", "test/replay"),
            ]
            .map(|(golden, test)| {
                (
                    format!("crates/alpha/tests/golden/{golden}"),
                    format!("atomos-alpha/{test}"),
                )
            })
            .into_iter()
            .collect()
        )
    );
    // A package the workspace does not hold is said.
    let said = fixture.xtask(&["build", "golden", "--package", "atomos-beta"], &members);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("the workspace holds no package atomos-beta"),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-6251. Technique: partition, a benchmark Cargo tests,
/// which the run does not. Oracle: specification: the golden no test read
/// is named and kept, and the run says the target (fail closed).
#[test]
fn a_golden_no_test_reads_is_kept_where_cargo_tests_a_target_the_run_does_not() {
    let fixture = alpha();
    let said = fixture.xtask(
        &["build", "golden", "--package", "atomos-alpha"],
        &[("FIXTURE_MEMBERS", "1"), ("FIXTURE_BENCHED", "true")],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains(
            "crates/alpha/tests/golden/orphan.txt: no test of atomos-alpha read it, and it is \
             kept, as cargo test runs the bench target speed, which this run does not"
        ),
        "{said:?}"
    );
    assert!(
        fixture
            .root()
            .join("crates/alpha/tests/golden/orphan.txt")
            .is_file()
    );
}

/// Verifies: REQ-CI-6251. Technique: state-transition over two runs of
/// every test of a package whose QEMU test is the first of its targets:
/// one whose source includes a file, and so is not read whole, one whose
/// source names a golden another test reads. Oracle: specification: a
/// golden no test read, which a source not read whole may hold, is named,
/// kept and given no row; a golden a test read is that test's, whatever a
/// QEMU test names.
#[test]
fn a_qemu_test_not_read_whole_names_and_keeps_every_golden_and_registers_only_what_it_names() {
    let fixture = alpha();
    let members = [("FIXTURE_MEMBERS", "1")];
    let registered = atomos_conformance::blessing::register(
        &[
            ("boot.txt", "test/machine"),
            ("documented.txt", "lib/atomos_alpha"),
            ("read.txt", "lib/atomos_alpha"),
            ("replayed.txt", "test/replay"),
        ]
        .map(|(golden, test)| {
            (
                format!("crates/alpha/tests/golden/{golden}"),
                format!("atomos-alpha/{test}"),
            )
        })
        .into_iter()
        .collect(),
    );
    fixture.write(
        "crates/alpha/tests/machine.rs",
        "//! A test on a machine of QEMU's.\n\ninclude!(\"shown.rs\");\n\
         const SHOWN: &str = \"tests/golden/boot.txt\";\n",
    );
    let said = fixture.xtask(&["build", "golden", "--package", "atomos-alpha"], &members);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all().contains(
            "crates/alpha/tests/golden/orphan.txt: no test of atomos-alpha read it, and it is \
             kept, as a source of atomos-alpha/test/machine is not read whole"
        ),
        "{said:?}"
    );
    assert!(
        fixture
            .root()
            .join("crates/alpha/tests/golden/orphan.txt")
            .is_file()
    );
    assert_eq!(fixture.read("ci/goldens.tsv"), registered);
    // Read whole, naming a golden the library reads too: the orphan goes,
    // and the library keeps its row.
    fixture.write(
        "crates/alpha/tests/machine.rs",
        "//! A test on a machine of QEMU's.\n\n\
         const SHOWN: [&str; 2] = [\"tests/golden/boot.txt\", \"tests/golden/read.txt\"];\n",
    );
    let said = fixture.xtask(&["build", "golden", "--package", "atomos-alpha"], &members);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        !fixture
            .root()
            .join("crates/alpha/tests/golden/orphan.txt")
            .exists()
    );
    assert_eq!(fixture.read("ci/goldens.tsv"), registered);
}

/// Verifies: REQ-CI-6251. Technique: fault-injection, a test of the
/// package that fails. Oracle: specification: the run fails, and names
/// the golden no test read and keeps it.
#[test]
fn a_golden_no_test_reads_is_named_and_kept_where_a_test_failed() {
    let fixture = alpha();
    let said = fixture.xtask(
        &["build", "golden", "--package", "atomos-alpha"],
        &[("FIXTURE_MEMBERS", "1"), ("FIXTURE_FAILING", "1")],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "crates/alpha/tests/golden/orphan.txt: no test of atomos-alpha read it, and it is \
             kept, as a test failed"
        ),
        "{said:?}"
    );
    assert!(
        fixture
            .root()
            .join("crates/alpha/tests/golden/orphan.txt")
            .is_file()
    );
}

/// Verifies: REQ-CI-6261. Technique: state-transition of the register over
/// runs of one test -- filtered, one that reads no golden, one at a tier
/// below the release's, one that ran every test of its target at the
/// release's tier, that tier handed on to the test, and read -- and
/// decision over what makes a run its target's whole word. Oracle:
/// specification; the register as `atomos_conformance::blessing::register`
/// writes it.
#[test]
fn a_test_run_whole_drops_its_rows_of_the_goldens_it_no_longer_read() {
    let fixture = alpha();
    let golden = |test| {
        [
            "build",
            "golden",
            "--package",
            "atomos-alpha",
            "--test",
            test,
        ]
    };
    let registered = |rows: &[(&str, &str)]| {
        atomos_conformance::blessing::register(
            &rows
                .iter()
                .map(|(golden, test)| {
                    (
                        format!("crates/alpha/tests/golden/{golden}"),
                        format!("atomos-alpha/test/{test}"),
                    )
                })
                .collect(),
        )
    };
    // A golden its test compares at the release's tier alone, with its row.
    fixture.write("crates/alpha/tests/golden/released.txt", "released\n");
    let before = registered(&[
        ("orphan.txt", "answers"),
        ("released.txt", "answers"),
        ("replayed.txt", "replay"),
    ]);
    fixture.write("ci/goldens.tsv", &before);
    // A run of some of its tests, or one that read no golden, is no whole
    // word: rows are added, none drop.
    let released = ("ATOMOS_TIER", "release");
    let said = fixture.xtask(&golden("answers"), &[released, ("FIXTURE_FILTERED", "1")]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let added = registered(&[
        ("orphan.txt", "answers"),
        ("read.txt", "answers"),
        ("released.txt", "answers"),
        ("replayed.txt", "replay"),
    ]);
    assert_eq!(fixture.read("ci/goldens.tsv"), added);
    let said = fixture.xtask(&golden("replay"), &[released]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(fixture.read("ci/goldens.tsv"), added);
    // Nor is a run of every test at a tier below the release's, at which a
    // test may leave out a compare of a golden it holds.
    let said = fixture.xtask(&golden("answers"), &[("ATOMOS_TIER", "commit")]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(fixture.read("ci/goldens.tsv"), added);
    // A run of every test of its target asked at the release's tier, the
    // tier handed on to the test, passing, skipping none: its row of the
    // golden it no longer read drops, the one it compares at that tier alone
    // stays, and so does another test's.
    let said = fixture.xtask(&golden("answers"), &[released]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(said.all().contains("ATOMOS_TIER=release"), "{said:?}");
    let renewed = registered(&[
        ("read.txt", "answers"),
        ("released.txt", "answers"),
        ("replayed.txt", "replay"),
    ]);
    assert_eq!(fixture.read("ci/goldens.tsv"), renewed);
    // A library's whole word holds its documentation's examples: such a
    // run of its unit tests runs them too, and the golden they read is the
    // library's. A run of its unit tests at a lower tier leaves them out.
    let said = fixture.xtask(&golden("lib"), &[("ATOMOS_TIER", "commit")]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(!said.all().contains("--doc"), "{said:?}");
    assert_eq!(fixture.read("ci/goldens.tsv"), renewed);
    let said = fixture.xtask(&golden("lib"), &[released]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all()
            .contains("--locked test --package atomos-alpha --all-features --doc"),
        "{said:?}"
    );
    assert_eq!(
        fixture.read("ci/goldens.tsv"),
        renewed.replace(
            "crates/alpha/tests/golden/read.txt",
            "crates/alpha/tests/golden/documented.txt\tatomos-alpha/lib/atomos_alpha\n\
             crates/alpha/tests/golden/read.txt"
        )
    );
}

/// Verifies: REQ-CI-6261. Technique: decision over the run's tier -- the
/// commit tier, and the release's. Oracle: specification (the review's decision
/// 2 (b)): below the release's tier a run of one test drops no row and
/// names each row of its target whose golden it did not read as kept; at
/// the release's tier, its target's whole word, it names none.
#[test]
fn a_test_run_below_the_release_s_tier_names_each_row_it_keeps_unread() {
    let fixture = alpha();
    fixture.write("crates/alpha/tests/golden/released.txt", "released\n");
    let rows = atomos_conformance::blessing::register(
        &[
            ("orphan.txt", "answers"),
            ("read.txt", "answers"),
            ("released.txt", "answers"),
            ("replayed.txt", "replay"),
        ]
        .map(|(golden, test)| {
            (
                format!("crates/alpha/tests/golden/{golden}"),
                format!("atomos-alpha/test/{test}"),
            )
        })
        .into_iter()
        .collect(),
    );
    fixture.write("ci/goldens.tsv", &rows);
    let answers = [
        "build",
        "golden",
        "--package",
        "atomos-alpha",
        "--test",
        "answers",
    ];
    let said = fixture.xtask(&answers, &[("ATOMOS_TIER", "commit")]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let kept = |golden: &str| {
        format!(
            "crates/alpha/tests/golden/{golden}: kept, as the run was not at the release's tier"
        )
    };
    // The golden no test reads, and the one compared at the release's tier
    // alone: each its target's, unread, named; the one read and another
    // test's are not.
    for golden in ["orphan.txt", "released.txt"] {
        assert!(said.all().contains(&kept(golden)), "{golden}: {said:?}");
    }
    for golden in ["read.txt", "replayed.txt"] {
        assert!(!said.all().contains(&kept(golden)), "{golden}: {said:?}");
    }
    assert_eq!(fixture.read("ci/goldens.tsv"), rows);
    let said = fixture.xtask(&answers, &[("ATOMOS_TIER", "release")]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        !said
            .all()
            .contains("kept, as the run was not at the release's tier"),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-6261. Technique: partition over runs at the release's
/// tier that are no whole word -- one with a filter, one of a target that
/// read no golden. Oracle: specification (review 2's finding 2, interdiff
/// 9's finding 2): each drops no row and names each row of its target
/// whose golden it did not read as kept, with why; another target's rows
/// and a golden it read are not named.
#[test]
fn a_release_tier_run_that_is_no_whole_word_names_each_row_it_keeps_and_why() {
    let fixture = alpha();
    let rows = atomos_conformance::blessing::register(
        &[
            ("orphan.txt", "answers"),
            ("read.txt", "answers"),
            ("replayed.txt", "replay"),
        ]
        .map(|(golden, test)| {
            (
                format!("crates/alpha/tests/golden/{golden}"),
                format!("atomos-alpha/test/{test}"),
            )
        })
        .into_iter()
        .collect(),
    );
    fixture.write("ci/goldens.tsv", &rows);
    let released = [("ATOMOS_TIER", "release")];
    let golden = |test: &'static str, only: &'static [&'static str]| {
        let mut words = vec![
            "build",
            "golden",
            "--package",
            "atomos-alpha",
            "--test",
            test,
        ];
        words.extend_from_slice(only);
        words
    };
    for (words, kept, unnamed) in [
        (
            golden("answers", &["--only", "answer"]),
            "crates/alpha/tests/golden/orphan.txt: kept, as the run was filtered to some of \
             its tests",
            ["read.txt", "replayed.txt"],
        ),
        (
            golden("replay", &[]),
            "crates/alpha/tests/golden/replayed.txt: kept, as the run read no golden",
            ["orphan.txt", "read.txt"],
        ),
    ] {
        let said = fixture.xtask(&words, &released);
        assert_eq!(said.code, Some(0), "{words:?}: {said:?}");
        assert!(said.all().contains(kept), "{words:?}: {said:?}");
        for golden in unnamed {
            assert!(
                !said
                    .all()
                    .contains(&format!("crates/alpha/tests/golden/{golden}: kept")),
                "{words:?}: {golden}: {said:?}"
            );
        }
        assert_eq!(fixture.read("ci/goldens.tsv"), rows, "{words:?}");
    }
}

/// A registry of generated files: the driver's three pages, its list and
/// its file of the pins, a generator of the product's, a test's two files,
/// a file from outside the tree and a file derived where a tree is put
/// together.
const REGISTRY: &str = "# kind: data\n# columns:\tpath\tgenerator\tinputs\t[part:]\t[unmarked:]\t[held:]\t[derived:]\twhy\n\
    docs/host-tools.md\tcargo xtask build generated host-tools\tci/tools.tsv\tthe page\n\
    docs/dependencies.md\tcargo xtask build generated dependencies\tCargo.lock\tthe tables\n\
    docs/development-machine.md\tcargo xtask build generated development-machine\tdocs/measurements/\tpart: tail\tthe figures\n\
    ci/oracles-asked.tsv\tcargo xtask build generated oracles-asked\tcrates/\tthe tests that ask\n\
    ci/pins.tsv\tcargo xtask build generated pins\tci/tools.tsv\tthe pins\n\
    docs/requirements.md\tcargo xtask build generated requirements\tsrc/\tpart: tail\tthe table\n\
    tests/golden/answer.txt\tcargo xtask build golden --package atomos-alpha --test answers\ttests/\tthe answer\n\
    tests/golden/stale.txt\tcargo xtask build golden --package atomos-alpha --test answers\ttests/\tthe other\n\
    Cargo.lock\tcargo update\tCargo.toml\theld: cargo --locked\tthe lock\n\
    data/derived.tsv\tcargo xtask build features\tCargo.lock\tderived: pure\tthe features\n";

/// A repository of [`REGISTRY`] and every input its generators read: the
/// development machine's page with no figures yet and a measurement of
/// one row, the host tools, a test's golden file and a workspace of no
/// member.
fn generating_repository() -> Repository {
    let development = format!(
        "# The development machine\n\n{}\n",
        atomos_ci::development_machine::GENERATED
    );
    Repository::new(&[
        (atomos_ci::development_machine::PAGE, &development),
        (
            atomos_ci::development_machine::MEASUREMENT,
            "# 0527\n\n**Date:** 2026-01-02\n\n## The figures\n\n| Step | Wall |\n| --- | --- |\n",
        ),
        ("ci/generated.tsv", REGISTRY),
        (
            "ci/tools.tsv",
            "# kind: data\n# columns:\tkind\tname\tversion\tstages\tused by\twhy\n\
             device\t/dev/null\t-\tall\tci/host-setup.sh\tthe one need\n",
        ),
        ("tests/golden/answer.txt", "old\n"),
        // A workspace of no member: the dependency tables, empty.
        ("Cargo.toml", "[workspace]\nmembers = []\n"),
        ("Cargo.lock", "version = 4\n"),
    ])
}

/// State transition of `cargo xtask validate generated` and `build
/// generated` over a registry: verified
/// with the pages missing -- held to nothing written, the product told
/// `verify` and the driver's names, the test run once without blessing --
/// then written, the test blessed, every file changed listed once, the row
/// from outside named and not run; checked again, held; one generator
/// named alone, the driver's own, running nothing else; a failing test
/// failing the run; a generator no row names; and a command line it does
/// not take.
#[test]
fn generate_writes_the_page_hands_the_product_its_part_and_runs_each_test_once() {
    let fixture = generating_repository();
    let asked = || std::fs::read_to_string(fixture.cargo_log()).unwrap_or_default();
    let said = fixture.xtask(&["validate", "generated"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    // The driver's own files, each with the comment its mark opens with
    // and its generator.
    let own = [
        ("docs/host-tools.md", "<!--", "host-tools"),
        ("docs/dependencies.md", "<!--", "dependencies"),
        ("ci/oracles-asked.tsv", "#", "oracles-asked"),
        ("ci/pins.tsv", "#", "pins"),
    ];
    for (page, _, _) in own {
        assert!(!fixture.root().join(page).exists(), "{page}");
    }
    assert_eq!(
        asked(),
        "--locked metadata --format-version 1 --all-features --offline\n\
         --locked run --quiet --package atomos-manual-build -- __generate verify --driver \
         host-tools --driver dependencies --driver development-machine \
         --driver oracles-asked --driver pins\n\
         --locked test --package atomos-alpha --all-features --test answers\n"
    );
    assert_eq!(fixture.read("tests/golden/answer.txt"), "old\n");

    let said = fixture.xtask(&["build", "generated"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    for (page, opens, generator) in own {
        let mark = format!("{opens} @generated by `cargo xtask build generated {generator}`");
        assert!(fixture.read(page).starts_with(&mark), "{page}: {said:?}");
    }
    assert_eq!(fixture.read("tests/golden/answer.txt"), "blessed\n");
    // Every file the run changed listed once, the page and the test's
    // alike, and said.
    let list = fixture.read("target/bless/written.tsv");
    assert_eq!(
        list.lines()
            .map(|line| line.split_once('\t').map(|(_, path)| path))
            .collect::<Vec<_>>(),
        [
            Some("ci/oracles-asked.tsv"),
            Some("ci/pins.tsv"),
            Some("docs/dependencies.md"),
            Some("docs/development-machine.md"),
            Some("docs/host-tools.md"),
            Some("tests/golden/answer.txt")
        ],
        "{list}"
    );
    assert!(said.all().contains(&list), "{said:?}");
    assert!(
        asked().ends_with(
            "--locked metadata --format-version 1 --all-features --offline\n\
             --locked run --quiet --package atomos-manual-build -- __generate build --driver \
             host-tools --driver dependencies --driver development-machine \
             --driver oracles-asked --driver pins\n\
             --locked test --package atomos-alpha --all-features --test answers\n"
        ),
        "{}",
        asked()
    );
    assert!(
        said.all()
            .contains("Cargo.lock: written from outside the tree, by `cargo update`"),
        "{said:?}"
    );
    assert!(
        said.all().contains(
            "data/derived.tsv: derived where a tree is put together; `cargo xtask build derived` \
             writes it"
        ),
        "{said:?}"
    );

    let said = fixture.xtask(&["validate", "generated"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    let before = asked();
    let said = fixture.xtask(&["validate", "generated", "host-tools"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(asked(), before, "nothing but the driver's own ran");

    let said = fixture.xtask(&["validate", "generated"], &[("FIXTURE_FAILING", "1")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("the test failed"), "{said:?}");
    let said = fixture.xtask(&["validate", "generated", "--checked"], &[]);
    assert_eq!(said.code, Some(3), "{said:?}");
    let said = fixture.xtask(&["build", "generated", "wayland"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "`wayland` is no generator a row of ci/generated.tsv names: host-tools, \
             dependencies, development-machine, oracles-asked, pins, requirements"
        ),
        "{said:?}"
    );
}

/// `cargo xtask build generated --settled` (REQ-CI-796, REQ-CI-6248): over
/// a tree whose generators give what they gave -- the tree's pins among
/// them -- the first run writes and lists, the second writes nothing, and it
/// passes; its breaker, one drawn key -- a test that writes its golden anew
/// each run and judges it by its bytes -- is written again by the second
/// run, named, and fails it; a first run that fails is not run again.
#[test]
fn generate_settled_fails_where_a_second_run_writes_a_file_again() {
    let fixture = generating_repository();
    let said = fixture.xtask(&["build", "generated", "--settled"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.all()
            .contains("every generator run again: the second run writes nothing"),
        "{said:?}"
    );
    assert_eq!(fixture.read("tests/golden/answer.txt"), "blessed\n");
    // The list is the first run's: what it wrote -- the tree's pins among
    // it, which the second run left as the first wrote them.
    let list = fixture.read("target/bless/written.tsv");
    assert!(list.contains("\ttests/golden/answer.txt\n"), "{list}");
    assert!(list.contains("\tci/pins.tsv\n"), "{list}");
    assert!(
        fixture
            .read("ci/pins.tsv")
            .starts_with("# @generated by `cargo xtask build generated pins`")
    );
    assert!(
        !said.all().contains("written again by a second run"),
        "{said:?}"
    );

    let said = fixture.xtask(
        &["build", "generated", "--settled"],
        &[("FIXTURE_DRAWN", "1")],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    let failed: Vec<&str> = all
        .lines()
        .filter(|line| line.contains("written again by a second run"))
        .collect();
    let [line] = failed.as_slice() else {
        panic!("one file written again: {said:?}");
    };
    assert!(line.contains("tests/golden/answer.txt"), "{line}");
    assert!(
        fixture
            .read("tests/golden/answer.txt")
            .starts_with("drawn ")
    );

    // A first run that fails is said, and not run again.
    let said = fixture.xtask(
        &["build", "generated", "--settled"],
        &[("FIXTURE_FAILING", "1")],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("the test failed"), "{said:?}");
    assert!(
        !said.all().contains("every generator run again"),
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
    let said = fixture.xtask(
        &[
            "build",
            "golden",
            "--package",
            "atomos-alpha",
            "--test",
            "lib",
        ],
        &[],
    );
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
    let said = fixture.xtask(
        &[
            "build",
            "golden",
            "--package",
            "atomos-alpha",
            "--test",
            "lib",
        ],
        &[],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    let restored = fixture
        .git(&["rev-parse", ":tests/golden/restored.txt"])
        .trim()
        .to_owned();
    assert_eq!(
        fixture.read("target/bless/written.tsv"),
        format!("{restored}\ttests/golden/restored.txt\n")
    );
    let said = fixture.xtask(
        &["validate", "golden", "--list", "target/bless/written.tsv"],
        &[],
    );
    assert_eq!(said.code, Some(0), "{said:?}");
    // A list of what is gone, and what is gone, holds; a path listed that
    // is not there, and a list that is none, do not.
    fixture.write("gone.tsv", "deleted\tnever.txt\n");
    let said = fixture.xtask(&["validate", "golden", "--list", "gone.tsv"], &[]);
    assert_eq!(said.code, Some(0), "{said:?}");
    fixture.write("missing.tsv", &format!("{answer}\tnever.txt\n"));
    let said = fixture.xtask(&["validate", "golden", "--list", "missing.tsv"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("never.txt is not there"), "{said:?}");
    fixture.write("none.tsv", "no tab\n");
    let said = fixture.xtask(&["validate", "golden", "--list", "none.tsv"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("none.tsv is no list of what a bless wrote"),
        "{said:?}"
    );
    // A path Git cannot be handed a line at a time is refused.
    fixture.write("two\nlines.txt", "x\n");
    let said = fixture.xtask(
        &[
            "build",
            "golden",
            "--package",
            "atomos-alpha",
            "--test",
            "lib",
        ],
        &[],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.all().contains("holds a line's end"), "{said:?}");
    std::fs::remove_file(fixture.root().join("two\nlines.txt")).expect("removed");
    // A list with nowhere to be kept is said.
    std::fs::remove_dir_all(fixture.root().join("target/bless")).expect("removed");
    fixture.write("target/bless", "a file where the directory goes\n");
    let said = fixture.xtask(
        &[
            "build",
            "golden",
            "--package",
            "atomos-alpha",
            "--test",
            "lib",
        ],
        &[],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("target/bless/written.tsv could not be read or written"),
        "{said:?}"
    );
}

/// Verifies: the fold's merges run as Git's own merge drivers, at the pick
/// itself (decision 0252, amended 2026-12-28; roadmap M0.538): rows both
/// blocks added are merged, and the pick applies without a stop.
/// Technique: scenario, a real cherry-pick. Oracle: the fold's merge of
/// the same versions, and Git's verdict.
#[test]
fn rows_both_blocks_added_are_merged_by_the_pick_itself() {
    let fixture = Repository::new(&[("README.md", &table(&[("1", "a")]))]);
    let (applied, said) = fixture.pick_driven(
        &[("README.md", &table(&[("1", "a"), ("2", "b")]))],
        &[("README.md", &table(&[("1", "a"), ("3", "c")]))],
    );
    assert!(applied, "{said}");
    assert_eq!(
        fixture.read("README.md"),
        table(&[("1", "a"), ("2", "b"), ("3", "c")])
    );
    assert_eq!(fixture.unmerged(), "");
    assert!(
        std::fs::read_to_string(fixture.cargo_log())
            .expect("the driver ran through cargo")
            .contains("--locked xtask fold merge --kind rows --ancestor "),
        "{said}"
    );
}

/// Verifies: a row both blocks changed apart is left in conflict by the
/// driver, with the markers at that row alone and the index's stages
/// kept, and the fold's index form takes it up from there. Technique:
/// scenario. Oracle: specification (a driver that cannot merge leaves the
/// conflict as Git does).
#[test]
fn a_row_both_blocks_altered_is_left_in_conflict_by_the_driver() {
    let fixture = Repository::new(&[("README.md", &table(&[("1", "a"), ("2", "b")]))]);
    let (applied, said) = fixture.pick_driven(
        &[(
            "README.md",
            &table(&[("1", "ours"), ("2", "b"), ("4", "d")]),
        )],
        &[(
            "README.md",
            &table(&[("1", "theirs"), ("2", "b"), ("3", "c")]),
        )],
    );
    assert!(!applied, "{said}");
    assert!(said.contains("README.md: "), "{said}");
    let written = fixture.read("README.md");
    assert!(
        written.contains("<<<<<<< ours\n| 1 | ours |\n=======\n| 1 | theirs |\n>>>>>>> theirs\n"),
        "{written}"
    );
    assert!(
        written.contains("| 3 | c |\n") && written.contains("| 4 | d |\n"),
        "{written}"
    );
    assert_eq!(fixture.unmerged(), "README.md\n", "Git left it in conflict");
    // The stages are Git's: the index form reads them, and finds the same.
    let said = fixture.xtask(&["fold", "merge", "--kind", "rows", "README.md"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(fixture.read("README.md"), written);
}

/// Verifies: where the driver cannot run -- Cargo not there, its deadline
/// passed -- Git leaves the path in conflict with ours's text and no
/// markers, and a `git add` of that text, which loses theirs's row, is
/// found by `validate fold` after the pick: never a silent loss of rows.
/// Technique: fault injection, a driver whose command cannot start.
/// Oracle: specification (the coordinator's ruling of 2026-12-28).
#[test]
fn a_row_lost_where_the_driver_could_not_run_is_found_by_the_check() {
    let fixture = Repository::new(&[("README.md", &table(&[("1", "a")]))]);
    let (applied, said) = fixture.pick_driven_as(
        &[("README.md", &table(&[("1", "a"), ("2", "b")]))],
        &[("README.md", &table(&[("1", "a"), ("3", "c")]))],
        &[(
            "atomos-rows",
            "/nonexistent/cargo --locked xtask fold merge --kind rows --ancestor %O --ours %A \
             --theirs %B %P",
        )],
    );
    assert!(!applied, "{said}");
    assert_eq!(fixture.unmerged(), "README.md\n", "Git left it in conflict");
    assert_eq!(
        fixture.read("README.md"),
        table(&[("1", "a"), ("2", "b")]),
        "ours's text, no markers"
    );
    fixture.git(&["add", "README.md"]);
    let picked = fixture.git(&["rev-parse", "theirs"]).trim().to_owned();
    let said = fixture.xtask(&["validate", "fold", "--onto", "HEAD", &picked], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all()
            .contains("README.md: \"| 3 | c |\", a row the block added, is not in the result"),
        "{said:?}"
    );
}

/// Verifies: a lock whose sides move one package apart is left by the
/// driver as Git's text merge leaves it, markers and stages, and the pick
/// stops. Technique: scenario, a real cherry-pick. Oracle: specification
/// (a driver that cannot merge leaves the conflict as Git does).
#[test]
fn a_lock_moved_apart_is_left_in_conflict_by_the_driver() {
    let base = members_lock(&["a", "b"]);
    let fixture = Repository::new(&[("Cargo.lock", &base)]);
    let moved = |version: &str| {
        base.replacen(
            "name = \"b\"\nversion = \"0.1.0\"",
            &format!("name = \"b\"\nversion = \"{version}\""),
            1,
        )
    };
    let (applied, said) = fixture.pick_driven(
        &[("Cargo.lock", &moved("0.2.0"))],
        &[("Cargo.lock", &moved("0.3.0"))],
    );
    assert!(!applied, "{said}");
    assert!(
        said.contains("Cargo.lock: its packages do not merge"),
        "{said}"
    );
    assert!(
        fixture.read("Cargo.lock").contains(
            "<<<<<<< ours\nversion = \"0.2.0\"\n=======\nversion = \"0.3.0\"\n>>>>>>> theirs\n"
        ),
        "{}",
        fixture.read("Cargo.lock")
    );
    assert_eq!(
        fixture.unmerged(),
        "Cargo.lock\n",
        "Git left it in conflict"
    );
}

/// A workspace of path members, each a crate of its own under `crates/`.
fn workspace_member(name: &str) -> [(String, String); 2] {
    [
        (
            format!("crates/{name}/Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        ),
        (format!("crates/{name}/src/lib.rs"), String::new()),
    ]
}

/// `files`, each its path and its text, as the repository's helpers take
/// them.
fn view(files: &[(String, String)]) -> Vec<(&str, &str)> {
    files
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect()
}

/// The lock Cargo writes for a workspace of path members named `names`,
/// in order, none depending on another.
fn members_lock(names: &[&str]) -> String {
    let blocks: Vec<String> = names
        .iter()
        .map(|name| format!("[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"))
        .collect();
    format!(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual \
         editing.\nversion = 4\n\n{}",
        blocks.join("\n")
    )
}

/// Verifies: a lock whose two sides add different packages is merged at
/// the pick, and Cargo takes the merged lock for the merged workspace,
/// locked and offline -- the judgement made after the whole merge, never
/// in the driver. Technique: scenario on a real workspace. Oracle: Cargo
/// itself (`cargo metadata --locked --offline`).
#[test]
fn a_lock_whose_sides_add_different_packages_merges_and_cargo_takes_it() {
    let base: Vec<(String, String)> = [
        (
            "Cargo.toml".to_owned(),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/*\"]\n".to_owned(),
        ),
        ("Cargo.lock".to_owned(), members_lock(&["base"])),
    ]
    .into_iter()
    .chain(workspace_member("base"))
    .collect();
    let borrowed = |files: &[(String, String)]| -> Vec<(String, String)> { files.to_vec() };
    let fixture = Repository::new(&view(&base));
    let mut ours = borrowed(&workspace_member("a"));
    ours.push(("Cargo.lock".to_owned(), members_lock(&["a", "base"])));
    let mut theirs = borrowed(&workspace_member("b"));
    theirs.push(("Cargo.lock".to_owned(), members_lock(&["b", "base"])));
    let (applied, said) = fixture.pick_driven(&view(&ours), &view(&theirs));
    assert!(applied, "{said}");
    // Cargo first, which resolves the merged workspace against the lock and
    // refuses one that lacks a member or holds a marker.
    let cargo = Run::new(env!("CARGO"))
        .args(["metadata", "--locked", "--offline", "--format-version", "1"])
        .current_dir(fixture.root())
        .env("CARGO_TARGET_DIR", fixture.directory.path().join("target"))
        .timeout(Timeout::Start)
        .output()
        .expect("cargo ran");
    assert!(cargo.status.success(), "{cargo:?}");
    assert_eq!(
        fixture.read("Cargo.lock"),
        members_lock(&["a", "b", "base"])
    );
}

/// Verifies: a derived file both blocks changed is kept as ours at the
/// pick, which goes on with theirs's other change. Technique: scenario.
/// Oracle: specification (derived where the tree is put together, never
/// merged).
#[test]
fn a_derived_file_is_kept_as_ours_at_the_pick() {
    let fixture = Repository::new(&[("data/derived.tsv", "a\n"), ("src/b.rs", "b\n")]);
    let (applied, said) = fixture.pick_driven(
        &[("data/derived.tsv", "ours\n")],
        &[("data/derived.tsv", "theirs\n"), ("src/b.rs", "c\n")],
    );
    assert!(applied, "{said}");
    assert_eq!(fixture.read("data/derived.tsv"), "ours\n");
    assert_eq!(fixture.read("src/b.rs"), "c\n");
    assert!(said.contains("cargo xtask build derived"), "{said}");
}

/// Verifies: the fold says in one line where a clone's configuration
/// lacks its drivers -- the workstation's, where Git merges their files as
/// text -- and goes on; it refuses a path the table names another merge
/// for, or none. Technique: partition -- no driver, one driver another
/// command, a path of another merge, a path of none. Oracle:
/// specification (the coordinator's ruling of 2026-12-28).
#[test]
fn a_clone_without_the_drivers_is_said_and_a_path_the_table_names_otherwise_is_refused() {
    let fixture = Repository::new(&[("README.md", &table(&[("1", "a")]))]);
    let said = fixture.xtask_unconfigured(&["fold", "merge", "--kind", "rows", "README.md"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    let all = said.all();
    let lines: Vec<&str> = all
        .lines()
        .filter(|line| line.contains("lacks the fold's merge drivers"))
        .collect();
    assert_eq!(lines.len(), 1, "one line: {said:?}");
    for lacking in [
        "merge.atomos-rows.driver is not defined",
        "merge.atomos-derived.driver is not defined",
        "Git merges the files .gitattributes names as text, a derived file among them",
        "`cargo xtask setup` writes them where Cargo builds",
    ] {
        assert!(lines[0].contains(lacking), "{lacking}: {said:?}");
    }
    // It went on: the path holds no stage to merge from.
    assert!(
        said.all()
            .contains("README.md: both sides cannot be read from the index (no stage)"),
        "{said:?}"
    );
    fixture.configure();
    fixture.git(&["config", "--local", "merge.atomos-locks.driver", "true"]);
    let said = fixture.xtask_unconfigured(&["validate", "fold", "--onto", "HEAD", "HEAD"], &[]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.all().contains(
            "merge.atomos-locks.driver is `true`, not the fold's `timeout --kill-after=30 600 cargo \
             --locked xtask fold merge --kind locks --ancestor %O --ours %A --theirs %B %P`"
        ),
        "{said:?}"
    );
    fixture.unconfigure();
    let said = fixture.xtask(
        &["fold", "merge", "--kind", "locks", "README.md", "Makefile"],
        &[],
    );
    assert_eq!(said.code, Some(1), "{said:?}");
    for refused in [
        "README.md: .gitattributes names merge=atomos-rows, not merge=atomos-locks: a path is \
         merged as the table says",
        "Makefile: .gitattributes names no merge of the fold's, not merge=atomos-locks",
    ] {
        assert!(said.all().contains(refused), "{refused}: {said:?}");
    }
}

/// Verifies: CLI-001, CLI-021. Technique: partition (each noun of the
/// three, its help). Oracle: specification (the help written from the
/// tree lists each noun's verbs, and each verb's usage line its operands
/// as the standard's model writes them).
#[test]
fn the_tasks_are_named_in_their_help() {
    let help = |words: &[&str]| {
        let said = Said::from(
            Run::new(PROGRAM)
                .args(words)
                .args(["--help"])
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .timeout(Timeout::Start)
                .output()
                .expect("ran"),
        );
        assert_eq!(said.code, Some(0), "{words:?}: {said:?}");
        said.all()
    };
    for (verb, commands) in [
        ("fold", &["merge"][..]),
        ("build", &["golden", "generated", "derived"]),
        ("validate", &["golden", "generated", "derived", "fold"]),
    ] {
        let said = help(&[verb]);
        for command in commands {
            assert!(
                said.lines()
                    .any(|line| line.starts_with(&format!("  {command} "))),
                "{verb} lists {command}: {said}"
            );
        }
    }
    for (words, usage) in [
        (
            &["fold", "merge"][..],
            "Usage: cargo xtask fold merge [OPTION]... FILE...",
        ),
        (
            &["validate", "fold"],
            "Usage: cargo xtask validate fold [OPTION]... COMMIT",
        ),
        (
            &["build", "golden"],
            "Usage: cargo xtask build golden [OPTION]...",
        ),
        (
            &["validate", "golden"],
            "Usage: cargo xtask validate golden [OPTION]...",
        ),
        (
            &["build", "generated"],
            "Usage: cargo xtask build generated [OPTION]... [GENERATOR]...",
        ),
        (
            &["build", "derived"],
            "Usage: cargo xtask build derived [OPTION]... [FILE]",
        ),
        (
            &["validate", "derived"],
            "Usage: cargo xtask validate derived [OPTION]...",
        ),
    ] {
        let said = help(words);
        assert!(said.starts_with(usage), "{words:?}: {said}");
    }
    // Its two forms: a pick held onto its stack, a pin held to its base.
    let fold = help(&["validate", "fold"]);
    for flag in ["--onto", "--base"] {
        assert!(fold.contains(flag), "{flag}: {fold}");
    }
}
