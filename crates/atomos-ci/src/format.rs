// SPDX-License-Identifier: Apache-2.0

//! The format stage's job: rustfmt over the workspace's packages, as
//! `cargo fmt -- --check` runs it over the working tree.
//!
//! In the commit tier it judges the packages the change touched since its
//! base ([`crate::touched`]), `cargo fmt -p <package>...`, and the others
//! stand on the base's verdict -- where the tree has a staged or changed
//! file; a clean tree, a commit judged, is judged whole -- and every
//! package where the change touches the toolchain's pin, a configuration of
//! rustfmt's out of every package, or this job's own code. The workspace's
//! manifest it reads by the two keys `cargo fmt` takes from it (`READS`):
//! the edition every member inherits, moved, judges every package, and a
//! package that enters the set is judged; every other table of it moves
//! nothing rustfmt judges. rustfmt over the whole workspace is the work the
//! commit tier spent most on after the rules: 31 s to 42 s of the processor
//! over 7,624 Rust files on a build VM (measurement 0220). The feature and
//! release tiers judge every package.

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use crate::process::Program;
use crate::run::Outcome;
use crate::touched::{self, Given, Judged, Key, Reading, Reads};

/// What rustfmt reads for every package: the toolchain's pin, whose rustfmt it
/// is; rustfmt's configuration, which it looks for in every directory above a
/// file; this job's own code -- the job, the narrowing, the base it is judged
/// against and the reader of the index, and the whole crate of the one reader
/// of a manifest and of the members the narrowing reads with, whatever module
/// it gains; and of the workspace's manifest what `cargo fmt` takes of it --
/// read in the pinned toolchain's cargo-fmt (1.101.0), which asks `cargo
/// metadata --no-deps` for the members and hands rustfmt each target's path
/// and `--edition`, and nothing else of a package: the members, and the
/// edition a member inherits from `[workspace.package]`.
const READS: Reads = Reads {
    files: &[
        "rust-toolchain",
        "rust-toolchain.toml",
        "crates/atomos-ci/src/format.rs",
        "crates/atomos-ci/src/touched.rs",
        "crates/atomos-ci/src/base.rs",
        "crates/atomos-ci/src/repository.rs",
    ],
    named: &["rustfmt.toml", ".rustfmt.toml"],
    directories: &["crates/atomos-cargo-workspace/"],
    follows_paths: true,
    keys: &[Key::Edition, Key::Members],
};

/// How long rustfmt may take over the workspace: 42 s of the processor
/// over every package on a loaded build VM (measurement 0220), so half an
/// hour is a hung program's.
const DEADLINE: Duration = Duration::from_mins(30);

/// rustfmt over the workspace at `root` -- where `narrow`, the commit
/// tier's run, the packages the change touched since the base it `given`
/// leads to, as [`touched::judged`] judges them -- what it said written to
/// `log`, and how the job came out.
#[must_use]
pub fn run(root: &Path, log: File, narrow: Option<Given<'_>>) -> Outcome {
    let (outcome, lines) = formatted(root, narrow, Program::cargo());
    crate::run::written(log, &lines);
    outcome
}

/// rustfmt over the workspace at `root` by `cargo`: every package, or
/// where `narrow` what [`touched::judged`] judges against the base it
/// names -- and what it said, line by line.
fn formatted(root: &Path, narrow: Option<Given<'_>>, cargo: Program) -> (Outcome, Vec<String>) {
    let mut lines = Vec::new();
    let judged = narrow.map(|given| match touched::members(root) {
        Ok(packages) => touched::judged(root, &packages, &READS, Reading::WorkingTree, given),
        Err(error) => Judged::Whole(format!(
            "the workspace's packages could not be read ({})",
            atomos_error::said(&error)
        )),
    });
    if let Some(judged) = &judged {
        lines.push(judged.said());
    }
    let mut program = cargo.arg("fmt").current_dir(root);
    match &judged {
        Some(Judged::Packages { judged, .. }) if judged.is_empty() => {
            return (Outcome::Passed, lines);
        }
        Some(Judged::Packages { judged, .. }) => {
            for package in judged {
                program = program.args(["-p", &package.name]);
            }
        }
        Some(Judged::Whole(_)) | None => program = program.arg("--all"),
    }
    let program = program.args(["--", "--check"]);
    let said = match program.output(DEADLINE) {
        Ok(said) => said,
        Err(error) => {
            let why = format!("rustfmt could not be run: {}", atomos_error::said(&error));
            lines.push(format!("  FAIL  {why}"));
            return (Outcome::Failed(why), lines);
        }
    };
    for text in [&said.output, &said.errors] {
        lines.extend(String::from_utf8_lossy(text).lines().map(str::to_owned));
    }
    if !said.exit.success() {
        let why = "rustfmt found a file not as it formats it, or could not read one".to_owned();
        lines.push(format!(
            "  FAIL  {why}: `cargo fmt` writes it as rustfmt would"
        ));
        return (Outcome::Failed(why), lines);
    }
    (Outcome::Passed, lines)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::formatted;
    use crate::process::Program;
    use crate::run::Outcome;
    use crate::touched::Given;
    use crate::touched::tests::git;

    /// Verifies: REQ-CI-499 (the rulescost2 block: rustfmt over the packages
    /// a change touched since develop). Technique: state-based, rustfmt run
    /// over a workspace of packages on a branch develop, a fault planted in
    /// each kind of package in turn. Oracle: specification -- a fault in a
    /// package the change did not touch passes the run over a tree with a
    /// staged or changed file and fails the run over a clean tree, a commit
    /// judged, and every other tier's; a fault in a touched, a new and a
    /// renamed package fails both.
    #[test]
    fn a_fault_in_an_untouched_package_passes_only_the_narrow_run() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        // The repository's own toolchain, whose rustfmt the job runs.
        let pin = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml");
        write(
            "rust-toolchain.toml",
            &std::fs::read_to_string(pin).expect("the repository's pin"),
        );
        write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"3\"\n",
        );
        let package = |name: &str, lib: &str| {
            write(
                &format!("crates/{name}/Cargo.toml"),
                &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
            );
            write(&format!("crates/{name}/src/lib.rs"), lib);
        };
        let fault = "pub fn f()   {}\n";
        package("atomos-a", "pub fn f() {}\n");
        // develop's own fault: a package the change does not touch.
        package("atomos-b", fault);
        package("atomos-c", "pub fn f() {}\n");
        write("README.md", "A workspace.\n");
        git(&root, &["init", "-q", "-b", "develop"]);
        git(&root, &["add", "."]);
        git(&root, &["commit", "-q", "-m", "develop"]);
        git(&root, &["switch", "-q", "-c", "block"]);
        let red = |narrow: bool| {
            let given = narrow.then(Given::default);
            let (outcome, lines) = formatted(&root, given, Program::cargo());
            (matches!(outcome, Outcome::Failed(_)), lines)
        };
        // A clean tree, develop's commit: every package, and so the fault.
        let (failed, lines) = red(true);
        assert!(
            failed && lines[0].contains("the tree is clean"),
            "{lines:?}"
        );
        // A change that touches no package: nothing judged.
        write("README.md", "The workspace.\n");
        let (failed, lines) = red(true);
        assert!(
            !failed && lines[0].contains("0 package(s) judged"),
            "{lines:?}"
        );
        // A change that touches atomos-a alone, not yet staged.
        write("crates/atomos-a/src/lib.rs", "pub fn g() {}\n");
        let (failed, lines) = red(true);
        assert!(!failed, "{lines:?}");
        assert!(
            lines[0].contains("1 package(s) judged") && lines[0].contains("2 stand"),
            "{lines:?}"
        );
        assert!(red(false).0, "the feature tier");
        // The same change committed: a clean tree, a commit judged whole,
        // whose untouched package's fault is found.
        git(&root, &["commit", "-q", "-am", "block"]);
        let (failed, lines) = red(true);
        assert!(
            failed && lines[0].contains("the tree is clean"),
            "{lines:?}"
        );
        // A fault in the touched package, changed on the commit.
        write("crates/atomos-a/src/lib.rs", fault);
        assert!(red(true).0);
        assert!(red(false).0);
        write("crates/atomos-a/src/lib.rs", "pub fn h() {}\n");
        assert!(!red(true).0);
        // A new package, not yet tracked, with a fault.
        package("atomos-d", fault);
        assert!(red(true).0);
        assert!(red(false).0);
        std::fs::remove_dir_all(root.join("crates/atomos-d")).expect("removed");
        // A renamed package, its directory moved, with a fault.
        git(&root, &["mv", "crates/atomos-c", "crates/atomos-e"]);
        write(
            "crates/atomos-e/Cargo.toml",
            "[package]\nname = \"atomos-e\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write("crates/atomos-e/src/lib.rs", fault);
        let (failed, lines) = red(true);
        assert!(failed, "{lines:?}");
        assert!(lines[0].contains("2 package(s) judged"), "{lines:?}");
        assert!(red(false).0);
        // The job as the driver runs it, its lines in its log.
        let log = directory.path().join("job.log");
        let outcome = super::run(
            &root,
            std::fs::File::create(&log).expect("the log"),
            Some(Given::default()),
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        let said = std::fs::read_to_string(&log).expect("the log read");
        assert!(said.contains("2 package(s) judged"), "{said}");
        // No workspace to read: every package; no cargo to run: a finding.
        let nowhere = directory.path().join("nowhere");
        let (outcome, lines) = formatted(
            &nowhere,
            Some(Given::default()),
            Program::new("/nonexistent/cargo"),
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].contains("the workspace's packages could not be read")
                && lines[1].contains("rustfmt could not be run"),
            "{lines:?}"
        );
    }

    /// A repository of the test's own at `root`: the pinned toolchain, the
    /// workspace's manifest `manifest`, and a package under `crates/` for
    /// each of `packages`, its name and its library's Rust, every member
    /// inheriting the workspace's edition.
    fn workspace(root: &Path, manifest: &str, packages: &[(&str, &str)]) {
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        let pin = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rust-toolchain.toml");
        write(
            "rust-toolchain.toml",
            &std::fs::read_to_string(pin).expect("the repository's pin"),
        );
        write("Cargo.toml", manifest);
        for (name, lib) in packages {
            write(
                &format!("crates/{name}/Cargo.toml"),
                &format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition.workspace = true\n"
                ),
            );
            write(&format!("crates/{name}/src/lib.rs"), lib);
        }
    }

    /// A fault rustfmt finds, in a package's library.
    const FAULT: &str = "pub fn f()   {}\n";

    /// Verifies: REQ-CI-499 (manifestreads, the review's finding 2).
    /// Technique: partition -- a module the reader's crate gains, one of
    /// its files today, a file of another crate. Oracle: specification --
    /// the reader's crate is the job's own code, read for every package.
    #[test]
    fn the_readers_the_narrowing_rests_on_are_read_whole_whatever_module_they_gain() {
        let read_whole = |path: &str| {
            super::READS
                .directories
                .iter()
                .any(|directory| path.starts_with(directory))
        };
        assert!(read_whole("crates/atomos-cargo-workspace/src/lenient.rs"));
        assert!(read_whole("crates/atomos-cargo-workspace/src/members.rs"));
        assert!(!read_whole("crates/atomos-cargo/src/lib.rs"));
    }

    /// Verifies: REQ-CI-499 (manifestreads: rustfmt reads the workspace's
    /// manifest by the keys `cargo fmt` takes of it). Technique: fault
    /// injection -- develop's fault in a member the change does not touch,
    /// and in a directory the set leaves out -- over each kind of change of
    /// the manifest, each undone before the next. Oracle: specification --
    /// `[workspace.dependencies]`, `[profile.*]` and a member added with its
    /// own directory judge the untouched member's fault not, the edition
    /// moved and a directory entering the set by `members` or `exclude`
    /// judge it, each saying what moved.
    #[test]
    fn the_workspace_s_manifest_is_read_by_the_keys_rustfmt_takes_of_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let manifest = "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/atomos-c\"]\n\
                        resolver = \"3\"\n\n[workspace.package]\nedition = \"2024\"\n";
        workspace(
            &root,
            manifest,
            &[
                ("atomos-a", "pub fn f() {}\n"),
                ("atomos-b", FAULT),
                ("atomos-c", FAULT),
            ],
        );
        git(&root, &["init", "-q", "-b", "develop"]);
        git(&root, &["add", "."]);
        git(&root, &["commit", "-q", "-m", "develop"]);
        git(&root, &["switch", "-q", "-c", "block"]);
        let judged = |moved: &str| {
            std::fs::write(root.join("Cargo.toml"), moved).expect("written");
            let (outcome, lines) = formatted(&root, Some(Given::default()), Program::cargo());
            git(&root, &["checkout", "-q", "--", "Cargo.toml"]);
            (matches!(outcome, Outcome::Failed(_)), lines)
        };
        for (moved, said) in [
            (
                format!("{manifest}\n[workspace.dependencies]\nlibc = \"0.2\"\n"),
                "0 package(s) judged",
            ),
            (
                format!("{manifest}\n[profile.dev]\nopt-level = 1\n"),
                "none of the keys the job reads of it moved ([workspace.package].edition, \
                 [workspace].members and exclude)",
            ),
        ] {
            let (failed, lines) = judged(&moved);
            assert!(!failed && lines[0].contains(said), "{moved}: {lines:?}");
        }
        // A member added with a directory of its own: it alone is judged.
        let added = manifest.replace(
            "members = [\"crates/*\"]",
            "members = [\"crates/*\", \"tools/atomos-e\"]",
        );
        std::fs::create_dir_all(root.join("tools/atomos-e/src")).expect("made");
        std::fs::write(
            root.join("tools/atomos-e/Cargo.toml"),
            "[package]\nname = \"atomos-e\"\nversion = \"0.1.0\"\nedition.workspace = true\n",
        )
        .expect("written");
        std::fs::write(root.join("tools/atomos-e/src/lib.rs"), "pub fn e() {}\n").expect("written");
        let (failed, lines) = judged(&added);
        assert!(!failed, "{lines:?}");
        assert!(
            lines[0].contains("1 package(s) judged")
                && lines[0].contains(
                    "Cargo.toml moved [workspace].members and exclude: 1 package(s) entering the \
                     set judged (atomos-e)"
                ),
            "{lines:?}"
        );
        std::fs::remove_dir_all(root.join("tools")).expect("removed");
        // The edition moved: every package, develop's fault found.
        let (failed, lines) = judged(&manifest.replace("2024", "2021"));
        assert!(
            failed
                && lines[0].contains(
                    "every package judged: the change moves [workspace.package].edition of \
                     Cargo.toml (2024 to 2021)"
                ),
            "{lines:?}"
        );
        // A directory unchanged entering the set, by `members` and by
        // `exclude`: judged, its fault found.
        for entered in [
            manifest.replace("\"crates/*\"]", "\"crates/*\", \"crates/atomos-c\"]"),
            manifest.replace("exclude = [\"crates/atomos-c\"]\n", ""),
        ] {
            let (failed, lines) = judged(&entered);
            assert!(
                failed && lines[0].contains("entering the set judged (atomos-c)"),
                "{entered}: {lines:?}"
            );
        }
        // A member leaving the set needs nothing.
        let left = manifest.replace(
            "exclude = [\"crates/atomos-c\"]",
            "exclude = [\"crates/atomos-c\", \"crates/atomos-a\"]",
        );
        let (failed, lines) = judged(&left);
        assert!(
            !failed && lines[0].contains("0 package(s) entering the set judged"),
            "{lines:?}"
        );
    }

    /// Verifies: REQ-CI-499 (the coordinator's ruling D-R30-1 (d): one base
    /// a run; manifestreads item 5). Technique: decision table over the
    /// variables a gate hands -- the run's base named and recorded green,
    /// none, develop's named green, a commit that is not the run's base, a
    /// name of no commit, a base HEAD is not built on -- with a fault
    /// planted in the package a line's commit touched. Oracle:
    /// specification -- the fault passes only where the commit recorded
    /// green is the run's base; each case's line says the base judged
    /// against and why.
    #[test]
    fn a_base_recorded_green_judges_the_change_above_it_alone() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let manifest = "[workspace]\nmembers = [\"crates/*\"]\nresolver = \"3\"\n\n\
                        [workspace.package]\nedition = \"2024\"\n";
        workspace(
            &root,
            manifest,
            &[
                ("atomos-a", "pub fn f() {}\n"),
                ("atomos-b", "pub fn f() {}\n"),
            ],
        );
        let revision = |name: &str| {
            let said = atomos_testkit::run::Run::new("git")
                .args(["rev-parse", name])
                .current_dir(&root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("asked");
            String::from_utf8_lossy(&said.stdout).trim().to_owned()
        };
        git(&root, &["init", "-q", "-b", "develop"]);
        git(&root, &["add", "."]);
        git(&root, &["commit", "-q", "-m", "develop"]);
        let develop = revision("HEAD");
        // A commit aside, which the tree is not built on.
        git(&root, &["switch", "-q", "-c", "aside"]);
        git(&root, &["commit", "-q", "--allow-empty", "-m", "aside"]);
        let aside = revision("HEAD");
        // The line's commit: a fault in atomos-a.
        git(&root, &["switch", "-q", "-c", "line", &develop]);
        workspace(&root, manifest, &[("atomos-a", FAULT)]);
        git(&root, &["commit", "-q", "-am", "line"]);
        let line = revision("HEAD");
        // The lane's change above it touches atomos-b alone.
        workspace(&root, manifest, &[("atomos-b", "pub fn g() {}\n")]);
        let run = |named: Option<&str>, green: Option<&str>| {
            let (outcome, lines) = formatted(
                &root,
                Some(Given {
                    named,
                    green,
                    clear: None,
                }),
                Program::cargo(),
            );
            (matches!(outcome, Outcome::Failed(_)), lines[0].clone())
        };
        let (failed, said) = run(Some(&line), Some(&line));
        assert!(!failed, "{said}");
        assert_eq!(
            said,
            format!(
                "        1 package(s) judged: the tree has staged or changed files, judged \
                 against {}, the run's base (ATOMOS_AFFECTED_BASE), its own stage 1 recorded \
                 green (ATOMOS_GREEN_BASE); 1 stand on its verdict",
                &line[..12]
            )
        );
        let develop_s = |why: &str| {
            format!(
                "        2 package(s) judged: the tree has staged or changed files, judged \
                 against {}, its newest ancestor on develop: {why}; 0 stand on its verdict",
                &develop[..12]
            )
        };
        for (named, green, why) in [
            (
                Some(line.as_str()),
                None,
                "no base named recorded green (ATOMOS_GREEN_BASE)".to_owned(),
            ),
            (
                Some(line.as_str()),
                Some(""),
                "no base named recorded green (ATOMOS_GREEN_BASE)".to_owned(),
            ),
            (
                Some(line.as_str()),
                Some(develop.as_str()),
                format!(
                    "ATOMOS_GREEN_BASE names {}, which is not the run's base ({})",
                    &develop[..12],
                    &line[..12]
                ),
            ),
            (
                None,
                Some(line.as_str()),
                format!(
                    "ATOMOS_GREEN_BASE names {}, which is not the run's base ({})",
                    &line[..12],
                    &develop[..12]
                ),
            ),
            (
                Some(line.as_str()),
                Some("nowhere"),
                "ATOMOS_GREEN_BASE names nowhere, no commit".to_owned(),
            ),
            (
                Some(aside.as_str()),
                Some(aside.as_str()),
                format!(
                    "ATOMOS_GREEN_BASE names {}, and the run's base is none: ATOMOS_AFFECTED_BASE \
                     names {aside} ({aside}), which HEAD is not built on: the commits between \
                     would be judged as changes undone",
                    &aside[..12]
                ),
            ),
        ] {
            let (failed, said) = run(named, green);
            assert!(failed, "{named:?} {green:?}: {said}");
            assert_eq!(said, develop_s(&why), "{named:?} {green:?}");
        }
    }
}
