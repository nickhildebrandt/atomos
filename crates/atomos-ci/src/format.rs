// SPDX-License-Identifier: Apache-2.0

//! The format stage's job: rustfmt over the workspace's packages, as
//! `cargo fmt -- --check` runs it over the working tree.
//!
//! In the commit tier it judges the packages the change touched since
//! `develop` ([`crate::touched`]), `cargo fmt -p <package>...`, and the
//! others stand on `develop`'s verdict -- where the tree has a staged or
//! changed file; a clean tree, a commit judged, is judged whole -- and
//! every package where the change
//! touches the toolchain's pin, a configuration of rustfmt's out of every
//! package, the workspace's manifest -- which may give every package its
//! edition -- or this job's own code. rustfmt over the whole workspace is
//! the work the commit tier spent most on after the rules: 31 s to 42 s of
//! the processor over 7,624 Rust files on a build VM (measurement 0220).
//! The feature and release tiers judge every package.

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use crate::process::Program;
use crate::run::Outcome;
use crate::touched::{self, Judged, Reading, Reads};

/// What rustfmt reads for every package: the toolchain's pin, whose
/// rustfmt it is; the workspace's manifest, which may give every package
/// its edition; rustfmt's configuration, which it looks for in every
/// directory above a file; and this job's own code.
const READS: Reads = Reads {
    files: &[
        "rust-toolchain",
        "rust-toolchain.toml",
        "Cargo.toml",
        "crates/atomos-ci/src/format.rs",
        "crates/atomos-ci/src/touched.rs",
    ],
    named: &["rustfmt.toml", ".rustfmt.toml"],
    follows_paths: true,
};

/// How long rustfmt may take over the workspace: 42 s of the processor
/// over every package on a loaded build VM (measurement 0220), so half an
/// hour is a hung program's.
const DEADLINE: Duration = Duration::from_mins(30);

/// rustfmt over the workspace at `root` -- where `narrow`, the commit
/// tier's run, the packages the change touched since `develop`, as
/// [`touched::judged`] judges them -- what it said written to `log`, and
/// how the job came out.
#[must_use]
pub fn run(root: &Path, log: File, narrow: bool) -> Outcome {
    let (outcome, lines) = formatted(root, narrow, Program::cargo());
    crate::run::written(log, &lines);
    outcome
}

/// rustfmt over the workspace at `root` by `cargo`: every package, or
/// where `narrow` what [`touched::judged`] judges -- and what it said, line
/// by line.
fn formatted(root: &Path, narrow: bool, cargo: Program) -> (Outcome, Vec<String>) {
    let mut lines = Vec::new();
    let judged = narrow.then(|| match touched::members(root) {
        Ok(packages) => touched::judged(root, &packages, &READS, Reading::WorkingTree),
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
            let (outcome, lines) = formatted(&root, narrow, Program::cargo());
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
        let outcome = super::run(&root, std::fs::File::create(&log).expect("the log"), true);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        let said = std::fs::read_to_string(&log).expect("the log read");
        assert!(said.contains("2 package(s) judged"), "{said}");
        // No workspace to read: every package; no cargo to run: a finding.
        let nowhere = directory.path().join("nowhere");
        let (outcome, lines) = formatted(&nowhere, true, Program::new("/nonexistent/cargo"));
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].contains("the workspace's packages could not be read")
                && lines[1].contains("rustfmt could not be run"),
            "{lines:?}"
        );
    }
}
