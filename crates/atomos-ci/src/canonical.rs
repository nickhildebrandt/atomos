// SPDX-License-Identifier: Apache-2.0

//! The `contract` stage's job of the configuration's canonical form
//! (decision 0282, rule S-FORM-1 of `docs/schema/rules.md`, roadmap
//! M3.183): every project the index holds -- each example, each fixture the
//! command line's tests read, each listing of the documentation and the
//! manual, the reference -- held to its one canonical form by `atomos format
//! --verify`, the very command a person runs, built from the tree.
//!
//! The projects are the directories of the index's `atomos.project.yaml`
//! files; `atomos format --verify -p <directory>` reads the project's file
//! and each machine's, and ends with 0 where every one is in its form and
//! with 4 where one is not, naming each with the first line that differs.
//! The job builds the program first -- `cargo build -p atomos-cli --bin
//! atomos` into cargo's own target directory, which the documentation's
//! stage builds the same program into, one job at a time
//! ([`crate::plan::Need::build`]) -- and runs it once for each project. A
//! project not in its form fails the job, with what the program said; so
//! does one the program cannot judge, and a build that fails.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use crate::process::{Exit, Program, Said};
use crate::repository;
use crate::run::Outcome;

/// How long the program may take to build: the command line and
/// everything it links, from nothing.
const BUILD_BOUND: Duration = Duration::from_mins(30);

/// How long one project's check may take: a few files read and written
/// in memory.
const CHECK_BOUND: Duration = Duration::from_mins(1);

/// The project file whose directory is a project.
pub const PROJECT_FILE: &str = "atomos.project.yaml";

/// What cargo is handed to build the program.
pub const BUILD: [&str; 6] = ["build", "--locked", "-p", "atomos-cli", "--bin", "atomos"];

/// Every project of the repository at `root`, each held to its form by
/// the program `atomos` -- built first by `cargo` -- what was said written
/// to `log`; ended once `stop` is set.
#[must_use]
pub fn run(
    root: &Path,
    cargo: &Program,
    atomos: &Path,
    mut log: File,
    stop: &Arc<AtomicBool>,
) -> Outcome {
    let projects = match projects(root) {
        Ok(projects) => projects,
        Err(error) => {
            return failed(
                &mut log,
                &format!(
                    "the index could not be read: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    };
    if projects.is_empty() {
        let _ = writeln!(log, "        the index holds no project");
        return Outcome::Passed;
    }
    let build = cargo
        .clone()
        .args(BUILD)
        .current_dir(root)
        .until(Arc::clone(stop));
    match build.output(BUILD_BOUND) {
        Ok(said) if said.exit.success() => {}
        Ok(said) => {
            let _ = log.write_all(&said.errors);
            return failed(
                &mut log,
                "atomos could not be built: what cargo said is above",
            );
        }
        Err(error) => {
            return failed(
                &mut log,
                &format!(
                    "atomos could not be built: cargo could not be run: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    }
    let mut departures = Vec::new();
    for project in &projects {
        let check = Program::new(atomos)
            .args(arguments(project))
            .current_dir(root)
            .until(Arc::clone(stop));
        let verdict = match check.output(CHECK_BOUND) {
            Ok(said) => judged(project, &said),
            Err(error) => Some(format!(
                "{project}: atomos format could not be run: {}",
                atomos_error::said(&error)
            )),
        };
        match verdict {
            None => {
                let _ = writeln!(log, "        {project}: every file in its form");
            }
            Some(departure) => {
                let _ = writeln!(log, "  FAIL  {departure}");
                departures.push(departure);
            }
        }
    }
    if departures.is_empty() {
        let _ = writeln!(
            log,
            "        {} project(s), every file in its canonical form",
            projects.len()
        );
        return Outcome::Passed;
    }
    let _ = writeln!(
        log,
        "        `atomos format -p <project>` writes each in its form (S-FORM-1)"
    );
    Outcome::Failed(format!(
        "the canonical form: {} of {} project(s) not in it -- {}",
        departures.len(),
        projects.len(),
        departures.join("; ")
    ))
}

/// The directories, from the repository's root, of every project file the
/// index of the repository at `root` holds, in their order.
///
/// # Errors
///
/// Git could not list the index.
fn projects(root: &Path) -> Result<Vec<String>, repository::Error> {
    Ok(projects_of(
        repository::files(root, None)?
            .iter()
            .map(|(_, path)| path.as_str()),
    ))
}

/// The directories of the project files among `paths`, `.` for one at the
/// root.
fn projects_of<'p>(paths: impl Iterator<Item = &'p str>) -> Vec<String> {
    let mut projects: Vec<String> = paths
        .filter_map(|path| match path.rsplit_once('/') {
            Some((directory, PROJECT_FILE)) => Some(directory.to_owned()),
            None if path == PROJECT_FILE => Some(".".to_owned()),
            _ => None,
        })
        .collect();
    projects.sort();
    projects.dedup();
    projects
}

/// What `atomos` is handed to check `project`.
fn arguments(project: &str) -> [String; 4] {
    [
        "format".to_owned(),
        "--verify".to_owned(),
        "-p".to_owned(),
        project.to_owned(),
    ]
}

/// The departure of `project` that the check's `said` reports, where it
/// reports one: a file not in its form, with what the program said, or a
/// check that reached no verdict.
fn judged(project: &str, said: &Said) -> Option<String> {
    let told = |bytes: &[u8]| {
        String::from_utf8_lossy(bytes)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" | ")
    };
    match said.exit {
        Exit::Code(0) => None,
        // Done, and the subject does not hold: the exit `atomos format
        // --verify` ends with where a file is not in its form.
        Exit::Code(code) if code == i32::from(atomos_output::DOES_NOT_HOLD) => Some(format!(
            "{project}: a file not in its canonical form -- {}",
            told(&said.output)
        )),
        other => Some(format!(
            "{project}: atomos format --verify ended with {} and no verdict -- {}",
            other.status(),
            told(&said.errors)
        )),
    }
}

/// The job failed: `why`, written to `log`.
fn failed(log: &mut File, why: &str) -> Outcome {
    let why = format!("the canonical form: {why}");
    let _ = writeln!(log, "  FAIL  {why}");
    Outcome::Failed(why)
}

/// Where the program the job builds is, below cargo's target directory
/// `target`.
#[must_use]
pub fn built(target: &Path) -> PathBuf {
    target.join("debug").join("atomos")
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use super::{BUILD, Exit, Said, arguments, built, judged, projects_of, run};
    use crate::process::Program;
    use crate::run::Outcome;

    /// Git asked in `root`, which must agree, with none of a run's own
    /// repository's variables.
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

    /// Verifies: REQ-CI-6097. Technique: partition. Oracle: specification.
    #[test]
    fn every_project_file_of_the_index_is_a_project_checked_by_its_directory() {
        let paths = [
            "examples/office/atomos.project.yaml",
            "examples/office/gw01.atomos.yaml",
            "atomos.project.yaml",
            "docs/schema/reference/atomos.project.yaml",
            "docs/not-a-project.yaml",
            "examples/office/atomos.project.yaml.orig",
        ];
        assert_eq!(
            projects_of(paths.into_iter()),
            [".", "docs/schema/reference", "examples/office"]
        );
        assert_eq!(
            arguments("examples/office").join(" "),
            "format --verify -p examples/office"
        );
        assert_eq!(BUILD.join(" "), "build --locked -p atomos-cli --bin atomos");
        assert_eq!(built(Path::new("/t")), Path::new("/t/debug/atomos"));
    }

    /// What a check said: `code`, and `output` on standard output and
    /// `errors` on standard error.
    fn said(exit: Exit, output: &str, errors: &str) -> Said {
        Said {
            exit,
            output: output.as_bytes().to_vec(),
            errors: errors.as_bytes().to_vec(),
        }
    }

    /// Verifies: REQ-CI-6097. Technique: partition by the check's exit.
    /// Oracle: the command-line standard's exit table.
    #[test]
    fn a_file_not_in_its_form_and_a_check_of_no_verdict_are_each_a_departure() {
        assert_eq!(judged("a", &said(Exit::Code(0), "", "")), None);
        assert_eq!(
            judged(
                "examples/office",
                &said(
                    Exit::Code(i32::from(atomos_output::DOES_NOT_HOLD)),
                    "\u{2502} gw01.atomos.yaml  not in its form, from line 3 \u{2502}\n\n",
                    "note: 1 file is not in its canonical form"
                )
            )
            .as_deref(),
            Some(
                "examples/office: a file not in its canonical form -- \u{2502} gw01.atomos.yaml  \
                 not in its form, from line 3 \u{2502}"
            )
        );
        assert_eq!(
            judged(
                "examples/office",
                &said(Exit::Code(1), "", "error: cannot read\nthe file\n")
            )
            .as_deref(),
            Some(
                "examples/office: atomos format --verify ended with 1 and no verdict -- error: \
                 cannot read | the file"
            )
        );
        assert_eq!(
            judged("a", &said(Exit::Signal(9), "", "")).as_deref(),
            Some("a: atomos format --verify ended with 137 and no verdict -- ")
        );
    }

    /// The log's text and how the job came out over a repository whose
    /// index holds each of `files`, `cargo` building and `atomos` checking.
    fn ran(files: &[&str], cargo: &str, atomos: &str) -> (String, Outcome) {
        let root = tempfile::tempdir().expect("a directory of the test's own");
        git(root.path(), &["init", "--quiet"]);
        for path in files {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(&path, "name: p\n").expect("written");
            git(root.path(), &["add", &path.to_string_lossy()]);
        }
        let log = root.path().join("log");
        let outcome = run(
            root.path(),
            &Program::new(cargo),
            Path::new(atomos),
            std::fs::File::create(&log).expect("the log"),
            &Arc::new(AtomicBool::new(false)),
        );
        (std::fs::read_to_string(&log).expect("the log"), outcome)
    }

    /// Verifies: REQ-CI-6097. Technique: partition; fault injection by
    /// stand-in programs. Oracle: specification.
    #[test]
    fn every_project_is_checked_and_a_check_or_build_that_fails_fails_the_job() {
        let projects = ["a/atomos.project.yaml", "b/atomos.project.yaml"];
        let (said, outcome) = ran(&projects, "/bin/true", "/bin/true");
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(
            said,
            "        a: every file in its form\n        b: every file in its form\n        2 \
             project(s), every file in its canonical form\n"
        );
        let (said, outcome) = ran(&projects, "/bin/true", "/bin/false");
        let Outcome::Failed(why) = outcome else {
            panic!("failed: {outcome:?}");
        };
        assert_eq!(
            why,
            "the canonical form: 2 of 2 project(s) not in it -- a: atomos format --verify ended \
             with 1 and no verdict -- ; b: atomos format --verify ended with 1 and no verdict -- "
        );
        assert!(
            said.starts_with("  FAIL  a: atomos format --verify"),
            "{said}"
        );
        let (said, outcome) = ran(&projects, "/bin/false", "/bin/true");
        let why = "the canonical form: atomos could not be built: what cargo said is above";
        assert_eq!(outcome, Outcome::Failed(why.to_owned()));
        assert_eq!(said, format!("  FAIL  {why}\n"));
        let (_, outcome) = ran(&projects, "/nonexistent/cargo", "/bin/true");
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with("the canonical form: atomos could not be built: cargo could not be run: ")),
            "{outcome:?}"
        );
        let (_, outcome) = ran(&projects, "/bin/true", "/nonexistent/atomos");
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.contains("a: atomos format could not be run: ")),
            "{outcome:?}"
        );
        let (said, outcome) = ran(&["c/gw.atomos.yaml"], "/bin/false", "/bin/false");
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(said, "        the index holds no project\n");
        // A directory whose Git is none git can read: no index.
        let bare = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(bare.path().join(".git"), "no repository\n").expect("written");
        let log = bare.path().join("log");
        let outcome = run(
            bare.path(),
            &Program::new("/bin/true"),
            Path::new("/bin/true"),
            std::fs::File::create(&log).expect("the log"),
            &Arc::new(AtomicBool::new(false)),
        );
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with("the canonical form: the index could not be read: ")),
            "{outcome:?}"
        );
    }
}
