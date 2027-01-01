// SPDX-License-Identifier: Apache-2.0

//! §8a: the manual's diagrams drawn by Graphviz (decision 0087); then the
//! manual built twice, the second time from a copy of its sources
//! elsewhere, and the same to the byte and the mode; every page in its
//! shape, every link in it followed, every command and option of the
//! grammar with its page (`cargo xtask validate manual`) -- the job
//! [`run`]. Then, each a job of its own that starts once that one passed
//! (decision 0200 as amended 2027-01-01): what atomos adds to mdBook's
//! theme seen in a browser (Q-503, [`browser`]); the pages the build
//! generates read by Vale ([`crate::style::generated`], [`style`]); and the
//! website (§8b) built with the manual the check built -- its first build,
//! copied rather than built a third time -- and dated by the revision the
//! run stated ([`website`]). The build checks its own output: every link
//! and anchor followed, nothing loaded from another site, every asset
//! loaded, each page's headings, title, description, canonical address,
//! images' text and links' words. No `--draft`: a figure not measured yet
//! fails it, as it would fail a publication. The browser and Vale build
//! nothing, and so hold no build directory: they read what the manual's
//! job wrote while the jobs after it build.
//!
//! Graphviz and Chromium are the CI's (`ci/tools.tsv`), as Vale is: the
//! run's preflight asks for them before these jobs start.
//!
//! Ported from the script's `check_manual` and `check_manual_in_a_browser`;
//! the manual's examples, which that function ran too, are a job of their
//! own ([`super::Job::ManualExamples`]).

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{BUILT_WITHIN, Said, Setting};
use crate::process::Program;

/// The manual's book, from the root: a manual without it is no manual.
const BOOK: &str = "manual/book.toml";

/// How long the diagrams may take to draw, Graphviz's plugins installed
/// first where the recipe pins ones not there.
const DRAWN_WITHIN: Duration = Duration::from_mins(30);

/// How long the browser may take over the built manual, as the script
/// bounded it.
const LOOKED_WITHIN: Duration = Duration::from_mins(15);

/// Where `cargo xtask validate manual` builds the manual the first time,
/// beneath the target directory: what the browser looks at and the website
/// is built with.
const FIRST: &str = "manual/check/first";

/// Where `cargo xtask validate manual` writes the pages the build generates,
/// beneath the target directory.
const GENERATED: &str = "manual/check/generated";

/// The job: the diagrams drawn, and the manual built twice and checked, in
/// the target directory cargo states.
pub fn run(setting: &Setting, said: &mut Said) {
    if !setting.root.join(BOOK).is_file() {
        said.missing(BOOK, "the manual's check");
        return;
    }
    // The target directory as cargo states it -- the configuration may have
    // put it anywhere -- given to the task as CARGO_TARGET_DIR, so that it
    // writes where the jobs after it read, whatever cargo's layout below it.
    let Some(target) = super::target(setting, said, "the manual (\u{a7}8a)") else {
        return;
    };
    if drawn(setting, said, &target) {
        checked(setting, said, &target);
    }
}

/// The job's builds alone, as a run that builds alone asks them: the
/// diagrams drawn into the target directory, where the manual's task reads
/// them, and the program that holds the task (`atomos-manual-build`) built
/// as `cargo xtask manual` builds it, and neither the manual nor the
/// website built by it, nor anything looked at.
pub fn built_alone(setting: &Setting, said: &mut Said) {
    if !setting.root.join(BOOK).is_file() {
        said.missing(BOOK, "the manual's check");
        return;
    }
    let Some(target) = super::target(setting, said, "the manual (\u{a7}8a)") else {
        return;
    };
    if !drawn(setting, said, &target) {
        return;
    }
    let program = setting.cargo([
        "build",
        "--quiet",
        "--package",
        "atomos-manual-build",
        "--bin",
        "atomos-manual-build",
    ]);
    if let Some(built) = said.ran("the manual's program", &program, BUILT_WITHIN) {
        said.shown(&built);
        if built.exit.success() {
            said.note("the manual's diagrams drawn and its program built, the manual not built");
        } else {
            said.fail("the manual's program did not build");
        }
    }
}

/// The diagrams, drawn by Graphviz into `target`, where the task reads
/// them: a program of its own, which the CI runs and the task never does
/// (§3, decision 0087). Whether they drew; what did not, said as a failure.
fn drawn(setting: &Setting, said: &mut Said, target: &Path) -> bool {
    let drawing = setting
        .program(setting.root.join("ci/manual-diagrams.sh"))
        .arg(target);
    let Some(drawn) = said.ran("the manual's diagrams", &drawing, DRAWN_WITHIN) else {
        return false;
    };
    said.shown(&drawn);
    if !drawn.exit.success() {
        said.fail("the manual's diagrams do not draw (\u{a7}8a, decision 0087)");
        said.action("each source Graphviz refused or warned about is named above; mend it in manual/diagrams/");
    }
    drawn.exit.success()
}

/// The manual built twice and checked by its task into `target`.
fn checked(setting: &Setting, said: &mut Said, target: &Path) {
    let checking = setting
        .cargo(["xtask", "validate", "manual"])
        .env("CARGO_TARGET_DIR", target);
    let Some(checked) = said.ran("the manual, checked", &checking, BUILT_WITHIN) else {
        return;
    };
    said.shown(&checked);
    if checked.exit.success() {
        said.note("the manual, checked passed");
    } else {
        said.fail("the manual, checked failed");
    }
}

/// Where the manual's job wrote `place`, beneath the target directory
/// cargo states, for the job `what`: none, said as a failure, where cargo
/// states none.
fn built(setting: &Setting, said: &mut Said, what: &str, place: &str) -> Option<PathBuf> {
    super::target(setting, said, what).map(|target| target.join(place))
}

/// The job: what atomos adds to mdBook's theme seen in a browser (Q-503),
/// in the manual the manual's job built: the width by mdBook's one
/// variable, nothing under the page-turn arrows with the search open, in
/// each of the five themes and without scripts, and every label of a
/// diagram within its box.
pub fn browser(setting: &Setting, said: &mut Said) {
    let Some(first) = built(setting, said, "the manual in a browser", FIRST) else {
        return;
    };
    let browser = setting
        .program("python3")
        .arg("-I")
        .arg(setting.root.join("ci/manual-layout.py"))
        .arg(&first);
    looked(setting, said, &first, &browser);
}

/// The job: what the build generates -- the command reference from the
/// program's help, the glossary from the terminology -- is the manual's
/// prose as much as src/ is, and the manual's job wrote it: read in the
/// manual's style.
pub fn style(setting: &Setting, said: &mut Said) {
    let Some(generated) = built(setting, said, "the manual's generated pages", GENERATED) else {
        return;
    };
    if generated.is_dir() {
        let (lines, outcome) = crate::style::generated(
            &setting.root,
            &generated,
            std::sync::Arc::clone(&setting.stop),
        );
        said.taken(&lines, outcome);
    } else {
        said.fail(
            "the manual's generated pages: not where cargo xtask validate manual writes them (\u{a7}8a)",
        );
    }
}

/// The job: the website, built into the target directory with the manual
/// the manual's job built, dated by the revision the run stated, and its
/// output checked by the build.
pub fn website(setting: &Setting, said: &mut Said) {
    let Some(target) = super::target(setting, said, "the website") else {
        return;
    };
    let Some(date) = setting.variable("ATOMOS_COMMIT_DATE") else {
        said.fail("the website: the run stated no revision to date it by (decision 0068)");
        return;
    };
    let site = setting
        .cargo(["xtask", "build", "site", "--into"])
        .arg(target.join("site/check"))
        .arg("--manual")
        .arg(target.join(FIRST))
        .args(["--date", date])
        .env("CARGO_TARGET_DIR", &target);
    let Some(done) = said.ran(
        "the website, built and its output checked",
        &site,
        BUILT_WITHIN,
    ) else {
        return;
    };
    said.shown(&done);
    if done.exit.success() {
        said.note("the website, built and its output checked passed");
    } else {
        said.fail("the website, built and its output checked failed");
    }
}

/// The manual built into `first`, seen by `browser`. The run starts the
/// browser's job only once the manual's passed ([`super::Job::after`]), so
/// that what it looks at is what this run's check built; a manual not there
/// is a failure, not a skip: without the build the manual is not checked
/// whole.
fn looked(setting: &Setting, said: &mut Said, first: &Path, browser: &Program) {
    let shown = first
        .strip_prefix(&setting.root)
        .unwrap_or(first)
        .display()
        .to_string();
    if !first.is_dir() {
        said.missing(&shown, "the manual's check in a browser");
        return;
    }
    let Some(answer) = said.ran("the manual in a browser", browser, LOOKED_WITHIN) else {
        return;
    };
    said.shown(&answer);
    if answer.exit.success() {
        said.note("the manual's width, arrows and diagrams held in a browser");
    } else {
        said.fail(
            "the manual's width, arrows or diagrams do not hold in a browser (\u{a7}8a, Q-503)",
        );
        said.action("each view that broke is named above; mend manual/theme/ or the diagram");
    }
}

#[cfg(test)]
mod tests {
    mod browser {
        use super::super::super::Said;
        use super::super::super::tests::{ended, setting};
        use super::super::looked;
        use crate::process::Program;
        use crate::run::Outcome;

        /// Verifies: REQ-CI-6161, REQ-CI-6264. Technique: breaker -- the
        /// script's row `breaker_manual_browser_unbuilt` of
        /// `check_manual_in_a_browser` (the review of 2026-12-21, finding
        /// 4: it once looked only where a directory was, and passed in
        /// silence where none was); and a browser that cannot start, that
        /// fails and that passes. Oracle: the row's words, said as a
        /// failure; the browser's failure with its action; its pass a note.
        /// A build an earlier run left is never looked at: the run starts
        /// the job only once this run's build passed (`run`'s test
        /// `a_job_starts_only_once_the_job_it_reads_passed`).
        #[test]
        fn the_browser_looks_only_at_a_manual_that_was_built() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let log = root.join("log");
            let setting = setting(root, &root.join("cargo"), &[]);
            let first = root.join("target/manual/check/first");
            let look = |browser: &Program| {
                let mut said = Said::new(std::fs::File::create(&log).expect("made"));
                looked(&setting, &mut said, &first, browser);
                ended(said, root, &log)
            };
            let (outcome, _) = look(&Program::new(root.join("no-browser")));
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("target/manual/check/first is not there")),
                "{outcome:?}"
            );
            std::fs::create_dir_all(&first).expect("made");
            let (outcome, _) = look(&Program::new(root.join("no-browser")));
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the manual in a browser: ")),
                "{outcome:?}"
            );
            let (outcome, text) = look(&Program::new("false"));
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "the manual's width, arrows or diagrams do not hold in a browser (\u{a7}8a, \
                     Q-503)"
                        .to_owned()
                )
            );
            assert!(text.contains("mend manual/theme/ or the diagram"), "{text}");
            let (outcome, text) = look(&Program::new("true"));
            assert_eq!(outcome, Outcome::Passed, "{text}");
            assert_eq!(
                text,
                "        the manual's width, arrows and diagrams held in a browser\n"
            );
        }
    }

    mod job {
        use std::path::Path;

        use super::super::super::tests::{program, ran, setting};
        use super::super::super::{Job, Setting};
        use crate::run::Outcome;

        /// Verifies: REQ-CI-6161. Technique: breaker -- the script's row
        /// `breaker_manual_moved` of `check_manual`: a tree without the
        /// manual's book. Oracle: its words, said as a failure, never a
        /// check that found nothing to read; and a cargo that names no
        /// target directory fails the job before anything is drawn.
        #[test]
        fn a_tree_without_the_manual_fails_its_check() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let cargo = root.join("cargo");
            atomos_testkit::executable::write(&cargo, "#!/bin/sh\necho '{}'\n", 0o755);
            let setting = setting(root, &cargo, &[]);
            let (outcome, _) = ran(Job::Manual, &setting);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("manual/book.toml is not there")),
                "{outcome:?}"
            );
            std::fs::create_dir_all(root.join("manual")).expect("made");
            std::fs::write(root.join("manual/book.toml"), "").expect("written");
            let (outcome, _) = ran(Job::Manual, &setting);
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "the manual (\u{a7}8a): cargo metadata names no target directory".to_owned()
                )
            );
            // The jobs that read what it built, with no target directory
            // named, fail alike, each by its own name.
            for (job, what) in [
                (Job::ManualBrowser, "the manual in a browser"),
                (Job::ManualStyle, "the manual's generated pages"),
                (Job::Website, "the website"),
            ] {
                assert_eq!(
                    ran(job, &setting).0,
                    Outcome::Failed(format!("{what}: cargo metadata names no target directory")),
                    "{job:?}"
                );
            }
        }

        /// The cargo of a run of the manual's jobs in `root`: one that
        /// names `target` its target directory; whose manual check builds
        /// the manual and its generated pages and ends with `checked` --
        /// building nothing where it fails -- and whose website build ends
        /// with `published`; unstartable after its answer of the target
        /// directory where `unstarting`.
        fn cargo(root: &Path, target: &Path, (checked, published): (i32, i32), unstarting: bool) {
            let gone = if unstarting { "chmod a-x \"$0\"; " } else { "" };
            let built = if checked == 0 {
                "mkdir -p \"$CARGO_TARGET_DIR/manual/check/first\" \
                 \"$CARGO_TARGET_DIR/manual/check/generated\"; "
            } else {
                ""
            };
            atomos_testkit::executable::write(
                root.join("cargo"),
                format!(
                    "#!/bin/sh\ncase \"$1 $2\" in\n\
                     metadata*) {gone}echo '{{\"target_directory\":\"{}\"}}' ;;\n\
                     'xtask validate') {built}echo checked; exit {checked} ;;\n\
                     'xtask build') echo \"site $*\"; exit {published} ;;\n\
                     esac\n",
                    target.display(),
                ),
                0o755,
            );
        }

        /// A tree in `root` with the manual's book, its diagrams' program
        /// drawing and its browser's looking, each as asked later: the
        /// target directory its cargo names, the diagrams' program, the
        /// browser's writer, and a setting of the run dated by a revision.
        fn tree(root: &Path) -> (std::path::PathBuf, std::path::PathBuf, Setting) {
            std::fs::create_dir_all(root.join("manual")).expect("made");
            std::fs::create_dir_all(root.join("ci")).expect("made");
            std::fs::write(root.join("manual/book.toml"), "").expect("written");
            let diagrams = root.join("ci/manual-diagrams.sh");
            program(&diagrams, "drawn\n", "", 0);
            layout(root, 0);
            let dated = setting(
                root,
                &root.join("cargo"),
                &[("ATOMOS_COMMIT_DATE", "2026-12-29")],
            );
            (root.join("target"), diagrams, dated)
        }

        /// The browser's program in `root`, which says it looked and ends
        /// with `status`.
        fn layout(root: &Path, status: i32) {
            std::fs::write(
                root.join("ci/manual-layout.py"),
                format!("import sys\nprint('looked')\nsys.exit({status})\n"),
            )
            .expect("written");
        }

        /// Verifies: REQ-CI-6161, REQ-CI-6264. Technique: partition of the
        /// jobs' steps' answers where each passes, and the browser and the
        /// website failing. Oracle: the script's `check_manual`: each step
        /// in its order and its words -- the diagrams drawn, the manual
        /// checked; the browser's look; the generated pages read by Vale,
        /// whose configuration the test's tree has not, a failure, never a
        /// pass; the website dated by the revision the run stated -- each
        /// of the three after the check a job of its own over what the
        /// manual's job built.
        #[test]
        fn each_job_of_the_manual_says_its_steps_in_the_script_s_order() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let (target, _, dated) = tree(root);
            let lines = |job: Job| -> (Outcome, Vec<String>) {
                let (outcome, log) = ran(job, &dated);
                (outcome, log.lines().map(str::to_owned).collect())
            };
            cargo(root, &target, (0, 0), false);
            assert_eq!(
                lines(Job::Manual),
                (
                    Outcome::Passed,
                    vec![
                        "drawn".to_owned(),
                        "checked".to_owned(),
                        "        the manual, checked passed".to_owned()
                    ]
                )
            );
            assert_eq!(
                lines(Job::ManualBrowser),
                (
                    Outcome::Passed,
                    vec![
                        "looked".to_owned(),
                        "        the manual's width, arrows and diagrams held in a browser"
                            .to_owned()
                    ]
                )
            );
            let (outcome, log) = ran(Job::ManualStyle, &dated);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("manual/.vale.ini is not there")),
                "{outcome:?}: {log}"
            );
            let site = format!(
                "site xtask build site --into {} --manual {} --date 2026-12-29",
                target.join("site/check").display(),
                target.join("manual/check/first").display()
            );
            assert_eq!(
                lines(Job::Website),
                (
                    Outcome::Passed,
                    vec![
                        site,
                        "        the website, built and its output checked passed".to_owned()
                    ]
                )
            );
            // The browser and the website failing.
            layout(root, 1);
            cargo(root, &target, (0, 1), false);
            assert!(matches!(
                ran(Job::ManualBrowser, &dated).0,
                Outcome::Failed(ref why) if why.starts_with("the manual's width, arrows or diagrams do not hold")
            ));
            assert_eq!(
                ran(Job::Website, &dated).0,
                Outcome::Failed("the website, built and its output checked failed".to_owned())
            );
        }

        /// Verifies: REQ-CI-6161, REQ-CI-6264. Technique: partition of the
        /// jobs' failures -- the check failing and not starting, the
        /// website not starting, no revision stated, no generated pages,
        /// the diagrams not drawn and not there. Oracle: the script's
        /// `check_manual`: each failure in its words, the diagrams' failure
        /// ending the manual's job before the manual is built.
        #[test]
        fn each_failure_of_the_manual_s_jobs_is_said_in_the_script_s_words() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let (target, diagrams, dated) = tree(root);
            // A check that fails fails the manual's job; a run that stated
            // no revision dates no website; and where nothing was
            // generated, the style's job fails.
            cargo(root, &target, (1, 0), false);
            assert_eq!(
                ran(Job::Manual, &dated).0,
                Outcome::Failed("the manual, checked failed".to_owned())
            );
            let undated = setting(root, &root.join("cargo"), &[]);
            assert_eq!(
                ran(Job::Website, &undated).0,
                Outcome::Failed(
                    "the website: the run stated no revision to date it by (decision 0068)"
                        .to_owned()
                )
            );
            assert_eq!(
                ran(Job::ManualStyle, &dated).0,
                Outcome::Failed(
                    "the manual's generated pages: not where cargo xtask validate manual writes them \
                     (\u{a7}8a)"
                        .to_owned()
                )
            );
            // A website build, and a check, that cannot start.
            cargo(root, &target, (0, 0), true);
            assert!(matches!(
                ran(Job::Website, &dated).0,
                Outcome::Failed(ref why) if why.starts_with("the website, built and its output checked: ")
            ));
            cargo(root, &target, (0, 0), true);
            assert!(matches!(
                ran(Job::Manual, &dated).0,
                Outcome::Failed(ref why) if why.starts_with("the manual, checked: ")
            ));
            // Diagrams that do not draw end it before the manual is built.
            cargo(root, &target, (0, 0), false);
            program(&diagrams, "", "error: a.dot: syntax error\n", 1);
            let (outcome, log) = ran(Job::Manual, &dated);
            assert_eq!(
                outcome,
                Outcome::Failed(
                    "the manual's diagrams do not draw (\u{a7}8a, decision 0087)".to_owned()
                )
            );
            assert!(log.starts_with("error: a.dot: syntax error\n"), "{log}");
            assert!(!log.contains("checked"), "{log}");
            std::fs::remove_file(&diagrams).expect("removed");
            let (outcome, _) = ran(Job::Manual, &dated);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the manual's diagrams: ")),
                "{outcome:?}"
            );
        }
    }
}
