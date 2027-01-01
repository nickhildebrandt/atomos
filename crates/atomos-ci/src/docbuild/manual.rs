// SPDX-License-Identifier: Apache-2.0

//! §8a: the manual's diagrams drawn by Graphviz (decision 0087); then the
//! manual built twice, the second time from a copy of its sources
//! elsewhere, and the same to the byte and the mode; every page in its
//! shape, every link in it followed, every command and option of the
//! grammar with its page (`cargo xtask validate manual`);
//! what atomos adds to mdBook's theme seen in a browser (Q-503); the pages
//! the build generates read by Vale ([`crate::style::generated`]); and the
//! website (§8b) built with the manual the check built -- its first build,
//! copied rather than built a third time -- and dated by the revision the
//! run stated. The build checks its own output: every link and anchor
//! followed, nothing loaded from another site, every asset loaded, each
//! page's headings, title, description, canonical address, images' text and
//! links' words. No `--draft`: a figure not measured yet fails it, as it
//! would fail a publication.
//!
//! Graphviz and Chromium are the CI's (`ci/tools.tsv`), as Vale is: the
//! run's preflight asks for them before this job starts.
//!
//! Ported from the script's `check_manual` and `check_manual_in_a_browser`;
//! the manual's examples, which that function ran too, are a job of their
//! own ([`super::Job::ManualExamples`]).

use std::path::Path;
use std::time::{Duration, SystemTime};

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

/// The file `cargo xtask validate manual` marks the manual it built with,
/// whose time says when it built it.
const MARK: &str = ".atomos-manual-build";

/// What the browser's check is to look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Built {
    /// No manual was built where it looks.
    Unbuilt,
    /// The manual there was built before this run's check: a build an
    /// earlier run left, where this run's check built nothing.
    Stale,
    /// The manual this run's check built.
    Fresh,
}

/// What the directory `built` holds, its mark's time `marked` in seconds
/// since the epoch -- nought where it has none -- for a check started at
/// `since`, in seconds since the epoch: the browser looks only at what the
/// check built, and only once it did. Whole seconds, as the script
/// compared them.
#[must_use]
pub fn built(is_directory: bool, marked: u64, since: u64) -> Built {
    if !is_directory {
        Built::Unbuilt
    } else if marked < since {
        Built::Stale
    } else {
        Built::Fresh
    }
}

/// Seconds since the epoch of `time`, nought before it.
fn seconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The job.
pub fn run(setting: &Setting, said: &mut Said) {
    if !setting.root.join(BOOK).is_file() {
        said.missing(BOOK, "the manual's check");
        return;
    }
    // The target directory as cargo states it -- the configuration may have
    // put it anywhere -- given to the task as CARGO_TARGET_DIR, so that it
    // writes where this job reads, whatever cargo's layout below it.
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

/// The manual built twice and checked by its task into `target`, and what
/// it built seen in a browser; then its generated pages read and the
/// website built ([`published`]) -- in a job asked to end, each program
/// after is ended as it starts ([`Said::ran`]), and the job comes out
/// cancelled whatever they say. The browser
/// looks at what the check built, and only once it did: a step skipped
/// returns as one passed, and a build left by an earlier run is refused by
/// its time.
fn checked(setting: &Setting, said: &mut Said, target: &Path) {
    let since = seconds(SystemTime::now());
    let checking = setting
        .cargo(["xtask", "validate", "manual"])
        .env("CARGO_TARGET_DIR", target);
    let Some(checked) = said.ran("the manual, checked", &checking, BUILT_WITHIN) else {
        return;
    };
    said.shown(&checked);
    let first = target.join("manual/check/first");
    if checked.exit.success() {
        said.note("the manual, checked passed");
        let browser = setting
            .program("python3")
            .arg("-I")
            .arg(setting.root.join("ci/manual-layout.py"))
            .arg(&first);
        looked(setting, said, (&first, since), &browser);
    } else {
        said.fail("the manual, checked failed");
    }
    published(setting, said, target, &first);
}

/// What the build generates into `target` -- the command reference from
/// the program's help, the glossary from the terminology -- is the
/// manual's prose as much as src/ is, and `check` wrote it there: read in
/// the manual's style; then the website built with the manual the check
/// built into `first`, dated by the revision the run stated.
fn published(setting: &Setting, said: &mut Said, target: &Path, first: &Path) {
    let generated = target.join("manual/check/generated");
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
    site(setting, said, target, first);
}

/// The website, built into `target` with the manual the check built into
/// `first`, and its output checked by the build.
fn site(setting: &Setting, said: &mut Said, target: &Path, first: &Path) {
    let Some(date) = setting.variable("ATOMOS_COMMIT_DATE") else {
        said.fail("the website: the run stated no revision to date it by (decision 0068)");
        return;
    };
    let site = setting
        .cargo(["xtask", "build", "site", "--into"])
        .arg(target.join("site/check"))
        .arg("--manual")
        .arg(first)
        .args(["--date", date])
        .env("CARGO_TARGET_DIR", target);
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

/// What atomos adds to mdBook's theme, seen in a browser (Q-503) by
/// `browser`, in the manual the check built into `first` at or after
/// `since`, seconds since the epoch, as its mark's time says: the width by
/// mdBook's one variable, nothing under the page-turn arrows with the
/// search open, in each of the five themes and without scripts, and every
/// label of a diagram within its box. Without the build the manual is not
/// checked whole, and that is a failure, not a skip.
fn looked(setting: &Setting, said: &mut Said, (first, since): (&Path, u64), browser: &Program) {
    let shown = first
        .strip_prefix(&setting.root)
        .unwrap_or(first)
        .display()
        .to_string();
    let marked = std::fs::metadata(first.join(MARK))
        .and_then(|mark| mark.modified())
        .map_or(0, seconds);
    match built(first.is_dir(), marked, since) {
        Built::Unbuilt => said.missing(&shown, "the manual's check in a browser"),
        Built::Stale => {
            said.fail(&format!(
                "the manual's check in a browser: {shown} was built before this run's check, \
                 which built nothing (\u{a7}8a)"
            ));
            said.action(
                "its build is not measured as this one's; the check's own failure or skip is above",
            );
        }
        Built::Fresh => {
            let Some(answer) = said.ran("the manual in a browser", browser, LOOKED_WITHIN) else {
                return;
            };
            said.shown(&answer);
            if answer.exit.success() {
                said.note("the manual's width, arrows and diagrams held in a browser");
            } else {
                said.fail("the manual's width, arrows or diagrams do not hold in a browser (\u{a7}8a, Q-503)");
                said.action(
                    "each view that broke is named above; mend manual/theme/ or the diagram",
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    mod browser {
        use super::super::super::Said;
        use super::super::super::tests::{ended, setting};
        use super::super::{Built, built, looked};
        use crate::process::Program;
        use crate::run::Outcome;

        /// Verifies: REQ-CI-6161. Technique: breaker -- the script's two
        /// rows of `check_manual_in_a_browser`, `breaker_manual_browser_unbuilt`
        /// (the review of 2026-12-21, finding 4: it once looked only where
        /// a directory was, and passed in silence where none was) and
        /// `breaker_manual_browser_stale` (a build an earlier run left,
        /// once measured as this one's). Oracle: each row's words, said as
        /// a failure; and a build marked at or after the check's start is
        /// looked at.
        #[test]
        fn the_browser_looks_only_at_what_this_run_s_check_built() {
            assert_eq!(built(false, 0, 100), Built::Unbuilt);
            assert_eq!(built(true, 1, 100), Built::Stale);
            assert_eq!(built(true, 0, 100), Built::Stale);
            assert_eq!(built(true, 100, 100), Built::Fresh);
            assert_eq!(built(true, 101, 100), Built::Fresh);
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let log = root.join("log");
            let setting = setting(root, &root.join("cargo"), &[]);
            let browser = Program::new(root.join("no-browser"));
            let first = root.join("target/manual/check/first");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            looked(&setting, &mut said, (&first, 100), &browser);
            let (outcome, _) = ended(said, root, &log);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("target/manual/check/first is not there")),
                "{outcome:?}"
            );
            std::fs::create_dir_all(&first).expect("made");
            let mark = std::fs::File::create(first.join(".atomos-manual-build")).expect("made");
            mark.set_modified(std::time::SystemTime::UNIX_EPOCH)
                .expect("dated");
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            looked(&setting, &mut said, (&first, 100), &browser);
            let (outcome, _) = ended(said, root, &log);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.contains("was built before this run's check, which built nothing")),
                "{outcome:?}"
            );
            // Built by this run's check, and a browser that cannot start.
            let mut said = Said::new(std::fs::File::create(&log).expect("made"));
            looked(&setting, &mut said, (&first, 0), &browser);
            let (outcome, _) = ended(said, root, &log);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the manual in a browser: ")),
                "{outcome:?}"
            );
        }
    }

    mod job {
        use std::path::Path;

        use super::super::super::Job;
        use super::super::super::tests::{program, ran, setting};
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
        }

        /// The cargo of a run of the job in `root`: one that names
        /// `target` its target directory; whose manual check builds the
        /// manual and its generated pages, marked, and ends with `checked`
        /// -- none where it fails -- and whose website build ends with
        /// `published`; each of whose steps `unstarting` names leaves the
        /// steps after it unstartable.
        fn cargo(root: &Path, target: &Path, (checked, published): (i32, i32), unstarting: &str) {
            let gone = |step: &str| {
                if step == unstarting {
                    "chmod a-x \"$0\"; "
                } else {
                    ""
                }
            };
            let built = if checked == 0 {
                "mkdir -p \"$CARGO_TARGET_DIR/manual/check/first\" \
                 \"$CARGO_TARGET_DIR/manual/check/generated\" && touch \
                 \"$CARGO_TARGET_DIR/manual/check/first/.atomos-manual-build\"; "
            } else {
                ""
            };
            atomos_testkit::executable::write(
                root.join("cargo"),
                format!(
                    "#!/bin/sh\ncase \"$1 $2\" in\n\
                     metadata*) {}echo '{{\"target_directory\":\"{}\"}}' ;;\n\
                     'xtask validate') {}{built}echo checked; exit {checked} ;;\n\
                     'xtask build') echo \"site $*\"; exit {published} ;;\n\
                     esac\n",
                    gone("metadata"),
                    target.display(),
                    gone("check"),
                ),
                0o755,
            );
        }

        /// Verifies: REQ-CI-6161. Technique: partition of the job's steps'
        /// answers -- each passing, the diagrams not drawn and not there,
        /// the check failing and not starting, the browser and the website
        /// failing, the website not starting, no revision stated. Oracle:
        /// the script's `check_manual`: each step in its order, each
        /// failure in its words, the diagrams' failure ending the job
        /// before the manual is built, the generated pages read by Vale,
        /// whose configuration the test's tree has not -- a failure, never
        /// a pass -- and the website dated by the revision the run stated.
        #[test]
        fn each_step_of_the_manual_is_said_in_the_script_s_order() {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path();
            let target = root.join("target");
            std::fs::create_dir_all(root.join("manual")).expect("made");
            std::fs::create_dir_all(root.join("ci")).expect("made");
            std::fs::write(root.join("manual/book.toml"), "").expect("written");
            let diagrams = root.join("ci/manual-diagrams.sh");
            let layout = |status: i32| {
                std::fs::write(
                    root.join("ci/manual-layout.py"),
                    format!("import sys\nprint('looked')\nsys.exit({status})\n"),
                )
                .expect("written");
            };
            let dated = setting(
                root,
                &root.join("cargo"),
                &[("ATOMOS_COMMIT_DATE", "2026-12-29")],
            );
            program(&diagrams, "drawn\n", "", 0);
            layout(0);
            cargo(root, &target, (0, 0), "");
            let (outcome, log) = ran(Job::Manual, &dated);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("manual/.vale.ini is not there")),
                "{outcome:?}: {log}"
            );
            let site = format!(
                "site xtask build site --into {} --manual {} --date 2026-12-29",
                target.join("site/check").display(),
                target.join("manual/check/first").display()
            );
            let steps: Vec<&str> = log.lines().collect();
            assert_eq!(
                steps,
                [
                    "drawn",
                    "checked",
                    "        the manual, checked passed",
                    "looked",
                    "        the manual's width, arrows and diagrams held in a browser",
                    "  FAIL  manual/.vale.ini is not there, and the manual style's check reads it: \
                     a check with nothing to read holds nothing (\u{a7}10)",
                    site.as_str(),
                    "        the website, built and its output checked passed",
                ]
            );
            // The browser and the website failing.
            layout(1);
            cargo(root, &target, (0, 1), "");
            let (outcome, log) = ran(Job::Manual, &dated);
            assert_eq!(outcome, Outcome::Failed("3 finding(s)".to_owned()), "{log}");
            assert!(
                log.contains(
                    "  FAIL  the manual's width, arrows or diagrams do not hold in a browser"
                ) && log.contains("  FAIL  the website, built and its output checked failed"),
                "{log}"
            );
            // A check that fails builds nothing; and a run that stated no
            // revision dates no website.
            cargo(root, &target, (1, 0), "");
            std::fs::remove_dir_all(&target).expect("removed");
            let undated = setting(root, &root.join("cargo"), &[]);
            let (outcome, log) = ran(Job::Manual, &undated);
            assert_eq!(outcome, Outcome::Failed("3 finding(s)".to_owned()), "{log}");
            assert!(
                log.contains("  FAIL  the manual, checked failed\n")
                    && log.contains("  FAIL  the manual's generated pages: not where cargo xtask validate manual writes them")
                    && log.ends_with("  FAIL  the website: the run stated no revision to date it by (decision 0068)\n"),
                "{log}"
            );
            // A website build that cannot start.
            layout(0);
            cargo(root, &target, (0, 0), "check");
            let (outcome, log) = ran(Job::Manual, &dated);
            assert_eq!(outcome, Outcome::Failed("2 finding(s)".to_owned()), "{log}");
            assert!(
                log.contains("  FAIL  the website, built and its output checked: "),
                "{log}"
            );
            // A check that cannot start ends the job.
            cargo(root, &target, (0, 0), "metadata");
            let (outcome, _) = ran(Job::Manual, &dated);
            assert!(
                matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the manual, checked: ")),
                "{outcome:?}"
            );
            // Diagrams that do not draw end it before the manual is built.
            cargo(root, &target, (0, 0), "");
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
