// SPDX-License-Identifier: Apache-2.0

//! The apps whose look a change touched while their pictures stayed as
//! they were: the `affected` stage's job `looks` (REQ-CI-6148).
//!
//! The desktop machine's test holds every app's window to its picture,
//! `crates/atomos-cli/tests/golden/desktop/<program>.ppm.gz` ([`PICTURES`],
//! [`COMPARED_BY`]); it boots a machine, so the effect stage of stage 3
//! runs it, and stage 2's tests, L1 and L2, never draw a window there
//! (CONTRIBUTING §10). A change of an app's interface definitions, its
//! style sheet, icons or resources, landed with its picture as it was,
//! was found by the next look of a joint tip, a train later (the Archive
//! Manager's narrower Open of 2026-12-28).
//!
//! The job says each such app before: every app of the Desktop
//! ([`atomos_programs::desktop`], [`Role::App`]) whose data the change
//! touched -- what lies under its crate's `data/`, but its desktop entry
//! and its metainfo, which no window draws ([`UNDRAWN`]) -- or whose own
//! window tests' pictures it changed, the PNGs under its crate's
//! `tests/golden/`, the strongest sign that its window looks otherwise,
//! while its picture is not among the paths it changed, against the change's base
//! ([`crate::base`]), as [`crate::repository::changed`] reads a change.
//! It tells and never fails: a change of a definition may keep every
//! pixel, and the one judge of a picture is the test that draws it, which
//! the line names with the command that runs it. A change with no base
//! fails, as every job that compares with one does.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::File;
use std::path::Path;

use atomos_conformance::domains::in_crate;
use atomos_programs::{Program, Role};

use crate::run::Outcome;

/// Where every app's picture lies, from the repository's root: the app's
/// is `<it>/<program>.ppm.gz`.
pub const PICTURES: &str = "crates/atomos-cli/tests/golden/desktop";

/// The test that draws every app of the Desktop and holds its window to
/// its picture, by its name among atomos-cli's QEMU tests.
pub const COMPARED_BY: &str =
    "desktop_session::a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws";

/// The endings of the files of an app's data that no window of it draws:
/// its desktop entry, which a launcher and the shell read, and its
/// metainfo, which a software centre reads.
pub const UNDRAWN: [&str; 2] = [".desktop.in", ".metainfo.xml.in"];

/// An app whose look the change touched while its picture stayed as it
/// was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unpictured {
    /// The app: its program's name, its picture's too.
    pub app: &'static str,
    /// The files of its look the change touched, from the root, in order.
    pub touched: Vec<String>,
}

impl Unpictured {
    /// Its picture, from the root.
    #[must_use]
    pub fn picture(&self) -> String {
        picture_of(self.app)
    }
}

/// The picture of the app `app`, from the root.
fn picture_of(app: &str) -> String {
    format!("{PICTURES}/{app}.ppm.gz")
}

/// Whether `path`, from the root, is a file of the look of the app built
/// by `package`, whose crate's folder is its name wherever it lies
/// ([`in_crate`]): under its crate's `data/`, and none of [`UNDRAWN`]; or a
/// picture its own window tests hold its window to, a PNG under its
/// crate's `tests/golden/`.
fn drawn(path: &str, package: &str) -> bool {
    let Some(file) = in_crate(path)
        .filter(|krate| krate.folder == package)
        .map(|krate| krate.within)
    else {
        return false;
    };
    if let Some(data) = file.strip_prefix("data/") {
        return !UNDRAWN.iter().any(|ending| data.ends_with(ending));
    }
    file.strip_prefix("tests/golden/")
        .is_some_and(|golden| Path::new(golden).extension() == Some(OsStr::new("png")))
}

/// The apps of `apps` whose look the `changed` paths touch while their
/// picture is none of them, in the order of `apps`; a program that is no
/// app is passed over.
#[must_use]
pub fn unpictured<'a>(
    changed: &BTreeSet<String>,
    apps: impl IntoIterator<Item = &'a Program>,
) -> Vec<Unpictured> {
    apps.into_iter()
        .filter(|program| program.role == Role::App)
        .filter(|program| !changed.contains(&picture_of(program.name)))
        .filter_map(|program| {
            let touched: Vec<String> = changed
                .iter()
                .filter(|path| drawn(path, program.package))
                .cloned()
                .collect();
            (!touched.is_empty()).then_some(Unpictured {
                app: program.name,
                touched,
            })
        })
        .collect()
}

/// How many files of an app's look a line names; the rest are counted.
const NAMED: usize = 3;

/// The lines that tell `found`, of `apps` apps, against the base said
/// `since`: how many there are, and each app with the files of its look
/// the change touched, its picture and the command that holds its window
/// to it.
#[must_use]
pub fn told(found: &[Unpictured], apps: usize, since: &str) -> Vec<String> {
    let mut lines = vec![format!(
        "        the looks of the Desktop's {apps} app(s) against {since}: {} whose look the \
         change touched while its picture stayed as it was",
        found.len()
    )];
    for unpictured in found {
        let mut files = unpictured
            .touched
            .iter()
            .take(NAMED)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        if unpictured.touched.len() > NAMED {
            let _ = write!(files, " and {} more", unpictured.touched.len() - NAMED);
        }
        lines.push(format!(
            "  NOTE  {}: the change touched {files}, and not its picture {}",
            unpictured.app,
            unpictured.picture()
        ));
        lines.push(format!(
            "        \u{2192} hold its window to its picture, as the effect stage will: cargo \
             test --locked -p atomos-cli --features qemu --test qemu -- {COMPARED_BY} --exact; \
             where it says no pixel differs, nothing is to be done, and where the change of its \
             pixels is meant, the same run with ATOMOS_BLESS=1 writes the picture"
        ));
    }
    lines
}

/// The job: the apps of the Desktop whose look the change of the
/// repository at `root` touched while their pictures stayed as they were,
/// against the base `named` -- the one the run handed, or else Git's
/// history's -- told to `log`. Passes but where there is no base, or Git
/// cannot say the change.
#[must_use]
pub fn run(root: &Path, log: File, named: Option<&str>) -> Outcome {
    let (lines, outcome) = said(root, named, &atomos_programs::desktop());
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes of the Desktop's `apps`, and how the job comes out.
fn said(root: &Path, named: Option<&str>, apps: &[&Program]) -> (Vec<String>, Outcome) {
    let failed = |why: String, remedy: String| {
        (
            vec![
                format!("  FAIL  {why}"),
                format!("        \u{2192} {remedy}"),
            ],
            Outcome::Failed(why),
        )
    };
    let base = match crate::base::resolved(root, named) {
        Ok(base) => base,
        Err(baseless) => {
            return failed(
                format!("the apps' looks: {}", baseless.reported()),
                baseless.remedy(),
            );
        }
    };
    let changed = match crate::repository::changed(root, base.compared()) {
        Ok(changed) => changed.into_iter().collect::<BTreeSet<String>>(),
        Err(error) => {
            return failed(
                format!(
                    "the apps' looks: Git could not say the change since {base}: {}",
                    atomos_error::said(&error)
                ),
                "mend what Git says (git status says more)".to_owned(),
            );
        }
    };
    let count = apps
        .iter()
        .filter(|program| program.role == Role::App)
        .count();
    let found = unpictured(&changed, apps.iter().copied());
    (told(&found, count, &base.to_string()), Outcome::Passed)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use atomos_programs::{ARCHIVE_MANAGER, ARCHIVE_READER, CALCULATOR, Program};

    use super::{COMPARED_BY, PICTURES, Unpictured, drawn, run, said, told, unpictured};
    use crate::run::Outcome;

    /// The paths of `paths`, as a change reads them.
    fn changed(paths: &[&str]) -> BTreeSet<String> {
        paths.iter().map(|path| (*path).to_owned()).collect()
    }

    /// Verifies: REQ-CI-6148. Technique: partition -- an app's crate flat
    /// beneath `crates/`, in its component's folder and in a group's, a
    /// crate whose folder begins with its name, and a component's own
    /// `data/` beside it. Oracle: specification -- a file of an app's look
    /// is found wherever its crate lies (roadmap M3.82).
    #[test]
    fn an_app_s_look_is_found_wherever_its_crate_lies() {
        for (path, is) in [
            ("crates/atomos-alpha/data/ui/window.ui", true),
            (
                "crates/desktop/apps/clocks/atomos-alpha/data/style.css",
                true,
            ),
            (
                "crates/desktop/libraries/atomos-alpha/tests/golden/a/b.png",
                true,
            ),
            (
                "crates/desktop/libraries/atomos-alpha/tests/golden/a/b.txt",
                false,
            ),
            (
                "crates/desktop/apps/clocks/atomos-alpha/src/window.rs",
                false,
            ),
            (
                "crates/desktop/apps/clocks/atomos-alpha-other/data/style.css",
                false,
            ),
            ("crates/desktop/apps/clocks/data/style.css", false),
        ] {
            assert_eq!(drawn(path, "atomos-alpha"), is, "{path}");
        }
    }

    /// The two apps and a helper the cases draw from.
    const APPS: [&Program; 3] = [&ARCHIVE_MANAGER, &ARCHIVE_READER, &CALCULATOR];

    /// Verifies: REQ-CI-6148. Technique: partition -- a file of an app's
    /// look (an interface definition, its style sheet, an icon, a picture
    /// of its own window tests), one of its data no window draws (its
    /// desktop entry, its metainfo), its source, a golden of its tests that
    /// is no picture, a file of a helper's crate, and the app's picture
    /// changed with it or not. Oracle: specification -- an app is named where the
    /// change touched a file of its look and not its picture, with those
    /// files in order, and only then.
    #[test]
    fn an_app_is_named_where_its_look_changed_and_its_picture_did_not() {
        let window = "crates/atomos-archive-manager/data/ui/window.ui";
        let style = "crates/atomos-archive-manager/data/style.css";
        let tested = "crates/atomos-archive-manager/tests/golden/empty/narrowest.png";
        let undrawn = [
            "crates/atomos-archive-manager/data/de.ts13.atomos.ArchiveManager.desktop.in",
            "crates/atomos-archive-manager/data/de.ts13.atomos.ArchiveManager.metainfo.xml.in",
            "crates/atomos-archive-manager/src/window.rs",
            "crates/atomos-archive-manager/tests/golden/empty/tree.txt",
            "crates/atomos-archive-manager/tests/window/interaction.rs",
            "crates/atomos-archive-reader/data/ui/window.ui",
            "crates/atomos-archive-manager-other/data/ui/window.ui",
        ];
        assert_eq!(
            unpictured(&changed(&undrawn), APPS),
            Vec::<Unpictured>::new()
        );
        // Its own window tests' picture alone names it.
        let pictured = [&undrawn[..], &[tested]].concat();
        assert_eq!(
            unpictured(&changed(&pictured), APPS),
            [Unpictured {
                app: "atomos-archive-manager",
                touched: vec![tested.to_owned()],
            }]
        );
        let touched = [&pictured[..], &[style, window]].concat();
        assert_eq!(
            unpictured(&changed(&touched), APPS),
            [Unpictured {
                app: "atomos-archive-manager",
                touched: vec![style.to_owned(), window.to_owned(), tested.to_owned()],
            }]
        );
        let picture = format!("{PICTURES}/atomos-archive-manager.ppm.gz");
        let blessed = [&touched[..], &[picture.as_str()]].concat();
        assert_eq!(
            unpictured(&changed(&blessed), APPS),
            Vec::<Unpictured>::new()
        );
        // Each app for itself: the Calculator's icon, its picture as it
        // was, beside the Archive Manager's blessed change.
        let icon = "crates/atomos-calculator/data/icons/hicolor/scalable/apps/calculator.svg";
        let both = [&blessed[..], &[icon]].concat();
        assert_eq!(
            unpictured(&changed(&both), APPS),
            [Unpictured {
                app: "atomos-calculator",
                touched: vec![icon.to_owned()],
            }]
        );
    }

    /// Verifies: REQ-CI-6148. Technique: boundary -- no app named, and an
    /// app with as many files of its look as a line names and one more.
    /// Oracle: specification -- the count of apps, then for each its
    /// files, its picture and the command that holds its window to it,
    /// as a note that fails nothing.
    #[test]
    fn each_app_named_is_told_with_its_files_its_picture_and_its_test() {
        assert_eq!(
            told(&[], 10, "c0ffee"),
            [
                "        the looks of the Desktop's 10 app(s) against c0ffee: 0 whose look the \
                 change touched while its picture stayed as it was"
            ]
        );
        let files = |app: &str, count: usize| {
            (1..=count)
                .map(|file| format!("crates/{app}/data/ui/{file}.ui"))
                .collect::<Vec<_>>()
        };
        let command = format!(
            "        \u{2192} hold its window to its picture, as the effect stage will: cargo \
             test --locked -p atomos-cli --features qemu --test qemu -- {COMPARED_BY} --exact; \
             where it says no pixel differs, nothing is to be done, and where the change of its \
             pixels is meant, the same run with ATOMOS_BLESS=1 writes the picture"
        );
        let found = [
            Unpictured {
                app: "atomos-alpha",
                touched: files("atomos-alpha", 3),
            },
            Unpictured {
                app: "atomos-beta",
                touched: files("atomos-beta", 4),
            },
        ];
        let lines = told(&found, 10, "c0ffee");
        assert_eq!(
            lines,
            [
                "        the looks of the Desktop's 10 app(s) against c0ffee: 2 whose look the \
                 change touched while its picture stayed as it was"
                    .to_owned(),
                format!(
                    "  NOTE  atomos-alpha: the change touched crates/atomos-alpha/data/ui/1.ui, \
                     crates/atomos-alpha/data/ui/2.ui, crates/atomos-alpha/data/ui/3.ui, and \
                     not its picture {PICTURES}/atomos-alpha.ppm.gz"
                ),
                command.clone(),
                format!(
                    "  NOTE  atomos-beta: the change touched crates/atomos-beta/data/ui/1.ui, \
                     crates/atomos-beta/data/ui/2.ui, crates/atomos-beta/data/ui/3.ui and 1 \
                     more, and not its picture {PICTURES}/atomos-beta.ppm.gz"
                ),
                command,
            ]
        );
    }

    /// Git asked in `root`, which must agree.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_AUTHOR_NAME", "a")
            .env("GIT_AUTHOR_EMAIL", "a@a")
            .env("GIT_COMMITTER_NAME", "a")
            .env("GIT_COMMITTER_EMAIL", "a@a")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// `text` written to `path` under `root`.
    fn written(root: &Path, path: &str, text: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
    }

    /// Verifies: REQ-CI-6148. Technique: scenario -- a repository whose
    /// change since `develop` touched the Archive Manager's window and not
    /// its picture, then blessed it, and one with no base. Oracle:
    /// specification -- the job tells the app against the change's base
    /// and passes; it tells none once the picture changed too; and it
    /// fails, saying how to give one, where there is no base.
    #[test]
    fn the_job_tells_against_the_change_s_base_and_fails_without_one() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q", "-b", "develop"]);
        let window = "crates/atomos-archive-manager/data/ui/window.ui";
        let picture = format!("{PICTURES}/atomos-archive-manager.ppm.gz");
        written(root, window, "<interface/>\n");
        written(root, &picture, "a picture\n");
        git(root, &["add", "-A"]);
        git(root, &["commit", "-q", "-m", "first"]);
        git(root, &["switch", "-q", "-c", "block"]);
        written(root, window, "<interface><object/></interface>\n");
        git(root, &["commit", "-q", "-am", "narrower"]);
        let (lines, outcome) = said(root, None, &APPS);
        assert_eq!(outcome, Outcome::Passed);
        let parted = crate::base::resolved(root, None).expect("a base");
        assert_eq!(
            lines[0],
            format!(
                "        the looks of the Desktop's 2 app(s) against {parted}: 1 whose look the \
                 change touched while its picture stayed as it was"
            )
        );
        assert!(
            parted
                .to_string()
                .ends_with("where HEAD parts from develop"),
            "{parted}"
        );
        assert_eq!(
            lines[1],
            format!(
                "  NOTE  atomos-archive-manager: the change touched {window}, and not its \
                 picture {picture}"
            )
        );
        assert_eq!(lines.len(), 3, "{lines:?}");
        // Blessed, as the run that holds its window writes it.
        written(root, &picture, "another picture\n");
        let (lines, outcome) = said(root, None, &APPS);
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(lines.len(), 1, "{lines:?}");
        // No base: no develop to part from, and none named.
        git(root, &["branch", "-q", "-D", "develop"]);
        let (lines, outcome) = said(root, None, &APPS);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        assert!(
            lines[0].starts_with("  FAIL  the apps' looks: the change has no base"),
            "{lines:?}"
        );
        assert!(lines[1].contains("ATOMOS_AFFECTED_BASE"), "{lines:?}");
        // The job writes what it says to its log, and fails alike.
        let log = directory.path().join("looks.log");
        let outcome = run(root, std::fs::File::create(&log).expect("made"), None);
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        let logged = std::fs::read_to_string(&log).expect("read");
        assert!(
            logged.starts_with("  FAIL  the apps' looks: the change has no base"),
            "{logged}"
        );
    }
}
