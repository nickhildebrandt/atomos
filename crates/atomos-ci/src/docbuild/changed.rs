// SPDX-License-Identifier: Apache-2.0

//! The rustdoc stage's one job (roadmap M0.344, workway-r30-2): the packages a
//! change edits documented, every warning of rustdoc's an error, started with
//! the stages that build -- a broken or private link in what a block wrote is
//! then a run's red in its first minutes (3 min 07 s for the block
//! stage2split's own), where the workspace's documentation, the docbuild
//! stage's last job, says it after half an hour (37 of a day's block runs,
//! workway-r30). A package is edited where a path the change made differ from
//! its base -- changed, added, removed or moved, or a file Git does not track
//! yet -- lies in it, the deepest where packages nest: a first answer's
//! distance 0 ([`crate::first_answer::owner`]), against the base the run hands
//! every job that compares ([`crate::base`]). A change that edits no package --
//! a page of `docs/`, the workspace's manifest -- documents nothing here, and
//! the docbuild stage documents every package whatever the change: no check is
//! run less.
//!
//! It documents with the docbuild stage's configuration, in a directory of
//! its own ([`crate::plan::RUSTDOC_EDITED`]), beside the stages that build
//! in cargo's target directory rather than before them: on a block of a
//! line, whose base is develop's tip, a change edits most of the workspace,
//! and its documentation held the target directory for a quarter of an hour
//! before the contract could start.

use std::collections::BTreeSet;
use std::path::Path;

use super::{Said, Setting};
use crate::first_answer::Member;
use crate::process::Program;

/// What the job is said as.
const WHAT: &str = "the packages the change edits";

/// The job.
pub fn run(setting: &Setting, said: &mut Said) {
    let Some((base, packages)) = edited(setting, said) else {
        return;
    };
    if packages.is_empty() {
        said.note(&format!(
            "no package is edited since {base}: the docbuild stage documents every package"
        ));
        return;
    }
    said.note(&format!(
        "{} package(s) edited since {base}: {}",
        packages.len(),
        packages.join(" ")
    ));
    super::documented(
        setting,
        said,
        packages.iter().flat_map(|package| ["-p", package.as_str()]),
    );
}

/// The change's base, as the run handed it or as Git's history says it,
/// and the packages of the workspace a path it changed since then lies in,
/// in Cargo's order of the members: none, each failure said, where the
/// base, the change or the members could not be read.
fn edited(setting: &Setting, said: &mut Said) -> Option<(String, Vec<String>)> {
    let base = crate::base::resolved(&setting.root, setting.variable(crate::base::VARIABLE))
        .map_err(|baseless| said.fail(&format!("{WHAT}: {}", atomos_error::said(&baseless))))
        .ok()?;
    let compared = base.compared();
    let changed = crate::repository::changed(&setting.root, compared)
        .map_err(|unread| said.fail(&format!("{WHAT}: {}", atomos_error::said(&unread))))
        .ok()?;
    // Cargo names the members' manifests by the real path, which a root
    // reached through a link is not.
    let root = std::fs::canonicalize(&setting.root).unwrap_or_else(|_| setting.root.clone());
    let packages = owners(&root, &setting.cargo, &changed)
        .map_err(|unread| said.fail(&format!("{WHAT}: {}", atomos_error::said(&unread))))
        .ok()?;
    let since = base.commit().map_or_else(
        || "nothing".to_owned(),
        |commit| commit.get(..12).unwrap_or(commit).to_owned(),
    );
    Some((since, packages))
}

atomos_error::error! {
    /// Why the packages a change edits could not be told.
    #[derive(Debug)]
    enum Unowned {
        /// Cargo could not say the workspace's members.
        #[error(transparent)]
        Members(#[from] crate::deps::metadata::Error),
        /// Cargo named members, none of them below the checkout: a change's
        /// paths would lie in none, and it would pass unread.
        #[error("cargo metadata names no member below {}", root.display())]
        Outside {
            /// The checkout's root, as the job read it.
            root: std::path::PathBuf,
        },
    }
}

/// The members of the workspace at `root`, as `cargo` says them, that a
/// path of `changed` lies in, in Cargo's order, each once.
fn owners(root: &Path, cargo: &Program, changed: &[String]) -> Result<Vec<String>, Unowned> {
    let found = crate::deps::metadata::members(root, "the workspace", cargo)?;
    let members = crate::first_answer::members(&found, root);
    if !members.is_empty() && members.iter().all(|member| member.directory.is_empty()) {
        return Err(Unowned::Outside {
            root: root.to_path_buf(),
        });
    }
    Ok(edited_in(&members, changed, &mut |path| {
        crate::first_answer::owner(path, &members).map(|member| member.name.clone())
    }))
}

/// The names of `members` that `owner` says a path of `changed` lies in,
/// in the members' order, each once: each path asked of `owner` once, so
/// that the cost grows with the paths times the members `owner` looks
/// through, not with the members again -- a block of a line changes
/// thousands of paths of some 450 members.
fn edited_in(
    members: &[Member],
    changed: &[String],
    owner: &mut dyn FnMut(&str) -> Option<String>,
) -> Vec<String> {
    let edited: BTreeSet<String> = changed.iter().filter_map(|path| owner(path)).collect();
    members
        .iter()
        .filter(|member| edited.contains(&member.name))
        .map(|member| member.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::super::Job;
    use super::super::tests::{ran, setting};
    use crate::run::Outcome;

    /// `arguments` asked of Git in `root`, which must agree.
    fn git(root: &Path, arguments: &[&str]) {
        crate::repository::asked(root, arguments, None)
            .unwrap_or_else(|error| panic!("git {arguments:?}: {}", atomos_error::said(&error)));
    }

    /// A workspace in `root` of three members -- `a`, and `b` with `c`
    /// nested in its directory -- committed, and a cargo whose metadata
    /// names them and whose `doc` says what it was asked and ends with
    /// `status`.
    fn workspace(root: &Path, status: i32) {
        for (directory, name) in [("a", "a"), ("b", "b"), ("b/c", "c")] {
            std::fs::create_dir_all(root.join(directory).join("src")).expect("made");
            std::fs::write(
                root.join(directory).join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\n"),
            )
            .expect("written");
            std::fs::write(root.join(directory).join("src/lib.rs"), "//! A crate.\n")
                .expect("written");
        }
        std::fs::write(root.join("README.md"), "A workspace.\n").expect("written");
        let root_said = root.display();
        let package = |name: &str, directory: &str| {
            format!(
                "{{\"name\":\"{name}\",\"id\":\"{name}\",\"version\":\"0.1.0\",\"source\":null,\"manifest_path\":\"{root_said}/{directory}/Cargo.toml\",\"dependencies\":[],\"targets\":[]}}"
            )
        };
        let metadata = format!(
            "{{\"packages\":[{},{},{}],\"workspace_members\":[\"a\",\"b\",\"c\"],\"workspace_root\":\"{root_said}\",\"target_directory\":\"{root_said}/target\"}}",
            package("a", "a"),
            package("b", "b"),
            package("c", "b/c"),
        );
        std::fs::write(root.join("metadata.json"), metadata).expect("written");
        atomos_testkit::executable::write(
            root.join("cargo.sh"),
            format!(
                "#!/bin/sh\ncase \"$1\" in\nmetadata) cat '{root_said}/metadata.json' ;;\n\
                 doc) echo \"$*\"; exit {status} ;;\nesac\n"
            ),
            0o755,
        );
        git(root, &["init", "--quiet", "--initial-branch=develop"]);
        git(root, &["add", "."]);
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "base",
            ],
        );
    }

    /// Verifies: REQ-CI-6265. Technique: partition of a change -- the
    /// first commit, whose base is nothing; no package edited since the
    /// base the run hands; a file of one changed, a file of a package
    /// nested in another's directory added and not tracked, a change out
    /// of every package beside them; a file moved from one package to
    /// another, removed from the one -- and of cargo's answer. Oracle:
    /// specification (docs/ci.md, "rustdoc"): each package a changed path
    /// lies in, the deepest where packages nest, documented once, in
    /// Cargo's order, with the docbuild stage's configuration -- every
    /// package where nothing is before the change; nothing documented, and
    /// a pass, where no package is edited; cargo's failure the job's.
    #[test]
    fn the_packages_a_change_edits_are_documented_and_no_other() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root, 0);
        let first = setting(root, &root.join("cargo.sh"), &[]);
        let (outcome, log) = ran(Job::Changed, &first);
        assert_eq!(outcome, Outcome::Passed, "{log}");
        assert!(
            log.contains(" package(s) edited since nothing: a b c\n"),
            "{log}"
        );
        let setting = setting(
            root,
            &root.join("cargo.sh"),
            &[("ATOMOS_AFFECTED_BASE", "HEAD")],
        );
        let (outcome, log) = ran(Job::Changed, &setting);
        assert_eq!(outcome, Outcome::Passed, "{log}");
        assert!(
            log.contains("no package is edited since ")
                && log.ends_with(": the docbuild stage documents every package\n"),
            "{log}"
        );
        std::fs::write(root.join("a/src/lib.rs"), "//! A crate, edited.\n").expect("written");
        std::fs::write(root.join("b/c/src/more.rs"), "//! More.\n").expect("written");
        std::fs::write(root.join("README.md"), "A workspace, edited.\n").expect("written");
        let (outcome, log) = ran(Job::Changed, &setting);
        assert_eq!(outcome, Outcome::Passed, "{log}");
        let lines: Vec<&str> = log.lines().collect();
        assert!(
            lines[0].starts_with("        2 package(s) edited since ")
                && lines[0].ends_with(": a c"),
            "{log}"
        );
        assert_eq!(
            lines[1..],
            [
                "doc -p a -p c --no-deps --config \
                 target.x86_64-unknown-linux-gnu.rustdocflags=[\"-Dwarnings\"]",
                "        cargo doc passed"
            ]
        );
        let moved = tempfile::tempdir().expect("a directory of the test's own");
        workspace(moved.path(), 0);
        // Moved as Git sees a move: the one path gone, the other new.
        std::fs::remove_file(moved.path().join("a/src/lib.rs")).expect("removed");
        std::fs::write(moved.path().join("b/src/moved.rs"), "//! A crate.\n").expect("written");
        let handed = super::super::tests::setting(
            moved.path(),
            &moved.path().join("cargo.sh"),
            &[("ATOMOS_AFFECTED_BASE", "HEAD")],
        );
        let (outcome, log) = ran(Job::Changed, &handed);
        assert_eq!(outcome, Outcome::Passed, "{log}");
        assert!(log.contains(" 2 package(s) edited since "), "{log}");
        assert!(log.contains("doc -p a -p b --no-deps "), "{log}");
        workspace_cargo_fails(root);
        assert_eq!(
            ran(Job::Changed, &setting).0,
            Outcome::Failed("cargo doc failed".to_owned())
        );
    }

    /// The cargo of [`workspace`] in `root`, its `doc` failing.
    fn workspace_cargo_fails(root: &Path) {
        let script = std::fs::read_to_string(root.join("cargo.sh")).expect("read");
        atomos_testkit::executable::write(
            root.join("cargo.sh"),
            script.replace("exit 0", "exit 101"),
            0o755,
        );
    }

    /// Verifies: REQ-CI-6265. Technique: partition of what cannot be read
    /// -- a base that is no commit, a change Git cannot list, a cargo that
    /// names no members, members none of which lies below the checkout.
    /// Oracle: specification: each a failure naming the job's question and
    /// why, never a pass that documented nothing.
    #[test]
    fn a_change_that_cannot_be_read_fails_the_job() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        workspace(root, 0);
        let unknown = setting(
            root,
            &root.join("cargo.sh"),
            &[("ATOMOS_AFFECTED_BASE", "no-such-commit")],
        );
        let (outcome, _) = ran(Job::Changed, &unknown);
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the packages the change edits: ATOMOS_AFFECTED_BASE names no-such-commit")),
            "{outcome:?}"
        );
        let unlisted = tempfile::tempdir().expect("a directory of the test's own");
        workspace(unlisted.path(), 0);
        // The index Git compares the tree through, broken: the base is a
        // commit, but what changed since it cannot be said.
        std::fs::write(unlisted.path().join(".git/index"), "broken\n").expect("written");
        let (outcome, _) = ran(
            Job::Changed,
            &setting(
                unlisted.path(),
                &unlisted.path().join("cargo.sh"),
                &[("ATOMOS_AFFECTED_BASE", "HEAD")],
            ),
        );
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the packages the change edits: ") && why.contains(" failed: ") && why.contains("index")),
            "{outcome:?}"
        );
        let unnamed = setting(root, &root.join("no-cargo"), &[]);
        let (outcome, _) = ran(Job::Changed, &unnamed);
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the packages the change edits: cargo metadata could not be asked")),
            "{outcome:?}"
        );
        let metadata = std::fs::read_to_string(root.join("metadata.json")).expect("read");
        std::fs::write(
            root.join("metadata.json"),
            metadata.replace(&format!("\"{}/", root.display()), "\"/elsewhere/"),
        )
        .expect("written");
        let (outcome, _) = ran(Job::Changed, &setting(root, &root.join("cargo.sh"), &[]));
        assert_eq!(
            outcome,
            Outcome::Failed(format!(
                "the packages the change edits: cargo metadata names no member below {}",
                std::fs::canonicalize(root).expect("a real path").display()
            ))
        );
    }

    /// Verifies: REQ-CI-6265. Technique: partition of the paths -- in a
    /// member, in a member nested in another's directory, in none, several
    /// in one member -- and a count of the owner's lookups. Oracle:
    /// specification (docs/ci.md, "rustdoc"): each member a path lies in,
    /// the deepest where members nest, once and in the members' order; each
    /// path looked up once, whatever the number of members -- a lookup per
    /// member and path made a block of a line's thousands of paths over
    /// some 450 members cost about 10^9 comparisons before cargo started.
    #[test]
    fn each_path_is_looked_up_once_and_each_member_said_once() {
        let member = |name: &str, directory: &str| crate::first_answer::Member {
            name: name.to_owned(),
            directory: directory.to_owned(),
            uses: std::collections::BTreeSet::new(),
            library: true,
        };
        let members = [
            member("a", "a"),
            member("b", "b"),
            member("c", "b/c"),
            member("d", "d"),
        ];
        let changed: Vec<String> = [
            "b/c/src/lib.rs",
            "a/src/lib.rs",
            "README.md",
            "a/Cargo.toml",
            "b/src/x.rs",
        ]
        .iter()
        .map(|path| (*path).to_owned())
        .collect();
        let mut asked = 0;
        let edited = super::edited_in(&members, &changed, &mut |path| {
            asked += 1;
            crate::first_answer::owner(path, &members).map(|owner| owner.name.clone())
        });
        assert_eq!(edited, ["a", "b", "c"]);
        assert_eq!(asked, changed.len());
    }
}
