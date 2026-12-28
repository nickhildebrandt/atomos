// SPDX-License-Identifier: Apache-2.0

//! A Git repository a test makes: the one way a test runs `git init`, its
//! repository's own configuration given Git's housekeeping off.
//!
//! **Why.** Git keeps a repository tidy by itself: a command that writes
//! objects -- `commit`, `merge`, `fetch`, `rebase` among them -- starts
//! `git maintenance run --auto` as it ends, detached from it
//! (`run_auto_maintenance`, git 2.47's `run-command.c`; `--detach` since
//! 2.46), and that program packs the loose objects once there are more
//! than `gc.auto` of them (6,700 by default; git-gc(1)). A test that
//! commits leaves it running after the test's own program has ended: the
//! commit-msg hook's test commits the whole workspace's 29,180 files into
//! a repository of its own, and train Y's coverage stage of 2026-12-27
//! failed its program with "the program left a process running as it
//! ended, ended now: git (... git maintenance run --auto --quiet
//! --detach)" (status 125, `atomos_ci::programs::stage`). A repository a
//! test makes asks no such program: its configuration sets
//! `maintenance.auto` false, which makes those commands start none
//! (git-config(1), "maintenance.auto"), and `gc.auto` 0, which makes `git
//! gc --auto` -- the same housekeeping, asked by a program the test runs --
//! do nothing (git-gc(1)). Set in the repository's own file, it holds for
//! every git that works in it, the test's and the program's under test
//! alike, however each is started.
//!
//! **One way.** Every test that makes a repository makes it here
//! ([`made`]), so that none is made without the two settings.

use std::path::Path;

use crate::run::Run;
use crate::timeout::Timeout;

/// The settings every repository a test makes is given, as `git config`
/// names them: Git's housekeeping, which would run on as a process of its
/// own after the command that started it, off.
pub const HOUSEKEEPING_OFF: [(&str, &str); 2] = [("maintenance.auto", "false"), ("gc.auto", "0")];

/// The variables of a repository a run may be inside -- a test run by a
/// Git hook is given them -- which would point `git` at that repository
/// instead of the test's.
const OUTER: [&str; 4] = [
    "GIT_DIR",
    "GIT_INDEX_FILE",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
];

/// A Git repository made in `directory`, an existing directory of the
/// test's own: `git init --quiet` there with `arguments` -- an initial
/// branch, `--bare`, a template, as git-init(1) takes them -- and
/// [`HOUSEKEEPING_OFF`] set in its configuration.
///
/// # Panics
///
/// Where `git` cannot be run or says it failed: a test's failure, with
/// what it said.
pub fn made(directory: &Path, arguments: &[&str]) {
    let init: Vec<&str> = ["init", "--quiet"]
        .into_iter()
        .chain(arguments.iter().copied())
        .collect();
    git(directory, &init);
    for (name, value) in HOUSEKEEPING_OFF {
        git(directory, &["config", name, value]);
    }
}

/// `git` with `arguments` in `directory`, none of [`OUTER`] passed on,
/// after it passed.
fn git(directory: &Path, arguments: &[&str]) {
    let mut run = Run::new("git")
        .args(arguments)
        .current_dir(directory)
        .timeout(Timeout::Start);
    for variable in OUTER {
        run = run.env_remove(variable);
    }
    let said = run.output().expect("git runs");
    assert!(
        said.status.success(),
        "git {arguments:?} in {}: {said:?}",
        directory.display()
    );
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{HOUSEKEEPING_OFF, made};
    use crate::run::Run;
    use crate::timeout::Timeout;

    /// What `git` with `arguments` printed in `directory`, given
    /// `environment`, after it passed.
    fn said(directory: &Path, arguments: &[&str], environment: &[(&str, &Path)]) -> String {
        let mut run = Run::new("git")
            .args(arguments)
            .current_dir(directory)
            .env("GIT_AUTHOR_NAME", "atomos")
            .env("GIT_AUTHOR_EMAIL", "tests@atomos.invalid")
            .env("GIT_COMMITTER_NAME", "atomos")
            .env("GIT_COMMITTER_EMAIL", "tests@atomos.invalid")
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(Timeout::Start);
        for (name, value) in environment {
            run = run.env(name, value);
        }
        let output = run.output().expect("git runs");
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// The programs a commit in `directory` started, by their command
    /// lines, as Git's own trace says it started them (`GIT_TRACE2_EVENT`,
    /// its `child_start` events).
    fn started_by_a_commit(directory: &Path) -> Vec<String> {
        std::fs::write(directory.join("file"), "text\n").expect("written");
        said(directory, &["add", "file"], &[]);
        let trace = directory.join("../trace.json");
        said(
            directory,
            &["commit", "--quiet", "--message", "a commit"],
            &[("GIT_TRACE2_EVENT", &trace)],
        );
        let started = std::fs::read_to_string(&trace)
            .expect("the trace")
            .lines()
            .filter(|line| line.contains(r#""event":"child_start""#))
            .map(|line| {
                line.split_once(r#""argv":"#)
                    .map_or(line, |(_, argv)| argv)
                    .to_owned()
            })
            .collect();
        std::fs::remove_file(&trace).expect("removed");
        started
    }

    /// Requirement (CONTRIBUTING §7, a test leaves no process behind): a
    /// repository a test makes starts none of Git's housekeeping after a
    /// command, where one made by `git init` alone starts it after every
    /// commit. Technique: state-based, a repository of each kind, a commit
    /// in each. Oracle: Git's own trace of the programs it started, and
    /// the repository's configuration as `git config` reads it back.
    #[test]
    fn a_repository_made_here_starts_none_of_git_s_housekeeping() {
        let scratch = tempfile::tempdir().expect("a directory");
        let plain = scratch.path().join("plain");
        let ours = scratch.path().join("ours");
        for directory in [&plain, &ours] {
            std::fs::create_dir(directory).expect("made");
        }
        said(&plain, &["init", "--quiet"], &[]);
        // Its housekeeping run to its end within the commit, never
        // detached from it: this test leaves no process behind either.
        said(&plain, &["config", "gc.autoDetach", "false"], &[]);
        made(&ours, &[]);
        let housekeeping = started_by_a_commit(&plain);
        assert_eq!(housekeeping.len(), 1, "{housekeeping:?}");
        assert!(
            housekeeping[0]
                .starts_with(r#"["git","maintenance","run","--auto","--quiet","--no-detach"]"#),
            "the cause, as git 2.47 has it: {housekeeping:?}"
        );
        assert_eq!(started_by_a_commit(&ours), Vec::<String>::new());
        for (name, value) in HOUSEKEEPING_OFF {
            assert_eq!(said(&ours, &["config", "--get", name], &[]).trim(), value);
        }
    }

    /// Requirement: `git init`'s own words are taken as it takes them, a
    /// bare repository's configuration given the same settings. Technique:
    /// example, an initial branch and a bare repository. Oracle: where Git
    /// says the branch and the repository's kind are, and its
    /// configuration.
    #[test]
    fn a_repository_made_here_takes_git_init_s_words() {
        let scratch = tempfile::tempdir().expect("a directory");
        let branched = scratch.path().join("branched");
        let bare = scratch.path().join("bare");
        for directory in [&branched, &bare] {
            std::fs::create_dir(directory).expect("made");
        }
        made(&branched, &["--initial-branch=develop"]);
        made(&bare, &["--bare"]);
        assert_eq!(
            said(&branched, &["symbolic-ref", "HEAD"], &[]).trim(),
            "refs/heads/develop"
        );
        assert_eq!(
            said(&bare, &["rev-parse", "--is-bare-repository"], &[]).trim(),
            "true"
        );
        for (name, value) in HOUSEKEEPING_OFF {
            assert_eq!(said(&bare, &["config", "--get", name], &[]).trim(), value);
        }
    }

    /// The variable that makes the test below its own inner run: the
    /// directory it makes its repository in.
    const INNER: &str = "ATOMOS_TESTKIT_REPOSITORY_INNER";

    /// Requirement: a test run inside another repository -- by a Git hook,
    /// which gives it `GIT_DIR` -- makes its repository where it says, and
    /// touches the other one not. Technique: fault injection, `GIT_DIR`
    /// naming another repository in the environment of this test's own
    /// program, run again as the inner run. Oracle: where Git finds the new
    /// repository, and the other's configuration unchanged.
    #[test]
    fn a_repository_is_made_where_the_test_says_whatever_repository_the_run_is_in() {
        if let Some(inner) = std::env::var_os(INNER) {
            made(Path::new(&inner), &[]);
            return;
        }
        let scratch = tempfile::tempdir().expect("a directory");
        let outer = scratch.path().join("outer");
        let inner = scratch.path().join("inner");
        for directory in [&outer, &inner] {
            std::fs::create_dir(directory).expect("made");
        }
        said(&outer, &["init", "--quiet"], &[]);
        let outer_git = outer.join(".git");
        let config = std::fs::read_to_string(outer_git.join("config")).expect("read");
        // As a hook's test sees it: the variable of the repository it runs in.
        let ran = Run::new(std::env::current_exe().expect("this test's program"))
            .args([
                "--exact",
                "repository::tests::a_repository_is_made_where_the_test_says_whatever_repository_the_run_is_in",
                "--quiet",
            ])
            .env("GIT_DIR", &outer_git)
            .env(INNER, &inner)
            .timeout(Timeout::Start)
            .output()
            .expect("ran");
        assert!(ran.status.success(), "{ran:?}");
        assert!(
            String::from_utf8_lossy(&ran.stdout).contains("1 passed"),
            "{ran:?}"
        );
        assert_eq!(
            std::fs::read_to_string(outer_git.join("config")).expect("read"),
            config
        );
        assert_eq!(
            said(&inner, &["rev-parse", "--absolute-git-dir"], &[]).trim(),
            inner.join(".git").display().to_string()
        );
    }
}
