// SPDX-License-Identifier: Apache-2.0

//! Where the change a run judges begins: its base (CONTRIBUTING §10,
//! REQ-CI-484, REQ-CI-654). The one resolver of every job that judges the
//! change since its base -- the rules over a change, the commit messages,
//! the secrets scan, atomos-openssl's binding, the affected tests, the
//! quarantine their judging honours and the crates the flakes stage
//! repeats -- whose answer is a commit and what it is, or the reason there
//! is none, never an empty comparison: a lint that found no base compared
//! the last commit alone and said "0" where the gate, given the block's
//! base, found new debt rows (three folds, 2026-12-24). The mutation stage
//! compares with `main` by design, a base of its own.
//!
//! The base is, in this order:
//!
//! - the commit [`VARIABLE`] names, one HEAD is built on;
//! - on a branch ahead of `develop`, the commit where the two part, so
//!   that a block's commits, or QA's stack of blocks, are judged whole;
//! - HEAD a commit of `develop`: HEAD where a tracked file has changes,
//!   staged or not, and where none has HEAD's parent -- the last commit's
//!   change -- so that a file Git does not track (an editor's, a build's)
//!   never hides the last commit;
//! - nothing, where there is nothing before: no commit yet, or HEAD
//!   `develop`'s first and no tracked file changed.
//!
//! Anything else has no base and fails, saying how to give one: a
//! repository without the branch `develop` (a clone holds it as a
//! remote's branch alone), a HEAD that shares no history with it, a
//! shallow history, a name that is no commit below HEAD. The history is
//! read as its commits are written, never as a replacement makes it.
//!
//! `cargo xtask base show` says the base a run would compare with (its `run`):
//! what a lane asks before its lint, and what the script's stages read
//! theirs from.

use std::path::Path;
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_output::Output;

use crate::repository::{self, asked};
use crate::task::{Misread, grammar, optional};

/// The variable that names the base: the caller's -- a gate's, a lane's
/// -- and the one the driver hands its jobs, the commit it resolved.
pub const VARIABLE: &str = "ATOMOS_AFFECTED_BASE";

/// The variable in which the gate names the commit whose own stage 1 the
/// coordination's run records hold green -- that exact commit judged as a
/// clean tree, every job passed (`pipeline.py green-base <tree> <commit>`)
/// -- where it is the base it hands in [`VARIABLE`]: what rustfmt and the
/// shipped programs' graphs judge a change against in the commit tier
/// where it names the run's base ([`crate::touched::based`]; the
/// coordinator's ruling D-R30-1 (d) of 2026-12-30). Absent, empty or
/// naming any other commit, they judge against develop's merge base.
pub const GREEN: &str = "ATOMOS_GREEN_BASE";

/// The variable in which the gate names a file of the findings the run's
/// base's own recorded stage 1 holds of the rules that judge file by file
/// (`atomos_ci::rules::Recorded`; the coordinator's ruling D-R42-1 (c) of
/// 2026-12-31): a finding the base holds as often does not fail the run,
/// where the file is the run's base's. Absent, every finding fails.
pub const FINDINGS: &str = "ATOMOS_BASE_FINDINGS";

/// The variable in which the gate names the commit of develop it found no
/// open red of `deps/shipped` for (open-reds.tsv): the shipped programs'
/// graphs stand on develop's merge base only where it names that very
/// commit, so that standing never hides a red develop's own run of the job
/// has (the coordinator's ruling of 2027-01-01 on manifestreads' review,
/// decision 1 (a)). Absent, empty or naming any other commit, every
/// program is judged unless the base is the one recorded green
/// ([`GREEN`]).
pub const SHIPPED_CLEAR: &str = "ATOMOS_SHIPPED_CLEAR";

/// What the gate hands a run of its base's own records: the base recorded
/// green ([`GREEN`]), the commit of develop clear of an open red of
/// `deps/shipped` ([`SHIPPED_CLEAR`]) and the file of the base's recorded
/// findings ([`FINDINGS`]); each none where its variable is absent or
/// empty.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Handed {
    /// The base recorded green.
    pub green: Option<String>,
    /// The commit of develop clear of an open red of `deps/shipped`.
    pub clear: Option<String>,
    /// The file of the base's recorded findings.
    pub findings: Option<std::path::PathBuf>,
}

impl Handed {
    /// What `variable` names, as the run's environment says it.
    #[must_use]
    pub fn of(variable: impl Fn(&str) -> Option<std::ffi::OsString>) -> Self {
        let named = |name: &str| variable(name).filter(|value| !value.is_empty());
        let text = |name: &str| named(name).map(|value| value.to_string_lossy().into_owned());
        Self {
            green: text(GREEN),
            clear: text(SHIPPED_CLEAR),
            findings: named(FINDINGS).map(std::path::PathBuf::from),
        }
    }
}

/// The branch a block parts from, as Git names it in full: never a tag or
/// a remote's branch of the same name.
const DEVELOP: &str = "refs/heads/develop";

/// Where a change begins: the object a comparison reads -- a commit, or
/// the empty tree where nothing is before -- and how it was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    /// The commit, or the empty tree.
    compared: String,
    /// How it was found.
    found: Found,
}

/// How a base was found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Found {
    /// Named in [`VARIABLE`], as it was written there.
    Named(String),
    /// Where HEAD parts from `develop`.
    Parted,
    /// HEAD, a commit of `develop`, a tracked file changed against it.
    Changed,
    /// HEAD's parent, HEAD a commit of `develop` and no tracked file
    /// changed.
    Committed,
    /// Nothing: the repository has no commit yet.
    Unborn,
    /// Nothing: HEAD is `develop`'s first commit, no tracked file changed.
    First,
}

impl Base {
    /// The commit the change begins at; none where nothing is before.
    #[must_use]
    pub fn commit(&self) -> Option<&str> {
        match self.found {
            Found::Unborn | Found::First => None,
            _ => Some(&self.compared),
        }
    }

    /// What a comparison of trees reads, `git diff <it>`: the commit, or
    /// the empty tree where nothing is before.
    #[must_use]
    pub fn compared(&self) -> &str {
        &self.compared
    }

    /// The commits of the change, as `git log` and `git rev-list` read a
    /// range: those since the commit, or every commit of HEAD where
    /// nothing is before; none where there is no commit yet.
    #[must_use]
    pub fn commits(&self) -> Option<String> {
        match self.found {
            Found::Unborn => None,
            Found::First => Some("HEAD".to_owned()),
            _ => Some(format!("{}..HEAD", self.compared)),
        }
    }

    /// Whether HEAD, in the repository at `root`, parts from `develop`: a
    /// branch ahead of it, a block's, rather than a commit of `develop`'s
    /// own -- stage 3's, whose base the last release names (REQ-CI-654).
    /// Git's history says it where the base was found there; a base
    /// named says nothing of HEAD, and `develop` is asked, HEAD parting
    /// where it is no commit of `develop`'s.
    ///
    /// # Errors
    ///
    /// [`Baseless::Unscoped`]: a base named in a repository without the
    /// branch `develop`, where whose commits they are cannot be known --
    /// never taken for `develop`'s, which would pass a block's share
    /// unseen; or Git could not answer.
    pub fn parts(&self, root: &Path) -> Result<bool, Baseless> {
        match self.found {
            Found::Parted => Ok(true),
            Found::Changed | Found::Committed | Found::Unborn | Found::First => Ok(false),
            Found::Named(_) => {
                let Some(develop) = commit_of(root, DEVELOP)? else {
                    return Err(Baseless::Unscoped);
                };
                let below = answered(
                    root,
                    &[
                        "--no-replace-objects",
                        "merge-base",
                        "--is-ancestor",
                        "HEAD",
                        &develop,
                    ],
                )?;
                Ok(below.is_none())
            }
        }
    }
}

impl std::fmt::Display for Base {
    /// The base said: its commit in full and what it is.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let compared = &self.compared;
        match &self.found {
            // Said neutrally: a caller's commit, or the one the driver
            // resolved and handed on, said once as the run began.
            Found::Named(name) if name == compared => {
                write!(formatter, "{compared}, as {VARIABLE} holds it")
            }
            Found::Named(name) => write!(formatter, "{compared}, {name} as {VARIABLE} names it"),
            Found::Parted => write!(formatter, "{compared}, where HEAD parts from develop"),
            Found::Changed => write!(
                formatter,
                "{compared}, HEAD: a commit of develop, its tracked files' changes against it"
            ),
            Found::Committed => write!(
                formatter,
                "{compared}, HEAD's parent: HEAD a commit of develop, no tracked file changed, \
                 the last commit's change"
            ),
            Found::Unborn => write!(
                formatter,
                "nothing: the repository has no commit yet, all the index holds is the change"
            ),
            Found::First => write!(
                formatter,
                "nothing: HEAD is develop's first commit, no tracked file changed, all of it is \
                 the change"
            ),
        }
    }
}

/// Why a change has no base.
#[derive(Debug, thiserror::Error)]
pub enum Baseless {
    /// The name given is no commit of the repository.
    #[error("{VARIABLE} names {0}, which is no commit of the repository")]
    Unknown(String),
    /// The commit named is not below HEAD: the commits between would read
    /// as changes undone.
    #[error(
        "{VARIABLE} names {name} ({commit}), which HEAD is not built on: the commits between \
         would be judged as changes undone"
    )]
    Aside {
        /// The name given.
        name: String,
        /// The commit it names.
        commit: String,
    },
    /// No name given, and no `develop` to part from.
    #[error("{VARIABLE} is not set, and the repository has no branch develop to part from")]
    Undeveloped,
    /// No name given, and HEAD shares no history with `develop`.
    #[error("{VARIABLE} is not set, and HEAD shares no history with develop")]
    Unrelated,
    /// A base named, and no `develop` to say whether HEAD parts from it:
    /// whether the change's commits are a block's own or `develop`'s is
    /// not known.
    #[error(
        "{VARIABLE} names the base, and the repository has no branch develop to say whether \
         HEAD parts from it: whether the commits are a block's own or develop's cannot be known"
    )]
    Unscoped,
    /// HEAD records a parent the repository does not hold.
    #[error(
        "HEAD records a parent the repository does not hold: a shallow clone, or a history \
         that is gone"
    )]
    Shallow,
    /// Git could not answer.
    #[error("Git could not say where the change begins")]
    Unasked(#[source] repository::Error),
}

impl Baseless {
    /// How the case is mended: a base given, or, where a base is given and
    /// the stage must still know whether HEAD parts from `develop`, the
    /// branch fetched.
    #[must_use]
    pub fn remedy(&self) -> String {
        match self {
            Self::Unknown(_) | Self::Aside { .. } => {
                format!("name in {VARIABLE} the commit the change begins at, one HEAD is built on")
            }
            Self::Undeveloped | Self::Unrelated => format!(
                "name in {VARIABLE} the commit the change begins at -- a lane's, the one its \
                 gate compares with -- or make develop a branch of the repository: git fetch \
                 <remote> develop:develop"
            ),
            Self::Shallow => {
                format!("fetch the history (git fetch --unshallow), or name the base in {VARIABLE}")
            }
            Self::Unscoped => "make develop a branch of the repository: git fetch <remote> \
                               develop:develop"
                .to_owned(),
            Self::Unasked(_) => format!(
                "mend what Git says above (git status says more), or name in {VARIABLE} a \
                 commit the repository holds"
            ),
        }
    }

    /// The reason and the remedy, as a run says them where there is no
    /// base.
    #[must_use]
    pub fn reported(&self) -> String {
        format!(
            "the change has no base to compare with: {}; {}",
            atomos_error::said(self),
            self.remedy()
        )
    }
}

/// `cargo xtask base show [--repository <DIRECTORY>]`: the change's base
/// of the repository named, the working directory's where none is, as a run
/// resolves it -- the one [`VARIABLE`] names, else Git's history's -- on
/// standard output, the object a comparison reads and, after a tab, the
/// base said; or why there is none and how to give one, and 1.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let root = optional::<std::path::PathBuf>(invocation, &grammar::REPOSITORY)?
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    Ok(shown(&root, output))
}

/// `base show`'s work, its words read: the base of the repository `root`.
fn shown(root: &Path, output: &Output) -> ExitCode {
    let named = std::env::var(VARIABLE).ok();
    match resolved(root, named.as_deref()) {
        Ok(base) => {
            output.answer(&told(&base));
            ExitCode::SUCCESS
        }
        Err(baseless) => {
            output.error(&baseless.reported());
            ExitCode::FAILURE
        }
    }
}

/// What `cargo xtask base show` says of `base`: the object a comparison reads
/// and the base said, a tab between, a line.
fn told(base: &Base) -> String {
    format!("{}\t{base}\n", base.compared())
}

/// The base of the change in the repository at `root`: the one `named`
/// names, where a name is given and not empty, or else the one Git's
/// history says (the module's order).
///
/// # Errors
///
/// [`Baseless`]: the module's cases without a base, or Git could not
/// answer.
pub fn resolved(root: &Path, named: Option<&str>) -> Result<Base, Baseless> {
    let head = commit_of(root, "HEAD")?;
    if let Some(name) = named.filter(|name| !name.is_empty()) {
        let commit = commit_of(root, name)?.ok_or_else(|| Baseless::Unknown(name.to_owned()))?;
        let below = match &head {
            Some(head) => answered(
                root,
                &[
                    "--no-replace-objects",
                    "merge-base",
                    "--is-ancestor",
                    &commit,
                    head,
                ],
            )?
            .is_some(),
            None => false,
        };
        if !below {
            return Err(Baseless::Aside {
                name: name.to_owned(),
                commit,
            });
        }
        return Ok(Base {
            compared: commit,
            found: Found::Named(name.to_owned()),
        });
    }
    let Some(head) = head else {
        return nothing(root, Found::Unborn);
    };
    let develop = commit_of(root, DEVELOP)?.ok_or(Baseless::Undeveloped)?;
    let parted = answered(
        root,
        &["--no-replace-objects", "merge-base", &head, &develop],
    )?
    .map(|said| String::from_utf8_lossy(&said).trim().to_owned())
    .ok_or(Baseless::Unrelated)?;
    if parted != head {
        return Ok(Base {
            compared: parted,
            found: Found::Parted,
        });
    }
    // A tracked file changed, staged or not; a file Git does not track is
    // no change of HEAD's and hides no commit.
    let changed = asked(
        root,
        &["status", "--porcelain", "--untracked-files=no"],
        None,
    )
    .map_err(Baseless::Unasked)?;
    if !changed.is_empty() {
        return Ok(Base {
            compared: head,
            found: Found::Changed,
        });
    }
    if let Some(parent) = commit_of(root, "HEAD~1")? {
        return Ok(Base {
            compared: parent,
            found: Found::Committed,
        });
    }
    // No parent to be found: the first commit, unless HEAD records one.
    let written = asked(
        root,
        &["--no-replace-objects", "cat-file", "commit", "HEAD"],
        None,
    )
    .map_err(Baseless::Unasked)?;
    let parented = written
        .split(|byte| *byte == b'\n')
        .take_while(|line| !line.is_empty())
        .any(|line| line.starts_with(b"parent "));
    if parented {
        return Err(Baseless::Shallow);
    }
    nothing(root, Found::First)
}

/// The base where nothing is before: the empty tree, in the repository's
/// own object format.
fn nothing(root: &Path, found: Found) -> Result<Base, Baseless> {
    let empty = asked(
        root,
        &["hash-object", "-t", "tree", "--stdin"],
        Some(Vec::new()),
    )
    .map_err(Baseless::Unasked)?;
    Ok(Base {
        compared: String::from_utf8_lossy(&empty).trim().to_owned(),
        found,
    })
}

/// The commit `revision` names in the repository at `root`, in full; none
/// where it names none.
///
/// # Errors
///
/// Git could not answer.
fn commit_of(root: &Path, revision: &str) -> Result<Option<String>, Baseless> {
    let commit = format!("{revision}^{{commit}}");
    Ok(answered(
        root,
        &[
            "--no-replace-objects",
            "rev-parse",
            "--verify",
            "--quiet",
            &commit,
        ],
    )?
    .map(|said| String::from_utf8_lossy(&said).trim().to_owned()))
}

/// What Git answers to `arguments` in `root`; none where it says no by
/// failing without a word -- `rev-parse --verify --quiet` of a name that
/// names nothing, `merge-base` of two histories that share none, its
/// `--is-ancestor` of a commit that is not one, `diff --quiet` of trees
/// that differ.
///
/// # Errors
///
/// Git could not be asked, or failed saying why: a repository it cannot
/// read is never a "no".
fn answered(root: &Path, arguments: &[&str]) -> Result<Option<Vec<u8>>, Baseless> {
    match asked(root, arguments, None) {
        Ok(said) => Ok(Some(said)),
        Err(repository::Error::Refused { said, .. }) if said.is_empty() => Ok(None),
        Err(error) => Err(Baseless::Unasked(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Baseless, Found, VARIABLE, resolved, told};

    /// Git asked in `root`, which must agree: what it said, trimmed.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = super::asked(root, arguments, None)
            .unwrap_or_else(|error| panic!("git {arguments:?}: {}", atomos_error::said(&error)));
        String::from_utf8_lossy(&said).trim().to_owned()
    }

    /// A commit of what is staged in `root`, by `message`.
    fn committed(root: &Path, message: &str) -> String {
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
                "--allow-empty",
                "-m",
                message,
            ],
        );
        git(root, &["rev-parse", "HEAD"])
    }

    /// Whether `object` is the empty tree of the repository at `root`.
    fn empty(root: &Path, object: &str) -> bool {
        git(root, &["cat-file", "-t", object]) == "tree"
            && git(root, &["ls-tree", object]).is_empty()
    }

    /// Verifies: REQ-CI-484, REQ-CI-654. Technique: state transition along
    /// develop's line -- no commit, develop's first, the tree changed,
    /// develop as committed, an older commit of it. Oracle: specification
    /// -- the module's order, each answer a commit and what it is, or
    /// nothing where nothing is before.
    #[test]
    fn on_develop_the_base_is_head_its_parent_or_nothing_before() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let base = |named: Option<&str>| resolved(root, named);
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        // No commit yet: nothing before, all of the index the change.
        std::fs::write(root.join("a"), "first").expect("written");
        git(root, &["add", "."]);
        let unborn = base(None).expect("a base");
        assert_eq!(&unborn.found, &Found::Unborn);
        assert_eq!(unborn.commit(), None);
        assert!(empty(root, unborn.compared()), "{unborn:?}");
        assert_eq!(unborn.commits(), None);
        assert_eq!(
            unborn.to_string(),
            "nothing: the repository has no commit yet, all the index holds is the change"
        );
        // A name given where HEAD names nothing: HEAD is no commit, and no
        // commit is below it.
        assert!(matches!(base(Some("HEAD")), Err(Baseless::Unknown(name)) if name == "HEAD"));
        let elsewhere = tempfile::tempdir().expect("a directory of the test's own");
        atomos_testkit::repository::made(elsewhere.path(), &["-b", "develop"]);
        let other = committed(elsewhere.path(), "elsewhere");
        let url = format!("file://{}", elsewhere.path().display());
        git(root, &["fetch", "-q", &url, "develop:refs/heads/other"]);
        assert!(matches!(
            base(Some(&other)),
            Err(Baseless::Aside { name, commit }) if name == other && commit == other
        ));
        // Develop's first commit, the tree unchanged: nothing before.
        let first = committed(root, "first");
        let at_first = base(None).expect("a base");
        assert_eq!(&at_first.found, &Found::First);
        assert_eq!(at_first.commit(), None);
        assert!(empty(root, at_first.compared()), "{at_first:?}");
        assert_eq!(at_first.commits().as_deref(), Some("HEAD"));
        assert_eq!(
            at_first.to_string(),
            "nothing: HEAD is develop's first commit, no tracked file changed, all of it is the \
             change"
        );
        // A file Git does not track changes nothing: still the start.
        std::fs::write(root.join("untracked"), "").expect("written");
        assert_eq!(&base(None).expect("a base").found, &Found::First);
        // A tracked file changed, staged or not: HEAD, a commit of develop.
        for staged in [false, true] {
            std::fs::write(root.join("a"), "changed").expect("written");
            if staged {
                git(root, &["add", "a"]);
            }
            let changed = base(None).expect("a base");
            assert_eq!(
                (&changed.found, changed.commit()),
                (&Found::Changed, Some(first.as_str()))
            );
            assert_eq!(
                changed.to_string(),
                format!(
                    "{first}, HEAD: a commit of develop, its tracked files' changes against it"
                )
            );
            git(root, &["checkout", "-q", "HEAD", "--", "a"]);
        }
        // Develop as committed: the last commit's change.
        committed(root, "second");
        let last = base(None).expect("a base");
        assert_eq!(
            (&last.found, last.commit()),
            (&Found::Committed, Some(first.as_str()))
        );
        assert_eq!(last.commits(), Some(format!("{first}..HEAD")));
        assert_eq!(
            last.to_string(),
            format!(
                "{first}, HEAD's parent: HEAD a commit of develop, no tracked file changed, the \
                 last commit's change"
            )
        );
        // An older commit of develop checked out is a commit of develop.
        git(root, &["checkout", "-q", "--detach", &first]);
        assert_eq!(&base(None).expect("a base").found, &Found::First);
    }

    /// Verifies: REQ-CI-484, REQ-CI-654. Technique: decision table over a
    /// branch's states -- ahead of develop, a name given below HEAD, aside,
    /// no commit, and empty, develop gone or a tag of its name, a history
    /// unrelated, no repository. Oracle: specification -- the module's
    /// order, each answer a commit and what it is, or the case without a
    /// base and its remedy.
    #[test]
    fn off_develop_the_base_is_where_it_parts_or_named_or_none_with_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let base = |named: Option<&str>| resolved(root, named);
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        let first = committed(root, "first");
        let second = committed(root, "second");
        // Two blocks stacked on a branch: where it parts from develop.
        git(root, &["checkout", "-q", "-b", "stack"]);
        committed(root, "third");
        let top = committed(root, "fourth");
        let parted = base(None).expect("a base");
        assert_eq!(
            (&parted.found, parted.commit()),
            (&Found::Parted, Some(second.as_str()))
        );
        assert_eq!(
            parted.to_string(),
            format!("{second}, where HEAD parts from develop")
        );
        // A name given: its commit, in full, which HEAD is built on.
        let named = base(Some("HEAD~1")).expect("a base");
        assert_eq!(&named.found, &Found::Named("HEAD~1".to_owned()));
        assert_eq!(
            named.commit(),
            Some(git(root, &["rev-parse", "HEAD~1"]).as_str())
        );
        assert_eq!(
            named.to_string(),
            format!(
                "{}, HEAD~1 as {VARIABLE} names it",
                git(root, &["rev-parse", "HEAD~1"])
            )
        );
        let given = base(Some(&top)).expect("a base");
        assert_eq!(given.to_string(), format!("{top}, as {VARIABLE} holds it"));
        // An empty name is none.
        assert_eq!(base(Some("")).expect("a base"), parted);
        // A name that is no commit, and one HEAD is not built on.
        assert!(matches!(base(Some("nowhere")), Err(Baseless::Unknown(name)) if name == "nowhere"));
        git(root, &["checkout", "-q", "develop"]);
        let aside = base(Some(&top)).expect_err("aside");
        assert_eq!(
            aside.to_string(),
            format!(
                "{VARIABLE} names {top} ({top}), which HEAD is not built on: the commits \
                 between would be judged as changes undone"
            )
        );
        // No develop: no base, and how to give one.
        git(root, &["checkout", "-q", "stack"]);
        git(root, &["branch", "-q", "-D", "develop"]);
        let undeveloped = base(None).expect_err("no develop");
        assert!(matches!(undeveloped, Baseless::Undeveloped));
        assert_eq!(
            undeveloped.to_string(),
            format!("{VARIABLE} is not set, and the repository has no branch develop to part from")
        );
        assert!(
            undeveloped
                .remedy()
                .contains("git fetch <remote> develop:develop")
        );
        // A tag of the name is no branch.
        git(root, &["tag", "develop", &first]);
        assert!(matches!(base(None), Err(Baseless::Undeveloped)));
        git(root, &["tag", "-d", "develop"]);
        // A name still gives one.
        assert_eq!(
            base(Some(&second)).expect("named").commit(),
            Some(second.as_str())
        );
        // Develop with no history shared.
        git(root, &["checkout", "-q", "--orphan", "develop"]);
        committed(root, "elsewhere");
        git(root, &["checkout", "-q", "stack"]);
        assert!(matches!(base(None), Err(Baseless::Unrelated)));
        // Outside a repository Git cannot say.
        let outside = tempfile::tempdir().expect("a directory");
        let unasked = resolved(outside.path(), None).expect_err("no repository");
        assert!(matches!(unasked, Baseless::Unasked(_)));
        assert_eq!(
            unasked.remedy(),
            format!(
                "mend what Git says above (git status says more), or name in {VARIABLE} a commit \
                 the repository holds"
            )
        );
    }

    /// Verifies: REQ-CI-654, REQ-CI-6096. Technique: decision table over
    /// every way a base is found -- no commit, develop's first, a tracked
    /// file changed, develop as committed, a name on develop, a branch
    /// ahead, a name on it, and a name where develop is gone. Oracle:
    /// specification -- HEAD parts from develop on a branch ahead of it
    /// alone, and without develop a named base cannot say, and says how
    /// to mend it (roadmapsplit-interdiff2 finding 1, its recommended
    /// option (a)).
    #[test]
    fn head_parts_from_develop_on_a_branch_ahead_alone_and_unknown_without_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let parts = |named: Option<&str>| {
            let base = resolved(root, named).expect("a base");
            (base.found.clone(), base.parts(root).expect("said"))
        };
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        std::fs::write(root.join("a"), "first").expect("written");
        git(root, &["add", "."]);
        assert_eq!(parts(None), (Found::Unborn, false));
        let first = committed(root, "first");
        assert_eq!(parts(None), (Found::First, false));
        std::fs::write(root.join("a"), "changed").expect("written");
        assert_eq!(parts(None), (Found::Changed, false));
        git(root, &["checkout", "-q", "HEAD", "--", "a"]);
        let second = committed(root, "second");
        assert_eq!(parts(None), (Found::Committed, false));
        assert_eq!(parts(Some(&first)), (Found::Named(first.clone()), false));
        git(root, &["checkout", "-q", "-b", "block"]);
        committed(root, "third");
        assert_eq!(parts(None), (Found::Parted, true));
        assert_eq!(parts(Some(&second)), (Found::Named(second.clone()), true));
        // Develop gone: a name still gives the base, but not whose
        // commits they are.
        git(root, &["branch", "-q", "-D", "develop"]);
        let named = resolved(root, Some(&second)).expect("named");
        let unscoped = named.parts(root).expect_err("no develop");
        assert!(matches!(unscoped, Baseless::Unscoped));
        assert_eq!(
            unscoped.to_string(),
            format!(
                "{VARIABLE} names the base, and the repository has no branch develop to say \
                 whether HEAD parts from it: whether the commits are a block's own or \
                 develop's cannot be known"
            )
        );
        assert_eq!(
            unscoped.remedy(),
            "make develop a branch of the repository: git fetch <remote> develop:develop"
        );
    }

    /// Verifies: REQ-CI-654. Technique: state transition -- a history
    /// cut below HEAD. Oracle: specification -- a parent HEAD records and
    /// the repository does not hold is no start of the history.
    #[test]
    fn a_shallow_history_has_no_base_of_its_own() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let origin = directory.path().join("origin");
        std::fs::create_dir(&origin).expect("made");
        atomos_testkit::repository::made(&origin, &["-b", "develop"]);
        committed(&origin, "first");
        committed(&origin, "second");
        let clone = directory.path().join("clone");
        let url = format!("file://{}", origin.display());
        git(
            directory.path(),
            &[
                "clone", "-q", "--depth", "1", "-b", "develop", &url, "clone",
            ],
        );
        let shallow = resolved(&clone, None).expect_err("shallow");
        assert!(matches!(shallow, Baseless::Shallow));
        assert!(
            shallow
                .remedy()
                .starts_with("fetch the history (git fetch --unshallow)")
        );
        // Named, the base is the name's.
        let head = git(&clone, &["rev-parse", "HEAD"]);
        assert_eq!(
            resolved(&clone, Some("HEAD")).expect("named").commit(),
            Some(head.as_str())
        );
    }

    /// Verifies: REQ-CI-654. Technique: exhaustive over the cases
    /// without a base that a name mends. Oracle: specification -- each
    /// remedy names the variable a base is given in.
    #[test]
    fn every_case_without_a_base_says_how_to_give_one() {
        for baseless in [
            Baseless::Unknown("x".to_owned()),
            Baseless::Aside {
                name: "x".to_owned(),
                commit: "y".to_owned(),
            },
            Baseless::Undeveloped,
            Baseless::Unrelated,
            Baseless::Shallow,
        ] {
            assert!(baseless.remedy().contains(VARIABLE), "{baseless}");
        }
    }

    /// Verifies: REQ-CI-654. Technique: partition -- a base, and none.
    /// Oracle: specification -- what `cargo xtask base show` says: the object
    /// a comparison reads, a tab, and the base said; or the reason and how
    /// to give one, as a run reports it.
    #[test]
    fn the_task_says_the_object_and_the_base_or_why_there_is_none() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &["-b", "develop"]);
        let first = committed(root, "first");
        committed(root, "second");
        assert_eq!(
            told(&resolved(root, None).expect("a base")),
            format!(
                "{first}\t{first}, HEAD's parent: HEAD a commit of develop, no tracked file \
                 changed, the last commit's change\n"
            )
        );
        assert_eq!(
            resolved(root, Some("nowhere"))
                .expect_err("no base")
                .reported(),
            format!(
                "the change has no base to compare with: {VARIABLE} names nowhere, which is no \
                 commit of the repository; name in {VARIABLE} the commit the change begins at, \
                 one HEAD is built on"
            )
        );
        // The task: the repository it is given, which outside one has no
        // base, whatever the environment names; a second operand is misuse.
        let status = |arguments: &[&str]| {
            let mut words = vec![std::ffi::OsString::from("cargo xtask")];
            words.extend(arguments.iter().map(std::ffi::OsString::from));
            format!(
                "{:?}",
                crate::task::dispatch(words, &atomos_output::Output::kept(false).0)
            )
        };
        let outside = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(
            status(&[
                "base",
                "show",
                "--repository",
                &outside.path().display().to_string()
            ]),
            format!("{:?}", std::process::ExitCode::FAILURE)
        );
        assert_eq!(
            status(&["base", "show", "develop"]),
            format!("{:?}", std::process::ExitCode::from(crate::task::USAGE))
        );
    }
}
