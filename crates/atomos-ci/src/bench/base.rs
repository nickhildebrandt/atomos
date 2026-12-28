// SPDX-License-Identifier: Apache-2.0

//! The base the release tier's bench compares the candidate with, and why
//! (roadmap M15.49, docs/ci.md, decision 0059's stage 3): `cargo xtask
//! bench base <checkout>`.
//!
//! The base is the release before: the newest commit `main` names. Where
//! the checkout has no `main` -- the release lane's is cloned from a bundle
//! of `develop` -- it is fetched from the repository the checkout was
//! cloned from, the one the candidate came from (`origin`, as `git clone`
//! names it), and from nowhere else; a checkout cloned from nothing is that
//! repository itself.
//!
//! A `main` is a release the bench can compare with where it holds
//! `ci/release-flags.sh`, the script a release is built by and the stage
//! builds the version before with: a `main` without it is from before this
//! gate, as the one of 2026-12-08 is, and no release tier made it. Where no
//! release is -- `main` naming no commit, or one from before this gate --
//! the base is the commit `ci/bench-base.tsv` pins, with its reason and the
//! owner's decision (`atomos_conformance::bench_base` reads its form, the
//! repository's rule C-BENCH-2 holds it, and C-BENCH-3 lets a commit write
//! or move a pin only by the owner's grant). Once a release is `main`,
//! `main` is the base whatever the list pins -- so that no pin outweighs a
//! release -- and the pin is spent: the stage says so, and its line is to
//! be taken out by the release step that moves `main` (02-releasepointer,
//! roadmap M15.49, not yet done). A pin outside the
//! candidate's history, or one the checkout does not hold, is refused, as is
//! a checkout with neither `main` nor a pin: the stage fails then, and never
//! compares with something else.

use std::fmt;
use std::path::{Path, PathBuf};

use atomos_conformance::accepted::Wrong;
use atomos_conformance::bench_base::{LIST, pinned};

use crate::process::Exit;
use crate::repository::{self, Git};

/// The branch whose newest commit is the release before.
const MAIN: &str = "refs/heads/main";

/// The repository a checkout was cloned from, as `git clone` names it.
const ORIGIN: &str = "origin";

/// Where `origin`'s `main` is kept once fetched: Git's own place for what
/// a remote's branch names, so that the checkout's own `main` stays
/// unmade and the next run asks again.
const FETCHED: &str = "refs/remotes/origin/main";

/// The script a release is built by, which the stage builds the version
/// before with: what a commit of `main` holds to be a release the bench
/// compares with (`ci/legacy.sh`'s `stage_bench`).
const RELEASED_BY: &str = "ci/release-flags.sh";

/// The status by which `git ls-remote --exit-code` and `git remote` say
/// that nothing matched: no such branch, no such remote.
const UNMATCHED: Exit = Exit::Code(2);

/// The status by which `git merge-base --is-ancestor` and `git rev-parse
/// --verify --quiet` say no.
const NO: Exit = Exit::Code(1);

/// The base the bench compares with, and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Base {
    /// The commit, in full.
    pub commit: String,
    /// Where it came from.
    pub source: Source,
}

/// Where a base came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `main`.
    Main {
        /// The repository it was fetched from, as `origin`'s address names
        /// it without a user's name or password; none for the checkout's
        /// own.
        from: Option<String>,
        /// Whether it is a release: it holds `ci/release-flags.sh`. One from
        /// before this gate is the base only where the list pins none, and
        /// the stage then says it cannot be built as a release.
        release: bool,
        /// The commit the list pins, spent by the release.
        spent: Option<String>,
    },
    /// The list's pin, where no release is.
    Pinned {
        /// The list's line, from 1.
        line: usize,
        /// Why it is the base.
        reason: String,
        /// The owner's decision it rests on.
        decision: String,
        /// `main`'s commit, from before this gate; none where it names
        /// none.
        main: Option<String>,
        /// Where `main` was looked for and not found, where it was not.
        unnamed: String,
    },
}

impl fmt::Display for Base {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let commit = &self.commit;
        let said = match &self.source {
            Source::Main {
                from,
                release,
                spent,
            } => {
                let before = if *release { "the release before: " } else { "" };
                let main = from.as_ref().map_or_else(
                    || "main of this checkout".to_owned(),
                    |from| {
                        format!(
                            "main of {from}, the repository this checkout was cloned from, \
                             fetched"
                        )
                    },
                );
                let ungated = if *release {
                    String::new()
                } else {
                    format!(
                        ", from before this gate (it has no {RELEASED_BY}), and {LIST} pins no \
                         base where no release is"
                    )
                };
                let spent = spent.as_ref().map_or_else(String::new, |pin| {
                    format!(
                        "; {LIST} pins {pin}, and main is a release: the pin is spent, and its \
                         line is to be taken out"
                    )
                });
                format!("the base is {commit}, {before}{main}{ungated}{spent}")
            }
            Source::Pinned {
                line,
                reason,
                decision,
                main,
                unnamed,
            } => {
                let why = main.as_ref().map_or_else(
                    || format!("main names no commit, {unnamed}"),
                    |main| {
                        format!(
                            "main names {main}, from before this gate (it has no {RELEASED_BY})"
                        )
                    },
                );
                format!(
                    "the base is {commit}, pinned by {LIST}:{line} where no release is ({reason}; \
                     {decision}): {why}"
                )
            }
        };
        formatter.write_str(&said)
    }
}

/// Why no base could be chosen.
#[derive(Debug, thiserror::Error)]
pub enum Unchosen {
    /// Git could not be asked, or refused.
    #[error(transparent)]
    Git(#[from] repository::Error),
    /// The list could not be read.
    #[error("{} could not be read", .0.display())]
    Unread(PathBuf, #[source] std::io::Error),
    /// The list is not as its form says.
    #[error("{}:{}: {}", .0.display(), .1.number, .1.why)]
    Pin(PathBuf, Wrong),
    /// Neither `main` nor a pin.
    #[error(
        "main names no commit, and the release before is what the candidate is compared with: \
         {unnamed}, and {LIST} pins no base where no release is"
    )]
    Baseless {
        /// Where `main` was looked for.
        unnamed: String,
    },
    /// The pin names a commit the checkout does not hold.
    #[error("{LIST}:{line} pins {pin}, a commit this checkout does not hold")]
    Unheld {
        /// The list's line, from 1.
        line: usize,
        /// The commit.
        pin: String,
    },
    /// The checkout's `HEAD` names no commit: there is no candidate.
    #[error("the checkout's HEAD names no commit: no candidate to compare with {pin}")]
    Headless {
        /// The pinned commit.
        pin: String,
    },
    /// The pin names a commit outside the candidate's history.
    #[error(
        "{LIST}:{line} pins {pin}, which the candidate, {head}, was not made from: the base is \
         a commit of the candidate's own history"
    )]
    Foreign {
        /// The list's line, from 1.
        line: usize,
        /// The commit.
        pin: String,
        /// The candidate's commit.
        head: String,
    },
}

/// `main` as it was found: its commit, the repository it was fetched from
/// where it was, and whether it is a release.
struct Main {
    /// Its commit.
    commit: String,
    /// The repository it was fetched from, without credentials; none for
    /// the checkout's own.
    from: Option<String>,
    /// Whether it holds [`RELEASED_BY`].
    release: bool,
}

/// The base the bench compares the candidate at `checkout` with: as the
/// module says.
///
/// # Errors
///
/// [`Unchosen`]: Git refused or could not be asked; the list does not
/// read; neither `main` nor a pin; a pin the checkout does not hold, or
/// outside the candidate's history; no candidate.
pub fn chosen(checkout: &Path) -> Result<Base, Unchosen> {
    let path = checkout.join(LIST);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(Unchosen::Unread(path, error)),
    };
    let pin = match text.as_deref().map(pinned).transpose() {
        Ok(pin) => pin.flatten(),
        Err(wrong) => return Err(Unchosen::Pin(path, wrong)),
    };
    let (main, unnamed) = main_of(checkout)?;
    // `main` itself where it is a release, whatever the list pins, and
    // where nothing is pinned.
    let taken = |main: Main, spent: Option<&str>| Base {
        source: Source::Main {
            from: main.from,
            release: main.release,
            spent: spent.map(str::to_owned),
        },
        commit: main.commit,
    };
    let (pin, main) = match (main, pin) {
        (Some(main), None) => return Ok(taken(main, None)),
        (Some(main), Some(pin)) if main.release => return Ok(taken(main, Some(pin.base))),
        (main, Some(pin)) => (pin, main.map(|main| main.commit)),
        (None, None) => return Err(Unchosen::Baseless { unnamed }),
    };
    if revision(checkout, &format!("{}^{{commit}}", pin.base))?.is_none() {
        return Err(Unchosen::Unheld {
            line: pin.number,
            pin: pin.base.to_owned(),
        });
    }
    let Some(head) = revision(checkout, "HEAD^{commit}")? else {
        return Err(Unchosen::Headless {
            pin: pin.base.to_owned(),
        });
    };
    if !ancestor(checkout, pin.base, &head)? {
        return Err(Unchosen::Foreign {
            line: pin.number,
            pin: pin.base.to_owned(),
            head,
        });
    }
    Ok(Base {
        commit: pin.base.to_owned(),
        source: Source::Pinned {
            line: pin.number,
            reason: pin.reason.to_owned(),
            decision: pin.decision.id().to_owned(),
            main,
            unnamed,
        },
    })
}

/// `main` -- the checkout's own, else fetched from the repository it was
/// cloned from -- or none; and, where none, the places it was looked for,
/// as a sentence's end.
fn main_of(checkout: &Path) -> Result<(Option<Main>, String), Unchosen> {
    let found = |commit: String, from: Option<String>| -> Result<Option<Main>, Unchosen> {
        let release = revision(checkout, &format!("{commit}:{RELEASED_BY}"))?.is_some();
        Ok(Some(Main {
            commit,
            from,
            release,
        }))
    };
    if let Some(commit) = revision(checkout, &format!("{MAIN}^{{commit}}"))? {
        return Ok((found(commit, None)?, String::new()));
    }
    let (said, asked) =
        repository::said(checkout, &["remote", "get-url", ORIGIN], Git::Alone(None))?;
    if said.exit == UNMATCHED {
        return Ok((
            None,
            "here, and this checkout was cloned from no repository (it has no remote origin)"
                .to_owned(),
        ));
    }
    let from = without_credentials(&success(&said, asked)?);
    let (said, asked) = repository::said(
        checkout,
        &["ls-remote", "--exit-code", ORIGIN, MAIN],
        Git::Alone(None),
    )?;
    if said.exit == UNMATCHED {
        return Ok((
            None,
            format!("here nor in {from}, the repository this checkout was cloned from"),
        ));
    }
    success(&said, asked)?;
    let refspec = format!("+{MAIN}:{FETCHED}");
    let (said, asked) = repository::said(
        checkout,
        &["fetch", "--quiet", "--no-tags", ORIGIN, &refspec],
        Git::Alone(None),
    )?;
    success(&said, asked)?;
    let (said, asked) = repository::said(
        checkout,
        &["rev-parse", "--verify", &format!("{FETCHED}^{{commit}}")],
        Git::Alone(None),
    )?;
    let commit = success(&said, asked)?;
    Ok((found(commit, Some(from))?, String::new()))
}

/// A repository's address as a log may show it: without the user's name
/// and password a URL may carry before its host (RFC 3986 section 3.2.1),
/// which a token can be.
fn without_credentials(address: &str) -> String {
    if let Some((scheme, rest)) = address.split_once("://") {
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if let Some((_, host)) = authority.rsplit_once('@') {
            return format!("{scheme}://{host}{path}");
        }
    }
    address.to_owned()
}

/// The commit or object `name` names in the checkout, in full, or none.
fn revision(checkout: &Path, name: &str) -> Result<Option<String>, Unchosen> {
    let (said, asked) = repository::said(
        checkout,
        &["rev-parse", "--verify", "--quiet", name],
        Git::Alone(None),
    )?;
    if said.exit == NO {
        return Ok(None);
    }
    Ok(Some(success(&said, asked)?))
}

/// Whether `older` is `newer` or one of the commits it was made from.
fn ancestor(checkout: &Path, older: &str, newer: &str) -> Result<bool, Unchosen> {
    let (said, asked) = repository::said(
        checkout,
        &["merge-base", "--is-ancestor", older, newer],
        Git::Alone(None),
    )?;
    if said.exit == NO {
        return Ok(false);
    }
    success(&said, asked)?;
    Ok(true)
}

/// What Git, asked `asked`, wrote, trimmed, where it ended well.
fn success(said: &crate::process::Said, asked: String) -> Result<String, repository::Error> {
    if said.exit.success() {
        Ok(String::from_utf8_lossy(&said.output).trim().to_owned())
    } else {
        Err(repository::Error::Refused {
            asked,
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::ExitCode;

    use super::{Base, Source, Unchosen, chosen, without_credentials};

    /// The pin's list with its head and the `line` given, none where it
    /// is empty.
    fn list(line: &str) -> String {
        format!("# The base.\n# kind: data\n# columns:\tbase\twhy\tdecision\n{line}")
    }

    /// The pin's line for `commit`.
    fn pinning(commit: &str) -> String {
        format!("{commit}\tno release yet\tD-20261228-0320-5\n")
    }

    /// Git run in `directory` as the tests' committer, each of its
    /// variables that would point it elsewhere removed: what it wrote.
    fn git(directory: &Path, arguments: &[&str]) -> String {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(directory)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env("GIT_AUTHOR_NAME", "atomos")
            .env("GIT_AUTHOR_EMAIL", "tests@atomos.invalid")
            .env("GIT_COMMITTER_NAME", "atomos")
            .env("GIT_COMMITTER_EMAIL", "tests@atomos.invalid")
            .timeout(atomos_testkit::timeout::Timeout::Answer)
            .output()
            .expect("git ran");
        assert!(said.status.success(), "git {arguments:?}: {said:?}");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// A repository at `name` under `directory` on `develop`: three
    /// commits, `first` from before the gate and `second` and `third` with
    /// the script a release is built by, each holding the pin's list --
    /// pinning the commit `pins` names among those before it, or its head
    /// alone -- and `main` at the commit `main` names, where one is named.
    /// Its path and its three commits, in order.
    fn repository(
        directory: &Path,
        name: &str,
        main: Option<usize>,
        pins: Option<usize>,
    ) -> (std::path::PathBuf, [String; 3]) {
        let root = directory.join(name);
        std::fs::create_dir_all(root.join("ci")).expect("made");
        git(&root, &["init", "--quiet", "--initial-branch=develop"]);
        let mut commits: Vec<String> = Vec::new();
        for name in ["first", "second", "third"] {
            if !commits.is_empty() {
                std::fs::write(root.join("ci/release-flags.sh"), "# flags\n").expect("written");
            }
            let line = pins
                .and_then(|pinned| commits.get(pinned))
                .map_or_else(String::new, |commit| pinning(commit));
            std::fs::write(root.join("ci/bench-base.tsv"), list(&line)).expect("written");
            git(&root, &["add", "--all"]);
            git(
                &root,
                &["commit", "--quiet", "--allow-empty", "--message", name],
            );
            commits.push(git(&root, &["rev-parse", "HEAD"]));
        }
        if let Some(main) = main {
            git(&root, &["branch", "main", &commits[main]]);
        }
        let [first, second, third] = [&commits[0], &commits[1], &commits[2]];
        (root, [first.clone(), second.clone(), third.clone()])
    }

    /// A checkout of the repository at `origin`, at `checkout`, made as the
    /// release lane makes its own: cloned from a bundle of `bundled`, its
    /// branch `develop` alone. The bundle's path.
    fn cloned(origin: &Path, bundled: &[&str], checkout: &Path) -> String {
        let bundle = origin.with_extension("bundle");
        let bundle_path = bundle.to_str().expect("a path of UTF-8");
        if bundle.exists() {
            std::fs::remove_file(&bundle).expect("removed");
        }
        let mut arguments = vec!["bundle", "create", "--quiet", bundle_path];
        arguments.extend(bundled);
        git(origin, &arguments);
        let checkout_path = checkout.to_str().expect("a path of UTF-8");
        git(
            checkout.parent().expect("a parent"),
            &[
                "clone",
                "--quiet",
                "--branch",
                "develop",
                "--single-branch",
                bundle_path,
                checkout_path,
            ],
        );
        bundle_path.to_owned()
    }

    /// Verifies: REQ-CI-6116. Technique: decision table over `main` -- a
    /// release, from before the gate -- and the pin -- none, at `main`,
    /// newer than `main`, moved by hand. Oracle: decision 0059's stage 3,
    /// the release before is `main`'s newest commit, and docs/ci.md, a pin
    /// stands only where no release is and never outweighs one.
    #[test]
    fn main_of_the_checkout_is_the_base_once_it_is_a_release_whatever_the_list_pins() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (root, [_, second, _]) = repository(directory.path(), "release", Some(1), None);
        let base = chosen(&root).expect("chosen");
        assert_eq!(
            base,
            Base {
                commit: second.clone(),
                source: Source::Main {
                    from: None,
                    release: true,
                    spent: None
                },
            }
        );
        assert_eq!(
            base.to_string(),
            format!("the base is {second}, the release before: main of this checkout")
        );
        // A pin beside the release, here newer than it, as a hand might
        // move it: the release is the base, and the pin is spent.
        let (root, [_, second, third]) = repository(directory.path(), "pinned", Some(1), Some(1));
        std::fs::write(root.join("ci/bench-base.tsv"), list(&pinning(&third))).expect("written");
        let base = chosen(&root).expect("chosen");
        assert_eq!(
            base,
            Base {
                commit: second.clone(),
                source: Source::Main {
                    from: None,
                    release: true,
                    spent: Some(third.clone())
                },
            }
        );
        assert_eq!(
            base.to_string(),
            format!(
                "the base is {second}, the release before: main of this checkout; \
                 ci/bench-base.tsv pins {third}, and main is a release: the pin is spent, and \
                 its line is to be taken out"
            )
        );
        // main from before the gate and no pin: main, and the stage says it
        // cannot be built as a release.
        let (root, [first, _, _]) = repository(directory.path(), "ungated", Some(0), None);
        let base = chosen(&root).expect("chosen");
        assert_eq!(
            base,
            Base {
                commit: first.clone(),
                source: Source::Main {
                    from: None,
                    release: false,
                    spent: None
                },
            }
        );
        assert_eq!(
            base.to_string(),
            format!(
                "the base is {first}, main of this checkout, from before this gate (it has no \
                 ci/release-flags.sh), and ci/bench-base.tsv pins no base where no release is"
            )
        );
        // The task's own answer: the commit on standard output, status 0.
        let checkout = root.to_str().expect("a path of UTF-8").to_owned();
        assert_eq!(
            crate::bench::main(&["base".to_owned(), checkout]),
            ExitCode::SUCCESS
        );
    }

    /// Verifies: REQ-CI-6116. Technique: the release lane's own checkout --
    /// a clone of a bundle, develop alone -- against a bundle whose main is
    /// from before the gate, one whose main is a release, and the state
    /// transition of main moving past the pin. Oracle: the brief's item 1,
    /// main fetched where the checkout lacks it, from the repository it was
    /// given and nowhere else, the checkout's own main left unmade.
    #[test]
    fn a_checkout_without_main_fetches_it_from_the_repository_it_was_cloned_from() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (origin, [first, second, third]) =
            repository(directory.path(), "origin", Some(0), Some(1));
        let checkout = directory.path().join("checkout");
        let bundle = cloned(&origin, &["develop", "main"], &checkout);
        let heads = |checkout: &Path| {
            git(
                checkout,
                &["for-each-ref", "--format=%(refname)", "refs/heads"],
            )
        };
        assert_eq!(heads(&checkout), "refs/heads/develop");
        // main, the first commit, is from before the gate: the pin, the
        // second, is the base, main fetched to say so.
        let base = chosen(&checkout).expect("chosen");
        assert_eq!(base.commit, second);
        assert_eq!(
            base.to_string(),
            format!(
                "the base is {second}, pinned by ci/bench-base.tsv:4 where no release is (no \
                 release yet; D-20261228-0320-5): main names {first}, from before this gate (it \
                 has no ci/release-flags.sh)"
            )
        );
        // main moved to a release, as a release moves it: fetched anew,
        // the release before, and the pin spent.
        git(&origin, &["branch", "--force", "main", &third]);
        let again = directory.path().join("again");
        let _ = cloned(&origin, &["develop", "main"], &again);
        let base = chosen(&again).expect("chosen");
        assert_eq!(
            base,
            Base {
                commit: third.clone(),
                source: Source::Main {
                    from: Some(bundle.clone()),
                    release: true,
                    spent: Some(second.clone())
                },
            }
        );
        assert!(
            base.to_string().starts_with(&format!(
                "the base is {third}, the release before: main of {bundle}, the repository \
                 this checkout was cloned from, fetched; "
            )),
            "{base}"
        );
        assert_eq!(heads(&again), "refs/heads/develop", "no main of its own");
    }

    /// Verifies: REQ-CI-6116. Technique: decision table over main -- none
    /// in the checkout, none in its origin, no origin -- and the pin --
    /// one, none, no list; and the candidate -- none. Oracle: docs/ci.md's
    /// choice of the base; the refusal begins with the stage's sentence of
    /// before (the brief's breaker).
    #[test]
    fn where_no_release_is_the_pin_is_the_base_and_where_neither_is_the_bench_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (origin, [first, _, _]) = repository(directory.path(), "origin", None, Some(0));
        let checkout = directory.path().join("checkout");
        let bundle = cloned(&origin, &["develop"], &checkout);
        let base = chosen(&checkout).expect("chosen");
        assert_eq!(base.commit, first);
        assert_eq!(
            base.to_string(),
            format!(
                "the base is {first}, pinned by ci/bench-base.tsv:4 where no release is (no \
                 release yet; D-20261228-0320-5): main names no commit, here nor in {bundle}, \
                 the repository this checkout was cloned from"
            )
        );
        // No pin: refused, with the sentence the stage refused with.
        let (lone, _) = repository(directory.path(), "lone", None, None);
        let refused = chosen(&lone).expect_err("refused");
        assert!(matches!(refused, Unchosen::Baseless { .. }), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            "main names no commit, and the release before is what the candidate is compared \
             with: here, and this checkout was cloned from no repository (it has no remote \
             origin), and ci/bench-base.tsv pins no base where no release is"
        );
        // Nor a list at all; and the task's status for it.
        std::fs::remove_file(lone.join("ci/bench-base.tsv")).expect("removed");
        assert!(matches!(
            chosen(&lone).expect_err("refused"),
            Unchosen::Baseless { .. }
        ));
        let lone_path = lone.to_str().expect("a path of UTF-8").to_owned();
        assert_eq!(
            crate::bench::main(&["base".to_owned(), lone_path]),
            ExitCode::FAILURE
        );
        // A pin the checkout holds, and no commit on its HEAD: no candidate.
        let unborn = directory.path().join("unborn");
        std::fs::create_dir_all(unborn.join("ci")).expect("made");
        git(&unborn, &["init", "--quiet", "--initial-branch=develop"]);
        let origin_path = origin.to_str().expect("a path of UTF-8");
        git(
            &unborn,
            &[
                "fetch",
                "--quiet",
                origin_path,
                "develop:refs/heads/fetched",
            ],
        );
        std::fs::write(unborn.join("ci/bench-base.tsv"), list(&pinning(&first))).expect("written");
        assert_eq!(
            atomos_error::said(&chosen(&unborn).expect_err("refused")),
            format!("the checkout's HEAD names no commit: no candidate to compare with {first}")
        );
    }

    /// Verifies: REQ-CI-6116. Technique: fault injection, one fault at a
    /// time -- a pin outside the candidate's history, a commit the
    /// checkout does not hold, a line not as its form says, a list that
    /// cannot be read, an origin that cannot be asked. Oracle: the bench
    /// compares with a commit of the candidate's own history, read as
    /// C-BENCH-2 reads it, and with none where Git cannot say what main is.
    #[test]
    fn a_pin_the_candidate_was_not_made_from_or_that_does_not_read_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (root, [_, second, third]) = repository(directory.path(), "root", None, None);
        // A branch off the first commit, pinned: no commit of the
        // candidate's.
        git(&root, &["checkout", "--quiet", "-b", "aside", "HEAD~2"]);
        git(
            &root,
            &["commit", "--quiet", "--allow-empty", "--message", "aside"],
        );
        let aside = git(&root, &["rev-parse", "HEAD"]);
        git(&root, &["checkout", "--quiet", "develop"]);
        let pin = root.join("ci/bench-base.tsv");
        std::fs::write(&pin, list(&format!("{aside}\twhy\tQ-322\n"))).expect("written");
        assert_eq!(
            atomos_error::said(&chosen(&root).expect_err("refused")),
            format!(
                "ci/bench-base.tsv:4 pins {aside}, which the candidate, {third}, was not made \
                 from: the base is a commit of the candidate's own history"
            )
        );
        let unheld = "0123456789abcdef0123456789abcdef01234567";
        std::fs::write(&pin, list(&format!("{unheld}\twhy\tQ-322\n"))).expect("written");
        assert_eq!(
            atomos_error::said(&chosen(&root).expect_err("refused")),
            format!("ci/bench-base.tsv:4 pins {unheld}, a commit this checkout does not hold")
        );
        std::fs::write(&pin, list("main\twhy\tQ-322\n")).expect("written");
        let refused = chosen(&root).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(matches!(&refused, Unchosen::Pin(..)), "{said}");
        assert!(
            said.ends_with(
                "ci/bench-base.tsv:4: main is no commit named in full, 40 hexadecimal digits \
                 in lower case"
            ),
            "{said}"
        );
        std::fs::remove_file(&pin).expect("removed");
        std::fs::create_dir(&pin).expect("made");
        let refused = chosen(&root).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(matches!(&refused, Unchosen::Unread(..)), "{said}");
        assert!(
            said.starts_with(&format!("{} could not be read: ", pin.display())),
            "{said}"
        );
        std::fs::remove_dir(&pin).expect("removed");
        std::fs::write(&pin, list(&pinning(&second))).expect("written");
        git(&root, &["remote", "add", "origin", "/nowhere/at/all"]);
        let refused = chosen(&root).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            matches!(&refused, Unchosen::Git(_))
                && said.starts_with("git ls-remote --exit-code origin refs/heads/main failed: "),
            "{said}"
        );
    }

    /// Verifies: REQ-CI-6116. Technique: equivalence classes of an address
    /// -- a URL with a user and a password, with a user alone, without
    /// either, with no path; a path; Git's short form for SSH. Oracle: RFC
    /// 3986 section 3.2.1, the user's part before `@` of a URL's
    /// authority, which a log never shows.
    #[test]
    fn an_address_is_shown_without_its_user_and_password() {
        for (address, seen) in [
            (
                "https://bench:secret-token@git.example.org/atomos.git",
                "https://git.example.org/atomos.git",
            ),
            (
                "ssh://git@git.example.org/atomos",
                "ssh://git.example.org/atomos",
            ),
            ("https://user@example.org", "https://example.org"),
            ("https://git.example.org/a@b", "https://git.example.org/a@b"),
            ("/srv/work/atomos.bundle", "/srv/work/atomos.bundle"),
            ("git@example.org:atomos.git", "git@example.org:atomos.git"),
        ] {
            assert_eq!(without_credentials(address), seen, "{address}");
        }
    }
}
