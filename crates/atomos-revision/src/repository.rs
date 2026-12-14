// SPDX-License-Identifier: Apache-2.0

//! The repository that holds a directory, found and opened by gitoxide as
//! Git finds and opens one -- and only one this user may trust -- and the
//! commit its `HEAD` names, with every file a change of what it names would
//! touch.
//!
//! ## Found
//!
//! The search goes up from the directory to the first `.git`, a directory or
//! a linked worktree's file, and stops where Git stops by default: at the
//! root, and at the edge of the file system the directory is on
//! (`GIT_DISCOVERY_ACROSS_FILESYSTEM` unset). What it finds is held to Git's
//! rule of ownership (CVE-2022-24765): the working tree, a linked worktree's
//! `.git` file, the repository's directory and its common one must each be
//! the effective user's -- or, for root, the user `SUDO_UID` names, as Git
//! takes it. A repository another user owns could say anything of the tree,
//! and is not read. gitoxide's `gix-sec` refuses the plainest case; its
//! reading of `SUDO_UID` for any user, not only for root, is wider than Git's,
//! so the rule is checked here again as Git states it. The exceptions
//! `safe.directory` names are a user's own configuration, and are not read.
//! Of the environment, `SUDO_UID` alone reaches the search -- no `GIT_DIR`,
//! no `GIT_CEILING_DIRECTORIES` -- and a build script watches it
//! ([`crate::ENVIRONMENT`]).
//!
//! ## Opened
//!
//! With the repository's own configuration alone: none of the system's, of
//! a user's home, of the environment, no file it includes, and no program it
//! names. Three things of that configuration are taken out before anything is
//! read with it: every `filter` driver, a program a build path may not run
//! (§3), and `core.excludesFile` and `core.attributesFile`, files outside the
//! repository whose patterns would make the answer depend on whose machine
//! the build ran on
//! ([decision 0068](../../../docs/decisions/0068-every-program-names-its-commit.md)).
//! And the keys by which the walk for files nothing tracks would match a path
//! otherwise than byte for byte are pinned to the value that matches it so
//! ([`PINNED`]): a clone's own configuration could otherwise hide a file. No
//! key that changes how a tracked file is compared needs pinning, as none
//! is read: [`crate::worktree`] compares each file itself.
//! Where the configuration cannot be taken out, or a key read back is not the
//! value it was pinned to, the repository is not opened: the drivers would
//! stay, or a file could be hidden.

use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use gix::bstr::ByteSlice as _;

/// How many symbolic references `HEAD` may lead through: Git's own bound,
/// past which it is taken for a loop.
const SYMBOLIC: usize = 5;

/// The variable through which `sudo` names the user who ran it, whose
/// repository Git lets root read as its own.
pub(crate) const SUDO_UID: &str = "SUDO_UID";

/// The keys gitoxide's walk reads that would have a path match another
/// otherwise than byte for byte, each pinned to `false`, the value that
/// matches it so: `core.ignoreCase`, by which a file beside a tracked one of
/// another case is taken for it and a pattern ignores paths of any case;
/// `core.precomposeUnicode`, by which a name in decomposed Unicode is taken
/// for the tracked one composed; and `gitoxide.parsePrecious`, by which a
/// `$` that begins a pattern -- a literal `$` to Git -- makes the rest of it
/// ignore files as precious.
const PINNED: [&dyn gix::config::tree::Key; 3] = [
    &gix::config::tree::Core::IGNORE_CASE,
    &gix::config::tree::Core::PRECOMPOSE_UNICODE,
    &gix::config::tree::Gitoxide::PARSE_PRECIOUS,
];

/// A key [`PINNED`] that reads back otherwise than it was pinned.
#[derive(Debug, thiserror::Error)]
#[error(
    "the configuration's {0} reads back otherwise than false, the value it was pinned to, by \
     which paths are matched byte for byte"
)]
struct Unpinned(String);

/// Why no repository was opened.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Unopened {
    /// None holds the directory: none above it, or none on its file
    /// system.
    #[error("no Git repository holds {directory}{limit}")]
    Absent {
        /// The directory searched from.
        directory: String,
        /// Where the search stopped short of the root, if it did.
        limit: String,
    },
    /// One holds it, and another user owns it.
    #[error(
        "the repository at {0} is another user's, and a repository this user does not own is not \
         read (Git's safe.directory)"
    )]
    Untrusted(String),
    /// One holds it, and it cannot be opened.
    #[error("the repository holding {0} cannot be opened")]
    Unopenable(String, #[source] gix::Error),
}

/// Why the commit `HEAD` names is not known.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// A reference that cannot be read.
    #[error("{0} cannot be read")]
    Reference(String, #[source] gix::Error),
    /// `HEAD` leads to a branch that has no commit yet.
    #[error("{0}, which HEAD names, has no commit yet")]
    Unborn(String),
    /// `HEAD` leads through more symbolic references than Git follows.
    #[error("HEAD leads through more than {SYMBOLIC} symbolic references")]
    Symbolic,
}

/// The repository holding `directory`, opened as the module says.
pub(crate) fn open(directory: &Path) -> Result<gix::Repository, Unopened> {
    let repository = opened(directory).map_err(|error| unopened(directory, error))?;
    owned(
        repository,
        owner(
            rustix::process::geteuid().as_raw(),
            std::env::var_os(SUDO_UID).and_then(|value| value.to_str()?.parse().ok()),
        ),
    )
}

/// `repository`, where `user` owns every place of it Git's rule holds.
fn owned(repository: gix::Repository, user: u32) -> Result<gix::Repository, Unopened> {
    match foreign(&repository, user) {
        Some(path) => Err(Unopened::Untrusted(path.display().to_string())),
        None => Ok(repository),
    }
}

/// The repository holding `directory`, found and confined.
fn opened(directory: &Path) -> Result<gix::Repository, gix::Error> {
    // The search starts in a directory that is there: the crate's, in a
    // build. A place that is not is held by whatever holds the nearest one
    // above it that is.
    let start = directory
        .ancestors()
        .find(|ancestor| ancestor.is_dir())
        .unwrap_or(directory);
    let search = gix::discover::upwards::Options {
        trust: gix::discover::upwards::TrustPolicy::Required(gix::sec::Trust::Full),
        cross_fs: false,
        ..Default::default()
    };
    let options = gix::open::Options::isolated()
        .bail_if_untrusted(true)
        .strict_config(true);
    let mut repository = gix::discover_opts(start, search, options)?;
    confine(&mut repository)?;
    Ok(repository)
}

/// The user whose repository Git reads as this one's: the effective user,
/// and for root the one `SUDO_UID` names, where it names one.
fn owner(effective: u32, sudo: Option<u32>) -> u32 {
    if effective == 0 {
        sudo.unwrap_or(effective)
    } else {
        effective
    }
}

/// The first place of `repository` that `user` does not own -- its working
/// tree, a linked worktree's `.git` file, its directory, its common one --
/// where there is one: each is what Git holds to its rule of ownership, and
/// the common directory, whose objects and references every worktree reads.
fn foreign(repository: &gix::Repository, user: u32) -> Option<PathBuf> {
    let gitfile = repository
        .workdir()
        .map(|root| root.join(".git"))
        .filter(|file| file.is_file());
    [
        repository.workdir(),
        gitfile.as_deref(),
        Some(repository.git_dir()),
        Some(repository.common_dir()),
    ]
    .into_iter()
    .flatten()
    .find(|place| !std::fs::symlink_metadata(place).is_ok_and(|meta| meta.uid() == user))
    .map(Path::to_path_buf)
}

/// The files that tie a linked worktree to its repository, added to
/// `watched` where they are: its `.git` file and its `commondir`, which say
/// whose `HEAD` and index are read. A repository's configuration and its
/// `info/` are not watched: they change how a tree is judged, never the
/// bytes built, and the configuration is shared by every worktree of a
/// repository and written by much that is no change to this one -- a
/// branch made, a worktree added -- which would build every program again.
pub(crate) fn tied(repository: &gix::Repository, watched: &mut Vec<PathBuf>) {
    let gitfile = repository.workdir().map(|root| root.join(".git"));
    for file in [Some(repository.git_dir().join("commondir")), gitfile]
        .into_iter()
        .flatten()
    {
        if file.is_file() {
            watched.push(file);
        }
    }
}

/// Why the search from `directory` opened nothing, from what gitoxide said.
fn unopened(directory: &Path, error: gix::Error) -> Unopened {
    use gix::discover::upwards::Error as Search;
    match error.downcast_any_ref::<Search>() {
        Some(Search::NoGitRepository { .. } | Search::NoGitRepositoryWithinCeiling { .. }) => {
            Unopened::Absent {
                directory: directory.display().to_string(),
                limit: String::new(),
            }
        }
        Some(Search::NoGitRepositoryWithinFs { limit, .. }) => Unopened::Absent {
            directory: directory.display().to_string(),
            limit: format!(
                " on its file system: the search stops at {}, which is on another, as Git's does",
                limit.display()
            ),
        },
        Some(Search::NoTrustedGitRepository { candidate, .. }) => {
            Unopened::Untrusted(candidate.display().to_string())
        }
        // A failure to read, or a kind of refusal a later gitoxide adds (its
        // enum is `#[non_exhaustive]`): said as it is.
        Some(_) | None => Unopened::Unopenable(directory.display().to_string(), error),
    }
}

/// `repository`'s configuration without what may run a program or read a
/// file outside the repository -- every `filter` section, `core.excludesFile`
/// and `core.attributesFile` -- and with every key [`PINNED`] its one value,
/// committed, so that a configuration that cannot be read again so is an
/// error, not one still in force; and each pinned key read back.
fn confine(repository: &mut gix::Repository) -> Result<(), gix::Error> {
    let mut configuration = repository.config_snapshot_mut();
    let filters: Vec<_> = configuration
        .sections_and_ids_by_name("filter")
        .into_iter()
        .flatten()
        .map(|(_, id)| id)
        .collect();
    for id in filters {
        configuration.remove_section_by_id(id);
    }
    // Every value of each, in every section of its name; none is no error.
    let pinned = PINNED.map(gix::config::tree::Key::logical_name);
    for key in ["core.excludesFile", "core.attributesFile"]
        .into_iter()
        .chain(pinned.iter().map(String::as_str))
    {
        if let Ok(mut values) = configuration.raw_values_mut(key) {
            values.delete_all();
        }
    }
    for key in PINNED {
        configuration.set_value(key, "false")?;
    }
    held_to_pins(configuration.commit()?)
}

/// Whether every key [`PINNED`] reads back from `repository`'s configuration
/// as the `false` it was pinned to, as gitoxide's walk reads it: the last
/// value, of any section.
fn held_to_pins(repository: &gix::Repository) -> Result<(), gix::Error> {
    let configuration = repository.config_snapshot();
    match PINNED
        .iter()
        .map(|key| key.logical_name())
        .find(|key| configuration.boolean(key.as_str()) != Some(false))
    {
        Some(key) => Err(gix::Error::from_error(Unpinned(key))),
        None => Ok(()),
    }
}

/// The commit `HEAD` names in `repository`: through every symbolic
/// reference, each in its file or in `packed-refs`. Every file read on the
/// way is added to `watched` -- and, for a branch only `packed-refs` holds
/// or none does, the directory a commit on it would write its file in --
/// whether a commit is found or not: a change to any is a change of what
/// `HEAD` names.
pub(crate) fn head(
    repository: &gix::Repository,
    watched: &mut Vec<PathBuf>,
) -> Result<gix::ObjectId, Error> {
    let packed = repository.common_dir().join("packed-refs");
    let mut packed_watched = false;
    // `HEAD` first, then each reference it leads to.
    let mut name: Option<gix::refs::FullName> = None;
    for _ in 0..=SYMBOLIC {
        let (file, said, found) = match &name {
            None => (
                repository.git_dir().join("HEAD"),
                "HEAD".to_owned(),
                repository.try_find_reference("HEAD"),
            ),
            Some(name) => (
                place(repository, name.as_ref()),
                name.as_bstr().to_str_lossy().into_owned(),
                repository.try_find_reference(name.as_ref()),
            ),
        };
        if file.is_file() {
            watched.push(file);
        } else {
            // Where a commit on the branch would write its file.
            watched.extend(
                file.ancestors()
                    .skip(1)
                    .find(|directory| directory.is_dir())
                    .map(Path::to_path_buf),
            );
            if !packed_watched && packed.is_file() {
                watched.push(packed.clone());
                packed_watched = true;
            }
        }
        let reference = match found {
            Ok(Some(reference)) => reference,
            Ok(None) => return Err(Error::Unborn(said)),
            Err(error) => return Err(Error::Reference(said, error)),
        };
        match reference.target() {
            gix::refs::TargetRef::Object(id) => return Ok(id.to_owned()),
            gix::refs::TargetRef::Symbolic(next) => name = Some(next.to_owned()),
        }
    }
    Err(Error::Symbolic)
}

/// Where the reference `name` is kept as a file: in the worktree's own
/// directory for what is each worktree's own -- `HEAD`, and what
/// `git-worktree(1)` lists -- and in the common one for the rest.
fn place(repository: &gix::Repository, name: &gix::refs::FullNameRef) -> PathBuf {
    use gix::refs::Category;
    let own = matches!(
        name.category(),
        None | Some(
            Category::PseudoRef
                | Category::Bisect
                | Category::Rewritten
                | Category::WorktreePrivate
        )
    );
    let base = if own {
        repository.git_dir()
    } else {
        repository.common_dir()
    };
    base.join(std::ffi::OsStr::from_bytes(name.as_bstr()))
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use gix::discover::upwards::Error as Search;

    use super::{Unopened, held_to_pins, opened, owned, owner, unopened};

    #[test]
    fn a_repository_is_read_where_the_user_owns_every_place_of_it_and_else_not() {
        let at = tempfile::Builder::new()
            .prefix("owned-")
            .tempdir()
            .expect("a directory");
        for directory in [".git/objects", ".git/refs/heads"] {
            std::fs::create_dir_all(at.path().join(directory)).expect("its directory");
        }
        std::fs::write(at.path().join(".git/HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
        let user = rustix::process::geteuid().as_raw();
        let repository = opened(at.path()).expect("opened");
        let repository = owned(repository, user).expect("this user's");
        // Another user -- what `SUDO_UID` names for root -- owns none of it:
        // the working tree is the first place refused.
        let refused = owned(repository, user.wrapping_add(1)).expect_err("another user's");
        let Unopened::Untrusted(place) = refused else {
            panic!("no refusal: {refused:?}");
        };
        assert_eq!(place, at.path().display().to_string());
    }

    #[test]
    fn what_is_taken_out_is_gone_and_a_pinned_key_read_back_otherwise_opens_nothing() {
        let at = tempfile::Builder::new()
            .prefix("pinned-")
            .tempdir()
            .expect("a directory");
        for directory in [".git/objects", ".git/refs/heads"] {
            std::fs::create_dir_all(at.path().join(directory)).expect("its directory");
        }
        std::fs::write(at.path().join(".git/HEAD"), b"ref: refs/heads/main\n").expect("HEAD");
        // Every key at its weak value, in a spelling of another case and in
        // two sections: each is pinned all the same. And files outside the
        // repository, and a driver: each taken out.
        std::fs::write(
            at.path().join(".git/config"),
            b"[core]\n\tIGNORECASE = true\n\tprecomposeunicode = true\n\t\
              excludesfile = /elsewhere/ignore\n\tattributesFile = /elsewhere/attributes\n\
              [gitoxide]\n\tparseprecious = true\n[filter \"probe\"]\n\tclean = probe\n\
              [core]\n\tignoreCase = yes\n",
        )
        .expect("its configuration");
        let mut repository = opened(at.path()).expect("opened");
        held_to_pins(&repository).expect("each pinned");
        for key in [
            "core.excludesFile",
            "core.attributesFile",
            "filter.probe.clean",
        ] {
            assert_eq!(repository.config_snapshot().string(key), None, "{key}");
        }
        // As the walk reads them.
        let capabilities = repository.filesystem_options().expect("read");
        assert!(!capabilities.ignore_case && !capabilities.precompose_unicode);
        // A value set after the pinning, as no configuration read can be:
        // what reads back otherwise is named, and refused.
        let mut configuration = repository.config_snapshot_mut();
        configuration
            .set_value(&gix::config::tree::Gitoxide::PARSE_PRECIOUS, "true")
            .expect("set");
        let repository = configuration.commit().expect("committed");
        assert_eq!(
            held_to_pins(repository).expect_err("unpinned").to_string(),
            "the configuration's gitoxide.parsePrecious reads back otherwise than false, the \
             value it was pinned to, by which paths are matched byte for byte"
        );
    }

    #[test]
    fn root_reads_as_its_own_what_sudo_s_user_owns_and_no_one_else_does() {
        // Git's rule: SUDO_UID speaks for root alone, and in its place.
        assert_eq!(owner(1000, None), 1000);
        assert_eq!(owner(1000, Some(1001)), 1000);
        assert_eq!(owner(0, None), 0);
        assert_eq!(owner(0, Some(1001)), 1001);
    }

    #[test]
    fn what_the_search_says_is_said_as_no_repository_another_user_s_or_a_failure() {
        let directory = Path::new("/src/crate");
        let said = |error: Search| unopened(directory, gix::Error::from_error(error)).to_string();
        for absent in [
            Search::NoGitRepository {
                path: directory.to_path_buf(),
            },
            Search::NoGitRepositoryWithinCeiling {
                path: directory.to_path_buf(),
                ceiling_height: 1,
            },
        ] {
            assert_eq!(said(absent), "no Git repository holds /src/crate");
        }
        assert_eq!(
            said(Search::NoGitRepositoryWithinFs {
                path: directory.to_path_buf(),
                limit: PathBuf::from("/src"),
            }),
            "no Git repository holds /src/crate on its file system: the search stops at /src, \
             which is on another, as Git's does"
        );
        assert_eq!(
            said(Search::NoTrustedGitRepository {
                path: directory.to_path_buf(),
                candidate: PathBuf::from("/src/.git"),
                required: gix::sec::Trust::Full,
                trust: gix::sec::Trust::Reduced,
            }),
            "the repository at /src/.git is another user's, and a repository this user does not \
             own is not read (Git's safe.directory)"
        );
        let failed = unopened(
            directory,
            gix::Error::from_error(std::io::Error::other("the disk is gone")),
        );
        assert_eq!(
            failed.to_string(),
            "the repository holding /src/crate cannot be opened"
        );
        let Unopened::Unopenable(_, cause) = failed else {
            panic!("a failure to read is no refusal: {failed:?}");
        };
        assert_eq!(cause.to_string(), "the disk is gone");
    }
}
