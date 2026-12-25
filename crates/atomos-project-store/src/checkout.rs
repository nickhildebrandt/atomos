// SPDX-License-Identifier: Apache-2.0

//! Checkout: a version's tree written into a working directory (research
//! `project-store.md` §6.2 and §9 P1, decision 0375).
//!
//! **Nothing a person changed is overwritten.** Each path the version names,
//! or the version the directory was taken from names, is in one of three
//! states in the working directory: as the version has it -- left as it is
//! --, as the version it was taken from has it -- a thing nobody changed
//! since, replaced by the version's or taken away where the version has
//! none --, or neither: a change of the person's. A checkout that meets one
//! writes nothing at all and names every such path ([`Error::Differs`]): a
//! change is never lost, and a working directory is never left half one
//! version and half the other by a refusal. What neither version names is
//! nobody's business here and is left alone, and a directory is taken away
//! only where every entry in it is the version's own.
//!
//! The working directory is read by the build's own reader of sources
//! (`atomos_modulekit::sources`), as the snapshot reads it, so that "as the
//! version has it" means what the snapshot would take: a file's bytes and
//! whether its owner may execute it, a link's target, a directory's entries.
//! A file is written whole beside its place and put into it in one rename,
//! synced with its directory, at the mode a copy without a declared one has
//! in an image (`0644`, or `0755` where it is executable) -- by the one way
//! a file is replaced (`atomos_syscall_process::replacement`) -- and nothing
//! is ever written through a link: a path is descended only where the
//! working directory holds a directory there. A file or a link the version
//! replaces by a file or a link is replaced in that one rename, never taken
//! away first: a checkout cut short leaves each path as one version or the
//! other has it, and a second run from the same version finishes it.

use std::collections::BTreeSet;
use std::io::{self, Write as _};
use std::path::Path;

use atomos_config::links::{self, Found, Leads};
use atomos_ledger::store::Store;
use atomos_modulekit::sources::{self, Source, Sources};
use atomos_statement::Digest;
use atomos_syscall_process::replacement::{self, Attributes, Existing, Name};

use crate::object::{self, Kind, Objects};
use crate::snapshot::{GIT, joined};
use crate::tree::{self, Entry, Mode, Tree};

/// What a checkout did, each path in the working directory in the order it
/// was done.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Written {
    /// The paths taken away: the version it was taken from had them, and
    /// this one has them otherwise or not at all.
    pub removed: Vec<String>,
    /// The paths written: files, links and directories of the version.
    pub written: Vec<String>,
}

/// Why a version could not be checked out.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An object of a version could not be read.
    #[error("a version could not be read")]
    Object(#[source] object::Error),
    /// A tree of a version is not in a tree's one encoding.
    #[error("the tree {name} could not be read")]
    Tree {
        /// The tree's name.
        name: Digest,
        /// Why.
        #[source]
        why: tree::Error,
    },
    /// A path of the working directory could not be read.
    #[error("the working directory could not be read")]
    Working(#[source] sources::Error),
    /// A directory of the working directory could not be listed.
    #[error("{path} could not be listed")]
    Listing {
        /// The directory, in the working directory.
        path: String,
        /// Why.
        #[source]
        why: io::Error,
    },
    /// A path of the working directory could not be written or taken away.
    #[error("{path} could not be written")]
    Write {
        /// The path, in the working directory.
        path: String,
        /// Why.
        #[source]
        why: io::Error,
    },
    /// A version naming a place beside the project's file no version holds.
    #[error("the version names {path}, which no version holds: nothing was written")]
    Withheld {
        /// The place.
        path: String,
    },
    /// A version naming a path of a Git repository, which no version holds.
    #[error(
        "the version names {path}, in a Git repository, which no version holds: nothing was written"
    )]
    Git {
        /// The path.
        path: String,
    },
    /// A version naming a link that leads out of the project.
    #[error(
        "the version names {path}, a link to {target:?}, which leads out of the project: nothing \
         was written"
    )]
    LeadsOut {
        /// The link.
        path: String,
        /// Where it leads.
        target: String,
    },
    /// A version naming a link whose target is not UTF-8.
    #[error("the version names {path}, a link whose target is not UTF-8: nothing was written")]
    Target {
        /// The link.
        path: String,
    },
    /// Versions naming more paths than a checkout plans.
    #[error("the versions name more than {most} paths: nothing was written")]
    Many {
        /// The bound, [`MOST_PATHS`].
        most: usize,
    },
    /// A version naming a path deeper than a checkout descends.
    #[error(
        "the version names {path}, below more than {MOST_DEPTH} directories: nothing was written"
    )]
    Deep {
        /// The path.
        path: String,
    },
    /// Paths a person changed since the version the directory was taken
    /// from, which the checkout would overwrite or take away.
    #[error(
        "the working directory differs from both the version and the one it was taken from at {}: \
         nothing was written",
        paths.join(", ")
    )]
    Differs {
        /// The paths, in the working directory.
        paths: Vec<String>,
    },
}

/// The most paths a checkout plans, those of both versions together: far
/// past any project's, and a bound on what a version from elsewhere --
/// one subtree named under many names, level upon level -- can make a
/// checkout walk.
pub const MOST_PATHS: usize = 1 << 20;

/// The most directories a path of a checkout lies below: far past any
/// project's, and a bound on how deep a version from elsewhere can make a
/// checkout descend.
pub const MOST_DEPTH: usize = 256;

/// What a step writes, read and checked while the checkout is planned, so
/// that no object a write needs is found missing after another was written.
#[derive(Debug)]
enum Content {
    /// A directory, made empty.
    Directory,
    /// A link, to its target.
    Link(String),
    /// A file, its bytes, executable or not.
    File(Vec<u8>, bool),
}

/// A step of a checkout, planned before any is taken.
#[derive(Debug)]
enum Step {
    /// A file or a link taken away.
    Remove(String),
    /// An empty directory taken away.
    RemoveDirectory(String),
    /// What the version has written where nothing is, or -- a file or a
    /// link -- over the file or the link of the version it was taken from
    /// there, in one rename, where it is `over` one.
    Write {
        /// The path.
        path: String,
        /// What is written.
        content: Content,
        /// Whether it replaces a file or a link there.
        over: bool,
    },
}

/// A checkout's steps, the paths a person changed, and how many paths it
/// planned.
#[derive(Debug, Default)]
struct Plan {
    removals: Vec<Step>,
    writes: Vec<Step>,
    differs: Vec<String>,
    paths: usize,
}

/// The version whose tree is `version` written into the working directory
/// `directory` -- made where it is not there -- which was taken from the
/// version whose tree is `taken_from`, or from none. The places `withheld`
/// beside the project's file -- the replica, the vault, the keys -- are no
/// version's, and a version naming one is refused.
///
/// The whole checkout is planned before anything is written: every object
/// it writes read and checked, every path compared. A refusal therefore
/// writes nothing.
///
/// # Errors
///
/// [`Error::Differs`] naming every path a person changed that the checkout
/// would overwrite, with nothing written; [`Error::Withheld`], [`Error::Git`]
/// and [`Error::LeadsOut`] for a version that names a withheld place, a Git
/// repository or a link out of the project; [`Error::Many`] and
/// [`Error::Deep`] for one past the bounds; and the others where an object,
/// the working directory or a write fails.
pub fn checkout<S: Store>(
    objects: &Objects<S>,
    version: &Digest,
    taken_from: Option<&Digest>,
    directory: &Path,
    withheld: &[String],
) -> Result<Written, Error> {
    let target = tree_of(objects, version)?;
    let base = match taken_from {
        Some(name) => tree_of(objects, name)?,
        None => Tree::new(),
    };
    let checking = Checking {
        objects,
        sources: Sources::new(directory),
        directory,
        withheld,
        version: &target,
    };
    let mut plan = Plan::default();
    checking.entries("", &target, &base, &mut plan)?;
    if !plan.differs.is_empty() {
        return Err(Error::Differs {
            paths: plan.differs,
        });
    }
    std::fs::create_dir_all(directory).map_err(|why| Error::Write {
        path: directory.display().to_string(),
        why,
    })?;
    let mut written = Written::default();
    for step in plan.removals.into_iter().chain(plan.writes) {
        checking.take(step, &mut written)?;
    }
    Ok(written)
}

/// The tree named `name` in `objects`, read and checked.
fn tree_of<S: Store>(objects: &Objects<S>, name: &Digest) -> Result<Tree, Error> {
    let bytes = objects.read(Kind::Tree, name).map_err(Error::Object)?;
    tree::read(&bytes).map_err(|why| Error::Tree { name: *name, why })
}

/// A checkout under way: the objects it reads, the working directory, the
/// places no version holds, and the root of the version it writes.
struct Checking<'a, S> {
    objects: &'a Objects<S>,
    sources: Sources,
    directory: &'a Path,
    withheld: &'a [String],
    version: &'a Tree,
}

impl<S: Store> Checking<'_, S> {
    /// The tree named `name`, read and checked.
    fn tree(&self, name: &Digest) -> Result<Tree, Error> {
        tree_of(self.objects, name)
    }

    /// What the version holds at `path`, as a link's resolution meets it
    /// (`atomos_config::links`).
    fn found(&self, path: &str) -> Result<Found, Error> {
        let (above, last) = path.rsplit_once('/').unwrap_or(("", path));
        let mut below: Option<Tree> = None;
        for name in above.split('/').filter(|name| !name.is_empty()) {
            match below.as_ref().unwrap_or(self.version).get(name).copied() {
                Some(Entry {
                    mode: Mode::Directory,
                    digest,
                }) => below = Some(self.tree(&digest)?),
                _ => return Ok(Found::Missing),
            }
        }
        Ok(
            match below.as_ref().unwrap_or(self.version).get(last).copied() {
                None => Found::Missing,
                Some(entry) => match entry.mode {
                    Mode::Directory => Found::Directory,
                    Mode::Link => Found::Link(self.link(path, entry)?),
                    Mode::File | Mode::Executable => Found::Other,
                },
            },
        )
    }

    /// The target of the version's link `entry` at `path`, read and checked.
    fn link(&self, path: &str, entry: Entry) -> Result<String, Error> {
        let bytes = self
            .objects
            .read(Kind::Blob, &entry.digest)
            .map_err(Error::Object)?;
        String::from_utf8(bytes).map_err(|_| Error::Target {
            path: path.to_owned(),
        })
    }

    /// What the working directory holds at `path`; none where nothing is.
    fn working(&self, path: &str) -> Result<Option<Source>, Error> {
        match self.sources.read(path) {
            Ok(source) => Ok(Some(source)),
            Err(sources::Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                Ok(None)
            }
            Err(why) => Err(Error::Working(why)),
        }
    }

    /// The path `path` counted into `plan`, where a version may name it:
    /// within the bounds, in no withheld place and no Git repository.
    fn counted(&self, path: &str, plan: &mut Plan) -> Result<(), Error> {
        plan.paths += 1;
        if plan.paths > MOST_PATHS {
            return Err(Error::Many { most: MOST_PATHS });
        }
        if path.matches('/').count() > MOST_DEPTH {
            return Err(Error::Deep {
                path: path.to_owned(),
            });
        }
        if path.split('/').any(|name| name == GIT) {
            return Err(Error::Git {
                path: path.to_owned(),
            });
        }
        if self.withheld.iter().any(|place| place == path) {
            return Err(Error::Withheld {
                path: path.to_owned(),
            });
        }
        Ok(())
    }

    /// The entries of the directory `path`, which the working directory
    /// holds as a directory, planned: each that `target` or `base` names.
    fn entries(
        &self,
        path: &str,
        target: &Tree,
        base: &Tree,
        plan: &mut Plan,
    ) -> Result<(), Error> {
        let names: BTreeSet<&str> = target
            .entries()
            .chain(base.entries())
            .map(|(name, _)| name.as_ref())
            .collect();
        for name in names {
            self.planned(
                &joined(path, name),
                target.get(name).copied(),
                base.get(name).copied(),
                plan,
            )?;
        }
        Ok(())
    }

    /// The path `path` planned, which `target` is in the version and `base`
    /// in the one the working directory was taken from.
    fn planned(
        &self,
        path: &str,
        target: Option<Entry>,
        base: Option<Entry>,
        plan: &mut Plan,
    ) -> Result<(), Error> {
        self.counted(path, plan)?;
        // The same in both versions: nothing of the checkout's, whatever
        // the person did with it.
        if target == base {
            return Ok(());
        }
        let working = self.working(path)?;
        if let (
            Some(Source::Directory),
            Some(
                entry @ Entry {
                    mode: Mode::Directory,
                    ..
                },
            ),
        ) = (&working, target)
        {
            let inner = match base {
                Some(Entry {
                    mode: Mode::Directory,
                    digest,
                }) => self.tree(&digest)?,
                _ => Tree::new(),
            };
            return self.entries(path, &self.tree(&entry.digest)?, &inner, plan);
        }
        if self.is(path, working.as_ref(), target)? {
            return Ok(());
        }
        if !self.is(path, working.as_ref(), base)? {
            plan.differs.push(path.to_owned());
            return Ok(());
        }
        // A file or a link over a file or a link: one rename over it.
        let over = matches!(
            (base, target),
            (Some(base), Some(target))
                if base.mode != Mode::Directory && target.mode != Mode::Directory
        );
        if let Some(base) = base
            && !over
        {
            self.removed(path, base, plan)?;
        }
        if let Some(target) = target {
            self.written(path, target, over, plan)?;
        }
        Ok(())
    }

    /// Whether the working directory holds at `path` -- found there as
    /// `working` -- what `entry` is; nothing, where it is none.
    fn is(
        &self,
        path: &str,
        working: Option<&Source>,
        entry: Option<Entry>,
    ) -> Result<bool, Error> {
        Ok(match (working, entry) {
            (None, None) => true,
            (
                Some(Source::File {
                    contents,
                    executable,
                }),
                Some(Entry { mode, digest }),
            ) => {
                mode == if *executable {
                    Mode::Executable
                } else {
                    Mode::File
                } && Kind::Blob.name(contents) == digest
            }
            (Some(Source::Symlink { target }), Some(Entry { mode, digest })) => {
                mode == Mode::Link && Kind::Blob.name(target.as_bytes()) == digest
            }
            (
                Some(Source::Directory),
                Some(Entry {
                    mode: Mode::Directory,
                    digest,
                }),
            ) => self.directory_is(path, &self.tree(&digest)?)?,
            _ => false,
        })
    }

    /// Whether the working directory's directory `path` holds what `tree`
    /// is, and nothing else.
    fn directory_is(&self, path: &str, tree: &Tree) -> Result<bool, Error> {
        let unlisted = |why| Error::Listing {
            path: path.to_owned(),
            why,
        };
        let listed = std::fs::read_dir(self.directory.join(path)).map_err(unlisted)?;
        let mut names = BTreeSet::new();
        for entry in listed {
            let entry = entry.map_err(unlisted)?;
            names.insert(entry.file_name().to_string_lossy().into_owned());
        }
        if !names
            .iter()
            .map(String::as_str)
            .eq(tree.entries().map(|(name, _)| name.as_ref()))
        {
            return Ok(false);
        }
        for (name, entry) in tree.entries() {
            let inner = joined(path, name.as_ref());
            if !self.is(&inner, self.working(&inner)?.as_ref(), Some(*entry))? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The working directory's `path`, which holds what `entry` of the
    /// version it was taken from is, planned to be taken away: a directory's
    /// entries before it.
    fn removed(&self, path: &str, entry: Entry, plan: &mut Plan) -> Result<(), Error> {
        if entry.mode == Mode::Directory {
            for (name, inner) in self.tree(&entry.digest)?.entries() {
                let inner_path = joined(path, name.as_ref());
                self.counted(&inner_path, plan)?;
                self.removed(&inner_path, *inner, plan)?;
            }
            plan.removals.push(Step::RemoveDirectory(path.to_owned()));
        } else {
            plan.removals.push(Step::Remove(path.to_owned()));
        }
        Ok(())
    }

    /// The version's `entry` planned to be written at `path` -- where
    /// nothing will be, or `over` a file or a link -- a directory before its
    /// entries, every object read and checked now, and a link where it
    /// leads inside the version, followed as the kernel would follow it.
    fn written(&self, path: &str, entry: Entry, over: bool, plan: &mut Plan) -> Result<(), Error> {
        let content = match entry.mode {
            Mode::Directory => Content::Directory,
            Mode::Link => {
                let target = self.link(path, entry)?;
                if links::leads(path, &target, |at| self.found(at))? == Leads::Outside {
                    return Err(Error::LeadsOut {
                        path: path.to_owned(),
                        target,
                    });
                }
                Content::Link(target)
            }
            Mode::File | Mode::Executable => Content::File(
                self.objects
                    .read(Kind::Blob, &entry.digest)
                    .map_err(Error::Object)?,
                entry.mode == Mode::Executable,
            ),
        };
        plan.writes.push(Step::Write {
            path: path.to_owned(),
            content,
            over,
        });
        if entry.mode == Mode::Directory {
            for (name, inner) in self.tree(&entry.digest)?.entries() {
                let inner_path = joined(path, name.as_ref());
                self.counted(&inner_path, plan)?;
                self.written(&inner_path, *inner, false, plan)?;
            }
        }
        Ok(())
    }

    /// `step` taken, and said in `written`.
    fn take(&self, step: Step, written: &mut Written) -> Result<(), Error> {
        let (path, done) = match step {
            Step::Remove(path) => {
                let done = std::fs::remove_file(self.directory.join(&path));
                written.removed.push(path.clone());
                (path, done)
            }
            Step::RemoveDirectory(path) => {
                let done = std::fs::remove_dir(self.directory.join(&path));
                written.removed.push(path.clone());
                (path, done)
            }
            Step::Write {
                path,
                content,
                over,
            } => {
                let done = self.write(&path, content, over);
                written.written.push(path.clone());
                (path, done)
            }
        };
        done.map_err(|why| Error::Write { path, why })
    }

    /// `content` written at `path`: where nothing is, or `over` a file or a
    /// link, in one rename.
    fn write(&self, path: &str, content: Content, over: bool) -> Result<(), io::Error> {
        let place = self.directory.join(path);
        let existing = if over {
            Existing::Replaced
        } else {
            Existing::Refused
        };
        match content {
            Content::Directory => std::fs::create_dir(&place),
            Content::Link(target) if over => {
                // Made beside it under a name of the replacement's own, and
                // moved over it; one a run cut short left is made anew.
                let staged = place.with_file_name(format!(
                    "{}{}",
                    replacement::STAGING_PREFIX,
                    path.rsplit('/').next().unwrap_or(path)
                ));
                if std::fs::symlink_metadata(&staged).is_ok() {
                    std::fs::remove_file(&staged)?;
                }
                std::os::unix::fs::symlink(target, &staged)?;
                replacement::moved(Name::path(&staged), Name::path(&place), existing)
            }
            Content::Link(target) => std::os::unix::fs::symlink(target, &place),
            Content::File(bytes, executable) => replacement::replace(
                &place,
                Attributes::mode(sources::file_mode(executable)),
                existing,
                |mut file| file.write_all(&bytes),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::sources::Sources;

    use super::{Checking, Error, MOST_PATHS, Plan};
    use crate::object::Objects;
    use crate::tree::Tree;

    #[test]
    fn a_checkout_plans_no_more_paths_than_its_bound() {
        // Technique: boundary -- the last path a checkout plans and the
        // one past it, counted into a plan that holds the rest; oracle:
        // decision 0375 -- a version from elsewhere naming one subtree
        // under many names cannot make a checkout walk without end. The
        // bound is met here, not by a version of a million paths, which no
        // test would write in a second.
        let replica = tempfile::tempdir().expect("a directory");
        let objects = Objects::open(replica.path()).expect("the objects");
        let version = Tree::new();
        let checking = Checking {
            objects: &objects,
            sources: Sources::new(replica.path()),
            directory: replica.path(),
            withheld: &[],
            version: &version,
        };
        let mut plan = Plan {
            paths: MOST_PATHS - 1,
            ..Plan::default()
        };
        checking.counted("last", &mut plan).expect("the last path");
        let error = checking.counted("past", &mut plan).expect_err("one past");
        assert!(
            matches!(error, Error::Many { most } if most == MOST_PATHS),
            "{}",
            atomos_error::said(&error)
        );
    }
}
