// SPDX-License-Identifier: Apache-2.0

//! The snapshot: **a version holds exactly what the build reads** (research
//! `project-store.md` §6.2, decision 0375).
//!
//! What the build reads of a project is said once, by the place that
//! resolves every input: the project's file and its machines' files, the
//! lock list, every file a variable reads, every source a machine copies and
//! every file a test lays (`atomos_config::inputs`), each with how the build
//! reads it ([`Reading`]). A [`Selection`] gathers them, each by its path in
//! the project's directory; a source outside it -- an absolute path not
//! below it, a path that climbs out, a link on the way that leads out -- is
//! refused ([`Error::Outside`]), as the configuration's own check refuses it
//! at its place first (REQ-RESOURCE-84). There is no ignore file to get
//! wrong.
//!
//! [`Selection::survey`] reads each input with **the build's own reader of
//! sources** (`atomos_modulekit::sources`), so that the version and the
//! build cannot disagree about what a source is: a file and whether its
//! owner may execute it, a directory, a link as it is. It walks a path a
//! name at a time and never through a link: a link on the way is held as a
//! link, and the walk goes on where it leads, inside the project, or the
//! input is refused. A link a version holds leads to a place inside the
//! project, followed as the kernel follows it, through every link on the
//! way (`atomos_config::links`, the rule the check step holds a copied link
//! to as well), so that a version written out elsewhere means what it meant
//! here; one that leads out of it where the build copies it as a link is
//! refused, by its path. The places beside the project's file that hold
//! what no version may -- the replica, the admission register, the brake's
//! records, the vault, the keys ([`Selection::new`]) -- are refused where an
//! input reaches into them.
//!
//! [`Survey::write`] writes what was read as the version's objects, and
//! answers its tree's name; [`Survey::unreferenced`] lists the files of the
//! project's directory nothing reads, so that `validate` says them and
//! nothing is left out of a version without a word.
//!
//! ```text
//!   the inputs  --(the build's reader)-->  survey  --(write)-->  tree name
//!                                            |
//!                                            +--> what nothing reads
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

use atomos_config::links::{self, Leads};
use atomos_ledger::store::Store;
use atomos_modulekit::sources::{self, Source, Sources};
use atomos_statement::Digest;

use crate::object::{self, Kind, Objects};
use crate::tree::{self, Entry, Mode, Name, Tree};

/// The most links a path is followed through: the kernel's own bound
/// (`ELOOP`, `path_resolution(7)`).
pub const MOST_LINKS: usize = 40;

/// The name of a Git repository's directory: a person's own, over the
/// project (research `project-store.md` §6.11), which `validate`'s list of
/// what nothing reads passes over, and none a version holds or a checkout
/// writes into -- what Git keeps is Git's, never the project's (Q-491).
pub(crate) const GIT: &str = ".git";

/// The files Git reads out of a working tree a person keeps over the
/// project -- which files it ignores (gitignore(5), one `atomos init`
/// writes so that the keys are), their attributes (gitattributes(5)), its
/// submodules (gitmodules(5)) -- which `validate`'s list of what nothing
/// reads passes over too: a person's Git's, which the build never reads. A
/// version holds one where the build reads it all the same.
const GIT_FILES: [&str; 3] = [".gitignore", ".gitattributes", ".gitmodules"];

/// How the build reads an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reading {
    /// One thing as it is, a link not followed: a copy's source, a test's
    /// file.
    Itself,
    /// One file, a link to it followed: the project's file, a machine's,
    /// the lock list, a variable's file.
    Followed,
    /// A directory and everything in it, a link to it followed and none in
    /// it: a copy made `recursive`.
    Tree {
        /// Whether names beginning with a dot come along.
        dot_files: bool,
    },
}

/// What the build reads of a project, gathered before it is read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Selection {
    withheld: BTreeSet<String>,
    inputs: BTreeSet<(String, Reading)>,
    absolute: BTreeSet<(String, Reading)>,
}

atomos_error::error! {
    /// Why a version could not be taken.
    #[derive(Debug)]
    pub enum Error {
        /// The build's reader of sources could not read an input.
        #[error("a source the build reads could not be read")]
        Source {
            /// Why.
            #[source]
            why: sources::Error,
        },
        /// An input in a place beside the project's file no version holds.
        #[error(
            "{path} is in {place}, which no version holds: the replica, the register, the brake's \
             records, the vault and the keys stay where they are"
        )]
        Withheld {
            /// The input, in the project's directory.
            path: String,
            /// The place.
            place: String,
        },
        /// A path of a Git repository, which no version holds (Q-491).
        #[error(
            "{path} is in a Git repository, which no version holds: atomos never reads one, and a \
             version written out never writes into one"
        )]
        Git {
            /// The path, in the project's directory.
            path: String,
        },
        /// An input outside the project's directory: an absolute path not
        /// below it, one whose `..` climbs out of it, or one a link on the way
        /// leads out of it. A configuration names files of the project alone
        /// (REQ-RESOURCE-84), and its check refuses such a source first.
        #[error(
            "{path} lies outside the project: a configuration names files of the project alone, and \
             a version holds them"
        )]
        Outside {
            /// The input, as it is named.
            path: String,
        },
        /// A link the build copies as a link, leading out of the project.
        #[error(
            "{path} is a link to {target:?}, which leads out of the project: a version holds a link \
             to a place inside it alone"
        )]
        LeadsOut {
            /// The link, in the project's directory.
            path: String,
            /// Where it leads.
            target: String,
        },
        /// A path reached through more links than [`MOST_LINKS`].
        #[error("{path} is reached through more than {MOST_LINKS} links")]
        Links {
            /// The path, in the project's directory.
            path: String,
        },
        /// A directory, where the build reads one file.
        #[error("{path} is a directory, where the build reads a file")]
        Directory {
            /// The path, in the project's directory.
            path: String,
        },
        /// A file, where the build reads a directory or a path below one.
        #[error("{path} is a file, where the build reads a directory or a path below one")]
        File {
            /// The path, in the project's directory.
            path: String,
        },
        /// A name no tree can hold.
        #[error("{path} cannot be named in a version")]
        Name {
            /// The path, in the project's directory.
            path: String,
            /// Why.
            #[source]
            why: tree::Misnamed,
        },
        /// An object of the version could not be written.
        #[error("the version could not be written")]
        Object(#[source] object::Error),
        /// Where a link of the project leads could not be read.
        #[error("where the link {path} leads could not be read")]
        Resolving {
            /// The link, in the project's directory.
            path: String,
            /// Why.
            #[source]
            why: io::Error,
        },
        /// A directory of the project could not be listed.
        #[error("{path} could not be listed")]
        Listing {
            /// The directory.
            path: String,
            /// Why.
            #[source]
            why: io::Error,
        },
    }
}

impl Selection {
    /// Nothing selected yet, of a project whose directory holds the places
    /// `withheld` beside its file -- the replica, the admission register,
    /// the brake's records, the vault, the keys -- which no version holds.
    #[must_use]
    pub fn new(withheld: impl IntoIterator<Item = String>) -> Self {
        Self {
            withheld: withheld.into_iter().collect(),
            ..Self::default()
        }
    }

    /// `from`, as a file in the directory `directory` of the project names
    /// it -- a path relative to the project's directory, empty for the
    /// project's own -- read as `reading`. An absolute one is taken by its
    /// path below the project's directory where it lies there, and is
    /// refused by the survey otherwise; so is one whose `..` climbs out of
    /// it, which the survey finds as the build's reader does: after the
    /// links on its way.
    pub fn add(&mut self, directory: &str, from: &str, reading: Reading) {
        if from.starts_with('/') {
            self.absolute.insert((from.to_owned(), reading));
        } else if directory.starts_with('/') {
            self.absolute.insert((joined(directory, from), reading));
        } else {
            self.inputs.insert((joined(directory, from), reading));
        }
    }

    /// Every input read, as the build reads it, from the project's
    /// directory `root`.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the input that could not be taken.
    pub fn survey(&self, root: &Path) -> Result<Survey, Error> {
        let sources = Sources::new(root);
        let mut survey = Survey {
            held: BTreeMap::new(),
            withheld: self.withheld.clone(),
        };
        // An absolute path is read by its names as written: below the
        // project's directory, as written too, it is one of the project's.
        let at = std::path::absolute(root).unwrap_or_default();
        let mut inputs = self.inputs.clone();
        for (path, reading) in &self.absolute {
            match Path::new(path).strip_prefix(&at) {
                Ok(relative) => {
                    inputs.insert((relative.to_string_lossy().into_owned(), *reading));
                }
                Err(_) => {
                    return Err(Error::Outside { path: path.clone() });
                }
            }
        }
        for (path, reading) in &inputs {
            self.taken((&sources, root), path, *reading, &mut survey, 0)?;
        }
        Ok(survey)
    }

    /// The input `path` taken into `survey`, a name at a time as the
    /// kernel resolves it -- a `..` against the directory the walk is in,
    /// after the links before it -- after `links` links followed on the way
    /// to it.
    fn taken(
        &self,
        (sources, root): (&Sources, &Path),
        path: &str,
        reading: Reading,
        survey: &mut Survey,
        links: usize,
    ) -> Result<(), Error> {
        let names: Vec<&str> = path
            .split('/')
            .filter(|name| !name.is_empty() && *name != ".")
            .collect();
        let mut at = String::new();
        for (index, name) in names.iter().enumerate() {
            let last = index + 1 == names.len();
            if *name == ".." {
                if at.is_empty() {
                    return Err(Error::Outside {
                        path: path.to_owned(),
                    });
                }
                at = at
                    .rsplit_once('/')
                    .map_or_else(String::new, |(above, _)| above.to_owned());
                if last {
                    return self.directory((sources, root), &at, reading, survey);
                }
                continue;
            }
            let here = joined(&at, name);
            self.holdable(&here, path)?;
            match sources.read(&here).map_err(|why| Error::Source { why })? {
                Source::Directory if !last => at = here,
                Source::Directory => {
                    return self.directory((sources, root), &here, reading, survey);
                }
                Source::Symlink { target } => {
                    if links >= MOST_LINKS {
                        return Err(Error::Links {
                            path: path.to_owned(),
                        });
                    }
                    if leads(root, &here, &target)? == Leads::Outside {
                        if last && reading == Reading::Itself {
                            return Err(Error::LeadsOut { path: here, target });
                        }
                        return Err(Error::Outside {
                            path: path.to_owned(),
                        });
                    }
                    let followed = joined(&joined(&at, &target), &names[index + 1..].join("/"));
                    survey.held.insert(here, Source::Symlink { target });
                    // A link copied as itself is held as a link, and what it
                    // leads to too: the build looks at it to tell a file
                    // from a tree, and refuses the copy where it is neither.
                    let reading = if last && reading == Reading::Itself {
                        Reading::Followed
                    } else {
                        reading
                    };
                    return self.taken((sources, root), &followed, reading, survey, links + 1);
                }
                file @ Source::File { .. } if last => {
                    if let Reading::Tree { .. } = reading {
                        return Err(Error::File { path: here });
                    }
                    survey.held.insert(here, file);
                    return Ok(());
                }
                Source::File { .. } => return Err(Error::File { path: here }),
            }
        }
        // No name at all: the project's directory itself.
        self.directory((sources, root), "", reading, survey)
    }

    /// Whether a version may hold the path `path` -- the input `input`, or
    /// on the way to it: never one in a withheld place, nor one of a Git
    /// repository.
    fn holdable(&self, path: &str, input: &str) -> Result<(), Error> {
        if let Some(first) = path.split('/').next()
            && self.withheld.contains(first)
        {
            return Err(Error::Withheld {
                path: input.to_owned(),
                place: first.to_owned(),
            });
        }
        if path.split('/').any(|name| name == GIT) {
            return Err(Error::Git {
                path: input.to_owned(),
            });
        }
        Ok(())
    }

    /// The directory `path` -- empty for the project's own -- taken as an
    /// input read as `reading`: walked, where it is a tree's root.
    fn directory(
        &self,
        (sources, root): (&Sources, &Path),
        path: &str,
        reading: Reading,
        survey: &mut Survey,
    ) -> Result<(), Error> {
        let Reading::Tree { dot_files } = reading else {
            return Err(Error::Directory {
                path: for_the_reader(path).to_owned(),
            });
        };
        if !path.is_empty() {
            survey.held.insert(path.to_owned(), Source::Directory);
        }
        for (relative, source) in sources
            .walk(for_the_reader(path), dot_files)
            .map_err(|why| Error::Source { why })?
        {
            let held = joined(path, &relative);
            self.holdable(&held, &held)?;
            if let Source::Symlink { target } = &source
                && leads(root, &held, target)? == Leads::Outside
            {
                return Err(Error::LeadsOut {
                    path: held,
                    target: target.clone(),
                });
            }
            survey.held.insert(held, source);
        }
        Ok(())
    }
}

/// What the build reads of a project, read: each thing by its path in the
/// project's directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survey {
    held: BTreeMap<String, Source>,
    withheld: BTreeSet<String>,
}

impl Survey {
    /// Every path the version holds, in their order: its files, its links
    /// and its directories.
    pub fn held(&self) -> impl Iterator<Item = &str> {
        self.held.keys().map(String::as_str)
    }

    /// What was read written into `objects` as a version: its tree's name.
    ///
    /// # Errors
    ///
    /// [`Error::Object`] where an object cannot be written, and
    /// [`Error::Name`] for a name no tree can hold.
    pub fn write<S: Store>(&self, objects: &Objects<S>) -> Result<Digest, Error> {
        let mut trees: BTreeMap<&str, Tree> = BTreeMap::from([("", Tree::new())]);
        for (path, source) in &self.held {
            for above in ancestors(path) {
                trees.entry(above).or_default();
            }
            let (mode, bytes) = match source {
                Source::Directory => {
                    trees.entry(path).or_default();
                    continue;
                }
                Source::File {
                    contents,
                    executable,
                } => (
                    if *executable {
                        Mode::Executable
                    } else {
                        Mode::File
                    },
                    contents.as_slice(),
                ),
                Source::Symlink { target } => (Mode::Link, target.as_bytes()),
            };
            let digest = objects.write(Kind::Blob, bytes).map_err(Error::Object)?;
            let (parent, name) = split(path)?;
            trees
                .entry(parent)
                .or_default()
                .insert(name, Entry { mode, digest });
        }
        // The deepest first, so that every directory is written before the
        // one above it names it.
        let mut order: Vec<&str> = trees
            .keys()
            .copied()
            .filter(|path| !path.is_empty())
            .collect();
        order.sort_by_key(|path| std::cmp::Reverse(path.matches('/').count()));
        for path in order {
            let tree = trees.remove(path).unwrap_or_default();
            let digest = objects
                .write(Kind::Tree, &tree.bytes())
                .map_err(Error::Object)?;
            let (parent, name) = split(path)?;
            trees.entry(parent).or_default().insert(
                name,
                Entry {
                    mode: Mode::Directory,
                    digest,
                },
            );
        }
        let root = trees.remove("").unwrap_or_default();
        objects
            .write(Kind::Tree, &root.bytes())
            .map_err(Error::Object)
    }

    /// Every file and link in the project's directory `root` that nothing
    /// the build reads is, by its path, in order -- but for the places
    /// beside the project's file no version holds, a person's own Git
    /// repository and the files Git reads from the working tree, wherever
    /// they are, and the files `known` of the project's directory -- those a
    /// program writes there for the people and the agents that work on the
    /// project, and knows of, such as the `AGENTS.md` `atomos init` writes.
    ///
    /// # Errors
    ///
    /// [`Error::Listing`] for a directory that cannot be listed.
    pub fn unreferenced(&self, root: &Path, known: &[&str]) -> Result<Vec<String>, Error> {
        let mut found = Vec::new();
        let mut pending = vec![String::new()];
        while let Some(directory) = pending.pop() {
            let place = if directory.is_empty() {
                root.to_path_buf()
            } else {
                root.join(&directory)
            };
            let unlisted = |why| Error::Listing {
                path: place.display().to_string(),
                why,
            };
            for entry in std::fs::read_dir(&place).map_err(unlisted)? {
                let entry = entry.map_err(unlisted)?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if name == GIT
                    || GIT_FILES.contains(&name.as_str())
                    || (directory.is_empty()
                        && (self.withheld.contains(&name) || known.contains(&name.as_str())))
                {
                    continue;
                }
                let path = joined(&directory, &name);
                if entry.file_type().map_err(unlisted)?.is_dir() {
                    pending.push(path);
                } else if !self.held.contains_key(&path) {
                    found.push(path);
                }
            }
        }
        // In an order of its own, never the listing's (§5d rule 41).
        found.sort();
        Ok(found)
    }
}

/// Where the link at `path` in the project's directory `root`, whose
/// target is `target`, leads: followed on the disk as the kernel follows
/// it (`atomos_config::links`).
fn leads(root: &Path, path: &str, target: &str) -> Result<Leads, Error> {
    links::leads(path, target, links::on_disk(root)).map_err(|why| Error::Resolving {
        path: path.to_owned(),
        why,
    })
}

/// `name` below `directory`, either of which may be empty.
pub(crate) fn joined(directory: &str, name: &str) -> String {
    match (directory.is_empty(), name.is_empty()) {
        (true, _) => name.to_owned(),
        (false, true) => directory.to_owned(),
        (false, false) => format!("{directory}/{name}"),
    }
}

/// A path as the build's reader takes it: the project's directory as `.`.
fn for_the_reader(path: &str) -> &str {
    if path.is_empty() { "." } else { path }
}

/// Every directory above `path`, the project's own -- the empty path --
/// first.
fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::once("").chain(
        path.match_indices('/')
            .map(move |(index, _)| &path[..index]),
    )
}

/// The directory `path` is in and its name there.
fn split(path: &str) -> Result<(&str, Name), Error> {
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
    let name = name.parse().map_err(|why| Error::Name {
        path: path.to_owned(),
        why,
    })?;
    Ok((parent, name))
}

#[cfg(test)]
mod tests {
    use super::{ancestors, joined};

    #[test]
    fn a_path_has_the_directories_above_it_and_joins_as_one() {
        // Technique: known answer; oracle: a path's names.
        assert_eq!(ancestors("a/b/c").collect::<Vec<_>>(), ["", "a", "a/b"]);
        assert_eq!(ancestors("a").collect::<Vec<_>>(), [""]);
        assert_eq!(joined("", "a"), "a");
        assert_eq!(joined("a", ""), "a");
        assert_eq!(joined("a", "b"), "a/b");
    }
}
