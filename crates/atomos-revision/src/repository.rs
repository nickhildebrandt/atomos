// SPDX-License-Identifier: Apache-2.0

//! A Git repository found from a directory inside its working tree, as Git
//! finds it (`gitrepository-layout(5)`): the first directory up that has a
//! `.git` -- the repository's own directory, or in a linked worktree a file
//! that names it, `gitdir: <path>` -- and the common directory its
//! `commondir` names, where the references and objects of every worktree
//! are kept.

use std::path::{Path, PathBuf};

use crate::ignore::Patterns;
use crate::object::Name;
use crate::refs::{self, Packed, Target};
use crate::store::{self, Store};

/// How many references a symbolic one may lead through: Git's own bound,
/// past which it is taken for a loop.
const SYMBOLIC: usize = 5;

/// What went wrong finding or reading a repository.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the repository could not be read.
    #[error("{} cannot be read", .0.display())]
    Unreadable(PathBuf, #[source] std::io::Error),
    /// A `.git` file that names no repository.
    #[error("{} names no repository's directory", .0.display())]
    Unnamed(PathBuf),
    /// A reference's file, or `packed-refs`, is broken.
    #[error("{} is malformed", .0.display())]
    Reference(PathBuf, #[source] refs::Error),
    /// `HEAD` leads to a branch that has no commit yet.
    #[error("{0}, which HEAD names, has no commit yet")]
    Unborn(String),
    /// `HEAD` leads through more symbolic references than Git follows.
    #[error("HEAD leads through more than {SYMBOLIC} symbolic references")]
    Symbolic,
}

/// A repository: its own directory, the common one, and the top of its
/// working tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    /// Its own directory: `.git`, or a linked worktree's under
    /// `.git/worktrees/`.
    git: PathBuf,
    /// Where every worktree's references and objects are.
    common: PathBuf,
    /// The top of the working tree: where `.git` is.
    root: PathBuf,
}

impl Repository {
    /// The repository whose working tree `from` is in: the first of `from`
    /// and the directories above it with a `.git`. None where none has one.
    ///
    /// # Errors
    ///
    /// [`Error`]: a `.git`, or a `commondir`, that cannot be read, or a
    /// `.git` file that names no directory.
    pub fn find(from: &Path) -> Result<Option<Self>, Error> {
        for root in from.ancestors() {
            let dot = root.join(".git");
            let git = match std::fs::metadata(&dot) {
                Ok(metadata) if metadata.is_dir() => dot,
                Ok(_) => {
                    let said = std::fs::read_to_string(&dot)
                        .map_err(|error| Error::Unreadable(dot.clone(), error))?;
                    let named = said
                        .strip_prefix("gitdir: ")
                        .map(str::trim_end)
                        .filter(|named| !named.is_empty())
                        .ok_or_else(|| Error::Unnamed(dot.clone()))?;
                    root.join(named)
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(Error::Unreadable(dot, error)),
            };
            let commondir = git.join("commondir");
            let common = match std::fs::read_to_string(&commondir) {
                Ok(said) => git.join(said.trim_end()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => git.clone(),
                Err(error) => return Err(Error::Unreadable(commondir, error)),
            };
            return Ok(Some(Self {
                git,
                common,
                root: root.to_path_buf(),
            }));
        }
        Ok(None)
    }

    /// The top of the working tree.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The index, `index` in the repository's own directory: a linked
    /// worktree's is its own.
    #[must_use]
    pub fn index(&self) -> PathBuf {
        self.git.join("index")
    }

    /// The commit `HEAD` names: through every symbolic reference, each in
    /// its file or in `packed-refs`. Every file read on the way is added to
    /// `read` -- and the directory a branch's file would be made in, for one
    /// only `packed-refs` holds or none -- whether a commit is found or not:
    /// a change to any is a change of what `HEAD` names.
    ///
    /// # Errors
    ///
    /// [`Error`]: a reference that cannot be read or is malformed, a branch
    /// with no commit yet, or a loop.
    pub fn head(&self, read: &mut Vec<PathBuf>) -> Result<Name, Error> {
        let head = self.git.join("HEAD");
        read.push(head.clone());
        let mut target = target(&head)?;
        for _ in 0..SYMBOLIC {
            let name = match target {
                Target::Direct(commit) => return Ok(commit),
                Target::Symbolic(name) => name,
            };
            let file = self.place(&name);
            match std::fs::read(&file) {
                Ok(bytes) => {
                    read.push(file.clone());
                    target = Target::read(&bytes).map_err(|error| Error::Reference(file, error))?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    // Where a commit on the branch would write its file.
                    read.extend(
                        file.ancestors()
                            .skip(1)
                            .find(|directory| directory.is_dir())
                            .map(Path::to_path_buf),
                    );
                    let packed = self.common.join("packed-refs");
                    let commit = match std::fs::read(&packed) {
                        Ok(bytes) => {
                            read.push(packed.clone());
                            Packed::read(&bytes)
                                .map_err(|error| Error::Reference(packed, error))?
                                .get(&name)
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                        Err(error) => return Err(Error::Unreadable(packed, error)),
                    };
                    return commit.ok_or(Error::Unborn(name));
                }
                Err(error) => return Err(Error::Unreadable(file, error)),
            }
        }
        Err(Error::Symbolic)
    }

    /// The repository's own exclude file, `info/exclude` in the common
    /// directory, read -- no patterns where there is none or it cannot be
    /// read, as Git takes it -- and what to watch to see it change: the
    /// file, or the directory it would be made in.
    #[must_use]
    pub fn exclude(&self) -> (Patterns, Vec<PathBuf>) {
        let info = self.common.join("info");
        let file = info.join("exclude");
        let patterns = if let Ok(bytes) = std::fs::read(&file) {
            Patterns::read(b"", &bytes)
        } else {
            Patterns::default()
        };
        let watched = if file.exists() {
            vec![file]
        } else if info.is_dir() {
            vec![info]
        } else {
            Vec::new()
        };
        (patterns, watched)
    }

    /// The repository's objects, opened.
    ///
    /// # Errors
    ///
    /// [`store::Error`]: a directory of them or a pack's index that cannot
    /// be read or is malformed.
    pub fn store(&self) -> Result<Store, store::Error> {
        Store::open(&self.common.join("objects"))
    }

    /// Where the reference `name` is kept as a file: in the worktree's own
    /// directory for what is each worktree's own -- `HEAD` and what
    /// `git-worktree(1)` lists -- and in the common one for the rest.
    fn place(&self, name: &str) -> PathBuf {
        let own = ["refs/bisect/", "refs/worktree/", "refs/rewritten/"]
            .iter()
            .any(|prefix| name.starts_with(prefix));
        if own { &self.git } else { &self.common }.join(name)
    }
}

/// What the reference's file at `path` says.
fn target(path: &Path) -> Result<Target, Error> {
    let bytes =
        std::fs::read(path).map_err(|error| Error::Unreadable(path.to_path_buf(), error))?;
    Target::read(&bytes).map_err(|error| Error::Reference(path.to_path_buf(), error))
}
