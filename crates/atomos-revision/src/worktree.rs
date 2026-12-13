// SPDX-License-Identifier: Apache-2.0

//! What a working tree holds that its index does not, as `git status` sees
//! it: every file and symbolic link no entry names and no exclude pattern
//! ignores ([`crate::ignore`]) -- the `.gitignore` of every directory on the
//! way, then the repository's own `info/exclude`. A file a person adds and
//! nobody ignores can change what is built -- a source file a build script
//! hashes, a `build.rs`, a `.cargo/config` -- and makes a tree dirty as much
//! as a change to a tracked one does.
//!
//! What a user's own Git configuration ignores besides (`core.excludesFile`)
//! is not read: the tree is judged by what the repository says, the same
//! on every machine.
//!
//! The same walk says what a build script is to watch to see the answer
//! change. Cargo watches a directory with everything beneath it; a
//! directory with an ignored one beneath it -- `target/`, written by every
//! build -- would run the script on every build. So a directory is watched
//! whole where nothing beneath it is ignored or another repository's, and
//! otherwise by its tracked and untracked entries one by one: a path new in
//! such a directory itself, the top of the tree or `fuzz/`, is seen when the
//! script next runs rather than at once.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use crate::ignore::Patterns;
use crate::index::Index;

/// The first path the working tree holds and the index does not, and what
/// to watch to see that change.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Survey {
    /// The first path, from the top of the tree, that no entry names and
    /// nothing ignores -- a directory's with its `/` -- and why it counts.
    pub untracked: Option<String>,
    /// What a build script is to watch: directories whole, and paths one
    /// by one.
    pub watched: Vec<PathBuf>,
}

/// What the working tree under `root` holds beyond `index`, the patterns
/// of `exclude` -- the repository's `info/exclude` -- applied after every
/// `.gitignore`.
#[must_use]
pub fn survey(root: &Path, index: &Index, exclude: &Patterns) -> Survey {
    let mut walk = Walk {
        root,
        index,
        exclude,
        stack: Vec::new(),
        untracked: None,
    };
    let top = walk.directory(b"");
    Survey {
        untracked: walk.untracked,
        watched: top.watched,
    }
}

/// A walk of a working tree.
struct Walk<'w> {
    /// The top of the tree.
    root: &'w Path,
    /// The index.
    index: &'w Index,
    /// The repository's own exclude file.
    exclude: &'w Patterns,
    /// The `.gitignore` of every directory from the top to where the walk
    /// is.
    stack: Vec<Patterns>,
    /// The first path that counts, and why.
    untracked: Option<String>,
}

/// What a directory is to a build script's watch.
struct Watch {
    /// Whether nothing beneath it is ignored or another repository's: it
    /// is watched whole.
    whole: bool,
    /// Its entries to watch one by one, where it is not.
    watched: Vec<PathBuf>,
}

impl Walk<'_> {
    /// The directory `relative` -- from the top, with its `/`, or nothing
    /// for the top itself.
    fn directory(&mut self, relative: &[u8]) -> Watch {
        let path = self.path(relative);
        let Ok(listed) = std::fs::read_dir(&path) else {
            self.count(relative, "cannot be read");
            return Watch {
                whole: false,
                watched: Vec::new(),
            };
        };
        let mut names: Vec<(Vec<u8>, std::fs::FileType)> = listed
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let kind = entry.file_type().ok()?;
                Some((entry.file_name().as_bytes().to_vec(), kind))
            })
            .collect();
        names.sort_by(|a, b| a.0.cmp(&b.0));
        let ignoring = names
            .iter()
            .any(|(name, kind)| name == b".gitignore" && kind.is_file());
        if ignoring {
            if let Ok(file) = std::fs::read(path.join(".gitignore")) {
                self.stack.push(Patterns::read(relative, &file));
            } else {
                self.count(&[relative, b".gitignore"].concat(), "cannot be read");
                self.stack.push(Patterns::default());
            }
        }
        let mut whole = true;
        let mut watched = Vec::new();
        for (name, kind) in names {
            // The repository itself, or a linked worktree's file naming it.
            if name == b".git" {
                whole = false;
                continue;
            }
            let child = [relative, &name].concat();
            if kind.is_dir() {
                match self.subdirectory(&child) {
                    Some(Watch { whole: true, .. }) => watched.push(self.path(&child)),
                    Some(below) => {
                        whole = false;
                        watched.extend(below.watched);
                    }
                    None => whole = false,
                }
            } else if kind.is_file() || kind.is_symlink() {
                if self.tracked(&child) {
                    watched.push(self.path(&child));
                } else if !self.ignored(&child, false) {
                    self.count(&child, "is in no commit, and nothing ignores it");
                    watched.push(self.path(&child));
                }
            }
        }
        if ignoring {
            self.stack.pop();
        }
        Watch { whole, watched }
    }

    /// The directory `child`: its watch, or none where it is not walked --
    /// ignored, another repository's, or a path the index holds as other
    /// than a directory.
    fn subdirectory(&mut self, child: &[u8]) -> Option<Watch> {
        if self.tracked(child) {
            // A submodule's checkout, or a directory where the index holds
            // a file: the index's own check says how it differs.
            return None;
        }
        let inside = [child, b"/"].concat();
        let holds = self.holds(&inside);
        if self.ignored(child, true) {
            // Nothing untracked in it counts. What is tracked in it is
            // watched, each path where it is.
            return Some(Watch {
                whole: false,
                watched: if holds {
                    self.entries_under(&inside)
                } else {
                    Vec::new()
                },
            });
        }
        if !holds && self.path(child).join(".git").symlink_metadata().is_ok() {
            self.count(&inside, "is another repository, in no commit");
            return None;
        }
        Some(self.directory(&inside))
    }

    /// The tracked paths under `inside` that are there.
    fn entries_under(&self, inside: &[u8]) -> Vec<PathBuf> {
        let entries = self.index.entries();
        let start = entries.partition_point(|entry| entry.path.as_slice() < inside);
        entries[start..]
            .iter()
            .take_while(|entry| entry.path.starts_with(inside))
            .map(|entry| self.path(&entry.path))
            .filter(|path| path.symlink_metadata().is_ok())
            .collect()
    }

    /// Whether the index holds `path` itself.
    fn tracked(&self, path: &[u8]) -> bool {
        let entries = self.index.entries();
        let at = entries.partition_point(|entry| entry.path.as_slice() < path);
        entries.get(at).is_some_and(|entry| entry.path == path)
    }

    /// Whether the index holds a path under `inside`, a directory's with
    /// its `/`.
    fn holds(&self, inside: &[u8]) -> bool {
        let entries = self.index.entries();
        let at = entries.partition_point(|entry| entry.path.as_slice() < inside);
        entries
            .get(at)
            .is_some_and(|entry| entry.path.starts_with(inside))
    }

    /// Whether `path` is ignored: by the deepest `.gitignore` that says
    /// anything of it, else by the repository's exclude file.
    fn ignored(&self, path: &[u8], directory: bool) -> bool {
        self.stack
            .iter()
            .rev()
            .chain(std::iter::once(self.exclude))
            .find_map(|patterns| patterns.verdict(path, directory))
            .unwrap_or(false)
    }

    /// The first path that counts against the tree, and why.
    fn count(&mut self, path: &[u8], why: &str) {
        self.untracked
            .get_or_insert_with(|| format!("{} {why}", String::from_utf8_lossy(path)));
    }

    /// Where `relative` is.
    fn path(&self, relative: &[u8]) -> PathBuf {
        self.root.join(std::ffi::OsStr::from_bytes(relative))
    }
}
