// SPDX-License-Identifier: Apache-2.0

//! The tree the configuration came with.
//!
//! A configuration refers to files — a message of the day, a certificate, a
//! whole directory of static pages — and those files live beside it on the
//! build machine, or at an absolute path on it. This is the only way a module
//! reaches them, for the same reason [`crate::rootfs`] is the only way it
//! reaches the image: what a step reads is then always something it named.
//!
//! A relative path cannot climb out of the configuration's directory: `..` is
//! refused, because it makes the build depend on where the file was checked
//! out. An absolute one is read where it is — a certificate in `/etc/ssl` is a
//! real case.
//!
//! ## A link named, or found in a tree, is not followed
//!
//! What is named, and everything a tree holds, is read as what it is: a link
//! is copied **as a link**. Following one inside a tree would let it pull in
//! whatever it points at — `/etc/shadow`, a mount, the whole home directory —
//! which is the class of surprise `..` is refused for. The directories *above*
//! a named path are resolved by the operating system, as they are for every
//! program the operator runs, and a tree whose root is named through a link
//! is walked where the link points.
//!
//! ## What a step reads, it declares
//!
//! A step that reads a file says so, as a [`Need`], and what the file contains
//! goes into the step's cache key. Without that the step would be cached on
//! the file's *name*: editing the file would leave the build serving what the
//! last one produced, which is the worst kind of wrong because it looks like
//! it worked.

use std::path::{Path, PathBuf};

/// Something a step reads, and therefore something its key depends on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Need {
    /// The path as the configuration wrote it — not as it resolved, so that
    /// two machines with the same configuration in different directories
    /// derive the same plan (§13).
    pub name: String,
    /// Whether it is one file or a tree, and what a tree includes.
    pub kind: Kind,
}

impl Need {
    /// One file.
    #[must_use]
    pub fn file(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: Kind::File,
        }
    }

    /// A whole tree, with the dot-file answer that was given.
    #[must_use]
    pub fn tree(name: impl Into<String>, dot_files: bool) -> Self {
        Self {
            name: name.into(),
            kind: Kind::Tree { dot_files },
        }
    }
}

/// What a need refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// One file, read whole.
    File,
    /// A directory and everything under it.
    Tree {
        /// Whether names beginning with a dot come along. It changes what the
        /// copy contains, so it changes the digest: the same directory with
        /// and without dot files is not the same input.
        dot_files: bool,
    },
}

/// One thing found in the source tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A regular file, with its contents and the mode it has.
    File {
        /// What is in it.
        contents: Vec<u8>,
        /// Permission bits.
        mode: u32,
    },
    /// A directory.
    Directory {
        /// Permission bits.
        mode: u32,
    },
    /// A symbolic link, with its target exactly as it is stored.
    Symlink {
        /// What it points at, unresolved.
        target: String,
    },
}

/// Why a name that is not UTF-8 is refused rather than read as text.
const NOT_TEXT: &str = "its name is not UTF-8: read as text it would change, and two such \
                        names could become one file";

/// Why a source could not be read.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    /// A path that may not be read.
    #[error("{path:?} is not a usable source: {why}")]
    Unusable {
        /// The path as the configuration wrote it.
        path: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// The filesystem said no.
    #[error("{path:?}")]
    Io {
        /// The path as the configuration wrote it.
        path: String,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },

    /// Something a copy cannot carry.
    #[error("{path:?} is {what}, which a copy into an image cannot carry")]
    Unsupported {
        /// The path as the configuration wrote it.
        path: String,
        /// What it is.
        what: &'static str,
    },
}

/// The directory a configuration lives in, and the only way into it.
#[derive(Debug, Clone)]
pub struct Sources {
    root: PathBuf,
}

impl Sources {
    /// A handle on the directory the configuration is in.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Read one thing, without following it if it is a link.
    ///
    /// # Errors
    ///
    /// [`SourceError`], naming the path as the configuration wrote it.
    pub fn read(&self, path: &str) -> Result<Source, SourceError> {
        let resolved = self.resolve(path)?;
        source_at(path, &resolved)
    }

    /// The directory a tree is copied from, as the walk below it sees it: a
    /// tree whose root is named through a link is the directory the link leads
    /// to, and copying the link instead would put the tree's contents below a
    /// link in the image, which it cannot hold.
    ///
    /// # Errors
    ///
    /// [`SourceError`], naming the path as the configuration wrote it, for a
    /// root that cannot be read or is not a directory.
    pub fn tree_root(&self, path: &str) -> Result<Source, SourceError> {
        use std::os::unix::fs::PermissionsExt as _;

        let resolved = self.resolve(path)?;
        let metadata = std::fs::metadata(&resolved).map_err(|source| SourceError::Io {
            path: path.to_owned(),
            source,
        })?;
        if !metadata.is_dir() {
            return Err(SourceError::Unusable {
                path: path.to_owned(),
                why: "a tree is copied from a directory, and this is not one",
            });
        }
        Ok(Source::Directory {
            mode: metadata.permissions().mode() & 0o7777,
        })
    }

    /// Everything in a tree, in path order, named relative to its root.
    ///
    /// Sorted, because which file a build writes first must not depend on the
    /// order a filesystem happened to hand them over (§13). Directories are in
    /// the answer as well as files: an empty directory in the source is an
    /// empty directory in the image.
    ///
    /// # Errors
    ///
    /// [`SourceError`], naming the path as the configuration wrote it.
    pub fn walk(&self, path: &str, dot_files: bool) -> Result<Vec<(String, Source)>, SourceError> {
        let root = self.resolve(path)?;
        let mut out = Vec::new();
        let mut pending = vec![(String::new(), root)];

        while let Some((prefix, directory)) = pending.pop() {
            // One way of saying "the build cannot see this", because they are
            // one problem: what a copy cannot look at becomes a missing file
            // or an empty directory in the image rather than an error anybody
            // sees. Named as the directory that could not be read, the way the
            // configuration would write it.
            let here = if prefix.is_empty() {
                path.to_owned()
            } else {
                format!("{path}/{prefix}")
            };
            let unreadable = |source| SourceError::Io {
                path: here.clone(),
                source,
            };
            let entries = std::fs::read_dir(&directory).map_err(unreadable)?;

            let mut children: Vec<(String, PathBuf)> = Vec::new();
            for entry in entries {
                let entry = entry.map_err(unreadable)?;
                let name =
                    entry
                        .file_name()
                        .into_string()
                        .map_err(|name| SourceError::Unusable {
                            path: format!("{here}/{}", name.as_encoded_bytes().escape_ascii()),
                            why: NOT_TEXT,
                        })?;
                if !dot_files && name.starts_with('.') {
                    continue;
                }
                let relative = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                children.push((relative, entry.path()));
            }
            children.sort_by(|(a, _), (b, _)| a.cmp(b));

            for (relative, child) in children {
                // Named as the configuration would have written it, not as it
                // sits in the tree: the person reading the message has the
                // configuration in front of them and not this walk.
                let found = source_at(&format!("{path}/{relative}"), &child)?;
                if matches!(found, Source::Directory { .. }) {
                    pending.push((relative.clone(), child));
                }
                out.push((relative, found));
            }
        }

        out.sort_by(|(a, _), (b, _)| a.cmp(b));
        Ok(out)
    }

    /// Where the configuration is, for a message that has to say.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// A source path, resolved against the configuration's directory.
    ///
    /// An absolute path is used as it is — a certificate in `/etc/ssl` is a
    /// real case — and a relative one may not climb out of the directory the
    /// configuration lives in, because a `..` makes the build depend on where
    /// the file happened to be checked out.
    fn resolve(&self, path: &str) -> Result<PathBuf, SourceError> {
        if path.is_empty() {
            return Err(SourceError::Unusable {
                path: path.to_owned(),
                why: "an empty path names nothing",
            });
        }
        if path.split('/').any(|part| part == "..") {
            return Err(SourceError::Unusable {
                path: path.to_owned(),
                why: "a `..` component; a source climbing out of the configuration's directory \
                      makes the build depend on where it was checked out",
            });
        }
        if path.starts_with('/') {
            return Ok(PathBuf::from(path));
        }
        Ok(self.root.join(path))
    }
}

/// What is at one resolved path, without following a link.
fn source_at(path: &str, resolved: &Path) -> Result<Source, SourceError> {
    use std::os::unix::fs::PermissionsExt as _;

    let unreadable = |source| SourceError::Io {
        path: path.to_owned(),
        source,
    };

    let metadata = resolved.symlink_metadata().map_err(unreadable)?;
    let mode = metadata.permissions().mode() & 0o7777;

    if metadata.is_symlink() {
        let target = std::fs::read_link(resolved).map_err(unreadable)?;
        return Ok(Source::Symlink {
            target: target
                .into_os_string()
                .into_string()
                .map_err(|_| SourceError::Unusable {
                    path: path.to_owned(),
                    why: "it is a link whose target is not UTF-8: read as text it would point \
                          somewhere else",
                })?,
        });
    }
    if metadata.is_dir() {
        return Ok(Source::Directory { mode });
    }
    if metadata.is_file() {
        let contents = std::fs::read(resolved).map_err(unreadable)?;
        return Ok(Source::File { contents, mode });
    }
    Err(SourceError::Unsupported {
        path: path.to_owned(),
        // A device node, a socket or a named pipe. The same answer the layer
        // reader gives, and for the same reason: an image would otherwise be
        // quietly missing it.
        what: "not a file, a directory or a link",
    })
}
