// SPDX-License-Identifier: Apache-2.0

//! A recipe's artefact -- what its build installed, every file, link and
//! directory by its path and mode -- and its two digests, which the keys of
//! the recipes built from it hold ([`crate::key`]):
//!
//! - **its output digest**, O: of everything it holds. What a `run` input
//!   is keyed by, and what a check is keyed by of every input: what runs
//!   is all of it.
//! - **its interface digest**, I: of everything it holds but the code of
//!   its shared libraries, of each of which its interface to a linker
//!   instead. What a `link` input is keyed by: a build that compiles
//!   against an artefact and links against it, and runs nothing of it,
//!   reads its headers, its `pkg-config` and `CMake` files, its static
//!   archives and objects, its linker scripts, its data -- all of which I
//!   holds whole -- and of a shared library only what a linker reads.
//!
//! What a linker reads of a shared library is the one ELF reader's to say
//! ([`atomos_elf::interface`]): its dynamic section and symbols,
//! and nothing of its code, so that a program linked against two builds of
//! a library of one interface is the same bytes. A program is no library,
//! and a file the reader cannot read as one is held whole: a doubt costs a
//! rebuild, never a wrong key.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_cryptography::digest::Framed;
use atomos_elf as elf;
use atomos_tree_digest::{Body, Entry, Tree};

use super::key::{Digest, Digests};

/// What one path of an artefact is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// A file, its mode and its bytes.
    File {
        /// Its permission bits.
        mode: u32,
        /// Its bytes.
        bytes: Vec<u8>,
    },
    /// A symbolic link, and what it points to.
    Link {
        /// Its target, as written.
        target: String,
    },
    /// A directory, and its mode.
    Directory {
        /// Its permission bits.
        mode: u32,
    },
}

/// What a recipe's build installed: each path, relative to its top, and
/// what is there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Artefact {
    entries: BTreeMap<String, Content>,
}

atomos_error::error! {
    /// Why a directory cannot be read as an artefact.
    #[derive(Debug)]
    pub enum Unread {
        /// A path that cannot be read.
        #[error("{} cannot be read", path.display())]
        Io {
            /// The path.
            path: std::path::PathBuf,
            /// Why.
            #[source]
            why: std::io::Error,
        },
        /// What is neither a file, a link nor a directory: a device, a pipe,
        /// a socket, which no build installs.
        #[error("{} is neither a file, a link nor a directory", path.display())]
        Special {
            /// The path.
            path: std::path::PathBuf,
        },
        /// A name that is no UTF-8, which no path of an artefact is.
        #[error("{} is named otherwise than in UTF-8", path.display())]
        Unnamed {
            /// The path.
            path: std::path::PathBuf,
        },
        /// A link whose target is no UTF-8, which no target in an artefact is.
        #[error("{} is a link to a target not named in UTF-8", path.display())]
        Untargeted {
            /// The link's path.
            path: std::path::PathBuf,
        },
    }
}

impl Artefact {
    /// An artefact of nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `path`, relative to the artefact's top, holding `content`: what was
    /// there before replaced.
    pub fn insert(&mut self, path: impl Into<String>, content: Content) {
        self.entries.insert(path.into(), content);
    }

    /// Each path and what is there, in the order of their paths.
    pub fn entries(&self) -> impl Iterator<Item = (&str, &Content)> {
        self.entries
            .iter()
            .map(|(path, content)| (path.as_str(), content))
    }

    /// The tree under `top` as an artefact: every file, link and directory
    /// beneath it, by its path relative to `top`, its permission bits and
    /// what it holds; never followed through a link.
    ///
    /// # Errors
    ///
    /// [`Unread`]: a path that cannot be read, one that is no file, link
    /// or directory, or a name or a link's target not in UTF-8.
    pub fn read(top: &Path) -> Result<Self, Unread> {
        let mut artefact = Self::new();
        let mut pending = vec![top.to_path_buf()];
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |why| Unread::Io { path, why }
        };
        while let Some(directory) = pending.pop() {
            for entry in std::fs::read_dir(&directory).map_err(io(&directory))? {
                let path = entry.map_err(io(&directory))?.path();
                let relative = path
                    .strip_prefix(top)
                    .ok()
                    .and_then(Path::to_str)
                    .ok_or_else(|| Unread::Unnamed { path: path.clone() })?
                    .to_owned();
                let metadata = std::fs::symlink_metadata(&path).map_err(io(&path))?;
                let mode =
                    std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o7777;
                let kind = metadata.file_type();
                let content = if kind.is_symlink() {
                    let target = std::fs::read_link(&path).map_err(io(&path))?;
                    let target = target
                        .to_str()
                        .ok_or_else(|| Unread::Untargeted { path: path.clone() })?
                        .to_owned();
                    Content::Link { target }
                } else if kind.is_dir() {
                    pending.push(path.clone());
                    Content::Directory { mode }
                } else if kind.is_file() {
                    let bytes = std::fs::read(&path).map_err(io(&path))?;
                    Content::File { mode, bytes }
                } else {
                    return Err(Unread::Special { path });
                };
                artefact.insert(relative, content);
            }
        }
        Ok(artefact)
    }

    /// Its output digest, O: the content digest of the tree it is
    /// ([`atomos_tree_digest`], roadmap M15.77), every path and what is
    /// there.
    #[must_use]
    pub fn output(&self) -> Digest {
        self.tree(Body::bytes)
    }

    /// Its interface digest, I: the content digest of the same tree, but
    /// of each shared library its interface to a linker in place of its
    /// bytes.
    #[must_use]
    pub fn interface(&self) -> Digest {
        self.tree(|bytes| {
            interface_of(bytes).map_or_else(
                || Body::bytes(bytes),
                |interface| Body::Summarised {
                    of: "library interface",
                    digest: interface,
                },
            )
        })
    }

    /// The content digest of the artefact as a tree, each file named by
    /// `named`, below a top whose own mode is no part of an artefact: it
    /// is laid wherever its user lays it.
    fn tree(&self, named: impl Fn(&[u8]) -> Body) -> Digest {
        let mut tree = Tree::new(Entry::new(Body::Directory, 0o755));
        for (path, content) in &self.entries {
            let entry = match content {
                Content::File { mode, bytes } => Entry::new(named(bytes), *mode),
                Content::Link { target } => Entry::link(target.as_bytes()),
                Content::Directory { mode } => Entry::new(Body::Directory, *mode),
            };
            tree.insert(path.as_bytes(), entry);
        }
        tree.digest()
    }

    /// Both its digests.
    #[must_use]
    pub fn digests(&self) -> Digests {
        Digests {
            output: self.output(),
            interface: self.interface(),
        }
    }
}

/// The digest of what a linker reads of `bytes`, where they are a shared
/// library the one ELF reader reads whole ([`elf::interface`]); none for
/// anything else, which is held whole.
fn interface_of(bytes: &[u8]) -> Option<Digest> {
    let interface = elf::interface(bytes).ok()??;
    let mut framed = Framed::new("atomos library interface");
    framed.field(interface.canonical().as_bytes());
    Some(framed.finish())
}
