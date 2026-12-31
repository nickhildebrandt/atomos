// SPDX-License-Identifier: Apache-2.0

//! The project store's objects (Q-491, research `project-store.md` §6.1,
//! §6.2 and §8 PS1, roadmap M9.38,
//! [decision 0375](../../../docs/decisions/0375-the-project-store-s-objects.md)):
//! what a version of a project is made of, and how it is taken from the
//! project's directory and written back into one.
//!
//! - [`object`]: a blob and a tree, each named by the SHA-512 of its bytes
//!   under its kind's domain, kept once in the replica's `objects/` and
//!   checked against its name whenever it is read.
//! - [`tree`]: a directory's entries -- a name, a mode and a digest -- in
//!   the one encoding a tree has, and its one reader.
//! - [`snapshot`]: exactly what the build reads of a project, taken by the
//!   build's own reader of sources and written as the version's tree.
//! - [`checkout`]: a version's tree written into a working directory,
//!   where nothing a person changed is overwritten.
//!
//! The name a tree has is the name a `version` entry of the project ledger
//! carries (`atomos_statement::Digest`, decision 0349): one name type for
//! every body a statement points at.
//!
//! A file and the directory that holds it kept as objects of a replica,
//! and the tree read back as the very tree its name names:
//!
//! ```
//! use atomos_project_store::object::{Kind, Objects};
//! use atomos_project_store::tree::{self, Entry, Mode, Tree};
//!
//! let replica = tempfile::tempdir()?;
//! let objects = Objects::open(replica.path())?;
//! let file = objects.write(Kind::Blob, b"name: office\n")?;
//!
//! let mut root = Tree::new();
//! let entry = Entry {
//!     mode: Mode::File,
//!     digest: file,
//! };
//! root.insert("atomos.project.yaml".parse()?, entry);
//! let name = objects.write(Kind::Tree, &root.bytes())?;
//! assert_eq!(name, root.name());
//!
//! let read = tree::read(&objects.read(Kind::Tree, &name)?)?;
//! assert_eq!(read, root);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod checkout;
pub mod object;
pub mod snapshot;
pub mod tree;
