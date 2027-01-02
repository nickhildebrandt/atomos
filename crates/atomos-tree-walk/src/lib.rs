// SPDX-License-Identifier: Apache-2.0

//! A walk of a tree of directories by descriptor, beneath its root and
//! following no link, for the walks that are to be held so: the central
//! search's index of a home, Files' search where the index does not reach,
//! and the command line's `find` (M24.36). A walk that follows links
//! within its root -- `atomos-pdf-font`'s of the system's fonts -- does
//! not take it yet.
//!
//! - [`Root`]: the tree's root, an open directory, and the mounts the walk
//!   is held to. A directory beneath it is opened by its path from the
//!   root, name by name: each name with `openat(2)` from the directory
//!   before it, following no symbolic link (`O_NOFOLLOW`), a name `..`
//!   refused -- the one way, as a confined unit's filter answers
//!   `openat2(2)` `ENOSYS` (`RestrictSUIDSGID=`) -- and kept only where it
//!   lies on a mount the walk may enter, as `statx(2)` names its mount --
//!   so that a directory swapped for a link while the tree is walked is
//!   never walked through: its path fails instead, where no [`Descent`]
//!   kept it.
//! - [`Descent`]: one reading thread's way down the tree, atomos-syscall's
//!   descent beneath the root: the directories on the way to the last one
//!   it opened kept open ([`KEPT`](atomos_syscall::fs::KEPT) at most), so
//!   that the next -- most often beside the last -- is opened by the names
//!   that differ alone, one `openat(2)` for a sibling (measurement 0538). A
//!   directory it kept and that is swapped for a link is never walked
//!   through either: the descent goes on in the directory it holds,
//!   wherever that now lies, until it leaves its path.
//! - [`entries`]: a directory's entries, read from its descriptor with
//!   getdents64(2), each with its type as the file system writes it beside
//!   the name, asked of the file system by `fstatat(2)` where it writes
//!   none.
//! - [`walk()`]: the walk itself: directories read by several threads at
//!   once, while the caller's thread alone takes each reading in, in the
//!   order the readings arrive, and says which directories are read next
//!   -- or that the walk ends.
//!
//! A walk never follows a symbolic link: a link is an entry like any other,
//! of the type [`FileType::Symlink`](atomos_syscall::fs::FileType), and a
//! path through one is refused by the kernel (`O_NOFOLLOW`). What lies
//! outside the root is never reached, whatever a link beneath it names.
//!
//! **For the command line's `find`** (roadmap M24.36): its starting point
//! is a [`Root`] -- [`Root::new`] for `-xdev`, [`Root::crossing`] without
//! it -- and each directory it descends into is [`Root::opened`] by its
//! path from there and read by [`entries`]. `find` prints a directory
//! before its entries and its entries before its next sibling, an order
//! of its own loop over those two; [`walk()`]'s order is the order the
//! readings arrive in, for a search whose output is sorted after. A link is never followed, so what
//! `-L` and `-H` ask -- a walk through links -- is no walk of this crate's.
//!
//! ```
//! use std::ops::ControlFlow;
//! use std::os::fd::OwnedFd;
//!
//! use atomos_syscall::malformed::Unreadable;
//! use atomos_tree_walk::{Root, entries, walk};
//!
//! let tree = tempfile::tempdir()?;
//! std::fs::create_dir_all(tree.path().join("a/b"))?;
//! std::fs::write(tree.path().join("a/b/c.txt"), b"")?;
//! std::os::unix::fs::symlink("/", tree.path().join("a/outside"))?;
//!
//! let root = Root::new(OwnedFd::from(std::fs::File::open(tree.path())?))?;
//! let mut seen = Vec::new();
//! let ended = walk(
//!     2,
//!     Vec::new(),
//!     || root.descent(),
//!     |descent, path: &Vec<u8>| {
//!         descent
//!             .opened(path)
//!             .map_err(Unreadable::from)
//!             .and_then(|directory| entries(&directory))
//!     },
//!     |path, read| {
//!         let mut next = Vec::new();
//!         for entry in read.unwrap_or_default() {
//!             let mut inner = path.clone();
//!             if !inner.is_empty() {
//!                 inner.push(b'/');
//!             }
//!             inner.extend_from_slice(&entry.name);
//!             if entry.is_directory() {
//!                 next.push(inner.clone());
//!             }
//!             seen.push(String::from_utf8_lossy(&inner).into_owned());
//!         }
//!         ControlFlow::Continue(next)
//!     },
//! );
//! assert!(ended.is_continue());
//! seen.sort();
//! // The link is seen, and never followed.
//! assert_eq!(seen, ["a", "a/b", "a/b/c.txt", "a/outside"]);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod listing;
mod root;
mod scheduler;

pub use listing::{Entry, entries, kind_of};
pub use root::{Descent, Mount, Root, mount_of};
pub use scheduler::walk;
