// SPDX-License-Identifier: Apache-2.0

//! Whether a working tree is what its index says: every path the index
//! holds is there, of the kind and mode it says, with the bytes it names --
//! each file read and named as Git names a blob, rather than believed by
//! its time and size, which a file changed within the same tick of the
//! clock keeps (Git's "racy" case).
//!
//! What the index does not hold is not looked at: a file nobody added is
//! no part of any commit, as `git describe --dirty` judges a tree.

use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use crate::index::{Index, mode};
use crate::object::{self, Kind};

/// The first path of the working tree that is not as the index says, and
/// how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    /// The path, from the top of the tree.
    pub path: String,
    /// How it differs.
    pub how: &'static str,
}

impl std::fmt::Display for Difference {
    /// `<path> <how>`: `README has changed`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}", self.path, self.how)
    }
}

/// The first path of the tree under `root` that is not as `index` says;
/// none where every one is.
#[must_use]
pub fn difference(root: &Path, index: &Index) -> Option<Difference> {
    index.entries().iter().find_map(|entry| {
        let differs = |how| {
            Some(Difference {
                path: String::from_utf8_lossy(&entry.path).into_owned(),
                how,
            })
        };
        if entry.stage != 0 {
            return differs("is in conflict");
        }
        if entry.intent_to_add {
            return differs("is to be added, and not yet staged");
        }
        if entry.skip_worktree {
            return differs("is left out of the working tree by a sparse checkout");
        }
        let path = root.join(std::ffi::OsStr::from_bytes(&entry.path));
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            return differs("is not there");
        };
        let bytes = match entry.mode {
            mode::FILE | mode::EXECUTABLE => {
                if !metadata.is_file() {
                    return differs("is not a file");
                }
                let executable = metadata.permissions().mode() & 0o100 != 0;
                if executable != (entry.mode == mode::EXECUTABLE) {
                    return differs("has another mode");
                }
                match std::fs::read(&path) {
                    Ok(bytes) => bytes,
                    Err(_) => return differs("cannot be read"),
                }
            }
            // Read as a link, which only a link can be.
            mode::LINK => match std::fs::read_link(&path) {
                Ok(target) => target.into_os_string().into_vec(),
                Err(_) => return differs("is not a symbolic link"),
            },
            // A submodule's checkout is another repository's: not looked
            // at, and so not vouched for.
            mode::COMMIT => return differs("is a submodule, whose checkout is not read"),
            _ => return differs("is a directory in the index, which only a sparse one holds"),
        };
        if object::id(Kind::Blob, &bytes) == entry.id {
            None
        } else {
            differs("has changed")
        }
    })
}
