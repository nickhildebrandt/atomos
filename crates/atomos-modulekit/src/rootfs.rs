// SPDX-License-Identifier: Apache-2.0

//! The handle a module is given to the tree it is building.
//!
//! Every path a module writes goes through here, and every one of them is
//! resolved against the root **before** anything touches the filesystem. A
//! module cannot write outside the image, not because it would not, but
//! because the type it is handed has no way to express it.
//!
//! That is the same argument §11b makes about the configuration, one level
//! down: a check that a path stays inside the root can be forgotten on the
//! next call site, and a handle that cannot leave cannot be forgotten.
//!
//! ## Symbolic links
//!
//! A path is refused if any part of it, as it exists today, is a symbolic
//! link. Following one would let a link the base image shipped decide where a
//! module writes — `/etc/mtab`, say, pointing at `/proc/self/mounts` — and
//! that is a decision the image gets to make about the build rather than the
//! other way round.

use std::io;
use std::path::{Component, Path, PathBuf};

/// A tree being built, and the only way into it.
#[derive(Debug)]
pub struct Rootfs {
    root: PathBuf,
}

/// Why a path was refused.
#[derive(Debug, thiserror::Error)]
pub enum PathError {
    /// A path that is not absolute inside the image.
    #[error("rootfs: {path:?} is not a usable path: {why}")]
    Unusable {
        /// The path as the module gave it.
        path: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// A path whose parent is a symbolic link.
    #[error(
        "rootfs: {path:?} passes through {link:?}, which is a symbolic link. Following it \
         would let the base image decide where this is written"
    )]
    ThroughLink {
        /// The path as the module gave it.
        path: String,
        /// The component that is a link.
        link: String,
    },
}

impl Rootfs {
    /// A handle on a directory.
    ///
    /// The directory is the image's root; nothing above it is reachable
    /// through the handle.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Where the tree is, for the few callers that need the whole of it — the
    /// packer, and nothing inside a module.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// Resolve a path inside the image.
    ///
    /// # Errors
    ///
    /// [`PathError`], naming the path as the module wrote it rather than the
    /// resolved form, because that is the one the module can go and fix.
    pub fn resolve(&self, path: &str) -> Result<PathBuf, PathError> {
        let refuse = |why| {
            Err(PathError::Unusable {
                path: path.to_owned(),
                why,
            })
        };
        if !path.starts_with('/') {
            return refuse("a path inside the image is absolute; there is no working directory");
        }

        let mut resolved = self.root.clone();
        for component in Path::new(path).components() {
            match component {
                Component::ParentDir => {
                    return refuse("a `..` component; the handle has no way out of the image");
                }
                Component::Normal(part) => {
                    resolved.push(part);
                    // Checked as we descend, so the link is named rather than
                    // the whole path being refused for a reason further in.
                    if resolved.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
                        return Err(PathError::ThroughLink {
                            path: path.to_owned(),
                            link: part.to_string_lossy().into_owned(),
                        });
                    }
                }
                // `RootDir` is the leading slash. `CurDir` never arrives:
                // `components` folds `/etc/./thing` into `/etc/thing` before
                // this sees it, and a `.` means the directory it is in anyway.
                // `Prefix` is a Windows drive letter and cannot occur here.
                Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            }
        }
        Ok(resolved)
    }

    /// Write a file, creating the directories above it.
    ///
    /// # Errors
    ///
    /// [`io::Error`], or a resolution failure rendered into one so that a
    /// module has a single error type to handle.
    pub fn write(&self, path: &str, contents: &[u8]) -> io::Result<()> {
        let resolved = self.resolve(path).map_err(io::Error::other)?;
        // A resolved path is the root joined with at least one component, so
        // it always has a parent. Written without a branch, because an arm
        // nothing can reach is an arm nothing can test.
        std::fs::create_dir_all(resolved.parent().unwrap_or(&self.root))?;
        std::fs::write(resolved, contents)
    }

    /// Read a file the image already has.
    ///
    /// # Errors
    ///
    /// As [`Self::write`].
    pub fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        let resolved = self.resolve(path).map_err(io::Error::other)?;
        std::fs::read(resolved)
    }

    /// Whether something is there.
    ///
    /// A path that cannot be resolved is not there, which is the only answer
    /// that does not invite a caller to act on a path it may not use.
    #[must_use]
    pub fn exists(&self, path: &str) -> bool {
        self.resolve(path).is_ok_and(|resolved| resolved.exists())
    }
}
