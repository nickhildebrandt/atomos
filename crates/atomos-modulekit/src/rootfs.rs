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
use std::os::unix::fs::PermissionsExt as _;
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
        if path == "/" {
            return refuse("the image root, which is not something to write");
        }
        if path.ends_with('/') {
            return refuse("a trailing slash: this names a thing, not a directory to put it in");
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

    /// Write a file with its mode, creating the directories above it.
    ///
    /// The mode is an argument rather than something set afterwards, because a
    /// file that exists for a moment with the wrong permissions is a file
    /// something could read in that moment — and because two calls are two
    /// places for one of them to be forgotten.
    ///
    /// # Errors
    ///
    /// [`io::Error`], or a resolution failure rendered into one so that a
    /// module has a single error type to handle.
    pub fn write(&self, path: &str, contents: &[u8], mode: u32) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt as _;

        let resolved = self.resolve(path).map_err(io::Error::other)?;
        // A resolved path is the root joined with at least one component, so
        // it always has a parent. Written without a branch, because an arm
        // nothing can reach is an arm nothing can test.
        std::fs::create_dir_all(resolved.parent().unwrap_or(&self.root))?;

        // Created with the mode rather than chmodded after, and truncated so a
        // second build over the same tree writes the file rather than growing
        // it. An existing file keeps its own mode, so it is set either way.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&resolved)?;
        std::io::Write::write_all(&mut file, contents)?;
        std::fs::set_permissions(&resolved, std::fs::Permissions::from_mode(mode))
    }

    /// Make a symbolic link, creating the directories above it.
    ///
    /// The target is stored exactly as given and is not resolved: a link is
    /// resolved inside the finished image, where paths mean something
    /// different from here. An existing link is replaced, so a second build
    /// over the same tree ends in the same state rather than failing on what
    /// the first one did.
    ///
    /// # Errors
    ///
    /// As [`Self::write`].
    pub fn link(&self, path: &str, target: &str) -> io::Result<()> {
        // The path above the link is resolved strictly; the last component is
        // not, because on a second build it is the link this call is about to
        // replace. Resolving it would refuse the build for its own output.
        let (directory, name) = self.resolve_parent(path).map_err(io::Error::other)?;
        std::fs::create_dir_all(&directory)?;

        let resolved = directory.join(name);
        if resolved.symlink_metadata().is_ok() {
            std::fs::remove_file(&resolved)?;
        }
        std::os::unix::fs::symlink(target, resolved)
    }

    /// Resolve everything above the last component, and hand back the last one
    /// unresolved.
    fn resolve_parent(&self, path: &str) -> Result<(PathBuf, String), PathError> {
        // Everything `resolve` refuses is refused here too; what is different
        // is only that the last component is not looked at on disk.
        let refuse = |why| {
            Err(PathError::Unusable {
                path: path.to_owned(),
                why,
            })
        };
        if !path.starts_with('/') {
            return refuse("a path inside the image is absolute; there is no working directory");
        }
        let Some((parent, name)) = path.rsplit_once('/').filter(|(_, name)| !name.is_empty())
        else {
            return refuse("a path with no name at the end of it");
        };
        let name = name.to_owned();
        // The parent of a top-level name is the root itself.
        let directory = if parent.is_empty() {
            self.root.clone()
        } else {
            self.resolve(parent)?
        };
        Ok((directory, name))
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
