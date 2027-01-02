// SPDX-License-Identifier: Apache-2.0

//! The tree the configuration came with.
//!
//! A configuration refers to files — a message of the day, a certificate, a
//! whole directory of static pages — and those files live in the project,
//! beside it: a configuration takes no file from the build machine, so that
//! one project is one image on every computer it is built on
//! (D-20261224-1424-2; a secret file belongs in the vault). This is the only
//! way a module reaches them, for the same reason [`crate::rootfs`] is the
//! only way it reaches the image: what a step reads is then always something
//! it named.
//!
//! A path cannot climb out of the configuration's directory: `..` and an
//! absolute path are refused, because each makes the build depend on the
//! machine it runs on and where the file was checked out.
//!
//! ## A link named, or found in a tree, is not followed
//!
//! What is named, and everything a tree holds, is read as what it is: a link
//! is copied **as a link**. Following one inside a tree would let it pull in
//! whatever it points at — `/etc/shadow`, a mount, the whole home directory —
//! which is the class of surprise `..` is refused for. The directories *above*
//! a named path are resolved by the operating system, as they are for every
//! program the operator runs, and a tree whose root is named through a link
//! is walked where the link points -- each held first to the one rule every
//! reader of a project's file holds ([`atomos_config::inputs::inside`]): a
//! link on the way that names an absolute path, or climbs out of the
//! configuration's directory, is refused wherever it would end.
//!
//! ## A source's mode is Git's, never the checkout's
//!
//! What a copy takes from the source's permissions is what Git records of
//! them and nothing more: whether a file is executable. A file is given
//! [`FILE_MODE`] or, executable, [`EXECUTABLE_MODE`] ([`file_mode`]). For a
//! file Git records -- one the index of the checkout it lies in holds --
//! the bit is the one that index records, whatever the disk says, its
//! content the checkout's, changed since it was added or not (the
//! coordinator's ruling of 2027-01-01 on archreview-r186 R186-8; roadmap
//! M2.42; [`atomos_config::inputs::Recorded`]); for any other, the owner's
//! executable bit on disk, the one bit Git would record of it
//! ([`executable`] decides it, in this one place). The rest of a mode on
//! the build machine is the umask of whoever checked the project out --
//! 0664 under 002, 0644 under 022, 0600 under 077 -- and an image that
//! carried it would differ by who built it (§13). A setuid, setgid or
//! sticky bit is not carried either: Git cannot record one, and a privilege
//! bit reaching the image by inheritance is the one mode that must always
//! be written down. A mode the configuration declares is the
//! configuration's, and wins over all of this.
//!
//! A directory a copy makes has no mode of its own to take, because Git
//! records none: [`directory_mode`] gives it the declared mode the way
//! `chmod X` would, or [`crate::rootfs::IMPLIED_DIRECTORY_MODE`].
//!
//! ## What a step reads, it declares
//!
//! A step that reads a file says so, as a [`Need`], and what the file contains
//! goes into the step's cache key. Without that the step would be cached on
//! the file's *name*: editing the file would leave the build serving what the
//! last one produced, which is the worst kind of wrong because it looks like
//! it worked.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_config::inputs::{Recorded, Tracking};
use atomos_syscall_process::bounded;

use crate::rootfs::IMPLIED_DIRECTORY_MODE;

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

/// The mode a file copied without a declared one has in the image: Git's
/// `100644`.
pub const FILE_MODE: u32 = 0o644;

/// The mode an executable file copied without a declared one has in the
/// image: Git's `100755`.
pub const EXECUTABLE_MODE: u32 = 0o755;

/// The owner's executable bit (`S_IXUSR`): the one bit of a mode on disk
/// a file Git does not record is executable by ([`executable`]), as Git
/// would record it.
const OWNER_EXECUTES: u32 = 0o100;

/// One thing found in the source tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// A regular file, with its contents and whether it is executable.
    File {
        /// What is in it.
        contents: Vec<u8>,
        /// Whether it is executable: the one bit of its mode Git records,
        /// and the one a copy carries ([`file_mode`]) -- as the index of its
        /// checkout records it, or, for a file Git does not record, as its
        /// owner's bit on disk says ([`executable`]).
        executable: bool,
    },
    /// A directory.
    Directory,
    /// A symbolic link, with its target exactly as it is stored.
    Symlink {
        /// What it points at, unresolved.
        target: String,
    },
}

/// The mode a file has in the image when the configuration declares none:
/// [`EXECUTABLE_MODE`] where it is executable as [`executable`] decides it
/// -- as Git records it, or, for a file Git does not record, as its owner's
/// bit on disk says --, [`FILE_MODE`] otherwise. The one place that gives
/// the mode, for the copy and for the cache key alike.
#[must_use]
pub const fn file_mode(executable: bool) -> u32 {
    if executable {
        EXECUTABLE_MODE
    } else {
        FILE_MODE
    }
}

/// The mode a directory a copy makes has in the image.
///
/// Git records no mode for a directory, so nothing of the source's decides
/// it. With a mode declared, it is that mode with a search bit wherever it
/// has a read bit, as `chmod X` gives one: a tree declared `0600` has `0700`
/// directories, `0640` `0750`, so that what the files keep from others the
/// directories keep too, their names included, and what may read a file may
/// reach it. The setuid, setgid and sticky bits are a file's and are not
/// carried: on a directory they would mean something else. With none
/// declared it is [`IMPLIED_DIRECTORY_MODE`], as for every directory nothing
/// described.
#[must_use]
pub const fn directory_mode(declared: Option<u32>) -> u32 {
    match declared {
        Some(bits) => {
            let permissions = bits & PERMISSION_BITS;
            permissions | ((permissions & READ_BITS) >> 2)
        }
        None => IMPLIED_DIRECTORY_MODE,
    }
}

/// The read, write and execute bits of owner, group and others: a mode
/// without its setuid, setgid and sticky bits.
const PERMISSION_BITS: u32 = 0o777;

/// The read bit of owner, group and others, each two places above the
/// execute bit it grants on a directory.
const READ_BITS: u32 = 0o444;

/// Why a name that is not UTF-8 is refused rather than read as text.
const NOT_TEXT: &str = "its name is not UTF-8: read as text it would change, and two such \
                        names could become one file";

/// Why a source could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A path that may not be read.
    #[error("{path:?} is not a usable source: {why}")]
    Unusable {
        /// The path as the configuration wrote it.
        path: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// A link on the way leads out of the configuration's directory, or
    /// names an absolute path: a configuration takes no file from the build
    /// machine, only the project's (D-20261224-1424-2).
    #[error("{path:?} is not a usable source: a link on its way leads out of the project")]
    Outside {
        /// The path as the configuration wrote it.
        path: String,
        /// Which link, or which climb.
        #[source]
        source: atomos_config::inputs::Outside,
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

    /// A file larger than a reader takes, refused before it is read.
    #[error("{path:?} holds {size} bytes or more, where {most} are taken at most")]
    Larger {
        /// The path as the configuration wrote it.
        path: String,
        /// How many bytes it was found to hold, at least.
        size: u64,
        /// How many bytes are taken at most.
        most: u64,
    },

    /// A source the step did not declare it reads (roadmap M0.263).
    #[error(
        "{path:?} is no source this step declared it reads: what a step reads goes into its \
         key, so that a changed file changes the step (§13), and a step reads only what it \
         names as a Need"
    )]
    Undeclared {
        /// The path as the step asked for it.
        path: String,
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
///
/// Whole, as the engine holds it to gather what every step reads; and as a
/// step is handed it, [`declared`](Self::declared): what that step named as
/// its [`Need`]s, and nothing else.
#[derive(Debug, Clone)]
pub struct Sources {
    root: PathBuf,
    /// What may be read: every source, or only these.
    declared: Option<Vec<Need>>,
    /// What Git records of the sources, looked up once for every view of
    /// them.
    recorded: Arc<Recorded>,
}

impl Sources {
    /// A handle on the directory the configuration is in, every source in
    /// it readable.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            declared: None,
            recorded: Arc::default(),
        }
    }

    /// These sources as a step is handed them: only what `needs` names --
    /// each file by its name, each tree by its name and its dot-file answer
    /// -- and of those only what these sources already admit, so that a
    /// view is never widened. Every other read is refused
    /// ([`Error::Undeclared`]): what a step reads is what its key was
    /// derived over, and nothing it did not name can change what it makes
    /// without changing its key.
    #[must_use]
    pub fn declared(&self, needs: &[Need]) -> Self {
        Self {
            root: self.root.clone(),
            declared: Some(
                needs
                    .iter()
                    .filter(|need| self.admits(need))
                    .cloned()
                    .collect(),
            ),
            recorded: Arc::clone(&self.recorded),
        }
    }

    /// Whether `need` may be read through these sources.
    fn admits(&self, need: &Need) -> bool {
        self.declared
            .as_ref()
            .is_none_or(|declared| declared.contains(need))
    }

    /// `need`, if these sources admit it, or the refusal of `path`.
    fn admitted(&self, need: &Need) -> Result<(), Error> {
        if self.admits(need) {
            Ok(())
        } else {
            Err(Error::Undeclared {
                path: need.name.clone(),
            })
        }
    }

    /// Read one thing, without following it if it is a link.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the path as the configuration wrote it;
    /// [`Error::Undeclared`] for a file the step did not declare.
    pub fn read(&self, path: &str) -> Result<Source, Error> {
        self.admitted(&Need::file(path))?;
        let resolved = self.resolve(path)?;
        self.held(path, Followed::Above)?;
        source_at((path, &resolved), None, || self.named(&resolved))
    }

    /// [`read`](Self::read) one thing of `most` bytes at most: a larger
    /// file is refused by its size before a byte of it is read, and one
    /// that grows past it as it is read is refused as soon as it has --
    /// so that a file of gigabytes, named where a small one belongs, costs
    /// nothing to refuse.
    ///
    /// # Errors
    ///
    /// [`Error::Larger`] for a file of more than `most` bytes; otherwise as
    /// [`read`](Self::read).
    pub fn read_at_most(&self, path: &str, most: u64) -> Result<Source, Error> {
        self.admitted(&Need::file(path))?;
        let resolved = self.resolve(path)?;
        self.held(path, Followed::Above)?;
        source_at((path, &resolved), Some(most), || self.named(&resolved))
    }

    /// The directory a tree is copied from, as the walk below it sees it: a
    /// tree whose root is named through a link is the directory the link leads
    /// to, and copying the link instead would put the tree's contents below a
    /// link in the image, which it cannot hold.
    ///
    /// # Errors
    ///
    /// [`Error`], naming the path as the configuration wrote it, for a
    /// root that cannot be read or is not a directory;
    /// [`Error::Undeclared`] for a tree the step did not declare, with or
    /// without its dot files.
    pub fn tree_root(&self, path: &str) -> Result<Source, Error> {
        let declared = [true, false]
            .into_iter()
            .any(|dot_files| self.admits(&Need::tree(path, dot_files)));
        if !declared {
            return Err(Error::Undeclared {
                path: path.to_owned(),
            });
        }
        let resolved = self.resolve(path)?;
        self.held(path, Followed::Whole)?;
        let metadata = std::fs::metadata(&resolved).map_err(|source| Error::Io {
            path: path.to_owned(),
            source,
        })?;
        if !metadata.is_dir() {
            return Err(Error::Unusable {
                path: path.to_owned(),
                why: "a tree is copied from a directory, and this is not one",
            });
        }
        Ok(Source::Directory)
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
    /// [`Error`], naming the path as the configuration wrote it;
    /// [`Error::Undeclared`] for a tree the step did not declare with this
    /// dot-file answer.
    pub fn walk(&self, path: &str, dot_files: bool) -> Result<Vec<(String, Source)>, Error> {
        self.admitted(&Need::tree(path, dot_files))?;
        let root = self.resolve(path)?;
        self.held(path, Followed::Whole)?;
        // Where the tree is, every link on the way resolved: what its
        // entries are looked up in Git's record by.
        let place = std::fs::canonicalize(&root).map_err(|source| Error::Io {
            path: path.to_owned(),
            source,
        })?;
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
            let unreadable = |source| Error::Io {
                path: here.clone(),
                source,
            };
            let entries = std::fs::read_dir(&directory).map_err(unreadable)?;

            let mut children: Vec<(String, PathBuf)> = Vec::new();
            for entry in entries {
                let entry = entry.map_err(unreadable)?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|name| Error::Unusable {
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
                let found = source_at((&format!("{path}/{relative}"), &child), None, || {
                    Ok(self.recorded.file(&place.join(&relative)))
                })?;
                if found == Source::Directory {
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

    /// What Git records of the file named at `resolved`, looked up by
    /// where it is: the directories above it resolved, as every program
    /// resolves them, and its own name as it is.
    fn named(&self, resolved: &Path) -> Result<Tracking, std::io::Error> {
        let above = resolved
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let place = std::fs::canonicalize(above)?.join(resolved.file_name().unwrap_or_default());
        Ok(self.recorded.file(&place))
    }

    /// A source path, resolved against the configuration's directory.
    ///
    /// A path may not climb out of the directory the configuration lives in:
    /// an absolute one names the build machine's file, and a `..` makes the
    /// build depend on where the file happened to be checked out
    /// (D-20261224-1424-2).
    fn resolve(&self, path: &str) -> Result<PathBuf, Error> {
        if path.is_empty() {
            return Err(Error::Unusable {
                path: path.to_owned(),
                why: "an empty path names nothing",
            });
        }
        if path.split('/').any(|part| part == "..") {
            return Err(Error::Unusable {
                path: path.to_owned(),
                why: "a `..` component; a source climbing out of the configuration's directory \
                      makes the build depend on where it was checked out",
            });
        }
        if path.starts_with('/') {
            return Err(Error::Unusable {
                path: path.to_owned(),
                why: "an absolute path; a configuration takes no file from the build machine, \
                      only the project's, by its path from the configuration's directory",
            });
        }
        Ok(self.root.join(path))
    }

    /// `path`, as the configuration wrote it, held to the configuration's
    /// directory where its links lead (D-20261224-1424-2), by the one rule
    /// every reader of a project's file holds
    /// ([`atomos_config::inputs::inside`]): a link naming an absolute path,
    /// or climbing out of the directory, is the absolute path
    /// [`Self::resolve`] refuses, written another way. What is followed is
    /// what is read through -- the directories above a thing named, and a
    /// tree's root as well, which is walked where it leads.
    fn held(&self, path: &str, followed: Followed) -> Result<(), Error> {
        let follow_last = matches!(followed, Followed::Whole);
        atomos_config::inputs::inside(&self.root, Path::new(path), follow_last)
            .map(drop)
            .map_err(|source| Error::Outside {
                path: path.to_owned(),
                source,
            })
    }
}

/// How much of a source's path its links are followed for, where it is
/// held to the configuration's directory.
#[derive(Debug, Clone, Copy)]
enum Followed {
    /// The directories above it: a thing named is read as what it is.
    Above,
    /// The whole path: a tree's root is walked where it leads.
    Whole,
}

/// What is at one resolved path, without following a link: a file of `most`
/// bytes at most, where a bound is given ([`Sources::read_at_most`]), and
/// executable as [`executable`] decides it by what `recorded` says Git
/// records of it.
fn source_at(
    (path, resolved): (&str, &Path),
    most: Option<u64>,
    recorded: impl FnOnce() -> Result<Tracking, std::io::Error>,
) -> Result<Source, Error> {
    let unreadable = |source| Error::Io {
        path: path.to_owned(),
        source,
    };

    let metadata = resolved.symlink_metadata().map_err(unreadable)?;

    if metadata.is_symlink() {
        let target = std::fs::read_link(resolved).map_err(unreadable)?;
        return Ok(Source::Symlink {
            target: target
                .into_os_string()
                .into_string()
                .map_err(|_| Error::Unusable {
                    path: path.to_owned(),
                    why: "it is a link whose target is not UTF-8: read as text it would point \
                          somewhere else",
                })?,
        });
    }
    if metadata.is_dir() {
        return Ok(Source::Directory);
    }
    if metadata.is_file() {
        let contents = match most {
            None => std::fs::read(resolved).map_err(unreadable)?,
            Some(most) => within((path, resolved), (metadata.len(), most), unreadable)?,
        };
        return Ok(Source::File {
            contents,
            executable: executable(&recorded().map_err(unreadable)?, &metadata),
        });
    }
    Err(Error::Unsupported {
        path: path.to_owned(),
        // A device node, a socket or a named pipe. The same answer the layer
        // reader gives, and for the same reason: an image would otherwise be
        // quietly missing it.
        what: "not a file, a directory or a link",
    })
}

/// Whether a copy of a regular file takes it as executable, where the
/// configuration declares no mode: the one place that decides it, for the
/// copy, the cache key and the claim `files:mode` alike. A file Git
/// records (`tracking`) is executable as the index of its checkout records
/// it, whatever its mode on disk (`metadata`) says; any other is as its
/// owner's executable bit on disk says, the one bit Git would record of it
/// -- the group's and the others' bits are the checkout's umask, not the
/// project.
#[must_use]
pub fn executable(tracking: &Tracking, metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;

    match tracking {
        Tracking::File { executable } => *executable,
        Tracking::Directory | Tracking::Untracked(_) => {
            metadata.permissions().mode() & OWNER_EXECUTES != 0
        }
    }
}

/// The bytes of the regular file at `resolved`, which said it holds `size`,
/// read only where that is `most` at most, and then through the one bounded
/// read (`atomos_syscall_process::bounded`), never more than one byte past
/// it: a file that grew as it was read is refused as well. An error of the
/// file's is `unreadable`'s, as [`source_at`] says every other.
fn within(
    (path, resolved): (&str, &Path),
    (size, most): (u64, u64),
    unreadable: impl Fn(std::io::Error) -> Error,
) -> Result<Vec<u8>, Error> {
    let larger = |size| Error::Larger {
        path: path.to_owned(),
        size,
        most,
    };
    if size > most {
        return Err(larger(size));
    }
    let file = std::fs::File::open(resolved).map_err(&unreadable)?;
    match bounded::read(file, most) {
        // Read to one byte past the bound, and no further.
        Err(bounded::Error::Longer { .. }) => Err(larger(most.saturating_add(1))),
        held => held.map_err(std::io::Error::from).map_err(unreadable),
    }
}
