// SPDX-License-Identifier: Apache-2.0

//! The initramfs: what the kernel unpacks into a tmpfs before anything else
//! runs, written as the one archive format the kernel's own unpacker reads.
//!
//! The image's initramfs holds `atomos-init` -- our PID 1 -- and the kernel
//! modules it needs to find the machine's slot and verify it: the disks'
//! drivers, dm-verity, squashfs and overlay. The root filesystem is not in
//! it -- every machine reads its system from its slot (decisions 0061,
//! 0063). atomos's own UEFI stub writes a second, small archive at every
//! start: the image's signed PCR policy, laid under `/.extra` after the
//! image's own archive (decision 0065). Both are written here, by one
//! writer, and the stub's is written where no standard library runs: this
//! crate is `no_std` (CONTRIBUTING.md §2, "Crates without the standard
//! library").
//!
//! The kernel reads an initramfs as a **newc cpio archive**. That is not a
//! choice: it is the one format the kernel's own unpacker understands, and
//! it has been that format since 2.6. Not compressed: what it holds is
//! small, and its modules are compressed already
//! ([measurement 0007](../../../docs/measurements/0007-the-initramfs-compressor.md)).
//!
//! **Why we write the cpio ourselves.** The same reason as the UKI ([§3]):
//! nothing is shelled out on a build path, so `cpio`, `find | cpio` and
//! `mkinitramfs` are all out. newc is a 110-byte ASCII header, a name, and
//! padding to four bytes. Writing it is smaller than the argument about
//! which cpio implementation the operator has.
//!
//! **What determinism means here.** Every field the format carries that is
//! not about content is fixed: modification time zero, owner and group
//! root, one link each, inode numbers assigned in order. A cpio that
//! recorded the clock would make every build differ from the last for no
//! reason anyone could act on (§13).
//!
//! ```
//! use atomos_initramfs::{Content, Initramfs};
//!
//! // The stub's archive of the signed PCR policy: one file under `/.extra`.
//! let mut archive = Initramfs::new();
//! archive.add("/.extra/tpm2-pcr-public-key.pem", 0o444, Content::File(b"KEY".to_vec()))?;
//! let mut written = Vec::new();
//! archive.write(&mut written)?;
//! // A newc header's magic, each entry's and the trailer's.
//! assert!(written.starts_with(b"070701"));
//! assert_eq!(written.len() % 4, 0);
//! # Ok::<(), atomos_initramfs::Error>(())
//! ```
//!
//! [§3]: ../../../CONTRIBUTING.md

#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// What lives at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// A directory. Parents are created automatically, so this is only needed
    /// for a directory that is meant to be empty or to carry a specific mode.
    Directory,
    /// A regular file with these contents.
    File(Vec<u8>),
    /// A symbolic link to this target, which is stored verbatim and is not
    /// resolved or checked — the kernel resolves it inside the unpacked
    /// archive, where paths mean something different from here.
    Symlink(String),
}

/// One entry, as it will be written.
#[derive(Debug)]
struct Entry {
    path: String,
    mode: u32,
    content: Content,
}

atomos_error::error! {
    /// What can go wrong building an archive.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A path that cannot be written into an archive.
        #[error("initramfs: {path:?} is not a usable path: {why}")]
        Path {
            /// The path as it was given.
            path: String,
            /// What is wrong with it.
            why: &'static str,
        },

        /// Two entries at one path.
        #[error("initramfs: {0:?} was added twice; the second would silently win")]
        Duplicate(String),

        /// A file the format cannot describe.
        ///
        /// newc stores sizes in eight hexadecimal digits, so four gigabytes is not
        /// a policy here but the width of the field.
        #[error(
            "initramfs: {path:?} is {size} bytes and the newc header holds a size in eight \
         hexadecimal digits, so it cannot describe anything from 4 GiB upwards"
        )]
        TooLarge {
            /// The path whose contents do not fit.
            path: String,
            /// How large they are.
            size: usize,
        },
    }
}

/// An initramfs under construction.
#[derive(Debug, Default)]
pub struct Initramfs {
    entries: Vec<Entry>,
}

impl Initramfs {
    /// An empty archive.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one entry.
    ///
    /// Paths are written the way they will appear inside the archive: relative
    /// to its root, without a leading slash. `mode` is the permission bits
    /// only; the file type comes from `content`.
    ///
    /// # Errors
    ///
    /// [`Error::Path`] for a path an archive cannot carry, [`Error::Duplicate`]
    /// for one that is already there.
    pub fn add(&mut self, path: &str, mode: u32, content: Content) -> Result<(), Error> {
        let path = normalise(path)?;
        if self.entries.iter().any(|entry| entry.path == path) {
            return Err(Error::Duplicate(path));
        }
        self.entries.push(Entry {
            path,
            mode: mode & 0o7777,
            content,
        });
        Ok(())
    }

    /// Write the whole archive, uncompressed, at the end of `out`, and end
    /// it.
    ///
    /// For an archive after another one: the kernel unpacks each archive of an
    /// initramfs over what the ones before it left, and this one starts where
    /// the one before it ended, at a boundary its header can be found on.
    ///
    /// # Errors
    ///
    /// [`Error::Path`] for an entry beneath a file or a link.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut writing = Writing::new(out);
        writing.entries(self)?;
        let start = writing.start;
        pad_to(out, start, 4);
        end(out, start);
        Ok(())
    }
}

/// One archive being written into a buffer that may hold more than it.
struct Writing<'o> {
    out: &'o mut Vec<u8>,
    start: usize,
    inode: u32,
    /// What is in the archive so far, so a directory goes in once.
    written: BTreeSet<String>,
}

impl<'o> Writing<'o> {
    fn new(out: &'o mut Vec<u8>) -> Self {
        Self {
            start: out.len(),
            out,
            inode: 1,
            written: BTreeSet::new(),
        }
    }

    /// Every entry, each after the directories above it.
    fn entries(&mut self, archive: &Initramfs) -> Result<&mut Self, Error> {
        for entry in &archive.entries {
            self.parents(archive, &entry.path)?;
            if !self.written.insert(entry.path.clone()) {
                // Already written, as the directory above an earlier entry.
                continue;
            }
            // Borrowed rather than copied: one of these may be large.
            let (kind, body): (u32, &[u8]) = match &entry.content {
                Content::Directory => (0o040_000, &[]),
                Content::File(data) => (0o100_000, data),
                Content::Symlink(target) => (0o120_000, target.as_bytes()),
            };
            let size = body_size(&entry.path, body.len())?;
            header(
                self.out,
                self.start,
                &entry.path,
                kind | entry.mode,
                size,
                self.inode,
            );
            self.out.extend_from_slice(body);
            pad_to(self.out, self.start, 4);
            self.inode += 1;
        }
        Ok(self)
    }

    /// Every directory above a path not written yet, outermost first — as the
    /// entry that names it, when there is one, wherever in the list it was
    /// added, and as an implied one otherwise.
    ///
    /// A file or a link above it is refused: written as the directory the path
    /// needs, it would lose its contents without a word, and written as what
    /// it is, the path would have nowhere to be.
    fn parents(&mut self, archive: &Initramfs, path: &str) -> Result<(), Error> {
        for parent in parents(path) {
            let named = archive.entries.iter().find(|named| named.path == parent);
            if named.is_some_and(|named| !matches!(named.content, Content::Directory)) {
                return Err(Error::Path {
                    path: path.to_owned(),
                    why: "something above it is a file or a link, not a directory",
                });
            }
            if !self.written.insert(parent.to_owned()) {
                continue;
            }
            let mode = named.map_or(0o040_755, |named| 0o040_000 | named.mode);
            header(self.out, self.start, parent, mode, 0, self.inode);
            self.inode += 1;
        }
        Ok(())
    }
}

/// The end of the archive that starts at `start`: an entry like any other,
/// named TRAILER!!!, with nothing in it. The kernel stops there; without it,
/// it keeps reading into whatever follows.
fn end(out: &mut Vec<u8>, start: usize) {
    header(out, start, "TRAILER!!!", 0, 0, 0);
    pad_to(out, start, 512);
}

/// The size of one entry's body, as the header will record it.
///
/// A function rather than an inline conversion so that the refusal can be
/// tested at all: the alternative is allocating four gigabytes on every commit
/// to prove that eight hexadecimal digits do not hold nine.
fn body_size(path: &str, len: usize) -> Result<u32, Error> {
    u32::try_from(len).map_err(|_| Error::TooLarge {
        path: path.to_owned(),
        size: len,
    })
}

/// Every directory above a path, outermost first.
fn parents(path: &str) -> Vec<&str> {
    path.match_indices('/')
        .map(|(slash, _)| &path[..slash])
        .collect()
}

/// A path as it will appear in the archive: relative, no `.` or `..`, no empty
/// component, no trailing slash.
fn normalise(path: &str) -> Result<String, Error> {
    let trimmed = path.trim_start_matches('/');
    let refuse = |why| {
        Err(Error::Path {
            path: path.to_owned(),
            why,
        })
    };
    if trimmed.is_empty() {
        return refuse("it names nothing");
    }
    if trimmed.ends_with('/') {
        return refuse("a trailing slash: an archive entry is a name, not a directory listing");
    }
    for component in trimmed.split('/') {
        match component {
            "" => return refuse("an empty component, from a doubled slash"),
            "." | ".." => {
                return refuse("a relative component; the archive has no working directory");
            }
            _ if component.contains('\0') => return refuse("a NUL byte"),
            _ => {}
        }
    }
    Ok(trimmed.to_owned())
}

/// One newc header: `070701`, thirteen eight-digit hexadecimal fields, and
/// the name with its terminating NUL, padded to four. The contents follow it,
/// padded to four as well.
fn header(archive: &mut Vec<u8>, start: usize, name: &str, mode: u32, size: u32, inode: u32) {
    let fields: [u32; 13] = [
        inode,
        mode,
        0, // uid: root, always. The build machine's identity is not the image's
        0, // gid
        1, // nlink
        0, // mtime: zero, so two builds of the same tree are the same bytes
        size,
        0, // devmajor
        0, // devminor
        0, // rdevmajor
        0, // rdevminor
        u32::try_from(name.len() + 1).unwrap_or(u32::MAX),
        0, // check: unused by the newc format, zero by convention
    ];

    archive.extend_from_slice(b"070701");
    for field in fields {
        archive.extend_from_slice(format!("{field:08X}").as_bytes());
    }
    archive.extend_from_slice(name.as_bytes());
    archive.push(0);
    pad_to(archive, start, 4);
}

/// Pad with zeroes up to a multiple of `alignment`, counted from where the
/// archive starts — which, in a buffer that holds more than the archive, is
/// not where the buffer does.
fn pad_to(archive: &mut Vec<u8>, start: usize, alignment: usize) {
    let remainder = (archive.len() - start) % alignment;
    if remainder != 0 {
        archive.resize(archive.len() + alignment - remainder, 0);
    }
}

#[cfg(test)]
mod tests {
    //! The one thing a test from outside cannot reach: the size refusal,
    //! which would otherwise need a four-gigabyte allocation.

    use super::{Error, body_size};

    #[test]
    fn a_body_the_header_cannot_describe_is_refused() {
        assert_eq!(
            body_size("init", 4 * 1024 * 1024 * 1024 - 1).unwrap(),
            u32::MAX
        );

        let error = body_size("usr/lib/big", 4 * 1024 * 1024 * 1024)
            .expect_err("one byte past what eight hexadecimal digits hold");
        let Error::TooLarge { path, size } = &error else {
            panic!("expected TooLarge, got {}", atomos_error::said(&error));
        };
        assert_eq!(
            (path.as_str(), *size),
            ("usr/lib/big", 4 * 1024 * 1024 * 1024)
        );
        assert!(
            error.to_string().contains("eight"),
            "the message must say where the limit comes from: {}",
            atomos_error::said(&error)
        );
    }
}
