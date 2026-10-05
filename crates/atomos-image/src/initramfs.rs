// SPDX-License-Identifier: Apache-2.0

//! The initramfs: what the kernel unpacks into a tmpfs before anything else
//! runs.
//!
//! It holds `atomos-init` — our PID 1 — the few kernel modules needed to get
//! at a squashfs on a loop device, and the root filesystem itself. The kernel
//! reads it as a **newc cpio archive**, optionally compressed. That is not a
//! choice: it is the one format the kernel's own unpacker understands, and it
//! has been that format since 2.6.
//!
//! **Why we write the cpio ourselves.** The same reason as the UKI ([§3]):
//! nothing is shelled out on a build path, so `cpio`, `find | cpio` and
//! `mkinitramfs` are all out. newc is a 110-byte ASCII header, a name, and
//! padding to four bytes. Writing it is smaller than the argument about which
//! cpio implementation the operator has.
//!
//! **What determinism means here.** Every field the format carries that is not
//! about content is fixed: modification time zero, owner and group root, one
//! link each, inode numbers assigned in order. A cpio that recorded the clock
//! would make every build differ from the last for no reason anyone could act
//! on (§13).
//!
//! [§3]: ../../../CONTRIBUTING.md

use std::collections::BTreeSet;

/// What lives at a path.
#[derive(Debug)]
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

impl Entry {
    /// How many bytes of contents it carries.
    fn body_len(&self) -> usize {
        match &self.content {
            Content::Directory => 0,
            Content::File(data) => data.len(),
            Content::Symlink(target) => target.len(),
        }
    }
}

/// A newc header: `070701` and thirteen eight-digit fields.
const HEADER: usize = 110;

/// What can go wrong building an archive.
#[derive(Debug, thiserror::Error)]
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

    /// The compressor refused.
    #[error("initramfs: compressing with {name} failed: {why}")]
    Compression {
        /// Which compressor it was.
        name: &'static str,
        /// What it said.
        why: String,
    },
}

/// Something that compresses the finished archive.
///
/// A trait because it makes the writer testable without compressing anything,
/// not because the compressor is meant to be configurable: the shipped one is
/// zstd and there is no field anywhere that selects another
/// ([decision 0008](../../../docs/decisions/0008-link-libzstd.md)).
pub trait Compressor {
    /// Compress the whole archive.
    ///
    /// Handed over rather than lent: one of the things in it is the whole
    /// root filesystem, and a compressor that keeps it as it is — the one that
    /// ships — gives it back instead of copying it.
    ///
    /// # Errors
    ///
    /// Whatever the underlying compressor reports, as text.
    fn compress(&self, data: Vec<u8>) -> Result<Vec<u8>, String>;

    /// What to call this in an error message.
    fn name(&self) -> &'static str;
}

/// The compressor that does not compress.
///
/// For tests, and for the one real case where it is right: an archive the
/// kernel is about to unpack from memory anyway, where compression would cost
/// time at boot to save nothing at rest.
#[derive(Debug, Default)]
pub struct Stored;

impl Compressor for Stored {
    fn compress(&self, data: Vec<u8>) -> Result<Vec<u8>, String> {
        Ok(data)
    }

    fn name(&self) -> &'static str {
        "none"
    }
}

/// zstd, which is what actually ships.
///
/// The level is fixed rather than configurable, and it is fixed at 19 for a
/// reason that is not "high is good": level 19 is the highest that stays
/// inside zstd's ordinary range, with a window of eight megabytes. The levels
/// above it are the "ultra" ones, which widen the window past what a
/// decompressor is obliged to allocate — and the decompressor here is the
/// kernel's, unpacking the archive before anything else has run. A smaller
/// image that some kernels cannot unpack is not a smaller image.
///
/// Build time is cheap and `.efi` size is not, so within that range the answer
/// is the top of it.
#[derive(Debug)]
pub struct Zstd {
    level: i32,
}

impl Default for Zstd {
    fn default() -> Self {
        Self { level: 19 }
    }
}

impl Compressor for Zstd {
    fn compress(&self, data: Vec<u8>) -> Result<Vec<u8>, String> {
        // One call, with the size known. A streaming compressor writes the
        // level's default window into the frame header because it cannot know
        // how much is coming, and a decompressor working from a fixed
        // workspace then refuses the frame. See the same note on the squashfs
        // compressor, where it cost us a bootable image.
        zstd::bulk::compress(&data, self.level).map_err(|error| error.to_string())
    }

    fn name(&self) -> &'static str {
        "zstd"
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

    /// Write the archive and hand it to the compressor.
    ///
    /// Parent directories are created for every entry that needs them, before
    /// the entry itself. An archive whose files arrive before their
    /// directories is one the kernel unpacks into the wrong shape, and making
    /// the caller remember that would be making them remember a detail of a
    /// format they should not have to read.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] for a file the header cannot describe, or
    /// [`Error::Compression`] if the compressor refuses.
    pub fn write(&self, compressor: &dyn Compressor) -> Result<Vec<u8>, Error> {
        // The size is known before anything is written -- every entry's
        // header, name, contents and padding -- so the archive is one
        // allocation rather than one that doubles as it grows, which for an
        // archive holding the root filesystem is that filesystem copied again.
        let expected: usize = self
            .entries
            .iter()
            .map(|entry| HEADER + entry.path.len() + entry.body_len() + 8)
            .sum::<usize>()
            + 1024;
        let mut archive = Vec::with_capacity(expected);
        let mut inode = 1u32;
        let mut written: BTreeSet<&str> = BTreeSet::new();

        for entry in &self.entries {
            // Every directory above an entry goes first -- as the entry that
            // names it, when there is one, wherever in the list it was added,
            // and as an implied one otherwise.
            for parent in parents(&entry.path) {
                if !written.insert(parent) {
                    continue;
                }
                let mode = self
                    .entries
                    .iter()
                    .find(|named| named.path == parent)
                    .map_or(0o040_755, |named| 0o040_000 | named.mode);
                append(&mut archive, parent, mode, &[], inode);
                inode += 1;
            }
            if !written.insert(&entry.path) {
                // Already written, as the directory above an earlier entry.
                continue;
            }

            // Borrowed rather than copied: one of these is the whole root
            // filesystem.
            let (kind, body): (u32, &[u8]) = match &entry.content {
                Content::Directory => (0o040_000, &[]),
                Content::File(data) => (0o100_000, data),
                Content::Symlink(target) => (0o120_000, target.as_bytes()),
            };
            body_size(&entry.path, body.len())?;
            append(&mut archive, &entry.path, kind | entry.mode, body, inode);
            inode += 1;
        }

        // The end of the archive is an entry like any other, named TRAILER!!!
        // with nothing in it. The kernel stops there; without it, it keeps
        // reading into whatever follows.
        append(&mut archive, "TRAILER!!!", 0, &[], 0);
        pad_to(&mut archive, 512);

        compressor
            .compress(archive)
            .map_err(|why| Error::Compression {
                name: compressor.name(),
                why,
            })
    }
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
    let mut out = Vec::new();
    let mut cursor = 0;
    while let Some(slash) = path[cursor..].find('/') {
        cursor += slash;
        out.push(&path[..cursor]);
        cursor += 1;
    }
    out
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

/// One newc entry: a 110-byte header of eight-digit hexadecimal fields, the
/// name with its terminating NUL, padding to four, the data, padding to four.
fn append(archive: &mut Vec<u8>, name: &str, mode: u32, data: &[u8], inode: u32) {
    let fields: [u32; 13] = [
        inode,
        mode,
        0, // uid: root, always. The build machine's identity is not the image's
        0, // gid
        1, // nlink
        0, // mtime: zero, so two builds of the same tree are the same bytes
        // Checked by `body_size` before this is reached.
        u32::try_from(data.len()).unwrap_or(u32::MAX),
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
    pad_to(archive, 4);
    archive.extend_from_slice(data);
    pad_to(archive, 4);
}

/// Pad with zeroes up to a multiple of `alignment`.
fn pad_to(archive: &mut Vec<u8>, alignment: usize) {
    let remainder = archive.len() % alignment;
    if remainder != 0 {
        archive.resize(archive.len() + alignment - remainder, 0);
    }
}

#[cfg(test)]
mod tests {
    //! The two things a test from outside cannot reach: the size refusal,
    //! which would otherwise need a four-gigabyte allocation, and the name the
    //! stored compressor gives itself, which only ever surfaces inside an
    //! error message that it cannot produce.

    use super::{Compressor, Error, Stored, body_size};

    #[test]
    fn a_body_the_header_cannot_describe_is_refused() {
        assert_eq!(
            body_size("init", 4 * 1024 * 1024 * 1024 - 1).unwrap(),
            u32::MAX
        );

        let error = body_size("usr/lib/big", 4 * 1024 * 1024 * 1024)
            .expect_err("one byte past what eight hexadecimal digits hold");
        let Error::TooLarge { path, size } = &error else {
            panic!("expected TooLarge, got {error:?}");
        };
        assert_eq!(
            (path.as_str(), *size),
            ("usr/lib/big", 4 * 1024 * 1024 * 1024)
        );
        assert!(
            error.to_string().contains("eight"),
            "the message must say where the limit comes from: {error}"
        );
    }

    #[test]
    fn the_stored_compressor_names_itself_for_an_error_it_cannot_raise() {
        // It never fails, so its name never appears -- until somebody gives it
        // a failing sibling and copies the impl.
        assert_eq!(Stored.name(), "none");
        assert_eq!(
            Stored.compress(b"unchanged".to_vec()).unwrap(),
            b"unchanged"
        );
    }
}
