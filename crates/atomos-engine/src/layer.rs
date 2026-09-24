// SPDX-License-Identifier: Apache-2.0

//! What a step did, as bytes.
//!
//! A step's result is the set of paths it touched and what it left at each of
//! them — one path gone, another rewritten, a third made. That set is what the
//! cache stores under the step's key, and applying it to an image in the state
//! the step started from produces the state it would have ended in.
//!
//! ## Why this format rather than tar
//!
//! A tar is a format for shipping a tree; this is a record of a change to one,
//! and the difference is the thing tar has no word for: **a path that is not
//! there any more**. Container images answer that with whiteout files — a
//! convention layered on top of a format that cannot express it — and reading
//! one back means knowing the convention, the two spellings of it, and what
//! `.wh..wh..opq` does to a directory.
//!
//! This is read and written by one program, so it says what it means: an entry
//! is a path and either what is at it or nothing. Every field is
//! length-prefixed, so nothing can be written to look like the start of
//! another field, and everything is in path order, so the same change produces
//! the same bytes (§13).

use std::collections::{BTreeMap, BTreeSet};

use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::{Content, Entry, Owner};

/// What the bytes start with, so that something else is refused rather than
/// decoded into an image.
const MAGIC: &[u8; 8] = b"atomosL1";

/// What kind of thing an entry records.
const GONE: u8 = 0;
const FILE: u8 = 1;
const DIRECTORY: u8 = 2;
const SYMLINK: u8 = 3;
const HARD_LINK: u8 = 4;

/// Why a layer could not be read back.
///
/// Every one of these means the same thing to a build — do the work instead —
/// so they are here for the message rather than for the handling.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not a layer, or one from a version that wrote them differently.
    #[error("not a layer this version reads")]
    Foreign,

    /// A layer that stops in the middle of something.
    #[error("a layer that ends in the middle of {what}")]
    Truncated {
        /// What it was in the middle of.
        what: &'static str,
    },

    /// A layer naming something the image cannot hold.
    #[error("a layer that names {path:?}, which an image cannot hold: {why}")]
    Unusable {
        /// The path, as the layer spells it.
        path: String,
        /// What is wrong with it.
        why: String,
    },
}

/// Everything a step did, in the order the image keeps it.
#[must_use]
pub fn encode(image: &Rootfs, changed: &BTreeSet<String>) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAGIC.len() + changed.len() * 64);
    out.extend_from_slice(MAGIC);

    for path in changed {
        field(&mut out, path.as_bytes());
        match image.entries().get(path) {
            None => out.push(GONE),
            Some(entry) => {
                out.push(match entry.content {
                    Content::File(_) => FILE,
                    Content::Directory => DIRECTORY,
                    Content::Symlink(_) => SYMLINK,
                    Content::HardLink(_) => HARD_LINK,
                });
                out.extend_from_slice(&entry.mode.to_le_bytes());
                out.extend_from_slice(&entry.owner.uid.to_le_bytes());
                out.extend_from_slice(&entry.owner.gid.to_le_bytes());

                match &entry.content {
                    Content::File(bytes) => field(&mut out, bytes),
                    Content::Symlink(target) | Content::HardLink(target) => {
                        field(&mut out, target.as_bytes());
                    }
                    Content::Directory => {}
                }

                // The attributes last, because they are the part that is
                // usually empty and the part a reader can skip over in one
                // count.
                out.extend_from_slice(&(entry.xattrs.len() as u64).to_le_bytes());
                for (name, value) in &entry.xattrs {
                    field(&mut out, name.as_bytes());
                    field(&mut out, value);
                }
            }
        }
    }
    out
}

/// Put a layer back into an image.
///
/// # Errors
///
/// [`Error`] if the bytes are not a layer this version reads. The caller's
/// answer to all of them is the same — run the step — so this is for the
/// message.
pub fn apply(image: &mut Rootfs, bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
        return Err(Error::Foreign);
    }
    let mut reader = Reader {
        bytes,
        at: MAGIC.len(),
    };

    while !reader.done() {
        let path = reader.string("a path")?;
        let kind = reader.byte("a kind")?;
        if kind == GONE {
            image
                .remove(&absolute(&path))
                .map_err(|why| unusable(&path, &why))?;
            continue;
        }

        let mode = reader.number("a mode")?;
        let uid = reader.number("an owner")?;
        let gid = reader.number("a group")?;
        let content = match kind {
            FILE => Content::File(reader.bytes("a file's contents")?),
            DIRECTORY => Content::Directory,
            SYMLINK => Content::Symlink(reader.string("a link's target")?),
            HARD_LINK => Content::HardLink(reader.string("a link's target")?),
            _ => return Err(Error::Foreign),
        };

        let count = reader.count("the attributes")?;
        let mut xattrs = BTreeMap::new();
        for _ in 0..count {
            let name = reader.string("an attribute's name")?;
            xattrs.insert(name, reader.bytes("an attribute's value")?);
        }

        // Restored rather than written: this is a state that already existed,
        // and the checks a module's write goes through are about deciding
        // where to write, which nothing is deciding here.
        image
            .restore(
                &absolute(&path),
                Entry {
                    content,
                    mode,
                    owner: Owner::user(uid, gid),
                    xattrs,
                },
            )
            .map_err(|why| unusable(&path, &why))?;
    }
    Ok(())
}

/// A layer names paths the way the image keeps them; the image is written
/// through absolute ones.
fn absolute(path: &str) -> String {
    format!("/{path}")
}

fn unusable(path: &str, why: &atomos_modulekit::rootfs::PathError) -> Error {
    Error::Unusable {
        path: path.to_owned(),
        why: why.to_string(),
    }
}

/// One length-prefixed field.
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Reading the same fields back, with every end-of-input a named failure
/// rather than a panic.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }

    fn take(&mut self, count: usize, what: &'static str) -> Result<&[u8], Error> {
        let end = self
            .at
            .checked_add(count)
            .ok_or(Error::Truncated { what })?;
        let slice = self
            .bytes
            .get(self.at..end)
            .ok_or(Error::Truncated { what })?;
        self.at = end;
        Ok(slice)
    }

    fn byte(&mut self, what: &'static str) -> Result<u8, Error> {
        Ok(self.take(1, what)?[0])
    }

    fn number(&mut self, what: &'static str) -> Result<u32, Error> {
        let bytes = self.take(4, what)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap_or_default()))
    }

    fn count(&mut self, what: &'static str) -> Result<u64, Error> {
        let bytes = self.take(8, what)?;
        let count = u64::from_le_bytes(bytes.try_into().unwrap_or_default());
        // A count is a promise about how much follows; one larger than what is
        // left is a layer that ends in the middle of itself, and believing it
        // would mean allocating for something that is not there.
        if count > self.bytes.len() as u64 {
            return Err(Error::Truncated { what });
        }
        Ok(count)
    }

    fn bytes(&mut self, what: &'static str) -> Result<Vec<u8>, Error> {
        let length = self.count(what)?;
        let length = usize::try_from(length).map_err(|_| Error::Truncated { what })?;
        Ok(self.take(length, what)?.to_vec())
    }

    fn string(&mut self, what: &'static str) -> Result<String, Error> {
        let bytes = self.bytes(what)?;
        String::from_utf8(bytes).map_err(|_| Error::Truncated { what })
    }
}
