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
/// decoded into an image. The second version marks which paths a module wrote.
const MAGIC: &[u8; 8] = b"atomosL2";

/// What kind of thing an entry records.
const GONE: u8 = 0;
const FILE: u8 = 1;
const DIRECTORY: u8 = 2;
const SYMLINK: u8 = 3;
const HARD_LINK: u8 = 4;

/// Set in an entry's kind when a module wrote the path itself, rather than a
/// package in the sandbox: which module wrote which file is checked against
/// these (§11c), and a step from the cache has to say the same as one that
/// ran.
const BY_A_MODULE: u8 = 0x80;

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

    /// A layer that read back whole and could not be put back: the image has
    /// been changed part of the way. Unlike the others, this is not a miss —
    /// running the step over a tree that is half one state and half another is
    /// not what the step would do anyway.
    #[error("the layer could not be put back at {path:?}, part of the way through: {why}")]
    Midway {
        /// The path, as the layer spells it.
        path: String,
        /// What is wrong with it.
        why: String,
    },
}

/// Everything a step did, in the order the image keeps it, with what its
/// module wrote itself marked as such.
#[must_use]
pub fn encode(image: &Rootfs, changed: &BTreeSet<String>, by_module: &BTreeSet<String>) -> Vec<u8> {
    let mut out = Vec::with_capacity(MAGIC.len() + changed.len() * 64);
    out.extend_from_slice(MAGIC);

    for path in changed {
        field(&mut out, path.as_bytes());
        let mark = if by_module.contains(path) {
            BY_A_MODULE
        } else {
            0
        };
        match image.entries().get(path) {
            None => out.push(GONE | mark),
            Some(entry) => {
                out.push(
                    mark | match entry.content {
                        Content::File(_) => FILE,
                        Content::Directory => DIRECTORY,
                        Content::Symlink(_) => SYMLINK,
                        Content::HardLink(_) => HARD_LINK,
                    },
                );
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
/// The whole layer is read before the image is touched, so that a layer that
/// does not read back leaves the image as it was. Then what the step removed
/// goes first, the deepest paths first, and what it left goes after, in path
/// order: a step that replaced a directory with a link recorded the link
/// before the directory's contents had gone, and putting the link back first
/// would leave those contents with no way to reach them.
///
/// # Errors
///
/// [`Error::Midway`] if the image could not take what read back, which leaves
/// it changed part of the way; any other [`Error`] if the bytes are not a
/// layer this version reads, which leaves it untouched.
///
/// Answers which of the paths the step's module wrote itself.
pub fn apply(image: &mut Rootfs, bytes: &[u8]) -> Result<BTreeSet<String>, Error> {
    let Said {
        gone,
        kept,
        by_module,
    } = read(bytes)?;
    let midway = |path: &str, why: &atomos_modulekit::rootfs::PathError| Error::Midway {
        path: path.to_owned(),
        why: why.to_string(),
    };
    for path in gone.iter().rev() {
        image
            .remove(&absolute(path))
            .map_err(|why| midway(path, &why))?;
    }
    for (path, entry) in kept {
        // Restored rather than written: this is a state that already existed,
        // and the checks a module's write goes through are about deciding
        // where to write, which nothing is deciding here.
        image
            .restore(&absolute(&path), entry)
            .map_err(|why| midway(&path, &why))?;
    }
    Ok(by_module)
}

/// Everything a layer says, in the order it says it.
struct Said {
    /// The paths a step removed.
    gone: Vec<String>,
    /// The entries it left, with their paths.
    kept: Vec<(String, Entry)>,
    /// Which of either the step's module wrote itself.
    by_module: BTreeSet<String>,
}

fn read(bytes: &[u8]) -> Result<Said, Error> {
    if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
        return Err(Error::Foreign);
    }
    let mut reader = Reader {
        bytes,
        at: MAGIC.len(),
    };
    let (mut gone, mut kept, mut by_module) = (Vec::new(), Vec::new(), BTreeSet::new());

    while !reader.done() {
        let path = reader.string("a path")?;
        // Asked now, of the image's own rule, so that nothing is put back
        // before every path is known to be one the image can take.
        if let Err(why) = atomos_modulekit::rootfs::key_of(&absolute(&path)) {
            return Err(Error::Unusable {
                path,
                why: why.to_string(),
            });
        }
        let marked = reader.byte("a kind")?;
        let kind = marked & !BY_A_MODULE;
        if marked & BY_A_MODULE != 0 {
            by_module.insert(path.clone());
        }
        if kind == GONE {
            gone.push(path);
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

        kept.push((
            path,
            Entry {
                content,
                mode,
                owner: Owner::user(uid, gid),
                xattrs,
            },
        ));
    }
    Ok(Said {
        gone,
        kept,
        by_module,
    })
}

/// A layer names paths the way the image keeps them; the image is written
/// through absolute ones.
fn absolute(path: &str) -> String {
    format!("/{path}")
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
