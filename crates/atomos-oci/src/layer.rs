// SPDX-License-Identifier: Apache-2.0

//! What is inside a layer, as data.
//!
//! A layer is a gzip-compressed tar, and applying several of them in order is
//! what makes a root filesystem. This module reads one and hands back what it
//! contains; it writes nothing, so what a caller does with the ownership, the
//! modes and the extended attributes is the caller's decision rather than a
//! decision hidden in an unpacker.
//!
//! That separation is not tidiness. Running unprivileged, a process cannot
//! give a file to `root` — but the [squashfs writer] takes ownership as an
//! *argument*, so a build that never applies ownership to the filesystem can
//! still put it in the image. Reading a layer as data is what makes that
//! possible; an unpacker that wrote files would have had to choose.
//!
//! ## Whiteouts
//!
//! A layer deletes something by shipping a marker: a file named `.wh.<name>`
//! beside it, or `.wh..wh..opq` inside a directory meaning "everything that was
//! here before is gone". Those are conventions of the image format and not
//! files anybody wants in the result, so they arrive here as
//! [`Entry::Removed`] and [`Entry::Emptied`] rather than as files named
//! `.wh.something`.
//!
//! [squashfs writer]: ../../atomos_image/squashfs/index.html

use std::collections::BTreeMap;
use std::io::Read;

/// The prefix that marks a deletion.
const WHITEOUT: &str = ".wh.";

/// The name that marks a directory as emptied.
const OPAQUE: &str = ".wh..wh..opq";

/// The most a layer may unpack to.
///
/// Debian's slim image unpacks to about eighty megabytes. A layer past two
/// gigabytes is not a base image anybody meant, and reading on would hold in
/// memory whatever a registry sent: a few kilobytes of gzip can unpack to more
/// than a machine has.
const UNPACKED: u64 = 2 << 30;

/// What a layer does to one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// Something exists at this path, with these attributes.
    Present(Present),
    /// Whatever was at this path is gone.
    Removed {
        /// The path, relative to the image root and without a leading slash.
        path: String,
    },
    /// Everything that was inside this directory before this layer is gone.
    Emptied {
        /// The directory, relative to the image root.
        path: String,
    },
}

/// Something a layer puts at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Present {
    /// Relative to the image root, without a leading slash.
    pub path: String,
    /// What it is.
    pub kind: Kind,
    /// Permission bits only.
    pub mode: u32,
    /// The owning user, as the layer recorded it.
    pub uid: u32,
    /// The owning group.
    pub gid: u32,
    /// Extended attributes, by full name.
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

/// What kind of thing a layer put there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A directory.
    Directory,
    /// A regular file, with its contents.
    File(Vec<u8>),
    /// A symbolic link, with its target as written.
    Symlink(String),
    /// Another name for a file earlier in the same layer.
    HardLink(String),
}

/// Why a layer could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bytes are not a gzip stream, or the tar inside is malformed.
    #[error("reading a layer")]
    Malformed(#[from] std::io::Error),

    /// The layer unpacks to more than two gigabytes.
    #[error(
        "reading a layer: it unpacks to more than {} MiB, which no base image this project \
         builds on comes near. Something other than the image meant was sent",
        UNPACKED >> 20
    )]
    TooLarge,

    /// The bytes are not gzip-compressed.
    #[error(
        "reading a layer: it is not gzip-compressed (it begins {start:02x?}). The images \
         atomos builds on publish their layers as gzip, and another compression is another \
         image than the one meant"
    )]
    NotGzip {
        /// Its first bytes, to tell zstd or plain tar from noise.
        start: Vec<u8>,
    },

    /// A name that leaves the image, or a hard link that does.
    #[error("the layer contains {path:?}, which {why}")]
    Unsafe {
        /// The name as the layer wrote it.
        path: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// A name or a link's target that is not text.
    #[error(
        "the layer contains a {what} that is not UTF-8, {shown}: read as text it would \
         change, and two such names could become one file"
    )]
    NotText {
        /// What it was: a name, or a link's target.
        what: &'static str,
        /// Its bytes, escaped.
        shown: String,
    },

    /// An owner past what a file's owner can be.
    #[error(
        "the layer contains {path:?}, owned by {id}, which is past what an owner can be; \
         taken as it is it would wrap to another owner, and to root at the edge"
    )]
    Owner {
        /// Where it is.
        path: String,
        /// The owner as recorded.
        id: u64,
    },

    /// Something the image format allows and atomos does not carry.
    ///
    /// Device nodes, sockets and FIFOs. The build sandbox cannot create them
    /// and the squashfs writer cannot describe them, so a base image that
    /// shipped one would produce an image quietly missing it.
    #[error(
        "the layer contains {path:?}, which is a {kind}. atomos images carry files, \
         directories and links; the build sandbox cannot create anything else and the \
         packer cannot describe it"
    )]
    Unsupported {
        /// Where it is.
        path: String,
        /// What it is.
        kind: &'static str,
    },
}

/// How much of a layer is decoded at a time.
const DECODED_AT_ONCE: usize = 256 * 1024;

/// Read one layer.
///
/// # Errors
///
/// [`Error`], naming the path where the layer contains something that cannot
/// be carried.
pub fn read(compressed: &[u8]) -> Result<Vec<Entry>, Error> {
    if !compressed.starts_with(&[0x1f, 0x8b]) {
        return Err(Error::NotGzip {
            start: compressed.iter().take(4).copied().collect(),
        });
    }
    within_ceiling(compressed, UNPACKED)
}

/// [`read`], refusing a layer whose tar passes `ceiling` bytes.
///
/// The tar is read straight from the decoder rather than unpacked first: held
/// whole beside the files it holds, Debian's base image is eighty megabytes
/// twice. Every member of the gzip stream, because a stream may be several one
/// after the other, and a reader that stopped after the first would hand back
/// part of a layer as if it were all of it.
fn within_ceiling(compressed: &[u8], ceiling: u64) -> Result<Vec<Entry>, Error> {
    // Buffered, because the tar reader asks for a block of 512 bytes at a time
    // and a decoder asked that often spends more time being asked than
    // decoding.
    let mut stream = std::io::BufReader::with_capacity(
        DECODED_AT_ONCE,
        flate2::read::MultiGzDecoder::new(compressed),
    )
    .take(ceiling.saturating_add(1));
    let read = entries(&mut stream).and_then(|out| {
        // What follows the archive's end counts too: the ceiling is on the
        // whole stream.
        std::io::copy(&mut stream, &mut std::io::sink())?;
        Ok(out)
    });
    // Past the ceiling, whatever the reader made of where it was cut off -- a
    // truncated entry, most likely -- is not the answer; the size is.
    if stream.limit() == 0 {
        return Err(Error::TooLarge);
    }
    read
}

/// The entries of a tar, as they come.
fn entries(tar: impl Read) -> Result<Vec<Entry>, Error> {
    let mut out = Vec::new();
    let mut archive = tar::Archive::new(tar);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let header = entry.header().clone();
        let path = normalise(&text(&entry.path()?, "name")?)?;

        if let Some(entry) = whiteout(&path) {
            out.push(entry);
            continue;
        }
        // The image root itself, which every builder writes as `./`. It is not
        // something a layer creates -- a filesystem has a root before anything
        // is put in it -- and a consumer handed a path of `""` has nothing
        // useful to do with it.
        if path.is_empty() {
            continue;
        }

        let kind = match header.entry_type() {
            tar::EntryType::Directory => Kind::Directory,
            tar::EntryType::Symlink => Kind::Symlink(
                header
                    .link_name()?
                    .map(|target| text(&target, "link's target"))
                    .transpose()?
                    .unwrap_or_default(),
            ),
            tar::EntryType::Link => Kind::HardLink(normalise(
                &header
                    .link_name()?
                    .map(|target| text(&target, "link's target"))
                    .transpose()?
                    .unwrap_or_default(),
            )?),
            tar::EntryType::Regular => {
                let mut contents = Vec::new();
                entry.read_to_end(&mut contents)?;
                Kind::File(contents)
            }
            // A PAX header for one entry never arrives here: the reader applies
            // it to the entry that follows and hands that one over. A global
            // one does arrive, and is refused below by name.
            other => {
                return Err(Error::Unsupported {
                    path,
                    kind: describe(other),
                });
            }
        };

        let owner = |id: u64| {
            u32::try_from(id).map_err(|_| Error::Owner {
                path: path.clone(),
                id,
            })
        };
        let (uid, gid) = (owner(header.uid()?)?, owner(header.gid()?)?);
        out.push(Entry::Present(Present {
            path,
            kind,
            mode: header.mode()? & 0o7777,
            uid,
            gid,
            xattrs: attributes(&mut entry),
        }));
    }
    Ok(out)
}

/// A name as text, or the refusal that says it is not.
fn text(path: &std::path::Path, what: &'static str) -> Result<String, Error> {
    use std::os::unix::ffi::OsStrExt as _;
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| Error::NotText {
            what,
            shown: path.as_os_str().as_bytes().escape_ascii().to_string(),
        })
}

/// The extended attributes a PAX header recorded.
fn attributes(entry: &mut tar::Entry<'_, impl Read>) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let Ok(Some(extensions)) = entry.pax_extensions() else {
        return out;
    };
    for extension in extensions.flatten() {
        let Ok(key) = extension.key() else { continue };
        // `SCHILY.xattr.` is the convention every implementation writes.
        let Some(name) = key.strip_prefix("SCHILY.xattr.") else {
            continue;
        };
        out.insert(name.to_owned(), extension.value_bytes().to_vec());
    }
    out
}

/// A path as the image stores it: no leading slash, no `.` and no empty
/// component — and no `..`, which names something outside the image however
/// it is read.
fn normalise(path: &str) -> Result<String, Error> {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                return Err(Error::Unsafe {
                    path: path.to_owned(),
                    why: "climbs out of the directory it is in with `..`",
                });
            }
            part => parts.push(part),
        }
    }
    Ok(parts.join("/"))
}

/// Whether a path is a deletion marker, and what it deletes.
fn whiteout(path: &str) -> Option<Entry> {
    let (directory, name) = match path.rsplit_once('/') {
        Some((directory, name)) => (format!("{directory}/"), name),
        None => (String::new(), path),
    };

    if name == OPAQUE {
        return Some(Entry::Emptied {
            path: directory.trim_end_matches('/').to_owned(),
        });
    }
    let removed = name.strip_prefix(WHITEOUT)?;
    Some(Entry::Removed {
        path: format!("{directory}{removed}"),
    })
}

/// What an entry type is, for a message a person reads.
fn describe(entry_type: tar::EntryType) -> &'static str {
    match entry_type {
        tar::EntryType::Block => "block device",
        tar::EntryType::Char => "character device",
        tar::EntryType::Fifo => "named pipe",
        tar::EntryType::XGlobalHeader => {
            "global PAX header, whose defaults for every entry after it this reader does not \
             apply"
        }
        // Continuous files, GNU's long-name records and sparse entries. None
        // of them belongs in a root filesystem, and naming each would be a
        // list that has to be kept up with the format.
        _ => "kind of file atomos does not carry",
    }
}

/// Apply layers in order and say what the root filesystem contains.
///
/// This is what an image *is*: not the layers, but what is left after each has
/// been applied over the one before it. A later layer replaces a path, removes
/// it, or empties a directory it owns — and its markers reach only what the
/// layers below it put there, never what it puts there itself, which is what
/// the image format says.
///
/// Pure, and in memory. That is right for what it is used for — a base image
/// is read once and packed once — and it is the thing to revisit first if a
/// base image ever gets large enough for it to matter (Q-029).
///
/// The layers are taken rather than borrowed, so that every file's contents
/// move into the tree instead of being copied there.
#[must_use]
pub fn flatten(layers: Vec<Vec<Entry>>) -> BTreeMap<String, Present> {
    let mut out: BTreeMap<String, Present> = BTreeMap::new();

    for layer in layers {
        keep_what_links_name(&mut out, &layer);
        for entry in &layer {
            match entry {
                Entry::Present(_) => {}
                Entry::Removed { path } => {
                    // A directory is removed with everything under it: the
                    // marker names the directory, and a tree left behind
                    // would be a tree nothing can reach.
                    remove_under(&mut out, path);
                }
                Entry::Emptied { path } => {
                    // The directory itself stays; what was inside it does not.
                    let prefix = within(path);
                    out.retain(|candidate, _| !candidate.starts_with(&prefix));
                }
            }
        }
        for entry in layer {
            if let Entry::Present(present) = entry {
                // Something that is not a directory where a directory was:
                // what was inside it is gone with it.
                if present.kind != Kind::Directory {
                    let prefix = within(&present.path);
                    out.retain(|candidate, _| !candidate.starts_with(&prefix));
                }
                out.insert(present.path.clone(), present);
            }
        }
    }
    out
}

/// Before a layer changes a file that hard links below it name, give the
/// first such link the file as it was, and point the others at that one.
///
/// A hard link is another name for the same file, not for whatever is at a
/// name: a layer that replaces or removes `bin/a` leaves `bin/b`, linked to
/// it, as it was — but a link stored as "the file at `bin/a`" would follow the
/// name to the new file, or to nothing.
fn keep_what_links_name(out: &mut BTreeMap<String, Present>, layer: &[Entry]) {
    let touched = |path: &str| {
        layer.iter().any(|entry| match entry {
            Entry::Present(present) => {
                present.path == path
                    || (present.kind != Kind::Directory && path.starts_with(&within(&present.path)))
            }
            Entry::Removed { path: removed } => {
                removed == path || path.starts_with(&within(removed))
            }
            Entry::Emptied { path: emptied } => path.starts_with(&within(emptied)),
        })
    };
    // By the file they name: the first link, in path order, and the others.
    let mut links: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for (path, present) in out.iter() {
        if let Kind::HardLink(target) = &present.kind
            && touched(target)
            && !touched(path)
        {
            links
                .entry(target.clone())
                .and_modify(|(_, rest)| rest.push(path.clone()))
                .or_insert_with(|| (path.clone(), Vec::new()));
        }
    }
    for (target, (first, rest)) in links {
        // A link to nothing stays one, and the tree refuses it later by name.
        let Some(file) = out.get(&target).cloned() else {
            continue;
        };
        out.insert(
            first.clone(),
            Present {
                path: first.clone(),
                ..file
            },
        );
        for name in rest {
            if let Some(link) = out.get_mut(&name) {
                link.kind = Kind::HardLink(first.clone());
            }
        }
    }
}

/// The prefix everything inside a directory starts with; everything, for the
/// image root.
fn within(path: &str) -> String {
    if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    }
}

/// Remove a path and anything below it.
fn remove_under(tree: &mut BTreeMap<String, Present>, path: &str) {
    let prefix = within(path);
    tree.retain(|candidate, _| candidate != path && !candidate.starts_with(&prefix));
}

#[cfg(test)]
mod tests {
    use super::{Error, within_ceiling};

    /// What a few kilobytes of gzip can say: two thousand zeros.
    fn zeros() -> Vec<u8> {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&[0u8; 2000]).expect("in memory");
        encoder.finish().expect("in memory")
    }

    #[test]
    fn a_layer_is_read_up_to_its_ceiling_and_refused_past_it() {
        // Two thousand zeros are an empty tar -- its end marker -- and the
        // padding after it, which counts.
        assert_eq!(
            within_ceiling(&zeros(), 2000)
                .expect("at the ceiling")
                .len(),
            0
        );
        assert!(matches!(
            within_ceiling(&zeros(), 1999),
            Err(Error::TooLarge)
        ));
    }
}
