// SPDX-License-Identifier: Apache-2.0

//! What is inside a layer, as data.
//!
//! A layer is a tar, gzip-compressed as registries serve it ([`read`]) or as
//! it is, as atomos writes its own ([`read_tar`]; [`crate::image`] writes
//! them), and applying several of them in order is what makes a root
//! filesystem. This module reads one and hands back what it contains; it
//! writes nothing, so what a caller does with the ownership, the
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

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use atomos_archive::name::{Bounds, Form, Name, Refusal};
use atomos_archive::tar::Kind as TarKind;
use atomos_archive_decoder::{Decoder, Encoding, PRESET_MEMORY};
use atomos_archive_methods::Gzip;
use atomos_archive_read::limits::Limits;
use atomos_archive_read::tar;

/// The prefix that marks a deletion.
const WHITEOUT: &str = ".wh.";

/// The name that marks a directory as emptied.
const OPAQUE: &str = ".wh..wh..opq";

/// The most an image may unpack to, all its layers together.
///
/// A bound of memory: every layer is held until they are folded, and an
/// index may name one layer fifty times, so the image is held whole, all its
/// layers together, and reading on would hold whatever a registry sent -- a
/// few kilobytes of gzip can unpack to more than a machine has. Q-401 asks
/// for the smallest form of a maker's image; nothing holds a configuration's
/// workload to that, and no workload's image is measured against the bound
/// yet.
const UNPACKED: u64 = 2 << 30;

/// What an image may still unpack to, and still be fetched as, as its layers
/// are read.
///
/// One for the whole image, handed to each [`read`] in turn, and asked about
/// each layer's size *before* it is fetched: the size is the registry's own
/// claim, and it is also what bounds the download.
#[derive(Debug)]
pub struct Allowance {
    /// What is left, in bytes of tar.
    left: u64,
    /// What is left to fetch, in bytes as the registry sends them. Not implied
    /// by the other: a gzip header's comment and an empty member are bytes
    /// that unpack to nothing, and a layer made of them would take nothing
    /// from it however large it was.
    fetching: u64,
}

impl Allowance {
    /// All of it, for an image none of whose layers has been read.
    #[must_use]
    pub fn whole() -> Self {
        Self {
            left: UNPACKED,
            fetching: stored(UNPACKED),
        }
    }

    /// Whether a layer the registry says is this large, compressed, can still
    /// be read -- and, if it can, the download counted.
    ///
    /// It cannot when it is larger than what is left to unpack, stored, or
    /// than what is left to fetch: every layer together is held to what one
    /// image may be, compressed as well as unpacked, and fetching past that
    /// would be holding whatever a registry decided to send.
    ///
    /// # Errors
    ///
    /// [`Error::Declared`], naming the size.
    pub fn admit(&mut self, declared: u64) -> Result<(), Error> {
        if declared > stored(self.left) || declared > self.fetching {
            return Err(Error::Declared { size: declared });
        }
        self.fetching -= declared;
        Ok(())
    }
}

/// The most `unpacked` bytes of tar can be, compressed: gzip stores what it
/// cannot shrink with five bytes for every block of up to 64 KiB, and a header.
fn stored(unpacked: u64) -> u64 {
    unpacked
        .saturating_add(unpacked / 4096)
        .saturating_add(4096)
}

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

atomos_error::error! {
    /// Why a layer could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// The bytes are not a gzip stream, or the tar inside is malformed.
        #[error("reading a layer")]
        Malformed(#[from] tar::Error),

        /// The image unpacks to more than two gigabytes.
        #[error(
            "reading a layer: the image unpacks to more than {} MiB with it, all its layers \
             together, more than atomos holds in memory for one image",
            UNPACKED >> 20
        )]
        TooLarge,

        /// A layer the registry says is larger than the image may still unpack to.
        #[error(
            "the image names a layer of {} MiB, compressed, which with the layers before it is \
             more than an image may be ({} MiB, all its layers together, fetched or unpacked). It \
             was not fetched: something other than the image meant is being offered",
            size >> 20,
            UNPACKED >> 20
        )]
        Declared {
            /// The size it gave.
            size: u64,
        },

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
        #[error("the layer contains \"{path}\", which is no member's name")]
        Unsafe {
            /// The name as the layer wrote it, its bytes past printable ASCII,
            /// a quote and a backslash escaped once (`escape_ascii`): no two
            /// names said alike.
            path: String,
            /// What is wrong with it.
            #[source]
            refusal: Refusal,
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
        /// and the squashfs writer cannot describe them, so an image that
        /// shipped one would be taken quietly missing it.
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
}

/// How much of a layer is decoded at a time.
const DECODED_AT_ONCE: usize = 256 * 1024;

/// Read one layer, out of what the image may still unpack to.
///
/// # Errors
///
/// [`Error`], naming the path where the layer contains something that cannot
/// be carried; [`Error::TooLarge`] when it takes the image past its
/// allowance.
pub fn read(compressed: &[u8], allowance: &mut Allowance) -> Result<Vec<Entry>, Error> {
    if Encoding::of(compressed) != Some(Encoding::Gzip) {
        return Err(Error::NotGzip {
            start: compressed.iter().take(4).copied().collect(),
        });
    }
    let (entries, unpacked) = within_ceiling(compressed, allowance.left)?;
    allowance.left -= unpacked;
    Ok(entries)
}

/// Read one layer that is a tar as it is, uncompressed
/// (`application/vnd.oci.image.layer.v1.tar`) -- the form atomos writes its
/// own images' layers in ([`crate::image`]) -- out of what the image may
/// still unpack to.
///
/// # Errors
///
/// As [`read`]: [`Error`], naming the path where the layer contains
/// something that cannot be carried, and [`Error::TooLarge`] when it takes
/// the image past its allowance.
pub fn read_tar(tar: &[u8], allowance: &mut Allowance) -> Result<Vec<Entry>, Error> {
    tar_read(tar, allowance, true)
}

/// [`read_tar`] by the headers alone: every entry as it reads it, but each
/// file's contents left unread and empty -- what a layer lays where, not
/// what it lays there -- held to the same bounds, its count, its names'
/// lengths and depths, and out of what the image may still unpack to.
///
/// # Errors
///
/// As [`read_tar`].
pub fn read_tar_headers(tar: &[u8], allowance: &mut Allowance) -> Result<Vec<Entry>, Error> {
    tar_read(tar, allowance, false)
}

/// The entries of `tar`, each file's contents among them where `contents`
/// asks them, counted against `allowance`.
fn tar_read(tar: &[u8], allowance: &mut Allowance, contents: bool) -> Result<Vec<Entry>, Error> {
    let size = tar.len() as u64;
    if size > allowance.left {
        return Err(Error::TooLarge);
    }
    let read = entries(tar, contents)?;
    allowance.left -= size;
    Ok(read)
}

/// [`read`], refusing a layer whose tar passes `ceiling` bytes, and saying
/// how many it was.
///
/// The tar is read straight from the decoder rather than unpacked first: held
/// whole beside the files it holds, a layer would be in memory twice. Every
/// member of the gzip stream, because a stream may be several one after the
/// other, and a reader that stopped after the first would hand back part of a
/// layer as if it were all of it.
fn within_ceiling(compressed: &[u8], ceiling: u64) -> Result<(Vec<Entry>, u64), Error> {
    // Buffered, because the tar reader asks for a block of 512 bytes at a time
    // and a decoder asked that often spends more time being asked than
    // decoding.
    let bounds = atomos_archive_decoder::Bounds {
        expanded_bytes: ceiling,
        memory_bytes: PRESET_MEMORY,
    };
    let mut stream = std::io::BufReader::with_capacity(
        DECODED_AT_ONCE,
        Decoder::new(Gzip::default(), compressed, bounds),
    );
    let read = entries(&mut stream, true).and_then(|out| {
        // What follows the archive's end counts too: the ceiling is on the
        // whole stream.
        std::io::copy(&mut stream, &mut std::io::sink()).map_err(tar::Error::Read)?;
        Ok(out)
    });
    // Past the ceiling, whatever the reader made of where the decoder
    // refused -- an entry it could not finish, most likely -- is not the
    // answer; the size is.
    let decoder = stream.get_ref();
    if let Some(atomos_archive_decoder::Error::Expanded { .. }) = decoder.refused() {
        return Err(Error::TooLarge);
    }
    Ok((read?, decoder.expanded()))
}

/// The entries of a tar, as they come: each file with its contents where
/// `contents` asks them, and else empty, its contents skipped unread.
fn entries(bytes: impl Read, contents: bool) -> Result<Vec<Entry>, Error> {
    let mut out = Vec::new();
    // A pax header or a long name of a megabyte at most: a name is at most
    // `PATH_MAX`, and no header of extended attributes a root filesystem
    // has comes near it.
    let limits = Limits {
        metadata_bytes: 1 << 20,
        ..Limits::default()
    };
    let mut archive = tar::Reader::bounded(bytes, limits);
    while let Some(member) = archive.next_member()? {
        let path = normalised(&member.name, "name")?;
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

        // A link's target as the reader gives it, which takes a PAX `linkpath`
        // or a GNU long link over the header's hundred bytes: a longer target
        // written there is cut short.
        let kind = match member.kind {
            TarKind::Directory => Kind::Directory,
            TarKind::Symlink => Kind::Symlink(text(&member.link, "link's target")?),
            TarKind::HardLink => Kind::HardLink(normalised(&member.link, "link's target")?),
            // A sparse file is refused with the kinds below: its holes would
            // be zeros the ceiling never counted.
            TarKind::Regular if !member.sparse && contents => {
                Kind::File(archive.contents(u64::MAX)?)
            }
            TarKind::Regular if !member.sparse => Kind::File(Vec::new()),
            // A PAX header for one entry never arrives here: the reader applies
            // it to the entry that follows and hands that one over. A global
            // one does arrive, and is refused by name.
            other => {
                return Err(Error::Unsupported {
                    path,
                    kind: said(other),
                });
            }
        };

        // An owner a PAX record gives, as Go's archive/tar writes one for an
        // owner too large for the header's fields, is the reader's answer
        // already; one past what an owner can be is refused, rather than
        // wrapped to another.
        let owner = |id: u64| {
            u32::try_from(id).map_err(|_| Error::Owner {
                path: path.clone(),
                id,
            })
        };
        let (uid, gid) = (owner(member.uid)?, owner(member.gid)?);
        out.push(Entry::Present(Present {
            path,
            kind,
            mode: member.mode & 0o7777,
            uid,
            gid,
            xattrs: attributes(&member.records),
        }));
    }
    Ok(out)
}

/// A name as text, or the refusal that says it is not.
fn text(bytes: &[u8], what: &'static str) -> Result<String, Error> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Error::NotText {
            what,
            shown: bytes.escape_ascii().to_string(),
        })
}

/// The extended attributes a PAX header recorded: `SCHILY.xattr.`, the
/// convention every implementation writes.
fn attributes(records: &[(String, Vec<u8>)]) -> BTreeMap<String, Vec<u8>> {
    records
        .iter()
        .filter_map(|(key, value)| {
            key.strip_prefix("SCHILY.xattr.")
                .map(|name| (name.to_owned(), value.clone()))
        })
        .collect()
}

/// A name as the image stores it, read as an extractor reads one -- a
/// leading slash, `.` and empty components dropped, `..` refused, as it
/// names something outside the image however it is read -- by the one
/// checked name of an archive's member (`atomos_archive::name`); the image's
/// root, which every builder writes as `./`, is the empty name. A name that
/// is not text is refused as [`text`] says, never changed.
fn normalised(bytes: &[u8], what: &'static str) -> Result<String, Error> {
    match Name::read(bytes, Form::Normalised, Bounds::default()) {
        Ok(name) => text(name.as_bytes(), what),
        Err(Refusal::Empty) => Ok(String::new()),
        Err(refusal) => Err(Error::Unsafe {
            path: bytes.escape_ascii().to_string(),
            refusal,
        }),
    }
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

/// What a kind of member is, for a message a person reads.
fn said(kind: TarKind) -> &'static str {
    match kind {
        TarKind::BlockDevice => "block device",
        TarKind::CharacterDevice => "character device",
        TarKind::Fifo => "named pipe",
        TarKind::GlobalHeader => {
            "global PAX header, whose defaults reach every entry after it, which a layer does \
             not take"
        }
        // Contiguous files, sparse files and flags no format defines. None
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
/// Pure, and in memory. That is right for what it is used for — an image
/// is read once and folded once — and it is the thing to revisit first if
/// an image ever gets large enough for it to matter (Q-029).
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
                    remove_below(&mut out, path);
                }
            }
        }
        for entry in layer {
            if let Entry::Present(present) = entry {
                // Something that is not a directory where a directory was:
                // what was inside it is gone with it.
                if present.kind != Kind::Directory {
                    remove_below(&mut out, &present.path);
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
    // What the layer names, and what it takes everything below of -- once,
    // rather than a pass over the layer for every link in the tree.
    let mut named: BTreeSet<&str> = BTreeSet::new();
    let mut below: BTreeSet<&str> = BTreeSet::new();
    for entry in layer {
        match entry {
            Entry::Present(present) => {
                named.insert(&present.path);
                if present.kind != Kind::Directory {
                    below.insert(&present.path);
                }
            }
            Entry::Removed { path } => {
                named.insert(path);
                below.insert(path);
            }
            Entry::Emptied { path } => {
                below.insert(path);
            }
        }
    }
    let touched = |path: &str| {
        named.contains(path) || directories_above(path).any(|above| below.contains(above))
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
        // Every name in `rest` was read off `out` above, and nothing since has
        // taken one away.
        for name in rest {
            out.entry(name)
                .and_modify(|link| link.kind = Kind::HardLink(first.clone()));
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

/// Every directory a path is inside, the image root first.
fn directories_above(path: &str) -> impl Iterator<Item = &str> {
    std::iter::once("").chain(
        path.match_indices('/')
            .map(move |(slash, _)| &path[..slash]),
    )
}

/// Remove a path and anything below it.
fn remove_under(tree: &mut BTreeMap<String, Present>, path: &str) {
    tree.remove(path);
    remove_below(tree, path);
}

/// Remove everything inside a directory, and not the directory.
///
/// By range: everything inside `a` sorts together, from `a/` to just before
/// `a0`, so finding it is a lookup rather than a pass over the tree -- which,
/// done for every file a layer brings, was a pass per file.
fn remove_below(tree: &mut BTreeMap<String, Present>, path: &str) {
    let prefix = within(path);
    let inside: Vec<String> = tree
        .range::<str, _>((
            std::ops::Bound::Included(prefix.as_str()),
            std::ops::Bound::Unbounded,
        ))
        .map(|(candidate, _)| candidate)
        .take_while(|candidate| candidate.starts_with(&prefix))
        .cloned()
        .collect();
    for candidate in inside {
        tree.remove(&candidate);
    }
}

#[cfg(test)]
mod tests {
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;

    use super::{Allowance, Error, read, read_tar, read_tar_headers, within_ceiling};

    /// What a few kilobytes of gzip can say: two thousand zeros.
    fn zeros() -> Vec<u8> {
        use std::io::Write as _;
        let mut encoder = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
        encoder.write_all(&[0u8; 2000]).expect("in memory");
        encoder.finish().expect("in memory")
    }

    #[test]
    fn a_layer_is_read_up_to_its_ceiling_and_refused_past_it() {
        // Two thousand zeros are an empty tar -- its end marker -- and the
        // padding after it, which counts.
        let (entries, unpacked) = within_ceiling(&zeros(), 2000).expect("at the ceiling");
        assert_eq!((entries.len(), unpacked), (0, 2000));
        assert!(matches!(
            within_ceiling(&zeros(), 1999),
            Err(Error::TooLarge)
        ));
    }

    #[test]
    fn the_ceiling_is_on_the_image_and_not_on_each_layer() {
        // One layer named twice is two layers held: each fits, both do not.
        let mut allowance = Allowance {
            left: 3000,
            fetching: 3000,
        };
        read(&zeros(), &mut allowance).expect("the first fits");
        assert_eq!(allowance.left, 1000);
        assert!(matches!(
            read(&zeros(), &mut allowance),
            Err(Error::TooLarge)
        ));
    }

    /// Verifies: REQ-CONTAINER-70. Technique: boundary, a tar as large as
    /// what is left and one byte more. Oracle: specification -- the tar of
    /// an image atomos wrote counts against what one image may unpack to,
    /// as a fetched layer's does.
    #[test]
    fn a_tar_counts_against_what_the_image_may_unpack_to() {
        // Two thousand zeros: an empty tar and the padding after it.
        let tar = [0u8; 2000];
        let mut allowance = Allowance {
            left: 3999,
            fetching: 0,
        };
        assert_eq!(read_tar(&tar, &mut allowance).expect("the first fits"), []);
        assert_eq!(allowance.left, 1999);
        assert!(matches!(
            read_tar(&tar, &mut allowance),
            Err(Error::TooLarge)
        ));
        assert_eq!(allowance.left, 1999, "nothing counted of a tar refused");
    }

    /// Verifies: REQ-CONTAINER-70, REQ-CONTAINER-106. Technique: partition,
    /// a file, a directory and a link, read whole and by the headers alone.
    /// Oracle: the entries read whole -- the same paths, kinds, modes and
    /// owners, each file's contents alone left out -- and the same bound
    /// counted.
    #[test]
    fn a_tar_read_by_its_headers_is_its_entries_without_their_contents() {
        use atomos_archive::tar::{Format, Header, Writer};

        use super::{Entry, Kind};

        let mut writer = Writer::new(Vec::new(), Format::Pax);
        let put = |writer: &mut Writer<Vec<u8>>, header: Header<'_>, contents: &[u8]| {
            writer.put(&header, &mut { contents }).expect("in memory");
        };
        put(&mut writer, Header::directory(b"usr/"), b"");
        put(&mut writer, Header::file(b"usr/a", 5), b"bytes");
        put(&mut writer, Header::symlink(b"usr/b", b"a"), b"");
        let tar = writer.finish().expect("in memory");
        let (mut whole, mut headers) = (Allowance::whole(), Allowance::whole());
        let read = read_tar(&tar, &mut whole).expect("a tar");
        let headed = read_tar_headers(&tar, &mut headers).expect("a tar");
        let mut emptied = read;
        for entry in &mut emptied {
            if let Entry::Present(present) = entry
                && let Kind::File(contents) = &mut present.kind
            {
                assert_eq!(contents, b"bytes");
                contents.clear();
            }
        }
        assert_eq!(headed, emptied);
        assert_eq!(headers.left, whole.left);
        let mut none = Allowance {
            left: 0,
            fetching: 0,
        };
        assert!(matches!(
            read_tar_headers(&tar, &mut none),
            Err(Error::TooLarge)
        ));
    }

    #[test]
    fn a_layer_larger_than_what_is_left_is_not_fetched() {
        // Its size is the registry's claim, and it bounds the download: a
        // terabyte would be a terabyte held.
        Allowance::whole()
            .admit(80 << 20)
            .expect("an image of eighty megabytes");
        // Incompressible data comes out a little larger than it went in, and
        // a layer at the ceiling is still let through to be read.
        Allowance::whole()
            .admit(2 << 30)
            .expect("the ceiling itself");
        let Err(error) = Allowance::whole().admit(1 << 40) else {
            panic!("a terabyte");
        };
        assert!(matches!(error, Error::Declared { size } if size == 1 << 40));
        assert!(
            error.to_string().contains("1048576 MiB"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_layer_is_let_through_up_to_both_bounds_and_counted_against_the_fetching_one() {
        // What 40 KiB of tar can be, stored: itself, five bytes a block --
        // ten here -- and a header.
        let stored = 40_960 + 10 + 4096;
        let mut allowance = Allowance {
            left: 40_960,
            fetching: 1 << 30,
        };
        allowance
            .admit(stored)
            .expect("as much as it can be stored as");
        assert!(matches!(
            allowance.admit(stored + 1),
            Err(Error::Declared { .. })
        ));
        // And what is fetched comes off what may be: what is left of it is
        // let through, and not a byte more.
        let mut allowance = Allowance {
            left: 1 << 30,
            fetching: 1000,
        };
        allowance.admit(100).expect("the first");
        allowance.admit(900).expect("what is left, to the byte");
        assert!(matches!(allowance.admit(1), Err(Error::Declared { .. })));
    }

    #[test]
    fn what_is_fetched_is_bounded_even_where_it_unpacks_to_nothing() {
        // A layer of gzip comments and empty members unpacks to nothing and
        // takes nothing from what is left to unpack; fetched, it still is
        // what it is. So the image's layers together are held to the ceiling
        // fetched as well, and a second such layer is not fetched at all.
        let mut allowance = Allowance::whole();
        allowance.admit(2 << 30).expect("one is let through");
        let Err(error) = allowance.admit(1 << 20) else {
            panic!("a second one, after two gigabytes fetched");
        };
        assert!(matches!(error, Error::Declared { size } if size == 1 << 20));
    }
}
