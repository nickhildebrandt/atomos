// SPDX-License-Identifier: Apache-2.0

//! What a release's archive holds, as a branch's commit is pinned by it
//! ([`atomos_recipe::source::Pin::Content`]) and a release's file is held
//! to its tag's tree ([`crate::tagged`]): an archive its host makes on
//! demand has no stable bytes -- another compressor, another tar, another
//! day's timestamps -- so its content is what is held, read once from the
//! fetched file before anything of the release is read further
//! ([`crate::release::verify`]).
//!
//! The content is the archive's regular files, each executable or not, and
//! its symbolic links, below its one top directory (`glibc-21db70b/`), as
//! a forge's `git archive` writes them ([`Files`], read by [`files`]). Two
//! names are made of it ([`Files::content`]):
//!
//! - **atomos's SHA-256** in canonical form: a [`Framed`] digest of the
//!   domain [`DOMAIN`], then for each member, ordered by its path's bytes,
//!   three fields -- its kind (`file`, `executable` or `link`), its path
//!   below the top directory, and the SHA-256 of its bytes or of the link's
//!   target. What atomos trusts the content by.
//! - **git's tree**, as `git write-tree` names the same files: each a blob
//!   (`100644`, `100755`, or `120000` for a link, whose blob is its target),
//!   each directory a tree of its entries in git's order, by
//!   [`git_object_name`]. It ties the content to the commit the project's
//!   repository names; a name, never a protection. The same name is the
//!   tree's Software Heritage identifier, `swh:1:dir:<tree>` (SWHID 1.2:
//!   a directory's identifier is computed as git's tree).
//!
//! The archive comes compressed as forges and projects publish them: gzip,
//! xz or -- with the feature `bzip2`, which links libbz2 -- bzip2, each
//! through the one bounded decoder. Directories are implied by what lies in
//! them, as git keeps no empty one.
//!
//! What an extractor would lay of the archive beyond what is read here is
//! refused (REQ-SIGN-201): the archive may hold what `git archive` writes
//! (git's `archive-tar.c`) and no more. A global pax header carries the
//! commit's name as a `comment`, a record POSIX's `pax` tells every reader
//! to ignore; any other record of a global header is a default GNU tar
//! applies to every member after it, where this reader, as Go's
//! `archive/tar`, hands it over unapplied -- a global `path` lays every
//! member at that one path, a global `size` cuts each to that many bytes,
//! and GNU tar ends without an error either way. A member's own pax header
//! carries what git writes there -- `path`, `linkpath`, `size` -- and no
//! extended attribute (`SCHILY.xattr.*`), ACL, sparse map or time. A
//! member's mode is its permission bits, never set-user-ID, set-group-ID or
//! sticky, which GNU tar extracting as root keeps, and a file's execute bits
//! for the group or others only beside its owner's, as git writes `0666` or
//! `0777` after a umask -- a file only others may run is a plain file to
//! git and executable to an extractor. A directory or a link carries no
//! data, as POSIX stores none for them: the tar reader reads none after
//! one, or refuses a size the readers part ways over (REQ-SIGN-220).
//! Anything else -- a hard link, a device, a sparse member, a member
//! outside the top directory or named twice, a path with `.` or `..` -- is
//! no archive of a tree, and refused. What the content leaves out --
//! owners, times, the other permission bits -- an extractor lays too, as
//! nothing the commit holds; the unpacking lays its own (M24.4). A name or
//! a link's target past ustar's fields is read alike from a pax record or
//! a GNU long name or link. That the headers before a member are read as
//! GNU tar reads them, or refused, is the tar reader's (REQ-SIGN-202,
//! [`atomos_archive_read::tar`]). What GNU tar lays of each form is
//! `tests/release.rs`'s oracle.

use std::collections::BTreeMap;
use std::io::Read as _;

use atomos_archive::tar;
#[cfg(feature = "bzip2")]
use atomos_archive_decoder::Bzip2;
use atomos_archive_decoder::{Bounds, Decoder, Gzip, PRESET_MEMORY, Xz};
use atomos_archive_read::tar::{Member, Reader};
use atomos_cryptography::digest::{Framed, git_object_name};

/// The domain of the canonical SHA-256.
pub const DOMAIN: &str = "atomos release content";

/// The one record of a global pax header `git archive` writes: the commit's
/// name, which POSIX's `pax` says every reader ignores.
const GLOBAL_RECORD: &str = "comment";

/// The records of a member's own pax header `git archive` writes: a name or
/// a link's target past ustar's fields, a size past its digits.
const MEMBER_RECORDS: [&str; 3] = ["path", "linkpath", "size"];

/// The bits of a mode `git archive` never writes: set-user-ID,
/// set-group-ID and sticky. It writes a file's, a directory's and a link's
/// permission bits alone, after its umask.
const UNWRITTEN_MODE: u32 = 0o7000;

/// The execute bits of the group and others, which `git archive` writes on
/// a file only beside its owner's: a file its owner may not run it writes
/// as `0666` after its umask, an executable as `0777` after it.
const OTHERS_EXECUTE: u32 = 0o011;

/// The owner's execute bit, by which git takes a file to be executable.
const OWNER_EXECUTE: u32 = 0o100;

/// The largest member read into memory: a release's largest file is a few
/// mebibytes; a gibibyte is past any.
const LARGEST_MEMBER: u64 = 1 << 30;

/// The most a release's files are together: glibc's are 286 MB, GCC's a
/// little over a gigabyte; four gibibytes is past any, and bounds what an
/// archive that unpacks without end costs.
const LARGEST_RELEASE: u64 = 1 << 32;

/// The most the tar around them may decompress to, which the one bounded
/// decoder holds it to: the files and a 512-byte header and padding for
/// each; twice the files' bound is past any release's tar.
const LARGEST_TAR: u64 = 2 * LARGEST_RELEASE;

/// A release's content, named both ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Content {
    /// git's tree of it.
    pub tree: [u8; 20],
    /// atomos's SHA-256 of it in canonical form.
    pub sha256: [u8; 32],
}

/// Why an archive's content is not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is in none of the compressions read: gzip and xz, and bzip2
    /// with the feature `bzip2` -- said alike however the engine is built.
    #[error(
        "it is compressed in no form read here, of those a release's archive takes: gzip, xz and \
         bzip2"
    )]
    Compression,
    /// The tar inside does not read.
    #[error("its tar does not read")]
    Tar(#[source] atomos_archive_read::tar::Error),
    /// A member's data does not read.
    #[error("{0}: its data does not read")]
    Data(String, #[source] std::io::Error),
    /// A member that is no file, link or directory.
    #[error("{0}: a member that is no file, link or directory, which no git tree holds")]
    Kind(String),
    /// A global pax header's record other than git's comment.
    #[error(
        "{0}: a global header's record {1}, which git archive never writes and an extractor \
         applies to every member after it"
    )]
    Global(String, String),
    /// A member's pax record that git archive never writes.
    #[error("{0}: a pax record {1}, which git archive never writes and an extractor may lay")]
    Record(String, String),
    /// A member's mode with a bit git archive never writes.
    #[error(
        "{0}: the mode {1:04o}, set-user-ID, set-group-ID, sticky or executable by others but \
         not its owner, which git archive never writes and an extractor running as root lays"
    )]
    Mode(String, u32),
    /// A member stored sparse.
    #[error("{0}: stored sparse, as git archive never writes a member")]
    Sparse(String),
    /// A member's path that is not one below the archive's top directory.
    #[error("{0}: not a path below the archive's one top directory")]
    Outside(String),
    /// A path named twice, or as a file and as a directory.
    #[error("{0}: named twice, or as a file and as a directory")]
    Twice(String),
    /// A member past what a release's file is.
    #[error("{0}: past the {LARGEST_MEMBER} bytes a release's file is")]
    Large(String),
    /// Files past what a release's files are together.
    #[error("{0}: the files up to it are past the {LARGEST_RELEASE} bytes a release's are")]
    Whole(String),
}

/// What one file is, for both names: as git's tree has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file its owner may not run.
    File,
    /// A regular file its owner may run.
    Executable,
    /// A symbolic link, whose bytes are its target.
    Link,
}

impl Kind {
    /// Its word in the canonical form.
    fn word(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Executable => "executable",
            Self::Link => "link",
        }
    }

    /// Its mode in a git tree.
    fn mode(self) -> &'static [u8] {
        match self {
            Self::File => b"100644",
            Self::Executable => b"100755",
            Self::Link => b"120000",
        }
    }
}

/// One file of a release: its kind, its bytes' SHA-256 and its blob's
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct File {
    /// What it is.
    pub kind: Kind,
    /// The SHA-256 of its bytes, or of a link's target: what two files are
    /// compared by.
    pub sha256: [u8; 32],
    /// Its blob's name in git, which its tree is named by.
    pub blob: [u8; 20],
}

/// The files an archive holds below its one top directory, by their paths.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Files(BTreeMap<Vec<u8>, File>);

/// The content of `file`, a compressed tar of a release.
///
/// # Errors
///
/// [`Error`], as [`files`] says it.
pub fn content(file: &[u8]) -> Result<Content, Error> {
    files(file).map(|files| files.content())
}

/// The files of `file`, a gzip-, xz- or bzip2-compressed tar of a release.
///
/// # Errors
///
/// [`Error`]: a file that does not decompress or read as a tar, or holds
/// what no tree holds.
pub fn files(file: &[u8]) -> Result<Files, Error> {
    let bounds = Bounds {
        expanded_bytes: LARGEST_TAR,
        memory_bytes: PRESET_MEMORY,
    };
    let decompressed: Box<dyn std::io::Read + '_> = if file.starts_with(b"\x1f\x8b") {
        Box::new(Decoder::new(Gzip, file, bounds))
    } else if file.starts_with(b"\xfd7zXZ\x00") {
        Box::new(Decoder::new(Xz, file, bounds))
    } else {
        bzip2(file, bounds).ok_or(Error::Compression)?
    };
    let mut reader = Reader::new(decompressed);
    let mut top: Option<Vec<u8>> = None;
    let mut members: BTreeMap<Vec<u8>, File> = BTreeMap::new();
    let mut whole: u64 = 0;
    while let Some(header) = reader.next_member().map_err(Error::Tar)? {
        let shown = String::from_utf8_lossy(&header.name).into_owned();
        whole = whole.saturating_add(header.size);
        if whole > LARGEST_RELEASE {
            return Err(Error::Whole(shown));
        }
        if let Some(error) = unwritten(&header, &shown) {
            return Err(error);
        }
        let kind = match header.kind {
            // git archive's commit name, which every reader ignores.
            tar::Kind::GlobalHeader => continue,
            tar::Kind::Directory => None,
            // Executable as git takes a file to be: by its owner's bit.
            tar::Kind::Regular | tar::Kind::Contiguous if header.mode & OWNER_EXECUTE != 0 => {
                Some(Kind::Executable)
            }
            tar::Kind::Regular | tar::Kind::Contiguous => Some(Kind::File),
            tar::Kind::Symlink => Some(Kind::Link),
            _ => return Err(Error::Kind(shown)),
        };
        let path = below(&header.name, &mut top)
            // The top directory alone is no file of it.
            .filter(|path| kind.is_none() || !path.is_empty())
            .ok_or_else(|| Error::Outside(shown.clone()))?;
        let Some(kind) = kind else {
            continue;
        };
        let bytes = if kind == Kind::Link {
            header.link.clone()
        } else {
            if header.size > LARGEST_MEMBER {
                return Err(Error::Large(shown));
            }
            let mut bytes = Vec::new();
            reader
                .data()
                .read_to_end(&mut bytes)
                .map_err(|error| Error::Data(shown.clone(), error))?;
            bytes
        };
        let mut object = format!("blob {}\0", bytes.len()).into_bytes();
        object.extend_from_slice(&bytes);
        let taken = File {
            kind,
            sha256: atomos_cryptography::digest::content(&bytes),
            blob: git_object_name(&object),
        };
        if members.insert(path, taken).is_some() {
            return Err(Error::Twice(shown));
        }
    }
    // A path both a file and a directory -- `a` and `a/b` -- is no tree.
    for path in members.keys() {
        let mut directory = path.clone();
        directory.push(b'/');
        if members
            .range(directory.clone()..)
            .next()
            .is_some_and(|(below, _)| below.starts_with(&directory))
        {
            return Err(Error::Twice(String::from_utf8_lossy(path).into_owned()));
        }
    }
    Ok(Files(members))
}

/// `file` decompressed as bzip2, where it is -- its magic `BZh` and a block
/// size from 1 to 9, as the archive's reader identifies one -- and the
/// feature `bzip2` reads it.
#[cfg(feature = "bzip2")]
fn bzip2(file: &[u8], bounds: Bounds) -> Option<Box<dyn std::io::Read + '_>> {
    matches!(file, [b'B', b'Z', b'h', b'1'..=b'9', ..])
        .then(|| Box::new(Decoder::new(Bzip2, file, bounds)) as Box<dyn std::io::Read + '_>)
}

/// None: without the feature `bzip2`, no file is read as bzip2.
#[cfg(not(feature = "bzip2"))]
fn bzip2(_file: &[u8], _bounds: Bounds) -> Option<Box<dyn std::io::Read + '_>> {
    None
}

impl Files {
    /// Its two names: git's tree and atomos's canonical SHA-256.
    #[must_use]
    pub fn content(&self) -> Content {
        let mut canonical = Framed::new(DOMAIN);
        for (path, file) in &self.0 {
            canonical
                .field(file.kind.word().as_bytes())
                .field(path)
                .field(&file.sha256);
        }
        Content {
            tree: tree(&self.0),
            sha256: canonical.finish(),
        }
    }

    /// The file at `path`, below the top directory, if there is one.
    #[must_use]
    pub fn get(&self, path: &[u8]) -> Option<&File> {
        self.0.get(path)
    }

    /// Each file with its path, in the order of the paths' bytes.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &File)> {
        self.0.iter().map(|(path, file)| (path.as_slice(), file))
    }

    /// The files below `directory`, a path of them, by their paths below
    /// it: the part of a tree a release is made of.
    #[must_use]
    pub fn below(&self, directory: &str) -> Self {
        let mut prefix = directory.as_bytes().to_vec();
        prefix.push(b'/');
        Self(
            self.0
                .range(prefix.clone()..)
                .take_while(|(path, _)| path.starts_with(&prefix))
                .map(|(path, file)| (path[prefix.len()..].to_vec(), *file))
                .collect(),
        )
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// What of `header`, a member named `shown`, `git archive` never writes, as
/// the refusal that names it: a global header's record but its comment --
/// any other changes the members after it for whoever applies it -- a
/// member's pax record but a name, a link or a size, a set-id or sticky
/// bit, a file's execute bit for the group or others without its owner's,
/// a member stored sparse. None for what it writes.
fn unwritten(header: &Member, shown: &str) -> Option<Error> {
    if header.kind == tar::Kind::GlobalHeader {
        return header
            .records
            .iter()
            .find(|(keyword, _)| keyword != GLOBAL_RECORD)
            .map(|(keyword, _)| Error::Global(shown.to_owned(), keyword.clone()));
    }
    if let Some((keyword, _)) = header
        .records
        .iter()
        .find(|(keyword, _)| !MEMBER_RECORDS.contains(&keyword.as_str()))
    {
        return Some(Error::Record(shown.to_owned(), keyword.clone()));
    }
    // A file the group or others may run but its owner not, which content
    // names a plain file and an extractor lays executable.
    let file = matches!(header.kind, tar::Kind::Regular | tar::Kind::Contiguous);
    let others_only = header.mode & OWNER_EXECUTE == 0 && header.mode & OTHERS_EXECUTE != 0;
    if header.mode & UNWRITTEN_MODE != 0 || (file && others_only) {
        return Some(Error::Mode(shown.to_owned(), header.mode));
    }
    header.sparse.then(|| Error::Sparse(shown.to_owned()))
}

/// `name`'s path below the archive's one top directory, which the first
/// member names and every other shares; none for a name outside it, or
/// one with an empty, `.` or `..` part. The top directory itself is the
/// empty path.
fn below(name: &[u8], top: &mut Option<Vec<u8>>) -> Option<Vec<u8>> {
    let name = name.strip_suffix(b"/").unwrap_or(name);
    let mut parts = name.split(|byte| *byte == b'/');
    let first = parts.next()?;
    let rest: Vec<&[u8]> = parts.collect();
    let clean = |part: &[u8]| !part.is_empty() && part != b"." && part != b"..";
    if !clean(first) || !rest.iter().all(|part| clean(part)) {
        return None;
    }
    match top {
        Some(top) if top.as_slice() != first => return None,
        Some(_) => {}
        None => *top = Some(first.to_vec()),
    }
    Some(rest.join(&b'/'))
}

/// One directory of the tree: its files and its directories, by name.
#[derive(Default)]
struct Directory<'a> {
    blobs: BTreeMap<&'a [u8], (&'static [u8], [u8; 20])>,
    trees: BTreeMap<&'a [u8], Directory<'a>>,
}

/// git's tree of `members`, by their paths.
fn tree(members: &BTreeMap<Vec<u8>, File>) -> [u8; 20] {
    let mut root = Directory::default();
    for (path, file) in members {
        let (directories, name) = match path.iter().rposition(|byte| *byte == b'/') {
            Some(at) => (&path[..at], &path[at + 1..]),
            None => (&path[..0], path.as_slice()),
        };
        let mut directory = &mut root;
        for part in directories
            .split(|byte| *byte == b'/')
            .filter(|part| !part.is_empty())
        {
            directory = directory.trees.entry(part).or_default();
        }
        directory.blobs.insert(name, (file.kind.mode(), file.blob));
    }
    named(&root)
}

/// An entry of a tree object: the name it is ordered by, its mode, its
/// name, and its object's name.
type Entry<'a> = (Vec<u8>, &'a [u8], &'a [u8], [u8; 20]);

/// The name of the tree object of `directory`: its entries in git's order
/// -- by name, a directory's as if a `/` followed it -- each its mode, a
/// space, its name, a NUL and its object's twenty bytes.
fn named(directory: &Directory<'_>) -> [u8; 20] {
    let mut entries: Vec<Entry<'_>> = directory
        .blobs
        .iter()
        .map(|(name, (mode, blob))| (name.to_vec(), *mode, *name, *blob))
        .collect();
    for (name, below) in &directory.trees {
        let mut ordered = name.to_vec();
        ordered.push(b'/');
        entries.push((ordered, b"40000", name, named(below)));
    }
    entries.sort_by(|one, other| one.0.cmp(&other.0));
    let mut body = Vec::new();
    for (_, mode, name, object) in entries {
        body.extend_from_slice(mode);
        body.push(b' ');
        body.extend_from_slice(name);
        body.push(0);
        body.extend_from_slice(&object);
    }
    let mut object = format!("tree {}\0", body.len()).into_bytes();
    object.extend_from_slice(&body);
    git_object_name(&object)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use atomos_archive::tar::{Format, Header, Writer};

    use super::{Error, content};

    /// What `git write-tree` named, and the canonical SHA-256 an
    /// implementation of its own computed, for [`release`]'s files laid out
    /// on a disk (2026-12-24): `doc.c` before `doc/`, as git orders a
    /// directory, an executable and a link among them.
    const TREE: &str = "a79c0fccc2154cc2fdf1295bfd6569ec97f4815f";
    const CANONICAL: &str = "8ba1257035456df84e6851b41bf11e82e175a6ba1585b524d469da176afae47f";

    /// A tar of `members`, each a header and its data.
    fn tar(members: &[(Header<'_>, &[u8])]) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), Format::Pax);
        for (header, data) in members {
            let mut data = *data;
            writer.put(header, &mut data).expect("written");
        }
        writer.finish().expect("finished")
    }

    /// `bytes` compressed by gzip.
    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(bytes).expect("written");
        encoder.finish().expect("compressed")
    }

    /// The release's members, as a forge's `git archive` writes them,
    /// below `top`.
    fn release(top: &str) -> Vec<(String, Header<'static>, &'static [u8])> {
        let file = |name: &str, data: &'static [u8], mode: u32| {
            (
                format!("{top}/{name}"),
                Header {
                    mode,
                    ..Header::file(b"", data.len() as u64)
                },
                data,
            )
        };
        vec![
            (format!("{top}/"), Header::directory(b""), b"".as_slice()),
            file("README", b"hello\n", 0o664),
            file("configure", b"#!/bin/sh\n", 0o775),
            (
                format!("{top}/doc/"),
                Header::directory(b""),
                b"".as_slice(),
            ),
            file("doc/a.txt", b"a\n", 0o664),
            file("doc.c", b"x", 0o664),
            (
                format!("{top}/link"),
                Header::symlink(b"", b"README"),
                b"".as_slice(),
            ),
        ]
    }

    /// The tar of `members`, each named by its own name.
    fn written(members: &[(String, Header<'static>, &'static [u8])]) -> Vec<u8> {
        let named: Vec<(Header<'_>, &[u8])> = members
            .iter()
            .map(|(name, header, data)| {
                (
                    Header {
                        name: name.as_bytes(),
                        ..*header
                    },
                    *data,
                )
            })
            .collect();
        tar(&named)
    }

    /// A ustar header block, as POSIX lays it out, for a member `name` of
    /// the type `flag` and `size` bytes -- of a type or a size the writer
    /// does not write.
    fn block(name: &[u8], flag: u8, size: u64) -> [u8; 512] {
        let mut block = [0u8; 512];
        block[..name.len()].copy_from_slice(name);
        block[100..108].copy_from_slice(b"0000666\0");
        block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        block[136..148].copy_from_slice(b"00000000000\0");
        block[156] = flag;
        block[257..265].copy_from_slice(b"ustar\x0000");
        block[148..156].copy_from_slice(b"        ");
        let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        block
    }

    /// A pax header of the type `flag` named `name`, its data `records`
    /// each written as POSIX's `pax` writes one: its length, counting its
    /// own digits, a space, the keyword, `=`, the value and a newline.
    fn pax_header(name: &[u8], flag: u8, records: &[&str]) -> Vec<u8> {
        let mut data = Vec::new();
        for record in records {
            // The length counts its own digits: two for every record here.
            let length = record.len() + 4;
            assert!((10..100).contains(&length), "{record}");
            data.extend_from_slice(format!("{length} {record}\n").as_bytes());
        }
        let mut out = block(name, flag, data.len() as u64).to_vec();
        data.resize(data.len().next_multiple_of(512), 0);
        out.extend_from_slice(&data);
        out
    }

    /// `tar` with a global pax header of `records` first.
    fn with_global(records: &[&str], tar: &[u8]) -> Vec<u8> {
        let mut out = pax_header(b"pax_global_header", b'g', records);
        out.extend_from_slice(tar);
        out
    }

    /// `tar` with a global pax header first, as `git archive` writes the
    /// commit's name.
    fn with_global_header(tar: &[u8]) -> Vec<u8> {
        with_global(&[COMMENT], tar)
    }

    /// A link's target past ustar's hundred bytes.
    const LONG_LINK: [u8; 120] = [b't'; 120];

    /// git archive's record of the commit it was made of.
    const COMMENT: &str = "comment=21db70be62061aceded28ef1aa62606fde934463";

    /// Requirement: a release's content is named as git names its tree and
    /// as atomos's canonical form says, however its archive is made --
    /// another top directory, another member order, a global pax header,
    /// another compression -- and a changed byte, mode or link changes it
    /// (the coordinator's ruling on block gnupart: a branch's commit pinned
    /// by its content). Technique: equivalence partitioning of the forms of
    /// one content, and one breaker per thing it holds. Oracle: `git
    /// write-tree` over the same files, and the canonical form computed
    /// apart ([`TREE`], [`CANONICAL`]).
    #[test]
    fn a_release_s_content_is_its_tree_whatever_its_archive() {
        let members = release("glibc-21db70b");
        let held = content(&gzip(&written(&members))).expect("a release");
        assert_eq!(hex::encode(held.tree), TREE);
        assert_eq!(hex::encode(held.sha256), CANONICAL);
        // Another top directory, the members reversed, a global header and
        // xz: the same content.
        let mut reversed = release("glibc-21db70be62061aceded28ef1aa62606fde934463");
        reversed[1..].reverse();
        let global = with_global_header(&written(&reversed));
        let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 1);
        xz.write_all(&global).expect("written");
        let xz = xz.finish().expect("compressed");
        assert_eq!(content(&xz).expect("the same release"), held);
        // Each thing it holds changes it.
        for (at, changed) in [
            (
                1,
                Header {
                    mode: 0o775,
                    ..Header::file(b"", 6)
                },
            ),
            (
                2,
                Header {
                    mode: 0o664,
                    ..Header::file(b"", 10)
                },
            ),
            (6, Header::symlink(b"", b"configure")),
        ] {
            let mut other = release("glibc-21db70b");
            other[at].1 = changed;
            let found = content(&gzip(&written(&other))).expect("another release");
            assert_ne!(found.tree, held.tree, "{at}");
            assert_ne!(found.sha256, held.sha256, "{at}");
        }
        let mut edited = release("glibc-21db70b");
        edited[1].2 = b"HELLO\n";
        assert_ne!(content(&gzip(&written(&edited))).expect("edited"), held);
        // Executable by its owner's bit, as git takes it: an executable
        // only its owner may run is the same executable.
        let mut owners = release("glibc-21db70b");
        owners[2].1.mode = 0o744;
        assert_eq!(content(&gzip(&written(&owners))).expect("the same"), held);
    }

    /// Requirement: what no archive of a commit holds is refused, never
    /// taken: another compression, a tar that does not read, a member of
    /// another kind, outside the one top directory or named twice, a path
    /// with `..`, a file at the top itself, and a member past what a file
    /// is. Technique: one breaker per refusal. Oracle: the error each names.
    #[test]
    fn what_no_archive_of_a_commit_holds_is_refused() {
        let said = |file: &[u8]| {
            content(file).map_or_else(|error| atomos_error::said(&error), |_| String::new())
        };
        assert!(matches!(content(b"PK\x03\x04"), Err(Error::Compression)));
        // bzip2's magic without a block size from 1 to 9 is no bzip2.
        assert!(matches!(content(b"BZh0\x31\x41"), Err(Error::Compression)));
        assert!(matches!(content(&gzip(&[1; 1024])), Err(Error::Tar(_))));
        let whole = gzip(&written(&release("top")));
        assert!(matches!(
            content(&whole[..whole.len() / 2]),
            Err(Error::Data(..) | Error::Tar(_))
        ));
        let mut members = release("top");
        members.push((
            "top/hard".to_owned(),
            Header::hard_link(b"", b"top/README"),
            b"".as_slice(),
        ));
        assert!(said(&gzip(&written(&members))).starts_with("top/hard: a member that is no file"));
        for (name, says) in [
            ("other/README2", "not a path below"),
            ("top/../README2", "not a path below"),
            ("top/./README2", "not a path below"),
            ("top//README2", "not a path below"),
            ("top", "not a path below"),
            ("top/README", "named twice"),
            ("top/README/below", "as a file and as a directory"),
        ] {
            let mut members = release("top");
            members.push((name.to_owned(), Header::file(b"", 0), b"".as_slice()));
            assert!(said(&gzip(&written(&members))).contains(says), "{name}");
        }
        // The archive's end replaced by a member that says it is past a
        // file's size: refused before a byte of it is read.
        let mut tar = written(&release("top"));
        tar.truncate(tar.len() - 1024);
        tar.extend_from_slice(&block(b"top/large", b'0', (1 << 30) + 1));
        assert!(matches!(content(&gzip(&tar)), Err(Error::Large(name)) if name == "top/large"));
        // And one past what a release's files are together.
        let mut tar = written(&release("top"));
        tar.truncate(tar.len() - 1024);
        tar.extend_from_slice(&block(b"top/whole", b'0', (1 << 32) + 1));
        assert!(matches!(content(&gzip(&tar)), Err(Error::Whole(name)) if name == "top/whole"));
        // A stream that ends inside a member's data, after its header: the
        // first block a directory's, then README's header and data, then
        // configure's header and no data.
        let mut cut = written(&release("top"));
        cut.truncate(512 * 4);
        assert!(
            said(&gzip(&cut)).starts_with("top/configure: its data does not read"),
            "{}",
            said(&gzip(&cut))
        );
    }

    /// Verifies: REQ-SIGN-201. Technique: decision-table. Oracle: specification.
    ///
    /// An archive's headers say only what `git archive` writes, or it is
    /// refused naming what they say besides: a global header's record but
    /// git's comment, a member's pax record but a name, a link or a size
    /// (block contentstrict), one breaker per record over a release git
    /// archive would write; git's own form is taken, and a long name and
    /// link read alike from pax records and from GNU's headers. The
    /// expected values are git's `archive-tar.c`: a global header of
    /// `comment` alone, a member's of `path`, `linkpath` and `size`; what
    /// GNU tar lays of each is `tests/release.rs`'s oracle.
    #[test]
    fn what_git_archive_never_writes_is_refused_by_its_name() {
        let archive = written(&release("top"));
        let read = |tar: &[u8]| content(&gzip(tar));
        let said = |tar: &[u8]| {
            read(tar).map_or_else(|error| atomos_error::said(&error), |_| String::new())
        };
        let held = read(&archive).expect("a release");
        // git's own: its comment, and a member's long name and link in pax
        // records, as the writer puts them past ustar's fields.
        assert_eq!(
            read(&with_global_header(&archive)).expect("git's comment"),
            held
        );
        // A name and a link's target past ustar's fields, in pax records as
        // git writes them and in GNU's long name and long link alike: the
        // same content.
        let long_name = format!("top/{}", "n".repeat(120));
        let mut members = release("top");
        members.push((
            long_name.clone(),
            Header::symlink(b"", &LONG_LINK),
            b"".as_slice(),
        ));
        let in_pax = read(&written(&members)).expect("a long name and link");
        let gnu_long = |flag: u8, said: &[u8]| {
            let mut data = said.to_vec();
            data.push(0);
            let mut out = block(b"././@LongLink", flag, data.len() as u64).to_vec();
            data.resize(data.len().next_multiple_of(512), 0);
            out.extend_from_slice(&data);
            out
        };
        let mut in_gnu = archive.clone();
        in_gnu.truncate(in_gnu.len() - 1024);
        in_gnu.extend_from_slice(&gnu_long(b'L', long_name.as_bytes()));
        in_gnu.extend_from_slice(&gnu_long(b'K', &LONG_LINK));
        in_gnu.extend_from_slice(&block(b"top/short", b'2', 0));
        in_gnu.extend_from_slice(&[0; 1024]);
        assert_eq!(read(&in_gnu).expect("GNU's long name and link"), in_pax);
        // A global header's record but git's comment, each named.
        for keyword in ["path", "size", "uid", "mtime"] {
            let record = format!("{keyword}=100");
            let refused = read(&with_global(&[COMMENT, &record], &archive)).expect_err(keyword);
            assert!(
                matches!(&refused, Error::Global(name, named)
                    if name == "pax_global_header" && named == keyword),
                "{refused:?}"
            );
        }
        assert_eq!(
            said(&with_global(&["path=top/README"], &archive)),
            "pax_global_header: a global header's record path, which git archive never writes \
             and an extractor applies to every member after it"
        );
        // A member's pax record but git's.
        for keyword in [
            "SCHILY.xattr.security.capability",
            "mtime",
            "atime",
            "GNU.sparse.major",
        ] {
            let record = format!("{keyword}=100");
            let mut tar = pax_header(b"PaxHeaders/README2", b'x', &[&record]);
            tar.extend_from_slice(&block(b"top/README2", b'0', 0));
            let mut whole = archive.clone();
            whole.truncate(whole.len() - 1024);
            whole.extend_from_slice(&tar);
            let refused = read(&whole).expect_err(keyword);
            assert!(
                matches!(&refused, Error::Record(name, named)
                    if name == "top/README2" && named == keyword),
                "{refused:?}"
            );
        }
    }

    /// Verifies: REQ-SIGN-201. Technique: decision-table. Oracle: specification.
    ///
    /// What `git archive` never writes of a member's storage is refused
    /// naming it: a mode with a set-user-ID, set-group-ID or sticky bit, a
    /// file the group or others may run but its owner not, a member stored
    /// sparse; git's own permission bits, any umask's, are taken (block
    /// contentstrict). A size on a member that is no file is the tar
    /// reader's: none read after a directory, refused on a link.
    #[test]
    fn a_mode_data_or_storage_git_archive_never_writes_is_refused() {
        let archive = written(&release("top"));
        let read = |tar: &[u8]| content(&gzip(tar));
        let said = |tar: &[u8]| {
            read(tar).map_or_else(|error| atomos_error::said(&error), |_| String::new())
        };
        let held = read(&archive).expect("a release");
        // A mode with a bit git never writes, on a file, an executable and
        // a directory, and a file only the group, others or both may run;
        // git's own permission bits, any umask's, are taken.
        for (at, mode) in [
            (1, 0o4664),
            (2, 0o2775),
            (3, 0o1775),
            (1, 0o611),
            (4, 0o654),
            (5, 0o665),
        ] {
            let mut members = release("top");
            members[at].1.mode = mode;
            let refused = read(&written(&members)).expect_err("a mode git never writes");
            assert!(
                matches!(&refused, Error::Mode(name, found)
                    if *name == members[at].0 && *found == mode),
                "{refused:?}"
            );
        }
        assert_eq!(
            {
                let mut members = release("top");
                members[1].1.mode = 0o4664;
                said(&written(&members))
            },
            "top/README: the mode 4664, set-user-ID, set-group-ID, sticky or executable by others \
             but not its owner, which git archive never writes and an extractor running as root \
             lays"
        );
        // A directory's execute bits stand alone, as git writes `0777`
        // after a umask; so are an executable's, beside its owner's.
        let mut umask = release("top");
        umask[0].1.mode = 0o677;
        umask[1].1.mode = 0o600;
        umask[2].1.mode = 0o711;
        umask[3].1.mode = 0o700;
        assert_eq!(read(&written(&umask)).expect("another umask"), held);
        // A size on a directory, which every reader takes for no data: the
        // block after it is the member it heads, as GNU tar reads it too
        // (`tests/release.rs`'s oracle); on a link, which readers part ways
        // over: the tar reader's refusal (REQ-SIGN-220).
        let at_end = |member: &[u8], data: &[u8]| {
            let mut sized = archive.clone();
            sized.truncate(sized.len() - 1024);
            sized.extend_from_slice(member);
            sized.extend_from_slice(data);
            sized.extend_from_slice(&[0; 1024]);
            sized
        };
        let directory = at_end(&block(b"top/d/", b'5', 512), &block(b"top/evil", b'0', 0));
        let mut members = release("top");
        members.push(("top/d/".to_owned(), Header::directory(b""), b"".as_slice()));
        members.push((
            "top/evil".to_owned(),
            Header {
                mode: 0o666,
                ..Header::file(b"", 0)
            },
            b"".as_slice(),
        ));
        assert_eq!(
            read(&directory).expect("a directory's size is no data"),
            read(&written(&members)).expect("the same members, written")
        );
        let link = at_end(&block(b"top/l", b'2', 1), &[b'x'; 512]);
        assert!(
            matches!(
                read(&link),
                Err(Error::Tar(
                    atomos_archive_read::tar::Error::SizedWithoutData { name, kind, size: 1 }
                )) if name == "top/l" && kind == atomos_archive::tar::Kind::Symlink
            ),
            "{:?}",
            read(&link)
        );
        // A member stored sparse, in GNU's form, which no pax record says.
        let mut sparse = archive.clone();
        sparse.truncate(sparse.len() - 1024);
        sparse.extend_from_slice(&block(b"top/sparse", b'S', 0));
        assert!(
            matches!(read(&sparse), Err(Error::Sparse(name)) if name == "top/sparse"),
            "{:?}",
            read(&sparse)
        );
    }

    /// Verifies: REQ-SIGN-201. Technique: partition. Oracle: reference.
    ///
    /// What `git archive` itself writes -- git 2.47.3's `git archive
    /// --format=tar.gz --prefix=release-1.0/` of a commit of [`release`]'s
    /// files, made on a build VM on 2026-12-25 (block contentstrict), its
    /// global header and git's modes and all -- is taken and named as git
    /// names the commit's tree, [`TREE`], which `git rev-parse
    /// HEAD^{tree}` said of it.
    #[test]
    fn what_git_archive_writes_is_taken_as_its_tree() {
        let made = include_bytes!("../tests/fixtures/release/git-archive-1.0.tar.gz");
        let held = content(made).expect("git archive's own");
        assert_eq!(
            (hex::encode(held.tree), hex::encode(held.sha256)),
            (TREE.to_owned(), CANONICAL.to_owned())
        );
    }

    /// `tar` compressed by bzip2.
    fn bzip2(tar: &[u8]) -> Vec<u8> {
        use atomos_archive_encoder::{Encoder, Encoding};
        let mut encoder = Encoder::new(Encoding::Bzip2(1), Vec::new()).expect("an encoder");
        encoder.write_all(tar).expect("compressed");
        encoder.finish().expect("finished")
    }

    /// Verifies: M24.86. Technique: partition. Oracle: specification.
    /// Built with the feature `bzip2`, the engine reads a release in bzip2
    /// as one in gzip, to the same content.
    #[cfg(feature = "bzip2")]
    #[test]
    fn a_release_in_bzip2_has_the_content_it_has_in_gzip() {
        let tar = written(&release("top"));
        assert_eq!(
            content(&bzip2(&tar)).expect("read"),
            content(&gzip(&tar)).expect("read")
        );
    }

    /// Verifies: M24.86. Technique: partition. Oracle: specification.
    /// Built without the feature `bzip2`, which links libbz2, the engine
    /// refuses a release in bzip2 as one in a compression it does not read,
    /// said as it is said with the feature.
    #[cfg(not(feature = "bzip2"))]
    #[test]
    fn a_release_in_bzip2_is_refused_where_bzip2_is_not_read() {
        let refused = content(&bzip2(&written(&release("top")))).expect_err("refused");
        assert_eq!(
            atomos_error::said(&refused),
            "it is compressed in no form read here, of those a release's archive takes: gzip, xz \
             and bzip2"
        );
    }
}
