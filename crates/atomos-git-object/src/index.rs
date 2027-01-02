// SPDX-License-Identifier: Apache-2.0

//! A checkout's index (`gitformat-index(5)`): what Git records of each path
//! of a working tree -- its mode, its object and its stage -- as the file
//! `index` of the checkout's Git directory holds it, and the one line of a
//! `.git` file that names that directory ([`gitdir`]). Reading only.
//!
//! - **Versions 2, 3 and 4**: version 3 adds a second word of flags to an
//!   entry that needs one (skip-worktree, intent-to-add), version 4 writes
//!   each path as the part of the path before it that it keeps and the
//!   bytes that follow. Each entry is held to the format: a mode an index
//!   records, a path Git records -- never empty, absolute, or with an
//!   empty, `.` or `..` part --, its length as its flags say it, and after
//!   the entry before it in Git's order, by path and then by stage.
//! - **The trailer** is the SHA-1 of every byte before it, held to them; or
//!   twenty zero bytes, where Git was told to write none
//!   (`index.skipHash`). An index of a repository that names its objects
//!   by SHA-256 is refused by it, as [`crate::pack`] refuses such a pack;
//!   under `index.skipHash` nothing says which names it holds, and it is
//!   read as one of SHA-1 names, which its first entry, twelve bytes longer
//!   than such an entry, as good as always breaks.
//! - **Its paths** hold [`PATHS`] bytes together at most.
//! - **An extension** whose signature begins with a capital letter --
//!   `TREE`, `REUC`, `UNTR`, `FSMN`, `EOIE`, `IEOT` -- is optional, and is
//!   passed over by its length. Any other is one Git requires its reader to
//!   understand -- `link`, a split index whose entries lie in a second
//!   file, and `sdir`, a sparse index whose directories stand for what they
//!   hold -- and an index that needs one is refused, as an entry of a
//!   sparse directory is: what it records of a path is not in its entries.
//!
//! Nothing here reads a file: the caller hands the bytes, and its own
//! bound on them.
//!
//! ```
//! use atomos_git_object::index::{self, Index};
//!
//! // The `.git` file of a worktree of another checkout's.
//! let directory = index::gitdir(b"gitdir: ../project/.git/worktrees/site\n")?;
//! assert_eq!(directory, b"../project/.git/worktrees/site");
//! // An index of version 2 that records nothing, its trailer twenty zero
//! // bytes, as Git writes it under `index.skipHash`.
//! let empty = [b"DIRC".as_slice(), &2_u32.to_be_bytes(), &0_u32.to_be_bytes(), &[0; 20]];
//! let index = Index::read(&empty.concat())?;
//! assert!(index.entries().is_empty());
//! assert_eq!(index.recorded(b"motd"), None);
//! # Ok::<(), atomos_git_object::Error>(())
//! ```

use atomos_cryptography::digest::GitHashing;

use crate::object::Mode;
use crate::{Error, ObjectName};

/// The four bytes an index begins with.
const SIGNATURE: &[u8; 4] = b"DIRC";

/// The bytes of an index's header: its signature, its version and the
/// number of its entries.
const HEADER: usize = 12;

/// The bytes of the trailer: a SHA-1.
const TRAILER: usize = 20;

/// The bytes of an entry before its path and its second word of flags:
/// ten numbers of four bytes -- its times, device, inode, mode, owner,
/// group and size -- its object's name, and its flags.
const FIXED: usize = 40 + 20 + 2;

/// The bits of an entry's flags that hold its path's length: all of them
/// set for a path of 0xFFF bytes or more.
const NAME_LENGTH: u16 = 0x0fff;

/// The flag of an entry with a second word of flags (version 3 and later).
const EXTENDED: u16 = 0x4000;

/// The bits of an entry's flags that hold its stage.
const STAGE: u16 = 0x3000;

/// The flags of the second word Git defines: skip-worktree and
/// intent-to-add.
const EXTENDED_DEFINED: u16 = 0x6000;

/// The most bytes an index's paths hold together, as they are read: 64
/// MiB, a million paths of 64 bytes, more than the largest repositories
/// Git serves record. Version 4 writes a path as what it keeps of the one
/// before it, so that a few bytes may say a path as long as the one before
/// and a few more: without a bound, an index of a few megabytes would say
/// terabytes of paths.
pub const PATHS: usize = 64 << 20;

/// Which version of a path an entry records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// The one version Git records of it (stage 0).
    Recorded,
    /// The common ancestor's, of a path whose merge stopped (stage 1).
    Base,
    /// Ours, of a path whose merge stopped (stage 2).
    Ours,
    /// Theirs, of a path whose merge stopped (stage 3).
    Theirs,
}

impl Stage {
    /// Its number, as `git ls-files --stage` prints it.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Recorded => 0,
            Self::Base => 1,
            Self::Ours => 2,
            Self::Theirs => 3,
        }
    }

    /// The stage an entry's `flags` hold.
    const fn of(flags: u16) -> Self {
        match flags & STAGE {
            0x0000 => Self::Recorded,
            0x1000 => Self::Base,
            0x2000 => Self::Ours,
            _ => Self::Theirs,
        }
    }
}

/// One path of an index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its path below the checkout's top, as Git records it: its parts
    /// divided by `/`.
    pub path: Vec<u8>,
    /// Which version of the path it records.
    pub stage: Stage,
    /// Its mode.
    pub mode: Mode,
    /// Its object's name.
    pub object: ObjectName,
}

/// An index, read ([`Index::read`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Index {
    /// Every entry, in Git's order: by path, then by stage.
    entries: Vec<Entry>,
}

impl Index {
    /// The index whose bytes are `bytes`, the whole file.
    ///
    /// # Errors
    ///
    /// [`Error::NotAnIndex`], [`Error::IndexVersion`], [`Error::IndexCut`],
    /// [`Error::IndexChecksum`], [`Error::IndexEntry`] and
    /// [`Error::IndexExtension`], as the module says; [`Error::IndexEntry`]
    /// too for the entry that takes the paths past [`PATHS`].
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let mut header = Cursor(bytes);
        let (signature, version, count) = header
            .array::<4>()
            .zip(header.number())
            .zip(header.number())
            .map(|((signature, version), count)| (signature, version, count))
            .ok_or(Error::IndexCut {
                inside: "its header",
            })?;
        if signature != *SIGNATURE {
            return Err(Error::NotAnIndex);
        }
        if !(2..=4).contains(&version) {
            return Err(Error::IndexVersion { version });
        }
        let mut rest = Cursor(closed(bytes)?.get(HEADER..).unwrap_or_default());
        // No more entries are made room for than the bytes could hold.
        let room = usize::try_from(count)
            .unwrap_or(usize::MAX)
            .min(rest.0.len() / FIXED);
        let mut entries: Vec<Entry> = Vec::with_capacity(room);
        // The first entry that is none of what Git records, said once the
        // extensions are read: an extension the index needs read says why
        // its entries are not what they seem -- a split index's stand for
        // entries of another file, nameless -- better than they do.
        let mut unrecorded = None;
        let mut previous = Vec::new();
        let mut held = 0_usize;
        for number in 0..count {
            let written = entry(&mut rest, version, &previous).map_err(|why| why.of(number))?;
            held = held.saturating_add(written.path.len());
            if held > PATHS {
                return Err(Error::IndexEntry {
                    number,
                    why: "takes the index's paths past the 64 MiB they may hold together",
                });
            }
            previous.clone_from(&written.path);
            match judged(written, entries.last(), number) {
                Ok(entry) => entries.push(entry),
                Err(refused) => {
                    unrecorded.get_or_insert(refused);
                }
            }
        }
        extensions(rest)?;
        unrecorded.map_or(Ok(Self { entries }), Err)
    }

    /// Every entry, in Git's order: by path, then by stage.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The mode the index records of `path`, where it records one version
    /// of it ([`Stage::Recorded`]); none for a path it does not hold, and
    /// for one whose merge stopped.
    #[must_use]
    pub fn recorded(&self, path: &[u8]) -> Option<Mode> {
        let at = self
            .entries
            .partition_point(|entry| entry.path.as_slice() < path);
        self.entries
            .get(at)
            .filter(|entry| entry.path == path && entry.stage == Stage::Recorded)
            .map(|entry| entry.mode)
    }

    /// Whether the index records a path below the directory `directory` --
    /// a file, a link or a submodule's commit --, one version of it
    /// ([`Stage::Recorded`]); below the checkout's top where `directory` is
    /// empty.
    #[must_use]
    pub fn holds_below(&self, directory: &[u8]) -> bool {
        let prefix = if directory.is_empty() {
            Vec::new()
        } else {
            [directory, b"/"].concat()
        };
        let at = self
            .entries
            .partition_point(|entry| entry.path.as_slice() < prefix.as_slice());
        self.entries
            .iter()
            .skip(at)
            .take_while(|entry| entry.path.starts_with(&prefix))
            .any(|entry| entry.stage == Stage::Recorded)
    }
}

/// The Git directory a `.git` file names, as its bytes `file` write it:
/// `gitdir: ` and the directory's path, relative to the file's own
/// directory unless it begins with `/` (`gitrepository-layout(5)`) -- the
/// file Git writes at the top of a worktree of another checkout's and of a
/// submodule, whose index lies in that directory. The line ends the file:
/// after it only line ends -- newlines and carriage returns, as Git's
/// reader takes them.
///
/// # Errors
///
/// [`Error::Gitfile`] for any other file: another first word, an empty
/// path, a NUL or a second line.
pub fn gitdir(file: &[u8]) -> Result<&[u8], Error> {
    let unnamed = || Error::Gitfile {
        said: crate::said(file),
    };
    let mut path = file.strip_prefix(b"gitdir: ").ok_or_else(unnamed)?;
    while let Some(kept) = path
        .strip_suffix(b"\n")
        .or_else(|| path.strip_suffix(b"\r"))
    {
        path = kept;
    }
    if path.is_empty()
        || path
            .iter()
            .any(|byte| matches!(byte, b'\0' | b'\n' | b'\r'))
    {
        return Err(unnamed());
    }
    Ok(path)
}

/// What the format does not allow of one entry, said of it by its number
/// ([`Refusal::of`]).
enum Refusal {
    /// It ends inside the entry.
    Cut,
    /// Anything else, in the words of [`Error::IndexEntry`].
    Entry(&'static str),
}

impl Refusal {
    /// The error it is of the entry `number`.
    fn of(self, number: u32) -> Error {
        match self {
            Self::Cut => Error::IndexCut { inside: "an entry" },
            Self::Entry(why) => Error::IndexEntry { number, why },
        }
    }
}

/// The bytes of an index before its trailer, the trailer held to them.
fn closed(bytes: &[u8]) -> Result<&[u8], Error> {
    let (body, trailer) = bytes
        .len()
        .checked_sub(TRAILER)
        .filter(|body| *body >= HEADER)
        .and_then(|body| bytes.split_at_checked(body))
        .ok_or(Error::IndexCut {
            inside: "its trailer",
        })?;
    // `index.skipHash`: Git wrote no trailer of its bytes.
    if trailer.iter().all(|byte| *byte == 0) {
        return Ok(body);
    }
    let mut hashing = GitHashing::index();
    hashing.update(body);
    let found = hashing.finish();
    if found != trailer {
        return Err(Error::IndexChecksum {
            written: atomos_hexadecimal::encode(trailer),
            found: atomos_hexadecimal::encode(found),
        });
    }
    Ok(body)
}

/// One entry as it is written, before what it records is judged
/// ([`judged`]).
struct Written {
    /// Its path.
    path: Vec<u8>,
    /// Its mode, as a number.
    bits: u32,
    /// Its flags.
    flags: u16,
    /// Its object's name.
    object: ObjectName,
}

/// The next entry of `rest` in an index of `version`, after the entry
/// whose path is `previous` -- empty for the first: as it is written, held
/// to the format's frame.
fn entry(rest: &mut Cursor<'_>, version: u32, previous: &[u8]) -> Result<Written, Refusal> {
    let before = rest.0.len();
    // Its times, device and inode: what Git compares a file on disk with,
    // and nothing of what it records.
    rest.bytes(24).ok_or(Refusal::Cut)?;
    let bits = rest.number().ok_or(Refusal::Cut)?;
    // Its owner, group and size, as the times.
    rest.bytes(12).ok_or(Refusal::Cut)?;
    let object = ObjectName::new(rest.array::<20>().ok_or(Refusal::Cut)?);
    let flags = u16::from_be_bytes(rest.array::<2>().ok_or(Refusal::Cut)?);
    if flags & EXTENDED != 0 {
        if version < 3 {
            return Err(Refusal::Entry(
                "has a second word of flags, which no entry of an index of version 2 has",
            ));
        }
        let more = u16::from_be_bytes(rest.array::<2>().ok_or(Refusal::Cut)?);
        if more & !EXTENDED_DEFINED != 0 {
            return Err(Refusal::Entry("has flags Git does not define"));
        }
    }
    let path = if version == 4 {
        let strip = varint(rest)?;
        let kept = previous.len().checked_sub(strip).ok_or(Refusal::Entry(
            "takes more of the path before it away than that path holds",
        ))?;
        let suffix = rest.until_nul().ok_or(Refusal::Cut)?;
        [previous.get(..kept).unwrap_or_default(), suffix].concat()
    } else {
        let path = rest.until_nul().ok_or(Refusal::Cut)?.to_vec();
        // The entry is padded with NULs to a multiple of eight bytes, at
        // least the one that ends its path.
        let read = before - rest.0.len();
        let padding = read.next_multiple_of(8) - read;
        let pad = rest.bytes(padding).ok_or(Refusal::Cut)?;
        if pad.iter().any(|byte| *byte != 0) {
            return Err(Refusal::Entry("pads its path with other bytes than NUL"));
        }
        path
    };
    let length = usize::from(flags & NAME_LENGTH);
    if path.len().min(usize::from(NAME_LENGTH)) != length {
        return Err(Refusal::Entry(
            "holds a path of another length than its flags say",
        ));
    }
    Ok(Written {
        path,
        bits,
        flags,
        object,
    })
}

/// What the entry `written`, the entry `number`, records, where it is
/// something Git records: a mode an index records of a path, not a sparse
/// index's directory, a path Git records, after the entry before it,
/// `previous`, in Git's order -- and no second entry of a path Git records
/// one version of (Git's `check_ce_order`).
///
/// # Errors
///
/// [`Error::IndexEntry`], saying which of these it is not.
fn judged(written: Written, previous: Option<&Entry>, number: u32) -> Result<Entry, Error> {
    let refused = |why| Error::IndexEntry { number, why };
    let mode = Mode::of_bits(written.bits)
        .ok_or_else(|| refused("has a mode no entry of an index has"))?;
    if mode == Mode::Tree {
        return Err(refused(
            "is a directory of a sparse index, which stands for what it holds and records none \
             of it",
        ));
    }
    let path = written.path;
    if path.is_empty()
        || path
            .split(|byte| *byte == b'/')
            .any(|part| matches!(part, b"" | b"." | b".."))
    {
        return Err(refused(
            "has a path Git never records: empty, absolute, or with an empty, `.` or `..` part",
        ));
    }
    let stage = Stage::of(written.flags);
    if let Some(previous) = previous {
        if (&previous.path, previous.stage) >= (&path, stage) {
            return Err(refused(
                "is not after the entry before it in Git's order, by path and then by stage",
            ));
        }
        if previous.path == path && previous.stage == Stage::Recorded {
            return Err(refused(
                "is a stage of a merge of a path the entry before it records as merged",
            ));
        }
    }
    Ok(Entry {
        path,
        stage,
        mode,
        object: written.object,
    })
}

/// A number of version 4's prefix compression: seven bits a byte, the
/// highest set on each byte but the last, each continuation adding one
/// before it is shifted (Git's `decode_varint`, as a pack's offsets).
fn varint(rest: &mut Cursor<'_>) -> Result<usize, Refusal> {
    let past = || Refusal::Entry("takes away a length past what a number holds");
    let [mut byte] = rest.array::<1>().ok_or(Refusal::Cut)?;
    let mut value = usize::from(byte & 0x7f);
    while byte & 0x80 != 0 {
        [byte] = rest.array::<1>().ok_or(Refusal::Cut)?;
        let continued = value
            .checked_add(1)
            .filter(|value| value.leading_zeros() >= 7)
            .ok_or_else(past)?;
        value = (continued << 7) | usize::from(byte & 0x7f);
    }
    Ok(value)
}

/// The extensions after the entries, to the trailer: each optional one
/// passed over, and the index refused at the first one it requires.
fn extensions(mut rest: Cursor<'_>) -> Result<(), Error> {
    while !rest.0.is_empty() {
        let (signature, size) = rest
            .array::<4>()
            .zip(rest.number())
            .ok_or(Error::IndexCut {
                inside: "an extension's header",
            })?;
        rest.bytes(usize::try_from(size).unwrap_or(usize::MAX))
            .ok_or(Error::IndexCut {
                inside: "an extension",
            })?;
        if !signature[0].is_ascii_uppercase() {
            return Err(Error::IndexExtension {
                signature: String::from_utf8_lossy(&signature)
                    .escape_debug()
                    .to_string(),
                stands: match &signature {
                    b"link" => ": a split index, whose entries lie in a second file",
                    b"sdir" => ": a sparse index, whose directories stand for what they hold",
                    _ => "",
                },
            });
        }
    }
    Ok(())
}

/// What of an index is still to be read.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    /// The next `N` bytes, where there are as many.
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*taken)
    }

    /// The next `count` bytes, where there are as many.
    fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    /// The next four bytes, a number written big-endian.
    fn number(&mut self) -> Option<u32> {
        self.array::<4>().map(u32::from_be_bytes)
    }

    /// The bytes before the next NUL, which is taken too; none where there
    /// is no NUL.
    fn until_nul(&mut self) -> Option<&'a [u8]> {
        let nul = self.0.iter().position(|byte| *byte == 0)?;
        let taken = self.bytes(nul)?;
        self.bytes(1)?;
        Some(taken)
    }
}
