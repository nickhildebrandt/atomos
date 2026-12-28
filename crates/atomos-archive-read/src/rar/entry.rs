// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0 by Josh Lambert, under the 2-clause BSD licence
// (its notice is in this crate's ATTRIBUTION.md). Adopted and changed for
// atomos as decision 0339 records.

//! What an archive says of each of its files, directories and links, and
//! where an entry's data lies for its decoder.

use super::Format;
use super::time::Time;

/// One file, directory or link of an archive, as its headers say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name as text, `/` between its parts: RAR 4's `\` turned into
    /// `/`, as libarchive does; a RAR 5 file version's `;N` after it. Never
    /// checked here: it becomes a path only where it is written.
    pub name: String,
    /// Its name's bytes as its header stores them.
    pub raw_name: Vec<u8>,
    /// What it is.
    pub kind: Kind,
    /// How many bytes its data has.
    pub size: u64,
    /// How many bytes it stores, across every volume.
    pub compressed: u64,
    /// When it was last modified, where its header says.
    pub modified: Option<Time>,
    /// When it was made, where its header says.
    pub created: Option<Time>,
    /// When it was last read, where its header says.
    pub accessed: Option<Time>,
    /// Its attributes as stored: MS-DOS's or Windows's bits, or a UNIX
    /// mode, as [`Entry::system`] says.
    pub attributes: u32,
    /// The system it was archived on.
    pub system: System,
    /// How it is compressed.
    pub method: Method,
    /// The dictionary it was compressed with, in bytes; 0 for a directory.
    pub dictionary: u64,
    /// The CRC-32 its data is held to, where its header stores one: always
    /// in RAR 4, by default in RAR 5 -- but for RAR 5's encrypted data whose
    /// checksums the password keys, which hold no checksum of the data.
    pub crc32: Option<u32>,
    /// The BLAKE2sp digest of its data, where a RAR 5 header stores one in
    /// place of a CRC-32 (RAR's `-htb`): carried, never checked here -- the
    /// data of such an entry is held to its size alone (the module's
    /// documentation says why); none where the password keys it, as
    /// [`Entry::crc32`].
    pub blake2sp: Option<UncheckedBlake2sp>,
    /// Whether it continues the compressed stream of the entries before it.
    pub solid: bool,
    /// Whether its data is encrypted, which is refused.
    pub encrypted: bool,
    /// The volume its data begins in, 0 for the first.
    pub first_volume: u32,
    /// The volume its data ends in.
    pub last_volume: u32,
    /// RAR 4's unpack version, 29 for RAR 2.9 to 4.x; in RAR 5, 50 and its
    /// compression version.
    pub unpack_version: u8,
    /// A RAR 5 file version's number, where its header has one.
    pub version: Option<u64>,
}

impl Entry {
    /// Whether it is a regular file, which alone has data to extract.
    #[must_use]
    pub fn is_file(&self) -> bool {
        self.kind == Kind::File
    }
}

/// A BLAKE2sp digest a RAR 5 header stores of an entry's data: carried
/// and unchecked. This crate computes no digest (CONTRIBUTING §4, §5), so
/// nothing here holds the data to it, and nothing elsewhere does: the
/// owner decided BLAKE2sp unsupported, such an archive opened and its
/// content said to be unchecked (D-20261224-1353-2, answering Q-658;
/// decision 0339 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UncheckedBlake2sp(pub [u8; 32]);

/// What an entry is. A link is listed with its target as its header or
/// its data stores it, and never followed or made here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    SymbolicLink {
        /// Its target, as stored.
        target: Vec<u8>,
        /// Whether RAR 5 says it was made to a directory, as Windows's are.
        directory: bool,
    },
    /// A hard link to the entry named `target`.
    HardLink {
        /// The name of the entry it links to.
        target: Vec<u8>,
    },
    /// A Windows junction.
    Junction {
        /// Its target, as stored.
        target: Vec<u8>,
    },
    /// A RAR 5 copy: the data of the entry named `target`.
    Copy {
        /// The name of the entry whose data it has.
        target: Vec<u8>,
    },
}

/// The system an archive was made on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum System {
    /// MS-DOS (RAR 4).
    Dos,
    /// OS/2 (RAR 4).
    Os2,
    /// Windows.
    Windows,
    /// UNIX.
    Unix,
    /// Mac OS (RAR 4).
    MacOs,
    /// BeOS (RAR 4).
    BeOs,
}

/// How an entry is compressed: RAR's six levels, its first stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Stored as it is.
    Stored,
    /// The fastest compression.
    Fastest,
    /// Fast compression.
    Fast,
    /// Normal compression.
    Normal,
    /// Good compression.
    Good,
    /// The best compression.
    Best,
    /// A method number the format does not name.
    Other(u8),
}

impl Method {
    /// The method RAR's number `level` names: 0 to 5 in RAR 5, `0x30` and
    /// on in RAR 4.
    pub(crate) fn of(level: u8) -> Self {
        match level {
            0 => Self::Stored,
            1 => Self::Fastest,
            2 => Self::Fast,
            3 => Self::Normal,
            4 => Self::Good,
            5 => Self::Best,
            other => Self::Other(other),
        }
    }
}

/// One stretch of an entry's stored bytes in one volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Segment {
    /// The volume's index.
    pub(crate) volume: u32,
    /// Where in it the stretch begins.
    pub(crate) offset: u64,
    /// How long it is.
    pub(crate) length: u64,
}

/// What the decoders need of an entry beside what it says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stored {
    /// Its archive's format.
    pub(crate) format: Format,
    /// Its stored bytes, in order, across volumes.
    pub(crate) segments: Vec<Segment>,
    /// RAR 4's method byte, `0x30` to `0x35`, or RAR 5's method, 0 to 5.
    pub(crate) method: u8,
    /// RAR 5's dictionary in bytes; 0 for a directory.
    pub(crate) window: u64,
    /// RAR 5's compression version, 0 or RAR 7's 1.
    pub(crate) version: u8,
}

#[cfg(test)]
mod tests {
    use super::Method;

    #[test]
    fn the_six_levels_are_named_and_any_other_kept() {
        let named = [
            Method::Stored,
            Method::Fastest,
            Method::Fast,
            Method::Normal,
            Method::Good,
            Method::Best,
        ];
        for (level, method) in (0..).zip(named) {
            assert_eq!(Method::of(level), method);
        }
        assert_eq!(Method::of(6), Method::Other(6));
    }
}
