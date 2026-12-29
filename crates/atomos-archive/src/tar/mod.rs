// SPDX-License-Identifier: Apache-2.0

//! tar archives (POSIX.1-2001's `pax` and `ustar` interchange formats)
//! written to a stream, and what a reader and a writer of them share: the
//! kinds of member and the header's [`layout`]. Reading is
//! `atomos-archive-read`'s.
//!
//! A member is written as ustar, the format every reader takes. Where ustar
//! cannot hold what a member is -- a name past its prefix and name, a link
//! past a hundred bytes, an owner, a size or a time past its digits, a name
//! of an owner past thirty-one bytes -- [`Writer`] in [`Format::Pax`] puts
//! a pax header before it, named after the member and nothing else, and in
//! [`Format::Ustar`] refuses it. A name or a link's target longer than
//! [`crate::name::NAME_BYTES`] it refuses in either format: a reader would refuse
//! the archive at it. Nothing a writer writes depends on the clock, the
//! machine or a process: the same members in the same order are the same
//! bytes.

mod header;
pub mod layout;
mod pax;
mod write;

use std::{fmt, io};

pub use write::{Format, Header, Writer};

/// Why a tar archive could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The archive could not be written.
    #[error("the tar archive could not be written")]
    Write(#[source] io::Error),
    /// A member's data could not be read while it was written.
    #[error("the data of the tar archive's member {name} could not be read")]
    Data {
        /// The member.
        name: String,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// A member's data ended before its size.
    #[error("the data of the tar archive's member {name} ended after {got} of its {size} bytes")]
    Short {
        /// The member.
        name: String,
        /// The size its header says.
        size: u64,
        /// What its data held.
        got: u64,
    },
    /// A member ustar cannot hold, written as ustar.
    #[error("the tar archive's member {name} has a {what} ustar cannot hold")]
    Unholdable {
        /// The member.
        name: String,
        /// What of it.
        what: &'static str,
    },
    /// A member's name or link's target longer than a reader takes, in any
    /// format.
    #[error(
        "the tar archive's member {name} has a {what} longer than the {limit} bytes a reader takes"
    )]
    Long {
        /// The member.
        name: String,
        /// What of it: its name, or its link's target.
        what: &'static str,
        /// The bound, [`crate::name::NAME_BYTES`].
        limit: usize,
    },
    /// A kind of member a writer does not write.
    #[error("the tar archive's member {name} is of a kind a writer does not write")]
    Unwritable {
        /// The member.
        name: String,
    },
    /// A regular or contiguous file whose name ends in a slash, which GNU
    /// tar and libarchive read as a directory and Go's `archive/tar` as a
    /// file, and `atomos-archive-read`'s reader refuses.
    #[error("the tar archive's member {name} is a file whose name ends in a slash")]
    Slashed {
        /// The member.
        name: String,
    },
}

/// What kind of file a member is, as its header's type flag says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A regular file: `0`, or the NUL an old archive writes; a sparse one
    /// too, whose holes read as zeros.
    Regular,
    /// Another name for a member earlier in the archive: `1`.
    HardLink,
    /// A symbolic link: `2`.
    Symlink,
    /// A character device: `3`.
    CharacterDevice,
    /// A block device: `4`.
    BlockDevice,
    /// A directory: `5`, or an old archive's NUL with a name ending in `/`.
    Directory,
    /// A named pipe: `6`.
    Fifo,
    /// A contiguous file: `7`, which POSIX lets a reader take as a regular
    /// one.
    Contiguous,
    /// A global pax header, whose records are defaults for every member
    /// after it: `g`. Handed over rather than applied.
    GlobalHeader,
    /// A flag no format a reader knows defines, or one of GNU's it does
    /// not read: a dump directory (`D`), a volume's label (`V`), a part of
    /// a file spanning volumes (`M`).
    Other(u8),
}

impl Kind {
    /// The kind `flag` says, for a member named `name`.
    #[must_use]
    pub fn of(flag: u8, name: &[u8]) -> Self {
        match flag {
            // A directory as an archive older than ustar wrote one: a
            // regular file's old flag, a name ending in a slash.
            0 if name.ends_with(b"/") => Self::Directory,
            b'0' | 0 => Self::Regular,
            b'1' => Self::HardLink,
            b'2' => Self::Symlink,
            b'3' => Self::CharacterDevice,
            b'4' => Self::BlockDevice,
            b'5' => Self::Directory,
            b'6' => Self::Fifo,
            b'7' => Self::Contiguous,
            b'g' => Self::GlobalHeader,
            other => Self::Other(other),
        }
    }

    /// Whether data follows its header, as many bytes as its size says:
    /// none after a link, a device, a FIFO or a directory, whose header is
    /// the whole member (POSIX's ustar: "no data logical records are
    /// stored" for them, a link's size "shall be specified as zero"); a
    /// regular or contiguous file's data, a global header's records and a
    /// kind no format a reader knows defines after every other, as GNU tar,
    /// Go's `archive/tar` and libarchive read them.
    #[must_use]
    pub fn has_data(self) -> bool {
        !matches!(
            self,
            Self::HardLink
                | Self::Symlink
                | Self::CharacterDevice
                | Self::BlockDevice
                | Self::Directory
                | Self::Fifo
        )
    }

    /// Whether it is a link, hard or symbolic: the one kind whose header's
    /// link field, or a pax `linkpath` or a GNU long link before it, says
    /// something of it.
    #[must_use]
    pub fn is_link(self) -> bool {
        matches!(self, Self::HardLink | Self::Symlink)
    }

    /// Whether it is a device, character or block: the one kind whose
    /// header's major and minor numbers say something of it.
    #[must_use]
    pub fn is_device(self) -> bool {
        matches!(self, Self::CharacterDevice | Self::BlockDevice)
    }

    /// The type flag a header writes it with; none for a kind no writer
    /// writes -- a global header, whose records would change every member
    /// after it, and a flag no format this crate knows defines.
    fn flag(self) -> Option<u8> {
        match self {
            Self::Regular => Some(b'0'),
            Self::HardLink => Some(b'1'),
            Self::Symlink => Some(b'2'),
            Self::CharacterDevice => Some(b'3'),
            Self::BlockDevice => Some(b'4'),
            Self::Directory => Some(b'5'),
            Self::Fifo => Some(b'6'),
            Self::Contiguous => Some(b'7'),
            Self::GlobalHeader | Self::Other(_) => None,
        }
    }
}

/// A kind as a sentence names a member of it: `symbolic link`, `FIFO`; a
/// flag no format defines, a member of that type flag, the flag escaped
/// where it is no printable ASCII -- the text a reader's refusal names a
/// member's kind in.
impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = match self {
            Self::Regular => "regular file",
            Self::HardLink => "hard link",
            Self::Symlink => "symbolic link",
            Self::CharacterDevice => "character device",
            Self::BlockDevice => "block device",
            Self::Directory => "directory",
            Self::Fifo => "FIFO",
            Self::Contiguous => "contiguous file",
            Self::GlobalHeader => "global header",
            Self::Other(flag) => {
                return write!(
                    formatter,
                    "member of the type flag `{}`",
                    flag.escape_ascii()
                );
            }
        };
        formatter.write_str(word)
    }
}
