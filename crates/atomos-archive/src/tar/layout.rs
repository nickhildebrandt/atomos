// SPDX-License-Identifier: Apache-2.0

//! Where a tar header block holds what: POSIX.1-2001's ustar header (`pax`'s
//! "ustar Interchange Format"), and GNU's format where it puts other fields
//! in ustar's prefix. The one statement of the layout, which this crate's
//! writer and `atomos-archive-read`'s reader both go by.

use std::ops::Range;

/// A block: what a tar is made of, and how long a header is.
pub const BLOCK: usize = 512;

/// [`BLOCK`] as a count of bytes in a stream.
pub const BLOCK_BYTES: u64 = 512;

/// The name, or its last part where ustar's prefix holds the rest.
pub const NAME: Range<usize> = 0..100;
/// The permission bits, and the set-id and sticky bits.
pub const MODE: Range<usize> = 100..108;
/// The owner.
pub const UID: Range<usize> = 108..116;
/// The group.
pub const GID: Range<usize> = 116..124;
/// How many bytes of data follow the header.
pub const SIZE: Range<usize> = 124..136;
/// The modification time, in seconds since the epoch.
pub const MTIME: Range<usize> = 136..148;
/// The checksum: the sum of the block's bytes, its own eight counted as
/// spaces.
pub const CHECKSUM: Range<usize> = 148..156;
/// The type flag.
pub const FLAG: usize = 156;
/// A link's target.
pub const LINK: Range<usize> = 157..257;
/// The magic and the version, [`USTAR`]'s or [`GNU`]'s.
pub const MAGIC: Range<usize> = 257..265;
/// The owner's name.
pub const USER: Range<usize> = 265..297;
/// The group's name.
pub const GROUP: Range<usize> = 297..329;
/// A device's major number.
pub const MAJOR: Range<usize> = 329..337;
/// A device's minor number.
pub const MINOR: Range<usize> = 337..345;
/// ustar's prefix, the part of a long name before its last slash; GNU's
/// format keeps other fields here.
pub const PREFIX: Range<usize> = 345..500;

/// The magic and version POSIX's ustar writes.
pub const USTAR: &[u8; 8] = b"ustar\x0000";

/// The magic and version GNU's format writes.
pub const GNU: &[u8; 8] = b"ustar  \0";

/// GNU's old sparse member (type `S`): the first four entries of its map,
/// each an offset and a length of twelve bytes, in a header block.
pub const SPARSE: Range<usize> = 386..482;
/// GNU's old sparse member: whether a block of more entries follows the
/// header.
pub const EXTENDED: usize = 482;
/// GNU's old sparse member: the file's size, its holes counted.
pub const REAL_SIZE: Range<usize> = 483..495;
/// A block of more entries of GNU's old sparse map: twenty-one of them.
pub const SPARSE_EXTENSION: Range<usize> = 0..504;
/// A block of more entries: whether another follows it.
pub const EXTENDED_EXTENSION: usize = 504;
