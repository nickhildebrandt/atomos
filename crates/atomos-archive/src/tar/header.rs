// SPDX-License-Identifier: Apache-2.0

//! A tar header block written: its fields where POSIX's ustar puts them
//! ([`super::layout`]), its numbers in octal, and its checksum.

use super::layout::{
    BLOCK, CHECKSUM, FLAG, GID, GROUP, LINK, MAGIC, MAJOR, MINOR, MODE, MTIME, NAME, PREFIX, SIZE,
    UID, USER, USTAR,
};

/// What a header block written holds: every field a writer sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Block<'a> {
    /// The prefix, ustar's, empty where the name fits alone.
    pub prefix: &'a [u8],
    /// The name, at most a hundred bytes.
    pub name: &'a [u8],
    /// The permission bits.
    pub mode: u32,
    /// The owner, within seven octal digits.
    pub uid: u64,
    /// The group, within seven octal digits.
    pub gid: u64,
    /// The size, within eleven octal digits.
    pub size: u64,
    /// The modification time, within eleven octal digits.
    pub mtime: u64,
    /// The type flag.
    pub flag: u8,
    /// A link's target, at most a hundred bytes.
    pub link: &'a [u8],
    /// The owner's name, at most thirty-one bytes.
    pub user: &'a [u8],
    /// The group's name, the same.
    pub group: &'a [u8],
    /// A device's numbers, within seven octal digits each.
    pub device: (u32, u32),
}

impl Block<'_> {
    /// The block, its checksum written as POSIX writes one.
    pub(crate) fn written(&self) -> [u8; BLOCK] {
        let mut block = [0u8; BLOCK];
        put(&mut block[NAME], self.name);
        put(&mut block[MODE], &digits(u64::from(self.mode), 7));
        put(&mut block[UID], &digits(self.uid, 7));
        put(&mut block[GID], &digits(self.gid, 7));
        put(&mut block[SIZE], &digits(self.size, 11));
        put(&mut block[MTIME], &digits(self.mtime, 11));
        block[CHECKSUM].fill(b' ');
        block[FLAG] = self.flag;
        put(&mut block[LINK], self.link);
        put(&mut block[MAGIC], USTAR);
        put(&mut block[USER], self.user);
        put(&mut block[GROUP], self.group);
        put(&mut block[MAJOR], &digits(u64::from(self.device.0), 7));
        put(&mut block[MINOR], &digits(u64::from(self.device.1), 7));
        put(&mut block[PREFIX], self.prefix);
        let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
        put(&mut block[CHECKSUM], format!("{sum:06o}\0 ").as_bytes());
        block
    }
}

/// The most a field of `digits` octal digits holds.
pub(crate) const fn most(digits: u32) -> u64 {
    (1 << (3 * digits)) - 1
}

/// `value` in octal, `count` digits long, zero-padded, ended by a NUL.
fn digits(value: u64, count: usize) -> Vec<u8> {
    format!("{value:0count$o}\0").into_bytes()
}

/// Copies `value` to the front of `field`, which the writer has made sure
/// is long enough.
fn put(field: &mut [u8], value: &[u8]) {
    field[..value.len()].copy_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::{Block, most};

    /// A written block holds each field where ustar puts it, and its
    /// checksum sums it: POSIX.1-2001's ustar Interchange Format -- the
    /// fields' places, octal numbers ended by a NUL, the checksum the
    /// unsigned sum of the block with its own field counted as spaces.
    #[test]
    fn a_written_block_holds_each_field_where_ustar_puts_it_and_sums_itself() {
        let block = Block {
            prefix: b"a/prefix",
            name: b"name",
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            size: 7,
            mtime: 0o1234,
            flag: b'0',
            link: b"",
            user: b"root",
            group: b"wheel",
            device: (0, 0),
        }
        .written();
        // The places as POSIX numbers them, written out rather than taken
        // from the layout the writer writes by.
        assert_eq!(&block[0..5], b"name\0");
        assert_eq!(&block[100..108], b"0000644\0");
        assert_eq!(&block[108..116], b"0001750\0");
        assert_eq!(&block[124..136], b"00000000007\0");
        assert_eq!(&block[136..148], b"00000001234\0");
        assert_eq!(block[156], b'0');
        assert_eq!(&block[257..265], b"ustar\x0000");
        assert_eq!(&block[265..270], b"root\0");
        assert_eq!(&block[297..303], b"wheel\0");
        assert_eq!(&block[345..354], b"a/prefix\0");
        let mut spaced = block;
        spaced[148..156].fill(b' ');
        let sum: u32 = spaced.iter().map(|byte| u32::from(*byte)).sum();
        assert_eq!(&block[148..156], format!("{sum:06o}\0 ").as_bytes());
        assert_eq!((most(7), most(11)), (0o777_7777, 0o777_7777_7777));
    }
}
