// SPDX-License-Identifier: Apache-2.0

//! A tar header block, read and written: its fields where POSIX's ustar
//! and GNU's format put them, its numbers -- octal, or GNU's base-256 --
//! and its checksum.

use super::Error;

/// A block: what a tar is made of, and how long a header is.
pub(crate) const BLOCK: usize = 512;

/// [`BLOCK`] as a count of bytes in a stream.
pub(crate) const BLOCK_BYTES: u64 = 512;

/// The magic and version POSIX's ustar writes.
pub(crate) const USTAR: &[u8; 8] = b"ustar\x0000";

/// The magic and version GNU's format writes.
pub(crate) const GNU: &[u8; 8] = b"ustar  \0";

/// A header block's fields, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fields {
    /// The name, with ustar's prefix in front where it has one.
    pub name: Vec<u8>,
    /// The mode.
    pub mode: u64,
    /// The owner.
    pub uid: u64,
    /// The group.
    pub gid: u64,
    /// The owner's name, where the format has a place for one.
    pub user: Vec<u8>,
    /// The group's name, the same way.
    pub group: Vec<u8>,
    /// How many bytes follow the header.
    pub size: u64,
    /// When it was modified, in seconds since the epoch.
    pub mtime: i64,
    /// The type flag.
    pub flag: u8,
    /// A link's target.
    pub link: Vec<u8>,
    /// A device's major and minor numbers, where the format has them.
    pub device: (u32, u32),
    /// Whether the block is GNU's format, whose prefix's place holds other
    /// fields: a sparse map among them.
    pub gnu: bool,
}

/// `bytes` up to the first NUL.
pub(crate) fn trimmed(bytes: &[u8]) -> Vec<u8> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    bytes[..end].to_vec()
}

/// Whether the block's checksum is right: the sum of its bytes, the
/// checksum's own eight counted as spaces, unsigned as POSIX says or
/// signed as some old writers summed them -- GNU tar accepts either.
fn summed(block: &[u8; BLOCK]) -> Result<bool, Error> {
    let stated = number(&block[148..156], "checksum")?;
    let mut unsigned = 0u64;
    let mut signed = 0i64;
    for (at, byte) in block.iter().enumerate() {
        let byte = if (148..156).contains(&at) {
            b' '
        } else {
            *byte
        };
        unsigned += u64::from(byte);
        signed += i64::from(byte.cast_signed());
    }
    Ok(stated == unsigned || i64::try_from(stated).is_ok_and(|stated| stated == signed))
}

impl Fields {
    /// The fields of `block`, its checksum checked.
    pub(crate) fn read(block: &[u8; BLOCK]) -> Result<Self, Error> {
        if !summed(block)? {
            return Err(Error::Checksum);
        }
        let magic = &block[257..265];
        // POSIX's ustar and GNU's format share the magic's first five bytes
        // and name the owner and the group; an archive older than either
        // does not. Only ustar has a prefix: GNU keeps its access and change
        // times and its sparse map where the prefix would be.
        let named = &magic[..5] == b"ustar";
        let gnu = magic == GNU;
        let name = if named && !gnu && block[345] != 0 {
            let mut name = trimmed(&block[345..500]);
            name.push(b'/');
            name.extend(trimmed(&block[0..100]));
            name
        } else {
            trimmed(&block[0..100])
        };
        let device = if named {
            (
                small(&block[329..337], "device's major number")?,
                small(&block[337..345], "device's minor number")?,
            )
        } else {
            (0, 0)
        };
        Ok(Self {
            name,
            mode: number(&block[100..108], "mode")?,
            uid: number(&block[108..116], "owner")?,
            gid: number(&block[116..124], "group")?,
            user: if named {
                trimmed(&block[265..297])
            } else {
                Vec::new()
            },
            group: if named {
                trimmed(&block[297..329])
            } else {
                Vec::new()
            },
            size: number(&block[124..136], "size")?,
            mtime: time(&block[136..148])?,
            flag: block[156],
            link: trimmed(&block[157..257]),
            device,
            gnu,
        })
    }
}

/// A numeric field that holds a `u32`.
fn small(field: &[u8], what: &'static str) -> Result<u32, Error> {
    u32::try_from(number(field, what)?).map_err(|_| Error::Number(what))
}

/// A numeric field: octal digits, which spaces or NULs may surround -- or,
/// GNU's way for what octal cannot hold, a big-endian binary number after
/// a first byte of 0x80. A negative one, GNU's 0xff, is no size or owner.
pub(crate) fn number(field: &[u8], what: &'static str) -> Result<u64, Error> {
    let refused = || Error::Number(what);
    match field.first() {
        Some(0x80) => field[1..].iter().try_fold(0u64, |value, byte| {
            value
                .checked_mul(256)
                .map(|value| value | u64::from(*byte))
                .ok_or_else(refused)
        }),
        _ => octal(field).ok_or_else(refused),
    }
}

/// An octal field's value, where it is one.
fn octal(field: &[u8]) -> Option<u64> {
    let Some(start) = field.iter().position(|byte| *byte != b' ' && *byte != 0) else {
        return Some(0);
    };
    let rest = &field[start..];
    let end = rest
        .iter()
        .position(|byte| *byte == b' ' || *byte == 0)
        .unwrap_or(rest.len());
    if rest[end..].iter().any(|byte| *byte != b' ' && *byte != 0) {
        return None;
    }
    rest[..end].iter().try_fold(0u64, |value, byte| {
        if !(b'0'..=b'7').contains(byte) {
            return None;
        }
        value
            .checked_mul(8)
            .map(|value| value | u64::from(byte - b'0'))
    })
}

/// A time field: octal, or GNU's base-256 in two's complement, which says
/// a time before the epoch with a first byte of 0xff.
fn time(field: &[u8]) -> Result<i64, Error> {
    let refused = || Error::Number("modification time");
    if field.first() == Some(&0xff) {
        // Eleven bytes after the marker: the value is the field read as a
        // negative number of twelve bytes, of which an i64 holds the last
        // eight once the four before them are all ones.
        let (high, low) = field[1..].split_at(field.len() - 9);
        if high.iter().any(|byte| *byte != 0xff) || low[0] & 0x80 == 0 {
            return Err(refused());
        }
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(low);
        return Ok(i64::from_be_bytes(bytes));
    }
    i64::try_from(number(field, "modification time")?).map_err(|_| refused())
}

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
        put(&mut block[0..100], self.name);
        put(&mut block[100..108], &digits(u64::from(self.mode), 7));
        put(&mut block[108..116], &digits(self.uid, 7));
        put(&mut block[116..124], &digits(self.gid, 7));
        put(&mut block[124..136], &digits(self.size, 11));
        put(&mut block[136..148], &digits(self.mtime, 11));
        block[148..156].fill(b' ');
        block[156] = self.flag;
        put(&mut block[157..257], self.link);
        put(&mut block[257..265], USTAR);
        put(&mut block[265..297], self.user);
        put(&mut block[297..329], self.group);
        put(&mut block[329..337], &digits(u64::from(self.device.0), 7));
        put(&mut block[337..345], &digits(u64::from(self.device.1), 7));
        put(&mut block[345..500], self.prefix);
        let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
        put(&mut block[148..156], format!("{sum:06o}\0 ").as_bytes());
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
    use super::{BLOCK, Block, Fields, GNU, number, time};
    use crate::tar::Error;

    /// A block of the fields every test leaves alone.
    fn plain(name: &[u8], flag: u8) -> Block<'_> {
        Block {
            prefix: b"",
            name,
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            size: 0,
            mtime: 0,
            flag,
            link: b"",
            user: b"",
            group: b"",
            device: (0, 0),
        }
    }

    /// `block` with its checksum written again.
    fn summed(mut block: [u8; BLOCK]) -> [u8; BLOCK] {
        block[148..156].fill(b' ');
        let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        block
    }

    #[test]
    fn a_number_is_octal_or_gnu_s_binary_and_nothing_else() {
        for (field, value) in [
            (&b"0000644\0"[..], 0o644),
            (b" 644 \0\0\0", 0o644),
            (b"644\0\0\0\0\0", 0o644),
            (b"\0\0\0\0\0\0\0\0", 0),
            (b"        ", 0),
            (b"\x80\0\0\0\0\0\x01\x00", 256),
            (b"77777777777\0", 0o777_7777_7777),
        ] {
            assert_eq!(number(field, "test").ok(), Some(value), "{field:?}");
        }
        for field in [
            &b"0000648\0"[..],
            b"64 4\0\0\0\0",
            b"-000644\0",
            b"\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\x80\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
            b"7777777777777777777777",
        ] {
            assert!(
                matches!(number(field, "test"), Err(Error::Number("test"))),
                "{field:?}"
            );
        }
    }

    #[test]
    fn a_time_before_the_epoch_is_gnu_s_negative_base_256() {
        let mut field = [0xffu8; 12];
        field[4..].copy_from_slice(&(-1_000i64).to_be_bytes());
        assert_eq!(time(&field).ok(), Some(-1_000));
        assert_eq!(time(b"00000001750\0").ok(), Some(1_000));
        // Ones that do not reach the low eight bytes, and a positive number
        // behind the negative marker, are no time.
        let mut short = [0u8; 12];
        short[0] = 0xff;
        assert!(time(&short).is_err());
        let mut positive = [0xffu8; 12];
        positive[4..].copy_from_slice(&5i64.to_be_bytes());
        assert!(time(&positive).is_err());
        let mut huge = [0u8; 12];
        huge[0] = 0x80;
        huge[4..].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(matches!(
            time(&huge),
            Err(Error::Number("modification time"))
        ));
    }

    #[test]
    fn a_written_block_reads_back_as_its_fields() {
        let mut block = plain(b"name", b'3');
        block.prefix = b"a/prefix";
        block.user = b"root";
        block.group = b"wheel";
        block.device = (4, 64);
        block.mtime = 0o1234;
        block.size = 7;
        block.link = b"target";
        let read = Fields::read(&block.written()).expect("it reads");
        assert_eq!(read.name, b"a/prefix/name");
        assert_eq!(
            (read.user.as_slice(), read.group.as_slice()),
            (&b"root"[..], &b"wheel"[..])
        );
        assert_eq!(
            (
                read.device,
                read.mtime,
                read.size,
                read.flag,
                read.link.as_slice()
            ),
            ((4, 64), 0o1234, 7, b'3', &b"target"[..])
        );
        assert!(!read.gnu);
    }

    #[test]
    fn gnu_s_prefix_place_and_an_old_archive_s_names_are_no_fields() {
        let mut gnu = plain(b"name", b'0').written();
        gnu[257..265].copy_from_slice(GNU);
        gnu[345..357].copy_from_slice(b"14000000000\0");
        let read = Fields::read(&summed(gnu)).expect("it reads");
        assert_eq!(read.name, b"name");
        assert!(read.gnu);
        let mut old = plain(b"name", b'0').written();
        old[257..265].fill(0);
        old[265..269].copy_from_slice(b"root");
        old[329..336].copy_from_slice(b"9999999");
        let read = Fields::read(&summed(old)).expect("it reads");
        assert_eq!((read.user.as_slice(), read.device), (&b""[..], (0, 0)));
    }

    #[test]
    fn a_checksum_summed_signed_is_taken_and_a_wrong_one_refused() {
        let mut block = plain(b"caf\xe9", b'0').written();
        let signed: i64 = block
            .iter()
            .enumerate()
            .map(|(at, byte)| {
                if (148..156).contains(&at) {
                    i64::from(b' ')
                } else {
                    i64::from(byte.cast_signed())
                }
            })
            .sum();
        block[148..156].copy_from_slice(format!("{signed:06o}\0 ").as_bytes());
        assert!(Fields::read(&block).is_ok());
        block[0] = b'C';
        assert!(matches!(Fields::read(&block), Err(Error::Checksum)));
        let mut unreadable = block;
        unreadable[148..156].copy_from_slice(b"zzzzzzz\0");
        assert!(matches!(
            Fields::read(&unreadable),
            Err(Error::Number("checksum"))
        ));
    }

    #[test]
    fn a_device_number_past_thirty_two_bits_is_refused() {
        let mut block = plain(b"dev", b'3').written();
        block[329] = 0x80;
        block[330..337].fill(0xff);
        assert!(matches!(
            Fields::read(&summed(block)),
            Err(Error::Number("device's major number"))
        ));
    }
}
