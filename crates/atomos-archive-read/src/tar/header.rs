// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A tar header block read: its fields where POSIX's ustar and GNU's
//! format put them ([`atomos_archive::tar::layout`]), its numbers -- octal,
//! or GNU's base-256 -- and its checksum.

use atomos_archive::tar::layout::{
    BLOCK, CHECKSUM, FLAG, GID, GNU, GROUP, LINK, MAGIC, MAJOR, MINOR, MODE, MTIME, NAME, PREFIX,
    SIZE, UID, USER,
};

use super::Error;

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
    let stated = number(&block[CHECKSUM], "checksum")?;
    let mut unsigned = 0u64;
    let mut signed = 0i64;
    for (at, byte) in block.iter().enumerate() {
        let byte = if CHECKSUM.contains(&at) { b' ' } else { *byte };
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
        let magic = &block[MAGIC];
        // POSIX's ustar and GNU's format share the magic's first five bytes
        // and name the owner and the group; an archive older than either
        // does not. Only ustar has a prefix: GNU keeps its access and change
        // times and its sparse map where the prefix would be.
        let named = &magic[..5] == b"ustar";
        let gnu = magic == GNU;
        let name = if named && !gnu && block[PREFIX.start] != 0 {
            let mut name = trimmed(&block[PREFIX]);
            name.push(b'/');
            name.extend(trimmed(&block[NAME]));
            name
        } else {
            trimmed(&block[NAME])
        };
        let device = if named {
            (
                small(&block[MAJOR], "device's major number")?,
                small(&block[MINOR], "device's minor number")?,
            )
        } else {
            (0, 0)
        };
        Ok(Self {
            name,
            mode: number(&block[MODE], "mode")?,
            uid: number(&block[UID], "owner")?,
            gid: number(&block[GID], "group")?,
            user: if named {
                trimmed(&block[USER])
            } else {
                Vec::new()
            },
            group: if named {
                trimmed(&block[GROUP])
            } else {
                Vec::new()
            },
            size: number(&block[SIZE], "size")?,
            mtime: time(&block[MTIME])?,
            flag: block[FLAG],
            link: trimmed(&block[LINK]),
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

#[cfg(test)]
mod tests {
    use std::io::Read;

    use atomos_archive::tar::layout::{CHECKSUM, FLAG, LINK, MAGIC, MAJOR, MINOR, PREFIX};
    use atomos_archive::tar::{Format, Header, Kind, Writer};

    use super::{BLOCK, Fields, GNU, number, time};
    use crate::tar::Error;

    /// The header block atomos-archive's writer writes for `header`, in
    /// ustar.
    fn written(header: &Header<'_>) -> [u8; BLOCK] {
        let mut writer = Writer::new(Vec::new(), Format::Ustar);
        writer
            .put(header, &mut std::io::repeat(0).take(header.size))
            .expect("written");
        let archive = writer.finish().expect("finished");
        archive[..BLOCK].try_into().expect("a block")
    }

    /// A block of `kind` named `name`, of the fields every test leaves
    /// alone.
    fn plain(name: &[u8], kind: Kind) -> [u8; BLOCK] {
        written(&Header {
            kind,
            uid: 1000,
            gid: 1000,
            ..Header::file(name, 0)
        })
    }

    /// `block` with its checksum written again.
    fn summed(mut block: [u8; BLOCK]) -> [u8; BLOCK] {
        block[CHECKSUM].fill(b' ');
        let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
        block[CHECKSUM].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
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
        // A file's size, a device's numbers and a link's target, which the
        // writer writes for one kind each, and a prefix it writes for a
        // long name, set in one block.
        let mut block = written(&Header {
            uid: 1000,
            gid: 1000,
            user: b"root",
            group: b"wheel",
            mtime: 0o1234,
            ..Header::file(b"name", 7)
        });
        block[PREFIX][..8].copy_from_slice(b"a/prefix");
        block[LINK][..6].copy_from_slice(b"target");
        block[MAJOR].copy_from_slice(b"0000004\0");
        block[MINOR].copy_from_slice(b"0000100\0");
        block[FLAG] = b'3';
        let read = Fields::read(&summed(block)).expect("it reads");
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
        let mut gnu = plain(b"name", Kind::Regular);
        gnu[MAGIC].copy_from_slice(GNU);
        gnu[345..357].copy_from_slice(b"14000000000\0");
        let read = Fields::read(&summed(gnu)).expect("it reads");
        assert_eq!(read.name, b"name");
        assert!(read.gnu);
        let mut old = plain(b"name", Kind::Regular);
        old[MAGIC].fill(0);
        old[265..269].copy_from_slice(b"root");
        old[329..336].copy_from_slice(b"9999999");
        let read = Fields::read(&summed(old)).expect("it reads");
        assert_eq!((read.user.as_slice(), read.device), (&b""[..], (0, 0)));
    }

    #[test]
    fn a_checksum_summed_signed_is_taken_and_a_wrong_one_refused() {
        let mut block = plain(b"caf\xe9", Kind::Regular);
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
        let mut block = plain(b"dev", Kind::CharacterDevice);
        block[329] = 0x80;
        block[330..337].fill(0xff);
        assert!(matches!(
            Fields::read(&summed(block)),
            Err(Error::Number("device's major number"))
        ));
    }
}
