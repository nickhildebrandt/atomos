// SPDX-License-Identifier: Apache-2.0

//! A tar archive, read: what each member is called, what kind of file it is,
//! whom it belongs to, and what it holds (POSIX.1-2001's `pax` and `ustar`
//! interchange formats, and GNU's extensions to them).
//!
//! Written here rather than taken from the `tar` crate (Q-205): what atomos
//! reads is a container image's layers, written by Go's `archive/tar` or by
//! `BuildKit`, and a Debian package's `data.tar.xz`, written by `dpkg-deb` --
//! names, kinds, owners, modes, links, contents and extended attributes, and
//! never anything to unpack onto a disk. Each block of somebody else's bytes
//! is checked before it is believed, and a stream that ends in the middle of
//! a member is an error rather than a shorter archive.
//!
//! What is read is what the formats say a member is: a PAX header's `path`,
//! `linkpath`, `uid`, `gid` and `size` over the header's own fields, and a GNU
//! long name or long link over the header's hundred bytes, for the one member
//! that follows them.

use std::io::Read;

/// A block: what a tar is made of, and how long a header is.
const BLOCK: usize = 512;

/// The most a PAX header or a GNU long name may hold. A name is at most
/// `PATH_MAX`, four kilobytes; a header of extended attributes is larger, and
/// none a root filesystem has comes near a megabyte. A header that claims
/// more is not read into memory to find out.
const METADATA: u64 = 1 << 20;

/// What kind of file a member is, as its header's type flag says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A regular file: `0`, or the NUL an old archive writes.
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
    /// A global PAX header, whose records are defaults for every member after
    /// it: `g`. Handed over rather than applied, for the caller to refuse.
    GlobalHeader,
    /// Anything else: a contiguous file (`7`), a GNU sparse file (`S`), a
    /// volume label, or a flag no format defines.
    Other(u8),
}

/// One member: its header, as the formats say to read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its name, as bytes: the archive does not say they are text.
    pub name: Vec<u8>,
    /// What kind of file it is.
    pub kind: Kind,
    /// Its permission bits, and the set-id and sticky bits.
    pub mode: u32,
    /// Its owner.
    pub uid: u64,
    /// Its group.
    pub gid: u64,
    /// Its owner's name, where the archive gives one: empty where it does
    /// not. What dpkg goes by first, the id only where no account has it.
    pub user: Vec<u8>,
    /// Its group's name, the same way.
    pub group: Vec<u8>,
    /// How many bytes of contents follow it.
    pub size: u64,
    /// Where a link points, as bytes; empty for a member that is no link.
    pub link: Vec<u8>,
    /// Every record its PAX header carried, in the order written: the
    /// extended attributes (`SCHILY.xattr.*`) among them.
    pub records: Vec<(String, Vec<u8>)>,
}

/// The members of a tar, one at a time.
#[derive(Debug)]
pub struct Reader<R> {
    bytes: R,
    /// What is left of the current member's contents.
    unread: u64,
    /// The padding after them, to the next block.
    padding: u64,
    /// Whether the archive's end was read, or a header was refused: nothing
    /// is read after either.
    done: bool,
}

/// Why a tar could not be read: always [`std::io::ErrorKind::InvalidData`]
/// with what was wrong, or the error of the stream underneath.
fn invalid(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("the tar {what}"))
}

impl<R: Read> Reader<R> {
    /// A reader of the archive `bytes` is.
    pub fn new(bytes: R) -> Self {
        Self {
            bytes,
            unread: 0,
            padding: 0,
            done: false,
        }
    }

    /// The next member, or `None` after the last.
    ///
    /// Whatever of the member before it was not read is skipped. The archive
    /// ends at a block of zeros -- the first of the two its end marker is --
    /// or where the stream ends between members.
    ///
    /// # Errors
    ///
    /// A header whose checksum is wrong, a field that is not a number, a PAX
    /// record that is not one, or a stream that ends inside a member.
    pub fn next_member(&mut self) -> std::io::Result<Option<Member>> {
        if self.done {
            return Ok(None);
        }
        let read = self.read_member();
        if !matches!(read, Ok(Some(_))) {
            self.done = true;
        }
        read
    }

    /// What is left of the current member's contents, at most `most` bytes of
    /// it.
    ///
    /// # Errors
    ///
    /// A stream that ends before the contents do.
    pub fn contents(&mut self, most: u64) -> std::io::Result<Vec<u8>> {
        let wanted = self.unread.min(most);
        let mut out = Vec::new();
        (&mut self.bytes).take(wanted).read_to_end(&mut out)?;
        if (out.len() as u64) < wanted {
            return Err(invalid("ends in the middle of a member's contents"));
        }
        self.unread -= wanted;
        Ok(out)
    }

    fn read_member(&mut self) -> std::io::Result<Option<Member>> {
        // Saturating: a size no stream holds is refused by the stream ending.
        self.skip(self.unread.saturating_add(self.padding))?;
        self.unread = 0;
        self.padding = 0;
        // What a PAX header or a GNU long name says about the member after it.
        let (mut records, mut long_name, mut long_link) = (None, None, None);
        loop {
            let Some(block) = self.header()? else {
                return if records.is_some() || long_name.is_some() || long_link.is_some() {
                    Err(invalid("ends after a header that describes a member"))
                } else {
                    Ok(None)
                };
            };
            let header = Header::read(&block)?;
            match header.flag {
                b'x' => {
                    let contents = self.metadata(header.size)?;
                    records = Some(pax(&contents)?);
                }
                b'L' => long_name = Some(trimmed(self.metadata(header.size)?)),
                b'K' => long_link = Some(trimmed(self.metadata(header.size)?)),
                _ => {
                    let records = records.unwrap_or_default();
                    let member = header.member(records, long_name, long_link)?;
                    self.unread = member.size;
                    self.padding = padding(member.size);
                    return Ok(Some(member));
                }
            }
        }
    }

    /// The next header block, or `None` where the archive ends: at a block
    /// of zeros, or where the stream does.
    fn header(&mut self) -> std::io::Result<Option<[u8; BLOCK]>> {
        let mut block = [0u8; BLOCK];
        let mut filled = 0;
        while filled < BLOCK {
            match self.bytes.read(&mut block[filled..]) {
                Ok(0) => break,
                Ok(got) => filled += got,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        match filled {
            0 => Ok(None),
            BLOCK if block.iter().all(|byte| *byte == 0) => Ok(None),
            BLOCK => Ok(Some(block)),
            _ => Err(invalid("ends in the middle of a header")),
        }
    }

    /// A metadata member's contents and its padding, bounded.
    fn metadata(&mut self, size: u64) -> std::io::Result<Vec<u8>> {
        if size > METADATA {
            return Err(invalid(
                "has a PAX header or a long name larger than a megabyte",
            ));
        }
        let mut out = Vec::new();
        (&mut self.bytes).take(size).read_to_end(&mut out)?;
        if (out.len() as u64) < size {
            return Err(invalid("ends in the middle of a PAX header or a long name"));
        }
        self.skip(padding(size))?;
        Ok(out)
    }

    fn skip(&mut self, count: u64) -> std::io::Result<()> {
        let skipped = std::io::copy(&mut (&mut self.bytes).take(count), &mut std::io::sink())?;
        if skipped < count {
            return Err(invalid("ends in the middle of a member's contents"));
        }
        Ok(())
    }
}

/// What follows `size` bytes of contents to the end of their last block.
fn padding(size: u64) -> u64 {
    (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64
}

/// A long name or link, without the NULs after it.
fn trimmed(mut bytes: Vec<u8>) -> Vec<u8> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    bytes.truncate(end);
    bytes
}

/// A header block's fields, read.
struct Header {
    name: Vec<u8>,
    mode: u64,
    uid: u64,
    gid: u64,
    user: Vec<u8>,
    group: Vec<u8>,
    size: u64,
    flag: u8,
    link: Vec<u8>,
}

impl Header {
    fn read(block: &[u8; BLOCK]) -> std::io::Result<Self> {
        // The sum of every byte, the checksum's own eight counted as spaces.
        let sum: u64 = block
            .iter()
            .enumerate()
            .map(|(at, byte)| {
                if (148..156).contains(&at) {
                    u64::from(b' ')
                } else {
                    u64::from(*byte)
                }
            })
            .sum();
        if number(&block[148..156], "checksum")? != sum {
            return Err(invalid("has a header whose checksum is wrong"));
        }
        let field = |range: std::ops::Range<usize>| trimmed(block[range].to_vec());
        // POSIX's `ustar` splits a long name into a prefix and a name; GNU's
        // format has the same magic's first five bytes and other fields
        // where the prefix would be.
        // Both `ustar` and GNU's format name the owner and the group; an
        // archive older than either does not.
        let named = &block[257..262] == b"ustar";
        let name = if &block[257..263] == b"ustar\0" && block[345] != 0 {
            let mut name = field(345..500);
            name.push(b'/');
            name.extend(field(0..100));
            name
        } else {
            field(0..100)
        };
        Ok(Self {
            name,
            mode: number(&block[100..108], "mode")?,
            uid: number(&block[108..116], "owner")?,
            gid: number(&block[116..124], "group")?,
            user: if named { field(265..297) } else { Vec::new() },
            group: if named { field(297..329) } else { Vec::new() },
            size: number(&block[124..136], "size")?,
            flag: block[156],
            link: field(157..257),
        })
    }

    /// The member this header is, with what the headers before it said.
    fn member(
        self,
        records: Vec<(String, Vec<u8>)>,
        long_name: Option<Vec<u8>>,
        long_link: Option<Vec<u8>>,
    ) -> std::io::Result<Member> {
        let record = |key: &str| {
            records
                .iter()
                .rev()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        };
        let decimal = |key: &str| -> std::io::Result<Option<u64>> {
            record(key)
                .map(|value| {
                    std::str::from_utf8(&value)
                        .ok()
                        .and_then(|value| value.parse::<u64>().ok())
                        .ok_or_else(|| {
                            invalid(&format!("has a PAX {key} record that is not a number"))
                        })
                })
                .transpose()
        };
        let name = record("path").or(long_name).unwrap_or(self.name);
        let kind = match self.flag {
            // A directory as an archive older than `ustar` wrote one: a
            // regular file's old flag, a name ending in a slash.
            0 if name.ends_with(b"/") => Kind::Directory,
            b'0' | 0 => Kind::Regular,
            b'1' => Kind::HardLink,
            b'2' => Kind::Symlink,
            b'3' => Kind::CharacterDevice,
            b'4' => Kind::BlockDevice,
            b'5' => Kind::Directory,
            b'6' => Kind::Fifo,
            b'g' => Kind::GlobalHeader,
            other => Kind::Other(other),
        };
        Ok(Member {
            name,
            kind,
            mode: u32::try_from(self.mode & 0o7777).unwrap_or_default(),
            uid: decimal("uid")?.unwrap_or(self.uid),
            gid: decimal("gid")?.unwrap_or(self.gid),
            user: record("uname").unwrap_or(self.user),
            group: record("gname").unwrap_or(self.group),
            size: decimal("size")?.unwrap_or(self.size),
            link: record("linkpath").or(long_link).unwrap_or(self.link),
            records,
        })
    }
}

/// A numeric field: octal digits, which spaces or NULs may surround -- or,
/// GNU's way for what octal cannot hold, a big-endian binary number after a
/// first byte of 0x80.
fn number(field: &[u8], what: &str) -> std::io::Result<u64> {
    let refused = || invalid(&format!("has a header whose {what} is not a number"));
    if field.first() == Some(&0x80) {
        return field[1..].iter().try_fold(0u64, |value, byte| {
            value
                .checked_mul(256)
                .map(|value| value | u64::from(*byte))
                .ok_or_else(refused)
        });
    }
    let digits: &[u8] = {
        let start = field.iter().position(|byte| *byte != b' ' && *byte != 0);
        let Some(start) = start else { return Ok(0) };
        let rest = &field[start..];
        let end = rest
            .iter()
            .position(|byte| *byte == b' ' || *byte == 0)
            .unwrap_or(rest.len());
        if rest[end..].iter().any(|byte| *byte != b' ' && *byte != 0) {
            return Err(refused());
        }
        &rest[..end]
    };
    digits.iter().try_fold(0u64, |value, byte| {
        if !(b'0'..=b'7').contains(byte) {
            return Err(refused());
        }
        value
            .checked_mul(8)
            .map(|value| value | u64::from(byte - b'0'))
            .ok_or_else(refused)
    })
}

/// A PAX header's records: each `<length> <key>=<value>\n`, its length
/// counting the whole record.
fn pax(mut contents: &[u8]) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let refused = || invalid("has a PAX record that is not one");
    let mut out = Vec::new();
    while !contents.is_empty() {
        let space = contents
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or_else(refused)?;
        let length: usize = std::str::from_utf8(&contents[..space])
            .ok()
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|digits| digits.parse().ok())
            .ok_or_else(refused)?;
        let record = contents.get(space + 1..length).ok_or_else(refused)?;
        let record = record.strip_suffix(b"\n").ok_or_else(refused)?;
        let equals = record
            .iter()
            .position(|byte| *byte == b'=')
            .ok_or_else(refused)?;
        let key = std::str::from_utf8(&record[..equals]).map_err(|_| refused())?;
        out.push((key.to_owned(), record[equals + 1..].to_vec()));
        contents = &contents[length..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{Kind, Member, Reader, number, pax};

    /// A header block, its checksum computed: `magic` is POSIX's `ustar\0` and
    /// `00`, GNU's `ustar  \0`, or nothing, as an old archive has.
    fn header(name: &[u8], flag: u8, size: u64, magic: &[u8]) -> [u8; 512] {
        let mut block = [0u8; 512];
        block[..name.len()].copy_from_slice(name);
        block[100..108].copy_from_slice(b"0000644\0");
        block[108..116].copy_from_slice(b"0001750\0");
        block[116..124].copy_from_slice(b"0001750\0");
        block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        block[136..148].copy_from_slice(b"00000000000\0");
        block[156] = flag;
        block[257..257 + magic.len()].copy_from_slice(magic);
        signed(block)
    }

    /// `block` with its checksum written as the formats write it.
    fn signed(mut block: [u8; 512]) -> [u8; 512] {
        block[148..156].copy_from_slice(b"        ");
        let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        block
    }

    const POSIX: &[u8] = b"ustar\x0000";
    const GNU: &[u8] = b"ustar  \0";

    /// The members given, each padded to its block, and the end marker.
    fn archive(members: &[([u8; 512], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (block, contents) in members {
            out.extend_from_slice(block);
            out.extend_from_slice(contents);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    /// Every member and its contents, or why the archive does not read.
    fn read(bytes: &[u8]) -> std::io::Result<Vec<(Member, Vec<u8>)>> {
        let mut reader = Reader::new(bytes);
        let mut out = Vec::new();
        while let Some(member) = reader.next_member()? {
            let contents = reader.contents(u64::MAX)?;
            out.push((member, contents));
        }
        Ok(out)
    }

    /// A PAX header's contents: each record with its length in front.
    fn records(pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, value) in pairs {
            let body = format!(" {key}={value}\n");
            // The length counts its own digits.
            let mut length = body.len() + 1;
            while format!("{length}").len() + body.len() != length {
                length += 1;
            }
            out.extend_from_slice(format!("{length}{body}").as_bytes());
        }
        out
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
        ] {
            assert!(number(field, "test").is_err(), "{field:?}");
        }
    }

    #[test]
    fn a_pax_header_is_records_each_as_long_as_it_says() {
        assert_eq!(
            pax(&records(&[("path", "a/b"), ("SCHILY.xattr.user.x", "1=2")])).ok(),
            Some(vec![
                ("path".to_owned(), b"a/b".to_vec()),
                ("SCHILY.xattr.user.x".to_owned(), b"1=2".to_vec()),
            ])
        );
        assert!(
            pax(b"12 path=a/b\n").is_ok(),
            "twelve bytes, its own two counted"
        );
        for bad in [
            &b"13 path=a/b\n"[..],
            b"11 path=a/b\n",
            b"12 path=a/bc",
            b"10 pathab\n",
            b"x path=a\n",
            b" path=a\n",
            b"0 \n",
            b"9999 path=a\n",
        ] {
            assert!(pax(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn a_member_is_its_header_and_its_contents() {
        let members = read(&archive(&[
            (header(b"etc/", b'5', 0, POSIX), b""),
            (header(b"etc/hostname", b'0', 5, POSIX), b"gate\n"),
            (header(b"old", 0, 2, b""), b"hi"),
            (header(b"old/", 0, 0, b""), b""),
        ]))
        .expect("it reads");
        let seen: Vec<(&[u8], Kind, u64, &[u8])> = members
            .iter()
            .map(|(member, contents)| {
                (
                    member.name.as_slice(),
                    member.kind,
                    member.size,
                    contents.as_slice(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (&b"etc/"[..], Kind::Directory, 0, &b""[..]),
                (b"etc/hostname", Kind::Regular, 5, b"gate\n"),
                (b"old", Kind::Regular, 2, b"hi"),
                (b"old/", Kind::Directory, 0, b""),
            ]
        );
        let (member, _) = &members[1];
        assert_eq!((member.mode, member.uid, member.gid), (0o644, 1000, 1000));
    }

    #[test]
    fn a_ustar_prefix_is_part_of_the_name_and_gnu_s_fields_there_are_not() {
        let mut posix = header(b"name", b'0', 0, POSIX);
        posix[345..351].copy_from_slice(b"prefix");
        let mut gnu = header(b"name", b'0', 0, GNU);
        // GNU keeps the access time where POSIX keeps the prefix.
        gnu[345..357].copy_from_slice(b"14000000000\0");
        let names: Vec<Vec<u8>> = read(&archive(&[(signed(posix), b""), (signed(gnu), b"")]))
            .expect("it reads")
            .into_iter()
            .map(|(member, _)| member.name)
            .collect();
        assert_eq!(names, [b"prefix/name".to_vec(), b"name".to_vec()]);
    }

    #[test]
    fn a_long_name_or_link_names_the_one_member_after_it() {
        let long = "d/".repeat(80) + "file";
        let target = "t/".repeat(70) + "end";
        let members = read(&archive(&[
            (
                header(b"././@LongLink", b'L', long.len() as u64 + 1, GNU),
                format!("{long}\0").as_bytes(),
            ),
            (
                header(b"././@LongLink", b'K', target.len() as u64, GNU),
                target.as_bytes(),
            ),
            (header(b"cut short", b'2', 0, GNU), b""),
            (header(b"after", b'0', 0, GNU), b""),
        ]))
        .expect("it reads");
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].0.name, long.as_bytes());
        assert_eq!(members[0].0.link, target.as_bytes());
        assert_eq!(members[0].0.kind, Kind::Symlink);
        assert_eq!(
            (members[1].0.name.as_slice(), members[1].0.link.as_slice()),
            (&b"after"[..], &b""[..])
        );
    }

    #[test]
    fn the_owner_and_group_are_named_where_the_format_names_them() {
        let naming = |magic: &[u8]| {
            let mut block = header(b"etc/shadow", b'0', 0, magic);
            block[265..269].copy_from_slice(b"root");
            block[297..303].copy_from_slice(b"shadow");
            signed(block)
        };
        let extended = records(&[("uname", "messagebus"), ("gname", "messagebus")]);
        let members = read(&archive(&[
            (naming(POSIX), b""),
            (naming(GNU), b""),
            // Before `ustar`, there was no place for a name: whatever is
            // there is not one.
            (naming(b""), b""),
            (
                header(b"PaxHeaders/x", b'x', extended.len() as u64, POSIX),
                &extended,
            ),
            (naming(POSIX), b""),
        ]))
        .expect("it reads");
        let names: Vec<(&[u8], &[u8])> = members
            .iter()
            .map(|(member, _)| (member.user.as_slice(), member.group.as_slice()))
            .collect();
        assert_eq!(
            names,
            [
                (&b"root"[..], &b"shadow"[..]),
                (b"root", b"shadow"),
                (b"", b""),
                (b"messagebus", b"messagebus"),
            ]
        );
    }

    #[test]
    fn a_pax_header_is_over_the_fields_of_the_one_member_after_it() {
        let extended = records(&[
            ("path", "a/name/longer/than/a/header/holds"),
            ("linkpath", "elsewhere"),
            ("uid", "4294967296"),
            ("gid", "70000"),
            ("size", "3"),
            ("SCHILY.xattr.security.capability", "\u{1}"),
        ]);
        let members = read(&archive(&[
            (
                header(b"PaxHeaders/x", b'x', extended.len() as u64, POSIX),
                &extended,
            ),
            // The header says nothing of the size; the record says three.
            (header(b"x", b'0', 0, POSIX), b"abc"),
            (header(b"y", b'0', 0, POSIX), b""),
        ]))
        .expect("it reads");
        let (member, contents) = &members[0];
        assert_eq!(member.name, b"a/name/longer/than/a/header/holds");
        assert_eq!(member.link, b"elsewhere");
        assert_eq!((member.uid, member.gid, member.size), (1 << 32, 70_000, 3));
        assert_eq!(contents, b"abc");
        assert!(
            member
                .records
                .contains(&("SCHILY.xattr.security.capability".to_owned(), vec![1]))
        );
        assert_eq!(
            (members[1].0.name.as_slice(), members[1].0.uid),
            (&b"y"[..], 1000)
        );
        let not_a_number = records(&[("uid", "root")]);
        assert!(
            read(&archive(&[
                (
                    header(b"x", b'x', not_a_number.len() as u64, POSIX),
                    &not_a_number
                ),
                (header(b"x", b'0', 0, POSIX), b""),
            ]))
            .is_err()
        );
    }

    #[test]
    fn a_header_whose_checksum_is_wrong_is_refused() {
        let mut block = header(b"file", b'0', 0, POSIX);
        block[0] = b'F';
        let refused = read(&archive(&[(block, b"")])).expect_err("refused");
        assert!(
            refused.to_string().contains("checksum"),
            "{}",
            atomos_journal::said(&refused)
        );
    }

    #[test]
    fn the_archive_ends_at_zeros_or_between_members_and_nowhere_else() {
        let whole = archive(&[(header(b"file", b'0', 600, POSIX), &[7u8; 600])]);
        // At the end marker, and with nothing after the last member.
        assert_eq!(read(&whole).expect("it reads").len(), 1);
        assert_eq!(read(&whole[..1536]).expect("it reads").len(), 1);
        assert_eq!(read(&[]).expect("empty"), Vec::new());
        // Inside a header, inside the contents, inside their padding.
        for cut in [100, 512 + 300, 1000] {
            assert!(read(&whole[..cut]).is_err(), "cut at {cut}");
        }
        // A PAX header with no member after it describes nothing.
        let extended = records(&[("path", "x")]);
        let dangling = archive(&[(header(b"x", b'x', extended.len() as u64, POSIX), &extended)]);
        assert!(read(&dangling).is_err());
    }

    #[test]
    fn contents_left_unread_are_skipped_and_a_bound_is_kept() {
        let bytes = archive(&[
            (header(b"one", b'0', 700, POSIX), &[1u8; 700]),
            (header(b"two", b'0', 2, POSIX), b"ok"),
        ]);
        let mut reader = Reader::new(bytes.as_slice());
        assert!(reader.next_member().expect("one").is_some());
        assert_eq!(reader.contents(10).expect("ten"), [1u8; 10]);
        let two = reader.next_member().expect("two").expect("a member");
        assert_eq!(two.name, b"two");
        assert_eq!(reader.contents(u64::MAX).expect("two"), b"ok");
        assert!(reader.next_member().expect("the end").is_none());
        assert!(reader.next_member().expect("still the end").is_none());
    }

    #[test]
    fn a_pax_header_larger_than_a_megabyte_is_not_read_to_find_out() {
        let block = header(b"x", b'x', 2 << 20, POSIX);
        let refused = read(&archive(&[(block, b"")])).expect_err("refused");
        assert!(
            refused.to_string().contains("megabyte"),
            "{}",
            atomos_journal::said(&refused)
        );
    }

    #[test]
    fn every_truncation_and_every_byte_changed_is_an_answer() {
        let extended = records(&[("path", "p"), ("uid", "7")]);
        let whole = archive(&[
            (
                header(b"PaxHeaders/x", b'x', extended.len() as u64, POSIX),
                &extended,
            ),
            (header(b"x", b'0', 3, POSIX), b"abc"),
            (header(b"././@LongLink", b'L', 3, GNU), b"ab\0"),
            (header(b"y", b'2', 0, GNU), b""),
        ]);
        for cut in 0..whole.len() {
            let _ = read(&whole[..cut]);
        }
        for at in 0..2048 {
            let mut changed = whole.clone();
            changed[at] ^= 0x41;
            let _ = read(&changed);
        }
    }
}
