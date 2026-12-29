// SPDX-License-Identifier: Apache-2.0

//! A tar archive written member by member: ustar, and a pax header before a
//! member only where ustar cannot hold it.

use std::io::{self, Read, Write};

use super::header::{Block, most};
use super::layout::{BLOCK, BLOCK_BYTES};
use super::{Error, Kind, pax};
use crate::name::NAME_BYTES;

/// How a writer meets a member ustar cannot hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Refuses it: the archive is ustar, which every reader takes -- dpkg's
    /// among them, which reads no pax header.
    Ustar,
    /// Puts a pax header before it with what ustar cannot hold.
    Pax,
}

/// What a member is, to be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    /// Its name, as bytes; a directory's ends in a slash.
    pub name: &'a [u8],
    /// What kind of file it is.
    pub kind: Kind,
    /// Its permission bits, and the set-id and sticky bits.
    pub mode: u32,
    /// Its owner.
    pub uid: u64,
    /// Its group.
    pub gid: u64,
    /// Its owner's name, or nothing.
    pub user: &'a [u8],
    /// Its group's name, or nothing.
    pub group: &'a [u8],
    /// When it was last modified, in seconds since the epoch.
    pub mtime: i64,
    /// How many bytes of data a regular or contiguous file has; nought for
    /// anything else.
    pub size: u64,
    /// Where a link points; nothing for anything else.
    pub link: &'a [u8],
    /// A device's major and minor numbers; nought for anything else.
    pub device: (u32, u32),
}

impl<'a> Header<'a> {
    /// A regular file of `size` bytes named `name`, mode 0644, owned by
    /// root, dated the epoch.
    #[must_use]
    pub fn file(name: &'a [u8], size: u64) -> Self {
        Self {
            name,
            kind: Kind::Regular,
            mode: 0o644,
            uid: 0,
            gid: 0,
            user: b"",
            group: b"",
            mtime: 0,
            size,
            link: b"",
            device: (0, 0),
        }
    }

    /// A directory named `name`, mode 0755.
    #[must_use]
    pub fn directory(name: &'a [u8]) -> Self {
        Self {
            kind: Kind::Directory,
            mode: 0o755,
            ..Self::file(name, 0)
        }
    }

    /// A symbolic link named `name` to `target`, mode 0777.
    #[must_use]
    pub fn symlink(name: &'a [u8], target: &'a [u8]) -> Self {
        Self {
            kind: Kind::Symlink,
            mode: 0o777,
            link: target,
            ..Self::file(name, 0)
        }
    }

    /// Another name, `name`, for the member `original` earlier in the
    /// archive.
    #[must_use]
    pub fn hard_link(name: &'a [u8], original: &'a [u8]) -> Self {
        Self {
            kind: Kind::HardLink,
            link: original,
            ..Self::file(name, 0)
        }
    }
}

/// A tar archive being written into `out`.
#[derive(Debug)]
pub struct Writer<W> {
    /// Where it goes.
    out: W,
    /// How a member ustar cannot hold is met.
    format: Format,
}

/// `name` divided into ustar's prefix and name: the name the last hundred
/// bytes at most, the prefix what is before the slash before it, at most a
/// hundred and fifty-five. None for a name that cannot be.
fn divided(name: &[u8]) -> Option<(&[u8], &[u8])> {
    if name.len() <= 100 {
        return Some((b"", name));
    }
    // A directory's own slash belongs to its name, not to the division.
    let body = name.strip_suffix(b"/").unwrap_or(name);
    body.iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'/')
        .map(|(at, _)| at)
        // A prefix is never empty: a reader joins it to the name only where
        // it holds something, and would lose a leading slash.
        .find(|at| *at > 0 && name.len() - at - 1 <= 100 && *at <= 155)
        .map(|at| (&name[..at], &name[at + 1..]))
}

/// `header`'s fields held to what every format holds and a reader takes:
/// refused where one has a zero byte inside it, or where its name or its
/// link's target is longer than [`NAME_BYTES`].
fn held(header: &Header<'_>) -> Result<(), Error> {
    // A field ends at its first zero byte, in a header and as a reader
    // takes a pax record's value for a name: no format holds one inside.
    if [header.name, header.link, header.user, header.group]
        .iter()
        .any(|bytes| bytes.contains(&0))
    {
        return Err(Error::Unholdable {
            name: String::from_utf8_lossy(header.name).into_owned(),
            what: "zero byte",
        });
    }
    // What a reader takes, the writer writes: no name or link's target
    // past the bound both hold to.
    for (what, bytes) in [("name", header.name), ("link's target", header.link)] {
        if bytes.len() > NAME_BYTES {
            return Err(Error::Long {
                name: String::from_utf8_lossy(header.name).into_owned(),
                what,
                limit: NAME_BYTES,
            });
        }
    }
    Ok(())
}

/// What a member's header block holds and the pax records it needs beside
/// it.
struct Planned<'a> {
    /// The block.
    block: Block<'a>,
    /// The records, in the order written.
    records: Vec<(&'static str, Vec<u8>)>,
}

impl<W: Write> Writer<W> {
    /// A writer of an archive into `out`, meeting a member ustar cannot
    /// hold as `format` says.
    pub fn new(out: W, format: Format) -> Self {
        Self { out, format }
    }

    /// Writes `header`'s member, and for a regular or a contiguous file
    /// exactly its size of `data`; its link's target for a link alone, and
    /// its major and minor numbers for a device alone.
    ///
    /// # Errors
    ///
    /// [`Error::Long`] for a name or a link's target past
    /// [`crate::name::NAME_BYTES`], in any format; [`Error::Unholdable`] for a
    /// member ustar cannot hold in [`Format::Ustar`], or a device's number
    /// no format holds; [`Error::Unwritable`] for a kind no writer writes;
    /// [`Error::Slashed`] for a file whose name ends in a slash;
    /// [`Error::Data`]
    /// and [`Error::Short`] where `data` fails or ends early;
    /// [`Error::Write`] where `out` fails.
    pub fn put(&mut self, header: &Header<'_>, data: &mut dyn Read) -> Result<(), Error> {
        let named = || String::from_utf8_lossy(header.name).into_owned();
        let Some(flag) = header.kind.flag() else {
            return Err(Error::Unwritable { name: named() });
        };
        if header.kind.has_data() && header.name.ends_with(b"/") {
            return Err(Error::Slashed { name: named() });
        }
        // A contiguous file is a regular one to every reader but a few old
        // UNIX ones (POSIX), and has its data as one does; the kinds a
        // writer writes besides have none.
        let size = if header.kind.has_data() {
            header.size
        } else {
            0
        };
        // A link's target is a link's alone, and a device's numbers a
        // device's: another kind's say nothing a reader reads.
        let linked = Header {
            link: if header.kind.is_link() {
                header.link
            } else {
                b""
            },
            device: if header.kind.is_device() {
                header.device
            } else {
                (0, 0)
            },
            ..*header
        };
        let planned = self.planned(&linked, flag, size)?;
        if !planned.records.is_empty() {
            self.pax_header(header, &planned)?;
        }
        self.written(&planned.block.written())?;
        if size == 0 {
            return Ok(());
        }
        let mut left = size;
        let mut piece = vec![0u8; BLOCK * 128];
        while left > 0 {
            let wanted = usize::try_from(left).unwrap_or(usize::MAX).min(piece.len());
            let got = match data.read(&mut piece[..wanted]) {
                Ok(0) => {
                    return Err(Error::Short {
                        name: named(),
                        size,
                        got: size - left,
                    });
                }
                Ok(got) => got,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    return Err(Error::Data {
                        name: named(),
                        source,
                    });
                }
            };
            self.written(&piece[..got])?;
            left -= got as u64;
        }
        self.pad(size)
    }

    /// Writes the end of the archive, its two blocks of zeros, and hands
    /// back what it was written into.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] where `out` fails.
    pub fn finish(mut self) -> Result<W, Error> {
        self.written(&[0u8; 2 * BLOCK])?;
        self.out.flush().map_err(Error::Write)?;
        Ok(self.out)
    }

    /// The block of `header`'s member, its type `flag` and `size` bytes of
    /// data, and the records a pax header needs to say what it cannot.
    fn planned<'a>(&self, header: &Header<'a>, flag: u8, size: u64) -> Result<Planned<'a>, Error> {
        held(header)?;
        let mut records: Vec<(&'static str, Vec<u8>)> = Vec::new();
        let mut needs =
            |what: &'static str, keyword: &'static str, value: Vec<u8>| match self.format {
                Format::Ustar => Err(Error::Unholdable {
                    name: String::from_utf8_lossy(header.name).into_owned(),
                    what,
                }),
                Format::Pax => {
                    records.push((keyword, value));
                    Ok(())
                }
            };
        let (prefix, name) = if let Some(divided) = divided(header.name) {
            divided
        } else {
            needs("name", "path", header.name.to_vec())?;
            (&b""[..], &header.name[..100])
        };
        let link = if header.link.len() <= 100 {
            header.link
        } else {
            needs("link's target", "linkpath", header.link.to_vec())?;
            &header.link[..100]
        };
        let mut number = |value: u64, digits: u32, what, keyword| {
            if value <= most(digits) {
                Ok(value)
            } else {
                needs(what, keyword, value.to_string().into_bytes()).map(|()| 0)
            }
        };
        let uid = number(header.uid, 7, "owner", "uid")?;
        let gid = number(header.gid, 7, "group", "gid")?;
        let size = number(size, 11, "size", "size")?;
        let mtime = match u64::try_from(header.mtime) {
            Ok(mtime) if mtime <= most(11) => mtime,
            _ => {
                needs(
                    "modification time",
                    "mtime",
                    header.mtime.to_string().into_bytes(),
                )?;
                u64::try_from(header.mtime).map_or(0, |_| most(11))
            }
        };
        let mut owner = |value: &'a [u8], what, keyword| {
            if value.len() <= 31 {
                Ok(value)
            } else {
                needs(what, keyword, value.to_vec()).map(|()| &b""[..])
            }
        };
        let user = owner(header.user, "owner's name", "uname")?;
        let group = owner(header.group, "group's name", "gname")?;
        let fits = |number: u32| u64::from(number) <= most(7);
        if !fits(header.device.0) || !fits(header.device.1) {
            return Err(Error::Unholdable {
                name: String::from_utf8_lossy(header.name).into_owned(),
                what: "device number",
            });
        }
        // A name that is no UTF-8 is said so, as pax asks of a header that
        // carries one.
        let binary = records.iter().any(|(keyword, value)| {
            matches!(*keyword, "path" | "linkpath" | "uname" | "gname")
                && std::str::from_utf8(value).is_err()
        });
        if binary {
            records.insert(0, ("hdrcharset", b"BINARY".to_vec()));
        }
        Ok(Planned {
            block: Block {
                prefix,
                name,
                mode: header.mode & 0o7777,
                uid,
                gid,
                size,
                mtime,
                flag,
                link,
                user,
                group,
                device: header.device,
            },
            records,
        })
    }

    /// Writes the pax header `planned` needs before `header`'s member: named
    /// `PaxHeaders/` and the member's last part, as far as a hundred bytes
    /// hold it, and dated as the member is.
    fn pax_header(&mut self, header: &Header<'_>, planned: &Planned<'_>) -> Result<(), Error> {
        let contents: Vec<u8> = planned
            .records
            .iter()
            .flat_map(|(keyword, value)| pax::record(keyword, value))
            .collect();
        let body = header.name.strip_suffix(b"/").unwrap_or(header.name);
        let last = body.rsplit(|byte| *byte == b'/').next().unwrap_or(body);
        let mut name = b"PaxHeaders/".to_vec();
        name.extend_from_slice(&last[..last.len().min(100 - name.len())]);
        let block = Block {
            prefix: b"",
            name: &name,
            mode: 0o644,
            uid: 0,
            gid: 0,
            size: contents.len() as u64,
            mtime: planned.block.mtime,
            flag: b'x',
            link: b"",
            user: b"",
            group: b"",
            device: (0, 0),
        };
        self.written(&block.written())?;
        self.written(&contents)?;
        self.pad(contents.len() as u64)
    }

    /// Pads `size` bytes of data to the end of their last block.
    fn pad(&mut self, size: u64) -> Result<(), Error> {
        let padding =
            usize::try_from((BLOCK_BYTES - size % BLOCK_BYTES) % BLOCK_BYTES).unwrap_or(0);
        self.written(&[0u8; BLOCK][..padding])
    }

    /// Writes `bytes` whole.
    fn written(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.out.write_all(bytes).map_err(Error::Write)
    }
}

#[cfg(test)]
mod tests {
    use super::{Format, Header, Writer, divided};
    use crate::tar::{Error, Kind};

    #[test]
    fn a_long_name_is_divided_at_a_slash_and_one_that_cannot_be_is_not() {
        assert_eq!(
            divided(b"./usr/bin/zpool"),
            Some((&b""[..], &b"./usr/bin/zpool"[..]))
        );
        let long = format!("./usr/{}/{}", "a".repeat(120), "b".repeat(90));
        let (prefix, name) = divided(long.as_bytes()).expect("divided");
        assert_eq!([prefix, name].join(&b'/'), long.as_bytes());
        assert!(name.len() <= 100 && prefix.len() <= 155);
        let directory = format!("./{}/{}/", "a".repeat(60), "b".repeat(99));
        let (_, name) = divided(directory.as_bytes()).expect("a directory's slash stays with it");
        assert_eq!(name.len(), 100);
        assert_eq!(divided("c".repeat(101).as_bytes()), None);
        assert_eq!(
            divided(format!("{}/{}", "p".repeat(156), "n").as_bytes()),
            None
        );
    }

    #[test]
    fn ustar_refuses_what_it_cannot_hold_naming_it() {
        let long_name = "n".repeat(300);
        let long_link = "l".repeat(101);
        let long_user = "u".repeat(32);
        for (header, what) in [
            (Header::file(long_name.as_bytes(), 0), "name"),
            (Header::symlink(b"s", long_link.as_bytes()), "link's target"),
            (
                Header {
                    uid: 1 << 21,
                    ..Header::file(b"f", 0)
                },
                "owner",
            ),
            (
                Header {
                    gid: 1 << 21,
                    ..Header::file(b"f", 0)
                },
                "group",
            ),
            (
                Header {
                    mtime: -1,
                    ..Header::file(b"f", 0)
                },
                "modification time",
            ),
            (
                Header {
                    mtime: 1 << 33,
                    ..Header::file(b"f", 0)
                },
                "modification time",
            ),
            (
                Header {
                    user: long_user.as_bytes(),
                    ..Header::file(b"f", 0)
                },
                "owner's name",
            ),
            (
                Header {
                    group: long_user.as_bytes(),
                    ..Header::file(b"f", 0)
                },
                "group's name",
            ),
        ] {
            let mut writer = Writer::new(Vec::new(), Format::Ustar);
            let refused = writer.put(&header, &mut std::io::empty());
            assert!(
                matches!(&refused, Err(Error::Unholdable { what: said, .. }) if *said == what),
                "{what}: {refused:?}"
            );
        }
        let mut writer = Writer::new(Vec::new(), Format::Ustar);
        let huge = Header::file(b"huge", 1 << 33);
        assert!(matches!(
            writer.put(&huge, &mut std::io::empty()),
            Err(Error::Unholdable { what: "size", .. })
        ));
    }

    #[test]
    fn a_device_number_past_seven_digits_a_kind_no_writer_writes_and_a_slashed_file_are_refused() {
        for format in [Format::Ustar, Format::Pax] {
            let mut writer = Writer::new(Vec::new(), format);
            let device = Header {
                kind: Kind::CharacterDevice,
                device: (1 << 21, 0),
                ..Header::file(b"dev", 0)
            };
            assert!(matches!(
                writer.put(&device, &mut std::io::empty()),
                Err(Error::Unholdable {
                    what: "device number",
                    ..
                })
            ));
            for kind in [Kind::GlobalHeader, Kind::Other(b'V')] {
                let header = Header {
                    kind,
                    ..Header::file(b"x", 0)
                };
                assert!(matches!(
                    writer.put(&header, &mut std::io::empty()),
                    Err(Error::Unwritable { .. })
                ));
            }
            // A file whose name ends in a slash, which readers part ways
            // over; a directory's does.
            for kind in [Kind::Regular, Kind::Contiguous] {
                let header = Header {
                    kind,
                    ..Header::file(b"d/", 0)
                };
                assert!(matches!(
                    writer.put(&header, &mut std::io::empty()),
                    Err(Error::Slashed { name }) if name == "d/"
                ));
            }
            assert!(
                writer
                    .put(&Header::directory(b"d/"), &mut std::io::empty())
                    .is_ok()
            );
        }
    }
}
