// SPDX-License-Identifier: Apache-2.0

//! A binary package's members, as `deb(5)` lays them out in its `ar`
//! archive -- which the caller reads by atomos-archive's one reader of it,
//! as the container it is:
//!
//! 1. `debian-binary`, the format's version: `2.0` and a line feed; a
//!    later minor version may add lines, which are passed over, and
//!    another major version is refused;
//! 2. `control.tar`, the control file and the maintainer scripts --
//!    uncompressed, or compressed by gzip, xz or zstd;
//! 3. `data.tar`, the files the package installs -- the same, or by bzip2
//!    or lzma, which dpkg still reads.
//!
//! In that order, and those three: a member whose name starts with `_`
//! may stand between them and is passed over, as may anything after
//! `data.tar`; any other member is refused, as dpkg-deb refuses it.
//!
//! [`DATA`] is the one list of the compressions a `data.tar` may have.
//! Which of them a reader unpacks is the reader's to say, by the entry of
//! the list it refuses.

/// The format's version, as `debian-binary` holds it in every package
/// written here.
pub const FORMAT: &[u8] = b"2.0\n";

atomos_error::error! {
    /// Why an archive's members are not a binary package's.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The first member is not `debian-binary`.
        #[error("the first member is not debian-binary")]
        NoFormat,
        /// `debian-binary` names a version of the format other than 2.
        #[error("debian-binary says {0:?}, where a package of format 2 says 2.x")]
        Format(String),
        /// A member that is not the next one the layout has.
        #[error("{found:?} where {expected} comes")]
        Member {
            /// What the layout has next.
            expected: &'static str,
            /// The member's name, as the archive gives it.
            found: String,
        },
        /// A member the layout has, which is not there.
        #[error("there is no {0}")]
        Missing(&'static str),
    }
}

/// How a tar member of a package is compressed: its name's suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Not at all: `.tar`.
    None,
    /// gzip: `.tar.gz`.
    Gzip,
    /// xz: `.tar.xz`, what Debian's archive builds.
    Xz,
    /// Zstandard: `.tar.zst`.
    Zstd,
    /// bzip2: `.tar.bz2`, a data member's alone.
    Bzip2,
    /// lzma: `.tar.lzma`, a data member's alone.
    Lzma,
}

impl Compression {
    /// The suffix it adds to a member's name.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Gzip => ".gz",
            Self::Xz => ".xz",
            Self::Zstd => ".zst",
            Self::Bzip2 => ".bz2",
            Self::Lzma => ".lzma",
        }
    }
}

/// How `control.tar` may be compressed: every form dpkg reads it in.
const CONTROL: [Compression; 4] = [
    Compression::None,
    Compression::Gzip,
    Compression::Xz,
    Compression::Zstd,
];

/// How `data.tar` may be compressed: every form dpkg reads it in.
pub const DATA: [Compression; 6] = [
    Compression::None,
    Compression::Gzip,
    Compression::Xz,
    Compression::Zstd,
    Compression::Bzip2,
    Compression::Lzma,
];

/// A tar member of a package: how it is compressed, and its bytes as
/// they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member<'a> {
    /// Its compression.
    pub compression: Compression,
    /// Its bytes, compressed as it says.
    pub contents: &'a [u8],
}

/// A binary package's two tar members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Package<'a> {
    /// `control.tar`: the control file and the maintainer scripts.
    pub control: Member<'a>,
    /// `data.tar`: the files it installs.
    pub data: Member<'a>,
}

/// The package the `ar` archive's `members` make, each its name -- without
/// the slash GNU `ar` ends one with -- and its contents, in order.
///
/// # Errors
///
/// [`Error`], for members that are not laid out as `deb(5)` says.
pub fn read<'a>(members: &[(&[u8], &'a [u8])]) -> Result<Package<'a>, Error> {
    let mut members = members.iter().copied();
    let (name, format) = members.next().ok_or(Error::Missing("debian-binary"))?;
    if name != b"debian-binary" {
        return Err(Error::NoFormat);
    }
    let version = format
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    let major = version
        .split(|byte| *byte == b'.')
        .next()
        .unwrap_or_default();
    if major != b"2" || !version.contains(&b'.') {
        return Err(Error::Format(String::from_utf8_lossy(version).into_owned()));
    }
    let mut next = |stem: &'static str, allowed: &[Compression]| {
        let (name, contents) = members
            .by_ref()
            .find(|(name, _)| !name.starts_with(b"_"))
            .ok_or(Error::Missing(stem))?;
        let compression = name
            .strip_prefix(stem.as_bytes())
            .and_then(|suffix| {
                allowed
                    .iter()
                    .copied()
                    .find(|compression| suffix == compression.word().as_bytes())
            })
            .ok_or_else(|| Error::Member {
                expected: stem,
                found: String::from_utf8_lossy(name).into_owned(),
            })?;
        Ok(Member {
            compression,
            contents,
        })
    };
    let control = next("control.tar", &CONTROL)?;
    let data = next("data.tar", &DATA)?;
    Ok(Package { control, data })
}

/// The members of the package `package` is, named and in the order
/// `deb(5)` lays them out, for the caller's `ar` writer.
#[must_use]
pub fn members<'a>(package: &Package<'a>) -> [(String, &'a [u8]); 3] {
    [
        ("debian-binary".to_owned(), FORMAT),
        (
            format!("control.tar{}", package.control.compression.word()),
            package.control.contents,
        ),
        (
            format!("data.tar{}", package.data.compression.word()),
            package.data.contents,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::{Compression, Error, FORMAT, Member, Package, members, read};

    // Technique: the layout's rules each as a case -- order, the version,
    // every compression each member may have, the members passed over;
    // oracle: deb(5).

    const CONTROL: &[u8] = b"control";
    const DATA: &[u8] = b"data";

    fn member(compression: Compression, contents: &[u8]) -> Member<'_> {
        Member {
            compression,
            contents,
        }
    }

    #[test]
    fn a_package_s_members_read_as_its_two_tars() {
        let members: [(&[u8], &[u8]); 3] = [
            (b"debian-binary", FORMAT),
            (b"control.tar.xz", CONTROL),
            (b"data.tar.xz", DATA),
        ];
        assert_eq!(
            read(&members),
            Ok(Package {
                control: member(Compression::Xz, CONTROL),
                data: member(Compression::Xz, DATA),
            })
        );
    }

    #[test]
    fn every_compression_dpkg_reads_is_named() {
        for (suffix, compression, of_control) in [
            ("", Compression::None, true),
            (".gz", Compression::Gzip, true),
            (".xz", Compression::Xz, true),
            (".zst", Compression::Zstd, true),
            (".bz2", Compression::Bzip2, false),
            (".lzma", Compression::Lzma, false),
        ] {
            let data = format!("data.tar{suffix}");
            let package: [(&[u8], &[u8]); 3] = [
                (b"debian-binary", FORMAT),
                (b"control.tar", CONTROL),
                (data.as_bytes(), DATA),
            ];
            assert_eq!(
                read(&package).map(|read| read.data.compression),
                Ok(compression)
            );
            let control = format!("control.tar{suffix}");
            let package: [(&[u8], &[u8]); 3] = [
                (b"debian-binary", FORMAT),
                (control.as_bytes(), CONTROL),
                (b"data.tar", DATA),
            ];
            let read = read(&package).map(|read| read.control.compression);
            if of_control {
                assert_eq!(read, Ok(compression), "{control}");
            } else {
                assert_eq!(
                    read,
                    Err(Error::Member {
                        expected: "control.tar",
                        found: control.clone()
                    }),
                    "{control}"
                );
            }
        }
    }

    #[test]
    fn a_later_minor_version_and_members_to_pass_over_are_read() {
        let members: [(&[u8], &[u8]); 6] = [
            (b"debian-binary", b"2.1\nmore\n"),
            (b"_signature", b"x"),
            (b"control.tar.gz", CONTROL),
            (b"_other", b"y"),
            (b"data.tar", DATA),
            (b"anything", b"z"),
        ];
        assert_eq!(
            read(&members),
            Ok(Package {
                control: member(Compression::Gzip, CONTROL),
                data: member(Compression::None, DATA),
            })
        );
    }

    #[test]
    fn members_not_laid_out_as_deb5_says_are_refused() {
        let found = |expected, found: &str| Error::Member {
            expected,
            found: found.to_owned(),
        };
        for (members, refused) in [
            (vec![], Error::Missing("debian-binary")),
            (vec![(&b"control.tar"[..], CONTROL)], Error::NoFormat),
            (
                vec![(&b"debian-binary"[..], &b"3.0\n"[..])],
                Error::Format("3.0".to_owned()),
            ),
            (
                vec![(&b"debian-binary"[..], &b"2\n"[..])],
                Error::Format("2".to_owned()),
            ),
            (
                vec![(&b"debian-binary"[..], FORMAT)],
                Error::Missing("control.tar"),
            ),
            (
                vec![(&b"debian-binary"[..], FORMAT), (&b"data.tar"[..], DATA)],
                found("control.tar", "data.tar"),
            ),
            (
                vec![
                    (&b"debian-binary"[..], FORMAT),
                    (&b"control.tar"[..], CONTROL),
                ],
                Error::Missing("data.tar"),
            ),
            (
                vec![
                    (&b"debian-binary"[..], FORMAT),
                    (&b"control.tar"[..], CONTROL),
                    (&b"data.tar.lz4"[..], DATA),
                ],
                found("data.tar", "data.tar.lz4"),
            ),
        ] {
            assert_eq!(read(&members), Err(refused));
        }
    }

    #[test]
    fn a_package_s_members_are_written_in_deb5_s_order_and_read_back() {
        let package = Package {
            control: member(Compression::None, CONTROL),
            data: member(Compression::Zstd, DATA),
        };
        let written = members(&package);
        let names: Vec<&str> = written.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["debian-binary", "control.tar", "data.tar.zst"]);
        let again: Vec<(&[u8], &[u8])> = written
            .iter()
            .map(|(name, contents)| (name.as_bytes(), *contents))
            .collect();
        assert_eq!(read(&again), Ok(package));
    }
}
