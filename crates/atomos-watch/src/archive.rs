// SPDX-License-Identifier: Apache-2.0

//! An upstream's archive, read in memory by atomos's own tar reader
//! ([decision 0135](../../../docs/decisions/0135-tar-and-zip-are-atomos-s-own.md)):
//! a crate's `.crate`, as crates.io serves it -- a gzip of a tar of the
//! crate's files below its one directory, `<name>-<version>/` -- and an
//! archive `git archive` writes of a revision, a tar of the files asked at
//! their paths from the repository's root. Nothing of either is written to
//! disk, so no member's name ever becomes a path of the machine that reads
//! it; the watch takes the files it reads by their paths and bytes alone.
//!
//! The bytes are a foreign party's, so the reading is bounded and fenced
//! ([decision 0114](../../../docs/decisions/0114-the-archive-manager-reads-archives-in-rust.md),
//! roadmap M24.101):
//!
//! - **by construction**, within [`LIMITS`]: the count of members, a
//!   member's name, a member's size, all the files together, and a
//!   `.crate`'s expansion per byte of its gzip, which the one bounded
//!   decoder holds the gzip to ([`atomos_archive_decoder`]) before the tar
//!   reader holds the members ([`atomos_archive_read::tar`]); a member past
//!   a bound refuses the whole archive with the bound named, and a member
//!   declaring more bytes than the archive can hold is refused before any
//!   byte of it is held. A `.crate`'s gzip is read to its end, so that its
//!   CRC-32 and length are checked and nothing follows it: bytes the tar
//!   never reaches neither pass unchecked nor widen the ratio's bound;
//! - **by kind**: a regular file is read -- a contiguous one, which every
//!   reader takes for one, among them, but none stored sparse, whose holes
//!   no byte of the archive holds and which neither Cargo nor `git
//!   archive` writes -- and a directory is structure, its name checked and
//!   nothing else held; a link, symbolic or hard, a device, a FIFO and any
//!   other kind refuse the archive with the member's name and kind. A pax
//!   global header is structure where its records are `comment` alone, the
//!   commit's name `git archive` writes in it; a global header with any
//!   other record is a default an extractor applies to every member after
//!   it, and refuses the archive, as the reader's one rule for every
//!   reader says ([`atomos_archive_read::tar::Member::applied_global_record`]);
//! - **by name**: every member's name is read once by the one checked name
//!   of an archive's member ([`atomos_archive::name`], decision 0135 §7) in
//!   the canonical form `git archive` and Cargo write -- below the crate's
//!   one directory for a `.crate`, from the root for a revision's archive
//!   -- and as text, the form the watch's paths take; a name the one
//!   checked name refuses, or that is no UTF-8, refuses the archive, as a
//!   path named twice, or as a file and as a folder, does, by the one set
//!   of an archive's paths ([`atomos_archive::name::Paths`]).

use std::collections::BTreeMap;
use std::io::Read;

use atomos_archive::name::{Bounds, Form, NAME_BYTES, Name, Paths, Refusal};
use atomos_archive::tar::Kind;
use atomos_archive_decoder::{self as decoder, Decoder};
use atomos_archive_methods::Gzip;
use atomos_archive_read::limits::Limits;
use atomos_archive_read::tar::{self, Reader};

use super::feeds::MAX_FEED;

/// The most members an archive the watch reads may hold: 65,536, past
/// every crate's -- the most of the 343 `.crate` files a build VM's
/// registry held on 2026-12-30, `font-awesome-as-a-crate` 0.3.1's, holds
/// 2,027 -- thirty-two times over.
pub const MEMBERS: usize = 1 << 16;

/// The most bytes an archive's files may be together, and a `.crate`'s
/// gzip may decode to: 512 MiB, past the largest crate of the same 343,
/// `windows-sys` 0.48.0's 30 MB, sixteen times over.
pub const EXPANDED_BYTES: u64 = 512 << 20;

/// The most a `.crate` may expand per byte of its gzip: sixty-four, three
/// times the most of the same 343, `tracing` 0.1.44's 21.4, and far below
/// deflate's own 1,032, which a crafted stream of zeros reaches.
pub const RATIO: u64 = 64;

/// The most bytes one structure of a tar's metadata may have, read whole:
/// a pax header holds a name and a link's target within [`NAME_BYTES`]
/// each, and a few short records beside them.
const METADATA_BYTES: u64 = 64 << 10;

/// The memory gzip's decoder takes: deflate's window of 32 KiB, which no
/// stream raises.
const WINDOW: u64 = 32 << 10;

/// What an archive may make the watch count, hold and hand on: one set of
/// bounds, each named for what it holds above.
pub const LIMITS: Limits = Limits {
    entries: MEMBERS,
    // A member's name within the one checked name's own bound, Linux's
    // `PATH_MAX`: the most of the same 343 crates is 124 bytes.
    name_bytes: NAME_BYTES,
    metadata_bytes: METADATA_BYTES,
    // A member is no larger than a feed the watch reads: the largest of
    // the same 343 crates, `windows_i686_gnu` 0.48.5's library, is 12.6 MB.
    entry_bytes: MAX_FEED as u64,
    expanded_bytes: EXPANDED_BYTES,
    ratio: RATIO,
    memory: WINDOW,
    // An archive is one file: tar spans no volumes.
    volumes: 1,
};

/// How an upstream's archive is packed, and where its files lie in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packing<'a> {
    /// A crate's `.crate`: a gzip of a tar, every file below the crate's
    /// one directory.
    Crate {
        /// That directory, `<name>-<version>`.
        top: &'a str,
    },
    /// What `git archive --format=tar` writes of a revision: a tar, every
    /// file at its path from the repository's root.
    Tree,
}

/// What an archive holds: each regular file's bytes by its path, below the
/// crate's one directory for a `.crate`, from the root for a revision's
/// archive.
pub type Contents = BTreeMap<String, Vec<u8>>;

atomos_error::error! {
    /// Why an upstream's archive is not read: each refusal names the member,
    /// the kind or the bound that refused it.
    #[derive(Debug)]
    pub enum Error {
        /// The `.crate`'s gzip expands past its ratio.
        #[error("its gzip expands to more than {ratio} times its {compressed} bytes")]
        Ratio {
            /// What the gzip is.
            compressed: u64,
            /// The most it may expand per byte.
            ratio: u64,
        },
        /// The bounded decoder refused the gzip around the tar: it decodes past
        /// [`EXPANDED_BYTES`], is no gzip, or is followed by other bytes.
        #[error("its gzip is refused")]
        Compression(#[source] decoder::Error),
        /// The tar does not read, or holds more than a bound of [`LIMITS`].
        #[error("its tar does not read")]
        Tar(#[source] tar::Error),
        /// The crate's directory, as asked, is no name a member may have.
        #[error("the crate's directory {top} is no name a member may have")]
        Top {
            /// The directory, as asked.
            top: String,
            /// Why it is none.
            #[source]
            refusal: Refusal,
        },
        /// A member's name is no path of a file of the archive.
        #[error("its member {name} is named as no file of it can be")]
        Name {
            /// The member, as a person reads its name.
            name: String,
            /// Why its name is none.
            #[source]
            refusal: Refusal,
        },
        /// A member's name is no UTF-8.
        #[error("its member {name} is named in bytes that are no UTF-8")]
        NotText {
            /// The member, a byte that is not UTF-8 shown as the replacement
            /// character.
            name: String,
        },
        /// A member that is no regular file, directory or global header.
        #[error("its member {name} is a {kind}, and the watch reads regular files alone")]
        Kind {
            /// The member.
            name: String,
            /// Its kind.
            kind: Kind,
        },
        /// A regular file stored sparse, its holes in no byte of the archive.
        #[error(
            "its member {name} is stored sparse, its holes in no byte of the archive, as neither \
             Cargo nor git archive stores a file"
        )]
        Sparse {
            /// The member.
            name: String,
        },
        /// A global header with a record other than the commit's name.
        #[error(
            "its global header holds the record {keyword}, which an extractor applies to every member \
             after it"
        )]
        Global {
            /// The record's keyword.
            keyword: String,
        },
        /// A member declaring more bytes than the archive can hold.
        #[error("its member {name} declares {size} bytes, more than the {most} the archive can hold")]
        Declared {
            /// The member.
            name: String,
            /// The size its header declares.
            size: u64,
            /// The most the archive's bytes can hold of it.
            most: u64,
        },
        /// A path named twice, or as a file and as a folder.
        #[error("{path} is named twice in it, or as a file and as a folder")]
        Twice {
            /// The path, below the crate's directory or from the root.
            path: String,
        },
    }
}

/// The files of `archive`, packed as `packing` says, within [`LIMITS`]:
/// every regular file by its path, nothing written anywhere.
///
/// # Errors
///
/// [`Error`]: a gzip or a tar that does not read, a bound passed, a member
/// that is no regular file or directory or is stored sparse, a global
/// header with a record other than the commit's name, a name the one
/// checked name refuses or that is no UTF-8, a path named twice or as a
/// file and as a folder.
pub fn read(archive: &[u8], packing: Packing<'_>) -> Result<Contents, Error> {
    within(archive, packing, LIMITS)
}

/// [`read`] within `limits`.
fn within(archive: &[u8], packing: Packing<'_>, limits: Limits) -> Result<Contents, Error> {
    let stored = archive.len() as u64;
    match packing {
        Packing::Crate { top } => {
            let top = Name::read(top.as_bytes(), Form::Canonical, Bounds::default()).map_err(
                |refusal| Error::Top {
                    top: top.to_owned(),
                    refusal,
                },
            )?;
            // The gzip decodes to its ratio's bound or the files' whole
            // bound, whichever is less: what the tar it holds can hold.
            let by_ratio = stored.saturating_mul(limits.ratio);
            let most = by_ratio.min(limits.expanded_bytes);
            let bounds = decoder::Bounds {
                expanded_bytes: most,
                memory_bytes: limits.memory,
            };
            let mut gzip = Decoder::new(Gzip::default(), archive, bounds);
            files(Reader::bounded(&mut gzip, limits), Some(top), most)
                .and_then(|contents| drained(&mut gzip).map(|()| contents))
                .map_err(|error| match error {
                    Error::Compression(decoder::Error::Expanded { limit, .. })
                        if limit == by_ratio =>
                    {
                        Error::Ratio {
                            compressed: stored,
                            ratio: limits.ratio,
                        }
                    }
                    other => other,
                })
        }
        Packing::Tree => files(Reader::bounded(archive, limits), None, stored),
    }
}

/// The regular files `reader` reads, each named below `top` where there is
/// one and from the root otherwise; none declaring more than `most` bytes,
/// what the archive can hold.
fn files<R: Read>(
    mut reader: Reader<R>,
    mut top: Option<Name>,
    most: u64,
) -> Result<Contents, Error> {
    let mut contents = Contents::new();
    let mut paths = Paths::default();
    while let Some(member) = reader.next_member().map_err(untarred)? {
        let shown = String::from_utf8_lossy(&member.name).into_owned();
        let file = match member.kind {
            Kind::GlobalHeader => {
                if let Some(keyword) = member.applied_global_record() {
                    return Err(Error::Global {
                        keyword: keyword.to_owned(),
                    });
                }
                continue;
            }
            // Structure: its name is checked as every member's, and
            // nothing of it is held but its path.
            Kind::Directory => false,
            Kind::Regular | Kind::Contiguous if member.sparse => {
                return Err(Error::Sparse { name: shown });
            }
            Kind::Regular | Kind::Contiguous => true,
            kind => return Err(Error::Kind { name: shown, kind }),
        };
        let path = checked(&member.name, &shown, &mut top)?;
        if file && path.is_root() {
            // A file named as the crate's directory itself: nothing is
            // left of its name below it.
            return Err(Error::Name {
                name: shown,
                refusal: Refusal::Empty,
            });
        }
        let Some(text) = path.text().map(str::to_owned) else {
            return Err(Error::NotText { name: shown });
        };
        if !file {
            paths.folder(path);
            continue;
        }
        if member.size > most {
            return Err(Error::Declared {
                name: shown,
                size: member.size,
                most,
            });
        }
        let bytes = reader.contents(member.size).map_err(untarred)?;
        if !paths.file(path) {
            return Err(Error::Twice { path: text });
        }
        contents.insert(text, bytes);
    }
    if let Some(path) = paths.clash() {
        return Err(Error::Twice {
            path: path.to_string(),
        });
    }
    Ok(contents)
}

/// The name `raw`, shown as `shown`, read by the one checked name: below
/// `top` where there is one, from the root otherwise.
fn checked(raw: &[u8], shown: &str, top: &mut Option<Name>) -> Result<Name, Error> {
    let read = if top.is_some() {
        Name::read_below_top(raw, top)
    } else {
        Name::read(raw, Form::Canonical, Bounds::default())
    };
    read.map_err(|refusal| Error::Name {
        name: shown.to_owned(),
        refusal,
    })
}

/// `stream` read to its end past the tar's -- a gzip's CRC-32 and length
/// checked, and no byte after it -- and nothing of it kept. Any failure to
/// read it refuses the archive: the decoder's own refusal where it gave
/// one, the failure itself otherwise, never a pass.
fn drained(mut stream: impl Read) -> Result<(), Error> {
    std::io::copy(&mut stream, &mut std::io::sink())
        .map(|_| ())
        .map_err(|error| untarred(tar::Error::Read(error)))
}

/// `error` of the tar reader, as the watch says it: the gzip decoder's own
/// refusal where the stream beneath the tar was refused.
fn untarred(error: tar::Error) -> Error {
    if let tar::Error::Read(source) = &error
        && let Some(refused) = decoder::Error::of(source)
    {
        return Error::Compression(refused.clone());
    }
    Error::Tar(error)
}

#[cfg(test)]
pub(super) mod tests {
    //! The watch's reading of an upstream's archive, against archives the
    //! workspace's tar writer writes and its one encoder compresses -- and,
    //! where the writer refuses to write what a hostile archive holds, its
    //! header's bytes rewritten: each bound, kind and name refused by what
    //! it broke, and what a crate and a revision's archive hold read whole.

    use std::io::Write as _;
    use std::ops::Range;

    use atomos_archive::name::Refusal;
    use atomos_archive::tar::layout::{BLOCK, CHECKSUM, FLAG, GNU, MAGIC, REAL_SIZE, SIZE, SPARSE};
    use atomos_archive::tar::{Format, Header, Kind, Writer};
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;
    use atomos_archive_read::limits::Limits;
    use proptest::prelude::*;

    use super::{
        Contents, EXPANDED_BYTES, Error, LIMITS, MEMBERS, Packing, RATIO, drained, read, within,
    };

    /// The crate the tests read, and its one directory.
    const TOP: &str = "lib-1.0.0";

    /// The crate's packing.
    const CRATE: Packing<'static> = Packing::Crate { top: TOP };

    /// The commit's name `git archive` writes in its global header.
    const COMMENT: &[u8] = b"52 comment=21db70be62061aceded28ef1aa62606fde934463\n";

    /// A tar of `members`, each a header and its data, as the workspace's
    /// writer writes it.
    pub(crate) fn tar(members: &[(Header<'_>, &[u8])]) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), Format::Pax);
        for (header, data) in members {
            let mut data = *data;
            writer.put(header, &mut data).expect("written");
        }
        writer.finish().expect("finished")
    }

    /// `bytes` compressed by gzip by the workspace's one encoder, as
    /// crates.io serves a `.crate`.
    pub(crate) fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
        encoder.write_all(bytes).expect("written");
        encoder.finish().expect("compressed")
    }

    /// A regular file named `name` holding `data`.
    pub(crate) fn file<'a>(name: &'a str, data: &'a [u8]) -> (Header<'a>, &'a [u8]) {
        (Header::file(name.as_bytes(), data.len() as u64), data)
    }

    /// `tar` with the field `field` of the header block at `at` written as
    /// `value`, and that header's checksum summed anew, as POSIX sums it:
    /// what a hostile archive holds that the writer refuses to write.
    fn rewritten(mut tar: Vec<u8>, at: usize, field: Range<usize>, value: &[u8]) -> Vec<u8> {
        let header = &mut tar[at..at + BLOCK];
        header[field.start..field.start + value.len()].copy_from_slice(value);
        header[CHECKSUM].fill(b' ');
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[CHECKSUM].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        tar
    }

    /// `tar` whose first member is a global pax header holding `records`:
    /// a file of them, its type flag rewritten to `g`.
    fn with_global(records: &[u8], tar: &[u8]) -> Vec<u8> {
        let global = self::tar(&[(
            Header::file(b"pax_global_header", records.len() as u64),
            records,
        )]);
        let mut out = rewritten(global, 0, FLAG..FLAG + 1, b"g");
        // The archive's end the writer wrote after it goes.
        out.truncate(BLOCK + records.len().next_multiple_of(BLOCK));
        out.extend_from_slice(tar);
        out
    }

    /// What `read` said of `archive`, as a person reads it.
    fn refused(archive: &[u8], packing: Packing<'_>) -> String {
        atomos_error::said(&read(archive, packing).expect_err("refused"))
    }

    /// What `within` said of `archive` under `limits`, as a person reads
    /// it.
    fn refused_within(archive: &[u8], packing: Packing<'_>, limits: Limits) -> String {
        atomos_error::said(&within(archive, packing, limits).expect_err("refused"))
    }

    /// That `read` refused as `expected`, field for field: an error holds a
    /// cause no `==` compares, so both are compared as `Debug` writes them.
    fn assert_refused_as(read: &Result<Contents, Error>, expected: &Error) {
        let found = read.as_ref().expect_err("refused");
        assert_eq!(format!("{found:?}"), format!("{expected:?}"));
    }

    /// That `said` says `part`; where it does not, the whole of it is shown.
    fn assert_says(said: &str, part: &str) {
        assert!(said.contains(part), "{said}");
    }

    /// Verifies: REQ-DEP-289. Technique: scenario. Oracle: specification.
    ///
    /// A crate as Cargo packs it, gzip over tar, its files below its one
    /// directory, the directory's own member among them; and a revision's
    /// archive as `git archive` writes one, its commit's name in a global
    /// header, its directories and files at their paths from the root, a
    /// name past ustar's fields in a pax record and a contiguous file --
    /// each read whole to the paths and bytes written.
    #[test]
    fn a_crate_and_a_revision_s_archive_are_read_whole_to_their_files() {
        let long = format!("src/{}.rs", "d".repeat(120));
        let files: Contents = [
            ("Cargo.toml".to_owned(), b"[package]\n".to_vec()),
            ("src/lib.rs".to_owned(), b"fn a() {}\n".to_vec()),
            (long.clone(), b"deep".to_vec()),
            ("empty".to_owned(), Vec::new()),
        ]
        .into();
        let below: Vec<(String, &[u8])> = files
            .iter()
            .map(|(path, bytes)| (format!("{TOP}/{path}"), bytes.as_slice()))
            .collect();
        let mut packed = vec![
            (Header::directory(b"lib-1.0.0/"), b"".as_slice()),
            (Header::directory(b"lib-1.0.0/src/"), b"".as_slice()),
        ];
        packed.extend(below.iter().map(|(path, bytes)| file(path, bytes)));
        assert_eq!(read(&gzip(&tar(&packed)), CRATE).expect("read"), files);
        let contiguous = Header {
            kind: Kind::Contiguous,
            ..Header::file(b"empty", 0)
        };
        let revision = with_global(
            COMMENT,
            &tar(&[
                file("Cargo.toml", b"[package]\n"),
                (Header::directory(b"src/"), b""),
                file("src/lib.rs", b"fn a() {}\n"),
                file(&long, b"deep"),
                (contiguous, b""),
            ]),
        );
        assert_eq!(read(&revision, Packing::Tree).expect("read"), files);
        // An empty archive holds no files.
        assert_eq!(
            read(&tar(&[]), Packing::Tree).expect("read"),
            Contents::new()
        );
    }

    /// Verifies: REQ-DEP-289. Technique: partition. Oracle: specification.
    ///
    /// One member of each kind but a regular file and a directory -- a
    /// link out of the tree, symbolic to `/etc/hostname` and hard to a file
    /// outside the crate's directory; a FIFO, a device, a kind no format
    /// defines -- and a regular file stored sparse, each refusing the
    /// archive with its name and its kind (decision 0135; the brief:
    /// regular files alone).
    #[test]
    fn a_link_a_device_or_any_other_kind_refuses_the_archive_by_its_name_and_kind() {
        let fifo = Header {
            kind: Kind::Fifo,
            ..Header::file(b"lib-1.0.0/fifo", 0)
        };
        let device = Header {
            kind: Kind::CharacterDevice,
            device: (1, 3),
            ..Header::file(b"lib-1.0.0/null", 0)
        };
        for (header, said) in [
            (
                Header::symlink(b"lib-1.0.0/hostname", b"/etc/hostname"),
                "lib-1.0.0/hostname is a symbolic link",
            ),
            (
                Header::hard_link(b"lib-1.0.0/passwd", b"../../etc/passwd"),
                "lib-1.0.0/passwd is a hard link",
            ),
            (fifo, "lib-1.0.0/fifo is a FIFO"),
            (device, "lib-1.0.0/null is a character device"),
        ] {
            let archive = gzip(&tar(&[file("lib-1.0.0/a", b"a"), (header, b"")]));
            let why = refused(&archive, CRATE);
            assert!(why.contains(said), "{why}");
            assert!(why.contains("the watch reads regular files alone"), "{why}");
        }
        // A flag no format defines: GNU's dump directory, written as a file
        // and its flag rewritten.
        let dump = rewritten(tar(&[file("d", b"")]), 0, FLAG..FLAG + 1, b"D");
        assert_eq!(
            refused(&dump, Packing::Tree),
            "its member d is a member of the type flag `D`, and the watch reads regular files \
             alone"
        );
        // GNU's sparse file, its map one segment of the one byte stored and
        // the rest of its 512 bytes a hole.
        let fields: [(Range<usize>, &[u8]); 4] = [
            (MAGIC, GNU),
            (FLAG..FLAG + 1, b"S"),
            (REAL_SIZE, b"00000001000\0"),
            // One entry: its offset, nought, and its length, one byte,
            // each twelve bytes ending in a zero byte.
            (SPARSE, b"00000000000\x0000000000001\x00"),
        ];
        let sparse = fields
            .into_iter()
            .fold(tar(&[file("lib-1.0.0/s", b"x")]), |tar, (field, value)| {
                rewritten(tar, 0, field, value)
            });
        assert_eq!(
            refused(&gzip(&sparse), CRATE),
            "its member lib-1.0.0/s is stored sparse, its holes in no byte of the archive, as \
             neither Cargo nor git archive stores a file"
        );
    }

    /// Verifies: REQ-DEP-289. Technique: partition. Oracle: specification.
    ///
    /// Names that climb out of the crate's directory or the root (`../x`,
    /// `a/../../x`), an absolute one, one with an empty or a `.` part, one
    /// outside the crate's directory, a file named as that directory
    /// itself, a directory that climbs out, a name and a directory's name
    /// that are no UTF-8 -- each refusing the archive with the name and
    /// why, by the one checked name (decision 0135 §7: `atomos_archive::name`'s
    /// refusals).
    #[test]
    fn a_name_the_one_checked_name_refuses_refuses_the_archive() {
        for (name, refusal) in [
            ("../x", Refusal::Parent),
            ("lib-1.0.0/a/../../x", Refusal::Parent),
            ("/etc/x", Refusal::Absolute),
            ("lib-1.0.0/a//b", Refusal::NonCanonical),
            ("lib-1.0.0/./b", Refusal::NonCanonical),
            ("other-1.0.0/a", Refusal::Outside),
            ("lib-1.0.0", Refusal::Empty),
        ] {
            let archive = gzip(&tar(&[file(name, b"x")]));
            let name = name.to_owned();
            assert_refused_as(&read(&archive, CRATE), &Error::Name { name, refusal });
        }
        // A directory's name is checked as a file's.
        let climbing = tar(&[(Header::directory(b"a/../../"), b"")]);
        assert!(refused(&climbing, Packing::Tree).contains("a/../../ is named as no file"));
        for header in [
            Header::file("a/\u{fffd}".as_bytes(), 0),
            Header::directory("a/\u{fffd}/".as_bytes()),
        ] {
            let odd = rewritten(tar(&[(header, b"")]), 0, 2..5, b"\xff\0\0");
            assert_eq!(
                refused(&odd, Packing::Tree),
                "its member a/\u{fffd} is named in bytes that are no UTF-8"
            );
        }
        // The crate's directory as asked is held to the same name.
        assert_eq!(
            refused(&gzip(&tar(&[])), Packing::Crate { top: "../lib" }),
            "the crate's directory ../lib is no name a member may have: a component is `..`, \
             which climbs out of the archive's root"
        );
    }

    /// Verifies: REQ-DEP-289. Technique: boundary. Oracle: specification.
    ///
    /// A header declaring 2^40 bytes in an archive of a few kilobytes, past
    /// a member's bound; one declaring as many bytes as the archive has,
    /// and one byte more, in a revision's archive and a crate; a member at
    /// its bound and one byte past it; files together at their bound and
    /// one byte past it; as many members as the bound and one more -- each
    /// past a bound refused, the bound named ([`LIMITS`]), before any byte
    /// of it is held.
    #[test]
    fn a_member_past_a_bound_or_past_what_the_archive_holds_refuses_it() {
        let small = tar(&[file("a", b"x")]);
        // 2^40 bytes, written in base 256 as GNU tar writes a size past
        // ustar's octal digits.
        let mut huge = [0_u8; 12];
        huge[0] = 0x80;
        huge[4..].copy_from_slice(&(1_u64 << 40).to_be_bytes());
        let why = refused(&rewritten(small.clone(), 0, SIZE, &huge), Packing::Tree);
        assert_says(&why, "larger than the 67108864 bytes they may be");
        // As many as the archive has: no refusal of the size, and the
        // archive ends inside the member; one more, refused as declared.
        let sized = |size: usize| format!("{size:011o}\0").into_bytes();
        let whole = small.len();
        let why = refused(
            &rewritten(small.clone(), 0, SIZE, &sized(whole)),
            Packing::Tree,
        );
        assert_says(&why, "ends in the middle of a member's data");
        let declared = read(
            &rewritten(small.clone(), 0, SIZE, &sized(whole + 1)),
            Packing::Tree,
        );
        let (name, size, most) = ("a".to_owned(), 2049, 2048);
        assert_refused_as(&declared, &Error::Declared { name, size, most });
        let below = tar(&[file("lib-1.0.0/a", b"x")]);
        let crate_mebibyte = gzip(&rewritten(below, 0, SIZE, &sized(1 << 20)));
        assert!(matches!(
            read(&crate_mebibyte, CRATE),
            Err(Error::Declared {
                size: 1_048_576,
                ..
            })
        ));
        // A member at its bound is read; one byte past it, refused.
        let tight = Limits {
            entry_bytes: 4,
            ..LIMITS
        };
        assert!(within(&tar(&[file("a", b"four")]), Packing::Tree, tight).is_ok());
        let why = refused_within(&tar(&[file("a", b"fives")]), Packing::Tree, tight);
        assert!(why.contains("larger than the 4 bytes they may be"), "{why}");
        // Files together at their bound, and one byte past it.
        let together = Limits {
            expanded_bytes: 6,
            ..LIMITS
        };
        let pair = |second: &'static [u8]| tar(&[file("a", b"abc"), file("b", second)]);
        assert!(within(&pair(b"abc"), Packing::Tree, together).is_ok());
        let why = refused_within(&pair(b"abcd"), Packing::Tree, together);
        assert!(why.contains("larger than the 6 bytes they may be"), "{why}");
        // As many members as the bound, and one more.
        let names: Vec<String> = (0..=MEMBERS).map(|number| format!("{number}")).collect();
        let many: Vec<(_, &[u8])> = names.iter().map(|name| file(name, b"")).collect();
        let why = refused(&tar(&many), Packing::Tree);
        assert_says(&why, "more than the 65536 members it may hold");
        assert_eq!(
            read(&tar(&many[..MEMBERS]), Packing::Tree)
                .ok()
                .map(|files| files.len()),
            Some(MEMBERS)
        );
    }

    /// Verifies: REQ-DEP-289. Technique: boundary, fault-injection. Oracle: specification.
    ///
    /// A gzip of zeros, which expands a thousandfold, past [`RATIO`]; a
    /// crate at the least ratio that holds it and one below; at
    /// [`EXPANDED_BYTES`]'s place exactly as long as it decodes and one
    /// byte shorter; with bytes after its end, with a CRC-32 that is not
    /// its own, and no gzip at all; a revision's archive that is no tar --
    /// each past a bound or damaged refusing the archive by what refused it
    /// (the one bounded decoder's refusals).
    #[test]
    fn a_gzip_past_its_ratio_or_its_bound_or_damaged_refuses_the_crate() {
        // A mebibyte of zeros in files of 4 KiB each, none declaring more
        // than the ratio lets the archive hold.
        let zeros = vec![0_u8; 4 << 10];
        let names: Vec<String> = (0..256)
            .map(|number| format!("lib-1.0.0/{number}"))
            .collect();
        let bomb: Vec<(_, &[u8])> = names.iter().map(|name| file(name, &zeros)).collect();
        let bomb = gzip(&tar(&bomb));
        assert!(bomb.len() as u64 * RATIO < 1 << 20, "{}", bomb.len());
        assert_eq!(
            refused(&bomb, CRATE),
            format!(
                "its gzip expands to more than {RATIO} times its {} bytes",
                bomb.len()
            )
        );
        // The least ratio that holds a crate, and one below it.
        let unpacked = tar(&[file("lib-1.0.0/a", b"a"), file("lib-1.0.0/b", b"b")]);
        let text = gzip(&unpacked);
        let (decoded, stored) = (unpacked.len() as u64, text.len() as u64);
        let least = decoded.div_ceil(stored);
        let at = Limits {
            ratio: least,
            ..LIMITS
        };
        assert_eq!(
            within(&text, CRATE, at).ok().map(|files| files.len()),
            Some(2)
        );
        let below = Limits {
            ratio: least - 1,
            ..LIMITS
        };
        assert!(matches!(
            within(&text, CRATE, below),
            Err(Error::Ratio { compressed, ratio }) if (compressed, ratio) == (stored, least - 1)
        ));
        // The whole bound exactly as long as the gzip decodes, and one
        // byte shorter: the decoder's refusal.
        let whole = |expanded_bytes| Limits {
            expanded_bytes,
            ..LIMITS
        };
        assert!(within(&text, CRATE, whole(decoded)).is_ok());
        let short = refused_within(&text, CRATE, whole(decoded - 1));
        let limit = decoded - 1;
        assert_eq!(
            short,
            format!(
                "its gzip is refused: the gzip stream decodes to more than the {limit} bytes it may"
            )
        );
        assert_eq!(EXPANDED_BYTES, LIMITS.expanded_bytes);
        // Bytes after the gzip's end, and a CRC-32 that is not its own: the
        // gzip read to its end refuses both.
        let mut trailing = text.clone();
        trailing.extend_from_slice(b"junk");
        let mut damaged = text.clone();
        let crc = damaged.len() - 8;
        damaged[crc] ^= 1;
        for (bytes, what) in [(&trailing, "bytes after it"), (&damaged, "its CRC-32")] {
            let why = refused(bytes, CRATE);
            assert_says(
                &format!("{what}: {why}"),
                ": its gzip is refused: the gzip stream",
            );
        }
        let said = refused(b"no archive", CRATE);
        assert!(said.contains("its gzip is refused"), "{said}");
        let said = refused(b"no archive", Packing::Tree);
        assert!(said.contains("its tar does not read"), "{said}");
    }

    /// Verifies: REQ-DEP-289. Technique: fault-injection. Oracle: specification.
    ///
    /// What follows the tar, read to its end, passes where it reads; a
    /// failure to read it refuses the archive, never passes it -- the
    /// decoder's own refusal as that refusal, any other failure as itself
    /// (decision 0147: no silent pass).
    #[test]
    fn a_stream_past_the_tar_that_fails_to_read_refuses_the_archive() {
        /// A stream whose every read fails as its function says.
        struct Failing(fn() -> std::io::Error);
        impl std::io::Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err((self.0)())
            }
        }
        assert!(drained(&b"after the tar"[..]).is_ok());
        let gone = drained(Failing(|| std::io::Error::other("the disk is gone")));
        let said = atomos_error::said(&gone.expect_err("refused"));
        assert_eq!(
            said,
            "its tar does not read: the tar archive could not be read: the disk is gone"
        );
        let refused = drained(Failing(|| {
            atomos_archive_decoder::Error::Expanded {
                encoding: atomos_archive_decoder::Encoding::Gzip,
                limit: 7,
            }
            .into()
        }));
        let said = atomos_error::said(&refused.expect_err("refused"));
        assert_eq!(
            said,
            "its gzip is refused: the gzip stream decodes to more than the 7 bytes it may"
        );
    }

    /// Verifies: REQ-DEP-289. Technique: partition. Oracle: specification.
    ///
    /// A global header of the commit's name alone, read past; one with a
    /// `path` record, and one with the comment and a `size` beside it, each
    /// refusing the archive by the record (`git archive`'s `archive-tar.c`
    /// writes a `comment` alone); a path named twice, and one named as a
    /// file and as a folder -- below another file, or a directory's own
    /// path, or above a directory -- each refusing it by the path.
    #[test]
    fn a_global_header_of_more_than_the_commit_s_name_or_a_path_twice_refuses_it() {
        let files = tar(&[file("a", b"a")]);
        assert!(read(&with_global(COMMENT, &files), Packing::Tree).is_ok());
        for (records, keyword) in [
            (&b"10 path=x\n"[..], "path"),
            (
                b"52 comment=21db70be62061aceded28ef1aa62606fde934463\n11 size=99\n",
                "size",
            ),
        ] {
            let read = read(&with_global(records, &files), Packing::Tree);
            let keyword = keyword.to_owned();
            assert_refused_as(&read, &Error::Global { keyword });
        }
        let twice = gzip(&tar(&[
            file("lib-1.0.0/a", b"1"),
            file("lib-1.0.0/a", b"2"),
        ]));
        assert_eq!(
            refused(&twice, CRATE),
            "a is named twice in it, or as a file and as a folder"
        );
        for clashing in [
            tar(&[file("a", b"1"), file("a-b", b"2"), file("a/b", b"3")]),
            tar(&[file("a", b"1"), (Header::directory(b"a/"), b"")]),
            tar(&[(Header::directory(b"a/b/"), b""), file("a", b"1")]),
        ] {
            let read = read(&clashing, Packing::Tree);
            assert_refused_as(
                &read,
                &Error::Twice {
                    path: "a".to_owned(),
                },
            );
        }
    }

    /// A path of one to three parts, each of any characters but `/` and the
    /// zero byte -- past ustar's hundred bytes and beyond ASCII too --
    /// never `.` or `..`.
    fn path() -> impl Strategy<Value = String> {
        proptest::collection::vec("[^/\u{0}]{1,40}", 1..=3)
            .prop_filter("no part is . or ..", |parts| {
                parts.iter().all(|part| part != "." && part != "..")
            })
            .prop_map(|parts| parts.join("/"))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-DEP-289. Technique: property. Oracle: relation.
        ///
        /// Any files within the bounds, no path a folder of another,
        /// written by the workspace's tar writer below the crate's
        /// directory and gzipped, and at the root as a revision's archive:
        /// reading them back gives the files written, in either packing (a
        /// round trip).
        #[test]
        fn what_the_writer_writes_of_files_within_the_bounds_reads_back_as_them(
            files in proptest::collection::btree_map(
                path(),
                proptest::collection::vec(any::<u8>(), 0..600),
                0..12,
            )
            .prop_filter("no path is a folder of another", |files| {
                files.keys().all(|path| {
                    files.keys().all(|other| !other.starts_with(&format!("{path}/")))
                })
            })
        ) {
            let below: Vec<(String, &[u8])> = files
                .iter()
                .map(|(path, bytes)| (format!("{TOP}/{path}"), bytes.as_slice()))
                .collect();
            let packed: Vec<(Header<'_>, &[u8])> =
                below.iter().map(|(path, bytes)| file(path, bytes)).collect();
            let at_root: Vec<(Header<'_>, &[u8])> =
                files.iter().map(|(path, bytes)| file(path, bytes)).collect();
            prop_assert_eq!(read(&gzip(&tar(&packed)), CRATE).ok(), Some(files.clone()));
            prop_assert_eq!(read(&tar(&at_root), Packing::Tree).ok(), Some(files));
        }
    }
}
