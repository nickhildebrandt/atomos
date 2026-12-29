// SPDX-License-Identifier: Apache-2.0

//! The ZIP writer, held to implementations that are not it (§7): what it
//! writes read back as it was written, by `atomos-archive-read`'s reader and
//! by Info-ZIP's unzip, 7-Zip and bsdtar (the oracles); ZIP64 where sizes
//! and counts need it; and every entry and archive it cannot write, refused
//! by why.

mod common;

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use atomos_archive::name::NAME_BYTES;
use atomos_archive::zip::{Civil, Encryption, Error, Header, Kind, Method, System, Writer};
use atomos_archive_read::limits::Limits;
use atomos_archive_read::zip::{self, Entry, Error as ReadError};
use proptest::prelude::*;

/// When every member the tests write was last modified.
const MTIME: i64 = 1_797_724_800;

/// The archive `bytes` hold, held to `limits`.
fn listed_with(bytes: &[u8], limits: &Limits) -> Result<zip::Archive, ReadError> {
    zip::read(&mut Cursor::new(bytes), limits)
}

/// The archive `bytes` hold.
fn listed(bytes: &[u8]) -> zip::Archive {
    listed_with(bytes, &Limits::default()).expect("the archive reads")
}

/// Each entry of `bytes` by its name, with its data.
fn contents(bytes: &[u8]) -> BTreeMap<String, (Entry, Vec<u8>)> {
    let archive = listed(bytes);
    let mut input = Cursor::new(bytes);
    archive
        .entries
        .into_iter()
        .map(|entry| {
            let data = entry.contents(&mut input).expect("its data");
            (entry.name.clone(), (entry, data))
        })
        .collect()
}

/// The lines file of the tree: four hundred of one line.
fn lines() -> Vec<u8> {
    "a line deflate makes small\n".repeat(400).into_bytes()
}

/// An entry to write and what it should read back as.
#[derive(Debug, Clone)]
struct Put {
    name: String,
    kind: Kind,
    mode: u32,
    mtime: i64,
    civil: Option<Civil>,
    method: Method,
    level: u32,
    data: Vec<u8>,
}

impl Put {
    fn header(&self) -> Header<'_> {
        Header {
            name: &self.name,
            kind: self.kind,
            mode: self.mode,
            mtime: Some(self.mtime),
            civil: self.civil,
            method: self.method,
            level: self.level,
        }
    }
}

/// A wall clock's time MS-DOS can say, or one it cannot.
fn civil() -> impl Strategy<Value = Option<Civil>> {
    prop::option::of(
        (1975u16..2115, 0u8..14, 0u8..33, 0u8..25, 0u8..61, 0u8..61).prop_map(
            |(year, month, day, hour, minute, second)| Civil {
                year,
                month,
                day,
                hour,
                minute,
                second,
            },
        ),
    )
}

/// Any entry a writer writes, named `name`.
fn put_entry() -> impl Strategy<Value = Put> {
    (
        "[a-zA-Z0-9 ._\u{e9}\u{4e2d}-]{1,40}(/[a-zA-Z0-9._-]{1,20}){0,3}",
        prop_oneof![Just(Kind::File), Just(Kind::Directory), Just(Kind::Symlink)],
        0u32..0o7777,
        prop_oneof![Just(-5i64), 0i64..(1 << 33)],
        civil(),
        prop_oneof![Just(Method::Stored), Just(Method::Deflated)],
        0u32..12,
        prop_oneof![
            prop::collection::vec(any::<u8>(), 0..3000),
            (0usize..5000).prop_map(|length| vec![b'a'; length]),
        ],
    )
        .prop_map(
            |(name, kind, mode, mtime, civil, method, level, data)| Put {
                name,
                kind,
                mode,
                mtime,
                civil,
                method,
                level,
                data: match kind {
                    Kind::Directory => vec![],
                    // A link's target the writer writes is held to the bound
                    // of a name (REQ-FORMAT-284).
                    Kind::Symlink => data.into_iter().take(NAME_BYTES).collect(),
                    Kind::File => data,
                },
            },
        )
}

/// `entries` written, into an archive that starts after `before` bytes of
/// something else.
fn archive_of(entries: &[Put], before: &[u8]) -> Vec<u8> {
    let mut out = Cursor::new(before.to_vec());
    out.seek(SeekFrom::End(0)).expect("at the end");
    let mut writer = Writer::new(out).expect("a writer");
    for entry in entries {
        writer
            .put(
                &entry.header(),
                &mut entry.data.as_slice(),
                entry.data.len() as u64,
            )
            .expect("written");
    }
    writer.finish().expect("finished").into_inner()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn what_the_writer_writes_reads_back_as_it_was_written(
        entries in prop::collection::vec(put_entry(), 0..8),
        before in prop::collection::vec(any::<u8>(), 0..3),
    ) {
        let mut seen = std::collections::HashSet::new();
        let entries: Vec<Put> = entries
            .into_iter()
            .filter(|entry| seen.insert(entry.name.trim_end_matches('/').to_owned()))
            .collect();
        let bytes = archive_of(&entries, &before);
        let read = contents(&bytes);
        prop_assert_eq!(read.len(), entries.len());
        let archive = self::listed(&bytes);
        for (entry, planned) in archive.entries.iter().zip(&entries) {
            let mut name = planned.name.clone();
            if planned.kind == Kind::Directory && !name.ends_with('/') {
                name.push('/');
            }
            prop_assert_eq!(&entry.name, &name);
            prop_assert_eq!(entry.kind, planned.kind);
            prop_assert_eq!(entry.system, System::Unix);
            prop_assert_eq!(entry.unix_mode().map(|mode| mode & 0o777), Some(planned.mode & 0o777));
            prop_assert_eq!(entry.mtime, u32::try_from(planned.mtime).ok().map(i64::from));
            let civil = planned.civil.filter(|civil| civil.dos().is_some()).map(|civil| Civil {
                second: civil.second / 2 * 2,
                ..civil
            });
            prop_assert_eq!(entry.civil(), Some(civil.unwrap_or(Civil {
                year: 1980, month: 1, day: 1, hour: 0, minute: 0, second: 0,
            })));
            prop_assert_eq!(entry.flags & (1 << 11) != 0, !name.is_ascii());
            let deflated = planned.method == Method::Deflated && !planned.data.is_empty() && planned.kind != Kind::Directory;
            prop_assert_eq!(entry.method == Method::Deflated, deflated);
            prop_assert_eq!(&read[&name].1, &planned.data);
        }
        // The same entries are the same bytes, always.
        prop_assert_eq!(archive_of(&entries, &before), bytes);
    }
}

/// A name short, about the bound on either side of it, or at it: letters
/// parted by slashes, and a last character of one, two or three bytes.
fn a_name_about_the_bound() -> impl Strategy<Value = String> {
    (
        prop_oneof![
            1usize..64,
            NAME_BYTES - 64..NAME_BYTES + 64,
            Just(NAME_BYTES - 1),
            Just(NAME_BYTES),
            Just(NAME_BYTES + 1),
        ],
        prop::sample::select(vec!["", "e", "\u{e9}", "\u{4e2d}"]),
    )
        .prop_map(|(length, last)| {
            let mut name: String = (0..length)
                .map(|at| match at % 16 {
                    15 if at + 1 < length => '/',
                    other => char::from(b'a' + u8::try_from(other).expect("small")),
                })
                .collect();
            name.push_str(last);
            name
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-FORMAT-284, REQ-FORMAT-160. Technique: boundary,
    /// property. Oracle: atomos-archive-read's ZIP reader.
    ///
    /// What the reader takes, the writer writes, and nothing longer: an
    /// entry -- put, or copied from another archive -- whose name, with a
    /// directory's slash, is up to [`NAME_BYTES`] reads back under it byte
    /// for byte by a reader of the default bounds; a longer one is refused,
    /// said of which entry, before a byte of it is written.
    #[test]
    fn a_name_up_to_the_bound_reads_back_and_a_longer_one_is_refused(
        name in a_name_about_the_bound(),
        directory in any::<bool>(),
        copied in any::<bool>(),
    ) {
        let header = header_of(&name, directory);
        let written = if directory { format!("{name}/") } else { name.clone() };
        let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
        let source = {
            let mut one = Writer::new(Cursor::new(Vec::new())).expect("a writer");
            one.put(&header_of("one", directory), &mut &b"x"[..], 1).expect("written");
            one.finish().expect("finished").into_inner()
        };
        let put = if copied {
            let entry = &self::listed(&source).entries[0];
            writer.copy(&mut Cursor::new(&source), &entry.stored(), &name)
        } else {
            writer.put(&header, &mut &b"x"[..], 1)
        };
        if written.len() > NAME_BYTES {
            prop_assert!(
                matches!(
                    &put,
                    Err(Error::Long { name: said, what: "name", limit: NAME_BYTES })
                        if *said == name
                ),
                "{:?}",
                put
            );
            // Nothing of the entry was written: the archive is an empty one.
            let empty = Writer::new(Cursor::new(Vec::new())).expect("a writer");
            prop_assert_eq!(
                writer.finish().expect("finished").into_inner(),
                empty.finish().expect("finished").into_inner()
            );
        } else {
            prop_assert!(put.is_ok(), "{:?}", put);
            let bytes = writer.finish().expect("finished").into_inner();
            let archive = self::listed(&bytes);
            prop_assert_eq!(archive.entries.len(), 1);
            prop_assert_eq!(&archive.entries[0].name, &written);
        }
    }
}

/// Verifies: REQ-FORMAT-284. Technique: boundary. Oracle:
/// atomos-archive-read's ZIP reader.
///
/// A link's target the writer writes is held to the bound a name is: one
/// of [`NAME_BYTES`] reads back as the link's data, one longer is refused,
/// said of the link, before a byte of it is written.
#[test]
fn a_link_s_target_up_to_the_bound_reads_back_and_a_longer_one_is_refused() {
    for length in [NAME_BYTES - 1, NAME_BYTES, NAME_BYTES + 1] {
        let target = "t".repeat(length);
        let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
        let put = writer.put(
            &Header::symlink("link"),
            &mut target.as_bytes(),
            target.len() as u64,
        );
        let bytes = writer.finish().expect("finished").into_inner();
        if length > NAME_BYTES {
            assert!(
                matches!(
                    &put,
                    Err(Error::Long { name, what: "link's target", limit: NAME_BYTES })
                        if name == "link"
                ),
                "{put:?}"
            );
            let empty = Writer::new(Cursor::new(Vec::new())).expect("a writer");
            assert_eq!(bytes, empty.finish().expect("finished").into_inner());
        } else {
            put.expect("written");
            let read = contents(&bytes);
            assert_eq!(read["link"].0.kind, Kind::Symlink);
            assert_eq!(read["link"].1, target.as_bytes());
        }
    }
}

/// A stored file named `name`, or a directory.
fn header_of(name: &str, directory: bool) -> Header<'_> {
    if directory {
        Header::directory(name)
    } else {
        Header {
            method: Method::Stored,
            ..Header::file(name)
        }
    }
}

#[test]
fn an_archive_of_more_entries_than_sixteen_bits_count_ends_in_zip64() {
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    for at in 0..70_000u32 {
        let name = format!("{at}");
        let header = Header {
            method: Method::Stored,
            ..Header::file(&name)
        };
        writer.put(&header, &mut &b"x"[..], 1).expect("written");
    }
    let bytes = writer.finish().expect("finished").into_inner();
    // ZIP64's end and its locator before the end record, whose count says
    // to look there.
    let end = bytes.len() - 22;
    assert_eq!(&bytes[end..end + 4], b"PK\x05\x06");
    assert_eq!(&bytes[end + 8..end + 12], [0xff; 4]);
    assert_eq!(&bytes[end - 20..end - 16], b"PK\x06\x07");
    assert_eq!(&bytes[end - 76..end - 72], b"PK\x06\x06");
    let read = listed(&bytes);
    assert_eq!(read.entries.len(), 70_000);
    assert_eq!(read.entries[69_999].name, "69999");
    let refused = listed_with(
        &bytes,
        &Limits {
            entries: 69_999,
            ..Limits::default()
        },
    );
    assert!(matches!(refused, Err(ReadError::Entries { limit: 69_999 })));
}

/// A store that keeps what is written to it but runs of zeros: an archive
/// of gibibytes, in a few kibibytes.
#[derive(Debug, Default)]
struct Sparse {
    /// Each piece that is not all zeros, by where it starts.
    pieces: BTreeMap<u64, Vec<u8>>,
    /// Where the next byte goes or comes from.
    position: u64,
    /// How long it is.
    length: u64,
}

impl Write for Sparse {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // Each byte not zero kept; a write over a piece kept replaces what
        // it covers.
        if bytes.iter().any(|byte| *byte != 0) {
            let end = self.position + bytes.len() as u64;
            let covered: Vec<u64> = self
                .pieces
                .range(self.position..end)
                .map(|(at, _)| *at)
                .collect();
            for at in covered {
                let piece = self.pieces.remove(&at).expect("kept");
                assert!(
                    at + piece.len() as u64 <= end,
                    "a write over part of a piece"
                );
            }
            self.pieces.insert(self.position, bytes.to_vec());
        }
        self.position += bytes.len() as u64;
        self.length = self.length.max(self.position);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Read for Sparse {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let room = buffer
            .len()
            .min(usize::try_from(self.length - self.position).unwrap_or(usize::MAX));
        buffer[..room].fill(0);
        let end = self.position + room as u64;
        let first = self
            .pieces
            .range(..self.position)
            .next_back()
            .map(|(at, _)| *at);
        let starts: Vec<u64> = first
            .into_iter()
            .chain(self.pieces.range(self.position..end).map(|(at, _)| *at))
            .collect();
        for at in starts {
            let piece = &self.pieces[&at];
            for (offset, byte) in piece.iter().enumerate() {
                let place = at + offset as u64;
                if (self.position..end).contains(&place) {
                    buffer[usize::try_from(place - self.position).expect("small")] = *byte;
                }
            }
        }
        self.position = end;
        Ok(room)
    }
}

impl Seek for Sparse {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        self.position = match to {
            SeekFrom::Start(at) => at,
            SeekFrom::End(back) => self.length.checked_add_signed(back).expect("within"),
            SeekFrom::Current(by) => self.position.checked_add_signed(by).expect("within"),
        };
        Ok(self.position)
    }
}

/// `size` zeros, read a piece at a time.
struct Zeros(u64);

impl Read for Zeros {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let room = buffer
            .len()
            .min(usize::try_from(self.0).unwrap_or(usize::MAX));
        buffer[..room].fill(0);
        self.0 -= room as u64;
        Ok(room)
    }
}

#[test]
fn an_entry_past_four_gibibytes_is_written_read_and_copied_in_zip64() {
    let size = (4 << 30) + 12_345;
    let mut writer = Writer::new(Sparse::default()).expect("a writer");
    writer
        .put(&Header::file("small"), &mut &b"small"[..], 5)
        .expect("written");
    let wide = Header {
        method: Method::Stored,
        ..Header::file("wide")
    };
    writer.put(&wide, &mut Zeros(size), size).expect("written");
    writer
        .put(&Header::file("after"), &mut &b"after"[..], 5)
        .expect("written");
    let mut store = writer.finish().expect("finished");
    let read = zip::read(&mut store, &Limits::default()).expect("read");
    let names: Vec<&str> = read
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["small", "wide", "after"]);
    assert_eq!(
        (read.entries[1].size, read.entries[1].compressed),
        (size, size)
    );
    assert!(read.entries[2].local > u64::from(u32::MAX));
    assert_eq!(
        read.entries[2].contents(&mut store).expect("its data"),
        b"after"
    );
    // Copied as it is stored, into an archive of its own.
    let mut copy = Writer::new(Sparse::default()).expect("a writer");
    for entry in &read.entries {
        copy.copy(&mut store, &entry.stored(), &entry.name)
            .expect("copied");
    }
    let mut copied = copy.finish().expect("finished");
    let again = zip::read(&mut copied, &Limits::default()).expect("read");
    assert_eq!(again.entries.len(), 3);
    assert_eq!(again.entries[1].size, size);
    assert_eq!(
        again.entries[2].contents(&mut copied).expect("its data"),
        b"after"
    );
}

#[test]
fn an_entry_written_without_a_time_has_no_extra_field_and_its_data_at_thirty_eight() {
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    let mimetype = Header {
        method: Method::Stored,
        mtime: None,
        ..Header::file("mimetype")
    };
    writer
        .put(&mimetype, &mut &b"image/openraster"[..], 16)
        .expect("written");
    let bytes = writer.finish().expect("finished").into_inner();
    // shared-mime-info's magic for OpenRaster and EPUB: the name at 30,
    // the data at 38 -- an extra field of length 0 between them.
    assert_eq!(&bytes[26..30], &[8, 0, 0, 0]);
    assert_eq!(&bytes[30..38], b"mimetype");
    assert_eq!(&bytes[38..54], b"image/openraster");
    let entry = &listed(&bytes).entries[0];
    assert_eq!(entry.mtime, None);
    assert_eq!(entry.dos, (0x21, 0));
}

#[test]
fn what_the_writer_cannot_write_is_refused_by_why() {
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    let unwritable = |result: Result<(), Error>, said: &str| {
        assert!(
            matches!(&result, Err(Error::Unwritable { why, .. }) if *why == said),
            "{said}: {result:?}"
        );
    };
    unwritable(
        writer.put(&Header::file(""), &mut std::io::empty(), 0),
        "has a name ZIP cannot hold",
    );
    unwritable(
        writer.put(
            &Header {
                method: Method::Bzip2,
                ..Header::file("b")
            },
            &mut std::io::empty(),
            0,
        ),
        "is to be compressed by a method this writer does not write",
    );
    writer
        .put(&Header::directory("dir"), &mut std::io::empty(), 0)
        .expect("written");
    unwritable(
        writer.put(&Header::directory("dir/"), &mut std::io::empty(), 0),
        "has the name of an entry already written",
    );
    let short = writer.put(&Header::file("short"), &mut &b"four"[..], 10);
    assert!(
        matches!(&short, Err(Error::Size { name, size: 10 }) if name == "short"),
        "{short:?}"
    );
    let failing = writer.put(&Header::file("failing"), &mut common::Failing, 10);
    assert!(
        matches!(&failing, Err(Error::Data { name, .. }) if name == "failing"),
        "{failing:?}"
    );
}

#[test]
fn an_archive_that_cannot_be_written_says_so() {
    assert!(matches!(Writer::new(common::Failing), Err(Error::Write(_))));
    let mut writer = Writer::new(common::Full).expect("a writer");
    assert!(matches!(
        writer.put(&Header::file("f"), &mut &b"data"[..], 4),
        Err(Error::Write(_))
    ));
    assert!(matches!(
        Writer::new(common::Full).expect("a writer").finish(),
        Err(Error::Write(_))
    ));
    assert!(matches!(
        Writer::new(common::Unflushable::default())
            .expect("a writer")
            .finish(),
        Err(Error::Write(_))
    ));
    // Interrupted reads of the data are read again.
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    writer
        .put(
            &Header::file("again"),
            &mut common::Interrupted::new(b"data"),
            4,
        )
        .expect("written");
    let bytes = writer.finish().expect("finished").into_inner();
    assert_eq!(contents(&bytes)["again"].1, b"data");
}

/// An archive of one link, `link` to `target`.
fn link() -> Vec<u8> {
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    writer
        .put(&Header::symlink("link"), &mut &b"target"[..], 6)
        .expect("written");
    writer.finish().expect("finished").into_inner()
}

#[test]
fn a_link_is_written_as_its_constructor_says() {
    let bytes = link();
    let read = contents(&bytes);
    let (entry, data) = &read["link"];
    assert_eq!(
        (entry.kind, entry.unix_mode(), entry.method),
        (Kind::Symlink, Some(0o120_777), Method::Stored)
    );
    assert_eq!(data, b"target");
}

#[test]
fn every_method_and_encryption_says_its_name() {
    let shown = [
        Encryption::Strong.to_string(),
        Encryption::Traditional.to_string(),
        Method::Zstd.to_string(),
        Method::Xz.to_string(),
        Method::Other(98).to_string(),
        Method::Stored.to_string(),
        Method::Bzip2.to_string(),
        Method::Lzma.to_string(),
        Method::Deflated.to_string(),
    ];
    assert_eq!(
        shown,
        [
            "PKWARE's strong encryption",
            "PKWARE's traditional ZipCrypto",
            "Zstandard",
            "xz",
            "method 98",
            "no method",
            "bzip2",
            "LZMA",
            "deflate",
        ]
    );
}

/// The entry `header` says, dated the tree's time, with no data.
fn put_of(header: &Header<'_>) -> Put {
    Put {
        name: header.name.to_owned(),
        kind: header.kind,
        mode: header.mode,
        mtime: MTIME,
        civil: header.civil,
        method: header.method,
        level: header.level,
        data: vec![],
    }
}

/// What the oracles extract: files deflated and stored, a link, a
/// directory, a program, a name that is not ASCII, an empty file.
fn extractable_entries() -> Vec<Put> {
    let plain = |name: &str, kind: Kind, mode: u32, method: Method, data: &[u8]| Put {
        name: name.to_owned(),
        kind,
        mode,
        mtime: MTIME,
        civil: None,
        method,
        level: 9,
        data: data.to_vec(),
    };
    vec![
        plain("dir/", Kind::Directory, 0o755, Method::Stored, b""),
        plain(
            "dir/lines.txt",
            Kind::File,
            0o644,
            Method::Deflated,
            &lines(),
        ),
        plain(
            "dir/stored.bin",
            Kind::File,
            0o600,
            Method::Stored,
            &[0, 1, 2, 255],
        ),
        plain(
            "dir/run.sh",
            Kind::File,
            0o755,
            Method::Deflated,
            b"#!/bin/sh\nexit 0\n",
        ),
        Put {
            data: b"run.sh".to_vec(),
            ..put_of(&Header::symlink("dir/link"))
        },
        plain(
            "caf\u{e9}.txt",
            Kind::File,
            0o644,
            Method::Deflated,
            b"caf\n",
        ),
        plain("empty", Kind::File, 0o644, Method::Deflated, b""),
    ]
}

/// What is under `folder`, each by its path: a file's data, a link's
/// target, a directory as nothing, and each one's permission bits.
fn extracted_tree(folder: &Path) -> BTreeMap<String, (Kind, u32, Vec<u8>)> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let mut out = BTreeMap::new();
    let mut walked = vec![folder.to_path_buf()];
    while let Some(at) = walked.pop() {
        for entry in std::fs::read_dir(&at).expect("listed") {
            let path = entry.expect("an entry").path();
            let meta = std::fs::symlink_metadata(&path).expect("its metadata");
            let mut name = path
                .strip_prefix(folder)
                .expect("inside")
                .to_string_lossy()
                .into_owned();
            let mode = meta.permissions().mode() & 0o777;
            let shown = if meta.is_dir() {
                walked.push(path.clone());
                name.push('/');
                (Kind::Directory, mode, vec![])
            } else if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path).expect("its target");
                (Kind::Symlink, 0o777, target.as_os_str().as_bytes().to_vec())
            } else {
                (Kind::File, mode, std::fs::read(&path).expect("its data"))
            };
            out.insert(name, shown);
        }
    }
    out
}

/// [`extractable`] as [`extracted`] shows it.
fn expected_tree() -> BTreeMap<String, (Kind, u32, Vec<u8>)> {
    extractable_entries()
        .into_iter()
        .map(|planned| (planned.name, (planned.kind, planned.mode, planned.data)))
        .collect()
}

#[test]
#[ignore = "an oracle: needs the pinned unzip, 7-Zip and bsdtar, and unshare, and the mechanism stage runs it"]
fn unzip_7_zip_and_bsdtar_test_and_extract_what_the_writer_writes() {
    let place = common::place("zip-oracle");
    std::fs::write(
        place.path().join("archive.zip"),
        archive_of(&extractable_entries(), b""),
    )
    .expect("written");
    let tested =
        common::oracle::asked(&common::oracle::UNZIP, &["-t", "archive.zip"], place.path());
    assert!(tested.contains("No errors detected"), "{tested}");
    let tested = common::oracle::asked(
        &common::oracle::SEVENZIP,
        &["t", "archive.zip"],
        place.path(),
    );
    assert!(tested.contains("Everything is Ok"), "{tested}");
    for (program, arguments) in [
        (&common::oracle::UNZIP, &["-q", "../archive.zip"][..]),
        (
            &common::oracle::SEVENZIP,
            &["x", "-bso0", "../archive.zip"][..],
        ),
        (&common::oracle::BSDTAR, &["-xf", "../archive.zip"][..]),
    ] {
        let out = place.path().join(program.name);
        std::fs::create_dir(&out).expect("made");
        let _ = common::oracle::asked(program, arguments, &out);
        assert_eq!(extracted_tree(&out), expected_tree(), "{}", program.name);
    }
}
