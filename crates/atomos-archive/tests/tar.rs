// SPDX-License-Identifier: Apache-2.0

//! The tar writer, held to implementations that are not it (§7): what it
//! writes read back as it was written, by `atomos-archive-read`'s reader and
//! by GNU tar and bsdtar themselves (the oracles); each kind and format it
//! writes; and every member and archive it cannot write, refused by why.

mod common;

use std::collections::BTreeMap;
use std::path::Path;

use atomos_archive::name::NAME_BYTES;
use atomos_archive::tar::{Error, Format, Header, Kind, Writer};
use atomos_archive_read::limits::Limits;
use atomos_archive_read::tar::{Error as ReadError, Member, Reader};
use proptest::prelude::*;

/// When every member the tests write was last modified.
const MTIME: i64 = 1_797_724_800;

/// Every member of `bytes` and its data, held to `limits`.
fn read_with(bytes: &[u8], limits: Limits) -> Result<Vec<(Member, Vec<u8>)>, ReadError> {
    let mut reader = Reader::bounded(bytes, limits);
    let mut out = Vec::new();
    while let Some(member) = reader.next_member()? {
        let contents = reader.contents(u64::MAX)?;
        out.push((member, contents));
    }
    Ok(out)
}

/// Every member of `bytes` and its data.
fn read(bytes: &[u8]) -> Vec<(Member, Vec<u8>)> {
    read_with(bytes, Limits::default()).expect("the archive reads")
}

/// What a member is, as the test compares it: its kind, its mode, where
/// it links and its data.
type Shown = (Kind, u32, Vec<u8>, Vec<u8>);

#[test]
fn a_directory_and_a_hard_link_are_written_as_their_constructors_say() {
    let mut writer = Writer::new(Vec::new(), Format::Ustar);
    writer
        .put(&Header::directory(b"d/"), &mut std::io::empty())
        .expect("written");
    writer
        .put(
            &Header::hard_link(b"d/again", b"d/first"),
            &mut std::io::empty(),
        )
        .expect("written");
    let read = read(&writer.finish().expect("finished"));
    assert_eq!((read[0].0.kind, read[0].0.mode), (Kind::Directory, 0o755));
    assert_eq!(
        (read[1].0.kind, read[1].0.link.as_slice()),
        (Kind::HardLink, &b"d/first"[..])
    );
}

/// The data a member of `kind` is written with in the kinds' test.
fn data_of(kind: Kind) -> &'static [u8] {
    if matches!(kind, Kind::Regular | Kind::Contiguous) {
        b"abc"
    } else {
        b""
    }
}

#[test]
fn every_kind_a_writer_writes_reads_back_as_that_kind_in_either_format() {
    let kinds = [
        (Kind::Regular, 0),
        (Kind::HardLink, 0),
        (Kind::Symlink, 0),
        (Kind::CharacterDevice, 1),
        (Kind::BlockDevice, 2),
        (Kind::Directory, 0),
        (Kind::Fifo, 0),
        (Kind::Contiguous, 0),
    ];
    for format in [Format::Ustar, Format::Pax] {
        let mut writer = Writer::new(Vec::new(), format);
        for (kind, major) in kinds {
            let name = format!("{kind:?}");
            let linked = matches!(kind, Kind::HardLink | Kind::Symlink);
            // A regular and a contiguous file have their data; nothing else
            // has any, whatever it is handed.
            let data = data_of(kind);
            let header = Header {
                kind,
                link: if linked { b"Regular" } else { b"" },
                device: (major, 7 * major),
                ..Header::file(name.as_bytes(), data.len() as u64)
            };
            writer
                .put(&header, &mut &b"abc"[..])
                .unwrap_or_else(|error| {
                    panic!("{format:?} {kind:?}: {}", atomos_error::said(&error))
                });
        }
        let read = read(&writer.finish().expect("finished"));
        let read: Vec<(Kind, (u32, u32), &[u8])> = read
            .iter()
            .map(|(member, data)| (member.kind, member.device, data.as_slice()))
            .collect();
        let expected: Vec<(Kind, (u32, u32), &[u8])> = kinds
            .iter()
            .map(|(kind, major)| (*kind, (*major, 7 * major), data_of(*kind)))
            .collect();
        assert_eq!(read, expected, "{format:?}");
    }
}

/// Verifies: REQ-SIGN-220. Technique: partition. Oracle: specification.
///
/// Which kinds of member have data after their header, and which a link's
/// target: the one rule the writer writes sizes and links by and
/// `atomos-archive-read`'s reader reads them by.
#[test]
fn which_kinds_have_data_and_a_link_s_target_is_one_rule_for_writing_and_reading() {
    // POSIX's ustar stores no data for a link, a device, a FIFO or a
    // directory; GNU tar, Go's archive/tar and libarchive read the data of
    // every other kind by its size.
    let read: Vec<(Kind, bool, bool, bool)> = [
        Kind::Regular,
        Kind::HardLink,
        Kind::Symlink,
        Kind::CharacterDevice,
        Kind::BlockDevice,
        Kind::Directory,
        Kind::Fifo,
        Kind::Contiguous,
        Kind::GlobalHeader,
        Kind::Other(b'V'),
    ]
    .into_iter()
    .map(|kind| (kind, kind.has_data(), kind.is_link(), kind.is_device()))
    .collect();
    assert_eq!(
        read,
        [
            (Kind::Regular, true, false, false),
            (Kind::HardLink, false, true, false),
            (Kind::Symlink, false, true, false),
            (Kind::CharacterDevice, false, false, true),
            (Kind::BlockDevice, false, false, true),
            (Kind::Directory, false, false, false),
            (Kind::Fifo, false, false, false),
            (Kind::Contiguous, true, false, false),
            (Kind::GlobalHeader, true, false, false),
            (Kind::Other(b'V'), true, false, false),
        ]
    );
    // A writer writes the size of a kind that has data, and nought for
    // one that has none, and a link's target for a link alone, whatever
    // its header says.
    for (kind, size, link) in [(Kind::Regular, 3, &b"\0"[..]), (Kind::Symlink, 0, b"t\0")] {
        let header = Header {
            kind,
            link: b"t",
            ..Header::file(b"f", 3)
        };
        let mut writer = Writer::new(Vec::new(), Format::Ustar);
        writer.put(&header, &mut &b"abc"[..]).expect("written");
        let bytes = writer.finish().expect("finished");
        assert_eq!(&bytes[124..136], format!("{size:011o}\0").as_bytes());
        assert_eq!(&bytes[157..157 + link.len()], link);
    }
}

/// Verifies: REQ-SIGN-221. Technique: partition. Oracle: specification.
///
/// A device's major and minor numbers are written for a character or a
/// block device alone, as its link's target for a link alone: another
/// kind's are written as nought, whatever its header is handed -- even
/// numbers no format holds -- and read back as nought.
#[test]
fn a_device_s_numbers_are_written_for_a_device_alone() {
    for kind in [
        Kind::Regular,
        Kind::HardLink,
        Kind::Symlink,
        Kind::CharacterDevice,
        Kind::BlockDevice,
        Kind::Directory,
        Kind::Fifo,
        Kind::Contiguous,
    ] {
        let device = kind.is_device();
        let written = |numbers: (u32, u32)| {
            let header = Header {
                kind,
                device: numbers,
                ..Header::file(b"m", 0)
            };
            let mut writer = Writer::new(Vec::new(), Format::Ustar);
            writer.put(&header, &mut std::io::empty()).map(|()| writer)
        };
        let bytes = written((3, 4))
            .expect("written")
            .finish()
            .expect("finished");
        let (major, minor): (&[u8], &[u8]) = if device {
            (b"0000003\0", b"0000004\0")
        } else {
            (b"0000000\0", b"0000000\0")
        };
        assert_eq!(
            (&bytes[329..337], &bytes[337..345]),
            (major, minor),
            "{kind:?}"
        );
        assert_eq!(
            read(&bytes)[0].0.device,
            if device { (3, 4) } else { (0, 0) },
            "{kind:?}"
        );
        // Numbers no format holds refuse a device, and are no matter for
        // anything else.
        assert_eq!(written((1 << 21, 0)).is_err(), device, "{kind:?}");
    }
}

#[test]
fn a_time_past_what_octal_holds_is_written_by_pax_and_refused_by_ustar() {
    for mtime in [-1000, 1 << 33] {
        let header = Header {
            mtime,
            ..Header::file(b"f", 0)
        };
        let mut writer = Writer::new(Vec::new(), Format::Pax);
        writer
            .put(&header, &mut std::io::empty())
            .expect("written as pax");
        let read = read(&writer.finish().expect("finished"));
        assert_eq!(read[0].0.mtime, mtime);
        assert!(matches!(
            Writer::new(Vec::new(), Format::Ustar).put(&header, &mut std::io::empty()),
            Err(Error::Unholdable {
                what: "modification time",
                ..
            })
        ));
    }
}

/// A member to write and what it should read back as.
#[derive(Debug, Clone)]
struct Planned {
    name: Vec<u8>,
    kind: Kind,
    mode: u32,
    uid: u64,
    gid: u64,
    user: Vec<u8>,
    group: Vec<u8>,
    mtime: i64,
    link: Vec<u8>,
    device: (u32, u32),
    data: Vec<u8>,
}

impl Planned {
    fn header(&self) -> Header<'_> {
        Header {
            name: &self.name,
            kind: self.kind,
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            user: &self.user,
            group: &self.group,
            mtime: self.mtime,
            size: self.data.len() as u64,
            link: &self.link,
            device: self.device,
        }
    }
}

/// Bytes with no zero among them, `length` of them.
fn bytes(length: std::ops::Range<usize>) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(1u8..=255, length)
}

/// A member of any kind a writer writes; with `wide`, past what ustar
/// holds in every field there is.
fn planned(wide: bool) -> impl Strategy<Value = Planned> {
    let kind = prop_oneof![
        Just(Kind::Regular),
        Just(Kind::HardLink),
        Just(Kind::Symlink),
        Just(Kind::CharacterDevice),
        Just(Kind::BlockDevice),
        Just(Kind::Directory),
        Just(Kind::Fifo),
        Just(Kind::Contiguous),
    ];
    let (name, link, owner, numbers, mtime) = if wide {
        (1..400, 0..300, 0..60, u64::MAX, i64::MIN..i64::MAX)
    } else {
        (1..101, 0..101, 0..32, (1 << 21) - 1, 0..(1i64 << 33))
    };
    (
        (bytes(name), kind, 0u32..0o7777, 0..=numbers, 0..=numbers),
        (bytes(owner.clone()), bytes(owner), mtime, bytes(link)),
        (
            0u32..(1 << 21),
            0u32..(1 << 21),
            prop::collection::vec(any::<u8>(), 0..1500),
        ),
    )
        .prop_map(
            |(
                (mut name, kind, mode, uid, gid),
                (user, group, mtime, link),
                (major, minor, data),
            )| {
                // A file's name never ends in a slash: the writer refuses
                // one, which readers part ways over.
                if kind.has_data()
                    && let Some(last) = name.last_mut().filter(|last| **last == b'/')
                {
                    *last = b'f';
                }
                Planned {
                    name,
                    kind,
                    mode,
                    uid,
                    gid,
                    user,
                    group,
                    mtime,
                    link,
                    device: (major, minor),
                    data: if kind == Kind::Regular { data } else { vec![] },
                }
            },
        )
}

/// `members` written in `format`.
fn written(members: &[Planned], format: Format) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new(), format);
    for member in members {
        writer
            .put(&member.header(), &mut member.data.as_slice())
            .expect("written");
    }
    writer.finish().expect("finished")
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn what_the_writer_writes_reads_back_as_it_was_written(
        members in prop::collection::vec(planned(true), 0..6),
        narrow in prop::collection::vec(planned(false), 0..6),
    ) {
        for (members, format) in [(&members, Format::Pax), (&narrow, Format::Pax), (&narrow, Format::Ustar)] {
            let bytes = written(members, format);
            prop_assert_eq!(bytes.len() % 10_240 % 512, 0);
            let read = read(&bytes);
            prop_assert_eq!(read.len(), members.len());
            for ((member, contents), planned) in read.iter().zip(members) {
                prop_assert_eq!(&member.name, &planned.name);
                prop_assert_eq!(member.kind, planned.kind);
                prop_assert_eq!(member.mode, planned.mode);
                prop_assert_eq!((member.uid, member.gid), (planned.uid, planned.gid));
                prop_assert_eq!((&member.user, &member.group), (&planned.user, &planned.group));
                prop_assert_eq!(member.mtime, planned.mtime);
                // A link's target, for a link alone.
                let link: &[u8] = if planned.kind.is_link() { &planned.link } else { b"" };
                prop_assert_eq!(member.link.as_slice(), link);
                // A device's numbers, for a device alone.
                let device = if planned.kind.is_device() { planned.device } else { (0, 0) };
                prop_assert_eq!(member.device, device);
                prop_assert_eq!(contents, &planned.data);
                prop_assert_eq!(member.size, planned.data.len() as u64);
            }
            // The same members are the same bytes, always.
            prop_assert_eq!(written(members, format), bytes);
        }
    }
}

#[test]
fn a_name_or_a_link_or_an_owner_with_a_zero_byte_is_written_by_no_format() {
    for format in [Format::Ustar, Format::Pax] {
        for header in [
            Header::file(b"a\0b", 0),
            Header::symlink(b"link", b"to\0there"),
            Header {
                user: b"ro\0ot",
                ..Header::file(b"f", 0)
            },
            Header {
                group: b"\0",
                ..Header::file(b"f", 0)
            },
        ] {
            let mut writer = Writer::new(Vec::new(), format);
            assert!(matches!(
                writer.put(&header, &mut std::io::empty()),
                Err(Error::Unholdable {
                    what: "zero byte",
                    ..
                })
            ));
        }
    }
}

/// A length of a name or a link's target: short, about the bound on either
/// side of it, or one of the three lengths at it.
fn a_length_about_the_bound() -> impl Strategy<Value = usize> {
    prop_oneof![
        1usize..64,
        NAME_BYTES - 64..NAME_BYTES + 64,
        Just(NAME_BYTES - 1),
        Just(NAME_BYTES),
        Just(NAME_BYTES + 1),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-FORMAT-283, REQ-FORMAT-137. Technique: boundary,
    /// property. Oracle: atomos-archive-read's tar reader.
    ///
    /// What the reader takes, the writer writes, and nothing longer: a name
    /// and a link's target up to [`NAME_BYTES`] read back byte for byte by
    /// a reader of the default bounds; a longer one is refused in either
    /// format, said by which and of which member, before a byte of the
    /// member is written.
    #[test]
    fn a_name_or_a_link_up_to_the_bound_reads_back_and_a_longer_one_is_refused(
        (name, link) in (
            a_length_about_the_bound(),
            prop_oneof![Just(0usize), a_length_about_the_bound()],
        )
            .prop_flat_map(|(name, link)| (bytes(name..name + 1), bytes(link..link + 1)))
            // A file's name that ends in a slash is refused as such
            // (`Error::Slashed`, decision 0135 §1), which this property
            // does not ask: its last byte is never one.
            .prop_map(|(mut name, link)| {
                if let Some(last) = name.last_mut()
                    && *last == b'/'
                {
                    *last = b'n';
                }
                (name, link)
            }),
        format in prop_oneof![Just(Format::Pax), Just(Format::Ustar)],
    ) {
        let header = if link.is_empty() {
            Header::file(&name, 0)
        } else {
            Header::symlink(&name, &link)
        };
        let mut writer = Writer::new(Vec::new(), format);
        let put = writer.put(&header, &mut std::io::empty());
        let long = [("name", &name), ("link's target", &link)]
            .into_iter()
            .find(|(_, bytes)| bytes.len() > NAME_BYTES);
        if let Some((what, _)) = long {
            let said = String::from_utf8_lossy(&name).into_owned();
            prop_assert!(
                matches!(
                    &put,
                    Err(Error::Long { name, what: refused, limit: NAME_BYTES })
                        if *name == said && *refused == what
                ),
                "{:?}",
                put
            );
            // Nothing of the member was written: the archive is its end.
            prop_assert_eq!(writer.finish().expect("finished"), vec![0u8; 1024]);
        } else {
            // Within the bound a member is written -- or, as ustar, refused
            // where ustar cannot hold it, by ustar's own error.
            let unholdable = matches!(&put, Err(Error::Unholdable { .. }));
            prop_assert!(
                put.is_ok() || (format == Format::Ustar && unholdable),
                "{:?}",
                put
            );
            if put.is_ok() {
                let read = read(&writer.finish().expect("finished"));
                prop_assert_eq!(read.len(), 1);
                prop_assert_eq!(&read[0].0.name, &name);
                prop_assert_eq!(&read[0].0.link, &link);
            }
        }
    }
}

#[test]
fn a_member_whose_data_fails_or_ends_early_is_not_written_whole() {
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    let short = writer.put(&Header::file(b"short", 10), &mut &b"four"[..]);
    assert!(
        matches!(&short, Err(Error::Short { name, size: 10, got: 4 }) if name == "short"),
        "{short:?}"
    );
    let failing = writer.put(&Header::file(b"failing", 10), &mut common::Failing);
    assert!(
        matches!(&failing, Err(Error::Data { name, .. }) if name == "failing"),
        "{failing:?}"
    );
    // A read that was interrupted is read again.
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    writer
        .put(
            &Header::file(b"again", 4),
            &mut common::Interrupted::new(b"data"),
        )
        .expect("written after the interruption");
    let bytes = writer.finish().expect("finished");
    assert_eq!(read(&bytes)[0].1, b"data");
}

#[test]
fn an_archive_that_cannot_be_written_says_so() {
    let mut writer = Writer::new(common::Full, Format::Ustar);
    assert!(matches!(
        writer.put(&Header::file(b"f", 0), &mut std::io::empty()),
        Err(Error::Write(_))
    ));
    assert!(matches!(
        Writer::new(common::Full, Format::Ustar).finish(),
        Err(Error::Write(_))
    ));
    assert!(matches!(
        Writer::new(common::Unflushable::default(), Format::Ustar).finish(),
        Err(Error::Write(_))
    ));
}

#[test]
fn a_pax_header_is_named_after_its_member_and_dated_as_it_is() {
    let long = format!("{}/{}", "p".repeat(200), "q".repeat(120));
    let bytes = written(
        &[Planned {
            name: long.clone().into_bytes(),
            kind: Kind::Directory,
            mode: 0o755,
            uid: 0,
            gid: 0,
            user: vec![],
            group: vec![],
            mtime: MTIME,
            link: vec![],
            device: (0, 0),
            data: vec![],
        }],
        Format::Pax,
    );
    // The pax header's own name: its member's last part, as far as a
    // hundred bytes hold it.
    let name = format!("PaxHeaders/{}", "q".repeat(89));
    assert_eq!(&bytes[..100], name.as_bytes());
    assert_eq!(&bytes[156], &b'x');
    assert_eq!(&bytes[136..148], format!("{MTIME:011o}\0").as_bytes());
    // A name that is no UTF-8 is said to be binary, first.
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    let name = [b'n'; 120]
        .iter()
        .chain(b"\xff")
        .copied()
        .collect::<Vec<u8>>();
    writer
        .put(&Header::file(&name, 0), &mut std::io::empty())
        .expect("written");
    let bytes = writer.finish().expect("finished");
    assert!(bytes[512..].starts_with(b"21 hdrcharset=BINARY\n"));
    let read = read(&bytes);
    assert_eq!(read[0].0.name, name);
}

/// What both oracles extract: a tree of every kind a user's tar makes,
/// names past ustar's, a link past a hundred bytes, a name that is no UTF-8.
fn extractable() -> Vec<Planned> {
    let plain = |name: &[u8], kind: Kind, mode: u32, link: &[u8], data: &[u8]| Planned {
        name: name.to_vec(),
        kind,
        mode,
        uid: 0,
        gid: 0,
        user: b"root".to_vec(),
        group: b"root".to_vec(),
        mtime: MTIME,
        link: link.to_vec(),
        device: (0, 0),
        data: data.to_vec(),
    };
    let deep = format!("deep/{}/{}", "a".repeat(120), "b".repeat(110));
    vec![
        plain(b"deep/", Kind::Directory, 0o755, b"", b""),
        plain(
            format!("deep/{}/", "a".repeat(120)).as_bytes(),
            Kind::Directory,
            0o750,
            b"",
            b"",
        ),
        plain(deep.as_bytes(), Kind::Regular, 0o640, b"", b"deep\n"),
        plain(b"run.sh", Kind::Regular, 0o755, b"", b"#!/bin/sh\n"),
        plain(b"link", Kind::Symlink, 0o777, b"run.sh", b""),
        plain(
            b"far",
            Kind::Symlink,
            0o777,
            "t/".repeat(80).as_bytes(),
            b"",
        ),
        plain(b"to-run", Kind::HardLink, 0o755, b"run.sh", b""),
        plain(b"pipe", Kind::Fifo, 0o644, b"", b""),
        plain(b"latin-\xe9", Kind::Regular, 0o644, b"", &[0u8, 1, 2, 255]),
        plain(b"big", Kind::Regular, 0o644, b"", &vec![7u8; 70_000]),
        Planned {
            mtime: -1000,
            ..plain(b"before", Kind::Regular, 0o644, b"", b"old\n")
        },
    ]
}

/// What `program` extracted into `folder`, as [`shown`] shows the tree --
/// and each file's time.
fn extracted(folder: &Path) -> BTreeMap<Vec<u8>, (Shown, i64)> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    // Every path first, in the order of their bytes: of two names of one
    // file, the first is the file and the second a link to it.
    let mut paths = Vec::new();
    let mut walked: Vec<std::path::PathBuf> = vec![folder.to_path_buf()];
    while let Some(at) = walked.pop() {
        for entry in std::fs::read_dir(&at).expect("listed") {
            let path = entry.expect("an entry").path();
            if std::fs::symlink_metadata(&path)
                .expect("its metadata")
                .is_dir()
            {
                walked.push(path.clone());
            }
            paths.push(path);
        }
    }
    paths.sort_by(|one, other| one.as_os_str().as_bytes().cmp(other.as_os_str().as_bytes()));
    let mut out = BTreeMap::new();
    let mut inodes = BTreeMap::new();
    {
        for path in paths {
            let meta = std::fs::symlink_metadata(&path).expect("its metadata");
            let mut name = path
                .strip_prefix(folder)
                .expect("inside")
                .as_os_str()
                .as_bytes()
                .to_vec();
            let kind = meta.file_type();
            let mode = meta.permissions().mode() & 0o7777;
            let shown = if kind.is_dir() {
                name.push(b'/');
                (Kind::Directory, mode, vec![], vec![])
            } else if kind.is_symlink() {
                let target = std::fs::read_link(&path).expect("its target");
                (
                    Kind::Symlink,
                    0o777,
                    target.as_os_str().as_bytes().to_vec(),
                    vec![],
                )
            } else if kind.is_fifo() {
                (Kind::Fifo, mode, vec![], vec![])
            } else if let Some(first) = inodes.get(&meta.ino()) {
                (Kind::HardLink, mode, Vec::clone(first), vec![])
            } else {
                inodes.insert(meta.ino(), name.clone());
                (
                    Kind::Regular,
                    mode,
                    vec![],
                    std::fs::read(&path).expect("its data"),
                )
            };
            out.insert(name, (shown, meta.mtime()));
        }
    }
    out
}

/// [`extractable`] as [`extracted`] shows it: directories' times are left
/// out, which extracting what is in them changes.
fn expected() -> BTreeMap<Vec<u8>, (Shown, i64)> {
    extractable()
        .into_iter()
        .map(|planned| {
            let mode = if planned.kind == Kind::Symlink {
                0o777
            } else {
                planned.mode
            };
            (
                planned.name.clone(),
                (
                    (planned.kind, mode, planned.link, planned.data),
                    planned.mtime,
                ),
            )
        })
        .collect()
}

/// `tree` with each directory's time left out.
fn timeless_directories(tree: BTreeMap<Vec<u8>, (Shown, i64)>) -> BTreeMap<Vec<u8>, (Shown, i64)> {
    tree.into_iter()
        .map(|(name, (shown, mtime))| {
            let mtime = if shown.0 == Kind::Directory { 0 } else { mtime };
            (name, (shown, mtime))
        })
        .collect()
}

/// The archive [`extractable`] makes in `format`, written into `folder`
/// as `archive.tar`, extracted there by `program` with `arguments`, and the
/// tree it made.
fn extracted_by(
    program: &common::oracle::Program,
    arguments: &[&str],
    format: Format,
) -> BTreeMap<Vec<u8>, (Shown, i64)> {
    let place = common::place("tar-oracle");
    let mut members = extractable();
    if format == Format::Ustar {
        members.retain(|planned| {
            planned.name.len() <= 100 && planned.link.len() <= 100 && planned.mtime >= 0
        });
    }
    std::fs::write(place.path().join("archive.tar"), written(&members, format)).expect("written");
    let out = place.path().join("out");
    std::fs::create_dir(&out).expect("made");
    let mut arguments = arguments.to_vec();
    arguments.push("../archive.tar");
    let _ = common::oracle::asked(program, &arguments, &out);
    let mut expected = expected();
    expected.retain(|name, _| members.iter().any(|planned| &planned.name == name));
    let tree = timeless_directories(extracted(&out));
    assert_eq!(tree, timeless_directories(expected));
    tree
}

#[test]
#[ignore = "an oracle: needs the pinned GNU tar and bsdtar, and unshare, and the mechanism stage runs it"]
fn gnu_tar_and_bsdtar_extract_what_the_writer_writes_as_it_was_written() {
    for format in [Format::Pax, Format::Ustar] {
        extracted_by(&common::oracle::TAR, &["--no-same-owner", "-xf"], format);
        extracted_by(&common::oracle::BSDTAR, &["-xf"], format);
    }
}

#[test]
#[ignore = "an oracle: needs the pinned GNU tar and bsdtar, and unshare, and the mechanism stage runs it"]
fn gnu_tar_and_bsdtar_list_the_owners_the_writer_writes() {
    let place = common::place("tar-owners");
    let owned = Planned {
        name: b"owned".to_vec(),
        kind: Kind::Regular,
        mode: 0o600,
        uid: 3_000_000,
        gid: 4_294_967_294,
        user: "a-name-longer-than-thirty-one-bytes".into(),
        group: b"staff".to_vec(),
        mtime: 1 << 34,
        link: vec![],
        device: (0, 0),
        data: b"x".to_vec(),
    };
    std::fs::write(
        place.path().join("owned.tar"),
        written(&[owned], Format::Pax),
    )
    .expect("written");
    let gnu = common::oracle::asked(
        &common::oracle::TAR,
        &["--numeric-owner", "--full-time", "-tvf", "owned.tar"],
        place.path(),
    );
    assert!(gnu.starts_with("-rw------- 3000000/4294967294 1 "), "{gnu}");
    // The time in UTC, named: tar lists it in the zone it runs in, and the
    // day 2^34 s is in UTC is the 29th of May west of UTC-1:53 (the flakes
    // stage, 2026-12-21: its rounds at UTC-12 and UTC-3:30).
    let gnu = common::oracle::asked(
        &common::oracle::TAR,
        &["--full-time", "--utc", "-tvf", "owned.tar"],
        place.path(),
    );
    assert!(
        gnu.contains("a-name-longer-than-thirty-one-bytes/staff"),
        "{gnu}"
    );
    assert!(gnu.contains("2514-05-30 01:53:04"), "{gnu}");
    let bsd = common::oracle::asked(
        &common::oracle::BSDTAR,
        &["--numeric-owner", "-tvf", "owned.tar"],
        place.path(),
    );
    assert!(bsd.contains("3000000  4294967294"), "{bsd}");
}

/// Verifies: REQ-DEP-289, REQ-SIGN-220. Technique: partition. Oracle:
/// specification.
///
/// Every kind of member is named in words, the text a reader's refusal
/// says a member's kind in; a flag no format defines is a member of that
/// type flag, escaped where it is no printable ASCII.
#[test]
fn every_kind_of_member_is_named_in_words() {
    let named: Vec<String> = [
        Kind::Regular,
        Kind::HardLink,
        Kind::Symlink,
        Kind::CharacterDevice,
        Kind::BlockDevice,
        Kind::Directory,
        Kind::Fifo,
        Kind::Contiguous,
        Kind::GlobalHeader,
        Kind::Other(b'V'),
        Kind::Other(0x80),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        named,
        [
            "regular file",
            "hard link",
            "symbolic link",
            "character device",
            "block device",
            "directory",
            "FIFO",
            "contiguous file",
            "global header",
            "member of the type flag `V`",
            "member of the type flag `\\x80`",
        ]
    );
}
