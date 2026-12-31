// SPDX-License-Identifier: Apache-2.0

//! The tar reader, held to implementations that are not it (§7): what GNU
//! tar 1.35 and libarchive's bsdtar 3.7.4 write, in every format they
//! write, read as the tree they were made from
//! (`tests/fixtures/tar/make-fixtures.sh`), and what they write today (the
//! oracle); any bytes read or refused; and every refusal of a hostile
//! archive, by its name. The writer's own tests are `atomos-archive`'s.

mod common;

use std::collections::BTreeMap;
use std::io::Read;

use atomos_archive::tar::{Format, Header, Kind, Writer};
use atomos_archive_read::limits::Limits;
use atomos_archive_read::tar::{Error, Member, Reader};
use proptest::prelude::*;

/// When every file of the fixtures' tree was last modified.
const MTIME: i64 = 1_797_724_800;

/// Every member of `bytes` and its data, held to `limits`.
fn read_with(bytes: &[u8], limits: Limits) -> Result<Vec<(Member, Vec<u8>)>, Error> {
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

/// What a member of the fixtures' tree is, as the test compares it: its
/// kind, its mode, where it links and its data.
type Shown = (Kind, u32, Vec<u8>, Vec<u8>);

/// The fixtures' tree as an archive of every format holds it, the long
/// name and the long link where `long` -- hard links aside, which writers
/// make of whichever of two names they meet second.
fn tree(long: bool) -> BTreeMap<Vec<u8>, Shown> {
    let directory = |name: String| (name.into_bytes(), (Kind::Directory, 0o755, vec![], vec![]));
    let file = |name: String, mode, data: &str| {
        (
            name.into_bytes(),
            (Kind::Regular, mode, vec![], data.as_bytes().to_vec()),
        )
    };
    let divided = "d".repeat(90);
    let mut tree: BTreeMap<_, _> = [
        directory("tree/".into()),
        file("tree/caf\u{e9}.txt".into(), 0o644, "caf\n"),
        directory(format!("tree/{divided}/")),
        file(
            format!("tree/{divided}/{}.txt", "n".repeat(90)),
            0o644,
            "divided\n",
        ),
        directory("tree/dir/".into()),
        (
            b"tree/dir/link".to_vec(),
            (Kind::Symlink, 0o777, b"file.txt".to_vec(), vec![]),
        ),
        file("tree/dir/run.sh".into(), 0o755, "#!/bin/sh\nexit 0\n"),
    ]
    .into_iter()
    .collect();
    if long {
        let long = "l".repeat(150);
        tree.extend([
            directory(format!("tree/{long}/")),
            file(
                format!("tree/{long}/{}.txt", "m".repeat(150)),
                0o644,
                "long\n",
            ),
            (
                b"tree/dir/far".to_vec(),
                (
                    Kind::Symlink,
                    0o777,
                    format!("../{}", "t".repeat(120)).into_bytes(),
                    vec![],
                ),
            ),
        ]);
    }
    tree
}

/// The members of `bytes` as [`tree`] shows them, each owned by root and
/// dated the tree's time, and the hard link checked and left out: one of
/// `tree/dir/file.txt` and `tree/dir/hard` the file, the other a link to it.
fn shown(bytes: &[u8]) -> BTreeMap<Vec<u8>, Shown> {
    let mut out = BTreeMap::new();
    for (member, contents) in read(bytes) {
        let name = String::from_utf8_lossy(&member.name).into_owned();
        assert_eq!(
            (member.uid, member.gid, member.mtime),
            (0, 0, MTIME),
            "{name}"
        );
        assert!(!member.sparse, "{name}");
        out.insert(
            member.name,
            (member.kind, member.mode, member.link, contents),
        );
    }
    let file = out.remove(&b"tree/dir/file.txt"[..]).expect("file.txt");
    let hard = out.remove(&b"tree/dir/hard"[..]).expect("hard");
    let regular = || (Kind::Regular, 0o644, vec![], b"hello\n".to_vec());
    let link = |to: &[u8]| (Kind::HardLink, 0o644, to.to_vec(), vec![]);
    assert!(
        (file == regular() && hard == link(b"tree/dir/file.txt"))
            || (hard == regular() && file == link(b"tree/dir/hard")),
        "{file:?} {hard:?}"
    );
    out
}

#[test]
fn every_format_gnu_tar_writes_reads_as_the_tree_it_was_made_from() {
    for (archive, long) in [
        ("gnu.tar", true),
        ("oldgnu.tar", true),
        ("pax.tar", true),
        ("ustar.tar", false),
    ] {
        assert_eq!(
            shown(&common::fixture("tar", archive)),
            tree(long),
            "{archive}"
        );
    }
}

#[test]
fn every_format_bsdtar_writes_reads_as_the_tree_it_was_made_from() {
    for (archive, long) in [
        ("bsdtar-pax.tar", true),
        ("bsdtar-gnutar.tar", true),
        ("bsdtar-ustar.tar", false),
    ] {
        assert_eq!(
            shown(&common::fixture("tar", archive)),
            tree(long),
            "{archive}"
        );
    }
}

/// A member as a test lists it: its name, its kind, its link and its data.
type Listed<'a> = (&'a [u8], Kind, &'a [u8], &'a [u8]);

#[test]
fn an_archive_older_than_ustar_reads_as_its_four_members() {
    let read = read(&common::fixture("tar", "v7.tar"));
    let listed: Vec<Listed<'_>> = read
        .iter()
        .map(|(member, contents)| {
            (
                &member.name[..],
                member.kind,
                &member.link[..],
                &contents[..],
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            (
                &b"tree/dir/file.txt"[..],
                Kind::Regular,
                &b""[..],
                &b"hello\n"[..]
            ),
            (
                b"tree/dir/run.sh",
                Kind::Regular,
                b"",
                b"#!/bin/sh\nexit 0\n"
            ),
            (b"tree/dir/link", Kind::Symlink, b"file.txt", b""),
            (b"tree/dir/hard", Kind::HardLink, b"tree/dir/file.txt", b""),
        ]
    );
    // No owner's name: v7 has no place for one.
    assert!(read.iter().all(|(member, _)| member.user.is_empty()));
}

/// The sparse file of the fixtures: a mebibyte, `begin` at its start and
/// `middle` at its middle, zeros elsewhere.
fn sparse_file() -> Vec<u8> {
    let mut file = vec![0u8; 1 << 20];
    file[..5].copy_from_slice(b"begin");
    file[524_288..524_294].copy_from_slice(b"middle");
    file
}

#[test]
fn a_sparse_file_in_each_of_its_forms_reads_as_the_file_it_was() {
    for archive in [
        "sparse-gnu.tar",
        "sparse-pax-0.0.tar",
        "sparse-pax-0.1.tar",
        "sparse-pax-1.0.tar",
        "bsdtar-sparse.tar",
    ] {
        let read = read(&common::fixture("tar", archive));
        let [(member, contents)] = &read[..] else {
            panic!("{archive}: one member, not {}", read.len());
        };
        assert_eq!(member.name, b"tree/sparse.img", "{archive}");
        assert_eq!(
            (member.kind, member.size),
            (Kind::Regular, 1 << 20),
            "{archive}"
        );
        assert!(member.sparse, "{archive}");
        assert!(*contents == sparse_file(), "{archive}");
    }
}

#[test]
fn a_sparse_file_read_a_few_bytes_at_a_time_or_not_at_all_reads_the_same() {
    for archive in ["sparse-gnu.tar", "sparse-pax-1.0.tar"] {
        let bytes = common::fixture("tar", archive);
        let mut reader = Reader::new(bytes.as_slice());
        reader.next_member().expect("reads").expect("a member");
        let mut read = Vec::new();
        let mut piece = [0u8; 7];
        loop {
            let got = reader.data().read(&mut piece).expect("its data");
            if got == 0 {
                break;
            }
            read.extend_from_slice(&piece[..got]);
        }
        assert!(read == sparse_file(), "{archive}");
        // An empty buffer reads nothing, and the data's end nothing more.
        assert_eq!(reader.data().read(&mut []).expect("nothing"), 0);
        assert!(reader.next_member().expect("the end").is_none());

        // Unread, or half read: the next member is still the end.
        let mut reader = Reader::new(bytes.as_slice());
        reader.next_member().expect("reads").expect("a member");
        assert_eq!(reader.contents(600_000).expect("half").len(), 600_000);
        assert!(reader.next_member().expect("the end").is_none());
        let mut reader = Reader::new(bytes.as_slice());
        reader.next_member().expect("reads").expect("a member");
        assert!(reader.next_member().expect("the end").is_none());
        // And past its end, nothing.
        assert!(reader.next_member().expect("still the end").is_none());
    }
}

#[test]
fn a_gnu_sparse_map_longer_than_its_header_goes_on_in_the_blocks_after_it() {
    let bytes = common::fixture("tar", "sparse-gnu-many.tar");
    let read = read(&bytes);
    let [(member, contents)] = &read[..] else {
        panic!("one member");
    };
    assert_eq!(
        (member.name.as_slice(), member.size),
        (&b"many.img"[..], 2 << 20)
    );
    let mut file = vec![0u8; 2 << 20];
    for run in 0..30 {
        let at = run * 65_536;
        file[at..at + 6].copy_from_slice(format!("run {run:02}").as_bytes());
    }
    assert!(*contents == file);
    // Its map's blocks held to the metadata bound, and cut short.
    assert!(matches!(
        refused(
            &bytes,
            Limits {
                metadata_bytes: 512,
                ..Limits::default()
            }
        ),
        Error::Metadata {
            what: "sparse map",
            limit: 512
        }
    ));
    assert!(matches!(
        refused(&bytes[..1024], Limits::default()),
        Error::Truncated("a sparse file's map")
    ));
}

#[test]
fn a_sparse_file_that_ends_in_a_hole_reads_its_zeros_to_its_size() {
    let bytes = pax_member(
        &[
            "GNU.sparse.major=0",
            "GNU.sparse.minor=1",
            "GNU.sparse.size=9",
            "GNU.sparse.map=0,5",
        ],
        b"s",
        5,
    );
    let read = read(&bytes);
    assert_eq!(read[0].0.size, 9);
    assert_eq!(read[0].1, b"ddddd\0\0\0\0");
}

#[test]
fn an_owner_and_a_time_past_what_octal_holds_read_in_gnu_s_form_and_pax_s() {
    for archive in ["numbers-gnu.tar", "numbers-pax.tar"] {
        let read = read(&common::fixture("tar", archive));
        let [(member, contents)] = &read[..] else {
            panic!("{archive}: one member");
        };
        assert_eq!(member.name, b"before.txt", "{archive}");
        assert_eq!(
            (member.uid, member.gid),
            (3_000_000, 3_000_001),
            "{archive}"
        );
        assert_eq!(member.mtime, -1000, "{archive}");
        assert_eq!(contents, b"old\n", "{archive}");
    }
}

#[test]
fn a_pax_header_s_records_are_handed_over_with_its_member() {
    let read = read(&common::fixture("tar", "pax.tar"));
    let (cafe, _) = read
        .iter()
        .find(|(member, _)| member.name == "tree/caf\u{e9}.txt".as_bytes())
        .expect("the cafe file");
    // GNU tar says a name that is not ASCII in a record too.
    assert_eq!(
        cafe.records,
        [("path".to_owned(), "tree/caf\u{e9}.txt".as_bytes().to_vec())]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_bytes_are_read_or_refused(bytes in prop::collection::vec(any::<u8>(), 0..3000)) {
        let mut reader = Reader::new(bytes.as_slice());
        while let Ok(Some(_)) = reader.next_member() {
            let _ = reader.contents(1 << 20);
        }
    }

    #[test]
    fn a_fixture_cut_anywhere_or_changed_anywhere_is_read_or_refused(
        archive in prop::sample::select(&[
            "gnu.tar", "pax.tar", "sparse-gnu.tar", "sparse-pax-0.0.tar",
            "sparse-pax-0.1.tar", "sparse-pax-1.0.tar", "numbers-gnu.tar",
        ][..]),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
        cut in any::<bool>(),
    ) {
        let mut bytes = common::fixture("tar", archive);
        let at = at.index(bytes.len());
        if cut {
            bytes.truncate(at);
        } else {
            bytes[at] = byte;
        }
        let mut reader = Reader::bounded(bytes.as_slice(), Limits {
            entry_bytes: 1 << 21,
            ..Limits::default()
        });
        while let Ok(Some(_)) = reader.next_member() {
            let _ = reader.contents(1 << 21);
        }
    }
}

/// `block`'s checksum written again for what it now holds.
fn sealed(block: &mut [u8]) {
    block[148..156].fill(b' ');
    let sum: u32 = block[..512].iter().map(|byte| u32::from(*byte)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

/// One block of a member named `name` with the type flag `flag` and `size`
/// bytes of data, sealed.
fn block(name: &[u8], flag: u8, size: u64) -> Vec<u8> {
    let mut block = vec![0u8; 512];
    block[..name.len()].copy_from_slice(name);
    block[100..108].copy_from_slice(b"0000644\0");
    block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    block[136..148].copy_from_slice(b"00000000000\0");
    block[156] = flag;
    block[257..265].copy_from_slice(b"ustar\x0000");
    sealed(&mut block);
    block
}

/// `data` padded to its last block.
fn padded(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out.resize(data.len().next_multiple_of(512), 0);
    out
}

/// What reading `bytes` whole held to `limits` was refused with.
fn refused(bytes: &[u8], limits: Limits) -> Error {
    read_with(bytes, limits).expect_err("refused")
}

#[test]
fn every_bound_of_the_reader_is_held_and_named() {
    let gnu = common::fixture("tar", "gnu.tar");
    assert!(matches!(
        refused(
            &gnu,
            Limits {
                entries: 3,
                ..Limits::default()
            }
        ),
        Error::Entries { limit: 3 }
    ));
    assert!(matches!(
        refused(
            &gnu,
            Limits {
                name_bytes: 120,
                ..Limits::default()
            }
        ),
        Error::Name {
            what: "name",
            limit: 120
        }
    ));
    assert!(matches!(
        refused(
            &gnu,
            Limits {
                metadata_bytes: 200,
                ..Limits::default()
            }
        ),
        Error::Metadata {
            what: "long name",
            limit: 200
        }
    ));
    assert!(matches!(
        refused(
            &common::fixture("tar", "pax.tar"),
            Limits {
                metadata_bytes: 20,
                ..Limits::default()
            }
        ),
        Error::Metadata {
            what: "pax header",
            limit: 20
        }
    ));
    assert!(matches!(
        refused(
            &gnu,
            Limits {
                expanded_bytes: 20,
                ..Limits::default()
            }
        ),
        Error::Expanded { limit: 20 }
    ));
    assert!(matches!(
        refused(
            &common::fixture("tar", "sparse-gnu.tar"),
            Limits {
                entry_bytes: 1 << 19,
                ..Limits::default()
            }
        ),
        Error::Expanded { limit: 524_288 }
    ));
}

#[test]
fn a_link_s_target_and_a_sparse_map_are_held_to_the_reader_s_bounds() {
    // A link's target is held to the same bound as a name.
    let mut writer = Writer::new(Vec::new(), Format::Pax);
    writer
        .put(&Header::symlink(b"s", &[b't'; 150]), &mut std::io::empty())
        .expect("written");
    let link = writer.finish().expect("finished");
    assert!(matches!(
        refused(
            &link,
            Limits {
                name_bytes: 120,
                ..Limits::default()
            }
        ),
        Error::Name {
            what: "link's target",
            limit: 120
        }
    ));
    // A sparse map past the metadata bound, in GNU's blocks and in pax's
    // data.
    let records: String = [
        "GNU.sparse.major=1",
        "GNU.sparse.minor=0",
        "GNU.sparse.realsize=9",
    ]
    .iter()
    .map(|line| record(line))
    .collect();
    let map = [b"1000\n".to_vec(), b"0\n".repeat(1023)].concat();
    let bytes = [
        block(b"PaxHeaders/x", b'x', records.len() as u64),
        padded(records.as_bytes()),
        block(b"x", b'0', map.len() as u64),
        map,
    ]
    .concat();
    assert!(matches!(
        refused(
            &bytes,
            Limits {
                metadata_bytes: 600,
                ..Limits::default()
            }
        ),
        Error::Metadata {
            what: "sparse map",
            limit: 600
        }
    ));
}

#[test]
fn a_pax_sparse_map_is_held_to_its_bound_by_the_numbers_it_holds_too() {
    // Ninety segments of a byte each, every other byte, in 1.0's lines (a
    // map of 488 bytes, one block, at the data's start) and in 0.1's record
    // (484 bytes): each holds 180 numbers -- 2,880 bytes more.
    let offsets: Vec<String> = (0..90).map(|segment| (segment * 2).to_string()).collect();
    let mut lines = b"90\n".to_vec();
    for offset in &offsets {
        lines.extend(format!("{offset}\n1\n").bytes());
    }
    assert_eq!(lines.len(), 488);
    let listed = offsets
        .iter()
        .map(|offset| format!("{offset},1"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(listed.len(), 484);
    let data_form = (
        ["GNU.sparse.major=1", "GNU.sparse.minor=0"].map(String::from),
        [padded(&lines), vec![b'x'; 90]].concat(),
    );
    let record_form = (
        [
            "GNU.sparse.size=180".to_owned(),
            format!("GNU.sparse.map={listed}"),
        ],
        vec![b'x'; 90],
    );
    for (form, data) in [data_form, record_form] {
        let records: String = form
            .iter()
            .map(String::as_str)
            .chain(["GNU.sparse.realsize=180"])
            .map(record)
            .collect();
        let bytes = [
            block(b"PaxHeaders/x", b'x', records.len() as u64),
            padded(records.as_bytes()),
            block(b"x", b'0', data.len() as u64),
            padded(&data),
        ]
        .concat();
        let read = read_with(
            &bytes,
            Limits {
                metadata_bytes: 4096,
                ..Limits::default()
            },
        )
        .expect("within the bound, numbers and all");
        assert_eq!(read[0].1.len(), 180, "{form:?}");
        assert!(
            matches!(
                refused(
                    &bytes,
                    Limits {
                        metadata_bytes: 2048,
                        ..Limits::default()
                    }
                ),
                Error::Metadata {
                    what: "sparse map",
                    limit: 2048
                }
            ),
            "{form:?}"
        );
    }
}

#[test]
fn a_header_that_is_not_one_is_refused_by_what_is_wrong_with_it() {
    let mut bytes = common::fixture("tar", "ustar.tar");
    bytes[0] ^= 1;
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Error::Checksum
    ));
    let mut bytes = common::fixture("tar", "ustar.tar");
    bytes[124..136].copy_from_slice(b"0000000000x\0");
    sealed(&mut bytes);
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Error::Number(_)
    ));
    // A stream that ends inside a header, or inside a member's data.
    let bytes = common::fixture("tar", "ustar.tar");
    assert!(matches!(
        refused(&bytes[..700], Limits::default()),
        Error::Truncated(_)
    ));
    let data_at = bytes
        .windows(6)
        .position(|window| window == b"hello\n")
        .expect("file.txt's data");
    let mut reader = Reader::new(&bytes[..data_at + 3]);
    while reader
        .next_member()
        .expect("headers")
        .is_some_and(|member| member.name != b"tree/dir/file.txt")
    {}
    assert!(matches!(
        reader.contents(u64::MAX),
        Err(Error::Truncated("a member's data"))
    ));
    assert!(reader.next_member().expect("nothing after").is_none());
    let mut reader = Reader::new(&bytes[..data_at + 3]);
    let mut failed = None;
    while reader.next_member().transpose().is_some() {
        if let Err(error) = std::io::copy(&mut reader.data(), &mut std::io::sink()) {
            failed = Some(error);
            break;
        }
    }
    assert_eq!(
        failed.expect("refused").kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[test]
fn a_header_with_nothing_after_it_is_refused() {
    // A pax header, a long name and a long link, each with no member.
    let pax = [block(b"PaxHeaders/x", b'x', 12), padded(b"12 path=xyz\n")].concat();
    let name = [block(b"././@LongLink", b'L', 4), padded(b"abc\0")].concat();
    let link = [block(b"././@LongLink", b'K', 4), padded(b"abc\0")].concat();
    for preamble in [pax, name, link] {
        assert!(matches!(
            refused(&preamble, Limits::default()),
            Error::Dangling
        ));
        let ended = [preamble.clone(), vec![0; 1024]].concat();
        assert!(matches!(
            refused(&ended, Limits::default()),
            Error::Dangling
        ));
        // Cut inside its own data.
        assert!(matches!(
            refused(&preamble[..520], Limits::default()),
            Error::Truncated(_)
        ));
    }
}

/// The headers that describe the member `README` as `first` and then as
/// `second` -- two pax headers, two long names or two long links -- each
/// beside the error that refuses them; and those that describe the member
/// after a global header by headers before it. Each is read otherwise by
/// GNU tar than by others (`gnu_tar_and_bsdtar_read_a_member_described_twice_or_across_a_global_header`).
fn described_otherwise() -> Vec<(&'static str, Vec<u8>)> {
    let pax_of = |keyword: &str, value: &str| {
        let records = record(&format!("{keyword}={value}"));
        [
            block(b"PaxHeaders/x", b'x', records.len() as u64),
            padded(records.as_bytes()),
        ]
        .concat()
    };
    let pax = |path: &str| pax_of("path", path);
    let long = |flag: u8, name: &str| {
        let data = format!("{name}\0");
        [
            block(b"././@LongLink", flag, data.len() as u64),
            padded(data.as_bytes()),
        ]
        .concat()
    };
    let global = {
        let records = record("comment=21db70be62061aceded28ef1aa62606fde934463");
        [
            block(b"pax_global_header", b'g', records.len() as u64),
            padded(records.as_bytes()),
        ]
        .concat()
    };
    let member = [block(b"README", b'0', 6), padded(b"hello\n")].concat();
    let link = block(b"link", b'2', 0);
    let ended = |parts: &[&[u8]]| [parts.concat(), vec![0; 1024]].concat();
    vec![
        (
            "two pax headers",
            ended(&[&pax("first"), &pax("second"), &member]),
        ),
        (
            "two long names",
            ended(&[&long(b'L', "first"), &long(b'L', "second"), &member]),
        ),
        (
            "two long links",
            ended(&[&long(b'K', "first"), &long(b'K', "second"), &link]),
        ),
        (
            "a pax header before a global header",
            ended(&[&pax("first"), &global, &member]),
        ),
        (
            "a long name before a global header",
            ended(&[&long(b'L', "first"), &global, &member]),
        ),
        (
            "a long link before a global header",
            ended(&[&long(b'K', "first"), &global, &link]),
        ),
        (
            "a long name, then a pax path",
            ended(&[&long(b'L', "first"), &pax("second"), &member]),
        ),
        (
            "a pax path, then a long name",
            ended(&[&pax("first"), &long(b'L', "second"), &member]),
        ),
        (
            "a long link, then a pax linkpath",
            ended(&[&long(b'K', "first"), &pax_of("linkpath", "second"), &link]),
        ),
        (
            "a pax linkpath, then a long link",
            ended(&[&pax_of("linkpath", "first"), &long(b'K', "second"), &link]),
        ),
    ]
}

/// Verifies: REQ-SIGN-202. Technique: decision-table. Oracle: specification.
///
/// A member is described by one pax header, one long name and one long
/// link at most, its name or its link's target by a pax record or a GNU
/// header but not both, and a global header by none of them; anything else
/// is refused by what it is (block contentstrict), one breaker per kind and
/// place. What decides each is what GNU tar and bsdtar make of it
/// (`gnu_tar_and_bsdtar_read_a_member_described_twice_or_across_a_global_header`):
/// each its own reading, where this reader merged two pax headers, spent
/// one before a global header on the global header, and took a pax record
/// over a GNU header.
#[test]
fn a_member_described_twice_or_across_a_global_header_is_refused() {
    let found: Vec<(&str, String)> = described_otherwise()
        .into_iter()
        .map(|(what, bytes)| {
            (
                what,
                atomos_error::said(&refused(&bytes, Limits::default())),
            )
        })
        .collect();
    let second = |what: &str| format!("the tar archive has a second {what} for one member");
    let before = |what: &str| {
        format!("the tar archive has a {what} before a global header, which describes no member")
    };
    let both = |what: &str| {
        format!("the tar archive says one member's {what} in a pax header and a GNU header both")
    };
    assert_eq!(
        found,
        [
            ("two pax headers", second("pax header")),
            ("two long names", second("long name")),
            ("two long links", second("long link")),
            ("a pax header before a global header", before("pax header")),
            ("a long name before a global header", before("long name")),
            ("a long link before a global header", before("long link")),
            ("a long name, then a pax path", both("name")),
            ("a pax path, then a long name", both("name")),
            ("a long link, then a pax linkpath", both("link's target")),
            ("a pax linkpath, then a long link", both("link's target")),
        ]
    );
    // One of each kind, the global header first, a name and a link's
    // target each said once: read, each as it says.
    let global = {
        let records = record("comment=x");
        [
            block(b"pax_global_header", b'g', records.len() as u64),
            padded(records.as_bytes()),
        ]
        .concat()
    };
    let path = record("path=named");
    let linkpath = record("linkpath=aimed");
    let one_each = [
        global,
        block(b"PaxHeaders/x", b'x', path.len() as u64),
        padded(path.as_bytes()),
        block(b"././@LongLink", b'K', 7),
        padded(b"target\0"),
        block(b"link", b'2', 0),
        block(b"PaxHeaders/y", b'x', linkpath.len() as u64),
        padded(linkpath.as_bytes()),
        block(b"././@LongLink", b'L', 5),
        padded(b"long\0"),
        block(b"other", b'2', 0),
        vec![0; 1024],
    ]
    .concat();
    let read: Vec<(Vec<u8>, Vec<u8>)> = read(&one_each)
        .into_iter()
        .map(|(member, _)| (member.name, member.link))
        .collect();
    assert_eq!(
        read,
        [
            (b"pax_global_header".to_vec(), Vec::new()),
            (b"named".to_vec(), b"target".to_vec()),
            (b"long".to_vec(), b"aimed".to_vec()),
        ]
    );
}

#[test]
fn a_size_no_stream_holds_is_refused_not_overflowed() {
    // A pax record's, and a header's own in base-256.
    let pax = pax_member(&["size=18446744073709551615"], b"x", 0);
    assert!(read_with(&pax, Limits::default()).is_err());
    let mut header = block(b"huge", b'0', 0);
    header[124..136].copy_from_slice(&[
        0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ]);
    sealed(&mut header);
    assert!(read_with(&header, Limits::default()).is_err());
    let unbounded = Limits {
        entry_bytes: u64::MAX,
        expanded_bytes: u64::MAX,
        ..Limits::default()
    };
    assert!(matches!(
        read_with(&header, unbounded),
        Err(Error::Truncated(_))
    ));
}

#[test]
fn a_pax_1_0_map_is_read_once_however_long_and_its_count_is_held() {
    let records = [
        "GNU.sparse.major=1",
        "GNU.sparse.minor=0",
        "GNU.sparse.name=s",
        "GNU.sparse.realsize=10",
    ];
    // A count no map holds.
    let huge = b"18446744073709551615\n";
    let bytes = [
        pax_member(&records, b"x", 0)[..1024].to_vec(),
        block(b"x", b'0', 512),
        padded(huge),
    ]
    .concat();
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Error::Sparse("counts more segments than there can be")
    ));
    // A map that goes on past the data it begins.
    let unfinished = [b"1000\n".to_vec(), b"0\n".repeat(253)].concat();
    let bytes = [
        pax_member(&records, b"x", 0)[..1024].to_vec(),
        block(b"x", b'0', 512),
        padded(&unfinished),
    ]
    .concat();
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Error::Sparse("is longer than the data it begins")
    ));
    // A map of four hundred thousand numbers, read in its blocks once.
    let pairs = 200_000;
    let map = [format!("{pairs}\n").into_bytes(), b"0\n".repeat(2 * pairs)].concat();
    let stored = map.len().next_multiple_of(512) as u64;
    let bytes = [
        pax_member(&records, b"x", 0)[..1024].to_vec(),
        block(b"x", b'0', stored),
        padded(&map),
    ]
    .concat();
    // Linear, it is a matter of milliseconds; read again from the start
    // with every block, it took minutes. Counted in the reading thread's
    // own time, which the reading fills and a loaded machine's run queue
    // does not (§5d rule 45).
    let ((), took) = atomos_testkit::own_time::own_time(|| {
        let _ = read_with(&bytes, Limits::default());
    });
    assert!(
        took < atomos_testkit::timeout::Timeout::Answer.duration(),
        "{took:?}"
    );
}

#[test]
fn the_headers_before_a_member_are_held_to_the_metadata_bound_together() {
    let header = |records: &str| {
        [
            block(b"PaxHeaders/x", b'x', records.len() as u64),
            padded(records.as_bytes()),
        ]
        .concat()
    };
    // One of each kind a member may have before it, together past the
    // bound though each is within it.
    let long = |flag: u8| [block(b"././@LongLink", flag, 9_000), padded(&[b'n'; 9_000])].concat();
    let large = record(&format!("comment={}", "c".repeat(9_000)));
    let chained = [long(b'L'), long(b'K'), header(&large), block(b"x", b'0', 0)].concat();
    let limits = Limits {
        metadata_bytes: 20_000,
        ..Limits::default()
    };
    assert!(matches!(
        refused(&chained, limits),
        Error::Metadata {
            what: "pax header",
            limit: 20_000
        }
    ));
    // Tiny records, each counted as what holding it costs.
    let tiny: String = (0..1_000).map(|_| record("a=b")).collect();
    let many = [header(&tiny), block(b"x", b'0', 0)].concat();
    assert!(matches!(
        refused(&many, limits),
        Error::Metadata {
            what: "pax header",
            ..
        }
    ));
    // The same within the bound reads.
    let one = [header(&large), block(b"x", b'0', 0)].concat();
    assert_eq!(read_with(&one, limits).expect("read")[0].0.records.len(), 1);
}

#[test]
fn a_global_header_is_handed_over_unapplied() {
    let global = record("uname=nobody0");
    let bytes = [
        block(b"pax_global_header", b'g', global.len() as u64),
        padded(global.as_bytes()),
        block(b"after", b'0', 0),
    ]
    .concat();
    let read = read(&bytes);
    assert_eq!(read[0].0.kind, Kind::GlobalHeader);
    assert_eq!(
        read[0].0.records,
        [("uname".to_owned(), b"nobody0".to_vec())]
    );
    assert_eq!(read[0].0.size, 0);
    assert_eq!(
        (read[1].0.name.as_slice(), read[1].0.user.as_slice()),
        (&b"after"[..], &b""[..])
    );
}

/// Verifies: REQ-DEP-289. Technique: partition. Oracle: specification.
///
/// A global header whose records are comments alone applies nothing to
/// the members after it; one with any other record -- first or after a
/// comment -- names that record's keyword; a member of another kind,
/// its own pax records whatever they are, names none (POSIX `pax`,
/// "pax Extended Header": a comment is ignored by every reader).
#[test]
fn a_global_header_applies_a_record_but_a_comment() {
    let global = |lines: &[&str]| {
        let records: String = lines.iter().map(|line| record(line)).collect();
        [
            block(b"pax_global_header", b'g', records.len() as u64),
            padded(records.as_bytes()),
            block(b"after", b'0', 0),
        ]
        .concat()
    };
    let commit = "comment=21db70be62061aceded28ef1aa62606fde934463";
    for (lines, applied) in [
        (&[commit][..], None),
        (&[commit, "comment=again"][..], None),
        (&["path=elsewhere"][..], Some("path")),
        (&[commit, "uname=nobody0"][..], Some("uname")),
        (&["size=99", "path=elsewhere"][..], Some("size")),
    ] {
        let read = read(&global(lines));
        assert_eq!(read[0].0.applied_global_record(), applied, "{lines:?}");
        assert_eq!(read[1].0.applied_global_record(), None);
    }
    let own = record("path=elsewhere");
    let member = [
        block(b"PaxHeaders/x", b'x', own.len() as u64),
        padded(own.as_bytes()),
        block(b"x", b'0', 0),
    ]
    .concat();
    let read = read(&member);
    assert_eq!(read[0].0.name, b"elsewhere");
    assert_eq!(read[0].0.applied_global_record(), None);
}

#[test]
fn every_kind_of_member_reads_as_its_flag_says() {
    for (flag, kind) in [
        (b'0', Kind::Regular),
        (0, Kind::Regular),
        (b'1', Kind::HardLink),
        (b'2', Kind::Symlink),
        (b'3', Kind::CharacterDevice),
        (b'4', Kind::BlockDevice),
        (b'5', Kind::Directory),
        (b'6', Kind::Fifo),
        (b'7', Kind::Contiguous),
        (b'V', Kind::Other(b'V')),
    ] {
        let read = read(&block(b"member", flag, 0));
        assert_eq!(read[0].0.kind, kind, "{flag}");
    }
    // An old archive's directory: no flag, a slash.
    assert_eq!(read(&block(b"old/", 0, 0))[0].0.kind, Kind::Directory);
}

/// The kinds whose header is the whole member: each one's type flag, a
/// name for it and the kind it reads as -- an archive older than ustar's
/// directory, no flag and a slash, among them.
const HEADER_ONLY: [(u8, &[u8], Kind); 7] = [
    (b'1', b"hard", Kind::HardLink),
    (b'2', b"soft", Kind::Symlink),
    (b'3', b"character", Kind::CharacterDevice),
    (b'4', b"block", Kind::BlockDevice),
    (b'5', b"directory", Kind::Directory),
    (b'6', b"fifo", Kind::Fifo),
    (0, b"old/", Kind::Directory),
];

/// `block` with `link` in its link field, sealed again.
fn with_link(mut block: Vec<u8>, link: &[u8]) -> Vec<u8> {
    block[157..157 + link.len()].copy_from_slice(link);
    sealed(&mut block);
    block
}

/// A pax header of `lines`, as a member's preamble.
fn pax_header(lines: &[&str]) -> Vec<u8> {
    let records: String = lines.iter().map(|line| record(line)).collect();
    [
        block(b"PaxHeaders/x", b'x', records.len() as u64),
        padded(records.as_bytes()),
    ]
    .concat()
}

/// `first`, then a regular member `after` of `data`, then the end.
fn then_after(first: &[u8], data: &[u8]) -> Vec<u8> {
    [
        first,
        &block(b"after", b'0', data.len() as u64),
        &padded(data),
        &[0; 1024][..],
    ]
    .concat()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SIGN-220. Technique: property. Oracle: reference.
    ///
    /// A link, a device, a FIFO or a directory is its header alone: read,
    /// it is handed with no data and its size nought, and the member after
    /// it is read at the next block, its data whole; or, where it states a
    /// size the readers part ways over, refused naming it, its kind and the
    /// size. The size it
    /// states is the header's field, or a pax `size` record's before it.
    /// The reference is how GNU tar, Go's `archive/tar` and libarchive read
    /// the member after it, from their sources. Go's `reader.go`,
    /// `handleRegularFile`: `if isHeaderOnlyType(hdr.Typeflag) { nb = 0 }`
    /// after the pax records are merged, `common.go`'s `isHeaderOnlyType`
    /// naming these six flags. GNU tar 1.35's `src/list.c`, listing:
    /// `read_header` sets a hard link's size field to nought ("links 0
    /// size on tape"), `decode_header` applies a pax `size` after it, and
    /// `skim_member` passes over no data for a directory's flag and the
    /// size of every other kind; its newest (commit 67981bb of 2026-06-20)
    /// sets a device's, a FIFO's and a symbolic link's field to nought too
    /// -- "Be generous and accept any size as zero" -- and passes over no
    /// data where `member_is_dir` (19a3a73 of 2026-07-23), an old
    /// archive's directory among them. libarchive 3.8.12's
    /// `archive_read_support_format_tar.c` reads a hard link's size as data
    /// in an archive it takes for pax. So a directory's size is nought to
    /// every one of them and read so; any other size not nought is
    /// refused.
    #[test]
    fn a_member_of_a_kind_with_no_data_is_its_header_alone_or_refused_by_its_size(
        which in 0..HEADER_ONLY.len(),
        stated in prop_oneof![Just(0u64), 1u64..=0o777_7777_7777],
        record in prop::option::of(prop_oneof![Just(0u64), 1u64..1 << 40]),
        data in prop::collection::vec(any::<u8>(), 0..1500),
    ) {
        let (flag, name, kind) = HEADER_ONLY[which];
        let header = with_link(block(name, flag, stated), b"target");
        let first = match record {
            Some(size) => [pax_header(&[format!("size={size}").as_str()]), header].concat(),
            None => header,
        };
        let read = read_with(&then_after(&first, &data), Limits::default());
        let size = record.unwrap_or(stated);
        if size != 0 && flag != b'5' {
            prop_assert!(
                matches!(
                    &read,
                    Err(Error::SizedWithoutData { name: named, kind: of, size: said })
                        if named.as_bytes() == name && *of == kind && *said == size
                ),
                "{read:?}"
            );
            return Ok(());
        }
        let read = read.expect("read");
        prop_assert_eq!(read.len(), 2);
        let (member, contents) = &read[0];
        prop_assert_eq!(
            (member.name.as_slice(), member.kind, member.size, contents.len()),
            (name, kind, 0, 0)
        );
        let (after, contents) = &read[1];
        prop_assert_eq!(
            (after.name.as_slice(), after.size, contents),
            (&b"after"[..], data.len() as u64, &data)
        );
    }
}

/// GNU's dump directory, as `tar -g` writes one, named with a slash by its
/// header and by a pax `path`: the names it held, each after a letter, its
/// data -- rows of the table below that read.
fn dump_directories() -> Vec<(String, Vec<u8>, Option<String>)> {
    let names = b"Ya\0Nb\0\0";
    let mut rows = Vec::new();
    for size in [0, names.len()] {
        rows.push((
            format!("D named dir/, {size} bytes"),
            then_after(
                &[block(b"dir/", b'D', size as u64), padded(&names[..size])].concat(),
                b"x",
            ),
            None,
        ));
    }
    rows.push((
        "D named dir/ by pax".to_owned(),
        then_after(
            &[
                pax_header(&["path=dir/"]),
                block(b"dir", b'D', names.len() as u64),
                padded(names),
            ]
            .concat(),
            b"x",
        ),
        None,
    ));
    rows
}

/// Verifies: REQ-SIGN-220. Technique: decision-table. Oracle: specification.
///
/// Where the readers a member of a kind without data is read like part
/// ways over it, the archive is refused by what it holds, naming the
/// member, its kind and the size it states, one row per kind and way: a size field not nought of a hard or
/// symbolic link, a device, a FIFO and an old archive's directory (GNU tar
/// 1.35's listing or libarchive in a pax archive take it for data, the
/// others not); a pax `size` of every such kind but a directory, which GNU
/// tar applies after the header's field and passes over as data. A
/// directory's size and a size of nought read. A member of a kind with
/// data whose name ends in a slash -- a regular, a contiguous, a GNU
/// sparse file, a volume's label -- said by the header or a pax `path`,
/// which libarchive takes for a directory and Go and Python for a member
/// with data, is refused; a slash after no flag, a name without one and
/// GNU's dump directory (`D`), which every reader takes for a directory
/// with its list of names as data (libarchive 3.8.12's
/// `archive_read_support_format_tar.c` sets `AE_IFDIR` and keeps the data
/// to pass over, GNU tar reads the list, Go reads the data of a flag it
/// does not know), read. A sparse map in pax records on a member that is no regular
/// file -- a directory, a link, a contiguous file -- which GNU tar reads as
/// a sparse file's whatever its kind and Go refuses, is refused.
#[test]
fn a_member_whose_data_the_readers_part_ways_over_is_refused() {
    let sized = |name: &str, kind: Kind, size: u64| {
        atomos_error::said(&Error::SizedWithoutData {
            name: name.to_owned(),
            kind,
            size,
        })
    };
    let slashed = |name: &str| atomos_error::said(&Error::Slashed(name.to_owned()));
    let sparse = "the tar archive has a sparse file whose map describes a member that is no \
                  regular file"
        .to_owned();
    assert_eq!(
        sized("soft", Kind::Symlink, 600),
        "the tar archive gives the symbolic link soft a size of 600 bytes, though a symbolic \
         link has no data"
    );
    assert_eq!(
        sized("pipe", Kind::Fifo, 512),
        "the tar archive gives the FIFO pipe a size of 512 bytes, though a FIFO has no data"
    );
    assert_eq!(
        slashed("dir/"),
        "the tar archive has a member dir/ whose name ends in a slash but that is no directory"
    );
    let mut cases: Vec<(String, Vec<u8>, Option<String>)> = Vec::new();
    for (flag, name, kind) in HEADER_ONLY {
        let named = String::from_utf8_lossy(name).into_owned();
        for size in [600, 0] {
            cases.push((
                format!("{named} of field {size}"),
                then_after(&block(name, flag, size), b"x"),
                (size != 0 && flag != b'5').then(|| sized(&named, kind, size)),
            ));
        }
        for (size, refused) in [("size=1", flag != b'5'), ("size=0", false)] {
            cases.push((
                format!("{named} {size}"),
                then_after(
                    &[pax_header(&[size]), block(name, flag, 600)].concat(),
                    b"x",
                ),
                refused.then(|| sized(&named, kind, 1)),
            ));
        }
    }
    for flag in *b"07SV" {
        for size in [0, 5] {
            cases.push((
                format!("{flag} named dir/, {size} bytes"),
                then_after(&block(b"dir/", flag, size), &[]),
                Some(slashed("dir/")),
            ));
        }
        cases.push((
            format!("{flag} named dir/ by pax"),
            then_after(
                &[pax_header(&["path=dir/"]), block(b"dir", flag, 0)].concat(),
                &[],
            ),
            Some(slashed("dir/")),
        ));
    }
    for flag in *b"07" {
        cases.push((
            format!("{flag} named file"),
            then_after(&block(b"file", flag, 0), &[]),
            None,
        ));
    }
    cases.extend(dump_directories());
    let map = [
        "GNU.sparse.major=1",
        "GNU.sparse.minor=0",
        "GNU.sparse.realsize=512",
    ];
    for (flag, name) in [(b'5', &b"d"[..]), (b'2', b"l"), (b'7', b"c")] {
        cases.push((
            format!("a sparse map on {flag}"),
            then_after(&[pax_header(&map), block(name, flag, 0)].concat(), &[]),
            Some(sparse.clone()),
        ));
    }
    for (what, bytes, refused) in cases {
        let read = read_with(&bytes, Limits::default());
        match refused {
            Some(said) => assert_eq!(
                read.map_err(|error| atomos_error::said(&error)).err(),
                Some(said),
                "{what}"
            ),
            None => assert!(read.is_ok_and(|members| members.len() == 2), "{what}"),
        }
    }
}

/// The refusal of a size on a member without data names the member's kind
/// in words, whichever kind the error carries: the reader builds it for
/// the kinds without data alone, but its fields are public and a caller
/// may carry any kind in it.
#[test]
fn a_refused_size_names_every_kind_of_member_in_words() {
    for (kind, noun) in [
        (Kind::Regular, "regular file"),
        (Kind::HardLink, "hard link"),
        (Kind::Symlink, "symbolic link"),
        (Kind::CharacterDevice, "character device"),
        (Kind::BlockDevice, "block device"),
        (Kind::Directory, "directory"),
        (Kind::Fifo, "FIFO"),
        (Kind::Contiguous, "contiguous file"),
        (Kind::GlobalHeader, "global header"),
        (Kind::Other(b'V'), "member of the type flag `V`"),
    ] {
        assert_eq!(
            atomos_error::said(&Error::SizedWithoutData {
                name: "m".to_owned(),
                kind,
                size: 1,
            }),
            format!(
                "the tar archive gives the {noun} m a size of 1 bytes, though a {noun} has no data"
            ),
            "{kind:?}"
        );
    }
}

/// Verifies: REQ-SIGN-221. Technique: partition. Oracle: specification.
///
/// A link's target is handed for a hard or a symbolic link alone, as
/// `Member::link` says, whichever of the header's field, a pax
/// `linkpath` and a GNU long link says it: another kind's header may carry
/// the field (libarchive's and Python's readers hand it over, GNU tar
/// ignores it), and it says nothing of that member.
#[test]
fn a_link_s_target_is_handed_for_a_link_alone() {
    let mut archive = Vec::new();
    for (flag, name) in [
        (b'0', &b"file"[..]),
        (b'1', b"hard"),
        (b'2', b"soft"),
        (b'3', b"character"),
        (b'4', b"block"),
        (b'5', b"directory"),
        (b'6', b"fifo"),
        (b'7', b"contiguous"),
    ] {
        archive.extend(with_link(block(name, flag, 0), b"field"));
        archive.extend(pax_header(&["linkpath=record"]));
        archive.extend(block(&[name, b"-pax"].concat(), flag, 0));
        archive.extend(block(b"././@LongLink", b'K', 5));
        archive.extend(padded(b"long\0"));
        archive.extend(block(&[name, b"-long"].concat(), flag, 0));
    }
    archive.extend([0; 1024]);
    let read: Vec<(String, Vec<u8>)> = read(&archive)
        .into_iter()
        .map(|(member, _)| {
            (
                String::from_utf8_lossy(&member.name).into_owned(),
                member.link,
            )
        })
        .collect();
    let mut expected = Vec::new();
    for name in [
        "file",
        "hard",
        "soft",
        "character",
        "block",
        "directory",
        "fifo",
        "contiguous",
    ] {
        let linked = matches!(name, "hard" | "soft");
        for (suffix, target) in [("", &b"field"[..]), ("-pax", b"record"), ("-long", b"long")] {
            expected.push((
                format!("{name}{suffix}"),
                if linked { target.to_vec() } else { Vec::new() },
            ));
        }
    }
    assert_eq!(read, expected);
}

/// Verifies: REQ-SIGN-221. Technique: partition. Oracle: specification.
///
/// A device's major and minor numbers are handed for a character or a
/// block device alone, as `Member::device` says: another kind's ustar
/// header carries the fields too, and they say nothing of that member.
#[test]
fn a_device_s_numbers_are_handed_for_a_device_alone() {
    let mut archive = Vec::new();
    let kinds = [
        (b'0', &b"file"[..]),
        (b'1', b"hard"),
        (b'2', b"soft"),
        (b'3', b"character"),
        (b'4', b"block"),
        (b'5', b"directory"),
        (b'6', b"fifo"),
        (b'7', b"contiguous"),
    ];
    for (flag, name) in kinds {
        let mut header = block(name, flag, 0);
        header[329..337].copy_from_slice(b"0000003\0");
        header[337..345].copy_from_slice(b"0000004\0");
        sealed(&mut header);
        archive.extend(header);
    }
    archive.extend([0; 1024]);
    let read: Vec<(String, (u32, u32))> = read(&archive)
        .into_iter()
        .map(|(member, _)| {
            (
                String::from_utf8_lossy(&member.name).into_owned(),
                member.device,
            )
        })
        .collect();
    let expected: Vec<(String, (u32, u32))> = kinds
        .iter()
        .map(|(flag, name)| {
            (
                String::from_utf8_lossy(name).into_owned(),
                if matches!(flag, b'3' | b'4') {
                    (3, 4)
                } else {
                    (0, 0)
                },
            )
        })
        .collect();
    assert_eq!(read, expected);
}

/// The pax record of `line`, `keyword=value`, its length in front.
fn record(line: &str) -> String {
    let body = format!(" {line}\n");
    let mut length = body.len() + 1;
    loop {
        let record = format!("{length}{body}");
        if record.len() == length {
            return record;
        }
        length = record.len();
    }
}

/// A pax header of `lines`, then a regular member named `name` of `stored`
/// bytes of data.
fn pax_member(lines: &[&str], name: &[u8], stored: u64) -> Vec<u8> {
    let records: String = lines.iter().map(|line| record(line)).collect();
    [
        block(b"PaxHeaders/x", b'x', records.len() as u64),
        padded(records.as_bytes()),
        block(name, b'0', stored),
        padded(&vec![b'd'; usize::try_from(stored).expect("small")]),
    ]
    .concat()
}

#[test]
fn a_pax_record_that_is_no_number_where_one_should_be_is_refused() {
    for line in ["size=1x2", "uid=-12", "mtime=1.2.3", "mtime=x"] {
        assert!(
            matches!(
                refused(&pax_member(&[line], b"x", 0), Limits::default()),
                Error::RecordNumber(_)
            ),
            "{line}"
        );
    }
    assert_eq!(read(&pax_member(&["path=y"], b"x", 0))[0].0.name, b"y");
    let bytes = [
        block(b"PaxHeaders/x", b'x', 6),
        padded(b"6 nox\n"),
        block(b"x", b'0', 0),
    ]
    .concat();
    assert!(matches!(refused(&bytes, Limits::default()), Error::Record));
}

#[test]
fn a_sparse_map_that_is_not_one_is_refused() {
    // Pax's version 0.1 with no size, a map past the size, and segments out
    // of order or that do not add up to what is stored.
    for (lines, stored) in [
        (
            &[
                "GNU.sparse.major=0",
                "GNU.sparse.minor=1",
                "GNU.sparse.map=0,1",
            ][..],
            1,
        ),
        (&["GNU.sparse.size=4", "GNU.sparse.map=2,4"][..], 4),
        (&["GNU.sparse.size=9", "GNU.sparse.map=4,1,0,1"][..], 2),
        (&["GNU.sparse.size=9", "GNU.sparse.map=0,1"][..], 5),
        (&["GNU.sparse.size=9", "GNU.sparse.map=0,x"][..], 1),
        (&["GNU.sparse.size=9", "GNU.sparse.map=0"][..], 1),
    ] {
        let refused = refused(&pax_member(lines, b"s", stored), Limits::default());
        assert!(
            matches!(refused, Error::Sparse(_) | Error::RecordNumber(_)),
            "{lines:?}: {refused:?}"
        );
    }
    // Version 1.0: its map at the start of the data, longer than the data.
    let bytes = pax_member(
        &[
            "GNU.sparse.major=1",
            "GNU.sparse.minor=0",
            "GNU.sparse.realsize=9",
            "GNU.sparse.name=s",
        ],
        b"x",
        3,
    );
    assert!(matches!(
        refused(&bytes, Limits::default()),
        Error::Sparse(_) | Error::Truncated(_)
    ));
}

#[test]
fn a_reader_that_fails_is_said_and_one_interrupted_reads_on() {
    let bytes = common::fixture("tar", "ustar.tar");
    let interrupted = read_with_reader(common::Interrupted::new(&bytes));
    assert_eq!(
        interrupted.expect("read through the interruptions").len(),
        9
    );
    assert!(matches!(
        read_with_reader(common::Failing),
        Err(Error::Read(_))
    ));
    // Failing inside a member's data -- the cafe file.txt's, after two of its bytes
    // -- and in the padding after it.
    for after in [1024 + 2, 1024 + 10] {
        let failed = read_with_reader(common::FailingAfter::new(&bytes, after));
        assert!(matches!(failed, Err(Error::Read(_))), "{after}: {failed:?}");
    }
    let mut reader = Reader::new(common::FailingAfter::new(&bytes, 1024 + 2));
    reader.next_member().expect("tree/").expect("a member");
    reader
        .next_member()
        .expect("the cafe file.txt")
        .expect("a member");
    let mut piece = [0u8; 64];
    assert_eq!(reader.data().read(&mut piece).expect("two bytes"), 2);
    let failed = reader.data().read(&mut piece).expect_err("failed");
    assert_eq!(failed.kind(), std::io::ErrorKind::Other);
}

/// Every member `bytes` reads as.
fn read_with_reader(bytes: impl Read) -> Result<Vec<Member>, Error> {
    let mut reader = Reader::new(bytes);
    let mut out = Vec::new();
    while let Some(member) = reader.next_member()? {
        reader.contents(u64::MAX)?;
        out.push(member);
    }
    Ok(out)
}

#[test]
#[ignore = "an oracle: needs the pinned GNU tar and bsdtar, and unshare, and the mechanism stage runs it"]
fn what_gnu_tar_and_bsdtar_write_now_reads_as_the_tree_it_was_made_from() {
    // The fixtures, as the pinned programs write them today: a tree of
    // every kind a user's archive holds, a long name and link, and a sparse
    // file, in each format each writes.
    let place = common::place("tar-made");
    let tree = place.path().join("tree");
    let deep = tree.join(format!("{}/{}", "d".repeat(120), "e".repeat(110)));
    std::fs::create_dir_all(&deep).expect("made");
    std::fs::write(deep.join("deep.txt"), "deep\n").expect("written");
    atomos_testkit_programs::executable::write(tree.join("run.sh"), "#!/bin/sh\n", 0o755);
    std::os::unix::fs::symlink("t/".repeat(80), tree.join("far")).expect("a link");
    atomos_testkit::links::hard(tree.join("run.sh"), tree.join("to-run")).expect("a link");
    let sparse = std::fs::File::create(tree.join("sparse.img")).expect("made");
    sparse.set_len(1 << 20).expect("sized");
    std::os::unix::fs::FileExt::write_at(&sparse, b"middle", 524_288).expect("written");
    let mut file = vec![0u8; 1 << 20];
    file[524_288..524_294].copy_from_slice(b"middle");
    for (program, arguments) in [
        (
            &common::oracle::TAR,
            &["--format=pax", "--sparse", "-cf", "made.tar", "tree"][..],
        ),
        (
            &common::oracle::TAR,
            &["--format=gnu", "--sparse", "-cf", "made.tar", "tree"][..],
        ),
        (
            &common::oracle::BSDTAR,
            &["--format=pax", "--read-sparse", "-cf", "made.tar", "tree"][..],
        ),
        (
            &common::oracle::BSDTAR,
            &["--format=gnutar", "-cf", "made.tar", "tree"][..],
        ),
    ] {
        let _ = common::oracle::asked(program, arguments, place.path());
        let bytes = std::fs::read(place.path().join("made.tar")).expect("made");
        let read: BTreeMap<Vec<u8>, (Member, Vec<u8>)> = read(&bytes)
            .into_iter()
            .map(|(member, contents)| (member.name.clone(), (member, contents)))
            .collect();
        let said = format!("{} {arguments:?}", program.name);
        let deep_name = format!("tree/{}/{}/deep.txt", "d".repeat(120), "e".repeat(110));
        assert_eq!(read[deep_name.as_bytes()].1, b"deep\n", "{said}");
        assert_eq!(
            read[&b"tree/far"[..]].0.link,
            "t/".repeat(80).as_bytes(),
            "{said}"
        );
        assert_eq!(read[&b"tree/run.sh"[..]].0.mode, 0o755, "{said}");
        let (run, to_run) = (&read[&b"tree/run.sh"[..]], &read[&b"tree/to-run"[..]]);
        assert!(
            (run.0.kind, to_run.0.kind) == (Kind::Regular, Kind::HardLink)
                || (run.0.kind, to_run.0.kind) == (Kind::HardLink, Kind::Regular),
            "{said}"
        );
        assert!(read[&b"tree/sparse.img"[..]].1 == file, "{said}");
        std::fs::remove_file(place.path().join("made.tar")).expect("removed");
    }
}

/// What `program` lays of each archive of [`described_otherwise`]: whether
/// it ended well, and the names it lays, each a link's with its target.
fn laid_by(program: &common::oracle::Program) -> Vec<(&'static str, bool, Vec<String>)> {
    let place = common::place("tar-described");
    described_otherwise()
        .into_iter()
        .enumerate()
        .map(|(at, (what, bytes))| {
            let out = place.path().join(format!("out-{at}"));
            std::fs::create_dir(&out).expect("made");
            std::fs::write(place.path().join(format!("{at}.tar")), bytes).expect("written");
            let output = common::oracle::tried(program, &["-xf", &format!("../{at}.tar")], &out);
            let (ended, complained) = (output.status, String::from_utf8_lossy(&output.stderr));
            // A failure is the program's own refusal, said in its name --
            // never the namespace's or the overlay's.
            assert!(
                ended.success() || complained.starts_with(&format!("{}: ", program.name)),
                "{} on {what}: {ended}: {complained}",
                program.name
            );
            let mut laid: Vec<String> = std::fs::read_dir(&out)
                .expect("listed")
                .map(|entry| {
                    let path = entry.expect("an entry").path();
                    let name = path
                        .file_name()
                        .expect("a name")
                        .to_string_lossy()
                        .into_owned();
                    match std::fs::read_link(&path) {
                        Ok(target) => format!("{name} -> {}", target.display()),
                        Err(_) => name,
                    }
                })
                .collect();
            laid.sort();
            (what, ended.success(), laid)
        })
        .collect()
}

/// Verifies: REQ-SIGN-202. Technique: differential. Oracle: reference.
///
/// What this reader refuses as a member described twice, by a pax record
/// and a GNU header both, or across a global header, the extractors read
/// each their own way (block contentstrict): GNU tar takes the last of two
/// headers of a kind, a pax record over a GNU header, and carries what
/// comes before a global header over it to the member after it; bsdtar
/// fails on a second pax header, takes the first of a pax path and a long
/// name, and lays no link of a long link's target given twice, beside a
/// pax linkpath or before a global header. Each archive of
/// [`described_otherwise`] extracted by GNU tar and libarchive's bsdtar,
/// Debian's.
#[test]
#[ignore = "an oracle: needs the pinned GNU tar and bsdtar, and unshare, and the mechanism stage runs it"]
fn gnu_tar_and_bsdtar_read_a_member_described_twice_or_across_a_global_header() {
    let gnu = laid_by(&common::oracle::TAR);
    let bsd = laid_by(&common::oracle::BSDTAR);
    let laid = |names: &[&str]| {
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        gnu,
        [
            ("two pax headers", true, laid(&["second"])),
            ("two long names", true, laid(&["second"])),
            ("two long links", true, laid(&["link -> second"])),
            (
                "a pax header before a global header",
                true,
                laid(&["first"])
            ),
            ("a long name before a global header", true, laid(&["first"])),
            (
                "a long link before a global header",
                true,
                laid(&["link -> first"])
            ),
            ("a long name, then a pax path", true, laid(&["second"])),
            ("a pax path, then a long name", true, laid(&["first"])),
            (
                "a long link, then a pax linkpath",
                true,
                laid(&["link -> second"])
            ),
            (
                "a pax linkpath, then a long link",
                true,
                laid(&["link -> first"])
            ),
        ]
    );
    // bsdtar refuses a second pax header, though it lays what the last
    // says, takes the first of a pax record and a GNU long name, and lays
    // no link of the target a long link names twice, beside a pax
    // linkpath, or before a global header.
    assert_eq!(
        bsd,
        [
            ("two pax headers", false, laid(&["second"])),
            ("two long names", true, laid(&["second"])),
            ("two long links", true, laid(&["link"])),
            (
                "a pax header before a global header",
                true,
                laid(&["first"])
            ),
            ("a long name before a global header", true, laid(&["first"])),
            ("a long link before a global header", true, laid(&["link"])),
            ("a long name, then a pax path", true, laid(&["first"])),
            ("a pax path, then a long name", true, laid(&["first"])),
            ("a long link, then a pax linkpath", true, laid(&["link"])),
            ("a pax linkpath, then a long link", true, laid(&["link"])),
        ]
    );
}

/// What `program` lists of a member of each kind of [`HEADER_ONLY`] whose
/// header says 600 bytes, the member `after` in the next block -- and of a
/// hard link so after a pax global header, which makes the archive one of
/// pax to libarchive: whether it ended well, and the names it listed.
fn listed_by(program: &common::oracle::Program) -> Vec<(String, bool, Vec<String>)> {
    let place = common::place("tar-header-only");
    let global = {
        let records = record("comment=x");
        [
            block(b"pax_global_header", b'g', records.len() as u64),
            padded(records.as_bytes()),
        ]
        .concat()
    };
    HEADER_ONLY
        .iter()
        .map(|(flag, name, _)| {
            (
                String::from_utf8_lossy(name).into_owned(),
                with_link(block(name, *flag, 600), b"target"),
            )
        })
        .chain([(
            "hard after a global header".to_owned(),
            [global, with_link(block(b"hard", b'1', 600), b"target")].concat(),
        )])
        .enumerate()
        .map(|(at, (named, first))| {
            let file = format!("{at}.tar");
            std::fs::write(place.path().join(&file), then_after(&first, b"x")).expect("written");
            let output = common::oracle::tried(program, &["-tf", &file], place.path());
            let listed = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::to_owned)
                .collect();
            (named, output.status.success(), listed)
        })
        .collect()
}

/// Verifies: REQ-SIGN-220. Technique: differential. Oracle: reference.
///
/// What the pinned readers list of a link, a device, a FIFO or a directory
/// whose header says 600 bytes, the next member in the block after it.
/// libarchive's bsdtar 3.7.4 reads every one as its header alone and lists
/// the member after it, but for a hard link in an archive it takes for pax,
/// whose 600 bytes it passes over as data. Debian's GNU tar 1.35, listing,
/// reads a hard link and a directory as their header alone, and passes
/// 600 bytes over as the data of a symbolic link, a device, a FIFO and an
/// old archive's directory, the member after it unseen (its newest,
/// unreleased, reads them as bsdtar does: `read_header` since 67981bb of
/// 2026-06-20, `member_is_dir` since 19a3a73 of 2026-07-23). So this reader
/// reads the directory as both do and refuses the others, which the two
/// part ways over (`a_member_whose_data_the_readers_part_ways_over_is_refused`);
/// when Debian's GNU tar or libarchive moves on, its rows here change, and
/// this test says so.
#[test]
#[ignore = "an oracle: needs the pinned GNU tar and bsdtar, and unshare, and the mechanism stage runs it"]
fn gnu_tar_and_bsdtar_list_the_member_after_one_of_a_kind_with_no_data() {
    let both = |name: &str, first: &str| {
        (
            name.to_owned(),
            true,
            vec![first.to_owned(), "after".to_owned()],
        )
    };
    let alone = |name: &str, first: &str| (name.to_owned(), true, vec![first.to_owned()]);
    assert_eq!(
        listed_by(&common::oracle::BSDTAR),
        [
            both("hard", "hard"),
            both("soft", "soft"),
            both("character", "character"),
            both("block", "block"),
            both("directory", "directory"),
            both("fifo", "fifo"),
            both("old/", "old/"),
            alone("hard after a global header", "hard"),
        ]
    );
    assert_eq!(
        listed_by(&common::oracle::TAR),
        [
            both("hard", "hard"),
            alone("soft", "soft"),
            alone("character", "character"),
            alone("block", "block"),
            both("directory", "directory"),
            alone("fifo", "fifo"),
            alone("old/", "old/"),
            both("hard after a global header", "hard"),
        ]
    );
}
