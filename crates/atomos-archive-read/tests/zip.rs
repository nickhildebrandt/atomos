// SPDX-License-Identifier: Apache-2.0

//! The ZIP reader, held to implementations that are not it (§7): what
//! Info-ZIP's zip 3.0 and 7-Zip 25.01 write -- deflated and stored, with
//! data descriptors, in ZIP64, by bzip2, LZMA and Deflate64, encrypted --
//! read as the tree they were made from
//! (`tests/fixtures/zip/make-fixtures.sh`), and what Info-ZIP's zip writes
//! today (the oracle); entries read from those archives copied as they are
//! stored; any bytes read or refused; and every refusal of a hostile
//! archive, by its name. The writer's own tests are `atomos-archive`'s.

mod common;

use std::collections::BTreeMap;
use std::io::{Cursor, Read};

use atomos_archive::zip::{
    Encryption, Error as WriteError, Header, Kind, Method, Stored, System, Writer,
};
use atomos_archive_read::limits::{Budget, Limits};
use atomos_archive_read::zip::{self, Entry, Error};
use proptest::prelude::*;

/// When every file of the fixtures' tree was last modified.
const MTIME: i64 = 1_797_724_800;

/// The archive `bytes` hold, held to `limits`.
fn listed_with(bytes: &[u8], limits: &Limits) -> Result<zip::Archive, Error> {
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
            let data = entry
                .contents(&mut input, &mut Budget::new(u64::MAX))
                .expect("its data");
            (entry.name.clone(), (entry, data))
        })
        .collect()
}

/// The lines file of the tree: four hundred of one line.
fn lines() -> Vec<u8> {
    "a line deflate makes small\n".repeat(400).into_bytes()
}

/// The fixtures' tree, each entry's kind, its mode and its data.
fn fixture_tree() -> BTreeMap<String, (Kind, u32, Vec<u8>)> {
    [
        ("tree/", (Kind::Directory, 0o040_755, vec![])),
        (
            "tree/caf\u{e9}.txt",
            (Kind::File, 0o100_644, b"caf\n".to_vec()),
        ),
        ("tree/dir/", (Kind::Directory, 0o040_755, vec![])),
        (
            "tree/dir/file.txt",
            (Kind::File, 0o100_644, b"hello\n".to_vec()),
        ),
        ("tree/dir/lines.txt", (Kind::File, 0o100_644, lines())),
        (
            "tree/dir/link",
            (Kind::Symlink, 0o120_777, b"file.txt".to_vec()),
        ),
        (
            "tree/dir/run.sh",
            (Kind::File, 0o100_755, b"#!/bin/sh\nexit 0\n".to_vec()),
        ),
        (
            "tree/dir/same.txt",
            (Kind::File, 0o100_644, vec![b'x'; 3000]),
        ),
    ]
    .into_iter()
    .map(|(name, shown)| (name.to_owned(), shown))
    .collect()
}

#[test]
fn every_form_info_zip_writes_reads_as_the_tree_it_was_made_from() {
    for archive in [
        "info-zip.zip",
        "info-zip-stored.zip",
        "info-zip-zip64.zip",
        "info-zip-described.zip",
        "info-zip-described-zip64.zip",
    ] {
        let read = contents(&common::fixture("zip", archive));
        let shown: BTreeMap<_, _> = read
            .iter()
            .map(|(name, (entry, data))| {
                (
                    name.clone(),
                    (entry.kind, entry.unix_mode().expect("a mode"), data.clone()),
                )
            })
            .collect();
        assert_eq!(shown, fixture_tree(), "{archive}");
        for (name, (entry, _)) in &read {
            assert_eq!(entry.system, System::Unix, "{archive}: {name}");
            assert_eq!(entry.mtime, Some(MTIME), "{archive}: {name}");
            assert!(entry.encryption.is_none(), "{archive}: {name}");
            assert!(entry.civil().is_some(), "{archive}: {name}");
            // Info-ZIP stores what deflate would make larger -- once it has
            // tried, which a writer to a pipe cannot take back.
            let piped = archive.contains("described");
            let stored = archive == "info-zip-stored.zip"
                || entry.kind != Kind::File
                || (!piped && entry.size < 20);
            assert_eq!(entry.method == Method::Stored, stored, "{archive}: {name}");
            let described = piped && entry.kind != Kind::Directory;
            assert_eq!(entry.flags & 8 != 0, described, "{archive}: {name}");
        }
    }
}

#[test]
fn a_name_in_utf8_reads_as_itself_flagged_or_written_on_unix() {
    let flagged = listed(&common::fixture("zip", "7zip-utf8.zip"));
    let [cafe] = &flagged.entries[..] else {
        panic!("one entry");
    };
    assert_eq!(cafe.name, "tree/caf\u{e9}.txt");
    assert_eq!(cafe.flags & (1 << 11), 1 << 11);
    // Info-ZIP's zip flags no name, and writes it as UNIX has it.
    let unflagged = listed(&common::fixture("zip", "info-zip.zip"));
    let cafe = unflagged
        .entries
        .iter()
        .find(|entry| entry.raw_name == "tree/caf\u{e9}.txt".as_bytes())
        .expect("the cafe file");
    assert_eq!(
        (cafe.name.as_str(), cafe.flags & (1 << 11)),
        ("tree/caf\u{e9}.txt", 0)
    );
}

#[test]
fn every_method_7_zip_writes_is_listed_and_the_two_read_here_decode() {
    for (archive, method) in [
        ("7zip-Deflate.zip", Method::Deflated),
        ("7zip-Copy.zip", Method::Stored),
        ("7zip-BZip2.zip", Method::Bzip2),
        ("7zip-LZMA.zip", Method::Lzma),
        ("7zip-Deflate64.zip", Method::Other(9)),
    ] {
        let bytes = common::fixture("zip", archive);
        let read = listed(&bytes);
        let names: Vec<&str> = read
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(
            names,
            ["tree/dir/file.txt", "tree/dir/lines.txt"],
            "{archive}"
        );
        let lines = &read.entries[1];
        assert_eq!((lines.method, lines.size), (method, 10_800), "{archive}");
        let mut input = Cursor::new(&bytes);
        if matches!(method, Method::Deflated | Method::Stored) {
            assert_eq!(
                lines
                    .contents(&mut input, &mut Budget::new(u64::MAX))
                    .expect("its data"),
                self::lines(),
                "{archive}"
            );
        } else {
            let refused = lines.contents(&mut input, &mut Budget::new(u64::MAX));
            assert!(
                matches!(&refused, Err(Error::Method { method: said, .. }) if *said == method),
                "{archive}: {refused:?}"
            );
            // Its stored bytes, for a decoder of the caller's.
            let mut raw = Vec::new();
            lines
                .raw(&mut input)
                .expect("raw")
                .read_to_end(&mut raw)
                .expect("read");
            assert_eq!(raw.len() as u64, lines.compressed, "{archive}");
        }
    }
}

#[test]
fn an_encrypted_entry_is_listed_with_its_encryption_and_its_data_refused() {
    for (archive, encryption) in [
        ("info-zip-zipcrypto.zip", Encryption::Traditional),
        (
            "7zip-aes.zip",
            Encryption::Aes {
                version: 2,
                bits: 256,
            },
        ),
    ] {
        let bytes = common::fixture("zip", archive);
        let read = listed(&bytes);
        let [entry] = &read.entries[..] else {
            panic!("{archive}: one entry");
        };
        assert_eq!(
            (entry.name.as_str(), entry.size),
            ("tree/dir/file.txt", 6),
            "{archive}"
        );
        assert_eq!(entry.encryption, Some(encryption), "{archive}");
        let refused = entry.contents(&mut Cursor::new(&bytes), &mut Budget::new(u64::MAX));
        assert!(
            matches!(&refused, Err(Error::Encrypted { encryption: said, .. }) if *said == encryption),
            "{archive}: {refused:?}"
        );
        assert!(
            refused
                .expect_err("refused")
                .to_string()
                .contains("which is not read here")
        );
    }
}

#[test]
fn an_entry_copied_as_it_is_stored_reads_as_it_did_encrypted_or_not() {
    for archive in [
        "info-zip.zip",
        "info-zip-described-zip64.zip",
        "7zip-aes.zip",
        "info-zip-zipcrypto.zip",
        "7zip-BZip2.zip",
    ] {
        let bytes = common::fixture("zip", archive);
        let read = listed_with(&bytes, &Limits::default())
            .unwrap_or_else(|error| panic!("{archive}: {}", atomos_error::said(&error)));
        let mut input = Cursor::new(&bytes);
        let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
        for entry in &read.entries {
            let renamed = format!("copied/{}", entry.name.trim_end_matches('/'));
            writer
                .copy(&mut input, &entry.stored(), &renamed)
                .expect("copied");
        }
        let copied = writer.finish().expect("finished").into_inner();
        let again = listed_with(&copied, &Limits::default())
            .unwrap_or_else(|error| panic!("{archive} copied: {}", atomos_error::said(&error)));
        assert_eq!(again.entries.len(), read.entries.len(), "{archive}");
        let mut copied_input = Cursor::new(&copied);
        for (before, after) in read.entries.iter().zip(&again.entries) {
            assert_eq!(after.name, format!("copied/{}", before.name), "{archive}");
            assert_eq!(
                (
                    after.kind,
                    after.method,
                    after.encryption,
                    after.crc32,
                    after.size,
                    after.compressed
                ),
                (
                    before.kind,
                    before.method,
                    before.encryption,
                    before.crc32,
                    before.size,
                    before.compressed
                ),
                "{archive}"
            );
            assert_eq!(
                (after.attributes, after.dos, after.mtime),
                (before.attributes, before.dos, before.mtime)
            );
            let mut raw = (Vec::new(), Vec::new());
            before
                .raw(&mut input)
                .expect("raw")
                .read_to_end(&mut raw.0)
                .expect("read");
            after
                .raw(&mut copied_input)
                .expect("raw")
                .read_to_end(&mut raw.1)
                .expect("read");
            assert_eq!(raw.0, raw.1, "{archive}");
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_bytes_are_read_or_refused(bytes in prop::collection::vec(any::<u8>(), 0..3000)) {
        let mut input = Cursor::new(&bytes);
        if let Ok(archive) = zip::read(&mut input, &Limits::default()) {
            for entry in &archive.entries {
                let _ = entry.contents(&mut input, &mut Budget::new(u64::MAX));
            }
        }
    }

    #[test]
    fn a_fixture_cut_anywhere_or_changed_anywhere_is_read_or_refused(
        archive in prop::sample::select(&[
            "info-zip.zip", "info-zip-zip64.zip", "info-zip-described.zip",
            "info-zip-described-zip64.zip", "7zip-aes.zip", "7zip-Deflate.zip",
        ][..]),
        at in any::<prop::sample::Index>(),
        byte in any::<u8>(),
        cut in any::<bool>(),
    ) {
        let mut bytes = common::fixture("zip", archive);
        let at = at.index(bytes.len());
        if cut {
            bytes.truncate(at);
        } else {
            bytes[at] = byte;
        }
        let mut input = Cursor::new(&bytes);
        if let Ok(archive) = zip::read(&mut input, &Limits::default()) {
            for entry in &archive.entries {
                let _ = entry.contents(&mut input, &mut Budget::new(u64::MAX));
            }
        }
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
fn a_stored_entry_is_borrowed_from_the_archive_and_held_to_its_sum() {
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    let stored = Header {
        method: Method::Stored,
        ..Header::file("stored")
    };
    writer
        .put(&stored, &mut &b"stored bytes"[..], 12)
        .expect("written");
    writer
        .put(
            &Header::file("deflated"),
            &mut &lines()[..],
            lines().len() as u64,
        )
        .expect("written");
    let bytes = writer.finish().expect("finished").into_inner();
    let archive = listed(&bytes);
    let borrowed = archive.entries[0]
        .bytes(&bytes, &mut Budget::new(u64::MAX))
        .expect("its bytes");
    assert!(matches!(
        borrowed,
        std::borrow::Cow::Borrowed(b"stored bytes")
    ));
    let owned = archive.entries[1]
        .bytes(&bytes, &mut Budget::new(u64::MAX))
        .expect("its bytes");
    assert!(matches!(&owned, std::borrow::Cow::Owned(data) if *data == lines()));
    // Beyond the bytes handed in, and summing to another CRC-32.
    let short = archive.entries[0]
        .bytes(&bytes[..40], &mut Budget::new(u64::MAX))
        .expect_err("short");
    assert!(
        matches!(short, Error::Short("entry")),
        "{}",
        atomos_error::said(&short)
    );
    let at = usize::try_from(archive.entries[0].at).expect("an offset");
    let changed = patched(&bytes, at, b"S");
    let error = archive.entries[0]
        .bytes(&changed, &mut Budget::new(u64::MAX))
        .expect_err("changed");
    assert_eq!(
        error.to_string(),
        "the ZIP archive's entry `stored` is not the CRC-32 its directory names"
    );
    // Entries made, not read, that say they store another size than they
    // do: refused as their data is refused when read, by the one check.
    for (change, why) in [
        (1, "ends before the size its directory names"),
        (-1, "goes on past the size its directory names"),
    ] {
        let mut made = archive.entries[0].clone();
        made.size = made.size.checked_add_signed(change).expect("a size");
        let held = made
            .bytes(&bytes, &mut Budget::new(u64::MAX))
            .expect_err("held");
        assert_eq!(
            held.to_string(),
            format!("the ZIP archive's entry `stored` {why}")
        );
        let read = made
            .contents(&mut Cursor::new(&bytes), &mut Budget::new(u64::MAX))
            .expect_err("held");
        assert_eq!(held.to_string(), read.to_string());
    }
    let changed_read = archive.entries[0]
        .contents(&mut Cursor::new(&changed), &mut Budget::new(u64::MAX))
        .expect_err("changed");
    assert_eq!(error.to_string(), changed_read.to_string());
    // A deflated entry is read as `contents` reads it: cut short, its
    // deflate stream ends before it says it does, and is damaged data, not
    // a failure to read.
    let cut = archive.entries[1]
        .bytes(&bytes[..60], &mut Budget::new(u64::MAX))
        .expect_err("cut");
    assert!(
        matches!(cut, Error::Contents { .. }),
        "{}",
        atomos_error::said(&cut)
    );
    assert_eq!(
        cut.to_string(),
        format!(
            "the ZIP archive's entry `{}` does not decode",
            archive.entries[1].name
        )
    );
}

/// Verifies: REQ-FORMAT-315. Technique: boundary. Oracle: specification.
///
/// An entry read whole is charged its size before a byte of it is read,
/// and held in exactly that: the budget's last byte takes it, one byte
/// fewer refuses it by name and charges nothing. A stored entry borrowed
/// charges nothing; read into memory, it is charged too. Its head is read
/// uncharged, its first bytes alone, or all of it, checked, where it is
/// shorter.
#[test]
fn an_entry_held_whole_is_charged_its_size_to_its_reader_s_budget_first() {
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    let stored = Header {
        method: Method::Stored,
        ..Header::file("stored")
    };
    writer
        .put(&stored, &mut &b"stored bytes"[..], 12)
        .expect("written");
    writer
        .put(
            &Header::file("deflated"),
            &mut &lines()[..],
            lines().len() as u64,
        )
        .expect("written");
    let bytes = writer.finish().expect("finished").into_inner();
    let archive = listed(&bytes);
    let (stored, deflated) = (&archive.entries[0], &archive.entries[1]);
    let size = deflated.size;
    let mut budget = Budget::new(size + 12);
    let held = deflated
        .contents(&mut Cursor::new(&bytes), &mut budget)
        .expect("its data");
    assert_eq!(held, lines());
    assert_eq!(held.capacity(), held.len(), "held in what was charged");
    assert_eq!(budget.left(), 12);
    let borrowed = stored.bytes(&bytes, &mut budget).expect("its bytes");
    assert_eq!(&*borrowed, b"stored bytes");
    assert_eq!(budget.left(), 12, "a borrowed entry charges nothing");
    let copied = stored
        .contents(&mut Cursor::new(&bytes), &mut budget)
        .expect("its data");
    assert_eq!(copied, b"stored bytes");
    assert_eq!(budget.left(), 0);
    let mut short = Budget::new(size - 1);
    let refused = deflated
        .bytes(&bytes, &mut short)
        .expect_err("past the budget");
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "the ZIP archive's entry `deflated` is more than its reader may still hold: \
             {size} bytes asked of a budget of {}, where {} are left",
            size - 1,
            size - 1
        )
    );
    assert_eq!(short.left(), size - 1, "a refused entry charges nothing");
    assert_eq!(
        deflated
            .head(&mut Cursor::new(&bytes), 5)
            .expect("its head"),
        lines()[..5]
    );
    assert_eq!(
        stored.head(&mut Cursor::new(&bytes), 6).expect("its head"),
        b"stored"
    );
    assert_eq!(
        stored
            .head(&mut Cursor::new(&bytes), 100)
            .expect("all of it"),
        b"stored bytes"
    );
    let at = usize::try_from(stored.at).expect("an offset");
    let changed = patched(&bytes, at, b"S");
    assert_eq!(
        stored
            .head(&mut Cursor::new(&changed), 6)
            .expect("a head its sum is not asked of"),
        b"Stored"
    );
    assert_eq!(
        stored
            .head(&mut Cursor::new(&changed), 13)
            .expect_err("the whole data, summed")
            .to_string(),
        "the ZIP archive's entry `stored` is not the CRC-32 its directory names"
    );
}

#[test]
fn a_copy_the_writer_cannot_make_is_refused_by_why() {
    let unwritable = |result: Result<(), WriteError>, said: &str| {
        assert!(
            matches!(&result, Err(WriteError::Unwritable { why, .. }) if *why == said),
            "{said}: {result:?}"
        );
    };
    // A copy, under a name ZIP cannot hold or one already written.
    let bytes = common::fixture("zip", "info-zip.zip");
    let read = listed(&bytes);
    let mut input = Cursor::new(&bytes);
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    unwritable(
        writer.copy(&mut input, &read.entries[1].stored(), ""),
        "has a name ZIP cannot hold",
    );
    writer
        .copy(&mut input, &read.entries[0].stored(), "tree")
        .expect("copied");
    unwritable(
        writer.copy(&mut input, &read.entries[0].stored(), "tree/"),
        "has the name of an entry already written",
    );
    // From an archive that ends before the entry's bytes do.
    let cut = &bytes[..usize::try_from(read.entries[4].at + 3).expect("small")];
    assert!(matches!(
        writer.copy(&mut Cursor::new(cut), &read.entries[4].stored(), "cut"),
        Err(WriteError::Short("entry"))
    ));
    assert!(matches!(
        writer.copy(&mut common::Failing, &read.entries[4].stored(), "failing"),
        Err(WriteError::Read(_))
    ));
    // From an archive whose disk fails within the entry's bytes: a failure
    // of what is read, not of what is written.
    let entry = &read.entries[4];
    assert!(entry.compressed > 2, "{entry:?}");
    assert!(matches!(
        writer.copy(
            &mut common::FailingAfter::new(&bytes, entry.at + 2),
            &entry.stored(),
            "failing within"
        ),
        Err(WriteError::Read(_))
    ));
    // Read in pieces, each interrupted once, the copy is whole.
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    writer
        .copy(
            &mut common::Interrupted::new(&bytes),
            &entry.stored(),
            "interrupted",
        )
        .expect("copied");
    let copied = contents(&writer.finish().expect("finished").into_inner());
    assert_eq!(copied["interrupted"].1, contents(&bytes)[&entry.name].1);
}

/// `bytes` with `value` written at `at`.
fn patched(bytes: &[u8], at: usize, value: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at..at + value.len()].copy_from_slice(value);
    out
}

/// An archive of two small files, `a` stored and `b` deflated: `a`'s local
/// header at 0, its name at 30.
fn small() -> Vec<u8> {
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    let stored = Header {
        method: Method::Stored,
        ..Header::file("a")
    };
    writer.put(&stored, &mut &b"alpha"[..], 5).expect("written");
    writer
        .put(&Header::file("b"), &mut &b"bravo bravo bravo"[..], 17)
        .expect("written");
    writer.finish().expect("finished").into_inner()
}

/// Where `bytes`' end record starts, which has no comment.
fn end(bytes: &[u8]) -> usize {
    bytes.len() - 22
}

/// Where `bytes`' central directory starts, as its end record says.
fn directory(bytes: &[u8]) -> usize {
    let at = end(bytes) + 16;
    usize::try_from(u32::from_le_bytes(
        bytes[at..at + 4].try_into().expect("four"),
    ))
    .expect("small")
}

/// What reading `bytes` was refused with.
fn refusal(bytes: &[u8]) -> Error {
    listed_with(bytes, &Limits::default()).expect_err("refused")
}

#[test]
fn an_end_that_is_not_one_is_refused() {
    let bytes = small();
    assert!(matches!(refusal(&bytes[..bytes.len() - 1]), Error::End));
    assert!(matches!(refusal(b""), Error::End));
    // A comment whose length does not reach the end.
    assert!(matches!(
        refusal(&patched(&bytes, end(&bytes) + 20, &[1, 0])),
        Error::End
    ));
    // A comment holding an end record's signature is a comment, where
    // that record's own comment would not reach the end.
    let mut commented = patched(&bytes, end(&bytes) + 20, &[22, 0]);
    commented.extend(b"PK\x05\x06");
    commented.extend([0; 16]);
    commented.extend([5, 0]);
    let read = listed(&commented);
    assert_eq!((read.entries.len(), read.comment.len()), (2, 22));
    // One that would is a second end: refused, whichever it would be read
    // by.
    let mut ended = patched(&bytes, end(&bytes) + 20, &[22, 0]);
    ended.extend(&bytes[end(&bytes)..]);
    assert!(matches!(refusal(&ended), Error::Ends));
    // A second whole archive's directory and end in the first one's comment,
    // where a reader of the last end reads the second and a reader of the
    // first end the first: refused, never read as either.
    let (first, last) = (directory(&bytes), end(&bytes));
    let second = bytes[first..last].to_vec();
    let comment = u16::try_from(second.len() + 22).expect("small");
    let mut crafted = patched(&bytes, last + 20, &comment.to_le_bytes());
    let moved = u32::try_from(crafted.len()).expect("small");
    crafted.extend(&second);
    crafted.extend(&patched(&bytes[last..], 16, &moved.to_le_bytes()));
    assert!(matches!(refusal(&crafted), Error::Ends));
    // Spanned across disks, by either of its numbers or its counts.
    for (at, value) in [(4, 1u16), (6, 1), (8, 1)] {
        assert!(matches!(
            refusal(&patched(&bytes, end(&bytes) + at, &value.to_le_bytes())),
            Error::Spanned
        ));
    }
}

#[test]
fn a_central_directory_out_of_its_place_is_refused() {
    let bytes = small();
    let at = directory(&bytes);
    // Its offset one off: not where its end says.
    let moved = u32::try_from(at + 1).expect("small").to_le_bytes();
    assert!(matches!(
        refusal(&patched(&bytes, end(&bytes) + 16, &moved)),
        Error::Directory("is not where its end says")
    ));
    // More records counted than it can hold, and fewer than it holds.
    for (count, said) in [
        (40u16, "is too small for the records its end counts"),
        (1, "holds more than the records its end counts"),
    ] {
        let counted = patched(
            &patched(&bytes, end(&bytes) + 8, &count.to_le_bytes()),
            end(&bytes) + 10,
            &count.to_le_bytes(),
        );
        assert!(
            matches!(refusal(&counted), Error::Directory(why) if why == said),
            "{said}"
        );
    }
    assert!(matches!(
        listed_with(
            &bytes,
            &Limits {
                metadata_bytes: 10,
                ..Limits::default()
            }
        ),
        Err(Error::Metadata { limit: 10 })
    ));
    // A record whose signature is not a record's.
    assert!(matches!(
        refusal(&patched(&bytes, at, b"PK\x09\x09")),
        Error::Signature("central directory")
    ));
}

#[test]
fn a_local_header_that_says_otherwise_than_its_directory_is_refused() {
    let bytes = small();
    let mismatch = |bytes: &[u8], said: &str| {
        let refused = refusal(bytes);
        assert!(
            matches!(&refused, Error::Mismatch { what, .. } if *what == said),
            "{said}: {refused:?}"
        );
    };
    mismatch(&patched(&bytes, 30, b"z"), "name");
    mismatch(
        &patched(&bytes, 8, &8u16.to_le_bytes()),
        "compression method",
    );
    mismatch(&patched(&bytes, 6, &1u16.to_le_bytes()), "flags");
    mismatch(&patched(&bytes, 14, &[0, 0, 0, 1]), "CRC-32 or size");
    assert!(matches!(
        refusal(&patched(&bytes, 0, b"PK\x09\x09")),
        Error::Signature("local header")
    ));
    // A local header past the archive's end.
    let at = directory(&bytes) + 42;
    assert!(matches!(
        refusal(&patched(&bytes, at, &0x00ff_0000u32.to_le_bytes())),
        Error::Short(_)
    ));
}

#[test]
fn an_entry_whose_bytes_lie_over_another_s_is_refused() {
    // The second record pointed at the first entry's local header, under
    // the first's name: one entry's bytes, counted twice.
    let bytes = small();
    let second = directory(&bytes) + 46 + 1 + 9;
    let mut doubled = patched(&bytes, second + 42, &0u32.to_le_bytes());
    let first_record = directory(&bytes);
    let first: Vec<u8> = doubled[first_record..first_record + 46 + 1 + 9].to_vec();
    doubled[second..second + first.len()].copy_from_slice(&first);
    assert!(matches!(refusal(&doubled), Error::Overlap(name) if name == "a"));
}

#[test]
fn two_entries_of_one_name_are_refused() {
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    writer
        .put(&Header::file("a"), &mut &b"1"[..], 1)
        .expect("written");
    writer
        .put(&Header::file("b"), &mut &b"2"[..], 1)
        .expect("written");
    let bytes = writer.finish().expect("finished").into_inner();
    // `b` renamed `a`, in its local header and its record alike.
    let mut renamed = bytes.clone();
    for (signature, name_at) in [(b"PK\x03\x04", 30), (b"PK\x01\x02", 46)] {
        let second = bytes
            .windows(4)
            .enumerate()
            .filter(|(_, window)| window == signature)
            .nth(1)
            .expect("b's")
            .0;
        assert_eq!(renamed[second + name_at], b'b');
        renamed[second + name_at] = b'a';
    }
    assert!(matches!(refusal(&renamed), Error::Repeated(name) if name == "a"));
}

#[test]
fn an_entry_is_found_by_its_whole_name_alone_and_a_climbing_name_is_only_a_name() {
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    for (name, data) in [
        ("Face/unhinted/Face.ttf", &b"face"[..]),
        ("Face/unhinted/Face.ttf.sig", b"sig"),
        ("zz/OFL.txt", b"licence"),
    ] {
        writer
            .put(&Header::file(name), &mut &data[..], data.len() as u64)
            .expect("written");
    }
    let bytes = writer.finish().expect("finished").into_inner();
    // `zz/OFL.txt` renamed `../OFL.txt`, as Noto's releases name a file,
    // in its local header and its record alike.
    let mut climbing = bytes.clone();
    for (signature, name_at) in [(b"PK\x03\x04", 30), (b"PK\x01\x02", 46)] {
        let third = bytes
            .windows(4)
            .enumerate()
            .filter(|(_, window)| window == signature)
            .nth(2)
            .expect("the third")
            .0;
        climbing[third + name_at..third + name_at + 2].copy_from_slice(b"..");
    }
    let archive = listed(&climbing);
    let found = archive.named("Face/unhinted/Face.ttf").expect("found");
    assert_eq!(
        found
            .contents(&mut Cursor::new(&climbing), &mut Budget::new(u64::MAX))
            .expect("its data"),
        b"face"
    );
    for other in [
        "Face/unhinted/face.ttf",
        "Face/unhinted/Face",
        "unhinted/Face.ttf",
        "/Face/unhinted/Face.ttf",
        "Face/unhinted/./Face.ttf",
        "Face//unhinted/Face.ttf",
        "",
    ] {
        assert!(archive.named(other).is_none(), "{other}");
    }
    let licence = archive.named("../OFL.txt").expect("a name like another");
    assert_eq!(
        licence
            .contents(&mut Cursor::new(&climbing), &mut Budget::new(u64::MAX))
            .expect("its data"),
        b"licence"
    );
}

/// Info-ZIP's Unicode Path field (0x7075) for the header name `raw`,
/// version 1, holding `name`.
fn unicode_path(raw: &[u8], name: &str) -> Vec<u8> {
    let mut field = 0x7075u16.to_le_bytes().to_vec();
    field.extend(u16::try_from(5 + name.len()).expect("short").to_le_bytes());
    field.push(1);
    field.extend(atomos_checksum::IEEE.checksum(raw).to_le_bytes());
    field.extend(name.as_bytes());
    field
}

/// An archive of one empty stored entry named `raw`, made on UNIX, with
/// `local` as its local header's extra field and `central` as its
/// directory record's.
fn one_entry_with_extras(raw: &[u8], local: &[u8], central: &[u8]) -> Vec<u8> {
    let short = |length: usize| u16::try_from(length).expect("short").to_le_bytes();
    let mut out = b"PK\x03\x04".to_vec();
    out.extend([20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]);
    out.extend([0; 12]);
    out.extend(short(raw.len()));
    out.extend(short(local.len()));
    out.extend(raw);
    out.extend(local);
    let directory = u32::try_from(out.len()).expect("small");
    out.extend(b"PK\x01\x02");
    out.extend([20, 3, 20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]);
    out.extend([0; 12]);
    out.extend(short(raw.len()));
    out.extend(short(central.len()));
    out.extend([0; 6]);
    out.extend((0o100_644u32 << 16).to_le_bytes());
    out.extend([0; 4]);
    out.extend(raw);
    out.extend(central);
    let size = u32::try_from(out.len()).expect("small") - directory;
    out.extend(b"PK\x05\x06");
    out.extend([0, 0, 0, 0, 1, 0, 1, 0]);
    out.extend(size.to_le_bytes());
    out.extend(directory.to_le_bytes());
    out.extend([0, 0]);
    out
}

/// Verifies: REQ-SEC-252. Technique: boundary. Oracle: specification.
///
/// The name handed on is held to [`Limits::name_bytes`] as the header's
/// is, where it is longer than the header's: one a Unicode Path field
/// gives in its place, and one of code page 437, whose letters past ASCII
/// UTF-8 writes in two bytes or three -- each at the bound and past it.
#[test]
fn a_name_longer_than_its_header_s_is_held_to_the_bound_of_names() {
    let limits = Limits {
        name_bytes: 12,
        ..Limits::default()
    };
    let unicode = |long: usize| {
        let field = unicode_path(b"a", &"n".repeat(long));
        listed_with(&one_entry_with_extras(b"a", &field, &field), &limits)
    };
    assert_eq!(
        unicode(12).expect("at the bound").entries[0].name,
        "n".repeat(12)
    );
    assert!(matches!(unicode(13), Err(Error::Name { limit: 12 })));
    // Made on MS-DOS: the record's system, its version made by's high
    // byte, nought. Code page 437's 0x82 is U+00E9, two bytes of UTF-8.
    let dos = |raw: &[u8]| {
        let bytes = one_entry_with_extras(raw, &[], &[]);
        listed_with(&patched(&bytes, directory(&bytes) + 5, &[0]), &limits)
    };
    assert_eq!(
        dos(&[0x82; 6]).expect("at the bound").entries[0].name,
        "\u{e9}".repeat(6)
    );
    assert!(matches!(dos(&[0x82; 7]), Err(Error::Name { limit: 12 })));
}

/// Verifies: the review of poolhardening, finding 2, and the owner's
/// D-20261224-0145/-0146 (a person's files are kept with their names in
/// form D, UTF-8 alone, which a name Windows or macOS writes into a ZIP
/// archive must survive). Technique: equivalence partitioning of how each
/// system writes a name that is not ASCII -- Windows's own compressed
/// folders unflagged in its OEM code page, 437, on MS-DOS's system, and
/// flagged UTF-8 since; macOS's Archive Utility unflagged, decomposed as
/// APFS hands it, on UNIX's; a UNIX writer's Latin-1. Oracle: APPNOTE
/// 6.3.10 (bit 11, appendix D) and Unicode's decomposition of U+00FC. The
/// archives are made here, by each system's rule, not by the systems: no
/// archive made on Windows or macOS is at hand to a lane without the web.
#[test]
fn a_name_windows_or_macos_writes_reads_as_utf8_which_names_in_form_d_take() {
    let named = |raw: &[u8], system: u8, flagged: bool| {
        let bytes = one_entry_with_extras(raw, b"", b"");
        let record = directory(&bytes);
        let mut made = patched(&bytes, record + 5, &[system]);
        if flagged {
            made = patched(&made, 6, &[0, 8]);
            made = patched(&made, record + 8, &[0, 8]);
        }
        listed(&made).entries[0].name.clone()
    };
    // Windows's compressed folders: the OEM code page, 0x81 a u with
    // diaeresis in code page 437.
    assert_eq!(named(b"M\x81ller.txt", 0, false), "M\u{fc}ller.txt");
    // Windows since: flagged UTF-8.
    assert_eq!(
        named("M\u{fc}ller.txt".as_bytes(), 0, true),
        "M\u{fc}ller.txt"
    );
    // macOS: decomposed, unflagged, as UNIX writes it.
    assert_eq!(
        named("Mu\u{308}ller.txt".as_bytes(), 3, false),
        "Mu\u{308}ller.txt"
    );
    // A UNIX writer's Latin-1, which is no UTF-8: read in code page 437,
    // so that no name the reader gives is anything but UTF-8.
    let latin = named(b"M\xfcller.txt", 3, false);
    assert_eq!(latin, "M\u{207f}ller.txt");
}

#[test]
fn a_local_unicode_path_field_says_the_directory_s_name_or_is_refused() {
    let named = |local: &[u8], central: &[u8]| {
        listed_with(
            &one_entry_with_extras(b"a.txt", local, central),
            &Limits::default(),
        )
        .map(|archive| archive.entries[0].name.clone())
    };
    // The same field in both: the name it gives.
    let field = unicode_path(b"a.txt", "b.txt");
    assert_eq!(named(&field, &field).expect("read"), "b.txt");
    // Neither: the header's name.
    assert_eq!(named(b"", b"").expect("read"), "a.txt");
    // A local field that says another name, which a reader of the local
    // headers (libarchive's streaming one) takes, and a directory's field a
    // local header leaves out: refused, as two archives in one.
    for (local, central) in [
        (unicode_path(b"a.txt", "../x"), Vec::new()),
        (unicode_path(b"a.txt", "../x"), field.clone()),
        (Vec::new(), field.clone()),
    ] {
        let refused = named(&local, &central).expect_err("refused");
        assert!(
            matches!(
                &refused,
                Error::Mismatch {
                    what: "Unicode Path field",
                    ..
                }
            ),
            "{refused:?}"
        );
    }
}

#[test]
fn two_names_one_reader_takes_for_one_are_refused() {
    // `a\\b` and `a/b` from MS-DOS: one name where a backslash parts names.
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    writer
        .put(&Header::file("a\\b"), &mut &b"1"[..], 1)
        .expect("written");
    writer
        .put(&Header::file("a/b"), &mut &b"2"[..], 1)
        .expect("written");
    let unix = writer.finish().expect("finished").into_inner();
    assert_eq!(listed(&unix).entries.len(), 2);
    let mut dos = unix.clone();
    let records: Vec<usize> = unix
        .windows(4)
        .enumerate()
        .filter(|(_, window)| *window == b"PK\x01\x02")
        .map(|(at, _)| at)
        .collect();
    for at in records {
        dos[at + 5] = 0;
    }
    assert!(matches!(refusal(&dos), Error::Repeated(name) if name == "a/b"));
}

#[test]
fn a_count_past_what_any_directory_holds_is_refused_not_overflowed() {
    let bytes = common::fixture("zip", "info-zip-zip64.zip");
    let locator = bytes.len() - 22 - 20;
    let end64 = usize::try_from(u64::from_le_bytes(
        bytes[locator + 8..locator + 16].try_into().expect("eight"),
    ))
    .expect("small");
    let counted = patched(
        &patched(&bytes, end64 + 24, &(1u64 << 62).to_le_bytes()),
        end64 + 32,
        &(1u64 << 62).to_le_bytes(),
    );
    let limits = Limits {
        entries: usize::MAX,
        ..Limits::default()
    };
    assert!(matches!(
        listed_with(&counted, &limits),
        Err(Error::Directory(
            "is too small for the records its end counts"
        ))
    ));
}

#[test]
fn a_data_descriptor_that_says_otherwise_is_refused_in_either_width() {
    for archive in ["info-zip-described.zip", "info-zip-described-zip64.zip"] {
        let bytes = common::fixture("zip", archive);
        let at = bytes
            .windows(4)
            .position(|window| window == b"PK\x07\x08")
            .expect("a descriptor");
        let changed = patched(&bytes, at + 4, &[0, 0, 0, 0]);
        let refused = refusal(&changed);
        assert!(
            matches!(
                &refused,
                Error::Mismatch {
                    what: "data descriptor",
                    ..
                }
            ),
            "{archive}: {refused:?}"
        );
        // The local header of an entry a descriptor follows says nought or
        // what the directory says (APPNOTE 4.4.4); a CRC-32 that is neither
        // is refused before the descriptor is read.
        let first = (0..bytes.len() - 30)
            .find(|at| bytes[*at..].starts_with(b"PK\x03\x04") && bytes[at + 6] & 8 != 0)
            .expect("a local header of an entry a descriptor follows");
        let local = patched(&bytes, first + 14, &[1, 0, 0, 0]);
        let refused = refusal(&local);
        assert!(
            matches!(
                &refused,
                Error::Mismatch {
                    what: "CRC-32 or size",
                    ..
                }
            ),
            "{archive}: {refused:?}"
        );
    }
}

#[test]
fn every_bound_of_the_reader_is_held_and_named() {
    let bytes = small();
    assert!(matches!(
        listed_with(
            &bytes,
            &Limits {
                entries: 1,
                ..Limits::default()
            }
        ),
        Err(Error::Entries { limit: 1 })
    ));
    assert!(matches!(
        listed_with(
            &common::fixture("zip", "info-zip.zip"),
            &Limits {
                name_bytes: 12,
                ..Limits::default()
            }
        ),
        Err(Error::Name { limit: 12 })
    ));
    assert!(matches!(
        listed_with(&bytes, &Limits { entry_bytes: 10, ..Limits::default() }),
        Err(Error::Large { name, limit: 10 }) if name == "b"
    ));
    assert!(matches!(
        listed_with(
            &bytes,
            &Limits {
                expanded_bytes: 20,
                ..Limits::default()
            }
        ),
        Err(Error::Expanded { limit: 20 })
    ));
    assert!(matches!(
        listed_with(
            &common::fixture("zip", "info-zip.zip"),
            &Limits {
                ratio: 50,
                ..Limits::default()
            }
        ),
        Err(Error::Ratio { limit: 50, .. })
    ));
    // Deflate's ratio is deflate's at most, whatever the bound says.
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    writer
        .put(&Header::file("zeros"), &mut Zeros(1 << 20), 1 << 20)
        .expect("written");
    let zeros = writer.finish().expect("finished").into_inner();
    let record = directory(&zeros);
    let said = patched(&zeros, record + 24, &(1u32 << 30).to_le_bytes());
    assert!(matches!(
        listed_with(
            &said,
            &Limits {
                ratio: u64::MAX,
                ..Limits::default()
            }
        ),
        Err(Error::Ratio { limit: 1032, .. })
    ));
    // Another method's is the bound's: the default -- deflate's -- refuses
    // a bzip2 entry that says it expands further, which bzip2 can; a caller
    // that reads such entries raises it.
    let large = both(&zeros, 22, 24, &(1u32 << 30).to_le_bytes());
    let bzip2 = both(&large, 8, 10, &12u16.to_le_bytes());
    assert!(matches!(refusal(&bzip2), Error::Ratio { limit: 1032, .. }));
    let raised = listed_with(
        &bzip2,
        &Limits {
            ratio: u64::MAX,
            ..Limits::default()
        },
    )
    .expect("within a raised ratio");
    assert_eq!(
        (raised.entries[0].method, raised.entries[0].size),
        (Method::Bzip2, 1 << 30)
    );
    // A stored entry that says it is larger than what it stores.
    let stored = patched(&bytes, directory(&bytes) + 24, &6u32.to_le_bytes());
    assert!(matches!(
        refusal(&stored),
        Error::Contents {
            why: "is stored and says it is not the size it stores",
            ..
        }
    ));
}

#[test]
fn data_that_is_not_what_its_directory_says_is_refused_as_it_is_read() {
    let bytes = small();
    let archive = listed(&bytes);
    let (a, b) = (&archive.entries[0], &archive.entries[1]);
    // A changed byte: not the CRC-32.
    let changed = patched(&bytes, usize::try_from(a.at).expect("small"), b"A");
    let refused = a.contents(&mut Cursor::new(&changed), &mut Budget::new(u64::MAX));
    assert!(
        matches!(
            refused,
            Err(Error::Contents {
                why: "is not the CRC-32 its directory names",
                ..
            })
        ),
        "{refused:?}"
    );
    // Deflate that does not inflate.
    let at = usize::try_from(b.at).expect("small");
    let broken = patched(&bytes, at, &[0xff; 4]);
    assert!(matches!(
        b.contents(&mut Cursor::new(&broken), &mut Budget::new(u64::MAX)),
        Err(Error::Contents {
            why: "does not decode",
            ..
        })
    ));
    // Data that ends before its size, or goes on past it.
    let longer = Entry {
        size: 6,
        ..a.clone()
    };
    assert!(matches!(
        longer.contents(&mut Cursor::new(&bytes), &mut Budget::new(u64::MAX)),
        Err(Error::Contents {
            why: "ends before the size its directory names",
            ..
        })
    ));
    let shorter = Entry {
        size: 4,
        ..a.clone()
    };
    assert!(matches!(
        shorter.contents(&mut Cursor::new(&bytes), &mut Budget::new(u64::MAX)),
        Err(Error::Contents {
            why: "goes on past the size its directory names",
            ..
        })
    ));
    // Deflate that inflates past its size: refused by the decoder held to
    // it, at the byte past it, and said as the stored entry's is.
    let inflating = Entry {
        size: b.size - 1,
        ..b.clone()
    };
    assert!(matches!(
        inflating.contents(&mut Cursor::new(&bytes), &mut Budget::new(u64::MAX)),
        Err(Error::Contents {
            why: "goes on past the size its directory names",
            ..
        })
    ));
    // A disk that fails under it.
    assert!(matches!(
        a.contents(&mut common::Failing, &mut Budget::new(u64::MAX)),
        Err(Error::Read(_))
    ));
    let failing = common::FailingAfter::new(&bytes, a.at + 2);
    assert!(matches!(
        a.contents(&mut { failing }, &mut Budget::new(u64::MAX)),
        Err(Error::Read(_))
    ));
    // Read in pieces, and an empty one.
    let mut input = Cursor::new(&bytes);
    let mut data = a.data(&mut input).expect("its data");
    assert_eq!(data.read(&mut []).expect("nothing"), 0);
    let mut piece = [0u8; 2];
    assert_eq!(data.read(&mut piece).expect("two"), 2);
    assert_eq!(&piece, b"al");
    // A decoder of the caller's, held to the same.
    let mut checked = Vec::new();
    a.checked(&b"alpha"[..])
        .read_to_end(&mut checked)
        .expect("checked");
    assert_eq!(checked, b"alpha");
}

/// `bytes` with the first entry's `field` -- at `local` in its local header
/// and at `central` in its directory record -- set to `value` in both.
fn both(bytes: &[u8], local: usize, central: usize, value: &[u8]) -> Vec<u8> {
    let record = directory(bytes) + central;
    patched(&patched(bytes, local, value), record, value)
}

#[test]
fn every_method_s_code_reads_as_its_name_and_is_copied_as_it_was() {
    let bytes = small();
    for (code, method) in [
        (12u16, Method::Bzip2),
        (14, Method::Lzma),
        (93, Method::Zstd),
        (95, Method::Xz),
        (98, Method::Other(98)),
    ] {
        // `a` is stored: five bytes it stores, and says it holds.
        let coded = both(&bytes, 8, 10, &code.to_le_bytes());
        let read = listed(&coded);
        assert_eq!(read.entries[0].method, method);
        let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
        writer
            .copy(
                &mut Cursor::new(&coded),
                &read.entries[0].stored(),
                "copied",
            )
            .expect("copied");
        let copied = writer.finish().expect("finished").into_inner();
        assert_eq!(self::listed(&copied).entries[0].method, method);
    }
}

#[test]
fn each_system_s_attributes_mean_what_that_system_says() {
    let bytes = small();
    let made = |system: u8, attributes: u32| {
        let record = directory(&bytes);
        let by = patched(&bytes, record + 5, &[system]);
        patched(&by, record + 38, &attributes.to_le_bytes())
    };
    for (code, system) in [
        (0u8, System::Dos),
        (6, System::Os2),
        (10, System::WindowsNtfs),
        (14, System::Vfat),
        (19, System::Other(19)),
    ] {
        let read = listed(&made(code, 0));
        assert_eq!(read.entries[0].system, system);
        assert_eq!(read.entries[0].unix_mode(), None);
        // Copied as it was made.
        let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
        writer
            .copy(
                &mut Cursor::new(&made(code, 0)),
                &read.entries[0].stored(),
                "a",
            )
            .expect("copied");
        let copied = writer.finish().expect("finished").into_inner();
        assert_eq!(self::listed(&copied).entries[0].system, system);
    }
    // MS-DOS's read-only directory, and its archive bit on a file.
    let read_only = listed(&made(0, 0x11));
    assert_eq!(read_only.entries[0].unix_mode(), Some(0o040_555));
    let file = listed(&made(0, 0x20));
    assert_eq!(file.entries[0].unix_mode(), Some(0o100_664));
    // A name ending in a backslash is a directory only where MS-DOS's
    // systems made it.
    let backslash = both(&made(0, 0x10), 30, 46, b"\\");
    assert_eq!(listed(&backslash).entries[0].kind, Kind::Directory);
    let unix = both(&bytes, 30, 46, b"\\");
    assert_eq!(listed(&unix).entries[0].kind, Kind::File);
}

#[test]
fn a_zip64_end_that_is_not_one_is_refused() {
    let bytes = common::fixture("zip", "info-zip-zip64.zip");
    let end = end(&bytes);
    let locator = end - 20;
    let end64 = usize::try_from(u64::from_le_bytes(
        bytes[locator + 8..locator + 16].try_into().expect("eight"),
    ))
    .expect("small");
    // Spanned, by the locator's disk, its count of disks, or the end's.
    for (at, value) in [(locator + 4, 1u32), (locator + 16, 2), (end64 + 16, 1)] {
        assert!(
            matches!(
                refusal(&patched(&bytes, at, &value.to_le_bytes())),
                Error::Spanned
            ),
            "{at}"
        );
    }
    // A length that puts the locator elsewhere.
    assert!(matches!(
        refusal(&patched(&bytes, end64 + 4, &45u64.to_le_bytes())),
        Error::Directory("has a ZIP64 end that is not where its locator says")
    ));
    // No ZIP64 end where the size is ZIP64's to say.
    let described = common::fixture("zip", "info-zip-described-zip64.zip");
    let at = self::end(&described) + 12;
    assert!(matches!(
        refusal(&patched(&described, at, &[0xff; 4])),
        Error::Short("ZIP64 locator")
    ));
    // A count of 65535 with no ZIP64 end is taken as it is.
    let small = small();
    let counted = patched(&small, self::end(&small) + 8, &[0xff, 0xff, 0xff, 0xff]);
    assert!(matches!(
        refusal(&counted),
        Error::Directory("is too small for the records its end counts")
    ));
    let alone = [b"PK\x05\x06".as_slice(), &[0; 4], &[0xff; 4], &[0; 10]].concat();
    assert!(matches!(
        refusal(&alone),
        Error::Directory("is too small for the records its end counts")
    ));
    // A record on another disk.
    let other = patched(&small, directory(&small) + 34, &[1, 0]);
    assert!(matches!(refusal(&other), Error::Spanned));
    // A record whose disk is ZIP64's to say, and no ZIP64 field says it.
    let disk = patched(&small, directory(&small) + 34, &[0xff, 0xff]);
    assert!(matches!(refusal(&disk), Error::Short("ZIP64 extra field")));
}

#[test]
fn every_strength_of_winzip_s_aes_and_pkware_s_strong_encryption_is_named() {
    let bytes = common::fixture("zip", "7zip-aes.zip");
    let field = bytes
        .windows(4)
        .enumerate()
        .rev()
        .find(|(_, window)| *window == [0x01, 0x99, 0x07, 0x00])
        .expect("the directory's AES field")
        .0;
    for (strength, bits) in [(1u8, 128u16), (2, 192), (3, 256)] {
        let read = listed(&patched(&bytes, field + 8, &[strength]));
        assert_eq!(
            read.entries[0].encryption,
            Some(Encryption::Aes { version: 2, bits })
        );
    }
    for (at, value) in [
        (field + 8, &[9u8][..]),
        (field + 6, b"XY"),
        (field + 4, &[3, 0]),
    ] {
        let refused = refusal(&patched(&bytes, at, value));
        assert!(
            matches!(
                &refused,
                Error::Unsupported {
                    what: "encrypted with an AES field that is not WinZip's",
                    ..
                }
            ),
            "{refused:?}"
        );
    }
    let small = small();
    let strong = both(&small, 6, 8, &0x41u16.to_le_bytes());
    let read = listed(&strong);
    assert_eq!(read.entries[0].encryption, Some(Encryption::Strong));
    assert!(matches!(
        read.entries[0].contents(&mut Cursor::new(&strong), &mut Budget::new(u64::MAX)),
        Err(Error::Encrypted {
            encryption: Encryption::Strong,
            ..
        })
    ));
    // Copied, it would lose the fields its decryption needs (APPNOTE 7.2):
    // refused, rather than written unreadable.
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    let refused = writer
        .copy(&mut Cursor::new(&strong), &read.entries[0].stored(), "a")
        .expect_err("refused");
    assert!(
        matches!(&refused, WriteError::Unwritable { name, .. } if name == "a"),
        "{refused:?}"
    );
}

#[test]
fn a_described_entry_past_thirty_two_bits_is_copied_with_a_descriptor_of_wide_sizes() {
    let bytes = common::fixture("zip", "info-zip-described.zip");
    let read = listed(&bytes);
    let lines = read
        .entries
        .iter()
        .find(|entry| entry.name == "tree/dir/lines.txt")
        .expect("lines.txt");
    // Said to be wider than it is: its descriptor is written with eight
    // bytes a size, as ZIP64 has it.
    let wide = Stored {
        size: 5 << 30,
        ..lines.stored()
    };
    let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
    writer
        .copy(&mut Cursor::new(&bytes), &wide, "wide")
        .expect("copied");
    let copied = writer.finish().expect("finished").into_inner();
    let descriptor = copied
        .windows(4)
        .position(|window| window == b"PK\x07\x08")
        .expect("a descriptor");
    assert_eq!(
        &copied[descriptor + 4..descriptor + 8],
        lines.crc32.to_le_bytes()
    );
    assert_eq!(
        &copied[descriptor + 8..descriptor + 16],
        lines.compressed.to_le_bytes()
    );
    assert_eq!(
        &copied[descriptor + 16..descriptor + 24],
        (5u64 << 30).to_le_bytes()
    );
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
fn a_directory_whose_local_headers_are_masked_is_refused() {
    let bytes = link();
    // A directory whose local headers are masked (APPNOTE 7.2): what it
    // says cannot be held to them.
    let masked = patched(&bytes, directory(&bytes) + 8, &(1u16 << 13).to_le_bytes());
    assert!(matches!(refusal(&masked), Error::Masked));
}

#[test]
fn a_read_that_fails_is_said() {
    assert!(matches!(
        zip::read(&mut common::Failing, &Limits::default()),
        Err(Error::Read(_))
    ));
    let bytes = small();
    let interrupted = zip::read(&mut common::Interrupted::new(&bytes), &Limits::default());
    assert_eq!(
        interrupted
            .expect("read through interruptions")
            .entries
            .len(),
        2
    );
}

#[test]
fn every_error_says_what_it_is_about() {
    let shown = [
        Error::End.to_string(),
        Error::Masked.to_string(),
        Error::Repeated("a".into()).to_string(),
    ];
    assert_eq!(
        shown,
        [
            "the ZIP archive has no end of central directory",
            "the ZIP archive's central directory is encrypted",
            "the ZIP archive holds two entries named `a`",
        ]
    );
}

#[test]
#[ignore = "an oracle: needs the pinned zip and unshare, and the mechanism stage runs it"]
fn what_info_zip_s_zip_writes_now_reads_as_the_tree_it_was_made_from() {
    // The fixtures, made again by the pinned zip: what the reader reads is
    // what Debian's zip writes today, not only what it wrote once.
    let place = common::place("zip-made");
    let tree = place.path().join("tree");
    std::fs::create_dir_all(tree.join("dir")).expect("made");
    std::fs::write(tree.join("dir/lines.txt"), lines()).expect("written");
    std::os::unix::fs::symlink("lines.txt", tree.join("dir/link")).expect("a link");
    for arguments in [
        &["-q", "-r", "-y", "plain.zip", "tree"][..],
        &["-q", "-r", "-y", "-fz", "wide.zip", "tree"][..],
    ] {
        let _ = common::oracle::asked(&common::oracle::ZIP, arguments, place.path());
        let bytes = std::fs::read(place.path().join(arguments[arguments.len() - 2])).expect("made");
        let read = contents(&bytes);
        assert_eq!(read["tree/dir/lines.txt"].1, lines());
        assert_eq!(read["tree/dir/link"].0.kind, Kind::Symlink);
        assert_eq!(read["tree/dir/link"].1, b"lines.txt");
    }
}
