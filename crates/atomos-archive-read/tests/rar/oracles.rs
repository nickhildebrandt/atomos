// SPDX-License-Identifier: Apache-2.0

//! The oracles of the RAR reader (decision 0339, decision 0077): what the
//! pinned bsdtar and 7-Zip list and extract of libarchive's test archives,
//! held to what the reader reads of the same; run by the mechanism stage.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use atomos_archive_read::rar::{Archive, Entry, Kind, UncheckedBlake2sp};
use atomos_error::said;

use super::{
    Source, common, fixture_bytes, fixture_names, names, rar_archive_under, readable,
    unbounded_ratio,
};

/// The fixtures the pinned bsdtar (libarchive-tools 3.7.4) reads whole.
/// Left out: the sets of volumes, which bsdtar reads as one file and so
/// cannot join; the encrypted; and each archive libarchive added with the
/// fix of a defect 3.7.4 still has -- `rar3_lowdist_reset` (RAR 3's
/// low-distance repeat), `rar5_zip_in_rar` (taken for the ZIP inside it
/// before issue #2249), `rar5_main_block_extra_bytes` and
/// `_skip_block_extra_bytes` (a block's bytes left unread, the entry lost),
/// `rar5_redir_varint_2byte` (a target of two-byte length read as a phantom
/// record), `rar5_unsupported_exfld` (issue #2711), and 3.8.12's
/// `solid_window_*` (a solid dictionary that grows or shrinks).
const BSDTAR_READS: &[&str] = &[
    "test_read_format_rar.rar",
    "test_read_format_rar_subblock.rar",
    "test_read_format_rar_noeof.rar",
    "test_read_format_rar_unicode.rar",
    "test_read_format_rar_windows.rar",
    "test_read_format_rar_compress_normal.rar",
    "test_read_format_rar_compress_best.rar",
    "test_read_format_rar_filter.rar",
    "test_read_format_rar_multi_lzss_blocks.rar",
    "test_read_format_rar_ppmd_lzss_conversion.rar",
    "test_read_format_rar5_stored.rar",
    "test_read_format_rar5_compressed.rar",
    "test_read_format_rar5_multiple_files.rar",
    "test_read_format_rar5_multiple_files_solid.rar",
    "test_read_format_rar5_solid.rar",
    "test_read_format_rar5_blake2.rar",
    "test_read_format_rar5_arm.rar",
    "test_read_format_rar5_win32.rar",
    "test_read_format_rar5_stored_manyfiles.rar",
    "test_read_format_rar5_symlink.rar",
    "test_read_format_rar5_hardlink.rar",
    "test_read_format_rar5_extra_field_version.rar",
    "test_read_format_rar5_unicode.rar",
    "test_read_format_rar5_owner.rar",
    "test_read_format_rar5_fileattr.rar",
];

/// A writer that holds what it is handed to a file's bytes as they come:
/// an entry's data compared with what another program extracted, however
/// large, without holding either.
#[derive(Debug)]
struct Matching {
    /// The other program's file, read as far as it was compared.
    file: io::BufReader<std::fs::File>,
    /// How many bytes were compared.
    compared: u64,
    /// Where the first byte that differs lies, if one does.
    differs: Option<u64>,
}

impl Matching {
    /// A writer that compares with the file at `path`.
    fn new(path: &Path) -> Self {
        let file = std::fs::File::open(path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
        Self {
            file: io::BufReader::new(file),
            compared: 0,
            differs: None,
        }
    }

    /// How many bytes the file has past what was compared.
    fn left(&mut self) -> u64 {
        io::copy(&mut self.file, &mut io::sink()).unwrap_or_else(|error| panic!("{}", said(&error)))
    }
}

impl Write for Matching {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut theirs = Vec::with_capacity(bytes.len());
        (&mut self.file)
            .take(bytes.len() as u64)
            .read_to_end(&mut theirs)?;
        if self.differs.is_none() {
            let first = bytes
                .iter()
                .zip(&theirs)
                .position(|(ours, other)| ours != other)
                .or((theirs.len() < bytes.len()).then_some(theirs.len()));
            self.differs = first.map(|at| self.compared + at as u64);
        }
        self.compared += bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes `bytes` to `path`: the test fails, saying why, where it cannot.
fn put_file(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)));
}

/// Holds each entry of `archive` to what another program extracted under
/// `out`: a file's bytes, a directory, a link's target, a hard link's data.
fn held_to_the_tree(archive: &mut Archive<Source>, out: &Path, what: &str) {
    for index in 0..archive.entries().len() {
        let entry = archive.entries()[index].clone();
        let path = out.join(&entry.name);
        match &entry.kind {
            Kind::File => {
                let mut matching = Matching::new(&path);
                archive
                    .extract(index, &mut matching)
                    .unwrap_or_else(|error| panic!("{what}: {}: {}", entry.name, said(&error)));
                assert_eq!(matching.differs, None, "{what}: {}", entry.name);
                assert_eq!(matching.left(), 0, "{what}: {}", entry.name);
            }
            Kind::Directory => assert!(path.is_dir(), "{what}: {}", entry.name),
            Kind::SymbolicLink { target, .. } => {
                let theirs = std::fs::read_link(&path)
                    .unwrap_or_else(|error| panic!("{what}: {}: {}", entry.name, said(&error)));
                assert_eq!(
                    theirs.as_os_str().as_bytes(),
                    &target[..],
                    "{what}: {}",
                    entry.name
                );
            }
            Kind::HardLink { target } => {
                let linked = out.join(OsStr::from_bytes(target));
                let read = |at: &Path| {
                    std::fs::read(at)
                        .unwrap_or_else(|error| panic!("{}: {}", at.display(), said(&error)))
                };
                assert_eq!(read(&path), read(&linked), "{what}: {}", entry.name);
            }
            Kind::Junction { .. } | Kind::Copy { .. } => {
                panic!(
                    "{what}: {}: no archive bsdtar is asked holds one",
                    entry.name
                );
            }
        }
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: differential -- every
/// archive the pinned bsdtar reads whole, listed and extracted by both.
/// Oracle: reference -- libarchive's bsdtar 3.7.4 (Debian's
/// libarchive-tools), whose readers this reader ports: the same names in
/// the same order, every file's bytes, every directory, link and hard link.
#[test]
#[ignore = "an oracle: needs bsdtar and 7z, and the mechanism stage runs it"]
fn bsdtar_lists_and_extracts_every_archive_it_reads_as_the_reader_does() {
    let readable = readable();
    let place = common::place("rar-bsdtar");
    for &name in BSDTAR_READS {
        assert!(readable.iter().any(|other| other == name), "{name}");
        put_file(&place.path().join(name), &fixture_bytes(name));
        let listing = common::oracle::asked(&common::oracle::BSDTAR, &["-tf", name], place.path());
        let mut archive = rar_archive_under(name, &unbounded_ratio());
        assert_eq!(
            listing.lines().collect::<Vec<&str>>(),
            names(&archive),
            "{name}"
        );
        let out = format!("{name}.bsdtar");
        std::fs::create_dir(place.path().join(&out))
            .unwrap_or_else(|error| panic!("{out}: {}", said(&error)));
        let arguments = [
            "-x",
            "--no-same-owner",
            "--no-fflags",
            "-f",
            name,
            "-C",
            out.as_str(),
        ];
        let _ = common::oracle::asked(&common::oracle::BSDTAR, &arguments, place.path());
        held_to_the_tree(&mut archive, &place.path().join(&out), name);
    }
}

/// The items of 7-Zip's technical listing (`7z l -slt`), each its fields
/// by name: the blocks after the line of dashes that name a path.
fn seven_zip_items(listing: &str) -> Vec<BTreeMap<String, String>> {
    let Some((_, items)) = listing.split_once("\n----------\n") else {
        panic!("7-Zip listed no item: {listing}");
    };
    items
        .split("\n\n")
        .filter(|block| block.lines().any(|line| line.starts_with("Path = ")))
        .map(|block| {
            block
                .lines()
                .filter_map(|line| line.split_once(" = "))
                .map(|(key, value)| (key.to_owned(), value.trim().to_owned()))
                .collect()
        })
        .collect()
}

/// Holds an entry to 7-Zip's listing of it: whether it is a folder, a
/// file's size and CRC-32 or `BLAKE2sp` digest, whether it is encrypted and
/// the volume it begins in; and, where 7-Zip read every header without an
/// error (`whole`), a link's target.
fn held_to_seven_zip(entry: &Entry, item: &BTreeMap<String, String>, whole: bool, what: &str) {
    let field = |key: &str| item.get(key).map_or("", String::as_str);
    let what = format!("{what}: {}", entry.name);
    // A file's version: libarchive's `name;1`, 7-Zip's `[VER]/1/name`.
    let path = match entry.version {
        Some(version) => entry.name.strip_suffix(&format!(";{version}")).map_or_else(
            || entry.name.clone(),
            |name| format!("[VER]/{version}/{name}"),
        ),
        None => entry.name.clone(),
    };
    assert_eq!(field("Path"), path, "{what}");
    assert_eq!(
        field("Folder") == "+",
        entry.kind == Kind::Directory,
        "{what}"
    );
    match &entry.kind {
        Kind::File => {
            assert_eq!(field("Size"), entry.size.to_string(), "{what}");
            // 7-Zip shows no checksum of RAR 5's encrypted data, keyed by
            // the password or not; the reader shows those that are not.
            let shown = !(entry.encrypted && entry.unpack_version >= 50);
            let crc = entry
                .crc32
                .filter(|_| shown)
                .map_or_else(String::new, |crc| format!("{crc:08X}"));
            assert_eq!(field("CRC"), crc, "{what}");
            if let Some(UncheckedBlake2sp(digest)) = entry.blake2sp.filter(|_| shown) {
                let hex: String = digest
                    .iter()
                    .flat_map(|byte| [byte >> 4, byte & 0xf])
                    .filter_map(|nibble| char::from_digit(u32::from(nibble), 16))
                    .collect();
                assert_eq!(field("Checksum").to_ascii_lowercase(), hex, "{what}");
            }
        }
        // 7-Zip gives a symbolic link's size as its header states it: in
        // RAR 4 its target's length, the target being its data; in RAR 5,
        // whose redirection record holds the target, its data's size.
        Kind::SymbolicLink { target, .. } if whole => {
            let size = if entry.unpack_version >= 50 {
                entry.size
            } else {
                target.len() as u64
            };
            assert_eq!(field("Size"), size.to_string(), "{what}");
        }
        Kind::HardLink { target } if whole => {
            assert_eq!(field("Hard Link").as_bytes(), &target[..], "{what}");
        }
        _ => {}
    }
    if let Some(encrypted) = item.get("Encrypted") {
        assert_eq!(encrypted == "+", entry.encrypted, "{what}");
    }
    let volume = field("Volume Index");
    if !volume.is_empty() {
        assert_eq!(volume, entry.first_volume.to_string(), "{what}");
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: differential -- every
/// archive libarchive keeps that is not damaged, its headers unencrypted,
/// sets of volumes among them, listed by both, and every stored member
/// extracted by both. Oracle: reference -- 7-Zip 25.01 (Debian's
/// 7zip 25.01+dfsg): its listing, and the bytes of what it extracts.
#[test]
#[ignore = "an oracle: needs bsdtar and 7z, and the mechanism stage runs it"]
fn seven_zip_lists_every_archive_as_the_reader_does_and_extracts_its_stored_members_alike() {
    // Debian builds 7-Zip "+dfsg", without RAR's decoders, whose licence
    // is not free: it lists every RAR archive and extracts stored members,
    // and ends in 2 with an empty file for each compressed one. The reader
    // is held to what it does say.
    // Where 7-Zip meets a header it does not take -- a crafted record, a
    // redirection it cannot parse -- it lists what it read and ends in 2;
    // the two archives whose blocks carry bytes no field claims, which
    // libarchive 3.8.12 reads (GHSA-9h2c-464f-j3hj), it does not open.
    let unopened = [
        "test_read_format_rar5_main_block_extra_bytes.rar",
        "test_read_format_rar5_skip_block_extra_bytes.rar",
    ];
    let place = common::place("rar-7z");
    for name in fixture_names() {
        put_file(&place.path().join(&name), &fixture_bytes(&name));
    }
    for name in readable() {
        if unopened.contains(&name.as_str()) {
            continue;
        }
        let output = common::oracle::tried(
            &common::oracle::SEVENZIP,
            &["l", "-slt", name.as_str()],
            place.path(),
        );
        let listing = String::from_utf8_lossy(&output.stdout);
        let items = seven_zip_items(&listing);
        let mut archive = rar_archive_under(&name, &unbounded_ratio());
        assert_eq!(items.len(), archive.entries().len(), "{name}: {listing}");
        for (entry, item) in archive.entries().iter().zip(&items) {
            held_to_seven_zip(entry, item, output.status.success(), &name);
        }
        let out = format!("{name}.7z");
        let into = format!("-o{out}");
        // An empty password: asked for one, 7-Zip would read the test's
        // standard input and stop at its end, before the members after an
        // encrypted one.
        let _ = common::oracle::tried(
            &common::oracle::SEVENZIP,
            &[
                "x",
                "-y",
                "-p",
                "-bso0",
                "-bsp0",
                into.as_str(),
                name.as_str(),
            ],
            place.path(),
        );
        for (index, item) in items.iter().enumerate() {
            let entry = archive.entries()[index].clone();
            let stored = item
                .get("Method")
                .is_some_and(|method| method.split(':').any(|part| part == "m0"));
            if entry.kind != Kind::File || !stored || entry.encrypted {
                continue;
            }
            let mut matching = Matching::new(&place.path().join(&out).join(&entry.name));
            archive
                .extract(index, &mut matching)
                .unwrap_or_else(|error| panic!("{name}: {}: {}", entry.name, said(&error)));
            assert_eq!(matching.differs, None, "{name}: {}", entry.name);
            assert_eq!(matching.left(), 0, "{name}: {}", entry.name);
        }
    }
}
