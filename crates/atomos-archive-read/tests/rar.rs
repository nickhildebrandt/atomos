// SPDX-License-Identifier: Apache-2.0

//! The RAR reader (decision 0339, roadmap M12.27), held to what is not it
//! (§7): libarchive's own RAR test archives -- of v3.8.11, the version the
//! reader ports, and the seven v3.8.12 added
//! (`tests/fixtures/rar/make-fixtures.sh`) -- read as libarchive's tests
//! say they read; every damaged one, each named after the defect it found
//! in libarchive, refused without a panic; every bound of the reader held
//! at its edge and refused one past it; the volumes of a set handed in, and
//! refused out of order; bytes no archive holds, and archives cut or
//! changed anywhere, read or refused, never handed on unchecked; and what
//! bsdtar and 7-Zip read in the same archives (the oracles).
//!
//! The expectations are libarchive's: the names, sizes, contents and
//! refusals its `test_read_format_rar*.c` assert, and the data its RAR 5
//! tests make again (`verify_data`), each cited where it is used.

mod common;
#[path = "rar/oracles.rs"]
mod oracles;

use std::cell::Cell;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::rc::Rc;

use atomos_archive_read::limits::Limits;
use atomos_archive_read::rar::{
    self, Archive, Entry, Error, Format, Kind, Method, System, Time, Unsupported,
};
use atomos_error::said;
use proptest::prelude::*;

/// An archive's volume as the tests hand it to the reader: its bytes.
type Source = Cursor<Vec<u8>>;

/// How many bytes libarchive's test page, `LibarchiveAddingTest.html`,
/// has.
const PAGE_SIZE: u64 = 20_111;

/// The CRC-32 of libarchive's test page, as the headers of every archive
/// that holds it store it.
const PAGE_CRC: u32 = 0x5e05_a663;

/// How libarchive's test page ends, as its tests assert.
const PAGE_END: &[u8] = b"<P STYLE=\"margin-bottom: 0in\"><BR>\n</P>\n</BODY>\n</HTML>";

/// The text of libarchive's `test.txt`.
const TEST_TEXT: &[u8] = b"test text document\r\n";

/// The entries of `test_read_format_rar5_solid.rar`, as libarchive's tests
/// name them, and the magic its `verify_data` made each one's data with:
/// `test.bin` has 300 words, the others 1024.
const SOLID: [(&str, i64); 7] = [
    ("test.bin", 0),
    ("test1.bin", 1),
    ("test2.bin", 2),
    ("test3.bin", 3),
    ("test4.bin", 4),
    ("test5.bin", 5),
    ("test6.bin", 6),
];

/// The archives whose headers are encrypted: not even a name can be read.
const ENCRYPTED_HEADERS: [&str; 5] = [
    "test_read_format_rar4_encrypted_filenames.rar",
    "test_read_format_rar4_solid_encrypted_filenames.rar",
    "test_read_format_rar5_encrypted_filenames.rar",
    "test_read_format_rar5_solid_encrypted_filenames.rar",
    "test_read_format_rar_encryption_header.rar",
];

/// What libarchive's tests say of a damaged archive, and what is asserted
/// of it here.
#[derive(Debug, Clone, Copy)]
enum Damage {
    /// libarchive refuses it: its headers, or an entry's data. This reader
    /// reads every header at once, so it refuses the archive or an entry.
    Refused,
    /// libarchive reads its headers and refuses the data of the entries of
    /// these indexes; so does this reader.
    Data(&'static [usize]),
    /// libarchive asserts only that it neither crashes nor hangs: it is
    /// read or refused, and each entry extracted or refused.
    Survived,
}

/// libarchive's damaged archives, each named after the defect it found
/// there, and what its test asserts.
const DAMAGED: &[(&str, Damage)] = &[
    // test_read_format_rar.c: each refused at a header.
    ("test_read_format_rar_endarc_huge.rar", Damage::Refused),
    (
        "test_read_format_rar_ppmd_use_after_free.rar",
        Damage::Refused,
    ),
    (
        "test_read_format_rar_ppmd_use_after_free2.rar",
        Damage::Refused,
    ),
    // A volume that begins with the part of an entry: no first volume.
    (
        "test_read_format_rar_seek_data_cursor0.rar",
        Damage::Refused,
    ),
    // libarchive tests these two on 32-bit machines alone.
    ("test_read_format_rar_newsub_huge.rar", Damage::Survived),
    ("test_read_format_rar_symlink_huge.rar", Damage::Survived),
    // Read, and the data refused: test_read_format_rar_invalid1.c,
    // _overflow.c (issue #2565, a filter block past the window),
    // _filter_incomplete_block.c and _unbound_staticdata.
    ("test_read_format_rar_invalid1.rar", Damage::Data(&[0])),
    ("test_read_format_rar_overflow.rar", Damage::Data(&[0])),
    (
        "test_read_format_rar_filter_incomplete_block.rar",
        Damage::Data(&[0]),
    ),
    (
        "test_read_format_rar_unbound_staticdata.rar",
        Damage::Data(&[0]),
    ),
    // test_read_format_rar5*.c.
    ("test_read_format_rar5_bad_tables.rar", Damage::Data(&[0])),
    ("test_read_format_rar5_loop_bug.rar", Damage::Data(&[0])),
    (
        "test_read_format_rar5_only_crypt_exfld.rar",
        Damage::Data(&[0]),
    ),
    (
        "test_read_format_rar5_block_size_is_too_small.rar",
        Damage::Refused,
    ),
    (
        "test_read_format_rar5_bytes_remaining_underflow.rar",
        Damage::Refused,
    ),
    ("test_read_format_rar5_dirdata.rar", Damage::Refused),
    (
        "test_read_format_rar5_extra_field_underflow.rar",
        Damage::Refused,
    ),
    (
        "test_read_format_rar5_invalid_dict_reference.rar",
        Damage::Refused,
    ),
    (
        "test_read_format_rar5_invalid_hash_valid_htime_exfld.rar",
        Damage::Refused,
    ),
    ("test_read_format_rar5_redir_overflow.rar", Damage::Refused),
    (
        "test_read_format_rar5_unpacked_size_exceeds_declared.rar",
        Damage::Refused,
    ),
    // 3.8.12: libarchive skips the damaged entry and reads the next; this
    // reader refuses the archive (its own test says so).
    (
        "test_read_format_rar5_extra_record_toosmall.rar",
        Damage::Refused,
    ),
    (
        "test_read_format_rar5_extra_record_toosmall_htime.rar",
        Damage::Refused,
    ),
    // 3.8.12: a table that fails, in an entry of 1 TiB, which the ratio
    // refuses here before any decoding (its own test raises it).
    (
        "test_read_format_rar5_failed_table_nonsolid.rar",
        Damage::Refused,
    ),
    (
        "test_read_format_rar5_failed_table_solid.rar",
        Damage::Refused,
    ),
    // libarchive refuses the owner's or the group's name, longer than its
    // record; this reader reads no owner record, and asserts no refusal.
    (
        "test_read_format_rar5_owner_name_toolong.rar",
        Damage::Survived,
    ),
    (
        "test_read_format_rar5_group_name_toolong.rar",
        Damage::Survived,
    ),
    (
        "test_read_format_rar5_arm_filter_on_window_boundary.rar",
        Damage::Survived,
    ),
    (
        "test_read_format_rar5_bad_window_sz_in_mltarc_file.rar",
        Damage::Survived,
    ),
    (
        "test_read_format_rar5_data_ready_pointer_leak.rar",
        Damage::Survived,
    ),
    (
        "test_read_format_rar5_decode_number_out_of_bounds_read.rar",
        Damage::Survived,
    ),
    (
        "test_read_format_rar5_different_solid_window_size.rar",
        Damage::Survived,
    ),
    (
        "test_read_format_rar5_different_window_size.rar",
        Damage::Survived,
    ),
    (
        "test_read_format_rar5_different_winsize_on_merge.rar",
        Damage::Survived,
    ),
    (
        "test_read_format_rar5_distance_overflow.rar",
        Damage::Survived,
    ),
    ("test_read_format_rar5_leftshift1.rar", Damage::Survived),
    ("test_read_format_rar5_leftshift2.rar", Damage::Survived),
    (
        "test_read_format_rar5_nonempty_dir_stream.rar",
        Damage::Survived,
    ),
    (
        "test_read_format_rar5_readtables_overflow.rar",
        Damage::Survived,
    ),
    ("test_read_format_rar5_truncated_huff.rar", Damage::Survived),
    (
        "test_read_format_rar5_window_buf_and_size_desync.rar",
        Damage::Survived,
    ),
];

/// The bytes of the RAR fixture `name`.
fn fixture_bytes(name: &str) -> Vec<u8> {
    common::fixture("rar", name)
}

/// The names of every RAR fixture, in order.
fn fixture_names() -> BTreeSet<String> {
    let folder = common::fixtures("rar");
    std::fs::read_dir(&folder)
        .unwrap_or_else(|error| panic!("{}: {}", folder.display(), said(&error)))
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("{}: {}", folder.display(), said(&error)))
                .path()
        })
        .filter(|path| path.extension() == Some(OsStr::new("rar")))
        .filter_map(|path| path.file_name()?.to_str().map(str::to_owned))
        .collect()
}

/// Whether the fixture `name` is a later volume of a set -- `.part2.rar`,
/// `.part02.rar`, `.part0002.rar` and on -- which its first one's test
/// reads.
fn is_later_volume(name: &str) -> bool {
    name.rsplit_once(".part")
        .and_then(|(_, number)| number.strip_suffix(".rar"))
        .and_then(|digits| digits.parse::<u32>().ok())
        .is_some_and(|number| number > 1)
}

/// The fixtures libarchive reads whole, each the first of its volumes:
/// none damaged, none whose headers are encrypted.
fn readable() -> Vec<String> {
    fixture_names()
        .into_iter()
        .filter(|name| {
            !is_later_volume(name)
                && !ENCRYPTED_HEADERS.contains(&name.as_str())
                && !DAMAGED.iter().any(|(damaged, _)| *damaged == name.as_str())
        })
        .collect()
}

/// The volume of each index after the fixture `first`, by RAR's names of
/// a set's volumes; none where the fixtures hold no such file.
fn beside(first: &str) -> impl FnMut(u32) -> io::Result<Option<Source>> {
    move |index| {
        let Some(name) = rar::volume_name(first.as_bytes(), index) else {
            return Ok(None);
        };
        match std::fs::read(common::fixtures("rar").join(OsStr::from_bytes(&name))) {
            Ok(bytes) => Ok(Some(Cursor::new(bytes))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// The archive the fixture `first` begins, its later volumes read beside
/// it, held to `limits`.
fn reading(first: &str, limits: &Limits) -> Result<Archive<Source>, Error> {
    rar::read_volumes(Cursor::new(fixture_bytes(first)), beside(first), limits)
}

/// The archive the fixture `first` begins, held to `limits`: the test
/// fails, saying why, where it is refused.
fn rar_archive_under(first: &str, limits: &Limits) -> Archive<Source> {
    reading(first, limits).unwrap_or_else(|error| panic!("{first}: {}", said(&error)))
}

/// The archive the fixture `first` begins, held to the default bounds.
fn rar_archive(first: &str) -> Archive<Source> {
    rar_archive_under(first, &Limits::default())
}

/// The default bounds with no bound on how far an entry expands per byte
/// it stores: for what a test compares, not for the ratio.
fn unbounded_ratio() -> Limits {
    Limits {
        ratio: u64::MAX,
        ..Limits::default()
    }
}

/// Why the archive the fixture `first` begins is refused under `limits`.
fn rar_refusal(first: &str, limits: &Limits) -> Error {
    reading(first, limits).expect_err(first)
}

/// The names of an archive's entries, in its order.
fn names<R>(archive: &Archive<R>) -> Vec<&str> {
    archive
        .entries()
        .iter()
        .map(|entry| entry.name.as_str())
        .collect()
}

/// The data of the entry of `index`, extracted whole: the test fails,
/// saying why, where it is refused.
fn data(archive: &mut Archive<Source>, index: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let written = archive
        .extract(index, &mut out)
        .unwrap_or_else(|error| panic!("entry {index}: {}", said(&error)));
    assert_eq!(written, out.len() as u64, "entry {index}");
    out
}

/// Why extracting the entry of `index` is refused.
fn extraction_refused(archive: &mut Archive<Source>, index: usize) -> Error {
    archive
        .extract(index, &mut io::sink())
        .expect_err("refused")
}

/// The cause of a refusal to decode an entry's data, which
/// `Error::Entry` carries.
fn decoding(refusal: Error) -> Error {
    match refusal {
        Error::Entry { source, .. } => *source,
        other => panic!("no refusal to decode: {}", said(&other)),
    }
}

/// Whether a refusal to decode is a structure the format does not allow
/// whose text names `what`: the refusal as itself, whichever of the two
/// variants that say so it takes.
fn names_its_fault(cause: &Error, what: &str) -> bool {
    matches!(cause, Error::Malformed { .. } | Error::Field { .. })
        && cause.to_string().contains(what)
}

/// The CRC-32 of `bytes`.
fn crc32(bytes: &[u8]) -> u32 {
    atomos_crc::IEEE.checksum(bytes)
}

/// libarchive's RAR 5 test data, as its `verify_data` makes it again:
/// `words` little-endian words, the word of `k`, from 1, `k * k - 3 * k +
/// 1 + magic`, or 0 where that is negative.
fn generated(magic: i64, words: i64) -> Vec<u8> {
    (1..=words)
        .flat_map(|k| {
            let word = (k * k - 3 * k + 1 + magic).max(0);
            u32::try_from(word)
                .expect("a word of k up to 1024 is below 2^32")
                .to_le_bytes()
        })
        .collect()
}

/// How many of the last bytes a [`Counted`] sink keeps.
const TAIL: usize = 64;

/// A writer that keeps of what it is handed only how much, its CRC-32
/// and its last bytes: a large entry's data checked without holding it.
#[derive(Debug)]
struct Counted {
    /// How many bytes it was handed.
    length: u64,
    /// The CRC-32's register, carried on as `atomos_crc` carries it:
    /// started at all ones and inverted at the end.
    register: u32,
    /// The last bytes, at most [`TAIL`].
    tail: Vec<u8>,
}

impl Counted {
    /// A sink that was handed nothing.
    fn new() -> Self {
        Self {
            length: 0,
            register: !0,
            tail: Vec::new(),
        }
    }

    /// The CRC-32 of what it was handed.
    fn crc(&self) -> u32 {
        !self.register
    }
}

impl Write for Counted {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.length += bytes.len() as u64;
        self.register = atomos_crc::IEEE.update(self.register, bytes);
        self.tail
            .extend_from_slice(&bytes[bytes.len().saturating_sub(TAIL)..]);
        let excess = self.tail.len().saturating_sub(TAIL);
        self.tail = self.tail.split_off(excess);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Every file of `archive` extracted into a [`Counted`] sink, each held to
/// the invariant: data handed on whole has its stated size and, where its
/// header stores a CRC-32, that CRC. Answers how many were handed on.
fn handed_on_whole_or_refused(archive: &mut Archive<Source>, what: &str) -> usize {
    let mut whole = 0;
    for index in 0..archive.entries().len() {
        let mut sink = Counted::new();
        if let Ok(written) = archive.extract(index, &mut sink) {
            let entry = &archive.entries()[index];
            assert_eq!(
                (written, sink.length),
                (entry.size, entry.size),
                "{what}: {}",
                entry.name
            );
            if let Some(stored) = entry.crc32 {
                assert_eq!(sink.crc(), stored, "{what}: {}", entry.name);
            }
            whole += 1;
        }
    }
    whole
}

/// The offsets of a RAR 4 archive's file headers (type 0x74).
fn rar4_file_headers(bytes: &[u8]) -> Vec<usize> {
    let mut found = Vec::new();
    let mut at = 7;
    while at + 11 <= bytes.len() {
        let kind = bytes[at + 2];
        let flags = u16::from_le_bytes([bytes[at + 3], bytes[at + 4]]);
        let size = usize::from(u16::from_le_bytes([bytes[at + 5], bytes[at + 6]]));
        let added = if kind == 0x74 || flags & 0x8000 != 0 {
            let added = [bytes[at + 7], bytes[at + 8], bytes[at + 9], bytes[at + 10]];
            usize::try_from(u32::from_le_bytes(added)).expect("a u32 fits a usize here")
        } else {
            0
        };
        if kind == 0x74 {
            found.push(at);
        }
        if kind == 0x7b || size < 7 {
            break;
        }
        at += size + added;
    }
    found
}

/// The RAR 4 header at `at` sealed again: its CRC, the low half of the
/// CRC-32 of its bytes after the CRC, written to match.
fn rar4_sealed(bytes: &mut [u8], at: usize) {
    let size = usize::from(u16::from_le_bytes([bytes[at + 5], bytes[at + 6]]));
    let crc = crc32(&bytes[at + 2..at + size]).to_le_bytes();
    bytes[at..at + 2].copy_from_slice(&crc[..2]);
}

/// A RAR 5 number at `at`: seven bits a byte, the last without its
/// eighth; its value and where it ends.
fn rar5_number(bytes: &[u8], at: usize) -> (u64, usize) {
    let (mut value, mut shift, mut at) = (0u64, 0, at);
    loop {
        let byte = bytes[at];
        at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return (value, at);
        }
    }
}

/// A RAR 5 number written in as few bytes as it takes.
fn rar5_encoded(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut left = value;
    loop {
        let low = u8::try_from(left & 0x7f).expect("seven bits fit a byte");
        left >>= 7;
        if left == 0 {
            out.push(low);
            return out;
        }
        out.push(low | 0x80);
    }
}

/// Where a RAR 5 file header lies.
#[derive(Debug, Clone, Copy)]
struct Rar5Header {
    /// Its first byte: its CRC's.
    start: usize,
    /// Where its bytes after its size begin.
    body: usize,
    /// Where it ends: its data follows.
    end: usize,
    /// Where its compression information lies.
    compression: usize,
    /// How many bytes of data follow it.
    data: usize,
}

/// A RAR 5 archive's file headers, in order.
fn rar5_file_headers(bytes: &[u8]) -> Vec<Rar5Header> {
    let mut found = Vec::new();
    let mut at = 8;
    while at + 5 < bytes.len() {
        let (size, body) = rar5_number(bytes, at + 4);
        let end = body + usize::try_from(size).expect("a header's size fits a usize");
        let (kind, after) = rar5_number(bytes, body);
        let (flags, mut after) = rar5_number(bytes, after);
        if flags & 1 != 0 {
            after = rar5_number(bytes, after).1;
        }
        let mut data = 0;
        if flags & 2 != 0 {
            (data, after) = rar5_number(bytes, after);
        }
        let data = usize::try_from(data).expect("a fixture's data size fits a usize");
        if kind == 5 {
            break;
        }
        if kind == 2 {
            let (file_flags, next) = rar5_number(bytes, after);
            let unpacked_end = rar5_number(bytes, next).1;
            let mut compression = rar5_number(bytes, unpacked_end).1;
            // Its modification time, then its CRC-32, where it has them.
            compression += [2, 4]
                .iter()
                .filter(|&&flag| file_flags & flag != 0)
                .count()
                * 4;
            found.push(Rar5Header {
                start: at,
                body,
                end,
                compression,
                data,
            });
        }
        at = end + data;
    }
    found
}

/// The archive `bytes` with the compression information of a RAR 5 file
/// header changed by `change`, the header's size and CRC written again to
/// match: a header that says what its writer did not.
fn rar5_recompressed(bytes: &[u8], header: Rar5Header, change: impl FnOnce(u64) -> u64) -> Vec<u8> {
    let (value, after) = rar5_number(bytes, header.compression);
    let mut body = bytes[header.body..header.compression].to_vec();
    body.extend(rar5_encoded(change(value)));
    body.extend_from_slice(&bytes[after..header.end]);
    let mut sized = rar5_encoded(body.len() as u64);
    sized.extend(body);
    let mut out = bytes[..header.start].to_vec();
    out.extend(crc32(&sized).to_le_bytes());
    out.extend(sized);
    out.extend_from_slice(&bytes[header.end..]);
    out
}

/// A RAR 5 compression information with its dictionary's exponent -- 128
/// kibibytes times two to it -- set to `exponent`.
fn with_dictionary(compression: u64, exponent: u64) -> u64 {
    (compression & !(0x1f << 10)) | (exponent << 10)
}

/// The volumes of a set handed in from `volumes`, the first of them as the
/// volume of index 1; none past the last.
fn handed(volumes: Vec<Vec<u8>>) -> impl FnMut(u32) -> io::Result<Option<Source>> {
    move |index: u32| {
        let at = usize::try_from(index).expect("a volume's index fits a usize") - 1;
        Ok(volumes.get(at).cloned().map(Cursor::new))
    }
}

/// The three volumes of `test_rar_multivolume_single_file`, a stored file
/// split over them.
fn single_file_volumes() -> [Vec<u8>; 3] {
    [1, 2, 3].map(|part| fixture_bytes(&format!("test_rar_multivolume_single_file.part{part}.rar")))
}

/// Where the first file header of the RAR 4 volume `bytes` lies, and where
/// its data ends.
fn rar4_first_entry(bytes: &[u8]) -> (usize, usize) {
    let at = rar4_file_headers(bytes)[0];
    let size = usize::from(u16::from_le_bytes([bytes[at + 5], bytes[at + 6]]));
    let added = [bytes[at + 7], bytes[at + 8], bytes[at + 9], bytes[at + 10]];
    let added = usize::try_from(u32::from_le_bytes(added)).expect("a u32 fits a usize here");
    (at, at + size + added)
}

/// The RAR 5 archive `bytes` with the file header `donor` of the archive
/// `from`, and its data, put in before its own file header `before`: an
/// entry another archive made, in a stream it was not in.
fn rar5_inserted(bytes: &[u8], before: Rar5Header, from: &[u8], donor: Rar5Header) -> Vec<u8> {
    let mut out = bytes[..before.start].to_vec();
    out.extend_from_slice(&from[donor.start..donor.end + donor.data]);
    out.extend_from_slice(&bytes[before.start..]);
    out
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a stored file,
/// a symbolic link, a directory, an index past the last. Oracle:
/// specification -- libarchive's `test_read_format_rar_basic`.
#[test]
fn rar4_stored_files_links_and_directories_read_as_libarchive_lists_them() {
    let mut archive = rar_archive("test_read_format_rar.rar");
    assert_eq!(archive.format(), Format::Rar4);
    assert!(!archive.is_solid());
    assert_eq!(archive.volumes(), 1);
    assert_eq!(
        names(&archive),
        [
            "test.txt",
            "testlink",
            "testdir/test.txt",
            "testdir",
            "testemptydir"
        ]
    );
    let link = Kind::SymbolicLink {
        target: b"test.txt".to_vec(),
        directory: false,
    };
    let shown: Vec<(&Kind, u64, u32)> = archive
        .entries()
        .iter()
        .map(|entry| (&entry.kind, entry.size, entry.attributes))
        .collect();
    assert_eq!(
        shown,
        [
            (&Kind::File, 20, 0o100_644),
            (&link, 0, 0o120_777),
            (&Kind::File, 20, 0o100_644),
            (&Kind::Directory, 0, 0o40_755),
            (&Kind::Directory, 0, 0o40_755),
        ]
    );
    let first = &archive.entries()[0];
    assert!(
        archive
            .entries()
            .iter()
            .all(|entry| entry.system == System::Unix)
    );
    assert_eq!(
        (first.method, first.crc32),
        (Method::Stored, Some(0xbec8_a242))
    );
    // Its MS-DOS time, as stored: the archiving machine's local time.
    let modified = Time {
        year: 2011,
        month: 6,
        day: 26,
        hour: 14,
        minute: 53,
        second: 46,
        nanosecond: 0,
        utc: false,
    };
    assert_eq!(first.modified, Some(modified));
    assert!(first.created.is_some() && first.accessed.is_some());
    assert_eq!(data(&mut archive, 0), TEST_TEXT);
    assert_eq!(data(&mut archive, 2), TEST_TEXT);
    let not_files = [(1, "testlink"), (3, "testdir")];
    for (index, said_name) in not_files {
        let refusal = extraction_refused(&mut archive, index);
        assert!(
            matches!(&refusal, Error::NotFile { name } if name == said_name),
            "{}",
            said(&refusal)
        );
    }
    let past = extraction_refused(&mut archive, 99);
    assert!(
        matches!(past, Error::NoEntry { index: 99 }),
        "{}",
        said(&past)
    );
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- LZSS at
/// RAR's normal level, `PPMd` at its best, a link stored beside them.
/// Oracle: specification -- libarchive's `test_read_format_rar_compress_normal`
/// and `_compress_best`, the page's CRC-32 its headers store.
#[test]
fn rar4_lzss_and_ppmd_entries_decode_to_libarchive_s_page() {
    for (name, method) in [
        ("test_read_format_rar_compress_normal.rar", Method::Normal),
        ("test_read_format_rar_compress_best.rar", Method::Best),
    ] {
        let mut archive = rar_archive(name);
        assert_eq!(
            names(&archive),
            [
                "LibarchiveAddingTest.html",
                "testlink",
                "testdir/test.txt",
                "testdir/LibarchiveAddingTest.html",
                "testdir",
                "testemptydir",
            ],
            "{name}"
        );
        let entries = archive.entries();
        assert_eq!(
            (entries[0].size, entries[0].method),
            (PAGE_SIZE, method),
            "{name}"
        );
        assert_eq!(entries[1].method, Method::Stored, "{name}");
        assert_eq!(
            entries[1].kind,
            Kind::SymbolicLink {
                target: b"LibarchiveAddingTest.html".to_vec(),
                directory: false,
            },
            "{name}"
        );
        let page = data(&mut archive, 0);
        assert_eq!(
            (page.len() as u64, crc32(&page)),
            (PAGE_SIZE, PAGE_CRC),
            "{name}"
        );
        assert!(page.ends_with(PAGE_END), "{name}");
        assert_eq!(data(&mut archive, 2), TEST_TEXT, "{name}");
        assert_eq!(data(&mut archive, 3), page, "{name}");
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a match after
/// RAR 3's low-distance repeat is reset. Oracle: specification --
/// libarchive's `test_read_format_rar3_lowdist_reset`, every byte.
#[test]
fn rar3_s_low_distance_reset_decodes_every_byte_libarchive_expects() {
    let mut archive = rar_archive("test_read_format_rar3_lowdist_reset.rar");
    assert_eq!(names(&archive), ["lowdist-reset.bin"]);
    let mut expected: Vec<u8> = (0..0x28).collect();
    expected.extend([2, 3, 4, 5, 6, 7, 0x0d, 0x0e, 0x0f]);
    expected.extend(0x28..0x37);
    assert_eq!(data(&mut archive, 0), expected);
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- an archive
/// made on Windows, one with a sub-block, one without an end block.
/// Oracle: specification -- libarchive's `test_read_format_rar_windows`,
/// `_subblock` and `_noeof`.
#[test]
fn rar4_archives_of_windows_with_a_sub_block_or_no_end_read_whole() {
    let mut windows = rar_archive("test_read_format_rar_windows.rar");
    assert_eq!(
        names(&windows),
        [
            "testdir/test.txt",
            "test.txt",
            "testshortcut.lnk",
            "testdir",
            "testemptydir"
        ]
    );
    let shown: Vec<(&Kind, u64, u32, System)> = windows
        .entries()
        .iter()
        .map(|entry| (&entry.kind, entry.size, entry.attributes, entry.system))
        .collect();
    assert_eq!(
        shown,
        [
            (&Kind::File, 16, 0x20, System::Windows),
            (&Kind::File, 16, 0x20, System::Windows),
            (&Kind::File, 441, 0x20, System::Windows),
            (&Kind::Directory, 0, 0x10, System::Windows),
            (&Kind::Directory, 0, 0x10, System::Windows),
        ]
    );
    assert_eq!(data(&mut windows, 0), b"test text file\r\n");
    assert_eq!(data(&mut windows, 1), b"test text file\r\n");
    assert_eq!(data(&mut windows, 2).len(), 441);
    for name in [
        "test_read_format_rar_subblock.rar",
        "test_read_format_rar_noeof.rar",
    ] {
        let mut archive = rar_archive(name);
        assert_eq!(names(&archive), ["test.txt"], "{name}");
        assert_eq!(data(&mut archive, 0), TEST_TEXT, "{name}");
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- names stored
/// in RAR 4's Unicode encoding, a name in UTF-8 without it, a link whose
/// target is UTF-8, a file of no bytes. Oracle: specification --
/// libarchive's `test_read_format_rar_unicode_UTF8`.
#[test]
fn rar4_names_in_its_unicode_encoding_read_as_their_text() {
    const LONG: &str = "\u{6f22}\u{5b57}\u{9577}\u{3044}\u{30d5}\u{30a1}\u{30a4}\u{30eb}\u{540d}long-filename-in-\u{6f22}\u{5b57}.txt";
    let folder = "\u{8868}\u{3060}\u{3088}";
    let new_folder = format!("{folder}/\u{65b0}\u{3057}\u{3044}\u{30d5}\u{30a9}\u{30eb}\u{30c0}");
    let mut archive = rar_archive("test_read_format_rar_unicode.rar");
    let expected = [
        format!(
            "{new_folder}/\u{65b0}\u{898f}\u{30c6}\u{30ad}\u{30b9}\u{30c8} \u{30c9}\u{30ad}\u{30e5}\u{30e1}\u{30f3}\u{30c8}.txt"
        ),
        format!("{folder}/{LONG}"),
        new_folder,
        folder.to_owned(),
        format!("{folder}/\u{30d5}\u{30a1}\u{30a4}\u{30eb}"),
        "abcdefghijklmnopqrs\u{30c6}\u{30b9}\u{30c8}.txt".to_owned(),
    ];
    assert_eq!(names(&archive), expected);
    let link = Kind::SymbolicLink {
        target: LONG.as_bytes().to_vec(),
        directory: false,
    };
    let kinds: Vec<&Kind> = archive.entries().iter().map(|entry| &entry.kind).collect();
    assert_eq!(
        kinds,
        [
            &Kind::File,
            &Kind::File,
            &Kind::Directory,
            &Kind::Directory,
            &link,
            &Kind::File
        ]
    );
    assert_eq!(data(&mut archive, 0), b"");
    assert_eq!(data(&mut archive, 1), b"kanji");
    assert_eq!(data(&mut archive, 5).len(), 16);
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a program
/// compressed with RAR 4's standard filters. Oracle: specification --
/// libarchive's `test_read_format_rar_filter`: its size and its first
/// twelve bytes, an MS-DOS executable's header.
#[test]
fn rar4_s_standard_filters_decode_a_program_whole() {
    let mut archive = rar_archive("test_read_format_rar_filter.rar");
    assert_eq!(names(&archive), ["bsdcat.exe"]);
    let program = data(&mut archive, 0);
    assert_eq!(program.len(), 204_288);
    assert_eq!(program[..12], [0x4d, 0x5a, 0x90, 0, 3, 0, 0, 0, 4, 0, 0, 0]);
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: scenario -- `PPMd` blocks
/// that switch to LZSS and back, 241 MB from 176 kB; LZSS blocks with new
/// tables, 20 MB. Oracle: specification -- libarchive's
/// `test_read_format_rar_ppmd_lzss_conversion` and `_multi_lzss_blocks`:
/// the size and how the data ends.
#[test]
fn the_large_ppmd_and_lzss_streams_decode_whole_into_a_sink_that_counts() {
    for (name, size, end) in [
        (
            "test_read_format_rar_ppmd_lzss_conversion.rar",
            241_647_978,
            &b"gin-bottom: 0in\"><BR>\n</P>\n</BODY>\n</HTML>"[..],
        ),
        (
            "test_read_format_rar_multi_lzss_blocks.rar",
            20_131_111,
            &b"-bottom: 0in\"><BR>\n</P>\n</BODY>\n</HTML>"[..],
        ),
    ] {
        // The first expands 1368 times what it stores: past deflate's
        // ratio, the default (its own test).
        let mut archive = rar_archive_under(name, &unbounded_ratio());
        assert_eq!(archive.entries().len(), 1, "{name}");
        assert_eq!(archive.entries()[0].size, size, "{name}");
        let mut sink = Counted::new();
        let written = archive
            .extract(0, &mut sink)
            .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        assert_eq!((written, sink.length), (size, size), "{name}");
        assert_eq!(Some(sink.crc()), archive.entries()[0].crc32, "{name}");
        assert!(sink.tail.ends_with(end), "{name}");
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- headers
/// encrypted in RAR 4 and RAR 5, solid or not. Oracle: specification --
/// libarchive's `test_read_format_rar_encryption.c` and
/// `_encryption_header.c`, which refuse each at its first header.
#[test]
fn an_archive_whose_headers_are_encrypted_is_refused_by_name() {
    for name in ENCRYPTED_HEADERS {
        let refusal = rar_refusal(name, &Limits::default());
        assert!(
            matches!(refusal, Error::EncryptedHeaders),
            "{name}: {}",
            said(&refusal)
        );
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- encrypted and
/// plain entries side by side, stored and compressed, in RAR 4 and RAR 5,
/// solid or not. Oracle: specification -- libarchive's
/// `test_read_format_rar_encryption.c`, `_encryption_data.c` and
/// `_encryption_partially.c`: which entries are encrypted, and the text of
/// the others.
#[test]
fn an_encrypted_entry_is_listed_and_its_data_refused_by_name() {
    for (name, encrypted) in [
        (
            "test_read_format_rar4_encrypted.rar",
            [false, true, false, true],
        ),
        (
            "test_read_format_rar5_encrypted.rar",
            [false, true, false, true],
        ),
        // In a solid archive every entry is encrypted (libarchive's
        // `test_encrypted_rar_archive(..., 0, 1)`; RAR 4's it skips, as it
        // reads no RAR 4 solid stream).
        ("test_read_format_rar5_solid_encrypted.rar", [true; 4]),
        ("test_read_format_rar4_solid_encrypted.rar", [true; 4]),
    ] {
        let mut archive = rar_archive(name);
        assert_eq!(
            names(&archive),
            ["a.txt", "b.txt", "c.txt", "d.txt"],
            "{name}"
        );
        for (index, (letter, encrypted)) in
            ["a", "b", "c", "d"].into_iter().zip(encrypted).enumerate()
        {
            assert_eq!(
                archive.entries()[index].encrypted,
                encrypted,
                "{name}: {letter}"
            );
            if encrypted {
                let refusal = extraction_refused(&mut archive, index);
                assert!(
                    matches!(&refusal, Error::Encrypted { name: said_name } if *said_name == format!("{letter}.txt")),
                    "{name}: {}",
                    said(&refusal)
                );
            } else {
                let text = format!("This is from {letter}.txt");
                assert_eq!(data(&mut archive, index), text.as_bytes(), "{name}");
            }
        }
    }
    for (name, encrypted) in [
        ("test_read_format_rar_encryption_data.rar", [true, true]),
        (
            "test_read_format_rar_encryption_partially.rar",
            [true, false],
        ),
    ] {
        let mut archive = rar_archive(name);
        assert_eq!(names(&archive), ["foo.txt", "bar.txt"], "{name}");
        for (index, encrypted) in encrypted.into_iter().enumerate() {
            assert_eq!(archive.entries()[index].encrypted, encrypted, "{name}");
            let extracted = archive.extract(index, &mut io::sink());
            if encrypted {
                assert!(
                    matches!(extracted, Err(Error::Encrypted { .. })),
                    "{name}: {index}"
                );
            } else {
                assert!(matches!(extracted, Ok(16)), "{name}: {index}");
            }
        }
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: boundary -- an archive
/// after an executable stub, at the last place the search reaches and the
/// first it does not; an archive at a reader's position; an executable,
/// and a file, that hold none. Oracle: specification -- libarchive's
/// `skip_sfx`, which the reader ports: a signature at every sixteenth byte
/// after an `MZ` or ELF header, within its window.
#[test]
fn an_archive_after_an_executable_stub_is_found_and_one_beyond_the_search_is_not() {
    for name in [
        "test_read_format_rar_compress_best.rar",
        "test_read_format_rar5_solid.rar",
    ] {
        let mut bytes = b"MZ".to_vec();
        bytes.resize(0x2310, 0);
        bytes.extend(fixture_bytes(name));
        let mut archive = rar::read(Cursor::new(bytes), &Limits::default())
            .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        let mut alone = rar_archive(name);
        assert_eq!(names(&archive), names(&alone), "{name}");
        assert_eq!(data(&mut archive, 0), data(&mut alone, 0), "{name}");
    }
    // An archive inside a larger stream, read from where its reader stands.
    let mut bytes = vec![0xaa; 333];
    bytes.extend(fixture_bytes("test_read_format_rar5_win32.rar"));
    bytes.extend([0x55; 99]);
    let mut source = Cursor::new(bytes);
    source.set_position(333);
    let mut inside =
        rar::read(source, &Limits::default()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(handed_on_whole_or_refused(&mut inside, "win32 inside"), 7);
    // An executable without an archive, and what is neither.
    let mut stub = b"MZ".to_vec();
    stub.resize(5002, 0);
    let refusal = rar::read(Cursor::new(stub), &Limits::default()).expect_err("no archive");
    let Error::Signature { searched } = refusal else {
        panic!("{}", said(&refusal));
    };
    for neither in [&b"PK\x03\x04"[..], b""] {
        let refusal =
            rar::read(Cursor::new(neither.to_vec()), &Limits::default()).expect_err("no archive");
        assert!(
            matches!(refusal, Error::Signature { searched: 0 }),
            "{}",
            said(&refusal)
        );
    }
    // The search's last place, and the first past it.
    let last = usize::try_from(searched - 16).expect("a search window fits a usize");
    for (stub_length, found) in [(last, true), (last + 16, false)] {
        let mut bytes = b"MZ".to_vec();
        bytes.resize(stub_length, 0);
        bytes.extend(fixture_bytes("test_read_format_rar5_stored.rar"));
        let read = rar::read(Cursor::new(bytes), &Limits::default());
        assert_eq!(read.is_ok(), found, "a stub of {stub_length} bytes");
        if let Err(refusal) = read {
            assert!(
                matches!(refusal, Error::Signature { .. }),
                "{}",
                said(&refusal)
            );
        }
    }
}

/// The file header, the byte in it, its change and what it makes
/// unsupported.
type Change = (usize, usize, fn(u8) -> u8, Unsupported);

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a RAR 4 entry
/// that continues a solid stream, one compressed by RAR 2.0, one of an
/// unknown method, each made by changing a field and sealing its header
/// again. Oracle: specification -- libarchive's RAR reader, which reads
/// none of the three: the reader names each.
#[test]
fn what_rar4_reads_nowhere_is_refused_as_unsupported_by_name() {
    let original = fixture_bytes("test_read_format_rar_compress_normal.rar");
    let headers = rar4_file_headers(&original);
    // A file header's flags at 3, its unpack version at 24, its method at
    // 25: 0x30 is stored, 0x35 RAR's best.
    let changes: [Change; 3] = [
        (2, 3, |flags| flags | 0x10, Unsupported::Rar4Solid),
        (0, 24, |_| 20, Unsupported::OldCompression(20)),
        (0, 25, |_| 0x36, Unsupported::Method(0x36)),
    ];
    for (entry, offset, change, unsupported) in changes {
        let mut bytes = original.clone();
        let at = headers[entry] + offset;
        bytes[at] = change(bytes[at]);
        rar4_sealed(&mut bytes, headers[entry]);
        let mut archive = rar::read(Cursor::new(bytes), &Limits::default())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let cause = decoding(extraction_refused(&mut archive, entry));
        assert!(
            matches!(&cause, Error::Unsupported(said_unsupported) if *said_unsupported == unsupported),
            "{}",
            said(&cause)
        );
        // The other entries read on.
        let other = if entry == 0 { 2 } else { 0 };
        assert_ne!(data(&mut archive, other), b"");
    }
}

/// A RAR 5 file header's change of its compression information, the method
/// it then lists, and what it makes unsupported.
type Rar5Change = (fn(u64) -> u64, Method, Unsupported);

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a RAR 5 entry
/// said to be compressed by method 6, which the format does not name, and
/// one said to be of compression version 1, RAR 7's; each made by changing
/// its compression information and sealing its header again. Oracle:
/// specification -- RAR 5's compression information, methods 0 to 5 in
/// version 0, the only ones libarchive reads: the reader names each.
#[test]
fn what_rar5_reads_nowhere_is_refused_as_unsupported_by_name() {
    let original = fixture_bytes("test_read_format_rar5_compressed.rar");
    let header = rar5_file_headers(&original)[0];
    // The method in bits 7 to 9, the version in bits 0 to 5.
    let changes: [Rar5Change; 2] = [
        (
            |compression| (compression & !(7 << 7)) | (6 << 7),
            Method::Other(6),
            Unsupported::Method(6),
        ),
        (
            |compression| compression | 1,
            Method::Best,
            Unsupported::Rar5Version(1),
        ),
    ];
    for (change, method, unsupported) in changes {
        let bytes = rar5_recompressed(&original, header, change);
        let mut archive = rar::read(Cursor::new(bytes), &Limits::default())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(archive.entries()[0].method, method);
        let cause = decoding(extraction_refused(&mut archive, 0));
        assert!(
            matches!(&cause, Error::Unsupported(said_unsupported) if *said_unsupported == unsupported),
            "{}",
            said(&cause)
        );
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- every feature
/// of the format the reader recognises and does not read. Oracle:
/// specification -- the module's words for each, said alone and inside
/// the refusal that carries it.
#[test]
fn every_unsupported_feature_is_said_by_its_name() {
    let cases = [
        (
            Unsupported::Rar4Solid,
            "a RAR 4 solid stream after its first entry",
        ),
        (Unsupported::OldCompression(20), "RAR 2.0's compression"),
        (Unsupported::Method(0x36), "the compression method 0x36"),
        (Unsupported::Rar5Version(1), "RAR 5's compression version 1"),
        (
            Unsupported::VirtualMachine,
            "a RAR 4 filter program that is no standard filter",
        ),
        (Unsupported::PpmdFilter, "a filter in a PPMd block"),
        (Unsupported::Filter(4), "RAR 5's filter type 4"),
        (Unsupported::UnknownSize, "an entry of unstated size"),
        (Unsupported::Hash(1), "RAR 5's hash type 1"),
        (Unsupported::System(6), "RAR 4's host system 6"),
        (Unsupported::Rar5System(2), "RAR 5's host system 2"),
    ];
    for (unsupported, text) in cases {
        assert_eq!(unsupported.to_string(), text);
        assert_eq!(
            Error::Unsupported(unsupported).to_string(),
            format!("the RAR archive uses {text}, which is not read here")
        );
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: boundary -- a RAR 4 entry
/// whose header claims 4 GiB stored and 4 GiB unpacked, of which the
/// volume holds a few hundred bytes, the header sealed again. Oracle:
/// specification -- the ratio bound (`Limits::ratio`), held at `read` to
/// the bytes the volume holds, not to the size the header claims.
#[test]
fn a_rar4_entry_that_claims_more_stored_bytes_than_its_volume_holds_is_held_to_those_it_holds() {
    let mut bytes = fixture_bytes("test_read_format_rar_compress_normal.rar");
    let header = rar4_file_headers(&bytes)[0];
    bytes[header + 7..header + 11].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[header + 11..header + 15].copy_from_slice(&(u32::MAX - 15).to_le_bytes());
    rar4_sealed(&mut bytes, header);
    let refusal = rar::read(Cursor::new(bytes.clone()), &Limits::default())
        .expect_err("an entry of 4 GiB from a few hundred bytes");
    assert!(
        matches!(&refusal, Error::Ratio { limit: 1032, .. }),
        "{}",
        said(&refusal)
    );
    // Unbounded, it is listed with the bytes held, and its data refused.
    let mut archive = rar::read(Cursor::new(bytes), &unbounded_ratio())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let held = archive.entries()[0].compressed;
    assert!(held < 1 << 20, "{held}");
    assert_eq!(archive.entries().len(), 1);
    assert!(archive.extract(0, &mut Counted::new()).is_err());
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a header's CRC
/// changed, in RAR 4 and in RAR 5. Oracle: specification -- the formats'
/// header CRC (RAR 4's low half of a CRC-32, RAR 5's CRC-32), which
/// libarchive holds every header to.
#[test]
fn a_header_whose_crc_is_not_its_bytes_is_refused_as_such() {
    let mut rar4 = fixture_bytes("test_read_format_rar_compress_normal.rar");
    let at = rar4_file_headers(&rar4)[0];
    rar4[at] ^= 1;
    let mut rar5 = fixture_bytes("test_read_format_rar5_compressed.rar");
    let at = rar5_file_headers(&rar5)[0].start;
    rar5[at] ^= 1;
    for bytes in [rar4, rar5] {
        let refusal = rar::read(Cursor::new(bytes), &Limits::default()).expect_err("refused");
        assert!(
            matches!(refusal, Error::HeaderChecksum { stored, computed, .. } if stored != computed),
            "{}",
            said(&refusal)
        );
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a bit changed
/// in compressed data, and in stored data. Oracle: specification -- the
/// CRC-32 the header stores, which the data no longer has.
#[test]
fn data_changed_after_it_was_stored_is_refused_by_its_crc_or_its_decoder() {
    let mut compressed = fixture_bytes("test_read_format_rar_compress_normal.rar");
    let at = rar4_file_headers(&compressed)[0];
    let size = usize::from(u16::from_le_bytes([compressed[at + 5], compressed[at + 6]]));
    compressed[at + size + 3000] ^= 0x10;
    let mut archive = rar::read(Cursor::new(compressed), &Limits::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(archive.extract(0, &mut io::sink()).is_err());
    let mut stored = fixture_bytes("test_read_format_rar5_stored.rar");
    let length = stored.len();
    // Inside `helloworld.txt`, before the end of the archive.
    stored[length - 30] ^= 1;
    let mut archive = rar::read(Cursor::new(stored), &Limits::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let refusal = extraction_refused(&mut archive, 0);
    assert!(
        matches!(&refusal, Error::Checksum { name, stored: 0x95a0_43b4, computed } if name == "helloworld.txt" && *computed != 0x95a0_43b4),
        "{}",
        said(&refusal)
    );
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- RAR 5 stored,
/// compressed, of several files, solid, after its main header grew.
/// Oracle: specification -- libarchive's `test_read_format_rar5_stored`,
/// `_compressed`, `_multiple_files`, `_multiple_files_solid`,
/// `_stored_manyfiles`, `_main_block_extra_bytes` and
/// `_skip_block_extra_bytes`, and the data its `verify_data` makes.
#[test]
fn rar5_stored_and_compressed_entries_read_as_libarchive_makes_them_again() {
    let mut compressed = rar_archive("test_read_format_rar5_compressed.rar");
    assert_eq!(compressed.format(), Format::Rar5);
    assert_eq!(names(&compressed), ["test.bin"]);
    let entry = &compressed.entries()[0];
    assert_eq!((entry.method, entry.dictionary), (Method::Best, 128 << 10));
    assert!(entry.modified.is_some_and(|modified| modified.utc));
    assert_eq!(data(&mut compressed, 0), generated(0, 300));
    for name in [
        "test_read_format_rar5_multiple_files.rar",
        "test_read_format_rar5_multiple_files_solid.rar",
    ] {
        let mut archive = rar_archive(name);
        assert_eq!(
            names(&archive),
            ["test1.bin", "test2.bin", "test3.bin", "test4.bin"]
        );
        for (index, magic) in (0..4).zip(1..) {
            assert_eq!(
                data(&mut archive, index),
                generated(magic, 1024),
                "{name}: {index}"
            );
        }
    }
    for name in [
        "test_read_format_rar5_stored.rar",
        "test_read_format_rar5_main_block_extra_bytes.rar",
        "test_read_format_rar5_skip_block_extra_bytes.rar",
    ] {
        let mut archive = rar_archive(name);
        assert_eq!(names(&archive), ["helloworld.txt"], "{name}");
        assert_eq!(
            data(&mut archive, 0),
            b"hello libarchive test suite!\n",
            "{name}"
        );
    }
    let mut many = rar_archive("test_read_format_rar5_stored_manyfiles.rar");
    assert_eq!(names(&many), ["make_uue.tcl", "cebula.txt", "test.bin"]);
    assert_eq!(data(&mut many, 0).len(), 405);
    assert!(data(&mut many, 1).starts_with(b"Cebula"));
    assert_eq!(data(&mut many, 2), generated(0, 300));
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- an entry that
/// stores a `BLAKE2sp` digest in place of a CRC-32. Oracle: specification
/// -- libarchive's `test_read_format_rar5_blake2`, which holds the data to
/// the CRC-32 0x7E5EC49E; and relation -- the same file stored in
/// `test_read_format_rar5_stored_manyfiles.rar`.
#[test]
fn a_blake2sp_digest_is_handed_on_and_the_data_read_as_its_other_copy() {
    let mut archive = rar_archive("test_read_format_rar5_blake2.rar");
    assert_eq!(names(&archive), ["cebula.txt"]);
    let entry = &archive.entries()[0];
    assert_eq!((entry.size, entry.crc32), (814, None));
    assert!(entry.blake2sp.is_some_and(|digest| digest.0 != [0; 32]));
    let read = data(&mut archive, 0);
    assert_eq!(crc32(&read), 0x7e5e_c49e);
    assert_eq!(
        read,
        data(
            &mut rar_archive("test_read_format_rar5_stored_manyfiles.rar"),
            1
        )
    );
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- RAR 5's ARM
/// filter; a Windows archive with a directory and a read-only file.
/// Oracle: specification -- libarchive's `test_read_format_rar5_arm_filter`
/// (its size and CRC-32) and `_extract_win32` (names, kinds, data).
#[test]
fn rar5_s_arm_filter_and_a_windows_archive_decode_as_libarchive_reads_them() {
    let mut arm = rar_archive("test_read_format_rar5_arm.rar");
    assert_eq!(names(&arm), ["elf-Linux-ARMv7-ls"]);
    let program = data(&mut arm, 0);
    assert_eq!((program.len(), crc32(&program)), (90_808, 0x886f_91eb));
    assert!(program.starts_with(b"\x7fELF"));
    let mut windows = rar_archive("test_read_format_rar5_win32.rar");
    let mut expected = vec!["testdir"];
    expected.extend(SOLID.map(|(name, _)| name));
    assert_eq!(names(&windows), expected);
    assert_eq!(windows.entries()[0].kind, Kind::Directory);
    for (index, (_, magic)) in (1..).zip(SOLID) {
        let entry = &windows.entries()[index];
        assert_eq!(entry.system, System::Windows);
        assert!(entry.modified.is_some_and(|modified| modified.utc));
        // FILE_ATTRIBUTE_READONLY, which libarchive makes mode 0444.
        assert_eq!(entry.attributes & 1 != 0, entry.name == "test2.bin");
        let words = if magic == 0 { 300 } else { 1024 };
        assert_eq!(data(&mut windows, index), generated(magic, words));
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- symbolic links
/// to a file and to a directory, a hard link, a file's version, names
/// beyond the Basic Multilingual Plane, a link's target of 128 bytes.
/// Oracle: specification -- libarchive's `test_read_format_rar5_symlink`,
/// `_hardlink`, `_extra_field_version`, `_unicode` and
/// `_redir_varint_2byte`.
#[test]
fn rar5_links_versions_and_names_read_as_libarchive_lists_them() {
    let symlink = rar_archive("test_read_format_rar5_symlink.rar");
    assert_eq!(
        names(&symlink),
        ["file.txt", "symlink.txt", "dirlink", "dir"]
    );
    let kinds: Vec<&Kind> = symlink.entries().iter().map(|entry| &entry.kind).collect();
    let to_file = Kind::SymbolicLink {
        target: b"file.txt".to_vec(),
        directory: false,
    };
    let to_directory = Kind::SymbolicLink {
        target: b"dir".to_vec(),
        directory: true,
    };
    assert_eq!(
        kinds,
        [&Kind::File, &to_file, &to_directory, &Kind::Directory]
    );
    let mut hardlink = rar_archive("test_read_format_rar5_hardlink.rar");
    assert_eq!(names(&hardlink), ["file.txt", "hardlink.txt"]);
    let to_file = Kind::HardLink {
        target: b"file.txt".to_vec(),
    };
    assert_eq!(hardlink.entries()[1].kind, to_file);
    assert_eq!(data(&mut hardlink, 0).len(), 5);
    let refusal = extraction_refused(&mut hardlink, 1);
    assert!(
        matches!(refusal, Error::NotFile { .. }),
        "{}",
        said(&refusal)
    );
    let mut versions = rar_archive("test_read_format_rar5_extra_field_version.rar");
    assert_eq!(names(&versions), ["bin/2to3;1", "bin/2to3"]);
    let numbers: Vec<Option<u64>> = versions
        .entries()
        .iter()
        .map(|entry| entry.version)
        .collect();
    assert_eq!(numbers, [Some(1), None]);
    for index in 0..2 {
        assert_eq!(crc32(&data(&mut versions, index)), 0xf241_81b7);
    }
    let unicode = rar_archive("test_read_format_rar5_unicode.rar");
    let emoji = "\u{1f44b}\u{1f30e}.txt";
    assert_eq!(
        names(&unicode),
        [
            emoji,
            "\u{24bd}\u{24d0}\u{24e1}\u{24d3} \u{24c1}\u{24d8}\u{24dd}\u{24da}.txt",
            "\u{1d4ae}\u{1d4ce}\u{1d4c2}\u{1d4b7}\u{1d45c}\u{1d4c1}\u{1d4be}\u{1d4b8} \u{1d43f}\u{1d4be}\u{1d4c3}\u{1d4c0}.txt",
        ]
    );
    let to_emoji = emoji.as_bytes().to_vec();
    assert_eq!(
        unicode.entries()[1].kind,
        Kind::HardLink {
            target: to_emoji.clone()
        }
    );
    assert!(
        matches!(&unicode.entries()[2].kind, Kind::SymbolicLink { target, .. } if *target == to_emoji)
    );
    let long = rar_archive("test_read_format_rar5_redir_varint_2byte.rar");
    assert_eq!(names(&long), ["link.txt"]);
    assert!(
        matches!(&long.entries()[0].kind, Kind::SymbolicLink { target, .. } if *target == [b'a'; 128])
    );
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- owners by name
/// and by number, Windows's attributes, a stored ZIP archive inside, a
/// record of a kind the reader does not know. Oracle: specification --
/// libarchive's `test_read_format_rar5_owner`, `_fileattr`, `_zip_in_rar`
/// and `_only_unsupported_exfld`.
#[test]
fn rar5_owners_attributes_and_unknown_records_leave_the_entries_readable() {
    let mut owner = rar_archive("test_read_format_rar5_owner.rar");
    assert_eq!(names(&owner), ["root.txt", "nobody.txt", "numeric.txt"]);
    for index in 0..3 {
        assert_eq!(data(&mut owner, index).len(), 5);
    }
    let attributes = rar_archive("test_read_format_rar5_fileattr.rar");
    let shown: Vec<(&str, bool, u32)> = attributes
        .entries()
        .iter()
        .map(|entry| {
            (
                entry.name.as_str(),
                entry.kind == Kind::Directory,
                entry.attributes & 7,
            )
        })
        .collect();
    // Read-only 1, hidden 2, system 4: Windows's own bits, as libarchive
    // makes them its file flags.
    assert_eq!(
        shown,
        [
            ("readonly.txt", false, 1),
            ("hidden.txt", false, 2),
            ("system.txt", false, 4),
            ("ro_hidden.txt", false, 3),
            ("dir_readonly", true, 1),
            ("dir_hidden", true, 2),
            ("dir_system", true, 4),
            ("dir_rohidden", true, 3),
        ]
    );
    let mut zip = rar_archive("test_read_format_rar5_zip_in_rar.rar");
    assert_eq!(zip.format(), Format::Rar5);
    assert_eq!(
        names(&zip),
        ["payload/inner.zip", "payload/real_after.txt", "payload"]
    );
    assert!(data(&mut zip, 0).starts_with(b"PK\x03\x04"));
    let mut unknown = rar_archive("test_read_format_rar5_unsupported_exfld.rar");
    assert_eq!(data(&mut unknown, 0).len(), 48);
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: state-transition -- a solid
/// stream's entries in the archive's order, backwards, and in part from a
/// fresh archive. Oracle: specification -- the data libarchive's
/// `verify_data` makes for each (`test_read_format_rar5_solid_skip_all_but_*`).
#[test]
fn a_rar5_solid_stream_reads_in_any_order() {
    let mut archive = rar_archive("test_read_format_rar5_solid.rar");
    assert!(archive.is_solid());
    assert_eq!(names(&archive), SOLID.map(|(name, _)| name));
    let expected: Vec<Vec<u8>> = SOLID
        .iter()
        .map(|&(_, magic)| generated(magic, if magic == 0 { 300 } else { 1024 }))
        .collect();
    for index in (0..SOLID.len()).chain((0..SOLID.len()).rev()) {
        assert_eq!(data(&mut archive, index), expected[index], "{index}");
    }
    let mut fresh = rar_archive("test_read_format_rar5_solid.rar");
    for index in [3, 5, 6, 1] {
        assert_eq!(data(&mut fresh, index), expected[index], "{index}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: M12.27.
    ///
    /// M12.27, decision 0339. Technique: property, metamorphic --
    /// a solid stream's entries extracted in every order the generator
    /// draws. Oracle: relation -- each entry's data is the same whatever
    /// came before it, and the data libarchive's `verify_data` makes.
    #[test]
    fn a_solid_stream_s_entries_read_the_same_in_every_order(
        order in Just((0..SOLID.len()).collect::<Vec<usize>>()).prop_shuffle(),
    ) {
        let mut archive = rar_archive("test_read_format_rar5_solid.rar");
        for index in order {
            let (_, magic) = SOLID[index];
            let words = if magic == 0 { 300 } else { 1024 };
            prop_assert_eq!(data(&mut archive, index), generated(magic, words));
        }
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a solid stream
/// whose dictionary shrinks from its first entry to its second, as RAR
/// makes one appended to with a smaller dictionary. Oracle: specification
/// -- libarchive 3.8.12's `test_read_format_rar5_solid_window_shrink`:
/// `b.txt` is bytes 500 to 996 of `a.txt`, then its first 300.
#[test]
fn a_solid_stream_whose_dictionary_shrinks_keeps_its_history() {
    let mut archive = rar_archive("test_read_format_rar5_solid_window_shrink.rar");
    assert_eq!(names(&archive), ["a.txt", "b.txt"]);
    assert!(archive.entries()[1].dictionary < archive.entries()[0].dictionary);
    let first = data(&mut archive, 0);
    assert_eq!(first.len(), 200_000);
    let mut expected = first[500..997].to_vec();
    expected.extend_from_slice(&first[..300]);
    assert_eq!(data(&mut archive, 1), expected);
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: state-transition -- a solid
/// stream's dictionary grows, then is declared smaller again; and grows
/// under a match that reaches past the history it had. Oracle:
/// specification -- libarchive 3.8.12's
/// `test_read_format_rar5_solid_window_history` and `_grow`: the history
/// kept across the growth, and the new part of the window zero, never
/// another's bytes.
#[test]
fn a_solid_stream_whose_dictionary_grows_keeps_its_history_and_shows_nothing_else() {
    let mut history = rar_archive("test_read_format_rar5_solid_window_history.rar");
    assert_eq!(names(&history), ["first.bin", "grow.bin", "shrink.bin"]);
    let dictionaries: Vec<u64> = history
        .entries()
        .iter()
        .map(|entry| entry.dictionary)
        .collect();
    assert_eq!(dictionaries, [128 << 10, 256 << 10, 128 << 10]);
    let pattern = b"ABCDEFGHIJKLMNOPQ".repeat(200_000 / 17 + 1);
    assert_eq!(data(&mut history, 0), pattern[..200_000]);
    assert_eq!(data(&mut history, 1), b"CDEFGHIJKLCDEFGHI");
    assert_eq!(data(&mut history, 2), b"PQABCDEFGHIJKLCDE");
    // Again from a fresh archive, the stream decoded from its start.
    assert_eq!(
        data(
            &mut rar_archive("test_read_format_rar5_solid_window_history.rar"),
            2
        ),
        b"PQABCDEFGHIJKLCDE"
    );
    let mut grow = rar_archive("test_read_format_rar5_solid_window_grow.rar");
    assert_eq!(names(&grow), ["seed.bin", "leak.bin"]);
    assert_eq!(data(&mut grow, 0), b"A");
    assert_eq!(data(&mut grow, 1), [0; 4]);
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: boundary -- an entry of a
/// tebibyte from 423 bytes, at the default ratio and with it raised; a
/// literal table that cannot be made, in a solid archive and not. Oracle:
/// specification -- libarchive 3.8.12's
/// `test_read_format_rar5_failed_table_*`: the entry fails at its table
/// ("Failed to create literal table"), again where it is asked again,
/// without data.
#[test]
fn a_table_that_cannot_be_made_ends_its_entry_at_once_without_data() {
    for name in [
        "test_read_format_rar5_failed_table_nonsolid.rar",
        "test_read_format_rar5_failed_table_solid.rar",
    ] {
        let refusal = rar_refusal(name, &Limits::default());
        assert!(
            matches!(&refusal, Error::Ratio { name: entry, limit: 1032 } if entry == "test.bin"),
            "{name}: {}",
            said(&refusal)
        );
        let mut archive = rar_archive_under(name, &unbounded_ratio());
        let (size, window) = (archive.entries()[0].size, archive.entries()[0].dictionary);
        assert_eq!(size, 1 << 40, "{name}");
        for attempt in 0..2 {
            let mut sink = Counted::new();
            let refusal = archive.extract(0, &mut sink).expect_err(name);
            let cause = decoding(refusal);
            assert!(
                names_its_fault(&cause, "table"),
                "{name}, {attempt}: {}",
                said(&cause)
            );
            assert!(
                sink.length <= window,
                "{name}, {attempt}: {} bytes",
                sink.length
            );
        }
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- an extra
/// record that says it is shorter than its hash, and than its times.
/// Oracle: specification -- libarchive 3.8.12's
/// `test_read_format_rar5_extra_record_toosmall`, which refuses the damaged
/// entry and reads `good.txt` after it. This reader reads every header
/// before any entry, and refuses the archive where a header falls short of
/// what it says it holds: what it does is asserted.
#[test]
fn a_record_shorter_than_what_it_holds_refuses_the_archive() {
    for name in [
        "test_read_format_rar5_extra_record_toosmall.rar",
        "test_read_format_rar5_extra_record_toosmall_htime.rar",
    ] {
        let refusal = rar_refusal(name, &Limits::default());
        assert!(
            matches!(refusal, Error::Short(_)),
            "{name}: {}",
            said(&refusal)
        );
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- every damaged
/// archive libarchive keeps among its tests. Oracle: specification --
/// libarchive's tests: refused where they refuse, the data refused where
/// they read the headers and refuse the data; and invariant -- none
/// panics, each ends, and no data is handed on that is not its stated size
/// and its CRC-32.
#[test]
fn every_damaged_archive_is_refused_where_libarchive_refuses_it() {
    let limits = Limits {
        memory: 64 << 20,
        ..Limits::default()
    };
    for &(name, damage) in DAMAGED {
        let read = reading(name, &limits);
        match (damage, read) {
            (Damage::Refused, Ok(mut archive)) => {
                let files = archive
                    .entries()
                    .iter()
                    .filter(|entry| entry.is_file())
                    .count();
                let whole = handed_on_whole_or_refused(&mut archive, name);
                assert!(
                    whole < files,
                    "{name}: every entry read, where libarchive refuses one"
                );
            }
            (Damage::Data(indexes), Ok(mut archive)) => {
                for &index in indexes {
                    let extracted = archive.extract(index, &mut Counted::new());
                    assert!(extracted.is_err(), "{name}: entry {index} read");
                }
                handed_on_whole_or_refused(&mut archive, name);
            }
            (Damage::Data(_), Err(refusal)) => {
                panic!("{name}: libarchive reads its headers: {}", said(&refusal));
            }
            (Damage::Survived, Ok(mut archive)) => {
                handed_on_whole_or_refused(&mut archive, name);
            }
            (Damage::Refused | Damage::Survived, Err(_)) => {}
        }
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- every archive
/// libarchive keeps among its tests that is not damaged, its headers
/// unencrypted. Oracle: specification -- libarchive reads each whole; and
/// invariant -- each file's data handed on is its stated size and its
/// CRC-32, or refused only as encrypted.
#[test]
fn every_other_archive_libarchive_keeps_reads_and_each_file_extracts_or_is_encrypted() {
    let fixtures = fixture_names();
    for (name, _) in DAMAGED {
        assert!(fixtures.contains(*name), "{name} is no fixture");
    }
    for name in ENCRYPTED_HEADERS {
        assert!(fixtures.contains(name), "{name} is no fixture");
    }
    let readable = readable();
    assert!(readable.len() > 40, "{readable:?}");
    for name in &readable {
        let mut archive = rar_archive_under(name, &unbounded_ratio());
        for index in 0..archive.entries().len() {
            let entry = archive.entries()[index].clone();
            // The two of 241 MB and the one of 20 MB have tests of their own.
            if !entry.is_file() || entry.size > 1 << 20 {
                continue;
            }
            let mut sink = Counted::new();
            match archive.extract(index, &mut sink) {
                Ok(written) => {
                    assert_eq!(written, entry.size, "{name}: {}", entry.name);
                    if let Some(stored) = entry.crc32 {
                        assert_eq!(sink.crc(), stored, "{name}: {}", entry.name);
                    }
                }
                Err(Error::Encrypted { .. }) => assert!(entry.encrypted, "{name}: {}", entry.name),
                Err(refusal) => panic!("{name}: {}: {}", entry.name, said(&refusal)),
            }
        }
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- four sets of
/// RAR 4 volumes: a `PPMd` file split over three, a stored file over three,
/// two over six, sixteen entries over ten. Oracle: specification --
/// libarchive's `test_read_format_rar_multivolume*`: names, link targets,
/// sizes, where each entry lies, and the page's CRC-32.
#[test]
fn rar4_volume_sets_join_each_entry_s_parts_whatever_their_names() {
    let mut set = rar_archive_under(
        "test_read_format_rar_multivolume.part0001.rar",
        &unbounded_ratio(),
    );
    assert_eq!(set.volumes(), 4);
    assert_eq!(
        names(&set),
        [
            "ppmd_lzss_conversion_test.txt",
            "LibarchiveAddingTest.html",
            "testlink",
            "testdir/test.txt",
            "testdir/LibarchiveAddingTest.html",
            "testdir",
            "testemptydir",
        ]
    );
    let spans: Vec<(u32, u32)> = set
        .entries()
        .iter()
        .map(|entry| (entry.first_volume, entry.last_volume))
        .collect();
    assert_eq!(
        spans,
        [(0, 2), (2, 3), (3, 3), (3, 3), (3, 3), (3, 3), (3, 3)]
    );
    let mut sink = Counted::new();
    let written = set
        .extract(0, &mut sink)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(written, 241_647_978);
    assert!(
        sink.tail
            .ends_with(b"gin-bottom: 0in\"><BR>\n</P>\n</BODY>\n</HTML>")
    );
    let page = data(&mut set, 1);
    assert_eq!((page.len() as u64, crc32(&page)), (PAGE_SIZE, PAGE_CRC));
    assert_eq!(data(&mut set, 3), TEST_TEXT);
    for (first, volumes, expected) in [
        (
            "test_rar_multivolume_single_file.part1.rar",
            3,
            &["LibarchiveAddingTest.html"][..],
        ),
        (
            "test_rar_multivolume_multiple_files.part1.rar",
            6,
            &["LibarchiveAddingTest2.html", "LibarchiveAddingTest.html"][..],
        ),
    ] {
        let mut stored = rar_archive(first);
        assert_eq!(
            (stored.volumes(), names(&stored)),
            (volumes, expected.to_vec()),
            "{first}"
        );
        for index in 0..expected.len() {
            let page = data(&mut stored, index);
            assert_eq!(crc32(&page), PAGE_CRC, "{first}: {index}");
            assert!(page.ends_with(PAGE_END), "{first}: {index}");
        }
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- ten stored
/// volumes in RAR's two-digit names, with links and directories. Oracle:
/// specification -- libarchive's
/// `test_read_format_rar_multivolume_uncompressed_files`.
#[test]
fn ten_stored_volumes_read_as_libarchive_lists_them() {
    let mut set = rar_archive("test_rar_multivolume_uncompressed_files.part01.rar");
    assert_eq!(set.volumes(), 10);
    let pages = [
        "testdir/LibarchiveAddingTest2.html",
        "testdir/testsubdir/LibarchiveAddingTest2.html",
        "LibarchiveAddingTest2.html",
        "testdir/LibarchiveAddingTest.html",
        "testdir/testsubdir/LibarchiveAddingTest.html",
        "LibarchiveAddingTest.html",
    ];
    let links = [
        (
            "testdir/testsymlink5",
            "testsubdir/LibarchiveAddingTest.html",
        ),
        (
            "testdir/testsymlink6",
            "testsubdir/LibarchiveAddingTest2.html",
        ),
        ("testsymlink", "testdir/LibarchiveAddingTest.html"),
        ("testsymlink2", "testdir/LibarchiveAddingTest2.html"),
        (
            "testsymlink3",
            "testdir/testsubdir/LibarchiveAddingTest.html",
        ),
        (
            "testsymlink4",
            "testdir/testsubdir/LibarchiveAddingTest2.html",
        ),
    ];
    let directories = [
        "testdir/testemptysubdir",
        "testdir/testsubdir",
        "testdir",
        "testemptydir",
    ];
    let mut expected: Vec<(&str, Kind)> = pages.iter().map(|&page| (page, Kind::File)).collect();
    expected.extend(links.iter().map(|&(link, target)| {
        let kind = Kind::SymbolicLink {
            target: target.as_bytes().to_vec(),
            directory: false,
        };
        (link, kind)
    }));
    expected.extend(
        directories
            .iter()
            .map(|&directory| (directory, Kind::Directory)),
    );
    let shown: Vec<(&str, Kind)> = set
        .entries()
        .iter()
        .map(|entry| (entry.name.as_str(), entry.kind.clone()))
        .collect();
    assert_eq!(shown, expected);
    for index in 0..pages.len() {
        let page = data(&mut set, index);
        assert_eq!(
            (page.len() as u64, crc32(&page)),
            (PAGE_SIZE, PAGE_CRC),
            "{index}"
        );
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- RAR 5 sets of
/// eight volumes and of four, solid; each volume asked for once, in order.
/// Oracle: specification -- libarchive's
/// `test_read_format_rar5_multiarchive_*`: names and each entry's CRC-32.
#[test]
fn rar5_volume_sets_are_asked_for_in_order_and_read_whole() {
    let first = "test_read_format_rar5_multiarchive.part01.rar";
    let mut asked = Vec::new();
    let mut next = beside(first);
    let mut set = rar::read_volumes(
        Cursor::new(fixture_bytes(first)),
        |index| {
            asked.push(index);
            next(index)
        },
        &Limits::default(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(asked, (1..8).collect::<Vec<u32>>());
    assert_eq!(set.volumes(), 8);
    let bin = "home/antek/temp/build/unrar5/libarchive/bin";
    assert_eq!(
        names(&set),
        [format!("{bin}/bsdcat_test"), format!("{bin}/bsdtar_test")]
    );
    assert_eq!(crc32(&data(&mut set, 0)), 0x3527_7473);
    assert_eq!(crc32(&data(&mut set, 1)), 0xe596_65f8);
    let mut solid = rar_archive("test_read_format_rar5_multiarchive_solid.part01.rar");
    assert_eq!(solid.volumes(), 4);
    let expected = [
        ("cebula.txt", 0x7e5e_c49e),
        ("test.bin", 0x7cca_70cd),
        ("test1.bin", 0x7e13_b2c6),
        ("test2.bin", 0xf166_afcb),
        ("test3.bin", 0x9fb1_23d9),
        ("test4.bin", 0x10c4_3ed4),
        ("test5.bin", 0xb9d1_55f2),
        ("test6.bin", 0x36a4_48ff),
        ("elf-Linux-ARMv7-ls", 0x886f_91eb),
    ];
    assert_eq!(names(&solid), expected.map(|(name, _)| name));
    // The last first: the stream decoded from its start across the volumes.
    for (index, (name, crc)) in expected.iter().enumerate().rev() {
        assert_eq!(crc32(&data(&mut solid, index)), *crc, "{name}");
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: fault-injection -- a volume
/// missing, one out of order, a later volume handed in first, a volume
/// that cannot be opened, an archive handed in that is no volume. Oracle:
/// specification -- the volume numbers RAR 5's headers state and the parts
/// RAR 4's say continue, which libarchive follows; each refused by its
/// name.
#[test]
fn a_set_s_volumes_missing_out_of_order_or_failing_are_refused_by_name() {
    let single = "test_rar_multivolume_single_file.part1.rar";
    let missing =
        rar::read(Cursor::new(fixture_bytes(single)), &Limits::default()).expect_err("refused");
    assert!(
        matches!(missing, Error::MissingVolume { volume: 1 }),
        "{}",
        said(&missing)
    );
    let first = "test_read_format_rar5_multiarchive.part01.rar";
    let none = |_: u32| -> io::Result<Option<Source>> { Ok(None) };
    let missing = rar::read_volumes(Cursor::new(fixture_bytes(first)), none, &Limits::default())
        .expect_err("refused");
    assert!(
        matches!(missing, Error::MissingVolume { volume: 1 }),
        "{}",
        said(&missing)
    );
    let third = |_: u32| -> io::Result<Option<Source>> {
        Ok(Some(Cursor::new(fixture_bytes(
            "test_read_format_rar5_multiarchive.part03.rar",
        ))))
    };
    let wrong = rar::read_volumes(Cursor::new(fixture_bytes(first)), third, &Limits::default())
        .expect_err("refused");
    assert!(
        matches!(
            wrong,
            Error::WrongVolume {
                expected: 1,
                found: 2
            }
        ),
        "{}",
        said(&wrong)
    );
    for later in [
        "test_rar_multivolume_single_file.part2.rar",
        "test_read_format_rar5_multiarchive.part02.rar",
    ] {
        let refusal = rar_refusal(later, &Limits::default());
        assert!(
            matches!(refusal, Error::NotFirst { found: 1 }),
            "{later}: {}",
            said(&refusal)
        );
    }
    let failing = |_: u32| -> io::Result<Option<Source>> {
        Err(io::Error::other("the volume's disk failed"))
    };
    let refusal = rar::read_volumes(
        Cursor::new(fixture_bytes(first)),
        failing,
        &Limits::default(),
    )
    .expect_err("refused");
    assert!(
        matches!(&refusal, Error::Volume { volume: 1, source } if source.to_string() == "the volume's disk failed"),
        "{}",
        said(&refusal)
    );
    // An archive of no set, and one of the other format, handed in as the
    // second volume: the first says it is volume 0, the second no RAR 5.
    let stranger = |name: &'static str| {
        move |_: u32| -> io::Result<Option<Source>> { Ok(Some(Cursor::new(fixture_bytes(name)))) }
    };
    let alone = stranger("test_read_format_rar5_stored.rar");
    let refusal = rar::read_volumes(Cursor::new(fixture_bytes(first)), alone, &Limits::default())
        .expect_err("refused");
    assert!(
        matches!(
            refusal,
            Error::WrongVolume {
                expected: 1,
                found: 0
            }
        ),
        "{}",
        said(&refusal)
    );
    let other = stranger("test_read_format_rar.rar");
    let refusal = rar::read_volumes(Cursor::new(fixture_bytes(first)), other, &Limits::default())
        .expect_err("refused");
    assert!(
        matches!(refusal, Error::Malformed { .. }),
        "{}",
        said(&refusal)
    );
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a volume of a
/// set whose entry and end were cut out, alone and after the first volume
/// whose entry it was to continue; a last volume whose entry was cut out,
/// its end saying it is volume 2; an archive of no set handed in as a
/// set's second volume. Oracle: specification -- RAR 4's main header,
/// which marks a volume of a set, and its end block, which says whether
/// another follows and the volume's number: a set is read as far as its
/// volumes go, an entry they cut short listed and its data refused.
#[test]
fn a_volume_without_entries_ends_its_set_and_one_of_no_set_is_refused() {
    let [first, second, third] = single_file_volumes();
    // The second volume's signature and main header: no entry, no end.
    let bare = second[..rar4_first_entry(&second).0].to_vec();
    let alone = rar::read(Cursor::new(bare.clone()), &Limits::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!((alone.format(), alone.volumes()), (Format::Rar4, 1));
    assert_eq!(
        format!("{alone:?}"),
        "Archive { format: Rar4, entries: [], volumes: 1, solid: false, .. }"
    );
    // After the first volume: its entry is listed as far as it goes, its
    // first volume's 6,893 bytes, and its data refused.
    let mut cut = rar::read_volumes(
        Cursor::new(first.clone()),
        handed(vec![bare]),
        &Limits::default(),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        (cut.volumes(), names(&cut)),
        (2, vec!["LibarchiveAddingTest.html"])
    );
    let entry = &cut.entries()[0];
    assert_eq!(
        (entry.size, entry.compressed, entry.last_volume),
        (PAGE_SIZE, 6893, 0)
    );
    let cause = decoding(extraction_refused(&mut cut, 0));
    assert!(
        matches!(
            cause,
            Error::Malformed {
                structure: "stored entry",
                ..
            }
        ),
        "{}",
        said(&cause)
    );
    assert_eq!(
        cause.to_string(),
        "the RAR archive's stored entry stores another number of bytes than its size"
    );
    // The third volume's main header and its end, which says it is the
    // set's last and volume 2.
    let (header, data_end) = rar4_first_entry(&third);
    let mut ended = third[..header].to_vec();
    ended.extend_from_slice(&third[data_end..]);
    let refusal = rar::read(Cursor::new(ended), &Limits::default()).expect_err("refused");
    assert!(
        matches!(refusal, Error::NotFirst { found: 2 }),
        "{}",
        said(&refusal)
    );
    assert_eq!(
        refusal.to_string(),
        "the RAR archive is volume 2 of a set, not its first"
    );
    // An archive of no set after the first volume, whose entry goes on.
    let refusal = rar::read_volumes(
        Cursor::new(first),
        handed(vec![fixture_bytes("test_read_format_rar.rar")]),
        &Limits::default(),
    )
    .expect_err("refused");
    assert!(
        matches!(
            refusal,
            Error::Malformed {
                structure: "next volume",
                fault: "is not marked as a volume of a set"
            }
        ),
        "{}",
        said(&refusal)
    );
}

/// A file header's field, its change, and the fault the change makes.
type PartChange = (usize, fn(u8) -> u8, &'static str);

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: fault-injection -- the
/// second volume's part of a stored entry renamed, said to be stored by
/// another method, and said to begin an entry rather than continue one;
/// each header sealed again. Oracle: specification -- RAR 4's file header,
/// of which every part of an entry across volumes says the whole's name,
/// size and method, and whose flags say whether it continues a part
/// before: a part that says another name or method is refused, and one
/// that continues nothing begins an entry of its own, the one before it
/// listed as far as it goes and both refused as short.
#[test]
fn a_part_that_says_another_entry_than_the_one_it_continues_is_refused_or_listed_apart() {
    let [first, second, third] = single_file_volumes();
    let header = rar4_file_headers(&second)[0];
    let resealed = |offset: usize, change: fn(u8) -> u8| {
        let mut bytes = second.clone();
        bytes[header + offset] = change(bytes[header + offset]);
        rar4_sealed(&mut bytes, header);
        bytes
    };
    let set = |middle: Vec<u8>| {
        rar::read_volumes(
            Cursor::new(first.clone()),
            handed(vec![middle, third.clone()]),
            &Limits::default(),
        )
    };
    // A file header's flags at 3, its method at 25, its name from 32: 0x30
    // is stored, and the name's first byte `L`, made `l`.
    let changes: [PartChange; 2] = [
        (
            32,
            |byte| byte ^ 0x20,
            "continues an entry under another name",
        ),
        (
            25,
            |_| 0x31,
            "continues an entry with another size, method, dictionary or encryption than its beginning",
        ),
    ];
    for (offset, change, fault) in changes {
        let refusal = set(resealed(offset, change)).expect_err(fault);
        assert!(
            matches!(&refusal, Error::Malformed { structure: "volume", fault: said_fault } if *said_fault == fault),
            "{}",
            said(&refusal)
        );
    }
    let mut apart =
        set(resealed(3, |flags| flags & !0x01)).unwrap_or_else(|error| panic!("{}", said(&error)));
    let spans: Vec<(&str, u32, u32)> = apart
        .entries()
        .iter()
        .map(|entry| (entry.name.as_str(), entry.first_volume, entry.last_volume))
        .collect();
    assert_eq!(
        spans,
        [
            ("LibarchiveAddingTest.html", 0, 0),
            ("LibarchiveAddingTest.html", 1, 2)
        ]
    );
    for index in [0, 1] {
        let cause = decoding(extraction_refused(&mut apart, index));
        assert!(
            names_its_fault(&cause, "stores another number of bytes than its size"),
            "{index}: {}",
            said(&cause)
        );
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a stored entry,
/// and an encrypted compressed one, each put into a solid stream after its
/// first entry. Oracle: specification -- RAR 5's solid stream, which only
/// data compressed passes through: the stored entry reads as itself and is
/// passed over by the entries after it, which read as libarchive's
/// `verify_data` makes them; and a stream that passes an encrypted entry is
/// refused by that entry's name, as an encrypted entry is.
#[test]
fn a_solid_stream_passes_a_stored_entry_over_and_refuses_an_encrypted_one_by_name() {
    let solid = fixture_bytes("test_read_format_rar5_solid.rar");
    let second = rar5_file_headers(&solid)[1];
    let stored = fixture_bytes("test_read_format_rar5_stored.rar");
    let with_stored = rar5_inserted(&solid, second, &stored, rar5_file_headers(&stored)[0]);
    let mut archive = rar::read(Cursor::new(with_stored), &Limits::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut expected = SOLID.map(|(name, _)| name).to_vec();
    expected.insert(1, "helloworld.txt");
    assert_eq!(names(&archive), expected);
    // The stream decoded from its start, past the stored entry, then on.
    assert_eq!(data(&mut archive, 2), generated(1, 1024));
    assert_eq!(data(&mut archive, 1), b"hello libarchive test suite!\n");
    assert_eq!(data(&mut archive, 3), generated(2, 1024));
    let encrypted = fixture_bytes("test_read_format_rar5_encrypted.rar");
    let donor = rar5_file_headers(&encrypted)[1];
    let with_encrypted = rar5_inserted(&solid, second, &encrypted, donor);
    let mut archive = rar::read(Cursor::new(with_encrypted), &Limits::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(
        (
            archive.entries()[1].name.as_str(),
            archive.entries()[1].encrypted
        ),
        ("b.txt", true)
    );
    // The entries after it, refused by it each, at once.
    for index in [2, 3] {
        let refusal = extraction_refused(&mut archive, index);
        assert!(
            matches!(&refusal, Error::Encrypted { name } if name == "b.txt"),
            "{index}: {}",
            said(&refusal)
        );
    }
    assert_eq!(data(&mut archive, 0), generated(0, 300));
}

/// A source that counts what is read of it: the bytes, and the reads.
#[derive(Debug)]
struct CountingSource {
    /// The bytes read from.
    bytes: Cursor<Vec<u8>>,
    /// How many bytes were read, shared with the test.
    read: Rc<Cell<u64>>,
    /// How many reads handed bytes, shared with the test.
    reads: Rc<Cell<u64>>,
}

impl Read for CountingSource {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let read = self.bytes.read(into)?;
        self.read.set(self.read.get() + read as u64);
        self.reads.set(self.reads.get() + u64::from(read > 0));
        Ok(read)
    }
}

impl Seek for CountingSource {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.bytes.seek(to)
    }
}

/// The archive `bytes`, read from a source that counts its bytes and its
/// reads, and the two counts.
fn counted(bytes: Vec<u8>) -> (Archive<CountingSource>, Rc<Cell<u64>>, Rc<Cell<u64>>) {
    let (read, reads) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
    let source = CountingSource {
        bytes: Cursor::new(bytes),
        read: Rc::clone(&read),
        reads: Rc::clone(&reads),
    };
    let archive =
        rar::read(source, &Limits::default()).unwrap_or_else(|error| panic!("{}", said(&error)));
    read.set(0);
    reads.set(0);
    (archive, read, reads)
}

/// The archive `bytes` with every RAR 5 file header's CRC-32 of its data
/// inverted and the header sealed again: data that decodes, and is not
/// what its header says.
fn rar5_crcs_inverted(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for header in rar5_file_headers(bytes) {
        for byte in &mut out[header.compression - 4..header.compression] {
            *byte = !*byte;
        }
        let crc = crc32(&out[header.start + 4..header.end]).to_le_bytes();
        out[header.start..header.start + 4].copy_from_slice(&crc);
    }
    out
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339 (review of 2026-12-24, finding 1).
/// Technique: boundary -- a RAR 5 solid stream of seven entries, every
/// stored CRC-32 wrong, each extracted in the archive's order. Oracle:
/// specification -- a stream decoded to each entry's size leaves a sound
/// window, so each entry's data is read from the source once: what is read
/// in all is the stream's stored bytes, not the sum of its prefixes.
#[test]
fn a_solid_stream_whose_crcs_are_wrong_is_decoded_once_in_the_archive_s_order() {
    let original = fixture_bytes("test_read_format_rar5_solid.rar");
    let stored: u64 = rar5_file_headers(&original)
        .iter()
        .map(|header| header.data as u64)
        .sum();
    let (mut archive, read, _) = counted(rar5_crcs_inverted(&original));
    for (index, (name, _)) in SOLID.iter().enumerate() {
        let refusal = archive
            .extract(index, &mut io::sink())
            .expect_err("a CRC-32 that is not the data's");
        assert!(
            matches!(&refusal, Error::Checksum { name: said_name, .. } if said_name == name),
            "{}",
            said(&refusal)
        );
    }
    assert!(
        read.get() <= stored,
        "{} read of {stored} stored",
        read.get()
    );
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339 (review of 2026-12-24, finding 5).
/// Technique: partition -- the last entry of a RAR 5 solid stream of
/// seven, its six before it passed and written nowhere. Oracle:
/// specification -- the module's progress point, the reading of the
/// caller's source chunk by chunk: every passed entry's data is read, in a
/// read of its own at least, while nothing is written.
#[test]
fn passing_a_solid_stream_s_first_entries_reads_the_source_chunk_by_chunk() {
    let original = fixture_bytes("test_read_format_rar5_solid.rar");
    let data: Vec<u64> = rar5_file_headers(&original)
        .iter()
        .map(|header| header.data as u64)
        .collect();
    let (mut archive, read, reads) = counted(original);
    let last = SOLID.len() - 1;
    let mut out = Vec::new();
    archive
        .extract(last, &mut out)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(out, generated(SOLID[last].1, 1024));
    assert_eq!(read.get(), data.iter().sum::<u64>());
    assert!(reads.get() >= data.len() as u64, "{} reads", reads.get());
}

/// The limits at the edge, one past it, and the refusal past it.
type Case = (Limits, Limits, fn(&Error) -> bool);

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: boundary -- entries, a
/// name's bytes, an entry's size, the entries' sizes together and a set's
/// volumes, each at its bound and one past it. Oracle: specification --
/// the bounds' own definition (`Limits`), against what the headers state:
/// `test_read_format_rar.rar` holds five entries, its longest name 16
/// bytes, its two files 20 bytes each.
#[test]
fn every_count_bound_is_held_at_its_edge_and_refused_one_past_it() {
    let name = "test_read_format_rar.rar";
    let cases: [Case; 4] = [
        (
            Limits {
                entries: 5,
                ..Limits::default()
            },
            Limits {
                entries: 4,
                ..Limits::default()
            },
            |refusal| matches!(refusal, Error::Entries { limit: 4 }),
        ),
        (
            Limits {
                name_bytes: 16,
                ..Limits::default()
            },
            Limits {
                name_bytes: 15,
                ..Limits::default()
            },
            |refusal| {
                matches!(
                    refusal,
                    Error::Name {
                        found: 16,
                        limit: 15
                    }
                )
            },
        ),
        (
            Limits {
                entry_bytes: 20,
                ..Limits::default()
            },
            Limits {
                entry_bytes: 19,
                ..Limits::default()
            },
            |refusal| matches!(refusal, Error::Large { name, limit: 19 } if name == "test.txt"),
        ),
        (
            Limits {
                expanded_bytes: 40,
                ..Limits::default()
            },
            Limits {
                expanded_bytes: 39,
                ..Limits::default()
            },
            |refusal| matches!(refusal, Error::Expanded { limit: 39 }),
        ),
    ];
    for (at, past, refused_as) in cases {
        let mut archive = rar_archive_under(name, &at);
        assert_eq!(data(&mut archive, 2), TEST_TEXT, "{at:?}");
        let refusal = rar_refusal(name, &past);
        assert!(refused_as(&refusal), "{past:?}: {}", said(&refusal));
    }
    let set = "test_read_format_rar5_multiarchive.part01.rar";
    assert_eq!(
        rar_archive_under(
            set,
            &Limits {
                volumes: 8,
                ..Limits::default()
            }
        )
        .volumes(),
        8
    );
    let refusal = rar_refusal(
        set,
        &Limits {
            volumes: 7,
            ..Limits::default()
        },
    );
    assert!(
        matches!(refusal, Error::Volumes { limit: 7 }),
        "{}",
        said(&refusal)
    );
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: boundary -- an entry that
/// expands 1368.3 times what it stores, at the default ratio, at 1368 and
/// at 1369. Oracle: specification -- the ratio's definition
/// (`Limits::ratio`): 241,647,978 bytes from 176,602.
#[test]
fn an_entry_that_expands_past_the_ratio_is_refused_until_the_bound_is_raised() {
    let name = "test_read_format_rar_ppmd_lzss_conversion.rar";
    for ratio in [Limits::default().ratio, 1368] {
        let refusal = rar_refusal(
            name,
            &Limits {
                ratio,
                ..Limits::default()
            },
        );
        assert!(
            matches!(&refusal, Error::Ratio { name: entry, limit } if entry == "ppmd_lzss_conversion_test.txt" && *limit == ratio),
            "{ratio}: {}",
            said(&refusal)
        );
    }
    let archive = rar_archive_under(
        name,
        &Limits {
            ratio: 1369,
            ..Limits::default()
        },
    );
    assert_eq!(
        (archive.entries()[0].size, archive.entries()[0].compressed),
        (241_647_978, 176_602)
    );
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: boundary -- a decoder's
/// memory at what a RAR 5 dictionary of 128 kibibytes needs and a byte
/// under it; RAR 4's `PPMd` model under a mebibyte; an entry of no bytes.
/// Oracle: specification -- the dictionary the header states, which the
/// decoder holds with RAR 5's largest filter block (4 mebibytes), its
/// largest compressed block (16 mebibytes less a byte) and 8 bytes past
/// that block, and libarchive's `test_read_format_rar_unicode_UTF8`, whose
/// first entry has no bytes.
#[test]
fn a_decoder_s_memory_is_held_at_its_edge_and_an_empty_entry_reads_as_nothing() {
    let name = "test_read_format_rar5_compressed.rar";
    let within = |memory| Limits {
        memory,
        ..Limits::default()
    };
    let mut archive = rar_archive_under(name, &within(1));
    let dictionary = archive.entries()[0].dictionary;
    assert_eq!(dictionary, 128 << 10);
    let cause = decoding(extraction_refused(&mut archive, 0));
    let Error::Memory {
        found, limit: 1, ..
    } = cause
    else {
        panic!("{}", said(&cause));
    };
    assert_eq!(found, dictionary + (4 << 20) + 0xff_ffff + 8);
    let mut archive = rar_archive_under(name, &within(found));
    assert_eq!(data(&mut archive, 0), generated(0, 300));
    let mut archive = rar_archive_under(name, &within(found - 1));
    let cause = decoding(extraction_refused(&mut archive, 0));
    assert!(
        matches!(cause, Error::Memory { found: again, limit, .. } if again == found && limit == found - 1),
        "{}",
        said(&cause)
    );
    let mut ppmd = rar_archive_under("test_read_format_rar_compress_best.rar", &within(1 << 20));
    let cause = decoding(extraction_refused(&mut ppmd, 0));
    assert!(matches!(cause, Error::Memory { .. }), "{}", said(&cause));
    let mut empty = rar_archive("test_read_format_rar_unicode.rar");
    assert_eq!(
        (empty.entries()[0].kind.clone(), empty.entries()[0].size),
        (Kind::File, 0)
    );
    let mut out = Vec::new();
    let written = empty
        .extract(0, &mut out)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!((written, out.len()), (0, 0));
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a solid
/// stream's first entry that says its dictionary is four gibibytes, a
/// later one that says it grows to a gibibyte, and an exponent RAR 5's
/// version 0 does not have; each header sealed again. Oracle:
/// specification -- RAR 5's dictionary, 128 kibibytes times two to an
/// exponent of at most 15 in version 0, held to the decoder's memory.
#[test]
fn a_solid_stream_whose_dictionary_lies_is_refused_as_the_memory_it_asks() {
    let original = fixture_bytes("test_read_format_rar5_solid.rar");
    let headers = rar5_file_headers(&original);
    assert_eq!(headers.len(), SOLID.len());
    let huge = rar5_recompressed(&original, headers[0], |compression| {
        with_dictionary(compression, 15)
    });
    let mut archive = rar::read(Cursor::new(huge), &Limits::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(archive.entries()[0].dictionary, 4 << 30);
    for index in [0, 3] {
        let cause = decoding(extraction_refused(&mut archive, index));
        assert!(
            matches!(cause, Error::Memory { found, limit, .. } if found >= 4 << 30 && limit == Limits::default().memory),
            "{index}: {}",
            said(&cause)
        );
    }
    let grown = rar5_recompressed(&original, headers[3], |compression| {
        with_dictionary(compression, 13)
    });
    let mut archive = rar::read(Cursor::new(grown.clone()), &Limits::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    for (index, (name, magic)) in SOLID.iter().enumerate().take(3) {
        let words = if *magic == 0 { 300 } else { 1024 };
        assert_eq!(
            data(&mut archive, index),
            generated(*magic, words),
            "{name}"
        );
    }
    let cause = decoding(extraction_refused(&mut archive, 3));
    assert!(
        matches!(cause, Error::Memory { found, .. } if found >= 1 << 30),
        "{}",
        said(&cause)
    );
    // The entries after it lie past it: refused at once, by its name.
    for index in 4..SOLID.len() {
        let cause = decoding(extraction_refused(&mut archive, index));
        assert!(
            matches!(&cause, Error::Broken { failed } if failed == "test3.bin"),
            "{index}: {}",
            said(&cause)
        );
    }
    // Met while it is passed on the way to a later entry, alike.
    let mut archive = rar::read(Cursor::new(grown), &Limits::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let cause = decoding(extraction_refused(&mut archive, 5));
    assert!(
        matches!(cause, Error::Memory { found, .. } if found >= 1 << 30),
        "{}",
        said(&cause)
    );
    let cause = decoding(extraction_refused(&mut archive, 6));
    assert!(
        matches!(&cause, Error::Broken { failed } if failed == "test3.bin"),
        "{}",
        said(&cause)
    );
    let invalid = rar5_recompressed(&original, headers[0], |compression| {
        with_dictionary(compression, 16)
    });
    let refusal = rar::read(Cursor::new(invalid), &Limits::default()).expect_err("refused");
    assert!(matches!(refusal, Error::Field { .. }), "{}", said(&refusal));
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: partition -- a filter's
/// block past the window, in RAR 4 (libarchive's issue #2565) and in RAR 5
/// (CVE-2026-4111, a loop without progress); a Huffman table whose lengths
/// are no prefix code. Oracle: specification -- libarchive's
/// `test_read_format_rar_overflow`, `_rar5_loop_bug` and `_rar5_bad_tables`:
/// the headers read, the data refused, each as its own fault. The RAR 4
/// archive says its entry needs unpack version 0, which this reader
/// refuses before it decodes and libarchive does not look at: its header
/// says 29 here, sealed again, so that the decoder meets the filter.
#[test]
fn a_filter_past_its_window_and_a_table_that_is_no_prefix_code_are_refused_as_such() {
    for (name, what) in [
        ("test_read_format_rar_overflow.rar", "filter"),
        ("test_read_format_rar5_loop_bug.rar", "filter"),
        ("test_read_format_rar5_bad_tables.rar", "table"),
    ] {
        let mut bytes = fixture_bytes(name);
        if name == "test_read_format_rar_overflow.rar" {
            let header = rar4_file_headers(&bytes)[0];
            assert_eq!(bytes[header + 24], 0, "{name}: its unpack version");
            bytes[header + 24] = 29;
            rar4_sealed(&mut bytes, header);
        }
        let mut archive = rar::read(Cursor::new(bytes), &Limits::default())
            .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
        let mut sink = Counted::new();
        let refusal = archive.extract(0, &mut sink).expect_err(name);
        let cause = decoding(refusal);
        assert!(names_its_fault(&cause, what), "{name}: {}", said(&cause));
        assert!(sink.length <= archive.entries()[0].size, "{name}");
    }
}

/// Verifies: M12.27.
///
/// M12.27, decision 0339. Technique: fault-injection -- a writer
/// that fails at once and one with no room, for a stored entry and for a
/// decoded one in a solid stream; a source that fails before and inside
/// the headers. Oracle: specification -- the module's errors, the
/// writer's own error carried as the cause; the stream reads on after a
/// write that failed, to the entries after it.
#[test]
fn a_writer_or_a_source_that_fails_is_said_as_itself() {
    let mut stored = rar_archive("test_read_format_rar.rar");
    let refusal = stored
        .extract(0, &mut common::Failing)
        .expect_err("refused");
    assert!(
        matches!(&refusal, Error::Write { name, .. } if name == "test.txt"),
        "{}",
        said(&refusal)
    );
    let refusal = stored.extract(0, &mut common::Full).expect_err("refused");
    assert!(
        matches!(&refusal, Error::Write { source, .. } if source.raw_os_error() == Some(28)),
        "{}",
        said(&refusal)
    );
    let mut solid = rar_archive("test_read_format_rar5_solid.rar");
    let refusal = solid.extract(2, &mut common::Failing).expect_err("refused");
    assert!(
        matches!(&refusal, Error::Write { name, .. } if name == "test2.bin"),
        "{}",
        said(&refusal)
    );
    // The writer failed, not the stream: the entries after it decode.
    assert_eq!(data(&mut solid, 3), generated(3, 1024));
    assert_eq!(data(&mut solid, 2), generated(2, 1024));
    let bytes = fixture_bytes("test_read_format_rar.rar");
    for after in [0, 40] {
        let refusal = rar::read(common::FailingAfter::new(&bytes, after), &Limits::default())
            .expect_err("refused");
        assert!(
            matches!(refusal, Error::Read(_)),
            "{after}: {}",
            said(&refusal)
        );
    }
}

/// Small bounds for bytes from anywhere: a mebibyte for a decoder and for
/// an entry's data.
fn small_limits() -> Limits {
    Limits {
        entries: 64,
        name_bytes: 1024,
        metadata_bytes: 1 << 16,
        entry_bytes: 1 << 20,
        expanded_bytes: 1 << 22,
        ratio: Limits::default().ratio,
        memory: 1 << 20,
        volumes: 4,
    }
}

/// What the bytes a property test draws begin with: nothing, either
/// signature, an executable's.
const LEADS: &[&[u8]] = &[b"", b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00", b"MZ"];

/// The archives a property test cuts and changes: each kind of entry and
/// each decoder, small enough to read whole in every case.
const CHANGED: &[&str] = &[
    "test_read_format_rar.rar",
    "test_read_format_rar_compress_normal.rar",
    "test_read_format_rar_compress_best.rar",
    "test_read_format_rar3_lowdist_reset.rar",
    "test_read_format_rar_unicode.rar",
    "test_read_format_rar5_compressed.rar",
    "test_read_format_rar5_solid.rar",
    "test_read_format_rar5_blake2.rar",
    "test_read_format_rar5_symlink.rar",
    "test_read_format_rar5_stored_manyfiles.rar",
];

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: M12.27.
    ///
    /// M12.27, decision 0339. Technique: property -- bytes of any
    /// value and length up to 4 kB, after nothing, either signature or an
    /// executable's header. Oracle: invariant -- each is read within the
    /// bounds or refused, never a panic; each case ends; no data is handed
    /// on that is not its stated size and its CRC-32.
    #[test]
    fn any_bytes_are_read_within_the_bounds_or_refused(
        lead in prop::sample::select(LEADS),
        rest in prop::collection::vec(any::<u8>(), 0..4096),
    ) {
        let mut bytes = lead.to_vec();
        bytes.extend(rest);
        let limits = small_limits();
        if let Ok(mut archive) = rar::read(Cursor::new(bytes), &limits) {
            prop_assert!(archive.entries().len() <= limits.entries);
            prop_assert!(archive.entries().iter().all(|entry: &Entry| entry.size <= limits.entry_bytes || !entry.is_file()));
            handed_on_whole_or_refused(&mut archive, "drawn");
        }
    }

    /// Verifies: M12.27.
    ///
    /// M12.27, decision 0339. Technique: property, metamorphic --
    /// an archive cut anywhere, or one to three of its bytes changed.
    /// Oracle: invariant -- read or refused, never a panic; data handed on
    /// whole is its stated size and holds to its stored CRC-32: corruption
    /// is refused or never seen, never handed on unchecked.
    #[test]
    fn an_archive_cut_or_changed_anywhere_is_refused_or_its_data_still_checks(
        name in prop::sample::select(CHANGED),
        changes in prop::collection::vec((any::<prop::sample::Index>(), 1..=255u8), 1..4),
        cut in any::<prop::sample::Index>(),
        cutting in any::<bool>(),
    ) {
        let mut bytes = fixture_bytes(name);
        if cutting {
            bytes.truncate(cut.index(bytes.len()));
        } else {
            for (at, flip) in changes {
                let at = at.index(bytes.len());
                bytes[at] ^= flip;
            }
        }
        let limits = Limits {
            memory: 32 << 20,
            entry_bytes: 1 << 20,
            ..Limits::default()
        };
        if let Ok(mut archive) = rar::read(Cursor::new(bytes), &limits) {
            handed_on_whole_or_refused(&mut archive, name);
        }
    }
}
