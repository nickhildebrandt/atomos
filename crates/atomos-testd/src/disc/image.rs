// SPDX-License-Identifier: Apache-2.0

//! A disc image laid out as Windows' installation media are: a UDF 1.02
//! filesystem that holds every file, bridged by an ISO 9660 volume that
//! holds only a note saying so (Microsoft's `oscdimg -u2`), so that a
//! reader of ISO 9660 alone finds the note and nothing else.
//!
//! What the kernel's UDF driver reads, as ECMA-167 (3rd edition) and
//! OSTA's UDF 1.02 lay it out, in sectors of 2048 bytes:
//!
//! | Sector | What |
//! | --- | --- |
//! | 16, 17 | ISO 9660's primary volume descriptor and its set terminator (ECMA-119) |
//! | 18 to 20 | the volume recognition sequence: `BEA01`, `NSR02`, `TEA01` |
//! | 21 to 24 | ISO 9660's path tables, its root directory and the note |
//! | 32 to 37 | the main volume descriptor sequence: primary, implementation use, partition, logical volume, unallocated space, terminating |
//! | 48 to 53 | the reserve sequence, a copy |
//! | 64, 65 | the logical volume integrity descriptor, closed, and a terminating one |
//! | 256 | the anchor volume descriptor pointer |
//! | 257 to 264 | the partition's first blocks: the file set descriptor, the directories and the file entries, and `autorun.inf` |
//! | 265 on | `sources/install.wim`, to the partition's end |
//! | the last | the second anchor |
//!
//! The partition is **read-only** by its access type, as a pressed disc's
//! and an ISO file's are: the kernel mounts it read-only and refuses it
//! read and written (`udf_check_partition_desc`, `-EACCES`).
//!
//! The files are what a person opening Windows' installation media looks
//! for: `autorun.inf` at the root, and `sources/install.wim`, larger than
//! 4 GiB -- the reason those media are UDF, since an ISO 9660 extent ends
//! at 4 GiB -- recorded in six extents, as a short allocation descriptor
//! holds less than 1 GiB. Its last block is written, the rest left nought:
//! [`Image`] is the sectors written, and the file it is written to holds
//! the others as a hole, so that it takes a few dozen sectors of 5 GiB.

use std::collections::BTreeMap;
use std::os::unix::fs::FileExt as _;

/// Bytes in a sector, and in a logical block: an optical disc's.
pub(crate) const SECTOR: usize = 2048;

/// What the root's `autorun.inf` holds.
pub(crate) const AUTORUN: &[u8] = b"[AutoRun]\r\nlabel=atomos UDF disc\r\n";

/// The size of `sources/install.wim`: five extents of the largest length a
/// short allocation descriptor holds that is a whole number of blocks,
/// then one block.
pub(crate) const LARGE: u64 = 5 * EXTENT + BLOCK;

/// What the last block of `sources/install.wim` holds.
#[must_use]
pub(crate) fn tail() -> Vec<u8> {
    let line = b"the end of install.wim, past 4 GiB\n";
    line.iter().copied().cycle().take(SECTOR).collect()
}

/// What the ISO 9660 volume's one file, `README.TXT`, holds.
pub(crate) const NOTE: &[u8] =
    b"This disc holds a UDF filesystem. Its files are read through UDF.\r\n";

/// A block's bytes, as a file's length counts them, and as a descriptor's
/// fields of 32 bits do.
const BLOCK: u64 = 2048;
const BLOCK_LENGTH: u32 = 2048;

/// The length of each of `sources/install.wim`'s first extents: the
/// largest a short allocation descriptor's 30 bits hold that is a whole
/// number of blocks (ECMA-167 4/14.14.1.1). In blocks, in bytes, and in
/// bytes as a descriptor's field holds it.
const EXTENT_BLOCKS: u32 = (1 << 19) - 1;
const EXTENT: u64 = (1 << 30) - BLOCK;
const EXTENT_LENGTH: u32 = EXTENT_BLOCKS * BLOCK_LENGTH;

/// Where the volume descriptor sequences begin, and how many sectors each
/// extent holds.
const MAIN: u32 = 32;
const RESERVE: u32 = 48;
const SEQUENCE: u32 = 16;

/// Where the integrity sequence is: the descriptor, and a terminating one.
const INTEGRITY: u32 = 64;

/// Where the first anchor is, by the standard, and the partition after it.
const ANCHOR: u32 = 256;
const PARTITION: u32 = 257;

/// The blocks of the partition, relative to its start: what each holds.
const FILE_SET: u32 = 0;
const ROOT: u32 = 1;
const ROOT_ENTRIES: u32 = 2;
const SOURCES: u32 = 3;
const SOURCES_ENTRIES: u32 = 4;
const AUTORUN_ENTRY: u32 = 5;
const AUTORUN_DATA: u32 = 6;
const LARGE_ENTRY: u32 = 7;
const LARGE_DATA: u32 = 8;

/// The blocks `sources/install.wim` takes, and the partition's.
const LARGE_BLOCKS: u32 = 5 * EXTENT_BLOCKS + 1;
const PARTITION_LENGTH: u32 = LARGE_DATA + LARGE_BLOCKS;

/// The sectors of the whole image: the partition, then the second anchor.
const SECTORS: u32 = PARTITION + PARTITION_LENGTH + 1;

/// ISO 9660's places.
const PATH_TABLE_L: u32 = 21;
const PATH_TABLE_M: u32 = 22;
const ISO_ROOT: u32 = 23;
const ISO_NOTE: u32 = 24;

/// The descriptor tags' identifiers (ECMA-167 3/7.2.1 and 4/7.2.1).
mod tag {
    /// A primary volume descriptor.
    pub(super) const PRIMARY: u16 = 1;
    /// An anchor volume descriptor pointer.
    pub(super) const ANCHOR: u16 = 2;
    /// An implementation use volume descriptor.
    pub(super) const IMPLEMENTATION_USE: u16 = 4;
    /// A partition descriptor.
    pub(super) const PARTITION: u16 = 5;
    /// A logical volume descriptor.
    pub(super) const LOGICAL_VOLUME: u16 = 6;
    /// An unallocated space descriptor.
    pub(super) const UNALLOCATED: u16 = 7;
    /// A terminating descriptor.
    pub(super) const TERMINATING: u16 = 8;
    /// A logical volume integrity descriptor.
    pub(super) const INTEGRITY: u16 = 9;
    /// A file set descriptor.
    pub(super) const FILE_SET: u16 = 256;
    /// A file identifier descriptor.
    pub(super) const IDENTIFIER: u16 = 257;
    /// A file entry.
    pub(super) const FILE_ENTRY: u16 = 261;
}

/// The UDF revision every descriptor names, 1.02, as BCD.
const REVISION: u16 = 0x0102;

/// The volume's name, in both filesystems.
const LABEL: &str = "ATOMOS_UDF_DISC";

/// When everything on it was recorded: 2026-12-20, 00:00 UTC. Fixed, so
/// that the image is the same bytes every time.
const RECORDED: (u16, u8, u8) = (2026, 12, 20);

/// A disc image: the sectors written, every other nought.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Image {
    written: BTreeMap<u32, Vec<u8>>,
}

impl Image {
    /// Sector `at`, to be written.
    fn sector(&mut self, at: u32) -> &mut [u8] {
        self.written.entry(at).or_insert_with(|| vec![0; SECTOR])
    }

    /// Block `at` of the partition, to be written.
    fn block(&mut self, at: u32) -> &mut [u8] {
        self.sector(PARTITION + at)
    }

    /// The image written to `file`: its length, then each sector written,
    /// in its place; what was not written is a hole, read as nought.
    pub(crate) fn write_to(&self, file: &std::fs::File) -> Result<(), std::io::Error> {
        file.set_len(u64::from(SECTORS) * BLOCK)?;
        for (at, bytes) in &self.written {
            file.write_all_at(bytes, u64::from(*at) * BLOCK)?;
        }
        Ok(())
    }

    /// Sector `at` as a reader finds it.
    #[cfg(test)]
    fn read(&self, at: u32) -> Vec<u8> {
        self.written
            .get(&at)
            .cloned()
            .unwrap_or_else(|| vec![0; SECTOR])
    }
}

/// The image.
#[must_use]
pub(crate) fn windows_style() -> Image {
    let mut image = Image {
        written: BTreeMap::new(),
    };
    iso9660(&mut image);
    recognition(&mut image);
    for start in [MAIN, RESERVE] {
        volume_descriptors(&mut image, start);
    }
    integrity(&mut image);
    for at in [ANCHOR, SECTORS - 1] {
        anchor(&mut image, at);
    }
    files(&mut image);
    image
}

// --- ISO 9660, the bridge ---------------------------------------------------

/// The ISO 9660 volume (ECMA-119): its descriptor, its terminator, its path
/// tables, its root directory and the note.
fn iso9660(image: &mut Image) {
    let pvd = image.sector(16);
    pvd[0] = 1;
    pvd[1..6].copy_from_slice(b"CD001");
    pvd[6] = 1;
    padded(&mut pvd[8..40], b"");
    padded(&mut pvd[40..72], LABEL.as_bytes());
    both32(&mut pvd[80..88], SECTORS);
    both16(&mut pvd[120..124], 1);
    both16(&mut pvd[124..128], 1);
    both16(&mut pvd[128..132], 2048);
    both32(&mut pvd[132..140], 10);
    pvd[140..144].copy_from_slice(&PATH_TABLE_L.to_le_bytes());
    pvd[148..152].copy_from_slice(&PATH_TABLE_M.to_be_bytes());
    directory_record(&mut pvd[156..190], ISO_ROOT, BLOCK_LENGTH, true, &[0]);
    for field in [
        190..318,
        318..446,
        446..574,
        574..702,
        702..739,
        739..776,
        776..813,
    ] {
        padded(&mut pvd[field], b"");
    }
    for (field, when) in [
        (813..830, b"2026122000000000"),
        (830..847, b"2026122000000000"),
        (847..864, b"0000000000000000"),
        (864..881, b"0000000000000000"),
    ] {
        pvd[field.start..field.start + 16].copy_from_slice(when);
    }
    pvd[881] = 1;

    let terminator = image.sector(17);
    terminator[0] = 255;
    terminator[1..6].copy_from_slice(b"CD001");
    terminator[6] = 1;

    // The root alone, in both byte orders: its identifier's length, its
    // place, its parent -- itself -- and its name, a nought.
    for (at, place) in [
        (PATH_TABLE_L, ISO_ROOT.to_le_bytes()),
        (PATH_TABLE_M, ISO_ROOT.to_be_bytes()),
    ] {
        let table = image.sector(at);
        table[0] = 1;
        table[2..6].copy_from_slice(&place);
        table[6..8].copy_from_slice(&if at == PATH_TABLE_L {
            1u16.to_le_bytes()
        } else {
            1u16.to_be_bytes()
        });
    }

    let root = image.sector(ISO_ROOT);
    let mut at = 0;
    for (name, place, length, directory) in [
        (&[0][..], ISO_ROOT, BLOCK_LENGTH, true),
        (&[1][..], ISO_ROOT, BLOCK_LENGTH, true),
        (
            &b"README.TXT;1"[..],
            ISO_NOTE,
            thirty_two(NOTE.len()),
            false,
        ),
    ] {
        let size = 33 + name.len() + (name.len() + 1) % 2;
        directory_record(&mut root[at..at + size], place, length, directory, name);
        at += size;
    }
    image.sector(ISO_NOTE)[..NOTE.len()].copy_from_slice(NOTE);
}

/// An ISO 9660 directory record (ECMA-119 9.1) into `record`, whose length
/// is the record's.
fn directory_record(record: &mut [u8], place: u32, length: u32, directory: bool, name: &[u8]) {
    record[0] = eight(record.len());
    both32(&mut record[2..10], place);
    both32(&mut record[10..18], length);
    // 2026-12-20 00:00, years since 1900, at UTC.
    record[18..25].copy_from_slice(&[126, 12, 20, 0, 0, 0, 0]);
    record[25] = if directory { 2 } else { 0 };
    both16(&mut record[28..32], 1);
    record[32] = eight(name.len());
    record[33..33 + name.len()].copy_from_slice(name);
}

// --- UDF's volume structure ---------------------------------------------------

/// The volume recognition sequence (ECMA-167 2/9.1): its beginning, the
/// descriptor that says UDF 1.02's structure follows, and its end.
fn recognition(image: &mut Image) {
    for (at, identifier) in [(18, b"BEA01"), (19, b"NSR02"), (20, b"TEA01")] {
        let descriptor = image.sector(at);
        descriptor[1..6].copy_from_slice(identifier);
        descriptor[6] = 1;
    }
}

/// A volume descriptor sequence from `start`: the primary, implementation
/// use, partition, logical volume, unallocated space and terminating
/// descriptors (ECMA-167 3/8.4).
fn volume_descriptors(image: &mut Image, start: u32) {
    // The reserve sequence is a copy: the same numbers, in another place.
    let number = 1u32;
    let primary = image.sector(start);
    primary[16..20].copy_from_slice(&number.to_le_bytes());
    dstring(&mut primary[24..56], LABEL);
    primary[56..58].copy_from_slice(&1u16.to_le_bytes());
    primary[58..60].copy_from_slice(&1u16.to_le_bytes());
    primary[60..62].copy_from_slice(&2u16.to_le_bytes());
    primary[62..64].copy_from_slice(&2u16.to_le_bytes());
    primary[64..68].copy_from_slice(&1u32.to_le_bytes());
    primary[68..72].copy_from_slice(&1u32.to_le_bytes());
    // Its first sixteen characters unique, as UDF 2.2.2.5 asks.
    dstring(&mut primary[72..200], "20261220000000A0 ATOMOS_UDF_DISC");
    charspec(&mut primary[200..264]);
    charspec(&mut primary[264..328]);
    regid(&mut primary[388..420], b"*atomos testd", &[]);
    timestamp(&mut primary[376..388]);
    seal(primary, tag::PRIMARY, start, 512);

    let implementation = image.sector(start + 1);
    implementation[16..20].copy_from_slice(&(number + 1).to_le_bytes());
    regid(
        &mut implementation[20..52],
        b"*UDF LV Info",
        &REVISION.to_le_bytes(),
    );
    charspec(&mut implementation[52..116]);
    dstring(&mut implementation[116..244], LABEL);
    regid(&mut implementation[352..384], b"*atomos testd", &[]);
    seal(implementation, tag::IMPLEMENTATION_USE, start + 1, 512);

    let partition = image.sector(start + 2);
    partition[16..20].copy_from_slice(&(number + 2).to_le_bytes());
    // Allocated; partition number 0.
    partition[20..22].copy_from_slice(&1u16.to_le_bytes());
    regid(&mut partition[24..56], b"+NSR02", &[]);
    // Read-only, as a pressed disc's partition is.
    partition[184..188].copy_from_slice(&1u32.to_le_bytes());
    partition[188..192].copy_from_slice(&PARTITION.to_le_bytes());
    partition[192..196].copy_from_slice(&PARTITION_LENGTH.to_le_bytes());
    regid(&mut partition[196..228], b"*atomos testd", &[]);
    seal(partition, tag::PARTITION, start + 2, 512);

    let logical = image.sector(start + 3);
    logical[16..20].copy_from_slice(&(number + 3).to_le_bytes());
    charspec(&mut logical[20..84]);
    dstring(&mut logical[84..212], LABEL);
    logical[212..216].copy_from_slice(&(BLOCK_LENGTH).to_le_bytes());
    domain(&mut logical[216..248]);
    long_ad(&mut logical[248..264], BLOCK_LENGTH, FILE_SET);
    logical[264..268].copy_from_slice(&6u32.to_le_bytes());
    logical[268..272].copy_from_slice(&1u32.to_le_bytes());
    regid(&mut logical[272..304], b"*atomos testd", &[]);
    extent_ad(&mut logical[432..440], 2 * BLOCK_LENGTH, INTEGRITY);
    // A type 1 partition map: volume 1, partition 0.
    logical[440] = 1;
    logical[441] = 6;
    logical[442..444].copy_from_slice(&1u16.to_le_bytes());
    seal(logical, tag::LOGICAL_VOLUME, start + 3, 446);

    let unallocated = image.sector(start + 4);
    unallocated[16..20].copy_from_slice(&(number + 4).to_le_bytes());
    seal(unallocated, tag::UNALLOCATED, start + 4, 24);

    seal(image.sector(start + 5), tag::TERMINATING, start + 5, 512);
}

/// The logical volume integrity descriptor, closed, and a terminating
/// descriptor after it (ECMA-167 3/10.10).
fn integrity(image: &mut Image) {
    let descriptor = image.sector(INTEGRITY);
    timestamp(&mut descriptor[16..28]);
    // Closed: nothing was left half-written.
    descriptor[28..32].copy_from_slice(&1u32.to_le_bytes());
    // The next unique id a writer would give.
    descriptor[40..48].copy_from_slice(&32u64.to_le_bytes());
    descriptor[72..76].copy_from_slice(&1u32.to_le_bytes());
    descriptor[76..80].copy_from_slice(&46u32.to_le_bytes());
    // No block free, and the partition's size.
    descriptor[84..88].copy_from_slice(&PARTITION_LENGTH.to_le_bytes());
    // UDF 2.2.6.4: who wrote it, the files and directories, and the
    // revisions a reader and a writer need.
    regid(&mut descriptor[88..120], b"*atomos testd", &[]);
    descriptor[120..124].copy_from_slice(&2u32.to_le_bytes());
    descriptor[124..128].copy_from_slice(&2u32.to_le_bytes());
    for at in [128, 130, 132] {
        descriptor[at..at + 2].copy_from_slice(&REVISION.to_le_bytes());
    }
    seal(descriptor, tag::INTEGRITY, INTEGRITY, 134);
    seal(
        image.sector(INTEGRITY + 1),
        tag::TERMINATING,
        INTEGRITY + 1,
        512,
    );
}

/// An anchor volume descriptor pointer at `at`: where both sequences are
/// (ECMA-167 3/10.2).
fn anchor(image: &mut Image, at: u32) {
    let pointer = image.sector(at);
    extent_ad(&mut pointer[16..24], SEQUENCE * BLOCK_LENGTH, MAIN);
    extent_ad(&mut pointer[24..32], SEQUENCE * BLOCK_LENGTH, RESERVE);
    seal(pointer, tag::ANCHOR, at, 512);
}

// --- the files ----------------------------------------------------------------

/// What a directory holds, by name: the block of its file entry, and
/// whether it is a directory.
type Entries<'a> = &'a [(&'a str, u32, bool)];

/// The file set descriptor, the two directories and the two files.
fn files(image: &mut Image) {
    let set = image.block(FILE_SET);
    timestamp(&mut set[16..28]);
    set[28..30].copy_from_slice(&3u16.to_le_bytes());
    set[30..32].copy_from_slice(&3u16.to_le_bytes());
    set[32..36].copy_from_slice(&1u32.to_le_bytes());
    set[36..40].copy_from_slice(&1u32.to_le_bytes());
    charspec(&mut set[48..112]);
    dstring(&mut set[112..240], LABEL);
    charspec(&mut set[240..304]);
    dstring(&mut set[304..336], LABEL);
    long_ad(&mut set[400..416], BLOCK_LENGTH, ROOT);
    domain(&mut set[416..448]);
    seal(set, tag::FILE_SET, FILE_SET, 512);

    let root = directory(
        image,
        ROOT_ENTRIES,
        ROOT,
        &[
            ("sources", SOURCES, true),
            ("autorun.inf", AUTORUN_ENTRY, false),
        ],
    );
    // Identified twice: by its own parent's identifier, as a root is its
    // own parent, and by the one in `sources` naming its parent.
    entry(
        image,
        ROOT,
        (4, 2),
        16,
        u64::from(root),
        &[(root, ROOT_ENTRIES)],
    );
    let sources = directory(
        image,
        SOURCES_ENTRIES,
        ROOT,
        &[("install.wim", LARGE_ENTRY, false)],
    );
    entry(
        image,
        SOURCES,
        (4, 1),
        17,
        u64::from(sources),
        &[(sources, SOURCES_ENTRIES)],
    );

    image.block(AUTORUN_DATA)[..AUTORUN.len()].copy_from_slice(AUTORUN);
    entry(
        image,
        AUTORUN_ENTRY,
        (5, 1),
        18,
        u64::from(thirty_two(AUTORUN.len())),
        &[(thirty_two(AUTORUN.len()), AUTORUN_DATA)],
    );

    image
        .block(LARGE_DATA + LARGE_BLOCKS - 1)
        .copy_from_slice(&tail());
    let mut extents: Vec<(u32, u32)> = (0..5)
        .map(|index| (EXTENT_LENGTH, LARGE_DATA + index * EXTENT_BLOCKS))
        .collect();
    extents.push((BLOCK_LENGTH, LARGE_DATA + 5 * EXTENT_BLOCKS));
    entry(image, LARGE_ENTRY, (5, 1), 19, LARGE, &extents);
}

/// A directory's file identifier descriptors (ECMA-167 4/14.4) into the
/// block `at`: the one naming its `parent`, then each of `entries`. Its
/// length, which its file entry says.
fn directory(image: &mut Image, at: u32, parent: u32, entries: Entries<'_>) -> u32 {
    let block = image.block(at);
    let mut written = 0;
    for (name, place, is_directory) in
        std::iter::once(("", parent, true)).chain(entries.iter().copied())
    {
        let named = if name.is_empty() { 0 } else { 1 + name.len() };
        let length = (38 + named).div_ceil(4) * 4;
        let identifier = &mut block[written..written + length];
        identifier[16..18].copy_from_slice(&1u16.to_le_bytes());
        identifier[18] = match (name.is_empty(), is_directory) {
            // The parent: a directory, and the parent.
            (true, _) => 0x0a,
            (false, true) => 0x02,
            (false, false) => 0,
        };
        identifier[19] = eight(named);
        long_ad(&mut identifier[20..36], BLOCK_LENGTH, place);
        if named > 0 {
            identifier[38] = 8;
            identifier[39..38 + named].copy_from_slice(name.as_bytes());
        }
        seal(identifier, tag::IDENTIFIER, at, length);
        written += length;
    }
    thirty_two(written)
}

/// A file entry (ECMA-167 4/14.9) into the block `at`: a directory
/// (`kind` 4) or a file (5) and how many file identifiers identify it, its
/// unique id, its length, and its extents by short allocation
/// descriptors, each recorded and allocated: its length and its block.
fn entry(
    image: &mut Image,
    at: u32,
    (kind, links): (u8, u16),
    unique: u64,
    length: u64,
    extents: &[(u32, u32)],
) {
    let entry = image.block(at);
    // Strategy 4, one entry, short allocation descriptors.
    entry[20..22].copy_from_slice(&4u16.to_le_bytes());
    entry[24..26].copy_from_slice(&1u16.to_le_bytes());
    entry[27] = kind;
    // No owner and no group a POSIX system knows, as Windows writes them.
    entry[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
    entry[40..44].copy_from_slice(&u32::MAX.to_le_bytes());
    // Read by everybody, and a directory searched by everybody.
    let permissions: u32 = if kind == 4 { 0x14a5 } else { 0x1084 };
    entry[44..48].copy_from_slice(&permissions.to_le_bytes());
    entry[48..50].copy_from_slice(&links.to_le_bytes());
    entry[56..64].copy_from_slice(&length.to_le_bytes());
    let recorded = extents
        .iter()
        .map(|(length, _)| u64::from(*length).div_ceil(BLOCK))
        .sum::<u64>();
    entry[64..72].copy_from_slice(&recorded.to_le_bytes());
    for field in [72..84, 84..96, 96..108] {
        timestamp(&mut entry[field]);
    }
    entry[108..112].copy_from_slice(&1u32.to_le_bytes());
    regid(&mut entry[128..160], b"*atomos testd", &[]);
    entry[160..168].copy_from_slice(&unique.to_le_bytes());
    let descriptors = extents.len() * 8;
    entry[172..176].copy_from_slice(&thirty_two(descriptors).to_le_bytes());
    for (index, (extent, place)) in extents.iter().enumerate() {
        let at = 176 + index * 8;
        entry[at..at + 4].copy_from_slice(&extent.to_le_bytes());
        entry[at + 4..at + 8].copy_from_slice(&place.to_le_bytes());
    }
    seal(entry, tag::FILE_ENTRY, at, 176 + descriptors);
}

// --- the structures every descriptor is made of ---------------------------------

/// A descriptor's tag (ECMA-167 3/7.2), written over its first sixteen of
/// `length` bytes: what it is, where it is -- the sector, or the block of
/// the partition -- the CRC of the rest, and the checksum of the tag.
fn seal(descriptor: &mut [u8], identifier: u16, location: u32, length: usize) {
    descriptor[0..2].copy_from_slice(&identifier.to_le_bytes());
    // Version 2: ECMA-167's second edition, which NSR02 names.
    descriptor[2..4].copy_from_slice(&2u16.to_le_bytes());
    let body = sixteen(length - 16);
    let sum = atomos_checksum::ITU_T.checksum(&descriptor[16..length]);
    descriptor[8..10].copy_from_slice(&sum.to_le_bytes());
    descriptor[10..12].copy_from_slice(&body.to_le_bytes());
    descriptor[12..16].copy_from_slice(&location.to_le_bytes());
    descriptor[4] = checksum(&descriptor[..16]);
}

/// The tag's checksum: the sum of its bytes but the fifth, the checksum's
/// own, modulo 256.
pub(crate) fn checksum(tag: &[u8]) -> u8 {
    tag.iter()
        .enumerate()
        .filter(|(index, _)| *index != 4)
        .fold(0u8, |sum, (_, byte)| sum.wrapping_add(*byte))
}

/// A character set specification of OSTA's compressed Unicode (UDF
/// 2.1.2).
fn charspec(field: &mut [u8]) {
    field[0] = 0;
    field[1..24].copy_from_slice(b"OSTA Compressed Unicode");
}

/// A d-string of OSTA's compressed Unicode in eight bits (UDF 2.1.3): the
/// compression id, the characters, and their length with the id's in the
/// last byte.
fn dstring(field: &mut [u8], text: &str) {
    field[0] = 8;
    field[1..=text.len()].copy_from_slice(text.as_bytes());
    let last = field.len() - 1;
    field[last] = eight(text.len() + 1);
}

/// An entity identifier (ECMA-167 1/7.4): its name and its suffix.
fn regid(field: &mut [u8], name: &[u8], suffix: &[u8]) {
    field[1..=name.len()].copy_from_slice(name);
    field[24..24 + suffix.len()].copy_from_slice(suffix);
}

/// The domain a UDF volume says it complies with (UDF 2.1.5.2), of
/// revision 1.02, neither hard nor soft write-protected: the partition's
/// access type alone says read-only.
fn domain(field: &mut [u8]) {
    regid(field, b"*OSTA UDF Compliant", &REVISION.to_le_bytes());
}

/// A timestamp (ECMA-167 1/7.3): [`RECORDED`], local time at offset nought.
fn timestamp(field: &mut [u8]) {
    let (year, month, day) = RECORDED;
    field[0..2].copy_from_slice(&0x1000u16.to_le_bytes());
    field[2..4].copy_from_slice(&year.to_le_bytes());
    field[4] = month;
    field[5] = day;
}

/// An extent descriptor (ECMA-167 3/7.1): its length and its sector.
fn extent_ad(field: &mut [u8], length: u32, at: u32) {
    field[0..4].copy_from_slice(&length.to_le_bytes());
    field[4..8].copy_from_slice(&at.to_le_bytes());
}

/// A long allocation descriptor (ECMA-167 4/14.14.2): its length, its
/// block, and partition reference 0.
fn long_ad(field: &mut [u8], length: u32, at: u32) {
    field[0..4].copy_from_slice(&length.to_le_bytes());
    field[4..8].copy_from_slice(&at.to_le_bytes());
}

/// ISO 9660's both-byte-order 32-bit number (ECMA-119 7.3.3).
fn both32(field: &mut [u8], value: u32) {
    field[0..4].copy_from_slice(&value.to_le_bytes());
    field[4..8].copy_from_slice(&value.to_be_bytes());
}

/// ISO 9660's both-byte-order 16-bit number (ECMA-119 7.2.3).
fn both16(field: &mut [u8], value: u16) {
    field[0..2].copy_from_slice(&value.to_le_bytes());
    field[2..4].copy_from_slice(&value.to_be_bytes());
}

/// An ISO 9660 field of characters, padded with spaces (ECMA-119 7.4).
fn padded(field: &mut [u8], text: &[u8]) {
    field.fill(b' ');
    field[..text.len()].copy_from_slice(text);
}

/// A length in a field of eight bits. Every length here is a constant's,
/// far below the field's bound; one that was not would say the bound, and
/// the tests that read the image back would find it.
fn eight(length: usize) -> u8 {
    u8::try_from(length).unwrap_or(u8::MAX)
}

/// A length in a field of sixteen bits, as [`eight`].
fn sixteen(length: usize) -> u16 {
    u16::try_from(length).unwrap_or(u16::MAX)
}

/// A length in a field of thirty-two bits, as [`eight`].
fn thirty_two(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;

    use super::{
        AUTORUN, BLOCK, EXTENT, EXTENT_LENGTH, Image, LARGE, LARGE_BLOCKS, NOTE, SECTOR, SECTORS,
        checksum, eight, sixteen, tail, thirty_two, windows_style,
    };

    /// A little-endian number of `width` bytes at `at` of `bytes`.
    fn number(bytes: &[u8], at: usize, width: usize) -> u64 {
        bytes[at..at + width]
            .iter()
            .rev()
            .fold(0, |value, byte| value << 8 | u64::from(*byte))
    }

    /// A number read as an index.
    fn index(value: impl TryInto<usize>) -> usize {
        value.try_into().ok().expect("an index")
    }

    /// A number read as a sector's or a block's.
    fn place(value: u64) -> u32 {
        u32::try_from(value).expect("a sector")
    }

    /// The descriptor at byte `at` of `bytes`, held to its tag: its
    /// checksum, its version, its CRC over the length it declares, and the
    /// place it says it is at. Its identifier.
    fn tagged(bytes: &[u8], at: usize, location: u32) -> u64 {
        let tag = &bytes[at..at + 16];
        assert_eq!(checksum(tag), tag[4], "the checksum at byte {at}");
        let length = index(number(tag, 10, 2));
        assert_eq!(
            u64::from(atomos_checksum::ITU_T.checksum(&bytes[at + 16..at + 16 + length])),
            number(tag, 8, 2),
            "the CRC at byte {at}"
        );
        assert_eq!(number(tag, 2, 2), 2, "the version at byte {at}");
        assert_eq!(number(tag, 12, 4), u64::from(location), "the location");
        number(tag, 0, 2)
    }

    /// The image read as a reader of UDF reads it, from the anchor to a
    /// file: where the partition begins, and each file's entry.
    struct Read<'a> {
        image: &'a Image,
        partition: u32,
    }

    impl Read<'_> {
        /// Block `at` of the partition.
        fn block(&self, at: u64) -> Vec<u8> {
            self.image.read(self.partition + place(at))
        }

        /// The entry at block `at` of the partition: its length, the
        /// blocks it says are recorded, and its extents as their lengths,
        /// types and blocks.
        fn entry(&self, at: u64) -> (u64, u64, Vec<(u64, u64, u64)>) {
            let entry = self.block(at);
            assert_eq!(tagged(&entry, 0, place(at)), 261);
            let descriptors = index(number(&entry, 172, 4));
            let extents = (0..descriptors / 8)
                .map(|index| {
                    let place = 176 + index * 8;
                    let length = number(&entry, place, 4);
                    (
                        length & 0x3fff_ffff,
                        length >> 30,
                        number(&entry, place + 4, 4),
                    )
                })
                .collect();
            (number(&entry, 56, 8), number(&entry, 64, 8), extents)
        }

        /// The names in the directory whose entry is at block `at`, with
        /// the block each one's entry is at and its characteristics.
        fn directory(&self, at: u64) -> Vec<(String, u64, u8)> {
            let (length, _, extents) = self.entry(at);
            let (_, _, block) = extents[0];
            let entries = self.block(block);
            let mut names = Vec::new();
            let mut read = 0;
            while read < index(length) {
                assert_eq!(tagged(&entries, read, place(block)), 257);
                let identified = usize::from(entries[read + 19]);
                let name = if identified == 0 {
                    String::new()
                } else {
                    assert_eq!(entries[read + 38], 8, "compressed in eight bits");
                    String::from_utf8_lossy(&entries[read + 39..read + 38 + identified])
                        .into_owned()
                };
                names.push((name, number(&entries, read + 24, 4), entries[read + 18]));
                let whole = (38 + identified).div_ceil(4) * 4;
                assert_eq!(index(number(&entries, read + 10, 2)), whole - 16);
                read += whole;
            }
            assert_eq!(
                read,
                index(length),
                "the directory's length is its entries'"
            );
            names
        }
    }

    #[test]
    fn the_lengths_agree_however_they_are_counted() {
        assert_eq!(u64::from(EXTENT_LENGTH), EXTENT);
        assert_eq!(u64::from(LARGE_BLOCKS) * BLOCK, LARGE);
        assert_eq!(u64::try_from(SECTOR), Ok(BLOCK));
        // A length past a field's bound says the bound.
        assert_eq!((eight(255), eight(256)), (255, u8::MAX));
        assert_eq!((sixteen(496), sixteen(1 << 16)), (496, u16::MAX));
        assert_eq!((thirty_two(34), thirty_two(1 << 32)), (34, u32::MAX));
    }

    #[test]
    fn the_tag_s_checksum_leaves_out_its_own_byte() {
        // ECMA-167 3/7.2.3: the sum of bytes 0 to 3 and 5 to 15, modulo
        // 256. The tag's CRC is atomos-checksum's, held there to ECMA-167's
        // worked example.
        assert_eq!(checksum(&[1, 2, 3, 4, 200, 5]), 15);
    }

    #[test]
    fn a_reader_of_udf_finds_every_file_from_the_anchor() {
        let image = windows_style();
        assert_eq!(image, windows_style(), "the same bytes every time");

        // The recognition sequence after ISO 9660's descriptors.
        assert_eq!(&image.read(16)[1..6], b"CD001");
        assert_eq!(image.read(17)[0], 255);
        for (at, identifier) in [(18, b"BEA01"), (19, b"NSR02"), (20, b"TEA01")] {
            assert_eq!(&image.read(at)[1..6], identifier);
        }

        // Both anchors, each naming both sequences, which hold the same
        // descriptors -- each in its own place.
        for anchor in [256, SECTORS - 1] {
            assert_eq!(tagged(&image.read(anchor), 0, anchor), 2);
        }
        let first = image.read(256);
        let main = place(number(&first, 20, 4));
        let reserve = place(number(&first, 28, 4));
        for start in [main, reserve] {
            let kinds: Vec<u64> = (start..start + 6)
                .map(|at| tagged(&image.read(at), 0, at))
                .collect();
            assert_eq!(kinds, [1, 4, 5, 6, 7, 8]);
        }

        // The partition: read-only, where the logical volume's file set is,
        // and ending where the second anchor begins.
        let partition = image.read(main + 2);
        assert_eq!(&partition[25..31], b"+NSR02");
        assert_eq!(number(&partition, 184, 4), 1, "read-only");
        let read = Read {
            image: &image,
            partition: place(number(&partition, 188, 4)),
        };
        assert_eq!(
            u64::from(read.partition) + number(&partition, 192, 4),
            u64::from(SECTORS - 1)
        );
        let logical = image.read(main + 3);
        assert_eq!(number(&logical, 212, 4), BLOCK);
        assert_eq!(&logical[217..236], b"*OSTA UDF Compliant");
        let file_set = number(&logical, 252, 4);
        let set = read.block(file_set);
        assert_eq!(tagged(&set, 0, place(file_set)), 256);
        assert_eq!(&set[417..436], b"*OSTA UDF Compliant");

        // Closed, and asking UDF 1.02 of a reader.
        let at = place(number(&logical, 436, 4));
        let integrity = image.read(at);
        assert_eq!(tagged(&integrity, 0, at), 9);
        assert_eq!(number(&integrity, 28, 4), 1);
        assert_eq!(number(&integrity, 128, 2), 0x0102);

        // The root, then sources, then install.wim; autorun.inf beside it.
        let root = number(&set, 404, 4);
        let names = read.directory(root);
        assert_eq!(
            names
                .iter()
                .map(|(name, _, kind)| (name.as_str(), *kind))
                .collect::<Vec<_>>(),
            [("", 0x0a), ("sources", 2), ("autorun.inf", 0)]
        );
        assert_eq!(names[0].1, root, "the root is its own parent");
        let sources = read.directory(names[1].1);
        assert_eq!(sources[0].1, root);
        assert_eq!(sources[1].0, "install.wim");
        // Each entry's link count is the identifiers naming it (ECMA-167
        // 4/14.9.6): the root's two, everything else's one.
        let links = |at: u64| number(&read.block(at), 48, 2);
        assert_eq!(
            [root, names[1].1, names[2].1, sources[1].1].map(links),
            [2, 1, 1, 1]
        );

        let (length, recorded, extents) = read.entry(names[2].1);
        assert_eq!(
            (length, recorded),
            (u64::try_from(AUTORUN.len()).expect("short"), 1)
        );
        assert_eq!(&read.block(extents[0].2)[..AUTORUN.len()], AUTORUN);

        // Past 4 GiB, in six extents recorded one after the other, its
        // last block written and the rest a hole.
        let (length, recorded, extents) = read.entry(sources[1].1);
        assert_eq!(length, LARGE);
        const { assert!(LARGE > 1 << 32, "past what one ISO 9660 extent holds") };
        assert_eq!(extents.len(), 6);
        assert_eq!(
            extents.iter().map(|(length, _, _)| length).sum::<u64>(),
            LARGE
        );
        assert_eq!(recorded, LARGE / BLOCK);
        let mut next = extents[0].2;
        for (length, kind, at) in &extents {
            assert_eq!((*kind, *at), (0, next), "{extents:?}");
            next += length / BLOCK;
        }
        assert_eq!(read.block(next - 1), tail());
        assert_eq!(read.block(extents[0].2), vec![0; SECTOR]);
    }

    #[test]
    fn the_iso_9660_volume_holds_the_note_alone() {
        let image = windows_style();
        let pvd = image.read(16);
        assert_eq!(number(&pvd, 80, 4), u64::from(SECTORS));
        assert_eq!(&pvd[40..55], b"ATOMOS_UDF_DISC");
        let root = image.read(place(number(&pvd, 158, 4)));
        // ".", "..", and the note.
        let mut at = 0;
        let mut names = Vec::new();
        while root[at] != 0 {
            let identified = usize::from(root[at + 32]);
            names.push((
                root[at + 33..at + 33 + identified].to_vec(),
                number(&root, at + 2, 4),
                number(&root, at + 10, 4),
            ));
            at += usize::from(root[at]);
        }
        assert_eq!(names.len(), 3);
        let (name, at_sector, length) = &names[2];
        assert_eq!(name, b"README.TXT;1");
        assert_eq!(&image.read(place(*at_sector))[..index(*length)], NOTE);
    }

    #[test]
    fn the_image_is_written_as_a_file_with_holes() {
        let folder = tempfile::tempdir().expect("a temporary directory");
        let path = folder.path().join("disc.iso");
        let file = std::fs::File::create(&path).expect("made");
        windows_style().write_to(&file).expect("written");
        let length = file.metadata().expect("its length").len();
        assert_eq!(length, u64::from(SECTORS) * BLOCK);
        let mut last = vec![0; SECTOR];
        std::fs::File::open(&path)
            .and_then(|written| written.read_exact_at(&mut last, length - BLOCK))
            .expect("read");
        assert_eq!(last, windows_style().read(SECTORS - 1));
        // Written where it could not be: said, not panicked.
        let read_only = std::fs::File::open(&path).expect("opened");
        assert!(windows_style().write_to(&read_only).is_err());
    }

    /// What the pinned 7-Zip says on its standard output when run with
    /// `arguments` in `folder`, as the test kit starts a program of the
    /// oracles' environment (decision 0077); the test fails where it fails,
    /// with how it ended and what it said.
    fn seven_zip(arguments: &[&str], folder: &std::path::Path) -> Vec<u8> {
        let output = atomos_testkit_oracles::oracle::pinned("7z")
            .args(arguments)
            .current_dir(folder)
            .env("LC_ALL", "C.UTF-8")
            .output()
            .expect("7z runs: unshare, util-linux's, starts it");
        assert!(
            output.status.success(),
            "7z {arguments:?} ended with {}: {}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    }

    /// Verifies: M4.90, decision 0203 (the image the claim
    /// `hardening:filesystems/udf_read_only` mounts is what Windows'
    /// installation media are). Technique: differential -- the image read by
    /// a reader written apart from its writer, both its volumes. Oracle:
    /// reference -- 7-Zip 25.01 (Debian's 7zip 25.01+dfsg, pinned), whose UDF
    /// and ISO 9660 handlers follow ECMA-167, OSTA's UDF and ECMA-119: the
    /// UDF volume's version, its partition's access type, each file's size
    /// and `autorun.inf`'s bytes, read without an error or a warning; and
    /// the ISO 9660 volume's note, and no `install.wim` beside it.
    #[test]
    #[ignore = "an oracle: needs the pinned 7z and unshare, and the mechanism stage runs it"]
    fn seven_zip_reads_the_udf_volume_and_the_iso_9660_note_beside_it() {
        let folder = tempfile::tempdir().expect("a temporary directory");
        let file = std::fs::File::create(folder.path().join("disc.iso")).expect("made");
        windows_style().write_to(&file).expect("written");

        // UDF, read whole and without a complaint: both files, their
        // sizes, the partition read-only.
        let listed = String::from_utf8(seven_zip(
            &["l", "-slt", "-tudf", "disc.iso"],
            folder.path(),
        ))
        .expect("7-Zip's listing is text");
        for said in [
            "Type = Udf",
            "Version = 1.02",
            "AccessType: Read-Only",
            "Path = sources/install.wim\nFolder = -\nSize = 5368700928\n",
            "Path = autorun.inf\nFolder = -\nSize = 34\n",
        ] {
            assert!(listed.contains(said), "{said}:\n{listed}");
        }
        for complaint in [
            "ERRORS:",
            "WARNINGS:",
            "Headers Error",
            "data after the end",
        ] {
            assert!(!listed.contains(complaint), "{complaint}:\n{listed}");
        }
        assert_eq!(
            seven_zip(
                &["e", "-so", "-tudf", "disc.iso", "autorun.inf"],
                folder.path()
            ),
            AUTORUN
        );

        // ISO 9660, the bridge: the note, and nothing of UDF's.
        let listed = String::from_utf8(seven_zip(
            &["l", "-slt", "-tiso", "disc.iso"],
            folder.path(),
        ))
        .expect("7-Zip's listing is text");
        assert!(listed.contains("Path = README.TXT"), "{listed}");
        assert!(!listed.contains("install.wim"), "{listed}");
        assert_eq!(
            seven_zip(
                &["e", "-so", "-tiso", "disc.iso", "README.TXT"],
                folder.path()
            ),
            NOTE
        );
    }
}
