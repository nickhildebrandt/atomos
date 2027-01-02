// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BOOT-242. Technique: fuzz. Oracle: invariant.
//! A FAT12, FAT16 or FAT32 volume as `atomos_fat::read` reads it -- the ESP
//! `atomos test` reads a boot file from, a stick or a card anybody hands a
//! machine (§7: every parser boundary; D-20261223-0355): its boot sector,
//! its tables, every directory and long name, every file. Whatever a disk
//! holds, the reading ends in the files or an error -- never a panic, a
//! walk without end through a loop or a directory that holds its own
//! parent, a recursion as deep as the tree, nor an allocation the volume
//! asked for. Reading every file reads no more of the volume's clusters
//! than its bound, counted: each cluster once at most for its directories,
//! and at most the bytes its clusters hold for its files, however its
//! directories' chains run into one another; files whose paths together
//! outgrow those bytes are refused.
//!
//! The input is the front of a volume of [`VOLUME`] bytes, noughts past it.
//! One that begins with `D` is laid instead, past the `D`, over a volume
//! made once: FAT16, a directory 10,001 deep below its root -- deeper than
//! any input of AFL's mebibyte could make one, a cluster a directory -- so
//! that the walk's depth past what a recursion of this stack survives is
//! fuzzed.
//!
//! Its seeds are written volumes of each kind -- a FAT32 laid out in a
//! mebibyte, `repair_esp`'s -- and of FAT16 a loop, a cross-link, a
//! directory holding its own parent, two directories run into one tail and
//! sixty-four into one tail of 200 clusters (which a walk reading each
//! whole would read past the bound), a lost chain and boot sectors of
//! numbers no volume has, which `atomos-fat`'s check tests write
//! (`ATOMOS_BLESS=1`).
//!
//! Each run is made twice: on the bytes as they are, which fuzzes the check
//! of a long name's checksum itself, and on the bytes with every long name's
//! pieces carrying the checksum of the entry they come before (Microsoft's
//! FAT specification, `ChkSum`), which reaches the long names a mutated
//! alias would otherwise lose (archreview-r28 R28-8). The checksum is this
//! harness's own, never the product's.
//!
//! Checksums: the one-byte checksum of a FAT long name over its 8.3 alias in
//! every piece of the name, a mismatch dropping the long name, recomputed by
//! `named`.

use std::cell::Cell;

use atomos_fat::boot::{Directory, FIRST_CLUSTER, Geometry, Kind, Sector};
use atomos_fat::medium::Source;
use atomos_fat::read::Reader;
use atomos_fat::{entry, names, write};

/// How large a volume an input is the front of.
const VOLUME: u64 = 16 << 20;

/// The most read of one file: the volume's size.
const MOST: u32 = 16 << 20;

/// How deep the made volume's directory is.
const DEPTH: u32 = 10_001;

/// The made volume's sectors, of 512 bytes: a cluster each, and room for
/// every directory of [`DEPTH`] in a cluster of its own.
const DEEP_SECTORS: u32 = 24_000;

/// The made volume, deep below its root.
struct Deep(Vec<u8>);

/// The input's front laid over what lies below it, noughts past both.
struct Laid<'d> {
    below: &'d [u8],
    front: &'d [u8],
}

impl Source for Laid<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
        bytes.fill(0);
        copied(bytes, at, self.below);
        copied(bytes, at, self.front);
        Ok(())
    }
}

/// Of `from`, lying at the volume's start, what lies at `at`, copied into
/// `into`.
fn copied(into: &mut [u8], at: u64, from: &[u8]) {
    let Some(from) = usize::try_from(at).ok().and_then(|at| from.get(at..)) else {
        return;
    };
    let length = from.len().min(into.len());
    into[..length].copy_from_slice(&from[..length]);
}

/// The volume of `README.TXT` and `DEEP`, `DEEP/DEEP` and on to [`DEPTH`]
/// directories, each in a cluster of its own; nothing where the writer
/// writes none, which no input then reaches.
fn deep() -> Deep {
    let readme = [write::File {
        path: "README.TXT",
        contents: b"deep below",
    }];
    let layout = write::Layout {
        hidden: 0,
        sectors: DEEP_SECTORS,
        sector: Sector::Bytes512,
    };
    let format = write::Format {
        kind: Some(Kind::Fat16),
        cluster: Some(512),
        label: *b"DEEP       ",
        serial: 0x4445_4550,
        room: write::Room::Whole,
    };
    let made = write::write(&readme, layout, &format).ok();
    let Some(mut bytes) = made.and_then(|volume| volume.laid()) else {
        return Deep(Vec::new());
    };
    let geometry = match Reader::open(&bytes, 0, bytes.len() as u64) {
        Ok(reader) => *reader.geometry(),
        Err(_) => return Deep(Vec::new()),
    };
    let Directory::Region { at: root, .. } = geometry.root else {
        return Deep(Vec::new());
    };
    // README.TXT takes the root's first entry and the first cluster.
    let first = FIRST_CLUSTER + 1;
    put(
        &mut bytes,
        root + 32,
        &entry::made(b"DEEP       ", true, first, 0),
    );
    for depth in 0..DEPTH {
        let here = first + depth;
        let up = if depth == 0 { 0 } else { here - 1 };
        let at = geometry.cluster_at(here);
        put(&mut bytes, at, &entry::made(b".          ", true, here, 0));
        put(
            &mut bytes,
            at + 32,
            &entry::made(b"..         ", true, up, 0),
        );
        if depth + 1 < DEPTH {
            put(
                &mut bytes,
                at + 64,
                &entry::made(b"DEEP       ", true, here + 1, 0),
            );
        }
        for copy in 0..geometry.tables {
            let table = geometry.table_at + u64::from(copy) * geometry.table_bytes();
            if let Some(table) = usize::try_from(table)
                .ok()
                .and_then(|at| bytes.get_mut(at..))
            {
                Kind::Fat16.set(table, here, Kind::Fat16.end());
            }
        }
    }
    Deep(bytes)
}

/// `entry` written at `at`, where the volume has it.
fn put(bytes: &mut [u8], at: u64, entry: &[u8; 32]) {
    if let Some(place) = usize::try_from(at)
        .ok()
        .and_then(|at| bytes.get_mut(at..at.checked_add(32)?))
    {
        place.copy_from_slice(entry);
    }
}

/// `data` with every run of long-name pieces -- 32-byte entries of the
/// attribute FAT gives them, at a multiple of 32 bytes as every directory
/// entry is -- carrying the checksum of the eleven characters of the entry
/// that follows it, where one follows: FAT's `ChkSum`, each character added
/// to the sum turned right by one bit.
fn named(data: &[u8]) -> Vec<u8> {
    let mut named = data.to_vec();
    let mut pieces: Vec<usize> = Vec::new();
    for (index, entry) in data.as_chunks::<32>().0.iter().enumerate() {
        if entry[11] == names::PIECE {
            pieces.push(index * 32);
            continue;
        }
        if entry[0] != 0 && entry[0] != 0xE5 {
            let sum = entry[..11]
                .iter()
                .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte));
            for at in &pieces {
                named[at + 13] = sum;
            }
        }
        pieces.clear();
    }
    named
}

/// A source read through, the bytes of each read at or past where the
/// volume's clusters begin counted.
struct Counted<'s> {
    source: &'s dyn Source,
    clusters_at: u64,
    read: Cell<u64>,
}

impl Source for Counted<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
        if at >= self.clusters_at {
            self.read
                .set(self.read.get().saturating_add(bytes.len() as u64));
        }
        self.source.load(bytes, at)
    }
}

/// Every file of the volume of `bytes` in `source`, whose numbers are
/// `geometry`, read, and what that read of its clusters counted: its
/// directories' clusters, each once at most, and its files' bytes, the
/// bytes its clusters hold at most -- twice those bytes together, however
/// the volume is laid out. A walk that read a directory's clusters for each
/// chain run into them would read past that.
fn every_file_within_its_bound(source: &dyn Source, bytes: u64, geometry: &Geometry) {
    let counted = Counted {
        source,
        clusters_at: geometry.data_at,
        read: Cell::new(0),
    };
    let Ok(reader) = Reader::open(&counted, 0, bytes) else {
        return;
    };
    let _ = reader.files();
    let held = u64::from(geometry.within) * u64::from(geometry.cluster);
    assert!(
        counted.read.get() <= 2 * held,
        "{} bytes of clusters read for every file, past twice the {held} the volume's clusters \
         hold",
        counted.read.get()
    );
}

/// One run on the bytes as they are, and one with their long names'
/// checksums taken anew.
fn exercise(deep: &Deep, data: &[u8]) {
    let (below, front, bytes) = match data.split_first() {
        Some((b'D', front)) => (&deep.0[..], front, deep.0.len() as u64),
        _ => (&[][..], data, VOLUME),
    };
    read(&Laid { below, front }, bytes);
    read(
        &Laid {
            below,
            front: &named(front),
        },
        bytes,
    );
}

/// One reading: every file, the boot file by its path, and the root's
/// names one by one, a directory's below it listed.
fn read(source: &dyn Source, bytes: u64) {
    let Ok(reader) = Reader::open(source, 0, bytes) else {
        return;
    };
    let _ = reader.state();
    every_file_within_its_bound(source, bytes, reader.geometry());
    let _ = reader.file("EFI/BOOT/BOOTX64.EFI", MOST);
    let _ = reader.directory("DEEP/DEEP/DEEP");
    let Ok(listed) = reader.listed(reader.root()) else {
        return;
    };
    for listed in &listed {
        let _ = listed.name();
        if listed.entry.directory() {
            let _ = reader.listed(reader.below(listed));
        } else {
            let _ = reader.read(listed);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1), the deep
/// volume made once before.
fn main() {
    atomos_fuzz::run_with(deep, exercise);
}
