// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BOOT-243. Technique: fuzz. Oracle: invariant.
//! A FAT12, FAT16 or FAT32 volume as `atomos_fat::check` checks it -- the
//! ESP before PID 1 trusts it, a stick or a card anybody hands a machine
//! (§7: every parser boundary; D-20261223-0355): its boot sector and the
//! copy of it, its information sector, its tables against each other, every
//! chain and directory, every long name and the label. Whatever a disk
//! holds, the check ends in its findings, each of its class, or the
//! medium's error -- never a panic, a walk without end through a loop or a
//! directory that holds its own parent, a recursion as deep as the tree,
//! nor an allocation the volume asked for; and it writes nothing, its
//! source being one that cannot be written.
//!
//! The input is the front of a volume of [`VOLUME`] bytes, noughts past it.
//! One that begins with `D` is laid instead, past the `D`, over a volume
//! made once: FAT16, a directory 10,001 deep below its root -- deeper than
//! any input of AFL's mebibyte could make one, a cluster a directory -- so
//! that the walk's depth past what a recursion of this stack survives is
//! fuzzed. Its input, seeds and deep volume are `read_fat_volume`'s.
//!
//! Each run is made twice: on the bytes as they are, which fuzzes the check
//! of a long name's checksum itself, and on the bytes with every long name's
//! pieces carrying the checksum of the entry they come before (Microsoft's
//! FAT specification, `ChkSum`), which reaches the long names a mutated
//! alias would otherwise lose (archreview-r28 R28-8). The checksum is this
//! harness's own, never the product's.
//!
//! Checksums: the one-byte checksum of a FAT long name over its 8.3 alias in
//! every piece of the name, a mismatch found as orphaned pieces, recomputed
//! by `named`.

use atomos_fat::boot::{Directory, FIRST_CLUSTER, Kind, Sector};
use atomos_fat::check::{self, Volume};
use atomos_fat::medium::Source;
use atomos_fat::read::Reader;
use atomos_fat::{entry, names, write};

/// How large a volume an input is the front of.
const VOLUME: u64 = 16 << 20;

/// Where the partition the volume is checked as begins: where the writer's
/// volumes say they do, in the seeds.
const FIRST: u32 = 2_048;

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

/// One run on the bytes as they are, and one with their long names'
/// checksums taken anew.
fn exercise(deep: &Deep, data: &[u8]) {
    let (below, front, bytes) = match data.split_first() {
        Some((b'D', front)) => (&deep.0[..], front, deep.0.len() as u64),
        _ => (&[][..], data, VOLUME),
    };
    checked(&Laid { below, front }, bytes);
    checked(
        &Laid {
            below,
            front: &named(front),
        },
        bytes,
    );
}

/// One check, and every finding's class and the path of its deepest
/// place.
fn checked(source: &dyn Source, bytes: u64) {
    let volume = Volume {
        at: 0,
        bytes,
        first: Some(FIRST),
    };
    let Ok(report) = check::check(source, volume) else {
        return;
    };
    let _ = report.clean();
    for finding in &report.findings {
        let _ = finding.damage().word();
    }
    let _ = report.path(report.places.len().saturating_sub(1));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1), the deep
/// volume made once before.
fn main() {
    atomos_fuzz::run_with(deep, exercise);
}
