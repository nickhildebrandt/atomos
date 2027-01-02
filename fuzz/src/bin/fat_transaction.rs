// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BOOT-195. Technique: fuzz. Oracle: invariant.
//! A FAT32 volume as `atomos_fat::transaction` changes it -- the ESP of a
//! disk atomos heals, another system's ESP it shares, a volume anybody
//! with the disk could have written (§7: every parser boundary;
//! D-20261223-0428): its boot sector, both copies of its table, its tree,
//! read within its bounds, a UKI put, one renamed and one taken away, at
//! the root and below another system's `EFI`, on disks of 512-byte and of
//! 4096-byte blocks. Whatever the volume holds, the transaction ends in a
//! refusal or in its commit -- never a panic, a walk without end, nor an
//! allocation the volume asked for -- and every write it plans before its
//! commit lies where the old volume holds nothing: in clusters neither copy
//! of the table uses and no chain from the root reaches, and in table blocks
//! whole within their copy that hold the entry of none -- worked out here
//! from the tables' bytes and the crate's reader, apart from the
//! transaction's walk -- and in its allocation set; its commit lies in one
//! physical block.
//!
//! The input is the front of a volume of [`VOLUME`] bytes, noughts past it,
//! held in memory as a disk.
//!
//! Checksums: none: FAT has no checksum over a volume; the one byte of a
//! long name over its 8.3 alias is checked inside the reader, a mismatch
//! dropping the long name, and the seeds' names hold it.

use std::collections::BTreeSet;

use atomos_fat::boot::{Directory, Geometry};
use atomos_fat::medium::{Medium, Memory, Source};
use atomos_fat::read::Reader;
use atomos_fat::transaction::{Transaction, Verified, Volume, Write, Written};

/// How large the volume is: the seeds' size.
const VOLUME: u64 = 1 << 20;

/// What a table's entry holds of a cluster number.
const MASK: u32 = 0x0FFF_FFFF;

/// What the old volume holds, worked out apart from the transaction's own
/// walk and allocator: from the bytes of each copy of the table and the
/// crate's reader of directories.
struct Held {
    geometry: Geometry,
    /// The table blocks, by copy and block, that hold the entry of a
    /// cluster the volume holds, or of the table's own two.
    blocks: BTreeSet<(u32, u64)>,
    /// The clusters in use in either copy, or reached from the root
    /// through the first copy: each chain to its end mark.
    clusters: BTreeSet<u32>,
    /// The bytes of a table block.
    unit: u64,
}

impl Held {
    /// What `disk` holds, on a disk of `physical`-byte blocks; none where
    /// the reader does not open it.
    fn of(disk: &Memory, physical: u32) -> Option<Self> {
        let reader = Reader::open(disk, 0, VOLUME).ok()?;
        let geometry = *reader.geometry();
        let unit = u64::from(geometry.sector.max(physical).max(4_096));
        let count = geometry.within + 2;
        let mut tables = Vec::new();
        for copy in 0..geometry.tables {
            let mut bytes = vec![0u8; usize::try_from(u64::from(count) * 4).ok()?];
            disk.load(&mut bytes, entry_at(&geometry, copy, 0)).ok()?;
            tables.push(
                bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|entry| u32::from_le_bytes(*entry) & MASK)
                    .collect::<Vec<u32>>(),
            );
        }
        let mut clusters: BTreeSet<u32> = BTreeSet::new();
        for table in &tables {
            clusters.extend((2..count).filter(|cluster| table[*cluster as usize] != 0));
        }
        // The walk as firmware walks: the first copy's chains.
        let first_copy = tables.first()?;
        let follow = |clusters: &mut BTreeSet<u32>, first: u32| {
            let mut cluster = first;
            while (2..count).contains(&cluster) && clusters.insert(cluster) {
                cluster = first_copy[cluster as usize];
            }
        };
        let mut reached: BTreeSet<u32> = BTreeSet::new();
        let mut waiting = vec![reader.root()];
        while let Some(directory) = waiting.pop() {
            if let Directory::Chain(first) = directory {
                follow(&mut reached, first);
            }
            for listed in reader.listed(directory).unwrap_or_default() {
                if listed.entry.dot() || listed.entry.label() {
                    continue;
                }
                let first = listed.entry.first();
                if listed.entry.directory() {
                    if !reached.contains(&first) {
                        waiting.push(reader.below(&listed));
                    }
                } else {
                    follow(&mut reached, first);
                }
            }
        }
        clusters.extend(reached);
        let mut blocks = BTreeSet::new();
        for copy in 0..geometry.tables {
            for cluster in clusters.iter().copied().chain([0, 1]) {
                blocks.insert((copy, entry_at(&geometry, copy, cluster) / unit));
            }
        }
        Some(Self {
            geometry,
            blocks,
            clusters,
            unit,
        })
    }

    /// Whether `write`, before the commit, lies where the old volume holds
    /// nothing: in table blocks whole within their copy that hold no entry
    /// of a cluster it holds, or in clusters it does not hold.
    fn allows(&self, write: &Write<'_>) -> bool {
        let geometry = &self.geometry;
        let end = write.at + write.bytes.len() as u64;
        if write.at < geometry.data_at {
            let tables = (0..geometry.tables).map(|copy| {
                let start = entry_at(geometry, copy, 0);
                (copy, start, start + geometry.table_bytes())
            });
            return (write.at / self.unit..end.div_ceil(self.unit)).all(|block| {
                let (from, to) = (block * self.unit, (block + 1) * self.unit);
                tables.clone().any(|(copy, start, stop)| {
                    from >= start && to <= stop && !self.blocks.contains(&(copy, block))
                })
            });
        }
        let cluster = u64::from(geometry.cluster);
        let first = (write.at - geometry.data_at) / cluster + 2;
        let last = (end - 1 - geometry.data_at) / cluster + 2;
        (first..=last).all(|number| {
            u32::try_from(number).is_ok_and(|number| {
                number < geometry.within + 2 && !self.clusters.contains(&number)
            })
        })
    }
}

/// Where the entry of `cluster` lies in copy `copy` of the table.
fn entry_at(geometry: &Geometry, copy: u32, cluster: u32) -> u64 {
    geometry.table_at + u64::from(copy) * geometry.table_bytes() + u64::from(cluster) * 4
}

/// One run for each disk and each scope.
fn exercise(data: &[u8]) {
    for physical in [512, 4_096] {
        for scope in ["", "EFI/atomos"] {
            transacted(data, physical, scope);
        }
    }
}

/// One transaction on the volume `data` is the front of, on a disk of
/// `physical`-byte blocks, owning `scope`.
fn transacted(data: &[u8], physical: u32, scope: &str) {
    let disk = Memory::new(VOLUME);
    let front = &data[..data
        .len()
        .min(usize::try_from(VOLUME).unwrap_or(usize::MAX))];
    if disk.store(front, 0).is_err() {
        return;
    }
    let uki = [0x5Au8; 3_000];
    let volume = Volume {
        at: 0,
        bytes: VOLUME,
        physical,
        scope,
    };
    let Ok(mut transaction) = Transaction::open(&disk, volume) else {
        return;
    };
    let held = Held::of(&disk, physical);
    let below = if scope.is_empty() { "EFI/Linux" } else { scope };
    let _ = transaction.put(&format!("{below}/atomos_2.efi"), &uki);
    let _ = transaction.rename(
        &format!("{below}/atomos_1.efi"),
        &format!("{below}/atomos_1+3-0.efi"),
    );
    let _ = transaction.remove(&format!("{below}/old.efi"));
    let Ok(planned) = transaction.plan() else {
        return;
    };
    let allocation = planned.allocation();
    let plan = planned.plan();
    for write in plan.data.iter().chain(plan.tables.iter().flatten()) {
        assert!(
            held.as_ref().is_none_or(|held| held.allows(write)),
            "a write at {} before the commit where the old volume holds something",
            write.at
        );
        let end = write.at + write.bytes.len() as u64;
        assert!(
            allocation
                .iter()
                .any(|(at, length)| write.at >= *at && end <= at + length),
            "a write at {} before the commit outside the allocation set",
            write.at
        );
    }
    if let Some(commit) = &plan.commit {
        let block = u64::from(physical);
        let last = commit.at + commit.bytes.len() as u64 - 1;
        assert_eq!(commit.at / block, last / block, "a commit across blocks");
    }
    let Ok(committed) = planned
        .write()
        .and_then(Written::verify)
        .and_then(Verified::commit)
    else {
        return;
    };
    let _ = committed.release();
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
