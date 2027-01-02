// SPDX-License-Identifier: Apache-2.0

//! The ESP as PID 1 reads and repairs it before it is mounted (decision
//! 0067; D-20261223-0355), and as `atomos install --beside` writes another
//! system's: a FAT32 volume -- its boot sector, its tables, its directories
//! and their long names -- the sets of names a cut power left on one chain,
//! what of each is forgotten, and the host key's seal PID 1 reads from it
//! (§7: every parser boundary). The input is the front of a small volume,
//! the rest of it noughts; what is written lies over it. Whatever a disk
//! holds, each reading and each repair ends in an answer or an error --
//! never a panic, which in PID 1 is a machine that stops before it can say
//! why, nor a read without bound.
//!
//! Each run is made twice: on the bytes as they are, which fuzzes the
//! check of a long name's checksum itself, and on the bytes with every
//! long name's pieces carrying the checksum of the entry they come before
//! (Microsoft's FAT specification, `ChkSum`), which reaches the long names
//! a mutated alias would otherwise lose (archreview-r28 R28-8: a fuzzer
//! without comparison feedback does not forge a checksum). The checksum is
//! this harness's own, never the product's.
//!
//! Checksums: the one-byte checksum of a FAT long name over its 8.3 alias in
//! every piece of the name, a mismatch dropping the long name, recomputed by
//! `named`.

use std::cell::RefCell;

use atomos_fat::edit::Editor;
use atomos_fat::medium::{Medium, Source};
use atomos_fat::names::{self, LongName};
use atomos_init::esp::{self, Started};
use atomos_init_interface::sealed_key;

/// How large the volume is taken to be: the seeds' size.
const VOLUME: u64 = 1 << 20;

/// The most read of a file: the volume's size, as [`VOLUME`].
const MOST: u32 = 1 << 20;

/// The input at the volume's front, noughts past it, and what is written
/// laid over both, in the order it was.
struct Sparse<'d> {
    front: &'d [u8],
    written: RefCell<Vec<(u64, Vec<u8>)>>,
}

/// Of `from`, lying at `from_at`, what overlaps `into` at `at`, copied.
fn laid(into: &mut [u8], at: u64, from: &[u8], from_at: u64) {
    let start = at.max(from_at);
    let end = at
        .saturating_add(into.len() as u64)
        .min(from_at.saturating_add(from.len() as u64));
    if start < end {
        let (into_at, from_start) = ((start - at) as usize, (start - from_at) as usize);
        let length = (end - start) as usize;
        into[into_at..into_at + length].copy_from_slice(&from[from_start..from_start + length]);
    }
}

impl Source for Sparse<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
        bytes.fill(0);
        laid(bytes, at, self.front, 0);
        for (from_at, from) in self.written.borrow().iter() {
            laid(bytes, at, from, *from_at);
        }
        Ok(())
    }
}

impl Medium for Sparse<'_> {
    fn store(&self, bytes: &[u8], at: u64) -> std::io::Result<()> {
        self.written.borrow_mut().push((at, bytes.to_vec()));
        Ok(())
    }

    fn settled(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One run on the bytes as they are, and one with their long names'
/// checksums taken anew.
fn exercise(data: &[u8]) {
    repaired(data);
    repaired(&named(data));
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

/// One run: the volume opened, read, repaired as at a start, and written.
fn repaired(data: &[u8]) {
    let disk = Sparse {
        front: data,
        written: RefCell::new(Vec::new()),
    };
    let Ok(mut volume) = Editor::open(&disk, 0, VOLUME) else {
        return;
    };
    let _ = (volume.cluster(), volume.in_use(), volume.clusters());
    for path in [
        "loader/machine-id",
        "loader/loader.conf",
        "loader/entries/atomos_20261213t1200z+3-0.conf",
        "loader/entries/atomos_20261213t1200z-setup.conf",
        "EFI/atomos/atomos_20261213t1200z.efi",
        "EFI/atomos/20261213t1200z.new",
        esp::ID_FILE,
        sealed_key::HOST_KEY.sealed,
    ] {
        let _ = (volume.file(path, esp::ID_LONGEST), volume.file(path, MOST));
    }
    let started = [
        Started::default(),
        Started {
            version: Some("20261213t1200z".to_owned()),
            counted: Some("atomos_20261213t1200z+3-0.conf".to_owned()),
        },
    ];
    // The entries first, as PID 1 repairs them, then the UKIs.
    for directory in [esp::ENTRIES, esp::BOOT_IMAGES] {
        let Ok(sharing) = volume.sharing(directory) else {
            continue;
        };
        for set in &sharing {
            for name in set {
                let _ = names::short(name);
                let _ = names::spelled(name).map(|spelling| spelling.entries());
                if let Some(long) = LongName::new(name)
                    && let Some(alias) = long.alias(|_| false)
                {
                    let _ = long.pieces(&alias);
                }
            }
            for started in &started {
                for name in esp::forgotten(set, started) {
                    let _ = volume.forgotten(&format!("{directory}/{name}"));
                }
            }
        }
    }
    // Read again after the repair -- each entry's name as a start asks
    // whether a try is left, each name whether it is an alias of atomos's
    // -- and written as an update writes.
    if let Ok(names) = volume.names(esp::ENTRIES) {
        let _ = esp::a_try_left(&names);
    }
    for directory in [esp::ENTRIES, esp::BOOT_IMAGES] {
        let _ = volume.sharing(directory);
        if let Ok(names) = volume.names(directory) {
            for name in &names {
                let _ = (
                    esp::alias_of_atomos_s(name),
                    esp::stray(name),
                    esp::staged_entry(name),
                );
            }
        }
    }
    let _ = volume.put("EFI/atomos/STAGED.NEW", b"a staged UKI");
    let _ = volume.renamed(
        "EFI/atomos/STAGED.NEW",
        "EFI/atomos/atomos_20261214t0000z.efi",
        None,
    );
    let _ = volume.put(
        "loader/entries/atomos_20261214t0000z+3-0.conf",
        b"title atomos\nefi /EFI/atomos/atomos_20261214t0000z.efi\n",
    );
    let _ = volume.removed("EFI/atomos/atomos_20261201t0800z.efi");
    let _ = volume.sharing(esp::BOOT_IMAGES);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
