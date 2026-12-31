// SPDX-License-Identifier: Apache-2.0

//! The one FAT implementation's transaction (REQ-BOOT-195, roadmap M7.60,
//! the owner's D-20261223-0428): a FAT32 volume changed so that a power cut
//! at any write leaves the old tree or the new.
//!
//! Its oracles are the specification and implementations other than the
//! transaction's own walk: the crate's reader, which reads a tree as edk2's
//! `FatPkg` does -- the root from `BPB_RootClus`, chains from the first copy
//! of the table -- and through the second copy too; the crate's check, the
//! structural view; and, in the oracle test the mechanism stage runs, the
//! pinned mtools and `fsck.fat -n` 4.2 (decision 0077), black boxes. Every
//! crash state is enumerated on the real code: a recording disk
//! ([`atomos_fat::crash`]), every prefix of what the transaction asked of it
//! and every subset of the writes not yet settled at the cut.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use atomos_fat::boot::{Kind, Sector};
use atomos_fat::check::{self, Damage, Finding};
use atomos_fat::crash::{self, Laid, Recording, Sampling, Step};
use atomos_fat::medium::{Medium, Memory, Source};
use atomos_fat::read::Reader;
use atomos_fat::transaction::{self, Error, SLACK, Transaction, Volume};
use atomos_fat::write::{self, Format, Layout, Room};
use atomos_fat::{entry, names};
use proptest::prelude::*;

/// A tree: each file's path from the root, and its bytes.
type Files = BTreeMap<String, Vec<u8>>;

/// A small FAT32 volume's sectors: 512 bytes each and a cluster each, past
/// FAT32's floor of 65,525 clusters.
const SMALL: u32 = 70_000;

/// The UKI a transaction puts.
const NEW_UKI: &str = "EFI/Linux/atomos_2.efi";

/// The UKI that was there, and the name it is renamed to.
const OLD_UKI: (&str, &str) = ("EFI/Linux/atomos_1.efi", "EFI/Linux/atomos_1+3-0.efi");

/// `length` bytes, each told apart from another file's by `seed`.
fn pattern(seed: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|at| at.to_le_bytes()[0].wrapping_mul(31) ^ seed)
        .collect()
}

/// A volume of `sectors` sectors of `sector`, as a disk of it lays it.
fn layout(sectors: u32, sector: Sector) -> Layout {
    Layout {
        hidden: 2_048,
        sectors,
        sector,
    }
}

/// A FAT32 volume of clusters of `cluster` bytes.
fn fat32(cluster: u32) -> Format {
    Format {
        kind: Some(Kind::Fat32),
        cluster: Some(cluster),
        label: *b"NO NAME    ",
        serial: 7,
        room: Room::Whole,
    }
}

/// An ESP of a gibibyte in sectors of `sector`.
fn gibibyte(sector: Sector) -> Layout {
    layout(
        u32::try_from((1u64 << 30) / u64::from(sector.bytes())).expect("sectors"),
        sector,
    )
}

/// The smallest ESP from a gibibyte up, in mebibytes, whose data region the
/// writer lays on a 4096-byte block on 512-byte sectors, the machine
/// record's room kept: below it the region lies half a block off (roadmap
/// M7.60's second part aligns it at every size).
const ALIGNED_MIB: u32 = 1_038;

/// An ESP of `mebibytes` in sectors of 512 bytes.
fn mebibytes(mebibytes: u32) -> Layout {
    layout(mebibytes * 2_048, Sector::Bytes512)
}

/// What the writer of a whole volume makes of `files`, in memory.
fn laid(files: &[(&str, Vec<u8>)], layout: Layout, format: &Format) -> Memory {
    let listed: Vec<write::File<'_>> = files
        .iter()
        .map(|(path, contents)| write::File { path, contents })
        .collect();
    let volume = write::write(&listed, layout, format).expect("a volume");
    let memory = Memory::new(volume.bytes);
    for piece in &volume.pieces {
        memory.store(&piece.bytes, piece.at).expect("within");
    }
    memory
}

/// An ESP as atomos's own: the loader, a UKI, systemd-boot's files, and a
/// vendor's file atomos never owned.
fn esp_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("EFI/BOOT/BOOTX64.EFI", pattern(1, 1_500)),
        ("EFI/HP/BIOS.BIN", pattern(2, 700)),
        (OLD_UKI.0, pattern(3, 2_000)),
        ("loader/loader.conf", b"default atomos_*\n".to_vec()),
        ("loader/random-seed", pattern(4, 32)),
    ]
}

/// The whole of a volume of `bytes` on `source`, for a transaction owning it.
fn whole(bytes: u64, physical: u32) -> Volume<'static> {
    Volume {
        at: 0,
        bytes,
        physical,
        scope: "",
    }
}

/// The files the firmware finds on the volume of `bytes` at the start of
/// `source`: the root from `BPB_RootClus`, chains from the first copy.
fn firmware(source: &dyn Source, bytes: u64) -> Result<Files, String> {
    let reader = Reader::open(source, 0, bytes).map_err(|error| atomos_error::said(&error))?;
    let files = reader.files().map_err(|error| atomos_error::said(&error))?;
    Ok(files.into_iter().collect())
}

/// A volume read with its second copy of the table where its first is.
struct SecondCopy<'s> {
    source: &'s dyn Source,
    table_at: u64,
    table_bytes: u64,
}

impl Source for SecondCopy<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.source.load(bytes, at)?;
        let end = at + bytes.len() as u64;
        let (from, to) = (
            at.max(self.table_at),
            end.min(self.table_at + self.table_bytes),
        );
        if from < to {
            let into = usize::try_from(from - at).expect("small");
            let count = usize::try_from(to - from).expect("small");
            self.source
                .load(&mut bytes[into..into + count], from + self.table_bytes)?;
        }
        Ok(())
    }
}

/// The files the second copy of the table links.
fn second(source: &dyn Source, bytes: u64) -> Result<Files, String> {
    let reader = Reader::open(source, 0, bytes).map_err(|error| atomos_error::said(&error))?;
    let geometry = *reader.geometry();
    let swapped = SecondCopy {
        source,
        table_at: geometry.table_at,
        table_bytes: geometry.table_bytes(),
    };
    firmware(&swapped, bytes)
}

/// What the check finds of a volume beyond what a transaction leaves by
/// design: clusters in use that nothing reaches, copies of the table that
/// differ between their two writes, and the information sector's hints.
fn harmful(source: &dyn Source, bytes: u64) -> Vec<Finding> {
    let report = check::check(
        source,
        check::Volume {
            at: 0,
            bytes,
            first: Some(2_048),
        },
    )
    .expect("read");
    report
        .findings
        .into_iter()
        .filter(|finding| {
            !matches!(
                finding.damage(),
                Damage::Lost | Damage::Copies | Damage::Hint
            )
        })
        .collect()
}

/// A transaction recorded on a disk, and what it leaves.
struct Run {
    /// The disk before it.
    base: Memory,
    /// What it asked of the disk.
    steps: Vec<Step>,
    /// The tree before it and after it.
    old: Files,
    new: Files,
    /// Where its commit block starts.
    commit: u64,
    /// The disk's physical block.
    physical: u32,
}

/// The ESP of `layout` and `format`, given a new UKI and its old one
/// renamed by one transaction on a disk of `physical`-byte blocks.
fn recorded(layout: Layout, format: &Format, physical: u32) -> Run {
    let uki = pattern(9, 1_800);
    let base = laid(&esp_files(), layout, format);
    let recording = Recording::new(base.clone());
    let mut changing = Transaction::open(&recording, whole(base.bytes(), physical)).expect("FAT32");
    changing.put(NEW_UKI, &uki).expect("put");
    changing.rename(OLD_UKI.0, OLD_UKI.1).expect("renamed");
    let planned = changing.plan().expect("planned");
    let commit = planned.plan().commit.as_ref().expect("a commit").at;
    let allocation = planned.allocation();
    let summary = planned
        .write()
        .and_then(transaction::Written::verify)
        .and_then(transaction::Verified::commit)
        .and_then(transaction::Committed::release)
        .expect("applied");
    assert!(summary.allocated > 0);
    // Every store before the commit's lies in the allocation set, whose
    // stretches that meet are one.
    for step in recording
        .steps()
        .iter()
        .take_while(|step| !matches!(step, Step::Stored { at, .. } if *at == commit))
    {
        if let Step::Stored { at, bytes } = step {
            let end = at + bytes.len() as u64;
            assert!(
                allocation
                    .iter()
                    .any(|(start, length)| at >= start && end <= start + length),
                "{at} outside the allocation set"
            );
        }
    }
    assert!(
        allocation
            .windows(2)
            .all(|pair| pair[0].0 + pair[0].1 < pair[1].0)
    );
    let old = firmware(&base, base.bytes()).expect("the old tree");
    let mut new = old.clone();
    let renamed = new.remove(OLD_UKI.0).expect("there");
    new.insert(OLD_UKI.1.to_owned(), renamed);
    new.insert(NEW_UKI.to_owned(), uki);
    assert_eq!(firmware(recording.disk(), base.bytes()), Ok(new.clone()));
    Run {
        steps: recording.steps(),
        base,
        old,
        new,
        commit: commit - commit % u64::from(physical),
        physical,
    }
}

/// How the states of a run came out.
#[derive(Debug, Default)]
struct Tally {
    old: usize,
    new: usize,
    /// The states the firmware reads neither tree in: a torn commit block.
    neither: usize,
    counts: crash::Counts,
}

/// Every state `run` leaves as `sampling` chooses them, each held to the
/// old tree or the new through both copies of the table and the check --
/// or, where a block is torn, to neither only where it is the commit's.
fn enumerated(run: &Run, sampling: Sampling) -> Tally {
    let bytes = run.base.bytes();
    let mut tally = Tally::default();
    let counts = crash::crashes(
        &run.base,
        &run.steps,
        run.physical,
        sampling,
        |state, laid| {
            let seen = firmware(laid, bytes);
            let class = (seen.as_ref() == Ok(&run.old), seen.as_ref() == Ok(&run.new));
            match (class, state.torn) {
                ((true, _), _) => tally.old += 1,
                ((_, true), _) => tally.new += 1,
                (_, Some(torn)) => {
                    assert_eq!(
                        state.window[torn].block, run.commit,
                        "a torn block not the commit's left neither tree: {state:?} {seen:?}"
                    );
                    tally.neither += 1;
                    return;
                }
                (_, None) => panic!("a cut left neither tree: {state:?} {seen:?}"),
            }
            assert_eq!(second(laid, bytes), seen, "the second copy at {state:?}");
            if state.torn.is_none() {
                assert_eq!(
                    harmful(laid, bytes),
                    Vec::<Finding>::new(),
                    "the check at {state:?}"
                );
            }
        },
    )
    .expect("enumerated");
    tally.counts = counts;
    tally
}

/// Every subset of a window of up to twelve blocks, a sample of 64 of a
/// larger one, as the brief of roadmap M7.60 asks.
fn sampling(torn: bool) -> Sampling {
    Sampling {
        exhaustive: 12,
        samples: 64,
        seed: 0x6573_7063,
        torn,
    }
}

/// Verifies: REQ-BOOT-195. Technique: exhaustive, state-transition. Oracle: reference (the crate's reader through either copy, and its check).
#[test]
fn every_cut_of_a_transaction_leaves_the_old_tree_or_the_new() {
    // 512-byte sectors on a disk of 512-byte blocks and of 4096-byte ones
    // (512e), and 4096-byte sectors (4Kn).
    for (name, layout, format, physical) in [
        ("512n", layout(SMALL, Sector::Bytes512), fat32(512), 512),
        ("512e", layout(SMALL, Sector::Bytes512), fat32(512), 4_096),
        ("4Kn", layout(SMALL, Sector::Bytes4096), fat32(4_096), 4_096),
    ] {
        let run = recorded(layout, &format, physical);
        let tally = enumerated(&run, sampling(false));
        println!("{name}: {tally:?}");
        assert!(tally.old > 0 && tally.new > 0, "{name}: {tally:?}");
        assert_eq!(tally.neither, 0, "{name}");
        assert!(tally.counts.largest > 0, "{name}");
    }
}

/// Verifies: REQ-BOOT-195. Technique: boundary. Oracle: specification.
#[test]
fn an_esp_of_1038_mib_lays_its_clusters_on_4096_byte_blocks_and_1036_or_1024_mib_do_not() {
    // The torn-block test holds a 512e disk only where the base's geometry
    // lays the data region on a physical block's boundary: where it does
    // not, a cluster straddles two blocks and a torn one reaches a neighbour
    // the transaction did not write (roadmap M7.60's second part aligns it).
    // With the machine record's room kept -- four mebibytes reserved, the
    // volume four short of its partition (decision 0304 §3) -- an ESP of a
    // gibibyte is off the boundary by half a block, and so is every size
    // from it to 1036 MiB; from 1038 MiB, every second mebibyte is on it.
    for (size, aligned) in [(ALIGNED_MIB, true), (1_036, false), (1_024, false)] {
        let volume = write::write(&[], mebibytes(size), &Format::ESP).expect("an ESP");
        let memory = Memory::new(volume.bytes);
        for piece in &volume.pieces {
            memory.store(&piece.bytes, piece.at).expect("within");
        }
        let reader = Reader::open(&memory, 0, volume.bytes).expect("FAT32");
        assert_eq!(
            reader.geometry().data_at % 4_096 == 0,
            aligned,
            "{size} MiB"
        );
    }
}

/// Verifies: REQ-BOOT-195. Technique: exhaustive, fault-injection. Oracle: reference (the crate's reader).
#[test]
fn a_torn_block_leaves_a_volume_the_firmware_cannot_read_only_where_it_is_the_commit() {
    // 512n, any size: a sector is the block; 512e at the smallest size from
    // a gibibyte up where the data region lies on a block's boundary, and
    // 4Kn at a gibibyte, where every sector is a block.
    for (name, layout, format, physical) in [
        ("512n", layout(SMALL, Sector::Bytes512), fat32(512), 512),
        ("512e", mebibytes(ALIGNED_MIB), Format::ESP, 4_096),
        ("4Kn", gibibyte(Sector::Bytes4096), Format::ESP, 4_096),
    ] {
        let run = recorded(layout, &format, physical);
        let tally = enumerated(&run, sampling(true));
        println!("{name} torn: {tally:?}");
        assert!(
            tally.neither > 0,
            "{name}: the commit torn is the one state lost"
        );
    }
}

/// The volume `memory` holds after the firmware renamed the UKI `from` to
/// `to` as edk2 renames -- the entry and its long name's pieces given
/// back, the name appended at the directory's end, which has to have the
/// room -- and rewrote `loader/random-seed` in place, as systemd-boot does.
fn firmware_wrote(memory: &Memory, from: &str, to: &str, seed: &[u8]) {
    let reader = Reader::open(memory, 0, memory.bytes()).expect("FAT32");
    let cluster = u64::from(reader.geometry().cluster);
    let linux = reader.directory("EFI/Linux").expect("read").expect("there");
    let atomos_fat::boot::Directory::Chain(first) = linux else {
        panic!("FAT32");
    };
    let chain = reader.chain(first, 1 << 16).expect("a chain");
    let at = |index: usize| {
        let per = usize::try_from(cluster / 32).expect("small");
        reader.geometry().cluster_at(chain[index / per]) + (index % per) as u64 * 32
    };
    let entries = reader.entries(linux).expect("read");
    let listed = entry::held(&entries)
        .find(|listed| listed.named(from.rsplit('/').next().expect("a name")))
        .expect("the UKI");
    for index in listed.pieces.iter().chain([&listed.index]) {
        memory
            .store(&[entry::GIVEN_BACK], at(*index))
            .expect("within");
    }
    let end = entries.iter().position(|one| one[0] == 0).expect("room");
    let Some(names::Spelling::Long(long)) = names::spelled(to.rsplit('/').next().expect("a name"))
    else {
        panic!("a long name");
    };
    let taken: BTreeSet<[u8; 11]> = entry::held(&entries).map(|one| one.entry.own()).collect();
    let alias = long
        .alias(|candidate| taken.contains(candidate))
        .expect("an alias");
    let mut own = listed.entry.0;
    own[..11].copy_from_slice(&alias);
    let mut run = long.pieces(&alias);
    run.push(own);
    assert!(
        end + run.len() < entries.len(),
        "the rename would grow EFI/Linux"
    );
    for (offset, one) in run.iter().enumerate() {
        memory.store(one, at(end + offset)).expect("within");
    }
    let seeded = reader
        .find(
            reader.directory("loader").expect("read").expect("there"),
            "random-seed",
            false,
        )
        .expect("read")
        .expect("the seed");
    let at = reader.geometry().cluster_at(seeded.entry.first());
    memory.store(seed, at).expect("within");
}

/// Verifies: REQ-BOOT-195. Technique: state-transition, scenario. Oracle: reference (the crate's reader and check).
#[test]
fn a_transaction_goes_on_from_any_cut_state_after_the_firmware_renamed_and_wrote_its_seed() {
    // 512e: every state of every cut, each subset of its window reached.
    let run = recorded(layout(SMALL, Sector::Bytes512), &fat32(512), 4_096);
    let bytes = run.base.bytes();
    let third = pattern(11, 3_000);
    let seed = pattern(12, 32);
    let mut states = 0;
    let counts = crash::crashes(
        &run.base,
        &run.steps,
        4_096,
        sampling(false),
        |_, laid: &Laid<'_>| {
            let memory = laid.memory().expect("within");
            let tree = firmware(&memory, bytes).expect("old or new");
            let from = if tree.contains_key(OLD_UKI.0) {
                OLD_UKI.0
            } else {
                OLD_UKI.1
            };
            let counted = "EFI/Linux/atomos_1+2-1.efi";
            firmware_wrote(&memory, from, counted, &seed);
            let mut expected = tree.clone();
            let renamed = expected.remove(from).expect("there");
            expected.insert(counted.to_owned(), renamed);
            expected.insert("loader/random-seed".to_owned(), seed.clone());
            assert_eq!(firmware(&memory, bytes), Ok(expected.clone()));
            // The next transaction, from that state.
            let mut next = Transaction::open(&memory, whole(bytes, 4_096)).expect("FAT32");
            next.put("EFI/Linux/atomos_3.efi", &third).expect("put");
            let removed = next.remove(NEW_UKI).expect("removed");
            next.apply().expect("applied");
            expected.insert("EFI/Linux/atomos_3.efi".to_owned(), third.clone());
            assert_eq!(expected.remove(NEW_UKI).is_some(), removed);
            assert_eq!(firmware(&memory, bytes), Ok(expected));
            assert_eq!(harmful(&memory, bytes), Vec::<Finding>::new());
            states += 1;
        },
    )
    .expect("enumerated");
    assert_eq!(counts.sampled, 0);
    assert_eq!(states, counts.states);
}

/// What a pinned oracle wrote, and whether it ended well.
fn oracle(program: &str, arguments: &[&str]) -> (bool, Vec<u8>, String) {
    let produced = atomos_testkit_oracles::oracle::pinned(program)
        .args(arguments)
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .unwrap_or_else(|error| panic!("{program}: {}", atomos_error::said(&error)));
    (
        produced.status.success(),
        produced.stdout,
        String::from_utf8_lossy(&produced.stderr).into_owned(),
    )
}

/// What `fsck.fat -n` 4.2 says that a transaction does not leave: every
/// line but its own heading and summary, lost clusters, a count of free
/// clusters, copies of the table that differ, and the dirty flag.
fn fsck_harmful(said: &str) -> Vec<&str> {
    const LEFT: [&str; 11] = [
        "fsck.fat 4.2",
        "files,",
        "Checking",
        "Reclaimed",
        "unused clusters",
        "Free cluster summary",
        "FATs differ",
        "Dirty bit",
        "Leaving filesystem unchanged",
        "Perform changes",
        "Automatically removing dirty bit",
    ];
    // An indented line goes on saying the line before it -- "Using first
    // FAT.", "Auto-correcting." -- and is judged with it.
    let mut harmful = Vec::new();
    let mut left = true;
    for line in said.lines().filter(|line| !line.trim().is_empty()) {
        if !line.starts_with(' ') {
            left = LEFT.iter().any(|kind| line.contains(kind));
        }
        if !left {
            harmful.push(line);
        }
    }
    harmful
}

/// Verifies: REQ-BOOT-195. Technique: exhaustive, differential. Oracle: reference (the pinned mtools and fsck.fat 4.2, black boxes).
#[test]
#[ignore = "an oracle: needs the pinned mtype and fsck.fat, and the mechanism stage runs it"]
fn mtools_and_fsck_fat_read_every_cut_state_as_the_old_tree_or_the_new() {
    // The ESP as the build writer labels it, in its boot sector and as its
    // root's first entry, judged as written (as tests/write.rs's oracle is).
    let format = Format::ESP;
    // Fewer subsets than the reader's enumeration takes: each state costs
    // seven programs started.
    let fewer = Sampling {
        exhaustive: 6,
        samples: 16,
        ..sampling(false)
    };
    let run = recorded(gibibyte(Sector::Bytes512), &format, 4_096);
    let read = read_by_the_oracles(&run.base, &run.steps, run.physical, fewer, true);
    println!("states the oracles read: {read}");
    assert!(read > 10);
    // The fresh path's states that hold a volume, on a disk of 4096-byte
    // blocks.
    let fresh = fresh_run(layout(SMALL, Sector::Bytes512), &fat32(512), 4_096);
    let read = read_by_the_oracles(&fresh.before, &fresh.steps, 4_096, fewer, false);
    println!("fresh states the oracles read: {read}");
    assert!(read >= 1);
}

/// The distinct states the steps `steps` on `base` leave, on a disk of
/// `physical`-byte blocks, that the crate's reader reads -- each of them,
/// where `every` asks -- each read by the pinned mtools, every file of
/// the tree, and by `fsck.fat -n`: how many.
fn read_by_the_oracles(
    base: &Memory,
    steps: &[Step],
    physical: u32,
    sampling: Sampling,
    every: bool,
) -> usize {
    use std::os::unix::fs::FileExt as _;
    let bytes = base.bytes();
    let file = tempfile::Builder::new()
        .prefix("atomos-fat-transaction-")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file");
    file.as_file().set_len(bytes).expect("sized");
    for (at, block) in base.blocks() {
        file.as_file().write_all_at(&block, at).expect("written");
    }
    let path = file.path().to_str().expect("a path").to_owned();
    let mut seen = BTreeSet::new();
    let mut read = 0;
    crash::crashes(base, steps, physical, sampling, |state, laid| {
        let tree = firmware(laid, bytes);
        assert!(tree.is_ok() || !every, "{state:?}: {tree:?}");
        let blocks = laid.blocks();
        let Ok(tree) = tree else {
            return;
        };
        if !seen.insert(blocks.clone()) {
            return;
        }
        read += 1;
        for (at, block) in &blocks {
            file.as_file().write_all_at(block, *at).expect("written");
        }
        // Every file of the tree the crate's reader reads, as mtools reads it.
        for (name, contents) in &tree {
            let (ended, typed, said) = oracle("mtype", &["-i", &path, &format!("::/{name}")]);
            assert!(
                ended && typed == *contents,
                "mtype {name} at {state:?}: {said}"
            );
        }
        let (_, printed, warned) = oracle("/usr/sbin/fsck.fat", &["-n", &path]);
        let said = format!("{}{warned}", String::from_utf8_lossy(&printed));
        assert_eq!(
            fsck_harmful(&said),
            Vec::<&str>::new(),
            "fsck.fat at {state:?}: {said}"
        );
        for (at, block) in &blocks {
            let mut before = vec![0u8; block.len()];
            base.load(&mut before, *at).expect("within");
            file.as_file().write_all_at(&before, *at).expect("restored");
        }
    })
    .expect("enumerated");
    read
}

/// Verifies: REQ-BOOT-195. Technique: scenario. Oracle: reference (the crate's reader and check).
#[test]
fn a_change_reads_back_whole_foreign_entries_carried_and_the_uki_directory_slacked() {
    let base = laid(&esp_files(), gibibyte(Sector::Bytes512), &Format::ESP);
    let bytes = base.bytes();
    let before = Reader::open(&base, 0, bytes).expect("FAT32");
    let hp_before = before
        .find(
            before.directory("EFI").expect("read").expect("there"),
            "HP",
            true,
        )
        .expect("read")
        .expect("there");
    let uki = pattern(9, 10_000);
    let mut changing = Transaction::open(&base, whole(bytes, 4_096)).expect("FAT32");
    changing.put(NEW_UKI, &uki).expect("put");
    let summary = changing.apply().expect("applied");
    let reader = Reader::open(&base, 0, bytes).expect("FAT32");
    assert_eq!(
        reader.file(NEW_UKI, u32::MAX).expect("read"),
        Some(uki.clone())
    );
    // The vendor's directory copied with its entry as it was but for its
    // first cluster, its file's entry and bytes untouched.
    let efi = reader.directory("EFI").expect("read").expect("there");
    let hp = reader.find(efi, "HP", true).expect("read").expect("there");
    assert_ne!(hp.entry.first(), hp_before.entry.first());
    assert_eq!(hp.entry.0[..20], hp_before.entry.0[..20]);
    assert_eq!(hp.entry.0[22..26], hp_before.entry.0[22..26]);
    assert_eq!(
        reader.file("EFI/HP/BIOS.BIN", u32::MAX).expect("read"),
        Some(pattern(2, 700))
    );
    // `.` and `..` of every copy: itself, and its parent's copy -- nought
    // for a child of the root.
    let below = reader.directory("EFI/HP").expect("read").expect("there");
    let dots = reader.entries(below).expect("read");
    assert_eq!(entry::Entry(dots[0]).first(), hp.entry.first());
    assert_eq!(entry::Entry(dots[1]).first(), efi_first(&reader));
    let up = reader.entries(efi).expect("read");
    assert_eq!(entry::Entry(up[1]).first(), 0);
    // EFI/Linux holds its entries and four clusters of noughts past them.
    let linux = reader.directory("EFI/Linux").expect("read").expect("there");
    let atomos_fat::boot::Directory::Chain(first) = linux else {
        panic!("FAT32");
    };
    let chain = reader.chain(first, 64).expect("a chain");
    assert_eq!(chain.len(), 1 + SLACK as usize);
    let entries = reader.entries(linux).expect("read");
    assert!(entries[128..].iter().all(|one| *one == [0u8; 32]));
    // The old copies' clusters lie in table block 0 beside the root, and
    // stay until a transaction empties it; nothing else is wrong.
    assert!(summary.unreleased > 0);
    assert_eq!(harmful(&base, bytes), Vec::<Finding>::new());
    // A second change that takes the first's UKI away empties the block the
    // first's copies lie in, and gives them back.
    let mut again = Transaction::open(&base, whole(bytes, 4_096)).expect("FAT32");
    again.put("EFI/Linux/atomos_3.efi", b"three").expect("put");
    assert!(again.remove(NEW_UKI).expect("removed"));
    let second = again.apply().expect("applied");
    assert!(second.released > 0, "{second:?}");
}

/// The first cluster of `EFI` as `reader` finds it.
fn efi_first(reader: &Reader<'_>) -> u32 {
    reader
        .find(reader.root(), "EFI", true)
        .expect("read")
        .expect("there")
        .entry
        .first()
}

/// Verifies: REQ-BOOT-195. Technique: partition. Oracle: specification.
#[test]
fn a_file_of_the_same_bytes_keeps_its_clusters_and_a_change_of_nothing_writes_nothing() {
    let base = laid(&esp_files(), layout(SMALL, Sector::Bytes512), &fat32(512));
    let bytes = base.bytes();
    let same = pattern(1, 1_500);
    let empty: &[u8] = &[];
    let recording = Recording::new(base.clone());
    let mut changing = Transaction::open(&recording, whole(bytes, 512)).expect("FAT32");
    changing.put("EFI/BOOT/BOOTX64.EFI", &same).expect("put");
    assert!(!changing.remove("EFI/BOOT/NONE.EFI").expect("nothing there"));
    assert!(!changing.remove("NOWHERE/NONE.EFI").expect("nothing there"));
    let planned = changing.plan().expect("planned");
    assert_eq!(planned.plan().commit, None);
    assert_eq!(planned.plan().allocated, Vec::<u32>::new());
    let summary = planned
        .write()
        .and_then(transaction::Written::verify)
        .and_then(transaction::Verified::commit)
        .and_then(transaction::Committed::release)
        .expect("applied");
    assert_eq!(summary, transaction::Summary::default());
    // Nothing written but the information sector's count and hint.
    assert!(
        recording
            .steps()
            .iter()
            .all(|step| matches!(step, Step::Settled | Step::Stored { at: 1_000, .. }))
    );
    // An empty file put where the same is: nothing; one put anew: an entry
    // of no cluster.
    let mut empties = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    empties.put("EMPTY.TXT", empty).expect("put");
    empties.apply().expect("applied");
    let reader = Reader::open(&base, 0, bytes).expect("FAT32");
    let found = reader
        .find(reader.root(), "EMPTY.TXT", false)
        .expect("read")
        .expect("there");
    assert_eq!((found.entry.first(), found.entry.size()), (0, 0));
    let mut again = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    again.put("EMPTY.TXT", empty).expect("put");
    assert_eq!(again.plan().expect("planned").plan().commit, None);
    // A file of other bytes, of the same length, is written anew.
    let mut other = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    let changed = pattern(7, 1_500);
    other.put("EFI/BOOT/BOOTX64.EFI", &changed).expect("put");
    assert_ne!(
        other.plan().expect("planned").plan().allocated,
        Vec::<u32>::new()
    );
}

/// Verifies: REQ-BOOT-195. Technique: boundary. Oracle: specification.
#[test]
fn entries_of_the_commit_directory_in_two_512_byte_blocks_are_refused_and_in_one_4096_byte_block_committed()
 {
    // The volume's label and fourteen directories before `EFI`: its short
    // entry at slot 15 of the root, the last of its first sector;
    // `LOADER`'s at 16, the first of the next.
    let mut files: Vec<(String, Vec<u8>)> = (0..14)
        .map(|index| (format!("A{index:02}/F.TXT"), b"f".to_vec()))
        .collect();
    files.push(("EFI/BOOT/BOOTX64.EFI".to_owned(), pattern(1, 100)));
    files.push(("LOADER/LOADER.CON".to_owned(), pattern(2, 10)));
    let listed: Vec<(&str, Vec<u8>)> = files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.clone()))
        .collect();
    let base = laid(&listed, gibibyte(Sector::Bytes512), &Format::ESP);
    let bytes = base.bytes();
    let reader = Reader::open(&base, 0, bytes).expect("FAT32");
    let slots: Vec<usize> = ["EFI", "LOADER"]
        .iter()
        .map(|name| {
            reader
                .find(reader.root(), name, true)
                .expect("read")
                .expect("there")
                .index
        })
        .collect();
    assert_eq!(slots, [15, 16]);
    let new = pattern(3, 50);
    for (physical, both) in [(512, false), (4_096, true)] {
        let disk = base.clone();
        let mut changing = Transaction::open(&disk, whole(bytes, physical)).expect("FAT32");
        changing.put("EFI/NEW.EFI", &new).expect("put");
        changing.put("LOADER/NEW.CON", &new).expect("put");
        match changing.plan() {
            Ok(planned) => {
                assert!(both, "{physical}");
                let commit = planned.plan().commit.clone().expect("a commit");
                assert_eq!(commit.bytes.len(), 1_024);
                planned
                    .write()
                    .and_then(transaction::Written::verify)
                    .and_then(transaction::Verified::commit)
                    .and_then(transaction::Committed::release)
                    .expect("applied");
                let after = firmware(&disk, bytes).expect("read");
                assert_eq!(after.get("LOADER/NEW.CON"), Some(&new));
            }
            Err(Error::Spread(directory)) => assert!(!both && directory.is_empty()),
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
        // One entry alone, at slot 15, in one 512-byte block.
        let mut alone = Transaction::open(&disk, whole(bytes, physical)).expect("FAT32");
        alone.put("EFI/ALONE.EFI", &new).expect("put");
        alone.apply().expect("applied");
    }
}

/// A shared ESP: another system's loader and its directories, atomos's
/// below `EFI/atomos` where `atomos` is there.
fn shared(atomos: bool, fillers: usize) -> Memory {
    let mut files: Vec<(String, Vec<u8>)> = vec![
        ("EFI/BOOT/BOOTX64.EFI".to_owned(), pattern(5, 900)),
        (
            "EFI/Microsoft/Boot/bootmgfw.efi".to_owned(),
            pattern(6, 1_200),
        ),
    ];
    files.extend((0..fillers).map(|index| (format!("EFI/F{index:02}.BIN"), b"x".to_vec())));
    if atomos {
        files.push(("EFI/atomos/atomos.efi".to_owned(), pattern(7, 600)));
    }
    let listed: Vec<(&str, Vec<u8>)> = files
        .iter()
        .map(|(path, contents)| (path.as_str(), contents.clone()))
        .collect();
    laid(&listed, gibibyte(Sector::Bytes512), &Format::ESP)
}

/// A volume's bytes from `at`, `length` of them.
fn read_at(source: &dyn Source, at: u64, length: usize) -> Vec<u8> {
    let mut read = vec![0u8; length];
    source.load(&mut read, at).expect("within");
    read
}

/// Verifies: REQ-BOOT-195, REQ-BOOT-87. Technique: scenario, boundary. Oracle: reference (the crate's reader).
#[test]
fn on_another_system_s_esp_atomos_s_directory_is_copied_and_its_entry_in_the_foreign_parent_commits()
 {
    let scoped = |bytes, physical| Volume {
        at: 0,
        bytes,
        physical,
        scope: "EFI/atomos",
    };
    let disk = shared(false, 0);
    let bytes = disk.bytes();
    let root_at = Reader::open(&disk, 0, bytes)
        .expect("FAT32")
        .geometry()
        .cluster_at(2);
    let root = read_at(&disk, root_at, 4_096);
    let uki = pattern(8, 5_000);
    let mut changing = Transaction::open(&disk, scoped(bytes, 512)).expect("FAT32");
    changing.put("EFI/atomos/atomos.efi", &uki).expect("put");
    changing.apply().expect("applied");
    let mut again = Transaction::open(&disk, scoped(bytes, 512)).expect("FAT32");
    again.put("EFI/atomos/second.efi", b"2").expect("put");
    // Nothing given back on another system's ESP, and said: the old copy
    // of atomos's directory stays in use.
    let summary = again.apply().expect("applied");
    assert!(
        summary.shared && summary.released == 0 && summary.unreleased > 0,
        "{summary:?}"
    );
    // The root as it was, the other system's files as they were.
    assert_eq!(read_at(&disk, root_at, 4_096), root);
    let tree = firmware(&disk, bytes).expect("read");
    assert_eq!(tree.get("EFI/atomos/atomos.efi"), Some(&uki));
    assert_eq!(
        tree.get("EFI/Microsoft/Boot/bootmgfw.efi"),
        Some(&pattern(6, 1_200))
    );
    assert_eq!(harmful(&disk, bytes), Vec::<Finding>::new());
    // Nothing outside the scope, nor the scope itself as a file.
    let mut outside = Transaction::open(&disk, scoped(bytes, 512)).expect("FAT32");
    for path in ["EFI/BOOT/BOOTX64.EFI", "EFI/atomos", "loader.conf"] {
        assert!(
            matches!(outside.put(path, b"x"), Err(Error::Outside { .. })),
            "{path}"
        );
    }
    assert!(matches!(
        outside.remove("EFI/BOOT/BOOTX64.EFI"),
        Err(Error::Outside { .. })
    ));
    assert!(matches!(
        outside.rename("EFI/atomos/atomos.efi", "EFI/BOOT/BOOTX64.EFI"),
        Err(Error::Outside { .. })
    ));
    // Ten files of the other system's in `EFI` beside its dots, `BOOT` and
    // `Microsoft`'s two entries: its end at slot 15, where a name of two
    // entries would end in the next 512-byte block.
    for (physical, fits) in [(512, false), (4_096, true)] {
        let full = shared(false, 10);
        let mut first = Transaction::open(&full, scoped(bytes, physical)).expect("FAT32");
        first.put("EFI/atomos/atomos.efi", b"1").expect("put");
        match first.apply() {
            Ok(_) => assert!(fits),
            Err(Error::Spread(directory)) => assert!(!fits && directory == "EFI", "{directory}"),
            Err(error) => panic!("{}", atomos_error::said(&error)),
        }
    }
    // A scope whose parent is no directory, or none.
    let refused = |scope: &'static str| {
        Transaction::open(
            &disk,
            Volume {
                scope,
                ..whole(bytes, 512)
            },
        )
        .expect_err("refused")
    };
    assert!(
        matches!(refused("EFI/BOOT/BOOTX64.EFI/x"), Error::NotADirectory(path) if path == "EFI/BOOT/BOOTX64.EFI")
    );
    assert!(matches!(refused("NONE/atomos"), Error::Missing(path) if path == "NONE"));
    // A parent whose chain runs past the volume -- atomos's `EFI`, or the
    // root of a volume atomos owns -- holds no commit.
    let reader = Reader::open(&disk, 0, bytes).expect("FAT32");
    let clusters = reader.geometry().clusters;
    for (first, scope, parent) in [(efi_first(&reader), "EFI/atomos", "EFI"), (2, "", "")] {
        let damaged = disk.clone();
        linked(&damaged, 0, first, clusters + 10);
        let volume = Volume {
            scope,
            ..whole(bytes, 512)
        };
        assert!(matches!(
            Transaction::open(&damaged, volume),
            Err(Error::Damaged { path, .. }) if path == parent
        ));
    }
}

/// Verifies: REQ-BOOT-195. Technique: boundary. Oracle: specification.
#[test]
fn a_volume_of_fat32_s_fewest_clusters_in_either_sector_takes_a_transaction() {
    // 65,525 clusters: 32 reserved sectors and two tables of 512 sectors of
    // 512 bytes, or of 64 of 4096; on disks of 512-byte and of 4096-byte
    // blocks.
    for (sectors, sector, cluster) in [
        (66_581, Sector::Bytes512, 512),
        (65_685, Sector::Bytes4096, 4_096),
    ] {
        for physical in [512u32, 4_096] {
            let base = laid(&esp_files(), layout(sectors, sector), &fat32(cluster));
            let bytes = base.bytes();
            let reader = Reader::open(&base, 0, bytes).expect("FAT32");
            assert_eq!(reader.geometry().clusters, 65_525, "{sector:?}");
            let mut changing = Transaction::open(&base, whole(bytes, physical)).expect("FAT32");
            changing.put(NEW_UKI, b"uki").expect("put");
            let planned = changing.plan().expect("planned");
            // The commit is the root's one entry that changes: its sector,
            // or its physical block where a sector is larger.
            let commit = planned.plan().commit.clone().expect("a commit");
            let length = commit.bytes.len() as u64;
            let block = u64::from(physical);
            assert_eq!(
                length,
                u64::from(physical.min(cluster)),
                "{sector:?} {physical}"
            );
            assert_eq!(commit.at / block, (commit.at + length - 1) / block);
            planned
                .write()
                .and_then(transaction::Written::verify)
                .and_then(transaction::Verified::commit)
                .and_then(transaction::Committed::release)
                .expect("applied");
            assert_eq!(
                firmware(&base, bytes).expect("read").get(NEW_UKI),
                Some(&b"uki".to_vec())
            );
        }
    }
}

/// `memory`'s table entry of `cluster`, in `copy`, set to `value`.
fn linked(memory: &Memory, copy: u32, cluster: u32, value: u32) {
    let reader = Reader::open(memory, 0, memory.bytes()).expect("FAT32");
    let geometry = *reader.geometry();
    let at = geometry.table_at + u64::from(copy) * geometry.table_bytes() + u64::from(cluster) * 4;
    memory.store(&value.to_le_bytes(), at).expect("within");
}

/// Verifies: REQ-BOOT-195. Technique: boundary. Oracle: specification.
#[test]
fn a_full_volume_says_what_holds_it_and_its_last_free_table_block_is_taken_to_the_cluster() {
    // A small volume: every table block of 1024 entries but one holds a
    // cluster in use that nothing reaches.
    let base = laid(&esp_files(), layout(SMALL, Sector::Bytes512), &fat32(512));
    let bytes = base.bytes();
    let clusters = Reader::open(&base, 0, bytes)
        .expect("FAT32")
        .geometry()
        .clusters;
    let free_block = 5u32;
    let mut lost = 0;
    for block in 1..=(clusters + 2) / 1_024 {
        if block != free_block && block * 1_024 < clusters + 2 {
            linked(&base, 0, block * 1_024, Kind::Fat32.end());
            lost += 1;
        }
    }
    let wanted = |count: u32| vec![7u8; count as usize * 512];
    let asked = wanted(2_000);
    let mut changing = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    changing.put("BIG.BIN", &asked).expect("put");
    let Err(Error::Room {
        wanted: needs,
        free,
        holders,
    }) = changing.plan()
    else {
        panic!("room");
    };
    // The free block's clusters whose entries in the second copy -- laid
    // 1536 bytes off the first's blocks -- lie in a free block too.
    assert_eq!(needs, 2_000);
    assert!(free > 0 && free <= 1_024, "{free}");
    assert_eq!(holders.lost, lost);
    assert!(holders.tree > 0 && holders.beside > 0, "{holders:?}");
    assert_eq!(holders.largest[0], (OLD_UKI.0.to_owned(), 4));
    let said = Error::Room {
        wanted: needs,
        free,
        holders,
    }
    .to_string();
    assert!(
        said.contains("the largest files: EFI/Linux/atomos_1.efi 4"),
        "{said}"
    );
    // Exactly those clusters fit, in that block, and one more does not.
    let more = wanted(free + 1);
    let mut over = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    over.put("BIG.BIN", &more).expect("put");
    assert!(matches!(over.plan(), Err(Error::Room { .. })));
    let exact = wanted(free);
    let mut filling = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    filling.put("BIG.BIN", &exact).expect("put");
    let planned = filling.plan().expect("planned");
    assert!(
        planned
            .plan()
            .allocated
            .iter()
            .all(|cluster| cluster / 1_024 == free_block)
    );
    planned
        .write()
        .and_then(transaction::Written::verify)
        .and_then(transaction::Verified::commit)
        .and_then(transaction::Committed::release)
        .expect("applied");
    assert_eq!(
        firmware(&base, bytes).expect("read").get("BIG.BIN"),
        Some(&exact)
    );
    // A volume that holds nothing says no file.
    let empty = laid(&[], layout(SMALL, Sector::Bytes512), &fat32(512));
    let big = wanted(clusters + 1);
    let mut none = Transaction::open(&empty, whole(bytes, 512)).expect("FAT32");
    none.put("BIG.BIN", &big).expect("put");
    let Err(refused) = none.plan() else {
        panic!("room");
    };
    let said = atomos_error::said(&refused);
    assert!(!said.contains("largest"), "{said}");
}

/// Verifies: REQ-BOOT-195. Technique: partition. Oracle: reference (the crate's reader).
#[test]
fn a_rename_keeps_the_clusters_and_replaces_what_is_at_its_target() {
    let base = laid(&esp_files(), layout(SMALL, Sector::Bytes512), &fat32(512));
    let bytes = base.bytes();
    let mut old = firmware(&base, bytes).expect("read");
    let uki = pattern(9, 900);
    let mut changing = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    // Onto a file there, across directories; a file put in this
    // transaction renamed; a name of the root's renamed in it.
    changing
        .rename("loader/random-seed", "EFI/BOOT/BOOTX64.EFI")
        .expect("renamed");
    changing.put(NEW_UKI, &uki).expect("put");
    changing
        .rename(NEW_UKI, "EFI/Linux/ATOMOS_2.EFI")
        .expect("renamed");
    // Directories spelled in another case are the volume's own.
    changing.put("efi/LINUX/Other.efi", b"other").expect("put");
    changing.put("ROOT.TXT", b"root").expect("put");
    changing
        .rename("ROOT.TXT", "renamed-root.txt")
        .expect("renamed");
    changing
        .rename("renamed-root.txt", "loader/root.txt")
        .expect("renamed");
    changing.apply().expect("applied");
    let seed = old.remove("loader/random-seed").expect("there");
    old.insert("EFI/BOOT/BOOTX64.EFI".to_owned(), seed);
    old.insert("EFI/Linux/ATOMOS_2.EFI".to_owned(), uki);
    old.insert("loader/root.txt".to_owned(), b"root".to_vec());
    old.insert("EFI/Linux/Other.efi".to_owned(), b"other".to_vec());
    assert_eq!(firmware(&base, bytes), Ok(old));
    assert_eq!(harmful(&base, bytes), Vec::<Finding>::new());
    // What a rename cannot do.
    let mut refused = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    for (from, to) in [
        ("NONE/FILE", "X"),
        ("EFI/NONE", "X"),
        ("EFI/BOOT", "X"),
        ("loader/loader.conf", "EFI/BOOT"),
    ] {
        let error = refused.rename(from, to).expect_err("refused");
        assert!(
            matches!(error, Error::Missing(_) | Error::NotAFile(_)),
            "{from} {to}: {}",
            atomos_error::said(&error)
        );
    }
}

/// Verifies: REQ-BOOT-195. Technique: partition. Oracle: specification.
#[test]
fn what_a_transaction_does_not_change_is_refused_before_anything_is_written() {
    let base = laid(&esp_files(), layout(SMALL, Sector::Bytes512), &fat32(512));
    let bytes = base.bytes();
    for physical in [0, 256, 1_000] {
        assert!(matches!(
            Transaction::open(&base, whole(bytes, physical)),
            Err(Error::Physical(_))
        ));
    }
    let unsigned = base.clone();
    unsigned.store(&[0; 2], 510).expect("within");
    assert!(matches!(
        Transaction::open(&unsigned, whole(bytes, 512)),
        Err(Error::Unusable(_))
    ));
    let one_table = base.clone();
    one_table.store(&[0x80], 40).expect("within");
    assert!(matches!(
        Transaction::open(&one_table, whole(bytes, 512)),
        Err(Error::Unmirrored(0))
    ));
    let opened = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    assert!(format!("{opened:?}").starts_with("Transaction"));
    // Opened in fewer bytes than its tables take: nothing past them read.
    let geometry = *Reader::open(&base, 0, bytes).expect("FAT32").geometry();
    let short = Volume {
        bytes: geometry.data_at - 1,
        ..whole(bytes, 512)
    };
    assert!(matches!(
        Transaction::open(&base, short),
        Err(Error::Tables(at)) if at == geometry.data_at
    ));
    let fat16 = laid(
        &esp_files(),
        layout(SMALL, Sector::Bytes512),
        &Format {
            kind: Some(Kind::Fat16),
            ..fat32(2_048)
        },
    );
    let refused = Transaction::open(&fat16, whole(bytes, 512)).expect_err("FAT16");
    let said = atomos_error::said(&refused);
    assert!(said.contains("FAT16"), "{said}");
    let mut changing = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    assert!(matches!(
        changing.put("EFI/two words", b"x"),
        Err(Error::Name(_))
    ));
    assert!(matches!(changing.put("", b"x"), Err(Error::Outside { .. })));
    assert!(matches!(
        changing.put("EFI/BOOT/BOOTX64.EFI/BELOW", b"x"),
        Err(Error::NotADirectory(_))
    ));
    assert!(matches!(
        changing.put("EFI/BOOT", b"x"),
        Err(Error::NotAFile(_))
    ));
    assert!(matches!(changing.remove("EFI"), Err(Error::NotAFile(_))));
    assert!(matches!(
        changing.rename("EFI/BOOT/BOOTX64.EFI", "EFI/BOOT"),
        Err(Error::NotAFile(_))
    ));
    // Each refusal left the transaction as it was: nothing to write.
    let planned = changing.plan().expect("planned");
    assert_eq!(planned.plan().commit, None);
    assert_eq!(planned.plan().allocated, Vec::<u32>::new());
}

/// Verifies: REQ-BOOT-195. Technique: boundary. Oracle: specification.
#[test]
fn a_directory_of_more_entries_than_fat_has_is_refused() {
    // 65,534 names and the two dots: one more is FAT's 65,537th entry.
    let names: Vec<String> = (0..65_534).map(|index| format!("D/F{index:05}")).collect();
    let files: Vec<(&str, Vec<u8>)> = names
        .iter()
        .map(|name| (name.as_str(), Vec::new()))
        .collect();
    let base = laid(&files, gibibyte(Sector::Bytes512), &Format::ESP);
    let mut changing = Transaction::open(&base, whole(base.bytes(), 4_096)).expect("FAT32");
    changing.put("D/ONE.MORE", b"x").expect("put");
    assert!(matches!(changing.plan(), Err(Error::Crowded(path)) if path == "D"));
}

/// The entry of `path` in `memory`'s volume, where it lies.
fn entry_at(memory: &Memory, path: &str) -> u64 {
    let reader = Reader::open(memory, 0, memory.bytes()).expect("FAT32");
    let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
    let found = reader.directory(directory).expect("read").expect("there");
    let listed = reader
        .find(found, name, true)
        .expect("read")
        .or_else(|| reader.find(found, name, false).expect("read"))
        .expect("there");
    let atomos_fat::boot::Directory::Chain(first) = found else {
        panic!("FAT32");
    };
    let chain = reader.chain(first, 1 << 16).expect("a chain");
    let per = usize::try_from(reader.geometry().cluster / 32).expect("small");
    reader.geometry().cluster_at(chain[listed.index / per]) + (listed.index % per) as u64 * 32
}

/// Verifies: REQ-BOOT-195. Technique: fault-injection. Oracle: specification.
#[test]
fn a_damaged_directory_on_the_way_is_refused_and_leaves_the_transaction_as_it_was() {
    let base = laid(&esp_files(), layout(SMALL, Sector::Bytes512), &fat32(512));
    let bytes = base.bytes();
    let reader = Reader::open(&base, 0, bytes).expect("FAT32");
    let clusters = reader.geometry().clusters;
    let first_of = |path: &str| {
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        let found = reader.directory(directory).expect("read").expect("there");
        reader
            .find(found, name, true)
            .expect("read")
            .expect("there")
            .entry
            .first()
    };
    let (boot, hp) = (first_of("EFI/BOOT"), first_of("EFI/HP"));
    let point = |memory: &Memory, path: &str, cluster: u32| {
        let at = entry_at(memory, path);
        let mut short = [0u8; 32];
        memory.load(&mut short, at).expect("within");
        entry::pointed(&mut short, cluster);
        memory.store(&short, at).expect("within");
    };
    // EFI/HP's chain running past the volume, of more clusters than a
    // directory has, and of none.
    let outside = base.clone();
    linked(&outside, 0, hp, clusters + 10);
    let long = base.clone();
    let start = 30_000;
    linked(&long, 0, hp, start);
    for cluster in start..start + 4_200 {
        linked(&long, 0, cluster, cluster + 1);
    }
    let nowhere = base.clone();
    point(&nowhere, "EFI/HP", 0);
    for (name, damaged) in [("outside", outside), ("long", long), ("nowhere", nowhere)] {
        let mut changing = Transaction::open(&damaged, whole(bytes, 512)).expect("FAT32");
        let error = changing.put(NEW_UKI, b"uki").expect_err(name);
        assert!(
            matches!(error, Error::Damaged { .. }),
            "{name}: {}",
            atomos_error::said(&error)
        );
        // The rest of the volume is changed as asked.
        changing.put("loader/new.conf", b"new").expect("put");
        changing.apply().expect(name);
        let reader = Reader::open(&damaged, 0, bytes).expect("FAT32");
        assert_eq!(
            reader.file("loader/new.conf", 16).expect("read"),
            Some(b"new".to_vec()),
            "{name}"
        );
    }
    // EFI/HP pointing at EFI/BOOT, reached from two entries; its chain run
    // into BOOT's; the root itself looped: no transaction.
    let twice = base.clone();
    point(&twice, "EFI/HP", boot);
    let crossed = base.clone();
    linked(&crossed, 0, hp, boot);
    let looped = base.clone();
    linked(&looped, 0, 2, 2);
    for damaged in [twice, crossed, looped] {
        assert!(matches!(
            Transaction::open(&damaged, whole(bytes, 512)),
            Err(Error::Damaged { .. })
        ));
    }
}

/// Verifies: REQ-BOOT-195. Technique: fault-injection, partition. Oracle: specification.
#[test]
fn a_file_s_chain_is_held_to_its_end_mark_and_a_chain_run_into_another_refuses_the_transaction() {
    // A cluster in use that nothing reaches, in a table block of its own.
    const LOST: u32 = 5_000;
    let base = laid(&esp_files(), layout(SMALL, Sector::Bytes512), &fat32(512));
    let bytes = base.bytes();
    for copy in 0..2 {
        linked(&base, copy, LOST, Kind::Fat32.end());
    }
    let reader = Reader::open(&base, 0, bytes).expect("FAT32");
    let first_of = |path: &str, directory: bool| {
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let found = reader.directory(parent).expect("read").expect("there");
        reader
            .find(found, name, directory)
            .expect("read")
            .expect("there")
            .entry
            .first()
    };
    let (boot, hp) = (first_of("EFI/BOOT", true), first_of("EFI/HP", true));
    let loader = reader
        .chain(first_of("EFI/BOOT/BOOTX64.EFI", false), 3)
        .expect("a chain");
    let seed = first_of("loader/random-seed", false);
    let last = *loader.last().expect("three clusters");
    // A chain run into another's, or into itself: what the walk reaches
    // there cannot be told from what it does not, and nothing is changed.
    let crossed = base.clone();
    linked(&crossed, 0, hp, boot);
    let into_a_file = base.clone();
    linked(&into_a_file, 0, last, seed);
    let looped = base.clone();
    linked(&looped, 0, last, loader[0]);
    for (name, damaged, paths) in [
        ("crossed", crossed, &["EFI/BOOT", "EFI/HP"][..]),
        (
            "into a file",
            into_a_file,
            &["EFI/BOOT/BOOTX64.EFI", "loader/random-seed"][..],
        ),
        ("looped", looped, &["EFI/BOOT/BOOTX64.EFI"][..]),
    ] {
        let refused = Transaction::open(&damaged, whole(bytes, 512)).expect_err(name);
        assert!(
            matches!(&refused, Error::Damaged { path, .. } if paths.contains(&path.as_str())),
            "{name}: {}",
            atomos_error::said(&refused)
        );
    }
    // The loader's three clusters under a size of two, and of four; the
    // random seed's cluster under a size of nothing: every cluster of each
    // chain to its end mark held, the lost one given back.
    let past = base.clone();
    sized(&past, "EFI/BOOT/BOOTX64.EFI", 1_000);
    let short = base.clone();
    sized(&short, "EFI/BOOT/BOOTX64.EFI", 2_000);
    let empty = base.clone();
    sized(&empty, "loader/random-seed", 0);
    // The loader's first thousand bytes put again where its size says a
    // thousand: the same bytes, kept with their clusters.
    let loader_bytes = pattern(1, 1_500);
    let mut same = Transaction::open(&past, whole(bytes, 512)).expect("FAT32");
    same.put("EFI/BOOT/BOOTX64.EFI", &loader_bytes[..1_000])
        .expect("put");
    let planned = same.plan().expect("planned");
    assert_eq!(planned.plan().commit, None);
    for (name, damaged) in [("past", past), ("short", short), ("empty", empty)] {
        let read = |path: &str| {
            Reader::open(&damaged, 0, bytes)
                .expect("FAT32")
                .file(path, u32::MAX)
                .ok()
        };
        let before = (read("EFI/BOOT/BOOTX64.EFI"), read("loader/random-seed"));
        let mut changing = Transaction::open(&damaged, whole(bytes, 512)).expect("FAT32");
        changing.put("loader/new.conf", b"new").expect("put");
        let summary = changing.apply().expect(name);
        assert!(summary.released > 0 && !summary.shared, "{name}");
        let tables = tables(&damaged);
        assert!(tables.iter().all(|copy| copy[LOST as usize] == 0), "{name}");
        for cluster in loader.iter().chain([&seed]) {
            assert!(
                tables.iter().all(|copy| copy[*cluster as usize] != 0),
                "{name}: {cluster}"
            );
        }
        assert_eq!(
            (read("EFI/BOOT/BOOTX64.EFI"), read("loader/random-seed")),
            before,
            "{name}"
        );
        assert_eq!(
            read("loader/new.conf"),
            Some(Some(b"new".to_vec())),
            "{name}"
        );
    }
}

/// The size `memory`'s entry of the file at `path` says, set to `size`.
fn sized(memory: &Memory, path: &str, size: u32) {
    let at = entry_at(memory, path);
    let mut short = [0u8; 32];
    memory.load(&mut short, at).expect("within");
    short[28..].copy_from_slice(&size.to_le_bytes());
    memory.store(&short, at).expect("within");
}

/// Verifies: REQ-BOOT-195. Technique: boundary, scenario. Oracle: reference (the crate's reader and check).
#[test]
fn the_root_s_own_entries_given_back_take_a_new_one_and_those_past_its_end_stay_unread() {
    let mut files = esp_files();
    files.push(("ROOT.TXT", b"root".to_vec()));
    files.push(("ROOT2.TXT", b"two".to_vec()));
    let base = laid(&files, layout(SMALL, Sector::Bytes512), &fat32(512));
    let bytes = base.bytes();
    let mut old = firmware(&base, bytes).expect("read");
    // A file of the root moved below, another taken away: their entries
    // given back, and the next new one of the root put in the first.
    let mut changing = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    changing
        .rename("ROOT.TXT", "loader/moved.txt")
        .expect("renamed");
    assert!(changing.remove("ROOT2.TXT").expect("removed"));
    changing.put("NEW.TXT", b"new").expect("put");
    changing.apply().expect("applied");
    let moved = old.remove("ROOT.TXT").expect("there");
    old.insert("loader/moved.txt".to_owned(), moved);
    old.remove("ROOT2.TXT");
    old.insert("NEW.TXT".to_owned(), b"new".to_vec());
    assert_eq!(firmware(&base, bytes), Ok(old.clone()));
    assert_eq!(harmful(&base, bytes), Vec::<Finding>::new());
    let reader = Reader::open(&base, 0, bytes).expect("FAT32");
    let root = reader.directory("").expect("read").expect("there");
    let entries = reader.entries(root).expect("read");
    let new = entries
        .iter()
        .position(|one| one[..11] == *b"NEW     TXT")
        .expect("there");
    assert!(entries[new + 1..].iter().any(|one| one[0] == 0xE5));
    // A stale entry past the end mark: the run put at the end ends the
    // directory again before it, in the same block.
    let end = entries.iter().position(|one| one[0] == 0).expect("an end");
    let mut stale = [0u8; 32];
    stale[..11].copy_from_slice(b"STALE   TXT");
    stale[11] = 0x20;
    let geometry = *reader.geometry();
    let root_at = geometry.cluster_at(2);
    base.store(&stale, root_at + (end as u64 + 1) * 32)
        .expect("within");
    assert_eq!(firmware(&base, bytes), Ok(old.clone()));
    // The first new entry takes the one given back, the second the end.
    let mut after = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
    after.put("LAST.TXT", b"last").expect("put");
    after.put("LAST2.TXT", b"last2").expect("put");
    after.apply().expect("applied");
    old.insert("LAST.TXT".to_owned(), b"last".to_vec());
    old.insert("LAST2.TXT".to_owned(), b"last2".to_vec());
    assert_eq!(firmware(&base, bytes), Ok(old));
    assert_eq!(read_at(&base, root_at + (end as u64 + 1) * 32, 1), [0]);
}

/// Verifies: REQ-BOOT-195. Technique: boundary. Oracle: specification.
#[test]
fn a_volume_opened_short_a_file_short_of_its_chain_and_an_information_sector_unread_take_a_transaction()
 {
    let base = laid(&esp_files(), layout(SMALL, Sector::Bytes512), &fat32(512));
    let bytes = base.bytes();
    let clusters = Reader::open(&base, 0, bytes)
        .expect("FAT32")
        .geometry()
        .clusters;
    // A cluster in use past the bytes the volume is opened in: held by
    // neither the walk nor the allocator.
    let short = base.clone();
    for copy in 0..2 {
        linked(&short, copy, clusters + 1, Kind::Fat32.end());
    }
    let opened = Volume {
        bytes: bytes - (1 << 20),
        ..whole(bytes, 512)
    };
    let mut changing = Transaction::open(&short, opened).expect("FAT32");
    changing.put(NEW_UKI, b"uki").expect("put");
    changing.apply().expect("applied");
    assert_eq!(
        firmware(&short, bytes).expect("read").get(NEW_UKI),
        Some(&b"uki".to_vec())
    );
    // A file whose size asks a cluster more than its chain has: its bytes
    // put again are written anew.
    let cut = base.clone();
    sized(&cut, "EFI/BOOT/BOOTX64.EFI", 2_000);
    let loader = pattern(1, 2_000);
    let mut again = Transaction::open(&cut, whole(bytes, 512)).expect("FAT32");
    again.put("EFI/BOOT/BOOTX64.EFI", &loader).expect("put");
    assert!(again.apply().expect("applied").allocated > 0);
    assert_eq!(
        firmware(&cut, bytes)
            .expect("read")
            .get("EFI/BOOT/BOOTX64.EFI"),
        Some(&loader)
    );
    // No information sector named, and one unsigned: left as they are.
    let unnamed = base.clone();
    unnamed.store(&[0, 0], 48).expect("within");
    let unsigned = base.clone();
    unsigned.store(b"XXXX", 512).expect("within");
    for volume in [unnamed, unsigned] {
        let information = read_at(&volume, 512, 512);
        let mut changing = Transaction::open(&volume, whole(bytes, 512)).expect("FAT32");
        changing.put(NEW_UKI, b"uki").expect("put");
        changing.apply().expect("applied");
        assert_eq!(read_at(&volume, 512, 512), information);
    }
}

/// A disk that fails every operation after `left` more.
struct Failing<'m> {
    medium: &'m dyn Medium,
    left: Cell<usize>,
}

impl Failing<'_> {
    /// One operation more, or the disk's failure.
    fn ticked(&self) -> Result<(), std::io::Error> {
        let left = self.left.get();
        if left == 0 {
            return Err(std::io::Error::other("the disk failed"));
        }
        self.left.set(left - 1);
        Ok(())
    }
}

impl Source for Failing<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.ticked()?;
        self.medium.load(bytes, at)
    }
}

impl Medium for Failing<'_> {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.ticked()?;
        self.medium.store(bytes, at)
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        self.ticked()?;
        self.medium.settled()
    }
}

/// Verifies: REQ-BOOT-195. Technique: fault-injection. Oracle: specification.
#[test]
fn a_disk_that_fails_at_any_operation_is_said_and_leaves_the_old_tree_or_the_new() {
    let base = laid(&esp_files(), layout(SMALL, Sector::Bytes512), &fat32(512));
    let bytes = base.bytes();
    let old = firmware(&base, bytes).expect("read");
    let (uki, same_length) = (pattern(9, 1_000), pattern(10, 1_500));
    let mut failures = 0;
    for left in 0.. {
        let disk = base.clone();
        let failing = Failing {
            medium: &disk,
            left: Cell::new(left),
        };
        let applied = Transaction::open(&failing, whole(bytes, 512)).and_then(|mut changing| {
            changing.put("EFI/BOOT/BOOTX64.EFI", &same_length)?;
            changing.put(NEW_UKI, &uki)?;
            changing.apply()
        });
        let tree = firmware(&disk, bytes).expect("read");
        match applied {
            Ok(_) => {
                assert_eq!(tree.get(NEW_UKI), Some(&uki));
                break;
            }
            Err(Error::Io(_) | Error::Unverified { .. }) => {
                failures += 1;
                assert!(tree == old || tree.get(NEW_UKI) == Some(&uki), "{left}");
            }
            Err(error) => panic!("{left}: {}", atomos_error::said(&error)),
        }
    }
    assert!(failures > 20, "{failures}");
    // The fresh volume's path, likewise: no volume, or the whole one.
    let files = [write::File {
        path: NEW_UKI,
        contents: &uki,
    }];
    for left in 0.. {
        let disk = Memory::new(bytes);
        let failing = Failing {
            medium: &disk,
            left: Cell::new(left),
        };
        let laid_out = transaction::fresh(
            &failing,
            0,
            layout(SMALL, Sector::Bytes512),
            &fat32(512),
            512,
            &files,
        );
        match laid_out {
            Ok(_) => break,
            Err(Error::Io(_)) => {
                let read = firmware(&disk, bytes);
                assert!(
                    read.is_err() || read.expect("read").get(NEW_UKI) == Some(&uki),
                    "{left}"
                );
            }
            Err(error) => panic!("{left}: {}", atomos_error::said(&error)),
        }
    }
}

/// A disk that loses one write -- says it is done and keeps nothing of it
/// -- or that answers a stretch with noughts from its second read on.
struct Lying<'m> {
    medium: &'m dyn Medium,
    /// Which write is lost, counted from nought.
    lost: Option<usize>,
    writes: Cell<usize>,
    /// The stretch read as noughts after it was read once, and how often
    /// it was read.
    fickle: Cell<Option<(u64, u64)>>,
    reads: Cell<usize>,
}

impl<'m> Lying<'m> {
    /// A disk that keeps what it is given.
    fn over(medium: &'m dyn Medium) -> Self {
        Self {
            medium,
            lost: None,
            writes: Cell::new(0),
            fickle: Cell::new(None),
            reads: Cell::new(0),
        }
    }
}

impl Source for Lying<'_> {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.medium.load(bytes, at)?;
        if let Some((from, to)) = self.fickle.get()
            && at < to
            && at + bytes.len() as u64 > from
        {
            self.reads.set(self.reads.get() + 1);
            if self.reads.get() > 1 {
                bytes.fill(0);
            }
        }
        Ok(())
    }
}

impl Medium for Lying<'_> {
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        let write = self.writes.get();
        self.writes.set(write + 1);
        if self.lost == Some(write) {
            return Ok(());
        }
        self.medium.store(bytes, at)
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        self.medium.settled()
    }
}

/// Verifies: REQ-BOOT-195. Technique: fault-injection. Oracle: specification.
#[test]
fn what_does_not_read_back_as_written_is_never_committed() {
    let base = laid(&esp_files(), layout(SMALL, Sector::Bytes512), &fat32(512));
    let bytes = base.bytes();
    let old = firmware(&base, bytes).expect("read");
    let uki = pattern(9, 1_000);
    // A write lost: what verify reads back differs.
    let disk = base.clone();
    let lying = Lying {
        lost: Some(0),
        ..Lying::over(&disk)
    };
    let mut changing = Transaction::open(&lying, whole(bytes, 512)).expect("FAT32");
    changing.put(NEW_UKI, &uki).expect("put");
    assert!(matches!(changing.apply(), Err(Error::Unequal(_))));
    assert_eq!(firmware(&disk, bytes), Ok(old.clone()));
    // A file's clusters read back once and then not: the firmware's walk
    // finds other bytes.
    let disk = base.clone();
    let lying = Lying::over(&disk);
    let mut changing = Transaction::open(&lying, whole(bytes, 512)).expect("FAT32");
    changing.put("ROOT.BIN", &uki).expect("put");
    let planned = changing.plan().expect("planned");
    let data = &planned.plan().data[0];
    lying
        .fickle
        .set(Some((data.at, data.at + data.bytes.len() as u64)));
    let written = planned.write().expect("written");
    assert!(matches!(written.verify(), Err(Error::Unverified { path, .. }) if path == "ROOT.BIN"));
    assert_eq!(firmware(&disk, bytes), Ok(old.clone()));
    // A directory the walk does not find where it was copied to: its
    // parent's entry lost after the write -- and a volume whose boot sector
    // no longer reads.
    for (broken, path) in [(entry_at(&base, "EFI"), "EFI/BOOT"), (510, "")] {
        let disk = base.clone();
        let mut changing = Transaction::open(
            &disk,
            Volume {
                scope: "EFI/BOOT",
                ..whole(bytes, 512)
            },
        )
        .expect("FAT32");
        changing.put("EFI/BOOT/NEW.EFI", &uki).expect("put");
        let written = changing
            .plan()
            .and_then(transaction::Planned::write)
            .expect("written");
        disk.store(&[0; 2], broken).expect("within");
        let refused = written.verify().expect_err("unverified");
        assert!(
            matches!(&refused, Error::Unverified { path: said, .. } if said == path),
            "{}",
            atomos_error::said(&refused)
        );
    }
    // The fresh volume's write lost: read back, and refused.
    // Its third write: the reserved sectors after the boot sector, the
    // information sector among them.
    let disk = Memory::new(bytes);
    let lying = Lying {
        lost: Some(2),
        ..Lying::over(&disk)
    };
    let files = [write::File {
        path: NEW_UKI,
        contents: &uki,
    }];
    let refused = transaction::fresh(
        &lying,
        0,
        layout(SMALL, Sector::Bytes512),
        &fat32(512),
        512,
        &files,
    );
    assert!(matches!(refused, Err(Error::Unequal(_))));
    assert!(firmware(&disk, bytes).is_err());
}

/// The files a fresh volume is laid with.
fn fresh_files() -> Vec<write::File<'static>> {
    static BOOT: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| pattern(1, 1_500));
    static UKI: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| pattern(9, 3_000));
    vec![
        write::File {
            path: "EFI/BOOT/BOOTX64.EFI",
            contents: &BOOT,
        },
        write::File {
            path: NEW_UKI,
            contents: &UKI,
        },
        write::File {
            path: "loader/loader.conf",
            contents: b"default atomos_*\n",
        },
    ]
}

/// A fresh volume laid, and what it was laid on.
struct Fresh {
    /// The disk before: 8 MiB of what another volume left.
    before: Memory,
    /// What the fresh path asked of the disk.
    steps: Vec<Step>,
    /// The disk after.
    after: Recording,
    /// The files it holds.
    expected: Files,
}

impl Fresh {
    /// The disk after.
    fn disk(&self) -> &Memory {
        self.after.disk()
    }
}

/// [`fresh_files`] laid by the fresh path in `layout` and `format` on a
/// disk of `physical`-byte blocks that held something else -- what a
/// fresh volume does not write reads as nothing of it.
fn fresh_run(layout: Layout, format: &Format, physical: u32) -> Fresh {
    let sector = u64::from(layout.sector.bytes());
    let before = Memory::new(u64::from(layout.sectors) * sector);
    before.store(&vec![0xA5; 8 << 20], 0).expect("within");
    let after = Recording::new(before.clone());
    let files = fresh_files();
    transaction::fresh(&after, 0, layout, format, physical, &files).expect("laid");
    let expected: Files = files
        .iter()
        .map(|file| (file.path.to_owned(), file.contents.to_vec()))
        .collect();
    let bytes = before.bytes();
    assert_eq!(firmware(after.disk(), bytes), Ok(expected.clone()));
    assert_eq!(harmful(after.disk(), bytes), Vec::<Finding>::new());
    Fresh {
        before,
        steps: after.steps(),
        after,
        expected,
    }
}

/// Verifies: REQ-BOOT-195. Technique: state-transition, exhaustive. Oracle: reference (the crate's reader and check).
#[test]
fn a_fresh_volume_is_laid_whole_its_boot_sectors_last_and_reads_as_none_until_then() {
    // 512-byte sectors on disks of 512-byte and of 4096-byte blocks, and
    // 4096-byte sectors.
    for (name, layout, format, physical) in [
        ("512n", layout(SMALL, Sector::Bytes512), fat32(512), 512u32),
        ("512e", layout(SMALL, Sector::Bytes512), fat32(512), 4_096),
        ("4Kn", layout(SMALL, Sector::Bytes4096), fat32(4_096), 4_096),
    ] {
        let fresh = fresh_run(layout, &format, physical);
        let (bytes, expected) = (fresh.before.bytes(), &fresh.expected);
        let reader = Reader::open(fresh.disk(), 0, bytes).expect("FAT32");
        let linux = reader.directory("EFI/Linux").expect("read").expect("there");
        let sector = u64::from(reader.geometry().sector);
        assert_eq!(
            reader.entries(linux).expect("read").len() as u64,
            (1 + u64::from(SLACK)) * u64::from(reader.geometry().cluster) / 32
        );
        // The information sector's count of free clusters and hint of the
        // next as the first copy of the table says, though the disk's block
        // holds the boot sector too.
        let tables = tables(fresh.disk());
        let free: Vec<u32> = (2..reader.geometry().within + 2)
            .filter(|cluster| tables[0][*cluster as usize] == 0)
            .collect();
        let information = read_at(fresh.disk(), sector, 512);
        assert_eq!(
            information[488..496],
            [
                u32::try_from(free.len()).expect("few").to_le_bytes(),
                free[0].to_le_bytes()
            ]
            .concat()[..],
            "{name}"
        );
        // Sectors 0 and 6 zeroed and settled first, written last, each
        // settled, and by nothing between.
        let steps = &fresh.steps;
        let backup = 6 * sector;
        let boots =
            |step: &Step| matches!(step, Step::Stored { at, .. } if *at == 0 || *at == backup);
        let zeroed = |step: &Step| matches!(step, Step::Stored { bytes, .. } if bytes.iter().all(|byte| *byte == 0));
        assert!(boots(&steps[0]) && zeroed(&steps[0]) && boots(&steps[1]) && zeroed(&steps[1]));
        assert_eq!(steps[2], Step::Settled);
        let end = steps.len();
        assert!(
            matches!(steps[end - 4], Step::Stored { at, .. } if at == backup)
                && !zeroed(&steps[end - 4])
        );
        assert!(matches!(steps[end - 2], Step::Stored { at: 0, .. }) && !zeroed(&steps[end - 2]));
        assert_eq!(
            (&steps[end - 3], &steps[end - 1]),
            (&Step::Settled, &Step::Settled)
        );
        assert!(steps[3..end - 4].iter().all(|step| !boots(step)));
        // Every cut, each with its window's subsets -- sampled where it is
        // larger than twelve blocks -- and one block of it torn: no volume
        // until the boot sector's write, the whole tree after it, through
        // either copy, and nothing the check finds harmful.
        let mut states = 0;
        let counts = crash::crashes(
            &fresh.before,
            steps,
            physical,
            sampling(true),
            |crash, laid| {
                let read = firmware(laid, bytes);
                assert!(
                    read.is_err() || read.as_ref() == Ok(expected),
                    "{name}: {read:?}"
                );
                if read.is_ok() && crash.torn.is_none() {
                    assert_eq!(second(laid, bytes).as_ref(), Ok(expected), "{name}");
                    assert_eq!(harmful(laid, bytes), Vec::<Finding>::new(), "{name}");
                }
                states += 1;
            },
        )
        .expect("enumerated");
        println!("fresh {name}: {counts:?}");
        assert_eq!(states, counts.states);
    }
    let fresh = fresh_run(layout(SMALL, Sector::Bytes512), &fat32(512), 512);
    let recording = Recording::new(fresh.before.clone());
    let files = fresh_files();
    let files = files.as_slice();
    // A layout that is no volume, and files it cannot hold.
    let tiny = layout(1_000, Sector::Bytes512);
    assert!(matches!(
        transaction::fresh(&recording, 0, tiny, &fat32(512), 512, files),
        Err(Error::Layout(_))
    ));
    let huge = vec![1u8; 40 << 20];
    let too_much = [write::File {
        path: "HUGE.BIN",
        contents: &huge,
    }];
    assert!(matches!(
        transaction::fresh(
            &recording,
            0,
            layout(SMALL, Sector::Bytes512),
            &fat32(512),
            512,
            &too_much
        ),
        Err(Error::Room { .. })
    ));
}

/// The clusters a volume's tree reaches, walked by the crate's reader:
/// every directory's chain and every file's.
fn reached(reader: &Reader<'_>) -> BTreeSet<u32> {
    let mut reached = BTreeSet::new();
    let mut waiting = vec![reader.root()];
    while let Some(directory) = waiting.pop() {
        if let atomos_fat::boot::Directory::Chain(first) = directory {
            reached.extend(reader.chain(first, 1 << 16).expect("a chain"));
        }
        for listed in reader.listed(directory).expect("read") {
            if listed.entry.dot() || listed.entry.label() {
                continue;
            }
            if listed.entry.directory() {
                waiting.push(reader.below(&listed));
            } else {
                let cluster = u64::from(reader.geometry().cluster);
                let needed = u64::from(listed.entry.size()).div_ceil(cluster);
                reached.extend(reader.chain(listed.entry.first(), needed).expect("a chain"));
            }
        }
    }
    reached
}

/// Every entry of every copy of `memory`'s table, by copy.
fn tables(memory: &Memory) -> Vec<Vec<u32>> {
    let reader = Reader::open(memory, 0, memory.bytes()).expect("FAT32");
    let geometry = *reader.geometry();
    (0..geometry.tables)
        .map(|copy| {
            let bytes = read_at(
                memory,
                geometry.table_at + u64::from(copy) * geometry.table_bytes(),
                usize::try_from(geometry.table_bytes()).expect("small"),
            );
            bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|entry| u32::from_le_bytes(*entry) & 0x0FFF_FFFF)
                .collect()
        })
        .collect()
}

/// The 4096-byte table blocks a transaction may not write on `memory`'s
/// volume, by where they start -- each that holds the entry of a cluster in
/// use or reached, or of the table's own two, or lies partly outside its
/// copy -- worked out apart from the transaction's own walk.
fn forbidden(memory: &Memory) -> (BTreeSet<u64>, Box<dyn Fn(u32) -> bool + '_>) {
    let reader = Reader::open(memory, 0, memory.bytes()).expect("FAT32");
    let geometry = *reader.geometry();
    let tables = tables(memory);
    let mut held = reached(&reader);
    for copy in &tables {
        held.extend(
            (2u32..)
                .zip(&copy[2..])
                .filter(|(_, value)| **value != 0)
                .map(|(cluster, _)| cluster),
        );
    }
    let entry = move |copy: u32, cluster: u32| {
        geometry.table_at + u64::from(copy) * geometry.table_bytes() + u64::from(cluster) * 4
    };
    let mut blocks = BTreeSet::new();
    for copy in 0..geometry.tables {
        for cluster in held.iter().copied().chain([0, 1]) {
            blocks.insert(entry(copy, cluster) / 4_096 * 4_096);
        }
    }
    let within = geometry.within;
    let whole = move |copy: u32, block: u64| {
        let start = entry(copy, 0);
        block >= start && block + 4_096 <= start + geometry.table_bytes()
    };
    let shut = blocks.clone();
    let free = move |cluster: u32| {
        cluster >= 2
            && cluster < within + 2
            && (0..geometry.tables).all(|copy| {
                let block = entry(copy, cluster) / 4_096 * 4_096;
                whole(copy, block) && !shut.contains(&block)
            })
    };
    (blocks, Box::new(free))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BOOT-195. Technique: property. Oracle: reference (the crate's reader and the table's bytes).
    #[test]
    fn every_write_before_the_commit_lies_in_table_blocks_the_old_tree_does_not_touch(
        sizes in proptest::collection::vec((0usize..4, 0usize..6, 0usize..3_000), 1..12),
        damage in proptest::collection::vec((0u32..2, 3u32..60_000, any::<bool>()), 0..40),
        change in (0usize..4, 0usize..6, 0usize..4, 1usize..9_000),
    ) {
        let paths: Vec<(String, Vec<u8>)> = sizes
            .iter()
            .map(|(directory, name, size)| (format!("D{directory}/F{name}.BIN"), pattern(5, *size)))
            .collect();
        let mut unique = BTreeMap::new();
        for (path, contents) in paths {
            unique.insert(path, contents);
        }
        let listed: Vec<(&str, Vec<u8>)> = unique.iter().map(|(path, contents)| (path.as_str(), contents.clone())).collect();
        let base = laid(&listed, layout(SMALL, Sector::Bytes512), &fat32(512));
        // Clusters in use that nothing reaches, and clusters marked bad, in
        // either copy.
        let tree = reached(&Reader::open(&base, 0, base.bytes()).expect("FAT32"));
        for (copy, cluster, bad) in &damage {
            if !tree.contains(cluster) {
                linked(&base, *copy, *cluster, if *bad { 0x0FFF_FFF7 } else { 0x0FFF_FFFF });
            }
        }
        let (blocks, free) = forbidden(&base);
        let new = pattern(6, change.3);
        let mut changing = Transaction::open(&base, whole(base.bytes(), 512)).expect("FAT32");
        let target = format!("D{}/F{}.BIN", change.0, change.1);
        match change.2 {
            0 => changing.put(&target, &new).expect("put"),
            1 => { changing.remove(&target).expect("removed"); }
            2 => {
                if unique.contains_key(&target) {
                    changing.rename(&target, "D9/RENAMED.BIN").expect("renamed");
                }
            }
            _ => changing.put("ROOT.BIN", &new).expect("put"),
        }
        let planned = changing.plan().expect("planned");
        let reader = Reader::open(&base, 0, base.bytes()).expect("FAT32");
        let geometry = *reader.geometry();
        let tables_end = geometry.table_at + u64::from(geometry.tables) * geometry.table_bytes();
        let plan = planned.plan();
        for write in plan.data.iter().chain(plan.tables.iter().flatten()) {
            let end = write.at + write.bytes.len() as u64;
            if write.at < tables_end {
                prop_assert!(write.at >= geometry.table_at && end <= tables_end, "{}", write.at);
                prop_assert!(!blocks.contains(&(write.at / 4_096 * 4_096)), "table block {}", write.at);
                prop_assert_eq!(write.bytes.len(), 4_096);
            } else {
                let first = (write.at - geometry.data_at) / 512 + 2;
                let last = (end - 1 - geometry.data_at) / 512 + 2;
                for cluster in first..=last {
                    prop_assert!(free(u32::try_from(cluster).expect("a cluster")), "cluster {}", cluster);
                }
            }
            let allocation = planned.allocation();
            prop_assert!(
                allocation.iter().any(|(at, length)| write.at >= *at && end <= at + length),
                "{} outside the allocation set", write.at
            );
        }
    }
}

proptest! {
    // Four runs of a thousand transactions each: what a property of their
    // sequence needs, at a few seconds a run.
    #![proptest_config(atomos_testkit::properties::with_cases(4))]

    /// Verifies: REQ-BOOT-195. Technique: property, state-transition. Oracle: reference (the crate's reader and the table's bytes).
    #[test]
    fn after_a_thousand_transactions_what_is_not_given_back_lies_beside_the_live_tree(
        seed in any::<u64>(),
    ) {
        let base = laid(&esp_files(), layout(SMALL, Sector::Bytes512), &fat32(512));
        let bytes = base.bytes();
        let mut model = firmware(&base, bytes).expect("read");
        let mut draw = atomos_syscall_process::random::Seeded::new(seed);
        let mut next = move |most: u64| draw.up_to(most - 1);
        for round in 0..1_000u32 {
            let ukis: Vec<String> = model.keys().filter(|path| path.starts_with("EFI/Linux/")).cloned().collect();
            let contents = pattern(round.to_le_bytes()[0], usize::try_from(next(20_000)).expect("small"));
            let mut changing = Transaction::open(&base, whole(bytes, 512)).expect("FAT32");
            let path = format!("EFI/Linux/atomos_{round}.efi");
            match (next(3), ukis.first()) {
                (0, Some(old)) if ukis.len() > 1 => {
                    changing.remove(old).expect("removed");
                    model.remove(old);
                }
                (1, Some(old)) => {
                    let renamed = format!("EFI/Linux/atomos_{round}+1-0.efi");
                    changing.rename(old, &renamed).expect("renamed");
                    let held = model.remove(old).expect("there");
                    model.insert(renamed, held);
                }
                _ => {
                    changing.put(&path, &contents).expect("put");
                    model.insert(path, contents.clone());
                }
            }
            if ukis.len() > 3 {
                changing.remove(&ukis[1]).expect("removed");
                model.remove(&ukis[1]);
            }
            changing.apply().expect("applied");
            let tree = firmware(&base, bytes);
            prop_assert_eq!(tree.as_ref(), Ok(&model));
            // Every cluster in use that the tree does not reach lies in a
            // table block, in each copy, beside one it reaches.
            let reader = Reader::open(&base, 0, bytes).expect("FAT32");
            let geometry = *reader.geometry();
            let live = reached(&reader);
            let entry = |copy: u32, cluster: u32| {
                (geometry.table_at + u64::from(copy) * geometry.table_bytes() + u64::from(cluster) * 4) / 4_096
            };
            let live_blocks: BTreeSet<(u32, u64)> = (0..2).flat_map(|copy| live.iter().map(move |cluster| (copy, entry(copy, *cluster)))).collect();
            let tables = tables(&base);
            for cluster in 2..geometry.within + 2 {
                let used = tables.iter().any(|copy| copy[cluster as usize] != 0);
                if used && !live.contains(&cluster) {
                    prop_assert!(
                        (0..2).any(|copy| live_blocks.contains(&(copy, entry(copy, cluster)))),
                        "round {}: cluster {} left in a block of no live cluster", round, cluster
                    );
                }
            }
        }
    }
}

/// A FAT32 volume of a mebibyte -- laid out as FAT32's, of 1,984 clusters of
/// 512 bytes, its root at cluster 2 and nothing in it -- which a
/// transaction changes as it changes an ESP: the fuzz target's volume.
fn mebibyte() -> Memory {
    const SECTORS: u32 = 2_048;
    let memory = Memory::new(u64::from(SECTORS) * 512);
    let mut boot = [0u8; 512];
    boot[..11].copy_from_slice(b"\xEB\x58\x90atomos  ");
    boot[11..13].copy_from_slice(&512u16.to_le_bytes());
    boot[13] = 1;
    boot[14..16].copy_from_slice(&32u16.to_le_bytes());
    boot[16] = 2;
    boot[21] = 0xF8;
    boot[32..36].copy_from_slice(&SECTORS.to_le_bytes());
    boot[36..40].copy_from_slice(&16u32.to_le_bytes());
    boot[44..48].copy_from_slice(&2u32.to_le_bytes());
    boot[48..50].copy_from_slice(&1u16.to_le_bytes());
    boot[50..52].copy_from_slice(&6u16.to_le_bytes());
    boot[66] = 0x29;
    boot[71..82].copy_from_slice(b"NO NAME    ");
    boot[82..90].copy_from_slice(b"FAT32   ");
    boot[510..].copy_from_slice(&[0x55, 0xAA]);
    for at in [0, 6 * 512] {
        memory.store(&boot, at).expect("within");
    }
    let mut information = [0u8; 512];
    information[..4].copy_from_slice(b"RRaA");
    information[484..488].copy_from_slice(b"rrAa");
    information[488..496].fill(0xFF);
    information[508..].copy_from_slice(&0xAA55_0000u32.to_le_bytes());
    memory.store(&information, 512).expect("within");
    let head: Vec<u8> = [0x0FFF_FFF8u32, 0x0FFF_FFFF, 0x0FFF_FFFF]
        .iter()
        .flat_map(|entry| entry.to_le_bytes())
        .collect();
    for copy in 0..2 {
        memory.store(&head, (32 + copy * 16) * 512).expect("within");
    }
    memory
}

/// Verifies: REQ-BOOT-195. Technique: partition. Oracle: approved.
#[test]
fn the_transaction_fuzz_target_s_seeds_are_a_tree_and_its_damage() {
    // A tree a transaction laid on the mebibyte volume, and the damage a
    // transaction meets: a file's chain run into a directory's, a
    // directory's chain looped, a lost chain, copies that differ, every
    // free cluster in use, clusters marked bad, and mirroring turned off.
    let tree = mebibyte();
    let bytes = tree.bytes();
    let (boot, uki) = (pattern(1, 700), pattern(3, 1_500));
    let mut laying = Transaction::open(&tree, whole(bytes, 512)).expect("FAT32");
    laying.put("EFI/BOOT/BOOTX64.EFI", &boot).expect("put");
    laying.put(OLD_UKI.0, &uki).expect("put");
    laying
        .put("loader/loader.conf", b"default atomos_*\n")
        .expect("put");
    laying.apply().expect("applied");
    let reader = Reader::open(&tree, 0, bytes).expect("FAT32");
    let first = |path: &str, directory: bool| {
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        let found = reader.directory(parent).expect("read").expect("there");
        reader
            .find(found, name, directory)
            .expect("read")
            .expect("there")
            .entry
            .first()
    };
    let (efi, linux, file) = (
        first("EFI", true),
        first("EFI/Linux", true),
        first(OLD_UKI.0, false),
    );
    let mut seeds: Vec<(&str, Memory)> = vec![("tree", tree.clone())];
    let crossed = tree.clone();
    linked(&crossed, 0, file, efi);
    seeds.push(("crossed", crossed));
    let looped = tree.clone();
    linked(&looped, 0, linux, linux);
    seeds.push(("directory-looped", looped));
    let lost = tree.clone();
    linked(&lost, 0, 1_900, 1_901);
    linked(&lost, 0, 1_901, Kind::Fat32.end());
    seeds.push(("lost", lost));
    let copies = tree.clone();
    linked(&copies, 1, 1_800, Kind::Fat32.end());
    seeds.push(("copies-differ", copies));
    let full = tree.clone();
    for cluster in 1_024..1_986 {
        linked(&full, 0, cluster, Kind::Fat32.end());
    }
    seeds.push(("full", full));
    let bad = tree.clone();
    for cluster in [1_500, 1_700] {
        linked(&bad, 0, cluster, 0x0FFF_FFF7);
    }
    seeds.push(("bad", bad));
    let unmirrored = tree.clone();
    unmirrored.store(&[0x81], 40).expect("within");
    seeds.push(("unmirrored", unmirrored));
    for (name, seed) in &seeds {
        let front = read_at(seed, 0, usize::try_from(bytes).expect("small"));
        let end = front
            .iter()
            .rposition(|byte| *byte != 0)
            .map_or(0, |at| at + 1);
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus/fat_transaction")
            .join(name);
        atomos_testkit::golden::held(&path, &front[..end]);
    }
}
