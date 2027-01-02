// SPDX-License-Identifier: Apache-2.0

//! `restore-rate`: how fast the machine's kept storage takes a stream in
//! and gives it back from the medium -- the floor under every restore of
//! a backup and every received stream (decision 0054; roadmap M19.4;
//! decision 0263).
//!
//! One scratch file of the harness's own, [`FILE`] in [`PLACE`]: written a
//! mebibyte at a time for `--seconds` (30) or up to `--samples` mebibytes
//! (16,384), and synced; then read back whole past the page cache
//! (`O_DIRECT`), and removed. It is written and read through the one
//! descriptor that made it, so that no file put in its name meanwhile is
//! timed in its place. Each is timed to the nanosecond, and said as the
//! time a gibibyte takes, so that runs of different lengths compare; a run
//! that wrote nothing measured nothing, and is unmet. The
//! mebibyte is drawn once from `SplitMix64` ([`SEED`]), and each of its
//! pages begins with the number of the mebibyte written: no compression
//! makes it smaller and no two pages of the file are alike, so neither
//! compression nor deduplication spares the medium a byte, and drawing
//! costs the timed writing nothing.
//!
//! What is read back past the page cache comes from the medium. ZFS
//! answers `O_DIRECT` past its ARC only from OpenZFS 2.3 on, and only
//! where Direct I/O is on: an atomos pool has it off (roadmap M19.60,
//! `zfs_dio_enabled=0`), where the read goes through the ARC and what it
//! still holds of the write is read from memory, so the claim does not yet
//! measure a pool's medium (roadmap M19.74). The claim does not ask which
//! file system answered, and the test laptop's work disk is no ZFS.
//!
//! The file never takes the room the file system needs: it is written to
//! at most what leaves [`KEPT_FREE`] of the file system free, and the claim
//! is unmet where that is less than a mebibyte. It is made only where no
//! file of its name is there -- one left by a run cut short is said, never
//! removed unseen -- and removed by its name once read, whatever the read
//! found, only while its name still holds the file it made; where it could
//! not be made, nothing is removed. Recorded, with no bound.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_quantity_notation::{ByteRate, Notation, Precision, Rounding, Share, Stored};
use atomos_syscall::fs::OFlags;
use atomos_syscall_process::Errno;
use atomos_syscall_process::random::Seeded;

use crate::command::Settings;
use crate::machine::Machine;
use crate::record::{Measure, Record, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "restore-rate";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["0054", "M19.4", "0263"];

/// Where the machine keeps what outlives a start: the test laptop's work
/// disk, and the work dataset of its pool once it has one.
pub const PLACE: &str = "/srv/work";

/// The scratch file's name in [`PLACE`].
pub const FILE: &str = ".atomos-hardware-harness-restore-rate";

/// What is written and read at a time: a mebibyte, a whole number of every
/// file system's blocks and of ZFS's records.
pub const CHUNK: usize = 1 << 20;

/// The alignment a read past the page cache asks of its buffer, and the
/// pages each mebibyte is numbered in: a page. atomos-init asks a file
/// system its alignment (`STATX_DIOALIGN`); btrfs and tmpfs of Linux 6.12
/// say none and take `O_DIRECT` still, so the claim asks nothing and keeps
/// to a page, a whole number of every logical block they ask.
pub const ALIGNMENT: usize = 4_096;

/// The share of the file system, in hundredths, the file leaves free.
pub const KEPT_FREE: u64 = 20;

/// How long the file is written, where `--seconds` does not say.
pub const SECONDS: u32 = 30;

/// The most mebibytes written, where `--samples` does not say; at least
/// one, where it says none.
pub const MEBIBYTES: u32 = 16_384;

/// The seed of the mebibyte the file is written from: any, as its bytes
/// need only be ones no compression makes smaller.
pub const SEED: u64 = 0x0a70_5d15_c0de_0001;

/// A gibibyte, in bytes.
const GIBIBYTE: u128 = 1 << 30;

/// The nanoseconds of a millisecond.
const NANOSECONDS_A_MILLISECOND: u128 = 1_000_000;

/// The nanoseconds of a second.
const NANOSECONDS_A_SECOND: u128 = 1_000_000_000;

/// The bytes the file may take: what leaves [`KEPT_FREE`] hundredths of a
/// file system of `total` bytes free, rounded up, where `available` are,
/// and at most `most`, in whole [`CHUNK`]s.
#[must_use]
pub fn room(total: u64, available: u64, most: u64) -> u64 {
    let kept = total.div_ceil(100).saturating_mul(KEPT_FREE);
    let chunk = CHUNK as u64;
    available.saturating_sub(kept).min(most) / chunk * chunk
}

/// The time `bytes` took in `taken`, as whole milliseconds a gibibyte,
/// scaled from the nanoseconds taken; nought where no byte was moved.
#[must_use]
pub fn per_gibibyte(taken: Duration, bytes: u64) -> i64 {
    if bytes == 0 {
        return 0;
    }
    i64::try_from(taken.as_nanos() * GIBIBYTE / u128::from(bytes) / NANOSECONDS_A_MILLISECOND)
        .unwrap_or(i64::MAX)
}

/// The rate of `bytes` in `taken`, in whole bytes a second, scaled from
/// the nanoseconds taken.
fn rate(taken: Duration, bytes: u64) -> u64 {
    u64::try_from(u128::from(bytes) * NANOSECONDS_A_SECOND / taken.as_nanos().max(1))
        .unwrap_or(u64::MAX)
}

/// The mebibyte the file is written from, drawn from [`SEED`].
#[must_use]
pub fn drawn() -> Vec<u8> {
    let mut stream = Seeded::new(SEED);
    (0..CHUNK / 8)
        .flat_map(|_| stream.draw().to_le_bytes())
        .collect()
}

/// `block` numbered as the file's mebibyte `number`: the number at the
/// head of each of its pages.
pub fn numbered(block: &mut [u8], number: u64) {
    for page in block.as_chunks_mut::<ALIGNMENT>().0 {
        page[..8].copy_from_slice(&number.to_le_bytes());
    }
}

/// What a measurement came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timed {
    /// The bytes written and read back.
    pub bytes: u64,
    /// The writing, synced.
    pub written: Duration,
    /// The reading.
    pub read: Duration,
}

atomos_error::error! {
    /// Why the file was not measured.
    #[derive(Debug)]
    pub enum Fault {
        /// The file could not be made new.
        #[error("the file could not be made")]
        Made(#[source] std::io::Error),
        /// The file could not be written or synced.
        #[error("the file could not be written")]
        Written(#[source] std::io::Error),
        /// It could not be read past the page cache: the file system takes no
        /// `O_DIRECT`, and what it gave back would be the memory's.
        #[error("the file system reads nothing past its cache (O_DIRECT)")]
        Direct(#[source] Errno),
        /// It could not be read back whole.
        #[error("the file could not be read back whole")]
        Read(#[source] std::io::Error),
    }
}

/// The file at `path` made new, to be written and read back through this
/// one descriptor, and by the claim's account alone: never one there
/// before, and never a link followed.
///
/// # Errors
///
/// [`Fault::Made`] where it is there, or cannot be made.
pub fn made(path: &Path) -> Result<File, Fault> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(Fault::Made)
}

/// The `file` the claim made written to at most `bound` bytes for at most
/// `limit`, synced, and read back from its start past the page cache --
/// `O_DIRECT` set on the descriptor that wrote it, never a file opened
/// again by its name.
///
/// # Errors
///
/// [`Fault`] at the step that failed.
pub fn timed(file: &mut File, bound: u64, limit: Duration) -> Result<Timed, Fault> {
    let mut block = drawn();
    let started = Instant::now();
    let mut bytes = 0_u64;
    while bytes < bound && started.elapsed() < limit {
        numbered(&mut block, bytes / CHUNK as u64);
        file.write_all(&block).map_err(Fault::Written)?;
        bytes += CHUNK as u64;
    }
    file.sync_all().map_err(Fault::Written)?;
    let written = started.elapsed();
    let flags = atomos_syscall::fs::fcntl_getfl(&*file).map_err(Fault::Direct)?;
    atomos_syscall::fs::fcntl_setfl(&*file, flags | OFlags::DIRECT).map_err(Fault::Direct)?;
    file.seek(SeekFrom::Start(0)).map_err(Fault::Read)?;
    let mut buffer = vec![0_u8; CHUNK + ALIGNMENT];
    let skip = buffer.as_ptr().align_offset(ALIGNMENT);
    let aligned = &mut buffer[skip..skip + CHUNK];
    let started = Instant::now();
    let mut back = 0_u64;
    loop {
        let read = file.read(aligned).map_err(Fault::Read)?;
        if read == 0 {
            break;
        }
        back += read as u64;
    }
    whole(back, bytes)?;
    Ok(Timed {
        bytes,
        written,
        read: started.elapsed(),
    })
}

/// That `back` bytes read are the `bytes` written.
///
/// # Errors
///
/// [`Fault::Read`] where they are not.
pub fn whole(back: u64, bytes: u64) -> Result<(), Fault> {
    if back == bytes {
        return Ok(());
    }
    Err(Fault::Read(std::io::Error::other(format!(
        "{back} bytes came back of the {bytes} written"
    ))))
}

/// What a removal of the file at `path` said, where it failed.
#[must_use]
pub fn unremoved(path: &Path, removed: Result<(), std::io::Error>) -> Option<String> {
    removed.err().map(|error| {
        format!(
            "{} was not removed, and is to be removed by its name: {}",
            path.display(),
            atomos_error::said(&error)
        )
    })
}

/// The file at `path` removed by its name where the name still holds
/// `file`, the one the claim made; what kept it, where it was not.
#[must_use]
pub fn removed(path: &Path, file: &File) -> Option<String> {
    let identity = |metadata: std::fs::Metadata| (metadata.dev(), metadata.ino());
    let made = file.metadata().ok().map(identity);
    if made.is_some() && path.symlink_metadata().ok().map(identity) == made {
        return unremoved(path, std::fs::remove_file(path));
    }
    Some(format!(
        "{} no longer holds the file the claim made, and nothing was removed: look at what is \
         there before removing it",
        path.display()
    ))
}

/// The claim's record of `verdict`, `measures` and `evidence`.
fn record(verdict: Verdict, measures: Vec<Measure>, evidence: Vec<String>) -> Record {
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures,
        evidence,
    }
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    let place = machine.path(PLACE);
    match atomos_syscall::fs::statvfs(place.as_path()) {
        Ok(space) => measured(
            &place.join(FILE),
            space.f_blocks.saturating_mul(space.f_frsize),
            space.f_bavail.saturating_mul(space.f_frsize),
            settings,
        ),
        Err(error) => record(
            Verdict::Unmet,
            Vec::new(),
            vec![format!(
                "{PLACE} is not there to write to: {}",
                atomos_error::said(&error)
            )],
        ),
    }
}

/// The file at `path` measured, on a file system of `total` bytes of which
/// `available` are free.
#[must_use]
pub fn measured(path: &Path, total: u64, available: u64, settings: &Settings) -> Record {
    // What is free rounded down: never more room than there is.
    let mut evidence = vec![format!(
        "{PLACE}: {} free of {}; {} is kept free",
        Stored(available).written_rounded(Rounding::Down, &Notation::ENGLISH),
        Stored(total).written_rounded(Rounding::Down, &Notation::ENGLISH),
        Share::of(KEPT_FREE, 100, Precision::Whole).written(&Notation::ENGLISH)
    )];
    if path.symlink_metadata().is_ok() {
        evidence.push(format!(
            "{} is there already, left by a run cut short: remove it by its name, and ask again",
            path.display()
        ));
        return record(Verdict::Unmet, Vec::new(), evidence);
    }
    let most = u64::from(settings.samples.unwrap_or(MEBIBYTES).max(1)) * CHUNK as u64;
    let bound = room(total, available, most);
    if bound == 0 {
        evidence.push("no mebibyte can be written without taking what is kept free".to_owned());
        return record(Verdict::Unmet, Vec::new(), evidence);
    }
    let mut file = match made(path) {
        Ok(file) => file,
        Err(fault) => return judged(Err(fault), evidence),
    };
    let limit = Duration::from_secs(u64::from(settings.seconds.unwrap_or(SECONDS)));
    let outcome = timed(&mut file, bound, limit);
    evidence.extend(removed(path, &file));
    judged(outcome, evidence)
}

/// The record of what `outcome` came to, after `evidence`: the file's
/// rates where it was measured, and why not where it was not -- a run that
/// wrote nothing is unmet, the file system that reads nothing past its
/// cache measured nothing of the medium, and any other fault fails the
/// claim.
#[must_use]
pub fn judged(outcome: Result<Timed, Fault>, mut evidence: Vec<String>) -> Record {
    match outcome {
        Ok(timed) if timed.bytes == 0 => {
            evidence.push(
                "no mebibyte was written in the time given: ask with --seconds above 0".to_owned(),
            );
            record(Verdict::Unmet, Vec::new(), evidence)
        }
        Ok(timed) => {
            evidence.push(format!(
                "{} written and synced at {}, read back past the cache at {}",
                Stored(timed.bytes).written(&Notation::ENGLISH),
                ByteRate(rate(timed.written, timed.bytes)).written(&Notation::ENGLISH),
                ByteRate(rate(timed.read, timed.bytes)).written(&Notation::ENGLISH)
            ));
            let measures = vec![
                Measure::new(
                    "bytes",
                    i64::try_from(timed.bytes).unwrap_or(i64::MAX),
                    Unit::Bytes,
                ),
                Measure::new(
                    "write-per-gibibyte",
                    per_gibibyte(timed.written, timed.bytes),
                    Unit::Milliseconds,
                ),
                Measure::new(
                    "read-per-gibibyte",
                    per_gibibyte(timed.read, timed.bytes),
                    Unit::Milliseconds,
                ),
            ];
            record(Verdict::Recorded, measures, evidence)
        }
        Err(fault) => {
            let verdict = match fault {
                Fault::Direct(_) => Verdict::Invalid,
                Fault::Made(_) | Fault::Written(_) | Fault::Read(_) => Verdict::Failed,
            };
            evidence.push(atomos_error::said(&fault));
            record(verdict, Vec::new(), evidence)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        ALIGNMENT, CHUNK, FILE, Fault, PLACE, Timed, drawn, judged, made, measured, numbered,
        per_gibibyte, rate, removed, room, run, timed, unremoved, whole,
    };
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::record::{Measure, Unit, Verdict};

    /// A mebibyte, in bytes.
    const MIB: u64 = CHUNK as u64;

    /// Settings of `samples` mebibytes at most, written for a minute.
    fn samples(samples: u32) -> Settings {
        Settings {
            cycles: None,
            seconds: Some(60),
            samples: Some(samples),
            app: None,
        }
    }

    mod bounds {
        use super::{Duration, MIB, per_gibibyte, rate, room};

        /// Verifies: 0263 (a measurement never takes the room its machine
        /// needs). Technique: boundary, at and around a fifth kept free.
        /// Oracle: arithmetic.
        /// The file takes what leaves a fifth of the file system free,
        /// rounded up, in whole mebibytes, and no more than it is
        /// allowed; nothing where a fifth is not free.
        #[test]
        fn the_file_leaves_a_fifth_of_the_file_system_free() {
            let total = 1_000 * MIB;
            assert_eq!(room(total, 1_000 * MIB, u64::MAX), 800 * MIB);
            assert_eq!(room(total, 1_000 * MIB, 3 * MIB), 3 * MIB);
            assert_eq!(room(total, 200 * MIB + MIB + 7, u64::MAX), MIB);
            assert_eq!(room(total, 200 * MIB + MIB - 1, u64::MAX), 0);
            assert_eq!(room(total, 100 * MIB, u64::MAX), 0);
            // A hundredth of a total that does not divide is rounded up.
            assert_eq!(room(total + 1, 201 * MIB + 20, u64::MAX), MIB);
            assert_eq!(room(total + 1, 201 * MIB + 19, u64::MAX), 0);
        }

        /// Verifies: 0263. Technique: partition. Oracle: arithmetic.
        /// A time is said for a gibibyte, whatever was measured; nothing
        /// measured is nought.
        #[test]
        fn a_time_is_said_for_a_gibibyte() {
            assert_eq!(per_gibibyte(Duration::from_millis(500), 512 * MIB), 1_000);
            assert_eq!(per_gibibyte(Duration::from_secs(3), 3 * 1_024 * MIB), 1_000);
            assert_eq!(per_gibibyte(Duration::from_secs(1), 0), 0);
        }

        /// Verifies: 0263 (a figure the medium reached, not one its
        /// rounding made). Technique: boundary, below and around a
        /// millisecond. Oracle: arithmetic, from the nanoseconds.
        /// A mebibyte read in 0.9 ms or 3.9 ms is said as the gibibyte's
        /// 921 or 3,993 ms, and its rate as 1,165,084,444 or 268,865,641
        /// bytes a second -- not as nought, nor as the whole milliseconds'
        /// 3,072.
        #[test]
        fn a_time_below_a_millisecond_is_scaled_from_its_nanoseconds() {
            assert_eq!(per_gibibyte(Duration::from_micros(900), MIB), 921);
            assert_eq!(per_gibibyte(Duration::from_micros(3_900), MIB), 3_993);
            assert_eq!(rate(Duration::from_micros(900), MIB), 1_165_084_444);
            assert_eq!(rate(Duration::from_micros(3_900), MIB), 268_865_641);
            assert_eq!(rate(Duration::ZERO, MIB), 1_048_576_000_000_000);
        }
    }

    mod written {
        use super::{ALIGNMENT, CHUNK, drawn, numbered};

        /// Verifies: M19.4 (the medium takes every byte). Technique:
        /// partition, two numbers of one block. Oracle: specification.
        /// Each page of a numbered mebibyte begins with its number, the
        /// rest is the drawn stream's, and no two pages of two numbers,
        /// nor of one, are alike.
        #[test]
        fn each_page_of_the_file_is_its_own() {
            let mut first = drawn();
            assert_eq!(first.len(), CHUNK);
            assert_eq!(first, drawn(), "drawn alike each time");
            let mut second = first.clone();
            numbered(&mut first, 0);
            numbered(&mut second, 1);
            let pages = |block: &[u8]| {
                block
                    .as_chunks::<ALIGNMENT>()
                    .0
                    .iter()
                    .map(Vec::from)
                    .collect::<Vec<_>>()
            };
            let mut all = pages(&first);
            all.extend(pages(&second));
            assert_eq!(all.len(), 2 * CHUNK / ALIGNMENT);
            for page in pages(&second) {
                assert_eq!(page[..8], 1_u64.to_le_bytes());
            }
            let count = all.len();
            all.sort_unstable();
            all.dedup();
            assert_eq!(all.len(), count, "no two pages alike");
            assert_eq!(first[8..ALIGNMENT], second[8..ALIGNMENT]);
        }
    }

    mod measured {
        use super::{
            Duration, FILE, Fault, MIB, Machine, Measure, PLACE, Settings, Timed, Unit, Verdict,
            judged, made, measured, removed, run, samples, timed, unremoved, whole,
        };

        /// Verifies: M19.4 (the kept storage's rate, measured on the
        /// machine). Technique: integration, the test's own file system,
        /// its free space given. Oracle: the bytes written are the bytes
        /// read back.
        /// The file is written to its bound, read back whole and removed;
        /// its rates are recorded for a gibibyte.
        #[test]
        fn a_file_written_to_its_bound_is_read_back_and_removed() {
            let directory = tempfile::tempdir().expect("a directory");
            let path = directory.path().join(FILE);
            let record = measured(&path, 1_000 * MIB, 1_000 * MIB, &samples(3));
            assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
            assert_eq!(record.claim, "restore-rate");
            assert_eq!(
                record.evidence[0],
                "/srv/work: 1.0\u{a0}GB free of 1.0\u{a0}GB; 20% is kept free"
            );
            assert_eq!(
                record.measures[0],
                Measure::new("bytes", i64::try_from(3 * MIB).expect("small"), Unit::Bytes)
            );
            assert_eq!(
                record
                    .measures
                    .iter()
                    .map(|measure| measure.name.as_str())
                    .collect::<Vec<_>>(),
                ["bytes", "write-per-gibibyte", "read-per-gibibyte"]
            );
            assert!(
                record.evidence[1].starts_with("3.1\u{a0}MB written and synced at "),
                "{record:?}"
            );
            assert!(!path.exists(), "the file is removed");
            let one = measured(&path, 1_000 * MIB, 1_000 * MIB, &samples(0));
            assert_eq!(one.measures[0], Measure::new("bytes", 1 << 20, Unit::Bytes));
            assert!(!path.exists(), "the file is removed");
        }

        /// Verifies: 0263 (a measurement says what kept it from the
        /// machine, and leaves nothing it did not make). Technique:
        /// partition, each way the claim is not asked. Oracle:
        /// specification.
        /// No place to write is unmet; a file of its name left there is
        /// said and kept, however full the place; a place too full is
        /// unmet; a file that cannot be made fails, and nothing is
        /// removed.
        #[test]
        fn a_claim_that_cannot_write_says_why_and_removes_nothing_it_did_not_make() {
            let directory = tempfile::tempdir().expect("a directory");
            let machine = Machine::under(directory.path());
            let nowhere = run(&machine, &Settings::default());
            assert_eq!(nowhere.verdict, Verdict::Unmet, "{nowhere:?}");
            assert!(nowhere.evidence[0].starts_with("/srv/work is not there to write to: "));
            std::fs::create_dir_all(machine.path(PLACE)).expect("made");
            let left = machine.path(PLACE).join(FILE);
            std::fs::write(&left, b"a run cut short").expect("written");
            let record = run(&machine, &Settings::default());
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert!(
                record.evidence[1]
                    .ends_with("left by a run cut short: remove it by its name, and ask again"),
                "{record:?}"
            );
            assert_eq!(std::fs::read(&left).expect("kept"), b"a run cut short");
            let path = directory.path().join(FILE);
            let full = measured(&path, 1_000 * MIB, 200 * MIB, &samples(3));
            assert_eq!(full.verdict, Verdict::Unmet, "{full:?}");
            assert_eq!(
                full.evidence[1],
                "no mebibyte can be written without taking what is kept free"
            );
            let unmade = measured(
                &directory.path().join("absent").join(FILE),
                1_000 * MIB,
                1_000 * MIB,
                &samples(3),
            );
            assert_eq!(unmade.verdict, Verdict::Failed, "{unmade:?}");
            assert_eq!(unmade.evidence.len(), 2, "no removal said: {unmade:?}");
            assert!(
                unmade.evidence[1].starts_with("the file could not be made: "),
                "{unmade:?}"
            );
        }

        /// Verifies: 0263. Technique: partition, the faults and a removal
        /// refused. Oracle: specification.
        /// A file there already is never made over and keeps what it
        /// holds; a file the time limit ends at once is written and read
        /// back as what it holds; a removal refused is said with the name
        /// to remove.
        #[test]
        fn a_fault_and_a_refused_removal_are_said() {
            let directory = tempfile::tempdir().expect("a directory");
            let path = directory.path().join(FILE);
            std::fs::write(&path, b"there").expect("written");
            let refused = made(&path).expect_err("made new only");
            assert!(matches!(refused, Fault::Made(_)), "{refused:?}");
            assert_eq!(std::fs::read(&path).expect("kept"), b"there");
            std::fs::remove_file(&path).expect("removed");
            let mut file = made(&path).expect("made");
            let empty = timed(&mut file, MIB, Duration::ZERO).expect("timed");
            assert_eq!(empty.bytes, 0);
            assert_eq!(
                unremoved(
                    &path,
                    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
                ),
                Some(format!(
                    "{} was not removed, and is to be removed by its name: permission denied",
                    path.display()
                ))
            );
            assert_eq!(unremoved(&path, Ok(())), None);
        }

        /// Verifies: 0263 (a measurement times only the file it made, and
        /// removes nothing else). Technique: error guessing, the name
        /// taken by another file between the making and the reading.
        /// Oracle: the other file, unread and kept.
        /// The file the claim made is read back through its own
        /// descriptor, whole, though its name now holds another; the other
        /// is neither timed nor removed, and that is said; a name that
        /// holds nothing is said alike.
        #[test]
        fn a_file_put_in_the_name_is_neither_timed_nor_removed() {
            let directory = tempfile::tempdir().expect("a directory");
            let path = directory.path().join(FILE);
            let mut file = made(&path).expect("made");
            std::fs::remove_file(&path).expect("unlinked, held by its descriptor");
            std::fs::write(&path, b"another's").expect("written");
            let timed = timed(&mut file, 2 * MIB, Duration::from_secs(60)).expect("timed");
            assert_eq!(timed.bytes, 2 * MIB);
            let kept = format!(
                "{} no longer holds the file the claim made, and nothing was removed: look at \
                 what is there before removing it",
                path.display()
            );
            assert_eq!(removed(&path, &file), Some(kept.clone()));
            assert_eq!(std::fs::read(&path).expect("kept"), b"another's");
            std::fs::remove_file(&path).expect("removed");
            assert_eq!(removed(&path, &file), Some(kept));
            let own = directory.path().join("own");
            let mine = made(&own).expect("made");
            assert_eq!(removed(&own, &mine), None);
            assert!(!own.exists(), "the claim's own file is removed");
        }

        /// Verifies: 0263 (a run that measured nothing records no figure).
        /// Technique: boundary, no time to write. Oracle: specification.
        /// `--seconds 0` writes nothing, is unmet saying why, and leaves
        /// no file.
        #[test]
        fn a_run_given_no_time_writes_nothing_and_is_unmet() {
            let directory = tempfile::tempdir().expect("a directory");
            let path = directory.path().join(FILE);
            let settings = Settings {
                cycles: None,
                seconds: Some(0),
                samples: Some(3),
                app: None,
            };
            let record = measured(&path, 1_000 * MIB, 1_000 * MIB, &settings);
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert!(record.measures.is_empty(), "{record:?}");
            assert_eq!(
                record.evidence[1],
                "no mebibyte was written in the time given: ask with --seconds above 0"
            );
            assert!(!path.exists(), "the file is removed");
        }

        /// Verifies: 0263 (a measurement that says nothing of the machine
        /// is no pass and no failure). Technique: partition, each fault.
        /// Oracle: specification.
        /// A file system that reads nothing past its cache makes the
        /// measure invalid; a write or a read that failed, or a file that
        /// came back short, fails it; a measurement is recorded with its
        /// rates.
        #[test]
        fn each_fault_is_judged_and_said() {
            let direct = judged(
                Err(Fault::Direct(atomos_syscall_process::Errno::INVAL)),
                vec!["before".to_owned()],
            );
            assert_eq!(direct.verdict, Verdict::Invalid, "{direct:?}");
            assert!(
                direct.evidence[1]
                    .starts_with("the file system reads nothing past its cache (O_DIRECT)"),
                "{direct:?}"
            );
            let unwritten = judged(
                Err(Fault::Written(std::io::Error::from(
                    std::io::ErrorKind::StorageFull,
                ))),
                Vec::new(),
            );
            assert_eq!(unwritten.verdict, Verdict::Failed, "{unwritten:?}");
            let short = whole(MIB, 2 * MIB).expect_err("short");
            let failed = judged(Err(short), Vec::new());
            assert_eq!(failed.verdict, Verdict::Failed, "{failed:?}");
            assert!(
                failed.evidence[0].contains("1048576 bytes came back of the 2097152 written"),
                "{failed:?}"
            );
            assert!(whole(MIB, MIB).is_ok());
            let recorded = judged(
                Ok(Timed {
                    bytes: 1_024 * MIB,
                    written: Duration::from_secs(4),
                    read: Duration::from_secs(2),
                }),
                Vec::new(),
            );
            assert_eq!(recorded.verdict, Verdict::Recorded, "{recorded:?}");
            assert_eq!(
                recorded.measures,
                [
                    Measure::new("bytes", 1 << 30, Unit::Bytes),
                    Measure::new("write-per-gibibyte", 4_000, Unit::Milliseconds),
                    Measure::new("read-per-gibibyte", 2_000, Unit::Milliseconds),
                ]
            );
            assert_eq!(
                recorded.evidence,
                [
                    "1.1\u{a0}GB written and synced at 268\u{a0}MB/s, read back past the cache at \
                     537\u{a0}MB/s"
                ]
            );
        }
    }
}
