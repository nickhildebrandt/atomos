// SPDX-License-Identifier: GPL-3.0-or-later

//! The reader's budgets (decision 0114 as amended 2026-12-20): an
//! archive's first entry within ten milliseconds at the 95th percentile,
//! and listing and extraction through the reader at least nine tenths as
//! fast as the same work in the engine's own process.
//!
//! Each is counted in what the code controls, its processor time (§5d
//! rule 45): the test process's, and that of each reader it started, which
//! the test reads as the reader's parent -- the reader's filter keeps it
//! from asking. A gate shares its machine with other gates, and the wall
//! clock counts the waits of their run queue; the times on the wall clock,
//! what a person waits, are measurement 0195's. Through the reader two
//! processes work at once, the reader decoding as the engine checks and
//! writes what it sent before: the slower of the two sets the speed, the
//! processor time of its process compared with the engine's alone. Both
//! together, what the boundary costs, are said beside it (measurement
//! 0195).
//!
//! The technique is a measured comparison, its oracle the budget. The work
//! in the engine's process is the reading the engine did before the
//! reader -- atomos's tar reader over the decoder of its compression,
//! `atomos_archive_reader::decoding`, each name checked as an entry path --
//! and, for extraction, the engine's writes: each folder made, each file
//! staged beneath the destination, dated and published in one batch,
//! through the same `Destination`. Through the reader it is
//! `reading::open`, and `extraction::extract` of the archive opened, so
//! that what differs is the reader's process and its channel.
//!
//! The share is the speed of what grows with the archive: each side's time
//! for an archive of half the files is taken from its time for the whole
//! one. What a reader costs once an archive -- its process spawned,
//! confined, killed and waited for, and its decoder's buffers first touched
//! in a process of its own (measurement 0195) -- leaves the share, and is
//! bounded by the first entry's budget. Each share is the median of paired
//! runs: in each, the engine's process alone and through the reader count
//! the whole archive and then the half, one after the other, so that what
//! loads the machine during a run loads both sides of it alike. Both sides
//! are built alike, so that a build measured for coverage counts both
//! slower; measurement 0195 found the share no lower in that build than in
//! the plain one. A plain tar archive is the hardest case, its decoding
//! nothing but a copy, so that the channel's share is the largest; a
//! Zstandard one is a typical case.
//!
//! Each budget has its breaker in its test (rule 45), work laid into the
//! span counted: a reader that decodes a large file before the first entry,
//! and the reader's listing and extraction done twice.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, UNIX_EPOCH};

use atomos_archive::tar::Reader;
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::destination::Destination;
use atomos_archive_manager_model::entry::{Entry, EntryKind};
use atomos_archive_manager_model::extraction::{self, Request};
use atomos_archive_manager_model::format::{Compression, Container, Format};
use atomos_archive_manager_model::listing::Listing;
use atomos_archive_manager_model::path::EntryPath;
use atomos_archive_manager_model::reading;
use atomos_archive_manager_model::time::{Modified, Utc};
use atomos_archive_reader::decoding;
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::process::Pid;
use atomos_testkit::timeout::Timeout;

use common::{created, said, scratch};

/// The first entry's budget at the 95th percentile.
const FIRST_ENTRY: Duration = Duration::from_millis(10);

/// The share of the speed in the engine's own process the reader keeps at
/// least, in tenths.
const SHARE: u32 = 9;

/// The paired runs a share is the median of: fifteen, so that a reader
/// whose runs fall under the share one time in four on a loaded machine --
/// the worst measurement 0195 found -- still has its median there fewer
/// than twice in a hundred gates.
const RUNS: usize = 15;

/// The paired runs a breaker's share is the median of.
const BREAKER_RUNS: usize = 3;

/// The files of the measured archive: 48 MiB in 3072 files.
const FILES: usize = 3072;

/// The bytes of each file.
const FILE_BYTES: usize = 16 << 10;

/// The bytes of the file the first entry's breaker decodes before it.
const LARGE_BYTES: usize = 64 << 20;

#[test]
fn the_first_entry_comes_within_its_budget() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let directory = scratch();
    let tree = directory.path().join("one");
    common::lay_out(&tree, &[("one.txt", "one")]);
    let path = directory.path().join("one.tar");
    created(&path, tar(Compression::None), &[tree.join("one.txt")]);
    let large = directory.path().join("large");
    fs::write(&large, vec![0_u8; LARGE_BYTES]).unwrap_or_else(|error| panic!("{}", said(&error)));
    let decoded = directory.path().join("large.tar.gz");
    created(&decoded, tar(Compression::Gzip), &[large]);
    let mut times: Vec<Spent> = (0..40).map(|_| spent(|| common::opened(&path)).1).collect();
    times.sort_by_key(|time| time.total());
    let p95 = times[times.len() * 95 / 100 - 1];
    eprintln!(
        "the first entry: {:?} of processor time at the median, {p95:?} at the 95th percentile",
        times[times.len() / 2]
    );
    assert!(
        p95.total() <= FIRST_ENTRY,
        "the first entry took {p95:?} of processor time at the 95th percentile, beyond \
         {FIRST_ENTRY:?}: {times:?}"
    );
    // The breaker: a reader that decodes 64 MiB before its first entry is
    // counted beyond the budget, its own time the most of it.
    let (_, breaker) = spent(|| common::opened(&decoded));
    assert!(
        breaker.readers > 2 * FIRST_ENTRY,
        "a reader that decoded {LARGE_BYTES} bytes before its first entry was counted {breaker:?}"
    );
}

#[test]
fn listing_keeps_nine_tenths_of_the_speed_in_process() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let measuring = Measuring::new();
    let listed = |times: usize| {
        move |measured: &Measured| {
            compared(
                || {},
                || listed_in_process(&measured.path, measured.compression, measured.files),
                || {
                    (0..times)
                        .map(|_| {
                            let archive = common::opened(&measured.path);
                            assert_eq!(archive.listing.files().len(), measured.files);
                            archive
                        })
                        .collect()
                },
            )
        }
    };
    let beyond = measuring.beyond(
        "listing",
        &[Compression::None, Compression::Zstd],
        RUNS,
        listed(1),
    );
    assert!(beyond.is_empty(), "beyond the budget: {beyond:?}");
    // The breaker: the reader's listing done twice is counted beyond it.
    let twice = measuring.beyond(
        "listing twice",
        &[Compression::None],
        BREAKER_RUNS,
        listed(2),
    );
    assert!(
        !twice.is_empty(),
        "a listing done twice through the reader was counted within the budget"
    );
}

#[test]
fn extraction_keeps_nine_tenths_of_the_speed_in_process() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let measuring = Measuring::new();
    let out = scratch();
    let extracted = |times: usize| {
        let out = out.path();
        move |measured: &Measured| {
            compared(
                || fresh(out),
                || extracted_in_process(&measured.path, measured.compression, out),
                || {
                    for time in 0..times {
                        if time > 0 {
                            fresh(out);
                        }
                        extracted_by_reader(&measured.archive, out);
                    }
                    Vec::new()
                },
            )
        }
    };
    let beyond = measuring.beyond(
        "extraction",
        &[Compression::None, Compression::Zstd],
        RUNS,
        extracted(1),
    );
    assert!(beyond.is_empty(), "beyond the budget: {beyond:?}");
    // The breaker: the reader's extraction done twice is counted beyond it.
    let twice = measuring.beyond(
        "extraction twice",
        &[Compression::None],
        BREAKER_RUNS,
        extracted(2),
    );
    assert!(
        !twice.is_empty(),
        "an extraction done twice through the reader was counted within the budget"
    );
}

/// The paired runs the measurement of the extraction share takes.
const PAIRED_RUNS: usize = 20;

/// Measurement 0195's distribution of the extraction share: twenty runs,
/// each a paired comparison -- the engine's process alone and through the
/// reader, by turns, on the whole archive and on the half -- so that what
/// loads the machine during a run loads both sides of it. The files are
/// written beneath the folder `ATOMOS_MEASURED_INTO` names (a disk's, or a
/// tmpfs), or the test's scratch folder; a build measured for coverage
/// says so.
#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0195's extraction share is measured again, twenty paired runs"]
fn the_extraction_share_over_paired_runs() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let measuring = Measuring::new();
    let into = std::env::var_os("ATOMOS_MEASURED_INTO").map_or_else(scratch, |folder| {
        tempfile::Builder::new()
            .prefix("archive-")
            .tempdir_in(folder)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
    });
    let out = into.path().join("out");
    let mut extracted = |measured: &Measured| {
        compared(
            || fresh(&out),
            || extracted_in_process(&measured.path, measured.compression, &out),
            || {
                extracted_by_reader(&measured.archive, &out);
                Vec::new()
            },
        )
    };
    for compression in [Compression::None, Compression::Zstd] {
        let shares = measuring.paired(compression, PAIRED_RUNS, &mut extracted);
        let name = extension(compression).trim_start_matches('.');
        eprintln!(
            "{name}: extraction into {}, measured for coverage: {}; {PAIRED_RUNS} paired runs: \
             speed {}; cost {}",
            into.path().display(),
            cfg!(coverage),
            spread(shares.iter().map(|share| share.speed())),
            spread(shares.iter().map(|share| share.cost()))
        );
    }
}

/// A run whose processes through the reader counted no time is no
/// measurement, and is judged as none of the speed: a median the gate
/// takes can only be lowered by it, never carried over the floor.
#[test]
fn a_run_that_counted_no_time_through_the_reader_is_none_of_the_speed() {
    let millis = Duration::from_millis;
    let share = |own, engine, reader| Share::of([own, engine, reader], [Duration::ZERO; 3]);
    let near = |value: f64, expected: f64| (value - expected).abs() < 1e-9;
    let empty = share(millis(5), Duration::ZERO, Duration::ZERO);
    let none = share(Duration::ZERO, Duration::ZERO, Duration::ZERO);
    for degenerate in [empty, none] {
        assert!(
            near(degenerate.speed(), 0.0) && near(degenerate.cost(), 0.0),
            "{degenerate:?}"
        );
    }
    let counted = share(millis(9), millis(10), millis(8));
    assert!(
        near(counted.speed(), 90.0) && near(counted.cost(), 50.0),
        "{counted:?}"
    );
    let speeds = [empty.speed(), counted.speed(), counted.speed()];
    assert!(near(median(speeds.into_iter()), 90.0), "{speeds:?}");
}

/// The median of `values` -- of an even count, the lower of the middle
/// two -- as [`spread`] says it.
fn median(values: impl Iterator<Item = f64>) -> f64 {
    let mut values: Vec<f64> = values.collect();
    values.sort_by(f64::total_cmp);
    values[(values.len() - 1) / 2]
}

/// The median of `values`, in per cent, with their least, quartiles and
/// most.
fn spread(values: impl Iterator<Item = f64>) -> String {
    let mut values: Vec<f64> = values.collect();
    values.sort_by(f64::total_cmp);
    let at = |quantile: usize| values[(values.len() - 1) * quantile / 4];
    format!(
        "median {:.0} % (least {:.0} %, quartiles {:.0} % and {:.0} %, most {:.0} %; each run: {})",
        at(2),
        at(0),
        at(1),
        at(3),
        at(4),
        values
            .iter()
            .map(|value| format!("{value:.0}"))
            .collect::<Vec<_>>()
            .join(" ")
    )
}

/// The archives a share is measured on: 3072 files of 16 KiB, written as a
/// plain tar archive and as a Zstandard one, and the first six of their
/// twelve folders, half the files, as each again.
struct Measuring {
    /// The directory that holds them.
    directory: tempfile::TempDir,
    /// The files.
    tree: PathBuf,
}

impl Measuring {
    /// The files laid out.
    fn new() -> Self {
        let directory = scratch();
        let tree = directory.path().join("tree");
        for index in 0..FILES {
            let folder = tree.join(format!("folder-{}", index / 256));
            fs::create_dir_all(&folder).unwrap_or_else(|error| panic!("{}", said(&error)));
            let content: Vec<u8> = (0..FILE_BYTES)
                .map(|at| u8::try_from((at * 7 + index) % 251).unwrap_or(0))
                .collect();
            fs::write(folder.join(format!("file-{index}.bin")), content)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
        Self { directory, tree }
    }

    /// The archives of the files, and of half of them, of `compression`,
    /// opened through their readers.
    fn archives(&self, compression: Compression) -> [Measured; 2] {
        let half: Vec<PathBuf> = (0..FILES / 512)
            .map(|folder| self.tree.join(format!("folder-{folder}")))
            .collect();
        [
            (FILES, std::slice::from_ref(&self.tree)),
            (FILES / 2, &half[..]),
        ]
        .map(|(files, paths)| {
            let path = self
                .directory
                .path()
                .join(format!("{files}{}", extension(compression)));
            if !path.exists() {
                created(&path, tar(compression), paths);
            }
            Measured {
                archive: common::opened(&path),
                path,
                compression,
                files,
            }
        })
    }

    /// The shares of `runs` paired runs of `counted` -- [`compared`]'s
    /// counts on one measured archive -- on the archives of `compression`:
    /// in each, the whole archive and then the half.
    fn paired(
        &self,
        compression: Compression,
        runs: usize,
        counted: &mut impl FnMut(&Measured) -> [Duration; 3],
    ) -> Vec<Share> {
        let archives = self.archives(compression);
        (0..runs)
            .map(|_| {
                let [whole, half] = [0, 1].map(|at| counted(&archives[at]));
                Share::of(whole, half)
            })
            .collect()
    }

    /// What of `work` went beyond the share, on each of `compressions`:
    /// the median speed of `runs` paired runs of `counted`
    /// ([`Measuring::paired`]).
    #[expect(
        clippy::print_stderr,
        reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
    )]
    fn beyond(
        &self,
        work: &str,
        compressions: &[Compression],
        runs: usize,
        mut counted: impl FnMut(&Measured) -> [Duration; 3],
    ) -> Vec<String> {
        let mut beyond = Vec::new();
        for &compression in compressions {
            let shares = self.paired(compression, runs, &mut counted);
            // The reader's own time counted, whether it was started for the
            // work or ran before it.
            let reader = median(shares.iter().map(|share| share.reader.as_secs_f64()));
            assert!(
                reader > 0.0,
                "{work}: no processor time of a reader was counted: {shares:?}"
            );
            let speed = median(shares.iter().map(|share| share.speed()));
            let name = extension(compression).trim_start_matches('.');
            eprintln!(
                "{name}: {work} of the second half of the files, {runs} paired runs: speed {}; \
                 cost {}",
                spread(shares.iter().map(|share| share.speed())),
                spread(shares.iter().map(|share| share.cost()))
            );
            if speed * 10.0 < f64::from(SHARE) * 100.0 {
                beyond.push(format!(
                    "{name}: {work} of the second half of the files kept {speed:.0} % of the \
                     speed in the engine's process alone, at the median of {runs} paired runs: \
                     {shares:?}"
                ));
            }
        }
        beyond
    }
}

/// What grows with an archive, counted by [`compared`] on the whole
/// archive and on the archive of half its files: each count of the whole
/// less the half's.
#[derive(Debug, Clone, Copy)]
struct Share {
    /// The engine's process alone.
    own: Duration,
    /// The engine's process through the reader.
    engine: Duration,
    /// The reader's.
    reader: Duration,
}

impl Share {
    /// The share of `whole`'s counts less `half`'s.
    fn of(whole: [Duration; 3], half: [Duration; 3]) -> Self {
        let [own, engine, reader] =
            [0, 1, 2].map(|process| whole[process].saturating_sub(half[process]));
        Self {
            own,
            engine,
            reader,
        }
    }

    /// The slower of the two processes through the reader, which work at
    /// once: what sets the speed.
    fn slower(self) -> Duration {
        self.engine.max(self.reader)
    }

    /// The speed through the reader, in per cent of the engine's alone; a
    /// run whose processes through the reader counted no time is no
    /// measurement of it, and counts as none of the speed, never as an
    /// infinite one.
    fn speed(self) -> f64 {
        per_cent(self.own, self.slower())
    }

    /// The engine's processor time alone, in per cent of both processes'
    /// through the reader: what reading through a reader costs.
    fn cost(self) -> f64 {
        per_cent(self.own, self.engine + self.reader)
    }
}

/// `part` in per cent of `whole`, and none of a whole of no time.
fn per_cent(part: Duration, whole: Duration) -> f64 {
    if whole.is_zero() {
        0.0
    } else {
        part.as_secs_f64() / whole.as_secs_f64() * 100.0
    }
}

/// An archive measured, opened through its reader.
struct Measured {
    /// Where it is.
    path: PathBuf,
    /// It opened through its reader.
    archive: reading::Archive,
    /// Its compression.
    compression: Compression,
    /// The files it holds.
    files: usize,
}

/// A tar archive's format, compressed as said.
fn tar(compression: Compression) -> Format {
    Format {
        container: Container::Tar,
        compression,
    }
}

/// The extension a tar archive compressed as said is given, its dot first.
fn extension(compression: Compression) -> &'static str {
    tar(compression)
        .default_type()
        .and_then(|kind| kind.extensions.first().copied())
        .unwrap_or(".tar")
}

/// The processor time of the engine's `own` work, and of the same work
/// `through` the reader in the engine's process and in its readers', one
/// after the other, each after `prepared`, which is not counted. What
/// `through` opens is held until it is counted.
fn compared(
    mut prepared: impl FnMut(),
    mut own: impl FnMut(),
    mut through: impl FnMut() -> Vec<reading::Archive>,
) -> [Duration; 3] {
    prepared();
    let ((), own) = spent(&mut own);
    prepared();
    let (opened, through) = spent(&mut through);
    drop(opened);
    [own.total(), through.own, through.readers]
}

/// Processor time spent: this process's, and its readers'.
#[derive(Debug, Clone, Copy)]
struct Spent {
    /// This process's.
    own: Duration,
    /// Its readers'.
    readers: Duration,
}

impl Spent {
    /// Both.
    fn total(self) -> Duration {
        self.own + self.readers
    }
}

/// What `work` returned -- held until it is counted -- and the processor
/// time it spent: this process's, and that of each reader it runs when the
/// work is done, less what each had run before.
fn spent<T>(work: impl FnOnce() -> T) -> (T, Spent) {
    let before = readers();
    let started = processor_time(own_process());
    let value = work();
    let own = processor_time(own_process()).saturating_sub(started);
    let readers = readers()
        .into_iter()
        .map(|(pid, now)| now.saturating_sub(before.get(&pid).copied().unwrap_or_default()))
        .sum();
    (value, Spent { own, readers })
}

/// The processor time of each reader this process runs, by its process ID:
/// the children of its threads -- the one every helper is started from --
/// each read once it waits ([`waiting`]).
fn readers() -> BTreeMap<Pid, Duration> {
    let mut readers = BTreeMap::new();
    for task in fs::read_dir("/proc/self/task").unwrap_or_else(|error| panic!("{}", said(&error))) {
        let task = task.unwrap_or_else(|error| panic!("{}", said(&error)));
        // A thread gone meanwhile started none.
        let children = fs::read_to_string(task.path().join("children")).unwrap_or_default();
        for pid in children
            .split_whitespace()
            .filter_map(|pid| pid.parse().ok())
            .filter_map(Pid::from_raw)
        {
            readers.insert(pid, waiting(pid));
        }
    }
    readers
}

/// The processor time of the reader `pid`, read once it sleeps in a call --
/// for its parent's next request. The clock of a process another reads
/// holds what it ran up to its last tick or switch: asleep, it has switched,
/// unless it is read in the few instructions between its state set and its
/// switch, which leaves it a tick short at most.
fn waiting(pid: Pid) -> Duration {
    let deadline = Instant::now() + Timeout::Answer.duration();
    loop {
        let stat = fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero()))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.trim_start().chars().next());
        if state == Some('S') {
            return processor_time(pid);
        }
        assert!(
            Instant::now() < deadline,
            "the reader {pid:?} never waited for its parent: {stat}"
        );
        std::thread::yield_now();
    }
}

/// This process.
fn own_process() -> Pid {
    atomos_syscall::process::getpid().unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The processor time the process `pid` has run, as the scheduler counts
/// it.
fn processor_time(pid: Pid) -> Duration {
    let time = clock_gettime(ClockId::ProcessCpuTime(pid))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    Duration::new(
        u64::try_from(time.tv_sec).unwrap_or(0),
        u32::try_from(time.tv_nsec).unwrap_or(0),
    )
}

/// Held by the test that measures: the tests of this file run side by
/// side, and would count each other's processor time.
static ALONE: Mutex<()> = Mutex::new(());

/// The archive extracted through its reader into `out`, its folders kept.
fn extracted_by_reader(archive: &reading::Archive, out: &Path) {
    let destination = Destination::open(out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let request = Request {
        keep_structure: true,
        ..Request::default()
    };
    extraction::extract(archive, &request, &destination, &Utc, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// `folder` made anew, empty.
fn fresh(folder: &Path) {
    if folder.exists() {
        fs::remove_dir_all(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    fs::create_dir(folder).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// The archive at `path` listed in this process, as the engine listed it
/// before the reader: an entry of each member, its name checked as an
/// entry path, and their listing, of `files` files.
fn listed_in_process(path: &Path, compression: Compression, files: usize) {
    let file = fs::File::open(path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut archive = Reader::new(decoding::decoder(compression, BufReader::new(file)));
    let limits = Limits::default();
    let mut entries = Vec::new();
    while let Some(member) = archive
        .next_member()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
    {
        let folder = member.kind == atomos_archive::tar::Kind::Directory;
        entries.push(Entry {
            path: EntryPath::read(&member.name, &limits).expect("a name the engine takes"),
            kind: if folder {
                EntryKind::Folder
            } else {
                EntryKind::File
            },
            size: (!folder).then_some(member.size),
            packed: None,
            modified: Some(Modified::Unix(member.mtime)),
            mode: Some(member.mode),
            encrypted: false,
            position: entries.len(),
        });
    }
    let listing = Listing::new(entries, Vec::new(), &limits, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(listing.files().len(), files);
}

/// The archive at `path` extracted in this process into `out`, as the
/// engine extracted it before the reader: its folders made, its files
/// staged, dated and published in one batch, and its folders dated last.
fn extracted_in_process(path: &Path, compression: Compression, out: &Path) {
    let file = fs::File::open(path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut archive = Reader::new(decoding::decoder(compression, BufReader::new(file)));
    let destination = Destination::open(out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let limits = Limits::default();
    let mut batch = destination.batch(None);
    let mut folders = Vec::new();
    while let Some(member) = archive
        .next_member()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
    {
        let target = EntryPath::read(&member.name, &limits).expect("a name the engine takes");
        if member.kind == atomos_archive::tar::Kind::Directory {
            destination
                .folder(&target)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            folders.push((target, member.mtime));
            continue;
        }
        let there = destination
            .existing(&target)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert!(there.is_none(), "an empty destination");
        let mut staged = destination
            .file(&target, member.mode, false, None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        io::copy(&mut archive.data(), staged.file())
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let seconds = u64::try_from(member.mtime).unwrap_or(0);
        let _ = staged
            .file()
            .set_modified(UNIX_EPOCH + Duration::from_secs(seconds));
        batch
            .add(staged)
            .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
    }
    batch
        .publish()
        .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
    drop(batch);
    for (folder, modified) in folders.iter().rev() {
        let _ = destination.touch(folder, *modified);
    }
}
