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
//! Every count a share compares is taken on one processor (§5d rule 45):
//! one count reads its floor or 1.6 to 1.85 times it on a loaded machine,
//! and counts taken on different processors meet different episodes of
//! the load (measurement 0343, item 8). So a share's test is run again, by
//! itself, in a process of its own started held to the processor its
//! thread is on ([`on_one_processor`]): the process's threads, the one that
//! starts every reader among them, and each reader inherit the hold, and
//! no other test does. Each reader counted is asserted held there.
//!
//! The technique is a measured comparison, its oracle the budget. The work
//! in the engine's process is the reading the engine did before the
//! reader -- atomos's tar reader over the decoder of its compression,
//! `atomos_archive_reader::decoding`, each name checked as a member's name --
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
//! bounded by the first entry's budget. Each share is judged on paired
//! runs: in each, the engine's process alone and through the reader count
//! the whole archive and then the half, one after the other, so that what
//! loads the machine during a run loads both sides of it alike. A share is
//! judged by rule 45's one judgement of runs held to a bound, the 99 %
//! confidence sequence of its runs' median, after each run: decided the
//! first time the sequence lies wholly at the floor or above it, or wholly
//! below it -- each wrongly in at most half a per cent of comparisons
//! however many runs are looked at; ten runs on one side are the fewest
//! that decide -- and where a load that moved the runs apart keeps the
//! floor inside it to forty-five runs, judged by their median, said
//! undecided ([`verdict`], measurement 0482). The procedure's evidence is
//! measured: 50 of 50 runs on a loaded machine passed under the sign test
//! that went before it, every breaker beyond (measurement 0195's appendix
//! of 2026-12-24). A plain
//! tar archive is the hardest case, its decoding nothing but a copy, so
//! that the channel's share is the largest; a Zstandard one is a typical
//! case. A 7z archive is measured in its hardest case alike, one solid
//! folder whose coder copies, read in the engine's process by atomos's 7z
//! reader (roadmap M12.29); atomos writes no 7z yet, so the test lays it
//! out as 7-Zip's `-m0=Copy` does.
//!
//! Each budget has its breaker in its test (rule 45), work laid into the
//! span counted: a reader that decodes a large file before the first entry,
//! and the reader's listing and extraction done twice -- half the speed --,
//! each share judged as the budget's own is, so that what decides the
//! budget decides its breaker.
//!
//! The budgets are judged in every build but the one measured for coverage
//! (§5d rules 33 and 45): there every counter the code passes is processor
//! time of its own, the measurement's rather than the reader's, and the
//! libraries of C it does not instrument weigh less beside it -- a budget
//! of the code shipped is measured on the code shipped. What failed the
//! gates was no such build: the shares measured for coverage were those of
//! the build that is not, and the cause was the median of three paired
//! runs on a loaded machine (measurement 0195's appendix of 2026-12-24).
//! The reader's lines are covered by the tests of its behaviour.
//!
//! Every file the budgets write lies in memory, a tmpfs of this binary's
//! own (§5d rule 31): `main` gives the process a user and a mount namespace
//! of its own before its harness makes a thread, and mounts a tmpfs over
//! `/dev/shm` there ([`entered`]). Extraction goes through `Destination`,
//! which syncs the file system every 128 files; on a disk the gates share,
//! those syncs took three fifths of a run, a wait no budget counts, since a
//! sync's wait is no processor time, and the file system's own work falls
//! on both sides of each pair alike (measurement 0195, its amendment of
//! 2026-12-31). The syncs themselves are `Destination`'s tests'. Each
//! process of the binary -- each run apart, each share's process held to
//! one processor -- mounts its own, which ends with it however it ends: a
//! run killed leaves no memory taken. The measurement of the extraction
//! share alone lays its files and writes where a person's lie, on the disk
//! or where `ATOMOS_MEASURED_INTO` says, since it measures what a person
//! waits ([`the_extraction_share_over_paired_runs`]).

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, UNIX_EPOCH};

use atomos_archive::name::{Form, Name};
use atomos_archive_manager_model::control::{Control, Limits};
use atomos_archive_manager_model::destination::Destination;
use atomos_archive_manager_model::entry::{Entry, EntryKind};
use atomos_archive_manager_model::extraction::{self, Request};
use atomos_archive_manager_model::format::{Compression, Container, Format};
use atomos_archive_manager_model::listing::Listing;
use atomos_archive_manager_model::reading;
use atomos_archive_manager_model::time::{Modified, Utc};
use atomos_archive_read::sevenz;
use atomos_archive_read::tar::Reader;
use atomos_archive_reader::decoding;
use atomos_statistics::{BudgetSequence, Level, MOST_RUNS, Sample, Standing};
use atomos_syscall::fs::{statfs, statvfs};
use atomos_syscall::mount::MountFlags;
use atomos_syscall::time::{ClockId, clock_elapsed};
use atomos_syscall_process::process::Pid;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::budget::held::{self, Count, processors_of, this_processor};
use atomos_testkit::budget::{self, Absolute, Statistic};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::{created, namespaces, said, scratch};

fn main() -> ExitCode {
    atomos_test_harness::main(Threads::Asked, |arguments| {
        // Entered before the harness makes a thread, which `unshare(2)`
        // requires; a list asked for enters nothing.
        let entered = if arguments.lists() {
            Ok(String::new())
        } else {
            entered()
        };
        let in_memory = |test: fn()| {
            let entered = entered.clone();
            move || {
                entered
                    .map_err(|why| Failed::from(format!("no memory of the binary's own: {why}")))?;
                test();
                Ok(())
            }
        };
        let outside = entered.clone();
        vec![
            budget::trial(
                "the_first_entry_comes_within_its_budget",
                in_memory(the_first_entry_comes_within_its_budget),
            ),
            budget::trial(
                "listing_keeps_nine_tenths_of_the_speed_in_process",
                in_memory(listing_keeps_nine_tenths_of_the_speed_in_process),
            ),
            budget::trial(
                "extraction_keeps_nine_tenths_of_the_speed_in_process",
                in_memory(extraction_keeps_nine_tenths_of_the_speed_in_process),
            ),
            // A measurement: run it with --ignored when measurement 0195's
            // extraction share is measured again, twenty paired runs.
            Trial::test("the_extraction_share_over_paired_runs", || {
                the_extraction_share_over_paired_runs();
                Ok(())
            })
            .with_ignored_flag(true),
            Trial::test(
                "a_run_that_counted_no_time_through_the_reader_is_none_of_the_speed",
                || {
                    a_run_that_counted_no_time_through_the_reader_is_none_of_the_speed();
                    Ok(())
                },
            ),
            Trial::test(
                "a_share_is_decided_once_the_sequence_of_its_median_leaves_the_floor",
                || {
                    a_share_is_decided_once_the_sequence_of_its_median_leaves_the_floor();
                    Ok(())
                },
            ),
            Trial::test(
                "the_budgets_files_lie_in_a_memory_of_the_binary_s_own",
                move || {
                    let outside = outside.map_err(|why| {
                        Failed::from(format!("no memory of the binary's own: {why}"))
                    })?;
                    the_budgets_files_lie_in_a_memory_of_the_binary_s_own(&outside);
                    Ok(())
                },
            ),
        ]
    })
}

/// Where the budgets' files lie: `/dev/shm` as this binary sees it, a tmpfs
/// of its own over the machine's ([`entered`]).
const MEMORY: &str = "/dev/shm";

/// The room of the binary's memory: 512 MiB. A share's process holds the
/// most at once, about 175 MiB -- the files, 48 MiB, their archives whole
/// and half, about 75 MiB plain and a few compressed, and one extraction,
/// 48 MiB -- and the first entry's test about 65 MiB; a bound, taken only
/// as it is written.
const ROOM: u64 = 512 << 20;

/// The magic number statfs(2) says a tmpfs by (linux/magic.h,
/// `TMPFS_MAGIC`).
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// This process, which has no thread but its first, given a user and a
/// mount namespace of its own ([`namespaces`]), and in it a tmpfs of
/// [`ROOM`] over [`MEMORY`], which only this process and its children see
/// and which ends with the last of them. The mount namespace the process
/// was started in, as `/proc/self/ns/mnt` names it; else why none was
/// entered.
fn entered() -> Result<String, String> {
    let outside = mount_namespace()?;
    namespaces()?;
    atomos_syscall::mount::mount(
        "memory",
        MEMORY,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        format!("mode=0700,size={ROOM}").as_str(),
    )
    .map_err(|errno| format!("a tmpfs over {MEMORY}: {}", said(&errno)))?;
    Ok(outside)
}

/// The mount namespace this process is in, as `/proc/self/ns/mnt` names
/// it.
fn mount_namespace() -> Result<String, String> {
    fs::read_link("/proc/self/ns/mnt")
        .map(|link| link.to_string_lossy().into_owned())
        .map_err(|error| format!("/proc/self/ns/mnt: {}", said(&error)))
}

/// A directory of the test's own in the binary's memory ([`MEMORY`]),
/// removed when the test ends (§5d rule 31).
fn memory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("archive-")
        .tempdir_in(MEMORY)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Verifies: REQ-CI-6238. Technique: partition. Oracle: specification --
/// statfs(2)'s magic number of a tmpfs (linux/magic.h), statvfs(3)'s size of
/// the file system, and the room [`entered`] mounted.
///
/// A test's directory in memory lies on a tmpfs, of the room this binary
/// mounted -- not the machine's `/dev/shm`, whatever its size -- in a
/// mount namespace other than the one the process was started in
/// (`outside`): its own, which no process outside it sees and which ends,
/// with the tmpfs in it, with the last process in it (namespaces(7)), so
/// that nothing a run wrote outlives it, a run killed included.
fn the_budgets_files_lie_in_a_memory_of_the_binary_s_own(outside: &str) {
    let directory = memory();
    let system = statfs(directory.path()).unwrap_or_else(|errno| panic!("{}", said(&errno)));
    assert_eq!(
        system.f_type,
        TMPFS_MAGIC,
        "{} lies on no tmpfs",
        directory.path().display()
    );
    let room = statvfs(directory.path()).unwrap_or_else(|errno| panic!("{}", said(&errno)));
    assert_eq!(
        room.f_blocks * room.f_frsize,
        ROOM,
        "{} lies on a tmpfs other than the binary's own",
        directory.path().display()
    );
    let inside = mount_namespace().unwrap_or_else(|why| panic!("{why}"));
    assert_ne!(
        inside, outside,
        "the binary's memory is mounted in the namespace it was started in"
    );
}

/// The first entry's budget at the 95th percentile.
const FIRST_ENTRY: Duration = Duration::from_millis(10);

/// The first entry's absolute budget, judged as every absolute budget is
/// (`atomos_testkit::budget`, §5d rule 45): its 95th percentile of forty
/// opens alone on their core, of 120 at the most, and strictly on a machine
/// reserved for the budgets.
const FIRST_ENTRY_BUDGET: Absolute = Absolute {
    test: "the_first_entry_comes_within_its_budget",
    what: "the first entry",
    limit: FIRST_ENTRY,
    statistic: Statistic::Percentile(95),
    count: Count {
        alone: 40,
        most: 120,
    },
};

/// The share of the speed in the engine's own process the reader keeps at
/// least, in tenths.
const SHARE: u32 = 9;

/// The files of the measured archive: 48 MiB in 3072 files.
const FILES: usize = 3072;

/// The bytes of each file.
const FILE_BYTES: usize = 16 << 10;

/// The bytes of the file the first entry's breaker decodes before it: 256
/// MiB of zeros. 64 MiB no longer broke the budget once deflate went
/// through atomos-zlib (roadmap M3.308): the reader decoded them in 17.5 ms
/// of its processor's time, under twice the budget, on 2026-12-31.
const LARGE_BYTES: usize = 256 << 20;

/// The variable by which this binary, started again for one share's test
/// ([`on_one_processor`]), is told the processor it was started held to.
const HELD_TO: &str = "ATOMOS_BUDGET_HELD_TO";

/// Verifies: REQ-CI-619, REQ-CI-6086. Technique: measured comparison
/// (forty opens alone on their core, the 95th percentile). Oracle:
/// specification -- decision 0114's first entry within ten milliseconds, as
/// amended 2026-12-20; its breaker a reader that decodes 256 MiB first.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, on its standard error beside the test harness's report, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_first_entry_comes_within_its_budget() {
    let since = held::counts();
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    // Each open apart, held to one processor with the reader it starts
    // (atomos_testkit::budget::held), its archive made there, and counted
    // in both processes' processor time.
    let runs = FIRST_ENTRY_BUDGET.runs(
        since,
        || {
            let directory = memory();
            let tree = directory.path().join("one");
            common::lay_out(&tree, &[("one.txt", "one")]);
            let path = directory.path().join("one.tar");
            created(&path, tar(Compression::None), &[tree.join("one.txt")]);
            (directory, path)
        },
        |(_, path)| {
            u64::try_from(spent(|| common::opened(path)).1.total().as_nanos()).unwrap_or(u64::MAX)
        },
    );
    let judged = FIRST_ENTRY_BUDGET
        .judged(&runs)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    eprintln!("{judged}");
    let directory = memory();
    let large = directory.path().join("large");
    fs::write(&large, vec![0_u8; LARGE_BYTES]).unwrap_or_else(|error| panic!("{}", said(&error)));
    let decoded = directory.path().join("large.tar.gz");
    created(&decoded, tar(Compression::Gzip), &[large]);
    // The breaker: a reader that decodes 256 MiB before its first entry is
    // counted beyond the budget, its own time the most of it.
    let (_, breaker) = spent(|| common::opened(&decoded));
    assert!(
        breaker.readers > 2 * FIRST_ENTRY,
        "a reader that decoded {LARGE_BYTES} bytes before its first entry was counted {breaker:?}"
    );
}

/// Verifies: REQ-CI-619. Technique: measured comparison (ten to
/// forty-five paired runs, the whole archive and the half). Oracle:
/// specification -- decision 0114's nine tenths of the speed in process,
/// as amended 2026-12-20; its breaker the listing done twice, half the
/// speed.
fn listing_keeps_nine_tenths_of_the_speed_in_process() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    on_one_processor(
        "listing_keeps_nine_tenths_of_the_speed_in_process",
        listing_kept,
    );
}

/// The listing's share and its breaker judged, every count on `processor`.
fn listing_kept(processor: usize) {
    let measuring = Measuring::new(memory());
    let listed = |times: usize| {
        move |measured: &Measured| {
            compared(
                processor,
                || {},
                || listed_in_process(&measured.path, measured.kind, measured.files),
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
        &[
            Kind::Tar(Compression::None),
            Kind::Tar(Compression::Zstd),
            Kind::SevenZ,
        ],
        listed(1),
    );
    assert!(beyond.is_empty(), "beyond the budget: {beyond:?}");
    // The breaker: the reader's listing done twice is counted beyond it.
    let twice = measuring.beyond("listing twice", &[Kind::Tar(Compression::None)], listed(2));
    assert!(
        !twice.is_empty(),
        "a listing done twice through the reader was counted within the budget"
    );
}

/// Verifies: REQ-CI-619. Technique: measured comparison (ten to
/// forty-five paired runs, the whole archive and the half). Oracle:
/// specification -- decision 0114's nine tenths of the speed in process,
/// as amended 2026-12-20; its breaker the extraction done twice, half the
/// speed.
fn extraction_keeps_nine_tenths_of_the_speed_in_process() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    on_one_processor(
        "extraction_keeps_nine_tenths_of_the_speed_in_process",
        extraction_kept,
    );
}

/// The extraction's share and its breaker judged, every count on
/// `processor`.
fn extraction_kept(processor: usize) {
    let measuring = Measuring::new(memory());
    let out = memory();
    let extracted = |times: usize| {
        let out = out.path();
        move |measured: &Measured| {
            compared(
                processor,
                || fresh(out),
                || extracted_in_process(&measured.path, measured.kind, out),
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
        &[
            Kind::Tar(Compression::None),
            Kind::Tar(Compression::Zstd),
            Kind::SevenZ,
        ],
        extracted(1),
    );
    assert!(beyond.is_empty(), "beyond the budget: {beyond:?}");
    // The breaker: the reader's extraction done twice is counted beyond it.
    let twice = measuring.beyond(
        "extraction twice",
        &[Kind::Tar(Compression::None)],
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
/// loads the machine during a run loads both sides of it, every count on
/// one processor as the budget's are. The archives and the files
/// extracted lie beneath the folder `ATOMOS_MEASURED_INTO` names (a
/// disk's, or a tmpfs other than `/dev/shm`, which is the budgets' memory
/// in this binary), or the test's scratch folder on the disk
/// ([`measured_into`]); a build measured for coverage says so. A
/// measurement, ignored: run it with --ignored when measurement 0195's
/// extraction share is measured again.
fn the_extraction_share_over_paired_runs() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    on_one_processor(
        "the_extraction_share_over_paired_runs",
        extraction_share_measured,
    );
}

/// A directory of the measurement's own beneath the folder
/// `ATOMOS_MEASURED_INTO` names, or the test's scratch folder on the disk:
/// where a person's files lie, never the budgets' memory ([`MEMORY`],
/// which a folder named `/dev/shm` is in this binary).
fn measured_into() -> tempfile::TempDir {
    std::env::var_os("ATOMOS_MEASURED_INTO").map_or_else(scratch, |folder| {
        tempfile::Builder::new()
            .prefix("archive-")
            .tempdir_in(folder)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
    })
}

/// Measurement 0195's twenty paired runs of the extraction share, every
/// count on `processor`.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, on its standard error beside the test harness's report, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn extraction_share_measured(processor: usize) {
    let measuring = Measuring::new(measured_into());
    let into = measured_into();
    let out = into.path().join("out");
    let mut extracted = |measured: &Measured| {
        compared(
            processor,
            || fresh(&out),
            || extracted_in_process(&measured.path, measured.kind, &out),
            || {
                extracted_by_reader(&measured.archive, &out);
                Vec::new()
            },
        )
    };
    for kind in [Kind::Tar(Compression::None), Kind::Tar(Compression::Zstd)] {
        let shares = measuring.paired(kind, PAIRED_RUNS, &mut extracted);
        let name = extension(kind).trim_start_matches('.');
        eprintln!(
            "{name}: extraction into {}, measured for coverage: {}, on processor {processor}; \
             {PAIRED_RUNS} paired runs: speed {}; cost {}",
            into.path().display(),
            cfg!(coverage),
            spread(shares.iter().map(|share| share.speed())),
            spread(shares.iter().map(|share| share.cost()))
        );
    }
}

/// Verifies: REQ-CI-619. Technique: boundary. Oracle: specification.
///
/// A run whose processes through the reader counted no time is no
/// measurement, and is judged as none of the speed: a median the gate
/// takes can only be lowered by it, never carried over the floor.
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

/// Verifies: REQ-CI-619. Technique: boundary (ten runs at the floor or
/// above and nine; one run under it among fifteen and among fourteen; ten
/// runs below; runs a load moved apart, to the most and one short of it;
/// three runs). Oracle: specification -- rule 45's judgement of a median,
/// whose counts are worked by hand in atomos-statistics: ten runs on one
/// side of the bound decide, one run on the other side takes fifteen.
fn a_share_is_decided_once_the_sequence_of_its_median_leaves_the_floor() {
    let runs = |speeds: &[f64], times: usize| -> Vec<f64> {
        speeds.iter().copied().cycle().take(times).collect()
    };
    // A run at the floor itself is within it.
    let mut within = vec![120.0; 9];
    within.push(90.0);
    assert_eq!(verdict(&within[..9]), None);
    assert_eq!(verdict(&within), Some(Standing::Within), "{within:?}");
    // One run under the floor: fifteen runs decide, fourteen do not.
    let short = runs(&[80.0], 1)
        .into_iter()
        .chain(std::iter::repeat_n(120.0, 14))
        .collect::<Vec<f64>>();
    assert_eq!(verdict(&short[..14]), None, "{short:?}");
    assert_eq!(verdict(&short), Some(Standing::Within), "{short:?}");
    let beyond = runs(&[60.0, 85.0, 89.9], 10);
    assert_eq!(verdict(&beyond), Some(Standing::Above), "{beyond:?}");
    // A machine whose load moved the runs apart: run 7.1 of the 2026-12-24
    // proof, whose median of fifteen, 88 %, failed the gate. Undecided to
    // the most runs, which its median judges.
    let apart = [
        74.0, 75.0, 77.0, 79.0, 80.0, 82.0, 85.0, 88.0, 97.0, 100.0, 103.0, 105.0, 105.0, 106.0,
        115.0,
    ];
    assert_eq!(verdict(&apart), None);
    assert_eq!(verdict(&runs(&apart, MOST_RUNS - 1)), None);
    assert_eq!(
        verdict(&runs(&apart, MOST_RUNS)),
        Some(Standing::AboveNarrowly)
    );
    let mut above = apart;
    above[7] = 90.0;
    assert_eq!(
        verdict(&runs(&above, MOST_RUNS)),
        Some(Standing::WithinNarrowly)
    );
    // Three runs never decide, however far from the floor.
    assert_eq!(verdict(&[56.0, 101.0, 102.0]), None);
}

/// The median of `values`, Hyndman and Fan's ([`Sample::median`]): nought
/// of none.
fn median(values: impl Iterator<Item = f64>) -> f64 {
    let values: Vec<f64> = values.collect();
    Sample::new(&values).map_or(0.0, |sample| sample.median())
}

/// The median of `values`, in per cent, with their least, quartiles and
/// most, each Hyndman and Fan's ([`Sample::quantile`]).
fn spread(values: impl Iterator<Item = f64>) -> String {
    let values: Vec<f64> = values.collect();
    let sample = Sample::new(&values).expect("runs, each a finite share");
    format!(
        "median {:.0} % (least {:.0} %, quartiles {:.0} % and {:.0} %, most {:.0} %; each run: {})",
        sample.median(),
        sample.least(),
        sample.quantile(Level::percent::<25>()),
        sample.quantile(Level::percent::<75>()),
        sample.most(),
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
    /// The files laid out in `directory`.
    fn new(directory: tempfile::TempDir) -> Self {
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

    /// The archives of the files, and of half of them, of `kind`, opened
    /// through their readers.
    fn archives(&self, kind: Kind) -> [Measured; 2] {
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
                .join(format!("{files}{}", extension(kind)));
            if !path.exists() {
                match kind {
                    Kind::Tar(compression) => created(&path, tar(compression), paths),
                    Kind::SevenZ => stored_7z(&path, paths),
                }
            }
            Measured {
                archive: common::opened(&path),
                path,
                kind,
                files,
            }
        })
    }

    /// The shares of `runs` paired runs of `counted` -- [`compared`]'s
    /// counts on one measured archive -- on the archives of `kind`
    /// ([`pair`]).
    fn paired(
        &self,
        kind: Kind,
        runs: usize,
        counted: &mut impl FnMut(&Measured) -> [Duration; 3],
    ) -> Vec<Share> {
        let archives = self.archives(kind);
        (0..runs).map(|_| pair(&archives, counted)).collect()
    }

    /// What of `work` went beyond the share, on each of `kinds`:
    /// paired runs of `counted` ([`pair`]), as many as their [`verdict`]
    /// takes.
    #[expect(
        clippy::disallowed_macros,
        clippy::print_stderr,
        reason = "a test's own lines, on its standard error beside the test harness's report, are no tool's output (CONTRIBUTING.md §6b)"
    )]
    fn beyond(
        &self,
        work: &str,
        kinds: &[Kind],
        mut counted: impl FnMut(&Measured) -> [Duration; 3],
    ) -> Vec<String> {
        let mut beyond = Vec::new();
        for &kind in kinds {
            let archives = self.archives(kind);
            let mut shares: Vec<Share> = Vec::new();
            let standing = loop {
                let speeds: Vec<f64> = shares.iter().map(|share| share.speed()).collect();
                if let Some(standing) = verdict(&speeds) {
                    break standing;
                }
                shares.push(pair(&archives, &mut counted));
            };
            // The reader's own time counted, whether it was started for the
            // work or ran before it.
            let reader = median(shares.iter().map(|share| share.reader.as_secs_f64()));
            assert!(
                reader > 0.0,
                "{work}: no processor time of a reader was counted: {shares:?}"
            );
            let speed = median(shares.iter().map(|share| share.speed()));
            let name = extension(kind).trim_start_matches('.');
            let runs = shares.len();
            let decided = if standing.decided() {
                "decided by the 99 % confidence sequence of their median"
            } else {
                "undecided at the most runs, the 99 % confidence sequence of their median holding \
                 the floor, judged by their median"
            };
            eprintln!(
                "{name}: {work} of the second half of the files, {runs} paired runs, {decided}: \
                 speed {}; cost {}",
                spread(shares.iter().map(|share| share.speed())),
                spread(shares.iter().map(|share| share.cost()))
            );
            if !standing.holds() {
                beyond.push(format!(
                    "{name}: {work} of the second half of the files kept {speed:.0} % of the \
                     speed in the engine's process alone, at the median of {runs} paired runs, \
                     {decided}: {shares:?}"
                ));
            }
        }
        beyond
    }
}

/// A paired run of `counted` on `archives`, the whole archive and then the
/// half: the share of what grows with it.
fn pair(archives: &[Measured; 2], counted: &mut impl FnMut(&Measured) -> [Duration; 3]) -> Share {
    let [whole, half] = [0, 1].map(|at| counted(&archives[at]));
    Share::of(whole, half)
}

/// How the `speeds` of paired runs, in per cent, stand against the floor
/// of [`SHARE`] tenths by rule 45's judgement of their median
/// ([`BudgetSequence::median_of_runs`]): none while a run more is wanted
/// -- the 99 % confidence sequence of their median holds the floor and
/// fewer than [`MOST_RUNS`] were taken -- else decided at the floor or
/// above it, within, or wholly below it, beyond, or, at the most runs,
/// judged by their median, undecided. A quiet machine decides after ten,
/// a loaded one takes more, and three runs never decide. The floor is a
/// lower bound and the judgement's an upper one: each speed and the floor
/// are judged negated, whose median is the median negated.
fn verdict(speeds: &[f64]) -> Option<Standing> {
    let mut judged =
        BudgetSequence::median_of_runs(-f64::from(SHARE) * 10.0).expect("a finite floor");
    for speed in speeds {
        judged.observe(-speed).expect("a finite speed");
    }
    if judged.wants_more(MOST_RUNS) {
        None
    } else {
        judged.standing()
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
    /// What it is.
    kind: Kind,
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

/// What an archive measured is: a tar archive compressed as said, or a 7z
/// archive of one solid folder whose coder copies -- 7z's hardest case, as
/// a plain tar archive is tar's: a coder decodes as fast in either process,
/// and the channel's share is the largest where it decodes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A tar archive, compressed as said.
    Tar(Compression),
    /// A 7z archive, stored.
    SevenZ,
}

/// The extension an archive of `kind` is given, its dot first.
fn extension(kind: Kind) -> &'static str {
    match kind {
        Kind::Tar(compression) => tar(compression)
            .default_type()
            .and_then(|kind| kind.extensions.first().copied())
            .unwrap_or(".tar"),
        Kind::SevenZ => ".7z",
    }
}

/// The processor time of the engine's `own` work, and of the same work
/// `through` the reader in the engine's process and in its readers', one
/// after the other, each after `prepared`, which is not counted. What
/// `through` opens is held until it is counted, and each reader counted
/// is asserted held to `processor`, as this process is.
fn compared(
    processor: usize,
    mut prepared: impl FnMut(),
    mut own: impl FnMut(),
    mut through: impl FnMut() -> Vec<reading::Archive>,
) -> [Duration; 3] {
    prepared();
    let ((), own) = spent(&mut own);
    prepared();
    let (opened, through) = spent(&mut through);
    let readers = reader_ids();
    assert!(!readers.is_empty(), "no reader runs to be counted");
    for reader in readers {
        let id = reader.as_raw_nonzero().get().cast_unsigned();
        assert_eq!(
            processors_of(id),
            [processor],
            "the reader {id} was counted on processors other than this process's"
        );
    }
    drop(opened);
    [own.total(), through.own, through.readers]
}

/// `measured` -- the work of the test `test` of this binary, given the one
/// processor it counts on -- done in a process of its own, held to that
/// processor from its start: this binary started again for that test
/// alone, from a thread held to the processor the test's thread is on,
/// with [`HELD_TO`] naming it. The process's threads, the one every reader
/// is started from among them, and each reader inherit the hold
/// (`atomos_testkit::budget::held`); no other test of this process does. Run so,
/// the test finds the variable set, asserts the hold, and does its work --
/// an ignored test too, as the run that started it asked for it. What the
/// process said is said on this program's standard error, each line
/// indented; its failure is this test's, with what it said, and so is a
/// process that ran no test or more than one.
/// Its bound is one beyond any delay, rule 45's for a wait that only
/// liveness bounds: no category of rule 35 names a test program run to its
/// end, and a share's test runs from four to more than twenty minutes on a
/// loaded build machine -- the extraction's took 382 to 704 s between its
/// quartiles held and up to 1326 s, unheld up to 1366 s, eight at once
/// beside other lanes' work on 64 processors (measurement 0427) -- so it
/// takes the longest, the acceptance run's three hours.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, on its standard error beside the test harness's report, are no tool's output (CONTRIBUTING.md §6b)"
)]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn on_one_processor(test: &str, measured: impl FnOnce(usize)) {
    if let Ok(processor) = std::env::var(HELD_TO) {
        let processor: usize = processor.parse().expect("a processor's number");
        assert_eq!(
            processors_of(std::process::id()),
            [processor],
            "this process was not started held to processor {processor}"
        );
        measured(processor);
        return;
    }
    let processor = this_processor();
    let ran = held::done_on(processor, || {
        Run::new(std::env::current_exe().expect("this test's binary"))
            .args([
                "--exact",
                test,
                "--include-ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(HELD_TO, processor.to_string())
            .timeout(Timeout::Acceptance)
            .stderr_to_stdout()
            .output()
            // Said in the held thread, whose panic `done_on` carries on.
            .unwrap_or_else(|error| {
                panic!("{test}, held to processor {processor}: {}", said(&error))
            })
    });
    let told = String::from_utf8_lossy(&ran.stdout);
    // Indented: the process's own report (`test result: ...`) is no line
    // of this program's for a reader of the test log.
    for line in told.lines() {
        eprintln!("    {line}");
    }
    assert!(
        ran.status.success() && told.contains("test result: ok. 1 passed;"),
        "{test}, held to processor {processor}, {}: {told}",
        ran.status
    );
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

/// The processor time of each reader this process runs ([`reader_ids`]),
/// by its process ID, each read once it waits ([`waiting`]).
fn readers() -> BTreeMap<Pid, Duration> {
    reader_ids()
        .into_iter()
        .map(|pid| (pid, waiting(pid)))
        .collect()
}

/// Each reader this process runs, by its process ID: the children of its
/// threads, the one every helper is started from among them.
fn reader_ids() -> Vec<Pid> {
    let mut readers = Vec::new();
    for task in fs::read_dir("/proc/self/task").unwrap_or_else(|error| panic!("{}", said(&error))) {
        let task = task.unwrap_or_else(|error| panic!("{}", said(&error)));
        // A thread gone meanwhile started none.
        let children = fs::read_to_string(task.path().join("children")).unwrap_or_default();
        readers.extend(
            children
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
                .filter_map(Pid::from_raw),
        );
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
    clock_elapsed(ClockId::ProcessCpuTime(pid)).unwrap_or_else(|error| panic!("{}", said(&error)))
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

/// The archive of `kind` at `path` listed in this process, as the engine
/// would list it without the reader: an entry of each member, its name
/// checked as a member's name, and their listing, of `files` files.
fn listed_in_process(path: &Path, kind: Kind, files: usize) {
    match kind {
        Kind::Tar(compression) => tar_listed_in_process(path, compression, files),
        Kind::SevenZ => seven_zip_listed_in_process(path, files),
    }
}

/// The 7z archive at `path` listed in this process: its headers read by
/// atomos's 7z reader, held to the bounds the reader program is.
fn seven_zip_listed_in_process(path: &Path, files: usize) {
    let mut file =
        BufReader::new(fs::File::open(path).unwrap_or_else(|error| panic!("{}", said(&error))));
    let archive = sevenz::read(&mut file, &seven_zip_bounds())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let limits = Limits::default();
    let entries = archive
        .entries()
        .iter()
        .enumerate()
        .map(|(position, member)| {
            let folder = member.kind == sevenz::Kind::Directory;
            Entry {
                path: Name::read(member.name.as_bytes(), Form::Normalised, limits.names)
                    .expect("a name the engine takes"),
                kind: if folder {
                    EntryKind::Folder
                } else {
                    EntryKind::File
                },
                size: (!folder).then_some(member.size),
                packed: member.packed,
                modified: member.modified_unix().map(Modified::Unix),
                mode: member.unix_mode(),
                encrypted: member.encrypted,
                position,
            }
        })
        .collect();
    let listing = Listing::new(entries, Vec::new(), &limits, &Control::new())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(listing.files().len(), files);
}

/// The bounds the reader program holds a 7z archive to: no bound on the
/// sizes, the engine's, and the decoders' memory.
fn seven_zip_bounds() -> atomos_archive_read::limits::Limits {
    atomos_archive_read::limits::Limits {
        entries: Limits::default().entries,
        name_bytes: usize::MAX,
        entry_bytes: u64::MAX,
        expanded_bytes: u64::MAX,
        ratio: u64::MAX,
        memory: decoding::DECODER_MEMORY,
        ..atomos_archive_read::limits::Limits::default()
    }
}

/// The tar archive at `path` listed in this process, as the engine listed
/// it before the reader.
fn tar_listed_in_process(path: &Path, compression: Compression, files: usize) {
    let file = fs::File::open(path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut archive = Reader::new(decoding::decoder(
        compression,
        BufReader::new(file),
        decoding::STREAMED,
    ));
    let limits = Limits::default();
    let mut entries = Vec::new();
    while let Some(member) = archive
        .next_member()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
    {
        let folder = member.kind == atomos_archive::tar::Kind::Directory;
        entries.push(Entry {
            path: Name::read(&member.name, Form::Normalised, limits.names)
                .expect("a name the engine takes"),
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

/// The archive of `kind` at `path` extracted in this process into `out`,
/// as the engine would extract it without the reader: its folders made,
/// its files staged, dated and published in one batch, and its folders
/// dated last.
fn extracted_in_process(path: &Path, kind: Kind, out: &Path) {
    match kind {
        Kind::Tar(compression) => tar_extracted_in_process(path, compression, out),
        Kind::SevenZ => seven_zip_extracted_in_process(path, out),
    }
}

/// The 7z archive at `path` extracted in this process into `out`: its
/// folder decoded once by atomos's 7z reader, each entry's data held to its
/// size and CRC-32.
fn seven_zip_extracted_in_process(path: &Path, out: &Path) {
    let mut file =
        BufReader::new(fs::File::open(path).unwrap_or_else(|error| panic!("{}", said(&error))));
    let archive = sevenz::read(&mut file, &seven_zip_bounds())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let destination = Destination::open(out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let limits = Limits::default();
    let mut batch = destination.batch(None);
    let mut folders = Vec::new();
    let all: Vec<usize> = (0..archive.entries().len()).collect();
    archive
        .extract(&mut file, &all, |number, data| {
            let member = &archive.entries()[number];
            let target = Name::read(member.name.as_bytes(), Form::Normalised, limits.names)
                .expect("a name the engine takes");
            let modified = member.modified_unix().unwrap_or(0);
            if member.kind == sevenz::Kind::Directory {
                destination
                    .folder(&target)
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
                folders.push((target, modified));
                return Ok(());
            }
            let there = destination
                .existing(&target)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            assert!(there.is_none(), "an empty destination");
            let mut staged = destination
                .file(&target, member.unix_mode().unwrap_or(0o644), false, None)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
            io::copy(data, staged.file())?;
            let seconds = u64::try_from(modified).unwrap_or(0);
            let _ = staged
                .file()
                .set_modified(UNIX_EPOCH + Duration::from_secs(seconds));
            batch
                .add(staged)
                .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
            Ok::<(), sevenz::Error>(())
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    batch
        .publish()
        .unwrap_or_else(|unpublished| panic!("{}", said(&unpublished.source)));
    drop(batch);
    for (folder, modified) in folders.iter().rev() {
        let _ = destination.touch(folder, *modified);
    }
}

/// A 7z archive at `path` of the trees at `paths`, each named by its last
/// component as `created` names a tar archive's, as 7-Zip lays one out
/// with `-m0=Copy` (its 7zFormat.txt): one solid folder whose one coder
/// copies, each file a substream with its CRC-32, each folder an empty
/// stream, names, times and attributes -- the Unix mode in their high
/// half -- for every entry.
fn stored_7z(path: &Path, paths: &[PathBuf]) {
    let mut members = Vec::new();
    for root in paths {
        let parent = root.parent().unwrap_or(Path::new(""));
        walked(root, parent, &mut members);
    }
    let mut data = Vec::new();
    let mut sizes = Vec::new();
    let mut digests = Vec::new();
    for (_, contents) in &members {
        if let Some(contents) = contents {
            data.extend_from_slice(contents);
            sizes.push(contents.len() as u64);
            digests.extend(atomos_checksum::IEEE.checksum(contents).to_le_bytes());
        }
    }
    let mut header = vec![0x01, 0x04, 0x06];
    header.extend(number(0));
    header.extend(number(1));
    header.push(0x09);
    header.extend(number(data.len() as u64));
    header.push(0x00);
    // The folder: one coder, Copy, whose identifier is one byte of 0.
    header.extend([0x07, 0x0b, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0c]);
    header.extend(number(data.len() as u64));
    header.push(0x00);
    header.extend([0x08, 0x0d]);
    header.extend(number(sizes.len() as u64));
    header.push(0x09);
    for size in &sizes[..sizes.len().saturating_sub(1)] {
        header.extend(number(*size));
    }
    header.extend([0x0a, 0x01]);
    header.extend(digests);
    header.extend([0x00, 0x00]);
    header.push(0x05);
    header.extend(number(members.len() as u64));
    let mut empty = vec![0_u8; members.len().div_ceil(8)];
    let mut names = vec![0x00];
    let mut times = vec![0x01, 0x00];
    let mut attributes = vec![0x01, 0x00];
    for (at, (name, contents)) in members.iter().enumerate() {
        if contents.is_none() {
            empty[at / 8] |= 0x80 >> (at % 8);
        }
        for unit in name.encode_utf16().chain([0]) {
            names.extend(unit.to_le_bytes());
        }
        // 2027-01-01 as a FILETIME: 100 ns since 1601.
        times.extend(((1_798_761_600 + 11_644_473_600) * 10_000_000_u64).to_le_bytes());
        let (windows, mode): (u32, u32) = if contents.is_none() {
            (0x10, 0o40_755)
        } else {
            (0x20, 0o100_644)
        };
        attributes.extend((windows | 0x8000 | (mode << 16)).to_le_bytes());
    }
    for (property, value) in [
        (0x0e, empty),
        (0x11, names),
        (0x14, times),
        (0x15, attributes),
    ] {
        header.push(property);
        header.extend(number(value.len() as u64));
        header.extend(value);
    }
    header.extend([0x00, 0x00]);
    let mut start = Vec::new();
    start.extend((data.len() as u64).to_le_bytes());
    start.extend((header.len() as u64).to_le_bytes());
    start.extend(atomos_checksum::IEEE.checksum(&header).to_le_bytes());
    let mut archive = sevenz::SIGNATURE.to_vec();
    archive.extend([0, 4]);
    archive.extend(atomos_checksum::IEEE.checksum(&start).to_le_bytes());
    archive.extend(start);
    archive.extend(data);
    archive.extend(header);
    fs::write(path, archive).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// What is beneath `path`, `path` first, added to `members` in a sorted
/// walk -- each name its path beneath `parent`, each file with its
/// contents, a folder with none.
fn walked(path: &Path, parent: &Path, members: &mut Vec<(String, Option<Vec<u8>>)>) {
    let name = path
        .strip_prefix(parent)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .to_str()
        .expect("a measured file's name is UTF-8")
        .to_owned();
    if path.is_dir() {
        members.push((name, None));
        let mut children: Vec<PathBuf> = fs::read_dir(path)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .map(|child| child.map(|child| child.path()))
            .collect::<Result<_, _>>()
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        children.sort();
        for child in children {
            walked(&child, parent, members);
        }
    } else {
        let contents = fs::read(path).unwrap_or_else(|error| panic!("{}", said(&error)));
        members.push((name, Some(contents)));
    }
}

/// `value` as a 7z number: the first byte's leading ones count the bytes
/// that follow it, little-endian, its other bits the highest.
fn number(value: u64) -> Vec<u8> {
    for extra in 0..8_usize {
        if value < 1 << (7 * extra + 7) {
            let mask = !(0xff_u8 >> extra);
            let high = u8::try_from(value >> (8 * extra)).expect("below the mask");
            let mut out = vec![mask | high];
            out.extend_from_slice(&value.to_le_bytes()[..extra]);
            return out;
        }
    }
    let mut out = vec![0xff];
    out.extend(value.to_le_bytes());
    out
}

/// The tar archive at `path` extracted in this process into `out`, as the
/// engine extracted it before the reader.
fn tar_extracted_in_process(path: &Path, compression: Compression, out: &Path) {
    let file = fs::File::open(path).unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut archive = Reader::new(decoding::decoder(
        compression,
        BufReader::new(file),
        decoding::STREAMED,
    ));
    let destination = Destination::open(out).unwrap_or_else(|error| panic!("{}", said(&error)));
    let limits = Limits::default();
    let mut batch = destination.batch(None);
    let mut folders = Vec::new();
    while let Some(member) = archive
        .next_member()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
    {
        let target = Name::read(&member.name, Form::Normalised, limits.names)
            .expect("a name the engine takes");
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
