// SPDX-License-Identifier: Apache-2.0

//! `delay-accounting`: what the kernel's delay accounting costs, measured
//! on the machine on the two paths a claim can make it work on at will
//! (roadmap M7.93, measurement 0464; decision 0263).
//!
//! **Why it is asked.** Delay accounting (`kernel.task_delayacct`, off by
//! default since Linux 5.14) times each task's waits for block I/O, a
//! swap-in, reclaim, thrashing and compaction; the kernel's own
//! documentation says it costs "a small amount of overhead in the
//! scheduler". The study behind the readers of waiting (M7.93) recommends
//! that it stays off until that cost is measured. This claim measures it
//! where it can be made to work at will: in the scheduler, and around a
//! wait for a block device. Measurement 0464 recommends nothing as
//! measured until a machine has run it.
//!
//! **Two loads, each on a path the switch adds work to.** The first is the
//! scheduler's own work: two threads of the harness's own hand a token of
//! one byte back and forth through two pipes, each blocking in its read
//! until the other wakes it, for [`HAND_OVERS`] hand-overs a round -- each
//! hand-over a thread woken and switched to, the path the kernel's words
//! name. The second is a wait for a block device: [`READS`] reads a round
//! of one [`BLOCK`] of the machine's own disk past the page cache
//! (`O_DIRECT`), at places spread over its first [`SPAN_BLOCKS`] blocks, so
//! that the reader sleeps in `io_schedule` until the device answers --
//! the sleep around which the switch's block-I/O hook
//! (`delayacct_blkio_start` and `_end`) times every wait. The disk is only
//! read, never written. It is the first of `/sys/block` that is no loop,
//! RAM, compressed-RAM or optical device, holds something and is not
//! removable, said in the record; a machine with none is `unmet`, nothing
//! written. A write would not serve: atomos's `/var` is a layer in memory,
//! and ZFS's own commit waits without `io_schedule`.
//!
//! **The hook is proved reached.** The kernel counts each thread's waits
//! for block I/O while delay accounting is on (`delayacct_blkio_ticks`,
//! the 42nd field of `/proc/thread-self/stat`, in clock ticks); the
//! reading thread's count over the rounds with it on must have grown, or
//! the reads never waited in `io_schedule` and the run is `invalid`. The
//! ticks seen with it on and off are recorded. The hooks of a swap-in, of
//! reclaim, of thrashing and of compaction are reached only by a machine
//! short of memory, which no claim makes of a person's laptop: their cost
//! stays unmeasured, and the record says so.
//!
//! The threads are left to the scheduler on any processor, as a person's
//! programs are, and started anew each round after its setting is
//! written, so that every task measured was made under it; the reads
//! follow the hand-overs under the same setting. A load's time is read on
//! the monotonic clock around its own work alone; no external program and
//! no shell take part.
//!
//! **The settings take turns, so that drift is shared.** The claim's first
//! act is to write the setting it found, which changes nothing and shows
//! that the kernel takes its writes -- a run without root is `unmet`
//! before any load. After one round unmeasured of both loads, which warms
//! the caches, the processors' clocks and the disk, each round measures
//! the setting `0` and `1`, in the order `0 1`, then `1 0` (ABBA): a drift
//! that grows evenly over the run -- the processor warming, the machine's
//! other work -- falls on both settings alike. [`ROUNDS`] rounds a setting
//! are taken unless `--cycles` says otherwise, at most [`MOST_ROUNDS`].
//!
//! **What is recorded.** For each load, each setting's median time an
//! operation -- a hand-over, a block read -- over the rounds and its least
//! and most, in nanoseconds; the cost, the median with delay accounting on
//! less the median with it off, in nanoseconds and per mille of the latter
//! -- the headlines; every round's time, the spread of each setting (the
//! median absolute deviation, scaled) and the Hodges-Lehmann shift of on
//! against off with its exact interval at 99 % (atomos-statistics' one
//! comparison, decision 0343) as evidence; the device read and those
//! passed over; the block-I/O ticks; and the setting found before the
//! claim. The verdict is `recorded`: a measurement, held to no bound.
//!
//! **The setting is written back on every way out.** A guard holds the
//! value found and writes it back when the claim ends, on an error and
//! while a panic unwinds alike; where the kernel refuses it, the record
//! says so. A machine whose kernel has no setting -- one built without
//! `CONFIG_TASK_DELAY_ACCT` --, that has no disk to read, or that refuses
//! the claim's first write, as it refuses anyone but root, is `unmet`,
//! nothing written; a write refused later or a load that could not be
//! made leaves it `invalid`.

use std::fs::{File, OpenOptions};
use std::io::{self, PipeReader, PipeWriter, Read as _, Write as _};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_statistics::{Level, Sample, compared};
use atomos_syscall::fs::OFlags;

use crate::command::Settings;
use crate::machine::{self, Machine};
use crate::record::{Measure, Record, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "delay-accounting";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["M7.93", "0464", "0263"];

/// The kernel's switch of delay accounting: `0` off, `1` on.
pub const SETTING: &str = "/proc/sys/kernel/task_delayacct";

/// Rounds a setting where `--cycles` gives none: fifteen. The exact 99 %
/// interval of the comparison needs five a side at the least, where it is
/// the range of every difference; three times as many narrow it.
pub const ROUNDS: u32 = 15;

/// The most rounds a setting a run takes: sixty. The exact interval
/// counts the arrangements of the two settings' rounds, `C(2n, n)` of them
/// for `n` a side, in atomos-statistics' 128 bits, which hold them up to
/// 65 a side and overflow past it. With the round unmeasured, 121 rounds:
/// at 10 us a hand-over, slower than any processor atomos runs on
/// switches, a second of hand-overs a round, and at 6 ms a block read --
/// a spinning disk's short seek within [`SPAN_BLOCKS`] and half a turn at
/// 7,200 a minute; a solid-state disk answers in 0.02 to 0.2 ms -- 3 s
/// of reads: at most some 8 minutes, within the ten `cargo xtask hardware`
/// gives a claim.
pub const MOST_ROUNDS: u32 = 60;

/// The round trips of the token a round: each two hand-overs.
pub const ROUND_TRIPS: u32 = 50_000;

/// The hand-overs a round: a hundred thousand, so that a round, at a
/// microsecond or more a hand-over, takes a tenth of a second or more, far
/// above the monotonic clock's resolution and the threads' start.
pub const HAND_OVERS: u32 = 2 * ROUND_TRIPS;

/// The block reads a round: five hundred. At 20 us a read, faster than
/// any solid-state disk answers a read of 4 KiB from its flash, a round
/// with delay accounting on waits 10 ms -- a clock tick at Linux's 100 a
/// second --, and the 15 such rounds of a run 15 ticks or more; at the 80
/// us a fast solid-state disk takes, 60.
pub const READS: u32 = 500;

/// The bytes of each read: one block of 4 KiB, a multiple of every
/// device's logical block, so that a read past the cache is aligned.
pub const BLOCK: usize = 4096;

/// The blocks the reads are spread over at most: the device's first 256
/// MiB, so that a spinning disk seeks little.
pub const SPAN_BLOCKS: u64 = 65_536;

/// The step between two reads, in blocks: a prime, so that the reads of a
/// run fall on ever other blocks of the span, never the ones read just
/// before, which a disk may hold in its own cache.
const STRIDE: u64 = 7_919;

/// The kinds of `/sys/block`'s devices that are no disk of the machine's,
/// by the start of their names, and what each is.
const NO_DISK: [(&str, &str); 4] = [
    ("loop", "a loop device"),
    ("zram", "compressed memory"),
    ("ram", "memory"),
    ("sr", "an optical drive"),
];

/// A block in memory aligned to [`BLOCK`], as a read past the cache must
/// be.
#[repr(C, align(4096))]
struct Aligned([u8; BLOCK]);

/// What a load says whose partner thread panicked, which its loop never
/// does.
const PANICKED: &str = "the partner thread panicked";

/// Delay accounting off.
const OFF: i64 = 0;

/// Delay accounting on.
const ON: i64 = 1;

/// What one round's reads took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// Their time, in nanoseconds.
    pub nanoseconds: i64,
    /// How far the reading thread's count of block-I/O waits grew over
    /// them, in clock ticks (`delayacct_blkio_ticks`).
    pub ticks: u64,
}

/// What the claim does to the machine: the kernel's setting written, and
/// the loads made and timed.
pub trait Switches {
    /// `value` written to the kernel's [`SETTING`].
    ///
    /// # Errors
    ///
    /// [`machine::Error`] where it could not be written, or the kernel
    /// refused it.
    fn set(&mut self, value: i64) -> Result<(), machine::Error>;

    /// `round_trips` round trips of a token between two threads, each
    /// hand-over a thread woken from a blocking read: the nanoseconds they
    /// took.
    ///
    /// # Errors
    ///
    /// The pipes' or the threads' error, where the load could not be made.
    fn handed_over(&mut self, round_trips: u32) -> Result<i64, io::Error>;

    /// The disk the reads are of, chosen: what the record says of it and
    /// of the devices passed over.
    ///
    /// # Errors
    ///
    /// [`Diskless`] where the machine has none, each device passed over
    /// said.
    fn device(&mut self) -> Result<String, Diskless>;

    /// `reads` reads of one [`BLOCK`] of the chosen disk past the page
    /// cache: their time and the reading thread's block-I/O ticks over
    /// them.
    ///
    /// # Errors
    ///
    /// The device's or the thread's error, where the load could not be
    /// made; no disk chosen.
    fn read_blocks(&mut self, reads: u32) -> Result<Reading, io::Error>;
}

/// A disk chosen for the reads.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Disk {
    /// Its device.
    path: PathBuf,
    /// The blocks the reads are spread over: its size in [`BLOCK`]s, at
    /// most [`SPAN_BLOCKS`], at least one.
    blocks: u64,
}

/// The machine's own setting, written through its files, the harness's
/// own threads, and its reads of the machine's disk.
#[derive(Debug)]
pub struct Threads {
    /// The machine.
    machine: Machine,
    /// The disk chosen.
    disk: Option<Disk>,
    /// The reads made so far, which place the next.
    next: u64,
}

impl Threads {
    /// The loads of `machine`, no disk chosen yet.
    #[must_use]
    pub const fn of(machine: Machine) -> Self {
        Self {
            machine,
            disk: None,
            next: 0,
        }
    }
}

impl Switches for Threads {
    fn set(&mut self, value: i64) -> Result<(), machine::Error> {
        self.machine.write(SETTING, &value.to_string())
    }

    fn handed_over(&mut self, round_trips: u32) -> Result<i64, io::Error> {
        let (from_first, mut to_partner) = io::pipe()?;
        let (mut from_partner, to_first) = io::pipe()?;
        let partner = std::thread::Builder::new()
            .name(CLAIM.to_owned())
            .spawn(move || echoed(from_first, to_first, round_trips))?;
        let mut token = [0_u8; 1];
        let started = Instant::now();
        for _ in 0..round_trips {
            to_partner.write_all(&token)?;
            from_partner.read_exact(&mut token)?;
        }
        let took = started.elapsed();
        let ended = partner.join().map_err(|_| io::Error::other(PANICKED))?;
        ended?;
        Ok(nanoseconds(took))
    }

    fn device(&mut self) -> Result<String, Diskless> {
        let (name, bytes, passed) = chosen(&self.machine)?;
        let path = self.machine.path(&format!("/dev/{name}"));
        let said = format!(
            "the reads are of {}, {bytes} bytes, past its page cache, never written; {}",
            path.display(),
            passed_over(&passed)
        );
        self.disk = Some(Disk {
            path,
            blocks: (bytes / BLOCK as u64).clamp(1, SPAN_BLOCKS),
        });
        Ok(said)
    }

    fn read_blocks(&mut self, reads: u32) -> Result<Reading, io::Error> {
        let disk = self
            .disk
            .as_ref()
            .ok_or_else(|| io::Error::other("no disk was chosen to read"))?;
        let device = past_the_cache(&disk.path)?;
        let mut block = Box::new(Aligned([0; BLOCK]));
        let before = blkio_ticks()?;
        let started = Instant::now();
        for read in 0..u64::from(reads) {
            device.read_exact_at(&mut block.0, place(self.next + read, disk.blocks))?;
        }
        let took = started.elapsed();
        let after = blkio_ticks()?;
        self.next += u64::from(reads);
        Ok(Reading {
            nanoseconds: nanoseconds(took),
            ticks: after.saturating_sub(before),
        })
    }
}

/// A machine without a disk the reads may be of.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the machine has no disk to read past its page cache: {passed}")]
pub struct Diskless {
    /// The devices passed over, each with why, said.
    pub passed: String,
}

/// The first disk of the machine's `/sys/block` the reads may be of: its
/// name, its size in bytes, and each device passed over before it with
/// why; or [`Diskless`], with each passed over.
fn chosen(machine: &Machine) -> Result<(String, u64, Vec<String>), Diskless> {
    let mut passed = Vec::new();
    for name in machine.names("/sys/block") {
        if let Some((_, kind)) = NO_DISK.iter().find(|(start, _)| name.starts_with(start)) {
            passed.push(format!("{name} ({kind})"));
            continue;
        }
        let sectors = machine.integer(&format!("/sys/block/{name}/size"));
        let removable = machine.integer(&format!("/sys/block/{name}/removable"));
        match (sectors, removable) {
            (Ok(sectors), Ok(0)) if sectors > 0 => {
                let bytes = sectors.cast_unsigned().saturating_mul(512);
                return Ok((name, bytes, passed));
            }
            (Ok(_), Ok(0)) => passed.push(format!("{name} (empty)")),
            (Ok(_), Ok(_)) => passed.push(format!("{name} (removable)")),
            _ => passed.push(format!(
                "{name} (its size or whether it is removable unread)"
            )),
        }
    }
    Err(Diskless {
        passed: passed_over(&passed),
    })
}

/// The devices `passed` over, said.
fn passed_over(passed: &[String]) -> String {
    if passed.is_empty() {
        "no device passed over".to_owned()
    } else {
        format!("passed over: {}", passed.join(", "))
    }
}

/// The place in bytes of the `read`th read over `blocks` blocks: spread
/// by [`STRIDE`], aligned to [`BLOCK`].
const fn place(read: u64, blocks: u64) -> u64 {
    read.wrapping_mul(STRIDE) % blocks * BLOCK as u64
}

/// The device at `path` opened to be read past the page cache.
fn past_the_cache(path: &std::path::Path) -> Result<File, io::Error> {
    OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::DIRECT.bits().cast_signed())
        .open(path)
}

/// The calling thread's count of its waits for block I/O, in clock ticks.
fn blkio_ticks() -> Result<u64, io::Error> {
    ticks_in(std::path::Path::new("/proc/thread-self/stat"))
}

/// The count of waits for block I/O the thread's `stat` at `path` says.
fn ticks_in(path: &std::path::Path) -> Result<u64, io::Error> {
    let text = std::fs::read_to_string(path)?;
    delayed_ticks(&text).ok_or_else(|| {
        io::Error::other(format!(
            "{} says no count of waits for block I/O in its 42nd field",
            path.display()
        ))
    })
}

/// The 42nd field of a thread's `stat` `text`, `delayacct_blkio_ticks`
/// (proc(5)): the fields after the command's closing parenthesis, the
/// state the third.
fn delayed_ticks(text: &str) -> Option<u64> {
    let (_, after) = text.rsplit_once(')')?;
    after.split_ascii_whitespace().nth(42 - 3)?.parse().ok()
}

/// `took` in nanoseconds, at most `i64::MAX`.
fn nanoseconds(took: Duration) -> i64 {
    i64::try_from(took.as_nanos()).unwrap_or(i64::MAX)
}

/// The partner's side of the load: `round_trips` times the token read
/// from `from` and handed back through `to`.
fn echoed(mut from: PipeReader, mut to: PipeWriter, round_trips: u32) -> Result<(), io::Error> {
    let mut token = [0_u8; 1];
    for _ in 0..round_trips {
        from.read_exact(&mut token)?;
        to.write_all(&token)?;
    }
    Ok(())
}

/// The setting as it was found, written back when the guard is dropped:
/// on every way out of the measurement, a panic's among them.
struct Restoring<'switches, S: Switches> {
    /// What writes it.
    switches: &'switches mut S,
    /// The value found.
    original: i64,
    /// Whether it was written back already, or nothing was changed.
    done: bool,
}

impl<S: Switches> Restoring<'_, S> {
    /// The value found written back, once: what the kernel said.
    fn restore(&mut self) -> Result<(), machine::Error> {
        self.done = true;
        self.switches.set(self.original)
    }
}

impl<S: Switches> Drop for Restoring<'_, S> {
    fn drop(&mut self) {
        if !self.done {
            // A panic unwinds: nothing is left to say a refusal to.
            let _refused = self.switches.set(self.original);
        }
    }
}

/// Why the rounds were not measured.
enum Fault {
    /// The kernel refused `value`; `first` where it was the claim's first
    /// write, which changed nothing.
    Refused {
        /// The value refused.
        value: i64,
        /// Whether it was the first write.
        first: bool,
        /// Why.
        error: machine::Error,
    },
    /// The hand-overs could not be made.
    HandOvers(io::Error),
    /// The block reads could not be made.
    Reads(io::Error),
}

/// Each load's times an operation in nanoseconds, round by round, each
/// setting's, and the block-I/O ticks of the reads under each.
#[derive(Debug, Default)]
struct Times {
    /// A hand-over's with delay accounting off.
    off: Vec<i64>,
    /// With it on.
    on: Vec<i64>,
    /// A block read's with it off.
    read_off: Vec<i64>,
    /// With it on.
    read_on: Vec<i64>,
    /// The reading thread's block-I/O ticks over the reads with it off.
    ticks_off: u64,
    /// With it on.
    ticks_on: u64,
}

/// Each load's times, round by round: the setting found written first,
/// then a round of both loads unmeasured, then the settings in turn, `0 1`
/// then `1 0`.
fn rounds(switches: &mut impl Switches, original: i64, rounds: u32) -> Result<Times, Fault> {
    switches.set(original).map_err(|error| Fault::Refused {
        value: original,
        first: true,
        error,
    })?;
    switches
        .handed_over(ROUND_TRIPS)
        .map_err(Fault::HandOvers)?;
    switches.read_blocks(READS).map_err(Fault::Reads)?;
    let mut times = Times::default();
    for round in 0..rounds {
        let order = if round.is_multiple_of(2) {
            [OFF, ON]
        } else {
            [ON, OFF]
        };
        for value in order {
            switches.set(value).map_err(|error| Fault::Refused {
                value,
                first: false,
                error,
            })?;
            let took = switches
                .handed_over(ROUND_TRIPS)
                .map_err(Fault::HandOvers)?;
            let read = switches.read_blocks(READS).map_err(Fault::Reads)?;
            let (handed, reads, ticks) = if value == ON {
                (&mut times.on, &mut times.read_on, &mut times.ticks_on)
            } else {
                (&mut times.off, &mut times.read_off, &mut times.ticks_off)
            };
            handed.push(took / i64::from(HAND_OVERS));
            reads.push(read.nanoseconds / i64::from(READS));
            *ticks = ticks.saturating_add(read.ticks);
        }
    }
    Ok(times)
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    measured(machine, settings, &mut Threads::of(machine.clone()))
}

/// The claim asked of `machine`, its setting written and its loads made
/// and timed by `switches`.
pub fn measured(machine: &Machine, settings: &Settings, switches: &mut impl Switches) -> Record {
    let asked = settings.cycles.unwrap_or(ROUNDS);
    let taken = asked.min(MOST_ROUNDS);
    let mut record = Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Recorded,
        measures: Vec::new(),
        evidence: Vec::new(),
    };
    if asked > taken {
        record.evidence.push(format!(
            "{asked} rounds a setting were asked; the claim takes at most {MOST_ROUNDS}"
        ));
    }
    let original = match machine.integer(SETTING) {
        Ok(original) => original,
        Err(error) => {
            record.verdict = Verdict::Unmet;
            record.evidence.push(format!(
                "{}: the kernel has no delay accounting to switch (CONFIG_TASK_DELAY_ACCT)",
                atomos_error::said(&error)
            ));
            return record;
        }
    };
    record
        .evidence
        .push(format!("task_delayacct was {original} before the claim"));
    record
        .measures
        .push(Measure::new("task-delayacct-before", original, Unit::Count));
    match switches.device() {
        Ok(said) => record.evidence.push(said),
        Err(diskless) => {
            record.verdict = Verdict::Unmet;
            record.evidence.push(atomos_error::said(&diskless));
            return record;
        }
    }
    let mut guard = Restoring {
        switches,
        original,
        done: false,
    };
    let found = rounds(&mut *guard.switches, original, taken);
    let restored = if matches!(found, Err(Fault::Refused { first: true, .. })) {
        guard.done = true;
        None
    } else {
        Some(guard.restore())
    };
    record = match found {
        Ok(times) => judged(record, &times),
        Err(Fault::Refused {
            value,
            first,
            error,
        }) => {
            record.verdict = if first {
                Verdict::Unmet
            } else {
                Verdict::Invalid
            };
            record.evidence.push(format!(
                "{value} could not be written to task_delayacct{}: {}",
                if first {
                    ", the claim's first write: it needs root"
                } else {
                    " during the rounds"
                },
                atomos_error::said(&error)
            ));
            record
        }
        Err(Fault::HandOvers(error)) => unmade(record, "the hand-overs", &error),
        Err(Fault::Reads(error)) => unmade(record, "the block reads", &error),
    };
    match restored {
        Some(Ok(())) => record
            .evidence
            .push(format!("task_delayacct written back to {original}")),
        Some(Err(error)) => record.evidence.push(format!(
            "task_delayacct could not be written back to {original}: {}",
            atomos_error::said(&error)
        )),
        None => {}
    }
    record
}

/// The record of a run whose `load` could not be made, for `error`:
/// invalid.
fn unmade(mut record: Record, load: &str, error: &io::Error) -> Record {
    record.verdict = Verdict::Invalid;
    record.evidence.push(format!(
        "{load} could not be made: {}",
        atomos_error::said(error)
    ));
    record
}

/// One of the claim's loads, as its record names it.
struct Load {
    /// The start of its measures' names.
    name: &'static str,
    /// One of its operations.
    one: &'static str,
    /// Its operations.
    many: &'static str,
}

/// The pipes' hand-overs.
const HANDED: Load = Load {
    name: "hand-over",
    one: "a hand-over",
    many: "hand-overs",
};

/// The block reads.
const READ: Load = Load {
    name: "block-read",
    one: "a block read",
    many: "block reads",
};

/// The record judged from each load's times an operation, round by round,
/// and the reads' block-I/O ticks.
fn judged(mut record: Record, times: &Times) -> Record {
    record.measures.push(Measure::new(
        "rounds",
        i64::try_from(times.off.len()).unwrap_or(i64::MAX),
        Unit::Count,
    ));
    record.measures.push(Measure::new(
        "hand-overs",
        i64::from(HAND_OVERS),
        Unit::Count,
    ));
    record
        .measures
        .push(Measure::new("block-reads", i64::from(READS), Unit::Count));
    record.evidence.push(format!(
        "{} rounds a setting of {HAND_OVERS} hand-overs of a token between two threads, each \
         woken from a blocking read on a pipe, left to the scheduler on any processor, then \
         {READS} reads of a block of {BLOCK} bytes past the page cache (O_DIRECT), spread over \
         the disk's first {SPAN_BLOCKS} blocks; the setting found written first, then the \
         settings in turn, 0 1 then 1 0, after a round unmeasured",
        times.off.len()
    ));
    record.evidence.push(
        "unmeasured: the hooks of a swap-in, of reclaim, of thrashing and of compaction, which \
         only a machine short of memory reaches"
            .to_owned(),
    );
    record.evidence.push(format!(
        "the reading thread's waits for block I/O (delayacct_blkio_ticks) grew by {} clock \
         ticks over the reads with delay accounting on, {} with it off",
        times.ticks_on, times.ticks_off
    ));
    let measured = compared_load(&mut record, &HANDED, &times.off, &times.on)
        && compared_load(&mut record, &READ, &times.read_off, &times.read_on);
    if !measured {
        record.verdict = Verdict::Invalid;
        record.evidence.push("no round was measured".to_owned());
    } else if times.ticks_on == 0 {
        record.verdict = Verdict::Invalid;
        record.evidence.push(
            "the reads never waited in io_schedule: the reading thread's count of waits for \
             block I/O did not grow with delay accounting on, so the block-I/O hook's cost is \
             not in the reads' times"
                .to_owned(),
        );
    }
    record
}

/// `load`'s measures and evidence written to `record` from its times an
/// operation, `off`'s with delay accounting off and `on`'s with it on:
/// whether any round was measured.
fn compared_load(record: &mut Record, load: &Load, off: &[i64], on: &[i64]) -> bool {
    let Load { name, one, many } = load;
    for (word, values) in [("off", off), ("on", on)] {
        let listed: Vec<String> = values.iter().map(ToString::to_string).collect();
        record
            .evidence
            .push(format!("{word}, ns {one} by round: {}", listed.join(", ")));
    }
    let (Ok(off), Ok(on)) = (Sample::of_integers(off), Sample::of_integers(on)) else {
        return false;
    };
    let (off_median, on_median) = (off.median_rounded(), on.median_rounded());
    let cost = on_median.saturating_sub(off_median);
    match per_mille(cost, off_median) {
        Some(share) => record.measures.push(Measure::new(
            &format!("{name}-cost-per-mille"),
            share,
            Unit::PerMille,
        )),
        None => record.evidence.push(format!(
            "{one} took no time with delay accounting off: the cost is no share of it"
        )),
    }
    for (figure, value) in [
        ("cost", cost),
        ("off", off_median),
        ("on", on_median),
        ("off-least", off.least_rounded()),
        ("off-most", off.most_rounded()),
        ("on-least", on.least_rounded()),
        ("on-most", on.most_rounded()),
    ] {
        record.measures.push(Measure::new(
            &format!("{name}-{figure}"),
            value,
            Unit::Nanoseconds,
        ));
    }
    record.evidence.push(format!(
        "the spread of the {many}' rounds, their median absolute deviation scaled: off {:.1} \
         ns, on {:.1} ns",
        off.spread(),
        on.spread()
    ));
    record.evidence.push(
        match compared(off.sorted(), on.sorted(), Level::percent::<99>()) {
            Ok(shift) => format!(
                "{many}, on against off by Hodges and Lehmann: {:+.2} %, within {:+.2} % to \
                 {:+.2} % at {:.1} % confidence",
                (shift.factor - 1.0) * 100.0,
                (shift.low - 1.0) * 100.0,
                (shift.high - 1.0) * 100.0,
                shift.confidence * 100.0
            ),
            Err(refused) => format!(
                "{many}, on against off has no interval: {}",
                atomos_error::said(&refused)
            ),
        },
    );
    true
}

/// `cost` in thousandths of `base`, to the nearest, a half up; none where
/// `base` is not above nought, or the product leaves `i64`.
fn per_mille(cost: i64, base: i64) -> Option<i64> {
    if base <= 0 {
        return None;
    }
    Some(
        cost.checked_mul(2_000)?
            .checked_add(base)?
            .div_euclid(base.checked_mul(2)?),
    )
}

#[cfg(test)]
mod tests {
    use std::io;

    use proptest::prelude::*;

    use super::{
        Aligned, BLOCK, Diskless, HAND_OVERS, MOST_ROUNDS, READS, ROUND_TRIPS, Reading, SETTING,
        Switches, Threads, Times, blkio_ticks, chosen, delayed_ticks, judged, measured, per_mille,
        place, ticks_in,
    };
    use crate::command::Settings;
    use crate::machine::{self, Machine};
    use crate::record::{Record, Unit, Verdict};

    /// A machine's setting and loads of a test's own: each write it is
    /// asked for kept, refused ones too; a hand-over takes `off` or `on`
    /// nanoseconds by the setting written last, a block read `read_off` or
    /// `read_on`, each `drift` more for each load of its kind made before;
    /// the reads' block-I/O ticks `ticks` with the setting on, nought off.
    #[derive(Debug, Default)]
    struct Scripted {
        /// Every value asked to be written, in order.
        written: Vec<i64>,
        /// The write the kernel refuses, by its place among them.
        refused: Option<usize>,
        /// The setting last written.
        setting: i64,
        /// The loads made.
        loads: i64,
        /// The load that fails, by its place among them.
        failing: Option<i64>,
        /// The load that panics, by its place among them.
        panicking: Option<i64>,
        /// A hand-over's nanoseconds with the setting off.
        off: i64,
        /// With it on.
        on: i64,
        /// What each load adds to the one before.
        drift: i64,
        /// Whether the machine has no disk to read.
        diskless: bool,
        /// The times a disk was asked to be chosen.
        chosen: u32,
        /// The reads' loads made.
        reads: i64,
        /// The reads' load that fails, by its place among them.
        read_failing: Option<i64>,
        /// A block read's nanoseconds with the setting off.
        read_off: i64,
        /// With it on.
        read_on: i64,
        /// The block-I/O ticks of a round's reads with the setting on.
        ticks: u64,
    }

    impl Switches for Scripted {
        fn set(&mut self, value: i64) -> Result<(), machine::Error> {
            self.written.push(value);
            if self.refused == Some(self.written.len() - 1) {
                return Err(machine::Error::Reached {
                    path: SETTING.to_owned(),
                    action: "written",
                    source: io::Error::from_raw_os_error(13),
                });
            }
            self.setting = value;
            Ok(())
        }

        fn handed_over(&mut self, round_trips: u32) -> Result<i64, io::Error> {
            let load = self.loads;
            self.loads += 1;
            assert_ne!(self.panicking, Some(load), "the load panicked");
            if self.failing == Some(load) {
                return Err(io::Error::from_raw_os_error(32));
            }
            let each = (if self.setting == 1 { self.on } else { self.off }) + load * self.drift;
            Ok(each * 2 * i64::from(round_trips))
        }

        fn device(&mut self) -> Result<String, Diskless> {
            self.chosen += 1;
            if self.diskless {
                Err(Diskless {
                    passed: "no device passed over".to_owned(),
                })
            } else {
                Ok("the reads are of a test's disk".to_owned())
            }
        }

        fn read_blocks(&mut self, reads: u32) -> Result<Reading, io::Error> {
            let load = self.reads;
            self.reads += 1;
            if self.read_failing == Some(load) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            let on = self.setting == 1;
            let each = (if on { self.read_on } else { self.read_off }) + load * self.drift;
            Ok(Reading {
                nanoseconds: each * i64::from(reads),
                ticks: if on { self.ticks } else { 0 },
            })
        }
    }

    /// A load of 2,000 ns a hand-over off and 2,010 on, and of 80 us a
    /// block read off and 80.5 us on, drifting a nanosecond a load; three
    /// ticks of block I/O a round with delay accounting on.
    fn drifting() -> Scripted {
        Scripted {
            off: 2_000,
            on: 2_010,
            read_off: 80_000,
            read_on: 80_500,
            drift: 1,
            ticks: 3,
            ..Scripted::default()
        }
    }

    /// A machine whose kernel's setting holds `value`.
    fn laid_out(directory: &std::path::Path, value: &str) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path("/proc/sys/kernel")).expect("laid out");
        machine.write(SETTING, value).expect("written");
        machine
    }

    /// The settings that ask `cycles` rounds a setting.
    fn asking(cycles: u32) -> Settings {
        Settings {
            cycles: Some(cycles),
            ..Settings::default()
        }
    }

    /// The value of the measure `name` of `record`, if it has one.
    fn value(record: &Record, name: &str) -> Option<i64> {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    }

    /// Whether `record` says the setting was written back.
    fn said_written_back(record: &Record) -> bool {
        record
            .evidence
            .iter()
            .any(|said| said.contains("written back"))
    }

    /// Verifies: REQ-OBSERVE-383. Technique: scenario, partition. Oracle:
    /// specification -- the setting found written first, then the ABBA
    /// order, a linear drift falling on both settings alike, the median of
    /// an even count the mean of its middle two rounded a half away from
    /// nought; the reads' ticks added by setting.
    #[test]
    fn the_settings_take_turns_so_that_an_even_drift_falls_on_both_alike() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "0\n");
        let mut switches = drifting();
        let record = measured(&machine, &asking(4), &mut switches);
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(switches.written, [0, 0, 1, 1, 0, 0, 1, 1, 0, 0]);
        // Load 0 unmeasured; off at loads 1, 4, 5, 8, on at 2, 3, 6, 7.
        assert_eq!((switches.loads, switches.reads, switches.chosen), (9, 9, 1));
        for (name, expected) in [
            ("hand-over-off", 2_005),
            ("hand-over-on", 2_015),
            ("hand-over-cost", 10),
            ("hand-over-off-least", 2_001),
            ("hand-over-off-most", 2_008),
            ("hand-over-on-least", 2_012),
            ("hand-over-on-most", 2_017),
            // 10 of 2,005: 4.99 per mille, to the nearest.
            ("hand-over-cost-per-mille", 5),
            ("block-read-off", 80_005),
            ("block-read-on", 80_505),
            ("block-read-cost", 500),
            ("block-read-off-least", 80_001),
            ("block-read-off-most", 80_008),
            ("block-read-on-least", 80_502),
            ("block-read-on-most", 80_507),
            // 500 of 80,005: 6.249 per mille, to the nearest.
            ("block-read-cost-per-mille", 6),
            ("block-reads", i64::from(READS)),
            ("rounds", 4),
            ("hand-overs", 100_000),
            ("task-delayacct-before", 0),
        ] {
            assert_eq!(value(&record, name), Some(expected), "{name}: {record:?}");
        }
        let units = |unit| {
            record
                .measures
                .iter()
                .filter(|measure| measure.unit == unit)
                .count()
        };
        assert_eq!(
            (
                units(Unit::Nanoseconds),
                units(Unit::PerMille),
                units(Unit::Count)
            ),
            (14, 2, 4)
        );
        let said = record.evidence.join("\n");
        for sentence in [
            "task_delayacct was 0 before the claim",
            "the reads are of a test's disk",
            "4 rounds a setting of 100000 hand-overs of a token between two threads",
            "then 500 reads of a block of 4096 bytes past the page cache (O_DIRECT), spread over \
             the disk's first 65536 blocks; the setting found written first, then the settings \
             in turn",
            "unmeasured: the hooks of a swap-in, of reclaim, of thrashing and of compaction",
            "the reading thread's waits for block I/O (delayacct_blkio_ticks) grew by 12 clock \
             ticks over the reads with delay accounting on, 0 with it off",
            "off, ns a hand-over by round: 2001, 2004, 2005, 2008",
            "on, ns a hand-over by round: 2012, 2013, 2016, 2017",
            "off, ns a block read by round: 80001, 80004, 80005, 80008",
            "on, ns a block read by round: 80502, 80503, 80506, 80507",
            "the spread of the hand-overs' rounds, their median absolute deviation scaled: off ",
            "the spread of the block reads' rounds, their median absolute deviation scaled: ",
            "hand-overs, on against off by Hodges and Lehmann: +",
            "block reads, on against off by Hodges and Lehmann: +",
            "task_delayacct written back to 0",
        ] {
            assert!(said.contains(sentence), "{sentence}: {said}");
        }
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("task_delayacct written back to 0")
        );
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition. Oracle:
    /// specification -- the setting found is the one written first and
    /// back, whatever it was.
    #[test]
    fn a_machine_found_with_delay_accounting_on_is_left_on() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "1\n");
        let mut switches = drifting();
        let record = measured(&machine, &asking(1), &mut switches);
        assert_eq!(switches.written, [1, 0, 1, 1]);
        assert_eq!(value(&record, "task-delayacct-before"), Some(1));
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("task_delayacct written back to 1")
        );
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: specification -- decision 0263's `unmet`: what the claim
    /// needs is not there, and nothing was written.
    #[test]
    fn a_kernel_without_the_setting_is_unmet_and_nothing_is_written() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut switches = drifting();
        let record = measured(
            &Machine::under(directory.path()),
            &Settings::default(),
            &mut switches,
        );
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            [format!(
                "{SETTING} could not be read: No such file or directory (os error 2): the kernel \
                 has no delay accounting to switch (CONFIG_TASK_DELAY_ACCT)"
            )]
        );
        assert_eq!(switches.written, Vec::<i64>::new());
        assert_eq!((switches.loads, switches.reads, switches.chosen), (0, 0, 0));
        // A setting that holds no number is no setting to switch either.
        let machine = laid_out(directory.path(), "on\n");
        let record = measured(&machine, &Settings::default(), &mut switches);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record.evidence[0].starts_with(&format!("{SETTING} holds no integer: \"on\"")),
            "{record:?}"
        );
        assert_eq!(switches.written, Vec::<i64>::new());
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: specification -- a machine with no disk to read is `unmet`,
    /// said why, before anything is written or loaded.
    #[test]
    fn a_machine_without_a_disk_is_unmet_and_nothing_is_written() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "0\n");
        let mut switches = Scripted {
            diskless: true,
            ..drifting()
        };
        let record = measured(&machine, &Settings::default(), &mut switches);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(switches.written, Vec::<i64>::new());
        assert_eq!((switches.loads, switches.reads), (0, 0));
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the machine has no disk to read past its page cache: no device passed over")
        );
        assert!(!said_written_back(&record), "{record:?}");
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: specification -- the claim's first act is its first write:
    /// one refused, as the kernel refuses anyone but root, changed nothing
    /// and comes before any load that the lack of root would fail -- unmet,
    /// and nothing written back.
    #[test]
    fn a_first_write_refused_is_unmet_before_any_load_and_nothing_is_written_back() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "0\n");
        let mut switches = Scripted {
            refused: Some(0),
            failing: Some(0),
            read_failing: Some(0),
            ..drifting()
        };
        let record = measured(&machine, &Settings::default(), &mut switches);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(switches.written, [0]);
        assert_eq!((switches.loads, switches.reads), (0, 0));
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                format!(
                    "0 could not be written to task_delayacct, the claim's first write: it needs \
                     root: {SETTING} could not be written: Permission denied (os error 13)"
                )
                .as_str()
            )
        );
        assert!(!said_written_back(&record), "{record:?}");
        assert_eq!(value(&record, "hand-over-cost"), None);
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, fault-injection.
    /// Oracle: specification -- a write refused during the rounds, or a
    /// load of either kind that fails, makes the run invalid, and the
    /// setting is written back all the same.
    #[test]
    fn a_later_refusal_or_a_failed_load_is_invalid_and_the_setting_written_back() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "0\n");
        let mut switches = Scripted {
            refused: Some(2),
            ..drifting()
        };
        let record = measured(&machine, &asking(3), &mut switches);
        assert_eq!(record.verdict, Verdict::Invalid);
        assert_eq!(switches.written, [0, 0, 1, 0]);
        assert!(
            record.evidence.contains(&format!(
                "1 could not be written to task_delayacct during the rounds: {SETTING} could not \
                 be written: Permission denied (os error 13)"
            )),
            "{record:?}"
        );
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("task_delayacct written back to 0")
        );
        for (failing, read_failing, said) in [
            (
                Some(0),
                None,
                "the hand-overs could not be made: Broken pipe (os error 32)",
            ),
            (
                Some(2),
                None,
                "the hand-overs could not be made: Broken pipe (os error 32)",
            ),
            (
                None,
                Some(0),
                "the block reads could not be made: permission denied",
            ),
            (
                None,
                Some(2),
                "the block reads could not be made: permission denied",
            ),
        ] {
            let mut switches = Scripted {
                failing,
                read_failing,
                ..drifting()
            };
            let record = measured(&machine, &asking(3), &mut switches);
            assert_eq!(record.verdict, Verdict::Invalid);
            assert_eq!(switches.written.last(), Some(&0), "{said}");
            assert!(record.evidence.contains(&said.to_owned()), "{record:?}");
        }
    }

    /// Verifies: REQ-OBSERVE-383. Technique: fault-injection. Oracle:
    /// specification -- reads whose thread's block-I/O count did not grow
    /// with delay accounting on never reached the hook: invalid, said, the
    /// measures kept.
    #[test]
    fn reads_that_never_waited_in_io_schedule_are_invalid() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "0\n");
        let mut switches = Scripted {
            ticks: 0,
            ..drifting()
        };
        let record = measured(&machine, &asking(2), &mut switches);
        assert_eq!(record.verdict, Verdict::Invalid);
        let said = record.evidence.join("\n");
        assert!(
            said.contains(
                "the reads never waited in io_schedule: the reading thread's count of waits for \
                 block I/O did not grow with delay accounting on"
            ),
            "{said}"
        );
        assert!(said.contains("grew by 0 clock ticks"), "{said}");
        assert_eq!(value(&record, "block-read-cost"), Some(500));
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("task_delayacct written back to 0")
        );
    }

    /// Verifies: REQ-OBSERVE-383. Technique: fault-injection. Oracle:
    /// specification -- a setting the kernel will not take back is said,
    /// with its value.
    #[test]
    fn a_setting_that_cannot_be_written_back_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "0\n");
        let mut switches = Scripted {
            refused: Some(3),
            ..drifting()
        };
        let record = measured(&machine, &asking(1), &mut switches);
        assert_eq!(record.verdict, Verdict::Recorded);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                format!(
                    "task_delayacct could not be written back to 0: {SETTING} could not be \
                     written: Permission denied (os error 13)"
                )
                .as_str()
            )
        );
    }

    /// Verifies: REQ-OBSERVE-383. Technique: fault-injection. Oracle:
    /// specification -- the guard writes the setting back while a panic
    /// unwinds.
    #[test]
    fn a_load_that_panics_has_the_setting_written_back_as_it_unwinds() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "0\n");
        let mut switches = Scripted {
            panicking: Some(2),
            ..drifting()
        };
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            measured(&machine, &asking(2), &mut switches)
        }));
        assert!(unwound.is_err());
        assert_eq!(switches.written, [0, 0, 1, 0]);
    }

    /// Verifies: REQ-OBSERVE-383. Technique: boundary. Oracle:
    /// specification -- the rounds asked up to the most are taken, one
    /// more is capped and said; none is no measurement.
    #[test]
    fn rounds_asked_past_the_most_are_capped_and_none_is_invalid() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "0\n");
        for (asked, taken, said) in [
            (MOST_ROUNDS, MOST_ROUNDS, false),
            (MOST_ROUNDS + 1, MOST_ROUNDS, true),
        ] {
            let mut switches = drifting();
            let record = measured(&machine, &asking(asked), &mut switches);
            assert_eq!(record.verdict, Verdict::Recorded);
            assert_eq!(value(&record, "rounds"), Some(i64::from(taken)));
            assert_eq!(
                (switches.loads, switches.reads),
                (1 + 2 * i64::from(taken), 1 + 2 * i64::from(taken))
            );
            assert_eq!(
                record.evidence[0]
                    == format!("{asked} rounds a setting were asked; the claim takes at most 60"),
                said,
                "{asked}"
            );
        }
        let record = measured(&machine, &asking(0), &mut drifting());
        assert_eq!(record.verdict, Verdict::Invalid);
        let said = record.evidence.join("\n");
        assert!(said.contains("no round was measured"), "{said}");
        assert!(!said.contains("never waited"), "{said}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("task_delayacct written back to 0")
        );
    }

    /// Verifies: REQ-OBSERVE-383. Technique: boundary. Oracle:
    /// specification -- an operation of no time, of either load, has no
    /// share to take and no logarithm to compare.
    #[test]
    fn operations_of_no_time_have_no_share_and_no_interval() {
        let record = judged_of(&[0], &[0]);
        assert_eq!(record.verdict, Verdict::Recorded);
        let said = record.evidence.join("\n");
        for (name, one, many) in [
            ("hand-over", "a hand-over", "hand-overs"),
            ("block-read", "a block read", "block reads"),
        ] {
            assert_eq!(value(&record, &format!("{name}-cost")), Some(0));
            assert_eq!(value(&record, &format!("{name}-cost-per-mille")), None);
            assert!(
                said.contains(&format!(
                    "{one} took no time with delay accounting off: the cost is no share of it"
                )),
                "{said}"
            );
            assert!(
                said.contains(&format!(
                    "{many}, on against off has no interval: time 0 is not above nought"
                )),
                "{said}"
            );
        }
    }

    /// Verifies: REQ-OBSERVE-383. Technique: boundary. Oracle:
    /// specification -- thousandths to the nearest, a half up, and none
    /// where the base is nought or the product leaves the integers.
    #[test]
    fn a_cost_is_said_in_thousandths_of_its_base_to_the_nearest() {
        assert_eq!(per_mille(10, 2_005), Some(5));
        assert_eq!(per_mille(1, 2_000), Some(1));
        assert_eq!(per_mille(1, 2_001), Some(0));
        assert_eq!(per_mille(-1, 2_000), Some(0));
        assert_eq!(per_mille(-3, 2_000), Some(-1));
        assert_eq!(per_mille(5, 0), None);
        assert_eq!(per_mille(5, -1), None);
        assert_eq!(per_mille(i64::MAX, 1), None);
    }

    /// Verifies: REQ-OBSERVE-383. Technique: scenario. Oracle: invariant --
    /// the harness's own threads hand the token over and take time to,
    /// the setting is written to the machine's file or refused, and no
    /// read is made of a disk not chosen.
    #[test]
    fn the_harness_s_own_threads_hand_over_and_its_setting_reaches_the_file() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), "0\n");
        let mut threads = Threads::of(machine.clone());
        assert!(threads.handed_over(1_000).expect("handed over") > 0);
        threads.set(1).expect("written");
        assert_eq!(machine.text(SETTING).expect("read"), "1");
        let unchosen = threads.read_blocks(1).expect_err("no disk");
        assert_eq!(
            atomos_error::said(&unchosen),
            "no disk was chosen to read",
            "{unchosen:?}"
        );
        let mut nowhere = Threads::of(Machine::under(directory.path().join("none")));
        assert_eq!(
            nowhere.set(0).expect_err("no directory").to_string(),
            format!("{SETTING} could not be written")
        );
    }

    /// A directory of a test's own on the disk the test's program is on:
    /// the build's, never a memory's, which takes reads past the cache.
    fn on_disk() -> tempfile::TempDir {
        let program = std::env::current_exe().expect("the test's program");
        tempfile::tempdir_in(program.parent().expect("its directory")).expect("a directory")
    }

    /// `name`'s entry of a laid-out `/sys/block` under `machine`: its size
    /// in sectors and whether it is removable.
    fn block(machine: &Machine, name: &str, size: &str, removable: &str) {
        let at = machine.path(&format!("/sys/block/{name}"));
        std::fs::create_dir_all(&at).expect("made");
        std::fs::write(at.join("size"), size).expect("laid");
        std::fs::write(at.join("removable"), removable).expect("laid");
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, scenario,
    /// fault-injection. Oracle: specification (the kernel's
    /// Documentation/ABI/stable/sysfs-block: `size` in 512-byte sectors,
    /// `removable`; open(2), `O_DIRECT`) -- the first disk that is no loop,
    /// RAM, compressed-RAM or optical device, holds something and is not
    /// removable is chosen and every device before it said; none is said
    /// why; the disk chosen is read past the cache, block by block, its
    /// time taken; a device gone is the kernel's answer.
    #[test]
    fn the_first_fixed_disk_is_chosen_and_read_past_the_page_cache() {
        let directory = on_disk();
        let machine = Machine::under(directory.path());
        for (name, size, removable) in [
            ("loop0", "100\n", "0\n"),
            ("ram0", "100\n", "0\n"),
            ("sda", "100\n", "1\n"),
            ("sdb", "0\n", "0\n"),
            ("sdc", "many\n", "0\n"),
            ("sr0", "100\n", "1\n"),
            ("vda", "128\n", "0\n"),
            ("zram0", "100\n", "0\n"),
        ] {
            block(&machine, name, size, removable);
        }
        std::fs::create_dir_all(machine.path("/dev")).expect("made");
        std::fs::write(machine.path("/dev/vda"), vec![7_u8; 64 * 1024]).expect("laid");
        let mut threads = Threads::of(machine.clone());
        assert_eq!(
            threads.device(),
            Ok(format!(
                "the reads are of {}, 65536 bytes, past its page cache, never written; passed \
                 over: loop0 (a loop device), ram0 (memory), sda (removable), sdb (empty), sdc \
                 (its size or whether it is removable unread), sr0 (an optical drive)",
                machine.path("/dev/vda").display()
            ))
        );
        let read = threads.read_blocks(20).expect("read past the cache");
        assert!(read.nanoseconds > 0, "{read:?}");
        let again = threads.read_blocks(1).expect("read again");
        assert!(again.nanoseconds > 0, "{again:?}");
        std::fs::remove_file(machine.path("/dev/vda")).expect("removed");
        let gone = threads.read_blocks(1).expect_err("gone");
        assert_eq!(gone.kind(), io::ErrorKind::NotFound, "{gone:?}");
        let only = on_disk();
        let compressed = Machine::under(only.path());
        block(&compressed, "zram0", "100\n", "0\n");
        assert_eq!(
            Threads::of(compressed)
                .device()
                .map_err(|diskless| atomos_error::said(&diskless)),
            Err(
                "the machine has no disk to read past its page cache: passed over: zram0 \
                 (compressed memory)"
                    .to_owned()
            )
        );
        assert_eq!(
            chosen(&Machine::under(only.path().join("none"))),
            Err(Diskless {
                passed: "no device passed over".to_owned()
            })
        );
    }

    /// Verifies: REQ-OBSERVE-383. Technique: boundary. Oracle:
    /// specification -- the reads' places fall within the span, on whole
    /// blocks, the next never the one before; the block in memory is
    /// aligned to a block, as a read past the cache must be.
    #[test]
    fn the_reads_fall_on_whole_blocks_within_the_span_from_aligned_memory() {
        assert_eq!(place(0, 16), 0);
        // 7,919 is 15 past a multiple of 16.
        assert_eq!(place(1, 16), 15 * 4096);
        assert_eq!(place(5, 1), 0);
        let block = BLOCK as u64;
        for read in 0..1_000 {
            let at = place(read, 65_536);
            assert!(at.is_multiple_of(block) && at < 65_536 * block, "{read}");
            assert_ne!(at, place(read + 1, 65_536), "{read}");
        }
        assert!(place(u64::MAX, 7) < 7 * block);
        assert_eq!(std::mem::align_of::<Aligned>(), BLOCK);
        let memory = Box::new(Aligned([0; BLOCK]));
        assert_eq!(std::ptr::from_ref(&memory.0).addr() % BLOCK, 0);
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition, syntax. Oracle:
    /// specification (proc(5), `/proc/[pid]/stat`: (42)
    /// `delayacct_blkio_ticks`, after a command that may hold parentheses)
    /// -- the 42nd field is read, anything short of it refused; the
    /// thread's own is read.
    #[test]
    fn a_thread_s_block_i_o_ticks_are_its_stat_s_forty_second_field() {
        let fields: Vec<String> = (3..=52).map(|field| field.to_string()).collect();
        let stat = format!("1234 (a) b) {}\n", fields.join(" "));
        assert_eq!(delayed_ticks(&stat), Some(42));
        assert_eq!(delayed_ticks("1234 a b c"), None);
        assert_eq!(delayed_ticks("1234 (a) S 1 2"), None);
        let garbled = format!("1234 (a) {}", fields[..39].join(" ")) + " many";
        assert_eq!(delayed_ticks(&garbled), None);
        assert!(blkio_ticks().is_ok());
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("stat");
        std::fs::write(&file, &garbled).expect("laid");
        let refused = ticks_in(&file).expect_err("garbled");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "{} says no count of waits for block I/O in its 42nd field",
                file.display()
            ),
            "{refused:?}"
        );
        let gone = ticks_in(&directory.path().join("none")).expect_err("gone");
        assert_eq!(gone.kind(), io::ErrorKind::NotFound, "{gone:?}");
    }

    /// Verifies: REQ-OBSERVE-383. Technique: partition. Oracle:
    /// specification -- a machine without the setting is unmet at once.
    #[test]
    fn the_claim_on_a_machine_without_the_setting_is_unmet_at_once() {
        let directory = tempfile::tempdir().expect("a directory");
        let record = super::run(&Machine::under(directory.path()), &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(record.claim, "delay-accounting");
        assert_eq!(HAND_OVERS, 2 * ROUND_TRIPS);
    }

    /// Rounds' times an operation in nanoseconds: from a few hundred to a
    /// hundred microseconds, one round to forty.
    fn times() -> impl Strategy<Value = Vec<i64>> {
        proptest::collection::vec(200_i64..100_000, 1..40)
    }

    /// A record judged from `off`'s and `on`'s rounds alone, the same for
    /// both loads, the reads having waited a tick.
    fn judged_of(off: &[i64], on: &[i64]) -> Record {
        judged(
            Record {
                claim: super::CLAIM.to_owned(),
                requirements: Vec::new(),
                verdict: Verdict::Recorded,
                measures: Vec::new(),
                evidence: Vec::new(),
            },
            &Times {
                off: off.to_vec(),
                on: on.to_vec(),
                read_off: off.to_vec(),
                read_on: on.to_vec(),
                ticks_off: 0,
                ticks_on: 1,
            },
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OBSERVE-383. Technique: property, metamorphic.
        /// Oracle: invariant -- each median lies within its rounds, the
        /// cost is their difference and its share that difference in
        /// thousandths of off's to the nearest; on shifted by `shift`
        /// moves the cost by `shift` and no other figure of off's.
        #[test]
        fn the_cost_is_the_difference_of_the_medians_and_follows_a_shift_of_on(
            off in times(),
            on in times(),
            shift in 0_i64..1_000,
        ) {
            let record = judged_of(&off, &on);
            prop_assert_eq!(record.verdict, Verdict::Recorded);
            let figure = |record: &Record, name: &str| value(record, name).expect("measured");
            for word in ["off", "on"] {
                let median = figure(&record, &format!("hand-over-{word}"));
                let least = figure(&record, &format!("hand-over-{word}-least"));
                let most = figure(&record, &format!("hand-over-{word}-most"));
                prop_assert!(least <= median && median <= most, "{}", word);
            }
            let (off_median, cost) = (figure(&record, "hand-over-off"), figure(&record, "hand-over-cost"));
            prop_assert_eq!(cost, figure(&record, "hand-over-on") - off_median);
            let share = figure(&record, "hand-over-cost-per-mille");
            let doubled = 2 * i128::from(share) * i128::from(off_median) - 2_000 * i128::from(cost);
            prop_assert!(-i128::from(off_median) < doubled && doubled <= i128::from(off_median));
            let shifted: Vec<i64> = on.iter().map(|time| time + shift).collect();
            let moved = judged_of(&off, &shifted);
            prop_assert_eq!(figure(&moved, "hand-over-cost"), cost + shift);
            prop_assert_eq!(figure(&moved, "hand-over-off"), off_median);
            prop_assert_eq!(
                figure(&judged_of(&off, &off), "hand-over-cost-per-mille"),
                0
            );
        }
    }
}
