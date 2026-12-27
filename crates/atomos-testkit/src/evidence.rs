// SPDX-License-Identifier: Apache-2.0

//! A QEMU test's evidence, kept whether it passed or failed (roadmap
//! M0.268): what its time went to, phase by phase, and what its machines
//! said. A test that took 400 s once and 600 s the next time, passing both
//! times, left nothing to tell where the 200 s went while its workspace was
//! taken away as it passed; its record says it.
//!
//! A test is recorded from when it takes its workspace
//! ([`crate::qemu::workspace`]) until the workspace is dropped, on its own
//! thread, into a directory of its own:
//!
//! - in a run of the CI's driver, the directory of the run's records the
//!   driver names in [`RECORDS`] (`target/ci/<run>/qemu/`, in its
//!   evidence): `<program>/<test>/`, where `<program>` is the file name of
//!   the test program and `<test>` the test's name as the test harness
//!   names it;
//! - outside one, `qemu-records/<program>/<test>/` in the directory of the
//!   test program's profile, the one that holds the program in its `deps/`
//!   or its `build/`,
//!   the test's last record, made anew each time it runs.
//!
//! What it holds:
//!
//! - `timeline.json`: the test's phases, in the one form a timeline of
//!   atomos has -- the Trace Event Format, written by `atomos-output`'s
//!   writer, read by `cargo xtask bench` and by the CI's time judge. Its
//!   track is named after the test; each span of the test's time is a
//!   complete event of the [`Phase`] it was spent in, named for what was
//!   done; the spans follow one another without a gap, so that they add up
//!   to the test's time, which the test whole -- an event of the phase
//!   `route` -- says, with how the test came out (`ran` or `failed`). A
//!   phase that ended in a panic is `failed`.
//! - `programs/<n>.json`: the timeline of the `n`th program the test ran
//!   to its end ([`crate::run::Run`]), where it writes one: every program
//!   is told [`TIMINGS`], and `atomos` writes there its own steps, the
//!   build's each `ran` or `cached` -- the cache's hits -- by phase and
//!   module. The test's own event of that program is named `<n> <program>
//!   <command>`.
//! - `consoles/<n>-<name>.gz`: each console of the test's machines, gzip
//!   -- the serial line's log of every machine the harness started, in the
//!   order they started, and then every other file in the workspace named
//!   `serial.log` or `<machine>.serial.log` -- among them those a program
//!   kept in `consoles/<n>` of the workspace, where every program is told
//!   [`CONSOLES`], and `atomos test` copies there its machines' consoles,
//!   passed or failed --, numbered in that order and named by its path in
//!   the workspace, `/` written `-`. A machine the harness started again on
//!   the same console, which QEMU then writes anew, keeps each of its
//!   starts' consoles, each numbered in its turn and named
//!   `<n>-<name>-start-<k>.gz`, `k` the start it began with: the console as
//!   it was is moved aside in the workspace the moment the machine is
//!   started again, `<console>.start-<k>`, and read from there as the
//!   record ends; one that cannot be moved is said in `left-out`. The
//!   timeline says of each console a metadata event, [`CONSOLE`]: its file
//!   in the record, its path in the workspace, and the machine and start
//!   it is of, or the program that kept it.
//! - `journals/<n>-<name>.gz`, where the test failed: each journal of the
//!   test's machines as it was written, gzip -- every file in the workspace
//!   named `journal.export` or `<machine>.journal.export`, the harness's
//!   machines' and those `atomos test` copies with its consoles (the
//!   Manual's "The machines' consoles") -- in journald's export format
//!   (`journalctl --output=export`), the entries of every start that
//!   reached its file systems one after the other, numbered in the order
//!   of their paths and named by them, `/` written `-`. Each machine writes
//!   its own as it runs, through a port of its own, into its own workspace
//!   (docs/boot/testd.md, "Its journal, as it is written"): what it wrote
//!   before it hung, or before the test or its run was stopped, is there. A
//!   test that passed keeps none.
//! - `claims`: every answer its machines' test daemons and probers said
//!   of a claim, on any of those consoles -- what was asked, the raw answer
//!   or its length and digest, the verdict and when -- a line each, in the
//!   one form of an answer's line ([`claims`]), so that a test that passed
//!   is read back claim by claim; an empty file where nothing answered --
//!   kept and refused where a console holds a test daemon's summary.
//!
//! The timeline says, besides, where the test ran -- a metadata event,
//! [`RECORD`]: the host's name, the package whose test it is (the
//! directory its program runs in), the processors the test could run on and
//! the workspace's path -- and the load it met all along
//! ([`crate::contention::Sampled`]), read every [`SAMPLED_EVERY`] and once
//! more as the test ends: counter events, each how long some task waited
//! for a processor, the disks and memory since the reading before, in
//! microseconds, the host's ([`HOST_WAITED`]) and, in a run, the test's
//! and its machines' ([`TEST_WAITED`]), and the run's other tests and
//! their builds beside it ([`BESIDE`]).
//!
//! A test that tells its run the case it ran ([`crate::case::ran`]) keeps
//! its record under its name and its case's, `<test>[<case>]`, as its run
//! keeps its time: each case's record its own, never another's taken
//! away.
//! - `left-out`, where anything was: a line for each file the record does
//!   not keep, and why, and a line where it found no console at all.
//!
//! **Bounded.** The files a record keeps hold at most [`Bounds::RECORD`]
//! bytes together: the test's timeline, then the programs' in their order,
//! then the consoles compressed, in the order their machines started, each
//! kept while the record has room for it and named in `left-out` -- a line
//! each, beside them -- where it has not. A
//! console longer than [`Bounds::HEAD`] and [`Bounds::TAIL`] together is
//! kept to its first and its last whole lines within them, a line between
//! saying how much was left out: a boot's beginning and its end. Records
//! outside a run are removed once older than [`KEPT_FOR`] by the next test
//! that records there; a run's are its run's, whose directory the driver
//! keeps for its last runs and its records for [`KEPT_FOR`] at most.
//!
//! **No secret in it.** Every file of the record passes the one redaction
//! of evidence, `atomos-conformance`'s
//! [`withheld`]: what the
//! repository's secrets scan takes for a key, a password or a token is
//! [`WITHHELD`](atomos_secret_patterns::WITHHELD) in it. And what the test
//! typed into a program ([`crate::run::Run::stdin`]) or on a machine's
//! console ([`crate::qemu::Machine::type_line`]) -- a vault's passphrase,
//! which no scan tells from words -- is withheld wherever it
//! stands, each line of it at least as long as the shortest memorized
//! secret NIST SP 800-63B allows ([`TYPED_SECRET`]). A journal is withheld
//! from entry by entry (`journal_masked`): an entry the scan finds nothing
//! in is kept byte for byte, one it does is written again with each value
//! withheld from as a console is, and a private key printed line by line --
//! an entry for each line -- is withheld whole.
//!
//! The journals of a failed test are bounded by no figure of the record's:
//! a run's are bounded together where the gate brings them home, the
//! oldest cut first.
//!
//! **What a phase is.** The harness marks what it knows: a program run to
//! its end ([`Phase::Build`] for `atomos build`, [`Phase::Install`] for
//! `atomos install`, [`Phase::Tested`] for `atomos test`, [`Phase::Program`]
//! for any other); a machine started ([`Phase::Start`]); a wait on what a
//! machine says, which is its start until the machine is up and asked of it
//! after ([`Phase::AskedInside`]) -- and within a wait, what the console
//! says moves it on: the kernel's restart begins the next start, the test
//! daemon's first line (`TESTD `) of a start its claims, the kernel's
//! power-down or halt the shutdown; a machine powered off
//! ([`Phase::Shutdown`]). A test marks the rest itself ([`phase`]); what
//! nothing marks is [`Phase::Other`], the test's own work. Only the test's
//! own thread is recorded: what threads it starts do beside it is in the
//! span it waited for them in.
//!
//! What it cannot tell, and where that time is then:
//!
//! - a machine is up when a wait for it ends before its console says it
//!   restarts or stops: what the test waits for next is asked of it, even
//!   where the test waited for a line of its boot -- a login prompt -- and
//!   the next wait is still part of its start;
//! - a console is heard only while the harness waits on it, in the 200 ms
//!   between its readings: a change is dated at the reading that saw it;
//! - the time a test spends before it takes its workspace -- its
//!   process's start, its own work before [`crate::qemu::workspace`] --
//!   and after it gives it back, the record's keeping, is in no record:
//!   the CI's time judge, which times a test whole, calls what of its
//!   seconds the record does not hold `unrecorded`. Waiting for room
//!   before the CI admits a test is in none of its judged seconds. What
//!   `atomos build` waits for inside is in its own timeline, its steps'
//!   phases.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use atomos_output::timeline::{Described, Outcome, Timed, Timeline};
use atomos_secret_patterns::withheld;
use atomos_syscall_process::replacement;

use crate::claims;
use crate::contention::{Between, Contention, Sampled, Waited};

/// What the CI's driver names the directory of its run's records in, where
/// a test's record is kept as the run's evidence: the one place the driver,
/// its judge and the effect stage all take it from (atomos-ci's `run`).
pub const RECORDS: &str = "ATOMOS_CI_RECORDS";

/// What names the file a program's timeline is written into (`atomos`'s,
/// the manual's "How atomos speaks", "The timeline").
pub const TIMINGS: &str = atomos_output::timeline::VARIABLE;

/// What names the directory a program keeps its machines' consoles in:
/// `atomos test` copies there every console of its run, passed or failed
/// (the manual's "How a machine is tested", "The machines' consoles"),
/// where the record finds them.
pub const CONSOLES: &str = "ATOMOS_TEST_CONSOLES";

/// How long a record outside a run is kept on the machine: a week, which
/// holds the runs of a block from its start to its landing, and no more.
pub const KEPT_FOR: Duration = Duration::from_hours(7 * 24);

/// The test's own timeline, in its record: what the CI's time judge reads
/// (atomos-ci holds its own name of it equal to this one).
pub const TIMELINE: &str = "timeline.json";

/// The programs' timelines, in its record.
const PROGRAMS: &str = "programs";

/// The consoles, in its record; and the directory of the workspace the
/// programs keep their machines' consoles in, `<n>` for the `n`th.
const KEPT_CONSOLES: &str = "consoles";

/// What the record does not keep, and why: a line each.
pub const LEFT_OUT: &str = "left-out";

/// How the line a kept console holds where the record cut it begins: what
/// stands before it is the console's head, what after it its tail.
pub const CONSOLE_CUT: &str = "[the record leaves out ";

/// The journals of a failed test, in its record.
const KEPT_JOURNALS: &str = "journals";

/// What a machine's journal is written into in its directory, as the
/// harness starts every machine ([`crate::qemu::JOURNAL`]), and what ends
/// the name of one `atomos test` keeps beside its console.
const JOURNAL_SUFFIX: &[u8] = b"journal.export";

/// The shortest line a test types into a program that the record
/// withholds: eight characters, the shortest a memorized secret may be
/// (NIST SP 800-63B, 3.1.1.2) -- and so every passphrase a vault takes. A
/// shorter line is an answer such as `y`, which withheld wherever it
/// stands would leave nothing readable.
pub const TYPED_SECRET: usize = 8;

/// The metadata event that says where the test ran: `host`, `processors`
/// and `workspace` (atomos-ci's records hold their own name of it equal to
/// this one).
pub const RECORD: &str = "record";

/// The metadata event that says a console the record keeps: `file`,
/// `inside`, and `machine` and `start`, or `program` (atomos-ci's records
/// hold their own name of it equal to this one).
pub const CONSOLE: &str = "console";

/// The counter of how long the host's tasks waited since the reading
/// before, in microseconds: `processors`, `disks` and `memory`, each where
/// it was read.
pub const HOST_WAITED: &str = "the host's tasks waited";

/// The counter of how long the test and its machines waited, in a run.
pub const TEST_WAITED: &str = "the test's tasks waited";

/// The counter of the run's other tests and their builds beside the test:
/// `tests` and `builds`.
pub const BESIDE: &str = "beside the test";

/// How often the load a test meets is read: every ten seconds, the span the
/// kernel's own shortest average covers, so that a minute's test has six
/// readings and a twenty minutes' one hundred and twenty, a few kilobytes.
pub const SAMPLED_EVERY: Duration = Duration::from_secs(10);

/// Where the kernel says this host's name.
const HOST_NAME: &str = "/proc/sys/kernel/hostname";

/// What a console of a machine started again is named after its start.
const STARTED_AGAIN: &str = "-start-";

/// What a console as it was before its machine started again is moved to,
/// beside it in the workspace, after its own name: `<console>.start-<k>`,
/// no console's name ([`consoles_in`]).
const ASIDE: &str = ".start-";

/// Where records outside a run are kept, in the test program's profile.
const ALONE: &str = "qemu-records";

/// What `left-out` says where the record found no console.
const NO_CONSOLE: &str = "no console: no machine of the harness's started, and no program kept \
                          one in the workspace\n";

/// The test whole, as its timeline's phase.
const ROUTE: &str = "route";

/// What the time no phase names is called.
const OWN_WORK: &str = "the test's own work";

/// The line a machine's kernel says as it restarts.
const RESTARTED: &str = "reboot: Restarting system";

/// The line a machine's kernel says as it powers down.
const POWERED_DOWN: &str = "reboot: Power down";

/// The line a machine's kernel says as it halts.
const HALTED: &str = "reboot: System halted";

/// What begins every line of the test daemon's (docs/boot/testd.md).
const TESTD: &str = "TESTD ";

/// What a span of a test's time was spent on: the phase its event says,
/// what the CI's time judge sums a test by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// An image built: `atomos build`.
    Build,
    /// An image laid on its disks: `atomos install`, or a test laying a
    /// disk out around an image itself.
    Install,
    /// A machine started, until it is up or its claims begin.
    Start,
    /// A machine asked: its claims answered on it, and what a test waits to
    /// hear from it once it is up -- the word `atomos test`'s own timeline
    /// says it by.
    AskedInside,
    /// A machine shut down.
    Shutdown,
    /// An `atomos test`, whose own timeline says its phases.
    Tested,
    /// Any other program run to its end.
    Program,
    /// The test's own work: no phase named.
    Other,
}

impl Phase {
    /// The phase as its timeline says it: lower-case words joined by
    /// hyphens, as every phase of a timeline is.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Install => "install",
            Self::Start => "start",
            Self::AskedInside => "asked-inside",
            Self::Shutdown => "shutdown",
            Self::Tested => "atomos-test",
            Self::Program => "program",
            Self::Other => "other",
        }
    }

    /// The phase of the program `program` run with `arguments`: `atomos`
    /// by its command -- the first argument that is no option -- and any
    /// other program [`Self::Program`].
    fn of_program(program: &OsStr, arguments: &[&OsStr]) -> Self {
        if Path::new(program).file_name() != Some(OsStr::new("atomos")) {
            return Self::Program;
        }
        let command = arguments
            .iter()
            .find(|argument| !argument.as_encoded_bytes().starts_with(b"-"));
        match command.and_then(|command| command.to_str()) {
            Some("build") => Self::Build,
            Some("install") => Self::Install,
            Some("test") => Self::Tested,
            _ => Self::Program,
        }
    }
}

/// How large a record may grow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The most a record holds, its files together.
    pub record: u64,
    /// The most kept of a console's beginning.
    pub head: u64,
    /// The most kept of a console's end.
    pub tail: u64,
    /// The most a record's `claims` hold, within its room ([`claims`]).
    pub claims: u64,
}

impl Bounds {
    /// Sixteen mebibytes a test: a flagship's two starts' consoles, some
    /// megabytes of text each, are a few hundred kilobytes compressed, so
    /// that even the tests that boot a dozen machines keep them all.
    pub const RECORD: u64 = 16 << 20;
    /// A mebibyte of a console's beginning: its firmware and its kernel's
    /// start.
    pub const HEAD: u64 = 1 << 20;
    /// Fifteen mebibytes of a console's end: where a machine that hung, or
    /// a test that failed, stopped.
    pub const TAIL: u64 = 15 << 20;
    /// Two mebibytes of a test's claims: a round of 400 claims is about
    /// 150 kilobytes of answers, and a test that boots a dozen machines and
    /// asks each several rounds stays within it.
    pub const CLAIMS: u64 = 2 << 20;
    /// The bounds every record is held to.
    pub const KEPT: Self = Self {
        record: Self::RECORD,
        head: Self::HEAD,
        tail: Self::TAIL,
        claims: Self::CLAIMS,
    };
}

/// A record that could not be kept.
#[derive(Debug, thiserror::Error)]
pub enum Unkept {
    /// A file or directory of it could not be made, written or read.
    #[error("the test's record could not be kept: {}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The test's timeline could not be written on.
    #[error("the test's timeline could not be written on")]
    Timeline(#[source] atomos_output::timeline::Error),
    /// The test's name is no name of a directory: empty, `.` or `..`, or
    /// one holding a `/`.
    #[error("the test {test:?} has no name a record can be kept under")]
    Unnamed {
        /// The test's name.
        test: String,
    },
    /// This thread records a test already: one workspace a test.
    #[error("the test {test} is recorded already; a test takes one workspace")]
    Begun {
        /// The test recorded.
        test: String,
    },
    /// The thread that reads the load the test meets could not be started.
    #[error("the load the test meets cannot be read beside it")]
    Unsampled(#[source] std::io::Error),
    /// The test program names no directory a record outside a run can be
    /// kept in.
    #[error("the test program {} names no profile's directory", program.display())]
    Unplaced {
        /// The test program.
        program: PathBuf,
    },
    /// A console holds a test daemon's summary and no console an answer:
    /// the record's claims keep nothing of a round a daemon answered
    /// ([`claims`]). The record is kept whole, and refused.
    #[error(
        "the test's record keeps no answer in its claims, while {} holds a test daemon's \
         summary: its machines' answers were not read",
        console.display()
    )]
    Unanswered {
        /// The console.
        console: PathBuf,
    },
}

/// A failure at `path`, as an [`Unkept`].
pub(crate) fn at(path: &Path) -> impl FnOnce(std::io::Error) -> Unkept + '_ {
    |source| Unkept::File {
        path: path.to_owned(),
        source,
    }
}

/// What tells a record the time.
type Clock = fn() -> Instant;

/// What reads the load a record's test meets: [`Contention::now`], or a
/// test's own.
type Load = fn() -> Contention;

/// The first counter of the load that could not be written, kept by the
/// thread that reads it until the record ends.
type LoadUnwritten = Arc<Mutex<Option<atomos_output::timeline::Error>>>;

/// The records this process began, each with whether its test failed: the
/// next record of the same test sets a failed one aside rather than taking
/// it away, and the first of a process takes away what an earlier process
/// set aside.
static BEGUN: Mutex<Vec<(PathBuf, bool)>> = Mutex::new(Vec::new());

/// What a failed record set aside is named by, after its own name.
const FAILED_ASIDE: &str = ".failed";

std::thread_local! {
    /// The test being recorded on this thread, where one is.
    static RECORDING: RefCell<Option<Recording>> = const { RefCell::new(None) };
    /// The case this thread's test told before its record began, which
    /// the record takes when it begins.
    static CASE: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// A test being recorded.
struct Recording {
    /// Its name.
    test: String,
    /// Its workspace, where its consoles are.
    workspace: PathBuf,
    /// Its record's directory.
    record: PathBuf,
    /// How large its record may grow.
    bounds: Bounds,
    /// Its timeline, and its track on it: shared with the thread that reads
    /// the load it meets.
    timeline: (Arc<Timeline>, u64),
    /// The load it meets, read beside it until it ends, and the first of
    /// its counters that could not be written.
    sampled: (Sampled, LoadUnwritten),
    /// The case it told, which names its record with its own.
    case: Option<String>,
    /// When it began.
    began: Instant,
    /// What tells it the time: the monotonic clock, or a test's own.
    clock: Clock,
    /// The phase its time is spent in now, what it is called and since
    /// when.
    now: (Phase, String, Instant),
    /// The phases to come back to, the innermost last.
    outer: Vec<(Phase, String)>,
    /// How many programs it ran to their end.
    programs: usize,
    /// Its machines' consoles, in the order they started, each watched.
    machines: Vec<(PathBuf, Watched)>,
    /// What first kept its timeline from being written.
    unwritten: Option<atomos_output::timeline::Error>,
    /// The lines it typed into programs that are withheld from its record
    /// ([`TYPED_SECRET`]).
    typed: Vec<String>,
}

/// What is known of a machine as its console is heard.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Watched {
    /// What its events call it.
    label: String,
    /// Its starts so far, this one counted.
    starts: usize,
    /// The start its console began with: the first, or the one it was
    /// started again with.
    began: usize,
    /// Each console it was started again after: the start it began with,
    /// where it was moved aside, and why it was not, where it was not.
    earlier: Vec<(usize, PathBuf, Option<String>)>,
    /// How much of its console was read, in bytes: up to the end of a whole
    /// line.
    seen: u64,
    /// Where it is.
    state: State,
}

/// Where a machine is, as its console says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Starting: nothing said yet that it is up.
    Starting,
    /// Its claims begun.
    Claimed,
    /// Up: a wait for it ended.
    Up,
    /// Shut down, or shutting down.
    Down,
}

impl Watched {
    /// The phase a wait on it is spent in, and what it is called.
    fn waited(&self) -> (Phase, String) {
        let Self {
            label,
            starts,
            state,
            ..
        } = self;
        match state {
            State::Starting => (Phase::Start, format!("start {starts} of {label}")),
            State::Claimed => (
                Phase::AskedInside,
                format!("claims of start {starts} of {label}"),
            ),
            State::Up => (Phase::AskedInside, format!("asked of {label}")),
            State::Down => (Phase::Shutdown, format!("shutdown of {label}")),
        }
    }

    /// What its console at `console` says past what was read -- that
    /// alone read from the file, never the whole of it again: each change of
    /// where it is, in the order it was said, and what was read now
    /// counted. A line still being written is read once it is whole; a
    /// console shorter than what was read was written anew and is read from
    /// its beginning; one that cannot be read says nothing yet.
    fn heard(&mut self, console: &Path) -> Vec<(Phase, String)> {
        let Some((unread, from)) = unread(console, self.seen) else {
            return Vec::new();
        };
        let whole = unread
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |last| last + 1);
        self.seen = from + u64::try_from(whole).unwrap_or(u64::MAX);
        let said = String::from_utf8_lossy(&unread[..whole]);
        let mut new: &str = &said;
        let mut changes = Vec::new();
        loop {
            let markers: &[&str] = match self.state {
                State::Starting => &[RESTARTED, POWERED_DOWN, HALTED, TESTD],
                State::Claimed | State::Up => &[RESTARTED, POWERED_DOWN, HALTED],
                State::Down => &[RESTARTED],
            };
            let first = markers
                .iter()
                .filter_map(|marker| new.find(marker).map(|place| (place, *marker)))
                .min();
            let Some((place, marker)) = first else {
                return changes;
            };
            self.state = match marker {
                RESTARTED => {
                    self.starts += 1;
                    State::Starting
                }
                TESTD => State::Claimed,
                _ => State::Down,
            };
            changes.push(self.waited());
            new = &new[place + marker.len()..];
        }
    }
}

/// The load `between` two readings, the later at `moment`, written on
/// `timeline` as its counters: each wait in whole microseconds, where it
/// was read.
///
/// # Errors
///
/// The first counter that could not be written: the writer tries nothing
/// after it.
fn counted(
    timeline: &Timeline,
    moment: Instant,
    between: &Between,
) -> Result<(), atomos_output::timeline::Error> {
    let waited = |waited: &Waited| -> Vec<(&'static str, u64)> {
        [
            ("processors", waited.processors),
            ("disks", waited.disks),
            ("memory", waited.memory),
        ]
        .into_iter()
        .filter_map(|(name, waited)| {
            Some((name, u64::try_from(waited?.as_micros()).unwrap_or(u64::MAX)))
        })
        .collect()
    };
    timeline.counter(HOST_WAITED, moment, &waited(&between.host))?;
    if let Some(own) = &between.own {
        timeline.counter(TEST_WAITED, moment, &waited(own))?;
    }
    if let Some((tests, builds)) = between.beside {
        let count = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
        timeline.counter(
            BESIDE,
            moment,
            &[("tests", count(tests)), ("builds", count(builds))],
        )?;
    }
    Ok(())
}

/// What the console at `console` holds from the byte `seen` on, and where
/// that is: from its beginning where it is shorter than `seen`, written
/// anew. None where it cannot be read.
fn unread(console: &Path, seen: u64) -> Option<(Vec<u8>, u64)> {
    let mut file = std::fs::File::open(console).ok()?;
    let size = file.metadata().ok()?.len();
    let from = if size < seen { 0 } else { seen };
    file.seek(std::io::SeekFrom::Start(from)).ok()?;
    let mut unread = Vec::new();
    file.read_to_end(&mut unread).ok()?;
    Some((unread, from))
}

impl Recording {
    /// The test `test` of the workspace `workspace` recorded into the
    /// directory `record`, made where it is not, held to `bounds` and timed
    /// by `clock`.
    fn begun(
        test: &str,
        workspace: &Path,
        record: &Path,
        (bounds, clock, load): (Bounds, Clock, Load),
    ) -> Result<Self, Unkept> {
        let programs = record.join(PROGRAMS);
        std::fs::create_dir_all(&programs).map_err(at(&programs))?;
        let path = record.join(TIMELINE);
        let began = clock();
        let timeline = Arc::new(Timeline::create(&path, began).map_err(at(&path))?);
        let (track, named) = timeline.track(test);
        let host = std::fs::read_to_string(HOST_NAME).unwrap_or_default();
        let processors = std::thread::available_parallelism().map_or(0, |processors| {
            u64::try_from(processors.get()).unwrap_or(u64::MAX)
        });
        let package = package();
        let described = timeline.described(
            RECORD,
            &[
                ("host", Described::Text(host.trim())),
                ("package", Described::Text(&package)),
                ("processors", Described::Count(processors)),
                (
                    "workspace",
                    Described::Text(&workspace.display().to_string()),
                ),
            ],
        );
        let load_unwritten = Arc::new(Mutex::new(None));
        let sampled = Sampled::start(SAMPLED_EVERY, load, clock, {
            let (timeline, load_unwritten) = (Arc::clone(&timeline), Arc::clone(&load_unwritten));
            move |moment, between: &Between| {
                let written = counted(&timeline, moment, between);
                // The first failure is kept: the writer tries nothing after
                // it, the test's own events neither.
                let mut first = load_unwritten
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                *first = first.take().or(written.err());
            }
        })
        .map_err(Unkept::Unsampled)?;
        Ok(Self {
            test: test.to_owned(),
            workspace: workspace.to_owned(),
            record: record.to_owned(),
            bounds,
            timeline: (timeline, track),
            sampled: (sampled, load_unwritten),
            case: CASE.with(|told| told.borrow_mut().take()),
            began,
            clock,
            now: (Phase::Other, OWN_WORK.to_owned(), began),
            outer: Vec::new(),
            programs: 0,
            machines: Vec::new(),
            unwritten: named.err().or(described.err()),
            typed: Vec::new(),
        })
    }

    /// The span of the phase now ended at `at` with `outcome`, and `next`
    /// begun there.
    fn switch(&mut self, at: Instant, next: (Phase, String), outcome: Outcome) {
        let (phase, name, since) = std::mem::replace(&mut self.now, (next.0, next.1, at));
        let (timeline, track) = &self.timeline;
        let written = timeline.step(
            (&self.test, *track),
            (&name, Timed::phase(phase.word())),
            (since, at.saturating_duration_since(since)),
            outcome,
        );
        // The first failure is kept: the writer tries nothing after it.
        self.unwritten = self.unwritten.take().or(written.err());
    }

    /// `phase`, called `name`, entered now: the one before comes back when
    /// it is left.
    fn enter(&mut self, phase: Phase, name: String) {
        let outer = (self.now.0, self.now.1.clone());
        self.outer.push(outer);
        self.switch((self.clock)(), (phase, name), Outcome::Ran);
    }

    /// The phase now left with `outcome`, and the one around it back.
    fn leave(&mut self, outcome: Outcome) {
        let back = self
            .outer
            .pop()
            .unwrap_or((Phase::Other, OWN_WORK.to_owned()));
        self.switch((self.clock)(), back, outcome);
    }

    /// The machine whose console is at `serial` watched: its first start
    /// if it is new, its next if it is known.
    fn watched(&mut self, serial: &Path, directory: &Path) -> &mut Watched {
        let index = if let Some(index) = self.machines.iter().position(|(known, _)| known == serial)
        {
            // Started again on the same console, which QEMU writes anew: the
            // console as it is moved aside first, in the workspace, kept as
            // its start's as the record ends. One that cannot be moved --
            // never written -- is named in `left-out` then, and why.
            let watched = &mut self.machines[index].1;
            let mut aside = serial.as_os_str().to_owned();
            aside.push(format!("{ASIDE}{}", watched.began));
            let aside = PathBuf::from(aside);
            let unkept = match replacement::moved(
                replacement::Name::path(serial),
                replacement::Name::path(&aside),
                replacement::Existing::Replaced,
            ) {
                Ok(()) => None,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    Some("no console was there to keep as it was started again".to_owned())
                }
                Err(error) => Some(format!(
                    "its console could not be moved aside as it was started again: {}",
                    atomos_error::said(&error)
                )),
            };
            watched.earlier.push((watched.began, aside, unkept));
            watched.starts += 1;
            watched.began = watched.starts;
            watched.seen = 0;
            watched.state = State::Starting;
            index
        } else {
            let label = match directory.strip_prefix(&self.workspace) {
                Ok(inside) if inside.as_os_str().is_empty() => "the machine".to_owned(),
                Ok(inside) => inside.display().to_string(),
                Err(_) => directory.display().to_string(),
            };
            self.machines.push((
                serial.to_owned(),
                Watched {
                    label,
                    starts: 1,
                    began: 1,
                    earlier: Vec::new(),
                    seen: 0,
                    state: State::Starting,
                },
            ));
            self.machines.len() - 1
        };
        &mut self.machines[index].1
    }

    /// The machine whose console is at `serial`, where it is watched.
    fn machine(&mut self, serial: &Path) -> Option<&mut Watched> {
        self.machines
            .iter_mut()
            .find(|(known, _)| known == serial)
            .map(|(_, watched)| watched)
    }

    /// The record ended: the span now closed and the test whole written --
    /// `failed` where it did not pass -- then what its timelines and its
    /// consoles keep, within its bounds and with every secret withheld.
    fn ended(mut self, passed: bool) -> Result<(), Unkept> {
        let outcome = if passed {
            Outcome::Ran
        } else {
            Outcome::Failed
        };
        let end = (self.clock)();
        self.switch(end, (Phase::Other, OWN_WORK.to_owned()), outcome);
        // The load's last reading, at the end, before the test whole.
        self.sampled.0.end();
        let load = self
            .sampled
            .1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.unwritten = self.unwritten.take().or(load);
        let kept = self.consoles();
        let (timeline, track) = &self.timeline;
        for console in &kept {
            let file = format!("{KEPT_CONSOLES}/{}", console.name);
            let mut values = vec![
                ("file", Described::Text(&file)),
                ("inside", Described::Text(&console.inside)),
            ];
            let count = |count: usize| Described::Count(u64::try_from(count).unwrap_or(u64::MAX));
            match &console.of {
                Of::Machine { label, start } => {
                    values.push(("machine", Described::Text(label)));
                    values.push(("start", count(*start)));
                }
                Of::Program(number) => values.push(("program", count(*number))),
                Of::Workspace => {}
            }
            let written = timeline.described(CONSOLE, &values);
            self.unwritten = self.unwritten.take().or(written.err());
        }
        let whole = timeline.step(
            (&self.test, *track),
            (&self.test, Timed::phase(ROUTE)),
            (self.began, end.saturating_duration_since(self.began)),
            outcome,
        );
        if let Some(error) = self.unwritten.take().or(whole.err()) {
            return Err(Unkept::Timeline(error));
        }
        let mut room = Room {
            left: self.bounds.record,
            left_out: Vec::new(),
            typed: self.typed.clone(),
        };
        let mut timelines = vec![self.record.join(TIMELINE)];
        timelines.extend(
            (1..=self.programs).map(|n| self.record.join(PROGRAMS).join(format!("{n}.json"))),
        );
        for path in timelines {
            room.timeline(&path)?;
        }
        let consoles = self.record.join(KEPT_CONSOLES);
        std::fs::create_dir_all(&consoles).map_err(at(&consoles))?;
        if kept.is_empty() {
            // Said, never silent: a record without a console is one whose
            // machines left none where the harness looks.
            room.left_out.push(NO_CONSOLE.to_owned());
        }
        // The claims its machines answered, kept first: what a test that
        // passed is read back by (roadmap M0.268) -- within the run's room
        // where the test is one of a run's.
        let numbered: Vec<(usize, &Path)> = kept
            .iter()
            .enumerate()
            .filter(|(_, console)| console.unkept.is_none())
            .map(|(index, console)| (index + 1, console.from.as_path()))
            .collect();
        let run = claims::run_of(&self.record);
        let answered = claims::kept(
            &numbered,
            &self.record,
            self.bounds.claims.min(room.left),
            run.as_deref().map(|run| (run, claims::RUN)),
            &self.typed,
        )?;
        room.left = room.left.saturating_sub(answered.bytes);
        room.left_out.extend(answered.left_out);
        for console in &kept {
            match (&console.of, &console.unkept) {
                (Of::Machine { label, start }, Some(why)) => {
                    room.left_out.push(format!(
                        "{}, start {start} of {label}: {why}\n",
                        console.inside
                    ));
                }
                _ => room.console(&console.from, &consoles.join(&console.name), self.bounds)?,
            }
        }
        if !passed {
            let journals = self.record.join(KEPT_JOURNALS);
            let inside = |path: &Path| {
                let inside = path.strip_prefix(&self.workspace).unwrap_or(path);
                inside.display().to_string()
            };
            let mut kept: Vec<PathBuf> = Vec::new();
            for journal in journals_in(&self.workspace) {
                let export = std::fs::read(&journal).map_err(at(&journal))?;
                // A journal `atomos test` kept in its run and copied beside
                // its consoles is one journal, kept once.
                let length = u64::try_from(export.len()).unwrap_or(u64::MAX);
                let same = kept.iter().find(|earlier| {
                    std::fs::metadata(earlier).is_ok_and(|file| file.len() == length)
                        && std::fs::read(earlier).is_ok_and(|bytes| bytes == export)
                });
                if let Some(same) = same {
                    room.left_out.push(format!(
                        "{}: the same journal as {}, kept once\n",
                        inside(&journal),
                        inside(same)
                    ));
                    continue;
                }
                std::fs::create_dir_all(&journals).map_err(at(&journals))?;
                let name = format!("{}-{}.gz", kept.len() + 1, inside(&journal)).replace('/', "-");
                room.journal(&export, &journals.join(name))?;
                kept.push(journal);
            }
        }
        if !room.left_out.is_empty() {
            let path = self.record.join(LEFT_OUT);
            std::fs::write(&path, room.left_out.concat()).map_err(at(&path))?;
        }
        if let Some(case) = &self.case {
            // Kept under its case's name, an earlier record of that case
            // taken away.
            let mut cased = self.record.clone().into_os_string();
            cased.push(format!("[{case}]"));
            let cased = PathBuf::from(cased);
            removed(&cased)?;
            replacement::moved(
                replacement::Name::path(&self.record),
                replacement::Name::path(&cased),
                replacement::Existing::Replaced,
            )
            .map_err(at(&cased))?;
        }
        // Refused only once kept whole: the consoles that show why are in
        // it.
        answered
            .unanswered
            .map_or(Ok(()), |console| Err(Unkept::Unanswered { console }))
    }

    /// The consoles the record keeps, in the order it numbers them: each
    /// machine the harness started, in the order they started, each start
    /// it was started again after first, as they were moved aside; then
    /// every other console in the workspace ([`consoles_in`]).
    fn consoles(&self) -> Vec<Kept> {
        let mut kept: Vec<Kept> = Vec::new();
        let inside = |console: &Path| {
            console
                .strip_prefix(&self.workspace)
                .unwrap_or(console)
                .display()
                .to_string()
        };
        for (serial, watched) in &self.machines {
            let starts = watched
                .earlier
                .iter()
                .map(|(start, aside, unkept)| (*start, aside.clone(), unkept.clone()))
                .chain([(watched.began, serial.clone(), None)]);
            let again = !watched.earlier.is_empty();
            for (start, from, unkept) in starts {
                let suffix = if again {
                    format!("{STARTED_AGAIN}{start}")
                } else {
                    String::new()
                };
                kept.push(Kept {
                    name: format!("{}-{}{suffix}.gz", kept.len() + 1, inside(serial))
                        .replace('/', "-"),
                    inside: inside(serial),
                    from,
                    unkept,
                    of: Of::Machine {
                        label: watched.label.clone(),
                        start,
                    },
                });
            }
        }
        for console in consoles_in(&self.workspace) {
            if self.machines.iter().any(|(serial, _)| *serial == console) {
                continue;
            }
            let inside = inside(&console);
            // A console a program kept in `consoles/<n>` of the workspace.
            let program = inside
                .strip_prefix(KEPT_CONSOLES)
                .and_then(|rest| rest.strip_prefix('/'))
                .and_then(|rest| rest.split_once('/'))
                .and_then(|(number, _)| number.parse::<usize>().ok());
            kept.push(Kept {
                name: format!("{}-{inside}.gz", kept.len() + 1).replace('/', "-"),
                inside,
                from: console,
                unkept: None,
                of: program.map_or(Of::Workspace, Of::Program),
            });
        }
        kept
    }
}

/// A console a record keeps.
struct Kept {
    /// Where it is read from, in the workspace: where it is, or where it
    /// was moved aside.
    from: PathBuf,
    /// Why it could not be moved aside, where it could not: nothing to keep.
    unkept: Option<String>,
    /// Its file's name in the record's consoles.
    name: String,
    /// Its path in the workspace.
    inside: String,
    /// What it is the console of.
    of: Of,
}

/// What a console is of.
enum Of {
    /// A machine the harness started -- what its events call it -- from its
    /// start `start` on.
    Machine {
        /// What its events call it.
        label: String,
        /// The start its console began with.
        start: usize,
    },
    /// A program the test ran, its number among them, that kept it.
    Program(usize),
    /// Neither: a file of the workspace's.
    Workspace,
}

/// The room a record has left, and what it could not keep.
struct Room {
    /// Bytes.
    left: u64,
    /// A line for each file not kept, and why.
    left_out: Vec<String>,
    /// What the test typed that is withheld from every file.
    typed: Vec<String>,
}

impl Room {
    /// The timeline at `path`, a program's that may not be there, kept
    /// with every secret withheld where there is room for it, and taken
    /// away where there is none.
    fn timeline(&mut self, path: &Path) -> Result<(), Unkept> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(at(path)(error)),
        };
        let kept = masked(&path.display().to_string(), &bytes, &self.typed);
        let size = u64::try_from(kept.len()).unwrap_or(u64::MAX);
        if size > self.left {
            std::fs::remove_file(path).map_err(at(path))?;
            self.left_out.push(format!(
                "{}: {size} bytes, more than the {} the record had left\n",
                path.display(),
                self.left
            ));
            return Ok(());
        }
        if kept.as_bytes() != bytes {
            std::fs::write(path, &kept).map_err(at(path))?;
        }
        self.left -= size;
        Ok(())
    }

    /// The console at `console` kept at `into`: every secret withheld, cut
    /// to its bounds, compressed -- where there is room for it.
    fn console(&mut self, console: &Path, into: &Path, bounds: Bounds) -> Result<(), Unkept> {
        let Some(text) = redacted(console, &self.typed)? else {
            self.left_out
                .push(format!("{}: not there\n", console.display()));
            return Ok(());
        };
        let kept = cut(&text, bounds);
        let mut compressed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        compressed.write_all(kept.as_bytes()).map_err(at(into))?;
        let compressed = compressed.finish().map_err(at(into))?;
        let size = u64::try_from(compressed.len()).unwrap_or(u64::MAX);
        if size > self.left {
            self.left_out.push(format!(
                "{}: {size} bytes compressed, more than the {} the record had left\n",
                console.display(),
                self.left
            ));
            return Ok(());
        }
        std::fs::write(into, compressed).map_err(at(into))?;
        self.left -= size;
        Ok(())
    }

    /// The journal `export` kept at `into`: whole, every secret withheld
    /// entry by entry ([`journal_masked`]), compressed -- outside the
    /// record's bound, which a failed test's journals are not held to (the
    /// module says where they are bounded).
    fn journal(&self, export: &[u8], into: &Path) -> Result<(), Unkept> {
        let kept = journal_masked(export, &self.typed);
        let mut compressed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        compressed.write_all(&kept).map_err(at(into))?;
        let compressed = compressed.finish().map_err(at(into))?;
        std::fs::write(into, compressed).map_err(at(into))
    }
}

/// `bytes`, the content of a file at `path`, as text with every secret
/// withheld: each of the `typed` lines wherever it stands, then what the
/// one redaction of evidence finds ([`withheld`]).
fn masked(path: &str, bytes: &[u8], typed: &[String]) -> String {
    let mut text = atomos_secret_patterns::decoded(bytes).into_owned();
    for line in typed {
        if text.contains(line.as_str()) {
            text = text.replace(line.as_str(), atomos_secret_patterns::WITHHELD);
        }
    }
    withheld(path, text.as_bytes())
}

/// The journal `export`, in journald's export format ([`export_entries`]),
/// with every secret withheld, entry by entry. An entry with nothing to
/// withhold is written again as it was, byte for byte. An entry is
/// suspected where it holds a line of `typed`, where the secrets scan finds
/// one in its fields, or where it stands inside a private key's armour:
/// journald keeps every line a program writes as an entry of its own, so
/// a key printed line by line is an armour's first line, then entries of
/// its body, then its last line, each of which is suspected -- the
/// entries of the program that opened it (`_PID`), until it closes or the
/// boot ends. A suspected
/// entry is written again field by field. Each value is withheld from as
/// [`masked`] withholds from a file, so a value that is no UTF-8 is
/// written as the scan reads it. A value is written as text where it was
/// text and holds no line's end, else as binary, with its length. Where
/// the scan or a typed line still finds a secret in what that leaves, or
/// the entry is part of an armour, every value of the entry is withheld
/// whole but journald's own address of it ([`addressing`]), which no
/// program writes.
fn journal_masked(export: &[u8], typed: &[String]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(export.len());
    // The writers, by `_PID`, inside an armour they opened, in the boot
    // read last: an armour another program's lines run through is its
    // writer's alone, and one that never closed ends with its boot.
    let mut armoured: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut boot: Option<Vec<u8>> = None;
    for mut entry in export_entries(export) {
        let value_of = |name: &[u8]| {
            entry
                .iter()
                .find(|field| field.name == name)
                .map(|field| field.value.clone())
        };
        if let Some(this) = value_of(b"_BOOT_ID")
            && boot.as_ref() != Some(&this)
        {
            armoured.clear();
            boot = Some(this);
        }
        let writer = value_of(b"_PID").unwrap_or_default();
        let message =
            String::from_utf8_lossy(&value_of(b"MESSAGE").unwrap_or_default()).into_owned();
        let armour = armoured.contains(&writer)
            || (message.contains(ARMOUR_BEGINS) && message.contains(ARMOURED_KEY));
        if armour && !message.contains(ARMOUR_ENDS) {
            armoured.insert(writer);
        } else {
            armoured.remove(&writer);
        }
        let text = entry_text(&entry);
        if armour
            || typed.iter().any(|line| text.contains(line.as_str()))
            || !atomos_secret_patterns::scan(JOURNAL_SCANNED, text.as_bytes()).is_empty()
        {
            for field in &mut entry {
                field.value = masked(JOURNAL_SCANNED, &field.value, typed).into_bytes();
            }
            let left = entry_text(&entry);
            if armour
                || typed.iter().any(|line| left.contains(line.as_str()))
                || !atomos_secret_patterns::scan(JOURNAL_SCANNED, left.as_bytes()).is_empty()
            {
                for field in entry.iter_mut().filter(|field| !addressing(&field.name)) {
                    field.value = atomos_secret_patterns::WITHHELD.as_bytes().to_vec();
                }
            }
        }
        for field in &entry {
            kept.extend_from_slice(&field.name);
            if field.binary || field.value.contains(&b'\n') {
                kept.push(b'\n');
                kept.extend_from_slice(
                    &u64::try_from(field.value.len())
                        .unwrap_or(u64::MAX)
                        .to_le_bytes(),
                );
            } else {
                kept.push(b'=');
            }
            kept.extend_from_slice(&field.value);
            kept.push(b'\n');
        }
        kept.push(b'\n');
    }
    kept
}

/// The path a journal's text is scanned as: it names no directory of keys
/// and no vault, so the scan judges its text alone.
const JOURNAL_SCANNED: &str = "journal.export";

/// An armour's first line begins with this.
const ARMOUR_BEGINS: &str = "-----BEGIN ";

/// What an armour that holds a private key says in its first line.
const ARMOURED_KEY: &str = "PRIVATE KEY";

/// An armour's last line begins with this.
const ARMOUR_ENDS: &str = "-----END ";

/// What every entry `journalctl --output=export` writes begins with: its
/// cursor.
const CURSOR: &[u8] = b"__CURSOR=";

/// What `journalctl --output=export` writes on the line after an entry's
/// cursor: the entry's time.
const REALTIME: &[u8] = b"__REALTIME_TIMESTAMP=";

/// Whether the field `name` is journald's own address of an entry -- its
/// cursor, times and sequence, `__` before each, and the boot it was
/// written in -- which a program cannot write and an entry withheld whole
/// keeps, so that it can still be ordered and told by its boot.
fn addressing(name: &[u8]) -> bool {
    name.starts_with(b"__") || name == b"_BOOT_ID"
}

/// A field of a journal's entry: its name and its value, and whether it was
/// written as binary.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Field {
    /// Its name.
    name: Vec<u8>,
    /// Its value.
    value: Vec<u8>,
    /// Written as binary: its name's line, the value's length in eight
    /// bytes, little-endian, then the value and a line's end. Else as
    /// text, `NAME=value` and a line's end.
    binary: bool,
}

/// The text the scan reads in `entry`: a line `NAME=value` for each field,
/// each value read as [`masked`] reads it, and a NUL read as U+FFFD -- a
/// binary field may hold one, and the scan would read an entry with one as
/// no text, finding no value given to a name.
fn entry_text(entry: &[Field]) -> String {
    entry.iter().fold(String::new(), |mut text, field| {
        text.push_str(&String::from_utf8_lossy(&field.name));
        text.push('=');
        text.push_str(&atomos_secret_patterns::decoded(&field.value).replace('\0', "\u{fffd}"));
        text.push('\n');
        text
    })
}

/// Where in `export`, from `from` on, the next whole entry begins: the
/// first cursor whose line the entry's time follows, as journalctl writes
/// one -- a field's text that says `__CURSOR=` is followed by no time.
fn next_entry(export: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    loop {
        let cursor = at
            + export
                .get(at..)?
                .windows(CURSOR.len())
                .position(|window| window == CURSOR)?;
        let line_end = cursor + export[cursor..].iter().position(|byte| *byte == b'\n')?;
        if export[line_end + 1..].starts_with(REALTIME) {
            return Some(cursor);
        }
        at = cursor + 1;
    }
}

/// The entries of the journal `export`, in journald's export format, each
/// its fields in their order. An empty line ends an entry. A machine writes
/// its journal across all of its starts into one file, so an entry cut
/// short by a stop can stand anywhere, and the next start's first entry
/// follows straight after it. A cut entry keeps its whole fields, and the
/// next entry is read from where its cursor begins -- a cursor whose line
/// the entry's time follows, as journalctl writes them, so that a field
/// whose text says `__CURSOR=` is read as a field:
/// - where a line holds such a cursor past its start, or begins with one in
///   the middle of an entry;
/// - where a binary field's length runs past the end, or its value is not
///   followed by a line's end. The next entry is then read from the first
///   such cursor after the field's name ([`next_entry`]).
///
/// A field cut short at the end of `export`, and anything after a cut
/// with no cursor in it, is not read.
fn export_entries(export: &[u8]) -> Vec<Vec<Field>> {
    let find = |within: &[u8]| {
        within
            .windows(CURSOR.len())
            .position(|window| window == CURSOR)
    };
    let mut entries = Vec::new();
    let mut fields: Vec<Field> = Vec::new();
    let mut ended = |fields: &mut Vec<Field>| {
        if !fields.is_empty() {
            entries.push(std::mem::take(fields));
        }
    };
    let mut at = 0;
    while let Some(end) = export[at..].iter().position(|byte| *byte == b'\n') {
        let line = &export[at..at + end];
        let after = at + end + 1;
        let begins = if line.starts_with(CURSOR) {
            (!fields.is_empty()).then_some(0)
        } else if export[after..].starts_with(REALTIME) {
            find(line)
        } else {
            None
        };
        if let Some(next) = begins {
            ended(&mut fields);
            at += next;
            continue;
        }
        if line.is_empty() {
            ended(&mut fields);
            at = after;
        } else if let Some(equals) = line.iter().position(|byte| *byte == b'=') {
            fields.push(Field {
                name: line[..equals].to_vec(),
                value: line[equals + 1..].to_vec(),
                binary: false,
            });
            at = after;
        } else {
            let value_at = after.saturating_add(8);
            let value_end = export
                .get(after..value_at)
                .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
                .map(u64::from_le_bytes)
                .and_then(|length| usize::try_from(length).ok())
                .and_then(|length| value_at.checked_add(length))
                .filter(|value_end| export.get(*value_end) == Some(&b'\n'));
            if let Some(value_end) = value_end {
                fields.push(Field {
                    name: line.to_vec(),
                    value: export[value_at..value_end].to_vec(),
                    binary: true,
                });
                at = value_end + 1;
            } else {
                ended(&mut fields);
                at = next_entry(export, after).unwrap_or(export.len());
            }
        }
    }
    ended(&mut fields);
    entries
}

/// The journals in the workspace `workspace`: every file named
/// `journal.export` or `<machine>.journal.export` under it, in the order of
/// their paths, found as [`consoles_in`] finds consoles.
fn journals_in(workspace: &Path) -> Vec<PathBuf> {
    files_in(workspace, |name| {
        name == JOURNAL_SUFFIX
            || name
                .strip_suffix(JOURNAL_SUFFIX)
                .is_some_and(|machine| machine.ends_with(b"."))
    })
}

/// The console at `path` as a record keeps it: its whole text, every secret
/// and every line of `typed` withheld by the one redaction of evidence, once -- what both the kept
/// console and its `claims` are taken from, so that the two agree and a
/// secret the console's text names is withheld in both. Bytes that are no
/// UTF-8 are read as U+FFFD, as a console a firmware wrote on may hold.
/// None where there is no console.
///
/// # Errors
///
/// A console that could not be read.
pub(crate) fn redacted(path: &Path, typed: &[String]) -> Result<Option<String>, Unkept> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(masked("serial.log", &bytes, typed))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(at(path)(error)),
    }
}

/// `text`, a console's, whole when it is no longer than `bounds`' head and
/// tail together, else its first whole lines within the head and its last
/// within the tail, a line between -- [`CONSOLE_CUT`] -- saying how much
/// was left out.
fn cut(text: &str, bounds: Bounds) -> String {
    let size = text.len();
    let (head_bound, tail_bound) = (
        usize::try_from(bounds.head).unwrap_or(usize::MAX),
        usize::try_from(bounds.tail).unwrap_or(usize::MAX),
    );
    if size <= head_bound.saturating_add(tail_bound) {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    // Each end at a line's end: a newline is one byte of UTF-8, never inside
    // a character.
    let head = bytes[..head_bound]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or("", |last| &text[..=last]);
    // A byte more than the tail, the one before it: where that is a line's
    // end, the tail's first line is whole.
    let from = size - tail_bound - 1;
    let tail = bytes[from..]
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or("", |first| &text[from + first + 1..]);
    let left = size - head.len() - tail.len();
    format!(
        "{head}{CONSOLE_CUT}{left} bytes of this console here: it keeps a console's first {} \
         and its last {} bytes, in whole lines]\n{tail}",
        bounds.head, bounds.tail
    )
}

/// The consoles in the workspace `workspace` that no machine of the harness
/// said: every file named `serial.log` or `<machine>.serial.log` under it,
/// in the order of their paths.
fn consoles_in(workspace: &Path) -> Vec<PathBuf> {
    files_in(workspace, |name| {
        name == b"serial.log" || name.ends_with(b".serial.log")
    })
}

/// Every file under `workspace` whose name `named` takes, in the order of
/// their paths. A link is not followed, and a directory that cannot be read
/// -- an overlay's `work`, a build's sandbox -- is passed over.
fn files_in(workspace: &Path, named: impl Fn(&[u8]) -> bool) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut directories = vec![workspace.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .flatten()
        {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => directories.push(path),
                Ok(kind) if kind.is_file() && named(entry.file_name().as_encoded_bytes()) => {
                    found.push(path);
                }
                _ => {}
            }
        }
    }
    found.sort();
    found
}

/// The directory a test of the test program `program` keeps its record in,
/// named `test`: in the directory of a run's records `records` where the
/// CI's driver names one, else beside the program's profile. And the directory whose records
/// are taken away once older than [`KEPT_FOR`]: none in a run.
pub(crate) fn placed(
    records: Option<OsString>,
    program: &Path,
    test: &str,
) -> Result<(PathBuf, Option<PathBuf>), Unkept> {
    let mut parts = Path::new(test).components();
    if !matches!(
        (parts.next(), parts.next()),
        (Some(std::path::Component::Normal(one)), None) if one == test
    ) {
        return Err(Unkept::Unnamed {
            test: test.to_owned(),
        });
    }
    let name = program.file_name().unwrap_or_default();
    if let Some(records) = records.filter(|records| !records.is_empty()) {
        return Ok((PathBuf::from(records).join(name).join(test), None));
    }
    // Cargo puts a test program in its profile's `deps/`, or, laying out
    // its build directory by package, under its profile's `build/`
    // (`build/<package>/<digits>/out/`): the profile is what holds the
    // nearest of them.
    let alone = program
        .ancestors()
        .skip(1)
        .find(|directory| {
            directory
                .file_name()
                .is_some_and(|name| name == "deps" || name == "build")
        })
        .and_then(Path::parent)
        .map(|profile| profile.join(ALONE))
        .ok_or_else(|| Unkept::Unplaced {
            program: program.to_owned(),
        })?;
    Ok((alone.join(name).join(test), Some(alone)))
}

/// The records under `alone` -- `<program>/<test>` each -- whose timeline
/// was last written before `before`, taken away, and every program's
/// directory left empty with them. What cannot be read or taken away is
/// left: another user's, or a record being written.
fn swept(alone: &Path, before: SystemTime) {
    for program in std::fs::read_dir(alone).into_iter().flatten().flatten() {
        for test in std::fs::read_dir(program.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let written = std::fs::metadata(test.path().join(TIMELINE))
                .and_then(|metadata| metadata.modified());
            if written.is_ok_and(|written| written < before) {
                let _ = std::fs::remove_dir_all(test.path());
            }
        }
        let _ = std::fs::remove_dir(program.path());
    }
}

/// The test `test` of the workspace `workspace` recorded from now on, on
/// this thread, its record where [`placed`] puts it -- an earlier record
/// there taken away -- and records outside a run older than [`KEPT_FOR`]
/// swept.
///
/// # Errors
///
/// Where the record cannot be placed or made.
pub(crate) fn begin(test: &str, workspace: &Path) -> Result<(), Unkept> {
    let program = std::env::current_exe().map_err(at(Path::new("/proc/self/exe")))?;
    begin_for(
        test,
        workspace,
        (std::env::var_os(RECORDS), &program),
        SystemTime::now(),
    )
}

/// [`begin`] for the test program `program`, into the directory of a run's
/// records `records` where the driver names one, at `now`.
fn begin_for(
    test: &str,
    workspace: &Path,
    (records, program): (Option<OsString>, &Path),
    now: SystemTime,
) -> Result<(), Unkept> {
    let (record, alone) = placed(records, program, test)?;
    if let Some(alone) = alone {
        swept(&alone, now - KEPT_FOR);
    }
    begin_in(test, workspace, &record, Bounds::KEPT)
}

/// [`begin`], into the directory `record`, an earlier record there taken
/// away, held to `bounds`.
pub(crate) fn begin_in(
    test: &str,
    workspace: &Path,
    record: &Path,
    bounds: Bounds,
) -> Result<(), Unkept> {
    begin_timed(
        test,
        workspace,
        record,
        (bounds, Instant::now, Contention::now),
    )
}

/// [`begin_in`], timed by `clock`: the monotonic clock, or a test's own,
/// which says exactly how long each phase took; the load it meets read by
/// `load`, [`Contention::now`] or a test's own. An earlier record of this
/// process that failed -- a property test's case, run again with the next
/// -- is kept beside it, `<record>.failed`, the last such one alone, where
/// it was kept under the test's name alone.
fn begin_timed(
    test: &str,
    workspace: &Path,
    record: &Path,
    (bounds, clock, load): (Bounds, Clock, Load),
) -> Result<(), Unkept> {
    if let Some(test) = with(|recording| recording.test.clone()) {
        return Err(Unkept::Begun { test });
    }
    let mut aside = record.as_os_str().to_owned();
    aside.push(FAILED_ASIDE);
    let aside = PathBuf::from(aside);
    let before = {
        let mut begun = BEGUN.lock().unwrap_or_else(PoisonError::into_inner);
        let known = begun.iter_mut().find(|(known, _)| known == record);
        let before = known.map(|(_, failed)| std::mem::replace(failed, false));
        if before.is_none() {
            begun.push((record.to_owned(), false));
        }
        before
    };
    match before {
        // Its last case failed: kept beside this one. One kept under its
        // case's name is its case's already.
        Some(true) if record.exists() => {
            claims::given_back(&aside, claims::run_of(&aside).as_deref())?;
            removed(&aside)?;
            replacement::moved(
                replacement::Name::path(record),
                replacement::Name::path(&aside),
                replacement::Existing::Replaced,
            )
            .map_err(at(record))?;
        }
        Some(_) => {}
        // The first of this process: what an earlier one set aside goes.
        None => {
            claims::given_back(&aside, claims::run_of(&aside).as_deref())?;
            removed(&aside)?;
        }
    }
    // What the record taken away kept of its run's room is the run's again.
    claims::given_back(record, claims::run_of(record).as_deref())?;
    removed(record)?;
    let recording = Recording::begun(test, workspace, record, (bounds, clock, load))?;
    RECORDING.with(|open| *open.borrow_mut() = Some(recording));
    Ok(())
}

/// The record of the test this thread records ended -- `passed` or not --
/// and kept. Nothing where none is.
///
/// # Errors
///
/// Where it could not be kept whole.
pub(crate) fn end(passed: bool) -> Result<(), Unkept> {
    let Some(recording) = RECORDING.with(|open| open.borrow_mut().take()) else {
        return Ok(());
    };
    let record = recording.record.clone();
    recording.ended(passed)?;
    if !passed {
        let mut begun = BEGUN.lock().unwrap_or_else(PoisonError::into_inner);
        let this = begun.iter_mut().filter(|(known, _)| *known == record);
        this.for_each(|(_, failed)| *failed = true);
    }
    Ok(())
}

/// The case `case` this thread's test told it ran ([`crate::case::ran`]):
/// its record is kept under its name and the case's, `<test>[<case>]`.
/// The package whose test program runs: the name of the directory it runs
/// in, which cargo and the CI's driver both make its package's (cargo runs
/// a test program in its package's root, and the effect stage in its
/// crate's directory) -- so that two packages' programs of one name, each
/// crate's `tests/qemu.rs`, are kept apart. Empty where it cannot be read.
fn package() -> String {
    std::env::current_dir()
        .ok()
        .and_then(|directory| {
            directory
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_default()
}

/// Told before its record began, the record takes it when it begins.
pub(crate) fn cased(case: &str) {
    let told = with(|recording| recording.case = Some(case.to_owned()));
    if told.is_none() {
        CASE.with(|pending| *pending.borrow_mut() = Some(case.to_owned()));
    }
}

/// What is at `path` taken away, where anything is.
fn removed(path: &Path) -> Result<(), Unkept> {
    match std::fs::remove_dir_all(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(at(path)(error)),
        _ => Ok(()),
    }
}

/// `work` done on this thread's recording, where it has one.
fn with<T>(work: impl FnOnce(&mut Recording) -> T) -> Option<T> {
    RECORDING.with(|open| open.borrow_mut().as_mut().map(work))
}

/// A phase being spent, left when it is dropped -- `failed` where it is
/// dropped as its thread panics.
#[derive(Debug)]
#[must_use = "a phase lasts while it is held"]
pub struct Marked {
    /// Whether it was entered: on a thread a test is recorded on.
    entered: bool,
    /// The console of the machine it waits for, where it does.
    machine: Option<PathBuf>,
    /// How it ended, where not by a panic.
    outcome: Outcome,
}

impl Marked {
    /// `phase`, called `name`, entered where this thread is recorded.
    fn entered(phase: Phase, name: String, machine: Option<PathBuf>) -> Self {
        let entered = with(|recording| recording.enter(phase, name)).is_some();
        Self {
            entered,
            machine,
            outcome: Outcome::Ran,
        }
    }

    /// Left as failed: a program that ended in failure.
    pub(crate) fn failed(&mut self) {
        self.outcome = Outcome::Failed;
    }
}

impl Drop for Marked {
    fn drop(&mut self) {
        if !self.entered {
            return;
        }
        let outcome = if std::thread::panicking() {
            Outcome::Failed
        } else {
            self.outcome
        };
        let machine = self.machine.take();
        with(|recording| {
            recording.leave(outcome);
            // A wait that ended on a machine starting or claiming found it
            // up: what is waited for next is asked of it.
            if let Some(watched) = machine.and_then(|serial| recording.machine(&serial))
                && matches!(watched.state, State::Starting | State::Claimed)
            {
                watched.state = State::Up;
            }
        });
    }
}

/// `input`, typed into a program or on a machine's console by the test
/// this thread records: each of its lines at least [`TYPED_SECRET`]
/// characters long withheld from the record from now on. Nothing where no
/// test is recorded.
pub(crate) fn typed(input: &[u8]) {
    let input = String::from_utf8_lossy(input);
    with(|recording| {
        for line in input.lines() {
            let line = line.trim_end_matches('\r');
            if line.chars().count() >= TYPED_SECRET
                && !recording.typed.iter().any(|known| known == line)
            {
                recording.typed.push(line.to_owned());
            }
        }
    });
}

/// `phase`, called `name`, spent from now until what this returns is
/// dropped, where this thread records a test: for what the harness cannot
/// tell on its own, such as a disk a test lays out around an image itself
/// ([`Phase::Install`]). A phase marked inside another is its own until it
/// ends, and the other's again after.
pub fn phase(phase: Phase, name: &str) -> Marked {
    Marked::entered(phase, name.to_owned(), None)
}

/// The program `program`, run to its end with `arguments`: its phase,
/// called by its number among the test's programs, its name and its
/// command; and where this thread records a test, what it is told: the
/// file its timeline is to be written into ([`TIMINGS`]), and the
/// directory of the workspace it keeps its machines' consoles in
/// ([`CONSOLES`]).
pub(crate) fn program(
    program: &OsStr,
    arguments: &[&OsStr],
) -> (Marked, Vec<(&'static str, PathBuf)>) {
    let phase = Phase::of_program(program, arguments);
    let named = Path::new(program)
        .file_name()
        .unwrap_or(program)
        .to_string_lossy()
        .into_owned();
    let command = arguments
        .iter()
        .find(|argument| !argument.as_encoded_bytes().starts_with(b"-"))
        .filter(|_| named == "atomos")
        .map_or_else(String::new, |command| {
            format!(" {}", command.to_string_lossy())
        });
    let numbered = with(|recording| {
        recording.programs += 1;
        let number = recording.programs;
        (
            number,
            vec![
                (
                    TIMINGS,
                    recording
                        .record
                        .join(PROGRAMS)
                        .join(format!("{number}.json")),
                ),
                (
                    CONSOLES,
                    recording
                        .workspace
                        .join(KEPT_CONSOLES)
                        .join(number.to_string()),
                ),
            ],
        )
    });
    match numbered {
        Some((number, told)) => (
            Marked::entered(phase, format!("{number} {named}{command}"), None),
            told,
        ),
        None => (Marked::entered(phase, String::new(), None), Vec::new()),
    }
}

/// The machine whose console is at `serial` and whose directory is
/// `directory` started -- again, where it was before: its start's phase,
/// for the harness's own work of starting it.
pub(crate) fn started(serial: &Path, directory: &Path) -> Marked {
    let named = with(|recording| recording.watched(serial, directory).waited());
    match named {
        Some((phase, name)) => Marked::entered(phase, name, None),
        None => Marked::entered(Phase::Other, String::new(), None),
    }
}

/// The machine whose console is at `serial` waited for: its start until it
/// is up, then asked of it. Where it is no machine of the harness's, the
/// test's own work.
pub(crate) fn waiting(serial: &Path) -> Marked {
    let named = with(|recording| recording.machine(serial).map(|watched| watched.waited()));
    match named.flatten() {
        Some((phase, name)) => Marked::entered(phase, name, Some(serial.to_owned())),
        None => Marked::entered(Phase::Other, OWN_WORK.to_owned(), None),
    }
}

/// What the machine whose console is at `serial` said since it was last
/// heard, heard while it is waited for: each change it says begins its
/// phase. A console no record watches is not read.
pub(crate) fn heard(serial: &Path) {
    with(|recording| {
        let changes = recording
            .machine(serial)
            .map_or_else(Vec::new, |watched| watched.heard(serial));
        for next in changes {
            recording.switch((recording.clock)(), next, Outcome::Ran);
        }
    });
}

/// The machine whose console is at `serial` reset: what is waited for next
/// is its next start.
pub(crate) fn reset(serial: &Path) {
    with(|recording| {
        if let Some(watched) = recording.machine(serial) {
            watched.starts += 1;
            watched.state = State::Starting;
        }
    });
}

/// The machine whose console is at `serial` shut down, from now until
/// what this returns is dropped.
pub(crate) fn shutting_down(serial: &Path) -> Marked {
    let label = with(|recording| {
        recording.machine(serial).map(|watched| {
            watched.state = State::Down;
            watched.label.clone()
        })
    });
    let label = label
        .flatten()
        .unwrap_or_else(|| serial.display().to_string());
    Marked::entered(Phase::Shutdown, format!("shutdown of {label}"), None)
}

/// The daemon of the machine whose console is at `serial` told `line` on
/// its line -- its claims asked again, its places filled -- from now until
/// what this returns is dropped.
pub(crate) fn told(serial: &Path, line: &str) -> Marked {
    let label = with(|recording| {
        recording
            .machine(serial)
            .map(|watched| watched.label.clone())
    });
    let label = label
        .flatten()
        .unwrap_or_else(|| serial.display().to_string());
    Marked::entered(
        Phase::AskedInside,
        format!("{line} told the daemon of {label}"),
        None,
    )
}

#[cfg(test)]
mod tests {
    //! A test's record held to what it is for (roadmap M0.268): complete,
    //! its phases adding up to its time, the phase made slower the one that
    //! grew, held to its bounds, and with no secret in it.

    use std::fmt::Write as _;
    use std::io::Read as _;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant, SystemTime};

    use super::{
        Bounds, Phase, Recording, State, TYPED_SECRET, Unkept, Watched, begin, begin_for, begin_in,
        begin_timed, cased, end, export_entries, heard, journal_masked, phase, placed, program,
        reset, shutting_down, started, swept, told, waiting,
    };
    use crate::contention::{Beside, Contention, Pressure};
    use crate::run::Run;
    use crate::timeout::Timeout;

    /// The events of the timeline at `path`, read as the format's readers
    /// read a file whose closing bracket was left off.
    fn events(path: &Path) -> Vec<atomos_json::Value> {
        let text = std::fs::read_to_string(path).expect("the timeline");
        let read: atomos_json::Value =
            atomos_json::from_str(&format!("{text}\n]")).expect("a JSON array once closed");
        read.as_array().expect("an array").clone()
    }

    /// The complete events of `test`'s own track in `events`, in order.
    fn own(events: &[atomos_json::Value], test: &str) -> Vec<atomos_json::Value> {
        let track = events
            .iter()
            .find(|event| event["ph"] == "M" && event["args"]["name"] == test)
            .map(|event| event["tid"].clone())
            .expect("the test's track, named after it");
        events
            .iter()
            .filter(|event| event["ph"] == "X" && event["tid"] == track)
            .cloned()
            .collect()
    }

    /// A number of an event.
    fn number(event: &atomos_json::Value, field: &str) -> u64 {
        event[field].as_u64().expect("whole microseconds")
    }

    /// What the gzip file at `path` holds.
    fn unpacked(path: &Path) -> String {
        let mut text = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(path).expect("kept"))
            .read_to_string(&mut text)
            .expect("gzip");
        text
    }

    /// A workspace and a record beside it, in a directory of the test's
    /// own.
    fn places() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let workspace = directory.path().join("workspace");
        std::fs::create_dir(&workspace).expect("made");
        let record = directory.path().join("record");
        (directory, workspace, record)
    }

    /// The functions of the source `source` that fetch the parts before
    /// they take their workspace, by name.
    fn fetched_first(source: &str) -> Vec<String> {
        let (mut named, mut taken, mut found) = (String::new(), false, Vec::new());
        for line in source.lines() {
            if let Some(rest) = line.trim_start().strip_prefix("fn ") {
                named = rest.split('(').next().unwrap_or(rest).to_owned();
                taken = false;
            }
            if line.contains("Parts::fetched()") && !taken && !found.contains(&named) {
                found.push(named.clone());
            }
            taken |= line.contains("workspace()");
        }
        found
    }

    #[test]
    fn every_qemu_test_takes_its_workspace_before_it_fetches_its_parts() {
        // Technique: a standard held as a check over the sources (the
        // review of M0.268, finding 2). Oracle: the rule -- what a test
        // does before it takes its workspace is in no record, so the
        // fetch comes after; a function that fetches first is named.
        assert_eq!(
            fetched_first(
                "fn a() {\n    let at = workspace();\n    Parts::fetched();\n}\n\
                 fn b() {\n    Parts::fetched();\n    Parts::fetched();\n    let at = workspace();\n}\n\
                 fn c() {\n    Parts::fetched();\n}\n"
            ),
            ["b", "c"]
        );
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
        let mut files: Vec<_> = std::fs::read_dir(root.join("qemu"))
            .expect("the tests listed")
            .map(|entry| entry.expect("an entry").path())
            .chain([root.join("qemu.rs")])
            .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
            .collect();
        files.sort();
        let mut fetching = 0;
        for file in &files {
            let source = std::fs::read_to_string(file).expect("the tests read");
            fetching += usize::from(source.contains("Parts::fetched()"));
            assert_eq!(
                fetched_first(&source),
                Vec::<String>::new(),
                "{}",
                file.display()
            );
        }
        assert!(
            fetching >= 4,
            "the QEMU tests fetch parts in {fetching} files"
        );
    }

    std::thread_local! {
        /// The time a test's own clock says: when the thread first asked,
        /// and moved on only by [`later`].
        static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
    }

    /// A test's own clock.
    fn held() -> Instant {
        NOW.with(std::cell::Cell::get)
    }

    /// The test's own clock moved on by `milliseconds`.
    fn later(milliseconds: u64) {
        NOW.with(|now| now.set(now.get() + Duration::from_millis(milliseconds)));
    }

    /// The spans of `test`'s track in `read` but its whole, each with its
    /// phase, its name and how long it took, the test's own work left out
    /// -- after holding that they follow one another from the whole's
    /// start without a gap or an overlap and add up to the whole, to the
    /// microsecond.
    fn following(read: &[atomos_json::Value], test: &str) -> Vec<(String, String, u64)> {
        let spans = own(read, test);
        let (whole, parts): (Vec<_>, Vec<_>) =
            spans.iter().partition(|event| event["cat"] == "route");
        assert_eq!(whole.len(), 1, "{read:?}");
        let mut after = number(whole[0], "ts");
        for part in &parts {
            assert_eq!(
                number(part, "ts"),
                after,
                "each span where the one before ended: {read:?}"
            );
            after += number(part, "dur");
        }
        assert_eq!(
            after - number(whole[0], "ts"),
            number(whole[0], "dur"),
            "the phases add up to the test's time"
        );
        parts
            .iter()
            .map(|event| {
                (
                    event["cat"].as_str().expect("a phase").to_owned(),
                    event["name"].as_str().expect("a name").to_owned(),
                    number(event, "dur"),
                )
            })
            .filter(|(phase, _, _)| phase != "other")
            .collect()
    }

    /// `line` added to the console at `serial`, and what it says now heard.
    fn says(serial: &Path, line: &str) {
        let mut said = std::fs::read_to_string(serial).unwrap_or_default();
        said.push_str(line);
        std::fs::write(serial, &said).expect("written");
        heard(serial);
    }

    #[test]
    fn a_recorded_test_s_phases_follow_one_another_and_add_up_to_its_time() {
        // Technique: state transition, through every phase the harness
        // marks and every change a console says, timed by the test's own
        // clock (review finding 5: no bet on how a loaded machine
        // schedules). Oracle: the record's invariant -- the test's track
        // holds spans that follow one another without a gap or an overlap,
        // each as long as the clock moved inside it, and adding up to the
        // test whole's, to the microsecond -- and the Trace Event Format's
        // complete events.
        let (_directory, workspace, record) = places();
        let test = "evidence::a_recorded_test";
        begin_timed(
            test,
            &workspace,
            &record,
            (Bounds::KEPT, held, Contention::now),
        )
        .expect("begun");
        later(1);
        {
            let _built = phase(Phase::Build, "1 atomos build");
            later(30);
        }
        {
            let _laid = phase(Phase::Install, "the disk laid out");
            let _inner = phase(Phase::Program, "2 qemu-img");
            later(5);
        }
        later(2);
        let serial = workspace.join("serial.log");
        std::fs::write(&serial, "").expect("an empty console");
        {
            let _starting = started(&serial, &workspace);
            later(3);
        }
        let waited = waiting(&serial);
        later(4);
        says(&serial, "EFI stub: loaded\nTESTD round 1 st");
        later(6);
        says(&serial, "arts\nTESTD ok vault:opened_by/tpm [vault:1]\n");
        later(7);
        says(&serial, "reboot: Restarting system\nTESTD summary 1 ok\n");
        later(8);
        drop(waited);
        {
            let _asked = waiting(&serial);
            later(9);
        }
        {
            let _told = told(&serial, "ask");
            later(2);
        }
        reset(&serial);
        {
            let _again = waiting(&serial);
            later(11);
        }
        {
            let _down = shutting_down(&serial);
            later(12);
            says(&serial, "reboot: Power down\n");
        }
        later(1);
        end(true).expect("kept");

        let read = events(&record.join("timeline.json"));
        let whole = own(&read, test)
            .into_iter()
            .find(|event| event["cat"] == "route")
            .expect("the test whole");
        assert_eq!(whole["name"], test);
        assert_eq!(whole["args"]["outcome"], "ran");
        assert_eq!(number(&whole, "dur"), 101_000, "the clock moved 101 ms");
        let named = following(&read, test);
        let expected = [
            ("build", "1 atomos build", 30_000),
            ("install", "the disk laid out", 0),
            ("program", "2 qemu-img", 5_000),
            ("install", "the disk laid out", 0),
            ("start", "start 1 of the machine", 3_000),
            ("start", "start 1 of the machine", 10_000),
            ("asked-inside", "claims of start 1 of the machine", 7_000),
            ("start", "start 2 of the machine", 0),
            ("asked-inside", "claims of start 2 of the machine", 8_000),
            ("asked-inside", "asked of the machine", 9_000),
            ("asked-inside", "ask told the daemon of the machine", 2_000),
            ("start", "start 3 of the machine", 11_000),
            ("shutdown", "shutdown of the machine", 12_000),
        ];
        assert_eq!(
            named,
            expected
                .iter()
                .map(|(phase, name, took)| ((*phase).to_owned(), (*name).to_owned(), *took))
                .collect::<Vec<_>>()
        );
        assert!(!record.join("left-out").exists(), "everything kept");
        assert_eq!(
            unpacked(&record.join("consoles").join("1-serial.log.gz")),
            std::fs::read_to_string(&serial).expect("the console")
        );
    }

    #[test]
    fn a_phase_made_slower_is_the_phase_whose_span_grew() {
        // Technique: metamorphic -- the same test recorded twice by its own
        // clock, one phase made 200 ms slower the second time. Oracle: the
        // phase made slower grew by exactly 200 ms, and no other phase
        // grew at all.
        let record = |slower: u64| {
            let (directory, workspace, record) = places();
            begin_timed(
                "evidence::slower",
                &workspace,
                &record,
                (Bounds::KEPT, held, Contention::now),
            )
            .expect("begun");
            later(1);
            {
                let _built = phase(Phase::Build, "1 atomos build");
                later(10);
            }
            {
                let _started = phase(Phase::Start, "start 1 of the machine");
                later(10 + slower);
            }
            end(true).expect("kept");
            let read = events(&record.join("timeline.json"));
            let mut by_phase: Vec<(String, u64)> = Vec::new();
            for event in own(&read, "evidence::slower") {
                let phase = event["cat"].as_str().expect("a phase").to_owned();
                match by_phase.iter_mut().find(|(known, _)| *known == phase) {
                    Some((_, sum)) => *sum += number(&event, "dur"),
                    None => by_phase.push((phase, number(&event, "dur"))),
                }
            }
            drop(directory);
            by_phase
        };
        let before = record(0);
        let after = record(200);
        let grew: Vec<(String, i128)> = after
            .iter()
            .zip(&before)
            .map(|((phase, took), (same, was))| {
                assert_eq!(phase, same, "the same phases in the same order");
                (phase.clone(), i128::from(*took) - i128::from(*was))
            })
            .collect();
        assert_eq!(
            grew,
            [
                ("other".to_owned(), 0),
                ("build".to_owned(), 0),
                ("start".to_owned(), 200_000),
                ("route".to_owned(), 200_000)
            ]
        );
    }

    #[test]
    fn a_failed_case_s_record_is_kept_aside_until_the_next_one_fails() {
        // Requirement: the review's smaller point -- a property test runs
        // one test many times, each case's record replacing the one before,
        // so that a case that failed lost its record to the next. Technique:
        // state transition over a process's runs of one test (first, after
        // a pass, after a failure, a second failure). Oracle: the module's
        // rule -- the last failed case's record kept as `<record>.failed`,
        // and what an earlier process set aside taken away by the first
        // run of this one.
        let (directory, workspace, record) = places();
        let aside = directory.path().join("record.failed");
        std::fs::create_dir_all(aside.join("an-earlier-process")).expect("made");
        let run = |passed: bool, case: &str| {
            begin_in(case, &workspace, &record, Bounds::KEPT).expect("begun");
            end(passed).expect("kept");
        };
        run(true, "evidence::case-1");
        assert!(!aside.exists(), "an earlier process's taken away");
        run(false, "evidence::case-2");
        run(true, "evidence::case-3");
        assert!(record.join("timeline.json").is_file(), "the case after it");
        let failed = events(&aside.join("timeline.json"));
        assert!(
            failed
                .iter()
                .any(|event| event["name"] == "evidence::case-2"),
            "{failed:?}"
        );
        run(false, "evidence::case-4");
        run(false, "evidence::case-5");
        let failed = events(&aside.join("timeline.json"));
        assert!(
            failed
                .iter()
                .any(|event| event["name"] == "evidence::case-4"),
            "the last failed case before this one: {failed:?}"
        );
    }

    #[test]
    fn a_program_run_to_its_end_is_a_phase_told_where_its_timeline_and_consoles_go() {
        // Technique: partition of programs (one that writes its timeline
        // and keeps a console, one that fails, one told a timeline and a
        // consoles' directory of the test's own). Oracle: the record's
        // layout -- programs/<n>.json, the console found where the program
        // was told to keep it, the event named by the number -- and the
        // variables' one names.
        let (_directory, workspace, record) = places();
        begin_in("evidence::programs", &workspace, &record, Bounds::KEPT).expect("begun");
        let script = format!(
            "printf '[\\n' > \"${0}\" && mkdir -p \"${1}/run\" && \
             printf 'TESTD a\\n' > \"${1}/run/gw01.serial.log\"",
            super::TIMINGS,
            super::CONSOLES
        );
        let ran = Run::new("/bin/sh")
            .args(["-c", script.as_str()])
            .timeout(Timeout::Start)
            .output()
            .expect("ran");
        assert!(ran.status.success());
        let failed = Run::new("/bin/sh")
            .args(["-c", "exit 3"])
            .timeout(Timeout::Start)
            .output()
            .expect("ran");
        assert_eq!(failed.status.code(), Some(3));
        let own_timeline = workspace.join("own.json");
        let own_consoles = workspace.join("own");
        Run::new("/bin/sh")
            .args(["-c", script.as_str()])
            .env(super::TIMINGS, &own_timeline)
            .env(super::CONSOLES, &own_consoles)
            .timeout(Timeout::Start)
            .output()
            .expect("ran");
        end(true).expect("kept");
        assert_eq!(
            std::fs::read_to_string(record.join("programs/1.json")).expect("its timeline"),
            "[\n"
        );
        assert!(own_timeline.is_file(), "a timeline the test named its own");
        assert!(!record.join("programs/3.json").exists());
        assert!(
            own_consoles.join("run/gw01.serial.log").is_file(),
            "consoles kept where the test said"
        );
        assert_eq!(
            unpacked(&record.join("consoles/1-consoles-1-run-gw01.serial.log.gz")),
            "TESTD a\n"
        );
        assert_eq!(
            unpacked(&record.join("consoles/2-own-run-gw01.serial.log.gz")),
            "TESTD a\n"
        );
        let read = events(&record.join("timeline.json"));
        let programs: Vec<(String, String)> = own(&read, "evidence::programs")
            .iter()
            .filter(|event| event["cat"] == "program")
            .map(|event| {
                (
                    event["name"].as_str().expect("a name").to_owned(),
                    event["args"]["outcome"]
                        .as_str()
                        .expect("an outcome")
                        .to_owned(),
                )
            })
            .collect();
        assert_eq!(
            programs,
            [
                ("1 sh".to_owned(), "ran".to_owned()),
                ("2 sh".to_owned(), "failed".to_owned()),
                ("3 sh".to_owned(), "ran".to_owned())
            ]
        );
    }

    #[test]
    fn atomos_is_a_phase_by_its_command_and_every_other_program_one_of_its_own() {
        // Technique: equivalence classes of a program's command line.
        // Oracle: the phases the module names, and their words as a
        // timeline's phases are written: lower case, joined by hyphens.
        let of = |program: &str, arguments: &[&str]| {
            let arguments: Vec<&std::ffi::OsStr> =
                arguments.iter().map(std::ffi::OsStr::new).collect();
            Phase::of_program(std::ffi::OsStr::new(program), &arguments)
        };
        assert_eq!(
            of("/t/release/atomos", &["--yes", "build", "gw01"]),
            Phase::Build
        );
        assert_eq!(of("atomos", &["install", "gw01"]), Phase::Install);
        assert_eq!(of("atomos", &["test", "gw01.efi"]), Phase::Tested);
        assert_eq!(of("atomos", &["validate"]), Phase::Program);
        assert_eq!(of("atomos", &["--version"]), Phase::Program);
        assert_eq!(of("/usr/bin/qemu-img", &["create", "a"]), Phase::Program);
        assert_eq!(of("atomos-cli", &["build"]), Phase::Program);
        let words: Vec<&str> = [
            Phase::Build,
            Phase::Install,
            Phase::Start,
            Phase::AskedInside,
            Phase::Shutdown,
            Phase::Tested,
            Phase::Program,
            Phase::Other,
        ]
        .iter()
        .map(|phase| phase.word())
        .collect();
        assert_eq!(
            words,
            [
                "build",
                "install",
                "start",
                "asked-inside",
                "shutdown",
                "atomos-test",
                "program",
                "other"
            ]
        );
        assert!(words.iter().all(|word| {
            word.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
        }));
        let (_directory, workspace, record) = places();
        begin_in("evidence::named", &workspace, &record, Bounds::KEPT).expect("begun");
        let atomos = std::ffi::OsStr::new("/t/atomos");
        let arguments = [std::ffi::OsStr::new("--yes"), std::ffi::OsStr::new("build")];
        let (marked, told) = program(atomos, &arguments);
        drop(marked);
        end(true).expect("kept");
        assert_eq!(
            told,
            [
                (super::TIMINGS, record.join("programs/1.json")),
                (super::CONSOLES, workspace.join("consoles/1"))
            ]
        );
        let read = events(&record.join("timeline.json"));
        assert!(
            own(&read, "evidence::named")
                .iter()
                .any(|event| event["name"] == "1 atomos build" && event["cat"] == "build"),
            "{read:?}"
        );
    }

    #[test]
    fn a_record_is_held_to_its_bounds_and_says_what_it_left_out() {
        // Technique: boundary of a console's length (within its head and
        // tail, beyond them) and of the record's room (a console that fits,
        // one that does not, a program's timeline larger than the room).
        // Oracle: the bounds the module states -- the record's files
        // together within it, a cut console its first and last whole lines
        // with the line between, and each file not kept named.
        let (_directory, workspace, record) = places();
        let bounds = Bounds {
            record: 2600,
            head: 40,
            tail: 3000,
            claims: 0,
        };
        begin_in("evidence::bounded", &workspace, &record, bounds).expect("begun");
        // Four hundred lines of 21 bytes: the first whole within the head,
        // and the last 142 within the tail.
        let lines = (0..400).fold(String::new(), |mut lines, n| {
            let _ = writeln!(lines, "line {n:03} of the boot");
            lines
        });
        std::fs::write(workspace.join("serial.log"), &lines).expect("a long console");
        std::fs::write(workspace.join("short.serial.log"), "one line\n").expect("written");
        // Text no compressor makes much smaller: more than the room.
        let noise: String = std::iter::successors(Some(0x9e37_79b9_7f4a_7c15_u64), |state| {
            // xorshift64 (Marsaglia, 2003): bytes no compressor shrinks.
            let state = state ^ (state << 13);
            let state = state ^ (state >> 7);
            Some(state ^ (state << 17))
        })
        .take(4000)
        .enumerate()
        .map(|(n, state)| {
            if n % 50 == 49 {
                '\n'
            } else {
                char::from(b'!' + u8::try_from(state % 94).expect("below 94"))
            }
        })
        .collect();
        let gateway = workspace.join("gw01");
        std::fs::create_dir(&gateway).expect("made");
        std::fs::write(gateway.join("gw01.serial.log"), &noise).expect("written");
        // Not consoles, and a link, which is never followed.
        std::fs::write(workspace.join("xserial.log"), "no console").expect("written");
        std::fs::write(workspace.join("disk.qcow2"), "a disk").expect("written");
        std::os::unix::fs::symlink(
            gateway.join("gw01.serial.log"),
            workspace.join("link.serial.log"),
        )
        .expect("linked");
        // A program's timeline too large for the record.
        drop(program(
            std::ffi::OsStr::new("atomos"),
            &[std::ffi::OsStr::new("build")],
        ));
        std::fs::write(record.join("programs/1.json"), "x".repeat(5000)).expect("written");
        end(true).expect("kept");

        let mut size = 0;
        let mut files = vec![record.clone()];
        while let Some(path) = files.pop() {
            for entry in std::fs::read_dir(&path).expect("read").flatten() {
                if entry.file_type().expect("a type").is_dir() {
                    files.push(entry.path());
                } else if entry.file_name() != "left-out" {
                    size += entry.metadata().expect("its size").len();
                }
            }
        }
        assert!(size <= bounds.record, "{size} bytes in the record");
        let cut = unpacked(&record.join("consoles/2-serial.log.gz"));
        assert!(
            cut.starts_with("line 000 of the boot\n[the record leaves out "),
            "{cut}"
        );
        assert!(
            cut.contains("in whole lines]\nline 258 of the boot\n")
                && cut.ends_with("line 398 of the boot\nline 399 of the boot\n"),
            "{cut}"
        );
        let left = 400 * 21 - 21 - 142 * 21;
        assert!(cut.contains(&format!("leaves out {left} bytes")), "{cut}");
        assert_eq!(
            unpacked(&record.join("consoles/3-short.serial.log.gz")),
            "one line\n"
        );
        assert!(!record.join("consoles/1-gw01-gw01.serial.log.gz").exists());
        assert!(!record.join("programs/1.json").exists());
        let left_out = std::fs::read_to_string(record.join("left-out")).expect("said");
        assert!(
            left_out.contains("programs/1.json: 5000 bytes"),
            "{left_out}"
        );
        assert!(left_out.contains("gw01/gw01.serial.log: "), "{left_out}");
        let kept: Vec<String> = std::fs::read_dir(record.join("consoles"))
            .expect("read")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(kept.len(), 2, "{kept:?}");
    }

    #[test]
    fn a_test_that_passed_keeps_every_answer_its_machines_said_and_one_that_failed_too() {
        // Technique: a passing and a failing run of one test, each with an
        // answer on a console of the workspace -- as `atomos test` keeps
        // one there -- and lines that are no answer. Oracle: the record's
        // `claims` (roadmap M0.268): every answer, as its writer writes it,
        // numbered by its console, whatever the test's outcome.
        let held = "TESTD ok system:hostname/live [hostname:4]\t\ttook=1\t\
                    kind=file-equals\tasked=/etc/hostname\\tgw\traw=gw\tat=1798134594123";
        for passed in [true, false] {
            let (_directory, workspace, record) = places();
            begin_in("evidence::answered", &workspace, &record, Bounds::KEPT).expect("begun");
            std::fs::write(
                workspace.join("serial.log"),
                format!("Welcome to gw!\n[  3.1] atomos-testd[431]: {held}\r\nTESTD round 2\n"),
            )
            .expect("written");
            end(passed).expect("kept");
            assert_eq!(
                std::fs::read_to_string(record.join(crate::claims::CLAIMS)).expect("kept"),
                format!("1\t{held}\n"),
                "passed: {passed}"
            );
        }
    }

    #[test]
    fn a_record_whose_console_said_a_summary_and_no_answer_is_kept_whole_and_refused() {
        // Technique: fault injection, a reader that finds none of a
        // daemon's answers -- a console that holds its summary and no line
        // that reads as an answer. Oracle: the rule of `claims` (roadmap
        // M0.268): no pass with nothing behind it -- the record's end is an
        // error naming the console, and the record keeps its consoles and
        // its empty claims as the evidence of why.
        let (_directory, workspace, record) = places();
        begin_in("evidence::unanswered", &workspace, &record, Bounds::KEPT).expect("begun");
        let serial = workspace.join("serial.log");
        let said = "Welcome to gw!\n[    9.3] atomos-testd[664]: TESTD summary 1 answered, 0 \
                    failed, 0 elsewhere, 0 unbuilt\r\n";
        std::fs::write(&serial, said).expect("written");
        let refused = end(true).expect_err("a summary and no answer");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the test's record keeps no answer in its claims, while {} holds a test daemon's \
                 summary: its machines' answers were not read",
                serial.display()
            )
        );
        assert_eq!(
            std::fs::read_to_string(record.join(crate::claims::CLAIMS)).expect("kept"),
            ""
        );
        assert_eq!(unpacked(&record.join("consoles/1-serial.log.gz")), said);
    }

    #[test]
    fn every_secret_said_in_a_console_or_a_timeline_is_withheld() {
        // Technique: example, a token on a console and in a program's
        // timeline. Oracle: the one redaction -- what the repository's
        // secrets scan finds is the withheld word in the record.
        let (_directory, workspace, record) = places();
        begin_in("evidence::secret", &workspace, &record, Bounds::KEPT).expect("begun");
        let token = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
        std::fs::write(workspace.join("serial.log"), format!("said {token}\n")).expect("written");
        drop(program(
            std::ffi::OsStr::new("atomos"),
            &[std::ffi::OsStr::new("build")],
        ));
        std::fs::write(
            record.join("programs/1.json"),
            format!("[\n{{\"name\":\"{token}\"}}"),
        )
        .expect("written");
        end(true).expect("kept");
        let console = unpacked(&record.join("consoles/1-serial.log.gz"));
        assert_eq!(console, "said <withheld>\n");
        let timeline = std::fs::read_to_string(record.join("programs/1.json")).expect("kept");
        assert_eq!(timeline, "[\n{\"name\":\"<withheld>\"}");
    }

    /// A journal in journald's export format: an entry of text fields, one
    /// with a binary field -- a message over two lines -- and one cut short
    /// in its binary field, as a machine stopped mid-write leaves it.
    fn exported(message: &str) -> Vec<u8> {
        let mut export = b"__CURSOR=s=1\nMESSAGE=Starting wpa_supplicant\n_PID=1\n\n".to_vec();
        export.extend_from_slice(b"__CURSOR=s=2\nMESSAGE\n");
        export.extend_from_slice(&u64::try_from(message.len()).expect("short").to_le_bytes());
        export.extend_from_slice(message.as_bytes());
        export.extend_from_slice(b"\n_PID=2\n\n__CURSOR=s=3\nMESSAGE\n\x40\0\0\0\0\0\0\0cut");
        export
    }

    #[test]
    fn a_failed_test_keeps_every_machine_s_journal_and_a_passed_one_none() {
        // Technique: equivalence classes of a test's end (failed, passed)
        // and of a workspace's files (the harness's machine's journal, one
        // `atomos test` kept in its run and the same copied beside its
        // console, a file that is none). Oracle: the record's journals,
        // unpacked byte for byte as each machine wrote it -- an entry with
        // nothing to withhold is kept as written -- numbered in the order
        // of their paths, the copy kept once and said.
        for passed in [false, true] {
            let (_directory, workspace, record) = places();
            begin_in("evidence::journals", &workspace, &record, Bounds::KEPT).expect("begun");
            let own = exported("first line\nsecond line");
            std::fs::write(workspace.join("journal.export"), &own).expect("written");
            std::fs::create_dir_all(workspace.join("consoles/1/a1b2")).expect("made");
            let tested = b"MESSAGE=the machine under test\n\n".to_vec();
            std::fs::write(workspace.join("consoles/1/a1b2/gw.journal.export"), &tested)
                .expect("written");
            std::fs::create_dir_all(workspace.join("cache/test/a1b2")).expect("made");
            std::fs::write(workspace.join("cache/test/a1b2/gw.journal.export"), &tested)
                .expect("written");
            std::fs::write(workspace.join("consoles/1/a1b2/gw.export"), "none").expect("written");
            end(passed).expect("kept");
            let journals = record.join("journals");
            if passed {
                assert!(!journals.exists(), "a passed test keeps no journal");
                continue;
            }
            let mut names: Vec<String> = std::fs::read_dir(&journals)
                .expect("kept")
                .map(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            assert_eq!(
                names,
                [
                    "1-cache-test-a1b2-gw.journal.export.gz",
                    "2-journal.export.gz"
                ]
            );
            let left_out = std::fs::read_to_string(record.join("left-out")).expect("kept");
            assert!(
                left_out.lines().any(|line| line
                    == "consoles/1/a1b2/gw.journal.export: the same journal as \
                        cache/test/a1b2/gw.journal.export, kept once"),
                "{left_out}"
            );
            let bytes = |name: &str| {
                let mut kept = Vec::new();
                flate2::read::GzDecoder::new(
                    std::fs::File::open(journals.join(name)).expect("kept"),
                )
                .read_to_end(&mut kept)
                .expect("gzip");
                kept
            };
            assert_eq!(bytes("1-cache-test-a1b2-gw.journal.export.gz"), tested);
            // Its whole entries as written; the one cut short ends it.
            let whole = own.len() - b"__CURSOR=s=3\nMESSAGE\n\x40\0\0\0\0\0\0\0cut".len();
            let mut expected = own[..whole].to_vec();
            expected.extend_from_slice(b"__CURSOR=s=3\n\n");
            assert_eq!(bytes("2-journal.export.gz"), expected);
        }
    }

    /// The entries of `export` as text, each field a name and a value.
    fn entries_of(export: &[u8]) -> Vec<Vec<(String, String)>> {
        export_entries(export)
            .into_iter()
            .map(|entry| {
                entry
                    .into_iter()
                    .map(|field| {
                        (
                            String::from_utf8(field.name).expect("a name"),
                            String::from_utf8_lossy(&field.value).into_owned(),
                        )
                    })
                    .collect()
            })
            .collect()
    }

    /// A field `name` of the value `value`, as [`entries_of`] gives one.
    fn field(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    #[test]
    fn a_journal_entry_that_holds_a_secret_is_written_again_without_it() {
        // Technique: equivalence classes of a field (text, binary) and of
        // a secret (one the scan finds in a value, a line the test typed,
        // one found only by a value's name, a private key printed line by
        // line, none). Oracle: the export format's own rules -- a text
        // field `NAME=value`, a binary one its name, its length in eight
        // bytes little-endian and its value -- read back field by field.
        let token = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
        let password = ["Zq8#vR2!", "mXp4tLw9"].concat();
        let typed = vec!["a passphrase for an acceptance test".to_owned()];
        let mut export =
            format!("MESSAGE=token {token}\n_PID=7\n\nMESSAGE=nothing here\n\n").into_bytes();
        let binary = format!("typed {}\nthen more", typed[0]);
        export.extend_from_slice(b"MESSAGE\n");
        export.extend_from_slice(&u64::try_from(binary.len()).expect("short").to_le_bytes());
        export.extend_from_slice(binary.as_bytes());
        export.extend_from_slice(b"\n\n");
        export.extend_from_slice(format!("PASSWORD={password}\n_PID=8\n\n").as_bytes());
        let armour = [
            ["-----BEGIN ", "OPENSSH ", "PRIVATE KEY-----"].concat(),
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW".to_owned(),
            ["-----END ", "OPENSSH ", "PRIVATE KEY-----"].concat(),
        ];
        for (number, line) in armour.iter().enumerate() {
            export.extend_from_slice(
                format!("__CURSOR=s=k\nMESSAGE={line}\n_PID=9\n_BOOT_ID=b\n\n").as_bytes(),
            );
            if number == 0 {
                // Another program's line inside the armour: not its writer's.
                export
                    .extend_from_slice(b"MESSAGE=another program's line\n_PID=10\n_BOOT_ID=b\n\n");
            }
        }
        export.extend_from_slice(b"MESSAGE=after the key\n_PID=9\n\n");
        // An armour's first line that no last line follows, as a program
        // that names one in a message writes it: withheld to the boot's end.
        let opened = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        for (message, boot) in [
            (format!("expected {opened} in its place"), "b"),
            ("its next line".to_owned(), "b"),
            ("the next boot".to_owned(), "c"),
        ] {
            export.extend_from_slice(
                format!("MESSAGE={message}\n_PID=11\n_BOOT_ID={boot}\n\n").as_bytes(),
            );
        }
        // A value given to a name beside a binary field that holds a NUL, as
        // a crash's record keeps a process's environment beside its memory.
        export.extend_from_slice(format!("ENVIRON=PASSWORD={password}\nAUXV\n").as_bytes());
        export.extend_from_slice(b"\x03\0\0\0\0\0\0\0\0\x01\0\n\n");
        let withheld = || {
            vec![
                field("__CURSOR", "s=k"),
                field("MESSAGE", "<withheld>"),
                field("_PID", "<withheld>"),
                field("_BOOT_ID", "b"),
            ]
        };
        assert_eq!(
            entries_of(&journal_masked(&export, &typed)),
            [
                vec![field("MESSAGE", "token <withheld>"), field("_PID", "7")],
                vec![field("MESSAGE", "nothing here")],
                vec![field("MESSAGE", "typed <withheld>\nthen more")],
                vec![field("PASSWORD", "<withheld>"), field("_PID", "<withheld>")],
                withheld(),
                vec![
                    field("MESSAGE", "another program's line"),
                    field("_PID", "10"),
                    field("_BOOT_ID", "b")
                ],
                withheld(),
                withheld(),
                vec![field("MESSAGE", "after the key"), field("_PID", "9")],
                withheld()[1..].to_vec(),
                withheld()[1..].to_vec(),
                vec![
                    field("MESSAGE", "the next boot"),
                    field("_PID", "11"),
                    field("_BOOT_ID", "c")
                ],
                vec![
                    field("ENVIRON", "PASSWORD=<withheld>"),
                    field("AUXV", "\0\u{1}\0")
                ],
            ]
        );
        // Nothing to withhold: the journal as it was, byte for byte, a
        // binary field that holds no line's end with it.
        let mut plain = b"MESSAGE=nothing here\n\nMESSAGE\n\x03\0\0\0\0\0\0\0a\x01b\n\n".to_vec();
        plain.extend_from_slice(b"_PID=1\n\n");
        assert_eq!(journal_masked(&plain, &typed), plain);
    }

    #[test]
    fn an_entry_cut_short_keeps_its_whole_fields_and_every_entry_after_it() {
        // Technique: equivalence classes of where a machine stopped
        // mid-write before it started again and wrote on (in a binary
        // field's value, in its length, in a text field, between fields,
        // at the file's end), of a field that says `__CURSOR=` in its text,
        // and boundary value of a length (the largest). Oracle: the entries
        // written whole before and after each cut, in their order, and the
        // cut entry's whole fields; an entry begins as journalctl writes
        // one, its cursor and then its time.
        let begun = |number: &str| format!("__CURSOR=s={number}\n__REALTIME_TIMESTAMP={number}\n");
        let mut export = format!("{}MESSAGE=first boot\n\n\n", begun("1")).into_bytes();
        export.extend_from_slice(begun("2").as_bytes());
        export.extend_from_slice(b"MESSAGE\n\x08\0\0\0\0\0\0\0part");
        export.extend_from_slice(format!("{}MESSAGE=second boot\n\n", begun("3")).as_bytes());
        export.extend_from_slice(format!("{}MESSAGE=cut he", begun("4")).as_bytes());
        export.extend_from_slice(format!("{}MESSAGE=third boot\n\n", begun("5")).as_bytes());
        export.extend_from_slice(format!("{}MESSAGE=whole\n", begun("6")).as_bytes());
        export.extend_from_slice(format!("{}MESSAGE=fourth boot\n\n", begun("7")).as_bytes());
        export.extend_from_slice(format!("{}MESSAGE\n", begun("8")).as_bytes());
        export.extend_from_slice(&u64::MAX.to_le_bytes());
        export.extend_from_slice(b"__CURSOR=s=8b in a value\n");
        export.extend_from_slice(format!("{}MESSAGE=fifth boot\n\n", begun("9")).as_bytes());
        export.extend_from_slice(
            format!(
                "{}MESSAGE=it says __CURSOR=s=x in its text\n\n",
                begun("10")
            )
            .as_bytes(),
        );
        export.extend_from_slice(format!("{}MESSAGE=cut at the e", begun("11")).as_bytes());
        let cursor = |number: &str| {
            vec![
                field("__CURSOR", &format!("s={number}")),
                field("__REALTIME_TIMESTAMP", number),
            ]
        };
        let booted = |number: &str, boot: &str| {
            let mut entry = cursor(number);
            entry.push(field("MESSAGE", boot));
            entry
        };
        let expected = [
            booted("1", "first boot"),
            cursor("2"),
            booted("3", "second boot"),
            cursor("4"),
            booted("5", "third boot"),
            booted("6", "whole"),
            booted("7", "fourth boot"),
            cursor("8"),
            booted("9", "fifth boot"),
            booted("10", "it says __CURSOR=s=x in its text"),
            cursor("11"),
        ];
        assert_eq!(entries_of(&export), expected);
        // Kept as read: every entry ended by its empty line.
        assert_eq!(entries_of(&journal_masked(&export, &[])), expected);
        // A cut with no cursor after it: nothing more is read.
        assert_eq!(
            entries_of(b"__CURSOR=s=1\n\n__CURSOR=s=2\nMESSAGE\n\x09\0\0\0\0\0\0\0truncated\0"),
            [
                vec![field("__CURSOR", "s=1")],
                vec![field("__CURSOR", "s=2")]
            ]
        );
    }

    #[test]
    fn a_line_a_test_types_into_a_program_is_withheld_from_its_record() {
        // Technique: boundary values of a typed line's length (one short
        // of the shortest memorized secret, the shortest), on the test's
        // thread and on one that records nothing. Oracle: the console as
        // kept -- the long line withheld wherever it stands, the short one
        // left, since it may be any word.
        let short = "y".repeat(TYPED_SECRET - 1);
        let long = "z".repeat(TYPED_SECRET);
        let (_directory, workspace, record) = places();
        let (at, into) = (workspace.clone(), record.clone());
        let (said_short, said_long) = (short.clone(), long.clone());
        std::thread::Builder::new()
            .name("evidence::typed".to_owned())
            .spawn(move || {
                begin_in("evidence::typed", &at, &into, Bounds::KEPT).expect("begun");
                drop(Run::new("true").stdin(format!("{said_short}\r\n{said_long}\n")));
                std::fs::write(
                    at.join("serial.log"),
                    format!("{said_short} and {said_long}, twice {said_long}\n"),
                )
                .expect("written");
                end(true).expect("kept");
            })
            .expect("a thread")
            .join()
            .expect("recorded");
        assert_eq!(
            unpacked(&record.join("consoles/1-serial.log.gz")),
            format!("{short} and <withheld>, twice <withheld>\n")
        );
    }

    #[test]
    fn a_test_that_fails_is_recorded_failed_in_the_phase_it_failed_in() {
        // Technique: fault injection, a panic inside a phase. Oracle: the
        // record's outcomes -- the phase the panic ended and the test whole
        // `failed`, the phase before it `ran`.
        let (_directory, workspace, record) = places();
        let (into, test) = (record.clone(), "evidence::failing");
        std::thread::Builder::new()
            .name(test.to_owned())
            .spawn(move || {
                begin_in(test, &workspace, &into, Bounds::KEPT).expect("begun");
                drop(phase(Phase::Build, "1 atomos build"));
                let failed = std::panic::catch_unwind(|| {
                    let _started = phase(Phase::Start, "start 1 of the machine");
                    panic!("a claim did not hold");
                });
                assert!(failed.is_err());
                end(false).expect("kept");
            })
            .expect("a thread")
            .join()
            .expect("recorded");
        let read = events(&record.join("timeline.json"));
        let outcome = |phase: &str| {
            own(&read, test)
                .iter()
                .find(|event| event["cat"] == phase)
                .map(|event| event["args"]["outcome"].clone())
        };
        assert_eq!(outcome("build"), Some("ran".into()));
        assert_eq!(outcome("start"), Some("failed".into()));
        assert_eq!(outcome("route"), Some("failed".into()));
    }

    #[test]
    fn nothing_is_recorded_on_a_thread_that_records_no_test() {
        // Technique: partition, a thread without a recording. Oracle: the
        // module's rule -- only the test's own thread is recorded; every
        // mark there is no phase and no file.
        let serial = Path::new("/nonexistent/serial.log");
        drop(phase(Phase::Build, "nothing"));
        let (marked, environment) = program(std::ffi::OsStr::new("atomos"), &[]);
        drop(marked);
        assert_eq!(environment, []);
        drop(started(serial, Path::new("/nonexistent")));
        drop(waiting(serial));
        heard(serial);
        reset(serial);
        drop(shutting_down(serial));
        drop(told(serial, "ask"));
        end(true).expect("nothing to keep");
    }

    #[test]
    fn a_machine_the_harness_did_not_start_is_waited_for_as_the_test_s_own_work() {
        // Technique: partition of machines (one started, one not, one
        // outside the workspace). Oracle: the names the module gives each.
        let (_directory, workspace, record) = places();
        begin_in("evidence::unknown", &workspace, &record, Bounds::KEPT).expect("begun");
        let unknown = workspace.join("other.serial.log");
        drop(waiting(&unknown));
        drop(shutting_down(&unknown));
        drop(told(&unknown, "full"));
        // Reset, it is no machine of the record's: nothing begins.
        reset(&unknown);
        let outside = Path::new("/elsewhere/gw01");
        drop(started(&outside.join("serial.log"), outside));
        let inside = workspace.join("gw02");
        drop(started(&inside.join("serial.log"), &inside));
        drop(started(&inside.join("serial.log"), &inside));
        end(true).expect("kept");
        let read = events(&record.join("timeline.json"));
        let names: Vec<String> = own(&read, "evidence::unknown")
            .iter()
            .filter(|event| event["cat"] != "route")
            .map(|event| event["name"].as_str().expect("a name").to_owned())
            .filter(|name| name != "the test's own work")
            .collect();
        assert_eq!(
            names,
            [
                format!("shutdown of {}", unknown.display()),
                format!("full told the daemon of {}", unknown.display()),
                "start 1 of /elsewhere/gw01".to_owned(),
                "start 1 of gw02".to_owned(),
                "start 2 of gw02".to_owned(),
            ]
        );
        let left_out = std::fs::read_to_string(record.join("left-out")).expect("said");
        assert!(
            left_out.contains("/elsewhere/gw01/serial.log: not there"),
            "{left_out}"
        );
    }

    #[test]
    fn a_console_is_read_by_whole_lines_and_moves_a_machine_on_in_the_order_it_says() {
        // Technique: state transition over every state and marker, a line
        // split across two readings, a console written anew and one that
        // cannot be read. Oracle: the module's rules of what a console
        // says, and the bytes read: what was read before never again.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let console = directory.path().join("gw01.serial.log");
        let mut watched = Watched {
            label: "gw01".to_owned(),
            starts: 1,
            began: 1,
            earlier: Vec::new(),
            seen: 0,
            state: State::Starting,
        };
        let mut heard = |said: &str| {
            std::fs::write(&console, said).expect("written");
            let changes = watched.heard(&console);
            (changes, watched.seen)
        };
        assert_eq!(
            heard("TESTD ok"),
            (Vec::new(), 0),
            "a line still being written"
        );
        let first = "TESTD ok a\nreboot: Restarting system\nTESTD ok b\nreboot: System halted\n";
        assert_eq!(
            heard(first),
            (
                vec![
                    (Phase::AskedInside, "claims of start 1 of gw01".to_owned()),
                    (Phase::Start, "start 2 of gw01".to_owned()),
                    (Phase::AskedInside, "claims of start 2 of gw01".to_owned()),
                    (Phase::Shutdown, "shutdown of gw01".to_owned()),
                ],
                u64::try_from(first.len()).expect("a length")
            )
        );
        watched.state = State::Up;
        assert_eq!(watched.waited().0, Phase::AskedInside);
        // What was read is not read again: a first part changed in place
        // says nothing more.
        let said = format!(
            "{}\nTESTD late\nreboot: Power down\n",
            "x".repeat(first.len() - 1)
        );
        let mut heard = |said: &str| {
            std::fs::write(&console, said).expect("written");
            watched.heard(&console)
        };
        assert_eq!(
            heard(&said),
            [(Phase::Shutdown, "shutdown of gw01".to_owned())],
            "up, the test daemon's line begins nothing"
        );
        assert_eq!(heard(&said), Vec::new(), "nothing new");
        let again = format!("{said}TESTD after\nreboot: Restarting system\n");
        assert_eq!(
            heard(&again),
            [(Phase::Start, "start 3 of gw01".to_owned())],
            "down, only a restart"
        );
        // Written anew, shorter than what was read: read again from its
        // beginning, bytes that are no UTF-8 among it.
        std::fs::write(&console, b"\xff\xfeTESTD a\n").expect("written");
        assert_eq!(
            watched.heard(&console),
            [(Phase::AskedInside, "claims of start 3 of gw01".to_owned())]
        );
        assert_eq!(watched.seen, 10);
        std::fs::remove_file(&console).expect("removed");
        assert_eq!(watched.heard(&console), Vec::new(), "gone: nothing yet");
        assert_eq!(
            watched.heard(directory.path()),
            Vec::new(),
            "a directory: nothing read"
        );
    }

    #[test]
    fn a_record_is_placed_in_the_run_or_beside_the_profile_and_old_ones_are_swept() {
        // Technique: partition of the run named (named, empty, none) and
        // of a program's path (in a profile, at the root); boundary of a
        // record's age. Oracle: the places and the age the module states.
        let program = Path::new("/w/built/profile/deps/qemu-1a2b");
        assert_eq!(
            placed(Some("/w/target/ci/7-9/qemu".into()), program, "t::a").expect("placed"),
            (PathBuf::from("/w/target/ci/7-9/qemu/qemu-1a2b/t::a"), None)
        );
        let alone = PathBuf::from("/w/built/profile/qemu-records");
        assert_eq!(
            placed(Some("".into()), program, "t::a").expect("placed"),
            (alone.join("qemu-1a2b/t::a"), Some(alone.clone()))
        );
        assert_eq!(
            placed(None, program, "t::a").expect("placed").1,
            Some(alone)
        );
        // Cargo's build directory laid out by package: the same profile.
        let by_package = Path::new("/w/built/profile/build/atomos-cli/5e6f/out/qemu-5e6f");
        assert_eq!(
            placed(None, by_package, "t::a").expect("placed"),
            (
                PathBuf::from("/w/built/profile/qemu-records/qemu-5e6f/t::a"),
                Some(PathBuf::from("/w/built/profile/qemu-records"))
            )
        );
        let unplaced = placed(None, Path::new("/"), "t::a").expect_err("no profile");
        assert!(matches!(unplaced, Unkept::Unplaced { .. }));
        let unplaced = placed(None, Path::new("/w/built/profile/qemu-1a2b"), "t::a")
            .expect_err("in no deps/ or build/");
        assert!(matches!(unplaced, Unkept::Unplaced { .. }));
        assert!(atomos_error::said(&unplaced).contains("names no profile's directory"));
        // A name that is no directory's, which would place the record on
        // the program's directory or outside it, is refused.
        for test in ["", ".", "..", "a/b", "/a", "a/"] {
            let unnamed = placed(Some("/w/target/ci/7-9".into()), program, test)
                .expect_err("no directory's name");
            assert!(
                atomos_error::said(&unnamed).contains("has no name a record can be kept under"),
                "{test:?}: {}",
                atomos_error::said(&unnamed)
            );
        }

        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let alone = directory.path().join("qemu-records");
        let now = SystemTime::now();
        for (program, test, age) in [
            (
                "qemu-old",
                "t::old",
                Some(super::KEPT_FOR + super::KEPT_FOR / 7),
            ),
            ("qemu-new", "t::young", Some(super::KEPT_FOR / 7)),
            ("qemu-new", "t::unwritten", None),
        ] {
            let record = alone.join(program).join(test);
            std::fs::create_dir_all(&record).expect("made");
            if let Some(age) = age {
                let timeline = std::fs::File::create(record.join("timeline.json")).expect("made");
                timeline.set_modified(now - age).expect("dated");
            }
        }
        swept(&alone, now - super::KEPT_FOR);
        assert!(
            !alone.join("qemu-old").exists(),
            "an old record and its program's empty directory"
        );
        assert!(alone.join("qemu-new/t::young").is_dir());
        assert!(
            alone.join("qemu-new/t::unwritten").is_dir(),
            "one being written"
        );

        // Begun outside a run: placed beside the profile, the old swept.
        let profile = directory.path().join("debug");
        let program = profile.join("deps").join("qemu-3c4d");
        let old = profile.join("qemu-records/qemu-gone/t::old");
        std::fs::create_dir_all(&old).expect("made");
        std::fs::File::create(old.join("timeline.json"))
            .expect("made")
            .set_modified(now - super::KEPT_FOR - super::KEPT_FOR / 7)
            .expect("dated");
        let workspace = directory.path().join("workspace");
        begin_for("t::alone", &workspace, (None, &program), now).expect("begun");
        end(true).expect("kept");
        assert!(
            profile
                .join("qemu-records/qemu-3c4d/t::alone/timeline.json")
                .is_file()
        );
        assert!(!old.exists());
        // In a run: in the directory of its records.
        let records = directory.path().join("ci/1-2/qemu");
        begin_for(
            "t::run",
            &workspace,
            (Some(records.clone().into()), &program),
            now,
        )
        .expect("begun");
        end(true).expect("kept");
        assert!(records.join("qemu-3c4d/t::run/timeline.json").is_file());
    }

    #[test]
    fn a_test_begun_is_recorded_where_its_program_and_run_place_it() {
        // Technique: example, the entry the workspace takes. Oracle: the
        // place `placed` gives this program in this environment.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let test = "evidence::tests::a_test_begun_is_recorded_where_its_program_and_run_place_it";
        begin(test, directory.path()).expect("begun");
        end(true).expect("kept");
        let program = std::env::current_exe().expect("this program");
        let (record, _) = placed(std::env::var_os(super::RECORDS), &program, test).expect("placed");
        assert!(record.join("timeline.json").is_file());
        // A workspace without a console: said so, never silently.
        assert_eq!(
            std::fs::read_to_string(record.join("left-out")).expect("said"),
            super::NO_CONSOLE
        );
        std::fs::remove_dir_all(&record).expect("taken away");
    }

    #[test]
    fn a_record_that_cannot_be_made_or_written_is_said() {
        // Technique: fault injection -- a record under a file, a timeline
        // on the full device (ENOSPC), a program's timeline that is a
        // directory. Oracle: §6a, nothing silent: each an error naming
        // what could not be kept.
        let (directory, workspace, record) = places();
        let file = directory.path().join("a-file");
        std::fs::write(&file, "").expect("written");
        let refused = begin_in(
            "evidence::under",
            &workspace,
            &file.join("record"),
            Bounds::KEPT,
        );
        assert!(matches!(refused, Err(Unkept::File { .. })), "{refused:?}");

        std::fs::create_dir_all(&record).expect("made");
        let full = directory.path().join("full");
        std::fs::create_dir_all(&full).expect("made");
        std::os::unix::fs::symlink("/dev/full", full.join("timeline.json")).expect("linked");
        let recording = Recording::begun(
            "evidence::full",
            &workspace,
            &full,
            (Bounds::KEPT, Instant::now, Contention::now),
        )
        .expect("the full device opens");
        let unwritten = recording.ended(true).expect_err("ENOSPC");
        assert!(
            atomos_error::said(&unwritten).contains("the test's timeline could not be written on"),
            "{}",
            atomos_error::said(&unwritten)
        );

        begin_in("evidence::directory", &workspace, &record, Bounds::KEPT).expect("begun");
        drop(program(
            std::ffi::OsStr::new("atomos"),
            &[std::ffi::OsStr::new("build")],
        ));
        std::fs::create_dir(record.join("programs/1.json")).expect("a directory in its place");
        let unread = end(true).expect_err("a directory is no timeline");
        assert!(
            atomos_error::said(&unread).contains("programs/1.json"),
            "{}",
            atomos_error::said(&unread)
        );

        // A second record on the thread of one: refused, the first kept
        // on, its record left where it is.
        let first = directory.path().join("first");
        begin_in("evidence::first", &workspace, &first, Bounds::KEPT).expect("begun");
        let second = begin_in("evidence::second", &workspace, &record, Bounds::KEPT)
            .expect_err("one record a thread");
        assert!(
            atomos_error::said(&second).contains("the test evidence::first is recorded already"),
            "{}",
            atomos_error::said(&second)
        );
        end(true).expect("the first kept");
        assert!(first.join("timeline.json").is_file());
    }

    #[test]
    fn a_machine_s_console_that_cannot_be_read_is_said_as_the_record_ends() {
        // Technique: fault injection, a directory where a machine's console
        // is. Oracle: §6a, nothing silent: the record's end is an error
        // naming the console and the system's reason, not claims that
        // leave its answers out.
        let (directory, workspace, record) = places();
        let serial = directory.path().join("machine.serial.log");
        std::fs::create_dir(&serial).expect("a directory in its place");
        begin_in("evidence::unreadable", &workspace, &record, Bounds::KEPT).expect("begun");
        drop(started(&serial, directory.path()));
        let unread = end(true).expect_err("a directory is no console");
        assert_eq!(
            atomos_error::said(&unread),
            format!(
                "the test's record could not be kept: {}: Is a directory (os error 21)",
                serial.display()
            )
        );
    }

    /// The metadata events of `name` in `read`, each one's arguments.
    fn described(read: &[atomos_json::Value], name: &str) -> Vec<atomos_json::Value> {
        read.iter()
            .filter(|event| event["ph"] == "M" && event["name"] == name)
            .map(|event| event["args"].clone())
            .collect()
    }

    /// Verifies: REQ-CI-6102. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_machine_started_again_keeps_each_start_s_console_under_its_own_number() {
        // Transitions: a machine's first start, its start again on the same
        // console, which is written anew, a reset, and a third start; beside
        // it a machine started once and a console a program kept. Oracle: each start's
        // console kept whole in its turn, named by its start, and said by
        // a metadata event with its machine and start; a program's console
        // by its program; each earlier start's console moved aside in the
        // workspace, none of it in the record but its kept copy.
        let (_directory, workspace, record) = places();
        begin_in("evidence::again", &workspace, &record, Bounds::KEPT).expect("begun");
        let gw01 = workspace.join("gw01");
        std::fs::create_dir_all(&gw01).expect("made");
        let serial = gw01.join("serial.log");
        let other = workspace.join("serial.log");
        for (start, said) in ["the first boot\n", "the second boot\n", "the third boot\n"]
            .into_iter()
            .enumerate()
        {
            {
                let _starting = started(&serial, &gw01);
                // QEMU writes the console anew.
                std::fs::write(&serial, said).expect("written");
            }
            if start == 0 {
                let _starting = started(&other, &workspace);
                std::fs::write(&other, "a machine started once\n").expect("written");
            }
            if start == 1 {
                // A reset goes on on the same console, and counts a start.
                reset(&serial);
            }
        }
        let kept_by_a_program = workspace.join("consoles/2/gw02.serial.log");
        std::fs::create_dir_all(kept_by_a_program.parent().expect("a directory")).expect("made");
        std::fs::write(&kept_by_a_program, "kept by atomos test\n").expect("written");
        end(true).expect("kept");

        let consoles = record.join("consoles");
        let mut names: Vec<String> = std::fs::read_dir(&consoles)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "1-gw01-serial.log-start-1.gz",
                "2-gw01-serial.log-start-2.gz",
                "3-gw01-serial.log-start-4.gz",
                "4-serial.log.gz",
                "5-consoles-2-gw02.serial.log.gz",
            ],
            "each start its own, nothing else: {names:?}"
        );
        for (start, said) in [(1, "the first boot\n"), (2, "the second boot\n")] {
            assert_eq!(
                std::fs::read_to_string(gw01.join(format!("serial.log.start-{start}")))
                    .expect("moved aside"),
                said
            );
        }
        assert_eq!(
            unpacked(&consoles.join("1-gw01-serial.log-start-1.gz")),
            "the first boot\n"
        );
        assert_eq!(
            unpacked(&consoles.join("2-gw01-serial.log-start-2.gz")),
            "the second boot\n"
        );
        assert_eq!(
            unpacked(&consoles.join("3-gw01-serial.log-start-4.gz")),
            "the third boot\n"
        );
        let read = events(&record.join("timeline.json"));
        assert_eq!(
            described(&read, super::CONSOLE),
            [
                atomos_json::json!({"file": "consoles/1-gw01-serial.log-start-1.gz",
                    "inside": "gw01/serial.log", "machine": "gw01", "start": 1}),
                atomos_json::json!({"file": "consoles/2-gw01-serial.log-start-2.gz",
                    "inside": "gw01/serial.log", "machine": "gw01", "start": 2}),
                atomos_json::json!({"file": "consoles/3-gw01-serial.log-start-4.gz",
                    "inside": "gw01/serial.log", "machine": "gw01", "start": 4}),
                atomos_json::json!({"file": "consoles/4-serial.log.gz",
                    "inside": "serial.log", "machine": "the machine", "start": 1}),
                atomos_json::json!({"file": "consoles/5-consoles-2-gw02.serial.log.gz",
                    "inside": "consoles/2/gw02.serial.log", "program": 2}),
            ]
        );
        let names: Vec<String> = own(&read, "evidence::again")
            .iter()
            .map(|event| event["name"].as_str().expect("a name").to_owned())
            .filter(|name| name.starts_with("start "))
            .collect();
        assert_eq!(
            names,
            [
                "start 1 of gw01",
                "start 1 of the machine",
                "start 2 of gw01",
                "start 4 of gw01"
            ],
            "a reset counts a start, as the record's phases do"
        );
        assert!(!record.join("left-out").exists());
    }

    /// Verifies: REQ-CI-6102. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_start_again_with_no_console_to_keep_is_said() {
        // Each failure of the move aside: the machine started again before
        // its console was ever written -- nothing to move -- and a console
        // whose place aside is taken by a directory the kernel will not
        // replace; each said in left-out with its own reason, never a file
        // of nothing, the next start's console kept.
        let (_directory, workspace, record) = places();
        begin_in("evidence::unwritten", &workspace, &record, Bounds::KEPT).expect("begun");
        let serial = workspace.join("serial.log");
        drop(started(&serial, &workspace));
        drop(started(&serial, &workspace));
        std::fs::write(&serial, "the second boot\n").expect("written");
        std::fs::create_dir_all(workspace.join("serial.log.start-2/taken")).expect("made");
        drop(started(&serial, &workspace));
        std::fs::write(&serial, "the third boot\n").expect("written");
        end(true).expect("kept");
        let left_out = std::fs::read_to_string(record.join("left-out")).expect("said");
        let lines: Vec<&str> = left_out.lines().collect();
        assert_eq!(lines.len(), 2, "{left_out}");
        assert_eq!(
            lines[0],
            "serial.log, start 1 of the machine: no console was there to keep as it was \
             started again"
        );
        assert!(
            lines[1].starts_with(
                "serial.log, start 2 of the machine: its console could not be moved aside as \
                 it was started again: "
            ),
            "{left_out}"
        );
        assert_eq!(
            unpacked(&record.join("consoles/3-serial.log-start-3.gz")),
            "the third boot\n"
        );
        assert!(!record.join("consoles/1-serial.log-start-1.gz").exists());
        assert!(!record.join("consoles/2-serial.log-start-2.gz").exists());
    }

    /// Verifies: REQ-CI-6102. Technique: partition. Oracle: specification.
    #[test]
    fn a_test_that_tells_its_case_keeps_its_record_under_the_case_s_name() {
        // Partition: the case told while the record runs, told before it
        // began, and none; an earlier record of the case taken away, the
        // other case's and the test's own left as they are.
        let (directory, workspace, record) = places();
        let named = |case: &str| directory.path().join(format!("record[{case}]"));
        std::fs::create_dir_all(named("v2").join("stale")).expect("an earlier record");
        begin_in("evidence::cased", &workspace, &record, Bounds::KEPT).expect("begun");
        cased("v2");
        end(true).expect("kept");
        assert!(named("v2").join("timeline.json").is_file());
        assert!(
            !named("v2").join("stale").exists(),
            "the earlier taken away"
        );
        assert!(!record.exists(), "kept under the case's name alone");

        cased("v3");
        begin_in("evidence::cased", &workspace, &record, Bounds::KEPT).expect("begun");
        end(false).expect("kept");
        assert!(named("v3").join("timeline.json").is_file());
        assert!(
            named("v2").join("timeline.json").is_file(),
            "the other case's"
        );

        // The next record of the same test, after a failed one, and no case.
        begin_in("evidence::cased", &workspace, &record, Bounds::KEPT).expect("begun");
        end(true).expect("kept");
        assert!(record.join("timeline.json").is_file());
        assert!(named("v3").join("timeline.json").is_file());
    }

    /// The load a test of the record meets: each reading's totals a
    /// microsecond each more than the one before, for the host and the
    /// test's group, with three other tests and two builds beside it.
    fn load() -> Contention {
        static READ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let total = READ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let pressure = Pressure {
            ten: 0.0,
            sixty: 0.0,
            total,
        };
        Contention {
            processors: Some(pressure),
            disks: Some(pressure),
            memory: None,
            beside: Some(Beside {
                processors: Some(pressure),
                disks: None,
                memory: None,
                tests: 3,
                builds: 2,
            }),
        }
    }

    /// Verifies: REQ-CI-6103. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_says_where_its_test_ran_and_the_load_it_met() {
        // Partition of what a reading holds: a wait read and one not, the
        // host's and the test's, and what ran beside it. Oracle: the record's
        // metadata event of its host, its processors and its workspace, and
        // the counters of each reading, the last at the test's end -- one
        // where the test is quicker than a reading's interval, more where a
        // loaded machine holds it longer, each the same: the totals grow by a
        // microsecond a reading.
        let (_directory, workspace, record) = places();
        begin_timed(
            "evidence::loaded",
            &workspace,
            &record,
            (Bounds::KEPT, Instant::now, load),
        )
        .expect("begun");
        end(true).expect("kept");
        let read = events(&record.join("timeline.json"));
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname").expect("a host's name");
        let processors = std::thread::available_parallelism().expect("processors");
        assert_eq!(
            described(&read, super::RECORD),
            [atomos_json::json!({
                "host": host.trim(),
                "package": "atomos-testkit",
                "processors": processors.get(),
                "workspace": workspace.display().to_string(),
            })]
        );
        let counted = |name: &str, each: atomos_json::Value| {
            let readings: Vec<atomos_json::Value> = read
                .iter()
                .filter(|event| event["ph"] == "C" && event["name"] == name)
                .map(|event| event["args"].clone())
                .collect();
            assert!(
                !readings.is_empty() && readings.iter().all(|reading| *reading == each),
                "{name}: {readings:?}"
            );
        };
        counted(
            super::HOST_WAITED,
            atomos_json::json!({"processors": 1, "disks": 1}),
        );
        counted(super::TEST_WAITED, atomos_json::json!({"processors": 1}));
        counted(super::BESIDE, atomos_json::json!({"tests": 3, "builds": 2}));
    }
}
