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
//!   the workspace, `/` written `-`.
//! - `transcripts/<n>-<name>.gz`: each test daemon's transcript beside a
//!   console (docs/boot/testd.md, "Its transcript") -- `transcript` beside
//!   `serial.log`, `<machine>.transcript` beside `<machine>.serial.log` --
//!   its lines as its one reader reads them, gzip, by the number of the
//!   console it is beside and named by its own path, `/` written `-`: what
//!   the daemon said, whole, where its console holds the same lines torn
//!   by the kernel's. A transcript torn, or cut where its machine ended in
//!   the middle of a record, is said in `left-out`, its whole records kept,
//!   and the record refused; so is one whose daemon's last start stopped
//!   before the summary of its round, unless the test ended its machine
//!   there (`atomos_test_answer::lost`).
//! - `ended`, where the test ended a machine itself: each word the harness
//!   wrote beside a transcript as it did ([`ENDED_BY_THE_TEST`]), a line
//!   each, numbered as the transcript is.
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
//!   of a claim, in any of those transcripts -- what was asked, the raw answer
//!   or its length and digest, the verdict and when -- a line each, in the
//!   one form of an answer's line ([`claims`]), so that a test that passed
//!   is read back claim by claim; an empty file where nothing answered --
//!   kept and refused where a transcript holds a test daemon's summary.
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
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_output::StepOutcome;
use atomos_output::timeline::{Timed, Timeline};
use atomos_secret_patterns::{armour_closed, armour_opened, withheld};
use atomos_syscall_process::replacement;

use crate::claims;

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

/// The test daemons' transcripts, in its record (atomos-ci holds its own
/// name of it equal to this one).
pub const KEPT_TRANSCRIPTS: &str = "transcripts";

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
    /// The test program names no directory a record outside a run can be
    /// kept in.
    #[error("the test program {} names no profile's directory", program.display())]
    Unplaced {
        /// The test program.
        program: PathBuf,
    },
    /// A transcript holds a test daemon's summary and none an answer: the
    /// record's claims keep nothing of a round a daemon answered
    /// ([`claims`]). The record is kept whole, and refused.
    #[error(
        "the test's record keeps no answer in its claims, while {} holds a test daemon's \
         summary: its machines' answers were not read",
        transcript.display()
    )]
    Unanswered {
        /// The transcript.
        transcript: PathBuf,
    },
    /// A transcript does not read ([`atomos_test_answer::transcript::Torn`]):
    /// what its daemon said past the tear cannot be told from bytes no
    /// daemon wrote, and the record's claims keep none of it. The record is
    /// kept whole, the transcript's bytes among it, and refused.
    #[error(
        "the test's record keeps no answer of {}, its daemon's transcript: {torn}",
        transcript.display()
    )]
    Torn {
        /// The transcript.
        transcript: PathBuf,
        /// Where and how it is torn.
        torn: atomos_test_answer::transcript::Torn,
    },
    /// A transcript that does not end whole: a record cut where its machine
    /// ended, or its daemon's last start stopped before the summary of its
    /// round where no word of the test's says it ended the machine there
    /// (`atomos_test_answer::lost`) -- fewer answers than the round's, and
    /// none saying which are missing. The record is kept whole, and
    /// refused.
    #[error(
        "the record of {test} keeps {}, a daemon's transcript that does not end whole: {why}",
        transcript.display()
    )]
    Unended {
        /// The test, by its name.
        test: String,
        /// The transcript.
        transcript: PathBuf,
        /// Why, said.
        why: String,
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

/// The records this process began, each with whether its test failed: the
/// next record of the same test sets a failed one aside rather than taking
/// it away, and the first of a process takes away what an earlier process
/// set aside.
static BEGUN: Mutex<Vec<(PathBuf, bool)>> = Mutex::new(Vec::new());

/// The words of a test's that it ended a machine itself, every transcript's
/// the record keeps, a line each: the transcript's number in the record, a
/// tab, and the word (`atomos_test_answer::lost::numbered`). Not there where
/// the test ended none.
pub const ENDED_BY_THE_TEST: &str = "ended";

/// What a failed record set aside is named by, after its own name.
const FAILED_ASIDE: &str = ".failed";

std::thread_local! {
    /// The test being recorded on this thread, where one is.
    static RECORDING: RefCell<Option<Recording>> = const { RefCell::new(None) };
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
    /// Its timeline, and its track on it.
    timeline: (Timeline, u64),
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
        (bounds, clock): (Bounds, Clock),
    ) -> Result<Self, Unkept> {
        let programs = record.join(PROGRAMS);
        std::fs::create_dir_all(&programs).map_err(at(&programs))?;
        let path = record.join(TIMELINE);
        let began = clock();
        let timeline = Timeline::create(&path, began).map_err(at(&path))?;
        let (track, named) = timeline.track(test);
        Ok(Self {
            test: test.to_owned(),
            workspace: workspace.to_owned(),
            record: record.to_owned(),
            bounds,
            timeline: (timeline, track),
            began,
            clock,
            now: (Phase::Other, OWN_WORK.to_owned(), began),
            outer: Vec::new(),
            programs: 0,
            machines: Vec::new(),
            unwritten: named.err(),
            typed: Vec::new(),
        })
    }

    /// The span of the phase now ended at `at` with `outcome`, and `next`
    /// begun there.
    fn switch(&mut self, at: Instant, next: (Phase, String), outcome: StepOutcome) {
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
        self.switch((self.clock)(), (phase, name), StepOutcome::Done);
    }

    /// The phase now left with `outcome`, and the one around it back.
    fn leave(&mut self, outcome: StepOutcome) {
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
            // Started again on the same console, which QEMU writes anew.
            let watched = &mut self.machines[index].1;
            watched.starts += 1;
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

    /// Each daemon's transcript beside one of the consoles `found`, kept in
    /// `room` by the console's number: what the record's claims were read
    /// from.
    fn transcripts_kept(&self, found: &[PathBuf], room: &mut Room) -> Result<(), Unkept> {
        // The words of the test's that it ended a machine, every
        // transcript's, numbered as the transcript is.
        let mut ended = String::new();
        for (number, console) in found.iter().enumerate() {
            let transcript = transcript_beside(console);
            let Some(read) = transcribed(console, &self.typed, &mut room.left_out)? else {
                continue;
            };
            let said = read.kept();
            let transcripts = self.record.join(KEPT_TRANSCRIPTS);
            std::fs::create_dir_all(&transcripts).map_err(at(&transcripts))?;
            let inside = transcript
                .strip_prefix(&self.workspace)
                .unwrap_or(&transcript);
            let name = format!("{}-{}.gz", number + 1, inside.display()).replace('/', "-");
            room.kept(&transcript, said, &transcripts.join(name), self.bounds)?;
            let words =
                atomos_test_answer::lost::words_beside(&transcript).map_err(at(&transcript))?;
            for word in &words {
                ended.push_str(&atomos_test_answer::lost::numbered(number + 1, word));
                ended.push('\n');
            }
        }
        if !ended.is_empty() {
            let path = self.record.join(ENDED_BY_THE_TEST);
            std::fs::write(&path, ended).map_err(at(&path))?;
        }
        Ok(())
    }

    /// The record ended: the span now closed and the test whole written --
    /// `failed` where it did not pass -- then what its timelines and its
    /// consoles keep, within its bounds and with every secret withheld.
    fn ended(mut self, passed: bool) -> Result<(), Unkept> {
        let outcome = if passed {
            StepOutcome::Done
        } else {
            StepOutcome::Failed
        };
        let end = (self.clock)();
        self.switch(end, (Phase::Other, OWN_WORK.to_owned()), outcome);
        let (timeline, track) = &self.timeline;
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
        let mut found: Vec<PathBuf> = self
            .machines
            .iter()
            .map(|(serial, _)| serial.clone())
            .collect();
        for console in consoles_in(&self.workspace) {
            if !found.contains(&console) {
                found.push(console);
            }
        }
        if found.is_empty() {
            // Said, never silent: a record without a console is one whose
            // machines left none where the harness looks.
            room.left_out.push(NO_CONSOLE.to_owned());
        }
        // The claims its machines answered, kept first: what a test that
        // passed is read back by (roadmap M0.268) -- within the run's room
        // where the test is one of a run's.
        let run = claims::run_of(&self.record);
        let answered = claims::kept(
            &claims::numbered(&found),
            &self.record,
            self.bounds.claims.min(room.left),
            run.as_deref().map(|run| (run, claims::RUN)),
            &self.typed,
        )?;
        room.left = room.left.saturating_sub(answered.bytes);
        room.left_out.extend(answered.left_out);
        for (number, console) in found.iter().enumerate() {
            let inside = console.strip_prefix(&self.workspace).unwrap_or(console);
            let name = format!("{}-{}.gz", number + 1, inside.display()).replace('/', "-");
            room.console(console, &consoles.join(name), self.bounds)?;
        }
        self.transcripts_kept(&found, &mut room)?;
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
        // Refused only once kept whole: the consoles that show why are in
        // it.
        refused(
            &self.test,
            answered.torn,
            answered.unended,
            answered.unanswered,
        )
    }
}

/// Why the record of `test` is refused once it is kept whole, where it
/// is: a transcript `torn`, one `unended`, claims that keep no answer where
/// a daemon summed up its round, `unanswered` -- the first of these there
/// is ([`claims::Kept`]).
fn refused(
    test: &str,
    torn: Option<(PathBuf, atomos_test_answer::transcript::Torn)>,
    unended: Option<(PathBuf, String)>,
    unanswered: Option<PathBuf>,
) -> Result<(), Unkept> {
    if let Some((transcript, torn)) = torn {
        return Err(Unkept::Torn { transcript, torn });
    }
    if let Some((transcript, why)) = unended {
        return Err(Unkept::Unended {
            test: test.to_owned(),
            transcript,
            why,
        });
    }
    unanswered.map_or(Ok(()), |transcript| Err(Unkept::Unanswered { transcript }))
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
        self.kept(console, &text, into, bounds)
    }

    /// `text`, the file at `console`'s -- a console or a transcript -- kept
    /// at `into`: cut to its bounds, compressed -- where there is room for
    /// it.
    fn kept(
        &mut self,
        console: &Path,
        text: &str,
        into: &Path,
        bounds: Bounds,
    ) -> Result<(), Unkept> {
        let kept = cut(text, bounds);
        let mut compressed = Encoder::new(Encoding::Gzip(Gzip(9)), Vec::new()).map_err(at(into))?;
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
        let mut compressed = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).map_err(at(into))?;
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
/// journald keeps every line a program writes as an entry of its own, so a
/// key printed line by line is an armour's first line, its body's entries and
/// its last line, each suspected -- the entries of the program that opened it
/// (`_PID`), until it closes or the boot ends: one opens wherever a message
/// holds one's first line, a mention too ([`armour_opened`]).
/// A suspected entry is written again field by field. Each value is withheld
/// from as [`masked`] withholds from a file, so a value that is no UTF-8 is
/// written as the scan reads it. A value is written as text where it was
/// text and holds no line's end, else as binary, with its length. Where the
/// scan or a typed line still finds a secret in what that leaves, or the
/// entry is part of an armour, every value of the entry is withheld whole but
/// journald's own address of it ([`addressing`]), which no program writes.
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
        let armour = armoured.contains(&writer) || armour_opened(message.as_bytes()).is_some();
        if armour && !armour_closed(message.as_bytes()) {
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
/// and every line of `typed` withheld by the one redaction of evidence,
/// once. Bytes that are no UTF-8 are read as U+FFFD, as a console a
/// firmware wrote on may hold. None where there is no console.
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

/// The transcript of the test daemon whose console is `console`
/// (docs/boot/testd.md, "Its transcript"): `transcript` beside
/// `serial.log`, `<machine>.transcript` beside `<machine>.serial.log`, as the
/// harness and `atomos test` keep them.
pub(crate) fn transcript_beside(console: &Path) -> PathBuf {
    let name = console
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    let machine = name.strip_suffix("serial.log").unwrap_or_default();
    console.with_file_name(format!("{machine}{}", crate::qemu::TRANSCRIPT))
}

/// The transcript beside the console at `console` ([`transcript_beside`])
/// as its one reader reads it, every secret and every line of `typed`
/// withheld as from the console, and every secret the console's own scan
/// finds besides -- a service that names a key on the console and a daemon
/// whose failed claim says it bare are withheld alike. None where there is
/// no transcript. One cut where its machine ended in the middle of a
/// record is said in `left_out`, a line, and its whole records' lines
/// read and refused ([`Transcribed::Unended`]); so is one whose daemon's
/// last start stops before the summary of its round where no word of the
/// test's beside it says it ended the machine there
/// (`atomos_test_answer::lost`). One torn ([`Transcribed::Torn`]) is said
/// in `left_out` too, and kept as its bytes were written, withheld from
/// alike: none of it is read.
///
/// # Errors
///
/// A transcript or console that could not be read.
pub(crate) fn transcribed(
    console: &Path,
    typed: &[String],
    left_out: &mut Vec<String>,
) -> Result<Option<Transcribed>, Unkept> {
    let path = transcript_beside(console);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(at(&path)(error)),
    };
    let read = atomos_test_answer::transcript::read(&bytes);
    let named = match std::fs::read(console) {
        Ok(bytes) => atomos_secret_patterns::scan("serial.log", &bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(at(console)(error)),
    };
    let withheld = |text: &[u8]| named_withheld(masked("transcript", text, typed), &named);
    Ok(Some(match read {
        Ok(read) => {
            let said = withheld(read.said().as_bytes());
            if let Err(cut) = read.clone().ended() {
                left_out.push(format!(
                    "{}: {}\n",
                    path.display(),
                    atomos_error::said(&cut)
                ));
                return Ok(Some(Transcribed::Unended(
                    said,
                    path,
                    atomos_error::said(&cut),
                )));
            }
            let words = atomos_test_answer::lost::words_beside(&path).map_err(at(&path))?;
            match atomos_test_answer::lost::stopped(
                atomos_test_answer::transcript::lines(read.said()).count(),
                atomos_test_answer::transcript::lines(read.last_start()),
                words.iter(),
            ) {
                Ok(()) => Transcribed::Read(said),
                Err(unended) => Transcribed::Unended(said, path, atomos_error::said(&unended)),
            }
        }
        Err(torn) => {
            left_out.push(format!(
                "{}: {}\n",
                path.display(),
                atomos_error::said(&torn)
            ));
            Transcribed::Torn(withheld(&bytes), path, torn)
        }
    }))
}

/// A transcript as a record reads it ([`transcribed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Transcribed {
    /// Its whole records' lines, each ended by a line feed.
    Read(String),
    /// Read, and not ended whole: its whole records' lines, where it is,
    /// and why -- a record cut, or a round its daemon's last start stops
    /// within that no word of the test's accounts for.
    Unended(String, PathBuf, String),
    /// Torn: its bytes as they were written, where it is, and how.
    Torn(String, PathBuf, atomos_test_answer::transcript::Torn),
}

impl Transcribed {
    /// What the record keeps of it: its lines, or a torn one's bytes.
    pub(crate) fn kept(&self) -> &str {
        match self {
            Self::Read(said) | Self::Unended(said, _, _) | Self::Torn(said, _, _) => said,
        }
    }
}

/// `text` with every secret of `named`, what a scan of another file found,
/// withheld wherever it stands, the longest first. A finding of that file
/// as a whole names no text to withhold here: what the scan cannot read in
/// `text` itself, [`masked`] withholds whole.
fn named_withheld(text: String, named: &[atomos_secret_patterns::Suspect]) -> String {
    let mut secrets: Vec<&str> = named
        .iter()
        .map(|suspect| suspect.found.as_str())
        .filter(|found| !found.is_empty())
        .collect();
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets.dedup();
    secrets.iter().fold(text, |text, secret| {
        text.replace(secret, atomos_secret_patterns::WITHHELD)
    })
}

/// `text`, a console's or a transcript's, whole when it is no longer than
/// `bounds`' head and tail together, else its first whole lines within the
/// head and its last within the tail, a line between -- [`CONSOLE_CUT`] --
/// saying how much was left out.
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
        "{head}{CONSOLE_CUT}{left} bytes of this file here: it keeps a console's or a \
         transcript's first {} and its last {} bytes, in whole lines]\n{tail}",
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

/// The directory the record of this test program's test `test` is kept in
/// ([`begin`], [`placed`]): what a test reads its own record back from once
/// it gave its workspace back and the record was kept -- as the CI's claims
/// job reads every test's.
///
/// # Errors
///
/// Where it cannot be placed: this program not found, or a test's name
/// that is no directory's.
pub fn kept_at(test: &str) -> Result<PathBuf, Unkept> {
    let program = std::env::current_exe().map_err(at(Path::new("/proc/self/exe")))?;
    placed(std::env::var_os(RECORDS), &program, test).map(|(record, _)| record)
}

/// What a transcript a record keeps may unpack to, by the workspace's one
/// bounded decoder (decision 0114): a transcript is cut, as a console, to
/// its head and its tail, 16 MiB in all, before it is packed; twice that
/// leaves room for the cut's line, as the CI's claims job reads it.
const KEPT_TRANSCRIPT: atomos_archive_decoder::Bounds = atomos_archive_decoder::Bounds {
    expanded_bytes: 32 << 20,
    memory_bytes: atomos_archive_decoder::PRESET_MEMORY,
};

/// What the transcript a record keeps at `file` says
/// (`<record>/`[`KEPT_TRANSCRIPTS`]`/<number>-<where>.gz`), unpacked: what
/// a test reads its own record's transcripts back by, as the CI's claims
/// job reads them.
///
/// # Errors
///
/// Where it could not be read, is no gzip, unpacks past its bound, or is
/// no text.
pub fn kept_transcript(file: &Path) -> Result<String, Unkept> {
    let packed = std::fs::File::open(file).map_err(at(file))?;
    let mut said = String::new();
    atomos_archive_decoder::Decoder::new(Gzip::default(), packed, KEPT_TRANSCRIPT)
        .read_to_string(&mut said)
        .map_err(at(file))?;
    Ok(said)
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
    begin_timed(test, workspace, record, (bounds, Instant::now))
}

/// [`begin_in`], timed by `clock`: the monotonic clock, or a test's own,
/// which says exactly how long each phase took. An earlier record of this
/// process that failed -- a property test's case, run again with the next
/// -- is kept beside it, `<record>.failed`, the last such one alone.
fn begin_timed(
    test: &str,
    workspace: &Path,
    record: &Path,
    (bounds, clock): (Bounds, Clock),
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
        // Its last case failed: kept beside this one.
        Some(true) => {
            claims::given_back(&aside, claims::run_of(&aside).as_deref())?;
            removed(&aside)?;
            replacement::moved(
                replacement::Name::path(record),
                replacement::Name::path(&aside),
                replacement::Existing::Replaced,
            )
            .map_err(at(record))?;
        }
        Some(false) => {}
        // The first of this process: what an earlier one set aside goes.
        None => {
            claims::given_back(&aside, claims::run_of(&aside).as_deref())?;
            removed(&aside)?;
        }
    }
    // What the record taken away kept of its run's room is the run's again.
    claims::given_back(record, claims::run_of(record).as_deref())?;
    removed(record)?;
    let recording = Recording::begun(test, workspace, record, (bounds, clock))?;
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
    outcome: StepOutcome,
}

impl Marked {
    /// `phase`, called `name`, entered where this thread is recorded.
    fn entered(phase: Phase, name: String, machine: Option<PathBuf>) -> Self {
        let entered = with(|recording| recording.enter(phase, name)).is_some();
        Self {
            entered,
            machine,
            outcome: StepOutcome::Done,
        }
    }

    /// Left as failed: a program that ended in failure.
    pub(crate) fn failed(&mut self) {
        self.outcome = StepOutcome::Failed;
    }
}

impl Drop for Marked {
    fn drop(&mut self) {
        if !self.entered {
            return;
        }
        let outcome = if std::thread::panicking() {
            StepOutcome::Failed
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
            recording.switch((recording.clock)(), next, StepOutcome::Done);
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
mod tests;
