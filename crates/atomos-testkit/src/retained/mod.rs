// SPDX-License-Identifier: Apache-2.0

//! What a program keeps of work it repeats: the memory, descriptors and
//! threads a unit of work leaves behind each time it is done -- a client
//! that connects and goes, a window opened and closed, a request answered
//! -- found by the slope over repetitions, each place that keeps named by
//! the calls that allocated it.
//!
//! **The instrument is Valgrind's memcheck** (`valgrind --tool=memcheck`,
//! a host tool of the build machines' since decision 0113), the program
//! started under it as it ships -- its own binary, its own process, the
//! heap of everything it links: Rust's allocations, GLib's and GTK's,
//! Mesa's. While it runs, memcheck is asked through its gdbserver
//! (`vgdb`) for a leak search of the whole heap, `leak_check full
//! reachable changed`: every block still allocated, reachable or not,
//! grouped by the stack that allocated it -- a *loss record* -- each with
//! how much it changed since the search before. One instrument is enough,
//! because the heap is one: a GObject a widget never unreferences is a
//! block GLib allocated, a Wayland object a client never destroyed is a
//! block of the server's, a Rust collection that only grows is a block its
//! `Vec` reallocated, and memcheck sees each where it was allocated,
//! whichever language did. An allocator that counts would need the
//! program built with it -- a second build, and `unsafe` outside §3's
//! modules -- and would see none of the C libraries' allocations; massif's
//! snapshots fold every place below a share of the whole heap into one,
//! where a leak of a few hundred bytes a repetition hides; dhat and
//! heaptrack say what each place allocated over the program's life, at its
//! end, when a Rust program has dropped what it kept; GTK's own object
//! counts see `GObject`s alone. Memcheck's search names every place, however
//! small, and what it holds now, while the program runs. A program's
//! descriptors and threads are not heap. Its descriptors are memcheck's to
//! say all the same: told to track them (`--track-fds=yes`), it follows
//! every call that opens, receives or closes one, and lists those open when
//! asked (`v.info open_fds`), each with the stack that opened it -- the
//! list `/proc/<pid>/fd` would give, which the kernel refuses even to the
//! program's parent once the program made itself undumpable
//! (`PR_SET_DUMPABLE`, as the compositor does first thing), and with each
//! descriptor's maker beside it. Its threads are counted from the kernel's
//! list of them (`/proc/<pid>/task`), which the kernel lists of every
//! process, undumpable or not (measured on the build VMs, 2026-12-25).
//!
//! **What is judged of the heap is how a place grows with the rounds,
//! never a figure.** A program's first repetitions fill what it fills once
//! -- a cache, a pool, a font's glyphs -- so the work is done `warm_up`
//! times, [`LEAST_WARM_UP`] at the least, before anything is counted. Then
//! the heap is searched, and the work repeated in [`ROUNDS`] rounds of
//! [`ROUND`] repetitions, with a search after each. A place -- the loss
//! records of one stack -- has **grown** in a round when what it holds
//! after it, counted from the warm-up on, stands higher than after the
//! warm-up and after every round before; and it is **kept** where it grew
//! in at least half of the rounds (the coordinator's ruling of 2026-12-28,
//! roadmap M0.308): a leak grows with the rounds, a high-water mark now and
//! then. A place that filled once grows once; what a repetition left in
//! flight at one search and not the next rises once and falls back; and
//! GTK's history of its frames -- the record of every frame begun less than
//! a second ago, never shortened, so as long as the most frames GTK began
//! in any one second so far (`_gdk_frame_clock_begin_frame` in GTK 4.18's
//! `gdkframeclock.c`) -- rises whenever the machine lets GTK draw faster
//! than before, as the glyphs cairo and pixman cache for the panel's date
//! menu rise about once a minute of the run: on the panel, in at most 4 of
//! 16 rounds (measured on the build VMs, 2026-12-28). Each place that grew
//! in fewer rounds is said with their count ([`Retention::grew`]) and never
//! judged; no stack, no library and no size is excepted. So a place that keeps a block for each
//! repetition is found, and so is one that keeps a block a round, or one
//! every second round; one that keeps a block every fourth round is not,
//! by this test (measured with breakers planted in the panel, roadmap
//! M0.308). Nor is a collection that gains an element for each repetition
//! and is reallocated only as its length doubles: its stack grows in the
//! rounds its length passes a power of two -- of the testkit's worker's
//! sixteen, 5 --, and only a unit test that counts the collection sees it.
//! The whole heap's slope is never judged: it would judge every bounded
//! cache that fills as a leak. Descriptors are held
//! stricter, by memcheck's lists (the coordinator's ruling of 2026-12-26):
//! a later list is to hold no more of each kind's descriptors one stack
//! opened than the list after the warm-up -- fewer is a descriptor the
//! program let go, no leak --, and those are **kept** of which more are
//! open at any later checkpoint -- a leak in some rounds only, on an error
//! or a race, is kept as one in every round is -- named by that stack, with
//! how memcheck names one of them. So `work` ends only once the program
//! says by an event that it let go of what the unit of work opened: a
//! client that disconnects waits for the program's end of the connection
//! (the kernel's word that no copy of it is open there), as the
//! compositor's suite does -- without it, the compositor's last client's
//! connection was still open at three checkpoints of four (measured on the
//! build VMs, 2026-12-25). What the warm-up's list holds past the list
//! after the first unit of work -- a cache bounded at a few lives, or a
//! leak of the warm-up's lives alone -- is said with its stacks, to be read
//! by a person ([`Retention::filled`]). Threads are kept where their count
//! grew at every checkpoint: a pool of threads a library starts as it is
//! needed grows once and stays. The heap in use as a whole, and its slope
//! in bytes per repetition, are said beside the verdict; and where the
//! heap as a whole grew in every round with no place kept -- a leak spread
//! over many stacks, each too small to grow in half of the rounds -- the
//! verdict names that, with the ten places that grew most
//! ([`Retention::spread`]), as a finding to look at. Every round, not
//! half: the heap is the sum of every place, and the places that each rise
//! now and then rise in many rounds together -- the panel's heap in up to
//! 7 of 16 (measured 2026-12-28).
//!
//! **What it does not cover.** A leak slower than a block every second
//! round, and a collection that grows by doubling (above). A cache bounded
//! at more entries than the warm-up and half of the rounds fill grows in
//! half of the rounds as a leak does, and a cache of descriptors bounded at
//! more than `warm_up` lives is kept as one, since a later list holds more
//! of them than the warm-up's: the test chooses a `warm_up` past every
//! bound it knows. A place counts as grown only above the most it held
//! before: one that let go of more early in the rounds, or held more in
//! flight at an early search, than a leak there then adds grows in no
//! round until the leak passes that mark. Memory a program keeps outside
//! its heap -- a mapping of its own, a GPU's buffers, the kernel's -- is no
//! block memcheck sees; neither is memory its allocator holds
//! after a free, which a long soak sees as the process's size. And memcheck
//! runs a program some twenty to fifty times slower: a test of it repeats
//! work of milliseconds, not of minutes. Memcheck lists the descriptors
//! made by the calls it follows as making one -- `open`, `socket`,
//! `accept`, a descriptor received in a message, `dup`, a pipe, a memfd, an
//! eventfd, a timerfd, an epoll instance --, not those an `ioctl(2)` makes
//! (a DRM buffer or a sync file exported) nor a pidfd
//! `getsockopt(SO_PEERPIDFD)` gives (its log of the compositor says such a
//! descriptor closed is unknown to it, 2026-12-25): what a program keeps of
//! those only a count by the kernel's word sees, and the kernel lists an
//! undumpable program's descriptors to its namespace's root alone, whom the
//! program would then have to run as. A descriptor the program inherited
//! past the standard three is listed while it runs not as inherited but as
//! opened where its first thread is at the moment it answers: memcheck
//! keeps no stack for an inherited one, and its error manager gives an
//! entry without one the stack of the thread it is said for, the first
//! (Valgrind 3.24, `VG_(show_open_fds)` and `construct_error`; read
//! 2026-12-26). Such a descriptor moves from one stack to another between
//! the lists, and is judged kept: a program under the instrument is
//! started with the standard streams alone, as cargo starts a test and as
//! the CI's flakes stage does since its `enter` hands on nothing else
//! (numbered on the build VMs, 2026-12-26: the run's jobserver, descriptors
//! 4 and 5, until then). Another launcher -- a shell, an IDE, a supervisor
//! -- may still hand one on, and the instrument does not yet refuse to
//! start then: that refusal, naming each such descriptor, is roadmap row
//! M0.449. And in its namespace, which maps the
//! test's user and group alone, every other user and group is the overflow
//! ID (65534): a program that judges a file's owner or a peer's user by
//! root's ID, or sets its supplementary groups, meets other answers there
//! than on a machine.
//!
//! **How memcheck is reached.** The program is started under
//! [`Memcheck::command`] -- or [`Memcheck::run`], where a test runs it to
//! its end -- in a directory of the instrument's own: memcheck's log there,
//! and its gdbserver's pipes, so that a question reaches this program and
//! no other run's. A program that waits in a system call does not look at
//! its pipes; `vgdb` then makes it by `ptrace(2)`. The kernel refuses that
//! to every process without `CAP_SYS_PTRACE` over the program's user
//! namespace once the program made itself undumpable -- `vgdb` then tries
//! again until it is stopped, and no question is answered (measured on the
//! build VMs, 2026-12-25). So memcheck and the program run in a user
//! namespace of the test's own, mapping the test's user and group alone
//! (`unshare --user --map-current-user`, [`UNSHARE`], which then runs
//! Valgrind in its own process, the one the test started):
//! `user_namespaces(7)` gives the namespace's owner, in the namespace it
//! was made from, every capability over it, and so `vgdb` reaches the
//! program however it guards itself. The program runs as it ships, as the
//! user it would be, and its protection is not taken away: within the test,
//! its owner holds the capability its parent would need. Where `vgdb`
//! cannot reach it all the same, the question is said to have failed with
//! what `vgdb` said.

pub mod descriptors;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::PathBuf;
use std::process::Command;

use crate::run::{self, Run};
use crate::timeout::Timeout;
use descriptors::Descriptor;

/// util-linux's `unshare`, where Debian's package installs it, which runs
/// Valgrind in a user namespace of the test's own (the module's words).
pub const UNSHARE: &str = "/usr/bin/unshare";

/// Valgrind, where Debian's package installs it.
pub const VALGRIND: &str = "/usr/bin/valgrind";

/// Valgrind's gdbserver's client, which asks a running program's memcheck
/// for a leak search or the descriptors it has open ([`Question`]), where
/// Debian's package installs it.
pub const VGDB: &str = "/usr/bin/vgdb";

/// The variable that names the servers Valgrind would fetch a library's
/// symbols from (debuginfod): removed from the environment of every
/// program started under memcheck, so that no test reaches the network.
pub const SYMBOL_SERVERS: &str = "DEBUGINFOD_URLS";

/// How long a test waits for a program under memcheck -- its start, its
/// end, work it does for the first time, `vgdb`'s answer for it -- before
/// it fails: [`Timeout::Boot`], the class of a program run on a software
/// processor, which memcheck's is: it translates each of the program's
/// paths the first time it runs it, and runs the code it made in place of
/// the processor. Each wait is for the program's own word -- its serving
/// line, its end, an answer --, which a passing test meets long before the
/// bound: the bound only says that it no longer lives.
///
/// [`Timeout::Start`], the class of a natively started program, is not one
/// for it. The compositor said it served 0.14 to 0.19 s after its start
/// natively and 6.3 to 7.4 s after it under memcheck, on its own: 40 to 50
/// times as long (atomos-build5 and -build18, 64 processors, 2026-12-28).
/// With nine `yes` a processor beside it and 32 copies at once (load 470
/// to 627), it said so 1.7 to 3.9 s after its start natively, and 81 to
/// 196 s after it under memcheck: every copy past Start's minute, as two
/// tests of `tests/retained.rs` were in a round of the flakes stage at a
/// load of 594, said only as far as the keyboard's line. Five minutes
/// leave the slowest of them a third of the bound.
///
/// A wait for work it has done before -- translated already -- keeps the
/// bound of what it waits for.
pub const WITHIN: Timeout = Timeout::Boot;

/// The fewest repetitions of the warm-up: eight, past the first capacity
/// of every `Vec` -- four elements, eight of one byte each --, so that a
/// collection a repetition fills from empty is allocated before anything
/// is counted.
pub const LEAST_WARM_UP: u32 = 8;

/// The repetitions of a round: sixteen, the length the steps [`ROUNDS`]
/// is derived from were measured at. A leak is judged by the rounds it
/// grew in, whatever their length; a shorter round puts the same number of
/// rounds into less of the work's time, in which a mark that rises now and
/// then rises less often.
pub const ROUND: u32 = 16;

/// The rounds after the warm-up, each with a search after it: sixteen, so
/// that a stack is kept only where it grew in eight. Derived from the steps
/// of the panel's tests (2026-12-28, build VMs, 40 runs of both tests,
/// eight side by side, cut into rounds of [`ROUND`]): the most rounds one
/// stack of theirs grew in was 4 of the first 16 and 6 of 64. A step comes
/// with a few events of a run, not with the number of rounds: the first
/// rounds after the warm-up, a minute passing, the machine's load easing;
/// and it falls into two neighbouring rounds where its event spans their
/// search. So the rounds are more than twice the most steps seen in four
/// times as long: past 12, and 16, at which eight rounds are the half,
/// twice the most seen in as many. At 8 rounds one test of the 80 was
/// red: a stack grown in 4 of 8.
pub const ROUNDS: u32 = 16;

/// The stack frames memcheck keeps of an allocation: enough to reach,
/// through the allocator's and the collections' own frames, the code that
/// asked for it.
pub const FRAMES: u32 = 40;

/// The frames of a kept place a verdict says: its allocation, and the
/// calls that led to it as far as a person reads.
const SAID_FRAMES: usize = 16;

/// What [`Memcheck::retention`] measures a program with: memcheck's
/// options, and the directory its log and its gdbserver's pipes are in.
#[derive(Debug)]
pub struct Memcheck {
    /// The instrument's own directory.
    directory: crate::shallow::Directory,
}

atomos_error::error! {
    /// Why a program's retention could not be measured.
    #[derive(Debug)]
    pub enum Error {
        /// The instrument's directory could not be made.
        #[error("memcheck's directory could not be made")]
        Directory(#[source] std::io::Error),
        /// `vgdb` could not be run to its end.
        #[error("vgdb could not ask process {pid} for {question}")]
        Asked {
            /// The program's process.
            pid: u32,
            /// What it was to be asked for.
            question: Question,
            /// Why, boxed: the error a run says is larger than the others,
            /// and every result of the instrument carries its size.
            #[source]
            source: Box<run::Error>,
        },
        /// `vgdb` ended without the answer.
        #[error(
            "vgdb asked process {pid} for {question} and ended {status}: {said}; memcheck's log: {log}"
        )]
        Refused {
            /// The program's process.
            pid: u32,
            /// What it was asked for.
            question: Question,
            /// How `vgdb` ended.
            status: std::process::ExitStatus,
            /// What it said.
            said: String,
            /// What memcheck wrote to its log until then.
            log: String,
        },
        /// What memcheck answered is not what it was asked for.
        #[error("what process {pid} answered for {question} could not be read")]
        Unread {
            /// The program's process.
            pid: u32,
            /// What it was asked for.
            question: Question,
            /// Why.
            #[source]
            source: Unread,
        },
        /// The kernel's list of the program's threads could not be read.
        #[error("process {pid}'s threads could not be counted")]
        Threads {
            /// The program's process.
            pid: u32,
            /// Why.
            #[source]
            source: std::io::Error,
        },
    }
}

/// What memcheck is asked for through `vgdb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Question {
    /// A leak search, `full` -- every loss record that changed -- or the
    /// `summary` alone.
    Search {
        /// Whether every changed record is asked for, not the summary alone.
        full: bool,
    },
    /// The descriptors the program has open (`v.info open_fds`).
    Descriptors,
}

impl Question {
    /// The words `vgdb` is told to send memcheck: every kind of block of a
    /// search, its changes counted from the search before.
    const fn words(self) -> &'static [&'static str] {
        match self {
            Self::Search { full: true } => &["leak_check", "full", "reachable", "changed"],
            Self::Search { full: false } => &["leak_check", "summary", "reachable", "changed"],
            Self::Descriptors => &["v.info", "open_fds"],
        }
    }
}

impl fmt::Display for Question {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Search { .. } => "a leak search",
            Self::Descriptors => "its open descriptors",
        })
    }
}

atomos_error::error! {
    /// Why a leak search's text, or a list of open descriptors, is none
    /// memcheck wrote.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// A line that begins a loss record says it otherwise than memcheck.
        #[error("line {line}: {text:?} is no loss record of a search that counts changes")]
        Record {
            /// The line's number, from 1.
            line: usize,
            /// The line.
            text: String,
        },
        /// A line of the summary says its figures otherwise than memcheck.
        #[error("line {line}: {text:?} is no line of a leak summary that counts changes")]
        Summary {
            /// The line's number, from 1.
            line: usize,
            /// The line.
            text: String,
        },
        /// The text has no leak summary, which every search ends with.
        #[error("the text has no leak summary: memcheck ends every leak search with one")]
        Unsummed,
        /// A line that begins a descriptor's entry says it otherwise than
        /// memcheck.
        #[error("line {line}: {text:?} is no open descriptor memcheck lists")]
        Descriptor {
            /// The line's number, from 1.
            line: usize,
            /// The line.
            text: String,
        },
        /// The line that heads a list of descriptors says it otherwise than
        /// memcheck.
        #[error("line {line}: {text:?} is no head of a list of open descriptors")]
        Head {
            /// The line's number, from 1.
            line: usize,
            /// The line.
            text: String,
        },
        /// The text has no head, which every list of descriptors begins with.
        #[error("the text has no head of a list of open descriptors: memcheck begins every one so")]
        Headless,
        /// The list holds another number of descriptors than its head says it
        /// lists: every one open past the standard three.
        #[error(
            "the list's head says {said} descriptors past the standard three, and it lists {listed}"
        )]
        Miscounted {
            /// What the head says.
            said: usize,
            /// The entries listed.
            listed: usize,
        },
    }
}

/// A figure of a leak search: what it is now, and how much it changed
/// since the search before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Figure {
    /// What it is now.
    pub now: u64,
    /// What it changed by.
    pub change: i64,
}

/// How a block is reached, as memcheck sorts the blocks a search finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// No pointer to it is left.
    DefinitelyLost,
    /// Only blocks definitely lost point to it.
    IndirectlyLost,
    /// Only a pointer into its inside is left.
    PossiblyLost,
    /// A pointer to its start is left.
    StillReachable,
}

impl Kind {
    /// The words memcheck says the kind in.
    const fn words(self) -> &'static str {
        match self {
            Self::DefinitelyLost => "definitely lost",
            Self::IndirectlyLost => "indirectly lost",
            Self::PossiblyLost => "possibly lost",
            Self::StillReachable => "still reachable",
        }
    }

    /// Every kind.
    const ALL: [Self; 4] = [
        Self::DefinitelyLost,
        Self::IndirectlyLost,
        Self::PossiblyLost,
        Self::StillReachable,
    ];
}

/// A loss record: the blocks one stack allocated that a search found of
/// one kind, and how they changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Their bytes, those of the blocks they alone reach included.
    pub bytes: Figure,
    /// How many blocks.
    pub blocks: Figure,
    /// How they are reached.
    pub kind: Kind,
    /// The stack that allocated them, innermost first: each frame's
    /// function and where it is, without its address.
    pub frames: Vec<String>,
}

/// What a leak search found: the records that changed since the search
/// before, and the heap in use as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Census {
    /// The loss records that changed.
    pub records: Vec<Record>,
    /// The heap's bytes in use, every kind and the suppressed together.
    pub bytes: Figure,
    /// The heap's blocks in use, alike.
    pub blocks: Figure,
}

/// Reads `text`, a leak search memcheck wrote through `vgdb` that counts
/// changes (`leak_check ... changed`, or `summary`): each line begins with
/// memcheck's mark, `==<pid>== `, and the lines of no other kind -- what
/// `vgdb` says of itself -- are passed over. A loss record is its first
/// line, `<bytes> (<change>) bytes in <blocks> (<change>) blocks are <kind>
/// in ... loss record <n> of <m>` -- its bytes alone, or with the direct
/// and indirect ones in brackets -- and the frames of its stack under it,
/// `at` and then `by`, to an empty line; the summary is the lines of each
/// kind and of the suppressed, `<kind>: <bytes> (<change>) bytes in
/// <blocks> (<change>) blocks`, whose figures are added up.
///
/// # Errors
///
/// [`Unread`]: a record's or a summary's line said otherwise, or no
/// summary.
pub fn read(text: &str) -> Result<Census, Unread> {
    let mut census = Census::default();
    let mut summed = false;
    let mut record: Option<Record> = None;
    for (index, line) in text.lines().enumerate() {
        let Some(said) = of_memcheck(line) else {
            continue;
        };
        let number = index + 1;
        if let Some(open) = record.as_mut() {
            match frame(said) {
                Some(frame) => {
                    open.frames.push(frame);
                    continue;
                }
                None if said.trim().is_empty() => {
                    census.records.extend(record.take());
                    continue;
                }
                None => census.records.extend(record.take()),
            }
        }
        if said.contains(" loss record ") {
            record = Some(record_line(said).ok_or_else(|| Unread::Record {
                line: number,
                text: line.to_owned(),
            })?);
        } else if let Some(rest) = summary_line(said) {
            let (bytes, blocks) = figures(rest).ok_or_else(|| Unread::Summary {
                line: number,
                text: line.to_owned(),
            })?;
            census.bytes = added(census.bytes, bytes);
            census.blocks = added(census.blocks, blocks);
            summed = true;
        }
    }
    census.records.extend(record);
    if summed {
        Ok(census)
    } else {
        Err(Unread::Unsummed)
    }
}

/// What a line of memcheck's says after its mark, `==<pid>== `, without
/// what ends it -- a carriage return the text's last line keeps, where
/// every other line's goes with its line feed; `None` for a line of no
/// mark.
fn of_memcheck(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("==")?;
    let (pid, said) = rest.split_once("==")?;
    if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(said.strip_prefix(' ').unwrap_or(said).trim_end())
}

/// A frame of a record's stack, `at 0x...: <function> (<where>)` or `by
/// ...`, without its address; `None` for a line that is none.
fn frame(said: &str) -> Option<String> {
    let trimmed = said.trim_start();
    let rest = trimmed
        .strip_prefix("at ")
        .or_else(|| trimmed.strip_prefix("by "))?;
    let (address, function) = rest.split_once(": ")?;
    let digits = address.strip_prefix("0x")?;
    (!digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| function.to_owned())
}

/// The record a loss record's first line begins; `None` where it says it
/// otherwise.
fn record_line(said: &str) -> Option<Record> {
    let (bytes, rest) = said.trim().split_once(" bytes in ")?;
    let (blocks, rest) = rest.split_once(" blocks are ")?;
    let (kind, rest) = rest.split_once(" in ")?;
    let kind = Kind::ALL.into_iter().find(|known| known.words() == kind)?;
    let (_, place) = rest.split_once("loss record ")?;
    let (record, of) = place.split_once(" of ")?;
    counted(record)?;
    counted(of)?;
    // The bytes' figure first; the direct and indirect ones in brackets
    // after it add up to it, and are passed over.
    let (bytes, rest) = figure(bytes)?;
    let indirect_said = rest.starts_with(" (") && rest.ends_with(" indirect)");
    if !(rest.is_empty() || indirect_said) {
        return None;
    }
    let (blocks, rest) = figure(blocks)?;
    rest.is_empty().then_some(Record {
        bytes,
        blocks,
        kind,
        frames: Vec::new(),
    })
}

/// What follows a summary's line's name -- a kind's, or the suppressed's
/// -- after its colon; `None` for another line.
fn summary_line(said: &str) -> Option<&str> {
    let (name, rest) = said.trim_start().split_once(": ")?;
    let named = Kind::ALL.into_iter().any(|kind| kind.words() == name) || name == "suppressed";
    named.then_some(rest)
}

/// A summary's two figures, `<bytes> (<change>) bytes in <blocks>
/// (<change>) blocks`.
fn figures(rest: &str) -> Option<(Figure, Figure)> {
    let (bytes, blocks) = rest.trim_end().split_once(" bytes in ")?;
    let (bytes, after) = figure(bytes)?;
    let blocks = blocks.strip_suffix(" blocks")?;
    let (blocks, left) = figure(blocks)?;
    (after.is_empty() && left.is_empty()).then_some((bytes, blocks))
}

/// A figure at the start of `text`, `<number> (<sign><number>)`, and what
/// follows it; numbers as memcheck writes them, thousands apart by commas.
fn figure(text: &str) -> Option<(Figure, &str)> {
    let (now, rest) = text.split_once(" (")?;
    let (change, rest) = rest.split_once(')')?;
    let (negative, magnitude) = match change.as_bytes().first()? {
        b'+' => (false, change.get(1..)?),
        b'-' => (true, change.get(1..)?),
        _ => return None,
    };
    let magnitude = i64::try_from(counted(magnitude)?).ok()?;
    let change = if negative { -magnitude } else { magnitude };
    Some((
        Figure {
            now: counted(now)?,
            change,
        },
        rest,
    ))
}

/// A number as memcheck writes one: digits, every three from the right
/// apart by a comma.
fn counted(text: &str) -> Option<u64> {
    let mut groups = text.split(',');
    let first = groups.next()?;
    if first.len() > 3 || !numeral(first) {
        return None;
    }
    let mut digits = first.to_owned();
    for group in groups {
        if group.len() != 3 || !numeral(group) {
            return None;
        }
        digits.push_str(group);
    }
    digits.parse().ok()
}

/// Whether `text` is digits alone, one at least.
fn numeral(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Two figures added: the summary's kinds into one.
fn added(one: Figure, other: Figure) -> Figure {
    Figure {
        now: one.now.saturating_add(other.now),
        change: one.change.saturating_add(other.change),
    }
}

/// The program as it was after so many repetitions: its heap in use, its
/// descriptors and its threads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// The repetitions done, the warm-up's among them.
    pub repetitions: u32,
    /// The heap's bytes in use.
    pub bytes: u64,
    /// The heap's blocks in use.
    pub blocks: u64,
    /// Its descriptors open past the standard three, as memcheck lists
    /// them.
    pub descriptors: Vec<Descriptor>,
    /// Its threads.
    pub threads: usize,
}

/// A place in the program whose memory grew: the stack that allocated it,
/// and what it gained in each round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// The stack, innermost first.
    pub frames: Vec<String>,
    /// The bytes it gained in each round.
    pub bytes: Vec<i64>,
    /// The blocks it gained in each round.
    pub blocks: Vec<i64>,
}

impl Site {
    /// The rounds it grew in: those after which its bytes, counted from the
    /// warm-up on, stood higher than after the warm-up and after every
    /// round before (the module's words).
    #[must_use]
    pub fn grown(&self) -> usize {
        let mut held = 0_i128;
        let levels: Vec<i128> = std::iter::once(0)
            .chain(self.bytes.iter().map(|gain| {
                held = held.saturating_add(i128::from(*gain));
                held
            }))
            .collect();
        rounds_grown(&levels)
    }

    /// Whether it grew in at least half of its rounds: kept (the module's
    /// words).
    fn kept(&self) -> bool {
        with_the_rounds(self.grown(), self.bytes.len())
    }
}

/// The rounds in which `levels` -- what was held after the warm-up, then
/// after each round -- stood higher than at every checkpoint before.
fn rounds_grown(levels: &[i128]) -> usize {
    let Some((first, later)) = levels.split_first() else {
        return 0;
    };
    let mut highest = *first;
    let mut grown = 0;
    for level in later {
        if *level > highest {
            highest = *level;
            grown += 1;
        }
    }
    grown
}

/// Whether growth in `grown` of `rounds` rounds is a leak's: in at least
/// half of them (the module's words).
const fn with_the_rounds(grown: usize, rounds: usize) -> bool {
    grown > 0 && grown.saturating_mul(2) >= rounds
}

/// The descriptors of one kind one stack opened, more of them open in a
/// later list than in the first: kept past the warm-up's list, or held
/// after the warm-up past one life's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opening {
    /// Their kind, as memcheck says it.
    pub kind: String,
    /// What the last of them memcheck lists is open on, as memcheck says
    /// it, in the last list that holds one.
    pub on: String,
    /// The stack that opened them, innermost first.
    pub frames: Vec<String>,
    /// How many of them each list holds.
    pub counts: Vec<usize>,
}

/// What a program kept of work it repeated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// Memory, at a place of its heap.
    Memory(Site),
    /// Descriptors, opened at one place.
    Descriptors(Opening),
    /// Threads: how many it had at each checkpoint.
    Threads(Vec<usize>),
}

/// The verdict on a program's repetitions of a unit of work: how it was at
/// each checkpoint, and what it kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retention {
    /// Its state after the warm-up and after each round.
    pub checkpoints: Vec<Checkpoint>,
    /// What it kept: the heap's places that grew in at least half of the
    /// rounds, the descriptors past the first list, and the threads where
    /// their count grew at every checkpoint.
    pub kept: Vec<Kept>,
    /// The heap's places that grew in fewer than half of the rounds, the
    /// largest gain first: said with the rounds they grew in, never judged
    /// -- a high-water mark rises now and then, as GTK's history of its
    /// frames does, a leak with the rounds (the module's words).
    pub grew: Vec<Site>,
    /// The descriptors the list after the warm-up holds past the list after one
    /// life, their counts in the two: what the warm-up filled -- a cache
    /// bounded at a few lives, or a leak of the warm-up's lives alone -- a
    /// finding for a person to read, not a verdict; the tests hold it empty, as
    /// they do [`Retention::spread`].
    pub filled: Vec<Opening>,
    /// Where the heap as a whole grew in every round and no place of it is
    /// kept: the ten places that grew most over the rounds, the most first
    /// -- a finding to look at, not a verdict; otherwise none.
    pub spread: Vec<Site>,
}

impl Retention {
    /// The heap's slope: the bytes in use gained per repetition, by least
    /// squares over the checkpoints -- said, and not judged (the module's
    /// words); none for fewer than two checkpoints.
    #[must_use]
    pub fn slope(&self) -> Option<f64> {
        let points: Vec<(f64, f64)> = self
            .checkpoints
            .iter()
            .map(|checkpoint| (f64::from(checkpoint.repetitions), real(checkpoint.bytes)))
            .collect();
        least_squares(&points)
    }
}

/// `bytes` as a real number: exact, as a heap's bytes are far below 2^53.
#[expect(
    clippy::cast_precision_loss,
    reason = "a heap's bytes are far below 2^53, below which f64 is exact"
)]
const fn real(bytes: u64) -> f64 {
    bytes as f64
}

/// The slope of the line that fits `points` best, by least squares; none
/// where fewer than two points differ in their first coordinate.
fn least_squares(points: &[(f64, f64)]) -> Option<f64> {
    let count = f64::from(u32::try_from(points.len()).ok()?);
    let mean_x = points.iter().map(|(x, _)| x).sum::<f64>() / count;
    let mean_y = points.iter().map(|(_, y)| y).sum::<f64>() / count;
    let spread: f64 = points.iter().map(|(x, _)| (x - mean_x).powi(2)).sum();
    let joint: f64 = points
        .iter()
        .map(|(x, y)| (x - mean_x) * (y - mean_y))
        .sum();
    (spread > 0.0).then_some(joint / spread)
}

impl fmt::Display for Retention {
    /// The checkpoints as a table, the heap's slope, and each place kept
    /// with its stack.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut checkpoints = atomos_output::Summary::new("Checkpoints");
        let mut table = checkpoints.table([
            "Repetitions",
            "Heap bytes",
            "Heap blocks",
            "Descriptors",
            "Threads",
        ]);
        for checkpoint in &self.checkpoints {
            table.row([
                checkpoint.repetitions.to_string(),
                checkpoint.bytes.to_string(),
                checkpoint.blocks.to_string(),
                checkpoint.descriptors.len().to_string(),
                checkpoint.threads.to_string(),
            ]);
        }
        write!(formatter, "{checkpoints}")?;
        match self.slope() {
            Some(slope) => writeln!(formatter, "the heap's slope: {slope:.1} bytes a repetition")?,
            None => writeln!(formatter, "the heap's slope: none, of one checkpoint")?,
        }
        for site in &self.grew {
            said_site(formatter, "not judged", site)?;
        }
        if !self.spread.is_empty() {
            writeln!(
                formatter,
                "the heap grew in every round and no place of it is kept: to be looked \
                 at, the places that grew most"
            )?;
            for site in &self.spread {
                said_site(formatter, "spread", site)?;
            }
        }
        for opening in &self.filled {
            said_opening(
                formatter,
                "held after the warm-up past one life, to be looked at",
                opening,
            )?;
        }
        if self.kept.is_empty() {
            return writeln!(formatter, "kept: nothing");
        }
        for kept in &self.kept {
            match kept {
                Kept::Memory(site) => said_site(formatter, "kept", site)?,
                Kept::Descriptors(opening) => said_opening(formatter, "kept", opening)?,
                Kept::Threads(counts) => {
                    writeln!(formatter, "kept: threads, grown at every count, {counts:?}")?;
                }
            }
        }
        Ok(())
    }
}

/// `site`, `what` it did: the rounds it grew in, its gains round by round,
/// and its stack as far as a person reads it.
fn said_site(
    formatter: &mut fmt::Formatter<'_>,
    what: &str,
    site: &Site,
) -> Result<(), fmt::Error> {
    writeln!(
        formatter,
        "{what}, grown in {} of {} rounds: {:?} bytes in {:?} blocks, allocated",
        site.grown(),
        site.bytes.len(),
        site.bytes,
        site.blocks
    )?;
    said_frames(formatter, &site.frames)
}

/// `opening`'s descriptors, `what` they are: their counts list by list,
/// their kind, what the last is open on, and the stack that opened them.
fn said_opening(
    formatter: &mut fmt::Formatter<'_>,
    what: &str,
    opening: &Opening,
) -> Result<(), fmt::Error> {
    writeln!(
        formatter,
        "{what}: descriptors, {:?} open, of the kind {} -- the last on {:?} --, opened",
        opening.counts, opening.kind, opening.on
    )?;
    said_frames(formatter, &opening.frames)
}

/// The `frames` of a stack, as far as a person reads it.
fn said_frames(formatter: &mut fmt::Formatter<'_>, frames: &[String]) -> Result<(), fmt::Error> {
    for frame in frames.iter().take(SAID_FRAMES) {
        writeln!(formatter, "    {frame}")?;
    }
    Ok(())
}

/// A place descriptors are opened at: their kind, and the stack that opened
/// them.
type Place<'list> = (&'list str, &'list [String]);

/// What the lists say of a [`Place`]'s descriptors: how many each holds,
/// and what the last of them listed is open on.
type Listed<'list> = (Vec<usize>, &'list str);

/// The descriptors of `lists`, by their kind and the stack that opened
/// them, of which more are open in a later list than in the first.
fn openings_past_the_first(lists: &[&[Descriptor]]) -> Vec<Opening> {
    let mut openings: BTreeMap<Place<'_>, Listed<'_>> = BTreeMap::new();
    for (index, list) in lists.iter().enumerate() {
        for descriptor in *list {
            let (counts, on) = openings
                .entry((descriptor.kind.as_str(), descriptor.frames.as_slice()))
                .or_insert_with(|| (vec![0; lists.len()], ""));
            counts[index] += 1;
            *on = &descriptor.on;
        }
    }
    openings
        .into_iter()
        .filter(|(_, (counts, _))| {
            counts
                .split_first()
                .is_some_and(|(first, later)| later.iter().any(|count| count > first))
        })
        .map(|((kind, frames), (counts, on))| Opening {
            kind: kind.to_owned(),
            on: on.to_owned(),
            frames: frames.to_vec(),
            counts,
        })
        .collect()
}

/// The places [`Retention::spread`] names at most.
pub const SPREAD: usize = 10;

/// The verdict on `checkpoints` -- after the warm-up, then after each
/// round -- and the searches after each round, `rounds`: each stack whose
/// bytes grew in at least half of the rounds, the largest gain first; the
/// descriptors of each kind and stack of which a later checkpoint's list
/// holds more than the first; the threads where their count grew from each
/// checkpoint to the next; and, where the heap as a whole grew in every
/// round and no stack is kept, the [`SPREAD`] stacks that gained most.
/// Beside it, each stack that grew in fewer rounds, and the descriptors the
/// first checkpoint's list holds past `one_life`, the list after the
/// work's first unit.
#[must_use]
pub fn judged(
    one_life: &[Descriptor],
    checkpoints: Vec<Checkpoint>,
    rounds: &[Census],
) -> Retention {
    // A stack's gains, round by round; its kinds' records together, since
    // a block that is reached otherwise at the next search is still kept.
    let mut gains: BTreeMap<&[String], (Vec<i64>, Vec<i64>)> = BTreeMap::new();
    for (round, census) in rounds.iter().enumerate() {
        for record in &census.records {
            let (bytes, blocks) = gains
                .entry(record.frames.as_slice())
                .or_insert_with(|| (vec![0; rounds.len()], vec![0; rounds.len()]));
            bytes[round] = bytes[round].saturating_add(record.bytes.change);
            blocks[round] = blocks[round].saturating_add(record.blocks.change);
        }
    }
    let mut sites: Vec<Site> = gains
        .into_iter()
        .map(|(frames, (bytes, blocks))| Site {
            frames: frames.to_vec(),
            bytes,
            blocks,
        })
        .collect();
    sites.sort_by_key(|site| std::cmp::Reverse(site.bytes.iter().sum::<i64>()));
    let (leaks, other): (Vec<Site>, Vec<Site>) = sites.into_iter().partition(Site::kept);
    let heap: Vec<i128> = checkpoints
        .iter()
        .map(|point| i128::from(point.bytes))
        .collect();
    let in_every_round = !rounds.is_empty() && rounds_grown(&heap) == rounds.len();
    let spread = if leaks.is_empty() && in_every_round {
        other
            .iter()
            .filter(|site| site.bytes.iter().sum::<i64>() > 0)
            .take(SPREAD)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let grew: Vec<Site> = other.into_iter().filter(|site| site.grown() > 0).collect();
    let mut kept: Vec<Kept> = leaks.into_iter().map(Kept::Memory).collect();
    let lists: Vec<&[Descriptor]> = checkpoints
        .iter()
        .map(|checkpoint| checkpoint.descriptors.as_slice())
        .collect();
    kept.extend(
        openings_past_the_first(&lists)
            .into_iter()
            .map(Kept::Descriptors),
    );
    let filled = lists
        .first()
        .map_or_default(|warm| openings_past_the_first(&[one_life, warm]));
    let threads: Vec<usize> = checkpoints.iter().map(|point| point.threads).collect();
    if threads.len() > 1 && threads.windows(2).all(|pair| pair[1] > pair[0]) {
        kept.push(Kept::Threads(threads));
    }
    Retention {
        checkpoints,
        kept,
        grew,
        filled,
        spread,
    }
}

impl Memcheck {
    /// The instrument, its directory a shallow one in the system's
    /// temporary directory (`crate::shallow`), as §5d rule 31 has it where
    /// programs meet at paths: Valgrind and `vgdb` find each other by the
    /// pipes' names below the directory, and the log is read by its path.
    ///
    /// # Errors
    ///
    /// [`Error::Directory`] where the directory cannot be made.
    pub fn new() -> Result<Self, Error> {
        crate::shallow::directory("memcheck")
            .map(|directory| Self { directory })
            .map_err(Error::Directory)
    }

    /// What [`UNSHARE`] is told to run `program` under memcheck, observed,
    /// in a user namespace of the test's own that maps the test's user and
    /// group alone (the module's words): its own options, then
    /// [`VALGRIND`] and memcheck's, then `program`, after which the
    /// program's own arguments follow. Memcheck reads no option but these
    /// -- no `.valgrindrc`, no `VALGRIND_OPTS` -- searches no leak at the
    /// end, and counts no use of an undefined value, which a search needs
    /// nothing of; it follows every descriptor the program opens, keeps
    /// [`FRAMES`] frames of every allocation's stack, says what it says to
    /// its log in the instrument's directory, and keeps its gdbserver's
    /// pipes there.
    #[must_use]
    fn words(&self, program: impl AsRef<OsStr>) -> Vec<OsString> {
        let mut words: Vec<OsString> = [
            "--user",
            "--map-current-user",
            "--",
            VALGRIND,
            "--tool=memcheck",
            "--command-line-only=yes",
            "--track-fds=yes",
            "--leak-check=no",
            "--undef-value-errors=no",
            "--keep-stacktraces=alloc",
            "--vgdb=yes",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        words.push(format!("--num-callers={FRAMES}").into());
        words.push(prefixed("--log-file=", &self.log()));
        words.push(prefixed("--vgdb-prefix=", &self.pipes()));
        words.push(program.as_ref().to_owned());
        words
    }

    /// The command of `program` under memcheck, as the testkit starts every
    /// program ([`run::command`]), observed: [`UNSHARE`] told
    /// `Memcheck::words`, and without [`SYMBOL_SERVERS`]. The program's
    /// arguments are the caller's to add.
    #[must_use]
    pub fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut command = run::command(UNSHARE);
        command.args(self.words(program)).env_remove(SYMBOL_SERVERS);
        command
    }

    /// [`Memcheck::command`] as a [`Run`], for a test that runs the
    /// program to its end within a bound and reads what it said.
    #[must_use]
    pub fn run(&self, program: impl AsRef<OsStr>) -> Run {
        Run::new(UNSHARE)
            .args(self.words(program))
            .env_remove(SYMBOL_SERVERS)
    }

    /// What memcheck has written to its log so far: what it said of the
    /// program, for a failure to say.
    #[must_use]
    pub fn said(&self) -> String {
        std::fs::read_to_string(self.log()).unwrap_or_default()
    }

    /// The verdict on what the program of process `pid` -- started under
    /// [`Memcheck::command`] -- keeps of `work`: done `warm_up` times,
    /// [`LEAST_WARM_UP`] at the least, then in [`ROUNDS`] rounds of
    /// [`ROUND`] repetitions, its threads counted, its open descriptors
    /// listed and its heap searched after the warm-up and after each round
    /// (the module's words), and its descriptors listed after the first unit
    /// as well. `work`
    /// is one unit of the program's work, done and ended: a client connected
    /// and gone, a window opened and closed.
    ///
    /// # Errors
    ///
    /// [`Error`]: a question to memcheck that could not be asked or read --
    /// the program ended, or `vgdb` could not reach it -- or the kernel's
    /// list of its threads that could not be read.
    pub fn retention(
        &self,
        pid: u32,
        warm_up: u32,
        mut work: impl FnMut(),
    ) -> Result<Retention, Error> {
        let warm_up = warm_up.max(LEAST_WARM_UP);
        work();
        let one_life = self.answered(VGDB, pid, Question::Descriptors, descriptors::read)?;
        for _ in 1..warm_up {
            work();
        }
        // The first search counts from nothing; its summary alone is
        // asked, and every later search counts its changes from it.
        let mut checkpoints = vec![self.checkpoint(pid, warm_up, false)?.0];
        let mut done = warm_up;
        let mut rounds = Vec::new();
        for _ in 0..ROUNDS {
            for _ in 0..ROUND {
                work();
            }
            done += ROUND;
            let (checkpoint, census) = self.checkpoint(pid, done, true)?;
            checkpoints.push(checkpoint);
            rounds.push(census);
        }
        Ok(judged(&one_life, checkpoints, &rounds))
    }

    /// The program of `pid` after `repetitions`: its threads counted, its
    /// open descriptors listed, then its heap searched, `full` or its
    /// summary alone.
    fn checkpoint(
        &self,
        pid: u32,
        repetitions: u32,
        full: bool,
    ) -> Result<(Checkpoint, Census), Error> {
        let threads = threads(pid)?;
        let descriptors = self.answered(VGDB, pid, Question::Descriptors, descriptors::read)?;
        let census = self.answered(VGDB, pid, Question::Search { full }, read)?;
        Ok((
            Checkpoint {
                repetitions,
                bytes: census.bytes.now,
                blocks: census.blocks.now,
                descriptors,
                threads,
            },
            census,
        ))
    }

    /// What memcheck in the program of `pid` answers for `question`, asked
    /// by the `vgdb` at `vgdb` and read by `reader`.
    fn answered<T>(
        &self,
        vgdb: &str,
        pid: u32,
        question: Question,
        reader: impl FnOnce(&str) -> Result<T, Unread>,
    ) -> Result<T, Error> {
        let output = Run::new(vgdb)
            .args([
                prefixed("--vgdb-prefix=", &self.pipes()),
                format!("--pid={pid}").into(),
            ])
            .args(question.words())
            .timeout(WITHIN)
            .output()
            .map_err(|source| Error::Asked {
                pid,
                question,
                source: Box::new(source),
            })?;
        answer_of(pid, question, &output, &self.said(), reader)
    }

    /// Memcheck's log.
    fn log(&self) -> PathBuf {
        self.directory.path().join("memcheck.log")
    }

    /// The prefix of its gdbserver's pipes.
    fn pipes(&self) -> PathBuf {
        self.directory.path().join("vgdb")
    }
}

/// What `vgdb` answered for the program of `pid` to `question` with
/// `output`, read by `reader`; what memcheck had written to its `log`
/// beside it for a refusal to say.
fn answer_of<T>(
    pid: u32,
    question: Question,
    output: &std::process::Output,
    log: &str,
    reader: impl FnOnce(&str) -> Result<T, Unread>,
) -> Result<T, Error> {
    let said = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(Error::Refused {
            pid,
            question,
            status: output.status,
            said: format!("{said}{}", String::from_utf8_lossy(&output.stderr)),
            log: log.to_owned(),
        });
    }
    reader(&said).map_err(|source| Error::Unread {
        pid,
        question,
        source,
    })
}

/// An option of Valgrind's, `name` and then `path`.
fn prefixed(name: &str, path: &std::path::Path) -> OsString {
    let mut option = OsString::from(name);
    option.push(path);
    option
}

/// How many threads the kernel lists of process `pid` (`/proc/<pid>/task`).
fn threads(pid: u32) -> Result<usize, Error> {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|_| ()))
                .collect::<Result<Vec<()>, _>>()
        })
        .map(|entries| entries.len())
        .map_err(|source| Error::Threads { pid, source })
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{ExitStatus, Output};

    use super::{
        Census, Checkpoint, Descriptor, Error, Figure, Kept, Kind, Memcheck, Opening, Question,
        Record, Retention, SPREAD, Site, Unread, answer_of, descriptors, judged, least_squares,
        read, rounds_grown, run, with_the_rounds,
    };

    /// A search's summary, its figures and their changes as memcheck
    /// writes them, the suppressed among them.
    const SUMMARY: &str = "\
==1578675== LEAK SUMMARY:
==1578675==    definitely lost: 2,352 (+48) bytes in 49 (+1) blocks
==1578675==    indirectly lost: 0 (+0) bytes in 0 (+0) blocks
==1578675==      possibly lost: 36,603,082 (-16) bytes in 62,365 (+0) blocks
==1578675==    still reachable: 13,838,236 (+1,000) bytes in 25,378 (+3) blocks
==1578675==                       of which reachable via heuristic:
==1578675==                         stdstring          : 8 (+0) bytes in 1 (+0) blocks
==1578675==         suppressed: 80 (+0) bytes in 2 (+0) blocks
==1578675==
";

    /// Two records, one of its bytes alone and one of direct and indirect
    /// ones, between what vgdb says of itself and the summary.
    fn searched() -> String {
        format!(
            "sending command leak_check full reachable changed to pid 7\n\
==7== 8 (+8) bytes in 1 (+1) blocks are still reachable in new loss record 1 of 15\n\
==7==    at 0x4844818: malloc (vg_replace_malloc.c:446)\n\
==7==    by 0x48A891B: new_composite_name (setlocale.c:165)\n\
==7==    by 0x10A7B2: ??? (in /usr/bin/sleep)\n\
==7== \n\
==7== 1,048 (+1,024) (24 (+0) direct, 1,024 (+1,024) indirect) bytes in 1 (+0) blocks are definitely lost in increased loss record 2 of 53,326\n\
==7==    at 0x4844818: malloc (vg_replace_malloc.c:446)\n\
==7==    by 0x1234AB: atomos_compositor::session::Session::kept (session.rs:10)\n\
==7== \n{}",
            SUMMARY.replace("1578675", "7")
        )
    }

    #[test]
    fn a_search_reads_as_its_records_and_its_summed_summary() {
        let census = read(&searched()).expect("a search");
        assert_eq!(
            census.records,
            [
                Record {
                    bytes: Figure { now: 8, change: 8 },
                    blocks: Figure { now: 1, change: 1 },
                    kind: Kind::StillReachable,
                    frames: vec![
                        "malloc (vg_replace_malloc.c:446)".to_owned(),
                        "new_composite_name (setlocale.c:165)".to_owned(),
                        "??? (in /usr/bin/sleep)".to_owned(),
                    ],
                },
                Record {
                    bytes: Figure {
                        now: 1048,
                        change: 1024
                    },
                    blocks: Figure { now: 1, change: 0 },
                    kind: Kind::DefinitelyLost,
                    frames: vec![
                        "malloc (vg_replace_malloc.c:446)".to_owned(),
                        "atomos_compositor::session::Session::kept (session.rs:10)".to_owned(),
                    ],
                },
            ]
        );
        // Every kind and the suppressed, added up; the heuristic's line
        // is part of the still reachable's, not counted again.
        assert_eq!(
            census.bytes,
            Figure {
                now: 2_352 + 36_603_082 + 13_838_236 + 80,
                change: 48 - 16 + 1_000
            }
        );
        assert_eq!(
            census.blocks,
            Figure {
                now: 49 + 62_365 + 25_378 + 2,
                change: 4
            }
        );
    }

    #[test]
    fn a_summary_alone_is_a_search_of_no_record() {
        let census = read(SUMMARY).expect("a summary");
        assert_eq!(census.records, []);
        assert_eq!(census.blocks.now, 87_794);
    }

    #[test]
    fn a_record_the_summary_follows_at_once_is_ended_by_it() {
        // No empty line between: the summary's first line ends the stack.
        let text = "==7== 8 (+8) bytes in 1 (+1) blocks are possibly lost in loss record 1 of 1\n\
==7==    at 0x1: malloc (vg_replace_malloc.c:446)\n\
==7==    possibly lost: 8 (+8) bytes in 1 (+1) blocks\n";
        let census = read(text).expect("a search");
        assert_eq!(census.records.len(), 1);
        assert_eq!(census.records[0].frames.len(), 1);
        assert_eq!(census.bytes, Figure { now: 8, change: 8 });
        // And one the text ends in is kept.
        let ended = format!(
            "{SUMMARY}==7== 8 (+8) bytes in 1 (+1) blocks are possibly lost in loss record 1 of 1\n\
==7==    at 0x1: malloc (vg_replace_malloc.c:446)"
        );
        assert_eq!(read(&ended).expect("a search").records.len(), 1);
        // A text that ends in a carriage return reads as the same text
        // followed by more, whatever its last line says: a frame, or a
        // summary's line.
        let returned = format!("{ended}\r");
        let followed = format!("{returned}\nvgdb: done\n");
        assert_eq!(
            read(&returned).expect("a search").records[0].frames,
            ["malloc (vg_replace_malloc.c:446)"]
        );
        assert_eq!(read(&returned), read(&followed));
        let summary = format!("{}\r", SUMMARY.trim_end());
        assert_eq!(read(&summary), read(SUMMARY));
        assert!(read(&summary).is_ok());
    }

    #[test]
    fn a_line_said_otherwise_is_refused_with_its_place() {
        // A record without its changes: a search that counts none.
        let unchanged = "==7== 8 bytes in 1 blocks are still reachable in loss record 1 of 1\n";
        assert_eq!(
            read(unchanged),
            Err(Unread::Record {
                line: 1,
                text: unchanged.trim_end().to_owned()
            })
        );
        for broken in [
            "==7== 8 (+8) bytes in 1 (+1) blocks are kept in loss record 1 of 1",
            "==7== 8 (+8) bytes in 1 (+1) blocks are still reachable in loss record one of 1",
            "==7== 8 (+8) bytes in 1 (+1) blocks are still reachable in loss record 1",
            "==7== 8 (+8) bytes in 1 (+1) blocks are still reachable in loss record 1 of 1,00",
            "==7== 8 (+8) (9 direct) bytes in 1 (+1) blocks are still reachable in loss record 1 of 1",
            "==7== 8 (+8) bytes in 1 (+1) (2) blocks are still reachable in loss record 1 of 1",
            "==7== 8 (*8) bytes in 1 (+1) blocks are still reachable in loss record 1 of 1",
            "==7== 8 (+) bytes in 1 (+1) blocks are still reachable in loss record 1 of 1",
            "==7== 8 (+8 bytes in 1 (+1) blocks are still reachable in loss record 1 of 1",
            "==7== 8 bytes in 1 (+1) blocks are still reachable in loss record 1 of 1",
            "==7== 8 (+8) bytes in 1 (+1) blocks are still reachable at loss record 1 of 1",
            "==7== 8 (+8) bytes and 1 (+1) blocks are still reachable in loss record 1 of 1",
            "==7== 8 (+8) bytes in 1 (+1) blocks were still reachable in loss record 1 of 1",
            "==7== 8 (+8) bytes in 1 (+1) blocks are still reachable in record 1 of 1 loss record one",
        ] {
            assert!(
                matches!(read(broken), Err(Unread::Record { line: 1, .. })),
                "{broken}"
            );
        }
        for broken in [
            "==7==    definitely lost: 8 bytes in 1 blocks",
            "==7==    definitely lost: 8 (+8) bytes in 1 (+1)",
            "==7==    definitely lost: 8 (+8) bytes in 1 (+1) blocks of 2",
            "==7==    definitely lost: 8 (+8) (1) bytes in 1 (+1) blocks",
            "==7==    definitely lost: 8 (+8) of 1 (+1) blocks",
            "==7==         suppressed: 1,0000 (+0) bytes in 0 (+0) blocks",
            "==7==         suppressed: 10000 (+0) bytes in 0 (+0) blocks",
            "==7==         suppressed: ,000 (+0) bytes in 0 (+0) blocks",
            "==7==         suppressed: 1,00a (+0) bytes in 0 (+0) blocks",
            "==7==         suppressed: 1 (+99999999999999999999) bytes in 0 (+0) blocks",
        ] {
            assert!(
                matches!(read(broken), Err(Unread::Summary { line: 1, .. })),
                "{broken}"
            );
        }
    }

    #[test]
    fn a_text_of_no_summary_or_of_another_s_lines_is_no_search() {
        assert_eq!(read(""), Err(Unread::Unsummed));
        // vgdb's own lines, a mark of no process and a mark not closed, are
        // none of memcheck's.
        let others = "sending command leak_check summary to pid 7\n\
==x== definitely lost: 8 (+8) bytes in 1 (+1) blocks\n\
==== definitely lost: 8 (+8) bytes in 1 (+1) blocks\n\
==7 definitely lost: 8 (+8) bytes in 1 (+1) blocks\n";
        assert_eq!(read(others), Err(Unread::Unsummed));
        // A frame without its address, or of one that is none, is no
        // frame: the record ends before it, and the line is passed over.
        let framed = "==7==    definitely lost: 8 (+8) bytes in 1 (+1) blocks\n\
==7== 8 (+8) bytes in 1 (+1) blocks are definitely lost in loss record 1 of 1\n\
==7==    at malloc (vg_replace_malloc.c:446)\n\
==7==    by 0xZZ: main (main.rs:1)\n\
==7==    by 0x: main (main.rs:1)\n\
==7==    by 1x10: main (main.rs:1)\n";
        let census = read(framed).expect("a search");
        assert_eq!(census.records.len(), 1);
        assert_eq!(census.records[0].frames, Vec::<String>::new());
    }

    /// A record of `bytes` gained at the stack of `frame` alone.
    fn gained(frame: &str, bytes: i64, blocks: i64) -> Record {
        Record {
            bytes: Figure {
                now: 0,
                change: bytes,
            },
            blocks: Figure {
                now: 0,
                change: blocks,
            },
            kind: Kind::StillReachable,
            frames: vec![frame.to_owned()],
        }
    }

    /// A descriptor numbered `number`, a file's opened at `frame` alone.
    fn opened(number: u32, frame: &str) -> Descriptor {
        Descriptor {
            number,
            kind: "file descriptor".to_owned(),
            on: format!("/dev/null {number}"),
            frames: vec![frame.to_owned()],
            inherited: false,
        }
    }

    /// A checkpoint after `repetitions`, of `descriptors` -- each opened at
    /// one place -- and `threads`.
    fn at(repetitions: u32, bytes: u64, descriptors: u32, threads: usize) -> Checkpoint {
        Checkpoint {
            repetitions,
            bytes,
            blocks: 0,
            descriptors: (0..descriptors)
                .map(|number| opened(number, "open"))
                .collect(),
            threads,
        }
    }

    /// Six censuses, one a round, of the gains each `(frame, gains)`
    /// lists, round by round -- none where it gained nothing.
    fn rounds_of(places: &[(&str, [i64; 6])]) -> Vec<Census> {
        (0..6)
            .map(|round| Census {
                records: places
                    .iter()
                    .filter(|(_, gains)| gains[round] != 0)
                    .map(|(frame, gains)| gained(frame, gains[round], gains[round].signum()))
                    .collect(),
                ..Census::default()
            })
            .collect()
    }

    /// Checkpoints after a warm-up of eight and six rounds as long, the
    /// heap's bytes at each `heap`.
    fn heap_at(heap: [u64; 7]) -> Vec<Checkpoint> {
        (0_u32..)
            .zip(heap)
            .map(|(checkpoint, bytes)| at(8 * (checkpoint + 1), bytes, 20, 7))
            .collect()
    }

    #[test]
    fn a_place_that_grows_in_half_of_the_rounds_is_kept_and_one_that_rises_now_and_then_is_not() {
        // Error guessing over the shapes a heap's places take, round by
        // round of six: a block every repetition; a block every second
        // round, the slowest leak found; one every fourth round; a
        // high-water mark that rose in two neighbouring rounds, as GTK's
        // history of its frames does; a cache filled in the first round;
        // what was in flight at every other search; and a place that gave
        // back what it had and took it again.
        let places = [
            ("each", [64, 64, 64, 64, 64, 64]),
            ("every second", [64, 0, 64, 0, 64, 0]),
            ("every fourth", [64, 0, 0, 0, 64, 0]),
            ("mark", [0, 0, 104, 208, 0, 0]),
            ("cache", [4096, 0, 0, 0, 0, 0]),
            ("flight", [100, -100, 100, -100, 100, -100]),
            ("given back", [-64, 64, -64, 64, 0, 0]),
        ];
        let mut rounds = rounds_of(&places);
        // The same stack reached otherwise: its kinds count as one.
        rounds[1].records.push(gained("each", -8, 0));
        let retention = judged(&[], heap_at([10, 20, 30, 40, 50, 60, 70]), &rounds);
        assert_eq!(
            retention.kept,
            [
                Kept::Memory(Site {
                    frames: vec!["each".to_owned()],
                    bytes: vec![64, 56, 64, 64, 64, 64],
                    blocks: vec![1, 1, 1, 1, 1, 1],
                }),
                Kept::Memory(Site {
                    frames: vec!["every second".to_owned()],
                    bytes: vec![64, 0, 64, 0, 64, 0],
                    blocks: vec![1, 0, 1, 0, 1, 0],
                }),
            ],
            "{retention}"
        );
        // Grown in fewer than half of the rounds: said with their count,
        // the largest gain first; what never stood higher than after the
        // warm-up, not at all.
        let grew: Vec<(&str, usize)> = retention
            .grew
            .iter()
            .map(|site| (site.frames[0].as_str(), site.grown()))
            .collect();
        assert_eq!(
            grew,
            [
                ("cache", 1),
                ("mark", 2),
                ("every fourth", 2),
                ("flight", 1)
            ]
        );
        // The heap grew in every round, and places of it did: nothing spread.
        assert_eq!(retention.spread, []);
        // Of the rounds a place grew in, and the half that keeps it: three
        // rounds of six, two of four, one of one, one of two; never none.
        for (levels, grown) in [
            (&[0, 1, 1, 2, 2, 3, 3][..], 3),
            (&[0, 5, 5, 5, 5][..], 1),
            (&[0, -1, 0, 1][..], 1),
            (&[7][..], 0),
            (&[][..], 0),
        ] {
            assert_eq!(rounds_grown(levels), grown, "{levels:?}");
        }
        assert!(with_the_rounds(3, 6) && with_the_rounds(2, 4) && with_the_rounds(1, 1));
        assert!(with_the_rounds(1, 2) && !with_the_rounds(2, 5) && !with_the_rounds(0, 0));
    }

    #[test]
    fn a_heap_that_grew_in_every_round_with_no_place_kept_names_the_places_that_grew_most() {
        // A leak spread over twelve stacks, each gaining in one round of
        // six: no place is kept, the heap grows in every round.
        let rounds: Vec<Census> = (0..6)
            .map(|round| Census {
                records: (0..12)
                    .filter(|place| place % 6 == round)
                    .map(|place| gained(&format!("place {place}"), 10 + place, 1))
                    .chain([gained("given back", -500, -1)])
                    .collect(),
                ..Census::default()
            })
            .collect();
        let growing = heap_at([100, 120, 140, 160, 180, 200, 220]);
        let retention = judged(&[], growing.clone(), &rounds);
        assert_eq!(retention.kept, []);
        // The ten that gained most, the most first; none that gave back.
        let named: Vec<&str> = retention
            .spread
            .iter()
            .map(|site| site.frames[0].as_str())
            .collect();
        assert_eq!(
            named,
            [
                "place 11", "place 10", "place 9", "place 8", "place 7", "place 6", "place 5",
                "place 4", "place 3", "place 2"
            ]
        );
        assert_eq!(retention.spread[0].bytes, [0, 0, 0, 0, 0, 21]);
        // A heap that grew in five rounds of six -- the sum of places that
        // each rose now and then, as a program's caches and high-water
        // marks do --, in three, or in two neighbouring ones: nothing named.
        for heap in [
            [100, 120, 140, 160, 160, 180, 200],
            [100, 120, 120, 140, 140, 160, 160],
            [100, 100, 100, 120, 140, 130, 110],
        ] {
            assert_eq!(judged(&[], heap_at(heap), &rounds).spread, [], "{heap:?}");
        }
        // A cache filled in the first round, then a few bytes more in each:
        // named, as a leak spread over many places is.
        let filled = heap_at([100, 400_100, 400_108, 400_116, 400_124, 400_132, 400_140]);
        assert_eq!(judged(&[], filled, &rounds).spread.len(), SPREAD);
        // A heap that grew in every round with a place kept: the place is
        // the verdict, nothing spread.
        let mut kept = rounds.clone();
        for census in &mut kept {
            census.records.push(gained("each", 64, 1));
        }
        let retention = judged(&[], growing, &kept);
        assert_eq!(retention.kept.len(), 1);
        assert_eq!(retention.spread, []);
    }

    /// A checkpoint whose list holds, for each `(frame, count)`, `count`
    /// descriptors opened at `frame`, and a descriptor given at the start.
    fn listing(repetitions: u32, opened_at: &[(&str, u32)], threads: usize) -> Checkpoint {
        let given = Descriptor {
            number: 3,
            kind: "file descriptor".to_owned(),
            on: "/dev/null".to_owned(),
            frames: Vec::new(),
            inherited: true,
        };
        let mut numbers = 4..;
        Checkpoint {
            repetitions,
            bytes: 0,
            blocks: 0,
            descriptors: std::iter::once(given)
                .chain(opened_at.iter().flat_map(|(frame, count)| {
                    (0..*count)
                        .zip(numbers.by_ref())
                        .map(|(_, number)| opened(number, frame))
                        .collect::<Vec<_>>()
                }))
                .collect(),
            threads,
        }
    }

    #[test]
    fn descriptors_past_the_first_list_and_threads_that_grew_at_every_checkpoint_are_kept() {
        // Error guessing over the shapes a list takes from checkpoint to
        // checkpoint: one kept for each repetition; one opened once in the
        // first round and kept; one kept in the first and the last round
        // only, as a leak on an error does; one at a single checkpoint
        // alone; one closed after the warm-up; and those the program was
        // given and keeps.
        let grew = judged(
            &[],
            vec![
                listing(8, &[("closed", 2)], 3),
                listing(
                    16,
                    &[("each", 8), ("once", 1), ("some", 1), ("closed", 1)],
                    4,
                ),
                listing(
                    32,
                    &[("each", 24), ("once", 1), ("some", 1), ("single", 1)],
                    5,
                ),
                listing(64, &[("each", 56), ("once", 1), ("some", 2)], 6),
            ],
            &[],
        );
        let kept: Vec<(&str, &[usize])> = grew
            .kept
            .iter()
            .filter_map(|kept| match kept {
                Kept::Descriptors(opening) => {
                    Some((opening.frames[0].as_str(), opening.counts.as_slice()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            kept,
            [
                ("each", &[0, 8, 24, 56][..]),
                ("once", &[0, 1, 1, 1][..]),
                ("single", &[0, 0, 1, 0][..]),
                ("some", &[0, 1, 1, 2][..]),
            ]
        );
        // Each named with what the last of them listed at the last
        // checkpoint is open on, and its kind.
        assert_eq!(
            grew.kept[0],
            Kept::Descriptors(Opening {
                kind: "file descriptor".to_owned(),
                on: "/dev/null 59".to_owned(),
                frames: vec!["each".to_owned()],
                counts: vec![0, 8, 24, 56],
            })
        );
        assert_eq!(grew.kept[4], Kept::Threads(vec![3, 4, 5, 6]));
        assert_eq!(grew.kept.len(), 5);
        // One stack's descriptors of two kinds are two places.
        let mut socket = listing(16, &[], 3);
        socket.descriptors.push(Descriptor {
            kind: "AF_UNIX socket".to_owned(),
            ..opened(4, "open")
        });
        let file = listing(32, &[("open", 1)], 3);
        let kinds = judged(&[], vec![listing(8, &[("open", 1)], 3), socket, file], &[]);
        assert_eq!(kinds.kept.len(), 1, "{kinds}");
        assert!(
            matches!(&kinds.kept[0], Kept::Descriptors(opening)
                if opening.kind == "AF_UNIX socket" && opening.counts == [0, 1, 0]),
            "{kinds}"
        );
        // Lists as the first, and a thread pool that filled in the first round.
        let level = judged(
            &[],
            vec![
                listing(2, &[("open", 2)], 3),
                listing(4, &[("open", 2)], 9),
                listing(8, &[("open", 2)], 9),
                listing(16, &[("open", 2)], 9),
            ],
            &[],
        );
        assert_eq!(level.kept, []);
        // One checkpoint is no comparison and no slope.
        assert_eq!(
            judged(&[], vec![listing(2, &[("open", 1)], 3)], &[]).kept,
            []
        );
    }

    #[test]
    fn descriptors_the_warm_up_s_list_holds_past_one_life_s_are_said_beside_the_verdict() {
        // After one life: one opened at "each", one at "cache", one at
        // "flight". After the warm-up: eight at "each", as one kept for
        // each life; three at "cache", as a cache bounded at three; none
        // at "flight", let go; and one at "late", opened once by a later
        // life. Each later list as the warm-up's: nothing is kept.
        let one_life = listing(1, &[("each", 1), ("cache", 1), ("flight", 1)], 3).descriptors;
        let warm = &[("each", 8), ("cache", 3), ("late", 1)];
        let retention = judged(
            &one_life,
            vec![
                listing(8, warm, 3),
                listing(16, warm, 3),
                listing(32, warm, 3),
                listing(64, warm, 3),
            ],
            &[],
        );
        assert_eq!(retention.kept, [], "{retention}");
        let filled: Vec<(&str, &[usize])> = retention
            .filled
            .iter()
            .map(|opening| (opening.frames[0].as_str(), opening.counts.as_slice()))
            .collect();
        assert_eq!(
            filled,
            [
                ("cache", &[1, 3][..]),
                ("each", &[1, 8][..]),
                ("late", &[0, 1][..]),
            ]
        );
        // Said with their stacks, to be looked at.
        let said = retention.to_string();
        assert!(
            said.contains(
                "held after the warm-up past one life, to be looked at: descriptors, [1, 3] \
                 open, of the kind file descriptor -- the last on \"/dev/null 14\" --, \
                 opened\n    cache\n"
            ),
            "{said}"
        );
        // The same lists after one life and after the warm-up: nothing
        // said; and no checkpoint, nothing to hold it to.
        let level = judged(
            &one_life,
            vec![listing(8, &[("each", 1), ("cache", 1), ("flight", 1)], 3)],
            &[],
        );
        assert_eq!(level.filled, [], "{level}");
        assert_eq!(judged(&one_life, Vec::new(), &[]).filled, []);
    }

    #[test]
    fn the_heap_s_slope_is_the_least_squares_line_through_the_checkpoints() {
        let retention = Retention {
            checkpoints: vec![
                at(4, 1000, 0, 0),
                at(8, 1400, 0, 0),
                at(16, 2200, 0, 0),
                at(32, 3800, 0, 0),
            ],
            kept: Vec::new(),
            grew: Vec::new(),
            filled: Vec::new(),
            spread: Vec::new(),
        };
        assert_eq!(retention.slope(), Some(100.0));
        // A line of one point, or of points at one place, has no slope.
        assert_eq!(least_squares(&[(1.0, 1.0)]), None);
        assert_eq!(least_squares(&[(2.0, 1.0), (2.0, 5.0)]), None);
        assert_eq!(least_squares(&[]), None);
    }

    #[test]
    fn a_verdict_says_its_table_its_slope_and_each_place_with_its_stack() {
        let frames: Vec<String> = (0..20).map(|frame| format!("frame {frame}")).collect();
        let retention = Retention {
            checkpoints: vec![at(1, 100, 5, 2), at(2, 164, 6, 3)],
            kept: vec![
                Kept::Memory(Site {
                    frames,
                    bytes: vec![64],
                    blocks: vec![1],
                }),
                Kept::Descriptors(Opening {
                    kind: "AF_UNIX socket".to_owned(),
                    on: "/run/wayland-1".to_owned(),
                    frames: vec!["accept4".to_owned()],
                    counts: vec![0, 1],
                }),
                Kept::Threads(vec![2, 3]),
            ],
            grew: Vec::new(),
            filled: Vec::new(),
            spread: Vec::new(),
        };
        let said = retention.to_string();
        // The checkpoints a table of atomos-output's, its columns named,
        // each as wide as its widest cell.
        let lines: Vec<&str> = said
            .lines()
            .map(|line| line.trim_end_matches(['\u{2502}', ' ']))
            .collect();
        assert!(
            lines[0].starts_with("\u{250c}\u{2500} Checkpoints "),
            "{said}"
        );
        assert_eq!(
            lines[1..4],
            [
                "\u{2502} Repetitions  Heap bytes  Heap blocks  Descriptors  Threads",
                "\u{2502} 1            100         0            5            2",
                "\u{2502} 2            164         0            6            3",
            ],
            "{said}"
        );
        assert!(lines[4].starts_with('\u{2514}'), "{said}");
        let head = [
            "the heap's slope: 64.0 bytes a repetition",
            "kept, grown in 1 of 1 rounds: [64] bytes in [1] blocks, allocated",
            "    frame 0",
        ]
        .join("\n");
        assert!(said.contains(&head), "{said}");
        // The stack as far as a person reads it.
        assert!(said.contains("    frame 15\n"), "{said}");
        assert!(!said.contains("frame 16"), "{said}");
        assert!(
            said.ends_with(
                "kept: descriptors, [0, 1] open, of the kind AF_UNIX socket -- the last on \
                 \"/run/wayland-1\" --, opened\n    accept4\n\
                 kept: threads, grown at every count, [2, 3]\n"
            ),
            "{said}"
        );
        let nothing = Retention {
            checkpoints: vec![at(1, 100, 5, 2)],
            kept: Vec::new(),
            grew: Vec::new(),
            filled: Vec::new(),
            spread: Vec::new(),
        };
        assert!(
            nothing
                .to_string()
                .ends_with("the heap's slope: none, of one checkpoint\nkept: nothing\n")
        );
        // A place grown in fewer than half of the rounds, said with their
        // count and not judged; and a heap that grew with no place kept:
        // the places that grew most, named to be looked at.
        let spread = Retention {
            checkpoints: vec![at(1, 100, 5, 2), at(2, 108, 5, 2)],
            kept: Vec::new(),
            grew: vec![Site {
                frames: vec!["mark".to_owned()],
                bytes: vec![0, 104, 0, -104],
                blocks: vec![0, 1, 0, -1],
            }],
            filled: Vec::new(),
            spread: vec![Site {
                frames: vec!["spread".to_owned()],
                bytes: vec![0, 8, 0],
                blocks: vec![0, 1, 0],
            }],
        };
        assert!(
            spread.to_string().ends_with(
                "the heap's slope: 8.0 bytes a repetition\n\
                 not judged, grown in 1 of 4 rounds: [0, 104, 0, -104] bytes in [0, 1, 0, -1] \
                 blocks, allocated\n    mark\n\
                 the heap grew in every round and no place of it is kept: to be looked at, \
                 the places that grew most\n\
                 spread, grown in 1 of 3 rounds: [0, 8, 0] bytes in [0, 1, 0] blocks, \
                 allocated\n    spread\n\
                 kept: nothing\n"
            ),
            "{spread}"
        );
    }

    /// A writer that takes `left` bytes, and refuses what would pass them.
    struct GivingOut {
        left: usize,
        written: String,
    }

    impl std::fmt::Write for GivingOut {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            self.left = self.left.checked_sub(text.len()).ok_or(std::fmt::Error)?;
            self.written.push_str(text);
            Ok(())
        }
    }

    #[test]
    fn a_verdict_a_writer_gives_out_on_is_cut_off_where_it_gave_out() {
        use std::fmt::Write as _;
        let retention = Retention {
            checkpoints: vec![at(1, 100, 5, 2), at(2, 164, 6, 3)],
            kept: vec![
                Kept::Memory(Site {
                    frames: vec!["frame".to_owned()],
                    bytes: vec![64],
                    blocks: vec![1],
                }),
                Kept::Descriptors(Opening {
                    kind: "AF_UNIX socket".to_owned(),
                    on: "/run/wayland-1".to_owned(),
                    frames: vec!["accept4".to_owned()],
                    counts: vec![0, 1],
                }),
                Kept::Threads(vec![2, 3]),
            ],
            grew: vec![Site {
                frames: vec!["mark".to_owned()],
                bytes: vec![0, 104, 0],
                blocks: vec![0, 1, 0],
            }],
            filled: Vec::new(),
            spread: vec![Site {
                frames: vec!["spread".to_owned()],
                bytes: vec![0, 8, 0],
                blocks: vec![0, 1, 0],
            }],
        };
        let whole = retention.to_string();
        // Every length short of the whole: the refusal is said, and what was
        // written is the verdict's beginning.
        for left in 0..whole.len() {
            let mut writer = GivingOut {
                left,
                written: String::new(),
            };
            assert_eq!(
                write!(writer, "{retention}"),
                Err(std::fmt::Error),
                "{left}"
            );
            assert!(whole.starts_with(&writer.written), "{left}");
        }
        let mut writer = GivingOut {
            left: whole.len(),
            written: String::new(),
        };
        assert_eq!(write!(writer, "{retention}"), Ok(()));
        assert_eq!(writer.written, whole);
    }

    #[test]
    fn a_vgdb_that_cannot_be_run_is_said_with_the_process_and_the_question() {
        let memcheck = Memcheck::new().expect("its directory");
        for question in [Question::Search { full: false }, Question::Descriptors] {
            let asked = memcheck.answered("/nonexistent/vgdb", 7, question, descriptors::read);
            assert!(
                matches!(asked, Err(Error::Asked { pid: 7, question: asked, .. }) if asked == question),
                "{asked:?}"
            );
        }
    }

    #[test]
    fn each_question_is_told_vgdb_in_memcheck_s_words() {
        assert_eq!(
            Question::Search { full: true }.words(),
            ["leak_check", "full", "reachable", "changed"]
        );
        assert_eq!(
            Question::Search { full: false }.words(),
            ["leak_check", "summary", "reachable", "changed"]
        );
        assert_eq!(Question::Descriptors.words(), ["v.info", "open_fds"]);
    }

    #[test]
    fn memcheck_is_told_in_a_namespace_of_the_test_s_own_its_options_its_log_and_its_pipes() {
        let memcheck = Memcheck::new().expect("its directory");
        let words: Vec<String> = memcheck
            .words("/usr/bin/true")
            .iter()
            .map(|word| word.to_string_lossy().into_owned())
            .collect();
        let directory = memcheck.directory.path().display().to_string();
        assert_eq!(
            words,
            [
                "--user".to_owned(),
                "--map-current-user".to_owned(),
                "--".to_owned(),
                "/usr/bin/valgrind".to_owned(),
                "--tool=memcheck".to_owned(),
                "--command-line-only=yes".to_owned(),
                "--track-fds=yes".to_owned(),
                "--leak-check=no".to_owned(),
                "--undef-value-errors=no".to_owned(),
                "--keep-stacktraces=alloc".to_owned(),
                "--vgdb=yes".to_owned(),
                "--num-callers=40".to_owned(),
                format!("--log-file={directory}/memcheck.log"),
                format!("--vgdb-prefix={directory}/vgdb"),
                "/usr/bin/true".to_owned(),
            ]
        );
        let command = memcheck.command("/usr/bin/true");
        assert_eq!(command.get_program(), "/usr/bin/unshare");
        assert_eq!(command.get_args().count(), words.len());
        assert!(
            command
                .get_envs()
                .any(|(key, value)| key == "DEBUGINFOD_URLS" && value.is_none()),
            "the symbol servers removed"
        );
        // Nothing said yet: no log.
        assert_eq!(memcheck.said(), "");
    }

    /// What `vgdb` answered: its exit `code`, and what it said on each
    /// stream.
    fn answered(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn vgdb_s_answer_is_what_it_said_read_a_refusal_with_memcheck_s_log_or_none() {
        let search = Question::Search { full: true };
        let census = answer_of(
            7,
            search,
            &answered(0, SUMMARY, "sending command"),
            "",
            read,
        )
        .expect("a search");
        assert_eq!(census.blocks.change, 4);
        let listed = answer_of(
            7,
            Question::Descriptors,
            &answered(
                0,
                "==7== FILE DESCRIPTORS: 4 open (3 std) .\nOpen file descriptor 3: /dev/null\n",
                "sending command",
            ),
            "",
            descriptors::read,
        )
        .expect("a list");
        assert_eq!(listed.len(), 1);
        // vgdb that found no program under memcheck: what it said on both
        // streams, and what memcheck logged.
        let refused = answer_of(
            7,
            Question::Descriptors,
            &answered(1, "", "vgdb error: no FIFO found matching pid 7\n"),
            "==7== Memcheck, a memory error detector\n",
            descriptors::read,
        );
        let Err(Error::Refused {
            pid,
            question,
            status,
            said,
            log,
        }) = refused
        else {
            panic!("{refused:?}");
        };
        assert_eq!(pid, 7);
        assert_eq!(question, Question::Descriptors);
        assert_eq!(status.code(), Some(1));
        assert_eq!(said, "vgdb error: no FIFO found matching pid 7\n");
        assert_eq!(log, "==7== Memcheck, a memory error detector\n");
        // A tool that knows no leak search answers, but with none; one
        // started without following descriptors answers with no list.
        let unread = answer_of(
            7,
            search,
            &answered(0, "command 'leak_check' not recognised\n", ""),
            "",
            read,
        );
        assert!(
            matches!(
                unread,
                Err(Error::Unread {
                    pid: 7,
                    question: Question::Search { full: true },
                    source: Unread::Unsummed
                })
            ),
            "{unread:?}"
        );
        let untracked = answer_of(
            7,
            Question::Descriptors,
            &answered(
                0,
                "Valgrind must be started with --track-fds=[yes|all] to show open fds\n",
                "",
            ),
            "",
            descriptors::read,
        );
        assert!(
            matches!(
                untracked,
                Err(Error::Unread {
                    question: Question::Descriptors,
                    source: Unread::Headless,
                    ..
                })
            ),
            "{untracked:?}"
        );
    }

    #[test]
    fn a_process_the_kernel_lists_no_threads_of_is_said_uncounted() {
        // Process 0 is none: the kernel lists no threads of it.
        let memcheck = Memcheck::new().expect("its directory");
        let uncounted = memcheck.checkpoint(0, 1, false);
        assert!(
            matches!(uncounted, Err(Error::Threads { pid: 0, .. })),
            "{uncounted:?}"
        );
    }

    #[test]
    fn every_failure_says_what_failed_and_of_which_process() {
        let gone = || std::io::Error::from(std::io::ErrorKind::NotFound);
        let said: Vec<String> = [
            Error::Directory(gone()),
            Error::Asked {
                pid: 7,
                question: Question::Search { full: false },
                source: Box::new(run::Error::NotStarted {
                    ran: "vgdb".to_owned(),
                    source: gone(),
                }),
            },
            Error::Refused {
                pid: 7,
                question: Question::Search { full: true },
                status: ExitStatus::from_raw(1 << 8),
                said: "no FIFO".to_owned(),
                log: "==7== Memcheck".to_owned(),
            },
            Error::Unread {
                pid: 7,
                question: Question::Search { full: true },
                source: Unread::Unsummed,
            },
            Error::Asked {
                pid: 7,
                question: Question::Descriptors,
                source: Box::new(run::Error::NotStarted {
                    ran: "vgdb".to_owned(),
                    source: gone(),
                }),
            },
            Error::Unread {
                pid: 7,
                question: Question::Descriptors,
                source: Unread::Headless,
            },
            Error::Threads {
                pid: 7,
                source: gone(),
            },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            said,
            [
                "memcheck's directory could not be made",
                "vgdb could not ask process 7 for a leak search",
                "vgdb asked process 7 for a leak search and ended exit status: 1: no FIFO; \
                 memcheck's log: ==7== Memcheck",
                "what process 7 answered for a leak search could not be read",
                "vgdb could not ask process 7 for its open descriptors",
                "what process 7 answered for its open descriptors could not be read",
                "process 7's threads could not be counted",
            ]
        );
        let unread: Vec<String> = [
            Unread::Record {
                line: 2,
                text: "8 bytes".to_owned(),
            },
            Unread::Summary {
                line: 3,
                text: "lost".to_owned(),
            },
            Unread::Unsummed,
            Unread::Descriptor {
                line: 4,
                text: "Open 5".to_owned(),
            },
            Unread::Head {
                line: 1,
                text: "FILE DESCRIPTORS: many".to_owned(),
            },
            Unread::Headless,
            Unread::Miscounted { said: 3, listed: 2 },
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            unread,
            [
                "line 2: \"8 bytes\" is no loss record of a search that counts changes",
                "line 3: \"lost\" is no line of a leak summary that counts changes",
                "the text has no leak summary: memcheck ends every leak search with one",
                "line 4: \"Open 5\" is no open descriptor memcheck lists",
                "line 1: \"FILE DESCRIPTORS: many\" is no head of a list of open descriptors",
                "the text has no head of a list of open descriptors: memcheck begins every one so",
                "the list's head says 3 descriptors past the standard three, and it lists 2",
            ]
        );
    }
}
