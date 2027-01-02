// SPDX-License-Identifier: Apache-2.0

//! Every program of every step run side by side (decision 0144, point 3),
//! the slowest first, as many at once as the machine has cores for.
//!
//! **The order.** The slowest first by the machine's history -- the median
//! of each program's last [`kept::MEDIAN_OF`] passing times there in the tier, in
//! any tree -- one never timed before all of them; the order cargo started
//! them in among equals. A first answer's run ([`crate::first_answer`])
//! starts them the nearest to its change first instead, the slowest first
//! among equals ([`Order::Nearest`]), and ends at its first program that
//! ended red: every other asked to end as a signal asks it, its output
//! followed by [`CUT_AT_RED`], and none started after it
//! ([`Setting::ends_at_red`]).
//!
//! **The admission.** Each program needs the most cores it kept busy in
//! those runs (its processes' processor time over its wall time, as
//! `wait4(2)` counts it), its share of the machine where it never passed
//! ([`shared_out`]), and such a program starts once the one never measured
//! started before it has settled ([`settled`]). The next that fits starts
//! where the next in order does not, while the cores the running programs
//! need -- or else the threads the whole machine ran or waited for in the
//! last half second, where those were more -- leave room for it, and while
//! fewer than `jobs` run; one always runs ([`admitted`]).
//! Where the run's jobserver is the runner's, each starts too only once
//! the runner holds its tokens for it, the one admission pool every test
//! job's programs and every cargo of the run share ([`super::pool`]). So
//! the programs never ask more of the machine than it has, as `make -l`
//! keeps a build, and no test -- a window's least of all -- waits long for
//! a core. The machine's load is looked at on a clock, every [`TICK`] --
//! the kernel says no event when it changes -- and the deadlines and a
//! noted signal at each look. A program's end is an event, which a thread
//! of its own waits for (`waitid(2)`) and hands on at once.
//!
//! **The deadline.** Each program to its own, from its own start: the
//! CI's rule over its runs in the tree's history; where it never ran there,
//! half an hour, or three times the most its passing runs kept elsewhere
//! took where that is more -- in the machine's history, every tree's and
//! tier's, and in the tree's own of other tiers and of the other machines
//! beside it (`other_machines`) -- and never past its step's
//! ([`Measured::deadline`], roadmap M0.465): a machine new or without its
//! history cuts no program the tree measured longer. Past it, its group is asked to
//! end and ended a [`atomos_syscall_process::supervision::GRACE`] later, and it counts as hung.
//! Before that first signal, what each of its processes and threads was
//! doing and the last lines it had said are read ([`crate::stacks`]), and
//! kept after its output in its step's `.ran`; the grace counts from after.
//! The machine's history orders and admits; only the tree's shortens a
//! deadline, which another tree's runs of a program of the same name -- a
//! test split, or hung, on another branch -- never do: they only lengthen
//! the half hour of a program the tree never ran.
//!
//! **What it writes.** For each step, `<results>/<step>.ran` -- what each
//! program said, in the order cargo started them, after the line cargo
//! writes before each, `Running <program>`, and after one that failed the
//! line cargo writes, `error: test failed`, naming it -- and
//! `<results>/<step>.done`: how the step came out (`ok`, `failed`, `hung`,
//! or `ended` where a signal to the run cut it short), the seconds its
//! programs took together, the seconds of the slowest, how many programs it
//! has, the deadline it passed (its step's where none did), the seconds the
//! program it names had run -- to its deadline, or to the signal -- how many
//! of its programs never started, and the log of the first program that ran
//! past its deadline, or else of the one a signal cut short that had run
//! longest ([`cut_short_longest`]); `-` for the seconds and the log where
//! none did; and, on a second line where a program ran past its deadline,
//! what that deadline was drawn from ([`Basis`]), which the step's
//! `DEADLINE` line says. Then each program's time and cores are kept in
//! both histories ([`super::kept`]) -- never of one cut short or not
//! started, and none of a first answer's run, which reads the histories and
//! writes neither ([`Setting::kept_with`]). A history that cannot be
//! written is said and fails nothing: times are kept for the order and the
//! deadlines, and are no test.
//!
//! **A signal** -- `SIGINT`, `SIGTERM`, `SIGHUP` -- asks every program's
//! group to end, ends each left [`ENDED_GRACE`] later, waits as long again
//! and no longer, writes the steps' files with what was said, and the run
//! ends with 128 and the signal's number -- also where the signal came
//! while the files were written.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{
    Pid, Signal, WaitId, WaitIdOptions, note_signals, noted_signal, waitid,
};
use atomos_syscall_process::supervision::{Exit, Started};

use super::bound::{MachineBound, Network};
use super::forking::{self, Forking, Sharing};
use super::kept::{self, Measured};
use super::network;
use super::pool::{self, Admission};
use super::recorded::{self, Recorded};
use super::stage::NOT_STARTED;
use crate::deadline::{Basis, Bounds, Deadline, Timed};
use crate::process::Program;
use crate::stacks;

/// How often the machine's load is looked at.
pub const TICK: Duration = Duration::from_millis(50);

/// How far back the looks reach that the room is the least of: the last
/// half second's, however often a program's end brought a look sooner.
pub const ROOM: Duration = Duration::from_millis(500);

/// How long the programs a signal ended are waited for before they are
/// killed, and after: well within the minute `ci/legacy.sh`'s timeout
/// gives the runner after it signalled it, so that the steps' files are
/// written before.
pub const ENDED_GRACE: Duration = Duration::from_secs(10);

/// What a program that ran past its deadline, or was ended by a signal,
/// and a step with one past its deadline, come out as.
const HUNG: &str = "hung";

/// What a step comes out as whose programs a signal to the whole run
/// ended, or did not let start, before any ran past its deadline.
const ENDED: &str = "ended";

/// The line after the output of a program a run that ends at a red cut
/// short as it ended there: what it said is none of its own end, and a
/// first answer judges none of it ([`crate::first_answer::finished`]).
pub const CUT_AT_RED: &str = "(cut short: the run ended at a red first)";

/// What a run is given.
#[derive(Debug, Clone)]
pub struct Setting {
    /// How many programs run at once, at most.
    pub jobs: usize,
    /// The least deadline.
    pub floor: Duration,
    /// The most a hang raises a deadline to, and the bound of a program
    /// the tree never ran in the tier: half an hour for a test step.
    pub ceiling: Duration,
    /// The machine's history: the order and the needs.
    pub history: PathBuf,
    /// The tree's history: the deadlines. Its histories of other machines
    /// lie beside its directory (`other_machines`).
    pub times: PathBuf,
    /// The tier the times are read and kept under.
    pub tier: String,
    /// The commit the programs' times are kept with in both histories; none
    /// where the run keeps none -- a first answer's, which reads the
    /// histories and writes neither, so that it never moves a stage's order
    /// or a deadline that decides a verdict.
    pub kept_with: Option<String>,
    /// Where the steps' files are written.
    pub results: PathBuf,
    /// The driver's own program, the namespace's stage.
    pub driver: PathBuf,
    /// What needs the machine's network.
    pub bound: MachineBound,
    /// The order the programs start in.
    pub order: Order,
    /// Whether the first program that fails ends the run: every other
    /// program asked to end, and none started after it -- a first answer's
    /// run ([`crate::first_answer`]), which wants the first red and not
    /// every red. A stage's run runs every program to its end.
    pub ends_at_red: bool,
    /// The tests that start a process, each run alone.
    pub forking: Forking,
}

/// The order a run's programs start in, as far as the machine has room for
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Order {
    /// The slowest first ([`ordered`]): the stages' order, in which the
    /// whole step ends soonest.
    Slowest,
    /// The nearest to a change first, by each program's package's distance
    /// from it -- a package the map does not name after every one it names
    /// -- and the slowest first among equals ([`nearest_first`]): a first
    /// answer's order, in which the tests of the crates a change edited
    /// answer before their dependents'.
    Nearest(BTreeMap<String, usize>),
}

/// A step, as the runner's standard input names it: its number, its
/// deadline, its recording and its network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepLine {
    /// Its number, which its files are named by.
    pub number: String,
    /// Its deadline, a program's where it never ran.
    pub deadline: Duration,
    /// Its recording.
    pub recorded: PathBuf,
    /// Its network: each program's own, or the machine's.
    pub network: Network,
}

atomos_error::error! {
    /// Why the steps could not be read or run.
    #[derive(Debug)]
    pub enum Error {
        /// A line names no step.
        #[error("{line:?} names no step: <number> <deadline in seconds> <recording> [own|machine]")]
        Step {
            /// The line.
            line: String,
        },
        /// A recording could not be read.
        #[error(transparent)]
        Recorded(#[from] recorded::Error),
        /// A step's files could not be written.
        #[error("{} could not be written", path.display())]
        Written {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The run's signals could not be noted.
        #[error("the run's signals could not be noted")]
        Signals(#[source] Errno),
        /// No thread could be started to wait for a program's end.
        #[error("no thread could be started to wait for a program's end")]
        Watched(#[source] std::io::Error),
        /// A program's end could not be asked of the kernel.
        #[error("a program's end could not be asked of the kernel")]
        Waited(#[source] std::io::Error),
        /// The run's jobserver could not be drawn on.
        #[error(transparent)]
        Pool(#[from] pool::Error),
    }
}

/// The steps `text` names, a line each: `<number> <deadline> <recording>
/// [own|machine]`, tab-separated; a blank line passed over.
///
/// # Errors
///
/// [`Error::Step`] for a line that names no step.
pub fn steps(text: &str) -> Result<Vec<StepLine>, Error> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let refused = || Error::Step {
                line: line.to_owned(),
            };
            let fields: Vec<&str> = line.split('\t').collect();
            let (number, deadline, recorded, network) = match fields[..] {
                [number, deadline, recorded] => (number, deadline, recorded, "own"),
                [number, deadline, recorded, network] => (number, deadline, recorded, network),
                _ => return Err(refused()),
            };
            Ok(StepLine {
                number: number.to_owned(),
                deadline: deadline
                    .parse::<f64>()
                    .ok()
                    .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
                    .ok_or_else(refused)?,
                recorded: PathBuf::from(recorded),
                network: Network::of(network).ok_or_else(refused)?,
            })
        })
        .collect()
}

/// A program waiting to start, as the admission weighs it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pending {
    /// The cores it needs.
    pub need: f64,
    /// Whether its need is known before it starts, so that it starts
    /// without waiting for the one never measured before it to settle:
    /// the machine's history has a passing run of it, or it is a test run
    /// alone (`--test-threads 1`), whose threads are one test's, needing
    /// what its program was measured at -- its share where that never
    /// passed either (decision 0144, point 3, amended 2026-12-28).
    pub known: bool,
}

/// The cores each of `jobs` programs at once is given of `cores`, whole,
/// one at the least: what a program the machine never measured needs. It
/// needed the whole machine before, and a machine that had measured none of
/// a step's programs -- a new build VM, a lane's own user on one, a history
/// lost -- ran them one at a time in cargo's order: coverage's 841
/// programs, whose median times add up to 2,443 s, past the half hour of a
/// step never measured, and the step's bound named the program the order
/// had come to as though it hung (measurement 0133, addendum of
/// 2026-12-23). Given its share, and started once the one before it
/// settled ([`settled`]), the first run is side by side, the machine's
/// runnable threads holding the room, and it measures what it needs.
#[must_use]
pub fn shared_out(cores: usize, jobs: usize) -> usize {
    cores.checked_div(jobs).unwrap_or(cores).max(1)
}

/// Whether the program never measured that was started last has settled:
/// run for `ran`, none where it has ended or none was started, as long as
/// the machine's runnable threads are looked at ([`ROOM`]), so that its own
/// threads are among them. Such a program's need is a share, not a
/// measure: started in one moment, sixteen of them would ask the machine
/// for what their threads, come a moment later, need whole, as a fixed
/// number of programs at once did (decision 0144, "Why not"); one at a
/// time, the room the machine has left decides the next.
#[must_use]
pub fn settled(ran: Option<Duration>) -> bool {
    ran.is_none_or(|ran| ran >= ROOM)
}

/// Of the programs a signal to the run cut short, each with how long it had
/// run when the signal came, the one that had run longest -- the first of
/// equals -- none where none had started: where a program hangs, it is
/// that one. A program that had run a few seconds was where the order of
/// the programs had come to, as the first of them in cargo's order was,
/// which a step's bound named as though it hung (the wake program's in the
/// coverage of 2026-12-22).
#[must_use]
pub fn cut_short_longest(cut: &[(usize, Duration)]) -> Option<(usize, Duration)> {
    cut.iter()
        .fold(None, |longest, &(index, ran)| match longest {
            Some((_, most)) if most >= ran => longest,
            _ => Some((index, ran)),
        })
}

/// Which of `pending`, the programs waiting in order, start now, in the
/// order they start: while fewer than `jobs` run, the first that fits the
/// room -- the `cores` less what the `running` programs need, or the most
/// threads `samples` saw, where that was more -- and the first of all where
/// none runs. One never measured fits only where the one never measured
/// started before it has `settled`, and once one is taken, the next waits
/// for it to settle.
#[must_use]
pub fn admitted(
    pending: &[Pending],
    running: &[f64],
    samples: &[usize],
    cores: f64,
    jobs: usize,
    settled: bool,
) -> Vec<usize> {
    let busy = samples.iter().max().map_or(0.0, |most| counted(*most));
    let mut free = cores - running.iter().sum::<f64>().max(busy);
    let mut count = running.len();
    let mut ready = settled;
    let mut taken: Vec<usize> = Vec::new();
    while count < jobs {
        let mut waiting = (0..pending.len()).filter(|index| !taken.contains(index));
        let fits = waiting
            .clone()
            .find(|index| pending[*index].need <= free && (pending[*index].known || ready));
        let Some(next) = fits.or_else(|| waiting.next().filter(|_| count == 0)) else {
            break;
        };
        taken.push(next);
        count += 1;
        free -= pending[next].need;
        ready &= pending[next].known;
    }
    taken
}

/// `count` as a number of cores.
fn counted(count: usize) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}

/// The order the programs of `medians` -- each one's median time, none
/// where it never passed -- start in: the slowest first, one never timed
/// before all of them, the order cargo started them in among equals.
#[must_use]
pub fn ordered(medians: &[Option<f64>]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..medians.len()).collect();
    // A program never timed ranks as the slowest; the sort is stable.
    let rank = |index: usize| medians[index].unwrap_or(f64::INFINITY);
    order.sort_by(|left, right| rank(*right).total_cmp(&rank(*left)));
    order
}

/// The order the programs of `distances` -- each one's distance from the
/// change -- and `medians` start in: the nearest first, and among equals
/// the order of [`ordered`], the slowest first.
#[must_use]
pub fn nearest_first(distances: &[usize], medians: &[Option<f64>]) -> Vec<usize> {
    let mut order = ordered(medians);
    // A stable sort: the slowest first stays among equals.
    order.sort_by_key(|index| distances.get(*index).copied().unwrap_or(usize::MAX));
    order
}

/// How many threads of the whole machine run or wait for a core now: the
/// kernel's `procs_running`, the runner's own left out ([`runnable`]).
#[must_use]
pub fn runnable_now() -> usize {
    std::fs::read_to_string("/proc/stat").map_or(0, |stat| runnable(&stat))
}

/// The threads that run or wait for a core as `stat`, the kernel's
/// `/proc/stat`, counts them in `procs_running`, the runner's own left
/// out; none where it does not.
#[must_use]
pub fn runnable(stat: &str) -> usize {
    stat.lines()
        .find_map(|line| line.strip_prefix("procs_running "))
        .and_then(|count| count.trim().parse::<usize>().ok())
        .map_or(0, |count| count.saturating_sub(1))
}

/// Whether `file` is one a program can be started from: a file some user
/// may run. What the kernel refuses beyond that -- a file system mounted
/// `noexec`, no program the kernel knows -- the namespace's stages say.
fn runnable_file(file: &Path) -> bool {
    std::fs::metadata(file)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

/// How a program ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// With this status: its code -- the stage's, which is the program's
    /// own, 128 and the signal's number where a signal ended the program,
    /// and 125 where it passed and left a process running
    /// ([`super::stage`]) -- or minus the signal that ended the stage
    /// itself.
    Exited(i32),
    /// Past its deadline, or ended with the run.
    Hung,
}

/// Where a program is.
#[derive(Debug)]
enum State {
    /// Not started yet.
    Waiting,
    /// Running, since then.
    Running(Box<Started>, Instant),
    /// Ended, after so long, its processes having kept so many cores busy.
    Ended {
        status: Status,
        took: Duration,
        cores: f64,
        /// Whether a process of it ran: none where it was refused, or could
        /// not be started.
        spawned: bool,
        /// Whether a signal to the run ended it, not its own deadline.
        cut_short: bool,
        /// When its deadline ended it.
        late: Option<Instant>,
        /// How long it had run when its deadline or the run's signal came,
        /// or else when it ended.
        ran: Duration,
    },
}

/// What a step's file of its programs' events is named by, after its
/// number: a line of JSON each program, [`ProgramEvent`], which the tests
/// job hands the run for its events (archreview-r76 R76-10).
pub const PROGRAM_EVENTS: &str = ".programs.jsonl";

/// One line of a run's events: a test program of a step, as it ran -- its
/// file, its crate, the target cargo built it from, the tests its harness
/// counted (none where no harness said a count), how it ended, how long it
/// ran and how much of the processor its processes spent.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ProgramEvent {
    /// Always `program`.
    pub event: String,
    /// Its file's name.
    pub program: String,
    /// Its crate, as cargo named it to the program (`CARGO_PKG_NAME`).
    #[serde(rename = "crate")]
    pub krate: String,
    /// The target cargo built it from, `<lib|bin|test>/<name>`, where
    /// cargo's messages said it.
    pub target: Option<String>,
    /// The tests it ran, passed and failed, as its harness's summaries
    /// count them; none where no summary was said.
    pub tests: Option<u64>,
    /// `ok`, `failed`, `hung` (its deadline ended it), `ended` (the run's
    /// signal ended it) or `unstarted`.
    pub outcome: String,
    /// The seconds it ran.
    pub seconds: f64,
    /// The seconds of the processor its processes spent.
    pub processor: f64,
}

impl ProgramEvent {
    /// The event of `program`, as it stands at the step's end.
    fn of(program: &Planned) -> Self {
        let file = Path::new(&program.recorded.program)
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let (outcome, seconds, processor) = match program.state {
            State::Ended {
                status,
                took,
                cores,
                cut_short,
                late,
                spawned,
                ..
            } => (
                match (status, spawned, late, cut_short) {
                    (_, false, _, _) => "unstarted",
                    (_, _, Some(_), _) => "hung",
                    (_, _, _, true) => "ended",
                    (Status::Exited(0), ..) => "ok",
                    _ => "failed",
                },
                took.as_secs_f64(),
                cores * took.as_secs_f64(),
            ),
            State::Waiting | State::Running(..) => ("unstarted", 0.0, 0.0),
        };
        Self {
            event: "program".to_owned(),
            program: file,
            krate: program
                .recorded
                .environment
                .get("CARGO_PKG_NAME")
                .cloned()
                .unwrap_or_default(),
            target: program.recorded.target.as_ref().map(ToString::to_string),
            tests: counted_tests(&std::fs::read_to_string(&program.log).unwrap_or_default()),
            outcome: outcome.to_owned(),
            seconds,
            processor,
        }
    }
}

/// The tests a program's `log` says it ran: the passed and the failed of
/// every summary libtest wrote (`test result: ok. 3 passed; 1 failed;
/// ...`), none where it wrote none.
#[must_use]
pub fn counted_tests(log: &str) -> Option<u64> {
    let mut counted = None;
    for line in log.lines() {
        let Some(summary) = line.trim_start().strip_prefix("test result: ") else {
            continue;
        };
        // Each part `<count> <word>`, the first after the result's word.
        let of = |word: &str| {
            summary
                .split(';')
                .find_map(|part| {
                    let mut words = part.split_whitespace().rev();
                    let (name, count) = (words.next()?, words.next()?);
                    (name == word).then(|| count.parse::<u64>().ok()).flatten()
                })
                .unwrap_or(0)
        };
        counted = Some(counted.unwrap_or(0) + of("passed") + of("failed"));
    }
    counted
}

/// One program of a step.
#[derive(Debug)]
struct Planned {
    step: usize,
    recorded: Recorded,
    arguments: Vec<String>,
    network: Network,
    /// Whether its tests share its process.
    sharing: Sharing,
    /// Why it is not started, where its program could not say its tests.
    unlisted: Option<String>,
    key: String,
    log: PathBuf,
    need: f64,
    /// Whether its need is known before it starts ([`Pending::known`]).
    known: bool,
    deadline: Deadline,
    /// What it was doing when its deadline cut it, read before the first
    /// signal ([`stacks::record`]): none where its deadline did not.
    record: Option<String>,
    state: State,
}

impl Planned {
    /// Started, or ended at once with why in its log where it could not
    /// be: a binary of its crate built again since it was recorded, or a
    /// program file that is none to run, keeps it from starting, as it
    /// kept Python's runner -- no stage of its is started, and no time of
    /// it kept.
    ///
    /// # Errors
    ///
    /// [`Error::Written`] where its log could not be written.
    fn start(&mut self, driver: &Path) -> Result<(), Error> {
        let written = |source| Error::Written {
            path: self.log.clone(),
            source,
        };
        let mut log = std::fs::File::create(&self.log).map_err(written)?;
        writeln!(log, "     Running {}", self.recorded.program).map_err(written)?;
        let replaced = self.recorded.replaced();
        let file = Path::new(&self.recorded.directory).join(&self.recorded.program);
        let refused = if let Some(why) = &self.unlisted {
            format!("not started: {why}")
        } else if !replaced.is_empty() {
            format!(
                "not started: {} was built again since cargo recorded it, by another step's build",
                replaced.join(", ")
            )
        } else if !runnable_file(&file) {
            format!(
                "the program could not be started {}: {} is no file this user may run",
                network::said(self.network),
                self.recorded.program
            )
        } else {
            let words = network::command(
                driver,
                Some(std::process::id()),
                self.network,
                None,
                &self.recorded.program,
                &self.arguments,
            );
            // The jobserver's variables name the run's pipe, whose tokens
            // the runner draws for the program: kept from it, with the
            // driver's word that a job draws on it. The runner's word on
            // the tests that start a process is handed in their place.
            let mut environment = self.recorded.environment.clone();
            environment.retain(|name, _| !pool::withheld(name));
            environment.insert(forking::VARIABLE.to_owned(), self.sharing.word().to_owned());
            let program = Program::new(&words[0])
                .args(&words[1..])
                .current_dir(&self.recorded.directory)
                .environment(&environment);
            match program.start(&log, None) {
                Ok(started) => {
                    self.state = State::Running(Box::new(started), Instant::now());
                    return Ok(());
                }
                Err(error) => format!(
                    "the program could not be started {}: {}",
                    network::said(self.network),
                    atomos_error::said(&error)
                ),
            }
        };
        writeln!(log, "{refused}").map_err(written)?;
        self.state = State::Ended {
            status: Status::Exited(i32::from(NOT_STARTED)),
            took: Duration::ZERO,
            cores: 0.0,
            spawned: false,
            cut_short: false,
            late: None,
            ran: Duration::ZERO,
        };
        Ok(())
    }

    /// Reaped, now that it has ended -- cut short by the run's signal, which
    /// came then, where `signalled`: its time, its cores and its status. One
    /// that is not running is left as it is.
    fn reaped(&mut self, signalled: Option<Instant>) {
        let cut_short = signalled.is_some();
        self.state = match std::mem::replace(&mut self.state, State::Waiting) {
            State::Running(mut started, began) => {
                let took = began.elapsed();
                let late = started.overran_at();
                // Asked to end -- past its deadline, or with the run -- what
                // it started may outlive it in its group, deaf to the end
                // asked of it: ended too, before it is reaped and its
                // group's ID is free. One that ended by itself is left its
                // own: a process of it that ends with it is never cut off
                // as it writes what it leaves, a profile of its coverage
                // among them.
                if late.is_some() || cut_short {
                    started.kill();
                }
                let exit = started.waited();
                let cores = started.processor().map_or(0.0, |processor| {
                    processor.as_secs_f64() / took.as_secs_f64().max(TICK.as_secs_f64())
                });
                let own = late.is_none() && !cut_short;
                let status = match exit {
                    Ok(Exit::Code(code)) if own => Status::Exited(code),
                    Ok(Exit::Signal(signal)) if own => Status::Exited(-signal),
                    // Past its deadline, ended with the run, or no end the
                    // kernel would say.
                    _ => Status::Hung,
                };
                State::Ended {
                    status,
                    took,
                    cores,
                    spawned: true,
                    cut_short: cut_short && late.is_none(),
                    late,
                    ran: late
                        .or(signalled)
                        .map_or(took, |when| when.saturating_duration_since(began)),
                }
            }
            other => other,
        };
    }

    /// Left to the kernel, which still holds it after the run's grace and
    /// its kill (a process in state D ends when the kernel lets go of it):
    /// never waited for, and so never reaped by a drop that would wait. It
    /// hung: past its deadline where it ran past it, and kept so, else cut
    /// short with the run, whose signal came `signalled`. One that is not
    /// running is left as it is.
    fn abandoned(&mut self, signalled: Instant) {
        self.state = match std::mem::replace(&mut self.state, State::Waiting) {
            State::Running(started, began) => {
                let late = started.overran_at();
                std::mem::forget(started);
                State::Ended {
                    status: Status::Hung,
                    took: began.elapsed(),
                    cores: 0.0,
                    spawned: true,
                    cut_short: late.is_none(),
                    late,
                    ran: late.unwrap_or(signalled).saturating_duration_since(began),
                }
            }
            other => other,
        };
    }

    /// Whether it runs.
    fn running(&self) -> bool {
        matches!(self.state, State::Running(..))
    }

    /// Whether it ended red: with a status other than 0 -- one that could
    /// not start among them -- or past its own deadline. One cut short by
    /// the run is none.
    fn red(&self) -> bool {
        match self.state {
            State::Ended {
                status: Status::Exited(code),
                ..
            } => code != 0,
            State::Ended { late, .. } => late.is_some(),
            State::Waiting | State::Running(..) => false,
        }
    }
}

/// Whether the run of `programs` ends before they all have: where
/// `setting` ends at a red, and one ended red.
fn ends(setting: &Setting, programs: &[Planned]) -> bool {
    setting.ends_at_red && programs.iter().any(Planned::red)
}

/// A thread that waits for the end of the program whose ID is `pid`
/// without reaping it, and says so on `ended` with `index` -- at once where
/// it has no ID to wait on, and the standard library's wait reaps it.
///
/// # Errors
///
/// Where no thread could be started.
fn watched(pid: Option<Pid>, index: usize, ended: &mpsc::Sender<usize>) -> Result<(), Error> {
    let ended = ended.clone();
    std::thread::Builder::new()
        .spawn(move || {
            // A signal the runner notes restarts the wait (`SA_RESTART`).
            let _ = pid.map(|pid| {
                waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
                )
            });
            let _ = ended.send(index);
        })
        .map(drop)
        .map_err(Error::Watched)
}

/// Every program of `steps`, run as the module says with `setting`, each
/// admitted by `admission`, from the run's jobserver too where the runner
/// draws on it ([`Admission`]);
/// the run's status: 0 where every program ran, 128 and the signal's
/// number where one ended the run.
///
/// # Errors
///
/// Where a recording cannot be read, the run's signals cannot be noted
/// or its programs supervised, a step's files cannot be written, or the
/// jobserver cannot be read or written. A history is never the run's
/// error: one that cannot be read or kept is said, through `output`.
pub fn run(
    setting: &Setting,
    steps: &[StepLine],
    admission: &mut Admission,
    output: &atomos_output::Output,
) -> Result<u8, Error> {
    // A history that cannot be read is said, and read as none: times order
    // and bound the programs, and are no test.
    let read = |path: &Path| {
        kept::read(path).unwrap_or_else(|error| {
            output.error(&format!(
                "programs: the programs' times could not be read: {}",
                atomos_error::said(&error)
            ));
            String::new()
        })
    };
    let machine = read(&setting.history);
    let tree = read(&setting.times);
    let others: Vec<String> = other_machines(&setting.times, &|said| output.error(&said))
        .iter()
        .map(|path| read(path))
        .collect();
    let known = kept::measured(&machine, &setting.tier);
    let own = kept::measured(&tree, &setting.tier);
    let histories: Vec<&str> = [machine.as_str(), tree.as_str()]
        .into_iter()
        .chain(others.iter().map(String::as_str))
        .collect();
    let elsewhere = kept::elsewhere(&histories);
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let share = counted(shared_out(cores, setting.jobs));
    let cores = counted(cores);
    let mut programs = planned(setting, steps, (&known, &elsewhere), &own, share, output)?;
    // Noted from here on, once the programs are planned: a signal before
    // ends the runner as it would end any program, before it started one.
    note_signals(&[Signal::INT, Signal::TERM, Signal::HUP]).map_err(Error::Signals)?;
    let medians: Vec<Option<f64>> = programs
        .iter()
        .map(|program| known.get(&program.key).and_then(Measured::median))
        .collect();
    let order = match &setting.order {
        Order::Slowest => ordered(&medians),
        Order::Nearest(distances) => {
            let distances: Vec<usize> = programs
                .iter()
                .map(|program| {
                    program
                        .recorded
                        .package()
                        .and_then(|package| distances.get(package))
                        .copied()
                        .unwrap_or(usize::MAX)
                })
                .collect();
            nearest_first(&distances, &medians)
        }
    };
    let signal = supervised(setting, &mut programs, order, cores, admission)?;
    let at_red = setting.ends_at_red && signal.is_none();
    for (number, step) in steps.iter().enumerate() {
        written(
            &setting.results,
            (step, at_red),
            programs.iter().filter(|program| program.step == number),
        )?;
    }
    for unkept in kept_times(setting, &programs) {
        output.error(&unkept);
    }
    // A signal that came while the files were written ends the run as
    // one before them would have.
    Ok(signal.or_else(noted_signal).map_or(0, |signal| {
        u8::try_from(128 + signal.as_raw()).unwrap_or(u8::MAX)
    }))
}

/// The tree's histories of the other machines it was gated on, beside its
/// own, `times` -- `<tree>/target/test-times/<machine>/programs.tsv`: the
/// file of `times`'s name in each other directory beside `times`'s, in the
/// order of their names. None where `times` has no such directory, or the
/// directory none beside it; none, said on `say`, where the directory of
/// the machines' directories cannot be listed: times are no test.
fn other_machines(times: &Path, say: &dyn Fn(String)) -> Vec<PathBuf> {
    let (Some(own), Some(name)) = (times.parent(), times.file_name()) else {
        return Vec::new();
    };
    let Some(machines) = own
        .parent()
        .filter(|machines| !machines.as_os_str().is_empty())
    else {
        return Vec::new();
    };
    let listed = std::fs::read_dir(machines).and_then(|entries| {
        entries
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<PathBuf>>>()
    });
    let directories = match listed {
        Ok(directories) => directories,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            say(format!(
                "programs: the tree's histories of other machines in {} could not be listed: {}",
                machines.display(),
                atomos_error::said(&error)
            ));
            Vec::new()
        }
    };
    let mut others: Vec<PathBuf> = directories
        .into_iter()
        .filter(|directory| directory != own)
        .map(|directory| directory.join(name))
        .filter(|history| history.is_file())
        .collect();
    others.sort();
    others
}

/// The programs of `steps`, each run of each recorded program as
/// `setting`'s lists say, with its need by `known`, the machine's history
/// -- `share` where it never passed there; a test run alone that it never
/// passed needs what its program was measured at (decision 0144, point 3,
/// amended 2026-12-28) -- and its deadline by `own`, the tree's, lengthened
/// where the tree never ran it by `elsewhere`, its passing runs kept
/// elsewhere ([`kept::elsewhere`]). How long the programs a list names a
/// test of took to list their tests is said to `output`.
fn planned(
    setting: &Setting,
    steps: &[StepLine],
    (known, elsewhere): (&BTreeMap<String, Measured>, &BTreeMap<String, Vec<Timed>>),
    own: &BTreeMap<String, Measured>,
    share: f64,
    output: &atomos_output::Output,
) -> Result<Vec<Planned>, Error> {
    let mut each: Vec<(usize, Recorded)> = Vec::new();
    for (number, step) in steps.iter().enumerate() {
        for recorded in recorded::read(&step.recorded)? {
            each.push((number, recorded));
        }
    }
    let began = Instant::now();
    let (split, listings) = split(setting, steps, &each);
    if listings > 0 {
        output.note(&format!(
            "programs: {listings} program(s) with a test {} names listed their tests in {:.1} s, \
             {} at once at most",
            forking::LIST,
            began.elapsed().as_secs_f64(),
            setting.jobs
        ));
    }
    let mut programs: Vec<Planned> = Vec::new();
    for ((number, recorded), (runs, unlisted)) in each.into_iter().zip(split) {
        for run in runs {
            let index = programs
                .iter()
                .filter(|program: &&Planned| program.step == number)
                .count();
            programs.push(Planned {
                step: number,
                log: setting
                    .results
                    .join(format!("{}.{index}.program", steps[number].number)),
                need: share,
                known: false,
                deadline: Deadline {
                    within: steps[number].deadline,
                    basis: Basis::Unmeasured,
                },
                record: None,
                key: String::new(),
                arguments: run.arguments,
                network: run.network,
                sharing: run.sharing,
                unlisted: unlisted.clone(),
                recorded: recorded.clone(),
                state: State::Waiting,
            });
        }
    }
    // Each run's key and its program's as cargo recorded it, all taken at
    // once; then its need by the machine's history and its deadline by the
    // tree's.
    let named: Vec<(&str, &[String], Option<&str>)> = programs
        .iter()
        .flat_map(|program| {
            let package = program
                .recorded
                .environment
                .get("CARGO_PKG_NAME")
                .map(String::as_str);
            [
                (
                    program.recorded.program.as_str(),
                    program.arguments.as_slice(),
                    package,
                ),
                (
                    program.recorded.program.as_str(),
                    program.recorded.arguments.as_slice(),
                    package,
                ),
            ]
        })
        .collect();
    let mut keys = kept::keys_of(&named).into_iter();
    let empty = Measured::default();
    for program in &mut programs {
        let (Some(key), Some(whole)) = (keys.next(), keys.next()) else {
            break;
        };
        let runs = known.get(&key).unwrap_or(&empty);
        let measured = !runs.passed.is_empty();
        program.need = if measured || program.sharing == Sharing::Shared {
            runs.need(share)
        } else {
            known.get(&whole).unwrap_or(&empty).need(share)
        };
        program.known = measured || program.sharing == Sharing::Alone;
        program.deadline = own.get(&key).unwrap_or(&empty).deadline(
            elsewhere.get(&key).map_or(&[], Vec::as_slice),
            steps[program.step].deadline,
            Bounds::new(setting.floor, setting.ceiling),
        );
        program.key = key;
    }
    Ok(programs)
}

/// A recorded program's runs, and why it is not started, where its
/// program could not list its tests.
type Split = (Vec<super::bound::Run>, Option<String>);

/// The runs each recorded program of `each` -- its step's number beside it
/// -- is split into as `setting`'s lists say, in the order of `each`, and
/// why one is not started, where its program could not list its tests;
/// beside them, how many programs listed their tests. A listing starts the
/// program, an instrumented one in a coverage run: they are taken as many
/// at once as the programs run at once (`setting.jobs`), each on a thread
/// of its own.
fn split(setting: &Setting, steps: &[StepLine], each: &[(usize, Recorded)]) -> (Vec<Split>, usize) {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let listings = std::sync::atomic::AtomicUsize::new(0);
    let (done, heard) = mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..setting.jobs.clamp(1, each.len().max(1)) {
            let done = done.clone();
            let (next, listings) = (&next, &listings);
            scope.spawn(move || {
                loop {
                    // Ordering: Relaxed -- hands out distinct indices into `each`, which is
                    // read only; what each thread found goes through the channel.
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((number, recorded)) = each.get(index) else {
                        break;
                    };
                    let network = steps[*number].network;
                    let runs = setting.bound.runs(&setting.forking, recorded, network, || {
                        // Ordering: Relaxed -- a count read once the scope has joined its
                        // threads, which orders it.
                        listings.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        forking::listed(recorded, &setting.results)
                    });
                    let split = match runs {
                        Ok(runs) => (runs, None),
                        Err(why) => (
                            vec![super::bound::Run {
                                arguments: recorded.arguments.clone(),
                                network,
                                sharing: Sharing::Shared,
                            }],
                            Some(why.refusal()),
                        ),
                    };
                    // The receiver outlives every thread of the scope.
                    let _ = done.send((index, split));
                }
            });
        }
    });
    drop(done);
    let mut split: Vec<_> = heard.into_iter().collect();
    split.sort_by_key(|(index, _)| *index);
    (
        split.into_iter().map(|(_, split)| split).collect(),
        listings.into_inner(),
    )
}

/// The programs' times kept in both histories; what could not be kept,
/// each said as a line. Times order and bound the next run's programs and
/// are no test, so nothing here ends the run or changes its verdict.
fn kept_times(setting: &Setting, programs: &[Planned]) -> Vec<String> {
    let Some(commit) = &setting.kept_with else {
        return Vec::new();
    };
    let lines = match history_lines(setting, commit, programs) {
        Ok(lines) => lines,
        Err(error) => {
            return vec![format!(
                "programs: the programs' times could not be written as the histories' lines: {}",
                atomos_error::said(&error)
            )];
        }
    };
    [&setting.history, &setting.times]
        .into_iter()
        .filter_map(|path| {
            kept::kept_in(path, &lines, kept::KEPT_LINES, kept::KEPT_RUNS)
                .err()
                .map(|error| {
                    format!(
                        "programs: the programs' times could not be kept in {}: {}",
                        path.display(),
                        atomos_error::said(&error)
                    )
                })
        })
        .collect()
}

/// The histories' lines of `programs`: one a program that ran and was not
/// cut short, each a row of [`kept::RUN_FORM`].
///
/// # Errors
///
/// A column that is no row's: the tier or the commit empty, or holding a
/// tab or a line's end.
fn history_lines(
    setting: &Setting,
    commit: &str,
    programs: &[Planned],
) -> Result<String, atomos_tsv::Unwritable> {
    let when = jiff::Timestamp::now().as_second().to_string();
    let mut lines = String::new();
    for program in programs {
        if let State::Ended {
            status,
            took,
            cores,
            spawned: true,
            cut_short: false,
            ..
        } = program.state
        {
            let result = match status {
                Status::Exited(0) => "ok",
                Status::Hung => HUNG,
                Status::Exited(_) => "failed",
            };
            let line = kept::RUN_FORM.write([
                &when,
                &setting.tier,
                commit,
                &format!("{:.1}", took.as_secs_f64()),
                result,
                &format!("{cores:.2}"),
                &program.key,
            ])?;
            lines.push_str(&line);
            lines.push('\n');
        }
    }
    Ok(lines)
}

/// `programs` run in `order` until all have ended, a signal came, which it
/// returns, or -- where `setting` ends at a red -- one ended red; each
/// admitted by `admission` ([`Admission::starting`]), which gives back
/// every token it holds as the loop ends.
///
/// # Errors
///
/// Where a program's log could not be written, its end could not be asked
/// of the kernel, or the jobserver could not be read or written: the
/// programs it started are ended with their groups and reaped as they are
/// dropped.
fn supervised(
    setting: &Setting,
    programs: &mut [Planned],
    order: Vec<usize>,
    cores: f64,
    admission: &mut Admission,
) -> Result<Option<Signal>, Error> {
    let (ended, heard) = mpsc::channel();
    let mut pending = order;
    // The program never measured started last, which the next waits for.
    let mut unmeasured: Option<usize> = None;
    let mut signal = None;
    while !pending.is_empty() || programs.iter().any(Planned::running) {
        if let Some(noted) = noted_signal() {
            signal = Some(noted);
            break;
        }
        // A first answer's run ends at its first red, the rest cut short
        // as by a signal, and no signal said.
        if ends(setting, programs) {
            break;
        }
        let waiting: Vec<Pending> = pending
            .iter()
            .map(|index| Pending {
                need: programs[*index].need,
                known: programs[*index].known,
            })
            .collect();
        let held: Vec<f64> = programs
            .iter()
            .filter(|program| program.running())
            .map(|program| program.need)
            .collect();
        let ran = unmeasured.and_then(|index| match &programs[index].state {
            State::Running(_, began) => Some(began.elapsed()),
            _ => None,
        });
        let chosen = admission.starting(&waiting, &held, (cores, setting.jobs), settled(ran))?;
        let starting: Vec<usize> = chosen.iter().map(|position| pending[*position]).collect();
        pending.retain(|index| !starting.contains(index));
        for index in starting {
            let program = &mut programs[index];
            program.start(&setting.driver)?;
            if let State::Running(started, _) = &program.state {
                watched(started.id(), index, &ended)?;
                if !program.known {
                    unmeasured = Some(index);
                }
            }
        }
        if let Ok(index) = heard.recv_timeout(TICK) {
            programs[index].reaped(None);
        }
        for program in programs.iter_mut() {
            if let State::Running(started, _) = &mut program.state {
                // What it was doing, kept before the first signal changes
                // it; its grace counts from after.
                if started
                    .due(program.deadline.within)
                    .map_err(Error::Waited)?
                {
                    program.record = Some(stacks::record(
                        started.id(),
                        &program.deadline,
                        &program.log,
                    ));
                }
                started
                    .hold_to(program.deadline.within)
                    .map_err(Error::Waited)?;
            }
        }
    }
    // Every token given back as the loop ends, before the programs a
    // signal cut short are ended and waited for: a runner killed within
    // their grace keeps none from the run.
    admission.ended()?;
    // However the loop ended, no program it started outlives it: each
    // group asked to end, then every one left killed, and none waited for
    // without a bound -- a process the kernel holds (state D) ends when it
    // lets go, after this program. Each program still running was cut
    // short then, after running so long.
    let signalled = Instant::now();
    for kill in [false, true] {
        for program in programs.iter_mut() {
            if let State::Running(started, _) = &mut program.state {
                if kill { started.kill() } else { started.end() }
            }
        }
        let until = Instant::now() + ENDED_GRACE;
        while programs.iter().any(Planned::running)
            && let Ok(index) = heard.recv_timeout(until.saturating_duration_since(Instant::now()))
        {
            programs[index].reaped(Some(signalled));
        }
    }
    for program in programs.iter_mut() {
        program.abandoned(signalled);
    }
    Ok(signal)
}

/// What `program` said, added to `ran`: its log, then the record of what
/// it was doing where one was kept; and where a line follows -- a red's,
/// or the mark of a run cut short at one (`line_follows`) -- the end of
/// its last line, however that line was cut.
fn said_into(ran: &mut Vec<u8>, program: &Planned, line_follows: bool) {
    let said = std::fs::read(&program.log).unwrap_or_default();
    let mut last = said.last().copied();
    ran.extend(said);
    if let Some(record) = &program.record {
        ran.push(b'\n');
        ran.extend(record.as_bytes());
        last = Some(record.as_bytes().last().copied().unwrap_or(b'\n'));
    }
    if line_follows && last.is_some_and(|byte| byte != b'\n') {
        ran.push(b'\n');
    }
}

/// The events of `programs`, a line of JSON each ([`ProgramEvent`]).
fn program_events(programs: &[&Planned]) -> String {
    programs
        .iter()
        // Strings and numbers alone, which serialise always.
        .filter_map(|program| atomos_json::to_string(&ProgramEvent::of(program)).ok())
        .fold(String::new(), |mut events, line| {
            events.push_str(&line);
            events.push('\n');
            events
        })
}

/// The word a step's `.done` line opens with: hung where a program of it
/// was late, ended where one was cut short or never started, else failed
/// or ok as its programs ended.
fn outcome_of(late: bool, ended: bool, failed: bool) -> &'static str {
    if late {
        HUNG
    } else if ended {
        ENDED
    } else if failed {
        "failed"
    } else {
        "ok"
    }
}

/// The files of `step`, in `results`, from what its `programs` said; each
/// program cut short followed by [`CUT_AT_RED`] where the run ended `at_red`.
fn written<'a>(
    results: &Path,
    (step, at_red): (&StepLine, bool),
    programs: impl Iterator<Item = &'a Planned>,
) -> Result<(), Error> {
    let programs: Vec<&Planned> = programs.collect();
    let mut ran: Vec<u8> = Vec::new();
    let mut took = Duration::ZERO;
    let mut slowest = Duration::ZERO;
    let mut late: Option<(usize, Instant, Duration)> = None;
    let mut cut: Vec<(usize, Duration)> = Vec::new();
    let mut unstarted = 0_usize;
    let mut failed = false;
    for (position, program) in programs.iter().enumerate() {
        if let State::Ended {
            status,
            took: own,
            cut_short,
            late: when,
            ran: so_long,
            ..
        } = program.state
        {
            took += own;
            slowest = slowest.max(own);
            let red = matches!(status, Status::Exited(code) if code != 0);
            said_into(&mut ran, program, red || (cut_short && at_red));
            if let Status::Exited(code) = status
                && code != 0
            {
                failed = true;
                let _ = writeln!(
                    ran,
                    "error: test failed: {} of {} ended with status {code}",
                    program.recorded.program,
                    program
                        .recorded
                        .environment
                        .get("CARGO_PKG_NAME")
                        .map_or("its package", String::as_str)
                );
            }
            if let Some(when) = when
                && late.is_none_or(|(_, first, _)| when < first)
            {
                late = Some((position, when, so_long));
            }
            if cut_short {
                cut.push((position, so_long));
                if at_red {
                    let _ = writeln!(ran, "{CUT_AT_RED}");
                }
            }
        } else {
            unstarted += 1;
            let _ = writeln!(ran, "     Running {}", program.recorded.program);
            let _ = writeln!(ran, "(not started: the run was ended first)");
        }
    }
    let outcome = outcome_of(late.is_some(), !cut.is_empty() || unstarted > 0, failed);
    let (ran_for, named) = late
        .map(|(position, _, so_long)| (position, so_long))
        .or_else(|| cut_short_longest(&cut))
        .map_or_else(
            || ("-".to_owned(), "-".to_owned()),
            |(position, so_long)| {
                (
                    format!("{:.1}", so_long.as_secs_f64()),
                    programs[position].log.display().to_string(),
                )
            },
        );
    let deadline = late.map_or(step.deadline, |(position, _, _)| {
        programs[position].deadline.within
    });
    // What the late program's deadline was drawn from, on a line of its
    // own: its words are not one field.
    let basis = late.map_or_else(String::new, |(position, _, _)| {
        format!("{}\n", programs[position].deadline.basis)
    });
    let write = |name: String, bytes: &[u8]| {
        let path = results.join(name);
        std::fs::write(&path, bytes).map_err(|source| Error::Written { path, source })
    };
    write(format!("{}.ran", step.number), &ran)?;
    let events = program_events(&programs);
    write(
        format!("{}{PROGRAM_EVENTS}", step.number),
        events.as_bytes(),
    )?;
    write(
        format!("{}.done", step.number),
        format!(
            "{outcome} {:.1} {:.1} {} {:.0} {ran_for} {unstarted} {named}\n{basis}",
            took.as_secs_f64(),
            slowest.as_secs_f64(),
            programs.len(),
            deadline.as_secs_f64()
        )
        .as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use atomos_syscall_process::process::{Pid, Signal, kill_process_group, wait4};

    use super::{
        Error, Network, Pending, Planned, ROOM, Setting, State, Status, StepLine, TICK, admitted,
        counted, cut_short_longest, history_lines, kept_times, nearest_first, ordered,
        other_machines, runnable, runnable_now, settled, shared_out, steps, written,
    };
    use crate::deadline::{Basis, Deadline};
    use crate::process::Program;
    use crate::programs::forking::{Sharing, Unlisted};
    use crate::programs::kept::{self, LEAST_NEED, Measured};
    use crate::programs::recorded::Recorded;
    use crate::programs::stage::NOT_STARTED;

    /// Verifies: REQ-CI-6130. Technique: partition -- distances apart,
    /// equal with times and without, and a program the distances do not
    /// name. Oracle: the nearest first, the slowest first among equals.
    #[test]
    fn the_nearest_starts_first_and_the_slowest_among_equals() {
        assert_eq!(
            nearest_first(
                &[1, 0, 1, 0, usize::MAX],
                &[Some(9.0), Some(1.0), Some(5.0), None, Some(50.0)]
            ),
            vec![3, 1, 0, 2, 4]
        );
        // Lengths apart: a program with no distance is the farthest.
        assert_eq!(nearest_first(&[1], &[Some(1.0), Some(2.0)]), vec![0, 1]);
        assert_eq!(nearest_first(&[], &[]), Vec::<usize>::new());
    }

    /// Verifies: REQ-CI-6130. Technique: partition of a program's states --
    /// waiting, ended with 0, with another status, by a signal of its own,
    /// past its deadline, and cut short by the run -- under a setting that
    /// ends at a red and one that does not. Oracle: REQ-CI-6130: the run
    /// ends at a status other than 0 or a deadline passed, and a stage's
    /// never.
    #[test]
    fn a_first_answer_s_run_ends_at_a_red_and_a_stage_s_never() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let so = |status, cut_short, late| State::Ended {
            status,
            took: Duration::ZERO,
            cores: 0.0,
            spawned: true,
            cut_short,
            late,
            ran: Duration::ZERO,
        };
        let setting = |ends_at_red| Setting {
            jobs: 1,
            floor: Duration::from_secs(1),
            ceiling: Duration::from_secs(60),
            history: PathBuf::from("/none"),
            times: PathBuf::from("/none"),
            tier: "feature".to_owned(),
            kept_with: Some("abc1234".to_owned()),
            results: results.path().to_owned(),
            driver: PathBuf::from("/none"),
            bound: crate::programs::bound::MachineBound::default(),
            forking: crate::programs::forking::Forking::default(),
            order: super::Order::Slowest,
            ends_at_red,
        };
        let cases = [
            (State::Waiting, false),
            (so(Status::Exited(0), false, None), false),
            (so(Status::Exited(101), false, None), true),
            (so(Status::Exited(-9), false, None), true),
            (so(Status::Hung, false, Some(Instant::now())), true),
            (so(Status::Hung, true, None), false),
        ];
        for (index, (state, red)) in cases.into_iter().enumerate() {
            let programs = [
                ended(results.path(), 0, so(Status::Exited(0), false, None)),
                ended(results.path(), index + 1, state),
            ];
            assert_eq!(super::ends(&setting(true), &programs), red, "{programs:?}");
            assert!(!super::ends(&setting(false), &programs), "{programs:?}");
        }
    }

    /// Verifies: REQ-CI-611. Technique: partition. Oracle: specification.
    /// Timed, never timed, equals: 0144 point 3.
    #[test]
    fn the_slowest_starts_first_and_one_never_timed_before_all() {
        assert_eq!(
            ordered(&[Some(1.0), Some(9.0), None, Some(5.0), None, Some(9.0)]),
            vec![2, 4, 1, 5, 3, 0]
        );
        assert_eq!(ordered(&[]), Vec::<usize>::new());
    }

    /// Programs the machine's history measured, of `needs`.
    fn measured(needs: &[f64]) -> Vec<Pending> {
        needs
            .iter()
            .map(|need| Pending {
                need: *need,
                known: true,
            })
            .collect()
    }

    /// Verifies: REQ-CI-611. Technique: partition. Oracle: specification.
    /// No room, room, a program that needs the whole machine, the bound of
    /// jobs: 0144 point 3.
    #[test]
    fn programs_start_as_the_machine_has_room_and_one_always_runs() {
        // No room: the machine's threads fill it; one runs all the same.
        assert_eq!(
            admitted(
                &measured(&[0.01, 0.01, 0.01]),
                &[],
                &[10_000],
                64.0,
                3,
                true
            ),
            vec![0]
        );
        // Room: three that need little start together, up to `jobs`.
        assert_eq!(
            admitted(&measured(&[0.01, 0.01, 0.01]), &[], &[0], 64.0, 3, true),
            vec![0, 1, 2]
        );
        assert_eq!(
            admitted(&measured(&[0.01, 0.01, 0.01]), &[], &[0], 64.0, 2, true),
            vec![0, 1]
        );
        // One that needs the machine: alone.
        assert_eq!(
            admitted(&measured(&[64.0, 64.0]), &[], &[0], 64.0, 3, true),
            vec![0]
        );
        assert_eq!(
            admitted(&measured(&[64.0, 0.1]), &[64.0], &[0], 64.0, 3, true),
            Vec::<usize>::new()
        );
        // The next that fits starts where the next in order does not.
        assert_eq!(
            admitted(&measured(&[64.0, 0.1, 0.1]), &[1.0], &[0], 64.0, 3, true),
            vec![1, 2]
        );
        // The running programs' need, where it is more than the threads.
        assert_eq!(
            admitted(&measured(&[2.0]), &[63.0], &[1], 64.0, 3, true),
            Vec::<usize>::new()
        );
        assert_eq!(
            admitted(&measured(&[]), &[], &[], 64.0, 3, true),
            Vec::<usize>::new()
        );
    }

    /// Verifies: REQ-CI-611. Technique: syntax. Oracle: specification.
    /// The steps as ci/legacy.sh hands them, and each field broken once.
    #[test]
    fn the_steps_are_read_a_line_each_and_a_line_of_no_step_is_refused() {
        assert_eq!(
            steps("0\t60\t/r/0.recorded\n\n1\t1.5\t/r/1.recorded\tmachine\n").expect("steps"),
            vec![
                StepLine {
                    number: "0".to_owned(),
                    deadline: Duration::from_secs(60),
                    recorded: PathBuf::from("/r/0.recorded"),
                    network: Network::Own,
                },
                StepLine {
                    number: "1".to_owned(),
                    deadline: Duration::from_millis(1500),
                    recorded: PathBuf::from("/r/1.recorded"),
                    network: Network::Machine,
                },
            ]
        );
        for refused in [
            "0\t60",
            "0\tsoon\t/r",
            "0\t-1\t/r",
            "0\t60\t/r\tworld",
            "0\t60\t/r\town\tmore",
        ] {
            assert!(
                matches!(steps(refused), Err(Error::Step { .. })),
                "{refused:?}"
            );
        }
    }

    /// Verifies: REQ-CI-611. Technique: partition. Oracle: specification.
    /// A count, none, no line, the runner's own alone: proc(5)'s
    /// `procs_running`.
    #[test]
    fn the_machine_s_load_is_read_as_a_count_of_threads() {
        let stat = "cpu  1 2 3\nctxt 9\nprocs_running 5\nprocs_blocked 1\n";
        assert_eq!(runnable(stat), 4);
        assert_eq!(runnable("procs_running 1\n"), 0);
        assert_eq!(runnable("procs_running 0\n"), 0);
        assert_eq!(runnable("procs_running many\n"), 0);
        assert_eq!(runnable("cpu  1 2 3\n"), 0);
        // This machine's, read: this thread runs, and is left out.
        assert!(runnable_now() < 1 << 20);
    }

    /// A program of a step, running `/bin/sleep` in a group of its own --
    /// past its deadline, its group asked to end, where `late` -- and its ID.
    fn sleeping(log: &std::fs::File, late: bool) -> (Planned, Pid) {
        let mut started = Program::new("/bin/sleep")
            .arg("600")
            .start(log, None)
            .expect("started");
        let pid = started.id().expect("its ID");
        if late {
            started
                .hold_to(Duration::ZERO)
                .expect("held to its deadline");
        }
        let program = Planned {
            step: 0,
            recorded: Recorded::new(
                "/bin/sleep".to_owned(),
                Vec::new(),
                "/".to_owned(),
                BTreeMap::new(),
            ),
            arguments: Vec::new(),
            network: Network::Machine,
            sharing: Sharing::Shared,
            unlisted: None,
            key: "- build sleep 000000000000".to_owned(),
            log: PathBuf::from("/dev/null"),
            need: 1.0,
            known: true,
            deadline: Deadline {
                within: Duration::ZERO,
                basis: Basis::Floor,
            },
            record: None,
            state: State::Running(Box::new(started), Instant::now()),
        };
        (program, pid)
    }

    /// Verifies: REQ-CI-612. Technique: state-transition. Oracle: specification.
    /// A program ended by a signal of its own, past its deadline, and cut
    /// short with the run: its status, and an ended one left as it is.
    #[test]
    fn a_program_is_reaped_as_it_ended_and_hung_past_its_deadline_or_cut_short() {
        let log = tempfile::tempfile().expect("a log of the test's own");
        for (late, cut, wanted) in [
            (false, false, Status::Exited(-Signal::KILL.as_raw())),
            (true, false, Status::Hung),
            (false, true, Status::Hung),
        ] {
            let (mut program, pid) = sleeping(&log, late);
            // Gone already, where it heard its deadline's end.
            let _ = kill_process_group(pid, Signal::KILL);
            program.reaped(cut.then(Instant::now));
            let reaped = matches!(
                program.state,
                State::Ended { status, spawned: true, cut_short, late: when, .. }
                    if status == wanted && cut_short == (cut && !late) && when.is_some() == late
            );
            assert!(reaped, "{:?}", program.state);
            program.reaped(cut.then(Instant::now));
            assert!(matches!(program.state, State::Ended { status, .. } if status == wanted));
        }
    }

    /// Verifies: REQ-CI-612. Technique: state-transition. Oracle: reference.
    /// A program the kernel still holds after the run's kill, cut short or
    /// past its deadline: Python's runner kept the one past its deadline as
    /// hung and the other as cut short.
    #[test]
    fn a_program_the_kernel_still_holds_is_left_to_it_hung() {
        let log = tempfile::tempfile().expect("a log of the test's own");
        for late in [false, true] {
            let (mut program, pid) = sleeping(&log, late);
            program.abandoned(Instant::now());
            let left = matches!(
                program.state,
                State::Ended { status: Status::Hung, spawned: true, cut_short, late: when, .. }
                    if cut_short != late && when.is_some() == late
            );
            assert!(left, "{:?}", program.state);
            // Left to the kernel by the runner; this test's to end.
            let _ = kill_process_group(pid, Signal::KILL);
            wait4(pid).expect("reaped");
            // One that ended already is left as it was.
            program.abandoned(Instant::now());
            assert!(matches!(
                program.state,
                State::Ended {
                    status: Status::Hung,
                    ..
                }
            ));
        }
    }

    /// Verifies: REQ-CI-611. Technique: boundary. Oracle: reference.
    /// 8d677ffd3b's runner's `shared_out`: the cores over the most
    /// programs at once, whole, one at the least, and no count of jobs
    /// none of them; a program never measured needs that share.
    #[test]
    fn a_program_never_measured_needs_its_share_of_the_machine() {
        assert_eq!(shared_out(64, 16), 4);
        assert_eq!(shared_out(8, 3), 2);
        assert_eq!(shared_out(8, 16), 1);
        assert_eq!(shared_out(8, 0), 8);
        assert!((Measured::default().need(4.0) - 4.0).abs() < f64::EPSILON);
    }

    /// Verifies: REQ-CI-611. Technique: state-transition. Oracle: reference.
    /// 8d677ffd3b's runner's `settled`: none started, half a second run,
    /// a moment less; a measured program starts beside one that has not
    /// settled, one never measured waits for it, and one taken holds the
    /// next.
    #[test]
    fn a_program_never_measured_waits_for_the_one_before_it_to_settle() {
        assert!(settled(None));
        assert!(settled(Some(ROOM)));
        assert!(!settled(ROOM.checked_sub(Duration::from_millis(1))));
        let never = Pending {
            need: 1.0,
            known: false,
        };
        let timed = Pending {
            need: 1.0,
            known: true,
        };
        assert_eq!(
            admitted(&[never, timed], &[1.0], &[0], 8.0, 4, false),
            vec![1]
        );
        assert_eq!(
            admitted(&[never, never, timed], &[], &[0], 8.0, 4, true),
            vec![0, 2]
        );
        // None runs: the first starts all the same.
        assert_eq!(admitted(&[never], &[], &[0], 8.0, 4, false), vec![0]);
    }

    /// Verifies: REQ-CI-612. Technique: partition. Oracle: reference.
    /// 8d677ffd3b's runner's `cut_short_longest`: the longest, the first
    /// of equals, none of none.
    #[test]
    fn of_the_programs_a_signal_cut_short_the_longest_run_is_named() {
        let seconds = Duration::from_secs;
        assert_eq!(
            cut_short_longest(&[
                (0, seconds(1)),
                (2, seconds(9)),
                (3, seconds(9)),
                (5, seconds(4))
            ]),
            Some((2, seconds(9)))
        );
        assert_eq!(cut_short_longest(&[]), None);
    }

    /// A step's programs, in a directory of the test's own: the list names
    /// `b::first` of the planted crate's `lister`, a script the test writes.
    struct Planting {
        results: tempfile::TempDir,
        setting: Setting,
        lister: PathBuf,
    }

    impl Planting {
        fn new() -> Self {
            let results = tempfile::tempdir().expect("a directory of the test's own");
            let list = results.path().join("forking-tests.tsv");
            std::fs::write(
                &list,
                "# kind: data\n# columns:\tcrate\ttarget\ttest\tfeatures\twhy\n\
                 planted\tbin/lister\tb::first\t-\tsh\n",
            )
            .expect("the list written");
            let setting = Setting {
                jobs: 4,
                floor: Duration::from_secs(1),
                ceiling: Duration::from_secs(60),
                history: PathBuf::from("/none"),
                times: PathBuf::from("/none"),
                tier: "feature".to_owned(),
                kept_with: Some("abc1234".to_owned()),
                results: results.path().to_owned(),
                driver: PathBuf::from("/none"),
                bound: crate::programs::bound::MachineBound::default(),
                forking: crate::programs::forking::Forking::read(&list).expect("the list read"),
                order: super::Order::Slowest,
                ends_at_red: false,
            };
            let lister = results.path().join("lister");
            Self {
                results,
                setting,
                lister,
            }
        }

        /// `program` as cargo starts it, a binary of the planted crate.
        fn start(program: &Path) -> Recorded {
            let mut start = Recorded::new(
                program.display().to_string(),
                Vec::new(),
                "/".to_owned(),
                BTreeMap::from([
                    ("CARGO_PKG_NAME".to_owned(), "planted".to_owned()),
                    ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
                ]),
            );
            start.target = atomos_conformance::lists::identity::Target::of(&format!(
                "bin/{}",
                crate::programs::bound::program_name(&start.program)
            ));
            start
        }

        /// The lister's step, its program `script` and `more` after it,
        /// planned by the machine's history `known`.
        fn planned(
            &self,
            script: &str,
            known: &BTreeMap<String, Measured>,
            more: &[Recorded],
        ) -> Vec<Planned> {
            atomos_testkit::executable::write(
                &self.lister,
                format!("#!/bin/sh\n{script}\n"),
                0o755,
            );
            let recorded = self.results.path().join("0.recorded");
            let mut programs = vec![Self::start(&self.lister)];
            programs.extend(more.iter().cloned());
            crate::programs::recorded::write(&recorded, &programs).expect("recorded");
            super::planned(
                &self.setting,
                &[StepLine {
                    number: "0".to_owned(),
                    deadline: Duration::from_secs(60),
                    recorded,
                    network: Network::Own,
                }],
                (known, &BTreeMap::new()),
                &BTreeMap::new(),
                1.0,
                &atomos_output::Output::new(false),
            )
            .expect("planned")
        }
    }

    /// The lister's answer: `a` and `b::first`, neither ignored.
    const BOTH: &str = "if [ \"$1\" = --ignored ]; then printf '\\n0 tests, 0 benchmarks\\n'; \
                        else printf 'a: test\\nb::first: test\\n\\n2 tests, 0 benchmarks\\n'; fi";

    /// Verifies: REQ-CI-6131, REQ-CI-6203. Technique: fault-injection.
    /// Oracle: specification. A step's program with a listed test, planned
    /// as the runner runs it: its other tests side by side, told so, the
    /// listed one alone, told so; one whose tests cannot be listed, and one
    /// that lacks its listed test, planned once, kept from starting, saying
    /// why.
    #[test]
    fn a_program_with_a_listed_test_is_planned_apart_or_kept_from_starting() {
        let planting = Planting::new();
        let apart = planting.planned(BOTH, &BTreeMap::new(), &[]);
        let words = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        assert_eq!(
            apart
                .iter()
                .map(|program| (
                    program.arguments.clone(),
                    program.sharing,
                    program.unlisted.clone()
                ))
                .collect::<Vec<_>>(),
            vec![
                (words(&["--skip", "b::first"]), Sharing::Shared, None),
                (
                    words(&["b::first", "--exact", "--test-threads", "1"]),
                    Sharing::Alone,
                    None
                ),
            ]
        );
        let kept_from_starting =
            planting.planned("echo 'no such option' >&2; exit 3", &BTreeMap::new(), &[]);
        assert_eq!(kept_from_starting.len(), 1);
        assert_eq!(kept_from_starting[0].arguments, Vec::<String>::new());
        assert_eq!(
            kept_from_starting[0].unlisted.as_deref(),
            Some(
                "its tests that start a process (ci/forking-tests.tsv) run each alone, and the \
                 program could not list the tests its step asks for: its listing ended with \
                 status 3: no such option"
            )
        );
        let lacking = planting.planned(
            "printf 'a: test\\n\\n1 test, 0 benchmarks\\n'",
            &BTreeMap::new(),
            &[],
        );
        assert_eq!(lacking.len(), 1);
        assert_eq!(
            lacking[0].unlisted.as_deref(),
            Some(
                "its tests that start a process (ci/forking-tests.tsv) run each alone, and the \
                 list names tests it does not have: b::first: a test renamed or taken away has \
                 its row renamed or taken away in the same change"
            )
        );
    }

    /// Verifies: REQ-CI-611. Technique: equivalence partitioning of the
    /// machine's history -- empty, the program measured whole. Oracle:
    /// decision 0144 point 3, amended 2026-12-28: a test run alone is known
    /// before it starts, needing what its program was measured at, its
    /// share where that never passed, while a run beside others the
    /// history never measured is not; the history knows a run beside others
    /// by its program's words, its skips aside.
    #[test]
    fn a_test_run_alone_needs_what_its_program_was_measured_at_and_waits_for_none() {
        let planting = Planting::new();
        let needs = |known: &BTreeMap<String, Measured>| -> Vec<(bool, f64)> {
            planting
                .planned(BOTH, known, &[])
                .iter()
                .map(|program| (program.known, program.need))
                .collect()
        };
        assert_eq!(needs(&BTreeMap::new()), [(false, 1.0), (true, 1.0)]);
        let whole = kept::keys_of(&[(
            planting.lister.display().to_string().as_str(),
            &[][..],
            Some("planted"),
        )])
        .remove(0);
        let measured = BTreeMap::from([(
            whole,
            Measured {
                passed: vec![(2.0, 3.0)],
                timed: Vec::new(),
            },
        )]);
        assert_eq!(needs(&measured), [(true, 3.0), (true, 3.0)]);
    }

    /// Verifies: REQ-CI-6203. Technique: scenario. Oracle: specification.
    /// The programs of a step, listed or not, planned in cargo's order,
    /// their listings taken at once.
    #[test]
    fn a_step_s_programs_are_planned_in_cargo_s_order_their_listings_at_once() {
        let planting = Planting::new();
        let others: Vec<Recorded> = (0..6)
            .map(|number| Planting::start(&planting.results.path().join(format!("other-{number}"))))
            .collect();
        let ordered: Vec<String> = planting
            .planned(BOTH, &BTreeMap::new(), &others)
            .iter()
            .map(|program| program.recorded.program.clone())
            .collect();
        let mut wanted = vec![planting.lister.display().to_string(); 2];
        wanted.extend(others.iter().map(|other| other.program.clone()));
        assert_eq!(ordered, wanted);
    }

    /// Verifies: REQ-CI-6131. Technique: scenario. Oracle: specification.
    /// A program whose tests could not be listed is not started: its log
    /// says why, and it ends as one that could not start.
    #[test]
    fn a_program_that_cannot_list_its_tests_is_not_started_saying_why() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let mut program = Planned {
            unlisted: Some(
                Unlisted::Failed {
                    status: "3".to_owned(),
                    said: "no such option".to_owned(),
                }
                .refusal(),
            ),
            ..ended(results.path(), 0, State::Waiting)
        };
        program
            .start(Path::new("/no-such-driver"))
            .expect("its log written");
        assert!(matches!(
            program.state,
            State::Ended {
                status: Status::Exited(status),
                spawned: false,
                ..
            } if status == i32::from(NOT_STARTED)
        ));
        let log = std::fs::read_to_string(results.path().join("0.0.program")).expect("its log");
        assert_eq!(
            log,
            "     Running /bin/sh\nnot started: its tests that start a process \
             (ci/forking-tests.tsv) run each alone, and the program could not list the tests \
             its step asks for: its listing ended with status 3: no such option\n"
        );
    }

    /// A program of a step that ended so, its log in `results`.
    fn ended(results: &Path, index: usize, state: State) -> Planned {
        let log = results.join(format!("0.{index}.program"));
        if matches!(state, State::Ended { spawned: true, .. }) {
            std::fs::write(&log, "     Running /bin/sh\n").expect("its log");
        }
        Planned {
            step: 0,
            recorded: Recorded::new(
                "/bin/sh".to_owned(),
                Vec::new(),
                "/".to_owned(),
                BTreeMap::new(),
            ),
            arguments: Vec::new(),
            network: Network::Machine,
            sharing: Sharing::Shared,
            unlisted: None,
            key: String::new(),
            log,
            need: 1.0,
            known: true,
            deadline: Deadline {
                within: Duration::from_secs(60),
                basis: Basis::Floor,
            },
            record: None,
            state,
        }
    }

    /// Verifies: REQ-CI-6087. Technique: partition (a program that ran,
    /// one cut short, one never spawned; a tier written and an empty one).
    /// Oracle: invariant (a run is written as a row of the histories' form,
    /// which their reader reads back; a column no row may hold is refused,
    /// never written).
    #[test]
    fn a_program_s_run_is_kept_as_a_row_its_history_reads_back() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let ran = |cut_short: bool, spawned: bool| State::Ended {
            status: Status::Exited(0),
            took: Duration::from_millis(1500),
            cores: 0.5,
            spawned,
            cut_short,
            late: None,
            ran: Duration::from_millis(1500),
        };
        let mut kept = ended(results.path(), 0, ran(false, true));
        kept.key = "- build sh 000000000000".to_owned();
        let programs = [
            kept,
            ended(results.path(), 1, ran(true, true)),
            ended(results.path(), 2, ran(false, false)),
        ];
        let setting = |tier: &str| Setting {
            jobs: 1,
            floor: Duration::from_secs(1),
            ceiling: Duration::from_secs(60),
            history: PathBuf::from("/none"),
            times: PathBuf::from("/none"),
            tier: tier.to_owned(),
            kept_with: Some("abc1234".to_owned()),
            results: results.path().to_owned(),
            driver: PathBuf::from("/none"),
            bound: crate::programs::bound::MachineBound::default(),
            order: super::Order::Slowest,
            ends_at_red: false,
            forking: crate::programs::forking::Forking::default(),
        };
        let lines = history_lines(&setting("feature"), "abc1234", &programs).expect("written");
        assert_eq!(lines.lines().count(), 1, "{lines}");
        let known = crate::programs::kept::measured(&lines, "feature");
        assert_eq!(known["- build sh 000000000000"].passed, vec![(1.5, 0.5)]);
        assert_eq!(
            history_lines(&setting(""), "abc1234", &programs),
            Err(atomos_tsv::Unwritable::Empty("tier"))
        );
    }

    /// Verifies: REQ-CI-614. Technique: partition (a run whose lines can
    /// be written and kept; one whose tier is no row's column; one whose
    /// histories cannot be made, a fault injected). Oracle: REQ-CI-614 (a
    /// history the runner cannot write is said, failing no step): every
    /// failure is said, one line each, and the times kept are read back by
    /// the histories' reader. That the keeping ends no run is the type's:
    /// it returns the lines to say, and `run` has no error to return from
    /// it.
    #[test]
    fn times_that_cannot_be_kept_are_said_and_end_nothing() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let mut program = ended(
            results.path(),
            0,
            State::Ended {
                status: Status::Exited(0),
                took: Duration::from_millis(1500),
                cores: 0.5,
                spawned: true,
                cut_short: false,
                late: None,
                ran: Duration::from_millis(1500),
            },
        );
        program.key = "- build sh 000000000000".to_owned();
        let programs = [program];
        let setting = |tier: &str, history: PathBuf, times: PathBuf| Setting {
            jobs: 1,
            floor: Duration::from_secs(1),
            ceiling: Duration::from_secs(60),
            history,
            times,
            tier: tier.to_owned(),
            kept_with: Some("abc1234".to_owned()),
            results: results.path().to_owned(),
            driver: PathBuf::from("/none"),
            bound: crate::programs::bound::MachineBound::default(),
            order: super::Order::Slowest,
            ends_at_red: false,
            forking: crate::programs::forking::Forking::default(),
        };
        let history = results.path().join("history.tsv");
        let times = results.path().join("times.tsv");
        assert_eq!(
            kept_times(
                &setting("feature", history.clone(), times.clone()),
                &programs
            ),
            Vec::<String>::new()
        );
        for path in [&history, &times] {
            let text = std::fs::read_to_string(path).expect("kept");
            let known = crate::programs::kept::measured(&text, "feature");
            assert_eq!(known["- build sh 000000000000"].passed, vec![(1.5, 0.5)]);
        }
        let unwritten = kept_times(&setting("", history.clone(), times.clone()), &programs);
        assert_eq!(unwritten.len(), 1, "{unwritten:?}");
        assert!(
            unwritten
                .iter()
                .all(|line| line.contains("the column `tier` is empty")),
            "{unwritten:?}"
        );
        // A file stands where the histories' directory would be made.
        let blocked = history.join("history.tsv");
        let unkept = kept_times(&setting("feature", blocked.clone(), blocked), &programs);
        assert_eq!(unkept.len(), 2, "{unkept:?}");
        assert!(
            unkept
                .iter()
                .all(|line| line.starts_with("programs: the programs' times could not be kept in")),
            "{unkept:?}"
        );
    }

    /// Verifies: REQ-CI-6130. Technique: scenario -- a program that ran
    /// and passed, under a first answer's setting, which keeps no times.
    /// Oracle: REQ-CI-6130 (a first answer's run keeps no program's times):
    /// neither history is made, and nothing is said.
    #[test]
    fn a_first_answer_s_run_keeps_no_times() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let mut program = ended(
            results.path(),
            0,
            State::Ended {
                status: Status::Exited(0),
                took: Duration::from_millis(1500),
                cores: 0.5,
                spawned: true,
                cut_short: false,
                late: None,
                ran: Duration::from_millis(1500),
            },
        );
        program.key = "- build sh 000000000000".to_owned();
        let history = results.path().join("history.tsv");
        let times = results.path().join("times.tsv");
        let setting = Setting {
            jobs: 1,
            floor: Duration::from_secs(1),
            ceiling: Duration::from_secs(60),
            history: history.clone(),
            times: times.clone(),
            tier: "feature".to_owned(),
            kept_with: None,
            results: results.path().to_owned(),
            driver: PathBuf::from("/none"),
            bound: crate::programs::bound::MachineBound::default(),
            forking: crate::programs::forking::Forking::default(),
            order: super::Order::Nearest(std::collections::BTreeMap::new()),
            ends_at_red: true,
        };
        assert_eq!(kept_times(&setting, &[program]), Vec::<String>::new());
        assert!(!history.exists() && !times.exists());
    }

    /// The step of the tests' own, of a minute's deadline.
    fn minute() -> StepLine {
        StepLine {
            number: "0".to_owned(),
            deadline: Duration::from_secs(60),
            recorded: PathBuf::from("/r/0.recorded"),
            network: Network::Machine,
        }
    }

    /// Verifies: REQ-CI-612. Technique: scenario. Oracle: reference.
    /// Two programs a signal cut short and one it kept from starting:
    /// the `.done` line `ci/legacy.sh` reads -- the longest run named,
    /// with its seconds, and the one never started counted.
    #[test]
    fn a_step_s_outcome_says_how_long_the_named_program_ran_and_how_many_never_started() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let cut = |seconds: f64| State::Ended {
            status: Status::Hung,
            took: Duration::from_secs_f64(seconds),
            cores: 0.0,
            spawned: true,
            cut_short: true,
            late: None,
            ran: Duration::from_secs_f64(seconds),
        };
        let programs = [
            ended(results.path(), 0, cut(3.0)),
            ended(results.path(), 1, cut(12.3)),
            ended(results.path(), 2, State::Waiting),
        ];
        written(results.path(), (&minute(), false), programs.iter()).expect("written");
        assert_eq!(
            std::fs::read_to_string(results.path().join("0.done")).expect("said"),
            format!(
                "ended 15.3 12.3 3 60 12.3 1 {}\n",
                results.path().join("0.1.program").display()
            )
        );
    }

    /// Verifies: REQ-CI-6158. Technique: scenario -- two fixture programs
    /// of a step, one that passed three tests in two summaries and one that
    /// failed one of two, each with its crate, target, time and cores, a
    /// third the run kept from starting, and a fourth it ended unstarted. Oracle: specification
    /// (archreview-r76 R76-10): the step's events, read back, hold each
    /// program's name, crate, test count, outcome, seconds and processor
    /// seconds.
    #[test]
    fn each_program_of_a_step_is_an_event_of_the_run_read_back() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let ran = |status: i32, seconds: f64, cores: f64| State::Ended {
            status: Status::Exited(status),
            took: Duration::from_secs_f64(seconds),
            cores,
            spawned: true,
            cut_short: false,
            late: None,
            ran: Duration::from_secs_f64(seconds),
        };
        let mut programs = [
            ended(results.path(), 0, ran(0, 2.0, 1.5)),
            ended(results.path(), 1, ran(101, 4.0, 0.5)),
            ended(results.path(), 2, State::Waiting),
            ended(
                results.path(),
                3,
                State::Ended {
                    status: Status::Exited(0),
                    took: Duration::ZERO,
                    cores: 0.0,
                    spawned: false,
                    cut_short: false,
                    late: None,
                    ran: Duration::ZERO,
                },
            ),
        ];
        for (program, (file, krate, target)) in programs.iter_mut().zip([
            ("/t/deps/a-0123", "atomos-a", "lib/atomos_a"),
            ("/t/deps/b-4567", "atomos-b", "test/b"),
            ("/t/deps/c-89ab", "atomos-c", "test/c"),
            ("/t/deps/d-cdef", "atomos-d", "test/d"),
        ]) {
            program.recorded = Recorded::new(
                file.to_owned(),
                Vec::new(),
                "/".to_owned(),
                BTreeMap::from([("CARGO_PKG_NAME".to_owned(), krate.to_owned())]),
            );
            program.recorded.target = atomos_conformance::lists::identity::Target::of(target);
        }
        std::fs::write(
            &programs[0].log,
            "running 2 tests\ntest result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; \
             0 filtered out; finished in 0.01s\n\
             test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
        )
        .expect("its log");
        std::fs::write(
            &programs[1].log,
            "test result: FAILED. 1 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n",
        )
        .expect("its log");
        written(results.path(), (&minute(), false), programs.iter()).expect("written");
        let events: Vec<super::ProgramEvent> =
            std::fs::read_to_string(results.path().join(format!("0{}", super::PROGRAM_EVENTS)))
                .expect("the events")
                .lines()
                .map(|line| atomos_json::from_str(line).expect("an event"))
                .collect();
        let said: Vec<String> = events
            .iter()
            .map(|event| {
                format!(
                    "{} {} {} {:?} {:?} {} {} {}",
                    event.event,
                    event.program,
                    event.krate,
                    event.target,
                    event.tests,
                    event.outcome,
                    event.seconds,
                    event.processor
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                "program a-0123 atomos-a Some(\"lib/atomos_a\") Some(3) ok 2 3",
                "program b-4567 atomos-b Some(\"test/b\") Some(2) failed 4 2",
                "program c-89ab atomos-c Some(\"test/c\") None unstarted 0 0",
                "program d-cdef atomos-d Some(\"test/d\") None unstarted 0 0",
            ]
        );
        assert_eq!(super::counted_tests("running 0 tests\n"), None);
    }

    /// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
    /// A program past its deadline: the `.done` line names it, and a second
    /// line says what its deadline was drawn from, which the step's
    /// `DEADLINE` line in `ci/legacy.sh` says (roadmap M0.465).
    #[test]
    fn a_late_program_s_step_says_what_its_deadline_was_drawn_from() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let late = State::Ended {
            status: Status::Hung,
            took: crate::deadline::STEP.unmeasured,
            cores: 0.0,
            spawned: true,
            cut_short: false,
            late: Some(Instant::now()),
            ran: crate::deadline::STEP.unmeasured,
        };
        let programs = [Planned {
            deadline: Deadline {
                within: crate::deadline::STEP.unmeasured,
                basis: Basis::Unmeasured,
            },
            ..ended(results.path(), 0, late)
        }];
        written(results.path(), (&minute(), false), programs.iter()).expect("written");
        assert_eq!(
            std::fs::read_to_string(results.path().join("0.done")).expect("said"),
            format!(
                "hung 1800.0 1800.0 1 1800 1800.0 0 {}\nnever measured here\n",
                results.path().join("0.0.program").display()
            )
        );
    }

    /// Verifies: REQ-CI-612. Technique: partition. Oracle: specification.
    /// The tree's histories of other machines: the history of each other
    /// machine's directory beside the tree's own that holds one, by name;
    /// none where there is no such directory; none, said, where they cannot
    /// be listed.
    #[test]
    fn the_tree_s_histories_of_other_machines_are_those_beside_its_own() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().expect("a directory of the test's own");
        let machines = root.path().join("test-times");
        for (machine, kept) in [
            ("build2", true),
            ("build1", true),
            ("own", true),
            ("none", false),
        ] {
            std::fs::create_dir_all(machines.join(machine)).expect("a machine's directory");
            if kept {
                std::fs::write(machines.join(machine).join("programs.tsv"), "").expect("a history");
            }
        }
        std::fs::write(machines.join("programs.tsv"), "").expect("a file beside them");
        let own = machines.join("own").join("programs.tsv");
        let said = std::cell::RefCell::new(Vec::new());
        let say = |line: String| said.borrow_mut().push(line);
        assert_eq!(
            other_machines(&own, &say),
            [
                machines.join("build1").join("programs.tsv"),
                machines.join("build2").join("programs.tsv")
            ]
        );
        for alone in [
            root.path()
                .join("nothing")
                .join("here")
                .join("programs.tsv"),
            PathBuf::from("/"),
            PathBuf::from("programs.tsv"),
            PathBuf::from("own/programs.tsv"),
        ] {
            assert_eq!(
                other_machines(&alone, &say),
                Vec::<PathBuf>::new(),
                "{alone:?}"
            );
        }
        assert_eq!(said.borrow().len(), 0);
        // The machines' directory this user may enter but not list.
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test makes its own machines' directory unlistable"
        )]
        std::fs::set_permissions(&machines, std::fs::Permissions::from_mode(0o300))
            .expect("made unlistable");
        let unlisted = other_machines(&own, &say);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own machines' directory again"
        )]
        std::fs::set_permissions(&machines, std::fs::Permissions::from_mode(0o700))
            .expect("listable again");
        assert_eq!(unlisted, Vec::<PathBuf>::new());
        assert_eq!(said.borrow().len(), 1);
        assert!(
            said.borrow()[0].starts_with(&format!(
                "programs: the tree's histories of other machines in {} could not be listed: ",
                machines.display()
            )),
            "{:?}",
            said.borrow()
        );
    }

    /// Verifies: REQ-CI-6130. Technique: partition -- a program that ended
    /// red, one cut short and one never started, each cut in the middle of
    /// a line, in a run ended at a red and in one that was not (a stage's,
    /// or one a signal ended). Oracle: REQ-CI-6130: what a program cut
    /// short at a red said is marked, on a line of its own, as none of its
    /// own end; a run not ended at a red is marked nowhere; and in both the
    /// line that names a red program's failure begins a line of its own.
    #[test]
    fn a_program_cut_short_at_a_red_is_marked_so() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let so = |status, cut_short| State::Ended {
            status,
            took: Duration::ZERO,
            cores: 0.0,
            spawned: true,
            cut_short,
            late: None,
            ran: Duration::ZERO,
        };
        let programs = [
            ended(results.path(), 0, so(Status::Exited(101), false)),
            ended(results.path(), 1, so(Status::Hung, true)),
            ended(results.path(), 2, State::Waiting),
        ];
        // Each cut in the middle of a line.
        for program in &programs[..2] {
            std::fs::write(&program.log, "     Running /bin/sh\ntest a ... ").expect("its log");
        }
        let ran = |at_red| {
            written(results.path(), (&minute(), at_red), programs.iter()).expect("written");
            std::fs::read_to_string(results.path().join("0.ran")).expect("said")
        };
        let marked = ran(true);
        assert_eq!(
            marked
                .lines()
                .filter(|line| *line == super::CUT_AT_RED)
                .count(),
            1,
            "{marked}"
        );
        let (red, rest) = marked.split_once(super::CUT_AT_RED).expect("marked");
        assert!(red.contains("\nerror: test failed"), "{marked}");
        assert!(red.ends_with("test a ... \n"), "{marked}");
        assert!(rest.contains("(not started"), "{marked}");
        // A run not ended at a red: no mark, and the red program's failure
        // on a line of its own all the same, where a stage's judging reads
        // it.
        let unmarked = ran(false);
        assert!(!unmarked.contains(super::CUT_AT_RED), "{unmarked}");
        assert!(
            unmarked.contains("test a ... \nerror: test failed"),
            "{unmarked}"
        );
    }

    /// A case of the comparison with 8d677ffd3b's runner: programs, their
    /// history, the machine, a signal, and what that runner did.
    #[derive(Debug, serde::Deserialize)]
    struct Case {
        name: String,
        cores: usize,
        jobs: usize,
        deadline: u64,
        signal: Option<f64>,
        programs: Vec<Planted>,
        python: Seen,
    }

    /// A planted program: `sleep <seconds>; exit <status>`, its median in
    /// the machine's history, none where it never passed there, with the
    /// cores it kept busy.
    #[derive(Debug, serde::Deserialize)]
    struct Planted {
        name: String,
        seconds: f64,
        status: i32,
        median: Option<f64>,
        busy: f64,
    }

    /// What a runner did: each program's start, from the first, and the
    /// step's words.
    #[derive(Debug, serde::Deserialize)]
    struct Seen {
        starts: Vec<(String, f64)>,
        done: Vec<String>,
        ran: String,
    }

    /// The cases, as 8d677ffd3b's runner ran them on a build VM, the
    /// machine's runnable threads taken as none by its own `runnable_now`
    /// parameter, as this replay takes them.
    const FIRST_RUNNER: &str = include_str!("../../tests/fixtures/programs/first-runner.json");

    /// How a case's programs ran on the replay's clock: when each began,
    /// when each ended and when its deadline ended it, and when the run
    /// ended -- by the signal, where one came first.
    struct Clock {
        began: Vec<Option<Duration>>,
        ends: Vec<Option<(Duration, Option<Duration>)>>,
        now: Duration,
    }

    impl Clock {
        /// The programs that run.
        fn running(&self) -> Vec<usize> {
            (0..self.began.len())
                .filter(|index| self.began[*index].is_some() && self.ends[*index].is_none())
                .collect()
        }
    }

    /// `case` through this runner's admission and order on a clock of its
    /// own, as `supervised` looks -- every [`TICK`], and at each program's
    /// end -- on a machine whose threads are the programs' alone.
    fn simulated(case: &Case) -> Clock {
        let share = counted(shared_out(case.cores, case.jobs));
        let need = |planted: &Planted| {
            planted
                .median
                .map_or(share, |_| planted.busy.max(LEAST_NEED))
        };
        let medians: Vec<Option<f64>> =
            case.programs.iter().map(|planted| planted.median).collect();
        let mut pending = ordered(&medians);
        let deadline = Duration::from_secs(case.deadline);
        let signal = case.signal.map(Duration::from_secs_f64);
        let mut clock = Clock {
            began: vec![None; case.programs.len()],
            ends: vec![None; case.programs.len()],
            now: Duration::ZERO,
        };
        let mut unmeasured: Option<usize> = None;
        loop {
            let live = clock.running();
            if (pending.is_empty() && live.is_empty()) || signal.is_some_and(|at| clock.now >= at) {
                return clock;
            }
            let waiting: Vec<Pending> = pending
                .iter()
                .map(|index| Pending {
                    need: need(&case.programs[*index]),
                    known: case.programs[*index].median.is_some(),
                })
                .collect();
            let held: Vec<f64> = live
                .iter()
                .map(|index| need(&case.programs[*index]))
                .collect();
            let ran = unmeasured
                .filter(|index| live.contains(index))
                .and_then(|index| clock.began[index].map(|at| clock.now.saturating_sub(at)));
            let chosen = admitted(
                &waiting,
                &held,
                &[0],
                counted(case.cores),
                case.jobs,
                settled(ran),
            );
            let starting: Vec<usize> = chosen.iter().map(|position| pending[*position]).collect();
            pending.retain(|index| !starting.contains(index));
            for index in starting {
                clock.began[index] = Some(clock.now);
                if case.programs[index].median.is_none() {
                    unmeasured = Some(index);
                }
            }
            let live = clock.running();
            let own = |clock: &Clock, index: usize| {
                clock.began[index]
                    .unwrap_or_default()
                    .saturating_add(Duration::from_secs_f64(case.programs[index].seconds))
            };
            clock.now = live
                .iter()
                .map(|index| own(&clock, *index))
                .fold(clock.now.saturating_add(TICK), Duration::min);
            for index in live {
                let at = clock.began[index].unwrap_or_default();
                if own(&clock, index) <= clock.now {
                    clock.ends[index] = Some((own(&clock, index), None));
                } else if clock.now.saturating_sub(at) > deadline {
                    clock.ends[index] = Some((clock.now, Some(clock.now)));
                }
            }
        }
    }

    /// The programs of `case` as `clock` ran them, their logs in
    /// `results`, each under the case's deadline: ended, past the deadline,
    /// cut short where the run ended first, or never started.
    fn planned_as(case: &Case, clock: &Clock, results: &Path) -> Vec<Planned> {
        let base = Instant::now();
        (0..case.programs.len())
            .map(|index| {
                let state = match (clock.began[index], clock.ends[index]) {
                    (None, _) => State::Waiting,
                    (Some(at), Some((end, late))) => State::Ended {
                        status: if late.is_some() {
                            Status::Hung
                        } else {
                            Status::Exited(case.programs[index].status)
                        },
                        took: end.saturating_sub(at),
                        cores: 0.0,
                        spawned: true,
                        cut_short: false,
                        late: late.map(|late| base + late),
                        ran: late.unwrap_or(end).saturating_sub(at),
                    },
                    (Some(at), None) => State::Ended {
                        status: Status::Hung,
                        took: clock.now.saturating_sub(at),
                        cores: 0.0,
                        spawned: true,
                        cut_short: true,
                        late: None,
                        ran: clock.now.saturating_sub(at),
                    },
                };
                Planned {
                    deadline: Deadline {
                        within: Duration::from_secs(case.deadline),
                        basis: Basis::Floor,
                    },
                    ..ended(results, index, state)
                }
            })
            .collect()
    }

    /// `case` through this runner's admission, order and outcome
    /// ([`simulated`]), its files in `results`: each program's start, and
    /// the step's words.
    fn replayed(case: &Case, results: &Path) -> Seen {
        let clock = simulated(case);
        let step = StepLine {
            deadline: Duration::from_secs(case.deadline),
            ..minute()
        };
        written(
            results,
            (&step, false),
            planned_as(case, &clock, results).iter(),
        )
        .expect("written");
        let read = |name: &str| std::fs::read_to_string(results.join(name)).expect("said");
        // Its first line: the second, where a program was late, is what
        // its deadline was drawn from, which the first runner never said.
        let mut done: Vec<String> = read("0.done")
            .lines()
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        if let Some(named) = done.get_mut(7)
            && named != "-"
        {
            *named = Path::new(named.as_str())
                .file_name()
                .map_or_default(|name| name.to_string_lossy().into_owned());
        }
        let mut starts: Vec<(String, f64)> = (0..case.programs.len())
            .filter_map(|index| {
                clock.began[index].map(|at| (case.programs[index].name.clone(), at.as_secs_f64()))
            })
            .collect();
        starts.sort_by(|left, right| left.1.total_cmp(&right.1));
        Seen {
            starts,
            done,
            ran: read("0.ran"),
        }
    }

    /// `starts` as moments: the programs started within a look's reach
    /// of the moment's first, by name, and when.
    fn moments(starts: &[(String, f64)]) -> Vec<(f64, Vec<String>)> {
        let mut sorted: Vec<&(String, f64)> = starts.iter().collect();
        sorted.sort_by(|left, right| left.1.total_cmp(&right.1));
        let mut moments: Vec<(f64, Vec<String>)> = Vec::new();
        for (name, when) in sorted {
            match moments.last_mut() {
                Some((first, names)) if when - *first < 0.15 => names.push(name.clone()),
                _ => moments.push((*when, vec![name.clone()])),
            }
        }
        for (_, names) in &mut moments {
            names.sort();
        }
        moments
    }

    /// Verifies: REQ-CI-611, REQ-CI-612. Technique: scenario. Oracle:
    /// reference -- 8d677ffd3b's Python runner, run over each case on a
    /// build VM with the machine's threads taken as none
    /// (`tests/fixtures/programs/first-runner.json`); on that VM both
    /// runners, each as the steps start it, gave each case the same
    /// schedule and words. The same programs, times and signal, through
    /// this runner's admission, order and outcome: the programs started
    /// together alike, at the same moments within a quarter second, and the
    /// step's words alike, its seconds within a third of one.
    #[test]
    fn the_runner_schedules_and_says_each_case_as_the_first_runner_did() {
        let cases: Vec<Case> = atomos_json::from_str(FIRST_RUNNER).expect("the cases");
        assert!(cases.len() >= 7, "{} cases", cases.len());
        for case in &cases {
            let results = tempfile::tempdir().expect("a directory of the test's own");
            let seen = replayed(case, results.path());
            let (ours, theirs) = (moments(&seen.starts), moments(&case.python.starts));
            let names = |moments: &[(f64, Vec<String>)]| {
                moments
                    .iter()
                    .map(|(_, names)| names.clone())
                    .collect::<Vec<_>>()
            };
            assert_eq!(names(&ours), names(&theirs), "{}", case.name);
            for ((mine, _), (first, _)) in ours.iter().zip(&theirs) {
                assert!(
                    (mine - first).abs() <= 0.25,
                    "{}: {ours:?} {theirs:?}",
                    case.name
                );
            }
            let (done, said) = (&seen.done, &case.python.done);
            assert_eq!(done.len(), 8, "{}: {done:?}", case.name);
            for index in [0, 3, 4, 6, 7] {
                assert_eq!(done[index], said[index], "{}: {done:?} {said:?}", case.name);
            }
            for index in [1, 2, 5] {
                let close = match (done[index].parse::<f64>(), said[index].parse::<f64>()) {
                    (Ok(mine), Ok(first)) => (mine - first).abs() <= 0.3,
                    _ => done[index] == said[index],
                };
                assert!(close, "{}: {done:?} {said:?}", case.name);
            }
            assert_eq!(seen.ran, case.python.ran, "{}", case.name);
        }
    }
}
