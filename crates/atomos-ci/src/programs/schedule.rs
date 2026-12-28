// SPDX-License-Identifier: Apache-2.0

//! Every program of every step run side by side (decision 0144, point 3),
//! the slowest first, as many at once as the machine has cores for.
//!
//! **The order.** The slowest first by the machine's history -- the median
//! of each program's last [`kept::MEDIAN_OF`] passing times there in the tier, in
//! any tree -- one never timed before all of them; the order cargo started
//! them in among equals.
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
//! So the programs never ask more of the machine than it has, as `make -l`
//! keeps a build, and no test -- a window's least of all -- waits long for
//! a core. The machine's load is looked at on a clock, every [`TICK`] --
//! the kernel says no event when it changes -- and the deadlines and a
//! noted signal at each look. A program's end is an event, which a thread
//! of its own waits for (`waitid(2)`) and hands on at once.
//!
//! **The deadline.** Each program to its own, from its own start: the
//! CI's rule over its runs in the tree's history, its step's where it
//! never ran there ([`Measured::deadline`]). Past it, its group is asked to
//! end and ended a [`crate::process::GRACE`] later, and it counts as hung.
//! The machine's history orders and admits; only the tree's decides a
//! verdict, which another tree's runs of a program of the same name -- a
//! test split, or hung, on another branch -- never move.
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
//! none did. Then each program's time and cores are kept in
//! both histories ([`super::kept`]) -- never of one cut short or not
//! started. A history that cannot be written is said and fails nothing:
//! times are kept for the order and the deadlines, and are no test.
//!
//! **A signal** -- `SIGINT`, `SIGTERM`, `SIGHUP` -- asks every program's
//! group to end, ends each left [`ENDED_GRACE`] later, waits as long again
//! and no longer, writes the steps' files with what was said, and the run
//! ends with 128 and the signal's number -- also where the signal came
//! while the files were written.

use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{
    Pid, Signal, WaitId, WaitIdOptions, note_signals, noted_signal, waitid,
};

use super::bound::{MachineBound, Network};
use super::forking::{self, Forking, Listing, Sharing, Unlisted};
use super::kept::{self, Measured};
use super::network;
use super::recorded::{self, Recorded};
use super::stage::NOT_STARTED;
use crate::process::{Exit, Program, Started};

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

/// What a run is given.
#[derive(Debug, Clone)]
pub struct Setting {
    /// How many programs run at once, at most.
    pub jobs: usize,
    /// The least deadline.
    pub floor: Duration,
    /// The most a hang raises a deadline to.
    pub ceiling: Duration,
    /// The machine's history: the order and the needs.
    pub history: PathBuf,
    /// The tree's history: the deadlines.
    pub times: PathBuf,
    /// The tier the times are kept under.
    pub tier: String,
    /// The commit the times are kept with.
    pub commit: String,
    /// Where the steps' files are written.
    pub results: PathBuf,
    /// The driver's own program, the namespace's stage.
    pub driver: PathBuf,
    /// What needs the machine's network.
    pub bound: MachineBound,
    /// The tests that start a process, each run alone.
    pub forking: Forking,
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

/// Why the steps could not be read or run.
#[derive(Debug, thiserror::Error)]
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
    /// The programs' keys could not be taken.
    #[error("the programs' keys could not be taken")]
    Keys(#[source] crate::secrets::Undigested),
    /// A program's end could not be asked of the kernel.
    #[error("a program's end could not be asked of the kernel")]
    Waited(#[source] std::io::Error),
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
    deadline: Duration,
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
            let mut environment = self.recorded.environment.clone();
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

/// Every program of `steps`, run as the module says with `setting`; the
/// run's status: 0 where every program ran, 128 and the signal's number
/// where one ended the run.
///
/// # Errors
///
/// Where a recording cannot be read, the run's signals cannot be noted
/// or its programs supervised, or a step's files cannot be written. A
/// history is never the run's error: one that cannot be read or kept is
/// said.
pub fn run(setting: &Setting, steps: &[StepLine]) -> Result<u8, Error> {
    let output = atomos_output::Output::new(false);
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
    let known = kept::measured(&read(&setting.history), &setting.tier);
    let own = kept::measured(&read(&setting.times), &setting.tier);
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let share = counted(shared_out(cores, setting.jobs));
    let cores = counted(cores);
    let mut programs = planned(setting, steps, &known, &own, share, &output)?;
    // Noted from here on, once the programs are planned: a signal before
    // ends the runner as it would end any program, before it started one
    // -- the planning's own `sha256sum` would take it for its own end.
    note_signals(&[Signal::INT, Signal::TERM, Signal::HUP]).map_err(Error::Signals)?;
    let medians: Vec<Option<f64>> = programs
        .iter()
        .map(|program| known.get(&program.key).and_then(Measured::median))
        .collect();
    let signal = supervised(setting, &mut programs, ordered(&medians), cores)?;
    for (number, step) in steps.iter().enumerate() {
        written(
            &setting.results,
            step,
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

/// The programs of `steps`, each run of each recorded program as
/// `setting`'s lists say, with its need by `known`, the machine's history
/// -- `share` where it never passed there; a test run alone that it never
/// passed needs what its program was measured at (decision 0144, point 3,
/// amended 2026-12-28) -- and its deadline by `own`, the tree's. How long
/// the programs a list names a test of took to list their tests is said
/// to `output`.
fn planned(
    setting: &Setting,
    steps: &[StepLine],
    known: &HashMap<String, Measured>,
    own: &HashMap<String, Measured>,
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
                deadline: steps[number].deadline,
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
    let mut keys = kept::keys_of(&named).map_err(Error::Keys)?.into_iter();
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
        program.deadline = own
            .get(&key)
            .unwrap_or(&empty)
            .deadline(setting.floor, steps[program.step].deadline, setting.ceiling)
            .within;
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
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((number, recorded)) = each.get(index) else {
                        break;
                    };
                    let network = steps[*number].network;
                    let runs = setting.bound.runs(&setting.forking, recorded, network, || {
                        listings.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        listed(recorded, &setting.results)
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

/// How long a program may take to list its tests.
const LISTED_WITHIN: Duration = Duration::from_mins(2);

/// The tests `recorded` has and runs as its step hands it its words, as it
/// lists them itself (`--list`, libtest's, which chooses as a run does):
/// or why it could not say. libtest's listing holds the ignored tests too,
/// which a run asked for neither `--ignored` nor `--include-ignored` does
/// not run: those its listing under `--ignored` names are taken away from
/// those it runs. Its coverage counters, where it is measured, go to a
/// file of `results`, which no report reads: a listing is no test.
fn listed(recorded: &Recorded, results: &Path) -> Result<Listing, Unlisted> {
    let every = listing(recorded, results, &[])?;
    if recorded
        .arguments
        .iter()
        .any(|word| word == "--ignored" || word == "--include-ignored")
    {
        return Ok(Listing {
            asked: every.clone(),
            every,
        });
    }
    let ignored = listing(recorded, results, &["--ignored"])?;
    Ok(Listing {
        asked: every
            .iter()
            .filter(|test| !ignored.contains(test))
            .cloned()
            .collect(),
        every,
    })
}

/// The tests `recorded` lists, handed its step's words and `more`: each
/// line `<name>: test`, as many as libtest's count after them says. Its
/// words of its output alone -- `--quiet`, `-q`, `--format` -- are not
/// handed, so that it says that count.
fn listing(recorded: &Recorded, results: &Path, more: &[&str]) -> Result<Vec<String>, Unlisted> {
    let mut environment = recorded.environment.clone();
    if environment.contains_key("LLVM_PROFILE_FILE") {
        environment.insert(
            "LLVM_PROFILE_FILE".to_owned(),
            results.join("listed-%p.profraw").display().to_string(),
        );
    }
    let mut words = Vec::new();
    let mut handed = recorded.arguments.iter();
    while let Some(word) = handed.next() {
        match word.as_str() {
            "--quiet" | "-q" => {}
            "--format" => {
                handed.next();
            }
            _ if word.starts_with("--format=") => {}
            _ => words.push(word.as_str()),
        }
    }
    let said = Program::new(&recorded.program)
        .args(words)
        .args(more)
        .arg("--list")
        .current_dir(&recorded.directory)
        .environment(&environment)
        .output(LISTED_WITHIN)
        .map_err(|error| Unlisted::Unrun {
            why: atomos_error::said(&error),
        })?;
    if !said.exit.success() {
        return Err(Unlisted::Failed {
            status: said.exit.status().to_string(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    let output = String::from_utf8_lossy(&said.output);
    let tests: Vec<String> = output
        .lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .map(str::to_owned)
        .collect();
    // libtest's last line: `<n> tests, <m> benchmarks`, `1 test` for one.
    let counted = output.lines().rev().find_map(|line| {
        let (count, _) = line.split_once(", ")?;
        count
            .strip_suffix(" tests")
            .or_else(|| count.strip_suffix(" test"))?
            .parse::<usize>()
            .ok()
    });
    match counted {
        Some(count) if count == tests.len() => Ok(tests),
        Some(counted) => Err(Unlisted::Miscounted {
            counted,
            named: tests.len(),
        }),
        None => Err(Unlisted::Uncounted),
    }
}

/// The programs' times kept in both histories; what could not be kept,
/// each said as a line. Times order and bound the next run's programs and
/// are no test, so nothing here ends the run or changes its verdict.
fn kept_times(setting: &Setting, programs: &[Planned]) -> Vec<String> {
    let lines = match history_lines(setting, programs) {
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
                &setting.commit,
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

/// `programs` run in `order` until all have ended or a signal came, which
/// it returns.
///
/// # Errors
///
/// Where a program's log could not be written, or its end could not be
/// asked of the kernel: the programs it started are ended with their
/// groups and reaped as they are dropped.
fn supervised(
    setting: &Setting,
    programs: &mut [Planned],
    order: Vec<usize>,
    cores: f64,
) -> Result<Option<Signal>, Error> {
    let (ended, heard) = mpsc::channel();
    let mut pending = order;
    let mut looks: Vec<(Instant, usize)> = Vec::new();
    // The program never measured started last, which the next waits for.
    let mut unmeasured: Option<usize> = None;
    let mut signal = None;
    while !pending.is_empty() || programs.iter().any(Planned::running) {
        if let Some(noted) = noted_signal() {
            signal = Some(noted);
            break;
        }
        let now = Instant::now();
        looks.push((now, runnable_now()));
        looks.retain(|(when, _)| now.duration_since(*when) <= ROOM);
        let samples: Vec<usize> = looks.iter().map(|(_, threads)| *threads).collect();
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
        let chosen = admitted(&waiting, &held, &samples, cores, setting.jobs, settled(ran));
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
                started.hold_to(program.deadline).map_err(Error::Waited)?;
            }
        }
    }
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

/// The files of `step`, in `results`, from what its `programs` said.
fn written<'a>(
    results: &Path,
    step: &StepLine,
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
            ran.extend(std::fs::read(&program.log).unwrap_or_default());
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
            }
        } else {
            unstarted += 1;
            let _ = writeln!(ran, "     Running {}", program.recorded.program);
            let _ = writeln!(ran, "(not started: the run was ended first)");
        }
    }
    let outcome = if late.is_some() {
        HUNG
    } else if !cut.is_empty() || unstarted > 0 {
        ENDED
    } else if failed {
        "failed"
    } else {
        "ok"
    };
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
        programs[position].deadline
    });
    let write = |name: String, bytes: &[u8]| {
        let path = results.join(name);
        std::fs::write(&path, bytes).map_err(|source| Error::Written { path, source })
    };
    write(format!("{}.ran", step.number), &ran)?;
    write(
        format!("{}.done", step.number),
        format!(
            "{outcome} {:.1} {:.1} {} {:.0} {ran_for} {unstarted} {named}\n",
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
    use std::collections::{BTreeMap, HashMap};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use atomos_syscall_process::process::{Pid, Signal, kill_process_group, wait4};

    use super::{
        Error, Network, Pending, Planned, ROOM, Setting, State, Status, StepLine, TICK, admitted,
        counted, cut_short_longest, history_lines, kept_times, ordered, runnable, runnable_now,
        settled, shared_out, steps, written,
    };
    use crate::process::Program;
    use crate::programs::forking::{Listing, Sharing, Unlisted};
    use crate::programs::kept::{self, LEAST_NEED, Measured};
    use crate::programs::recorded::Recorded;
    use crate::programs::stage::NOT_STARTED;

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
            deadline: Duration::ZERO,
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

    /// Verifies: REQ-CI-6131. Technique: fault-injection. Oracle:
    /// specification. A program's own list of the tests its step's words
    /// ask for, read from its `--list` without its words of output, its
    /// ignored taken away unless the step runs them; its coverage counters
    /// kept out of the report's files, where it is measured.
    #[test]
    fn a_program_lists_the_tests_its_step_asks_for_itself() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let listing = |script: &str, words: &[String], environment: &[(&str, &str)]| {
            let mut arguments = vec!["-c".to_owned(), script.to_owned()];
            arguments.extend(words.iter().cloned());
            let recorded = Recorded::new(
                "/bin/sh".to_owned(),
                arguments,
                "/".to_owned(),
                environment
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            );
            super::listed(&recorded, results.path())
        };
        let owned = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        // Its words and libtest's: `--ignored` names the ignored alone.
        let script = "if [ \"$1\" = --ignored ]; then printf 'b::first: test\\n\\n1 test, 0 benchmarks\\n'; \
                      else printf '%s: test\\nb::first: test\\nc: test\\nlong: benchmark\\n\\n3 tests, 1 benchmark\\n' \
                      \"${LLVM_PROFILE_FILE-unmeasured}\"; fi; test \"$0\" = run";
        let run = |words: &[&str]| -> Vec<String> {
            ["run"]
                .iter()
                .chain(words)
                .map(|word| (*word).to_owned())
                .collect()
        };
        assert_eq!(
            listing(script, &run(&["-q"]), &[("PATH", "/usr/bin:/bin")]),
            Ok(Listing {
                every: owned(&["unmeasured", "b::first", "c"]),
                asked: owned(&["unmeasured", "c"]),
            })
        );
        assert_eq!(
            listing(
                script,
                &run(&["--format", "terse"]),
                &[
                    ("PATH", "/usr/bin:/bin"),
                    ("LLVM_PROFILE_FILE", "/run/kept.profraw")
                ]
            ),
            Ok(Listing {
                every: vec![
                    results
                        .path()
                        .join("listed-%p.profraw")
                        .display()
                        .to_string(),
                    "b::first".to_owned(),
                    "c".to_owned()
                ],
                asked: vec![
                    results
                        .path()
                        .join("listed-%p.profraw")
                        .display()
                        .to_string(),
                    "c".to_owned()
                ],
            })
        );
        // A step that runs the ignored: what it lists, whole.
        assert_eq!(
            listing(script, &run(&["--ignored"]), &[("PATH", "/usr/bin:/bin")]),
            Ok(Listing {
                every: owned(&["b::first"]),
                asked: owned(&["b::first"]),
            })
        );
    }

    /// Verifies: REQ-CI-6131. Technique: fault-injection. Oracle:
    /// specification. A listing that ends failed, names other than its
    /// count, or has no count, and a program that cannot be started, each
    /// said why.
    #[test]
    fn a_listing_that_fails_or_miscounts_is_said_why() {
        let results = tempfile::tempdir().expect("a directory of the test's own");
        let listing = |script: &str, words: &[String], environment: &[(&str, &str)]| {
            let mut arguments = vec!["-c".to_owned(), script.to_owned()];
            arguments.extend(words.iter().cloned());
            let recorded = Recorded::new(
                "/bin/sh".to_owned(),
                arguments,
                "/".to_owned(),
                environment
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            );
            super::listed(&recorded, results.path())
        };
        let run = |words: &[&str]| -> Vec<String> {
            ["run"]
                .iter()
                .chain(words)
                .map(|word| (*word).to_owned())
                .collect()
        };
        assert_eq!(
            listing(
                "printf 'a: test\\nb: test\\n\\n1 test, 0 benchmarks\\n'",
                &run(&["--include-ignored"]),
                &[("PATH", "/usr/bin:/bin")]
            ),
            Err(Unlisted::Miscounted {
                counted: 1,
                named: 2
            })
        );
        assert_eq!(
            listing(
                "printf '{\"type\": \"test\"}\\n'",
                &run(&["--include-ignored"]),
                &[("PATH", "/usr/bin:/bin")]
            ),
            Err(Unlisted::Uncounted)
        );
        assert_eq!(
            listing("echo 'no such option' >&2; exit 3", &run(&[]), &[]),
            Err(Unlisted::Failed {
                status: "3".to_owned(),
                said: "no such option".to_owned()
            })
        );
        // A program that cannot be started.
        let gone = super::listed(
            &Recorded::new(
                "/no-such-program".to_owned(),
                Vec::new(),
                "/".to_owned(),
                std::collections::BTreeMap::new(),
            ),
            results.path(),
        )
        .expect_err("not started");
        assert!(
            matches!(&gone, Unlisted::Unrun { why } if why.contains("/no-such-program")),
            "{gone:?}"
        );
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
                commit: "abc1234".to_owned(),
                results: results.path().to_owned(),
                driver: PathBuf::from("/none"),
                bound: crate::programs::bound::MachineBound::default(),
                forking: crate::programs::forking::Forking::read(&list).expect("the list read"),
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
            known: &HashMap<String, Measured>,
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
                known,
                &HashMap::new(),
                1.0,
                &atomos_output::Output::new(false),
            )
            .expect("planned")
        }
    }

    /// The lister's answer: `a` and `b::first`, neither ignored.
    const BOTH: &str = "if [ \"$1\" = --ignored ]; then printf '\\n0 tests, 0 benchmarks\\n'; \
                        else printf 'a: test\\nb::first: test\\n\\n2 tests, 0 benchmarks\\n'; fi";

    /// Verifies: REQ-CI-6131, REQ-CI-6133. Technique: fault-injection.
    /// Oracle: specification. A step's program with a listed test, planned
    /// as the runner runs it: its other tests side by side, told so, the
    /// listed one alone, told so; one whose tests cannot be listed, and one
    /// that lacks its listed test, planned once, kept from starting, saying
    /// why.
    #[test]
    fn a_program_with_a_listed_test_is_planned_apart_or_kept_from_starting() {
        let planting = Planting::new();
        let apart = planting.planned(BOTH, &HashMap::new(), &[]);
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
            planting.planned("echo 'no such option' >&2; exit 3", &HashMap::new(), &[]);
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
            &HashMap::new(),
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
        let needs = |known: &HashMap<String, Measured>| -> Vec<(bool, f64)> {
            planting
                .planned(BOTH, known, &[])
                .iter()
                .map(|program| (program.known, program.need))
                .collect()
        };
        assert_eq!(needs(&HashMap::new()), [(false, 1.0), (true, 1.0)]);
        let whole = kept::keys_of(&[(
            planting.lister.display().to_string().as_str(),
            &[][..],
            Some("planted"),
        )])
        .expect("its key")
        .remove(0);
        let measured = HashMap::from([(
            whole,
            Measured {
                passed: vec![(2.0, 3.0)],
                timed: Vec::new(),
            },
        )]);
        assert_eq!(needs(&measured), [(true, 3.0), (true, 3.0)]);
    }

    /// Verifies: REQ-CI-6133. Technique: scenario. Oracle: specification.
    /// The programs of a step, listed or not, planned in cargo's order,
    /// their listings taken at once.
    #[test]
    fn a_step_s_programs_are_planned_in_cargo_s_order_their_listings_at_once() {
        let planting = Planting::new();
        let others: Vec<Recorded> = (0..6)
            .map(|number| Planting::start(&planting.results.path().join(format!("other-{number}"))))
            .collect();
        let ordered: Vec<String> = planting
            .planned(BOTH, &HashMap::new(), &others)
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
            deadline: Duration::from_secs(60),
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
            commit: "abc1234".to_owned(),
            results: results.path().to_owned(),
            driver: PathBuf::from("/none"),
            bound: crate::programs::bound::MachineBound::default(),
            forking: crate::programs::forking::Forking::default(),
        };
        let lines = history_lines(&setting("feature"), &programs).expect("written");
        assert_eq!(lines.lines().count(), 1, "{lines}");
        let known = crate::programs::kept::measured(&lines, "feature");
        assert_eq!(known["- build sh 000000000000"].passed, vec![(1.5, 0.5)]);
        assert_eq!(
            history_lines(&setting(""), &programs),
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
            commit: "abc1234".to_owned(),
            results: results.path().to_owned(),
            driver: PathBuf::from("/none"),
            bound: crate::programs::bound::MachineBound::default(),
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
        written(results.path(), &minute(), programs.iter()).expect("written");
        assert_eq!(
            std::fs::read_to_string(results.path().join("0.done")).expect("said"),
            format!(
                "ended 15.3 12.3 3 60 12.3 1 {}\n",
                results.path().join("0.1.program").display()
            )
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
                    deadline: Duration::from_secs(case.deadline),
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
        written(results, &step, planned_as(case, &clock, results).iter()).expect("written");
        let read = |name: &str| std::fs::read_to_string(results.join(name)).expect("said");
        let mut done: Vec<String> = read("0.done")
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
