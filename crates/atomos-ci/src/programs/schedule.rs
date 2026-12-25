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
//! `wait4(2)` counts it), the whole machine where it never passed. The next
//! that fits starts where the next in order does not, while the cores the
//! running programs need -- or else the threads the whole machine ran or
//! waited for in the last half second, where those were more -- leave room
//! for it, and while fewer than `jobs` run; one always runs ([`admitted`]).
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
//! has, the deadline it passed (its step's where none did), and the log of
//! the first program that ran past its deadline, or else was cut short
//! (`-` where none did). Then each program's time and cores are kept in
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
use std::fmt::Write as _;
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
use super::kept::{self, Measured};
use super::network;
use super::recorded::{self, Recorded};
use super::stage::NOT_STARTED;
use crate::process::{Exit, Program, Started};

/// How often the machine's load is looked at.
pub const TICK: Duration = Duration::from_millis(50);

/// How far back the looks reach that the room is the least of: the last
/// half second's, however often a program's end brought a look sooner.
const ROOM: Duration = Duration::from_millis(500);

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

/// Which of `pending`, the needs of the programs waiting in order, start
/// now, in the order they start: while fewer than `jobs` run, the first that
/// fits the room -- the `cores` less what the `running` programs need, or
/// the most threads `samples` saw, where that was more -- and the first of
/// all where none runs.
#[must_use]
pub fn admitted(
    pending: &[f64],
    running: &[f64],
    samples: &[usize],
    cores: f64,
    jobs: usize,
) -> Vec<usize> {
    let busy = samples.iter().max().map_or(0.0, |most| {
        f64::from(u32::try_from(*most).unwrap_or(u32::MAX))
    });
    let mut free = cores - running.iter().sum::<f64>().max(busy);
    let mut count = running.len();
    let mut taken: Vec<usize> = Vec::new();
    while count < jobs {
        let mut waiting = (0..pending.len()).filter(|index| !taken.contains(index));
        let fits = waiting.clone().find(|index| pending[*index] <= free);
        let Some(next) = fits.or_else(|| waiting.next().filter(|_| count == 0)) else {
            break;
        };
        taken.push(next);
        count += 1;
        free -= pending[next];
    }
    taken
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
    },
}

/// One program of a step.
#[derive(Debug)]
struct Planned {
    step: usize,
    recorded: Recorded,
    arguments: Vec<String>,
    network: Network,
    key: String,
    log: PathBuf,
    need: f64,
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
        let refused = if !replaced.is_empty() {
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
            let program = Program::new(&words[0])
                .args(&words[1..])
                .current_dir(&self.recorded.directory)
                .environment(&self.recorded.environment);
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
        };
        Ok(())
    }

    /// Reaped, now that it has ended: its time, its cores and its status.
    /// One that is not running is left as it is.
    fn reaped(&mut self, cut_short: bool) {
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
                }
            }
            other => other,
        };
    }

    /// Left to the kernel, which still holds it after the run's grace and
    /// its kill (a process in state D ends when the kernel lets go of it):
    /// never waited for, and so never reaped by a drop that would wait. It
    /// hung: past its deadline where it ran past it, and kept so, else cut
    /// short with the run. One that is not running is left as it is.
    fn abandoned(&mut self) {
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
/// Where a recording or a history cannot be read, or a step's files
/// cannot be written.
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
    let cores = std::thread::available_parallelism().map_or(1.0, |cores| {
        f64::from(u32::try_from(cores.get()).unwrap_or(u32::MAX))
    });
    let mut programs = planned(setting, steps, &known, &own, cores)?;
    // Noted from here on, once the programs are planned: a signal before
    // ends the runner as it would end any program, before it started one
    // -- the planning's own `sha256sum` would take it for its own end.
    note_signals(&[Signal::INT, Signal::TERM, Signal::HUP]).map_err(Error::Signals)?;
    let medians: Vec<Option<f64>> = programs
        .iter()
        .map(|program| known.get(&program.key).and_then(Measured::median))
        .collect();
    let signal = supervised(setting, &mut programs, ordered(&medians), cores)?;
    let lines = history_lines(setting, &programs);
    for (number, step) in steps.iter().enumerate() {
        written(
            setting,
            step,
            programs.iter().filter(|program| program.step == number),
        )?;
    }
    for path in [&setting.history, &setting.times] {
        if let Err(error) = kept::kept_in(path, &lines, kept::KEPT_LINES, kept::KEPT_RUNS) {
            output.error(&format!(
                "programs: the programs' times could not be kept in {}: {}",
                path.display(),
                atomos_error::said(&error)
            ));
        }
    }
    // A signal that came while the files were written ends the run as
    // one before them would have.
    Ok(signal.or_else(noted_signal).map_or(0, |signal| {
        u8::try_from(128 + signal.as_raw()).unwrap_or(u8::MAX)
    }))
}

/// The programs of `steps`, each run of each recorded program as
/// `setting`'s list says, with its need by `known`, the machine's history,
/// and its deadline by `own`, the tree's, on a machine of `cores`.
fn planned(
    setting: &Setting,
    steps: &[StepLine],
    known: &HashMap<String, Measured>,
    own: &HashMap<String, Measured>,
    cores: f64,
) -> Result<Vec<Planned>, Error> {
    let mut programs: Vec<Planned> = Vec::new();
    for (number, step) in steps.iter().enumerate() {
        for recorded in recorded::read(&step.recorded)? {
            let runs = match step.network {
                Network::Own => setting.bound.runs(&recorded),
                Network::Machine => vec![super::bound::Run {
                    arguments: recorded.arguments.clone(),
                    network: Network::Machine,
                }],
            };
            for run in runs {
                let index = programs
                    .iter()
                    .filter(|program: &&Planned| program.step == number)
                    .count();
                programs.push(Planned {
                    step: number,
                    log: setting
                        .results
                        .join(format!("{}.{index}.program", step.number)),
                    need: cores,
                    deadline: step.deadline,
                    key: String::new(),
                    arguments: run.arguments,
                    network: run.network,
                    recorded: recorded.clone(),
                    state: State::Waiting,
                });
            }
        }
    }
    // Each program's key, all taken at once; then its need by the
    // machine's history and its deadline by the tree's.
    let named: Vec<(&str, &[String], Option<&str>)> = programs
        .iter()
        .map(|program| {
            (
                program.recorded.program.as_str(),
                program.arguments.as_slice(),
                program
                    .recorded
                    .environment
                    .get("CARGO_PKG_NAME")
                    .map(String::as_str),
            )
        })
        .collect();
    let keys = kept::keys_of(&named).map_err(Error::Keys)?;
    let empty = Measured::default();
    for (program, key) in programs.iter_mut().zip(keys) {
        program.need = known.get(&key).unwrap_or(&empty).need(cores);
        program.deadline = own
            .get(&key)
            .unwrap_or(&empty)
            .deadline(setting.floor, steps[program.step].deadline, setting.ceiling)
            .within;
        program.key = key;
    }
    Ok(programs)
}

/// The histories' lines of `programs`: one a program that ran and was not
/// cut short.
fn history_lines(setting: &Setting, programs: &[Planned]) -> String {
    let when = jiff::Timestamp::now().as_second();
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
            let _ = writeln!(
                lines,
                "{when}\t{}\t{}\t{:.1}\t{result}\t{cores:.2}\t{}",
                setting.tier,
                setting.commit,
                took.as_secs_f64(),
                program.key
            );
        }
    }
    lines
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
        let needs: Vec<f64> = pending.iter().map(|index| programs[*index].need).collect();
        let held: Vec<f64> = programs
            .iter()
            .filter(|program| program.running())
            .map(|program| program.need)
            .collect();
        let chosen = admitted(&needs, &held, &samples, cores, setting.jobs);
        let starting: Vec<usize> = chosen.iter().map(|position| pending[*position]).collect();
        pending.retain(|index| !starting.contains(index));
        for index in starting {
            let program = &mut programs[index];
            program.start(&setting.driver)?;
            if let State::Running(started, _) = &program.state {
                watched(started.id(), index, &ended)?;
            }
        }
        if let Ok(index) = heard.recv_timeout(TICK) {
            programs[index].reaped(false);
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
    // lets go, after this program.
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
            programs[index].reaped(true);
        }
    }
    for program in programs.iter_mut() {
        program.abandoned();
    }
    Ok(signal)
}

/// The files of `step`, from what its `programs` said.
fn written<'a>(
    setting: &Setting,
    step: &StepLine,
    programs: impl Iterator<Item = &'a Planned>,
) -> Result<(), Error> {
    let programs: Vec<&Planned> = programs.collect();
    let mut ran: Vec<u8> = Vec::new();
    let mut took = Duration::ZERO;
    let mut slowest = Duration::ZERO;
    let mut late: Option<(&Planned, Instant)> = None;
    let mut cut: Option<&Planned> = None;
    let mut cut_any = false;
    let mut failed = false;
    for program in &programs {
        if let State::Ended {
            status,
            took: own,
            cut_short,
            late: when,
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
                && late.is_none_or(|(_, first)| when < first)
            {
                late = Some((program, when));
            }
            if cut_short {
                cut_any = true;
                cut = cut.or(Some(program));
            }
        } else {
            cut_any = true;
            let _ = writeln!(ran, "     Running {}", program.recorded.program);
            let _ = writeln!(ran, "(not started: the run was ended first)");
        }
    }
    let outcome = if late.is_some() {
        HUNG
    } else if cut_any {
        ENDED
    } else if failed {
        "failed"
    } else {
        "ok"
    };
    let named = late.map(|(program, _)| program).or(cut).map_or_else(
        || "-".to_owned(),
        |program| program.log.display().to_string(),
    );
    let deadline = late.map_or(step.deadline, |(program, _)| program.deadline);
    let write = |name: String, bytes: &[u8]| {
        let path = setting.results.join(name);
        std::fs::write(&path, bytes).map_err(|source| Error::Written { path, source })
    };
    write(format!("{}.ran", step.number), &ran)?;
    write(
        format!("{}.done", step.number),
        format!(
            "{outcome} {:.1} {:.1} {} {:.0} {named}\n",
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
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use atomos_syscall_process::process::{Pid, Signal, kill_process_group, wait4};

    use super::{
        Error, Network, Planned, State, Status, StepLine, admitted, ordered, runnable,
        runnable_now, steps,
    };
    use crate::process::Program;
    use crate::programs::recorded::Recorded;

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

    /// Verifies: REQ-CI-611. Technique: partition. Oracle: specification.
    /// No room, room, a program that needs the whole machine, the bound of
    /// jobs: 0144 point 3.
    #[test]
    fn programs_start_as_the_machine_has_room_and_one_always_runs() {
        // No room: the machine's threads fill it; one runs all the same.
        assert_eq!(
            admitted(&[0.01, 0.01, 0.01], &[], &[10_000], 64.0, 3),
            vec![0]
        );
        // Room: three that need little start together, up to `jobs`.
        assert_eq!(
            admitted(&[0.01, 0.01, 0.01], &[], &[0], 64.0, 3),
            vec![0, 1, 2]
        );
        assert_eq!(
            admitted(&[0.01, 0.01, 0.01], &[], &[0], 64.0, 2),
            vec![0, 1]
        );
        // One never measured needs the machine: alone.
        assert_eq!(admitted(&[64.0, 64.0], &[], &[0], 64.0, 3), vec![0]);
        assert_eq!(
            admitted(&[64.0, 0.1], &[64.0], &[0], 64.0, 3),
            Vec::<usize>::new()
        );
        // The next that fits starts where the next in order does not.
        assert_eq!(
            admitted(&[64.0, 0.1, 0.1], &[1.0], &[0], 64.0, 3),
            vec![1, 2]
        );
        // The running programs' need, where it is more than the threads.
        assert_eq!(
            admitted(&[2.0], &[63.0], &[1], 64.0, 3),
            Vec::<usize>::new()
        );
        assert_eq!(admitted(&[], &[], &[], 64.0, 3), Vec::<usize>::new());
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
            key: "- build sleep 000000000000".to_owned(),
            log: PathBuf::from("/dev/null"),
            need: 1.0,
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
            program.reaped(cut);
            let reaped = matches!(
                program.state,
                State::Ended { status, spawned: true, cut_short, late: when, .. }
                    if status == wanted && cut_short == (cut && !late) && when.is_some() == late
            );
            assert!(reaped, "{:?}", program.state);
            program.reaped(cut);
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
            program.abandoned();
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
            program.abandoned();
            assert!(matches!(
                program.state,
                State::Ended {
                    status: Status::Hung,
                    ..
                }
            ));
        }
    }
}
