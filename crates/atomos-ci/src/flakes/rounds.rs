// SPDX-License-Identifier: Apache-2.0

//! The rounds: every test program of the scope run again and again, each
//! round under the next row of the conditions ([`super::conditions`]),
//! side by side, so that a test that passes only now and then fails here.
//!
//! Every program of a round runs beside others, [`Setting::jobs`] at a
//! time: those the kept count ([`super::record`], [`Setting::kept`]) and
//! this run hold least run first -- over every row, then under the
//! round's -- equals in an order drawn from the seed and the round's row
//! and visit. The load of the
//! others is part of the conditions. A program's run is bounded by
//! three times what it took the first time it passed under the same row,
//! never less than [`Setting::floor`]; before it passed under that row, by
//! [`Setting::unmeasured`] -- one thread is the sum of what libtest's
//! threads did side by side, so a bound learnt under one row holds no
//! other. Past its bound its group is asked to end, and ended a
//! [`atomos_syscall_process::supervision::GRACE`] later.
//!
//! Where the job runs in a run, each program starts too only once the
//! run's jobserver has handed it the cores the machine's history measured
//! it to keep busy ([`Admission`]): the one admission pool the test
//! programs of every test job and every cargo of the run share, so that
//! the rounds run beside the affected tests rather than after them, on
//! what the machine has left (archreview-r93 R93-8).
//!
//! No program starts once [`Setting::budget`] is spent: the rounds run
//! whole until then, and a round the budget ends is said with how many of
//! its programs ran. The programs it left are the least run, so they are
//! first in the next run.
//!
//! The runner waits for events, never for a while: a thread of its own
//! waits for any program's end (`waitid(2)`, `WNOWAIT`, which leaves the
//! program to be reaped by its [`atomos_syscall_process::supervision::Started`], so that its
//! group's ID is no other's until then) and tells the runner, which
//! otherwise wakes for the next edge of a starved window, a program's
//! bound, or the next sample of the processors' pressure stall information
//! -- a measurement's interval, [`SAMPLED`], the most of which each program
//! is said with.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use atomos_syscall_process::control_group::pressure;
use atomos_syscall_process::process::{WaitId, WaitIdOptions, noted_signal, waitid};
use atomos_syscall_process::supervision::{Exit, RELAYED, Started};

use super::bound::{Bound, Listed};
use super::conditions::{self, Condition, Draw, OWN_PORTS, Place, ROWS, STARVED_QUOTA, UNSTARVED};
use super::enter::{Conditions, UNENTERED};
use super::groups::{self, Starving};
use crate::process::Program;
use crate::programs::bound::Network;
use crate::programs::pool;
use crate::programs::schedule::{Pending, settled};
use crate::programs::stage::NOT_STARTED;

/// How often the processors' pressure is sampled while programs run.
pub const SAMPLED: Duration = Duration::from_secs(1);

/// The processors' pressure stall information (`some`, over ten seconds)
/// from which a failure is said to be under overload: nine tenths of the
/// time at least one task that could run waited for a processor.
pub const OVERLOAD: f64 = 90.0;

/// A test program of the scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unit {
    /// Its file.
    pub program: PathBuf,
    /// Its crate's directory, which it runs in, as cargo runs it.
    pub directory: PathBuf,
    /// Its crate, named by its directory, as every crate of the workspace
    /// is.
    pub krate: String,
    /// Its target, as cargo names it: `<kind>/<name>`.
    pub target: String,
    /// The tests of it the rounds run, by their full names, each handed
    /// with `--exact` (the rounds' `words`): the tests a change adds or edits, in a
    /// change's run ([`super::Scope::Tests`]); every test where none are
    /// named.
    pub tests: Option<Vec<String>>,
}

/// How the rounds run.
#[derive(Debug)]
pub struct Setting<'a> {
    /// The programs.
    pub units: &'a [Unit],
    /// How many rounds, at most.
    pub rounds: u32,
    /// The rows the rounds take in turn, by number from one.
    pub rows: Vec<usize>,
    /// How many programs run at once.
    pub jobs: usize,
    /// A program's bound before it passed under its row.
    pub unmeasured: Duration,
    /// A program's bound at the least.
    pub floor: Duration,
    /// After how long no program starts.
    pub budget: Duration,
    /// What every draw is drawn from.
    pub seed: String,
    /// Where the logs of what failed are kept.
    pub out: PathBuf,
    /// The tests bound to the machine.
    pub bound: Listed,
    /// The driver's own program, which starts each program under its
    /// conditions (`cargo xtask __flakes enter`).
    pub enter: PathBuf,
    /// The groups of the starved row, where the job's scope was laid.
    pub starving: Option<&'a Starving>,
    /// The processors the machine has, which libtest's thread counts are
    /// reckoned by.
    pub processors: usize,
    /// How often each program ran under each row before this run, as the
    /// kept count holds it ([`super::record::Record::counts`]): a list a
    /// program, a count a row. None known for a program it does not reach.
    pub kept: Vec<Vec<u32>>,
    /// The words every program is handed after its own: what
    /// ci/obsolete.tsv leaves out, as the driver hands them
    /// ([`crate::obsolete::VARIABLE`]), a word a line.
    pub left_out: Vec<String>,
    /// What the driver hands every test program it starts itself
    /// ([`crate::admission::placed`]).
    pub placed: Vec<(&'static str, std::ffi::OsString)>,
    /// What cargo tells a program of its crate's package, by the crate's
    /// directory ([`crate::admission::told`]).
    pub told: crate::admission::Told,
    /// The run's temporary directory on each place its rows take
    /// ([`super::conditions::Place`]), which a program under such a row is
    /// given as `TMPDIR`; a place it does not hold gives none, and the
    /// program keeps the driver's.
    pub temporaries: BTreeMap<Place, PathBuf>,
}

/// The processors' pressure a program ran under, at most: the share of
/// time some runnable task waited (`some avg10`), and the load average of a
/// minute; none for either the kernel did not say.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Pressure {
    /// The stall share, in per cent.
    pub stalled: Option<f64>,
    /// The load.
    pub load: Option<f64>,
}

impl Pressure {
    /// The more of each of `self` and `now`.
    #[must_use]
    pub fn most(self, now: Self) -> Self {
        let more = |seen: Option<f64>, now: Option<f64>| match (seen, now) {
            (Some(seen), Some(now)) => Some(seen.max(now)),
            (seen, now) => seen.or(now),
        };
        Self {
            stalled: more(self.stalled, now.stalled),
            load: more(self.load, now.load),
        }
    }

    /// What it says, as a failure says it.
    #[must_use]
    pub fn said(self) -> String {
        let load = self
            .load
            .map_or_else(|| "unknown".to_owned(), |load| format!("{load:.0}"));
        match self.stalled {
            None => format!("pressure unknown, load {load}"),
            Some(stalled) => format!(
                "{}cpu pressure up to {stalled:.0} %, load {load}",
                if stalled >= OVERLOAD {
                    "under overload: "
                } else {
                    ""
                },
            ),
        }
    }

    /// The pressure now, as the kernel says it in `proc`'s `pressure/cpu`
    /// and `loadavg`.
    #[must_use]
    pub fn now(proc: &Path) -> Self {
        // The share of the last ten seconds, as the one reader of a
        // pressure file reads it, in per cent.
        let stalled = std::fs::read_to_string(proc.join("pressure/cpu"))
            .ok()
            .and_then(|text| pressure::read(&text).ok())
            .and_then(|pressure| pressure.some)
            .map(|some| f64::from(some.avg10.hundredths()) / 100.0);
        let load = std::fs::read_to_string(proc.join("loadavg"))
            .ok()
            .and_then(|said| said.split_whitespace().next()?.parse().ok());
        Self { stalled, load }
    }
}

/// A failure of a round: a test that failed, or a program that failed
/// otherwise.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    /// The program, an index into [`Setting::units`].
    pub unit: usize,
    /// The test that failed, by libtest's name; none for a failure of the
    /// program's.
    pub test: Option<String>,
    /// Why the program failed, where no test is named: past its bound,
    /// ended by a signal, failed naming no test, or not started under the
    /// round's conditions.
    pub why: Option<String>,
    /// The cause a failed test was said with, in the normal form the
    /// quarantine's rows name it by
    /// ([`atomos_conformance::quarantine::signature`]): the site of its
    /// panic and its message; none for a program's failure.
    pub cause: Option<String>,
    /// The round.
    pub round: u32,
    /// Its row, by number from one.
    pub row: usize,
    /// The pressure the program ran under, at most.
    pub pressure: Pressure,
    /// The program's log.
    pub log: PathBuf,
    /// The seed its row drew from for it, where its row draws: its starved
    /// windows, or its buses' delays ([`drawn_for`]).
    pub drawn: Option<String>,
}

/// What the rounds did.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Ran {
    /// Every failure, in the order they came.
    pub failures: Vec<Failure>,
    /// A line a round: its conditions, its failures, how long it took.
    pub said: Vec<String>,
    /// How many rounds ran whole.
    pub whole: u32,
    /// The round the budget ended, and how many of its programs started:
    /// none where it ended before the round began.
    pub cut: Option<(u32, usize)>,
    /// How many times each program ran, by its index into
    /// [`Setting::units`].
    pub runs: Vec<u32>,
    /// How many of those it ran in a network of its own leaving out the
    /// tests the machine-bound list names of it.
    pub without_bound: Vec<u32>,
    /// How many times each program ran under each row: a list a program,
    /// a count a row, which the kept count adds.
    pub under: Vec<Vec<u32>>,
}

atomos_error::error! {
    /// Why the rounds could not run.
    #[derive(Debug)]
    pub enum Error {
        /// A program's log could not be made, or read.
        #[error("{} could not be made or read", path.display())]
        Log {
            /// The log.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A program's deep temporary directory could not be made
        /// ([`super::places::made_deep`]).
        #[error("its deep temporary directory, below {}, could not be made", path.display())]
        Deepened {
            /// The temporary directory it was to be made below.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A program could not be started.
        #[error(transparent)]
        Start(#[from] atomos_syscall_process::supervision::Error),
        /// A program could not be waited for.
        #[error("a test program could not be waited for")]
        Wait(#[source] std::io::Error),
        /// A starved program's group could not be laid or written.
        #[error("a starved program's group could not be laid or written")]
        Group(#[from] super::groups::Error),
        /// The job noted a signal, its run's end: every program running was
        /// ended.
        #[error("the rounds were ended by signal {0}, which the job noted")]
        Interrupted(i32),
        /// The run's jobserver could not be read or written.
        #[error("the run's jobserver could not be drawn on")]
        Pool(#[from] pool::Error),
    }
}

/// How the rounds' programs are admitted beside the run's other jobs: by
/// the one admission of the run's test programs ([`pool::Admission`]),
/// the runner of the test steps' too -- the machine's room, its threads
/// counted, and the run's jobserver -- each program by the cores the
/// machine's history measured it to keep busy
/// ([`super::admission::needs`]). Outside a run, where no admission is
/// drawn on, the programs are admitted by [`Setting::jobs`] alone.
#[derive(Debug, Default)]
pub struct Admission {
    /// The run's admission; none outside a run.
    pub drawing: Option<pool::Admission>,
    /// Each program's need, by its place in [`Setting::units`].
    pub needs: Vec<Pending>,
}

impl Admission {
    /// What program `unit` is counted as needing: none known, one core,
    /// as though measured.
    fn pending(&self, unit: usize) -> Pending {
        self.needs.get(unit).copied().unwrap_or(Pending {
            need: 1.0,
            measured: true,
        })
    }

    /// Which of `waiting`, the programs by their places in
    /// [`Setting::units`] in the order they wait, start now, in the order
    /// they start, beside the programs `running`, on a machine of `cores`
    /// while fewer than `jobs` run; `settled`, whether the program never
    /// measured started last has settled ([`settled`]): positions in
    /// `waiting`.
    ///
    /// # Errors
    ///
    /// [`Error::Pool`]: the jobserver could not be read or written.
    pub fn starting(
        &mut self,
        waiting: &[usize],
        running: &[usize],
        (cores, jobs): (f64, usize),
        settled: bool,
    ) -> Result<Vec<usize>, Error> {
        let pending: Vec<Pending> = waiting.iter().map(|unit| self.pending(*unit)).collect();
        let held: Vec<f64> = running
            .iter()
            .map(|unit| self.pending(*unit).need)
            .collect();
        match self.drawing.as_mut() {
            Some(drawing) => Ok(drawing.starting(&pending, &held, (cores, jobs), settled)?),
            None => Ok((0..waiting.len().min(jobs.saturating_sub(running.len()))).collect()),
        }
    }

    /// Whether the machine's history measured program `unit`.
    fn measured(&self, unit: usize) -> bool {
        self.pending(unit).measured
    }

    /// Every token held given back, as the rounds end.
    ///
    /// # Errors
    ///
    /// [`Error::Pool`]: the jobserver could not be written.
    pub fn ended(&mut self) -> Result<(), Error> {
        match self.drawing.as_mut() {
            Some(drawing) => Ok(drawing.ended()?),
            None => Ok(()),
        }
    }
}

/// How soon a signal the job noted -- its run's end -- is acted on: the
/// wait for the programs' ends looks for one at least this often, so that
/// what the job runs, groups of their own, is ended within the run's
/// [`crate::run::ENDING`], before the run ends the job's group.
const NOTICED: Duration = Duration::from_millis(250);

const _: () = assert!(NOTICED.as_millis() + RELAYED.as_millis() < crate::run::ENDING.as_millis());

/// A program running.
#[derive(Debug)]
struct Running {
    unit: usize,
    started: Started,
    began: Instant,
    bound: Duration,
    log: PathBuf,
    pressure: Pressure,
    /// Its starved windows, after its start, and its group and slot.
    starved: Option<Starved>,
    /// Whether it runs in a network of its own leaving out the tests the
    /// machine-bound list names of it.
    without_bound: bool,
    /// The seed its row drew from for it, where its row draws.
    drawn: Option<String>,
}

/// The seed round `round` of `setting` draws from for program `of`, where
/// its row `condition` draws -- a starved row its windows, the buses' row
/// their delays --: the run's seed, the row's visit
/// ([`conditions::visit`]) and the program, so that a run of that row and
/// program alone draws the same again.
#[must_use]
pub fn drawn_for(
    setting: &Setting<'_>,
    round: u32,
    of: &Unit,
    condition: &Condition,
) -> Option<String> {
    (condition.starved || condition.bus_delays).then(|| {
        let visit = conditions::visit(&setting.rows, round);
        format!("{}/{visit}/{} {}", setting.seed, of.krate, of.target)
    })
}

/// A starved program's windows and its group.
#[derive(Debug)]
struct Starved {
    windows: Vec<(Duration, Duration)>,
    group: PathBuf,
    slot: usize,
    /// Whether its quota is on now.
    on: bool,
}

/// The waiter of the programs' ends: a thread that waits for any child to
/// end, once it is told to, and says so.
struct Waiter {
    asked: mpsc::Sender<()>,
    ended: mpsc::Receiver<()>,
    idle: bool,
}

impl Waiter {
    /// The thread started, idle.
    fn started() -> Self {
        let (asked, asking) = mpsc::channel::<()>();
        let (telling, ended) = mpsc::channel();
        std::thread::spawn(move || {
            // Every answer of the kernel's wakes the rounds, which look at
            // each program: an end, left to be reaped where it is
            // (`WNOWAIT`), or a wait a signal interrupted. Once the rounds
            // are over, the asking end is gone and the thread ends; until
            // then the telling end is there to send to.
            while asking.recv().is_ok() {
                let _ = waitid(WaitId::All, WaitIdOptions::EXITED | WaitIdOptions::NOWAIT);
                let _ = telling.send(());
            }
        });
        Self {
            asked,
            ended,
            idle: true,
        }
    }

    /// Asked to wait for the next end, where it is idle. Its thread lives
    /// as long as this end does, so that what is sent is heard.
    fn ask(&mut self) {
        if self.idle {
            let _ = self.asked.send(());
            self.idle = false;
        }
    }

    /// The next answer it says, within `within`; it is idle after one.
    fn heard(&mut self, within: Duration) {
        if self.ended.recv_timeout(within).is_ok() {
            self.idle = true;
        }
    }
}

/// The rounds `setting` asks for, each round's line said to `note` as it
/// ends.
///
/// # Errors
///
/// What starting, waiting for or logging a program met.
pub fn rounds(
    setting: &Setting<'_>,
    note: &mut dyn FnMut(&str),
    admission: &mut Admission,
) -> Result<Ran, Error> {
    let mut ran = Ran::begun(setting.units.len());
    rounds_into(setting, note, &mut ran, admission)?;
    Ok(ran)
}

impl Ran {
    /// Nothing done yet, for `units` programs.
    #[must_use]
    pub fn begun(units: usize) -> Self {
        Self {
            runs: vec![0; units],
            without_bound: vec![0; units],
            under: vec![vec![0; ROWS.len()]; units],
            ..Self::default()
        }
    }
}

/// [`rounds`] into `ran`, begun for the setting's programs
/// ([`Ran::begun`]), which holds what was done when an error ends them:
/// the runs made until then are the run's all the same. Every token of
/// `admission` is given back as they end, however they end.
///
/// # Errors
///
/// What starting, waiting for or logging a program met, or drawing on
/// the run's jobserver.
pub fn rounds_into(
    setting: &Setting<'_>,
    note: &mut dyn FnMut(&str),
    ran: &mut Ran,
    admission: &mut Admission,
) -> Result<(), Error> {
    let ended = every_round(setting, note, ran, admission);
    let given = admission.ended();
    ended.and(given)
}

/// [`rounds_into`]'s rounds.
fn every_round(
    setting: &Setting<'_>,
    note: &mut dyn FnMut(&str),
    ran: &mut Ran,
    admission: &mut Admission,
) -> Result<(), Error> {
    let began = Instant::now();
    // What each program took the first time it passed under a row.
    let mut took: BTreeMap<(usize, usize), Duration> = BTreeMap::new();
    let mut waiter = Waiter::started();
    for round in 1..=setting.rounds {
        if began.elapsed() >= setting.budget {
            let line = format!(
                "round {round} of {}: not begun, the budget spent",
                setting.rounds
            );
            note(&line);
            ran.said.push(line);
            ran.cut = Some((round, 0));
            break;
        }
        let round_began = Instant::now();
        let row = conditions::row_of(&setting.rows, round);
        let (failures, started) = one_round(
            setting,
            round,
            &mut took,
            (&mut waiter, admission),
            (began, ran),
        )?;
        let line = format!(
            "round {round} of {} (row {row}: {}): {} failure(s), {:.0} s{}",
            setting.rounds,
            ROWS[row - 1].said,
            failures.len(),
            round_began.elapsed().as_secs_f64(),
            if started < setting.units.len() {
                format!(
                    ", the budget spent after {started} of its {} programs",
                    setting.units.len()
                )
            } else {
                String::new()
            },
        );
        note(&line);
        ran.said.push(line);
        ran.failures.extend(failures);
        if started < setting.units.len() {
            ran.cut = Some((round, started));
            break;
        }
        ran.whole = round;
    }
    Ok(())
}

/// Round `round`: every program once, under its row, as many at once as
/// the setting says and `admission` admits, none started past the budget
/// of the run begun at `began`, each start counted in `ran`. Its failures,
/// and how many programs it started.
fn one_round(
    setting: &Setting<'_>,
    round: u32,
    took: &mut BTreeMap<(usize, usize), Duration>,
    (waiter, admission): (&mut Waiter, &mut Admission),
    (began, ran): (Instant, &mut Ran),
) -> Result<(Vec<Failure>, usize), Error> {
    let row = conditions::row_of(&setting.rows, round);
    let mut order: Vec<usize> = (0..setting.units.len()).collect();
    let visit = conditions::visit(&setting.rows, round);
    Draw::of(&format!("{}/{visit}", setting.seed)).shuffle(&mut order);
    // The least run first, before and in this run: over every row, then
    // under the round's; equals keep the drawn order.
    let runs_before = |unit: usize| {
        let kept = setting.kept.get(unit).map_or(&[][..], Vec::as_slice);
        let here = ran.under.get(unit).map_or(&[][..], Vec::as_slice);
        let total = kept
            .iter()
            .chain(here)
            .map(|runs| u64::from(*runs))
            .sum::<u64>();
        let under = [kept, here]
            .iter()
            .map(|rows| u64::from(rows.get(row - 1).copied().unwrap_or(0)))
            .sum::<u64>();
        (total, under)
    };
    order.sort_by_key(|unit| runs_before(*unit));
    let mut waiting: VecDeque<usize> = order.into();
    let directory = setting.out.join(format!("round-{round:02}"));
    std::fs::create_dir_all(&directory).map_err(|source| Error::Log {
        path: directory.clone(),
        source,
    })?;
    let proc = Path::new("/proc");
    let mut running: Vec<Running> = Vec::new();
    let mut failures = Vec::new();
    let mut started = 0;
    let mut sampled = Instant::now();
    // The program never measured started last, which the next waits for.
    let mut unmeasured: Option<usize> = None;
    loop {
        let starting = admitted_now(
            setting,
            admission,
            (&mut waiting, &running),
            began,
            &mut unmeasured,
        )?;
        for unit in starting {
            let free = (0..setting.jobs.max(1))
                .find(|slot| {
                    !running
                        .iter()
                        .any(|other| other.starved.as_ref().is_some_and(|it| it.slot == *slot))
                })
                .unwrap_or(0);
            let entry = start(setting, (unit, round), row, &directory, took, free)?;
            ran.runs[unit] += 1;
            ran.under[unit][row - 1] += 1;
            ran.without_bound[unit] += u32::from(entry.without_bound);
            running.push(entry);
            started += 1;
        }
        if running.is_empty() {
            return Ok((failures, started));
        }
        waiter.ask();
        let next = next_edge(&running)
            .min(SAMPLED.saturating_sub(sampled.elapsed()))
            .min(NOTICED);
        waiter.heard(next);
        if let Some(signal) = noted_signal() {
            interrupted(&mut running, waiter, setting.starving)?;
            return Err(Error::Interrupted(signal.as_raw()));
        }
        if sampled.elapsed() >= SAMPLED {
            let now = Pressure::now(proc);
            for entry in &mut running {
                entry.pressure = entry.pressure.most(now);
            }
            sampled = Instant::now();
        }
        let mut index = 0;
        while index < running.len() {
            let entry = &mut running[index];
            entry.started.hold_to(entry.bound).map_err(Error::Wait)?;
            windowed(entry)?;
            if entry.started.ended().map_err(Error::Wait)? {
                let entry = running.swap_remove(index);
                let row_failures = finished(setting, entry, round, row, took)?;
                failures.extend(row_failures);
            } else {
                index += 1;
            }
        }
    }
}

/// The programs of `waiting` that start now beside those `running`, as
/// `admission` admits them on the machine's processors, in the order they
/// start, taken out of `waiting`: none once the budget of the run begun at
/// `began` is spent. `unmeasured`, the program never measured started
/// last, which the next waits for to settle, becomes the last such of
/// them.
///
/// # Errors
///
/// [`Error::Pool`]: the jobserver could not be read or written.
fn admitted_now(
    setting: &Setting<'_>,
    admission: &mut Admission,
    (waiting, running): (&mut VecDeque<usize>, &[Running]),
    began: Instant,
    unmeasured: &mut Option<usize>,
) -> Result<Vec<usize>, Error> {
    let open: Vec<usize> = if began.elapsed() < setting.budget {
        waiting.iter().copied().collect()
    } else {
        Vec::new()
    };
    let ran_so_far = unmeasured.and_then(|unit| {
        running
            .iter()
            .find(|entry| entry.unit == unit)
            .map(|entry| entry.began.elapsed())
    });
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of processors, far below 2^52"
    )]
    let cores = setting.processors as f64;
    let chosen = admission.starting(
        &open,
        &places(running),
        (cores, setting.jobs.max(1)),
        settled(ran_so_far),
    )?;
    let starting: Vec<usize> = chosen.iter().map(|position| open[*position]).collect();
    waiting.retain(|unit| !starting.contains(unit));
    if let Some(unit) = starting
        .iter()
        .rev()
        .find(|unit| !admission.measured(**unit))
    {
        *unmeasured = Some(*unit);
    }
    Ok(starting)
}

/// The places in [`Setting::units`] of the programs `running`.
fn places(running: &[Running]) -> Vec<usize> {
    running.iter().map(|entry| entry.unit).collect()
}

/// Every running program's group asked to end on a signal the job noted,
/// and ended a [`RELAYED`] later where it has not: each reaped, and its
/// starved group emptied.
///
/// # Errors
///
/// What a wait or a group's file met.
fn interrupted(
    running: &mut Vec<Running>,
    waiter: &mut Waiter,
    starving: Option<&Starving>,
) -> Result<(), Error> {
    for entry in running.iter_mut() {
        entry.started.end();
    }
    let asked = Instant::now();
    while !running.is_empty() {
        let mut index = 0;
        while index < running.len() {
            if running[index].started.ended().map_err(Error::Wait)? {
                put_away(&mut running.swap_remove(index), starving)?;
            } else {
                index += 1;
            }
        }
        let left = RELAYED.saturating_sub(asked.elapsed());
        if running.is_empty() || left.is_zero() {
            break;
        }
        waiter.ask();
        waiter.heard(left);
    }
    for mut entry in running.drain(..) {
        put_away(&mut entry, starving)?;
    }
    Ok(())
}

/// A program put away: what it left in its group ended while its ID is
/// still its own -- the program too, where it still runs -- the program
/// reaped, and its starved group emptied. How it exited.
fn put_away(entry: &mut Running, starving: Option<&Starving>) -> Result<Exit, Error> {
    entry.started.kill();
    let exit = entry.started.waited().map_err(Error::Wait)?;
    if let (Some(starving), Some(starved)) = (starving, &entry.starved) {
        starving.emptied(&starved.group)?;
    }
    Ok(exit)
}

/// The time until the next edge of a running program's starved window,
/// or [`SAMPLED`] where none comes sooner.
fn next_edge(running: &[Running]) -> Duration {
    running
        .iter()
        .filter_map(|entry| {
            let starved = entry.starved.as_ref()?;
            let since = entry.began.elapsed();
            starved
                .windows
                .iter()
                .flat_map(|(begins, ends)| [*begins, *ends])
                .find(|edge| *edge > since)
                .map(|edge| edge.saturating_sub(since))
        })
        .min()
        .unwrap_or(SAMPLED)
}

/// A starved program's quota put on or taken off as its windows say now.
fn windowed(entry: &mut Running) -> Result<(), Error> {
    let since = entry.began.elapsed();
    let Some(starved) = &mut entry.starved else {
        return Ok(());
    };
    let inside = starved
        .windows
        .iter()
        .any(|(begins, ends)| since >= *begins && since < *ends);
    if inside != starved.on {
        let quota = if inside { STARVED_QUOTA } else { UNSTARVED };
        groups::quota(&starved.group, quota).map_err(Error::Group)?;
        starved.on = inside;
    }
    Ok(())
}

/// The words `of`, a program of `setting`'s, is started with after its
/// path under `condition`: its thread count, where the row asks one; the
/// tests it runs alone, where it runs some ([`Unit::tests`]), by their
/// full names after `--exact`, which libtest and the test harness take
/// with any number of names, and which makes every `--skip` match a whole
/// name too; the tests only the machine's network serves skipped, where
/// the row gives it a network of its own; and what ci/obsolete.tsv leaves
/// out, handed every program (CONTRIBUTING §9, [`Setting::left_out`]).
/// Beside them, whether the program runs in a network of its own, and
/// whether tests of it were skipped for one.
pub(super) fn words(
    setting: &Setting<'_>,
    of: &Unit,
    condition: &Condition,
) -> (Vec<String>, bool, bool) {
    let mut given: Vec<String> = Vec::new();
    if let Some(threads) = condition.threads.asked(setting.processors) {
        given.push(format!("--test-threads={threads}"));
    }
    if let Some(tests) = &of.tests {
        given.push("--exact".to_owned());
        given.extend(tests.iter().cloned());
    }
    let listed = setting.bound.get(&(of.krate.clone(), of.target.clone()));
    let own_network = condition.network && listed != Some(&Bound::Whole);
    let mut without_bound = false;
    if own_network && let Some(Bound::Tests(tests)) = listed {
        without_bound = true;
        for test in tests {
            given.extend(["--skip".to_owned(), test.clone()]);
        }
    }
    given.extend(setting.left_out.iter().cloned());
    (given, own_network, without_bound)
}

/// Program `unit` started under row `row` in round `round`, its log in
/// `directory`, in slot `slot`'s group where its row starves.
fn start(
    setting: &Setting<'_>,
    (unit, round): (usize, u32),
    row: usize,
    directory: &Path,
    took: &BTreeMap<(usize, usize), Duration>,
    slot: usize,
) -> Result<Running, Error> {
    let of = &setting.units[unit];
    let condition = ROWS[row - 1];
    let log = directory.join(format!("{}__{}.log", of.krate, of.target.replace('/', "_")));
    let file = File::create(&log).map_err(|source| Error::Log {
        path: log.clone(),
        source,
    })?;
    let bound = took
        .get(&(unit, row))
        .map_or(setting.unmeasured, |first| setting.floor.max(*first * 3));
    let (given, own_network, without_bound) = words(setting, of, &condition);
    let drawn = drawn_for(setting, round, of, &condition);
    let starved = match (condition.starved, setting.starving, &drawn) {
        (true, Some(starving), Some(seed)) => Some(Starved {
            windows: conditions::windows(seed, bound),
            group: starving.slot(slot)?,
            slot,
            on: false,
        }),
        _ => None,
    };
    // The row's place, or the driver's own where the run holds none --
    // and, where the row lies deep, a directory of the program's own far
    // below it (archreview-r128 R128-2).
    let temporary = setting.temporaries.get(&condition.place).cloned();
    let temporary = if condition.deep {
        let below = temporary.unwrap_or_else(|| crate::process::temporary().0);
        Some(
            super::places::made_deep(&below).map_err(|source| Error::Deepened {
                path: below,
                source,
            })?,
        )
    } else {
        temporary
    };
    let conditions = Conditions {
        group: starved.as_ref().map(|starved| starved.group.clone()),
        umask: Some(condition.umask),
        network: if own_network {
            Network::Own
        } else {
            Network::Machine
        },
        ports: own_network.then_some(OWN_PORTS),
        zone: Some(condition.zone.to_owned()),
        temporary,
        descriptors: condition.descriptors,
        bus_delays: drawn.clone().filter(|_| condition.bus_delays),
    };
    let entering = crate::admission::as_cargo_runs(
        Program::new(&setting.enter)
            .args(conditions.words())
            .arg(&of.program)
            .args(&given),
        &of.directory,
        &setting.placed,
        &setting.told,
    );
    let child = entering.start(&file, None)?;
    Ok(Running {
        unit,
        started: child,
        began: Instant::now(),
        bound,
        log,
        pressure: Pressure::now(Path::new("/proc")),
        starved,
        without_bound,
        drawn,
    })
}

/// The program of `entry`, ended, reaped and judged: its failures, and
/// what it took kept where it passed under its row for the first time.
fn finished(
    setting: &Setting<'_>,
    mut entry: Running,
    round: u32,
    row: usize,
    took: &mut BTreeMap<(usize, usize), Duration>,
) -> Result<Vec<Failure>, Error> {
    let elapsed = entry.began.elapsed();
    let exit = put_away(&mut entry, setting.starving)?;
    let overran = entry.started.overran(entry.bound);
    if exit.success() && !overran {
        took.entry((entry.unit, row))
            .or_insert_with(|| Duration::from_secs(elapsed.as_secs() + 1));
        std::fs::remove_file(&entry.log).map_err(|source| Error::Log {
            path: entry.log.clone(),
            source,
        })?;
        return Ok(Vec::new());
    }
    let output = std::fs::read(&entry.log).map_err(|source| Error::Log {
        path: entry.log.clone(),
        source,
    })?;
    let text = String::from_utf8_lossy(&output);
    let program = setting.units[entry.unit].program.display().to_string();
    let read = crate::verdict::log::read(&format!("     Running {program}\n{text}"));
    let mut whys: Vec<(Option<String>, Option<String>, Option<String>)> = read
        .tests
        .iter()
        .filter_map(|test| match &test.came {
            crate::verdict::log::Came::Failed { site, message } => Some((
                Some(test.name.clone()),
                None,
                Some(atomos_conformance::quarantine::signature(
                    site.as_deref().unwrap_or("-"),
                    message.as_deref().unwrap_or("-"),
                )),
            )),
            crate::verdict::log::Came::Passed | crate::verdict::log::Came::Ignored => None,
        })
        .collect();
    let named = !whys.is_empty();
    // What `cargo xtask __flakes enter` said where it could not set the
    // round's conditions: its one line, which a program that ends with the
    // same status itself never writes.
    let unentered = text.lines().find_map(|line| {
        line.strip_prefix("error: ")?
            .strip_prefix(UNENTERED)
            .map(|why| why.trim_start_matches(": ").to_owned())
    });
    if overran {
        let cut = crate::verdict::log::cut_off(&text)
            .map_or_else(String::new, |test| format!(", still running {test}"));
        whys.push((
            None,
            Some(format!(
                "ran past its bound of {} s{cut}",
                entry.bound.as_secs()
            )),
            None,
        ));
    } else if let Exit::Signal(signal) = exit {
        whys.push((None, Some(format!("ended by signal {signal}")), None));
    } else if let Some(why) = unentered.filter(|_| exit == Exit::Code(i32::from(NOT_STARTED))) {
        whys.push((None, Some(format!("{UNENTERED}: {why}")), None));
    } else if !named {
        whys.push((
            None,
            Some(format!("exited {} and named no test", exit.status())),
            None,
        ));
    }
    Ok(whys
        .into_iter()
        .map(|(test, why, cause)| Failure {
            unit: entry.unit,
            test,
            why,
            cause,
            round,
            row,
            pressure: entry.pressure,
            log: entry.log.clone(),
            drawn: entry.drawn.clone(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::jobserver::{Named, Server};

    use super::{Admission, Pressure};
    use crate::programs::pool::{self, Pool};
    use crate::programs::schedule::Pending;

    /// Verifies: REQ-CI-6111. Technique: state transition of the tokens
    /// the rounds hold as programs start and end, on a machine whose room
    /// is fixed; partition by whether the run's admission is drawn on.
    /// Oracle: GNU make's protocol and the runner's rule of admission
    /// ([`crate::programs::pool::Admission`]) -- the first program where
    /// none runs starts on the job's own token; every other once the room
    /// and the tokens held cover the cores all running need together,
    /// rounded up, less that one; tokens taken for a program that cannot
    /// start yet go back, as do those no running program needs; outside a
    /// run the count at once alone admits.
    #[test]
    fn the_rounds_programs_start_on_the_room_and_the_tokens_they_need() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let server = Server::new_in(directory.path(), 3).expect("the run's jobserver");
        // Two of its three held back by the test, so that one is free.
        let kept: Vec<_> = (0..2)
            .map(|_| server.try_take().expect("read").expect("a token"))
            .collect();
        let named = Named::Fifo(server.path().to_path_buf());
        let measured = |need| Pending {
            need,
            measured: true,
        };
        let mut admission = Admission {
            drawing: Some(pool::Admission::looking(
                Some(Pool::opened(&named).expect("opened")),
                || 0,
            )),
            needs: vec![measured(2.0), measured(2.0), measured(1.0)],
        };
        let held = |admission: &Admission| {
            admission
                .drawing
                .as_ref()
                .and_then(pool::Admission::pool)
                .map(Pool::held)
        };
        let room = (16.0, 3);
        assert_eq!(
            admission
                .starting(&[0, 1, 2], &[], room, true)
                .expect("asked"),
            [0],
            "none runs: the first on the job's own token, the next wanting three"
        );
        assert_eq!(
            held(&admission),
            Some(1),
            "what the first needs beside the job's own"
        );
        assert_eq!(
            admission
                .starting(&[1, 2], &[0], room, true)
                .expect("asked"),
            Vec::<usize>::new()
        );
        drop(kept);
        assert_eq!(
            admission
                .starting(&[1, 2], &[0], room, true)
                .expect("asked"),
            [0]
        );
        assert_eq!(held(&admission), Some(3));
        assert_eq!(
            admission.starting(&[], &[1], room, true).expect("asked"),
            Vec::<usize>::new()
        );
        assert_eq!(
            held(&admission),
            Some(1),
            "the ended first's tokens given back"
        );
        admission.ended().expect("given");
        assert_eq!(held(&admission), Some(0));
        drop(admission);
        // Held until counted: a token dropped at once would be read again.
        let returned: Vec<_> = std::iter::from_fn(|| server.try_take().expect("read")).collect();
        assert_eq!(returned.len(), 3, "every token given back");
        let mut alone = Admission::default();
        assert_eq!(
            alone
                .starting(&[0, 1, 2], &[5], (1.0, 3), false)
                .expect("asked"),
            [0, 1],
            "no admission drawn on: the count at once alone admits"
        );
        alone.ended().expect("nothing to give back");
    }

    /// Verifies: REQ-CI-6111. Technique: boundary of the machine's room --
    /// its runnable threads above its cores, every token there. Oracle:
    /// the runner's floor ([`crate::programs::schedule::admitted`]) -- a
    /// machine the threads of other jobs fill starts no second program,
    /// however many tokens are free, and still the first where none runs.
    #[test]
    fn the_rounds_start_no_program_into_a_machine_the_threads_fill() {
        let mut admission = Admission {
            drawing: Some(pool::Admission::looking(None, || 40)),
            needs: vec![
                Pending {
                    need: 1.0,
                    measured: true,
                };
                3
            ],
        };
        assert_eq!(
            admission
                .starting(&[0, 1, 2], &[], (32.0, 8), true)
                .expect("asked"),
            [0]
        );
        assert_eq!(
            admission
                .starting(&[1, 2], &[0], (32.0, 8), true)
                .expect("asked"),
            Vec::<usize>::new()
        );
        let mut quiet = Admission {
            drawing: Some(pool::Admission::looking(None, || 0)),
            needs: admission.needs.clone(),
        };
        assert_eq!(
            quiet
                .starting(&[1, 2], &[0], (32.0, 8), true)
                .expect("asked"),
            [0, 1]
        );
    }

    /// Verifies: REQ-CI-447. Technique: decision table over what the
    /// kernel said. Oracle: the words a failure is said with, as the shell
    /// era's reader said them, under overload from nine tenths.
    #[test]
    fn a_pressure_is_said_as_the_failure_says_it() {
        let said = |stalled, load| Pressure { stalled, load }.said();
        assert_eq!(
            said(Some(92.4), Some(210.3)),
            "under overload: cpu pressure up to 92 %, load 210"
        );
        assert_eq!(
            said(Some(89.9), Some(40.0)),
            "cpu pressure up to 90 %, load 40"
        );
        assert_eq!(said(None, Some(3.0)), "pressure unknown, load 3");
        assert_eq!(said(None, None), "pressure unknown, load unknown");
        assert_eq!(
            said(Some(90.0), None),
            "under overload: cpu pressure up to 90 %, load unknown"
        );
    }

    /// Verifies: REQ-CI-447. Technique: partition. Oracle: the most of
    /// each, a value the other lacks kept.
    #[test]
    fn the_most_of_each_pressure_is_kept() {
        let most = Pressure {
            stalled: Some(10.0),
            load: None,
        }
        .most(Pressure {
            stalled: Some(5.0),
            load: Some(2.0),
        });
        assert_eq!(
            most,
            Pressure {
                stalled: Some(10.0),
                load: Some(2.0)
            }
        );
        assert_eq!(
            Pressure::default().most(Pressure::default()),
            Pressure::default()
        );
    }

    /// Verifies: REQ-CI-447. Technique: stand-in of the kernel's files.
    /// Oracle: `some avg10` and the first load, and none where a file is
    /// not there or out of its form.
    #[test]
    fn the_pressure_is_read_as_the_kernel_says_it() {
        let proc = tempfile::tempdir().expect("a directory");
        assert_eq!(Pressure::now(proc.path()), Pressure::default());
        std::fs::create_dir(proc.path().join("pressure")).expect("made");
        std::fs::write(
            proc.path().join("pressure/cpu"),
            "some avg10=93.50 avg60=80.00 avg300=1.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .expect("written");
        std::fs::write(
            proc.path().join("loadavg"),
            "210.30 100.00 50.00 3/900 4242\n",
        )
        .expect("written");
        assert_eq!(
            Pressure::now(proc.path()),
            Pressure {
                stalled: Some(93.5),
                load: Some(210.3)
            }
        );
        std::fs::write(proc.path().join("loadavg"), "").expect("written");
        assert_eq!(Pressure::now(proc.path()).load, None);
    }
}
