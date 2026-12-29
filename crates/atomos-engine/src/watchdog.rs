// SPDX-License-Identifier: Apache-2.0

//! Every stage of a build within its limit (decision 0051, Q-303).
//!
//! Each stage -- a step of the plan, or one of the build's own phases --
//! carries a [`Limit`] of its own ([`crate::progress::Stages`]). While a
//! build runs, one thread watches the stages that have begun and not ended.
//! When one is past its limit, the thread finds what was running -- a
//! package's maintainer script names the package and the script -- and ends
//! the sandbox's programs by killing the first process of each namespace
//! they run in, which takes every process in it along. The run fails, the
//! sandbox clears its tree as after any failed run, and the build answers
//! [`Overran`] instead of the failure the kill caused.
//!
//! Work in the build's own process cannot be interrupted safely: a thread is
//! not a process. When nothing of the stage runs in the sandbox, or the
//! stage has not ended a while after its programs were, the build is ended
//! by whoever started it ([`Ends`]): the command line says why and exits.
//!
//! A stage's clock counts its own work, never its waits for the build's
//! fetching (packagefloor). How long the files take depends on the line,
//! which no limit knows beforehand: bytes that still come are no hang, and
//! a wait whose bytes stopped ends by the fetcher's word within the
//! fetcher's own bound on silence ([`atomos_oci::fetch::Settings::silence`]).
//! So the stage is credited each wait ([`atomos_oci::fetch::Waited`]) but a
//! silence past that bound, and a build on a slow line ends -- where its
//! line is too slow even for the fetcher -- by the fetcher's word, naming
//! the address, the bytes and the rate, never by the stage's limit.
//!
//! Nor its waits for a busy machine (decision 0051, amended 2026-12-29): a
//! limit is sized on the reference machine, and a slower or loaded one
//! makes the same work wait for a processor and for the disk. What the
//! sandbox's programs waited for them, as the kernel accounts it to a
//! group of each run's own ([`crate::stalls`]), is credited as well: the
//! time none of them ran and one could, and the time none of them ran and
//! one waited for the disk while their bytes still moved, looked at every
//! second. Time asleep, on input, a lock or a socket is credited nothing,
//! and a program that spins spends its own processor time against its
//! limit; a disk that moves no byte is credited nothing, and the report
//! says it was the disk. And the machine's waits are credited ten times a
//! stage's limit at the most ([`MACHINE_CREDIT_LIMITS`]): a stage that
//! never stops waiting -- a script reading the disk in a loop -- is ended
//! all the same.
//!
//! The two kinds are read together ([`Waits`]) and credited look by look:
//! of what each came to since the look before, the larger -- the build
//! asks for its files between its sandbox's runs, so the two do not meet,
//! and where they did, a second would still be credited once.

use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_modulekit::limit::{Limit, Spoken};
use atomos_modulekit::sandbox::Sandbox;

use crate::progress::{Ended, Progress};

/// What a step that installs packages may take besides its own limit, for
/// what they weigh: what it unpacks at a fifth of the rate measured -- a
/// desktop's 602 packages, 1,096 MiB, planned, unpacked and configured in
/// 130 seconds besides their fetching, 119 milliseconds a mebibyte
/// (measurement 0082). Their fetching is no part of it: the stage's clock
/// stands while it waits for them ([`Waits`]).
#[must_use]
pub fn allowance(weight: crate::index::Weight) -> Duration {
    const UNPACKED_MILLISECONDS_PER_MEBIBYTE: u64 = 600;
    Duration::from_millis(
        weight
            .installed
            .saturating_mul(UNPACKED_MILLISECONDS_PER_MEBIBYTE)
            .div_ceil(1024),
    )
}

/// The build's waits, as the watchdog reads them: for its files and for
/// the machine ([`Waiting`]), for its files alone ([`atomos_oci::fetch::Waits`]),
/// or a test's.
pub trait Waits: Sync {
    /// What they have come to now, each counted from the build's start.
    /// The watchdog takes the most each was ever read, so a stage's
    /// deadline never moves back.
    fn read(&self) -> Waited;
}

/// What the build's waits have come to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Waited {
    /// For its files, as its fetcher counts them.
    pub files: atomos_oci::fetch::Waited,
    /// For the machine, as the kernel accounts them to its sandbox's runs.
    pub machine: crate::stalls::Stalled,
}

impl Waits for atomos_oci::fetch::Waits {
    fn read(&self) -> Waited {
        Waited {
            files: atomos_oci::fetch::Waits::read(self),
            machine: crate::stalls::Stalled::default(),
        }
    }
}

/// A build's waits: for its files, of its fetch scheduler, and for the
/// machine, of the accounting its sandbox moves each run's programs into
/// a group of their own by.
#[derive(Debug)]
pub struct Waiting<'a> {
    /// For its files.
    pub files: &'a atomos_oci::fetch::Waits,
    /// For the machine.
    pub machine: &'a crate::accounting::Accounting,
}

impl Waits for Waiting<'_> {
    fn read(&self) -> Waited {
        Waited {
            files: self.files.read(),
            machine: self.machine.waited(),
        }
    }
}

/// What a stage's clock left out, by what it waited for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Credited {
    /// The build's files.
    pub files: Duration,
    /// A processor, for its sandbox's programs.
    pub processor: Duration,
    /// The disk, for its sandbox's programs, while their bytes moved.
    pub disk: Duration,
}

impl Credited {
    /// All of it.
    #[must_use]
    pub fn total(self) -> Duration {
        self.files
            .saturating_add(self.processor)
            .saturating_add(self.disk)
    }

    /// What it came to since it was `before`.
    fn since(self, before: Self) -> Self {
        Self {
            files: self.files.saturating_sub(before.files),
            processor: self.processor.saturating_sub(before.processor),
            disk: self.disk.saturating_sub(before.disk),
        }
    }
}

/// How long a stage whose programs were ended has to end itself, before it
/// counts as stuck in the build's own process: the sandbox reading back
/// what the programs left, and clearing its tree, takes seconds.
const GRACE: Duration = Duration::from_secs(30);

/// How long between two looks at the build's waits: a second. Never more,
/// so that a run's wait for the disk is credited only over a second in
/// which its programs' bytes moved -- a disk that stops answering after it
/// moved some is credited a second at the most, not the stage's limit --
/// and never less while the build waits for its files or its last look
/// credited any wait: a deadline that moves with their bytes or the
/// machine's load is never near, and the waits are not read in a loop.
const LOOKS: Duration = Duration::from_secs(1);

/// How many times a stage's limit its programs' waits for the machine are
/// credited at the most: ten. A loaded machine draws a step's work out by
/// what it is given -- a fifth of a processor drew 3 s of work out to 15
/// to 21 s, five to seven times (measurement 0530) -- and ten times leaves
/// room for a busier one; a step that never stops waiting -- a script that
/// reads the disk in a loop, moving bytes all the while, or a program at
/// the lowest priority on a saturated machine -- is still ended, within
/// eleven times its limit (decision 0051: a hang does not fit).
pub const MACHINE_CREDIT_LIMITS: u32 = 10;

/// Where a package's maintainer scripts are, inside the image.
const SCRIPTS: &str = "/var/lib/dpkg/info/";

/// The scripts dpkg runs for a package (deb-maintscripts(5)), and debconf's.
const SCRIPT_KINDS: [&str; 6] = [
    "preinst", "postinst", "prerm", "postrm", "config", "triggers",
];

/// The longest a program's command line is quoted in a report.
const QUOTED: usize = 200;

/// One stage's limit, and how a report names the stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    /// The stage, as a report names it: `step "Install OpenSSH server"
    /// (module ssh, from `ssh` at line 4, column 1)`.
    pub what: String,
    /// How long it may take.
    pub limit: Limit,
}

/// What ends a build whose own process is stuck past a stage's limit.
pub type Ends<'a> = dyn Fn(&Overran) + Sync + 'a;

/// A stage that went past its limit, and what was running when it did.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{what} exceeded its limit of {limit}{}{}{}: {}{}",
    because(.limit.why()),
    besides(*.credited),
    credited_at_most(*.capped),
    unanswered_disk(*.unanswered),
    ended(.running)
)]
pub struct Overran {
    /// The stage, as [`Bound::what`] names it.
    pub what: String,
    /// Its limit.
    pub limit: Limit,
    /// What its waits were credited besides, by what it waited for.
    pub credited: Credited,
    /// What its programs' waits for the machine were credited at the most,
    /// where they came to more: [`MACHINE_CREDIT_LIMITS`] times its limit.
    pub capped: Option<Duration>,
    /// How long its sandbox's programs waited for the disk while it moved
    /// none of their bytes, which was not credited.
    pub unanswered: Duration,
    /// What was running.
    pub running: Running,
}

/// What was running when a stage went past its limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Running {
    /// A package's maintainer script, in the sandbox.
    Script {
        /// The package, with its architecture where dpkg names one:
        /// `libc6:amd64`.
        package: String,
        /// Which script: `postinst`.
        script: String,
        /// Where it is in the image.
        path: String,
    },
    /// Another program, in the sandbox.
    Program {
        /// Its command line, shortened past two hundred characters.
        command: String,
        /// Its id, as the build's process sees it.
        process: u32,
    },
    /// Nothing in the sandbox, and a wait for a file of the build's past
    /// the fetcher's silence without its word.
    Waiting(atomos_oci::fetch::Wait),
    /// Nothing in the sandbox: the build's own work.
    Itself,
}

/// Why a long limit is that long, as a report says it after the limit -- or
/// nothing, for a limit under an hour, which carries no reason.
fn because(why: Option<&str>) -> String {
    why.map_or_else(String::new, |why| format!(" ({why})"))
}

/// What a stage's waits were credited, where they were, each by what it
/// waited for: its clock left them out.
fn besides(credited: Credited) -> String {
    let said: Vec<String> = [
        (credited.files, "it waited for the build's files"),
        (credited.processor, "its programs waited for a processor"),
        (credited.disk, "its programs waited for the disk"),
    ]
    .into_iter()
    .filter(|(time, _)| !time.is_zero())
    .map(|(time, what)| format!("the {} {what}", Spoken(time)))
    .collect();
    match said.as_slice() {
        [] => String::new(),
        [one] => format!(", besides {one}"),
        [first @ .., last] => format!(", besides {} and {last}", first.join(", ")),
    }
}

/// Where a stage's programs' waits for the machine came to more than they
/// are credited, what they were credited: said after them.
fn credited_at_most(capped: Option<Duration>) -> String {
    capped.map_or_else(String::new, |cap| {
        format!(
            ", of its programs' waits for the machine no more than {}, {MACHINE_CREDIT_LIMITS} \
             times its limit, credited",
            Spoken(cap)
        )
    })
}

/// How long a stage's programs waited for a disk that moved none of their
/// bytes, where they did: the cause, said before what was running.
fn unanswered_disk(waited: Duration) -> String {
    if waited.is_zero() {
        return String::new();
    }
    format!(
        "its programs waited {} for the disk while it moved none of their bytes, which a disk \
         that stopped answering does, and was not credited; ",
        Spoken(waited)
    )
}

/// What was running when a stage went past its limit, and what became of it.
fn ended(running: &Running) -> String {
    match running {
        Running::Script {
            package,
            script,
            path,
        } => format!("package {package}, script {script} ({path}) was running, and was ended"),
        Running::Program { command, process } => {
            format!("`{command}` (process {process}) was running, and was ended")
        }
        Running::Waiting(wait) => {
            let rate = u128::from(wait.came) * 1_000 / wait.lasted.as_millis().max(1);
            format!(
                "the build was waiting for {} ({} bytes): {} bytes came, of its files or from \
                 their host, in {}, {rate} bytes a second, and none for {}, past the {} its \
                 fetcher goes without one and still fetches; a wait cannot be interrupted, so \
                 the build ends",
                wait.url,
                wait.size,
                wait.came,
                Spoken(wait.lasted),
                Spoken(wait.quiet),
                Spoken(wait.silence)
            )
        }
        Running::Itself => "the build's own work was running, which cannot be interrupted, so \
                            the build ends"
            .to_owned(),
    }
}

/// Do `work`, saying to `progress` as it goes, with every stage held to its
/// bound -- and answer what it answered, and the first stage that went past
/// its limit, if one did.
///
/// `work` is handed the [`Progress`] to say to: the one given, watched.
/// `bounds` has a bound for every stage it says begins.
///
/// `waits` are the build's waits: for its files, of its fetch scheduler --
/// no stage's clock counts them but a silence past the fetcher's own
/// bound; every build is given them, the image's and the programs', so
/// none is held to a wall its fetcher does not keep -- and for the
/// machine, where the build's sandbox counts them ([`Waiting`]).
pub fn within<T>(
    bounds: &[Bound],
    (progress, sandbox, waits): (&dyn Progress, &dyn Sandbox, &dyn Waits),
    ends: Option<&Ends<'_>>,
    work: impl FnOnce(&dyn Progress) -> T,
) -> (T, Option<Overran>) {
    held_to(bounds, (progress, sandbox, waits), (ends, GRACE), work)
}

/// [`within`], a stage whose programs were ended given `grace` to end
/// itself.
fn held_to<T>(
    bounds: &[Bound],
    (progress, sandbox, waits): (&dyn Progress, &dyn Sandbox, &dyn Waits),
    (ends, grace): (Option<&Ends<'_>>, Duration),
    work: impl FnOnce(&dyn Progress) -> T,
) -> (T, Option<Overran>) {
    let watch = Watch {
        bounds,
        to: progress,
        waits,
        ledger: Mutex::default(),
        grace,
        state: Mutex::new(State::default()),
        changed: Condvar::new(),
    };
    let done = std::thread::scope(|scope| {
        scope.spawn(crate::threads::inherited(|| watch.keep(sandbox, ends)));
        let done = work(&watch);
        watch.state().done = true;
        watch.changed.notify_all();
        done
    });
    let overran = watch.state().overran.take();
    (done, overran)
}

/// The stages under way, and the thread that holds them to their limits.
struct Watch<'a> {
    bounds: &'a [Bound],
    to: &'a dyn Progress,
    /// The build's waits.
    waits: &'a dyn Waits,
    /// What they were read and credited at, the last look.
    ledger: Mutex<Ledger>,
    /// How long a stage whose programs were ended has to end itself.
    grace: Duration,
    state: Mutex<State>,
    changed: Condvar,
}

/// A stage under way: when it has to have ended by its own clock, and what
/// the build's waits were credited as it began -- what they are credited
/// since moves that later.
#[derive(Clone, Copy)]
struct Clock {
    due: Instant,
    credited: Credited,
    unanswered: Duration,
    /// The most its programs' waits for the machine move it later.
    cap: Duration,
}

impl Clock {
    /// What moves it later, `credited` read now: the waits for files
    /// credited since it began, and those for the machine up to its cap --
    /// and the cap, where they came to more.
    fn later(&self, credited: Credited) -> (Duration, Option<Duration>) {
        let since = credited.since(self.credited);
        let machine = since.processor.saturating_add(since.disk);
        let capped = (machine > self.cap).then_some(self.cap);
        (since.files.saturating_add(machine.min(self.cap)), capped)
    }
}

/// The build's waits as the watchdog last read them -- each the most it
/// was ever read -- and what it has credited of them since the build
/// began, and left unanswered.
#[derive(Default)]
struct Ledger {
    files: Duration,
    machine: crate::stalls::Stalled,
    credited: Credited,
    unanswered: Duration,
}

/// What a look at the build's waits found: what is credited, and left
/// unanswered, since the build began; whether it credited anything since
/// the look before; and the wait for a file under way, if one is.
struct Looked {
    credited: Credited,
    unanswered: Duration,
    credited_more: bool,
    current: Option<atomos_oci::fetch::Wait>,
}

impl Ledger {
    /// `read` taken in: of what the waits for files and for the machine
    /// came to since the look before -- nothing of a count that went back --
    /// the larger credited, so that no second is credited twice.
    fn take(&mut self, read: Waited) -> Looked {
        let files = read.files.credited.saturating_sub(self.files);
        let machine = &read.machine;
        let processor = machine.processor.saturating_sub(self.machine.processor);
        let disk = machine.disk.saturating_sub(self.machine.disk);
        let unanswered = machine.unanswered.saturating_sub(self.machine.unanswered);
        self.files = self.files.max(read.files.credited);
        self.machine = crate::stalls::Stalled {
            processor: self.machine.processor.max(machine.processor),
            disk: self.machine.disk.max(machine.disk),
            unanswered: self.machine.unanswered.max(machine.unanswered),
        };
        if files >= processor.saturating_add(disk) {
            self.credited.files = self.credited.files.saturating_add(files);
        } else {
            self.credited.processor = self.credited.processor.saturating_add(processor);
            self.credited.disk = self.credited.disk.saturating_add(disk);
        }
        self.unanswered = self.unanswered.saturating_add(unanswered);
        Looked {
            credited: self.credited,
            unanswered: self.unanswered,
            credited_more: !(files.is_zero() && processor.is_zero() && disk.is_zero()),
            current: read.files.current,
        }
    }
}

#[derive(Default)]
struct State {
    /// Each stage under way, by its place.
    deadlines: BTreeMap<usize, Clock>,
    /// What a stage may take besides its bound's limit.
    more: BTreeMap<usize, Duration>,
    /// The first stage that did not, once it has been dealt with.
    overran: Option<Overran>,
    /// The work is over: nothing more to watch.
    done: bool,
}

impl Progress for Watch<'_> {
    fn began(&self, stage: usize) {
        if let Some(limit) = self.limit(stage) {
            let looked = self.looked();
            let clock = Clock {
                due: Instant::now() + limit.duration(),
                credited: looked.credited,
                unanswered: looked.unanswered,
                cap: limit.duration().saturating_mul(MACHINE_CREDIT_LIMITS),
            };
            self.state().deadlines.insert(stage, clock);
            self.changed.notify_all();
        }
        self.to.began(stage);
    }

    fn allows(&self, stage: usize, more: Duration) {
        *self.state().more.entry(stage).or_default() += more;
        self.to.allows(stage, more);
    }

    fn ended(&self, stage: usize, how: Ended) {
        self.state().deadlines.remove(&stage);
        self.changed.notify_all();
        self.to.ended(stage, how);
    }
}

impl Watch<'_> {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the build's waits have come to: nothing, where it fetched none
    /// and its sandbox counted none -- each read the most it ever was, so
    /// that no deadline moves back (a fetcher dropped forgets its waits).
    fn looked(&self) -> Looked {
        let read = self.waits.read();
        self.ledger
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(read)
    }

    /// A stage's limit, with what it was allowed besides.
    fn limit(&self, stage: usize) -> Option<Limit> {
        let more = self.state().more.get(&stage).copied().unwrap_or_default();
        self.bounds.get(stage).map(|bound| bound.limit.and(more))
    }

    /// Wait for the first deadline to pass, or for the work to be over --
    /// once a stage has gone past its limit, nothing more is watched: the
    /// build ends with it.
    fn keep(&self, sandbox: &dyn Sandbox, ends: Option<&Ends<'_>>) {
        let (stage, looked, clock) = loop {
            // The waits read with nothing held: a stage's beginning or end
            // never waits for a read of the kernel's files.
            let looked = self.looked();
            let held = self.state();
            if held.done {
                return;
            }
            let now = Instant::now();
            // Credited only ever more: a deadline read now is never
            // earlier than it will be, and is waited for, then read again.
            let later = |clock: &Clock| clock.later(looked.credited).0;
            match held
                .deadlines
                .iter()
                .map(|(stage, clock)| (*stage, clock.due + later(clock), *clock))
                .min_by_key(|(_, when, _)| *when)
            {
                Some((stage, when, clock)) if when <= now => break (stage, looked, clock),
                Some((_, when, _)) => {
                    let left = if looked.current.is_some() || looked.credited_more {
                        LOOKS
                    } else {
                        (when - now).min(LOOKS)
                    };
                    drop(self.changed.wait_timeout(held, left));
                }
                None => drop(self.changed.wait(held)),
            }
        };

        let what = self.bounds[stage].what.clone();
        let limit = self.limit(stage).unwrap_or(self.bounds[stage].limit);
        let mut running = Running::Itself;
        let mut ended = false;
        sandbox.running(&mut |helpers| {
            running = found(helpers);
            ended = end(helpers);
        });
        if let (Running::Itself, Some(wait)) = (&running, looked.current) {
            running = Running::Waiting(wait);
        }
        let overran = Overran {
            what,
            limit,
            credited: looked.credited.since(clock.credited),
            capped: clock.later(looked.credited).1,
            unanswered: looked.unanswered.saturating_sub(clock.unanswered),
            running,
        };
        tracing::error!("{overran}");
        self.state().overran = Some(overran.clone());

        // Its programs were ended: the stage fails, the work answers, and the
        // build says why. A stage that does not is stuck in this process.
        if ended {
            let until = Instant::now() + self.grace;
            let mut held = self.state();
            while !held.done && held.deadlines.contains_key(&stage) {
                let Some(left) = until.checked_duration_since(Instant::now()) else {
                    break;
                };
                held = self
                    .changed
                    .wait_timeout(held, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            if held.done || !held.deadlines.contains_key(&stage) {
                return;
            }
        }
        if let Some(ends) = ends {
            ends(&overran);
        }
    }
}

/// What the processes under these helpers are running, as a report says it:
/// a maintainer script if one is running, or the program started last.
fn found(helpers: &[u32]) -> Running {
    let mut seen: Vec<(u64, u32, Vec<String>)> = Vec::new();
    let mut next: Vec<u32> = helpers.to_vec();
    while let Some(process) = next.pop() {
        let children = children_of(process);
        next.extend(&children);
        // The helpers are this program; what runs inside is below them.
        if helpers.contains(&process) {
            continue;
        }
        if let (Some(started), Some(arguments)) = (started_at(process), arguments_of(process)) {
            seen.push((started, process, arguments));
        }
    }
    // The newest first: a script dpkg runs is below dpkg, and started after it.
    seen.sort_by(|one, other| other.0.cmp(&one.0).then(other.1.cmp(&one.1)));
    if let Some(script) = seen
        .iter()
        .find_map(|(_, _, arguments)| arguments.iter().find_map(|argument| script(argument)))
    {
        return script;
    }
    seen.first()
        .map_or(Running::Itself, |(_, process, arguments)| {
            let mut command = arguments.join(" ");
            if let Some((cut, _)) = command.char_indices().nth(QUOTED) {
                command.truncate(cut);
                command.push_str("...");
            }
            Running::Program {
                command,
                process: *process,
            }
        })
}

/// The maintainer script an argument names, if it names one.
fn script(argument: &str) -> Option<Running> {
    let name = argument.strip_prefix(SCRIPTS)?;
    let (package, script) = name.rsplit_once('.')?;
    (!package.is_empty() && !package.contains('/') && SCRIPT_KINDS.contains(&script)).then(|| {
        Running::Script {
            package: package.to_owned(),
            script: script.to_owned(),
            path: argument.to_owned(),
        }
    })
}

/// End every program under these helpers: the first process of each
/// namespace -- the helper's child -- and the kernel ends the rest of the
/// namespace with it. Whether a run was in progress, to end.
fn end(helpers: &[u32]) -> bool {
    for helper in helpers {
        for first in children_of(*helper) {
            let Some(process) = i32::try_from(first)
                .ok()
                .and_then(atomos_syscall_process::process::Pid::from_raw)
            else {
                continue;
            };
            // Held by a descriptor first, and then asked again whose child it
            // is: an id read from /proc may be another process's by now, if
            // this one ended and was reaped in between; the descriptor cannot
            // be. Gone already is as good as ended.
            let Ok(held) = atomos_syscall::process::pidfd_open(
                process,
                atomos_syscall::process::PidfdFlags::empty(),
            ) else {
                continue;
            };
            if parent_of(first) == Some(*helper) {
                let _ = atomos_syscall::process::pidfd_send_signal(
                    &held,
                    atomos_syscall_process::process::Signal::KILL,
                );
            }
        }
    }
    !helpers.is_empty()
}

/// A process's parent (`proc_pid_stat(5)`, field 4).
fn parent_of(process: u32) -> Option<u32> {
    stat_field(process, 4)?.parse().ok()
}

/// A field of a process's `/proc/<pid>/stat`, numbered from 1 as
/// `proc_pid_stat(5)` numbers them, from its state (field 3) on.
fn stat_field(process: u32, field: usize) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
    // The command name is between parentheses and may hold anything, a space
    // or a parenthesis among it: the fields that count start after the last.
    let (_, after) = stat.rsplit_once(')')?;
    after
        .split_ascii_whitespace()
        .nth(field.checked_sub(3)?)
        .map(str::to_owned)
}

/// A process's children, through every one of its threads.
fn children_of(process: u32) -> Vec<u32> {
    let Ok(threads) = std::fs::read_dir(format!("/proc/{process}/task")) else {
        return Vec::new();
    };
    threads
        .filter_map(Result::ok)
        .filter_map(|thread| std::fs::read_to_string(thread.path().join("children")).ok())
        .flat_map(|children| {
            children
                .split_ascii_whitespace()
                .filter_map(|child| child.parse().ok())
                .collect::<Vec<u32>>()
        })
        .collect()
}

/// When a process started, in clock ticks since boot (`proc_pid_stat(5)`,
/// field 22).
fn started_at(process: u32) -> Option<u64> {
    stat_field(process, 22)?.parse().ok()
}

/// A process's command line, one argument each.
fn arguments_of(process: u32) -> Option<Vec<String>> {
    let line = std::fs::read(format!("/proc/{process}/cmdline")).ok()?;
    let arguments: Vec<String> = line
        .split(|byte| *byte == 0)
        .filter(|argument| !argument.is_empty())
        .map(|argument| String::from_utf8_lossy(argument).into_owned())
        .collect();
    (!arguments.is_empty()).then_some(arguments)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd as _;
    use std::process::Stdio;
    use std::sync::{Mutex, mpsc};
    use std::time::{Duration, Instant};

    use atomos_modulekit::limit::Limit;
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
    use atomos_syscall::process::PidfdFlags;
    use atomos_syscall_process::process::{Pid, Signal};
    use atomos_testkit::timeout::Timeout;

    use super::{
        Bound, Clock, Credited, MACHINE_CREDIT_LIMITS, Overran, Running, end, found, held_to,
        script, within,
    };
    use crate::progress::{Ended, Progress, Silent};

    /// A sandbox whose one run in progress is a child of this test: the
    /// helper, whose children are what it runs.
    struct Helper(Mutex<Vec<u32>>);

    /// The waits of a build that fetches nothing: none.
    struct Unwaited;

    impl super::Waits for Unwaited {
        fn read(&self) -> super::Waited {
            super::Waited::default()
        }
    }

    impl Sandbox for Helper {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Ok(())
        }

        fn running(&self, with: &mut dyn FnMut(&[u32])) {
            with(&self.0.lock().unwrap());
        }
    }

    fn bound(what: &str, seconds: u64) -> Bound {
        Bound {
            what: what.to_owned(),
            limit: Limit::seconds(seconds),
        }
    }

    #[test]
    fn a_desktop_is_allowed_what_it_weighs() {
        // Measurement 0082's desktop step: 259 MiB fetched, 1,096 MiB
        // unpacked, 153 seconds in all.
        let more = super::allowance(crate::index::Weight {
            packages: 602,
            installed: 1096 << 10,
        });
        assert_eq!(more, Duration::from_millis(657_600));
        let limit = Limit::minutes(2).and(more);
        assert_eq!(limit.to_string(), "12 min 58 s");
        assert_eq!(
            super::allowance(crate::index::Weight::default()),
            Duration::ZERO
        );
    }

    #[test]
    fn a_script_is_named_by_its_package_and_kind() {
        assert_eq!(
            script("/var/lib/dpkg/info/libc6:amd64.postinst"),
            Some(Running::Script {
                package: "libc6:amd64".to_owned(),
                script: "postinst".to_owned(),
                path: "/var/lib/dpkg/info/libc6:amd64.postinst".to_owned(),
            })
        );
        for not in [
            "/var/lib/dpkg/info/libc6.list",
            "/var/lib/dpkg/info/.postinst",
            "/var/lib/dpkg/info/a/b.postinst",
            "/usr/bin/apt-get",
            "var/lib/dpkg/info/libc6.postinst",
        ] {
            assert_eq!(script(not), None, "{not}");
        }
    }

    #[test]
    fn the_report_names_the_stage_its_limit_and_what_ran() {
        let overran = Overran {
            what: "step \"Install OpenSSH server\" (module ssh)".to_owned(),
            limit: Limit::minutes(2),
            credited: Credited::default(),
            capped: None,
            unanswered: Duration::ZERO,
            running: Running::Script {
                package: "openssh-server".to_owned(),
                script: "postinst".to_owned(),
                path: "/var/lib/dpkg/info/openssh-server.postinst".to_owned(),
            },
        };
        assert_eq!(
            overran.to_string(),
            "step \"Install OpenSSH server\" (module ssh) exceeded its limit of 2 min: package \
             openssh-server, script postinst (/var/lib/dpkg/info/openssh-server.postinst) was \
             running, and was ended"
        );
        let long = Overran {
            running: Running::Itself,
            limit: Limit::long(7200, "a measured reason"),
            ..overran
        };
        assert!(
            long.to_string()
                .ends_with("of 2 h 0 min (a measured reason): the build's own work was running, which cannot be interrupted, so the build ends"),
            "{long}"
        );
    }

    #[test]
    fn stages_within_their_limits_are_left_alone() {
        let bounds = [bound("one", 30), bound("two", 30)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &Unwaited), None, |progress| {
            progress.began(0);
            progress.ended(0, Ended::Done);
            progress.began(1);
            progress.ended(1, Ended::Done);
        });
        assert_eq!(overran, None);
    }

    /// Passes on what it hears, and says when it does.
    struct Heard(Mutex<Vec<(usize, bool)>>);

    impl Progress for Heard {
        fn began(&self, stage: usize) {
            self.0.lock().unwrap().push((stage, true));
        }

        fn ended(&self, stage: usize, _: Ended) {
            self.0.lock().unwrap().push((stage, false));
        }
    }

    #[test]
    fn what_it_watches_is_passed_on() {
        let bounds = [bound("one", 30)];
        let heard = Heard(Mutex::new(Vec::new()));
        let sandbox = Helper(Mutex::new(Vec::new()));
        let ((), _) = within(&bounds, (&heard, &sandbox, &Unwaited), None, |progress| {
            progress.began(0);
            progress.ended(0, Ended::Done);
        });
        assert_eq!(*heard.0.lock().unwrap(), [(0, true), (0, false)]);
    }

    #[test]
    fn a_stage_past_its_limit_has_its_programs_ended_and_named() {
        // The helper: a shell, whose child stands for the namespace's first
        // process, running under a maintainer script's name.
        let mut helper = atomos_testkit::run::command("sh")
            .arg("-c")
            .arg("bash -c 'exec -a /var/lib/dpkg/info/demo.postinst sleep 600'; echo ended")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let sandbox = Helper(Mutex::new(vec![helper.id()]));
        // The script, under its name, is there before the limit passes.
        once_settled(helper.id(), |running| {
            matches!(running, Running::Script { .. })
        });
        let bounds = [bound("step \"Install demo\" (module demo)", 1)];
        let started = Instant::now();
        let (status, overran) = within(&bounds, (&Silent, &sandbox, &Unwaited), None, |progress| {
            progress.began(0);
            // The stage's run: over when its helper is.
            let status = helper.wait().unwrap();
            sandbox.0.lock().unwrap().clear();
            status
        });
        assert!(status.success(), "the helper itself goes on: {status}");
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
        let overran = overran.expect("past its limit");
        assert_eq!(
            overran.running,
            Running::Script {
                package: "demo".to_owned(),
                script: "postinst".to_owned(),
                path: "/var/lib/dpkg/info/demo.postinst".to_owned(),
            },
            "{overran}"
        );
        assert_eq!(overran.what, "step \"Install demo\" (module demo)");
    }

    #[test]
    fn what_a_stage_is_allowed_besides_is_in_its_limit() {
        // The stage runs past its own limit of a second, which is made to be
        // passed, and well within that limit with what it is allowed
        // besides, a minute, which no load draws the stage out to.
        let bounds = [bound("step \"Install\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let started = Instant::now();
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &Unwaited), None, |progress| {
            progress.allows(0, Duration::from_mins(1));
            progress.began(0);
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the stage's run past its limit and within what \
                          it is allowed besides; the event would be the watchdog's look past the \
                          limit, which it says to no one"
            )]
            std::thread::sleep(Duration::from_millis(1500));
            progress.ended(0, Ended::Done);
        });
        assert_eq!(overran, None, "a minute and a second in all");
        assert!(started.elapsed() >= Duration::from_millis(1500));
    }

    /// What a stage is allowed besides is added to its own limit, and the
    /// report names the two together: neither one alone, nor either twice.
    #[test]
    fn a_stage_past_its_limit_and_what_it_was_allowed_besides_is_held_to_both() {
        let bounds = [bound("step \"Install\"", 1)];
        let (looking, looked) = mpsc::channel();
        let sandbox = Looked(looking);
        let started = Instant::now();
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &Unwaited), None, |progress| {
            progress.allows(0, Duration::from_secs(1));
            progress.began(0);
            // Over once the watchdog has looked at what runs, past both.
            looked
                .recv_timeout(Timeout::Answer.duration())
                .expect("what runs looked at");
        });
        let overran = overran.expect("past its limit");
        assert_eq!(
            overran.limit,
            Limit::seconds(1).and(Duration::from_secs(1)),
            "{overran}"
        );
        assert!(started.elapsed() >= overran.limit.duration());
    }

    #[test]
    fn a_stage_with_nothing_to_end_is_ended_by_the_build() {
        let bounds = [bound("stage \"Compress\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let (telling, hearing) = mpsc::channel();
        let ends = |overran: &Overran| {
            let _ = telling.send(overran.clone());
        };
        let started = Instant::now();
        let (told, overran) = within(
            &bounds,
            (&Silent, &sandbox, &Unwaited),
            Some(&ends),
            |progress| {
                progress.began(0);
                // Stuck, until the build is told to end.
                hearing
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("the build told to end")
            },
        );
        let overran = overran.expect("past its limit");
        assert_eq!(overran.running, Running::Itself);
        assert_eq!(told, overran);
        assert!(started.elapsed() >= Duration::from_secs(1));
    }

    #[test]
    fn the_report_names_a_program_by_its_command_line_and_process() {
        let overran = Overran {
            what: "stage \"Compress\"".to_owned(),
            limit: Limit::seconds(30),
            credited: Credited::default(),
            capped: None,
            unanswered: Duration::ZERO,
            running: Running::Program {
                command: "xz -9".to_owned(),
                process: 42,
            },
        };
        assert_eq!(
            overran.to_string(),
            "stage \"Compress\" exceeded its limit of 30 s: `xz -9` (process 42) was running, \
             and was ended"
        );
    }

    #[test]
    fn a_stage_without_a_bound_is_passed_on_and_not_watched() {
        let heard = Heard(Mutex::new(Vec::new()));
        let sandbox = Helper(Mutex::new(Vec::new()));
        let ((), overran) = within(&[], (&heard, &sandbox, &Unwaited), None, |progress| {
            progress.began(0);
            progress.ended(0, Ended::Done);
        });
        assert_eq!(overran, None);
        assert_eq!(*heard.0.lock().unwrap(), [(0, true), (0, false)]);
    }

    /// What `found` says of the programs under `helper` once `settled`
    /// says it is what they are to be: they start in a process of their
    /// own, and are looked at until they have.
    fn once_settled(helper: u32, settled: impl Fn(&Running) -> bool) -> Running {
        let started = Instant::now();
        loop {
            let running = found(&[helper]);
            if settled(&running) {
                return running;
            }
            assert!(
                started.elapsed() < Timeout::Start.duration(),
                "never settled: {running:?}"
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the helper's programs started under their own \
                          names; the event would be their exec, which reaches the test by no \
                          descriptor it can wait on"
            )]
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn a_program_is_named_by_its_command_line_shortened_and_ended() {
        let name = format!("/usr/bin/{}", "x".repeat(250));
        let mut helper = atomos_testkit::run::command("sh")
            .arg("-c")
            .arg(r#"bash -c 'exec -a "$0" sleep 600' "$1"; echo ended"#)
            .arg("sh")
            .arg(&name)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let running = once_settled(
            helper.id(),
            |running| matches!(running, Running::Program { command, .. } if command.starts_with(&name[..20])),
        );
        let Running::Program { command, process } = running else {
            unreachable!("settled on a program");
        };
        assert_eq!(command, format!("{}...", &name[..200]));
        assert_eq!(super::parent_of(process), Some(helper.id()));
        assert!(end(&[helper.id()]), "a run in progress, to end");
        let status = helper.wait().unwrap();
        assert!(status.success(), "the helper itself goes on: {status}");
    }

    #[test]
    fn a_program_is_named_by_its_whole_command_line_when_short() {
        let mut helper = atomos_testkit::run::command("sh")
            .arg("-c")
            .arg("sleep 600; echo ended")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        // Forked, the shell's child is the shell until it starts `sleep`.
        let running = once_settled(
            helper.id(),
            |running| matches!(running, Running::Program { command, .. } if command == "sleep 600"),
        );
        let Running::Program { process, .. } = running else {
            unreachable!("settled on a program");
        };
        assert_eq!(super::parent_of(process), Some(helper.id()));
        assert!(end(&[helper.id()]), "a run in progress, to end");
        let status = helper.wait().unwrap();
        assert!(status.success(), "the helper itself goes on: {status}");
    }

    /// Set where this test binary runs as the helper of
    /// `a_program_that_has_ended_and_is_not_yet_reaped_names_nothing`.
    const ENDED_CHILD: &str = "ATOMOS_ENGINE_WATCHDOG_ENDED_CHILD";

    // The helper is this test binary, not a shell: a shell reaps its ended
    // background child whenever its SIGCHLD comes before it executes the
    // next program (dash 0.5.12: `wait4(-1, WNOHANG)` between `true &` and
    // `exec sleep`, as strace read it), and the child's ID is gone. Nor is
    // the helper the test's own process, whose children are every test's
    // that runs beside it. The helper starts its child, learns its end
    // without reaping it, and stops itself: a stopped process waits for
    // nothing, so the child stays ended and unreaped until the helper is
    // killed.
    #[test]
    fn a_program_that_has_ended_and_is_not_yet_reaped_names_nothing() {
        if std::env::var_os(ENDED_CHILD).is_some() {
            #[expect(
                clippy::zombie_processes,
                reason = "the subject: a child that has ended and that its parent never reaps"
            )]
            let child = atomos_testkit::run::command("true")
                .spawn()
                .expect("its child");
            assert!(
                atomos_testkit::run::ended(&child, Timeout::Start).expect("waited for"),
                "its child never ended"
            );
            let own = Pid::from_child(std::process::id()).expect("a process");
            atomos_syscall_process::process::kill_process(own, Signal::STOP).expect("stopped");
            return;
        }
        let mut helper = atomos_testkit::run::test_started(
            "watchdog::tests::a_program_that_has_ended_and_is_not_yet_reaped_names_nothing",
            ENDED_CHILD,
            "1",
        )
        .expect("the helper");
        let process = atomos_syscall::process::pidfd_open(
            Pid::from_child(helper.id()).expect("a process"),
            PidfdFlags::empty(),
        )
        .expect("its pidfd");
        // It stops or ends, and either answers the wait; a helper that does
        // neither is killed at the bound, which ends it.
        let stopped = atomos_testkit::run::watched(process.as_fd(), Timeout::Start, || {
            atomos_syscall::process::waitid_pidfd_stopped(&process)
        })
        .expect("watched");
        // Read whole before the helper is ended, which a failed assertion
        // would otherwise leave stopped: its children, the state of each
        // (`proc_pid_stat(5)`, field 3), and what the watchdog names.
        let children = super::children_of(helper.id());
        let states: Vec<Option<String>> = children
            .iter()
            .map(|child| super::stat_field(*child, 3))
            .collect();
        let named = found(&[helper.id()]);
        helper.kill().unwrap();
        let end = helper.wait().unwrap();
        assert_eq!(
            stopped,
            Ok(Some(Signal::STOP)),
            "the helper stopped itself; it ended {end}"
        );
        // Its one child: ended, and a zombie.
        assert_eq!(children.len(), 1, "the helper's children: {children:?}");
        assert_eq!(states, [Some("Z".to_owned())], "{children:?}");
        assert_eq!(named, Running::Itself);
    }

    #[test]
    fn a_stage_still_running_a_while_after_its_programs_were_ended_is_ended_by_the_build() {
        let bounds = [bound("stage \"Compress\"", 1)];
        // A run in progress whose helper has ended already -- no process has
        // this id, which is past the most the kernel gives (PID_MAX_LIMIT,
        // 2^22): there is something to end, and the stage goes on in this
        // process.
        let sandbox = Helper(Mutex::new(vec![u32::MAX]));
        let (telling, hearing) = mpsc::channel();
        let ends = |overran: &Overran| {
            let _ = telling.send(overran.clone());
        };
        let grace = Duration::from_millis(100);
        let started = Instant::now();
        let (told, overran) = held_to(
            &bounds,
            (&Silent, &sandbox, &Unwaited),
            (Some(&ends), grace),
            |progress| {
                progress.began(0);
                // Stuck, until the build is told to end.
                hearing
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("the build told to end")
            },
        );
        let overran = overran.expect("past its limit");
        assert_eq!(overran.running, Running::Itself);
        assert_eq!(told, overran);
        assert!(started.elapsed() >= Duration::from_secs(1) + grace);
    }

    /// A sandbox with no run in progress, which says when it was looked at.
    struct Looked(mpsc::Sender<()>);

    impl Sandbox for Looked {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Ok(())
        }

        fn running(&self, with: &mut dyn FnMut(&[u32])) {
            let _ = self.0.send(());
            with(&[]);
        }
    }

    #[test]
    fn a_stage_past_its_limit_with_nothing_to_end_it_is_answered() {
        let bounds = [bound("stage \"Compress\"", 1)];
        let (looking, looked) = mpsc::channel();
        let sandbox = Looked(looking);
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &Unwaited), None, |progress| {
            progress.began(0);
            // Over once what runs has been looked at.
            looked
                .recv_timeout(Timeout::Answer.duration())
                .expect("what runs looked at");
        });
        let overran = overran.expect("past its limit");
        assert_eq!(overran.running, Running::Itself);
        assert_eq!(overran.what, "stage \"Compress\"");
    }

    /// A wait for the build's files, as a test stands for one.
    fn wait(came: u64, (lasted, quiet): (u64, u64)) -> atomos_oci::fetch::Wait {
        atomos_oci::fetch::Wait {
            url: "https://archive.test/pool/l/libllvm19.deb".to_owned(),
            size: 25_978_316,
            lasted: Duration::from_secs(lasted),
            came,
            quiet: Duration::from_secs(quiet),
            silence: Duration::from_secs(2550),
        }
    }

    #[test]
    fn the_report_names_a_wait_by_its_address_its_bytes_and_their_rate() {
        let overran = Overran {
            what: "step \"Install the desktop\" (module desktop)".to_owned(),
            limit: Limit::minutes(2),
            credited: Credited {
                files: Duration::from_mins(38),
                ..Credited::default()
            },
            capped: None,
            unanswered: Duration::ZERO,
            running: Running::Waiting(wait(1_000_000, (2600, 2560))),
        };
        assert_eq!(
            overran.to_string(),
            "step \"Install the desktop\" (module desktop) exceeded its limit of 2 min, besides \
             the 38 min it waited for the build's files: the build was waiting for \
             https://archive.test/pool/l/libllvm19.deb (25978316 bytes): 1000000 bytes came, of \
             its files or from their host, in 43 min 20 s, 384 bytes a second, and none for 42 \
             min 40 s, past the 42 min 30 s its fetcher goes without one and still fetches; a \
             wait cannot be interrupted, so the build ends"
        );
    }

    /// Waits whose bytes still come: credited all the time since `since`,
    /// and said to `looked` each time they are read.
    struct Advancing {
        since: Instant,
        looked: Mutex<mpsc::Sender<Instant>>,
    }

    impl super::Waits for Advancing {
        fn read(&self) -> super::Waited {
            let now = Instant::now();
            let _ = self.looked.lock().unwrap().send(now);
            super::Waited {
                files: atomos_oci::fetch::Waited {
                    credited: now - self.since,
                    current: Some(wait(1, (0, 0))),
                },
                ..super::Waited::default()
            }
        }
    }

    #[test]
    fn a_stage_waiting_for_files_whose_bytes_still_come_is_never_past_its_limit() {
        let bounds = [bound("step \"Install the desktop\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let (looking, looked) = mpsc::channel();
        let waits = Advancing {
            since: Instant::now(),
            looked: Mutex::new(looking),
        };
        let began = Instant::now();
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &waits), None, |progress| {
            progress.began(0);
            // Waiting, until the watchdog has looked at the waits twice its
            // limit after the stage began -- past its own limit, credited.
            while looked
                .recv_timeout(Timeout::Answer.duration())
                .expect("looked at")
                < began + Duration::from_secs(2)
            {}
            progress.ended(0, Ended::Done);
        });
        assert_eq!(overran, None);
        assert!(began.elapsed() >= Duration::from_secs(2));
    }

    /// Waits credited nothing more, a wait under way whose bytes stopped.
    struct Stopped(atomos_oci::fetch::Wait);

    impl super::Waits for Stopped {
        fn read(&self) -> super::Waited {
            super::Waited {
                files: atomos_oci::fetch::Waited {
                    credited: Duration::from_secs(7),
                    current: Some(self.0.clone()),
                },
                ..super::Waited::default()
            }
        }
    }

    #[test]
    fn a_wait_silent_past_the_fetchers_bound_ends_the_build_naming_what_it_waited_for() {
        let bounds = [bound("step \"Install the desktop\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let waits = Stopped(wait(4096, (90, 80)));
        let (telling, hearing) = mpsc::channel();
        let ends = |overran: &Overran| {
            let _ = telling.send(overran.clone());
        };
        let began = Instant::now();
        let (told, overran) = within(
            &bounds,
            (&Silent, &sandbox, &waits),
            Some(&ends),
            |progress| {
                progress.began(0);
                hearing
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("the build told to end")
            },
        );
        let overran = overran.expect("past its limit");
        assert_eq!(told, overran);
        assert_eq!(overran.running, Running::Waiting(wait(4096, (90, 80))));
        assert_eq!(
            overran.credited,
            Credited::default(),
            "nothing credited since it began"
        );
        assert!(began.elapsed() >= Duration::from_secs(1));
    }

    /// Waits for the machine that grow as `machine` says of the time since
    /// `since`, said to `looked` each time they are read.
    struct Loaded {
        since: Instant,
        machine: fn(Duration) -> crate::stalls::Stalled,
        looked: Mutex<mpsc::Sender<Instant>>,
    }

    impl Loaded {
        fn new(machine: fn(Duration) -> crate::stalls::Stalled) -> (Self, mpsc::Receiver<Instant>) {
            let (looking, looked) = mpsc::channel();
            let loaded = Self {
                since: Instant::now(),
                machine,
                looked: Mutex::new(looking),
            };
            (loaded, looked)
        }
    }

    impl super::Waits for Loaded {
        fn read(&self) -> super::Waited {
            let now = Instant::now();
            let _ = self.looked.lock().unwrap().send(now);
            super::Waited {
                machine: (self.machine)(now - self.since),
                ..super::Waited::default()
            }
        }
    }

    /// A program a loaded machine gives a tenth of a processor: nine tenths
    /// of its time it waits for one.
    fn a_tenth(elapsed: Duration) -> crate::stalls::Stalled {
        crate::stalls::Stalled {
            processor: elapsed * 9 / 10,
            ..crate::stalls::Stalled::default()
        }
    }

    /// Verifies: REQ-BUILD-767. Technique: scenario. Oracle: specification
    /// (decision 0051, amended 2026-12-29: a stage whose programs a loaded
    /// machine keeps waiting for a processor is credited the waits, and is
    /// not ended while its own work stays within its limit).
    #[test]
    fn a_stage_a_loaded_machine_draws_out_is_not_ended_while_its_work_is_within_its_limit() {
        let bounds = [bound("step \"Build the image's caches\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let (waits, looked) = Loaded::new(a_tenth);
        let began = Instant::now();
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &waits), None, |progress| {
            progress.began(0);
            // Working, until the watchdog has looked twice its limit after
            // the stage began: its own work a fifth of its limit, and a
            // look late by seconds still within it.
            while looked
                .recv_timeout(Timeout::Answer.duration())
                .expect("looked at")
                < began + Duration::from_secs(2)
            {}
            progress.ended(0, Ended::Done);
        });
        assert_eq!(overran, None);
        assert!(began.elapsed() >= Duration::from_secs(2));
    }

    /// Verifies: REQ-BUILD-767. Technique: scenario. Oracle: specification
    /// (a program that spins on a loaded machine is ended once its own
    /// processor time reaches its limit: the waits are credited, its own
    /// time never; the report names both).
    #[test]
    fn a_stage_that_spins_on_a_loaded_machine_is_ended_by_its_own_time() {
        let bounds = [bound("step \"Install demo\"", 1)];
        let (looking, seen) = mpsc::channel();
        let sandbox = Looked(looking);
        let (waits, _looked) = Loaded::new(|elapsed| crate::stalls::Stalled {
            processor: elapsed / 2,
            ..crate::stalls::Stalled::default()
        });
        let began = Instant::now();
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &waits), None, |progress| {
            progress.began(0);
            seen.recv_timeout(Timeout::Answer.duration())
                .expect("what runs looked at");
        });
        let overran = overran.expect("past its limit");
        // Its own second, and at least as much again waited for.
        assert!(began.elapsed() >= Duration::from_secs(2), "{overran}");
        assert!(
            overran.credited.processor >= Duration::from_millis(900),
            "{overran}"
        );
        assert_eq!(
            (overran.credited.files, overran.credited.disk),
            (Duration::ZERO, Duration::ZERO)
        );
        assert!(
            overran
                .to_string()
                .contains("its programs waited for a processor: the build's own work was running"),
            "{overran}"
        );
    }

    /// Verifies: REQ-BUILD-767. Technique: fault-injection. Oracle:
    /// specification (a disk that moves none of the programs' bytes is
    /// credited nothing: the stage ends at its limit -- within a look of
    /// it where the disk stopped after moving some, the next test's case
    /// -- and its report says it was the disk).
    #[test]
    fn a_stage_a_stopped_disk_holds_is_ended_at_its_limit_naming_the_disk() {
        let bounds = [bound("step \"Install demo\"", 1)];
        let (looking, seen) = mpsc::channel();
        let sandbox = Looked(looking);
        let (waits, _looked) = Loaded::new(|elapsed| crate::stalls::Stalled {
            disk: Duration::from_secs(3),
            unanswered: elapsed,
            ..crate::stalls::Stalled::default()
        });
        let began = Instant::now();
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &waits), None, |progress| {
            progress.began(0);
            seen.recv_timeout(Timeout::Answer.duration())
                .expect("what runs looked at");
        });
        let overran = overran.expect("past its limit");
        assert!(began.elapsed() >= Duration::from_secs(1));
        assert_eq!(overran.credited, Credited::default(), "{overran}");
        assert!(
            overran.unanswered >= Duration::from_millis(900),
            "{overran}"
        );
        assert!(
            overran.to_string().contains(
                " for the disk while it moved none of their bytes, which a disk that stopped \
                 answering does, and was not credited; the build's own work was running"
            ),
            "{overran}"
        );
    }

    /// Verifies: REQ-BUILD-767. Technique: boundary value. Oracle:
    /// specification (decision 0051: a stage's programs' waits for the
    /// machine move its deadline by ten times its limit at the most; its
    /// waits for files are not held so).
    #[test]
    fn the_machine_s_waits_move_a_deadline_by_ten_times_its_limit_at_the_most() {
        let clock = Clock {
            due: Instant::now(),
            credited: Credited::default(),
            unanswered: Duration::ZERO,
            cap: Duration::from_secs(10),
        };
        let credited = |files, processor, disk| Credited {
            files: Duration::from_secs(files),
            processor: Duration::from_secs(processor),
            disk: Duration::from_secs(disk),
        };
        let later = |files, processor, disk| clock.later(credited(files, processor, disk));
        assert_eq!(
            later(0, 6, 4),
            (Duration::from_secs(10), None),
            "at the cap"
        );
        assert_eq!(
            later(0, 6, 5),
            (Duration::from_secs(10), Some(Duration::from_secs(10))),
            "past it"
        );
        assert_eq!(
            later(70, 0, 30),
            (Duration::from_secs(80), Some(Duration::from_secs(10))),
            "the files' waits besides"
        );
        assert_eq!(MACHINE_CREDIT_LIMITS, 10);
    }

    /// Verifies: REQ-BUILD-767. Technique: fault-injection (breaker).
    /// Oracle: specification (decision 0051: a step whose programs never
    /// stop waiting for the disk while their bytes move -- a script that
    /// reads in a loop -- is ended all the same, once its waits for the
    /// machine came to ten times its limit, and its report says so).
    #[test]
    fn a_step_that_never_stops_reading_is_ended_once_ten_times_its_limit_was_credited() {
        let bounds = [bound("step \"Install demo\"", 1)];
        let (looking, seen) = mpsc::channel();
        let sandbox = Looked(looking);
        // Every second of it a wait for the disk, its bytes moving.
        let (waits, _looked) = Loaded::new(|elapsed| crate::stalls::Stalled {
            disk: elapsed,
            ..crate::stalls::Stalled::default()
        });
        let began = Instant::now();
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &waits), None, |progress| {
            progress.began(0);
            seen.recv_timeout(Timeout::Start.duration())
                .expect("what runs looked at");
        });
        let overran = overran.expect("past its limit and the most it is credited");
        assert!(began.elapsed() >= Duration::from_secs(11), "{overran}");
        assert_eq!(overran.capped, Some(Duration::from_secs(10)), "{overran}");
        assert!(
            overran.to_string().contains(
                ", of its programs' waits for the machine no more than 10 s, 10 times its limit, \
                 credited: "
            ),
            "{overran}"
        );
    }

    /// The waits of a run whose programs moved bytes for its first
    /// `moving` and then waited for a disk that moved none, credited as
    /// [`crate::stalls`] credits them: a look's whole span where any byte
    /// moved in it, and none where none did.
    struct StopsMoving {
        since: Instant,
        moving: Duration,
        state: Mutex<(Option<Instant>, crate::stalls::Stalled)>,
    }

    impl super::Waits for StopsMoving {
        fn read(&self) -> super::Waited {
            let now = Instant::now();
            let mut state = self.state.lock().unwrap();
            let (last, stalled) = &mut *state;
            if let Some(last) = *last {
                let span = now - last;
                if last - self.since < self.moving {
                    stalled.disk += span;
                } else {
                    stalled.unanswered += span;
                }
            }
            *last = Some(now);
            super::Waited {
                machine: *stalled,
                ..super::Waited::default()
            }
        }
    }

    /// Verifies: REQ-BUILD-767. Technique: fault-injection. Oracle:
    /// specification (a disk that stops answering after it moved some of
    /// the programs' bytes is credited no more than a look's span -- the
    /// watchdog looks at least every second -- so the stage ends within a
    /// second or so of its limit, never at twice it).
    #[test]
    fn a_disk_that_stops_after_moving_bytes_is_credited_a_look_and_no_more() {
        let bounds = [bound("step \"Install demo\"", 4)];
        let (looking, seen) = mpsc::channel();
        let sandbox = Looked(looking);
        let waits = StopsMoving {
            since: Instant::now(),
            moving: Duration::from_millis(250),
            state: Mutex::default(),
        };
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &waits), None, |progress| {
            progress.began(0);
            seen.recv_timeout(Timeout::Answer.duration())
                .expect("what runs looked at");
        });
        let overran = overran.expect("past its limit");
        assert!(
            overran.credited.disk < Duration::from_secs(4),
            "credited a look, not its limit: {overran}"
        );
        assert!(!overran.unanswered.is_zero(), "{overran}");
    }

    /// Waits for a processor that come to two seconds at the first look
    /// half a second after `since` or later, and to nothing at every other.
    struct GoesBack {
        since: Instant,
        given: Mutex<bool>,
    }

    impl super::Waits for GoesBack {
        fn read(&self) -> super::Waited {
            let mut given = self.given.lock().unwrap();
            let now = !*given && self.since.elapsed() >= Duration::from_millis(500);
            *given |= now;
            super::Waited {
                machine: crate::stalls::Stalled {
                    processor: if now {
                        Duration::from_secs(2)
                    } else {
                        Duration::ZERO
                    },
                    ..crate::stalls::Stalled::default()
                },
                ..super::Waited::default()
            }
        }
    }

    /// Verifies: REQ-BUILD-767. Technique: fault-injection (breaker).
    /// Oracle: specification (the credit is the most it ever was: a count
    /// that goes back never moves a deadline back).
    #[test]
    fn a_count_that_goes_back_never_moves_a_deadline_back() {
        let bounds = [bound("step \"Install demo\"", 1)];
        let (looking, seen) = mpsc::channel();
        let sandbox = Looked(looking);
        // Nothing as the stage begins, two seconds at the first look past
        // half its limit, however late, then a count that went back to
        // nothing.
        let waits = GoesBack {
            since: Instant::now(),
            given: Mutex::new(false),
        };
        let began = Instant::now();
        let ((), overran) = within(&bounds, (&Silent, &sandbox, &waits), None, |progress| {
            progress.began(0);
            seen.recv_timeout(Timeout::Answer.duration())
                .expect("what runs looked at");
        });
        let overran = overran.expect("past its limit");
        assert!(began.elapsed() >= Duration::from_secs(3), "{overran}");
        assert_eq!(overran.credited.processor, Duration::from_secs(2));
    }

    /// Verifies: REQ-BUILD-767. Technique: partition (breaker). Oracle:
    /// specification (look by look the larger of the waits for files and
    /// for the machine is credited, never both, so no second twice; a count
    /// that went back credits nothing and is not credited again as it
    /// grows back; a disk that moved nothing is left unanswered).
    #[test]
    fn a_look_credits_the_larger_of_the_waits_for_files_and_for_the_machine() {
        let read = |files: u64, processor: u64, disk: u64, unanswered: u64| super::Waited {
            files: atomos_oci::fetch::Waited {
                credited: Duration::from_secs(files),
                current: None,
            },
            machine: crate::stalls::Stalled {
                processor: Duration::from_secs(processor),
                disk: Duration::from_secs(disk),
                unanswered: Duration::from_secs(unanswered),
            },
        };
        let credited = |files: u64, processor: u64, disk: u64| Credited {
            files: Duration::from_secs(files),
            processor: Duration::from_secs(processor),
            disk: Duration::from_secs(disk),
        };
        let mut ledger = super::Ledger::default();
        let looked = ledger.take(read(10, 3, 1, 0));
        assert_eq!(looked.credited, credited(10, 0, 0), "files the larger");
        assert!(looked.credited_more);
        let looked = ledger.take(read(11, 8, 2, 0));
        assert_eq!(
            looked.credited,
            credited(10, 5, 1),
            "the machine the larger"
        );
        let looked = ledger.take(read(11, 8, 2, 0));
        assert!(!looked.credited_more, "nothing since");
        // Counts that went back: nothing; back to the most they were:
        // nothing again; a disk that moved nothing: unanswered alone.
        let looked = ledger.take(read(0, 0, 0, 0));
        assert_eq!(looked.credited, credited(10, 5, 1));
        let looked = ledger.take(read(11, 8, 2, 4));
        assert_eq!(
            (looked.credited, looked.unanswered, looked.credited_more),
            (credited(10, 5, 1), Duration::from_secs(4), false)
        );
        assert_eq!(credited(10, 5, 1).total(), Duration::from_secs(16));
    }

    /// Verifies: REQ-BUILD-767. Technique: partition. Oracle: specification
    /// (the report names what was credited and for what, each where it was
    /// any, beside what was running).
    #[test]
    fn the_report_names_each_wait_credited_by_what_it_waited_for() {
        let overran = |credited| Overran {
            what: "step \"Install demo\"".to_owned(),
            limit: Limit::seconds(30),
            credited,
            capped: None,
            unanswered: Duration::ZERO,
            running: Running::Itself,
        };
        let all = overran(Credited {
            files: Duration::from_secs(70),
            processor: Duration::from_secs(12),
            disk: Duration::from_secs(4),
        });
        assert_eq!(
            all.to_string(),
            "step \"Install demo\" exceeded its limit of 30 s, besides the 1 min 10 s it waited \
             for the build's files, the 12 s its programs waited for a processor and the 4 s its \
             programs waited for the disk: the build's own work was running, which cannot be \
             interrupted, so the build ends"
        );
        let two = overran(Credited {
            processor: Duration::from_secs(12),
            disk: Duration::from_secs(4),
            ..Credited::default()
        });
        assert!(
            two.to_string().starts_with(
                "step \"Install demo\" exceeded its limit of 30 s, besides the 12 s its programs \
                 waited for a processor and the 4 s its programs waited for the disk: "
            ),
            "{two}"
        );
        let unanswered = Overran {
            unanswered: Duration::from_secs(40),
            ..overran(Credited::default())
        };
        assert_eq!(
            unanswered.to_string(),
            "step \"Install demo\" exceeded its limit of 30 s: its programs waited 40 s for the \
             disk while it moved none of their bytes, which a disk that stopped answering does, \
             and was not credited; the build's own work was running, which cannot be \
             interrupted, so the build ends"
        );
    }

    /// The fetcher's own waits, at a stand-in archive: a stage whose limit
    /// is a fraction of its fetch from a host that sends its file at a slow
    /// steady rate is never past it, and has the file; one whose host stands
    /// still is given up by the fetcher, in its words, within its own
    /// bounds -- never by the stage's limit, which its waits move.
    #[test]
    fn a_stage_fetching_from_a_slow_archive_ends_by_the_fetchers_word() {
        use atomos_oci::fetch::{Error, Scheduler, Settings, Wanted};
        use atomos_testkit::hosted::{Fault, Hosted};

        let host = Hosted::start();
        let cache = tempfile::tempdir().expect("a directory of the test's own");
        let wanted = |path: &str, content: &[u8], fault| {
            host.host(path, content.to_vec(), fault);
            let sha256 = hex::encode(atomos_cryptography::digest::content(content));
            Wanted {
                sources: vec![host.url(path)],
                into: cache.path().join(format!("{sha256}.deb")),
                sha256,
                size: content.len() as u64,
                need: 1,
            }
        };
        // Two seconds at its rate; the stage is given one.
        let slow = wanted(
            "/pool/slow.deb",
            &vec![7; 20_000],
            Fault {
                slow: Some(10_000),
                ..Fault::default()
            },
        );
        let still = wanted(
            "/pool/still.deb",
            &vec![8; 20_000],
            Fault {
                cut_after: Some(0),
                still: true,
                ..Fault::default()
            },
        );
        let fetcher = Scheduler::new(Settings {
            still: Duration::from_millis(300),
            slowest: 1_000,
            body_at_least: Duration::from_millis(100),
            pause: Duration::from_millis(10),
            ..Settings::default()
        })
        .fetcher();
        let waits = fetcher.waits();
        let bounds = [bound("step \"Install the desktop\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let began = Instant::now();
        let ((had, given_up), overran) =
            within(&bounds, (&Silent, &sandbox, &waits), None, |progress| {
                progress.began(0);
                let had = fetcher.have(&slow).map(|_| ());
                let given_up = fetcher.have(&still).map(|_| ());
                progress.ended(0, Ended::Done);
                (had, given_up)
            });
        assert_eq!(overran, None, "past its limit");
        assert!(began.elapsed() >= Duration::from_secs(2));
        had.expect("the slow file had");
        assert!(
            matches!(&given_up, Err(Error::Unfetched { url, why })
                if *url == still.sources[0]
                    && why.starts_with("stood still: nothing came for 300ms after 0 bytes in ")
                    && why.ends_with(" bytes a second")),
            "{given_up:?}"
        );
    }
}
