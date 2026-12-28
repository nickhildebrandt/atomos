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
//! **What a limit counts** ([`Counted`], decision 0051 as amended on
//! 2026-12-27). A stage whose work waits on what is outside the build's
//! process -- the sandbox's programs, the network, the disks -- is held to
//! its limit on the clock. A stage that works in memory on a thread of
//! its own is held to the processor time that thread used: a host full of
//! other builds stretches its time on the clock, never its work, and six
//! builds at once ended an in-memory stage of a third of a second at its
//! thirty seconds on the clock (02-stagewait, measurement 0459). Another
//! build in the same process, or the build's other threads, count in none
//! of it. Such a stage is held to [`STRETCH`] times its limit on the clock
//! besides, which a stage that hangs, and so computes nothing, meets. The
//! kernel announces a thread's processor time reaching a mark only by a
//! signal (`timer_create(2)` on `CLOCK_THREAD_CPUTIME_ID`), and the build
//! takes none: the watchdog reads the thread's clock when the limit could
//! first be met -- a thread spends its processor time no faster than the
//! clock runs, so what is left of the limit later -- and no more often
//! than a sixteenth of the limit.
//!
//! **Why it overran.** Every stage's figures are read as it begins and
//! ends ([`crate::spent`]): by the clock, on a processor, its threads'
//! waits for one, and its control group's stalls. A stage past its limit
//! says, in one sentence with those figures, whether it computed, waited
//! for a processor or waited for the disks; and every thread of the
//! build's process is captured in the log with its state and where it
//! waits in the kernel.

use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_modulekit::limit::Limit;
use atomos_modulekit::sandbox::Sandbox;
use atomos_syscall_process::accounting::{self, Thread};
use atomos_syscall_process::process::Pid;

use crate::progress::{Ended, Progress};
use crate::spent::{Reading, Spent, processor_of};

/// What a step that installs packages may take besides its own limit, for
/// what they weigh: what it fetches at a mebibyte a second, and what it
/// unpacks at a fifth of the rate measured -- a desktop's 602 packages,
/// 1,096 MiB, planned, unpacked and configured in 130 seconds besides their
/// fetching, 119 milliseconds a mebibyte (measurement 0082).
#[must_use]
pub fn allowance(weight: crate::index::Weight) -> Duration {
    const FETCHED_PER_SECOND: u64 = 1 << 20;
    const UNPACKED_MILLISECONDS_PER_MEBIBYTE: u64 = 600;
    Duration::from_secs(weight.fetched.div_ceil(FETCHED_PER_SECOND))
        + Duration::from_millis(
            weight
                .installed
                .saturating_mul(UNPACKED_MILLISECONDS_PER_MEBIBYTE)
                .div_ceil(1024),
        )
}

/// How long a stage whose programs were ended has to end itself, before it
/// counts as stuck in the build's own process: the sandbox reading back
/// what the programs left, and clearing its tree, takes seconds.
const GRACE: Duration = Duration::from_secs(30);

/// How many times its limit a stage held to processor time may take on the
/// clock: the bound a stage that hangs meets. The most such a stage was
/// seen stretched is a hundredfold -- taking out the package tooling,
/// under half a second of work, past 30 seconds on the clock with six
/// desktop builds at once; measurement 0459 saw eight times at most, a
/// stage of milliseconds fifteen. Twenty times its limit holds a hundredfold
/// stretch of work as long as a fifth of the limit, and ends a stage of a
/// 30-second limit that hangs at ten minutes.
pub const STRETCH: u32 = 20;

/// How many looks at most a stage held to processor time is given within
/// its limit, while it is not near it: a limit of 30 seconds is looked at
/// no more often than every 1.9 seconds, and met no later than that past
/// it.
const LOOKS: u32 = 16;

/// Where a package's maintainer scripts are, inside the image.
const SCRIPTS: &str = "/var/lib/dpkg/info/";

/// The scripts dpkg runs for a package (deb-maintscripts(5)), and debconf's.
const SCRIPT_KINDS: [&str; 6] = [
    "preinst", "postinst", "prerm", "postrm", "config", "triggers",
];

/// The longest a program's command line is quoted in a report.
const QUOTED: usize = 200;

/// What a stage's limit counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counted {
    /// The clock: a stage whose work waits on what is outside the build's
    /// process -- the sandbox's programs, the network, the disks.
    Clock,
    /// The processor time the stage's own thread used: a stage that works
    /// in memory, on the thread that began it. Held besides to [`STRETCH`]
    /// times its limit on the clock.
    Processor,
}

/// One stage's limit, and how a report names the stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    /// The stage, as a report names it: `step "Install OpenSSH server"
    /// (module ssh, from `ssh` at line 4, column 1)`.
    pub what: String,
    /// How long it may take.
    pub limit: Limit,
    /// What the limit counts.
    pub counted: Counted,
}

impl Bound {
    /// A stage held to `limit` on the clock.
    #[must_use]
    pub fn clock(what: String, limit: Limit) -> Self {
        Self {
            what,
            limit,
            counted: Counted::Clock,
        }
    }
}

/// What ends a build whose own process is stuck past a stage's limit.
pub type Ends<'a> = dyn Fn(&Overran) + Sync + 'a;

/// A stage that went past its limit, what was running when it did, and
/// what it had spent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{what} exceeded {}: {}; {spent}",
    limited(*.limit, *.counted, *.stretched),
    ended(.running)
)]
pub struct Overran {
    /// The stage, as [`Bound::what`] names it.
    pub what: String,
    /// The limit it went past: its own, or for a stage held to processor
    /// time that hung, [`STRETCH`] times it on the clock.
    pub limit: Limit,
    /// What that limit counts.
    pub counted: Counted,
    /// For a stage held to processor time that met its bound on the
    /// clock, its limit of processor time.
    pub stretched: Option<Limit>,
    /// What was running.
    pub running: Running,
    /// What it had spent when its limit was met.
    pub spent: Spent,
    /// Every thread of the build's process as it was then: its state, and
    /// where it waited.
    pub threads: Vec<Thread>,
}

/// The limit gone past, as a report says it: with what it counted, and
/// why a long one is long.
fn limited(limit: Limit, counted: Counted, stretched: Option<Limit>) -> String {
    match (counted, stretched) {
        (Counted::Processor, _) => format!("its limit of {limit} of processor time"),
        (Counted::Clock, None) => format!("its limit of {limit}{}", because(limit.why())),
        (Counted::Clock, Some(of)) => format!(
            "its bound of {limit} on the clock, {} times its limit of {of} of processor time",
            limit.duration().as_secs() / of.duration().as_secs().max(1)
        ),
    }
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
    /// Nothing in the sandbox: the build's own work.
    Itself,
}

/// Why a long limit is that long, as a report says it after the limit -- or
/// nothing, for a limit under an hour, which carries no reason.
fn because(why: Option<&str>) -> String {
    why.map_or_else(String::new, |why| format!(" ({why})"))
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
        Running::Itself => "the build's own work was running, which cannot be interrupted, so \
                            the build ends"
            .to_owned(),
    }
}

/// Do `work`, saying to `progress` as it goes, with every stage held to its
/// bound -- and answer what it answered, and the first stage that went past
/// its limit, if one did.
///
/// `work` is handed the [`Progress`] to say to: the one given, watched,
/// which hears besides what each stage spent ([`Progress::spent`]).
/// `bounds` has a bound for every stage it says begins.
pub fn within<T>(
    bounds: &[Bound],
    (progress, sandbox): (&dyn Progress, &dyn Sandbox),
    ends: Option<&Ends<'_>>,
    work: impl FnOnce(&dyn Progress) -> T,
) -> (T, Option<Overran>) {
    held_to(bounds, (progress, sandbox), (ends, GRACE), STRETCH, work)
}

/// [`within`], a stage whose programs were ended given `grace` to end
/// itself, and a stage held to processor time held to `stretch` times its
/// limit on the clock.
fn held_to<T>(
    bounds: &[Bound],
    (progress, sandbox): (&dyn Progress, &dyn Sandbox),
    (ends, grace): (Option<&Ends<'_>>, Duration),
    stretch: u32,
    work: impl FnOnce(&dyn Progress) -> T,
) -> (T, Option<Overran>) {
    let watch = Watch {
        bounds,
        to: progress,
        grace,
        stretch,
        group: atomos_syscall_process::accounting::own_group(),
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
    /// How long a stage whose programs were ended has to end itself.
    grace: Duration,
    /// How many times its limit a stage held to processor time may take on
    /// the clock.
    stretch: u32,
    /// The build's own control group, whose stalls a stage's figures hold.
    group: Option<std::path::PathBuf>,
    state: Mutex<State>,
    changed: Condvar,
}

/// A stage under way.
struct Under {
    /// What had been spent when it began.
    began: Reading,
    /// Its limit, with what it was allowed besides.
    limit: Limit,
    /// What its limit counts, as it is held: a stage held to processor
    /// time whose thread's clock cannot be read is held to the clock.
    counted: Counted,
    /// For one held to processor time: its thread, and the processor time
    /// that thread had used when it began.
    thread: Option<(Pid, Duration)>,
    /// When it has to have ended on the clock.
    deadline: Instant,
}

#[derive(Default)]
struct State {
    /// Each stage under way, by its place.
    under: BTreeMap<usize, Under>,
    /// What a stage may take besides its bound's limit.
    more: BTreeMap<usize, Duration>,
    /// The first stage that did not, once it has been dealt with.
    overran: Option<Overran>,
    /// The work is over: nothing more to watch.
    done: bool,
}

impl Progress for Watch<'_> {
    fn began(&self, stage: usize) {
        if let Some((limit, counted)) = self.limit(stage) {
            // A stage that works in memory works on the thread that says it
            // begins.
            let thread = match counted {
                Counted::Processor => atomos_syscall::thread::gettid()
                    .ok()
                    .and_then(|thread| Some((thread, processor_of(thread)?))),
                Counted::Clock => None,
            };
            let counted = if thread.is_some() {
                Counted::Processor
            } else {
                Counted::Clock
            };
            let began = Reading::now(self.group.as_ref(), thread.map(|(thread, _)| thread));
            let deadline = began.at() + self.on_the_clock(limit, counted).duration();
            self.state().under.insert(
                stage,
                Under {
                    began,
                    limit,
                    counted,
                    thread,
                    deadline,
                },
            );
            self.changed.notify_all();
        }
        self.to.began(stage);
    }

    fn allows(&self, stage: usize, more: Duration) {
        *self.state().more.entry(stage).or_default() += more;
        self.to.allows(stage, more);
    }

    fn ended(&self, stage: usize, how: Ended) {
        let under = self.state().under.remove(&stage);
        self.changed.notify_all();
        if let Some(under) = under {
            let spent = Spent::between(
                &under.began,
                &Reading::now(self.group.as_ref(), under.thread.map(|(thread, _)| thread)),
            );
            tracing::debug!("{}: {spent}", self.bounds[stage].what);
            self.to.spent(stage, &spent);
        }
        self.to.ended(stage, how);
    }
}

/// Which of a stage's limits was met.
struct Met {
    stage: usize,
    /// The limit met: its own, or the clock's bound of one held to
    /// processor time.
    limit: Limit,
    counted: Counted,
    /// For the clock's bound of one held to processor time, that limit.
    stretched: Option<Limit>,
}

impl Watch<'_> {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A stage's limit, with what it was allowed besides, and what it
    /// counts.
    fn limit(&self, stage: usize) -> Option<(Limit, Counted)> {
        let more = self.state().more.get(&stage).copied().unwrap_or_default();
        self.bounds
            .get(stage)
            .map(|bound| (bound.limit.and(more), bound.counted))
    }

    /// The limit a stage is held to on the clock: its own, or for one held
    /// to processor time [`Watch::stretch`] times it.
    fn on_the_clock(&self, limit: Limit, counted: Counted) -> Limit {
        match counted {
            Counted::Clock => limit,
            Counted::Processor => limit.and(limit.duration() * self.stretch.saturating_sub(1)),
        }
    }

    /// The first limit met among the stages under way at `now`; or when to
    /// look again -- the first deadline on the clock, or the first moment a
    /// stage held to processor time could meet its limit, its thread on a
    /// processor all the while, though no sooner than a [`LOOKS`]th of its
    /// limit.
    fn met(&self, held: &State, now: Instant) -> Result<Met, Option<Instant>> {
        let mut look: Option<Instant> = None;
        for (stage, under) in &held.under {
            if under.deadline <= now {
                let stretched = (under.counted == Counted::Processor).then_some(under.limit);
                return Ok(Met {
                    stage: *stage,
                    limit: self.on_the_clock(under.limit, under.counted),
                    counted: Counted::Clock,
                    stretched,
                });
            }
            look = Some(look.map_or(under.deadline, |look| look.min(under.deadline)));
            // A thread that ended without its stage ending is held to the
            // clock alone.
            let Some((used, at)) = under
                .thread
                .and_then(|(thread, at)| Some((processor_of(thread)?, at)))
            else {
                continue;
            };
            let left = under
                .limit
                .duration()
                .saturating_sub(used.saturating_sub(at));
            if left.is_zero() {
                return Ok(Met {
                    stage: *stage,
                    limit: under.limit,
                    counted: Counted::Processor,
                    stretched: None,
                });
            }
            let soonest = now + left.max(under.limit.duration() / LOOKS);
            look = Some(look.map_or(soonest, |look| look.min(soonest)));
        }
        Err(look)
    }

    /// Wait for the first limit to be met, or for the work to be over --
    /// once a stage has gone past its limit, nothing more is watched: the
    /// build ends with it.
    fn keep(&self, sandbox: &dyn Sandbox, ends: Option<&Ends<'_>>) {
        let mut held = self.state();
        let met = loop {
            if held.done {
                return;
            }
            let now = Instant::now();
            match self.met(&held, now) {
                Ok(met) => break met,
                Err(Some(when)) => {
                    held = self
                        .changed
                        .wait_timeout(held, when.saturating_duration_since(now))
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
                Err(None) => {
                    held = self
                        .changed
                        .wait(held)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        };
        let began = held
            .under
            .get(&met.stage)
            .map(|under| (under.began.clone(), under.thread.map(|(thread, _)| thread)));
        drop(held);

        let stage = met.stage;
        let spent = began.map_or_else(Spent::default, |(began, thread)| {
            Spent::between(&began, &Reading::now(self.group.as_ref(), thread))
        });
        let threads = Thread::all_of(std::process::id());
        let mut running = Running::Itself;
        let mut ended = false;
        sandbox.running(&mut |helpers| {
            running = found(helpers);
            ended = end(helpers);
        });
        let overran = Overran {
            what: self.bounds[stage].what.clone(),
            limit: met.limit,
            counted: met.counted,
            stretched: met.stretched,
            running,
            spent,
            threads,
        };
        tracing::error!("{overran}");
        for thread in &overran.threads {
            tracing::error!("as it overran, the build's {thread}");
        }
        self.state().overran = Some(overran.clone());

        // Its programs were ended: the stage fails, the work answers, and the
        // build says why. A stage that does not is stuck in this process.
        if ended {
            let until = Instant::now() + self.grace;
            let mut held = self.state();
            while !held.done && held.under.contains_key(&stage) {
                let Some(left) = until.checked_duration_since(Instant::now()) else {
                    break;
                };
                held = self
                    .changed
                    .wait_timeout(held, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            if held.done || !held.under.contains_key(&stage) {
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
        let children = accounting::children_of(process);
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
        for first in accounting::children_of(*helper) {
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
/// `proc_pid_stat(5)` numbers them, from its state (field 3) on
/// ([`accounting::stat_field`]).
fn stat_field(process: u32, field: usize) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
    accounting::stat_field(&stat, field).map(str::to_owned)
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

    use super::{Bound, Counted, Overran, Running, end, found, held_to, script, within};
    use crate::progress::{Ended, Progress, Silent};
    use crate::spent::Spent;

    /// A sandbox whose one run in progress is a child of this test: the
    /// helper, whose children are what it runs.
    struct Helper(Mutex<Vec<u32>>);

    impl Sandbox for Helper {
        fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
            Ok(())
        }

        fn running(&self, with: &mut dyn FnMut(&[u32])) {
            with(&self.0.lock().unwrap());
        }
    }

    fn bound(what: &str, seconds: u64) -> Bound {
        Bound::clock(what.to_owned(), Limit::seconds(seconds))
    }

    /// What a stage that overran had spent, as a report's tests set it.
    fn waited() -> Spent {
        Spent {
            wall: Duration::from_secs(30),
            user: Duration::from_millis(380),
            system: Duration::from_millis(20),
            queued: Some(Duration::from_millis(28_700)),
            own: None,
            programs: Duration::ZERO,
            stalled: [Some(Duration::from_secs(18)), Some(Duration::ZERO), None],
        }
    }

    #[test]
    fn a_desktop_is_allowed_what_it_weighs() {
        // Measurement 0082's desktop step: 259 MiB fetched, 1,096 MiB
        // unpacked, 153 seconds in all.
        let more = super::allowance(crate::index::Weight {
            packages: 602,
            fetched: 259 << 20,
            installed: 1096 << 10,
        });
        assert_eq!(more, Duration::from_millis(259_000 + 657_600));
        let limit = Limit::minutes(2).and(more);
        assert_eq!(limit.to_string(), "17 min 17 s");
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
            counted: Counted::Clock,
            stretched: None,
            running: Running::Script {
                package: "openssh-server".to_owned(),
                script: "postinst".to_owned(),
                path: "/var/lib/dpkg/info/openssh-server.postinst".to_owned(),
            },
            spent: waited(),
            threads: Vec::new(),
        };
        assert_eq!(
            overran.to_string(),
            "step \"Install OpenSSH server\" (module ssh) exceeded its limit of 2 min: package \
             openssh-server, script postinst (/var/lib/dpkg/info/openssh-server.postinst) was \
             running, and was ended; it waited for a processor: of 30.00 s on the clock, 0.40 s \
             on a processor (0.38 s user, 0.02 s system) and 28.70 s waiting for one, added over \
             its threads; the programs it ran 0.00 s on a processor; the build's control group \
             waited 18.00 s for the processors, 0.00 s for the disks and (not counted) for memory"
        );
        let long = Overran {
            running: Running::Itself,
            limit: Limit::long(7200, "a measured reason"),
            ..overran.clone()
        };
        assert!(
            long.to_string().contains(
                "of 2 h 0 min (a measured reason): the build's own work was running, which \
                 cannot be interrupted, so the build ends; it waited for a processor: "
            ),
            "{long}"
        );
        let processor = Overran {
            what: "stage \"Remove package tooling\"".to_owned(),
            limit: Limit::seconds(30),
            counted: Counted::Processor,
            running: Running::Itself,
            ..overran
        };
        assert!(
            processor.to_string().starts_with(
                "stage \"Remove package tooling\" exceeded its limit of 30 s of processor time: \
                 the build's own work"
            ),
            "{processor}"
        );
        // Its bound on the clock, which a stage that hangs meets: never
        // the reason a long limit gives, which a stretched one has none of.
        let hung = Overran {
            limit: Limit::seconds(30).and(Duration::from_secs(30) * 199),
            counted: Counted::Clock,
            stretched: Some(Limit::seconds(30)),
            ..processor
        };
        assert!(
            hung.to_string().starts_with(
                "stage \"Remove package tooling\" exceeded its bound of 1 h 40 min on the clock, \
                 200 times its limit of 30 s of processor time: the build's own work"
            ),
            "{hung}"
        );
    }

    #[test]
    fn stages_within_their_limits_are_left_alone() {
        let bounds = [bound("one", 30), bound("two", 30)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let ((), overran) = within(&bounds, (&Silent, &sandbox), None, |progress| {
            progress.began(0);
            progress.ended(0, Ended::Ran);
            progress.began(1);
            progress.ended(1, Ended::Ran);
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
        let ((), _) = within(&bounds, (&heard, &sandbox), None, |progress| {
            progress.began(0);
            progress.ended(0, Ended::Ran);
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
        let (status, overran) = within(&bounds, (&Silent, &sandbox), None, |progress| {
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
        let ((), overran) = within(&bounds, (&Silent, &sandbox), None, |progress| {
            progress.allows(0, Duration::from_mins(1));
            progress.began(0);
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the stage's run past its limit and within what \
                          it is allowed besides; the event would be the watchdog's look past the \
                          limit, which it says to no one"
            )]
            std::thread::sleep(Duration::from_millis(1500));
            progress.ended(0, Ended::Ran);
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
        let ((), overran) = within(&bounds, (&Silent, &sandbox), None, |progress| {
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
        let (told, overran) = within(&bounds, (&Silent, &sandbox), Some(&ends), |progress| {
            progress.began(0);
            // Stuck, until the build is told to end.
            hearing
                .recv_timeout(Timeout::Answer.duration())
                .expect("the build told to end")
        });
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
            counted: Counted::Clock,
            stretched: None,
            running: Running::Program {
                command: "xz -9".to_owned(),
                process: 42,
            },
            spent: waited(),
            threads: Vec::new(),
        };
        assert!(
            overran.to_string().starts_with(
                "stage \"Compress\" exceeded its limit of 30 s: `xz -9` (process 42) was \
                 running, and was ended; it waited for a processor: "
            ),
            "{overran}"
        );
    }

    #[test]
    fn a_stage_without_a_bound_is_passed_on_and_not_watched() {
        let heard = Heard(Mutex::new(Vec::new()));
        let sandbox = Helper(Mutex::new(Vec::new()));
        let ((), overran) = within(&[], (&heard, &sandbox), None, |progress| {
            progress.began(0);
            progress.ended(0, Ended::Ran);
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
        let children = atomos_syscall_process::accounting::children_of(helper.id());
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
            (&Silent, &sandbox),
            (Some(&ends), grace),
            super::STRETCH,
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

    fn processor(what: &str, seconds: u64) -> Bound {
        Bound {
            what: what.to_owned(),
            limit: Limit::seconds(seconds),
            counted: Counted::Processor,
        }
    }

    #[test]
    fn a_stage_held_to_processor_time_that_computes_past_it_is_ended_and_said_to_have_computed() {
        // Technique: a stage that computes, on its own thread, until the
        // watchdog has looked at what runs. Oracle: it met its limit of
        // processor time, a second of it, and the report says so.
        let bounds = [processor("stage \"Remove package tooling\"", 1)];
        let (looking, looked) = mpsc::channel();
        let sandbox = Looked(looking);
        let started = Instant::now();
        let (spun, overran) = held_to(
            &bounds,
            (&Silent, &sandbox),
            (None, super::GRACE),
            60,
            |progress| {
                progress.began(0);
                let mut spun = 0_u64;
                while looked.try_recv().is_err() && started.elapsed() < Timeout::Answer.duration() {
                    spun = spun.wrapping_add(std::hint::black_box(1));
                }
                spun
            },
        );
        assert!(spun > 0);
        let overran = overran.expect("past its limit");
        assert_eq!(
            (overran.counted, overran.limit),
            (Counted::Processor, Limit::seconds(1)),
            "{overran}"
        );
        // Its thread's count, brought up to its last tick or switch.
        assert!(
            overran
                .spent
                .own
                .is_some_and(|own| own.ran >= Duration::from_millis(900)),
            "{overran}"
        );
        assert!(
            overran.to_string().starts_with(
                "stage \"Remove package tooling\" exceeded its limit of 1 s of processor time: \
                 the build's own work was running"
            ),
            "{overran}"
        );
        // Every thread of the process captured, the one that computed
        // among them, runnable.
        let own = u32::try_from(
            atomos_syscall::thread::gettid()
                .expect("its ID")
                .as_raw_nonzero()
                .get(),
        )
        .expect("an ID");
        assert!(
            overran
                .threads
                .iter()
                .any(|thread| thread.id == own && thread.state == "R"),
            "{:?}",
            overran.threads
        );
    }

    #[test]
    fn a_stage_held_to_processor_time_that_waits_on_the_clock_is_left_to_end() {
        // Technique: a stage held to a second of processor time that waits
        // three seconds on the clock for a program it started, as a stage
        // waits on a full host, computing nothing. Oracle: it ended by
        // itself, never ended by the watchdog -- which held it to the clock
        // only at STRETCH times its limit.
        let bounds = [processor("stage \"Remove package tooling\"", 1)];
        let sandbox = Helper(Mutex::new(Vec::new()));
        let heard = Spending::default();
        let started = Instant::now();
        let (status, overran) = held_to(
            &bounds,
            (&heard, &sandbox),
            (None, super::GRACE),
            super::STRETCH,
            |progress| {
                progress.began(0);
                let status = atomos_testkit::run::command("sleep")
                    .arg("3")
                    .status()
                    .expect("its wait");
                progress.ended(0, Ended::Ran);
                status
            },
        );
        assert!(status.success(), "{status}");
        assert_eq!(
            overran, None,
            "three seconds on the clock, none of its work"
        );
        assert!(started.elapsed() >= Duration::from_secs(3));
        // What it spent is said for the record: its three seconds.
        let spent = heard.0.lock().unwrap().clone();
        assert_eq!(spent.len(), 1, "{spent:?}");
        assert!(spent[0].1.wall >= Duration::from_secs(3), "{spent:?}");
        assert_eq!(spent[0].0, 0);
    }

    #[test]
    fn a_stage_held_to_processor_time_that_hangs_meets_its_bound_on_the_clock() {
        // Technique: a stage held to a second of processor time, and to
        // twice that on the clock, that waits for an event that comes only
        // once the watchdog has looked at what runs. Oracle: it met its
        // bound on the clock at two seconds, which the report names.
        let bounds = [processor("stage \"Audit\"", 1)];
        let (looking, looked) = mpsc::channel();
        let sandbox = Looked(looking);
        let started = Instant::now();
        let ((), overran) = held_to(
            &bounds,
            (&Silent, &sandbox),
            (None, super::GRACE),
            2,
            |progress| {
                progress.began(0);
                looked
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("what runs looked at");
            },
        );
        let overran = overran.expect("past its bound on the clock");
        assert_eq!(
            (overran.counted, overran.limit),
            (Counted::Clock, Limit::seconds(2)),
            "{overran}"
        );
        assert!(started.elapsed() >= Duration::from_secs(2));
        assert!(overran.spent.wall >= Duration::from_secs(2), "{overran}");
        assert!(
            overran.to_string().starts_with(
                "stage \"Audit\" exceeded its bound of 2 s on the clock, 2 times its limit of \
                     1 s of processor time: "
            ),
            "{overran}"
        );
    }

    /// A watcher that keeps what each stage spent.
    #[derive(Default)]
    struct Spending(Mutex<Vec<(usize, Spent)>>);

    impl Progress for Spending {
        fn spent(&self, stage: usize, spent: &Spent) {
            self.0.lock().unwrap().push((stage, *spent));
        }
    }

    #[test]
    fn a_stage_that_ends_is_said_to_have_spent_its_time_before_it_ended() {
        let bounds = [bound("one", 30)];
        let heard = Spending::default();
        let sandbox = Helper(Mutex::new(Vec::new()));
        let started = Instant::now();
        let ((), overran) = within(&bounds, (&heard, &sandbox), None, |progress| {
            progress.began(0);
            progress.ended(0, Ended::Ran);
            // Not watched, so not measured.
            progress.began(1);
            progress.ended(1, Ended::Ran);
        });
        let took = started.elapsed();
        assert_eq!(overran, None);
        let spent = heard.0.lock().unwrap().clone();
        assert_eq!(
            spent.iter().map(|(stage, _)| *stage).collect::<Vec<_>>(),
            [0]
        );
        assert!(spent[0].1.wall <= took, "{spent:?} within {took:?}");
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
        let ((), overran) = within(&bounds, (&Silent, &sandbox), None, |progress| {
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
}
