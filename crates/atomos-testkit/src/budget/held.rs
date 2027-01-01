// SPDX-License-Identifier: Apache-2.0

//! Runs of a measured span, each held to one processor, and whether the
//! other hardware threads of its core ran anything meanwhile: what an
//! absolute budget is judged on (§5d rule 45, [`super::Absolute`]).
//!
//! A processor's time is its core's. The core's other hardware thread, busy
//! with arithmetic, takes about a third more of the same work, and work on
//! other cores slows it by a fifth to nearly a half through the cache and
//! the memory all share (atomos-picture-loader's first frame on
//! `atomos-build2` and `atomos-build13`, 2026-12-25: 138 to 145 ms beside a
//! busy sibling against 105 to 107 alone). The machine's load does not show
//! it: the load of the last minute lags and is the whole machine's. So each
//! run is held to one processor, and the kernel's counts of each
//! processor's time say whether the core's other threads ran anything
//! while the run did.
//!
//! Each run is a process of its own, the test program run again for the
//! one test, started by a thread held to the processor ([`runs`]): every
//! thread and process of it inherits the hold. A thread of the test's held
//! while it measures holds only what it starts itself, and the work it
//! measures is often done by threads it did not start -- every helper is
//! started by the one thread of `atomos_confinement::launch`'s own, which
//! keeps the processors it was made with (found by pinnedcounts,
//! 2026-12-26), and GStreamer's streaming threads by a pool of its own.
//! A test whose verdict compares the counts of two processes -- the archive
//! reader's shares, judged by their median's confidence sequence over
//! paired runs it takes until they decide -- runs whole in such a process
//! ([`done_on`]), and asks of each process it counts that it was held
//! there ([`processors_of`]) (measurement 0427).
//!
//! Two of the kernel's counts of each processor say it, each where the
//! other cannot ([`Counts`]):
//!
//! - `/proc/stat`'s ticks: the time each processor spent in each state,
//!   charged a tick at a time to whatever runs when the timer interrupts --
//!   so a task that keeps a processor busy is counted as it goes, but only
//!   to the tick and shown in hundredths of a second;
//! - `/proc/schedstat`'s seventh field of each processor's line: the
//!   nanoseconds the processor ran tasks other than its idle one, counted
//!   whether or not the kernel keeps scheduler statistics
//!   (`kernel.sched_schedstats`), to the nanosecond, but each time a task
//!   leaves the processor -- a task that keeps it to itself throughout is
//!   not counted until it leaves (2026-12-26 on `atomos-build10`: three
//!   runs of a few milliseconds beside a sibling spinning throughout saw
//!   its count unchanged).
//!
//! A run is alone where each other thread of its core was charged no tick
//! meanwhile, and ran tasks it left for at most a hundredth of the run's
//! span ([`SIBLING_SHARE`]): a processor no task wants still runs the
//! kernel's own work now and then -- about 0.13 ms in a second on an idle
//! processor of `atomos-build4` (2026-12-26) -- and a sibling that busy
//! slows the run by a third of a hundredth at the most. A sibling busy
//! throughout a run shorter than the ticks show is seen by neither; the
//! machine the `budgets` stage reserves has none, as such a sibling alone
//! is more than the stage's quiet allows.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_syscall::process::{sched_getaffinity, sched_setaffinity};
use atomos_syscall::time::{ClockId, clock_gettime};
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Pid;

/// Where the kernel says each processor's times in ticks.
const STAT: &str = "/proc/stat";

/// Where the kernel says each processor's scheduler counts.
const SCHEDSTAT: &str = "/proc/schedstat";

/// The oldest version of `/proc/schedstat` whose processor lines say the
/// nanoseconds a processor ran tasks as their seventh field, as Linux's
/// `Documentation/scheduler/sched-stats.rst` describes versions 15 and 16
/// (the build VMs' Linux 6.12 says 16).
const SCHEDSTAT_VERSION: u32 = 15;

/// The share of a run's span, as its divisor, that another thread of the
/// run's core may run tasks for while the run is still alone on it: a
/// hundredth.
pub const SIBLING_SHARE: u64 = 100;

atomos_error::error! {
    /// Why a count of the kernel's, or the line a run apart said, could not be
    /// read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unread {
        /// `/proc/schedstat` says no version.
        #[error("no version said")]
        NoVersion,
        /// `/proc/schedstat`'s version is older than the one whose processor
        /// lines say what each ran.
        #[error(
            "version {0}, whose processor lines may not say what each ran; {SCHEDSTAT_VERSION} or \
             later is needed"
        )]
        Version(u32),
        /// A processor's line names no number.
        #[error("a processor's line names no number: {0:?}")]
        Unnumbered(String),
        /// A processor's line of `/proc/schedstat` says no time it ran.
        #[error("a processor's line says no time it ran: {0:?}")]
        NoTime(String),
        /// A processor's line of `/proc/stat` says not its eight times.
        #[error("a processor's line says not its eight times: {0:?}")]
        NoTimes(String),
        /// No processor's line at all.
        #[error("no processor's line")]
        NoProcessor,
        /// A run apart said no measure.
        #[error("no measure said; it said: {said}")]
        NoMeasure {
            /// All it said.
            said: String,
        },
        /// A run apart's line is out of its form.
        #[error("a measure out of its form: {line:?}; it said: {said}")]
        Form {
            /// The line, after its beginning.
            line: String,
            /// All it said.
            said: String,
        },
        /// A run apart ran on another processor than the one it was held to.
        #[error("it ran held to processor {on}, not {held}; it said: {said}")]
        Elsewhere {
            /// The processor it said.
            on: String,
            /// The processor it was held to.
            held: usize,
            /// All it said.
            said: String,
        },
    }
}

/// A processor this thread may run on, and the other hardware threads of
/// its core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Processor {
    /// Its number, as the kernel counts processors.
    pub number: usize,
    /// The other hardware threads of its core: none on a core of one.
    pub siblings: Vec<usize>,
}

/// How many runs a budget takes: until [`Count::alone`] of them were alone
/// on their core, or until so many can no longer be among [`Count::most`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    /// The runs alone a budget is judged on.
    pub alone: usize,
    /// The runs taken at the most.
    pub most: usize,
}

impl Count {
    /// Whether runs are taken after `taken` runs of which `alone` were
    /// alone: not once enough were alone, nor once enough no longer can be.
    #[must_use]
    pub fn more(self, taken: usize, alone: usize) -> bool {
        alone < self.alone && self.most.saturating_sub(taken) >= self.alone - alone
    }
}

/// One run's measure, and whether it had its core to itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held<T> {
    /// What the run measured.
    pub value: T,
    /// Whether the other hardware threads of its core ran no more than
    /// [`SIBLING_SHARE`] of its span.
    pub alone: bool,
}

impl<T> Held<T> {
    /// The same run, its measure mapped by `map`.
    pub fn map<U>(self, map: impl FnOnce(T) -> U) -> Held<U> {
        Held {
            value: map(self.value),
            alone: self.alone,
        }
    }
}

/// The processors this thread may run on, each with the other hardware
/// threads of its core, as the kernel lists them.
///
/// # Panics
///
/// Where the kernel does not say them: a test that holds its runs to a
/// processor cannot run there.
#[must_use]
pub fn processors() -> Vec<Processor> {
    let thread = atomos_syscall::thread::gettid().expect("this thread");
    sched_getaffinity(thread)
        .expect("the processors this thread may run on")
        .into_iter()
        .map(|number| Processor {
            number,
            siblings: siblings_of(number),
        })
        .collect()
}

/// The other hardware threads of `number`'s core, as the kernel lists them.
///
/// # Panics
///
/// Where the kernel does not say them.
#[must_use]
pub fn siblings_of(number: usize) -> Vec<usize> {
    let listed = std::fs::read_to_string(format!(
        "/sys/devices/system/cpu/cpu{number}/topology/thread_siblings_list"
    ))
    .expect("the threads of its core");
    listed_processors(&listed)
        .ok_or(&listed)
        .expect("the threads of a core, listed as the kernel lists them")
        .into_iter()
        .filter(|other| *other != number)
        .collect()
}

/// The processors of a kernel's list -- `0-1`, `3,35`, `0-3,8` -- or none
/// where it is not one.
#[must_use]
pub fn listed_processors(listed: &str) -> Option<Vec<usize>> {
    let mut numbers = Vec::new();
    for range in listed.trim().split(',') {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        let (first, last): (usize, usize) = (first.parse().ok()?, last.parse().ok()?);
        if first > last {
            return None;
        }
        numbers.extend(first..=last);
    }
    Some(numbers)
}

/// This thread held to `processor`, and every thread and process it starts
/// after with it.
///
/// # Panics
///
/// Where the kernel refuses the hold: a processor this thread may not run
/// on.
pub fn hold_to(processor: usize) {
    let thread = atomos_syscall::thread::gettid().expect("this thread");
    sched_setaffinity(thread, &[processor]).expect("held to its processor");
}

/// The one processor this thread is held to, where it is held to one: a
/// run apart's, as its parent held it ([`runs`]).
///
/// # Panics
///
/// Where the kernel does not say this thread's processors.
#[must_use]
pub fn held() -> Option<usize> {
    let thread = atomos_syscall::thread::gettid().expect("this thread");
    match sched_getaffinity(thread)
        .expect("the processors this thread may run on")
        .as_slice()
    {
        [processor] => Some(*processor),
        _ => None,
    }
}

/// The processor the calling thread runs on: the one it last ran on, the
/// 39th field of its `/proc/thread-self/stat`, the name in parentheses
/// before it counted as one (proc(5)). For a thread just made it is the
/// one the scheduler placed it on, the idlest it found
/// (`SD_BALANCE_FORK`).
///
/// # Panics
///
/// Where the kernel's line cannot be read or holds no processor.
#[must_use]
pub fn this_processor() -> usize {
    let stat = std::fs::read_to_string("/proc/thread-self/stat").expect("this thread's state");
    processor_in(&stat).unwrap_or_else(|| panic!("no processor in a thread's state: {stat}"))
}

/// The processor a line of `/proc/<pid>/stat` says its thread last ran on.
fn processor_in(stat: &str) -> Option<usize> {
    let (_, after) = stat.rsplit_once(')')?;
    after.split_whitespace().nth(36)?.parse().ok()
}

/// What `work` returned, done on a thread of its own held to `processor`
/// from its start ([`hold_to`]): each thread and process it starts is held
/// there with it, and no other thread of this process is -- the one way a
/// process is started held, a run apart ([`runs`]) as a test of two
/// processes' counts compared whole (the archive reader's shares).
///
/// # Panics
///
/// Where the thread cannot be held there -- a processor this process may
/// not run on -- and where `work` panics, with its panic.
pub fn done_on<T: Send>(processor: usize, work: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                hold_to(processor);
                work()
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// The processors the process `id` -- its first thread -- may run on, by
/// number, in order: one, the one it is held to, where it is held. What a
/// test asks of a process it did not start itself: a helper started for
/// it by `atomos_confinement::launch`'s thread.
///
/// # Panics
///
/// Where there is no such process.
#[must_use]
pub fn processors_of(id: u32) -> Vec<usize> {
    let process = Pid::from_child(id).ok_or(Errno::SRCH);
    match process.and_then(sched_getaffinity) {
        Ok(processors) => processors,
        Err(error) => panic!("the processors of {id}: {}", said(&error)),
    }
}

/// The processor time this thread has used, to the nanosecond: its clock,
/// `CLOCK_THREAD_CPUTIME_ID`, which the kernel brings up to date as it is
/// read. `/proc/thread-self/schedstat` says a running thread's time only to
/// its last tick or switch -- a thread held alone on its processor, which
/// none preempts, read the same value before and after a conversion of 4
/// ms (atomos-camera's, 2026-12-26 on `atomos-build5`).
///
/// # Panics
///
/// Where the kernel does not say it.
#[must_use]
pub fn thread_time() -> Duration {
    let thread = atomos_syscall::thread::gettid().expect("this thread");
    let time = clock_gettime(ClockId::ThreadCpuTime(thread)).expect("this thread's clock");
    Duration::new(
        u64::try_from(time.tv_sec).unwrap_or_default(),
        u32::try_from(time.tv_nsec).unwrap_or_default(),
    )
}

/// Each processor's counts at one moment, by its number: the ticks
/// `/proc/stat` charged it with busy, and the nanoseconds `/proc/schedstat`
/// says it ran tasks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Counts {
    /// Its busy ticks: user, nice, system, interrupt, soft interrupt and
    /// stolen time -- all but idle and the wait for input and output.
    pub ticks: BTreeMap<usize, u64>,
    /// The nanoseconds it ran tasks other than its idle one.
    pub ran: BTreeMap<usize, u64>,
}

impl Counts {
    /// What `processor` was charged with between `self` and `later`: its
    /// busy ticks and the nanoseconds it ran tasks.
    #[must_use]
    pub fn between(&self, later: &Self, processor: usize) -> (u64, u64) {
        let delta = |before: &BTreeMap<usize, u64>, after: &BTreeMap<usize, u64>| {
            after
                .get(&processor)
                .copied()
                .unwrap_or_default()
                .saturating_sub(before.get(&processor).copied().unwrap_or_default())
        };
        (
            delta(&self.ticks, &later.ticks),
            delta(&self.ran, &later.ran),
        )
    }
}

/// Each processor's counts now.
///
/// # Panics
///
/// Where the kernel keeps no such count (a kernel without
/// `CONFIG_SCHED_INFO`, or a version of `/proc/schedstat` before 15): a
/// test judged on runs alone cannot run there, and says so.
#[must_use]
pub fn counts() -> Counts {
    let stat = std::fs::read_to_string(STAT).expect("the processors' times");
    let schedstat = std::fs::read_to_string(SCHEDSTAT).expect("the processors' scheduler counts");
    Counts {
        ticks: ticks_in(&stat).unwrap_or_else(|error| panic!("{STAT}: {}", said(&error))),
        ran: running_in(&schedstat).unwrap_or_else(|error| panic!("{SCHEDSTAT}: {}", said(&error))),
    }
}

/// The busy ticks of each processor, as `said`, a `/proc/stat`, says them:
/// its line's user, nice, system, interrupt, soft interrupt and stolen
/// time; or why it says none.
///
/// # Errors
///
/// A processor's line is out of its form, or there is none.
pub fn ticks_in(said: &str) -> Result<BTreeMap<usize, u64>, Unread> {
    let mut ticks = BTreeMap::new();
    for line in said.lines() {
        let mut fields = line.split_whitespace();
        let Some(processor) = fields.next().and_then(|name| name.strip_prefix("cpu")) else {
            continue;
        };
        if processor.is_empty() {
            continue;
        }
        let processor: usize = processor
            .parse()
            .map_err(|_| Unread::Unnumbered(line.to_owned()))?;
        let times: Vec<u64> = fields
            .take(8)
            .map(|field| field.parse().ok())
            .collect::<Option<_>>()
            .filter(|times: &Vec<u64>| times.len() == 8)
            .ok_or_else(|| Unread::NoTimes(line.to_owned()))?;
        ticks.insert(
            processor,
            [0, 1, 2, 5, 6, 7].iter().map(|at| times[*at]).sum(),
        );
    }
    if ticks.is_empty() {
        return Err(Unread::NoProcessor);
    }
    Ok(ticks)
}

/// The nanoseconds each processor ran tasks, as `said`, a
/// `/proc/schedstat`, says them; or why it says none.
///
/// # Errors
///
/// Its version is not one whose processor lines say them, or a processor's
/// line is out of its form.
pub fn running_in(said: &str) -> Result<BTreeMap<usize, u64>, Unread> {
    let version = said
        .lines()
        .find_map(|line| line.strip_prefix("version "))
        .and_then(|version| version.trim().parse::<u32>().ok())
        .ok_or(Unread::NoVersion)?;
    if version < SCHEDSTAT_VERSION {
        return Err(Unread::Version(version));
    }
    let mut running = BTreeMap::new();
    for line in said.lines() {
        let mut fields = line.split_whitespace();
        let Some(processor) = fields.next().and_then(|name| name.strip_prefix("cpu")) else {
            continue;
        };
        let processor: usize = processor
            .parse()
            .map_err(|_| Unread::Unnumbered(line.to_owned()))?;
        let ran = fields
            .nth(6)
            .and_then(|field| field.parse::<u64>().ok())
            .ok_or_else(|| Unread::NoTime(line.to_owned()))?;
        running.insert(processor, ran);
    }
    if running.is_empty() {
        return Err(Unread::NoProcessor);
    }
    Ok(running)
}

/// Whether a run of `span` nanoseconds was alone on its core: each of
/// `siblings` was charged no busy tick between `before` and `after`, and
/// ran tasks for at most [`SIBLING_SHARE`] of the span.
#[must_use]
pub fn alone(siblings: &[usize], before: &Counts, after: &Counts, span: u64) -> bool {
    siblings.iter().all(|sibling| {
        let (ticks, ran) = before.between(after, *sibling);
        ticks == 0 && ran.saturating_mul(SIBLING_SHARE) <= span
    })
}

/// The variable a test program is started with for one run of a budget
/// apart, in a process of its own ([`runs`]): `1`.
pub const APART: &str = "ATOMOS_BUDGET_RUN";

/// What a run apart says of itself on its standard output, before its
/// processor, whether it was alone, and its measure: wherever in a line,
/// as libtest, told not to capture, says the test's name first on it.
const SAID: &str = "atomos-budget-run: processor ";

/// A run's measure, as a run apart says it and its parent reads it back: a
/// count, or several.
pub trait Measure: Sized {
    /// The counts it is said as.
    fn counts(&self) -> Vec<u64>;
    /// The measure `counts` say, or none where they say none.
    fn read(counts: &[u64]) -> Option<Self>;
}

impl Measure for u64 {
    fn counts(&self) -> Vec<u64> {
        vec![*self]
    }

    fn read(counts: &[u64]) -> Option<Self> {
        match counts {
            [count] => Some(*count),
            _ => None,
        }
    }
}

impl<const N: usize> Measure for [u64; N] {
    fn counts(&self) -> Vec<u64> {
        self.to_vec()
    }

    fn read(counts: &[u64]) -> Option<Self> {
        counts.try_into().ok()
    }
}

/// The runs of `measure`, as many as `count` says, each apart: the test
/// program run again for `test` alone, in a process of its own started by
/// a thread held to one processor of `processors`, so that every thread
/// and every process the run starts -- a library's own, the helpers
/// `atomos_confinement::launch` starts from its one thread -- is held there
/// with it. The processor is the one whose core was charged the least
/// since the run before -- the first since `since`, the [`counts`] the
/// test took at its start -- its other hardware threads first, by their
/// ticks and then their nanoseconds: the choice the judgement's runs alone
/// rest on, which no caller sets aside.
///
/// In the run apart ([`APART`]) this makes what the measure needs by
/// `prepare`, measures once untimed and once more -- the second, as in a
/// process that has done the work before, is the run's -- drops what
/// `prepare` made, says what it measured and whether it was alone, and ends
/// the process: nothing of the test after it runs there, and the test's
/// process makes nothing for the measure.
///
/// # Panics
///
/// Where `processors` is empty, or a run apart cannot be started or says
/// no measure ([`apart_said`]): what it said says why.
pub fn runs<P, T: Measure>(
    count: Count,
    processors: &[Processor],
    since: Counts,
    test: &str,
    prepare: impl FnOnce() -> P,
    measure: impl Fn(&P) -> T,
) -> Vec<Held<T>> {
    runs_on(count, processors, None, since, test, prepare, measure)
}

/// [`runs`], every run held to `held` where it is given: the tests' own
/// placing of a run beside a neighbour, never a caller's.
fn runs_on<P, T: Measure>(
    count: Count,
    processors: &[Processor],
    held: Option<usize>,
    since: Counts,
    test: &str,
    prepare: impl FnOnce() -> P,
    measure: impl Fn(&P) -> T,
) -> Vec<Held<T>> {
    if std::env::var_os(APART).is_some_and(|word| word == "1") {
        measured_apart(prepare, measure);
    }
    let program = std::env::current_exe().expect("this test's program");
    let mut runs: Vec<Held<T>> = Vec::new();
    let mut before = since;
    loop {
        let alone_runs = runs.iter().filter(|run| run.alone).count();
        if !count.more(runs.len(), alone_runs) {
            return runs;
        }
        let now = counts();
        let charged = |processor: &usize| before.between(&now, *processor);
        let processor = held.unwrap_or_else(|| {
            processors
                .iter()
                .min_by_key(|each| {
                    let siblings = each
                        .siblings
                        .iter()
                        .map(charged)
                        .fold((0, 0), |(ticks, ran), (more_ticks, more_ran)| {
                            (ticks + more_ticks, ran + more_ran)
                        });
                    (siblings, charged(&each.number))
                })
                .map(|each| each.number)
                .expect("a processor this test may run on")
        });
        before = now;
        let output = done_on(processor, || {
            crate::run::Run::new(&program)
                .args([test, "--exact", "--nocapture", "--test-threads=1"])
                .env(APART, "1")
                .timeout(crate::timeout::Timeout::Start)
                .output()
        });
        let run = output.map_err(|error| said(&error)).and_then(|output| {
            apart_said(&output.stdout, &output.stderr, processor).map_err(|error| said(&error))
        });
        runs.push(run.unwrap_or_else(|why| panic!("{test}, run apart on {processor}: {why}")));
    }
}

/// The one run of a run apart: what `prepare` makes, `measure` of it once
/// untimed and once on the processor this process is held to, said with
/// whether the other threads of its core were alone; what `prepare` made
/// dropped, and the process ended.
///
/// # Panics
///
/// Where this process is held to no one processor: no run apart.
fn measured_apart<P, T: Measure>(prepare: impl FnOnce() -> P, measure: impl Fn(&P) -> T) -> ! {
    use std::io::Write as _;
    let processor = held().expect("a run apart is held to one processor");
    let siblings = siblings_of(processor);
    let prepared = prepare();
    let _: T = measure(&prepared);
    let at = counts();
    let started = Instant::now();
    let value = measure(&prepared);
    let span = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let alone = alone(&siblings, &at, &counts(), span);
    drop(prepared);
    let counts: Vec<String> = value.counts().iter().map(u64::to_string).collect();
    #[expect(
        clippy::disallowed_methods,
        reason = "a run apart's one line to the test that started it, the channel between the two: no tool's output"
    )]
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "{SAID}{processor}, {}, {}",
        if alone { "alone" } else { "shared" },
        counts.join(" ")
    )
    .and_then(|()| out.flush())
    .expect("the run's measure said");
    std::process::exit(0)
}

/// The run a run apart, held to `processor`, said on its standard output
/// `stdout`; or why it said none, with all it said on both streams.
///
/// # Errors
///
/// It said no such line, or one out of its form, or it ran on another
/// processor than the one it was held to.
pub fn apart_said<T: Measure>(
    stdout: &[u8],
    stderr: &[u8],
    processor: usize,
) -> Result<Held<T>, Unread> {
    let out = String::from_utf8_lossy(stdout);
    let said = || format!("{out}{}", String::from_utf8_lossy(stderr));
    let line = out
        .lines()
        .find_map(|line| line.split_once(SAID).map(|(_, said)| said))
        .ok_or_else(|| Unread::NoMeasure { said: said() })?;
    let form = || Unread::Form {
        line: line.to_owned(),
        said: said(),
    };
    let mut parts = line.splitn(3, ", ");
    let (Some(on), Some(alone), Some(counts)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(form());
    };
    if on.parse() != Ok(processor) {
        return Err(Unread::Elsewhere {
            on: on.to_owned(),
            held: processor,
            said: said(),
        });
    }
    let alone = match alone {
        "alone" => true,
        "shared" => false,
        _ => return Err(form()),
    };
    let counts: Option<Vec<u64>> = counts.split(' ').map(|count| count.parse().ok()).collect();
    let value = counts.as_deref().and_then(T::read).ok_or_else(form)?;
    Ok(Held { value, alone })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use super::{
        Count, Counts, Held, Measure as _, Processor, SIBLING_SHARE, alone, apart_said, counts,
        done_on, held, hold_to, listed_processors, processor_in, processors, processors_of,
        running_in, runs, runs_on, this_processor, thread_time, ticks_in,
    };
    use crate::run::Run;
    use crate::timeout::Timeout;

    /// What `measured` returned while a neighbour, held to `processor`, did
    /// `work` again and again: a breaker of a budget's runs alone, whose runs
    /// held to another thread of `processor`'s core are none of them alone.
    fn beside_a_neighbour<T>(
        processor: usize,
        work: impl Fn() + Sync,
        measured: impl FnOnce() -> T,
    ) -> T {
        let stop = AtomicBool::new(false);
        let started = Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                hold_to(processor);
                started.wait();
                // Ordering: Acquire -- pairs with the Release store of
                // `Stopping`'s drop; the flag carries no data beside it.
                while !stop.load(Ordering::Acquire) {
                    work();
                }
            });
            started.wait();
            // The neighbour stopped however `measured` ends, by its return or
            // by its panic, so that the scope's end never waits on it.
            let _stopping = Stopping(&stop);
            measured()
        })
    }

    /// What stops [`beside_a_neighbour`]'s neighbour when dropped.
    struct Stopping<'a>(&'a AtomicBool);

    impl Drop for Stopping<'_> {
        fn drop(&mut self) {
            // Ordering: Release -- pairs with the neighbour's Acquire load;
            // the flag carries no data beside it.
            self.0.store(true, Ordering::Release);
        }
    }

    /// A processor of `processors` and another thread of its core, also among
    /// them, where the machine has cores of more than one thread: the place
    /// for a run and for the neighbour of [`beside_a_neighbour`].
    fn shared_core(processors: &[Processor]) -> Option<(usize, usize)> {
        processors.iter().find_map(|processor| {
            processor
                .siblings
                .iter()
                .find(|sibling| processors.iter().any(|each| each.number == **sibling))
                .map(|sibling| (processor.number, *sibling))
        })
    }

    /// What `result` says, its error as text.
    fn text<T>(result: Result<T, super::Unread>) -> Result<T, String> {
        result.map_err(|error| atomos_error::said(&error))
    }

    /// Work for a processor: arithmetic the compiler cannot leave out.
    fn spin(rounds: u64) -> u64 {
        (0..rounds).fold(0_u64, |sum, round| {
            std::hint::black_box(sum.wrapping_mul(31).wrapping_add(round))
        })
    }

    /// The processor time a measured run works for: five of the ticks
    /// `/proc/stat` counts in (a hundredth of a second, `USER_HZ`), so that
    /// a sibling busy throughout the run is charged some of them meanwhile.
    const WORKED: Duration = Duration::from_millis(50);

    /// Work for a processor until this thread has run `span` of its own
    /// time ([`thread_time`]): the same work whatever stretches each round
    /// -- the instrumentation of a coverage build, an unoptimised one --
    /// and whatever share of its processor the machine's load leaves it,
    /// which lengthens the run's span on the clock and not its work.
    fn spin_for(span: Duration) -> u64 {
        let start = thread_time();
        let mut sum = 0_u64;
        while thread_time().saturating_sub(start) < span {
            sum = sum.wrapping_add(spin(10_000));
        }
        sum
    }

    /// Verifies: REQ-CI-619. Technique: partition (version, form). Oracle:
    /// specification -- Linux's Documentation/scheduler/sched-stats.rst,
    /// version 15 on: a processor's seventh field is the time it ran tasks.
    #[test]
    fn the_time_each_processor_ran_is_the_seventh_field_of_its_line() {
        let said = "version 16\ntimestamp 4306427844\n\
                    cpu0 0 0 0 0 0 0 13580268072 642837053 253518\n\
                    domain0 00000000,00000003 0 0 0\n\
                    cpu1 0 0 0 0 0 0 42 7 3\n";
        assert_eq!(
            text(running_in(said)),
            Ok(BTreeMap::from([(0, 13_580_268_072), (1, 42)]))
        );
        assert_eq!(
            text(running_in("version 14\ncpu0 0 0 0 0 0 0 1 2 3\n")),
            Err(
                "version 14, whose processor lines may not say what each ran; 15 or later \
                 is needed"
                    .to_owned()
            )
        );
        assert_eq!(
            text(running_in("cpu0 1\n")),
            Err("no version said".to_owned())
        );
        assert_eq!(
            text(running_in("version 16\ncpu0 0 0 0\n")),
            Err("a processor's line says no time it ran: \"cpu0 0 0 0\"".to_owned())
        );
        assert_eq!(
            text(running_in("version 16\ncpux 0 0 0 0 0 0 1 2 3\n")),
            Err("a processor's line names no number: \"cpux 0 0 0 0 0 0 1 2 3\"".to_owned())
        );
        assert_eq!(
            text(running_in("version 16\ntimestamp 1\n")),
            Err("no processor's line".to_owned())
        );
    }

    /// Verifies: REQ-CI-619. Technique: partition (form). Oracle:
    /// specification -- proc(5): a processor's line of /proc/stat says user,
    /// nice, system, idle, iowait, irq, softirq and steal first; all but
    /// idle and iowait are busy.
    #[test]
    fn a_processor_s_busy_ticks_are_its_times_but_idle_and_the_wait() {
        let said = "cpu  10 20 30 40 50 60 70 80 0 0\n\
                    cpu0 1 2 3 1000 2000 4 5 6 0 0\n\
                    cpu1 0 0 0 7 0 0 0 0 0 0\n\
                    intr 1 2 3\n";
        assert_eq!(text(ticks_in(said)), Ok(BTreeMap::from([(0, 21), (1, 0)])));
        assert_eq!(
            text(ticks_in("cpu0 1 2 3\n")),
            Err("a processor's line says not its eight times: \"cpu0 1 2 3\"".to_owned())
        );
        assert_eq!(
            text(ticks_in("cpu0 1 2 3 4 5 6 x 8\n")),
            Err("a processor's line says not its eight times: \"cpu0 1 2 3 4 5 6 x 8\"".to_owned())
        );
        assert_eq!(
            text(ticks_in("cpux 1 2 3 4 5 6 7 8\n")),
            Err("a processor's line names no number: \"cpux 1 2 3 4 5 6 7 8\"".to_owned())
        );
        assert_eq!(
            text(ticks_in("cpu 1 2 3 4 5 6 7 8\n")),
            Err("no processor's line".to_owned())
        );
        let now = counts();
        assert_eq!(
            now.ticks.keys().collect::<Vec<_>>(),
            now.ran.keys().collect::<Vec<_>>()
        );
    }

    /// Verifies: REQ-CI-619. Technique: partition. Oracle: specification --
    /// the kernel's form of a list of processors (cpulist).
    #[test]
    fn a_kernel_s_list_of_processors_is_read_by_its_ranges() {
        assert_eq!(listed_processors("0-1\n"), Some(vec![0, 1]));
        assert_eq!(listed_processors("3,35"), Some(vec![3, 35]));
        assert_eq!(listed_processors("0-2,8"), Some(vec![0, 1, 2, 8]));
        assert_eq!(listed_processors("5"), Some(vec![5]));
        assert_eq!(listed_processors("2-1"), None);
        assert_eq!(listed_processors("a"), None);
    }

    /// Verifies: REQ-CI-619. Technique: boundary (a sibling's time at a
    /// hundredth of the span, and one nanosecond past it; no busy tick, and
    /// one). Oracle: specification -- a run is alone where each other thread
    /// of its core was charged no busy tick and ran for a hundredth of its
    /// span at the most.
    #[test]
    fn a_run_is_alone_while_its_siblings_ran_a_hundredth_of_its_span_at_the_most() {
        let before = Counts {
            ticks: BTreeMap::from([(0, 7), (1, 3), (2, 0)]),
            ran: BTreeMap::from([(0, 1_000), (1, 5_000), (2, 0)]),
        };
        let span = 100 * SIBLING_SHARE;
        let after = |ticks: u64, ran: u64| Counts {
            ticks: BTreeMap::from([(0, 90), (1, 3 + ticks), (2, 0)]),
            ran: BTreeMap::from([(0, 9_000_000), (1, 5_000 + ran), (2, 0)]),
        };
        assert!(alone(
            &[1, 2],
            &before,
            &after(0, span / SIBLING_SHARE),
            span
        ));
        assert!(!alone(
            &[1, 2],
            &before,
            &after(0, span / SIBLING_SHARE + 1),
            span
        ));
        assert!(!alone(&[1, 2], &before, &after(1, 0), span), "a busy tick");
        // The run's own processor is not asked, and a core of one thread
        // has no sibling to ask; a processor no count names ran nothing.
        assert!(alone(&[], &before, &after(1, span), span));
        assert_eq!(before.between(&Counts::default(), 1), (0, 0));
        assert_eq!(before.between(&after(2, 9), 1), (2, 9));
    }

    /// Verifies: REQ-CI-619. Technique: boundary (the runs alone a budget
    /// needs, and the last run that can still give them). Oracle:
    /// specification.
    #[test]
    fn runs_are_taken_until_enough_were_alone_or_enough_no_longer_can_be() {
        let count = Count { alone: 9, most: 27 };
        assert!(count.more(0, 0));
        assert!(!count.more(9, 9));
        assert!(count.more(18, 0), "nine runs left can give nine alone");
        assert!(!count.more(19, 0), "eight runs left cannot");
        assert!(count.more(26, 8));
        assert!(!count.more(27, 8));
    }

    /// Verifies: REQ-CI-619. Technique: fault injection (a neighbour busy
    /// on another thread of the runs' core). Oracle: specification -- a run
    /// beside a busy sibling is never alone; a machine whose cores have one
    /// thread each has no sibling, and every run is alone. The breaker of
    /// what decides an absolute budget's runs alone (§5d rule 45). Each run
    /// works [`WORKED`] of its own processor time, several of the ticks
    /// `/proc/stat` counts the busy sibling by: `/proc/schedstat` alone does
    /// not count a sibling busy throughout (2026-12-26, see the module). A
    /// count of rounds is the same work in every build, thirty times what
    /// the run needs in the tests' unoptimised one, on one processor the
    /// machine's other work shares: in the coverage stage of 2026-12-29 on
    /// `atomos-build22`, a run apart was still runnable when its program
    /// passed its 300 s. In each run apart this test measures its one run
    /// and ends there.
    #[test]
    fn a_run_beside_a_busy_sibling_is_never_alone() {
        const TEST: &str = "budget::held::tests::a_run_beside_a_busy_sibling_is_never_alone";
        let processors = processors();
        let count = Count { alone: 3, most: 5 };
        let measure = |(): &()| spin_for(WORKED);
        // In a run apart the process is held to one processor, and finds
        // no core shared: its runs, below, measure once and end it.
        let shared = shared_core(&processors);
        let taken = match shared {
            Some((held, neighbour)) => beside_a_neighbour(
                neighbour,
                || {
                    spin(1_000_000);
                },
                || {
                    runs_on(
                        count,
                        &processors,
                        Some(held),
                        counts(),
                        TEST,
                        || (),
                        measure,
                    )
                },
            ),
            None => runs(count, &processors, counts(), TEST, || (), measure),
        };
        // Beside a busy sibling none alone, and so as many runs as can
        // still give enough; on a core of one thread every run alone.
        let alone = taken.iter().filter(|run| run.alone).count();
        let expected = shared.map_or((taken.len(), taken.len()), |_| {
            (0, count.most - count.alone + 1)
        });
        assert_eq!(
            (alone, taken.len()),
            expected,
            "the runs alone and taken, a core shared: {shared:?}"
        );
    }

    /// Verifies: REQ-CI-6086. Technique: partition (a thread held to one
    /// processor, and one free to run on more; a run apart, and the
    /// threads it starts). Oracle: the kernel's affinity -- a run apart and
    /// every thread it starts are held where its parent's thread was.
    #[test]
    fn a_run_apart_and_every_thread_it_starts_are_held_to_its_processor() {
        const TEST: &str =
            "budget::held::tests::a_run_apart_and_every_thread_it_starts_are_held_to_its_processor";
        let processors = processors();
        let last = processors.last().expect("a processor").number;
        let free = std::thread::spawn(held).join().expect("asked");
        let taken = runs_on(
            Count { alone: 1, most: 1 },
            &processors,
            Some(last),
            counts(),
            TEST,
            || std::thread::spawn(held).join().expect("asked"),
            |started| {
                [held(), *started]
                    .map(|on| on.and_then(|on| u64::try_from(on).ok()).unwrap_or(u64::MAX))
            },
        );
        assert_eq!(free.is_some(), processors.len() == 1);
        let on = u64::try_from(last).expect("a processor's number");
        assert_eq!(taken.first().map(|run| run.value), Some([on, on]));
        // The processor chosen by the counts: one run, or two where the
        // first was not alone.
        let count = Count { alone: 1, most: 2 };
        let chosen = runs(
            count,
            &processors,
            counts(),
            TEST,
            || (),
            |(): &()| [0_u64; 2],
        );
        let first_alone = chosen.first().is_some_and(|run| run.alone);
        assert_eq!(chosen.len(), if first_alone { 1 } else { 2 });
    }

    /// Verifies: REQ-CI-6086. Technique: partition (a measure said, of one
    /// count and of two; none; out of its form; another processor).
    /// Oracle: specification -- the line a run apart says.
    #[test]
    fn a_run_apart_is_read_from_the_line_it_says() {
        let said =
            b"running 1 test\ntest way::tests::the_work ... atomos-budget-run: processor 3, \
                     alone, 120\n";
        assert_eq!(
            text(apart_said::<u64>(said, b"", 3)),
            Ok(Held {
                value: 120,
                alone: true
            })
        );
        assert_eq!(
            text(apart_said::<[u64; 2]>(
                b"atomos-budget-run: processor 0, shared, 7 9\n",
                b"",
                0
            )),
            Ok(Held {
                value: [7, 9],
                alone: false
            })
        );
        assert_eq!(
            text(apart_said::<u64>(b"running 1 test\n", b"panicked\n", 3)),
            Err("no measure said; it said: running 1 test\npanicked\n".to_owned())
        );
        assert_eq!(
            text(apart_said::<u64>(
                b"atomos-budget-run: processor 3, alone, 120",
                b"",
                4
            )),
            Err(
                "it ran held to processor 3, not 4; it said: atomos-budget-run: processor 3, \
                 alone, 120"
                    .to_owned()
            )
        );
        for line in [
            "atomos-budget-run: processor 3, alone",
            "atomos-budget-run: processor 3, both, 120",
            "atomos-budget-run: processor 3, alone, 1 2",
            "atomos-budget-run: processor 3, alone, x",
        ] {
            assert_eq!(
                text(apart_said::<u64>(line.as_bytes(), b"", 3)),
                Err(format!(
                    "a measure out of its form: {:?}; it said: {line}",
                    line.trim_start_matches("atomos-budget-run: processor ")
                ))
            );
        }
        assert_eq!(7_u64.counts(), [7]);
        assert_eq!([1_u64, 2].counts(), [1, 2]);
        assert_eq!(<[u64; 2]>::read(&[1]), None);
    }

    /// Verifies: REQ-CI-6086. Technique: boundary (work between two
    /// readings, no tick or switch between them). Oracle: specification --
    /// the thread's clock counts the work it did, to the nanosecond.
    #[test]
    fn a_thread_s_clock_counts_its_work_between_two_readings() {
        let before = thread_time();
        spin(1_000_000);
        let after = thread_time();
        assert!(after > before, "{before:?} then {after:?}");
    }

    /// Verifies: REQ-CI-6086. Technique: fault injection (a measure that
    /// panics beside a busy neighbour). Oracle: specification -- the
    /// neighbour stops however the measure ends, and the panic goes on.
    #[test]
    fn a_neighbour_stops_when_what_it_is_beside_panics() {
        let panicked = std::panic::catch_unwind(|| {
            let first = processors().first().expect("a processor").number;
            beside_a_neighbour(first, || {}, || panic!("the measure failed"));
        });
        assert!(panicked.is_err(), "the panic went on");
    }

    #[test]
    fn a_held_run_s_measure_maps_and_keeps_whether_it_was_alone() {
        let run = Held {
            value: 3_u64,
            alone: true,
        };
        assert_eq!(
            run.map(|value| value * 2),
            Held {
                value: 6,
                alone: true
            }
        );
    }

    /// Verifies: REQ-CI-619. Technique: equivalence (the first processor
    /// this process may run on and the last). Oracle: specification --
    /// `sched_setaffinity(2)` and proc(5): work done held to a processor
    /// runs there and is listed there alone, the process it starts and the
    /// process that one starts inherit the hold, and the thread that asked
    /// for the work is not held.
    #[test]
    fn work_held_to_a_processor_runs_there_and_what_it_starts_is_held_there_too() {
        let asking = || {
            std::fs::read_to_string("/proc/thread-self/status")
                .expect("this thread's status")
                .lines()
                .find(|line| line.starts_with("Cpus_allowed_list:"))
                .map(str::to_owned)
        };
        let before = asking();
        let allowed = processors_of(std::process::id());
        for processor in [allowed[0], allowed[allowed.len() - 1]] {
            let (ran, thread, started) = done_on(processor, || {
                let thread = std::fs::read_to_string("/proc/thread-self/status")
                    .expect("this thread's status");
                // GNU timeout, which starts grep as its own child: the
                // grandchild says its processors.
                let started = Run::new("/usr/bin/timeout")
                    .args([
                        "30",
                        "/usr/bin/grep",
                        "Cpus_allowed_list:",
                        "/proc/self/status",
                    ])
                    .timeout(Timeout::Answer)
                    .output()
                    .expect("ran");
                (this_processor(), thread, started)
            });
            assert_eq!(ran, processor, "{thread}");
            assert!(
                thread.contains(&format!("Cpus_allowed_list:\t{processor}\n")),
                "{thread}"
            );
            assert!(started.status.success(), "{started:?}");
            assert_eq!(
                String::from_utf8_lossy(&started.stdout),
                format!("Cpus_allowed_list:\t{processor}\n")
            );
            assert_eq!(asking(), before, "the asking thread held");
        }
    }

    /// Verifies: REQ-CI-619. Technique: error guessing (a processor beyond
    /// any machine's, a process ID no process has, a line cut short).
    /// Oracle: specification -- `sched_setaffinity(2)` refuses a mask of no
    /// processor the process may have, and the work is not done; proc(5)'s
    /// processor is the 39th field.
    #[test]
    fn work_that_cannot_be_held_is_not_done_and_what_is_not_there_is_said() {
        let done = AtomicBool::new(false);
        let refused =
            std::panic::catch_unwind(|| done_on(1023, || done.store(true, Ordering::SeqCst)))
                .expect_err("held to a processor this process may not run on")
                .downcast::<String>()
                .expect("a message");
        assert!(refused.starts_with("held to its processor: "), "{refused}");
        assert!(!done.load(Ordering::SeqCst));
        for id in [0, u32::MAX, i32::MAX.cast_unsigned()] {
            let absent = std::panic::catch_unwind(|| processors_of(id))
                .expect_err("no process")
                .downcast::<String>()
                .expect("a message");
            assert!(
                absent.starts_with(&format!("the processors of {id}: ")),
                "{absent}"
            );
        }
        let fields: Vec<String> = (4..=38).map(|field| field.to_string()).collect();
        let line = format!("7 (a (name) with spaces) S {} 5 0", fields.join(" "));
        assert_eq!(processor_in(&line), Some(5));
        assert_eq!(processor_in("7 (short) S 1 2 3"), None);
        assert_eq!(processor_in("no name"), None);
    }
}
