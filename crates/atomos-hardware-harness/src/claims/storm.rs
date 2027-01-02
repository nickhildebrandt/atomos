// SPDX-License-Identifier: Apache-2.0

//! `storm`: how long the base's start takes on the machine while a fork
//! bomb fills the workload (roadmap M4.222; decisions 0152 and 0263) --
//! measured on the laptop before any bound of it gates (the coordinator's
//! ruling of 2026-12-28).
//!
//! In QEMU at one processor no 2-second bound of the base's start held
//! under `exhaustion:fork_bomb`, with PID 1 at the base's share or
//! without: the asking client's own start waits in the queue of the
//! libraries both layers map (measurement 0491). Whether it holds on the
//! laptop -- twelve processors and a real disk -- is what this claim
//! answers, the same way the QEMU claim asks it: each storm [`BOMBS`]
//! transient units in `workload.slice`, each this program's [`bomb`]
//! feeding a tree of processes that start two of themselves and end, as
//! the claim's shell's `bomb() { bomb | bomb & }` does -- the machine's
//! images carry no shell, and this program is the one copied to it -- for
//! `seconds` ([`SECONDS`]), and every [`ASKED_EVERY`] the base's start the
//! claim's `spawns` asks: `systemd-run --wait --collect` of `true` into
//! `base-agent.slice`, timed from asked to returned. Then the bombs are
//! stopped -- their units end by `RuntimeMaxSec=` as well, whatever
//! becomes of this program -- the machine rests [`REST`], and the next
//! storm begins, `cycles` of them ([`STORMS`]).
//!
//! The record says every start: how many took longer than 2 and than 5
//! seconds, how many never began -- `systemd-run` failed -- the median and
//! the longest, and in how many storms a start took longer than 2
//! seconds. It holds to no bound yet: it is recorded.
//!
//! The claim acts on the machine only where the machine's own files are
//! the program's root: one under `--root` is read, never stormed. A bomb's
//! process grows only in [`WORKLOAD`], whose bound of tasks holds it: its
//! word anywhere else starts nothing ([`bombed`]).
//!
//! What the claim decides -- the lines it runs, how long it waits, when a
//! storm ends, what a program's end and its control group say -- is this
//! file's functions its unit tests ask; what only the machine does is
//! [`run`]'s storm of the machine itself.

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd as _, OwnedFd};
use std::time::Duration;

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{ChildStatus, waitid_pidfd};
use atomos_syscall::signal::SignalSet;
use atomos_syscall::spawn::{Descriptor, ProcessGroup, pidfd_spawn};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::WaitIdOptions;

use crate::command::Settings;
use crate::machine::Machine;
use crate::pace::{Pace, Wall};
use crate::record::{Measure, Record, Unit, Verdict};

/// The claim's word.
pub const CLAIM: &str = "storm";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["M4.222", "0152", "0263"];

/// The storms a run makes where `--cycles` asks for none: six, as each
/// guest of measurement 0491 made.
pub const STORMS: u32 = 6;

/// The seconds each storm lasts where `--seconds` asks for none:
/// measurement 0491's.
pub const SECONDS: u32 = 50;

/// The units of bombs in each storm: the claim's four.
pub const BOMBS: u32 = 4;

/// How often the base's start is asked within a storm.
pub const ASKED_EVERY: Duration = Duration::from_secs(5);

/// The rest between two storms: what the workload's processes take to be
/// gone and the machine to be still again.
pub const REST: Duration = Duration::from_secs(10);

/// The longest a start is waited for: past `systemd-run`'s own 25 seconds
/// for its call to the service manager, so that a start that never began
/// is said by its own failure.
pub const PATIENCE: Duration = Duration::from_secs(60);

/// The longest the service manager is given to start or stop the bombs'
/// units: systemd's default time of a job.
pub const MANAGED_WITHIN: Duration = Duration::from_secs(90);

/// The slice the bombs run in: the workload's (decision 0152).
pub const WORKLOAD: &str = "workload.slice";

/// `systemd-run`'s words that place each bomb's unit in [`WORKLOAD`] as the
/// image's unit module places a unit there (decision 0152 §2 as amended
/// 2026-12-31, `atomos_config::layers::Layer::properties`, which the
/// acceptance harness holds these to): its slice and a share of the
/// workload's processors of its own -- so that on a machine whose image
/// weighs no service of the workload's, the storm still measures each unit
/// weighed in a group of its own, as on one that does.
pub const PLACED: [&str; 2] = [
    "--property=Slice=workload.slice",
    "--property=CPUWeight=100",
];

/// The slice the base's start is asked into: the base's agents', the one
/// the claim's `spawns` asks into.
pub const BASE_AGENT: &str = "base-agent.slice";

/// systemd's client, which starts a unit for a while and waits for it.
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";

/// systemd's control, which stops the bombs' units.
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// What the base's start runs: nothing, as the claim's does.
const TRUE: &str = "/usr/bin/true";

/// How each bomb's unit is named, its number after it.
const UNIT: &str = "atomos-harness-storm-";

/// The word a bomb's unit starts this program with: [`fed`], which keeps
/// the tree going.
pub const FED: &str = "bomb-fed";

/// The word each process of the tree is started with: [`bomb`].
pub const BOMB: &str = "bomb";

/// One start of the base's, as it was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Start {
    /// The storm it was asked in, from one.
    pub storm: u32,
    /// From asked to returned, or to its failure.
    pub took: Duration,
    /// Whether it began and ended well: `systemd-run` ended 0 within
    /// [`PATIENCE`].
    pub began: bool,
}

/// What the claim does to the machine, which its tests stand in for.
pub trait Storming {
    /// The storm's bombs started, each a unit of the workload's.
    ///
    /// # Errors
    ///
    /// [`Error`] where the service manager did not start one.
    fn begin(&mut self, storm: u32) -> Result<(), Error>;

    /// The base's start asked once and waited for: how long it took, and
    /// whether it began.
    fn start(&mut self) -> (Duration, bool);

    /// The storm's bombs stopped.
    ///
    /// # Errors
    ///
    /// [`Error`] where the service manager did not stop them.
    fn end(&mut self, storm: u32) -> Result<(), Error>;
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    let storms = settings.cycles.unwrap_or(STORMS);
    let seconds = settings.seconds.unwrap_or(SECONDS);
    let missing: Vec<String> = [SYSTEMD_RUN, SYSTEMCTL, TRUE]
        .into_iter()
        .map(str::to_owned)
        .chain([format!("/sys/fs/cgroup/{WORKLOAD}")])
        .filter(|path| !machine.path(path).exists())
        .collect();
    carried(
        stormable(&missing, machine.root(), std::env::current_exe(), seconds),
        &mut Wall,
        storms,
        seconds,
    )
}

/// The claim carried out where the machine is `ready` to be stormed --
/// asked through it, paced by `pace`, `storms` storms of `seconds` each --
/// and recorded as not asked, with why, where it is not.
fn carried<S: Storming>(
    ready: Result<S, Unasked>,
    pace: &mut dyn Pace,
    storms: u32,
    seconds: u32,
) -> Record {
    match ready {
        Ok(mut machine) => asked(&mut machine, pace, storms, seconds),
        Err(why) => unasked(&why),
    }
}

atomos_error::error! {
    /// Why the machine is not stormed.
    #[derive(Debug)]
    enum Unasked {
        /// It has not these of the files a storm needs.
        #[error("the machine has no {}, which a storm needs", .0.join(", no "))]
        Missing(Vec<String>),
        /// Its files are under this root: a machine read, not the one the
        /// program runs on.
        #[error("the machine's files are under {}, which is read, never stormed", .0.display())]
        Read(std::path::PathBuf),
        /// This program's path, which each bomb's unit starts, is not known.
        #[error("this program's own path is not known")]
        Unknown(#[source] std::io::Error),
    }
}

/// The machine stormed for `seconds` a storm, where it can be: `missing`
/// -- what of the machine's files a storm needs it has not -- is empty,
/// the machine's files are its own, `root` `/`, and `program` -- this
/// program's path as the kernel says it, which each bomb's unit starts --
/// is known.
///
/// # Errors
///
/// [`Unasked`] where it cannot be.
fn stormable(
    missing: &[String],
    root: &std::path::Path,
    program: Result<std::path::PathBuf, std::io::Error>,
    seconds: u32,
) -> Result<OnTheMachine, Unasked> {
    if !missing.is_empty() {
        return Err(Unasked::Missing(missing.to_vec()));
    }
    if root != std::path::Path::new("/") {
        return Err(Unasked::Read(root.to_owned()));
    }
    program
        .map(|program| OnTheMachine::of(program.to_string_lossy().into_owned(), seconds))
        .map_err(Unasked::Unknown)
}

/// The record of a claim not asked, and `why`.
fn unasked(why: &Unasked) -> Record {
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Unmet,
        measures: Vec::new(),
        evidence: vec![format!("not asked: {}", atomos_error::said(why))],
    }
}

/// The claim asked through `storming`, paced by `pace`: `storms` storms of
/// `seconds` each.
#[must_use]
pub fn asked(
    storming: &mut dyn Storming,
    pace: &mut dyn Pace,
    storms: u32,
    seconds: u32,
) -> Record {
    let mut starts = Vec::new();
    let mut failures = Vec::new();
    for storm in 1..=storms {
        if let Err(why) = storming.begin(storm) {
            failures.push(format!(
                "storm {storm}: the bombs were not started: {}",
                atomos_error::said(&why)
            ));
            // Whatever began of it is stopped before the claim ends.
            if let Err(why) = storming.end(storm) {
                failures.push(format!(
                    "storm {storm}: the bombs were not stopped: {}",
                    atomos_error::said(&why)
                ));
            }
            break;
        }
        let opened = pace.now();
        let lasts = i64::from(seconds).saturating_mul(1_000_000_000);
        loop {
            let asked_at = pace.now();
            if asked_at.saturating_sub(opened) >= lasts {
                break;
            }
            let (took, began) = storming.start();
            starts.push(Start { storm, took, began });
            // The next asked [`ASKED_EVERY`] after this one, or at once
            // where this one took longer.
            let spent = u64::try_from(pace.now().saturating_sub(asked_at)).unwrap_or(0);
            let every = u64::try_from(ASKED_EVERY.as_nanos()).unwrap_or(u64::MAX);
            let next = Duration::from_nanos(every.saturating_sub(spent));
            if !next.is_zero() {
                pace.pause(next);
            }
        }
        if let Err(why) = storming.end(storm) {
            failures.push(format!(
                "storm {storm}: the bombs were not stopped: {}",
                atomos_error::said(&why)
            ));
            break;
        }
        if storm < storms {
            pace.pause(REST);
        }
    }
    judged(&starts, storms, &failures)
}

/// The record of `starts` in `storms` storms, where `failures` say what of
/// the storms could not be done.
#[must_use]
pub fn judged(starts: &[Start], storms: u32, failures: &[String]) -> Record {
    let millis = |took: Duration| i64::try_from(took.as_millis()).unwrap_or(i64::MAX);
    let count = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let past = |bound: Duration| {
        count(
            starts
                .iter()
                .filter(|start| !start.began || start.took > bound)
                .count(),
        )
    };
    let mut took: Vec<i64> = starts.iter().map(|start| millis(start.took)).collect();
    took.sort_unstable();
    let median = took.get(took.len() / 2).copied().unwrap_or(0);
    let longest = took.last().copied().unwrap_or(0);
    let mut slow_storms: Vec<u32> = starts
        .iter()
        .filter(|start| !start.began || start.took > Duration::from_secs(2))
        .map(|start| start.storm)
        .collect();
    slow_storms.dedup();
    let never = count(starts.iter().filter(|start| !start.began).count());
    let measures = vec![
        Measure::new("start-longest", longest, Unit::Milliseconds),
        Measure::new("start-median", median, Unit::Milliseconds),
        Measure::new("starts", count(starts.len()), Unit::Count),
        Measure::new("past-2s", past(Duration::from_secs(2)), Unit::Count),
        Measure::new("past-5s", past(Duration::from_secs(5)), Unit::Count),
        Measure::new("never-began", never, Unit::Count),
        Measure::new("storms-past-2s", count(slow_storms.len()), Unit::Count),
    ];
    let mut evidence = vec![format!(
        "{} start(s) of the base's asked in {storms} storm(s) of a fork bomb in {WORKLOAD}, \
         every {} s: {} past 2 s, {} past 5 s, {never} never began; median {median} ms, \
         longest {longest} ms; a start past 2 s in {} storm(s)",
        starts.len(),
        ASKED_EVERY.as_secs(),
        past(Duration::from_secs(2)),
        past(Duration::from_secs(5)),
        slow_storms.len(),
    )];
    evidence.extend(failures.iter().cloned());
    evidence.push(
        "recorded, held to no bound yet: the laptop is measured first (roadmap M4.222)".to_owned(),
    );
    let verdict = if !failures.is_empty() {
        Verdict::Failed
    } else if starts.is_empty() {
        Verdict::Unmet
    } else {
        Verdict::Recorded
    };
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures,
        evidence,
    }
}

/// The machine itself, stormed.
struct OnTheMachine {
    /// This program's path, which each bomb's unit starts.
    program: String,
    /// How long each storm lasts, which bounds each bomb's unit too.
    seconds: u32,
    /// The programs it runs: `systemd-run`, `systemctl` and `true` --
    /// [`SYSTEMD_RUN`], [`SYSTEMCTL`] and [`TRUE`], or a test's.
    programs: [&'static str; 3],
}

impl OnTheMachine {
    /// The machine stormed for `seconds` a storm, each bomb's unit
    /// starting `program`.
    const fn of(program: String, seconds: u32) -> Self {
        Self {
            program,
            seconds,
            programs: [SYSTEMD_RUN, SYSTEMCTL, TRUE],
        }
    }
}

impl Storming for OnTheMachine {
    fn begin(&mut self, storm: u32) -> Result<(), Error> {
        let [systemd_run, _, _] = self.programs;
        bombs_started(systemd_run, storm, self.seconds, &self.program)
            .iter()
            .try_for_each(|line| ended_well(line, MANAGED_WITHIN))
    }

    fn start(&mut self) -> (Duration, bool) {
        let [systemd_run, _, nothing] = self.programs;
        let asked = std::time::Instant::now();
        let began = ended_well(&base_started(systemd_run, nothing), PATIENCE).is_ok();
        (asked.elapsed(), began)
    }

    fn end(&mut self, storm: u32) -> Result<(), Error> {
        let [_, systemctl, _] = self.programs;
        ended_well(&bombs_stopped(systemctl, storm), MANAGED_WITHIN)
    }
}

/// The lines that start storm `storm`'s [`BOMBS`] units through
/// `systemd_run`, a line each: each unit placed in [`WORKLOAD`]
/// ([`PLACED`]), named by the
/// storm and its number, `program` [`FED`] its process, and ended by
/// itself a little after the storm's `seconds`, whatever becomes of this
/// program.
fn bombs_started(systemd_run: &str, storm: u32, seconds: u32, program: &str) -> Vec<Vec<String>> {
    (1..=BOMBS)
        .map(|bomb| {
            vec![
                systemd_run.to_owned(),
                "--quiet".to_owned(),
                "--collect".to_owned(),
                format!("--unit={UNIT}{storm}-{bomb}"),
                PLACED[0].to_owned(),
                PLACED[1].to_owned(),
                format!("--property=RuntimeMaxSec={}", seconds.saturating_add(30)),
                program.to_owned(),
                FED.to_owned(),
            ]
        })
        .collect()
}

/// The line that asks the base's start through `systemd_run` and waits for
/// it: `nothing` run in [`BASE_AGENT`].
fn base_started(systemd_run: &str, nothing: &str) -> Vec<String> {
    vec![
        systemd_run.to_owned(),
        "--quiet".to_owned(),
        "--wait".to_owned(),
        "--collect".to_owned(),
        format!("--slice={BASE_AGENT}"),
        nothing.to_owned(),
    ]
}

/// The line that stops storm `storm`'s bombs' units through `systemctl`.
fn bombs_stopped(systemctl: &str, storm: u32) -> Vec<String> {
    [systemctl.to_owned(), "stop".to_owned()]
        .into_iter()
        .chain((1..=BOMBS).map(|bomb| format!("{UNIT}{storm}-{bomb}.service")))
        .collect()
}

atomos_error::error! {
    /// Why a program was not started.
    #[derive(Debug)]
    pub enum Refused {
        /// A word of its line holds a NUL, which no program's word can.
        #[error("a word holds a NUL")]
        Nul,
        /// Its line has no word, so no program.
        #[error("no program")]
        Nothing,
        /// `/dev/null`, its standard streams, could not be opened.
        #[error("/dev/null could not be opened")]
        Null(#[source] std::io::Error),
        /// The kernel or the C library refused it: [`Errno::AGAIN`] where the
        /// group's bound of tasks was met.
        #[error("not started")]
        Spawn(#[source] Errno),
    }
}

atomos_error::error! {
    /// Why a program the storm runs did not do its part.
    #[derive(Debug)]
    pub enum Error {
        /// It was not started.
        #[error("{line}: not started")]
        Started {
            /// Its line.
            line: String,
            /// Why.
            #[source]
            refused: Refused,
        },
        /// It ended other than with 0.
        #[error("{line}: ended {ended:?}")]
        Ended {
            /// Its line.
            line: String,
            /// How it ended.
            ended: ChildStatus,
        },
        /// It had not ended within its time.
        #[error("{line}: not ended within {seconds} s")]
        Late {
            /// Its line.
            line: String,
            /// Its time.
            seconds: u64,
        },
        /// It could not be waited for.
        #[error("{line}: not waited for")]
        Waited {
            /// Its line.
            line: String,
            /// What the kernel answered.
            #[source]
            errno: Errno,
        },
    }
}

/// `argv` run -- its first the program's path -- with `/dev/null` for its
/// standard streams and no environment, waited for within `within`.
///
/// # Errors
///
/// [`Error`] where it did not end 0 in that time.
fn ended_well(argv: &[String], within: Duration) -> Result<(), Error> {
    let line = argv.join(" ");
    match started(argv) {
        Ok(child) => concluded(line, waited(&child, within), within),
        Err(refused) => Err(Error::Started { line, refused }),
    }
}

/// What the program of `line`, waited for within `within`, did by how it
/// was `waited` for: nothing where it ended 0 in that time.
///
/// # Errors
///
/// [`Error`] where it ended otherwise, had not ended, or could not be
/// waited for.
fn concluded(
    line: String,
    waited: Result<Option<ChildStatus>, Errno>,
    within: Duration,
) -> Result<(), Error> {
    match waited {
        Ok(Some(ChildStatus::Exited(0))) => Ok(()),
        Ok(Some(ended)) => Err(Error::Ended { line, ended }),
        Ok(None) => Err(Error::Late {
            line,
            seconds: within.as_secs(),
        }),
        Err(errno) => Err(Error::Waited { line, errno }),
    }
}

/// `argv` started: its pidfd.
#[expect(
    clippy::disallowed_methods,
    reason = "the storm's programs and its bombs, which only this claim starts (decision 0263; ci/owners.tsv)"
)]
fn started<S: AsRef<str>>(argv: &[S]) -> Result<OwnedFd, Refused> {
    let strings: Vec<CString> = argv
        .iter()
        .map(|word| CString::new(word.as_ref()))
        .collect::<Result<_, _>>()
        .map_err(|_| Refused::Nul)?;
    let words: Vec<&CStr> = strings.iter().map(CString::as_c_str).collect();
    let null = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(Refused::Null)?;
    let descriptors: Vec<Descriptor<'_>> = (0..3)
        .map(|number| Descriptor {
            source: null.as_fd(),
            number,
        })
        .collect();
    let path = words.first().copied().ok_or(Refused::Nothing)?;
    pidfd_spawn(
        path,
        &words,
        &[],
        &descriptors,
        ProcessGroup::Inherited,
        SignalSet::empty(),
    )
    .map_err(Refused::Spawn)
}

/// The child `process` waited for within `within`: how it ended, or
/// `None` where it had not by then.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
fn waited(process: &OwnedFd, within: Duration) -> Result<Option<ChildStatus>, Errno> {
    let deadline = std::time::Instant::now().checked_add(within);
    loop {
        let ended = again(|| waitid_pidfd(process, WaitIdOptions::EXITED | WaitIdOptions::NOHANG))?;
        if ended.is_some() {
            return Ok(ended);
        }
        let left =
            deadline.map(|deadline| deadline.saturating_duration_since(std::time::Instant::now()));
        if left.is_some_and(|left| left.is_zero()) {
            return Ok(None);
        }
        let left = left.map(|left| Timespec {
            tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: i64::from(left.subsec_nanos()),
        });
        let mut ready = [PollFd::new(process, PollFlags::IN)];
        again(|| poll(&mut ready, left.as_ref()))?;
    }
}

/// `call` made again for as long as a signal interrupts it.
fn again<T>(mut call: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match call() {
            Err(Errno::INTR) => {}
            answered => return answered,
        }
    }
}

/// Where a process reads the control group it runs in: cgroup v2's line,
/// `0::` and the group's path.
pub const OWN_GROUP: &str = "/proc/self/cgroup";

/// A process of the bomb's tree, the program's word `bomb`, or the unit's
/// own, `bomb-fed` where `fed`, run as `program` -- this program's path as
/// the kernel says it: [`fed`] or [`bomb`] where it runs in the workload's
/// slice, as `groups` -- its [`OWN_GROUP`] -- say, whose bound of tasks
/// holds the tree. Anywhere else -- a person's word on a shell, a test --
/// it starts nothing, and says why to `errors`. The status it ends with.
#[must_use]
pub fn bombed(
    fed: bool,
    groups: &str,
    program: Result<std::path::PathBuf, std::io::Error>,
    errors: &mut dyn std::io::Write,
) -> u8 {
    if !held_in_the_workload(groups) {
        let _ = writeln!(
            errors,
            "atomos-hardware-harness: a bomb's process starts only in {WORKLOAD}, whose bound \
             holds it -- the storm claim's units start it there -- and this one runs elsewhere"
        );
        return crate::command_line::COMMAND_LINE.usage;
    }
    program.map_or(1, |program| {
        let program = program.to_string_lossy();
        if fed {
            self::fed(&program)
        } else {
            bomb(&program)
        }
    })
}

/// Whether a process whose [`OWN_GROUP`] reads `groups` runs in
/// [`WORKLOAD`] or a group below it.
fn held_in_the_workload(groups: &str) -> bool {
    groups
        .lines()
        .filter_map(|line| line.strip_prefix("0::/"))
        .any(|path| path.split('/').next() == Some(WORKLOAD))
}

/// Whether a process of the bomb's tree that was `refused` one tries
/// again: where it was refused at the bound, as the claim's bomb is -- at
/// once: where a shell waits a while before its fork's next try, this tree
/// keeps a processor of the workload's busy, which only takes more of the
/// workload's share. Any other refusal ends it.
const fn tried_again(refused: &Refused) -> bool {
    matches!(refused, Refused::Spawn(Errno::AGAIN))
}

/// One process of the bomb's tree: two of `program` started as [`BOMB`]
/// -- each tried again, as a shell's fork is, for as long as the kernel
/// refuses it a process -- and then gone, its children left to PID 1 to
/// reap, as the shell's `bomb | bomb &` leaves its own. The status it ends
/// with.
#[must_use]
pub fn bomb(program: &str) -> u8 {
    for _ in 0..2 {
        loop {
            match started(&[program, BOMB]) {
                Ok(_) => break,
                Err(refused) if tried_again(&refused) => {}
                Err(_) => return 1,
            }
        }
    }
    0
}

/// A bomb's unit's own process: a tree of [`bomb`]s of `program` started,
/// waited for and started again, for as long as its unit lives -- what
/// keeps the storm going while each tree's processes end. The status it
/// ends with, where it could not start one.
#[must_use]
pub fn fed(program: &str) -> u8 {
    fed_by(|| tree_fed(program))
}

/// The unit's process's loop: `tree` -- one tree started and waited for,
/// or tried again -- made again until it says the status the process ends
/// with.
fn fed_by(mut tree: impl FnMut() -> Option<u8>) -> u8 {
    loop {
        if let Some(status) = tree() {
            return status;
        }
    }
}

/// One tree of [`bomb`]s of `program` started and waited for, or tried
/// again: the status the unit's process ends with where it could not start
/// it.
fn tree_fed(program: &str) -> Option<u8> {
    match started(&[program, BOMB]) {
        Ok(tree) => {
            let _ = waited(&tree, PATIENCE);
            None
        }
        Err(refused) if tried_again(&refused) => None,
        Err(_) => Some(1),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::Errno;
    use atomos_syscall_process::process::Signal;
    use atomos_testkit::timeout::Timeout;

    use super::{
        ASKED_EVERY, Error, OnTheMachine, PATIENCE, REST, Refused, Start, Storming, Unasked, again,
        asked, base_started, bomb, bombed, bombs_started, bombs_stopped, carried, concluded,
        ended_well, fed_by, held_in_the_workload, judged, run, started, stormable, tree_fed,
        tried_again, waited,
    };
    use crate::command::Settings;
    use crate::command_line::COMMAND_LINE;
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::record::Verdict;

    /// The machine stood in for: each start taking what `took` says in
    /// turn, a start of [`Duration::MAX`] one that never began; the storm
    /// `refused` not begun, the storm `unstopped` not stopped, and what was
    /// done recorded.
    struct Stood<'a> {
        clock: &'a std::cell::RefCell<i64>,
        took: Vec<Duration>,
        refused: Option<u32>,
        unstopped: Option<u32>,
        done: Vec<String>,
    }

    impl Storming for Stood<'_> {
        fn begin(&mut self, storm: u32) -> Result<(), Error> {
            self.done.push(format!("begin {storm}"));
            if self.refused == Some(storm) {
                return Err(Error::Late {
                    line: "/usr/bin/systemd-run --unit=atomos-harness-storm-2-1".to_owned(),
                    seconds: 90,
                });
            }
            Ok(())
        }

        fn start(&mut self) -> (Duration, bool) {
            let took = if self.took.is_empty() {
                ASKED_EVERY / 50
            } else {
                self.took.remove(0)
            };
            let (took, began) = if took == Duration::MAX {
                (ASKED_EVERY * 5, false)
            } else {
                (took, true)
            };
            *self.clock.borrow_mut() += i64::try_from(took.as_nanos()).expect("in range");
            self.done.push("start".to_owned());
            (took, began)
        }

        fn end(&mut self, storm: u32) -> Result<(), Error> {
            self.done.push(format!("end {storm}"));
            if self.unstopped == Some(storm) {
                return Err(Error::Ended {
                    line: "/usr/bin/systemctl stop atomos-harness-storm-1-1.service".to_owned(),
                    ended: ChildStatus::Exited(1),
                });
            }
            Ok(())
        }
    }

    /// The clock the stand-in's starts move too: each pause, and each start
    /// by what it took.
    struct Shared<'a> {
        clock: &'a std::cell::RefCell<i64>,
        paused: Vec<Duration>,
    }

    impl Pace for Shared<'_> {
        fn now(&mut self) -> i64 {
            *self.clock.borrow()
        }

        fn pause(&mut self, duration: Duration) {
            *self.clock.borrow_mut() += i64::try_from(duration.as_nanos()).expect("in range");
            self.paused.push(duration);
        }
    }

    /// Verifies: M4.222. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_ready_is_stormed_and_one_not_ready_is_recorded_unasked_and_untouched() {
        // Partitions: a machine ready to be stormed -- asked, its storm
        // begun and ended; one that is not -- recorded as not asked, with
        // why, and nothing done to it.
        let clock = std::cell::RefCell::new(0);
        let mut pace = Shared {
            clock: &clock,
            paused: Vec::new(),
        };
        let stood = Stood {
            clock: &clock,
            took: Vec::new(),
            refused: None,
            unstopped: None,
            done: Vec::new(),
        };
        let record = carried(Ok(stood), &mut pace, 1, 5);
        assert_eq!(record.verdict, Verdict::Recorded, "{:?}", record.evidence);
        let paced = pace.paused.len();

        let record = carried::<Stood<'_>>(
            Err(Unasked::Missing(vec!["/usr/bin/true".to_owned()])),
            &mut pace,
            1,
            5,
        );
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            vec!["not asked: the machine has no /usr/bin/true, which a storm needs".to_owned()]
        );
        assert_eq!(
            pace.paused.len(),
            paced,
            "nothing paced where nothing was asked"
        );
    }

    /// Verifies: M4.222. Technique: state-transition, boundary. Oracle:
    /// specification.
    #[test]
    fn each_storm_asks_the_base_s_start_every_five_seconds_then_stops_and_rests() {
        // Partitions: starts quicker than the pace -- one every 5 s, ten
        // in a storm of 50 s; a start slower than the pace -- the next asked
        // at once after it; the storms' rest between them, none after the
        // last; each storm's bombs begun before its first start and ended
        // after its last.
        let clock = std::cell::RefCell::new(0);
        let mut stood = Stood {
            clock: &clock,
            took: Vec::new(),
            refused: None,
            unstopped: None,
            done: Vec::new(),
        };
        let mut pace = Shared {
            clock: &clock,
            paused: Vec::new(),
        };
        let record = asked(&mut stood, &mut pace, 2, 50);
        let starts = |storm: &str| {
            stood
                .done
                .iter()
                .skip_while(|done| *done != &format!("begin {storm}"))
                .skip(1)
                .take_while(|done| *done == "start")
                .count()
        };
        assert_eq!((starts("1"), starts("2")), (10, 10), "{:?}", stood.done);
        assert_eq!(stood.done.last().map(String::as_str), Some("end 2"));
        assert_eq!(
            pace.paused.iter().filter(|pause| **pause == REST).count(),
            1,
            "{:?}",
            pace.paused
        );
        assert!(
            pace.paused
                .iter()
                .all(|pause| *pause == REST
                    || Some(*pause) == ASKED_EVERY.checked_sub(ASKED_EVERY / 50)),
            "{:?}",
            pace.paused
        );
        assert_eq!(record.verdict, Verdict::Recorded);

        // A start of 12 s: the next is asked at once after it.
        let clock = std::cell::RefCell::new(0);
        let mut stood = Stood {
            clock: &clock,
            took: vec![ASKED_EVERY * 12 / 5],
            refused: None,
            unstopped: None,
            done: Vec::new(),
        };
        let mut pace = Shared {
            clock: &clock,
            paused: Vec::new(),
        };
        let _ = asked(&mut stood, &mut pace, 1, 20);
        assert!(
            !pace.paused.contains(&Duration::ZERO),
            "no pause of nothing: {:?}",
            pace.paused
        );
        // 12 s, then starts at 12, 17 -- and none from 20 s on.
        assert_eq!(stood.done.iter().filter(|done| *done == "start").count(), 3);
    }

    /// Verifies: M4.222. Technique: boundary, partition. Oracle:
    /// specification.
    #[test]
    fn every_start_is_counted_past_two_and_five_seconds_and_one_that_never_began_past_both() {
        // Boundaries: 2 s and 5 s exactly are within them; a start that
        // never began counts past every bound, whatever it took; the
        // storms with a start past 2 s, each once.
        let start = |storm, millis, began| Start {
            storm,
            took: Duration::from_millis(millis),
            began,
        };
        let record = judged(
            &[
                start(1, 2_000, true),
                start(1, 2_001, true),
                start(1, 5_000, true),
                start(2, 5_001, true),
                start(2, 1_000, false),
                start(3, 100, true),
            ],
            3,
            &[],
        );
        let measure = |name: &str| {
            record
                .measures
                .iter()
                .find(|measure| measure.name == name)
                .map(|measure| measure.value)
        };
        assert_eq!(measure("starts"), Some(6));
        assert_eq!(measure("past-2s"), Some(4));
        assert_eq!(measure("past-5s"), Some(2));
        assert_eq!(measure("never-began"), Some(1));
        assert_eq!(measure("start-longest"), Some(5_001));
        assert_eq!(measure("start-median"), Some(2_001));
        assert_eq!(measure("storms-past-2s"), Some(2));
        assert_eq!(record.verdict, Verdict::Recorded);
        assert_eq!(judged(&[], 1, &[]).verdict, Verdict::Unmet);
    }

    /// Verifies: M4.222. Technique: fault-injection. Oracle: specification.
    #[test]
    fn bombs_the_manager_does_not_start_are_stopped_and_fail_the_run() {
        // The second storm's bombs refused: what began of it is stopped,
        // no storm after it is made, and the run fails saying why.
        let clock = std::cell::RefCell::new(0);
        let mut stood = Stood {
            clock: &clock,
            took: Vec::new(),
            refused: Some(2),
            unstopped: None,
            done: Vec::new(),
        };
        let mut pace = Shared {
            clock: &clock,
            paused: Vec::new(),
        };
        let record = asked(&mut stood, &mut pace, 3, 10);
        assert_eq!(
            stood
                .done
                .iter()
                .filter(|done| done.starts_with("begin"))
                .count(),
            2
        );
        assert_eq!(stood.done.last().map(String::as_str), Some("end 2"));
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said.contains("storm 2: the bombs were not started")),
            "{:?}",
            record.evidence
        );
    }

    /// Verifies: M4.222. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_read_under_a_root_is_never_stormed() {
        // A root that has every program and the workload's group is still
        // a tree to read: the claim makes no storm of the machine it runs
        // on for it.
        let root = tempfile::tempdir().expect("a root");
        for path in [
            "usr/bin/systemd-run",
            "usr/bin/systemctl",
            "usr/bin/true",
            "sys/fs/cgroup/workload.slice/cgroup.procs",
        ] {
            let at = root.path().join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::write(&at, "").expect("written");
        }
        let record = run(&Machine::under(root.path()), &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said.contains("never stormed")),
            "{:?}",
            record.evidence
        );
    }

    /// Verifies: M4.222. Technique: fault-injection. Oracle: specification.
    #[test]
    fn bombs_the_manager_does_not_stop_end_the_run_and_fail_it() {
        // Partitions: the first of two storms' bombs not stopped -- no
        // storm after it, and the run fails saying why; a storm's bombs
        // neither started nor stopped -- both said.
        for (refused, said) in [
            (None, vec!["storm 1: the bombs were not stopped"]),
            (
                Some(1),
                vec![
                    "storm 1: the bombs were not started",
                    "storm 1: the bombs were not stopped",
                ],
            ),
        ] {
            let clock = std::cell::RefCell::new(0);
            let mut stood = Stood {
                clock: &clock,
                took: Vec::new(),
                refused,
                unstopped: Some(1),
                done: Vec::new(),
            };
            let mut pace = Shared {
                clock: &clock,
                paused: Vec::new(),
            };
            let record = asked(&mut stood, &mut pace, 2, 10);
            assert_eq!(stood.done.last().map(String::as_str), Some("end 1"));
            assert!(!stood.done.iter().any(|done| done == "begin 2"));
            assert!(!pace.paused.contains(&REST), "{:?}", pace.paused);
            assert_eq!(record.verdict, Verdict::Failed);
            for said in said {
                assert!(
                    record.evidence.iter().any(|line| line.contains(said)),
                    "{said}: {:?}",
                    record.evidence
                );
            }
        }
    }

    /// Verifies: M4.222. Technique: partition. Oracle: specification.
    #[test]
    fn a_storm_is_made_only_of_the_machine_s_own_files_with_every_part_and_this_program_known() {
        // Partitions: a part missing -- each named; the machine's files
        // under a root; this program's path unknown; all there -- the path
        // the bombs' units start.
        let missing = [
            "/usr/bin/systemctl".to_owned(),
            "/sys/fs/cgroup/workload.slice".to_owned(),
        ];
        let here = || Ok(std::path::PathBuf::from("/run/harness"));
        let stormed = |missing: &[String], root: &str, program| {
            stormable(missing, std::path::Path::new(root), program, 50)
                .map(|machine| (machine.program, machine.seconds))
                .map_err(|why| atomos_error::said(&why))
        };
        assert_eq!(
            stormed(&missing, "/", here()),
            Err(
                "the machine has no /usr/bin/systemctl, no /sys/fs/cgroup/workload.slice, which \
                 a storm needs"
                    .to_owned()
            )
        );
        assert_eq!(
            stormed(&[], "/mnt/laptop", here()),
            Err(
                "the machine's files are under /mnt/laptop, which is read, never stormed"
                    .to_owned()
            )
        );
        assert_eq!(
            stormed(
                &[],
                "/",
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            ),
            Err("this program's own path is not known: entity not found".to_owned())
        );
        assert_eq!(
            stormed(&[], "/", here()),
            Ok(("/run/harness".to_owned(), 50))
        );
    }

    /// Verifies: M4.222. Technique: partition. Oracle: specification.
    #[test]
    fn each_line_the_storm_runs_starts_and_stops_its_units_where_the_claim_does() {
        // Each of a storm's four units placed in the workload's slice with a
        // share of its own, as the image places a unit there, bounded a
        // little past the storm; the base's start waited for in the base
        // agents' slice; the storm's units stopped together.
        let line = |words: &[String]| words.join(" ");
        let started = bombs_started("/usr/bin/systemd-run", 2, 50, "/run/harness");
        assert_eq!(
            started.iter().map(|words| line(words)).collect::<Vec<_>>(),
            (1..=4)
                .map(|bomb| format!(
                    "/usr/bin/systemd-run --quiet --collect --unit=atomos-harness-storm-2-{bomb} \
                     --property=Slice=workload.slice --property=CPUWeight=100 \
                     --property=RuntimeMaxSec=80 /run/harness bomb-fed"
                ))
                .collect::<Vec<_>>()
        );
        // A storm of the most seconds still ends by itself.
        assert!(
            bombs_started("s", 1, u32::MAX, "p")
                .iter()
                .all(|words| line(words).contains(&format!("RuntimeMaxSec={}", u32::MAX)))
        );
        assert_eq!(
            line(&base_started("/usr/bin/systemd-run", "/usr/bin/true")),
            "/usr/bin/systemd-run --quiet --wait --collect --slice=base-agent.slice /usr/bin/true"
        );
        assert_eq!(
            line(&bombs_stopped("/usr/bin/systemctl", 3)),
            "/usr/bin/systemctl stop atomos-harness-storm-3-1.service \
             atomos-harness-storm-3-2.service atomos-harness-storm-3-3.service \
             atomos-harness-storm-3-4.service"
        );
        // The machine's own programs, by their paths on it.
        assert_eq!(
            OnTheMachine::of("/run/harness".to_owned(), 50).programs,
            [
                "/usr/bin/systemd-run",
                "/usr/bin/systemctl",
                "/usr/bin/true"
            ]
        );
    }

    /// Verifies: M4.222. Technique: partition, fault-injection. Oracle:
    /// observation.
    #[test]
    fn the_storm_s_programs_run_and_each_that_does_not_end_0_says_its_line() {
        // The machine's programs stood in for by ones that end at once: 0,
        // so every bomb's unit begun, the base's start begun and the bombs
        // stopped; 1, so the first bomb's unit not begun, said by its
        // line, the start never begun and the bombs not stopped.
        let mut well = OnTheMachine {
            program: "/run/harness".to_owned(),
            seconds: 50,
            programs: ["/usr/bin/true"; 3],
        };
        assert!(well.begin(1).is_ok());
        assert!(well.start().1);
        assert!(well.end(1).is_ok());

        let mut badly = OnTheMachine {
            programs: ["/usr/bin/false"; 3],
            ..well
        };
        match badly.begin(1) {
            Err(Error::Ended { line, ended }) => {
                assert_eq!(
                    line,
                    "/usr/bin/false --quiet --collect --unit=atomos-harness-storm-1-1 \
                     --property=Slice=workload.slice --property=CPUWeight=100 \
                     --property=RuntimeMaxSec=80 /run/harness bomb-fed"
                );
                assert_eq!(ended, ChildStatus::Exited(1));
            }
            other => panic!("{other:?}"),
        }
        assert!(!badly.start().1);
        assert!(matches!(
            badly.end(1),
            Err(Error::Ended {
                ended: ChildStatus::Exited(1),
                ..
            })
        ));
    }

    /// Verifies: M4.222. Technique: fault-injection, partition. Oracle:
    /// observation.
    #[test]
    fn a_program_that_is_not_started_or_does_not_end_well_in_time_is_said_by_why() {
        // Partitions: a word with a NUL, no word, a program that is not
        // there -- each not started; ended 0, ended otherwise, not ended in
        // its time, not waited for.
        let words = |line: &[&str]| {
            line.iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        let within = Timeout::Answer.duration();
        assert!(ended_well(&words(&["/usr/bin/true"]), within).is_ok());
        assert!(matches!(
            ended_well(&words(&["/usr/bin/true", "a\0b"]), within),
            Err(Error::Started {
                refused: Refused::Nul,
                ..
            })
        ));
        assert!(matches!(
            ended_well(&[], within),
            Err(Error::Started {
                refused: Refused::Nothing,
                ..
            })
        ));
        assert!(matches!(
            ended_well(&words(&["/nonexistent/atomos-storm"]), within),
            Err(Error::Started {
                refused: Refused::Spawn(Errno::NOENT),
                ..
            })
        ));

        let line = || "/usr/bin/systemctl stop u".to_owned();
        assert!(concluded(line(), Ok(Some(ChildStatus::Exited(0))), PATIENCE).is_ok());
        let said = |ended: Result<(), Error>| ended.map_err(|why| atomos_error::said(&why));
        assert_eq!(
            said(concluded(
                line(),
                Ok(Some(ChildStatus::Killed(Signal::KILL))),
                PATIENCE
            )),
            Err(format!(
                "/usr/bin/systemctl stop u: ended {:?}",
                ChildStatus::Killed(Signal::KILL)
            ))
        );
        assert_eq!(
            said(concluded(line(), Ok(None), PATIENCE)),
            Err("/usr/bin/systemctl stop u: not ended within 60 s".to_owned())
        );
        assert!(matches!(
            concluded(line(), Err(Errno::PERM), PATIENCE),
            Err(Error::Waited {
                errno: Errno::PERM,
                ..
            })
        ));
    }

    /// Verifies: M4.222. Technique: boundary, fault-injection. Oracle:
    /// observation.
    #[test]
    fn a_wait_ends_at_its_time_or_at_the_child_s_end_and_goes_on_through_a_signal() {
        // A child that sleeps: not ended within no time at all; killed, its
        // end read well within its time.
        let child = started(&["/usr/bin/sleep", "600"]).expect("started");
        assert_eq!(waited(&child, Duration::ZERO), Ok(None));
        atomos_syscall::process::pidfd_send_signal(&child, Signal::KILL).expect("killed");
        assert_eq!(
            waited(&child, Timeout::Answer.duration()),
            Ok(Some(ChildStatus::Killed(Signal::KILL)))
        );

        // A call a signal interrupts made again; any other answer, an
        // error among them, taken as it is.
        let mut calls = 0;
        let answered = again(|| {
            calls += 1;
            if calls < 3 {
                Err(Errno::INTR)
            } else {
                Ok(calls)
            }
        });
        assert_eq!((answered, calls), (Ok(3), 3));
        assert_eq!(again(|| Err::<(), _>(Errno::AGAIN)), Err(Errno::AGAIN));
    }

    /// Verifies: M4.222. Technique: partition, fault-injection. Oracle:
    /// specification.
    #[test]
    fn a_bomb_grows_only_in_the_workload_s_slice_and_ends_where_it_cannot_start_a_process() {
        // Partitions of the group read: the workload's slice or a unit
        // below it -- held; a slice whose name only begins as its, another
        // slice, cgroup v1's line, nothing -- not.
        assert!(held_in_the_workload("0::/workload.slice\n"));
        assert!(held_in_the_workload(
            "0::/workload.slice/atomos-harness-storm-1-1.service\n"
        ));
        assert!(!held_in_the_workload("0::/workload.slice-x/a.service\n"));
        assert!(!held_in_the_workload(
            "0::/user.slice/user-1000.slice/session-1.scope\n"
        ));
        assert!(!held_in_the_workload("1:name=systemd:/workload.slice\n"));
        assert!(!held_in_the_workload(""));

        // Outside it nothing is started, whatever the program, and why is
        // said.
        let mut errors = Vec::new();
        let here = || Ok(std::path::PathBuf::from("/usr/bin/true"));
        assert_eq!(
            bombed(true, "0::/user.slice\n", here(), &mut errors),
            COMMAND_LINE.usage
        );
        assert_eq!(bombed(false, "", here(), &mut errors), COMMAND_LINE.usage);
        let errors = String::from_utf8(errors).expect("text");
        assert_eq!(errors.lines().count(), 2, "{errors}");
        assert!(errors.contains("starts only in workload.slice"), "{errors}");

        // In it, a process of the tree of a program that ends at once
        // starts its two and ends 0; the unit's own ends where its tree is
        // not started, as where this program is not known.
        let mut errors = Vec::new();
        let workload = "0::/workload.slice/atomos-harness-storm-1-1.service\n";
        assert_eq!(bombed(false, workload, here(), &mut errors), 0);
        let nowhere = || Ok(std::path::PathBuf::from("/nonexistent/atomos-storm"));
        assert_eq!(bombed(true, workload, nowhere(), &mut errors), 1);
        assert_eq!(bombed(false, workload, nowhere(), &mut errors), 1);
        let unknown = Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(bombed(true, workload, unknown, &mut errors), 1);
        assert_eq!(String::from_utf8_lossy(&errors), "");
        assert_eq!(bomb("/nonexistent/atomos-storm"), 1);
        assert_eq!(tree_fed("/usr/bin/true"), None);
        assert_eq!(tree_fed("/nonexistent/atomos-storm"), Some(1));
        // The unit's own goes on tree after tree until one says its end.
        let mut trees = vec![Some(1), None, None];
        let mut made = 0;
        let ended = fed_by(|| {
            made += 1;
            trees.pop().flatten()
        });
        assert_eq!((ended, made), (1, 3));

        // Refused at the bound of tasks, tried again; refused otherwise,
        // not.
        assert!(tried_again(&Refused::Spawn(Errno::AGAIN)));
        assert!(!tried_again(&Refused::Spawn(Errno::NOENT)));
        assert!(!tried_again(&Refused::Nothing));
    }
}
