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
//! the program's root: one under `--root` is read, never stormed.

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd as _, OwnedFd};
use std::time::Duration;

use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::{ChildStatus, waitid_pidfd};
use atomos_syscall::spawn::{Descriptor, pidfd_spawn};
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
    let mut record = Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Unmet,
        measures: Vec::new(),
        evidence: Vec::new(),
    };
    if !missing.is_empty() {
        record.evidence.push(format!(
            "not asked: the machine has no {}, which a storm needs",
            missing.join(", no ")
        ));
        return record;
    }
    if machine.root() != std::path::Path::new("/") {
        record.evidence.push(format!(
            "not asked: the machine's files are under {}, which is read, never stormed",
            machine.root().display()
        ));
        return record;
    }
    let program = match std::env::current_exe() {
        Ok(program) => program,
        Err(why) => {
            record.evidence.push(format!(
                "not asked: this program's own path is not known: {why}"
            ));
            return record;
        }
    };
    let mut on_the_machine = OnTheMachine {
        program: program.to_string_lossy().into_owned(),
        seconds,
    };
    asked(&mut on_the_machine, &mut Wall, storms, seconds)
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
}

impl Storming for OnTheMachine {
    fn begin(&mut self, storm: u32) -> Result<(), Error> {
        // Each unit ends by itself a little after the storm, whatever
        // becomes of this program.
        let most = format!(
            "--property=RuntimeMaxSec={}",
            self.seconds.saturating_add(30)
        );
        for bomb in 1..=BOMBS {
            let unit = format!("--unit={UNIT}{storm}-{bomb}");
            let slice = format!("--slice={WORKLOAD}");
            ended_well(
                &[
                    SYSTEMD_RUN,
                    "--quiet",
                    "--collect",
                    &unit,
                    &slice,
                    &most,
                    &self.program,
                    FED,
                ],
                MANAGED_WITHIN,
            )?;
        }
        Ok(())
    }

    fn start(&mut self) -> (Duration, bool) {
        let asked = std::time::Instant::now();
        let slice = format!("--slice={BASE_AGENT}");
        let began = ended_well(
            &[SYSTEMD_RUN, "--quiet", "--wait", "--collect", &slice, TRUE],
            PATIENCE,
        )
        .is_ok();
        (asked.elapsed(), began)
    }

    fn end(&mut self, storm: u32) -> Result<(), Error> {
        let units: Vec<String> = (1..=BOMBS)
            .map(|bomb| format!("{UNIT}{storm}-{bomb}.service"))
            .collect();
        let mut argv = vec![SYSTEMCTL, "stop"];
        argv.extend(units.iter().map(String::as_str));
        ended_well(&argv, MANAGED_WITHIN)
    }
}

/// Why a program was not started.
#[derive(Debug, thiserror::Error)]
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

/// Why a program the storm runs did not do its part.
#[derive(Debug, thiserror::Error)]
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

/// `argv` run -- its first the program's path -- with `/dev/null` for its
/// standard streams and no environment, waited for within `within`.
///
/// # Errors
///
/// [`Error`] where it did not end 0 in that time.
fn ended_well(argv: &[&str], within: Duration) -> Result<(), Error> {
    let line = argv.join(" ");
    let child = started(argv).map_err(|refused| Error::Started {
        line: line.clone(),
        refused,
    })?;
    match waited(&child, within) {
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
fn started(argv: &[&str]) -> Result<OwnedFd, Refused> {
    let strings: Vec<CString> = argv
        .iter()
        .map(|word| CString::new(*word))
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
    pidfd_spawn(path, &words, &[], &descriptors).map_err(Refused::Spawn)
}

/// The child `process` waited for within `within`: how it ended, or
/// `None` where it had not by then.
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

/// One process of the bomb's tree: two of itself started -- each tried
/// again, as a shell's fork is, for as long as the kernel refuses it a
/// process -- and then gone, its children left to PID 1 to reap, as the
/// shell's `bomb | bomb &` leaves its own. The status it ends with.
#[must_use]
pub fn bomb() -> u8 {
    let Ok(program) = std::env::current_exe() else {
        return 1;
    };
    let program = program.to_string_lossy().into_owned();
    for _ in 0..2 {
        loop {
            match started(&[&program, BOMB]) {
                Ok(_) => break,
                // Refused at the bound, as the claim's bomb is: tried again
                // at once -- where a shell waits a while before its fork's
                // next try, this tree keeps a processor of the workload's
                // busy, which only takes more of the workload's share.
                Err(Refused::Spawn(Errno::AGAIN)) => {}
                Err(_) => return 1,
            }
        }
    }
    0
}

/// A bomb's unit's own process: a tree of [`bomb`]s started, waited for
/// and started again, for as long as its unit lives -- what keeps the
/// storm going while each tree's processes end. The status it ends with,
/// where it could not start one.
#[must_use]
pub fn fed() -> u8 {
    let Ok(program) = std::env::current_exe() else {
        return 1;
    };
    let program = program.to_string_lossy().into_owned();
    loop {
        match started(&[&program, BOMB]) {
            Ok(tree) => {
                let _ = waited(&tree, PATIENCE);
            }
            Err(Refused::Spawn(Errno::AGAIN)) => {}
            Err(_) => return 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{ASKED_EVERY, Error, REST, Start, Storming, asked, judged, run};
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::pace::Pace;
    use crate::record::Verdict;

    /// The machine stood in for: each start taking what `took` says in
    /// turn, a start of [`Duration::MAX`] one that never began; the storm
    /// `refused` not begun, and what was done recorded.
    struct Stood<'a> {
        clock: &'a std::cell::RefCell<i64>,
        took: Vec<Duration>,
        refused: Option<u32>,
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
}
