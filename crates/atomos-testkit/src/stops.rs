// SPDX-License-Identifier: Apache-2.0

//! A machine's stop, judged as its start is: from the journal the machine
//! handed its harness ([`crate::qemu::JOURNAL`]), by the identities systemd
//! gives its own messages (`MESSAGE_ID`, sd-messages.h) and the job each
//! names (`JOB_ID`, `JOB_TYPE`, `JOB_RESULT`), never by their words.
//!
//! **Where a stop is.** systemd stops a machine by one transaction, whose
//! first job -- its anchor, numbered first and so lowest of the
//! transaction's (`job_new`, systemd's job.c) -- is the start of the target
//! the stop ends in: `reboot.target`,
//! `poweroff.target`, `halt.target`, `kexec.target` or `soft-reboot.target`
//! ([`FINAL_TARGETS`], systemd.special(7); `ctrl-alt-del.target` is an alias of
//! `reboot.target`). systemd says it reached that target as the stop's
//! last unit has ended ([`UNIT_STARTED`] with that unit and that job), so a
//! boot whose journal holds that entry is a boot that stopped, there its
//! stop ends -- what a soft reboot starts after it, in the same boot, is
//! a start of its own, whose stop is the next --, and every job numbered at
//! or above the anchor's is one of the stop's transaction or made while it
//! ran. The stop is seen to begin with the first entry of such a job after
//! the hand-over's start. A start made in the stop by a job numbered so --
//! one the stop's transaction holds, or one asked of it while it ran -- is
//! not judged: the job's number does not tell them apart.
//!
//! journald's last entries of a stop may never be handed over: the
//! machine may end before its copier wrote them. A boot that reached
//! `final.target` ([`LATE`]), which only a stop reaches, stopped all the
//! same; its stop is judged up to the boot's last entry handed over,
//! anchored on the lowest
//! job of its chain said ([`STOP_CHAIN`]) -- the final target's start, its
//! service's, `shutdown.target`'s, `umount.target`'s, `final.target`'s,
//! which its transaction numbers first --, and no start of the chain is a
//! start queued before it.
//!
//! **What is wrong in it.** After the stop began:
//! - a unit failed: systemd said so of the unit ([`UNIT_FAILURE_RESULT`],
//!   with the unit's result) or of a job ([`JOB_RESULT`] other than one of
//!   [`ENDED_WELL`]);
//! - a start queued before the stop was made in it: an entry of a start job
//!   numbered below the anchor ([`UNIT_STARTING`] or [`UNIT_STARTED`]), of
//!   a unit not of the stop's chain ([`STOP_CHAIN`]). The
//!   stop's own transaction cancels every start of a unit that conflicts
//!   with it; one it did not cancel is made with the machine half stopped,
//!   as `atomos-pool-import-system.service` was, after `/efi` was unmounted
//!   (effectpool, 2026-12-23).
//!
//! **What the stop cut short.** Of a unit a job of the stop stops, a
//! process the stop's own signal ended -- `SIGTERM`, or `SIGKILL` where
//! that is how it is stopped or where it did not end by the first, as the
//! process's exit says ([`PROCESS_EXIT`]) -- leaves the unit failed with
//! the result `signal` where it had not ended its work: a
//! oneshot's start under way, or a unit of root's stopped in its own PID
//! namespace, for which atomos decided that such a stop stands as a failure
//! and is never made a success (`atomos_modules::systemd`'s stopping;
//! measurement 0358). And a unit whose start was under way as the stop
//! began -- a mount still mounting -- may leave the stop's job of it failed.
//! Both failures are true and right: each is said apart
//! ([`Stop::cut_short`]), never as a success, and is no finding. A unit
//! whose start was under way is said with the time it had been starting
//! ([`Cut`]) -- every such unit, so that one of atomos's own, whatever its
//! name (a pool's dataset's mount among them), is not missed -- so that a
//! slow one is seen: no verdict on it (the coordinator's ruling of
//! 2026-12-29, roadmap M0.605).
//!
//! **What a check said again.** `systemd-boot-check-no-failures.service`
//! ([`BOOT_CHECK`]) fails where it finds a unit failed. Begun before the
//! stop and ended in it, it says again what failed before the stop: true
//! and right, said apart ([`Stop::said_again`]) and no finding -- but only
//! where every failure it can have counted is one said before the stop
//! began: at least one unit's failure said in the journal before it, and
//! no unit's failure said in the stop before the check's own. Its failure
//! judged otherwise -- with no failure before the stop, or after another
//! in the stop -- is found.
//!
//! **Read whole, or not judged.** journald hands the harness an entry only
//! from the moment the test's socket listens ([`JOURNAL_HANDED`]), and a
//! stop is read whole only where that start, or its copier's
//! ([`JOURNAL_COPIED`]), is in the boot's journal, a job numbered below the
//! anchor, said before any entry of the stop's: every entry after it was
//! handed over. A stop the journal holds without it is said as read in
//! part ([`Stop::read_whole`]), never as one in which nothing went wrong.
//!
//! **Cut, or handed over.** A machine's own part of the journal -- QEMU
//! appends every machine of a workspace to one file -- is held against its
//! own console, which the journal's hand-over does not pass through: it
//! holds a stop for every stop the console shows ended, or a start's end
//! was not handed over ([`every_stop_handed_over`]); and a machine still
//! running holds a start more than that, the last, read alone
//! ([`last_start`]). A cut is said ([`Unhanded`]), never read as a journal
//! in which nothing went wrong.

use atomos_journal_export::Exported;
use atomos_test_world::{JOURNAL_COPIED, JOURNAL_HANDED};

/// systemd's `SD_MESSAGE_UNIT_STARTING`: a job begins to start a unit
/// ("Starting ...").
pub const UNIT_STARTING: &str = "7d4958e842da4a758f6c1cdc7b36dcc5";

/// systemd's `SD_MESSAGE_UNIT_STARTED`: a start job ended
/// ("Started ...", "Reached target ...").
pub const UNIT_STARTED: &str = "39f53479d3a045ac8e11786248231fbf";

/// systemd's `SD_MESSAGE_UNIT_FAILURE_RESULT`: a unit entered its failed
/// state ("Failed with result ..."), its result in `UNIT_RESULT`.
pub const UNIT_FAILURE_RESULT: &str = "d9b373ed55a64feb8242e02dbe79a49c";

/// systemd's `SD_MESSAGE_UNIT_PROCESS_EXIT`: a process of a unit's ended
/// otherwise than well, how in `EXIT_CODE` (`killed` by a signal) and
/// `EXIT_STATUS` (the signal's number).
pub const PROCESS_EXIT: &str = "98e322203f7a4ed290d09fe03c09fe15";

/// The signals a stop ends a unit's processes by, as [`PROCESS_EXIT`]'s
/// `EXIT_STATUS` says them: `SIGTERM` and `SIGKILL` (systemd.kill(5)).
pub const STOP_SIGNALS: [&str; 2] = ["15", "9"];

/// The field in which systemd says how a job ended.
pub const JOB_RESULT: &str = "JOB_RESULT";

/// The results of a job that ended as it should in a stop: done, cancelled
/// -- a start the stop took back -- or skipped, a condition not met
/// (`job_result_to_string`, systemd's job.c).
pub const ENDED_WELL: [&str; 3] = ["done", "canceled", "skipped"];

/// The targets a stop of the machine ends in (systemd.special(7)).
pub const FINAL_TARGETS: [&str; 5] = [
    "reboot.target",
    "poweroff.target",
    "halt.target",
    "kexec.target",
    "soft-reboot.target",
];

/// The target every stop reaches before its last services run, the
/// machine's file systems unmounted (systemd.special(7)): reached in a
/// stop alone.
pub const LATE: &str = "final.target";

/// The units of a stop's transaction that its final target requires, each
/// started by a job of the transaction's, its anchor's and those it
/// numbered next among them (systemd.special(7), the final targets'
/// services): by them a stop is found where its final target's own entry
/// was not handed over.
pub const STOP_CHAIN: [&str; 13] = [
    "reboot.target",
    "poweroff.target",
    "halt.target",
    "kexec.target",
    "soft-reboot.target",
    "systemd-reboot.service",
    "systemd-poweroff.service",
    "systemd-halt.service",
    "systemd-kexec.service",
    "systemd-soft-reboot.service",
    "shutdown.target",
    "umount.target",
    "final.target",
];

/// systemd's check of the units failed, which fails where it finds one
/// (systemd-boot-check-no-failures.service(8)).
pub const BOOT_CHECK: &str = "systemd-boot-check-no-failures.service";

/// What a stop says of its target where the target's own entry was not
/// handed over.
pub const UNSAID_TARGET: &str = "(a final target not handed over)";

/// What the kernel says on the console as a machine's stop ends in a
/// restart or a power off (`kernel_restart`, `kernel_power_off`,
/// `kernel_halt`, kernel/reboot.c): the count of stops a console shows.
pub const STOPPED_SAID: [&str; 3] = [
    "reboot: Restarting system",
    "reboot: Power down",
    "reboot: System halted",
];

/// A stop of a machine as its journal holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stop {
    /// The boot it ended, by systemd's id of it (`_BOOT_ID`).
    pub boot: String,
    /// The target it ended in, one of [`FINAL_TARGETS`], or
    /// [`UNSAID_TARGET`] where its entry was not handed over.
    pub target: String,
    /// Whether the journal holds it whole: the hand-over's start
    /// ([`JOURNAL_HANDED`], [`JOURNAL_COPIED`]) came before it.
    pub read_whole: bool,
    /// What went wrong after it began, in the order said.
    pub found: Vec<Found>,
    /// The units it cut short, each once, in the order said: each stopped
    /// by a job of its own and failed by its signal (`UNIT_RESULT`
    /// `signal`), or a start under way as it began whose stop job failed,
    /// which atomos holds true and right -- it did not do its work, which
    /// its next start does --, never made a success
    /// (`atomos_modules::systemd`'s stopping; measurement 0358).
    pub cut_short: Vec<Cut>,
    /// The units failed before it began, in the order said, where
    /// [`BOOT_CHECK`], begun before it, failed in it for them alone: its
    /// failure said again, no finding (the coordinator's ruling of
    /// 2027-01-01); empty where it did not.
    pub said_again: Vec<String>,
}

/// A unit a stop cut short.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    /// The unit.
    pub unit: String,
    /// How long its start had been under way when the stop cut it short,
    /// from its job's start to the unit's failure, by journald's times
    /// since the boot; none where its start had ended, or was not said,
    /// before the stop began.
    pub starting: Option<std::time::Duration>,
}

impl std::fmt::Display for Cut {
    /// The unit, and the time it had been starting where that is known: a
    /// start the stop cuts short after long is a slow one seen.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.starting {
            Some(starting) => write!(formatter, "{} (starting for {starting:.1?})", self.unit),
            None => formatter.write_str(&self.unit),
        }
    }
}

/// What went wrong in a stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// The unit failed, with what systemd said its result was: the unit's
    /// (`UNIT_RESULT`) or its job's (`JOB_RESULT`).
    Failed {
        /// The unit.
        unit: String,
        /// Its result.
        result: String,
    },
    /// A start of the unit queued before the stop was made after it began.
    StartedInTheStop {
        /// The unit.
        unit: String,
        /// The number of the start's job, below the stop's.
        job: u32,
    },
}

impl std::fmt::Display for Found {
    /// The unit and what it did, for a test's failure.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed { unit, result } => write!(formatter, "{unit} failed ({result})"),
            Self::StartedInTheStop { unit, job } => write!(
                formatter,
                "{unit} was started in the stop by job {job}, queued before it"
            ),
        }
    }
}

/// Every stop the journal `export` holds -- journald's export format, every
/// boot's entries in the order handed over -- in the order of its boots.
#[must_use]
pub fn stops(export: &[u8]) -> Vec<Stop> {
    let entries = atomos_journal_export::forwarded(export);
    let mut boots: Vec<(&str, Vec<&Exported>)> = Vec::new();
    for entry in &entries {
        let Some(boot) = entry.text("_BOOT_ID") else {
            continue;
        };
        match boots.iter_mut().find(|(seen, _)| *seen == boot) {
            Some((_, own)) => own.push(entry),
            None => boots.push((boot, vec![entry])),
        }
    }
    let mut stops = Vec::new();
    for (boot, entries) in boots {
        let said: Vec<Said<'_>> = entries.iter().filter_map(|entry| said(entry)).collect();
        // A boot may hold more than one stop: a soft reboot keeps the boot,
        // and the userspace after it numbers its jobs anew.
        let mut from = 0;
        while let Some((stop, end)) = stop_of(boot, &said[from..]) {
            stops.push(stop);
            from += end + 1;
        }
    }
    stops
}

/// A job's entry of systemd's own: its message, unit, job and what the job
/// was and came to, and when it was said, where each is said.
struct Said<'a> {
    message: Option<&'a str>,
    unit: Option<&'a str>,
    job: Option<u32>,
    kind: Option<&'a str>,
    result: Option<&'a str>,
    unit_result: Option<&'a str>,
    exit_code: Option<&'a str>,
    exit_status: Option<&'a str>,
    since_the_boot: Option<u64>,
}

/// `entry` as [`Said`], where systemd itself (process 1) said it: none
/// where a field's name stands in it twice -- an entry a stop cut short
/// read together with the next start's first
/// ([`atomos_journal_export::forwarded`]), whose job is of neither.
fn said(entry: &Exported) -> Option<Said<'_>> {
    let names: std::collections::BTreeSet<&[u8]> = entry
        .fields
        .iter()
        .map(|field| field.name.as_slice())
        .collect();
    (names.len() == entry.fields.len() && entry.text("_PID") == Some("1")).then(|| Said {
        message: entry.text("MESSAGE_ID"),
        unit: entry.text("UNIT"),
        job: entry.text("JOB_ID").and_then(|job| job.parse().ok()),
        kind: entry.text("JOB_TYPE"),
        result: entry.text(JOB_RESULT),
        unit_result: entry.text("UNIT_RESULT"),
        exit_code: entry.text("EXIT_CODE"),
        exit_status: entry.text("EXIT_STATUS"),
        since_the_boot: entry.since_the_boot(),
    })
}

/// Whether `said` is of the message `id`, as systemd writes its ids.
fn is(said: &Said<'_>, id: &str) -> bool {
    said.message
        .is_some_and(|message| message.eq_ignore_ascii_case(id))
}

/// Whether `said` says a start job of a unit of `units` ended.
fn reached(said: &Said<'_>, units: &[&str]) -> bool {
    is(said, UNIT_STARTED)
        && said.kind == Some("start")
        && said.job.is_some()
        && said.unit.is_some_and(|unit| units.contains(&unit))
}

/// Where the stop of a boot whose entries systemd said are `said` ends,
/// the target it ends in and its anchor: its final target reached, by the
/// transaction's anchor; or, where journald's last entries were not handed
/// over, the boot's last entry, the target unsaid and the anchor the
/// lowest job of its chain ([`STOP_CHAIN`]) said, once `final.target` was
/// reached. None where neither was said.
fn stop_ends<'a>(said: &[Said<'a>]) -> Option<(usize, &'a str, u32)> {
    if let Some(end) = said.iter().position(|said| reached(said, &FINAL_TARGETS)) {
        return Some((end, said[end].unit?, said[end].job?));
    }
    let late = said.iter().find(|said| reached(said, &[LATE]))?;
    // `final.target` is of the chain: the lowest is at most its job.
    let anchor = said
        .iter()
        .filter(|said| reached(said, &STOP_CHAIN))
        .filter_map(|said| said.job)
        .fold(late.job.unwrap_or(u32::MAX), u32::min);
    Some((said.len() - 1, UNSAID_TARGET, anchor))
}

/// The first stop of the boot `boot` that `said`, what systemd said of it
/// from a start on, holds, and where in `said` it ends: none where it
/// reached none of [`FINAL_TARGETS`] nor [`LATE`].
fn stop_of(boot: &str, said: &[Said<'_>]) -> Option<(Stop, usize)> {
    let (end, target, anchor) = stop_ends(said)?;
    // The hand-over's start, a job older than the stop's.
    let handed = said[..end].iter().position(|said| {
        is(said, UNIT_STARTED)
            && said.job.is_some_and(|job| job < anchor)
            && said
                .unit
                .is_some_and(|unit| unit == JOURNAL_HANDED || unit.starts_with(JOURNAL_COPIED))
    });
    let of_the_stop = |said: &Said<'_>| said.job.is_some_and(|job| job >= anchor);
    let read_whole = handed.is_some_and(|at| !said[..at].iter().any(of_the_stop));
    // Looked for after the hand-over, where an entry cut short by the end of
    // the boot before, fused with this boot's first, cannot be taken for it.
    let from = handed.map_or(0, |at| at + 1);
    let began = said[from..end]
        .iter()
        .position(of_the_stop)
        .map_or(end, |at| from + at);
    let stop = &said[began..=end];
    // The units a job of the stop stops: the only ones it can cut short.
    let stopped: Vec<&str> = stop
        .iter()
        .filter(|said| said.kind == Some("stop"))
        .filter_map(|said| said.unit)
        .collect();
    // The units whose start was under way as the stop began: begun by a
    // job of the boot's, and that job not yet ended; each with when it
    // began.
    let mut under_way: Vec<(&str, Option<u64>)> = Vec::new();
    for said in &said[..began] {
        let Some(unit) = said.unit else { continue };
        if is(said, UNIT_STARTING) {
            under_way.push((unit, said.since_the_boot));
        }
        if said.result.is_some() {
            under_way.retain(|(started, _)| *started != unit);
        }
    }
    let starting = |unit: &str| under_way.iter().find(|(started, _)| *started == unit);
    let mut signalled: Vec<&str> = Vec::new();
    let mut found = Vec::new();
    let mut cut_short: Vec<Cut> = Vec::new();
    for said in stop {
        let unit = said.unit.unwrap_or("(no unit named)");
        if is(said, PROCESS_EXIT)
            && said.exit_code == Some("killed")
            && said
                .exit_status
                .is_some_and(|signal| STOP_SIGNALS.contains(&signal))
        {
            signalled.push(unit);
        }
        let failed = is(said, UNIT_FAILURE_RESULT)
            .then(|| said.unit_result.unwrap_or("(none said)"))
            .into_iter()
            .chain(said.result.filter(|result| !ENDED_WELL.contains(result)));
        for result in failed {
            let cut = stopped.contains(&unit)
                && match result {
                    "signal" => signalled.contains(&unit),
                    "failed" => said.kind == Some("stop") && starting(unit).is_some(),
                    _ => false,
                };
            if !cut {
                found.push(Found::Failed {
                    unit: unit.to_owned(),
                    result: result.to_owned(),
                });
            } else if !cut_short.iter().any(|seen| seen.unit == unit) {
                cut_short.push(Cut {
                    unit: unit.to_owned(),
                    starting: starting(unit).and_then(|(_, began)| {
                        Some(std::time::Duration::from_micros(
                            said.since_the_boot?.checked_sub((*began)?)?,
                        ))
                    }),
                });
            }
        }
        if (is(said, UNIT_STARTING) || is(said, UNIT_STARTED))
            && said.kind == Some("start")
            && !STOP_CHAIN.contains(&unit)
            && let Some(job) = said.job.filter(|job| *job < anchor)
        {
            let started = Found::StartedInTheStop {
                unit: unit.to_owned(),
                job,
            };
            if !found.contains(&started) {
                found.push(started);
            }
        }
    }
    let said_again = said_again(&said[from..began], stop, &mut found);
    let stop = Stop {
        boot: boot.to_owned(),
        target: target.to_owned(),
        read_whole,
        found,
        cut_short,
        said_again,
    };
    Some((stop, end))
}

/// What [`BOOT_CHECK`] said again in a stop `stop`, whose boot said `before`
/// before it began, after the hand-over: the units whose failure was said
/// there, each once, where the check's start was under way as the stop
/// began and no unit but the check failed in the stop before the check's
/// own failure -- its failures then taken from `found`. Empty otherwise,
/// and `found` as it was.
fn said_again(before: &[Said<'_>], stop: &[Said<'_>], found: &mut Vec<Found>) -> Vec<String> {
    let begun = before
        .iter()
        .filter(|said| said.unit == Some(BOOT_CHECK))
        .fold(false, |begun, said| {
            (begun || is(said, UNIT_STARTING)) && said.result.is_none()
        });
    let mut failed_before: Vec<String> = Vec::new();
    for said in before.iter().filter(|said| is(said, UNIT_FAILURE_RESULT)) {
        if let Some(unit) = said.unit
            && unit != BOOT_CHECK
            && !failed_before.iter().any(|seen| seen == unit)
        {
            failed_before.push(unit.to_owned());
        }
    }
    // The first failure said in the stop: the check's, or the check may
    // have counted it.
    let first = stop.iter().find(|said| {
        is(said, UNIT_FAILURE_RESULT)
            || said
                .result
                .is_some_and(|result| !ENDED_WELL.contains(&result))
    });
    if !begun || failed_before.is_empty() || first.and_then(|said| said.unit) != Some(BOOT_CHECK) {
        return Vec::new();
    }
    found.retain(|found| !matches!(found, Found::Failed { unit, .. } if unit == BOOT_CHECK));
    failed_before
}

/// How many stops `console` -- a machine's serial console, or a part of it
/// -- shows ended ([`STOPPED_SAID`]).
#[must_use]
pub fn stopped_on(console: &str) -> usize {
    console
        .lines()
        .filter(|line| STOPPED_SAID.iter().any(|said| line.contains(said)))
        .count()
}

atomos_error::error! {
    /// What a machine's own journal lacks of what its console shows: the
    /// journal was cut, by the stop of the machine or of its hand-over.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unhanded {
        /// Its console shows `shown` stops ended, and its journal holds
        /// `handed`: a start's end, at least, was not handed over.
        #[error("the console shows {shown} stop(s) ended, and the journal holds {handed} of them")]
        Stops {
            /// The stops its console shows ended ([`stopped_on`]).
            shown: usize,
            /// The stops its journal holds ([`stops`]).
            handed: usize,
        },
        /// Its console shows `shown` stops ended, so it runs its start after
        /// them, and its journal holds entries of `starts` starts.
        #[error(
            "the console shows {shown} stop(s) ended and a start after them, and the journal \
             holds entries of {starts} start(s)"
        )]
        Starts {
            /// The stops its console shows ended.
            shown: usize,
            /// The starts its journal holds entries of, by `_BOOT_ID`.
            starts: usize,
        },
        /// `entries` of its entries do not end in their time since the boot,
        /// more than one a start of its `starts`: cut elsewhere than where a
        /// start ended.
        #[error(
            "{entries} entries do not end in their time since the boot, more than one for each \
             of {starts} start(s)"
        )]
        Unaddressed {
            /// The entries that do not end in their time since the boot.
            entries: usize,
            /// The starts its journal holds entries of.
            starts: usize,
        },
    }
}

/// Whether a machine's own journal `own` -- what it handed out itself, in
/// journald's export format -- holds every stop its console `console` shows
/// ended ([`stopped_on`]), as [`stops`] finds them.
///
/// # Errors
///
/// [`Unhanded::Stops`] where it holds fewer: a start's end was not handed
/// over.
pub fn every_stop_handed_over(own: &[u8], console: &str) -> Result<(), Unhanded> {
    let (shown, handed) = (stopped_on(console), stops(own).len());
    if handed < shown {
        return Err(Unhanded::Stops { shown, handed });
    }
    Ok(())
}

/// The entries of the last start of a machine still running, from its own
/// journal `own` held against its console `console`, in the order handed
/// over: every stop the console shows ended handed over
/// ([`every_stop_handed_over`]), the journal holding entries of the start
/// after them as well and of no other, and no more entries cut short than
/// one a start -- an entry the start's end cut, read with the next start's
/// first ([`atomos_journal_export::forwarded`]).
///
/// # Errors
///
/// [`Unhanded`], naming what the journal lacks.
pub fn last_start(own: &[u8], console: &str) -> Result<Vec<Exported>, Unhanded> {
    every_stop_handed_over(own, console)?;
    let entries = atomos_journal_export::forwarded(own);
    let mut boots: Vec<String> = Vec::new();
    for boot in entries.iter().filter_map(|entry| entry.text("_BOOT_ID")) {
        if !boots.iter().any(|seen| seen == boot) {
            boots.push(boot.to_owned());
        }
    }
    let (shown, starts) = (stopped_on(console), boots.len());
    if starts != shown + 1 {
        return Err(Unhanded::Starts { shown, starts });
    }
    let unaddressed = entries
        .iter()
        .filter(|entry| !entry.addressed_last())
        .count();
    if unaddressed > starts {
        return Err(Unhanded::Unaddressed {
            entries: unaddressed,
            starts,
        });
    }
    let last = boots.pop();
    Ok(entries
        .into_iter()
        .filter(|entry| entry.text("_BOOT_ID") == last.as_deref())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::{
        BOOT_CHECK, Found, JOURNAL_HANDED, PROCESS_EXIT, Stop, UNIT_FAILURE_RESULT, UNIT_STARTED,
        UNIT_STARTING, UNSAID_TARGET, stopped_on, stops,
    };

    /// systemd's `SD_MESSAGE_UNIT_STOPPING`: a job begins to stop a unit.
    const UNIT_STOPPING: &str = "de5b426a63be47a7b6ac3eaac82e2f6f";

    /// systemd's `SD_MESSAGE_UNIT_STOPPED`: a stop job ended.
    const UNIT_STOPPED: &str = "9d1aaa27d60140bd96365438aad20286";

    /// systemd's `SD_MESSAGE_UNIT_FAILED`: a start job ended otherwise than
    /// done (`job_done_mid`, systemd's job.c), its result in `JOB_RESULT`.
    const UNIT_FAILED: &str = "be02cf6855d2428ba40df7e9d022f03d";

    /// An entry of the boot `boot` as journald forwards it: `fields`, its
    /// boot, and its address last, written 5 s into the boot.
    fn entry(boot: &str, fields: &[(&str, &str)]) -> String {
        entry_at(boot, fields, 5_000_000)
    }

    /// [`entry`] written `since_the_boot` microseconds into the boot.
    fn entry_at(boot: &str, fields: &[(&str, &str)], since_the_boot: u64) -> String {
        use std::fmt::Write as _;

        let named = fields
            .iter()
            .fold(String::new(), |mut named, (name, value)| {
                let _ = writeln!(named, "{name}={value}");
                named
            });
        format!(
            "{named}_BOOT_ID={boot}\n__REALTIME_TIMESTAMP=1767000000000000\n\
             __MONOTONIC_TIMESTAMP={since_the_boot}\n\n"
        )
    }

    /// systemd's own entry of a job: its message, the unit, the job's
    /// number and kind, and how it ended where it did.
    fn job(boot: &str, message: &str, unit: &str, job: u32, kind: &str, result: &str) -> String {
        job_at(boot, message, unit, job, kind, result, 5_000_000)
    }

    /// [`job`] said `since_the_boot` microseconds into the boot.
    fn job_at(
        boot: &str,
        message: &str,
        unit: &str,
        job: u32,
        kind: &str,
        result: &str,
        since_the_boot: u64,
    ) -> String {
        let number = job.to_string();
        let mut fields = vec![
            ("_PID", "1"),
            ("MESSAGE_ID", message),
            ("UNIT", unit),
            ("JOB_ID", number.as_str()),
            ("JOB_TYPE", kind),
        ];
        if !result.is_empty() {
            fields.push(("JOB_RESULT", result));
        }
        entry_at(boot, &fields, since_the_boot)
    }

    /// A boot `boot` whose journal's hand-over listened by the job
    /// `handed`, that stopped by a transaction whose anchor, `reboot.target`'s
    /// start, is the job 300, with `within` said after the stop began.
    fn stopped(boot: &str, handed: u32, within: &str) -> String {
        [
            job(boot, UNIT_STARTED, JOURNAL_HANDED, handed, "start", "done"),
            job(boot, UNIT_STARTED, "multi-user.target", 2, "start", "done"),
            job(boot, UNIT_STOPPING, "atomos-testd.service", 301, "stop", ""),
            within.to_owned(),
            job(
                boot,
                UNIT_STOPPED,
                "atomos-testd.service",
                301,
                "stop",
                "done",
            ),
            job(boot, UNIT_STARTED, "shutdown.target", 302, "start", "done"),
            job(boot, UNIT_STARTED, "reboot.target", 300, "start", "done"),
        ]
        .concat()
    }

    #[test]
    fn a_stop_read_whole_in_which_everything_ended_well_finds_nothing() {
        // Technique: equivalence classes of a job's end in the stop (done,
        // cancelled, skipped) and of what comes after the final target is
        // reached (a soft reboot's starts in the same boot). Oracle:
        // systemd's job numbers -- a stop's transaction anchored on its
        // final target's start, every job of it numbered from there.
        let judged = stops(stopped("b1", 10, "").as_bytes());
        assert_eq!(
            judged,
            [Stop {
                boot: "b1".to_owned(),
                target: "reboot.target".to_owned(),
                read_whole: true,
                found: Vec::new(),
                cut_short: Vec::new(),
                said_again: Vec::new(),
            }]
        );
        // A start the stop took back, and one whose condition failed:
        // ended as they should.
        let taken_back = [
            job("b1", UNIT_FAILED, "a.service", 120, "start", "canceled"),
            job("b1", UNIT_STOPPED, "b.service", 303, "stop", "skipped"),
        ]
        .concat();
        assert_eq!(
            stops(stopped("b1", 10, &taken_back).as_bytes())[0].found,
            []
        );
        // After its end, the stop is over: a soft reboot's userspace
        // numbers its jobs anew in the same boot.
        let soft_rebooted = [
            stopped("b1", 10, ""),
            job("b1", UNIT_STARTED, "a.service", 3, "start", "done"),
            job("b1", UNIT_FAILED, "b.service", 4, "start", "failed"),
        ]
        .concat();
        assert_eq!(stops(soft_rebooted.as_bytes())[0].found, []);
    }

    #[test]
    fn a_unit_that_failed_in_the_stop_and_a_start_queued_before_it_are_found() {
        // Technique: decision table over who said it (systemd, another
        // process), when (before the stop began, after) and what (a unit's
        // failed state, a job's failed result, a start of a job older than
        // the stop, a start of a job the stop made). Oracle: sd-messages.h's
        // identities and systemd's job numbers.
        let failed = entry(
            "b1",
            &[
                ("_PID", "1"),
                ("MESSAGE_ID", UNIT_FAILURE_RESULT),
                ("UNIT", "atomos-pool-import-system.service"),
                ("UNIT_RESULT", "exit-code"),
            ],
        );
        let unmounted = job("b1", UNIT_STOPPED, "efi.mount", 310, "stop", "failed");
        let leftover = [
            job(
                "b1",
                UNIT_STARTING,
                "atomos-pool-import-system.service",
                120,
                "start",
                "",
            ),
            job(
                "b1",
                UNIT_STARTED,
                "atomos-pool-reserve-system.service",
                121,
                "start",
                "done",
            ),
        ]
        .concat();
        // Its start begun and ended in the stop: one start, found once.
        let leftover = [
            leftover,
            job(
                "b1",
                UNIT_STARTED,
                "atomos-pool-import-system.service",
                120,
                "start",
                "done",
            ),
        ]
        .concat();
        let made_by_the_stop = job(
            "b1",
            UNIT_STARTING,
            "systemd-reboot.service",
            304,
            "start",
            "",
        );
        let forged = entry(
            "b1",
            &[
                ("_PID", "77"),
                ("MESSAGE_ID", UNIT_FAILURE_RESULT),
                ("UNIT", "forged.service"),
            ],
        );
        let within = [failed, unmounted, leftover, made_by_the_stop, forged].concat();
        let judged = stops(stopped("b1", 10, &within).as_bytes());
        assert_eq!(
            judged[0].found,
            [
                Found::Failed {
                    unit: "atomos-pool-import-system.service".to_owned(),
                    result: "exit-code".to_owned(),
                },
                Found::Failed {
                    unit: "efi.mount".to_owned(),
                    result: "failed".to_owned(),
                },
                Found::StartedInTheStop {
                    unit: "atomos-pool-import-system.service".to_owned(),
                    job: 120,
                },
                Found::StartedInTheStop {
                    unit: "atomos-pool-reserve-system.service".to_owned(),
                    job: 121,
                },
            ]
        );
        assert_eq!(
            judged[0].found[0].to_string(),
            "atomos-pool-import-system.service failed (exit-code)"
        );
        assert_eq!(
            judged[0].found[2].to_string(),
            "atomos-pool-import-system.service was started in the stop by job 120, queued \
             before it"
        );
    }

    #[test]
    fn a_failure_before_the_stop_is_none_of_its_own_and_an_unnamed_one_is_found() {
        // Technique: decision table over when a failure is said (before the
        // stop began, after) and what it names (a unit and a result,
        // neither). Oracle: sd-messages.h's identities and systemd's job
        // numbers.
        // Said before the stop began, a failure is the start's -- read on
        // its console -- and no start of the boot is one in the stop.
        let before = [
            job("b2", UNIT_STARTED, JOURNAL_HANDED, 10, "start", "done"),
            job("b2", UNIT_FAILED, "a.service", 11, "start", "failed"),
            entry(
                "b2",
                &[
                    ("_PID", "1"),
                    ("MESSAGE_ID", UNIT_FAILURE_RESULT),
                    ("UNIT", "a.service"),
                ],
            ),
            job("b2", UNIT_STOPPING, "b.service", 301, "stop", ""),
            job("b2", UNIT_STARTED, "reboot.target", 300, "start", "done"),
        ]
        .concat();
        assert_eq!(stops(before.as_bytes())[0].found, []);
        // A failed state without its unit or result named is still found.
        let unnamed = entry("b3", &[("_PID", "1"), ("MESSAGE_ID", UNIT_FAILURE_RESULT)]);
        assert_eq!(
            stops(stopped("b3", 10, &unnamed).as_bytes())[0].found,
            [Found::Failed {
                unit: "(no unit named)".to_owned(),
                result: "(none said)".to_owned(),
            }]
        );
    }

    /// systemd's word that `unit` failed with `exit-code`, in the boot `boot`.
    fn failed_state(boot: &str, unit: &str) -> String {
        entry(
            boot,
            &[
                ("_PID", "1"),
                ("MESSAGE_ID", UNIT_FAILURE_RESULT),
                ("UNIT", unit),
                ("UNIT_RESULT", "exit-code"),
            ],
        )
    }

    /// [`BOOT_CHECK`] failed in a stop and stopped by its job.
    fn check_failed_in_the_stop(boot: &str) -> String {
        [
            failed_state(boot, BOOT_CHECK),
            job(boot, UNIT_STOPPED, BOOT_CHECK, 428, "stop", "done"),
        ]
        .concat()
    }

    /// A boot `boot` handed over by job 10, with the vault's gate failed
    /// where `failing`, and [`BOOT_CHECK`]'s start begun by job 108; then
    /// its stop into `poweroff.target`, anchored on job 300, `within` said
    /// in it -- `vault_sealed`'s last try on 43dd2b21407 (2027-01-01), whose
    /// stop began 8 ms after the check.
    fn checked_in_its_stop(boot: &str, failing: bool, within: &str) -> String {
        let gate = "atomos-vault-opened.service";
        [
            job(boot, UNIT_STARTED, JOURNAL_HANDED, 10, "start", "done"),
            if failing {
                [
                    job(boot, UNIT_FAILED, gate, 122, "start", "failed"),
                    failed_state(boot, gate),
                ]
                .concat()
            } else {
                String::new()
            },
            job(boot, UNIT_STARTING, BOOT_CHECK, 108, "start", ""),
            job(boot, UNIT_STOPPING, "atomos-testd.service", 301, "stop", ""),
            within.to_owned(),
            job(boot, UNIT_STARTED, "poweroff.target", 300, "start", "done"),
        ]
        .concat()
    }

    #[test]
    fn a_boot_check_that_says_again_what_failed_before_the_stop_is_said_apart() {
        // Technique: decision table over what failed before the stop (a
        // unit, nothing) with the check begun before it. Oracle:
        // systemd-boot-check-no-failures.service(8) -- it fails for every
        // unit failed as it runs -- and sd-messages.h's identities.
        let again = checked_in_its_stop("b1", true, &check_failed_in_the_stop("b1"));
        let judged = &stops(again.as_bytes())[0];
        assert_eq!(judged.found, []);
        assert_eq!(judged.said_again, ["atomos-vault-opened.service"]);
        // Nothing failed before the stop: its failure is the stop's own.
        let alone = checked_in_its_stop("b2", false, &check_failed_in_the_stop("b2"));
        let judged = &stops(alone.as_bytes())[0];
        assert_eq!(
            judged.found,
            [Found::Failed {
                unit: BOOT_CHECK.to_owned(),
                result: "exit-code".to_owned(),
            }]
        );
        assert_eq!(judged.said_again, Vec::<String>::new());
    }

    #[test]
    fn a_boot_check_that_can_have_counted_a_failure_of_the_stop_is_found() {
        // Technique: decision table over what failed in the stop before
        // the check (another unit) and where the check began (in the stop).
        // Oracle: systemd-boot-check-no-failures.service(8) and
        // sd-messages.h's identities.
        let within = [
            failed_state("b3", "a.service"),
            check_failed_in_the_stop("b3"),
        ]
        .concat();
        let judged = &stops(checked_in_its_stop("b3", true, &within).as_bytes())[0];
        assert_eq!(
            judged.found,
            [
                Found::Failed {
                    unit: "a.service".to_owned(),
                    result: "exit-code".to_owned(),
                },
                Found::Failed {
                    unit: BOOT_CHECK.to_owned(),
                    result: "exit-code".to_owned(),
                },
            ]
        );
        assert_eq!(judged.said_again, Vec::<String>::new());
        // Its start made in the stop, never begun before it: found.
        let begun_in_it = [
            job("b4", UNIT_STARTED, JOURNAL_HANDED, 10, "start", "done"),
            failed_state("b4", "atomos-vault-opened.service"),
            job("b4", UNIT_STOPPING, "atomos-testd.service", 301, "stop", ""),
            job("b4", UNIT_STARTING, BOOT_CHECK, 430, "start", ""),
            failed_state("b4", BOOT_CHECK),
            job("b4", UNIT_STARTED, "poweroff.target", 300, "start", "done"),
        ]
        .concat();
        assert_eq!(
            stops(begun_in_it.as_bytes())[0].found,
            [Found::Failed {
                unit: BOOT_CHECK.to_owned(),
                result: "exit-code".to_owned(),
            }]
        );
    }

    #[test]
    fn what_the_stop_cut_short_is_said_apart_and_found_nothing() {
        // Technique: decision table over a unit's start (under way as the
        // stop began, ended before it, its start not in the journal),
        // whether a job of the stop stops it, what ended its process (the
        // stop's SIGTERM or SIGKILL, another signal, a core dump, nothing
        // said) and what failed after (its state by a signal or an exit
        // code, its stop job, its start job).
        // Oracle: systemd's job and unit results and its processes' exits,
        // as a reboot asked in a pooled machine's first start said them
        // (shutdownjudged, 2026-12-29): a pool's import and a oneshot of
        // the early boot killed, failed with the result `signal`, and the
        // pool's datasets still mounting, their stop jobs failed.
        let failed = |unit: &str, result: &str| {
            entry(
                "b1",
                &[
                    ("_PID", "1"),
                    ("MESSAGE_ID", UNIT_FAILURE_RESULT),
                    ("UNIT", unit),
                    ("UNIT_RESULT", result),
                ],
            )
        };
        let stopping = |unit: &str, number: u32| job("b1", UNIT_STOPPING, unit, number, "stop", "");
        let exited = |unit: &str, code: &str, status: &str| {
            entry(
                "b1",
                &[
                    ("_PID", "1"),
                    ("MESSAGE_ID", PROCESS_EXIT),
                    ("UNIT", unit),
                    ("EXIT_CODE", code),
                    ("EXIT_STATUS", status),
                ],
            )
        };
        let journal = [
            job("b1", UNIT_STARTED, JOURNAL_HANDED, 10, "start", "done"),
            entry("b1", &[("_PID", "1"), ("MESSAGE", "Received SIGINT.")]),
            job("b1", UNIT_STARTING, "import.service", 21, "start", ""),
            job("b1", UNIT_STARTING, "ended.service", 22, "start", ""),
            job("b1", UNIT_STARTED, "ended.service", 22, "start", "done"),
            job("b1", UNIT_STARTING, "exited.service", 23, "start", ""),
            job("b1", UNIT_STARTING, "srv.mount", 24, "start", ""),
            job("b1", UNIT_STARTING, "var.mount", 25, "start", ""),
            job("b1", UNIT_STOPPING, "a.service", 301, "stop", ""),
            stopping("import.service", 311),
            stopping("modules-load.service", 312),
            stopping("crashed.service", 313),
            stopping("dumped.service", 314),
            stopping("ended.service", 315),
            stopping("exited.service", 316),
            stopping("var.mount", 317),
            exited("import.service", "killed", "9"),
            failed("import.service", "signal"),
            exited("modules-load.service", "killed", "15"),
            failed("modules-load.service", "signal"),
            exited("unstopped.service", "killed", "15"),
            failed("unstopped.service", "signal"),
            exited("crashed.service", "killed", "11"),
            failed("crashed.service", "signal"),
            exited("dumped.service", "dumped", "15"),
            failed("dumped.service", "signal"),
            failed("ended.service", "signal"),
            failed("exited.service", "exit-code"),
            exited("srv.mount", "killed", "15"),
            job("b1", UNIT_STOPPED, "srv.mount", 310, "stop", "failed"),
            failed("srv.mount", "signal"),
            job("b1", UNIT_FAILED, "var.mount", 25, "start", "failed"),
            job("b1", UNIT_STARTED, "reboot.target", 300, "start", "done"),
        ]
        .concat();
        let judged = &stops(journal.as_bytes())[0];
        assert_eq!(
            judged
                .cut_short
                .iter()
                .map(|cut| cut.unit.as_str())
                .collect::<Vec<_>>(),
            ["import.service", "modules-load.service", "srv.mount"]
        );
        // Killed by the stop's signals with no job of the stop's stopping
        // it, it was not the stop's to cut short.
        let failed = |unit: &str, result: &str| Found::Failed {
            unit: unit.to_owned(),
            result: result.to_owned(),
        };
        assert_eq!(
            judged.found,
            [
                failed("unstopped.service", "signal"),
                failed("crashed.service", "signal"),
                failed("dumped.service", "signal"),
                failed("ended.service", "signal"),
                failed("exited.service", "exit-code"),
                failed("var.mount", "failed"),
            ]
        );
    }

    #[test]
    fn a_unit_cut_short_in_its_start_is_said_with_how_long_it_had_been_starting() {
        // Technique: decision table over whose a unit cut short is (atomos's
        // own, a package's) and its start (under way as the stop began, ended
        // before it). Oracle: journald's times since the boot, as a pooled
        // machine's first start said its pool's creation cut short
        // (shutdownjudged, 2026-12-29), and the coordinator's ruling of
        // 2026-12-29: a slow start of atomos's own is seen, with no verdict --
        // and a package's beside it, every one said alike.
        let job = |message: &str, (unit, number): (&str, u32), kind: &str, micros: u64| {
            let result = if message == UNIT_STARTED { "done" } else { "" };
            job_at("b1", message, unit, number, kind, result, micros)
        };
        let cut = |unit: &str, micros: u64| {
            let killed = [("EXIT_CODE", "killed"), ("EXIT_STATUS", "15")];
            let signal = [("UNIT_RESULT", "signal")];
            [
                (PROCESS_EXIT, killed.as_slice()),
                (UNIT_FAILURE_RESULT, signal.as_slice()),
            ]
            .map(|(message, said)| {
                let named = [("_PID", "1"), ("MESSAGE_ID", message), ("UNIT", unit)];
                entry_at("b1", &[named.as_slice(), said].concat(), micros)
            })
            .concat()
        };
        let (create, sysctl, watch) = (
            "atomos-pool-create-data.service",
            "systemd-sysctl.service",
            "atomos-watch.service",
        );
        let journal = [
            job(UNIT_STARTED, (JOURNAL_HANDED, 10), "start", 1_000_000),
            job(UNIT_STARTING, (create, 20), "start", 2_000_000),
            job(UNIT_STARTING, (sysctl, 21), "start", 2_500_000),
            job(UNIT_STARTING, (watch, 22), "start", 2_600_000),
            job(UNIT_STARTED, (watch, 22), "start", 2_700_000),
            job(UNIT_STOPPING, (create, 311), "stop", 14_000_000),
            job(UNIT_STOPPING, (sysctl, 312), "stop", 14_000_000),
            job(UNIT_STOPPING, (watch, 313), "stop", 14_000_000),
            cut(create, 14_500_000),
            cut(sysctl, 14_600_000),
            cut(watch, 14_700_000),
            job(UNIT_STARTED, ("reboot.target", 300), "start", 15_000_000),
        ]
        .concat();
        let judged = &stops(journal.as_bytes())[0];
        assert_eq!(judged.found, []);
        // Each unit's time in microseconds, as journald says its times.
        assert_eq!(
            judged
                .cut_short
                .iter()
                .map(|cut| (
                    cut.unit.as_str(),
                    cut.starting.map(|starting| starting.as_micros())
                ))
                .collect::<Vec<_>>(),
            [
                (create, Some(12_500_000)),
                (sysctl, Some(12_100_000)),
                (watch, None),
            ]
        );
        // Said with its time where its start was under way, whoever's it is.
        assert_eq!(
            judged
                .cut_short
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "atomos-pool-create-data.service (starting for 12.5s)",
                "systemd-sysctl.service (starting for 12.1s)",
                "atomos-watch.service",
            ]
        );
    }

    #[test]
    fn a_stop_the_hand_over_began_after_or_never_took_is_read_in_part() {
        // Technique: equivalence classes of the hand-over's start (the
        // socket's or its copier's, a job older than the stop said before
        // it; one said after an entry of the stop's; a job of the stop or
        // after it; none). Oracle: journald hands over only what it is given
        // once the socket listens.
        assert!(stops(stopped("b1", 10, "").as_bytes())[0].read_whole);
        let copied = [
            job(
                "b1",
                UNIT_STARTED,
                "atomos-test-journal@0-9-0.service",
                12,
                "start",
                "done",
            ),
            job("b1", UNIT_STOPPING, "atomos-testd.service", 301, "stop", ""),
            job("b1", UNIT_STARTED, "reboot.target", 300, "start", "done"),
        ]
        .concat();
        assert!(stops(copied.as_bytes())[0].read_whole);
        // An entry of the stop's before the hand-over -- one fused with an
        // entry the boot before cut short, or the stop's own -- leaves the
        // stop unjudged, and nothing said before the hand-over found in it.
        let after_a_stop_s = [
            job("b1", UNIT_STOPPED, "old.service", 410, "stop", "failed"),
            stopped("b1", 10, ""),
        ]
        .concat();
        let judged = &stops(after_a_stop_s.as_bytes())[0];
        assert!(!judged.read_whole);
        assert_eq!(judged.found, []);
        // An entry the boot before cut short, read with this boot's first --
        // a field's name twice in it -- is of neither: the stop is whole.
        let fused = [
            entry(
                "b1",
                &[
                    ("_PID", "1"),
                    ("MESSAGE_ID", UNIT_STARTED),
                    ("JOB_ID", "410"),
                    ("JOB_TYPE", "stop"),
                    ("_PID", "1"),
                ],
            ),
            stopped("b1", 10, ""),
        ]
        .concat();
        assert!(stops(fused.as_bytes())[0].read_whole);
        let late = [
            job("b1", UNIT_STOPPING, "atomos-testd.service", 301, "stop", ""),
            job("b1", UNIT_STARTED, JOURNAL_HANDED, 305, "start", "done"),
            job("b1", UNIT_STARTED, "reboot.target", 300, "start", "done"),
        ]
        .concat();
        assert!(!stops(late.as_bytes())[0].read_whole);
        let none = job("b1", UNIT_STARTED, "poweroff.target", 300, "start", "done");
        let judged = stops(none.as_bytes());
        assert!(!judged[0].read_whole);
        assert_eq!(judged[0].target, "poweroff.target");
    }

    #[test]
    fn a_stop_whose_last_entries_were_not_handed_over_is_judged_up_to_its_last() {
        // Technique: equivalence classes of what of a stop's end was handed
        // over (its final target's entry; `final.target`'s and less of its
        // chain; none of it). Oracle: a pooled machine's reboot whose
        // journal ended at `final.target` reached (shutdownjudged,
        // 2026-12-29): its chain numbered from the anchor on, `final.target`
        // 198, `umount.target` 201, `shutdown.target` 233.
        let journal = [
            job("b1", UNIT_STARTED, JOURNAL_HANDED, 10, "start", "done"),
            job(
                "b1",
                UNIT_STARTING,
                "console-setup.service",
                115,
                "start",
                "",
            ),
            job("b1", UNIT_STOPPING, "atomos-testd.service", 210, "stop", ""),
            job(
                "b1",
                UNIT_STARTED,
                "console-setup.service",
                115,
                "start",
                "done",
            ),
            job("b1", UNIT_STOPPED, "srv.mount", 211, "stop", "failed"),
            job("b1", UNIT_STARTED, "umount.target", 201, "start", "done"),
            job("b1", UNIT_STARTED, "shutdown.target", 233, "start", "done"),
            job("b1", UNIT_STARTED, "final.target", 198, "start", "done"),
        ]
        .concat();
        let judged = stops(journal.as_bytes());
        assert_eq!(
            judged,
            [Stop {
                boot: "b1".to_owned(),
                target: UNSAID_TARGET.to_owned(),
                read_whole: true,
                found: vec![
                    Found::StartedInTheStop {
                        unit: "console-setup.service".to_owned(),
                        job: 115,
                    },
                    Found::Failed {
                        unit: "srv.mount".to_owned(),
                        result: "failed".to_owned(),
                    },
                ],
                cut_short: Vec::new(),
                said_again: Vec::new(),
            }]
        );
        // Its chain's own starts below the lowest said are no starts queued
        // before it: its final target's service, numbered before
        // `final.target`.
        let service = [
            journal.clone(),
            job(
                "b1",
                UNIT_STARTED,
                "systemd-reboot.service",
                197,
                "start",
                "done",
            ),
        ]
        .concat();
        assert_eq!(stops(service.as_bytes())[0].found.len(), 2);
        // Without `final.target` reached, no stop: a boot that ran on.
        let running = [
            job("b2", UNIT_STARTED, JOURNAL_HANDED, 10, "start", "done"),
            job("b2", UNIT_STARTED, "shutdown.target", 233, "start", "done"),
        ]
        .concat();
        assert_eq!(stops(running.as_bytes()), []);
    }

    #[test]
    fn a_boot_that_stopped_twice_holds_both_stops() {
        // Technique: state transition (a soft reboot, then a reboot, in one
        // boot). Oracle: systemd.special(7): a soft reboot keeps the boot,
        // and the userspace started after it numbers its jobs anew.
        let soft = [
            job("b1", UNIT_STARTED, JOURNAL_HANDED, 10, "start", "done"),
            job("b1", UNIT_STOPPING, "a.service", 301, "stop", ""),
            job(
                "b1",
                UNIT_STARTED,
                "soft-reboot.target",
                300,
                "start",
                "done",
            ),
            job("b1", UNIT_STARTED, JOURNAL_HANDED, 12, "start", "done"),
            job("b1", UNIT_STARTED, "multi-user.target", 5, "start", "done"),
            job("b1", UNIT_STOPPING, "a.service", 201, "stop", ""),
            job("b1", UNIT_STARTED, "reboot.target", 200, "start", "done"),
        ]
        .concat();
        let judged = stops(soft.as_bytes());
        let targets: Vec<&str> = judged.iter().map(|stop| stop.target.as_str()).collect();
        assert_eq!(targets, ["soft-reboot.target", "reboot.target"]);
        assert!(
            judged
                .iter()
                .all(|stop| stop.read_whole && stop.found.is_empty())
        );
    }

    #[test]
    fn only_a_boot_that_reached_a_final_target_holds_a_stop() {
        // Technique: equivalence classes of a boot's end (a final target
        // reached, a target that is no stop's, the final target's job not a
        // start or not said by systemd, nothing), across boots in the
        // journal's order. Oracle: systemd.special(7)'s final targets.
        let running = job("b0", UNIT_STARTED, "multi-user.target", 2, "start", "done");
        let not_a_start = job("b2", UNIT_STOPPED, "reboot.target", 9, "stop", "done");
        let not_systemd_s = entry(
            "b3",
            &[
                ("_PID", "88"),
                ("MESSAGE_ID", UNIT_STARTED),
                ("UNIT", "halt.target"),
                ("JOB_ID", "7"),
                ("JOB_TYPE", "start"),
            ],
        );
        let no_boot = "MESSAGE=no boot named\n\n";
        let journal = [
            running,
            stopped("b1", 10, ""),
            not_a_start,
            not_systemd_s,
            no_boot.to_owned(),
            stopped("b4", 11, ""),
        ]
        .concat();
        let boots: Vec<String> = stops(journal.as_bytes())
            .into_iter()
            .map(|stop| stop.boot)
            .collect();
        assert_eq!(boots, ["b1", "b4"]);
        assert_eq!(stops(b""), []);
    }

    #[test]
    fn the_stops_a_console_shows_ended_are_counted_by_the_kernel_s_lines() {
        // Technique: equivalence classes of a console's lines (each of the
        // kernel's three ends, another line of its stop, none). Oracle:
        // kernel/reboot.c's lines, as the console shows them.
        let console = "[    7.19] reboot: Restarting system\n[    7.20] reboot: machine restart\n\
                       [    3.00] systemd[1]: Started a.service\n[   99.10] reboot: Power down\n\
                       [   99.20] reboot: System halted\n";
        assert_eq!(stopped_on(console), 3);
        assert_eq!(stopped_on("nothing of a stop\n"), 0);
    }

    /// A machine's own journal held against its console: three starts, the
    /// first two ended by a restart each.
    mod handed_over {
        use super::{JOURNAL_HANDED, UNIT_STARTED, UNIT_STOPPING, entry, job, stopped};
        use crate::stops::{Unhanded, every_stop_handed_over, last_start};

        /// What the console of a machine shows of its two restarts.
        const RESTARTED_TWICE: &str = "[    9.10] reboot: Restarting system\n\
                                       [   21.70] reboot: Restarting system\n";

        /// The third start, still running: its hand-over's start and an
        /// entry of the test daemon's.
        fn running(boot: &str) -> String {
            [
                job(boot, UNIT_STARTED, JOURNAL_HANDED, 10, "start", "done"),
                entry(
                    boot,
                    &[("_PID", "700"), ("_SYSTEMD_UNIT", "atomos-testd.service")],
                ),
            ]
            .concat()
        }

        /// The stop of the boot `boot` cut before its last unit ended: begun,
        /// and nothing of it after its first job's entry handed over.
        fn cut_in_its_stop(boot: &str) -> String {
            [
                job(boot, UNIT_STARTED, JOURNAL_HANDED, 10, "start", "done"),
                job(boot, UNIT_STOPPING, "atomos-testd.service", 301, "stop", ""),
            ]
            .concat()
        }

        #[test]
        fn a_machine_restarted_twice_is_read_at_its_last_start_alone() {
            // Technique: a scenario of three starts, the first two ended by
            // a restart each, the third running. Oracle: the console's two
            // restarts, so the third start's entries, by their `_BOOT_ID`.
            let own = [stopped("b1", 10, ""), stopped("b2", 11, ""), running("b3")].concat();
            let last = last_start(own.as_bytes(), RESTARTED_TWICE).expect("handed over whole");
            assert_eq!(last.len(), 2);
            assert!(
                last.iter()
                    .all(|entry| entry.text("_BOOT_ID") == Some("b3"))
            );
            assert_eq!(last[1].text("_SYSTEMD_UNIT"), Some("atomos-testd.service"));
            // One entry a start cut short at the start's end, as the next
            // start's first may be read with it, is a cut where a start ends.
            let cut_once = [
                stopped("b1", 10, ""),
                "_PID=1\nMESSAGE=cut by the restart\n\n".to_owned(),
                stopped("b2", 11, ""),
                running("b3"),
            ]
            .concat();
            assert_eq!(
                last_start(cut_once.as_bytes(), RESTARTED_TWICE).map(|last| last.len()),
                Ok(2)
            );
        }

        #[test]
        fn a_journal_cut_before_a_start_s_end_is_said_cut() {
            // Technique: a breaker each way the hand-over can be cut: in the
            // second start's stop, before the third start, in the third
            // start's own stop once the machine is powered off, and in more
            // entries than one a start. Oracle: the console, which the
            // hand-over does not pass through.
            let in_the_second =
                [stopped("b1", 10, ""), cut_in_its_stop("b2"), running("b3")].concat();
            assert_eq!(
                last_start(in_the_second.as_bytes(), RESTARTED_TWICE),
                Err(Unhanded::Stops {
                    shown: 2,
                    handed: 1
                })
            );
            let before_the_third = [stopped("b1", 10, ""), stopped("b2", 11, "")].concat();
            assert_eq!(
                last_start(before_the_third.as_bytes(), RESTARTED_TWICE),
                Err(Unhanded::Starts {
                    shown: 2,
                    starts: 2
                })
            );
            // Powered off: the third start's stop shown ended, and cut.
            let powered_off = format!("{RESTARTED_TWICE}[   40.00] reboot: Power down\n");
            let whole = [
                stopped("b1", 10, ""),
                stopped("b2", 11, ""),
                stopped("b3", 12, ""),
            ]
            .concat();
            assert_eq!(
                every_stop_handed_over(whole.as_bytes(), &powered_off),
                Ok(())
            );
            let in_the_last = [
                stopped("b1", 10, ""),
                stopped("b2", 11, ""),
                cut_in_its_stop("b3"),
            ]
            .concat();
            let said = every_stop_handed_over(in_the_last.as_bytes(), &powered_off);
            assert_eq!(
                said,
                Err(Unhanded::Stops {
                    shown: 3,
                    handed: 2
                })
            );
            assert_eq!(
                said.map_err(|unhanded| unhanded.to_string()),
                Err(
                    "the console shows 3 stop(s) ended, and the journal holds 2 of them".to_owned()
                )
            );
            let cut_often = [
                stopped("b1", 10, ""),
                "_PID=1\nMESSAGE=cut\n\n".repeat(4),
                stopped("b2", 11, ""),
                running("b3"),
            ]
            .concat();
            assert_eq!(
                last_start(cut_often.as_bytes(), RESTARTED_TWICE),
                Err(Unhanded::Unaddressed {
                    entries: 4,
                    starts: 3
                })
            );
            assert_eq!(
                Unhanded::Starts {
                    shown: 2,
                    starts: 2
                }
                .to_string(),
                "the console shows 2 stop(s) ended and a start after them, and the journal \
                 holds entries of 2 start(s)"
            );
            assert_eq!(
                Unhanded::Unaddressed {
                    entries: 4,
                    starts: 3
                }
                .to_string(),
                "4 entries do not end in their time since the boot, more than one for each of \
                 3 start(s)"
            );
        }
    }
}
