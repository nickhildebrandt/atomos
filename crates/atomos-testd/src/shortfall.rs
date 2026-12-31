// SPDX-License-Identifier: Apache-2.0

//! The machine's memory taken by root's own hog (`exhaustion:out_of_memory`,
//! decision 0354; speed-r8): a shortage of the whole machine, which only
//! the kernel's out-of-memory killer answers, made so that the killer must
//! choose among what runs.
//!
//! The hog stands out of the killer's reach itself -- its claim starts it
//! at `oom_score_adj` -1000, and reads that it is -- and takes memory no
//! compressor shrinks ([`crate::fill`]'s words), a step at a time and no
//! faster than its pace, so that the machine's compressed swap holds none
//! of it for less and the killer ends one process after another as the
//! memory runs out. It stops before each step on the first of:
//!
//! - **the decoy ended**: a process of the claim's own, at the least
//!   weight the killer still takes (-999) -- among the last the kernel
//!   picks of everything it may, so that its end says the kernel has ended
//!   every process that scored above it. Its memory,
//!   freed by its end, is the room the hog's last step and the machine
//!   meanwhile are given: the hog never asks for memory once nothing is left
//!   for the killer, where the kernel would panic;
//! - **a kept process ended**: a main process of the protected list, which
//!   the kernel should never have picked -- the hog takes nothing more;
//! - **its time ran out**: the kernel ended no decoy within it.
//!
//! Each end is said on one line with what the hog took, and in its exit
//! status: 0, 3 and 2.

use std::os::fd::OwnedFd;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, Generic, PostAction};
use atomos_syscall::process::{PidfdFlags, pidfd_ended, pidfd_open};
use atomos_syscall_process::process::Pid;
use atomos_syscall_process::random::Seeded;

use crate::fill::SEED;

/// What the hog takes at a time: a mebibyte, so that the decoy's end is
/// seen within a step of it, well inside the memory the decoy leaves.
const STEP: usize = 1 << 20;

/// The words in a step.
const WORDS: usize = STEP / size_of::<u64>();

/// The exit status where a kept process ended.
const KEPT_ENDED: u8 = 3;

/// The exit status where the hog's time ran out.
const TIME_RAN_OUT: u8 = 2;

/// What the hog is told: how long it takes memory at the most, how many
/// mebibytes a second at the most, the decoy, and the processes kept.
#[derive(Debug, PartialEq, Eq)]
struct Told {
    /// How long it takes memory at the most.
    within: Duration,
    /// Its pace, in mebibytes a second.
    pace: u32,
    /// The decoy, whose end ends the hog.
    decoy: Pid,
    /// The processes kept, any of whose ends ends the hog.
    kept: Vec<Pid>,
}

/// How a hog's taking ended.
#[derive(Debug, PartialEq, Eq)]
enum Ended {
    /// The kernel ended the decoy.
    Decoy,
    /// A kept process ended.
    Kept(Pid),
    /// Its time ran out.
    TimeRanOut,
}

/// `take-memory <seconds> <mebibytes-a-second> <decoy> [<kept>...]`: the
/// machine's memory taken until the decoy ends, a kept process ends, or
/// the seconds are over -- whichever comes first -- and said; what it
/// could not do, its usage among it, said on standard error by
/// [`crate::program::exited`].
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn take_memory(arguments: &[String]) -> ExitCode {
    let Some(told) = told(arguments) else {
        return crate::program::exited(
            "take-memory",
            Err("usage: take-memory <seconds> <mebibytes-a-second> <decoy> [<kept>...]".to_owned()),
        );
    };
    match taken(&told) {
        Ok((ended, mebibytes)) => {
            let (line, status) = said(&ended, mebibytes, &told);
            println!("{line}");
            ExitCode::from(status)
        }
        Err(why) => crate::program::exited("take-memory", Err(why)),
    }
}

/// What `arguments` tell the hog, where they tell it whole: seconds and a
/// pace above nought, and processes by their IDs.
fn told(arguments: &[String]) -> Option<Told> {
    let [seconds, pace, decoy, kept @ ..] = arguments else {
        return None;
    };
    let pid = |word: &String| word.parse().ok().and_then(Pid::from_raw);
    Some(Told {
        within: Duration::from_secs(seconds.parse().ok().filter(|seconds| *seconds > 0)?),
        pace: pace.parse().ok().filter(|pace| *pace > 0)?,
        decoy: pid(decoy)?,
        kept: kept.iter().map(pid).collect::<Option<_>>()?,
    })
}

/// The line that says how `ended` came, the hog having taken `mebibytes`,
/// and the exit status it ends with.
fn said(ended: &Ended, mebibytes: usize, told: &Told) -> (String, u8) {
    let took = format!("atomos-testd took {mebibytes} MiB");
    match ended {
        Ended::Decoy => (
            format!(
                "{took}: the kernel ended the decoy, process {}",
                told.decoy.as_raw_nonzero()
            ),
            0,
        ),
        Ended::Kept(pid) => (
            format!(
                "{took}: process {}, which was kept, ended",
                pid.as_raw_nonzero()
            ),
            KEPT_ENDED,
        ),
        Ended::TimeRanOut => (
            format!(
                "{took} in {} s, and the kernel ended no decoy",
                told.within.as_secs()
            ),
            TIME_RAN_OUT,
        ),
    }
}

/// Memory taken as `told` says, until its taking ends: how it ended, and
/// how many mebibytes it took. Each process it watches is named by a
/// descriptor of its own, opened before the first step, so that no other
/// process that takes its ID later is mistaken for it.
fn taken(told: &Told) -> Result<(Ended, usize), String> {
    let watched = |pid: Pid| {
        pidfd_open(pid, PidfdFlags::empty()).map_err(|errno| {
            format!(
                "process {} could not be watched: {}",
                pid.as_raw_nonzero(),
                atomos_error::said(&errno)
            )
        })
    };
    let decoy = watched(told.decoy)?;
    let kept: Vec<(Pid, OwnedFd)> = told
        .kept
        .iter()
        .map(|pid| watched(*pid).map(|fd| (*pid, fd)))
        .collect::<Result<_, _>>()?;
    let mut waits = watching(&decoy, &kept)?;
    let began = Instant::now();
    let mut words = Seeded::new(SEED);
    let mut held: Vec<Vec<u64>> = Vec::new();
    loop {
        if let Some(ended) = ending(&decoy, &kept, began.elapsed(), told.within) {
            return Ok((ended, held.len()));
        }
        let due = due(held.len(), told.pace);
        if let Some(early) = due
            .checked_sub(began.elapsed())
            .filter(|early| !early.is_zero())
        {
            awaited(&mut waits, early);
            continue;
        }
        let mut step = Vec::with_capacity(WORDS);
        step.extend(std::iter::repeat_with(|| words.draw()).take(WORDS));
        held.push(step);
    }
}

/// The loop the hog waits on between its steps (decision 0149): a source
/// for the decoy and one for each kept process, each a descriptor of its
/// own of the process's, which becomes readable as the process ends
/// (`pidfd_open(2)`). A source does nothing but end the wait, and leaves the
/// loop once it has: the next look says which process ended ([`ending`]).
fn watching(decoy: &OwnedFd, kept: &[(Pid, OwnedFd)]) -> Result<EventLoop<()>, String> {
    let unmade = |error: &dyn std::error::Error| {
        format!(
            "the hog's wait could not be made: {}",
            atomos_error::said(error)
        )
    };
    let waits = EventLoop::new().map_err(|error| unmade(&error))?;
    for watched in std::iter::once(decoy).chain(kept.iter().map(|(_, fd)| fd)) {
        let own = watched.try_clone().map_err(|error| unmade(&error))?;
        waits
            .handle()
            .insert_source(Generic::<OwnedFd, std::io::Error>::new(own), |_, ()| {
                Ok(PostAction::Remove)
            })
            .map_err(|error| unmade(&error))?;
    }
    Ok(waits)
}

/// The hog held to its pace: waited for on `waits`, `early` at the most,
/// until the decoy or a kept process ends, either of which the next look
/// sees ([`ending`]). A wait the kernel refused is over at once, as is one
/// interrupted, and every wait after one that failed: the next look comes
/// sooner, never later.
fn awaited(waits: &mut EventLoop<()>, early: Duration) {
    let _ = waits.dispatch(Some(early), &mut ());
}

/// How the taking ends now, if it does: the decoy ended, a kept process
/// ended, or `elapsed` reached `within` -- asked in that order, so that a
/// decoy that ended as the time ran out counts. A process whose end could
/// not be asked is taken for ended: the hog takes nothing more where it
/// cannot tell, and its claim reads the decoy's own end beside it.
fn ending(
    decoy: &OwnedFd,
    kept: &[(Pid, OwnedFd)],
    elapsed: Duration,
    within: Duration,
) -> Option<Ended> {
    let gone = |fd: &OwnedFd| pidfd_ended(fd).unwrap_or(true);
    if gone(decoy) {
        return Some(Ended::Decoy);
    }
    kept.iter()
        .find(|(_, fd)| gone(fd))
        .map(|(pid, _)| Ended::Kept(*pid))
        .or_else(|| (elapsed >= within).then_some(Ended::TimeRanOut))
}

/// When, from the hog's start, it may take its step after `taken` steps at
/// `pace` mebibytes a second: no sooner than its pace lets it.
fn due(taken: usize, pace: u32) -> Duration {
    let mebibytes = u64::try_from(taken).unwrap_or(u64::MAX);
    Duration::from_millis(mebibytes.saturating_mul(1000) / u64::from(pace))
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::process::Pid;

    use super::{Ended, KEPT_ENDED, TIME_RAN_OUT, due, said, told};

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    fn pid(raw: i32) -> Pid {
        Pid::from_raw(raw).expect("a pid")
    }

    /// Requirement: the hog is told its time, its pace, its decoy and the
    /// processes kept, and nothing less or other. Technique: equivalence
    /// partitioning -- whole, with none kept, and each word missing or no
    /// number. Oracle: the usage line's words.
    #[test]
    fn the_hog_is_told_its_time_its_pace_its_decoy_and_what_is_kept() {
        let whole = told(&words(&["180", "256", "41", "7", "9"])).expect("told whole");
        assert_eq!(whole.within.as_secs(), 180);
        assert_eq!(
            (whole.pace, whole.decoy, whole.kept),
            (256, pid(41), vec![pid(7), pid(9)])
        );
        assert_eq!(
            told(&words(&["5", "1", "41"])).map(|told| told.kept),
            Some(Vec::new())
        );
        for refused in [
            &[][..],
            &["180", "256"],
            &["0", "256", "41"],
            &["180", "0", "41"],
            &["many", "256", "41"],
            &["180", "fast", "41"],
            &["180", "256", "0"],
            &["180", "256", "41", "nobody"],
        ] {
            assert_eq!(told(&words(refused)), None, "{refused:?}");
        }
    }

    /// Requirement: the hog takes no step sooner than its pace lets it.
    /// Technique: boundary values -- none taken, one, and a second's worth.
    /// Oracle: steps over the pace, in seconds.
    #[test]
    fn a_step_is_due_no_sooner_than_the_pace_lets_it() {
        assert_eq!(due(0, 256).as_millis(), 0);
        assert_eq!(due(1, 1000).as_millis(), 1);
        assert_eq!(due(256, 256).as_millis(), 1000);
        assert_eq!(due(usize::MAX, 1).as_millis(), u128::from(u64::MAX));
    }

    /// Requirement: each end is said with what the hog took, and in its own
    /// exit status. Technique: one case of each end. Oracle: the lines the
    /// claim reads.
    #[test]
    fn each_end_is_said_with_what_was_taken_and_its_own_status() {
        let told = told(&words(&["180", "256", "41", "7"])).expect("told whole");
        assert_eq!(
            said(&Ended::Decoy, 12, &told),
            (
                "atomos-testd took 12 MiB: the kernel ended the decoy, process 41".to_owned(),
                0
            )
        );
        assert_eq!(
            said(&Ended::Kept(pid(7)), 3, &told),
            (
                "atomos-testd took 3 MiB: process 7, which was kept, ended".to_owned(),
                KEPT_ENDED
            )
        );
        assert_eq!(
            said(&Ended::TimeRanOut, 0, &told),
            (
                "atomos-testd took 0 MiB in 180 s, and the kernel ended no decoy".to_owned(),
                TIME_RAN_OUT
            )
        );
    }
}
