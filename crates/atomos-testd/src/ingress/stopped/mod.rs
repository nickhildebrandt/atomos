// SPDX-License-Identifier: Apache-2.0

//! Runs of the ingress program stopped and continued while they run: what
//! `atomos_ingress::xdp::runs` relies on, asked of the machine's own kernel
//! as part of `xdp-verdicts` (docs/boot/testd.md) -- that the kernel ends a
//! run of many a signal falls into with `EINTR` and does not restart it,
//! that the run made again comes to the program's verdict, and that a run
//! of one is never cut short.
//!
//! **How.** A stop and a continue (`SIGSTOP`, `SIGCONT`) cut a run short
//! with no handler installed, which would take `unsafe`; and a stop stops
//! every thread of the process it is sent to. So the runs are made in a
//! process of their own -- this daemon again, as [`COMMAND`], on an
//! instance of the image's program loaded there afresh ([`serving`]) --
//! and the daemon stops and continues it ([`asking`]). A stop is continued
//! only once the process is stopped -- its parent, the daemon, told so by
//! the kernel (`waitid(2)` with `WSTOPPED`, [`asking::Stops`]): its one
//! thread has then left the code that runs the program, so the stop never
//! lingers into the next run. And while it is stopped, the daemon reads
//! where it stopped (`/proc/<pid>/syscall`): in the `bpf` call that runs
//! the program on a frame, or anywhere else. Only a stop that fell into
//! that call is evidence, so only those are judged:
//!
//! - **A run of many**: [`STOPPED`] runs, which the daemon stops once,
//!   a few milliseconds after the process says it begins -- again, until a
//!   stop falls into the call. It holds where the kernel cut that run short
//!   and the run made again came to the program's verdict.
//! - **Runs of one**: made one after another for a while, a round, while
//!   the daemon stops and continues the process over and over -- again,
//!   round after round, until enough stops fell into the call. They hold
//!   where none was cut short and each came to the program's verdict.
//!
//! **The line between them.** The daemon tells the process what to run, a
//! line on its standard input -- [`MANY`] or [`ONES`] -- and the process
//! says what came of it, lines on its standard output ([`Said`]): that it
//! begins, then what the runs came to or why they failed. The process ends
//! when its standard input does. Every wait for it ends: the daemon's, all
//! together, within a bound of its own.

pub(crate) mod asking;
pub(crate) mod serving;

use std::collections::BTreeSet;
use std::fmt;

use super::PASS;

/// The command the daemon is started again as, to make the runs.
pub(crate) const COMMAND: &str = "xdp-stopped";

/// How often the frame is run in a run of many: at a frame's hundreds of
/// nanoseconds in a machine under QEMU, a tenth of a second and more.
pub(crate) const STOPPED: u32 = 1_000_000;

/// What the daemon tells the process: a run of many.
pub(crate) const MANY: &str = "many";

/// And a round of runs of one.
pub(crate) const ONES: &str = "ones";

/// What the stopped runs came to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Stopped {
    /// How many runs of many were stopped, until a stop fell into one.
    pub(crate) rounds: u32,
    /// The verdict of the one it fell into, and how often the kernel cut
    /// it short.
    pub(crate) many: (u32, u32),
    /// How many runs of one were made, in all rounds.
    pub(crate) ones: u32,
    /// How often the kernel cut one short.
    pub(crate) ones_interrupted: u32,
    /// The verdicts they came to.
    pub(crate) ones_verdicts: BTreeSet<u32>,
    /// How many stops fell into a run of one, and how many were sent while
    /// they were made.
    pub(crate) stops: (u32, u32),
}

/// What the process says: a line each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Said {
    /// That it begins what it was told: `running`.
    Running,
    /// What a run of many came to, its verdict and how often the kernel cut
    /// it short: `ran <verdict> <interruptions>`.
    Ran(u32, u32),
    /// What runs of one came to: how many were made, how often the kernel
    /// cut one short, and the verdicts they came to: `ones <made>
    /// <interruptions> <verdict>...`.
    Ones(u32, u32, BTreeSet<u32>),
    /// Why it could not: `failed <why>`.
    Failed(String),
}

impl fmt::Display for Said {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => write!(out, "running"),
            Self::Ran(verdict, interruptions) => write!(out, "ran {verdict} {interruptions}"),
            Self::Ones(made, interruptions, verdicts) => {
                write!(out, "ones {made} {interruptions}")?;
                verdicts
                    .iter()
                    .try_for_each(|verdict| write!(out, " {verdict}"))
            }
            Self::Failed(why) => write!(out, "failed {why}"),
        }
    }
}

impl Said {
    /// `line` read as [`Said`] writes it.
    ///
    /// # Errors
    ///
    /// The line, where it is none of them.
    pub(crate) fn read(line: &str) -> Result<Self, String> {
        let unread = || format!("the runs' process said {line:?}");
        let numbers = |words: &str| -> Result<Vec<u32>, String> {
            words
                .split(' ')
                .map(|word| word.parse().map_err(|_| unread()))
                .collect()
        };
        if line == "running" {
            return Ok(Self::Running);
        }
        if let Some(why) = line.strip_prefix("failed ") {
            return Ok(Self::Failed(why.to_owned()));
        }
        if let Some(rest) = line.strip_prefix("ran ")
            && let [verdict, interruptions] = numbers(rest)?[..]
        {
            return Ok(Self::Ran(verdict, interruptions));
        }
        if let Some(rest) = line.strip_prefix("ones ") {
            let numbers = numbers(rest)?;
            if let [made, interruptions, ref verdicts @ ..] = numbers[..]
                && !verdicts.is_empty()
            {
                return Ok(Self::Ones(
                    made,
                    interruptions,
                    verdicts.iter().copied().collect(),
                ));
            }
        }
        Err(unread())
    }
}

/// What the stopped runs say of the kernel, said beside the measured costs.
///
/// # Errors
///
/// What the kernel did that `atomos_ingress::xdp::runs` does not rely on.
pub(crate) fn judged(stopped: &Stopped) -> Result<String, String> {
    let (verdict, interruptions) = stopped.many;
    if interruptions == 0 {
        return Err(format!(
            "a stop fell into a run of {STOPPED} (round {}), and the kernel did not cut it \
             short: it ended the call with no EINTR",
            stopped.rounds
        ));
    }
    if verdict != PASS {
        return Err(format!(
            "a run of {STOPPED} cut short and made again was {}, where it is to pass",
            super::word(verdict)
        ));
    }
    if stopped.ones_interrupted > 0 {
        return Err(format!(
            "the kernel cut {} of {} runs of one short, which it is to count done before it \
             looks for a signal",
            stopped.ones_interrupted, stopped.ones
        ));
    }
    if stopped.ones_verdicts != BTreeSet::from([PASS]) {
        let words: Vec<String> = stopped
            .ones_verdicts
            .iter()
            .map(|verdict| super::word(*verdict))
            .collect();
        return Err(format!(
            "runs of one stopped and continued were {}, where each is to pass",
            words.join(" and ")
        ));
    }
    let (landed, sent) = stopped.stops;
    Ok(format!(
        "stopped and continued, a run of {STOPPED} a stop fell into in round {} was cut short \
         {} and made again to its verdict, and {} runs of one none of the {landed} times a stop \
         fell into one, of {sent} stops",
        stopped.rounds,
        times(interruptions),
        stopped.ones,
    ))
}

/// How often, as a person says it.
fn times(count: u32) -> String {
    match count {
        1 => "once".to_owned(),
        many => format!("{many} times"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{STOPPED, Said, Stopped, judged};
    use crate::ingress::{DROP, PASS};

    #[test]
    fn what_the_process_says_is_read_as_it_is_written() {
        for said in [
            Said::Running,
            Said::Ran(PASS, 1),
            Said::Ones(31_245, 0, BTreeSet::from([PASS])),
            Said::Ones(7, 2, BTreeSet::from([DROP, PASS])),
            Said::Failed("the kernel refused to run the program".to_owned()),
        ] {
            assert_eq!(Said::read(&said.to_string()), Ok(said));
        }
        assert_eq!(Said::Ran(2, 1).to_string(), "ran 2 1");
        assert_eq!(
            Said::Ones(5, 0, BTreeSet::from([2])).to_string(),
            "ones 5 0 2"
        );
        for line in [
            "",
            "ran 2",
            "ran 2 1 0",
            "ran two 1",
            "ones 5 0",
            "ones 5",
            "begun",
        ] {
            assert_eq!(
                Said::read(line),
                Err(format!("the runs' process said {line:?}")),
                "{line}"
            );
        }
    }

    /// Runs that held: a stop fell into the run of many in round `rounds`,
    /// which was cut short once; 900 runs of one passed, 12 stops of 40 fell
    /// into one.
    fn held(rounds: u32) -> Stopped {
        Stopped {
            rounds,
            many: (PASS, 1),
            ones: 900,
            ones_interrupted: 0,
            ones_verdicts: BTreeSet::from([PASS]),
            stops: (12, 40),
        }
    }

    #[test]
    fn stopped_runs_hold_where_the_kernel_did_what_the_runs_rely_on_and_say_it() {
        assert_eq!(
            judged(&held(1)),
            Ok(format!(
                "stopped and continued, a run of {STOPPED} a stop fell into in round 1 was cut \
                 short once and made again to its verdict, and 900 runs of one none of the 12 \
                 times a stop fell into one, of 40 stops"
            ))
        );
        let twice = Stopped {
            many: (PASS, 2),
            ..held(3)
        };
        assert_eq!(
            judged(&twice),
            Ok(format!(
                "stopped and continued, a run of {STOPPED} a stop fell into in round 3 was cut \
                 short 2 times and made again to its verdict, and 900 runs of one none of the 12 \
                 times a stop fell into one, of 40 stops"
            ))
        );
    }

    #[test]
    fn stopped_runs_fail_where_the_kernel_did_otherwise_and_say_what() {
        let failed = |stopped: Stopped| judged(&stopped).expect_err("a failure");
        assert_eq!(
            failed(Stopped {
                many: (PASS, 0),
                ..held(2)
            }),
            format!(
                "a stop fell into a run of {STOPPED} (round 2), and the kernel did not cut it \
                 short: it ended the call with no EINTR"
            )
        );
        assert_eq!(
            failed(Stopped {
                many: (DROP, 1),
                ..held(1)
            }),
            format!("a run of {STOPPED} cut short and made again was dropped, where it is to pass")
        );
        assert_eq!(
            failed(Stopped {
                ones_interrupted: 3,
                ..held(1)
            }),
            "the kernel cut 3 of 900 runs of one short, which it is to count done before it \
             looks for a signal"
        );
        assert_eq!(
            failed(Stopped {
                ones_verdicts: BTreeSet::from([DROP, PASS]),
                ..held(1)
            }),
            "runs of one stopped and continued were dropped and passed, where each is to pass"
        );
    }
}
