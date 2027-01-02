// SPDX-License-Identifier: Apache-2.0

//! A machine settling after a test's act (decision 0277 §3, F2 (b)): every
//! derived claim that held asked again, round after round, until each holds
//! again or the settling's time is over, and the first round after a
//! disturbance or an act -- the machines' first of a boot after one that
//! starts them again -- waited for as long as that round takes.

use std::time::Duration;

use atomos_error::Error;
use atomos_provider_simulator::Concentrator;

use super::super::qemu::Asked;
use super::{Disturbance, Held, RECOVERING, asked_beside, lost};

/// How long a machine is given to settle after a test's act: every derived
/// claim that held before it asked again, round after round, until each
/// holds again (decision 0277 §3, F2 (b)).
pub(crate) const SETTLING: Duration = Duration::from_mins(5);

/// The first round after a disturbance or a test's act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstRound {
    /// A round after a disturbance: waited for [`RECOVERING`], and within
    /// the settling's time.
    Again,
    /// The machines' first round of the boot -- after a disturbance that
    /// starts the machine again, or where a world held to the main world's
    /// record asked none as it started --: waited for a first round's time
    /// ([`crate::testing::PROBING`]), as the main world's is, and a
    /// settling's time begins where it ends (REQ-TEST-909; decision 0277
    /// §3, by the coordinator's ruling of 2026-12-26, for every boot): what
    /// a machine does a while after its start, it does in that round -- a
    /// claim of a unit that starts after `time-sync.target`, which a world
    /// of no time server reaches only once the time service gives up
    /// waiting, three minutes after its start (realuse-r11 story 7).
    OfTheBoot,
}

impl FirstRound {
    /// The first round after `what`, of machines whose next round was
    /// `next` before it: the machine's first of the boot where `what` starts
    /// it again ([`Disturbance::restarts`]), else `next` -- the first of the
    /// boot still where they asked none since they started, as a world held
    /// to the main world's record asks none at its start.
    pub(crate) const fn after(what: Disturbance, next: Self) -> Self {
        if what.restarts() {
            Self::OfTheBoot
        } else {
            next
        }
    }

    /// How long it is waited for.
    pub(crate) const fn patience(self) -> Duration {
        match self {
            Self::Again => RECOVERING,
            Self::OfTheBoot => crate::testing::PROBING,
        }
    }
}

/// What the run notes of a test's step, of how the settling after it began
/// ([`crate::testing::steps`]): which round, and how long it was waited for.
impl std::fmt::Display for FirstRound {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let round = match self {
            Self::Again => "a round after a disturbance",
            Self::OfTheBoot => "the machines' first round of the boot",
        };
        write!(
            formatter,
            "{round}, waited for up to {}",
            atomos_output::duration(self.patience())
        )
    }
}

/// Every claim of `held` asked of both machines again -- the image's and
/// the prober, where there is one, across the networks `dialled` -- round
/// after round, until each holds again or `within` is over: each round as
/// long as the machines take to answer it, the daemons' own settling within
/// it, the first as `first` says and every later one waited for
/// [`RECOVERING`]. Those that did not hold in the last round, each with
/// where it was written; none where the machine settled.
///
/// # Errors
///
/// A machine that does not answer a round in time.
pub(crate) fn settled(
    machines: (&mut dyn Asked, Option<&mut dyn Asked>),
    dialled: &[(&str, &Concentrator)],
    held: &Held,
    timing: (FirstRound, Duration),
) -> Result<Vec<(String, String)>, Error> {
    let origin = std::time::Instant::now();
    settled_by(machines, dialled, held, timing, &mut || origin.elapsed())
}

/// [`settled`], its time read by `now`: how long since an origin of its
/// own.
fn settled_by(
    (image, mut prober): (&mut dyn Asked, Option<&mut dyn Asked>),
    dialled: &[(&str, &Concentrator)],
    held: &Held,
    (first, within): (FirstRound, Duration),
    now: &mut dyn FnMut() -> Duration,
) -> Result<Vec<(String, String)>, Error> {
    let mut started = now();
    let mut round = first;
    loop {
        let again = asked_beside(
            &mut *image,
            prober
                .as_mut()
                .map(|prober| &mut **prober as &mut dyn Asked),
            (dialled, &held.tests),
            ("again", round.patience()),
        )?;
        let at = now();
        if round == FirstRound::OfTheBoot {
            started = at;
        }
        round = FirstRound::Again;
        let lost = lost(held, &again);
        if lost.is_empty() || at.saturating_sub(started) >= within {
            return Ok(lost);
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_error::Error;
    use atomos_monotonic::Clock;

    use super::super::tests::reading;
    use super::super::{Disturbance, Held};
    use crate::testing::tests::scripted::Scripted;

    /// A claim that held, and a round of the image's daemon that finds it
    /// failed, one that finds it again, and one of the prober that holds
    /// its own.
    fn a_settling() -> (Held, &'static str, &'static str, &'static str) {
        let held = Held::derived(
            "TESTD ok dns:asks/lan [networks.role:4]\n",
            "TESTD probed ok ssh:closed/lan [ssh:2]\n",
            "",
        );
        let lost = "TESTD failed dns:asks/lan [networks.role:4]\tno answer\n\
                        TESTD summary 0 answered, 1 failed\n";
        let again = "TESTD ok dns:asks/lan [networks.role:4]\n\
                         TESTD summary 1 answered, 0 failed\n";
        let round = "TESTD probed ok ssh:closed/lan [ssh:2]\n\
                         TESTD probed summary 1 answered, 0 failed\n";
        (held, lost, again, round)
    }

    #[test]
    fn a_machine_is_asked_round_after_round_until_what_held_holds_again_or_the_bound_is_over() {
        // F2 (b) -- requirement: after a test's act, every derived claim that
        // held is asked again until it holds again, within a bound.
        // Technique: state transition -- a round that finds one lost, then
        // one that finds it again; and a bound already over after the
        // first. The image's round after a disturbance is waited for
        // RECOVERING, the prober's for its round of the boot's PROBING.
        // Oracle: the daemons' own lines, and the waits each was given.
        let (held, lost, again, round) = a_settling();
        let mut image = Scripted::saying(&[lost, again]);
        let mut prober = Scripted::saying(&[round, round]);
        let timing = (super::FirstRound::Again, super::SETTLING);
        let settled =
            super::settled((&mut image, Some(&mut prober)), &[], &held, timing).expect("settled");
        assert!(settled.is_empty(), "{settled:?}");
        assert_eq!(image.done, ["ask", "ask"]);
        assert_eq!(
            (image.waited, prober.waited),
            (
                vec![super::RECOVERING, super::RECOVERING],
                vec![crate::testing::PROBING, crate::testing::PROBING]
            )
        );
        let mut image = Scripted::saying(&[lost]);
        let mut prober = Scripted::saying(&[round]);
        let unsettled = super::settled(
            (&mut image, Some(&mut prober)),
            &[],
            &held,
            (super::FirstRound::Again, std::time::Duration::ZERO),
        )
        .expect("asked");
        assert_eq!(
            unsettled,
            [("dns:asks/lan".to_owned(), "networks.role:4".to_owned())]
        );
        assert_eq!(image.done, ["ask"]);
    }

    /// Requirement decision 0277 §3, by the coordinator's ruling of
    /// 2026-12-26: a held world's first settling begins with its machines'
    /// first round of the boot, waited for a first round's time, and its
    /// five minutes begin where that round ends. Technique: boundary value
    /// analysis on a scripted clock -- a first round of six minutes, then
    /// one that finds the claim again, passes (timed from the settling's
    /// start, it would have ended after the first). Oracle: the daemons'
    /// own lines, and the waits each was given.
    #[test]
    fn a_first_round_of_the_boot_longer_than_the_bound_is_asked_again_after_it() {
        let (held, lost, again, round) = a_settling();
        let mut image = Scripted::saying(&[lost, again]);
        let mut prober = Scripted::saying(&[round, round]);
        let timing = (super::FirstRound::OfTheBoot, super::SETTLING);
        let settled = super::settled_by(
            (&mut image, Some(&mut prober)),
            &[],
            &held,
            timing,
            &mut reading(&[0, 360, 420]),
        )
        .expect("settled");
        assert!(settled.is_empty(), "{settled:?}");
        assert_eq!(image.done, ["ask", "ask"]);
        assert_eq!(
            (image.waited, prober.waited),
            (
                vec![crate::testing::PROBING, super::RECOVERING],
                vec![crate::testing::PROBING, crate::testing::PROBING]
            )
        );
    }

    /// Requirement decision 0277 §3, by the coordinator's ruling of
    /// 2026-12-26: a claim still failing five minutes after the machines'
    /// first round of the boot ended fails the settling and is named.
    /// Technique: boundary value analysis on a scripted clock -- rounds
    /// that end 140 s and then 300 s after the first round's end. Oracle:
    /// the claim and where it was written, as the daemon said them.
    #[test]
    fn a_claim_failing_five_minutes_after_the_first_round_of_the_boot_is_named() {
        let (held, lost, _, round) = a_settling();
        let mut image = Scripted::saying(&[lost, lost, lost]);
        let mut prober = Scripted::saying(&[round, round, round]);
        let timing = (super::FirstRound::OfTheBoot, super::SETTLING);
        let unsettled = super::settled_by(
            (&mut image, Some(&mut prober)),
            &[],
            &held,
            timing,
            &mut reading(&[0, 360, 500, 660]),
        )
        .expect("asked");
        assert_eq!(
            unsettled,
            [("dns:asks/lan".to_owned(), "networks.role:4".to_owned())]
        );
        assert_eq!(image.done, ["ask", "ask", "ask"]);
    }

    /// The words of the disturbances that start the machine again, as the
    /// manual's "How a machine is tested" names them: its coverage run leaves
    /// out `alone`, `reset` and `reboot`, each of which starts the machine
    /// again.
    const RESTARTING: [&str; 3] = ["alone", "reset", "reboot"];

    /// Verifies: REQ-TEST-909. Technique: decision table over every act's
    /// word, as `--leave-out` and a step's `disturb:` name it, by the
    /// machines' next round before it. Oracle: [`RESTARTING`], and the
    /// bounds' own values -- fifteen minutes for a first round, five after a
    /// disturbance. Escape: ESC-65.
    ///
    /// The first round after an act that starts the machine again is its
    /// first of the boot, waited for a first round's time, as the main
    /// world's is; after any other, the machines' next round as it was -- a
    /// round after a disturbance where they asked one since they started,
    /// the first of the boot where they asked none, as a world held to the
    /// main world's record asks none at its start (rebootsettles, realuse-r11
    /// story 7).
    #[test]
    fn the_round_after_an_act_that_starts_the_machine_again_is_waited_for_as_a_boot_s() {
        use super::FirstRound::{Again, OfTheBoot};
        for what in Disturbance::ALL {
            let word = what.word();
            let restarts = RESTARTING.contains(&word);
            for (next, expected) in [
                (
                    Again,
                    if restarts {
                        (OfTheBoot, 15)
                    } else {
                        (Again, 5)
                    },
                ),
                (OfTheBoot, (OfTheBoot, 15)),
            ] {
                let first = super::FirstRound::after(what, next);
                assert_eq!(
                    (first, first.patience().as_secs() / 60),
                    expected,
                    "{word} after {next:?}"
                );
            }
        }
        // Every word of the oracle names an act of the table.
        let words: Vec<&str> = Disturbance::ALL.iter().map(|what| what.word()).collect();
        assert!(
            RESTARTING.iter().all(|word| words.contains(word)),
            "{words:?}"
        );
    }

    /// A machine whose daemon ends each round `takes` after it was asked, on
    /// the clock the settling reads, `clock`: a wait for the round shorter than
    /// that gives up once it is over, as a machine's console does
    /// ([`crate::testing::qemu::Running::until`]), the round not ended.
    struct Taking {
        line: Scripted,
        takes: std::time::Duration,
        clock: std::rc::Rc<std::cell::Cell<std::time::Duration>>,
    }

    impl super::Asked for Taking {
        fn said(&self) -> Result<String, atomos_error::Error> {
            super::Asked::said(&self.line)
        }

        fn tell(&mut self, line: &str) -> Result<(), atomos_error::Error> {
            super::Asked::tell(&mut self.line, line)
        }

        fn until(
            &mut self,
            waiting_for: &str,
            patience: std::time::Duration,
            enough: &dyn Fn(&str) -> bool,
        ) -> Result<String, atomos_error::Error> {
            self.clock.set(self.clock.get() + self.takes.min(patience));
            if patience < self.takes {
                return Err(Error::message(format!(
                    "image did not get as far as {waiting_for} in {}",
                    atomos_output::duration(patience)
                )));
            }
            super::Asked::until(&mut self.line, waiting_for, patience, enough)
        }

        fn told(
            &mut self,
            line: &str,
            patience: std::time::Duration,
            answered: &dyn Fn(&str) -> bool,
        ) -> Result<String, atomos_error::Error> {
            super::Asked::told(&mut self.line, line, patience, answered)
        }

        fn clock(&self) -> &dyn Clock {
            super::Asked::clock(&self.line)
        }
    }

    /// Verifies: REQ-TEST-909. Technique: boundary value analysis on the
    /// clock the settling reads, which the machine's round moves -- no test
    /// waits. Oracle: realuse-r11 story 7, a held world's first round on its
    /// line after `disturb: reboot` still running when five minutes of the
    /// host's were over ("image did not get as far as every claim answered
    /// again in 5 min 00 s"). Escape: ESC-65.
    ///
    /// A round still running six minutes after an act that starts the
    /// machine again is waited for to its end, and the machine settles by
    /// it; after any other act the wait gives up at five (rebootsettles).
    #[test]
    fn a_round_running_six_minutes_after_a_restart_is_waited_for_and_after_any_other_act_is_not() {
        let (held, _, again, round) = a_settling();
        // Six minutes: a fifth past the wait after a disturbance, as story 7's
        // round ran on past it.
        let six = super::RECOVERING + super::RECOVERING / 5;
        for what in Disturbance::ALL {
            let word = what.word();
            let clock = std::rc::Rc::new(std::cell::Cell::new(std::time::Duration::ZERO));
            let mut image = Taking {
                line: Scripted::saying(&[again]),
                takes: six,
                clock: std::rc::Rc::clone(&clock),
            };
            let mut prober = Scripted::saying(&[round]);
            let came = super::settled_by(
                (&mut image, Some(&mut prober)),
                &[],
                &held,
                (
                    super::FirstRound::after(what, super::FirstRound::Again),
                    super::SETTLING,
                ),
                &mut || clock.get(),
            );
            if RESTARTING.contains(&word) {
                let lost = came.expect(word);
                assert!(lost.is_empty(), "{word}: {lost:?}");
                assert_eq!(clock.get(), six, "{word}");
            } else {
                let refused = came.expect_err(word);
                assert_eq!(
                    atomos_error::said(refused.as_ref()),
                    "image did not get as far as every claim answered again in 5 min 00 s",
                    "{word}"
                );
                assert_eq!(clock.get(), super::RECOVERING, "{word}");
            }
        }
    }

    /// Requirement decision 0277 §3: error guessing -- a machine that does
    /// not answer a round after a test's act is the step's error, never a
    /// machine settled. Oracle: the daemon said nothing.
    #[test]
    fn a_machine_that_does_not_answer_a_round_after_an_act_is_an_error() {
        let held = Held::derived("TESTD ok dns:asks/lan [networks.role:4]\n", "", "");
        let mut silent = Scripted::saying(&[]);
        let timing = (super::FirstRound::Again, super::SETTLING);
        let refused =
            super::settled((&mut silent, None), &[], &held, timing).expect_err("nothing answered");
        assert!(
            atomos_error::said(refused.as_ref()).contains("every claim answered again"),
            "{refused:?}"
        );
    }
}
