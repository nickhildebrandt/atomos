// SPDX-License-Identifier: Apache-2.0

//! The long run's legs (Q-266 as the owner widened it on 2026-12-20,
//! roadmap M0.78): thirty-six hours of the machine's own time, [`LIVED`],
//! shared by every disturbance the run does, a leg before each
//! ([`length`]), each lived by the machine's daemon and measured by its own
//! clock ([`lived`], `live`, docs/boot/testd.md), within a sixth of its span
//! of the host's ([`SLOWEST`]) -- and a test's step of time, the whole span
//! in one leg ([`stepped`]); and what the run's summary says of them
//! ([`long_run`], [`Aged::said`]).

use std::time::Duration;

use anyhow::Error;
use atomos_test_world::lived::Lived;

use super::disturbing::Disturbance;
use super::qemu::Asked;

/// How much of its own time the long run lives a machine through, at the
/// least: thirty-six hours of machine time on the virtual clock (Q-266 as
/// the owner widened it on 2026-12-20, roadmap M0.78), in legs ([`length`]).
/// Measured by the machine's own clock, never by the host's: on the virtual
/// clock a machine's hour of idling passes in about two minutes (measurement
/// 0061), and the router of the long run, waking for less since measurement
/// 0166, lived 26.7 of its seconds to one of the host's.
pub(crate) const LIVED: Duration = Duration::from_hours(36);

/// How many times as fast as the host's the machine's own time is to pass
/// in a leg of the long run, at the least: [`LIVED`] in six hours of the
/// host's, which leaves its boot and its rounds within the eight hours the
/// effect stage gives a release-tier test before it takes it for hung
/// (REQ-CI-401). A machine that ages more slowly fails its leg, saying so:
/// the span is never shortened to fit.
const SLOWEST: u32 = 6;

/// A leg of the long run, lived: what the machine's own clock said passed,
/// and how long the host waited for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Aged {
    /// The span asked, and what passed of the machine's own time.
    pub(super) leg: Lived,
    /// The host's time it took.
    pub(super) host: Duration,
}

/// A test's step of time: the long run lived whole, in one leg, before its
/// round ([`lived`]) -- whether it was, and true for any other step, which
/// lives none.
///
/// # Errors
///
/// As [`lived`].
pub(super) fn stepped(what: Disturbance, image: &mut dyn Asked) -> Result<bool, Error> {
    if what != Disturbance::Time {
        return Ok(true);
    }
    lived(image, LIVED).map(|aged| aged.leg.whole())
}

/// How long each leg of the long run is, where `chosen` holds it: [`LIVED`]
/// shared by every disturbance chosen, a leg before each -- the long run's
/// own first -- in whole seconds, rounded up, so that the legs together are
/// never less. None where the run lives no long run.
pub(super) fn length(chosen: &[Disturbance]) -> Option<Duration> {
    let count = u64::try_from(chosen.len()).ok()?;
    chosen
        .contains(&Disturbance::Time)
        .then(|| Duration::from_secs(LIVED.as_secs().div_ceil(count)))
}

/// A leg of the long run: `image` left to itself for `own` of its own time,
/// told on its daemon's line (`live`, docs/boot/testd.md) and waited for
/// until it says how much passed by its own clock -- the world keeping its
/// clock all along, as the prober keeps the machine's time on the virtual
/// clock (decision 0132) -- within [`SLOWEST`]'s share of the host's time,
/// of which its line waits [`super::qemu::Clock::slower`] for each unit of
/// patience, by the clock the image keeps: what passed, and how long the
/// host waited.
///
/// # Errors
///
/// It did not pass in that time, or its daemon could not measure it.
pub(super) fn lived(image: &mut dyn Asked, own: Duration) -> Result<Aged, Error> {
    let bound = own / SLOWEST;
    let slower = image.kept_clock().slower();
    let began = std::time::Instant::now();
    // Past the bound, the pace is why; before it, what ended the wait --
    // a machine that stopped, its daemon's line gone -- says why itself.
    let line = image
        .told(
            &atomos_test_world::lived::asked(own.as_secs()),
            bound / slower.max(1),
            &atomos_test_world::lived::answers,
        )
        .map_err(|error| {
            if began.elapsed() < bound {
                return error;
            }
            error.context(format!(
                "a leg of the long run, {} of the machine's own time, did not pass within {} of \
                 the host's: it ages slower than {SLOWEST} to one, which the night the release \
                 tier runs it in does not hold",
                atomos_output::span(own),
                atomos_output::span(bound)
            ))
        })?;
    let host = began.elapsed();
    let leg = Lived::read(&line)
        .ok_or_else(|| {
            anyhow::anyhow!("a leg of the long run could not be measured: its daemon said {line:?}")
        })?
        .map_err(|why| anyhow::anyhow!("a leg of the long run could not be measured: {why}"))?;
    Ok(Aged { leg, host })
}

/// What the long run lived of the machine's own time over every leg of
/// `aged`, in how much of the host's, and how many times as fast --
/// measured, as each leg's own clock said it. None where it lived none.
pub(super) fn long_run(aged: impl IntoIterator<Item = Aged>) -> Option<String> {
    let legs: Vec<Aged> = aged.into_iter().collect();
    if legs.is_empty() {
        return None;
    }
    let own: Duration = legs.iter().map(|aged| aged.leg.duration()).sum();
    let host: Duration = legs.iter().map(|aged| aged.host).sum();
    let whole = own >= LIVED && legs.iter().all(|aged| aged.leg.whole());
    Some(format!(
        "{} of its own in {} of the host's, {} to one, in {} leg{}{}",
        hours(own),
        atomos_output::span(host),
        pace(own, host),
        legs.len(),
        if legs.len() == 1 { "" } else { "s" },
        if whole {
            String::new()
        } else {
            format!(", short of the {} asked", hours(LIVED))
        }
    ))
}

impl Aged {
    /// The leg as the summary's row of the disturbance after it says it.
    pub(super) fn said(&self) -> String {
        let own = self.leg.duration();
        let short = if self.leg.whole() {
            String::new()
        } else {
            format!(", short of the {} s asked", self.leg.asked)
        };
        format!(
            "after {} of its own in {} of the host's{short}",
            hours(own),
            atomos_output::span(self.host)
        )
    }
}

/// `span` in hours, to a hundredth.
fn hours(span: Duration) -> String {
    let hundredths = span.as_secs() * 100 / 3600;
    format!("{}.{:02} h", hundredths / 100, hundredths % 100)
}

/// How many times as fast as `host` `own` passed, to a tenth.
fn pace(own: Duration, host: Duration) -> String {
    let tenths = own
        .as_millis()
        .saturating_mul(10)
        .checked_div(host.as_millis())
        .unwrap_or_default();
    format!("{}.{}", tenths / 10, tenths % 10)
}

#[cfg(test)]
mod tests {
    use super::Disturbance;
    use crate::testing::disturbing::tests::Scripted;

    /// Verifies: REQ-TEST-91, REQ-TEST-890, Q-266 (amended 2026-12-20),
    /// roadmap M0.78. Technique: boundary and partition -- the long run alone, among every other
    /// disturbance, and left out. Oracle: specification: thirty-six hours
    /// of the machine's own shared by every disturbance chosen, a leg before
    /// each, rounded up so that the legs together are never less.
    #[test]
    fn the_long_run_s_thirty_six_hours_are_shared_by_a_leg_before_each_disturbance() {
        assert_eq!(super::LIVED.as_secs(), 36 * 3600);
        assert_eq!(super::length(&[Disturbance::Time]), Some(super::LIVED));
        let every = Disturbance::ALL;
        let leg = super::length(&every).expect("the long run is among them");
        assert_eq!(leg.as_secs(), 8_640);
        // Never less than the whole, and less than a second a leg more.
        let over = (leg * 15).checked_sub(super::LIVED);
        assert!(over.is_some_and(|over| over.as_secs() < 15), "{over:?}");
        assert_eq!(super::length(&every[1..]), None, "no long run, no leg");
        assert_eq!(super::length(&[]), None);
    }

    /// Verifies: REQ-TEST-890, REQ-TEST-892. Technique: scenario, the
    /// daemon's line stood in for. Oracle: specification
    /// (docs/boot/testd.md, `live`): the leg is asked by its
    /// whole seconds, waited for within a sixth of it of the host's -- of
    /// which the clock's slowing waits each unit -- and what passed is what
    /// the machine's own clock said.
    #[test]
    fn a_leg_is_asked_of_the_machine_s_daemon_and_is_what_its_own_clock_said_passed() {
        let mut image = Scripted::keeping(
            crate::testing::qemu::Clock::Virtual,
            &["TESTD lived 8640 864000\n"],
        );
        let leg = super::length(&Disturbance::ALL).expect("a leg");
        let aged = super::lived(&mut image, leg).expect("the leg passed");
        // A sixth of the leg of the host's, of which its line waits twenty
        // times each unit of patience.
        assert_eq!(image.waited, [leg / super::SLOWEST / 20]);
        assert_eq!(image.told, ["live 8640"]);
        assert_eq!(
            aged.leg,
            atomos_test_world::lived::Lived {
                asked: 8_640,
                passed: 864_000
            }
        );
        assert!(aged.leg.whole());
        assert!(
            aged.said().starts_with("after 2.40 h of its own in "),
            "{}",
            aged.said()
        );
    }

    /// Verifies: REQ-TEST-890, REQ-TEST-891. Technique: fault injection --
    /// a daemon that could not measure, and one that never answers.
    /// Oracle: specification: each is the run's error, the second naming
    /// the pace the night holds.
    #[test]
    fn a_leg_unmeasured_or_unanswered_is_an_error_saying_why() {
        let mut unmeasured = Scripted::saying(&["TESTD lived failed\t/proc/uptime: gone\n"]);
        let why = super::lived(&mut unmeasured, super::LIVED).expect_err("unmeasured");
        assert_eq!(
            atomos_error::said(why.as_ref()),
            "a leg of the long run could not be measured: /proc/uptime: gone"
        );
        // An answer it cannot read, said as it came, never waited past.
        let mut unread = Scripted::saying(&["TESTD lived 600\n"]);
        let why = super::lived(&mut unread, super::LIVED).expect_err("unread");
        assert_eq!(
            atomos_error::said(why.as_ref()),
            "a leg of the long run could not be measured: its daemon said \"TESTD lived 600\""
        );
        // Ended before its bound: what ended it says why, and the pace not.
        let mut ended = Scripted::saying(&[]);
        let why = super::lived(&mut ended, super::LIVED).expect_err("unanswered");
        assert_eq!(
            atomos_error::said(why.as_ref()),
            "live 129600: not answered"
        );
        // Past its bound -- none, for a leg of nothing -- the pace is why.
        let mut silent = Scripted::saying(&[]);
        let why = super::lived(&mut silent, std::time::Duration::ZERO).expect_err("late");
        let said = atomos_error::said(why.as_ref());
        assert!(
            said.starts_with(
                "a leg of the long run, 0.0 ms of the machine's own time, did not pass within \
                 0.0 ms of the host's: it ages slower than 6 to one"
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-TEST-890. Technique: partition over the steps -- time
    /// lived whole, time cut
    /// short, its leg unanswered, and any other step. Oracle:
    /// specification (manual, "How a machine is tested", `time`): a step of
    /// time lives the whole 36 hours in one leg, and holds only where they
    /// passed.
    #[test]
    fn a_step_of_time_lives_the_long_run_whole_and_no_other_step_lives_any() {
        let mut whole = Scripted::saying(&["TESTD lived 129600 12960000\n"]);
        assert!(super::stepped(Disturbance::Time, &mut whole).expect("lived"));
        assert_eq!(whole.told, ["live 129600"]);
        let mut short = Scripted::saying(&["TESTD lived 129600 12959999\n"]);
        assert!(!super::stepped(Disturbance::Time, &mut short).expect("lived"));
        let mut silent = Scripted::saying(&[]);
        assert!(super::stepped(Disturbance::Time, &mut silent).is_err());
        let mut other = Scripted::saying(&[]);
        assert!(super::stepped(Disturbance::Crash, &mut other).expect("no leg"));
        assert!(other.told.is_empty(), "{:?}", other.told);
    }
}
