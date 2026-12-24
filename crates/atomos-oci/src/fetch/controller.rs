// SPDX-License-Identifier: Apache-2.0

//! How many connections one host is given at once: as many as the line
//! carries, fewer only where the host or the line says so.
//!
//! Measured (measurement 0101): over the build VM's line, the office's 349
//! packages took 3.5 to 4.1 s over four connections and 1.0 to 1.1 s over
//! sixteen; over the home line, once a large file's ranges no longer waited
//! for its first, sixteen fetched as fast as four. An adaptive search
//! between the two, kept only where a doubling held a gain, gained nothing
//! over sixteen anywhere and held a build at four on the fast line, where
//! the mix of file sizes moved its measure more than the number did. And in
//! every one of 142 measured fetches, some 50,000 transfers at four, eight
//! and sixteen connections, no transfer was cut short or refused.
//!
//! So a host starts at its most -- [`MOST`], or the small number of one
//! that asks for restraint -- and is given fewer only on evidence:
//!
//! - **Refused.** A `429 Too Many Requests` halves the number. A `503
//!   Service Unavailable` does where it names a `Retry-After`, or follows
//!   another within [`QUIET`]: a lone 503 is as often maintenance, or a
//!   CDN's failed fetch from its origin, as too many connections (RFC 9110
//!   §15.6.4).
//! - **Lost.** More than one transfer in [`LOSS_SHARE`] of a count's, among
//!   [`LOSS_SAMPLE`] at least, ended without an answer -- the connection
//!   refused or reset, a timeout, a body cut short: the number halves.
//! - **One reduction an epoch.** An epoch begins at each change of the
//!   number, and only a transfer begun since is evidence -- one begun
//!   before was asked at the number the change already answered, as TCP
//!   reduces its window once a round trip, not once a lost segment (RFC
//!   5681 §3.1, RFC 6582). Evidence is judged as it arrives, before
//!   anything else: a refusal or a loss that comes late, a stalled
//!   transfer's after its timeout, lowers the number it was asked at.
//! - **Counts.** The endings are counted from the epoch's start; a count
//!   lasts a [`QUIET`] at least, and one that ended in more losses than
//!   [`LOSS_SHARE`] allows goes on until it halves the number or answers
//!   dilute them, so that losses on either side of a count's end are not
//!   split. A count that ends healthy is begun afresh: the answers of an
//!   hour before say nothing of the line now.
//! - **Probed back.** A count that ends healthy with [`LOSS_SAMPLE`]
//!   endings at least -- the number used, and borne -- doubles the number,
//!   up to its most. A host left idle, or asked for too little to use its
//!   number, is not probed: a number never used is no evidence (RFC
//!   7661). A reduction that answers a probe is a strike, and each strike
//!   in a row doubles the quiet, up to [`QUIET_MOST`]; a probe borne
//!   clears them. One burst of refusals, however deep it takes the number,
//!   is no strike: the climb back starts after one quiet. A refusal never
//!   pins a host for the invocation, and a host that keeps refusing or
//!   losing what it is probed with is asked for more ever more rarely.
//!
//! Pure: what it is told, and what it answers. [`super`] tells it.

use std::time::{Duration, Instant};

/// The most connections one host is given, and what it starts with: the
/// build VM's knee, past which thirty-two bought nothing (1.46-1.57 s
/// against 1.39-1.53 s), and aria2's ceiling for one server
/// (`--max-connection-per-server`), the most a widely used downloader
/// opens to one host. Debian states no bound for deb.debian.org, a CDN;
/// snapshot.debian.org, which asks for restraint, is given a number of its
/// own ([`super::Settings::restrained`]).
pub const MOST: usize = 16;

/// How long a host goes without a reduction before its number doubles
/// again: some hundred of a build VM's transfers, a few dozen of the home
/// line's, and well past a `Retry-After` of a few seconds.
pub const QUIET: Duration = Duration::from_secs(30);

/// The longest quiet a host that keeps refusing waits for: eight minutes.
pub const QUIET_MOST: Duration = Duration::from_mins(8);

/// How many transfers of an epoch at least end before its losses are
/// judged: fewer say nothing of a rate.
pub const LOSS_SAMPLE: u32 = 8;

/// The share of an epoch's transfers lost beyond which the number halves:
/// one in eight. A healthy line loses none (0 of some 50,000, measurement
/// 0101); a lost transfer is asked again, so a line that loses a few now
/// and then is not slowed for it.
pub const LOSS_SHARE: u32 = 8;

/// How a transfer ended, as evidence of the number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// An answer came: whatever it said, the connection carried it.
    Answered,
    /// No answer, or not all of it: the connection refused or reset, a
    /// timeout, a body cut short.
    Lost,
    /// `429` or `503`, with whether it named a `Retry-After`.
    Refused {
        /// The status.
        status: u16,
        /// Whether a `Retry-After` came with it.
        retry_after: bool,
    },
}

/// Where a host's number of connections stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controller {
    bound: usize,
    most: usize,
    /// When the number last changed: a transfer begun before is no
    /// evidence.
    since: Instant,
    /// When the count below began: at `since`, or where a count before it
    /// ended healthy.
    counted: Instant,
    /// The transfers counted that ended, and those of them lost.
    ended: u32,
    /// See `ended`.
    lost: u32,
    /// When the epoch's last `503` without a `Retry-After` came.
    unavailable: Option<Instant>,
    /// Whether the number last changed by a probe up not yet borne.
    probing: bool,
    /// Probes answered by a reduction, in a row: each doubles the quiet.
    strikes: u32,
}

impl Controller {
    /// A host given `most` connections -- never fewer than one -- from
    /// `now`.
    #[must_use]
    pub fn new(most: usize, now: Instant) -> Self {
        let most = most.max(1);
        Self {
            bound: most,
            most,
            since: now,
            counted: now,
            ended: 0,
            lost: 0,
            unavailable: None,
            probing: false,
            strikes: 0,
        }
    }

    /// How many connections the host is given now.
    #[must_use]
    pub fn bound(&self) -> usize {
        self.bound
    }

    /// The quiet that is waited before the next doubling.
    #[must_use]
    pub fn quiet(&self) -> Duration {
        QUIET
            .saturating_mul(1 << self.strikes.min(4))
            .min(QUIET_MOST)
    }

    /// A transfer begun at `started` ended at `now` as `ending`: judged,
    /// and the number of connections from now on. Never a probe:
    /// [`Controller::probed`] is asked after.
    pub fn ended(&mut self, started: Instant, ending: Ending, now: Instant) -> usize {
        if started < self.since {
            return self.bound;
        }
        self.ended = self.ended.saturating_add(1);
        let reduce = match ending {
            Ending::Answered => false,
            Ending::Lost => {
                self.lost = self.lost.saturating_add(1);
                self.ended >= LOSS_SAMPLE && !self.healthy()
            }
            Ending::Refused {
                status: 503,
                retry_after: false,
            } => self
                .unavailable
                .replace(now)
                .is_some_and(|before| now.saturating_duration_since(before) < QUIET),
            Ending::Refused { .. } => true,
        };
        if reduce {
            if self.probing {
                self.strikes = self.strikes.saturating_add(1);
            }
            self.bound = (self.bound / 2).max(1);
            self.changed(now, false);
        }
        self.bound
    }

    /// The number at `now`. Where the count has lasted a quiet and is
    /// healthy, it ends: with [`LOSS_SAMPLE`] endings at least the number
    /// was borne -- a probe's strikes cleared, and the number doubled, up
    /// to its most -- and a count begins afresh either way.
    pub fn probed(&mut self, now: Instant) -> usize {
        if now.saturating_duration_since(self.counted) < self.quiet() || !self.healthy() {
            return self.bound;
        }
        let borne = self.ended >= LOSS_SAMPLE;
        if borne && std::mem::replace(&mut self.probing, false) {
            self.strikes = 0;
        }
        if borne && self.bound < self.most {
            self.bound = (self.bound * 2).min(self.most);
            self.changed(now, true);
        } else {
            self.count(now);
        }
        self.bound
    }

    /// Whether the count's losses are within [`LOSS_SHARE`].
    fn healthy(&self) -> bool {
        self.lost.saturating_mul(LOSS_SHARE) <= self.ended
    }

    /// The number changed at `now`, by a probe up or not.
    fn changed(&mut self, now: Instant, probing: bool) {
        self.since = now;
        self.probing = probing;
        self.unavailable = None;
        self.count(now);
    }

    /// A count from `now`.
    fn count(&mut self, now: Instant) {
        self.counted = now;
        self.ended = 0;
        self.lost = 0;
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use proptest::prelude::*;

    use super::{Controller, Ending, LOSS_SAMPLE, LOSS_SHARE, MOST, QUIET, QUIET_MOST};

    const SECOND: Duration = Duration::from_secs(1);

    fn refused(status: u16, retry_after: bool) -> Ending {
        Ending::Refused {
            status,
            retry_after,
        }
    }

    /// `controller` told of a sample's answers, begun at `started` and
    /// ended at `now`.
    fn answered(controller: &mut Controller, started: Instant, now: Instant) {
        for _ in 0..LOSS_SAMPLE {
            controller.ended(started, Ending::Answered, now);
        }
    }

    #[test]
    fn a_host_starts_at_its_most_and_stays_there_while_it_answers() {
        let start = Instant::now();
        let mut controller = Controller::new(MOST, start);
        assert_eq!(controller.bound(), 16);
        for second in 0..600 {
            let now = start + SECOND * second;
            assert_eq!(controller.ended(now, Ending::Answered, now), 16);
            assert_eq!(controller.probed(now), 16);
        }
        // A restrained host's own number, and never none.
        assert_eq!(Controller::new(2, start).bound(), 2);
        assert_eq!(Controller::new(0, start).bound(), 1);
    }

    #[test]
    fn a_429_halves_once_an_epoch_and_the_number_comes_back_once_borne_for_a_quiet() {
        let start = Instant::now();
        let mut controller = Controller::new(16, start);
        let at = |seconds: u32| start + SECOND * seconds;
        // Sixteen in flight, every one answered 429: one halving, the
        // others begun before it no evidence.
        assert_eq!(controller.ended(at(0), refused(429, false), at(1)), 8);
        for _ in 0..15 {
            assert_eq!(controller.ended(at(0), refused(429, true), at(1)), 8);
        }
        // One begun since the halving: evidence, and halved again -- but
        // no probe was refused, so no strike.
        assert_eq!(controller.ended(at(1), refused(429, false), at(2)), 4);
        assert_eq!(controller.quiet(), QUIET, "one burst is no strike");
        // Borne, but short of the quiet: still four.
        answered(&mut controller, at(2), at(3));
        assert_eq!(controller.probed(at(1) + QUIET), 4);
        // After it: eight, then sixteen, each borne for a quiet of its own.
        let back = at(2) + QUIET;
        assert_eq!(controller.probed(back), 8);
        answered(&mut controller, back, back + SECOND);
        assert_eq!(controller.probed(back + QUIET), 16);
        assert_eq!(controller.quiet(), QUIET);
    }

    #[test]
    fn a_burst_that_takes_a_host_to_one_is_climbed_back_from_a_quiet_a_step() {
        let start = Instant::now();
        let mut controller = Controller::new(16, start);
        let mut now = start;
        // Refused at each number within 80 ms, by transfers begun at it.
        for bound in [8, 4, 2, 1] {
            now += Duration::from_millis(20);
            assert_eq!(controller.ended(now, refused(429, true), now), bound);
        }
        let mut climb = Vec::new();
        let mut changed = now;
        for _ in 0..4 {
            answered(&mut controller, changed, changed + SECOND);
            changed += QUIET;
            climb.push(controller.probed(changed));
        }
        assert_eq!(
            climb,
            [2, 4, 8, 16],
            "two minutes to the most, not half an hour"
        );
    }

    #[test]
    fn evidence_that_comes_after_a_quiet_lowers_the_number_it_was_asked_at() {
        let start = Instant::now();
        let at = |seconds: u32| start + SECOND * seconds;
        // Halved to eight; a transfer begun 20 s later refused 31 s after
        // the halving, eight answered meanwhile: judged before any probe.
        let mut controller = Controller::new(16, start);
        assert_eq!(controller.ended(at(0), refused(429, false), at(0)), 8);
        answered(&mut controller, at(1), at(10));
        assert_eq!(controller.ended(at(20), refused(429, false), at(31)), 4);
        assert_eq!(controller.probed(at(31)), 4, "its count begun afresh");
        // A probe to eight whose transfers stall, each lost after 31 s:
        // never doubled on, and halved as a strike once the sample is in.
        let mut controller = Controller::new(8, start);
        assert_eq!(controller.ended(at(0), refused(429, false), at(0)), 4);
        answered(&mut controller, at(0), at(1));
        let probe = at(0) + QUIET;
        assert_eq!(controller.probed(probe), 8);
        let mut bounds = Vec::new();
        for stalled in 0..LOSS_SAMPLE {
            let now = probe + SECOND * (31 + stalled);
            bounds.push(controller.ended(probe, Ending::Lost, now));
            bounds.push(controller.probed(now));
        }
        assert_eq!(bounds.iter().filter(|bound| **bound == 8).count(), 14);
        assert_eq!(bounds[14..], [4, 4]);
        assert_eq!(controller.quiet(), QUIET * 2, "a probe lost: a strike");
    }

    #[test]
    fn a_host_left_idle_is_neither_probed_nor_cleared_of_its_strikes() {
        let start = Instant::now();
        let mut controller = Controller::new(16, start);
        assert_eq!(controller.ended(start, refused(429, false), start), 8);
        answered(&mut controller, start, start + SECOND);
        let probe = start + QUIET;
        assert_eq!(controller.probed(probe), 16);
        assert_eq!(controller.ended(probe, refused(429, false), probe), 8);
        assert_eq!(controller.quiet(), QUIET * 2);
        // An hour with nothing asked: the number unused, so not probed.
        for minute in 1..=60 {
            assert_eq!(controller.probed(probe + QUIET * 2 * minute), 8);
        }
        assert_eq!(controller.quiet(), QUIET * 2, "the strike stands");
        // Asked for too little to use its number either: a count of fewer
        // than a sample is begun afresh, never probed on.
        let later = probe + QUIET * 200;
        controller.ended(later, Ending::Answered, later);
        assert_eq!(controller.probed(later + QUIET * 2), 8);
    }

    #[test]
    fn a_healthy_count_is_begun_afresh_and_one_with_losses_goes_on() {
        let start = Instant::now();
        let at = |seconds: u32| start + SECOND * seconds;
        // Two lone 503s an hour apart, answers between: neither halves.
        let mut controller = Controller::new(16, start);
        assert_eq!(controller.ended(at(10), refused(503, false), at(10)), 16);
        for second in 11..3_700 {
            assert_eq!(
                controller.ended(at(second), Ending::Answered, at(second)),
                16
            );
            controller.probed(at(second));
        }
        assert_eq!(
            controller.ended(at(3_700), refused(503, false), at(3_700)),
            16
        );
        // An hour of answers dilutes no loss now.
        let mut controller = Controller::new(16, start);
        for second in 0..2_000 {
            controller.ended(at(second), Ending::Answered, at(second));
            controller.probed(at(second));
        }
        let now = at(2_000);
        let mut losses = 0;
        while controller.ended(now, Ending::Lost, now) == 16 {
            losses += 1;
        }
        assert!(losses < LOSS_SAMPLE, "{losses} losses before a halving");
        // Losses on either side of a quiet are not split between counts.
        let mut controller = Controller::new(16, start);
        for second in 0..6 {
            assert_eq!(controller.ended(at(second), Ending::Lost, at(second)), 16);
        }
        assert_eq!(
            controller.probed(at(0) + QUIET * 2),
            16,
            "the count goes on"
        );
        let late = at(0) + QUIET * 2;
        assert_eq!(controller.ended(late, Ending::Lost, late), 16);
        assert_eq!(controller.ended(late, Ending::Lost, late), 8);
        // Transfers begun before a fresh count, at the same number, are
        // still evidence.
        let mut controller = Controller::new(16, start);
        assert_eq!(controller.probed(at(0) + QUIET), 16);
        assert_eq!(
            controller.ended(at(0), refused(429, false), at(0) + QUIET),
            8
        );
    }

    #[test]
    fn a_lone_503_is_no_evidence_but_a_second_within_a_quiet_or_one_with_retry_after_is() {
        let start = Instant::now();
        let at = |seconds: u32| start + SECOND * seconds;
        let mut controller = Controller::new(16, start);
        assert_eq!(controller.ended(at(0), refused(503, false), at(1)), 16);
        assert_eq!(controller.ended(at(0), Ending::Answered, at(1)), 16);
        assert_eq!(controller.ended(at(0), refused(503, false), at(2)), 8);
        // A new epoch: one 503 again none, nor one a quiet after it.
        assert_eq!(controller.ended(at(2), refused(503, false), at(3)), 8);
        let after = at(3) + QUIET;
        assert_eq!(controller.ended(at(3), refused(503, false), after), 8);
        // One with a Retry-After is.
        let mut controller = Controller::new(16, start);
        assert_eq!(controller.ended(at(0), refused(503, true), at(1)), 8);
    }

    #[test]
    fn losses_beyond_one_in_eight_of_a_sample_halve_and_fewer_do_not() {
        let start = Instant::now();
        let now = start + SECOND;
        let mut controller = Controller::new(16, start);
        // One lost in eight: the share, not beyond it.
        for _ in 1..LOSS_SAMPLE {
            controller.ended(start, Ending::Answered, now);
        }
        assert_eq!(controller.ended(start, Ending::Lost, now), 16);
        // Two of nine: beyond it.
        assert_eq!(controller.ended(start, Ending::Lost, now), 8);
        // Lost, every one, but too few to judge.
        let mut controller = Controller::new(16, start);
        for _ in 1..LOSS_SAMPLE {
            assert_eq!(controller.ended(start, Ending::Lost, now), 16);
        }
        assert_eq!(controller.ended(start, Ending::Lost, now), 8);
        assert_eq!(LOSS_SHARE, 8);
    }

    #[test]
    fn a_host_that_keeps_refusing_is_probed_ever_more_rarely_and_never_given_none() {
        let start = Instant::now();
        let mut controller = Controller::new(16, start);
        let mut now = start;
        let mut quiets = Vec::new();
        // Refused at the most, then each probe up refused again.
        for _ in 0..8 {
            now += SECOND;
            assert_eq!(controller.ended(now, refused(429, false), now), 8);
            quiets.push(controller.quiet());
            answered(&mut controller, now, now + SECOND);
            now += controller.quiet();
            assert_eq!(controller.probed(now), 16);
        }
        assert_eq!(
            quiets,
            [1, 2, 4, 8, 16, 16, 16, 16].map(|times| QUIET * times)
        );
        assert_eq!(QUIET_MOST, QUIET * 16);
        // A probe borne for a whole quiet clears the strikes.
        answered(&mut controller, now, now + SECOND);
        now += controller.quiet();
        assert_eq!(controller.probed(now), 16);
        assert_eq!(controller.quiet(), QUIET);
        now += SECOND;
        assert_eq!(controller.ended(now, refused(429, false), now), 8);
        assert_eq!(
            controller.quiet(),
            QUIET,
            "a refusal at the most, borne long, no strike"
        );
        // Never below one.
        let mut controller = Controller::new(2, start);
        for second in 0..4 {
            let now = start + SECOND * second;
            assert_eq!(controller.ended(now, refused(429, false), now), 1);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever ends however, the number stays within one and its
        /// most; an ending only ever halves it, a probe only ever doubles
        /// it.
        #[test]
        fn the_number_stays_within_its_bounds_and_moves_by_halves_and_doubles(
            events in proptest::collection::vec((0u64..120, 0u64..5_000, 0u8..5), 1..300),
            most in 1usize..=32,
        ) {
            let start = Instant::now();
            let mut controller = Controller::new(most, start);
            let mut now = start;
            for (gap, age, kind) in events {
                now += Duration::from_millis(gap * 100);
                let started = now.checked_sub(Duration::from_millis(age)).unwrap_or(start);
                let ending = match kind {
                    0 => Ending::Answered,
                    1 => Ending::Lost,
                    2 => refused(429, false),
                    3 => refused(503, false),
                    _ => refused(503, true),
                };
                let before = controller.bound();
                let judged = controller.ended(started, ending, now);
                prop_assert!(
                    judged == before || judged == (before / 2).max(1),
                    "{before} to {judged} by an ending"
                );
                let probed = controller.probed(now);
                prop_assert!((1..=most).contains(&probed), "{probed} outside 1..={most}");
                prop_assert!(
                    probed == judged || probed == (judged * 2).min(most),
                    "{judged} to {probed} by a probe"
                );
            }
        }

        /// A host that only ever answers is never given fewer than its most.
        #[test]
        fn a_host_that_answers_keeps_its_most(
            gaps in proptest::collection::vec(0u64..10_000, 1..200),
            most in 1usize..=32,
        ) {
            let start = Instant::now();
            let mut controller = Controller::new(most, start);
            let mut now = start;
            for gap in gaps {
                now += Duration::from_millis(gap);
                prop_assert_eq!(controller.ended(start, Ending::Answered, now), most);
                prop_assert_eq!(controller.probed(now), most);
            }
        }
    }
}
