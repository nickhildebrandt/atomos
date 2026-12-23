// SPDX-License-Identifier: Apache-2.0

//! A degraded link (M3.175, the owner's of 2026-12-15): what the switch on
//! each of the machine's segments ([`super::switch`]) does to every frame it
//! passes while the `delay` or the `loss` disturbance holds -- each frame
//! held a while, or lost -- and what a claim cannot hold there by its
//! nature.
//!
//! Each profile is a published one, held at the bound a conforming network
//! may reach, which is degraded and still usable:
//!
//! - **Delay**: ITU-T Y.1541 (12/2011), Table 1, class 0 -- real-time,
//!   jitter-sensitive, highly interactive traffic: a mean transfer delay
//!   (IPTD) of 100 ms at the most, and a delay variation (IPDV, the
//!   1 - 10^-3 quantile less the least) of 50 ms. Each frame is held for 75
//!   ms and up to 50 ms more: a mean of 100 ms, a variation of 50 ms at the
//!   most, both at the class's bound.
//! - **Loss**: 3GPP TS 23.203, Table 6.1.7, QCI 1 -- conversational voice,
//!   the standardised class that tolerates the most: a packet error loss
//!   rate of 10^-2. Each frame is lost with a chance of one in a hundred,
//!   independently of the others. Y.1541's own loss ratio, 10^-3 in every
//!   bounded class, would lose a few frames in a round of claims and test
//!   little.
//!
//! The delay is a course in time, not a draw per frame, as a real link's
//! queue makes it: drawn uniformly afresh every 50 ms -- the spread -- and
//! followed in a straight line from one draw to the next, so that it never
//! falls faster than time passes and a port's frames leave in the order
//! they came. Real links reorder rarely, and TCP takes a reordering for a
//! loss. A draw for each frame cannot do both: kept in order, a frame waits
//! behind the longest draw of those just before it, and a stream of a frame
//! every half a millisecond was held 101 to 132 ms, 120 on average
//! ([measurement 0199](../../../../docs/measurements/0199-the-switch-holds-a-degraded-link.md)).
//! A frame is never sent before one that came before it all the same: once
//! the link is cleared, one that comes while others are still held leaves
//! behind them.
//!
//! The draws are `SplitMix64`'s (Steele, Lea and Flood, 2014), seeded per
//! port from the system's randomness: no frame stream's fate is guessable
//! by a machine under test, and a property test seeds its own.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use atomos_test_world::claim::{Check, Claim, PageFrom};

/// What a degraded link does to each frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Impairment {
    /// Held for `least`, and up to `spread` more, drawn uniformly.
    Delay {
        /// What every frame is held for at the least.
        least: Duration,
        /// How much longer a frame may be held.
        spread: Duration,
    },
    /// Lost with a chance of `per_million` in a million, each frame
    /// independently.
    Loss {
        /// The chance, in parts per million.
        per_million: u32,
    },
}

/// A million: the parts a chance of loss is said in.
const MILLION: u32 = 1_000_000;

impl Impairment {
    /// The `delay` disturbance's: ITU-T Y.1541 class 0 at its bounds.
    pub(crate) const DELAY: Self = Self::Delay {
        least: Duration::from_millis(75),
        spread: Duration::from_millis(50),
    };

    /// The `loss` disturbance's: 3GPP TS 23.203 QCI 1 at its bound.
    pub(crate) const LOSS: Self = Self::Loss {
        per_million: 10_000,
    };

    /// The longest a frame is held, one way across a segment.
    pub(crate) fn longest(self) -> Duration {
        match self {
            Self::Delay { least, spread } => least + spread,
            Self::Loss { .. } => Duration::ZERO,
        }
    }

    /// Where the profile is from, as the summary and the documentation
    /// name it.
    pub(crate) fn source(self) -> &'static str {
        match self {
            Self::Delay { .. } => "ITU-T Y.1541 class 0",
            Self::Loss { .. } => "3GPP TS 23.203 QCI 1",
        }
    }
}

/// What the link does, as the summary says it.
impl std::fmt::Display for Impairment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::Delay { least, spread } => write!(
                formatter,
                "every wired segment's frames held {} to {} ms ({})",
                least.as_millis(),
                (least + spread).as_millis(),
                self.source()
            ),
            Self::Loss { per_million } => write!(
                formatter,
                "every wired segment's frames lost at {}.{:02} % ({})",
                per_million / 10_000,
                per_million % 10_000 / 100,
                self.source()
            ),
        }
    }
}

/// `SplitMix64` (Steele, Lea and Flood, 2014): a generator of 64 bits a
/// draw, which passes `BigCrush` and is seeded by any word.
#[derive(Debug, Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    /// The next draw.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    /// A draw of `0..=most`, by the multiply-shift reduction (Lemire, 2019)
    /// with no division: its bias, below 2^-32 for any `most` here, is far
    /// beneath what a run of frames can show.
    fn up_to(&mut self, most: u64) -> u64 {
        let span = u128::from(most) + 1;
        // At most `most`, as the product's high word is below `span`.
        u64::try_from((u128::from(self.next()) * span) >> 64).unwrap_or(most)
    }
}

/// The delay's course from one draw to the next: from `start`, drawn for
/// the moment `from`, to `end`, drawn for a spread later.
#[derive(Debug, Clone, Copy)]
struct Course {
    from: Instant,
    start: Duration,
    end: Duration,
}

/// One port's line out: its draws, the delay's course, and when the last
/// frame sent down it leaves.
#[derive(Debug, Clone)]
pub(crate) struct Line {
    random: SplitMix64,
    course: Option<Course>,
    last: Option<Instant>,
}

impl Line {
    /// A line whose draws begin at `seed`.
    pub(crate) fn seeded(seed: u64) -> Self {
        Self {
            random: SplitMix64(seed),
            course: None,
            last: None,
        }
    }

    /// How long a frame that came at `now` is held: `least` and a part of
    /// `spread`, on the course from the last draw to the next. A course
    /// begun a spread or more before `now` goes on from its end to a new
    /// draw; one begun two spreads before -- nothing came for that long --
    /// starts afresh, as any frame held from now leaves after every one
    /// before it. The course is redrawn every spread because that is the
    /// shortest time in which it can move across the whole spread and still
    /// fall no faster than time passes.
    fn held(&mut self, least: Duration, spread: Duration, now: Instant) -> Duration {
        let nanoseconds = u64::try_from(spread.as_nanos()).unwrap_or(u64::MAX);
        if nanoseconds == 0 {
            return least;
        }
        let random = &mut self.random;
        let mut drawn = || least + Duration::from_nanos(random.up_to(nanoseconds));
        let mut course = match self.course {
            Some(course) if now.saturating_duration_since(course.from) < spread * 2 => course,
            _ => Course {
                from: now,
                start: drawn(),
                end: drawn(),
            },
        };
        if now.saturating_duration_since(course.from) >= spread {
            course = Course {
                from: course.from + spread,
                start: course.end,
                end: drawn(),
            };
        }
        self.course = Some(course);
        // The straight line from start to end, `into` of the way along.
        let into = now.saturating_duration_since(course.from).as_nanos();
        let along = |from: Duration, to: Duration| {
            Duration::from_nanos(
                u64::try_from(to.saturating_sub(from).as_nanos() * into / spread.as_nanos())
                    .unwrap_or(nanoseconds),
            )
        };
        if course.end >= course.start {
            course.start + along(course.start, course.end)
        } else {
            course.start.saturating_sub(along(course.end, course.start))
        }
    }

    /// When a frame that came at `now` leaves under `impairment` -- at once
    /// where none holds, unless one before it is still held -- or none
    /// where it is lost. A frame of another port's thread may come with a
    /// `now` a little earlier than the last frame's; it still leaves after
    /// it.
    pub(crate) fn departure(
        &mut self,
        impairment: Option<Impairment>,
        now: Instant,
    ) -> Option<Instant> {
        let held = match impairment {
            None => Duration::ZERO,
            Some(Impairment::Loss { per_million }) => {
                if self.random.up_to(u64::from(MILLION) - 1) < u64::from(per_million) {
                    return None;
                }
                Duration::ZERO
            }
            Some(Impairment::Delay { least, spread }) => self.held(least, spread, now),
        };
        let leaves = self.last.map_or(now + held, |last| (now + held).max(last));
        self.last = Some(leaves);
        Some(leaves)
    }
}

/// What a degraded link did while it was degraded: every frame it was
/// handed, how many it lost, and how long it held the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Counted {
    /// The frames handed to it.
    pub(crate) frames: u64,
    /// Those of them lost.
    pub(crate) lost: u64,
    /// The shortest any frame that was not lost was held, where one was.
    pub(crate) shortest: Option<Duration>,
    /// The longest.
    pub(crate) longest: Duration,
    /// How long all of them were held together.
    pub(crate) total: Duration,
}

impl Counted {
    /// What a frame handed to the link came to: lost, or held until
    /// `leaves`, as it came at `now`.
    fn count(&mut self, now: Instant, leaves: Option<Instant>) {
        self.frames += 1;
        let Some(leaves) = leaves else {
            self.lost += 1;
            return;
        };
        let held = leaves.saturating_duration_since(now);
        self.shortest = Some(self.shortest.map_or(held, |shortest| shortest.min(held)));
        self.longest = self.longest.max(held);
        self.total += held;
    }

    /// What it did, as the summary says it.
    pub(crate) fn said(&self, impairment: Impairment) -> String {
        let passed = self.frames - self.lost;
        match impairment {
            Impairment::Loss { .. } => {
                // Per ten thousand, rounded down, for a share to two places.
                let share = (self.lost * 10_000).checked_div(self.frames).unwrap_or(0);
                format!(
                    "{} of {} frames lost, {}.{:02} %",
                    self.lost,
                    self.frames,
                    share / 100,
                    share % 100
                )
            }
            Impairment::Delay { .. } => {
                let mean = u32::try_from(passed)
                    .ok()
                    .and_then(|passed| self.total.checked_div(passed))
                    .unwrap_or_default();
                format!(
                    "{} frames held {} to {} ms, {} ms on average",
                    self.frames,
                    self.shortest.unwrap_or_default().as_millis(),
                    self.longest.as_millis(),
                    mean.as_millis()
                )
            }
        }
    }
}

/// The links of every wired segment a machine is on, which its disturbances
/// degrade and clear together: shared by the switch of each.
#[derive(Debug, Default)]
pub(crate) struct Conditions {
    now: Mutex<(Option<Impairment>, Counted)>,
}

impl Conditions {
    /// Every link degraded so from now on, counted afresh.
    pub(crate) fn impose(&self, impairment: Impairment) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) =
            (Some(impairment), Counted::default());
    }

    /// Every link clear again: what it did while it was degraded.
    pub(crate) fn clear(&self) -> Counted {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        let counted = now.1;
        *now = (None, Counted::default());
        counted
    }

    /// What the links did so far while degraded, without clearing them: a
    /// test's look at whether the switch has taken a frame yet.
    #[cfg(test)]
    pub(crate) fn counted(&self) -> Counted {
        self.now.lock().unwrap_or_else(PoisonError::into_inner).1
    }

    /// When a frame that came down `line` at `now` leaves it, or none where
    /// it is lost -- counted while a link is degraded.
    pub(crate) fn departure(&self, line: &mut Line, now: Instant) -> Option<Instant> {
        let mut state = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        let leaves = line.departure(state.0, now);
        if state.0.is_some() {
            state.1.count(now, leaves);
        }
        leaves
    }
}

/// What the switch adds to a frame's crossing at the most, beside what the
/// link holds it for: its line out woken a little late on a shared host --
/// 2.3 ms at the most in measurement 0199, and room.
const OWN: Duration = Duration::from_millis(5);

/// How long TCP waits before it sends a lost SYN again: RFC 6298's initial
/// retransmission timeout, a second.
const RETRANSMITTED: Duration = Duration::from_secs(1);

/// The operator's tests of `claims` -- the image's -- that cannot hold
/// across a link degraded by `impairment` by their nature, each by its id
/// with why. Only the operator's: each is asked once, never again (Q-186),
/// where the prober asks atomos's own claims until they hold. Each pairing,
/// as docs/cli.md lists them ("A degraded link"):
///
/// - `latency` under a delay: a bound below what the link may take there
///   and back -- the SYN and its answer each crossing the machine's segment
///   once, held up to the longest delay and the switch's own time.
/// - `http` under a delay: a time below a page's round trips there and
///   back -- the connection's, TLS's where the address is `https`, and the
///   request's.
/// - `http` under a loss: a time no longer than TCP waits to send a lost
///   frame again.
/// - `clocked` under a loss: the time request is one datagram, never sent
///   again, so one lost frame of two fails it.
pub(crate) fn beyond_the_link(
    claims: &[Claim],
    impairment: Impairment,
) -> BTreeMap<String, String> {
    let there_and_back = (impairment.longest() + OWN) * 2;
    let milliseconds = |duration: Duration| duration.as_millis();
    claims
        .iter()
        .filter(|claim| claim.operators())
        .filter_map(|claim| {
            let why = match (&claim.check, impairment) {
                (
                    Check::Latency {
                        within,
                        answered: true,
                        ..
                    },
                    Impairment::Delay { .. },
                ) => {
                    let within = Duration::from_millis(*within);
                    (within < there_and_back).then(|| {
                        format!(
                            "a connection made within {} ms, where the link alone may take {} \
                             ms there and back",
                            milliseconds(within),
                            milliseconds(there_and_back)
                        )
                    })?
                }
                (
                    Check::Page(PageFrom {
                        url,
                        seconds,
                        answered: true,
                        ..
                    }),
                    _,
                ) => {
                    let given = Duration::from_secs(u64::from(*seconds));
                    let needs = match impairment {
                        Impairment::Delay { .. } => {
                            there_and_back * if url.starts_with("https:") { 3 } else { 2 }
                        }
                        Impairment::Loss { .. } => RETRANSMITTED,
                    };
                    (given <= needs).then(|| {
                        format!(
                            "a page given {} ms, where the link alone may take {} ms of it",
                            milliseconds(given),
                            milliseconds(needs)
                        )
                    })?
                }
                (Check::Clocked { answered: true, .. }, Impairment::Loss { .. }) => {
                    "one time request, never sent again: a lost request or answer fails it"
                        .to_owned()
                }
                _ => return None,
            };
            Some((claim.id.clone(), format!("{why} ({})", impairment.source())))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_port::Port;
    use atomos_test_world::claim::{Check, Claim, PageFrom};
    use proptest::prelude::{ProptestConfig, prop_assert, prop_assert_eq, proptest};

    use super::super::tests::claimed;
    use super::{Conditions, Counted, Impairment, Line, MILLION, SplitMix64, beyond_the_link};

    /// The arrivals of a stream of `gaps` -- each frame that many
    /// microseconds after the one before -- from `start`.
    fn arrivals(start: Instant, gaps: &[u16]) -> Vec<Instant> {
        gaps.iter()
            .scan(start, |at, gap| {
                *at += Duration::from_micros(u64::from(*gap));
                Some(*at)
            })
            .collect()
    }

    /// Two-sided 1 - 10^-9 quantile of the standard normal distribution: a
    /// bound a correct generator leaves once in a billion runs.
    const Z: f64 = 6.1;

    proptest! {
        // Each case draws 40,000 frames: the binomial bound below is tight
        // enough to tell 1 % from 0.9 % or 1.1 % only over that many.
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Loss (3GPP's packet error loss rate): over a stream
        /// of any spacing and any seed, the share of frames delivered lies
        /// within the binomial distribution's normal bound around the
        /// profile's, and a frame that is delivered leaves at once, in its
        /// order. Technique: property test over generated streams; oracle:
        /// the binomial distribution B(n, 0.99).
        #[test]
        fn a_lossy_link_delivers_its_share_within_the_binomial_bound(
            seed: u64,
            gaps in proptest::collection::vec(0_u16..2_000, 40_000),
        ) {
            let mut line = Line::seeded(seed);
            let start = Instant::now();
            let mut delivered = 0_u32;
            for at in arrivals(start, &gaps) {
                if let Some(leaves) = line.departure(Some(Impairment::LOSS), at) {
                    prop_assert_eq!(leaves, at);
                    delivered += 1;
                }
            }
            let frames = f64::from(u32::try_from(gaps.len()).expect("a count"));
            let kept = 1.0 - 10_000.0 / f64::from(MILLION);
            let deviation = (frames * kept * (1.0 - kept)).sqrt();
            let off = (f64::from(delivered) - frames * kept).abs();
            prop_assert!(off <= Z * deviation, "{delivered} of {frames}");
        }

        /// Delay (Y.1541's IPDV): over a stream of any spacing -- mostly
        /// dense, now and then idle for longer than two spreads -- every
        /// frame is held at least the least delay and at most the longest,
        /// and the course alone never sends a frame before one that came
        /// before it, nor does the line. Technique: property test over
        /// generated streams; oracle: Y.1541 class 0's bounds, 75 to 125 ms
        /// with a variation of 50 ms, and the order the frames came in.
        #[test]
        fn a_delayed_link_holds_each_frame_within_its_bounds_and_in_its_order(
            seed: u64,
            gaps in proptest::collection::vec(
                proptest::prop_oneof![19 => 0_u32..2_000, 1 => 100_000_u32..200_000],
                20_000,
            ),
        ) {
            let Impairment::Delay { least, spread } = Impairment::DELAY else {
                unreachable!("the delay profile is a delay");
            };
            let start = Instant::now();
            let arrived: Vec<Instant> = gaps
                .iter()
                .scan(start, |at, gap| {
                    *at += Duration::from_micros(u64::from(*gap));
                    Some(*at)
                })
                .collect();
            // The course alone, no frame held behind another.
            let mut line = Line::seeded(seed);
            let mut before = start;
            for at in &arrived {
                let held = line.held(least, spread, *at);
                prop_assert!(held >= least && held <= least + spread, "{held:?}");
                prop_assert!(*at + held >= before, "the course fell faster than time");
                before = *at + held;
            }
            // And through the line, the same.
            let mut line = Line::seeded(seed);
            let mut before = start;
            for at in &arrived {
                let leaves = line.departure(Some(Impairment::DELAY), *at).expect("never lost");
                prop_assert!(leaves >= *at + least && leaves <= *at + least + spread);
                prop_assert!(leaves >= before, "reordered");
                before = leaves;
            }
        }

        /// Delay's mean (Y.1541's IPTD): a frame every millisecond for 20 s,
        /// some 400 draws of the course, is held 100 ms on average, within
        /// the normal bound of the mean of that many uniform draws -- each
        /// draw weighs as much in the time a course lasts. Technique:
        /// property test over seeds; oracle: U(75 ms, 125 ms)'s mean and
        /// standard deviation, spread / sqrt(12).
        #[test]
        fn a_delayed_link_holds_its_frames_100_ms_on_average(seed: u64) {
            let Impairment::Delay { least, spread } = Impairment::DELAY else {
                unreachable!("the delay profile is a delay");
            };
            let mut line = Line::seeded(seed);
            let start = Instant::now();
            let frames = 20_000_u32;
            let total: Duration = (0..frames)
                .map(|frame| line.held(least, spread, start + Duration::from_millis(1) * frame))
                .sum();
            let mean = total.as_secs_f64() * 1_000.0 / f64::from(frames);
            let draws = f64::from(frames) / 50.0;
            let deviation = 50.0 / 12_f64.sqrt() / draws.sqrt();
            prop_assert!((mean - 100.0).abs() <= Z * deviation, "a mean of {mean} ms");
        }

        /// Cleared: every frame passes and leaves as it comes, or -- where
        /// frames of the degraded while are still held -- right behind the
        /// last of them, never before it. Technique: property test;
        /// oracle: the specification of a clear link.
        #[test]
        fn a_cleared_link_passes_every_frame_and_none_before_one_still_held(
            seed: u64,
            gaps in proptest::collection::vec(0_u16..2_000, 1..500),
        ) {
            let mut line = Line::seeded(seed);
            let start = Instant::now();
            let held = line.departure(Some(Impairment::DELAY), start).expect("held");
            for at in arrivals(start, &gaps) {
                let leaves = line.departure(None, at).expect("a clear link loses nothing");
                prop_assert_eq!(leaves, at.max(held));
            }
        }
    }

    #[test]
    fn a_generator_draws_splitmix64_s_published_sequence() {
        // Requirement: the line's draws are SplitMix64's, reduced to a range
        // without passing it. Technique: known-answer test; oracle: Vigna's
        // reference implementation's output for seed 0.
        // The reference sequence of seed 0 (Vigna's splitmix64.c).
        let mut random = SplitMix64(0);
        assert_eq!(
            [random.next(), random.next(), random.next()],
            [
                0xe220_a839_7b1d_cdaf,
                0x6e78_9e6a_a1b9_65f4,
                0x06c4_5d18_8009_454f
            ]
        );
        // A draw up to a bound never passes it, and reaches both ends.
        let mut random = SplitMix64(7);
        let draws: Vec<u64> = (0..1_000).map(|_| random.up_to(3)).collect();
        assert!(draws.iter().all(|draw| *draw <= 3));
        assert!(draws.contains(&0) && draws.contains(&3), "{draws:?}");
        assert_eq!(SplitMix64(9).up_to(0), 0);
    }

    #[test]
    fn the_profiles_are_their_sources_bounds() {
        // Requirement: M3.175, each profile a published bound. Technique:
        // known-answer test; oracle: ITU-T Y.1541 Table 1 class 0 and 3GPP
        // TS 23.203 Table 6.1.7 QCI 1.
        // Y.1541 class 0: a mean of 100 ms, a variation of 50 ms.
        let Impairment::Delay { least, spread } = Impairment::DELAY else {
            unreachable!("the delay profile is a delay");
        };
        assert_eq!(least + spread / 2, Duration::from_millis(100));
        assert_eq!(spread, Duration::from_millis(50));
        assert_eq!(Impairment::DELAY.longest(), Duration::from_millis(125));
        assert_eq!(Impairment::DELAY.source(), "ITU-T Y.1541 class 0");
        // A delay of no spread holds each frame its least, no course drawn.
        let mut line = Line::seeded(3);
        let now = Instant::now();
        assert_eq!(line.held(least, Duration::ZERO, now), least);
        assert!(line.course.is_none());
        // QCI 1: 10^-2.
        assert_eq!(
            Impairment::LOSS,
            Impairment::Loss {
                per_million: MILLION / 100
            }
        );
        assert_eq!(Impairment::LOSS.longest(), Duration::ZERO);
        assert_eq!(Impairment::LOSS.source(), "3GPP TS 23.203 QCI 1");
    }

    #[test]
    fn a_line_s_course_goes_on_a_spread_later_and_a_lossy_line_passes_the_rest_at_once() {
        // Requirement: M3.175 -- the delay a course drawn afresh every
        // spread, never falling faster than time passes, and a lossy link
        // passing each frame it does not lose as it comes. Technique:
        // example-based test at fixed moments (the property tests take the
        // generated streams); oracle: the course docs/cli.md describes, the
        // profiles' bounds.
        let Impairment::Delay { least, spread } = Impairment::DELAY else {
            unreachable!("the delay profile is a delay");
        };
        let mut line = Line::seeded(5);
        let start = Instant::now();
        let first = line.held(least, spread, start);
        let course = line.course.expect("a course drawn");
        assert_eq!(first, course.start);
        // A spread and a fifth on: the course goes on from where it ended.
        let later = start + spread + spread / 5;
        let held = line.held(least, spread, later);
        let moved = line.course.expect("the course");
        assert_eq!(moved.from, start + spread);
        assert_eq!(moved.start, course.end);
        assert!((least..=least + spread).contains(&held), "{held:?}");
        assert!(
            later + held >= start + first,
            "a frame left before one ahead of it"
        );

        let mut line = Line::seeded(5);
        let departures: Vec<(Instant, Option<Instant>)> = (0..1_000u32)
            .map(|frame| {
                let now = start + Duration::from_millis(1) * frame;
                (now, line.departure(Some(Impairment::LOSS), now))
            })
            .collect();
        let lost = departures
            .iter()
            .filter(|(_, leaves)| leaves.is_none())
            .count();
        // Ten expected of a thousand at 10^-2.
        assert!((1..100).contains(&lost), "{lost} lost");
        assert!(
            departures
                .iter()
                .all(|(now, leaves)| leaves.is_none_or(|leaves| leaves == *now)),
            "a frame not lost is held"
        );
    }

    #[test]
    fn conditions_count_what_a_degraded_link_did_and_nothing_while_clear() {
        // Requirement: the summary says what the links did while degraded,
        // counted afresh for each disturbance. Technique: state transition
        // test (clear, delayed, cleared, lossy); oracle: the frames handed.
        let conditions = Conditions::default();
        let mut line = Line::seeded(1);
        let start = Instant::now();
        // Clear: passed at once, and not counted.
        assert_eq!(conditions.departure(&mut line, start), Some(start));
        conditions.impose(Impairment::DELAY);
        let leaves = conditions
            .departure(&mut line, start)
            .expect("a delay loses nothing");
        let counted = conditions.clear();
        let held = leaves.duration_since(start);
        assert_eq!(
            counted,
            Counted {
                frames: 1,
                lost: 0,
                shortest: Some(held),
                longest: held,
                total: held,
            }
        );
        assert_eq!(conditions.clear(), Counted::default(), "counted afresh");
        // Lost frames are counted as lost, and held for nothing.
        conditions.impose(Impairment::Loss {
            per_million: MILLION,
        });
        assert_eq!(conditions.departure(&mut line, leaves), None);
        assert_eq!(
            conditions.clear(),
            Counted {
                frames: 1,
                lost: 1,
                ..Counted::default()
            }
        );
    }

    #[test]
    fn what_a_degraded_link_did_is_said_with_its_counts() {
        // Requirement: the summary's row of each degraded link. Technique:
        // example-based test, with a link nothing crossed as the boundary;
        // oracle: the counts given.
        let counted = Counted {
            frames: 4_812,
            lost: 49,
            shortest: Some(Duration::from_micros(75_020)),
            longest: Duration::from_micros(124_990),
            total: Duration::from_millis(4_763 * 100),
        };
        assert_eq!(
            counted.said(Impairment::LOSS),
            "49 of 4812 frames lost, 1.01 %"
        );
        assert_eq!(
            counted.said(Impairment::DELAY),
            "4812 frames held 75 to 124 ms, 100 ms on average"
        );
        // A link nothing crossed.
        assert_eq!(
            Counted::default().said(Impairment::LOSS),
            "0 of 0 frames lost, 0.00 %"
        );
        assert_eq!(
            Counted::default().said(Impairment::DELAY),
            "0 frames held 0 to 0 ms, 0 ms on average"
        );
    }

    #[test]
    fn an_operator_s_test_whose_bound_the_link_rules_out_is_beyond_it() {
        // Requirement: M3.175 -- a claim that cannot hold on a degraded link
        // by its nature is said, never failed, derived from its kind and the
        // profile. Technique: decision table over the kinds, their bounds
        // around the profiles' and an operator's test against atomos's own;
        // oracle: Y.1541 class 0's longest delay crossed twice, the
        // switch's own 5 ms a crossing, and RFC 6298's first retransmission
        // of a second.
        let lan = || "lan".to_owned();
        let latency = |within, answered| Check::Latency {
            network: lan(),
            on: lan(),
            port: Port::tcp(22),
            within,
            answered,
        };
        let page = |url: &str, seconds| {
            Check::Page(PageFrom {
                network: lan(),
                on: lan(),
                url: url.to_owned(),
                status: 200,
                contains: None,
                seconds,
                answered: true,
            })
        };
        let clocked = || Check::Clocked {
            network: lan(),
            on: lan(),
            answered: true,
        };
        let claims: &[Claim] = &[
            claimed("tests:fast", "tests.latency:3", latency(259, true)),
            claimed("tests:enough", "tests.latency:9", latency(260, true)),
            claimed("tests:slow", "tests.latency:12", latency(5, false)),
            claimed("tests:page", "tests.http:20", page("https://gw/", 1)),
            claimed("tests:slow-page", "tests.http:24", page("http://gw/", 2)),
            claimed("tests:clock", "tests.ntp:28", clocked()),
            claimed("time:clocked/lan", "time:-", clocked()),
            claimed(
                "ssh:closed/lan",
                "networks.role:4",
                Check::PortNotReachableFrom {
                    network: lan(),
                    on: lan(),
                    port: Port::tcp(22),
                },
            ),
        ];
        let ids = |impairment: Impairment| -> Vec<(String, String)> {
            beyond_the_link(claims, impairment).into_iter().collect()
        };
        assert_eq!(
            ids(Impairment::DELAY),
            [(
                "tests:fast".to_owned(),
                "a connection made within 259 ms, where the link alone may take 260 ms there \
                 and back (ITU-T Y.1541 class 0)"
                    .to_owned()
            )],
            "a page's second is more than three round trips"
        );
        assert_eq!(
            ids(Impairment::LOSS),
            [
                (
                    "tests:clock".to_owned(),
                    "one time request, never sent again: a lost request or answer fails it \
                     (3GPP TS 23.203 QCI 1)"
                        .to_owned()
                ),
                (
                    "tests:page".to_owned(),
                    "a page given 1000 ms, where the link alone may take 1000 ms of it (3GPP TS \
                     23.203 QCI 1)"
                        .to_owned()
                ),
            ],
            "atomos's own clock is asked until it holds"
        );
        // A delay that takes more than a page's second: TLS's round trip
        // counted for an https address, none for a plain one.
        let slower = Impairment::Delay {
            least: Duration::from_millis(500),
            spread: Duration::ZERO,
        };
        let pages: Vec<String> = beyond_the_link(claims, slower)
            .into_keys()
            .filter(|id| id.contains("page"))
            .collect();
        assert_eq!(pages, ["tests:page", "tests:slow-page"]);
        let plain = beyond_the_link(
            claims,
            Impairment::Delay {
                least: Duration::from_millis(300),
                spread: Duration::ZERO,
            },
        );
        assert!(plain.contains_key("tests:page") && !plain.contains_key("tests:slow-page"));
    }
}
