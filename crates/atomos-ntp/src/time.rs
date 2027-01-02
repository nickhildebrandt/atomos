// SPDX-License-Identifier: Apache-2.0

//! Follows `statime-ntp`: `src/time_types.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! Time as NTP counts it: a moment of the protocol's own era
//! ([`Timestamp`], seconds since 1900 in 32.32 fixed point), a signed
//! length between two of them ([`SignedDuration`]), the monotonic clock a
//! source orders its own work by ([`MonotonicInstant`]), and how often a server
//! is asked ([`PollInterval`]).

use std::ops::{Add, AddAssign, Div, Neg, Sub, SubAssign};
use std::time::{Duration, Instant};

/// A moment of the monotonic clock, `CLOCK_MONOTONIC`: what the source
/// orders its requests and the filter its samples by, which no step of the
/// wall clock moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonotonicInstant {
    /// The standard library's monotonic moment.
    instant: Instant,
}

impl MonotonicInstant {
    /// Now, on the monotonic clock.
    #[must_use]
    pub fn now() -> Self {
        Self {
            instant: Instant::now(),
        }
    }

    /// How far apart the two moments are, whichever is the later.
    #[must_use]
    pub(crate) fn abs_diff(self, other: Self) -> SignedDuration {
        let duration = if self.instant >= other.instant {
            self.instant - other.instant
        } else {
            other.instant - self.instant
        };
        SignedDuration::from_system_duration(duration)
    }
}

impl Add<Duration> for MonotonicInstant {
    type Output = Self;

    fn add(self, other: Duration) -> Self {
        Self {
            instant: self.instant + other,
        }
    }
}

/// How many nanoseconds a second has.
const NANOSECONDS: u64 = 1_000_000_000;

/// The seconds from NTP's first era's start, 1900, to 1970's.
const UNIX_EPOCH: i64 = 2_208_988_800;

/// The seconds of an era: 2^32.
const ERA: i64 = 1 << 32;

/// Whether `unix_seconds` -- seconds since 1970, by UTC -- falls on the last
/// day of a month: the only day whose end a leap second may be inserted or
/// deleted at (ITU-R TF.460-6, section 2.1; RFC 5905 section 7.3). A moment
/// beyond the calendar's years, -9999 to 9999, is on no such day.
#[must_use]
pub fn last_day_of_a_month(unix_seconds: i64) -> bool {
    jiff::Timestamp::from_second(unix_seconds).is_ok_and(|moment| {
        let day = jiff::tz::Offset::UTC.to_datetime(moment).date();
        day == day.last_of_month()
    })
}

/// A moment as NTP writes it: seconds since the start of its era in the
/// upper 32 bits and the fraction of a second, in units of 2^-32 s, in the
/// lower, the era itself left out (RFC 5905 section 6). Arithmetic wraps
/// across an era's end, as the protocol needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Timestamp {
    /// The 64 bits of the wire format.
    timestamp: u64,
}

impl Timestamp {
    /// The moment the wire's eight bytes say.
    #[must_use]
    pub const fn from_bits(bits: [u8; 8]) -> Self {
        Self {
            timestamp: u64::from_be_bytes(bits),
        }
    }

    /// The eight bytes the wire carries it as.
    #[must_use]
    pub const fn to_bits(self) -> [u8; 8] {
        self.timestamp.to_be_bytes()
    }

    /// The moment `seconds` and `nanoseconds` after the start of the
    /// current era: what the kernel's realtime clock reads, moved to 1900.
    /// Nanoseconds of a second or more carry into the seconds.
    #[must_use]
    pub const fn from_seconds_nanoseconds(seconds: u32, nanoseconds: u32) -> Self {
        let fraction = ((nanoseconds as u64) << 32) / NANOSECONDS;
        Self {
            timestamp: ((seconds as u64) << 32).wrapping_add(fraction),
        }
    }

    /// The moment `seconds` and `nanoseconds` after 1970 is, as NTP counts
    /// it: seconds from 1900, modulo its era (RFC 5905 section 6) -- what
    /// the kernel's realtime clock reads, moved to 1900. Read back as Unix
    /// seconds, it is the same second for every second of the era that
    /// holds 1970 to 2106.
    #[must_use]
    pub const fn from_unix(seconds: i64, nanoseconds: u32) -> Self {
        // Taken modulo the era before and after the move: no second a
        // `time_t` holds overflows it.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the remainder of an era lies in [0, 2^32)"
        )]
        let seconds = (seconds.rem_euclid(ERA) + UNIX_EPOCH).rem_euclid(ERA) as u32;
        Self::from_seconds_nanoseconds(seconds, nanoseconds)
    }

    /// A moment drawn at random, which a request carries as its transmit
    /// timestamp so that nobody on the path learns the client's clock from
    /// it, and which the answer must carry back as its origin.
    ///
    /// # Errors
    ///
    /// Where the machine produced no randomness.
    pub fn random() -> Result<Self, atomos_cryptography::random::Unavailable> {
        Ok(Self::from_bits(
            atomos_cryptography::random::public_array::<8>()?,
        ))
    }

    /// The whole seconds since 1970 this moment is, of the era that holds
    /// 1970 to 2106: a moment that reads before 1970 is of NTP's second
    /// era, which begins in 2036 (RFC 5905 section 6) -- a clock that keeps
    /// time from servers reads after its image's date, and no image is of
    /// before 1970.
    #[must_use]
    pub(crate) const fn unix_seconds(self) -> i64 {
        let seconds = (self.timestamp >> 32).cast_signed();
        if seconds >= UNIX_EPOCH {
            seconds - UNIX_EPOCH
        } else {
            seconds + ERA - UNIX_EPOCH
        }
    }

    /// The nanoseconds since 1970 this moment is, of the era that holds
    /// 1970 to 2106 (as its seconds since 1970 are read), its fraction
    /// rounded down to the nanosecond: how a diagnosis writes a moment, as
    /// the journal and every other clock reading do.
    #[must_use]
    pub fn unix_nanoseconds(self) -> i128 {
        let fraction = ((self.timestamp & 0xffff_ffff) * NANOSECONDS) >> 32;
        i128::from(self.unix_seconds()) * i128::from(NANOSECONDS) + i128::from(fraction)
    }

    /// Whether this moment lies before `other`, across an era's end as
    /// well: the nearer of the two readings of their difference decides.
    #[must_use]
    pub(crate) fn is_before(self, other: Self) -> bool {
        self - other < SignedDuration::ZERO
    }
}

impl Add<SignedDuration> for Timestamp {
    type Output = Self;

    fn add(self, other: SignedDuration) -> Self {
        // Two's complement makes a negative length a step back, and the
        // wrap carries the moment across an era's end.
        Self {
            timestamp: self.timestamp.wrapping_add(other.duration.cast_unsigned()),
        }
    }
}

impl AddAssign<SignedDuration> for Timestamp {
    fn add_assign(&mut self, other: SignedDuration) {
        *self = *self + other;
    }
}

impl Sub for Timestamp {
    type Output = SignedDuration;

    fn sub(self, other: Self) -> SignedDuration {
        // Taken as signed, the wrapped difference is the one of the two
        // readings across eras that is the shorter, which is the one meant.
        SignedDuration {
            duration: self.timestamp.wrapping_sub(other.timestamp).cast_signed(),
        }
    }
}

impl Sub<SignedDuration> for Timestamp {
    type Output = Self;

    fn sub(self, other: SignedDuration) -> Self {
        Self {
            timestamp: self.timestamp.wrapping_sub(other.duration.cast_unsigned()),
        }
    }
}

impl SubAssign<SignedDuration> for Timestamp {
    fn sub_assign(&mut self, other: SignedDuration) {
        *self = *self - other;
    }
}

/// A signed length of time in the timestamps' units, 2^-32 s: negative
/// where the first of two moments is the later. Its arithmetic saturates,
/// so that two long lengths never cancel into a short one a filter would
/// take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct SignedDuration {
    /// The length in units of 2^-32 s.
    duration: i64,
}

impl SignedDuration {
    /// No time at all.
    pub const ZERO: Self = Self { duration: 0 };

    /// The longest length there is, which stands for "unknown, and as bad
    /// as can be" where nothing is measured yet.
    pub const MAX: Self = Self { duration: i64::MAX };

    /// The length NTP's short format writes in four bytes, 16.16 fixed
    /// point: a root delay or dispersion (RFC 5905 section 6).
    #[must_use]
    pub(crate) const fn from_bits_short(bits: [u8; 4]) -> Self {
        Self {
            duration: (u32::from_be_bytes(bits) as i64) << 16,
        }
    }

    /// The four bytes of the short format: nought for a negative length,
    /// which no root delay or dispersion has, and the format's largest for
    /// one too long for it.
    #[must_use]
    pub(crate) fn to_bits_short(self) -> [u8; 4] {
        let short = u32::try_from(self.duration.max(0) >> 16).unwrap_or(u32::MAX);
        short.to_be_bytes()
    }

    /// The length in whole nanoseconds, rounded towards minus infinity:
    /// how a diagnosis writes it.
    #[must_use]
    pub fn nanoseconds(self) -> i64 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "2^63 units of 2^-32 s are 2^31 s, under 2^63 ns"
        )]
        let nanoseconds = ((i128::from(self.duration) * i128::from(NANOSECONDS)) >> 32) as i64;
        nanoseconds
    }

    /// The length in seconds, for the filter's statistics.
    #[must_use]
    #[expect(
        clippy::cast_precision_loss,
        reason = "a length of time as a float, as every statistic of the filter takes it"
    )]
    pub fn to_seconds(self) -> f64 {
        self.duration as f64 / 4_294_967_296.0
    }

    /// The length `seconds` is, saturated at the format's bounds; a value
    /// that is no number is no time at all.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a float made fixed point: Rust's conversion saturates, and nothing else is meant"
    )]
    pub fn from_seconds(seconds: f64) -> Self {
        Self {
            duration: (seconds * 4_294_967_296.0) as i64,
        }
    }

    /// The same length, forward.
    #[must_use]
    pub const fn abs(self) -> Self {
        Self {
            duration: self.duration.saturating_abs(),
        }
    }

    /// How far apart the two lengths are.
    #[must_use]
    pub(crate) fn abs_diff(self, other: Self) -> Self {
        (self - other).abs()
    }

    /// 2^`exponent` seconds, as a precision or a poll interval writes it:
    /// the format's largest above 2^30 s, nothing below 2^-32 s.
    #[must_use]
    pub const fn from_exponent(exponent: i8) -> Self {
        Self {
            duration: match exponent {
                31.. => i64::MAX,
                1..=30 => 0x1_0000_0000_i64 << exponent,
                -32..=0 => 0x1_0000_0000_i64 >> -exponent,
                _ => 0,
            },
        }
    }

    /// The length a [`Duration`] is, saturated at the format's largest.
    #[must_use]
    pub fn from_system_duration(duration: Duration) -> Self {
        let seconds = duration.as_secs().min(i32::MAX.cast_unsigned().into());
        let fraction = (u64::from(duration.subsec_nanos()) << 32) / NANOSECONDS;
        Self {
            duration: ((seconds << 32) | fraction).cast_signed(),
        }
    }
}

impl Add for SignedDuration {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            duration: self.duration.saturating_add(other.duration),
        }
    }
}

impl AddAssign for SignedDuration {
    fn add_assign(&mut self, other: Self) {
        *self = *self + other;
    }
}

impl Sub for SignedDuration {
    type Output = Self;

    fn sub(self, other: Self) -> Self {
        Self {
            duration: self.duration.saturating_sub(other.duration),
        }
    }
}

impl SubAssign for SignedDuration {
    fn sub_assign(&mut self, other: Self) {
        *self = *self - other;
    }
}

impl Neg for SignedDuration {
    type Output = Self;

    fn neg(self) -> Self {
        Self {
            duration: self.duration.saturating_neg(),
        }
    }
}

impl Div<i64> for SignedDuration {
    type Output = Self;

    fn div(self, divisor: i64) -> Self {
        Self {
            duration: self.duration.checked_div(divisor).unwrap_or(i64::MAX),
        }
    }
}

/// How often a server is asked, as NTP writes it: 2^n seconds, n a signed
/// byte (RFC 5905 section 7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PollInterval(i8);

/// The shortest and the longest [`PollInterval`] a source may be asked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollIntervalLimits {
    /// The shortest.
    pub min: PollInterval,
    /// The longest.
    pub max: PollInterval,
}

impl Default for PollIntervalLimits {
    /// 16 s to 1024 s. The shortest is RFC 5905's least, MINPOLL (section
    /// 7.2), below the 64 s its section 7.3 suggests as a default: at it a
    /// starting filter has its eighth sample two minutes after its first
    /// (decision 0153 item 6). The longest is section 7.3's suggested
    /// default, far below MAXPOLL's 36 h, since a client that does not send
    /// bursts answers a change of its environment only as often as it asks.
    fn default() -> Self {
        Self {
            min: PollInterval(4),
            max: PollInterval(10),
        }
    }
}

impl PollInterval {
    /// The interval 2^`exponent` seconds.
    #[must_use]
    pub const fn from_exponent(exponent: i8) -> Self {
        Self(exponent)
    }

    /// The interval a packet's poll byte says.
    #[must_use]
    pub(crate) const fn from_byte(byte: u8) -> Self {
        Self(byte.cast_signed())
    }

    /// The byte a packet carries it as.
    #[must_use]
    pub(crate) const fn as_byte(self) -> u8 {
        self.0.cast_unsigned()
    }

    /// Twice as long, within `limits`.
    #[must_use]
    pub(crate) fn doubled(self, limits: PollIntervalLimits) -> Self {
        Self(self.0.saturating_add(1)).min(limits.max)
    }

    /// Half as long, within `limits`.
    #[must_use]
    pub(crate) fn halved(self, limits: PollIntervalLimits) -> Self {
        Self(self.0.saturating_sub(1)).max(limits.min)
    }

    /// The interval as a length of NTP's.
    #[must_use]
    pub(crate) const fn as_duration(self) -> SignedDuration {
        SignedDuration::from_exponent(self.0)
    }

    /// The interval as a [`Duration`]: a second at the least, 2^31 s at the
    /// most.
    #[must_use]
    pub(crate) const fn as_system_duration(self) -> Duration {
        let shift = if self.0 < 0 {
            0
        } else if self.0 > 31 {
            31
        } else {
            self.0.cast_unsigned()
        };
        Duration::from_secs(1 << shift)
    }
}

impl Default for PollInterval {
    /// 16 s, the shortest of RFC 5905's.
    fn default() -> Self {
        Self(4)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use atomos_testkit::floats;
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        ERA, MonotonicInstant, PollInterval, PollIntervalLimits, SignedDuration, Timestamp,
        UNIX_EPOCH,
    };

    /// A timestamp of the given 64 bits, for the tests of every module.
    pub(crate) const fn timestamp(timestamp: u64) -> Timestamp {
        Timestamp { timestamp }
    }

    /// A length of the given units of 2^-32 s, for the tests of every
    /// module.
    pub(crate) const fn duration(duration: i64) -> SignedDuration {
        SignedDuration { duration }
    }

    /// Verifies: REQ-TIME-142. Technique: boundary. Oracle: specification.
    #[test]
    fn timestamps_subtract_across_an_era_s_end_to_the_nearer_length() {
        let before = timestamp(u64::MAX - 5);
        let after = timestamp(4);
        assert_eq!(after - before, duration(10));
        assert_eq!(before - after, duration(-10));
        assert!(before.is_before(after));
        assert!(!after.is_before(before));
        assert_eq!(before + duration(10), after);
        assert_eq!(after - duration(10), before);
        let mut moved = before;
        moved += duration(10);
        assert_eq!(moved, after);
        moved -= duration(10);
        assert_eq!(moved, before);
    }

    /// Verifies: REQ-TIME-244. Technique: partition. Oracle: relation.
    #[test]
    fn a_timestamp_reads_back_the_bits_it_was_written_as() {
        let bits = [1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(Timestamp::from_bits(bits).to_bits(), bits);
        assert_eq!(Timestamp::default().to_bits(), [0; 8]);
    }

    /// Verifies: REQ-TIME-244. Technique: partition. Oracle: specification.
    #[test]
    fn seconds_and_nanoseconds_become_the_fixed_point_fraction() {
        assert_eq!(
            Timestamp::from_seconds_nanoseconds(1, 500_000_000),
            timestamp((1 << 32) | (1 << 31))
        );
        assert_eq!(
            Timestamp::from_seconds_nanoseconds(0, 0),
            Timestamp::default()
        );
    }

    /// Verifies: REQ-TIME-20. Technique: partition. Oracle: invariant.
    #[test]
    fn moments_and_lengths_are_written_in_nanoseconds() {
        // Requirement: a diagnosis writes a moment as nanoseconds since
        // 1970 and a length as whole nanoseconds, rounded down (roadmap
        // M5.239). Technique: values at the fraction's and the era's edges.
        // Oracle: the arithmetic written out.
        assert_eq!(
            Timestamp::from_unix(1_798_254_373, 898_288_000).unix_nanoseconds(),
            1_798_254_373_898_287_999
        );
        assert_eq!(Timestamp::from_unix(0, 0).unix_nanoseconds(), 0);
        assert_eq!(
            Timestamp::from_unix(0, 999_999_999).unix_nanoseconds(),
            999_999_998
        );
        // NTP's second era, which begins in 2036, read as after 2036.
        assert_eq!(
            Timestamp::from_seconds_nanoseconds(1, 0).unix_nanoseconds(),
            i128::from(1 + ERA - UNIX_EPOCH) * 1_000_000_000
        );
        assert_eq!(
            SignedDuration::from_seconds(0.0125).nanoseconds(),
            12_499_999
        );
        assert_eq!(
            SignedDuration::from_seconds(-0.0125).nanoseconds(),
            -12_500_000
        );
        assert_eq!(SignedDuration::ZERO.nanoseconds(), 0);
        assert_eq!(SignedDuration::MAX.nanoseconds(), 2_147_483_647_999_999_999);
    }

    #[test]
    fn random_timestamps_differ_from_one_draw_to_the_next() {
        let one = Timestamp::random().expect("randomness");
        let other = Timestamp::random().expect("randomness");
        assert_ne!(one, other);
    }

    /// Verifies: REQ-TIME-143. Technique: boundary. Oracle: specification.
    #[test]
    fn durations_saturate_rather_than_wrap() {
        assert_eq!(SignedDuration::MAX + duration(1), SignedDuration::MAX);
        assert_eq!(duration(i64::MIN) - duration(1), duration(i64::MIN));
        assert_eq!(-duration(i64::MIN), SignedDuration::MAX);
        assert_eq!(duration(i64::MIN).abs(), SignedDuration::MAX);
        let mut summed = duration(3);
        summed += duration(4);
        assert_eq!(summed, duration(7));
        summed -= duration(10);
        assert_eq!(summed, duration(-3));
        assert_eq!(duration(-3).abs_diff(duration(4)), duration(7));
        assert_eq!(duration(9) / 2, duration(4));
        assert_eq!(duration(9) / 0, SignedDuration::MAX);
    }

    /// Verifies: REQ-TIME-228. Technique: boundary. Oracle: specification.
    #[test]
    fn the_short_format_keeps_sixteen_bits_of_each_part_and_saturates() {
        let one_and_a_half = SignedDuration::from_bits_short([0, 1, 0x80, 0]);
        assert!((one_and_a_half.to_seconds() - 1.5).abs() < 1e-9);
        assert_eq!(one_and_a_half.to_bits_short(), [0, 1, 0x80, 0]);
        assert_eq!(duration(-1).to_bits_short(), [0; 4]);
        assert_eq!(SignedDuration::MAX.to_bits_short(), [0xFF; 4]);
    }

    /// Verifies: REQ-TIME-143. Technique: boundary. Oracle: specification.
    #[test]
    fn exponents_are_powers_of_two_seconds_within_the_format() {
        assert_eq!(SignedDuration::from_exponent(0).to_seconds(), 1.0);
        assert_eq!(SignedDuration::from_exponent(4).to_seconds(), 16.0);
        assert_eq!(SignedDuration::from_exponent(-1).to_seconds(), 0.5);
        assert_eq!(SignedDuration::from_exponent(31), SignedDuration::MAX);
        assert_eq!(SignedDuration::from_exponent(-33), SignedDuration::ZERO);
    }

    /// Verifies: REQ-TIME-143. Technique: boundary. Oracle: specification.
    #[test]
    fn a_system_duration_converts_and_saturates_at_the_format_s_largest_second() {
        let converted = SignedDuration::from_system_duration(Duration::from_millis(2500));
        assert!((converted.to_seconds() - 2.5).abs() < 1e-9);
        let longest = SignedDuration::from_system_duration(Duration::MAX);
        assert!(longest.to_seconds() >= f64::from(i32::MAX));
    }

    /// Verifies: REQ-TIME-244. Technique: metamorphic. Oracle: relation.
    #[test]
    fn monotonic_moments_are_apart_by_the_same_length_either_way() {
        let earlier = MonotonicInstant::now();
        let later = earlier + Duration::from_secs(3);
        assert_eq!(later.abs_diff(earlier), earlier.abs_diff(later));
        assert!((later.abs_diff(earlier).to_seconds() - 3.0).abs() < 1e-9);
    }

    /// Verifies: REQ-TIME-223. Technique: boundary. Oracle: specification.
    #[test]
    fn poll_intervals_step_within_their_limits() {
        let limits = PollIntervalLimits::default();
        assert_eq!(PollInterval::default(), limits.min);
        assert_eq!(limits.min.halved(limits), limits.min);
        assert_eq!(limits.max.doubled(limits), limits.max);
        assert_eq!(limits.min.doubled(limits), PollInterval::from_exponent(5));
        assert_eq!(limits.max.halved(limits), PollInterval::from_exponent(9));
        assert_eq!(
            PollInterval::from_byte(0xFF),
            PollInterval::from_exponent(-1)
        );
        assert_eq!(PollInterval::from_exponent(-1).as_byte(), 0xFF);
        assert_eq!(
            PollInterval::from_exponent(6).as_duration().to_seconds(),
            64.0
        );
        assert_eq!(
            PollInterval::from_exponent(-3).as_system_duration(),
            Duration::from_secs(1)
        );
        assert_eq!(
            PollInterval::from_exponent(6).as_system_duration(),
            Duration::from_secs(64)
        );
        assert_eq!(
            PollInterval::from_exponent(40).as_system_duration(),
            Duration::from_secs(1 << 31)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-244. Technique: property. Oracle: relation.
        #[test]
        fn seconds_survive_the_fixed_point_within_its_resolution(seconds in floats::within(-1.0e9..1.0e9f64)) {
            let back = SignedDuration::from_seconds(seconds).to_seconds();
            prop_assert!((back - seconds).abs() < 1e-9 * seconds.abs().max(1.0));
        }

        /// Verifies: REQ-TIME-142. Technique: property. Oracle: relation.
        #[test]
        fn adding_and_subtracting_a_length_returns_to_the_moment(start: u64, length: i64) {
            let moment = timestamp(start);
            prop_assert_eq!((moment + duration(length)) - duration(length), moment);
        }
    }

    /// Verifies: REQ-TIME-13. Technique: boundary. Oracle: reference.
    /// Boundary: the days around the ends of months that ended with a leap
    /// second, the leap days of the rules of 4, 100 and 400, the epoch, the
    /// first and last second of a day, the last month's end of the
    /// calendar's years and the seconds beyond them; the oracle is the days
    /// GNU `date -u` counts to each date.
    #[test]
    fn the_last_day_of_each_month_is_told_from_every_other() {
        // The seconds of a day, as UTC counts them.
        const DAY: i64 = 86_400;
        // 2016-12-31 and 2015-06-30 ended with leap seconds; 2024-02-29 is
        // a leap year's last day of February, 2023-02-28 another year's.
        let day = |year_days: i64| year_days * DAY + 43_200;
        let at = |days: i64| super::last_day_of_a_month(day(days));
        // Days since 1970: 2016-12-31 is 17_166, 2015-06-30 is 16_616.
        assert!(at(17_166));
        assert!(!at(17_165));
        assert!(!at(17_167));
        assert!(at(16_616));
        assert!(!at(16_615));
        // 2024-02-28 is 19_781, 2024-02-29 is 19_782; 2023-02-28 is 19_416.
        assert!(!at(19_781));
        assert!(at(19_782));
        assert!(at(19_416));
        // 2000 is a leap year by the rule of 400: 2000-02-28 is 11_015,
        // 2000-02-29 11_016. 1900 and 2100 are none by the rule of 100:
        // 1900-02-28 is -25_509, 2100-02-28 47_540.
        assert!(!at(11_015));
        assert!(at(11_016));
        assert!(at(-25_509));
        assert!(!at(-25_510));
        assert!(at(47_540));
        assert!(!at(47_539));
        // Every second of the day counts, the last as the first.
        assert!(super::last_day_of_a_month(17_166 * DAY));
        assert!(super::last_day_of_a_month(17_167 * DAY - 1));
        assert!(!super::last_day_of_a_month(17_167 * DAY));
        // Before 1970, as the calendar runs on: 1969-12-31, and 1970-01-01
        // after it is none.
        assert!(super::last_day_of_a_month(-1));
        assert!(!super::last_day_of_a_month(0));
        // 9999-11-30 is 2_932_865, the last month's end the calendar
        // holds whole; beyond its years no day is a month's last.
        assert!(at(2_932_865));
        assert!(!super::last_day_of_a_month(i64::MAX));
        assert!(!super::last_day_of_a_month(i64::MIN));
    }

    /// Verifies: REQ-TIME-142. Technique: boundary. Oracle: specification.
    #[test]
    fn an_ntp_moment_is_read_as_seconds_since_1970_across_the_era() {
        let moment = |seconds: u32| Timestamp::from_seconds_nanoseconds(seconds, 0);
        assert_eq!(moment(2_208_988_800).unix_seconds(), 0);
        assert_eq!(moment(3_975_000_000).unix_seconds(), 1_766_011_200);
        // Past 2036's turn of the era, the count starts again from nought.
        assert_eq!(moment(5).unix_seconds(), (1_i64 << 32) + 5 - 2_208_988_800);
    }

    /// Verifies: REQ-TIME-142. Technique: boundary. Oracle: specification.
    #[test]
    fn seconds_since_1970_are_moved_to_ntp_s_era_and_back() {
        // RFC 5905 section 6: 1970-01-01 is 2,208,988,800 s after 1900.
        assert_eq!(
            Timestamp::from_unix(0, 0),
            Timestamp::from_seconds_nanoseconds(2_208_988_800, 0)
        );
        assert_eq!(
            Timestamp::from_unix(1_766_011_200, 500_000_000),
            Timestamp::from_seconds_nanoseconds(3_975_000_000, 500_000_000)
        );
        // Past 2036's turn of the era the count starts again from nought,
        // and before 1900 it is the era before's.
        let turn = (1_i64 << 32) - 2_208_988_800;
        assert_eq!(
            Timestamp::from_unix(turn + 7, 0),
            Timestamp::from_seconds_nanoseconds(7, 0)
        );
        assert_eq!(
            Timestamp::from_unix(-2_208_988_801, 0),
            Timestamp::from_seconds_nanoseconds(u32::MAX, 0)
        );
        // The largest and smallest seconds a `time_t` holds, moved without
        // overflowing.
        assert_eq!(
            Timestamp::from_unix(i64::MAX, 0),
            Timestamp::from_unix(i64::MAX.rem_euclid(1 << 32), 0)
        );
        assert_eq!(
            Timestamp::from_unix(i64::MIN, 0),
            Timestamp::from_unix(0, 0)
        );
        for seconds in [0, 1_766_011_200, turn - 1, turn, turn + 1_000] {
            assert_eq!(
                Timestamp::from_unix(seconds, 0).unix_seconds(),
                seconds,
                "{seconds}"
            );
        }
    }
}
