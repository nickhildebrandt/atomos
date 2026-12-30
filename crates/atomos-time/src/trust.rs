// SPDX-License-Identifier: Apache-2.0

//! The time the machine trusts (decision 0207): the one rule by which the
//! clock the time service says ([`Synchronisation`]) keeps time, and the
//! time whatever destroys by the clock may take -- `atomos-time trusted`,
//! which the backup's thinning asks (the coordinator's ruling of
//! 2026-12-27 on coretech-r22).
//!
//! - **A clock that keeps time** ([`keeping`]): the time service says it is
//!   synchronised, below stratum 16, its root delay and dispersion known;
//!   it was taken no longer than [`STALE_AFTER`] ago and no further than
//!   [`AHEAD_AT_MOST`] ahead; and its root distance -- half the root delay
//!   and the root dispersion grown by [`PHI`] for each second since -- is
//!   within [`MAXDIST`]. `atomos-time serve` answers with such a clock
//!   alone, and nothing else is trusted.
//! - **A clock that jumped** ([`ahead_of_steering`]): the wall clock moved
//!   ahead, since this boot's last trusted moment, by more than the time
//!   since the boot (`CLOCK_BOOTTIME`, the time suspended counted) and the
//!   most the time service's own steering moves it in that time -- its slew
//!   limit, [`MOST_FREQUENCY`] of it, and [`AHEAD_AT_MOST`]. Once the clock
//!   is set in a boot the steerer slews it alone ([`crate::steering`]), so a
//!   wall clock further ahead was stepped by something else: a person, a
//!   program with `CAP_SYS_TIME`, a fault. The synchroniser says both, the
//!   last trusted moment and whether the clock jumped, with what it knows
//!   of the clock ([`carried`]), and leaves them in its runtime directory
//!   for a process of its own started again in the boot ([`memory`],
//!   [`remembered`]); a jump is never taken back within the boot, and the
//!   next boot, whose runtime directory begins empty, judges anew -- a
//!   machine that was off for weeks has jumped nowhere.
//! - **A clock that was set back** ([`behind_steering`]): the wall clock
//!   fell behind the time since this boot's last trusted moment by more
//!   than steering moves it. Its time would date and age by a moment before
//!   the true one, so none is trusted, and the last trusted moment stays
//!   where it was: the steerer slews and never steps it back again.
//! - **The trusted time** ([`judged`]): the clock's own time, where the
//!   time service's clock keeps time now and this boot trusted it before; said
//!   as jumped, with that time, where it jumped; none where it was set
//!   back.

use std::time::Duration;

use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
use atomos_syscall_process::Errno;
use atomos_time_interface::{BootMoment, Standing, Synchronisation};

use crate::steering::MOST_FREQUENCY;

/// How old a synchronisation may be and still be served and trusted: the
/// interface's one bound, [`atomos_time_interface::STALE_AFTER`], which the
/// status agent reads by too -- twice the longest `synchronise` waits
/// between two rounds ([`LAST_RETRY`](crate::synchronise::LAST_RETRY)),
/// each of which publishes a new one of a synchronised clock, so that a
/// live synchroniser is never taken for a dead one, while one that hangs is
/// found within 35 minutes -- the root dispersion said meanwhile grew by
/// [`PHI`] for every second of it, 31 ms at the most.
pub const STALE_AFTER: Duration = atomos_time_interface::STALE_AFTER;

/// How far ahead of now a synchronisation's moment may lie and still be
/// served and trusted. It is dated by the clock it is read against, so it
/// lies ahead only where that clock was set back after it was taken: by a
/// correction of some hundred milliseconds, which the next dates anew, or
/// by more -- a clock set back an hour -- where it says nothing of now and,
/// were it served, would never grow older than [`STALE_AFTER`].
pub const AHEAD_AT_MOST: Duration = Duration::from_secs(1);

/// RFC 5905's frequency tolerance, PHI: 15 parts per million, by which the
/// root dispersion grows each second after the synchronisation's moment --
/// as the synchroniser grows it from its estimate to what it publishes
/// ([`atomos_ntp::system::PHI`]).
pub const PHI: Duration = atomos_ntp::system::PHI;

/// The root distance -- half the root delay and the root dispersion -- past
/// which a clock is no clock to follow: RFC 5905's MAXDIST, 1 s (section
/// 7.2), the bound its clients select under, and the maximum error under
/// which `atomos-time wait` calls the clock set. A clock further off is
/// answered with the alarm, and trusted with no time.
pub const MAXDIST: Duration = Duration::from_secs(1);

/// Nanoseconds in a second.
const NANOSECONDS: i64 = 1_000_000_000;

/// `duration` in whole nanoseconds, for the bounds above, each far below
/// `i64::MAX` nanoseconds (292 years) -- which the build holds below.
const fn nanoseconds_in(duration: Duration) -> i64 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the bounds this module takes it of are held below i64::MAX nanoseconds at build time"
    )]
    let nanoseconds = duration.as_nanos() as i64;
    nanoseconds
}

/// [`STALE_AFTER`] in nanoseconds.
const STALE_NANOSECONDS: i64 = nanoseconds_in(STALE_AFTER);

/// [`AHEAD_AT_MOST`] in nanoseconds.
const AHEAD_NANOSECONDS: i64 = nanoseconds_in(AHEAD_AT_MOST);

/// [`MAXDIST`] in nanoseconds.
const MAXDIST_NANOSECONDS: i64 = nanoseconds_in(MAXDIST);

/// [`PHI`] in nanoseconds a second.
const PHI_NANOSECONDS: i64 = nanoseconds_in(PHI);

/// The steerer's slew limit as one nanosecond in so many: 2000 at
/// [`MOST_FREQUENCY`]'s 500 ppm, so that [`steered_at_most`] rounds the
/// bound up in whole nanoseconds, never by a float's error.
const SLEWED_ONE_IN: u64 = {
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the reciprocal of a fraction of parts per million is a small positive whole number, held below"
    )]
    let per = (1.0 / MOST_FREQUENCY + 0.5) as u64;
    per
};

// Held at build time: every bound fits nanoseconds in an i64, and the slew
// limit is a whole positive number of nanoseconds in which one is slewed.
const _: () = {
    assert!(STALE_AFTER.as_nanos() < i64::MAX.cast_unsigned() as u128);
    assert!(AHEAD_AT_MOST.as_nanos() < i64::MAX.cast_unsigned() as u128);
    assert!(MAXDIST.as_nanos() < i64::MAX.cast_unsigned() as u128);
    assert!(PHI.as_nanos() < i64::MAX.cast_unsigned() as u128);
    assert!(SLEWED_ONE_IN > 0);
};

/// The time service's clock as it keeps time at a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keeping {
    /// Its root delay, in nanoseconds.
    pub root_delay: i64,
    /// Its root dispersion grown by [`PHI`] to the moment, in nanoseconds.
    pub root_dispersion: i64,
    /// When the synchronisation was taken, in nanoseconds since 1970.
    pub updated: i64,
}

/// How the clock `status` says keeps time at `now`, nanoseconds since
/// 1970 -- where it does: synchronised, below stratum 16, its root delay
/// and dispersion known, taken no longer than [`STALE_AFTER`] ago and no
/// further than [`AHEAD_AT_MOST`] ahead, and its root distance at `now`
/// within [`MAXDIST`] (one a little ahead of `now`, as a clock set back by
/// a correction finds it, grows by none).
#[must_use]
pub fn keeping(status: &Synchronisation, now: i64) -> Option<Keeping> {
    let (stale, ahead, farthest, phi) = (
        STALE_NANOSECONDS,
        AHEAD_NANOSECONDS,
        MAXDIST_NANOSECONDS,
        PHI_NANOSECONDS,
    );
    let (root_delay, root_dispersion, updated) =
        (status.root_delay?, status.root_dispersion?, status.updated?);
    let since = now.saturating_sub(updated);
    let dispersion = root_dispersion.saturating_add(since.max(0).saturating_mul(phi) / NANOSECONDS);
    let distance = (root_delay / 2).saturating_add(dispersion);
    (status.standing == Standing::Synchronised
        && status.stratum < 16
        && (-ahead..=stale).contains(&since)
        && distance <= farthest)
        .then_some(Keeping {
            root_delay,
            root_dispersion: dispersion,
            updated,
        })
}

/// The most the time service's own steering moves the wall clock ahead of
/// the time since the boot in `elapsed` nanoseconds of it: its slew limit,
/// [`MOST_FREQUENCY`] of the time, and [`AHEAD_AT_MOST`].
#[must_use]
pub fn steered_at_most(elapsed: i64) -> i64 {
    // No time back slews nothing; a time ahead at most i64::MAX / 2000
    // nanoseconds slewed, which an i64 holds.
    let slewed = elapsed.max(0).cast_unsigned().div_ceil(SLEWED_ONE_IN);
    slewed.cast_signed().saturating_add(AHEAD_NANOSECONDS)
}

/// How far the wall clock ran ahead of the time since the boot from `from`
/// to `to`, in nanoseconds, where it is further than the time service's own
/// steering moves it ([`steered_at_most`]): the clock jumped. Nothing where
/// it is within, behind, or where `to` was read before `from` -- of no boot
/// `from` was read in, which a moment of this boot's never is.
#[must_use]
pub fn ahead_of_steering(from: BootMoment, to: BootMoment) -> Option<i64> {
    let elapsed = to.boottime.checked_sub(from.boottime)?;
    let advanced = to.realtime.saturating_sub(from.realtime);
    let ahead = advanced.saturating_sub(elapsed);
    (elapsed >= 0 && ahead > steered_at_most(elapsed)).then_some(ahead)
}

/// How far the wall clock fell behind the time since the boot from `from`
/// to `to`, in nanoseconds, where it is further than the time service's own
/// steering moves it ([`steered_at_most`]): the clock was set back. Nothing
/// where it is within, ahead, or where `to` was read before `from`.
#[must_use]
pub fn behind_steering(from: BootMoment, to: BootMoment) -> Option<i64> {
    let elapsed = to.boottime.checked_sub(from.boottime)?;
    let advanced = to.realtime.saturating_sub(from.realtime);
    let behind = elapsed.saturating_sub(advanced);
    (elapsed >= 0 && behind > steered_at_most(elapsed)).then_some(behind)
}

/// This boot's last trusted moment and whether its clock jumped, as the
/// synchronisation `status` taken at `reading` carries them, the one before
/// it having carried `previous`: jumped where it had, or where the clock
/// ran ahead of steering since the last trusted moment; and the last
/// trusted moment `reading` where the clock keeps time at it and has not
/// jumped -- else the one before, kept.
#[must_use]
pub fn carried(
    status: &Synchronisation,
    previous: (Option<BootMoment>, bool),
    reading: BootMoment,
) -> (Option<BootMoment>, bool) {
    let (trusted, jumped) = previous;
    let jumped = jumped || trusted.is_some_and(|from| ahead_of_steering(from, reading).is_some());
    let set_back = trusted.is_some_and(|from| behind_steering(from, reading).is_some());
    if !jumped && !set_back && keeping(status, reading.realtime).is_some() {
        (Some(reading), jumped)
    } else {
        (trusted, jumped)
    }
}

/// The wall clock and the boot's clock, read one right after the other.
///
/// # Errors
///
/// What the kernel said, where it would not read one.
pub fn read() -> Result<BootMoment, Errno> {
    let realtime = clock_gettime(ClockId::Realtime)?;
    let boottime = clock_gettime(ClockId::Boottime)?;
    Ok(BootMoment {
        realtime: nanoseconds(realtime),
        boottime: nanoseconds(boottime),
    })
}

/// `time` in nanoseconds.
const fn nanoseconds(time: Timespec) -> i64 {
    time.tv_sec
        .saturating_mul(NANOSECONDS)
        .saturating_add(time.tv_nsec)
}

/// The time trusted, as [`judged`] judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trusted {
    /// The clock keeps time and has not jumped in this boot: its time, in
    /// nanoseconds since 1970.
    Now(i64),
    /// The clock keeps time, but jumped in this boot: its time, and how far
    /// it ran ahead of the time since the boot this time it was asked --
    /// nothing where it jumped before and is within steering of the last
    /// trusted moment now.
    Jumped {
        /// The time, in nanoseconds since 1970.
        now: i64,
        /// How far ahead, in nanoseconds.
        ahead: Option<i64>,
    },
    /// No time is trusted.
    Untrusted(Untrusted),
}

/// Why no time is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Untrusted {
    /// The time service's clock keeps no time now: not synchronised, what
    /// it says stale or ahead, or too far off.
    NotKept,
    /// It keeps time, but the time service holds no trusted moment of this
    /// boot.
    NeverTrusted,
    /// The wall clock fell behind this boot's last trusted moment further
    /// than steering moves it ([`behind_steering`]): set back, it would
    /// date and age by a time before the true one.
    SetBack,
}

impl std::fmt::Display for Untrusted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NotKept => "the time service keeps no time now",
            Self::NeverTrusted => "the time service has trusted no time in this boot",
            Self::SetBack => {
                "the clock was set back in this boot further than the time service steers it"
            }
        })
    }
}

/// The time trusted at `reading`, by the synchronisation `status`:
/// [`Trusted::Now`]
/// where its clock keeps time at it ([`keeping`]), this boot trusted it
/// before and it has not jumped since; [`Trusted::Jumped`] where it says
/// the boot's clock jumped, or the clock ran ahead of steering since its
/// last trusted moment ([`ahead_of_steering`]); none where it
/// fell behind steering since ([`behind_steering`]).
#[must_use]
pub fn judged(status: &Synchronisation, reading: BootMoment) -> Trusted {
    if keeping(status, reading.realtime).is_none() {
        return Trusted::Untrusted(Untrusted::NotKept);
    }
    let Some(from) = status.trusted else {
        return Trusted::Untrusted(Untrusted::NeverTrusted);
    };
    if behind_steering(from, reading).is_some() {
        return Trusted::Untrusted(Untrusted::SetBack);
    }
    let ahead = ahead_of_steering(from, reading);
    if status.jumped || ahead.is_some() {
        Trusted::Jumped {
            now: reading.realtime,
            ahead,
        }
    } else {
        Trusted::Now(reading.realtime)
    }
}

/// The file in the synchronising process's runtime directory that keeps
/// this boot's last trusted moment and whether its clock jumped -- for a
/// process of its own started again in the boot alone, which takes them up
/// so that it forgets no jump; every other program learns them through the
/// interface. The runtime directory is the boot's: the next begins without.
pub const REMEMBERED: &str = "trusted";

/// `trusted` and `jumped` as [`REMEMBERED`] keeps them: one line, the
/// moment's wall clock and boot's clock in nanoseconds or `-`, then `yes`
/// or `no`.
#[must_use]
pub fn memory(trusted: Option<BootMoment>, jumped: bool) -> String {
    let jumped = if jumped { "yes" } else { "no" };
    match trusted {
        Some(moment) => format!("{} {} {jumped}\n", moment.realtime, moment.boottime),
        None => format!("- {jumped}\n"),
    }
}

/// What `text`, kept as [`memory`] writes it, remembers as the clocks read
/// `now`: nothing where it is no such line, or its trusted moment was read
/// later in the boot than now -- which no moment of this boot's was -- or
/// the boot's clock is not read.
#[must_use]
pub fn remembered(text: &str, now: Option<BootMoment>) -> (Option<BootMoment>, bool) {
    let jumped = |word: &str| match word {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    };
    let Some(line) = text.strip_suffix('\n') else {
        return (None, false);
    };
    let words: Vec<&str> = line.split(' ').collect();
    let read = match words.as_slice() {
        ["-", said] => jumped(said).map(|jumped| (None, jumped)),
        [realtime, boottime, said] => realtime
            .parse()
            .ok()
            .zip(boottime.parse().ok())
            .zip(jumped(said))
            .map(|((realtime, boottime), jumped)| {
                (Some(BootMoment { realtime, boottime }), jumped)
            }),
        _ => None,
    };
    read.filter(|(trusted, _)| {
        trusted.is_none_or(|trusted| now.is_some_and(|now| trusted.boottime <= now.boottime))
    })
    .unwrap_or((None, false))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_time_interface::{BootMoment, Standing, Synchronisation};
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        AHEAD_AT_MOST, NANOSECONDS, STALE_AFTER, Trusted, Untrusted, ahead_of_steering,
        behind_steering, carried, judged, keeping, memory, read, remembered, steered_at_most,
    };
    use super::{
        AHEAD_NANOSECONDS, MAXDIST, MAXDIST_NANOSECONDS, PHI, PHI_NANOSECONDS, SLEWED_ONE_IN,
        STALE_NANOSECONDS, nanoseconds_in,
    };
    use crate::steering::MOST_FREQUENCY;

    /// 2025-12-22, in nanoseconds since 1970: the tests' first trusted
    /// moment.
    const TRUSTED_AT: i64 = 1_766_400_000 * NANOSECONDS;

    /// An hour since the boot, in nanoseconds: when it was first trusted.
    const BOOTED: i64 = 3600 * NANOSECONDS;

    /// A day, in nanoseconds.
    const DAY: i64 = 86_400 * NANOSECONDS;

    /// The clocks `elapsed` nanoseconds after the first trusted moment,
    /// the wall clock `ahead` further.
    fn after(elapsed: i64, ahead: i64) -> BootMoment {
        BootMoment {
            realtime: TRUSTED_AT + elapsed + ahead,
            boottime: BOOTED + elapsed,
        }
    }

    /// A synchronisation of a clock that keeps time, taken at `reading`, which
    /// trusted it at the first trusted moment.
    fn kept(reading: BootMoment) -> Synchronisation {
        Synchronisation {
            standing: Standing::Synchronised,
            stratum: 2,
            root_delay: Some(12_000_000),
            root_dispersion: Some(3_000_000),
            updated: Some(reading.realtime),
            trusted: Some(after(0, 0)),
            ..Synchronisation::default()
        }
    }

    /// The time service's own bound on `elapsed`, as the ruling words it:
    /// the slew limit times the time since the boot, and a second.
    fn bound(elapsed: i64) -> i64 {
        // 500 ppm is 1 ns in 2000: the oracle, in integers.
        assert!((MOST_FREQUENCY - 500e-6).abs() < f64::EPSILON);
        let slewed = u64::try_from(elapsed).unwrap_or(0).div_ceil(2000);
        i64::try_from(slewed).expect("a while")
            + i64::try_from(AHEAD_AT_MOST.as_nanos()).expect("a second")
    }

    /// Verifies: M10.54, decision 0207. Technique: equivalence of representations.
    /// Oracle: each bound's `Duration`, and the steerer's 500 ppm as one in 2000 --
    /// the bounds taken once, at build time, with no fallback at run time.
    #[test]
    fn the_bounds_in_nanoseconds_are_their_durations_exactly() {
        for (nanoseconds, duration) in [
            (STALE_NANOSECONDS, STALE_AFTER),
            (AHEAD_NANOSECONDS, AHEAD_AT_MOST),
            (MAXDIST_NANOSECONDS, MAXDIST),
            (PHI_NANOSECONDS, PHI),
        ] {
            assert_eq!(u128::try_from(nanoseconds).ok(), Some(duration.as_nanos()));
        }
        assert_eq!(SLEWED_ONE_IN, 2000);
        // The conversion itself, run as well as evaluated at build time:
        // whole seconds and the nanoseconds below one.
        for (duration, nanoseconds) in [
            (Duration::ZERO, 0),
            (Duration::from_nanos(1), 1),
            (Duration::new(2048, 999_999_999), 2_048_999_999_999),
        ] {
            assert_eq!(nanoseconds_in(std::hint::black_box(duration)), nanoseconds);
        }
        assert_eq!(STALE_NANOSECONDS, 2048 * NANOSECONDS);
        // The bound at the edges of the time since the boot: none back, and
        // the longest an i64 holds, which saturates rather than wraps.
        assert_eq!(steered_at_most(i64::MIN), AHEAD_NANOSECONDS);
        assert_eq!(
            steered_at_most(i64::MAX),
            i64::MAX.cast_unsigned().div_ceil(2000).cast_signed() + AHEAD_NANOSECONDS
        );
    }

    /// Verifies: M10.54, decision 0207. Technique: boundary values. Oracle: the ruling's
    /// bound, the steerer's 500 ppm over the time and `AHEAD_AT_MOST`, computed in
    /// integers.
    #[test]
    fn the_bound_is_the_steerer_s_slew_limit_over_the_time_since_the_boot_and_a_second() {
        for elapsed in [0, 1, 1999, 2000, 2001, DAY, 365 * DAY] {
            assert_eq!(steered_at_most(elapsed), bound(elapsed), "{elapsed}");
        }
        // A day: 43.2 s of slew and a second.
        assert_eq!(steered_at_most(DAY), 44_200_000_000);
        // No time back: the second alone.
        assert_eq!(steered_at_most(-DAY), NANOSECONDS);
    }

    /// Verifies: M10.54, decision 0207. Technique: boundary values. Oracle: the ruling's bound.
    #[test]
    fn a_wall_clock_further_ahead_than_steering_moves_it_jumped_and_at_or_below_did_not() {
        // Boundary values about the bound, at no time, an hour and a year
        // after the last trusted moment.
        for elapsed in [0, 3600 * NANOSECONDS, 365 * DAY] {
            let most = bound(elapsed);
            assert_eq!(
                ahead_of_steering(after(0, 0), after(elapsed, most - 1)),
                None
            );
            assert_eq!(ahead_of_steering(after(0, 0), after(elapsed, most)), None);
            assert_eq!(
                ahead_of_steering(after(0, 0), after(elapsed, most + 1)),
                Some(most + 1),
                "{elapsed}"
            );
            // Ten years ahead, as a clock set by hand or a fault is.
            let decade = 3652 * DAY;
            assert_eq!(
                ahead_of_steering(after(0, 0), after(elapsed, decade)),
                Some(decade)
            );
            // Behind, however far: no jump ahead.
            assert_eq!(
                ahead_of_steering(after(0, 0), after(elapsed, -decade)),
                None
            );
        }
        // Read before the moment it is compared with: no boot of its, no
        // jump to tell.
        assert_eq!(ahead_of_steering(after(DAY, 0), after(0, DAY)), None);
    }

    /// Verifies: M10.54, decision 0207. Technique: boundary values. Oracle: the ruling's
    /// bound, mirrored: steering slews the clock as far back as ahead.
    #[test]
    fn a_wall_clock_further_behind_than_steering_moves_it_was_set_back_and_at_or_below_not() {
        for elapsed in [0, 3600 * NANOSECONDS, 365 * DAY] {
            let most = bound(elapsed);
            assert_eq!(behind_steering(after(0, 0), after(elapsed, 1 - most)), None);
            assert_eq!(behind_steering(after(0, 0), after(elapsed, -most)), None);
            assert_eq!(
                behind_steering(after(0, 0), after(elapsed, -most - 1)),
                Some(most + 1),
                "{elapsed}"
            );
            // Ahead, however far: not set back.
            assert_eq!(
                behind_steering(after(0, 0), after(elapsed, 3652 * DAY)),
                None
            );
        }
        assert_eq!(behind_steering(after(DAY, 0), after(0, -DAY)), None);
    }

    /// Verifies: M10.54, decision 0207. Technique: state transition. Oracle: the ruling's
    /// answer (i), a boot judges anew.
    #[test]
    fn a_machine_off_for_weeks_jumped_nowhere_its_boot_judging_anew() {
        // A boot after weeks off: the record begins anew -- no trusted
        // moment, no jump -- and the first trusted record is trusted,
        // whatever the clock said weeks before.
        let weeks = after(6 * 7 * DAY, 0);
        let first = BootMoment {
            boottime: 90 * NANOSECONDS,
            ..weeks
        };
        let record = Synchronisation {
            trusted: None,
            ..kept(first)
        };
        let (trusted, jumped) = carried(&record, (None, false), first);
        assert_eq!((trusted, jumped), (Some(first), false));
        let record = Synchronisation {
            trusted,
            jumped,
            ..record
        };
        assert_eq!(judged(&record, first), Trusted::Now(first.realtime));
    }

    /// Verifies: M10.54, decision 0207. Technique: state transition. Oracle: the ruling's
    /// answer (i).
    #[test]
    fn the_trusted_moment_moves_with_every_record_that_keeps_time_and_stops_at_a_jump() {
        let start = after(0, 0);
        // A record that keeps time: the moment moves to it.
        let hour = after(3600 * NANOSECONDS, 0);
        assert_eq!(
            carried(&kept(hour), (Some(start), false), hour),
            (Some(hour), false)
        );
        // One that keeps none: the last moment kept, no jump.
        let unsynchronised = Synchronisation {
            standing: Standing::Holdover,
            ..kept(hour)
        };
        assert_eq!(
            carried(&unsynchronised, (Some(start), false), hour),
            (Some(start), false)
        );
        // Nothing trusted yet and nothing kept: nothing to carry.
        assert_eq!(carried(&unsynchronised, (None, false), hour), (None, false));
        // A wall clock past the bound: jumped, the moment before kept --
        // even where the record keeps time by the clock it jumped to.
        let jump = after(3600 * NANOSECONDS, bound(3600 * NANOSECONDS) + 1);
        assert_eq!(
            carried(&kept(jump), (Some(start), false), jump),
            (Some(start), true)
        );
        // And where it keeps none: jumped all the same, as the clock is.
        assert_eq!(
            carried(
                &Synchronisation {
                    standing: Standing::Holdover,
                    ..kept(jump)
                },
                (Some(start), false),
                jump
            ),
            (Some(start), true)
        );
        // Set back past the bound: the moment before kept, even where the
        // record keeps time by the clock set back; no jump.
        let back = after(3600 * NANOSECONDS, -bound(3600 * NANOSECONDS) - 1);
        assert_eq!(
            carried(&kept(back), (Some(start), false), back),
            (Some(start), false)
        );
        // Jumped once, jumped for the boot: a later record within steering
        // of the moment kept changes neither.
        assert_eq!(
            carried(&kept(hour), (Some(start), true), hour),
            (Some(start), true)
        );
    }

    /// Verifies: M10.54, decision 0207. Technique: equivalence classes of the record
    /// (synchronised, unsynchronised, missing, stale, ahead, too far off, never trusted).
    /// Oracle: `serve::answer_of`'s bounds.
    #[test]
    fn the_time_is_trusted_where_the_record_keeps_it_and_the_boot_trusted_it_without_a_jump() {
        let day = after(DAY, 0);
        let record = Synchronisation {
            trusted: Some(after(DAY - NANOSECONDS, 0)),
            ..kept(day)
        };
        assert_eq!(judged(&record, day), Trusted::Now(day.realtime));
        // The rule `atomos-time serve` answers by: each way a record keeps
        // no time is no trusted time.
        for untrusted in [
            Synchronisation {
                standing: Standing::Holdover,
                ..record.clone()
            },
            Synchronisation {
                stratum: 16,
                ..record.clone()
            },
            Synchronisation {
                root_delay: None,
                ..record.clone()
            },
            Synchronisation {
                root_dispersion: Some(2 * NANOSECONDS),
                ..record.clone()
            },
            Synchronisation {
                updated: None,
                ..record.clone()
            },
        ] {
            assert_eq!(
                judged(&untrusted, day),
                Trusted::Untrusted(Untrusted::NotKept),
                "{untrusted:?}"
            );
        }
        // The record missing stands for nothing kept: no record, no time.
        assert_eq!(
            judged(&Synchronisation::default(), day),
            Trusted::Untrusted(Untrusted::NotKept)
        );
        // Stale: written longer ago than a live synchroniser writes.
        let stale = i64::try_from(STALE_AFTER.as_nanos()).expect("a while");
        let late = BootMoment {
            realtime: day.realtime + stale + 1,
            boottime: day.boottime + stale + 1,
        };
        assert_eq!(
            judged(&record, late),
            Trusted::Untrusted(Untrusted::NotKept)
        );
        // Ahead: a clock set back past the record.
        let back = BootMoment {
            realtime: day.realtime - 2 * NANOSECONDS,
            ..day
        };
        assert_eq!(
            judged(&record, back),
            Trusted::Untrusted(Untrusted::NotKept)
        );
        // A record that keeps time but holds no trusted moment of the boot:
        // never taken for one that does.
        assert_eq!(
            judged(
                &Synchronisation {
                    trusted: None,
                    ..record.clone()
                },
                day
            ),
            Trusted::Untrusted(Untrusted::NeverTrusted)
        );
    }

    /// Verifies: M10.54, decision 0207. Technique: boundary values. Oracle: the ruling's bound.
    #[test]
    fn a_jump_below_at_and_above_the_bound_inside_one_boot() {
        // The first trusted moment an hour ago; the clock asked now, its
        // record written just before.
        let elapsed = 3600 * NANOSECONDS;
        let most = bound(elapsed);
        for (ahead, answer) in [(most - 1, None), (most, None), (most + 1, Some(most + 1))] {
            let now = after(elapsed, ahead);
            let record = kept(now);
            let judgement = judged(&record, now);
            match answer {
                None => assert_eq!(judgement, Trusted::Now(now.realtime), "{ahead}"),
                Some(ahead) => assert_eq!(
                    judgement,
                    Trusted::Jumped {
                        now: now.realtime,
                        ahead: Some(ahead)
                    }
                ),
            }
        }
        // Set back below, at and above the bound: trusted, trusted, none.
        for (behind, answer) in [
            (most - 1, Trusted::Now(after(elapsed, 1 - most).realtime)),
            (most, Trusted::Now(after(elapsed, -most).realtime)),
            (most + 1, Trusted::Untrusted(Untrusted::SetBack)),
        ] {
            let now = after(elapsed, -behind);
            assert_eq!(judged(&kept(now), now), answer, "{behind}");
        }
        // Set back in a boot that jumped before: none, never a jumped time
        // from a clock behind.
        let now = after(elapsed, -most - 1);
        let record = Synchronisation {
            jumped: true,
            ..kept(now)
        };
        assert_eq!(judged(&record, now), Trusted::Untrusted(Untrusted::SetBack));
        // The record says the boot jumped: jumped, now within steering.
        let now = after(elapsed, 0);
        let record = Synchronisation {
            jumped: true,
            ..kept(now)
        };
        assert_eq!(
            judged(&record, now),
            Trusted::Jumped {
                now: now.realtime,
                ahead: None
            }
        );
    }

    #[test]
    fn what_no_time_is_trusted_for_is_said() {
        assert_eq!(
            Untrusted::NotKept.to_string(),
            "the time service keeps no time now"
        );
        assert_eq!(
            Untrusted::NeverTrusted.to_string(),
            "the time service has trusted no time in this boot"
        );
        assert_eq!(
            Untrusted::SetBack.to_string(),
            "the clock was set back in this boot further than the time service steers it"
        );
    }

    #[test]
    fn the_kernel_s_clocks_are_read_together_the_boot_s_since_the_boot() {
        let first = read().expect("the clocks");
        let second = read().expect("the clocks");
        assert!(first.boottime > 0 && second.boottime >= first.boottime);
        // Read one after the other, the wall clock moved with the boot's,
        // within any step the host could make in between.
        assert!(
            ahead_of_steering(first, second).is_none(),
            "{first:?} {second:?}"
        );
        assert!(first.realtime > TRUSTED_AT);
    }

    /// Verifies: M10.54, decision 0207. Technique: equivalence classes. Oracle: the
    /// ruling's answer (i), a jump held for the boot.
    #[test]
    fn what_the_runtime_directory_keeps_of_this_boot_is_remembered_and_nothing_else() {
        let now = after(DAY, 0);
        let earlier = after(DAY - 3600 * NANOSECONDS, 0);
        // Kept and read back, a jump with it.
        for jumped in [false, true] {
            assert_eq!(
                remembered(&memory(Some(earlier), jumped), Some(now)),
                (Some(earlier), jumped)
            );
            assert_eq!(remembered(&memory(None, jumped), Some(now)), (None, jumped));
        }
        assert_eq!(
            memory(Some(earlier), true),
            format!("{} {} yes\n", earlier.realtime, earlier.boottime)
        );
        assert_eq!(memory(None, false), "- no\n");
        // Its trusted moment read later in the boot than now: of no boot of
        // this one's, forgotten -- and so where the boot's clock is unread.
        let before = BootMoment {
            boottime: earlier.boottime - 1,
            ..now
        };
        assert_eq!(
            remembered(&memory(Some(earlier), true), Some(before)),
            (None, false)
        );
        assert_eq!(
            remembered(&memory(Some(earlier), true), None),
            (None, false)
        );
        // What is no such line is forgotten.
        for text in [
            "",
            "- yes",
            "- maybe\n",
            "1 yes\n",
            "x 2 no\n",
            "1 x no\n",
            "1 2 3 no\n",
            "1 2 no\n\n",
        ] {
            assert_eq!(remembered(text, Some(now)), (None, false), "{text:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_record_that_keeps_time_is_kept_by_the_rule_the_server_answers_by(
            delay in 0_i64..3 * NANOSECONDS,
            dispersion in 0_i64..3 * NANOSECONDS,
            since in -2 * NANOSECONDS..3000 * NANOSECONDS,
        ) {
            // The one rule: what is kept is what `atomos-time serve`
            // answers with, a stratum and a reference of the record's.
            let record = Synchronisation {
                root_delay: Some(delay),
                root_dispersion: Some(dispersion),
                ..kept(after(0, 0))
            };
            let now = TRUSTED_AT + since;
            let answer = crate::serve::answer_of(Some(&record), now, -24);
            prop_assert_eq!(keeping(&record, now).is_some(), answer.stratum == 2);
        }

        #[test]
        fn a_jumped_boot_answers_jumped_to_every_later_question(
            steps in proptest::collection::vec((0_i64..DAY, -DAY..DAY), 1..12),
        ) {
            // Records written as the clocks run, the wall clock stepped by
            // any amount between them: once one jumped, every later answer
            // is jumped or untrusted, never trusted.
            let mut memory = (Some(after(0, 0)), false);
            let (mut elapsed, mut off) = (0, 0);
            let mut jumped = false;
            for (passed, stepped) in steps {
                elapsed += passed;
                off += stepped;
                let reading = after(elapsed, off);
                memory = carried(&kept(reading), memory, reading);
                let record = Synchronisation {
                    trusted: memory.0,
                    jumped: memory.1,
                    ..kept(reading)
                };
                jumped = jumped
                    || matches!(judged(&record, reading), Trusted::Jumped { .. });
                if jumped {
                    prop_assert!(!matches!(judged(&record, reading), Trusted::Now(_)));
                    prop_assert!(memory.1);
                }
            }
        }
    }
}
