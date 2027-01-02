// SPDX-License-Identifier: Apache-2.0

//! The clock, set by one process that holds `CAP_SYS_TIME` and nothing
//! else, and only within its bounds (decision 0207).
//!
//! chrony and ntpd-rs grant the process that talks to the network the
//! right to set the clock. Here that process -- `atomos-time synchronise`
//! -- holds no capability at all: it asks the steerer, over a socket only
//! it may open, with one fixed-size [`Request`], and the steerer answers
//! with one [`Reply`]. The steerer checks every request against its
//! [`Bounds`] before the kernel sees it, so that a network process taken
//! over by whoever answers it moves the clock only so far:
//!
//! - **never before the latest time the machine vouches for**: the
//!   image's date (Q-244), or the time the machine last kept as right in
//!   its TPM where that is later ([`crate::vouched`]; decision 0207,
//!   amended 2026-12-29): no step or raise lands earlier, so no
//!   certificate, signature or minimum version is judged by a clock wound
//!   back past what the machine itself has seen;
//! - **never past the image's horizon** ([`IMAGE_LIFETIME`] after its
//!   date): no step lands after the longest an image's Debian release is
//!   supported -- a clock pushed decades ahead would expire every
//!   certificate and every signature's date at once;
//! - **one step a boot at most, before the clock is set**: until the clock
//!   is stepped or marked synchronised after the machine booted, a step
//!   may be of any size within the dates above -- it sets a clock that may
//!   have been anywhere, a dead battery; from then on the clock is set,
//!   and it is slewed, never stepped ([`Refusal::AlreadySet`]): the owner's
//!   rule of 2026-12-22, which keeps every time read after the clock was
//!   trusted -- a sealed journal's, a certificate's, a log's order -- on
//!   one line that never jumps;
//! - **one raise a boot at most, forward, before the clock is set**
//!   ([`Request::Raise`]): the clock moved forward to the time it was last
//!   saved at (`/var/lib/systemd/timesync/clock`, [`crate::saved`]), as
//!   systemd-timesyncd moves it as it starts, where it is behind that time
//!   by a second at least ([`SMALLEST_RAISE`]), and only to a time within the dates above. It is
//!   not the boot's one step -- the clock is not set by it, and stays marked
//!   unsynchronised -- so the first authenticated step corrects a saved time
//!   that was wrong; it grants no more than the one step already does
//!   ([`Refusal::NotBehind`], [`Refusal::AlreadyRaised`]);
//! - **the frequency within the kernel's own bound**, 500 parts per million
//!   ([`MOST_FREQUENCY`]), which slews at most half a millisecond a second;
//! - **error estimates that are no negative time**;
//! - **the time it vouches for kept by itself** ([`Request::Vouch`]): the
//!   clock as it reads it, never a time it is handed, written into the
//!   TPM only once the clock is set and marked synchronised, a day after
//!   the last at the earliest, and only by its own hold and cap, never the
//!   asker's word -- an hour of the boot's time, `CLOCK_BOOTTIME`, since
//!   its start and its last step or raise with the kernel's mark seen at
//!   every request ([`Refusal::Unheld`]; a day for the boot's first time
//!   after a step more than a day ahead), and no further on than the
//!   boot's time since the value the keeping went on from allows
//!   ([`Refusal::BeyondTheCap`]); and that floor told to whoever asks it
//!   ([`Request::Floor`]), so that the synchronising process, which
//!   reaches no TPM, judges certificates by it;
//! - **a leap second only on a month's last day** (ITU-R TF.460-6): the
//!   kernel inserts or deletes one at the first midnight after it is told,
//!   and none may fall at the end of any other day.
//!
//! What the steerer grants once a boot -- its one step, its one raise --
//! stays granted once a boot though its process ends: it keeps what it
//! granted outside its process, in its own runtime directory ([`GRANTED`],
//! the steerer's account's alone, gone with the boot), written before the
//! grant takes effect ([`Mark`]), and a steerer started again after a crash
//! reads it and grants nothing a second time (decision 0207, amended
//! 2026-12-29). A mark it cannot read whole is taken as every grant made:
//! a crash is no way to a second grant.
//!
//! The kernel's synchronisation state -- `STA_UNSYNC` and the maximum
//! error -- is set here alone, and is what `atomos-time wait`, `timedatectl`
//! and every claim read: the standard signal, not a file of ours.
//!
//! The steerer speaks to the kernel through [`Kernel`], which the program
//! implements with `clock_adjtime(2)` and a test with a model, so that
//! every bound is held by a property test over any sequence of requests.

mod held;

use crate::vouched::{Anchor, Judged, Keeping};
use held::{First, Hold, capped, held};

pub use held::Capped;

/// Where the steerer listens, a `SOCK_SEQPACKET` socket systemd makes,
/// owned by the synchronising process's account and open to it alone.
pub const SOCKET: &str = "/run/atomos-time/steer";

/// Where the steerer keeps what it granted this boot ([`Granted`]): a file
/// of its own runtime directory, `/run/atomos-time-steer`, which systemd
/// makes its account's alone (`0700`), keeps over its restarts and loses
/// with the boot.
pub const GRANTED: &str = "/run/atomos-time-steer/granted";

/// The smallest raise the steerer takes, in nanoseconds: a second. A clock
/// behind the time saved by less is left to the boot's first step, which
/// sets it whole.
pub const SMALLEST_RAISE: i64 = 1_000_000_000;

/// How long after its date an image may run, in seconds: 1827 days, the
/// longest five years are (two leap days among them) -- the longest a
/// Debian release is supported after it is released, three years of
/// security support and two of LTS (wiki.debian.org/LTS; decision 0044).
/// Every image is built on a release it supports, so none is supported
/// past this after its own date.
pub const IMAGE_LIFETIME: i64 = 1_827 * 86_400;

/// The largest frequency correction, as a fraction: 500 parts per million,
/// the kernel's own bound (`MAXFREQ`).
pub const MOST_FREQUENCY: f64 = 500e-6;

/// The length of a request on the socket, in bytes.
pub const REQUEST_LENGTH: usize = 24;

/// The length of a reply, in bytes.
pub const REPLY_LENGTH: usize = 24;

/// Nanoseconds in a second.
const NANOSECONDS: i64 = 1_000_000_000;

/// What the synchronising process asks of the clock.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Request {
    /// Run at this frequency correction, a fraction (`1e-6` is one part
    /// per million faster): how the controller slews and corrects drift.
    Frequency(f64),
    /// Move the clock by this many nanoseconds, forward where positive.
    Step(i64),
    /// The clock's estimated and maximum error, in nanoseconds, which the
    /// kernel reports to whoever asks how good the time is.
    Errors {
        /// The estimated error.
        estimated: i64,
        /// The maximum error.
        maximum: i64,
    },
    /// The clock's state: synchronised, with or without a leap second at
    /// the end of the day, or not synchronised.
    Leap(Leap),
    /// The kernel's own discipline of the clock switched off, the
    /// controller's taking its place.
    Release,
    /// The clock moved forward to `to`, the time it was last saved at, where
    /// it is behind it: once a boot, before the clock is set, and not
    /// counted as the boot's one step.
    Raise {
        /// The time saved.
        to: Moment,
    },
    /// The floor of every step and raise asked: the later of the image's
    /// date and the time the machine vouches for, as the steerer took it
    /// when it started ([`crate::vouched`]). Changes nothing.
    Floor,
    /// The clock's time now kept as the latest the machine vouches for,
    /// where the clock is set and marked synchronised and a day has passed
    /// since the time kept last ([`crate::vouched`]).
    Vouch,
}

/// The state of the clock a [`Request::Leap`] sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leap {
    /// Synchronised, no leap second ahead.
    None,
    /// Synchronised, a second inserted at the end of the day.
    Insert,
    /// Synchronised, a second deleted at the end of the day.
    Delete,
    /// Not synchronised.
    Unsynchronised,
}

impl std::fmt::Display for Request {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Frequency(fraction) => {
                write!(
                    formatter,
                    "a frequency correction of {:.3} ppm",
                    fraction * 1e6
                )
            }
            Self::Step(nanoseconds) => write!(formatter, "a step of {nanoseconds} ns"),
            Self::Errors { estimated, maximum } => write!(
                formatter,
                "an error of {estimated} ns estimated, {maximum} ns at most"
            ),
            Self::Leap(Leap::None) => formatter.write_str("synchronised, no leap second ahead"),
            Self::Leap(Leap::Insert) => formatter.write_str("synchronised, a leap second ahead"),
            Self::Leap(Leap::Delete) => formatter.write_str("synchronised, a second deleted ahead"),
            Self::Leap(Leap::Unsynchronised) => formatter.write_str("unsynchronised"),
            Self::Release => formatter.write_str("the kernel's own discipline off"),
            Self::Raise { to } => write!(formatter, "a raise to {to}"),
            Self::Floor => formatter.write_str("the clock's floor"),
            Self::Vouch => formatter.write_str("the time kept as the latest vouched for"),
        }
    }
}

impl Leap {
    /// Its byte on the socket.
    const fn byte(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Insert => 1,
            Self::Delete => 2,
            Self::Unsynchronised => 3,
        }
    }

    /// The state a byte on the socket says.
    const fn of(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::None),
            1 => Some(Self::Insert),
            2 => Some(Self::Delete),
            3 => Some(Self::Unsynchronised),
            _ => None,
        }
    }
}

/// What the steerer answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// Done, at this moment of the clock as it reads after the change.
    Applied(Moment),
    /// Not done, and why.
    Refused(Refusal),
}

/// A moment of the clock: seconds since 1970 and nanoseconds past them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Moment {
    /// Whole seconds since 1970.
    pub seconds: i64,
    /// Nanoseconds past them, below a second.
    pub nanoseconds: u32,
}

impl Moment {
    /// The moment `seconds` since 1970, whole.
    #[must_use]
    pub const fn whole(seconds: i64) -> Self {
        Self {
            seconds,
            nanoseconds: 0,
        }
    }

    /// The moment as nanoseconds since 1970, saturating.
    #[must_use]
    pub const fn nanoseconds_since_1970(self) -> i64 {
        self.seconds
            .saturating_mul(NANOSECONDS)
            .saturating_add(self.nanoseconds as i64)
    }

    /// The moment `nanoseconds` after 1970.
    #[must_use]
    pub const fn of_nanoseconds_since_1970(nanoseconds: i64) -> Self {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a Euclidean remainder by a second lies in 0 to 999 999 999"
        )]
        let below = nanoseconds.rem_euclid(NANOSECONDS) as u32;
        Self {
            seconds: nanoseconds.div_euclid(NANOSECONDS),
            nanoseconds: below,
        }
    }
}

/// A moment as RFC 3339 writes it, in UTC (`2026-12-22T10:00:00Z`) -- or,
/// outside the years RFC 3339 writes, its seconds since 1970.
impl std::fmt::Display for Moment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let nanoseconds = i32::try_from(self.nanoseconds).unwrap_or(0);
        match jiff::Timestamp::new(self.seconds, nanoseconds) {
            Ok(timestamp) => write!(formatter, "{timestamp}"),
            Err(_) => write!(formatter, "{} s since 1970", self.seconds),
        }
    }
}

/// Why the steerer did not do what it was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A step or raise that would land before the clock's floor: the
    /// image's date, or the time the machine vouches for where that is
    /// later ([`crate::vouched`]).
    #[error(
        "a move to before the image's date or the latest time the machine vouches for, which no \
         clock is set to"
    )]
    BeforeTheFloor,
    /// A raise under [`SMALLEST_RAISE`].
    #[error("a raise by under a second, which is left to the first step")]
    TooSmall,
    /// A frequency beyond [`MOST_FREQUENCY`], or none at all.
    #[error("a frequency correction beyond 500 parts per million")]
    TooFast,
    /// An error estimate below nought.
    #[error("an error estimate below nought")]
    Negative,
    /// A request that is none.
    #[error("a request that is none")]
    Malformed,
    /// The kernel refused, with this error number.
    #[error("the kernel refused it (errno {0})")]
    Kernel(i32),
    /// A leap second announced on a day that is not a month's last: the
    /// kernel would take it at that day's midnight, where none may fall.
    #[error("a leap second on a day that is not a month's last")]
    NotTheLastDay,
    /// A step that would land after the image's horizon.
    #[error("a step to after the image's horizon, which it is not built to run at")]
    PastTheHorizon,
    /// A step of a clock already set since the machine booted -- stepped
    /// once, or marked synchronised: it is slewed from then on, never
    /// stepped (decision 0207).
    #[error("a step of a clock set since the machine booted, which is slewed and never stepped")]
    AlreadySet,
    /// A raise of a clock that is not behind the time it is raised to: a
    /// raise moves the clock forward alone.
    #[error("a raise of a clock not behind the time it is raised to, which moves it forward alone")]
    NotBehind,
    /// A second raise since the machine booted.
    #[error("a second raise since the machine booted, which raises the clock once")]
    AlreadyRaised,
    /// A time to be kept of a clock not set since the machine booted, or
    /// not marked synchronised now: only a clock the quorum set is vouched
    /// for.
    #[error("a time kept of a clock not set since the machine booted or not marked synchronised")]
    NotSet,
    /// A time to be kept within a day of the time kept last
    /// ([`crate::vouched::KEPT_EVERY`]).
    #[error("a time kept within a day of the last, which is kept once a day at most")]
    NotDue,
    /// A time to be kept where the TPM's record was not read as the
    /// steerer started: nothing is written into what was not read.
    #[error("a time kept where the TPM's record was not read as the steerer started")]
    Unanchored,
    /// A time the TPM did not keep: the steerer said why.
    #[error("a time the TPM did not keep, tried again in a day")]
    Unkept,
    /// A time to be kept before the steerer's own hold passed: the clock
    /// has not stayed synchronised, by the kernel's mark at every request,
    /// for [`crate::vouched::HELD`] of the boot's time since the steerer
    /// started and since its last step or raise -- or for a day, the
    /// boot's first time after a step more than a day ahead
    /// ([`crate::vouched`]).
    #[error(
        "a time kept before the clock stayed synchronised long enough since the steerer's start \
         and its last step"
    )]
    Unheld,
    /// A time to be kept that lies further on than the boot's time allows:
    /// the clock moved, since the value the boot's keeping began from, by
    /// more than the time passed and the most slew the steerer makes in
    /// it -- by something other than the steerer. The steerer keeps the
    /// figures ([`Steerer::capped_unsaid`]).
    #[error("a time kept further on than the boot's time since the last allows")]
    BeyondTheCap,
    /// A grant -- the boot's step, its raise, the clock marked set -- whose
    /// record could not be kept where a crash leaves it ([`Mark`]): not
    /// made, as one made unrecorded could be made again after a crash.
    #[error("a grant whose record could not be kept, which is not made unrecorded")]
    Unrecorded,
}

impl Refusal {
    /// Its code on the socket.
    const fn code(self) -> (u8, i32) {
        match self {
            Self::BeforeTheFloor => (1, 0),
            Self::TooSmall => (2, 0),
            Self::TooFast => (3, 0),
            Self::Negative => (4, 0),
            Self::Malformed => (5, 0),
            Self::Kernel(errno) => (6, errno),
            Self::NotTheLastDay => (7, 0),
            Self::PastTheHorizon => (8, 0),
            Self::AlreadySet => (9, 0),
            Self::NotBehind => (10, 0),
            Self::AlreadyRaised => (11, 0),
            Self::NotSet => (12, 0),
            Self::NotDue => (13, 0),
            Self::Unanchored => (14, 0),
            Self::Unkept => (15, 0),
            Self::Unheld => (16, 0),
            Self::BeyondTheCap => (17, 0),
            Self::Unrecorded => (18, 0),
        }
    }

    /// The refusal a code on the socket says.
    const fn of(code: u8, errno: i32) -> Option<Self> {
        Some(match code {
            1 => Self::BeforeTheFloor,
            2 => Self::TooSmall,
            3 => Self::TooFast,
            4 => Self::Negative,
            5 => Self::Malformed,
            6 => Self::Kernel(errno),
            7 => Self::NotTheLastDay,
            8 => Self::PastTheHorizon,
            9 => Self::AlreadySet,
            10 => Self::NotBehind,
            11 => Self::AlreadyRaised,
            12 => Self::NotSet,
            13 => Self::NotDue,
            14 => Self::Unanchored,
            15 => Self::Unkept,
            16 => Self::Unheld,
            17 => Self::BeyondTheCap,
            18 => Self::Unrecorded,
            _ => return None,
        })
    }
}

/// Why bytes on the socket are no request or reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// Not the length every message has.
    #[error("{0} bytes, where a message of the steerer's is 24")]
    Length(usize),
    /// A kind no message has.
    #[error("a message of kind {0}, which none is")]
    Kind(u8),
    /// A byte that must be nought is not.
    #[error("a message with padding that is not nought")]
    Padding,
}

impl Request {
    /// The request as it goes over the socket: a kind byte, seven bytes of
    /// nought, then two signed 64-bit numbers, big-endian.
    #[must_use]
    pub fn written(self) -> [u8; REQUEST_LENGTH] {
        let (kind, first, second) = match self {
            Self::Frequency(fraction) => (1, fraction.to_bits().cast_signed(), 0),
            Self::Step(nanoseconds) => (2, nanoseconds, 0),
            Self::Errors { estimated, maximum } => (3, estimated, maximum),
            Self::Leap(leap) => (4, i64::from(leap.byte()), 0),
            Self::Release => (5, 0, 0),
            Self::Raise { to } => (6, to.seconds, i64::from(to.nanoseconds)),
            Self::Floor => (7, 0, 0),
            Self::Vouch => (8, 0, 0),
        };
        let mut out = [0; REQUEST_LENGTH];
        out[0] = kind;
        out[8..16].copy_from_slice(&first.to_be_bytes());
        out[16..24].copy_from_slice(&second.to_be_bytes());
        out
    }

    /// The request `input` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`]: the wrong length, a kind no request has, padding
    /// that is not nought, a leap state that is none, or a raise's
    /// nanoseconds that are none below a second.
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        let (kind, first, second) = fields(input)?;
        let unused = |value: i64| {
            if value == 0 {
                Ok(())
            } else {
                Err(Malformed::Padding)
            }
        };
        Ok(match kind {
            1 => {
                unused(second)?;
                Self::Frequency(f64::from_bits(first.cast_unsigned()))
            }
            2 => {
                unused(second)?;
                Self::Step(first)
            }
            3 => Self::Errors {
                estimated: first,
                maximum: second,
            },
            4 => {
                unused(second)?;
                let leap = u8::try_from(first)
                    .ok()
                    .and_then(Leap::of)
                    .ok_or(Malformed::Padding)?;
                Self::Leap(leap)
            }
            5 => {
                unused(first)?;
                unused(second)?;
                Self::Release
            }
            6 => Self::Raise {
                to: moment(first, second)?,
            },
            7 | 8 => {
                unused(first)?;
                unused(second)?;
                if kind == 7 { Self::Floor } else { Self::Vouch }
            }
            other => return Err(Malformed::Kind(other)),
        })
    }
}

impl Reply {
    /// The reply as it goes over the socket, shaped as a request is.
    #[must_use]
    pub fn written(self) -> [u8; REPLY_LENGTH] {
        let (kind, first, second) = match self {
            Self::Applied(moment) => (0, moment.seconds, i64::from(moment.nanoseconds)),
            Self::Refused(refusal) => {
                let (code, errno) = refusal.code();
                (code, i64::from(errno), 0)
            }
        };
        let mut out = [0; REPLY_LENGTH];
        out[0] = kind;
        out[8..16].copy_from_slice(&first.to_be_bytes());
        out[16..24].copy_from_slice(&second.to_be_bytes());
        out
    }

    /// The reply `input` is.
    ///
    /// # Errors
    ///
    /// [`Malformed`]: the wrong length, a code no reply has, or a field
    /// out of its range.
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        let (kind, first, second) = fields(input)?;
        if kind == 0 {
            return Ok(Self::Applied(moment(first, second)?));
        }
        if second != 0 {
            return Err(Malformed::Padding);
        }
        let errno = i32::try_from(first).map_err(|_| Malformed::Padding)?;
        let refusal = Refusal::of(kind, errno).ok_or(Malformed::Kind(kind))?;
        if !matches!(refusal, Refusal::Kernel(_)) && errno != 0 {
            return Err(Malformed::Padding);
        }
        Ok(Self::Refused(refusal))
    }
}

/// The moment a message's two numbers say: its seconds, and nanoseconds
/// below a second.
fn moment(seconds: i64, nanoseconds: i64) -> Result<Moment, Malformed> {
    let nanoseconds = u32::try_from(nanoseconds)
        .ok()
        .filter(|nanoseconds| i64::from(*nanoseconds) < NANOSECONDS)
        .ok_or(Malformed::Padding)?;
    Ok(Moment {
        seconds,
        nanoseconds,
    })
}

/// A message's kind and its two numbers, its length and padding checked.
fn fields(input: &[u8]) -> Result<(u8, i64, i64), Malformed> {
    let Ok(bytes) = <&[u8; REQUEST_LENGTH]>::try_from(input) else {
        return Err(Malformed::Length(input.len()));
    };
    if bytes[1..8].iter().any(|byte| *byte != 0) {
        return Err(Malformed::Padding);
    }
    let mut first = [0; 8];
    first.copy_from_slice(&bytes[8..16]);
    let mut second = [0; 8];
    second.copy_from_slice(&bytes[16..24]);
    Ok((
        bytes[0],
        i64::from_be_bytes(first),
        i64::from_be_bytes(second),
    ))
}

/// What the steerer asks of the kernel: the program's is `clock_adjtime(2)`
/// on the wall clock, a test's a model of it.
pub trait Kernel {
    /// The wall clock, now.
    ///
    /// # Errors
    ///
    /// The kernel's error number.
    fn now(&mut self) -> Result<Moment, i32>;

    /// Whether the kernel's clock is marked synchronised (`STA_UNSYNC`
    /// clear), as only the steerer marks it.
    ///
    /// # Errors
    ///
    /// The kernel's error number.
    fn marked_synchronised(&mut self) -> Result<bool, i32>;

    /// The boot's time, `CLOCK_BOOTTIME`, in nanoseconds: since the boot,
    /// the time suspended included, never set -- what the steerer's hold
    /// and its cap are measured on.
    ///
    /// # Errors
    ///
    /// The kernel's error number.
    fn boottime(&mut self) -> Result<i64, i32>;

    /// The change made.
    ///
    /// # Errors
    ///
    /// The kernel's error number.
    fn change(&mut self, change: Change) -> Result<(), i32>;
}

/// A change of the clock, as `clock_adjtime(2)` makes it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Change {
    /// `ADJ_FREQUENCY`: the frequency correction, a fraction.
    Frequency(f64),
    /// `ADJ_SETOFFSET`: the clock moved by nanoseconds.
    Step(i64),
    /// `ADJ_ESTERROR | ADJ_MAXERROR`, in microseconds as the kernel keeps
    /// them.
    Errors {
        /// The estimated error.
        estimated: i64,
        /// The maximum error.
        maximum: i64,
    },
    /// `ADJ_STATUS`: the state, with the leap second ahead.
    Status(Leap),
    /// `ADJ_STATUS`: the kernel's own discipline off (`STA_PLL`, `STA_FLL`,
    /// `STA_PPSFREQ` and `STA_PPSTIME` cleared) and the offset it was
    /// still slewing dropped (`ADJ_OFFSET` of nought).
    Release,
}

/// What the steerer holds every request to, but the constants above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The clock's floor, in seconds since 1970: the image's date, or the
    /// time the machine vouches for where that is later
    /// ([`Bounds::vouched`]). No step or raise lands before it.
    pub floor: i64,
    /// The image's horizon, in seconds since 1970: no step lands after it.
    pub horizon: i64,
}

impl Bounds {
    /// The bounds of an image of the date `image`: its date the floor, and
    /// [`IMAGE_LIFETIME`] after it the horizon.
    #[must_use]
    pub const fn of_the_image(image: i64) -> Self {
        Self {
            floor: image,
            horizon: image.saturating_add(IMAGE_LIFETIME),
        }
    }

    /// These bounds, their floor raised to `vouched` where the machine
    /// vouches for a time later than the image's date
    /// ([`crate::vouched::judged`]); the horizon stays the image's.
    #[must_use]
    pub fn vouched(self, vouched: Option<i64>) -> Self {
        Self {
            floor: vouched.map_or(self.floor, |vouched| vouched.max(self.floor)),
            ..self
        }
    }

    /// Whether `moment` lies within the image's dates, its date and its
    /// horizon among them: the one bound of every time the clock is set to,
    /// stepped or raised, and of every time saved ([`crate::saved`]).
    ///
    /// # Errors
    ///
    /// [`Refusal::BeforeTheFloor`] or [`Refusal::PastTheHorizon`].
    pub const fn hold(self, moment: Moment) -> Result<(), Refusal> {
        let at = moment.nanoseconds_since_1970();
        if at < self.floor.saturating_mul(NANOSECONDS) {
            return Err(Refusal::BeforeTheFloor);
        }
        if at > self.horizon.saturating_mul(NANOSECONDS) {
            return Err(Refusal::PastTheHorizon);
        }
        Ok(())
    }
}

/// What the steerer granted this boot: whether the clock is set -- stepped
/// once, or marked synchronised -- and how far the boot's one raise moved
/// it, once it was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Granted {
    /// Whether the clock is set since the machine booted.
    pub set: bool,
    /// How far the boot's raise moved the clock forward, in nanoseconds.
    pub raised: Option<i64>,
}

impl Granted {
    /// Every grant made: what a mark that cannot be read whole is taken
    /// for, so that a crash is no way to a second grant.
    pub const ALL: Self = Self {
        set: true,
        raised: Some(0),
    };

    /// The mark as it is kept: two lines, `set yes` or `set no`, and
    /// `raised none` or `raised <nanoseconds>`.
    #[must_use]
    pub fn written(self) -> String {
        let set = if self.set { "yes" } else { "no" };
        let raised = self
            .raised
            .map_or_else(|| "none".to_owned(), |by| by.to_string());
        format!("set {set}\nraised {raised}\n")
    }

    /// The grants `text` says, where it is a mark as [`Granted::written`]
    /// writes one, whole: none for anything else -- torn, or no mark.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let mut lines = text.split_inclusive('\n');
        let set = match lines.next()? {
            "set yes\n" => true,
            "set no\n" => false,
            _ => return None,
        };
        let line = lines.next()?.strip_prefix("raised ")?.strip_suffix('\n')?;
        let raised = if line == "none" {
            None
        } else {
            // A number as it is written, and no other spelling of it.
            let by: i64 = line.parse().ok()?;
            if by.to_string() != line {
                return None;
            }
            Some(by)
        };
        lines.next().is_none().then_some(Self { set, raised })
    }
}

/// Where the steerer keeps what it granted, before each grant takes
/// effect: outside its process, so that a steerer started again after a
/// crash grants nothing a second time.
pub trait Mark: std::fmt::Debug + Send {
    /// What it holds: what was granted this boot, as the last steerer kept
    /// it -- every grant, where that cannot be read whole.
    fn granted(&self) -> Granted;

    /// `granted` kept, before it takes effect.
    ///
    /// # Errors
    ///
    /// Where it could not be kept: the grant is then not made.
    fn keep(&mut self, granted: Granted) -> Result<(), std::io::Error>;
}

/// A mark held in memory: for a steerer whose grants need outlast nothing
/// of its process -- a test's, which reads back what was kept, and may
/// have keeping refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct Remembered {
    /// What it holds.
    pub granted: Granted,
    /// Whether it refuses to keep anything.
    pub refusing: bool,
}

impl Mark for Remembered {
    fn granted(&self) -> Granted {
        self.granted
    }

    fn keep(&mut self, granted: Granted) -> Result<(), std::io::Error> {
        if self.refusing {
            return Err(std::io::Error::other("a mark that keeps nothing"));
        }
        self.granted = granted;
        Ok(())
    }
}

/// The steerer: requests checked against [`Bounds`], then made of the
/// kernel -- each grant kept in its [`Mark`] before it is made.
#[derive(Debug)]
pub struct Steerer<K> {
    kernel: K,
    bounds: Bounds,
    /// The image's date, which the floor is raised from where the machine
    /// vouches for a later time.
    image: i64,
    /// The TPM's record of the time the machine vouches for, where the
    /// steerer read it as it started ([`Steerer::keeping`]): none where it
    /// keeps no time.
    record: Option<Record>,
    /// Where what it grants is kept.
    mark: Box<dyn Mark>,
    /// Whether the clock is set since the machine booted: stepped once, or
    /// marked synchronised. From then on it is slewed alone.
    set: bool,
    /// Whether the kernel's mark was read, at the first request: a clock
    /// it marks synchronised then was set by a steerer before this one.
    looked: bool,
    /// How far the boot's one raise moved the clock forward, in
    /// nanoseconds, once it was made.
    raised: Option<i64>,
    /// The steerer's own hold of a time to be kept, and the value the cap
    /// goes on from: begun at the first request.
    hold: Hold,
    /// The later of the clock as the first request found it -- the
    /// hardware clock's time the kernel took at the boot, or the image's
    /// date PID 1 advanced it to -- and the time the record held as the
    /// steerer started, whole seconds since 1970.
    began_from: i64,
    /// How long the boot's next time kept waits: a day where a step or
    /// raise moved the clock more than a day past `began_from` before any
    /// time was kept this boot.
    first: First,
    /// The figures of the last time refused beyond the cap, and whether
    /// they were handed out to be said: once a boot.
    capped: (Option<Capped>, bool),
}

/// Where the steerer keeps the time the machine vouches for, and what it
/// kept or tried last.
#[derive(Debug)]
struct Record {
    anchor: Box<dyn Anchor>,
    /// The time the record holds, or the moment it was last tried, whole
    /// seconds since 1970: the next is due a day after it.
    last: Option<u64>,
    /// Why the last write failed, until one is made.
    unkept: Option<atomos_tpm::Error>,
}

impl<K: Kernel> Steerer<K> {
    /// A steerer over `kernel`, holding requests to `bounds`, that has
    /// stepped nothing yet, keeps what it grants in memory alone
    /// ([`Remembered`]) and keeps no time it vouches for.
    pub fn new(kernel: K, bounds: Bounds) -> Self {
        Self {
            kernel,
            image: bounds.floor,
            bounds,
            record: None,
            mark: Box::new(Remembered::default()),
            set: false,
            looked: false,
            raised: None,
            hold: Hold {
                since: 0,
                from: (0, 0),
            },
            began_from: i64::MIN,
            first: First::Hour,
            capped: (None, false),
        }
    }

    /// This steerer, keeping what it grants in `mark` -- and holding what
    /// `mark` says was granted already this boot as granted. One started
    /// again over a grant of the boot's keeps no time before a day of its
    /// hold: how far the grant moved the clock, and what its steerer kept
    /// since, went with that steerer, and a crash is no way to the hour's
    /// hold after a step far ahead.
    #[must_use]
    pub fn marking(self, mark: Box<dyn Mark>) -> Self {
        let Granted { set, raised } = mark.granted();
        let first = if set || raised.is_some() {
            First::Day
        } else {
            self.first
        };
        Self {
            mark,
            set,
            raised,
            first,
            ..self
        }
    }

    /// This steerer, keeping the time the machine vouches for in `anchor`,
    /// as `judged` found the record when the steerer started: its floor
    /// raised to the time taken, and the record written from what it held
    /// -- or never this boot, where it was not read.
    #[must_use]
    pub fn keeping(self, anchor: Box<dyn Anchor>, judged: &Judged) -> Self {
        Self {
            bounds: self.bounds.vouched(judged.floor),
            record: match judged.keeping {
                Keeping::Unanchored => None,
                Keeping::From(last) => Some(Record {
                    anchor,
                    last,
                    unkept: None,
                }),
            },
            ..self
        }
    }

    /// The floor of every step and raise, and whether it is a time the
    /// machine vouches for rather than the image's date.
    #[must_use]
    pub const fn floor(&self) -> (i64, bool) {
        (self.bounds.floor, self.bounds.floor > self.image)
    }

    /// Why the TPM did not keep the last time it was to keep, until one is
    /// kept.
    #[must_use]
    pub fn unkept(&self) -> Option<&atomos_tpm::Error> {
        self.record
            .as_ref()
            .and_then(|record| record.unkept.as_ref())
    }

    /// What its mark holds.
    #[must_use]
    pub fn kept(&self) -> Granted {
        self.mark.granted()
    }

    /// The kernel it steers, for a test to read.
    pub const fn kernel(&self) -> &K {
        &self.kernel
    }

    /// How far the boot's raise moved the clock forward, in nanoseconds:
    /// none before it is made.
    #[must_use]
    pub const fn raised(&self) -> Option<i64> {
        self.raised
    }

    /// The figures of the time refused beyond the cap, the first time they
    /// are asked for after it: so that the refusal, asked again every hour,
    /// is said once a boot.
    pub const fn capped_unsaid(&mut self) -> Option<Capped> {
        match self.capped {
            (Some(capped), false) => {
                self.capped.1 = true;
                Some(capped)
            }
            _ => None,
        }
    }

    /// `request` checked and made, and what to answer.
    pub fn answer(&mut self, request: Request) -> Reply {
        match self.made(request) {
            Ok(moment) => Reply::Applied(moment),
            Err(refusal) => Reply::Refused(refusal),
        }
    }

    /// `request` checked and made, and the moment after it: the clock
    /// read before the change, moved by a step -- so that a change made is
    /// answered as made, with no reading after it that could fail.
    fn made(&mut self, request: Request) -> Result<Moment, Refusal> {
        let before = self.kernel.now().map_err(Refusal::Kernel)?;
        let boot = self.kernel.boottime().map_err(Refusal::Kernel)?;
        self.look(before, boot)?;
        let marked = self.watched(before, boot);
        let mut moved = 0;
        // Whether the change moves the clock: a step or a raise.
        let mut moving = false;
        // Whether the clock is set, and how far it was raised, once the
        // change is made.
        let mut set_after = self.set;
        let mut raised_after = self.raised;
        let change = match request {
            // Neither changes the clock.
            Request::Floor => return Ok(Moment::whole(self.bounds.floor)),
            Request::Vouch => return self.vouch(before, boot, marked),
            Request::Frequency(fraction) => {
                if !fraction.is_finite() || fraction.abs() > MOST_FREQUENCY {
                    return Err(Refusal::TooFast);
                }
                Change::Frequency(fraction)
            }
            Request::Step(nanoseconds) => {
                self.step_allowed(nanoseconds, before)?;
                set_after = true;
                moved = nanoseconds;
                moving = true;
                Change::Step(nanoseconds)
            }
            Request::Errors { estimated, maximum } => {
                if estimated < 0 || maximum < 0 {
                    return Err(Refusal::Negative);
                }
                // The most is a bound, so rounded up to the kernel's
                // microseconds, never down.
                Change::Errors {
                    estimated: estimated / 1_000,
                    maximum: maximum.saturating_add(999) / 1_000,
                }
            }
            Request::Leap(leap) => {
                leap_allowed(leap, before)?;
                // Marked synchronised, the clock is set.
                set_after |= leap != Leap::Unsynchronised;
                Change::Status(leap)
            }
            Request::Release => Change::Release,
            // A raise is a step of the kernel's -- which marks the clock
            // unsynchronised as it makes it (`ntp_clear`) -- that sets
            // nothing.
            Request::Raise { to } => {
                let by = self.raise_allowed(to, before)?;
                raised_after = Some(by);
                moved = by;
                moving = true;
                Change::Step(by)
            }
        };
        // A grant kept before it is made: a crash after this line leaves it
        // granted, whether or not the kernel was told.
        let was = Granted {
            set: self.set,
            raised: self.raised,
        };
        let will = Granted {
            set: set_after,
            raised: raised_after,
        };
        if will != was {
            self.mark.keep(will).map_err(|_| Refusal::Unrecorded)?;
        }
        if let Err(errno) = self.kernel.change(change) {
            // Not made: what was kept goes back to what was granted --
            // and where it cannot, the steerer holds what the mark says.
            if will != was && self.mark.keep(was).is_err() {
                self.set = set_after;
                self.raised = raised_after;
            }
            return Err(Refusal::Kernel(errno));
        }
        self.set = set_after;
        self.raised = raised_after;
        let after = before.nanoseconds_since_1970().saturating_add(moved);
        if moving {
            self.moved_to(after, boot);
        }
        Ok(Moment::of_nanoseconds_since_1970(after))
    }

    /// The kernel's mark read at a request at `before`, the boot's time
    /// `boot`: where it is gone -- or the kernel will not say it -- the
    /// hold begins anew.
    fn watched(&mut self, before: Moment, boot: i64) -> Result<bool, i32> {
        let marked = self.kernel.marked_synchronised();
        if marked != Ok(true) {
            self.held_from(before.nanoseconds_since_1970(), boot);
        }
        marked
    }

    /// The hold begun anew at the boot's time `boot`, from the clock's
    /// value `at`, nanoseconds since 1970.
    const fn held_from(&mut self, at: i64, boot: i64) {
        self.hold = Hold {
            since: boot,
            from: (at, boot),
        };
    }

    /// The clock stepped or raised to `at`, nanoseconds since 1970, at the
    /// boot's time `boot`: the hold begins anew from there, and a day of it
    /// is the first time kept's where `at` lies more than a day past what
    /// the boot began from.
    fn moved_to(&mut self, at: i64, boot: i64) {
        self.held_from(at, boot);
        let past = self.began_from.saturating_add(crate::vouched::KEPT_EVERY);
        if self.first == First::Hour && at.div_euclid(NANOSECONDS) > past {
            self.first = First::Day;
        }
    }

    /// The kernel's mark read, once, before any request changes it: where
    /// it marks the clock synchronised -- by a steerer before this one
    /// whose own mark is not there, one started by hand -- the clock is
    /// set, and that is kept in the steerer's mark before any request is
    /// made, so that no `Leap(Unsynchronised)` clears the kernel's mark
    /// before a crash and opens the way to a step. Where the kernel will
    /// not say, or what it says cannot be kept, every request is refused
    /// until it can.
    ///
    /// The hold begins with it, from the clock `before` at the boot's time
    /// `boot`, and what the boot began from is taken: the later of that
    /// clock and the time the record held.
    fn look(&mut self, before: Moment, boot: i64) -> Result<(), Refusal> {
        if self.looked {
            return Ok(());
        }
        let marked = self.kernel.marked_synchronised().map_err(Refusal::Kernel)?;
        if marked && !self.set {
            self.mark
                .keep(Granted {
                    set: true,
                    raised: self.raised,
                })
                .map_err(|_| Refusal::Unrecorded)?;
            self.set = true;
        }
        self.looked = true;
        self.held_from(before.nanoseconds_since_1970(), boot);
        let held = self
            .record
            .as_ref()
            .and_then(|record| record.last)
            .and_then(|last| i64::try_from(last).ok());
        self.began_from = held.map_or(before.seconds, |held| held.max(before.seconds));
        Ok(())
    }

    /// The time `now` kept in the record, as the moment it is, at the
    /// boot's time `boot`: where the clock is set since the boot and the
    /// kernel marks it synchronised (`marked`), the record was read as the
    /// steerer started, `now` lies within the bounds, a day has passed
    /// since the time kept or tried last -- which a failed write counts as,
    /// so that a TPM that does not keep it is asked again a day later, not
    /// at every request -- the steerer's own hold has passed ([`held`]),
    /// and `now` lies within the cap ([`capped`]).
    fn vouch(
        &mut self,
        now: Moment,
        boot: i64,
        marked: Result<bool, i32>,
    ) -> Result<Moment, Refusal> {
        if !self.set || !marked.map_err(Refusal::Kernel)? {
            return Err(Refusal::NotSet);
        }
        let Some(record) = self.record.as_mut() else {
            return Err(Refusal::Unanchored);
        };
        self.bounds.hold(now)?;
        if !crate::vouched::due(now.seconds, record.last) {
            return Err(Refusal::NotDue);
        }
        held(self.hold, self.first == First::Day, boot)?;
        if let Err(figures) = capped(now, self.hold, boot) {
            self.capped.0 = Some(figures);
            return Err(Refusal::BeyondTheCap);
        }
        // Within the bounds, `now` lies after 1970.
        let count = now.seconds.cast_unsigned();
        record.last = Some(count);
        record.unkept = record.anchor.write(count).err();
        if record.unkept.is_some() {
            return Err(Refusal::Unkept);
        }
        self.first = First::Kept;
        self.hold.from = (Moment::whole(now.seconds).nanoseconds_since_1970(), boot);
        Ok(Moment::whole(now.seconds))
    }

    /// Whether a step of `nanoseconds` from the moment `now` keeps to the
    /// bounds: the clock not set yet since the boot, and landing within the
    /// image's dates.
    const fn step_allowed(&self, nanoseconds: i64, now: Moment) -> Result<(), Refusal> {
        if self.set {
            return Err(Refusal::AlreadySet);
        }
        let landing = now.nanoseconds_since_1970().saturating_add(nanoseconds);
        self.bounds.hold(Moment::of_nanoseconds_since_1970(landing))
    }

    /// How far a raise to `to` from the moment `now` moves the clock, where
    /// it keeps to the bounds: the clock not set yet since the boot nor
    /// raised, `to` within the image's dates, and the clock behind it by a
    /// second at least.
    const fn raise_allowed(&self, to: Moment, now: Moment) -> Result<i64, Refusal> {
        if self.set {
            return Err(Refusal::AlreadySet);
        }
        if self.raised.is_some() {
            return Err(Refusal::AlreadyRaised);
        }
        if let Err(refusal) = self.bounds.hold(to) {
            return Err(refusal);
        }
        let by = to
            .nanoseconds_since_1970()
            .saturating_sub(now.nanoseconds_since_1970());
        if by <= 0 {
            return Err(Refusal::NotBehind);
        }
        if by < SMALLEST_RAISE {
            return Err(Refusal::TooSmall);
        }
        Ok(by)
    }
}

/// Whether `leap` may be told the kernel at `now`: a second is inserted or
/// deleted only at the end of a month's last day (ITU-R TF.460-6), and the
/// kernel takes one at the first midnight after it is told.
fn leap_allowed(leap: Leap, now: Moment) -> Result<(), Refusal> {
    if matches!(leap, Leap::Insert | Leap::Delete)
        && !atomos_ntp::time::last_day_of_a_month(now.seconds)
    {
        return Err(Refusal::NotTheLastDay);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
