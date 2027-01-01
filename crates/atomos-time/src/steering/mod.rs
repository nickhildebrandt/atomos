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

atomos_error::error! {
    /// Why the steerer did not do what it was asked.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    }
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
            _ => return None,
        })
    }
}

atomos_error::error! {
    /// Why bytes on the socket are no request or reply.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// The steerer: requests checked against [`Bounds`], then made of the
/// kernel.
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
    /// stepped nothing yet, and keeps no time it vouches for.
    pub const fn new(kernel: K, bounds: Bounds) -> Self {
        Self {
            kernel,
            image: bounds.floor,
            bounds,
            record: None,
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
        self.kernel.change(change).map_err(Refusal::Kernel)?;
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
    /// it marks the clock synchronised -- by a steerer before this one,
    /// started by hand, as its unit is never restarted (decision 0207) --
    /// the clock is set. Read before the first request is made, so that no
    /// `Leap(Unsynchronised)` clears the mark before it is seen; where the
    /// kernel will not say, every request is refused until it does.
    ///
    /// The hold begins with it, from the clock `before` at the boot's time
    /// `boot`, and what the boot began from is taken: the later of that
    /// clock and the time the record held.
    fn look(&mut self, before: Moment, boot: i64) -> Result<(), Refusal> {
        if self.looked {
            return Ok(());
        }
        self.set |= self.kernel.marked_synchronised().map_err(Refusal::Kernel)?;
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
mod tests {
    use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

    use super::{
        Bounds, Change, Kernel, Leap, MOST_FREQUENCY, Malformed, Moment, NANOSECONDS, Refusal,
        Reply, Request, SMALLEST_RAISE, Steerer,
    };
    use crate::vouched::{Anchor, INDEX};

    /// The kernel as a model: a wall clock in nanoseconds, the boot's
    /// time in nanoseconds, and what was last set -- and a way to make it
    /// refuse.
    #[derive(Debug, Default)]
    pub(super) struct Model {
        pub(super) wall: i64,
        pub(super) boot: i64,
        pub(super) unbooted: Option<i32>,
        frequency: f64,
        errors: (i64, i64),
        pub(super) leap: Option<Leap>,
        released: bool,
        refuse: Option<i32>,
        refuse_reading: Option<i32>,
        unreadable_after_change: bool,
        pub(super) unsaid: Option<i32>,
    }

    impl Kernel for Model {
        fn now(&mut self) -> Result<Moment, i32> {
            if let Some(errno) = self.refuse_reading {
                return Err(errno);
            }
            Ok(Moment {
                seconds: self.wall.div_euclid(NANOSECONDS),
                nanoseconds: u32::try_from(self.wall.rem_euclid(NANOSECONDS))
                    .expect("below a second"),
            })
        }

        fn marked_synchronised(&mut self) -> Result<bool, i32> {
            if let Some(errno) = self.unsaid {
                return Err(errno);
            }
            Ok(matches!(
                self.leap,
                Some(Leap::None | Leap::Insert | Leap::Delete)
            ))
        }

        fn boottime(&mut self) -> Result<i64, i32> {
            self.unbooted.map_or(Ok(self.boot), Err)
        }

        fn change(&mut self, change: Change) -> Result<(), i32> {
            if let Some(errno) = self.refuse {
                return Err(errno);
            }
            if self.unreadable_after_change {
                self.refuse_reading = Some(5);
            }
            match change {
                Change::Frequency(fraction) => self.frequency = fraction,
                // The kernel refuses a moment it cannot hold (EINVAL).
                // And, as the kernel's `ntp_clear` does on `ADJ_SETOFFSET`,
                // marks the clock unsynchronised.
                Change::Step(nanoseconds) => {
                    self.wall = self.wall.checked_add(nanoseconds).ok_or(22)?;
                    self.leap = Some(Leap::Unsynchronised);
                }
                Change::Errors { estimated, maximum } => self.errors = (estimated, maximum),
                Change::Status(leap) => self.leap = Some(leap),
                Change::Release => self.released = true,
            }
            Ok(())
        }
    }

    /// An epoch of 2026-12-01, its horizon 1827 days on, 2031-12-02 (2028
    /// a leap year), and
    /// a model whose clock reads 2026-12-20.
    pub(super) const EPOCH: i64 = 1_796_083_200;
    const HORIZON: i64 = 1_953_936_000;
    pub(super) const TODAY: i64 = 1_797_724_800;

    fn bounds() -> Bounds {
        let bounds = Bounds::of_the_image(EPOCH);
        assert_eq!(bounds.horizon, HORIZON);
        bounds
    }

    pub(super) fn steerer() -> Steerer<Model> {
        Steerer::new(
            Model {
                wall: TODAY * NANOSECONDS,
                ..Model::default()
            },
            bounds(),
        )
    }

    /// Verifies: REQ-TIME-160. Technique: partition. Oracle: relation.
    #[test]
    fn every_request_reads_back_from_its_bytes() {
        for request in [
            Request::Frequency(-1.25e-5),
            Request::Frequency(0.0),
            Request::Step(-3 * NANOSECONDS),
            Request::Errors {
                estimated: 12_000,
                maximum: 900_000,
            },
            Request::Leap(Leap::None),
            Request::Leap(Leap::Insert),
            Request::Leap(Leap::Delete),
            Request::Leap(Leap::Unsynchronised),
            Request::Release,
            Request::Raise {
                to: Moment {
                    seconds: TODAY,
                    nanoseconds: 999_999_999,
                },
            },
            Request::Floor,
            Request::Vouch,
        ] {
            assert_eq!(Request::read(&request.written()), Ok(request));
        }
        for reply in [
            Reply::Applied(Moment {
                seconds: TODAY,
                nanoseconds: 999_999_999,
            }),
            Reply::Refused(Refusal::BeforeTheFloor),
            Reply::Refused(Refusal::TooSmall),
            Reply::Refused(Refusal::TooFast),
            Reply::Refused(Refusal::Negative),
            Reply::Refused(Refusal::Malformed),
            Reply::Refused(Refusal::Kernel(1)),
            Reply::Refused(Refusal::NotTheLastDay),
            Reply::Refused(Refusal::PastTheHorizon),
            Reply::Refused(Refusal::AlreadySet),
            Reply::Refused(Refusal::NotBehind),
            Reply::Refused(Refusal::AlreadyRaised),
            Reply::Refused(Refusal::NotSet),
            Reply::Refused(Refusal::NotDue),
            Reply::Refused(Refusal::Unanchored),
            Reply::Refused(Refusal::Unkept),
            Reply::Refused(Refusal::Unheld),
            Reply::Refused(Refusal::BeyondTheCap),
        ] {
            assert_eq!(Reply::read(&reply.written()), Ok(reply));
        }
    }

    /// Verifies: REQ-TIME-160. Technique: syntax, boundary. Oracle: specification.
    #[test]
    fn bytes_that_are_no_message_are_refused_by_what_is_wrong() {
        // A message of 24 bytes at three lengths, for each way: a byte
        // short, whole (read, here a request and a reply of their own kind),
        // a byte over.
        assert_eq!(Request::read(&[0; 23]), Err(Malformed::Length(23)));
        assert_eq!(
            Request::read(&Request::Release.written()),
            Ok(Request::Release)
        );
        assert_eq!(Request::read(&[0; 25]), Err(Malformed::Length(25)));
        assert_eq!(Reply::read(&[0; 23]), Err(Malformed::Length(23)));
        let applied = Reply::Applied(Moment {
            seconds: 1,
            nanoseconds: 0,
        });
        assert_eq!(Reply::read(&applied.written()), Ok(applied));
        assert_eq!(Reply::read(&[0; 25]), Err(Malformed::Length(25)));
        let mut wrong = Request::Release.written();
        wrong[0] = 9;
        assert_eq!(Request::read(&wrong), Err(Malformed::Kind(9)));
        wrong[0] = 0;
        assert_eq!(Request::read(&wrong), Err(Malformed::Kind(0)));
        let mut padded = Request::Release.written();
        padded[3] = 1;
        assert_eq!(Request::read(&padded), Err(Malformed::Padding));
        // A second number where the kind has none, for each kind with one.
        for request in [
            Request::Frequency(1e-6),
            Request::Step(NANOSECONDS),
            Request::Leap(Leap::None),
            Request::Release,
            Request::Floor,
            Request::Vouch,
        ] {
            let mut bytes = request.written();
            bytes[23] = 1;
            assert_eq!(
                Request::read(&bytes),
                Err(Malformed::Padding),
                "{request:?}"
            );
        }
        // And a first number where the kind has none.
        for request in [Request::Release, Request::Floor, Request::Vouch] {
            let mut bytes = request.written();
            bytes[15] = 1;
            assert_eq!(
                Request::read(&bytes),
                Err(Malformed::Padding),
                "{request:?}"
            );
        }
        let mut leap = Request::Leap(Leap::None).written();
        leap[15] = 4;
        assert_eq!(Request::read(&leap), Err(Malformed::Padding));
        leap[14] = 1;
        assert_eq!(Request::read(&leap), Err(Malformed::Padding));
        // A reply's nanoseconds past a second, a code none is, an errno
        // where the refusal has none, and one beyond an i32.
        let mut late = Reply::Applied(Moment {
            seconds: 1,
            nanoseconds: 0,
        })
        .written();
        late[16..24].copy_from_slice(&NANOSECONDS.to_be_bytes());
        assert_eq!(Reply::read(&late), Err(Malformed::Padding));
        let mut unknown = Reply::Refused(Refusal::TooFast).written();
        unknown[0] = 18;
        assert_eq!(Reply::read(&unknown), Err(Malformed::Kind(18)));
        // A raise's nanoseconds a second or more, or below nought.
        let mut raise = Request::Raise {
            to: Moment {
                seconds: TODAY,
                nanoseconds: 0,
            },
        }
        .written();
        raise[16..24].copy_from_slice(&NANOSECONDS.to_be_bytes());
        assert_eq!(Request::read(&raise), Err(Malformed::Padding));
        raise[16..24].copy_from_slice(&(-1_i64).to_be_bytes());
        assert_eq!(Request::read(&raise), Err(Malformed::Padding));
        let mut errno = Reply::Refused(Refusal::TooFast).written();
        errno[15] = 1;
        assert_eq!(Reply::read(&errno), Err(Malformed::Padding));
        let mut wide = Reply::Refused(Refusal::Kernel(1)).written();
        wide[8] = 1;
        assert_eq!(Reply::read(&wide), Err(Malformed::Padding));
        let mut second = Reply::Refused(Refusal::Kernel(1)).written();
        second[23] = 1;
        assert_eq!(Reply::read(&second), Err(Malformed::Padding));
    }

    /// Verifies: REQ-TIME-27. Technique: boundary. Oracle: specification.
    #[test]
    fn a_step_to_before_the_image_s_date_is_refused() {
        let mut steerer = steerer();
        let back = (EPOCH - TODAY - 1) * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Step(back)),
            Reply::Refused(Refusal::BeforeTheFloor)
        );
        assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS);
        // To the date itself is allowed.
        let to = (EPOCH - TODAY) * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Step(to)),
            Reply::Applied(Moment {
                seconds: EPOCH,
                nanoseconds: 0
            })
        );
    }

    /// Verifies: REQ-TIME-28, REQ-TIME-73. Technique: boundary. Oracle: specification.
    #[test]
    fn the_first_step_is_taken_whole_however_small() {
        // Decision 0207, amended 2026-12-24: the step that sets the clock
        // takes the whole offset, a nanosecond's as well as a year's, so
        // that the clock first marked synchronised is right.
        for nanoseconds in [1, -1, NANOSECONDS - 1, -(NANOSECONDS - 1)] {
            let mut steerer = steerer();
            assert_eq!(
                steerer.answer(Request::Step(nanoseconds)),
                Reply::Applied(Moment::of_nanoseconds_since_1970(
                    TODAY * NANOSECONDS + nanoseconds
                ))
            );
            assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS + nanoseconds);
            assert_eq!(
                steerer.answer(Request::Step(nanoseconds)),
                Reply::Refused(Refusal::AlreadySet)
            );
        }
    }

    /// Verifies: REQ-TIME-28. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_clock_is_stepped_once_a_boot_and_slewed_after() {
        // The first step since the boot sets the clock -- a dead battery's
        // year, made -- and every step after it is refused, however small
        // or large, however long after: a clock set is slewed alone.
        let mut steerer = steerer();
        let year = 365 * 86_400 * NANOSECONDS;
        assert!(matches!(
            steerer.answer(Request::Step(year)),
            Reply::Applied(_)
        ));
        let wall = steerer.kernel().wall;
        for step in [2 * NANOSECONDS, -2 * NANOSECONDS, -year, NANOSECONDS] {
            assert_eq!(
                steerer.answer(Request::Step(step)),
                Reply::Refused(Refusal::AlreadySet)
            );
        }
        assert_eq!(steerer.kernel().wall, wall);
        // Marked unsynchronised by the synchroniser, it is still set: the
        // mark says how good the time is, not whether it may jump.
        assert!(matches!(
            steerer.answer(Request::Leap(Leap::Unsynchronised)),
            Reply::Applied(_)
        ));
        assert_eq!(
            steerer.answer(Request::Step(-year)),
            Reply::Refused(Refusal::AlreadySet)
        );
        // The frequency still steers it: a slew is all that is left.
        assert!(matches!(
            steerer.answer(Request::Frequency(MOST_FREQUENCY)),
            Reply::Applied(_)
        ));
        assert!(
            Refusal::AlreadySet
                .to_string()
                .contains("slewed and never stepped"),
            "{}",
            Refusal::AlreadySet
        );
        // A step refused by the dates sets nothing: the next within them
        // is the one that sets the clock.
        let mut refused = self::steerer();
        assert_eq!(
            refused.answer(Request::Step((EPOCH - TODAY - 1) * NANOSECONDS)),
            Reply::Refused(Refusal::BeforeTheFloor)
        );
        assert!(matches!(
            refused.answer(Request::Step(2 * NANOSECONDS)),
            Reply::Applied(_)
        ));
    }

    /// Verifies: REQ-TIME-29, REQ-TIME-187. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn a_frequency_beyond_the_kernel_s_bound_is_refused() {
        let mut steerer = steerer();
        for fraction in [MOST_FREQUENCY * 1.01, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(
                steerer.answer(Request::Frequency(fraction)),
                Reply::Refused(Refusal::TooFast)
            );
        }
        assert!(matches!(
            steerer.answer(Request::Frequency(-MOST_FREQUENCY)),
            Reply::Applied(_)
        ));
        assert!((steerer.kernel().frequency + MOST_FREQUENCY).abs() < f64::EPSILON);
    }

    /// Verifies: REQ-TIME-29, REQ-TIME-189. Technique: partition. Oracle: specification.
    #[test]
    fn errors_states_and_the_release_reach_the_kernel() {
        let mut steerer = steerer();
        assert_eq!(
            steerer.answer(Request::Errors {
                estimated: -1,
                maximum: 5
            }),
            Reply::Refused(Refusal::Negative)
        );
        assert_eq!(
            steerer.answer(Request::Errors {
                estimated: 5,
                maximum: -1
            }),
            Reply::Refused(Refusal::Negative)
        );
        assert!(matches!(
            steerer.answer(Request::Errors {
                estimated: 12_345,
                maximum: 2_000_000
            }),
            Reply::Applied(_)
        ));
        // In microseconds, as the kernel keeps them.
        assert_eq!(steerer.kernel().errors, (12, 2_000));
        assert!(matches!(
            steerer.answer(Request::Leap(Leap::None)),
            Reply::Applied(_)
        ));
        assert_eq!(steerer.kernel().leap, Some(Leap::None));
        assert!(matches!(
            steerer.answer(Request::Release),
            Reply::Applied(_)
        ));
        assert!(steerer.kernel().released);
    }

    /// Verifies: REQ-TIME-161. Technique: fault-injection. Oracle: specification.
    #[test]
    fn what_the_kernel_refuses_is_answered_with_its_number() {
        let mut steerer = steerer();
        steerer.kernel.refuse = Some(1);
        assert_eq!(
            steerer.answer(Request::Release),
            Reply::Refused(Refusal::Kernel(1))
        );
        steerer.kernel.refuse = None;
        steerer.kernel.refuse_reading = Some(22);
        assert_eq!(
            steerer.answer(Request::Step(2 * NANOSECONDS)),
            Reply::Refused(Refusal::Kernel(22))
        );
        assert_eq!(
            steerer.answer(Request::Release),
            Reply::Refused(Refusal::Kernel(22))
        );
        assert!(Refusal::Kernel(22).to_string().contains("errno 22"));
    }

    /// Any request, the malformed among them.
    fn request() -> impl Strategy<Value = Request> {
        prop_oneof![
            proptest::num::f64::ANY.prop_map(Request::Frequency),
            (-1_000_i64..1_000).prop_map(|seconds| Request::Step(seconds * NANOSECONDS / 3)),
            // Up to an hour either way, and up to a dozen years either
            // way: past the horizon forward, before the epoch back.
            (-3_000_i64..3_000).prop_map(|seconds| Request::Step(seconds * NANOSECONDS)),
            (-400_000_000_i64..400_000_000)
                .prop_map(|seconds| Request::Step(seconds * NANOSECONDS)),
            proptest::num::i64::ANY.prop_map(Request::Step),
            (proptest::num::i64::ANY, proptest::num::i64::ANY)
                .prop_map(|(estimated, maximum)| Request::Errors { estimated, maximum }),
            Just(Request::Leap(Leap::Unsynchronised)),
            Just(Request::Leap(Leap::None)),
            Just(Request::Release),
            Just(Request::Floor),
            Just(Request::Vouch),
            // Raises up to an hour either way of the clock, and up to a
            // dozen years: behind it, ahead, before the epoch and past the
            // horizon.
            (-3_000_i64..3_000, 0_u32..1_000_000_000).prop_map(|(seconds, nanoseconds)| {
                Request::Raise {
                    to: Moment {
                        seconds: TODAY + seconds,
                        nanoseconds,
                    },
                }
            }),
            (-400_000_000_i64..400_000_000).prop_map(|seconds| Request::Raise {
                to: Moment {
                    seconds: TODAY + seconds,
                    nanoseconds: 0,
                },
            }),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-27, REQ-TIME-28, REQ-TIME-29, REQ-TIME-72, REQ-TIME-185, REQ-TIME-235. Technique: property, state-transition. Oracle: invariant.
        #[test]
        fn no_sequence_of_requests_moves_the_clock_outside_its_bounds(
            marked in proptest::bool::ANY,
            requests in proptest::collection::vec(request(), 0..40),
        ) {
            let mut steerer = steerer();
            // A steerer started over a clock the kernel marks synchronised
            // finds it set before its first request.
            steerer.kernel.leap = marked.then_some(Leap::None);
            let mut set = marked;
            let mut steps = 0;
            let mut raises = 0;
            for request in requests {
                let before = steerer.kernel().wall;
                let reply = steerer.answer(request);
                let after = steerer.kernel().wall;
                prop_assert!(steerer.kernel().frequency.abs() <= MOST_FREQUENCY);
                prop_assert!(steerer.kernel().errors.0 >= 0 && steerer.kernel().errors.1 >= 0);
                if after != before {
                    prop_assert!(matches!(reply, Reply::Applied(_)));
                    // Backward and forward: never before the image's date,
                    // never past its horizon.
                    prop_assert!(after >= EPOCH * NANOSECONDS);
                    prop_assert!(after <= HORIZON * NANOSECONDS);
                    // And only while the clock is not set: a raise once a
                    // boot, forward by a second at least, to the time asked,
                    // leaving the clock unset; a step once a boot, setting
                    // it.
                    prop_assert!(!set);
                    if let Request::Raise { to } = request {
                        prop_assert!(after - before >= SMALLEST_RAISE);
                        prop_assert_eq!(after, to.nanoseconds_since_1970());
                        raises += 1;
                    } else {
                        steps += 1;
                        set = true;
                    }
                } else if matches!(request, Request::Leap(Leap::None))
                    && matches!(reply, Reply::Applied(_))
                {
                    set = true;
                }
                prop_assert!(steps <= 1);
                prop_assert!(raises <= 1);
            }
        }

        /// Verifies: REQ-TIME-160. Technique: property. Oracle: relation.
        #[test]
        fn any_request_reads_back_from_the_bytes_it_is_written_as(request in request()) {
            // A frequency's NaN reads back as some NaN, not the same bits.
            if !matches!(request, Request::Frequency(fraction) if fraction.is_nan()) {
                prop_assert_eq!(Request::read(&request.written()), Ok(request));
            }
        }

        /// Verifies: REQ-TIME-160. Technique: property. Oracle: invariant.
        #[test]
        fn any_bytes_read_as_a_request_or_refused_without_a_panic(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..30),
        ) {
            if let Ok(request) = Request::read(&bytes) {
                let written = request.written();
                // A frequency's NaN reads back as some NaN, not the same bits.
                if !matches!(request, Request::Frequency(fraction) if fraction.is_nan()) {
                    prop_assert_eq!(Request::read(&written), Ok(request));
                }
            }
            if let Ok(reply) = Reply::read(&bytes) {
                prop_assert_eq!(Reply::read(&reply.written()), Ok(reply));
            }
        }
    }

    /// Verifies: REQ-TIME-245. Technique: partition. Oracle: specification.
    #[test]
    fn every_request_is_said_in_words() {
        let said = |request: Request| request.to_string();
        assert_eq!(
            said(Request::Frequency(-2.5e-6)),
            "a frequency correction of -2.500 ppm"
        );
        assert_eq!(said(Request::Step(-5)), "a step of -5 ns");
        assert_eq!(
            said(Request::Errors {
                estimated: 1,
                maximum: 2
            }),
            "an error of 1 ns estimated, 2 ns at most"
        );
        assert_eq!(
            said(Request::Leap(Leap::None)),
            "synchronised, no leap second ahead"
        );
        assert_eq!(
            said(Request::Leap(Leap::Insert)),
            "synchronised, a leap second ahead"
        );
        assert_eq!(
            said(Request::Leap(Leap::Delete)),
            "synchronised, a second deleted ahead"
        );
        assert_eq!(said(Request::Leap(Leap::Unsynchronised)), "unsynchronised");
        assert_eq!(said(Request::Release), "the kernel's own discipline off");
        assert_eq!(
            said(Request::Raise {
                to: Moment {
                    seconds: TODAY,
                    nanoseconds: 500_000_000,
                },
            }),
            "a raise to 2026-12-20T00:00:00.5Z"
        );
        assert_eq!(said(Request::Floor), "the clock's floor");
        assert_eq!(
            said(Request::Vouch),
            "the time kept as the latest vouched for"
        );
        // RFC 3339 writes the years 1 to 9999 (section 5.6); jiff the years
        // -9999 to 9999. Past them, seconds since 1970.
        assert_eq!(
            Moment {
                seconds: i64::MAX,
                nanoseconds: 0,
            }
            .to_string(),
            format!("{} s since 1970", i64::MAX)
        );
    }

    /// Verifies: REQ-TIME-72. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_raise_moves_the_clock_forward_to_the_time_saved_once_and_sets_nothing() {
        // The clock behind the time saved by an hour: raised to it, by the
        // hour, the kernel's clock left unsynchronised -- and the boot's one
        // step still to come.
        let mut steerer = steerer();
        let saved = Moment {
            seconds: TODAY + 3_600,
            nanoseconds: 250,
        };
        assert_eq!(
            steerer.answer(Request::Raise { to: saved }),
            Reply::Applied(saved)
        );
        assert_eq!(steerer.kernel().wall, saved.nanoseconds_since_1970());
        assert_eq!(steerer.raised(), Some(3_600 * NANOSECONDS + 250));
        assert_eq!(steerer.kernel().leap, Some(Leap::Unsynchronised));
        // Once a boot: a second raise is refused, however far behind.
        assert_eq!(
            steerer.answer(Request::Raise {
                to: Moment {
                    seconds: TODAY + 7_200,
                    nanoseconds: 0,
                },
            }),
            Reply::Refused(Refusal::AlreadyRaised)
        );
        assert_eq!(steerer.kernel().wall, saved.nanoseconds_since_1970());
        assert!(Refusal::AlreadyRaised.to_string().contains("once"));
        // Not the boot's step: one after it is made, back as well as
        // forward, and sets the clock.
        assert_eq!(
            steerer.answer(Request::Step(-1_800 * NANOSECONDS)),
            Reply::Applied(Moment {
                seconds: TODAY + 1_800,
                nanoseconds: 250,
            })
        );
        assert_eq!(
            steerer.answer(Request::Step(2 * NANOSECONDS)),
            Reply::Refused(Refusal::AlreadySet)
        );
        assert_eq!(steerer.raised(), Some(3_600 * NANOSECONDS + 250));
    }

    /// Verifies: REQ-TIME-72, REQ-TIME-185. Technique: boundary, decision-table. Oracle: specification.
    #[test]
    fn a_raise_is_refused_backward_too_small_outside_the_dates_or_once_set() {
        let raise = |seconds| Request::Raise {
            to: Moment {
                seconds,
                nanoseconds: 0,
            },
        };
        // The clock ahead of the time saved, or at it: never moved back.
        let mut ahead = steerer();
        for seconds in [TODAY - 3_600, TODAY] {
            assert_eq!(
                ahead.answer(raise(seconds)),
                Reply::Refused(Refusal::NotBehind)
            );
        }
        assert!(Refusal::NotBehind.to_string().contains("forward alone"));
        // Behind by less than a second: left to the first step.
        assert_eq!(
            ahead.answer(Request::Raise {
                to: Moment {
                    seconds: TODAY,
                    nanoseconds: 999_999_999,
                },
            }),
            Reply::Refused(Refusal::TooSmall)
        );
        // Past the horizon, or before the image's date with the clock
        // further back still.
        assert_eq!(
            ahead.answer(raise(HORIZON + 1)),
            Reply::Refused(Refusal::PastTheHorizon)
        );
        let mut early = Steerer::new(Model::default(), bounds());
        assert_eq!(
            early.answer(raise(EPOCH - 1)),
            Reply::Refused(Refusal::BeforeTheFloor)
        );
        // None of them counts as the boot's raise, nor moved the clock.
        assert_eq!(ahead.raised(), None);
        assert_eq!(ahead.kernel().wall, TODAY * NANOSECONDS);
        assert!(matches!(ahead.answer(raise(HORIZON)), Reply::Applied(_)));
        // To the image's date itself, from 1970: made.
        assert!(matches!(early.answer(raise(EPOCH)), Reply::Applied(_)));
        // A clock set -- stepped, marked synchronised, or found marked so
        // by a steerer started again -- is never raised.
        let mut stepped = steerer();
        assert!(matches!(
            stepped.answer(Request::Step(2 * NANOSECONDS)),
            Reply::Applied(_)
        ));
        let mut marked = steerer();
        assert!(matches!(
            marked.answer(Request::Leap(Leap::None)),
            Reply::Applied(_)
        ));
        let mut found = steerer();
        found.kernel.leap = Some(Leap::None);
        for steerer in [&mut stepped, &mut marked, &mut found] {
            assert_eq!(
                steerer.answer(raise(TODAY + 3_600)),
                Reply::Refused(Refusal::AlreadySet)
            );
            assert_eq!(steerer.raised(), None);
        }
        // A raise the kernel refuses is none.
        let mut refused = steerer();
        refused.kernel.refuse = Some(1);
        assert_eq!(
            refused.answer(raise(TODAY + 3_600)),
            Reply::Refused(Refusal::Kernel(1))
        );
        assert_eq!(refused.raised(), None);
    }

    /// Verifies: REQ-TIME-27. Technique: boundary. Oracle: specification.
    #[test]
    fn the_image_s_dates_hold_a_moment_at_either_end_and_nothing_beyond() {
        let bounds = bounds();
        let at = |seconds, nanoseconds| Moment {
            seconds,
            nanoseconds,
        };
        assert_eq!(bounds.hold(at(EPOCH, 0)), Ok(()));
        assert_eq!(bounds.hold(at(HORIZON, 0)), Ok(()));
        // The value inside either end, a nanosecond from it.
        assert_eq!(bounds.hold(at(EPOCH, 1)), Ok(()));
        assert_eq!(bounds.hold(at(HORIZON - 1, 999_999_999)), Ok(()));
        assert_eq!(
            bounds.hold(at(EPOCH - 1, 999_999_999)),
            Err(Refusal::BeforeTheFloor)
        );
        assert_eq!(bounds.hold(at(HORIZON, 1)), Err(Refusal::PastTheHorizon));
    }

    /// Verifies: REQ-TIME-29. Technique: boundary. Oracle: specification.
    #[test]
    fn a_frequency_is_made_up_to_the_kernel_s_bound_exactly_and_refused_past_it() {
        // Each sign's bound of 500 parts per million: the double below it
        // and the bound itself made, the double above it refused.
        let below = f64::from_bits(MOST_FREQUENCY.to_bits() - 1);
        let above = f64::from_bits(MOST_FREQUENCY.to_bits() + 1);
        for sign in [1.0, -1.0] {
            for fraction in [below, MOST_FREQUENCY] {
                let mut steerer = steerer();
                assert!(
                    matches!(
                        steerer.answer(Request::Frequency(sign * fraction)),
                        Reply::Applied(_)
                    ),
                    "{}",
                    sign * fraction
                );
                assert_eq!(
                    steerer.kernel().frequency.to_bits(),
                    (sign * fraction).to_bits()
                );
            }
            let mut steerer = steerer();
            assert_eq!(
                steerer.answer(Request::Frequency(sign * above)),
                Reply::Refused(Refusal::TooFast)
            );
            assert!(steerer.kernel().frequency.abs() < f64::EPSILON);
        }
    }

    /// Verifies: REQ-TIME-29. Technique: boundary. Oracle: specification.
    #[test]
    fn a_leap_second_is_told_from_the_last_day_s_first_second_to_its_last() {
        // Moments of UTC worked out by hand, as seconds since 1970: the
        // second before a month's last day, its first and its last second,
        // and the first of the month after; and February of a leap year,
        // 2028, whose last day is the 29th.
        for (moment, told) in [
            (1_798_675_199, false), // 2026-12-30 23:59:59
            (1_798_675_200, true),  // 2026-12-31 00:00:00
            (1_798_761_599, true),  // 2026-12-31 23:59:59
            (1_798_761_600, false), // 2027-01-01 00:00:00
            (1_835_352_000, false), // 2028-02-28 12:00:00
            (1_835_395_200, true),  // 2028-02-29 00:00:00
        ] {
            for leap in [Leap::Insert, Leap::Delete] {
                let mut steerer = steerer();
                steerer.kernel.wall = moment * NANOSECONDS;
                let reply = steerer.answer(Request::Leap(leap));
                if told {
                    assert!(matches!(reply, Reply::Applied(_)), "{moment}: {reply:?}");
                    assert_eq!(steerer.kernel().leap, Some(leap));
                } else {
                    assert_eq!(reply, Reply::Refused(Refusal::NotTheLastDay), "{moment}");
                    assert_eq!(steerer.kernel().leap, None);
                }
            }
        }
    }

    /// Verifies: REQ-TIME-72, REQ-TIME-185. Technique: boundary. Oracle: specification.
    #[test]
    fn a_raise_of_a_second_is_made_and_one_a_nanosecond_short_of_it_is_not() {
        // The clock behind the time saved by a nanosecond less than a
        // second, by a second exactly, and by a nanosecond more.
        let to =
            |nanoseconds: i64| Moment::of_nanoseconds_since_1970(TODAY * NANOSECONDS + nanoseconds);
        let mut short = steerer();
        assert_eq!(
            short.answer(Request::Raise {
                to: to(SMALLEST_RAISE - 1)
            }),
            Reply::Refused(Refusal::TooSmall)
        );
        assert_eq!(short.raised(), None);
        for by in [SMALLEST_RAISE, SMALLEST_RAISE + 1] {
            let mut steerer = steerer();
            assert_eq!(
                steerer.answer(Request::Raise { to: to(by) }),
                Reply::Applied(to(by))
            );
            assert_eq!(steerer.raised(), Some(by));
            assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS + by);
        }
    }

    /// Verifies: REQ-TIME-27. Technique: decision-table. Oracle: specification.
    ///
    /// Conditions of a move of a clock not set yet since the boot: B, it
    /// lands before the image's date; H, it lands after the image's horizon;
    /// K, the move is a step or the boot's raise (a step of the kernel's to
    /// the time saved); S, the clock stands before the date (a dead
    /// battery's 1970), within the dates, or past the horizon as it is
    /// asked. Outcomes: made, landing where asked; refused `BeforeTheFloor`
    /// or `PastTheHorizon`, the clock unmoved.
    ///
    /// | row | K     | S      | B | H | outcome        |
    /// |   1 | step  | within | F | F | made           |
    /// |   2 | step  | within | T | F | `BeforeTheFloor` |
    /// |   3 | step  | within | F | T | `PastTheHorizon` |
    /// |   4 | step  | before | F | F | made           |
    /// |   5 | step  | before | T | F | `BeforeTheFloor` |
    /// |   6 | step  | past   | F | F | made           |
    /// |   7 | step  | past   | F | T | `PastTheHorizon` |
    /// |   8 | raise | before | F | F | made           |
    /// |   9 | raise | before | T | F | `BeforeTheFloor` |
    /// |  10 | raise | within | F | F | made           |
    /// |  11 | raise | within | F | T | `PastTheHorizon` |
    ///
    /// MC/DC: B decides alone by rows 1 and 2, 4 and 5 (a step forward from
    /// 1970 that falls short of the date), 8 and 9; H by rows 1 and 3, 6 and
    /// 7 (a step back from past the horizon that falls short of it), 10 and
    /// 11. B and H are never both true: the date lies before the horizon.
    /// S and K decide nothing alone -- rows 1, 4, 6, 8 and 10 are all made,
    /// rows 2, 5 and 9 all refused alike, a step forward (5) as a step back
    /// (2) -- as the row asks: where the move lands decides, not where the
    /// clock stood nor which way it moved.
    #[test]
    fn a_move_of_the_clock_is_made_or_refused_by_where_it_lands_alone() {
        #[derive(Debug, Clone, Copy)]
        enum Kind {
            Step,
            Raise,
        }
        let before = 0;
        let within = TODAY;
        let past = HORIZON + 86_400;
        for (row, kind, from, to, refused) in [
            (1, Kind::Step, within, TODAY + 3_600, None),
            (
                2,
                Kind::Step,
                within,
                EPOCH - 1,
                Some(Refusal::BeforeTheFloor),
            ),
            (
                3,
                Kind::Step,
                within,
                HORIZON + 1,
                Some(Refusal::PastTheHorizon),
            ),
            (4, Kind::Step, before, TODAY, None),
            (
                5,
                Kind::Step,
                before,
                EPOCH - 1,
                Some(Refusal::BeforeTheFloor),
            ),
            (6, Kind::Step, past, TODAY, None),
            (
                7,
                Kind::Step,
                past,
                HORIZON + 1,
                Some(Refusal::PastTheHorizon),
            ),
            (8, Kind::Raise, before, TODAY, None),
            (
                9,
                Kind::Raise,
                before,
                EPOCH - 1,
                Some(Refusal::BeforeTheFloor),
            ),
            (10, Kind::Raise, within, TODAY + 3_600, None),
            (
                11,
                Kind::Raise,
                within,
                HORIZON + 1,
                Some(Refusal::PastTheHorizon),
            ),
        ] {
            let mut steerer = Steerer::new(
                Model {
                    wall: from * NANOSECONDS,
                    ..Model::default()
                },
                bounds(),
            );
            let request = match kind {
                Kind::Step => Request::Step((to - from) * NANOSECONDS),
                Kind::Raise => Request::Raise {
                    to: Moment {
                        seconds: to,
                        nanoseconds: 0,
                    },
                },
            };
            let reply = steerer.answer(request);
            match refused {
                None => {
                    assert_eq!(
                        reply,
                        Reply::Applied(Moment {
                            seconds: to,
                            nanoseconds: 0
                        }),
                        "row {row}: {kind:?}"
                    );
                    assert_eq!(steerer.kernel().wall, to * NANOSECONDS, "row {row}");
                }
                Some(refusal) => {
                    assert_eq!(reply, Reply::Refused(refusal), "row {row}: {kind:?}");
                    assert_eq!(steerer.kernel().wall, from * NANOSECONDS, "row {row}");
                }
            }
        }
    }

    /// Any number that is no finite one: either infinity, and NaN of either
    /// sign and any payload -- the patterns of an `f64` whose exponent's
    /// bits are all set, its fraction's nought (an infinity) or any other
    /// (a NaN, its lowest bit set here so that it is never nought).
    fn no_finite_number() -> impl Strategy<Value = f64> {
        prop_oneof![
            Just(f64::INFINITY),
            Just(f64::NEG_INFINITY),
            proptest::num::u64::ANY.prop_map(|bits| f64::from_bits(bits | 0x7FF0_0000_0000_0001)),
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-187. Technique: property. Oracle: specification, invariant.
        ///
        /// Property: a frequency correction that is no finite number -- a
        /// NaN of either sign and any payload, or either infinity -- is
        /// refused, whether it is the first request or follows a correction
        /// made (any finite one within the kernel's bound), and the kernel
        /// keeps the correction it had; read off the socket's bytes it is
        /// the same number, bit for bit, and refused alike.
        #[test]
        fn a_frequency_that_is_no_finite_number_never_reaches_the_kernel(
            fraction in no_finite_number(),
            made in atomos_testkit::floats::within(-MOST_FREQUENCY..=MOST_FREQUENCY),
        ) {
            prop_assert!(!fraction.is_finite());
            let mut first = steerer();
            prop_assert_eq!(
                first.answer(Request::Frequency(fraction)),
                Reply::Refused(Refusal::TooFast)
            );
            prop_assert_eq!(first.kernel().frequency.to_bits(), 0.0_f64.to_bits());
            let mut after = steerer();
            prop_assert!(matches!(
                after.answer(Request::Frequency(made)),
                Reply::Applied(_)
            ));
            let read = Request::read(&Request::Frequency(fraction).written());
            prop_assert!(
                matches!(read, Ok(Request::Frequency(bits)) if bits.to_bits() == fraction.to_bits()),
                "{read:?}"
            );
            let reply = read.map(|request| after.answer(request));
            prop_assert_eq!(reply, Ok(Reply::Refused(Refusal::TooFast)));
            prop_assert_eq!(after.kernel().frequency.to_bits(), made.to_bits());
        }
    }

    /// Verifies: REQ-TIME-29. Technique: partition, fault-injection. Oracle: specification.
    #[test]
    fn a_leap_second_is_told_the_kernel_on_a_month_s_last_day_alone() {
        // TODAY is 2026-12-20: neither second may be told the kernel.
        let mut today = steerer();
        for leap in [Leap::Insert, Leap::Delete] {
            assert_eq!(
                today.answer(Request::Leap(leap)),
                Reply::Refused(Refusal::NotTheLastDay)
            );
        }
        assert_eq!(today.kernel().leap, None);
        assert!(Refusal::NotTheLastDay.to_string().contains("last"));
        // No leap, or none known, is told on any day.
        for leap in [Leap::None, Leap::Unsynchronised] {
            assert!(matches!(
                today.answer(Request::Leap(leap)),
                Reply::Applied(_)
            ));
            assert_eq!(today.kernel().leap, Some(leap));
        }
        // 2026-12-31 at noon: both are.
        let mut last_day = steerer();
        last_day.kernel.wall = (TODAY + 11 * 86_400 + 43_200) * NANOSECONDS;
        for leap in [Leap::Insert, Leap::Delete] {
            assert!(matches!(
                last_day.answer(Request::Leap(leap)),
                Reply::Applied(_)
            ));
            assert_eq!(last_day.kernel().leap, Some(leap));
        }
        // A clock it cannot read tells no leap second at all.
        last_day.kernel.refuse_reading = Some(5);
        assert_eq!(
            last_day.answer(Request::Leap(Leap::Insert)),
            Reply::Refused(Refusal::Kernel(5))
        );
    }

    /// Verifies: REQ-TIME-246. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_change_made_is_answered_as_made_though_the_clock_cannot_be_read_after_it() {
        let mut steerer = steerer();
        steerer.kernel.unreadable_after_change = true;
        assert_eq!(
            steerer.answer(Request::Step(-2 * NANOSECONDS)),
            Reply::Applied(Moment {
                seconds: TODAY - 2,
                nanoseconds: 0
            })
        );
        assert_eq!(steerer.kernel().wall, (TODAY - 2) * NANOSECONDS);
        // And a moment between seconds comes back whole.
        assert_eq!(
            Moment::of_nanoseconds_since_1970(-1),
            Moment {
                seconds: -1,
                nanoseconds: 999_999_999
            }
        );
    }

    /// Verifies: REQ-TIME-163. Technique: boundary. Oracle: specification.
    #[test]
    fn the_most_error_is_rounded_up_to_the_kernel_s_microseconds() {
        let mut steerer = steerer();
        assert!(matches!(
            steerer.answer(Request::Errors {
                estimated: 1,
                maximum: 1
            }),
            Reply::Applied(_)
        ));
        assert_eq!(steerer.kernel().errors, (0, 1));
    }

    /// Verifies: REQ-TIME-27. Technique: boundary. Oracle: specification.
    #[test]
    fn a_step_lands_no_later_than_the_image_s_horizon() {
        let mut steerer = steerer();
        let to_the_horizon = (HORIZON - TODAY) * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Step(to_the_horizon + NANOSECONDS)),
            Reply::Refused(Refusal::PastTheHorizon)
        );
        assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS);
        assert!(Refusal::PastTheHorizon.to_string().contains("horizon"));
        // To the horizon itself, as the first step since the boot: made.
        assert!(matches!(
            steerer.answer(Request::Step(to_the_horizon)),
            Reply::Applied(_)
        ));
        assert_eq!(steerer.kernel().wall, HORIZON * NANOSECONDS);
    }

    /// Verifies: REQ-TIME-28. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_clock_marked_synchronised_without_a_step_is_already_set() {
        // A machine whose clock was right at boot is slewed, never stepped,
        // and marked synchronised: from then on it is never stepped, as
        // after a step.
        let year = 365 * 86_400 * NANOSECONDS;
        for leap in [Leap::None, Leap::Insert, Leap::Delete] {
            let mut slewed = steerer();
            // A month's last day, so that a leap second is told.
            slewed.kernel.wall = 1_798_675_200 * NANOSECONDS;
            assert!(matches!(
                slewed.answer(Request::Leap(leap)),
                Reply::Applied(_)
            ));
            assert_eq!(
                slewed.answer(Request::Step(year)),
                Reply::Refused(Refusal::AlreadySet),
                "{leap:?}"
            );
        }
        // Unsynchronised is no mark that sets it.
        let mut unset = steerer();
        assert!(matches!(
            unset.answer(Request::Leap(Leap::Unsynchronised)),
            Reply::Applied(_)
        ));
        assert!(matches!(
            unset.answer(Request::Step(year)),
            Reply::Applied(_)
        ));
        // A mark the kernel refuses sets nothing.
        let mut refused = steerer();
        refused.kernel.refuse = Some(1);
        assert_eq!(
            refused.answer(Request::Leap(Leap::None)),
            Reply::Refused(Refusal::Kernel(1))
        );
        refused.kernel.refuse = None;
        assert!(matches!(
            refused.answer(Request::Step(year)),
            Reply::Applied(_)
        ));
    }

    /// Verifies: REQ-TIME-186, REQ-TIME-235. Technique: state-transition, fault-injection. Oracle: specification.
    #[test]
    fn a_steerer_started_again_reads_the_kernel_s_mark_before_its_first_request() {
        let year = 365 * 86_400 * NANOSECONDS;
        // A steerer started again over a clock the kernel holds marked
        // synchronised finds it set -- even where the first request it is
        // asked, as `synchronise` asks at its start, marks the clock
        // unsynchronised.
        let marked = || Model {
            wall: TODAY * NANOSECONDS,
            leap: Some(Leap::None),
            ..Model::default()
        };
        let mut again = Steerer::new(marked(), bounds());
        assert!(matches!(
            again.answer(Request::Leap(Leap::Unsynchronised)),
            Reply::Applied(_)
        ));
        assert_eq!(
            again.answer(Request::Step(year)),
            Reply::Refused(Refusal::AlreadySet)
        );
        // One started over a clock marked unsynchronised -- as the kernel
        // marks it on every step -- does not.
        let mut unmarked = Steerer::new(
            Model {
                wall: TODAY * NANOSECONDS,
                leap: Some(Leap::Unsynchronised),
                ..Model::default()
            },
            bounds(),
        );
        assert!(matches!(
            unmarked.answer(Request::Step(year)),
            Reply::Applied(_)
        ));
        assert_eq!(unmarked.kernel().leap, Some(Leap::Unsynchronised));
        // Where the kernel will not say whether it marks the clock, nothing
        // is made until it does.
        let mut unsaid = Steerer::new(
            Model {
                wall: TODAY * NANOSECONDS,
                unsaid: Some(1),
                ..Model::default()
            },
            bounds(),
        );
        for request in [Request::Step(year), Request::Leap(Leap::None)] {
            assert_eq!(unsaid.answer(request), Reply::Refused(Refusal::Kernel(1)));
        }
        unsaid.kernel.unsaid = None;
        assert_eq!(
            unsaid.answer(Request::Leap(Leap::None)),
            Reply::Applied(Moment {
                seconds: TODAY,
                nanoseconds: 0
            })
        );
    }

    /// Verifies: REQ-TIME-27, REQ-TIME-137. Technique: scenario. Oracle: specification.
    #[test]
    fn a_dead_battery_s_clock_is_stepped_from_1970_to_the_present_at_once() {
        // The clock at 1970, the image 400 days old: the first step since
        // the boot lands today, after the image's date and before its
        // horizon, however far it goes.
        let image = TODAY - 400 * 86_400;
        let mut steerer = Steerer::new(Model::default(), Bounds::of_the_image(image));
        assert_eq!(
            steerer.answer(Request::Step(TODAY * NANOSECONDS)),
            Reply::Applied(Moment {
                seconds: TODAY,
                nanoseconds: 0
            })
        );
        // And an image older than its support cannot be brought to today.
        let mut unsupported = Steerer::new(
            Model::default(),
            Bounds::of_the_image(TODAY - super::IMAGE_LIFETIME - 1),
        );
        assert_eq!(
            unsupported.answer(Request::Step(TODAY * NANOSECONDS)),
            Reply::Refused(Refusal::PastTheHorizon)
        );
    }

    /// A record of the time the machine vouches for, as a model: what was
    /// written into it, every write it was asked for, and whether it
    /// refuses them -- shared with the test, which reads it after the
    /// steerer took it.
    #[derive(Debug, Clone, Default)]
    pub(super) struct Kept(pub(super) std::sync::Arc<std::sync::Mutex<Writes>>);

    #[derive(Debug, Default)]
    pub(super) struct Writes {
        pub(super) written: Vec<u64>,
        pub(super) asked: usize,
        refuse: bool,
    }

    impl Anchor for Kept {
        fn read(&mut self) -> Result<Option<u64>, atomos_tpm::Error> {
            Ok(self.0.lock().expect("the record").written.last().copied())
        }

        fn write(&mut self, count: u64) -> Result<(), atomos_tpm::Error> {
            let mut writes = self.0.lock().expect("the record");
            writes.asked += 1;
            if writes.refuse {
                return Err(atomos_tpm::Error::Tpm(
                    atomos_cryptography::tpm::Error::Refused {
                        command: "TPM2_NV_Write",
                        answer: "TPM_RC_NV_RATE".to_owned(),
                    },
                ));
            }
            writes.written.push(count);
            Ok(())
        }
    }

    pub(super) const DAY: i64 = crate::vouched::KEPT_EVERY;
    pub(super) const HOUR: i64 = crate::vouched::HELD;

    /// [`steerer`]'s, keeping the time in `kept`, which holds `held`.
    pub(super) fn keeping(kept: &Kept, held: Option<i64>) -> Steerer<Model> {
        kept.0.lock().expect("the record").written =
            held.map(i64::cast_unsigned).into_iter().collect();
        let mut anchor = kept.clone();
        let judged = crate::vouched::judged(anchor.read(), bounds());
        steerer().keeping(Box::new(anchor), &judged)
    }

    /// Verifies: REQ-TIME-269. Technique: boundary, decision-table -- a
    /// time vouched for a day before today, none, and one before the
    /// image's date. Oracle: specification (decision 0207, *The floor the
    /// machine vouches for*).
    #[test]
    fn no_step_or_raise_lands_before_the_time_the_machine_vouches_for() {
        // Kept a day before today, a year after the image's date: a server
        // whose certificate ended between the two -- a key retired after
        // the image was built -- cannot wind the clock back past it.
        let vouched = TODAY - DAY;
        let kept = Kept::default();
        let mut steerer = keeping(&kept, Some(vouched));
        assert_eq!(steerer.floor(), (vouched, true));
        assert_eq!(
            steerer.answer(Request::Floor),
            Reply::Applied(Moment::whole(vouched))
        );
        let back = (vouched - TODAY - 1) * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Step(back)),
            Reply::Refused(Refusal::BeforeTheFloor)
        );
        assert_eq!(
            steerer.answer(Request::Raise {
                to: Moment::whole(vouched - 1)
            }),
            Reply::Refused(Refusal::BeforeTheFloor)
        );
        assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS);
        // To the time itself is allowed.
        assert_eq!(
            steerer.answer(Request::Step((vouched - TODAY) * NANOSECONDS)),
            Reply::Applied(Moment::whole(vouched))
        );
        // The breaker: nothing vouched for, the image's date alone bounds
        // it, and the same step lands.
        let mut unkept = keeping(&Kept::default(), None);
        assert_eq!(unkept.floor(), (EPOCH, false));
        assert_eq!(
            unkept.answer(Request::Floor),
            Reply::Applied(Moment::whole(EPOCH))
        );
        assert_eq!(
            unkept.answer(Request::Step(back)),
            Reply::Applied(Moment::whole(vouched - 1))
        );
        // A time vouched for before the image's date raises nothing.
        assert_eq!(bounds().vouched(Some(EPOCH - 1)), bounds());
        assert_eq!(bounds().vouched(None), bounds());
        assert_eq!(
            keeping(&Kept::default(), Some(EPOCH - 1)).floor(),
            (EPOCH, false)
        );
    }

    /// Verifies: REQ-TIME-267. Technique: state-transition. Oracle:
    /// specification: the time is kept only once the clock is set and the
    /// kernel marks it synchronised, the steerer's hold passed, the
    /// clock's own reading, and again a day after the last at the
    /// earliest.
    #[test]
    fn the_time_is_kept_once_the_clock_is_set_and_marked_and_a_day_after_the_last() {
        let kept = Kept::default();
        let mut steerer = keeping(&kept, None);
        // Not set yet.
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Refused(Refusal::NotSet)
        );
        // Stepped, so set; but a step marks the clock unsynchronised until
        // the quorum's word marks it synchronised.
        assert!(matches!(
            steerer.answer(Request::Step(5 * NANOSECONDS)),
            Reply::Applied(_)
        ));
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Refused(Refusal::NotSet)
        );
        assert!(matches!(
            steerer.answer(Request::Leap(Leap::None)),
            Reply::Applied(_)
        ));
        // Marked, but the steerer's own hold has not passed: an hour of the
        // boot's time since the step, a second short of it.
        steerer.kernel.boot += (HOUR - 1) * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Refused(Refusal::Unheld)
        );
        steerer.kernel.boot += NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Applied(Moment::whole(TODAY + 5))
        );
        // Within the day, not again; a day after, again.
        steerer.kernel.wall += (DAY - 1) * NANOSECONDS;
        steerer.kernel.boot += (DAY - 1) * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Refused(Refusal::NotDue)
        );
        steerer.kernel.wall += NANOSECONDS;
        steerer.kernel.boot += NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Applied(Moment::whole(TODAY + 5 + DAY))
        );
        let writes = kept.0.lock().expect("the record");
        assert_eq!(
            writes.written,
            [TODAY + 5, TODAY + 5 + DAY].map(i64::cast_unsigned)
        );
        assert_eq!(writes.asked, 2);
        drop(writes);
        assert!(steerer.unkept().is_none());
    }

    /// Verifies: REQ-TIME-267. Technique: fault-injection. Oracle:
    /// specification: a time the TPM does not keep is refused with its
    /// cause kept to be said, and tried again a day later, not at every
    /// asking.
    #[test]
    fn a_time_the_tpm_does_not_keep_is_tried_again_a_day_later() {
        let kept = Kept::default();
        let mut steerer = keeping(&kept, None);
        steerer.kernel.leap = Some(Leap::None);
        kept.0.lock().expect("the record").refuse = true;
        // The steerer's first request begins its hold; an hour on, held.
        assert_eq!(
            steerer.answer(Request::Floor),
            Reply::Applied(Moment::whole(EPOCH))
        );
        steerer.kernel.boot += HOUR * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Refused(Refusal::Unkept)
        );
        assert_eq!(
            steerer.unkept().map(ToString::to_string).as_deref(),
            Some("the TPM refused TPM2_NV_Write: TPM_RC_NV_RATE")
        );
        kept.0.lock().expect("the record").refuse = false;
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Refused(Refusal::NotDue)
        );
        assert_eq!(kept.0.lock().expect("the record").asked, 1);
        steerer.kernel.wall += DAY * NANOSECONDS;
        steerer.kernel.boot += DAY * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Vouch),
            Reply::Applied(Moment::whole(TODAY + DAY))
        );
        assert!(steerer.unkept().is_none());
        assert_eq!(
            kept.0.lock().expect("the record").written,
            [(TODAY + DAY).cast_unsigned()]
        );
    }

    /// Verifies: REQ-TIME-266, REQ-TIME-267. Technique: partition -- a
    /// record not read at the start, none given, a clock found set past
    /// the horizon and one before the floor. Oracle: specification: what
    /// was not read is never written, and no time outside the bounds is
    /// kept.
    #[test]
    fn no_time_is_kept_unread_or_outside_the_bounds() {
        let kept = Kept::default();
        let unread = crate::vouched::judged(Err(atomos_tpm::Error::Missing(INDEX)), bounds());
        for mut steerer in [
            steerer().keeping(Box::new(kept.clone()), &unread),
            steerer(),
        ] {
            steerer.kernel.leap = Some(Leap::None);
            assert_eq!(
                steerer.answer(Request::Vouch),
                Reply::Refused(Refusal::Unanchored)
            );
            assert_eq!(steerer.floor(), (EPOCH, false));
        }
        assert_eq!(kept.0.lock().expect("the record").asked, 0);
        for (wall, refusal) in [
            (HORIZON + 1, Refusal::PastTheHorizon),
            (TODAY - 2 * DAY, Refusal::BeforeTheFloor),
        ] {
            let mut steerer = keeping(&kept, Some(TODAY - DAY));
            steerer.kernel.leap = Some(Leap::None);
            steerer.kernel.wall = wall * NANOSECONDS;
            assert_eq!(
                steerer.answer(Request::Vouch),
                Reply::Refused(refusal),
                "{wall}"
            );
        }
        assert_eq!(kept.0.lock().expect("the record").asked, 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TIME-267, REQ-TIME-269. Technique: property.
        /// Oracle: relation: over any sequence of requests and of days
        /// passing, the clock never lands before the time vouched for, and
        /// a time is kept only of a clock set and marked synchronised,
        /// within the bounds, a day after the last at the earliest.
        #[test]
        fn no_sequence_of_requests_keeps_a_time_out_of_turn_or_lands_below_the_floor(
            marked in proptest::bool::ANY,
            vouched in proptest::option::of(EPOCH - DAY..TODAY),
            requests in proptest::collection::vec((request(), 0_i64..3 * DAY), 0..40),
        ) {
            let kept = Kept::default();
            let mut steerer = keeping(&kept, vouched);
            let floor = vouched.map_or(EPOCH, |vouched| vouched.max(EPOCH));
            steerer.kernel.leap = marked.then_some(Leap::None);
            for (request, passed) in requests {
                let before = steerer.kernel().wall;
                let asked = kept.0.lock().expect("the record").asked;
                let reply = steerer.answer(request);
                let after = steerer.kernel().wall;
                if after < before {
                    prop_assert!(after >= floor * NANOSECONDS);
                }
                let writes = kept.0.lock().expect("the record");
                if writes.asked > asked {
                    prop_assert_eq!(request, Request::Vouch);
                    prop_assert!(matches!(steerer.kernel().leap, Some(Leap::None | Leap::Insert | Leap::Delete)));
                    let count = writes.written.last().copied().unwrap_or(0).cast_signed();
                    prop_assert_eq!(reply, Reply::Applied(Moment::whole(count)));
                    prop_assert!((floor..=HORIZON).contains(&count));
                    let previous = writes.written.iter().rev().nth(1).copied();
                    prop_assert!(previous.is_none_or(|last| count - last.cast_signed() >= DAY));
                }
                drop(writes);
                steerer.kernel.wall = steerer.kernel.wall.saturating_add(passed * NANOSECONDS);
                steerer.kernel.boot = steerer.kernel.boot.saturating_add(passed * NANOSECONDS);
            }
        }
    }
}
