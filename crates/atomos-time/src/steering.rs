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
//! - **never before the image's date** (Q-244): no step lands earlier, so
//!   no certificate, signature or minimum version is judged by a clock
//!   wound back past the day the image was built;
//! - **no step under a second** ([`SMALLEST_STEP`]): less is slewed, by
//!   the frequency, as every step the controller asks for is over a second
//!   (decision 0207);
//! - **never past the image's horizon** ([`IMAGE_LIFETIME`] after its
//!   date): no step lands after the longest an image's Debian release is
//!   supported -- a clock pushed decades ahead would expire every
//!   certificate and every signature's date at once;
//! - **bounded steps of a clock already set** ([`MOST_LATER_STEPS`]): until
//!   the clock is stepped or marked synchronised after the machine booted,
//!   a step may be of any size within the dates above; after that, the
//!   steps together move it by no more than their allowance -- 1000
//!   seconds, the time the machine was suspended since, and what the
//!   frequency could have slewed since ([`REGAINED_ONE_IN`]);
//! - **one step a minute at most** ([`STEP_SPACING`], on the boot clock):
//!   a step answers a clock found far off -- at boot, after a virtual
//!   machine was paused or moved -- and the controller needs several
//!   samples after one before it can find another;
//! - **the frequency within the kernel's own bound**, 500 parts per million
//!   ([`MOST_FREQUENCY`]), which slews at most half a millisecond a second;
//! - **error estimates that are no negative time**;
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

/// Where the steerer listens, a `SOCK_SEQPACKET` socket systemd makes,
/// owned by the synchronising process's account and open to it alone.
pub const SOCKET: &str = "/run/atomos-time/steer";

/// The smallest step the steerer takes, in nanoseconds: a second. Less is
/// slewed.
pub const SMALLEST_STEP: i64 = 1_000_000_000;

/// How long after one step the next may come, in nanoseconds of the boot
/// clock: a minute.
pub const STEP_SPACING: i64 = 60_000_000_000;

/// How long after its date an image may run, in seconds: 1827 days, the
/// longest five years are (two leap days among them) -- the longest a
/// Debian release is supported after it is released, three years of
/// security support and two of LTS (wiki.debian.org/LTS; decision 0044).
/// Every image is built on a release it supports, so none is supported
/// past this after its own date.
pub const IMAGE_LIFETIME: i64 = 1_827 * 86_400;

/// What the steps of a clock already set may move it by, together, in
/// nanoseconds, beside the time the machine was suspended since and what
/// [`REGAINED_ONE_IN`] adds: 1000 seconds, RFC 5905's panic threshold
/// (`PANICT`, appendix A.1.1), past which its reference implementation
/// gives up rather than step a clock it has set. A clock is set once a
/// step was made, or once it is marked synchronised, since the machine
/// booted: the step before may be of any size within the image's dates --
/// it sets a clock that may have been anywhere, a dead battery -- and
/// after it the clock is kept, and corrections larger than this are no
/// drift but a meddling. A suspend needs no free step: the kernel moves
/// the wall clock on by the time it measures asleep, and where it measures
/// none, no resume could be seen either; what it measures is allowed
/// besides, so that a clock its sleep left off is still set right.
pub const MOST_LATER_STEPS: i64 = 1_000 * NANOSECONDS;

/// How much of the boot clock's time since a clock was set allows a
/// nanosecond more of steps: one in 2000 -- [`MOST_FREQUENCY`], what a
/// frequency correction may slew the clock by anyway, so that the
/// allowance grows no faster than the synchronising process could move
/// the clock without a step, and steps that keep a clock right month after
/// month never spend it.
pub const REGAINED_ONE_IN: i64 = 2_000;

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

/// Why the steerer did not do what it was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A step that would land before the image's date.
    #[error("a step to before the image's date, which no clock is set to")]
    BeforeTheEpoch,
    /// A step under [`SMALLEST_STEP`].
    #[error("a step under a second, which is slewed instead")]
    TooSmall,
    /// A step sooner than [`STEP_SPACING`] after the last.
    #[error("a step within a minute of the last")]
    TooSoon,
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
    /// A step of a clock already set that would take the steps since it
    /// was set over their allowance: [`MOST_LATER_STEPS`], the time
    /// suspended since, and one in [`REGAINED_ONE_IN`] of the time since.
    #[error(
        "a step that takes the steps of a clock already set over {} seconds, the time \
         suspended since and one in {} of the time since",
        MOST_LATER_STEPS / NANOSECONDS,
        REGAINED_ONE_IN
    )]
    TooLarge,
}

impl Refusal {
    /// Its code on the socket.
    const fn code(self) -> (u8, i32) {
        match self {
            Self::BeforeTheEpoch => (1, 0),
            Self::TooSmall => (2, 0),
            Self::TooSoon => (3, 0),
            Self::TooFast => (4, 0),
            Self::Negative => (5, 0),
            Self::Malformed => (6, 0),
            Self::Kernel(errno) => (7, errno),
            Self::NotTheLastDay => (8, 0),
            Self::PastTheHorizon => (9, 0),
            Self::TooLarge => (10, 0),
        }
    }

    /// The refusal a code on the socket says.
    const fn of(code: u8, errno: i32) -> Option<Self> {
        Some(match code {
            1 => Self::BeforeTheEpoch,
            2 => Self::TooSmall,
            3 => Self::TooSoon,
            4 => Self::TooFast,
            5 => Self::Negative,
            6 => Self::Malformed,
            7 => Self::Kernel(errno),
            8 => Self::NotTheLastDay,
            9 => Self::PastTheHorizon,
            10 => Self::TooLarge,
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
    /// that is not nought, or a leap state that is none.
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
            let nanoseconds = u32::try_from(second)
                .ok()
                .filter(|nanoseconds| i64::from(*nanoseconds) < NANOSECONDS)
                .ok_or(Malformed::Padding)?;
            return Ok(Self::Applied(Moment {
                seconds: first,
                nanoseconds,
            }));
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

    /// The boot clock, now, in nanoseconds: what [`STEP_SPACING`] is
    /// counted on, which no step of the wall clock moves.
    ///
    /// # Errors
    ///
    /// The kernel's error number.
    fn since_boot(&mut self) -> Result<i64, i32>;

    /// Whether the kernel's clock is marked synchronised (`STA_UNSYNC`
    /// clear), as only the steerer marks it.
    ///
    /// # Errors
    ///
    /// The kernel's error number.
    fn marked_synchronised(&mut self) -> Result<bool, i32>;

    /// How long the machine has been suspended since it booted, in
    /// nanoseconds: the boot clock less the monotonic one, which stops
    /// while it is. A resume is this grown.
    ///
    /// # Errors
    ///
    /// The kernel's error number.
    fn suspended(&mut self) -> Result<i64, i32>;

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
    /// The image's date, in seconds since 1970: no step lands before it.
    pub epoch: i64,
    /// The image's horizon, in seconds since 1970: no step lands after it.
    pub horizon: i64,
}

impl Bounds {
    /// The bounds of an image of the date `epoch`: its date, and
    /// [`IMAGE_LIFETIME`] after it.
    #[must_use]
    pub const fn of_the_image(epoch: i64) -> Self {
        Self {
            epoch,
            horizon: epoch.saturating_add(IMAGE_LIFETIME),
        }
    }
}

/// The bound on the steps of a clock already set: since when, and how far
/// they have moved it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kept {
    /// The boot clock when the clock was set, in nanoseconds.
    boot: i64,
    /// The time suspended when the clock was set, in nanoseconds
    /// ([`Kernel::suspended`]).
    suspended: i64,
    /// What the steps since have moved the clock by, together, in
    /// nanoseconds.
    moved: u64,
}

impl Kept {
    /// A clock set where the boot clock reads `boot` and the time
    /// suspended is `suspended`, not stepped since.
    const fn set(boot: i64, suspended: i64) -> Self {
        Self {
            boot,
            suspended,
            moved: 0,
        }
    }

    /// What the steps since it was set may move the clock by, together,
    /// where the boot clock reads `boot` and the time suspended is
    /// `suspended`: [`MOST_LATER_STEPS`], the time suspended since, and one
    /// in [`REGAINED_ONE_IN`] of the time since.
    fn allowance(self, boot: i64, suspended: i64) -> u64 {
        let asleep = suspended.saturating_sub(self.suspended).max(0);
        let since = boot.saturating_sub(self.boot).max(0);
        MOST_LATER_STEPS
            .unsigned_abs()
            .saturating_add(asleep.unsigned_abs())
            .saturating_add((since / REGAINED_ONE_IN).unsigned_abs())
    }
}

/// The steerer: requests checked against [`Bounds`], then made of the
/// kernel.
#[derive(Debug)]
pub struct Steerer<K> {
    kernel: K,
    bounds: Bounds,
    /// The boot clock's time of the last step, in nanoseconds.
    last_step: Option<i64>,
    /// The bound on later steps, once the clock was set; none before.
    kept: Option<Kept>,
    /// Whether the kernel's mark was read, at the first request: a clock
    /// it marks synchronised then was set by a steerer before this one.
    looked: bool,
}

impl<K: Kernel> Steerer<K> {
    /// A steerer over `kernel`, holding requests to `bounds`, that has
    /// stepped nothing yet.
    pub const fn new(kernel: K, bounds: Bounds) -> Self {
        Self {
            kernel,
            bounds,
            last_step: None,
            kept: None,
            looked: false,
        }
    }

    /// The kernel it steers, for a test to read.
    pub const fn kernel(&self) -> &K {
        &self.kernel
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
        self.look()?;
        let mut moved = 0;
        // What the bound on later steps is once the change is made.
        let mut kept_after = self.kept;
        let mut stepped_at = None;
        let change = match request {
            Request::Frequency(fraction) => {
                if !fraction.is_finite() || fraction.abs() > MOST_FREQUENCY {
                    return Err(Refusal::TooFast);
                }
                Change::Frequency(fraction)
            }
            Request::Step(nanoseconds) => {
                let (boot, kept) = self.step_allowed(nanoseconds, before)?;
                stepped_at = Some(boot);
                kept_after = Some(kept);
                moved = nanoseconds;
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
                if leap != Leap::Unsynchronised && self.kept.is_none() {
                    let boot = self.kernel.since_boot().map_err(Refusal::Kernel)?;
                    let suspended = self.kernel.suspended().map_err(Refusal::Kernel)?;
                    kept_after = Some(Kept::set(boot, suspended));
                }
                Change::Status(leap)
            }
            Request::Release => Change::Release,
        };
        self.kernel.change(change).map_err(Refusal::Kernel)?;
        // A step made counts from the moment it was allowed, read before
        // it: no reading after it can lose it.
        self.last_step = stepped_at.or(self.last_step);
        self.kept = kept_after;
        Ok(Moment::of_nanoseconds_since_1970(
            before.nanoseconds_since_1970().saturating_add(moved),
        ))
    }

    /// The kernel's mark read, once, before any request changes it: where
    /// it marks the clock synchronised -- by a steerer before this one,
    /// started by hand, as its unit is never restarted (decision 0207) --
    /// the clock is set from now. Read before the first request is made,
    /// so that no `Leap(Unsynchronised)` clears the mark before it is seen;
    /// where the kernel will not say, every request is refused until it
    /// does.
    fn look(&mut self) -> Result<(), Refusal> {
        if self.looked {
            return Ok(());
        }
        if self.kernel.marked_synchronised().map_err(Refusal::Kernel)? {
            let boot = self.kernel.since_boot().map_err(Refusal::Kernel)?;
            let suspended = self.kernel.suspended().map_err(Refusal::Kernel)?;
            self.kept = Some(Kept::set(boot, suspended));
        }
        self.looked = true;
        Ok(())
    }

    /// Whether a step of `nanoseconds` from the moment `now` keeps to the
    /// bounds; the boot clock's time and the bound on later steps after it,
    /// where it does.
    fn step_allowed(&mut self, nanoseconds: i64, now: Moment) -> Result<(i64, Kept), Refusal> {
        if nanoseconds.unsigned_abs() < SMALLEST_STEP.unsigned_abs() {
            return Err(Refusal::TooSmall);
        }
        let boot = self.kernel.since_boot().map_err(Refusal::Kernel)?;
        if self
            .last_step
            .is_some_and(|last| boot.saturating_sub(last) < STEP_SPACING)
        {
            return Err(Refusal::TooSoon);
        }
        let suspended = self.kernel.suspended().map_err(Refusal::Kernel)?;
        let kept = match self.kept {
            // A clock already set: the steps since, together, bounded.
            Some(kept) => {
                let moved = kept.moved.saturating_add(nanoseconds.unsigned_abs());
                if moved > kept.allowance(boot, suspended) {
                    return Err(Refusal::TooLarge);
                }
                Kept { moved, ..kept }
            }
            // The step that sets it, of any size within the dates.
            None => Kept::set(boot, suspended),
        };
        let landing = now.nanoseconds_since_1970().saturating_add(nanoseconds);
        if landing < self.bounds.epoch.saturating_mul(NANOSECONDS) {
            return Err(Refusal::BeforeTheEpoch);
        }
        if landing > self.bounds.horizon.saturating_mul(NANOSECONDS) {
            return Err(Refusal::PastTheHorizon);
        }
        Ok((boot, kept))
    }
}

/// Whether `leap` may be told the kernel at `now`: a second is inserted or
/// deleted only at the end of a month's last day (ITU-R TF.460-6), and the
/// kernel takes one at the first midnight after it is told.
const fn leap_allowed(leap: Leap, now: Moment) -> Result<(), Refusal> {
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
        Bounds, Change, Kernel, Leap, MOST_FREQUENCY, MOST_LATER_STEPS, Malformed, Moment,
        NANOSECONDS, REGAINED_ONE_IN, Refusal, Reply, Request, STEP_SPACING, Steerer,
    };

    /// The kernel as a model: a wall clock in nanoseconds, a boot clock,
    /// and what was last set -- and a way to make it refuse.
    #[derive(Debug, Default)]
    struct Model {
        wall: i64,
        boot: i64,
        frequency: f64,
        errors: (i64, i64),
        leap: Option<Leap>,
        released: bool,
        refuse: Option<i32>,
        refuse_reading: Option<i32>,
        refuse_boot: Option<i32>,
        unreadable_after_change: bool,
        suspended: i64,
        unsaid: Option<i32>,
        unslept: Option<i32>,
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

        fn since_boot(&mut self) -> Result<i64, i32> {
            if let Some(errno) = self.refuse_boot {
                return Err(errno);
            }
            Ok(self.boot)
        }

        fn suspended(&mut self) -> Result<i64, i32> {
            if let Some(errno) = self.unslept {
                return Err(errno);
            }
            Ok(self.suspended)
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
    const EPOCH: i64 = 1_796_083_200;
    const HORIZON: i64 = 1_953_936_000;
    const TODAY: i64 = 1_797_724_800;

    fn bounds() -> Bounds {
        let bounds = Bounds::of_the_image(EPOCH);
        assert_eq!(bounds.horizon, HORIZON);
        bounds
    }

    fn steerer() -> Steerer<Model> {
        Steerer::new(
            Model {
                wall: TODAY * NANOSECONDS,
                boot: 5 * NANOSECONDS,
                ..Model::default()
            },
            bounds(),
        )
    }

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
        ] {
            assert_eq!(Request::read(&request.written()), Ok(request));
        }
        for reply in [
            Reply::Applied(Moment {
                seconds: TODAY,
                nanoseconds: 999_999_999,
            }),
            Reply::Refused(Refusal::BeforeTheEpoch),
            Reply::Refused(Refusal::TooSmall),
            Reply::Refused(Refusal::TooSoon),
            Reply::Refused(Refusal::TooFast),
            Reply::Refused(Refusal::Negative),
            Reply::Refused(Refusal::Malformed),
            Reply::Refused(Refusal::Kernel(1)),
            Reply::Refused(Refusal::NotTheLastDay),
            Reply::Refused(Refusal::PastTheHorizon),
            Reply::Refused(Refusal::TooLarge),
        ] {
            assert_eq!(Reply::read(&reply.written()), Ok(reply));
        }
    }

    #[test]
    fn bytes_that_are_no_message_are_refused_by_what_is_wrong() {
        assert_eq!(Request::read(&[0; 23]), Err(Malformed::Length(23)));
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
        ] {
            let mut bytes = request.written();
            bytes[23] = 1;
            assert_eq!(
                Request::read(&bytes),
                Err(Malformed::Padding),
                "{request:?}"
            );
        }
        let mut release = Request::Release.written();
        release[15] = 1;
        assert_eq!(Request::read(&release), Err(Malformed::Padding));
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
        let mut unknown = Reply::Refused(Refusal::TooSoon).written();
        unknown[0] = 11;
        assert_eq!(Reply::read(&unknown), Err(Malformed::Kind(11)));
        let mut errno = Reply::Refused(Refusal::TooSoon).written();
        errno[15] = 1;
        assert_eq!(Reply::read(&errno), Err(Malformed::Padding));
        let mut wide = Reply::Refused(Refusal::Kernel(1)).written();
        wide[8] = 1;
        assert_eq!(Reply::read(&wide), Err(Malformed::Padding));
        let mut second = Reply::Refused(Refusal::Kernel(1)).written();
        second[23] = 1;
        assert_eq!(Reply::read(&second), Err(Malformed::Padding));
    }

    #[test]
    fn a_step_to_before_the_image_s_date_is_refused() {
        let mut steerer = steerer();
        let back = (EPOCH - TODAY - 1) * NANOSECONDS;
        assert_eq!(
            steerer.answer(Request::Step(back)),
            Reply::Refused(Refusal::BeforeTheEpoch)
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

    #[test]
    fn a_step_under_a_second_is_left_to_the_slew() {
        let mut steerer = steerer();
        for nanoseconds in [0, 1, -1, NANOSECONDS - 1, -(NANOSECONDS - 1)] {
            assert_eq!(
                steerer.answer(Request::Step(nanoseconds)),
                Reply::Refused(Refusal::TooSmall)
            );
        }
        assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS);
    }

    #[test]
    fn a_second_step_waits_a_minute_on_the_boot_clock() {
        let mut steerer = steerer();
        assert!(matches!(
            steerer.answer(Request::Step(2 * NANOSECONDS)),
            Reply::Applied(_)
        ));
        steerer.kernel.boot += STEP_SPACING - 1;
        assert_eq!(
            steerer.answer(Request::Step(-2 * NANOSECONDS)),
            Reply::Refused(Refusal::TooSoon)
        );
        steerer.kernel.boot += 1;
        assert!(matches!(
            steerer.answer(Request::Step(-2 * NANOSECONDS)),
            Reply::Applied(_)
        ));
        assert_eq!(steerer.kernel().wall, TODAY * NANOSECONDS);
    }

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

    #[test]
    fn a_step_the_boot_clock_cannot_date_is_answered_so() {
        // Stepped once, then the boot clock fails: the next step cannot be
        // spaced, and is refused rather than taken.
        let mut stepped = steerer();
        assert!(matches!(
            stepped.answer(Request::Step(2 * NANOSECONDS)),
            Reply::Applied(_)
        ));
        stepped.kernel.refuse_boot = Some(14);
        let wall = stepped.kernel.wall;
        assert_eq!(
            stepped.answer(Request::Step(2 * NANOSECONDS)),
            Reply::Refused(Refusal::Kernel(14))
        );
        assert_eq!(stepped.kernel.wall, wall);
        // Nor is a first step taken that it cannot date: none could be
        // spaced after it.
        let mut first = steerer();
        first.kernel.refuse_boot = Some(14);
        let wall = first.kernel.wall;
        assert_eq!(
            first.answer(Request::Step(2 * NANOSECONDS)),
            Reply::Refused(Refusal::Kernel(14))
        );
        assert_eq!(first.kernel.wall, wall);
    }

    /// Any request, the malformed among them.
    fn request() -> impl Strategy<Value = Request> {
        prop_oneof![
            proptest::num::f64::ANY.prop_map(Request::Frequency),
            (-1_000_i64..1_000).prop_map(|seconds| Request::Step(seconds * NANOSECONDS / 3)),
            // Around the bound of a later step, and up to a dozen years
            // either way: past the horizon forward, before the epoch back.
            (-3_000_i64..3_000).prop_map(|seconds| Request::Step(seconds * NANOSECONDS)),
            (-400_000_000_i64..400_000_000)
                .prop_map(|seconds| Request::Step(seconds * NANOSECONDS)),
            proptest::num::i64::ANY.prop_map(Request::Step),
            (proptest::num::i64::ANY, proptest::num::i64::ANY)
                .prop_map(|(estimated, maximum)| Request::Errors { estimated, maximum }),
            Just(Request::Leap(Leap::Unsynchronised)),
            Just(Request::Leap(Leap::None)),
            Just(Request::Release),
        ]
    }

    proptest! {
        #[test]
        fn no_sequence_of_requests_moves_the_clock_outside_its_bounds(
            requests in proptest::collection::vec(
                (request(), 0_i64..200, proptest::bool::weighted(0.1)),
                0..40,
            ),
        ) {
            let mut steerer = steerer();
            let mut last_step: Option<i64> = None;
            // Where the clock was set since the boot -- the boot clock and
            // the time suspended then -- and what the steps since have
            // moved it by.
            let mut set: Option<(i64, i64)> = None;
            let mut moved: u64 = 0;
            for (request, seconds, suspend) in requests {
                steerer.kernel.boot += seconds * NANOSECONDS;
                if suspend {
                    // Asleep for half a minute to nearly two hours.
                    let asleep = (seconds + 1) * 30 * NANOSECONDS;
                    steerer.kernel.boot += asleep;
                    steerer.kernel.suspended += asleep;
                } else {
                    // The readings' waver, either way.
                    steerer.kernel.suspended += seconds % 7 - 3;
                }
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
                    prop_assert!((after - before).unsigned_abs() >= 1_000_000_000);
                    if let Some(last) = last_step {
                        prop_assert!(steerer.kernel().boot - last >= STEP_SPACING);
                    }
                    // A clock already set is stepped, together, by 1000
                    // seconds, the time asleep since and a 2000th of the
                    // time since at most.
                    if let Some((boot, suspended)) = set {
                        moved += (after - before).unsigned_abs();
                        let asleep = (steerer.kernel().suspended - suspended).max(0);
                        let since = steerer.kernel().boot - boot;
                        prop_assert!(
                            moved
                                <= (MOST_LATER_STEPS + asleep + since / REGAINED_ONE_IN)
                                    .unsigned_abs()
                        );
                    } else {
                        set = Some((steerer.kernel().boot, steerer.kernel().suspended));
                        moved = 0;
                    }
                    last_step = Some(steerer.kernel().boot);
                } else if request == Request::Leap(Leap::None)
                    && matches!(reply, Reply::Applied(_))
                    && set.is_none()
                {
                    set = Some((steerer.kernel().boot, steerer.kernel().suspended));
                }
            }
        }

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
    }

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

    #[test]
    fn after_the_first_step_later_ones_are_bounded_together_by_their_allowance() {
        let mut steerer = steerer();
        // The first since the boot: a dead battery's year, made.
        let year = 365 * 86_400 * NANOSECONDS;
        assert!(matches!(
            steerer.answer(Request::Step(year)),
            Reply::Applied(_)
        ));
        // A minute on, the allowance is 1000 seconds and a 2000th of the
        // minute, 30 milliseconds; a later step over it, either way, is
        // refused.
        steerer.kernel.boot += STEP_SPACING;
        let allowance = MOST_LATER_STEPS + STEP_SPACING / REGAINED_ONE_IN;
        for step in [allowance + 1, -allowance - 1] {
            assert_eq!(
                steerer.answer(Request::Step(step)),
                Reply::Refused(Refusal::TooLarge)
            );
        }
        assert!(
            Refusal::TooLarge
                .to_string()
                .contains("1000 seconds, the time suspended since and one in 2000"),
            "{}",
            Refusal::TooLarge
        );
        // Within it, made -- and then it is spent: a step of a few seconds
        // more, a minute on, takes the steps over it.
        assert!(matches!(
            steerer.answer(Request::Step(allowance - 2 * NANOSECONDS)),
            Reply::Applied(_)
        ));
        steerer.kernel.boot += STEP_SPACING;
        assert_eq!(
            steerer.answer(Request::Step(-3 * NANOSECONDS)),
            Reply::Refused(Refusal::TooLarge)
        );
        // Resumed after an hour asleep: the hour is allowed besides, as a
        // clock its sleep left off is set right -- and no more.
        let hour = 3_600 * NANOSECONDS;
        steerer.kernel.boot += hour;
        steerer.kernel.suspended += hour;
        assert_eq!(
            steerer.answer(Request::Step(-year)),
            Reply::Refused(Refusal::TooLarge)
        );
        assert!(matches!(
            steerer.answer(Request::Step(-hour)),
            Reply::Applied(_)
        ));
        // A month on, its 2000th -- 1296 seconds -- is regained: steps that
        // keep a clock right month after month never spend the allowance.
        let month = 30 * 86_400 * NANOSECONDS;
        steerer.kernel.boot += month;
        assert!(matches!(
            steerer.answer(Request::Step(1_200 * NANOSECONDS)),
            Reply::Applied(_)
        ));
        // The time suspended wavering by the moment between its two
        // readings -- or downwards, however far, which no kernel does --
        // allows nothing.
        steerer.kernel.boot += STEP_SPACING;
        steerer.kernel.suspended -= 1;
        assert_eq!(
            steerer.answer(Request::Step(-year)),
            Reply::Refused(Refusal::TooLarge)
        );
        let mut wavering = self::steerer();
        assert!(matches!(
            wavering.answer(Request::Step(year)),
            Reply::Applied(_)
        ));
        wavering.kernel.boot += STEP_SPACING;
        wavering.kernel.suspended -= hour;
        assert_eq!(
            wavering.answer(Request::Step(hour)),
            Reply::Refused(Refusal::TooLarge)
        );
    }

    #[test]
    fn a_clock_marked_synchronised_without_a_step_is_already_set() {
        // A machine whose clock was right at boot is slewed, never stepped,
        // and marked synchronised: from then on its steps are bounded, as
        // after a step.
        let year = 365 * 86_400 * NANOSECONDS;
        let mut slewed = steerer();
        assert!(matches!(
            slewed.answer(Request::Leap(Leap::None)),
            Reply::Applied(_)
        ));
        assert_eq!(
            slewed.answer(Request::Step(year)),
            Reply::Refused(Refusal::TooLarge)
        );
        // Marked unsynchronised again by the synchroniser, it is still set.
        assert!(matches!(
            slewed.answer(Request::Leap(Leap::Unsynchronised)),
            Reply::Applied(_)
        ));
        assert_eq!(
            slewed.answer(Request::Step(year)),
            Reply::Refused(Refusal::TooLarge)
        );
        // Marked synchronised again, it is set as it was: its allowance
        // neither renewed nor lost.
        assert!(matches!(
            slewed.answer(Request::Leap(Leap::None)),
            Reply::Applied(_)
        ));
        assert!(matches!(
            slewed.answer(Request::Step(MOST_LATER_STEPS)),
            Reply::Applied(_)
        ));
        slewed.kernel.boot += STEP_SPACING;
        assert!(matches!(
            slewed.answer(Request::Leap(Leap::None)),
            Reply::Applied(_)
        ));
        assert_eq!(
            slewed.answer(Request::Step(NANOSECONDS + 1)),
            Reply::Refused(Refusal::TooLarge)
        );
        // A mark of a clock not set yet sets it, where the boot clock and
        // the time suspended are read.
        let mut unbooted = steerer();
        unbooted.kernel.refuse_boot = Some(2);
        assert_eq!(
            unbooted.answer(Request::Leap(Leap::None)),
            Reply::Refused(Refusal::Kernel(2))
        );
        unbooted.kernel.refuse_boot = None;
        unbooted.kernel.unslept = Some(3);
        assert_eq!(
            unbooted.answer(Request::Leap(Leap::None)),
            Reply::Refused(Refusal::Kernel(3))
        );
    }

    #[test]
    fn a_steerer_started_again_reads_the_kernel_s_mark_before_its_first_request() {
        let year = 365 * 86_400 * NANOSECONDS;
        // A steerer started again over a clock the kernel holds marked
        // synchronised finds it set -- even where the first request it is
        // asked, as `synchronise` asks at its start, marks the clock
        // unsynchronised.
        let marked = || Model {
            wall: TODAY * NANOSECONDS,
            boot: 5 * NANOSECONDS,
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
            Reply::Refused(Refusal::TooLarge)
        );
        // Where the clocks it is set by cannot be read then, nothing is
        // made.
        let mut unreadable = Steerer::new(
            Model {
                refuse_boot: Some(2),
                ..marked()
            },
            bounds(),
        );
        assert_eq!(
            unreadable.answer(Request::Leap(Leap::Unsynchronised)),
            Reply::Refused(Refusal::Kernel(2))
        );
        let mut unslept = Steerer::new(
            Model {
                unslept: Some(3),
                ..marked()
            },
            bounds(),
        );
        assert_eq!(
            unslept.answer(Request::Release),
            Reply::Refused(Refusal::Kernel(3))
        );
        // One started over a clock marked unsynchronised -- as the kernel
        // marks it on every step -- does not.
        let mut unmarked = Steerer::new(
            Model {
                wall: TODAY * NANOSECONDS,
                boot: 5 * NANOSECONDS,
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
                boot: 5 * NANOSECONDS,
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

    #[test]
    fn a_dead_battery_s_clock_is_stepped_from_1970_to_the_present_at_once() {
        // The clock at 1970, the image 400 days old: the first step since
        // the boot lands today, after the image's date and before its
        // horizon, however far it goes.
        let image = TODAY - 400 * 86_400;
        let mut steerer = Steerer::new(
            Model {
                boot: 5 * NANOSECONDS,
                ..Model::default()
            },
            Bounds::of_the_image(image),
        );
        assert_eq!(
            steerer.answer(Request::Step(TODAY * NANOSECONDS)),
            Reply::Applied(Moment {
                seconds: TODAY,
                nanoseconds: 0
            })
        );
        // And an image older than its support cannot be brought to today.
        let mut unsupported = Steerer::new(
            Model {
                boot: 5 * NANOSECONDS,
                ..Model::default()
            },
            Bounds::of_the_image(TODAY - super::IMAGE_LIFETIME - 1),
        );
        assert_eq!(
            unsupported.answer(Request::Step(TODAY * NANOSECONDS)),
            Reply::Refused(Refusal::PastTheHorizon)
        );
    }
}
