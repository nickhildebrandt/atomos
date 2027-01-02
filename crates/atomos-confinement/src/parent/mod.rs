// SPDX-License-Identifier: Apache-2.0

//! The parent's side of a helper (decision 0350): the one way a program
//! starts a helper of its own, asks it and waits for it, and ends it.
//!
//! - **The start** ([`Started::start`]): the helper's program, a row of
//!   the programs table, started by the launcher ([`crate::launch`]) with
//!   one map of descriptors, the same for every helper -- **0** its input,
//!   a file the parent opened once with its bound ([`launch::opened`]) or a
//!   sealed memory file; **1** its end of the channel ([`crate::channel`]);
//!   **2** the parent's standard error, where a helper that could not
//!   confine itself says why; **3** and on further inputs, counted for it
//!   in `ATOMOS_HANDED` ([`atomos_syscall::io::take_counted`]) -- and the
//!   environment written once ([`launch::environment`]).
//! - **The wait** ([`Started::send`], [`Started::receive`]): one wait over
//!   the channel, the helper's pidfd and the caller's cancel, until the
//!   request's deadline; a helper that runs one long request and reports
//!   as it goes is listened to by [`Started::heard`], whose wait the
//!   caller's [`Wake`] also ends, the helper kept, so that what the caller
//!   has to hand on -- a person's cancel, the session's stop -- reaches it
//!   at once, never at a tick of a poll. A helper that sent its last
//!   message and ended between the two looks of one wait has its message
//!   read first. A wait a signal interrupts is asked again with what is
//!   left of the deadline, never its whole time again.
//! - **The failure** ([`Failure`]): the start, the channel, the deadline,
//!   the helper's end with its status -- its filter's end said as such --,
//!   the caller's cancel, or a breach: of the channel, or of the helper's
//!   own protocol. Every failure but a send's the channel refused ends the
//!   helper, and the channel is emptied of what it left.
//! - **The end:** dropping a [`Started`] ends its helper and waits for it.
//! - **Two lifetimes:** a helper started per request and dropped with its
//!   answer, or one kept across the requests of one origin ([`Kept`]) and
//!   ended after the idle time its client crate states -- never asked for
//!   another origin's.

use std::convert::Infallible;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, RawFd};
use std::path::Path;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use atomos_monotonic::{Clock, Monotonic};
use atomos_syscall::event::{EventfdFlags, PollFd, PollFlags, eventfd, poll};
use atomos_syscall::io::{COUNTED, INHERITED_START};
use atomos_syscall::process::ChildStatus;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::channel::{self, Channel, Fault, Frame, Messages, Received};
use crate::launch::{self, Ending, Helper, Program};

atomos_error::error! {
    /// Why a helper did not answer, each said with the helper's name its
    /// client gave it; `B` is the helper's own kind of breach.
    #[derive(Debug)]
    pub enum Failure<B: std::error::Error + 'static> {
        /// It could not be started.
        Start {
            /// The helper, as its client names it.
            helper: &'static str,
            /// Why.
            #[source]
            source: launch::Error,
        },
        /// Its channel could not be made, written or read.
        Channel {
            /// The helper, as its client names it.
            helper: &'static str,
            /// What the kernel answered, or the record the channel refused to
            /// send: an empty one, which no parent sends ([`Channel::send`]).
            #[source]
            source: channel::Error,
        },
        /// It had not answered within its deadline, and was ended.
        Deadline {
            /// The helper, as its client names it.
            helper: &'static str,
            /// The time it was given.
            within: Duration,
        },
        /// It ended before its answer was whole: how -- by its filter
        /// (`SIGSYS`), said as such ([`Ending`]).
        Ended {
            /// The helper, as its client names it.
            helper: &'static str,
            /// How it ended.
            ending: Ending,
        },
        /// Its caller cancelled the request, and it was ended.
        Cancelled {
            /// The helper, as its client names it.
            helper: &'static str,
        },
        /// It could not be waited for or ended.
        Ending {
            /// The helper, as its client names it.
            helper: &'static str,
            /// Why.
            #[source]
            source: launch::Error,
        },
        /// Its message broke the channel, and it was ended.
        Frame {
            /// The helper, as its client names it.
            helper: &'static str,
            /// How.
            #[source]
            breach: channel::Breach,
        },
        /// Its answer broke its protocol, and it was ended.
        Breach {
            /// The helper, as its client names it.
            helper: &'static str,
            /// How.
            #[source]
            breach: B,
        },
    }
}

impl<B: std::error::Error + 'static> std::fmt::Display for Failure<B> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Start { helper, .. } => write!(formatter, "{helper} could not be started"),
            Self::Channel { helper, .. } => write!(formatter, "{helper}'s channel failed"),
            Self::Deadline { helper, within } => write!(
                formatter,
                "{helper} had not answered within {within:?}, and was ended"
            ),
            Self::Ended { helper, ending } => {
                write!(formatter, "{helper} ended before it answered: {ending}")
            }
            Self::Cancelled { helper } => {
                write!(formatter, "{helper} was ended, its request cancelled")
            }
            Self::Ending { helper, .. } => {
                write!(formatter, "{helper} could not be waited for or ended")
            }
            Self::Frame { helper, .. } => {
                write!(formatter, "{helper} broke its channel, and was ended")
            }
            Self::Breach { helper, .. } => {
                write!(formatter, "{helper} broke its protocol, and was ended")
            }
        }
    }
}

/// A helper as its client starts it: its program, by an absolute path --
/// a row of the programs table --, its arguments, and what it is handed.
#[derive(Debug, Clone, Copy)]
pub struct Start<'a> {
    /// The helper, as its client names it in what it says: "the decode
    /// helper".
    pub name: &'static str,
    /// The program.
    pub program: &'a Path,
    /// Its arguments after its name.
    pub arguments: &'a [&'a OsStr],
    /// Its input, descriptor 0: none for a helper that reads only its
    /// channel.
    pub input: Option<BorrowedFd<'a>>,
    /// Its further inputs, from descriptor 3 on, counted for it.
    pub further: &'a [BorrowedFd<'a>],
}

/// When a request's time is up, and the time it was given: a deadline of
/// the whole request (absolute), or one made anew for each message waited
/// for (idle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline {
    /// When, if ever: never where the time reaches past the clock's end.
    at: Option<Instant>,
    /// The time given.
    within: Duration,
}

impl Deadline {
    /// `within` from now, on the monotonic clock.
    #[must_use]
    pub fn after(within: Duration) -> Self {
        Self::from(&Monotonic, within)
    }

    /// `within` from now on `clock`.
    #[must_use]
    pub fn from(clock: &impl Clock, within: Duration) -> Self {
        Self {
            at: clock.now().checked_add(within),
            within,
        }
    }

    /// At `at`, `within` having been given: a request's own deadline, of
    /// which a wait behind others has used part.
    #[must_use]
    pub const fn at(at: Instant, within: Duration) -> Self {
        Self {
            at: Some(at),
            within,
        }
    }

    /// No deadline: a wait that ends at the helper's message, its end, or
    /// the caller's cancel or wake alone -- for a helper whose request
    /// runs as long as its work does, a copy's, which says how far it is
    /// as it goes.
    #[must_use]
    pub const fn never() -> Self {
        Self {
            at: None,
            within: Duration::MAX,
        }
    }

    /// The time given.
    #[must_use]
    pub const fn within(&self) -> Duration {
        self.within
    }
}

/// A flag and an `eventfd(2)` a wait watches, made at the first wait and
/// readable once rung: a ring before it is made is kept for it, as the
/// flag is held while the descriptor is made and while it is written.
#[derive(Debug, Default)]
struct Bell {
    /// Whether it was rung.
    rung: Mutex<bool>,
    /// The descriptor, readable once rung.
    event: OnceLock<File>,
}

impl Bell {
    /// Rung: every wait on it ends until it is quieted.
    fn ring(&self) {
        let mut rung = self.rung.lock().unwrap_or_else(PoisonError::into_inner);
        *rung = true;
        if let Some(event) = self.event.get() {
            rung_event(event);
        }
    }

    /// Whether it was rung.
    fn is_rung(&self) -> bool {
        *self.rung.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Quiet again: its flag cleared and its descriptor read empty.
    fn quiet(&self) {
        let mut rung = self.rung.lock().unwrap_or_else(PoisonError::into_inner);
        *rung = false;
        if let Some(mut event) = self.event.get() {
            // Non-blocking: a counter at nought answers EAGAIN, which is
            // as quiet as it gets.
            let _ = event.read(&mut [0; 8]);
        }
    }

    /// The descriptor a wait watches, made the first time.
    fn descriptor(&self) -> Result<BorrowedFd<'_>, Errno> {
        let rung = self.rung.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(event) = self.event.get() {
            return Ok(event.as_fd());
        }
        let event = File::from(eventfd(0, EventfdFlags::NONBLOCK)?);
        if *rung {
            rung_event(&event);
        }
        Ok(self.event.get_or_init(|| event).as_fd())
    }
}

/// `event` made readable. A counter that would pass its greatest value is
/// readable already, and a write that fails leaves it so.
fn rung_event(mut event: &File) {
    let _ = event.write_all(&1_u64.to_ne_bytes());
}

/// A caller's cancel of the requests it waits for: a wait it ends ends
/// the helper ([`Failure::Cancelled`]) -- so that a cancel ends a wait at
/// once, never at a tick of a poll.
#[derive(Debug, Default)]
pub struct Cancel(Bell);

impl Cancel {
    /// A cancel nobody has cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancelled: every wait on it ends, and every one after.
    pub fn cancel(&self) {
        self.0.ring();
    }

    /// Whether it was cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.is_rung()
    }

    /// The descriptor a wait watches, made the first time.
    fn descriptor(&self) -> Result<BorrowedFd<'_>, Errno> {
        self.0.descriptor()
    }
}

/// A caller's wake of its wait for a helper's report ([`Started::heard`]):
/// rung each time the caller has something to hand on to the helper, it
/// ends the wait at once and leaves the helper as it is; the wait it ended
/// quiets it again, so that a ring after is the next wait's.
#[derive(Debug, Default)]
pub struct Wake(Bell);

impl Wake {
    /// A wake nobody has rung.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rung: the wait for a report ends, or the next one at once.
    pub fn ring(&self) {
        self.0.ring();
    }
}

/// What [`Started::heard`] heard: the helper's message, or the caller's
/// wake.
#[derive(Debug)]
pub enum Heard<T> {
    /// The helper's message.
    Message(T),
    /// The caller's [`Wake`] rang: it has something to hand on.
    Woken,
}

/// What may end a wait without ending the helper: a [`Wake`], whose ring
/// it answers with `Woken`; or nothing ([`Unwoken`]), which a wait never
/// answers, as its `Woken` has no value.
trait Waking {
    /// What a wait it ended answers.
    type Woken: Copy;

    /// Its descriptor, to be watched, and what a wait it ends answers --
    /// none where there is nothing to watch.
    fn watched(&self) -> Result<Option<(BorrowedFd<'_>, Self::Woken)>, Errno>;
}

/// No wake: a wait that ends at the helper's message or end, the deadline
/// or the cancel alone.
struct Unwoken;

impl Waking for Unwoken {
    type Woken = Infallible;

    fn watched(&self) -> Result<Option<(BorrowedFd<'_>, Infallible)>, Errno> {
        Ok(None)
    }
}

impl Waking for Wake {
    type Woken = ();

    fn watched(&self) -> Result<Option<(BorrowedFd<'_>, ())>, Errno> {
        self.0.descriptor().map(|descriptor| Some((descriptor, ())))
    }
}

/// What one wait ended with; `W`, what a wake answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ready<W> {
    /// The channel is ready as asked: a message there, or room.
    Channel,
    /// The helper ended, and its channel holds nothing more.
    Ended,
    /// The caller cancelled.
    Cancelled,
    /// The caller's wake rang.
    Woken(W),
}

/// The wait's one seam: a look at the descriptors, given what is left of
/// the deadline, answering what was ready -- nothing where the time ran
/// out first.
type Look<'a, W> = dyn FnMut(Option<Duration>) -> Result<Option<Ready<W>>, Errno> + 'a;

/// Looks asked until one finds something ready or the deadline `at`
/// passes on `clock`; each look given what is left until then, and a look
/// a signal interrupts (`EINTR`) -- or that ends with nothing ready before
/// the time -- asked again with what is left then, never its whole time
/// again. An answer a look finds once the deadline has passed is none:
/// the deadline's, as an answer that came after it.
fn waited<W>(
    clock: &impl Clock,
    at: Option<Instant>,
    look: &mut Look<'_, W>,
) -> Result<Option<Ready<W>>, Errno> {
    loop {
        let left = match at {
            None => None,
            Some(at) => {
                let left = at.saturating_duration_since(clock.now());
                if left.is_zero() {
                    return Ok(None);
                }
                Some(left)
            }
        };
        match look(left) {
            Err(Errno::INTR) | Ok(None) => {}
            Ok(Some(Ready::Channel)) if at.is_some_and(|at| clock.now() >= at) => {
                return Ok(None);
            }
            answered => return answered,
        }
    }
}

/// A helper started, and the parent's end of its channel. Dropped, it
/// ends the helper and waits for it.
#[derive(Debug)]
pub struct Started {
    /// The helper's name, as its client gave it.
    name: &'static str,
    /// The helper.
    helper: Helper,
    /// The parent's end of the channel.
    channel: Channel,
}

impl Started {
    /// The helper `start` says started, with the one map of descriptors
    /// and its environment.
    ///
    /// # Errors
    ///
    /// [`Failure::Channel`] where the channel could not be made;
    /// [`Failure::Start`] with the launcher's reason.
    #[expect(
        clippy::disallowed_methods,
        reason = "the parent's standard error is handed to every confined helper as its descriptor 2, where it says why it could not confine itself: a channel handed to a child (CONTRIBUTING.md \u{a7}6b); and the parent's side is the one start of a helper, by the launcher (decision 0350)"
    )]
    pub fn start<B: std::error::Error>(start: &Start<'_>) -> Result<Self, Failure<B>> {
        let helper = start.name;
        let (channel, theirs) =
            channel::pair().map_err(|source| Failure::Channel { helper, source })?;
        let standard_error = io::stderr();
        let descriptors = map(
            start.input,
            theirs.as_fd(),
            standard_error.as_fd(),
            start.further,
        );
        let environment = environment(start.further.len());
        let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
        let started = Helper::start(&Program {
            path: start.program,
            arguments: start.arguments,
            descriptors: &descriptors,
            environment: &environment,
        })
        .map_err(|source| Failure::Start { helper, source })?;
        Ok(Self {
            name: helper,
            helper: started,
            channel,
        })
    }

    /// Its pidfd, which names it for as long as the value lives.
    #[must_use]
    pub fn pidfd(&self) -> BorrowedFd<'_> {
        self.helper.pidfd()
    }

    /// `message` sent with `descriptors` beside it, once the channel has
    /// room, by `deadline`. A helper that closed its end is not sent to,
    /// and the wait for its answer finds how it ended.
    ///
    /// # Errors
    ///
    /// [`Failure::Channel`] where the channel refused the message -- an
    /// empty one, which would say the parent's end to the helper -- or the
    /// kernel refused the send otherwise -- too many descriptors in
    /// flight, say --, the helper left as it is, unasked; where it waited: [`Failure::Deadline`],
    /// [`Failure::Cancelled`] and [`Failure::Ended`], the helper ended.
    pub fn send<B: std::error::Error>(
        &mut self,
        message: &[u8],
        descriptors: &[BorrowedFd<'_>],
        deadline: &Deadline,
        cancel: Option<&Cancel>,
    ) -> Result<(), Failure<B>> {
        loop {
            match self.channel.send_now(message, descriptors) {
                Ok(())
                | Err(channel::Error::Kernel(
                    Errno::PIPE | Errno::CONNRESET | Errno::CONNREFUSED | Errno::NOTCONN,
                )) => {
                    return Ok(());
                }
                Err(channel::Error::Kernel(Errno::AGAIN)) => {
                    let Ok(()) = self.ready(PollFlags::OUT, deadline, cancel, &Unwoken)?;
                }
                Err(source) => {
                    return Err(Failure::Channel {
                        helper: self.name,
                        source,
                    });
                }
            }
        }
    }

    /// The helper's next message, read into `buffer` as a message of `M`
    /// and held to its kind ([`crate::channel`]), waited for by
    /// `deadline`.
    ///
    /// # Errors
    ///
    /// Every [`Failure`] but [`Failure::Start`], the helper ended: a
    /// message that does not read is its breach, `B` made of `M`'s
    /// reason.
    pub fn receive<'b, M: Messages, B>(
        &mut self,
        buffer: &'b mut Vec<u8>,
        deadline: &Deadline,
        cancel: Option<&Cancel>,
    ) -> Result<Received<M::Message<'b>>, Failure<B>>
    where
        B: std::error::Error + From<M::Malformed>,
    {
        buffer.resize(M::LONGEST, 0);
        let Ok(frame) = self.frame(buffer.as_mut_slice(), deadline, cancel, &Unwoken)?;
        self.read::<M, B>(frame, buffer)
    }

    /// The helper's next message, as [`Started::receive`] reads it, or
    /// none where `deadline` came first -- the helper left as it is, never
    /// ended for the time: for a helper's first word, which its start
    /// delays as long as a loaded machine keeps it from a processor, no
    /// fault of the helper's, and which a helper started again would only
    /// be late with again (measurement 0554).
    ///
    /// # Errors
    ///
    /// As [`Started::receive`]'s but [`Failure::Deadline`] and
    /// [`Failure::Cancelled`], the helper ended.
    pub fn awaited<'b, M: Messages, B>(
        &mut self,
        buffer: &'b mut Vec<u8>,
        deadline: &Deadline,
    ) -> Result<Option<Received<M::Message<'b>>>, Failure<B>>
    where
        B: std::error::Error + From<M::Malformed>,
    {
        buffer.resize(M::LONGEST, 0);
        let Some(frame) = self.frame_by(buffer.as_mut_slice(), deadline)? else {
            return Ok(None);
        };
        self.read::<M, B>(frame, buffer).map(Some)
    }

    /// The helper's next message, as [`Started::receive`] reads it, or
    /// the caller's `wake`, which leaves the helper as it is: for a helper
    /// that runs one long request and says how far it is as it goes, and a
    /// caller that has to hand on what comes meanwhile.
    ///
    /// # Errors
    ///
    /// As [`Started::receive`]'s.
    pub fn heard<'b, M: Messages, B>(
        &mut self,
        buffer: &'b mut Vec<u8>,
        deadline: &Deadline,
        wake: &Wake,
    ) -> Result<Heard<Received<M::Message<'b>>>, Failure<B>>
    where
        B: std::error::Error + From<M::Malformed>,
    {
        buffer.resize(M::LONGEST, 0);
        if let Ok(frame) = self.frame(buffer.as_mut_slice(), deadline, None, wake)? {
            self.read::<M, B>(frame, buffer).map(Heard::Message)
        } else {
            wake.0.quiet();
            Ok(Heard::Woken)
        }
    }

    /// `frame`, in `buffer`, read as a message of `M`: the helper ended
    /// where it does not read.
    fn read<'b, M: Messages, B>(
        &mut self,
        frame: Frame,
        buffer: &'b [u8],
    ) -> Result<Received<M::Message<'b>>, Failure<B>>
    where
        B: std::error::Error + From<M::Malformed>,
    {
        let helper = self.name;
        frame.read::<M>(buffer).map_err(|fault| {
            let failure = match fault {
                Fault::Channel(errno) => Failure::Channel {
                    helper,
                    source: channel::Error::Kernel(errno),
                },
                Fault::Breach(breach) => Failure::Frame { helper, breach },
                Fault::Malformed(malformed) => Failure::Breach {
                    helper,
                    breach: B::from(malformed),
                },
            };
            self.ended_for(failure)
        })
    }

    /// The next frame, waited for -- or what `wake` answers where it rang
    /// first: the helper ended where none comes.
    fn frame<B: std::error::Error, W: Waking>(
        &mut self,
        buffer: &mut [u8],
        deadline: &Deadline,
        cancel: Option<&Cancel>,
        wake: &W,
    ) -> Result<Result<Frame, W::Woken>, Failure<B>> {
        loop {
            match self.channel.frame(buffer, false) {
                Ok(Some(frame)) => return Ok(Ok(frame)),
                Ok(None) => return Err(self.closed()),
                Err(Errno::AGAIN) => {
                    if let Err(woken) = self.ready(PollFlags::IN, deadline, cancel, wake)? {
                        return Ok(Err(woken));
                    }
                }
                Err(errno) => {
                    let failure = Failure::Channel {
                        helper: self.name,
                        source: channel::Error::Kernel(errno),
                    };
                    return Err(self.ended_for(failure));
                }
            }
        }
    }

    /// The next frame, waited for by `deadline`: none where it came first,
    /// the helper left as it is; the helper ended where none comes.
    fn frame_by<B: std::error::Error>(
        &mut self,
        buffer: &mut [u8],
        deadline: &Deadline,
    ) -> Result<Option<Frame>, Failure<B>> {
        let helper = self.name;
        loop {
            match self.channel.frame(buffer, false) {
                Ok(Some(frame)) => return Ok(Some(frame)),
                Ok(None) => return Err(self.closed()),
                Err(Errno::AGAIN) => {}
                Err(errno) => {
                    let source = channel::Error::Kernel(errno);
                    return Err(self.ended_for(Failure::Channel { helper, source }));
                }
            }
            let waited = {
                let channel = self.channel.as_fd();
                let pidfd = self.helper.pidfd();
                let mut looking = |left: Option<Duration>| {
                    look::<Infallible>(channel, PollFlags::IN, pidfd, None, None, left)
                };
                waited(&Monotonic, deadline.at, &mut looking)
            };
            match waited {
                // No cancel is watched, nor a wake: the channel's, read.
                Ok(Some(Ready::Channel | Ready::Cancelled | Ready::Woken(_))) => {}
                Ok(Some(Ready::Ended)) => return Err(self.closed()),
                Ok(None) => return Ok(None),
                Err(errno) => {
                    let source = channel::Error::Kernel(errno);
                    return Err(self.ended_for(Failure::Channel { helper, source }));
                }
            }
        }
    }

    /// The breach `breach` of the helper's protocol, found by its client
    /// in a message that read: the helper ended, and the failure that says
    /// so.
    pub fn breached<B: std::error::Error>(&mut self, breach: B) -> Failure<B> {
        let failure = Failure::Breach {
            helper: self.name,
            breach,
        };
        self.ended_for(failure)
    }

    /// The helper ended for a cancel its caller found before it waited:
    /// the failure that says so.
    pub fn cancelled<B: std::error::Error>(&mut self) -> Failure<B> {
        let failure = Failure::Cancelled { helper: self.name };
        self.ended_for(failure)
    }

    /// The helper ended and waited for: how it ended.
    ///
    /// # Errors
    ///
    /// The launcher's, where it could not be ended or waited for.
    pub fn end(&mut self) -> Result<ChildStatus, launch::Error> {
        let ended = self.helper.end();
        self.channel.drain();
        ended
    }

    /// `failure`, the helper ended first: [`Failure::Ending`] where it
    /// could not be.
    fn ended_for<B: std::error::Error>(&mut self, failure: Failure<B>) -> Failure<B> {
        match self.end() {
            Ok(_) => failure,
            Err(source) => Failure::Ending {
                helper: self.name,
                source,
            },
        }
    }

    /// The helper that closed its channel: ended, and how.
    fn closed<B: std::error::Error>(&mut self) -> Failure<B> {
        let helper = self.name;
        match self.end() {
            Ok(status) => Failure::Ended {
                helper,
                ending: Ending(status),
            },
            Err(source) => Failure::Ending { helper, source },
        }
    }

    /// One wait until the channel is ready for `events`, by `deadline`,
    /// `cancel` is cancelled or `wake` rings: nothing where it is ready,
    /// and what the wake answers where it rang; else the helper ended, and
    /// the failure that says why.
    fn ready<B: std::error::Error, W: Waking>(
        &mut self,
        events: PollFlags,
        deadline: &Deadline,
        cancel: Option<&Cancel>,
        wake: &W,
    ) -> Result<Result<(), W::Woken>, Failure<B>> {
        let helper = self.name;
        let watched = cancel
            .map(Cancel::descriptor)
            .transpose()
            .and_then(|cancel| wake.watched().map(|wake| (cancel, wake)));
        let (cancel, wake) = match watched {
            Ok(watched) => watched,
            Err(errno) => {
                return Err(Failure::Channel {
                    helper,
                    source: channel::Error::Kernel(errno),
                });
            }
        };
        let waited = {
            let channel = self.channel.as_fd();
            let pidfd = self.helper.pidfd();
            let mut looking =
                |left: Option<Duration>| look(channel, events, pidfd, cancel, wake, left);
            waited(&Monotonic, deadline.at, &mut looking)
        };
        match waited {
            Ok(Some(Ready::Channel)) => Ok(Ok(())),
            Ok(Some(Ready::Woken(woken))) => Ok(Err(woken)),
            Ok(Some(Ready::Ended)) => Err(self.closed()),
            Ok(Some(Ready::Cancelled)) => Err(self.ended_for(Failure::Cancelled { helper })),
            Ok(None) => Err(self.ended_for(Failure::Deadline {
                helper,
                within: deadline.within,
            })),
            Err(errno) => Err(self.ended_for(Failure::Channel {
                helper,
                source: channel::Error::Kernel(errno),
            })),
        }
    }
}

/// One look at `channel`, for `events`, at the helper's `pidfd` and at the
/// caller's `cancel`, for `left` at most: the cancel first, then the
/// channel. A poll looks at the channel before the pidfd, so a helper that
/// sent its last message and ended between the two looks is seen ended
/// with its channel not ready: once it has ended, its channel holds all it
/// sent, and a second look without waiting finds it.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
fn look<W: Copy>(
    channel: BorrowedFd<'_>,
    events: PollFlags,
    pidfd: BorrowedFd<'_>,
    cancel: Option<BorrowedFd<'_>>,
    wake: Option<(BorrowedFd<'_>, W)>,
    left: Option<Duration>,
) -> Result<Option<Ready<W>>, Errno> {
    let timeout = left.map(Timespec::from);
    // The cancel's and the wake's, where there are, after those two.
    let watched: Vec<BorrowedFd<'_>> = cancel
        .into_iter()
        .chain(wake.map(|(wake, _)| wake))
        .collect();
    let mut descriptors = vec![
        PollFd::new(&channel, events),
        PollFd::new(&pidfd, PollFlags::IN),
    ];
    descriptors.extend(
        watched
            .iter()
            .map(|descriptor| PollFd::new(descriptor, PollFlags::IN)),
    );
    poll(&mut descriptors, timeout.as_ref())?;
    let answered = |index: usize| {
        descriptors
            .get(index)
            .is_some_and(|ready| !ready.revents().is_empty())
    };
    let cancelled = cancel.is_some() && answered(2);
    let at = 2 + usize::from(cancel.is_some());
    let woken = wake.and_then(|(_, woken)| answered(at).then_some(woken));
    looked_again(channel, events, cancelled, woken, answered(0), answered(1))
}

/// What one look saw made whole: see [`look`]. The cancel first, then the
/// channel, then the wake -- a caller woken while a message waits hands on
/// what it has once it has read the message --, then the helper's end.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
fn looked_again<W>(
    channel: BorrowedFd<'_>,
    events: PollFlags,
    cancelled: bool,
    woken: Option<W>,
    ready: bool,
    ended: bool,
) -> Result<Option<Ready<W>>, Errno> {
    if cancelled {
        return Ok(Some(Ready::Cancelled));
    }
    if ready {
        return Ok(Some(Ready::Channel));
    }
    if let Some(woken) = woken {
        return Ok(Some(Ready::Woken(woken)));
    }
    if !ended {
        return Ok(None);
    }
    let mut again = [PollFd::new(&channel, events)];
    poll(&mut again, Some(&Timespec::from(Duration::ZERO)))?;
    Ok(Some(if again[0].revents().is_empty() {
        Ready::Ended
    } else {
        Ready::Channel
    }))
}

/// The one map of a helper's descriptors: its `input` at 0, its end of
/// the `channel` at 1, the parent's `standard_error` at 2, and `further`
/// from 3 on.
fn map<'a>(
    input: Option<BorrowedFd<'a>>,
    channel: BorrowedFd<'a>,
    standard_error: BorrowedFd<'a>,
    further: &[BorrowedFd<'a>],
) -> Vec<(BorrowedFd<'a>, RawFd)> {
    input
        .map(|input| (input, 0))
        .into_iter()
        .chain([(channel, 1), (standard_error, 2)])
        .chain(further.iter().copied().zip(INHERITED_START..))
        .collect()
}

/// A helper's environment: the launcher's ([`launch::environment`]), and
/// the count of `further` inputs where it is handed any.
fn environment(further: usize) -> Vec<OsString> {
    let mut environment = launch::environment();
    if further > 0 {
        environment.push(OsString::from(format!("{COUNTED}={further}")));
    }
    environment
}

/// A helper kept across the requests of one origin -- a folder's
/// thumbnails, a document's pages, an archive -- and ended after its idle
/// time, counted from its last request: a helper never asked for another
/// origin's request, so that one a file took over reads no other origin's
/// after it (decision 0350, "Lifetime"). One that ended unasked -- the
/// kernel's out-of-memory killer, a crash -- is replaced at the next
/// request, which its end costs nothing. One that does not idle yet
/// ([`Held::idles`]: still starting) is kept whatever the time.
#[derive(Debug)]
pub struct Kept<O, H = Started> {
    /// How long it is kept unasked.
    idle: Duration,
    /// The helper, its origin, and when it was last asked.
    held: Option<(O, H, Instant)>,
}

/// A helper as [`Kept`] holds it: one that may end unasked.
pub trait Held {
    /// Whether it has ended by itself since it was last asked, found
    /// without waiting.
    fn ended(&mut self) -> bool;

    /// Whether its idle time counts: for every helper but one its client
    /// keeps while it starts, whatever the time -- a start a loaded
    /// machine delays is no idleness, and one started again would only be
    /// as late (measurement 0554) --, judged idle once it is ready.
    fn idles(&self) -> bool {
        true
    }
}

impl Held for Started {
    fn ended(&mut self) -> bool {
        !matches!(self.helper.wait_within(Duration::ZERO), Ok(None))
    }
}

impl<O: PartialEq, H: Held> Kept<O, H> {
    /// None kept yet, each to be kept unasked for `idle`, the time its
    /// client crate states.
    #[must_use]
    pub const fn new(idle: Duration) -> Self {
        Self { idle, held: None }
    }

    /// The helper kept for `origin`, asked `now`: the one held where it is
    /// of `origin`, was asked within its idle time -- or does not idle
    /// ([`Held::idles`]) -- and has not ended; else
    /// that one ended and another started by `start`.
    ///
    /// # Errors
    ///
    /// What `start` answered: none is kept then.
    pub fn helper<F>(
        &mut self,
        origin: O,
        now: Instant,
        start: impl FnOnce() -> Result<H, F>,
    ) -> Result<&mut H, F> {
        let idle = self.idle;
        let kept = self.held.take().filter(|(held, helper, asked)| {
            *held == origin && (!helper.idles() || now.saturating_duration_since(*asked) < idle)
        });
        let kept = kept.and_then(|(held, mut helper, asked)| {
            (!helper.ended()).then_some((held, helper, asked))
        });
        let (_, helper, asked) = match kept {
            Some(kept) => self.held.insert(kept),
            None => self.held.insert((origin, start()?, now)),
        };
        *asked = now;
        Ok(helper)
    }

    /// The helper ended where it was not asked within its idle time by
    /// `now`.
    pub fn rest(&mut self, now: Instant) {
        if self.idle_until().is_some_and(|until| now >= until) {
            self.held = None;
        }
    }

    /// When the helper kept, if any, is ended unasked: never where its
    /// idle time reaches past the clock's end, nor while it does not idle
    /// ([`Held::idles`]).
    #[must_use]
    pub fn idle_until(&self) -> Option<Instant> {
        self.held
            .as_ref()
            .filter(|(_, helper, _)| helper.idles())
            .and_then(|(_, _, asked)| asked.checked_add(self.idle))
    }

    /// The helper kept, if any, ended and waited for.
    pub fn end(&mut self) {
        self.held = None;
    }

    /// The helper kept, if any.
    #[must_use]
    pub fn held(&self) -> Option<&H> {
        self.held.as_ref().map(|(_, helper, _)| helper)
    }

    /// The helper kept, if any, handed over: kept no longer.
    pub fn take(&mut self) -> Option<H> {
        self.held.take().map(|(_, helper, _)| helper)
    }

    /// Whether a helper is kept.
    #[must_use]
    pub const fn is_kept(&self) -> bool {
        self.held.is_some()
    }
}

#[cfg(test)]
mod tests;
