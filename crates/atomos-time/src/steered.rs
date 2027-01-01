// SPDX-License-Identifier: Apache-2.0

//! The synchronising process's side of the steerer's socket (decision
//! 0207): what the clock's controller decides ([`ClockAction`]) put as the
//! steerer's [`Request`], sent, and its [`Reply`] read back -- the one way
//! this process changes the clock, which it holds no right to do itself.

use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use atomos_ntp::algorithm::ClockAction;
use atomos_ntp::packet::NtpLeapIndicator;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::{AddressFamily, RecvFlags, SocketAddrUnix, SocketType, connect, recv};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;

use crate::steering::{self, Leap, Malformed, Moment, Refusal, Reply, Request};

/// How long the steerer has to answer: it changes the clock and answers at
/// once, so a second is a steerer that is gone.
pub const ANSWERED_WITHIN: Duration = Duration::from_secs(1);

/// How long the steerer has to answer a connection's first request: systemd
/// starts it on the connection (socket activation), so the first answer
/// waits for the steerer's start as well, which on a slow boot takes more
/// than the second an answer takes.
pub const ANSWERED_FIRST_WITHIN: Duration = Duration::from_secs(10);

/// How long the steerer has to answer a request to keep the time as the
/// latest the machine vouches for ([`Request::Vouch`]): it writes the TPM's
/// record before it answers -- a write a discrete TPM makes in tens of
/// milliseconds (decision 0078) -- so it is given what a connection's
/// first answer is, which leaves a slow TPM a hundredfold room. Asked once
/// an hour while the clock is synchronised, and written once a day.
pub const VOUCHED_WITHIN: Duration = Duration::from_secs(10);

atomos_error::error! {
    /// Why the steerer did not do what it was asked.
    #[derive(Debug)]
    pub enum Error {
        /// The steerer's socket could not be reached.
        #[error("the steerer's socket could not be reached")]
        Unreached(#[source] Errno),
        /// The request could not be sent: it was not made.
        #[error("the request could not be sent to the steerer")]
        Unsent(#[source] Errno),
        /// The request was sent and no answer could be read.
        #[error("the steerer's connection failed")]
        Lost(#[source] Errno),
        /// No answer within [`ANSWERED_WITHIN`], or [`ANSWERED_FIRST_WITHIN`]
        /// for a connection's first request.
        #[error("the steerer did not answer in time")]
        Silent,
        /// The steerer closed the connection.
        #[error("the steerer closed the connection")]
        Closed,
        /// What came back is no reply.
        #[error(transparent)]
        Malformed(#[from] Malformed),
        /// The steerer refused.
        #[error("the steerer refused {request}")]
        Refused {
            /// What was asked.
            request: Request,
            /// Why it was refused.
            #[source]
            source: Refusal,
        },
    }
}

impl Error {
    /// Whether the request may have been made all the same: it reached
    /// the steerer, and what it did is not known -- no answer came, the
    /// connection broke or closed first, or the answer is unreadable.
    #[must_use]
    pub const fn in_doubt(&self) -> bool {
        matches!(
            self,
            Self::Lost(_) | Self::Silent | Self::Closed | Self::Malformed(_)
        )
    }
}

/// A connection to the steerer.
#[derive(Debug)]
pub struct Steered {
    connection: OwnedFd,
    /// Whether a request was sent on the connection: the first waits for
    /// the steerer's start too.
    asked: bool,
}

impl Steered {
    /// A connection to the steerer's socket at `path`.
    ///
    /// # Errors
    ///
    /// [`Error::Unreached`] where there is none to connect to.
    pub fn connect(path: &Path) -> Result<Self, Error> {
        let connection =
            atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
                .map_err(Error::Unreached)?;
        let address = SocketAddrUnix::new(path).map_err(Error::Unreached)?;
        connect(&connection, &address).map_err(Error::Unreached)?;
        Ok(Self {
            connection,
            asked: false,
        })
    }

    /// `request` made, and the moment of the clock after it.
    ///
    /// # Errors
    ///
    /// [`Error`]: the request was not sent, the connection failed, the
    /// steerer was silent or closed it, or refused -- of which
    /// [`Error::in_doubt`] says whether it may have been made.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    pub fn ask(&mut self, request: Request) -> Result<Moment, Error> {
        atomos_syscall::net::send(&self.connection, &request.written()).map_err(Error::Unsent)?;
        let budget = match (self.asked, request) {
            (_, Request::Vouch) => VOUCHED_WITHIN,
            (true, _) => ANSWERED_WITHIN,
            (false, _) => ANSWERED_FIRST_WITHIN,
        };
        self.asked = true;
        let mut descriptors = [PollFd::new(&self.connection, PollFlags::IN)];
        let within = Timespec {
            tv_sec: i64::try_from(budget.as_secs()).unwrap_or(1),
            tv_nsec: 0,
        };
        // The process catches no signal -- its word to stop, SIGTERM, is
        // blocked and read from a signalfd -- so the kernel restarts a wait a
        // signal stopped rather than end it with EINTR (signal(7)).
        let ready = poll(&mut descriptors, Some(&within)).map_err(Error::Lost)?;
        if ready == 0 {
            return Err(Error::Silent);
        }
        let mut reply = [0_u8; steering::REPLY_LENGTH + 1];
        let (put, came) =
            recv(&self.connection, &mut reply, RecvFlags::TRUNC).map_err(Error::Lost)?;
        if came == 0 {
            return Err(Error::Closed);
        }
        match Reply::read(&reply[..put.min(came)])? {
            Reply::Applied(moment) => Ok(moment),
            Reply::Refused(source) => Err(Error::Refused { request, source }),
        }
    }
}

/// The steerer's request for what the controller decided: a step and a
/// frequency as they are; the errors as the kernel keeps them -- the
/// estimate the dispersion, the most the dispersion and half the round
/// trip to the reference, RFC 5905's root distance, and the offset still
/// to be slewed away, which the clock is off by until it is; a leap second
/// as the kernel's state.
#[must_use]
pub fn request(action: ClockAction) -> Request {
    match action {
        ClockAction::Step(offset) => Request::Step(nanoseconds(offset.to_seconds())),
        ClockAction::Frequency(fraction) => Request::Frequency(fraction),
        ClockAction::ErrorEstimates {
            dispersion,
            delay,
            offset,
        } => Request::Errors {
            estimated: nanoseconds(dispersion.to_seconds()),
            maximum: nanoseconds(
                dispersion.to_seconds() + delay.to_seconds() / 2.0 + offset.to_seconds().abs(),
            ),
        },
        ClockAction::Leap(indicator) => Request::Leap(match indicator {
            NtpLeapIndicator::NoWarning => Leap::None,
            NtpLeapIndicator::Leap61 => Leap::Insert,
            NtpLeapIndicator::Leap59 => Leap::Delete,
            NtpLeapIndicator::Unknown | NtpLeapIndicator::Unsynchronised => Leap::Unsynchronised,
        }),
    }
}

/// `seconds` as whole nanoseconds, saturating.
fn nanoseconds(seconds: f64) -> i64 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a float cast to an integer saturates in Rust, which is what is wanted"
    )]
    let nanoseconds = (seconds * 1e9).round() as i64;
    nanoseconds
}
