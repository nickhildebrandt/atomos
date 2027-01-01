// SPDX-License-Identifier: Apache-2.0

//! One connection's exchange: each request of the instance read as a
//! whole frame of the channel, asked of the issuer over its Varlink
//! interface for the context ID the kernel reported, and the issuer's
//! reply, read as an answer of the channel, handed back as its frame --
//! until the issuer gives its last answer, the instance closes, or the
//! connection's requests are used up.
//!
//! Nothing here waits. An exchange is a state of its own ([`Relay`]),
//! taken as far as its two sockets let it at once ([`Relay::advanced`]),
//! which then says the one thing it waits for: a request's bytes from the
//! instance, room to send the call or the issuer's reply, room to send the
//! answer ([`Awaits`]). The program's loop waits for that on its one thread
//! beside every other exchange, so that no instance's pace holds another's
//! ([`crate::program`]).

use std::io;
use std::os::fd::AsFd;

use atomos_instance_channel::issuer::{self, Unanswered};
use atomos_instance_channel::{Answer, Direction, HEADER, Header, Request};
use atomos_syscall::io::retry_on_intr;
use atomos_syscall::net::{self, RecvFlags, SendFlags};
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{self, Connection, Filled};
use atomos_varlink::message::Message;

/// The most requests one connection carries: the enrolment and its proof.
pub const REQUESTS: usize = 2;

/// How an exchange ended, short of a fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The issuer gave its last answer: the certificates, or a refusal.
    Answered,
    /// The instance closed its connection between two requests.
    Closed,
    /// The connection carried its [`REQUESTS`], the last answered with a
    /// challenge.
    Exhausted,
}

/// What an exchange waits for next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Awaits {
    /// The rest of a request: the instance's connection readable.
    Request,
    /// Room to send the call: the issuer's connection writable.
    Call,
    /// The issuer's reply: its connection readable.
    Reply,
    /// Room to send the answer: the instance's connection writable.
    Answer,
}

impl Awaits {
    /// Whose connection is waited for.
    #[must_use]
    pub const fn party(self) -> Party {
        match self {
            Self::Request | Self::Answer => Party::Instance,
            Self::Call | Self::Reply => Party::Issuer,
        }
    }

    /// Whether it is room to write that is waited for.
    #[must_use]
    pub const fn writable(self) -> bool {
        matches!(self, Self::Call | Self::Answer)
    }
}

/// One side of an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Party {
    /// The instance, at the other end of the connection the listener took.
    Instance,
    /// The node's issuer, which the listener asks.
    Issuer,
}

impl std::fmt::Display for Party {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Instance => "the instance",
            Self::Issuer => "the issuer",
        })
    }
}

/// Where an exchange stands after a step: waiting, or ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// It goes on once its socket is ready for what it awaits.
    Waits(Awaits),
    /// It ended.
    Ended(Ended),
}

atomos_error::error! {
    /// Why an exchange ended early.
    #[derive(Debug)]
    pub enum Fault {
        /// The instance sent bytes that are no request of the channel.
        #[error("the instance sent no request of the instance channel")]
        Request(#[source] atomos_instance_channel::Error),
        /// The issuer's reply is no answer of the channel.
        #[error("the issuer's reply is no answer of the instance channel")]
        Answer(#[source] Unanswered),
        /// The instance's connection failed, or ended within a request.
        #[error("the instance's connection failed")]
        Instance(#[source] io::Error),
        /// The issuer's connection failed or ended.
        #[error("the issuer's connection failed")]
        Issuer(#[source] connection::Error),
        /// The exchange's deadline passed while it waited for `0`.
        #[error("its deadline passed while it waited for {0}")]
        Late(Party),
        /// `0` hung up, or its connection failed, while the other was waited
        /// for.
        #[error("{0} hung up before its turn")]
        HungUp(Party),
        /// The loop could not wait on the exchange's connections.
        #[error("the loop could not wait on its connections")]
        Unwatched(#[source] atomos_event_loop::Error),
    }
}

/// One exchange's state: where it stands, and how many requests it
/// answered.
#[derive(Debug)]
pub struct Relay {
    cid: u32,
    answered: usize,
    step: Step,
}

/// Where an exchange stands.
#[derive(Debug)]
enum Step {
    /// A request read, its bytes so far.
    Reading(Vec<u8>),
    /// A request asked of the issuer: its call queued on the issuer's
    /// connection, sent, and its reply awaited.
    Asking(Request),
    /// An answer sent back, its bytes, how many of them are sent, and how
    /// the exchange ends after it, where it does.
    Answering {
        bytes: Vec<u8>,
        sent: usize,
        last: Option<Ended>,
    },
}

impl Relay {
    /// The exchange of the instance whose context ID is `cid`, before its
    /// first request.
    #[must_use]
    pub fn new(cid: u32) -> Self {
        Self {
            cid,
            answered: 0,
            step: Step::Reading(Vec::with_capacity(HEADER)),
        }
    }

    /// The exchange taken as far as `instance` -- the instance's
    /// connection -- and `issuer` -- the issuer's -- let it without waiting:
    /// a request read only once whole, asked of the issuer as from this
    /// exchange's instance, its reply read to the channel's answer and that
    /// sent back, and again for the next request. Each read of the
    /// instance's takes no more than its request still lacks, so that
    /// bytes past the connection's last request are never read.
    ///
    /// # Errors
    ///
    /// [`Fault`]: a request or a reply that is no message of the channel,
    /// or either connection failed or ended within a message.
    pub fn advanced(
        &mut self,
        instance: impl AsFd,
        issuer: &mut Connection,
    ) -> Result<Turn, Fault> {
        loop {
            match &mut self.step {
                Step::Reading(bytes) => {
                    let request = match read(instance.as_fd(), bytes)? {
                        Read::Lacking => return Ok(Turn::Waits(Awaits::Request)),
                        Read::Closed => return Ok(Turn::Ended(Ended::Closed)),
                        Read::Whole(request) => request,
                    };
                    issuer.send(&issuer::call(self.cid, &request).json(), Vec::new());
                    self.step = Step::Asking(request);
                }
                Step::Asking(request) => {
                    if !issuer.flush().map_err(Fault::Issuer)? {
                        return Ok(Turn::Waits(Awaits::Call));
                    }
                    let Some(answer) = replied(issuer, request)? else {
                        return Ok(Turn::Waits(Awaits::Reply));
                    };
                    self.answered += 1;
                    let last = if !matches!(answer, Answer::Challenge(_)) {
                        Some(Ended::Answered)
                    } else if self.answered == REQUESTS {
                        Some(Ended::Exhausted)
                    } else {
                        None
                    };
                    self.step = Step::Answering {
                        bytes: answer.encoded(),
                        sent: 0,
                        last,
                    };
                }
                Step::Answering { bytes, sent, last } => {
                    let Some(left) = bytes.get(*sent..).filter(|left| !left.is_empty()) else {
                        if let Some(ended) = last {
                            return Ok(Turn::Ended(*ended));
                        }
                        self.step = Step::Reading(Vec::with_capacity(HEADER));
                        continue;
                    };
                    match retry_on_intr(|| {
                        net::sendmsg(
                            instance.as_fd(),
                            left,
                            &[],
                            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
                        )
                    }) {
                        Ok(written) => *sent += written,
                        Err(Errno::AGAIN) => return Ok(Turn::Waits(Awaits::Answer)),
                        Err(errno) => return Err(Fault::Instance(errno.into())),
                    }
                }
            }
        }
    }
}

/// What one read of a request came to.
enum Read {
    /// More of the request is to come.
    Lacking,
    /// The instance closed its connection before the request's first byte.
    Closed,
    /// The request, whole.
    Whole(Request),
}

/// The rest of a request read from `instance` into `bytes`, without
/// waiting.
fn read(instance: impl AsFd, bytes: &mut Vec<u8>) -> Result<Read, Fault> {
    taken(bytes, |room| {
        retry_on_intr(|| net::recv(instance.as_fd(), room, RecvFlags::DONTWAIT))
            .map(|(read, _)| read)
            .map_err(io::Error::from)
    })
}

/// A request of the channel read whole from `stream`: `None` where the
/// stream ended before its first byte. The first function of atomos a
/// guest's bytes reach -- the one reader of a request the exchange reads
/// with ([`Relay::advanced`]), here over a stream that waits -- public so
/// that its raw fuzz target hands it a stream that is the input
/// (C-FUZZ-2, `receive_instance_stream`); the socket stays the program's.
///
/// # Errors
///
/// [`Fault::Request`] for a header or a frame that is no request of the
/// channel, its body's length past its kind's bound among them, before the
/// body is read; [`Fault::Instance`] for a stream that failed or ended
/// within the header or the body.
pub fn request(stream: &mut impl io::Read) -> Result<Option<Request>, Fault> {
    let mut bytes = Vec::with_capacity(HEADER);
    match taken(&mut bytes, |room| stream.read(room))? {
        Read::Whole(request) => Ok(Some(request)),
        Read::Closed => Ok(None),
        // A stream that waits never lacks: it ends or fails instead.
        Read::Lacking => Err(Fault::Instance(io::ErrorKind::WouldBlock.into())),
    }
}

/// The rest of a request read into `bytes` by `receive`, which reads into
/// the room it is handed as `recv(2)` does: the header first, then as much
/// as its length says, never a byte past the request.
fn taken(
    bytes: &mut Vec<u8>,
    mut receive: impl FnMut(&mut [u8]) -> Result<usize, io::Error>,
) -> Result<Read, Fault> {
    loop {
        // The header first, then as much as its length says.
        let whole = match bytes.first_chunk::<HEADER>() {
            Some(header) => {
                HEADER
                    + Header::read(*header, Direction::Request)
                        .map_err(Fault::Request)?
                        .length
            }
            None => HEADER,
        };
        let at = bytes.len();
        if at == whole {
            return Request::read(bytes)
                .map(Read::Whole)
                .map_err(Fault::Request);
        }
        bytes.resize(whole, 0);
        let came = receive(bytes.get_mut(at..).unwrap_or_default());
        bytes.truncate(at + came.as_ref().map_or(0, |read| *read));
        match came {
            Ok(0) if at == 0 => return Ok(Read::Closed),
            Ok(0) => return Err(Fault::Instance(io::ErrorKind::UnexpectedEof.into())),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(Read::Lacking),
            Err(error) => return Err(Fault::Instance(error)),
        }
    }
}

/// The issuer's reply to `asked` read from `issuer` without waiting, as
/// the channel's answer: `None` where it has not come whole yet.
fn replied(issuer: &mut Connection, asked: &Request) -> Result<Option<Answer>, Fault> {
    loop {
        if let Some(received) = issuer.received().map_err(Fault::Issuer)? {
            return match received.message {
                Message::Reply(reply) => issuer::answer(asked, &reply)
                    .map(Some)
                    .map_err(Fault::Answer),
                Message::Call(_) => Err(Fault::Issuer(connection::Error::Unexpected("call"))),
            };
        }
        match issuer.fill().map_err(Fault::Issuer)? {
            Filled::Read => {}
            Filled::Waiting => return Ok(None),
            Filled::Ended => return Err(Fault::Issuer(connection::Error::Ended)),
        }
    }
}
