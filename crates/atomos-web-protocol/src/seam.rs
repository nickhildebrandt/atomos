// SPDX-License-Identifier: Apache-2.0

//! The seam: the one channel between the surface and the engine host, a
//! `SOCK_SEQPACKET` pair the surface makes and whose other end it hands the
//! engine host as an inherited descriptor -- no path in the file system,
//! so no other program can connect --, one message a record, descriptors
//! beside it.
//!
//! [`Seam::send`] encodes a message and sends it with exactly the
//! descriptors it names; [`Seam::receive`] reads the next record as
//! untrusted input: its bytes decoded by the one generated reader, and the
//! descriptors that came held to the ones the message names -- as many,
//! and each of its kind: a sealed memory file sealed with every seal, a
//! socket a socket --, so that a peer can neither slip a descriptor past a
//! message, nor name one it did not send, nor hand a memory file it may
//! still change.
//!
//! Each side's first message is its hello, which compares the schema's
//! digest before anything else. The greeting is two steps an event loop
//! drives, each taken once and in its turn, the deadline the caller's:
//! the surface sends its hello ([`Seam::send_hello`]) and reads the engine
//! host's when the seam is readable ([`Seam::read_hello`]); the engine's
//! side, which tests stand in for, reads first and answers. A read that
//! finds nothing yet on a socket that does not wait may be made again;
//! every other failure refuses the seam for good, and until both hellos
//! have passed an end neither sends nor receives another message
//! ([`Error::Ungreeted`]).

use std::cell::Cell;
use std::marker::PhantomData;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use atomos_confinement::channel::{self, Bounds, Channel};
use atomos_confinement::sealed;
use atomos_secret::Zeroize as _;

use crate::wire::{self, Descriptor as _, Item, Kind, Malformed, Socket, Unwritable};
use crate::{Command, Event, HelloEngine, HelloSurface, MOST_MESSAGE, SCHEMA_DIGEST};

/// The most descriptors one message names: the kernel's `SCM_MAX_FD`.
pub const MOST_DESCRIPTORS: usize = channel::MOST_DESCRIPTORS;

/// The channel's bounds: one message, and the descriptors one record
/// carries.
const BOUNDS: Bounds = Bounds {
    bytes: MOST_MESSAGE,
    descriptors: MOST_DESCRIPTORS,
};

/// Where an end is in the greeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Nothing sent or read yet.
    Fresh,
    /// The surface's hello sent; the engine host's not read yet.
    HelloSent,
    /// The surface's hello read on the engine's side; its own not sent
    /// yet.
    HelloRead,
    /// Both hellos of this schema passed: messages flow.
    Greeted,
    /// The greeting failed: the end is done with.
    Refused,
}

/// One end of the seam: it sends `Out` and receives `In`.
#[derive(Debug)]
pub struct Seam<Out, In> {
    /// The channel.
    channel: Channel,
    /// Where the end is in the greeting.
    stage: Cell<Stage>,
    /// What it sends and receives.
    messages: PhantomData<fn(Out) -> In>,
}

/// The surface's end: it sends commands and receives events.
pub type Surface = Seam<Command, Event>;

/// The engine host's end, which the tests stand in for: it sends events
/// and receives commands.
pub type Engine = Seam<Event, Command>;

/// A message received, and the descriptors that came beside it, each
/// owned, in the order the message names them, each of its kind.
#[derive(Debug)]
pub struct Received<T> {
    /// The message.
    pub message: T,
    /// The descriptors.
    pub descriptors: Vec<OwnedFd>,
}

atomos_error::error! {
    /// Why the seam failed: the surface ends the engine host on every one.
    #[derive(Debug)]
    pub enum Error {
        /// The channel failed, or a record broke its bounds.
        #[error("the seam's channel failed")]
        Channel(#[source] channel::Error),
        /// A message to send breaks the schema.
        #[error("a message that cannot be written")]
        Unwritable(#[source] Unwritable),
        /// A record received is no message of the protocol.
        #[error("a record that is no message of the protocol")]
        Malformed(#[source] Malformed),
        /// The descriptors beside a message are not as many as it names.
        #[error("{came} descriptors beside a message that names {named}")]
        Descriptors {
            /// How many the message names.
            named: usize,
            /// How many came, or are to be sent.
            came: usize,
        },
        /// A descriptor the message names as a sealed memory file is no
        /// memory file sealed with every seal.
        #[error("descriptor {index}, named as a sealed memory file, is not one")]
        Unsealed {
            /// Its index among the message's descriptors.
            index: usize,
            /// What the check found.
            #[source]
            source: sealed::Error,
        },
        /// A descriptor the message names as a socket is none.
        #[error("descriptor {index}, named as a socket, is none")]
        NoSocket {
            /// Its index among the message's descriptors.
            index: usize,
            /// What the check found.
            #[source]
            source: channel::Error,
        },
        /// The peer's first message is no hello of this schema.
        #[error("the peer's first message is {0}")]
        Greeting(Greeting),
        /// The peer closed its end.
        #[error("the peer closed the seam")]
        Closed,
        /// A message sent or received before the greeting has passed.
        #[error("a message before the greeting")]
        Ungreeted,
        /// A step of the greeting taken out of its turn: twice, or after the
        /// greeting passed.
        #[error("a step of the greeting out of its turn, the end being {0:?}")]
        OutOfTurn(Stage),
        /// The end's greeting failed: it is done with.
        #[error("the seam was refused at its greeting")]
        Refused,
    }
}

atomos_error::error! {
    /// What the peer's first message was instead of a hello of this schema.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Greeting {
        /// Another message.
        #[error("another message than a hello")]
        Other,
        /// A hello of another schema: the peer was built from another one.
        #[error("a hello of another schema")]
        Schema,
    }
}

/// A seam's two ends: the surface's, and the engine host's it hands down.
///
/// # Errors
///
/// The kernel's refusal to make the pair.
pub fn pair() -> Result<(Surface, Engine), Error> {
    let (surface, engine) = Channel::pair(BOUNDS).map_err(Error::Channel)?;
    Ok((Seam::new(surface), Seam::new(engine)))
}

impl<Out: Item, In: Item> Seam<Out, In> {
    /// The end over `channel`.
    const fn new(channel: Channel) -> Self {
        Self {
            channel,
            stage: Cell::new(Stage::Fresh),
            messages: PhantomData,
        }
    }

    /// The end over `socket`, one a parent handed down.
    ///
    /// # Errors
    ///
    /// A descriptor that is no `SOCK_SEQPACKET` socket.
    pub fn of(socket: OwnedFd) -> Result<Self, Error> {
        Channel::of(socket, BOUNDS)
            .map(Self::new)
            .map_err(Error::Channel)
    }

    /// Where the end is in the greeting.
    #[must_use]
    pub fn stage(&self) -> Stage {
        self.stage.get()
    }

    /// `message` sent, `descriptors` beside it: exactly as many as it
    /// names, in its order.
    ///
    /// # Errors
    ///
    /// A message before the greeting or after its refusal, one that breaks
    /// the schema, another count of descriptors than it names -- each
    /// refused before anything is sent -- or the channel's failure: the
    /// peer gone.
    pub fn send(&self, message: &Out, descriptors: &[BorrowedFd<'_>]) -> Result<(), Error> {
        self.after_greeting()?;
        self.put(message, descriptors)
    }

    /// The next message, or none where the peer has closed its end.
    ///
    /// # Errors
    ///
    /// A read before the greeting or after its refusal, the channel's
    /// failure, a record that is no message, or descriptors beside it other
    /// than it names, each closed.
    pub fn receive(&self) -> Result<Option<Received<In>>, Error> {
        self.after_greeting()?;
        self.take()
    }

    /// Nothing, once the greeting has passed.
    fn after_greeting(&self) -> Result<(), Error> {
        match self.stage.get() {
            Stage::Greeted => Ok(()),
            Stage::Refused => Err(Error::Refused),
            Stage::Fresh | Stage::HelloSent | Stage::HelloRead => Err(Error::Ungreeted),
        }
    }

    /// Nothing, where the end is at `stage`: the step of the greeting that
    /// takes it from there is its next.
    fn in_turn(&self, stage: Stage) -> Result<(), Error> {
        match self.stage.get() {
            now if now == stage => Ok(()),
            Stage::Refused => Err(Error::Refused),
            now => Err(Error::OutOfTurn(now)),
        }
    }

    /// The end at `next` where `step` passed, refused for good where it
    /// failed -- but for a read that found nothing yet, which leaves it
    /// where it was.
    fn stepped<T>(&self, step: Result<T, Error>, next: Stage) -> Result<T, Error> {
        match &step {
            Ok(_) => self.stage.set(next),
            Err(Error::Channel(error)) if error.would_block() => {}
            Err(_) => self.stage.set(Stage::Refused),
        }
        step
    }

    /// `message` sent, `descriptors` beside it, the greeting's or after it.
    fn put(&self, message: &Out, descriptors: &[BorrowedFd<'_>]) -> Result<(), Error> {
        let encoded = wire::encode(message).map_err(Error::Unwritable)?;
        if encoded.descriptors.len() != descriptors.len() {
            return Err(Error::Descriptors {
                named: encoded.descriptors.len(),
                came: descriptors.len(),
            });
        }
        self.channel
            .send(&encoded.bytes, descriptors)
            .map_err(Error::Channel)
    }

    /// The next message, the greeting's or after it, or none where the
    /// peer has closed its end. The record's bytes are wiped once they are
    /// decoded, whatever the outcome: they may hold a secret or a person's
    /// data, which the message decoded holds in its own types.
    fn take(&self) -> Result<Option<Received<In>>, Error> {
        let Some(mut record) = self.channel.receive().map_err(Error::Channel)? else {
            return Ok(None);
        };
        let decoded = wire::decode::<In>(&record.bytes);
        record.bytes.zeroize();
        let decoded = decoded.map_err(Error::Malformed)?;
        if decoded.descriptors.len() != record.descriptors.len() {
            return Err(Error::Descriptors {
                named: decoded.descriptors.len(),
                came: record.descriptors.len(),
            });
        }
        for (index, (kind, descriptor)) in decoded
            .descriptors
            .iter()
            .zip(&record.descriptors)
            .enumerate()
        {
            match kind {
                Kind::SealedFile => sealed::check(descriptor.as_fd())
                    .map_err(|source| Error::Unsealed { index, source })?,
                Kind::Socket => channel::socket(descriptor.as_fd())
                    .map_err(|source| Error::NoSocket { index, source })?,
            }
        }
        Ok(Some(Received {
            message: decoded.value,
            descriptors: record.descriptors,
        }))
    }

    /// The peer's hello: its close is an error here.
    fn hello(&self) -> Result<Received<In>, Error> {
        self.take()?.ok_or(Error::Closed)
    }
}

impl Surface {
    /// The surface's hello sent: the schema's digest, and the engine's
    /// Wayland connection where it has one. The greeting's first step,
    /// taken once on a fresh end.
    ///
    /// # Errors
    ///
    /// A step out of its turn, or the seam's failure, which refuses it.
    pub fn send_hello(&self, display: Option<BorrowedFd<'_>>) -> Result<(), Error> {
        self.in_turn(Stage::Fresh)?;
        let hello = HelloEngine {
            schema: SCHEMA_DIGEST.to_vec(),
            display: display.map(|_| Socket::at(0)),
        };
        let descriptors: Vec<BorrowedFd<'_>> = display.into_iter().collect();
        let sent = self.put(&Command::HelloEngine(hello), &descriptors);
        self.stepped(sent, Stage::HelloSent)
    }

    /// The engine host's hello read, its digest this schema's: Chromium's
    /// version. The greeting's last step, taken when the seam is readable;
    /// a socket that does not wait and holds nothing yet leaves it to be
    /// taken again.
    ///
    /// # Errors
    ///
    /// A step out of its turn, nothing yet ([`channel::Error::would_block`]),
    /// or -- refusing the seam for good -- the seam's failure or a first
    /// message that is no hello of this schema, after which the surface
    /// ends the engine host.
    pub fn read_hello(&self) -> Result<String, Error> {
        self.in_turn(Stage::HelloSent)?;
        let read = self.hello().and_then(|received| match received.message {
            Event::HelloSurface(HelloSurface { schema, engine }) if schema == SCHEMA_DIGEST => {
                Ok(engine)
            }
            Event::HelloSurface(_) => Err(Error::Greeting(Greeting::Schema)),
            _ => Err(Error::Greeting(Greeting::Other)),
        });
        self.stepped(read, Stage::Greeted)
    }
}

impl Engine {
    /// The surface's hello read, its digest this schema's: the engine's
    /// Wayland connection where it sent one. The engine's side's first
    /// step, which the tests stand in for; a socket that does not wait and
    /// holds nothing yet leaves it to be taken again.
    ///
    /// # Errors
    ///
    /// A step out of its turn, nothing yet, or -- refusing the seam for
    /// good -- the seam's failure or a first message that is no hello of
    /// this schema: then nothing is sent.
    pub fn read_hello(&self) -> Result<Option<OwnedFd>, Error> {
        self.in_turn(Stage::Fresh)?;
        let read = self.hello().and_then(|received| match received.message {
            Command::HelloEngine(HelloEngine { schema, .. }) if schema == SCHEMA_DIGEST => {
                Ok(received.descriptors.into_iter().next())
            }
            Command::HelloEngine(_) => Err(Error::Greeting(Greeting::Schema)),
            _ => Err(Error::Greeting(Greeting::Other)),
        });
        self.stepped(read, Stage::HelloRead)
    }

    /// The engine's hello sent with `engine`, Chromium's version: the
    /// greeting's last step on the engine's side.
    ///
    /// # Errors
    ///
    /// A step out of its turn, or the seam's failure, which refuses it.
    pub fn send_hello(&self, engine: &str) -> Result<(), Error> {
        self.in_turn(Stage::HelloRead)?;
        let hello = HelloSurface {
            schema: SCHEMA_DIGEST.to_vec(),
            engine: engine.to_owned(),
        };
        let sent = self.put(&Event::HelloSurface(hello), &[]);
        self.stepped(sent, Stage::Greeted)
    }
}

impl<Out, In> AsFd for Seam<Out, In> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.channel.as_fd()
    }
}

impl<Out, In> From<Seam<Out, In>> for OwnedFd {
    fn from(seam: Seam<Out, In>) -> Self {
        Self::from(seam.channel)
    }
}
