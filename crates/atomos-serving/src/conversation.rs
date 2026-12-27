// SPDX-License-Identifier: Apache-2.0

//! A connection as a source of its service's loop: its stream waited for
//! until it has something to read, and until it has room to write too for
//! as long as the service has something queued to send on it -- never
//! longer, as a socket with room is ready at every wait. Once what is
//! queued reaches the service's high water, the stream is waited for until
//! it has room to write alone, and read again only once the queue fell
//! below it: a peer that asks without end and never reads its answers holds
//! no more than the high water and one read of the service's. A connection
//! that fails ends alone: its callback says it and ends it, and the loop
//! and every other connection go on.

use std::cell::Cell;
use std::convert::Infallible;
use std::num::NonZeroUsize;
use std::os::fd::AsFd;
use std::rc::Rc;

use atomos_event_loop::{
    EventSource, Generic, Interest, Poll, PostAction, Readiness, Token, TokenFactory,
};

/// What a connection's callback says of it once it has read and written
/// what it could.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    /// It goes on; `queued` is how many bytes wait to be sent on it.
    Going {
        /// The bytes that wait to be sent.
        queued: usize,
    },
    /// It ended: its peer hung up, it failed, or the service ended it.
    Ended,
}

/// How many bytes a service lets wait to be sent on one connection before
/// it reads nothing more from it: its back-pressure on a peer that asks
/// faster than it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighWater(NonZeroUsize);

impl HighWater {
    /// `bytes` queued at most before the connection is no longer read.
    #[must_use]
    pub const fn new(bytes: NonZeroUsize) -> Self {
        Self(bytes)
    }

    /// The bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.0.get()
    }
}

/// How many bytes a connection has queued to send, shared between its
/// source and the service, and its high water: set by a callback of
/// another connection's that queued something on it, after which the
/// service asks the loop to register its source again
/// ([`atomos_event_loop::LoopHandle::update`]).
#[derive(Debug, Clone)]
pub struct Queued {
    queued: Rc<Cell<usize>>,
    high: HighWater,
}

impl Queued {
    /// Nothing queued yet, on a connection read no further once `high` is
    /// reached.
    #[must_use]
    pub fn new(high: HighWater) -> Self {
        Self {
            queued: Rc::default(),
            high,
        }
    }

    /// `bytes` wait to be sent; whether that changed what its connection
    /// is waited for -- its source then to be registered again.
    #[must_use]
    pub fn set(&self, bytes: usize) -> bool {
        let before = self.interest();
        self.queued.set(bytes);
        self.interest() != before
    }

    /// What its connection is waited for: to read alone while nothing is
    /// queued, to read and to write below the high water, and to write
    /// alone from it on.
    fn interest(&self) -> Interest {
        match self.queued.get() {
            0 => Interest::READ,
            queued if queued < self.high.bytes() => Interest::BOTH,
            _ => Interest::WRITE,
        }
    }
}

/// A connection's stream as a source: its callback is handed what the
/// stream is ready for, reads -- only where it is told the stream is
/// readable -- and writes what it can without waiting, and says how much
/// is still queued; the source waits for room to write while something is,
/// and for that alone once it reaches its high water, and leaves the loop
/// once its callback says the connection ended. A hang-up or a failure is
/// told as readable and writable whatever it waits for, so a peer gone is
/// read as gone. The callback has no failure to return: a read or a write
/// that fails is that connection's end ([`Turn::Ended`]), said by the
/// service, never the loop's -- one peer that resets its end stops no
/// other.
#[derive(Debug)]
pub struct Conversation<S: AsFd> {
    descriptor: Generic<S, Infallible>,
    queued: Queued,
}

impl<S: AsFd> Conversation<S> {
    /// `stream` as a source, waited for as `queued` says
    /// ([`Queued`]).
    pub fn new(stream: S, queued: Queued) -> Self {
        Self {
            descriptor: Generic::with_interest(stream, queued.interest()),
            queued,
        }
    }
}

impl<S: AsFd> EventSource for Conversation<S> {
    /// What the stream was ready for.
    type Event = Readiness;
    type Ret = Turn;
    type Error = Infallible;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(Readiness) -> Turn,
    {
        // Its one descriptor's event, which the callback is always handed:
        // the turn before it is what the source waits for now.
        let mut turn = Turn::Going {
            queued: self.queued.queued.get(),
        };
        self.descriptor.process_events(readiness, token, |ready| {
            turn = callback(ready);
            Ok(PostAction::Continue)
        })?;
        match turn {
            Turn::Ended => Ok(PostAction::Remove),
            // What it is waited for is set anew from the queue: changed by
            // this turn, or by the service since the last registration.
            Turn::Going { queued } => Ok(
                if self.queued.set(queued) || self.queued.interest() != self.descriptor.interest() {
                    PostAction::Reregister
                } else {
                    PostAction::Continue
                },
            ),
        }
    }

    fn register(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.descriptor.set_interest(self.queued.interest());
        self.descriptor.register(poll, tokens)
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.descriptor.set_interest(self.queued.interest());
        self.descriptor.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.descriptor.unregister(poll)
    }
}
