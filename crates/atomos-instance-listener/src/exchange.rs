// SPDX-License-Identifier: Apache-2.0

//! One connection's exchange as a source of the program's loop: the
//! instance's connection and the issuer's, each waited for what the
//! exchange awaits of it ([`Awaits`]) and the other for its hang-up alone,
//! and the exchange's deadline, a timer of the loop reckoned on its clock
//! (atomos-monotonic's). Each readiness takes the exchange as far as its
//! sockets let it at once ([`Relay::advanced`]); its end -- as the
//! exchange ended, at a fault, at the other side's hang-up, or at its
//! deadline, whatever it waited for -- is handed to the program once, and
//! the source leaves the loop with both connections and the instance's
//! place in the census.
//!
//! What a socket is waited for changes in the loop's set at once, through
//! its holder's end ([`atomos_event_loop::Watching`]), never by
//! registering the source again: a change the kernel refuses ends this
//! exchange alone ([`Fault::Unwatched`]), never the loop.
//!
//! A hang-up is what the kernel reports as one (`EPOLLHUP`, or a failure
//! of the socket's, `EPOLLERR`): a Unix socket whose peer closed -- the
//! issuer's, or an instance's in the tests. A vsock peer that closes is
//! reported as its shutdown alone (`EPOLLRDHUP`, `af_vsock.c`'s
//! `vsock_poll`), as a peer that only ended its sending is, which may still
//! read its answer: so a guest gone while its issuer is asked is not told
//! from one that waits, and its exchange ends at the answer's sending
//! (`EPIPE`) or at its deadline, its place held until then.

use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::time::Duration;

use atomos_event_loop::{
    EventSource, Generic, Interest, Poll, PostAction, Readiness, TimeoutAction, Timer, Token,
    TokenFactory,
};
use atomos_serving::Place;
use atomos_varlink::connection::Connection;

use crate::relay::{Awaits, Ended, Fault, Party, Relay, Turn};

/// An exchange in the loop: its two connections, its deadline, where it
/// stands, and its instance's place among the connections the program
/// holds, given back as the exchange is dropped.
#[derive(Debug)]
pub struct Exchange {
    /// The instance's connection.
    instance: Generic<Rc<OwnedFd>, Infallible>,
    /// A second descriptor of the issuer's connection's socket, which the
    /// loop waits on: the connection holds the first.
    issuer: Generic<Rc<OwnedFd>, Infallible>,
    /// The issuer's connection, which does not wait.
    asking: Connection,
    deadline: Timer,
    relay: Relay,
    /// What the exchange waits for.
    awaits: Awaits,
    /// The instance's place in the program's census, held as long as the
    /// exchange.
    _place: Place,
}

impl Exchange {
    /// The exchange of the instance whose context ID is `cid` on
    /// `instance`, its connection, asking the issuer over `asking`, whose
    /// socket's second descriptor `watched` is, within `within` of its
    /// registration; holding `place`.
    #[must_use]
    pub fn new(
        instance: OwnedFd,
        cid: u32,
        (asking, watched): (Connection, OwnedFd),
        place: Place,
        within: Duration,
    ) -> Self {
        Self {
            instance: Generic::with_interest(Rc::new(instance), Interest::READ),
            issuer: Generic::with_interest(Rc::new(watched), Interest::HANG_UP),
            asking,
            deadline: Timer::from_duration(within),
            relay: Relay::new(cid),
            awaits: Awaits::Request,
            _place: place,
        }
    }

    /// What its sockets are waited for, as `awaits` says: the one it
    /// awaits for that, the other for its hang-up alone -- at once.
    fn awaiting(&mut self, awaits: Awaits) -> Result<(), atomos_event_loop::Error> {
        let interest = if awaits.writable() {
            Interest::WRITE
        } else {
            Interest::READ
        };
        let (instance, issuer) = match awaits.party() {
            Party::Instance => (interest, Interest::HANG_UP),
            Party::Issuer => (Interest::HANG_UP, interest),
        };
        self.awaits = awaits;
        self.instance.watching().watch(instance)?;
        self.issuer.watching().watch(issuer)
    }

    /// The exchange taken on by a readiness of its sockets: how it ended,
    /// where it did.
    fn advanced(&mut self, instance: bool, issuer: bool) -> Result<Option<Ended>, Fault> {
        // A socket not awaited is told only of its hang-up or failure.
        let unawaited = match self.awaits.party() {
            Party::Instance => issuer.then_some(Party::Issuer),
            Party::Issuer => instance.then_some(Party::Instance),
        };
        if let Some(party) = unawaited {
            return Err(Fault::HungUp(party));
        }
        match self
            .relay
            .advanced(&**self.instance.get_ref(), &mut self.asking)?
        {
            Turn::Waits(awaits) => self
                .awaiting(awaits)
                .map(|()| None)
                .map_err(Fault::Unwatched),
            Turn::Ended(ended) => Ok(Some(ended)),
        }
    }
}

impl EventSource for Exchange {
    /// How the exchange ended, handed once.
    type Event = Result<Ended, Fault>;
    type Ret = ();
    /// A failure ends the exchange alone, and fails nothing.
    type Error = Infallible;

    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: F,
    ) -> Result<PostAction, Infallible>
    where
        F: FnMut(Result<Ended, Fault>),
    {
        let mut late = false;
        self.deadline.process_events(readiness, token, |_| {
            late = true;
            TimeoutAction::Drop
        })?;
        // Each socket's own source says whether the event is its own.
        let (mut instance, mut issuer) = (false, false);
        self.instance.process_events(readiness, token, |_| {
            instance = true;
            Ok(PostAction::Continue)
        })?;
        self.issuer.process_events(readiness, token, |_| {
            issuer = true;
            Ok(PostAction::Continue)
        })?;
        let ended = if late {
            Some(Err(Fault::Late(self.awaits.party())))
        } else if instance || issuer {
            self.advanced(instance, issuer).transpose()
        } else {
            None
        };
        Ok(match ended {
            Some(ended) => {
                callback(ended);
                PostAction::Remove
            }
            None => PostAction::Continue,
        })
    }

    /// Registers both sockets with what they are waited for now, and the
    /// deadline, whether they were registered before or not -- one way for
    /// an insertion and a registration again, as atomos-serving's
    /// `Accepting` has it. The deadline is kept as it was first reckoned.
    fn register(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.instance.reregister(poll, tokens)?;
        self.issuer.reregister(poll, tokens)?;
        self.deadline.register(poll, tokens)
    }

    fn reregister(
        &mut self,
        poll: &mut Poll,
        tokens: &mut TokenFactory,
    ) -> Result<(), atomos_event_loop::Error> {
        self.register(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), atomos_event_loop::Error> {
        self.instance.unregister(poll)?;
        self.issuer.unregister(poll)?;
        self.deadline.unregister(poll)
    }
}
