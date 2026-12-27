// SPDX-License-Identifier: Apache-2.0
//
// After calloop 0.14.5's `sources::ping` by Elinor Berger and the calloop
// contributors, under the MIT licence (ATTRIBUTION.md): its design -- an
// eventfd counted up by a ping and by the last handle's end, the two told
// apart by the counter's lowest bit -- made over `atomos-syscall`'s eventfd.

//! A wakeup another thread, or the loop itself, sends: a [`Ping`] makes its
//! [`PingSource`] call its callback at the loop's next dispatch.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::sync::Arc;

use atomos_syscall::event::{EventfdFlags, eventfd};

use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Generic, Poll, PostAction, Readiness};

/// What the last [`Ping`] adds to the counter as it is dropped: its lowest
/// bit, which no ping sets.
const ENDED: u64 = 1;

/// What a ping adds to the counter: two, so that the lowest bit stays the
/// end's alone.
const PINGED: u64 = 2;

/// A wakeup and the source it wakes: an eventfd both share, and the
/// source's callback called once at the loop's next dispatch however often
/// it was pinged in between. Once every [`Ping`] is dropped, the source
/// leaves the loop at its next dispatch -- after its callback, where it was
/// pinged before.
///
/// # Errors
///
/// [`Error::Kernel`] where the eventfd cannot be made.
pub fn make_ping() -> Result<(Ping, PingSource), Error> {
    let counter = eventfd(0, EventfdFlags::NONBLOCK).map_err(Error::kernel("eventfd"))?;
    let counter = Arc::new(File::from(counter));
    Ok((
        Ping {
            end: Arc::new(End(Arc::clone(&counter))),
        },
        PingSource {
            counter: Generic::new(counter),
        },
    ))
}

/// What wakes a [`PingSource`]: cloned and sent to any thread.
#[derive(Debug, Clone)]
pub struct Ping {
    end: Arc<End>,
}

/// The counter as the handles share it; the last one's drop tells the
/// source.
#[derive(Debug)]
struct End(Arc<File>);

/// The source a [`Ping`] wakes: its callback is handed `()`.
#[derive(Debug)]
pub struct PingSource {
    counter: Generic<Arc<File>, io::Error>,
}

impl Ping {
    /// Wakes the source at the loop's next dispatch.
    pub fn ping(&self) {
        // A write fails only where the counter is at its greatest: the
        // source is woken already.
        let _ = self.end.0.as_ref().write(&PINGED.to_ne_bytes());
    }
}

impl Drop for End {
    /// Tells the source that no handle is left.
    fn drop(&mut self) {
        // A write fails only where the counter is at its greatest, some
        // 2^63 pings unread: the end is lost then, and the source stays in
        // the loop.
        let _ = self.0.as_ref().write(&ENDED.to_ne_bytes());
    }
}

impl EventSource for PingSource {
    type Event = ();
    type Ret = ();
    /// The counter's read, which fails only where the kernel refuses it.
    type Error = io::Error;

    fn process_events<C>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: C,
    ) -> Result<PostAction, io::Error>
    where
        C: FnMut(()),
    {
        let counter = Arc::clone(self.counter.get_ref());
        self.counter.process_events(readiness, token, |_| {
            let mut count = [0; 8];
            counter.as_ref().read_exact(&mut count)?;
            let count = u64::from_ne_bytes(count);
            if count & !ENDED != 0 {
                callback(());
            }
            Ok(if count & ENDED == 0 {
                PostAction::Continue
            } else {
                PostAction::Remove
            })
        })
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.counter.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.counter.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.counter.unregister(poll)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::make_ping;
    use crate::token::Token;
    use crate::{EventSource as _, Poll, PostAction, Readiness, TokenFactory};

    /// The tokens of the registration of place `slot`.
    fn tokens(slot: u32) -> TokenFactory {
        TokenFactory::new(Token::first(slot, 0).registration())
    }

    /// The tokens one wait of `poll` reports.
    fn ready(poll: &mut Poll) -> Vec<Token> {
        let mut ready = Vec::new();
        poll.wait(Some(Duration::ZERO), &mut ready).expect("waited");
        ready.into_iter().map(|(token, _)| token).collect()
    }

    #[test]
    fn a_ping_wakes_its_source_under_each_registration_until_unregistered() {
        let mut poll = Poll::new().expect("a poll");
        let (ping, mut source) = make_ping().expect("a ping");
        assert!(format!("{ping:?} {source:?}").starts_with("Ping"));
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        assert_eq!(ready(&mut poll), []);
        ping.ping();
        assert_eq!(ready(&mut poll), [Token::first(1, 0)]);
        source
            .reregister(&mut poll, &mut tokens(2))
            .expect("renumbered");
        assert_eq!(ready(&mut poll), [Token::first(2, 0)]);
        // Another's token is not its own: the ping waits on.
        let mut woken = 0;
        let others = source.process_events(Readiness::EMPTY, Token::first(1, 0), |()| woken += 1);
        assert_eq!(others.ok(), Some(PostAction::Continue));
        let ours = source.process_events(Readiness::EMPTY, Token::first(2, 0), |()| woken += 1);
        assert_eq!((ours.ok(), woken), (Some(PostAction::Continue), 1));
        source.unregister(&mut poll).expect("unregistered");
        ping.ping();
        assert_eq!(ready(&mut poll), []);
    }
}
