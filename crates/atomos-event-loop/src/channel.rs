// SPDX-License-Identifier: Apache-2.0

//! Follows `calloop`: `src/sources/channel.rs`; bounded, and refusing rather
//! than waiting when full.
//!
//! Values sent from any thread to the loop: a bounded [`channel`] whose
//! source hands each value to its callback, woken by a [`Ping`].

use std::io;
use std::num::NonZeroUsize;
use std::sync::mpsc::{self, TrySendError};

use crate::ping::{Ping, PingSource, make_ping};
use crate::token::{Token, TokenFactory};
use crate::{Error, EventSource, Poll, PostAction, Readiness};

/// A channel of at most `bound` values sent and not yet handed to the
/// callback, and its source. [`Sender::send`] never waits: into a full
/// channel it refuses the value and hands it back, so that no thread -- the
/// loop's own least of all -- is held up by a callback that has not run
/// yet. The source hands every value to its callback in the order sent, at
/// most `bound` of them at one dispatch; once every [`Sender`] is dropped
/// and what they sent handed over, its callback is told
/// [`Received::Closed`] and it leaves the loop.
///
/// # Errors
///
/// [`Error::Kernel`] where its [`Ping`] cannot be made.
pub fn channel<T>(bound: NonZeroUsize) -> Result<(Sender<T>, Channel<T>), Error> {
    let (values, receiver) = mpsc::sync_channel(bound.get());
    let (ping, source) = make_ping()?;
    Ok((
        Sender { values, ping },
        Channel {
            receiver,
            bound: bound.get(),
            source,
        },
    ))
}

/// What sends values to a [`Channel`]: cloned and sent to any thread.
#[derive(Debug)]
pub struct Sender<T> {
    // Dropped before the ping, so that the source, told that the last
    // sender is gone, finds the channel closed.
    values: mpsc::SyncSender<T>,
    ping: Ping,
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self {
            values: self.values.clone(),
            ping: self.ping.clone(),
        }
    }
}

atomos_error::error! {
    /// Why a value was not sent: the value itself, handed back.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Refused<T> {
        /// The channel holds as many values as its bound.
        Full(T),
        /// The channel's source is gone, and nothing reads the channel.
        Closed(T),
    }
}

impl<T> std::fmt::Display for Refused<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full(..) => formatter.write_str("the channel is full"),
            Self::Closed(..) => formatter.write_str("nothing reads the channel"),
        }
    }
}

impl<T> Sender<T> {
    /// Sends `value`, and wakes the source.
    ///
    /// # Errors
    ///
    /// [`Refused`], with `value`, where the channel is full or its source is
    /// gone.
    pub fn send(&self, value: T) -> Result<(), Refused<T>> {
        self.values
            .try_send(value)
            .map_err(|refused| match refused {
                TrySendError::Full(value) => Refused::Full(value),
                TrySendError::Disconnected(value) => Refused::Closed(value),
            })?;
        self.ping.ping();
        Ok(())
    }
}

/// What a [`Channel`]'s callback is handed.
#[derive(Debug, PartialEq, Eq)]
pub enum Received<T> {
    /// A value sent.
    Value(T),
    /// Every sender is gone and everything sent was handed over: the
    /// source leaves the loop.
    Closed,
}

/// The source of a [`channel`]: its callback is handed each value sent,
/// then [`Received::Closed`].
#[derive(Debug)]
pub struct Channel<T> {
    receiver: mpsc::Receiver<T>,
    bound: usize,
    source: PingSource,
}

impl<T> EventSource for Channel<T> {
    type Event = Received<T>;
    type Ret = ();
    /// Its ping's.
    type Error = io::Error;

    fn process_events<C>(
        &mut self,
        readiness: Readiness,
        token: Token,
        mut callback: C,
    ) -> Result<PostAction, io::Error>
    where
        C: FnMut(Received<T>),
    {
        let Self {
            receiver,
            bound,
            source,
        } = self;
        // What was there when the ping came: each value sent before it was
        // read, the bound at most; one sent later pings again. The end is
        // read with every ping before it, as each sender pings before it is
        // dropped: nothing sent is left once it is told.
        let action = source.process_events(readiness, token, |()| {
            for value in receiver.try_iter().take(*bound) {
                callback(Received::Value(value));
            }
        })?;
        if action == PostAction::Remove {
            callback(Received::Closed);
        }
        Ok(action)
    }

    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.source.register(poll, tokens)
    }

    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        self.source.reregister(poll, tokens)
    }

    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error> {
        self.source.unregister(poll)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use super::{Received, Refused, channel};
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
    fn a_channel_s_source_is_woken_by_a_send_under_each_registration_until_unregistered() {
        let mut poll = Poll::new().expect("a poll");
        let (sender, mut source) = channel(NonZeroUsize::MIN).expect("a channel");
        assert!(format!("{sender:?} {source:?}").starts_with("Sender"));
        source
            .register(&mut poll, &mut tokens(1))
            .expect("registered");
        sender.send('a').expect("sent");
        source
            .reregister(&mut poll, &mut tokens(2))
            .expect("renumbered");
        assert_eq!(ready(&mut poll), [Token::first(2, 0)]);
        let mut received = Vec::new();
        let handed = source.process_events(Readiness::EMPTY, Token::first(2, 0), |value| {
            received.push(value);
        });
        assert_eq!(handed.ok(), Some(PostAction::Continue));
        assert_eq!(received, [Received::Value('a')]);
        source.unregister(&mut poll).expect("unregistered");
        sender.send('b').expect("sent");
        assert_eq!(ready(&mut poll), []);
    }

    #[test]
    fn a_refusal_says_why_and_hands_the_value_back() {
        assert_eq!(Refused::Full(1).to_string(), "the channel is full");
        assert_eq!(Refused::Closed(1).to_string(), "nothing reads the channel");
    }
}
