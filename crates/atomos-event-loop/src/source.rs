// SPDX-License-Identifier: Apache-2.0
//
// From calloop 0.14.5's `sources` by Elinor Berger and the calloop
// contributors, under the MIT licence (ATTRIBUTION.md); cut down to what
// atomos's sources use. Of its extra lifecycle events `before_sleep` alone,
// asked of the sources that say they hold events of their own.

//! What a source is, and what the loop does with one after its events.

use std::cell::RefCell;

use crate::token::{Token, TokenFactory};
use crate::{Error, Poll, Readiness};

/// What a source asks of the loop once it has processed its events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostAction {
    /// Nothing: it goes on as it is.
    Continue,
    /// It is registered again, as it changed what it waits for.
    Reregister,
    /// It leaves the loop.
    Remove,
}

/// A source of events: one or more descriptors and timers registered with
/// the loop's [`Poll`], and what is made of their readiness for the
/// callback it was inserted with.
///
/// A source made of others hands each the same [`Poll`] and
/// [`TokenFactory`], and each of its events to every part: a part tells
/// its own by the [`Token`] it registered with.
pub trait EventSource {
    /// What the callback is handed.
    type Event;
    /// What the callback returns to the source.
    type Ret;
    /// What processing its events fails with: the source's own type, which
    /// the loop's [`Error::Source`] carries as its cause --
    /// [`Infallible`](std::convert::Infallible) for a source that cannot
    /// fail.
    type Error: std::error::Error + Send + Sync + 'static;

    /// The events of `token`, where it is one of this source's, made and
    /// handed to `callback`: `readiness` is what its descriptor was ready
    /// for, [`Readiness::EMPTY`] for a timer's.
    ///
    /// # Errors
    ///
    /// What reading the source failed with, or its callback; the loop's
    /// dispatch returns it as [`Error::Source`], and ends.
    fn process_events<F>(
        &mut self,
        readiness: Readiness,
        token: Token,
        callback: F,
    ) -> Result<PostAction, Self::Error>
    where
        F: FnMut(Self::Event) -> Self::Ret;

    /// Its descriptors and timers registered with `poll`, each with a token
    /// of `tokens`.
    ///
    /// # Errors
    ///
    /// What the kernel refused, or [`Error::Exhausted`].
    fn register(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error>;

    /// Registered again, as what it waits for changed; its tokens are taken
    /// anew from `tokens`, in the same order as at its registration.
    ///
    /// # Errors
    ///
    /// What the kernel refused, or [`Error::Exhausted`].
    fn reregister(&mut self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error>;

    /// Its descriptors and timers no longer registered.
    ///
    /// # Errors
    ///
    /// What the kernel refused.
    fn unregister(&mut self, poll: &mut Poll) -> Result<(), Error>;

    /// Whether the loop asks the source before each of its waits
    /// ([`EventSource::before_sleep`]): only a source that may hold events
    /// none of its descriptors tells is asked, so that a loop of many
    /// sources pays for the few (calloop's `NEEDS_EXTRA_LIFECYCLE_EVENTS`).
    const ASKED_BEFORE_SLEEP: bool = false;

    /// Asked before each wait of the loop, where the source says so
    /// ([`EventSource::ASKED_BEFORE_SLEEP`]): whether it holds events
    /// already that none of its descriptors will tell -- what a reader took
    /// in with something else, a whole message read while a call waited.
    /// Where it does, the loop does not wait, and hands it those events in
    /// the same dispatch, before what the wait brought: as readable, by the
    /// token of its first part, the first its registration took -- together
    /// with what the wait found that part ready for, once (calloop's
    /// `before_sleep`). A source out of the polling ([`crate::LoopHandle::disable`])
    /// holds nothing: its events would be handed to no part.
    ///
    /// # Errors
    ///
    /// What the source could not be asked for -- [`Error::Busy`] for one
    /// whose state is borrowed elsewhere --, which the loop's dispatch
    /// returns before it waits, and ends.
    fn before_sleep(&mut self) -> Result<bool, Error> {
        Ok(false)
    }
}

/// A source in the loop with its callback, the data the loop's dispatch is
/// handed passed on to it.
pub(crate) struct Inserted<S, F> {
    pub(crate) source: S,
    pub(crate) callback: F,
}

/// A source in the loop, whatever its type: what the loop keeps. It is
/// registered before it is kept ([`EventSource::register`]), and again
/// where it is enabled after it was disabled.
pub(crate) trait Dispatch<Data> {
    /// The source's events of `token` handed to its callback.
    fn process_events(
        &self,
        readiness: Readiness,
        token: Token,
        data: &mut Data,
    ) -> Result<PostAction, Error>;

    /// [`EventSource::register`].
    fn register(&self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error>;

    /// [`EventSource::reregister`].
    fn reregister(&self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error>;

    /// [`EventSource::unregister`].
    fn unregister(&self, poll: &mut Poll) -> Result<(), Error>;

    /// [`EventSource::before_sleep`].
    fn before_sleep(&self) -> Result<bool, Error>;
}

impl<Data, S, F> Dispatch<Data> for RefCell<Inserted<S, F>>
where
    S: EventSource,
    F: FnMut(S::Event, &mut Data) -> S::Ret,
{
    fn process_events(
        &self,
        readiness: Readiness,
        token: Token,
        data: &mut Data,
    ) -> Result<PostAction, Error> {
        let mut inserted = self.try_borrow_mut().map_err(|_| Error::Busy)?;
        let Inserted { source, callback } = &mut *inserted;
        source
            .process_events(readiness, token, |event| callback(event, data))
            .map_err(Error::source)
    }

    fn register(&self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        let mut inserted = self.try_borrow_mut().map_err(|_| Error::Busy)?;
        inserted.source.register(poll, tokens)
    }

    fn reregister(&self, poll: &mut Poll, tokens: &mut TokenFactory) -> Result<(), Error> {
        let mut inserted = self.try_borrow_mut().map_err(|_| Error::Busy)?;
        inserted.source.reregister(poll, tokens)
    }

    fn unregister(&self, poll: &mut Poll) -> Result<(), Error> {
        let mut inserted = self.try_borrow_mut().map_err(|_| Error::Busy)?;
        inserted.source.unregister(poll)
    }

    fn before_sleep(&self) -> Result<bool, Error> {
        let mut inserted = self.try_borrow_mut().map_err(|_| Error::Busy)?;
        inserted.source.before_sleep()
    }
}
