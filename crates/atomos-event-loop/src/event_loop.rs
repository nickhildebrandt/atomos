// SPDX-License-Identifier: Apache-2.0
//
// From calloop 0.14.5's `loop_logic` and `list` by Elinor Berger and the
// calloop contributors, under the MIT licence (ATTRIBUTION.md); cut down to
// what atomos's sources use, every failure returned rather than logged.

//! The loop: the sources in it, and one dispatch of their events.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use crate::source::{Dispatch, Inserted};
use crate::token::{RegistrationToken, Token, TokenFactory};
use crate::{Error, EventSource, Poll, PostAction};

/// A loop of sources, each with its callback, every callback handed the
/// `Data` the dispatch is.
///
/// It has two states. It runs until a dispatch fails, or is abandoned by a
/// panic that unwinds through it; then it has ended, and every dispatch,
/// insertion and removal after is refused with [`Error::Ended`], without a
/// wait: the timers that were due in the failed dispatch never fire, so a
/// loop that went on would lose them silently. Dropped, it drops every
/// source it holds -- and with them every handle a callback holds, which
/// would otherwise keep the loop alive for ever -- and its handles left
/// elsewhere answer [`Error::Ended`] too.
pub struct EventLoop<Data> {
    handle: LoopHandle<Data>,
    /// The tokens of the last wait, kept for their room.
    ready: Vec<Token>,
}

/// What sources are inserted into a loop with and taken out of it by; a
/// callback may hold one, and insert sources while the loop dispatches.
pub struct LoopHandle<Data> {
    inner: Rc<Inner<Data>>,
}

/// What a loop and its handles share.
struct Inner<Data> {
    poll: RefCell<Poll>,
    slots: RefCell<Vec<Slot<Data>>>,
    /// The places no source holds, the last emptied taken first: a new
    /// source's place is found without a search, however many are held.
    vacant: RefCell<Vec<u32>>,
    /// Whether the loop has ended: a dispatch failed or was abandoned, or
    /// the loop was dropped.
    ended: Cell<bool>,
}

/// A place for a source.
///
/// Each source the place holds takes the next generation, so that a token
/// of an earlier one is not this one's. A place whose source of the last
/// generation has left is retired, never given again: a generation that
/// wrapped would let a token kept from 65,536 sources before name the
/// source in it now. Retired, it costs the loop its 24 bytes; a loop grows
/// by one place for each 65,536 sources inserted into one.
struct Slot<Data> {
    /// How many sources held it before the one it holds or held last.
    generation: u16,
    /// The source, while it is in the loop.
    source: Option<Rc<dyn Dispatch<Data>>>,
}

/// Ends the loop as it is dropped, unless the dispatch it guards completed:
/// a dispatch that fails, or that a panic unwinds through, ends it.
struct Ending<'a> {
    ended: &'a Cell<bool>,
    completed: bool,
}

impl Drop for Ending<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.ended.set(true);
        }
    }
}

impl<Data> std::fmt::Debug for EventLoop<Data> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EventLoop")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

impl<Data> std::fmt::Debug for LoopHandle<Data> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sources = self
            .inner
            .slots
            .borrow()
            .iter()
            .filter(|slot| slot.source.is_some())
            .count();
        formatter
            .debug_struct("LoopHandle")
            .field("sources", &sources)
            .finish_non_exhaustive()
    }
}

impl<Data> Clone for LoopHandle<Data> {
    fn clone(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

impl<Data> EventLoop<Data> {
    /// A loop with no source, on an epoll instance of its own.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] where its epoll instance or timer descriptor
    /// cannot be made.
    pub fn new() -> Result<Self, Error> {
        let poll = Poll::new()?;
        Ok(Self {
            handle: LoopHandle {
                inner: Rc::new(Inner {
                    poll: RefCell::new(poll),
                    slots: RefCell::new(Vec::new()),
                    vacant: RefCell::new(Vec::new()),
                    ended: Cell::new(false),
                }),
            },
            ready: Vec::new(),
        })
    }

    /// A handle of the loop.
    #[must_use]
    pub fn handle(&self) -> LoopHandle<Data> {
        self.handle.clone()
    }

    /// Waits until a source has events, or `timeout` has passed -- never,
    /// for `None` -- and hands each source's events to its callback with
    /// `data`, in the order they came: the descriptors' first, then the
    /// timers due. A source's [`PostAction`] is carried out as its events
    /// are processed. A signal does not end the wait early
    /// (`atomos_syscall::event`'s words). A timer fires only where it was
    /// due by the end of `timeout`: where the process was stopped past it,
    /// what came due meanwhile is told at the next dispatch.
    ///
    /// # Errors
    ///
    /// The first failure, which ends the dispatch and the loop:
    /// [`Error::Source`] of a source's processing, or [`Error::Kernel`] of
    /// the wait or of a source's registration. The events after it are not
    /// processed, and the timers that were due in it never fire: every
    /// dispatch after it returns [`Error::Ended`] at once, as does one
    /// after a dispatch a panic unwound through.
    pub fn dispatch(&mut self, timeout: Option<Duration>, data: &mut Data) -> Result<(), Error> {
        if self.handle.inner.ended.get() {
            return Err(Error::Ended);
        }
        let mut ending = Ending {
            ended: &self.handle.inner.ended,
            completed: false,
        };
        let mut ready = std::mem::take(&mut self.ready);
        // A signal does not end the wait: the wait goes on with what is
        // left of its timeout (decision 0125's amendment, M4.138).
        let waited = self
            .handle
            .inner
            .poll
            .borrow_mut()
            .wait(timeout, &mut ready);
        let dispatched = waited.and_then(|()| {
            ready
                .iter()
                .try_for_each(|&token| self.handle.process(token, data))
        });
        self.ready = ready;
        ending.completed = dispatched.is_ok();
        dispatched
    }
}

impl<Data> Drop for EventLoop<Data> {
    /// Every source dropped, and the loop ended for the handles left.
    fn drop(&mut self) {
        self.handle.inner.ended.set(true);
        // Taken out first, so that a source's own drop finds the places
        // free to borrow.
        let sources = std::mem::take(&mut *self.handle.inner.slots.borrow_mut());
        drop(sources);
    }
}

impl<Data> LoopHandle<Data> {
    /// `source` inserted into the loop, its events handed to `callback`
    /// with the data of each dispatch.
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] where the loop has ended, or what the source's
    /// registration failed with; the source is dropped.
    pub fn insert_source<S, F>(
        &self,
        mut source: S,
        callback: F,
    ) -> Result<RegistrationToken, Error>
    where
        S: EventSource + 'static,
        F: FnMut(S::Event, &mut Data) -> S::Ret + 'static,
    {
        self.running()?;
        let mut slots = self.inner.slots.borrow_mut();
        let registration = vacant(&mut slots, &mut self.inner.vacant.borrow_mut())?;
        let registered = source.register(
            &mut self.inner.poll.borrow_mut(),
            &mut TokenFactory::new(registration),
        );
        if let Err(error) = registered {
            left(&slots, &mut self.inner.vacant.borrow_mut(), registration);
            return Err(error);
        }
        slots[index(registration)].source =
            Some(Rc::new(RefCell::new(Inserted { source, callback })));
        Ok(registration)
    }

    /// The source of `token` taken out of the polling, but kept in the loop
    /// until it is enabled again.
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] where the loop has ended, [`Error::Stale`] for a
    /// source no longer in the loop, [`Error::Busy`] from the source's own
    /// callback, or what its unregistration failed with.
    pub fn disable(&self, token: RegistrationToken) -> Result<(), Error> {
        self.running()?;
        self.source(token)?
            .unregister(&mut self.inner.poll.borrow_mut())
    }

    /// The source of `token`, disabled, registered again.
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] where the loop has ended, [`Error::Stale`] for a
    /// source no longer in the loop, [`Error::Busy`] from the source's own
    /// callback, or what its registration failed with.
    pub fn enable(&self, token: RegistrationToken) -> Result<(), Error> {
        self.running()?;
        self.source(token)?.register(
            &mut self.inner.poll.borrow_mut(),
            &mut TokenFactory::new(token),
        )
    }

    /// The source of `token` taken out of the loop and dropped, with
    /// everything it holds -- a listening socket's file, for one -- as
    /// calloop's `LoopHandle::remove` does. Its token is stale from here
    /// on.
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] where the loop has ended, [`Error::Stale`] for a
    /// source no longer in the loop, [`Error::Busy`] from the source's own
    /// callback -- which takes its source out by what it returns -- or
    /// what its unregistration failed with; the source is then left in the
    /// loop as it was.
    pub fn remove(&self, token: RegistrationToken) -> Result<(), Error> {
        self.running()?;
        let source = self.source(token)?;
        source.unregister(&mut self.inner.poll.borrow_mut())?;
        self.vacate(token);
        Ok(())
    }

    /// Nothing, where the loop has not ended.
    fn running(&self) -> Result<(), Error> {
        if self.inner.ended.get() {
            return Err(Error::Ended);
        }
        Ok(())
    }

    /// The source of `token`, where it is still in the loop.
    fn source(&self, token: RegistrationToken) -> Result<Rc<dyn Dispatch<Data>>, Error> {
        self.inner
            .slots
            .borrow()
            .get(index(token))
            .filter(|slot| slot.generation == token.generation())
            .and_then(|slot| slot.source.clone())
            .ok_or(Error::Stale)
    }

    /// The events of `token` handed to its source, and what the source asks
    /// carried out. A token of a source no longer in the loop -- one
    /// removed earlier in the same dispatch -- is passed over.
    fn process(&self, token: Token, data: &mut Data) -> Result<(), Error> {
        let registration = token.registration();
        let Ok(source) = self.source(registration) else {
            return Ok(());
        };
        match source.process_events(token, data)? {
            PostAction::Continue => Ok(()),
            PostAction::Reregister => source.reregister(
                &mut self.inner.poll.borrow_mut(),
                &mut TokenFactory::new(registration),
            ),
            PostAction::Remove => {
                self.vacate(registration);
                source.unregister(&mut self.inner.poll.borrow_mut())
            }
        }
    }

    /// The place of `registration` left by its source, for the next source
    /// to take, or retired where its generations are spent.
    fn vacate(&self, registration: RegistrationToken) {
        let mut slots = self.inner.slots.borrow_mut();
        slots[index(registration)].source = None;
        left(&slots, &mut self.inner.vacant.borrow_mut(), registration);
    }
}

/// The place of a registration, as an index of the loop's places.
const fn index(registration: RegistrationToken) -> usize {
    // A `u32` fits a `usize` on every target atomos builds for (x86-64).
    registration.slot() as usize
}

/// The registration a new source takes: the place a source left last --
/// never a retired one, which is not left for another -- one generation on,
/// or a new place. The place keeps its new generation whether the source's
/// registration succeeds or not, so that nothing a refused source left
/// behind is taken for the next one's.
fn vacant<Data>(
    slots: &mut Vec<Slot<Data>>,
    vacant: &mut Vec<u32>,
) -> Result<RegistrationToken, Error> {
    let slot = if let Some(slot) = vacant.pop() {
        let slot = slot as usize;
        slots[slot].generation += 1;
        slot
    } else {
        slots.push(Slot {
            generation: 0,
            source: None,
        });
        slots.len() - 1
    };
    // The last place is never given: its token of the last generation and
    // part would be the number of the poll's timer descriptor.
    let number = u32::try_from(slot)
        .ok()
        .filter(|&number| number < u32::MAX)
        .ok_or(Error::Exhausted { what: "source" })?;
    Ok(Token::first(number, slots[slot].generation).registration())
}

/// The place of `registration`, which no source holds now, left for the
/// next source to take -- unless its last generation is spent: then it is
/// retired, never given again (see [`Slot`]).
fn left<Data>(slots: &[Slot<Data>], vacant: &mut Vec<u32>, registration: RegistrationToken) {
    if slots[index(registration)].generation < u16::MAX {
        vacant.push(registration.slot());
    }
}
