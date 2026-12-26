// SPDX-License-Identifier: Apache-2.0
//
// From calloop 0.14.5's `loop_logic` and `list` by Elinor Berger and the
// calloop contributors, under the MIT licence (ATTRIBUTION.md); cut down to
// what atomos's sources use, every failure returned rather than logged.

//! The loop: the sources in it, and one dispatch of their events.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_syscall_process::Errno;

use crate::source::{Dispatch, Inserted};
use crate::token::{RegistrationToken, Token, TokenFactory};
use crate::{Error, EventSource, Poll, PostAction};

/// A loop of sources, each with its callback, every callback handed the
/// `Data` the dispatch is.
pub struct EventLoop<Data> {
    handle: LoopHandle<Data>,
    /// The tokens of the last dispatch, kept for their room: those the
    /// sources held before the wait, then the wait's.
    ready: Vec<Token>,
    /// The tokens of the last wait, kept for their room.
    came: Vec<Token>,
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
}

/// A place for a source.
struct Slot<Data> {
    /// How many sources held it before, wrapping: a token of an earlier one
    /// is not this one's.
    generation: u16,
    /// The source, while it is in the loop.
    source: Option<Rc<dyn Dispatch<Data>>>,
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
                }),
            },
            ready: Vec::new(),
            came: Vec::new(),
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
    /// are processed. A signal that interrupts the wait does not end it
    /// early: it waits on for what is left of `timeout`.
    ///
    /// Before it waits, every source is asked whether it holds events
    /// already ([`EventSource::before_sleep`]): where one does, the wait
    /// takes no time, and each such source is handed those events first,
    /// once, whatever the wait brought besides.
    ///
    /// # Errors
    ///
    /// The first failure, which ends the dispatch: [`Error::Source`] of a
    /// source's processing, or [`Error::Kernel`] of the wait or of a
    /// source's registration, or what asking a source before the wait
    /// failed with. The events after it are not processed: a descriptor
    /// still ready is told again at the next dispatch, but a timer that was
    /// due never fires again unless it is registered anew -- an error is
    /// meant to end the loop.
    pub fn dispatch(&mut self, timeout: Option<Duration>, data: &mut Data) -> Result<(), Error> {
        let mut ready = std::mem::take(&mut self.ready);
        let mut came = std::mem::take(&mut self.came);
        ready.clear();
        let dispatched = self
            .handle
            .held(&mut ready)
            .and_then(|()| {
                let timeout = if ready.is_empty() {
                    timeout
                } else {
                    Some(Duration::ZERO)
                };
                self.wait(timeout, &mut came)
            })
            .and_then(|()| {
                let held = ready.len();
                for token in came.drain(..) {
                    if !ready[..held].contains(&token) {
                        ready.push(token);
                    }
                }
                ready
                    .iter()
                    .try_for_each(|&token| self.handle.process(token, data))
            });
        self.ready = ready;
        self.came = came;
        dispatched
    }

    /// The tokens one wait of at most `timeout` brings, put into `came`:
    /// made again for what is left of it where a signal interrupts it,
    /// none where nothing is left.
    fn wait(&self, timeout: Option<Duration>, came: &mut Vec<Token>) -> Result<(), Error> {
        let started = Instant::now();
        let mut left = timeout;
        loop {
            match self.handle.inner.poll.borrow_mut().wait(left, came) {
                Err(Error::Kernel {
                    errno: Errno::INTR, ..
                }) => {
                    if let Some(timeout) = timeout {
                        let Some(rest) = timeout.checked_sub(started.elapsed()) else {
                            return Ok(());
                        };
                        left = Some(rest);
                    }
                }
                waited => return waited,
            }
        }
    }
}

impl<Data> LoopHandle<Data> {
    /// `source` inserted into the loop, its events handed to `callback`
    /// with the data of each dispatch.
    ///
    /// # Errors
    ///
    /// What the source's registration failed with; the source is dropped.
    pub fn insert_source<S, F>(&self, source: S, callback: F) -> Result<RegistrationToken, Error>
    where
        S: EventSource + 'static,
        F: FnMut(S::Event, &mut Data) -> S::Ret + 'static,
    {
        let inserted: Rc<dyn Dispatch<Data>> = Rc::new(RefCell::new(Inserted { source, callback }));
        let mut slots = self.inner.slots.borrow_mut();
        let registration = vacant(&mut slots)?;
        inserted.register(
            &mut self.inner.poll.borrow_mut(),
            &mut TokenFactory::new(registration),
        )?;
        slots[index(registration)].source = Some(inserted);
        Ok(registration)
    }

    /// The source of `token` taken out of the polling, but kept in the loop
    /// until it is enabled again.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] for a source no longer in the loop, [`Error::Busy`]
    /// from the source's own callback, or what its unregistration failed
    /// with.
    pub fn disable(&self, token: RegistrationToken) -> Result<(), Error> {
        self.source(token)?
            .unregister(&mut self.inner.poll.borrow_mut())
    }

    /// The source of `token`, disabled, registered again.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] for a source no longer in the loop, [`Error::Busy`]
    /// from the source's own callback, or what its registration failed
    /// with.
    pub fn enable(&self, token: RegistrationToken) -> Result<(), Error> {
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
    /// [`Error::Stale`] for a source no longer in the loop, [`Error::Busy`]
    /// from the source's own callback -- which takes its source out by
    /// what it returns -- or what its unregistration failed with; the
    /// source is then left in the loop as it was.
    pub fn remove(&self, token: RegistrationToken) -> Result<(), Error> {
        let source = self.source(token)?;
        source.unregister(&mut self.inner.poll.borrow_mut())?;
        self.inner.slots.borrow_mut()[index(token)].source = None;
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

    /// The token of each source that holds events already, asked before
    /// a wait ([`EventSource::before_sleep`]), added to `held`.
    /// Each source is asked with the places let go: what it does then
    /// touches nothing of the loop's.
    fn held(&self, held: &mut Vec<Token>) -> Result<(), Error> {
        let places = self.inner.slots.borrow().len();
        for place in 0..places {
            let source = self
                .inner
                .slots
                .borrow()
                .get(place)
                .and_then(|slot| slot.source.clone());
            if let Some(source) = source {
                held.extend(source.before_sleep()?);
            }
        }
        Ok(())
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
                self.inner.slots.borrow_mut()[index(registration)].source = None;
                source.unregister(&mut self.inner.poll.borrow_mut())
            }
        }
    }
}

/// The place of a registration, as an index of the loop's places.
const fn index(registration: RegistrationToken) -> usize {
    // A `u32` fits a `usize` on every target atomos builds for (x86-64).
    registration.slot() as usize
}

/// The registration a new source takes: the first place no source holds,
/// one more source on, or a new place. The place keeps its new generation
/// whether the source's registration succeeds or not, so that nothing a
/// refused source left behind is taken for the next one's.
fn vacant<Data>(slots: &mut Vec<Slot<Data>>) -> Result<RegistrationToken, Error> {
    let slot = slots
        .iter()
        .position(|slot| slot.source.is_none())
        .unwrap_or_else(|| {
            slots.push(Slot {
                generation: u16::MAX,
                source: None,
            });
            slots.len() - 1
        });
    // The last place is never given: its token of the last generation and
    // part would be the number of the poll's timer descriptor.
    let number = u32::try_from(slot)
        .ok()
        .filter(|&number| number < u32::MAX)
        .ok_or(Error::Exhausted { what: "source" })?;
    let generation = slots[slot].generation.wrapping_add(1);
    slots[slot].generation = generation;
    Ok(Token::first(number, generation).registration())
}
