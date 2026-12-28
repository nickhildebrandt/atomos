// SPDX-License-Identifier: Apache-2.0
//
// From calloop 0.14.5 by Elinor Berger and the calloop contributors, under
// the MIT licence, whose notice is in this crate's ATTRIBUTION.md; adopted
// and changed for atomos as decision 0149 records.

//! atomos's event loop, the compositor's and the reactor's: descriptors,
//! timers and signals waited for on one epoll instance, each source's
//! events handed to the callback it was inserted with (decision 0149).
//!
//! It is calloop adopted: its design -- an [`EventLoop`] of sources, each an
//! [`EventSource`] with a callback, composed sources telling their parts
//! apart by [`Token`]s, timers kept by the loop rather than the kernel --
//! cut down to what the compositor, atomos-wayland and atomos-reactor use,
//! and made over
//! [`atomos_syscall`]'s safe calls: `epoll_pwait2(2)`; one
//! `timerfd_create(2)` descriptor every timed wait ends by, as epoll's own
//! timeout is stretched by the timer slack (measurement 0137); and
//! `signalfd(2)`; and `eventfd(2)` for a wakeup. There is no `unsafe` here,
//! no thread and no logging; a source's failure is the error
//! [`EventLoop::dispatch`] returns.
//!
//! Six sources are here:
//!
//! - [`Generic`]: a descriptor waited for until it has something to read,
//!   until the kernel says something exceptional of it (`EPOLLPRI`: a
//!   pressure trigger, a file of the kernel's that changed), or until it
//!   hangs up alone, level-triggered, and paused by leaving the epoll set;
//! - [`DuplexSource`]: a connected socket waited for until it has
//!   something to read, and for room to write while its holder's end,
//!   [`Duplex`], asks -- changed at once, as a write the kernel had no
//!   room for is left over;
//! - [`Timer`]: a deadline, kept in the loop's own heap, which ends the
//!   wait at it;
//! - [`Signals`]: signals blocked in the calling thread and read from a
//!   signalfd, so that their default action never runs;
//! - [`PingSource`]: a wakeup sent by a [`Ping`] from any thread, on an
//!   eventfd -- one call of its callback however often it was pinged
//!   between two dispatches, and the source gone once every [`Ping`] is;
//! - [`Channel`]: values sent from any thread through a [`channel`] of a
//!   bound, woken by a ping -- a send into a full channel refused and the
//!   value handed back, never waited for.
//!
//! ```
//! use std::time::Duration;
//!
//! use atomos_event_loop::{EventLoop, TimeoutAction, Timer};
//!
//! let mut event_loop = EventLoop::<u32>::new()?;
//! event_loop
//!     .handle()
//!     .insert_source(Timer::from_duration(Duration::ZERO), |_, fired: &mut u32| {
//!         *fired += 1;
//!         TimeoutAction::Drop
//!     })?;
//! let mut fired = 0;
//! event_loop.dispatch(None, &mut fired)?;
//! assert_eq!(fired, 1);
//! # Ok::<(), atomos_event_loop::Error>(())
//! ```

#![forbid(unsafe_code)]

mod channel;
mod duplex;
mod error;
mod event_loop;
mod generic;
mod ping;
mod poll;
mod signals;
mod source;
mod timer;
mod token;

pub use channel::{Channel, Received, Refused, Sender, channel};
pub use duplex::{Duplex, DuplexSource};
pub use error::Error;
pub use event_loop::{EventLoop, LoopHandle};
pub use generic::Generic;
pub use ping::{Ping, PingSource, make_ping};
pub use poll::Poll;
pub use signals::Signals;
pub use source::{EventSource, PostAction};
pub use timer::{TimeoutAction, Timer};
pub use token::{RegistrationToken, Token, TokenFactory};
