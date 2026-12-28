// SPDX-License-Identifier: Apache-2.0

//! Follows `calloop`: `src/lib.rs`; changed by atomos as the crate's
//! `ATTRIBUTION.md` says file by file.
//!
//! atomos's event loop: descriptors, timers, signals, wakeups and the file
//! system's changes waited for on one epoll instance, each source's events
//! handed to the callback it was inserted with (decision 0149). The
//! compositor, its Wayland frontend atomos-wayland, atomos-notifications,
//! atomos-reflect and atomos-reactor each wait on one, and the socket
//! services do as they move onto atomos-serving.
//!
//! It is calloop adopted: its design -- an [`EventLoop`] of sources, each an
//! [`EventSource`] with a callback, composed sources telling their parts
//! apart by [`Token`]s, timers kept by the loop rather than the kernel --
//! cut down to what atomos uses, and made over [`atomos_syscall`]'s safe
//! calls: `epoll_pwait2(2)`; one `timerfd_create(2)` descriptor every timed
//! wait ends by, as epoll's own timeout is stretched by the timer slack
//! (measurement 0137); `signalfd(2)`; `eventfd(2)` for a wakeup; and for
//! the file system `inotify(7)`, with `getdents64(2)`, `open(2)` and
//! `statx(2)` to wait a rename out and look a watched file up, and
//! `/proc/self/mountinfo` read by its one reader, [`atomos_mounts`]. There
//! is no `unsafe` here, no thread and no logging.
//!
//! Its deadlines -- its timers', and the reactor's connections' -- are
//! kept in one store, [`Deadlines`], an indexed heap exact to the
//! nanosecond (measurement 0524), and reckoned on one clock,
//! `atomos_monotonic`'s reading of now: the machine's by
//! [`EventLoop::new`], a test's, which it moves, by [`EventLoop::on`].
//!
//! A program runs its loop to its end by [`EventLoop::run`], which a
//! [`Stop`] a callback holds ends; [`EventLoop::dispatch`] is one wait of it.
//!
//! A source's failure is its own error type ([`EventSource::Error`]), the
//! cause of the [`Error::Source`] that [`EventLoop::dispatch`] returns; and
//! a dispatch that fails ends the loop: every later one is refused
//! ([`Error::Ended`]), so that the timers due in the failed one are never
//! silently lost.
//!
//! Nine sources are here:
//!
//! - [`Generic`]: a descriptor waited for until it is ready for its
//!   [`Interest`] -- something to read, room to write, both, something
//!   exceptional (`EPOLLPRI`: a pressure trigger, a file of the kernel's
//!   that changed), or its hang-up alone --, level-triggered, told its
//!   [`Readiness`], and paused by leaving the epoll set; its holder's
//!   end, [`Watching`], changes the interest at once, as a write the
//!   kernel had no room for is left over, and a listening socket many
//!   loops wait on wakes one of them ([`Generic::exclusive`]);
//! - [`Timer`]: a deadline, kept in the loop's store of deadlines, which
//!   ends the wait at it;
//! - [`Signals`]: signals blocked in the process's one thread -- made
//!   beside another thread it is refused -- never lifted, and read from a
//!   signalfd, so that their default action never runs;
//! - [`PingSource`]: a wakeup sent by a [`Ping`] from any thread, on an
//!   eventfd -- one call of its callback however often it was pinged
//!   between two dispatches, and the source gone once every [`Ping`] is;
//! - [`Channel`]: values sent from any thread through a [`channel`] of a
//!   bound, woken by a ping -- a send into a full channel refused and the
//!   value handed back, never waited for;
//! - [`WallTimerSource`]: a [`WallTimer`]'s, a moment of the wall clock on
//!   a `CLOCK_REALTIME` timerfd of its own, due once the clock reads it and
//!   woken besides whenever the clock is set while it is armed -- each
//!   told as a [`WallWake`] -- and usable without a loop too: its
//!   descriptor waited on and read by its owner;
//! - [`FileWatch`]: a directory's names, or one file through its
//!   directory, watched by inotify(7) and told as [`FileChange`]s -- a
//!   rename's halves told as one move, a burst of writes told once, a file
//!   renamed over the watched one told as replaced, the kernel's queue
//!   overflowing told as changes lost;
//! - [`MountWatch`]: the mount table, told whole each time the kernel says
//!   it changed, or why it could not be read then;
//! - [`GroupWatch`]: a control group's `cgroup.events`, told whole each
//!   time the kernel says it changed -- the group emptied or filled, froze
//!   or thawed --, or why it could not be read then.
//!
//! [`FileWatch`] and [`MountWatch`] are the one watch of the file system
//! atomos has, and the rule is that a program that waits for a file, a
//! directory or a mount takes them, never an inotify descriptor or a poll
//! of its own. Clippy holds it: `ci/owners.tsv` refuses `atomos_syscall::fs::inotify::init`
//! but in this crate's instance, atomos-syscall's own tests of it and
//! atomos-dbus's synchronous client, which has no loop (decision 0150),
//! and grants the programs that still hold one of their own by file, each
//! until the block its reason names moves it onto them (roadmap M22.622);
//! the mask a watch is told by, `WatchFlags`, is named in those files and
//! this crate's watch alone.
//!
//! A program that waits for one descriptor at a time and holds no loop to
//! insert it in waits by [`ready_within`], a loop of its own for the one
//! wait, never a poll of its own (decision 0279 §2).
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
mod deadlines;
mod error;
mod event_loop;
mod generic;
mod once;
mod ping;
mod poll;
mod signals;
mod source;
mod timer;
mod token;
mod wall;
mod watch;

pub use channel::{Channel, Received, Refused, Sender, channel};
pub use deadlines::{DeadlineKey, Deadlines};
pub use error::Error;
pub use event_loop::{EventLoop, LoopHandle, Stop, dispatches_to_hand};
pub use generic::{Generic, Watching};
pub use once::ready_within;
pub use ping::{Ping, PingSource, make_ping};
pub use poll::{Interest, Poll, Readiness};
pub use signals::Signals;
pub use source::{EventSource, PostAction};
pub use timer::{TimeoutAction, Timer};
pub use token::{RegistrationToken, Token, TokenFactory};
pub use wall::{WallTimer, WallTimerSource, WallWake};
pub use watch::{FileChange, FileWatch, GroupWatch, MountWatch, Unread};
