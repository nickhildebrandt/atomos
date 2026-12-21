// SPDX-License-Identifier: Apache-2.0

//! Each client dispatched on its own, so that what goes wrong in one
//! client's requests ends that client alone and never the session
//! (desktop-quality ST-7, ST-8; rules R22.32, R22.33).
//!
//! `wayland-server` dispatches every client in one call,
//! `Display::dispatch_clients`, and three things a single client can do
//! there end or freeze every other one:
//!
//! - **A handler that panics.** Under `panic = "abort"` the process ends;
//!   under `panic = "unwind"` the panic leaves the call, and nothing says
//!   whose request it was. Here each client is dispatched by itself
//!   (`Backend::dispatch_single_client`) inside `catch_unwind`: the client
//!   whose request failed is told `wl_display.error` `implementation` and
//!   disconnected, its objects destroyed, and the line [`Dropped::Failed`]
//!   says it. Unwinding out of the backend is sound there: the backend
//!   gives up its lock before it calls a handler and holds no state of the
//!   request across it. A panic *inside* the backend, which holds its lock,
//!   poisons it; nothing can be dispatched after that, and [`Error::Backend`]
//!   ends the session rather than leave it half alive. What a handler
//!   changed before it panicked stays changed: the handlers validate a
//!   request before they act on it (R22.32), so a panic is met before the
//!   first change as a rule, and the client's own objects go with it. The
//!   backend destroys a disconnected client's objects at the next dispatch
//!   of any client: a destructor that panics there is said as the client
//!   being dispatched, and the destructors after it in that clean-up do
//!   not run. Both end with the backend's adoption (roadmap M22.5), which
//!   cleans up after each client on its own.
//! - **A client that never stops writing.** The backend reads a client
//!   until its socket is empty, so such a client holds the compositor for
//!   as long as it writes. A deadline thread shuts its socket for reading
//!   once a dispatch used [`quota::DISPATCH_TIME`] of the processor, and
//!   discards what it had queued; the backend then reads the end of the
//!   file and disconnects it ([`Dropped::Overran`]). A client that writes
//!   in bursts, each short of that, with pauses between, is disconnected
//!   once its dispatches used more than [`quota::DISPATCH_TIME`] within
//!   [`quota::DISPATCH_WINDOW`] ([`Dropped::Hogged`]).
//! - **A client that makes objects without end.** The backend bounds no
//!   client's objects. Each message makes one object at most, so a client
//!   is counted, after a dispatch, only when the messages since its last
//!   count could have taken it past [`quota::OBJECTS`], and no more often
//!   than once in [`RECOUNT`] messages -- an amortised constant per message
//!   -- and past it the client is told `wl_display.no_memory` and
//!   disconnected ([`Dropped::Objects`]).
//!
//! Which clients have something to read is asked of the kernel in one
//! `poll(2)` over the clients' sockets, each a duplicate of the descriptor
//! the backend holds; the duplicate is what the deadline shuts. A client
//! the backend disconnected is forgotten, and its duplicate closed, at the
//! end of the dispatch that disconnected it.

mod deadline;
mod spent;

use std::any::Any;
use std::fmt;
use std::io;
use std::os::unix::net::UnixStream;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use wayland_server::backend::{ClientData, ClientId, DisconnectReason};
use wayland_server::{Client, Display, DisplayHandle};

use crate::quota;
use deadline::Deadline;
use spent::Spent;

/// Messages a client sends, at the least, between two counts of its
/// objects once it may be near [`quota::OBJECTS`]: a count walks every
/// object the client holds, so it is made at most once in this many
/// messages, which keeps its cost near sixteen objects walked a message.
/// A client may go past the bound by this many objects before it is
/// counted, and by what one dispatch makes before the count after it.
pub const RECOUNT: usize = quota::OBJECTS / 16;

/// Why the compositor ends a client: the `wl_display.error` it is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// `implementation`, "implementation error in compositor": a handler
    /// of its requests failed.
    Implementation,
    /// `no_memory`: it holds more than the compositor keeps for a client.
    NoMemory,
}

impl Ending {
    /// The error's code in `wl_display.error`.
    const fn code(self) -> u32 {
        match self {
            Self::NoMemory => crate::compositor::NO_MEMORY,
            Self::Implementation => crate::compositor::IMPLEMENTATION,
        }
    }

    /// What the client is told: nothing of the compositor's state, which a
    /// panic's message may hold.
    const fn message(self) -> &'static str {
        match self {
            Self::NoMemory => "the client holds more objects than the compositor keeps for one",
            Self::Implementation => "the compositor failed in one of this client's requests",
        }
    }
}

/// The clients of a display, each dispatched on its own.
#[derive(Debug)]
pub struct Clients {
    served: Vec<Served>,
    deadline: Deadline,
    dropped: Vec<Dropped>,
    /// When they began to be served: what the spans of each client's
    /// window are counted from.
    began: Instant,
}

/// One client, as the dispatch keeps it.
#[derive(Debug)]
struct Served {
    id: ClientId,
    /// A duplicate of the client's descriptor: polled, and shut by the
    /// deadline.
    socket: Arc<UnixStream>,
    /// Its process, as the kernel said it at its connection.
    pid: Option<i32>,
    /// Its objects at their last count.
    counted: usize,
    /// The messages dispatched since that count.
    since: usize,
    /// The processor time its dispatches used over the window.
    spent: Spent,
}

/// A client with something to read, as [`Clients::ready`] found it.
#[derive(Debug)]
struct Ready {
    id: ClientId,
    pid: Option<i32>,
    socket: Arc<UnixStream>,
}

/// A client disconnected for what it did, and why: a line to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dropped {
    /// The compositor failed -- a handler panicked -- in one of its
    /// requests, or as its objects were destroyed.
    Failed {
        /// Its process.
        pid: Option<i32>,
        /// What the panic said.
        cause: String,
    },
    /// One dispatch of its requests used [`quota::DISPATCH_TIME`] of the
    /// processor.
    Overran {
        /// Its process.
        pid: Option<i32>,
    },
    /// Its dispatches used more than [`quota::DISPATCH_TIME`] of the
    /// processor within [`quota::DISPATCH_WINDOW`], each short of it.
    Hogged {
        /// Its process.
        pid: Option<i32>,
        /// The processor time its dispatches used within the window.
        used: Duration,
    },
    /// It held more objects than [`quota::OBJECTS`].
    Objects {
        /// Its process.
        pid: Option<i32>,
        /// How many it held when counted.
        objects: usize,
    },
}

impl fmt::Display for Dropped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let who = |pid: &Option<i32>| {
            pid.map_or_else(
                || "a client".to_owned(),
                |pid| format!("the client of process {pid}"),
            )
        };
        match self {
            Self::Failed { pid, cause } => write!(
                formatter,
                "{} was disconnected: the compositor failed in serving it ({cause}); the other \
                 clients go on",
                who(pid)
            ),
            Self::Overran { pid } => write!(
                formatter,
                "{} was disconnected: it kept the compositor reading its requests for {} ms of \
                 processor time, the most one dispatch may use",
                who(pid),
                quota::DISPATCH_TIME.as_millis()
            ),
            Self::Hogged { pid, used } => write!(
                formatter,
                "{} was disconnected: it kept the compositor reading its requests for {} ms of \
                 processor time within {} s, past the {} ms a client may use in that time",
                who(pid),
                used.as_millis(),
                quota::DISPATCH_WINDOW.as_secs(),
                quota::DISPATCH_TIME.as_millis()
            ),
            Self::Objects { pid, objects } => write!(
                formatter,
                "{} was disconnected: it held {objects} objects, past the {} a client may",
                who(pid),
                quota::OBJECTS
            ),
        }
    }
}

/// Why the clients cannot be dispatched at all.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The clients' sockets could not be polled.
    #[error("the clients' sockets could not be polled")]
    Poll(#[source] atomos_syscall_process::Errno),
    /// The dispatching thread's processor clock, which the deadline
    /// counts, could not be read.
    #[error("the dispatching thread's processor clock could not be read")]
    Clock(#[source] atomos_syscall_process::Errno),
    /// A panic inside the backend, which held its lock, poisoned its state.
    #[error(
        "the Wayland backend failed while it held its state, and no client can be served any more"
    )]
    Backend,
}

impl Clients {
    /// No clients yet; the deadline's thread started.
    ///
    /// # Errors
    ///
    /// When the thread cannot be started.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            served: Vec::new(),
            deadline: Deadline::new(quota::DISPATCH_TIME)?,
            dropped: Vec::new(),
            began: Instant::now(),
        })
    }

    /// Serves `stream` on `display` as a client whose data is `data`.
    ///
    /// # Errors
    ///
    /// When the stream cannot be duplicated or made non-blocking.
    pub fn insert(
        &mut self,
        display: &mut DisplayHandle,
        stream: UnixStream,
        data: Arc<dyn ClientData>,
    ) -> io::Result<Client> {
        let socket = Arc::new(stream.try_clone()?);
        let client = display.insert_client(stream, data)?;
        let pid = client.get_credentials(display).ok().map(|said| said.pid);
        self.served.push(Served {
            id: client.id(),
            socket,
            pid,
            // Its `wl_display`, which no message of its own made.
            counted: objects(display, client.id()),
            since: 0,
            spent: Spent::default(),
        });
        Ok(client)
    }

    /// How many clients are served.
    #[must_use]
    pub fn len(&self) -> usize {
        self.served.len()
    }

    /// Whether no client is served.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.served.is_empty()
    }

    /// The clients disconnected for what they did since the last call.
    pub fn take_dropped(&mut self) -> Vec<Dropped> {
        std::mem::take(&mut self.dropped)
    }

    /// Dispatches every client with something to read, each on its own,
    /// with `state`; forgets the clients the backend disconnected.
    ///
    /// # Errors
    ///
    /// When the sockets cannot be polled, the dispatching thread's clock
    /// cannot be read, or the backend's state was poisoned.
    pub fn dispatch<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
    ) -> Result<(), Error> {
        self.clean_killed(display, state)?;
        for ready in self.ready()? {
            self.dispatch_one(display, state, ready)?;
        }
        let handle = display.handle();
        let backend = handle.backend_handle();
        self.served
            .retain(|served| backend.get_client_data(served.id.clone()).is_ok());
        Ok(())
    }

    /// Destroys the objects of the clients the backend disconnected outside
    /// a dispatch of theirs -- for events they never read, as the
    /// compositor sent them -- before any client is dispatched: the backend
    /// destroys them at the next dispatch of any client, which would charge
    /// their destructors to that client's deadline, and a failure among
    /// them to that client.
    fn clean_killed<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
    ) -> Result<(), Error> {
        let mut alive = Vec::new();
        display
            .handle()
            .backend_handle()
            .with_all_clients(|id| alive.push(id));
        let killed = self
            .served
            .iter()
            .find(|served| !alive.contains(&served.id))
            .map(|served| (served.id.clone(), served.pid));
        // One clean-up destroys the objects of every client disconnected;
        // a failure in it is said as the first of them.
        match killed {
            Some((id, pid)) => self.clean(display, state, &id, pid),
            None => Ok(()),
        }
    }

    /// The clients whose sockets have something to read, or were closed:
    /// asked without a wait. Even so, the kernel's `do_poll` looks for a
    /// pending signal before it returns with nothing ready: a signal that is
    /// handled interrupts it, and it is asked again.
    fn ready(&self) -> Result<Vec<Ready>, Error> {
        let mut asked: Vec<PollFd<'_>> = self
            .served
            .iter()
            .map(|served| PollFd::new(&*served.socket, PollFlags::IN))
            .collect();
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        atomos_syscall::io::retry_on_intr(|| atomos_syscall::event::poll(&mut asked, Some(&now)))
            .map_err(Error::Poll)?;
        Ok(self
            .served
            .iter()
            .zip(asked)
            .filter(|(_, asked)| !asked.revents().is_empty())
            .map(|(served, _)| Ready {
                id: served.id.clone(),
                pid: served.pid,
                socket: Arc::clone(&served.socket),
            })
            .collect())
    }

    /// Dispatches the client `ready` names under its deadline, and ends it
    /// where it failed, overran or holds too many objects.
    fn dispatch_one<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
        ready: Ready,
    ) -> Result<(), Error> {
        let Ready { id, pid, socket } = ready;
        let id = &id;
        let span = self.span();
        let dispatch = self.deadline.arm(socket).map_err(Error::Clock)?;
        let dispatched = std::panic::catch_unwind(AssertUnwindSafe(|| {
            display.backend().dispatch_single_client(state, id.clone())
        }));
        let disarmed = self.deadline.disarm(&dispatch);
        match dispatched {
            Err(panic) => {
                self.dropped.push(Dropped::Failed {
                    pid,
                    cause: cause(panic.as_ref()),
                });
                self.end(display, state, id, pid, Ending::Implementation)
            }
            // Shut for reading, the client was read to the end of the file
            // and disconnected; or the deadline came as the dispatch ended,
            // and the client goes now, as it would at its next.
            _ if disarmed.shut => {
                self.dropped.push(Dropped::Overran { pid });
                self.disconnect(display, state, id, pid)
            }
            Ok(Ok(messages)) => match self.spend(id, span, disarmed.used) {
                Some(used) => {
                    self.dropped.push(Dropped::Hogged { pid, used });
                    self.disconnect(display, state, id, pid)
                }
                None => self.count(display, state, id, messages),
            },
            // Nothing was read, or the client is gone: the backend
            // disconnected it, and it is forgotten at the end.
            Ok(Err(_)) => Ok(()),
        }
    }

    /// The span of the clients' windows the present lies in.
    fn span(&self) -> u64 {
        let length = quota::DISPATCH_WINDOW.as_nanos() / u128::from(spent::SPANS);
        u64::try_from(self.began.elapsed().as_nanos() / length).unwrap_or(u64::MAX)
    }

    /// Adds `used`, the processor time of a dispatch of the client `id`
    /// that began in span `span`, to its window: the window's time where it
    /// is past [`quota::DISPATCH_TIME`].
    fn spend(&mut self, id: &ClientId, span: u64, used: Duration) -> Option<Duration> {
        let mut past = None;
        // The one client of this id; dispatched, it is served until the
        // dispatch's end.
        for served in self.served.iter_mut().filter(|served| served.id == *id) {
            let window = served.spent.add(span, used);
            if window > quota::DISPATCH_TIME {
                past = Some(window);
            }
        }
        past
    }

    /// Disconnects the client `id` without a word -- it is not read any
    /// more, or not again -- and destroys its objects.
    fn disconnect<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
        id: &ClientId,
        pid: Option<i32>,
    ) -> Result<(), Error> {
        display
            .handle()
            .backend_handle()
            .kill_client(id.clone(), DisconnectReason::ConnectionClosed);
        self.clean(display, state, id, pid)
    }

    /// Adds `messages` to what the client `id` may have made, counts its
    /// objects where they may be past the bound, and ends it where they
    /// are.
    fn count<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
        id: &ClientId,
        messages: usize,
    ) -> Result<(), Error> {
        let handle = display.handle();
        let mut ended = None;
        // The one client of this id; dispatched, it is served until the
        // dispatch's end.
        for served in self.served.iter_mut().filter(|served| served.id == *id) {
            served.since = served.since.saturating_add(messages);
            if served.counted.saturating_add(served.since) > quota::OBJECTS
                && served.since >= RECOUNT
            {
                served.counted = objects(&handle, id.clone());
                served.since = 0;
                if served.counted > quota::OBJECTS {
                    ended = Some((served.pid, served.counted));
                }
            }
        }
        match ended {
            Some((pid, objects)) => {
                self.dropped.push(Dropped::Objects { pid, objects });
                self.end(display, state, id, pid, Ending::NoMemory)
            }
            None => Ok(()),
        }
    }

    /// Ends the client `id` with `wl_display.error` as `ending` says, and
    /// destroys its objects.
    fn end<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
        id: &ClientId,
        pid: Option<i32>,
        ending: Ending,
    ) -> Result<(), Error> {
        let handle = display.handle();
        // After a panic the backend is asked first whether it can still
        // be: poisoned, every call into it panics.
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            crate::compositor::post_display_error(id, &handle, ending.code(), ending.message());
        }))
        .map_err(|_| Error::Backend)?;
        self.clean(display, state, id, pid)
    }

    /// Destroys the objects of the disconnected client `id`: the backend
    /// does so at a dispatch, of any client, after the disconnection, and
    /// this is one of it. A handler that panics as they are destroyed is
    /// the client's failure too.
    fn clean<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
        id: &ClientId,
        pid: Option<i32>,
    ) -> Result<(), Error> {
        let cleaned = std::panic::catch_unwind(AssertUnwindSafe(|| {
            display.backend().dispatch_single_client(state, id.clone())
        }));
        if let Err(panic) = cleaned {
            self.dropped.push(Dropped::Failed {
                pid,
                cause: format!("as its objects were destroyed: {}", cause(panic.as_ref())),
            });
            let handle = display.handle();
            std::panic::catch_unwind(AssertUnwindSafe(|| {
                handle.backend_handle().with_all_clients(|_| {});
            }))
            .map_err(|_| Error::Backend)?;
        }
        Ok(())
    }
}

/// The objects the backend holds for the client `id`: none for a client
/// gone, which the next dispatch forgets.
fn objects(display: &DisplayHandle, id: ClientId) -> usize {
    let mut objects = 0_usize;
    let _gone = display
        .backend_handle()
        .with_all_objects_for(id, |_| objects += 1);
    objects
}

/// What a panic said: its message, where it is text.
fn cause(panic: &(dyn Any + Send)) -> String {
    panic
        .downcast_ref::<&str>()
        .map(|said| (*said).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic that said nothing".to_owned())
}

#[cfg(test)]
mod tests {
    use super::{Dropped, Ending, cause};

    #[test]
    fn a_client_ended_is_told_the_code_of_its_cause_and_nothing_of_the_compositor() {
        // wayland.xml's wl_display.error: no_memory 2, implementation 3.
        assert_eq!(Ending::NoMemory.code(), 2);
        assert_eq!(Ending::Implementation.code(), 3);
        assert_eq!(
            Ending::Implementation.message(),
            "the compositor failed in one of this client's requests"
        );
        assert_eq!(
            Ending::NoMemory.message(),
            "the client holds more objects than the compositor keeps for one"
        );
    }

    #[test]
    fn a_panic_says_its_message_whatever_its_type() {
        assert_eq!(cause(&"a text"), "a text");
        assert_eq!(cause(&String::from("a string")), "a string");
        assert_eq!(cause(&7_u8), "a panic that said nothing");
    }

    #[test]
    fn each_disconnection_says_its_client_and_its_cause() {
        assert_eq!(
            Dropped::Failed {
                pid: Some(42),
                cause: "injected".to_owned()
            }
            .to_string(),
            "the client of process 42 was disconnected: the compositor failed in serving it \
             (injected); the other clients go on"
        );
        assert_eq!(
            Dropped::Overran { pid: None }.to_string(),
            "a client was disconnected: it kept the compositor reading its requests for 250 ms \
             of processor time, the most one dispatch may use"
        );
        assert_eq!(
            Dropped::Hogged {
                pid: Some(9),
                used: std::time::Duration::from_millis(301),
            }
            .to_string(),
            "the client of process 9 was disconnected: it kept the compositor reading its \
             requests for 301 ms of processor time within 2 s, past the 250 ms a client may use \
             in that time"
        );
        assert_eq!(
            Dropped::Objects {
                pid: Some(7),
                objects: 65_537
            }
            .to_string(),
            "the client of process 7 was disconnected: it held 65537 objects, past the 65536 a \
             client may"
        );
    }
}
