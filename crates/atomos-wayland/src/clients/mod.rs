// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Each client dispatched on its own, so that what goes wrong in one
//! client's requests ends that client alone and never the session
//! (desktop-quality ST-7, ST-8; rules R22.32, R22.33).
//!
//! The server's side of the wire (`atomos_wayland_server`) dispatches one
//! client at a time, and three things a single client can do there would
//! end or freeze every other one:
//!
//! - **A handler that panics.** Under `panic = "abort"` the process ends;
//!   under `panic = "unwind"` the panic leaves the call, and nothing says
//!   whose request it was. Here each client is dispatched by itself
//!   (`Display::dispatch_client`) inside `catch_unwind`: the client whose
//!   request failed is told `wl_display.error` `implementation` and
//!   disconnected, its objects destroyed, and the line [`Dropped::Failed`]
//!   says it. Unwinding out of the display is sound there: it lets go of
//!   its lock before it calls a handler, holds no state of the request
//!   across it, and panics under its lock in nothing of its own (the
//!   porting record's F-15, closed by the adoption of roadmap M22.5). What
//!   a handler changed before it panicked stays changed: the handlers
//!   validate a request before they act on it (R22.32), so a panic is met
//!   before the first change as a rule, and the client's own objects go
//!   with it. The objects of the clients ended outside a dispatch of theirs
//!   are destroyed before any client is read (`Display::clean_up`), so that
//!   a destructor that panics there is said as theirs, and the destructors
//!   after it in that clean-up do not run.
//! - **A client that never stops writing.** The backend reads a client
//!   until its socket is empty, so such a client holds the compositor for
//!   as long as it writes. A deadline thread shuts its socket for reading
//!   once a dispatch used [`quota::DISPATCH_TIME`] of the processor, and
//!   discards what it had queued; the backend then reads the end of the
//!   file, tells the client `wl_display.no_memory` on the write side, still
//!   open (asked of its data, `ClientData::shut_with`), and disconnects it
//!   ([`Dropped::Overran`]). A client that writes in bursts, each short of
//!   that, with pauses between, is told the same and disconnected once its
//!   dispatches used more than [`quota::DISPATCH_TIME`] within
//!   [`quota::DISPATCH_WINDOW`] ([`Dropped::Hogged`]), the window counted on
//!   a [`Now`] -- the time that passes, or a test's own. Either is
//!   judged on the client's own processor time, read on a
//!   [`ProcessorClock`] -- the kernel's clock of the dispatching thread, or
//!   a test's own: once a dispatch, or a
//!   client's window, nears the budget, what the machine took of the
//!   thread's clock -- memory stalls as far as the thread spent them in the
//!   kernel, and the hypervisor's time where it can be read -- is measured
//!   ([`machine`]) and left out, and the client is ended only once the last
//!   [`quota::JUDGED_TIME`] of the budget was its own. A thrashing machine
//!   ends no client that is not at fault, nor an overcommitted one where
//!   the steal is measured; a client that makes the compositor allocate
//!   until the machine reclaims is still held by [`quota::OBJECTS`] and the
//!   per-object bounds. And a client is charged its requests alone: the
//!   display runs the destructors queued since the last clean-up -- the
//!   objects the compositor was done with, whatever client they are of --
//!   and those of the client where its dispatch ended it, at the end of
//!   the dispatch, and tells each handler's part (`meter::Part`); that
//!   clean-up is the compositor's work, charged to no one ([`account`]):
//!   the shell's panel, stopped, was once ended as a flood for the
//!   destruction of its own objects (block panelbudget).
//! - **What a call's time went to.** Each kind of message a dispatch
//!   handles is counted with the processor time its handlers used, once
//!   the call used [`quota::ACCOUNTED_TIME`] ([`account`]); a call past it
//!   is said with its account ([`Held`]), and a client ended for its time
//!   is said with the kind its time went to most.
//! - **A client that makes objects without end.** The backend bounds no
//!   client's objects. Each message makes one object at most, so a client
//!   is counted, after a dispatch, only when the messages since its last
//!   count could have taken it past [`quota::OBJECTS`], and no more often
//!   than once in [`RECOUNT`] messages -- an amortised constant per message
//!   -- and past it the client is told `wl_display.no_memory` and
//!   disconnected ([`Dropped::Objects`]).
//!
//! - **A process that connects without end.** Each connection is a socket
//!   the compositor holds, and the descriptors its client may have it keep
//!   with it: every connection counts against its process -- or a sandboxed
//!   app's instance -- and the total, with a reserve for the shell's roles
//!   ([`connections`]), and one past a bound is closed at once, never
//!   served ([`Unserved::Refused`]), and said at most once in a while.
//!
//! - **A client the protocol refuses.** A request the protocol forbids --
//!   a role taken twice, a popup of no parent, a string that is no UTF-8
//!   -- ends its client with `wl_display.error`, posted by a handler or by
//!   the request's parse; the backend disconnects it on the spot. Every such
//!   ending is said once, [`Dropped::Refused`], with the error's interface,
//!   its name as the protocol's XML gives it, and what the compositor told
//!   the client -- at the end of the dispatch in which it was posted, or of
//!   the next one where it was posted outside of one.
//!
//! Which clients have something to read is asked of the display's epoll
//! instance, which names the clients ready ([`Display::ready_clients`]),
//! and each is found among those served by its id, directly: what a wake
//! does for the clients ready does not grow with the number served
//! (archreview-r70). They are dispatched in the order they connected, as
//! they were before the epoll named them: the protocol orders no two
//! clients' requests, and the kernel promises no order of its ready list.
//! What a wake does for every client served is to ask, before any is read
//! and after the last, whether it was ended and whether the display let go
//! of it -- a few looks under a lock for each -- since a client is ended
//! outside its own dispatch as well, by another's request or by the
//! compositor, and the display names no client ended among those ready. Each client is kept with a duplicate of its socket,
//! which the deadline shuts and the waker watches. A client the display
//! disconnected is forgotten, and its duplicate closed, at the end of the
//! dispatch that disconnected it.
//!
//! What a client is told in pieces goes only where its connection has room
//! ([`Clients::room`]); a connection awaited makes
//! [`Clients::room_waker`] readable once it has (`room`).

pub mod account;
pub mod connections;
mod deadline;
pub mod machine;
mod room;
mod spent;

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::panic::AssertUnwindSafe;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use atomos_monotonic::{Monotonic, Now};
use atomos_syscall_process::Errno;
use atomos_wayland_server::meter::Part;
use atomos_wayland_server::{Client, ClientId, Display, DisplayHandle};

use crate::access::ClientAccess;
use crate::quota;
use account::{Account, Accountant, Accounting, Costs};
use connections::{Admission, Connections, Refused, Unsaid};
use deadline::{Charged, Deadline, Disarmed};
use machine::{Machine, Observation, Sample};
use room::Waker;
use spent::Spent;

pub use deadline::{ProcessorClock, ThreadClocks};

/// Messages a client sends, at the least, between two counts of its
/// objects once it may be near [`quota::OBJECTS`]: a count walks every
/// object the client holds, so it is made at most once in this many
/// messages, which keeps its cost near sixteen objects walked a message.
/// A client may go past the bound by this many objects before it is
/// counted, and by what one dispatch makes before the count after it.
pub const RECOUNT: usize = quota::OBJECTS / 16;

/// Why the compositor ends a client: the `wl_display.error` it is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ending {
    /// `implementation`, "implementation error in compositor": a handler
    /// of its requests failed.
    Implementation,
    /// `no_memory`: it holds more than the compositor keeps for a client.
    NoMemory,
    /// `no_memory`, as for every bound past which the compositor gives a
    /// client no more: its dispatches used more of the compositor's
    /// processor time than one, or than a window, may.
    Time,
}

impl Ending {
    /// The error's code in `wl_display.error`.
    pub(crate) const fn code(self) -> u32 {
        match self {
            Self::NoMemory | Self::Time => crate::compositor::NO_MEMORY,
            Self::Implementation => crate::compositor::IMPLEMENTATION,
        }
    }

    /// What the client is told: nothing of the compositor's state, which a
    /// panic's message may hold.
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::NoMemory => "the client holds more objects than the compositor keeps for one",
            Self::Implementation => "the compositor failed in one of this client's requests",
            Self::Time => {
                "the client's requests kept the compositor past the processor time it gives one \
                 client"
            }
        }
    }
}

/// The clients of a display, each dispatched on its own.
#[derive(Debug)]
pub struct Clients {
    /// The clients served, in the order they connected.
    served: Vec<Served>,
    /// Each client's place in `served`, by its id: how a client the
    /// display names is found, at a cost the number served does not
    /// change.
    places: HashMap<ClientId, usize>,
    /// How many times a client was looked up by its id: what a test holds
    /// the work of a wake to.
    #[cfg(test)]
    looked_up: std::cell::Cell<usize>,
    /// The connections served, counted against their holders and the
    /// total.
    connections: Connections,
    deadline: Deadline,
    /// Where what the machine took of the dispatching thread's clock is
    /// read.
    machine: Arc<Machine>,
    dropped: Vec<Dropped>,
    /// The clients forgotten since they were last taken: those whose
    /// connection ended, for whatever cause.
    ended: Vec<Ended>,
    /// The calls that held the compositor past [`quota::ACCOUNTED_TIME`],
    /// with their accounts.
    held: Vec<Held>,
    /// The clock the spans of each client's window are counted on: the
    /// time that passes, or a test's own, which moves only as the test
    /// moves it, so that which bursts of a client share a window is what
    /// the test says however long the machine keeps a dispatch from its
    /// processor -- on a starved machine the dispatch of one burst lasted
    /// 1.94 s of the clock, which put the burst written after it a window
    /// later (M0.404). The deadline of one dispatch counts processor time,
    /// not this clock.
    clock: Box<dyn Now + Send + Sync>,
    /// When they began to be served, on that clock: what the spans are
    /// counted from.
    began: Instant,
    /// What watches the connections awaited for room.
    waker: Waker,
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
    /// What the display holds of it: why it was ended, once it was.
    access: Arc<ClientAccess>,
    /// Whether its ending was said: by the line of the bound or failure
    /// that ended it, or as [`Dropped::Refused`].
    ending_said: bool,
    /// Its place among the connections served, given back as it goes.
    _admission: Admission,
    /// Its objects at their last count.
    counted: usize,
    /// The messages dispatched since that count.
    since: usize,
    /// The processor time its dispatches used over the window, as the
    /// thread's clock counts it.
    spent: Spent,
    /// Once that is past [`quota::JUDGED_TIME`]: what its dispatches used
    /// since, and what the machine took meanwhile.
    watch: Option<Watch>,
    /// Whether its connection is awaited for room.
    awaited: bool,
}

/// A client watched since its window came past [`quota::JUDGED_TIME`]:
/// what its dispatches used since, and the dispatching thread observed
/// from the start of the first of them, against which the machine's share
/// is measured whole. The share measured is the dispatching thread's over
/// the whole time watched, its work for other clients among it: a client
/// watched may be charged less than it used, never more.
#[derive(Debug, Default)]
struct Watch {
    /// The dispatching thread, observed from the start of the first
    /// dispatch watched.
    observation: Option<Observation>,
    /// The processor time of the dispatches watched, as the thread's clock
    /// counts it.
    used: Duration,
    /// What their requests' time went to: each is accounted from its
    /// start.
    costs: Costs,
}

/// A client with something to read, as [`Clients::ready`] found it.
#[derive(Debug)]
struct Ready {
    id: ClientId,
    pid: Option<i32>,
    charged: Charged,
}

/// How a client's processor time was judged when it was ended: what the
/// thread's clock counted, and of the part the machine's share was
/// measured in, what was the client's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Judged {
    /// The processor time the thread's clock counted.
    pub used: Duration,
    /// The part of it the machine's share was measured in.
    pub measured: Duration,
    /// Of that, the client's own: the rest the machine took.
    pub own: Duration,
}

impl Judged {
    /// The part measured, said: what was the client's own, and what the
    /// machine's.
    fn said(&self) -> String {
        format!(
            "of the {} ms measured, {} ms were its own work and {} ms the machine's",
            self.measured.as_millis(),
            self.own.as_millis(),
            self.measured.saturating_sub(self.own).as_millis()
        )
    }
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
    /// processor, the last [`quota::JUDGED_TIME`] of it its own.
    Overran {
        /// Its process.
        pid: Option<i32>,
        /// How the dispatch's time was judged.
        judged: Judged,
        /// What its requests' time went to, from
        /// [`quota::ACCOUNTED_TIME`] on.
        costs: Costs,
    },
    /// Its dispatches used more than [`quota::DISPATCH_TIME`] of the
    /// processor within [`quota::DISPATCH_WINDOW`], each short of it, at
    /// least [`quota::JUDGED_TIME`] of the part measured its own.
    Hogged {
        /// Its process.
        pid: Option<i32>,
        /// How the window's time was judged: `used` the processor time its
        /// dispatches used within it.
        judged: Judged,
        /// What the time of its dispatches watched went to.
        costs: Costs,
    },
    /// It held more objects than [`quota::OBJECTS`].
    Objects {
        /// Its process.
        pid: Option<i32>,
        /// How many it held when counted.
        objects: usize,
    },
    /// It read too little of what it was told: the events queued for it
    /// came past `atomos_wayland_server::bounds::OUTGOING_BYTES` or
    /// `OUTGOING_DESCRIPTORS`.
    Backlogged {
        /// Its process.
        pid: Option<i32>,
    },
    /// It was ended with `wl_display.error`: a request the protocol
    /// forbids, or a bound past which the compositor keeps nothing more of
    /// it.
    Refused {
        /// Its process.
        pid: Option<i32>,
        /// The interface of the object the error was posted on.
        interface: String,
        /// The error's code, as the interface's `error` enumeration numbers
        /// it.
        code: u32,
        /// What the compositor told it.
        message: String,
    },
}

/// A client in a line to say: by its process, where it is known.
fn who(pid: Option<i32>) -> String {
    pid.map_or_else(
        || "a client".to_owned(),
        |pid| format!("the client of process {pid}"),
    )
}

/// A client whose connection ended, forgotten by a dispatch
/// ([`Clients::take_ended`]): a line to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// Its process, where it is known.
    pub pid: Option<i32>,
}

impl fmt::Display for Ended {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} ended its connection", who(self.pid))
    }
}

impl Dropped {
    /// The client's process, where the compositor knew it.
    #[must_use]
    pub const fn pid(&self) -> Option<i32> {
        match self {
            Self::Failed { pid, .. }
            | Self::Overran { pid, .. }
            | Self::Hogged { pid, .. }
            | Self::Objects { pid, .. }
            | Self::Backlogged { pid }
            | Self::Refused { pid, .. } => *pid,
        }
    }

    /// The bound it passed, as a word: `failure`, `dispatch`, `window`,
    /// `objects`, `backlog`, or `protocol-error` where it was ended with
    /// `wl_display.error`.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Failed { .. } => "failure",
            Self::Overran { .. } => "dispatch",
            Self::Hogged { .. } => "window",
            Self::Objects { .. } => "objects",
            Self::Backlogged { .. } => "backlog",
            Self::Refused { .. } => "protocol-error",
        }
    }
}

impl fmt::Display for Dropped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed { pid, cause } => write!(
                formatter,
                "{} was disconnected: the compositor failed in serving it ({cause}); the other \
                 clients go on",
                who(*pid)
            ),
            Self::Overran { pid, judged, costs } => write!(
                formatter,
                "{} was disconnected: one dispatch of its requests kept the compositor for {} ms \
                 of processor time, past the {} ms one dispatch may use; {}; {}",
                who(*pid),
                judged.used.as_millis(),
                quota::DISPATCH_TIME.as_millis(),
                judged.said(),
                costliest(costs)
            ),
            Self::Hogged { pid, judged, costs } => write!(
                formatter,
                "{} was disconnected: its dispatches kept the compositor for {} ms of processor \
                 time within {} s, past the {} ms a client may use in that time; {}; {}",
                who(*pid),
                judged.used.as_millis(),
                quota::DISPATCH_WINDOW.as_secs(),
                quota::DISPATCH_TIME.as_millis(),
                judged.said(),
                costliest(costs)
            ),
            Self::Backlogged { pid } => write!(
                formatter,
                "{} was disconnected: it read too little of what it was told, and more than the \
                 {} bytes or {} descriptors the compositor queues for one waited",
                who(*pid),
                quota::OUTGOING_BYTES,
                quota::OUTGOING_DESCRIPTORS
            ),
            Self::Objects { pid, objects } => write!(
                formatter,
                "{} was disconnected: it held {objects} objects, past the {} a client may",
                who(*pid),
                quota::OBJECTS
            ),
            Self::Refused {
                pid,
                interface,
                code,
                message,
            } => {
                let error = match atomos_wayland_protocols::error_word(interface, *code) {
                    Some(word) => format!("{interface}.{word} ({code})"),
                    // `wl_display`'s errors may be posted on any object
                    // (wayland.xml): one posted on an object whose
                    // interface defines none is the display's -- a bind
                    // the compositor refused, on the registry.
                    None if !defines_errors(interface) => {
                        match atomos_wayland_protocols::error_word("wl_display", *code) {
                            Some(word) => format!("wl_display.{word} ({code}) on its {interface}"),
                            None => format!(
                                "{interface}'s error {code}, which neither its protocol nor \
                                 wl_display defines"
                            ),
                        }
                    }
                    None => {
                        format!("{interface}'s error {code}, which its protocol does not define")
                    }
                };
                write!(
                    formatter,
                    "{} was disconnected for a protocol error: {error}; it was told {message:?}",
                    who(*pid)
                )
            }
        }
    }
}

/// Whether `interface`'s protocol defines errors of its own: an `error`
/// enumeration, as the protocols' XML names them.
fn defines_errors(interface: &str) -> bool {
    atomos_wayland_protocols::ERRORS
        .iter()
        .any(|(named, _, _)| *named == interface)
}

/// What of `costs` went to the kind of message that used the most, said:
/// its kind and count, and what no handler used, of the time accounted.
fn costliest(costs: &Costs) -> String {
    let covered = costs.covered().as_millis();
    let rest = costs.rest().as_millis();
    match costs.costliest() {
        _ if costs.is_empty() => "none of its time was accounted by kind".to_owned(),
        Some(cost) => format!(
            "of the {covered} ms accounted, {} took {} ms in {} handled, and no handler {rest} ms",
            cost.kind,
            cost.time.as_millis(),
            cost.count
        ),
        None => {
            format!("of the {covered} ms accounted, no handler took any: the backend {rest} ms")
        }
    }
}

/// A call of the backend that held the compositor past
/// [`quota::ACCOUNTED_TIME`] of the processor: a dispatch of a client's
/// requests and the clean-up after clients gone that the backend ran at
/// its end, or a clean-up alone; what its time went to, a line to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The process of the client dispatched, or of the client gone whose
    /// clean-up it was.
    pub pid: Option<i32>,
    /// Whether the call was the client's dispatch, its clean-up after;
    /// otherwise the clean-up alone, after the client was ended.
    pub dispatched: bool,
    /// The processor time of the client's requests: what it is charged.
    pub charged: Duration,
    /// The processor time of the clean-up after its requests -- the
    /// objects of other clients and of clients gone, which the backend
    /// destroys at the end of a dispatch: charged to no one.
    pub clean_up: Duration,
    /// What each part's time went to.
    pub account: Account,
}

impl fmt::Display for Held {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let who = self.pid.map_or_else(
            || "a client".to_owned(),
            |pid| format!("the client of process {pid}"),
        );
        let (charged, clean_up) = (self.charged.as_millis(), self.clean_up.as_millis());
        let whole = self.charged.saturating_add(self.clean_up).as_millis();
        let held = if self.dispatched {
            format!(
                "a dispatch of {who} held the compositor for {whole} ms of processor time: \
                 {charged} ms its requests, {clean_up} ms the clean-up after them"
            )
        } else {
            format!(
                "the clean-up after {who} held the compositor for {clean_up} ms of processor \
                 time, destroying the objects the backend put off"
            )
        };
        formatter.write_str(&held)?;
        // A part under a millisecond -- the few destructions after a
        // flood's shut -- says nothing a line can read.
        for (part, costs) in [
            ("its requests", &self.account.charged),
            ("the clean-up", &self.account.clean_up),
        ] {
            let covered = costs.covered();
            if covered >= Duration::from_millis(1) {
                let covered = covered.as_millis();
                write!(formatter, "; {part}, of the last {covered} ms: {costs}")?;
            }
        }
        Ok(())
    }
}

/// Why a connection is not served.
#[derive(Debug, thiserror::Error)]
pub enum Unserved {
    /// A bound of the connections refused it: it is closed at once.
    #[error("{0}")]
    Refused(Refused),
    /// Its socket could not be duplicated, made not to wait or watched.
    #[error("its socket could not be taken in")]
    Socket(#[source] io::Error),
}

impl Unserved {
    /// Whether this is said: a role's refusal always, an app's at most
    /// once in [`connections::REFUSALS_SAID_EVERY`], every other failure
    /// always.
    #[must_use]
    pub const fn is_said(&self) -> bool {
        match self {
            Self::Refused(refused) => refused.said,
            Self::Socket(_) => true,
        }
    }
}

/// Why the clients cannot be dispatched at all.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The display's epoll instance could not be asked which clients are
    /// ready.
    #[error("the clients' sockets could not be polled")]
    Poll(#[source] io::Error),
    /// A dispatch's deadline could not be armed: the dispatching thread's
    /// processor clock, which the deadline counts, could not be read, or
    /// the deadline's alarm could not be set.
    #[error(
        "a dispatch's deadline could not be armed: its thread's processor clock read, or its alarm set"
    )]
    Clock(#[source] atomos_syscall_process::Errno),
}

impl Clients {
    /// No clients yet, on the machine this process runs on; the
    /// deadline's thread started.
    ///
    /// # Errors
    ///
    /// When the deadline's thread or its alarm cannot be made, or no epoll
    /// instance.
    pub fn new() -> Result<Self, io::Error> {
        Self::on_machine(Machine::of_this_process())
    }

    /// No clients yet, what the machine took of the dispatching thread's
    /// clock read from `machine` -- this process's, its processors' times
    /// as its manager handed them ([`Machine::of_this_process_handed`]) --;
    /// the deadline's thread started.
    ///
    /// # Errors
    ///
    /// When the thread cannot be started, or no epoll instance made.
    pub fn on_machine(machine: Machine) -> Result<Self, io::Error> {
        Self::on(machine, Monotonic, ThreadClocks)
    }

    /// No clients yet, what the machine took of the dispatching thread's
    /// clock read from `machine`, their windows counted on `clock`, and
    /// their dispatches' processor time read on `processor`; the
    /// deadline's thread started.
    ///
    /// # Errors
    ///
    /// When the deadline's thread or its alarm cannot be made, or no epoll
    /// instance.
    pub fn on(
        machine: Machine,
        clock: impl Now + Send + Sync + 'static,
        processor: impl ProcessorClock + 'static,
    ) -> Result<Self, io::Error> {
        let machine = Arc::new(machine);
        let began = clock.now();
        Ok(Self {
            served: Vec::new(),
            places: HashMap::new(),
            #[cfg(test)]
            looked_up: std::cell::Cell::new(0),
            connections: Connections::new(),
            deadline: Deadline::on(
                quota::DISPATCH_TIME,
                quota::JUDGED_TIME,
                quota::ACCOUNTED_TIME,
                Arc::clone(&machine),
                Arc::new(processor),
            )?,
            machine,
            dropped: Vec::new(),
            ended: Vec::new(),
            held: Vec::new(),
            clock: Box::new(clock),
            began,
            waker: Waker::new()?,
        })
    }

    /// Where what the machine took of the dispatching thread's clock is
    /// read: what [`Machine::said`] says.
    #[must_use]
    pub fn machine(&self) -> &Machine {
        &self.machine
    }

    /// Serves `stream` on `display` as a client of `access`, where the
    /// bounds of the connections allow it; closes it at once where they do
    /// not. Its process is the one the kernel says is at its other end.
    ///
    /// # Errors
    ///
    /// [`Unserved::Refused`] past a bound; [`Unserved::Socket`] when the
    /// stream cannot be duplicated, made not to wait or watched for room.
    pub fn insert(
        &mut self,
        display: &mut DisplayHandle,
        stream: UnixStream,
        access: Arc<ClientAccess>,
    ) -> Result<Client, Unserved> {
        let pid = atomos_syscall::net::sockopt::socket_peercred(&stream)
            .ok()
            .and_then(|said| said.pid)
            .map(|pid| pid.as_raw_nonzero().get());
        access.connected_by(pid);
        let admission = self
            .connections
            .admit(access.holder(), Instant::now())
            .map_err(Unserved::Refused)?;
        let socket = Arc::new(stream.try_clone().map_err(Unserved::Socket)?);
        self.waker
            .watch(&socket)
            .map_err(|errno| Unserved::Socket(io::Error::from(errno)))?;
        let client = display
            .insert_client(stream, Arc::<ClientAccess>::clone(&access))
            .map_err(Unserved::Socket)?;
        self.places.insert(client.id(), self.served.len());
        self.served.push(Served {
            id: client.id(),
            socket,
            pid,
            access,
            ending_said: false,
            _admission: admission,
            // Its `wl_display`, which no message of its own made.
            counted: objects(display, &client.id()),
            since: 0,
            spent: Spent::default(),
            watch: None,
            awaited: false,
        });
        Ok(client)
    }

    /// A pidfd of the process at the other end of the connection of the
    /// client `id`, as it was when it connected (`SO_PEERPIDFD`): what names
    /// that process for as long as it is open, whatever reuses its number,
    /// and what no program can set of itself -- never a pid, a unit's name
    /// or an application id; none for a client not served.
    ///
    /// # Errors
    ///
    /// What the kernel answered, where it could not name the process: its
    /// process gone, or a socket with no peer.
    #[must_use]
    pub fn peer_pidfd(&self, id: &ClientId) -> Option<Result<OwnedFd, Errno>> {
        self.served(id)
            .map(|served| atomos_syscall::net::sockopt::socket_peerpidfd(&*served.socket))
    }

    /// The bytes the connection of the client `id` of `display` takes now
    /// without waiting: a quarter of its socket's send buffer where the
    /// backend writes everything it holds for it now and the socket takes
    /// more, none otherwise -- or for a client not served. A connection
    /// whose flush fails other than for want of room is ended, forgotten by
    /// the next dispatch.
    #[must_use]
    pub fn room(&self, display: &DisplayHandle, id: &ClientId) -> usize {
        self.served(id)
            .map_or(0, |served| room::room(display, id, &served.socket))
    }

    /// Awaits room on the connections of `clients`, and no longer on any
    /// other's: [`Self::room_waker`] is readable while one of them has
    /// room.
    pub fn await_room(&mut self, clients: &[ClientId]) {
        for served in &mut self.served {
            let awaited = clients.contains(&served.id);
            if awaited != served.awaited && self.waker.awaited(&served.socket, awaited) {
                served.awaited = awaited;
            }
        }
    }

    /// The descriptor readable while a connection awaited has room
    /// ([`Self::await_room`]): a source of the compositor's loop, which
    /// sends what is to be sent once it is.
    #[must_use]
    pub fn room_waker(&self) -> BorrowedFd<'_> {
        self.waker.descriptor()
    }

    /// The clients served, by their ids.
    pub fn ids(&self) -> impl Iterator<Item = &ClientId> {
        self.served.iter().map(|served| &served.id)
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

    /// The apps' refusals of a connection left unsaid, to be said at `now`
    /// once their interval has passed ([`Connections::overdue`]).
    #[must_use]
    pub fn refusals_overdue(&self, now: Instant) -> Option<Unsaid> {
        self.connections.overdue(now)
    }

    /// When [`Clients::refusals_overdue`] next has refusals to say
    /// ([`Connections::overdue_at`]).
    #[must_use]
    pub fn refusals_due(&self) -> Option<Instant> {
        self.connections.overdue_at()
    }

    /// The clients disconnected for what they did since the last call.
    pub fn take_dropped(&mut self) -> Vec<Dropped> {
        std::mem::take(&mut self.dropped)
    }

    /// The clients whose connections ended since the last call, each by
    /// its process as the kernel said it at its connection: every client
    /// forgotten -- that hung up, that was disconnected for what it did,
    /// or whose socket failed -- in the order it was forgotten.
    pub fn take_ended(&mut self) -> Vec<Ended> {
        std::mem::take(&mut self.ended)
    }

    /// The calls that held the compositor past [`quota::ACCOUNTED_TIME`]
    /// since the last call, each with its account.
    pub fn take_held(&mut self) -> Vec<Held> {
        std::mem::take(&mut self.held)
    }

    /// Dispatches every client with something to read, each on its own and
    /// in the order they connected, with `state`; forgets the clients the
    /// display disconnected.
    ///
    /// # Errors
    ///
    /// When the display cannot be asked which clients are ready, or the
    /// dispatching thread's clock cannot be read.
    pub fn dispatch<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
    ) -> Result<(), Error> {
        self.clean_killed(display, state)?;
        for ready in self.ready(display)? {
            self.dispatch_one(display, state, ready)?;
        }
        // The clients ended in another's dispatch -- told more than they
        // read by its requests -- whose objects that dispatch left.
        self.clean_killed(display, state)?;
        self.say_refused();
        self.forget_gone(display);
        Ok(())
    }

    /// Forgets the clients the display let go of, each said ended, and
    /// finds the rest at their new places where one went.
    fn forget_gone<D: 'static>(&mut self, display: &Display<D>) {
        let handle = display.handle();
        let backend = handle.backend_handle();
        let before = self.served.len();
        // A client forgotten closes its duplicate, the display its own
        // socket before: the kernel takes it out of the waker's instance.
        let ended = &mut self.ended;
        self.served.retain(|served| {
            let alive = backend.get_client_data(&served.id).is_ok();
            if !alive {
                ended.push(Ended { pid: served.pid });
            }
            alive
        });
        if self.served.len() != before {
            self.places = self
                .served
                .iter()
                .enumerate()
                .map(|(place, served)| (served.id.clone(), place))
                .collect();
        }
    }

    /// The place among those served of the client `id`.
    fn place(&self, id: &ClientId) -> Option<usize> {
        #[cfg(test)]
        self.looked_up.set(self.looked_up.get() + 1);
        self.places.get(id).copied()
    }

    /// The client `id`, where it is served.
    fn served(&self, id: &ClientId) -> Option<&Served> {
        self.served.get(self.place(id)?)
    }

    /// The client `id`, to change: once where it is served, else not at
    /// all -- each caller's client is served, and a loop over it leaves no
    /// line for a case that does not come.
    fn served_mut(&mut self, id: &ClientId) -> impl Iterator<Item = &mut Served> {
        let place = self.place(id);
        place
            .and_then(|place| self.served.get_mut(place))
            .into_iter()
    }

    /// Says, once, each client the protocol ended -- with `wl_display.error`
    /// -- whose ending no other line said.
    fn say_refused(&mut self) {
        for served in &mut self.served {
            if served.ending_said {
                continue;
            }
            if let Some(error) = served.access.protocol_error() {
                served.ending_said = true;
                self.dropped.push(Dropped::Refused {
                    pid: served.pid,
                    interface: error.object_interface,
                    code: error.code,
                    message: error.message,
                });
            } else if served.access.backlogged() {
                served.ending_said = true;
                self.dropped.push(Dropped::Backlogged { pid: served.pid });
            }
        }
    }

    /// Takes the ending of the client `id` as said, by the line about to be
    /// pushed: what ended it is no refusal of the protocol's to say again.
    fn ending_said(&mut self, id: &ClientId) {
        for served in self.served_mut(id) {
            served.ending_said = true;
        }
    }

    /// Destroys the objects of the clients the display disconnected outside
    /// a dispatch of theirs -- for events they never read, as the
    /// compositor or another client's requests sent them, or ended by a
    /// bound -- before any client is dispatched and again after the last,
    /// so that their destructors are never charged to another client's
    /// deadline, nor a failure among them to another client: a client's
    /// dispatch cleans up after itself alone
    /// (`atomos_wayland_server::Display::dispatch_client`).
    fn clean_killed<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
    ) -> Result<(), Error> {
        // The display tells a client's data as it ends the client: one
        // ended is either cleaned up already, which a clean-up passes
        // over, or among those this one destroys.
        let killed = self
            .served
            .iter()
            .find(|served| served.access.is_disconnected())
            .map(|served| (served.id.clone(), served.pid));
        // One clean-up destroys the objects of every client disconnected;
        // a failure in it is said as the first of them.
        match killed {
            Some((id, pid)) => self.clean(display, state, &id, pid),
            None => Ok(()),
        }
    }

    /// The clients the display names ready -- with something to read, or
    /// hung up -- among those served, each found by its id, in the order
    /// they connected.
    fn ready<D: 'static>(&self, display: &Display<D>) -> Result<Vec<Ready>, Error> {
        let mut ready: Vec<(usize, Ready)> = display
            .ready_clients()
            .map_err(Error::Poll)?
            .into_iter()
            .filter_map(|id| {
                let place = self.place(&id)?;
                let served = self.served.get(place)?;
                Some((
                    place,
                    Ready {
                        id,
                        pid: served.pid,
                        charged: Charged {
                            socket: Arc::clone(&served.socket),
                            access: Arc::clone(&served.access),
                        },
                    },
                ))
            })
            .collect();
        ready.sort_unstable_by_key(|(place, _)| *place);
        Ok(ready.into_iter().map(|(_, ready)| ready).collect())
    }

    /// Dispatches the client `ready` names under its deadline, and ends it
    /// where it failed, overran or holds too many objects.
    fn dispatch_one<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
        ready: Ready,
    ) -> Result<(), Error> {
        let Ready { id, pid, charged } = ready;
        let id = &id;
        let span = self.span();
        let watched = self.watched(id);
        // A client watched is accounted from the start of each dispatch.
        let dispatch = Rc::new(
            self.deadline
                .arm(charged, watched.is_some())
                .map_err(Error::Clock)?,
        );
        let accounting = Accounting::begin(&dispatch, Part::Requests);
        // The machine's times at the start of the first dispatch of a client
        // watched, and at the end of each: inside the dispatch's time, so
        // that what the samples cost is the client's, and no client makes
        // the compositor sample for nothing.
        let first = (watched == Some(false)).then(|| self.machine.sample(dispatch.thread));
        let dispatched = std::panic::catch_unwind(AssertUnwindSafe(|| {
            display.dispatch_client(state, id, &Accountant)
        }));
        let last_sample = watched.map(|_| self.machine.sample(dispatch.thread));
        let (account, last) = accounting.end();
        let disarmed = self.deadline.disarm(&dispatch);
        self.held_past(pid, true, &disarmed, &account);
        // What the dispatch's requests came to: none where a handler of
        // the clean-up after them failed -- the failure of the client whose
        // object it destroyed, and this one judged as any.
        let requests = match (dispatched, last) {
            (Ok(requests), _) => Some(requests),
            (Err(panic), Some(owner)) => {
                self.failed_in_clean_up(display, state, &owner, panic.as_ref())?;
                None
            }
            (Err(panic), None) => {
                self.ending_said(id);
                self.dropped.push(Dropped::Failed {
                    pid,
                    cause: cause(panic.as_ref()),
                });
                return self.end(display, state, id, pid, Ending::Implementation);
            }
        };
        match (requests, disarmed.shut) {
            // Shut for reading, the client was read to the end of the file
            // and disconnected; or the deadline came as the dispatch ended,
            // and the client goes now, as it would at its next.
            (_, Some(judged)) => {
                self.ending_said(id);
                self.dropped.push(Dropped::Overran {
                    pid,
                    judged,
                    costs: account.charged,
                });
                self.end(display, state, id, pid, Ending::Time)
            }
            // Nothing was read, or the client is gone: the backend
            // disconnected it, and it is forgotten at the end.
            (Some(Err(_)), None) => Ok(()),
            (requests, None) => {
                match self.spend(
                    id,
                    span,
                    disarmed.used,
                    &account.charged,
                    first,
                    last_sample.as_ref(),
                ) {
                    Some((judged, costs)) => {
                        self.ending_said(id);
                        self.dropped.push(Dropped::Hogged { pid, judged, costs });
                        self.end(display, state, id, pid, Ending::Time)
                    }
                    None => match requests {
                        Some(Ok(messages)) => self.count(display, state, id, messages),
                        _ => Ok(()),
                    },
                }
            }
        }
    }

    /// A handler panicked, as `panic` says, in the clean-up after a
    /// dispatch, as it destroyed an object of the client `owner`: that
    /// client's failure, said as its own; one gone is forgotten at the end,
    /// one still there -- whose object the compositor destroyed outside a
    /// dispatch -- ended as any client whose handler failed.
    fn failed_in_clean_up<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
        owner: &ClientId,
        panic: &(dyn Any + Send),
    ) -> Result<(), Error> {
        let pid = self.served(owner).and_then(|served| served.pid);
        self.ending_said(owner);
        self.dropped.push(Dropped::Failed {
            pid,
            cause: format!("as its objects were destroyed: {}", cause(panic)),
        });
        if display
            .handle()
            .backend_handle()
            .get_client_data(owner)
            .is_ok()
        {
            self.end(display, state, owner, pid, Ending::Implementation)?;
        }
        Ok(())
    }

    /// Keeps the call `disarmed` says, of the client of `pid`, with its
    /// `account`, where it held the compositor past
    /// [`quota::ACCOUNTED_TIME`].
    fn held_past(
        &mut self,
        pid: Option<i32>,
        dispatched: bool,
        disarmed: &Disarmed,
        account: &Account,
    ) {
        if disarmed.whole >= quota::ACCOUNTED_TIME {
            self.held.push(Held {
                pid,
                dispatched,
                charged: disarmed.used,
                clean_up: disarmed.whole.saturating_sub(disarmed.used),
                account: account.clone(),
            });
        }
    }

    /// The span of the clients' windows the present lies in.
    fn span(&self) -> u64 {
        let length = quota::DISPATCH_WINDOW.as_nanos() / u128::from(spent::SPANS);
        let since = self.clock.now().saturating_duration_since(self.began);
        u64::try_from(since.as_nanos() / length).unwrap_or(u64::MAX)
    }

    /// Whether the client `id` is watched, its window past
    /// [`quota::JUDGED_TIME`], and if so whether the machine's times were
    /// sampled for it yet.
    fn watched(&self, id: &ClientId) -> Option<bool> {
        self.served(id)
            .and_then(|served| served.watch.as_ref())
            .map(|watch| watch.observation.is_some())
    }

    /// Adds `used`, the processor time of a dispatch of the client `id`
    /// that began in span `span`, to its window; and where the client is
    /// watched, to what it used since, with what that went to, `costs`,
    /// the machine's times sampled at the start of its first dispatch
    /// watched, `first`, and at the end of this one, `last`: how the
    /// window was judged where it is past [`quota::DISPATCH_TIME`] and at
    /// least [`quota::JUDGED_TIME`] of the time watched was the client's
    /// own, and what the time watched went to.
    fn spend(
        &mut self,
        id: &ClientId,
        span: u64,
        used: Duration,
        costs: &Costs,
        mut first: Option<Sample>,
        last: Option<&Sample>,
    ) -> Option<(Judged, Costs)> {
        let mut past = None;
        // Dispatched, the client is served until the dispatch's end.
        for served in self.served_mut(id) {
            let window = served.spent.add(span, used);
            if let (Some(watch), Some(last)) = (&mut served.watch, last) {
                if let Some(first) = first.take() {
                    watch.observation = Some(Observation::new(first));
                }
                watch.used = watch.used.saturating_add(used);
                watch.costs.add(costs);
                let taken = watch
                    .observation
                    .as_mut()
                    .map_or(Duration::ZERO, |observation| observation.taken(last));
                let own = watch.used.saturating_sub(taken);
                if window > quota::DISPATCH_TIME && own >= quota::JUDGED_TIME {
                    past = Some((
                        Judged {
                            used: window,
                            measured: watch.used,
                            own,
                        },
                        watch.costs.clone(),
                    ));
                }
            }
            // Watched from the next dispatch on once the window nears the
            // budget, and no longer once it fell back.
            if window < quota::JUDGED_TIME {
                served.watch = None;
            } else if served.watch.is_none() {
                served.watch = Some(Watch::default());
            }
        }
        past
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
        // Dispatched, the client is served until the dispatch's end.
        for served in self.served_mut(id) {
            served.since = served.since.saturating_add(messages);
            if served.counted.saturating_add(served.since) > quota::OBJECTS
                && served.since >= RECOUNT
            {
                served.counted = objects(&handle, id);
                served.since = 0;
                if served.counted > quota::OBJECTS {
                    ended = Some((served.pid, served.counted));
                }
            }
        }
        match ended {
            Some((pid, objects)) => {
                self.ending_said(id);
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
        crate::compositor::post_display_error(
            id,
            &display.handle(),
            ending.code(),
            ending.message(),
        );
        self.clean(display, state, id, pid)
    }

    /// Destroys the objects of the disconnected clients, the client `id`
    /// among them: the display's clean-up, watched as one, charged to no
    /// one. A handler that panics as they are destroyed is the client's
    /// failure too, and the destructors after it in that clean-up do not
    /// run.
    fn clean<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
        id: &ClientId,
        pid: Option<i32>,
    ) -> Result<(), Error> {
        let watch = Rc::new(self.deadline.watch().map_err(Error::Clock)?);
        let accounting = Accounting::begin(&watch, Part::CleanUp);
        let cleaned =
            std::panic::catch_unwind(AssertUnwindSafe(|| display.clean_up(state, &Accountant)));
        let (account, _gone) = accounting.end();
        let disarmed = self.deadline.disarm(&watch);
        self.held_past(pid, false, &disarmed, &account);
        if let Err(panic) = cleaned {
            self.ending_said(id);
            self.dropped.push(Dropped::Failed {
                pid,
                cause: format!("as its objects were destroyed: {}", cause(panic.as_ref())),
            });
        }
        Ok(())
    }
}

/// The objects the display holds for the client `id`: none for a client
/// gone, which the next dispatch forgets.
fn objects(display: &DisplayHandle, id: &ClientId) -> usize {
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
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use atomos_testkit::wire;
    use atomos_wayland_server::Display;

    use super::account::{Cost, Costs, Kind, Message};
    use super::{
        Clients, Dropped, Ended, Ending, Held, Judged, Machine, Monotonic, ThreadClocks, cause,
    };
    use crate::access::{ClientAccess, SandboxIdentity};

    /// Verifies: M22.5 (archreview-r70: what a wake does for the clients
    /// ready does not grow with the number served). Technique: metamorphic
    /// -- 1, 10 and 50 clients served, the last of them to connect with a
    /// request. Oracle: the count of the clients looked up by their ids, the
    /// same whatever the number served; a lookup that went through the
    /// clients served, as `Vec::contains` and `Iterator::find` did, counts
    /// each client it passes.
    #[test]
    fn a_wake_looks_up_the_clients_ready_alone_whatever_the_number_served() {
        let looked_up = |connected: usize| {
            let mut display = Display::<()>::new().expect("a display");
            // A machine that takes nothing, none of its sources there.
            let none = Path::new("/nonexistent/atomos-wayland-test");
            let machine = Machine::at(none.join("stat"), none.join("task"), None);
            let mut clients =
                Clients::on(machine, Monotonic, ThreadClocks).expect("the deadline's thread");
            // Each client a sandboxed app's instance of its own: the bound
            // of one process's connections would refuse the seventeenth.
            let mut peers: Vec<UnixStream> = (0..connected)
                .map(|instance| {
                    let (ours, theirs) = UnixStream::pair().expect("a socket pair");
                    let access = ClientAccess::sandboxed(SandboxIdentity {
                        instance_id: Some(instance.to_string()),
                        ..SandboxIdentity::default()
                    });
                    clients
                        .insert(&mut display.handle(), ours, Arc::new(access))
                        .expect("served");
                    theirs
                })
                .collect();
            let last = peers.last_mut().expect("a client");
            last.write_all(&wire::sync(2)).expect("written");
            clients.looked_up.set(0);
            clients.dispatch(&mut display, &mut ()).expect("dispatched");
            display.flush_clients().expect("flushed");
            let events = wire::read_events(last).expect("its events");
            assert!(
                events
                    .iter()
                    .any(|event| (event.object, event.opcode) == (2, 0)),
                "the request answered: {events:?}"
            );
            clients.looked_up.get()
        };
        let one = looked_up(1);
        assert_eq!([looked_up(10), looked_up(50)], [one, one]);
        // Found once to be dispatched, then once each for whether it is
        // watched, for its window and for its count of objects.
        assert_eq!(one, 4);
    }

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

    /// Verifies: 0122 (an ending is said, its cause named). Technique:
    /// partition -- an error the protocol names, one it does not, and one
    /// of `wl_display`'s posted on an object whose interface defines none.
    /// Oracle: xdg-shell's XML, whose `xdg_wm_base.error` 0 is `role`, and
    /// wayland.xml, whose `wl_display.error` 0 is `invalid_object` and may
    /// be posted on any object, and whose `wl_registry` defines none.
    #[test]
    fn a_refusal_says_the_error_s_name_or_that_its_protocol_names_none() {
        let refused = |pid, code| Dropped::Refused {
            pid,
            interface: "xdg_wm_base".to_owned(),
            code,
            message: "a surface of two roles".to_owned(),
        };
        assert_eq!(
            refused(Some(5), 0).to_string(),
            "the client of process 5 was disconnected for a protocol error: xdg_wm_base.role \
             (0); it was told \"a surface of two roles\""
        );
        assert_eq!(
            refused(None, 99).to_string(),
            "a client was disconnected for a protocol error: xdg_wm_base's error 99, which its \
             protocol does not define; it was told \"a surface of two roles\""
        );
        // A code posted on an object whose interface defines no errors:
        // wl_display's, which may be posted on any object (wayland.xml).
        let on = |interface: &str, code| Dropped::Refused {
            pid: Some(5),
            interface: interface.to_owned(),
            code,
            message: "wl_registry#2.bind: global 3 is a wl_seat".to_owned(),
        };
        assert_eq!(
            on("wl_registry", 0).to_string(),
            "the client of process 5 was disconnected for a protocol error: \
             wl_display.invalid_object (0) on its wl_registry; it was told \"wl_registry#2.bind: \
             global 3 is a wl_seat\""
        );
        assert_eq!(
            on("wl_registry", 99).to_string(),
            "the client of process 5 was disconnected for a protocol error: wl_registry's error \
             99, which neither its protocol nor wl_display defines; it was told \
             \"wl_registry#2.bind: global 3 is a wl_seat\""
        );
    }

    #[test]
    fn a_call_held_past_its_part_says_each_part_and_what_it_went_to() {
        let destroyed = |interface, count, time| Cost {
            kind: Kind {
                interface,
                message: Message::Destruction,
            },
            count,
            time: Duration::from_millis(time),
        };
        let held = Held {
            pid: Some(53_847),
            dispatched: true,
            charged: Duration::from_millis(2),
            clean_up: Duration::from_millis(310),
            account: super::Account {
                charged: Costs::default(),
                clean_up: Costs {
                    costs: vec![
                        destroyed("wl_buffer", 6, 3),
                        destroyed("wl_surface", 4, 230),
                        destroyed("xdg_toplevel", 1, 1),
                        destroyed("wl_callback", 9, 0),
                        destroyed("wl_region", 2, 0),
                        destroyed("wl_output", 1, 0),
                        destroyed("wl_seat", 1, 0),
                    ],
                    covered: Duration::from_millis(250),
                },
            },
        };
        assert_eq!(
            held.to_string(),
            "a dispatch of the client of process 53847 held the compositor for 312 ms of \
             processor time: 2 ms its requests, 310 ms the clean-up after them; \
             the clean-up, of the last 250 ms: wl_surface destroyed x4 230 ms, wl_buffer \
             destroyed x6 3 ms, xdg_toplevel destroyed x1 1 ms, wl_callback destroyed x9 0 ms, \
             wl_region destroyed x2 0 ms, 2 other kinds 0 ms, 16 ms in no handler"
        );
        // Of a client unknown, its requests accounted, its clean-up too
        // short to say.
        let held = Held {
            pid: None,
            dispatched: true,
            charged: Duration::from_millis(70),
            clean_up: Duration::ZERO,
            account: super::Account {
                charged: Costs {
                    costs: vec![Cost {
                        kind: Kind {
                            interface: "wl_output",
                            message: Message::Bind,
                        },
                        count: 3,
                        time: Duration::from_millis(5),
                    }],
                    covered: Duration::from_millis(9),
                },
                clean_up: Costs {
                    costs: vec![destroyed("wl_surface", 1, 0)],
                    covered: Duration::from_micros(900),
                },
            },
        };
        assert_eq!(
            held.to_string(),
            "a dispatch of a client held the compositor for 70 ms of processor time: 70 ms its \
             requests, 0 ms the clean-up after them; its requests, of the last 9 \
             ms: wl_registry.bind of wl_output x3 5 ms, 4 ms in no handler"
        );
        // The clean-up alone, after a client ended between its dispatches.
        let held = Held {
            pid: Some(7),
            dispatched: false,
            charged: Duration::ZERO,
            clean_up: Duration::from_millis(80),
            account: super::Account {
                charged: Costs::default(),
                clean_up: Costs {
                    costs: vec![destroyed("wl_surface", 40, 15)],
                    covered: Duration::from_millis(20),
                },
            },
        };
        assert_eq!(
            held.to_string(),
            "the clean-up after the client of process 7 held the compositor for 80 ms of \
             processor time, destroying the objects the backend put off; the clean-up, of \
             the last 20 ms: wl_surface destroyed x40 15 ms, 5 ms in no handler"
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
            Dropped::Overran {
                pid: None,
                judged: Judged {
                    used: Duration::from_millis(262),
                    measured: Duration::from_millis(70),
                    own: Duration::from_millis(64),
                },
                costs: Costs {
                    costs: vec![
                        Cost {
                            kind: Kind {
                                interface: "wl_region",
                                message: Message::Request("add"),
                            },
                            count: 1500,
                            time: Duration::from_millis(180),
                        },
                        Cost {
                            kind: Kind {
                                interface: "wl_region",
                                message: Message::Destruction,
                            },
                            count: 2,
                            time: Duration::from_millis(1),
                        },
                    ],
                    covered: Duration::from_millis(190),
                },
            }
            .to_string(),
            "a client was disconnected: one dispatch of its requests kept the compositor for 262 \
             ms of processor time, past the 250 ms one dispatch may use; of the 70 ms measured, \
             64 ms were its own work and 6 ms the machine's; of the 190 ms accounted, \
             wl_region.add took 180 ms in 1500 handled, and no handler 9 ms"
        );
        assert_eq!(
            Dropped::Hogged {
                pid: Some(9),
                judged: Judged {
                    used: Duration::from_millis(301),
                    measured: Duration::from_millis(150),
                    own: Duration::from_millis(150),
                },
                costs: Costs::default(),
            }
            .to_string(),
            "the client of process 9 was disconnected: its dispatches kept the compositor for 301 \
             ms of processor time within 2 s, past the 250 ms a client may use in that time; of \
             the 150 ms measured, 150 ms were its own work and 0 ms the machine's; none of its \
             time was accounted by kind"
        );
        // A flood of what the backend answers itself, `wl_display.sync`:
        // accounted, though no handler ran.
        assert_eq!(
            super::costliest(&Costs {
                costs: Vec::new(),
                covered: Duration::from_millis(190),
            }),
            "of the 190 ms accounted, no handler took any: the backend 190 ms"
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

    #[test]
    fn an_ended_connection_says_its_client_as_a_disconnection_does() {
        assert_eq!(
            Ended { pid: Some(42) }.to_string(),
            "the client of process 42 ended its connection"
        );
        assert_eq!(
            Ended { pid: None }.to_string(),
            "a client ended its connection"
        );
    }

    /// Requirement: a disconnection's process and bound are read apart
    /// from its words (decision 0256 §2), as the fields of the
    /// compositor's entry. Technique: one case of each bound. Oracle: the
    /// cases' own process and the bound each names.
    #[test]
    fn each_disconnection_names_its_process_and_its_bound_apart_from_its_words() {
        // What a bound's judgement measured is no part of either.
        let judged = Judged {
            used: Duration::ZERO,
            measured: Duration::ZERO,
            own: Duration::ZERO,
        };
        let cases = [
            (
                Dropped::Failed {
                    pid: Some(42),
                    cause: "injected".to_owned(),
                },
                Some(42),
                "failure",
            ),
            (
                Dropped::Overran {
                    pid: None,
                    judged,
                    costs: Costs::default(),
                },
                None,
                "dispatch",
            ),
            (
                Dropped::Hogged {
                    pid: Some(9),
                    judged,
                    costs: Costs::default(),
                },
                Some(9),
                "window",
            ),
            (
                Dropped::Objects {
                    pid: Some(7),
                    objects: 65_537,
                },
                Some(7),
                "objects",
            ),
            (
                Dropped::Refused {
                    pid: Some(5),
                    interface: "xdg_wm_base".to_owned(),
                    code: 0,
                    message: "a role given twice".to_owned(),
                },
                Some(5),
                "protocol-error",
            ),
        ];
        for (dropped, pid, word) in cases {
            assert_eq!((dropped.pid(), dropped.word()), (pid, word), "{dropped}");
        }
    }
}
