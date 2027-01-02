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
//! - **A process that holds the compositor's thread.** The display reads a
//!   client once a dispatch (`atomos_wayland_server::bounds::READS`), so a
//!   client that never stops writing is served in turns, one read's
//!   requests at a time, every other client and source of the compositor's
//!   loop between (the module `call`). What its dispatches used is its
//!   holder's: the process at the other end -- or a sandboxed app's
//!   instance, or a role of the shell's ([`connections::Holder`]) -- whose
//!   connections together may use [`quota::DISPATCH_TIME`] of the processor
//!   within [`quota::DISPATCH_WINDOW`]; past it every connection of the
//!   holder is told `wl_display.no_memory` and disconnected, said once
//!   ([`Dropped::Hogged`]). The window is
//!   the holder's, not a connection's, so that no process escapes it by
//!   more connections -- up to [`quota::CONNECTIONS_PER_PROCESS`] -- or by
//!   hanging up and connecting anew: it is kept while any connection of the
//!   holder is served and for one window after its last went. It is counted
//!   on a [`Now`] -- the time that passes, or a test's own -- and
//!   charged the whole of each dispatch, the requests the server answers
//!   itself among it (`wl_display.sync`), up to the clean-up after it. It
//!   is judged on the holder's own processor time, read on a
//!   [`ProcessorClock`] -- the kernel's clock of the dispatching thread, or
//!   a test's own: once a holder's window nears the budget, what the
//!   machine took of the thread's clock -- memory stalls as far as the
//!   thread spent them in the kernel, and the hypervisor's time where it
//!   can be read -- is measured ([`machine`]) and left out, and the holder
//!   is ended only once the last [`quota::JUDGED_TIME`] of the budget was
//!   its own. A thrashing machine ends no client that is not at fault, nor
//!   an overcommitted one where the steal is measured; a client that makes
//!   the compositor allocate until the machine reclaims is still held by
//!   [`quota::OBJECTS`] and the per-object bounds. And a client is charged
//!   its requests alone: the display runs the destructors queued since the
//!   last clean-up -- the objects the compositor was done with, whatever
//!   client they are of -- and those of the client where its dispatch ended
//!   it, at the end of the dispatch, and tells each handler's part
//!   (`meter::Part`); that clean-up is the compositor's work, charged to no
//!   one ([`account`]): the shell's panel, stopped, was once ended as a
//!   flood for the destruction of its own objects (block panelbudget). One
//!   dispatch is judged at its end, never stopped under way: it is bounded
//!   by the requests one read brings,
//!   `atomos_wayland_server::bounds::MESSAGES` at most, each handled under
//!   the bounds of its own kind; a holder past its budget in one dispatch
//!   is ended at that dispatch's end where its window was watched, and at
//!   the end of its next otherwise.
//! - **What a call's time went to.** Each kind of message a dispatch
//!   handles is counted with the processor time its handlers used, once
//!   the call used [`quota::ACCOUNTED_TIME`] ([`account`]); a call past it
//!   is said with its account ([`Held`]), and a client ended for its time
//!   is said with the kind its time went to most.
//! - **A client that makes objects without end.** The backend bounds the
//!   ids a client's objects take, as the compositor gives it them
//!   ([`quota::IDS`]), not how many it holds. Each message makes one object
//!   at most, so a client is counted, after a dispatch, only when the
//!   messages since its last count could have taken it past
//!   [`quota::OBJECTS`], and no more often than once in [`RECOUNT`]
//!   messages -- an amortised constant per message -- and past it the
//!   client is told `wl_display.no_memory` and disconnected
//!   ([`Dropped::Objects`]). One that names ever new ids, its earlier
//!   objects gone, holds few and is ended by the backend at the id past
//!   [`quota::IDS`], with `no_memory` in words that name the bound, said as
//!   [`Dropped::Refused`].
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
//! Which clients have something to read is named by the program's one
//! loop: each client's socket is a source of it from its insertion to its
//! end ([`Clients::serve_on`]; `sources`), so that one wait of the loop
//! names every client ready -- no set of descriptors is kept beside the
//! loop's (decision 0149; coretech-r23 F-2, F-3) --, and each is found
//! among those served by its id, directly: what a wake does for the
//! clients ready does not grow with the number served (archreview-r70).
//! They are dispatched in the order they connected, as they were before
//! the loop named them: the protocol orders no two clients' requests, and
//! the kernel promises no order of its ready list. What a wake does for
//! every client served is to ask, before any is read and after the last,
//! whether it was ended and whether the display let go of it -- a few
//! looks under a lock for each -- since a client is ended outside its own
//! dispatch as well, by another's request or by the compositor. Each client
//! is kept with its socket, shared with the display, which reads it, and
//! with its source. A client the display disconnected is forgotten, its
//! source taken out of the loop and its socket closed with it, at the end
//! of the dispatch that disconnected it.
//!
//! What a client is told in pieces goes only where its connection has room
//! ([`Clients::room`]); a connection awaited for room has its source watch
//! for room too, so that the loop wakes once it has
//! ([`Clients::await_room`]).
//!
//! Who connected is named once, as the connection is accepted, by
//! `atomos_peer`'s one reader (decision 0216): the client's access keeps
//! that [`Caller`](atomos_peer::Caller) ([`ClientAccess::with_caller`]), its process's number
//! the key of the connections' bounds and its pidfd what names its process
//! ([`Clients::peer_pidfd`]).

pub mod account;
mod call;
pub mod connections;
pub mod machine;
pub mod passing;
mod room;
mod sources;
mod spent;

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::net::UnixStream;
use std::panic::AssertUnwindSafe;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use atomos_event_loop::{LoopHandle, RegistrationToken};
use atomos_monotonic::{Monotonic, Now};
use atomos_syscall_process::process::Pid;
use atomos_wayland_server::meter::Part;
use atomos_wayland_server::{Client, ClientId, Display, DisplayHandle};

use crate::access::ClientAccess;
use crate::quota;
use account::{Account, Accountant, Accounting, Costs};
use call::{Call, Measured};
use connections::{Admission, Connections, Holder, Refused, Unsaid};
use machine::{Machine, Observation, Sample};
use sources::{Sockets, Source};
use spent::Spent;

pub use call::{ProcessorClock, ThreadClocks};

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
    /// `no_memory`: it leaves unread more of the descriptors passed it
    /// than the compositor carries for a client ([`passing`]).
    Unread,
}

impl Ending {
    /// The error's code in `wl_display.error`.
    pub(crate) const fn code(self) -> u32 {
        match self {
            Self::NoMemory | Self::Time | Self::Unread => crate::compositor::NO_MEMORY,
            Self::Implementation => crate::compositor::IMPLEMENTATION,
        }
    }

    /// What the client is told: nothing of the compositor's state, which a
    /// panic's message may hold.
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::NoMemory => "the client holds more objects than the compositor keeps for one",
            Self::Unread => {
                "the client leaves unread more of the descriptors passed it than the compositor \
                 carries for one"
            }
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
    /// display names is found, at a cost that grows with the logarithm of
    /// the number served alone.
    places: BTreeMap<ClientId, usize>,
    /// How many times a client was looked up by its id: what a test holds
    /// the work of a wake to.
    #[cfg(test)]
    looked_up: std::cell::Cell<usize>,
    /// The connections served, counted against their holders and the
    /// total.
    connections: Connections,
    /// The processor time each holder's dispatches used over the window:
    /// of every holder with a connection served, and of each other whose
    /// window still holds a dispatch.
    windows: BTreeMap<Arc<Holder>, Window>,
    /// The span the windows were last looked through for those to forget.
    pruned: u64,
    /// Where the dispatching thread's processor time is read.
    processor: Arc<dyn ProcessorClock>,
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
    /// The clock the spans of each holder's window are counted on: the
    /// time that passes, or a test's own, which moves only as the test
    /// moves it, so that which bursts of a holder share a window is what
    /// the test says however long the machine keeps a dispatch from its
    /// processor -- on a starved machine the dispatch of one burst lasted
    /// 1.94 s of the clock, which put the burst written after it a window
    /// later (M0.404). What one dispatch used is counted on the thread's
    /// processor clock, not this clock.
    clock: Box<dyn Now + Send + Sync>,
    /// When they began to be served, on that clock: what the spans are
    /// counted from.
    began: Instant,
    /// The clients' sockets as sources of the loop, and what the loop
    /// named of them.
    sockets: Sockets,
    /// What all the clients hold of the descriptors passed them, unread
    /// ([`passing`]).
    whole: Arc<passing::Whole>,
    /// The clients gone that still hold descriptors passed them unread.
    kept: Vec<Kept>,
}

/// A client gone that still holds descriptors passed it unread: its
/// connection kept open, until its peer read or closed, with what it holds
/// counted -- the kernel lets go of nothing the peer holds unread because
/// the compositor closed its end -- and its place among the connections
/// with it, so that its process connects no more than its bound allows,
/// served and kept together ([`quota::CONNECTIONS_PER_PROCESS`]).
#[derive(Debug)]
struct Kept {
    /// Its connection, held open: the ledger knows it only while it is,
    /// and the loop tells its reading only of an open one.
    socket: Arc<UnixStream>,
    access: Arc<ClientAccess>,
    _admission: Admission,
    /// Its watch for its reading, as a source of the loop: none where the
    /// loop or the kernel did not take it, asked again at each turn -- it
    /// is looked at at each turn all the same, and let go of once read.
    reading: Option<RegistrationToken>,
}

/// One client, as the dispatch keeps it.
#[derive(Debug)]
struct Served {
    id: ClientId,
    /// The client's socket, shared with the display, which reads it: asked
    /// for its room, and known to its ledger of the descriptors passed it
    /// while it is open ([`passing`]).
    socket: Arc<UnixStream>,
    /// Its socket as a source of the loop.
    source: Source,
    /// Its process, as the kernel said it at its connection.
    pid: Option<i32>,
    /// What its connection counts against, and its dispatches' time.
    holder: Arc<Holder>,
    /// What the display holds of it: why it was ended, once it was.
    access: Arc<ClientAccess>,
    /// Whether its ending was said: by the line of the bound or failure
    /// that ended it, or as [`Dropped::Refused`].
    ending_said: bool,
    /// Its place among the connections served, given back as it goes --
    /// or kept with it, where it is kept ([`Kept`]).
    admission: Admission,
    /// Its objects at their last count.
    counted: usize,
    /// The messages dispatched since that count.
    since: usize,
    /// Whether its connection is awaited for room.
    awaited: bool,
    /// Its connection's watch for its reading, as a source of the loop,
    /// while something waits for it ([`passing`]).
    reading: Option<RegistrationToken>,
    /// Whether the kernel refused the descriptors waiting for it at the
    /// last look at its room ([`Clients::room`]): not awaited for room
    /// then, which its socket has, but asked again at the next flush.
    refused: AtomicBool,
}

/// One holder's window: what its dispatches used, and its connections
/// served.
#[derive(Debug, Default)]
struct Window {
    /// Its connections served: the window is kept while there is one, and
    /// for one window after the last.
    connections: usize,
    /// The processor time its dispatches used over the window, as the
    /// thread's clock counts it.
    spent: Spent,
    /// Once that is past [`quota::JUDGED_TIME`]: what its dispatches used
    /// since, and what the machine took meanwhile.
    watch: Option<Watch>,
}

/// A holder watched since its window came past [`quota::JUDGED_TIME`]:
/// what its dispatches used since, and the dispatching thread observed
/// from the start of the first of them, against which the machine's share
/// is measured whole. The share measured is the dispatching thread's over
/// the whole time watched, its work for other clients among it: a holder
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
    holder: Arc<Holder>,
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
    /// The dispatches of its holder's connections used more than
    /// [`quota::DISPATCH_TIME`] of the processor within
    /// [`quota::DISPATCH_WINDOW`], at least [`quota::JUDGED_TIME`] of the
    /// part measured its own: it was disconnected, and every other
    /// connection of its holder with it.
    Hogged {
        /// Its process: the client whose dispatch took its holder past
        /// the budget.
        pid: Option<i32>,
        /// What its connections count against, whose window it was.
        holder: Holder,
        /// The holder's connections disconnected, its own among them.
        connections: usize,
        /// How the window's time was judged: `used` the processor time the
        /// holder's dispatches used within it.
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
    /// It held descriptors the compositor passed it unread, the most of
    /// the connections served of the holder that held the most of its part,
    /// while that part could be passed no more: the apps'
    /// [`passing::APPS_UNREAD`] or the shell's roles'
    /// [`passing::ROLES_UNREAD`] reached (rulebook R22.64).
    Unread {
        /// Its process.
        pid: Option<i32>,
        /// How many it held.
        descriptors: usize,
    },
    /// More messages carrying descriptors would have waited for it to read
    /// what it was passed before than [`passing::HELD_PASSES`].
    Waiting {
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
            | Self::Hogged { pid, .. }
            | Self::Objects { pid, .. }
            | Self::Backlogged { pid }
            | Self::Unread { pid, .. }
            | Self::Waiting { pid }
            | Self::Refused { pid, .. } => *pid,
        }
    }

    /// The bound it passed, as a word: `failure`, `window`, `objects`,
    /// `backlog`, `unread` (the descriptors passed it and left unread,
    /// [`Dropped::Unread`]), `held` (the messages carrying descriptors held
    /// for its reading, [`Dropped::Waiting`]), or `protocol-error` where it
    /// was ended with `wl_display.error`.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Failed { .. } => "failure",
            Self::Hogged { .. } => "window",
            Self::Objects { .. } => "objects",
            Self::Backlogged { .. } => "backlog",
            Self::Unread { .. } => "unread",
            Self::Waiting { .. } => "held",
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
            Self::Hogged {
                pid,
                holder,
                connections,
                judged,
                costs,
            } => {
                let disconnected = if *connections > 1 {
                    format!(
                        "was disconnected with the other connections of {holder}, {connections} \
                         in all: their"
                    )
                } else {
                    format!("was disconnected, the one connection of {holder}: its")
                };
                write!(
                    formatter,
                    "{} {disconnected} dispatches kept the compositor for {} ms of processor \
                     time within {} s, past the {} ms the connections of one process, sandboxed \
                     app's instance or role may use together in that time; {}; {}",
                    who(*pid),
                    judged.used.as_millis(),
                    quota::DISPATCH_WINDOW.as_secs(),
                    quota::DISPATCH_TIME.as_millis(),
                    judged.said(),
                    costliest(costs)
                )
            }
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
            Self::Unread { pid, descriptors } => write!(
                formatter,
                "{} was disconnected: it left {descriptors} descriptors the compositor passed it \
                 unread, the most of its holder's, which held the most of its part, while that \
                 part could be passed no more: the apps may hold {} so together, the shell's \
                 roles {}",
                who(*pid),
                passing::APPS_UNREAD,
                passing::ROLES_UNREAD
            ),
            Self::Waiting { pid } => write!(
                formatter,
                "{} was disconnected: {} messages carrying descriptors waited for it to read what \
                 it was passed before, the most that may",
                who(*pid),
                passing::HELD_PASSES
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
    /// Its socket could not be served by the display.
    #[error("its socket could not be taken in")]
    Socket(#[source] io::Error),
    /// Its socket could not be made a source of the loop.
    #[error("its socket could not be watched")]
    Watch(#[source] atomos_event_loop::Error),
}

impl Unserved {
    /// Whether this is said: a role's refusal always, an app's at most
    /// once in [`connections::REFUSALS_SAID_EVERY`], every other failure
    /// always.
    #[must_use]
    pub const fn is_said(&self) -> bool {
        match self {
            Self::Refused(refused) => refused.said,
            Self::Socket(_) | Self::Watch(_) => true,
        }
    }
}

/// Why the clients cannot be dispatched at all.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The dispatching thread's processor clock, which a holder's window
    /// counts, could not be read.
    #[error("the dispatching thread's processor clock could not be read")]
    Clock(#[source] atomos_syscall_process::Errno),
}

impl Default for Clients {
    /// No clients yet, on the machine this process runs on
    /// ([`Clients::new`]).
    fn default() -> Self {
        Self::new()
    }
}

impl Clients {
    /// No clients yet, on the machine this process runs on.
    #[must_use]
    pub fn new() -> Self {
        Self::on_machine(Machine::of_this_process())
    }

    /// No clients yet, what the machine took of the dispatching thread's
    /// clock read from `machine` -- this process's, its processors' times
    /// as its manager handed them ([`Machine::of_this_process_handed`]).
    #[must_use]
    pub fn on_machine(machine: Machine) -> Self {
        Self::on(machine, Monotonic, ThreadClocks)
    }

    /// No clients yet, what the machine took of the dispatching thread's
    /// clock read from `machine`, their holders' windows counted on
    /// `clock`, and their dispatches' processor time read on `processor`.
    #[must_use]
    pub fn on(
        machine: Machine,
        clock: impl Now + Send + Sync + 'static,
        processor: impl ProcessorClock + 'static,
    ) -> Self {
        let began = clock.now();
        Self {
            served: Vec::new(),
            places: BTreeMap::new(),
            #[cfg(test)]
            looked_up: std::cell::Cell::new(0),
            connections: Connections::new(),
            windows: BTreeMap::new(),
            pruned: 0,
            processor: Arc::new(processor),
            machine: Arc::new(machine),
            dropped: Vec::new(),
            ended: Vec::new(),
            held: Vec::new(),
            clock: Box::new(clock),
            began,
            sockets: Sockets::default(),
            whole: Arc::new(passing::Whole::new(passing::Bounds::COMPOSITOR)),
            kept: Vec::new(),
        }
    }

    /// The clients' sockets sources of the loop of `handle` from now on:
    /// each client's, served already or to come, watched by that loop
    /// alone, whose one wait names the clients ready ([`Self::woken`],
    /// [`Self::dispatch`]) -- moved from the loop they were sources of
    /// before, where they were: a test's that ended with the world it made
    /// the session in. The loop's data is whatever it is: the sources tell
    /// the clients alone. The watches of a peer's reading are made anew on
    /// it at the next dispatch.
    ///
    /// # Errors
    ///
    /// What the loop refused of a client's socket already served: no
    /// memory, the user's watches used up, or the loop ended.
    pub fn serve_on<D: 'static>(
        &mut self,
        handle: &LoopHandle<D>,
    ) -> Result<(), atomos_event_loop::Error> {
        let reading = self
            .served
            .iter_mut()
            .filter_map(|served| served.reading.take())
            .chain(self.kept.iter_mut().filter_map(|kept| kept.reading.take()));
        for token in reading.collect::<Vec<_>>() {
            self.sockets.unwatch_reading(token);
        }
        self.sockets.serve_on(
            Box::new(handle.clone()),
            self.served.iter_mut().map(|served| {
                let Served {
                    source,
                    socket,
                    awaited,
                    ..
                } = served;
                let socket: &Arc<UnixStream> = socket;
                (source, socket, *awaited)
            }),
        )
    }

    /// Whether a client's source woke the loop since the last dispatch --
    /// something to read, room on a connection awaited, or a peer's reading
    /// of what waits for it --: what a turn of the loop dispatches the
    /// clients for ([`Self::dispatch`]).
    #[must_use]
    pub fn woken(&self) -> bool {
        self.sockets.woken()
    }

    /// Whether the loop named a client readable since the last dispatch:
    /// something to read, hung up, or ended -- a turn that dispatches until
    /// none is, as a test turns.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.sockets.readable()
    }

    /// Where what the machine took of the dispatching thread's clock is
    /// read: what [`Machine::said`] says.
    #[must_use]
    pub fn machine(&self) -> &Machine {
        &self.machine
    }

    /// Serves `stream` on `display` as a client of `access`, where the
    /// bounds of the connections allow it; closes it at once where they do
    /// not. Its process is the one its access's caller names, as the kernel
    /// named it when the connection was accepted ([`ClientAccess::pid`]):
    /// none for a connection the compositor made itself, of a socket pair.
    /// Its socket is a source of the loop from now on ([`Self::serve_on`]).
    ///
    /// # Errors
    ///
    /// [`Unserved::Refused`] past a bound; [`Unserved::Watch`] when the
    /// loop does not take its socket; [`Unserved::Socket`] when the display
    /// does not.
    pub fn insert(
        &mut self,
        display: &mut DisplayHandle,
        stream: UnixStream,
        access: Arc<ClientAccess>,
    ) -> Result<Client, Unserved> {
        let pid = access.pid();
        let holder = access.holder();
        let admission = self
            .connections
            .admit(holder.clone(), Instant::now())
            .map_err(Unserved::Refused)?;
        let socket = Arc::new(stream);
        let source = self.sockets.watch(&socket).map_err(Unserved::Watch)?;
        access
            .passing()
            .set(&socket, Arc::clone(&self.whole), holder.clone());
        let inserted =
            display.insert_client(Arc::clone(&socket), Arc::<ClientAccess>::clone(&access));
        let (client, source) = served_as(&self.sockets, source, inserted)?;
        source.name(client.id());
        // The holder's window, kept from its connections before, or anew.
        let holder = match self.windows.get_key_value(&holder) {
            Some((kept, _)) => Arc::clone(kept),
            None => Arc::new(holder),
        };
        self.windows
            .entry(Arc::clone(&holder))
            .or_default()
            .connections += 1;
        self.places.insert(client.id(), self.served.len());
        self.served.push(Served {
            id: client.id(),
            socket,
            source,
            pid,
            holder,
            access,
            ending_said: false,
            admission,
            // Its `wl_display`, which no message of its own made.
            counted: objects(display, &client.id()),
            since: 0,
            awaited: false,
            reading: None,
            refused: AtomicBool::new(false),
        });
        Ok(client)
    }

    /// The pidfd of the process at the other end of the connection of the
    /// client `id` ([`ClientAccess::process`]): as the kernel named it when
    /// the connection was accepted (`SO_PEERPIDFD`, read once, by its
    /// [`Caller`](atomos_peer::Caller)), or the program's the compositor
    /// started on a socket pair -- the very descriptor, never a second --:
    /// what names that process for as long as it is open, whatever reuses
    /// its number, and what no program can set of itself -- never a pid, a
    /// unit's name or an application id. None for a client not served, one
    /// of a socket pair the compositor made for no program it started, or
    /// one whose process the kernel named not.
    #[must_use]
    pub fn peer_pidfd(&self, id: &ClientId) -> Option<BorrowedFd<'_>> {
        self.served(id)?.access.process()
    }

    /// The bytes the connection of the client `id` of `display` takes now
    /// without waiting: a quarter of its socket's send buffer where the
    /// backend writes everything it holds for it now and the socket takes
    /// more, none otherwise -- or for a client not served. A connection
    /// whose flush fails other than for want of room is ended, forgotten by
    /// the next dispatch; but not for the kernel's refusal of the
    /// descriptors waiting for it, its user's count in flight full
    /// (`ETOOMANYREFS`, rulebook R22.64): none then, and the connection
    /// not awaited for room until a look finds it passed.
    #[must_use]
    pub fn room(&self, display: &DisplayHandle, id: &ClientId) -> usize {
        self.served(id).map_or(0, |served| {
            let room = room::room(display, id, &served.socket);
            // Ordering: Relaxed -- the flag is read by `await_room` on the compositor's one thread,
            // and no other data is published through it.
            served.refused.store(room.is_none(), Ordering::Relaxed);
            room.unwrap_or(0)
        })
    }

    /// Awaits room on the connections of `clients`, and no longer on any
    /// other's: the source of each of them watches for room too, so that
    /// the loop wakes while one of them has room ([`Self::woken`]) and what
    /// is to be sent goes once it has.
    pub fn await_room(&mut self, clients: &[ClientId]) {
        for served in &mut self.served {
            // Ordering: Relaxed -- the flag is written by `room` on the compositor's one thread,
            // and no other data is published through it.
            let awaited = clients.contains(&served.id) && !served.refused.load(Ordering::Relaxed);
            if awaited != served.awaited && served.source.await_room(awaited) {
                served.awaited = awaited;
            }
        }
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

    /// Dispatches every client the loop named readable since the last
    /// dispatch ([`Self::serve_on`]), each on its own and in the order they
    /// connected, with `state`; forgets the clients the display
    /// disconnected, and takes their sockets out of the loop.
    ///
    /// # Errors
    ///
    /// When the dispatching thread's clock cannot be read.
    pub fn dispatch<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
    ) -> Result<(), Error> {
        let named = self.sockets.take_readable();
        self.clean_killed(display, state)?;
        self.forget_windows_passed();
        self.look(display);
        for ready in self.in_order(named) {
            // A connection whose end was said in this wake -- with its
            // holder's every connection, by the dispatch of another -- is
            // read no more: its holder is said ended once.
            if !self.ending(&ready.id) {
                self.dispatch_one(display, state, ready)?;
            }
        }
        // The clients ended in another's dispatch -- told more than they
        // read by its requests -- whose objects that dispatch left.
        self.clean_killed(display, state)?;
        self.say_refused();
        self.passes(display, state)?;
        self.forget_gone(display);
        Ok(())
    }

    /// Whether the end of the client `id` was said in this wake: found by
    /// its place, at a cost the number served does not change.
    fn ending(&self, id: &ClientId) -> bool {
        self.served(id).is_some_and(|served| served.ending_said)
    }

    /// Forgets the clients the display let go of, each said ended, and
    /// finds the rest at their new places where one went.
    fn forget_gone<D: 'static>(&mut self, display: &Display<D>) {
        let handle = display.handle();
        let backend = handle.backend_handle();
        let before = self.served.len();
        // A client forgotten leaves the loop, and its socket is closed with
        // its source, the display's share let go before. Its holder's
        // window stays, one connection fewer. One that holds descriptors
        // passed it unread is kept, watched for its reading, until it read
        // or closed. What waited for its reading goes with it: nothing is
        // sent a client gone.
        let (gone, alive): (Vec<Served>, Vec<Served>) = std::mem::take(&mut self.served)
            .into_iter()
            .partition(|served| backend.get_client_data(&served.id).is_err());
        self.served = alive;
        for served in gone {
            self.ended.push(Ended { pid: served.pid });
            self.windows
                .entry(Arc::clone(&served.holder))
                .and_modify(|window| window.connections = window.connections.saturating_sub(1));
            self.sockets.forget(&served.source);
            let passing = served.access.passing();
            passing.forget_held();
            if passing.looked_at() > 0 {
                let reading = served
                    .reading
                    .or_else(|| self.sockets.watch_reading(&served.socket));
                self.kept.push(Kept {
                    socket: served.socket,
                    access: served.access,
                    _admission: served.admission,
                    reading,
                });
            } else if let Some(reading) = served.reading {
                self.sockets.unwatch_reading(reading);
            }
        }
        if self.served.len() != before {
            self.places = self
                .served
                .iter()
                .enumerate()
                .map(|(place, served)| (served.id.clone(), place))
                .collect();
        }
    }

    /// Forgets, once a span, the windows of the holders that hold no
    /// connection served and whose window holds no dispatch any more: so
    /// that the windows kept are those of the holders served and of those
    /// served within the last window, however many came and went.
    fn forget_windows_passed(&mut self) {
        let span = self.span();
        if span == self.pruned {
            return;
        }
        self.pruned = span;
        self.windows
            .retain(|_, window| window.connections > 0 || !window.spent.is_passed(span));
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

    /// What waits for each client's reading sent where it may pass now
    /// ([`passing`]), and each client kept let go of once it read; where a
    /// send waited for its part's bound -- the apps' or the shell's roles'
    /// -- the bound put down to that part's holder that holds the most,
    /// its connection served that holds the most ended for it
    /// ([`Dropped::Unread`]);
    /// each client more sends would have waited for than
    /// [`passing::HELD_PASSES`] ended ([`Dropped::Waiting`]); and each
    /// connection watched for its reading while something waits for it.
    fn passes<D: 'static>(&mut self, display: &mut Display<D>, state: &mut D) -> Result<(), Error> {
        // A connection kept is let go of once its peer read or closed, and
        // its watch with it.
        let (read, kept): (Vec<Kept>, Vec<Kept>) = std::mem::take(&mut self.kept)
            .into_iter()
            .partition(|kept| kept.access.passing().looked_at() == 0);
        self.kept = kept;
        for reading in read.into_iter().filter_map(|kept| kept.reading) {
            self.sockets.unwatch_reading(reading);
        }
        for kept in &mut self.kept {
            if kept.reading.is_none() {
                kept.reading = self.sockets.watch_reading(&kept.socket);
            }
        }
        let released = |served: &[Served]| {
            for served in served {
                for send in served.access.passing().released() {
                    send();
                }
            }
        };
        // The bound is reached where a send waits for it after the sends
        // held were asked again, now that the clients' reading was seen: a
        // send that waited for it at an earlier turn, and passes now, puts
        // it down to no one.
        let _earlier = self.whole.reached();
        released(&self.served);
        let mut ending = Vec::new();
        let reached = self.whole.reached();
        for part in &reached {
            if self.whole.full(*part)
                && let Some(holder) = self.holder(*part)
            {
                ending.push((holder.0, holder.1, Some(holder.2)));
            }
        }
        if !reached.is_empty() {
            released(&self.served);
        }
        ending.extend(
            self.served
                .iter()
                .filter(|served| served.access.passing().overflowed())
                .map(|served| (served.id.clone(), served.pid, None)),
        );
        for (id, pid, holding) in ending {
            if self
                .served
                .iter()
                .any(|served| served.id == id && !served.ending_said)
            {
                self.ending_said(&id);
                self.dropped.push(match holding {
                    Some(descriptors) => Dropped::Unread { pid, descriptors },
                    None => Dropped::Waiting { pid },
                });
                self.end(display, state, &id, pid, Ending::Unread)?;
            }
        }
        for served in &mut self.served {
            let waiting = served.access.passing().waiting();
            match (waiting, served.reading) {
                (true, None) => served.reading = self.sockets.watch_reading(&served.socket),
                (false, Some(reading)) => {
                    self.sockets.unwatch_reading(reading);
                    served.reading = None;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// What each client served that holds descriptors read, looked at
    /// where the display holds nothing more for it: a descriptor still
    /// queued there is in no socket's queue, and one just written is unread
    /// by its nature. Looked at as the turn begins, before its requests are
    /// answered: the display wrote what it held at the end of the turn
    /// before, so that a client told something at every turn -- answered
    /// for each request -- is seen to have read all the same. The client's
    /// reading wakes the loop while something waits.
    fn look<D: 'static>(&self, display: &Display<D>) {
        let handle = display.handle();
        let backend = handle.backend_handle();
        for served in &self.served {
            let passing = served.access.passing();
            if passing.unread().descriptors() > 0 && backend.unsent(&served.id) == 0 {
                passing.looked_at();
            }
        }
    }

    /// The client served that `part`'s bound is put down to, its process
    /// and how many it holds: of the holder of `part` -- a process, a
    /// sandboxed instance or a role -- that holds the most over all its
    /// connections, served and kept, the connection served that holds the
    /// most. None where that holder's connections served hold none: what
    /// it holds is in connections ended and kept already, let go only as
    /// their peers read or close, and no other holder's client is ended for
    /// it.
    fn holder(&self, part: passing::Part) -> Option<(ClientId, Option<i32>, usize)> {
        let most = self
            .served
            .iter()
            .map(|served| &served.access)
            .chain(self.kept.iter().map(|kept| &kept.access))
            .filter_map(|access| access.passing().holder())
            .filter(|holder| passing::Part::of(holder) == part)
            .max_by_key(|holder| self.whole.held(holder))?;
        self.served
            .iter()
            .filter(|served| served.access.passing().holder() == Some(most))
            .map(|served| (served, served.access.passing().unread().descriptors()))
            .filter(|(_, descriptors)| *descriptors > 0)
            .max_by_key(|(_, descriptors)| *descriptors)
            .map(|(served, descriptors)| (served.id.clone(), served.pid, descriptors))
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
    /// window, nor a failure among them to another client: a client's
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

    /// The clients `named` -- those the loop named readable: with
    /// something to read, hung up, or ended -- among those served, each
    /// found by its id, once, in the order they connected.
    fn in_order(&self, named: Vec<ClientId>) -> Vec<Ready> {
        let mut ready: Vec<(usize, Ready)> = named
            .into_iter()
            .filter_map(|id| {
                let place = self.place(&id)?;
                let served = self.served.get(place)?;
                Some((
                    place,
                    Ready {
                        id,
                        pid: served.pid,
                        holder: Arc::clone(&served.holder),
                    },
                ))
            })
            .collect();
        ready.sort_unstable_by_key(|(place, _)| *place);
        ready.dedup_by_key(|(place, _)| *place);
        ready.into_iter().map(|(_, ready)| ready).collect()
    }

    /// Dispatches the client `ready` names, charges what the dispatch used
    /// to its holder's window, and ends it where it failed, or holds too
    /// many objects, and its holder's every connection where the window is
    /// past the budget.
    fn dispatch_one<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
        ready: Ready,
    ) -> Result<(), Error> {
        let Ready { id, pid, holder } = ready;
        let id = &id;
        let span = self.span();
        let watched = self.watched(&holder);
        // A holder watched is accounted from the start of each dispatch.
        let call = Rc::new(
            Call::dispatch(&self.processor, quota::ACCOUNTED_TIME, watched.is_some())
                .map_err(Error::Clock)?,
        );
        let accounting = Accounting::begin(&call, Part::Requests);
        // The machine's times at the start of the first dispatch of a holder
        // watched: inside the dispatch's time, so that what the sample costs
        // is the holder's, and no holder makes the compositor sample for
        // nothing. The last is taken where the holder is judged ([`spend`]).
        let first = (watched == Some(false)).then(|| self.machine.sample(call.thread));
        let dispatched = std::panic::catch_unwind(AssertUnwindSafe(|| {
            display.dispatch_client(state, id, &Accountant)
        }));
        let (account, last) = accounting.end();
        let measured = call.end();
        self.held_past(pid, true, &measured, &account);
        // The dispatch's time is its holder's however it ended: what a
        // client that hung up, was refused or failed had the compositor
        // read is as much its own as what it had it handle.
        let past = self.spend(
            &holder,
            span,
            measured.used,
            &account.charged,
            first,
            watched.map(|_| call.thread),
        );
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
                self.end(display, state, id, pid, Ending::Implementation)?;
                // Its holder past the budget all the same: its other
                // connections go with it.
                return match past {
                    Some((judged, costs)) => {
                        self.end_holder(display, state, (id, pid), &holder, judged, costs)
                    }
                    None => Ok(()),
                };
            }
        };
        if let Some((judged, costs)) = past {
            return self.end_holder(display, state, (id, pid), &holder, judged, costs);
        }
        match requests {
            Some(Ok(messages)) => self.count(display, state, id, messages),
            // Nothing was read, or the client is gone: the backend
            // disconnected it, and it is forgotten at the end.
            _ => Ok(()),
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

    /// Keeps the call `measured` says, of the client of `pid`, with its
    /// `account`, where it held the compositor past
    /// [`quota::ACCOUNTED_TIME`].
    fn held_past(
        &mut self,
        pid: Option<i32>,
        dispatched: bool,
        measured: &Measured,
        account: &Account,
    ) {
        if measured.whole >= quota::ACCOUNTED_TIME {
            self.held.push(Held {
                pid,
                dispatched,
                charged: measured.used,
                clean_up: measured.whole.saturating_sub(measured.used),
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

    /// Whether `holder` is watched, its window past
    /// [`quota::JUDGED_TIME`], and if so whether the machine's times were
    /// sampled for it yet.
    fn watched(&self, holder: &Holder) -> Option<bool> {
        self.windows
            .get(holder)
            .and_then(|window| window.watch.as_ref())
            .map(|watch| watch.observation.is_some())
    }

    /// Adds `used`, the processor time of a dispatch of a connection of
    /// `holder` that began in span `span`, to its window; and where the
    /// holder was watched as the dispatch began, on the thread `watched`,
    /// to what it used since, with what that went to, `costs`, the
    /// machine's times sampled at the start of its first dispatch watched,
    /// `first`: how the window was judged where it is past
    /// [`quota::DISPATCH_TIME`] and at least [`quota::JUDGED_TIME`] of the
    /// time watched was the holder's own, and what the time watched went
    /// to. The machine's times are sampled again only there, past the
    /// budget: a sample reads every processor's times (some 180 us on 64
    /// processors, measured 2026-12-30), more than a dispatch of one read
    /// of small requests costs, so that a sample at each dispatch watched
    /// would charge a holder near its budget more for its measuring than
    /// for its work.
    fn spend(
        &mut self,
        holder: &Holder,
        span: u64,
        used: Duration,
        costs: &Costs,
        first: Option<Sample>,
        watched: Option<Pid>,
    ) -> Option<(Judged, Costs)> {
        // Its connection dispatched is served until the dispatch's end, and
        // its window with it.
        let kept = self.windows.get_mut(holder)?;
        let window = kept.spent.add(span, used);
        let mut past = None;
        if let (Some(watch), Some(thread)) = (&mut kept.watch, watched) {
            if let Some(first) = first {
                watch.observation = Some(Observation::new(first));
            }
            watch.used = watch.used.saturating_add(used);
            watch.costs.add(costs);
            if window > quota::DISPATCH_TIME {
                let last = self.machine.sample(thread);
                let taken = watch
                    .observation
                    .as_mut()
                    .map_or(Duration::ZERO, |observation| observation.taken(&last));
                let own = watch.used.saturating_sub(taken);
                if own >= quota::JUDGED_TIME {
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
        }
        // Watched from the next dispatch on once the window nears the
        // budget, and no longer once it fell back.
        if window < quota::JUDGED_TIME {
            kept.watch = None;
        } else if kept.watch.is_none() {
            kept.watch = Some(Watch::default());
        }
        past
    }

    /// Ends every connection of `holder`, whose window `judged` found past
    /// the budget at a dispatch of the client `id` of `pid`, what its time
    /// watched went to `costs`, each told `wl_display.no_memory`
    /// ([`Ending::Time`]); says it once, and destroys their objects.
    fn end_holder<D: 'static>(
        &mut self,
        display: &mut Display<D>,
        state: &mut D,
        (id, pid): (&ClientId, Option<i32>),
        holder: &Holder,
        judged: Judged,
        costs: Costs,
    ) -> Result<(), Error> {
        let handle = display.handle();
        let backend = handle.backend_handle();
        let mut connections = 0;
        for served in &mut self.served {
            // Those of its connections still served: one that hung up or
            // was ended earlier in this wake is gone from the display.
            if *served.holder == *holder && backend.get_client_data(&served.id).is_ok() {
                served.ending_said = true;
                connections += 1;
                crate::compositor::post_display_error(
                    &served.id,
                    &handle,
                    Ending::Time.code(),
                    Ending::Time.message(),
                );
            }
        }
        self.dropped.push(Dropped::Hogged {
            pid,
            holder: holder.clone(),
            connections,
            judged,
            costs,
        });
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
        let call =
            Rc::new(Call::clean_up(&self.processor, quota::ACCOUNTED_TIME).map_err(Error::Clock)?);
        let accounting = Accounting::begin(&call, Part::CleanUp);
        let cleaned =
            std::panic::catch_unwind(AssertUnwindSafe(|| display.clean_up(state, &Accountant)));
        let (account, _gone) = accounting.end();
        let measured = call.end();
        self.held_past(pid, false, &measured, &account);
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

/// The client the display served a socket as, `inserted`, and `watch`,
/// its socket's source; or, where the display refused it, `watch`
/// forgotten: the loop keeps nothing of a socket no client is served on.
///
/// # Errors
///
/// [`Unserved::Socket`]: the display's refusal.
fn served_as(
    sockets: &Sockets,
    watch: Source,
    inserted: Result<Client, io::Error>,
) -> Result<(Client, Source), Unserved> {
    match inserted {
        Ok(client) => Ok((client, watch)),
        Err(error) => {
            sockets.forget(&watch);
            Err(Unserved::Socket(error))
        }
    }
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
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use atomos_event_loop::EventLoop;
    use atomos_peer::Caller;
    use atomos_testkit::wire;
    use atomos_wayland_protocols::role::ShellRole;
    use atomos_wayland_server::{ClientId, Display};

    use super::account::{Cost, Costs, Kind, Message};
    use super::{
        Clients, Dropped, Ended, Ending, Held, Judged, Machine, Monotonic, ThreadClocks, Unserved,
        cause, served_as,
    };
    use crate::access::{ClientAccess, SandboxIdentity};
    use crate::clients::connections::Holder;

    /// Verifies: decision 0149 (the clients' sockets sources of the one
    /// loop). Technique: state transition -- a client served before any
    /// loop, then on a first loop, then on a second, awaited for room on
    /// the first. Oracle: specification -- the loop given last alone names
    /// it, readable and with room as it was watched before; the first is
    /// quiet though the client has something to read.
    #[test]
    fn clients_served_on_a_second_loop_are_sources_of_that_one_alone() {
        let mut display = Display::<()>::new(crate::quota::IDS);
        let mut clients = Clients::new();
        let (ours, mut theirs) = UnixStream::pair().expect("a socket pair");
        let id = clients
            .insert(
                &mut display.handle(),
                ours,
                Arc::new(ClientAccess::public()),
            )
            .expect("served")
            .id();
        let mut first = EventLoop::<()>::new().expect("a loop");
        clients
            .serve_on(&first.handle())
            .expect("served on the first");
        clients.await_room(std::slice::from_ref(&id));
        first
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("the first looked");
        assert!(clients.woken() && !clients.ready(), "room, nothing to read");
        let _taken = clients.sockets.take_readable();
        let mut second = EventLoop::<()>::new().expect("a loop");
        clients
            .serve_on(&second.handle())
            .expect("served on the second");
        theirs.write_all(&wire::sync(2)).expect("written");
        first
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("the first looked");
        assert!(!clients.woken(), "the first loop names it no more");
        second
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("the second looked");
        assert!(clients.ready(), "the second names it readable");
        let _taken = clients.sockets.take_readable();
        clients.await_room(&[]);
        second
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("the second looked");
        assert!(clients.ready(), "still readable, its request unread");
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        second
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("the second looked");
        assert!(!clients.woken(), "read, and no longer awaited for room");
    }

    /// Verifies: decision 0149 (the clients' sockets sources of the one
    /// loop). Technique: fault-injection -- the display's refusal, which
    /// no connection reaches short of `u32::MAX` clients served. Oracle:
    /// specification -- the socket refused leaves the loop: what its peer
    /// writes wakes the loop no more.
    #[test]
    fn a_socket_the_display_refused_leaves_the_loop() {
        let mut clients = Clients::new();
        let mut event_loop = EventLoop::<()>::new().expect("a loop");
        clients
            .serve_on(&event_loop.handle())
            .expect("served on the loop");
        let (ours, mut theirs) = UnixStream::pair().expect("a socket pair");
        let ours = Arc::new(ours);
        let watch = clients.sockets.watch(&ours).expect("watched");
        let refused = std::io::Error::from(std::io::ErrorKind::OutOfMemory);
        let unserved = served_as(&clients.sockets, watch, Err(refused)).expect_err("refused");
        assert!(matches!(unserved, Unserved::Socket(_)), "{unserved:?}");
        theirs.write_all(&wire::sync(2)).expect("written");
        event_loop
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("the loop looked");
        assert!(!clients.woken(), "no source of the loop");
    }

    /// Verifies: M22.5 (archreview-r70: what a wake does for the clients
    /// ready does not grow with the number served). Technique: metamorphic
    /// -- 1, 10 and 50 clients served, the last of them to connect with a
    /// request. Oracle: the count of the clients looked up by their ids, the
    /// same whatever the number served, and each lookup the wake makes
    /// among them: one that went through the clients served instead, as
    /// `Vec::contains`, `Iterator::find` and `Iterator::any` did, is not
    /// counted, and the count falls short.
    #[test]
    fn a_wake_looks_up_the_clients_ready_alone_whatever_the_number_served() {
        let looked_up = |connected: usize| {
            let mut display = Display::<()>::new(crate::quota::IDS);
            // A machine that takes nothing, none of its sources there.
            let none = Path::new("/nonexistent/atomos-wayland-test");
            let machine = Machine::at(none.join("stat"), none.join("task"), None);
            let mut clients = Clients::on(machine, Monotonic, ThreadClocks);
            let mut event_loop = EventLoop::<()>::new().expect("a loop");
            clients
                .serve_on(&event_loop.handle())
                .expect("the clients watched");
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
            event_loop
                .dispatch(Some(Duration::ZERO), &mut ())
                .expect("the loop looked");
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
        // Found once to see whether its end was said in this wake, once to
        // be dispatched, then once for its count of objects; its holder's
        // window is found by its holder, which it is dispatched with.
        assert_eq!(one, 3);
    }

    /// Verifies: R22.64. Technique: scenario, boundary -- the bound on all
    /// the clients lowered to 300. Oracle: the clients ended and why, the
    /// connections kept, and the sends run.
    ///
    /// A client holds 200 descriptors passed it unread, and a second's send
    /// of 200 waits for the bound on all: the bound is put down to the
    /// first, ended for what it holds, its socket kept with its count; at
    /// the turns after, the bound still held by the one kept, nobody is
    /// ended -- the second only waits; once the first's peer closed, what
    /// it held is let go and the second's send goes.
    #[test]
    fn the_bound_on_all_is_put_down_to_the_holder_and_to_no_one_while_one_ended_holds_it() {
        let mut display = Display::<()>::new(crate::quota::IDS);
        let none = Path::new("/nonexistent/atomos-wayland-test");
        let machine = Machine::at(none.join("stat"), none.join("task"), None);
        let mut clients = Clients::on(machine, Monotonic, ThreadClocks);
        clients.whole = Arc::new(super::passing::Whole::new(super::passing::Bounds {
            apps: 300,
            roles: 300,
            holder: 300,
        }));
        let mut served = |instance: &str| {
            let (ours, theirs) = UnixStream::pair().expect("a socket pair");
            let access = Arc::new(
                ClientAccess::sandboxed(SandboxIdentity {
                    instance_id: Some(instance.to_owned()),
                    ..SandboxIdentity::default()
                })
                .with_caller(Caller::of(&ours).ok()),
            );
            let client = clients
                .insert(&mut display.handle(), ours, Arc::clone(&access))
                .expect("served");
            (client.id(), access, theirs)
        };
        let (hoarder, hoarding, hoarders_peer) = served("hoarder");
        let (waiter, waiting, _waiters_peer) = served("waiter");
        // The hoarder is passed 200, and reads none of them.
        assert!(hoarding.passing().passes_now(200, || None));
        let socket = clients
            .served(&hoarder)
            .map(|served| Arc::clone(&served.socket))
            .expect("served");
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        atomos_syscall::net::sendmsg(
            &*socket,
            b"m",
            &vec![null.as_fd(); 200],
            atomos_syscall::net::SendFlags::DONTWAIT,
        )
        .expect("passed");
        drop(socket);
        // The waiter's 200 wait for the bound on all.
        let sent = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&sent);
        let later = move || {
            Some(Box::new(move || {
                // Ordering: Relaxed -- a count the test alone keeps, read on its own thread after
                // the dispatch that sent; nothing else is published through it.
                counted.fetch_add(1, Ordering::Relaxed);
            }) as super::passing::Later)
        };
        assert!(!waiting.passing().passes_now(200, later));
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        let pid = i32::try_from(std::process::id()).expect("a pid");
        assert_eq!(
            clients.take_dropped(),
            [Dropped::Unread {
                pid: Some(pid),
                descriptors: 200
            }]
        );
        assert_eq!(clients.kept.len(), 1, "its socket kept with its count");
        let served_ids = |clients: &Clients| -> Vec<ClientId> {
            clients
                .served
                .iter()
                .map(|served| served.id.clone())
                .collect()
        };
        assert_eq!(
            served_ids(&clients),
            std::slice::from_ref(&waiter),
            "the hoarder ended"
        );
        for _ in 0..2 {
            clients.dispatch(&mut display, &mut ()).expect("dispatched");
        }
        assert_eq!(clients.take_dropped(), [], "the waiter only waits");
        // Ordering: Relaxed -- a count the test alone keeps, read on its own thread after the
        // dispatch that sent; nothing else is published through it.
        assert_eq!(sent.load(Ordering::Relaxed), 0);
        drop(hoarders_peer);
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        assert!(clients.kept.is_empty(), "let go once its peer closed");
        // Ordering: Relaxed -- a count the test alone keeps, read on its own thread after the
        // dispatch that sent; nothing else is published through it.
        assert_eq!(sent.load(Ordering::Relaxed), 1, "the waiter's send went");
        // The bound it waited for at the turns before is no cause to end
        // it now that its send passed.
        assert_eq!(clients.take_dropped(), []);
        assert_eq!(served_ids(&clients), [waiter], "the waiter served on");
    }

    /// Verifies: R22.64 (review inflightdescriptors2, finding 1; the
    /// coordinator's ruling of 2026-12-30 16:50). Technique: scenario,
    /// state transition. Oracle: the rule of `holder`, the parts' bounds.
    ///
    /// Under an apps' part of 500 and a holder's bound of 400, the
    /// instance "hoarder" holds 200 and 100 on two connections, "innocent"
    /// 100 on one, and "waiter"'s 150 wait for the apps' part. The bound is
    /// put down to the hoarder at each turn, its connection that holds the
    /// most first -- kept -- then its other, though the one kept holds more
    /// than that other and as much as anyone: never to the innocent one.
    /// Once the hoarder's connections are all kept, it is put down to no
    /// one. A role passes in the roles' part throughout, and the waiter's
    /// send goes once the hoarder's peers closed.
    #[test]
    fn the_bound_of_the_apps_is_put_down_to_the_holder_of_the_most_over_its_connections() {
        let mut display = Display::<()>::new(crate::quota::IDS);
        let none = Path::new("/nonexistent/atomos-wayland-test");
        let machine = Machine::at(none.join("stat"), none.join("task"), None);
        let mut clients = Clients::on(machine, Monotonic, ThreadClocks);
        clients.whole = Arc::new(super::passing::Whole::new(super::passing::Bounds {
            apps: 500,
            roles: 300,
            holder: 400,
        }));
        let mut served = |access: ClientAccess| {
            let (ours, theirs) = UnixStream::pair().expect("a socket pair");
            let access = Arc::new(access.with_caller(Caller::of(&ours).ok()));
            let client = clients
                .insert(&mut display.handle(), ours, Arc::clone(&access))
                .expect("served");
            (client.id(), access, theirs)
        };
        let instance = |name: &str| {
            ClientAccess::sandboxed(SandboxIdentity {
                instance_id: Some(name.to_owned()),
                ..SandboxIdentity::default()
            })
        };
        let first = served(instance("hoarder"));
        let second = served(instance("hoarder"));
        let innocent = served(instance("innocent"));
        let waiter = served(instance("waiter"));
        let role = served(ClientAccess::shell(ShellRole::Panel));
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        for ((id, access, _), count) in [(&first, 200), (&second, 100), (&innocent, 100)] {
            assert!(access.passing().passes_now(count, || None));
            let socket = clients
                .served(id)
                .map(|served| Arc::clone(&served.socket))
                .expect("served");
            atomos_syscall::net::sendmsg(
                &*socket,
                b"m",
                &vec![null.as_fd(); count],
                atomos_syscall::net::SendFlags::DONTWAIT,
            )
            .expect("passed");
        }
        let sent = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&sent);
        assert!(!waiter.1.passing().passes_now(150, move || {
            Some(Box::new(move || {
                // Ordering: Relaxed -- a count the test alone keeps, read on its own thread after
                // the dispatch that sent; nothing else is published through it.
                counted.fetch_add(1, Ordering::Relaxed);
            }) as super::passing::Later)
        }));
        let pid = Some(i32::try_from(std::process::id()).expect("a pid"));
        let served_ids = |clients: &Clients| -> Vec<ClientId> {
            clients
                .served
                .iter()
                .map(|served| served.id.clone())
                .collect()
        };
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        assert_eq!(
            clients.take_dropped(),
            [Dropped::Unread {
                pid,
                descriptors: 200
            }]
        );
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        assert_eq!(
            clients.take_dropped(),
            [Dropped::Unread {
                pid,
                descriptors: 100
            }],
            "the hoarder's other connection, though one kept holds more"
        );
        assert_eq!(clients.kept.len(), 2);
        for _ in 0..3 {
            clients.dispatch(&mut display, &mut ()).expect("dispatched");
        }
        assert_eq!(clients.take_dropped(), [], "put down to no one more");
        assert_eq!(
            served_ids(&clients),
            [innocent.0.clone(), waiter.0.clone(), role.0.clone()]
        );
        // Ordering: Relaxed -- a count the test alone keeps, read on its own thread after the
        // dispatch that sent; nothing else is published through it.
        assert_eq!(sent.load(Ordering::Relaxed), 0);
        // The apps' part full, a role passes in its own.
        assert!(role.1.passing().passes_now(253, || None));
        drop((first.2, second.2));
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        assert!(clients.kept.is_empty());
        // Ordering: Relaxed -- a count the test alone keeps, read on its own thread after the
        // dispatch that sent; nothing else is published through it.
        assert_eq!(sent.load(Ordering::Relaxed), 1, "the waiter's send went");
        assert_eq!(clients.take_dropped(), []);
        assert_eq!(served_ids(&clients).len(), 3);
    }

    /// Verifies: R22.64. Technique: scenario -- two causes at one turn.
    /// Oracle: the journal's one line per ending (decision 0122).
    ///
    /// A client that both holds the most of the apps' part while a send
    /// waits for it and has more sends waiting than may is ended once, its
    /// ending said once, for the bound on all.
    #[test]
    fn a_client_the_holder_and_past_what_may_wait_at_one_turn_is_ended_once() {
        let mut display = Display::<()>::new(crate::quota::IDS);
        let none = Path::new("/nonexistent/atomos-wayland-test");
        let machine = Machine::at(none.join("stat"), none.join("task"), None);
        let mut clients = Clients::on(machine, Monotonic, ThreadClocks);
        clients.whole = Arc::new(super::passing::Whole::new(super::passing::Bounds {
            apps: 300,
            roles: 300,
            holder: 300,
        }));
        let mut served = |instance: &str| {
            let (ours, theirs) = UnixStream::pair().expect("a socket pair");
            let access = Arc::new(
                ClientAccess::sandboxed(SandboxIdentity {
                    instance_id: Some(instance.to_owned()),
                    ..SandboxIdentity::default()
                })
                .with_caller(Caller::of(&ours).ok()),
            );
            let client = clients
                .insert(&mut display.handle(), ours, Arc::clone(&access))
                .expect("served");
            (client.id(), access, theirs)
        };
        let (hoarder, hoarding, _hoarders_peer) = served("hoarder");
        let (_waiter, waiting, _waiters_peer) = served("waiter");
        assert!(hoarding.passing().passes_now(200, || None));
        let socket = clients
            .served(&hoarder)
            .map(|served| Arc::clone(&served.socket))
            .expect("served");
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        atomos_syscall::net::sendmsg(
            &*socket,
            b"m",
            &vec![null.as_fd(); 200],
            atomos_syscall::net::SendFlags::DONTWAIT,
        )
        .expect("passed");
        for _ in 0..=super::passing::HELD_PASSES {
            assert!(
                !hoarding
                    .passing()
                    .passes_now(100, || { Some(Box::new(|| {}) as super::passing::Later) })
            );
        }
        assert!(hoarding.passing().overflowed());
        assert!(
            !waiting
                .passing()
                .passes_now(200, || { Some(Box::new(|| {}) as super::passing::Later) })
        );
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        let pid = Some(i32::try_from(std::process::id()).expect("a pid"));
        assert_eq!(
            clients.take_dropped(),
            [Dropped::Unread {
                pid,
                descriptors: 200
            }]
        );
    }

    /// Verifies: R22.64 (review inflightdescriptors2, finding 4).
    /// Technique: fault injection -- no loop takes the watch of a client
    /// ended, as none is given the clients. Oracle: the shared count, which
    /// the waiter's send passing shows.
    ///
    /// A client ended for what it holds whose watch no loop took is kept
    /// all the same, looked at each turn, and its count let go of once its
    /// peer closed: the bound on all is not left short by it for good.
    #[test]
    fn a_client_ended_whose_watch_failed_is_kept_and_let_go_of_once_its_peer_closed() {
        let mut display = Display::<()>::new(crate::quota::IDS);
        let none = Path::new("/nonexistent/atomos-wayland-test");
        let machine = Machine::at(none.join("stat"), none.join("task"), None);
        let mut clients = Clients::on(machine, Monotonic, ThreadClocks);
        clients.whole = Arc::new(super::passing::Whole::new(super::passing::Bounds {
            apps: 300,
            roles: 300,
            holder: 300,
        }));
        let mut served = |instance: &str| {
            let (ours, theirs) = UnixStream::pair().expect("a socket pair");
            let access = Arc::new(
                ClientAccess::sandboxed(SandboxIdentity {
                    instance_id: Some(instance.to_owned()),
                    ..SandboxIdentity::default()
                })
                .with_caller(Caller::of(&ours).ok()),
            );
            let client = clients
                .insert(&mut display.handle(), ours, Arc::clone(&access))
                .expect("served");
            (client.id(), access, theirs)
        };
        let (hoarder, hoarding, hoarders_peer) = served("hoarder");
        let (_waiter, waiting, _waiters_peer) = served("waiter");
        assert!(hoarding.passing().passes_now(200, || None));
        let socket = clients
            .served(&hoarder)
            .map(|served| Arc::clone(&served.socket))
            .expect("served");
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        atomos_syscall::net::sendmsg(
            &*socket,
            b"m",
            &vec![null.as_fd(); 200],
            atomos_syscall::net::SendFlags::DONTWAIT,
        )
        .expect("passed");
        drop(socket);
        let sent = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&sent);
        assert!(!waiting.passing().passes_now(200, move || {
            Some(Box::new(move || {
                // Ordering: Relaxed -- a count the test alone keeps, read on its own thread after
                // the dispatch that sent; nothing else is published through it.
                counted.fetch_add(1, Ordering::Relaxed);
            }) as super::passing::Later)
        }));
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        assert_eq!(clients.take_dropped().len(), 1, "the hoarder ended");
        assert_eq!(clients.kept.len(), 1, "kept though not watched");
        assert!(clients.kept[0].reading.is_none());
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        // Ordering: Relaxed -- a count the test alone keeps, read on its own thread after the
        // dispatch that sent; nothing else is published through it.
        assert_eq!(sent.load(Ordering::Relaxed), 0, "its count still held");
        drop(hoarders_peer);
        clients.dispatch(&mut display, &mut ()).expect("dispatched");
        assert!(clients.kept.is_empty(), "let go once its peer closed");
        // Ordering: Relaxed -- a count the test alone keeps, read on its own thread after the
        // dispatch that sent; nothing else is published through it.
        assert_eq!(sent.load(Ordering::Relaxed), 1, "the waiter's send went");
        assert_eq!(clients.whole.count(), 200, "the waiter's alone");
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
        // A client ended for the descriptors passed it is told so, by the
        // code of a resource the compositor keeps no more of.
        assert_eq!(Ending::Unread.code(), 2);
        assert_eq!(
            Ending::Unread.message(),
            "the client leaves unread more of the descriptors passed it than the compositor \
             carries for one"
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
        let flood = Costs {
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
        };
        assert_eq!(
            Dropped::Hogged {
                pid: None,
                holder: Holder::Process(None),
                connections: 1,
                judged: Judged {
                    used: Duration::from_millis(262),
                    measured: Duration::from_millis(70),
                    own: Duration::from_millis(64),
                },
                costs: flood,
            }
            .to_string(),
            "a client was disconnected, the one connection of a process the kernel did not \
             name: its dispatches kept the compositor for 262 ms of processor time within 2 s, \
             past the 250 ms the connections of one process, sandboxed app's instance or role \
             may use together in that time; of the 70 ms measured, 64 ms were its own work and \
             6 ms the machine's; of the 190 ms accounted, wl_region.add took 180 ms in 1500 \
             handled, and no handler 9 ms"
        );
        assert_eq!(
            Dropped::Hogged {
                pid: Some(9),
                holder: Holder::Process(Some(9)),
                connections: 8,
                judged: Judged {
                    used: Duration::from_millis(301),
                    measured: Duration::from_millis(150),
                    own: Duration::from_millis(150),
                },
                costs: Costs::default(),
            }
            .to_string(),
            "the client of process 9 was disconnected with the other connections of process 9, \
             8 in all: their dispatches kept the compositor for 301 ms of processor time within \
             2 s, past the 250 ms the connections of one process, sandboxed app's instance or \
             role may use together in that time; of the 150 ms measured, 150 ms were its own \
             work and 0 ms the machine's; none of its time was accounted by kind"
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
                Dropped::Hogged {
                    pid: Some(9),
                    holder: Holder::Process(Some(9)),
                    connections: 2,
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
                Dropped::Unread {
                    pid: Some(6),
                    descriptors: 253,
                },
                Some(6),
                "unread",
            ),
            (Dropped::Waiting { pid: None }, None, "held"),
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

    /// Verifies: R22.64. Technique: one case of each bound of the
    /// descriptors passed. Oracle: the bounds' own figures,
    /// `passing::APPS_UNREAD`, `passing::ROLES_UNREAD` (10 roles, 2
    /// sockets each, 253 each) and `passing::HELD_PASSES`.
    ///
    /// A client ended for the descriptors it left unread says how many it
    /// held and the bound on all the clients; one ended for what waited for
    /// its reading says how many may.
    #[test]
    fn a_client_ended_for_the_descriptors_passed_it_says_which_bound() {
        assert_eq!(
            Dropped::Unread {
                pid: Some(6),
                descriptors: 253
            }
            .to_string(),
            "the client of process 6 was disconnected: it left 253 descriptors the compositor \
             passed it unread, the most of its holder's, which held the most of its part, while \
             that part could be passed no more: the apps may hold 11324 so together, the shell's \
             roles 5060"
        );
        assert_eq!(
            Dropped::Waiting { pid: None }.to_string(),
            "a client was disconnected: 16 messages carrying descriptors waited for it to read \
             what it was passed before, the most that may"
        );
    }
}
