// SPDX-License-Identifier: Apache-2.0

//! The compositor at every bound at once, under exactly the descriptor
//! limit its unit gives it (rules R22.33; roadmap M22.5):
//! `quota::DESCRIPTOR_LIMIT` is a sum of bounds, each held by a test of its
//! own; here the sum is held whole, in a process whose limit is that number
//! and no other.
//!
//! The compositor runs in a child of the test -- this test binary started
//! again on the one test, the limit set there, soft and hard, as systemd
//! sets `LimitNOFILE` -- and serves the clients the test makes in its own
//! process over the compositor's listening socket, raw: every
//! `quota::CONNECTIONS` connection accepted with the pidfd of its process,
//! as the compositor accepts it; each keeping `quota::DESCRIPTORS` sent
//! beside requests that take none; each with what its socket takes of
//! events written and `quota::OUTGOING_DESCRIPTORS` queued past it; every
//! one of `quota::SECURITY_CONTEXTS` held; and stand-in files for the
//! compositor's own, `quota::OWN_DESCRIPTORS`, and for the pipes of the
//! selection sends that may wait for each client's reading,
//! `passing::HELD_PASSES` each (their waiting held by
//! `descriptor_accounting`'s tests). Then one more batch of
//! descriptors arrives at a client at its bound, the most one read brings
//! (`quota::READ_DESCRIPTORS`); and, once the seat's keymap was told every
//! keyboard again but one -- each of those clients one event past its
//! queue's bound (`quota::EVENT_DESCRIPTORS`) and ended for it, not yet
//! cleaned up -- one more connection than the total. The batch is refused
//! by the ledger's bound with `wl_display.no_memory`, the connection by
//! the total, each after the kernel handed it whole: no call met the
//! limit. Every client inside its bounds is answered a sync behind all
//! that waits for it: the 255 beside the batch's refusal, their sockets
//! and queues then filled again, and the one left inside its bounds at the
//! end.
//!
//! The descriptors open are counted at each step, the process's own table
//! read, and must be the sum's terms exactly. The most held at once is
//! every client at its bounds, all but one an event past its queue, and
//! the connection past the total with its process's pidfd: the sum less
//! one read's room and an event's, 252 below the limit. The two terms the
//! sum takes whole never coincide on this server's order: a client ended
//! outside a dispatch is cleaned up before any client is read
//! (`Clients::dispatch`), and of the handlers only a selection's `send`
//! tells another client a descriptor within a dispatch. The sum keeps both
//! whole, the bound for any handler. Its breaker runs the same with the
//! limit one read lower, below that most: the connection past the total is
//! accepted, but its process can no longer be named.
//!
//! A target of its own: the limit is the process's, and the process the
//! test starts is this binary.

mod common;

use std::ffi::CString;
use std::fs::File;
use std::io::{PipeWriter, Read as _};
use std::net::Shutdown;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::time::Instant;

use atomos_event_loop::{EventLoop, Generic, PostAction};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::{RecvFlags, SendFlags, recvmsg, sendmsg};
use atomos_syscall::process::PidfdFlags;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_syscall_process::process::Pid;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::access::{ClientAccess, SandboxIdentity};
use atomos_wayland::clients::connections::{Bound, Holder};
use atomos_wayland::clients::{Clients, Dropped, Unserved, passing};
use atomos_wayland::quota;
use atomos_wayland::socket::{Accepted, ListeningSocketSource};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::interfaces::{WL_KEYBOARD_INTERFACE, WL_SEAT_INTERFACE};
use atomos_wayland_server::protocol::{Argument, Message};
use atomos_wayland_server::{ClientId, Display};

use common::server::{Served as _, Server};
use common::table::{open_in_the_table, raw_sync};

/// Set in the compositor's process: the directory its sockets lie in.
const DIRECTORY: &str = "ATOMOS_WAYLAND_TEST_FULL_DIRECTORY";

/// Set in the compositor's process: how many descriptors below
/// `quota::DESCRIPTOR_LIMIT` its limit is set.
const LOWERED_BY: &str = "ATOMOS_WAYLAND_TEST_FULL_LOWERED_BY";

/// The compositor's listening socket, in the directory.
const SOCKET: &str = "wayland-0";

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

/// The descriptors a client sends beside one request that takes none.
const BESIDE: usize = 32;

/// `wl_keyboard.keymap_format.xkb_v1`.
const XKB_V1: u32 = 1;

/// The bytes of a seat's name a client is told to fill its socket with:
/// most of what one message of the wire carries.
const NAME_BYTES: usize = 4000;

/// The ids each client gives its first objects, one after another as the
/// wire asks: its registry, after it the callback that answers the
/// registry, its seat and its keyboard -- what the compositor finds them
/// by.
const REGISTRY: u32 = 2;
const SEAT: u32 = 4;
const KEYBOARD: u32 = 5;

/// A phase of the run, as the test and its compositor say it to each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The compositor serves, its limit set and its own descriptors open.
    Ready,
    /// The test connected what the compositor is to accept.
    Connected,
    /// The test's clients made what they make: each step answered.
    Built,
    /// Every client is at its bounds.
    Full,
    /// The batch past the bound was sent.
    Batch,
    /// The client of the batch is gone: there is room for one.
    Room,
    /// Every client inside its bounds was answered.
    Answered,
    /// Their sockets and queues are full again: the batch's place may be
    /// taken.
    Filled,
    /// The keymap was told every keyboard but the one inside its bounds.
    Told,
    /// The connection past the total was refused, its process named.
    Named,
    /// The connection past the total was refused, its process unnamed.
    Unnamed,
    /// The test is done.
    Done,
}

impl Phase {
    /// Every step, in the order of their bytes from one.
    const ALL: [Self; 12] = [
        Self::Ready,
        Self::Connected,
        Self::Built,
        Self::Full,
        Self::Batch,
        Self::Room,
        Self::Answered,
        Self::Filled,
        Self::Told,
        Self::Named,
        Self::Unnamed,
        Self::Done,
    ];

    /// The byte it is said by.
    fn byte(self) -> u8 {
        let place = Self::ALL
            .iter()
            .position(|step| *step == self)
            .expect("a step");
        u8::try_from(place + 1).expect("a byte")
    }

    /// The step said by `byte`.
    fn of(byte: u8) -> Self {
        usize::from(byte)
            .checked_sub(1)
            .and_then(|place| Self::ALL.get(place).copied())
            .unwrap_or_else(|| panic!("no step {byte}"))
    }
}

/// `step` said on `control`.
fn say(mut control: &UnixStream, step: Phase) {
    std::io::Write::write_all(&mut control, &[step.byte()]).expect("the step said");
}

/// The next step heard on `control`, within `within`: the other side
/// ending first is said.
fn heard(control: &UnixStream, within: Timeout) -> Phase {
    assert!(
        ready_within(control.as_fd(), within),
        "no step within {within:?}"
    );
    let mut byte = [0_u8];
    let read = (&*control).read(&mut byte).expect("the step read");
    assert_eq!(read, 1, "the other side ended");
    Phase::of(byte[0])
}

/// Asserts this process may hold `limit` descriptors: its hard limit is
/// that or more. A machine whose hard limit is lower fails the test, saying
/// so -- the compositor's process, which inherits it, could not be given
/// its unit's limit.
fn assert_hard_limit_admits(limit: usize) {
    let wanted = u64::try_from(limit).expect("a limit");
    let hard = getrlimit(Resource::Nofile).expect("the limit").maximum;
    assert!(
        hard.is_none_or(|hard| hard >= wanted),
        "this machine's hard limit of open descriptors, {hard:?}, is below the {wanted} the \
         compositor's unit gives it: run the test with that hard limit or more (ulimit -Hn)"
    );
}

/// Whether `descriptor` is readable within `within`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn ready_within(descriptor: BorrowedFd<'_>, within: Timeout) -> bool {
    let mut asked = [PollFd::new(&descriptor, PollFlags::IN)];
    let wait = Timespec::from(within.duration());
    poll(&mut asked, Some(&wait)).expect("polled") == 1
}

/// What the compositor makes of the connection accepted `index`th: the
/// shell's roles fill their reserve first, a role after another, and the
/// sandboxed apps' instances the rest, each at its bound of connections.
fn access(index: usize) -> ClientAccess {
    if index < quota::ROLE_CONNECTIONS {
        ClientAccess::shell(ShellRole::ALL[index % ShellRole::ALL.len()])
    } else {
        ClientAccess::sandboxed(SandboxIdentity {
            engine: Some("org.atomos.sandbox".to_owned()),
            app_id: Some("org.example.App".to_owned()),
            instance_id: Some(
                ((index - quota::ROLE_CONNECTIONS) / quota::CONNECTIONS_PER_PROCESS).to_string(),
            ),
        })
    }
}

/// Whether the connection accepted `index`th makes security contexts: the
/// first launchers, as many as make `quota::SECURITY_CONTEXTS` at their
/// bound each.
fn makes_contexts(index: usize) -> bool {
    let launchers = quota::SECURITY_CONTEXTS / quota::SECURITY_CONTEXTS_PER_CLIENT;
    (0..quota::ROLE_CONNECTIONS)
        .filter(|place| ShellRole::ALL[place % ShellRole::ALL.len()] == ShellRole::Launcher)
        .take(launchers)
        .any(|launcher| launcher == index)
}

/// The client inside its bounds to the end: the first, the panel.
const INSIDE: usize = 0;

/// The client the batch past the bound comes from: the last.
const BATCHED: usize = quota::CONNECTIONS - 1;

// ---------------------------------------------------------------------
// The compositor's side.
// ---------------------------------------------------------------------

/// The descriptors this process has open now: its table, read, less the
/// one the reading holds.
fn open_now() -> usize {
    usize::try_from(open_in_the_table()).expect("a count") - 1
}

/// What one connection at its bounds holds: what it keeps, its own and
/// what is queued for it. Of its own, the second descriptor of its socket
/// is open only while a send waits for its peer's reading, for descriptors
/// passed it and unread ([`quota::CONNECTION_DESCRIPTORS`]): none here,
/// where what is queued for it waits in the backend, behind what fills its
/// socket. A send waits so only once its client, its holder or its part
/// holds what it may in flight -- for every connection at once, the apps'
/// part and the roles', `passing::IN_FLIGHT` in all --, which this run does
/// not put in flight: the third descriptor is held whole, open while a send
/// waits and closed once it went, by `descriptor_accounting`'s
/// `a_connection_whose_reading_is_awaited_holds_its_three_descriptors_and_then_two`,
/// and the run here holds that it is not open while only room is awaited.
const AT_BOUNDS: usize =
    quota::DESCRIPTORS + (quota::CONNECTION_DESCRIPTORS - 1) + quota::OUTGOING_DESCRIPTORS;

/// What a turn of the compositor's loop found.
#[derive(Debug, Default)]
struct Turn {
    accepted: Vec<Accepted>,
    control: bool,
}

/// A client served, as the compositor names it.
struct HeldClient {
    id: ClientId,
    index: usize,
}

/// The compositor of the run.
struct LimitedCompositor {
    event_loop: EventLoop<Turn>,
    display: Display<Server>,
    server: Server,
    clients: Clients,
    control: UnixStream,
    held: Vec<HeldClient>,
    /// How many connections were accepted: the index of the next.
    accepted: usize,
    /// The stand-ins for the compositor's own descriptors and the sends'
    /// pipes waiting, and the file they stand in by.
    _stand_ins: (File, Vec<File>),
}

impl LimitedCompositor {
    /// One turn of the loop: what came, taken. Nothing coming within
    /// `Timeout::Answer` fails the run.
    fn turn(&mut self) -> Turn {
        let mut turn = Turn::default();
        self.event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut turn)
            .expect("the loop turned");
        assert!(
            !turn.accepted.is_empty() || self.clients.woken() || turn.control,
            "nothing came within {:?}",
            Timeout::Answer
        );
        turn
    }

    /// `accepted` served as the compositor serves it, with the access of
    /// the next index and its process.
    fn serve(&mut self, accepted: Accepted) {
        let Accepted::Client { stream, caller } = accepted else {
            panic!("a connection not accepted: {accepted:?}");
        };
        let caller = caller.expect("the kernel named the caller");
        assert!(caller.pidfd().is_ok(), "the kernel named no process");
        let index = self.accepted;
        self.accepted += 1;
        let access = access(index).with_caller(Some(caller));
        let client = self
            .clients
            .insert(&mut self.display.handle(), stream, Arc::new(access))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        self.held.push(HeldClient {
            id: client.id(),
            index,
        });
    }

    /// The clients' requests read and answered, what is queued sent where
    /// their sockets take it, and room awaited where they do not.
    fn dispatched(&mut self) {
        self.clients
            .dispatch(&mut self.display, &mut self.server)
            .expect("the clients dispatched");
        let _ = self.display.flush_clients();
        let handle = self.display.handle().backend_handle();
        let waiting: Vec<ClientId> = self
            .clients
            .ids()
            .filter(|id| handle.unsent(id) > 0)
            .cloned()
            .collect();
        self.clients.await_room(&waiting);
        self.held
            .retain(|held| self.clients.ids().any(|id| *id == held.id));
    }

    /// Serves until the test says a step: that step.
    fn served_until_told(&mut self) -> Phase {
        loop {
            let turn = self.turn();
            for accepted in turn.accepted {
                self.serve(accepted);
            }
            if self.clients.woken() {
                self.dispatched();
            }
            if turn.control {
                return heard(&self.control, Timeout::Answer);
            }
        }
    }

    /// Asserts the descriptors open are `expected`, named `what`.
    fn assert_open(what: &str, expected: usize) {
        let open = open_now();
        assert_eq!(open, expected, "{what}: {open} open, {expected} counted");
    }

    /// The socket of the client `held` filled with its seat's name, and
    /// `quota::OUTGOING_DESCRIPTORS` keymaps queued past it.
    fn fill(&self, held: &HeldClient) {
        let handle = self.display.handle().backend_handle();
        let seat = handle
            .object_for_protocol_id(&held.id, &WL_SEAT_INTERFACE, SEAT)
            .expect("the client's seat");
        let name = CString::new("s".repeat(NAME_BYTES)).expect("no NUL");
        // As many names as fill a socket's buffer, and a hundred times
        // more as the bound of the loop.
        let mut told = 0;
        loop {
            handle
                .send_event(Message {
                    sender_id: seat.clone(),
                    opcode: 1,
                    args: [Argument::Str(Some(Box::new(name.clone())))]
                        .into_iter()
                        .collect(),
                })
                .expect("the name told");
            told += 1;
            match handle.flush(Some(&held.id)) {
                Ok(()) => assert!(told < 100 * 1024 * 1024 / NAME_BYTES, "never full"),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("{}", atomos_error::said(&error)),
            }
        }
        for _ in 0..quota::OUTGOING_DESCRIPTORS {
            self.keymap_told(held);
        }
    }

    /// The seat's keymap told the keyboard of the client `held` again, as
    /// after the layout was switched.
    fn keymap_told(&self, held: &HeldClient) {
        let handle = self.display.handle().backend_handle();
        let keyboard = handle
            .object_for_protocol_id(&held.id, &WL_KEYBOARD_INTERFACE, KEYBOARD)
            .expect("the client's keyboard");
        let keymap = self.server.seat.keymap();
        handle
            .send_event(Message {
                sender_id: keyboard,
                opcode: 0,
                args: [
                    Argument::Uint(XKB_V1),
                    Argument::Fd(keymap.file().as_fd()),
                    Argument::Uint(keymap.size()),
                ]
                .into_iter()
                .collect(),
            })
            .expect("the keymap told");
    }

    /// Every client served keeps its bound, and the contexts are held.
    fn assert_kept(&self) {
        for held in &self.held {
            assert_eq!(
                self.server.descriptors.held(&held.id),
                quota::DESCRIPTORS,
                "the client {} keeps its bound",
                held.index
            );
        }
        assert_eq!(self.server.contexts.len(), quota::SECURITY_CONTEXTS);
    }
}

/// The pipes of the selection sends that may wait for the clients'
/// reading, `passing::HELD_PASSES` for each connection: stood in for, as
/// the compositor's own are.
const WAITING: usize = quota::CONNECTIONS * passing::HELD_PASSES;

/// Every descriptor the compositor holds with each client at its bounds,
/// every context held, the sends' pipes waiting and its own open: the sum
/// less its two overshoots.
const FULL: usize = quota::OWN_DESCRIPTORS
    + WAITING
    + quota::CONNECTIONS * AT_BOUNDS
    + quota::SECURITY_CONTEXTS * quota::SECURITY_CONTEXT_DESCRIPTORS;

/// [`FULL`] with every client but one an event past its queue's bound.
const PAST: usize = FULL + (quota::CONNECTIONS - 1) * quota::EVENT_DESCRIPTORS;

impl LimitedCompositor {
    /// The compositor at `limit`, soft and hard, serving on its socket in
    /// `directory`, its own descriptors open and stand-ins up to its share
    /// of the limit: told the test on its control.
    fn started(directory: &Path, limit: usize) -> Self {
        assert_hard_limit_admits(limit);
        let wanted = u64::try_from(limit).expect("a limit");
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(wanted),
                maximum: Some(wanted),
            },
        )
        .expect("the limit set, soft and hard");
        // The test's control is this process's standard input: one end of
        // the pair the test made, the other its own.
        let control = UnixStream::from(
            std::io::stdin()
                .as_fd()
                .try_clone_to_owned()
                .expect("the test's control"),
        );
        let display = Display::<Server>::new(atomos_wayland::quota::IDS);
        let server = Server::made(&display.handle());
        let mut clients = Clients::new();
        let event_loop = EventLoop::<Turn>::new().expect("an event loop");
        let handle = event_loop.handle();
        clients
            .serve_on(&handle)
            .expect("the clients served on the loop");
        let socket = ListeningSocketSource::bind(directory, SOCKET).expect("the socket bound");
        handle
            .insert_source(socket, |accepted, turn: &mut Turn| {
                turn.accepted.push(accepted);
            })
            .expect("the socket in the loop");
        // The test's control, the loop's one source besides the listening
        // socket and the clients' sockets.
        let told = Generic::<OwnedFd, std::io::Error>::new(
            control.as_fd().try_clone_to_owned().expect("a duplicate"),
        );
        handle
            .insert_source(told, |_, turn: &mut Turn| {
                turn.control = true;
                Ok(PostAction::Continue)
            })
            .expect("the control in the loop");
        // The compositor's own: what it opened, and stand-ins up to its
        // share of the limit and for the sends' pipes waiting.
        let own = open_now();
        assert!(
            own <= quota::OWN_DESCRIPTORS,
            "the compositor opened {own} of its own, past {}",
            quota::OWN_DESCRIPTORS
        );
        let null = File::open("/dev/null").expect("a file to stand in");
        let stand_ins = (open_now()..quota::OWN_DESCRIPTORS + WAITING)
            .map(|_| null.try_clone().expect("a stand-in"))
            .collect();
        Self::assert_open(
            "its own and the sends' pipes waiting",
            quota::OWN_DESCRIPTORS + WAITING,
        );
        say(&control, Phase::Ready);
        Self {
            event_loop,
            display,
            server,
            clients,
            control,
            held: Vec::new(),
            accepted: 0,
            _stand_ins: (null, stand_ins),
        }
    }

    /// Every connection served and built to its bounds, its socket full
    /// and its queue at its bound: told the test.
    fn at_bounds(&mut self) {
        assert_eq!(self.served_until_told(), Phase::Connected);
        assert_eq!(self.served_until_told(), Phase::Built);
        assert_eq!(self.held.len(), quota::CONNECTIONS);
        assert_eq!(self.clients.take_dropped(), Vec::new());
        self.assert_kept();
        for held in &self.held {
            self.fill(held);
        }
        Self::assert_open("every client at its bounds", FULL);
        say(&self.control, Phase::Full);
    }

    /// One more batch, at a client at its bound: read whole, and refused by
    /// the ledger with the protocol's error. Its place told free.
    fn batch_refused(&mut self) {
        assert_eq!(heard(&self.control, Timeout::Answer), Phase::Batch);
        while self.held.len() == quota::CONNECTIONS {
            let _ = self.turn();
            self.dispatched();
        }
        let dropped = self.clients.take_dropped();
        assert!(
            matches!(
                dropped.as_slice(),
                [Dropped::Refused { interface, code: NO_MEMORY, message, .. }]
                    if interface == "wl_display"
                        && *message
                            == format!("wl_display#1: {}", atomos_wayland_server::bounds::EXHAUSTED)
            ),
            "{dropped:?}"
        );
        assert!(self.held.iter().all(|held| held.index != BATCHED));
        Self::assert_open("the batch's client gone", FULL - AT_BOUNDS);
        say(&self.control, Phase::Room);
    }

    /// Served until every client inside its bounds was answered past all
    /// that waited for it, the batch refused beside them: what was queued
    /// for them sent, and none of them dropped. Their sockets and queues
    /// then filled again: told the test, which takes the batch's place only
    /// then, so that no connection is accepted while they are counted.
    fn answered_beside_the_batch(&mut self) {
        assert_eq!(self.served_until_told(), Phase::Answered);
        assert_eq!(self.clients.take_dropped(), Vec::new());
        assert_eq!(self.held.len(), quota::CONNECTIONS - 1);
        self.assert_kept();
        Self::assert_open(
            "every client inside its bounds answered",
            FULL - AT_BOUNDS - (quota::CONNECTIONS - 1) * quota::OUTGOING_DESCRIPTORS,
        );
        for held in &self.held {
            self.fill(held);
        }
        Self::assert_open(
            "the clients inside their bounds filled again",
            FULL - AT_BOUNDS,
        );
        say(&self.control, Phase::Filled);
    }

    /// The batch's place taken again, by its app's instance, and built to
    /// its bounds; then the keymap told every keyboard but one: each of
    /// those past its queue's bound by one event, ended, and not yet
    /// cleaned up. How many descriptors are open then.
    fn past_their_queues(&mut self) -> usize {
        self.accepted = BATCHED;
        assert_eq!(self.served_until_told(), Phase::Connected);
        assert_eq!(self.served_until_told(), Phase::Built);
        let again = self.held.last().expect("the client again");
        assert_eq!(again.index, BATCHED);
        self.assert_kept();
        self.fill(again);
        Self::assert_open("every client at its bounds again", FULL);
        for held in self.held.iter().filter(|held| held.index != INSIDE) {
            self.keymap_told(held);
        }
        Self::assert_open("every client but one past its queue's bound", PAST);
        say(&self.control, Phase::Told);
        open_now()
    }

    /// One connection past the total: accepted, then refused, before the
    /// clean-up of those ended; whether the kernel named its process told
    /// the test, and returned.
    fn past_the_total(&mut self) -> bool {
        assert_eq!(heard(&self.control, Timeout::Answer), Phase::Connected);
        let accepted = loop {
            let turn = self.turn();
            if let Some(accepted) = turn.accepted.into_iter().next() {
                break accepted;
            }
        };
        let Accepted::Client { stream, caller } = accepted else {
            panic!("the connection past the total not accepted: {accepted:?}");
        };
        let named = caller.as_ref().is_ok_and(|caller| caller.pidfd().is_ok());
        let refused = self
            .clients
            .insert(
                &mut self.display.handle(),
                stream,
                Arc::new(ClientAccess::shell(ShellRole::Lock).with_caller(caller.ok())),
            )
            .expect_err("every connection taken");
        assert!(
            matches!(
                &refused,
                Unserved::Refused(refused)
                    if refused.bound == Bound::Full(Holder::Role(ShellRole::Lock))
            ),
            "{refused:?}"
        );
        self.dispatched();
        let dropped = self.clients.take_dropped();
        assert_eq!(dropped.len(), quota::CONNECTIONS - 1, "{dropped:?}");
        assert!(
            dropped
                .iter()
                .all(|dropped| matches!(dropped, Dropped::Backlogged { .. })),
            "{dropped:?}"
        );
        assert_eq!(self.held.len(), 1);
        let inside = quota::OWN_DESCRIPTORS
            + WAITING
            + AT_BOUNDS
            + quota::SECURITY_CONTEXTS * quota::SECURITY_CONTEXT_DESCRIPTORS;
        Self::assert_open("the one client inside its bounds", inside);
        say(
            &self.control,
            if named { Phase::Named } else { Phase::Unnamed },
        );
        named
    }
}

/// The compositor's part, in the process the test started: `lowered_by`
/// descriptors below the unit's limit. What it measured, said.
fn compositor_side(directory: &Path, lowered_by: usize) -> String {
    let began = Instant::now();
    let limit = quota::DESCRIPTOR_LIMIT - lowered_by;
    let mut compositor = LimitedCompositor::started(directory, limit);
    compositor.at_bounds();
    compositor.batch_refused();
    compositor.answered_beside_the_batch();
    let most = compositor.past_their_queues();
    let named = compositor.past_the_total();
    // The client inside its bounds answered, whatever waits for it.
    assert_eq!(compositor.served_until_told(), Phase::Done);
    let status = std::fs::read_to_string("/proc/self/status").expect("the process's status");
    let resident = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .unwrap_or("VmHWM: unknown");
    let past = if named {
        "its socket and its process's pidfd"
    } else {
        "its socket alone, the kernel naming no process"
    };
    format!(
        "the compositor at a limit of {limit}: {most} descriptors open with every client but one \
         past its queue, then the connection past the total took {past}; {} ms; {resident} \
         (the process's own, the sockets' buffers in the kernel not among them)",
        began.elapsed().as_millis()
    )
}

// ---------------------------------------------------------------------
// The clients' side.
// ---------------------------------------------------------------------

/// A client speaking the wire raw.
struct Raw {
    socket: UnixStream,
    /// The next id it gives an object.
    next: u32,
    /// What it read and has not taken yet.
    read: Vec<u8>,
}

/// An event a client read: its object, its opcode and its arguments.
struct WireEvent {
    sender: u32,
    opcode: u16,
    body: Vec<u8>,
}

/// A message as the wire carries it: its object, its opcode, its
/// arguments.
fn message(sender: u32, opcode: u16, arguments: &[u8]) -> Vec<u8> {
    let length = u32::try_from(8 + arguments.len()).expect("a message's length");
    let mut written = Vec::new();
    written.extend(sender.to_ne_bytes());
    written.extend(((length << 16) | u32::from(opcode)).to_ne_bytes());
    written.extend(arguments);
    written
}

/// `text` as the wire carries a string: its length with its NUL, its
/// bytes, the NUL and padding to four bytes.
fn string(text: &str) -> Vec<u8> {
    let length = u32::try_from(text.len() + 1).expect("a string's length");
    let mut written = length.to_ne_bytes().to_vec();
    written.extend(text.as_bytes());
    written.push(0);
    while written.len() % 4 != 0 {
        written.push(0);
    }
    written
}

/// The word at `at` of `body`.
fn word(body: &[u8], at: usize) -> u32 {
    let bytes: [u8; 4] = body
        .get(at..at + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .expect("a word");
    u32::from_ne_bytes(bytes)
}

impl Raw {
    fn connect(path: &Path) -> Self {
        Self {
            socket: UnixStream::connect(path).expect("connected"),
            next: REGISTRY,
            read: Vec::new(),
        }
    }

    /// `bytes` sent, `beside` with them.
    fn send(&self, bytes: &[u8], beside: &[BorrowedFd<'_>]) {
        let sent = sendmsg(&self.socket, bytes, beside, SendFlags::NOSIGNAL).expect("sent");
        assert_eq!(sent, bytes.len());
    }

    /// A new id.
    fn id(&mut self) -> u32 {
        let id = self.next;
        self.next += 1;
        id
    }

    /// `wl_display.sync` sent: its callback's id.
    fn sync(&mut self) -> u32 {
        let callback = self.id();
        self.send(&raw_sync(callback), &[]);
        callback
    }

    /// The next event, read as it comes, every descriptor beside it
    /// closed.
    fn event(&mut self) -> WireEvent {
        loop {
            if self.read.len() >= 8 {
                let length = usize::try_from(word(&self.read, 4) >> 16).expect("a length");
                if self.read.len() >= length {
                    let event = WireEvent {
                        sender: word(&self.read, 0),
                        opcode: u16::try_from(word(&self.read, 4) & 0xffff).expect("an opcode"),
                        body: self.read[8..length].to_vec(),
                    };
                    self.read.drain(..length);
                    return event;
                }
            }
            let mut buffer = [0_u8; 4096];
            let received =
                recvmsg(&self.socket, &mut buffer, RecvFlags::empty()).expect("received");
            assert!(received.length > 0, "the compositor ended the client");
            self.read.extend(&buffer[..received.length]);
        }
    }

    /// Every event until `callback` is done: those read.
    fn until_done(&mut self, callback: u32) -> Vec<WireEvent> {
        let mut events = Vec::new();
        loop {
            let event = self.event();
            if event.sender == callback && event.opcode == 0 {
                return events;
            }
            assert!(
                !(event.sender == 1 && event.opcode == 0),
                "the client was told an error"
            );
            events.push(event);
        }
    }

    /// The registry asked: the name and version of each global of
    /// `interfaces`.
    fn globals(&mut self, interfaces: &[&str]) -> Vec<(u32, u32)> {
        let registry = self.id();
        assert_eq!(registry, REGISTRY);
        self.send(&message(1, 1, &registry.to_ne_bytes()), &[]);
        let callback = self.sync();
        let events = self.until_done(callback);
        interfaces
            .iter()
            .map(|interface| {
                events
                    .iter()
                    .filter(|event| event.sender == REGISTRY && event.opcode == 0)
                    .find_map(|event| {
                        let length = usize::try_from(word(&event.body, 4)).expect("a length");
                        let name = event.body.get(8..8 + length - 1)?;
                        let padded = length.div_ceil(4) * 4;
                        (name == interface.as_bytes())
                            .then(|| (word(&event.body, 0), word(&event.body, 8 + padded)))
                    })
                    .unwrap_or_else(|| panic!("no global {interface}"))
            })
            .collect()
    }

    /// `global` bound as `interface` at `version`, to `id`.
    fn bind(&self, (name, version): (u32, u32), interface: &str, id: u32) {
        let mut arguments = name.to_ne_bytes().to_vec();
        arguments.extend(string(interface));
        arguments.extend(version.to_ne_bytes());
        arguments.extend(id.to_ne_bytes());
        self.send(&message(REGISTRY, 0, &arguments), &[]);
    }
}

/// Asserts the client at `index` is answered a sync, after the whole queue
/// the compositor holds for it: its socket's events and every keymap
/// queued past them.
fn assert_answered(client: &mut Raw, index: usize) {
    let callback = client.sync();
    let waited = client.until_done(callback);
    let keymaps = waited
        .iter()
        .filter(|event| event.sender == KEYBOARD && event.opcode == 0)
        .count();
    assert_eq!(
        keymaps,
        quota::OUTGOING_DESCRIPTORS,
        "the client {index} was told its queue"
    );
}

/// What the test keeps of the sandboxes' contexts: the end each context's
/// close descriptor hangs up on.
type Sandboxes = Vec<PipeWriter>;

/// The client at `index` set up as a desktop's client is: its seat and
/// keyboard, the contexts of a launcher, and `quota::DESCRIPTORS` sent
/// beside requests that take none, each step answered.
fn built(
    client: &mut Raw,
    index: usize,
    directory: &Path,
    sandboxes: &mut Sandboxes,
    spare: &OwnedFd,
) {
    let mut wanted = vec!["wl_seat"];
    if makes_contexts(index) {
        wanted.push("wp_security_context_manager_v1");
    }
    let globals = client.globals(&wanted);
    let seat = client.id();
    assert_eq!(seat, SEAT);
    client.bind(globals[0], "wl_seat", seat);
    // `wl_seat.get_keyboard`.
    let keyboard = client.id();
    assert_eq!(keyboard, KEYBOARD);
    client.send(&message(seat, 1, &keyboard.to_ne_bytes()), &[]);
    let callback = client.sync();
    let _keymap = client.until_done(callback);
    if makes_contexts(index) {
        let manager = client.id();
        client.bind(globals[1], "wp_security_context_manager_v1", manager);
        for context in 0..quota::SECURITY_CONTEXTS_PER_CLIENT {
            let path = directory.join(format!("sandbox-{index}-{context}"));
            let listener = UnixListener::bind(&path).expect("a sandbox's socket");
            let (closing, held) = std::io::pipe().expect("a pipe");
            let id = client.id();
            // `create_listener`, then the names, then `commit`.
            client.send(
                &message(manager, 1, &id.to_ne_bytes()),
                &[listener.as_fd(), closing.as_fd()],
            );
            let instance = format!("{index}-{context}");
            for (opcode, name) in [
                (1, "org.atomos.sandbox"),
                (2, "org.example.App"),
                (3, instance.as_str()),
            ] {
                client.send(&message(id, opcode, &string(name)), &[]);
            }
            client.send(&message(id, 4, &[]), &[]);
            sandboxes.push(held);
        }
        let callback = client.sync();
        let _made = client.until_done(callback);
    }
    let beside: Vec<BorrowedFd<'_>> = std::iter::repeat_n(spare.as_fd(), BESIDE).collect();
    for _ in 0..quota::DESCRIPTORS / BESIDE {
        let callback = client.id();
        client.send(&raw_sync(callback), &beside);
    }
    let callback = client.sync();
    let _answered = client.until_done(callback);
}

/// The files of the test's directory the compositor's process writes what
/// it says to, its standard output's and its error's: read once it ended,
/// so that nothing it says, however long, waits for a reader.
const SAID: [&str; 2] = ["compositor.out", "compositor.err"];

/// What the compositor's process said, in `directory`: read once it ended.
fn compositor_said_in(directory: &Path) -> String {
    let mut words = String::new();
    for name in SAID {
        File::open(directory.join(name))
            .and_then(|mut file| file.read_to_string(&mut words))
            .expect("what the compositor said");
    }
    words
}

/// The compositor's process, as the test started it, and the test's end of
/// its control: killed and reaped where the test ends before it did.
struct Started {
    child: Child,
    control: Option<UnixStream>,
}

impl Drop for Started {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// The compositor started `lowered_by` below the unit's limit, in a
/// process of its own that dies with the test's thread, its control one
/// end of a pair whose other end is its standard input: no socket the
/// test listens on (decision 0381). A compositor that ends before it is
/// ready is said by the first step not heard.
fn started(test: &str, directory: &Path, lowered_by: usize) -> Started {
    let (control, theirs) = UnixStream::pair().expect("the control's pair");
    let [out, error] =
        SAID.map(|name| File::create(directory.join(name)).expect("a file for what it says"));
    let child = atomos_testkit::run::orphanless(std::env::current_exe().expect("this test binary"))
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(DIRECTORY, directory)
        .env(LOWERED_BY, lowered_by.to_string())
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(out)
        .stderr(error)
        .spawn()
        .expect("the compositor started");
    Started {
        child,
        control: Some(control),
    }
}

/// What one part of a run did.
enum Ran {
    /// The compositor's part, in its own process: what it measured.
    LimitedCompositor(String),
    /// The clients' part: the step the compositor said of the connection
    /// past the total, and all the compositor's process said.
    Clients { said: Phase, words: String },
}

/// The run, `lowered_by` below the unit's limit, as `test`: the part this
/// process plays, the clients' or -- in the process the clients' part
/// started -- the compositor's.
fn run(test: &str, lowered_by: usize) -> Ran {
    if let Some(directory) = std::env::var_os(DIRECTORY) {
        let lowered_by = std::env::var(LOWERED_BY)
            .expect("how far lowered")
            .parse()
            .expect("a count");
        return Ran::LimitedCompositor(compositor_side(&PathBuf::from(directory), lowered_by));
    }
    // The clients' descriptors and the test's own at once: every client's
    // socket and the one past the total, each context's end, a context's
    // socket and its closing end while it is made, the file sent beside,
    // the most one read brings -- every keymap queued for a client --, and
    // the compositor's control, its pidfd and the watchdog's duplicate of
    // that.
    atomos_testkit::descriptors::room_for(
        quota::CONNECTIONS + 1 + quota::SECURITY_CONTEXTS + 2 + 1 + quota::OUTGOING_DESCRIPTORS + 3,
    );
    // The compositor's process inherits this one's hard limit: one below
    // its unit's limit fails here, saying so, before it is started.
    assert_hard_limit_admits(quota::DESCRIPTOR_LIMIT - lowered_by);
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies, as the compositor binds its sockets in it and the test reaches
    // them by their paths.
    let directory = atomos_testkit::shallow::directory("wayland-full").expect("a directory");
    let mut started = started(test, directory.path(), lowered_by);
    let pid = Pid::from_child(started.child.id()).expect("its process");
    let process = atomos_syscall::process::pidfd_open(pid, PidfdFlags::empty()).expect("its pidfd");
    let began = Instant::now();
    let control = started.control.take().expect("the compositor's control");
    let driven = std::panic::catch_unwind(AssertUnwindSafe(|| {
        atomos_testkit::run::watched(process.as_fd(), Timeout::Scenario, || {
            client_side(&control, directory.path())
        })
        .expect("the compositor watched")
    }));
    // Its control shut: a compositor still waiting for a step ends at it.
    let _ = control.shutdown(Shutdown::Both);
    let ended = atomos_testkit::run::ended(&started.child, Timeout::Answer).expect("its end");
    let words = compositor_said_in(directory.path());
    let status = started.child.wait().expect("its status");
    // Where the clients' part failed first, what the compositor said with
    // it: most often why.
    let said = driven.unwrap_or_else(|failure| {
        let why = failure
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| failure.downcast_ref::<&str>().copied())
            .unwrap_or("a panic that said nothing");
        panic!("{why}; the compositor said:\n{words}")
    });
    assert!(ended && status.success(), "{words}");
    let words = format!("{words}the run took {} ms", began.elapsed().as_millis());
    Ran::Clients { said, words }
}

/// The clients' part, the compositor's control at `control`: the step it
/// said of the connection past the total.
fn client_side(control: &UnixStream, directory: &Path) -> Phase {
    let path = directory.join(SOCKET);
    let spare: OwnedFd = File::open("/dev/null").expect("a file to send").into();
    let mut sandboxes = Sandboxes::new();
    assert_eq!(heard(control, Timeout::Start), Phase::Ready);
    let mut clients: Vec<Raw> = (0..quota::CONNECTIONS)
        .map(|_| Raw::connect(&path))
        .collect();
    say(control, Phase::Connected);
    for (index, client) in clients.iter_mut().enumerate() {
        built(client, index, directory, &mut sandboxes, &spare);
    }
    say(control, Phase::Built);
    assert_eq!(heard(control, Timeout::Answer), Phase::Full);

    // One read's most, beside a request, at a client at its bound.
    let batched = &mut clients[BATCHED];
    let callback = batched.id();
    let beside: Vec<BorrowedFd<'_>> =
        std::iter::repeat_n(spare.as_fd(), quota::READ_DESCRIPTORS).collect();
    batched.send(&raw_sync(callback), &beside);
    say(control, Phase::Batch);
    assert_eq!(heard(control, Timeout::Answer), Phase::Room);

    // Every client inside its bounds answered beside the batch's refusal,
    // after all that waited for it.
    for (index, client) in clients.iter_mut().enumerate() {
        if index != BATCHED {
            assert_answered(client, index);
        }
    }
    say(control, Phase::Answered);
    assert_eq!(heard(control, Timeout::Answer), Phase::Filled);

    // Its place taken again.
    clients[BATCHED] = Raw::connect(&path);
    say(control, Phase::Connected);
    built(
        &mut clients[BATCHED],
        BATCHED,
        directory,
        &mut sandboxes,
        &spare,
    );
    say(control, Phase::Built);
    assert_eq!(heard(control, Timeout::Answer), Phase::Told);

    // One past the total: closed at once, unread.
    let mut past = UnixStream::connect(&path).expect("connected");
    say(control, Phase::Connected);
    let mut byte = [0_u8];
    assert_eq!(past.read(&mut byte).expect("its end"), 0);
    let said = heard(control, Timeout::Answer);

    // The client inside its bounds answered, after all that waited for it.
    assert_answered(&mut clients[INSIDE], INSIDE);
    say(control, Phase::Done);
    drop(sandboxes);
    said
}

/// Verifies: R22.33. Technique: boundary, fault-injection. Oracle:
/// specification, observation -- every term of `quota::DESCRIPTOR_LIMIT` at
/// its bound, the compositor's own table read by the kernel at each step
/// and held to the terms; the batch refused by the ledger with `no_memory`
/// and the connection by the total, each handed over whole, its process
/// named by the kernel; every client inside its bounds answered beside the
/// batch's refusal, and the one left inside them at the end.
/// Escape: ESC-20.
#[test]
fn every_bound_at_once_stays_within_the_compositor_s_descriptor_limit() {
    match run(
        "every_bound_at_once_stays_within_the_compositor_s_descriptor_limit",
        0,
    ) {
        Ran::LimitedCompositor(measured) => println!("{measured}"),
        Ran::Clients { said, words } => {
            println!("{words}");
            assert_eq!(said, Phase::Named);
        }
    }
}

/// The breaker of the run above: its limit one read lower than what the
/// run holds, the kernel can no longer name the process of the connection
/// past the total -- the descriptor its pidfd needs is past the limit. What
/// the run holds is short of `quota::DESCRIPTOR_LIMIT` by the connections'
/// second descriptors of their sockets, open only while a send waits for
/// their reading ([`AT_BOUNDS`]), one a connection.
///
/// Verifies: R22.33. Technique: boundary, fault-injection. Oracle:
/// specification, observation -- the run's most at `quota::DESCRIPTOR_LIMIT`
/// less `quota::READ_DESCRIPTORS` and a descriptor of each connection, the
/// kernel's answer to the pidfd.
#[test]
fn one_read_below_the_compositor_s_limit_a_connection_past_the_total_loses_its_process() {
    match run(
        "one_read_below_the_compositor_s_limit_a_connection_past_the_total_loses_its_process",
        quota::READ_DESCRIPTORS + quota::CONNECTIONS,
    ) {
        Ran::LimitedCompositor(measured) => println!("{measured}"),
        Ran::Clients { said, words } => {
            println!("{words}");
            assert_eq!(said, Phase::Unnamed);
        }
    }
}
