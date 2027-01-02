// SPDX-License-Identifier: Apache-2.0

//! Every descriptor the compositor holds for its clients is one its bounds
//! count (rules R22.33): for any interleaving of connections, pools, DMA-BUF
//! planes, their ends and disconnections, across processes and a sandboxed
//! app's instance, the descriptors this process has open are exactly those
//! of the clients served -- each one's kept descriptors, its connection's
//! own and its far end -- no client keeps more than `quota::DESCRIPTORS`,
//! and no holder holds more than `quota::CONNECTIONS_PER_PROCESS`. With
//! those bounds, what is open stays within `quota::HELD_DESCRIPTORS`: the
//! inequality the compositor's descriptor limit is made of, read off the
//! process's own table. A target of its own: the table is the process's,
//! and cargo runs a target's tests as threads of one.

mod common;

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use atomos_event_loop::EventLoop;
use atomos_peer::Caller;
use atomos_syscall::net::UNREAD_DESCRIPTORS;
use atomos_wayland::access::{ClientAccess, SandboxIdentity};
use atomos_wayland::clients::passing;
use atomos_wayland::clients::{Clients, Dropped, Unserved};
use atomos_wayland::quota;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_feedback_v1;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_server::ClientId;
use atomos_wayland_server::Display;
use proptest::prelude::*;
use wayland_client::Proxy as _;
use wayland_client::backend::WaylandError;
use wayland_client::protocol::wl_keyboard::{self, WlKeyboard};
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_shm::WlShm;
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::{Connection, DispatchError, EventQueue};

use common::client::{Event, Heard};
use common::server::{Served as _, Server};
use common::{bound, memory, udmabuf_page};

/// Rounds of dispatch after each step: enough for a request, the end of a
/// client it ends, and the destruction of that client's objects.
const ROUNDS: usize = 4;

/// Rounds of dispatch at most: past [`ROUNDS`], they go on while the
/// display names a client ready -- one dispatch reads a client once
/// ([`atomos_wayland_server::bounds::READS`]), and the kernel hands the
/// descriptors of a step one sending at a time.
const MOST_ROUNDS: usize = 1024;

/// The kept descriptors a run's steps make at most, over all its clients:
/// with the bound and one more that its end makes a client keep, and the
/// connections', few enough for the process's default limit of 1024.
const KEPT_IN_A_RUN: usize = 512;

/// What a client keeps.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Pool,
    Plane,
}

/// One step of a run.
#[derive(Debug, Clone)]
enum Step {
    /// A connection of this process's (`false`) or of the sandboxed app's
    /// instance (`true`).
    Connect(bool),
    /// The client at the index keeps that many more descriptors.
    Keep(prop::sample::Index, usize, Kind),
    /// The client at the index closes that many of what it keeps.
    Close(prop::sample::Index, usize),
    /// The client at the index disconnects.
    Disconnect(prop::sample::Index),
}

fn step() -> impl Strategy<Value = Step> {
    let kind = prop_oneof![Just(Kind::Pool), Just(Kind::Plane)];
    prop_oneof![
        any::<bool>().prop_map(Step::Connect),
        (any::<prop::sample::Index>(), 1usize..=96, kind)
            .prop_map(|(client, count, kind)| Step::Keep(client, count, kind)),
        (any::<prop::sample::Index>(), 1usize..=32)
            .prop_map(|(client, count)| Step::Close(client, count)),
        any::<prop::sample::Index>().prop_map(Step::Disconnect),
    ]
}

/// What a client keeps, as it holds it.
enum Keeping {
    Pool(WlShmPool),
    Plane(ZwpLinuxBufferParamsV1),
}

impl Keeping {
    fn close(self) {
        match self {
            Self::Pool(pool) => pool.destroy(),
            Self::Plane(params) => params.destroy(),
        }
    }
}

/// A client served, as the test holds it.
struct Client {
    id: ClientId,
    sandboxed: bool,
    connection: Connection,
    queue: EventQueue<Heard>,
    heard: Heard,
    shm: WlShm,
    dmabuf: ZwpLinuxDmabufV1,
    /// Its registry, the globals it heard named in `heard`.
    registry: WlRegistry,
    keeping: Vec<Keeping>,
    /// What failed of its own connection, where something did: the kernel
    /// refusing what it sent -- `ETOOMANYREFS`, where the user's descriptors
    /// in flight passed the test's soft limit -- or its reading, which no
    /// count of the compositor's is to blame for.
    failed: Option<WaylandError>,
}

impl Client {
    /// `result` of a flush or a read of its connection kept where it failed
    /// by more than having nothing to do now: the first such failure.
    fn judged<T>(&mut self, result: Result<T, WaylandError>) {
        if let Err(error) = result
            && !matches!(&error, WaylandError::Io(io) if io.kind() == std::io::ErrorKind::WouldBlock)
        {
            self.failed.get_or_insert(error);
        }
    }
}

/// The compositor of a run: its display, its state, its clients and the
/// loop whose one wait names them ready.
struct Compositor {
    display: Display<Server>,
    server: Server,
    clients: Clients,
    event_loop: EventLoop<()>,
}

impl Compositor {
    /// `display` and `server`, its clients served on a loop of their own.
    fn new(display: Display<Server>, server: Server) -> Self {
        let mut clients = Clients::new();
        let event_loop = EventLoop::new().expect("a loop");
        clients
            .serve_on(&event_loop.handle())
            .expect("the clients served on the loop");
        Self {
            display,
            server,
            clients,
            event_loop,
        }
    }

    /// The loop turned without a wait: whether its wait named a client
    /// readable.
    fn ready(&mut self) -> bool {
        self.event_loop
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("the loop turned");
        self.clients.ready()
    }

    /// Every client's requests read and answered, `ROUNDS` times and on
    /// while a client is ready, and what each heard read.
    fn pump(&mut self, served: &mut [Client]) {
        for round in 0.. {
            flushed(served);
            if !self.ready() && round >= ROUNDS {
                return;
            }
            assert!(
                round < MOST_ROUNDS,
                "a client was still ready after {MOST_ROUNDS} rounds"
            );
            self.round(served);
        }
    }

    /// One turn: what each client wrote read and answered, and what each
    /// heard read -- a client in lockstep with the compositor.
    fn round(&mut self, served: &mut [Client]) {
        flushed(served);
        let _ready = self.ready();
        self.clients
            .dispatch(&mut self.display, &mut self.server)
            .expect("the clients dispatched");
        let _ = self.display.flush_clients();
        for client in served.iter_mut() {
            if let Some(guard) = client.queue.prepare_read() {
                // Nothing to read is no failure.
                let read = guard.read();
                client.judged(read);
            }
            let dispatched = client.queue.dispatch_pending(&mut client.heard);
            client.judged(dispatched.map_err(|error| match error {
                DispatchError::Backend(backend) => backend,
                other @ DispatchError::BadMessage { .. } => {
                    WaylandError::Io(std::io::Error::other(other.to_string()))
                }
            }));
        }
    }
}

/// What each client wrote sent: a client the compositor ended can write no
/// more, kept, and judged once the compositor's end of it is read.
fn flushed(served: &mut [Client]) {
    for client in served.iter_mut() {
        let flushed = client.connection.flush();
        client.judged(flushed);
    }
}

/// A client of `access` served on `compositor`, its registry read and
/// `wl_shm` and the DMA-BUF global bound, the latter at `dmabuf`'s
/// version; or why it was not served.
fn joined(
    compositor: &mut Compositor,
    access: ClientAccess,
    sandboxed: bool,
    dmabuf: u32,
) -> Result<Client, Unserved> {
    let pair = UnixStream::pair().expect("a socket pair");
    // With its caller, as an accept takes it: this process.
    let access = access.with_caller(Caller::of(&pair.0).ok());
    joined_on(compositor, pair, access, sandboxed, dmabuf)
}

/// As [`joined`], on the connection `(near, far)`: the compositor's end
/// and the client's.
fn joined_on(
    compositor: &mut Compositor,
    (near, far): (UnixStream, UnixStream),
    access: ClientAccess,
    sandboxed: bool,
    dmabuf: u32,
) -> Result<Client, Unserved> {
    let mut handle = compositor.display.handle();
    let client = compositor
        .clients
        .insert(&mut handle, near, Arc::new(access))?;
    let connection = Connection::from_socket(far).expect("connected");
    let mut queue = connection.new_event_queue();
    let handle = queue.handle();
    let registry = connection.display().get_registry(&handle, ());
    let mut heard = Heard::default();
    compositor.pump(&mut []);
    let _ = connection.flush();
    compositor.pump(&mut []);
    if let Some(guard) = queue.prepare_read() {
        let _ = guard.read();
    }
    let _ = queue.dispatch_pending(&mut heard);
    let shm: WlShm = bound(&heard, &registry, &handle, 1);
    let dmabuf: ZwpLinuxDmabufV1 = bound(&heard, &registry, &handle, dmabuf);
    Ok(Client {
        id: client.id(),
        sandboxed,
        connection,
        queue,
        heard,
        shm,
        dmabuf,
        registry,
        keeping: Vec::new(),
        failed: None,
    })
}

/// Held by each test of this binary while it opens descriptors: the
/// property counts every descriptor the process has open, and a test
/// beside it that is passed descriptors would be counted in its place.
static DESCRIPTORS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The DMA-BUF format tables `client` was told, each with its descriptor,
/// by what it reads now.
fn tables_told(client: &mut Client) -> usize {
    if let Some(guard) = client.queue.prepare_read() {
        let _ = guard.read();
    }
    let _ = client.queue.dispatch_pending(&mut client.heard);
    client
        .heard
        .events
        .iter()
        .filter(|event| {
            matches!(
                event,
                Event::DmabufFeedback(_, zwp_linux_dmabuf_feedback_v1::Event::FormatTable { .. })
            )
        })
        .count()
}

/// Verifies: R22.64. Technique: scenario, boundary -- its breaker is the
/// bound on what a client holds unread left out (`clients::passing`).
/// Oracle: unix(7); the events each client reads; the compositor's lines.
///
/// A client that reads nothing asks for feedbacks of DMA-BUF formats, each
/// told with the table's descriptor: the compositor passes it a message's
/// worth, 253, holds what comes after for its reading, and ends it once
/// more would wait than may, said with its process; another client is
/// served all along, and told its own table.
#[test]
fn a_client_that_reads_nothing_is_passed_a_message_s_worth_and_ended_past_what_may_wait() {
    // The descriptors it passes stay in flight, counted for the user over
    // all of its processes (unix(7), ETOOMANYREFS): room first, as the
    // property's.
    atomos_testkit::descriptors::room_for(atomos_testkit::descriptors::PER_TEST);
    let _alone = DESCRIPTORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let display = Display::<Server>::new(atomos_wayland::quota::IDS);
    let server = Server::made(&display.handle());
    let mut compositor = Compositor::new(display, server);
    // Feedback is the global's from its version 4.
    let mut hoarding = joined(&mut compositor, ClientAccess::public(), false, 4).expect("served");
    let other = joined(&mut compositor, ClientAccess::public(), false, 4).expect("served");
    let handle = hoarding.queue.handle();
    for _ in 0..=UNREAD_DESCRIPTORS + passing::HELD_PASSES {
        hoarding.dmabuf.get_default_feedback(&handle, ());
    }
    let flushed = hoarding.connection.flush();
    hoarding.judged(flushed);
    assert!(hoarding.failed.is_none(), "its requests written");
    let mut others = [other];
    compositor.pump(&mut others);
    assert_eq!(
        compositor.clients.take_dropped(),
        [Dropped::Waiting {
            pid: Some(i32::try_from(std::process::id()).expect("a pid"))
        }]
    );
    // A message's worth passed, never more; and all of it but what the
    // display still queued for it as it was ended, at most what it queues
    // for one past what its socket took.
    let told = tables_told(&mut hoarding);
    assert!(
        (UNREAD_DESCRIPTORS - quota::OUTGOING_DESCRIPTORS..=UNREAD_DESCRIPTORS).contains(&told),
        "{told} tables passed the client that reads nothing"
    );
    let [other] = others;
    let handle = other.queue.handle();
    other.dmabuf.get_default_feedback(&handle, ());
    let mut others = [other];
    compositor.pump(&mut others);
    let [mut other] = others;
    assert_eq!(
        tables_told(&mut other),
        1,
        "the other client is told its table"
    );
}

/// Verifies: R22.33, R22.64. Technique: state-transition, boundary -- its
/// breaker is the connection's third descriptor left out of
/// `quota::CONNECTION_DESCRIPTORS`, or opened while nothing waits.
/// Oracle: the process's own table of descriptors.
///
/// A connection holds its socket, shared by the display and the loop, and
/// its caller's pidfd; while a send waits for its peer's reading, a second
/// descriptor of its socket too, watched by its edge -- all three of
/// `quota::CONNECTION_DESCRIPTORS` at once. A client that reads nothing
/// asks a message's worth of format tables and one more: the one more
/// waits, and the third is open. Read, the send that waited goes, and the
/// third is closed again.
#[test]
fn a_connection_whose_reading_is_awaited_holds_its_three_descriptors_and_then_two() {
    atomos_testkit::descriptors::room_for(atomos_testkit::descriptors::PER_TEST);
    let _alone = DESCRIPTORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let display = Display::<Server>::new(atomos_wayland::quota::IDS);
    let server = Server::made(&display.handle());
    let mut compositor = Compositor::new(display, server);
    let before = descriptors_open();
    let mut hoarding = joined(&mut compositor, ClientAccess::public(), false, 4).expect("served");
    // Its socket and its caller's pidfd, and the client's end of it.
    let at_rest = (quota::CONNECTION_DESCRIPTORS - 1) + 1;
    assert_eq!(descriptors_open() - before, at_rest, "at rest");
    let handle = hoarding.queue.handle();
    for _ in 0..=UNREAD_DESCRIPTORS {
        hoarding.dmabuf.get_default_feedback(&handle, ());
    }
    let flushed = hoarding.connection.flush();
    hoarding.judged(flushed);
    assert!(hoarding.failed.is_none(), "its requests written");
    compositor.pump(&mut []);
    assert_eq!(compositor.clients.take_dropped(), []);
    // The tables passed are in flight, no descriptor of this process's
    // table until read; the one more waits, and its reading is watched.
    assert_eq!(
        descriptors_open() - before,
        quota::CONNECTION_DESCRIPTORS + 1,
        "its reading awaited"
    );
    // Read, each table closed as it is read: the send that waited goes.
    let mut told = 0;
    let since = std::time::Instant::now();
    while told <= UNREAD_DESCRIPTORS {
        told += tables_told(&mut hoarding);
        hoarding.heard.events.clear();
        compositor.pump(&mut []);
        assert!(
            since.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration(),
            "{told} tables told"
        );
    }
    assert_eq!(told, UNREAD_DESCRIPTORS + 1);
    assert_eq!(descriptors_open() - before, at_rest, "read, at rest again");
    assert_eq!(compositor.clients.take_dropped(), []);
}

/// Verifies: R22.64; decision 0149 (the clients' sockets sources of the
/// one loop). Technique: state transition -- the clients moved to a
/// second loop while a connection's reading is awaited. Oracle: the count
/// of this process's descriptors, `quota::CONNECTION_DESCRIPTORS`; the
/// tables the client is told.
///
/// The watch of its reading leaves with the loop the clients leave, its
/// descriptor closed; the next turn, on the second loop, makes it anew
/// there, and once the client read, the send that waited goes.
#[test]
fn a_connection_whose_reading_is_awaited_is_watched_anew_on_the_loop_the_clients_move_to() {
    atomos_testkit::descriptors::room_for(atomos_testkit::descriptors::PER_TEST);
    let _alone = DESCRIPTORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let display = Display::<Server>::new(atomos_wayland::quota::IDS);
    let server = Server::made(&display.handle());
    let mut compositor = Compositor::new(display, server);
    let second = EventLoop::new().expect("a loop");
    let before = descriptors_open();
    let mut hoarding = joined(&mut compositor, ClientAccess::public(), false, 4).expect("served");
    let handle = hoarding.queue.handle();
    for _ in 0..=UNREAD_DESCRIPTORS {
        hoarding.dmabuf.get_default_feedback(&handle, ());
    }
    let flushed = hoarding.connection.flush();
    hoarding.judged(flushed);
    compositor.pump(&mut []);
    // Its socket, its caller's pidfd and its reading's watch, and the
    // client's end of it.
    let awaited = quota::CONNECTION_DESCRIPTORS + 1;
    assert_eq!(descriptors_open() - before, awaited, "its reading awaited");
    compositor
        .clients
        .serve_on(&second.handle())
        .expect("served on the second loop");
    let _first = std::mem::replace(&mut compositor.event_loop, second);
    assert_eq!(
        descriptors_open() - before,
        awaited - 1,
        "its reading's watch gone with the first loop"
    );
    compositor.pump(&mut []);
    assert_eq!(
        descriptors_open() - before,
        awaited,
        "its reading awaited on the second loop"
    );
    let mut told = 0;
    let since = std::time::Instant::now();
    while told <= UNREAD_DESCRIPTORS {
        told += tables_told(&mut hoarding);
        hoarding.heard.events.clear();
        compositor.pump(&mut []);
        assert!(
            since.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration(),
            "{told} tables told"
        );
    }
    assert_eq!(told, UNREAD_DESCRIPTORS + 1);
    assert_eq!(descriptors_open() - before, awaited - 1, "read, at rest");
    assert_eq!(compositor.clients.take_dropped(), []);
}

/// Verifies: R22.64 (the bound per holder). Technique: state transition
/// -- a connection whose send waits for its holder's bound, which its
/// holder's other connections hold whole, hangs up with nothing of its own
/// unread. Oracle: the count of this process's descriptors.
///
/// Nothing of it is kept: its socket, its caller's pidfd and the watch of
/// its reading are all closed as it is forgotten.
#[test]
fn a_connection_that_hangs_up_while_its_send_waits_for_its_holder_closes_all_it_held() {
    atomos_testkit::descriptors::room_for(atomos_testkit::descriptors::PER_TEST);
    let _alone = DESCRIPTORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let display = Display::<Server>::new(atomos_wayland::quota::IDS);
    let server = Server::made(&display.handle());
    let mut compositor = Compositor::new(display, server);
    let app = SandboxIdentity {
        engine: Some("org.atomos.sandbox".to_owned()),
        app_id: Some("org.example.Hoarder".to_owned()),
        instance_id: Some("1".to_owned()),
    };
    // Its holder's bound passed whole, a message's worth at most on each
    // connection, none of it read.
    let mut hoarders = Vec::new();
    let mut left = passing::HOLDER_UNREAD;
    while left > 0 {
        let asked = left.min(UNREAD_DESCRIPTORS);
        let access = ClientAccess::sandboxed(app.clone());
        let mut hoarder = joined(&mut compositor, access, true, 4).expect("served");
        let handle = hoarder.queue.handle();
        for _ in 0..asked {
            hoarder.dmabuf.get_default_feedback(&handle, ());
        }
        let flushed = hoarder.connection.flush();
        hoarder.judged(flushed);
        compositor.pump(&mut []);
        left -= asked;
        hoarders.push(hoarder);
    }
    let before = descriptors_open();
    let access = ClientAccess::sandboxed(app);
    let mut waiting = joined(&mut compositor, access, true, 4).expect("served");
    let handle = waiting.queue.handle();
    waiting.dmabuf.get_default_feedback(&handle, ());
    let flushed = waiting.connection.flush();
    waiting.judged(flushed);
    compositor.pump(&mut []);
    assert_eq!(compositor.clients.take_dropped(), []);
    assert_eq!(tables_told(&mut waiting), 0, "its table waits");
    assert_eq!(
        descriptors_open() - before,
        quota::CONNECTION_DESCRIPTORS + 1,
        "its reading awaited"
    );
    drop(waiting);
    compositor.pump(&mut []);
    assert_eq!(descriptors_open(), before, "all it held closed");
    assert_eq!(compositor.clients.take_dropped(), []);
    assert!(hoarders.iter().all(|hoarder| hoarder.failed.is_none()));
}

/// Verifies: R22.64 (review inflightdescriptors2, finding 2). Technique:
/// scenario -- a client in lockstep, answered at every turn. Oracle: the
/// tables it asked for, every one told.
///
/// A client that asks for a DMA-BUF feedback at every turn and reads what
/// it is told before the next is answered at every turn, so that the
/// display holds something unsent for it at every turn's end: it is seen
/// to have read all the same, as each turn begins, and is passed more than
/// a message's worth over its life without waiting or being ended.
#[test]
fn a_client_answered_at_every_turn_that_reads_all_is_passed_without_end() {
    atomos_testkit::descriptors::room_for(atomos_testkit::descriptors::PER_TEST);
    let _alone = DESCRIPTORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let display = Display::<Server>::new(atomos_wayland::quota::IDS);
    let server = Server::made(&display.handle());
    let mut compositor = Compositor::new(display, server);
    let client = joined(&mut compositor, ClientAccess::public(), false, 4).expect("served");
    let mut clients = [client];
    let asked = UNREAD_DESCRIPTORS + passing::HELD_PASSES + 2;
    for _ in 0..asked {
        let handle = clients[0].queue.handle();
        let feedback = clients[0].dmabuf.get_default_feedback(&handle, ());
        compositor.round(&mut clients);
        feedback.destroy();
    }
    compositor.pump(&mut clients);
    let [mut client] = clients;
    assert_eq!(compositor.clients.take_dropped(), []);
    assert!(client.failed.is_none());
    assert_eq!(tables_told(&mut client), asked);
}

/// Verifies: R22.64 (the coordinator's ruling of 2026-12-30 16:50: the
/// bound per holder, served and kept connections together, and room held
/// for the shell's roles). Technique: scenario. Oracle: the bounds'
/// figures, `passing::HOLDER_UNREAD`; what each client is told.
///
/// A sandboxed app's instance hoards over five connections -- its
/// processes, however many, count as one holder: their pids are no part
/// of it (`Holder::Sandbox`) -- asking a message's worth on each and
/// reading none. Together they are passed its holder's bound, no more, and
/// a connection whose sends waited past what may is ended; the shell's
/// panel and another app, asking and reading beside it, are told every
/// table, and neither is ended.
#[test]
fn a_hoarder_over_several_connections_holds_its_holder_s_bound_and_the_shell_and_an_app_pass() {
    atomos_testkit::descriptors::room_for(atomos_testkit::descriptors::PER_TEST);
    let _alone = DESCRIPTORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let display = Display::<Server>::new(atomos_wayland::quota::IDS);
    let server = Server::made(&display.handle());
    let mut compositor = Compositor::new(display, server);
    let hoarder = SandboxIdentity {
        engine: Some("org.atomos.sandbox".to_owned()),
        app_id: Some("org.example.Hoarder".to_owned()),
        instance_id: Some("1".to_owned()),
    };
    let mut hoarders: Vec<Client> = (0..5)
        .map(|_| {
            joined(
                &mut compositor,
                ClientAccess::sandboxed(hoarder.clone()),
                true,
                4,
            )
            .expect("served")
        })
        .collect();
    for hoarding in &mut hoarders {
        let handle = hoarding.queue.handle();
        for _ in 0..UNREAD_DESCRIPTORS {
            hoarding.dmabuf.get_default_feedback(&handle, ());
        }
        let flushed = hoarding.connection.flush();
        hoarding.judged(flushed);
        assert!(hoarding.failed.is_none(), "its requests written");
    }
    let panel = joined(
        &mut compositor,
        ClientAccess::shell(ShellRole::Panel),
        false,
        4,
    )
    .expect("served");
    let other = joined(&mut compositor, ClientAccess::public(), false, 4).expect("served");
    let mut readers = [panel, other];
    compositor.pump(&mut readers);
    for reader in &mut readers {
        let handle = reader.queue.handle();
        for _ in 0..10 {
            reader.dmabuf.get_default_feedback(&handle, ());
        }
    }
    compositor.pump(&mut readers);
    let pid = Some(i32::try_from(std::process::id()).expect("a pid"));
    // Its connections are dispatched side by side, each passed what is
    // left of its holder's bound as its requests come: those whose sends
    // waited past what may are ended, each for what waited, and no one
    // else.
    let dropped = compositor.clients.take_dropped();
    assert!(!dropped.is_empty(), "the hoarder's bound reached");
    assert!(
        dropped
            .iter()
            .all(|ended| *ended == Dropped::Waiting { pid }),
        "{dropped:?}"
    );
    for reader in &mut readers {
        assert_eq!(tables_told(reader), 10, "the panel and the app told all");
        assert!(reader.failed.is_none());
    }
    // Over all its connections, its holder's bound and no more: all of
    // it but what the display still queued for those it ended.
    let told: Vec<usize> = hoarders.iter_mut().map(tables_told).collect();
    let all: usize = told.iter().sum();
    assert!(
        (passing::HOLDER_UNREAD - dropped.len() * quota::OUTGOING_DESCRIPTORS
            ..=passing::HOLDER_UNREAD)
            .contains(&all),
        "{told:?}"
    );
    assert!(
        told.iter().all(|told| *told <= UNREAD_DESCRIPTORS),
        "{told:?}"
    );
}

/// Verifies: R22.64. Technique: scenario, state transition. Oracle:
/// wayland.xml, `wl_keyboard`: the keymap is how a client reads the keys
/// that follow it; the events each keyboard is told, in order.
///
/// A client that holds a message's worth of descriptors passed it unread
/// makes two keyboards: their keymaps wait for its reading, and so does
/// everything else a keyboard is told -- nothing comes to them first.
/// One is let go of before the client reads; once it read, the other is
/// told its keymap, then how keys repeat, and the one let go of nothing.
#[test]
fn a_keyboard_whose_keymap_waits_is_told_nothing_before_it() {
    atomos_testkit::descriptors::room_for(atomos_testkit::descriptors::PER_TEST);
    let _alone = DESCRIPTORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let display = Display::<Server>::new(atomos_wayland::quota::IDS);
    let server = Server::made(&display.handle());
    let mut compositor = Compositor::new(display, server);
    let mut client = joined(&mut compositor, ClientAccess::public(), false, 4).expect("served");
    let handle = client.queue.handle();
    for _ in 0..UNREAD_DESCRIPTORS {
        client.dmabuf.get_default_feedback(&handle, ());
    }
    let seat: WlSeat = bound(&client.heard, &client.registry, &handle, 9);
    let flushed = client.connection.flush();
    client.judged(flushed);
    compositor.pump(&mut []);
    let (kept, let_go) = (
        seat.get_keyboard(&handle, ()),
        seat.get_keyboard(&handle, ()),
    );
    let_go.release();
    let flushed = client.connection.flush();
    client.judged(flushed);
    compositor.pump(&mut []);
    assert_eq!(tables_told(&mut client), UNREAD_DESCRIPTORS);
    let told_before: Vec<_> = keyboard_told(&client.heard, &kept);
    assert_eq!(told_before, [] as [&str; 0], "nothing before its keymap");
    // Its reading seen, what waited goes.
    let mut clients = [client];
    compositor.pump(&mut clients);
    let [client] = clients;
    assert_eq!(
        keyboard_told(&client.heard, &kept),
        ["keymap", "repeat_info"]
    );
    assert_eq!(keyboard_told(&client.heard, &let_go), [] as [&str; 0]);
    assert_eq!(compositor.clients.take_dropped(), []);
}

/// The events `keyboard` was told, by their names, in order.
fn keyboard_told(heard: &Heard, keyboard: &WlKeyboard) -> Vec<&'static str> {
    heard
        .events
        .iter()
        .filter_map(|event| match event {
            Event::Keyboard(id, told) if *id == keyboard.id() => Some(match told {
                wl_keyboard::Event::Keymap { .. } => "keymap",
                wl_keyboard::Event::RepeatInfo { .. } => "repeat_info",
                _ => "another",
            }),
            _ => None,
        })
        .collect()
}

/// The descriptors this process has open now.
fn descriptors_open() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("the process's descriptors")
        .count()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R22.33. Technique: property, state-transition. Oracle: invariant.
    #[test]
    fn what_the_compositor_holds_for_its_clients_is_what_its_bounds_count(
        steps in prop::collection::vec(step(), 1..48),
    ) {
        // The kernel holds the descriptors one user has in flight to the
        // sender's soft limit of open ones, counted over all of the user's
        // processes (unix(7), ETOOMANYREFS): room first, whatever the run
        // started the test with and runs beside it.
        atomos_testkit::descriptors::room_for(atomos_testkit::descriptors::PER_TEST);
        let _alone = DESCRIPTORS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let display = Display::<Server>::new(atomos_wayland::quota::IDS);
        let server = Server::made(&display.handle());
        let mut compositor = Compositor::new(display, server);
        let file = memory(64);
        let page = udmabuf_page();
        let instance = SandboxIdentity {
            engine: Some("org.atomos.sandbox".to_owned()),
            app_id: Some("org.example.App".to_owned()),
            instance_id: Some("1".to_owned()),
        };
        let mut served: Vec<Client> = Vec::new();
        let mut kept_in_the_run = 0;
        let before = descriptors_open();
        for step in steps {
            match step {
                Step::Connect(sandboxed) => {
                    let access = if sandboxed {
                        ClientAccess::sandboxed(instance.clone())
                    } else {
                        ClientAccess::public()
                    };
                    // With the caller of its socket, as an accept takes it:
                    // its process's pidfd one of the connection's own
                    // descriptors (`quota::CONNECTION_DESCRIPTORS`), and its
                    // number the key of the bound per process.
                    let (near, far) = UnixStream::pair().expect("a socket pair");
                    let caller = Caller::of(&near).expect("this process at the other end");
                    let access = access.with_caller(Some(caller));
                    let held = served.iter().filter(|client| client.sandboxed == sandboxed).count();
                    match joined_on(&mut compositor, (near, far), access, sandboxed, 3) {
                        Ok(client) => {
                            prop_assert!(held < quota::CONNECTIONS_PER_PROCESS);
                            served.push(client);
                        }
                        Err(Unserved::Refused(_)) => {
                            prop_assert_eq!(held, quota::CONNECTIONS_PER_PROCESS);
                        }
                        Err(other) => panic!("{}", atomos_error::said(&other)),
                    }
                }
                Step::Keep(which, count, kind) if !served.is_empty() => {
                    let index = which.index(served.len());
                    let count = count.min(KEPT_IN_A_RUN - kept_in_the_run);
                    kept_in_the_run += count;
                    let client = &mut served[index];
                    let handle = client.queue.handle();
                    for _ in 0..count {
                        client.keeping.push(match kind {
                            Kind::Pool => {
                                Keeping::Pool(client.shm.create_pool(file.as_fd(), 64, &handle, ()))
                            }
                            Kind::Plane => {
                                let params = client.dmabuf.create_params(&handle, ());
                                params.add(page.as_fd(), 0, 0, 16, 0, 0);
                                Keeping::Plane(params)
                            }
                        });
                    }
                }
                Step::Close(which, count) if !served.is_empty() => {
                    let index = which.index(served.len());
                    let client = &mut served[index];
                    let count = count.min(client.keeping.len());
                    for keeping in client.keeping.drain(..count) {
                        keeping.close();
                    }
                }
                Step::Disconnect(which) if !served.is_empty() => {
                    let index = which.index(served.len());
                    drop(served.swap_remove(index));
                }
                Step::Keep(..) | Step::Close(..) | Step::Disconnect(_) => {}
            }
            settled(&mut compositor, &mut served, before)?;
        }
        // At its end, a client served keeps its bound and one more: it is
        // ended, and the rest are as they were.
        if let Some(client) = served.first_mut() {
            let handle = client.queue.handle();
            while client.keeping.len() <= quota::DESCRIPTORS {
                client.keeping.push(Keeping::Pool(client.shm.create_pool(file.as_fd(), 64, &handle, ())));
            }
            let before_the_end = served.len();
            let ended = settled(&mut compositor, &mut served, before)?;
            prop_assert_eq!((ended, served.len()), (1, before_the_end - 1));
        }
    }
}

/// The run's clients after a step: those the compositor ended let go, each
/// past its bound and told it has no memory; every descriptor open one the
/// bounds count. Returns how many were ended.
fn settled(
    compositor: &mut Compositor,
    served: &mut Vec<Client>,
    before: usize,
) -> Result<usize, TestCaseError> {
    compositor.pump(served);
    // A client past its bound was ended with no memory: it is let go, its
    // end closed.
    let mut ended = 0;
    let mut index = 0;
    while index < served.len() {
        let client = &served[index];
        if let Some(error) = client.connection.protocol_error() {
            prop_assert!(
                client.keeping.len() > quota::DESCRIPTORS,
                "{}",
                atomos_error::said(&error)
            );
            prop_assert_eq!(error.code, 2, "{}", error.message);
            drop(served.swap_remove(index));
            ended += 1;
        } else {
            prop_assert!(client.keeping.len() <= quota::DESCRIPTORS);
            index += 1;
        }
    }
    compositor.pump(served);
    // Each served client's count is what it keeps, and every descriptor
    // open is one of them, of their connections or of their far ends.
    let mut counted = 0;
    for client in served.iter() {
        // A client whose own connection failed holds what the kernel let
        // through, not what it asked: its count says nothing of the
        // compositor's, and the failure is its connection's, said whole.
        if let Some(error) = &client.failed {
            return Err(TestCaseError::fail(format!(
                "a client's own connection failed, which is no count of the compositor's: {}",
                atomos_error::said(error)
            )));
        }
        let held = compositor.server.descriptors.held(&client.id);
        prop_assert_eq!(held, client.keeping.len());
        // Its socket, which the display and the loop share, and its
        // process's pidfd, and its far end: the third of the connection's
        // own (`quota::CONNECTION_DESCRIPTORS`), a second descriptor of its
        // socket, is open only while its reading is awaited, which a client
        // that read all it was told is not.
        counted += held + (quota::CONNECTION_DESCRIPTORS - 1) + 1;
    }
    prop_assert_eq!(descriptors_open() - before, counted);
    prop_assert!(counted - served.len() <= quota::HELD_DESCRIPTORS);
    for sandboxed in [false, true] {
        let held = served
            .iter()
            .filter(|client| client.sandboxed == sandboxed)
            .count();
        prop_assert!(held <= quota::CONNECTIONS_PER_PROCESS);
    }
    Ok(ended)
}
