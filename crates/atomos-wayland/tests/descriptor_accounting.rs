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

use atomos_syscall::net::UNREAD_DESCRIPTORS;
use atomos_syscall::process::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_wayland::access::{ClientAccess, SandboxIdentity};
use atomos_wayland::clients::passing;
use atomos_wayland::clients::{Clients, Dropped, Unserved};
use atomos_wayland::quota;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_feedback_v1;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1;
use proptest::prelude::*;
use wayland_client::backend::WaylandError;
use wayland_client::protocol::wl_shm::WlShm;
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::{Connection, DispatchError, EventQueue};
use wayland_server::Display;
use wayland_server::backend::ClientId;

use common::client::{Event, Heard};
use common::server::{Served as _, Server};
use common::{bound, memory, udmabuf_page};

/// Rounds of dispatch after each step: enough for a request, the end of a
/// client it ends, and the destruction of that client's objects.
const ROUNDS: usize = 4;

/// The kept descriptors a run's steps make at most, over all its clients:
/// with the bound and one more that its end makes a client keep, and the
/// connections', few enough for the process's default limit of 1024.
const KEPT_IN_A_RUN: usize = 512;

/// What the other test programs of this user may hold in flight at once
/// -- sent over Unix sockets, not yet read --, which the kernel counts
/// against this process's soft limit of open files each time it passes a
/// descriptor (unix(7), `ETOOMANYREFS`; measurement 0497): sixteen
/// programs at once, as a gate runs them, each held to the default soft
/// limit of 1,024 past which the kernel refuses it in turn. Without room
/// for them this test's own clients are refused their pools and planes
/// (stage 3's run of 2026-12-28: "cannot splice", errno 109).
const IN_FLIGHT_BESIDE: u64 = 16 * 1024;

/// The descriptor limit raised to what `wanted` more descriptors need,
/// where the soft limit is lower, as `tests/connections.rs` raises it.
fn room_in_flight(wanted: u64) {
    let limit = getrlimit(Resource::Nofile).expect("the limit");
    let needed = wanted + 256;
    if limit.current.is_some_and(|current| current < needed) {
        setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(limit.maximum.map_or(needed, |maximum| maximum.min(needed))),
                maximum: limit.maximum,
            },
        )
        .expect("the soft limit raised within the hard");
    }
}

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

/// The compositor of a run: its display, its state and its clients.
struct Compositor {
    display: Display<Server>,
    server: Server,
    clients: Clients,
}

impl Compositor {
    /// Every client's requests read and answered, `ROUNDS` times, and what
    /// each heard read.
    fn pump(&mut self, served: &mut [Client]) {
        for _ in 0..ROUNDS {
            for client in served.iter_mut() {
                // A client the compositor ended can write no more: kept, and
                // judged once the compositor's end of it is read.
                let flushed = client.connection.flush();
                client.judged(flushed);
            }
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
    let (near, far) = UnixStream::pair().expect("a socket pair");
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
    let _alone = DESCRIPTORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let display = Display::<Server>::new().expect("a display");
    let server = Server::made(&display.handle());
    let mut compositor = Compositor {
        display,
        server,
        clients: Clients::new().expect("the deadline's thread"),
    };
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
    let told = tables_told(&mut hoarding);
    assert!(
        (1..=UNREAD_DESCRIPTORS).contains(&told),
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
        // What its own clients keep, and what the user's other programs
        // hold in flight beside it.
        room_in_flight(u64::try_from(KEPT_IN_A_RUN).expect("a count") + IN_FLIGHT_BESIDE);
        let _alone = DESCRIPTORS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let display = Display::<Server>::new().expect("a display");
        let server = Server::made(&display.handle());
        let mut compositor = Compositor {
            display,
            server,
            clients: Clients::new().expect("the deadline's thread"),
        };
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
                    let held = served.iter().filter(|client| client.sandboxed == sandboxed).count();
                    match joined(&mut compositor, access, sandboxed, 3) {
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
        counted += held + quota::CONNECTION_DESCRIPTORS + 1;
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
