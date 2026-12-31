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

use atomos_syscall::net::sockopt::socket_peerpidfd;
use atomos_wayland::access::{ClientAccess, SandboxIdentity};
use atomos_wayland::clients::{Clients, Unserved};
use atomos_wayland::quota;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_buffer_params_v1::ZwpLinuxBufferParamsV1;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1;
use atomos_wayland_server::ClientId;
use atomos_wayland_server::Display;
use proptest::prelude::*;
use wayland_client::protocol::wl_shm::WlShm;
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::{Connection, EventQueue};

use common::client::Heard;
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
    keeping: Vec<Keeping>,
}

/// The compositor of a run: its display, its state and its clients.
struct Compositor {
    display: Display<Server>,
    server: Server,
    clients: Clients,
}

impl Compositor {
    /// Every client's requests read and answered, `ROUNDS` times and on
    /// while a client is ready, and what each heard read.
    fn pump(&mut self, served: &mut [Client]) {
        for round in 0.. {
            for client in served.iter() {
                // A client the compositor ended can write no more.
                let _ = client.connection.flush();
            }
            if round >= ROUNDS && self.display.ready_clients().expect("asked").is_empty() {
                return;
            }
            assert!(
                round < MOST_ROUNDS,
                "a client was still ready after {MOST_ROUNDS} rounds"
            );
            self.clients
                .dispatch(&mut self.display, &mut self.server)
                .expect("the clients dispatched");
            let _ = self.display.flush_clients();
            for client in served.iter_mut() {
                if let Some(guard) = client.queue.prepare_read() {
                    // Nothing to read is no failure.
                    let _ = guard.read();
                }
                let _ = client.queue.dispatch_pending(&mut client.heard);
            }
        }
    }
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
        let display = Display::<Server>::new().expect("a display");
        let server = Server::made(&display.handle());
        let mut compositor = Compositor {
            display,
            server,
            clients: Clients::new().expect("the clients"),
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
                    let (near, far) = UnixStream::pair().expect("a socket pair");
                    let access = if sandboxed {
                        ClientAccess::sandboxed(instance.clone())
                    } else {
                        ClientAccess::public()
                    };
                    // With the pidfd of its process, as a listening socket
                    // hands a connection over: one of the connection's own
                    // descriptors (`quota::CONNECTION_DESCRIPTORS`).
                    let process = socket_peerpidfd(&near).expect("a pidfd of this process");
                    let access = access.with_process(Some(Arc::new(process)));
                    let held = served.iter().filter(|client| client.sandboxed == sandboxed).count();
                    let mut handle = compositor.display.handle();
                    match compositor.clients.insert(&mut handle, near, Arc::new(access)) {
                        Ok(client) => {
                            prop_assert!(held < quota::CONNECTIONS_PER_PROCESS);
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
                            let dmabuf: ZwpLinuxDmabufV1 = bound(&heard, &registry, &handle, 3);
                            served.push(Client {
                                id: client.id(),
                                sandboxed,
                                connection,
                                queue,
                                heard,
                                shm,
                                dmabuf,
                                keeping: Vec::new(),
                            });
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
