// SPDX-License-Identifier: Apache-2.0

//! wp-security-context-v1 over the wire, from the launcher role's client:
//! a context made of a listening socket the kernel confirms, its names set
//! once each and bounded, committed once; then its socket accepted on by
//! the event loop, each client it accepts sandboxed and shown the public
//! globals alone, until the close descriptor hangs up.

mod common;

use std::convert::Infallible;
use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use atomos_event_loop::{EventLoop, Generic, PostAction};
use atomos_journal::message::journal::SOCKET_SHUT;
use atomos_journal::{Priority, Said};
use atomos_testkit::timeout::Timeout;
use atomos_wayland::access::{Access, ClientAccess, SandboxIdentity};
use atomos_wayland::quota;
use atomos_wayland::security_context::ContextListenerSource;
use atomos_wayland::socket::Accepted;
use atomos_wayland_harness::Harness;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::security_context::client::wp_security_context_manager_v1::WpSecurityContextManagerV1;
use atomos_wayland_protocols::security_context::client::wp_security_context_v1::WpSecurityContextV1;
use atomos_wayland_server::Display;
use wayland_client::Connection;
use wayland_client::protocol::wl_registry::WlRegistry;

use common::World;
use common::client::Heard;
use common::served::Served;

/// `wp_security_context_manager_v1.error.invalid_listen_fd`.
const INVALID_LISTEN_FD: u32 = 1;

/// `wp_security_context_v1.error`'s codes.
const ALREADY_USED: u32 = 1;
const ALREADY_SET: u32 = 2;
const INVALID_METADATA: u32 = 3;

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

/// An abstract socket's name, new for each listener a test makes.
fn address() -> SocketAddr {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Ordering: Relaxed -- a sequence that only makes the socket names unique; nothing
    // else is published through it.
    SocketAddr::from_abstract_name(format!(
        "atomos-wayland-security-context-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
    .expect("an abstract name")
}

/// A world whose client is the launcher's, with the manager bound.
struct Launching {
    world: World,
    manager: WpSecurityContextManagerV1,
}

/// A sandbox's sockets: the listener and its address, and the end of the
/// close pair the sandbox keeps.
struct Sockets {
    listener: UnixListener,
    address: SocketAddr,
    kept: UnixStream,
    handed: UnixStream,
}

fn sockets() -> Sockets {
    let address = address();
    let listener = UnixListener::bind_addr(&address).expect("a listener");
    let (kept, handed) = UnixStream::pair().expect("a pair");
    Sockets {
        listener,
        address,
        kept,
        handed,
    }
}

impl Launching {
    fn new() -> Self {
        let mut world = World::served_as(Access::Shell(ShellRole::Launcher));
        let manager = world.bind::<WpSecurityContextManagerV1>(1);
        Self { world, manager }
    }

    /// A context of `sockets`' listener and close end.
    fn context(&mut self, sockets: &Sockets) -> WpSecurityContextV1 {
        let context = self.manager.create_listener(
            sockets.listener.as_fd(),
            sockets.handed.as_fd(),
            &self.world.queue(),
            (),
        );
        self.world.pump();
        context
    }

    /// A context committed with every name set, as the server holds it.
    fn committed(&mut self, sockets: &Sockets) -> WpSecurityContextV1 {
        let context = self.context(sockets);
        context.set_sandbox_engine(common::wire("de.ts13.atomos.sandbox"));
        context.set_app_id(common::wire("de.ts13.atomos.TextEditor"));
        context.set_instance_id(common::wire("instance-1"));
        context.commit();
        self.world.assert_served();
        context
    }
}

#[test]
fn a_committed_context_is_handed_to_the_compositor_with_its_identity() {
    let mut launching = Launching::new();
    let sockets = sockets();
    let _context = launching.committed(&sockets);
    assert_eq!(launching.world.server.contexts.len(), 1);
    let context = &launching.world.server.contexts[0];
    assert_eq!(
        *context.identity(),
        SandboxIdentity {
            engine: Some("de.ts13.atomos.sandbox".to_owned()),
            app_id: Some("de.ts13.atomos.TextEditor".to_owned()),
            instance_id: Some("instance-1".to_owned()),
        }
    );
    assert_eq!(launching.world.server.security_context.live(), 1);
    // The compositor holds the very socket the sandbox bound.
    assert_eq!(
        context
            .listener()
            .local_addr()
            .expect("an address")
            .as_abstract_name(),
        sockets.address.as_abstract_name()
    );
}

#[test]
fn a_context_with_no_names_is_committed_with_none() {
    let mut launching = Launching::new();
    let sockets = sockets();
    let context = launching.context(&sockets);
    context.commit();
    launching.world.assert_served();
    assert_eq!(
        *launching.world.server.contexts[0].identity(),
        SandboxIdentity::default()
    );
    // Destroying a committed context leaves it accepting.
    context.destroy();
    launching.world.assert_served();
    assert_eq!(launching.world.server.security_context.live(), 1);
}

#[test]
fn a_descriptor_that_is_no_listening_unix_stream_socket_is_refused() {
    let pipe = std::io::pipe().expect("a pipe").0;
    let unbound = UnixStream::pair().expect("a pair").0;
    let datagrams = UnixDatagram::unbound().expect("a datagram socket");
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("a TCP listener");
    let (_, close) = UnixStream::pair().expect("a pair");
    for descriptor in [
        pipe.as_fd(),
        unbound.as_fd(),
        datagrams.as_fd(),
        tcp.as_fd(),
    ] {
        let mut launching = Launching::new();
        let _ = launching.manager.create_listener(
            descriptor,
            close.as_fd(),
            &launching.world.queue(),
            (),
        );
        launching
            .world
            .assert_refused("wp_security_context_manager_v1", INVALID_LISTEN_FD);
        assert_eq!(launching.world.server.security_context.live(), 0);
    }
}

#[test]
fn each_name_is_set_once() {
    let setters: [fn(&WpSecurityContextV1); 3] = [
        |context| context.set_sandbox_engine(common::wire("de.ts13.atomos.sandbox")),
        |context| context.set_app_id(common::wire("de.ts13.atomos.Calculator")),
        |context| context.set_instance_id(common::wire("1")),
    ];
    for set in setters {
        let mut launching = Launching::new();
        let sockets = sockets();
        let context = launching.context(&sockets);
        set(&context);
        launching.world.assert_served();
        set(&context);
        launching
            .world
            .assert_refused("wp_security_context_v1", ALREADY_SET);
    }
}

#[test]
fn a_name_longer_than_the_bound_is_invalid_metadata() {
    let mut launching = Launching::new();
    let sockets = sockets();
    let context = launching.context(&sockets);
    context.set_app_id(common::wire(&"a".repeat(quota::SANDBOX_METADATA_BYTES)));
    launching.world.assert_served();
    context.set_instance_id(common::wire(&"i".repeat(quota::SANDBOX_METADATA_BYTES + 1)));
    let message = launching
        .world
        .assert_refused("wp_security_context_v1", INVALID_METADATA);
    assert!(message.contains("instance id"), "{message}");
}

#[test]
fn a_committed_context_takes_no_further_request_but_its_destructor() {
    for after in 0..2 {
        let mut launching = Launching::new();
        let sockets = sockets();
        let context = launching.context(&sockets);
        context.commit();
        launching.world.assert_served();
        if after == 0 {
            context.commit();
        } else {
            context.set_app_id(common::wire("late"));
        }
        launching
            .world
            .assert_refused("wp_security_context_v1", ALREADY_USED);
        assert_eq!(launching.world.server.contexts.len(), 1);
    }
}

#[test]
fn the_global_is_the_security_context_manager() {
    let launching = Launching::new();
    let info = launching
        .world
        .handle()
        .backend_handle()
        .global_info(&launching.world.server.security_context.global())
        .expect("the global");
    assert_eq!(info.interface.name, "wp_security_context_manager_v1");
    assert_eq!(info.version, 1);
}

#[test]
fn a_context_destroyed_before_its_commit_gives_its_place_back() {
    let mut launching = Launching::new();
    let sockets = sockets();
    let other_sockets = self::sockets();
    let context = launching.context(&sockets);
    let other = launching.context(&other_sockets);
    assert_eq!(launching.world.server.security_context.live(), 2);
    other.destroy();
    launching.world.assert_served();
    assert_eq!(launching.world.server.security_context.live(), 1);
    context.destroy();
    launching.world.assert_served();
    assert_eq!(launching.world.server.security_context.live(), 0);
    assert!(launching.world.server.contexts.is_empty());
    // The manager's destructor leaves its contexts as they are.
    let _kept = launching.committed(&sockets);
    launching.manager.destroy();
    launching.world.assert_served();
    assert_eq!(launching.world.server.security_context.live(), 1);
}

#[test]
fn a_client_may_hold_only_so_many_contexts() {
    let mut launching = Launching::new();
    let mut held = Vec::new();
    for _ in 0..quota::SECURITY_CONTEXTS_PER_CLIENT {
        let sockets = sockets();
        let context = launching.context(&sockets);
        held.push((sockets, context));
    }
    launching.world.assert_served();
    assert_eq!(
        launching.world.server.security_context.live(),
        quota::SECURITY_CONTEXTS_PER_CLIENT
    );
    let sockets = sockets();
    let _ = launching.context(&sockets);
    let message = launching.world.assert_refused("wl_display", NO_MEMORY);
    assert!(message.contains("security contexts"), "{message}");
}

/// What a context's socket handed the loop: each client with the
/// identity it came with, how often an accept was refused, and the line
/// that said the socket shut.
#[derive(Default)]
struct Kept {
    accepted: Vec<(UnixStream, SandboxIdentity)>,
    refused: usize,
    shut: Vec<Said>,
    /// Clients another holder of the socket took first.
    stolen: usize,
}

/// A loop with a context's socket as a source.
struct Accepting {
    event_loop: EventLoop<Kept>,
    kept: Kept,
}

impl Accepting {
    fn new(source: ContextListenerSource) -> Self {
        let event_loop = EventLoop::new().expect("an event loop");
        event_loop
            .handle()
            .insert_source(
                source,
                |(accepted, identity), kept: &mut Kept| match accepted {
                    Accepted::Client { stream, .. } => kept.accepted.push((stream, identity)),
                    Accepted::Refused { .. } => kept.refused += 1,
                    Accepted::Resumed(_) => {}
                    Accepted::Shut(said) => kept.shut.push(said),
                },
            )
            .expect("the source inserted");
        Self {
            event_loop,
            kept: Kept::default(),
        }
    }

    fn turn(&mut self) {
        self.event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut self.kept)
            .expect("a turn of the loop");
    }

    /// A turn of the loop over what is ready now, waiting for nothing: where
    /// a test asserts that what happened wakes no source, a turn that waits
    /// would wait out its whole bound.
    fn turn_over_what_is_ready(&mut self) {
        self.event_loop
            .dispatch(Some(Duration::ZERO), &mut self.kept)
            .expect("a turn of the loop");
    }
}

#[test]
fn a_context_s_socket_accepts_sandboxed_clients_until_its_close_end_hangs_up() {
    let mut launching = Launching::new();
    let sockets = sockets();
    let _context = launching.committed(&sockets);
    let context = launching.world.server.contexts.remove(0);
    let source = ContextListenerSource::new(context);
    assert_eq!(
        source.identity().app_id.as_deref(),
        Some("de.ts13.atomos.TextEditor")
    );
    let mut accepting = Accepting::new(source);
    let first = UnixStream::connect_addr(&sockets.address).expect("connected");
    let second = UnixStream::connect_addr(&sockets.address).expect("connected");
    accepting.turn();
    assert_eq!(accepting.kept.accepted.len(), 2);
    assert_eq!(
        accepting.kept.accepted[0].1.engine.as_deref(),
        Some("de.ts13.atomos.sandbox")
    );
    drop((first, second));
    // Data on the close end is no hang-up: written before the turn, it is
    // ready to the kernel as the turn begins.
    (&sockets.kept).write_all(b"x").expect("written");
    accepting.turn_over_what_is_ready();
    assert_eq!(launching.world.server.security_context.live(), 1);
    let _third = UnixStream::connect_addr(&sockets.address).expect("connected");
    accepting.turn();
    assert_eq!(accepting.kept.accepted.len(), 3);
    assert_eq!(launching.world.server.security_context.live(), 1);
    // The sandbox hangs up: the source removes itself, its listener and
    // its place given back.
    let Sockets {
        listener,
        kept,
        address,
        ..
    } = sockets;
    drop((listener, kept));
    accepting.turn();
    assert_eq!(launching.world.server.security_context.live(), 0);
    // The compositor's copy of the listener is closed with its source: the
    // name is free, and nothing answers it.
    assert!(UnixStream::connect_addr(&address).is_err());
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_context_whose_waiting_client_another_holder_took_keeps_accepting() {
    let mut launching = Launching::new();
    let sockets = sockets();
    let _context = launching.committed(&sockets);
    let context = launching.world.server.contexts.remove(0);
    let mut accepting = Accepting::new(ContextListenerSource::new(context));
    // The sandbox's own copy of the listener, read in the same loop after
    // the context's socket was inserted: the kernel wakes the later
    // registration first, so it takes the client before the context's
    // socket, woken by the same connection, finds nothing to accept.
    let thief = sockets.listener.try_clone().expect("a copy");
    let watched = thief.try_clone().expect("a copy to watch");
    let taken = accepting
        .event_loop
        .handle()
        .insert_source(
            Generic::<_, Infallible>::new(watched),
            move |_, kept: &mut Kept| {
                if thief.accept().is_ok() {
                    kept.stolen += 1;
                }
                Ok(PostAction::Continue)
            },
        )
        .expect("the copy inserted");
    let _first = UnixStream::connect_addr(&sockets.address).expect("connected");
    accepting.turn();
    assert_eq!(accepting.kept.stolen, 1, "the copy took the client first");
    assert!(accepting.kept.accepted.is_empty());
    // Nothing to accept is no shut socket: the context still serves.
    assert_eq!(launching.world.server.security_context.live(), 1);
    accepting
        .event_loop
        .handle()
        .remove(taken)
        .expect("the copy taken out");
    let _second = UnixStream::connect_addr(&sockets.address).expect("connected");
    accepting.turn();
    assert_eq!(accepting.kept.accepted.len(), 1);
    assert_eq!(launching.world.server.security_context.live(), 1);
}

#[test]
fn a_context_whose_socket_the_sandbox_shut_stops() {
    let mut launching = Launching::new();
    let sockets = sockets();
    let _context = launching.committed(&sockets);
    let context = launching.world.server.contexts.remove(0);
    let mut accepting = Accepting::new(ContextListenerSource::new(context));
    // The sandbox's copy of the listener shut for reading: the socket is
    // ready for ever and holds nothing to accept (EAGAIN). The source
    // stops rather than turn the loop without end, and says so.
    let copy = sockets.listener.try_clone().expect("a copy");
    UnixStream::from(std::os::fd::OwnedFd::from(copy))
        .shutdown(std::net::Shutdown::Read)
        .expect("shut for reading");
    accepting.turn();
    assert_eq!(launching.world.server.security_context.live(), 0);
    assert!(accepting.kept.accepted.is_empty());
    assert_eq!(accepting.kept.refused, 0);
    assert_eq!(
        accepting.kept.shut,
        [(
            Priority::Warning,
            &SOCKET_SHUT,
            "the sandbox's socket of app=\"de.ts13.atomos.TextEditor\": the socket was shut for reading, and accepts no connection any more".to_owned()
        )]
    );
}

#[test]
fn a_sandboxed_client_sees_the_public_globals_alone() {
    let mut display = Display::<Harness>::new(atomos_wayland::quota::IDS).expect("a display");
    let mut server = Harness::made(&display.handle());
    let (theirs, ours) = UnixStream::pair().expect("a pair");
    let identity = SandboxIdentity {
        engine: Some("de.ts13.atomos.sandbox".to_owned()),
        app_id: Some("de.ts13.atomos.Clocks".to_owned()),
        instance_id: None,
    };
    let access = Arc::new(ClientAccess::sandboxed(identity.clone()));
    let _client = display
        .handle()
        .insert_client(theirs, access.clone())
        .expect("inserted");
    assert_eq!(access.access(), &Access::Sandboxed(identity));
    let connection = Connection::from_socket(ours).expect("connected");
    let mut queue = connection.new_event_queue();
    let _registry: WlRegistry = connection.display().get_registry(&queue.handle(), ());
    let mut heard = Heard::default();
    for _ in 0..4 {
        connection.flush().expect("flushed");
        display.dispatch_clients(&mut server).expect("dispatched");
        display.flush_clients().expect("flushed");
        if let Some(guard) = queue.prepare_read() {
            let _ = guard.read();
        }
        queue.dispatch_pending(&mut heard).expect("dispatched");
    }
    let names: Vec<&str> = heard
        .globals
        .iter()
        .map(|global| global.interface.as_str())
        .collect();
    assert!(names.contains(&"wl_compositor"), "{names:?}");
    for privileged in [
        "wp_security_context_manager_v1",
        "ext_session_lock_manager_v1",
    ] {
        assert!(!names.contains(&privileged), "{privileged} in {names:?}");
    }
    assert!(!access.is_disconnected());
    assert!(access.protocol_error().is_none());
}
