// SPDX-License-Identifier: Apache-2.0

//! The connections the compositor serves, over real sockets (rules
//! R22.33): a process at `quota::CONNECTIONS_PER_PROCESS` is refused its
//! next connection while another process is still served, as the kernel
//! names each at its socket's other end; the connections of the apps stop
//! short of the roles' reserve, which a role of the shell connects into up
//! to `quota::CONNECTIONS`; and a refused connection is closed at once.

use std::io::Read as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;

use atomos_syscall::process::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::timeout::Timeout;
use atomos_wayland::access::{ClientAccess, SandboxIdentity};
use atomos_wayland::clients::connections::{Bound, Holder, Refused, Unsaid};
use atomos_wayland::clients::{Clients, Unserved};
use atomos_wayland::quota;
use atomos_wayland_protocols::role::ShellRole;
use wayland_server::Display;

/// Set in the second process: the socket it connects to.
const CONNECT_TO: &str = "ATOMOS_WAYLAND_TEST_CONNECT_TO";

/// The sandboxed app `app`'s instance `instance`, as its launcher names it.
fn sandboxed(app: &str, instance: usize) -> ClientAccess {
    ClientAccess::sandboxed(SandboxIdentity {
        engine: Some("org.atomos.sandbox".to_owned()),
        app_id: Some(app.to_owned()),
        instance_id: Some(instance.to_string()),
    })
}

/// A connection made in this process: its far end kept, its near end for
/// the compositor.
fn pair(kept: &mut Vec<UnixStream>) -> UnixStream {
    let (near, far) = UnixStream::pair().expect("a socket pair");
    kept.push(far);
    near
}

/// Whether the far end of a refused connection reads its end at once: the
/// compositor closed it without a word.
fn ended_by_the_compositor(mut far: UnixStream) -> bool {
    let mut byte = [0_u8];
    matches!(far.read(&mut byte), Ok(0))
}

/// The second process's part: `quota::CONNECTIONS_PER_PROCESS` and one
/// more connections to `socket`, left waiting there as it ends. The kernel
/// named it at each, whatever it does after.
fn connect(socket: &std::ffi::OsStr) {
    for _ in 0..=quota::CONNECTIONS_PER_PROCESS {
        drop(UnixStream::connect(socket).expect("a connection"));
    }
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_process_at_its_bound_is_refused_while_another_process_is_served() {
    const TEST: &str = "a_process_at_its_bound_is_refused_while_another_process_is_served";
    if let Some(socket) = std::env::var_os(CONNECT_TO) {
        connect(&socket);
        return;
    }
    let directory =
        atomos_testkit::shallow::directory("wayland-connections").expect("a directory of its own");
    let path = directory.path().join("wayland-0");
    let listener = UnixListener::bind(&path).expect("a listening socket");
    let mut child = atomos_testkit::run::test_started(TEST, CONNECT_TO, &path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let second = i32::try_from(child.id()).expect("a process id");
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Start)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        "the second process did not end"
    );
    assert!(
        child.wait().expect("its status").success(),
        "the second process failed"
    );
    // Its connections wait in the socket's queue: each is taken at once.
    listener.set_nonblocking(true).expect("not waiting");
    let display = Display::<()>::new().expect("a display");
    let mut clients = Clients::new().expect("the deadline's thread");
    let mut handle = display.handle();
    let mut refused = Vec::new();
    for index in 0..=quota::CONNECTIONS_PER_PROCESS {
        let (stream, _address) = listener.accept().expect("its connection, waiting");
        match clients.insert(&mut handle, stream, Arc::new(ClientAccess::public())) {
            Ok(_) => assert!(index < quota::CONNECTIONS_PER_PROCESS, "{index} served"),
            Err(Unserved::Refused(why)) => refused.push((index, why)),
            Err(other) => panic!("{}", atomos_error::said(&other)),
        }
    }
    // The last of the second process's: refused, and said.
    assert_eq!(
        refused,
        [(
            quota::CONNECTIONS_PER_PROCESS,
            Refused {
                bound: Bound::Holder(Holder::Process(Some(second))),
                said: true,
                unsaid: Unsaid::default(),
            }
        )]
    );
    assert_eq!(clients.len(), quota::CONNECTIONS_PER_PROCESS);
    // This process is another: served.
    let mut kept = Vec::new();
    clients
        .insert(
            &mut handle,
            pair(&mut kept),
            Arc::new(ClientAccess::public()),
        )
        .expect("another process served");
    assert_eq!(clients.len(), quota::CONNECTIONS_PER_PROCESS + 1);
}

/// The descriptor limit raised to what `wanted` more descriptors need,
/// where the soft limit is lower: the connections of the whole total are
/// three descriptors each here, both ends and the compositor's duplicate.
fn room_for(wanted: u64) {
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

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn the_apps_stop_short_of_the_roles_reserve_and_a_role_is_served_up_to_the_total() {
    room_for(3 * u64::try_from(quota::CONNECTIONS).expect("a count"));
    let display = Display::<()>::new().expect("a display");
    let mut clients = Clients::new().expect("the deadline's thread");
    let mut handle = display.handle();
    let mut kept = Vec::new();
    // The apps' share filled by sandboxed instances, each at its bound.
    let shared = quota::CONNECTIONS - quota::ROLE_CONNECTIONS;
    for index in 0..shared {
        let access = sandboxed("org.example.App", index / quota::CONNECTIONS_PER_PROCESS);
        clients
            .insert(&mut handle, pair(&mut kept), Arc::new(access))
            .expect("within the apps' share");
    }
    // An app of the public socket is refused, and its connection closed.
    let (near, far) = UnixStream::pair().expect("a socket pair");
    let refused = clients
        .insert(&mut handle, near, Arc::new(ClientAccess::public()))
        .expect_err("the apps' share is taken");
    let own = i32::try_from(std::process::id()).expect("a process id");
    assert!(
        matches!(
            &refused,
            Unserved::Refused(Refused {
                bound: Bound::Shared(Holder::Process(Some(pid))),
                said: true,
                unsaid: Unsaid { holder: 0, shared: 0, full: 0 },
            }) if *pid == own
        ),
        "{refused:?}"
    );
    assert!(refused.is_said());
    assert!(ended_by_the_compositor(far));
    // Every role connects into the reserve, up to the total.
    for index in 0..quota::ROLE_CONNECTIONS {
        let role = ShellRole::ALL[index % ShellRole::ALL.len()];
        clients
            .insert(
                &mut handle,
                pair(&mut kept),
                Arc::new(ClientAccess::shell(role)),
            )
            .expect("a role within the reserve");
    }
    assert_eq!(clients.len(), quota::CONNECTIONS);
    // At the total, a role too is refused, and said whenever it is; an
    // app's refusal so soon after the last said is not.
    let refused = clients
        .insert(
            &mut handle,
            pair(&mut kept),
            Arc::new(ClientAccess::shell(ShellRole::Lock)),
        )
        .expect_err("every connection taken");
    assert!(
        matches!(
            refused,
            Unserved::Refused(Refused {
                bound: Bound::Full(Holder::Role(ShellRole::Lock)),
                said: true,
                unsaid: Unsaid {
                    holder: 0,
                    shared: 0,
                    full: 0
                },
            })
        ),
        "{refused:?}"
    );
    let refused = clients
        .insert(
            &mut handle,
            pair(&mut kept),
            Arc::new(ClientAccess::public()),
        )
        .expect_err("every connection taken");
    assert!(!refused.is_said(), "{refused:?}");
}

/// Verifies: R22.33. Technique: fault-injection. Oracle: specification.
#[test]
fn a_connection_that_cannot_be_served_is_said_and_takes_no_place() {
    let display = Display::<()>::new().expect("a display");
    let mut clients = Clients::new().expect("the deadline's thread");
    let mut handle = display.handle();
    // Streams the display cannot watch: regular files, which epoll refuses,
    // and which, being no sockets, name no process (`SO_PEERCRED` fails)
    // -- one holder, all of them. Were a place kept for each, the last would
    // be refused by its holder's bound rather than unserved.
    for _ in 0..=quota::CONNECTIONS_PER_PROCESS {
        let file = std::fs::File::open("/proc/self/stat").expect("a file");
        let unserved = clients
            .insert(
                &mut handle,
                UnixStream::from(std::os::fd::OwnedFd::from(file)),
                Arc::new(ClientAccess::public()),
            )
            .expect_err("no socket");
        assert!(matches!(unserved, Unserved::Socket(_)), "{unserved:?}");
        assert!(unserved.is_said());
        let said = atomos_error::said(&unserved);
        assert!(
            said.starts_with("its socket could not be taken in: "),
            "{said}"
        );
    }
    assert!(clients.is_empty());
}

/// Verifies: R22.33. Technique: boundary. Oracle: specification.
#[test]
fn a_client_s_outgoing_buffer_is_bounded_whatever_the_display_s_default() {
    let mut display = Display::<()>::new().expect("a display");
    let mut handle = display.handle();
    // Another part of the compositor raises the display's default: the
    // client is bounded all the same.
    handle
        .backend_handle()
        .set_default_max_buffer_size(16 * quota::OUTGOING_BYTES);
    let mut clients = Clients::new().expect("the deadline's thread");
    let (near, mut far) = UnixStream::pair().expect("a socket pair");
    let client = clients
        .insert(&mut handle, near, Arc::new(ClientAccess::public()))
        .expect("served");
    // An error longer than the bound: the backend cannot hold it, and
    // disconnects the client rather than grow its buffer.
    let longer = "x".repeat(quota::OUTGOING_BYTES + 1);
    let backend = handle.backend_handle();
    let shown = backend
        .object_for_protocol_id(
            client.id(),
            &atomos_wayland_protocols::wayland::interfaces::WL_DISPLAY_INTERFACE,
            1,
        )
        .expect("the client's display");
    backend.post_error(
        shown,
        0,
        std::ffi::CString::new(longer).expect("no NUL in it"),
    );
    display.flush_clients().expect("flushed");
    far.set_nonblocking(true).expect("not waiting");
    let mut sent = Vec::new();
    match far.read_to_end(&mut sent) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Err(error) => panic!("{}", atomos_error::said(&error)),
    }
    assert!(
        sent.len() < quota::OUTGOING_BYTES,
        "{} bytes sent",
        sent.len()
    );
}
