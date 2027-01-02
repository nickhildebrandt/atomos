// SPDX-License-Identifier: GPL-3.0-or-later

//! A launcher of the tests' own: a client the session serves in the
//! launcher's role, in a thread of the test, which asks for one activation
//! token as the shell's launcher asks for the app the person starts, and
//! hands it to the test -- for the program the test starts, as the launcher
//! hands it on in `XDG_ACTIVATION_TOKEN` (the rulebook's R22.88: a window
//! is focused as it shows for a token, never for showing).

use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Instant;

use atomos_compositor::session::{Screen, Session};
use atomos_compositor::shell::HandedRole;
use atomos_compositor::time::now_us;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_testkit::timeout::Timeout;
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_token_v1::{
    self, XdgActivationTokenV1,
};
use atomos_wayland_protocols::xdg_activation::client::xdg_activation_v1::XdgActivationV1;
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::{Connection, Dispatch, QueueHandle};

use super::session_loop::SessionLoop;

/// The launcher's state: the token, once the session made it.
#[derive(Default)]
struct Stub {
    token: Option<String>,
}

/// A token of the launcher's, which `session` grants it: the launcher
/// connected on a socket the session serves in the launcher's role and
/// driven on the test's thread, turn by turn with the session -- each turn
/// the session reads what the launcher asked and answers it, and the
/// launcher waits for that answer on its socket, with what is left of
/// [`Timeout::Start`]. Once the token came, the launcher runs on in a
/// thread of its own until the session hangs up, as the shell's runs for
/// the session.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn token<S: Screen + 'static>(session: &mut Session<S>) -> String {
    // The session's clients' sockets sources of a loop of the turns here,
    // the launcher's among them from its connection on.
    let mut session_loop = SessionLoop::new(session);
    let (near, far) = UnixStream::pair().expect("a socket pair");
    session
        .insert_shell_client(near, HandedRole::Launcher, None)
        .expect("the launcher served");
    let connection = Connection::from_socket(far).expect("the launcher's connection");
    let mut queue = connection.new_event_queue();
    let _registry = connection.display().get_registry(&queue.handle(), ());
    let mut launcher = Stub::default();
    let deadline = Instant::now() + Timeout::Start.duration();
    let token = loop {
        connection.flush().expect("the launcher's requests sent");
        session_loop.dispatched(session, now_us().expect("the clock"));
        let guard = connection
            .prepare_read()
            .expect("the launcher's events all taken");
        let mut socket = [PollFd::new(&connection, PollFlags::IN)];
        let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
        let answered = poll(&mut socket, Some(&left)).expect("the launcher's socket waited for");
        assert!(answered > 0, "the launcher's token never came");
        guard.read().expect("the session's answers read");
        queue
            .dispatch_pending(&mut launcher)
            .expect("the session's answers taken");
        if let Some(token) = launcher.token.take() {
            break token;
        }
    };
    let _launcher = thread::spawn(move || while queue.blocking_dispatch(&mut launcher).is_ok() {});
    token
}

impl Dispatch<WlRegistry, ()> for Stub {
    fn event(
        _state: &mut Self,
        registry: &WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _connection: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name, interface, ..
        } = event
            && interface == "xdg_activation_v1"
        {
            let activation: XdgActivationV1 = registry.bind(name, 1, handle, ());
            activation.get_activation_token(handle, ()).commit();
        }
    }
}

wayland_client::delegate_noop!(Stub: XdgActivationV1);

impl Dispatch<XdgActivationTokenV1, ()> for Stub {
    fn event(
        state: &mut Self,
        _token: &XdgActivationTokenV1,
        event: xdg_activation_token_v1::Event,
        _data: &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        let xdg_activation_token_v1::Event::Done { token } = event;
        state.token = Some(String::from(token));
    }
}
