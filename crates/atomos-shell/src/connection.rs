// SPDX-License-Identifier: GPL-3.0-or-later

//! The component's end of `atomos_shell_v1`, the compositor's private
//! protocol (`crates/atomos-wayland-protocols/protocols/atomos-shell-v1.xml`,
//! its code generated and checked in), on the socket the compositor
//! connected for it and handed on at descriptor 3, the first after the
//! standard streams, which `ATOMOS_SHELL_SOCKET=3` says.
//!
//! The socket is watched on GLib's main loop: what arrives is read and
//! dispatched there, each event held by the engine's
//! [`Client`] until its group's
//! `done`, and only then handed to the component, the desktop whole with
//! what changed (the protocol: "a component applies a group only at its
//! done"). The global is bound when the registry names it, without a
//! roundtrip that would block the main loop (R12.4).
//!
//! A connection the compositor ended, a read that failed or a group that
//! broke the protocol ends the component: the compositor starts it again
//! (rules R22.38), and a component that went on would show a desktop that is
//! no longer so.

use std::cell::RefCell;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::rc::Rc;

use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use atomos_shell_model::desktop::{Area, Changes, Client, Desktop, Event};
use atomos_wayland_protocols::atomos_shell::client::atomos_shell_v1::{self, AtomosShellV1};
use atomos_wayland_protocols::{InteriorNul, WireString};
use wayland_client::backend::{ReadEventsGuard, WaylandError};
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy as _, QueueHandle};

/// The variable the compositor names the socket's number in.
pub const VARIABLE: &str = "ATOMOS_SHELL_SOCKET";

/// The one number the variable may name: where `atomos-syscall`'s
/// `take_inherited` takes the first descriptor a process inherited, and
/// where the compositor places the socket.
pub const NUMBER: &str = "3";

/// The protocol's version the component speaks.
const VERSION: u32 = 1;

/// Why the socket could not be taken or spoken on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The variable named another number than [`NUMBER`], or none.
    #[error("{VARIABLE}={value:?} names no descriptor the compositor hands on: it is {NUMBER}")]
    Number {
        /// What it said.
        value: String,
    },
    /// The descriptor could not be taken.
    #[error("the descriptor {NUMBER} could not be taken")]
    Taken(#[source] std::io::Error),
    /// The descriptor is no socket of the Unix domain.
    #[error("the descriptor {NUMBER} is no Unix socket")]
    Socket,
    /// The socket could not be made a connection.
    #[error("the compositor's socket could not be connected")]
    Connect(#[source] wayland_client::ConnectError),
    /// The connection could not be made or went wrong.
    #[error("the compositor's connection failed")]
    Connection(#[source] wayland_client::backend::WaylandError),
    /// The compositor ended the connection, or broke the protocol.
    #[error("the compositor's connection ended")]
    Ended(#[source] wayland_client::DispatchError),
    /// A group of events broke the protocol's bounds.
    #[error("the compositor broke the protocol")]
    Broken(#[source] atomos_shell_model::desktop::Error),
}

/// The socket the variable's `value` names, taken by `take_inherited`:
/// the descriptor becomes this process's, closed on `exec` so that no app
/// it launches inherits it, and is checked to be a Unix socket. Called
/// once, before GTK opens anything.
///
/// # Errors
///
/// [`Error::Number`], [`Error::Taken`] or [`Error::Socket`].
pub fn taken(value: &str) -> Result<UnixStream, Error> {
    if value != NUMBER {
        return Err(Error::Number {
            value: value.to_owned(),
        });
    }
    let descriptors =
        atomos_syscall::io::take_inherited(1).map_err(|errno| Error::Taken(errno.into()))?;
    socket(descriptors)
}

/// The one descriptor taken, where it is a socket of the Unix domain.
///
/// # Errors
///
/// [`Error::Socket`] for any other descriptor, or for none or more.
pub fn socket(descriptors: Vec<OwnedFd>) -> Result<UnixStream, Error> {
    match <[OwnedFd; 1]>::try_from(descriptors) {
        Ok([descriptor])
            if atomos_syscall::net::sockopt::socket_domain(&descriptor)
                .is_ok_and(|family| family == atomos_syscall::net::AddressFamily::UNIX) =>
        {
            Ok(UnixStream::from(descriptor))
        }
        _ => Err(Error::Socket),
    }
}

/// What the component asks of the compositor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Open the overview where `true`, leave it where `false`.
    SetOverview(bool),
    /// Bring the most recent window of the app to the front.
    ActivateApplication(String),
    /// Bring the window to the front.
    ActivateWindow(u32),
    /// Ask the window to close.
    CloseWindow(u32),
    /// Show the workspace of the index.
    SwitchWorkspace(u32),
    /// Move the window to the workspace of the index.
    MoveWindowToWorkspace(u32, u32),
    /// The overview's free areas: the windows' and the workspace strip's.
    OverviewAreas(Area, Area),
    /// The person waits for the window the close dialog is shown over.
    WaitForWindow(u32),
    /// The person ends the program of the window the close dialog is shown
    /// over.
    ForceQuitWindow(u32),
}

/// What the component is told: the desktop after a group, and what the
/// group changed.
pub type Told = Box<dyn Fn(&Desktop, Changes)>;

/// What ends the component: why its connection ended.
pub type Lost = Box<dyn Fn(&Error)>;

/// The client's state during a dispatch: the engine's client, the global
/// once bound, and what the groups dispatched changed.
struct Heard {
    client: Client,
    shell: Option<AtomosShellV1>,
    changes: Changes,
    broken: Option<atomos_shell_model::desktop::Error>,
}

/// One connection to the compositor.
pub struct Shell {
    inner: Rc<Inner>,
}

struct Inner {
    connection: Connection,
    queue: RefCell<EventQueue<Heard>>,
    heard: RefCell<Heard>,
    told: Told,
    lost: Lost,
    source: RefCell<Option<glib::SourceId>>,
}

impl std::fmt::Debug for Shell {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Shell").finish_non_exhaustive()
    }
}

impl Shell {
    /// The protocol on `socket`, its events watched on the main loop: each
    /// group's result goes to `told`, an ended connection to `lost`, once.
    ///
    /// # Errors
    ///
    /// [`Error::Connection`] where the registry could not be asked.
    pub fn connect(socket: UnixStream, told: Told, lost: Lost) -> Result<Self, Error> {
        let connection = Connection::from_socket(socket).map_err(Error::Connect)?;
        let queue = connection.new_event_queue();
        let _registry = connection.display().get_registry(&queue.handle(), ());
        connection.flush().map_err(Error::Connection)?;
        let inner = Rc::new(Inner {
            connection,
            queue: RefCell::new(queue),
            heard: RefCell::new(Heard {
                client: Client::new(),
                shell: None,
                changes: Changes::default(),
                broken: None,
            }),
            told,
            lost,
            source: RefCell::new(None),
        });
        let descriptor = inner.connection.backend().poll_fd().as_raw_fd();
        let weak = Rc::downgrade(&inner);
        let source = glib_unix::unix_fd_add_local(
            descriptor,
            // A connection the compositor closed is readable too: the read
            // finds its end. poll(2) reports a hangup and an error whatever
            // is asked, and GLib passes them on.
            glib::IOCondition::IN,
            move |_, _| {
                weak.upgrade()
                    .map_or(glib::ControlFlow::Break, |inner| inner.readable())
            },
        );
        inner.source.replace(Some(source));
        Ok(Self { inner })
    }

    /// Asks the compositor `request`; where the global is not bound yet, or
    /// the connection is gone, the request is dropped, as a window gone
    /// while it travelled would be. An application's identifier the wire
    /// cannot carry, one holding a NUL, makes no request: it is said to the
    /// journal and dropped.
    pub fn request(&self, request: &Request) {
        let heard = self.inner.heard.borrow();
        let Some(shell) = heard.shell.as_ref() else {
            return;
        };
        match request {
            Request::SetOverview(shown) => shell.set_overview(u32::from(*shown)),
            Request::ActivateApplication(app_id) => match WireString::new(app_id) {
                Ok(app_id) => shell.activate_application(app_id),
                Err(error) => journal::say(Priority::Warning, &dropped(app_id, error)),
            },
            Request::ActivateWindow(window) => shell.activate_window(*window),
            Request::CloseWindow(window) => shell.close_window(*window),
            Request::SwitchWorkspace(index) => shell.switch_workspace(*index),
            Request::MoveWindowToWorkspace(window, index) => {
                shell.move_window_to_workspace(*window, *index);
            }
            Request::OverviewAreas(windows, strip) => shell.set_overview_areas(
                windows.x,
                windows.y,
                windows.width,
                windows.height,
                strip.x,
                strip.y,
                strip.width,
                strip.height,
            ),
            Request::WaitForWindow(window) => shell.wait_for_window(*window),
            Request::ForceQuitWindow(window) => shell.force_quit_window(*window),
        }
        // A failed flush is the connection's end, which the watch hears.
        let _ = self.inner.connection.flush();
    }

    /// The desktop as the last group left it.
    #[must_use]
    pub fn desktop(&self) -> Desktop {
        self.inner.heard.borrow().client.desktop().clone()
    }

    /// Whether the global is bound.
    #[must_use]
    pub fn is_bound(&self) -> bool {
        self.inner.heard.borrow().shell.is_some()
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        self.inner.stop();
        if let Some(shell) = self.inner.heard.borrow_mut().shell.take() {
            shell.destroy();
            let _ = self.inner.connection.flush();
        }
    }
}

/// What a read or a flush answered, where it would have blocked taken as
/// nothing yet: a message that arrived in part -- a large group split by
/// the socket -- is read whole once the rest comes, and what could not be
/// sent yet is sent with the next flush. Any other failure ends the
/// connection.
fn settled<T>(answered: Result<T, WaylandError>) -> Result<(), Error> {
    match answered {
        Ok(_) => Ok(()),
        Err(WaylandError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(Error::Connection(error)),
    }
}

impl Inner {
    /// Reads and dispatches what arrived; tells the groups' result, or ends.
    fn readable(&self) -> glib::ControlFlow {
        match self.dispatched() {
            Ok(()) => {
                let changes = std::mem::take(&mut self.heard.borrow_mut().changes);
                if changes.any() {
                    let desktop = self.heard.borrow().client.desktop().clone();
                    (self.told)(&desktop, changes);
                }
                glib::ControlFlow::Continue
            }
            Err(error) => {
                self.source.replace(None);
                (self.lost)(&error);
                glib::ControlFlow::Break
            }
        }
    }

    /// What arrived, read and dispatched.
    fn dispatched(&self) -> Result<(), Error> {
        let mut queue = self.queue.borrow_mut();
        // The pure-Rust backend prepares a read whenever it is asked: only
        // libwayland's, which this program does not link, refuses one while
        // another thread's events wait in its inner queue.
        settled(queue.prepare_read().map(ReadEventsGuard::read).transpose())?;
        let mut heard = self.heard.borrow_mut();
        queue.dispatch_pending(&mut heard).map_err(Error::Ended)?;
        if let Some(broken) = heard.broken.take() {
            return Err(Error::Broken(broken));
        }
        // The global's binding goes out at once.
        settled(self.connection.flush())
    }

    /// Stops watching the socket.
    fn stop(&self) {
        if let Some(source) = self.source.take()
            && let Some(source) = glib::MainContext::default().find_source_by_id(&source)
        {
            source.destroy();
        }
    }
}

impl Dispatch<WlRegistry, ()> for Heard {
    fn event(
        state: &mut Self,
        registry: &WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _connection: &Connection,
        queue: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name, interface, ..
        } = event
            && interface == AtomosShellV1::interface().name
            && state.shell.is_none()
        {
            state.shell = Some(registry.bind::<AtomosShellV1, (), Self>(name, VERSION, queue, ()));
        }
    }
}

impl Dispatch<AtomosShellV1, ()> for Heard {
    fn event(
        state: &mut Self,
        _shell: &AtomosShellV1,
        event: atomos_shell_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        let heard = match event {
            atomos_shell_v1::Event::Window {
                window,
                app_id,
                title,
                workspace,
            } => Event::Window {
                window,
                app_id: String::from(app_id),
                title: String::from(title),
                workspace,
            },
            atomos_shell_v1::Event::WindowClosed { window } => Event::WindowClosed { window },
            atomos_shell_v1::Event::Focus { window } => Event::Focus { window },
            atomos_shell_v1::Event::Overview { shown } => Event::Overview { shown },
            atomos_shell_v1::Event::Workspaces { count, active } => {
                Event::Workspaces { count, active }
            }
            atomos_shell_v1::Event::Slot {
                window,
                x,
                y,
                width,
                height,
            } => Event::Slot {
                window,
                area: Area {
                    x,
                    y,
                    width,
                    height,
                },
            },
            atomos_shell_v1::Event::Switcher { windows, chosen } => {
                Event::Switcher { windows, chosen }
            }
            atomos_shell_v1::Event::CloseDialog { window } => Event::CloseDialog { window },
            atomos_shell_v1::Event::Done => {
                let changes = state.client.done();
                state.changes = merged(state.changes, changes);
                return;
            }
        };
        if let Err(broken) = state.client.receive(heard) {
            state.broken.get_or_insert(broken);
        }
    }
}

/// The journal's line that says the request to activate the application
/// `app_id` is dropped, the wire refusing its identifier with `error`.
fn dropped(app_id: &str, error: InteriorNul) -> String {
    journal::failure(
        &format!("the application {app_id:?} is not asked to be activated"),
        &error,
    )
}

/// Two groups' changes as one.
const fn merged(one: Changes, other: Changes) -> Changes {
    Changes {
        windows: one.windows || other.windows,
        slots: one.slots || other.slots,
        workspaces: one.workspaces || other.workspaces,
        focus: one.focus || other.focus,
        overview: one.overview || other.overview,
        switcher: one.switcher || other.switcher,
        close_dialog: one.close_dialog || other.close_dialog,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use atomos_wayland_protocols::atomos_shell::client::atomos_shell_v1::{AtomosShellV1, Request};
    use atomos_wayland_protocols::{InteriorNul, WireString};
    use wayland_client::backend::WaylandError;
    use wayland_client::{Connection, Proxy as _};

    use super::{Error, dropped, settled};

    #[test]
    fn a_read_that_would_block_waits_and_any_other_failure_ends() {
        assert!(settled(Ok(7)).is_ok());
        let would_block = std::io::Error::from(std::io::ErrorKind::WouldBlock);
        assert!(settled::<usize>(Err(WaylandError::Io(would_block))).is_ok());
        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert!(matches!(
            settled::<usize>(Err(WaylandError::Io(reset))),
            Err(Error::Connection(_))
        ));
    }

    #[test]
    fn an_application_whose_identifier_holds_a_nul_is_said_with_why() {
        // Partition: an identifier holding a NUL, which no Wayland string
        // carries. Oracle: the wire's grammar, which ends a string at its
        // first NUL -- the request is dropped, and the journal told why.
        let app_id = "test.atomos\0Files";
        let refused = WireString::new(app_id);
        assert_eq!(refused, Err(InteriorNul { at: 11 }));
        let error = refused.expect_err("a NUL refused");
        assert_eq!(
            dropped(app_id, error),
            "the application \"test.atomos\\0Files\" is not asked to be activated: \
             the text holds a NUL at byte 11, which no Wayland string can carry"
        );
    }

    #[test]
    fn an_object_not_bound_sends_nothing() {
        let (ours, _theirs) =
            UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let connection = Connection::from_socket(ours)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let inert = AtomosShellV1::inert(connection.backend().downgrade());
        assert!(
            inert
                .send_request(Request::SetOverview { shown: 1 })
                .is_err()
        );
    }
}
