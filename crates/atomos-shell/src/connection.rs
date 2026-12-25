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
//! The overview's component draws each window's caption -- its
//! application's icon and its title -- into two surfaces of this
//! connection's (`wl_compositor`, a picture of `wl_shm` each, at the size a
//! `wp_viewport` gives it) and hands them over by `set_caption`: the
//! compositor draws them with the window, at every frame of its motion.
//!
//! A connection the compositor ended, a read that failed or a group that
//! broke the protocol ends the component: the compositor starts it again
//! (rules R22.38), and a component that went on would show a desktop that is
//! no longer so.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::rc::Rc;

use atomos_desktop_kit::journal;
use atomos_journal::Priority;
use atomos_shell_model::desktop::{Area, Changes, Client, Desktop, Event};
use atomos_wayland_protocols::atomos_shell::client::atomos_shell_v1::{self, AtomosShellV1};
use atomos_wayland_protocols::viewporter::client::wp_viewport::WpViewport;
use atomos_wayland_protocols::viewporter::client::wp_viewporter::WpViewporter;
use atomos_wayland_protocols::{InteriorNul, WireString};
use wayland_client::backend::{ReadEventsGuard, WaylandError};
use wayland_client::protocol::wl_buffer::{self, WlBuffer};
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::protocol::wl_shm::{self, WlShm};
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, EventQueue, Proxy as _, QueueHandle, delegate_noop};

/// The variable the compositor names the socket's number in.
pub const VARIABLE: &str = "ATOMOS_SHELL_SOCKET";

/// The one number the variable may name: where `atomos-syscall`'s
/// `take_inherited` takes the first descriptor a process inherited, and
/// where the compositor places the socket.
pub const NUMBER: &str = "3";

/// The protocol's version the component speaks.
const VERSION: u32 = 1;

/// The version of `wl_compositor` bound: 4, the first with
/// `wl_surface.damage_buffer`.
const COMPOSITOR_VERSION: u32 = 4;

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
    /// The window's caption from now on: its application's icon and its
    /// title, drawn; no title's picture for a window of no title, and no
    /// icon's where the renderer could not draw one.
    Caption {
        /// The window.
        window: u32,
        /// Its application's icon.
        icon: Option<Picture>,
        /// Its title.
        title: Option<Picture>,
    },
    /// The window's caption is no longer needed: the window is gone.
    CaptionGone(u32),
}

/// A picture the component drew for the compositor to show: `width` by
/// `height` pixels in `wl_shm`'s `argb8888` -- each pixel's blue, green,
/// red and alpha bytes, its colours premultiplied by its alpha, as Cairo
/// and GSK download them on a little-endian machine --, seen at `logical`'s
/// size in the output's logical pixels.
#[derive(Clone, PartialEq, Eq)]
pub struct Picture {
    /// Its width in pixels.
    pub width: i32,
    /// Its height in pixels.
    pub height: i32,
    /// Its size as it is seen: width and height in logical pixels.
    pub logical: (i32, i32),
    /// Its pixels, row by row, `width` times four bytes a row.
    pub pixels: Vec<u8>,
}

impl std::fmt::Debug for Picture {
    /// Its sizes alone: its pixels are many and say nothing in a line.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Picture")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("logical", &self.logical)
            .finish_non_exhaustive()
    }
}

/// A caption's surface: what it shows, and the viewport that gives it its
/// size.
struct Shown {
    surface: WlSurface,
    viewport: WpViewport,
}

impl Shown {
    fn destroy(&self) {
        self.viewport.destroy();
        self.surface.destroy();
    }
}

/// What the component is told: the desktop after a group, and what the
/// group changed.
pub type Told = Box<dyn Fn(&Desktop, Changes)>;

/// What ends the component: why its connection ended.
pub type Lost = Box<dyn Fn(&Error)>;

/// The client's state during a dispatch: the engine's client, the globals
/// once bound, the captions' surfaces by their windows, and what the
/// groups dispatched changed.
struct Heard {
    client: Client,
    shell: Option<AtomosShellV1>,
    compositor: Option<WlCompositor>,
    shm: Option<WlShm>,
    viewporter: Option<WpViewporter>,
    captions: BTreeMap<u32, [Shown; 2]>,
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
                compositor: None,
                shm: None,
                viewporter: None,
                captions: BTreeMap::new(),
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
        let mut heard = self.inner.heard.borrow_mut();
        let Some(shell) = heard.shell.clone() else {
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
            Request::Caption {
                window,
                icon,
                title,
            } => {
                let queue = self.inner.queue.borrow().handle();
                if let Err(error) =
                    heard.caption(&shell, &queue, *window, [icon.as_ref(), title.as_ref()])
                {
                    journal::failed(
                        Priority::Warning,
                        "a window's caption could not be handed to the compositor",
                        &error,
                    );
                }
            }
            Request::CaptionGone(window) => {
                if let Some(shown) = heard.captions.remove(window) {
                    shown.iter().for_each(Shown::destroy);
                }
            }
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

impl Heard {
    /// Shows `pictures` -- the icon, then the title -- in the surfaces of
    /// `window`'s caption, made and handed over by `set_caption` the first
    /// time; a surface of no picture shows nothing.
    ///
    /// # Errors
    ///
    /// Where the compositor offers none of the globals they need, or a
    /// picture's memory could not be made or written.
    fn caption(
        &mut self,
        shell: &AtomosShellV1,
        queue: &QueueHandle<Self>,
        window: u32,
        pictures: [Option<&Picture>; 2],
    ) -> Result<(), std::io::Error> {
        let (Some(compositor), Some(shm), Some(viewporter)) =
            (&self.compositor, &self.shm, &self.viewporter)
        else {
            return Err(std::io::Error::other(
                "the compositor offers no wl_compositor, wl_shm or wp_viewporter to show it with",
            ));
        };
        let made = !self.captions.contains_key(&window);
        let shown = self.captions.entry(window).or_insert_with(|| {
            [(), ()].map(|()| {
                let surface = compositor.create_surface(queue, ());
                let viewport = viewporter.get_viewport(&surface, queue, ());
                Shown { surface, viewport }
            })
        });
        // The surfaces are the window's caption as soon as they are made,
        // so that a picture that cannot be handed now leaves them
        // captioned for the next.
        if made {
            let [icon, title] = &shown;
            shell.set_caption(window, &icon.surface, &title.surface);
        }
        for (shown, picture) in shown.iter().zip(pictures) {
            match picture {
                Some(picture) => {
                    let buffer = buffer(shm, queue, picture)?;
                    shown.surface.attach(Some(&buffer), 0, 0);
                    shown
                        .surface
                        .damage_buffer(0, 0, picture.width, picture.height);
                    shown
                        .viewport
                        .set_destination(picture.logical.0, picture.logical.1);
                }
                None => shown.surface.attach(None, 0, 0),
            }
            shown.surface.commit();
        }
        Ok(())
    }
}

/// A buffer of `picture`, in a pool of its own, which goes at once: the
/// buffer holds the memory, and is destroyed once the compositor releases
/// it.
fn buffer(
    shm: &WlShm,
    queue: &QueueHandle<Heard>,
    picture: &Picture,
) -> Result<WlBuffer, std::io::Error> {
    let memory = atomos_syscall::fs::memfd_create(
        "atomos-shell-caption",
        atomos_syscall::fs::MemfdFlags::CLOEXEC,
    )
    .map_err(std::io::Error::from)?;
    let mut file = std::fs::File::from(memory);
    file.write_all(&picture.pixels)?;
    let size = i32::try_from(picture.pixels.len()).map_err(std::io::Error::other)?;
    let pool = shm.create_pool(file.as_fd(), size, queue, ());
    let buffer = pool.create_buffer(
        0,
        picture.width,
        picture.height,
        picture.width.saturating_mul(4),
        wl_shm::Format::Argb8888,
        queue,
        (),
    );
    pool.destroy();
    Ok(buffer)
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
        // Each global the shell speaks bound once; any other, and any
        // other event, is no concern of it.
        match event {
            wl_registry::Event::Global {
                name, interface, ..
            } if interface == AtomosShellV1::interface().name && state.shell.is_none() => {
                state.shell =
                    Some(registry.bind::<AtomosShellV1, (), Self>(name, VERSION, queue, ()));
            }
            wl_registry::Event::Global {
                name, interface, ..
            } if interface == WlCompositor::interface().name && state.compositor.is_none() => {
                state.compositor = Some(registry.bind(name, COMPOSITOR_VERSION, queue, ()));
            }
            wl_registry::Event::Global {
                name, interface, ..
            } if interface == WlShm::interface().name && state.shm.is_none() => {
                state.shm = Some(registry.bind(name, 1, queue, ()));
            }
            wl_registry::Event::Global {
                name, interface, ..
            } if interface == WpViewporter::interface().name && state.viewporter.is_none() => {
                state.viewporter = Some(registry.bind(name, 1, queue, ()));
            }
            _ => {}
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
            atomos_shell_v1::Event::Switcher { windows, chosen } => {
                Event::Switcher { windows, chosen }
            }
            atomos_shell_v1::Event::Captions { windows } => Event::Captions { windows },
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

/// A buffer released by the compositor is done with: its memory goes.
impl Dispatch<WlBuffer, ()> for Heard {
    /// A buffer's one event, at the version `wl_shm` hands it at,
    /// `release`: the compositor is done with it, and it is destroyed.
    fn event(
        _state: &mut Self,
        buffer: &WlBuffer,
        _event: wl_buffer::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        buffer.destroy();
    }
}

// The formats the compositor offers and the outputs a surface enters say
// nothing a caption needs: `argb8888` is every compositor's.
delegate_noop!(Heard: WlCompositor);
delegate_noop!(Heard: ignore WlShm);
delegate_noop!(Heard: WlShmPool);
delegate_noop!(Heard: ignore WlSurface);
delegate_noop!(Heard: WpViewporter);
delegate_noop!(Heard: WpViewport);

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
        workspaces: one.workspaces || other.workspaces,
        focus: one.focus || other.focus,
        overview: one.overview || other.overview,
        switcher: one.switcher || other.switcher,
        captions: one.captions || other.captions,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use atomos_wayland_protocols::atomos_shell::client::atomos_shell_v1::{AtomosShellV1, Request};
    use atomos_wayland_protocols::{InteriorNul, WireString};
    use wayland_client::backend::WaylandError;
    use wayland_client::{Connection, Proxy as _};

    use super::{Error, Picture, dropped, settled};

    #[test]
    fn a_picture_says_its_sizes_and_not_its_pixels() {
        let picture = Picture {
            width: 2,
            height: 2,
            logical: (1, 1),
            pixels: vec![0xff; 16],
        };
        assert_eq!(
            format!("{picture:?}"),
            "Picture { width: 2, height: 2, logical: (1, 1), .. }"
        );
    }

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
