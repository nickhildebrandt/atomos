// SPDX-License-Identifier: GPL-3.0-or-later

//! The component's end of `atomos_desktop_shell_v1`, the compositor's private
//! protocol (`crates/atomos-wayland-protocols/protocols/atomos-desktop-shell-v1.xml`,
//! its code generated and checked in), on a connection of its own to the
//! compositor's socket, which `WAYLAND_DISPLAY` names as it does GTK's
//! ([`connected`]). The compositor grants the connection its role by the
//! unit the process runs in -- the component's own, started with the
//! session by the system's service manager (decision D-20261222-2030) --
//! and to no other process.
//!
//! The socket is watched on GLib's main loop: what arrived is read and
//! dispatched there, each event held by the engine's
//! [`Client`] until its group's
//! `done`, and only then handed to the component, the desktop whole with
//! what changed (the protocol: "a component applies a group only at its
//! done"). The global is bound when the registry names it, without a
//! roundtrip that would block the main loop (R12.4); the registry's first
//! answer is complete once the compositor answers the `wl_display.sync`
//! asked after it, and a registry that named no `atomos_desktop_shell_v1` by then
//! is a compositor that granted the process no role.
//!
//! The overview's component draws each window's caption -- its
//! application's icon and its title -- into two surfaces of this
//! connection's (`wl_compositor`, a picture of `wl_shm` each, at the size a
//! `wp_viewport` gives it) and hands them over by `set_caption`: the
//! compositor draws them with the window, at every frame of its motion.
//!
//! A connection the compositor ended, a read that failed, a group that
//! broke the protocol or a role not granted ends the component: its unit
//! starts it again (rules R22.38), and a component that went on would show
//! a desktop that is no longer so.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use atomos_journal::message::shell::{SHELL_CAPTION_NOT_HANDED, SHELL_REQUEST_NOT_SENT};
use atomos_journal::{Journal, Priority};
use atomos_shell_model::desktop::{Area, Changes, Client, Desktop, Event};
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1::{
    self, AtomosDesktopShellV1,
};
use atomos_wayland_protocols::viewporter::client::wp_viewport::WpViewport;
use atomos_wayland_protocols::viewporter::client::wp_viewporter::WpViewporter;
use atomos_wayland_protocols::{InteriorNul, WireString};
use wayland_client::backend::{ReadEventsGuard, WaylandError};
use wayland_client::protocol::wl_buffer::{self, WlBuffer};
use wayland_client::protocol::wl_callback::{self, WlCallback};
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::protocol::wl_shm::{self, WlShm};
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, EventQueue, Proxy as _, QueueHandle, delegate_noop};

/// The variable the compositor's socket is named in, as libwayland reads
/// it: an absolute path, or a name in [`RUNTIME`].
pub const DISPLAY: &str = "WAYLAND_DISPLAY";

/// The variable of the directory a [`DISPLAY`] that is a name is in.
pub const RUNTIME: &str = "XDG_RUNTIME_DIR";

/// The protocol's version the component speaks.
const VERSION: u32 = 1;

/// The version of `wl_compositor` bound: 4, the first with
/// `wl_surface.damage_buffer`.
const COMPOSITOR_VERSION: u32 = 4;

/// Why the socket could not be reached or spoken on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No socket is named: [`DISPLAY`] unset or empty.
    #[error("{DISPLAY} names no socket of the compositor's")]
    Unnamed,
    /// A name of a socket without the directory it is in.
    #[error("{DISPLAY}={0:?} is a name in {RUNTIME}, which is unset or no absolute path")]
    NoRuntime(String),
    /// The compositor's socket could not be connected to.
    #[error("the compositor's socket {0} could not be connected to")]
    Reached(String, #[source] std::io::Error),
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
    /// The registry's first answer named no `atomos_desktop_shell_v1`: the
    /// compositor granted the process no role, as it grants one only to a
    /// component's own unit.
    #[error(
        "the compositor granted this process no role of the desktop shell's: it grants one to \
         a component's own unit alone"
    )]
    Ungranted,
}

/// The path of the compositor's socket, as libwayland finds it
/// (`wl_display_connect`): `display` where it is an absolute path, else
/// `display` in `runtime`.
///
/// # Errors
///
/// [`Error::Unnamed`] for no `display`, or an empty one;
/// [`Error::NoRuntime`] for a name with no absolute `runtime`.
pub fn socket_path(display: Option<&OsStr>, runtime: Option<&OsStr>) -> Result<PathBuf, Error> {
    let display = display
        .filter(|display| !display.is_empty())
        .map(Path::new)
        .ok_or(Error::Unnamed)?;
    if display.is_absolute() {
        return Ok(display.to_owned());
    }
    runtime
        .map(Path::new)
        .filter(|runtime| runtime.is_absolute())
        .map(|runtime| runtime.join(display))
        .ok_or_else(|| Error::NoRuntime(display.display().to_string()))
}

/// A connection of the process's own to the compositor's socket, as the
/// process's environment names it ([`socket_path`]).
///
/// # Errors
///
/// As [`socket_path`]'s, and [`Error::Reached`] where the socket cannot
/// be connected to.
pub fn connected() -> Result<UnixStream, Error> {
    let path = socket_path(
        std::env::var_os(DISPLAY).as_deref(),
        std::env::var_os(RUNTIME).as_deref(),
    )?;
    UnixStream::connect(&path).map_err(|error| Error::Reached(path.display().to_string(), error))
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
    /// The overview's free areas, the windows' and the workspace strip's,
    /// and its dock's, which the compositor moves.
    OverviewAreas(Area, Area, Area),
    /// The person waits for the window the close dialog is shown over.
    WaitForWindow(u32),
    /// The person ends the program of the window the close dialog is shown
    /// over.
    ForceQuitWindow(u32),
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
    shell: Option<AtomosDesktopShellV1>,
    compositor: Option<WlCompositor>,
    shm: Option<WlShm>,
    viewporter: Option<WpViewporter>,
    captions: BTreeMap<u32, [Shown; 2]>,
    changes: Changes,
    broken: Option<atomos_shell_model::desktop::Error>,
    /// Whether the registry's first answer is complete without the
    /// global: the role not granted.
    ungranted: bool,
    /// The overview's areas asked before the global was bound, told as it
    /// is: a state, not a command, which the component says only where it
    /// changes -- dropped, the compositor would not learn where the dock
    /// lies until its next layout, and a press held for the component's
    /// first picture, judged where the dock comes to rest, would reach no
    /// one (the desktop machine's first click, round 7, once the component
    /// laid itself out only after reading its apps).
    areas: Option<(Area, Area, Area)>,
}

/// Tells the compositor the overview's areas: the windows', the strip's
/// and the dock's.
fn tell_areas(shell: &AtomosDesktopShellV1, (windows, strip, dock): (Area, Area, Area)) {
    shell.set_overview_areas(
        windows.x,
        windows.y,
        windows.width,
        windows.height,
        strip.x,
        strip.y,
        strip.width,
        strip.height,
        dock.x,
        dock.y,
        dock.width,
        dock.height,
    );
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
        // Answered after every global the registry names first.
        let _synced = connection.display().sync(&queue.handle(), ());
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
                ungranted: false,
                areas: None,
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
            if let Request::OverviewAreas(windows, strip, dock) = request {
                heard.areas = Some((*windows, *strip, *dock));
            }
            return;
        };
        match request {
            Request::SetOverview(shown) => shell.set_overview(u32::from(*shown)),
            Request::ActivateApplication(app_id) => match WireString::new(app_id) {
                Ok(app_id) => shell.activate_application(app_id),
                Err(error) => dropped(app_id, error, &mut atomos_journal::Process),
            },
            Request::ActivateWindow(window) => shell.activate_window(*window),
            Request::CloseWindow(window) => shell.close_window(*window),
            Request::SwitchWorkspace(index) => shell.switch_workspace(*index),
            Request::MoveWindowToWorkspace(window, index) => {
                shell.move_window_to_workspace(*window, *index);
            }
            Request::OverviewAreas(windows, strip, dock) => {
                tell_areas(&shell, (*windows, *strip, *dock));
            }
            Request::WaitForWindow(window) => shell.wait_for_window(*window),
            Request::ForceQuitWindow(window) => shell.force_quit_window(*window),
            Request::Caption {
                window,
                icon,
                title,
            } => {
                let queue = self.inner.queue.borrow().handle();
                if let Err(error) =
                    heard.caption(&shell, &queue, *window, [icon.as_ref(), title.as_ref()])
                {
                    atomos_journal::say(
                        Priority::Warning,
                        &SHELL_CAPTION_NOT_HANDED,
                        format_args!(
                            "the caption of window {window} could not be handed to the compositor: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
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
        shell: &AtomosDesktopShellV1,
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
        atomos_syscall::fs::MemfdFlags::empty(),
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
        if heard.ungranted {
            return Err(Error::Ungranted);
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
            } if interface == AtomosDesktopShellV1::interface().name && state.shell.is_none() => {
                let shell =
                    registry.bind::<AtomosDesktopShellV1, (), Self>(name, VERSION, queue, ());
                if let Some(areas) = state.areas.take() {
                    tell_areas(&shell, areas);
                }
                state.shell = Some(shell);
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

impl Dispatch<WlCallback, ()> for Heard {
    fn event(
        state: &mut Self,
        _callback: &WlCallback,
        // `done`, the callback's one event: the sync asked after the
        // registry is answered, and every global it named first was heard.
        _event: wl_callback::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.ungranted = state.shell.is_none();
    }
}

impl Dispatch<AtomosDesktopShellV1, ()> for Heard {
    fn event(
        state: &mut Self,
        _shell: &AtomosDesktopShellV1,
        event: atomos_desktop_shell_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        let heard = match event {
            atomos_desktop_shell_v1::Event::Window {
                window,
                app_id,
                title,
                workspace,
                attention,
                program,
            } => Event::Window {
                window,
                app_id: String::from(app_id),
                title: String::from(title),
                workspace,
                attention,
                program,
            },
            atomos_desktop_shell_v1::Event::WindowClosed { window } => {
                Event::WindowClosed { window }
            }
            atomos_desktop_shell_v1::Event::Focus { window } => Event::Focus { window },
            atomos_desktop_shell_v1::Event::Overview { shown, progress } => Event::Overview {
                shown,
                progress: in_256ths(progress),
            },
            atomos_desktop_shell_v1::Event::Workspaces {
                count,
                active,
                position,
            } => Event::Workspaces {
                count,
                active,
                position: in_256ths(position),
            },
            atomos_desktop_shell_v1::Event::Switcher { windows, chosen } => {
                Event::Switcher { windows, chosen }
            }
            atomos_desktop_shell_v1::Event::CloseDialog { window } => Event::CloseDialog { window },
            atomos_desktop_shell_v1::Event::Captions { windows } => Event::Captions { windows },
            atomos_desktop_shell_v1::Event::Done => {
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

/// Says to `journal` that the request to activate the application `app_id`
/// is dropped, the wire refusing its identifier with `error`.
fn dropped(app_id: &str, error: InteriorNul, journal: &mut dyn Journal) {
    journal.say(
        Priority::Warning,
        &SHELL_REQUEST_NOT_SENT,
        format_args!(
            "the application {app_id:?} is not asked to be activated: {}",
            atomos_desktop_kit::journal::said(&error)
        ),
    );
}

/// A fixed-point number as the wire carried it, in 256ths: exact, as the
/// protocol's code reads it as its 32-bit integer over 256.
fn in_256ths(value: f64) -> i32 {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a number the wire carried in 32 bits as 256ths, given back"
    )]
    let raw = (value * 256.0).round() as i32;
    raw
}

/// Two groups' changes as one.
const fn merged(one: Changes, other: Changes) -> Changes {
    Changes {
        windows: one.windows || other.windows,
        workspaces: one.workspaces || other.workspaces,
        position: one.position || other.position,
        focus: one.focus || other.focus,
        overview: one.overview || other.overview,
        progress: one.progress || other.progress,
        switcher: one.switcher || other.switcher,
        close_dialog: one.close_dialog || other.close_dialog,
        captions: one.captions || other.captions,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use atomos_journal::message::shell::SHELL_REQUEST_NOT_SENT;
    use atomos_journal::{Priority, Recording};
    use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1::{
        AtomosDesktopShellV1, Request,
    };
    use atomos_wayland_protocols::{InteriorNul, WireString};
    use wayland_client::backend::WaylandError;
    use wayland_client::{Connection, Proxy as _};

    use super::{Error, Picture, dropped, in_256ths, settled};

    #[test]
    fn a_fixed_point_number_is_given_back_in_256ths_exactly() {
        // As the wire carries it: its 32-bit integer over 256.
        for raw in [0, 1, 128, 384, -256, i32::MAX, i32::MIN] {
            assert_eq!(in_256ths(f64::from(raw) / 256.0), raw);
        }
    }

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
        let mut journal = Recording::default();
        dropped(app_id, error, &mut journal);
        assert_eq!(journal.said(), ["shell-request-not-sent"]);
        let said = &journal.of(&SHELL_REQUEST_NOT_SENT)[0];
        assert_eq!(said.priority, Priority::Warning);
        // The identifier, as the journal can carry it, and where the wire
        // refused it.
        assert!(
            said.text.contains("\"test.atomos\\0Files\"") && said.text.contains("byte 11"),
            "{}",
            said.text
        );
    }

    #[test]
    fn an_object_not_bound_sends_nothing() {
        let (ours, _theirs) =
            UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let connection = Connection::from_socket(ours)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let inert = AtomosDesktopShellV1::inert(connection.backend().downgrade());
        assert!(
            inert
                .send_request(Request::SetOverview { shown: 1 })
                .is_err()
        );
    }
}
