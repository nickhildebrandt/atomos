// SPDX-License-Identifier: GPL-3.0-or-later

//! A headless session and a Wayland client of it in one thread: the client
//! speaks the protocol through `wayland-client`, the session runs its
//! frames on the real clock, and the screen is read back.

use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

use atomos_compositor::headless::Headless;
use atomos_compositor::session::Session;
use atomos_compositor::time::now_us;
use atomos_testkit::timeout::Timeout;
use wayland_client::protocol::{
    wl_buffer, wl_callback, wl_compositor, wl_output, wl_registry, wl_shm, wl_shm_pool,
    wl_subcompositor, wl_subsurface, wl_surface,
};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle, delegate_noop};
use wayland_protocols::xdg::shell::client::{
    xdg_popup, xdg_positioner, xdg_surface, xdg_toplevel, xdg_wm_base,
};

/// The screen's size in the tests.
pub(crate) const WIDTH: u32 = 320;
/// The screen's height in the tests.
pub(crate) const HEIGHT: u32 = 240;

/// The longest a test waits for anything: the session, in the test's own
/// thread, answers.
const PATIENCE: Duration = Timeout::Answer.duration();

/// An empty memfd, as a client makes a pool's file: the only kind of file
/// the compositor takes as a pool.
fn memory() -> std::fs::File {
    std::fs::File::from(
        rustix::fs::memfd_create("atomos-compositor-test", rustix::fs::MemfdFlags::CLOEXEC)
            .expect("a memfd"),
    )
}

/// What the client has been told.
#[derive(Debug, Default)]
pub(crate) struct Told {
    /// The globals' names and interfaces.
    pub(crate) globals: Vec<(u32, String, u32)>,
    /// The last `xdg_surface` configure's serial, not yet acknowledged.
    pub(crate) configure: Option<u32>,
    /// The toplevel configures: size and states.
    pub(crate) toplevel: Vec<(i32, i32, Vec<u8>)>,
    /// The bounds the toplevel was told.
    pub(crate) bounds: Option<(i32, i32)>,
    /// Frame callbacks answered: their times.
    pub(crate) done: Vec<u32>,
    /// Buffers released.
    pub(crate) released: usize,
    /// The output's mode.
    pub(crate) mode: Option<(i32, i32, i32)>,
    /// Popups dismissed.
    pub(crate) popups_done: usize,
    /// Whether the connection was ended by a protocol error.
    pub(crate) ended: bool,
}

/// A session with one client.
pub(crate) struct World {
    /// The session.
    pub(crate) session: Session<Headless>,
    /// The client's connection.
    pub(crate) connection: Connection,
    /// Its event queue.
    pub(crate) queue: EventQueue<Told>,
    /// What it was told.
    pub(crate) told: Told,
}

/// A window of the client: its surface, roles and buffer.
pub(crate) struct Window {
    /// The surface.
    pub(crate) surface: wl_surface::WlSurface,
    /// Its `xdg_surface`.
    pub(crate) xdg_surface: xdg_surface::XdgSurface,
    /// Its toplevel.
    pub(crate) toplevel: xdg_toplevel::XdgToplevel,
}

impl World {
    /// A headless session of the tests' size at `refresh_millihertz`, and a
    /// client connected to it that has bound every global.
    pub(crate) fn new(refresh_millihertz: u32) -> Self {
        Self::sized(WIDTH, HEIGHT, refresh_millihertz)
    }

    /// A headless session of `width` x `height` at `refresh_millihertz`,
    /// and a client as [`World::new`] makes it.
    pub(crate) fn sized(width: u32, height: u32, refresh_millihertz: u32) -> Self {
        let screen = Headless::new(
            atomos_graphics::Size { width, height },
            refresh_millihertz,
            now_us(),
        )
        .expect("a headless screen");
        let mut session = Session::new(screen, "HEADLESS-1").expect("a session");
        let (client, server) = UnixStream::pair().expect("a socket pair");
        session.insert_client(server).expect("the client served");
        let connection = Connection::from_socket(client).expect("a connection");
        let queue = connection.new_event_queue();
        let mut world = Self {
            session,
            connection,
            queue,
            told: Told::default(),
        };
        let handle = world.handle();
        let _registry = world.connection.display().get_registry(&handle, ());
        world.until(
            |told| told.mode.is_some(),
            "the globals and the output's mode",
        );
        world
    }

    /// The queue's handle.
    pub(crate) fn handle(&self) -> QueueHandle<Told> {
        self.queue.handle()
    }

    /// One exchange: the client's requests to the session, the session's
    /// work due now, its events back to the client.
    pub(crate) fn pump(&mut self) {
        if self.connection.flush().is_err() {
            // The compositor ended the client: the test asks why.
            self.told.ended = true;
        }
        self.session
            .dispatch_clients(now_us())
            .expect("the clients read");
        self.session.advance(now_us()).expect("the session's frame");
        if let Some(guard) = self.connection.prepare_read() {
            // Nothing to read is not an error here.
            let _read = guard.read();
        }
        if self.queue.dispatch_pending(&mut self.told).is_err() {
            // The compositor ended the client: the test asks why.
            self.told.ended = true;
        }
    }

    /// Pumps until `done` holds, sleeping until the session's next deadline
    /// between pumps; panics after the harness's patience, naming `what`.
    pub(crate) fn until(&mut self, done: impl Fn(&Told) -> bool, what: &str) {
        let start = Instant::now();
        loop {
            self.pump();
            if done(&self.told) {
                return;
            }
            assert!(start.elapsed() < PATIENCE, "waited in vain for {what}");
            let wait = self
                .session
                .deadline()
                .map_or(Duration::from_millis(2), |deadline| {
                    Duration::from_micros(u64::try_from(deadline - now_us()).unwrap_or(0))
                        .min(Duration::from_millis(2))
                });
            thread::sleep(wait);
        }
    }

    /// The bound global of `interface` at `version`.
    pub(crate) fn bind<I>(&self, interface: &str, version: u32) -> I
    where
        I: wayland_client::Proxy + 'static,
        Told: Dispatch<I, ()>,
    {
        let (name, _, _) = self
            .told
            .globals
            .iter()
            .find(|(_, held, _)| held == interface)
            .unwrap_or_else(|| panic!("no global {interface}"));
        self.registry()
            .bind::<I, (), Told>(*name, version, &self.handle(), ())
    }

    fn registry(&self) -> wl_registry::WlRegistry {
        self.connection.display().get_registry(&self.handle(), ())
    }

    /// A surface of no role, placed at `x`, `y` on `parent` as a subsurface
    /// of it, desynchronised so that its own commits apply.
    pub(crate) fn subsurface(
        &self,
        parent: &wl_surface::WlSurface,
        x: i32,
        y: i32,
    ) -> (wl_surface::WlSurface, wl_subsurface::WlSubsurface) {
        let compositor: wl_compositor::WlCompositor = self.bind("wl_compositor", 6);
        let subcompositor: wl_subcompositor::WlSubcompositor = self.bind("wl_subcompositor", 1);
        let handle = self.handle();
        let surface = compositor.create_surface(&handle, ());
        let subsurface = subcompositor.get_subsurface(&surface, parent, &handle, ());
        subsurface.set_position(x, y);
        subsurface.set_desync();
        (surface, subsurface)
    }

    /// A surface of no role.
    pub(crate) fn bare(&self) -> wl_surface::WlSurface {
        let compositor: wl_compositor::WlCompositor = self.bind("wl_compositor", 6);
        compositor.create_surface(&self.handle(), ())
    }

    /// A toplevel window, configured and acknowledged, without a buffer.
    pub(crate) fn window(&mut self) -> Window {
        let compositor: wl_compositor::WlCompositor = self.bind("wl_compositor", 6);
        let wm_base: xdg_wm_base::XdgWmBase = self.bind("xdg_wm_base", 6);
        let handle = self.handle();
        let surface = compositor.create_surface(&handle, ());
        let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
        let toplevel = xdg_surface.get_toplevel(&handle, ());
        surface.commit();
        self.until(|told| told.configure.is_some(), "the first configure");
        let serial = self.told.configure.take().expect("a serial");
        xdg_surface.ack_configure(serial);
        Window {
            surface,
            xdg_surface,
            toplevel,
        }
    }

    /// A shared-memory buffer of `width` x `height` pixels, every one
    /// `pixel` (ARGB8888, as `wl_shm` counts it).
    pub(crate) fn buffer(&self, width: i32, height: i32, pixel: u32) -> wl_buffer::WlBuffer {
        self.strided(width, height, width * 4, pixel)
    }

    /// A buffer as [`World::buffer`] makes it, its rows `stride` bytes
    /// apart, the bytes after each row's pixels of the same pixel.
    pub(crate) fn strided(
        &self,
        width: i32,
        height: i32,
        stride: i32,
        pixel: u32,
    ) -> wl_buffer::WlBuffer {
        let shm: wl_shm::WlShm = self.bind("wl_shm", 1);
        let length = stride * height;
        let mut file = memory();
        let bytes: Vec<u8> = pixel
            .to_le_bytes()
            .into_iter()
            .cycle()
            .take(usize::try_from(length).expect("a length"))
            .collect();
        file.write_all(&bytes).expect("the pixels written");
        let handle = self.handle();
        let pool = shm.create_pool(file.as_fd(), length, &handle, ());
        let buffer = pool.create_buffer(
            0,
            width,
            height,
            stride,
            wl_shm::Format::Argb8888,
            &handle,
            (),
        );
        pool.destroy();
        buffer
    }

    /// A buffer of `width` x `height` in a pool whose memfd the test
    /// holds, to shrink it under the buffer.
    pub(crate) fn shrinkable(
        &self,
        width: i32,
        height: i32,
    ) -> (wl_buffer::WlBuffer, std::fs::File) {
        let shm: wl_shm::WlShm = self.bind("wl_shm", 1);
        let stride = width * 4;
        let file = memory();
        file.set_len(u64::try_from(stride * height).expect("a length"))
            .expect("the pool's size");
        let handle = self.handle();
        let pool = shm.create_pool(file.as_fd(), stride * height, &handle, ());
        let buffer = pool.create_buffer(
            0,
            width,
            height,
            stride,
            wl_shm::Format::Xrgb8888,
            &handle,
            (),
        );
        pool.destroy();
        (buffer, file)
    }

    /// The screen's pixel at `x`, `y`, as RGBA.
    pub(crate) fn pixel(&mut self, x: u32, y: u32) -> [u8; 4] {
        let pixels = self.session.screen().read().expect("the screen read back");
        let at = usize::try_from((y * WIDTH + x) * 4).expect("an index");
        pixels[at..at + 4].try_into().expect("four bytes")
    }
}

impl Dispatch<wl_registry::WlRegistry, ()> for Told {
    fn event(
        told: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        (): &(),
        _connection: &Connection,
        handle: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            if interface == "wl_output"
                && !told.globals.iter().any(|(_, held, _)| *held == interface)
            {
                registry.bind::<wl_output::WlOutput, (), Self>(name, version, handle, ());
            }
            if !told.globals.iter().any(|(held, _, _)| *held == name) {
                told.globals.push((name, interface, version));
            }
        }
    }
}

impl Dispatch<wl_output::WlOutput, ()> for Told {
    fn event(
        told: &mut Self,
        _output: &wl_output::WlOutput,
        event: wl_output::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_output::Event::Mode {
            width,
            height,
            refresh,
            ..
        } = event
        {
            told.mode = Some((width, height, refresh));
        }
    }
}

impl Dispatch<xdg_wm_base::XdgWmBase, ()> for Told {
    fn event(
        _told: &mut Self,
        wm_base: &xdg_wm_base::XdgWmBase,
        event: xdg_wm_base::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let xdg_wm_base::Event::Ping { serial } = event {
            wm_base.pong(serial);
        }
    }
}

impl Dispatch<xdg_surface::XdgSurface, ()> for Told {
    fn event(
        told: &mut Self,
        _surface: &xdg_surface::XdgSurface,
        event: xdg_surface::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let xdg_surface::Event::Configure { serial } = event {
            told.configure = Some(serial);
        }
    }
}

impl Dispatch<xdg_toplevel::XdgToplevel, ()> for Told {
    fn event(
        told: &mut Self,
        _toplevel: &xdg_toplevel::XdgToplevel,
        event: xdg_toplevel::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        match event {
            xdg_toplevel::Event::Configure {
                width,
                height,
                states,
            } => told.toplevel.push((width, height, states)),
            xdg_toplevel::Event::ConfigureBounds { width, height } => {
                told.bounds = Some((width, height));
            }
            _ => {}
        }
    }
}

impl Dispatch<wl_callback::WlCallback, ()> for Told {
    fn event(
        told: &mut Self,
        _callback: &wl_callback::WlCallback,
        event: wl_callback::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { callback_data } = event {
            told.done.push(callback_data);
        }
    }
}

impl Dispatch<wl_buffer::WlBuffer, ()> for Told {
    fn event(
        told: &mut Self,
        _buffer: &wl_buffer::WlBuffer,
        event: wl_buffer::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if matches!(event, wl_buffer::Event::Release) {
            told.released += 1;
        }
    }
}

impl Dispatch<xdg_popup::XdgPopup, ()> for Told {
    fn event(
        told: &mut Self,
        _popup: &xdg_popup::XdgPopup,
        event: xdg_popup::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        if matches!(event, xdg_popup::Event::PopupDone) {
            told.popups_done += 1;
        }
    }
}

delegate_noop!(Told: ignore wl_compositor::WlCompositor);
delegate_noop!(Told: xdg_positioner::XdgPositioner);
delegate_noop!(Told: ignore wl_surface::WlSurface);
delegate_noop!(Told: ignore wl_shm::WlShm);
delegate_noop!(Told: ignore wl_shm_pool::WlShmPool);
delegate_noop!(Told: wl_subcompositor::WlSubcompositor);
delegate_noop!(Told: wl_subsurface::WlSubsurface);
