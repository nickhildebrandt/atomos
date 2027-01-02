// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: a display serving the crate's
//! protocols on one end of a socket pair and a client on the other, pumped
//! in one thread -- the client's requests flushed, the server's dispatch and
//! flush, the client's read and dispatch -- a few rounds at a time, so that
//! a test is deterministic. Each topic is a file of its own (§5d rule 30).

#![expect(
    dead_code,
    reason = "every test binary compiles all of this and none uses all of it"
)]

pub(crate) mod client;
pub(crate) mod history;
pub(crate) mod lock;
pub(crate) mod server;
pub(crate) mod table;
pub(crate) mod transfer;
pub(crate) mod typist;

use std::fs::File;
use std::os::fd::{AsFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Weak};
use std::time::Duration;

use atomos_event_loop::EventLoop;
use atomos_syscall::fs::{MemfdFlags, SealFlags};
use atomos_wayland::access::{Access, ClientAccess};
use atomos_wayland::clients::{Clients, Dropped};
use atomos_wayland::compositor;
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_buffer_params_v1;
use atomos_wayland_protocols::linux_dmabuf::client::zwp_linux_dmabuf_v1::ZwpLinuxDmabufV1;
use atomos_wayland_protocols::xdg_shell::client::xdg_popup::XdgPopup;
use atomos_wayland_protocols::xdg_shell::client::xdg_positioner::XdgPositioner;
use atomos_wayland_protocols::xdg_shell::client::xdg_surface::XdgSurface;
use atomos_wayland_protocols::xdg_shell::client::xdg_toplevel::XdgToplevel;
use atomos_wayland_protocols::xdg_shell::client::xdg_wm_base::XdgWmBase;
use atomos_wayland_server::{Client, ClientId, Display, DisplayHandle, Resource};
use wayland_client::backend::ObjectId;
use wayland_client::backend::protocol::{Argument, Message, ProtocolError};
use wayland_client::protocol::wl_buffer::WlBuffer;
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_keyboard::WlKeyboard;
use wayland_client::protocol::wl_pointer::WlPointer;
use wayland_client::protocol::wl_region::WlRegion;
use wayland_client::protocol::wl_registry::WlRegistry;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_shm::{self, WlShm};
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::protocol::wl_subcompositor::WlSubcompositor;
use wayland_client::protocol::wl_subsurface::WlSubsurface;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle};

use client::{Event, Heard};
use server::{Kept, Served, Server};

/// `text` as a message sends it: a test's text, which holds no NUL.
pub(crate) fn wire(text: &str) -> WireString {
    WireString::new(text).expect("no NUL")
}

/// Rounds of the pump: enough for a request, its answer, and a request made
/// in answer to that.
const ROUNDS: usize = 4;

/// Rounds of the pump at most: past [`ROUNDS`], the pump goes on while the
/// display names a client ready -- one dispatch reads a client once
/// ([`atomos_wayland_server::bounds::READS`]), so a burst of requests or of
/// descriptors, which the kernel hands one sending at a time, takes a
/// round a read.
const MOST_ROUNDS: usize = 1024;

/// A display and one client of it.
pub(crate) struct World<S: Served = Server> {
    pub(crate) display: Display<S>,
    pub(crate) server: S,
    /// How the clients are served, and named ready.
    serving: Serving,
    /// The client, as the server holds it.
    pub(crate) client: Client,
    /// Why the server let the client go, once it did.
    pub(crate) kept: Arc<Kept>,
    pub(crate) connection: Connection,
    pub(crate) queue: EventQueue<Heard>,
    pub(crate) heard: Heard,
    pub(crate) registry: WlRegistry,
    pub(crate) compositor: WlCompositor,
    pub(crate) subcompositor: WlSubcompositor,
    pub(crate) shm: WlShm,
    pub(crate) wm_base: XdgWmBase,
    pub(crate) seat: WlSeat,
}

/// A window, as its client holds it.
pub(crate) struct Window {
    pub(crate) surface: WlSurface,
    pub(crate) xdg_surface: XdgSurface,
    pub(crate) toplevel: XdgToplevel,
}

/// A popup, as its client holds it.
pub(crate) struct ClientPopup {
    pub(crate) surface: WlSurface,
    pub(crate) xdg_surface: XdgSurface,
    pub(crate) xdg_popup: XdgPopup,
}

/// A memfd of `length` bytes, as a client makes a pool's file, unsealed.
/// Bytes of a page, which udmabuf makes DMA-BUFs of.
pub(crate) const PAGE: u64 = 4096;

/// A DMA-BUF of one page of memory, made by `/dev/udmabuf` -- which the
/// test machines give the person the tests run as -- as a client without a
/// GPU of its own makes one.
#[expect(
    clippy::disallowed_methods,
    reason = "udmabuf takes a memory file sealed against shrinking and refuses one sealed against writing (drivers/dma-buf/udmabuf.c)"
)]
pub(crate) fn udmabuf_page() -> OwnedFd {
    let pages = memory(PAGE);
    atomos_syscall::fs::fcntl_add_seals(&pages, SealFlags::SHRINK).expect("sealed");
    let device = File::options()
        .read(true)
        .write(true)
        .open("/dev/udmabuf")
        .expect("/dev/udmabuf, which the test machines have");
    atomos_syscall::dmabuf::udmabuf_create(&device, &pages, 0, PAGE).expect("a DMA-BUF")
}

pub(crate) fn memory(length: u64) -> File {
    let file = File::from(
        atomos_syscall::fs::memfd_create("atomos-wayland-test", MemfdFlags::ALLOW_SEALING)
            .expect("a memfd"),
    );
    file.set_len(length).expect("the memfd sized");
    file
}

/// How a world's first client is taken in.
enum Admitted {
    /// By the display, with an access of its own: a shell role's, a
    /// sandbox's.
    As(Access),
    /// By `atomos_wayland::clients`, as the compositor takes a public
    /// client in.
    Clients,
}

/// `access`, with the caller at the other end of `socket` as an accept
/// takes it -- this process --, as the compositor takes a client of its
/// public socket in.
fn called(socket: &UnixStream, access: Access) -> Arc<ClientAccess> {
    Arc::new(ClientAccess::new(access).with_caller(atomos_peer::Caller::of(socket).ok()))
}

/// How a world's clients are served, and named ready as the compositor's
/// loop names them.
struct Serving {
    /// The clients as the compositor serves them, each on its own with its
    /// bounds and its endings said, where the world was made so
    /// ([`World::through_clients`]); else the display dispatches them.
    clients: Option<Clients>,
    /// The test's loop, whose one wait names the clients ready that are
    /// served through `atomos_wayland::clients`, their sockets its sources.
    event_loop: EventLoop<()>,
    /// Each client the display serves alone, by its socket as the display
    /// holds it -- looked at without a wait, as the loop's wait would: gone
    /// once the display let the client go.
    sockets: Vec<(ClientId, Weak<UnixStream>)>,
}

impl Serving {
    /// The clients served as `clients` says, on a loop of the test's.
    fn new(mut clients: Option<Clients>) -> Self {
        let event_loop = EventLoop::new().expect("a loop");
        if let Some(clients) = clients.as_mut() {
            clients
                .serve_on(&event_loop.handle())
                .expect("the clients served on the loop");
        }
        Self {
            clients,
            event_loop,
            sockets: Vec::new(),
        }
    }

    /// `socket`, of a client the display serves alone as `id`, looked at
    /// from now on.
    fn display_serves(&mut self, id: ClientId, socket: &Arc<UnixStream>) {
        self.sockets.push((id, Arc::downgrade(socket)));
    }

    /// The clients of the display alone whose sockets are readable now:
    /// something to read, hung up, or shut.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
    )]
    fn readable(&self) -> Vec<ClientId> {
        use atomos_syscall::event::{PollFd, PollFlags};
        let sockets: Vec<_> = self
            .sockets
            .iter()
            .filter_map(|(id, socket)| Some((id, socket.upgrade()?)))
            .collect();
        let mut asked: Vec<PollFd<'_>> = sockets
            .iter()
            .map(|(_, socket)| PollFd::new(&**socket, PollFlags::IN))
            .collect();
        let now = atomos_syscall::time::Timespec::from(Duration::ZERO);
        atomos_syscall::event::poll(&mut asked, Some(&now)).expect("looked at");
        sockets
            .iter()
            .zip(&asked)
            .filter(|(_, asked)| {
                asked
                    .revents()
                    .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERROR)
            })
            .map(|((id, _), _)| (*id).clone())
            .collect()
    }

    /// Whether a client is ready: the loop turned without a wait where the
    /// clients are served through `atomos_wayland::clients`.
    fn ready(&mut self) -> bool {
        match self.clients.as_ref() {
            Some(clients) => {
                self.event_loop
                    .dispatch(Some(Duration::ZERO), &mut ())
                    .expect("the loop turned");
                clients.ready()
            }
            None => !self.readable().is_empty(),
        }
    }

    /// The clients ready dispatched, with `server`.
    fn dispatch<S: 'static>(&mut self, display: &mut Display<S>, server: &mut S) {
        if let Some(clients) = self.clients.as_mut() {
            clients
                .dispatch(display, server)
                .expect("the clients dispatched");
        } else {
            let ready = self.readable();
            display.dispatch_clients(server, &ready);
        }
    }

    /// A wake the loop holds and no dispatch took -- a peer's reading, or
    /// room --, taken as the compositor's turn takes it: by a dispatch.
    fn settle<S: 'static>(&mut self, display: &mut Display<S>, server: &mut S) {
        if let Some(clients) = self.clients.as_mut() {
            self.event_loop
                .dispatch(Some(Duration::ZERO), &mut ())
                .expect("the loop turned");
            if clients.woken() {
                clients
                    .dispatch(display, server)
                    .expect("the clients dispatched");
            }
        }
    }
}

/// A second client of a world's display, which binds nothing: what a test
/// of one client's end asks after.
pub(crate) struct Neighbour {
    /// Why the server let it go, once it did.
    pub(crate) kept: Arc<Kept>,
    /// The neighbour, as the server holds it.
    pub(crate) client: Client,
    connection: Connection,
    queue: EventQueue<Heard>,
    heard: Heard,
    /// Its registry, once it asked for one.
    registry: Option<WlRegistry>,
}

impl Neighbour {
    /// The neighbour's queue's handle, which its new objects are made on.
    pub(crate) fn queue(&self) -> QueueHandle<Heard> {
        self.queue.handle()
    }

    /// What the neighbour asked written to the server's socket, and not
    /// read there yet.
    pub(crate) fn sent(&self) {
        self.connection
            .flush()
            .expect("the neighbour's requests sent");
    }

    /// The protocol error the neighbour was ended with, if it was.
    pub(crate) fn protocol_error(&self) -> Option<ProtocolError> {
        self.connection.protocol_error()
    }
}

/// A second client with a surface, a keyboard and a pointer.
pub(crate) struct Seated {
    pub(crate) neighbour: Neighbour,
    pub(crate) surface: WlSurface,
    /// The surface, as the server holds it.
    pub(crate) surface_on_server: atomos_wayland_protocols::wayland::server::wl_surface::WlSurface,
    pub(crate) keyboard: WlKeyboard,
    pub(crate) pointer: WlPointer,
    /// Its seat, bound at the version the crate serves.
    pub(crate) seat: WlSeat,
}

/// One round trip and more, both sides in this thread.
fn pumped<S: 'static>(
    display: &mut Display<S>,
    server: &mut S,
    serving: &mut Serving,
    connection: &Connection,
    queue: &mut EventQueue<Heard>,
    heard: &mut Heard,
) {
    for round in 0.. {
        // A client the server ended can neither write nor read: what it was
        // told is in its connection's protocol error.
        let _ = connection.flush();
        if !serving.ready() && round >= ROUNDS {
            return;
        }
        assert!(
            round < MOST_ROUNDS,
            "a client was still ready after {MOST_ROUNDS} rounds"
        );
        serving.dispatch(display, server);
        let _ = display.flush_clients();
        if let Some(guard) = queue.prepare_read() {
            // Nothing to read is no failure.
            let _ = guard.read();
        }
        let _ = queue.dispatch_pending(heard);
    }
}

impl World<Server> {
    /// A display with the tests' compositor, and a client with every global
    /// bound at the version the crate serves.
    pub(crate) fn new() -> Self {
        Self::served()
    }

    /// A window configured and its configure acknowledged: ready for its
    /// first buffer.
    pub(crate) fn configured_window(&mut self) -> Window {
        let window = self.window();
        let toplevel = self.server.toplevels.last().expect("a window").clone();
        let serial = toplevel.send_configure().expect("a configure sent");
        self.pump();
        self.acknowledge(&window.xdg_surface, serial.into());
        window
    }

    /// A popup on a window of its own, configured and its configure
    /// acknowledged: ready for its first buffer.
    pub(crate) fn configured_popup(&mut self) -> ClientPopup {
        let window = self.window();
        let popup = self.popup(Some(&window.xdg_surface));
        let held = self.server.popups.last().expect("a popup").clone();
        let serial = held.send_configure().expect("a configure sent");
        self.pump();
        self.acknowledge(&popup.xdg_surface, serial.into());
        popup
    }

    /// Asserts that `neighbour` makes a pool and a surface and is drawn:
    /// its surface committed with a buffer of the pool, whose pixels the
    /// compositor reads back as it reads them at a frame.
    pub(crate) fn assert_neighbour_drawn(&mut self, neighbour: &mut Neighbour) {
        let handle = neighbour.queue.handle();
        let registry = neighbour.connection.display().get_registry(&handle, ());
        self.neighbour_heard(neighbour);
        let compositor: WlCompositor = bound(
            &neighbour.heard,
            &registry,
            &handle,
            compositor::COMPOSITOR_VERSION,
        );
        let shm: WlShm = bound(&neighbour.heard, &registry, &handle, 1);
        // Two pixels of 4 bytes, counted up from 1.
        let file = memory(8);
        std::os::unix::fs::FileExt::write_all_at(&file, &[1, 2, 3, 4, 5, 6, 7, 8], 0)
            .expect("the pixels written");
        let pool = shm.create_pool(file.as_fd(), 8, &handle, ());
        let buffer = pool.create_buffer(0, 2, 1, 8, wl_shm::Format::Xrgb8888, &handle, ());
        let surface = compositor.create_surface(&handle, ());
        surface.attach(Some(&buffer), 0, 0);
        surface.commit();
        self.neighbour_heard(neighbour);
        assert!(neighbour.connection.protocol_error().is_none());
        let surface_on_server: atomos_wayland_protocols::wayland::server::wl_surface::WlSurface =
            neighbour
                .client
                .object_from_protocol_id(&self.handle(), surface.id().protocol_id())
                .expect("the server holds the neighbour's surface");
        assert!(
            self.server.committed.contains(&surface_on_server),
            "the neighbour's surface was committed"
        );
        let buffer_on_server: atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer =
            neighbour
                .client
                .object_from_protocol_id(&self.handle(), buffer.id().protocol_id())
                .expect("the server holds the neighbour's buffer");
        let mut pixels = Vec::new();
        atomos_wayland::shm::read_rows(&buffer_on_server, None, &mut pixels)
            .expect("the neighbour's pixels read");
        assert_eq!(pixels, [1, 2, 3, 4, 5, 6, 7, 8]);
    }
}

impl<S: Served> World<S> {
    /// A display with the compositor `S`, and a client with every global
    /// bound at the version the crate serves.
    pub(crate) fn served() -> Self {
        Self::served_with(S::made, None)
    }

    /// [`World::served`], every client -- the first and each neighbour --
    /// served as the compositor serves its clients: taken in and dispatched
    /// by `atomos_wayland::clients`, each on its own, with its dispatch's
    /// budget, and the ending of each said ([`World::take_dropped`]). Why a
    /// client was ended is read from its connection: `kept` stays empty.
    pub(crate) fn through_clients() -> Self {
        Self::served_with(S::made, Some(Admitted::Clients))
    }

    /// A display with the compositor `S`, and a client of `access` -- a
    /// shell role's, a sandbox's -- with every public global bound. Why it
    /// is ended is read from its connection: `kept` stays empty.
    pub(crate) fn served_as(access: Access) -> Self {
        Self::served_with(S::made, Some(Admitted::As(access)))
    }

    /// The compositor made by `made`, and the client taken in as `admitted`
    /// says, else by the display with `kept`.
    fn served_with(made: impl FnOnce(&DisplayHandle) -> S, admitted: Option<Admitted>) -> Self {
        let mut display = Display::<S>::new(atomos_wayland::quota::IDS);
        let mut server = made(&display.handle());
        let (theirs, ours) = UnixStream::pair().expect("a socket pair");
        let kept = Arc::new(Kept::default());
        let mut serving =
            Serving::new(matches!(admitted, Some(Admitted::Clients)).then(Clients::new));
        let client = match (admitted, serving.clients.as_mut()) {
            (Some(Admitted::Clients), Some(clients)) => {
                let access = called(&theirs, Access::Public);
                clients
                    .insert(&mut display.handle(), theirs, access)
                    .expect("the client taken in")
            }
            (Some(Admitted::As(access)), _) => {
                let theirs = Arc::new(theirs);
                let client = display
                    .handle()
                    .insert_client(Arc::clone(&theirs), Arc::new(ClientAccess::new(access)))
                    .expect("the client taken by the display");
                serving.display_serves(client.id(), &theirs);
                client
            }
            _ => {
                let theirs = Arc::new(theirs);
                let client = display
                    .handle()
                    .insert_client(Arc::clone(&theirs), kept.clone())
                    .expect("the client taken by the display");
                serving.display_serves(client.id(), &theirs);
                client
            }
        };
        let connection = Connection::from_socket(ours).expect("the client connected");
        let mut queue = connection.new_event_queue();
        let handle = queue.handle();
        let registry = connection.display().get_registry(&handle, ());
        let mut heard = Heard::default();
        pumped(
            &mut display,
            &mut server,
            &mut serving,
            &connection,
            &mut queue,
            &mut heard,
        );
        let compositor = bound(&heard, &registry, &handle, compositor::COMPOSITOR_VERSION);
        let subcompositor = bound(&heard, &registry, &handle, 1);
        let shm = bound(&heard, &registry, &handle, 2);
        let wm_base = bound(&heard, &registry, &handle, 6);
        let seat = bound(&heard, &registry, &handle, 1);
        let mut world = Self {
            display,
            server,
            serving,
            client,
            kept,
            connection,
            queue,
            heard,
            registry,
            compositor,
            subcompositor,
            shm,
            wm_base,
            seat,
        };
        world.pump();
        // What binding said -- the formats -- is no test's: a test that
        // asks for it binds the global again.
        world.heard.events.clear();
        world
    }

    /// A second client of the display, taken in as the first was.
    pub(crate) fn neighbour(&mut self) -> Neighbour {
        self.neighbour_as(Access::Public)
    }

    /// A second client of the display, of `access` where it is taken in
    /// through `atomos_wayland::clients` -- a sandboxed app's instance its
    /// own holder of connections --, else as the first was.
    pub(crate) fn neighbour_as(&mut self, access: Access) -> Neighbour {
        let (theirs, ours) = UnixStream::pair().expect("a socket pair");
        let kept = Arc::new(Kept::default());
        let mut handle = self.display.handle();
        let client = if let Some(clients) = self.serving.clients.as_mut() {
            let access = called(&theirs, access);
            clients
                .insert(&mut handle, theirs, access)
                .expect("the neighbour taken in")
        } else {
            let theirs = Arc::new(theirs);
            let client = handle
                .insert_client(Arc::clone(&theirs), kept.clone())
                .expect("the neighbour taken by the display");
            self.serving.display_serves(client.id(), &theirs);
            client
        };
        let connection = Connection::from_socket(ours).expect("the neighbour connected");
        let queue = connection.new_event_queue();
        Neighbour {
            kept,
            client,
            connection,
            queue,
            heard: Heard::default(),
            registry: None,
        }
    }

    /// A client of the display alone on `socket`, with `data` -- a raw one
    /// a test writes bytes to --, served beside the world's own and named
    /// ready as they are.
    pub(crate) fn raw_client(
        &mut self,
        socket: UnixStream,
        data: Arc<dyn atomos_wayland_server::ClientData>,
    ) -> Client {
        let socket = Arc::new(socket);
        let client = self
            .display
            .handle()
            .insert_client(Arc::clone(&socket), data)
            .expect("the raw client taken");
        self.serving.display_serves(client.id(), &socket);
        client
    }

    /// Asserts that `neighbour` is still served: its `wl_display.sync`
    /// answered, no protocol error, and no reason to end it.
    pub(crate) fn assert_neighbour_served(&mut self, neighbour: &mut Neighbour) {
        let callback = neighbour
            .connection
            .display()
            .sync(&neighbour.queue.handle(), ());
        pumped(
            &mut self.display,
            &mut self.server,
            &mut self.serving,
            &neighbour.connection,
            &mut neighbour.queue,
            &mut neighbour.heard,
        );
        assert!(
            neighbour
                .heard
                .events
                .iter()
                .any(|event| matches!(event, Event::Done(id, _) if *id == callback.id())),
            "the neighbour heard: {:?}",
            neighbour.heard.events
        );
        assert!(neighbour.connection.protocol_error().is_none());
        assert!(
            neighbour
                .kept
                .reason
                .lock()
                .expect("the reason's lock")
                .is_none()
        );
    }

    /// A second client of the display with a surface, a keyboard and a
    /// pointer of the seat, bound at the version the crate serves.
    pub(crate) fn seated_neighbour(&mut self) -> Seated {
        self.seated_neighbour_as(Access::Public)
    }

    /// [`World::seated_neighbour`], of `access` ([`World::neighbour_as`]).
    pub(crate) fn seated_neighbour_as(&mut self, access: Access) -> Seated {
        let mut neighbour = self.neighbour_as(access);
        let handle = neighbour.queue.handle();
        let registry = neighbour.connection.display().get_registry(&handle, ());
        self.neighbour_heard(&mut neighbour);
        let compositor: WlCompositor = bound(
            &neighbour.heard,
            &registry,
            &handle,
            compositor::COMPOSITOR_VERSION,
        );
        let seat: WlSeat = bound(&neighbour.heard, &registry, &handle, 9);
        neighbour.registry = Some(registry);
        let surface = compositor.create_surface(&handle, ());
        let keyboard = seat.get_keyboard(&handle, ());
        let pointer = seat.get_pointer(&handle, ());
        self.neighbour_heard(&mut neighbour);
        let surface_on_server = neighbour
            .client
            .object_from_protocol_id(&self.handle(), surface.id().protocol_id())
            .expect("the server holds the neighbour's surface");
        Seated {
            neighbour,
            surface,
            surface_on_server,
            keyboard,
            pointer,
            seat,
        }
    }

    /// The global `I` bound by `seated` at `version`.
    pub(crate) fn neighbour_bind<I>(&mut self, seated: &mut Seated, version: u32) -> I
    where
        I: Proxy + 'static,
        Heard: Dispatch<I, ()>,
    {
        let neighbour = &mut seated.neighbour;
        let registry = neighbour
            .registry
            .clone()
            .expect("a seated neighbour holds its registry");
        let bound = bound(
            &neighbour.heard,
            &registry,
            &neighbour.queue.handle(),
            version,
        );
        self.neighbour_heard(neighbour);
        bound
    }

    /// The events `neighbour` heard since it was last asked, taken: both
    /// sides pumped first.
    pub(crate) fn neighbour_heard(&mut self, neighbour: &mut Neighbour) -> Vec<Event> {
        pumped(
            &mut self.display,
            &mut self.server,
            &mut self.serving,
            &neighbour.connection,
            &mut neighbour.queue,
            &mut neighbour.heard,
        );
        std::mem::take(&mut neighbour.heard.events)
    }

    /// Hangs the client up: its socket shut both ways, as a process's is at
    /// its end, with no request sent before.
    pub(crate) fn hang_up(&self) {
        atomos_syscall::net::shutdown(
            self.connection.backend().poll_fd(),
            atomos_syscall::net::Shutdown::Both,
        )
        .expect("the client's socket shut");
    }

    /// The endings of clients said since the last call, taken: none where
    /// the world's clients are not served through `atomos_wayland::clients`.
    pub(crate) fn take_dropped(&mut self) -> Vec<Dropped> {
        self.serving
            .clients
            .as_mut()
            .map_or_default(Clients::take_dropped)
    }

    /// The room the compositor finds on the client's connection now
    /// (`Clients::room`), and whether the loop is woken for it once its room
    /// is awaited -- awaited no longer after. Of a world served through
    /// `atomos_wayland::clients` alone.
    pub(crate) fn room(&mut self) -> (usize, bool) {
        self.serving.settle(&mut self.display, &mut self.server);
        let Serving {
            clients,
            event_loop,
            ..
        } = &mut self.serving;
        let clients = clients
            .as_mut()
            .expect("the world's clients served through atomos_wayland::clients");
        let handle = self.display.handle();
        let id = self.client.id();
        let room = clients.room(&handle, &id);
        clients.await_room(std::slice::from_ref(&id));
        event_loop
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("the loop turned");
        let woken = clients.woken();
        clients.await_room(&[]);
        self.serving.settle(&mut self.display, &mut self.server);
        (room, woken)
    }

    /// Both sides pumped until each has handled what the other said.
    pub(crate) fn pump(&mut self) {
        pumped(
            &mut self.display,
            &mut self.server,
            &mut self.serving,
            &self.connection,
            &mut self.queue,
            &mut self.heard,
        );
    }

    /// [`World::pump`]'s turns of the compositor -- every client's requests
    /// read and answered, and what it holds for them written, on while a
    /// client is ready -- the client reading nothing: what it is passed
    /// stays unread with it.
    pub(crate) fn pump_unread(&mut self) {
        for round in 0.. {
            let _ = self.connection.flush();
            if !self.serving.ready() && round >= ROUNDS {
                return;
            }
            assert!(
                round < MOST_ROUNDS,
                "a client was still ready after {MOST_ROUNDS} rounds"
            );
            self.serving.dispatch(&mut self.display, &mut self.server);
            let _ = self.display.flush_clients();
        }
    }

    /// The events the client was told since it was last asked, read
    /// without a turn of the compositor's, taken.
    pub(crate) fn read(&mut self) -> Vec<Event> {
        if let Some(guard) = self.queue.prepare_read() {
            // Nothing to read is no failure.
            let _ = guard.read();
        }
        let _ = self.queue.dispatch_pending(&mut self.heard);
        std::mem::take(&mut self.heard.events)
    }

    /// The display's handle.
    pub(crate) fn handle(&self) -> DisplayHandle {
        self.display.handle()
    }

    /// The client's queue's handle, which new objects are made on.
    pub(crate) fn queue(&self) -> QueueHandle<Heard> {
        self.queue.handle()
    }

    /// The global `I` bound again, at `version`.
    pub(crate) fn bind<I>(&mut self, version: u32) -> I
    where
        I: Proxy + 'static,
        Heard: Dispatch<I, ()>,
    {
        let bound = bound(&self.heard, &self.registry, &self.queue(), version);
        self.pump();
        bound
    }

    /// The global `I` the registry offered last bound, at `version`: one
    /// made after the client's start.
    pub(crate) fn bind_last<I>(&mut self, version: u32) -> I
    where
        I: Proxy + 'static,
        Heard: Dispatch<I, ()>,
    {
        self.pump();
        let name = self
            .heard
            .globals
            .iter()
            .rev()
            .find(|global| global.interface == I::interface().name)
            .expect("the global offered")
            .name;
        let bound = self
            .registry
            .bind::<I, (), Heard>(name, version, &self.queue(), ());
        self.pump();
        bound
    }

    /// The object the server holds for the client's `proxy`.
    pub(crate) fn on_server<I: Resource + 'static>(&self, proxy: &impl Proxy) -> I {
        self.client
            .object_from_protocol_id::<I>(&self.handle(), proxy.id().protocol_id())
            .expect("the server holds the client's object")
    }

    /// The events the client heard since it was last asked, taken.
    pub(crate) fn heard(&mut self) -> Vec<Event> {
        self.pump();
        std::mem::take(&mut self.heard.events)
    }

    /// The protocol error the client was ended with: the pump run first.
    pub(crate) fn refused(&mut self) -> ProtocolError {
        self.pump();
        self.connection
            .protocol_error()
            .expect("the client was told of a protocol error")
    }

    /// Asserts that the client was ended with `code` of `interface`, and
    /// returns the message it was told.
    pub(crate) fn assert_refused(&mut self, interface: &str, code: u32) -> String {
        let error = self.refused();
        assert_eq!(
            (error.object_interface.as_str(), error.code),
            (interface, code),
            "the client was told: {}",
            error.message
        );
        error.message
    }

    /// Asserts that the client is still served: no protocol error.
    pub(crate) fn assert_served(&mut self) {
        self.pump();
        assert_eq!(
            self.connection.protocol_error().map(|error| (
                error.object_interface,
                error.code,
                error.message
            )),
            None
        );
    }

    /// `opcode` sent on `proxy` with `args`, as no typed request would send
    /// it: a value outside the protocol's enumeration.
    pub(crate) fn send_raw(
        &self,
        proxy: &impl Proxy,
        opcode: u16,
        args: Vec<Argument<ObjectId, RawFd>>,
    ) {
        self.connection
            .backend()
            .send_request(
                Message {
                    sender_id: proxy.id(),
                    opcode,
                    args: args.into_iter().collect(),
                },
                None,
                None,
            )
            .expect("the request sent");
    }

    /// A new surface.
    pub(crate) fn surface(&mut self) -> WlSurface {
        let surface = self.compositor.create_surface(&self.queue(), ());
        self.pump();
        surface
    }

    /// A new region.
    pub(crate) fn region(&mut self) -> WlRegion {
        let region = self.compositor.create_region(&self.queue(), ());
        self.pump();
        region
    }

    /// `surface` made a subsurface of `parent`.
    pub(crate) fn subsurface(&mut self, surface: &WlSurface, parent: &WlSurface) -> WlSubsurface {
        let subsurface = self
            .subcompositor
            .get_subsurface(surface, parent, &self.queue(), ());
        self.pump();
        subsurface
    }

    /// A pool of `size` bytes over a memfd of that size, and the file.
    pub(crate) fn pool(&mut self, size: i32) -> (WlShmPool, File) {
        let file = memory(u64::try_from(size).expect("a size"));
        let pool = self.shm.create_pool(file.as_fd(), size, &self.queue(), ());
        self.pump();
        (pool, file)
    }

    /// A buffer of `width` by `height` pixels in a pool of its own.
    pub(crate) fn buffer(&mut self, width: i32, height: i32) -> WlBuffer {
        let (pool, _file) = self.pool(width * height * 4);
        let buffer = pool.create_buffer(
            0,
            width,
            height,
            width * 4,
            wl_shm::Format::Xrgb8888,
            &self.queue(),
            (),
        );
        pool.destroy();
        self.pump();
        buffer
    }

    /// A buffer of `width` by `height` linear ARGB pixels made of a DMA-BUF
    /// of one page -- as a client drawing on a GPU hands its frames over --
    /// at once (`create_immed`): up to 1024 pixels.
    pub(crate) fn dmabuf_buffer(&mut self, width: i32, height: i32) -> WlBuffer {
        let page = udmabuf_page();
        let dmabuf: ZwpLinuxDmabufV1 = self.bind(3);
        let params = dmabuf.create_params(&self.queue(), ());
        let stride = u32::try_from(width * 4).expect("a stride");
        params.add(page.as_fd(), 0, 0, stride, 0, 0);
        let buffer = params.create_immed(
            width,
            height,
            server::AR24,
            zwp_linux_buffer_params_v1::Flags::empty(),
            &self.queue(),
            (),
        );
        params.destroy();
        dmabuf.destroy();
        self.pump();
        buffer
    }

    /// `surface` made an `xdg_surface` of `wm_base`.
    pub(crate) fn xdg_surface(&mut self, wm_base: &XdgWmBase, surface: &WlSurface) -> XdgSurface {
        let xdg_surface = wm_base.get_xdg_surface(surface, &self.queue(), ());
        self.pump();
        xdg_surface
    }

    /// A window of `wm_base`, made and committed once without a buffer, as a
    /// client begins one.
    pub(crate) fn window_of(&mut self, wm_base: &XdgWmBase) -> Window {
        let surface = self.surface();
        let xdg_surface = self.xdg_surface(wm_base, &surface);
        let toplevel = xdg_surface.get_toplevel(&self.queue(), ());
        surface.commit();
        self.pump();
        Window {
            surface,
            xdg_surface,
            toplevel,
        }
    }

    /// A window of the world's own `xdg_wm_base`.
    pub(crate) fn window(&mut self) -> Window {
        let wm_base = self.wm_base.clone();
        self.window_of(&wm_base)
    }

    /// A positioner with what a popup needs: a size of 20 by 10, anchored to
    /// a rectangle of 10 by 10 at the origin.
    pub(crate) fn positioner(&mut self) -> XdgPositioner {
        let positioner = self.wm_base.create_positioner(&self.queue(), ());
        positioner.set_size(20, 10);
        positioner.set_anchor_rect(0, 0, 10, 10);
        self.pump();
        positioner
    }

    /// A popup of `wm_base` placed against `parent`, made and committed once
    /// without a buffer.
    pub(crate) fn popup_of(
        &mut self,
        wm_base: &XdgWmBase,
        parent: Option<&XdgSurface>,
    ) -> ClientPopup {
        let positioner = self.positioner();
        let surface = self.surface();
        let xdg_surface = self.xdg_surface(wm_base, &surface);
        let xdg_popup = xdg_surface.get_popup(parent, &positioner, &self.queue(), ());
        surface.commit();
        self.pump();
        ClientPopup {
            surface,
            xdg_surface,
            xdg_popup,
        }
    }

    /// A popup of the world's own `xdg_wm_base`.
    pub(crate) fn popup(&mut self, parent: Option<&XdgSurface>) -> ClientPopup {
        let wm_base = self.wm_base.clone();
        self.popup_of(&wm_base, parent)
    }

    /// The configure of `serial` acknowledged on `xdg_surface`.
    pub(crate) fn acknowledge(&mut self, xdg_surface: &XdgSurface, serial: u32) {
        xdg_surface.ack_configure(serial);
        self.pump();
    }

    /// `surface` shown: a buffer attached and committed.
    pub(crate) fn show(&mut self, surface: &WlSurface) {
        let buffer = self.buffer(4, 4);
        surface.attach(Some(&buffer), 0, 0);
        surface.commit();
        self.pump();
    }
}

/// The global `I` the registry offered, bound at `version`.
pub(crate) fn bound<I>(
    heard: &Heard,
    registry: &WlRegistry,
    queue: &QueueHandle<Heard>,
    version: u32,
) -> I
where
    I: Proxy + 'static,
    Heard: Dispatch<I, ()>,
{
    let name = heard
        .globals
        .iter()
        .find(|global| global.interface == I::interface().name)
        .expect("the global offered")
        .name;
    registry.bind::<I, (), Heard>(name, version, queue, ())
}
