// SPDX-License-Identifier: GPL-3.0-or-later

//! The protocol's client against the compositor's own server
//! (`atomos-wayland`'s `ShellState`), over a socket pair: the global bound
//! when the registry names it, each group reaching the state only at its
//! `done`, every request arriving as sent -- a caption's pictures as two
//! surfaces of the caption's role --, and an ended connection or a role
//! not granted ending the component.

use std::cell::{Cell, RefCell};
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::{Arc, Weak};

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::wait::waited;
use atomos_journal::Priority;
use atomos_journal::message::shell::SHELL_COMPOSITOR_CONNECTION_LOST;
use atomos_shell::connection::{Picture, Request, Shell};
use atomos_shell::state::State;
use atomos_shell_model::desktop::{Area, Changes, Desktop};
use atomos_syscall::process::ChildStatus;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::access::ClientAccess;
use atomos_wayland::compositor::{
    self, BufferAssignment, CompositorHandler, CompositorState, Role,
};
use atomos_wayland::retained::{Retained, RetainedHandler};
use atomos_wayland::shell::{
    Area as ServerArea, PIECE_BYTES, ShellHandler, ShellState, Switching, Window as ServerWindow,
};
use atomos_wayland::shm::ShmState;
use atomos_wayland::viewporter::ViewporterState;
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ClientId;
use atomos_wayland_server::{Display, Resource as _};

use crate::{drained, registered, test, until_undrained};

pub(crate) fn protocol_tests() -> Vec<Test> {
    vec![
        test(
            "protocol::groups_reach_the_state_at_done",
            groups_reach_the_state_at_done,
        ),
        test("protocol::every_request_arrives", every_request_arrives),
        test(
            "protocol::the_close_dialog_s_choices_arrive",
            the_close_dialog_s_choices_arrive,
        ),
        test(
            "protocol::an_ended_connection_ends_the_component",
            an_ended_connection,
        ),
        test(
            "protocol::a_connection_granted_no_role_ends_the_component",
            a_connection_granted_no_role_ends_the_component,
        ),
        test(
            "protocol::a_started_component_speaks",
            a_started_component_speaks,
        ),
        test(
            "protocol::a_group_out_of_bounds_ends_the_component",
            a_group_out_of_bounds,
        ),
        test(
            "protocol::a_message_that_arrives_in_parts_is_waited_for",
            a_message_in_parts,
        ),
        test(
            "protocol::a_connection_dropped_unbound_says_nothing",
            dropped_unbound,
        ),
        test(
            "protocol::a_component_process_on_a_display_that_grants_no_role_ends",
            a_component_process_on_a_display_that_grants_no_role_ends,
        ),
        test(
            "protocol::a_closed_socket_ends_the_component",
            a_closed_socket_ends_the_component,
        ),
        test(
            "protocol::a_caption_arrives_as_two_surfaces_of_its_role",
            a_caption_arrives_as_two_surfaces_of_its_role,
        ),
    ]
}

/// The compositor's side: the state, and each request handed to it.
struct Server {
    shell: ShellState,
    /// The surfaces and buffers a caption is drawn in.
    _compositor: CompositorState,
    _shm: ShmState,
    asked: Vec<String>,
    /// How often a component bound the global.
    bound: usize,
    /// Each caption set: the window, its icon's surface and its title's.
    captions: Vec<(u32, WlSurface, WlSurface)>,
    /// The surfaces destroyed.
    destroyed: Vec<WlSurface>,
    /// What its clients have it keep, as every display counts it.
    retained: Retained,
}

impl RetainedHandler for Server {
    fn retained(&self) -> &Retained {
        &self.retained
    }
}

impl CompositorHandler for Server {
    fn commit(&mut self, _surface: &WlSurface) {}

    fn destroyed(&mut self, surface: &WlSurface) {
        self.destroyed.push(surface.clone());
    }
}

impl ShellHandler for Server {
    fn shell_state(&mut self) -> &mut ShellState {
        &mut self.shell
    }

    fn bound(&mut self) {
        self.bound += 1;
    }

    fn unbound(&mut self) {}

    fn set_overview(&mut self, shown: bool) {
        self.asked.push(format!("overview {shown}"));
    }

    fn activate_application(&mut self, app_id: &str) {
        self.asked.push(format!("activate {app_id}"));
    }

    fn activate_window(&mut self, window: u32) {
        self.asked.push(format!("activate window {window}"));
    }

    fn close_window(&mut self, window: u32) {
        self.asked.push(format!("close {window}"));
    }

    fn switch_workspace(&mut self, index: u32) {
        self.asked.push(format!("workspace {index}"));
    }

    fn move_window_to_workspace(&mut self, window: u32, index: u32) {
        self.asked.push(format!("move {window} to {index}"));
    }

    fn set_overview_areas(
        &mut self,
        windows: Option<ServerArea>,
        strip: Option<ServerArea>,
        dock: Option<ServerArea>,
    ) {
        self.asked
            .push(format!("areas {windows:?} {strip:?} {dock:?}"));
    }

    fn click_switcher_application(&mut self, window: u32) {
        self.asked.push(format!("click application {window}"));
    }

    fn click_switcher_window(&mut self, window: u32) {
        self.asked.push(format!("click window {window}"));
    }

    fn wait_for_window(&mut self, window: u32) {
        self.asked.push(format!("wait for {window}"));
    }

    fn force_quit_window(&mut self, window: u32) {
        self.asked.push(format!("force quit {window}"));
    }

    fn set_caption(&mut self, window: u32, icon: WlSurface, title: WlSurface) {
        self.asked.push(format!("caption {window}"));
        self.captions.push((window, icon, title));
    }
}

atomos_wayland::delegate_shell!(Server);
atomos_wayland::delegate_compositor!(Server);
atomos_wayland::delegate_shm!(Server);
atomos_wayland::delegate_viewporter!(Server);

/// The compositor's display and state, and the role its clients are
/// inserted in.
struct World {
    display: Display<Server>,
    server: Server,
    /// The application whose windows the shell is told.
    application: ClientId,
    /// The application's end of its connection, kept open.
    _application: UnixStream,
    /// The role the next client is inserted in.
    role: ShellRole,
    /// Each client's socket, as the display holds it, named ready as the
    /// compositor's loop names it: gone once the display let it go.
    sockets: Vec<(ClientId, Weak<UnixStream>)>,
}

impl World {
    fn new() -> Self {
        let display = Display::<Server>::new(atomos_wayland::quota::IDS);
        let handle = display.handle();
        let shell = ShellState::new::<Server>(&handle);
        let _ = ViewporterState::new::<Server>(&handle);
        let (theirs, ours) =
            UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let theirs = Arc::new(theirs);
        let application = display
            .handle()
            .insert_client(Arc::clone(&theirs), Arc::new(ClientAccess::public()))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .id();
        let sockets = vec![(application.clone(), Arc::downgrade(&theirs))];
        Self {
            display,
            server: Server {
                shell,
                _compositor: CompositorState::new::<Server>(&handle),
                _shm: ShmState::new::<Server>(&handle),
                asked: Vec::new(),
                bound: 0,
                captions: Vec::new(),
                destroyed: Vec::new(),
                retained: Retained::new(),
            },
            application,
            _application: ours,
            role: ShellRole::Switcher,
            sockets,
        }
    }

    /// A client of the display, served in the world's role -- the
    /// switcher's unless a test says another -- as the compositor serves a
    /// connection whose process its unit judged that part's: the socket's
    /// other end.
    fn socket(&mut self) -> UnixStream {
        self.served_as(ClientAccess::shell(self.role))
    }

    /// A client of the display, served with `access`: the socket's other
    /// end.
    fn served_as(&mut self, access: ClientAccess) -> UnixStream {
        let (theirs, ours) =
            UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let theirs = Arc::new(theirs);
        let client = self
            .display
            .handle()
            .insert_client(Arc::clone(&theirs), Arc::new(access))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        self.sockets.push((client.id(), Arc::downgrade(&theirs)));
        ours
    }

    /// The sockets of the clients the display still serves, with their
    /// ids.
    fn served(&self) -> Vec<(ClientId, Arc<UnixStream>)> {
        self.sockets
            .iter()
            .filter_map(|(id, socket)| Some((id.clone(), socket.upgrade()?)))
            .collect()
    }

    /// The display dispatches its clients -- each named, as a loop names
    /// those ready: one with nothing to read reads nothing --, tells each
    /// component a piece of the state and flushes what it said; the main
    /// context runs what the client read.
    fn pump(&mut self) {
        for _ in 0..4 {
            let named: Vec<ClientId> = self.served().into_iter().map(|(id, _)| id).collect();
            let _read = self.display.dispatch_clients(&mut self.server, &named);
            self.server.shell.tell(|_| PIECE_BYTES);
            let _ = self.display.flush_clients();
            drained();
        }
    }

    /// Pumps until `done` holds of the world, within `bound`: woken by what the
    /// display's clients send -- each client's socket, watched on the main
    /// context -- and by what the main context runs for the client.
    fn pumped_until(&mut self, what: &str, bound: Timeout, done: impl Fn(&Self) -> bool) {
        // Watches that fire once and are set again, all of them, once one
        // fired: one left ready until the display reads its client would
        // keep `pump`'s run of the main context from ending. Each holds its
        // socket open for as long as it watches it.
        let watches: RefCell<Vec<(glib::SourceId, Rc<Cell<bool>>)>> = RefCell::new(Vec::new());
        let unwatched = |watches: Vec<(glib::SourceId, Rc<Cell<bool>>)>| {
            for (id, fired) in watches {
                if !fired.get() {
                    id.remove();
                }
            }
        };
        let world = RefCell::new(self);
        let held = waited(bound, || {
            world.borrow_mut().pump();
            if done(&world.borrow()) {
                return true;
            }
            let rearmed = {
                let watches = watches.borrow();
                watches.is_empty() || watches.iter().any(|(_, fired)| fired.get())
            };
            if rearmed {
                unwatched(watches.take());
                let armed = world
                    .borrow()
                    .served()
                    .into_iter()
                    .map(|(_, socket)| {
                        let fired = Rc::new(Cell::new(false));
                        let firing = fired.clone();
                        let descriptor = socket.as_raw_fd();
                        let id = glib_unix::unix_fd_add_local(
                            descriptor,
                            glib::IOCondition::IN,
                            move |_, _| {
                                let _watched = &socket;
                                firing.set(true);
                                glib::ControlFlow::Break
                            },
                        );
                        (id, fired)
                    })
                    .collect();
                watches.replace(armed);
            }
            false
        });
        unwatched(watches.take());
        if let Err(missed) = held {
            panic!("{what} {}", atomos_error::said(&missed));
        }
    }
}

/// What a client was told: each desktop with its changes.
type Told = Rc<RefCell<Vec<(Desktop, Changes)>>>;

/// A client on `world`, what it was told recorded, and whether its
/// connection ended.
fn client(world: &mut World) -> (Shell, Told, Rc<Cell<bool>>) {
    let told = Rc::new(RefCell::new(Vec::new()));
    let lost = Rc::new(Cell::new(false));
    let recorded = told.clone();
    let ended = lost.clone();
    let shell = Shell::connect(
        world.socket(),
        Box::new(move |desktop, changes| recorded.borrow_mut().push((desktop.clone(), changes))),
        Box::new(move |_| ended.set(true)),
    )
    .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    (shell, told, lost)
}

fn server_window(app_id: &str, title: &str) -> ServerWindow {
    ServerWindow {
        app_id: WireString::new(app_id).unwrap_or_else(|error| panic!("{}", crate::said(&error))),
        title: WireString::new(title).unwrap_or_else(|error| panic!("{}", crate::said(&error))),
        workspace: 0,
        attention: false,
        program: 0,
    }
}

fn groups_reach_the_state_at_done() {
    let mut world = World::new();
    assert_eq!(
        world.server.shell.window(
            7,
            &world.application,
            &server_window("test.atomos.Clocks", "Clocks")
        ),
        Ok(())
    );
    world.server.shell.workspaces(2, 1);
    world.server.shell.switcher(Switching {
        windows: vec![7],
        chosen: 0,
    });
    let (shell, told, lost) = client(&mut world);
    assert!(!shell.is_bound());
    world.pump();
    assert!(shell.is_bound());
    // Bound late, the whole state comes as one group.
    assert_eq!(told.borrow().len(), 1);
    let (desktop, changes) = told.borrow()[0].clone();
    assert!(changes.windows && changes.workspaces && changes.switcher);
    assert_eq!(desktop.active_workspace(), 1);
    assert_eq!(desktop.switcher()[0].app_id, "test.atomos.Clocks");
    assert_eq!(shell.desktop(), desktop);
    // Two groups told before the client reads: told once, the changes of
    // both.
    world.server.shell.workspaces(3, 0);
    world.server.shell.focus(7);
    world.server.shell.captions(vec![(7, 90)]);
    world.pump();
    assert_eq!(told.borrow().len(), 2);
    let (desktop, changes) = told.borrow()[1].clone();
    assert!(changes.workspaces && changes.focus && changes.captions && !changes.windows);
    assert_eq!(desktop.focus(), Some(7));
    assert_eq!(desktop.captions(), [(7, 90)]);
    assert_eq!(desktop.active_workspace(), 0);
    // The same again is no change, and nothing is told.
    world.server.shell.focus(7);
    world.pump();
    assert_eq!(told.borrow().len(), 2);
    // A closed window leaves the desktop, and the focus with it.
    world.server.shell.window_closed(7);
    world.pump();
    assert_eq!(told.borrow().len(), 3);
    let (desktop, changes) = told.borrow()[2].clone();
    assert!(changes.windows);
    assert!(desktop.windows().is_empty());
    assert_eq!(desktop.focus(), None);
    assert!(!lost.get());
    drop(shell);
    world.pump();
}

fn every_request_arrives() {
    let mut world = World::new();
    world.server.shell.workspaces(3, 0);
    let (shell, _, lost) = client(&mut world);
    // Before the global is bound, a request is dropped.
    shell.request(&Request::SetOverview(true));
    world.pump();
    for request in [
        Request::SetOverview(true),
        Request::SetOverview(false),
        // No Wayland string carries a NUL: dropped, and the next arrives.
        Request::ActivateApplication("test.atomos\0Files".to_owned()),
        Request::ActivateApplication("test.atomos.Files".to_owned()),
        Request::ActivateWindow(4),
        Request::CloseWindow(5),
        Request::SwitchWorkspace(2),
        Request::MoveWindowToWorkspace(4, 1),
        Request::OverviewAreas(
            Area {
                x: 0,
                y: 100,
                width: 1024,
                height: 400,
            },
            Area::default(),
            Area {
                x: 300,
                y: 520,
                width: 424,
                height: 80,
            },
        ),
    ] {
        shell.request(&request);
    }
    world.pump();
    assert_eq!(
        world.server.asked,
        [
            "overview true",
            "overview false",
            "activate test.atomos.Files",
            "activate window 4",
            "close 5",
            "workspace 2",
            "move 4 to 1",
            "areas Some(Area { x: 0, y: 100, width: 1024, height: 400 }) None \
             Some(Area { x: 300, y: 520, width: 424, height: 80 })",
        ]
    );
    assert!(!lost.get());
}

fn the_close_dialog_s_choices_arrive() {
    // The close dialog's component: told the window, its state shows the
    // dialog; each choice arrives at the compositor's handler as sent.
    let mut world = World::new();
    world.role = ShellRole::CloseDialog;
    assert_eq!(
        world.server.shell.window(
            6,
            &world.application,
            &server_window("test.atomos.Files", "Home")
        ),
        Ok(())
    );
    world.server.shell.close_dialog(6);
    let (shell, told, lost) = client(&mut world);
    world.pump();
    let (desktop, changes) = told.borrow().last().cloned().expect("the whole state told");
    assert!(changes.close_dialog);
    assert_eq!(desktop.close_dialog().map(|(window, _)| window), Some(6));
    shell.request(&Request::WaitForWindow(6));
    shell.request(&Request::ForceQuitWindow(6));
    world.pump();
    assert_eq!(world.server.asked, ["wait for 6", "force quit 6"]);
    assert!(!lost.get());
}

fn an_ended_connection() {
    let mut world = World::new();
    let (shell, _, lost) = client(&mut world);
    world.pump();
    assert!(shell.is_bound());
    // A request out of range -- an area of a negative size -- ends the
    // component, as the protocol says.
    let negative = Area {
        x: 0,
        y: 0,
        width: -1,
        height: 10,
    };
    shell.request(&Request::OverviewAreas(
        negative,
        Area::default(),
        Area::default(),
    ));
    world.pumped_until("the connection's end heard", Timeout::Answer, |_| {
        lost.get()
    });
    // Ended, a request goes nowhere.
    shell.request(&Request::SetOverview(true));
}

/// Requirement: a component the compositor grants no role -- a process
/// of no component's unit, served as a public client -- ends, said, rather
/// than showing a desktop it is never told (D-20261222-2030,
/// D-20261222-2030). Technique: state transition, the registry's
/// first answer completed without the global. Oracle: the access table,
/// which shows a public client no `atomos_desktop_shell_v1`.
fn a_connection_granted_no_role_ends_the_component() {
    let mut world = World::new();
    let lost = Rc::new(RefCell::new(None));
    let recorded = lost.clone();
    let shell = Shell::connect(
        world.served_as(ClientAccess::public()),
        Box::new(|_, _| panic!("a component granted no role was told the desktop")),
        Box::new(move |error| *recorded.borrow_mut() = Some(atomos_error::said(error))),
    )
    .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    world.pumped_until(
        "the registry's first answer did not end the component:",
        Timeout::Answer,
        |_| lost.borrow().is_some(),
    );
    assert!(!shell.is_bound());
    assert_eq!(
        lost.borrow().as_deref(),
        Some(
            "the compositor granted this process no role of the desktop shell's: it grants one \
             to a component's own unit alone"
        )
    );
    assert_eq!(world.server.bound, 0);
}

/// A wire message of the Wayland protocol: `object`'s event or request
/// `opcode` with `arguments`, each already in the wire's words.
fn message(object: u32, opcode: u32, arguments: &[u8]) -> Vec<u8> {
    let size = u32::try_from(8 + arguments.len()).unwrap_or(u32::MAX);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&object.to_ne_bytes());
    bytes.extend_from_slice(&((size << 16) | opcode).to_ne_bytes());
    bytes.extend_from_slice(arguments);
    bytes
}

/// A string argument on the wire: its length with the NUL, the bytes, the
/// NUL, padded to a word.
fn string(text: &str) -> Vec<u8> {
    let length = u32::try_from(text.len() + 1).unwrap_or(u32::MAX);
    let mut bytes = length.to_ne_bytes().to_vec();
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(0);
    while bytes.len() % 4 != 0 {
        bytes.push(0);
    }
    bytes
}

/// A registry's `global` event: `name`, `interface`, version 1.
fn global(name: u32, interface: &str) -> Vec<u8> {
    let mut arguments = name.to_ne_bytes().to_vec();
    arguments.extend_from_slice(&string(interface));
    arguments.extend_from_slice(&1_u32.to_ne_bytes());
    // The registry is object 2: the client's first new object.
    message(2, 0, &arguments)
}

/// Reads one message the client sent and flushed: its object and opcode.
fn read_message(socket: &mut UnixStream) -> (u32, u32) {
    let mut object = [0_u8; 4];
    let mut word = [0_u8; 4];
    for part in [&mut object, &mut word] {
        socket
            .read_exact(part)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
    let object = u32::from_ne_bytes(object);
    let word = u32::from_ne_bytes(word);
    let mut rest = vec![0_u8; usize::try_from((word >> 16).saturating_sub(8)).unwrap_or(0)];
    socket
        .read_exact(&mut rest)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (object, word & 0xffff)
}

fn a_group_out_of_bounds() {
    // The compositor's end spoken by hand, as no compositor of ours would
    // speak it: an overview neither shown, shown with a window dragged,
    // nor left.
    let (mut compositor, ours) =
        UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Each request is read once the client flushed it, whole: a read that
    // finds nothing fails at once rather than waits.
    compositor
        .set_nonblocking(true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let lost = Rc::new(RefCell::new(None::<String>));
    let ended = lost.clone();
    let shell = Shell::connect(
        ours,
        Box::new(|_, _| panic!("a broken group was told")),
        Box::new(move |error| {
            ended.replace(Some(crate::said(error)));
        }),
    )
    .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    assert_eq!(format!("{shell:?}"), "Shell { .. }");
    // wl_display.get_registry, the new object 2, and wl_display.sync, the
    // callback 3, which answers whether a role was granted.
    assert_eq!(read_message(&mut compositor), (1, 1));
    assert_eq!(read_message(&mut compositor), (1, 0));
    // Another interface is passed over; the shell's first global is bound,
    // its second is not.
    let mut said = global(1, "wl_output");
    said.extend(global(2, "atomos_desktop_shell_v1"));
    said.extend(global(3, "atomos_desktop_shell_v1"));
    compositor
        .write_all(&said)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_undrained("the global bound", || shell.is_bound());
    // wl_registry.bind, the new object 4.
    assert_eq!(read_message(&mut compositor), (2, 0));
    // No wl_compositor, wl_shm or wp_viewporter offered: a caption is said
    // to the journal, and nothing is sent.
    shell.request(&Request::Caption {
        window: 5,
        icon: Some(picture((1, 1), 0xff)),
        title: None,
    });
    let mut nothing = [0_u8; 8];
    assert_eq!(
        compositor.read(&mut nothing).map_err(|error| error.kind()),
        Err(std::io::ErrorKind::WouldBlock)
    );
    let mut group = message(4, 1, &5_u32.to_ne_bytes());
    group.extend(message(
        4,
        3,
        &[3_u32.to_ne_bytes(), 256_i32.to_ne_bytes()].concat(),
    ));
    // `done`, the ninth event.
    group.extend(message(4, 8, &[]));
    compositor
        .write_all(&group)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_undrained("the connection's end", || lost.borrow().is_some());
    let said = lost.borrow().clone().unwrap_or_default();
    assert!(
        said.starts_with("the compositor broke the protocol"),
        "{said}"
    );
    drop(shell);
}

fn a_message_in_parts() {
    // The compositor's end spoken by hand: the registry's first message
    // split by the socket, as a large group may be.
    let (mut compositor, ours) =
        UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    compositor
        .set_nonblocking(true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let lost = Rc::new(RefCell::new(None::<String>));
    let ended = lost.clone();
    let shell = Shell::connect(
        ours,
        Box::new(|_, _| {}),
        Box::new(move |error| {
            ended.replace(Some(crate::said(error)));
        }),
    )
    .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    assert_eq!(read_message(&mut compositor), (1, 1));
    let said = global(2, "atomos_desktop_shell_v1");
    let (first, rest) = said.split_at(6);
    compositor
        .write_all(first)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The part makes the socket readable, and the component reads it as
    // its loop turns, until the socket is drained: it waits for the rest
    // rather than ending.
    drained();
    assert_eq!(*lost.borrow(), None);
    assert!(!shell.is_bound());
    compositor
        .write_all(rest)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_undrained("the global bound", || shell.is_bound());
    assert_eq!(*lost.borrow(), None);
}

fn dropped_unbound() {
    let mut world = World::new();
    let (shell, told, lost) = client(&mut world);
    assert!(!shell.is_bound());
    drop(shell);
    world.pump();
    assert!(told.borrow().is_empty());
    assert!(!lost.get());
}

fn a_started_component_speaks() {
    let mut world = World::new();
    world.server.shell.workspaces(2, 0);
    let socket = world.socket();
    let application = registered();
    let state: State = atomos_shell::application::start(
        &application,
        atomos_shell::role::Role::Switcher,
        Some(socket),
        &crate::fixture("data"),
        atomos_shell::handed::Handed::HERS,
    );
    world.pump();
    assert_eq!(
        world.server.shell.window(
            3,
            &world.application,
            &server_window("test.atomos.Music", "Albums")
        ),
        Ok(())
    );
    world.server.shell.switcher(Switching {
        windows: vec![3],
        chosen: 0,
    });
    world.pump();
    until_undrained("the switcher's entry", || state.switcher().n_items() == 1);
    state.switch_workspace(1);
    world.pump();
    assert_eq!(world.server.asked, ["workspace 1"]);
    for window in application.windows() {
        window.destroy();
    }
}

/// Requirement: the program, started as its unit starts it, connects to
/// the compositor's socket `WAYLAND_DISPLAY` names, and ends failed, said,
/// where the compositor there grants it no role -- its unit starts it again
/// after its waits, as after every end of its connection (D-20261222-2030).
/// Technique: the binary end to end on the headless display, a compositor
/// that serves no `atomos_desktop_shell_v1` to anybody. Oracle: the exit
/// status, and the entry of the compositor's connection lost, read by its
/// identity on the component's standard error, `<3>[name] `, naming the
/// role not granted.
fn a_component_process_on_a_display_that_grants_no_role_ends() {
    let mut said =
        tempfile::tempfile().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let child = crate::common::component::started_as_a_component(&["switcher"], said.as_fd());
    let status = crate::common::component::ended_within(&child, Timeout::Answer);
    let mut text = String::new();
    said.seek(std::io::SeekFrom::Start(0))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    said.read_to_string(&mut text)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(status, ChildStatus::Exited(1), "{text}");
    // An entry of the message at error, as the journal writes it on a
    // stream.
    let lost = |line: &str| {
        line.split_once("] ").is_some_and(|(_, said)| {
            said.contains("granted this process no role of the desktop shell's")
                && atomos_journal::entry::Entry::new(
                    Priority::Error,
                    &SHELL_COMPOSITOR_CONNECTION_LOST,
                    said,
                )
                .text()
                    == format!("{line}\n")
        })
    };
    assert!(text.lines().any(lost), "{text}");
}

/// Requirement: a component whose connection to the compositor ended ends
/// failed, so that its unit (`Restart=on-failure`) starts it again
/// (D-20261222-2030). Technique: fault injection, a socket whose other end
/// is closed. Oracle: the process's end is a failure whatever its
/// application said.
fn a_closed_socket_ends_the_component() {
    let application = crate::quitting();
    let (ours, theirs) =
        UnixStream::pair().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    drop(theirs);
    // The registry cannot be asked: the component ends, said to the
    // journal, and no request goes anywhere.
    let state = atomos_shell::application::start(
        &application,
        atomos_shell::role::Role::Switcher,
        Some(ours),
        &crate::fixture("data"),
        atomos_shell::handed::Handed::HERS,
    );
    state.switch_workspace(1);
    for window in application.windows() {
        window.destroy();
    }
    // Ended failed: the process ends with status 1 whatever its application
    // said, so that its unit (`Restart=on-failure`) starts it again.
    assert_eq!(
        atomos_shell::application::ended(glib::ExitCode::SUCCESS),
        glib::ExitCode::FAILURE
    );
}

/// A picture of `logical`'s size at a scale of 2, every pixel `byte`.
fn picture(logical: (i32, i32), byte: u8) -> Picture {
    let (width, height) = (logical.0 * 2, logical.1 * 2);
    Picture {
        width,
        height,
        logical,
        pixels: vec![byte; usize::try_from(width * height * 4).unwrap_or(0)],
    }
}

/// What `surface` shows: its buffer's size in pixels, the size it is
/// seen at, and whether its buffer is new; none for a surface whose buffer
/// was removed or never attached.
fn shown(surface: &WlSurface) -> Option<((i32, i32), (i32, i32))> {
    compositor::with_state(surface, |state| match &state.buffer {
        Some(BufferAssignment::New(held)) => {
            let size = compositor::buffer_size(held.buffer())?;
            let seen = state.viewport.destination?;
            Some(((size.width, size.height), (seen.width, seen.height)))
        }
        _ => None,
    })
    .flatten()
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification.
///
/// A caption handed, handed again and gone, against atomos-desktop-shell-v1.xml's
/// `set_caption` and the compositor's own server.
fn a_caption_arrives_as_two_surfaces_of_its_role() {
    let mut world = World::new();
    let (shell, _, lost) = client(&mut world);
    world.pump();
    assert!(shell.is_bound());
    // Equivalence classes of a caption handed: a window's first, with no
    // title; the same window's again, with one; and its caption gone.
    shell.request(&Request::Caption {
        window: 7,
        icon: Some(picture((4, 4), 0xff)),
        title: None,
    });
    world.pumped_until("the caption set", Timeout::Answer, |world| {
        !world.server.captions.is_empty()
    });
    assert_eq!(world.server.asked, ["caption 7"]);
    let (window, icon, title) = world.server.captions[0].clone();
    assert_eq!(window, 7);
    assert_ne!(icon.id(), title.id());
    assert_eq!(compositor::role(&icon), Some(Role::Caption));
    assert_eq!(compositor::role(&title), Some(Role::Caption));
    assert_eq!(shown(&icon), Some(((8, 8), (4, 4))));
    assert_eq!(shown(&title), None);
    // Drawn again, the caption keeps its surfaces: only their buffers
    // change, and the compositor is not told it anew.
    shell.request(&Request::Caption {
        window: 7,
        icon: Some(picture((4, 4), 0x80)),
        title: Some(picture((30, 10), 0xff)),
    });
    world.pumped_until("the title shown", Timeout::Answer, |_| {
        shown(&title).is_some()
    });
    assert_eq!(shown(&title), Some(((60, 20), (30, 10))));
    assert_eq!(world.server.captions.len(), 1);
    // Gone, both its surfaces are destroyed.
    shell.request(&Request::CaptionGone(7));
    world.pumped_until("the surfaces destroyed", Timeout::Answer, |world| {
        world.server.destroyed.len() == 2
    });
    assert!(world.server.destroyed.contains(&icon) && world.server.destroyed.contains(&title));
    // A caption gone that was never handed is nothing to do.
    shell.request(&Request::CaptionGone(8));
    world.pump();
    assert_eq!(world.server.destroyed.len(), 2);
    assert!(!lost.get());
}
