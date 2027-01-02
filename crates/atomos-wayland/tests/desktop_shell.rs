// SPDX-License-Identifier: Apache-2.0

//! `atomos_desktop_shell_v1` over the wire, the clients served as the compositor
//! serves them (`atomos_wayland::clients`): the global seen by the shell's
//! own connections alone, the whole state told to a component bound late in
//! pieces as it reads and closed by one `done`, what changed told once as
//! it is now, the bounds, a component that reads slowly or not at all, and
//! every request handed on with its values checked.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use atomos_event_loop::EventLoop;
use atomos_syscall::net::sockopt::socket_send_buffer_size;
use atomos_wayland::access::ClientAccess;
use atomos_wayland::clients::Clients;
use atomos_wayland::shell::{
    APP_ID_BYTES, Area, CAPTION_ENTRIES, PIECE_BYTES, SWITCHER_ENTRIES, ShellHandler, ShellState,
    Switching, TITLE_BYTES, TOLD_WINDOWS, TOLD_WINDOWS_PER_CLIENT, Untold, Window,
};
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1::{
    self, AtomosDesktopShellV1,
};
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use atomos_wayland_server::ClientId;
use atomos_wayland_server::Display;
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle};

/// Rounds of the pump: a request, its answer, and one more.
const ROUNDS: usize = 4;

/// The most turns a component that reads is told the whole state in: far
/// more than the pieces of the largest state, each one turn.
const TURNS: usize = 4096;

/// A component of the shell, as the compositor inserts one: the top bar's
/// role, which the access table gives the protocol's global.
fn component() -> Arc<ClientAccess> {
    Arc::new(ClientAccess::shell(ShellRole::Panel))
}

/// A client of the public socket.
fn stranger() -> Arc<ClientAccess> {
    Arc::new(ClientAccess::public())
}

/// The compositor's side: the state, and each request it was handed, as a
/// line.
struct Server {
    shell: ShellState,
    asked: Vec<String>,
    /// Each binding made and gone, as the handler was told of it.
    bindings: Vec<String>,
}

impl ShellHandler for Server {
    fn shell_state(&mut self) -> &mut ShellState {
        &mut self.shell
    }

    fn bound(&mut self) {
        let bound = self.shell.is_bound();
        self.bindings
            .push(format!("bound, another bound before: {bound}"));
    }

    fn unbound(&mut self) {
        let bound = self.shell.is_bound();
        self.bindings
            .push(format!("unbound, another left: {bound}"));
    }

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
        windows: Option<Area>,
        strip: Option<Area>,
        dock: Option<Area>,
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

    // No surface is made on this display, which serves no wl_compositor:
    // a caption is set in tests/surface.rs.
    fn set_caption(&mut self, window: u32, _icon: WlSurface, _title: WlSurface) {
        self.asked.push(format!("caption {window}"));
    }
}

atomos_wayland::delegate_shell!(Server);

/// What a client heard: the globals, and each event of the protocol as a
/// line.
#[derive(Debug, Default)]
struct Heard {
    globals: Vec<(u32, String)>,
    events: Vec<String>,
}

impl Dispatch<WlRegistry, ()> for Heard {
    fn event(
        state: &mut Self,
        _registry: &WlRegistry,
        event: wl_registry::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name, interface, ..
        } = event
        {
            state.globals.push((name, interface));
        }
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
        state.events.push(match event {
            atomos_desktop_shell_v1::Event::Window {
                window,
                app_id,
                title,
                workspace,
                attention,
                program,
            } => {
                let wanting = if attention == 1 { " attention" } else { "" };
                let of = if program == 0 {
                    String::new()
                } else {
                    format!(" program {program}")
                };
                format!("window {window} {app_id:?} {title:?} {workspace}{wanting}{of}")
            }
            atomos_desktop_shell_v1::Event::WindowClosed { window } => format!("closed {window}"),
            atomos_desktop_shell_v1::Event::Focus { window } => format!("focus {window}"),
            atomos_desktop_shell_v1::Event::Overview { shown, progress } => {
                format!("overview {shown} {progress}")
            }
            atomos_desktop_shell_v1::Event::Workspaces {
                count,
                active,
                position,
            } => {
                format!("workspaces {count} {active} {position}")
            }
            atomos_desktop_shell_v1::Event::Switcher { windows, chosen } => {
                let windows: Vec<u32> = windows
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|bytes| u32::from_ne_bytes(*bytes))
                    .collect();
                format!("switcher {windows:?} {chosen}")
            }
            atomos_desktop_shell_v1::Event::CloseDialog { window } => {
                format!("close dialog {window}")
            }
            atomos_desktop_shell_v1::Event::Captions { windows } => {
                let pairs: Vec<(u32, u32)> = windows
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|bytes| {
                        let (window, width) = bytes.split_at(4);
                        let word =
                            |part: &[u8]| u32::from_ne_bytes(part.try_into().expect("four bytes"));
                        (word(window), word(width))
                    })
                    .collect();
                format!("captions {pairs:?}")
            }
            atomos_desktop_shell_v1::Event::Done => "done".to_owned(),
        });
    }
}

/// One client of the display.
struct Peer {
    connection: Connection,
    queue: EventQueue<Heard>,
    heard: Heard,
    registry: WlRegistry,
    /// Its identity on the display.
    id: ClientId,
}

/// The display, its state, its clients, served as the compositor serves
/// them, and an application's connection, whose windows the state tells.
struct World {
    display: Display<Server>,
    clients: Clients,
    /// The compositor's one loop, the clients' sockets its sources.
    event_loop: EventLoop<()>,
    server: Server,
    application: ClientId,
    /// The application's end, held so that it stays connected.
    _application_end: UnixStream,
}

impl World {
    fn new() -> Self {
        let display = Display::<Server>::new(atomos_wayland::quota::IDS);
        let shell = ShellState::new::<Server>(&display.handle());
        let mut clients = Clients::new();
        let event_loop = EventLoop::new().expect("a loop");
        clients
            .serve_on(&event_loop.handle())
            .expect("the clients served on the loop");
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let application = clients
            .insert(&mut display.handle(), ours, stranger())
            .expect("the application served")
            .id();
        Self {
            display,
            clients,
            event_loop,
            server: Server {
                shell,
                asked: Vec::new(),
                bindings: Vec::new(),
            },
            application,
            _application_end: theirs,
        }
    }

    /// A client inserted with `data`, its registry asked.
    fn peer(&mut self, data: Arc<ClientAccess>) -> Peer {
        let (theirs, ours) = UnixStream::pair().expect("a socket pair");
        let id = self
            .clients
            .insert(&mut self.display.handle(), theirs, data)
            .expect("the client served")
            .id();
        let connection = Connection::from_socket(ours).expect("the client connected");
        let queue = connection.new_event_queue();
        let registry = connection.display().get_registry(&queue.handle(), ());
        let mut peer = Peer {
            connection,
            queue,
            heard: Heard::default(),
            registry,
            id,
        };
        self.pump(&mut peer);
        peer
    }

    /// The global bound by `peer`, as the registry named it to it, or as
    /// the one name the display has where it named none.
    fn bind(&mut self, peer: &mut Peer) -> AtomosDesktopShellV1 {
        let name = peer
            .heard
            .globals
            .iter()
            .find(|(_, interface)| interface == AtomosDesktopShellV1::interface().name)
            .map_or(1, |(name, _)| *name);
        let shell = peer.registry.bind::<AtomosDesktopShellV1, (), Heard>(
            name,
            1,
            &peer.queue.handle(),
            (),
        );
        self.pump(peer);
        shell
    }

    /// The compositor's side of one turn: every client the loop names
    /// ready dispatched, each component told its next piece where its
    /// connection has room, and everything queued sent.
    fn turn(&mut self) {
        self.event_loop
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("the loop turned");
        self.clients
            .dispatch(&mut self.display, &mut self.server)
            .expect("the display dispatched its clients");
        let handle = self.display.handle();
        let clients = &self.clients;
        self.server
            .shell
            .tell(|client| clients.room(&handle, client));
        let _ = self.display.flush_clients();
    }

    /// Both sides pumped until each handled what the other said.
    fn pump(&mut self, peer: &mut Peer) {
        for _ in 0..ROUNDS {
            let _ = peer.connection.flush();
            self.turn();
            read(peer);
        }
    }

    /// What `peer` heard since it was last asked, taken.
    fn heard(&mut self, peer: &mut Peer) -> Vec<String> {
        self.pump(peer);
        std::mem::take(&mut peer.heard.events)
    }

    /// What `peer` heard until it had nothing more to be told and read all
    /// that reached it, taken: pumped a turn at a time, at most [`TURNS`].
    /// The client reads at most its buffer, 4 KiB, a read.
    fn told_whole(&mut self, peer: &mut Peer) -> Vec<String> {
        for _ in 0..TURNS {
            let heard = peer.heard.events.len();
            self.pump(peer);
            if !self.server.shell.waiting().contains(&peer.id) && peer.heard.events.len() == heard {
                return std::mem::take(&mut peer.heard.events);
            }
        }
        panic!("the component was not told everything in {TURNS} turns");
    }

    /// The window `window` of the application shown as `shown`, told.
    fn shown(&mut self, window: u32, shown: &Window) {
        let application = self.application.clone();
        assert_eq!(
            self.server.shell.window(window, &application, shown),
            Ok(())
        );
    }
}

/// What reached `peer`'s socket, read and dispatched.
fn read(peer: &mut Peer) {
    if let Some(guard) = peer.queue.prepare_read() {
        let _ = guard.read();
    }
    let _ = peer.queue.dispatch_pending(&mut peer.heard);
}

/// The longest identifier and the longest title told, of one character.
fn longest() -> Window {
    Window {
        app_id: WireString::new(&"a".repeat(APP_ID_BYTES)).expect("no NUL"),
        title: WireString::new(&"t".repeat(TITLE_BYTES)).expect("no NUL"),
        workspace: 0,
        attention: true,
        program: u32::MAX,
    }
}

/// What a component knows once it applied `lines` group by group, each at
/// its `done`: the windows, and the last of each value.
#[derive(Debug, PartialEq, Eq, Default)]
struct View {
    windows: BTreeMap<u32, String>,
    values: BTreeMap<String, String>,
}

/// The view `lines` leave a component that started knowing nothing, and
/// the groups they were in; a group with one window or value twice, or a
/// line after the last `done`, fails.
fn applied(lines: &[String]) -> (View, usize) {
    let mut view = View::default();
    let mut groups = 0;
    let mut group: Vec<&String> = Vec::new();
    for line in lines {
        if line != "done" {
            group.push(line);
            continue;
        }
        let mut keys = BTreeSet::new();
        for event in group.drain(..) {
            let words: Vec<&str> = event.splitn(3, ' ').collect();
            let key = match words[0] {
                "window" | "closed" => format!("window {}", words[1]),
                value => value.to_owned(),
            };
            assert!(keys.insert(key), "told twice in one group: {event}");
            let number = || words[1].parse::<u32>().expect("a number");
            match words[0] {
                "window" => {
                    view.windows.insert(number(), words[2].to_owned());
                }
                "closed" => {
                    view.windows.remove(&number());
                }
                value => {
                    view.values.insert(value.to_owned(), words[1..].join(" "));
                }
            }
        }
        groups += 1;
    }
    assert!(group.is_empty(), "lines after the last done: {group:?}");
    (view, groups)
}

fn window(app_id: &str, title: &str, workspace: u32) -> Window {
    Window {
        app_id: WireString::new(app_id).expect("no NUL"),
        title: WireString::new(title).expect("no NUL"),
        workspace,
        attention: false,
        program: 0,
    }
}

#[test]
fn the_global_is_the_shell_s_alone() {
    let mut world = World::new();
    let component = world.peer(component());
    let mut stranger = world.peer(stranger());
    let named = |peer: &Peer| {
        peer.heard
            .globals
            .iter()
            .any(|(_, interface)| interface == "atomos_desktop_shell_v1")
    };
    assert!(named(&component));
    assert!(!named(&stranger));
    // Binding it by guessing its name ends the stranger.
    let _ = world.bind(&mut stranger);
    let error = stranger
        .connection
        .protocol_error()
        .expect("the stranger was ended");
    // On the registry, as libwayland's `registry_bind` posts it.
    assert_eq!(error.object_interface, "wl_registry");
    assert_eq!(world.server.asked, Vec::<String>::new());
}

#[test]
fn a_component_bound_late_is_told_everything_in_one_group() {
    let mut world = World::new();
    world.shown(7, &window("de.ts13.atomos.Clocks", "Clocks", 0));
    world.shown(9, &window("", "", 1));
    world.server.shell.workspaces(3, 1);
    // Half way from the second workspace to the third; told again, the
    // same, it changes nothing.
    world.server.shell.workspace_position(384);
    world.server.shell.workspace_position(384);
    world.server.shell.focus(7);
    world.server.shell.overview(true);
    // Wholly open; told again, the same, it changes nothing.
    world.server.shell.overview_progress(256);
    world.server.shell.overview_progress(256);
    world.server.shell.switcher(Switching {
        windows: vec![9, 7],
        chosen: 1,
    });
    world.server.shell.close_dialog(7);
    let mut component = world.peer(component());
    let _shell = world.bind(&mut component);
    assert_eq!(
        world.heard(&mut component),
        [
            "window 7 \"de.ts13.atomos.Clocks\" \"Clocks\" 0",
            "window 9 \"\" \"\" 1",
            "workspaces 3 1 1.5",
            "focus 7",
            "overview 1 1",
            "switcher [9, 7] 1",
            "close dialog 7",
            "captions []",
            "done",
        ]
    );
    let _ = world.server.shell.global();
}

#[test]
fn what_changed_between_two_turns_is_told_once_as_it_is_now_in_one_group() {
    // State transitions of each kind of the state, several in one turn,
    // the same value again, and a change and its undoing; the oracle is
    // the protocol's (atomos-desktop-shell-v1.xml): a group holds the newest state
    // of each thing that changed, once, and is closed by done.
    let mut world = World::new();
    let mut first = world.peer(component());
    let _first_shell = world.bind(&mut first);
    let mut second = world.peer(component());
    let _second_shell = world.bind(&mut second);
    let _ = world.heard(&mut first);
    let _ = world.heard(&mut second);
    let clocks = window("de.ts13.atomos.Clocks", "Clocks", 0);
    world.shown(1, &clocks);
    // The same again is no change; the last title is the one told.
    world.shown(1, &clocks);
    world.shown(1, &window("de.ts13.atomos.Clocks", "Alarms", 0));
    let shell = &mut world.server.shell;
    shell.focus(1);
    shell.focus(1);
    shell.overview(true);
    shell.workspaces(1, 0);
    shell.workspaces(2, 0);
    shell.switcher(Switching {
        windows: vec![1],
        chosen: 0,
    });
    let expected = [
        "window 1 \"de.ts13.atomos.Clocks\" \"Alarms\" 0",
        "workspaces 2 0 0",
        "focus 1",
        "overview 1 0",
        "switcher [1] 0",
        "done",
    ];
    assert_eq!(world.heard(&mut first), expected);
    assert_eq!(world.heard(&mut second), expected);

    // The next turn: the switcher left, the overview shown and left again
    // -- which changed nothing told.
    let shell = &mut world.server.shell;
    shell.switcher(Switching::default());
    shell.overview(false);
    shell.overview(true);
    let expected = ["overview 1 0", "switcher [] 0", "done"];
    assert_eq!(world.heard(&mut first), expected);
    assert_eq!(world.heard(&mut second), expected);

    // A window dragged in the overview, and let go: a turn each; told
    // again, the same, it changes nothing.
    world.server.shell.window_dragged(true);
    world.server.shell.window_dragged(true);
    assert_eq!(world.heard(&mut first), ["overview 2 0", "done"]);
    world.server.shell.window_dragged(false);
    assert_eq!(world.heard(&mut first), ["overview 1 0", "done"]);
    assert_eq!(
        world.heard(&mut second),
        ["overview 2 0", "done", "overview 1 0", "done"]
    );

    // The overview opening: how far, told at each turn it changed, the
    // newest alone.
    world.server.shell.overview_progress(64);
    world.server.shell.overview_progress(128);
    assert_eq!(world.heard(&mut first), ["overview 1 0.5", "done"]);
    world.server.shell.overview_progress(128);
    world.server.shell.overview_progress(256);
    assert_eq!(world.heard(&mut first), ["overview 1 1", "done"]);
    assert_eq!(
        world.heard(&mut second),
        ["overview 1 0.5", "done", "overview 1 1", "done"]
    );

    // The close dialog over the window, asked twice and told once, then
    // taken away.
    let shell = &mut world.server.shell;
    shell.close_dialog(1);
    shell.close_dialog(1);
    assert_eq!(shell.told_close_dialog(), 1);
    assert_eq!(world.heard(&mut first), ["close dialog 1", "done"]);
    assert_eq!(world.heard(&mut second), ["close dialog 1", "done"]);
    world.server.shell.close_dialog(0);
    assert_eq!(world.heard(&mut first), ["close dialog 0", "done"]);
    assert_eq!(world.heard(&mut second), ["close dialog 0", "done"]);

    // A window not told closes silently, and one shown and closed between
    // two turns is never told.
    let shell = &mut world.server.shell;
    shell.window_closed(1);
    shell.window_closed(1);
    shell.window_closed(42);
    world.shown(2, &clocks);
    world.server.shell.window_closed(2);
    assert_eq!(world.heard(&mut first), ["closed 1", "done"]);
    assert_eq!(world.heard(&mut second), ["closed 1", "done"]);
    // Nothing changed, nothing told.
    assert_eq!(world.heard(&mut first), Vec::<String>::new());
}

#[test]
fn the_state_is_bounded_in_all_and_for_each_client() {
    // Boundaries: an identifier and a title one byte past their bounds;
    // one client's windows to its bound and one past; the whole to its
    // bound and one past, of a client below its own. Oracle: the bounds'
    // definitions, and what the component is told is what was told.
    let mut world = World::new();
    let mut component = world.peer(component());
    let _shell = world.bind(&mut component);
    let _ = world.heard(&mut component);
    let long = format!("{}{}", "x".repeat(TITLE_BYTES), "y");
    world.shown(1, &window(&long, &long, 0));
    let app_id = "x".repeat(APP_ID_BYTES);
    let title = "x".repeat(TITLE_BYTES);
    let mut told = world.heard(&mut component);
    assert_eq!(
        told,
        [
            format!("window 1 {app_id:?} {title:?} 0"),
            "done".to_owned()
        ]
    );
    // The application up to its bound; the one past is not told, a window
    // of it told already still changes, and another client's is told.
    let per_client = u32::try_from(TOLD_WINDOWS_PER_CLIENT).expect("a number");
    for number in 2..=per_client {
        world.shown(number, &window("a", "", 0));
    }
    let application = world.application.clone();
    let shell = &mut world.server.shell;
    assert_eq!(
        shell.window(per_client + 1, &application, &window("a", "", 0)),
        Err(Untold::Client)
    );
    world.shown(2, &window("b", "", 0));
    let mut others: Vec<(ClientId, UnixStream)> = Vec::new();
    let mut number = per_client + 1;
    while number <= u32::try_from(TOLD_WINDOWS).expect("a number") {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let other = world
            .clients
            .insert(&mut world.display.handle(), ours, stranger())
            .expect("another application")
            .id();
        for _ in 0..TOLD_WINDOWS_PER_CLIENT {
            if number > u32::try_from(TOLD_WINDOWS).expect("a number") {
                break;
            }
            assert_eq!(
                world
                    .server
                    .shell
                    .window(number, &other, &window("c", "", 0)),
                Ok(())
            );
            number += 1;
        }
        others.push((other, theirs));
    }
    // The whole is told: a window of a client below its own bound is not.
    let (ours, _theirs) = UnixStream::pair().expect("a socket pair");
    let late = world
        .clients
        .insert(&mut world.display.handle(), ours, stranger())
        .expect("a late application")
        .id();
    assert_eq!(
        world
            .server
            .shell
            .window(number, &late, &window("d", "", 0)),
        Err(Untold::Desktop)
    );
    // A client holds the windows told and refused of it, and no other's.
    let (ours, _theirs) = UnixStream::pair().expect("a socket pair");
    let silent = world
        .clients
        .insert(&mut world.display.handle(), ours, stranger())
        .expect("an application that shows nothing")
        .id();
    assert!(world.server.shell.holds(&application));
    assert!(world.server.shell.holds(&late));
    assert!(!world.server.shell.holds(&silent));
    // A window closed makes room for the next of its client's.
    world.server.shell.window_closed(per_client);
    world.shown(per_client + 1, &window("a", "", 0));
    told.extend(world.told_whole(&mut component));
    let (view, groups) = applied(&told);
    assert!(component.connection.protocol_error().is_none());
    assert!(groups > 2, "told in more than one piece");
    let missing: Vec<u32> = (1..=u32::try_from(TOLD_WINDOWS).expect("a number"))
        .filter(|number| *number != per_client && !view.windows.contains_key(number))
        .collect();
    assert_eq!(missing, Vec::<u32>::new());
    assert_eq!(view.windows.len(), TOLD_WINDOWS - 1);
    assert_eq!(
        view.windows.get(&2).map(String::as_str),
        Some("\"b\" \"\" 0")
    );
    assert!(!view.windows.contains_key(&per_client));
    assert!(view.windows.contains_key(&(per_client + 1)));
}

#[test]
fn a_component_that_binds_without_reading_beside_the_most_windows_of_the_longest_titles_is_told_them_all_once_it_reads()
 {
    // Boundary of the state's size against the connection's: every window
    // the state tells of, each with the longest identifier and title --
    // some 5 MB, where the socket holds some 200 KiB and the backend 4 KiB
    // more. The component binds -- reading the answers to its registry and
    // its binding, and the first pieces with them -- and then reads nothing
    // for a thousand turns: it is not ended, and has no room; once it
    // reads it is told the whole state in one group. Oracle: the
    // protocol's promise (the whole state, closed by one done), and the
    // state as it was told.
    let mut world = World::new();
    let mut held: Vec<(ClientId, UnixStream)> = Vec::new();
    let mut number = 1;
    while held.len() < TOLD_WINDOWS / TOLD_WINDOWS_PER_CLIENT {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        let client = world
            .clients
            .insert(&mut world.display.handle(), ours, stranger())
            .expect("an application")
            .id();
        for _ in 0..TOLD_WINDOWS_PER_CLIENT {
            assert_eq!(
                world.server.shell.window(number, &client, &longest()),
                Ok(())
            );
            number += 1;
        }
        held.push((client, theirs));
    }
    let mut component = world.peer(component());
    let _shell = world.bind(&mut component);
    // It reads nothing for a thousand turns.
    for _ in 0..1000 {
        world.turn();
    }
    assert!(world.server.shell.waiting().contains(&component.id));
    assert_eq!(
        world.clients.room(&world.display.handle(), &component.id),
        0
    );
    let told = world.told_whole(&mut component);
    assert!(component.connection.protocol_error().is_none());
    let (view, groups) = applied(&told);
    assert_eq!(groups, 1, "the whole state in one group");
    assert_eq!(view.windows.len(), TOLD_WINDOWS);
    let longest = longest();
    let shown = format!(
        "{:?} {:?} 0 attention program {}",
        longest.app_id,
        longest.title,
        u32::MAX
    );
    assert!(view.windows.values().all(|told| *told == shown));
}

#[test]
fn a_slow_component_is_told_the_newest_state_and_what_changed_meanwhile_once() {
    // State transitions while a component bound late reads now and then:
    // a window told and changed after, a window not told yet changed, one
    // not told yet closed, one told and closed, and new windows shown.
    // Oracle: the state as told, against what the component's groups
    // leave it knowing; each window once a group.
    let mut world = World::new();
    let count = 500;
    for number in 1..=count {
        world.shown(number, &longest());
    }
    let mut slow = world.peer(component());
    let _shell = world.bind(&mut slow);
    let mut heard = Vec::new();
    for turn in 0..40 {
        for _ in 0..8 {
            world.turn();
        }
        if turn % 4 == 0 {
            read(&mut slow);
            heard.append(&mut slow.heard.events);
        }
        // A window closed is not shown again: its number is never given
        // twice.
        let changed = (turn * 37) % count + 1;
        if !(turn > 10 && [2, count].contains(&changed)) {
            world.shown(
                changed,
                &window("org.example.Changed", &format!("turn {turn}"), 1),
            );
        }
        if turn == 10 {
            world.server.shell.window_closed(2);
            world.server.shell.window_closed(count);
        }
        if turn == 20 {
            world.shown(count + turn, &window("org.example.New", "", 0));
        }
    }
    heard.extend(world.told_whole(&mut slow));
    assert!(slow.connection.protocol_error().is_none());
    let (view, groups) = applied(&heard);
    assert!(groups >= 1);
    let mut component = world.peer(component());
    let _second = world.bind(&mut component);
    let (now, one) = applied(&world.told_whole(&mut component));
    assert_eq!(one, 1);
    assert_eq!(view, now, "the slow component knows the state as it is");
    assert!(!view.windows.contains_key(&2));
    assert!(!view.windows.contains_key(&count));
    assert!(view.windows.contains_key(&(count + 20)));
}

#[test]
fn a_component_that_never_reads_holds_no_more_than_a_quarter_of_its_send_buffer_and_a_piece_and_keeps_no_other_from_being_told()
 {
    // State transitions of two components, one that reads nothing beside
    // one that reads, while windows come and change: the first is sent
    // its pieces only while its socket has room, and never ended for what
    // it was not sent; the second is told everything. Then the first goes,
    // and is forgotten alone. Oracle: Linux's `unix_writable` against the
    // socket's own send buffer, and the state as it was told.
    let mut world = World::new();
    for number in 1..=400 {
        world.shown(number, &longest());
    }
    let mut silent = world.peer(component());
    let _silent_shell = world.bind(&mut silent);
    let mut reader = world.peer(component());
    let _reader_shell = world.bind(&mut reader);
    for turn in 0..200 {
        world.shown(
            turn % 400 + 1,
            &window("org.example.Busy", &format!("{turn}"), 0),
        );
        world.turn();
        read(&mut reader);
    }
    // What the silent one's socket holds: pieces were sent it only while at
    // most a quarter of its send buffer was unread -- the compositor's end
    // made with the same as its own -- so a quarter of it and one piece at
    // the most.
    assert!(world.server.shell.waiting().contains(&silent.id));
    let quarter = socket_send_buffer_size(silent.connection.backend().poll_fd())
        .expect("its send buffer")
        / 4;
    let unread = unread_bytes(&silent);
    assert!(
        unread > PIECE_BYTES && unread <= quarter + PIECE_BYTES,
        "{unread}"
    );
    let (view, _) = applied(&world.told_whole(&mut reader));
    assert_eq!(view.windows.len(), 400);
    assert!(reader.connection.protocol_error().is_none());
    // The silent one hangs up: forgotten, the other told on.
    let silent_id = silent.id.clone();
    drop(silent);
    world.shown(1, &window("org.example.After", "", 0));
    let heard = world.heard(&mut reader);
    assert_eq!(heard, ["window 1 \"org.example.After\" \"\" 0", "done"]);
    assert!(!world.server.shell.waiting().contains(&silent_id));
    assert!(!world.server.shell.waiting().contains(&reader.id));
}

#[test]
fn a_component_that_shuts_its_reading_is_ended_and_the_others_are_told_on() {
    // State transition of a component whose connection takes nothing any
    // more: it shut its reading, so its socket polls writable still while
    // what is sent it cannot be written. It is ended at the first flush
    // that fails and forgotten, its binding gone; another is told on.
    // Oracle: Linux's `shutdown(2)` and the protocol's state as told.
    let mut world = World::new();
    world.shown(1, &window("org.example.One", "", 0));
    let mut shut = world.peer(component());
    let _shut_shell = world.bind(&mut shut);
    let mut reader = world.peer(component());
    let _reader_shell = world.bind(&mut reader);
    let _ = world.told_whole(&mut reader);
    let socket = shut
        .connection
        .backend()
        .poll_fd()
        .try_clone_to_owned()
        .expect("the socket duplicated");
    UnixStream::from(socket)
        .shutdown(std::net::Shutdown::Read)
        .expect("its reading shut");
    for turn in 0..8 {
        world.shown(1, &window("org.example.One", &format!("{turn}"), 0));
        world.turn();
        read(&mut reader);
    }
    assert!(!world.server.shell.waiting().contains(&shut.id));
    assert_eq!(
        world.server.bindings.last().map(String::as_str),
        Some("unbound, another left: true")
    );
    let (view, _) = applied(&world.told_whole(&mut reader));
    assert_eq!(
        view.windows.get(&1).map(String::as_str),
        Some("\"org.example.One\" \"7\" 0")
    );
    world.shown(1, &window("org.example.After", "", 0));
    assert_eq!(
        world.heard(&mut reader),
        ["window 1 \"org.example.After\" \"\" 0", "done"]
    );
}

#[test]
fn a_window_refused_for_its_client_s_bound_is_told_as_shown_last_once_one_of_its_closes() {
    // State transition of a window past its client's bound: refused, then
    // changed while refused, then told as it was shown last once a window
    // of its client closes -- and the next one still refused. Oracle: the
    // state as told against the windows shown.
    let mut world = World::new();
    let per_client = u32::try_from(TOLD_WINDOWS_PER_CLIENT).expect("a count");
    for number in 1..=per_client {
        world.shown(number, &window("org.example.Many", "", 0));
    }
    let application = world.application.clone();
    let past = per_client + 1;
    for title in ["first", "last"] {
        assert_eq!(
            world
                .server
                .shell
                .window(past, &application, &window("org.example.Many", title, 0)),
            Err(Untold::Client)
        );
    }
    let mut component = world.peer(component());
    let _shell = world.bind(&mut component);
    let (view, _) = applied(&world.told_whole(&mut component));
    assert!(!view.windows.contains_key(&past));
    world.server.shell.window_closed(1);
    assert_eq!(
        world.heard(&mut component),
        [
            "closed 1".to_owned(),
            format!("window {past} \"org.example.Many\" \"last\" 0"),
            "done".to_owned()
        ]
    );
    assert_eq!(
        world
            .server
            .shell
            .window(past + 1, &application, &window("org.example.Many", "", 0)),
        Err(Untold::Client)
    );
    // A window refused that closes is forgotten: no place it frees.
    world.server.shell.window_closed(past + 1);
    world.server.shell.window_closed(2);
    assert_eq!(world.heard(&mut component), ["closed 2", "done"]);
}

/// The bytes waiting unread on `peer`'s socket, read and dropped: the
/// peer reads nothing of them after.
fn unread_bytes(peer: &Peer) -> usize {
    use std::io::Read as _;

    let socket = peer
        .connection
        .backend()
        .poll_fd()
        .try_clone_to_owned()
        .expect("the socket duplicated");
    let mut socket = UnixStream::from(socket);
    socket.set_nonblocking(true).expect("non-blocking");
    let mut unread = 0;
    let mut chunk = [0; 4096];
    while let Ok(count) = socket.read(&mut chunk) {
        if count == 0 {
            break;
        }
        unread += count;
    }
    unread
}

#[test]
fn the_switcher_is_told_in_one_message_however_many_entries_it_has() {
    let mut world = World::new();
    let mut component = world.peer(component());
    let _shell = world.bind(&mut component);
    let _ = world.heard(&mut component);
    // More entries than one message holds, the chosen one past the cut:
    // the most recent are told, and the choice the last of them.
    let entries = u32::try_from(2 * SWITCHER_ENTRIES).expect("a number");
    world.server.shell.switcher(Switching {
        windows: (1..=entries).collect(),
        chosen: entries - 1,
    });
    let told: Vec<u32> = (1..=u32::try_from(SWITCHER_ENTRIES).expect("a number")).collect();
    assert_eq!(
        world.heard(&mut component),
        [
            format!("switcher {told:?} {}", SWITCHER_ENTRIES - 1),
            "done".to_owned()
        ]
    );
    // The connection lives on: the next change is told.
    world.server.shell.switcher(Switching::default());
    assert_eq!(
        world.heard(&mut component),
        ["switcher [] 0".to_owned(), "done".to_owned()]
    );
}

/// Verifies: R21.7. Technique: boundary-value. Oracle: specification.
///
/// The captions wanted, as atomos-desktop-shell-v1.xml's `captions` says: each
/// window's number and its slot's width, told where they changed; more
/// than one message holds, the first `CAPTION_ENTRIES` told.
#[test]
fn the_captions_wanted_are_told_in_one_message_however_many_windows_there_are() {
    let mut world = World::new();
    world.shown(7, &window("de.ts13.atomos.Clocks", "Clocks", 0));
    let mut component = world.peer(component());
    let _shell = world.bind(&mut component);
    let _ = world.heard(&mut component);
    world.server.shell.captions(vec![(7, 120)]);
    world.server.shell.captions(vec![(7, 120)]);
    assert_eq!(
        world.heard(&mut component),
        ["captions [(7, 120)]".to_owned(), "done".to_owned()]
    );
    let entries = u32::try_from(2 * CAPTION_ENTRIES).expect("a number");
    let wanted: Vec<(u32, u32)> = (1..=entries).map(|window| (window + 1000, 80)).collect();
    world.server.shell.captions(wanted.clone());
    let told = &wanted[..CAPTION_ENTRIES];
    assert_eq!(
        world.heard(&mut component),
        [format!("captions {told:?}"), "done".to_owned()]
    );
    world.server.shell.captions(Vec::new());
    assert_eq!(
        world.heard(&mut component),
        ["captions []".to_owned(), "done".to_owned()]
    );
}

#[test]
fn every_request_is_handed_on_with_its_values_checked() {
    let mut world = World::new();
    world.server.shell.workspaces(2, 0);
    let mut component = world.peer(component());
    let shell = world.bind(&mut component);
    let _ = world.heard(&mut component);
    shell.set_overview(1);
    shell.set_overview(0);
    shell.activate_application(WireString::new("de.ts13.atomos.Calculator").expect("no NUL"));
    shell.activate_window(4);
    shell.close_window(5);
    shell.switch_workspace(1);
    shell.move_window_to_workspace(4, 0);
    // An index past the last workspace told is the handler's to ignore: it
    // may name one gone since, and is no protocol error.
    shell.switch_workspace(7);
    shell.move_window_to_workspace(4, 9);
    shell.set_overview_areas(0, 100, 1920, 800, 0, 60, 1920, 40, 700, 980, 520, 92);
    shell.set_overview_areas(0, 100, 1920, 800, 0, 0, 0, 0, 0, 0, 0, 0);
    // A click on the switcher's list is reported, never decided here.
    shell.click_switcher_application(6);
    shell.click_switcher_window(7);
    world.pump(&mut component);
    assert_eq!(
        world.server.asked,
        [
            "overview true",
            "overview false",
            "activate de.ts13.atomos.Calculator",
            "activate window 4",
            "close 5",
            "workspace 1",
            "move 4 to 0",
            "workspace 7",
            "move 4 to 9",
            "areas Some(Area { x: 0, y: 100, width: 1920, height: 800 }) \
             Some(Area { x: 0, y: 60, width: 1920, height: 40 }) \
             Some(Area { x: 700, y: 980, width: 520, height: 92 })",
            "areas Some(Area { x: 0, y: 100, width: 1920, height: 800 }) None None",
            "click application 6",
            "click window 7",
        ]
    );
    assert!(component.connection.protocol_error().is_none());
    shell.destroy();
    world.pump(&mut component);
    // A destroyed instance is told nothing more.
    world.server.shell.focus(3);
    assert_eq!(world.heard(&mut component), Vec::<String>::new());
}

/// The message `request` ended a fresh component of the top bar with, the
/// workspaces two, by the error `code`.
fn refused_as(
    code: atomos_desktop_shell_v1::Error,
    request: impl FnOnce(&AtomosDesktopShellV1),
) -> String {
    let mut world = World::new();
    world.server.shell.workspaces(2, 0);
    let mut component = world.peer(component());
    let shell = world.bind(&mut component);
    request(&shell);
    world.pump(&mut component);
    assert_eq!(world.server.asked, Vec::<String>::new());
    let error = component
        .connection
        .protocol_error()
        .expect("the component was ended");
    assert_eq!(
        (error.object_interface.as_str(), error.code),
        ("atomos_desktop_shell_v1", code as u32)
    );
    error.message
}

/// The message `request` ended a fresh component with, a value out of its
/// range.
fn refused(request: impl FnOnce(&AtomosDesktopShellV1)) -> String {
    refused_as(atomos_desktop_shell_v1::Error::InvalidValue, request)
}

#[test]
fn a_choice_in_the_close_dialog_is_handed_on_from_its_component_alone() {
    // The close dialog's component: each choice handed on as asked, the
    // window it names the handler's to match against the one told.
    let mut world = World::new();
    let mut dialog = world.peer(Arc::new(ClientAccess::shell(ShellRole::CloseDialog)));
    let shell = world.bind(&mut dialog);
    shell.wait_for_window(3);
    shell.force_quit_window(3);
    world.pump(&mut dialog);
    assert_eq!(world.server.asked, ["wait for 3", "force quit 3"]);
    assert!(dialog.connection.protocol_error().is_none());
    // Any other component asking either is ended, and nothing is handed on.
    assert_eq!(
        refused_as(atomos_desktop_shell_v1::Error::Unpermitted, |shell| shell
            .wait_for_window(3)),
        "wait_for_window is the close dialog's to ask, not the panel's"
    );
    assert_eq!(
        refused_as(atomos_desktop_shell_v1::Error::Unpermitted, |shell| shell
            .force_quit_window(3)),
        "force_quit_window is the close dialog's to ask, not the panel's"
    );
}

#[test]
fn a_value_out_of_range_ends_the_component() {
    assert_eq!(
        refused(|shell| shell.set_overview(2)),
        "set_overview takes 0 or 1, not 2"
    );
    assert_eq!(
        refused(|shell| shell.set_overview_areas(0, 0, -5, 10, 0, 0, 0, 0, 0, 0, 0, 0)),
        "an area of -5x10: no size is negative"
    );
    assert_eq!(
        refused(|shell| shell.set_overview_areas(0, 0, 5, 10, 0, 0, 3, -1, 0, 0, 0, 0)),
        "an area of 3x-1: no size is negative"
    );
    assert_eq!(
        refused(|shell| shell.set_overview_areas(0, 0, 5, 10, 0, 0, 3, 1, 0, 0, -2, 4)),
        "an area of -2x4: no size is negative"
    );
}

#[test]
fn the_handler_is_told_each_binding_before_the_state_and_the_last_one_gone() {
    // State transition over the bindings (none, one, two, one, none); the
    // oracle is the trait's contract: `bound` comes before the whole state
    // is told, so that a handler that keeps nothing while none is bound
    // brings it up to date there, and `unbound` after the binding is gone.
    let mut world = World::new();
    assert!(!world.server.shell.is_bound());
    let mut first = world.peer(component());
    let first_shell = world.bind(&mut first);
    let _ = world.heard(&mut first);
    assert!(world.server.shell.is_bound());
    let mut second = world.peer(component());
    let second_shell = world.bind(&mut second);
    let _ = world.heard(&mut second);
    first_shell.destroy();
    let _ = world.heard(&mut first);
    second_shell.destroy();
    let _ = world.heard(&mut second);
    assert!(!world.server.shell.is_bound());
    assert_eq!(
        world.server.bindings,
        [
            "bound, another bound before: false",
            "bound, another bound before: true",
            "unbound, another left: true",
            "unbound, another left: false",
        ]
    );
}

#[test]
fn what_was_told_is_forgotten_whole() {
    let mut world = World::new();
    world.shown(3, &window("de.ts13.atomos.Clocks", "Clocks", 1));
    let shell = &mut world.server.shell;
    shell.workspaces(2, 1);
    shell.focus(3);
    shell.overview(true);
    shell.switcher(Switching {
        windows: vec![3],
        chosen: 0,
    });
    shell.forget_told();
    // Forgotten: a component bound now is told the state as `new` made it.
    let mut component = world.peer(component());
    let _shell = world.bind(&mut component);
    assert_eq!(
        world.heard(&mut component),
        [
            "workspaces 1 0 0",
            "focus 0",
            "overview 0 0",
            "switcher [] 0",
            "close dialog 0",
            "captions []",
            "done",
        ]
    );
}
