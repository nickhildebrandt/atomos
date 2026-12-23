// SPDX-License-Identifier: Apache-2.0

//! `atomos_shell_v1` over the wire: the global seen by the shell's own
//! connections alone, the whole state told to a component bound late, each
//! change told once and closed by `done`, the bounds, and every request
//! handed on with its values checked.

use std::collections::BTreeMap;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use atomos_wayland::access::ClientAccess;
use atomos_wayland::shell::{
    APP_ID_BYTES, Area, SWITCHER_ENTRIES, ShellHandler, ShellState, Switching, TITLE_BYTES,
    TOLD_WINDOWS, Window,
};
use atomos_wayland_protocols::atomos_shell::client::atomos_shell_v1::{self, AtomosShellV1};
use atomos_wayland_protocols::role::ShellRole;
use wayland_client::protocol::wl_registry::{self, WlRegistry};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle};
use wayland_server::Display;

/// Rounds of the pump: a request, its answer, and one more.
const ROUNDS: usize = 4;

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

    fn set_overview_areas(&mut self, windows: Option<Area>, strip: Option<Area>) {
        self.asked.push(format!("areas {windows:?} {strip:?}"));
    }

    fn wait_for_window(&mut self, window: u32) {
        self.asked.push(format!("wait for {window}"));
    }

    fn force_quit_window(&mut self, window: u32) {
        self.asked.push(format!("force quit {window}"));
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

impl Dispatch<AtomosShellV1, ()> for Heard {
    fn event(
        state: &mut Self,
        _shell: &AtomosShellV1,
        event: atomos_shell_v1::Event,
        _data: &(),
        _connection: &Connection,
        _queue: &QueueHandle<Self>,
    ) {
        state.events.push(match event {
            atomos_shell_v1::Event::Window {
                window,
                app_id,
                title,
                workspace,
            } => format!("window {window} {app_id:?} {title:?} {workspace}"),
            atomos_shell_v1::Event::WindowClosed { window } => format!("closed {window}"),
            atomos_shell_v1::Event::Focus { window } => format!("focus {window}"),
            atomos_shell_v1::Event::Overview { shown } => format!("overview {shown}"),
            atomos_shell_v1::Event::Workspaces { count, active } => {
                format!("workspaces {count} {active}")
            }
            atomos_shell_v1::Event::Slot {
                window,
                x,
                y,
                width,
                height,
            } => format!("slot {window} {x},{y} {width}x{height}"),
            atomos_shell_v1::Event::Switcher { windows, chosen } => {
                let windows: Vec<u32> = windows
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|bytes| u32::from_ne_bytes(*bytes))
                    .collect();
                format!("switcher {windows:?} {chosen}")
            }
            atomos_shell_v1::Event::CloseDialog { window } => format!("close dialog {window}"),
            atomos_shell_v1::Event::Done => "done".to_owned(),
        });
    }
}

/// One client of the display.
struct Peer {
    connection: Connection,
    queue: EventQueue<Heard>,
    heard: Heard,
    registry: WlRegistry,
}

/// The display, its state, and clients of it.
struct World {
    display: Display<Server>,
    server: Server,
}

impl World {
    fn new() -> Self {
        let display = Display::<Server>::new().expect("a display");
        let shell = ShellState::new::<Server>(&display.handle());
        Self {
            display,
            server: Server {
                shell,
                asked: Vec::new(),
                bindings: Vec::new(),
            },
        }
    }

    /// A client inserted with `data`, its registry asked.
    fn peer(&mut self, data: Arc<ClientAccess>) -> Peer {
        let (theirs, ours) = UnixStream::pair().expect("a socket pair");
        let _ = self
            .display
            .handle()
            .insert_client(theirs, data)
            .expect("the client taken by the display");
        let connection = Connection::from_socket(ours).expect("the client connected");
        let queue = connection.new_event_queue();
        let registry = connection.display().get_registry(&queue.handle(), ());
        let mut peer = Peer {
            connection,
            queue,
            heard: Heard::default(),
            registry,
        };
        self.pump(&mut peer);
        peer
    }

    /// The global bound by `peer`, as the registry named it to it, or as
    /// the one name the display has where it named none.
    fn bind(&mut self, peer: &mut Peer) -> AtomosShellV1 {
        let name = peer
            .heard
            .globals
            .iter()
            .find(|(_, interface)| interface == AtomosShellV1::interface().name)
            .map_or(1, |(name, _)| *name);
        let shell =
            peer.registry
                .bind::<AtomosShellV1, (), Heard>(name, 1, &peer.queue.handle(), ());
        self.pump(peer);
        shell
    }

    /// Both sides pumped until each handled what the other said.
    fn pump(&mut self, peer: &mut Peer) {
        for _ in 0..ROUNDS {
            let _ = peer.connection.flush();
            self.display
                .dispatch_clients(&mut self.server)
                .expect("the display dispatched its clients");
            let _ = self.display.flush_clients();
            if let Some(guard) = peer.queue.prepare_read() {
                let _ = guard.read();
            }
            let _ = peer.queue.dispatch_pending(&mut peer.heard);
        }
    }

    /// What `peer` heard since it was last asked, taken.
    fn heard(&mut self, peer: &mut Peer) -> Vec<String> {
        self.pump(peer);
        std::mem::take(&mut peer.heard.events)
    }
}

fn window(app_id: &str, title: &str, workspace: u32) -> Window {
    Window {
        app_id: app_id.to_owned(),
        title: title.to_owned(),
        workspace,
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
            .any(|(_, interface)| interface == "atomos_shell_v1")
    };
    assert!(named(&component));
    assert!(!named(&stranger));
    // Binding it by guessing its name ends the stranger.
    let _ = world.bind(&mut stranger);
    let error = stranger
        .connection
        .protocol_error()
        .expect("the stranger was ended");
    assert_eq!(error.object_interface, "wl_display");
    assert_eq!(world.server.asked, Vec::<String>::new());
}

#[test]
fn a_component_bound_late_is_told_everything_at_once() {
    let mut world = World::new();
    assert!(
        world
            .server
            .shell
            .window(7, &window("de.ts13.atomos.Clocks", "Clocks", 0))
    );
    assert!(world.server.shell.window(9, &window("", "", 1)));
    world.server.shell.workspaces(3, 1);
    world.server.shell.focus(7);
    world.server.shell.overview(true);
    world.server.shell.slots(&BTreeMap::from([(
        7,
        Area {
            x: 10,
            y: 20,
            width: 300,
            height: 200,
        },
    )]));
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
            "slot 7 10,20 300x200",
            "workspaces 3 1",
            "focus 7",
            "overview 1",
            "switcher [9, 7] 1",
            "close dialog 7",
            "done",
        ]
    );
    let _ = world.server.shell.global();
}

#[test]
fn each_change_is_told_once_and_closed_by_done() {
    let mut world = World::new();
    let mut first = world.peer(component());
    let _first_shell = world.bind(&mut first);
    let mut second = world.peer(component());
    let _second_shell = world.bind(&mut second);
    let _ = world.heard(&mut first);
    let _ = world.heard(&mut second);
    let shell = &mut world.server.shell;
    let clocks = window("de.ts13.atomos.Clocks", "Clocks", 0);
    assert!(shell.window(1, &clocks));
    // The same again is no change.
    assert!(shell.window(1, &clocks));
    assert!(shell.window(1, &window("de.ts13.atomos.Clocks", "Alarms", 0)));
    shell.focus(1);
    shell.focus(1);
    shell.overview(true);
    shell.overview(true);
    shell.workspaces(1, 0);
    shell.workspaces(2, 0);
    let area = Area {
        x: 0,
        y: 0,
        width: 40,
        height: 30,
    };
    // A slot of a window not told is left out.
    shell.slots(&BTreeMap::from([(1, area), (5, area)]));
    shell.slots(&BTreeMap::from([(1, area)]));
    shell.slots(&BTreeMap::new());
    shell.slots(&BTreeMap::new());
    shell.slots(&BTreeMap::from([(1, area)]));
    shell.switcher(Switching {
        windows: vec![1],
        chosen: 0,
    });
    shell.switcher(Switching {
        windows: vec![1],
        chosen: 0,
    });
    shell.switcher(Switching::default());
    shell.close_dialog(1);
    shell.close_dialog(1);
    assert_eq!(shell.told_close_dialog(), 1);
    shell.close_dialog(0);
    // Closing it takes its slot with it; a window not told closes silently.
    shell.window_closed(1);
    shell.window_closed(1);
    shell.window_closed(42);
    shell.slots(&BTreeMap::new());
    let expected = [
        "window 1 \"de.ts13.atomos.Clocks\" \"Clocks\" 0",
        "done",
        "window 1 \"de.ts13.atomos.Clocks\" \"Alarms\" 0",
        "done",
        "focus 1",
        "done",
        "overview 1",
        "done",
        "workspaces 2 0",
        "done",
        "slot 1 0,0 40x30",
        "done",
        "slot 1 0,0 0x0",
        "done",
        "slot 1 0,0 40x30",
        "done",
        "switcher [1] 0",
        "done",
        "switcher [] 0",
        "done",
        "close dialog 1",
        "done",
        "close dialog 0",
        "done",
        "closed 1",
        "done",
    ];
    assert_eq!(world.heard(&mut first), expected);
    assert_eq!(world.heard(&mut second), expected);
}

#[test]
fn the_state_is_bounded() {
    let mut world = World::new();
    let mut component = world.peer(component());
    let _shell = world.bind(&mut component);
    let _ = world.heard(&mut component);
    let long = format!("{}{}", "x".repeat(TITLE_BYTES), "y");
    let shell = &mut world.server.shell;
    assert!(shell.window(1, &window(&long, &long, 0)));
    let heard = world.heard(&mut component);
    let app_id = "x".repeat(APP_ID_BYTES);
    let title = "x".repeat(TITLE_BYTES);
    assert_eq!(
        heard,
        [
            format!("window 1 {app_id:?} {title:?} 0"),
            "done".to_owned()
        ]
    );
    let shell = &mut world.server.shell;
    for number in 2..=u32::try_from(TOLD_WINDOWS).expect("a number") {
        assert!(shell.window(number, &window("a", "", 0)));
    }
    // One past the bound is not told; one told already still changes.
    assert!(!shell.window(u32::MAX, &window("a", "", 0)));
    assert!(shell.window(2, &window("b", "", 0)));
    let heard = world.heard(&mut component);
    assert_eq!(heard.len(), 2 * (TOLD_WINDOWS - 1) + 2);
    assert_eq!(heard[heard.len() - 2], "window 2 \"b\" \"\" 0");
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

#[test]
fn every_request_is_handed_on_with_its_values_checked() {
    let mut world = World::new();
    world.server.shell.workspaces(2, 0);
    let mut component = world.peer(component());
    let shell = world.bind(&mut component);
    let _ = world.heard(&mut component);
    shell.set_overview(1);
    shell.set_overview(0);
    shell.activate_application("de.ts13.atomos.Calculator".to_owned());
    shell.activate_window(4);
    shell.close_window(5);
    shell.switch_workspace(1);
    shell.move_window_to_workspace(4, 0);
    // An index past the last workspace told is the handler's to ignore: it
    // may name one gone since, and is no protocol error.
    shell.switch_workspace(7);
    shell.move_window_to_workspace(4, 9);
    shell.set_overview_areas(0, 100, 1920, 800, 0, 60, 1920, 40);
    shell.set_overview_areas(0, 100, 1920, 800, 0, 0, 0, 0);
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
             Some(Area { x: 0, y: 60, width: 1920, height: 40 })",
            "areas Some(Area { x: 0, y: 100, width: 1920, height: 800 }) None",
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
fn refused_as(code: atomos_shell_v1::Error, request: impl FnOnce(&AtomosShellV1)) -> String {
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
        ("atomos_shell_v1", code as u32)
    );
    error.message
}

/// The message `request` ended a fresh component with, a value out of its
/// range.
fn refused(request: impl FnOnce(&AtomosShellV1)) -> String {
    refused_as(atomos_shell_v1::Error::InvalidValue, request)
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
        refused_as(atomos_shell_v1::Error::Unpermitted, |shell| shell
            .wait_for_window(3)),
        "wait_for_window is the close dialog's to ask, not the panel's"
    );
    assert_eq!(
        refused_as(atomos_shell_v1::Error::Unpermitted, |shell| shell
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
        refused(|shell| shell.set_overview_areas(0, 0, -5, 10, 0, 0, 0, 0)),
        "an area of -5x10: no size is negative"
    );
    assert_eq!(
        refused(|shell| shell.set_overview_areas(0, 0, 5, 10, 0, 0, 3, -1)),
        "an area of 3x-1: no size is negative"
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
fn what_was_told_is_forgotten_whole_and_the_slots_read_back() {
    let mut world = World::new();
    let shell = &mut world.server.shell;
    assert!(shell.window(3, &window("de.ts13.atomos.Clocks", "Clocks", 1)));
    shell.workspaces(2, 1);
    shell.focus(3);
    shell.overview(true);
    let slot = Area {
        x: 1,
        y: 2,
        width: 30,
        height: 40,
    };
    shell.slots(&BTreeMap::from([(3, slot)]));
    shell.switcher(Switching {
        windows: vec![3],
        chosen: 0,
    });
    assert_eq!(shell.told_slots(), &BTreeMap::from([(3, slot)]));
    shell.forget_told();
    assert!(shell.told_slots().is_empty());
    // Forgotten: a component bound now is told the state as `new` made it.
    let mut component = world.peer(component());
    let _shell = world.bind(&mut component);
    assert_eq!(
        world.heard(&mut component),
        [
            "workspaces 1 0",
            "focus 0",
            "overview 0",
            "switcher [] 0",
            "close dialog 0",
            "done",
        ]
    );
}
