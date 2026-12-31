// SPDX-License-Identifier: Apache-2.0

//! The test world held to what a component of the shell needs of its
//! display, by a client of the wire's own: reached by the name it listens
//! under, its window of the top bar configured as wide as the output, a
//! frame callback answered, a popup placed by its positioner and given the
//! keyboard for a grab of the last press -- and refused one for an older
//! serial --, a menu over a menu granted for its parent's serial alone, a
//! key reaching the popup, the keyboard back on the window once the popup
//! is gone, a selection granted for the latest serial alone, what the seat
//! and the shell's protocol are asked said, and the globals GTK needs and
//! the shell's shown to a component in its role.

use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

use atomos_desktop_testkit::world::{HEIGHT, Input, Shown, WIDTH, World};
use atomos_testkit::timeout::Timeout;
use atomos_wayland_protocols::WireString;
use atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1::AtomosDesktopShellV1;
use atomos_wayland_protocols::role::ShellRole;
use atomos_wayland_protocols::xdg_shell::client::xdg_positioner::{Anchor, Gravity};
use atomos_wayland_protocols::xdg_shell::client::{
    xdg_popup, xdg_positioner, xdg_surface, xdg_toplevel, xdg_wm_base,
};
use wayland_client::globals::{GlobalList, GlobalListContents, registry_queue_init};
use wayland_client::protocol::{
    wl_buffer, wl_callback, wl_compositor, wl_data_device, wl_data_device_manager, wl_data_offer,
    wl_data_source, wl_keyboard, wl_pointer, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_surface,
};
use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle, WEnum};

/// `BTN_LEFT`, as the kernel numbers it.
const BTN_LEFT: u32 = 0x110;

/// `KEY_ESC`.
const KEY_ESC: u32 = 1;

/// The height the client gives its bar.
const BAR: i32 = 30;

/// What the client heard of the world.
#[derive(Debug, Default)]
struct Heard {
    /// The serial of every configure of a surface's role, in order, each
    /// acknowledged as it comes.
    configured: Vec<u32>,
    /// The size the last window configure asked.
    window_size: Option<(i32, i32)>,
    /// The place and size the last popup configure gave.
    popup_place: Option<(i32, i32, i32, i32)>,
    /// Whether the world dismissed the popup.
    popup_done: bool,
    /// The serial of the last button pressed.
    pressed: Option<u32>,
    /// Where the pointer entered a surface last, in its coordinates.
    entered: Option<(f64, f64)>,
    /// The serial of the pointer's last entering.
    entered_serial: Option<u32>,
    /// Where the pointer moved to last on the surface it is over.
    moved: Option<(f64, f64)>,
    /// Whether the pointer left a surface.
    left: bool,
    /// How many round trips the world answered.
    synced: usize,
    /// The keys heard, each with whether it was pressed.
    keys: Vec<(u32, bool)>,
    /// The surface the keyboard's focus came to last, by its id.
    keyboard: Option<wayland_client::backend::ObjectId>,
    /// The serial of the keyboard's last entering or modifiers.
    keyboard_serial: Option<u32>,
    /// How many of the client's data sources were cancelled.
    cancelled: usize,
    /// Whether a selection was offered to the client.
    selection: bool,
    /// What the last window was told it may ask, as the wire carries it.
    capabilities: Option<Vec<u8>>,
    /// How many frame callbacks were answered.
    frames: usize,
}

/// A client of the world: its connection, its queue and what it heard.
struct Client {
    queue: EventQueue<Heard>,
    heard: Heard,
    globals: GlobalList,
    handle: QueueHandle<Heard>,
    connection: Connection,
}

impl Client {
    /// A client connected to `world` by the name it listens under.
    fn of(world: &World) -> Self {
        let stream = UnixStream::connect(world.display()).expect("the world's socket");
        let connection = Connection::from_socket(stream).expect("a connection");
        let (globals, queue) = registry_queue_init::<Heard>(&connection).expect("the globals");
        let handle = queue.handle();
        Self {
            queue,
            heard: Heard::default(),
            globals,
            handle,
            connection,
        }
    }

    /// Dispatches until `done` holds of what was heard, each read bounded
    /// by [`Timeout::Answer`].
    fn until(&mut self, what: &str, done: impl Fn(&Heard) -> bool) {
        loop {
            // What the client asked goes out before anything is judged: a
            // state already heard may wait on it at the world.
            self.connection.flush().expect("flushed");
            self.queue
                .dispatch_pending(&mut self.heard)
                .expect("dispatched");
            if done(&self.heard) {
                self.connection.flush().expect("flushed");
                return;
            }
            let Some(guard) = self.queue.prepare_read() else {
                continue;
            };
            assert!(
                atomos_testkit_bus::peers::readable(&guard.connection_fd(), Timeout::Answer),
                "{what} was not heard within {:?}; heard {:?}",
                Timeout::Answer.duration(),
                self.heard
            );
            guard.read().expect("read");
        }
    }

    /// Returns once the world answered a round trip: everything asked
    /// before it was dispatched, and what the world said of it is said.
    fn round_trip(&mut self) {
        let before = self.heard.synced;
        let _sync = self.connection.display().sync(&self.handle, Synced);
        self.until("a round trip", |heard| heard.synced > before);
    }

    /// The global of interface `I`.
    fn bind<I>(&self, version: u32) -> I
    where
        I: wayland_client::Proxy + 'static,
        Heard: Dispatch<I, ()>,
    {
        self.globals
            .bind::<I, _, _>(&self.handle, version..=version, ())
            .expect("the global")
    }

    /// A buffer of `width` by `height` in shared memory: its pool's file a
    /// memfd, as a client makes one. The world takes only shared memory as
    /// a pool, which a file under `TMPDIR` is not where that is a disk.
    fn buffer(&self, shm: &wl_shm::WlShm, width: i32, height: i32) -> wl_buffer::WlBuffer {
        let file = std::fs::File::from(
            atomos_syscall::fs::memfd_create(
                "atomos-desktop-testkit-world",
                atomos_syscall::fs::MemfdFlags::empty(),
            )
            .expect("a memfd"),
        );
        let bytes = width * height * 4;
        file.set_len(u64::try_from(bytes).expect("a size"))
            .expect("sized");
        let pool = shm.create_pool(file.as_fd(), bytes, &self.handle, ());
        let buffer = pool.create_buffer(
            0,
            width,
            height,
            width * 4,
            wl_shm::Format::Argb8888,
            &self.handle,
            (),
        );
        pool.destroy();
        buffer
    }
}

/// What `world` shows, asked.
fn shown_by(world: &World) -> Shown {
    world.shown().expect("the world answers")
}

/// Verifies: M0.308. Technique: state-transition. Oracle: specification.
///
/// The top bar's way through the world: its window configured as wide as
/// the output, again at its height after a narrower first frame, and
/// shown, a frame answered, a popup placed below the bar by its positioner
/// and given the keyboard for the last press -- a release since --, a key
/// reaching it, the keyboard back on the window once it is gone, and the
/// window gone.
#[test]
fn a_bar_s_window_and_its_menu_go_through_the_world() {
    let world = World::listening(ShellRole::Panel).expect("the world");
    let mut client = Client::of(&world);
    let Bar {
        compositor,
        shm,
        wm_base,
        xdg,
        surface,
        held,
    } = bar(&world, &mut client);
    // A press on the bar's middle, and a menu below it for that press.
    world.input([
        Input::Position {
            x: f64::from(WIDTH / 2),
            y: 10.0,
        },
        Input::Button {
            button: BTN_LEFT,
            pressed: true,
        },
        Input::Button {
            button: BTN_LEFT,
            pressed: false,
        },
    ]);
    client.until("the press", |heard| heard.pressed.is_some());
    assert_eq!(client.heard.entered, Some((f64::from(WIDTH / 2), 10.0)));
    let press = client.heard.pressed.expect("pressed");
    let (popup, popup_surface, _) = menu(&client, &compositor, &wm_base, &xdg, press);
    client.until("the popup's configure", |heard| heard.popup_place.is_some());
    assert_eq!(
        client.heard.popup_place,
        Some((WIDTH / 2 - 100, BAR, 200, 100))
    );
    popup_surface.attach(Some(&client.buffer(&shm, 200, 100)), 0, 0);
    popup_surface.commit();
    let popup_id = wayland_client::Proxy::id(&popup_surface);
    client.until("the popup's keyboard", |heard| {
        heard.keyboard.as_ref() == Some(&popup_id)
    });
    world
        .until("the menu shown", Timeout::Answer, |shown| {
            shown.menus.iter().any(|menu| {
                menu.mapped && menu.grabbing && menu.area == (WIDTH / 2 - 100, BAR, 200, 100)
            })
        })
        .expect("the menu shown");
    // Escape reaches the popup; the popup gone, the keyboard is the bar's.
    world.input([
        Input::Key {
            code: KEY_ESC,
            pressed: true,
        },
        Input::Key {
            code: KEY_ESC,
            pressed: false,
        },
    ]);
    client.until("the key", |heard| heard.keys.len() == 2);
    assert_eq!(client.heard.keys, [(KEY_ESC, true), (KEY_ESC, false)]);
    popup.destroy();
    popup_surface.destroy();
    let bar_id = wayland_client::Proxy::id(&surface);
    client.until("the bar's keyboard", |heard| {
        heard.keyboard.as_ref() == Some(&bar_id)
    });
    world
        .until("the menu gone", Timeout::Answer, |shown| {
            shown.menus.is_empty()
        })
        .expect("the menu gone");
    // The window gone: the world shows none.
    held.0.destroy();
    client.round_trip();
    world
        .until("the window gone", Timeout::Answer, |shown| {
            shown.windows.is_empty()
        })
        .expect("the window gone");
    drop(held);
}

/// Verifies: M0.308. Technique: partition. Oracle: specification.
///
/// A popup's grab of a press before the seat's last one is refused, the
/// popup dismissed, and said.
#[test]
fn a_grab_of_an_older_press_is_refused() {
    let world = World::listening(ShellRole::Panel).expect("the world");
    let mut client = Client::of(&world);
    let bar = bar(&world, &mut client);
    let press = pressed(&world, &mut client, f64::from(WIDTH / 2));
    world.input([Input::Button {
        button: BTN_LEFT,
        pressed: true,
    }]);
    client.until("the second press", |heard| heard.pressed != Some(press));
    let (refused, _surface, _) = menu(&client, &bar.compositor, &bar.wm_base, &bar.xdg, press);
    client.until("the refused popup dismissed", |heard| heard.popup_done);
    assert!(
        world.said().contains("a popup's grab was refused"),
        "{}",
        world.said()
    );
    refused.destroy();
}

/// Verifies: M0.308. Technique: state-transition. Oracle: specification.
///
/// The pointer entering the bar, moving on it, entering a menu over it and
/// leaving every surface; and a menu over a menu: refused a grab of a
/// serial neither the last press's nor the one the menu it is over grabbed
/// for, and granted one of that menu's serial though a press came since,
/// placed against it.
#[test]
fn the_pointer_goes_over_menus_and_a_menu_over_a_menu_is_granted() {
    let world = World::listening(ShellRole::Panel).expect("the world");
    let mut client = Client::of(&world);
    let bar = bar(&world, &mut client);
    let press = pressed(&world, &mut client, f64::from(WIDTH / 2));
    world.input([Input::Position {
        x: f64::from(WIDTH / 2 + 1),
        y: 10.0,
    }]);
    client.until("the motion", |heard| heard.moved.is_some());
    assert_eq!(client.heard.moved, Some((f64::from(WIDTH / 2 + 1), 10.0)));
    let (outer, outer_surface, outer_xdg) =
        menu(&client, &bar.compositor, &bar.wm_base, &bar.xdg, press);
    client.until("the popup's configure", |heard| heard.popup_place.is_some());
    outer_surface.attach(Some(&client.buffer(&bar.shm, 200, 100)), 0, 0);
    outer_surface.commit();
    let outer_id = wayland_client::Proxy::id(&outer_surface);
    client.until("the popup's keyboard", |heard| {
        heard.keyboard.as_ref() == Some(&outer_id)
    });
    // The pointer over the menu, 10 pixels into it.
    world.input([Input::Position {
        x: f64::from(WIDTH / 2 - 90),
        y: f64::from(BAR + 10),
    }]);
    client.until("the menu entered", |heard| {
        heard.entered == Some((10.0, 10.0))
    });
    // A press on the menu, so that the outer menu's serial is no longer
    // the last press's.
    let entered = client.heard.entered_serial.expect("entered");
    world.input([
        Input::Button {
            button: BTN_LEFT,
            pressed: true,
        },
        Input::Button {
            button: BTN_LEFT,
            pressed: false,
        },
    ]);
    client.until("the press on the menu", |heard| {
        heard.pressed != Some(press)
    });
    // A menu over the menu for the pointer's entering: neither serial.
    let (refused, _refused_surface, _) =
        menu(&client, &bar.compositor, &bar.wm_base, &outer_xdg, entered);
    client.until("the refused popup dismissed", |heard| heard.popup_done);
    assert!(
        world.said().contains(&format!(
            "a popup's grab was refused: it named the serial {entered}"
        )),
        "{}",
        world.said()
    );
    refused.destroy();
    // A menu over the menu for the outer menu's press: granted as its.
    client.heard.popup_place = None;
    let (inner, inner_surface, _) = menu(&client, &bar.compositor, &bar.wm_base, &outer_xdg, press);
    client.until("the inner popup's configure", |heard| {
        heard.popup_place.is_some()
    });
    inner_surface.attach(Some(&client.buffer(&bar.shm, 200, 100)), 0, 0);
    inner_surface.commit();
    let inner_id = wayland_client::Proxy::id(&inner_surface);
    client.until("the inner popup's keyboard", |heard| {
        heard.keyboard.as_ref() == Some(&inner_id)
    });
    // Against the outer menu, as the outer one is against the bar.
    world
        .until("the menu over the menu", Timeout::Answer, |shown| {
            shown
                .menus
                .iter()
                .any(|menu| menu.grabbing && menu.area == (WIDTH - 200, BAR + BAR, 200, 100))
        })
        .expect("the menu over the menu");
    // The pointer off every surface.
    client.heard.left = false;
    world.input([Input::Position {
        x: 10.0,
        y: f64::from(HEIGHT - 10),
    }]);
    client.until("the pointer gone", |heard| heard.left);
    inner.destroy();
    outer.destroy();
}

/// Verifies: M0.308. Technique: state-transition. Oracle: specification.
///
/// What the seat is asked besides its focus is said: the pointer's image
/// set, a drag for the last press started and ended with its source, and a
/// drag for an older one refused.
#[test]
fn the_pointer_s_image_and_drags_are_said() {
    let world = World::listening(ShellRole::Panel).expect("the world");
    let mut client = Client::of(&world);
    // Drawn as wide as the output at once: configured no second time.
    let bar = bar_first_drawn(&world, &mut client, WIDTH);
    assert_eq!(client.heard.configured.len(), 1);
    let press = pressed(&world, &mut client, f64::from(WIDTH / 2));
    let entered = client.heard.entered_serial.expect("entered");
    let cursor = bar.compositor.create_surface(&client.handle, ());
    bar.held.1.set_cursor(entered, Some(&cursor), 0, 0);
    let manager: wl_data_device_manager::WlDataDeviceManager = client.bind(3);
    let seat: wl_seat::WlSeat = client.bind(7);
    let device = manager.get_data_device(&seat, &client.handle, ());
    let source = manager.create_data_source(&client.handle, ());
    source.offer(String::from("text/plain"));
    device.start_drag(Some(&source), &bar.surface, None, press);
    client.round_trip();
    let said = world.said();
    assert!(said.contains("the pointer's image was set"), "{said}");
    assert!(said.contains("a drag started"), "{said}");
    source.destroy();
    client.round_trip();
    world.input([Input::Button {
        button: BTN_LEFT,
        pressed: true,
    }]);
    client.until("the second press", |heard| heard.pressed != Some(press));
    let refused = manager.create_data_source(&client.handle, ());
    device.start_drag(Some(&refused), &bar.surface, None, press);
    client.round_trip();
    let said = world.said();
    assert!(said.contains("a drag ended"), "{said}");
    assert!(
        said.contains(&format!("a drag was refused for the serial {press}")),
        "{said}"
    );
}

/// Verifies: M0.308. Technique: state-transition. Oracle: specification.
///
/// A pointer standing still goes to what is under it now, without its
/// moving: to a popup shown under it, and, the popup gone, to the window
/// beneath it, where it stands. The pointer stands there before the
/// popup's buffer is committed: the world gives it to the popup once it
/// read that commit, with no move to wait for.
#[test]
fn a_still_pointer_goes_to_what_is_shown_under_it_now() {
    let world = World::listening(ShellRole::Panel).expect("the world");
    let mut client = Client::of(&world);
    let bar = bar(&world, &mut client);
    let press = pressed(&world, &mut client, f64::from(WIDTH / 2));
    // A menu over the bar's middle, where the pointer stands.
    let (popup, popup_surface, _) = menu_moved(
        &client,
        &bar.compositor,
        &bar.wm_base,
        &bar.xdg,
        press,
        -BAR,
    );
    client.until("the popup's configure", |heard| heard.popup_place.is_some());
    assert_eq!(
        client.heard.popup_place,
        Some((WIDTH / 2 - 100, 0, 200, 100))
    );
    // The menu shown: entered where the pointer stands, 100 pixels into
    // it.
    popup_surface.attach(Some(&client.buffer(&bar.shm, 200, 100)), 0, 0);
    popup_surface.commit();
    client.until("the menu entered", |heard| {
        heard.entered == Some((100.0, 10.0))
    });
    assert!(client.heard.left, "{:?}", client.heard);
    // The menu gone: the bar is entered where the pointer stands.
    popup.destroy();
    popup_surface.destroy();
    client.until("the bar entered again", |heard| {
        heard.entered == Some((f64::from(WIDTH / 2), 10.0))
    });
}

/// Verifies: M0.308. Technique: partition. Oracle: specification.
///
/// A selection is granted for the latest serial the world handed out
/// alone: set by the client with the keyboard's focus -- its menu's grab
/// -- for its press, older, it is refused and its source cancelled; for
/// the latest, it is offered to the client.
#[test]
fn a_selection_is_granted_for_the_latest_serial_alone() {
    let world = World::listening(ShellRole::Panel).expect("the world");
    let mut client = Client::of(&world);
    let bar = bar(&world, &mut client);
    let press = pressed(&world, &mut client, f64::from(WIDTH / 2));
    let (_popup, popup_surface, _) = menu(&client, &bar.compositor, &bar.wm_base, &bar.xdg, press);
    client.until("the popup's configure", |heard| heard.popup_place.is_some());
    popup_surface.attach(Some(&client.buffer(&bar.shm, 200, 100)), 0, 0);
    popup_surface.commit();
    let popup_id = wayland_client::Proxy::id(&popup_surface);
    client.until("the popup's keyboard", |heard| {
        heard.keyboard.as_ref() == Some(&popup_id)
    });
    // The latest serial: the popup's configure or its grab's entering and
    // modifiers, whichever came last.
    let latest = client
        .heard
        .configured
        .last()
        .copied()
        .max(client.heard.keyboard_serial)
        .expect("a serial");
    let manager: wl_data_device_manager::WlDataDeviceManager = client.bind(3);
    let seat: wl_seat::WlSeat = client.bind(7);
    let device = manager.get_data_device(&seat, &client.handle, ());
    let older = manager.create_data_source(&client.handle, ());
    older.offer(String::from("text/plain"));
    device.set_selection(Some(&older), press);
    client.until("the older source cancelled", |heard| heard.cancelled == 1);
    let newest = manager.create_data_source(&client.handle, ());
    newest.offer(String::from("text/plain"));
    device.set_selection(Some(&newest), latest);
    client.until("the selection offered", |heard| heard.selection);
    client.round_trip();
    assert_eq!(client.heard.cancelled, 1);
}

/// Verifies: M0.308. Technique: partition. Oracle: specification.
///
/// Every request of the shell's protocol a component sends is said, as the
/// close dialog's component, which may send them all; the global bound
/// and let go said too; and a window's request of its kind ignored.
#[test]
fn what_a_component_asks_is_said() {
    let world = World::listening(ShellRole::CloseDialog).expect("the world");
    let mut client = Client::of(&world);
    let compositor: wl_compositor::WlCompositor = client.bind(4);
    // Of a version that tells a window what it may ask.
    let wm_base: xdg_wm_base::XdgWmBase = client.bind(5);
    let shell: AtomosDesktopShellV1 = client.bind(1);
    let surface = compositor.create_surface(&client.handle, ());
    let xdg = wm_base.get_xdg_surface(&surface, &client.handle, ());
    let toplevel = xdg.get_toplevel(&client.handle, ());
    toplevel.set_maximized();
    surface.commit();
    shell.set_overview(1);
    shell.activate_application(const { WireString::literal("org.example.App") });
    shell.activate_window(2);
    shell.close_window(3);
    shell.switch_workspace(1);
    shell.move_window_to_workspace(4, 1);
    shell.set_overview_areas(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    shell.click_switcher_application(5);
    shell.click_switcher_window(6);
    shell.wait_for_window(7);
    shell.force_quit_window(8);
    let icon = compositor.create_surface(&client.handle, ());
    let title = compositor.create_surface(&client.handle, ());
    shell.set_caption(9, &icon, &title);
    shell.destroy();
    client.until("the window's configure", |heard| {
        !heard.configured.is_empty()
    });
    client.round_trip();
    let said = world.said();
    for asked in [
        "the shell's global was bound",
        "asked: the overview shown true",
        "asked: org.example.App activated",
        "asked: window 2 activated",
        "asked: window 3 closed",
        "asked: workspace 1 shown",
        "asked: window 4 moved to workspace 1",
        "asked: the overview's areas None, None and None",
        "asked: the switcher's application of window 5 clicked",
        "asked: the switcher's window 6 clicked",
        "asked: window 7 waited for",
        "asked: window 8 ended",
        "asked: window 9's caption",
        "the shell's global was let go",
    ] {
        assert!(said.contains(asked), "{asked}: {said}");
    }
    assert_eq!(client.heard.window_size, Some((0, 0)));
    // Told it may ask nothing of its kind: every such request is ignored.
    assert_eq!(client.heard.capabilities, Some(Vec::new()));
}

/// The pointer on the bar of `world` at `x`, its left button pressed and
/// let go: the press's serial, as `client` heard it.
fn pressed(world: &World, client: &mut Client, x: f64) -> u32 {
    let before = client.heard.pressed;
    world.input([
        Input::Position { x, y: 10.0 },
        Input::Button {
            button: BTN_LEFT,
            pressed: true,
        },
        Input::Button {
            button: BTN_LEFT,
            pressed: false,
        },
    ]);
    client.until("the press", |heard| {
        heard.pressed.is_some() && heard.pressed != before
    });
    client.heard.pressed.expect("pressed")
}

/// The top bar's objects: what it was made by, its surface and its window,
/// and what it holds for its seat and its role.
struct Bar {
    compositor: wl_compositor::WlCompositor,
    shm: wl_shm::WlShm,
    wm_base: xdg_wm_base::XdgWmBase,
    xdg: xdg_surface::XdgSurface,
    surface: wl_surface::WlSurface,
    /// Its window, pointer, keyboard and shell, held while it is.
    held: (
        xdg_toplevel::XdgToplevel,
        wl_pointer::WlPointer,
        wl_keyboard::WlKeyboard,
        AtomosDesktopShellV1,
    ),
}

/// The top bar shown on `world` by `client`: configured as wide as the
/// output, again at its height after a narrower first frame, and its frame
/// answered.
fn bar(world: &World, client: &mut Client) -> Bar {
    bar_first_drawn(world, client, 200)
}

/// The top bar shown on `world` by `client`, its first frame `first`
/// pixels wide: configured as wide as the output, and again at its height
/// where that frame was narrower; its frame answered.
fn bar_first_drawn(world: &World, client: &mut Client, first: i32) -> Bar {
    let compositor: wl_compositor::WlCompositor = client.bind(4);
    let shm: wl_shm::WlShm = client.bind(1);
    let wm_base: xdg_wm_base::XdgWmBase = client.bind(1);
    let seat: wl_seat::WlSeat = client.bind(7);
    let shell: AtomosDesktopShellV1 = client.bind(1);
    let pointer = seat.get_pointer(&client.handle, ());
    let keyboard = seat.get_keyboard(&client.handle, ());
    // The bar: configured as wide as the output.
    let surface = compositor.create_surface(&client.handle, ());
    let xdg = wm_base.get_xdg_surface(&surface, &client.handle, ());
    let toplevel = xdg.get_toplevel(&client.handle, ());
    surface.commit();
    client.until("the window's configure", |heard| {
        heard.window_size.is_some()
    });
    assert_eq!(client.heard.window_size, Some((WIDTH, 0)));
    // Its first frame drawn narrower, before it took that size: configured
    // again, as wide as the output at its own height.
    if first != WIDTH {
        xdg.set_window_geometry(0, 0, first, BAR);
        surface.attach(Some(&client.buffer(&shm, first, BAR)), 0, 0);
        surface.commit();
        client.until("the window's second configure", |heard| {
            heard.window_size == Some((WIDTH, BAR))
        });
    }
    xdg.set_window_geometry(0, 0, WIDTH, BAR);
    surface.attach(Some(&client.buffer(&shm, WIDTH, BAR)), 0, 0);
    let _frame = surface.frame(&client.handle, ());
    surface.commit();
    client.until("the frame", |heard| heard.frames == 1);
    let bar = shown_by(world);
    assert_eq!(bar.windows.len(), 1, "{bar:?}");
    assert!(bar.windows.iter().all(|window| window.mapped), "{bar:?}");
    assert_eq!(
        bar.windows.first().and_then(|window| window.size),
        Some((WIDTH, BAR))
    );
    Bar {
        compositor,
        shm,
        wm_base,
        xdg,
        surface,
        held: (toplevel, pointer, keyboard, shell),
    }
}

/// A popup of 200 by 100 pixels below the middle of `parent`, asking for a
/// grab of `serial`: the popup, its surface and its xdg surface, committed.
fn menu(
    client: &Client,
    compositor: &wl_compositor::WlCompositor,
    wm_base: &xdg_wm_base::XdgWmBase,
    parent: &xdg_surface::XdgSurface,
    serial: u32,
) -> (
    xdg_popup::XdgPopup,
    wl_surface::WlSurface,
    xdg_surface::XdgSurface,
) {
    menu_moved(client, compositor, wm_base, parent, serial, 0)
}

/// [`menu`], moved down by `down` pixels -- up, where negative.
fn menu_moved(
    client: &Client,
    compositor: &wl_compositor::WlCompositor,
    wm_base: &xdg_wm_base::XdgWmBase,
    parent: &xdg_surface::XdgSurface,
    serial: u32,
    down: i32,
) -> (
    xdg_popup::XdgPopup,
    wl_surface::WlSurface,
    xdg_surface::XdgSurface,
) {
    let positioner = wm_base.create_positioner(&client.handle, ());
    positioner.set_offset(0, down);
    positioner.set_size(200, 100);
    positioner.set_anchor_rect(WIDTH / 2 - 10, 0, 20, BAR);
    positioner.set_anchor(Anchor::Bottom);
    positioner.set_gravity(Gravity::Bottom);
    let surface = compositor.create_surface(&client.handle, ());
    let xdg = wm_base.get_xdg_surface(&surface, &client.handle, ());
    let popup = xdg.get_popup(Some(parent), &positioner, &client.handle, ());
    let seat: wl_seat::WlSeat = client.bind(7);
    popup.grab(&seat, serial);
    surface.commit();
    positioner.destroy();
    (popup, surface, xdg)
}

/// Verifies: M0.308. Technique: decision-table. Oracle: specification.
///
/// The world's sizes by role: the overview's window as the output, any
/// other role's its own; and its globals: what GTK opens no display
/// without, and the shell's for a component.
#[test]
fn a_window_is_sized_by_the_world_s_role() {
    for (role, expected) in [
        (ShellRole::Overview, Some((WIDTH, HEIGHT))),
        (ShellRole::Switcher, None),
    ] {
        let world = World::listening(role).expect("the world");
        let mut client = Client::of(&world);
        // What GTK opens no display without, and the shell's global in a
        // component's role.
        for interface in [
            "wl_compositor",
            "wl_shm",
            "wl_data_device_manager",
            "xdg_wm_base",
            "wl_seat",
            "wl_output",
            "atomos_desktop_shell_v1",
        ] {
            assert!(
                client
                    .globals
                    .contents()
                    .with_list(|list| list.iter().any(|global| global.interface == interface)),
                "{role:?}: {interface}"
            );
        }
        let compositor: wl_compositor::WlCompositor = client.bind(4);
        let wm_base: xdg_wm_base::XdgWmBase = client.bind(1);
        let surface = compositor.create_surface(&client.handle, ());
        let xdg = wm_base.get_xdg_surface(&surface, &client.handle, ());
        let _toplevel = xdg.get_toplevel(&client.handle, ());
        surface.commit();
        client.until("the window's configure", |heard| {
            !heard.configured.is_empty()
        });
        assert_eq!(
            client.heard.window_size.filter(|&(w, h)| w > 0 || h > 0),
            expected,
            "{role:?}"
        );
        assert!(
            world.said().contains("a client connected"),
            "{}",
            world.said()
        );
    }
}

/// Verifies: M0.308. Technique: partition. Oracle: specification.
///
/// Each world listens in a directory of its own: two listen side by side,
/// each under its own path.
#[test]
fn two_worlds_listen_side_by_side() {
    let first = World::listening(ShellRole::Panel).expect("the first world");
    let second = World::listening(ShellRole::Panel).expect("the second world");
    assert_ne!(first.display(), second.display());
    assert!(format!("{first:?}").contains("socket"));
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for Heard {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<xdg_wm_base::XdgWmBase, ()> for Heard {
    fn event(
        _: &mut Self,
        wm_base: &xdg_wm_base::XdgWmBase,
        event: xdg_wm_base::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let xdg_wm_base::Event::Ping { serial } = event;
        wm_base.pong(serial);
    }
}

impl Dispatch<xdg_surface::XdgSurface, ()> for Heard {
    fn event(
        heard: &mut Self,
        xdg: &xdg_surface::XdgSurface,
        event: xdg_surface::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let xdg_surface::Event::Configure { serial } = event;
        xdg.ack_configure(serial);
        heard.configured.push(serial);
    }
}

impl Dispatch<xdg_toplevel::XdgToplevel, ()> for Heard {
    fn event(
        heard: &mut Self,
        _: &xdg_toplevel::XdgToplevel,
        event: xdg_toplevel::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            xdg_toplevel::Event::Configure { width, height, .. } => {
                heard.window_size = Some((width, height));
            }
            xdg_toplevel::Event::WmCapabilities { capabilities } => {
                heard.capabilities = Some(capabilities);
            }
            _ => {}
        }
    }
}

impl Dispatch<xdg_popup::XdgPopup, ()> for Heard {
    fn event(
        heard: &mut Self,
        _: &xdg_popup::XdgPopup,
        event: xdg_popup::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            xdg_popup::Event::Configure {
                x,
                y,
                width,
                height,
            } => heard.popup_place = Some((x, y, width, height)),
            xdg_popup::Event::PopupDone => heard.popup_done = true,
            xdg_popup::Event::Repositioned { .. } => {}
        }
    }
}

impl Dispatch<wl_pointer::WlPointer, ()> for Heard {
    fn event(
        heard: &mut Self,
        _: &wl_pointer::WlPointer,
        event: wl_pointer::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_pointer::Event::Enter {
                serial,
                surface_x,
                surface_y,
                ..
            } => {
                heard.entered = Some((surface_x, surface_y));
                heard.entered_serial = Some(serial);
            }
            wl_pointer::Event::Motion {
                surface_x,
                surface_y,
                ..
            } => heard.moved = Some((surface_x, surface_y)),
            wl_pointer::Event::Leave { .. } => heard.left = true,
            wl_pointer::Event::Button {
                serial,
                state: WEnum::Value(wl_pointer::ButtonState::Pressed),
                ..
            } => heard.pressed = Some(serial),
            _ => {}
        }
    }
}

impl Dispatch<wl_keyboard::WlKeyboard, ()> for Heard {
    fn event(
        heard: &mut Self,
        _: &wl_keyboard::WlKeyboard,
        event: wl_keyboard::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_keyboard::Event::Enter {
                surface, serial, ..
            } => {
                heard.keyboard = Some(wayland_client::Proxy::id(&surface));
                heard.keyboard_serial = Some(serial);
            }
            wl_keyboard::Event::Modifiers { serial, .. } => heard.keyboard_serial = Some(serial),
            wl_keyboard::Event::Key { key, state, .. } => heard
                .keys
                .push((key, state == WEnum::Value(wl_keyboard::KeyState::Pressed))),
            _ => {}
        }
    }
}

impl Dispatch<wl_callback::WlCallback, ()> for Heard {
    fn event(
        heard: &mut Self,
        _: &wl_callback::WlCallback,
        event: wl_callback::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_callback::Event::Done { .. } = event {
            heard.frames += 1;
        }
    }
}

/// A round trip's callback, told apart from a frame's.
struct Synced;

impl Dispatch<wl_callback::WlCallback, Synced> for Heard {
    fn event(
        heard: &mut Self,
        _: &wl_callback::WlCallback,
        _: wl_callback::Event,
        _: &Synced,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        heard.synced += 1;
    }
}

impl Dispatch<wl_data_device::WlDataDevice, ()> for Heard {
    fn event(
        heard: &mut Self,
        _: &wl_data_device::WlDataDevice,
        event: wl_data_device::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_data_device::Event::Selection { id: Some(_) } = event {
            heard.selection = true;
        }
    }

    wayland_client::event_created_child!(Heard, wl_data_device::WlDataDevice, [
        wl_data_device::EVT_DATA_OFFER_OPCODE => (wl_data_offer::WlDataOffer, ()),
    ]);
}

wayland_client::delegate_noop!(Heard: ignore wl_data_device_manager::WlDataDeviceManager);
impl Dispatch<wl_data_source::WlDataSource, ()> for Heard {
    fn event(
        heard: &mut Self,
        _: &wl_data_source::WlDataSource,
        event: wl_data_source::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wl_data_source::Event::Cancelled = event {
            heard.cancelled += 1;
        }
    }
}

wayland_client::delegate_noop!(Heard: ignore wl_data_offer::WlDataOffer);
wayland_client::delegate_noop!(Heard: ignore wl_compositor::WlCompositor);
wayland_client::delegate_noop!(Heard: ignore wl_surface::WlSurface);
wayland_client::delegate_noop!(Heard: ignore wl_shm::WlShm);
wayland_client::delegate_noop!(Heard: ignore wl_shm_pool::WlShmPool);
wayland_client::delegate_noop!(Heard: ignore wl_buffer::WlBuffer);
wayland_client::delegate_noop!(Heard: ignore wl_seat::WlSeat);
wayland_client::delegate_noop!(Heard: ignore xdg_positioner::XdgPositioner);
wayland_client::delegate_noop!(Heard: ignore AtomosDesktopShellV1);
