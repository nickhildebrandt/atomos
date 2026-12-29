// SPDX-License-Identifier: GPL-3.0-or-later

//! Every way the pointer is taken -- a press, a key, a drag, a move, a
//! menu's grab, an unmap, the session away, a client gone -- in any order,
//! and the next click: the property test of the input suite and the test of
//! a client gone while it holds the pointer.

use atomos_journal::message::compositor::{COMPOSITOR_DRAG_ENDED, COMPOSITOR_DRAG_STARTED};
use atomos_wayland::serial::Serial;
use atomos_wayland_protocols::xdg_shell::client::{xdg_popup, xdg_surface, xdg_wm_base};
use wayland_client::protocol::wl_data_device::WlDataDevice;
use wayland_client::protocol::wl_data_device_manager::{DndAction, WlDataDeviceManager};
use wayland_client::protocol::wl_data_source::WlDataSource;
use wayland_client::protocol::wl_surface::WlSurface;

use super::common::desktop::active;
use super::common::said::Parts as _;
use super::common::world::{Guest, Window, World, heard_by, id};
use super::{BLUE, BTN_LEFT, BTN_RIGHT, GREEN, KEY_A, KEY_LEFTMETA, RED, Seated, seated};

/// What a person or a client does in the property test of the pointer's
/// ways: the host's window is small, on the guest's large one.
#[derive(Debug, Clone, Copy)]
enum Act {
    /// The pointer to the host's window, the guest's, or the background.
    Point(u8),
    /// The left (or else the right) button pressed or let go.
    Button { left: bool, pressed: bool },
    /// Super held, the left button pressed on what is under the pointer
    /// and let go, Super let go: a window moved by the compositor.
    SuperDrag,
    /// A key pressed or let go, to the client with the keyboard.
    Key { pressed: bool },
    /// The host starts a drag from its window, for its newest serial.
    Drag,
    /// The host lets go of its drag's source.
    DropSource,
    /// The host asks to move its window, for its newest serial.
    Move,
    /// The host opens a menu with a grab, for its newest serial, as GTK
    /// names it.
    Menu,
    /// A key pressed and let go where none is held, then [`Act::Menu`]: a
    /// menu opened by its key, as F10 opens one.
    TapMenu,
    /// The host closes its menus.
    MenusGone,
    /// The host unmaps its window and shows it again, its menus kept.
    Unmap,
    /// A third client's window shown over the host's, pressed with the
    /// left button -- left held --, its drag or its menu begun for the
    /// press as [`Holding`] says, and the client gone.
    Gone(Holding),
    /// The session leaves the front of its seat and comes back.
    Away,
}

/// Any act.
fn any_act() -> impl proptest::strategy::Strategy<Value = Act> {
    use proptest::prelude::{Just, any, prop_oneof};
    use proptest::strategy::Strategy as _;
    prop_oneof![
        (0_u8..3).prop_map(Act::Point),
        (any::<bool>(), any::<bool>()).prop_map(|(left, pressed)| Act::Button { left, pressed }),
        Just(Act::SuperDrag),
        any::<bool>().prop_map(|pressed| Act::Key { pressed }),
        Just(Act::Drag),
        Just(Act::DropSource),
        Just(Act::Move),
        Just(Act::Menu),
        Just(Act::TapMenu),
        Just(Act::MenusGone),
        Just(Act::Unmap),
        prop_oneof![
            Just(Holding::Press),
            Just(Holding::Drag),
            Just(Holding::Menu)
        ]
        .prop_map(Act::Gone),
        Just(Act::Away),
    ]
}

/// The buttons a client heard pressed and neither heard let go nor left
/// by a `pointer leave`, from its lines.
fn held_unended(lines: &[String]) -> Vec<String> {
    let mut held = Vec::new();
    for line in lines {
        if let Some(button) = line.strip_prefix("button ") {
            if let Some(code) = button.strip_suffix(" pressed") {
                held.push(code.to_owned());
            } else if let Some(code) = button.strip_suffix(" released") {
                held.retain(|kept| kept != code);
            }
        } else if line.starts_with("pointer leave ") {
            held.clear();
        }
    }
    held
}

/// The stage of the property test: a session of two clients, the host's
/// small window over the guest's, and what the acts left held.
struct Taking {
    world: World,
    seated: Seated,
    guest: Guest,
    /// The guest's client.
    theirs: atomos_wayland_server::ClientId,
    manager: WlDataDeviceManager,
    device: WlDataDevice,
    /// The host's window, 60 x 60.
    window: Window,
    wm_base: xdg_wm_base::XdgWmBase,
    /// The buttons held.
    held: Vec<u32>,
    /// Whether a key is held.
    key_held: bool,
    /// The host's drag sources not let go.
    sources: Vec<WlDataSource>,
    /// The host's menus not closed.
    menus: Vec<(WlSurface, xdg_surface::XdgSurface, xdg_popup::XdgPopup)>,
    /// Whether the act before told the host a key's press.
    key_told: bool,
    /// Whether the act before told the host a key's release, right after
    /// its press.
    fresh: bool,
    /// What the host heard.
    host_lines: Vec<String>,
}

impl Taking {
    /// The guest's window of 200 x 160 shown, then the host's of 60 x 60.
    fn new() -> Self {
        let (mut world, seated) = seated();
        let mut guest = world.guest();
        let _other = world.as_guest(&mut guest, |world| {
            let _seat = world.seat();
            world.shown(200, 160, GREEN)
        });
        let theirs = world
            .session
            .desktop()
            .active()
            .and_then(|active| client_of(&world, active))
            .expect("the guest's window focused");
        let manager: WlDataDeviceManager = world.bind("wl_data_device_manager", 3);
        let device = manager.get_data_device(&seated.seat, &world.handle(), ());
        let window = world.shown(60, 60, RED);
        let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
        Self {
            world,
            seated,
            guest,
            theirs,
            manager,
            device,
            window,
            wm_base,
            held: Vec::new(),
            key_held: false,
            sources: Vec::new(),
            menus: Vec::new(),
            key_told: false,
            fresh: false,
            host_lines: Vec::new(),
        }
    }

    /// The newest serial the host was told of a press or a key's release,
    /// as GTK names it.
    fn newest(&self) -> u32 {
        self.world
            .told
            .pressed
            .max(self.world.told.key_released)
            .unwrap_or(0)
    }

    /// `act` done; `acts` named where it fails.
    fn act(&mut self, act: Act, acts: &[Act]) {
        const SPOTS: [(f64, f64); 3] = [(140.0, 100.0), (70.0, 50.0), (5.0, 5.0)];
        let told = (self.world.told.pressed, self.world.told.key_released);
        let world = &mut self.world;
        match act {
            Act::Point(spot) => {
                let (x, y) = SPOTS[usize::from(spot)];
                world.point(x, y);
            }
            Act::Button { left, pressed } => {
                let button = if left { BTN_LEFT } else { BTN_RIGHT };
                if pressed != self.held.contains(&button) {
                    world.button(button, pressed);
                    if pressed {
                        self.held.push(button);
                    } else {
                        self.held.retain(|kept| *kept != button);
                    }
                }
            }
            Act::SuperDrag if self.held.is_empty() => {
                world.key(KEY_LEFTMETA, true);
                world.button(BTN_LEFT, true);
                world.point(100.0, 70.0);
                world.button(BTN_LEFT, false);
                world.key(KEY_LEFTMETA, false);
            }
            Act::Key { pressed } => {
                if pressed != self.key_held {
                    world.key(KEY_A, pressed);
                    self.key_held = pressed;
                }
            }
            Act::Drag => {
                let source = self.manager.create_data_source(&world.handle(), ());
                source.offer("text/plain".to_owned());
                source.set_actions(DndAction::Copy);
                let serial = self.newest();
                self.device
                    .start_drag(Some(&source), &self.window.surface, None, serial);
                self.sources.push(source);
                self.world.pump();
            }
            Act::DropSource => {
                for source in self.sources.drain(..) {
                    source.destroy();
                }
                world.pump();
            }
            Act::Move => {
                let serial = self.newest();
                self.window.toplevel.move_(&self.seated.seat, serial);
                self.world.pump();
            }
            Act::Menu => self.menu(acts),
            Act::TapMenu => {
                self.fresh = !self.key_held;
                if self.fresh {
                    world.key(KEY_A, true);
                    world.key(KEY_A, false);
                    // Told the host only where it has the keyboard.
                    self.fresh = world.told.pressed != told.0 && world.told.key_released != told.1;
                }
                self.menu(acts);
            }
            Act::MenusGone => self.menus_gone(),
            Act::Unmap => self.unmapped(),
            Act::Gone(holding) if self.held.is_empty() => {
                let _held = a_third_client_gone(world, holding, (140.0, 100.0));
                self.held.push(BTN_LEFT);
            }
            Act::SuperDrag | Act::Gone(_) => {}
            Act::Away => {
                world.session.desktop_mut().set_in_front(false, 0);
                world.session.desktop_mut().set_in_front(true, 0);
                world.pump();
            }
        }
        self.fresh = matches!(act, Act::Key { pressed: false })
            && self.key_told
            && self.world.told.key_released != told.1;
        self.key_told =
            matches!(act, Act::Key { pressed: true }) && self.world.told.pressed != told.0;
        self.host_lines.extend(self.world.told.take_heard());
    }

    /// The host opens a menu with a grab, for its newest serial: granted
    /// where its key's press and release were told it right before and no
    /// grab is held.
    fn menu(&mut self, acts: &[Act]) {
        let handle = self.world.handle();
        let positioner = self.wm_base.create_positioner(&handle, ());
        positioner.set_size(20, 20);
        positioner.set_anchor_rect(0, 0, 1, 1);
        let surface = self.world.bare();
        let xdg_surface = self.wm_base.get_xdg_surface(&surface, &handle, ());
        let menu = xdg_surface.get_popup(Some(&self.window.xdg_surface), &positioner, &handle, ());
        let grabbed = self
            .world
            .session
            .desktop()
            .popups()
            .iter()
            .any(|popup| popup.grab.is_some());
        let serial = self.newest();
        menu.grab(&self.seated.seat, serial);
        surface.commit();
        self.world.pump();
        if self.fresh && !grabbed {
            assert_eq!(
                self.world
                    .session
                    .desktop()
                    .popups()
                    .last()
                    .map(|popup| popup.grab),
                Some(Some(Serial::from(serial))),
                "{acts:?}"
            );
        }
        self.menus.push((surface, xdg_surface, menu));
    }

    /// The host closes its menus, the newest first.
    fn menus_gone(&mut self) {
        for (surface, xdg_surface, menu) in self.menus.drain(..).rev() {
            menu.destroy();
            xdg_surface.destroy();
            surface.destroy();
        }
        self.world.pump();
    }

    /// The host unmaps its window and shows it again, its menus kept.
    fn unmapped(&mut self) {
        let world = &mut self.world;
        self.window.surface.attach(None, 0, 0);
        self.window.surface.commit();
        world.pump();
        world.told.configure = None;
        self.window.surface.commit();
        world.until(|told| told.configure.is_some(), "the configure");
        let serial = world.told.configure.take().expect("a serial");
        self.window.xdg_surface.ack_configure(serial);
        world.show(&self.window.surface, 60, 60, RED);
    }

    /// Every button and key let go and the host's menus closed: every
    /// client that heard a press heard its release or the pointer leave.
    fn let_go(&mut self, acts: &[Act]) {
        for button in self.held.drain(..) {
            self.world.button(button, false);
        }
        if self.key_held {
            self.world.key(KEY_A, false);
        }
        self.menus_gone();
        self.host_lines.extend(self.world.told.take_heard());
        let guest_lines = heard_by(&mut self.world, &mut self.guest);
        assert_eq!(
            held_unended(&self.host_lines),
            Vec::<String>::new(),
            "{acts:?}: {:?}",
            self.host_lines
        );
        assert_eq!(
            held_unended(&guest_lines),
            Vec::<String>::new(),
            "{acts:?}: {guest_lines:?}"
        );
    }

    /// A click in the middle of the guest's window, however it is laid
    /// out: it reaches the client of the topmost window there -- by the
    /// sizes the clients drew and the windows' order, bottom to top -- and
    /// no other.
    fn click(&mut self, acts: &[Act]) {
        use atomos_wayland_server::Resource as _;
        let (x, y) = window_of(&self.world, &self.theirs).expect("the guest's window shown");
        let at = (x + 100, y + 80);
        let to_guest = self
            .world
            .session
            .desktop()
            .windows()
            .iter()
            .rev()
            .find_map(|window| {
                let client = window.toplevel.wl_surface().client()?.id();
                let corner = window.location?;
                let (width, height) = if client == self.theirs {
                    (200, 160)
                } else {
                    (60, 60)
                };
                let inside = (corner.x..corner.x + width).contains(&at.0)
                    && (corner.y..corner.y + height).contains(&at.1);
                inside.then_some(client == self.theirs)
            })
            .expect("a window under the click");
        self.world.point(f64::from(at.0), f64::from(at.1));
        self.world.button(BTN_LEFT, true);
        self.world.button(BTN_LEFT, false);
        let host_heard = self.world.told.take_heard();
        let guest_heard = heard_by(&mut self.world, &mut self.guest);
        let (heard, other) = if to_guest {
            (&guest_heard, &host_heard)
        } else {
            (&host_heard, &guest_heard)
        };
        for line in ["button 272 pressed", "button 272 released"] {
            assert!(heard.iter().any(|said| said == line), "{acts:?}: {heard:?}");
            assert!(
                !other.iter().any(|said| said == line),
                "{acts:?}: {other:?}"
            );
        }
    }
}

/// What a client holds of the pointer when it goes: a press, a drag
/// begun for it, or a menu's grab granted for it.
#[derive(Debug, Clone, Copy)]
enum Holding {
    Press,
    Drag,
    Menu,
}

/// A third client's window of 60 x 60 shown -- placed as a new window is,
/// over the others --, pressed at `at` with the left button, which is left
/// held, its drag begun or its menu's grab asked for with that press as
/// `holding` says, and the client gone: its connection closed, and waited
/// for until its window is. Whether the press reached it, and the drag
/// began or the menu was granted its grab, before it went.
fn a_third_client_gone(world: &mut World, holding: Holding, at: (f64, f64)) -> bool {
    let windows = world.session.desktop().windows().len();
    let mut third = world.guest();
    let (seat, window) = world.as_guest(&mut third, |world| {
        let (seat, _keyboard, _pointer) = world.seat();
        (seat, world.shown(60, 60, BLUE))
    });
    world.point(at.0, at.1);
    world.button(BTN_LEFT, true);
    world.session.take_said();
    let (held, _kept) = world.as_guest(&mut third, |world| {
        world.pump();
        let Some(serial) = world.told.pressed else {
            return (false, None);
        };
        let handle = world.handle();
        match holding {
            Holding::Press => (true, None),
            Holding::Drag => {
                let manager: WlDataDeviceManager = world.bind("wl_data_device_manager", 3);
                let device = manager.get_data_device(&seat, &handle, ());
                let source = manager.create_data_source(&handle, ());
                source.offer("text/plain".to_owned());
                source.set_actions(DndAction::Copy);
                device.start_drag(Some(&source), &window.surface, None, serial);
                world.pump();
                let began = world
                    .session
                    .take_said()
                    .parts()
                    .iter()
                    .any(|(_, message, _)| *message == &COMPOSITOR_DRAG_STARTED);
                (began, Some(source))
            }
            Holding::Menu => {
                let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
                let positioner = wm_base.create_positioner(&handle, ());
                positioner.set_size(20, 20);
                positioner.set_anchor_rect(0, 0, 1, 1);
                let surface = world.bare();
                let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
                let menu =
                    xdg_surface.get_popup(Some(&window.xdg_surface), &positioner, &handle, ());
                menu.grab(&seat, serial);
                surface.commit();
                world.pump();
                let granted = world
                    .session
                    .desktop()
                    .popups()
                    .last()
                    .is_some_and(|popup| popup.grab == Some(Serial::from(serial)));
                (granted, None)
            }
        }
    });
    drop(third);
    world.until_session(
        |session| session.desktop().windows().len() == windows,
        "the third client's window gone",
    );
    held
}

/// Verifies: R23.1, R23.2. Technique: state-transition, fault-injection. Oracle: specification.
///
/// A client gone while it holds the pointer -- its press, a drag begun for
/// it, or a menu's grab granted for it -- takes all of it along: with the
/// button still held, the pointer moved on another client's window is
/// told to it; a drag ends, said, as its source went; no popup of the client
/// is kept; and the button let go, the next click on that window reaches
/// its client, which has the focus.
#[test]
fn a_client_gone_holding_a_press_a_drag_or_a_menu_leaves_the_next_click_to_its_window() {
    for holding in [Holding::Press, Holding::Drag, Holding::Menu] {
        let (mut world, _seated) = seated();
        let window = world.shown(200, 160, RED);
        // The third client's window, at (130, 90) over this one.
        assert!(
            a_third_client_gone(&mut world, holding, (140.0, 100.0)),
            "{holding:?}: the third client held nothing"
        );
        let said = world.session.take_said().parts();
        assert_eq!(
            said.iter()
                .any(|(_, message, line)| *message == &COMPOSITOR_DRAG_ENDED
                    && line == "a drag ended: its source went"),
            matches!(holding, Holding::Drag),
            "{holding:?}: {said:?}"
        );
        assert!(world.session.desktop().popups().is_empty(), "{holding:?}");
        world.told.take_heard();
        world.point(70.0, 50.0);
        world.pump();
        let heard = world.told.take_heard();
        let entered = format!("pointer enter {} 10 10", id(&window.surface));
        assert!(
            heard
                .iter()
                .any(|line| line == "motion 10 10" || *line == entered),
            "{holding:?}: {heard:?}"
        );
        world.button(BTN_LEFT, false);
        world.button(BTN_LEFT, true);
        world.button(BTN_LEFT, false);
        world.pump();
        let heard = world.told.take_heard();
        for line in ["button 272 pressed", "button 272 released"] {
            assert!(
                heard.iter().any(|said| said == line),
                "{holding:?}: {heard:?}"
            );
        }
        assert_eq!(active(&world), Some(id(&window.surface)), "{holding:?}");
    }
}

/// `acts` done on [`Taking`]'s stage, every button and key let go after
/// them and the host's menus closed: every client that heard a press heard
/// its release or the pointer leave, and the next click reaches the window
/// under it ([`Taking::let_go`], [`Taking::click`]). A menu asked for right
/// after its client was told a key's press and release, with no grab held,
/// is granted the grab, as GTK asks for it ([`Taking::menu`]).
fn the_next_click_reaches_its_window(acts: &[Act]) {
    let mut stage = Taking::new();
    for act in acts {
        stage.act(*act, acts);
    }
    stage.let_go(acts);
    stage.click(acts);
}

/// The client of the window whose toplevel's surface is `surface`.
fn client_of(
    world: &World,
    surface: &atomos_wayland_server::ObjectId,
) -> Option<atomos_wayland_server::ClientId> {
    use atomos_wayland_server::Resource as _;
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| window.toplevel.wl_surface().id() == *surface)
        .and_then(|window| window.toplevel.wl_surface().client())
        .map(|client| client.id())
}

/// Where the window of `client` has its geometry's corner.
fn window_of(world: &World, client: &atomos_wayland_server::ClientId) -> Option<(i32, i32)> {
    use atomos_wayland_server::Resource as _;
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|window| {
            window
                .toplevel
                .wl_surface()
                .client()
                .is_some_and(|its| its.id() == *client)
        })
        .and_then(|window| window.location)
        .map(|at| (at.x, at.y))
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R23.1, R23.2. Technique: state-transition, property. Oracle: invariant. Escape: ESC-4.
    ///
    /// The pointer's implicit grab, a drag, a move and a menu's grab, in any
    /// order: a client told of a press is told its release or that the
    /// pointer left, and with no button held the next click reaches the
    /// window under the pointer.
    #[test]
    fn after_any_way_the_pointer_was_taken_the_next_click_reaches_its_window(
        acts in proptest::collection::vec(any_act(), 0..24),
    ) {
        the_next_click_reaches_its_window(&acts);
    }
}
