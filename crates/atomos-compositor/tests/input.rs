// SPDX-License-Identifier: GPL-3.0-or-later

//! Input in a headless session: keys and the pointer handed to the session
//! as its devices hand them, read back as its clients hear them -- the
//! keyboard's focus, click-to-focus, the switcher, the session's own keys,
//! moving a window, the pointer's image, popups and their grab, and the
//! session leaving the front of its seat.

mod common;

use std::io::Write as _;
use std::rc::Rc;
use std::time::Duration;

use atomos_compositor::headless::Headless;
use atomos_compositor::input::Event;
use atomos_compositor::session::{Seat, Session, watch_seat};
use atomos_event_loop::EventLoop;
use atomos_journal::Priority;
use atomos_testkit::timeout::Timeout;
use atomos_wayland::geometry::Point;
use atomos_wayland::output::Scale;
use atomos_wayland::seat::{AxisFrame, AxisValue};
use atomos_wayland_protocols::wayland::server::wl_pointer::AxisSource;
use atomos_wayland_protocols::xdg_shell::client::{
    xdg_popup, xdg_positioner, xdg_surface, xdg_wm_base,
};
use wayland_client::Proxy as _;
use wayland_client::protocol::wl_compositor;
use wayland_client::protocol::wl_surface::WlSurface;

use common::desktop::active;
use common::devices::{FakeDevices, Queued};
use common::keyboard::{de, us};
use common::logind::{
    FakeLogind, Keeping, Say, libinput_seat, said_by_logind, seat, seat_with, system_bus,
};
use common::world::{
    HEIGHT, WIDTH, Window, World, covers, cursor_drawn, drawn, id, location, stepped_headless,
};

/// The kernel's key numbers the tests press.
const KEY_ESC: u32 = 1;
const KEY_TAB: u32 = 15;
const KEY_ENTER: u32 = 28;
const KEY_LEFTCTRL: u32 = 29;
const KEY_A: u32 = 30;
const KEY_GRAVE: u32 = 41;
const KEY_LEFTSHIFT: u32 = 42;
const KEY_LEFTALT: u32 = 56;
const KEY_F2: u32 = 60;
const KEY_F3: u32 = 61;
const KEY_W: u32 = 17;
const KEY_Q: u32 = 16;
const KEY_UP: u32 = 103;
const KEY_F4: u32 = 62;
const KEY_LEFT: u32 = 105;
const KEY_RIGHT: u32 = 106;
const KEY_DOWN: u32 = 108;
const KEY_DELETE: u32 = 111;
const KEY_LEFTMETA: u32 = 125;
const KEY_SPACE: u32 = 57;
/// The left and right buttons.
const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;

/// The windows' colours, ARGB, and as the screen reads them back, RGBA.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];
const BLUE_READ: [u8; 4] = [0, 0, 0xff, 0xff];

/// A world with the seat bound, nothing heard yet.
fn seated() -> (World, Seated) {
    seated_with(World::new(60_000))
}

/// `world` with the seat bound, nothing heard yet.
fn seated_with(mut world: World) -> (World, Seated) {
    let seated = bound(&mut world);
    (world, seated)
}

/// The seat of `world`'s client bound, nothing heard yet.
fn bound(world: &mut World) -> Seated {
    let (seat, _keyboard, pointer) = world.seat();
    world.told.take_heard();
    Seated { seat, pointer }
}

/// The seat's objects a test asks with.
struct Seated {
    seat: wayland_client::protocol::wl_seat::WlSeat,
    pointer: wayland_client::protocol::wl_pointer::WlPointer,
}

/// The keyboard's lines heard since the last call, taken; the pointer's
/// are left.
fn keyboard(world: &mut World) -> Vec<String> {
    taken(world, true)
}

/// The pointer's lines heard since the last call, taken; the keyboard's
/// are left.
fn pointer(world: &mut World) -> Vec<String> {
    taken(world, false)
}

fn taken(world: &mut World, of_keyboard: bool) -> Vec<String> {
    let (taken, left) = world
        .told
        .take_heard()
        .into_iter()
        .partition(|line| is_keyboard(line) == of_keyboard);
    world.told.heard = left;
    taken
}

fn is_keyboard(line: &str) -> bool {
    ["keyboard ", "key ", "modifiers "]
        .iter()
        .any(|start| line.starts_with(start))
}

/// Three windows, shown in this order: a large red one, a middling green
/// one and a small blue one, all centred, the last on top with the focus.
fn three(world: &mut World) -> [Window; 3] {
    let large = world.shown(200, 160, RED);
    let middling = world.shown(120, 100, GREEN);
    let small = world.shown(60, 60, BLUE);
    world.told.take_heard();
    [large, middling, small]
}

#[test]
fn the_seat_offers_a_keyboard_and_a_pointer_with_the_keymap_and_gnome_s_repeat() {
    let mut world = World::new(60_000);
    let _seat = world.seat();
    let heard = world.told.take_heard();
    assert_eq!(heard.len(), 3, "{heard:?}");
    assert_eq!(heard[0], "capabilities 3", "a pointer and a keyboard");
    assert!(heard[1].starts_with("keymap "), "{heard:?}");
    assert_eq!(heard[2], "repeat 33 500");
    let keymap = world.told.keymap.clone().expect("the keymap");
    assert_eq!(first_symbol(&keymap, "AD06"), Some("y"));
}

/// The first symbol of the key `name` in the XKB keymap `keymap`.
fn first_symbol<'a>(keymap: &'a str, name: &str) -> Option<&'a str> {
    let (_, key) = keymap.split_once(&format!("key <{name}>"))?;
    let (_, symbols) = key.split_once('[')?;
    symbols
        .split([',', ' ', '\t', ']'])
        .find(|symbol| !symbol.is_empty())
}

#[test]
fn a_session_with_the_german_layout_tells_its_keymap() {
    let (screen, clock) = stepped_headless(320, 240, 60_000);
    let session = Session::new(screen, de(), None).expect("a session");
    // The desktop's compose key joins the machine's options.
    assert_eq!(
        session.input_state().keyboard().layout().to_string(),
        "de on pc105, options compose:menu"
    );
    let (mut world, _seated) = seated_with(World::serving_stepped(session, clock));
    let keymap = world.told.keymap.take().expect("the keymap");
    // Y's key, the sixth of the top row, gives z.
    assert_eq!(first_symbol(&keymap, "AD06"), Some("z"));
    // The key above Tab is a dead circumflex in it, and still switches
    // between an application's windows, by its place.
    let [_, _, small] = three(&mut world);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_GRAVE);
    assert!(world.session.input_state().is_switching());
    world.key(KEY_LEFTALT, false);
    assert!(!world.session.input_state().is_switching());
    // Each window its own application: the group is the small one alone.
    assert_eq!(active(&world), Some(id(&small.surface)));
}

#[test]
fn a_window_that_maps_takes_the_keyboard_and_hears_its_keys() {
    let (mut world, _seated) = seated();
    let window = world.shown(100, 60, RED);
    let surface = id(&window.surface);
    assert_eq!(
        keyboard(&mut world),
        [
            format!("keyboard enter {surface} []"),
            "modifiers 0 0 0 0".to_owned()
        ]
    );
    assert_eq!(active(&world), Some(surface));
    world.tap(KEY_A);
    assert_eq!(keyboard(&mut world), ["key 30 pressed", "key 30 released"]);
    world.key(KEY_LEFTSHIFT, true);
    world.tap(KEY_A);
    world.key(KEY_LEFTSHIFT, false);
    assert_eq!(
        keyboard(&mut world),
        [
            "key 42 pressed",
            "modifiers 1 0 0 0",
            "key 30 pressed",
            "key 30 released",
            "key 42 released",
            "modifiers 0 0 0 0",
        ]
    );
}

#[test]
fn a_new_window_takes_the_focus_and_the_one_before_is_told_it_no_longer_has_it() {
    let (mut world, _seated) = seated();
    let first = world.shown(200, 160, RED);
    world.told.activated.clear();
    world.told.take_heard();
    let second = world.shown(60, 60, BLUE);
    assert_eq!(
        keyboard(&mut world),
        [
            format!("keyboard leave {}", id(&first.surface)),
            format!("keyboard enter {} []", id(&second.surface)),
            "modifiers 0 0 0 0".to_owned(),
        ]
    );
    // The second's first configure says nothing of it; shown, it is told
    // it is activated, and the first that it no longer is.
    assert_eq!(
        world.told.activated,
        [
            (second.toplevel.id().protocol_id(), false),
            (first.toplevel.id().protocol_id(), false),
            (second.toplevel.id().protocol_id(), true),
        ]
    );
    assert_eq!(active(&world), Some(id(&second.surface)));
}

#[test]
fn a_click_focuses_and_raises_a_window_and_reaches_its_client() {
    let (mut world, _seated) = seated();
    let large = world.shown(200, 160, RED);
    let small = world.shown(60, 60, BLUE);
    world.told.take_heard();
    // The large one is at (60, 40), the small one on it at (130, 90).
    world.point(70.0, 50.0);
    assert_eq!(
        pointer(&mut world),
        [
            format!("pointer leave {}", id(&small.surface)),
            "frame".to_owned(),
            format!("pointer enter {} 10 10", id(&large.surface)),
            "frame".to_owned()
        ],
        "from the small one, under the pointer where it started"
    );
    assert_eq!(world.pixel(160, 120), BLUE_READ);
    world.button(BTN_LEFT, true);
    assert_eq!(active(&world), Some(id(&large.surface)));
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("keyboard enter {} []", id(&large.surface))),
        "{heard:?}"
    );
    assert!(
        heard.contains(&"button 272 pressed".to_owned()),
        "{heard:?}"
    );
    drawn(&mut world, &large.surface);
    assert_eq!(world.pixel(160, 120), RED_READ, "raised");
    world.button(BTN_LEFT, false);
    assert_eq!(pointer(&mut world), ["button 272 released", "frame"]);
    // A click on the window with the focus only reaches it.
    world.button(BTN_RIGHT, true);
    world.button(BTN_RIGHT, false);
    assert_eq!(
        world.told.take_heard(),
        [
            "button 273 pressed",
            "frame",
            "button 273 released",
            "frame"
        ]
    );
    // A click on the background reaches no one, and changes nothing.
    world.point(5.0, 5.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert_eq!(
        world.told.take_heard(),
        [
            format!("pointer leave {}", id(&large.surface)),
            "frame".to_owned()
        ]
    );
    assert_eq!(active(&world), Some(id(&large.surface)));
}

#[test]
fn a_pressed_button_keeps_the_pointer_on_its_surface_until_let_go() {
    let (mut world, _seated) = seated();
    let large = world.shown(200, 160, RED);
    let small = world.shown(60, 60, BLUE);
    world.point(140.0, 100.0);
    world.button(BTN_LEFT, true);
    world.told.take_heard();
    // Over the large window, and past every window: still the small one's.
    world.point(70.0, 50.0);
    world.point(0.0, 0.0);
    // Past the output: held to it.
    world.point(-10.0, 400.0);
    assert_eq!(
        pointer(&mut world),
        [
            "motion -60 -40",
            "frame",
            "motion -130 -90",
            "frame",
            "motion -130 149",
            "frame"
        ]
    );
    assert_eq!(world.session.desktop().pointer_position(), (0.0, 239.0));
    world.point(70.0, 50.0);
    world.told.take_heard();
    world.button(BTN_LEFT, false);
    assert_eq!(
        pointer(&mut world),
        [
            "button 272 released".to_owned(),
            "frame".to_owned(),
            format!("pointer leave {}", id(&small.surface)),
            "frame".to_owned(),
            format!("pointer enter {} 10 10", id(&large.surface)),
            "frame".to_owned(),
        ]
    );
    // A relative motion moves on from where it is.
    world.input(Event::Motion {
        time_us: world.now_us(),
        dx: 2.5,
        dy: -1.0,
    });
    assert_eq!(pointer(&mut world), ["motion 12.5 9", "frame"]);
}

#[test]
fn a_frame_of_scrolling_reaches_the_surface_under_the_pointer() {
    let (mut world, _seated) = seated();
    let _window = world.shown(100, 60, RED);
    world.point(160.0, 120.0);
    world.told.take_heard();
    world.input(Event::Scroll {
        time_us: world.now_us(),
        axes: AxisFrame {
            source: Some(AxisSource::Wheel),
            vertical: AxisValue {
                value: 10.0,
                value120: 120,
                stop: false,
                inverted: false,
            },
            horizontal: AxisValue::default(),
        },
    });
    assert_eq!(
        pointer(&mut world),
        [
            "source Value(Wheel)",
            "value120 Value(VerticalScroll) 120",
            "direction Value(VerticalScroll) Value(Identical)",
            "axis Value(VerticalScroll) 10",
            "frame",
        ]
    );
    // Fingers on a touchpad with natural scrolling, then lifted.
    world.input(Event::Scroll {
        time_us: world.now_us(),
        axes: AxisFrame {
            source: Some(AxisSource::Finger),
            vertical: AxisValue::default(),
            horizontal: AxisValue {
                value: -2.5,
                value120: 0,
                stop: false,
                inverted: true,
            },
        },
    });
    assert_eq!(
        pointer(&mut world),
        [
            "source Value(Finger)",
            "direction Value(HorizontalScroll) Value(Inverted)",
            "axis Value(HorizontalScroll) -2.5",
            "frame",
        ]
    );
    world.input(Event::Scroll {
        time_us: world.now_us(),
        axes: AxisFrame {
            source: Some(AxisSource::Finger),
            vertical: AxisValue {
                value: 0.0,
                value120: 0,
                stop: true,
                inverted: true,
            },
            horizontal: AxisValue::default(),
        },
    });
    assert_eq!(
        pointer(&mut world),
        [
            "source Value(Finger)",
            "stop Value(VerticalScroll)",
            "frame"
        ]
    );
}

/// Waits for the switcher's list to show, and a frame after it.
fn popup_shown(world: &mut World, surface: &WlSurface) {
    world.until_session(
        |session| session.desktop().is_switcher_shown(),
        "the switcher's list",
    );
    drawn(world, surface);
}

#[test]
fn alt_tab_without_a_component_switches_with_no_list_and_focuses_the_choice_once_alt_is_let_go() {
    let (mut world, _seated) = seated();
    let [large, middling, small] = three(&mut world);
    world.key(KEY_LEFTALT, true);
    assert_eq!(
        keyboard(&mut world),
        ["key 56 pressed", "modifiers 8 0 0 0"],
        "Alt alone reaches the client"
    );
    world.tap(KEY_TAB);
    assert!(world.session.input_state().is_switching());
    assert_eq!(
        keyboard(&mut world),
        [format!("keyboard leave {}", id(&small.surface))],
        "the keyboard is the switcher's, and Tab is not heard"
    );
    // At once, nothing shows: a quick Alt+Tab flashes nothing.
    drawn(&mut world, &small.surface);
    assert!(!world.session.desktop().is_switcher_shown());
    assert_eq!(world.pixel(160, 120), BLUE_READ, "the desktop as it was");
    // A moment on, the list shows -- the shell's switcher component's to
    // draw, and with none, nothing: the compositor draws no list of its
    // own (decision 0232), and the screen is as it was.
    let before = [(160, 120), (125, 85), (213, 85), (27, 73)].map(|(x, y)| world.pixel(x, y));
    popup_shown(&mut world, &small.surface);
    assert_eq!(
        [(160, 120), (125, 85), (213, 85), (27, 73)].map(|(x, y)| world.pixel(x, y)),
        before,
        "no list drawn by the compositor"
    );
    world.tap(KEY_TAB);
    drawn(&mut world, &small.surface);
    assert_eq!(
        world.pixel(160, 120),
        BLUE_READ,
        "nothing raised to preview"
    );
    assert_eq!(
        active(&world),
        Some(id(&small.surface)),
        "chosen, not yet focused"
    );
    world.key(KEY_LEFTALT, false);
    assert!(!world.session.input_state().is_switching());
    assert_eq!(active(&world), Some(id(&large.surface)));
    assert_eq!(
        keyboard(&mut world),
        [
            format!("keyboard enter {} []", id(&large.surface)),
            "modifiers 0 0 0 0".to_owned()
        ]
    );
    // With no component showing the list, nothing fades: the switch is
    // over at once.
    assert!(!world.session.desktop().is_switcher_shown());
    assert!(!world.session.desktop().is_animating());
    // Now the most recent: large, small, middling.
    let order: Vec<u32> = world
        .session
        .desktop()
        .recent_windows()
        .iter()
        .map(|(id, _)| id.protocol_id())
        .collect();
    assert_eq!(
        order,
        [
            id(&large.surface),
            id(&small.surface),
            id(&middling.surface)
        ]
    );
}

#[test]
fn the_switcher_goes_back_with_shift_and_the_arrows_and_ends_by_escape_return_or_space() {
    let (mut world, _seated) = seated();
    let [large, middling, small] = three(&mut world);
    // Shift with it starts at the least recent.
    world.key(KEY_LEFTALT, true);
    world.key(KEY_LEFTSHIFT, true);
    world.tap(KEY_TAB);
    world.key(KEY_LEFTSHIFT, false);
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&large.surface)));
    // Most recent: large, small, middling. Escape leaves the focus.
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    world.tap(KEY_ESC);
    assert!(!world.session.input_state().is_switching());
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&large.surface)));
    // Right on, Left back, Return chooses while Alt is still held.
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    world.tap(KEY_RIGHT);
    world.tap(KEY_LEFT);
    world.tap(KEY_RIGHT);
    world.tap(KEY_ENTER);
    assert_eq!(active(&world), Some(id(&middling.surface)));
    world.key(KEY_LEFTALT, false);
    // Super with Tab, chosen by Space; Tab with Shift steps back.
    world.key(KEY_LEFTMETA, true);
    world.tap(KEY_TAB);
    world.tap(KEY_TAB);
    world.key(KEY_LEFTSHIFT, true);
    world.tap(KEY_TAB);
    world.key(KEY_LEFTSHIFT, false);
    world.tap(KEY_SPACE);
    world.key(KEY_LEFTMETA, false);
    assert_eq!(active(&world), Some(id(&large.surface)));
    // Every Tab, Escape, arrow, Return and Space was the switcher's.
    let heard = keyboard(&mut world);
    for code in [KEY_TAB, KEY_ESC, KEY_LEFT, KEY_RIGHT, KEY_ENTER, KEY_SPACE] {
        assert!(
            !heard
                .iter()
                .any(|line| line.starts_with(&format!("key {code} "))),
            "{code}: {heard:?}"
        );
    }
    let _ = small;
}

#[test]
fn a_switch_without_windows_does_nothing_and_its_keys_reach_no_one() {
    let (mut world, _seated) = seated();
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    assert!(!world.session.input_state().is_switching());
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_ESC);
    world.key(KEY_LEFTALT, false);
    assert_eq!(keyboard(&mut world), Vec::<String>::new());
}

#[test]
fn alt_above_tab_switches_between_the_windows_of_the_application_with_the_focus() {
    let (mut world, _seated) = seated();
    let first = world.window();
    first.toplevel.set_app_id("org.example.Text".to_owned());
    world.show(&first.surface, 200, 160, RED);
    let other = world.shown(120, 100, GREEN);
    let second = world.window();
    second.toplevel.set_app_id("org.example.Text".to_owned());
    world.show(&second.surface, 60, 60, BLUE);
    // Alt+Tab passes over the second window of the application.
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    world.tap(KEY_TAB);
    world.key(KEY_LEFTALT, false);
    assert_eq!(
        active(&world),
        Some(id(&second.surface)),
        "round to the start"
    );
    // Alt+Above_Tab starts among the application's windows, on its second;
    // Above_Tab goes on among them, back with Shift.
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_GRAVE);
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&first.surface)));
    world.key(KEY_LEFTALT, true);
    world.key(KEY_LEFTSHIFT, true);
    world.tap(KEY_GRAVE);
    world.key(KEY_LEFTSHIFT, false);
    // Shift+Alt+Above_Tab starts on the application's last window
    // (`_initialSelection`, `switch-group-backward`).
    let view = world.session.desktop().switcher().expect("a switch");
    let windows = view.applications[view.application].len();
    assert_eq!((windows, view.window), (2, Some(1)));
    world.tap(KEY_GRAVE);
    world.tap(KEY_GRAVE);
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&second.surface)));
    // Tab from among the windows goes on to the next application, as
    // gnome-shell's switcher does.
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_GRAVE);
    world.tap(KEY_TAB);
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&other.surface)));
}

#[test]
fn down_shows_an_application_s_windows_below_and_the_arrows_choose_among_them() {
    let (mut world, _seated) = seated();
    let first = world.window();
    first.toplevel.set_app_id("org.example.Text".to_owned());
    world.show(&first.surface, 200, 160, RED);
    let second = world.window();
    second.toplevel.set_app_id("org.example.Text".to_owned());
    world.show(&second.surface, 60, 60, BLUE);
    let other = world.shown(120, 100, GREEN);
    // The Text application is the one used before: two windows, an arrow
    // under it.
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    popup_shown(&mut world, &other.surface);
    let view = world.session.desktop().switcher().expect("a switch");
    assert_eq!((view.application, view.window), (1, None));
    assert_eq!(view.applications[1].len(), 2);
    // Down: its windows in a list below, the first chosen.
    world.tap(KEY_DOWN);
    let view = world.session.desktop().switcher().expect("a switch");
    assert_eq!((view.application, view.window), (1, Some(0)));
    drawn(&mut world, &other.surface);
    // Right: its other window; Up: back to the applications.
    world.tap(KEY_RIGHT);
    let view = world.session.desktop().switcher().expect("a switch");
    assert_eq!(view.window, Some(1));
    world.tap(KEY_UP);
    let view = world.session.desktop().switcher().expect("a switch");
    assert_eq!(view.window, None);
    world.tap(KEY_DOWN);
    world.tap(KEY_RIGHT);
    world.key(KEY_LEFTALT, false);
    // The window chosen, not the application's most recent.
    assert_eq!(active(&world), Some(id(&first.surface)));
    // W among the windows asks the chosen one to close; the switch goes on.
    let asked = world.told.closed;
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_GRAVE);
    world.tap(KEY_W);
    world.until(|told| told.closed > asked, "the window asked to close");
    assert!(world.session.input_state().is_switching());
    world.tap(KEY_ESC);
    world.key(KEY_LEFTALT, false);
    assert!(!world.session.input_state().is_switching());
    assert_eq!(active(&world), Some(id(&first.surface)));
}

#[test]
fn q_asks_every_window_of_the_application_chosen_to_close_and_its_end_gives_the_keyboard_back() {
    let (mut world, _seated) = seated();
    let first = world.window();
    first.toplevel.set_app_id("org.example.Text".to_owned());
    world.show(&first.surface, 200, 160, RED);
    let second = world.window();
    second.toplevel.set_app_id("org.example.Text".to_owned());
    world.show(&second.surface, 60, 60, BLUE);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    assert!(world.session.input_state().is_switching());
    popup_shown(&mut world, &first.surface);
    // Q, as gnome-shell's switcher's: the application's every window is
    // asked to close; the switch goes on until they are gone.
    let asked = world.told.closed;
    world.tap(KEY_Q);
    world.until(
        |told| told.closed == asked + 2,
        "both windows asked to close",
    );
    for window in [&first, &second] {
        window.toplevel.destroy();
        window.xdg_surface.destroy();
        window.surface.destroy();
    }
    // The switch ends with them; its popup fades out, as gnome-shell's
    // does with nothing left in it.
    world.until_session(
        |session| session.desktop().switcher().is_none(),
        "the switch ended with its windows",
    );
    world.until_session(
        |session| !session.desktop().is_switcher_shown(),
        "the popup faded out",
    );
    // The switch holds the keyboard no longer: a window shown now has it
    // at once, Alt still held.
    world.told.take_heard();
    let third = world.shown(120, 100, GREEN);
    let heard = keyboard(&mut world);
    assert!(
        heard
            .iter()
            .any(|line| line.starts_with(&format!("keyboard enter {} ", id(&third.surface)))),
        "{heard:?}"
    );
    world.key(KEY_LEFTALT, false);
    assert!(!world.session.input_state().is_switching());
    world.told.take_heard();
    world.tap(KEY_A);
    let heard = keyboard(&mut world);
    assert!(
        heard.iter().any(|line| line == "key 30 pressed"),
        "{heard:?}"
    );
    assert_eq!(active(&world), Some(id(&third.surface)));
}

#[test]
fn a_second_key_shows_the_popup_at_once_and_an_application_s_windows_show_by_themselves() {
    let (mut world, _seated) = seated();
    let first = world.window();
    first.toplevel.set_app_id("org.example.Text".to_owned());
    world.show(&first.surface, 200, 160, RED);
    let second = world.window();
    second.toplevel.set_app_id("org.example.Text".to_owned());
    world.show(&second.surface, 60, 60, BLUE);
    let other = world.shown(120, 100, GREEN);
    // Tab twice at once: the popup shows with the second key, before its
    // delay ran out (`_showImmediately`).
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    assert!(!world.session.desktop().is_switcher_shown());
    // Up among the applications changes nothing, and shows nothing.
    world.tap(KEY_UP);
    assert!(!world.session.desktop().is_switcher_shown());
    world.tap(KEY_TAB);
    assert!(world.session.desktop().is_switcher_shown());

    // Back on the Text application, of two windows: half a second on, its
    // windows show below with none of them chosen.
    world.key(KEY_LEFTSHIFT, true);
    world.tap(KEY_TAB);
    world.key(KEY_LEFTSHIFT, false);
    let view = world.session.desktop().switcher().expect("a switch");
    assert_eq!(
        (view.application, view.window, view.windows_shown),
        (1, None, false)
    );
    world.until_session(
        |session| {
            session
                .desktop()
                .switcher()
                .is_some_and(|view| view.windows_shown)
        },
        "the application's windows shown by themselves",
    );
    drawn(&mut world, &other.surface);
    let view = world.session.desktop().switcher().expect("a switch");
    assert_eq!(view.window, None);
    // Up, they go and stay gone; Down chooses the first.
    world.tap(KEY_DOWN);
    world.tap(KEY_UP);
    let view = world.session.desktop().switcher().expect("a switch");
    assert_eq!((view.window, view.windows_shown), (None, false));
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&second.surface)));
    // The switch made, there is no choice left to change.
    let changed = world
        .session
        .desktop_mut()
        .change_switcher(0, |_| unreachable!("no switch to change"));
    assert!(!changed);
}

#[test]
fn alt_escape_raises_the_next_window_at_once_and_shift_the_last() {
    let (mut world, _seated) = seated();
    let [large, middling, small] = three(&mut world);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_ESC);
    assert!(!world.session.input_state().is_switching());
    assert_eq!(active(&world), Some(id(&middling.surface)));
    world.key(KEY_LEFTSHIFT, true);
    world.tap(KEY_ESC);
    world.key(KEY_LEFTSHIFT, false);
    world.key(KEY_LEFTALT, false);
    // Most recent: middling, small, large.
    assert_eq!(active(&world), Some(id(&large.surface)));
    let heard = keyboard(&mut world);
    assert!(
        !heard.iter().any(|line| line.starts_with("key 1 ")),
        "{heard:?}"
    );
    let _ = small;
}

#[test]
fn control_alt_delete_is_no_binding_and_reaches_the_client() {
    let (mut world, _seated) = seated();
    let window = world.shown(100, 60, RED);
    world.told.take_heard();
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_DELETE);
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTCTRL, false);
    assert!(!world.session.is_stopping());
    assert_eq!(world.session.take_said(), []);
    let heard = keyboard(&mut world);
    assert!(
        heard.contains(&"key 111 pressed".to_owned())
            && heard.contains(&"key 111 released".to_owned()),
        "{heard:?}"
    );
    assert_eq!(active(&world), Some(id(&window.surface)));
}

#[test]
fn control_alt_f2_without_a_seat_says_so() {
    let (mut world, _seated) = seated();
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_F2);
    assert!(world.session.take_said().contains(&(
        Priority::Info,
        "no switch to virtual terminal 2: the session has no seat".to_owned()
    )));
    assert!(!world.session.is_stopping());
}

#[test]
fn a_window_follows_the_pointer_for_its_client_s_press_and_with_super() {
    let (mut world, seated) = seated();
    let window = world.shown(200, 160, RED);
    assert_eq!(location(&world, &window), Some((60, 40)));
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    // Another serial than the press's is not followed.
    window.toplevel.move_(&seated.seat, serial.wrapping_add(1));
    world.point(71.0, 50.0);
    assert_eq!(location(&world, &window), Some((60, 40)));
    window.toplevel.move_(&seated.seat, serial);
    world.told.take_heard();
    world.pump();
    assert_eq!(
        pointer(&mut world),
        [
            format!("pointer leave {}", id(&window.surface)),
            "frame".to_owned()
        ]
    );
    world.point(81.0, 55.0);
    assert_eq!(location(&world, &window), Some((70, 45)));
    // Nothing reaches the client while it moves; the pointer left it.
    world.input(Event::Scroll {
        time_us: world.now_us(),
        axes: AxisFrame {
            source: Some(AxisSource::Wheel),
            vertical: AxisValue {
                value: 10.0,
                value120: 120,
                stop: false,
                inverted: false,
            },
            horizontal: AxisValue::default(),
        },
    });
    world.button(BTN_LEFT, false);
    assert_eq!(
        pointer(&mut world),
        [
            format!("pointer enter {} 11 10", id(&window.surface)),
            "frame".to_owned(),
        ]
    );
    // Let go, the press is no longer held: no move.
    window.toplevel.move_(&seated.seat, serial);
    world.pump();
    world.point(90.0, 60.0);
    assert_eq!(location(&world, &window), Some((70, 45)));
    // Super with the left button moves it, and the client hears neither.
    world.key(KEY_LEFTMETA, true);
    world.told.take_heard();
    world.button(BTN_LEFT, true);
    world.point(100.0, 70.0);
    world.button(BTN_LEFT, false);
    assert_eq!(location(&world, &window), Some((80, 55)));
    let heard = pointer(&mut world);
    assert!(
        !heard.iter().any(|line| line.starts_with("button ")),
        "{heard:?}"
    );
    world.key(KEY_LEFTMETA, false);
}

#[test]
fn a_second_button_while_the_first_reached_no_one_reaches_no_one_either() {
    let (mut world, _seated) = seated();
    let window = world.shown(200, 160, RED);
    world.point(70.0, 50.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.told.take_heard();
    world.button(BTN_RIGHT, true);
    world.button(BTN_RIGHT, false);
    world.button(BTN_LEFT, false);
    let heard = pointer(&mut world);
    assert!(
        !heard.iter().any(|line| line.starts_with("button ")),
        "{heard:?}"
    );
    assert_eq!(
        heard.first(),
        Some(&format!("pointer enter {} 10 10", id(&window.surface)))
    );
}

#[test]
fn the_pointer_shows_the_theme_s_cursor_once_used_and_a_client_s_surface_where_it_sets_one() {
    let (mut world, seated) = seated();
    let window = world.shown(200, 160, RED);
    let before = world.session.screen().read().expect("the screen");
    world.point(100.0, 100.0);
    drawn(&mut world, &window.surface);
    let after = world.session.screen().read().expect("the screen");
    // Somewhere in the 24 pixels square from the pointer, the theme's
    // arrow is drawn over the red.
    let changed = (100..124_usize)
        .flat_map(|y| (100..124_usize).map(move |x| (y * 320 + x) * 4))
        .filter(|at| before[*at..*at + 4] != after[*at..*at + 4])
        .count();
    assert!(changed > 0, "the theme's cursor drawn");
    // A surface of the client's, its hotspot at its corner.
    let cursor = world.bare();
    let serial = world.told.entered.expect("the pointer entered");
    seated.pointer.set_cursor(serial, Some(&cursor), 0, 0);
    world.show(&cursor, 4, 4, GREEN);
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(100, 100), GREEN_READ);
    assert_eq!(world.pixel(103, 103), GREEN_READ);
    assert_eq!(world.pixel(104, 104), RED_READ);
    // Its buffer offset by (-2, -2): the hotspot moves the other way.
    let buffer = world.buffer(4, 4, BLUE);
    cursor.attach(Some(&buffer), 0, 0);
    cursor.offset(-2, -2);
    cursor.damage_buffer(0, 0, 4, 4);
    cursor.commit();
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(98, 98), BLUE_READ);
    assert_eq!(world.pixel(102, 102), RED_READ);
    // Hidden.
    seated.pointer.set_cursor(serial, None, 0, 0);
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(98, 98), RED_READ);
    // Shown again, then its surface destroyed: the theme's again.
    seated.pointer.set_cursor(serial, Some(&cursor), 0, 0);
    world.pump();
    cursor.destroy();
    drawn(&mut world, &window.surface);
    let theme = world.session.screen().read().expect("the screen");
    assert_eq!(theme, after, "the theme's cursor where it was");
}

#[test]
fn on_an_output_at_2_the_pointer_shows_the_theme_s_larger_image_and_a_surface_at_the_scale() {
    // Requirement (M22.9, D-40): the pointer is drawn at its output's
    // scale. Technique: equivalence classes -- the theme's image and a
    // client's surface -- on an output of 320x240 pixels at 2. Oracle:
    // the theme's image nearest 24 at 2 is Adwaita's of 48 (cursor.rs),
    // over the pixel the pointer is in; a surface of 4x4 logical pixels
    // covers 8x8 pixels from the pixel its corner is in.
    let (mut world, seated) =
        seated_with(World::scaled(320, 240, Scale::from_120ths(240).expect("2")));
    let window = world.shown(100, 80, RED);
    world.point(50.0, 50.0);
    drawn(&mut world, &window.surface);
    let theme = cursor_drawn(world.session.desktop()).expect("the theme's cursor");
    assert_eq!((theme.width, theme.height), (48, 48));
    assert!(covers(theme, 100, 100), "{theme:?}");
    let cursor = world.bare();
    let serial = world.told.entered.expect("the pointer entered");
    seated.pointer.set_cursor(serial, Some(&cursor), 0, 0);
    world.show(&cursor, 4, 4, GREEN);
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(100, 100), GREEN_READ);
    assert_eq!(world.pixel(107, 107), GREEN_READ);
    assert_eq!(world.pixel(108, 108), RED_READ);
    assert_eq!(world.pixel(99, 99), RED_READ);
}

#[test]
fn a_window_that_goes_hands_the_focus_to_its_parent_or_the_window_used_before() {
    let (mut world, _seated) = seated();
    let parent = world.shown(200, 160, RED);
    let other = world.shown(120, 100, GREEN);
    let child = world.window();
    child.toplevel.set_parent(Some(&parent.toplevel));
    world.show(&child.surface, 60, 60, BLUE);
    assert_eq!(active(&world), Some(id(&child.surface)));
    // Unmapped: its parent, though another was used after it.
    child.surface.attach(None, 0, 0);
    child.surface.commit();
    world.pump();
    assert_eq!(active(&world), Some(id(&parent.surface)));
    // Gone: the window used before it.
    parent.toplevel.destroy();
    parent.xdg_surface.destroy();
    parent.surface.destroy();
    world.pump();
    assert_eq!(active(&world), Some(id(&other.surface)));
    other.toplevel.destroy();
    world.pump();
    assert_eq!(active(&world), None);
    let heard = keyboard(&mut world);
    assert_eq!(
        heard.last(),
        Some(&format!("keyboard leave {}", id(&other.surface)))
    );
}

/// A popup of `parent`, `width` x `height`, below and right of the point
/// `x`, `y` of its parent's geometry, asking for the grab for the press of
/// `grab` where one is given, shown.
fn popup(
    world: &mut World,
    seated: &Seated,
    parent: &xdg_surface::XdgSurface,
    (x, y, width, height): (i32, i32, i32, i32),
    grab: Option<u32>,
) -> Shown {
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let positioner = wm_base.create_positioner(&handle, ());
    positioner.set_size(width, height);
    positioner.set_anchor_rect(x, y, 1, 1);
    positioner.set_anchor(xdg_positioner::Anchor::TopLeft);
    positioner.set_gravity(xdg_positioner::Gravity::BottomRight);
    positioner.set_constraint_adjustment(xdg_positioner::ConstraintAdjustment::all());
    let surface = world.bare();
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let popup = xdg_surface.get_popup(Some(parent), &positioner, &handle, ());
    if let Some(serial) = grab {
        popup.grab(&seated.seat, serial);
    }
    world.told.configure = None;
    surface.commit();
    world.until(|told| told.configure.is_some(), "the popup's configure");
    let serial = world.told.configure.take().expect("a serial");
    xdg_surface.ack_configure(serial);
    world.show(&surface, width, height, GREEN);
    Shown {
        surface,
        xdg_surface,
        popup,
        positioner,
    }
}

/// A popup shown: its surface, its roles and its positioner.
struct Shown {
    surface: WlSurface,
    xdg_surface: xdg_surface::XdgSurface,
    popup: xdg_popup::XdgPopup,
    positioner: xdg_positioner::XdgPositioner,
}

#[test]
fn a_menu_s_grab_takes_the_keyboard_and_a_press_elsewhere_dismisses_it() {
    let (mut world, seated) = seated();
    let window = world.shown(200, 160, RED);
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let serial = world.told.pressed.expect("the press told");
    world.told.take_heard();
    let menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(serial),
    )
    .surface;
    assert_eq!(world.told.placed, Some((10, 10, 40, 30)));
    let desktop = world.session.desktop();
    assert_eq!(desktop.popups().len(), 1);
    assert!(desktop.popups()[0].grab.is_some());
    assert_eq!(desktop.popups()[0].location, Some(Point::new(70, 50)));
    // Clear of the pointer's image, at (70, 50).
    assert_eq!(world.pixel(108, 78), GREEN_READ);
    let heard = keyboard(&mut world);
    assert_eq!(
        heard,
        [
            format!("keyboard leave {}", id(&window.surface)),
            format!("keyboard enter {} []", id(&menu)),
            "modifiers 0 0 0 0".to_owned(),
        ]
    );
    world.tap(KEY_A);
    assert_eq!(keyboard(&mut world), ["key 30 pressed", "key 30 released"]);
    // The pointer, standing still, is on the popup now.
    assert_eq!(
        pointer(&mut world).first(),
        Some(&format!("pointer leave {}", id(&window.surface)))
    );
    // A press on the window outside the popup, of the same client, reaches
    // the window; on the background, it dismisses the popup.
    world.point(200.0, 150.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert_eq!(world.told.popups_done, 0);
    world.point(5.0, 5.0);
    world.told.take_heard();
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert_eq!(world.told.popups_done, 1);
    assert!(world.session.desktop().popups()[0].grab.is_none());
    assert_eq!(
        keyboard(&mut world),
        [
            format!("keyboard leave {}", id(&menu)),
            format!("keyboard enter {} []", id(&window.surface)),
            "modifiers 0 0 0 0".to_owned(),
        ]
    );
}

#[test]
fn a_grab_for_another_press_than_the_last_is_refused() {
    let (mut world, seated) = seated();
    let window = world.shown(200, 160, RED);
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let serial = world.told.pressed.expect("the press told");
    let _menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(serial.wrapping_sub(1)),
    );
    assert_eq!(world.told.popups_done, 1);
    assert!(world.session.desktop().popups()[0].grab.is_none());
}

#[test]
fn a_popup_past_the_output_is_flipped_and_moved_again_when_its_client_asks() {
    let (mut world, _seated) = seated();
    let window = world.shown(200, 160, RED);
    // The window is at (60, 40); a popup at its right edge, 80 wide,
    // would end at 340: flipped, it ends at the anchor rectangle's left
    // edge, its right one 1 further.
    let Shown {
        popup, positioner, ..
    } = popup_without_grab(&mut world, &window.xdg_surface, (200, 10, 80, 30));
    assert_eq!(world.told.placed, Some((121, 10, 80, 30)));
    // Moved: told where it is now.
    positioner.set_anchor_rect(20, 20, 1, 1);
    popup.reposition(&positioner, 7);
    world.told.placed = None;
    world.until(|told| told.placed.is_some(), "the popup moved");
    assert_eq!(world.told.placed, Some((20, 20, 80, 30)));
}

#[test]
fn a_popup_s_shadow_is_drawn_around_its_geometry_which_alone_is_picked() {
    // A popover as GTK draws one: its geometry, 20 x 20, inside a buffer
    // with a margin of 5 around it of half-transparent black, its shadow.
    // The shadow is drawn over the window below it -- cut to the geometry,
    // a popover's shadow stopped at a hard edge and filled each corner
    // with a square of it (the live demo, 2026-12-21) -- and the margin
    // takes no input: a pointer there is on the window.
    let (mut world, _seated) = seated();
    let window = world.shown(200, 160, RED);
    let wm_base: xdg_wm_base::XdgWmBase = world.bind("xdg_wm_base", 6);
    let handle = world.handle();
    let positioner = wm_base.create_positioner(&handle, ());
    positioner.set_size(20, 20);
    positioner.set_anchor_rect(100, 60, 1, 1);
    positioner.set_anchor(xdg_positioner::Anchor::TopLeft);
    positioner.set_gravity(xdg_positioner::Gravity::BottomRight);
    let surface = world.bare();
    let xdg_surface = wm_base.get_xdg_surface(&surface, &handle, ());
    let _popup = xdg_surface.get_popup(Some(&window.xdg_surface), &positioner, &handle, ());
    xdg_surface.set_window_geometry(5, 5, 20, 20);
    world.told.configure = None;
    surface.commit();
    world.until(|told| told.configure.is_some(), "the popup's configure");
    xdg_surface.ack_configure(world.told.configure.take().expect("a serial"));
    assert_eq!(world.told.placed, Some((100, 60, 20, 20)));
    let buffer = world.framed((30, 30), 5, 0x8000_0000, GREEN);
    surface.attach(Some(&buffer), 0, 0);
    surface.damage_buffer(0, 0, 30, 30);
    let frames = world.told.done.len();
    let _frame = surface.frame(&handle, ());
    surface.commit();
    world.until(|told| told.done.len() > frames, "the popup drawn");
    // The window is at (60, 40): the popup's geometry at (160, 100), its
    // buffer at (155, 95).
    assert_eq!(world.pixel(170, 110), GREEN_READ, "inside the geometry");
    for (x, y) in [(157, 97), (157, 110), (182, 110), (170, 122), (182, 122)] {
        let [red, green, blue, _] = world.pixel(x, y);
        assert!(
            (0x7e..=0x81).contains(&red) && green == 0 && blue == 0,
            "the shadow over the window at ({x}, {y}): {:?}",
            [red, green, blue]
        );
    }
    assert_eq!(world.pixel(186, 110), RED_READ, "past the buffer");
    // The pointer is on the window already: over the shadow it stays there,
    // moved, and nothing enters the popup.
    world.point(150.0, 110.0);
    world.told.take_heard();
    world.point(157.0, 110.0);
    assert_eq!(
        pointer(&mut world),
        ["motion 97 70".to_owned(), "frame".to_owned()],
        "the shadow takes no input"
    );
    world.point(170.0, 110.0);
    let heard = pointer(&mut world);
    assert!(
        heard.contains(&format!("pointer leave {}", id(&window.surface)))
            && heard.contains(&format!("pointer enter {} 15 15", id(&surface))),
        "{heard:?}"
    );
}

/// A popup as [`popup`] makes it, asking for no grab.
fn popup_without_grab(
    world: &mut World,
    parent: &xdg_surface::XdgSurface,
    placed: (i32, i32, i32, i32),
) -> Shown {
    let seated = bound(world);
    popup(world, &seated, parent, placed, None)
}

#[test]
fn while_a_client_s_menu_grabs_another_client_has_no_pointer_and_no_grab() {
    let (mut world, seated) = seated();
    let mut guest = world.guest();
    let (guest_window, guest_seated) = world.as_guest(&mut guest, |world| {
        let seated = bound(world);
        (world.shown(300, 220, BLUE), seated)
    });
    let window = world.shown(200, 160, RED);
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let serial = world.told.pressed.expect("the press told");
    let _menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(serial),
    );
    // Over the guest's window, outside the host's: the guest hears nothing.
    world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    world.point(15.0, 15.0);
    let heard = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert_eq!(heard, Vec::<String>::new());
    // A press on the guest's window dismisses the host's menu, and does
    // not reach the guest.
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert_eq!(world.told.popups_done, 1);
    let heard = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert_eq!(
        heard,
        [
            format!("pointer enter {} 5 5", id(&guest_window.surface)),
            "frame".to_owned()
        ]
    );
    // A grab granted again; the guest's window focused by the switcher
    // ends it.
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let serial = world.told.pressed.expect("the press told");
    let _menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(serial),
    );
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    world.key(KEY_LEFTALT, false);
    assert_eq!(world.told.popups_done, 2);
    assert_eq!(active(&world), Some(id(&guest_window.surface)));
    let _ = guest_seated;
}

/// A headless session of the tests' size on `seat`, and a client with
/// the seat bound.
fn seated_on(seat: Seat) -> (World, Seated) {
    seated_with(World::on_seat(seat))
}

/// What the session said once it read that it left the front
/// (`active` false), or came back to it.
fn following(world: &mut World, fake: &FakeLogind, active: bool) -> Vec<(Priority, String)> {
    fake.say(Say::Active(active, !active));
    said_by_logind(&mut world.session)
}

#[test]
fn the_devices_found_when_the_seat_is_taken_are_read_at_once() {
    let bus = system_bus();
    let _fake = FakeLogind::start(&bus, Keeping::default());
    // libinput's queue holds the devices it found; its descriptor says
    // nothing of them.
    let devices = FakeDevices::holding(vec![Queued::Found("touchpad")]);
    let played = Rc::clone(&devices.played);
    let (mut world, _seated) = seated_on(seat_with(&bus, devices));
    assert_eq!(played.borrow().calls, ["read", "set touchpad"]);
    assert_eq!(
        world.session.take_said(),
        [(
            Priority::Info,
            "the input device touchpad is found".to_owned()
        )]
    );
}

#[test]
fn leaving_the_front_hands_on_the_releases_then_the_clients_hear_they_left_and_back_enter_again() {
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let devices = FakeDevices::none();
    let played = Rc::clone(&devices.played);
    let (mut world, _seated) = seated_on(seat_with(&bus, devices));
    let window = world.shown(100, 60, RED);
    world.point(160.0, 120.0);
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.button(BTN_LEFT, true);
    world.told.take_heard();
    // What libinput queues when it lets the devices go, and when it takes
    // them again: the releases of what was held; the devices found again.
    let time_us = world.now_us();
    played.borrow_mut().released = [(KEY_LEFTCTRL, true), (KEY_LEFTALT, true), (BTN_LEFT, false)]
        .into_iter()
        .map(|(code, key)| {
            Queued::Event(if key {
                Event::Key {
                    time_us,
                    code,
                    pressed: false,
                }
            } else {
                Event::Button {
                    time_us,
                    button: code,
                    pressed: false,
                }
            })
        })
        .collect();
    played.borrow_mut().found = vec![Queued::Found("touchpad")];
    assert_eq!(
        following(&mut world, &fake, false),
        [(Priority::Notice, "the session left the front".to_owned())]
    );
    assert!(!world.session.is_in_front());
    world.pump();
    let surface = id(&window.surface);
    assert_eq!(
        keyboard(&mut world),
        [
            "key 29 released".to_owned(),
            "modifiers 8 0 0 0".to_owned(),
            "key 56 released".to_owned(),
            "modifiers 0 0 0 0".to_owned(),
            format!("keyboard leave {surface}"),
        ]
    );
    assert_eq!(
        pointer(&mut world),
        [
            "button 272 released".to_owned(),
            "frame".to_owned(),
            format!("pointer leave {surface}"),
            "frame".to_owned(),
        ]
    );
    // A window that maps while the session is away gets no keyboard.
    let other = world.shown(40, 30, GREEN);
    assert_eq!(keyboard(&mut world), Vec::<String>::new());
    world.told.take_heard();
    assert_eq!(
        following(&mut world, &fake, true),
        [
            (
                Priority::Info,
                "the input device touchpad is found".to_owned()
            ),
            (Priority::Notice, "the session is in front again".to_owned()),
        ]
    );
    assert!(world.session.is_in_front());
    assert_eq!(
        played.borrow().calls[..],
        ["read", "suspend", "read", "resume", "read", "set touchpad"]
    );
    world.pump();
    let other = id(&other.surface);
    assert_eq!(
        keyboard(&mut world),
        [
            format!("keyboard enter {other} []"),
            "modifiers 0 0 0 0".to_owned()
        ]
    );
    assert_eq!(
        pointer(&mut world),
        [format!("pointer enter {other} 20 15"), "frame".to_owned()]
    );
}

#[test]
fn a_move_and_the_buttons_held_end_with_the_devices_though_no_release_came() {
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let (mut world, _seated) = seated_on(seat(&bus));
    let window = world.shown(100, 60, RED);
    let before = location(&world, &window);
    world.point(160.0, 120.0);
    // Super and the left button move the window.
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(170.0, 125.0);
    let moved = location(&world, &window);
    assert_ne!(moved, before);
    // The window that moves had the pointer leave it.
    world.told.take_heard();
    following(&mut world, &fake, false);
    following(&mut world, &fake, true);
    world.pump();
    assert_eq!(
        pointer(&mut world),
        [
            format!("pointer enter {} 50 30", id(&window.surface)),
            "frame".to_owned(),
        ]
    );
    // Back, the pointer moves alone, and the window under it hears it.
    world.point(150.0, 110.0);
    assert_eq!(location(&world, &window), moved);
    let heard = pointer(&mut world);
    assert_eq!(heard, ["motion 30 15".to_owned(), "frame".to_owned()]);
}

#[test]
fn caps_lock_lights_the_keyboards_and_stays_on_across_a_switch() {
    const KEY_CAPSLOCK: u32 = 58;
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let devices = FakeDevices::none();
    let played = Rc::clone(&devices.played);
    let (mut world, _seated) = seated_on(seat_with(&bus, devices));
    let window = world.shown(100, 60, RED);
    world.tap(KEY_CAPSLOCK);
    world.tap(KEY_A);
    assert_eq!(played.borrow().calls, ["read", "leds caps"]);
    world.told.take_heard();
    following(&mut world, &fake, false);
    following(&mut world, &fake, true);
    world.pump();
    // Caps Lock is still on when the window has the keyboard again.
    assert_eq!(
        keyboard(&mut world),
        [
            format!("keyboard leave {}", id(&window.surface)),
            format!("keyboard enter {} []", id(&window.surface)),
            "modifiers 0 0 2 0".to_owned(),
        ]
    );
    world.tap(KEY_CAPSLOCK);
    assert_eq!(
        played.borrow().calls[..],
        [
            "read",
            "leds caps",
            "suspend",
            "read",
            "resume",
            "read",
            "leds"
        ]
    );
}

#[test]
fn caps_lock_without_a_seat_locks_and_lights_no_device() {
    const KEY_CAPSLOCK: u32 = 58;
    let (mut world, _seated) = seated();
    let _window = world.shown(100, 60, RED);
    world.told.take_heard();
    world.tap(KEY_CAPSLOCK);
    assert!(
        keyboard(&mut world).contains(&"modifiers 0 0 2 0".to_owned()),
        "Caps Lock locked"
    );
    assert_eq!(world.session.take_said(), []);
}

#[test]
fn devices_that_cannot_be_read_or_taken_again_are_the_session_s_errors() {
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let devices = FakeDevices::none();
    let played = Rc::clone(&devices.played);
    let (mut world, _seated) = seated_on(seat_with(&bus, devices));
    played.borrow_mut().fails_read = true;
    let error = world
        .session
        .read_devices(world.now_us())
        .expect_err("the devices failed");
    assert_eq!(error.to_string(), "libinput's events could not be read");
    played.borrow_mut().fails_read = false;
    following(&mut world, &fake, false);
    played.borrow_mut().refuses_resume = true;
    fake.say(Say::Active(true, true));
    let started = std::time::Instant::now();
    let error = loop {
        if let Err(error) = world.session.read_logind(world.now_us()) {
            break error;
        }
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never refused"
        );
    };
    assert_eq!(error.to_string(), "libinput could not take the seat again");
}

#[test]
fn logind_leaving_the_bus_ends_the_session_and_a_forged_word_of_it_does_not() {
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let (mut world, _seated) = seated_on(seat(&bus));
    // From anybody but the bus, it is no word of logind's leaving.
    fake.say(Say::ForgedOwner);
    fake.say(Say::Active(false, true));
    assert_eq!(
        said_by_logind(&mut world.session),
        [(Priority::Notice, "the session left the front".to_owned())]
    );
    fake.say(Say::Leave);
    let started = std::time::Instant::now();
    let error = loop {
        if let Err(error) = world.session.read_logind(world.now_us()) {
            break error;
        }
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never ended"
        );
    };
    assert_eq!(
        atomos_error::said(&error),
        "logind left the bus, and the session can no longer follow its seat"
    );
}

#[test]
fn a_seat_read_through_libinput_goes_on_without_the_devices_logind_refuses() {
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let (mut world, _seated) = seated_on(libinput_seat(&bus));
    world
        .session
        .read_devices(world.now_us())
        .expect("the devices read");
    for (active, said) in [
        (false, "the session left the front"),
        (true, "the session is in front again"),
    ] {
        fake.say(Say::Active(active, !active));
        let started = std::time::Instant::now();
        while !world
            .session
            .take_said()
            .iter()
            .any(|(_, line)| line == said)
        {
            world
                .session
                .read_logind(world.now_us())
                .expect("logind read");
            assert!(started.elapsed() < Timeout::Answer.duration(), "{said}");
        }
    }
    assert!(world.session.is_in_front());
}

#[test]
fn the_session_leaving_the_front_cancels_the_switch_and_switches_terminals_on_its_keys() {
    let bus = system_bus();
    let fake = FakeLogind::start(&bus, Keeping::default());
    let (mut world, _seated) = seated_on(seat(&bus));
    let [_, _, small] = three(&mut world);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    assert!(world.session.input_state().is_switching());
    world.told.take_heard();
    assert_eq!(
        following(&mut world, &fake, false),
        [(Priority::Notice, "the session left the front".to_owned())]
    );
    assert!(!world.session.input_state().is_switching());
    world.pump();
    // The keyboard was the compositor's: no client hears it come or go.
    assert_eq!(keyboard(&mut world), Vec::<String>::new());
    // A pause asked of a device is acknowledged.
    fake.say(Say::Pause("pause"));
    let started = std::time::Instant::now();
    while !fake
        .calls()
        .iter()
        .any(|call| call.starts_with("PauseDeviceComplete"))
    {
        world
            .session
            .read_logind(world.now_us())
            .expect("logind read");
        assert!(
            started.elapsed() < Timeout::Answer.duration(),
            "never acknowledged"
        );
    }
    assert_eq!(
        following(&mut world, &fake, true),
        [(Priority::Notice, "the session is in front again".to_owned())]
    );
    world.pump();
    assert_eq!(
        keyboard(&mut world),
        [
            format!("keyboard enter {} []", id(&small.surface)),
            "modifiers 0 0 0 0".to_owned(),
        ],
        "Alt forgotten, no key held"
    );
    drawn(&mut world, &small.surface);
    // Control+Alt+F3 switches to the third virtual terminal; the test's
    // logind refuses any other.
    world.key(KEY_LEFTCTRL, true);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_F3);
    assert!(
        fake.calls().contains(&"SwitchTo 3".to_owned()),
        "{:?}",
        fake.calls()
    );
    assert_eq!(world.session.take_said(), []);
    world.tap(KEY_F4);
    let said = world.session.take_said();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].0, Priority::Warning);
    assert!(
        said[0].1.starts_with("no switch to virtual terminal 4: "),
        "{said:?}"
    );
    // Its own terminal, the second, is in front already: logind is not
    // asked.
    let asked = fake.calls().len();
    world.tap(KEY_F2);
    assert_eq!(world.session.take_said(), []);
    assert_eq!(fake.calls().len(), asked, "{:?}", fake.calls());
    world.key(KEY_LEFTALT, false);
    world.key(KEY_LEFTCTRL, false);
    // A device taken away by force, or given back, changes nothing by
    // itself: the session's leaving says it.
    fake.say(Say::Pause("force"));
    fake.say(Say::Resume);
    // Away again, through the loop's own source for the bus; the devices'
    // source is read when it is readable.
    fake.say(Say::Active(false, true));
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    watch_seat(&event_loop.handle(), &world.session).expect("the seat watched");
    let started = std::time::Instant::now();
    let said = loop {
        event_loop
            .dispatch(Some(Duration::ZERO), &mut world.session)
            .expect("a turn");
        let said = world.session.take_said();
        if !said.is_empty() {
            break said;
        }
        assert!(started.elapsed() < Timeout::Answer.duration(), "never said");
    };
    assert_eq!(
        said,
        [(Priority::Notice, "the session left the front".to_owned())]
    );
}

#[test]
fn the_devices_are_read_when_their_descriptor_says_so() {
    let bus = system_bus();
    let _fake = FakeLogind::start(&bus, Keeping::default());
    let devices = FakeDevices::none();
    let played = Rc::clone(&devices.played);
    let mut waker = devices.waker.try_clone().expect("the waker");
    let (mut world, _seated) = seated_on(seat_with(&bus, devices));
    let mut event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    watch_seat(&event_loop.handle(), &world.session).expect("the seat watched");
    event_loop
        .dispatch(Some(Duration::ZERO), &mut world.session)
        .expect("a turn");
    assert_eq!(played.borrow().calls, ["read"]);
    waker.write_all(b"x").expect("woken");
    event_loop
        .dispatch(Some(Timeout::Answer.duration()), &mut world.session)
        .expect("a turn");
    assert_eq!(played.borrow().calls, ["read", "read"]);
    // Failing, the loop's turn fails.
    played.borrow_mut().fails_read = true;
    assert!(
        event_loop
            .dispatch(Some(Timeout::Answer.duration()), &mut world.session)
            .is_err()
    );
}

#[test]
fn a_session_without_a_seat_has_no_seat_to_watch_or_read() {
    let (mut world, _seated) = seated();
    let event_loop = EventLoop::<Session<Headless>>::new().expect("a loop");
    watch_seat(&event_loop.handle(), &world.session).expect("nothing to watch");
    world
        .session
        .read_logind(world.now_us())
        .expect("nothing to read");
    world
        .session
        .read_devices(world.now_us())
        .expect("no devices to read");
    assert!(world.session.is_in_front());
    assert_eq!(world.session.take_said(), []);
}

#[test]
fn a_window_that_goes_while_the_switcher_chooses_it_gives_its_place_to_the_next() {
    let (mut world, _seated) = seated();
    let [large, middling, small] = three(&mut world);
    // Chosen, then gone: the application now in its place is chosen, as
    // gnome-shell's switcher moves its choice (`_itemRemovedHandler`).
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    middling.toplevel.destroy();
    middling.xdg_surface.destroy();
    middling.surface.destroy();
    world.pump();
    let view = world.session.desktop().switcher().expect("a switch");
    assert_eq!(view.applications.len(), 2);
    assert_eq!(view.application, 1);
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&large.surface)));
    // Chosen, then unmapped: the same. The most recent: newest, large,
    // small; the last chosen, then hidden, gives its place to the one
    // before it.
    let newest = world.shown(200, 160, RED);
    world.key(KEY_LEFTALT, true);
    world.tap(KEY_TAB);
    world.tap(KEY_TAB);
    small.surface.attach(None, 0, 0);
    small.surface.commit();
    world.pump();
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&large.surface)));
    let _ = newest;
}

#[test]
fn the_pointer_passes_through_what_a_surface_s_input_region_leaves_out() {
    let (mut world, _seated) = seated();
    let large = world.shown(200, 160, RED);
    let small = world.window();
    // Only its left half takes input.
    let compositor: wl_compositor::WlCompositor = world.bind("wl_compositor", 6);
    let region = compositor.create_region(&world.handle(), ());
    region.add(0, 0, 30, 60);
    small.surface.set_input_region(Some(&region));
    world.show(&small.surface, 60, 60, BLUE);
    // The small one is at (130, 90).
    world.point(135.0, 100.0);
    assert_eq!(
        pointer(&mut world).iter().rev().nth(1),
        Some(&format!("pointer enter {} 5 10", id(&small.surface)))
    );
    world.point(175.0, 100.0);
    assert_eq!(
        pointer(&mut world).iter().rev().nth(1),
        Some(&format!("pointer enter {} 115 60", id(&large.surface)))
    );
}

#[test]
fn a_press_on_a_subsurface_focuses_its_window_and_holds_it_until_it_goes() {
    let (mut world, _seated) = seated();
    let large = world.shown(200, 160, RED);
    let small = world.shown(60, 60, BLUE);
    let (child, _subsurface) = world.subsurface(&large.surface, 10, 10);
    world.show(&child, 20, 20, GREEN);
    // Placed with its parent's next commit, at (70, 50) of the screen.
    drawn(&mut world, &large.surface);
    world.point(75.0, 55.0);
    world.button(BTN_LEFT, true);
    assert_eq!(active(&world), Some(id(&large.surface)));
    let heard = pointer(&mut world);
    assert!(
        heard.contains(&format!("pointer enter {} 5 5", id(&child))),
        "{heard:?}"
    );
    // The surface pressed on goes while the button is held: the pointer
    // is the large window's again, and the release reaches no one gone.
    child.destroy();
    world.pump();
    world.point(80.0, 60.0);
    world.button(BTN_LEFT, false);
    assert_eq!(
        pointer(&mut world),
        [
            format!("pointer enter {} 15 15", id(&large.surface)),
            "frame".to_owned(),
            "motion 20 20".to_owned(),
            "frame".to_owned(),
            "button 272 released".to_owned(),
            "frame".to_owned(),
        ]
    );
    let _ = small;
}

#[test]
fn a_move_ends_where_its_window_goes_and_waits_for_no_repick() {
    let (mut world, seated) = seated();
    let window = world.shown(200, 160, RED);
    let hidden = world.window();
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    // A window not shown does not follow, for a press its client was told.
    hidden.toplevel.move_(&seated.seat, serial);
    world.pump();
    world.point(75.0, 55.0);
    assert_eq!(location(&world, &window), Some((60, 40)));
    window.toplevel.move_(&seated.seat, serial);
    world.pump();
    // A commit while it moves changes nothing under the pointer.
    drawn(&mut world, &window.surface);
    world.point(80.0, 60.0);
    assert_eq!(location(&world, &window), Some((65, 45)));
    // Gone while it moves: the pointer moves on alone.
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.pump();
    world.point(90.0, 70.0);
    world.button(BTN_LEFT, false);
    assert!(
        world
            .session
            .desktop()
            .windows()
            .iter()
            .all(|held| held.location.is_none())
    );
}

#[test]
fn a_cursor_surface_committed_while_hidden_is_not_shown() {
    let (mut world, seated) = seated();
    let window = world.shown(200, 160, RED);
    world.point(100.0, 100.0);
    let serial = world.told.entered.expect("the pointer entered");
    let cursor = world.bare();
    seated.pointer.set_cursor(serial, Some(&cursor), 0, 0);
    world.show(&cursor, 4, 4, GREEN);
    seated.pointer.set_cursor(serial, None, 0, 0);
    world.pump();
    world.show(&cursor, 4, 4, BLUE);
    // Hidden, it moves with nothing to draw anew.
    world.point(101.0, 101.0);
    drawn(&mut world, &window.surface);
    assert_eq!(world.pixel(101, 101), RED_READ);
}

#[test]
fn a_popup_goes_with_its_role_unmapped_or_destroyed_and_a_popup_of_a_popup_is_placed_on_it() {
    let (mut world, seated) = seated();
    let window = world.shown(200, 160, RED);
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let serial = world.told.pressed.expect("the press told");
    let menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(serial),
    );
    // A submenu, of the menu at (70, 50): at (80, 55).
    let sub = popup_without_grab(&mut world, &menu.xdg_surface, (10, 5, 20, 20));
    let desktop = world.session.desktop();
    assert_eq!(desktop.popups()[1].location, Some(Point::new(80, 55)));
    // Drawn again where it is: nothing to place or configure.
    drawn(&mut world, &sub.surface);
    assert_eq!(
        world.session.desktop().popups()[1].location,
        Some(Point::new(80, 55))
    );
    // Unmapped, the grabbing menu lets the keyboard go back to the window.
    world.told.take_heard();
    menu.surface.attach(None, 0, 0);
    menu.surface.commit();
    world.pump();
    assert!(world.session.desktop().popups()[0].grab.is_none());
    assert!(keyboard(&mut world).contains(&format!("keyboard enter {} []", id(&window.surface))),);
    // The submenu's role destroyed: its surface's commits are no popup's.
    sub.popup.destroy();
    world.pump();
    assert_eq!(world.session.desktop().popups().len(), 1);
    sub.surface.commit();
    menu.popup.destroy();
    world.pump();
    assert_eq!(world.session.desktop().popups().len(), 0);
    assert!(!world.told.ended);
}

/// A press of the host's window at (70, 50), its serial: the window, 200
/// x 160, is at (60, 40).
fn pressed_on(world: &mut World) -> u32 {
    world.point(70.0, 50.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.told.pressed.expect("the press told")
}

#[test]
fn a_grab_for_a_press_whose_client_lost_the_pointer_is_refused() {
    let (mut world, seated) = seated();
    let mut guest = world.guest();
    let _guest_window = world.as_guest(&mut guest, |world| world.shown(300, 220, BLUE));
    let window = world.shown(200, 160, RED);
    let serial = pressed_on(&mut world);
    // Over the guest's window: the host's press is no longer one of the
    // client with the pointer.
    world.point(15.0, 15.0);
    let _menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(serial),
    );
    assert_eq!(world.told.popups_done, 1);
    assert!(world.session.desktop().popups()[0].grab.is_none());
}

#[test]
fn a_press_grants_one_grab_and_its_nested_menus_alone() {
    let (mut world, seated) = seated();
    let window = world.shown(200, 160, RED);
    let serial = pressed_on(&mut world);
    let menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(serial),
    );
    // A submenu of the grabbing menu, for the same press, nests in it.
    let submenu = popup(
        &mut world,
        &seated,
        &menu.xdg_surface,
        (40, 0, 30, 20),
        Some(serial),
    );
    assert_eq!(world.told.popups_done, 0);
    let popups = world.session.desktop().popups();
    assert!(popups[0].grab.is_some() && popups[1].grab.is_some());
    // Gone, the menus leave the press spent: another menu of the window
    // for it is refused.
    for shown in [submenu, menu] {
        shown.popup.destroy();
        shown.xdg_surface.destroy();
        shown.surface.destroy();
    }
    world.pump();
    let _again = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(serial),
    );
    assert_eq!(world.told.popups_done, 1);
    assert!(world.session.desktop().popups()[0].grab.is_none());
}

#[test]
fn another_client_s_window_focused_leaves_the_last_press_granting_nothing() {
    let (mut world, seated) = seated();
    let mut guest = world.guest();
    let window = world.shown(200, 160, RED);
    let serial = pressed_on(&mut world);
    // The guest's window maps, clear of the pointer, and has the focus.
    let guest_window = world.as_guest(&mut guest, |world| world.shown(20, 20, BLUE));
    assert_eq!(active(&world), Some(id(&guest_window.surface)));
    let _menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(serial),
    );
    assert_eq!(world.told.popups_done, 1);
    assert!(world.session.desktop().popups()[0].grab.is_none());
}

#[test]
fn a_key_s_press_grants_a_grab_but_not_once_the_switcher_took_the_keyboard() {
    let (mut world, seated) = seated();
    let _other = world.shown(100, 60, GREEN);
    let window = world.shown(200, 160, RED);
    // Alt told to the window, then the switcher takes the keyboard, and
    // is cancelled: the keyboard is the window's again.
    world.key(KEY_LEFTALT, true);
    let alt = world.told.pressed.expect("Alt told");
    world.tap(KEY_TAB);
    world.tap(KEY_ESC);
    world.key(KEY_LEFTALT, false);
    assert_eq!(active(&world), Some(id(&window.surface)));
    let _refused = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(alt),
    );
    assert_eq!(world.told.popups_done, 1);
    // A key pressed with the keyboard's focus grants it.
    world.tap(KEY_A);
    let key = world.told.pressed.expect("A told");
    let _granted = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(key),
    );
    assert_eq!(world.told.popups_done, 1);
    let popups = world.session.desktop().popups();
    assert!(popups.last().is_some_and(|menu| menu.grab.is_some()));
}

#[test]
fn a_window_above_covers_another_window_s_menu_and_takes_its_pointer() {
    let (mut world, _seated) = seated();
    let mut guest = world.guest();
    let window = world.shown(200, 160, RED);
    // The menu at (210, 140) to (250, 170).
    let menu = popup_without_grab(&mut world, &window.xdg_surface, (150, 100, 40, 30));
    assert_eq!(world.pixel(230, 155), GREEN_READ);
    let (guest_window, _guest_seated) = world.as_guest(&mut guest, |world| {
        let seated = bound(world);
        (world.shown(300, 220, BLUE), seated)
    });
    assert_eq!(world.pixel(230, 155), BLUE_READ);
    world.told.take_heard();
    world.point(230.0, 155.0);
    assert!(
        !pointer(&mut world).contains(&format!("pointer enter {} 20 15", id(&menu.surface))),
        "the menu under the guest's window has no pointer"
    );
    let heard = world.as_guest(&mut guest, |world| {
        world.pump();
        world.told.take_heard()
    });
    assert!(
        heard.contains(&format!(
            "pointer enter {} 150 110",
            id(&guest_window.surface)
        )) && heard.contains(&"motion 220 145".to_owned()),
        "{heard:?}"
    );
}

#[test]
fn a_menu_is_drawn_within_a_margin_and_takes_the_pointer_only_inside_its_configured_geometry() {
    let (mut world, _seated) = seated();
    let window = world.shown(200, 160, RED);
    // Configured 40 x 30 at (70, 50), its buffer made 80 x 60: drawn up to
    // SHADOW around what it was configured with, to x 142 -- room for a
    // shadow, and no further over the window -- and only what it was
    // configured with takes the pointer.
    let menu = popup_without_grab(&mut world, &window.xdg_surface, (10, 10, 40, 30));
    world.show(&menu.surface, 80, 60, GREEN);
    assert_eq!(world.pixel(105, 75), GREEN_READ);
    assert_eq!(world.pixel(130, 100), GREEN_READ);
    assert_eq!(
        world.pixel(141, 100),
        GREEN_READ,
        "the margin's last column"
    );
    assert_eq!(world.pixel(143, 100), RED_READ, "past the margin");
    assert_eq!(world.pixel(130, 109), GREEN_READ, "the buffer's last row");
    assert_eq!(world.pixel(130, 110), RED_READ, "below the buffer");
    world.told.take_heard();
    world.point(130.0, 100.0);
    let heard = pointer(&mut world);
    assert!(
        heard.contains(&"motion 70 60".to_owned())
            && !heard.iter().any(|line| line.starts_with("pointer enter")),
        "{heard:?}"
    );
    world.point(105.0, 75.0);
    let heard = pointer(&mut world);
    assert!(
        heard.contains(&format!("pointer leave {}", id(&window.surface)))
            && heard.contains(&format!("pointer enter {} 35 25", id(&menu.surface))),
        "{heard:?}"
    );
}

#[test]
fn menus_whose_parent_is_no_longer_shown_are_dismissed_and_not_drawn() {
    let (mut world, _seated) = seated();
    let window = world.shown(200, 160, RED);
    let menu = popup_without_grab(&mut world, &window.xdg_surface, (10, 10, 40, 30));
    let _submenu = popup_without_grab(&mut world, &menu.xdg_surface, (40, 0, 30, 20));
    // The menu unmapped: its submenu goes with it.
    menu.surface.attach(None, 0, 0);
    menu.surface.commit();
    world.pump();
    world.pump();
    assert_eq!(world.told.popups_done, 1);
    // The window unmapped: its other menu goes.
    let _other = popup_without_grab(&mut world, &window.xdg_surface, (100, 100, 40, 30));
    window.surface.attach(None, 0, 0);
    window.surface.commit();
    world.pump();
    world.pump();
    assert_eq!(world.told.popups_done, 2);
    let desktop = world.session.desktop();
    assert!(
        desktop
            .popups()
            .iter()
            .all(|popup| popup.location.is_none())
    );
    assert_eq!(desktop.visible(desktop.areas()[0]).count(), 0);
}

/// Verifies: R16.4. Technique: decision-table. Oracle: specification.
///
/// When the compositor pings a client, rule by rule: a window not yet
/// mapped is configured unpinged; mapped and configured, it is pinged; a
/// key, a button and a scroll each ping a client that answered; a client
/// whose ping is unanswered is given more and not pinged again; answered,
/// the next key pings it again; a scroll over no window pings nobody; a
/// request to close pings it; the pointer's motion over it pings nobody.
#[test]
fn a_client_is_pinged_as_it_is_given_what_a_person_waits_on_and_once_a_wait() {
    let (mut world, _seated) = seated();
    let unmapped = world.window();
    assert!(world.told.pings.is_empty(), "its first configure, unmapped");
    world.show(&unmapped.surface, 100, 60, RED);
    assert_eq!(world.told.pings.len(), 1, "the configure that activates it");
    // The screen's middle, where the window is placed.
    world.point(160.0, 120.0);
    world.point(161.0, 121.0);
    assert_eq!(world.told.pings.len(), 1, "the pointer moved over it");
    world.key(KEY_A, true);
    assert_eq!(world.told.pings.len(), 2, "a key");
    // Its answer read: the client wrote it as the ping came.
    world.pump();
    world.button(BTN_LEFT, true);
    assert_eq!(world.told.pings.len(), 3, "a button");
    // Let go before its answer is read: within the wait, no ping.
    world.button(BTN_LEFT, false);
    assert_eq!(world.told.pings.len(), 3, "a button let go within the wait");
    world.told.hanging = true;
    world.input(Event::Scroll {
        time_us: world.now_us(),
        axes: AxisFrame {
            source: Some(AxisSource::Wheel),
            vertical: AxisValue {
                value: 10.0,
                value120: 120,
                stop: false,
                inverted: false,
            },
            horizontal: AxisValue::default(),
        },
    });
    assert_eq!(world.told.pings.len(), 4, "a scroll");
    world.key(KEY_A, false);
    world.tap(KEY_SPACE);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert_eq!(world.told.pings.len(), 4, "given more while unanswered");
    let last = *world.told.pings.last().expect("a ping");
    world.told.pinged_on.take().expect("its shell").pong(last);
    world.told.hanging = false;
    world.pump();
    world.tap(KEY_SPACE);
    assert_eq!(world.told.pings.len(), 5, "a key after the answer");
    // A scroll over the background reaches no client.
    world.point(5.0, 5.0);
    world.input(Event::Scroll {
        time_us: world.now_us(),
        axes: AxisFrame {
            source: Some(AxisSource::Wheel),
            vertical: AxisValue {
                value: 10.0,
                value120: 120,
                stop: false,
                inverted: false,
            },
            horizontal: AxisValue::default(),
        },
    });
    assert_eq!(world.told.pings.len(), 5, "a scroll over no window");
    let id = {
        use wayland_server::Resource as _;
        world.session.desktop().windows()[0]
            .toplevel
            .wl_surface()
            .id()
    };
    world.session.desktop_mut().close(&id);
    world.pump();
    assert_eq!(world.told.closed, 1);
    assert_eq!(world.told.pings.len(), 6, "a request to close");
}

/// Verifies: R16.4. Technique: scenario. Oracle: specification.
///
/// What the compositor keeps to say, timed on the session's own clock: a
/// client that answers at once, nothing; one that answers 300 ms after a
/// key, a notice that it answered late, given input, its window shown,
/// by its application's identifier; a second client that goes, its ping
/// unanswered for 1.2 s, a warning that it never answered, given the
/// configure that activated its window.
#[test]
fn a_client_that_answers_late_or_never_is_kept_to_be_said() {
    use atomos_compositor::desktop::responsiveness::{Answer, Awaited, Awaits, Unanswered};

    let (screen, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let (mut world, _seated) = seated_with(World::serving_stepped(session, clock.clone()));
    let late = world.window();
    late.toplevel.set_app_id("org.example.Late".to_owned());
    world.show(&late.surface, 100, 60, RED);
    world.pump();
    assert_eq!(world.told.pings.len(), 1, "the configure that activates it");
    assert!(
        world.session.desktop_mut().take_unanswered().is_empty(),
        "answered at once"
    );
    world.told.hanging = true;
    world.key(KEY_A, true);
    assert_eq!(world.told.pings.len(), 2, "a key");
    clock.advance(300_000);
    let last = *world.told.pings.last().expect("a ping");
    world.told.pinged_on.take().expect("its shell").pong(last);
    world.told.hanging = false;
    world.pump();
    let said = world.session.desktop_mut().take_unanswered();
    assert_eq!(
        said,
        [Unanswered {
            app_id: "org.example.Late".to_owned(),
            unanswered: Duration::from_millis(300),
            awaits: Awaits::default().with(Awaited::Input),
            visible: true,
            answer: Answer::Late,
        }]
    );
    assert_eq!(said[0].priority(), Priority::Notice);
    let mut guest = world.guest();
    world.as_guest(&mut guest, |world| {
        world.told.hanging = true;
        let gone = world.window();
        gone.toplevel.set_app_id("org.example.Gone".to_owned());
        world.show(&gone.surface, 60, 40, BLUE);
        assert_eq!(world.told.pings.len(), 1, "the configure that activates it");
    });
    clock.advance(1_200_000);
    drop(guest);
    world.pump();
    let said = world.session.desktop_mut().take_unanswered();
    let gone = said
        .iter()
        .find(|said| said.app_id == "org.example.Gone")
        .unwrap_or_else(|| panic!("the client gone is not said: {said:?}"));
    assert!(
        gone.answer == Answer::Never
            && gone.unanswered >= Duration::from_millis(1200)
            && gone.awaits.to_string().contains("configure")
            && gone.priority() == Priority::Warning,
        "{gone:?}"
    );
}

/// A quarter second, in microseconds: when a wait is said open.
const QUARTER_US: i64 = 250_000;

/// What `world`'s session keeps to be said as its stepped clock is moved
/// from deadline to deadline the session names, as its loop sleeps, until
/// `until_us` or no deadline is left.
fn unanswered_by(
    world: &mut World,
    until_us: i64,
) -> Vec<atomos_compositor::desktop::responsiveness::Unanswered> {
    let mut said = Vec::new();
    while world.now_us() < until_us && world.step() {
        said.append(&mut world.session.desktop_mut().take_unanswered());
    }
    said
}

/// Verifies: R16.4. Technique: scenario. Oracle: specification.
///
/// The one deadline each wait arms as it opens, a quarter second after its
/// ping, on the session's own clock, which its loop sleeps until: a
/// client that has not answered a key is said there, its answer pending,
/// to the microsecond, and not again however long it hangs, then said
/// answered as it does; one that answers at 249 ms is said nothing; one
/// that answers at 251 ms, open at 250 ms and answered at 251 ms; one
/// whose shell goes in between, open, then never answered.
#[test]
fn a_hang_is_said_at_a_quarter_second_however_it_ends_and_if_it_never_does() {
    use atomos_compositor::desktop::responsiveness::Answer;

    let (screen, clock) = stepped_headless(WIDTH, HEIGHT, 60_000);
    let session = Session::new(screen, us(), None).expect("a session");
    let (mut world, _seated) = seated_with(World::serving_stepped(session, clock.clone()));
    let slow = world.window();
    slow.toplevel.set_app_id("org.example.Slow".to_owned());
    world.show(&slow.surface, 100, 60, RED);
    // The ping of the configure that activates it read, its answer read.
    world.pump();
    world.pump();
    let now = world.now_us();
    assert!(
        unanswered_by(&mut world, now + 4 * QUARTER_US).is_empty(),
        "answered at once"
    );
    // A key it never answers: said open at 250 ms, once.
    world.told.hanging = true;
    world.key(KEY_A, true);
    let since = world.now_us();
    let said = unanswered_by(&mut world, since + 4 * QUARTER_US);
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(
        (
            said[0].app_id.as_str(),
            said[0].unanswered.as_micros(),
            said[0].answer,
            said[0].priority()
        ),
        (
            "org.example.Slow",
            250_000,
            Answer::Pending,
            Priority::Notice
        )
    );
    clock.advance(4 * QUARTER_US);
    world.pump();
    assert!(
        world.session.desktop_mut().take_unanswered().is_empty(),
        "said once"
    );
    let answer = |world: &mut World| {
        let last = *world.told.pings.last().expect("a ping");
        world.told.pinged_on.take().expect("its shell").pong(last);
        world.pump();
        world.session.desktop_mut().take_unanswered()
    };
    let said = answer(&mut world);
    assert_eq!(
        said.iter()
            .map(|said| (said.unanswered.as_micros(), said.answer))
            .collect::<Vec<_>>(),
        [(1_250_000, Answer::Late)]
    );
    // Answered at 249 ms: nothing, now or later.
    world.key(KEY_A, false);
    clock.advance(QUARTER_US - 1000);
    assert!(answer(&mut world).is_empty(), "answered at 249 ms");
    let now = world.now_us();
    assert!(
        unanswered_by(&mut world, now + 4 * QUARTER_US).is_empty(),
        "its deadline went with it"
    );
    // Answered at 251 ms: open at 250 ms, then answered.
    world.key(KEY_A, true);
    let since = world.now_us();
    let said = unanswered_by(&mut world, since + QUARTER_US);
    assert_eq!(
        said.iter().map(|said| said.answer).collect::<Vec<_>>(),
        [Answer::Pending]
    );
    clock.advance(1000);
    let said = answer(&mut world);
    assert_eq!(
        said.iter()
            .map(|said| (said.unanswered.as_micros(), said.answer))
            .collect::<Vec<_>>(),
        [(251_000, Answer::Late)]
    );
    // A guest whose shell goes in between: open, then never answered.
    world.told.hanging = false;
    world.pump();
    a_guest_goes_unanswered(&mut world, &clock);
}

/// A guest of `world` that never answers the configure that activates its
/// window, its shell gone a quarter second after it is said open, on the
/// stepped `clock`: said open at 250 ms, then never answered at 500 ms.
fn a_guest_goes_unanswered(world: &mut World, clock: &common::clock::Stepped) {
    use atomos_compositor::desktop::responsiveness::{Answer, Unanswered};

    let mut guest = world.guest();
    world.as_guest(&mut guest, |world| {
        world.told.hanging = true;
        let gone = world.window();
        gone.toplevel.set_app_id("org.example.Gone".to_owned());
        world.show(&gone.surface, 60, 40, BLUE);
        assert_eq!(world.told.pings.len(), 1, "the configure that activates it");
    });
    let since = world.now_us();
    let gone = |said: Vec<Unanswered>| {
        said.into_iter()
            .filter(|said| said.app_id == "org.example.Gone")
            .map(|said| (said.unanswered.as_micros(), said.answer))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        gone(unanswered_by(world, since + QUARTER_US)),
        [(250_000, Answer::Pending)]
    );
    clock.advance(QUARTER_US);
    drop(guest);
    world.pump();
    assert_eq!(
        gone(world.session.desktop_mut().take_unanswered()),
        [(500_000, Answer::Never)]
    );
}
