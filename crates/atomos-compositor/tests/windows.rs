// SPDX-License-Identifier: GPL-3.0-or-later

//! Window management in a headless session, driven by test clients as an
//! application and a person drive it: where windows are placed, maximising,
//! tiling and full screen asked by the client, by GNOME's keys and by a drag
//! to an edge, resizing from an edge, minimising and closing, GNOME's
//! dynamic workspaces, the activities overview, and what the shell's
//! components are told -- each read back as the client is configured, as the
//! desktop holds it, and as the screen shows it, against golden pictures.

mod common;

use std::path::PathBuf;

use atomos_compositor::desktop::{
    ANIMATION_US, Direction, MINIMUM_WORKSPACES, Mode, OutOfRange, SUSPEND_AFTER_US, ShellChange,
    ShownAgain, Side, Snap, Suspension, WindowNumber,
};
use atomos_compositor::headless::Headless;
use atomos_compositor::session::{Head, Rendered, Screen, Session};
use atomos_motion::Curve;
use atomos_testkit::floats;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size};
use atomos_wayland_protocols::xdg_shell::client::xdg_toplevel::{ResizeEdge, WmCapabilities};
use gtk::{gdk, glib, prelude::*};
use proptest::prelude::*;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_server::Resource as _;

use common::clock::Stepped;
use common::desktop::{active, held, server_id};
use common::returns::{
    DARK_AFTER_A_SECOND, dark_until_suspended_and_lit, darkening_session, shown_full,
};
use common::world::{HEIGHT, Told, WIDTH, Window, World, background, states_of};

/// The kernel's key numbers the tests press.
const KEY_ESC: u32 = 1;
const KEY_H: u32 = 35;
const KEY_LEFTSHIFT: u32 = 42;
const KEY_LEFTALT: u32 = 56;
const KEY_F4: u32 = 62;
const KEY_F10: u32 = 68;
const KEY_TAB: u32 = 15;
const KEY_HOME: u32 = 102;
const KEY_END: u32 = 107;
const KEY_UP: u32 = 103;
const KEY_PAGEUP: u32 = 104;
const KEY_LEFT: u32 = 105;
const KEY_RIGHT: u32 = 106;
const KEY_DOWN: u32 = 108;
const KEY_PAGEDOWN: u32 = 109;
const KEY_LEFTMETA: u32 = 125;
const BTN_LEFT: u32 = 0x110;

/// `xdg_toplevel.state`'s values.
const MAXIMIZED: u32 = 1;
const FULLSCREEN: u32 = 2;
const RESIZING: u32 = 3;
const TILED_LEFT: u32 = 5;
const TILED_RIGHT: u32 = 6;
const TILED_TOP: u32 = 7;
const TILED_BOTTOM: u32 = 8;

/// The windows' colours, ARGB, and as the screen reads them back, RGBA.
const RED: u32 = 0xffff_0000;
const GREEN: u32 = 0xff00_ff00;
const BLUE: u32 = 0xff00_00ff;
const RED_READ: [u8; 4] = [0xff, 0, 0, 0xff];
const GREEN_READ: [u8; 4] = [0, 0xff, 0, 0xff];

/// A world with its seat bound, so that keys and the pointer reach it, on
/// a clock the test moves: the overview's passages and every frame they
/// draw are counted at the times the session's deadlines name, whatever
/// the machine's load.
fn with_seat() -> (World, WlSeat) {
    let mut world = World::new(60_000);
    let (seat, _keyboard, _pointer) = world.seat();
    world.told.take_heard();
    (world, seat)
}

/// The states of the last toplevel configure.
fn states(world: &World) -> Vec<u32> {
    let (_, _, states) = world.told.toplevel.last().expect("a configure");
    states
        .as_chunks::<4>()
        .0
        .iter()
        .map(|state| u32::from_ne_bytes(*state))
        .filter(|state| *state != 4)
        .collect()
}

/// The size of the last toplevel configure.
fn size(world: &World) -> (i32, i32) {
    let (width, height, _) = world.told.toplevel.last().expect("a configure");
    (*width, *height)
}

/// The client answers the last configure of `window`: acknowledges it and
/// draws a buffer of the size it asks, every pixel `pixel`.
fn answer(world: &mut World, window: &Window, pixel: u32) {
    let serial = world.told.configure.take().expect("a configure to answer");
    window.xdg_surface.ack_configure(serial);
    let (width, height) = size(world);
    world.show(&window.surface, width, height, pixel);
}

/// Waits for a configure after those counted by `before`.
fn configured(world: &mut World, before: usize) {
    world.until(|told| told.toplevel.len() > before, "a configure");
}

/// Where the desktop has the window of `window`.
fn placed_at(world: &World, window: &Window) -> Option<Point<Logical>> {
    use wayland_client::Proxy as _;
    let id = window.surface.id().protocol_id();
    world
        .session
        .desktop()
        .windows()
        .iter()
        .find(|held| {
            use wayland_server::Resource as _;
            held.toplevel.wl_surface().id().protocol_id() == id
        })
        .and_then(|held| held.location)
}

/// Presses `keys` in order, then lets them go in the reverse order.
fn chord(world: &mut World, keys: &[u32]) {
    for key in keys {
        world.key(*key, true);
    }
    for key in keys.iter().rev() {
        world.key(*key, false);
    }
}

/// Waits until the overview is wholly open, or wholly left.
fn overview_settled(world: &mut World, open: bool) {
    world.until_session(
        |session| {
            let progress = session.desktop().overview_progress();
            if open {
                progress >= 1.0
            } else {
                progress <= 0.0
            }
        },
        "the overview's passage",
    );
    settled(world);
}

/// Waits until a frame shows every change made so far, and nothing
/// moves any more.
fn settled<S: Screen>(world: &mut World<S>) {
    world.until_session(
        |session| !session.desktop().is_damaged() && !session.desktop().is_animating(),
        "the frame drawn",
    );
}

/// Holds the screen to the golden picture `name` of this target.
fn golden(world: &mut World, name: &str) {
    settled(world);
    let pixels = world.session.screen().read().expect("the screen read back");
    let texture = gdk::MemoryTexture::new(
        i32::try_from(WIDTH).expect("a width"),
        i32::try_from(HEIGHT).expect("a height"),
        gdk::MemoryFormat::R8g8b8a8,
        &glib::Bytes::from_owned(pixels),
        usize::try_from(WIDTH * 4).expect("a stride"),
    );
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/windows")
        .join(format!("{name}.png"));
    atomos_desktop_testkit::picture::compare(texture.upcast_ref(), &path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

#[test]
fn a_new_window_is_centred_and_the_next_cascaded_past_it() {
    let mut world = World::new(60_000);
    let first = world.shown(100, 80, RED);
    assert_eq!(placed_at(&world, &first), Some(Point::new(110, 80)));
    let second = world.shown(100, 80, GREEN);
    assert_eq!(placed_at(&world, &second), Some(Point::new(160, 130)));
    // The third is held to the output: its cascade place runs off it.
    let third = world.shown(100, 80, BLUE);
    assert_eq!(placed_at(&world, &third), Some(Point::new(160, 80)));
    golden(&mut world, "cascade");
}

#[test]
fn a_window_with_a_parent_is_centred_over_it_a_third_down() {
    let mut world = World::new(60_000);
    let parent = world.shown(200, 150, RED);
    assert_eq!(placed_at(&world, &parent), Some(Point::new(60, 45)));
    let child = world.window();
    child.toplevel.set_parent(Some(&parent.toplevel));
    world.show(&child.surface, 100, 60, GREEN);
    assert_eq!(placed_at(&world, &child), Some(Point::new(110, 75)));
}

#[test]
fn a_window_that_covers_most_of_the_output_is_maximised_as_it_shows() {
    let mut world = World::new(60_000);
    let before = world.told.toplevel.len();
    let window = world.shown(300, 220, RED);
    configured(&mut world, before + 1);
    assert_eq!(size(&world), (320, 240));
    assert_eq!(states(&world), [MAXIMIZED]);
    answer(&mut world, &window, RED);
    assert_eq!(placed_at(&world, &window), Some(Point::new(0, 0)));
    // Floating again, it is given four fifths of the output at the most.
    let before = world.told.toplevel.len();
    window.toplevel.unset_maximized();
    configured(&mut world, before);
    assert_eq!(size(&world), (286, 209));
    assert_eq!(states(&world), Vec::<u32>::new());
}

#[test]
fn a_client_maximises_and_floats_its_window_again() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    let before = world.told.toplevel.len();
    window.toplevel.set_maximized();
    configured(&mut world, before);
    assert_eq!(size(&world), (320, 240));
    assert_eq!(states(&world), [MAXIMIZED]);
    // Not moved before its client answers.
    assert_eq!(placed_at(&world, &window), Some(Point::new(110, 80)));
    answer(&mut world, &window, RED);
    assert_eq!(placed_at(&world, &window), Some(Point::new(0, 0)));
    assert_eq!(held(&world, &window).mode, Mode::Maximised);
    assert_eq!(world.pixel(5, 5), RED_READ);
    let before = world.told.toplevel.len();
    window.toplevel.unset_maximized();
    configured(&mut world, before);
    assert_eq!(size(&world), (100, 80));
    answer(&mut world, &window, RED);
    assert_eq!(placed_at(&world, &window), Some(Point::new(110, 80)));
    assert_eq!(world.pixel(5, 5), background());
}

#[test]
fn a_client_makes_its_window_full_screen_and_leaves_it() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    let before = world.told.toplevel.len();
    window.toplevel.set_fullscreen(None);
    configured(&mut world, before);
    assert_eq!(size(&world), (320, 240));
    assert_eq!(states(&world), [FULLSCREEN]);
    answer(&mut world, &window, RED);
    assert_eq!(placed_at(&world, &window), Some(Point::new(0, 0)));
    assert!(held(&world, &window).fullscreen);
    let before = world.told.toplevel.len();
    window.toplevel.unset_fullscreen();
    configured(&mut world, before);
    assert_eq!(size(&world), (100, 80));
    answer(&mut world, &window, RED);
    assert_eq!(placed_at(&world, &window), Some(Point::new(110, 80)));
}

#[test]
fn super_and_the_arrows_tile_maximise_and_float_the_focused_window() {
    let (mut world, _seat) = with_seat();
    let left = world.shown(100, 80, RED);
    let right = world.shown(100, 80, GREEN);
    let before = world.told.toplevel.len();
    chord(&mut world, &[KEY_LEFTMETA, KEY_RIGHT]);
    configured(&mut world, before);
    assert_eq!(size(&world), (160, 240));
    assert_eq!(states(&world), [TILED_RIGHT, TILED_TOP, TILED_BOTTOM]);
    answer(&mut world, &right, GREEN);
    assert_eq!(placed_at(&world, &right), Some(Point::new(160, 0)));
    // The Super key let go after another key opens no overview.
    assert!(!world.session.desktop().is_overview_shown());
    // Alt+Escape focuses the window used before, the first; no pointer is
    // used, so none is drawn in the picture.
    chord(&mut world, &[KEY_LEFTALT, KEY_ESC]);
    let before = world.told.toplevel.len();
    chord(&mut world, &[KEY_LEFTMETA, KEY_LEFT]);
    world.until(
        |told| told.toplevel.len() > before && told.configure.is_some(),
        "the tiling configure",
    );
    assert_eq!(size(&world), (160, 240));
    assert_eq!(states(&world), [TILED_LEFT, TILED_TOP, TILED_BOTTOM]);
    answer(&mut world, &left, RED);
    assert_eq!(placed_at(&world, &left), Some(Point::new(0, 0)));
    golden(&mut world, "halves");
    // Super+Left again floats it; Super+Up maximises, Super+Down floats.
    let before = world.told.toplevel.len();
    chord(&mut world, &[KEY_LEFTMETA, KEY_LEFT]);
    configured(&mut world, before);
    assert_eq!(size(&world), (100, 80));
    answer(&mut world, &left, RED);
    let before = world.told.toplevel.len();
    chord(&mut world, &[KEY_LEFTMETA, KEY_UP]);
    configured(&mut world, before);
    assert_eq!(states(&world), [MAXIMIZED]);
    answer(&mut world, &left, RED);
    let before = world.told.toplevel.len();
    chord(&mut world, &[KEY_LEFTMETA, KEY_DOWN]);
    configured(&mut world, before);
    assert_eq!(states(&world), Vec::<u32>::new());
    assert_eq!(size(&world), (100, 80));
}

#[test]
fn a_window_dragged_to_an_edge_is_tiled_and_dragged_away_floats_again() {
    let (mut world, _seat) = with_seat();
    let window = world.shown(100, 80, RED);
    world.point(150.0, 100.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(2.0, 100.0);
    assert_eq!(world.session.desktop().snap(), Some(Snap::Tile(Side::Left)));
    // The place it would take is shown, the accent half seen through, over
    // the background where the window is not.
    settled(&mut world);
    let shown = world.pixel(100, 220);
    let expected = [0x2c, 0x51, 0x8a, 0xff];
    assert!(
        shown.iter().zip(expected).all(|(a, b)| a.abs_diff(b) <= 1),
        "{shown:?}"
    );
    world.point(300.0, 100.0);
    assert_eq!(
        world.session.desktop().snap(),
        Some(Snap::Tile(Side::Right))
    );
    world.point(150.0, 0.0);
    assert_eq!(world.session.desktop().snap(), Some(Snap::Maximise));
    world.point(2.0, 100.0);
    let before = world.told.toplevel.len();
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    configured(&mut world, before);
    assert_eq!(world.session.desktop().snap(), None);
    assert_eq!(size(&world), (160, 240));
    assert_eq!(states(&world), [TILED_LEFT, TILED_TOP, TILED_BOTTOM]);
    answer(&mut world, &window, RED);
    assert_eq!(placed_at(&world, &window), Some(Point::new(0, 0)));
    // Dragged down by less than the shake threshold it stays tiled; by more
    // it floats again under the pointer, at the same share of its width.
    world.point(50.0, 100.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(50.0, 140.0);
    assert_eq!(placed_at(&world, &window), Some(Point::new(0, 0)));
    let before = world.told.toplevel.len();
    world.point(50.0, 170.0);
    configured(&mut world, before);
    assert_eq!(size(&world), (100, 80));
    assert_eq!(held(&world, &window).mode, Mode::Floating);
    assert_eq!(placed_at(&world, &window), Some(Point::new(18, 0)));
    world.point(60.0, 180.0);
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    answer(&mut world, &window, RED);
    assert_eq!(placed_at(&world, &window), Some(Point::new(28, 10)));
}

#[test]
fn a_window_is_resized_from_the_edge_its_client_asks_the_other_standing() {
    let (mut world, seat) = with_seat();
    let window = world.shown(100, 80, RED);
    world.point(111.0, 100.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    window.toplevel.resize(&seat, serial, ResizeEdge::TopLeft);
    world.pump();
    let before = world.told.toplevel.len();
    world.point(91.0, 90.0);
    configured(&mut world, before);
    assert_eq!(size(&world), (120, 90));
    assert_eq!(states(&world), [RESIZING]);
    answer(&mut world, &window, RED);
    // The right and bottom edges stand where they were.
    assert_eq!(placed_at(&world, &window), Some(Point::new(90, 70)));
    let before = world.told.toplevel.len();
    world.button(BTN_LEFT, false);
    configured(&mut world, before);
    assert_eq!(states(&world), Vec::<u32>::new());
}

#[test]
fn super_h_minimises_alt_f4_closes_and_the_switcher_brings_a_minimised_window_back() {
    let (mut world, _seat) = with_seat();
    let first = world.shown(100, 80, RED);
    let second = world.shown(100, 80, GREEN);
    chord(&mut world, &[KEY_LEFTMETA, KEY_H]);
    assert!(held(&world, &second).minimised);
    settled(&mut world);
    // The first, beneath it, shows where the second stood alone.
    assert_eq!(world.pixel(250, 200), background());
    assert_eq!(world.pixel(120, 90), RED_READ);
    let first_id = {
        use wayland_client::Proxy as _;
        first.surface.id().protocol_id()
    };
    let active = active(&world);
    assert_eq!(active, Some(first_id));
    chord(&mut world, &[KEY_LEFTALT, KEY_TAB]);
    assert!(!held(&world, &second).minimised);
    settled(&mut world);
    assert_eq!(world.pixel(250, 200), GREEN_READ);
    // A window minimised without the focus leaves the focus where it is.
    let (first_server, second_server) = (server_id(&world, &first), server_id(&world, &second));
    world.session.desktop_mut().minimise(&first_server);
    assert!(held(&world, &first).minimised);
    assert_eq!(world.session.desktop().active(), Some(&second_server));
    let closed = world.told.closed;
    chord(&mut world, &[KEY_LEFTALT, KEY_F4]);
    world.until(|told| told.closed > closed, "the close");
}

/// `xdg_toplevel.state.activated`.
const ACTIVATED: u32 = 4;

/// `xdg_toplevel.state.suspended`.
const SUSPENDED: u32 = 9;

/// The states of the last toplevel configure `told` was told, activated
/// among them.
fn states_of_last(told: &Told) -> Vec<u32> {
    told.toplevel
        .last()
        .map_or_else(Vec::new, |(_, _, states)| states_of(states))
}

/// A frame the window asked for as its three seconds ran out -- read, but
/// no frame passed since -- is answered with the suspension too: its
/// toolkit applies the configure only at the frame it draws.
#[test]
fn a_frame_asked_for_as_the_window_is_suspended_is_answered_with_it() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    let id = server_id(&world, &window);
    world.session.desktop_mut().minimise(&id);
    world.until_session(
        |session| {
            session
                .desktop()
                .windows()
                .iter()
                .any(|held| matches!(held.suspension, Suspension::Hidden { .. }))
        },
        "the window hidden",
    );
    let due = world
        .session
        .desktop()
        .deadline()
        .expect("the suspension due");
    world.reach(due);
    let handle = world.handle();
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.connection.flush().expect("the requests sent");
    let now = world.now_us();
    world
        .session
        .dispatch_clients(now)
        .expect("the clients read");
    world.session.desktop_mut().advance(now);
    assert_eq!(held(&world, &window).suspension, Suspension::Suspended);
    let done = world.told.done.len();
    world.until(
        |told| told.done.len() > done,
        "the callback answered with the suspension",
    );
    assert_eq!(world.session.desktop().unexposed_callbacks(), 0);
}

#[test]
fn a_window_nobody_sees_is_suspended_after_mutter_s_delay_and_told_at_once_when_seen() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    let id = server_id(&world, &window);
    assert_eq!(held(&world, &window).suspension, Suspension::Active);
    let configures = world.told.toplevel.len();
    let hidden_at_us = world.now_us();
    world.session.desktop_mut().minimise(&id);
    world.until_session(
        |session| {
            session
                .desktop()
                .windows()
                .iter()
                .any(|held| matches!(held.suspension, Suspension::Hidden { .. }))
        },
        "the window hidden",
    );
    // A frame it asks for while hidden waits.
    let handle = world.handle();
    let _frame = window.surface.frame(&handle, ());
    window.surface.commit();
    world.until_session(
        |session| session.desktop().unexposed_callbacks() == 1,
        "the frame callback held",
    );
    let done = world.told.done.len();
    // Not told before Mutter's three seconds: a window passed over for a
    // moment is not suspended and woken.
    world.until(
        |told| states_of_last(told).contains(&SUSPENDED),
        "the window suspended",
    );
    // Told, its callback is answered, for its toolkit to apply the
    // configure at the frame it draws.
    world.until(
        |told| told.done.len() > done,
        "the callback answered with the suspension",
    );
    assert_eq!(world.session.desktop().unexposed_callbacks(), 0);
    let after_us = world.now_us() - hidden_at_us;
    assert!(
        after_us >= SUSPEND_AFTER_US,
        "suspended after {after_us} us"
    );
    let suspending = world.told.toplevel.len() - 1;
    assert!(
        world.told.toplevel[configures..suspending]
            .iter()
            .all(|(_, _, states)| !states_of(states).contains(&SUSPENDED)),
        "told before its time"
    );
    assert_eq!(held(&world, &window).suspension, Suspension::Suspended);
    // Shown again, it is told at the frame that shows it, its layout as it
    // was: the same size, the same states but this one and the focus.
    let (width, height, states) = world.told.toplevel[suspending].clone();
    world.session.desktop_mut().activate(&id);
    world.until(
        |told| !states_of_last(told).contains(&SUSPENDED),
        "the window told it is not suspended",
    );
    let (now_width, now_height, now_states) =
        world.told.toplevel.last().cloned().expect("a configure");
    assert_eq!((now_width, now_height), (width, height));
    let layout = |states: &[u8]| -> Vec<u32> {
        states_of(states)
            .into_iter()
            .filter(|state| ![ACTIVATED, SUSPENDED].contains(state))
            .collect()
    };
    assert_eq!(layout(&now_states), layout(&states));
    assert_eq!(held(&world, &window).suspension, Suspension::Active);
    // Hidden for less than the delay, it is never told.
    let told = world.told.toplevel.len();
    world.session.desktop_mut().minimise(&id);
    settled(&mut world);
    world.session.desktop_mut().activate(&id);
    settled(&mut world);
    world.until_session(
        |session| session.desktop().deadline().is_none(),
        "no suspension pending",
    );
    assert!(
        world.told.toplevel[told..]
            .iter()
            .all(|(_, _, states)| !states_of(states).contains(&SUSPENDED)),
        "a window hidden for a moment was suspended"
    );
    assert_eq!(held(&world, &window).suspension, Suspension::Active);
}

/// A window whose client bound xdg-shell before `suspended` came is never
/// held hidden: it could not be told it is suspended, and a configure that
/// says nothing new would only have it draw once more for nobody.
#[test]
fn a_window_of_a_client_that_cannot_be_told_it_is_suspended_is_never_hidden() {
    let mut world = World::new(60_000);
    let window = world.window_bound_at(5);
    world.show(&window.surface, 100, 80, RED);
    let id = server_id(&world, &window);
    world.session.desktop_mut().minimise(&id);
    settled(&mut world);
    assert!(!world.session.desktop().is_exposed(&id));
    assert_eq!(held(&world, &window).suspension, Suspension::Active);
    assert_eq!(world.session.desktop().deadline(), None);
}

#[test]
fn a_window_on_a_workspace_not_shown_is_hidden_and_a_window_unmapped_starts_anew() {
    let mut world = World::new(60_000);
    let _staying = world.shown(60, 40, GREEN);
    let window = world.shown(100, 80, RED);
    let id = server_id(&world, &window);
    // Carried to the second workspace, which shows it, and left there.
    world.session.desktop_mut().carry_to_workspace(&id, 1);
    world.session.desktop_mut().show_workspace(0);
    assert_eq!(held(&world, &window).workspace, 1);
    world.until_session(
        |session| {
            session
                .desktop()
                .windows()
                .iter()
                .any(|held| matches!(held.suspension, Suspension::Hidden { .. }))
        },
        "the window on the other workspace hidden",
    );
    // Its client takes its buffer away: it is not shown, and starts anew.
    window.surface.attach(None, 0, 0);
    window.surface.commit();
    world.until_session(
        |session| {
            session
                .desktop()
                .windows()
                .iter()
                .any(|held| held.location.is_none() && held.suspension == Suspension::Active)
        },
        "the window unmapped and active",
    );
    assert_eq!(world.session.desktop().deadline(), None);
}

#[test]
fn workspaces_are_made_and_dropped_as_gnome_makes_them() {
    let (mut world, _seat) = with_seat();
    world.session.desktop_mut().record_shell_changes(true);
    let first = world.shown(100, 80, RED);
    let second = world.shown(100, 80, GREEN);
    assert_eq!(
        world.session.desktop().workspaces().count(),
        MINIMUM_WORKSPACES
    );
    // Super+Shift+Page Down carries the focused window to the next
    // workspace and shows it there; a new empty one is made after it.
    chord(&mut world, &[KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_PAGEDOWN]);
    let workspaces = world.session.desktop().workspaces();
    assert_eq!((workspaces.count(), workspaces.active()), (3, 1));
    assert_eq!(held(&world, &second).workspace, 1);
    settled(&mut world);
    assert_eq!(world.pixel(250, 200), GREEN_READ);
    assert_eq!(world.pixel(120, 90), background());
    // Super+Page Up shows the first: its window is drawn and focused.
    chord(&mut world, &[KEY_LEFTMETA, KEY_PAGEUP]);
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    settled(&mut world);
    assert_eq!(world.pixel(120, 90), RED_READ);
    assert_eq!(world.pixel(250, 200), background());
    let first_id = {
        use wayland_client::Proxy as _;
        first.surface.id().protocol_id()
    };
    assert_eq!(active(&world), Some(first_id));
    // Super+End shows the last, the empty one, and no window has the focus;
    // Super+Home the first again. Nothing is dropped: every workspace but
    // the last holds a window.
    chord(&mut world, &[KEY_LEFTMETA, KEY_END]);
    let workspaces = world.session.desktop().workspaces();
    assert_eq!((workspaces.count(), workspaces.active()), (3, 2));
    assert_eq!(world.session.desktop().active(), None);
    chord(&mut world, &[KEY_LEFTMETA, KEY_HOME]);
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    // The window of the second workspace goes: the workspace, empty and not
    // shown, is dropped.
    second.toplevel.destroy();
    second.xdg_surface.destroy();
    second.surface.destroy();
    world.until_session(
        |session| session.desktop().windows().len() == 1,
        "the window gone",
    );
    let workspaces = world.session.desktop().workspaces();
    assert_eq!((workspaces.count(), workspaces.active()), (2, 0));
    // Carried alone to the next workspace, the window leaves the first
    // empty: it is dropped, and the window's workspace is the first again.
    chord(&mut world, &[KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_PAGEDOWN]);
    let workspaces = world.session.desktop().workspaces();
    assert_eq!((workspaces.count(), workspaces.active()), (2, 0));
    assert_eq!(held(&world, &first).workspace, 0);
    // The shell, taking the changes only now, is told where the
    // workspaces ended, once.
    let changes = world.session.desktop_mut().take_shell_changes();
    let told: Vec<_> = changes
        .iter()
        .filter(|change| matches!(change, ShellChange::Workspaces { .. }))
        .collect();
    assert_eq!(
        told,
        [&ShellChange::Workspaces {
            count: 2,
            active: 0
        }],
        "{changes:?}"
    );
}

#[test]
fn the_super_key_alone_opens_the_overview_and_a_click_on_a_window_activates_it() {
    let (mut world, _seat) = with_seat();
    world.session.desktop_mut().record_shell_changes(true);
    let first = world.shown(100, 80, RED);
    let second = world.shown(120, 90, GREEN);
    world.session.desktop_mut().take_shell_changes();
    chord(&mut world, &[KEY_LEFTMETA]);
    assert!(world.session.desktop().is_overview_shown());
    overview_settled(&mut world, true);
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        changes.contains(&ShellChange::Overview(true)),
        "{changes:?}"
    );
    let slot_of = |world: &World, window: &common::world::Window| {
        world
            .session
            .desktop()
            .overview_slot(&held(world, window).toplevel.wl_surface().id())
    };
    assert!(slot_of(&world, &second).is_some());
    golden(&mut world, "overview");
    // A click on the first window's slot activates it and leaves.
    let slot = slot_of(&world, &first).expect("the first window's slot");
    world.point(
        f64::from(slot.location.x + slot.size.width / 2),
        f64::from(slot.location.y + slot.size.height / 2),
    );
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert!(!world.session.desktop().is_overview_shown());
    let active = active(&world);
    let first_id = {
        use wayland_client::Proxy as _;
        first.surface.id().protocol_id()
    };
    assert_eq!(active, Some(first_id));
    overview_settled(&mut world, false);
    // Opened again, a click where no window is leaves it; so does Escape.
    chord(&mut world, &[KEY_LEFTMETA]);
    overview_settled(&mut world, true);
    world.point(1.0, 1.0);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert!(!world.session.desktop().is_overview_shown());
    chord(&mut world, &[KEY_LEFTMETA]);
    assert!(world.session.desktop().is_overview_shown());
    chord(&mut world, &[KEY_ESC]);
    assert!(!world.session.desktop().is_overview_shown());
}

#[test]
fn the_shell_is_told_the_windows_the_focus_and_the_workspaces_and_is_obeyed() {
    let mut world = World::new(60_000);
    world.session.desktop_mut().record_shell_changes(true);
    let first = world.shown(100, 80, RED);
    first.toplevel.set_title(common::wire("First"));
    first.toplevel.set_app_id(common::wire("org.example.First"));
    world.show(&first.surface, 100, 80, RED);
    let second = world.shown(100, 80, GREEN);
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        changes.iter().any(|change| matches!(
            change,
            ShellChange::Window {
                window: WindowNumber(1),
                app_id: Some(app_id),
                title: Some(title),
                workspace: 0,
                ..
            } if app_id == "org.example.First" && title == "First"
        )),
        "{changes:?}"
    );
    assert_eq!(
        changes
            .iter()
            .rev()
            .find(|change| matches!(change, ShellChange::Focus(_))),
        Some(&ShellChange::Focus(Some(WindowNumber(2))))
    );
    let state = world.session.desktop().whole_shell_state();
    assert!(state.contains(&ShellChange::Workspaces {
        count: 2,
        active: 0
    }));
    assert!(state.contains(&ShellChange::Overview(false)));
    assert!(state.contains(&ShellChange::Switcher {
        windows: Vec::new(),
        chosen: 0
    }));
    // The requests a component may make.
    let desktop = world.session.desktop_mut();
    desktop.activate_window(WindowNumber(1));
    desktop.activate_application("org.example.First");
    assert_eq!(
        desktop.switch_workspace(5),
        Err(OutOfRange { value: 5, last: 1 })
    );
    assert_eq!(
        desktop.move_window_to_workspace(WindowNumber(9), 7),
        Err(OutOfRange { value: 7, last: 1 })
    );
    desktop
        .move_window_to_workspace(WindowNumber(2), 1)
        .expect("a workspace there is");
    assert_eq!(desktop.workspaces().count(), 3);
    desktop.switch_workspace(1).expect("a workspace there is");
    assert_eq!(desktop.workspaces().active(), 1);
    desktop.set_overview(true);
    desktop.set_overview_areas(
        Rectangle::new(Point::new(0, 40), Size::new(320, 160)),
        Rectangle::new(Point::new(0, 0), Size::new(320, 36)),
    );
    let thumbnails = desktop.thumbnails();
    assert_eq!(thumbnails.len(), 3);
    assert_eq!(thumbnails[0].size, Size::new(48, 36));
    let changes = desktop.take_shell_changes();
    assert!(
        changes.contains(&ShellChange::Workspaces {
            count: 3,
            active: 1
        }),
        "{changes:?}"
    );
    let second_id = desktop
        .windows()
        .iter()
        .find(|window| window.number == WindowNumber(2))
        .map(|window| window.toplevel.wl_surface().id())
        .expect("the second window");
    assert!(
        desktop
            .overview_slot(&second_id)
            .is_some_and(|slot| slot.size.width > 0)
    );
    // The workspace shown, the second, with its window laid out, and the
    // strip of the three, the second marked.
    overview_settled(&mut world, true);
    golden(&mut world, "strip");
    let desktop = world.session.desktop_mut();
    desktop.set_overview(false);
    desktop.close_window(WindowNumber(2));
    world.until(|told| told.closed > 0, "the close");
    second.toplevel.destroy();
    second.xdg_surface.destroy();
    second.surface.destroy();
    world.until_session(
        |session| session.desktop().windows().len() == 1,
        "the window gone",
    );
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        changes.contains(&ShellChange::WindowClosed(WindowNumber(2))),
        "{changes:?}"
    );
}

/// The client destroys the window of `window`; waits until it is gone.
fn destroy(world: &mut World, window: &Window) {
    let count = world.session.desktop().windows().len();
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.until_session(
        |session| session.desktop().windows().len() < count,
        "the window gone",
    );
}

/// The accent's tile preview over the background, as the screen reads it
/// back, within a step of rounding.
fn previewed(world: &mut World, x: u32, y: u32) -> bool {
    let shown = world.pixel(x, y);
    shown
        .iter()
        .zip([0x2c, 0x51, 0x8a, 0xff])
        .all(|(a, b)| a.abs_diff(b) <= 1)
}

#[test]
fn requests_for_a_window_gone_or_unknown_and_for_what_is_change_nothing() {
    let mut world = World::new(60_000);
    world.session.desktop_mut().record_shell_changes(true);
    let kept = world.shown(100, 80, RED);
    let gone = world.shown(100, 80, GREEN);
    let (id, number) = (server_id(&world, &gone), held(&world, &gone).number);
    destroy(&mut world, &gone);
    let kept_id = server_id(&world, &kept);
    // A window never shown is not activated either.
    let unshown = world.window();
    let unshown_id = server_id(&world, &unshown);
    let desktop = world.session.desktop_mut();
    desktop.take_shell_changes();
    desktop.activate(&id);
    desktop.activate(&unshown_id);
    assert!(!desktop.set_mode(&id, Mode::Maximised));
    assert!(!desktop.set_fullscreen(&id, true));
    desktop.minimise(&id);
    desktop.close(&id);
    desktop.carry_to_workspace(&id, 1);
    desktop.activate_window(number);
    desktop.close_window(number);
    desktop.activate_application("org.example.None");
    desktop
        .move_window_to_workspace(number, 1)
        .expect("a workspace there is");
    let kept_number = desktop.windows()[0].number;
    desktop
        .move_window_to_workspace(kept_number, 0)
        .expect("a workspace there is");
    // The areas the overview has already are no change.
    let none = Rectangle::new(Point::new(0, 0), Size::new(0, 0));
    desktop.set_overview_areas(none, none);
    assert_eq!(desktop.take_shell_changes(), []);
    assert_eq!(desktop.workspaces().count(), MINIMUM_WORKSPACES);
    assert_eq!(desktop.active(), Some(&kept_id));
    // Asked to be what it is, the window is not laid out anew.
    assert!(!desktop.set_mode(&kept_id, Mode::Floating));
    assert!(!desktop.set_fullscreen(&kept_id, false));
    desktop.minimise(&kept_id);
    desktop.minimise(&kept_id);
    assert!(
        desktop
            .take_shell_changes()
            .contains(&ShellChange::Focus(None))
    );
    world.pump();
    assert_eq!(world.told.closed, 0);
    assert!(held(&world, &kept).minimised);
}

#[test]
fn with_no_window_focused_the_window_keys_do_nothing_and_workspaces_still_switch() {
    let (mut world, _seat) = with_seat();
    world.session.desktop_mut().record_shell_changes(true);
    let window = world.shown(100, 80, RED);
    // The only window minimised: no window has the focus.
    chord(&mut world, &[KEY_LEFTMETA, KEY_H]);
    assert!(held(&world, &window).minimised);
    assert_eq!(world.session.desktop().active(), None);
    let before = world.told.toplevel.len();
    chord(&mut world, &[KEY_LEFTMETA, KEY_UP]);
    chord(&mut world, &[KEY_LEFTALT, KEY_F4]);
    world.pump();
    assert_eq!(world.told.toplevel.len(), before);
    assert_eq!(world.told.closed, 0);
    // Super+Shift+Page Down, nothing to carry, shows the next workspace;
    // Page Up the first again, its only window still minimised.
    chord(&mut world, &[KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_PAGEDOWN]);
    let workspaces = world.session.desktop().workspaces();
    assert_eq!((workspaces.count(), workspaces.active()), (2, 1));
    chord(&mut world, &[KEY_LEFTMETA, KEY_PAGEUP]);
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    assert_eq!(world.session.desktop().active(), None);
    assert!(held(&world, &window).minimised);
    // Left of the first there is none: the first stays shown.
    world.session.desktop_mut().take_shell_changes();
    chord(&mut world, &[KEY_LEFTMETA, KEY_PAGEUP]);
    assert_eq!(world.session.desktop().workspaces().active(), 0);
    assert_eq!(world.session.desktop_mut().take_shell_changes(), []);
}

#[test]
fn alt_f10_toggles_maximised_and_a_client_asking_for_what_it_is_is_answered() {
    let (mut world, seat) = with_seat();
    let window = world.shown(100, 80, RED);
    let before = world.told.toplevel.len();
    chord(&mut world, &[KEY_LEFTALT, KEY_F10]);
    configured(&mut world, before);
    assert_eq!(states(&world), [MAXIMIZED]);
    answer(&mut world, &window, RED);
    // Asked again for what it is, the client is told it.
    let before = world.told.toplevel.len();
    window.toplevel.set_maximized();
    configured(&mut world, before);
    assert_eq!(states(&world), [MAXIMIZED]);
    assert_eq!(size(&world), (320, 240));
    answer(&mut world, &window, RED);
    let before = world.told.toplevel.len();
    chord(&mut world, &[KEY_LEFTALT, KEY_F10]);
    configured(&mut world, before);
    assert_eq!(states(&world), Vec::<u32>::new());
    answer(&mut world, &window, RED);
    let before = world.told.toplevel.len();
    window.toplevel.unset_fullscreen();
    configured(&mut world, before);
    assert_eq!(states(&world), Vec::<u32>::new());
    assert_eq!(size(&world), (100, 80));
    // A window menu is not offered yet: the request changes nothing.
    let before = world.told.toplevel.len();
    window.toplevel.show_window_menu(&seat, 0, 10, 10);
    world.pump();
    assert_eq!(world.told.toplevel.len(), before);
}

/// A window is told it may ask exactly what the desktop does: each
/// capability offered changes the window when asked for, and the one not
/// offered, the window menu, changes nothing.
#[test]
fn a_window_is_told_it_may_ask_exactly_what_the_desktop_does() {
    let (mut world, seat) = with_seat();
    let window = world.shown(100, 80, RED);
    assert_eq!(
        world.told.capabilities,
        [
            WmCapabilities::Maximize,
            WmCapabilities::Fullscreen,
            WmCapabilities::Minimize,
        ]
        .map(u32::from)
    );
    // Maximising, offered, maximises, and unmaximising floats it again.
    let before = world.told.toplevel.len();
    window.toplevel.set_maximized();
    configured(&mut world, before);
    assert_eq!(states(&world), [MAXIMIZED]);
    answer(&mut world, &window, RED);
    let before = world.told.toplevel.len();
    window.toplevel.unset_maximized();
    configured(&mut world, before);
    assert_eq!(states(&world), Vec::<u32>::new());
    answer(&mut world, &window, RED);
    // Full screen, offered, is entered and left.
    let before = world.told.toplevel.len();
    window.toplevel.set_fullscreen(None);
    configured(&mut world, before);
    assert_eq!(states(&world), [FULLSCREEN]);
    answer(&mut world, &window, RED);
    let before = world.told.toplevel.len();
    window.toplevel.unset_fullscreen();
    configured(&mut world, before);
    assert_eq!(states(&world), Vec::<u32>::new());
    answer(&mut world, &window, RED);
    // The window menu, not offered, changes nothing.
    let before = world.told.toplevel.len();
    window.toplevel.show_window_menu(&seat, 0, 10, 10);
    world.pump();
    assert_eq!(world.told.toplevel.len(), before);
    assert!(!held(&world, &window).minimised);
    // Minimising, offered, hides it.
    window.toplevel.set_minimized();
    world.pump();
    assert!(held(&world, &window).minimised);
}

#[test]
fn a_window_dragged_to_the_top_is_maximised_and_shaken_down_floats_again() {
    let (mut world, _seat) = with_seat();
    let window = world.shown(100, 80, RED);
    world.point(150.0, 100.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(300.0, 100.0);
    assert_eq!(
        world.session.desktop().snap(),
        Some(Snap::Tile(Side::Right))
    );
    settled(&mut world);
    assert!(previewed(&mut world, 250, 220));
    assert!(!previewed(&mut world, 100, 220));
    world.point(150.0, 0.0);
    assert_eq!(world.session.desktop().snap(), Some(Snap::Maximise));
    settled(&mut world);
    assert!(previewed(&mut world, 20, 220));
    let before = world.told.toplevel.len();
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    configured(&mut world, before);
    assert_eq!(states(&world), [MAXIMIZED]);
    answer(&mut world, &window, RED);
    assert_eq!(placed_at(&world, &window), Some(Point::new(0, 0)));
    // Maximised, it holds against a sideways drag, and floats again once
    // dragged down by the shake threshold.
    world.point(150.0, 100.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(250.0, 120.0);
    assert_eq!(placed_at(&world, &window), Some(Point::new(0, 0)));
    let before = world.told.toplevel.len();
    world.point(250.0, 150.0);
    configured(&mut world, before);
    assert_eq!(held(&world, &window).mode, Mode::Floating);
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    answer(&mut world, &window, RED);
    // Full screen, it is not dragged at all.
    let before = world.told.toplevel.len();
    window.toplevel.set_fullscreen(None);
    configured(&mut world, before);
    answer(&mut world, &window, RED);
    world.point(100.0, 100.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(200.0, 200.0);
    assert_eq!(placed_at(&world, &window), Some(Point::new(0, 0)));
    assert_eq!(world.session.desktop().snap(), None);
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
}

#[test]
fn a_move_or_resize_ends_with_its_window() {
    let (mut world, seat) = with_seat();
    let kept = world.shown(100, 80, GREEN);
    let window = world.shown(100, 80, RED);
    world.point(200.0, 170.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(2.0, 170.0);
    assert_eq!(world.session.desktop().snap(), Some(Snap::Tile(Side::Left)));
    destroy(&mut world, &window);
    assert_eq!(world.session.desktop().snap(), None);
    world.point(50.0, 50.0);
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    assert_eq!(world.session.desktop().snap(), None);
    // A resize, likewise.
    world.point(150.0, 100.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    kept.toplevel.resize(&seat, serial, ResizeEdge::Right);
    world.pump();
    destroy(&mut world, &kept);
    let before = world.told.toplevel.len();
    world.point(200.0, 100.0);
    world.button(BTN_LEFT, false);
    world.pump();
    assert_eq!(world.told.toplevel.len(), before);
    // Nothing of either grab is left: a new window is moved at once.
    let next = world.shown(100, 80, BLUE);
    let at = placed_at(&world, &next).expect("the window placed");
    world.point(f64::from(at.x + 50), f64::from(at.y + 40));
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(f64::from(at.x + 70), f64::from(at.y + 60));
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    assert_eq!(
        placed_at(&world, &next),
        Some(Point::new(at.x + 20, at.y + 20))
    );
}

#[test]
fn a_resize_is_held_to_the_window_s_largest_and_refused_where_it_may_not_be() {
    let (mut world, seat) = with_seat();
    let other = world.shown(100, 80, GREEN);
    let window = world.window();
    window.toplevel.set_max_size(130, 100);
    world.show(&window.surface, 100, 80, RED);
    assert_eq!(placed_at(&world, &window), Some(Point::new(160, 130)));
    world.point(200.0, 170.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    // No edge, or a press not the window's, starts nothing.
    window
        .toplevel
        .resize(&seat, serial.wrapping_add(1), ResizeEdge::Right);
    window.toplevel.resize(&seat, serial, ResizeEdge::None);
    world.pump();
    let before = world.told.toplevel.len();
    world.point(205.0, 175.0);
    world.pump();
    assert_eq!(world.told.toplevel.len(), before);
    // From the right edge: followed, then held at its largest width, the
    // height kept.
    window.toplevel.resize(&seat, serial, ResizeEdge::Right);
    world.pump();
    world.point(225.0, 200.0);
    configured(&mut world, before);
    assert_eq!(size(&world), (120, 80));
    assert_eq!(states(&world), [RESIZING]);
    let before = world.told.toplevel.len();
    world.point(245.0, 200.0);
    configured(&mut world, before);
    assert_eq!(size(&world), (130, 80));
    assert_eq!(states(&world), [RESIZING]);
    // Further out, it is asked nothing more.
    let before = world.told.toplevel.len();
    world.point(300.0, 230.0);
    world.pump();
    assert_eq!(world.told.toplevel.len(), before);
    // Another window drawn meanwhile is not moved by the resize.
    world.show(&other.surface, 100, 80, GREEN);
    assert_eq!(placed_at(&world, &other), Some(Point::new(110, 80)));
    answer(&mut world, &window, RED);
    assert_eq!(placed_at(&world, &window), Some(Point::new(160, 130)));
    let before = world.told.toplevel.len();
    world.button(BTN_LEFT, false);
    configured(&mut world, before);
    // From the bottom edge: held at its largest height, the width kept.
    world.point(200.0, 170.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    window.toplevel.resize(&seat, serial, ResizeEdge::Bottom);
    world.pump();
    let before = world.told.toplevel.len();
    world.point(200.0, 239.0);
    configured(&mut world, before);
    assert_eq!(size(&world), (130, 100));
    world.button(BTN_LEFT, false);
    answer(&mut world, &window, RED);
    // Smaller at its largest than the work area, it is not maximised: the
    // client is told it floats.
    let before = world.told.toplevel.len();
    window.toplevel.set_maximized();
    configured(&mut world, before);
    assert_eq!(states(&world), Vec::<u32>::new());
    // Maximised, or no longer shown, a window is not resized.
    let before = world.told.toplevel.len();
    other.toplevel.set_maximized();
    configured(&mut world, before);
    answer(&mut world, &other, GREEN);
    world.point(100.0, 100.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    other.toplevel.resize(&seat, serial, ResizeEdge::Right);
    window.surface.attach(None, 0, 0);
    window.surface.commit();
    window.toplevel.resize(&seat, serial, ResizeEdge::Right);
    world.pump();
    let before = world.told.toplevel.len();
    world.point(150.0, 150.0);
    world.pump();
    assert_eq!(world.told.toplevel.len(), before);
    world.button(BTN_LEFT, false);
}

#[test]
fn the_strip_shows_a_workspace_clicked_and_a_window_moved_away_leaves_its_slot() {
    let (mut world, _seat) = with_seat();
    world.session.desktop_mut().record_shell_changes(true);
    let _first = world.shown(100, 80, RED);
    let second = world.shown(100, 80, GREEN);
    let number = held(&world, &second).number;
    let desktop = world.session.desktop_mut();
    desktop
        .move_window_to_workspace(number, 1)
        .expect("a workspace there is");
    desktop.set_overview(true);
    // A strip below the output is none, and one too narrow for three
    // workspaces shows none of them.
    let windows = Rectangle::new(Point::new(0, 40), Size::new(320, 160));
    desktop.set_overview_areas(
        windows,
        Rectangle::new(Point::new(0, 300), Size::new(320, 36)),
    );
    assert_eq!(desktop.thumbnails(), []);
    desktop.set_overview_areas(windows, Rectangle::new(Point::new(0, 0), Size::new(4, 36)));
    assert_eq!(desktop.thumbnails(), []);
    overview_settled(&mut world, true);
    let desktop = world.session.desktop_mut();
    desktop.set_overview_areas(
        windows,
        Rectangle::new(Point::new(0, 0), Size::new(320, 36)),
    );
    let thumbnails = desktop.thumbnails();
    assert_eq!(thumbnails.len(), 3);
    let second_workspace = thumbnails[1];
    world.point(
        f64::from(second_workspace.location.x + second_workspace.size.width / 2),
        f64::from(second_workspace.location.y + second_workspace.size.height / 2),
    );
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert!(world.session.desktop().is_overview_shown());
    assert_eq!(world.session.desktop().workspaces().active(), 1);
    // Its window moved to the first workspace, it has no slot.
    let second_id = held(&world, &second).toplevel.wl_surface().id();
    assert!(world.session.desktop().overview_slot(&second_id).is_some());
    let desktop = world.session.desktop_mut();
    desktop.take_shell_changes();
    desktop
        .move_window_to_workspace(number, 0)
        .expect("a workspace there is");
    assert_eq!(desktop.overview_slot(&second_id), None);
    // Shown there and gone, it is told closed, the focus passing on, and
    // its caption is wanted no more.
    world.session.desktop_mut().show_workspace(0);
    world.session.desktop_mut().take_shell_changes();
    destroy(&mut world, &second);
    let changes = world.session.desktop_mut().take_shell_changes();
    assert_eq!(changes.first(), Some(&ShellChange::WindowClosed(number)));
    assert!(
        changes[1..].iter().all(|change| match change {
            ShellChange::Focus(focus) => focus.is_some(),
            ShellChange::Captions(captions) => captions.iter().all(|(held, _)| *held != number),
            _ => false,
        }),
        "{changes:?}"
    );
}

#[test]
fn a_window_held_by_a_button_as_the_overview_opens_loses_the_pointer() {
    let (mut world, _seat) = with_seat();
    let _window = world.shown(100, 80, RED);
    world.point(150.0, 100.0);
    world.button(BTN_LEFT, true);
    world.told.take_heard();
    // Scaled into its slot, the window takes no pointer, held or not.
    world.session.desktop_mut().set_overview(true);
    overview_settled(&mut world, true);
    world.point(10.0, 10.0);
    world.until(
        |told| {
            told.heard
                .iter()
                .any(|line| line.starts_with("pointer leave"))
        },
        "the pointer leaving the window",
    );
    world.button(BTN_LEFT, false);
    assert!(world.session.desktop().is_overview_shown());
}

#[test]
fn a_drag_ends_untiled_when_the_session_leaves_the_front() {
    let (mut world, _seat) = with_seat();
    let window = world.shown(100, 80, RED);
    world.point(150.0, 100.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(2.0, 100.0);
    assert_eq!(world.session.desktop().snap(), Some(Snap::Tile(Side::Left)));
    let before = world.told.toplevel.len();
    world.session.desktop_mut().set_in_front(false, 0);
    assert_eq!(world.session.desktop().snap(), None);
    assert!(world.session.desktop().is_damaged());
    world.session.desktop_mut().set_in_front(true, 0);
    world.pump();
    // Let go where it was dragged, floating: no tiling was asked.
    assert_eq!(held(&world, &window).mode, Mode::Floating);
    assert!(
        world
            .told
            .toplevel
            .iter()
            .skip(before)
            .all(|(width, height, _)| (*width, *height) != (160, 240))
    );
}

#[test]
fn a_window_retitled_again_and_again_holds_one_change_and_none_while_unbound() {
    let mut world = World::new(60_000);
    let window = world.shown(100, 80, RED);
    // No component bound: nothing is held, however often it changes.
    for index in 0..20 {
        window
            .toplevel
            .set_title(common::wire(&format!("Unbound {index}")));
        world.show(&window.surface, 100, 80, RED);
    }
    assert_eq!(world.session.desktop_mut().take_shell_changes(), []);
    // Bound: the changes of one thing replace each other until taken.
    world.session.desktop_mut().record_shell_changes(true);
    for index in 0..20 {
        window
            .toplevel
            .set_title(common::wire(&format!("Title {index}")));
        world.show(&window.surface, 100, 80, RED);
    }
    let changes = world.session.desktop_mut().take_shell_changes();
    let titles: Vec<_> = changes
        .iter()
        .filter_map(|change| match change {
            ShellChange::Window { title, .. } => Some(title.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(titles, [Some(common::wire("Title 19"))], "{changes:?}");
    // A window that closes leaves its closing alone: its untaken change
    // goes with it.
    let number = held(&world, &window).number;
    world.session.desktop_mut().set_overview(true);
    window.toplevel.set_title(common::wire("Last"));
    world.show(&window.surface, 100, 80, RED);
    destroy(&mut world, &window);
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        changes.contains(&ShellChange::WindowClosed(number)),
        "{changes:?}"
    );
    assert!(
        !changes.iter().any(|change| matches!(
            change,
            ShellChange::Window { window, .. } if *window == number
        )),
        "{changes:?}"
    );
    // The overview opened and left again and again: its last state alone.
    let desktop = world.session.desktop_mut();
    for shown in [false, true, false] {
        desktop.set_overview(shown);
    }
    let overview: Vec<_> = desktop
        .take_shell_changes()
        .into_iter()
        .filter(|change| matches!(change, ShellChange::Overview(_)))
        .collect();
    assert_eq!(overview, [ShellChange::Overview(false)]);
    // The last component gone: nothing held, nothing recorded.
    desktop.set_overview(true);
    desktop.record_shell_changes(false);
    assert_eq!(desktop.take_shell_changes(), []);
    desktop.set_overview(false);
    assert_eq!(desktop.take_shell_changes(), []);
}

/// Asks the overview's areas `windows` and `strip` of a desktop with a
/// window and its overview open, then draws it and presses at `x`, `y`:
/// every place it reckons stays on the output, and nothing ends it.
fn ask_areas(windows: Rectangle<Logical>, strip: Rectangle<Logical>, x: f64, y: f64) {
    let mut world = World::new(60_000);
    let _window = world.shown(100, 80, RED);
    let desktop = world.session.desktop_mut();
    desktop.set_overview(true);
    desktop.set_overview_areas(windows, strip);
    let output = Rectangle::new(Point::new(0, 0), Size::new(320, 240));
    for thumbnail in desktop.thumbnails() {
        assert_eq!(thumbnail.intersection(output), Some(thumbnail));
    }
    // The window's slot too, laid out in what was asked or in the work
    // area: on the output.
    for window in desktop.windows() {
        if let Some(rect) = desktop.overview_slot(&window.toplevel.wl_surface().id()) {
            assert_eq!(rect.intersection(output), Some(rect));
        }
    }
    world.pump();
    world.point(x, y);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.pump();
}

#[test]
fn areas_at_the_ends_of_i32_asked_by_a_component_are_held_to_the_output() {
    let rect = |x, y, width, height| Rectangle::new(Point::new(x, y), Size::new(width, height));
    ask_areas(
        rect(i32::MAX - 10, 0, 100, 100),
        rect(i32::MAX - 10, 0, 100, 100),
        10.0,
        10.0,
    );
    ask_areas(
        rect(i32::MIN, i32::MIN, i32::MAX, i32::MAX),
        rect(i32::MIN, 0, i32::MAX, 36),
        160.0,
        20.0,
    );
    ask_areas(
        rect(10, 10, -50, -50),
        rect(0, 0, i32::MAX, i32::MAX),
        160.0,
        120.0,
    );
}

/// A rectangle anywhere in `i32`, of any size.
fn any_rect() -> impl Strategy<Value = Rectangle<Logical>> {
    (any::<i32>(), any::<i32>(), any::<i32>(), any::<i32>()).prop_map(|(x, y, width, height)| {
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn whatever_areas_a_component_asks_are_held_to_the_output(
        windows in any_rect(),
        strip in any_rect(),
        x in floats::within(0.0_f64..320.0),
        y in floats::within(0.0_f64..240.0),
    ) {
        ask_areas(windows, strip, x, y);
    }
}

/// The client shows `window` again after it hid it: the first commit
/// without a buffer, the configure answered, then a buffer of `width` x
/// `height`, every pixel `pixel`.
fn shown_again(world: &mut World, window: &Window, width: i32, height: i32, pixel: u32) {
    world.told.configure = None;
    window.surface.commit();
    world.until(
        |told| told.configure.is_some(),
        "the configure of the window shown again",
    );
    let serial = world.told.configure.take().expect("a configure");
    window.xdg_surface.ack_configure(serial);
    world.show(&window.surface, width, height, pixel);
}

/// The client hides `window`: no buffer.
fn hidden(world: &mut World, window: &Window) {
    window.surface.attach(None, 0, 0);
    window.surface.commit();
    world.pump();
}

#[test]
fn a_window_geometry_reaching_past_its_surfaces_is_held_to_them() {
    let mut world = World::new(60_000);
    // Far larger than its buffer: no larger than the buffer, so neither
    // maximised nor reckoned past i32.
    let huge = world.window();
    huge.xdg_surface
        .set_window_geometry(0, 0, 100_000_000, 100_000_000);
    world.show(&huge.surface, 100, 80, RED);
    assert_eq!(placed_at(&world, &huge), Some(Point::new(110, 80)));
    assert_eq!(held(&world, &huge).mode, Mode::Floating);
    // Off its buffer altogether: the whole buffer.
    let off = world.window();
    off.xdg_surface.set_window_geometry(500, 500, 10, 10);
    world.show(&off.surface, 100, 80, GREEN);
    assert_eq!(placed_at(&world, &off), Some(Point::new(160, 130)));
}

#[test]
fn a_window_shown_and_hidden_again_and_again_keeps_its_number_and_one_change() {
    let mut world = World::new(60_000);
    world.session.desktop_mut().record_shell_changes(true);
    let window = world.shown(100, 80, RED);
    let number = held(&world, &window).number;
    world.session.desktop_mut().take_shell_changes();
    for _ in 0..10 {
        hidden(&mut world, &window);
        shown_again(&mut world, &window, 100, 80, RED);
    }
    assert_eq!(held(&world, &window).number, number);
    let changes = world.session.desktop_mut().take_shell_changes();
    let its: Vec<_> = changes
        .iter()
        .filter(|change| {
            matches!(
                change,
                ShellChange::Window { window, .. } | ShellChange::WindowClosed(window)
                    if *window == number
            )
        })
        .collect();
    assert_eq!(its.len(), 1, "{changes:?}");
    assert!(matches!(its[0], ShellChange::Window { .. }), "{changes:?}");
}

#[test]
fn a_window_shown_or_resized_while_the_overview_is_open_is_given_a_slot() {
    let mut world = World::new(60_000);
    let _first = world.shown(100, 80, RED);
    world.session.desktop_mut().set_overview(true);
    let second = world.shown(100, 80, GREEN);
    let id = held(&world, &second).toplevel.wl_surface().id();
    let first_slot = world
        .session
        .desktop()
        .overview_slot(&id)
        .expect("a slot for the window shown");
    assert!(first_slot.size.width > 0);
    // Drawn larger, it is laid out again.
    world.show(&second.surface, 200, 160, GREEN);
    let second_slot = world
        .session
        .desktop()
        .overview_slot(&id)
        .expect("a slot for the window resized");
    assert_ne!(first_slot, second_slot);
    // Left and opened again, it is laid out as it was.
    let desktop = world.session.desktop_mut();
    desktop.set_overview(false);
    desktop.set_overview(true);
    assert_eq!(desktop.overview_slot(&id), Some(second_slot));
}

#[test]
fn a_resize_let_go_before_its_last_size_is_drawn_keeps_the_far_edges() {
    let (mut world, seat) = with_seat();
    let window = world.shown(100, 80, RED);
    world.point(111.0, 100.0);
    world.button(BTN_LEFT, true);
    let serial = world.told.pressed.expect("the press told");
    window.toplevel.resize(&seat, serial, ResizeEdge::TopLeft);
    world.pump();
    let before = world.told.toplevel.len();
    world.point(91.0, 90.0);
    configured(&mut world, before);
    assert_eq!(size(&world), (120, 90));
    // Let go before the client drew the size asked.
    let before = world.told.toplevel.len();
    world.button(BTN_LEFT, false);
    configured(&mut world, before);
    answer(&mut world, &window, RED);
    // Its right and bottom edges stand where they were: 110 + 100, 80 + 80.
    assert_eq!(placed_at(&world, &window), Some(Point::new(90, 70)));
}

#[test]
fn the_switcher_is_told_its_entries_again_when_a_window_goes() {
    let (mut world, _seat) = with_seat();
    world.session.desktop_mut().record_shell_changes(true);
    let first = world.shown(100, 80, RED);
    let second = world.shown(100, 80, GREEN);
    let third = world.shown(100, 80, BLUE);
    let numbers = [&first, &second, &third].map(|window| held(&world, window).number);
    world.key(KEY_LEFTALT, true);
    world.key(KEY_TAB, true);
    world.key(KEY_TAB, false);
    world.key(KEY_TAB, true);
    world.key(KEY_TAB, false);
    // Most recent first: third, second, first; the first chosen. The shell
    // is told once the list shows.
    world.until_session(
        |session| session.desktop().is_switcher_shown(),
        "the switcher's list",
    );
    world.session.desktop_mut().take_shell_changes();
    destroy(&mut world, &second);
    let changes = world.session.desktop_mut().take_shell_changes();
    assert!(
        changes.contains(&ShellChange::Switcher {
            windows: vec![numbers[2], numbers[0]],
            chosen: 1
        }),
        "{changes:?}"
    );
    world.key(KEY_LEFTALT, false);
}

#[test]
fn a_window_minimised_while_it_is_dragged_is_let_go_untiled() {
    let (mut world, _seat) = with_seat();
    let window = world.shown(100, 80, RED);
    world.point(150.0, 100.0);
    world.key(KEY_LEFTMETA, true);
    world.button(BTN_LEFT, true);
    world.point(2.0, 100.0);
    assert_eq!(world.session.desktop().snap(), Some(Snap::Tile(Side::Left)));
    world.key(KEY_H, true);
    world.key(KEY_H, false);
    assert!(held(&world, &window).minimised);
    assert_eq!(world.session.desktop().snap(), None);
    let before = world.told.toplevel.len();
    world.button(BTN_LEFT, false);
    world.key(KEY_LEFTMETA, false);
    world.pump();
    assert_eq!(held(&world, &window).mode, Mode::Floating);
    assert!(
        world
            .told
            .toplevel
            .iter()
            .skip(before)
            .all(|(width, height, _)| (*width, *height) != (160, 240))
    );
}

/// The kernel's number of the Return key.
const KEY_ENTER: u32 = 28;

/// Drives the session as its own loop does with no client and no input to
/// wake it -- the stepped clock moved on to each time it names, and only
/// the work due done there ([`World::step`]) -- until the overview's
/// progress is `end`, or [`DRIVEN_US`] passed on the clock; answers each
/// frame drawn -- its progress, its time and whether the window of
/// `pointed` was highlighted at it --, in order. A session that names no
/// time while the passage still moves would sleep for ever: that ends the
/// drive at once.
fn passage_alone<S: Screen>(
    world: &mut World<S>,
    end: f64,
    pointed: Option<&wayland_server::backend::ObjectId>,
) -> Vec<Frame> {
    let until_us = world.now_us() + DRIVEN_US;
    let mut drawn = Vec::new();
    let mut last = world.session.desktop().frame_time_us();
    while world.now_us() < until_us && world.step() {
        let desktop = world.session.desktop();
        if desktop.frame_time_us() == last {
            continue;
        }
        last = desktop.frame_time_us();
        let progress = desktop.overview_progress();
        let highlighted = pointed.is_some() && desktop.overview_highlighted() == pointed;
        drawn.push(Frame {
            progress,
            at_us: last,
            lit: highlighted,
        });
        #[expect(clippy::float_cmp, reason = "the passage ends exactly at its end")]
        if progress == end && (pointed.is_none() || highlighted) {
            break;
        }
    }
    drawn
}

/// The longest [`passage_alone`] drives a session, in microseconds of its
/// clock: ten passages' time.
const DRIVEN_US: i64 = 10 * ANIMATION_US;

/// A frame [`passage_alone`] saw drawn.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Frame {
    /// How far the overview was open.
    progress: f64,
    /// Its predicted presentation, in microseconds of the session's clock.
    at_us: i64,
    /// Whether the window pointed at was highlighted.
    lit: bool,
}

/// The progress of each frame of `drawn`.
fn progress(drawn: &[Frame]) -> Vec<f64> {
    drawn.iter().map(|frame| frame.progress).collect()
}

/// The Super key pressed and let go alone, handed to the session as its
/// devices hand it on and nothing else done -- no client's event read, no
/// frame drawn; answers when it was let go, on the session's clock.
fn super_alone<S: Screen>(world: &mut World<S>) -> i64 {
    use atomos_compositor::input::Event;
    for pressed in [true, false] {
        let time_us = world.now_us();
        world.session.input(
            Event::Key {
                time_us,
                code: KEY_LEFTMETA,
                pressed,
            },
            time_us,
        );
    }
    world.now_us()
}

/// The refresh interval of the tests' output at 60 Hz, in microseconds,
/// as the frame clock rounds it.
const REFRESH_US: i64 = 16_667;

/// The passage from `from` to `to` as the frames show it that are
/// presented a refresh apart from the first: each frame's progress, the
/// first's `from`, on the motion's curve, until the frame at or past its
/// duration, which shows `to`. Computed as the desktop computes it, so
/// that a frame shows exactly what this says.
fn passage(from: f64, to: f64) -> Vec<f64> {
    passage_every(REFRESH_US, from, to)
}

/// [`passage`] on a monitor whose refresh lasts `refresh_us`.
fn passage_every(refresh_us: i64, from: f64, to: f64) -> Vec<f64> {
    let at = |elapsed_us: i64| from + (to - from) * Curve::Move.at(share(elapsed_us));
    let refreshes = (ANIMATION_US + refresh_us - 1) / refresh_us;
    (0..=refreshes)
        .map(|refresh| at(refresh * refresh_us))
        .collect()
}

/// The time of each frame of `drawn` after the one before it.
fn spacing(drawn: &[Frame]) -> Vec<i64> {
    drawn
        .windows(2)
        .map(|pair| pair[1].at_us - pair[0].at_us)
        .collect()
}

#[test]
fn the_overview_s_passage_runs_to_its_end_with_nothing_else_to_wake_the_session() {
    // Before, the passage drew its first frame and stopped until a client
    // or the pointer woke the loop: Super showed nothing, then the
    // overview at once (the owner, on the laptop, 2026-12-22). Technique:
    // state transition on the test's clock; oracle: the passage computed
    // as the motion's curve says, frame by frame.
    let (mut world, _seat) = with_seat();
    let _window = world.shown(100, 80, RED);
    settled(&mut world);
    assert_eq!(world.session.clock().refresh_interval_us(), REFRESH_US);
    let let_go_us = super_alone(&mut world);
    let opening = passage_alone(&mut world, 1.0, None);
    println!("the overview opening: {opening:?}");
    // The passage starts at its first frame, which shows its start, as a
    // Clutter timeline's first frame does: the session draws it at once,
    // for the next vertical blank. How long that takes on a machine is
    // the hardware harness's `overview` claim (decision 0263).
    let first = opening.first().expect("a frame drawn");
    assert!(
        (1..=REFRESH_US).contains(&(first.at_us - let_go_us)),
        "{opening:?} from {let_go_us}"
    );
    // Every frame after it is drawn for the next refresh, with nothing to
    // wake the session but the times it names, and moves on by a refresh
    // of the passage until its end: a passage, never a jump.
    assert!(
        spacing(&opening).iter().all(|gap| *gap == REFRESH_US),
        "{opening:?}"
    );
    assert_eq!(progress(&opening), passage(0.0, 1.0));
    assert!(!world.session.desktop().is_animating());
    // Left, it runs back to its end on its own as well.
    super_alone(&mut world);
    let leaving = passage_alone(&mut world, 0.0, None);
    println!("the overview leaving: {leaving:?}");
    assert!(
        spacing(&leaving).iter().all(|gap| *gap == REFRESH_US),
        "{leaving:?}"
    );
    assert_eq!(progress(&leaving), passage(1.0, 0.0));
}

/// Verifies: FL-15, M22.401. Technique: scenario on the test's clock, the
/// records read back by the fluidity harness's reader. Oracle: the frames
/// the passage drew, by their predicted presentations.
///
/// The GNOME comparison night (2026-12-25) opened the overview over ten
/// windows: what the compositor's frame records say of such a passage.
#[test]
fn with_ten_windows_each_frame_of_the_overview_s_passage_is_recorded_and_said() {
    let (mut world, _seat) = with_seat();
    let _windows: Vec<Window> = (0..10_u32)
        .map(|index| {
            let grow = i32::try_from(index).expect("small") * 6;
            world.shown(60 + grow, 40 + grow, 0xff00_0000 | (index * 0x0019_1919))
        })
        .collect();
    settled(&mut world);
    world.session.set_debug_detail(true);
    let _ = world.session.take_said();
    super_alone(&mut world);
    let opening = passage_alone(&mut world, 1.0, None);
    // Below the bound, the passage is said as the records are switched
    // off: one line.
    world.session.set_debug_detail(false);
    let said: Vec<(atomos_journal::Priority, String)> = world
        .session
        .take_said()
        .into_iter()
        .filter(|(priority, line)| {
            // The frame records, not the diagnosis said beside them.
            *priority == atomos_journal::Priority::Debug && line.starts_with('{')
        })
        .collect();
    println!("the overview opening: {opening:?}, said: {said:?}");
    assert_eq!(said.len(), 1, "{said:?}");
    let records = atomos_frametrace::compositor::read(&said[0].1).expect("FL-15's records");
    // A record for every frame the passage drew, each aimed at the
    // presentation the passage was drawn for, its count the next.
    assert_eq!(
        records
            .iter()
            .map(|record| record.target_us)
            .collect::<Vec<_>>(),
        opening
            .iter()
            .map(|frame| Some(frame.at_us))
            .collect::<Vec<_>>(),
        "{records:?}"
    );
    assert!(
        records
            .windows(2)
            .all(|pair| pair[1].frame == pair[0].frame + 1),
        "{records:?}"
    );
    // Its first frame shows its start, which the screen shows already:
    // nothing changed and nothing was committed. Every later frame, to
    // the passage's end, changed the screen and was committed: no frame
    // within it moved the windows by less than shows.
    let (first, moving) = records.split_first().expect("frames");
    assert_eq!(
        (first.submit_us, first.presented),
        (None, None),
        "{first:?}"
    );
    assert!(
        moving.iter().all(|record| record.submit_us.is_some()),
        "{records:?}"
    );
}

/// A headless screen on a stepped clock whose drawing of a frame takes the
/// time `costs` names, frame by frame -- none once they are used up --,
/// as a GPU slower than a refresh draws: each frame is presented at the
/// first vertical blank after its drawing ends, as the headless screen
/// presents, and kept.
#[derive(Debug)]
struct Costly {
    inner: Headless,
    clock: Stepped,
    costs: std::collections::VecDeque<i64>,
    /// When each frame drawn was presented.
    shown: Vec<i64>,
    /// Each frame the session asked it to draw -- the overview's progress
    /// in it and the time it was drawn for -- and when it was presented,
    /// none where it changed nothing: two frames in one step of the clock,
    /// which a reading of the desktop after each step misses, are read
    /// here.
    asked: Vec<(Frame, Option<i64>)>,
}

impl Screen for Costly {
    fn now_us(&self) -> Result<i64, atomos_syscall_process::Errno> {
        self.inner.now_us()
    }

    fn heads(&self) -> Vec<Head> {
        self.inner.heads()
    }

    fn renderer(&mut self) -> &mut atomos_graphics::Renderer {
        self.inner.renderer()
    }

    fn render(
        &mut self,
        head: usize,
        desktop: &mut atomos_compositor::desktop::Desktop,
        view: &atomos_compositor::paint::View,
        interval_us: i64,
        presentation_us: Option<i64>,
    ) -> Result<Rendered, atomos_compositor::session::Error> {
        let frame = Frame {
            progress: desktop.overview_progress(),
            at_us: desktop.frame_time_us(),
            lit: false,
        };
        self.clock
            .advance(self.costs.pop_front().unwrap_or_default());
        let rendered = self
            .inner
            .render(head, desktop, view, interval_us, presentation_us)?;
        let shown = match rendered {
            Rendered::Shown(at_us) => Some(at_us),
            Rendered::Flipping | Rendered::Unchanged => None,
        };
        self.shown.extend(shown);
        self.asked.push((frame, shown));
        Ok(rendered)
    }

    fn painted(&self, head: usize) -> atomos_compositor::scene::Painted {
        self.inner.painted(head)
    }

    fn is_busy(&self, head: usize) -> bool {
        self.inner.is_busy(head)
    }

    fn blank(&mut self) -> Result<(), atomos_compositor::session::Error> {
        self.inner.blank()
    }

    fn unblank(&mut self) {
        self.inner.unblank();
    }
}

/// A world as [`with_seat`] makes it on a monitor refreshing at
/// `refresh_millihertz`, whose screen draws at `costs` ([`Costly`]) from
/// the frame after the window's first on.
fn with_costly_screen(refresh_millihertz: u32, costs: &[i64]) -> (World<Costly>, WlSeat, Window) {
    let (inner, clock) = common::world::stepped_headless(WIDTH, HEIGHT, refresh_millihertz);
    let screen = Costly {
        inner,
        clock: clock.clone(),
        costs: std::collections::VecDeque::new(),
        shown: Vec::new(),
        asked: Vec::new(),
    };
    let session = Session::new(screen, common::keyboard::us(), None).expect("a session");
    let mut world = World::serving_stepped(session, clock);
    let (seat, _keyboard, _pointer) = world.seat();
    let window = world.shown(100, 80, RED);
    settled(&mut world);
    world.told.take_heard();
    world.session.screen().costs = costs.iter().copied().collect();
    world.session.screen().shown.clear();
    world.session.screen().asked.clear();
    (world, seat, window)
}

/// The overview opened on a monitor refreshing at `refresh_millihertz`
/// whose first frame drawn takes `cost_us` to draw, every other none:
/// asserts that each blank from that frame's presentation on shows the
/// passage a refresh further than the blank before -- the very passage of
/// a session whose frames all came in time -- each frame shown at the
/// blank it was drawn for, none early and none late; answers each frame
/// asked and when it was presented, for the caller's own reading.
fn a_late_first_frame_s_passage(
    refresh_millihertz: u32,
    cost_us: i64,
) -> Vec<(Frame, Option<i64>)> {
    let (mut world, _seat, _window) = with_costly_screen(refresh_millihertz, &[0, cost_us]);
    let refresh_us = world.session.clock().refresh_interval_us();
    super_alone(&mut world);
    passage_alone(&mut world, 1.0, None);
    let asked = world.session.screen().asked.clone();
    let case = format!("{refresh_millihertz} mHz, {cost_us} us: {asked:?}");
    let [(start, None), (late, Some(late_shown_us)), after @ ..] = asked.as_slice() else {
        panic!("a first frame that drew nothing, then one presented: {case}");
    };
    // The first frame drawn, a refresh into the passage, was presented
    // where its drawing ended, as late as that is.
    assert_eq!(late.at_us - start.at_us, refresh_us, "{case}");
    assert!(*late_shown_us >= late.at_us, "{case}");
    // Every frame after it was drawn for the blank after the one before,
    // and shown there; only the last may change nothing, where the end
    // looks as the frame before it.
    let mut blank_us = *late_shown_us;
    for (index, (frame, shown)) in after.iter().enumerate() {
        blank_us += refresh_us;
        assert_eq!(frame.at_us, blank_us, "{case}");
        assert!(
            *shown == Some(blank_us) || (shown.is_none() && index + 1 == after.len()),
            "{case}"
        );
    }
    // So the passage the screen shows is the one of frames all in time:
    // the late frame's lateness counted out, each blank after it a refresh
    // further, to its end.
    let opening: Vec<Frame> = asked.iter().map(|(frame, _)| *frame).collect();
    assert_eq!(
        progress(&opening),
        passage_every(refresh_us, 0.0, 1.0),
        "{case}"
    );
    asked
}

#[test]
fn after_a_first_frame_drawn_late_each_blank_shows_the_passage_a_refresh_further() {
    // The passage's first frame shows its start, which the screen shows
    // already: it changes nothing. The next draws the overview anew, the
    // costliest of its frames: here in half a refresh, one and a half, two
    // and a half and four, at 60 and 144 Hz. Before roadmap M22.358 the
    // frame clock took that one frame for the minimum an update takes and
    // aimed the frames after it two refreshes past the blank the screen
    // showed them at: the overview at 0.2297 at the late frame's
    // presentation and at 0.7037 a refresh later. Technique: boundary
    // values on the test's clock; oracle: the passage of frames all in
    // time, each frame shown at the blank it was drawn for.
    for refresh_millihertz in [60_000, 144_000] {
        let refresh_us = atomos_compositor::frame_clock::interval_of(refresh_millihertz);
        for cost_us in [
            refresh_us / 2,
            3 * refresh_us / 2,
            5 * refresh_us / 2,
            4 * refresh_us,
        ] {
            let asked = a_late_first_frame_s_passage(refresh_millihertz, cost_us);
            println!("{refresh_millihertz} mHz, {cost_us} us: {asked:?}");
        }
    }
}

proptest! {
    // Each case is a session of its own; sixteen reach every rate below
    // and costs across five refreshes.
    #![proptest_config(atomos_testkit::properties::with_cases(16))]

    /// Whatever the first frame drawn costs, up to five refreshes, on any
    /// of the monitors' common rates, each blank from its presentation on
    /// shows the passage a refresh further (M22.358).
    #[test]
    fn whatever_a_first_frame_costs_each_blank_after_it_shows_a_refresh_more(
        refresh_millihertz in proptest::sample::select(vec![50_000_u32, 60_000, 75_000, 120_000, 144_000]),
        share in 1_i64..5000,
    ) {
        let refresh_us = atomos_compositor::frame_clock::interval_of(refresh_millihertz);
        a_late_first_frame_s_passage(refresh_millihertz, refresh_us * share / 1000);
    }
}

/// The capture's flash in each frame from the capture on, its time and
/// its opacity, until it is over, with nothing else to wake the session.
fn flash_alone<S: Screen>(world: &mut World<S>) -> Vec<(i64, f32)> {
    let until_us = world.now_us() + DRIVEN_US;
    let mut drawn = Vec::new();
    let mut last = world.session.desktop().frame_time_us();
    while world.now_us() < until_us && world.step() {
        let desktop = world.session.desktop();
        if desktop.frame_time_us() == last {
            continue;
        }
        last = desktop.frame_time_us();
        let Some((_, colour)) = desktop.flash() else {
            break;
        };
        drawn.push((last, colour.alpha));
    }
    drawn
}

#[test]
fn a_capture_s_first_flash_frame_presented_late_has_its_lateness_counted_out() {
    // Decision 0257: the flash counts its duration as the overview counts
    // its move. Technique: fault injection on the test's clock, the
    // flash's first frame drawn in two and a half refreshes; oracle: the
    // fade's curve from that frame's time and its lateness.
    use atomos_compositor::capture::{Asked, Delivery, FLASH_US};
    let (mut world, _seat, _window) = with_costly_screen(60_000, &[5 * REFRESH_US / 2]);
    let now_us = world.now_us();
    world
        .session
        .capture(
            Asked {
                area: None,
                cursor: false,
            },
            now_us,
            Delivery {
                to: std::sync::mpsc::channel().0,
                wake: None,
            },
        )
        .expect("a capture started");
    let flash = flash_alone(&mut world);
    let shown = world.session.screen().shown.clone();
    println!("the flash: {flash:?}, presented at {shown:?}");
    let (first_us, first) = flash[0];
    assert_eq!(first, 1.0, "{flash:?}");
    let late_us = shown[0] - first_us;
    assert!(late_us >= 2 * REFRESH_US, "{late_us} us");
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        reason = "an opacity from 0 to 1, which a float holds, of spans far below 2^52"
    )]
    let opacity = |at_us: i64| {
        (1.0 - Curve::Fade.at((at_us - first_us - late_us) as f64 / FLASH_US as f64)) as f32
    };
    assert_eq!(
        flash[1..]
            .iter()
            .map(|(_, alpha)| *alpha)
            .collect::<Vec<f32>>(),
        flash[1..]
            .iter()
            .map(|(at_us, _)| opacity(*at_us))
            .collect::<Vec<f32>>(),
        "{flash:?}"
    );
    // It shows until its whole length passed after its first frame was
    // seen, and not after.
    let (last_us, _) = flash[flash.len() - 1];
    assert!(last_us < first_us + late_us + FLASH_US, "{flash:?}");
    assert!(
        last_us + REFRESH_US >= first_us + late_us + FLASH_US,
        "{flash:?}"
    );
}

/// `elapsed_us` as a share of the desktop's one duration.
#[expect(
    clippy::cast_precision_loss,
    reason = "spans of microseconds of an animation, far below 2^52"
)]
fn share(elapsed_us: i64) -> f64 {
    elapsed_us as f64 / ANIMATION_US as f64
}

#[test]
fn super_pressed_mid_way_turns_the_passage_back_from_where_it_shows() {
    let (mut world, _seat) = with_seat();
    let _window = world.shown(100, 80, RED);
    settled(&mut world);
    chord(&mut world, &[KEY_LEFTMETA]);
    world.until_session(
        |session| session.desktop().overview_progress() > 0.3,
        "the overview a third open",
    );
    let shown = world.session.desktop().overview_progress();
    // Super alone, with no frame drawn between: the one before showed
    // `shown`.
    super_alone(&mut world);
    assert!(!world.session.desktop().is_overview_shown());
    // Until the next frame, the value shown stays; then it goes back from
    // there, never jumping to the far end, a refresh at a time.
    #[expect(clippy::float_cmp, reason = "the very value the last frame showed")]
    let held = world.session.desktop().overview_progress() == shown;
    assert!(held);
    let leaving = passage_alone(&mut world, 0.0, None);
    assert!(
        spacing(&leaving).iter().all(|gap| *gap == REFRESH_US),
        "{leaving:?}"
    );
    assert_eq!(progress(&leaving), passage(shown, 0.0));
}

/// The slot the overview gives `window`, once it is open.
fn slot(world: &World, window: &Window) -> Rectangle<Logical> {
    let id = server_id(world, window);
    world
        .session
        .desktop()
        .overview_slot(&id)
        .expect("the window's slot")
}

#[test]
fn the_window_under_the_pointer_lifts_with_its_close_button_which_closes_it() {
    let (mut world, _seat) = with_seat();
    let first = world.shown(100, 80, RED);
    let second = world.shown(120, 90, GREEN);
    chord(&mut world, &[KEY_LEFTMETA]);
    overview_settled(&mut world, true);
    // The pointer never moved: nothing is highlighted.
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    let place = slot(&world, &first);
    let (x, y) = centre(place);
    world.point(x, y);
    let first_id = server_id(&world, &first);
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&first_id)
    );
    assert!(world.session.desktop().is_animating(), "it lifts");
    settled(&mut world);
    golden(&mut world, "overview-highlighted");
    // On its corner, the close button: the highlight stays, the button
    // lights up.
    let corner = (
        f64::from(place.location.x + place.size.width) + 3.0,
        f64::from(place.location.y) - 3.0,
    );
    world.point(corner.0, corner.1);
    assert!(world.session.desktop().is_on_close_button());
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&first_id)
    );
    let asked = world.told.closed;
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    world.until(|told| told.closed > asked, "the window asked to close");
    // The overview stays, as gnome-shell's does; the window leaves its
    // layout at once, its client still holding it. The second moves up
    // under the pointer, which stands still: the highlight waits for the
    // pointer to move, so that a second click closes nothing it was not
    // aimed at -- what gnome-shell's `WINDOW_REPOSITIONING_DELAY` guards.
    assert!(world.session.desktop().is_overview_shown());
    assert_eq!(world.session.desktop().overview_slot(&first_id), None);
    let second_id = server_id(&world, &second);
    let moved_to = world.session.desktop().overview_slot(&second_id);
    // A second click there, the pointer not moved -- on the second's new
    // slot or beside every window -- chooses nothing and leaves nothing.
    let focused = active(&world);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert!(world.session.desktop().is_overview_shown());
    assert_eq!(active(&world), focused);
    // Its client goes, as asked: nothing moves again.
    destroy(&mut world, &first);
    assert_eq!(world.session.desktop().overview_slot(&second_id), moved_to);
    settled(&mut world);
    world.point(corner.0, corner.1);
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    assert!(!world.session.desktop().is_on_close_button());
    // Moved, the pointer highlights what it is on again: the second, in
    // the place the first left, wherever the pointer is on it.
    world.point(corner.0 - 1.0, corner.1 + 1.0);
    let point = Point::new(
        place.location.x + place.size.width + 2,
        place.location.y - 2,
    );
    let under = slot(&world, &second).contains(point).then_some(&second_id);
    assert_eq!(world.session.desktop().overview_highlighted(), under);
    // To the other window: the highlight moves, the first settles back.
    let (x, y) = centre(slot(&world, &second));
    world.point(x, y);
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&second_id)
    );
    assert!(!world.session.desktop().is_on_close_button());
    settled(&mut world);
    // Off every window, the highlight goes with the pointer, and the
    // second, lifted, settles back.
    world.point(1.0, 1.0);
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    assert!(world.session.desktop().is_animating());
    // Left with a window highlighted, it settles as the windows go back.
    world.point(x, y);
    chord(&mut world, &[KEY_ESC]);
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    overview_settled(&mut world, false);
}

#[test]
fn the_arrows_and_tab_move_the_highlight_and_return_chooses_the_window() {
    let (mut world, _seat) = with_seat();
    let first = world.shown(100, 80, RED);
    let second = world.shown(120, 90, GREEN);
    let (first_id, second_id) = (server_id(&world, &first), server_id(&world, &second));
    chord(&mut world, &[KEY_LEFTMETA]);
    overview_settled(&mut world, true);
    let left_first = slot(&world, &first).location.x < slot(&world, &second).location.x;
    let (left, right) = if left_first {
        (first_id.clone(), second_id.clone())
    } else {
        (second_id.clone(), first_id.clone())
    };
    // The first key highlights the window with the focus: the second,
    // shown last.
    chord(&mut world, &[KEY_RIGHT]);
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&second_id)
    );
    chord(&mut world, &[KEY_LEFT]);
    assert_eq!(world.session.desktop().overview_highlighted(), Some(&left));
    // Nothing further left: it stays.
    chord(&mut world, &[KEY_LEFT]);
    assert_eq!(world.session.desktop().overview_highlighted(), Some(&left));
    chord(&mut world, &[KEY_RIGHT]);
    assert_eq!(world.session.desktop().overview_highlighted(), Some(&right));
    // Tab goes round in reading order; Shift+Tab back.
    chord(&mut world, &[KEY_TAB]);
    assert_eq!(world.session.desktop().overview_highlighted(), Some(&left));
    chord(&mut world, &[KEY_LEFTSHIFT, KEY_TAB]);
    assert_eq!(world.session.desktop().overview_highlighted(), Some(&right));
    // Up and down have nothing to go to in one row.
    chord(&mut world, &[KEY_UP]);
    chord(&mut world, &[KEY_DOWN]);
    assert_eq!(world.session.desktop().overview_highlighted(), Some(&right));
    // The pointer moving over no window leaves the keyboard's highlight.
    world.point(1.0, 1.0);
    assert_eq!(world.session.desktop().overview_highlighted(), Some(&right));
    // Return chooses it: activated, and the overview left.
    chord(&mut world, &[KEY_LEFTSHIFT, KEY_TAB]);
    chord(&mut world, &[KEY_ENTER]);
    assert!(!world.session.desktop().is_overview_shown());
    let expected = {
        use wayland_client::Proxy as _;
        if left == first_id {
            first.surface.id().protocol_id()
        } else {
            second.surface.id().protocol_id()
        }
    };
    assert_eq!(active(&world), Some(expected));
    assert_eq!(world.session.desktop().overview_highlighted(), None);
}

/// The centre of `rect`.
fn centre(rect: Rectangle<Logical>) -> (f64, f64) {
    (
        f64::from(rect.location.x) + f64::from(rect.size.width) / 2.0,
        f64::from(rect.location.y) + f64::from(rect.size.height) / 2.0,
    )
}

#[test]
fn with_no_window_the_overview_s_keys_highlight_and_choose_nothing() {
    let (mut world, _seat) = with_seat();
    // Hidden, the overview moves no highlight.
    world
        .session
        .desktop_mut()
        .overview_navigate(Direction::Next);
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    chord(&mut world, &[KEY_LEFTMETA]);
    overview_settled(&mut world, true);
    chord(&mut world, &[KEY_RIGHT]);
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    // Return with nothing highlighted leaves the overview where it is.
    chord(&mut world, &[KEY_ENTER]);
    assert!(world.session.desktop().is_overview_shown());
    chord(&mut world, &[KEY_ESC]);
    assert!(!world.session.desktop().is_overview_shown());
}

#[test]
fn the_highlight_waits_for_the_overview_to_rest_and_goes_with_its_window() {
    let (mut world, _seat) = with_seat();
    let first = world.shown(100, 80, RED);
    let second = world.shown(120, 90, GREEN);
    let (first_id, second_id) = (server_id(&world, &first), server_id(&world, &second));
    // The slot the first window will have, found once; the pointer put
    // there with the overview left, so that it rests where that window
    // will rest while the overview opens again.
    chord(&mut world, &[KEY_LEFTMETA]);
    overview_settled(&mut world, true);
    let (x, y) = centre(slot(&world, &first));
    chord(&mut world, &[KEY_LEFTMETA]);
    overview_settled(&mut world, false);
    world.point(x, y);
    settled(&mut world);
    // The arrows move nothing while the windows move to their slots, and
    // the window under the pointer is highlighted only once they rest.
    chord(&mut world, &[KEY_LEFTMETA]);
    assert!(world.session.desktop().overview_progress() < 1.0);
    world
        .session
        .desktop_mut()
        .overview_navigate(Direction::Right);
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    let drawn = passage_alone(&mut world, 1.0, Some(&first_id));
    println!("the overview opening under the pointer: {drawn:?}");
    let (last, earlier) = drawn.split_last().expect("frames drawn");
    assert_eq!((last.progress, last.lit), (1.0, true), "{drawn:?}");
    assert!(earlier.iter().all(|frame| !frame.lit), "{drawn:?}");
    assert!(earlier.len() >= 2, "{drawn:?}");
    // Moved within it, the highlight stays as it is, nothing to draw anew.
    settled(&mut world);
    world.point(x + 1.0, y + 1.0);
    assert!(!world.session.desktop().is_animating());
    // The keyboard moves it to the second; the pointer moving within the
    // first leaves it there.
    chord(&mut world, &[KEY_TAB]);
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&second_id)
    );
    world.point(x, y);
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&second_id)
    );
    // To the second and at once back: the first, still settling, lifts
    // again from where it is.
    let (other_x, other_y) = centre(slot(&world, &second));
    world.point(other_x, other_y);
    world.point(x, y);
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&first_id)
    );
    settled(&mut world);
    // Its close button is part of it; from there to nowhere, the highlight
    // goes.
    let place = slot(&world, &first);
    world.point(
        f64::from(place.location.x + place.size.width) + 3.0,
        f64::from(place.location.y) - 3.0,
    );
    assert!(world.session.desktop().is_on_close_button());
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&first_id)
    );
    world.point(1.0, 1.0);
    assert!(!world.session.desktop().is_on_close_button());
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    // On the first again, the keyboard moves the highlight round to it:
    // the second gone, the windows laid out anew, it keeps it, and keeps
    // it as the pointer leaves every window, the keyboard's.
    world.point(x, y);
    chord(&mut world, &[KEY_TAB]);
    chord(&mut world, &[KEY_TAB]);
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&first_id)
    );
    destroy(&mut world, &second);
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&first_id)
    );
    world.point(1.0, 1.0);
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&first_id)
    );
    // Gone, it is highlighted no longer; Return then chooses nothing.
    destroy(&mut world, &first);
    assert_eq!(world.session.desktop().overview_highlighted(), None);
    chord(&mut world, &[KEY_ENTER]);
    assert!(world.session.desktop().is_overview_shown());
}

#[test]
fn with_no_window_focused_the_overview_s_keys_start_from_the_first() {
    let (mut world, _seat) = with_seat();
    let window = world.shown(100, 80, RED);
    let (id, number) = (server_id(&world, &window), held(&world, &window).number);
    // The empty workspace shown, then the window moved there without
    // following it: no window has the focus.
    let desktop = world.session.desktop_mut();
    desktop.switch_workspace(1).expect("a workspace there is");
    desktop
        .move_window_to_workspace(number, 1)
        .expect("a workspace there is");
    assert_eq!(world.session.desktop().active(), None);
    chord(&mut world, &[KEY_LEFTMETA]);
    overview_settled(&mut world, true);
    chord(&mut world, &[KEY_RIGHT]);
    assert_eq!(world.session.desktop().overview_highlighted(), Some(&id));
}

/// Drives the session only at the deadlines it names ([`World::step`])
/// until nothing of the desktop's moves or waits to be drawn, or 240
/// frames were drawn; answers how many frames that took.
fn frames_until_still(world: &mut World) -> usize {
    let mut frames = 0;
    let mut last = world.session.desktop().frame_time_us();
    while frames < 240
        && (world.session.desktop().is_animating() || world.session.desktop().is_damaged())
        && world.step()
    {
        let at = world.session.desktop().frame_time_us();
        if at != last {
            frames += 1;
            last = at;
        }
    }
    frames
}

#[test]
fn with_reduced_motion_the_overview_and_its_highlight_take_no_time() {
    let (mut world, _seat) = with_seat();
    let window = world.shown(100, 80, RED);
    let other = world.shown(120, 90, GREEN);
    settled(&mut world);
    // GNOME's enable-animations off: the passage is whole in its first
    // frame.
    world.session.desktop_mut().set_reduced_motion(true);
    super_alone(&mut world);
    assert_eq!(progress(&passage_alone(&mut world, 1.0, None)), [1.0]);
    settled(&mut world);
    // The window under the pointer is lifted whole in one frame.
    let (x, y) = centre(slot(&world, &window));
    let time_us = world.now_us();
    world.session.input(
        atomos_compositor::input::Event::Position { time_us, x, y },
        time_us,
    );
    assert_eq!(
        world.session.desktop().overview_highlighted(),
        Some(&server_id(&world, &window))
    );
    assert_eq!(frames_until_still(&mut world), 1);
    // Asked to close, it fades out whole, and the other takes its new
    // slot, in one frame.
    let number = held(&world, &window).number;
    world.session.desktop_mut().close_window(number);
    assert_eq!(frames_until_still(&mut world), 1);
    let desktop = world.session.desktop();
    assert_eq!(desktop.overview_drawn(&server_id(&world, &window)), None);
    let other_id = server_id(&world, &other);
    assert_eq!(
        desktop.overview_drawn(&other_id).map(|(place, _)| place),
        desktop.overview_slot(&other_id)
    );
    // Its client refuses to close: at the end of what would have been its
    // fade -- the one duration, its client's time all the same --, it is
    // back, whole, in its slot, and the other in its own, in a frame.
    let window_id = server_id(&world, &window);
    world.until_session(
        |session| session.desktop().overview_slot(&window_id).is_some(),
        "the window back",
    );
    assert!(frames_until_still(&mut world) <= 1);
    let desktop = world.session.desktop();
    for id in [&window_id, &other_id] {
        assert_eq!(
            desktop.overview_drawn(id),
            desktop.overview_slot(id).map(|place| (place, 1.0))
        );
    }
    // Motion asked for again, the overview leaves in its 200 ms.
    world.session.desktop_mut().set_reduced_motion(false);
    super_alone(&mut world);
    let leaving = progress(&passage_alone(&mut world, 0.0, None));
    assert_eq!(leaving, passage(1.0, 0.0));
    // The overview left, no window is drawn in it.
    assert_eq!(world.session.desktop().overview_drawn(&other_id), None);
}

/// Drives the session as [`passage_alone`] does, at the deadlines it names
/// alone, until nothing of the desktop moves or waits to come back, or
/// [`DRIVEN_US`] passed on the clock; answers, for each frame drawn that showed a change from
/// the one before -- `shown` before the first --, its predicted
/// presentation, where the window of `moving` is drawn in the overview and
/// how opaque the window of `departing` is drawn there, 0 where it is not.
fn rearranged(
    world: &mut World,
    (moving, departing): (
        &wayland_server::backend::ObjectId,
        &wayland_server::backend::ObjectId,
    ),
    shown: (Rectangle<Logical>, f64),
) -> Vec<(i64, Rectangle<Logical>, f64)> {
    let until_us = world.now_us() + DRIVEN_US;
    let mut frames = Vec::new();
    let mut last = world.session.desktop().frame_time_us();
    let mut seen = shown;
    while world.now_us() < until_us
        && (world.session.desktop().is_animating() || world.session.desktop().deadline().is_some())
        && world.step()
    {
        let desktop = world.session.desktop();
        if desktop.frame_time_us() == last {
            continue;
        }
        last = desktop.frame_time_us();
        let (place, _) = desktop.overview_drawn(moving).expect("the window drawn");
        let opacity = desktop
            .overview_drawn(departing)
            .map_or(0.0, |(_, opacity)| opacity);
        if (place, opacity) != seen {
            frames.push((last, place, opacity));
            seen = (place, opacity);
        }
    }
    frames
}

/// Verifies: R21.7. Technique: scenario. Oracle: specification --
/// "closing a window from the overview is animated, and the others move to
/// their new places at once and fluidly", a slow client holding nothing
/// (the owner, 2026-12-23 07:42), on the desktop's one motion (decision
/// 0257): the closing window fades out over the one duration where it was
/// drawn, and the others move from where they were drawn to their new
/// slots, frame by frame, while its client has not answered; and the
/// coordinator's reading of "unsaved work is asked about" (2026-12-24): a
/// client that refuses to close -- it has not taken its window away by the
/// end of the fade -- has it back, fading in to its slot, the others moving
/// back to theirs, so that what it asks is seen. Timed under the test
/// machine's own load; no load is added.
#[test]
fn a_window_closed_from_the_overview_fades_out_the_others_move_up_and_a_refusing_client_has_it_back()
 {
    let (mut world, _seat) = with_seat();
    let first = world.shown(100, 80, RED);
    let second = world.shown(120, 90, GREEN);
    let third = world.shown(110, 70, BLUE);
    let (first_id, second_id, third_id) = (
        server_id(&world, &first),
        server_id(&world, &second),
        server_id(&world, &third),
    );
    chord(&mut world, &[KEY_LEFTMETA]);
    overview_settled(&mut world, true);
    let (laid, before) = (slot(&world, &first), slot(&world, &second));
    // Asked to close as a component's close button asks -- the overview's
    // own button is the test above's --, the pointer on no window, so that
    // no lift joins the motion: the request is the whole of the session's
    // input, no client read and no frame drawn before the layout is asked
    // for.
    world.point(1.0, 1.0);
    settled(&mut world);
    let asked = world.told.closed;
    let number = held(&world, &first).number;
    let clicked_us = world.now_us();
    world.session.desktop_mut().close_window(number);
    // Out of the layout at once, before its client has even read the
    // close: the others have their new slots already.
    let desktop = world.session.desktop();
    assert_eq!(desktop.overview_slot(&first_id), None);
    let after = desktop
        .overview_slot(&second_id)
        .expect("the second's slot");
    assert!(desktop.overview_slot(&third_id).is_some());
    assert!(desktop.is_animating());
    let frames = rearranged(&mut world, (&second_id, &first_id), (before, 1.0));
    println!(
        "closing from the overview, and back, each frame: {:?}",
        frames
            .iter()
            .map(|(at, place, opacity)| format!(
                "{}us {}x{}+{}+{} {opacity:.3}",
                at - clicked_us,
                place.size.width,
                place.size.height,
                place.location.x,
                place.location.y
            ))
            .collect::<Vec<_>>()
    );
    // The client never answered: it holds its window, back in its slot,
    // and the motion is over.
    assert_eq!(world.told.closed, asked);
    assert!(world.session.desktop().is_overview_shown());
    assert_eq!(world.session.desktop().overview_slot(&first_id), Some(laid));
    assert!(!world.session.desktop().is_animating());
    // Faded out to nothing, then back: the frames up to the first that
    // shows it gone are its departure, the rest its return.
    let gone = frames
        .iter()
        .position(|frame| frame.2 <= 0.0)
        .expect("a frame showing it faded out");
    let (departing, returning) = frames.split_at(gone + 1);
    // The departure's first frame within four refreshes of the click, as
    // the passage's; a passage and not a jump, every frame on from the
    // last, to the new slot exactly; the closing window fading all the
    // while, to nothing.
    let (first_at, ..) = departing[0];
    assert!(
        (0..=4 * REFRESH_US).contains(&(first_at - clicked_us)),
        "{} us",
        first_at - clicked_us
    );
    assert!(
        departing.len()
            >= usize::try_from(ANIMATION_US / REFRESH_US / 3).expect("a count of frames"),
        "{} frames",
        departing.len()
    );
    let distance = |rect: Rectangle<Logical>, to: Rectangle<Logical>| {
        (i64::from(rect.location.x) - i64::from(to.location.x)).abs()
            + (i64::from(rect.location.y) - i64::from(to.location.y)).abs()
            + (i64::from(rect.size.width) - i64::from(to.size.width)).abs()
            + (i64::from(rect.size.height) - i64::from(to.size.height)).abs()
    };
    // The second window has a way to go, and goes on along it every frame.
    assert!(distance(before, after) > 0, "{before:?} {after:?}");
    assert!(
        departing
            .windows(2)
            .all(|pair| distance(pair[1].1, after) <= distance(pair[0].1, after)),
        "the second window moves on towards its slot every frame"
    );
    assert_eq!(departing.last().map(|frame| frame.1), Some(after));
    let opacities: Vec<f64> = departing.iter().map(|frame| frame.2).collect();
    assert!(
        opacities.windows(2).all(|pair| pair[1] <= pair[0]),
        "{opacities:?}"
    );
    assert!(opacities[0] > 0.0 && opacities[0] < 1.0, "{opacities:?}");
    // Back only once the fade is over, fading in as the second moves back
    // to where it was, frame by frame, to its old slot exactly.
    let (back_at, ..) = returning.first().expect("a frame of its return");
    assert!(
        back_at - clicked_us > ANIMATION_US,
        "{} us",
        back_at - clicked_us
    );
    assert!(returning.len() >= 2, "{} frames", returning.len());
    assert!(
        returning.windows(2).all(|pair| pair[1].2 >= pair[0].2
            && distance(pair[1].1, before) <= distance(pair[0].1, before)),
        "it fades in, and the second moves back, every frame"
    );
    assert_eq!(
        returning.last().map(|frame| (frame.1, frame.2)),
        Some((before, 1.0))
    );
}

/// Verifies: R21.7. Technique: scenario. Oracle: specification -- the
/// coordinator's reading of "unsaved work is asked about" (2026-12-24): a
/// window whose client has not taken it away by the end of its fade comes
/// back -- each at the end of its own: a window closed while another
/// fades comes back after it, the first back while the second still
/// departs.
#[test]
fn windows_closed_one_after_the_other_from_the_overview_come_back_each_at_the_end_of_its_own_fade()
{
    let (mut world, _seat) = with_seat();
    let first = world.shown(100, 80, RED);
    let second = world.shown(120, 90, GREEN);
    let _third = world.shown(110, 70, BLUE);
    let (first_id, second_id) = (server_id(&world, &first), server_id(&world, &second));
    chord(&mut world, &[KEY_LEFTMETA]);
    overview_settled(&mut world, true);
    let laid = (slot(&world, &first), slot(&world, &second));
    world.point(1.0, 1.0);
    settled(&mut world);
    // The first asked to close, and the second once the first has faded
    // some way: neither client answers.
    let number = held(&world, &first).number;
    world.session.desktop_mut().close_window(number);
    world.until_session(
        |session| {
            session
                .desktop()
                .overview_drawn(&first_id)
                .is_none_or(|(_, opacity)| opacity < 0.75)
        },
        "the first fading out",
    );
    let number = held(&world, &second).number;
    world.session.desktop_mut().close_window(number);
    assert_eq!(world.session.desktop().overview_slot(&second_id), None);
    // The first comes back at the end of its fade, the second's going on.
    world.until_session(
        |session| session.desktop().overview_slot(&first_id).is_some(),
        "the first back",
    );
    assert_eq!(world.session.desktop().overview_slot(&second_id), None);
    // Then the second, at the end of its own; both in their old slots.
    world.until_session(
        |session| session.desktop().overview_slot(&second_id).is_some(),
        "the second back",
    );
    settled(&mut world);
    let desktop = world.session.desktop();
    assert_eq!(
        (
            desktop.overview_slot(&first_id),
            desktop.overview_slot(&second_id)
        ),
        (Some(laid.0), Some(laid.1))
    );
    for id in [&first_id, &second_id] {
        assert_eq!(
            desktop.overview_drawn(id).map(|(_, opacity)| opacity),
            Some(1.0)
        );
    }
}

/// Verifies: R21.7. Technique: state-transition. Oracle: specification --
/// a client that answers its window's close with a dialog -- it asks
/// "about unsaved work" before it goes (the owner, 2026-12-23 07:42) --
/// has the overview left and the dialog focused, as gnome-shell selects a
/// closing window's new transient, and the window comes back to its place
/// with the passage, fading in from as far as it had faded, as it is still
/// there.
#[test]
fn a_dialog_answering_a_close_from_the_overview_leaves_the_overview_to_be_answered() {
    let (mut world, _seat) = with_seat();
    let first = world.shown(100, 80, RED);
    let _second = world.shown(120, 90, GREEN);
    let first_id = server_id(&world, &first);
    chord(&mut world, &[KEY_LEFTMETA]);
    overview_settled(&mut world, true);
    // Asked to close by the shell's component, the way a close button of
    // its own asks: out of the layout, fading out.
    let number = held(&world, &first).number;
    world.session.desktop_mut().close_window(number);
    assert_eq!(world.session.desktop().overview_slot(&first_id), None);
    world.until_session(
        |session| {
            session
                .desktop()
                .overview_drawn(&first_id)
                .is_some_and(|(_, opacity)| opacity < 1.0)
        },
        "the window fading out",
    );
    // A frame of its own is no answer: a client that draws on -- a video,
    // a terminal -- keeps its window departed.
    world.show(&first.surface, 100, 80, BLUE);
    assert_eq!(world.session.desktop().overview_slot(&first_id), None);
    assert!(world.session.desktop().is_overview_shown());
    // Its client answers with a dialog of its own: the overview is left,
    // and the dialog has the focus.
    let dialog = world.window();
    dialog.toplevel.set_parent(Some(&first.toplevel));
    world.show(&dialog.surface, 60, 40, GREEN);
    assert!(!world.session.desktop().is_overview_shown());
    assert_eq!(
        active(&world),
        Some({
            use wayland_client::Proxy as _;
            dialog.surface.id().protocol_id()
        })
    );
    // The window comes back with the passage, fading in from as far as it
    // had faded: each frame of it no less opaque than the one before.
    let mut frames = Vec::new();
    let until_us = world.now_us() + DRIVEN_US;
    while world.session.desktop().overview_progress() > 0.0
        && world.now_us() < until_us
        && world.step()
    {
        let desktop = world.session.desktop();
        let progress = desktop.overview_progress();
        if progress > 0.0 {
            let opacity = desktop
                .overview_drawn(&first_id)
                .map_or(0.0, |(_, opacity)| opacity);
            frames.push((progress, opacity));
        }
    }
    println!("the departed window coming back, each frame's passage and opacity: {frames:?}");
    assert!(frames.len() >= 2, "{frames:?}");
    assert!(frames[0].1 < 1.0, "{frames:?}");
    assert!(
        frames.windows(2).all(|pair| pair[1].1 >= pair[0].1),
        "{frames:?}"
    );
    assert!(
        frames.iter().any(|(_, opacity)| *opacity > frames[0].1),
        "{frames:?}"
    );
    overview_settled(&mut world, false);
    assert!(placed_at(&world, &first).is_some());
}

/// Verifies: R22.29. Technique: state-transition. Oracle: specification --
/// Mutter's: a window seen again shows as it was; only the greeter's and
/// the lock's are drawn anew (`desktop::occlusion`).
#[test]
fn an_application_s_window_suspended_in_the_dark_returns_as_it_was() {
    let (session, clock) = darkening_session();
    let mut world = World::kiosk_stepped(session, DARK_AFTER_A_SECOND, clock);
    let (window, _) = shown_full(&mut world, RED);
    dark_until_suspended_and_lit(&mut world);
    // The first frame after the return shows its buffer from before.
    assert_eq!(world.pixel(160, 120), RED_READ);
    let record = held(&world, &window);
    assert_eq!(record.suspension, Suspension::Active);
    assert_eq!(record.shown_again, ShownAgain::AsItWas);
}

/// The causes, and the application named, of the `frame-rate-fell`
/// records `world`'s session said.
fn rates_fallen(world: &mut World) -> Vec<(String, Option<String>)> {
    world
        .session
        .take_records()
        .into_iter()
        .filter(|record| record.message == &atomos_journal::message::FRAME_RATE_FELL)
        .map(|record| {
            (
                record.field("ATOMOS_CAUSE").unwrap_or("none").to_owned(),
                record.field("ATOMOS_APP_ID").map(str::to_owned),
            )
        })
        .collect()
}

#[test]
fn a_window_that_gives_its_frames_slower_is_named_by_its_application_as_the_rate_s_fall() {
    // A game's window draws at the refresh for two seconds: each frame
    // committed as the one before is shown. That is no drop -- the breaker
    // of what follows.
    let mut world = World::new(60_000);
    let game = world.window();
    game.toplevel.set_app_id(common::wire("org.example.Game"));
    let start = world.now_us();
    let mut frame = 0_u32;
    while world.now_us() < start + 2_000_000 {
        world.show(
            &game.surface,
            64,
            48,
            if frame % 2 == 0 { RED } else { GREEN },
        );
        frame += 1;
    }
    assert!(frame > 100, "{frame} frames drawn");
    assert_eq!(rates_fallen(&mut world), []);
    // Then a frame every 50 ms: 20 a second, while the compositor shows
    // each at its first blank.
    let slowed = world.now_us();
    let mut said = Vec::new();
    while said.is_empty() && world.now_us() < slowed + 2_000_000 {
        world.reach(world.now_us() + 50_000);
        world.show(
            &game.surface,
            64,
            48,
            if frame % 2 == 0 { RED } else { GREEN },
        );
        frame += 1;
        said = rates_fallen(&mut world);
    }
    assert_eq!(
        said,
        [(
            String::from("client"),
            Some(String::from("org.example.Game"))
        )]
    );
    // Found within the second the rate fell in.
    assert!(
        world.now_us() - slowed <= 1_100_000,
        "{} us",
        world.now_us() - slowed
    );
}

/// Verifies: M7.75. Technique: state-transition. Oracle: specification --
/// the coordinator's ruling of 2026-12-26: what the frame record keeps of
/// a window lives as long as the window, and of a client as long as the
/// client.
///
/// A window destroyed, and a client gone with its window alive as one that
/// crashed, leave the frame record in the dispatch that ends them.
#[test]
fn a_window_destroyed_or_gone_with_its_client_leaves_the_frame_record_at_once() {
    let mut world = World::new(60_000);
    let ours = world.shown(64, 48, RED);
    world.show(&ours.surface, 64, 48, GREEN);
    let our_number = held(&world, &ours).number;
    let mut guest = world.guest();
    let theirs = world.as_guest(&mut guest, |world| {
        let theirs = world.shown(48, 32, GREEN);
        world.show(&theirs.surface, 48, 32, RED);
        theirs
    });
    let numbers = |world: &World| -> Vec<WindowNumber> {
        let mut numbers: Vec<WindowNumber> = world
            .session
            .desktop()
            .windows()
            .iter()
            .map(|window| window.number)
            .collect();
        numbers.sort_unstable();
        numbers
    };
    let both = numbers(&world);
    assert_eq!(both.len(), 2, "{both:?}");
    assert!(both.contains(&our_number), "{both:?}");
    assert_eq!(world.session.frame_record().windows_held(), both);
    // Ours destroyed by its client: the record holds the guest's alone.
    ours.toplevel.destroy();
    ours.xdg_surface.destroy();
    ours.surface.destroy();
    world.until_session(
        |session| session.desktop().windows().len() == 1,
        "our window destroyed",
    );
    let theirs_number: Vec<WindowNumber> = both
        .iter()
        .copied()
        .filter(|number| *number != our_number)
        .collect();
    assert_eq!(numbers(&world), theirs_number);
    assert_eq!(world.session.frame_record().windows_held(), theirs_number);
    // The guest's client goes with its window alive.
    drop(theirs);
    drop(guest);
    world.until_session(
        |session| session.desktop().windows().is_empty(),
        "the guest's window gone with its client",
    );
    assert_eq!(world.session.frame_record().windows_held(), []);
}
