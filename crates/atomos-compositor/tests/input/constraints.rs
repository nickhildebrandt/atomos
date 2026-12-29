// SPDX-License-Identifier: GPL-3.0-or-later

//! A pointer locked and confined, and a device's motion as it came
//! (roadmap M22.373): a lock of the window a person works in keeps the
//! pointer still -- a mouse's motion and a tablet's position alike -- and
//! tells the motion to its client; a confinement keeps it in its region;
//! a background client's lock never holds; the Super key and the lock
//! screen end a lock; a lock let go of leaves the pointer at its
//! client's hint; and a motion of any length, confined to a window far
//! larger than the output, ends held to the output.

use atomos_compositor::input::Event;
use atomos_wayland_protocols::viewporter::client::wp_viewporter::WpViewporter;

use super::common::constraints::{confine, lock, relative};
use super::common::lock::{lock_client, lock_screen};
use super::common::world::{
    HEIGHT, WIDTH, Window, World, covers, cursor_drawn, heard_by, location,
};
use super::{BLUE, BTN_LEFT, KEY_LEFTMETA, RED, bound, pointer, seated};

/// A mouse's motion by `dx`, `dy`, the device's own counts half of it.
fn mouse_moved(world: &mut World, dx: f64, dy: f64) {
    world.input(Event::Motion {
        time_us: world.now_us(),
        dx,
        dy,
        dx_unaccelerated: dx / 2.0,
        dy_unaccelerated: dy / 2.0,
    });
}

/// A window of 200 by 160 in red shown, with the keyboard's focus, and
/// the pointer put at 40, 30 of it; what that said taken. The window and
/// its place.
fn pointed(world: &mut World) -> (Window, (f64, f64)) {
    let window = world.shown(200, 160, RED);
    let (x, y) = location(world, &window).expect("the window placed");
    let origin = (f64::from(x), f64::from(y));
    world.point(origin.0 + 40.0, origin.1 + 30.0);
    world.told.take_heard();
    (window, origin)
}

/// Where the session's pointer is.
fn position(world: &World) -> (f64, f64) {
    world.session.desktop().pointer_position()
}

/// A lock of the focused window under the pointer holds at once: a mouse's
/// motion and a tablet's position leave the pointer where it is, and the
/// client hears the mouse's motion, accelerated and as the device made it,
/// and no motion of its pointer.
///
/// Verifies: M22.373. Technique: state-transition. Oracle: specification
/// -- `zwp_locked_pointer_v1`, "the pointer cursor ... will not move";
/// `zwp_relative_pointer_v1.relative_motion`.
#[test]
fn a_lock_keeps_the_pointer_still_and_its_client_hears_the_device_s_motion() {
    let (mut world, seated) = seated();
    let (window, origin) = pointed(&mut world);
    let _relative = relative(&mut world, &seated.pointer);
    let _locked = lock(&mut world, &window.surface, &seated.pointer);
    assert_eq!(pointer(&mut world), ["locked"]);
    mouse_moved(&mut world, 10.0, 5.0);
    world.point(origin.0 + 90.0, origin.1 + 30.0);
    assert_eq!(position(&world), (origin.0 + 40.0, origin.1 + 30.0));
    assert_eq!(pointer(&mut world), ["relative 10 5 5 2.5", "frame"]);
}

/// The Super key -- the overview's -- moves the keyboard's focus off the
/// window, and with it the lock ends: the pointer moves again. atomos keeps
/// no key of its own for a lock, as Mutter keeps none.
///
/// Verifies: M22.373. Technique: state-transition. Oracle: Mutter's
/// `should_constraint_be_enabled` -- the window must appear focused.
#[test]
fn the_super_key_ends_a_lock() {
    let (mut world, seated) = seated();
    let (window, origin) = pointed(&mut world);
    let _locked = lock(&mut world, &window.surface, &seated.pointer);
    assert_eq!(pointer(&mut world), ["locked"]);
    world.tap(KEY_LEFTMETA);
    assert!(
        pointer(&mut world).contains(&"unlocked".to_owned()),
        "the lock outlived the overview"
    );
    mouse_moved(&mut world, 10.0, 5.0);
    assert_eq!(position(&world), (origin.0 + 50.0, origin.1 + 35.0));
}

/// The two-client breaker: a lock asked for by a client whose window is
/// under the pointer while another client's has the keyboard never holds,
/// and the pointer moves on; once a click gives its window the keyboard,
/// it holds.
///
/// Verifies: M22.373. Technique: breaker. Oracle: Mutter's
/// `should_constraint_be_enabled`.
#[test]
fn a_background_client_s_lock_never_holds() {
    let (mut world, _seated) = seated();
    let mut guest = world.guest();
    let (guest_window, guest_seated) = world.as_guest(&mut guest, |world| {
        let seated = bound(world);
        (world.shown(300, 220, BLUE), seated)
    });
    let _window = world.shown(200, 160, RED);
    let _locked = world.as_guest(&mut guest, |world| {
        lock(world, &guest_window.surface, &guest_seated.pointer)
    });
    // Over the guest's window alone, the host's with the keyboard.
    world.point(15.0, 15.0);
    for _ in 0..3 {
        mouse_moved(&mut world, 2.0, 1.0);
    }
    assert_eq!(position(&world), (21.0, 18.0));
    assert!(
        !heard_by(&mut world, &mut guest).contains(&"locked".to_owned()),
        "a background client locked the pointer"
    );
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    assert!(
        heard_by(&mut world, &mut guest).contains(&"locked".to_owned()),
        "the clicked window's lock held"
    );
}

/// A confinement keeps the pointer in its region: a motion out of it stops
/// one 256th inside the edge it meets, slides along its edges, and a
/// tablet's position outside it goes as far as the region lets it.
///
/// Verifies: M22.373. Technique: boundary. Oracle: specification --
/// `zwp_confined_pointer_v1`, "the pointer cursor is restricted to the
/// region".
#[test]
fn a_confinement_keeps_the_pointer_in_its_region() {
    let (mut world, seated) = seated();
    let (window, origin) = pointed(&mut world);
    let _confined = confine(
        &mut world,
        &window.surface,
        &seated.pointer,
        (20, 20, 60, 40),
    );
    assert_eq!(pointer(&mut world), ["confined"]);
    mouse_moved(&mut world, 100.0, 0.0);
    assert_eq!(
        position(&world),
        (origin.0 + 80.0 - 1.0 / 256.0, origin.1 + 30.0)
    );
    // A left and a top edge: stopped one 256th inside.
    mouse_moved(&mut world, -200.0, 0.0);
    let inside = 1.0 / 256.0;
    assert_eq!(
        position(&world),
        (origin.0 + 20.0 + inside, origin.1 + 30.0)
    );
    world.point(0.0, 0.0);
    assert_eq!(
        position(&world),
        (origin.0 + 20.0 + inside, origin.1 + 20.0 + inside)
    );
    assert!(
        !pointer(&mut world).contains(&"unconfined".to_owned()),
        "a motion held to the region ended it"
    );
}

/// A lock let go of while it holds leaves the pointer where its client
/// said, by a hint its commit applied, its cursor is.
///
/// Verifies: M22.373. Technique: state-transition. Oracle: Mutter's
/// `locked_pointer_destroy`; specification -- `set_cursor_position_hint`.
#[test]
fn a_lock_let_go_of_leaves_the_pointer_at_its_hint() {
    let (mut world, seated) = seated();
    let (window, origin) = pointed(&mut world);
    let locked = lock(&mut world, &window.surface, &seated.pointer);
    // Its cursor hidden, as a game's and a browser's is while locked: the
    // pointer moves all the same.
    let entered = world.told.entered.expect("the pointer entered");
    seated.pointer.set_cursor(entered, None, 0, 0);
    world.pump();
    assert_eq!(
        cursor_drawn(world.session.desktop()),
        None,
        "the cursor hidden"
    );
    locked.set_cursor_position_hint(120.5, 90.25);
    window.surface.commit();
    locked.destroy();
    world.pump();
    assert_eq!(position(&world), (origin.0 + 120.5, origin.1 + 90.25));
    assert_eq!(cursor_drawn(world.session.desktop()), None, "still hidden");
    mouse_moved(&mut world, 1.0, 1.0);
    assert_eq!(position(&world), (origin.0 + 121.5, origin.1 + 91.25));
}

/// A shown cursor goes with the pointer to the hint of a lock let go of:
/// it is drawn there, no longer where the lock began.
///
/// Verifies: M22.373. Technique: state-transition. Oracle: the theme's
/// image covers the pixel the pointer is in (its hotspot is inside it).
#[test]
fn a_shown_cursor_is_drawn_at_the_hint_of_a_lock_let_go_of() {
    let (mut world, seated) = seated();
    let (window, _origin) = pointed(&mut world);
    let (x, y) = location(&world, &window).expect("the window placed");
    let locked = lock(&mut world, &window.surface, &seated.pointer);
    let before = cursor_drawn(world.session.desktop()).expect("the theme's cursor");
    assert!(covers(before, x + 40, y + 30), "{before:?}");
    locked.set_cursor_position_hint(120.5, 90.25);
    window.surface.commit();
    locked.destroy();
    world.pump();
    let after = cursor_drawn(world.session.desktop()).expect("the theme's cursor");
    assert!(covers(after, x + 120, y + 90), "{after:?}");
    assert!(!covers(after, x + 40, y + 30), "{after:?}");
}

/// The lock screen takes the keyboard, and a lock of a window ends with
/// it; its client hears no motion while the screen is locked.
///
/// Verifies: M22.373. Technique: state-transition. Oracle: the brief --
/// a lock ends at the lock screen.
#[test]
fn the_lock_screen_ends_a_lock() {
    let (mut world, seated) = seated();
    let (window, _origin) = pointed(&mut world);
    let _relative = relative(&mut world, &seated.pointer);
    let _locked = lock(&mut world, &window.surface, &seated.pointer);
    assert_eq!(pointer(&mut world), ["locked"]);
    let mut locker = lock_client(&mut world);
    let _screen = lock_screen(&mut world, &mut locker);
    mouse_moved(&mut world, 10.0, 5.0);
    let heard = pointer(&mut world);
    assert!(heard.contains(&"unlocked".to_owned()), "{heard:?}");
    assert!(
        !heard.iter().any(|line| line.starts_with("relative ")),
        "a motion over the lock screen told to the window: {heard:?}"
    );
}

/// A window its client made far larger than the output -- a viewport's
/// destination of 2^30 pixels square --, the pointer confined to all of
/// it, and a mouse's motion of the largest delta an `f64` carries, each
/// way: the pointer ends held to the output, at its far corner and back at
/// the window's. The walk takes a step for each pixel it crosses; held to
/// the output before it starts, it crosses the output's width and height,
/// where towards the delta itself it would cross 2^31 pixels.
///
/// Verifies: M22.373. Technique: boundary -- `f64::MAX` either way, a
/// surface past every output. Oracle: specification --
/// `zwp_confined_pointer_v1`, the pointer kept in its region; the
/// pointer, held to the outputs.
#[test]
fn a_motion_of_any_length_confined_to_a_vast_window_ends_held_to_the_output() {
    /// The window's side: past every output, within a region's `int`.
    const VAST: i32 = 1 << 30;
    let (mut world, seated) = seated();
    let window = world.shown(200, 160, RED);
    let viewporter: WpViewporter = world.bind("wp_viewporter", 1);
    let viewport = viewporter.get_viewport(&window.surface, &world.handle(), ());
    viewport.set_destination(VAST, VAST);
    world.show(&window.surface, 200, 160, RED);
    let (x, y) = location(&world, &window).expect("the window placed");
    let origin = (f64::from(x), f64::from(y));
    // On the window, where the output shows it.
    world.point(origin.0.max(0.0) + 10.0, origin.1.max(0.0) + 10.0);
    let _confined = confine(
        &mut world,
        &window.surface,
        &seated.pointer,
        (0, 0, VAST, VAST),
    );
    let heard = pointer(&mut world);
    assert!(heard.contains(&"confined".to_owned()), "{heard:?}");
    mouse_moved(&mut world, f64::MAX, f64::MAX);
    assert_eq!(
        position(&world),
        (f64::from(WIDTH) - 1.0, f64::from(HEIGHT) - 1.0)
    );
    mouse_moved(&mut world, -f64::MAX, -f64::MAX);
    // The output's corner where the window covers it; else one 256th
    // inside the window's own.
    let corner = |at: f64| if at > 0.0 { at + 1.0 / 256.0 } else { 0.0 };
    assert_eq!(position(&world), (corner(origin.0), corner(origin.1)));
    let heard = pointer(&mut world);
    assert!(!heard.contains(&"unconfined".to_owned()), "{heard:?}");
}
