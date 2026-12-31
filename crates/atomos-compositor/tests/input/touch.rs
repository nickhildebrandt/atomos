// SPDX-License-Identifier: GPL-3.0-or-later

//! A touch screen (roadmap M22.155): the seat's capability while one is
//! there, each point heard by the client of the surface it went down on to
//! its up, the window under the first focused and raised, the pointer
//! never moved, a popup's grab named by a touch, the overview answered, and
//! three fingers that move taken from the clients as the desktop's swipe.

use atomos_compositor::desktop::SWIPE_THRESHOLD;
use atomos_compositor::input::Event;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_touch::WlTouch;

use super::common::desktop::active;
use super::common::world::{World, id, location};
use super::{BLUE, BTN_LEFT, KEY_LEFTMETA, RED, popup, seated};

/// The touch screen plugged into `world`'s seat, and a touch object of
/// `seat` made once the client heard the capability.
fn touchscreen(world: &mut World, seat: &WlSeat) -> WlTouch {
    world.input(Event::Touchscreen {
        time_us: 0,
        present: true,
    });
    world.until(
        |told| told.heard.iter().any(|line| line == "capabilities 7"),
        "the touch capability",
    );
    let touch = seat.get_touch(&world.handle(), ());
    world.pump();
    let _ = world.told.take_heard();
    touch
}

/// The point `point` put down at `x`, `y`, and the frame's end.
fn down(world: &mut World, point: i32, x: f64, y: f64) {
    world.input(Event::TouchDown {
        time_us: world.now_us(),
        point,
        x,
        y,
    });
    world.input(Event::TouchFrame {
        time_us: world.now_us(),
    });
}

/// The point `point` moved to `x`, `y`, and the frame's end.
fn point_moved(world: &mut World, point: i32, x: f64, y: f64) {
    world.input(Event::TouchMotion {
        time_us: world.now_us(),
        point,
        x,
        y,
    });
    world.input(Event::TouchFrame {
        time_us: world.now_us(),
    });
}

/// The point `point` lifted, and the frame's end.
fn lifted(world: &mut World, point: i32) {
    world.input(Event::TouchUp {
        time_us: world.now_us(),
        point,
    });
    world.input(Event::TouchFrame {
        time_us: world.now_us(),
    });
}

/// The touch's lines heard since the last call, taken.
fn touches(world: &mut World) -> Vec<String> {
    world
        .told
        .take_heard()
        .into_iter()
        .filter(|line| line.starts_with("touch "))
        .collect()
}

/// Verifies: M22.155. Technique: state transition of one point (down,
/// motion past its surface, up). Oracle: Mutter's `MetaWaylandTouch` (a
/// point keeps its surface; surface-local coordinates) and its focus on a
/// touch as on a click.
#[test]
fn a_point_reaches_the_window_it_went_down_on_to_its_up_and_focuses_it() {
    let (mut world, seated) = seated();
    let touch = touchscreen(&mut world, &seated.seat);
    let large = world.shown(200, 160, RED);
    let small = world.shown(60, 60, BLUE);
    assert_eq!(active(&world), Some(id(&small.surface)));
    let (left, top) = location(&world, &large).expect("placed");
    let _ = world.told.take_heard();
    // On the large window, clear of the small one above it.
    let (x, y) = (f64::from(left) + 10.0, f64::from(top) + 20.0);
    let pointer = world.session.desktop().pointer_position();
    down(&mut world, 0, x, y);
    let heard = world.told.take_heard();
    assert!(
        heard.contains(&format!("touch down 0 {} 10 20", id(&large.surface))),
        "{heard:?}"
    );
    assert!(heard.contains(&"touch frame".to_owned()), "{heard:?}");
    // Focused and raised as a click focuses it; the pointer did not move.
    assert_eq!(active(&world), Some(id(&large.surface)));
    assert_eq!(world.session.desktop().pointer_position(), pointer);
    // Moved off the window, still its, told where it is from its corner.
    point_moved(&mut world, 0, x - 30.0, y + 300.0);
    assert_eq!(
        touches(&mut world),
        ["touch motion 0 -20 320", "touch frame"]
    );
    lifted(&mut world, 0);
    assert_eq!(touches(&mut world), ["touch up 0", "touch frame"]);
    // A point not down moves and lifts nothing; a point down twice is
    // down once.
    point_moved(&mut world, 5, x, y);
    lifted(&mut world, 5);
    assert_eq!(touches(&mut world), Vec::<String>::new());
    down(&mut world, 1, x, y);
    down(&mut world, 1, x + 1.0, y);
    assert_eq!(
        touches(&mut world),
        [
            format!("touch down 1 {} 10 20", id(&large.surface)),
            "touch frame".to_owned()
        ]
    );
    // On the background nothing is told, and nothing focused anew.
    down(&mut world, 2, 1.0, 1.0);
    assert_eq!(touches(&mut world), Vec::<String>::new());
    // The touch screen gone: the points cancelled, the capability gone.
    world.input(Event::Touchscreen {
        time_us: 0,
        present: false,
    });
    world.pump();
    let heard = world.told.take_heard();
    assert_eq!(heard, ["touch cancel", "capabilities 3"]);
    let _ = touch;
}

/// Verifies: M22.155. Technique: boundary values of the swipe's
/// threshold, and its fingers. Oracle: gnome-shell's `TouchSwipeGesture`
/// (three fingers) and Clutter's claim, which cancels the clients'
/// sequences (`wl_touch.cancel`).
#[test]
fn three_fingers_that_move_are_the_desktop_s_and_the_client_is_told_they_were_cancelled() {
    let (mut world, seated) = seated();
    let _touch = touchscreen(&mut world, &seated.seat);
    let window = world.shown(200, 160, RED);
    let (left, top) = location(&world, &window).expect("placed");
    let (x, y) = (f64::from(left) + 50.0, f64::from(top) + 50.0);
    let _ = world.told.take_heard();
    down(&mut world, 0, x, y);
    down(&mut world, 1, x + 20.0, y);
    // Two fingers far apart: the client's.
    point_moved(&mut world, 0, x + 40.0, y);
    down(&mut world, 2, x + 40.0, y);
    // Three, one moved by the threshold and no more: still the client's.
    point_moved(&mut world, 2, x + 40.0 + SWIPE_THRESHOLD, y);
    let heard = touches(&mut world);
    assert!(!heard.contains(&"touch cancel".to_owned()), "{heard:?}");
    assert_eq!(
        heard
            .iter()
            .filter(|line| line.starts_with("touch down"))
            .count(),
        3
    );
    // Past it: the desktop's, cancelled for the client, and nothing more
    // told of these fingers, not even their ups.
    point_moved(&mut world, 1, x + 20.0, y + SWIPE_THRESHOLD + 0.5);
    assert_eq!(touches(&mut world), ["touch cancel"]);
    point_moved(&mut world, 0, x, y + 100.0);
    down(&mut world, 3, x, y);
    lifted(&mut world, 0);
    lifted(&mut world, 1);
    lifted(&mut world, 2);
    assert_eq!(touches(&mut world), Vec::<String>::new());
    lifted(&mut world, 3);
    // Every finger up: the next touch is the client's again.
    down(&mut world, 0, x, y);
    let heard = touches(&mut world);
    assert!(
        heard
            .first()
            .is_some_and(|line| line.starts_with("touch down 0")),
        "{heard:?}"
    );
}

/// Verifies: M22.155. Technique: state transition. Oracle: Mutter's
/// popup grab, granted for a touch's serial (`meta_wayland_seat_can_popup`
/// for a touch sequence) and ended by a touch outside its client.
#[test]
fn a_touch_s_serial_grants_a_menu_and_a_touch_outside_dismisses_it() {
    let (mut world, seated) = seated();
    let _touch = touchscreen(&mut world, &seated.seat);
    let window = world.shown(200, 160, RED);
    let (left, top) = location(&world, &window).expect("placed");
    let (x, y) = (f64::from(left) + 30.0, f64::from(top) + 30.0);
    down(&mut world, 0, x, y);
    lifted(&mut world, 0);
    let serial = world.told.pressed.expect("the touch told");
    let menu = popup(
        &mut world,
        &seated,
        &window.xdg_surface,
        (10, 10, 40, 30),
        Some(serial),
    );
    assert!(world.session.desktop().popups()[0].grab.is_some());
    let _ = world.told.take_heard();
    // On the menu, and on its window as a second point: the grabbing
    // client's, each told its point, the menu kept.
    down(&mut world, 1, x, y);
    down(
        &mut world,
        2,
        f64::from(left) + 150.0,
        f64::from(top) + 120.0,
    );
    let heard = touches(&mut world);
    for (point, surface) in [(1, &menu.surface), (2, &window.surface)] {
        let told = format!("touch down {point} {} ", id(surface));
        assert!(
            heard.iter().any(|line| line.starts_with(&told)),
            "{heard:?}"
        );
    }
    lifted(&mut world, 1);
    lifted(&mut world, 2);
    assert_eq!(world.told.popups_done, 0);
    let _ = world.told.take_heard();
    // On the background: the menu dismissed, the touch told to nobody.
    down(&mut world, 1, 1.0, 1.0);
    assert_eq!(world.told.popups_done, 1);
    assert!(world.session.desktop().popups()[0].grab.is_none());
    assert_eq!(touches(&mut world), Vec::<String>::new());
}

/// Verifies: M22.155. Technique: error guessing (another press before a
/// point's up, the window under a point gone, a cancel read from the
/// devices). Oracle: Mutter's `MetaWaylandTouch`: a point of a surface
/// gone moves for nobody, the last press is the click's; and
/// `wl_touch.cancel`, told the client whose point is still down.
#[test]
fn a_point_whose_window_goes_moves_nothing_and_its_cancel_reaches_its_client() {
    let (mut world, seated) = seated();
    let _touch = touchscreen(&mut world, &seated.seat);
    let window = world.shown(200, 160, RED);
    let (left, top) = location(&world, &window).expect("placed");
    let (x, y) = (f64::from(left) + 30.0, f64::from(top) + 30.0);
    down(&mut world, 0, x, y);
    // A click before the point's up: the last press is the click's.
    world.point(x, y);
    world.button(BTN_LEFT, true);
    world.button(BTN_LEFT, false);
    let clicked = world.told.pressed;
    lifted(&mut world, 0);
    assert_eq!(world.told.pressed, clicked);
    down(&mut world, 1, x, y);
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.pump();
    let _ = world.told.take_heard();
    point_moved(&mut world, 1, x + 5.0, y);
    assert_eq!(touches(&mut world), Vec::<String>::new());
    world.input(Event::TouchCancel {
        time_us: world.now_us(),
    });
    assert_eq!(touches(&mut world), ["touch cancel"]);
}

/// Verifies: M22.155. Technique: state transition. Oracle: gnome-shell's
/// overview, whose background taken by a tap leaves it as a click does.
#[test]
fn a_touch_on_the_overview_s_background_leaves_it_and_reaches_no_client() {
    let (mut world, seated) = seated();
    let _touch = touchscreen(&mut world, &seated.seat);
    let _window = world.shown(100, 60, RED);
    world.tap(KEY_LEFTMETA);
    world.until_session(
        |session| session.desktop().is_overview_shown(),
        "the overview",
    );
    let _ = world.told.take_heard();
    down(&mut world, 0, 2.0, 2.0);
    world.until_session(
        |session| !session.desktop().is_overview_shown(),
        "the overview left",
    );
    assert_eq!(touches(&mut world), Vec::<String>::new());
}

/// Verifies: M22.155. Technique: state transition. Oracle: the session
/// leaving its seat's front lets every device go, as Mutter's does.
#[test]
fn a_touch_down_as_the_session_leaves_the_front_is_cancelled_and_none_is_told_while_away() {
    let (mut world, seated) = seated();
    let _touch = touchscreen(&mut world, &seated.seat);
    let window = world.shown(200, 160, RED);
    let (left, top) = location(&world, &window).expect("placed");
    let (x, y) = (f64::from(left) + 30.0, f64::from(top) + 30.0);
    down(&mut world, 0, x, y);
    let _ = world.told.take_heard();
    world.session.desktop_mut().set_in_front(false, 0);
    world.pump();
    assert_eq!(touches(&mut world), ["touch cancel"]);
    down(&mut world, 1, x, y);
    assert_eq!(touches(&mut world), Vec::<String>::new());
}
