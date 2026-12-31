// SPDX-License-Identifier: GPL-3.0-or-later

//! A touchpad's gestures (roadmap M22.425): a swipe, a pinch and a hold
//! handed to the session as libinput hands them, heard by the client of the
//! surface under the pointer alone, the desktop's own swipes by none, and a
//! gesture whose surface goes ended, cancelled.

use atomos_compositor::desktop::Fingers;
use atomos_compositor::input::Event;
use atomos_wayland::seat::{Gesture, GestureUpdate};
use atomos_wayland_protocols::pointer_gestures::client::{
    zwp_pointer_gesture_hold_v1, zwp_pointer_gesture_pinch_v1, zwp_pointer_gesture_swipe_v1,
    zwp_pointer_gestures_v1,
};

use super::common::world::{World, heard_by, id};
use super::{BLUE, RED, bound, pointer, seated};

/// A swipe, a pinch and a hold object of `pointer`, made by `world`'s
/// client.
fn gesture_objects(
    world: &mut World,
    pointer: &wayland_client::protocol::wl_pointer::WlPointer,
) -> (
    zwp_pointer_gesture_swipe_v1::ZwpPointerGestureSwipeV1,
    zwp_pointer_gesture_pinch_v1::ZwpPointerGesturePinchV1,
    zwp_pointer_gesture_hold_v1::ZwpPointerGestureHoldV1,
) {
    let gestures: zwp_pointer_gestures_v1::ZwpPointerGesturesV1 =
        world.bind("zwp_pointer_gestures_v1", 3);
    let handle = world.handle();
    let made = (
        gestures.get_swipe_gesture(pointer, &handle, ()),
        gestures.get_pinch_gesture(pointer, &handle, ()),
        gestures.get_hold_gesture(pointer, &handle, ()),
    );
    world.pump();
    made
}

/// A gesture of `gesture` with `fingers` played on `world`'s touchpad:
/// its begin, a step where it has steps, and its end.
fn played(world: &mut World, gesture: Gesture, fingers: u32) {
    world.input(Event::GestureBegin {
        time_us: world.now_us(),
        gesture,
        fingers,
    });
    let update = match gesture {
        Gesture::Swipe => Some(GestureUpdate::Swipe { dx: 4.0, dy: -1.5 }),
        Gesture::Pinch => Some(GestureUpdate::Pinch {
            dx: 0.5,
            dy: 0.25,
            scale: 1.5,
            rotation: -2.0,
        }),
        Gesture::Hold => None,
    };
    if let Some(update) = update {
        // A swipe's fingers moved as its centre did, a little across.
        let fingers = matches!(gesture, Gesture::Swipe).then_some(Fingers {
            dx: 4.0,
            dy: -1.5,
            natural: true,
        });
        world.input(Event::GestureUpdate {
            time_us: world.now_us(),
            update,
            fingers,
        });
    }
    world.input(Event::GestureEnd {
        time_us: world.now_us(),
        cancelled: false,
    });
}

/// Two clients, the host's window over the guest's: each gesture reaches
/// the client whose surface is under the pointer at its begin and never
/// the other.
///
/// Verifies: M22.425. Technique: state-transition. Oracle: specification
/// -- pointer-gestures-unstable-v1, "the surface the pointer is on".
#[test]
fn a_gesture_reaches_the_surface_under_the_pointer_and_never_another_client() {
    let (mut world, seated) = seated();
    let mut guest = world.guest();
    let (guest_window, _guest_objects) = world.as_guest(&mut guest, |world| {
        let seated = bound(world);
        let objects = gesture_objects(world, &seated.pointer);
        (world.shown(300, 220, BLUE), objects)
    });
    let _objects = gesture_objects(&mut world, &seated.pointer);
    let window = world.shown(200, 160, RED);
    // Over the host's window: the pinch is the host's alone.
    world.point(70.0, 50.0);
    world.told.take_heard();
    let _ = heard_by(&mut world, &mut guest);
    played(&mut world, Gesture::Pinch, 2);
    world.pump();
    assert_eq!(
        pointer(&mut world),
        [
            format!("pinch begin {} 2", id(&window.surface)),
            "pinch update 0.5 0.25 1.5 -2".to_owned(),
            "pinch end ended".to_owned(),
        ]
    );
    assert_eq!(heard_by(&mut world, &mut guest), Vec::<String>::new());
    // Over the guest's window alone: a hold of two fingers is the guest's.
    world.point(15.0, 15.0);
    world.told.take_heard();
    let _ = heard_by(&mut world, &mut guest);
    played(&mut world, Gesture::Hold, 2);
    world.pump();
    assert_eq!(
        heard_by(&mut world, &mut guest),
        [
            format!("hold begin {} 2", id(&guest_window.surface)),
            "hold end ended".to_owned(),
        ]
    );
    assert_eq!(pointer(&mut world), Vec::<String>::new());
    // The pointer moved off the guest's window mid-pinch: the guest's
    // pinch ends, cancelled, before it is told the pointer left, and the
    // host hears nothing of a pinch it saw no begin of, neither its step
    // nor its end.
    world.input(Event::GestureBegin {
        time_us: world.now_us(),
        gesture: Gesture::Pinch,
        fingers: 2,
    });
    world.point(70.0, 50.0);
    world.input(Event::GestureUpdate {
        time_us: world.now_us(),
        update: GestureUpdate::Pinch {
            dx: 1.0,
            dy: 1.0,
            scale: 2.0,
            rotation: 0.0,
        },
        fingers: None,
    });
    world.input(Event::GestureEnd {
        time_us: world.now_us(),
        cancelled: false,
    });
    world.pump();
    assert_eq!(
        heard_by(&mut world, &mut guest),
        [
            format!("pinch begin {} 2", id(&guest_window.surface)),
            "pinch end cancelled".to_owned(),
            format!("pointer leave {}", id(&guest_window.surface)),
            "frame".to_owned(),
        ]
    );
    assert_eq!(
        pointer(&mut world),
        [
            format!("pointer enter {} 10 10", id(&window.surface)),
            "frame".to_owned(),
        ]
    );
}

/// The window a pinch began on destroyed by its client, nothing else
/// under the pointer: the pinch ends for the client, cancelled, at once,
/// and nothing more of it is told -- no surface needs to take the focus
/// for the end to be told.
///
/// Verifies: M22.425. Technique: state-transition. Oracle: Mutter's
/// `focus_surface_destroyed` (`meta-wayland-pointer.c`), which lets the
/// focus go and so cancels the gesture.
#[test]
fn a_window_gone_mid_gesture_with_nothing_under_the_pointer_ends_it_cancelled() {
    let (mut world, seated) = seated();
    let _objects = gesture_objects(&mut world, &seated.pointer);
    let window = world.shown(200, 160, RED);
    world.point(70.0, 50.0);
    world.told.take_heard();
    let surface = id(&window.surface);
    world.input(Event::GestureBegin {
        time_us: world.now_us(),
        gesture: Gesture::Pinch,
        fingers: 2,
    });
    window.toplevel.destroy();
    window.xdg_surface.destroy();
    window.surface.destroy();
    world.pump();
    world.input(Event::GestureUpdate {
        time_us: world.now_us(),
        update: GestureUpdate::Pinch {
            dx: 1.0,
            dy: 1.0,
            scale: 2.0,
            rotation: 0.0,
        },
        fingers: None,
    });
    world.input(Event::GestureEnd {
        time_us: world.now_us(),
        cancelled: false,
    });
    world.pump();
    assert_eq!(
        pointer(&mut world),
        [
            format!("pinch begin {surface} 2"),
            "pinch end cancelled".to_owned(),
        ]
    );
}

/// A swipe of three fingers or more on the desktop is the desktop's and
/// reaches no client, from its begin to its end; a swipe of two, and a
/// pinch and a hold of any number, reach the client.
///
/// Verifies: M22.425. Technique: boundary. Oracle: gnome-shell's
/// `TouchpadSwipeGesture` (`GESTURE_FINGER_COUNT` 3).
#[test]
fn a_swipe_of_three_fingers_or_more_is_the_desktop_s_and_reaches_no_client() {
    let (mut world, seated) = seated();
    let _objects = gesture_objects(&mut world, &seated.pointer);
    let window = world.shown(200, 160, RED);
    world.point(70.0, 50.0);
    world.told.take_heard();
    // Three and four fingers: the desktop's swipes (roadmap M22.7's), told
    // to no client, from their begin to their end.
    for fingers in [3, 4] {
        played(&mut world, Gesture::Swipe, fingers);
    }
    world.pump();
    assert_eq!(pointer(&mut world), Vec::<String>::new());
    // A swipe of two fingers, and a pinch and a hold of three, are the
    // client's.
    played(&mut world, Gesture::Swipe, 2);
    played(&mut world, Gesture::Pinch, 3);
    played(&mut world, Gesture::Hold, 3);
    world.pump();
    let surface = id(&window.surface);
    assert_eq!(
        pointer(&mut world),
        [
            format!("swipe begin {surface} 2"),
            "swipe update 4 -1.5".to_owned(),
            "swipe end ended".to_owned(),
            format!("pinch begin {surface} 3"),
            "pinch update 0.5 0.25 1.5 -2".to_owned(),
            "pinch end ended".to_owned(),
            format!("hold begin {surface} 3"),
            "hold end ended".to_owned(),
        ]
    );
}
