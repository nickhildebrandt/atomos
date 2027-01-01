// SPDX-License-Identifier: Apache-2.0

//! pointer-gestures over a socket pair: a swipe's, a pinch's and a hold's
//! begin, updates and end told to the client with the pointer's focus
//! alone, a cancelled gesture said so, the gesture ended for its client,
//! cancelled, when the focus leaves -- a surface gone among the ways --,
//! nothing of a gesture told to an object that did not hear its begin,
//! each version's objects, and the bound on a client's objects.

mod common;

use atomos_wayland::quota;
use atomos_wayland::seat::{
    Gesture, GestureUpdate, POINTER_GESTURES_VERSION, PointerGesturesState,
};
use atomos_wayland_harness::Harness;
use atomos_wayland_protocols::pointer_gestures::client::zwp_pointer_gesture_hold_v1::{
    self, ZwpPointerGestureHoldV1,
};
use atomos_wayland_protocols::pointer_gestures::client::zwp_pointer_gesture_pinch_v1::{
    self, ZwpPointerGesturePinchV1,
};
use atomos_wayland_protocols::pointer_gestures::client::zwp_pointer_gesture_swipe_v1::{
    self, ZwpPointerGestureSwipeV1,
};
use atomos_wayland_protocols::pointer_gestures::client::zwp_pointer_gestures_v1::ZwpPointerGesturesV1;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use atomos_wayland_server::Resource as _;
use wayland_client::Proxy as _;
use wayland_client::protocol::wl_pointer::{self, WlPointer};
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_surface::WlSurface;

use common::World;
use common::client::Event;

/// What a client heard of gestures and of its pointer, in order: each
/// event named by its object's interface and its kind.
#[derive(Debug, Clone, PartialEq)]
enum GestureHeard {
    SwipeBegin {
        serial: u32,
        time: u32,
        fingers: u32,
    },
    SwipeUpdate {
        time: u32,
        dx: f64,
        dy: f64,
    },
    SwipeEnd {
        serial: u32,
        time: u32,
        cancelled: i32,
    },
    PinchBegin {
        serial: u32,
        time: u32,
        fingers: u32,
    },
    PinchUpdate {
        time: u32,
        dx: f64,
        dy: f64,
        scale: f64,
        rotation: f64,
    },
    PinchEnd {
        serial: u32,
        time: u32,
        cancelled: i32,
    },
    HoldBegin {
        serial: u32,
        time: u32,
        fingers: u32,
    },
    HoldEnd {
        serial: u32,
        time: u32,
        cancelled: i32,
    },
    Leave,
}

/// A swipe's event, its begin's surface held by `on`.
fn swipe_heard(
    event: zwp_pointer_gesture_swipe_v1::Event,
    on: impl Fn(&WlSurface),
) -> GestureHeard {
    match event {
        zwp_pointer_gesture_swipe_v1::Event::Begin {
            serial,
            time,
            surface,
            fingers,
        } => {
            on(&surface);
            GestureHeard::SwipeBegin {
                serial,
                time,
                fingers,
            }
        }
        zwp_pointer_gesture_swipe_v1::Event::Update { time, dx, dy } => {
            GestureHeard::SwipeUpdate { time, dx, dy }
        }
        zwp_pointer_gesture_swipe_v1::Event::End {
            serial,
            time,
            cancelled,
        } => GestureHeard::SwipeEnd {
            serial,
            time,
            cancelled,
        },
    }
}

/// A pinch's event, its begin's surface held by `on`.
fn pinch_heard(
    event: zwp_pointer_gesture_pinch_v1::Event,
    on: impl Fn(&WlSurface),
) -> GestureHeard {
    match event {
        zwp_pointer_gesture_pinch_v1::Event::Begin {
            serial,
            time,
            surface,
            fingers,
        } => {
            on(&surface);
            GestureHeard::PinchBegin {
                serial,
                time,
                fingers,
            }
        }
        zwp_pointer_gesture_pinch_v1::Event::Update {
            time,
            dx,
            dy,
            scale,
            rotation,
        } => GestureHeard::PinchUpdate {
            time,
            dx,
            dy,
            scale,
            rotation,
        },
        zwp_pointer_gesture_pinch_v1::Event::End {
            serial,
            time,
            cancelled,
        } => GestureHeard::PinchEnd {
            serial,
            time,
            cancelled,
        },
    }
}

/// A hold's event, its begin's surface held by `on`.
fn hold_heard(event: zwp_pointer_gesture_hold_v1::Event, on: impl Fn(&WlSurface)) -> GestureHeard {
    match event {
        zwp_pointer_gesture_hold_v1::Event::Begin {
            serial,
            time,
            surface,
            fingers,
        } => {
            on(&surface);
            GestureHeard::HoldBegin {
                serial,
                time,
                fingers,
            }
        }
        zwp_pointer_gesture_hold_v1::Event::End {
            serial,
            time,
            cancelled,
        } => GestureHeard::HoldEnd {
            serial,
            time,
            cancelled,
        },
    }
}

/// The gestures' events in `events`, and the pointer's leaves among them;
/// each begin's surface held to `surface`.
fn gestures_heard(events: Vec<Event>, surface: &WlSurface) -> Vec<GestureHeard> {
    let on = |begun: &WlSurface| assert_eq!(begun.id(), surface.id(), "begun on another surface");
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::Swipe(_, event) => Some(swipe_heard(event, on)),
            Event::Pinch(_, event) => Some(pinch_heard(event, on)),
            Event::Hold(_, event) => Some(hold_heard(event, on)),
            Event::Pointer(_, wl_pointer::Event::Leave { .. }) => Some(GestureHeard::Leave),
            _ => None,
        })
        .collect()
}

/// A client with a pointer, gestures bound at `version`, and a surface the
/// pointer's focus is on.
struct Touched {
    gestures: ZwpPointerGesturesV1,
    pointer: WlPointer,
    surface: WlSurface,
    on_server: ServerSurface,
}

/// The world's client given a pointer, the gestures at `version`, and a
/// surface with the pointer's focus; what that said is taken.
fn touched(world: &mut World<Harness>, version: u32) -> Touched {
    let seat: WlSeat = world.bind(9);
    let pointer = seat.get_pointer(&world.queue(), ());
    let gestures: ZwpPointerGesturesV1 = world.bind(version);
    let surface = world.surface();
    let on_server: ServerSurface = world.on_server(&surface);
    world
        .server
        .seat
        .set_pointer_focus(Some((&on_server, 5.0, 5.0)), 1);
    let _ = world.heard();
    Touched {
        gestures,
        pointer,
        surface,
        on_server,
    }
}

/// The three objects of `touched`'s pointer, made and their making read.
fn objects(
    world: &mut World<Harness>,
    touched: &Touched,
) -> (
    ZwpPointerGestureSwipeV1,
    ZwpPointerGesturePinchV1,
    ZwpPointerGestureHoldV1,
) {
    let queue = world.queue();
    let swipe = touched
        .gestures
        .get_swipe_gesture(&touched.pointer, &queue, ());
    let pinch = touched
        .gestures
        .get_pinch_gesture(&touched.pointer, &queue, ());
    let hold = touched
        .gestures
        .get_hold_gesture(&touched.pointer, &queue, ());
    world.pump();
    (swipe, pinch, hold)
}

/// Verifies: M22.425. Technique: boundary. Oracle: specification -- pointer-
/// gestures-unstable-v1.
#[test]
fn the_global_is_served_at_version_three() {
    let mut world = World::new();
    let display = atomos_wayland_server::Display::<Harness>::new(atomos_wayland::quota::IDS)
        .expect("a display");
    let state = PointerGesturesState::new::<Harness>(&display.handle(), &world.server.seat);
    let info = display
        .handle()
        .backend_handle()
        .global_info(&state.global())
        .expect("the global");
    assert_eq!(
        (info.interface.name, info.version),
        ("zwp_pointer_gestures_v1", POINTER_GESTURES_VERSION)
    );
    assert_eq!(POINTER_GESTURES_VERSION, 3);
    world.assert_served();
}

/// A swipe of three fingers: its begin with the surface and the fingers,
/// two steps of the logical centre's motion, and its end, each end's
/// serial newer than its begin's.
///
/// Verifies: M22.425. Technique: state-transition. Oracle: specification --
/// pointer-gestures-unstable-v1.
#[test]
fn a_swipe_begins_moves_and_ends_at_the_surface_with_the_pointer() {
    let mut world = World::new();
    let touched = touched(&mut world, 3);
    let (_swipe, _pinch, _hold) = objects(&mut world, &touched);
    let seat = &world.server.seat;
    seat.gesture_begin(Gesture::Swipe, 10, 3);
    seat.gesture_update(10, GestureUpdate::Swipe { dx: 1.5, dy: -2.25 });
    seat.gesture_update(11, GestureUpdate::Swipe { dx: -0.5, dy: 0.0 });
    seat.gesture_end(12, false);
    let heard = gestures_heard(world.heard(), &touched.surface);
    let [
        GestureHeard::SwipeBegin {
            serial: begun,
            time: 10,
            fingers: 3,
        },
        GestureHeard::SwipeUpdate {
            time: 10,
            dx: 1.5,
            dy: -2.25,
        },
        GestureHeard::SwipeUpdate {
            time: 11,
            dx: -0.5,
            dy: 0.0,
        },
        GestureHeard::SwipeEnd {
            serial: ended,
            time: 12,
            cancelled: 0,
        },
    ] = heard.as_slice()
    else {
        panic!("a swipe's four events: {heard:?}");
    };
    assert!(ended > begun);
    world.assert_served();
}

/// A pinch tells its scale since the begin and its rotation since the last
/// step; a hold begins and ends; a gesture the touchpad cancelled ends
/// cancelled.
///
/// Verifies: M22.425. Technique: partition. Oracle: specification -- pointer-
/// gestures-unstable-v1.
#[test]
fn a_pinch_tells_its_scale_and_rotation_and_a_hold_and_a_cancel_are_told() {
    let mut world = World::new();
    let touched = touched(&mut world, 3);
    let (_swipe, _pinch, _hold) = objects(&mut world, &touched);
    let seat = &world.server.seat;
    seat.gesture_begin(Gesture::Pinch, 20, 2);
    seat.gesture_update(
        21,
        GestureUpdate::Pinch {
            dx: 0.25,
            dy: 0.5,
            scale: 1.25,
            rotation: -3.5,
        },
    );
    seat.gesture_end(22, true);
    seat.gesture_begin(Gesture::Hold, 30, 2);
    seat.gesture_end(31, false);
    let heard = gestures_heard(world.heard(), &touched.surface);
    assert!(
        matches!(
            heard.as_slice(),
            [
                GestureHeard::PinchBegin {
                    time: 20,
                    fingers: 2,
                    ..
                },
                GestureHeard::PinchUpdate {
                    time: 21,
                    dx: 0.25,
                    dy: 0.5,
                    scale: 1.25,
                    rotation: -3.5
                },
                GestureHeard::PinchEnd {
                    time: 22,
                    cancelled: 1,
                    ..
                },
                GestureHeard::HoldBegin {
                    time: 30,
                    fingers: 2,
                    ..
                },
                GestureHeard::HoldEnd {
                    time: 31,
                    cancelled: 0,
                    ..
                },
            ]
        ),
        "{heard:?}"
    );
    world.assert_served();
}

/// A gesture reaches the client whose surface has the pointer's focus and
/// no other: a neighbour with objects of every kind hears nothing of it,
/// and a gesture begun with no focus reaches no one to its end.
///
/// Verifies: M22.425. Technique: partition. Oracle: specification -- pointer-
/// gestures-unstable-v1.
#[test]
fn a_gesture_reaches_the_client_under_the_pointer_and_never_its_neighbour() {
    let mut world = World::new();
    let touched = touched(&mut world, 3);
    let (_swipe, _pinch, _hold) = objects(&mut world, &touched);
    let mut seated = world.seated_neighbour();
    let theirs: ZwpPointerGesturesV1 = world.neighbour_bind(&mut seated, 3);
    let queue = seated.neighbour.queue();
    let _their_swipe = theirs.get_swipe_gesture(&seated.pointer, &queue, ());
    let _their_pinch = theirs.get_pinch_gesture(&seated.pointer, &queue, ());
    let _their_hold = theirs.get_hold_gesture(&seated.pointer, &queue, ());
    let _ = world.neighbour_heard(&mut seated.neighbour);
    for gesture in [Gesture::Swipe, Gesture::Pinch, Gesture::Hold] {
        world.server.seat.gesture_begin(gesture, 40, 3);
        world.server.seat.gesture_end(41, false);
    }
    let heard = gestures_heard(world.heard(), &touched.surface);
    assert_eq!(heard.len(), 6, "each kind's begin and end: {heard:?}");
    let theirs_heard = gestures_heard(
        world.neighbour_heard(&mut seated.neighbour),
        &seated.surface,
    );
    assert_eq!(
        theirs_heard,
        [],
        "the neighbour heard a gesture not over it"
    );
    // With the focus on no surface, a gesture reaches no one.
    world.server.seat.set_pointer_focus(None, 50);
    let _ = world.heard();
    world.server.seat.gesture_begin(Gesture::Swipe, 51, 4);
    world
        .server
        .seat
        .gesture_update(52, GestureUpdate::Swipe { dx: 1.0, dy: 1.0 });
    world.server.seat.gesture_end(53, false);
    assert_eq!(gestures_heard(world.heard(), &touched.surface), []);
    assert_eq!(
        gestures_heard(
            world.neighbour_heard(&mut seated.neighbour),
            &seated.surface
        ),
        []
    );
    world.assert_served();
    world.assert_neighbour_served(&mut seated.neighbour);
}

/// The focus moving to another client's surface mid-gesture ends the
/// gesture for the first, cancelled, before it is told the pointer left;
/// the rest of the gesture reaches neither client.
///
/// Verifies: M22.425. Technique: state-transition. Oracle: Mutter's
/// `meta_wayland_pointer_client_maybe_cancel_gesture`.
#[test]
fn the_focus_leaving_ends_the_gesture_cancelled_before_the_pointer_leaves() {
    let mut world = World::new();
    let touched = touched(&mut world, 3);
    let (_swipe, _pinch, _hold) = objects(&mut world, &touched);
    let mut seated = world.seated_neighbour();
    let theirs: ZwpPointerGesturesV1 = world.neighbour_bind(&mut seated, 3);
    let queue = seated.neighbour.queue();
    let _their_pinch = theirs.get_pinch_gesture(&seated.pointer, &queue, ());
    let _ = world.neighbour_heard(&mut seated.neighbour);
    let seat = &world.server.seat;
    seat.gesture_begin(Gesture::Pinch, 60, 2);
    seat.set_pointer_focus(Some((&seated.surface_on_server, 1.0, 1.0)), 61);
    seat.gesture_update(
        62,
        GestureUpdate::Pinch {
            dx: 1.0,
            dy: 1.0,
            scale: 2.0,
            rotation: 0.0,
        },
    );
    seat.gesture_end(63, false);
    let heard = gestures_heard(world.heard(), &touched.surface);
    assert!(
        matches!(
            heard.as_slice(),
            [
                GestureHeard::PinchBegin { time: 60, .. },
                GestureHeard::PinchEnd {
                    time: 61,
                    cancelled: 1,
                    ..
                },
                GestureHeard::Leave,
            ]
        ),
        "{heard:?}"
    );
    assert_eq!(
        gestures_heard(
            world.neighbour_heard(&mut seated.neighbour),
            &seated.surface
        ),
        [],
        "the client the focus moved to heard a gesture it saw no begin of"
    );
    world.assert_served();
}

/// The focus moving to another surface of the same client mid-pinch -- a
/// subsurface laid anew under the still pointer -- ends nothing: the pinch's
/// step and end reach the client, whose objects they are, around the leave
/// and the enter.
///
/// Verifies: M22.425. Technique: state-transition. Oracle: specification --
/// pointer-gestures-unstable-v1, a gesture's objects are its client's.
#[test]
fn the_focus_moving_within_its_client_leaves_the_gesture_going_on() {
    let mut world = World::new();
    let touched = touched(&mut world, 3);
    let (_swipe, _pinch, _hold) = objects(&mut world, &touched);
    let other = world.surface();
    let other_on_server: ServerSurface = world.on_server(&other);
    let seat = &world.server.seat;
    seat.gesture_begin(Gesture::Pinch, 110, 2);
    seat.set_pointer_focus(Some((&other_on_server, 2.0, 2.0)), 111);
    seat.gesture_update(
        112,
        GestureUpdate::Pinch {
            dx: 0.0,
            dy: 0.0,
            scale: 1.25,
            rotation: 0.0,
        },
    );
    seat.gesture_end(113, false);
    let heard = gestures_heard(world.heard(), &touched.surface);
    assert!(
        matches!(
            heard.as_slice(),
            [
                GestureHeard::PinchBegin { time: 110, .. },
                GestureHeard::Leave,
                GestureHeard::PinchUpdate { time: 112, .. },
                GestureHeard::PinchEnd {
                    time: 113,
                    cancelled: 0,
                    ..
                },
            ]
        ),
        "{heard:?}"
    );
    world.assert_served();
}

/// The surface a gesture began on destroyed by its client: the compositor
/// reading it gone, with no input's time, ends the gesture, cancelled, at
/// its latest event's time -- a step of another kind moving it not -- and
/// nothing more of it is told.
///
/// Verifies: M22.425. Technique: state-transition. Oracle: Mutter's
/// `meta_wayland_pointer_client_maybe_cancel_gesture`.
#[test]
fn a_surface_gone_mid_gesture_ends_it_cancelled_and_tells_nothing_more() {
    let mut world = World::new();
    let touched = touched(&mut world, 3);
    let (_swipe, _pinch, _hold) = objects(&mut world, &touched);
    world.server.seat.gesture_begin(Gesture::Swipe, 70, 3);
    world
        .server
        .seat
        .gesture_update(71, GestureUpdate::Swipe { dx: 1.0, dy: 0.0 });
    // A pinch's step is no step of the swipe: it moves not its time.
    world.server.seat.gesture_update(
        75,
        GestureUpdate::Pinch {
            dx: 1.0,
            dy: 1.0,
            scale: 1.5,
            rotation: 0.0,
        },
    );
    touched.surface.destroy();
    world.pump();
    assert!(!touched.on_server.is_alive());
    let seat = &world.server.seat;
    // The compositor reads the surface gone, with no input's time: the end
    // is told at once, at the gesture's latest event's; the focus moved off
    // later tells nothing more.
    seat.gesture_focus_gone(0);
    seat.set_pointer_focus(None, 0);
    seat.gesture_update(72, GestureUpdate::Swipe { dx: 3.0, dy: 0.0 });
    seat.gesture_end(73, false);
    let heard = gestures_heard(world.heard(), &touched.surface);
    assert!(
        matches!(
            heard.as_slice(),
            [
                GestureHeard::SwipeBegin {
                    time: 70,
                    fingers: 3,
                    ..
                },
                GestureHeard::SwipeUpdate { time: 71, .. },
                GestureHeard::SwipeEnd {
                    time: 71,
                    cancelled: 1,
                    ..
                },
            ]
        ),
        "{heard:?}"
    );
    world.assert_served();
}

/// An object made mid-gesture, a step of another kind than the gesture
/// under way, a step after the end, and an object destroyed mid-gesture:
/// none is told anything of a gesture whose begin it did not hear; a begin
/// while one is under way ends that one, cancelled, first.
///
/// Verifies: M22.425. Technique: state-transition. Oracle: specification --
/// pointer-gestures-unstable-v1.
#[test]
fn only_the_objects_told_of_a_begin_hear_the_rest_and_a_second_begin_cancels_the_first() {
    let mut world = World::new();
    let touched = touched(&mut world, 3);
    let queue = world.queue();
    let swipe = touched
        .gestures
        .get_swipe_gesture(&touched.pointer, &queue, ());
    world.pump();
    world.server.seat.gesture_begin(Gesture::Swipe, 80, 3);
    let later = touched
        .gestures
        .get_swipe_gesture(&touched.pointer, &queue, ());
    world.pump();
    let seat = &world.server.seat;
    seat.gesture_update(81, GestureUpdate::Swipe { dx: 1.0, dy: 2.0 });
    // A pinch's step is no step of a swipe.
    seat.gesture_update(
        82,
        GestureUpdate::Pinch {
            dx: 1.0,
            dy: 1.0,
            scale: 1.5,
            rotation: 0.0,
        },
    );
    seat.gesture_begin(Gesture::Swipe, 83, 4);
    seat.gesture_end(84, false);
    // A step with no gesture under way is told to no one.
    seat.gesture_update(85, GestureUpdate::Swipe { dx: 1.0, dy: 1.0 });
    let events = world.heard();
    let from_later = events
        .iter()
        .filter(|event| matches!(event, Event::Swipe(id, zwp_pointer_gesture_swipe_v1::Event::Update { .. } | zwp_pointer_gesture_swipe_v1::Event::End { .. }) if *id == later.id()))
        .count();
    let heard = gestures_heard(events, &touched.surface);
    assert!(
        matches!(
            heard.as_slice(),
            [
                GestureHeard::SwipeBegin {
                    time: 80,
                    fingers: 3,
                    ..
                },
                GestureHeard::SwipeUpdate { time: 81, .. },
                GestureHeard::SwipeEnd {
                    time: 83,
                    cancelled: 1,
                    ..
                },
                // The second begin reaches both objects, the first now
                // among them.
                GestureHeard::SwipeBegin {
                    time: 83,
                    fingers: 4,
                    ..
                },
                GestureHeard::SwipeBegin {
                    time: 83,
                    fingers: 4,
                    ..
                },
                GestureHeard::SwipeEnd {
                    time: 84,
                    cancelled: 0,
                    ..
                },
                GestureHeard::SwipeEnd {
                    time: 84,
                    cancelled: 0,
                    ..
                },
            ]
        ),
        "{heard:?}"
    );
    assert_eq!(
        from_later, 1,
        "the later object heard the second gesture's end alone"
    );
    // Destroyed mid-gesture, an object hears nothing more; its sibling does.
    world.server.seat.gesture_begin(Gesture::Swipe, 90, 3);
    swipe.destroy();
    world.pump();
    world.server.seat.gesture_end(91, false);
    let events = world.heard();
    assert!(
        events
            .iter()
            .all(|event| !matches!(event, Event::Swipe(id, _) if *id == swipe.id())),
        "{events:?}"
    );
    assert_eq!(gestures_heard(events, &touched.surface).len(), 2);
    world.assert_served();
}

/// Versions 1 and 2 make swipes and pinches, which are told as version 3's
/// are; version 2's release lets the global's object go and the objects it
/// made live on.
///
/// Verifies: M22.425. Technique: partition. Oracle: specification -- pointer-
/// gestures-unstable-v1.
#[test]
fn each_version_s_objects_are_told_and_released_gestures_live_on() {
    for version in [1, 2] {
        let mut world = World::new();
        let touched = touched(&mut world, version);
        let queue = world.queue();
        let _swipe = touched
            .gestures
            .get_swipe_gesture(&touched.pointer, &queue, ());
        let _pinch = touched
            .gestures
            .get_pinch_gesture(&touched.pointer, &queue, ());
        if version >= 2 {
            touched.gestures.release();
        }
        world.pump();
        world.server.seat.gesture_begin(Gesture::Swipe, 100, 3);
        world.server.seat.gesture_end(101, false);
        world.server.seat.gesture_begin(Gesture::Pinch, 102, 2);
        world.server.seat.gesture_end(103, true);
        let heard = gestures_heard(world.heard(), &touched.surface);
        assert!(
            matches!(
                heard.as_slice(),
                [
                    GestureHeard::SwipeBegin { time: 100, .. },
                    GestureHeard::SwipeEnd {
                        time: 101,
                        cancelled: 0,
                        ..
                    },
                    GestureHeard::PinchBegin { time: 102, .. },
                    GestureHeard::PinchEnd {
                        time: 103,
                        cancelled: 1,
                        ..
                    },
                ]
            ),
            "version {version}: {heard:?}"
        );
        world.assert_served();
    }
}

/// Gesture objects count with the seat's objects: the one past the bound
/// ends its client, and its neighbour is still served.
///
/// Verifies: M22.425. Technique: boundary. Oracle: specification --
/// `quota::SEAT_OBJECTS`.
#[test]
fn a_client_making_more_gesture_objects_than_it_may_is_ended() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let touched = touched(&mut world, 3);
    let queue = world.queue();
    // The world's seat, the test's seat and its pointer count.
    let mut made = Vec::new();
    for _ in 0..quota::SEAT_OBJECTS - 3 {
        made.push(
            touched
                .gestures
                .get_hold_gesture(&touched.pointer, &queue, ()),
        );
    }
    world.assert_served();
    let _past = touched
        .gestures
        .get_swipe_gesture(&touched.pointer, &queue, ());
    world.assert_refused("wl_display", 2);
    world.assert_neighbour_served(&mut neighbour);
}
