// SPDX-License-Identifier: Apache-2.0

//! `wl_touch` over a socket pair (roadmap M22.155): the capability coming
//! and going with the touch screen, a touch object refused before the seat
//! ever had one, each point told to the client of the surface it went down
//! on to its up, a frame's end told to every client of the frame, a cancel
//! to every client with points down, and the bound on seat objects.

mod common;

use atomos_wayland::quota;
use atomos_wayland::seat::SEAT_VERSION;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::WEnum;
use wayland_client::protocol::wl_seat::{self, WlSeat};
use wayland_client::protocol::wl_touch::{self, WlTouch};

use common::World;
use common::client::Event;

/// The capabilities each seat heard, in order.
fn capabilities(events: &[Event]) -> Vec<wl_seat::Capability> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::Seat(
                _,
                wl_seat::Event::Capabilities {
                    capabilities: WEnum::Value(capabilities),
                },
            ) => Some(*capabilities),
            _ => None,
        })
        .collect()
}

/// The events of `wl_touch` the client heard, in order.
fn touch_events(events: Vec<Event>) -> Vec<wl_touch::Event> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::Touch(_, event) => Some(event),
            _ => None,
        })
        .collect()
}

/// A touch screen there, a seat bound at `version` with a touch object,
/// and a surface on the server's side; nothing heard yet.
fn touch_seated(world: &mut World, version: u32) -> (WlTouch, ServerSurface) {
    world.server.seat.set_touch(true);
    let seat: WlSeat = world.bind(version);
    let touch = seat.get_touch(&world.queue(), ());
    let surface = world.surface();
    let on_server: ServerSurface = world.on_server(&surface);
    let _ = world.heard();
    (touch, on_server)
}

/// Verifies: M22.155. Technique: state transition (no touch screen, one
/// there, gone again). Oracle: `wl_seat.capabilities` and
/// `wl_seat.get_touch` of wayland 1.26 ("never had the touch capability").
#[test]
fn the_touch_capability_comes_and_goes_with_the_touch_screen() {
    let mut world = World::new();
    let both = wl_seat::Capability::Keyboard | wl_seat::Capability::Pointer;
    let touch = both | wl_seat::Capability::Touch;
    let _before: WlSeat = world.bind(SEAT_VERSION);
    // The world's seats, each told a keyboard and a pointer alone.
    let seats = capabilities(&world.heard());
    assert!(
        !seats.is_empty() && seats.iter().all(|told| *told == both),
        "{seats:?}"
    );
    world.server.seat.set_touch(true);
    // Said once to every seat bound; the same again says nothing.
    world.server.seat.set_touch(true);
    let told = capabilities(&world.heard());
    assert!(
        told.len() >= seats.len() && told.iter().all(|told| *told == touch),
        "{told:?}"
    );
    // A seat bound now is told the touch screen at once.
    let seat: WlSeat = world.bind(SEAT_VERSION);
    let told = capabilities(&world.heard());
    assert!(
        !told.is_empty() && told.iter().all(|told| *told == touch),
        "{told:?}"
    );
    world.server.seat.set_touch(false);
    let told = capabilities(&world.heard());
    assert!(
        told.len() > seats.len() && told.iter().all(|told| *told == both),
        "{told:?}"
    );
    // Gone, the seat had one: a touch object is no error.
    let _touch = seat.get_touch(&world.queue(), ());
    world.assert_served();
}

/// Verifies: M22.155. Technique: state transition of one point (down,
/// motion, up) and its number's reuse. Oracle: `wl_touch` of wayland 1.26
/// (down, motion, up, frame; an id unique among the points down).
#[test]
fn a_point_is_told_down_moved_and_up_with_each_frame_s_end() {
    let mut world = World::new();
    let (_touch, surface) = touch_seated(&mut world, SEAT_VERSION);
    let seat = &world.server.seat;
    let down = seat
        .touch_down(5, 0, &surface, 10.5, 20.25)
        .expect("a client told");
    // A point already down is not down again.
    assert_eq!(seat.touch_down(5, 0, &surface, 1.0, 1.0), None);
    seat.touch_frame();
    assert!(seat.is_touched());
    assert_eq!(seat.touch_surface(0).as_ref(), Some(&surface));
    seat.touch_motion(6, 0, 11.0, 21.0);
    // A point not down moves nothing.
    seat.touch_motion(6, 9, 1.0, 1.0);
    seat.touch_frame();
    let up = seat.touch_up(7, 0).expect("a client told");
    assert!(u32::from(up) > u32::from(down));
    assert_eq!(seat.touch_up(7, 0), None);
    seat.touch_frame();
    // An empty frame tells nobody.
    seat.touch_frame();
    assert!(!seat.is_touched());
    assert_eq!(seat.touch_surface(0), None);
    let heard = touch_events(world.heard());
    assert_eq!(heard.len(), 6, "{heard:?}");
    assert!(matches!(
        &heard[0],
        wl_touch::Event::Down { serial, time: 5, id: 0, x, y, .. }
            if *serial == u32::from(down) && (*x, *y) == (10.5, 20.25)
    ));
    assert!(matches!(heard[1], wl_touch::Event::Frame));
    assert!(matches!(
        heard[2],
        wl_touch::Event::Motion { time: 6, id: 0, x, y } if (x, y) == (11.0, 21.0)
    ));
    assert!(matches!(heard[3], wl_touch::Event::Frame));
    assert!(matches!(
        heard[4],
        wl_touch::Event::Up { serial, time: 7, id: 0 } if serial == u32::from(up)
    ));
    assert!(matches!(heard[5], wl_touch::Event::Frame));
    // Its number is free again.
    assert!(
        world
            .server
            .seat
            .touch_down(8, 0, &surface, 0.0, 0.0)
            .is_some()
    );
    world.assert_served();
}

/// Verifies: M22.155. Technique: equivalence partitioning by client.
/// Oracle: `wl_touch.down` ("the surface touched") and `wl_touch.cancel`
/// ("all touch points currently active on this client's surface").
#[test]
fn each_point_goes_to_its_own_surface_s_client_alone_and_a_cancel_to_each_client_touched() {
    let mut world = World::new();
    let (_touch, ours) = touch_seated(&mut world, SEAT_VERSION);
    let mut seated = world.seated_neighbour();
    let neighbour_touch = seated.seat.get_touch(&seated.neighbour.queue(), ());
    let _ = world.neighbour_heard(&mut seated.neighbour);
    let theirs: ServerSurface = seated.surface_on_server.clone();
    let seat = &world.server.seat;
    assert!(seat.touch_down(1, 0, &ours, 1.0, 1.0).is_some());
    assert!(seat.touch_down(1, 1, &theirs, 2.0, 2.0).is_some());
    // A second point of ours in the same frame: one frame ends both.
    assert!(seat.touch_down(1, 2, &ours, 3.0, 3.0).is_some());
    seat.touch_frame();
    // A point moves for the client it went down on, wherever it moves.
    seat.touch_motion(2, 1, 300.0, 300.0);
    seat.touch_frame();
    let ours_heard = touch_events(world.heard());
    assert!(
        matches!(
            &ours_heard[..],
            [
                wl_touch::Event::Down { id: 0, .. },
                wl_touch::Event::Down { id: 2, .. },
                wl_touch::Event::Frame
            ]
        ),
        "{ours_heard:?}"
    );
    let theirs_heard = touch_events(world.neighbour_heard(&mut seated.neighbour));
    assert!(
        matches!(
            &theirs_heard[..],
            [
                wl_touch::Event::Down { id: 1, .. },
                wl_touch::Event::Frame,
                wl_touch::Event::Motion { id: 1, .. },
                wl_touch::Event::Frame,
            ]
        ),
        "{theirs_heard:?}"
    );
    // Taken from the clients: each told once -- ours, of two points, too
    // --, and neither hears the points' ups.
    let seat = &world.server.seat;
    seat.touch_cancel();
    assert!(!seat.is_touched());
    assert_eq!(seat.touch_up(3, 0), None);
    seat.touch_frame();
    assert!(matches!(
        &touch_events(world.heard())[..],
        [wl_touch::Event::Cancel]
    ));
    assert!(matches!(
        &touch_events(world.neighbour_heard(&mut seated.neighbour))[..],
        [wl_touch::Event::Cancel]
    ));
    let _ = neighbour_touch;
    world.assert_served();
}

/// Verifies: M22.155. Technique: error guessing (a surface gone under a
/// point, a touch released, the client's bound). Oracle: the crate's
/// quota (`SEAT_OBJECTS`) and `wl_touch.release`.
#[test]
fn a_point_on_a_surface_gone_tells_nobody_and_touches_count_to_the_bound() {
    let mut world = World::new();
    let (touch, surface) = touch_seated(&mut world, SEAT_VERSION);
    let client_surface = world.surface();
    let gone: ServerSurface = world.on_server(&client_surface);
    client_surface.destroy();
    world.pump();
    let seat = &world.server.seat;
    assert_eq!(seat.touch_down(1, 0, &gone, 0.0, 0.0), None);
    assert!(!seat.is_touched());
    // A released touch hears nothing more.
    touch.release();
    world.pump();
    let seat = &world.server.seat;
    assert!(seat.touch_down(2, 1, &surface, 0.0, 0.0).is_some());
    seat.touch_frame();
    assert!(touch_events(world.heard()).is_empty());
    // A point of the surface that went before its up: the up tells nobody.
    let doomed = world.surface();
    let doomed_on_server: ServerSurface = world.on_server(&doomed);
    let seat = &world.server.seat;
    assert!(seat.touch_down(3, 2, &doomed_on_server, 0.0, 0.0).is_some());
    doomed.destroy();
    world.pump();
    let seat = &world.server.seat;
    seat.touch_motion(4, 2, 1.0, 1.0);
    assert_eq!(seat.touch_up(5, 2), None);
    world.assert_served();
    // Touches count with the seat's other objects.
    let mut world = World::new();
    world.server.seat.set_touch(true);
    let seat: WlSeat = world.bind(SEAT_VERSION);
    for _ in 0..quota::SEAT_OBJECTS - 2 {
        let _touch = seat.get_touch(&world.queue(), ());
    }
    world.assert_served();
    let _touch = seat.get_touch(&world.queue(), ());
    world.assert_refused("wl_display", 2);
}
