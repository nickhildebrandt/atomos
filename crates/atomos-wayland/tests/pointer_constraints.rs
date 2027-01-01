// SPDX-License-Identifier: Apache-2.0

//! pointer-constraints and relative-pointer over a socket pair: a lock and a
//! confinement held only for the surface with the pointer's focus whose
//! window has the keyboard's, and only with the pointer in their region;
//! ended when either focus leaves, spent where oneshot and held again where
//! persistent; a second constraint of a surface refused; a region and a
//! cursor's hint applied by the commit; the pointer not moved and nobody
//! told of a motion while a lock holds; a motion held to a confinement's
//! region; and a device's motion told to the client under the pointer
//! alone, each version's bound on a client's objects kept.

mod common;

use std::sync::Arc;

use atomos_wayland::quota;
use atomos_wayland::seat::{
    Hold, POINTER_CONSTRAINTS_VERSION, PointerConstraintsState, RELATIVE_POINTER_VERSION,
    RelativeMotion, RelativePointerState,
};
use atomos_wayland_harness::Harness;
use atomos_wayland_protocols::pointer_constraints::client::zwp_confined_pointer_v1::{
    self, ZwpConfinedPointerV1,
};
use atomos_wayland_protocols::pointer_constraints::client::zwp_locked_pointer_v1::{
    self, ZwpLockedPointerV1,
};
use atomos_wayland_protocols::pointer_constraints::client::zwp_pointer_constraints_v1::{
    Lifetime, ZwpPointerConstraintsV1,
};
use atomos_wayland_protocols::relative_pointer::client::zwp_relative_pointer_manager_v1::ZwpRelativePointerManagerV1;
use atomos_wayland_protocols::relative_pointer::client::zwp_relative_pointer_v1::{
    self, ZwpRelativePointerV1,
};
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::Proxy as _;
use wayland_client::backend::ObjectId;
use wayland_client::backend::protocol::{Argument, Message};
use wayland_client::protocol::wl_pointer::{self, WlPointer};
use wayland_client::protocol::wl_region::WlRegion;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_surface::WlSurface;

use common::World;
use common::client::{Event, Inert};

/// What a client heard of its constraints, its relative pointers and its
/// pointer's motion, in order.
#[derive(Debug, Clone, PartialEq)]
enum ConstraintEvent {
    Locked,
    Unlocked,
    Confined,
    Unconfined,
    Relative {
        high: u32,
        low: u32,
        dx: f64,
        dy: f64,
        dx_unaccelerated: f64,
        dy_unaccelerated: f64,
    },
    Motion {
        x: f64,
        y: f64,
    },
    Frame,
}

/// The events of `events` the tests read.
fn constraint_events(events: Vec<Event>) -> Vec<ConstraintEvent> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::Locked(_, zwp_locked_pointer_v1::Event::Locked) => Some(ConstraintEvent::Locked),
            Event::Locked(_, zwp_locked_pointer_v1::Event::Unlocked) => {
                Some(ConstraintEvent::Unlocked)
            }
            Event::Confined(_, zwp_confined_pointer_v1::Event::Confined) => {
                Some(ConstraintEvent::Confined)
            }
            Event::Confined(_, zwp_confined_pointer_v1::Event::Unconfined) => {
                Some(ConstraintEvent::Unconfined)
            }
            Event::Relative(
                _,
                zwp_relative_pointer_v1::Event::RelativeMotion {
                    utime_hi,
                    utime_lo,
                    dx,
                    dy,
                    dx_unaccel,
                    dy_unaccel,
                },
            ) => Some(ConstraintEvent::Relative {
                high: utime_hi,
                low: utime_lo,
                dx,
                dy,
                dx_unaccelerated: dx_unaccel,
                dy_unaccelerated: dy_unaccel,
            }),
            Event::Pointer(
                _,
                wl_pointer::Event::Motion {
                    surface_x,
                    surface_y,
                    ..
                },
            ) => Some(ConstraintEvent::Motion {
                x: surface_x,
                y: surface_y,
            }),
            Event::Pointer(_, wl_pointer::Event::Frame) => Some(ConstraintEvent::Frame),
            _ => None,
        })
        .collect()
}

/// A client with a pointer of a seat at its newest version -- which tells
/// frames --, the constraints' global, and a surface of 100 by 100 pixels
/// shown.
struct Placed {
    constraints: ZwpPointerConstraintsV1,
    pointer: WlPointer,
    surface: WlSurface,
    on_server: ServerSurface,
}

/// The world's client given a pointer, the constraints' global and a
/// surface 100 pixels square; the surface given neither focus yet, and what
/// that said taken.
fn placed(world: &mut World<Harness>) -> Placed {
    let seat: WlSeat = world.bind(9);
    let pointer = seat.get_pointer(&world.queue(), ());
    let constraints: ZwpPointerConstraintsV1 = world.bind(POINTER_CONSTRAINTS_VERSION);
    let surface = world.surface();
    let buffer = world.buffer(100, 100);
    surface.attach(Some(&buffer), 0, 0);
    surface.commit();
    world.pump();
    let on_server: ServerSurface = world.on_server(&surface);
    let _ = world.heard();
    Placed {
        constraints,
        pointer,
        surface,
        on_server,
    }
}

/// Both foci given to `placed`'s surface, the pointer's first and at `at`
/// of it, as a compositor gives them to a window clicked.
fn focused(world: &mut World<Harness>, placed: &Placed, at: (f64, f64)) {
    world
        .server
        .seat
        .set_pointer_focus(Some((&placed.on_server, at.0, at.1)), 1);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&placed.on_server));
    world.pump();
}

/// What the client was told of its constraints since it was last asked,
/// taken: its pointer's events left out.
fn constraints_told(world: &mut World<Harness>) -> Vec<ConstraintEvent> {
    constraint_events(world.heard())
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                ConstraintEvent::Locked
                    | ConstraintEvent::Unlocked
                    | ConstraintEvent::Confined
                    | ConstraintEvent::Unconfined
            )
        })
        .collect()
}

/// A lock of `placed`'s surface asked for, of `lifetime`, with `region`.
fn lock(
    world: &mut World<Harness>,
    placed: &Placed,
    region: Option<&WlRegion>,
    lifetime: Lifetime,
) -> ZwpLockedPointerV1 {
    let locked = placed.constraints.lock_pointer(
        &placed.surface,
        &placed.pointer,
        region,
        lifetime,
        &world.queue(),
        (),
    );
    world.pump();
    locked
}

/// A confinement of `placed`'s surface asked for, of `lifetime`, with
/// `region`.
fn confine(
    world: &mut World<Harness>,
    placed: &Placed,
    region: Option<&WlRegion>,
    lifetime: Lifetime,
) -> ZwpConfinedPointerV1 {
    let confined = placed.constraints.confine_pointer(
        &placed.surface,
        &placed.pointer,
        region,
        lifetime,
        &world.queue(),
        (),
    );
    world.pump();
    confined
}

/// A region of the one rectangle at `x`, `y`, `width` by `height`.
fn region_of_one(world: &mut World<Harness>, x: i32, y: i32, width: i32, height: i32) -> WlRegion {
    let region = world.region();
    region.add(x, y, width, height);
    world.pump();
    region
}

/// Verifies: M22.373. Technique: boundary. Oracle: specification --
/// pointer-constraints-unstable-v1 and relative-pointer-unstable-v1, each
/// of version 1 alone.
#[test]
fn both_globals_are_served_at_version_one() {
    let mut world = World::new();
    let display = atomos_wayland_server::Display::<Harness>::new(atomos_wayland::quota::IDS)
        .expect("a display");
    let constraints =
        PointerConstraintsState::new::<Harness>(&display.handle(), &world.server.seat);
    let relative = RelativePointerState::new::<Harness>(&display.handle(), &world.server.seat);
    for (global, name, version) in [
        (
            constraints.global(),
            "zwp_pointer_constraints_v1",
            POINTER_CONSTRAINTS_VERSION,
        ),
        (
            relative.global(),
            "zwp_relative_pointer_manager_v1",
            RELATIVE_POINTER_VERSION,
        ),
    ] {
        let info = display
            .handle()
            .backend_handle()
            .global_info(&global)
            .expect("the global");
        assert_eq!((info.interface.name, info.version), (name, version));
        assert_eq!(version, 1);
    }
    world.assert_served();
}

/// A lock asked for by the window with both foci, the pointer in its
/// surface: it holds at once, its client told `locked`; a motion then moves
/// the pointer not at all and is told to nobody.
///
/// Verifies: M22.373. Technique: state-transition. Oracle: specification --
/// `zwp_pointer_constraints_v1.lock_pointer`, "while a pointer is locked, the
/// `wl_pointer` objects ... will not emit any `wl_pointer.motion` events".
#[test]
fn a_lock_of_the_focused_window_holds_and_the_pointer_stays() {
    let mut world = World::new();
    let placed = placed(&mut world);
    focused(&mut world, &placed, (40.0, 40.0));
    let _ = world.heard();
    let _locked = lock(&mut world, &placed, None, Lifetime::Oneshot);
    assert_eq!(constraint_events(world.heard()), [ConstraintEvent::Locked]);
    assert_eq!(world.server.seat.pointer_hold(), Hold::Locked);
    // No confinement holds: a motion is not cut short, and none is made.
    // A device's motion is told to nobody where the client has no relative
    // pointer: not even a frame.
    assert_eq!(world.server.seat.confined_motion(3.0, 4.0), (3.0, 4.0));
    world.server.seat.relative_motion(RelativeMotion::default());
    world.server.seat.pointer_motion(5, 60.0, 60.0);
    world.server.seat.relative_motion_end();
    world.pump();
    assert_eq!(
        constraint_events(world.heard()),
        Vec::<ConstraintEvent>::new(),
        "a motion while locked"
    );
    world.assert_served();
}

/// The two-client breaker: a lock asked for by a client in the background
/// -- the pointer over its surface, the keyboard on another client's
/// window -- never holds, whatever the pointer does there; it holds once its
/// window is given the keyboard.
///
/// Verifies: M22.373. Technique: breaker. Oracle: Mutter's
/// `should_constraint_be_enabled` -- the window must appear focused.
#[test]
fn a_background_client_never_locks_the_pointer() {
    let mut world = World::new();
    let placed = placed(&mut world);
    let mut seated = world.seated_neighbour();
    world
        .server
        .seat
        .set_keyboard_focus(Some(&seated.surface_on_server));
    world
        .server
        .seat
        .set_pointer_focus(Some((&placed.on_server, 10.0, 10.0)), 1);
    let _locked = lock(&mut world, &placed, None, Lifetime::Persistent);
    for step in 0..4 {
        world
            .server
            .seat
            .pointer_motion(step, 10.0 + f64::from(step), 10.0);
    }
    assert_eq!(world.server.seat.pointer_hold(), Hold::Free);
    assert_eq!(world.server.seat.confined_motion(-3.0, 4.0), (-3.0, 4.0));
    world.pump();
    let background = constraint_events(world.heard());
    assert!(
        !background.contains(&ConstraintEvent::Locked),
        "a background client locked the pointer: {background:?}"
    );
    let _ = world.neighbour_heard(&mut seated.neighbour);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&placed.on_server));
    world.pump();
    assert_eq!(constraint_events(world.heard()), [ConstraintEvent::Locked]);
    world.assert_served();
}

/// A lock ends with either focus: the keyboard to another window, the
/// pointer to another surface. A oneshot lock is spent then -- the focus
/// given back locks nothing, and a new lock of the surface is no second
/// one --, a persistent one holds again.
///
/// Verifies: M22.373. Technique: state-transition. Oracle: specification
/// -- `zwp_pointer_constraints_v1.lifetime` and
/// `zwp_locked_pointer_v1.unlocked`.
#[test]
fn a_lock_ends_with_the_focus_spent_where_oneshot_and_again_where_persistent() {
    let mut world = World::new();
    let placed = placed(&mut world);
    let other = world.surface();
    let other_on_server: ServerSurface = world.on_server(&other);
    focused(&mut world, &placed, (40.0, 40.0));
    let oneshot = lock(&mut world, &placed, None, Lifetime::Oneshot);
    world.server.seat.set_keyboard_focus(Some(&other_on_server));
    assert_eq!(
        constraints_told(&mut world),
        [ConstraintEvent::Locked, ConstraintEvent::Unlocked]
    );
    focused(&mut world, &placed, (40.0, 40.0));
    assert_eq!(
        constraints_told(&mut world),
        Vec::<ConstraintEvent>::new(),
        "a spent lock held again"
    );
    // The surface is free for another while the spent lock's object still
    // lives: a persistent lock, which the pointer's focus leaving ends and
    // its coming back holds again. The spent lock's region, set and
    // committed, is not the new one's.
    let _persistent = lock(&mut world, &placed, None, Lifetime::Persistent);
    let corner = region_of_one(&mut world, 90, 90, 10, 10);
    oneshot.set_region(Some(&corner));
    placed.surface.commit();
    world
        .server
        .seat
        .set_pointer_focus(Some((&other_on_server, 1.0, 1.0)), 2);
    world.pump();
    focused(&mut world, &placed, (40.0, 40.0));
    assert_eq!(
        constraints_told(&mut world),
        [
            ConstraintEvent::Locked,
            ConstraintEvent::Unlocked,
            ConstraintEvent::Locked
        ]
    );
    oneshot.destroy();
    world.pump();
    assert_eq!(world.server.seat.pointer_hold(), Hold::Locked);
    world.assert_served();
}

/// A second constraint of one surface, of either kind, ends its client with
/// `already_constrained`, while a constraint asked for holds or waits.
///
/// Verifies: M22.373. Technique: error guessing. Oracle: specification --
/// `zwp_pointer_constraints_v1.error.already_constrained`.
#[test]
fn a_second_constraint_of_a_surface_is_refused() {
    let mut world = World::new();
    let placed = placed(&mut world);
    let _locked = lock(&mut world, &placed, None, Lifetime::Persistent);
    let _confined = confine(&mut world, &placed, None, Lifetime::Persistent);
    world.assert_refused("zwp_pointer_constraints_v1", 1);
}

/// A lifetime that is none of the protocol's ends the client with
/// `wl_display.invalid_method`, the interface naming no error for it.
///
/// Verifies: M22.373. Technique: error guessing. Oracle: specification --
/// `zwp_pointer_constraints_v1.lifetime`, whose values are 1 and 2.
#[test]
fn a_lifetime_of_no_value_ends_its_client() {
    let mut world = World::new();
    let placed = placed(&mut world);
    world
        .connection
        .backend()
        .send_request(
            Message {
                sender_id: placed.constraints.id(),
                // lock_pointer
                opcode: 1,
                args: [
                    Argument::NewId(ObjectId::null()),
                    Argument::Object(placed.surface.id()),
                    Argument::Object(placed.pointer.id()),
                    Argument::Object(ObjectId::null()),
                    Argument::Uint(3),
                ]
                .into_iter()
                .collect(),
            },
            Some(Arc::new(Inert)),
            Some((ZwpLockedPointerV1::interface(), POINTER_CONSTRAINTS_VERSION)),
        )
        .expect("the request sent");
    world.assert_refused("wl_display", 1);
}

/// A constraint's region is the `wl_region` it is asked with, as that
/// stands: as many rectangles as a region may hold,
/// `quota::REGION_RECTANGLES`, each of them the constraint's -- the last
/// one's pixel holds the lock --, and not one more, the client ending at
/// the region's next rectangle with `wl_display.no_memory`.
///
/// Verifies: M22.373, R22.33. Technique: boundary. Oracle: specification
/// -- R22.33's bound of a region, `quota::REGION_RECTANGLES`.
#[test]
fn a_constraint_s_region_holds_as_many_rectangles_as_a_region_may_and_no_more() {
    let mut world = World::new();
    let placed = placed(&mut world);
    let region = world.region();
    let bound = i32::try_from(quota::REGION_RECTANGLES).expect("a bound");
    // A square of 32 by 32 pixels, a rectangle each, the last at 31, 31.
    for cell in 0..bound {
        region.add(cell % 32, cell / 32, 1, 1);
    }
    let _locked = lock(&mut world, &placed, Some(&region), Lifetime::Persistent);
    world.assert_served();
    // Outside the square, in the surface: the region, not the surface,
    // keeps the lock from holding.
    focused(&mut world, &placed, (40.5, 40.5));
    assert_eq!(world.server.seat.pointer_hold(), Hold::Free);
    assert_eq!(constraints_told(&mut world), Vec::new());
    // Into the last rectangle's pixel: held.
    world.server.seat.pointer_motion(2, 31.5, 31.5);
    world.pump();
    assert_eq!(world.server.seat.pointer_hold(), Hold::Locked);
    assert_eq!(constraints_told(&mut world), [ConstraintEvent::Locked]);
    region.add(0, 0, 1, 1);
    world.assert_refused("wl_display", 2);
}

/// A lock with a region holds only once the pointer is in it; the region is
/// the asked one at once, and a region set later waits for the surface's
/// commit.
///
/// Verifies: M22.373. Technique: boundary. Oracle: specification --
/// `lock_pointer`'s region, `set_region` "double-buffered state, see
/// `wl_surface.commit`".
#[test]
fn a_lock_holds_once_the_pointer_is_in_its_region_as_committed() {
    let mut world = World::new();
    let placed = placed(&mut world);
    focused(&mut world, &placed, (5.0, 5.0));
    let right_half = region_of_one(&mut world, 50, 0, 50, 100);
    let locked = lock(&mut world, &placed, Some(&right_half), Lifetime::Persistent);
    assert_eq!(
        constraints_told(&mut world),
        Vec::<ConstraintEvent>::new(),
        "held outside its region"
    );
    // Into the region, by the region's left edge: held.
    world.server.seat.pointer_motion(2, 50.0, 5.0);
    world.pump();
    assert_eq!(
        constraint_events(world.heard()),
        [
            ConstraintEvent::Motion { x: 50.0, y: 5.0 },
            ConstraintEvent::Frame,
            ConstraintEvent::Locked
        ]
    );
    // The focus taken and given back outside a region set and not yet
    // committed: the region asked with still holds, so it does not lock.
    let left_half = region_of_one(&mut world, 0, 0, 50, 100);
    locked.set_region(Some(&left_half));
    world.server.seat.set_keyboard_focus(None);
    focused(&mut world, &placed, (10.0, 10.0));
    assert_eq!(
        constraints_told(&mut world),
        [ConstraintEvent::Unlocked],
        "a region applied before its commit"
    );
    placed.surface.commit();
    world.pump();
    assert_eq!(world.server.seat.pointer_hold(), Hold::Locked);
    world.assert_served();
}

/// A confinement holds as a lock does, and a motion it holds goes as far as
/// its region lets it; a region committed that no longer holds the pointer
/// unconfines it, and a persistent one holds again once the pointer is in
/// its region.
///
/// Verifies: M22.373. Technique: state-transition. Oracle: specification
/// -- `zwp_confined_pointer_v1.set_region`, "the compositor may also, instead
/// of using the new region, unconfine the pointer".
#[test]
fn a_confinement_holds_the_pointer_in_its_region_and_ends_where_a_region_leaves_it_out() {
    let mut world = World::new();
    let placed = placed(&mut world);
    focused(&mut world, &placed, (20.0, 20.0));
    let square = region_of_one(&mut world, 10, 10, 30, 30);
    let confined = confine(&mut world, &placed, Some(&square), Lifetime::Persistent);
    assert_eq!(constraints_told(&mut world), [ConstraintEvent::Confined]);
    assert_eq!(world.server.seat.pointer_hold(), Hold::Confined);
    // Out of the square to the right: stopped one 256th short of its edge.
    assert_eq!(
        world.server.seat.confined_motion(60.0, 0.0),
        (20.0 - 1.0 / 256.0, 0.0)
    );
    // A region committed beside the pointer: unconfined at the next
    // question, and confined again once the pointer is in it.
    let beside = region_of_one(&mut world, 60, 60, 20, 20);
    confined.set_region(Some(&beside));
    placed.surface.commit();
    world.pump();
    assert_eq!(world.server.seat.pointer_hold(), Hold::Free);
    world.server.seat.pointer_motion(3, 70.0, 70.0);
    assert_eq!(
        constraints_told(&mut world),
        [ConstraintEvent::Unconfined, ConstraintEvent::Confined]
    );
    world.assert_served();
}

/// A lock let go of by its client while it holds puts the pointer where the
/// client said its cursor is, once a commit applied the hint, and only
/// where the hint is in the surface; a lock that never held puts it
/// nowhere.
///
/// Verifies: M22.373. Technique: decision table. Oracle: specification --
/// `set_cursor_position_hint`, double-buffered; Mutter's
/// `locked_pointer_destroy`.
#[test]
fn a_lock_let_go_of_puts_the_pointer_at_its_committed_hint() {
    let mut world = World::new();
    let placed = placed(&mut world);
    focused(&mut world, &placed, (40.0, 40.0));
    let locked = lock(&mut world, &placed, None, Lifetime::Persistent);
    locked.set_cursor_position_hint(25.5, 30.25);
    locked.destroy();
    world.pump();
    assert_eq!(
        world.server.unlocked_at,
        Vec::new(),
        "a hint never committed"
    );
    let locked = lock(&mut world, &placed, None, Lifetime::Persistent);
    locked.set_cursor_position_hint(25.5, 30.25);
    placed.surface.commit();
    locked.destroy();
    world.pump();
    assert_eq!(
        world.server.unlocked_at,
        [(placed.on_server.clone(), (25.5, 30.25))]
    );
    // A hint outside the surface, and a lock that never held: nowhere.
    let locked = lock(&mut world, &placed, None, Lifetime::Persistent);
    locked.set_cursor_position_hint(250.0, 30.0);
    placed.surface.commit();
    locked.destroy();
    world.server.seat.set_keyboard_focus(None);
    let waiting = lock(&mut world, &placed, None, Lifetime::Persistent);
    waiting.set_cursor_position_hint(5.0, 5.0);
    placed.surface.commit();
    waiting.destroy();
    world.pump();
    assert_eq!(world.server.unlocked_at.len(), 1);
    world.assert_served();
}

/// The surface of a lock that holds destroyed: the lock ends at the next
/// question, its client told `unlocked`, and the pointer is free.
///
/// Verifies: M22.373. Technique: error guessing. Oracle: specification --
/// `zwp_locked_pointer_v1`, "if the surface the lock was requested on is
/// destroyed ... the object is now defunct".
#[test]
fn a_lock_ends_with_its_surface() {
    let mut world = World::new();
    let placed = placed(&mut world);
    focused(&mut world, &placed, (40.0, 40.0));
    let locked = lock(&mut world, &placed, None, Lifetime::Persistent);
    placed.surface.destroy();
    world.pump();
    assert_eq!(world.server.seat.pointer_hold(), Hold::Free);
    assert_eq!(
        constraints_told(&mut world),
        [ConstraintEvent::Locked, ConstraintEvent::Unlocked]
    );
    // Its object, defunct, takes requests and changes nothing.
    locked.set_cursor_position_hint(1.0, 1.0);
    locked.destroy();
    world.pump();
    assert_eq!(world.server.unlocked_at, Vec::new());
    world.assert_served();
}

/// A lock let go of in the same breath as its surface -- both destroyed
/// before the seat was asked anything, as a client that ends lets go of
/// its objects -- puts the pointer nowhere: a surface gone has no
/// effective region for its committed hint to be in.
///
/// Verifies: M22.373. Technique: error guessing. Oracle: specification --
/// `zwp_locked_pointer_v1.set_cursor_position_hint`, a hint "within the
/// surface", which a surface gone no longer has.
#[test]
fn a_lock_let_go_of_with_its_surface_puts_the_pointer_nowhere() {
    let mut world = World::new();
    let placed = placed(&mut world);
    focused(&mut world, &placed, (40.0, 40.0));
    let locked = lock(&mut world, &placed, None, Lifetime::Persistent);
    locked.set_cursor_position_hint(10.0, 20.0);
    placed.surface.commit();
    world.pump();
    assert_eq!(constraints_told(&mut world), [ConstraintEvent::Locked]);
    placed.surface.destroy();
    locked.destroy();
    world.pump();
    assert_eq!(world.server.unlocked_at, Vec::new());
    world.assert_served();
}

/// A device's motion is told to every relative pointer of the client with
/// the pointer's focus -- its time in two halves, its motion accelerated
/// and not -- in the frame of the pointer's motion of the same event, after
/// it, or followed by a frame of its own where the pointer did not move;
/// whichever client has the keyboard's (the coordinator's ruling of
/// 2026-12-29: relative motion follows the pointer's focus, as the
/// protocol says); and to no other client.
///
/// Verifies: M22.373. Technique: partition. Oracle: specification --
/// `zwp_relative_pointer_v1.relative_motion`; Mutter's
/// `meta_wayland_pointer_send_motion` for the order.
#[test]
fn a_device_s_motion_is_told_to_the_client_under_the_pointer_alone() {
    let mut world = World::new();
    let placed = placed(&mut world);
    let manager: ZwpRelativePointerManagerV1 = world.bind(RELATIVE_POINTER_VERSION);
    let _relative = manager.get_relative_pointer(&placed.pointer, &world.queue(), ());
    let mut seated = world.seated_neighbour();
    let theirs: ZwpRelativePointerManagerV1 =
        world.neighbour_bind(&mut seated, RELATIVE_POINTER_VERSION);
    let _their_relative =
        theirs.get_relative_pointer(&seated.pointer, &seated.neighbour.queue(), ());
    let _ = world.neighbour_heard(&mut seated.neighbour);
    focused(&mut world, &placed, (40.0, 40.0));
    let _ = world.heard();
    world.server.seat.relative_motion(RelativeMotion {
        time_us: (7 << 32) | 9,
        dx: 1.5,
        dy: -2.0,
        dx_unaccelerated: 0.75,
        dy_unaccelerated: -1.0,
    });
    world.server.seat.relative_motion_end();
    world.pump();
    assert_eq!(
        constraint_events(world.heard()),
        [
            ConstraintEvent::Relative {
                high: 7,
                low: 9,
                dx: 1.5,
                dy: -2.0,
                dx_unaccelerated: 0.75,
                dy_unaccelerated: -1.0,
            },
            ConstraintEvent::Frame,
        ]
    );
    assert_eq!(
        constraint_events(world.neighbour_heard(&mut seated.neighbour)),
        Vec::<ConstraintEvent>::new()
    );
    // With the pointer's motion of the same event: in its frame, after it.
    world.server.seat.relative_motion(RelativeMotion::default());
    world.server.seat.pointer_motion(4, 41.0, 40.0);
    world.server.seat.relative_motion_end();
    assert_eq!(
        constraint_events(world.heard()),
        [
            ConstraintEvent::Motion { x: 41.0, y: 40.0 },
            ConstraintEvent::Relative {
                high: 0,
                low: 0,
                dx: 0.0,
                dy: 0.0,
                dx_unaccelerated: 0.0,
                dy_unaccelerated: 0.0,
            },
            ConstraintEvent::Frame,
        ]
    );
    // The keyboard's focus elsewhere: the pointer's client still hears it,
    // as the protocol and Mutter have it; the keyboard's does not.
    world
        .server
        .seat
        .set_keyboard_focus(Some(&seated.surface_on_server));
    world.pump();
    let _ = world.heard();
    let _ = world.neighbour_heard(&mut seated.neighbour);
    world.server.seat.relative_motion(RelativeMotion::default());
    world.server.seat.relative_motion_end();
    world.pump();
    assert_eq!(
        constraint_events(world.heard()),
        [
            ConstraintEvent::Relative {
                high: 0,
                low: 0,
                dx: 0.0,
                dy: 0.0,
                dx_unaccelerated: 0.0,
                dy_unaccelerated: 0.0,
            },
            ConstraintEvent::Frame,
        ]
    );
    assert_eq!(
        constraint_events(world.neighbour_heard(&mut seated.neighbour)),
        Vec::<ConstraintEvent>::new()
    );
    // With no focus, nobody hears it.
    world.server.seat.set_pointer_focus(None, 3);
    world.server.seat.relative_motion(RelativeMotion::default());
    world.server.seat.relative_motion_end();
    world.pump();
    assert!(
        !constraint_events(world.heard())
            .iter()
            .any(|event| matches!(event, ConstraintEvent::Relative { .. })),
        "a motion told with no focus"
    );
    world.assert_served();
}

/// A client's relative pointers count with its seat's objects: one past
/// the bound ends it with `wl_display.no_memory`, and its neighbour is
/// still served.
///
/// Verifies: M22.373. Technique: boundary. Oracle: `quota::SEAT_OBJECTS`.
#[test]
fn relative_pointers_past_the_bound_end_their_client() {
    let mut world = World::new();
    let mut neighbour = world.neighbour();
    let placed = placed(&mut world);
    let manager: ZwpRelativePointerManagerV1 = world.bind(RELATIVE_POINTER_VERSION);
    let queue = world.queue();
    // The world's seat, the placed seat and its pointer count.
    let _relatives: Vec<ZwpRelativePointerV1> = (0..quota::SEAT_OBJECTS - 3)
        .map(|_| manager.get_relative_pointer(&placed.pointer, &queue, ()))
        .collect();
    world.assert_served();
    let _past = manager.get_relative_pointer(&placed.pointer, &queue, ());
    world.assert_refused("wl_display", 2);
    world.assert_neighbour_served(&mut neighbour);
}

/// A lock or a confinement holds only where the surface shows: a surface
/// without a buffer has no size, and a pointer outside the surface's input
/// region is in no effective region.
///
/// Verifies: M22.373. Technique: partition. Oracle: specification --
/// `lock_pointer`, "the effective region ... the intersection of the
/// constraint region and the input region of the surface".
#[test]
fn a_constraint_holds_only_where_the_surface_takes_input() {
    let mut world = World::new();
    let placed = placed(&mut world);
    let bare = world.surface();
    let bare_on_server: ServerSurface = world.on_server(&bare);
    world.server.seat.set_keyboard_focus(Some(&bare_on_server));
    world
        .server
        .seat
        .set_pointer_focus(Some((&bare_on_server, 0.0, 0.0)), 1);
    let _bare_lock = placed.constraints.lock_pointer(
        &bare,
        &placed.pointer,
        None,
        Lifetime::Persistent,
        &world.queue(),
        (),
    );
    world.pump();
    assert_eq!(world.server.seat.pointer_hold(), Hold::Free, "no size");
    // The window's input region its left half: a pointer on its right half
    // is in no effective region.
    let left = region_of_one(&mut world, 0, 0, 50, 100);
    placed.surface.set_input_region(Some(&left));
    placed.surface.commit();
    focused(&mut world, &placed, (75.0, 40.0));
    let _confined = confine(&mut world, &placed, None, Lifetime::Persistent);
    assert_eq!(
        world.server.seat.pointer_hold(),
        Hold::Free,
        "outside input"
    );
    world.server.seat.pointer_motion(2, 25.0, 40.0);
    assert_eq!(world.server.seat.pointer_hold(), Hold::Confined);
    assert_eq!(constraints_told(&mut world), [ConstraintEvent::Confined]);
    world.assert_served();
}

/// A subsurface's lock holds while the window it is part of has the
/// keyboard's focus: the keyboard is the window's, the pointer the
/// subsurface's.
///
/// Verifies: M22.373. Technique: state-transition. Oracle: Mutter's
/// `should_constraint_be_enabled`, which asks of the surface's window.
#[test]
fn a_subsurface_s_lock_holds_with_its_window_s_keyboard() {
    let mut world = World::new();
    let placed = placed(&mut world);
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &placed.surface);
    let buffer = world.buffer(20, 20);
    child.attach(Some(&buffer), 0, 0);
    child.commit();
    placed.surface.commit();
    world.pump();
    let child_on_server: ServerSurface = world.on_server(&child);
    world
        .server
        .seat
        .set_keyboard_focus(Some(&placed.on_server));
    world
        .server
        .seat
        .set_pointer_focus(Some((&child_on_server, 5.0, 5.0)), 1);
    let _locked = placed.constraints.lock_pointer(
        &child,
        &placed.pointer,
        None,
        Lifetime::Persistent,
        &world.queue(),
        (),
    );
    world.pump();
    assert_eq!(world.server.seat.pointer_hold(), Hold::Locked);
    assert_eq!(constraints_told(&mut world), [ConstraintEvent::Locked]);
    world.assert_served();
}

/// Each object let go of: a confinement destroyed leaves its surface free
/// for a lock, which holds; the constraints' global and the relative
/// pointers' destroyed leave what they made, and a relative pointer
/// destroyed is told nothing more.
///
/// Verifies: M22.373. Technique: state-transition. Oracle: specification
/// -- the destroy requests of the four interfaces.
#[test]
fn objects_let_go_of_leave_what_they_made() {
    let mut world = World::new();
    let placed = placed(&mut world);
    let manager: ZwpRelativePointerManagerV1 = world.bind(RELATIVE_POINTER_VERSION);
    let kept = manager.get_relative_pointer(&placed.pointer, &world.queue(), ());
    let gone = manager.get_relative_pointer(&placed.pointer, &world.queue(), ());
    manager.destroy();
    gone.destroy();
    focused(&mut world, &placed, (40.0, 40.0));
    let confined = confine(&mut world, &placed, None, Lifetime::Persistent);
    confined.destroy();
    let _locked = lock(&mut world, &placed, None, Lifetime::Persistent);
    placed.constraints.destroy();
    world.pump();
    assert_eq!(world.server.seat.pointer_hold(), Hold::Locked);
    assert_eq!(
        constraints_told(&mut world),
        [ConstraintEvent::Confined, ConstraintEvent::Locked],
        "a confinement destroyed is told nothing"
    );
    world.server.seat.relative_motion(RelativeMotion::default());
    world.server.seat.relative_motion_end();
    world.pump();
    let told: Vec<_> = world
        .heard()
        .into_iter()
        .filter_map(|event| match event {
            Event::Relative(id, _) => Some(id),
            _ => None,
        })
        .collect();
    assert_eq!(told, [kept.id()]);
    world.assert_served();
}
