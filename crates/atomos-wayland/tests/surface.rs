// SPDX-License-Identifier: Apache-2.0

//! `wl_compositor`, `wl_surface` and `wl_region` over the wire: what each
//! request leaves in a surface's state, what a commit applies, and each
//! protocol error and bound a client meets.

mod common;

use atomos_wayland::compositor::{
    self, Attached, BufferAssignment, Damage, Operation, Region, Role, RoleTaken, SurfaceState,
};
use atomos_wayland::geometry::{Buffer, Logical, Point, Rectangle, Size, Transform};
use atomos_wayland::quota;
use atomos_wayland_protocols::wayland::server::wl_buffer::WlBuffer;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface;
use wayland_client::Proxy;
use wayland_client::backend::protocol::Argument;
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_output;
use wayland_server::Resource;
use wayland_server::backend::ObjectId;

use common::World;
use common::client::Event;

/// `wl_surface.set_buffer_transform`'s opcode.
const SET_BUFFER_TRANSFORM: u16 = 7;

/// `wl_surface.error.invalid_scale`, `invalid_transform` and
/// `invalid_offset`, as wayland.xml numbers them.
const INVALID_SCALE: u32 = 0;
const INVALID_TRANSFORM: u32 = 1;
const INVALID_OFFSET: u32 = 3;

/// `wl_surface.error.no_buffer`.
const NO_BUFFER: u32 = 5;

/// `wl_display.error.no_memory`.
const NO_MEMORY: u32 = 2;

fn rectangle<Kind>(x: i32, y: i32, width: i32, height: i32) -> Rectangle<Kind> {
    Rectangle::new(Point::new(x, y), Size::new(width, height))
}

/// The current state of the server's side of `surface`.
fn current(
    world: &World,
    surface: &wayland_client::protocol::wl_surface::WlSurface,
) -> SurfaceState {
    let surface: WlSurface = world.on_server(surface);
    compositor::with_state(&surface, |state| state.clone()).expect("a surface of the crate's")
}

#[test]
fn a_new_surface_is_announced_alive_and_without_a_role() {
    let mut world = World::new();
    let surface = world.surface();
    let held: WlSurface = world.on_server(&surface);
    assert_eq!(world.server.created, std::slice::from_ref(&held));
    assert!(compositor::is_alive(&held));
    assert_eq!(compositor::role(&held), None);
    assert_eq!(compositor::parent(&held), None);
    assert!(!compositor::is_synchronised(&held));
    assert_eq!(current(&world, &surface), SurfaceState::default());
    assert_eq!(compositor::surface_tree(&held), [(held, Point::default())]);
    assert_ne!(
        world.server.compositor.compositor_global(),
        world.server.compositor.subcompositor_global()
    );
}

#[test]
fn a_commit_applies_the_buffer_its_damage_scale_transform_and_regions() {
    let mut world = World::new();
    let surface = world.surface();
    let buffer = world.buffer(8, 8);
    let opaque = world.region();
    opaque.add(0, 0, 8, 8);
    opaque.subtract(2, 2, 2, 2);
    let input = world.region();
    input.add(1, 1, 4, 4);
    surface.attach(Some(&buffer), 0, 0);
    surface.damage(1, 2, 3, 4);
    surface.damage_buffer(5, 6, 7, 8);
    surface.set_buffer_scale(2);
    surface.set_buffer_transform(wl_output::Transform::_90);
    surface.set_opaque_region(Some(&opaque));
    surface.set_input_region(Some(&input));
    // A region changed after it was handed over changes nothing the
    // surface took.
    opaque.add(100, 100, 1, 1);
    opaque.destroy();
    surface.commit();
    world.pump();
    let held: WlSurface = world.on_server(&surface);
    assert_eq!(world.server.committed, [held]);
    let state = current(&world, &surface);
    let buffer: WlBuffer = world.on_server(&buffer);
    assert_eq!(state.buffer, Some(BufferAssignment::New(buffer)));
    assert_eq!(
        state.damage,
        [
            Damage::Surface(rectangle::<Logical>(1, 2, 3, 4)),
            Damage::Buffer(rectangle::<Buffer>(5, 6, 7, 8)),
        ]
    );
    assert_eq!(state.buffer_scale, 2);
    assert_eq!(state.buffer_transform, Transform::Rotated90);
    assert_eq!(
        state.opaque_region,
        Some(Region {
            rectangles: vec![
                (Operation::Add, rectangle(0, 0, 8, 8)),
                (Operation::Subtract, rectangle(2, 2, 2, 2)),
            ],
        })
    );
    assert_eq!(
        state.input_region,
        Some(Region {
            rectangles: vec![(Operation::Add, rectangle(1, 1, 4, 4))],
        })
    );
    // Taking the regions away again leaves the whole surface.
    surface.set_opaque_region(None);
    surface.set_input_region(None);
    surface.commit();
    world.pump();
    let state = current(&world, &surface);
    assert_eq!((state.opaque_region, state.input_region), (None, None));
    world.assert_served();
}

#[test]
fn an_empty_damage_rectangle_is_no_damage() {
    let mut world = World::new();
    let surface = world.surface();
    surface.damage(0, 0, 0, 5);
    surface.damage_buffer(0, 0, 5, -1);
    surface.commit();
    world.pump();
    assert_eq!(current(&world, &surface).damage, []);
}

#[test]
fn damage_past_its_bound_becomes_the_whole_surface() {
    let mut world = World::new();
    let surface = world.surface();
    for x in 0..=i32::try_from(quota::DAMAGE_RECTANGLES).expect("a bound") {
        surface.damage(x, 0, 1, 1);
    }
    surface.commit();
    world.pump();
    assert_eq!(current(&world, &surface).damage, [Damage::Whole]);
    world.assert_served();
}

#[test]
fn an_attach_before_version_five_moves_the_buffer_by_its_offset() {
    let mut world = World::new();
    let older: WlCompositor = world.bind(4);
    let surface = older.create_surface(&world.queue(), ());
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 3, 4);
    surface.commit();
    world.pump();
    assert_eq!(
        current(&world, &surface).buffer_delta,
        Some(Point::new(3, 4))
    );
    // An attach of nothing unmaps the surface; without an offset it moves
    // nothing more.
    surface.attach(None, 0, 0);
    surface.commit();
    world.pump();
    let state = current(&world, &surface);
    assert_eq!(state.buffer, Some(BufferAssignment::Removed));
    assert_eq!(state.buffer_delta, Some(Point::new(3, 4)));
    world.assert_served();
}

#[test]
fn an_attach_with_an_offset_since_version_five_is_invalid_offset() {
    let mut world = World::new();
    let surface = world.surface();
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 1, 0);
    world.assert_refused("wl_surface", INVALID_OFFSET);
}

#[test]
fn offsets_add_up_until_the_compositor_takes_them() {
    let mut world = World::new();
    let surface = world.surface();
    surface.offset(5, 6);
    surface.commit();
    world.pump();
    assert_eq!(
        current(&world, &surface).buffer_delta,
        Some(Point::new(5, 6))
    );
    surface.offset(1, 1);
    surface.commit();
    world.pump();
    assert_eq!(
        current(&world, &surface).buffer_delta,
        Some(Point::new(6, 7))
    );
    // Taken, the next commit begins again from nought.
    let held: WlSurface = world.on_server(&surface);
    assert_eq!(
        compositor::with_state(&held, |state| state.buffer_delta.take()),
        Some(Some(Point::new(6, 7)))
    );
    surface.offset(-2, 0);
    surface.commit();
    world.pump();
    assert_eq!(
        current(&world, &surface).buffer_delta,
        Some(Point::new(-2, 0))
    );
}

#[test]
fn a_buffer_scale_below_one_is_invalid_scale() {
    let mut world = World::new();
    let surface = world.surface();
    surface.set_buffer_scale(0);
    world.assert_refused("wl_surface", INVALID_SCALE);
}

#[test]
fn a_buffer_transform_outside_wl_output_s_is_invalid_transform() {
    let mut world = World::new();
    let surface = world.surface();
    world.send_raw(&surface, SET_BUFFER_TRANSFORM, vec![Argument::Int(8)]);
    world.assert_refused("wl_surface", INVALID_TRANSFORM);
}

#[test]
fn frame_callbacks_are_held_until_the_compositor_answers_them() {
    let mut world = World::new();
    let surface = world.surface();
    let callback = surface.frame(&world.queue(), ());
    surface.commit();
    world.pump();
    let held: WlSurface = world.on_server(&surface);
    let callbacks =
        compositor::with_state(&held, |state| std::mem::take(&mut state.frame_callbacks))
            .expect("a surface of the crate's");
    assert_eq!(callbacks.len(), 1);
    for answered in callbacks {
        answered.done(7);
    }
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Done(id, 7)] if *id == callback.id()),
        "{heard:?}"
    );
}

#[test]
fn more_frame_callbacks_than_the_bound_end_the_client_with_no_memory() {
    let mut world = World::new();
    let surface = world.surface();
    for _ in 0..quota::FRAME_CALLBACKS {
        let _ = surface.frame(&world.queue(), ());
    }
    world.assert_served();
    let _ = surface.frame(&world.queue(), ());
    let message = world.assert_refused("wl_display", NO_MEMORY);
    assert_eq!(
        message,
        "a surface may hold 64 frame callbacks not yet applied"
    );
}

#[test]
fn frame_callbacks_applied_count_no_more_against_the_bound() {
    let mut world = World::new();
    let surface = world.surface();
    // Each commit applies its callbacks, which are the compositor's to
    // answer from then on: three bounds' worth, and the client is served.
    for _ in 0..3 {
        for _ in 0..quota::FRAME_CALLBACKS {
            let _ = surface.frame(&world.queue(), ());
        }
        surface.commit();
    }
    world.assert_served();
    let held: WlSurface = world.on_server(&surface);
    assert_eq!(
        compositor::with_state(&held, |state| state.frame_callbacks.len()),
        Some(3 * quota::FRAME_CALLBACKS)
    );
}

#[test]
fn a_region_past_its_bound_ends_the_client_with_no_memory() {
    let mut world = World::new();
    let region = world.region();
    // Empty rectangles change nothing and count for nothing.
    region.add(0, 0, 0, 1);
    region.subtract(0, 0, 1, -1);
    for x in 0..i32::try_from(quota::REGION_RECTANGLES).expect("a bound") {
        region.add(x, 0, 1, 1);
    }
    world.assert_served();
    region.add(0, 0, 1, 1);
    let message = world.assert_refused("wl_display", NO_MEMORY);
    assert_eq!(message, "a region may hold 1024 rectangles");
}

#[test]
fn a_buffer_replaced_before_the_compositor_took_it_is_released() {
    let mut world = World::new();
    let surface = world.surface();
    let first = world.buffer(4, 4);
    let second = world.buffer(4, 4);
    surface.attach(Some(&first), 0, 0);
    surface.commit();
    surface.attach(Some(&second), 0, 0);
    surface.commit();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Release(id)] if *id == first.id()),
        "{heard:?}"
    );
    // The same buffer again is no replacement: nothing is released.
    surface.attach(Some(&second), 0, 0);
    surface.commit();
    assert_eq!(world.heard().len(), 0);
    // Taken by the compositor, a buffer is the compositor's to release.
    let held: WlSurface = world.on_server(&surface);
    let taken = compositor::with_state(&held, |state| state.buffer.take()).flatten();
    assert_eq!(taken, Some(BufferAssignment::New(world.on_server(&second))));
    surface.attach(Some(&first), 0, 0);
    surface.commit();
    assert_eq!(world.heard().len(), 0);
}

/// What the compositor takes of `surface`'s current state: the buffer its
/// commit attached, with the commit's release callbacks.
fn taken(world: &World, surface: &wayland_client::protocol::wl_surface::WlSurface) -> Attached {
    let held: WlSurface = world.on_server(surface);
    let (buffer, releases) = compositor::with_state(&held, |state| {
        (
            state.buffer.take(),
            std::mem::take(&mut state.release_callbacks),
        )
    })
    .expect("a surface of the crate's");
    match buffer {
        Some(BufferAssignment::New(buffer)) => Attached::new(buffer, releases),
        other => panic!("no buffer attached: {other:?}"),
    }
}

#[test]
fn a_release_callback_is_answered_when_the_compositor_is_done_with_its_buffer() {
    let mut world = World::new();
    let surface = world.surface();
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 0, 0);
    let callback = surface.get_release(&world.queue(), ());
    surface.commit();
    world.pump();
    let attached = taken(&world, &surface);
    assert_eq!(attached.buffer(), &world.on_server::<WlBuffer>(&buffer));
    assert_eq!(world.heard().len(), 0, "held until the compositor is done");
    attached.release();
    let heard = world.heard();
    assert!(
        matches!(
            heard.as_slice(),
            [Event::Release(released), Event::Done(answered, 0)]
                if *released == buffer.id() && *answered == callback.id()
        ),
        "{heard:?}"
    );
    world.assert_served();
}

#[test]
fn a_commit_superseded_answers_its_release_callbacks_and_keeps_a_buffer_still_attached() {
    let mut world = World::new();
    let surface = world.surface();
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 0, 0);
    let first = surface.get_release(&world.queue(), ());
    surface.commit();
    // The same buffer again: the first commit is done with it, the second
    // still holds it.
    surface.attach(Some(&buffer), 0, 0);
    let second = surface.get_release(&world.queue(), ());
    surface.commit();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Done(answered, 0)] if *answered == first.id()),
        "{heard:?}"
    );
    // Another buffer: the first is released, with the second commit's
    // callback.
    let other = world.buffer(4, 4);
    surface.attach(Some(&other), 0, 0);
    surface.commit();
    let heard = world.heard();
    assert!(
        matches!(
            heard.as_slice(),
            [Event::Release(released), Event::Done(answered, 0)]
                if *released == buffer.id() && *answered == second.id()
        ),
        "{heard:?}"
    );
    // The buffer taken away: the other released, with no callback asked.
    surface.attach(None, 0, 0);
    surface.commit();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Release(released)] if *released == other.id()),
        "{heard:?}"
    );
    // And the compositor's own: a later commit of the buffer it holds
    // answers the earlier commit's callbacks alone.
    surface.attach(Some(&buffer), 0, 0);
    let held = surface.get_release(&world.queue(), ());
    surface.commit();
    world.pump();
    taken(&world, &surface).superseded_by(Some(&world.on_server::<WlBuffer>(&buffer)));
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Done(answered, 0)] if *answered == held.id()),
        "{heard:?}"
    );
    world.assert_served();
}

#[test]
fn a_release_callback_with_no_buffer_attached_is_no_buffer() {
    let mut world = World::new();
    let surface = world.surface();
    let _ = surface.get_release(&world.queue(), ());
    surface.commit();
    world.assert_refused("wl_surface", NO_BUFFER);
    // Nothing attached is no buffer either.
    let mut world = World::new();
    let surface = world.surface();
    surface.attach(None, 0, 0);
    let _ = surface.get_release(&world.queue(), ());
    surface.commit();
    world.assert_refused("wl_surface", NO_BUFFER);
}

#[test]
fn more_release_callbacks_than_the_bound_end_the_client_with_no_memory() {
    let mut world = World::new();
    let surface = world.surface();
    for _ in 0..quota::RELEASE_CALLBACKS {
        let _ = surface.get_release(&world.queue(), ());
    }
    world.assert_served();
    let _ = surface.get_release(&world.queue(), ());
    let message = world.assert_refused("wl_display", NO_MEMORY);
    assert_eq!(
        message,
        "a surface may ask for 64 release callbacks in one commit"
    );
}

#[test]
fn a_released_compositor_is_forgotten_and_what_it_made_lives_on() {
    let mut world = World::new();
    let compositor: WlCompositor = world.bind(compositor::COMPOSITOR_VERSION);
    let surface = compositor.create_surface(&world.queue(), ());
    compositor.release();
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 0, 0);
    surface.commit();
    world.pump();
    assert_eq!(
        current(&world, &surface).buffer,
        Some(BufferAssignment::New(world.on_server(&buffer)))
    );
    world.assert_served();
}

#[test]
fn a_destroyed_surface_is_announced_and_no_longer_alive() {
    let mut world = World::new();
    let surface = world.surface();
    let held: WlSurface = world.on_server(&surface);
    surface.destroy();
    world.pump();
    assert_eq!(world.server.destroyed, std::slice::from_ref(&held));
    assert!(!compositor::is_alive(&held));
    world.assert_served();
}

#[test]
fn a_surface_the_crate_did_not_make_has_no_state_and_takes_no_role() {
    let world = World::new();
    let foreign = WlSurface::from_id(&world.handle(), ObjectId::null()).expect("an inert surface");
    assert_eq!(
        compositor::with_state(&foreign, |state| state.buffer_scale),
        None
    );
    assert_eq!(compositor::role(&foreign), None);
    assert_eq!(
        compositor::give_role(&foreign, Role::XdgPopup),
        Err(RoleTaken(Role::XdgPopup))
    );
    assert_eq!(compositor::parent(&foreign), None);
    assert!(!compositor::is_alive(&foreign));
    assert!(!compositor::is_synchronised(&foreign));
    assert_eq!(compositor::surface_tree(&foreign), []);
    assert_eq!(compositor::layers(&foreign), []);
}

#[test]
fn a_role_is_given_again_but_never_another() {
    let mut world = World::new();
    let surface = world.surface();
    let held: WlSurface = world.on_server(&surface);
    assert_eq!(compositor::give_role(&held, Role::XdgToplevel), Ok(()));
    assert_eq!(compositor::give_role(&held, Role::XdgToplevel), Ok(()));
    assert_eq!(
        compositor::give_role(&held, Role::Subsurface),
        Err(RoleTaken(Role::XdgToplevel))
    );
    assert_eq!(
        atomos_journal::said(&RoleTaken(Role::XdgToplevel)),
        "the surface already has the role XdgToplevel"
    );
    assert_eq!(compositor::role(&held), Some(Role::XdgToplevel));
}
