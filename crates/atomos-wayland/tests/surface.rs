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
use atomos_wayland_server::ObjectId;
use atomos_wayland_server::Resource;
use wayland_client::Proxy;
use wayland_client::backend::protocol::Argument;
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_output;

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

/// The buffer `assignment` attaches, where it attaches one.
fn attached(assignment: Option<&BufferAssignment>) -> Option<WlBuffer> {
    match assignment {
        Some(BufferAssignment::New(held)) => Some(held.buffer().clone()),
        Some(BufferAssignment::Removed) | None => None,
    }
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
    assert_eq!(attached(state.buffer.as_ref()), Some(buffer));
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
    // A buffer attached and attached over before a commit was never the
    // compositor's: it is not released, the one committed before is.
    let never = world.buffer(4, 4);
    surface.attach(Some(&never), 0, 0);
    surface.attach(Some(&first), 0, 0);
    surface.commit();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Release(id)] if *id == second.id()),
        "{heard:?}"
    );
    // Taken by the compositor, a buffer is the compositor's to release.
    let held: WlSurface = world.on_server(&surface);
    let taken = compositor::with_state(&held, |state| state.buffer.take()).flatten();
    assert_eq!(attached(taken.as_ref()), Some(world.on_server(&first)));
    surface.attach(Some(&second), 0, 0);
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
fn a_release_callback_waits_for_every_copy_of_its_commit_s_hold() {
    // Requirement (M22.70): a display scanning a buffer out holds a copy of
    // its commit's hold; the commit's release callback is answered as that
    // copy goes, after the buffer's release, not as the commit is done with.
    let mut world = World::new();
    let surface = world.surface();
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 0, 0);
    let callback = surface.get_release(&world.queue(), ());
    surface.commit();
    world.pump();
    let attached = taken(&world, &surface);
    let shown = attached.held().clone();
    attached.release();
    assert_eq!(world.heard().len(), 0, "held by the display's copy");
    drop(shown);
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
    // And the compositor's own: what it took and lets go of while a later
    // commit holds the buffer answers the earlier commit's callbacks alone.
    surface.attach(Some(&buffer), 0, 0);
    let held = surface.get_release(&world.queue(), ());
    surface.commit();
    world.pump();
    let earlier = taken(&world, &surface);
    surface.attach(Some(&buffer), 0, 0);
    surface.commit();
    world.pump();
    earlier.release();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Done(answered, 0)] if *answered == held.id()),
        "{heard:?}"
    );
    world.assert_served();
}

#[test]
fn a_synchronised_subsurface_s_cache_lets_go_of_a_buffer_the_compositor_holds_without_releasing_it()
{
    // wlroots' lock: the cache merging two commits lets go of the earlier
    // one's hold, and the buffer stays the compositor's while it holds it.
    let mut world = World::new();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let shown = world.buffer(4, 4);
    let later = world.buffer(4, 4);
    child.attach(Some(&shown), 0, 0);
    child.commit();
    parent.commit();
    world.pump();
    // The compositor took the child's buffer to draw.
    let drawn = taken(&world, &child);
    // Two commits wait in the cache: the shown buffer again, then another.
    child.attach(Some(&shown), 0, 0);
    child.commit();
    child.attach(Some(&later), 0, 0);
    child.commit();
    world.pump();
    let heard = world.heard();
    assert!(heard.is_empty(), "nothing released while drawn: {heard:?}");
    // The parent applies the cache; the compositor lets go of what it drew.
    parent.commit();
    world.pump();
    let applied = taken(&world, &child);
    drawn.release();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Release(released)] if *released == shown.id()),
        "{heard:?}"
    );
    applied.release();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Release(released)] if *released == later.id()),
        "{heard:?}"
    );
    world.assert_served();
}

#[test]
fn one_buffer_on_two_surfaces_is_released_once_after_both_let_go() {
    let mut world = World::new();
    let one = world.surface();
    let other = world.surface();
    let buffer = world.buffer(4, 4);
    for surface in [&one, &other] {
        surface.attach(Some(&buffer), 0, 0);
        surface.commit();
    }
    world.pump();
    let first = taken(&world, &one);
    let second = taken(&world, &other);
    first.release();
    let heard = world.heard();
    assert!(
        heard.is_empty(),
        "the other surface still holds it: {heard:?}"
    );
    second.release();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Release(released)] if *released == buffer.id()),
        "{heard:?}"
    );
    // A surface destroyed with its buffer lets go of it too.
    one.attach(Some(&buffer), 0, 0);
    one.commit();
    world.pump();
    one.destroy();
    world.pump();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Release(released)] if *released == buffer.id()),
        "{heard:?}"
    );
    world.assert_served();
}

#[test]
fn a_destroyed_surface_answers_the_release_callbacks_it_still_holds() {
    let mut world = World::new();
    let parent = world.surface();
    // Current, the compositor having taken nothing: released, then answered.
    let shown = world.surface();
    let buffer = world.buffer(4, 4);
    shown.attach(Some(&buffer), 0, 0);
    let current = shown.get_release(&world.queue(), ());
    shown.commit();
    world.pump();
    shown.destroy();
    let heard = world.heard();
    assert!(
        matches!(
            heard.as_slice(),
            [Event::Release(released), Event::Done(answered, 0)]
                if *released == buffer.id() && *answered == current.id()
        ),
        "{heard:?}"
    );
    // Waiting in a synchronised subsurface's cache: the same.
    let child = world.surface();
    let subsurface = world.subsurface(&child, &parent);
    let cached_buffer = world.buffer(4, 4);
    child.attach(Some(&cached_buffer), 0, 0);
    let cached = child.get_release(&world.queue(), ());
    child.commit();
    world.pump();
    subsurface.destroy();
    child.destroy();
    let heard = world.heard();
    assert!(
        matches!(
            heard.as_slice(),
            [Event::Release(released), Event::Done(answered, 0)]
                if *released == cached_buffer.id() && *answered == cached.id()
        ),
        "{heard:?}"
    );
    // Pending, never committed: answered, the buffer never the compositor's.
    let unshown = world.surface();
    let unused = world.buffer(4, 4);
    unshown.attach(Some(&unused), 0, 0);
    let pending = unshown.get_release(&world.queue(), ());
    unshown.destroy();
    let heard = world.heard();
    assert!(
        matches!(heard.as_slice(), [Event::Done(answered, 0)] if *answered == pending.id()),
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
        attached(current(&world, &surface).buffer.as_ref()),
        Some(world.on_server(&buffer))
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
        atomos_error::said(&RoleTaken(Role::XdgToplevel)),
        "the surface already has the role XdgToplevel"
    );
    assert_eq!(compositor::role(&held), Some(Role::XdgToplevel));
}

/// `atomos_desktop_shell_v1.error.role`.
const CAPTION_ROLE: u32 = 2;

/// A client of the overview's role, `atomos_desktop_shell_v1` bound: the
/// component whose windows the captions are drawn by, though any of the
/// shell's may set them.
fn overview() -> (
    World<common::server::Server>,
    atomos_wayland_protocols::desktop_shell::client::atomos_desktop_shell_v1::AtomosDesktopShellV1,
) {
    let mut world = World::<common::server::Server>::served_as(
        atomos_wayland::access::Access::Shell(atomos_wayland_protocols::role::ShellRole::Overview),
    );
    let shell = world.bind(1);
    (world, shell)
}

/// Verifies: R21.7. Technique: partition. Oracle: specification.
///
/// A caption's surfaces -- two of no role, set again, of another role, one
/// surface as both -- against atomos-desktop-shell-v1.xml's `set_caption`.
#[test]
fn a_caption_s_surfaces_take_its_role_and_any_other_is_refused() {
    let (mut world, shell) = overview();
    let icon = world.surface();
    let title = world.surface();
    shell.set_caption(7, &icon, &title);
    shell.set_caption(7, &icon, &title);
    world.assert_served();
    let (on_icon, on_title): (WlSurface, WlSurface) =
        (world.on_server(&icon), world.on_server(&title));
    assert_eq!(compositor::role(&on_icon), Some(Role::Caption));
    assert_eq!(compositor::role(&on_title), Some(Role::Caption));
    let told: Vec<(u32, ObjectId, ObjectId)> = world
        .server
        .captions
        .iter()
        .map(|(window, icon, title)| (*window, icon.id(), title.id()))
        .collect();
    assert_eq!(
        told,
        [
            (7, on_icon.id(), on_title.id()),
            (7, on_icon.id(), on_title.id())
        ]
    );

    // A surface of another role.
    let (mut world, shell) = overview();
    let parent = world.surface();
    let child = world.surface();
    let _subsurface = world.subsurface(&child, &parent);
    let title = world.surface();
    shell.set_caption(1, &child, &title);
    assert_eq!(
        world.assert_refused("atomos_desktop_shell_v1", CAPTION_ROLE),
        "a caption's surface has the role Subsurface already"
    );
    assert_eq!(world.server.captions, []);

    // One surface as both.
    let (mut world, shell) = overview();
    let both = world.surface();
    shell.set_caption(1, &both, &both);
    assert_eq!(
        world.assert_refused("atomos_desktop_shell_v1", CAPTION_ROLE),
        "a caption's icon and title are one surface"
    );
    assert_eq!(world.server.captions, []);
}
