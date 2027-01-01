// SPDX-License-Identifier: Apache-2.0

//! viewporter over the wire: a viewport's source and destination set,
//! unset and refused as each request comes, a second viewport of one
//! surface, a request after the surface was destroyed, the commit's checks
//! against the buffer it shows -- attached now or earlier, turned and
//! scaled --, and the state a destroyed viewport leaves.

mod common;

use atomos_wayland::compositor;
use atomos_wayland::geometry::Size;
use atomos_wayland::viewporter::{FIXED_ONE, SourceRectangle, Viewport, surface_size};
use atomos_wayland::viewporter::{VIEWPORTER_VERSION, ViewporterState};
use atomos_wayland_harness::Harness;
use atomos_wayland_protocols::viewporter::client::wp_viewport::WpViewport;
use atomos_wayland_protocols::viewporter::client::wp_viewporter::WpViewporter;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::protocol::wl_output::Transform;
use wayland_client::protocol::wl_surface::WlSurface;

use common::World;

/// `wp_viewport`'s errors, as viewporter.xml numbers them.
const BAD_VALUE: u32 = 0;
const BAD_SIZE: u32 = 1;
const OUT_OF_BUFFER: u32 = 2;
const NO_SURFACE: u32 = 3;

/// A world with a viewporter, a surface and its viewport.
fn viewported() -> (World, WpViewporter, WlSurface, WpViewport) {
    let mut world = World::new();
    let viewporter: WpViewporter = world.bind(1);
    let surface = world.surface();
    let viewport = viewporter.get_viewport(&surface, &world.queue(), ());
    world.pump();
    (world, viewporter, surface, viewport)
}

/// The viewport `surface` shows by.
fn current_viewport(world: &World, surface: &WlSurface) -> Viewport {
    let surface: ServerSurface = world.on_server(surface);
    compositor::with_state(&surface, |state| state.viewport).expect("a surface of the crate's")
}

#[test]
fn a_source_and_a_destination_apply_with_the_commit_and_unset_by_minus_one() {
    let (mut world, _viewporter, surface, viewport) = viewported();
    let buffer = world.buffer(20, 10);
    surface.attach(Some(&buffer), 0, 0);
    viewport.set_source(1.5, 2.0, 4.25, 3.0);
    viewport.set_destination(40, 30);
    world.pump();
    // Double-buffered: nothing applies before the commit.
    assert_eq!(current_viewport(&world, &surface), Viewport::default());
    surface.commit();
    world.pump();
    let applied = current_viewport(&world, &surface);
    assert_eq!(
        applied.source,
        Some(SourceRectangle {
            x: 384,
            y: 512,
            width: 1088,
            height: 768,
        })
    );
    assert_eq!(applied.destination, Some(Size::new(40, 30)));
    let state = {
        let surface: ServerSurface = world.on_server(&surface);
        compositor::with_state(&surface, |state| state.clone()).expect("a surface")
    };
    assert_eq!(
        surface_size(&state, Some(Size::new(20, 10))),
        Some(Size::new(40, 30))
    );
    viewport.set_source(-1.0, -1.0, -1.0, -1.0);
    viewport.set_destination(-1, -1);
    surface.commit();
    world.assert_served();
    assert_eq!(current_viewport(&world, &surface), Viewport::default());
}

#[test]
fn a_negative_origin_or_an_empty_size_is_a_bad_value() {
    for set in [
        (|viewport: &WpViewport| viewport.set_source(-0.5, 0.0, 1.0, 1.0)) as fn(&WpViewport),
        |viewport| viewport.set_source(0.0, -1.0, 1.0, 1.0),
        |viewport| viewport.set_source(0.0, 0.0, 0.0, 1.0),
        |viewport| viewport.set_source(0.0, 0.0, 1.0, -2.0),
        |viewport| viewport.set_destination(0, 5),
        |viewport| viewport.set_destination(5, -1),
        |viewport| viewport.set_destination(-1, 5),
    ] {
        let (mut world, _viewporter, _surface, viewport) = viewported();
        set(&viewport);
        world.assert_refused("wp_viewport", BAD_VALUE);
    }
}

#[test]
fn a_second_viewport_of_one_surface_is_refused() {
    let (mut world, viewporter, surface, _viewport) = viewported();
    let _second = viewporter.get_viewport(&surface, &world.queue(), ());
    world.assert_refused("wp_viewporter", 0);
}

#[test]
fn a_viewport_destroyed_unsets_both_at_the_next_commit_and_may_be_made_again() {
    let (mut world, viewporter, surface, viewport) = viewported();
    viewport.set_destination(8, 8);
    surface.commit();
    world.pump();
    assert_eq!(
        current_viewport(&world, &surface).destination,
        Some(Size::new(8, 8))
    );
    viewport.destroy();
    world.pump();
    assert_eq!(
        current_viewport(&world, &surface).destination,
        Some(Size::new(8, 8))
    );
    surface.commit();
    world.pump();
    assert_eq!(current_viewport(&world, &surface), Viewport::default());
    let again = viewporter.get_viewport(&surface, &world.queue(), ());
    again.set_destination(2, 2);
    surface.commit();
    world.assert_served();
    assert_eq!(
        current_viewport(&world, &surface).destination,
        Some(Size::new(2, 2))
    );
    // The viewporter destroyed leaves its viewports.
    viewporter.destroy();
    again.set_destination(3, 3);
    surface.commit();
    world.assert_served();
    assert_eq!(
        current_viewport(&world, &surface).destination,
        Some(Size::new(3, 3))
    );
}

#[test]
fn a_request_after_the_surface_was_destroyed_is_refused() {
    let (mut world, _viewporter, surface, viewport) = viewported();
    surface.destroy();
    world.pump();
    viewport.set_destination(4, 4);
    world.assert_refused("wp_viewport", NO_SURFACE);
    // Destroying the viewport is still allowed.
    let (mut world, _viewporter, surface, viewport) = viewported();
    surface.destroy();
    viewport.destroy();
    world.assert_served();
}

#[test]
fn a_fractional_source_without_a_destination_is_a_bad_size_at_the_commit() {
    let (mut world, _viewporter, surface, viewport) = viewported();
    let buffer = world.buffer(8, 8);
    surface.attach(Some(&buffer), 0, 0);
    viewport.set_source(0.0, 0.0, 2.5, 2.0);
    world.assert_served();
    surface.commit();
    world.assert_refused("wp_viewport", BAD_SIZE);
    // With a destination, it scales.
    let (mut world, _viewporter, surface, viewport) = viewported();
    let buffer = world.buffer(8, 8);
    surface.attach(Some(&buffer), 0, 0);
    viewport.set_source(0.0, 0.0, 2.5, 2.0);
    viewport.set_destination(5, 4);
    surface.commit();
    world.assert_served();
}

#[test]
fn a_source_outside_the_buffer_is_refused_at_the_commit_after_transform_and_scale() {
    // A buffer of 20 by 10, turned a quarter and at scale 2, measures 5 by
    // 10: a source of 5 by 10 fits, one of 6 by 10 does not.
    let (mut world, _viewporter, surface, viewport) = viewported();
    let buffer = world.buffer(20, 10);
    surface.attach(Some(&buffer), 0, 0);
    surface.set_buffer_transform(Transform::_90);
    surface.set_buffer_scale(2);
    viewport.set_source(0.0, 0.0, 5.0, 10.0);
    surface.commit();
    world.assert_served();
    // The buffer attached earlier is the one held to.
    viewport.set_source(0.0, 0.0, 6.0, 10.0);
    surface.commit();
    world.assert_refused("wp_viewport", OUT_OF_BUFFER);
}

#[test]
fn a_dmabuf_bounds_a_source_as_a_buffer_of_shared_memory_does() {
    // A DMA-BUF of 32 by 16 at scale 2 measures 16 by 8: a source of
    // 16 by 8 fits, one of 17 by 8 lies outside it -- the same boundary as
    // for a buffer of shared memory, not none.
    let (mut world, _viewporter, surface, viewport) = viewported();
    let buffer = world.dmabuf_buffer(32, 16);
    surface.attach(Some(&buffer), 0, 0);
    surface.set_buffer_scale(2);
    viewport.set_source(0.0, 0.0, 16.0, 8.0);
    surface.commit();
    world.assert_served();
    viewport.set_source(0.0, 0.0, 17.0, 8.0);
    surface.commit();
    world.assert_refused("wp_viewport", OUT_OF_BUFFER);
}

#[test]
fn a_surface_without_a_buffer_is_never_out_of_it() {
    let (mut world, _viewporter, surface, viewport) = viewported();
    viewport.set_source(0.0, 0.0, 500.0, 500.0);
    surface.commit();
    world.assert_served();
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 0, 0);
    surface.commit();
    world.assert_refused("wp_viewport", OUT_OF_BUFFER);
    // A removed buffer leaves nothing to be out of.
    let (mut world, _viewporter, surface, viewport) = viewported();
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 0, 0);
    surface.commit();
    world.pump();
    surface.attach(None, 0, 0);
    viewport.set_source(0.0, 0.0, 500.0, 500.0);
    surface.commit();
    world.assert_served();
}

#[test]
fn a_surface_with_no_viewport_is_held_to_nothing() {
    let mut world = World::new();
    let surface = world.surface();
    let buffer = world.buffer(4, 4);
    surface.attach(Some(&buffer), 0, 0);
    surface.commit();
    world.assert_served();
    let state = {
        let surface: ServerSurface = world.on_server(&surface);
        compositor::with_state(&surface, |state| state.clone()).expect("a surface")
    };
    assert_eq!(
        surface_size(&state, Some(Size::new(4, 4))),
        Some(Size::new(4, 4))
    );
    assert_eq!(FIXED_ONE, 256);
}

#[test]
fn the_global_is_served_at_its_version() {
    let display = atomos_wayland_server::Display::<Harness>::new(atomos_wayland::quota::IDS)
        .expect("a display");
    let state = ViewporterState::new::<Harness>(&display.handle());
    let info = display
        .handle()
        .backend_handle()
        .global_info(&state.global())
        .expect("the global");
    assert_eq!(
        (info.interface.name, info.version),
        ("wp_viewporter", VIEWPORTER_VERSION)
    );
}
