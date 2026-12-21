// SPDX-License-Identifier: Apache-2.0

//! fractional-scale over the wire: the preferred scale told when the
//! object is made and whenever it changes, never twice the same, kept for
//! a surface that asks later, a second object of one surface refused, and
//! nothing told once the object is gone.

mod common;

use atomos_wayland::fractional_scale::{FRACTIONAL_SCALE_VERSION, FractionalScaleState};
use atomos_wayland::fractional_scale::{SCALE_ONE, preferred_scale, set_preferred_scale};
use atomos_wayland_protocols::fractional_scale::client::wp_fractional_scale_manager_v1::WpFractionalScaleManagerV1;
use atomos_wayland_protocols::fractional_scale::client::wp_fractional_scale_v1::WpFractionalScaleV1;
use atomos_wayland_protocols::wayland::server::wl_surface::WlSurface as ServerSurface;
use wayland_client::Proxy;
use wayland_client::protocol::wl_surface::WlSurface;

use common::World;
use common::client::Event;
use common::server::Server;

/// The scales `object` was told, in order.
fn scales_told(world: &mut World, object: &WpFractionalScaleV1) -> Vec<u32> {
    world
        .heard()
        .iter()
        .filter_map(|event| match event {
            Event::PreferredScale(id, scale) if *id == object.id() => Some(*scale),
            _ => None,
        })
        .collect()
}

/// The server's side of `surface`.
fn on_server(world: &World, surface: &WlSurface) -> ServerSurface {
    world.on_server(surface)
}

#[test]
fn a_scale_is_told_when_it_changes_and_never_twice() {
    let mut world = World::new();
    let manager: WpFractionalScaleManagerV1 = world.bind(1);
    let surface = world.surface();
    let object = manager.get_fractional_scale(&surface, &world.queue(), ());
    world.pump();
    // No scale set yet: nothing to tell.
    assert_eq!(scales_told(&mut world, &object), Vec::<u32>::new());
    let held = on_server(&world, &surface);
    assert_eq!(preferred_scale(&held), None);
    set_preferred_scale(&held, 150);
    set_preferred_scale(&held, 150);
    set_preferred_scale(&held, SCALE_ONE);
    assert_eq!(scales_told(&mut world, &object), [150, SCALE_ONE]);
    assert_eq!(preferred_scale(&held), Some(SCALE_ONE));
    world.assert_served();
}

#[test]
fn a_scale_set_before_the_object_is_told_when_it_is_made() {
    let mut world = World::new();
    let manager: WpFractionalScaleManagerV1 = world.bind(1);
    let surface = world.surface();
    set_preferred_scale(&on_server(&world, &surface), 180);
    let object = manager.get_fractional_scale(&surface, &world.queue(), ());
    assert_eq!(scales_told(&mut world, &object), [180]);
    // Made again after the first is gone, it is told again.
    object.destroy();
    world.pump();
    set_preferred_scale(&on_server(&world, &surface), 180);
    let again = manager.get_fractional_scale(&surface, &world.queue(), ());
    assert_eq!(scales_told(&mut world, &again), [180]);
}

#[test]
fn a_destroyed_object_is_told_nothing() {
    let mut world = World::new();
    let manager: WpFractionalScaleManagerV1 = world.bind(1);
    let surface = world.surface();
    let object = manager.get_fractional_scale(&surface, &world.queue(), ());
    world.pump();
    object.destroy();
    world.pump();
    set_preferred_scale(&on_server(&world, &surface), 240);
    assert_eq!(scales_told(&mut world, &object), Vec::<u32>::new());
    // The manager destroyed leaves its objects.
    let other = world.surface();
    let kept = manager.get_fractional_scale(&other, &world.queue(), ());
    manager.destroy();
    world.pump();
    set_preferred_scale(&on_server(&world, &other), 240);
    assert_eq!(scales_told(&mut world, &kept), [240]);
    world.assert_served();
}

#[test]
fn a_second_object_of_one_surface_is_refused() {
    let mut world = World::new();
    let manager: WpFractionalScaleManagerV1 = world.bind(1);
    let surface = world.surface();
    let _first = manager.get_fractional_scale(&surface, &world.queue(), ());
    let _second = manager.get_fractional_scale(&surface, &world.queue(), ());
    // fractional_scale_exists.
    world.assert_refused("wp_fractional_scale_manager_v1", 0);
}

#[test]
fn the_global_is_served_at_its_version() {
    let display = wayland_server::Display::<Server>::new().expect("a display");
    let state = FractionalScaleState::new::<Server>(&display.handle());
    let info = display
        .handle()
        .backend_handle()
        .global_info(state.global())
        .expect("the global");
    assert_eq!(
        (info.interface.name, info.version),
        ("wp_fractional_scale_manager_v1", FRACTIONAL_SCALE_VERSION)
    );
}
